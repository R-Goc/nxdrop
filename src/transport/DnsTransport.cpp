// SPDX-License-Identifier: BSD-3-Clause

#include <transport/DnsTransport.hpp>

#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <dns/DnsMessage.hpp>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nghttp2/nghttp2.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <transport/Ngtcp2Compat.hpp>
#include <unistd.h>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

using Clock = std::chrono::steady_clock;

constexpr std::size_t kMaxDnsMessageSize = 65535;
constexpr std::size_t kMaxUdpDnsPacketSize = 4096;

struct FdGuard {
  int fd{-1};
  explicit FdGuard(int f) noexcept : fd(f) {}
  ~FdGuard() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  FdGuard(const FdGuard &) = delete;
  FdGuard &operator=(const FdGuard &) = delete;
  FdGuard(FdGuard &&) = delete;
  FdGuard &operator=(FdGuard &&) = delete;
};

struct SslCtxDeleter {
  void operator()(SSL_CTX *ctx) const noexcept { SSL_CTX_free(ctx); }
};
struct SslDeleter {
  void operator()(SSL *ssl) const noexcept { SSL_free(ssl); }
};
struct Nghttp2SessionDeleter {
  void operator()(nghttp2_session *s) const noexcept { nghttp2_session_del(s); }
};

using SslCtxPtr = std::unique_ptr<SSL_CTX, SslCtxDeleter>;
using SslPtr = std::unique_ptr<SSL, SslDeleter>;
using Nghttp2SessionPtr = std::unique_ptr<nghttp2_session, Nghttp2SessionDeleter>;

[[nodiscard]] int remaining_ms_until(Clock::time_point deadline) noexcept {
  const auto now = Clock::now();
  if (now >= deadline) {
    return 0;
  }
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
  return ms > 0 ? static_cast<int>(ms) : 1;
}

[[nodiscard]] Status poll_fd(int fd, std::int16_t events, Clock::time_point deadline) {
  while (true) {
    const int rem = remaining_ms_until(deadline);
    if (rem <= 0) {
      return std::unexpected(Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "I/O timeout"});
    }
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = events;
    const int rc = ::poll(&pfd, 1, rem);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "poll failed"});
    }
    if (rc == 0) {
      return std::unexpected(Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "I/O timeout"});
    }
    return {};
  }
}

[[nodiscard]] Result<int> connect_tcp(const SocketAddr &addr, Clock::time_point deadline) {
  const int fd = ::socket(addr.family(), SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "TCP socket creation failed"});
  }
  const int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

  const int rc = ::connect(fd, addr.raw(), addr.len);
  if (rc == 0) {
    return fd;
  }
  if (errno != EINPROGRESS) {
    const int err = errno;
    ::close(fd);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "TCP connect failed"});
  }

  if (const auto st = poll_fd(fd, POLLOUT, deadline); !st) {
    ::close(fd);
    return std::unexpected(st.error());
  }

  int so_err = 0;
  socklen_t len = sizeof(so_err);
  if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) < 0 || so_err != 0) {
    const int err = (so_err != 0) ? so_err : errno;
    ::close(fd);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "TCP connect SO_ERROR"});
  }
  return fd;
}

[[nodiscard]] Status tcp_write_all(int fd, std::span<const std::byte> data, Clock::time_point deadline) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (const auto st = poll_fd(fd, POLLOUT, deadline); !st) {
        return st;
      }
      continue;
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "TCP send failed"});
  }
  return {};
}

[[nodiscard]] Status tcp_read_exact(int fd, std::span<std::byte> dst, Clock::time_point deadline) {
  std::size_t off = 0;
  while (off < dst.size()) {
    const ssize_t n = ::recv(fd, dst.data() + off, dst.size() - off, 0);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "TCP peer closed"});
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      if (const auto st = poll_fd(fd, POLLIN, deadline); !st) {
        return st;
      }
      continue;
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "TCP recv failed"});
  }
  return {};
}

[[nodiscard]] Result<std::vector<std::byte>> validate_dns_response(std::vector<std::byte> resp,
                                                                   std::uint16_t expected_id) {
  DnsHeader hdr{};
  if (!parse_dns_header(resp, hdr) || hdr.id != expected_id) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "invalid DNS response header or TXID mismatch"});
  }
  return resp;
}

[[nodiscard]] Result<std::vector<std::byte>> exchange_udp(const UpstreamEndpoint &endpoint,
                                                          std::span<const std::byte> query_wire,
                                                          std::uint16_t expected_id, int timeout_ms) {
  auto addr_res = resolve_endpoint_addr(endpoint);
  if (!addr_res) {
    return std::unexpected(addr_res.error());
  }
  const SocketAddr &upstream = *addr_res;

  const int raw_fd = ::socket(upstream.family(), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (raw_fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "UDP upstream socket creation failed"});
  }
  const FdGuard guard(raw_fd);

  ssize_t sent = 0;
  do {
    sent = ::sendto(guard.fd, query_wire.data(), query_wire.size(), 0, upstream.raw(), upstream.len);
  } while (sent < 0 && errno == EINTR);

  if (sent < 0 || static_cast<std::size_t>(sent) != query_wire.size()) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "UDP sendto failed"});
  }

  const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  std::array<std::byte, kMaxUdpDnsPacketSize> recv_buf{};

  while (true) {
    if (const auto st = poll_fd(guard.fd, POLLIN, deadline); !st) {
      return std::unexpected(st.error());
    }
    ssize_t n = 0;
    do {
      n = ::recvfrom(guard.fd, recv_buf.data(), recv_buf.size(), 0, nullptr, nullptr);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "UDP recvfrom failed"});
    }

    const auto resp_span = std::span<const std::byte>(recv_buf.data(), static_cast<std::size_t>(n));
    DnsHeader hdr{};
    if (!parse_dns_header(resp_span, hdr) || hdr.id != expected_id) {
      continue;
    }
    return std::vector<std::byte>(resp_span.begin(), resp_span.end());
  }
}

[[nodiscard]] Result<std::vector<std::byte>> exchange_tcp(const UpstreamEndpoint &endpoint,
                                                          std::span<const std::byte> query_wire,
                                                          std::uint16_t expected_id, int timeout_ms) {
  if (query_wire.size() > kMaxDnsMessageSize) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "DNS query exceeds 65535 bytes"});
  }
  auto addr_res = resolve_endpoint_addr(endpoint);
  if (!addr_res) {
    return std::unexpected(addr_res.error());
  }

  const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  auto fd_res = connect_tcp(*addr_res, deadline);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }
  const FdGuard guard(*fd_res);

  std::vector<std::byte> frame(2 + query_wire.size());
  frame[0] = static_cast<std::byte>((query_wire.size() >> 8U) & 0xFFU);
  frame[1] = static_cast<std::byte>(query_wire.size() & 0xFFU);
  std::memcpy(frame.data() + 2, query_wire.data(), query_wire.size());

  if (const auto st = tcp_write_all(guard.fd, frame, deadline); !st) {
    return std::unexpected(st.error());
  }

  std::array<std::byte, 2> len_buf{};
  if (const auto st = tcp_read_exact(guard.fd, len_buf, deadline); !st) {
    return std::unexpected(st.error());
  }
  const std::size_t resp_len = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[0])) << 8U) |
                               static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[1]));
  if (resp_len < kDnsHeaderSize) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "truncated TCP DNS frame"});
  }

  std::vector<std::byte> resp(resp_len);
  if (const auto st = tcp_read_exact(guard.fd, resp, deadline); !st) {
    return std::unexpected(st.error());
  }
  return validate_dns_response(std::move(resp), expected_id);
}

[[nodiscard]] Status ssl_wait_io(int fd, int ssl_err, Clock::time_point deadline) {
  if (ssl_err == SSL_ERROR_WANT_READ) {
    return poll_fd(fd, POLLIN, deadline);
  }
  if (ssl_err == SSL_ERROR_WANT_WRITE) {
    return poll_fd(fd, POLLOUT, deadline);
  }
  return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "TLS I/O failure"});
}

[[nodiscard]] Result<std::pair<SslCtxPtr, SslPtr>> tls_connect(int fd, const UpstreamEndpoint &endpoint,
                                                               std::span<const unsigned char> alpn_wire,
                                                               Clock::time_point deadline) {
  ensure_quic_crypto_init();
  SslCtxPtr ctx(SSL_CTX_new(TLS_client_method()));
  if (!ctx) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_CTX_new failed"});
  }
  SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
  if (endpoint.insecure_skip_verify) {
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
  } else {
    SSL_CTX_set_default_verify_paths(ctx.get());
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
  }
  if (!alpn_wire.empty()) {
    SSL_CTX_set_alpn_protos(ctx.get(), alpn_wire.data(), static_cast<unsigned int>(alpn_wire.size()));
  }

  SslPtr ssl(SSL_new(ctx.get()));
  if (!ssl) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_new failed"});
  }
  if (SSL_set_fd(ssl.get(), fd) != 1) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_set_fd failed"});
  }
  if (!endpoint.host.empty() && !SocketAddr::parse(endpoint.host, 0).has_value()) {
    SSL_set_tlsext_host_name(ssl.get(), endpoint.host.c_str());
  }

  while (true) {
    const int rc = SSL_connect(ssl.get());
    if (rc == 1) {
      return std::pair{std::move(ctx), std::move(ssl)};
    }
    const int ssl_err = SSL_get_error(ssl.get(), rc);
    if (const auto st = ssl_wait_io(fd, ssl_err, deadline); !st) {
      return std::unexpected(st.error());
    }
  }
}

[[nodiscard]] Status ssl_write_all(SSL *ssl, int fd, std::span<const std::byte> data, Clock::time_point deadline) {
  std::size_t off = 0;
  while (off < data.size()) {
    const int n = SSL_write(ssl, data.data() + off, static_cast<int>(data.size() - off));
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    const int ssl_err = SSL_get_error(ssl, n);
    if (const auto st = ssl_wait_io(fd, ssl_err, deadline); !st) {
      return st;
    }
  }
  return {};
}

[[nodiscard]] Status ssl_read_exact(SSL *ssl, int fd, std::span<std::byte> dst, Clock::time_point deadline) {
  std::size_t off = 0;
  while (off < dst.size()) {
    const int n = SSL_read(ssl, dst.data() + off, static_cast<int>(dst.size() - off));
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    const int ssl_err = SSL_get_error(ssl, n);
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "TLS peer closed"});
    }
    if (const auto st = ssl_wait_io(fd, ssl_err, deadline); !st) {
      return st;
    }
  }
  return {};
}

[[nodiscard]] Result<std::vector<std::byte>> exchange_dot(const UpstreamEndpoint &endpoint,
                                                          std::span<const std::byte> query_wire,
                                                          std::uint16_t expected_id, int timeout_ms) {
  if (query_wire.size() > kMaxDnsMessageSize) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "DNS query exceeds 65535 bytes"});
  }
  auto addr_res = resolve_endpoint_addr(endpoint);
  if (!addr_res) {
    return std::unexpected(addr_res.error());
  }

  const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  auto fd_res = connect_tcp(*addr_res, deadline);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }
  const FdGuard guard(*fd_res);

  static constexpr std::array<unsigned char, 4> kAlpnDot = {3, 'd', 'o', 't'};
  auto tls_res = tls_connect(guard.fd, endpoint, kAlpnDot, deadline);
  if (!tls_res) {
    return std::unexpected(tls_res.error());
  }
  SSL *ssl = tls_res->second.get();

  std::vector<std::byte> frame(2 + query_wire.size());
  frame[0] = static_cast<std::byte>((query_wire.size() >> 8U) & 0xFFU);
  frame[1] = static_cast<std::byte>(query_wire.size() & 0xFFU);
  std::memcpy(frame.data() + 2, query_wire.data(), query_wire.size());

  if (const auto st = ssl_write_all(ssl, guard.fd, frame, deadline); !st) {
    return std::unexpected(st.error());
  }

  std::array<std::byte, 2> len_buf{};
  if (const auto st = ssl_read_exact(ssl, guard.fd, len_buf, deadline); !st) {
    return std::unexpected(st.error());
  }
  const std::size_t resp_len = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[0])) << 8U) |
                               static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[1]));
  if (resp_len < kDnsHeaderSize) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "truncated DoT DNS frame"});
  }

  std::vector<std::byte> resp(resp_len);
  if (const auto st = ssl_read_exact(ssl, guard.fd, resp, deadline); !st) {
    return std::unexpected(st.error());
  }
  SSL_shutdown(ssl);
  return validate_dns_response(std::move(resp), expected_id);
}

struct DohClientState {
  SSL *ssl{nullptr};
  std::span<const std::byte> query;
  std::size_t query_offset{0};
  std::int32_t stream_id{-1};
  int status_code{0};
  std::vector<std::byte> response_body;
  bool stream_closed{false};
  bool want_ssl_write{false};
};

nghttp2_ssize doh_send_cb(nghttp2_session * /*session*/, const std::uint8_t *data, std::size_t length, int /*flags*/,
                          void *user_data) {
  auto *st = static_cast<DohClientState *>(user_data);
  const int n = SSL_write(st->ssl, data, static_cast<int>(length));
  if (n > 0) {
    st->want_ssl_write = false;
    return n;
  }
  const int err = SSL_get_error(st->ssl, n);
  if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
    st->want_ssl_write = (err == SSL_ERROR_WANT_WRITE);
    return NGHTTP2_ERR_WOULDBLOCK;
  }
  return NGHTTP2_ERR_CALLBACK_FAILURE;
}

int doh_on_header_cb(nghttp2_session * /*session*/, const nghttp2_frame *frame, const std::uint8_t *name,
                     std::size_t namelen, const std::uint8_t *value, std::size_t valuelen, std::uint8_t /*flags*/,
                     void *user_data) {
  auto *st = static_cast<DohClientState *>(user_data);
  if (frame->hd.type == NGHTTP2_HEADERS && frame->hd.stream_id == st->stream_id) {
    const std::string_view key(reinterpret_cast<const char *>(name), namelen);
    const std::string_view val(reinterpret_cast<const char *>(value), valuelen);
    if (key == ":status" && val == "200") {
      st->status_code = 200;
    }
  }
  return 0;
}

int doh_on_data_cb(nghttp2_session * /*session*/, std::uint8_t /*flags*/, std::int32_t stream_id,
                   const std::uint8_t *data, std::size_t len, void *user_data) {
  auto *st = static_cast<DohClientState *>(user_data);
  if (stream_id == st->stream_id && len > 0) {
    if (len > kMaxDnsMessageSize || st->response_body.size() > kMaxDnsMessageSize - len) {
      st->response_body.clear();
      return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    const auto *ptr = reinterpret_cast<const std::byte *>(data);
    st->response_body.insert(st->response_body.end(), ptr, ptr + len);
  }
  return 0;
}

int doh_on_stream_close_cb(nghttp2_session * /*session*/, std::int32_t stream_id, std::uint32_t /*error_code*/,
                           void *user_data) {
  auto *st = static_cast<DohClientState *>(user_data);
  if (stream_id == st->stream_id) {
    st->stream_closed = true;
  }
  return 0;
}

nghttp2_ssize doh_body_read_cb(nghttp2_session * /*session*/, std::int32_t /*stream_id*/, std::uint8_t *buf,
                               std::size_t length, std::uint32_t *data_flags,
                               nghttp2_data_source *source, // NOLINT(misc-const-correctness)
                               void * /*user_data*/) {
  auto *st = static_cast<DohClientState *>(source->ptr);
  const std::size_t rem = st->query.size() - st->query_offset;
  const std::size_t to_copy = (rem < length) ? rem : length;
  if (to_copy > 0) {
    std::memcpy(buf, st->query.data() + st->query_offset, to_copy);
    st->query_offset += to_copy;
  }
  if (st->query_offset >= st->query.size()) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return static_cast<nghttp2_ssize>(to_copy);
}

nghttp2_nv make_h2_nv(std::string_view name, std::string_view value) noexcept {
  return nghttp2_nv{
      .name = const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(name.data())),
      .value = const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(value.data())),
      .namelen = name.size(),
      .valuelen = value.size(),
      .flags = NGHTTP2_NV_FLAG_NONE,
  };
}

[[nodiscard]] Result<std::vector<std::byte>> exchange_doh(const UpstreamEndpoint &endpoint,
                                                          std::span<const std::byte> query_wire,
                                                          std::uint16_t expected_id, int timeout_ms) {
  auto addr_res = resolve_endpoint_addr(endpoint);
  if (!addr_res) {
    return std::unexpected(addr_res.error());
  }

  const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  auto fd_res = connect_tcp(*addr_res, deadline);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }
  const FdGuard guard(*fd_res);

  static constexpr std::array<unsigned char, 3> kAlpnH2 = {2, 'h', '2'};
  auto tls_res = tls_connect(guard.fd, endpoint, kAlpnH2, deadline);
  if (!tls_res) {
    return std::unexpected(tls_res.error());
  }
  SSL *ssl = tls_res->second.get();

  nghttp2_session_callbacks *cbs = nullptr;
  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp2_session_callbacks_new failed"});
  }
  nghttp2_session_callbacks_set_send_callback2(cbs, &doh_send_cb);
  nghttp2_session_callbacks_set_on_header_callback(cbs, &doh_on_header_cb);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &doh_on_data_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &doh_on_stream_close_cb);

  DohClientState st;
  st.ssl = ssl;
  st.query = query_wire;
  nghttp2_session *raw_session = nullptr;
  const int new_rc = nghttp2_session_client_new(&raw_session, cbs, &st);
  nghttp2_session_callbacks_del(cbs);
  if (new_rc != 0 || raw_session == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp2_session_client_new failed"});
  }
  const Nghttp2SessionPtr session(raw_session);

  if (nghttp2_submit_settings(session.get(), NGHTTP2_FLAG_NONE, nullptr, 0) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp2_submit_settings failed"});
  }

  const std::string authority = endpoint.host.empty() ? std::string("localhost") : endpoint.host;
  const std::string path = endpoint.path.empty() ? std::string("/dns-query") : endpoint.path;
  const std::string content_len = std::to_string(query_wire.size());
  const std::array<nghttp2_nv, 7> hdrs = {
      make_h2_nv(":method", "POST"),
      make_h2_nv(":scheme", "https"),
      make_h2_nv(":authority", authority),
      make_h2_nv(":path", path),
      make_h2_nv("content-type", "application/dns-message"),
      make_h2_nv("accept", "application/dns-message"),
      make_h2_nv("content-length", content_len),
  };

  nghttp2_data_provider2 dp{};
  dp.source.ptr = &st;
  dp.read_callback = &doh_body_read_cb;

  st.stream_id = nghttp2_submit_request2(session.get(), nullptr, hdrs.data(), hdrs.size(), &dp, nullptr);
  if (st.stream_id < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp2_submit_request2 failed"});
  }

  std::array<std::uint8_t, 8192> io_buf{};
  while (!st.stream_closed) {
    if (nghttp2_session_want_write(session.get()) != 0) {
      const int send_rc = nghttp2_session_send(session.get());
      if (send_rc != 0) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp2_session_send failed"});
      }
    }

    if (SSL_pending(ssl) == 0) {
      const auto events = static_cast<std::int16_t>(
          POLLIN | ((st.want_ssl_write || nghttp2_session_want_write(session.get()) != 0) ? POLLOUT : 0));
      if (const auto pst = poll_fd(guard.fd, events, deadline); !pst) {
        return std::unexpected(pst.error());
      }
    }

    const int n = SSL_read(ssl, io_buf.data(), static_cast<int>(io_buf.size()));
    if (n > 0) {
      const nghttp2_ssize consumed =
          nghttp2_session_mem_recv2(session.get(), io_buf.data(), static_cast<std::size_t>(n));
      if (consumed < 0) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp2_session_mem_recv2 failed"});
      }
      continue;
    }
    const int ssl_err = SSL_get_error(ssl, n);
    if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
      st.want_ssl_write = (ssl_err == SSL_ERROR_WANT_WRITE);
      continue;
    }
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
      break;
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH TLS read failed"});
  }

  SSL_shutdown(ssl);
  if (st.status_code != 200) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH non-200 HTTP status"});
  }
  return validate_dns_response(std::move(st.response_body), expected_id);
}

constexpr std::array<TransportExchangeFn, kTransportProtoCount> kExchangeTable = {
    &exchange_udp, &exchange_tcp, &exchange_dot, &exchange_doh, &detail::exchange_doq, &detail::exchange_doh3,
};

} // namespace NXDROP_TU
} // namespace

void ensure_quic_crypto_init() noexcept {
  static std::once_flag init_once;
  std::call_once(init_once, [] {
    (void)std::signal(SIGPIPE, SIG_IGN);
    if (ngtcp2_crypto_ossl_init() == 0) {
      detail::register_quic_crypto_cleanup();
    }
  });
}

TransportExchangeFn transport_exchange_fn(TransportProto proto) noexcept {
  const auto idx = static_cast<std::size_t>(proto);
  if (idx >= NXDROP_TU::kExchangeTable.size()) {
    return nullptr;
  }
  return NXDROP_TU::kExchangeTable[idx];
}

Result<std::vector<std::byte>> exchange_dns(const UpstreamEndpoint &endpoint, std::span<const std::byte> query_wire,
                                            std::uint16_t expected_id, int timeout_ms,
                                            std::span<const SocketAddr> bootstrap_servers) {
  const TransportExchangeFn fn = transport_exchange_fn(endpoint.proto);
  if (fn == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::NotSupported, .sys_errno = 0, .message = "unsupported transport protocol"});
  }
  if (!endpoint.addr.valid() && !bootstrap_servers.empty()) {
    auto addr_res = resolve_endpoint_addr(endpoint, bootstrap_servers, timeout_ms);
    if (!addr_res) {
      return std::unexpected(addr_res.error());
    }
    UpstreamEndpoint resolved = endpoint;
    resolved.addr = *addr_res;
    return fn(resolved, query_wire, expected_id, timeout_ms);
  }
  return fn(endpoint, query_wire, expected_id, timeout_ms);
}

namespace detail {

std::optional<std::span<const unsigned char>> select_alpn_protocol(std::span<const unsigned char> offered_wire,
                                                                   std::string_view target) noexcept {
  if (target.empty()) {
    return std::nullopt;
  }
  std::size_t pos = 0;
  while (pos < offered_wire.size()) {
    const unsigned char len = offered_wire[pos];
    if (len == 0U || len > offered_wire.size() - pos - 1U) {
      break;
    }
    const std::string_view offered(reinterpret_cast<const char *>(offered_wire.data() + pos + 1U), len);
    if (offered == target) {
      return offered_wire.subspan(pos + 1U, len);
    }
    pos += 1U + len;
  }
  return std::nullopt;
}

Result<std::span<const std::byte>> extract_length_prefixed_dns_frame(std::span<const std::byte> frame_bytes,
                                                                     std::size_t max_msg_bytes) noexcept {
  if (frame_bytes.size() < 2U) {
    return std::unexpected(Error{.code = ErrorCode::WouldBlock, .sys_errno = 0, .message = "incomplete length prefix"});
  }
  const std::size_t msg_len = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(frame_bytes[0])) << 8U) |
                              static_cast<std::size_t>(std::to_integer<std::uint8_t>(frame_bytes[1]));
  if (msg_len == 0U || msg_len > max_msg_bytes) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid length-prefixed DNS frame size"});
  }
  if (frame_bytes.size() - 2U < msg_len) {
    return std::unexpected(Error{.code = ErrorCode::WouldBlock, .sys_errno = 0, .message = "incomplete DNS frame"});
  }
  return frame_bytes.subspan(2U, msg_len);
}

} // namespace detail

} // namespace nxdrop
