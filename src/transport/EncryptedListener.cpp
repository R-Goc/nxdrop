// SPDX-License-Identifier: BSD-3-Clause

#include <transport/EncryptedListener.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nghttp2/nghttp2.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <system_error>
#include <thread>
#include <transport/DnsTransport.hpp>
#include <transport/Ngtcp2Compat.hpp>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

using Clock = std::chrono::steady_clock;

constexpr std::size_t kMaxDnsMessageSize = 65535;
constexpr std::size_t kMaxDoqFrameSize = 2 + kMaxDnsMessageSize;
constexpr std::size_t kMaxQuicUdpPayload = 1452;
constexpr std::size_t kServerScidLen = 16;
constexpr std::uint32_t kDefaultMaxConnections = 128;
constexpr std::uint32_t kH2MaxConcurrentStreams = 16;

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
struct BioDeleter {
  void operator()(BIO *b) const noexcept { BIO_free(b); }
};
struct X509Deleter {
  void operator()(X509 *x) const noexcept { X509_free(x); }
};
struct EvpPkeyDeleter {
  void operator()(EVP_PKEY *k) const noexcept { EVP_PKEY_free(k); }
};
struct Nghttp2SessionDeleter {
  void operator()(nghttp2_session *s) const noexcept { nghttp2_session_del(s); }
};

using SslCtxPtr = std::unique_ptr<SSL_CTX, SslCtxDeleter>;
using SslPtr = std::unique_ptr<SSL, SslDeleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using Nghttp2SessionPtr = std::unique_ptr<nghttp2_session, Nghttp2SessionDeleter>;

[[nodiscard]] ngtcp2_tstamp quic_now_ns() noexcept {
  return static_cast<ngtcp2_tstamp>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

[[nodiscard]] int remaining_ms_until(Clock::time_point deadline) noexcept {
  const auto now = Clock::now();
  if (now >= deadline) {
    return 0;
  }
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
  return ms > 0 ? static_cast<int>(ms) : 1;
}

[[nodiscard]] Status poll_fd(int fd, std::int16_t events, Clock::time_point deadline,
                             const std::atomic<bool> &stop_requested) {
  while (!stop_requested.load(std::memory_order_relaxed)) {
    const int rem = remaining_ms_until(deadline);
    if (rem <= 0) {
      return std::unexpected(Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "I/O timeout"});
    }
    const int slice_ms = std::min(rem, 20);
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = events;
    const int rc = ::poll(&pfd, 1, slice_ms);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "poll failed"});
    }
    if (rc > 0) {
      return {};
    }
  }
  return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "listener stopping"});
}

[[nodiscard]] Result<int> create_tcp_listen_socket(const SocketAddr &bind_addr, bool reuse_port) {
  if (!bind_addr.valid()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid TCP bind address"});
  }
  const int fd = ::socket(bind_addr.family(), SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "socket(SOCK_STREAM) failed"});
  }
  const int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (reuse_port) {
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
  }
  if (::bind(fd, bind_addr.raw(), bind_addr.len) < 0) {
    const int err = errno;
    ::close(fd);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "TCP bind failed"});
  }
  if (::listen(fd, 64) < 0) {
    const int err = errno;
    ::close(fd);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "TCP listen failed"});
  }
  return fd;
}

int alpn_select_cb(SSL * /*ssl*/, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                   unsigned int inlen, void *arg) { // NOLINT(misc-const-correctness)
  const auto *target = static_cast<const std::string_view *>(arg);
  if (target == nullptr) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  const auto selected = detail::select_alpn_protocol(std::span<const unsigned char>(in, inlen), *target);
  if (!selected.has_value()) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  *out = selected->data();
  *outlen = static_cast<unsigned char>(selected->size());
  return SSL_TLSEXT_ERR_OK;
}

[[nodiscard]] const std::string_view *alpn_target_for(TransportProto proto) noexcept {
  static constexpr std::string_view kDot = "dot";
  static constexpr std::string_view kH2 = "h2";
  static constexpr std::string_view kDoq = "doq";
  static constexpr std::string_view kH3 = "h3";
  switch (proto) {
  case TransportProto::DoT:
    return &kDot;
  case TransportProto::DoH:
    return &kH2;
  case TransportProto::DoQ:
    return &kDoq;
  case TransportProto::DoH3:
    return &kH3;
  case TransportProto::Udp:
  case TransportProto::Tcp:
    return nullptr;
  }
  return nullptr;
}

[[nodiscard]] Result<SslCtxPtr> build_server_ssl_ctx(const TlsCredentials &creds, TransportProto proto) {
  if (!creds.configured()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "TLS credentials required"});
  }
  SslCtxPtr ctx(SSL_CTX_new(TLS_server_method()));
  if (!ctx) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_CTX_new failed"});
  }

  const bool is_quic = (proto == TransportProto::DoQ || proto == TransportProto::DoH3);
  SSL_CTX_set_min_proto_version(ctx.get(), is_quic ? TLS1_3_VERSION : TLS1_2_VERSION);
  if (is_quic) {
    SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION);
  }

  if (creds.has_memory_pem()) {
    const BioPtr cert_bio(BIO_new_mem_buf(creds.cert_pem_data.data(), static_cast<int>(creds.cert_pem_data.size())));
    const BioPtr key_bio(BIO_new_mem_buf(creds.key_pem_data.data(), static_cast<int>(creds.key_pem_data.size())));
    if (!cert_bio || !key_bio) {
      return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "BIO_new_mem_buf failed"});
    }
    const X509Ptr cert(PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr));
    const EvpPkeyPtr pkey(PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr));
    if (!cert || !pkey) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "failed to parse PEM cert or key"});
    }
    if (SSL_CTX_use_certificate(ctx.get(), cert.get()) != 1 || SSL_CTX_use_PrivateKey(ctx.get(), pkey.get()) != 1) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "failed to install PEM cert or key"});
    }
  } else {
    if (SSL_CTX_use_certificate_chain_file(ctx.get(), creds.cert_pem_file.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx.get(), creds.key_pem_file.c_str(), SSL_FILETYPE_PEM) != 1) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "failed to load TLS cert/key files"});
    }
  }

  if (SSL_CTX_check_private_key(ctx.get()) != 1) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "TLS private key does not match cert"});
  }

  if (const std::string_view *alpn = alpn_target_for(proto); alpn != nullptr) {
    SSL_CTX_set_alpn_select_cb(ctx.get(), &alpn_select_cb, const_cast<std::string_view *>(alpn));
  }
  return ctx;
}

[[nodiscard]] Status tcp_read_exact(int fd, std::span<std::byte> dst, Clock::time_point deadline,
                                    const std::atomic<bool> &stop_requested) {
  std::size_t off = 0;
  while (off < dst.size()) {
    const ssize_t n = ::recv(fd, dst.data() + off, dst.size() - off, 0);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "peer closed"});
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      if (const auto st = poll_fd(fd, POLLIN, deadline, stop_requested); !st) {
        return st;
      }
      continue;
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "TCP recv failed"});
  }
  return {};
}

[[nodiscard]] Status tcp_write_all(int fd, std::span<const std::byte> data, Clock::time_point deadline,
                                   const std::atomic<bool> &stop_requested) {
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
      if (const auto st = poll_fd(fd, POLLOUT, deadline, stop_requested); !st) {
        return st;
      }
      continue;
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "TCP send failed"});
  }
  return {};
}

[[nodiscard]] Status ssl_wait_io(int fd, int ssl_err, Clock::time_point deadline,
                                 const std::atomic<bool> &stop_requested) {
  if (ssl_err == SSL_ERROR_WANT_READ) {
    return poll_fd(fd, POLLIN, deadline, stop_requested);
  }
  if (ssl_err == SSL_ERROR_WANT_WRITE) {
    return poll_fd(fd, POLLOUT, deadline, stop_requested);
  }
  return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "TLS error"});
}

[[nodiscard]] Status ssl_accept_loop(SSL *ssl, int fd, Clock::time_point deadline,
                                     const std::atomic<bool> &stop_requested) {
  while (true) {
    const int rc = SSL_accept(ssl);
    if (rc == 1) {
      return {};
    }
    const int err = SSL_get_error(ssl, rc);
    if (const auto st = ssl_wait_io(fd, err, deadline, stop_requested); !st) {
      return st;
    }
  }
}

[[nodiscard]] Status ssl_read_exact(SSL *ssl, int fd, std::span<std::byte> dst, Clock::time_point deadline,
                                    const std::atomic<bool> &stop_requested) {
  std::size_t off = 0;
  while (off < dst.size()) {
    const int n = SSL_read(ssl, dst.data() + off, static_cast<int>(dst.size() - off));
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    const int err = SSL_get_error(ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) {
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "TLS peer closed"});
    }
    if (const auto st = ssl_wait_io(fd, err, deadline, stop_requested); !st) {
      return st;
    }
  }
  return {};
}

[[nodiscard]] Status ssl_write_all(SSL *ssl, int fd, std::span<const std::byte> data, Clock::time_point deadline,
                                   const std::atomic<bool> &stop_requested) {
  std::size_t off = 0;
  while (off < data.size()) {
    const int n = SSL_write(ssl, data.data() + off, static_cast<int>(data.size() - off));
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    const int err = SSL_get_error(ssl, n);
    if (const auto st = ssl_wait_io(fd, err, deadline, stop_requested); !st) {
      return st;
    }
  }
  return {};
}

void handle_tcp_client(int client_fd, const SocketAddr &peer, DnsQueryHandlerFn handler, void *handler_ctx,
                       int timeout_ms, const std::atomic<bool> &stop_requested) {
  std::vector<std::byte> resp_buf(kMaxDnsMessageSize);
  while (!stop_requested.load(std::memory_order_relaxed)) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    std::array<std::byte, 2> len_buf{};
    if (!tcp_read_exact(client_fd, len_buf, deadline, stop_requested)) {
      return;
    }
    const std::size_t qlen = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[0])) << 8U) |
                             static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[1]));
    if (qlen == 0 || qlen > kMaxDnsMessageSize) {
      return;
    }
    std::vector<std::byte> query(qlen);
    if (!tcp_read_exact(client_fd, query, deadline, stop_requested)) {
      return;
    }

    const auto resp_res = handler(handler_ctx, query, peer, resp_buf);
    if (!resp_res || *resp_res == 0 || *resp_res > kMaxDnsMessageSize) {
      return;
    }

    std::vector<std::byte> frame(2 + *resp_res);
    frame[0] = static_cast<std::byte>((*resp_res >> 8U) & 0xFFU);
    frame[1] = static_cast<std::byte>(*resp_res & 0xFFU);
    std::memcpy(frame.data() + 2, resp_buf.data(), *resp_res);
    if (!tcp_write_all(client_fd, frame, deadline, stop_requested)) {
      return;
    }
  }
}

void handle_dot_client(int client_fd, const SocketAddr &peer, SSL_CTX *ssl_ctx, DnsQueryHandlerFn handler,
                       void *handler_ctx, int timeout_ms, const std::atomic<bool> &stop_requested) {
  const auto hs_deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  const SslPtr ssl(SSL_new(ssl_ctx));
  if (!ssl || SSL_set_fd(ssl.get(), client_fd) != 1) {
    return;
  }
  if (!ssl_accept_loop(ssl.get(), client_fd, hs_deadline, stop_requested)) {
    return;
  }

  std::vector<std::byte> resp_buf(kMaxDnsMessageSize);
  while (!stop_requested.load(std::memory_order_relaxed)) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    std::array<std::byte, 2> len_buf{};
    if (!ssl_read_exact(ssl.get(), client_fd, len_buf, deadline, stop_requested)) {
      break;
    }
    const std::size_t qlen = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[0])) << 8U) |
                             static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[1]));
    if (qlen == 0 || qlen > kMaxDnsMessageSize) {
      break;
    }
    std::vector<std::byte> query(qlen);
    if (!ssl_read_exact(ssl.get(), client_fd, query, deadline, stop_requested)) {
      break;
    }

    const auto resp_res = handler(handler_ctx, query, peer, resp_buf);
    if (!resp_res || *resp_res == 0 || *resp_res > kMaxDnsMessageSize) {
      break;
    }

    std::vector<std::byte> frame(2 + *resp_res);
    frame[0] = static_cast<std::byte>((*resp_res >> 8U) & 0xFFU);
    frame[1] = static_cast<std::byte>(*resp_res & 0xFFU);
    std::memcpy(frame.data() + 2, resp_buf.data(), *resp_res);
    if (!ssl_write_all(ssl.get(), client_fd, frame, deadline, stop_requested)) {
      break;
    }
  }
  SSL_shutdown(ssl.get());
}

// --- DoH (HTTP/2) server connection ---

struct DohServerStream {
  std::vector<std::byte> req_body;
  std::vector<std::byte> resp_body;
  std::size_t resp_offset{0};
};

struct DohServerState {
  SSL *ssl{nullptr};
  SocketAddr peer{};
  DnsQueryHandlerFn handler{nullptr};
  void *handler_ctx{nullptr};
  std::unordered_map<std::int32_t, std::unique_ptr<DohServerStream>> streams;
  std::vector<std::byte> resp_buf;
  bool responded{false};
  bool want_ssl_write{false};
};

nghttp2_nv make_h2_nv(std::string_view name, std::string_view value) noexcept {
  return nghttp2_nv{
      .name = const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(name.data())),
      .value = const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(value.data())),
      .namelen = name.size(),
      .valuelen = value.size(),
      .flags = NGHTTP2_NV_FLAG_NONE,
  };
}

nghttp2_ssize doh_srv_send_cb(nghttp2_session * /*session*/, const std::uint8_t *data, std::size_t length,
                              int /*flags*/, void *user_data) {
  auto *st = static_cast<DohServerState *>(user_data);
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

int doh_srv_data_cb(nghttp2_session *session, std::uint8_t /*flags*/, std::int32_t stream_id, const std::uint8_t *data,
                    std::size_t len, void *user_data) {
  auto *st = static_cast<DohServerState *>(user_data);
  auto &stream = st->streams[stream_id];
  if (!stream) {
    stream = std::make_unique<DohServerStream>();
  }
  if (len > 0) {
    if (len > kMaxDnsMessageSize || stream->req_body.size() > kMaxDnsMessageSize - len) {
      stream->req_body.clear();
      (void)nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id, NGHTTP2_REFUSED_STREAM);
      return 0;
    }
    const auto *ptr = reinterpret_cast<const std::byte *>(data);
    stream->req_body.insert(stream->req_body.end(), ptr, ptr + len);
  }
  return 0;
}

nghttp2_ssize doh_srv_body_read_cb(nghttp2_session * /*session*/, std::int32_t /*stream_id*/, std::uint8_t *buf,
                                   std::size_t length, std::uint32_t *data_flags,
                                   nghttp2_data_source *source, // NOLINT(misc-const-correctness)
                                   void * /*user_data*/) {
  auto *stream = static_cast<DohServerStream *>(source->ptr);
  const std::size_t rem = stream->resp_body.size() - stream->resp_offset;
  const std::size_t to_copy = (rem < length) ? rem : length;
  if (to_copy > 0) {
    std::memcpy(buf, stream->resp_body.data() + stream->resp_offset, to_copy);
    stream->resp_offset += to_copy;
  }
  if (stream->resp_offset >= stream->resp_body.size()) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return static_cast<nghttp2_ssize>(to_copy);
}

int doh_srv_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
  auto *st = static_cast<DohServerState *>(user_data);
  if ((frame->hd.type != NGHTTP2_DATA && frame->hd.type != NGHTTP2_HEADERS) ||
      (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) == 0U) {
    return 0;
  }
  const auto it = st->streams.find(frame->hd.stream_id);
  if (it == st->streams.end() || it->second->req_body.empty()) {
    return 0;
  }
  DohServerStream *stream = it->second.get();
  if (st->resp_buf.size() < kMaxDnsMessageSize) {
    st->resp_buf.resize(kMaxDnsMessageSize);
  }
  const auto res = st->handler(st->handler_ctx, stream->req_body, st->peer, st->resp_buf);
  if (!res || *res == 0 || *res > kMaxDnsMessageSize) {
    const std::array<nghttp2_nv, 1> err_hdrs = {make_h2_nv(":status", "400")};
    (void)nghttp2_submit_response2(session, frame->hd.stream_id, err_hdrs.data(), err_hdrs.size(), nullptr);
    st->responded = true;
    return 0;
  }

  stream->resp_body.assign(st->resp_buf.begin(), st->resp_buf.begin() + static_cast<std::ptrdiff_t>(*res));
  stream->resp_offset = 0;

  const std::string content_len = std::to_string(stream->resp_body.size());
  const std::array<nghttp2_nv, 3> hdrs = {
      make_h2_nv(":status", "200"),
      make_h2_nv("content-type", "application/dns-message"),
      make_h2_nv("content-length", content_len),
  };
  nghttp2_data_provider2 dp{};
  dp.source.ptr = stream;
  dp.read_callback = &doh_srv_body_read_cb;
  (void)nghttp2_submit_response2(session, frame->hd.stream_id, hdrs.data(), hdrs.size(), &dp);
  st->responded = true;
  return 0;
}

int doh_srv_stream_close_cb(nghttp2_session * /*session*/, std::int32_t stream_id, std::uint32_t /*error_code*/,
                            void *user_data) {
  auto *st = static_cast<DohServerState *>(user_data);
  st->streams.erase(stream_id);
  return 0;
}

[[nodiscard]] bool flush_h2_server_writes(nghttp2_session *session, SSL *ssl, std::vector<std::uint8_t> &tx_buf,
                                          bool &want_ssl_write) {
  while (nghttp2_session_want_write(session) != 0) {
    const std::uint8_t *chunk = nullptr;
    const nghttp2_ssize len = nghttp2_session_mem_send2(session, &chunk);
    if (len < 0) {
      return false;
    }
    if (len == 0) {
      break;
    }
    tx_buf.insert(tx_buf.end(), chunk, chunk + len);
  }
  while (!tx_buf.empty()) {
    const int n = SSL_write(ssl, tx_buf.data(), static_cast<int>(tx_buf.size()));
    if (n > 0) {
      want_ssl_write = false;
      tx_buf.erase(tx_buf.begin(), tx_buf.begin() + n);
      continue;
    }
    const int err = SSL_get_error(ssl, n);
    if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
      want_ssl_write = (err == SSL_ERROR_WANT_WRITE);
      return true;
    }
    return false;
  }
  return true;
}

void handle_doh_client(int client_fd, const SocketAddr &peer, SSL_CTX *ssl_ctx, DnsQueryHandlerFn handler,
                       void *handler_ctx, int timeout_ms, const std::atomic<bool> &stop_requested) {
  auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  const SslPtr ssl(SSL_new(ssl_ctx));
  if (!ssl || SSL_set_fd(ssl.get(), client_fd) != 1) {
    return;
  }
  if (!ssl_accept_loop(ssl.get(), client_fd, deadline, stop_requested)) {
    return;
  }

  nghttp2_session_callbacks *cbs = nullptr;
  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return;
  }
  nghttp2_session_callbacks_set_send_callback2(cbs, &doh_srv_send_cb);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &doh_srv_data_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &doh_srv_frame_recv_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &doh_srv_stream_close_cb);

  DohServerState st;
  st.ssl = ssl.get();
  st.peer = peer;
  st.handler = handler;
  st.handler_ctx = handler_ctx;
  nghttp2_session *raw_session = nullptr;
  const int rc = nghttp2_session_server_new(&raw_session, cbs, &st);
  nghttp2_session_callbacks_del(cbs);
  if (rc != 0 || raw_session == nullptr) {
    return;
  }
  const Nghttp2SessionPtr session(raw_session);

  const std::array<nghttp2_settings_entry, 1> h2_settings = {{
      {.settings_id = NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = kH2MaxConcurrentStreams},
  }};
  (void)nghttp2_submit_settings(session.get(), NGHTTP2_FLAG_NONE, h2_settings.data(), h2_settings.size());

  std::array<std::uint8_t, 8192> io_buf{};
  std::vector<std::uint8_t> tx_buf;
  tx_buf.reserve(4096);
  while (!stop_requested.load(std::memory_order_relaxed)) {
    if (!tx_buf.empty() || nghttp2_session_want_write(session.get()) != 0) {
      if (!flush_h2_server_writes(session.get(), ssl.get(), tx_buf, st.want_ssl_write)) {
        break;
      }
      deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    }
    if (tx_buf.empty() && nghttp2_session_want_read(session.get()) == 0 &&
        nghttp2_session_want_write(session.get()) == 0) {
      break;
    }
    if (SSL_pending(ssl.get()) == 0) {
      const auto events = static_cast<std::int16_t>(
          POLLIN |
          ((st.want_ssl_write || !tx_buf.empty() || nghttp2_session_want_write(session.get()) != 0) ? POLLOUT : 0));
      if (!poll_fd(client_fd, events, deadline, stop_requested)) {
        break;
      }
    }
    const int n = SSL_read(ssl.get(), io_buf.data(), static_cast<int>(io_buf.size()));
    if (n > 0) {
      deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
      if (nghttp2_session_mem_recv2(session.get(), io_buf.data(), static_cast<std::size_t>(n)) < 0) {
        break;
      }
      continue;
    }
    const int err = SSL_get_error(ssl.get(), n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
      st.want_ssl_write = (err == SSL_ERROR_WANT_WRITE);
      continue;
    }
    break;
  }
  SSL_shutdown(ssl.get());
  (void)::shutdown(client_fd, SHUT_WR);
  pollfd drain_pfd{};
  drain_pfd.fd = client_fd;
  drain_pfd.events = POLLIN;
  if (::poll(&drain_pfd, 1, 20) > 0) {
    (void)SSL_read(ssl.get(), io_buf.data(), static_cast<int>(io_buf.size()));
  }
}

// --- QUIC (DoQ & DoH3) server session ---

struct QuicStreamBuf {
  std::vector<std::byte> rx;
  std::vector<std::byte> tx;
  std::size_t tx_offset{0};
  bool handled{false};
};

struct QuicServerSession {
  TransportProto proto{TransportProto::DoQ};
  int udp_fd{-1};
  SocketAddr local_addr{};
  SocketAddr remote_addr{};
  DnsQueryHandlerFn handler{nullptr};
  void *handler_ctx{nullptr};
  SSL *ssl{nullptr};
  ngtcp2_crypto_ossl_ctx *ossl_ctx{nullptr};
  ngtcp2_conn *conn{nullptr};
  nghttp3_conn *h3_conn{nullptr};
  ngtcp2_crypto_conn_ref conn_ref{};
  std::string scid_key;
  std::string orig_dcid_key;
  std::unordered_map<std::int64_t, std::unique_ptr<QuicStreamBuf>> streams;
  std::vector<std::byte> resp_buf;
  bool h3_ready{false};
  bool closed{false};

  QuicServerSession() = default;
  ~QuicServerSession() {
    if (h3_conn != nullptr) {
      nghttp3_conn_del(h3_conn);
    }
    if (conn != nullptr) {
      ngtcp2_conn_del(conn);
    }
    if (ssl != nullptr) {
      SSL_set_app_data(ssl, nullptr);
    }
    if (ossl_ctx != nullptr) {
      ngtcp2_crypto_ossl_ctx_del(ossl_ctx);
    }
    if (ssl != nullptr) {
      SSL_free(ssl);
    }
  }
  QuicServerSession(const QuicServerSession &) = delete;
  QuicServerSession &operator=(const QuicServerSession &) = delete;
  QuicServerSession(QuicServerSession &&) = delete;
  QuicServerSession &operator=(QuicServerSession &&) = delete;
};

// NOLINTNEXTLINE(misc-const-correctness)
ngtcp2_conn *srv_get_conn_from_ref(ngtcp2_crypto_conn_ref *ref) {
  const auto *sess = static_cast<QuicServerSession *>(ref->user_data);
  return sess->conn;
}

void srv_quic_rand_cb(std::uint8_t *dest, std::size_t destlen, const ngtcp2_rand_ctx * /*rand_ctx*/) {
  (void)RAND_bytes(dest, static_cast<int>(destlen));
}

int srv_quic_get_new_cid_cb(ngtcp2_conn * /*conn*/, ngtcp2_cid *cid, std::uint8_t *token, std::size_t cidlen,
                            void * /*user_data*/) {
  if (RAND_bytes(cid->data, static_cast<int>(cidlen)) != 1) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  cid->datalen = cidlen;
  if (RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

nghttp3_nv make_h3_nv(std::string_view name, std::string_view value) noexcept {
  return nghttp3_nv{
      .name = const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(name.data())),
      .value = const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(value.data())),
      .namelen = name.size(),
      .valuelen = value.size(),
      .flags = NGHTTP3_NV_FLAG_NONE,
  };
}

int srv_h3_recv_data_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, const std::uint8_t *data, std::size_t datalen,
                        void *user_data, void * /*stream_user_data*/) {
  auto *sess = static_cast<QuicServerSession *>(user_data);
  auto &sb = sess->streams[stream_id];
  if (!sb) {
    sb = std::make_unique<QuicStreamBuf>();
  }
  if (datalen > 0) {
    if (datalen > kMaxDnsMessageSize || sb->rx.size() > kMaxDnsMessageSize - datalen) {
      sb->rx.clear();
      if (sess->conn != nullptr) {
        (void)ngtcp2_conn_shutdown_stream(sess->conn, 0, stream_id, 0);
      }
      return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    const auto *ptr = reinterpret_cast<const std::byte *>(data);
    sb->rx.insert(sb->rx.end(), ptr, ptr + datalen);
    if (sess->conn != nullptr) {
      ngtcp2_conn_extend_max_stream_offset(sess->conn, stream_id, datalen);
      ngtcp2_conn_extend_max_offset(sess->conn, datalen);
    }
  }
  return 0;
}

int srv_h3_deferred_consume_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, std::size_t consumed, void *user_data,
                               void * /*stream_user_data*/) {
  const auto *sess = static_cast<QuicServerSession *>(user_data);
  ngtcp2_conn_extend_max_stream_offset(sess->conn, stream_id, consumed);
  ngtcp2_conn_extend_max_offset(sess->conn, consumed);
  return 0;
}

nghttp3_ssize srv_h3_read_body_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, nghttp3_vec *vec, std::size_t veccnt,
                                  std::uint32_t *pflags, void *user_data, void * /*stream_user_data*/) {
  auto *sess = static_cast<QuicServerSession *>(user_data);
  const auto it = sess->streams.find(stream_id);
  if (it == sess->streams.end() || veccnt == 0) {
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 0;
  }
  QuicStreamBuf *sb = it->second.get();
  const std::size_t rem = sb->tx.size() - sb->tx_offset;
  if (rem > 0) {
    vec[0].base = reinterpret_cast<std::uint8_t *>(sb->tx.data() + sb->tx_offset);
    vec[0].len = rem;
    sb->tx_offset = sb->tx.size();
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
  }
  *pflags |= NGHTTP3_DATA_FLAG_EOF;
  return 0;
}

int srv_h3_end_stream_cb(nghttp3_conn *conn, std::int64_t stream_id, void *user_data, void * /*stream_user_data*/) {
  auto *sess = static_cast<QuicServerSession *>(user_data);
  const auto it = sess->streams.find(stream_id);
  if (it == sess->streams.end() || it->second->handled || it->second->rx.empty()) {
    return 0;
  }
  QuicStreamBuf *sb = it->second.get();
  sb->handled = true;

  if (sess->resp_buf.size() < kMaxDnsMessageSize) {
    sess->resp_buf.resize(kMaxDnsMessageSize);
  }
  const auto res = sess->handler(sess->handler_ctx, sb->rx, sess->remote_addr, sess->resp_buf);
  if (!res || *res == 0 || *res > kMaxDnsMessageSize) {
    const std::array<nghttp3_nv, 1> err_hdrs = {make_h3_nv(":status", "400")};
    (void)nghttp3_conn_submit_response(conn, stream_id, err_hdrs.data(), err_hdrs.size(), nullptr);
    return 0;
  }

  sb->tx.assign(sess->resp_buf.begin(), sess->resp_buf.begin() + static_cast<std::ptrdiff_t>(*res));
  sb->tx_offset = 0;

  const std::string content_len = std::to_string(sb->tx.size());
  const std::array<nghttp3_nv, 3> hdrs = {
      make_h3_nv(":status", "200"),
      make_h3_nv("content-type", "application/dns-message"),
      make_h3_nv("content-length", content_len),
  };
  nghttp3_data_reader dr{};
  dr.read_data = &srv_h3_read_body_cb;
  (void)nghttp3_conn_submit_response(conn, stream_id, hdrs.data(), hdrs.size(), &dr);
  return 0;
}

bool setup_server_h3(QuicServerSession &sess) {
  if (sess.h3_ready) {
    return true;
  }
  nghttp3_callbacks h3_cbs{};
  h3_cbs.recv_data = &srv_h3_recv_data_cb;
  h3_cbs.deferred_consume = &srv_h3_deferred_consume_cb;
  h3_cbs.end_stream = &srv_h3_end_stream_cb;

  nghttp3_settings h3_settings{};
  nghttp3_settings_default(&h3_settings);

  if (nghttp3_conn_server_new(&sess.h3_conn, &h3_cbs, &h3_settings, nullptr, &sess) != 0) {
    return false;
  }

  std::int64_t ctrl_sid = -1;
  std::int64_t qenc_sid = -1;
  std::int64_t qdec_sid = -1;
  if (ngtcp2_conn_open_uni_stream(sess.conn, &ctrl_sid, nullptr) != 0 ||
      ngtcp2_conn_open_uni_stream(sess.conn, &qenc_sid, nullptr) != 0 ||
      ngtcp2_conn_open_uni_stream(sess.conn, &qdec_sid, nullptr) != 0) {
    return false;
  }
  if (nghttp3_conn_bind_control_stream(sess.h3_conn, ctrl_sid) != 0 ||
      nghttp3_conn_bind_qpack_streams(sess.h3_conn, qenc_sid, qdec_sid) != 0) {
    return false;
  }
  sess.h3_ready = true;
  return true;
}

int srv_quic_handshake_completed_cb(ngtcp2_conn * /*conn*/, void *user_data) {
  auto *sess = static_cast<QuicServerSession *>(user_data);
  if (sess->proto == TransportProto::DoH3 && !setup_server_h3(*sess)) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

int srv_quic_recv_stream_data_cb(ngtcp2_conn *conn, std::uint32_t flags, std::int64_t stream_id,
                                 std::uint64_t /*offset*/, const std::uint8_t *data, std::size_t datalen,
                                 void *user_data, void * /*stream_user_data*/) {
  auto *sess = static_cast<QuicServerSession *>(user_data);
  if (sess->proto == TransportProto::DoH3) {
    if (!sess->h3_ready && !setup_server_h3(*sess)) {
      return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    const int fin = ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0U) ? 1 : 0;
    const nghttp3_ssize nconsumed =
        detail::h3_conn_read_stream(sess->h3_conn, stream_id, data, datalen, fin, quic_now_ns());
    if (nconsumed < 0) {
      return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, static_cast<std::size_t>(nconsumed));
    ngtcp2_conn_extend_max_offset(conn, static_cast<std::size_t>(nconsumed));
    return 0;
  }

  // DoQ: 2-byte big-endian length prefix + DNS message on bidi stream.
  auto &sb = sess->streams[stream_id];
  if (!sb) {
    sb = std::make_unique<QuicStreamBuf>();
  }
  if (datalen > 0) {
    if (sb->handled || datalen > kMaxDoqFrameSize || sb->rx.size() > kMaxDoqFrameSize - datalen) {
      sb->rx.clear();
      (void)ngtcp2_conn_shutdown_stream(conn, 0, stream_id, 0);
      return 0;
    }
    const auto *ptr = reinterpret_cast<const std::byte *>(data);
    sb->rx.insert(sb->rx.end(), ptr, ptr + datalen);
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(conn, datalen);
  }
  if (!sb->handled && sb->rx.size() >= 2) {
    const auto frame = detail::extract_length_prefixed_dns_frame(sb->rx, kMaxDnsMessageSize);
    if (!frame && frame.error().code == ErrorCode::InvalidArgument) {
      sb->rx.clear();
      sb->handled = true;
      (void)ngtcp2_conn_shutdown_stream(conn, 0, stream_id, 0);
      return 0;
    }
    if (frame.has_value()) {
      sb->handled = true;
      if (sess->resp_buf.size() < kMaxDnsMessageSize) {
        sess->resp_buf.resize(kMaxDnsMessageSize);
      }
      if (const auto res = sess->handler(sess->handler_ctx, *frame, sess->remote_addr, sess->resp_buf);
          res && *res > 0 && *res <= kMaxDnsMessageSize) {
        sb->tx.resize(2 + *res);
        sb->tx[0] = static_cast<std::byte>((*res >> 8U) & 0xFFU);
        sb->tx[1] = static_cast<std::byte>(*res & 0xFFU);
        std::memcpy(sb->tx.data() + 2, sess->resp_buf.data(), *res);
        sb->tx_offset = 0;
      }
    }
  }
  return 0;
}

int srv_quic_acked_stream_data_cb(ngtcp2_conn * /*conn*/, std::int64_t stream_id, std::uint64_t /*offset*/,
                                  std::uint64_t datalen, void *user_data, void * /*stream_user_data*/) {
  const auto *sess = static_cast<QuicServerSession *>(user_data);
  if (sess->h3_conn != nullptr && nghttp3_conn_add_ack_offset(sess->h3_conn, stream_id, datalen) != 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

int srv_quic_extend_max_stream_data_cb(ngtcp2_conn * /*conn*/, std::int64_t stream_id, std::uint64_t /*max_data*/,
                                       void *user_data, void * /*stream_user_data*/) {
  const auto *sess = static_cast<QuicServerSession *>(user_data);
  if (sess->h3_conn != nullptr && nghttp3_conn_unblock_stream(sess->h3_conn, stream_id) != 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

int srv_quic_stream_close_cb(ngtcp2_conn *conn, std::uint32_t /*flags*/, std::int64_t stream_id,
                             std::uint64_t app_error_code, void *user_data, void * /*stream_user_data*/) {
  auto *sess = static_cast<QuicServerSession *>(user_data);
  if (sess->h3_conn != nullptr) {
    (void)nghttp3_conn_close_stream(sess->h3_conn, stream_id, app_error_code);
  }
  sess->streams.erase(stream_id);
  if (ngtcp2_is_bidi_stream(stream_id) != 0 && ngtcp2_conn_is_local_stream(conn, stream_id) == 0) {
    ngtcp2_conn_extend_max_streams_bidi(conn, 1);
  }
  return 0;
}

struct PendingQuicWrite {
  std::int64_t sid{-1};
  std::uint32_t wflags{NGTCP2_WRITE_STREAM_FLAG_NONE};
  std::array<nghttp3_vec, 8> h3_vec{};
  ngtcp2_vec doq_vec{};
  const ngtcp2_vec *datav{nullptr};
  std::size_t datavcnt{0};
  QuicStreamBuf *doq_sb{nullptr};
};

[[nodiscard]] bool prepare_quic_server_write(QuicServerSession &sess, PendingQuicWrite &out) {
  if (sess.proto == TransportProto::DoH3 && sess.h3_conn != nullptr) {
    int fin = 0;
    const nghttp3_ssize sveccnt =
        nghttp3_conn_writev_stream(sess.h3_conn, &out.sid, &fin, out.h3_vec.data(), out.h3_vec.size());
    if (sveccnt < 0) {
      return false;
    }
    if (fin != 0) {
      out.wflags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
    }
    if (out.sid >= 0) {
      out.wflags |= NGTCP2_WRITE_STREAM_FLAG_MORE;
      out.datav = reinterpret_cast<const ngtcp2_vec *>(out.h3_vec.data());
      out.datavcnt = static_cast<std::size_t>(sveccnt);
    }
    return true;
  }
  if (sess.proto == TransportProto::DoQ) {
    for (auto &[stream_id, sb] : sess.streams) {
      if (sb && sb->handled && sb->tx_offset < sb->tx.size()) {
        out.sid = stream_id;
        out.doq_sb = sb.get();
        out.doq_vec.base = reinterpret_cast<std::uint8_t *>(sb->tx.data() + sb->tx_offset);
        out.doq_vec.len = sb->tx.size() - sb->tx_offset;
        out.datav = &out.doq_vec;
        out.datavcnt = 1;
        out.wflags = NGTCP2_WRITE_STREAM_FLAG_FIN;
        break;
      }
    }
  }
  return true;
}

void record_quic_server_written(const QuicServerSession &sess, const PendingQuicWrite &pw, ngtcp2_ssize wdatalen) {
  if (sess.proto == TransportProto::DoH3 && pw.sid >= 0 && sess.h3_conn != nullptr && wdatalen >= 0) {
    (void)nghttp3_conn_add_write_offset(sess.h3_conn, pw.sid, static_cast<std::size_t>(wdatalen));
  } else if (pw.doq_sb != nullptr && wdatalen > 0) {
    pw.doq_sb->tx_offset += static_cast<std::size_t>(wdatalen);
  }
}

void flush_quic_server_session(QuicServerSession &sess) {
  std::array<std::uint8_t, kMaxQuicUdpPayload> pkt{};
  ngtcp2_path_storage ps{};
  ngtcp2_pkt_info pi{};
  const ngtcp2_tstamp ts = quic_now_ns();

  while (!sess.closed) {
    ngtcp2_path_storage_zero(&ps);
    PendingQuicWrite pw{};
    if (!prepare_quic_server_write(sess, pw)) {
      sess.closed = true;
      break;
    }

    ngtcp2_ssize wdatalen = 0;
    const ngtcp2_ssize n = ngtcp2_conn_writev_stream(sess.conn, &ps.path, &pi, pkt.data(), pkt.size(), &wdatalen,
                                                     pw.wflags, pw.sid, pw.datav, pw.datavcnt, ts);
    if (n < 0) {
      if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
        if (ngtcp2_conn_get_max_data_left(sess.conn) == 0) {
          break;
        }
        if (pw.sid >= 0 && sess.h3_conn != nullptr) {
          nghttp3_conn_block_stream(sess.h3_conn, pw.sid);
          continue;
        }
        break;
      }
      if (n == NGTCP2_ERR_WRITE_MORE) {
        record_quic_server_written(sess, pw, wdatalen);
        continue;
      }
      sess.closed = true;
      break;
    }

    record_quic_server_written(sess, pw, wdatalen);
    if (n == 0) {
      break;
    }
    (void)::sendto(sess.udp_fd, pkt.data(), static_cast<std::size_t>(n), MSG_NOSIGNAL, sess.remote_addr.raw(),
                   sess.remote_addr.len);
  }
}

[[nodiscard]] std::unique_ptr<QuicServerSession>
accept_quic_session(TransportProto proto, int udp_fd, const SocketAddr &local_addr, const SocketAddr &remote_addr,
                    SSL_CTX *ssl_ctx, DnsQueryHandlerFn handler, void *handler_ctx, const ngtcp2_version_cid &vc) {
  auto sess = std::make_unique<QuicServerSession>();
  sess->proto = proto;
  sess->udp_fd = udp_fd;
  sess->local_addr = local_addr;
  sess->remote_addr = remote_addr;
  sess->handler = handler;
  sess->handler_ctx = handler_ctx;

  sess->ssl = SSL_new(ssl_ctx);
  if (sess->ssl == nullptr) {
    return nullptr;
  }
  SSL_set_accept_state(sess->ssl);

  sess->conn_ref.get_conn = &srv_get_conn_from_ref;
  sess->conn_ref.user_data = sess.get();
  SSL_set_app_data(sess->ssl, &sess->conn_ref);

  if (ngtcp2_crypto_ossl_configure_server_session(sess->ssl) != 0 ||
      ngtcp2_crypto_ossl_ctx_new(&sess->ossl_ctx, sess->ssl) != 0) {
    return nullptr;
  }

  ngtcp2_cid dcid{};
  ngtcp2_cid_init(&dcid, vc.scid, vc.scidlen);

  ngtcp2_cid orig_dcid{};
  ngtcp2_cid_init(&orig_dcid, vc.dcid, vc.dcidlen);

  ngtcp2_cid scid{};
  scid.datalen = kServerScidLen;
  (void)RAND_bytes(scid.data, static_cast<int>(scid.datalen));

  ngtcp2_path path{};
  path.local.addr = sess->local_addr.raw();
  path.local.addrlen = sess->local_addr.len;
  path.remote.addr = sess->remote_addr.raw();
  path.remote.addrlen = sess->remote_addr.len;

  ngtcp2_callbacks cbs{};
  cbs.recv_client_initial = &ngtcp2_crypto_recv_client_initial_cb;
  cbs.recv_crypto_data = &ngtcp2_crypto_recv_crypto_data_cb;
  cbs.handshake_completed = &srv_quic_handshake_completed_cb;
  cbs.encrypt = &ngtcp2_crypto_encrypt_cb;
  cbs.decrypt = &ngtcp2_crypto_decrypt_cb;
  cbs.hp_mask = &ngtcp2_crypto_hp_mask_cb;
  cbs.recv_stream_data = &srv_quic_recv_stream_data_cb;
  cbs.acked_stream_data_offset = &srv_quic_acked_stream_data_cb;
  cbs.extend_max_stream_data = &srv_quic_extend_max_stream_data_cb;
  cbs.stream_close = &srv_quic_stream_close_cb;
  cbs.rand = &srv_quic_rand_cb;
  cbs.get_new_connection_id = &srv_quic_get_new_cid_cb;
  cbs.update_key = &ngtcp2_crypto_update_key_cb;
  cbs.delete_crypto_aead_ctx = &ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cbs.delete_crypto_cipher_ctx = &ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cbs.get_path_challenge_data = &ngtcp2_crypto_get_path_challenge_data_cb;
  cbs.version_negotiation = &ngtcp2_crypto_version_negotiation_cb;

  ngtcp2_settings settings{};
  ngtcp2_settings_default(&settings);
  settings.initial_ts = quic_now_ns();

  ngtcp2_transport_params params{};
  ngtcp2_transport_params_default(&params);
  params.original_dcid = orig_dcid;
  params.original_dcid_present = 1;
  params.initial_max_streams_bidi = 128;
  params.initial_max_streams_uni = 16;
  params.initial_max_stream_data_bidi_local = 65536;
  params.initial_max_stream_data_bidi_remote = 65536;
  params.initial_max_stream_data_uni = 65536;
  params.initial_max_data = 262144;
  params.max_idle_timeout = 10 * NGTCP2_SECONDS;

  if (ngtcp2_conn_server_new(&sess->conn, &dcid, &scid, &path, vc.version, &cbs, &settings, &params, nullptr,
                             sess.get()) != 0) {
    return nullptr;
  }
  ngtcp2_conn_set_tls_native_handle(sess->conn, sess->ossl_ctx);
  sess->scid_key.assign(reinterpret_cast<const char *>(scid.data), scid.datalen);
  sess->orig_dcid_key.assign(reinterpret_cast<const char *>(orig_dcid.data), orig_dcid.datalen);
  return sess;
}

} // namespace NXDROP_TU
} // namespace

struct EncryptedListener::Impl {
  struct ClientWorker {
    std::atomic<bool> finished{false};
    std::thread worker;
  };

  EncryptedListenerConfig config;
  DnsQueryHandlerFn handler{nullptr};
  void *handler_ctx{nullptr};
  int listen_fd{-1};
  SocketAddr bound_addr{};
  NXDROP_TU::SslCtxPtr ssl_ctx;
  std::vector<std::unique_ptr<NXDROP_TU::QuicServerSession>> quic_sessions;
  std::unordered_map<std::string, std::size_t> quic_cid_index;
  std::vector<std::unique_ptr<ClientWorker>> client_workers;
  std::atomic<std::uint32_t> active_connections{0};
  static constexpr std::size_t kQuicRxBatch = 32;
  std::vector<std::array<std::uint8_t, 2048>> quic_rx_bufs;
  std::vector<SocketAddr> quic_rx_peers;
  std::vector<iovec> quic_rx_iovs;
  std::vector<mmsghdr> quic_rx_msgs;
  std::atomic<bool> stop_requested{false};

  void reap_finished_workers() {
    std::erase_if(client_workers, [](const auto &w) {
      if (!w || !w->finished.load(std::memory_order_acquire)) {
        return false;
      }
      if (w->worker.joinable()) {
        w->worker.join();
      }
      return true;
    });
  }

  void join_all_workers() {
    for (auto &w : client_workers) {
      if (w && w->worker.joinable()) {
        w->worker.join();
      }
    }
    client_workers.clear();
  }

  ~Impl() {
    stop_requested.store(true, std::memory_order_relaxed);
    join_all_workers();
    quic_cid_index.clear();
    quic_sessions.clear();
    if (listen_fd >= 0) {
      ::close(listen_fd);
    }
  }

  void handle_tcp_accept() {
    reap_finished_workers();
    SocketAddr peer{};
    peer.len = sizeof(peer.storage);
    const int client_fd = ::accept4(listen_fd, peer.raw(), &peer.len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client_fd < 0) {
      return;
    }
    const int one = 1;
    (void)::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    const std::uint32_t max_conn =
        (config.max_connections > 0) ? config.max_connections : NXDROP_TU::kDefaultMaxConnections;
    if (active_connections.load(std::memory_order_relaxed) >= max_conn) {
      ::close(client_fd);
      return;
    }
    active_connections.fetch_add(1, std::memory_order_relaxed);
    auto cw = std::make_unique<ClientWorker>();
    auto *cw_ptr = cw.get();
    try {
      cw->worker = std::thread([this, cw_ptr, client_fd, peer] {
        struct ActiveConnGuard {
          std::atomic<std::uint32_t> *counter;
          ~ActiveConnGuard() { counter->fetch_sub(1, std::memory_order_relaxed); }
        };
        const ActiveConnGuard conn_guard{.counter = &active_connections};
        const NXDROP_TU::FdGuard guard(client_fd);
        if (config.proto == TransportProto::Tcp) {
          NXDROP_TU::handle_tcp_client(guard.fd, peer, handler, handler_ctx, config.io_timeout_ms, stop_requested);
        } else if (config.proto == TransportProto::DoT) {
          NXDROP_TU::handle_dot_client(guard.fd, peer, ssl_ctx.get(), handler, handler_ctx, config.io_timeout_ms,
                                       stop_requested);
        } else if (config.proto == TransportProto::DoH) {
          NXDROP_TU::handle_doh_client(guard.fd, peer, ssl_ctx.get(), handler, handler_ctx, config.io_timeout_ms,
                                       stop_requested);
        }
        cw_ptr->finished.store(true, std::memory_order_release);
      });
    } catch (const std::system_error &) {
      active_connections.fetch_sub(1, std::memory_order_relaxed);
      ::close(client_fd);
      return;
    }
    client_workers.push_back(std::move(cw));
  }

  void erase_closed_quic_sessions() {
    std::size_t i = 0;
    while (i < quic_sessions.size()) {
      if (!quic_sessions[i] || quic_sessions[i]->closed) {
        if (quic_sessions[i]) {
          quic_cid_index.erase(quic_sessions[i]->scid_key);
          quic_cid_index.erase(quic_sessions[i]->orig_dcid_key);
        }
        const std::size_t last = quic_sessions.size() - 1;
        if (i != last) {
          quic_sessions[i] = std::move(quic_sessions[last]);
          if (quic_sessions[i]) {
            quic_cid_index[quic_sessions[i]->scid_key] = i;
            quic_cid_index[quic_sessions[i]->orig_dcid_key] = i;
          }
        }
        quic_sessions.pop_back();
      } else {
        ++i;
      }
    }
  }

  [[nodiscard]] NXDROP_TU::QuicServerSession *
  find_or_accept_quic_session(const SocketAddr &peer, std::span<const std::uint8_t> pkt, const ngtcp2_version_cid &vc) {
    const std::string dcid_key(reinterpret_cast<const char *>(vc.dcid), vc.dcidlen);
    if (const auto it = quic_cid_index.find(dcid_key); it != quic_cid_index.end()) {
      return quic_sessions[it->second].get();
    }
    const std::size_t max_conn =
        (config.max_connections > 0) ? config.max_connections : NXDROP_TU::kDefaultMaxConnections;
    if (quic_sessions.size() >= max_conn) {
      return nullptr;
    }
    ngtcp2_pkt_hd hd{};
    if (ngtcp2_accept(&hd, pkt.data(), pkt.size()) != 0 || hd.type != NGTCP2_PKT_INITIAL) {
      return nullptr;
    }
    auto created = NXDROP_TU::accept_quic_session(config.proto, listen_fd, bound_addr, peer, ssl_ctx.get(), handler,
                                                  handler_ctx, vc);
    if (!created) {
      return nullptr;
    }
    auto *ptr = created.get();
    const std::size_t idx = quic_sessions.size();
    quic_sessions.push_back(std::move(created));
    quic_cid_index[ptr->scid_key] = idx;
    quic_cid_index[ptr->orig_dcid_key] = idx;
    return ptr;
  }

  void ensure_quic_rx_batch() {
    if (!quic_rx_msgs.empty()) {
      return;
    }
    quic_rx_bufs.resize(kQuicRxBatch);
    quic_rx_peers.resize(kQuicRxBatch);
    quic_rx_iovs.resize(kQuicRxBatch);
    quic_rx_msgs.resize(kQuicRxBatch);
    for (std::size_t i = 0; i < kQuicRxBatch; ++i) {
      quic_rx_peers[i].len = sizeof(quic_rx_peers[i].storage);
      quic_rx_iovs[i].iov_base = quic_rx_bufs[i].data();
      quic_rx_iovs[i].iov_len = quic_rx_bufs[i].size();
      quic_rx_msgs[i] = mmsghdr{};
      quic_rx_msgs[i].msg_hdr.msg_name = quic_rx_peers[i].raw();
      quic_rx_msgs[i].msg_hdr.msg_namelen = sizeof(quic_rx_peers[i].storage);
      quic_rx_msgs[i].msg_hdr.msg_iov = &quic_rx_iovs[i];
      quic_rx_msgs[i].msg_hdr.msg_iovlen = 1;
    }
  }

  void drain_quic_packets() {
    ensure_quic_rx_batch();
    while (true) {
      const int n_msgs =
          ::recvmmsg(listen_fd, quic_rx_msgs.data(), static_cast<unsigned int>(kQuicRxBatch), MSG_DONTWAIT, nullptr);
      if (n_msgs <= 0) {
        break;
      }
      const auto count = static_cast<std::size_t>(n_msgs);
      for (std::size_t i = 0; i < count; ++i) {
        const std::size_t n = quic_rx_msgs[i].msg_len;
        const socklen_t peer_len = quic_rx_msgs[i].msg_hdr.msg_namelen;
        quic_rx_msgs[i].msg_hdr.msg_namelen = sizeof(quic_rx_peers[i].storage);
        if (n == 0) {
          continue;
        }
        quic_rx_peers[i].len = peer_len;
        ngtcp2_version_cid vc{};
        if (ngtcp2_pkt_decode_version_cid(&vc, quic_rx_bufs[i].data(), n, NXDROP_TU::kServerScidLen) != 0) {
          continue;
        }
        auto *target = find_or_accept_quic_session(quic_rx_peers[i], std::span(quic_rx_bufs[i].data(), n), vc);
        if (target == nullptr) {
          continue;
        }
        ngtcp2_path path{};
        path.local.addr = bound_addr.raw();
        path.local.addrlen = bound_addr.len;
        path.remote.addr = quic_rx_peers[i].raw();
        path.remote.addrlen = quic_rx_peers[i].len;
        ngtcp2_pkt_info pi{};
        const int rc =
            ngtcp2_conn_read_pkt(target->conn, &path, &pi, quic_rx_bufs[i].data(), n, NXDROP_TU::quic_now_ns());
        if (rc != 0) {
          target->closed = true;
        } else {
          NXDROP_TU::flush_quic_server_session(*target);
        }
      }
      if (count < kQuicRxBatch) {
        break;
      }
    }
  }

  void handle_quic_expiries() {
    const ngtcp2_tstamp now_ns = NXDROP_TU::quic_now_ns();
    for (const auto &sess : quic_sessions) {
      if (!sess->closed && detail::quic_conn_expiry(sess->conn) <= now_ns) {
        if (ngtcp2_conn_handle_expiry(sess->conn, now_ns) != 0) {
          sess->closed = true;
        } else {
          NXDROP_TU::flush_quic_server_session(*sess);
        }
      }
    }
    erase_closed_quic_sessions();
  }
};

EncryptedListener::EncryptedListener(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}

EncryptedListener::~EncryptedListener() = default;

Result<std::unique_ptr<EncryptedListener>> EncryptedListener::create(const EncryptedListenerConfig &config,
                                                                     DnsQueryHandlerFn handler, void *handler_ctx) {
  if (handler == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "query handler must not be null"});
  }
  if (config.proto == TransportProto::Udp) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "use DnsServer for plain UDP listener"});
  }

  auto impl = std::make_unique<Impl>();
  impl->config = config;
  impl->handler = handler;
  impl->handler_ctx = handler_ctx;

  const bool is_quic = (config.proto == TransportProto::DoQ || config.proto == TransportProto::DoH3);
  if (config.proto != TransportProto::Tcp) {
    ensure_quic_crypto_init();
    auto ctx_res = NXDROP_TU::build_server_ssl_ctx(config.tls, config.proto);
    if (!ctx_res) {
      return std::unexpected(ctx_res.error());
    }
    impl->ssl_ctx = std::move(*ctx_res);
  }

  auto fd_res = is_quic ? create_udp_socket(config.bind_addr, config.reuse_port)
                        : NXDROP_TU::create_tcp_listen_socket(config.bind_addr, config.reuse_port);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }
  impl->listen_fd = *fd_res;

  auto bound_res = get_bound_addr(impl->listen_fd);
  if (!bound_res) {
    return std::unexpected(bound_res.error());
  }
  impl->bound_addr = *bound_res;

  return std::unique_ptr<EncryptedListener>(new EncryptedListener(std::move(impl)));
}

Status EncryptedListener::poll_once(int timeout_ms) {
  const bool is_quic = (impl_->config.proto == TransportProto::DoQ || impl_->config.proto == TransportProto::DoH3);

  pollfd pfd{};
  pfd.fd = impl_->listen_fd;
  pfd.events = POLLIN;
  const int prc = ::poll(&pfd, 1, timeout_ms);
  if (prc < 0) {
    if (errno == EINTR) {
      return {};
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "listener poll failed"});
  }

  if (!is_quic) {
    if (prc > 0) {
      impl_->handle_tcp_accept();
    }
    return {};
  }

  if (prc > 0) {
    impl_->drain_quic_packets();
  }
  impl_->handle_quic_expiries();
  return {};
}

void EncryptedListener::run() {
  impl_->stop_requested.store(false, std::memory_order_relaxed);
  while (!impl_->stop_requested.load(std::memory_order_relaxed)) {
    if (!poll_once(10)) {
      break;
    }
  }
  impl_->join_all_workers();
}

void EncryptedListener::stop() noexcept { impl_->stop_requested.store(true, std::memory_order_relaxed); }

const SocketAddr &EncryptedListener::bound_addr() const noexcept { return impl_->bound_addr; }

TransportProto EncryptedListener::proto() const noexcept { return impl_->config.proto; }

namespace detail {

bool fuzz_doh_server_wire(std::span<const std::byte> h2_wire, DnsQueryHandlerFn handler, void *handler_ctx) {
  if (handler == nullptr) {
    return false;
  }
  NXDROP_TU::DohServerState state{};
  state.handler = handler;
  state.handler_ctx = handler_ctx;
  if (auto peer = SocketAddr::parse("127.0.0.1", 5353); peer.has_value()) {
    state.peer = *peer;
  }

  nghttp2_session_callbacks *cbs = nullptr;
  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return false;
  }
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &NXDROP_TU::doh_srv_data_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &NXDROP_TU::doh_srv_frame_recv_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &NXDROP_TU::doh_srv_stream_close_cb);

  nghttp2_session *raw_sess = nullptr;
  const int rc = nghttp2_session_server_new(&raw_sess, cbs, &state);
  nghttp2_session_callbacks_del(cbs);
  if (rc != 0 || raw_sess == nullptr) {
    return false;
  }
  const NXDROP_TU::Nghttp2SessionPtr session(raw_sess);
  const std::array<nghttp2_settings_entry, 1> settings = {
      nghttp2_settings_entry{.settings_id = NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS,
                             .value = NXDROP_TU::kH2MaxConcurrentStreams},
  };
  (void)nghttp2_submit_settings(session.get(), NGHTTP2_FLAG_NONE, settings.data(), settings.size());

  const auto *ptr = reinterpret_cast<const std::uint8_t *>(h2_wire.data());
  const nghttp2_ssize consumed = nghttp2_session_mem_recv2(session.get(), ptr, h2_wire.size());
  std::size_t drain_budget = 64;
  while (drain_budget-- > 0 && nghttp2_session_want_write(session.get()) != 0) {
    const std::uint8_t *chunk = nullptr;
    if (nghttp2_session_mem_send2(session.get(), &chunk) <= 0) {
      break;
    }
  }
  return consumed >= 0 && state.responded;
}

} // namespace detail

} // namespace nxdrop
