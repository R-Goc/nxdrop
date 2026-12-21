// SPDX-License-Identifier: BSD-3-Clause

#include <transport/ConnectionPool.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <deque>
#include <dns/DnsMessage.hpp>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nghttp2/nghttp2.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <transport/DnsTransport.hpp>
#include <transport/Ngtcp2Compat.hpp>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

using Clock = std::chrono::steady_clock;

constexpr std::size_t kMaxDnsMessageSize = 65535;
constexpr std::size_t kMaxDoqFrameSize = 2 + kMaxDnsMessageSize;
constexpr std::size_t kMaxQuicUdpPayload = 1452;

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

[[nodiscard]] std::string format_socket_addr_ip(const SocketAddr &addr) {
  std::array<char, INET6_ADDRSTRLEN> buf{};
  if (addr.family() == AF_INET) {
    const auto *sin = reinterpret_cast<const sockaddr_in *>(&addr.storage);
    if (::inet_ntop(AF_INET, &sin->sin_addr, buf.data(), buf.size()) != nullptr) {
      return {buf.data()};
    }
  } else if (addr.family() == AF_INET6) {
    const auto *sin6 = reinterpret_cast<const sockaddr_in6 *>(&addr.storage);
    if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf.data(), buf.size()) != nullptr) {
      return {buf.data()};
    }
  }
  return {};
}

[[nodiscard]] std::string make_endpoint_key(const UpstreamEndpoint &ep) {
  std::string key;
  key.reserve(64);
  key.append(transport_proto_name(ep.proto));
  key.push_back('|');
  if (ep.addr.valid()) {
    key.append(format_socket_addr_ip(ep.addr));
    key.push_back('|');
    key.append(std::to_string(ep.addr.port()));
  } else {
    key.append(ep.host);
    key.push_back('|');
    key.append(std::to_string(ep.port));
  }
  key.push_back('|');
  key.append(ep.host);
  key.push_back('|');
  key.append(ep.path);
  key.push_back('|');
  key.push_back(ep.insecure_skip_verify ? '1' : '0');
  return key;
}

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

[[nodiscard]] Result<std::vector<std::byte>> validate_dns_response(std::vector<std::byte> resp,
                                                                   std::uint16_t expected_id) {
  DnsHeader hdr{};
  if (!parse_dns_header(resp, hdr) || hdr.id != expected_id) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "invalid DNS response header or TXID mismatch"});
  }
  return resp;
}

[[nodiscard]] std::vector<std::byte> frame_dns_query(std::span<const std::byte> query_wire) {
  std::vector<std::byte> frame(2 + query_wire.size());
  frame[0] = static_cast<std::byte>((query_wire.size() >> 8U) & 0xFFU);
  frame[1] = static_cast<std::byte>(query_wire.size() & 0xFFU);
  std::memcpy(frame.data() + 2, query_wire.data(), query_wire.size());
  return frame;
}

// --- Pooled UDP (connected datagram sockets) ---

constexpr std::size_t kMaxUdpDnsPacketSize = 4096;

struct UdpEndpointKey {
  std::uint16_t family{0};
  std::uint16_t port{0};
  std::array<std::uint8_t, 16> addr{};

  bool operator==(const UdpEndpointKey &other) const noexcept {
    return family == other.family && port == other.port && addr == other.addr;
  }
};

struct UdpEndpointKeyHash {
  std::size_t operator()(const UdpEndpointKey &k) const noexcept {
    std::uint64_t a = 0;
    std::uint64_t b = 0;
    std::memcpy(&a, k.addr.data(), 8);
    std::memcpy(&b, k.addr.data() + 8, 8);
    std::uint64_t h = a ^ (b * 0x9E3779B97F4A7C15ULL);
    h ^= (static_cast<std::uint64_t>(k.family) << 16U) | static_cast<std::uint64_t>(k.port);
    h ^= h >> 30U;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27U;
    h *= 0x94D049BB133111EBULL;
    h ^= h >> 31U;
    return static_cast<std::size_t>(h);
  }
};

[[nodiscard]] UdpEndpointKey make_udp_endpoint_key(const SocketAddr &sa) noexcept {
  UdpEndpointKey key{};
  key.family = static_cast<std::uint16_t>(sa.storage.ss_family);
  if (sa.storage.ss_family == AF_INET) {
    const auto *sin = reinterpret_cast<const sockaddr_in *>(&sa.storage);
    key.port = sin->sin_port;
    std::memcpy(key.addr.data(), &sin->sin_addr, 4);
  } else if (sa.storage.ss_family == AF_INET6) {
    const auto *sin6 = reinterpret_cast<const sockaddr_in6 *>(&sa.storage);
    key.port = sin6->sin6_port;
    std::memcpy(key.addr.data(), &sin6->sin6_addr, 16);
  }
  return key;
}

struct PooledUdpConn {
  int fd{-1};
  Clock::time_point last_used;

  PooledUdpConn() = default;
  explicit PooledUdpConn(int f) noexcept : fd(f), last_used(Clock::now()) {}
  ~PooledUdpConn() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  PooledUdpConn(const PooledUdpConn &) = delete;
  PooledUdpConn &operator=(const PooledUdpConn &) = delete;
  PooledUdpConn(PooledUdpConn &&other) noexcept : fd(std::exchange(other.fd, -1)), last_used(other.last_used) {}
  PooledUdpConn &operator=(PooledUdpConn &&other) noexcept {
    if (this != &other) {
      if (fd >= 0) {
        ::close(fd);
      }
      fd = std::exchange(other.fd, -1);
      last_used = other.last_used;
    }
    return *this;
  }
};

using UdpPoolMap = std::unordered_map<UdpEndpointKey, std::vector<PooledUdpConn>, UdpEndpointKeyHash>;

[[nodiscard]] Result<PooledUdpConn> open_udp_conn(const SocketAddr &addr) {
  const int fd = ::socket(addr.family(), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "UDP socket creation failed"});
  }
  if (::connect(fd, addr.raw(), addr.len) < 0) {
    const int err = errno;
    ::close(fd);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "UDP connect failed"});
  }
  return PooledUdpConn(fd);
}

[[nodiscard]] Result<std::vector<std::byte>> udp_exchange_on_conn(int fd, std::span<const std::byte> query_wire,
                                                                  std::uint16_t expected_id,
                                                                  Clock::time_point deadline) {
  std::array<std::byte, kMaxUdpDnsPacketSize> recv_buf{};
  while (true) {
    const ssize_t drained = ::recv(fd, recv_buf.data(), recv_buf.size(), MSG_DONTWAIT);
    if (drained >= 0) {
      continue;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      break;
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "UDP drain recv failed"});
  }

  ssize_t sent = -1;
  do {
    sent = ::send(fd, query_wire.data(), query_wire.size(), MSG_NOSIGNAL);
  } while (sent < 0 && errno == EINTR);
  if (sent < 0 || static_cast<std::size_t>(sent) != query_wire.size()) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "UDP send failed"});
  }

  while (true) {
    if (const auto st = poll_fd(fd, POLLIN, deadline); !st) {
      return std::unexpected(st.error());
    }
    ssize_t n = -1;
    do {
      n = ::recv(fd, recv_buf.data(), recv_buf.size(), 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "UDP recv failed"});
    }
    const auto resp_span = std::span<const std::byte>(recv_buf.data(), static_cast<std::size_t>(n));
    DnsHeader hdr{};
    if (!parse_dns_header(resp_span, hdr) || hdr.id != expected_id) {
      continue;
    }
    return std::vector<std::byte>(resp_span.begin(), resp_span.end());
  }
}

[[nodiscard]] std::optional<PooledUdpConn> pop_idle_udp(std::mutex &udp_mu, UdpPoolMap &udp_pool,
                                                        const UdpEndpointKey &key,
                                                        std::chrono::milliseconds idle_timeout) {
  const std::scoped_lock lock(udp_mu);
  const auto it = udp_pool.find(key);
  if (it == udp_pool.end()) {
    return std::nullopt;
  }
  auto &vec = it->second;
  const auto now = Clock::now();
  while (!vec.empty()) {
    PooledUdpConn conn = std::move(vec.back());
    vec.pop_back();
    if (now - conn.last_used <= idle_timeout) {
      return conn;
    }
  }
  return std::nullopt;
}

void push_idle_udp(std::mutex &udp_mu, UdpPoolMap &udp_pool, const UdpEndpointKey &key, PooledUdpConn conn,
                   std::size_t max_idle) {
  if (conn.fd < 0 || max_idle == 0) {
    return;
  }
  conn.last_used = Clock::now();
  const std::scoped_lock lock(udp_mu);
  auto &vec = udp_pool[key];
  if (vec.size() < max_idle) {
    vec.push_back(std::move(conn));
  }
}

void prune_udp_map(UdpPoolMap &udp_pool, Clock::time_point now, std::chrono::milliseconds idle_timeout) {
  for (auto it = udp_pool.begin(); it != udp_pool.end();) {
    auto &vec = it->second;
    std::erase_if(vec, [&](const PooledUdpConn &c) noexcept { return now - c.last_used > idle_timeout; });
    if (vec.empty()) {
      it = udp_pool.erase(it);
    } else {
      ++it;
    }
  }
}

// --- Pooled TCP ---

struct PooledTcpConn {
  int fd{-1};
  Clock::time_point last_used{Clock::now()};

  PooledTcpConn() = default;
  explicit PooledTcpConn(int f) noexcept : fd(f), last_used(Clock::now()) {}
  ~PooledTcpConn() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  PooledTcpConn(const PooledTcpConn &) = delete;
  PooledTcpConn &operator=(const PooledTcpConn &) = delete;
  PooledTcpConn(PooledTcpConn &&) = delete;
  PooledTcpConn &operator=(PooledTcpConn &&) = delete;
};

[[nodiscard]] Result<std::unique_ptr<PooledTcpConn>> open_tcp_conn(const UpstreamEndpoint &endpoint,
                                                                   Clock::time_point deadline) {
  auto addr_res = resolve_endpoint_addr(endpoint);
  if (!addr_res) {
    return std::unexpected(addr_res.error());
  }
  auto fd_res = connect_tcp(*addr_res, deadline);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }
  return std::make_unique<PooledTcpConn>(*fd_res);
}

[[nodiscard]] Result<std::vector<std::byte>> tcp_exchange_on_conn(const PooledTcpConn &conn,
                                                                  std::span<const std::byte> query_wire,
                                                                  std::uint16_t expected_id,
                                                                  Clock::time_point deadline) {
  const auto frame = frame_dns_query(query_wire);
  if (const auto st = tcp_write_all(conn.fd, frame, deadline); !st) {
    return std::unexpected(st.error());
  }
  std::array<std::byte, 2> len_buf{};
  if (const auto st = tcp_read_exact(conn.fd, len_buf, deadline); !st) {
    return std::unexpected(st.error());
  }
  const std::size_t resp_len = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[0])) << 8U) |
                               static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[1]));
  if (resp_len < kDnsHeaderSize) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "truncated TCP DNS frame"});
  }
  std::vector<std::byte> resp(resp_len);
  if (const auto st = tcp_read_exact(conn.fd, resp, deadline); !st) {
    return std::unexpected(st.error());
  }
  return validate_dns_response(std::move(resp), expected_id);
}

// --- Pooled DoT ---

struct PooledDotConn {
  int fd{-1};
  SslCtxPtr ssl_ctx;
  SslPtr ssl;
  Clock::time_point last_used{Clock::now()};

  ~PooledDotConn() {
    if (ssl) {
      SSL_shutdown(ssl.get());
      ssl.reset();
    }
    ssl_ctx.reset();
    if (fd >= 0) {
      ::close(fd);
    }
  }
  PooledDotConn() = default;
  PooledDotConn(const PooledDotConn &) = delete;
  PooledDotConn &operator=(const PooledDotConn &) = delete;
  PooledDotConn(PooledDotConn &&) = delete;
  PooledDotConn &operator=(PooledDotConn &&) = delete;
};

[[nodiscard]] Result<std::unique_ptr<PooledDotConn>> open_dot_conn(const UpstreamEndpoint &endpoint,
                                                                   Clock::time_point deadline) {
  auto addr_res = resolve_endpoint_addr(endpoint);
  if (!addr_res) {
    return std::unexpected(addr_res.error());
  }
  auto fd_res = connect_tcp(*addr_res, deadline);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }
  auto conn = std::make_unique<PooledDotConn>();
  conn->fd = *fd_res;

  static constexpr std::array<unsigned char, 4> kAlpnDot = {3, 'd', 'o', 't'};
  auto tls_res = tls_connect(conn->fd, endpoint, kAlpnDot, deadline);
  if (!tls_res) {
    return std::unexpected(tls_res.error());
  }
  conn->ssl_ctx = std::move(tls_res->first);
  conn->ssl = std::move(tls_res->second);
  conn->last_used = Clock::now();
  return conn;
}

[[nodiscard]] Result<std::vector<std::byte>> dot_exchange_on_conn(const PooledDotConn &conn,
                                                                  std::span<const std::byte> query_wire,
                                                                  std::uint16_t expected_id,
                                                                  Clock::time_point deadline) {
  const auto frame = frame_dns_query(query_wire);
  if (const auto st = ssl_write_all(conn.ssl.get(), conn.fd, frame, deadline); !st) {
    return std::unexpected(st.error());
  }
  std::array<std::byte, 2> len_buf{};
  if (const auto st = ssl_read_exact(conn.ssl.get(), conn.fd, len_buf, deadline); !st) {
    return std::unexpected(st.error());
  }
  const std::size_t resp_len = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[0])) << 8U) |
                               static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_buf[1]));
  if (resp_len < kDnsHeaderSize) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "truncated DoT DNS frame"});
  }
  std::vector<std::byte> resp(resp_len);
  if (const auto st = ssl_read_exact(conn.ssl.get(), conn.fd, resp, deadline); !st) {
    return std::unexpected(st.error());
  }
  return validate_dns_response(std::move(resp), expected_id);
}

// --- Pooled DoH (HTTP/2) ---

struct DohPoolState {
  SSL *ssl{nullptr};
  std::span<const std::byte> query;
  std::size_t query_offset{0};
  std::int32_t stream_id{-1};
  int status_code{0};
  std::vector<std::byte> response_body;
  bool stream_closed{false};
  bool goaway_received{false};
  bool want_ssl_write{false};
};

nghttp2_ssize pool_doh_send_cb(nghttp2_session * /*session*/, const std::uint8_t *data, std::size_t length,
                               int /*flags*/, void *user_data) {
  auto *st = static_cast<DohPoolState *>(user_data);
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

int pool_doh_header_cb(nghttp2_session * /*session*/, const nghttp2_frame *frame, const std::uint8_t *name,
                       std::size_t namelen, const std::uint8_t *value, std::size_t valuelen, std::uint8_t /*flags*/,
                       void *user_data) {
  auto *st = static_cast<DohPoolState *>(user_data);
  if (frame->hd.type == NGHTTP2_HEADERS && frame->hd.stream_id == st->stream_id) {
    const std::string_view key(reinterpret_cast<const char *>(name), namelen);
    const std::string_view val(reinterpret_cast<const char *>(value), valuelen);
    if (key == ":status" && val == "200") {
      st->status_code = 200;
    }
  }
  return 0;
}

int pool_doh_data_cb(nghttp2_session * /*session*/, std::uint8_t /*flags*/, std::int32_t stream_id,
                     const std::uint8_t *data, std::size_t len, void *user_data) {
  auto *st = static_cast<DohPoolState *>(user_data);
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

int pool_doh_stream_close_cb(nghttp2_session * /*session*/, std::int32_t stream_id, std::uint32_t /*error_code*/,
                             void *user_data) {
  auto *st = static_cast<DohPoolState *>(user_data);
  if (stream_id == st->stream_id) {
    st->stream_closed = true;
  }
  return 0;
}

int pool_doh_frame_recv_cb(nghttp2_session * /*session*/, const nghttp2_frame *frame, void *user_data) {
  auto *st = static_cast<DohPoolState *>(user_data);
  if (frame->hd.type == NGHTTP2_GOAWAY) {
    st->goaway_received = true;
  }
  return 0;
}

nghttp2_ssize pool_doh_body_read_cb(nghttp2_session * /*session*/, std::int32_t /*stream_id*/, std::uint8_t *buf,
                                    std::size_t length, std::uint32_t *data_flags,
                                    nghttp2_data_source *source, // NOLINT(misc-const-correctness)
                                    void * /*user_data*/) {
  auto *st = static_cast<DohPoolState *>(source->ptr);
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

struct PooledDohConn {
  int fd{-1};
  SslCtxPtr ssl_ctx;
  SslPtr ssl;
  std::unique_ptr<DohPoolState> state;
  Nghttp2SessionPtr session;
  std::string authority;
  std::string path;
  Clock::time_point last_used{Clock::now()};

  ~PooledDohConn() {
    session.reset();
    if (ssl) {
      SSL_shutdown(ssl.get());
      ssl.reset();
    }
    ssl_ctx.reset();
    if (fd >= 0) {
      ::close(fd);
    }
  }
  PooledDohConn() = default;
  PooledDohConn(const PooledDohConn &) = delete;
  PooledDohConn &operator=(const PooledDohConn &) = delete;
  PooledDohConn(PooledDohConn &&) = delete;
  PooledDohConn &operator=(PooledDohConn &&) = delete;
};

[[nodiscard]] Result<std::unique_ptr<PooledDohConn>> open_doh_conn(const UpstreamEndpoint &endpoint,
                                                                   Clock::time_point deadline) {
  auto addr_res = resolve_endpoint_addr(endpoint);
  if (!addr_res) {
    return std::unexpected(addr_res.error());
  }
  auto fd_res = connect_tcp(*addr_res, deadline);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }

  auto conn = std::make_unique<PooledDohConn>();
  conn->fd = *fd_res;
  conn->authority = endpoint.host.empty() ? std::string("localhost") : endpoint.host;
  conn->path = endpoint.path.empty() ? std::string("/dns-query") : endpoint.path;

  static constexpr std::array<unsigned char, 3> kAlpnH2 = {2, 'h', '2'};
  auto tls_res = tls_connect(conn->fd, endpoint, kAlpnH2, deadline);
  if (!tls_res) {
    return std::unexpected(tls_res.error());
  }
  conn->ssl_ctx = std::move(tls_res->first);
  conn->ssl = std::move(tls_res->second);

  nghttp2_session_callbacks *cbs = nullptr;
  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp2_session_callbacks_new failed"});
  }
  nghttp2_session_callbacks_set_send_callback2(cbs, &pool_doh_send_cb);
  nghttp2_session_callbacks_set_on_header_callback(cbs, &pool_doh_header_cb);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &pool_doh_data_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &pool_doh_stream_close_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &pool_doh_frame_recv_cb);

  conn->state = std::make_unique<DohPoolState>();
  conn->state->ssl = conn->ssl.get();

  nghttp2_session *raw_session = nullptr;
  const int rc = nghttp2_session_client_new(&raw_session, cbs, conn->state.get());
  nghttp2_session_callbacks_del(cbs);
  if (rc != 0 || raw_session == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp2_session_client_new failed"});
  }
  conn->session.reset(raw_session);

  if (nghttp2_submit_settings(conn->session.get(), NGHTTP2_FLAG_NONE, nullptr, 0) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp2_submit_settings failed"});
  }
  conn->last_used = Clock::now();
  return conn;
}

[[nodiscard]] Status flush_pool_doh_writes(nghttp2_session *session, SSL *ssl, std::vector<std::uint8_t> &tx_buf,
                                           bool &want_ssl_write) {
  while (nghttp2_session_want_write(session) != 0) {
    const std::uint8_t *chunk = nullptr;
    const nghttp2_ssize len = nghttp2_session_mem_send2(session, &chunk);
    if (len < 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp2_session_mem_send2 failed"});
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
      return {};
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH SSL_write failed"});
  }
  return {};
}

[[nodiscard]] Result<std::vector<std::byte>> doh_exchange_on_conn(const PooledDohConn &conn,
                                                                  std::span<const std::byte> query_wire,
                                                                  std::uint16_t expected_id,
                                                                  Clock::time_point deadline) {
  DohPoolState &st = *conn.state;
  if (st.goaway_received || nghttp2_session_check_request_allowed(conn.session.get()) == 0) {
    return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "DoH H2 session closed"});
  }

  st.query = query_wire;
  st.query_offset = 0;
  st.stream_id = -1;
  st.status_code = 0;
  st.response_body.clear();
  st.stream_closed = false;
  st.want_ssl_write = false;

  const std::string content_len = std::to_string(query_wire.size());
  const std::array<nghttp2_nv, 7> hdrs = {
      make_h2_nv(":method", "POST"),
      make_h2_nv(":scheme", "https"),
      make_h2_nv(":authority", conn.authority),
      make_h2_nv(":path", conn.path),
      make_h2_nv("content-type", "application/dns-message"),
      make_h2_nv("accept", "application/dns-message"),
      make_h2_nv("content-length", content_len),
  };

  nghttp2_data_provider2 dp{};
  dp.source.ptr = &st;
  dp.read_callback = &pool_doh_body_read_cb;

  st.stream_id = nghttp2_submit_request2(conn.session.get(), nullptr, hdrs.data(), hdrs.size(), &dp, nullptr);
  if (st.stream_id < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp2_submit_request2 failed"});
  }

  std::array<std::uint8_t, 8192> io_buf{};
  std::vector<std::uint8_t> tx_buf;
  tx_buf.reserve(4096);
  while (!st.stream_closed) {
    if (!tx_buf.empty() || nghttp2_session_want_write(conn.session.get()) != 0) {
      if (const auto wst = flush_pool_doh_writes(conn.session.get(), conn.ssl.get(), tx_buf, st.want_ssl_write); !wst) {
        return std::unexpected(wst.error());
      }
    }

    if (SSL_pending(conn.ssl.get()) == 0) {
      const auto events = static_cast<std::int16_t>(
          POLLIN |
          ((st.want_ssl_write || !tx_buf.empty() || nghttp2_session_want_write(conn.session.get()) != 0) ? POLLOUT
                                                                                                         : 0));
      if (const auto pst = poll_fd(conn.fd, events, deadline); !pst) {
        return std::unexpected(pst.error());
      }
    }

    const int n = SSL_read(conn.ssl.get(), io_buf.data(), static_cast<int>(io_buf.size()));
    if (n > 0) {
      if (nghttp2_session_mem_recv2(conn.session.get(), io_buf.data(), static_cast<std::size_t>(n)) < 0) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp2_session_mem_recv2 failed"});
      }
      continue;
    }
    const int ssl_err = SSL_get_error(conn.ssl.get(), n);
    if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
      st.want_ssl_write = (ssl_err == SSL_ERROR_WANT_WRITE);
      continue;
    }
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "DoH peer closed"});
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH TLS read failed"});
  }

  if (!tx_buf.empty() || nghttp2_session_want_write(conn.session.get()) != 0) {
    [[maybe_unused]] const auto tail_st =
        flush_pool_doh_writes(conn.session.get(), conn.ssl.get(), tx_buf, st.want_ssl_write);
  }

  if (st.status_code != 200) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH non-200 HTTP status"});
  }
  return validate_dns_response(std::move(st.response_body), expected_id);
}

// --- Pooled QUIC (DoQ & DoH3) ---

[[nodiscard]] ngtcp2_tstamp quic_now_ns() noexcept {
  return static_cast<ngtcp2_tstamp>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

void pool_quic_rand_cb(std::uint8_t *dest, std::size_t destlen, const ngtcp2_rand_ctx * /*rand_ctx*/) {
  (void)RAND_bytes(dest, static_cast<int>(destlen));
}

int pool_quic_get_new_cid_cb(ngtcp2_conn * /*conn*/, ngtcp2_cid *cid, std::uint8_t *token, std::size_t cidlen,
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

struct PooledQuicBase {
  int fd{-1};
  SocketAddr local_addr{};
  SocketAddr remote_addr{};
  SSL_CTX *ssl_ctx{nullptr};
  SSL *ssl{nullptr};
  ngtcp2_crypto_ossl_ctx *ossl_ctx{nullptr};
  ngtcp2_conn *conn{nullptr};
  nghttp3_conn *h3_conn{nullptr};
  ngtcp2_crypto_conn_ref conn_ref{};
  bool handshake_done{false};
  bool done{false};
  bool closed{false};
  Clock::time_point last_used{Clock::now()};

  PooledQuicBase() = default;
  ~PooledQuicBase() {
    if (conn != nullptr && fd >= 0 && !closed) {
      std::array<std::uint8_t, kMaxQuicUdpPayload> pkt{};
      ngtcp2_path_storage ps{};
      ngtcp2_path_storage_zero(&ps);
      ngtcp2_pkt_info pi{};
      ngtcp2_ccerr ccerr{};
      ngtcp2_ccerr_default(&ccerr);
      const ngtcp2_ssize n =
          ngtcp2_conn_write_connection_close(conn, &ps.path, &pi, pkt.data(), pkt.size(), &ccerr, quic_now_ns());
      if (n > 0) {
        (void)::send(fd, pkt.data(), static_cast<std::size_t>(n), MSG_NOSIGNAL);
      }
    }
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
    if (ssl_ctx != nullptr) {
      SSL_CTX_free(ssl_ctx);
    }
    if (fd >= 0) {
      ::close(fd);
    }
  }
  PooledQuicBase(const PooledQuicBase &) = delete;
  PooledQuicBase &operator=(const PooledQuicBase &) = delete;
  PooledQuicBase(PooledQuicBase &&) = delete;
  PooledQuicBase &operator=(PooledQuicBase &&) = delete;
};

// NOLINTNEXTLINE(misc-const-correctness)
ngtcp2_conn *pool_get_conn_from_ref(ngtcp2_crypto_conn_ref *ref) {
  const auto *base = static_cast<PooledQuicBase *>(ref->user_data);
  return base->conn;
}

[[nodiscard]] Status init_pooled_quic_base(PooledQuicBase &base, const UpstreamEndpoint &endpoint,
                                           std::span<const unsigned char> alpn_wire, const ngtcp2_callbacks &callbacks,
                                           void *user_data) {
  ensure_quic_crypto_init();

  auto remote_res = resolve_endpoint_addr(endpoint);
  if (!remote_res) {
    return std::unexpected(remote_res.error());
  }
  base.remote_addr = *remote_res;

  base.fd = ::socket(base.remote_addr.family(), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (base.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "QUIC UDP socket creation failed"});
  }
  if (::connect(base.fd, base.remote_addr.raw(), base.remote_addr.len) < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "QUIC UDP connect failed"});
  }
  auto local_res = get_bound_addr(base.fd);
  if (!local_res) {
    return std::unexpected(local_res.error());
  }
  base.local_addr = *local_res;

  base.ssl_ctx = SSL_CTX_new(TLS_client_method());
  if (base.ssl_ctx == nullptr) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_CTX_new failed"});
  }
  SSL_CTX_set_min_proto_version(base.ssl_ctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(base.ssl_ctx, TLS1_3_VERSION);
  if (endpoint.insecure_skip_verify) {
    SSL_CTX_set_verify(base.ssl_ctx, SSL_VERIFY_NONE, nullptr);
  } else {
    SSL_CTX_set_default_verify_paths(base.ssl_ctx);
    SSL_CTX_set_verify(base.ssl_ctx, SSL_VERIFY_PEER, nullptr);
  }
  if (!alpn_wire.empty()) {
    SSL_CTX_set_alpn_protos(base.ssl_ctx, alpn_wire.data(), static_cast<unsigned int>(alpn_wire.size()));
  }

  base.ssl = SSL_new(base.ssl_ctx);
  if (base.ssl == nullptr) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_new failed"});
  }
  SSL_set_connect_state(base.ssl);
  if (!endpoint.host.empty() && !SocketAddr::parse(endpoint.host, 0).has_value()) {
    SSL_set_tlsext_host_name(base.ssl, endpoint.host.c_str());
  }

  base.conn_ref.get_conn = &pool_get_conn_from_ref;
  base.conn_ref.user_data = &base;
  SSL_set_app_data(base.ssl, &base.conn_ref);

  if (ngtcp2_crypto_ossl_configure_client_session(base.ssl) != 0 ||
      ngtcp2_crypto_ossl_ctx_new(&base.ossl_ctx, base.ssl) != 0) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "ngtcp2 ossl setup failed"});
  }

  ngtcp2_cid dcid{};
  ngtcp2_cid scid{};
  dcid.datalen = 16;
  scid.datalen = 16;
  (void)RAND_bytes(dcid.data, static_cast<int>(dcid.datalen));
  (void)RAND_bytes(scid.data, static_cast<int>(scid.datalen));

  ngtcp2_path path{};
  path.local.addr = base.local_addr.raw();
  path.local.addrlen = base.local_addr.len;
  path.remote.addr = base.remote_addr.raw();
  path.remote.addrlen = base.remote_addr.len;

  ngtcp2_settings settings{};
  ngtcp2_settings_default(&settings);
  settings.initial_ts = quic_now_ns();

  ngtcp2_transport_params params{};
  ngtcp2_transport_params_default(&params);
  params.initial_max_streams_bidi = 128;
  params.initial_max_streams_uni = 16;
  params.initial_max_stream_data_bidi_local = 65536;
  params.initial_max_stream_data_bidi_remote = 65536;
  params.initial_max_stream_data_uni = 65536;
  params.initial_max_data = 262144;
  params.max_idle_timeout = 30 * NGTCP2_SECONDS;

  if (ngtcp2_conn_client_new(&base.conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params,
                             nullptr, user_data) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "ngtcp2_conn_client_new failed"});
  }
  ngtcp2_conn_set_tls_native_handle(base.conn, base.ossl_ctx);
  return {};
}

[[nodiscard]] Status poll_and_read_pooled_quic(PooledQuicBase &base, Clock::time_point deadline) {
  const auto now_tp = Clock::now();
  if (now_tp >= deadline) {
    return std::unexpected(Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "QUIC timeout"});
  }
  const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now_tp).count();
  int wait_ms = rem_ms > 0 ? static_cast<int>(rem_ms) : 1;

  const ngtcp2_tstamp now_ns = quic_now_ns();
  const ngtcp2_tstamp expiry = detail::quic_conn_expiry(base.conn);
  if (expiry <= now_ns) {
    if (ngtcp2_conn_handle_expiry(base.conn, now_ns) != 0) {
      base.closed = true;
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "QUIC expiry failed"});
    }
    return {};
  }
  if (expiry != UINT64_MAX) {
    const auto exp_ms = static_cast<int>((expiry - now_ns) / 1000000ULL) + 1;
    wait_ms = std::min(wait_ms, exp_ms);
  }

  pollfd pfd{};
  pfd.fd = base.fd;
  pfd.events = POLLIN;
  const int prc = ::poll(&pfd, 1, wait_ms);
  if (prc < 0) {
    if (errno == EINTR) {
      return {};
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "QUIC poll failed"});
  }
  if (prc == 0) {
    if (ngtcp2_conn_handle_expiry(base.conn, quic_now_ns()) != 0) {
      base.closed = true;
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "QUIC expiry failed"});
    }
    return {};
  }

  std::array<std::uint8_t, 4096> pkt{};
  ngtcp2_path path{};
  path.local.addr = base.local_addr.raw();
  path.local.addrlen = base.local_addr.len;
  path.remote.addr = base.remote_addr.raw();
  path.remote.addrlen = base.remote_addr.len;
  ngtcp2_pkt_info pi{};

  while (true) {
    const ssize_t n = ::recv(base.fd, pkt.data(), pkt.size(), 0);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "QUIC recv failed"});
    }
    const int rc = ngtcp2_conn_read_pkt(base.conn, &path, &pi, pkt.data(), static_cast<std::size_t>(n), quic_now_ns());
    if (rc != 0) {
      base.closed = true;
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "QUIC session closed"});
    }
  }
  return {};
}

// --- Pooled DoQ ---

struct PooledDoqConn {
  PooledQuicBase base;
  std::vector<std::byte> send_buf;
  std::size_t send_offset{0};
  std::int64_t stream_id{-1};
  std::vector<std::byte> recv_buf;
};

int pool_doq_handshake_cb(ngtcp2_conn * /*conn*/, void *user_data) {
  auto *st = static_cast<PooledDoqConn *>(user_data);
  st->base.handshake_done = true;
  return 0;
}

int pool_doq_recv_stream_cb(ngtcp2_conn *conn, std::uint32_t flags, std::int64_t stream_id, std::uint64_t /*offset*/,
                            const std::uint8_t *data, std::size_t datalen, void *user_data,
                            void * /*stream_user_data*/) {
  auto *st = static_cast<PooledDoqConn *>(user_data);
  if (stream_id != st->stream_id) {
    return 0;
  }
  if (datalen > 0) {
    if (datalen > kMaxDoqFrameSize || st->recv_buf.size() > kMaxDoqFrameSize - datalen) {
      st->recv_buf.clear();
      st->base.closed = true;
      st->base.done = true;
      return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    const auto *ptr = reinterpret_cast<const std::byte *>(data);
    st->recv_buf.insert(st->recv_buf.end(), ptr, ptr + datalen);
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(conn, datalen);
  }
  if (st->recv_buf.size() >= 2) {
    const std::size_t expected = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(st->recv_buf[0])) << 8U) |
                                 static_cast<std::size_t>(std::to_integer<std::uint8_t>(st->recv_buf[1]));
    if (st->recv_buf.size() >= 2 + expected) {
      st->base.done = true;
    }
  }
  if ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0U) {
    st->base.done = true;
  }
  return 0;
}

[[nodiscard]] Result<std::unique_ptr<PooledDoqConn>> open_doq_conn(const UpstreamEndpoint &endpoint) {
  auto conn = std::make_unique<PooledDoqConn>();

  ngtcp2_callbacks cbs{};
  cbs.client_initial = &ngtcp2_crypto_client_initial_cb;
  cbs.recv_crypto_data = &ngtcp2_crypto_recv_crypto_data_cb;
  cbs.recv_retry = &ngtcp2_crypto_recv_retry_cb;
  cbs.handshake_completed = &pool_doq_handshake_cb;
  cbs.encrypt = &ngtcp2_crypto_encrypt_cb;
  cbs.decrypt = &ngtcp2_crypto_decrypt_cb;
  cbs.hp_mask = &ngtcp2_crypto_hp_mask_cb;
  cbs.recv_stream_data = &pool_doq_recv_stream_cb;
  cbs.rand = &pool_quic_rand_cb;
  cbs.get_new_connection_id = &pool_quic_get_new_cid_cb;
  cbs.update_key = &ngtcp2_crypto_update_key_cb;
  cbs.delete_crypto_aead_ctx = &ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cbs.delete_crypto_cipher_ctx = &ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cbs.get_path_challenge_data = &ngtcp2_crypto_get_path_challenge_data_cb;
  cbs.version_negotiation = &ngtcp2_crypto_version_negotiation_cb;

  static constexpr std::array<unsigned char, 4> kAlpnDoq = {3, 'd', 'o', 'q'};
  if (const auto st = init_pooled_quic_base(conn->base, endpoint, kAlpnDoq, cbs, conn.get()); !st) {
    return std::unexpected(st.error());
  }
  return conn;
}

[[nodiscard]] Status doq_flush_packets(PooledDoqConn &st) {
  if (st.base.handshake_done && st.stream_id < 0 &&
      ngtcp2_conn_open_bidi_stream(st.base.conn, &st.stream_id, nullptr) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoQ open_bidi_stream failed"});
  }

  std::array<std::uint8_t, kMaxQuicUdpPayload> pkt{};
  ngtcp2_path_storage ps{};
  ngtcp2_pkt_info pi{};
  const ngtcp2_tstamp ts = quic_now_ns();

  while (true) {
    ngtcp2_path_storage_zero(&ps);
    std::int64_t sid = -1;
    std::uint32_t wflags = NGTCP2_WRITE_STREAM_FLAG_NONE;
    ngtcp2_vec datav{};
    std::size_t datavcnt = 0;

    if (st.stream_id >= 0 && st.send_offset < st.send_buf.size()) {
      sid = st.stream_id;
      wflags = NGTCP2_WRITE_STREAM_FLAG_FIN;
      datav.base = reinterpret_cast<std::uint8_t *>(st.send_buf.data() + st.send_offset);
      datav.len = st.send_buf.size() - st.send_offset;
      datavcnt = 1;
    }

    ngtcp2_ssize wdatalen = 0;
    const ngtcp2_ssize n = ngtcp2_conn_writev_stream(st.base.conn, &ps.path, &pi, pkt.data(), pkt.size(), &wdatalen,
                                                     wflags, sid, datavcnt > 0 ? &datav : nullptr, datavcnt, ts);
    if (n < 0) {
      if (n == NGTCP2_ERR_WRITE_MORE) {
        if (wdatalen > 0) {
          st.send_offset += static_cast<std::size_t>(wdatalen);
        }
        continue;
      }
      st.base.closed = true;
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoQ ngtcp2_conn_writev_stream failed"});
    }
    if (wdatalen > 0) {
      st.send_offset += static_cast<std::size_t>(wdatalen);
    }
    if (n == 0) {
      break;
    }
    const ssize_t sent = ::send(st.base.fd, pkt.data(), static_cast<std::size_t>(n), MSG_NOSIGNAL);
    if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
      st.base.closed = true;
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "DoQ UDP send failed"});
    }
  }
  return {};
}

[[nodiscard]] Result<std::vector<std::byte>> doq_exchange_on_conn(PooledDoqConn &conn,
                                                                  std::span<const std::byte> query_wire,
                                                                  std::uint16_t expected_id,
                                                                  Clock::time_point deadline) {
  conn.send_buf = frame_dns_query(query_wire);
  conn.send_offset = 0;
  conn.stream_id = -1;
  conn.recv_buf.clear();
  conn.base.done = false;

  while (!conn.base.done) {
    if (const auto st = doq_flush_packets(conn); !st) {
      return std::unexpected(st.error());
    }
    if (conn.base.done) {
      break;
    }
    if (const auto st = poll_and_read_pooled_quic(conn.base, deadline); !st) {
      return std::unexpected(st.error());
    }
  }
  // Flush ACKs so server can advance flow control.
  [[maybe_unused]] const auto ack_st = doq_flush_packets(conn);

  const auto frame = detail::extract_length_prefixed_dns_frame(conn.recv_buf, kMaxDnsMessageSize);
  if (!frame || frame->size() < kDnsHeaderSize) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "incomplete DoQ frame"});
  }
  std::vector<std::byte> resp(frame->begin(), frame->end());
  return validate_dns_response(std::move(resp), expected_id);
}

// --- Pooled DoH3 ---

struct PooledDoh3Conn {
  PooledQuicBase base;
  std::span<const std::byte> query;
  std::size_t query_offset{0};
  std::string authority;
  std::string path;
  std::int64_t req_stream_id{-1};
  bool h3_ready{false};
  int status_code{0};
  std::vector<std::byte> response_body;
};

int pool_h3_recv_header_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, std::int32_t /*token*/,
                           nghttp3_rcbuf *name,  // NOLINT(misc-const-correctness)
                           nghttp3_rcbuf *value, // NOLINT(misc-const-correctness)
                           std::uint8_t /*flags*/, void *user_data, void * /*stream_user_data*/) {
  auto *st = static_cast<PooledDoh3Conn *>(user_data);
  if (stream_id != st->req_stream_id) {
    return 0;
  }
  const nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
  const nghttp3_vec vv = nghttp3_rcbuf_get_buf(value);
  const std::string_view key(reinterpret_cast<const char *>(nv.base), nv.len);
  const std::string_view val(reinterpret_cast<const char *>(vv.base), vv.len);
  if (key == ":status" && val == "200") {
    st->status_code = 200;
  }
  return 0;
}

int pool_h3_recv_data_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, const std::uint8_t *data, std::size_t datalen,
                         void *user_data, void * /*stream_user_data*/) {
  auto *st = static_cast<PooledDoh3Conn *>(user_data);
  if (stream_id == st->req_stream_id && datalen > 0) {
    if (datalen > kMaxDnsMessageSize || st->response_body.size() > kMaxDnsMessageSize - datalen) {
      st->response_body.clear();
      st->base.closed = true;
      st->base.done = true;
      return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    const auto *ptr = reinterpret_cast<const std::byte *>(data);
    st->response_body.insert(st->response_body.end(), ptr, ptr + datalen);
  }
  if (datalen > 0 && st->base.conn != nullptr) {
    ngtcp2_conn_extend_max_stream_offset(st->base.conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(st->base.conn, datalen);
  }
  return 0;
}

int pool_h3_end_stream_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, void *user_data,
                          void * /*stream_user_data*/) {
  auto *st = static_cast<PooledDoh3Conn *>(user_data);
  if (stream_id == st->req_stream_id) {
    st->base.done = true;
  }
  return 0;
}

int pool_h3_deferred_consume_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, std::size_t consumed, void *user_data,
                                void * /*stream_user_data*/) {
  const auto *st = static_cast<PooledDoh3Conn *>(user_data);
  ngtcp2_conn_extend_max_stream_offset(st->base.conn, stream_id, consumed);
  ngtcp2_conn_extend_max_offset(st->base.conn, consumed);
  return 0;
}

nghttp3_ssize pool_h3_read_body_cb(nghttp3_conn * /*conn*/, std::int64_t /*stream_id*/, nghttp3_vec *vec,
                                   std::size_t veccnt, std::uint32_t *pflags, void *user_data,
                                   void * /*stream_user_data*/) {
  auto *st = static_cast<PooledDoh3Conn *>(user_data);
  if (veccnt == 0) {
    return 0;
  }
  const std::size_t rem = st->query.size() - st->query_offset;
  if (rem > 0) {
    vec[0].base =
        const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(st->query.data() + st->query_offset));
    vec[0].len = rem;
    st->query_offset = st->query.size();
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
  }
  *pflags |= NGHTTP3_DATA_FLAG_EOF;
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

int pool_doh3_handshake_cb(ngtcp2_conn * /*conn*/, void *user_data) {
  auto *st = static_cast<PooledDoh3Conn *>(user_data);
  st->base.handshake_done = true;
  return 0;
}

int pool_doh3_recv_stream_cb(ngtcp2_conn *conn, std::uint32_t flags, std::int64_t stream_id, std::uint64_t /*offset*/,
                             const std::uint8_t *data, std::size_t datalen, void *user_data,
                             void * /*stream_user_data*/) {
  const auto *st = static_cast<PooledDoh3Conn *>(user_data);
  if (st->base.h3_conn == nullptr) {
    return 0;
  }
  const int fin = ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0U) ? 1 : 0;
  const nghttp3_ssize nconsumed =
      detail::h3_conn_read_stream(st->base.h3_conn, stream_id, data, datalen, fin, quic_now_ns());
  if (nconsumed < 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  ngtcp2_conn_extend_max_stream_offset(conn, stream_id, static_cast<std::size_t>(nconsumed));
  ngtcp2_conn_extend_max_offset(conn, static_cast<std::size_t>(nconsumed));
  return 0;
}

int pool_doh3_acked_cb(ngtcp2_conn * /*conn*/, std::int64_t stream_id, std::uint64_t /*offset*/, std::uint64_t datalen,
                       void *user_data, void * /*stream_user_data*/) {
  const auto *st = static_cast<PooledDoh3Conn *>(user_data);
  if (st->base.h3_conn != nullptr && nghttp3_conn_add_ack_offset(st->base.h3_conn, stream_id, datalen) != 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

int pool_doh3_extend_max_stream_data_cb(ngtcp2_conn * /*conn*/, std::int64_t stream_id, std::uint64_t /*max_data*/,
                                        void *user_data, void * /*stream_user_data*/) {
  const auto *st = static_cast<PooledDoh3Conn *>(user_data);
  if (st->base.h3_conn != nullptr && nghttp3_conn_unblock_stream(st->base.h3_conn, stream_id) != 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

int pool_doh3_stream_close_cb(ngtcp2_conn * /*conn*/, std::uint32_t /*flags*/, std::int64_t stream_id,
                              std::uint64_t app_error_code, void *user_data, void * /*stream_user_data*/) {
  const auto *st = static_cast<PooledDoh3Conn *>(user_data);
  if (st->base.h3_conn != nullptr) {
    (void)nghttp3_conn_close_stream(st->base.h3_conn, stream_id, app_error_code);
  }
  return 0;
}

[[nodiscard]] Status doh3_init_h3_session(PooledDoh3Conn &st) {
  nghttp3_callbacks h3_cbs{};
  h3_cbs.recv_data = &pool_h3_recv_data_cb;
  h3_cbs.deferred_consume = &pool_h3_deferred_consume_cb;
  h3_cbs.recv_header = &pool_h3_recv_header_cb;
  h3_cbs.end_stream = &pool_h3_end_stream_cb;

  nghttp3_settings h3_settings{};
  nghttp3_settings_default(&h3_settings);
  if (nghttp3_conn_client_new(&st.base.h3_conn, &h3_cbs, &h3_settings, nullptr, &st) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp3_conn_client_new failed"});
  }

  std::int64_t ctrl_sid = -1;
  std::int64_t qenc_sid = -1;
  std::int64_t qdec_sid = -1;
  if (ngtcp2_conn_open_uni_stream(st.base.conn, &ctrl_sid, nullptr) != 0 ||
      ngtcp2_conn_open_uni_stream(st.base.conn, &qenc_sid, nullptr) != 0 ||
      ngtcp2_conn_open_uni_stream(st.base.conn, &qdec_sid, nullptr) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "H3 open_uni_stream failed"});
  }
  if (nghttp3_conn_bind_control_stream(st.base.h3_conn, ctrl_sid) != 0 ||
      nghttp3_conn_bind_qpack_streams(st.base.h3_conn, qenc_sid, qdec_sid) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "H3 bind streams failed"});
  }
  st.h3_ready = true;
  return {};
}

[[nodiscard]] Status doh3_submit_query(PooledDoh3Conn &st) {
  if (ngtcp2_conn_open_bidi_stream(st.base.conn, &st.req_stream_id, nullptr) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "H3 open_bidi_stream failed"});
  }
  const std::string content_len = std::to_string(st.query.size());
  const std::array<nghttp3_nv, 7> hdrs = {
      make_h3_nv(":method", "POST"),
      make_h3_nv(":scheme", "https"),
      make_h3_nv(":authority", st.authority),
      make_h3_nv(":path", st.path),
      make_h3_nv("content-type", "application/dns-message"),
      make_h3_nv("accept", "application/dns-message"),
      make_h3_nv("content-length", content_len),
  };
  nghttp3_data_reader dr{};
  dr.read_data = &pool_h3_read_body_cb;
  if (nghttp3_conn_submit_request(st.base.h3_conn, st.req_stream_id, hdrs.data(), hdrs.size(), &dr, nullptr) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp3_conn_submit_request failed"});
  }
  return {};
}

[[nodiscard]] bool handle_pool_doh3_blocked(const PooledDoh3Conn &st, std::int64_t sid) {
  if (ngtcp2_conn_get_max_data_left(st.base.conn) == 0 || sid < 0 || st.base.h3_conn == nullptr) {
    return false;
  }
  nghttp3_conn_block_stream(st.base.h3_conn, sid);
  return true;
}

[[nodiscard]] Status doh3_prepare_query(PooledDoh3Conn &st) {
  if (st.base.handshake_done && !st.h3_ready) {
    if (const auto init_st = doh3_init_h3_session(st); !init_st) {
      return init_st;
    }
  }
  if (st.h3_ready && st.req_stream_id < 0) {
    if (const auto sub_st = doh3_submit_query(st); !sub_st) {
      return sub_st;
    }
  }
  return {};
}

[[nodiscard]] Status doh3_flush_packets(PooledDoh3Conn &st) {
  if (const auto prep_st = doh3_prepare_query(st); !prep_st) {
    return prep_st;
  }

  std::array<std::uint8_t, kMaxQuicUdpPayload> pkt{};
  ngtcp2_path_storage ps{};
  ngtcp2_pkt_info pi{};
  const ngtcp2_tstamp ts = quic_now_ns();

  while (true) {
    ngtcp2_path_storage_zero(&ps);
    std::int64_t sid = -1;
    int fin = 0;
    std::array<nghttp3_vec, 8> vec{};
    nghttp3_ssize sveccnt = 0;

    if (st.base.h3_conn != nullptr) {
      sveccnt = nghttp3_conn_writev_stream(st.base.h3_conn, &sid, &fin, vec.data(), vec.size());
      if (sveccnt < 0) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp3_conn_writev_stream failed"});
      }
    }

    std::uint32_t wflags = NGTCP2_WRITE_STREAM_FLAG_NONE;
    if (fin != 0) {
      wflags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
    }
    if (sid >= 0) {
      wflags |= NGTCP2_WRITE_STREAM_FLAG_MORE;
    }

    ngtcp2_ssize wdatalen = 0;
    const ngtcp2_ssize n = ngtcp2_conn_writev_stream(st.base.conn, &ps.path, &pi, pkt.data(), pkt.size(), &wdatalen,
                                                     wflags, sid, reinterpret_cast<const ngtcp2_vec *>(vec.data()),
                                                     static_cast<std::size_t>(sveccnt), ts);
    if (n < 0) {
      if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
        if (!handle_pool_doh3_blocked(st, sid)) {
          break;
        }
        continue;
      }
      if (n == NGTCP2_ERR_WRITE_MORE) {
        if (sid >= 0 && st.base.h3_conn != nullptr && wdatalen >= 0) {
          (void)nghttp3_conn_add_write_offset(st.base.h3_conn, sid, static_cast<std::size_t>(wdatalen));
        }
        continue;
      }
      st.base.closed = true;
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH3 ngtcp2_conn_writev_stream failed"});
    }

    if (sid >= 0 && st.base.h3_conn != nullptr && wdatalen >= 0) {
      (void)nghttp3_conn_add_write_offset(st.base.h3_conn, sid, static_cast<std::size_t>(wdatalen));
    }
    if (n == 0) {
      break;
    }
    const ssize_t sent = ::send(st.base.fd, pkt.data(), static_cast<std::size_t>(n), MSG_NOSIGNAL);
    if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
      st.base.closed = true;
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "DoH3 UDP send failed"});
    }
  }
  return {};
}

[[nodiscard]] Result<std::unique_ptr<PooledDoh3Conn>> open_doh3_conn(const UpstreamEndpoint &endpoint) {
  auto conn = std::make_unique<PooledDoh3Conn>();
  conn->authority = endpoint.host.empty() ? std::string("localhost") : endpoint.host;
  conn->path = endpoint.path.empty() ? std::string("/dns-query") : endpoint.path;

  ngtcp2_callbacks cbs{};
  cbs.client_initial = &ngtcp2_crypto_client_initial_cb;
  cbs.recv_crypto_data = &ngtcp2_crypto_recv_crypto_data_cb;
  cbs.recv_retry = &ngtcp2_crypto_recv_retry_cb;
  cbs.handshake_completed = &pool_doh3_handshake_cb;
  cbs.encrypt = &ngtcp2_crypto_encrypt_cb;
  cbs.decrypt = &ngtcp2_crypto_decrypt_cb;
  cbs.hp_mask = &ngtcp2_crypto_hp_mask_cb;
  cbs.recv_stream_data = &pool_doh3_recv_stream_cb;
  cbs.acked_stream_data_offset = &pool_doh3_acked_cb;
  cbs.extend_max_stream_data = &pool_doh3_extend_max_stream_data_cb;
  cbs.stream_close = &pool_doh3_stream_close_cb;
  cbs.rand = &pool_quic_rand_cb;
  cbs.get_new_connection_id = &pool_quic_get_new_cid_cb;
  cbs.update_key = &ngtcp2_crypto_update_key_cb;
  cbs.delete_crypto_aead_ctx = &ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cbs.delete_crypto_cipher_ctx = &ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cbs.get_path_challenge_data = &ngtcp2_crypto_get_path_challenge_data_cb;
  cbs.version_negotiation = &ngtcp2_crypto_version_negotiation_cb;

  static constexpr std::array<unsigned char, 3> kAlpnH3 = {2, 'h', '3'};
  if (const auto st = init_pooled_quic_base(conn->base, endpoint, kAlpnH3, cbs, conn.get()); !st) {
    return std::unexpected(st.error());
  }
  return conn;
}

[[nodiscard]] Result<std::vector<std::byte>> doh3_exchange_on_conn(PooledDoh3Conn &conn,
                                                                   std::span<const std::byte> query_wire,
                                                                   std::uint16_t expected_id,
                                                                   Clock::time_point deadline) {
  conn.query = query_wire;
  conn.query_offset = 0;
  conn.req_stream_id = -1;
  conn.status_code = 0;
  conn.response_body.clear();
  conn.base.done = false;

  while (!conn.base.done) {
    if (const auto st = doh3_flush_packets(conn); !st) {
      return std::unexpected(st.error());
    }
    if (conn.base.done) {
      break;
    }
    if (const auto st = poll_and_read_pooled_quic(conn.base, deadline); !st) {
      return std::unexpected(st.error());
    }
  }
  [[maybe_unused]] const auto ack_st = doh3_flush_packets(conn);

  if (conn.status_code != 200) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH3 non-200 HTTP status"});
  }
  return validate_dns_response(std::move(conn.response_body), expected_id);
}

// --- Generic typed pool helpers ---

template <typename ConnPtr>
[[nodiscard]] ConnPtr pop_idle_conn(std::mutex &mu, std::unordered_map<std::string, std::deque<ConnPtr>> &map,
                                    const std::string &key, std::chrono::milliseconds idle_timeout) {
  const std::scoped_lock lock(mu);
  const auto it = map.find(key);
  if (it == map.end()) {
    return nullptr;
  }
  auto &dq = it->second;
  const auto now = Clock::now();
  while (!dq.empty()) {
    ConnPtr conn = std::move(dq.back());
    dq.pop_back();
    Clock::time_point last_used{};
    if constexpr (requires { conn->last_used; }) {
      last_used = conn->last_used;
    } else {
      last_used = conn->base.last_used;
    }
    if (now - last_used <= idle_timeout) {
      return conn;
    }
  }
  return nullptr;
}

template <typename ConnPtr>
void push_idle_conn(std::mutex &mu, std::unordered_map<std::string, std::deque<ConnPtr>> &map, const std::string &key,
                    ConnPtr conn, std::size_t max_idle) {
  if (!conn || max_idle == 0) {
    return;
  }
  if constexpr (requires { conn->last_used; }) {
    conn->last_used = Clock::now();
  } else {
    conn->base.last_used = Clock::now();
  }
  const std::scoped_lock lock(mu);
  auto &dq = map[key];
  if (dq.size() >= max_idle) {
    dq.pop_front();
  }
  dq.push_back(std::move(conn));
}

template <typename ConnPtr>
void prune_map(std::unordered_map<std::string, std::deque<ConnPtr>> &map, Clock::time_point now,
               std::chrono::milliseconds idle_timeout) {
  for (auto it = map.begin(); it != map.end();) {
    auto &dq = it->second;
    while (!dq.empty()) {
      Clock::time_point last_used{};
      if constexpr (requires { dq.front()->last_used; }) {
        last_used = dq.front()->last_used;
      } else {
        last_used = dq.front()->base.last_used;
      }
      if (now - last_used > idle_timeout) {
        dq.pop_front();
      } else {
        break;
      }
    }
    if (dq.empty()) {
      it = map.erase(it);
    } else {
      ++it;
    }
  }
}

} // namespace NXDROP_TU
} // namespace

struct ConnectionPool::Impl {
  ConnectionPoolConfig config{};
  std::mutex udp_mu;
  NXDROP_TU::UdpPoolMap udp_pool;
  std::mutex mu;
  std::unordered_map<std::string, std::deque<std::unique_ptr<NXDROP_TU::PooledTcpConn>>> tcp_pool;
  std::unordered_map<std::string, std::deque<std::unique_ptr<NXDROP_TU::PooledDotConn>>> dot_pool;
  std::unordered_map<std::string, std::deque<std::unique_ptr<NXDROP_TU::PooledDohConn>>> doh_pool;
  std::unordered_map<std::string, std::deque<std::unique_ptr<NXDROP_TU::PooledDoqConn>>> doq_pool;
  std::unordered_map<std::string, std::deque<std::unique_ptr<NXDROP_TU::PooledDoh3Conn>>> doh3_pool;

  std::atomic<std::uint64_t> connections_created{0};
  std::atomic<std::uint64_t> connections_reused{0};
  std::atomic<std::uint64_t> reconnect_retries{0};

  [[nodiscard]] std::chrono::milliseconds idle_timeout() const noexcept {
    return std::chrono::milliseconds(std::max(0, config.idle_timeout_ms));
  }

  [[nodiscard]] Result<std::vector<std::byte>> exchange_udp(const UpstreamEndpoint &endpoint,
                                                            std::span<const std::byte> query_wire,
                                                            std::uint16_t expected_id, int timeout_ms) {
    SocketAddr addr{};
    if (endpoint.addr.valid()) {
      addr = endpoint.addr;
    } else {
      auto addr_res = resolve_endpoint_addr(endpoint, config.bootstrap_servers, timeout_ms);
      if (!addr_res) {
        return std::unexpected(addr_res.error());
      }
      addr = *addr_res;
    }

    const NXDROP_TU::UdpEndpointKey key = NXDROP_TU::make_udp_endpoint_key(addr);
    const std::size_t max_udp_idle = std::max<std::size_t>(config.max_idle_per_endpoint, 64U);
    const auto deadline = NXDROP_TU::Clock::now() + std::chrono::milliseconds(timeout_ms);

    if (auto reused = NXDROP_TU::pop_idle_udp(udp_mu, udp_pool, key, idle_timeout())) {
      auto res = NXDROP_TU::udp_exchange_on_conn(reused->fd, query_wire, expected_id, deadline);
      if (res) {
        connections_reused.fetch_add(1, std::memory_order_relaxed);
        NXDROP_TU::push_idle_udp(udp_mu, udp_pool, key, std::move(*reused), max_udp_idle);
        return res;
      }
      reconnect_retries.fetch_add(1, std::memory_order_relaxed);
    }

    auto opened = NXDROP_TU::open_udp_conn(addr);
    if (!opened) {
      return std::unexpected(opened.error());
    }
    connections_created.fetch_add(1, std::memory_order_relaxed);
    const auto fresh_deadline = NXDROP_TU::Clock::now() + std::chrono::milliseconds(timeout_ms);
    auto res = NXDROP_TU::udp_exchange_on_conn(opened->fd, query_wire, expected_id, fresh_deadline);
    if (!res) {
      return std::unexpected(res.error());
    }
    NXDROP_TU::push_idle_udp(udp_mu, udp_pool, key, std::move(*opened), max_udp_idle);
    return res;
  }

  template <typename ConnPtr, typename OpenFn, typename ExchangeFn, typename CanReuseFn>
  [[nodiscard]] Result<std::vector<std::byte>>
  exchange_pooled(std::unordered_map<std::string, std::deque<ConnPtr>> &pool_map, const UpstreamEndpoint &endpoint,
                  std::span<const std::byte> query_wire, std::uint16_t expected_id, int timeout_ms, OpenFn &&open_fn,
                  ExchangeFn &&exchange_fn, CanReuseFn &&can_reuse_fn) {
    const std::string key = NXDROP_TU::make_endpoint_key(endpoint);
    const auto deadline = NXDROP_TU::Clock::now() + std::chrono::milliseconds(timeout_ms);

    if (ConnPtr reused = NXDROP_TU::pop_idle_conn(mu, pool_map, key, idle_timeout())) {
      auto res = exchange_fn(*reused, query_wire, expected_id, deadline);
      if (res) {
        connections_reused.fetch_add(1, std::memory_order_relaxed);
        if (can_reuse_fn(*reused)) {
          NXDROP_TU::push_idle_conn(mu, pool_map, key, std::move(reused), config.max_idle_per_endpoint);
        }
        return res;
      }
      // Reused connection failed (likely peer closed idle socket): discard and retry once on a fresh connection.
      reconnect_retries.fetch_add(1, std::memory_order_relaxed);
    }

    const auto fresh_deadline = NXDROP_TU::Clock::now() + std::chrono::milliseconds(timeout_ms);
    UpstreamEndpoint resolved_ep = endpoint;
    if (!resolved_ep.addr.valid() && !config.bootstrap_servers.empty()) {
      auto addr_res = resolve_endpoint_addr(resolved_ep, config.bootstrap_servers, timeout_ms);
      if (!addr_res) {
        return std::unexpected(addr_res.error());
      }
      resolved_ep.addr = *addr_res;
    }
    auto opened = open_fn(resolved_ep, fresh_deadline);
    if (!opened) {
      return std::unexpected(opened.error());
    }
    connections_created.fetch_add(1, std::memory_order_relaxed);
    ConnPtr conn = std::move(*opened);

    auto res = exchange_fn(*conn, query_wire, expected_id, fresh_deadline);
    if (!res) {
      return std::unexpected(res.error());
    }
    if (can_reuse_fn(*conn)) {
      NXDROP_TU::push_idle_conn(mu, pool_map, key, std::move(conn), config.max_idle_per_endpoint);
    }
    return res;
  }
};

ConnectionPool::ConnectionPool(const ConnectionPoolConfig &config) : impl_(std::make_unique<Impl>()) {
  impl_->config = config;
}

ConnectionPool::~ConnectionPool() = default;

ConnectionPool::ConnectionPool(ConnectionPool &&) noexcept = default;
ConnectionPool &ConnectionPool::operator=(ConnectionPool &&) noexcept = default;

Result<std::vector<std::byte>> ConnectionPool::exchange(const UpstreamEndpoint &endpoint,
                                                        std::span<const std::byte> query_wire,
                                                        std::uint16_t expected_id, int timeout_ms) {
  if (endpoint.proto == TransportProto::Udp) {
    return impl_->exchange_udp(endpoint, query_wire, expected_id, timeout_ms);
  }
  if (query_wire.size() > NXDROP_TU::kMaxDnsMessageSize) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "DNS query exceeds 65535 bytes"});
  }

  switch (endpoint.proto) {
  case TransportProto::Tcp:
    return impl_->exchange_pooled(
        impl_->tcp_pool, endpoint, query_wire, expected_id, timeout_ms,
        [](const UpstreamEndpoint &ep, NXDROP_TU::Clock::time_point dl) { return NXDROP_TU::open_tcp_conn(ep, dl); },
        [](const NXDROP_TU::PooledTcpConn &c, std::span<const std::byte> q, std::uint16_t id,
           NXDROP_TU::Clock::time_point dl) { return NXDROP_TU::tcp_exchange_on_conn(c, q, id, dl); },
        [](const NXDROP_TU::PooledTcpConn &) noexcept { return true; });

  case TransportProto::DoT:
    return impl_->exchange_pooled(
        impl_->dot_pool, endpoint, query_wire, expected_id, timeout_ms,
        [](const UpstreamEndpoint &ep, NXDROP_TU::Clock::time_point dl) { return NXDROP_TU::open_dot_conn(ep, dl); },
        [](const NXDROP_TU::PooledDotConn &c, std::span<const std::byte> q, std::uint16_t id,
           NXDROP_TU::Clock::time_point dl) { return NXDROP_TU::dot_exchange_on_conn(c, q, id, dl); },
        [](const NXDROP_TU::PooledDotConn &) noexcept { return true; });

  case TransportProto::DoH:
    return impl_->exchange_pooled(
        impl_->doh_pool, endpoint, query_wire, expected_id, timeout_ms,
        [](const UpstreamEndpoint &ep, NXDROP_TU::Clock::time_point dl) { return NXDROP_TU::open_doh_conn(ep, dl); },
        [](const NXDROP_TU::PooledDohConn &c, std::span<const std::byte> q, std::uint16_t id,
           NXDROP_TU::Clock::time_point dl) { return NXDROP_TU::doh_exchange_on_conn(c, q, id, dl); },
        [](const NXDROP_TU::PooledDohConn &c) noexcept {
          return !c.state->goaway_received && nghttp2_session_check_request_allowed(c.session.get()) != 0;
        });

  case TransportProto::DoQ:
    return impl_->exchange_pooled(
        impl_->doq_pool, endpoint, query_wire, expected_id, timeout_ms,
        [](const UpstreamEndpoint &ep, NXDROP_TU::Clock::time_point) { return NXDROP_TU::open_doq_conn(ep); },
        [](NXDROP_TU::PooledDoqConn &c, std::span<const std::byte> q, std::uint16_t id,
           NXDROP_TU::Clock::time_point dl) { return NXDROP_TU::doq_exchange_on_conn(c, q, id, dl); },
        [](const NXDROP_TU::PooledDoqConn &c) noexcept { return !c.base.closed; });

  case TransportProto::DoH3:
    return impl_->exchange_pooled(
        impl_->doh3_pool, endpoint, query_wire, expected_id, timeout_ms,
        [](const UpstreamEndpoint &ep, NXDROP_TU::Clock::time_point) { return NXDROP_TU::open_doh3_conn(ep); },
        [](NXDROP_TU::PooledDoh3Conn &c, std::span<const std::byte> q, std::uint16_t id,
           NXDROP_TU::Clock::time_point dl) { return NXDROP_TU::doh3_exchange_on_conn(c, q, id, dl); },
        [](const NXDROP_TU::PooledDoh3Conn &c) noexcept { return !c.base.closed; });

  case TransportProto::Udp:
    break;
  }
  return std::unexpected(
      Error{.code = ErrorCode::NotSupported, .sys_errno = 0, .message = "unsupported transport protocol"});
}

void ConnectionPool::prune_idle() {
  const auto now = NXDROP_TU::Clock::now();
  const auto timeout = impl_->idle_timeout();
  {
    const std::scoped_lock lock(impl_->udp_mu);
    NXDROP_TU::prune_udp_map(impl_->udp_pool, now, timeout);
  }
  const std::scoped_lock lock(impl_->mu);
  NXDROP_TU::prune_map(impl_->tcp_pool, now, timeout);
  NXDROP_TU::prune_map(impl_->dot_pool, now, timeout);
  NXDROP_TU::prune_map(impl_->doh_pool, now, timeout);
  NXDROP_TU::prune_map(impl_->doq_pool, now, timeout);
  NXDROP_TU::prune_map(impl_->doh3_pool, now, timeout);
}

void ConnectionPool::clear() {
  {
    const std::scoped_lock lock(impl_->udp_mu);
    impl_->udp_pool.clear();
  }
  const std::scoped_lock lock(impl_->mu);
  impl_->tcp_pool.clear();
  impl_->dot_pool.clear();
  impl_->doh_pool.clear();
  impl_->doq_pool.clear();
  impl_->doh3_pool.clear();
}

ConnectionPoolStats ConnectionPool::stats() const noexcept {
  return ConnectionPoolStats{
      .connections_created = impl_->connections_created.load(std::memory_order_relaxed),
      .connections_reused = impl_->connections_reused.load(std::memory_order_relaxed),
      .reconnect_retries = impl_->reconnect_retries.load(std::memory_order_relaxed),
  };
}

namespace detail {

Result<std::vector<std::byte>> fuzz_doh_client_wire(std::span<const std::byte> h2_wire, std::uint16_t expected_id) {
  auto state = std::make_unique<NXDROP_TU::DohPoolState>();
  nghttp2_session_callbacks *cbs = nullptr;
  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp2_callbacks failed"});
  }
  nghttp2_session_callbacks_set_on_header_callback(cbs, &NXDROP_TU::pool_doh_header_cb);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &NXDROP_TU::pool_doh_data_cb);
  nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &NXDROP_TU::pool_doh_stream_close_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &NXDROP_TU::pool_doh_frame_recv_cb);

  nghttp2_session *raw_sess = nullptr;
  const int rc = nghttp2_session_client_new(&raw_sess, cbs, state.get());
  nghttp2_session_callbacks_del(cbs);
  if (rc != 0 || raw_sess == nullptr) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp2_client_new failed"});
  }
  const NXDROP_TU::Nghttp2SessionPtr session(raw_sess);
  (void)nghttp2_submit_settings(session.get(), NGHTTP2_FLAG_NONE, nullptr, 0);

  const std::array<std::byte, 12> dummy_query{};
  state->query = dummy_query;
  state->query_offset = 0;
  const std::array<nghttp2_nv, 4> hdrs = {
      NXDROP_TU::make_h2_nv(":method", "POST"),
      NXDROP_TU::make_h2_nv(":scheme", "https"),
      NXDROP_TU::make_h2_nv(":authority", "fuzz.local"),
      NXDROP_TU::make_h2_nv(":path", "/dns-query"),
  };
  nghttp2_data_provider2 dp{};
  dp.source.ptr = state.get();
  dp.read_callback = &NXDROP_TU::pool_doh_body_read_cb;
  state->stream_id = nghttp2_submit_request2(session.get(), nullptr, hdrs.data(), hdrs.size(), &dp, nullptr);
  if (state->stream_id < 0) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp2 submit failed"});
  }

  // Drain client preface + request frames into memory so stream state is open.
  while (nghttp2_session_want_write(session.get()) != 0) {
    const std::uint8_t *chunk = nullptr;
    if (nghttp2_session_mem_send2(session.get(), &chunk) <= 0) {
      break;
    }
  }

  const auto *ptr = reinterpret_cast<const std::uint8_t *>(h2_wire.data());
  if (nghttp2_session_mem_recv2(session.get(), ptr, h2_wire.size()) < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "malformed DoH H2 wire"});
  }
  if (state->status_code != 200 || state->response_body.empty()) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "incomplete DoH H2 response"});
  }
  return NXDROP_TU::validate_dns_response(std::move(state->response_body), expected_id);
}

} // namespace detail

} // namespace nxdrop
