// SPDX-License-Identifier: BSD-3-Clause

#include <transport/UpstreamEndpoint.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <dns/DnsMessage.hpp>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

[[nodiscard]] std::string socket_addr_ip_string(const SocketAddr &addr) {
  if (!addr.valid()) {
    return {};
  }
  if (addr.storage.ss_family == AF_INET) {
    sockaddr_in sin{};
    std::memcpy(&sin, &addr.storage, sizeof(sin));
    std::array<char, INET_ADDRSTRLEN> buf{};
    if (::inet_ntop(AF_INET, &sin.sin_addr, buf.data(), buf.size()) != nullptr) {
      return {buf.data()};
    }
  } else if (addr.storage.ss_family == AF_INET6) {
    sockaddr_in6 sin6{};
    std::memcpy(&sin6, &addr.storage, sizeof(sin6));
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (::inet_ntop(AF_INET6, &sin6.sin6_addr, buf.data(), buf.size()) != nullptr) {
      return {buf.data()};
    }
  }
  return {};
}

[[nodiscard]] Result<TransportProto> parse_scheme(std::string_view scheme) {
  if (scheme == "udp") {
    return TransportProto::Udp;
  }
  if (scheme == "tcp") {
    return TransportProto::Tcp;
  }
  if (scheme == "tls" || scheme == "dot") {
    return TransportProto::DoT;
  }
  if (scheme == "https" || scheme == "doh") {
    return TransportProto::DoH;
  }
  if (scheme == "quic" || scheme == "doq") {
    return TransportProto::DoQ;
  }
  if (scheme == "h3" || scheme == "doh3") {
    return TransportProto::DoH3;
  }
  return std::unexpected(
      Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unsupported upstream scheme"});
}

[[nodiscard]] Result<std::uint16_t> parse_port_str(std::string_view port_str) {
  if (port_str.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "empty port"});
  }
  std::uint32_t value = 0;
  const auto [ptr, ec] = std::from_chars(port_str.data(), port_str.data() + port_str.size(), value);
  if (ec != std::errc{} || ptr != port_str.data() + port_str.size() || value == 0 || value > 65535U) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid port"});
  }
  return static_cast<std::uint16_t>(value);
}

[[nodiscard]] Result<std::pair<std::string_view, std::uint16_t>> parse_authority(std::string_view authority,
                                                                                 std::uint16_t default_port) {
  if (authority.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "empty upstream host"});
  }

  if (authority.front() == '[') {
    const std::size_t close_bracket = authority.find(']');
    if (close_bracket == std::string_view::npos || close_bracket == 1) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "malformed bracketed IPv6 host"});
    }
    const std::string_view host = authority.substr(1, close_bracket - 1);
    const std::string_view rest = authority.substr(close_bracket + 1);
    if (rest.empty()) {
      return std::pair{host, default_port};
    }
    if (rest.front() != ':') {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unexpected trailing text after host"});
    }
    auto port_res = parse_port_str(rest.substr(1));
    if (!port_res) {
      return std::unexpected(port_res.error());
    }
    return std::pair{host, *port_res};
  }

  const std::size_t first_colon = authority.find(':');
  const std::size_t last_colon = authority.rfind(':');
  if (first_colon == std::string_view::npos) {
    return std::pair{authority, default_port};
  }
  if (first_colon != last_colon) {
    // Unbracketed IPv6 literal without port.
    return std::pair{authority, default_port};
  }

  const std::string_view host = authority.substr(0, first_colon);
  if (host.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "empty upstream host"});
  }
  auto port_res = parse_port_str(authority.substr(first_colon + 1));
  if (!port_res) {
    return std::unexpected(port_res.error());
  }
  return std::pair{host, *port_res};
}

using BootstrapClock = std::chrono::steady_clock;

constexpr std::size_t kMaxBootstrapCacheEntries = 256;
constexpr std::uint32_t kDefaultBootstrapTtlSecs = 60;
constexpr std::uint32_t kMinBootstrapTtlSecs = 1;
constexpr std::uint32_t kMaxBootstrapTtlSecs = 300;
constexpr std::size_t kMaxBootstrapUdpPacketSize = 4096;

struct BootstrapFdGuard {
  int fd{-1};
  explicit BootstrapFdGuard(int f) noexcept : fd(f) {}
  ~BootstrapFdGuard() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  BootstrapFdGuard(const BootstrapFdGuard &) = delete;
  BootstrapFdGuard &operator=(const BootstrapFdGuard &) = delete;
  BootstrapFdGuard(BootstrapFdGuard &&) = delete;
  BootstrapFdGuard &operator=(BootstrapFdGuard &&) = delete;
};

struct BootstrapCacheEntry {
  std::vector<std::string> ips;
  BootstrapClock::time_point expires_at;
};

struct BootstrapCache {
  std::mutex mu;
  std::unordered_map<std::string, BootstrapCacheEntry> entries;
};

[[nodiscard]] BootstrapCache &bootstrap_cache() {
  static BootstrapCache cache;
  return cache;
}

std::atomic<std::uint16_t> g_bootstrap_txid{0x4200U};

[[nodiscard]] std::string make_bootstrap_cache_key(std::string_view host,
                                                   std::span<const SocketAddr> bootstrap_servers) {
  std::string key;
  key.reserve(host.size() + 1U + (bootstrap_servers.size() * 24U));
  for (const char c : host) {
    key.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  key.push_back('|');
  for (const SocketAddr &srv : bootstrap_servers) {
    key.append(socket_addr_ip_string(srv));
    key.push_back(':');
    key.append(std::to_string(srv.port()));
    key.push_back(',');
  }
  return key;
}

[[nodiscard]] std::vector<SocketAddr> parse_ips_with_port(std::span<const std::string> ips, std::uint16_t port) {
  std::vector<SocketAddr> out;
  out.reserve(ips.size());
  for (const std::string &ip : ips) {
    if (auto parsed = SocketAddr::parse(ip, port); parsed.has_value()) {
      out.push_back(*parsed);
    }
  }
  return out;
}

[[nodiscard]] std::vector<SocketAddr> lookup_bootstrap_cache(const std::string &key, std::uint16_t port) {
  auto &cache = bootstrap_cache();
  const auto now = BootstrapClock::now();
  const std::scoped_lock lock(cache.mu);
  const auto it = cache.entries.find(key);
  if (it == cache.entries.end()) {
    return {};
  }
  if (now >= it->second.expires_at) {
    cache.entries.erase(it);
    return {};
  }
  return parse_ips_with_port(it->second.ips, port);
}

void store_bootstrap_cache(const std::string &key, std::vector<std::string> ips, std::uint32_t ttl_secs) {
  const std::uint32_t clamped = std::clamp(ttl_secs, kMinBootstrapTtlSecs, kMaxBootstrapTtlSecs);
  const auto now = BootstrapClock::now();
  auto &cache = bootstrap_cache();
  const std::scoped_lock lock(cache.mu);
  if (cache.entries.size() >= kMaxBootstrapCacheEntries) {
    std::erase_if(cache.entries, [now](const auto &kv) { return now >= kv.second.expires_at; });
    if (cache.entries.size() >= kMaxBootstrapCacheEntries) {
      cache.entries.clear();
    }
  }
  cache.entries.insert_or_assign(
      key, BootstrapCacheEntry{.ips = std::move(ips), .expires_at = now + std::chrono::seconds(clamped)});
}

[[nodiscard]] Result<std::vector<std::byte>> build_bootstrap_dns_query(std::string_view host, std::uint16_t qtype,
                                                                       std::uint16_t txid) {
  while (!host.empty() && host.back() == '.') {
    host.remove_suffix(1);
  }
  if (host.empty() || host.size() > kMaxDnsNameLen) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid hostname for bootstrap DNS"});
  }

  std::vector<std::byte> wire;
  wire.reserve(kDnsHeaderSize + host.size() + 6U);

  const auto push_u16 = [&wire](std::uint16_t v) {
    wire.push_back(static_cast<std::byte>((static_cast<unsigned>(v) >> 8U) & 0xFFU));
    wire.push_back(static_cast<std::byte>(static_cast<unsigned>(v) & 0xFFU));
  };

  push_u16(txid);
  push_u16(kDnsFlagRd);
  push_u16(1U); // QDCOUNT
  push_u16(0U); // ANCOUNT
  push_u16(0U); // NSCOUNT
  push_u16(0U); // ARCOUNT

  std::size_t pos = 0;
  while (pos < host.size()) {
    const std::size_t dot = host.find('.', pos);
    const std::size_t end = (dot == std::string_view::npos) ? host.size() : dot;
    const std::size_t label_len = end - pos;
    if (label_len == 0 || label_len > 63U) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid DNS label in hostname"});
    }
    wire.push_back(static_cast<std::byte>(label_len));
    for (std::size_t i = pos; i < end; ++i) {
      wire.push_back(static_cast<std::byte>(static_cast<unsigned char>(host[i])));
    }
    pos = (dot == std::string_view::npos) ? host.size() : (dot + 1U);
  }
  wire.push_back(std::byte{0});
  push_u16(qtype);
  push_u16(kDnsClassIn);
  return wire;
}

[[nodiscard]] Result<std::vector<std::byte>> exchange_bootstrap_udp(const SocketAddr &server,
                                                                    std::span<const std::byte> query_wire,
                                                                    std::uint16_t expected_id, int timeout_ms) {
  const int raw_fd = ::socket(server.family(), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (raw_fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "bootstrap UDP socket creation failed"});
  }
  const BootstrapFdGuard guard(raw_fd);

  ssize_t sent = 0;
  do {
    sent = ::sendto(guard.fd, query_wire.data(), query_wire.size(), 0, server.raw(), server.len);
  } while (sent < 0 && errno == EINTR);
  if (sent < 0 || static_cast<std::size_t>(sent) != query_wire.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "bootstrap UDP sendto failed"});
  }

  const int clamped_timeout = (timeout_ms > 0) ? timeout_ms : 2000;
  const auto deadline = BootstrapClock::now() + std::chrono::milliseconds(clamped_timeout);
  std::array<std::byte, kMaxBootstrapUdpPacketSize> recv_buf{};

  while (true) {
    const auto now = BootstrapClock::now();
    if (now >= deadline) {
      return std::unexpected(
          Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "bootstrap DNS timeout"});
    }
    const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    pollfd pfd{};
    pfd.fd = guard.fd;
    pfd.events = POLLIN;
    const int rc = ::poll(&pfd, 1, rem_ms > 0 ? static_cast<int>(rem_ms) : 1);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "bootstrap UDP poll failed"});
    }
    if (rc == 0) {
      return std::unexpected(
          Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "bootstrap DNS timeout"});
    }

    ssize_t n = 0;
    do {
      n = ::recvfrom(guard.fd, recv_buf.data(), recv_buf.size(), 0, nullptr, nullptr);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "bootstrap UDP recvfrom failed"});
    }

    const auto resp_span = std::span<const std::byte>(recv_buf.data(), static_cast<std::size_t>(n));
    DnsHeader hdr{};
    if (!parse_dns_header(resp_span, hdr) || hdr.id != expected_id || (hdr.flags & kDnsFlagQr) == 0) {
      continue;
    }
    return std::vector<std::byte>(resp_span.begin(), resp_span.end());
  }
}

struct BootstrapAnswer {
  std::vector<std::string> ips;
  std::uint32_t ttl_secs{kDefaultBootstrapTtlSecs};
};

[[nodiscard]] Result<BootstrapAnswer> query_bootstrap_qtype(const SocketAddr &server, std::string_view host,
                                                            std::uint16_t qtype, int timeout_ms) {
  const std::uint16_t txid = g_bootstrap_txid.fetch_add(1U, std::memory_order_relaxed);
  auto query = build_bootstrap_dns_query(host, qtype, txid);
  if (!query) {
    return std::unexpected(query.error());
  }
  auto resp = exchange_bootstrap_udp(server, *query, txid, timeout_ms);
  if (!resp) {
    return std::unexpected(resp.error());
  }
  DnsHeader hdr{};
  if (!parse_dns_header(*resp, hdr) || (hdr.flags & kDnsRcodeMask) != kDnsRcodeNoError) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "bootstrap DNS returned error rcode"});
  }
  BootstrapAnswer ans{};
  if (const auto st = extract_answer_ips(*resp, ans.ips); !st) {
    return std::unexpected(st.error());
  }
  if (ans.ips.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "bootstrap DNS returned no IP answers"});
  }
  if (const auto ttl = extract_min_ttl(*resp); ttl.has_value() && *ttl > 0) {
    ans.ttl_secs = *ttl;
  }
  return ans;
}

[[nodiscard]] Result<std::vector<SocketAddr>> resolve_via_getaddrinfo(std::string_view host, std::uint16_t port) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;

  const std::string host_str(host);
  const std::string port_str = std::to_string(port);
  addrinfo *res = nullptr;
  if (::getaddrinfo(host_str.c_str(), port_str.c_str(), &hints, &res) != 0 || res == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "getaddrinfo failed for upstream host"});
  }

  std::vector<SocketAddr> out;
  for (const addrinfo *cur = res; cur != nullptr; cur = cur->ai_next) {
    if (cur->ai_addr == nullptr || cur->ai_addrlen == 0 || cur->ai_addrlen > sizeof(sockaddr_storage)) {
      continue;
    }
    if (cur->ai_family != AF_INET && cur->ai_family != AF_INET6) {
      continue;
    }
    SocketAddr addr{};
    std::memcpy(&addr.storage, cur->ai_addr, cur->ai_addrlen);
    addr.len = cur->ai_addrlen;
    out.push_back(addr);
  }
  ::freeaddrinfo(res);
  if (out.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "getaddrinfo returned no usable addresses"});
  }
  return out;
}

} // namespace NXDROP_TU
} // namespace

UpstreamEndpoint UpstreamEndpoint::from_socket_addr(const SocketAddr &socket_addr, TransportProto transport,
                                                    std::string sni_host, std::string doh_path, bool skip_verify) {
  UpstreamEndpoint ep;
  ep.proto = transport;
  ep.addr = socket_addr;
  ep.port = socket_addr.port();
  ep.host = sni_host.empty() ? NXDROP_TU::socket_addr_ip_string(socket_addr) : std::move(sni_host);
  ep.path = doh_path.empty() ? std::string("/dns-query") : std::move(doh_path);
  ep.insecure_skip_verify = skip_verify;
  return ep;
}

Result<UpstreamEndpoint> parse_upstream_url(std::string_view url) {
  if (url.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "empty upstream URL"});
  }

  TransportProto proto = TransportProto::Udp;
  std::string_view rest = url;
  if (const std::size_t sep = url.find("://"); sep != std::string_view::npos) {
    auto scheme_res = NXDROP_TU::parse_scheme(url.substr(0, sep));
    if (!scheme_res) {
      return std::unexpected(scheme_res.error());
    }
    proto = *scheme_res;
    rest = url.substr(sep + 3);
  }

  std::string_view authority = rest;
  std::string_view path = "/dns-query";
  if (const std::size_t slash = rest.find('/'); slash != std::string_view::npos) {
    authority = rest.substr(0, slash);
    path = rest.substr(slash);
    if (path.empty()) {
      path = "/dns-query";
    }
  }

  auto auth_res = NXDROP_TU::parse_authority(authority, default_transport_port(proto));
  if (!auth_res) {
    return std::unexpected(auth_res.error());
  }

  UpstreamEndpoint ep;
  ep.proto = proto;
  ep.host = std::string(auth_res->first);
  ep.port = auth_res->second;
  ep.path = std::string(path);
  if (auto parsed_addr = SocketAddr::parse(ep.host, ep.port); parsed_addr.has_value()) {
    ep.addr = *parsed_addr;
  }
  return ep;
}

std::string format_upstream_url(const UpstreamEndpoint &endpoint) {
  std::string_view scheme = "udp";
  switch (endpoint.proto) {
  case TransportProto::Udp:
    scheme = "udp";
    break;
  case TransportProto::Tcp:
    scheme = "tcp";
    break;
  case TransportProto::DoT:
    scheme = "tls";
    break;
  case TransportProto::DoH:
    scheme = "https";
    break;
  case TransportProto::DoQ:
    scheme = "quic";
    break;
  case TransportProto::DoH3:
    scheme = "h3";
    break;
  }

  std::string host = !endpoint.host.empty() ? endpoint.host : NXDROP_TU::socket_addr_ip_string(endpoint.addr);
  std::uint16_t port = default_transport_port(endpoint.proto);
  if (endpoint.port != 0) {
    port = endpoint.port;
  } else if (endpoint.addr.valid()) {
    port = endpoint.addr.port();
  }

  std::string out;
  out.reserve(scheme.size() + host.size() + 16U);
  out.append(scheme);
  out.append("://");
  const bool needs_brackets = host.contains(':') && (host.empty() || host.front() != '[');
  if (needs_brackets) {
    out.push_back('[');
    out.append(host);
    out.push_back(']');
  } else {
    out.append(host);
  }
  out.push_back(':');
  out.append(std::to_string(port));

  if (endpoint.proto == TransportProto::DoH || endpoint.proto == TransportProto::DoH3) {
    if (endpoint.path.empty()) {
      out.append("/dns-query");
    } else {
      if (endpoint.path.front() != '/') {
        out.push_back('/');
      }
      out.append(endpoint.path);
    }
  }
  return out;
}

Result<std::vector<SocketAddr>> resolve_hostname_via_bootstrap(std::string_view host, std::uint16_t port,
                                                               std::span<const SocketAddr> bootstrap_servers,
                                                               int timeout_ms) {
  if (host.empty() || port == 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "hostname or port is empty"});
  }
  if (auto parsed = SocketAddr::parse(host, port); parsed.has_value()) {
    return std::vector<SocketAddr>{*parsed};
  }

  if (!bootstrap_servers.empty()) {
    const std::string cache_key = NXDROP_TU::make_bootstrap_cache_key(host, bootstrap_servers);
    if (auto cached = NXDROP_TU::lookup_bootstrap_cache(cache_key, port); !cached.empty()) {
      return cached;
    }

    for (const SocketAddr &server : bootstrap_servers) {
      if (!server.valid()) {
        continue;
      }
      for (const std::uint16_t qtype : {kDnsTypeA, kDnsTypeAaaa}) {
        auto ans = NXDROP_TU::query_bootstrap_qtype(server, host, qtype, timeout_ms);
        if (!ans) {
          continue;
        }
        auto addrs = NXDROP_TU::parse_ips_with_port(ans->ips, port);
        if (!addrs.empty()) {
          NXDROP_TU::store_bootstrap_cache(cache_key, std::move(ans->ips), ans->ttl_secs);
          return addrs;
        }
      }
    }
  }

  return NXDROP_TU::resolve_via_getaddrinfo(host, port);
}

Result<SocketAddr> resolve_endpoint_addr(const UpstreamEndpoint &endpoint,
                                         std::span<const SocketAddr> bootstrap_servers, int timeout_ms) {
  if (endpoint.addr.valid()) {
    return endpoint.addr;
  }
  if (endpoint.host.empty() || endpoint.port == 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "endpoint has neither addr nor host"});
  }
  auto addrs = resolve_hostname_via_bootstrap(endpoint.host, endpoint.port, bootstrap_servers, timeout_ms);
  if (!addrs) {
    return std::unexpected(addrs.error());
  }
  return addrs->front();
}

} // namespace nxdrop
