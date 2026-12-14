#include <transport/UpstreamEndpoint.hpp>

#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <string>
#include <utility>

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

Result<SocketAddr> resolve_endpoint_addr(const UpstreamEndpoint &endpoint) {
  if (endpoint.addr.valid()) {
    return endpoint.addr;
  }
  if (endpoint.host.empty() || endpoint.port == 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "endpoint has neither addr nor host"});
  }
  if (auto parsed = SocketAddr::parse(endpoint.host, endpoint.port); parsed.has_value()) {
    return *parsed;
  }

  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = (endpoint.proto == TransportProto::Udp || endpoint.proto == TransportProto::DoQ ||
                       endpoint.proto == TransportProto::DoH3)
                          ? SOCK_DGRAM
                          : SOCK_STREAM;

  const std::string port_str = std::to_string(endpoint.port);
  addrinfo *res = nullptr;
  if (::getaddrinfo(endpoint.host.c_str(), port_str.c_str(), &hints, &res) != 0 || res == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "getaddrinfo failed for upstream host"});
  }

  SocketAddr out{};
  std::memcpy(&out.storage, res->ai_addr, res->ai_addrlen);
  out.len = res->ai_addrlen;
  ::freeaddrinfo(res);
  return out;
}

} // namespace nxdrop
