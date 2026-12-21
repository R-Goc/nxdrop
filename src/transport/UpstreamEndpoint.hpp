// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstdint>
#include <io/SocketUtil.hpp>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nxdrop {

enum class TransportProto : std::uint8_t {
  Udp = 0,
  Tcp = 1,
  DoT = 2,
  DoH = 3,
  DoQ = 4,
  DoH3 = 5,
};

constexpr std::size_t kTransportProtoCount = 6;

constexpr std::string_view transport_proto_name(TransportProto proto) noexcept {
  switch (proto) {
  case TransportProto::Udp:
    return "udp";
  case TransportProto::Tcp:
    return "tcp";
  case TransportProto::DoT:
    return "dot";
  case TransportProto::DoH:
    return "doh";
  case TransportProto::DoQ:
    return "doq";
  case TransportProto::DoH3:
    return "doh3";
  }
  return "unknown";
}

constexpr std::uint16_t default_transport_port(TransportProto proto) noexcept {
  switch (proto) {
  case TransportProto::Udp:
  case TransportProto::Tcp:
    return 53;
  case TransportProto::DoT:
  case TransportProto::DoQ:
    return 853;
  case TransportProto::DoH:
  case TransportProto::DoH3:
    return 443;
  }
  return 53;
}

struct UpstreamEndpoint {
  TransportProto proto{TransportProto::Udp};
  SocketAddr addr{};
  std::string host;
  std::uint16_t port{53};
  std::string path{"/dns-query"};
  bool insecure_skip_verify{false};

  UpstreamEndpoint() = default;

  // Implicit conversion from SocketAddr for UDP convenience (preserves existing UDP callers).
  // NOLINTNEXTLINE(hicpp-explicit-conversions,misc-explicit-constructor)
  UpstreamEndpoint(const SocketAddr &socket_addr) : addr(socket_addr), port(socket_addr.port()) {}

  [[nodiscard]] static UpstreamEndpoint from_socket_addr(const SocketAddr &socket_addr,
                                                         TransportProto transport = TransportProto::Udp,
                                                         std::string sni_host = {}, std::string doh_path = "/dns-query",
                                                         bool skip_verify = false);

  [[nodiscard]] bool valid() const noexcept { return addr.valid() || (!host.empty() && port > 0); }
};

[[nodiscard]] Result<UpstreamEndpoint> parse_upstream_url(std::string_view url);
[[nodiscard]] std::string format_upstream_url(const UpstreamEndpoint &endpoint);

[[nodiscard]] Result<std::vector<SocketAddr>>
resolve_hostname_via_bootstrap(std::string_view host, std::uint16_t port, std::span<const SocketAddr> bootstrap_servers,
                               int timeout_ms = 2000);

[[nodiscard]] Result<SocketAddr> resolve_endpoint_addr(const UpstreamEndpoint &endpoint,
                                                       std::span<const SocketAddr> bootstrap_servers = {},
                                                       int timeout_ms = 2000);

} // namespace nxdrop
