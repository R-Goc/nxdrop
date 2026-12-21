// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <io/SocketUtil.hpp>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <transport/UpstreamEndpoint.hpp>
#include <unordered_map>
#include <vector>

namespace nxdrop {

enum class IpFamily : std::uint8_t {
  None = 0,
  V4,
  V6,
};

struct IpAddr {
  IpFamily family{IpFamily::None};
  std::array<std::uint8_t, 16> bytes{};

  [[nodiscard]] static Result<IpAddr> parse(std::string_view text) noexcept;
  [[nodiscard]] static IpAddr from_socket_addr(const SocketAddr &addr) noexcept;

  [[nodiscard]] constexpr bool valid() const noexcept { return family != IpFamily::None; }
  [[nodiscard]] constexpr std::size_t byte_len() const noexcept {
    if (family == IpFamily::V4) {
      return 4;
    }
    if (family == IpFamily::V6) {
      return 16;
    }
    return 0;
  }

  [[nodiscard]] std::string to_string() const;

  constexpr bool operator==(const IpAddr &) const = default;
};

struct IpAddrHash {
  [[nodiscard]] std::size_t operator()(const IpAddr &addr) const noexcept;
};

struct CidrPrefix {
  IpAddr network{};
  std::uint8_t prefix_len{0};

  [[nodiscard]] static Result<CidrPrefix> parse(std::string_view text) noexcept;
  [[nodiscard]] bool contains(const IpAddr &addr) const noexcept;

  constexpr bool operator==(const CidrPrefix &) const = default;
};

struct ClientDefinition {
  std::string name;
  std::vector<IpAddr> ips;
  std::vector<CidrPrefix> cidrs;
  std::vector<std::string> tags;
  bool filtering_enabled{true};
  std::vector<UpstreamEndpoint> upstreams{}; // NOLINT(readability-redundant-member-init)
  std::uint64_t upstream_group_hash{0};
};

struct ClientContext {
  IpAddr ip{};
  std::string name;
  std::vector<std::string> tags;
  bool filtering_enabled{true};
  std::vector<UpstreamEndpoint> upstreams{}; // NOLINT(readability-redundant-member-init)
  std::uint64_t upstream_group_hash{0};

  [[nodiscard]] bool has_tag(std::string_view tag) const noexcept;
};

[[nodiscard]] std::uint64_t hash_upstream_group(std::span<const UpstreamEndpoint> endpoints);

struct DhcpLease {
  IpAddr ip{};
  std::string name;
};

enum class ClientMatcherKind : std::uint8_t {
  Ip = 0,
  Cidr,
  Name,
};

struct ClientMatcherEntry {
  ClientMatcherKind kind{ClientMatcherKind::Name};
  bool negated{false};
  IpAddr ip{};
  CidrPrefix cidr{};
  std::string name;

  bool operator==(const ClientMatcherEntry &) const = default;
};

[[nodiscard]] Result<ClientMatcherEntry> parse_client_spec_entry(std::string_view token);

[[nodiscard]] bool matches_client_spec(std::span<const ClientMatcherEntry> entries,
                                       const ClientContext *client) noexcept;

class ClientRegistry {
public:
  void add_client(ClientDefinition def);
  void replace_static_clients(std::vector<ClientDefinition> defs);
  std::size_t load_dhcp_leases(std::string_view contents);
  [[nodiscard]] Result<bool> reload_dhcp_leases_if_changed(const std::string &path);
  void cache_rdns_name(const IpAddr &ip, std::string_view hostname);

  [[nodiscard]] ClientContext resolve(const IpAddr &ip) const;
  [[nodiscard]] ClientContext resolve(const SocketAddr &peer) const;
  [[nodiscard]] std::vector<ClientDefinition> list_clients() const;
  [[nodiscard]] std::vector<DhcpLease> list_leases() const;
  [[nodiscard]] std::size_t client_count() const;
  [[nodiscard]] std::size_t lease_count() const;

private:
  mutable std::shared_mutex mu_;
  std::vector<ClientDefinition> clients_;
  std::unordered_map<IpAddr, std::string, IpAddrHash> dhcp_leases_;
  std::unordered_map<IpAddr, std::string, IpAddrHash> rdns_cache_;
  bool has_dhcp_stat_{false};
  std::int64_t last_dhcp_mtime_sec_{0};
  std::int64_t last_dhcp_mtime_nsec_{0};
  std::int64_t last_dhcp_size_{0};
};

} // namespace nxdrop
