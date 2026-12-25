// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstdint>
#include <dns/DnsCache.hpp>
#include <dns/DnsMessage.hpp>
#include <io/IoBackend.hpp>
#include <io/SocketUtil.hpp>
#include <optional>
#include <resolver/ForwardingResolver.hpp>
#include <span>
#include <string>
#include <string_view>
#include <transport/UpstreamEndpoint.hpp>
#include <utility>
#include <vector>

namespace nxdrop {

struct ServerConfig {
  std::string listen_udp{"0.0.0.0:53"};
  std::uint32_t workers{0};
  bool reuse_port{true};
  IoBackendPreference io_backend{IoBackendPreference::Auto};
  BlockMode block_mode{BlockMode::NullIp};
  std::string block_ipv4;
  std::string block_ipv6;
  std::uint32_t blocked_response_ttl{kDefaultBlockedTtl};
  std::uint32_t ratelimit_qps{0};
  std::vector<std::string> allowed_clients;
  std::vector<std::string> disallowed_clients;
  std::vector<std::string> disallowed_domains;
  std::string tls_cert;
  std::string tls_key;
  std::string listen_tcp;
  std::string listen_dot;
  std::string listen_doh;
  std::string listen_doq;
  std::string listen_doh3;

  bool operator==(const ServerConfig &) const = default;
};

struct UpstreamsConfig {
  UpstreamPolicy policy{UpstreamPolicy::Fastest};
  int timeout_ms{2000};
  std::vector<UpstreamEndpoint> servers;
  std::vector<UpstreamEndpoint> fallbacks;
  std::vector<std::string> bootstrap;
  std::vector<UpstreamEndpoint> private_rdns;
  bool use_private_rdns{true};
  std::vector<ConditionalRule> conditional;
  bool edns_client_subnet{false};
  std::uint8_t ecs_ipv4_prefix{24};
  std::uint8_t ecs_ipv6_prefix{56};
  std::string ecs_custom_ip;
};

struct FilterListConfig {
  std::string name;
  std::string path;
  std::string url;
  bool enabled{true};
  bool whitelist{false};
  std::vector<std::string> clients;
  std::vector<std::string> tags;

  bool operator==(const FilterListConfig &) const = default;
};

struct BlockedServiceScheduleConfig {
  std::string service_id;
  std::vector<std::string> days;
  std::string start;
  std::string end;
  std::vector<std::string> clients;
  std::vector<std::string> tags;

  bool operator==(const BlockedServiceScheduleConfig &) const = default;
};

struct RulesConfig {
  std::vector<FilterListConfig> lists;
  std::vector<std::string> custom_rules;
  std::vector<std::string> blocked_services;
  std::vector<BlockedServiceScheduleConfig> service_schedules;
  bool safe_search_enabled{false};
  std::vector<std::string> safe_search_engines;
  std::string dhcp_leases_path;
  std::uint32_t update_interval_secs{3600};
  std::string lists_dir;
};

struct TrustedFilterList {
  std::string_view id;
  std::string_view name;
  std::string_view category;
  std::string_view description;
  std::string_view url;
  std::string_view homepage;
  bool recommended{false};
};

[[nodiscard]] std::span<const TrustedFilterList> trusted_filter_list_catalog() noexcept;

struct StaticClientConfig {
  std::string name;
  std::vector<std::string> ips;
  std::vector<std::string> cidrs;
  std::vector<std::string> tags;
  std::vector<std::string> upstreams;
  bool filtering_enabled{true};

  bool operator==(const StaticClientConfig &) const = default;
};

struct AdminConfig {
  bool enabled{true};
  std::string listen{"127.0.0.1:8080"};
  std::string auth_token;
  std::string auth_username;
  std::string auth_password_hash;
  std::string tls_cert;
  std::string tls_key;
  std::uint32_t session_ttl_secs{86400};
  std::string query_log_path;
  std::uint32_t query_log_flush_secs{60};
  bool query_log_compress{true};
  std::uint64_t query_log_max_bytes{0};
  std::uint32_t query_log_retention_days{30};
  std::string stats_path;

  bool operator==(const AdminConfig &) const = default;
};

enum class UpdateChannel : std::uint8_t {
  Stable,
  Prerelease,
};

struct UpdatesConfig {
  bool allow_self_update{true};
  bool auto_check{false};
  std::uint32_t check_interval_secs{86400};
  UpdateChannel channel{UpdateChannel::Stable};

  bool operator==(const UpdatesConfig &) const = default;
};

struct NxdropConfig {
  ServerConfig server{};
  UpstreamsConfig upstreams{};
  DnsCacheConfig cache{};
  RulesConfig rules{};
  std::vector<StaticClientConfig> clients;
  AdminConfig admin{};
  UpdatesConfig updates{};
};

[[nodiscard]] std::optional<UpstreamPolicy> parse_upstream_policy(std::string_view text) noexcept;
[[nodiscard]] constexpr std::string_view upstream_policy_name(UpstreamPolicy policy) noexcept {
  switch (policy) {
  case UpstreamPolicy::Fastest:
    return "fastest";
  case UpstreamPolicy::Parallel:
    return "parallel";
  case UpstreamPolicy::RoundRobin:
    return "round_robin";
  }
  return "fastest";
}

[[nodiscard]] std::optional<IoBackendPreference> parse_io_backend_preference(std::string_view text) noexcept;
[[nodiscard]] constexpr std::string_view io_backend_preference_name(IoBackendPreference pref) noexcept {
  switch (pref) {
  case IoBackendPreference::Auto:
    return "auto";
  case IoBackendPreference::IoUring:
    return "io_uring";
  case IoBackendPreference::Epoll:
    return "epoll";
  }
  return "auto";
}

[[nodiscard]] std::optional<BlockMode> parse_block_mode(std::string_view text) noexcept;
[[nodiscard]] constexpr std::string_view block_mode_name(BlockMode mode) noexcept {
  switch (mode) {
  case BlockMode::NullIp:
    return "null_ip";
  case BlockMode::NxDomain:
    return "nxdomain";
  case BlockMode::Refused:
    return "refused";
  case BlockMode::CustomIp:
    return "custom_ip";
  }
  return "null_ip";
}

[[nodiscard]] std::optional<UpdateChannel> parse_update_channel(std::string_view text) noexcept;
[[nodiscard]] constexpr std::string_view update_channel_name(UpdateChannel channel) noexcept {
  switch (channel) {
  case UpdateChannel::Stable:
    return "stable";
  case UpdateChannel::Prerelease:
    return "prerelease";
  }
  return "stable";
}

[[nodiscard]] Result<std::pair<std::string, std::uint16_t>> split_host_port(std::string_view spec,
                                                                            std::uint16_t default_port = 0);
[[nodiscard]] Result<SocketAddr> parse_host_port(std::string_view spec, std::uint16_t default_port = 0);

[[nodiscard]] NxdropConfig make_default_config(std::string_view config_path, std::string_view data_dir = {});
[[nodiscard]] Result<NxdropConfig> load_config_from_string(std::string_view toml_text);
[[nodiscard]] Result<NxdropConfig> load_config_from_file(const std::string &path);
[[nodiscard]] std::string serialize_config_to_toml(const NxdropConfig &cfg);
[[nodiscard]] std::string format_service_schedules_json(std::span<const BlockedServiceScheduleConfig> schedules);
[[nodiscard]] std::string format_config_json(const NxdropConfig &cfg, std::string_view config_path, bool writable);
[[nodiscard]] Status save_config_to_file(const std::string &path, std::string_view toml_text);

} // namespace nxdrop
