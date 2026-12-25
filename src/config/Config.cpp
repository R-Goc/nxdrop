// SPDX-License-Identifier: BSD-3-Clause

#include <config/Config.hpp>

#include <admin/PasswordHash.hpp>
#include <array>
#include <cctype>
#include <charconv>
#include <common/FileUtil.hpp>
#include <cstdio>
#include <filesystem>
#include <format>
#include <limits>
#include <obs/QueryLog.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/ServiceCatalog.hpp>
#include <span>
#include <toml++/toml.hpp>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

[[nodiscard]] std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const char c : s) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

[[nodiscard]] std::string normalize_acl_domain(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) {
    s.remove_suffix(1);
  }
  while (!s.empty() && s.back() == '.') {
    s.remove_suffix(1);
  }
  return to_lower_ascii(s);
}

[[nodiscard]] Status parse_client_acl_array(const toml::table &tbl, std::string_view key,
                                            std::vector<std::string> &out) {
  const toml::array *arr = tbl[key].as_array();
  if (arr == nullptr) {
    return {};
  }
  for (const toml::node &elem : *arr) {
    const auto s = elem.value<std::string>();
    if (!s.has_value() || s->empty()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "server client access list entries must be non-empty strings"});
    }
    if (s->contains('/')) {
      if (const auto cidr = CidrPrefix::parse(*s); !cidr) {
        return std::unexpected(cidr.error());
      }
    } else {
      if (const auto ip = IpAddr::parse(*s); !ip) {
        return std::unexpected(ip.error());
      }
    }
    out.push_back(*s);
  }
  return {};
}

[[nodiscard]] Status parse_domain_acl_array(const toml::table &tbl, std::string_view key,
                                            std::vector<std::string> &out) {
  const toml::array *arr = tbl[key].as_array();
  if (arr == nullptr) {
    return {};
  }
  for (const toml::node &elem : *arr) {
    const auto s = elem.value<std::string>();
    if (!s.has_value()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "server.disallowed_domains entries must be strings"});
    }
    std::string norm = normalize_acl_domain(*s);
    if (norm.empty()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "server.disallowed_domains entries must not be empty"});
    }
    out.push_back(std::move(norm));
  }
  return {};
}

[[nodiscard]] Status validate_server_block_config(const ServerConfig &cfg) {
  if (!cfg.block_ipv4.empty()) {
    const auto ip = IpAddr::parse(cfg.block_ipv4);
    if (!ip || ip->family != IpFamily::V4) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "server.block_ipv4 must be a valid IPv4 address"});
    }
  }
  if (!cfg.block_ipv6.empty()) {
    const auto ip = IpAddr::parse(cfg.block_ipv6);
    if (!ip || ip->family != IpFamily::V6) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "server.block_ipv6 must be a valid IPv6 address"});
    }
  }
  if (cfg.block_mode == BlockMode::CustomIp && cfg.block_ipv4.empty() && cfg.block_ipv6.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "server.block_mode = custom_ip requires block_ipv4 and/or block_ipv6"});
  }
  return {};
}

[[nodiscard]] Status parse_server_table(const toml::table &tbl, ServerConfig &out) {
  if (const auto v = tbl["listen_udp"].value<std::string>(); v.has_value()) {
    out.listen_udp = *v;
  }
  if (const auto v = tbl["workers"].value<std::int64_t>(); v.has_value()) {
    if (*v < 0 || *v > 1024) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "server.workers out of range"});
    }
    out.workers = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["reuse_port"].value<bool>(); v.has_value()) {
    out.reuse_port = *v;
  }
  if (const auto v = tbl["io_backend"].value<std::string>(); v.has_value()) {
    const auto pref = parse_io_backend_preference(*v);
    if (!pref.has_value()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid server.io_backend"});
    }
    out.io_backend = *pref;
  }
  if (const auto v = tbl["block_mode"].value<std::string>(); v.has_value()) {
    const auto mode = parse_block_mode(*v);
    if (!mode.has_value()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid server.block_mode"});
    }
    out.block_mode = *mode;
  }
  if (const auto v = tbl["block_ipv4"].value<std::string>(); v.has_value()) {
    out.block_ipv4 = *v;
  }
  if (const auto v = tbl["block_ipv6"].value<std::string>(); v.has_value()) {
    out.block_ipv6 = *v;
  }
  if (const auto v = tbl["blocked_response_ttl"].value<std::int64_t>(); v.has_value()) {
    constexpr std::int64_t kMaxBlockedResponseTtl = 86400;
    if (*v < 0 || *v > kMaxBlockedResponseTtl) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "server.blocked_response_ttl out of range (0..86400)"});
    }
    out.blocked_response_ttl = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["ratelimit_qps"].value<std::int64_t>(); v.has_value()) {
    constexpr std::int64_t kMaxRateLimitQps = std::numeric_limits<std::uint32_t>::max();
    if (*v < 0 || *v > kMaxRateLimitQps) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "server.ratelimit_qps out of range"});
    }
    out.ratelimit_qps = static_cast<std::uint32_t>(*v);
  }
  if (const auto st = validate_server_block_config(out); !st) {
    return st;
  }
  if (const auto st = parse_client_acl_array(tbl, "allowed_clients", out.allowed_clients); !st) {
    return st;
  }
  if (const auto st = parse_client_acl_array(tbl, "disallowed_clients", out.disallowed_clients); !st) {
    return st;
  }
  if (const auto st = parse_domain_acl_array(tbl, "disallowed_domains", out.disallowed_domains); !st) {
    return st;
  }
  if (const auto v = tbl["tls_cert"].value<std::string>(); v.has_value()) {
    out.tls_cert = *v;
  }
  if (const auto v = tbl["tls_key"].value<std::string>(); v.has_value()) {
    out.tls_key = *v;
  }
  if (const auto v = tbl["listen_tcp"].value<std::string>(); v.has_value()) {
    out.listen_tcp = *v;
  }
  if (const auto v = tbl["listen_dot"].value<std::string>(); v.has_value()) {
    out.listen_dot = *v;
  }
  if (const auto v = tbl["listen_doh"].value<std::string>(); v.has_value()) {
    out.listen_doh = *v;
  }
  if (const auto v = tbl["listen_doq"].value<std::string>(); v.has_value()) {
    out.listen_doq = *v;
  }
  if (const auto v = tbl["listen_doh3"].value<std::string>(); v.has_value()) {
    out.listen_doh3 = *v;
  }
  return {};
}

[[nodiscard]] Status parse_upstream_endpoint_array(const toml::array &arr, std::string_view err_msg,
                                                   std::vector<UpstreamEndpoint> &out) {
  for (const toml::node &elem : arr) {
    const auto url = elem.value<std::string>();
    if (!url.has_value()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = err_msg});
    }
    auto ep = parse_upstream_url(*url);
    if (!ep) {
      return std::unexpected(ep.error());
    }
    out.push_back(std::move(*ep));
  }
  return {};
}

[[nodiscard]] Status parse_bootstrap_array(const toml::array &arr, std::vector<std::string> &out) {
  for (const toml::node &elem : arr) {
    const auto entry = elem.value<std::string>();
    if (!entry.has_value()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "upstreams.bootstrap entries must be strings"});
    }
    const auto addr = parse_host_port(*entry, 53);
    if (!addr) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "upstreams.bootstrap entry must be a valid IP or ip:port"});
    }
    out.push_back(*entry);
  }
  return {};
}

[[nodiscard]] Status parse_upstreams_ecs_fields(const toml::table &tbl, UpstreamsConfig &out) {
  if (const auto v = tbl["edns_client_subnet"].value<bool>(); v.has_value()) {
    out.edns_client_subnet = *v;
  }
  if (const auto v = tbl["ecs_ipv4_prefix"].value<std::int64_t>(); v.has_value()) {
    if (*v < 0 || *v > 32) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "upstreams.ecs_ipv4_prefix out of range (0..32)"});
    }
    out.ecs_ipv4_prefix = static_cast<std::uint8_t>(*v);
  }
  if (const auto v = tbl["ecs_ipv6_prefix"].value<std::int64_t>(); v.has_value()) {
    if (*v < 0 || *v > 128) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "upstreams.ecs_ipv6_prefix out of range (0..128)"});
    }
    out.ecs_ipv6_prefix = static_cast<std::uint8_t>(*v);
  }
  if (const auto v = tbl["ecs_custom_ip"].value<std::string>(); v.has_value()) {
    if (!v->empty() && !IpAddr::parse(*v).has_value()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "upstreams.ecs_custom_ip must be empty or a valid IPv4/IPv6 address"});
    }
    out.ecs_custom_ip = *v;
  }
  return {};
}

[[nodiscard]] Status parse_upstreams_table(const toml::table &tbl, UpstreamsConfig &out) {
  if (const auto v = tbl["policy"].value<std::string>(); v.has_value()) {
    const auto pol = parse_upstream_policy(*v);
    if (!pol.has_value()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid upstreams.policy"});
    }
    out.policy = *pol;
  }
  if (const auto v = tbl["timeout_ms"].value<std::int64_t>(); v.has_value()) {
    if (*v <= 0 || *v > 60000) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "upstreams.timeout_ms out of range"});
    }
    out.timeout_ms = static_cast<int>(*v);
  }
  if (const auto st = parse_upstreams_ecs_fields(tbl, out); !st) {
    return st;
  }
  if (const toml::array *servers = tbl["servers"].as_array(); servers != nullptr) {
    if (const auto st =
            parse_upstream_endpoint_array(*servers, "upstreams.servers entries must be strings", out.servers);
        !st) {
      return st;
    }
  }
  if (const toml::array *fallbacks = tbl["fallbacks"].as_array(); fallbacks != nullptr) {
    if (const auto st =
            parse_upstream_endpoint_array(*fallbacks, "upstreams.fallbacks entries must be strings", out.fallbacks);
        !st) {
      return st;
    }
  }
  if (const toml::array *bootstrap = tbl["bootstrap"].as_array(); bootstrap != nullptr) {
    if (const auto st = parse_bootstrap_array(*bootstrap, out.bootstrap); !st) {
      return st;
    }
  }
  if (const auto v = tbl["use_private_rdns"].value<bool>(); v.has_value()) {
    out.use_private_rdns = *v;
  }
  if (const toml::array *private_rdns = tbl["private_rdns"].as_array(); private_rdns != nullptr) {
    if (const auto st = parse_upstream_endpoint_array(*private_rdns, "upstreams.private_rdns entries must be strings",
                                                      out.private_rdns);
        !st) {
      return st;
    }
  }
  if (const toml::array *conds = tbl["conditional"].as_array(); conds != nullptr) {
    for (const toml::node &node : *conds) {
      const toml::table *ctbl = node.as_table();
      if (ctbl == nullptr) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "upstreams.conditional entries must be tables"});
      }
      const auto domain = (*ctbl)["domain"].value<std::string>();
      const toml::array *cservers = (*ctbl)["servers"].as_array();
      if (!domain.has_value() || domain->empty() || cservers == nullptr || cservers->empty()) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "upstreams.conditional requires domain and non-empty servers"});
      }
      ConditionalRule rule;
      rule.domain_suffix = *domain;
      if (const auto st =
              parse_upstream_endpoint_array(*cservers, "conditional servers entries must be strings", rule.upstreams);
          !st) {
        return st;
      }
      out.conditional.push_back(std::move(rule));
    }
  }
  return {};
}

[[nodiscard]] Status parse_cache_table(const toml::table &tbl, DnsCacheConfig &out) {
  if (const auto v = tbl["shard_count"].value<std::int64_t>(); v.has_value()) {
    if (*v <= 0 || *v > 1024) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "cache.shard_count out of range"});
    }
    out.shard_count = static_cast<std::size_t>(*v);
  }
  if (const auto v = tbl["max_entries_per_shard"].value<std::int64_t>(); v.has_value()) {
    if (*v <= 0) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "cache.max_entries_per_shard must be positive"});
    }
    out.max_entries_per_shard = static_cast<std::size_t>(*v);
  }
  if (const auto v = tbl["stale_grace_secs"].value<std::int64_t>(); v.has_value()) {
    if (*v < 0) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "cache.stale_grace_secs must be non-negative"});
    }
    out.stale_grace_secs = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["stale_reply_ttl_secs"].value<std::int64_t>(); v.has_value()) {
    if (*v < 0) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "cache.stale_reply_ttl_secs must be non-negative"});
    }
    out.stale_reply_ttl_secs = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["min_ttl_secs"].value<std::int64_t>(); v.has_value()) {
    if (*v < 0) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "cache.min_ttl_secs must be non-negative"});
    }
    out.min_ttl_secs = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["max_ttl_secs"].value<std::int64_t>(); v.has_value()) {
    if (*v <= 0) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "cache.max_ttl_secs must be positive"});
    }
    out.max_ttl_secs = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["optimistic"].value<bool>(); v.has_value()) {
    out.optimistic = *v;
  }
  if (const auto v = tbl["optimistic_max_age_secs"].value<std::int64_t>(); v.has_value()) {
    if (*v < 0) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "cache.optimistic_max_age_secs must be non-negative"});
    }
    out.optimistic_max_age_secs = static_cast<std::uint32_t>(*v);
  }
  if (out.max_ttl_secs > 0 && out.min_ttl_secs > out.max_ttl_secs) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "cache.min_ttl_secs must not exceed cache.max_ttl_secs"});
  }
  return {};
}

[[nodiscard]] Status parse_string_array(const toml::table &tbl, std::string_view key, std::vector<std::string> &out);

[[nodiscard]] Status parse_service_schedules_array(const toml::table &tbl, RulesConfig &out) {
  const toml::array *schedules = tbl["service_schedules"].as_array();
  if (schedules == nullptr) {
    return {};
  }
  for (const toml::node &node : *schedules) {
    const toml::table *stbl = node.as_table();
    if (stbl == nullptr) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "rules.service_schedules entries must be tables"});
    }
    BlockedServiceScheduleConfig sched;
    sched.service_id = (*stbl)["service_id"].value_or(std::string{});
    if (sched.service_id.empty() || find_blocked_service(sched.service_id) == nullptr) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = std::format("unknown blocked service id '{}'", sched.service_id)});
    }
    if (const auto st = parse_string_array(*stbl, "days", sched.days); !st) {
      return st;
    }
    sched.start = (*stbl)["start"].value_or(std::string{});
    sched.end = (*stbl)["end"].value_or(std::string{});
    if (const auto win = parse_service_schedule_window(sched.days, sched.start, sched.end); !win) {
      return std::unexpected(win.error());
    }
    if (const auto st = parse_string_array(*stbl, "clients", sched.clients); !st) {
      return st;
    }
    if (const auto st = parse_string_array(*stbl, "tags", sched.tags); !st) {
      return st;
    }
    out.service_schedules.push_back(std::move(sched));
  }
  return {};
}

[[nodiscard]] Status parse_rules_services_fields(const toml::table &tbl, RulesConfig &out) {
  if (const toml::array *services = tbl["blocked_services"].as_array(); services != nullptr) {
    for (const toml::node &elem : *services) {
      const auto svc = elem.value<std::string>();
      if (!svc.has_value() || svc->empty()) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "rules.blocked_services entries must be non-empty strings"});
      }
      if (find_blocked_service(*svc) == nullptr) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = std::format("unknown blocked service id '{}'", *svc)});
      }
      out.blocked_services.push_back(*svc);
    }
  }
  if (const auto st = parse_service_schedules_array(tbl, out); !st) {
    return st;
  }
  if (const auto v = tbl["safe_search_enabled"].value<bool>(); v.has_value()) {
    out.safe_search_enabled = *v;
  }
  if (const toml::array *engines = tbl["safe_search_engines"].as_array(); engines != nullptr) {
    for (const toml::node &elem : *engines) {
      const auto eng = elem.value<std::string>();
      if (!eng.has_value() || eng->empty()) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "rules.safe_search_engines entries must be non-empty strings"});
      }
      if (find_safe_search_engine(*eng) == nullptr) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = std::format("unknown safe search engine id '{}'", *eng)});
      }
      out.safe_search_engines.push_back(*eng);
    }
  }
  return {};
}

[[nodiscard]] Status parse_rules_table(const toml::table &tbl, RulesConfig &out) {
  if (const auto v = tbl["update_interval_secs"].value<std::int64_t>(); v.has_value()) {
    constexpr std::int64_t kMaxUpdateIntervalSecs = 2592000;
    if (*v < 0 || *v > kMaxUpdateIntervalSecs) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "rules.update_interval_secs out of range (0..2592000)"});
    }
    out.update_interval_secs = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["lists_dir"].value<std::string>(); v.has_value()) {
    out.lists_dir = *v;
  }
  if (const auto v = tbl["dhcp_leases_path"].value<std::string>(); v.has_value()) {
    out.dhcp_leases_path = *v;
  }
  if (const toml::array *custom = tbl["custom_rules"].as_array(); custom != nullptr) {
    for (const toml::node &elem : *custom) {
      const auto rule = elem.value<std::string>();
      if (!rule.has_value()) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "rules.custom_rules entries must be strings"});
      }
      out.custom_rules.push_back(*rule);
    }
  }
  if (const auto st = parse_rules_services_fields(tbl, out); !st) {
    return st;
  }
  if (const toml::array *lists = tbl["lists"].as_array(); lists != nullptr) {
    for (const toml::node &node : *lists) {
      const toml::table *ltbl = node.as_table();
      if (ltbl == nullptr) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "rules.lists entries must be tables"});
      }
      const auto path = (*ltbl)["path"].value<std::string>();
      if (!path.has_value() || path->empty()) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "rules.lists entry requires non-empty path"});
      }
      FilterListConfig fl;
      fl.name = (*ltbl)["name"].value_or(std::string{});
      fl.path = *path;
      fl.url = (*ltbl)["url"].value_or(std::string{});
      fl.enabled = (*ltbl)["enabled"].value_or(true);
      fl.whitelist = (*ltbl)["whitelist"].value_or(false);
      if (const auto st = parse_string_array(*ltbl, "clients", fl.clients); !st) {
        return st;
      }
      if (const auto st = parse_string_array(*ltbl, "tags", fl.tags); !st) {
        return st;
      }
      out.lists.push_back(std::move(fl));
    }
  }
  return {};
}

[[nodiscard]] Status parse_string_array(const toml::table &tbl, std::string_view key, std::vector<std::string> &out) {
  if (const toml::array *arr = tbl[key].as_array(); arr != nullptr) {
    for (const toml::node &elem : *arr) {
      const auto s = elem.value<std::string>();
      if (!s.has_value()) {
        return std::unexpected(Error{
            .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "client array entries must be strings"});
      }
      out.push_back(*s);
    }
  }
  return {};
}

[[nodiscard]] Status parse_clients_array(const toml::array &arr, std::vector<StaticClientConfig> &out) {
  for (const toml::node &node : arr) {
    const toml::table *ctbl = node.as_table();
    if (ctbl == nullptr) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "clients entries must be tables"});
    }
    StaticClientConfig client;
    client.name = (*ctbl)["name"].value_or(std::string{});
    if (const auto st = parse_string_array(*ctbl, "ips", client.ips); !st) {
      return st;
    }
    if (const auto st = parse_string_array(*ctbl, "cidrs", client.cidrs); !st) {
      return st;
    }
    if (const auto st = parse_string_array(*ctbl, "tags", client.tags); !st) {
      return st;
    }
    if (const auto st = parse_string_array(*ctbl, "upstreams", client.upstreams); !st) {
      return st;
    }
    for (const std::string &url : client.upstreams) {
      if (const auto ep = parse_upstream_url(url); !ep) {
        return std::unexpected(ep.error());
      }
    }
    client.filtering_enabled = (*ctbl)["filtering_enabled"].value_or(true);
    out.push_back(std::move(client));
  }
  return {};
}

[[nodiscard]] Status parse_admin_table(const toml::table &tbl, AdminConfig &out) {
  if (const auto v = tbl["enabled"].value<bool>(); v.has_value()) {
    out.enabled = *v;
  }
  if (const auto v = tbl["listen"].value<std::string>(); v.has_value()) {
    out.listen = *v;
  }
  if (const auto v = tbl["auth_token"].value<std::string>(); v.has_value()) {
    out.auth_token = *v;
  }
  if (const auto v = tbl["auth_username"].value<std::string>(); v.has_value()) {
    out.auth_username = *v;
  }
  if (const auto v = tbl["auth_password_hash"].value<std::string>(); v.has_value()) {
    out.auth_password_hash = *v;
  }
  if (const auto v = tbl["tls_cert"].value<std::string>(); v.has_value()) {
    out.tls_cert = *v;
  }
  if (const auto v = tbl["tls_key"].value<std::string>(); v.has_value()) {
    out.tls_key = *v;
  }
  if (const auto v = tbl["session_ttl_secs"].value<std::int64_t>(); v.has_value()) {
    constexpr std::int64_t kMinSessionTtlSecs = 60;
    constexpr std::int64_t kMaxSessionTtlSecs = 2592000;
    if (*v < kMinSessionTtlSecs || *v > kMaxSessionTtlSecs) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "admin.session_ttl_secs out of range (60..2592000)"});
    }
    out.session_ttl_secs = static_cast<std::uint32_t>(*v);
  }
  if (!out.auth_password_hash.empty() || !out.auth_username.empty()) {
    if (out.auth_username.empty()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "admin.auth_username must be set when admin.auth_password_hash is set"});
    }
    if (out.auth_password_hash.empty()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "admin.auth_password_hash must be set when admin.auth_username is set"});
    }
    if (!is_valid_argon2id_phc(out.auth_password_hash)) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "admin.auth_password_hash must be a valid Argon2id PHC string"});
    }
  }
  if (out.tls_cert.empty() != out.tls_key.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "admin.tls_cert and admin.tls_key must both be set or both be empty"});
  }
  if (const auto v = tbl["query_log_path"].value<std::string>(); v.has_value()) {
    out.query_log_path = *v;
  }
  if (const auto v = tbl["query_log_flush_secs"].value<std::int64_t>(); v.has_value()) {
    constexpr std::int64_t kMaxQueryLogFlushSecs = 86400;
    if (*v < 0 || *v > kMaxQueryLogFlushSecs) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "admin.query_log_flush_secs out of range (0..86400)"});
    }
    out.query_log_flush_secs = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["query_log_compress"].value<bool>(); v.has_value()) {
    out.query_log_compress = *v;
  }
  if (const auto v = tbl["query_log_max_bytes"].value<std::int64_t>(); v.has_value()) {
    if (*v < 0) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "admin.query_log_max_bytes must be non-negative"});
    }
    out.query_log_max_bytes = static_cast<std::uint64_t>(*v);
  }
  if (const auto v = tbl["query_log_retention_days"].value<std::int64_t>(); v.has_value()) {
    constexpr std::int64_t kMaxQueryLogRetentionDays = 3650;
    if (*v < 0 || *v > kMaxQueryLogRetentionDays) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "admin.query_log_retention_days out of range (0..3650)"});
    }
    out.query_log_retention_days = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["stats_path"].value<std::string>(); v.has_value()) {
    out.stats_path = *v;
  }
  return {};
}

[[nodiscard]] Status parse_updates_table(const toml::table &tbl, UpdatesConfig &out) {
  if (const auto v = tbl["allow_self_update"].value<bool>(); v.has_value()) {
    out.allow_self_update = *v;
  }
  if (const auto v = tbl["auto_check"].value<bool>(); v.has_value()) {
    out.auto_check = *v;
  }
  if (const auto v = tbl["check_interval_secs"].value<std::int64_t>(); v.has_value()) {
    constexpr std::int64_t kMaxCheckIntervalSecs = 2592000;
    if (*v < 0 || *v > kMaxCheckIntervalSecs) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "updates.check_interval_secs out of range (0..2592000)"});
    }
    out.check_interval_secs = static_cast<std::uint32_t>(*v);
  }
  if (const auto v = tbl["channel"].value<std::string>(); v.has_value()) {
    const auto ch = parse_update_channel(*v);
    if (!ch.has_value()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "invalid updates.channel (expected stable or prerelease)"});
    }
    out.channel = *ch;
  }
  return {};
}

[[nodiscard]] std::string toml_quote_string(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 2U);
  out.push_back('"');
  for (const unsigned char c : input) {
    switch (c) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\b':
      out += "\\b";
      break;
    case '\f':
      out += "\\f";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
    default:
      if (c < 0x20U || c == 0x7FU) {
        out += std::format("\\u{:04x}", static_cast<unsigned>(c));
      } else {
        out.push_back(static_cast<char>(c));
      }
      break;
    }
  }
  out.push_back('"');
  return out;
}

[[nodiscard]] std::string format_toml_string_array(std::span<const std::string> items) {
  std::string out;
  out.push_back('[');
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out += ", ";
    }
    out += toml_quote_string(items[i]);
  }
  out.push_back(']');
  return out;
}

[[nodiscard]] std::string format_toml_endpoint_array(std::span<const UpstreamEndpoint> endpoints) {
  std::string out;
  out.push_back('[');
  for (std::size_t i = 0; i < endpoints.size(); ++i) {
    if (i > 0) {
      out += ", ";
    }
    out += toml_quote_string(format_upstream_url(endpoints[i]));
  }
  out.push_back(']');
  return out;
}

[[nodiscard]] std::string format_json_string_array(std::span<const std::string> items) {
  std::string out;
  out.push_back('[');
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out.push_back('"');
    out += escape_json_string(items[i]);
    out.push_back('"');
  }
  out.push_back(']');
  return out;
}

[[nodiscard]] std::string format_json_endpoint_array(std::span<const UpstreamEndpoint> endpoints) {
  std::string out;
  out.push_back('[');
  for (std::size_t i = 0; i < endpoints.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out.push_back('"');
    out += escape_json_string(format_upstream_url(endpoints[i]));
    out.push_back('"');
  }
  out.push_back(']');
  return out;
}

void append_toml_admin_section(const AdminConfig &admin, bool redact_auth_token, std::string &out) {
  out += "\n[admin]\n";
  out += std::format("enabled = {}\n", admin.enabled ? "true" : "false");
  out += std::format("listen = {}\n", toml_quote_string(admin.listen));
  if (!redact_auth_token && !admin.auth_token.empty()) {
    out += std::format("auth_token = {}\n", toml_quote_string(admin.auth_token));
  }
  if (!redact_auth_token && !admin.auth_username.empty()) {
    out += std::format("auth_username = {}\n", toml_quote_string(admin.auth_username));
  }
  if (!redact_auth_token && !admin.auth_password_hash.empty()) {
    out += std::format("auth_password_hash = {}\n", toml_quote_string(admin.auth_password_hash));
  }
  if (!admin.tls_cert.empty()) {
    out += std::format("tls_cert = {}\n", toml_quote_string(admin.tls_cert));
  }
  if (!admin.tls_key.empty()) {
    out += std::format("tls_key = {}\n", toml_quote_string(admin.tls_key));
  }
  out += std::format("session_ttl_secs = {}\n", admin.session_ttl_secs);
  if (!admin.query_log_path.empty()) {
    out += std::format("query_log_path = {}\n", toml_quote_string(admin.query_log_path));
  }
  out += std::format("query_log_flush_secs = {}\n", admin.query_log_flush_secs);
  out += std::format("query_log_compress = {}\n", admin.query_log_compress ? "true" : "false");
  out += std::format("query_log_max_bytes = {}\n", admin.query_log_max_bytes);
  out += std::format("query_log_retention_days = {}\n", admin.query_log_retention_days);
  if (!admin.stats_path.empty()) {
    out += std::format("stats_path = {}\n", toml_quote_string(admin.stats_path));
  }
}

void append_toml_server_section(const ServerConfig &srv, std::string &out) {
  out += "[server]\n";
  out += std::format("listen_udp = {}\n", toml_quote_string(srv.listen_udp));
  out += std::format("workers = {}\n", srv.workers);
  out += std::format("reuse_port = {}\n", srv.reuse_port ? "true" : "false");
  out += std::format("io_backend = {}\n", toml_quote_string(io_backend_preference_name(srv.io_backend)));
  out += std::format("block_mode = {}\n", toml_quote_string(block_mode_name(srv.block_mode)));
  if (!srv.block_ipv4.empty()) {
    out += std::format("block_ipv4 = {}\n", toml_quote_string(srv.block_ipv4));
  }
  if (!srv.block_ipv6.empty()) {
    out += std::format("block_ipv6 = {}\n", toml_quote_string(srv.block_ipv6));
  }
  out += std::format("blocked_response_ttl = {}\n", srv.blocked_response_ttl);
  out += std::format("ratelimit_qps = {}\n", srv.ratelimit_qps);
  if (!srv.allowed_clients.empty()) {
    out += std::format("allowed_clients = {}\n", format_toml_string_array(srv.allowed_clients));
  }
  if (!srv.disallowed_clients.empty()) {
    out += std::format("disallowed_clients = {}\n", format_toml_string_array(srv.disallowed_clients));
  }
  if (!srv.disallowed_domains.empty()) {
    out += std::format("disallowed_domains = {}\n", format_toml_string_array(srv.disallowed_domains));
  }
  if (!srv.tls_cert.empty()) {
    out += std::format("tls_cert = {}\n", toml_quote_string(srv.tls_cert));
  }
  if (!srv.tls_key.empty()) {
    out += std::format("tls_key = {}\n", toml_quote_string(srv.tls_key));
  }
  if (!srv.listen_tcp.empty()) {
    out += std::format("listen_tcp = {}\n", toml_quote_string(srv.listen_tcp));
  }
  if (!srv.listen_dot.empty()) {
    out += std::format("listen_dot = {}\n", toml_quote_string(srv.listen_dot));
  }
  if (!srv.listen_doh.empty()) {
    out += std::format("listen_doh = {}\n", toml_quote_string(srv.listen_doh));
  }
  if (!srv.listen_doq.empty()) {
    out += std::format("listen_doq = {}\n", toml_quote_string(srv.listen_doq));
  }
  if (!srv.listen_doh3.empty()) {
    out += std::format("listen_doh3 = {}\n", toml_quote_string(srv.listen_doh3));
  }
}

void append_toml_upstreams_section(const UpstreamsConfig &upstreams, std::string &out) {
  out += "\n[upstreams]\n";
  out += std::format("policy = {}\n", toml_quote_string(upstream_policy_name(upstreams.policy)));
  out += std::format("timeout_ms = {}\n", upstreams.timeout_ms);
  out += std::format("servers = {}\n", format_toml_endpoint_array(upstreams.servers));
  if (!upstreams.fallbacks.empty()) {
    out += std::format("fallbacks = {}\n", format_toml_endpoint_array(upstreams.fallbacks));
  }
  if (!upstreams.bootstrap.empty()) {
    out += std::format("bootstrap = {}\n", format_toml_string_array(upstreams.bootstrap));
  }
  out += std::format("use_private_rdns = {}\n", upstreams.use_private_rdns ? "true" : "false");
  if (!upstreams.private_rdns.empty()) {
    out += std::format("private_rdns = {}\n", format_toml_endpoint_array(upstreams.private_rdns));
  }
  out += std::format("edns_client_subnet = {}\n", upstreams.edns_client_subnet ? "true" : "false");
  out += std::format("ecs_ipv4_prefix = {}\n", upstreams.ecs_ipv4_prefix);
  out += std::format("ecs_ipv6_prefix = {}\n", upstreams.ecs_ipv6_prefix);
  if (!upstreams.ecs_custom_ip.empty()) {
    out += std::format("ecs_custom_ip = {}\n", toml_quote_string(upstreams.ecs_custom_ip));
  }
  for (const ConditionalRule &rule : upstreams.conditional) {
    out += "\n[[upstreams.conditional]]\n";
    out += std::format("domain = {}\n", toml_quote_string(rule.domain_suffix));
    out += std::format("servers = {}\n", format_toml_endpoint_array(rule.upstreams));
  }
}

void append_toml_rules_section(const RulesConfig &rules, std::string &out) {
  out += "\n[rules]\n";
  out += std::format("update_interval_secs = {}\n", rules.update_interval_secs);
  if (!rules.lists_dir.empty()) {
    out += std::format("lists_dir = {}\n", toml_quote_string(rules.lists_dir));
  }
  if (!rules.dhcp_leases_path.empty()) {
    out += std::format("dhcp_leases_path = {}\n", toml_quote_string(rules.dhcp_leases_path));
  }
  out += std::format("custom_rules = {}\n", format_toml_string_array(rules.custom_rules));
  if (!rules.blocked_services.empty()) {
    out += std::format("blocked_services = {}\n", format_toml_string_array(rules.blocked_services));
  }
  out += std::format("safe_search_enabled = {}\n", rules.safe_search_enabled ? "true" : "false");
  if (!rules.safe_search_engines.empty()) {
    out += std::format("safe_search_engines = {}\n", format_toml_string_array(rules.safe_search_engines));
  }
  for (const BlockedServiceScheduleConfig &sched : rules.service_schedules) {
    out += "\n[[rules.service_schedules]]\n";
    out += std::format("service_id = {}\n", toml_quote_string(sched.service_id));
    if (!sched.days.empty()) {
      out += std::format("days = {}\n", format_toml_string_array(sched.days));
    }
    out += std::format("start = {}\n", toml_quote_string(sched.start));
    out += std::format("end = {}\n", toml_quote_string(sched.end));
    if (!sched.clients.empty()) {
      out += std::format("clients = {}\n", format_toml_string_array(sched.clients));
    }
    if (!sched.tags.empty()) {
      out += std::format("tags = {}\n", format_toml_string_array(sched.tags));
    }
  }
  for (const FilterListConfig &fl : rules.lists) {
    out += "\n[[rules.lists]]\n";
    if (!fl.name.empty()) {
      out += std::format("name = {}\n", toml_quote_string(fl.name));
    }
    out += std::format("path = {}\n", toml_quote_string(fl.path));
    if (!fl.url.empty()) {
      out += std::format("url = {}\n", toml_quote_string(fl.url));
    }
    if (!fl.enabled) {
      out += "enabled = false\n";
    }
    if (fl.whitelist) {
      out += "whitelist = true\n";
    }
    if (!fl.clients.empty()) {
      out += std::format("clients = {}\n", format_toml_string_array(fl.clients));
    }
    if (!fl.tags.empty()) {
      out += std::format("tags = {}\n", format_toml_string_array(fl.tags));
    }
  }
}

[[nodiscard]] std::string serialize_config_to_toml_impl(const NxdropConfig &cfg, bool redact_auth_token) {
  std::string out;
  out.reserve(1024);

  append_toml_server_section(cfg.server, out);
  append_toml_upstreams_section(cfg.upstreams, out);

  out += "\n[cache]\n";
  out += std::format("shard_count = {}\n", cfg.cache.shard_count);
  out += std::format("max_entries_per_shard = {}\n", cfg.cache.max_entries_per_shard);
  out += std::format("stale_grace_secs = {}\n", cfg.cache.stale_grace_secs);
  out += std::format("stale_reply_ttl_secs = {}\n", cfg.cache.stale_reply_ttl_secs);
  out += std::format("min_ttl_secs = {}\n", cfg.cache.min_ttl_secs);
  out += std::format("max_ttl_secs = {}\n", cfg.cache.max_ttl_secs);
  out += std::format("optimistic = {}\n", cfg.cache.optimistic ? "true" : "false");
  out += std::format("optimistic_max_age_secs = {}\n", cfg.cache.optimistic_max_age_secs);

  append_toml_rules_section(cfg.rules, out);

  for (const StaticClientConfig &cl : cfg.clients) {
    out += "\n[[clients]]\n";
    out += std::format("name = {}\n", toml_quote_string(cl.name));
    if (!cl.ips.empty()) {
      out += std::format("ips = {}\n", format_toml_string_array(cl.ips));
    }
    if (!cl.cidrs.empty()) {
      out += std::format("cidrs = {}\n", format_toml_string_array(cl.cidrs));
    }
    if (!cl.tags.empty()) {
      out += std::format("tags = {}\n", format_toml_string_array(cl.tags));
    }
    if (!cl.upstreams.empty()) {
      out += std::format("upstreams = {}\n", format_toml_string_array(cl.upstreams));
    }
    if (!cl.filtering_enabled) {
      out += "filtering_enabled = false\n";
    }
  }

  append_toml_admin_section(cfg.admin, redact_auth_token, out);

  out += "\n[updates]\n";
  out += std::format("allow_self_update = {}\n", cfg.updates.allow_self_update ? "true" : "false");
  out += std::format("auto_check = {}\n", cfg.updates.auto_check ? "true" : "false");
  out += std::format("check_interval_secs = {}\n", cfg.updates.check_interval_secs);
  out += std::format("channel = {}\n", toml_quote_string(update_channel_name(cfg.updates.channel)));
  return out;
}

} // namespace NXDROP_TU
} // namespace

std::span<const TrustedFilterList> trusted_filter_list_catalog() noexcept {
  static constexpr std::array<TrustedFilterList, 34> kCatalog = {{
      TrustedFilterList{
          .id = "hagezi-multi-normal",
          .name = "HaGeZi Multi Normal",
          .category = "General",
          .description = "Balanced all-round protection against ads, trackers, telemetry, and malware.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = true,
      },
      TrustedFilterList{
          .id = "hagezi-multi-pro",
          .name = "HaGeZi Multi Pro",
          .category = "General",
          .description = "Extended blocking for ads, affiliate links, trackers, and metrics. Includes Multi Normal.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-multi-pro-plus",
          .name = "HaGeZi Multi Pro++",
          .category = "General",
          .description = "Aggressive ad, tracker, and annoyance blocking for power users. Includes Multi Pro.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-multi-ultimate",
          .name = "HaGeZi Multi Ultimate",
          .category = "General",
          .description = "Maximum protection; includes Multi Pro++ with higher chance of breaking sites.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/ultimate.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "oisd-big",
          .name = "OISD Big",
          .category = "General",
          .description = "Comprehensive low-false-positive blocklist curated for home networks.",
          .url = "https://big.oisd.nl/",
          .homepage = "https://oisd.nl/",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "adguard-dns",
          .name = "AdGuard DNS Filter",
          .category = "General",
          .description = "Official AdGuard DNS blocklist combining multiple ad and tracker filters.",
          .url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
          .homepage = "https://github.com/AdguardTeam/HostlistsRegistry",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "stevenblack-hosts",
          .name = "StevenBlack Unified Hosts",
          .category = "General",
          .description = "Unified hosts file consolidating adware and malware domains.",
          .url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
          .homepage = "https://github.com/StevenBlack/hosts",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-tif",
          .name = "HaGeZi Threat Intelligence",
          .category = "Security",
          .description = "Blocks malware, phishing, cryptojacking, and command-and-control domains.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = true,
      },
      TrustedFilterList{
          .id = "urlhaus-filter",
          .name = "URLHaus Malicious URL Blocklist",
          .category = "Security",
          .description = "Active malware distribution domains compiled from abuse.ch URLhaus.",
          .url = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh-online.txt",
          .homepage = "https://gitlab.com/malware-filter/urlhaus-filter",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "phishing-army",
          .name = "Phishing Army Extended",
          .category = "Security",
          .description = "Dedicated phishing domain blocklist aggregated from PhishTank and OpenPhish.",
          .url = "https://phishing.army/download/phishing_army_blocklist_extended.txt",
          .homepage = "https://phishing.army/",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-fake",
          .name = "HaGeZi Fake & Scam",
          .category = "Security",
          .description = "Blocks fraudulent shops, scam sites, and deceptive domains.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/fake.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-hoster",
          .name = "HaGeZi Badware Hoster",
          .category = "Security",
          .description = "Blocks free hosting and dynamic domains frequently abused by malware.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/hoster.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "dandelion-anti-malware",
          .name = "Dandelion Sprout Anti-Malware",
          .category = "Security",
          .description = "Curated malware, ransomware, and exploit domain blocklist.",
          .url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_12.txt",
          .homepage = "https://github.com/DandelionSprout/adfilt",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-native-winoffice",
          .name = "HaGeZi Windows & Office Telemetry",
          .category = "Privacy & Telemetry",
          .description = "Blocks Microsoft Windows and Office diagnostic and telemetry endpoints.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.winoffice.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-native-apple",
          .name = "HaGeZi Apple Telemetry",
          .category = "Privacy & Telemetry",
          .description = "Blocks native Apple analytics and diagnostic telemetry domains.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.apple.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-native-amazon",
          .name = "HaGeZi Amazon Telemetry",
          .category = "Privacy & Telemetry",
          .description = "Blocks Alexa, Fire TV, and Kindle telemetry and tracking endpoints.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.amazon.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-native-samsung",
          .name = "HaGeZi Samsung Telemetry",
          .category = "Privacy & Telemetry",
          .description = "Blocks Samsung Smart TV and mobile device telemetry domains.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.samsung.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "perflyst-smarttv",
          .name = "Perflyst Smart-TV Blocklist",
          .category = "Privacy & Telemetry",
          .description = "Blocks ads and tracking on Samsung, LG, Sony, and other smart TVs.",
          .url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_7.txt",
          .homepage = "https://github.com/Perflyst/PiHoleBlocklist",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-doh-vpn-proxy",
          .name = "HaGeZi DoH/VPN/Proxy Bypass",
          .category = "Privacy & Telemetry",
          .description = "Blocks known DoH, VPN, and proxy endpoint domains to discourage DNS filtering bypass.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh-vpn-proxy-bypass.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-multi-light",
          .name = "HaGeZi Multi Light",
          .category = "Lightweight",
          .description = "Basic ad and tracker protection with the smallest HaGeZi Multi footprint.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-multi-pro-mini",
          .name = "HaGeZi Multi Pro Mini",
          .category = "Lightweight",
          .description = "Low-memory variant of HaGeZi Multi Pro tuned for constrained routers and devices.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.mini.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-multi-pro-plus-mini",
          .name = "HaGeZi Multi Pro++ Mini",
          .category = "Lightweight",
          .description = "Low-memory variant of HaGeZi Multi Pro++ for stricter blocking on modest hardware.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.mini.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-multi-ultimate-mini",
          .name = "HaGeZi Multi Ultimate Mini",
          .category = "Lightweight",
          .description = "Low-memory variant of HaGeZi Multi Ultimate with aggressive blocking rules.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/ultimate.mini.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "oisd-small",
          .name = "OISD Small",
          .category = "Lightweight",
          .description = "Compact version of OISD for low-memory routers and embedded devices.",
          .url = "https://small.oisd.nl/",
          .homepage = "https://oisd.nl/",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "peter-lowe",
          .name = "Peter Lowe's Ad & Tracking",
          .category = "Lightweight",
          .description = "Minimal, long-running curated list of ad and tracking servers.",
          .url = "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext",
          .homepage = "https://pgl.yoyo.org/adservers/",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "adaway-hosts",
          .name = "AdAway Default Blocklist",
          .category = "Lightweight",
          .description = "Lightweight mobile-focused ad-blocking hosts file.",
          .url = "https://adaway.org/hosts.txt",
          .homepage = "https://adaway.org/",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-nsfw",
          .name = "HaGeZi NSFW",
          .category = "Family & Content",
          .description = "HaGeZi's curated blocklist for adult and pornographic domains.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/nsfw.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "oisd-nsfw",
          .name = "OISD NSFW",
          .category = "Family & Content",
          .description = "Blocks adult and pornographic domains for family-safe networks.",
          .url = "https://nsfw.oisd.nl/",
          .homepage = "https://oisd.nl/",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "oisd-nsfw-small",
          .name = "OISD NSFW Small",
          .category = "Family & Content",
          .description = "Compact adult content blocklist for low-memory routers and devices.",
          .url = "https://nsfw-small.oisd.nl/",
          .homepage = "https://oisd.nl/",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "stevenblack-porn",
          .name = "StevenBlack Porn",
          .category = "Family & Content",
          .description = "Standalone adult-site hosts list maintained alongside StevenBlack Unified Hosts.",
          .url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
          .homepage = "https://github.com/StevenBlack/hosts",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "blocklistproject-porn",
          .name = "Block List Project Porn",
          .category = "Family & Content",
          .description = "Large community-maintained adult domain blocklist in AdGuard format.",
          .url = "https://blocklistproject.github.io/Lists/adguard/porn-ags.txt",
          .homepage = "https://github.com/blocklistproject/Lists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-gambling",
          .name = "HaGeZi Gambling",
          .category = "Family & Content",
          .description = "Blocks online casinos, betting sites, and gambling trackers.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/gambling.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-social",
          .name = "HaGeZi Social Networks",
          .category = "Family & Content",
          .description = "Blocks major social media platforms and embedded social trackers.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/social.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
      TrustedFilterList{
          .id = "hagezi-antipiracy",
          .name = "HaGeZi Anti-Piracy",
          .category = "Family & Content",
          .description = "Blocks torrent trackers, warez, and unauthorized streaming domains.",
          .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/anti.piracy.txt",
          .homepage = "https://github.com/hagezi/dns-blocklists",
          .recommended = false,
      },
  }};
  return kCatalog;
}

std::optional<UpstreamPolicy> parse_upstream_policy(std::string_view text) noexcept {
  const std::string lower = NXDROP_TU::to_lower_ascii(text);
  if (lower == "fastest") {
    return UpstreamPolicy::Fastest;
  }
  if (lower == "parallel") {
    return UpstreamPolicy::Parallel;
  }
  if (lower == "round_robin" || lower == "round-robin" || lower == "roundrobin") {
    return UpstreamPolicy::RoundRobin;
  }
  return std::nullopt;
}

std::optional<IoBackendPreference> parse_io_backend_preference(std::string_view text) noexcept {
  const std::string lower = NXDROP_TU::to_lower_ascii(text);
  if (lower == "auto") {
    return IoBackendPreference::Auto;
  }
  if (lower == "io_uring" || lower == "io-uring" || lower == "iouring") {
    return IoBackendPreference::IoUring;
  }
  if (lower == "epoll") {
    return IoBackendPreference::Epoll;
  }
  return std::nullopt;
}

std::optional<BlockMode> parse_block_mode(std::string_view text) noexcept {
  const std::string lower = NXDROP_TU::to_lower_ascii(text);
  if (lower == "null_ip" || lower == "null-ip" || lower == "nullip" || lower == "zero") {
    return BlockMode::NullIp;
  }
  if (lower == "nxdomain") {
    return BlockMode::NxDomain;
  }
  if (lower == "refused") {
    return BlockMode::Refused;
  }
  if (lower == "custom_ip" || lower == "custom-ip" || lower == "customip") {
    return BlockMode::CustomIp;
  }
  return std::nullopt;
}

std::optional<UpdateChannel> parse_update_channel(std::string_view text) noexcept {
  const std::string lower = NXDROP_TU::to_lower_ascii(text);
  if (lower == "stable") {
    return UpdateChannel::Stable;
  }
  if (lower == "prerelease") {
    return UpdateChannel::Prerelease;
  }
  return std::nullopt;
}

Result<std::pair<std::string, std::uint16_t>> split_host_port(std::string_view spec, std::uint16_t default_port) {
  if (spec.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "host:port specification is empty"});
  }

  std::string_view host;
  std::string_view port_sv;

  if (spec.front() == '[') {
    const std::size_t close = spec.find(']');
    if (close == std::string_view::npos) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "missing closing bracket in IPv6 address"});
    }
    host = spec.substr(1, close - 1);
    const std::string_view rest = spec.substr(close + 1);
    if (!rest.empty()) {
      if (rest.front() != ':') {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ':' after IPv6 bracket"});
      }
      port_sv = rest.substr(1);
    }
  } else {
    const std::size_t colon = spec.rfind(':');
    if (colon != std::string_view::npos && spec.find(':') == colon) {
      host = spec.substr(0, colon);
      port_sv = spec.substr(colon + 1);
    } else {
      host = spec;
    }
  }

  if (host.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "host must not be empty"});
  }

  std::uint16_t port = default_port;
  if (!port_sv.empty()) {
    std::uint32_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), parsed);
    if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || parsed > 65535U) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid port number"});
    }
    port = static_cast<std::uint16_t>(parsed);
  }

  return std::pair<std::string, std::uint16_t>{std::string(host), port};
}

Result<SocketAddr> parse_host_port(std::string_view spec, std::uint16_t default_port) {
  auto hp = split_host_port(spec, default_port);
  if (!hp) {
    return std::unexpected(hp.error());
  }
  return SocketAddr::parse(hp->first, hp->second);
}

NxdropConfig make_default_config(std::string_view config_path, std::string_view data_dir) {
  NxdropConfig cfg{};
  cfg.server.listen_udp = "0.0.0.0:53";
  cfg.server.listen_tcp = "0.0.0.0:53";
  cfg.server.workers = 0;
  cfg.server.reuse_port = true;
  cfg.server.io_backend = IoBackendPreference::Auto;
  cfg.server.block_mode = BlockMode::NullIp;
  cfg.server.blocked_response_ttl = kDefaultBlockedTtl;

  cfg.upstreams.policy = UpstreamPolicy::Fastest;
  cfg.upstreams.timeout_ms = 2000;
  for (const std::string_view url :
       {"tls://1.1.1.1:853", "https://dns.quad9.net/dns-query", "quic://dns.adguard-dns.com:853"}) {
    if (auto ep = parse_upstream_url(url); ep) {
      cfg.upstreams.servers.push_back(std::move(*ep));
    }
  }
  for (const std::string_view url : {"udp://9.9.9.9:53", "udp://1.1.1.1:53"}) {
    if (auto ep = parse_upstream_url(url); ep) {
      cfg.upstreams.fallbacks.push_back(std::move(*ep));
    }
  }
  cfg.upstreams.bootstrap = {"1.1.1.1:53", "9.9.9.9:53"};
  cfg.upstreams.use_private_rdns = true;

  std::filesystem::path lists_dir = "/etc/nxdrop/lists";
  if (!config_path.empty()) {
    const std::filesystem::path parent = std::filesystem::path(config_path).parent_path();
    lists_dir = parent.empty() ? std::filesystem::path("lists") : (parent / "lists");
  }
  cfg.rules.update_interval_secs = 3600;
  cfg.rules.lists_dir = lists_dir.string();
  for (const TrustedFilterList &item : trusted_filter_list_catalog()) {
    if (!item.recommended) {
      continue;
    }
    const std::string id(item.id);
    cfg.rules.lists.push_back(FilterListConfig{
        .name = id,
        .path = (lists_dir / (id + ".txt")).string(),
        .url = std::string(item.url),
        .enabled = true,
        .whitelist = false,
        .clients = {},
        .tags = {},
    });
  }

  cfg.admin.enabled = true;
  cfg.admin.listen = "0.0.0.0:8080";
  cfg.admin.session_ttl_secs = 86400;
  cfg.admin.query_log_flush_secs = 60;
  cfg.admin.query_log_compress = true;
  cfg.admin.query_log_retention_days = 30;
  if (!data_dir.empty()) {
    const std::filesystem::path ddir(data_dir);
    cfg.admin.stats_path = (ddir / "stats.bin").string();
    cfg.admin.query_log_path = (ddir / "queries.tsv").string();
  }
  return cfg;
}

Result<NxdropConfig> load_config_from_string(std::string_view toml_text) {
  toml::table tbl;
  try {
    tbl = toml::parse(toml_text);
  } catch (const toml::parse_error &) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "failed to parse TOML configuration"});
  }

  NxdropConfig cfg{};
  if (const toml::table *s = tbl["server"].as_table(); s != nullptr) {
    if (const auto st = NXDROP_TU::parse_server_table(*s, cfg.server); !st) {
      return std::unexpected(st.error());
    }
  }
  if (const toml::table *u = tbl["upstreams"].as_table(); u != nullptr) {
    if (const auto st = NXDROP_TU::parse_upstreams_table(*u, cfg.upstreams); !st) {
      return std::unexpected(st.error());
    }
  }
  if (const toml::table *c = tbl["cache"].as_table(); c != nullptr) {
    if (const auto st = NXDROP_TU::parse_cache_table(*c, cfg.cache); !st) {
      return std::unexpected(st.error());
    }
  }
  if (const toml::table *r = tbl["rules"].as_table(); r != nullptr) {
    if (const auto st = NXDROP_TU::parse_rules_table(*r, cfg.rules); !st) {
      return std::unexpected(st.error());
    }
  }
  if (const toml::array *cl = tbl["clients"].as_array(); cl != nullptr) {
    if (const auto st = NXDROP_TU::parse_clients_array(*cl, cfg.clients); !st) {
      return std::unexpected(st.error());
    }
  }
  if (const toml::table *a = tbl["admin"].as_table(); a != nullptr) {
    if (const auto st = NXDROP_TU::parse_admin_table(*a, cfg.admin); !st) {
      return std::unexpected(st.error());
    }
  }
  if (const toml::table *upd = tbl["updates"].as_table(); upd != nullptr) {
    if (const auto st = NXDROP_TU::parse_updates_table(*upd, cfg.updates); !st) {
      return std::unexpected(st.error());
    }
  }

  if (const auto udp_addr = parse_host_port(cfg.server.listen_udp, 53); !udp_addr) {
    return std::unexpected(udp_addr.error());
  }
  if (cfg.admin.enabled) {
    if (const auto admin_hp = split_host_port(cfg.admin.listen, 8080); !admin_hp) {
      return std::unexpected(admin_hp.error());
    }
  }

  return cfg;
}

Result<NxdropConfig> load_config_from_file(const std::string &path) {
  auto contents = read_file_to_string(path);
  if (!contents) {
    return std::unexpected(contents.error());
  }
  return load_config_from_string(*contents);
}

std::string serialize_config_to_toml(const NxdropConfig &cfg) {
  return NXDROP_TU::serialize_config_to_toml_impl(cfg, false);
}

std::string format_service_schedules_json(std::span<const BlockedServiceScheduleConfig> schedules) {
  std::string out = "[";
  for (std::size_t i = 0; i < schedules.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const BlockedServiceScheduleConfig &s = schedules[i];
    out += std::format(R"({{"service_id":"{}","days":{},"start":"{}","end":"{}","clients":{},"tags":{}}})",
                       escape_json_string(s.service_id), NXDROP_TU::format_json_string_array(s.days),
                       escape_json_string(s.start), escape_json_string(s.end),
                       NXDROP_TU::format_json_string_array(s.clients), NXDROP_TU::format_json_string_array(s.tags));
  }
  out.push_back(']');
  return out;
}

std::string format_config_json(const NxdropConfig &cfg, std::string_view config_path, bool writable) {
  std::string cond_json = "[";
  for (std::size_t i = 0; i < cfg.upstreams.conditional.size(); ++i) {
    if (i > 0) {
      cond_json.push_back(',');
    }
    const ConditionalRule &rule = cfg.upstreams.conditional[i];
    cond_json += std::format(R"({{"domain":"{}","servers":{}}})", escape_json_string(rule.domain_suffix),
                             NXDROP_TU::format_json_endpoint_array(rule.upstreams));
  }
  cond_json.push_back(']');

  std::string lists_json = "[";
  for (std::size_t i = 0; i < cfg.rules.lists.size(); ++i) {
    if (i > 0) {
      lists_json.push_back(',');
    }
    const FilterListConfig &fl = cfg.rules.lists[i];
    lists_json +=
        std::format(R"({{"name":"{}","path":"{}","url":"{}","enabled":{},"whitelist":{},"clients":{},"tags":{}}})",
                    escape_json_string(fl.name), escape_json_string(fl.path), escape_json_string(fl.url),
                    fl.enabled ? "true" : "false", fl.whitelist ? "true" : "false",
                    NXDROP_TU::format_json_string_array(fl.clients), NXDROP_TU::format_json_string_array(fl.tags));
  }
  lists_json.push_back(']');

  std::string clients_json = "[";
  for (std::size_t i = 0; i < cfg.clients.size(); ++i) {
    if (i > 0) {
      clients_json.push_back(',');
    }
    const StaticClientConfig &cl = cfg.clients[i];
    clients_json +=
        std::format(R"({{"name":"{}","ips":{},"cidrs":{},"tags":{},"upstreams":{},"filtering_enabled":{}}})",
                    escape_json_string(cl.name), NXDROP_TU::format_json_string_array(cl.ips),
                    NXDROP_TU::format_json_string_array(cl.cidrs), NXDROP_TU::format_json_string_array(cl.tags),
                    NXDROP_TU::format_json_string_array(cl.upstreams), cl.filtering_enabled ? "true" : "false");
  }
  clients_json.push_back(']');

  const std::string schedules_json = format_service_schedules_json(cfg.rules.service_schedules);
  const std::string redacted_toml = NXDROP_TU::serialize_config_to_toml_impl(cfg, true);

  return std::format(
      R"({{"config_path":"{}","writable":{},"server":{{"listen_udp":"{}","workers":{},"reuse_port":{},"io_backend":"{}","block_mode":"{}","block_ipv4":"{}","block_ipv6":"{}","blocked_response_ttl":{},"ratelimit_qps":{},"allowed_clients":{},"disallowed_clients":{},"disallowed_domains":{},"tls_cert":"{}","tls_key":"{}","listen_tcp":"{}","listen_dot":"{}","listen_doh":"{}","listen_doq":"{}","listen_doh3":"{}"}},"upstreams":{{"policy":"{}","timeout_ms":{},"servers":{},"fallbacks":{},"bootstrap":{},"use_private_rdns":{},"private_rdns":{},"conditional":{},"edns_client_subnet":{},"ecs_ipv4_prefix":{},"ecs_ipv6_prefix":{},"ecs_custom_ip":"{}"}},"cache":{{"shard_count":{},"max_entries_per_shard":{},"stale_grace_secs":{},"stale_reply_ttl_secs":{},"min_ttl_secs":{},"max_ttl_secs":{},"optimistic":{},"optimistic_max_age_secs":{}}},"rules":{{"update_interval_secs":{},"lists_dir":"{}","dhcp_leases_path":"{}","custom_rules":{},"blocked_services":{},"service_schedules":{},"safe_search_enabled":{},"safe_search_engines":{},"lists":{}}},"clients":{},"admin":{{"enabled":{},"listen":"{}","auth_token_set":{},"auth_username":"{}","auth_password_configured":{},"tls_cert":"{}","tls_key":"{}","session_ttl_secs":{},"query_log_path":"{}","query_log_flush_secs":{},"query_log_compress":{},"query_log_max_bytes":{},"query_log_retention_days":{},"stats_path":"{}"}},"updates":{{"allow_self_update":{},"auto_check":{},"check_interval_secs":{},"channel":"{}"}},"toml":"{}"}})",
      escape_json_string(config_path), writable ? "true" : "false", escape_json_string(cfg.server.listen_udp),
      cfg.server.workers, cfg.server.reuse_port ? "true" : "false", io_backend_preference_name(cfg.server.io_backend),
      block_mode_name(cfg.server.block_mode), escape_json_string(cfg.server.block_ipv4),
      escape_json_string(cfg.server.block_ipv6), cfg.server.blocked_response_ttl, cfg.server.ratelimit_qps,
      NXDROP_TU::format_json_string_array(cfg.server.allowed_clients),
      NXDROP_TU::format_json_string_array(cfg.server.disallowed_clients),
      NXDROP_TU::format_json_string_array(cfg.server.disallowed_domains), escape_json_string(cfg.server.tls_cert),
      escape_json_string(cfg.server.tls_key), escape_json_string(cfg.server.listen_tcp),
      escape_json_string(cfg.server.listen_dot), escape_json_string(cfg.server.listen_doh),
      escape_json_string(cfg.server.listen_doq), escape_json_string(cfg.server.listen_doh3),
      upstream_policy_name(cfg.upstreams.policy), cfg.upstreams.timeout_ms,
      NXDROP_TU::format_json_endpoint_array(cfg.upstreams.servers),
      NXDROP_TU::format_json_endpoint_array(cfg.upstreams.fallbacks),
      NXDROP_TU::format_json_string_array(cfg.upstreams.bootstrap), cfg.upstreams.use_private_rdns ? "true" : "false",
      NXDROP_TU::format_json_endpoint_array(cfg.upstreams.private_rdns), cond_json,
      cfg.upstreams.edns_client_subnet ? "true" : "false", cfg.upstreams.ecs_ipv4_prefix, cfg.upstreams.ecs_ipv6_prefix,
      escape_json_string(cfg.upstreams.ecs_custom_ip), cfg.cache.shard_count, cfg.cache.max_entries_per_shard,
      cfg.cache.stale_grace_secs, cfg.cache.stale_reply_ttl_secs, cfg.cache.min_ttl_secs, cfg.cache.max_ttl_secs,
      cfg.cache.optimistic ? "true" : "false", cfg.cache.optimistic_max_age_secs, cfg.rules.update_interval_secs,
      escape_json_string(cfg.rules.lists_dir), escape_json_string(cfg.rules.dhcp_leases_path),
      NXDROP_TU::format_json_string_array(cfg.rules.custom_rules),
      NXDROP_TU::format_json_string_array(cfg.rules.blocked_services), schedules_json,
      cfg.rules.safe_search_enabled ? "true" : "false",
      NXDROP_TU::format_json_string_array(cfg.rules.safe_search_engines), lists_json, clients_json,
      cfg.admin.enabled ? "true" : "false", escape_json_string(cfg.admin.listen),
      !cfg.admin.auth_token.empty() ? "true" : "false", escape_json_string(cfg.admin.auth_username),
      !cfg.admin.auth_password_hash.empty() ? "true" : "false", escape_json_string(cfg.admin.tls_cert),
      escape_json_string(cfg.admin.tls_key), cfg.admin.session_ttl_secs, escape_json_string(cfg.admin.query_log_path),
      cfg.admin.query_log_flush_secs, cfg.admin.query_log_compress ? "true" : "false", cfg.admin.query_log_max_bytes,
      cfg.admin.query_log_retention_days, escape_json_string(cfg.admin.stats_path),
      cfg.updates.allow_self_update ? "true" : "false", cfg.updates.auto_check ? "true" : "false",
      cfg.updates.check_interval_secs, update_channel_name(cfg.updates.channel), escape_json_string(redacted_toml));
}

Status save_config_to_file(const std::string &path, std::string_view toml_text) {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "config path must not be empty"});
  }
  const std::filesystem::path parent = std::filesystem::path(path).parent_path();
  if (!parent.empty()) {
    std::error_code ec;
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return std::unexpected(Error{.code = ErrorCode::IoError,
                                   .sys_errno = ec.value(),
                                   .message = "failed to create parent directory for config file"});
    }
  }
  return write_file_atomic(path, toml_text, 0600U);
}

} // namespace nxdrop
