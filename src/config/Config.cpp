#include <config/Config.hpp>

#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <fstream>
#include <sstream>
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
  if (const auto v = tbl["block_mode"].value<std::string>(); v.has_value()) {
    const auto mode = parse_block_mode(*v);
    if (!mode.has_value()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid server.block_mode"});
    }
    out.block_mode = *mode;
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
  if (const toml::array *servers = tbl["servers"].as_array(); servers != nullptr) {
    for (const toml::node &elem : *servers) {
      const auto url = elem.value<std::string>();
      if (!url.has_value()) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "upstreams.servers entries must be strings"});
      }
      auto ep = parse_upstream_url(*url);
      if (!ep) {
        return std::unexpected(ep.error());
      }
      out.servers.push_back(std::move(*ep));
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
      for (const toml::node &sn : *cservers) {
        const auto url = sn.value<std::string>();
        if (!url.has_value()) {
          return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                       .sys_errno = 0,
                                       .message = "conditional servers entries must be strings"});
        }
        auto ep = parse_upstream_url(*url);
        if (!ep) {
          return std::unexpected(ep.error());
        }
        rule.upstreams.push_back(std::move(*ep));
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
  if (const auto v = tbl["max_ttl_secs"].value<std::int64_t>(); v.has_value()) {
    if (*v <= 0) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "cache.max_ttl_secs must be positive"});
    }
    out.max_ttl_secs = static_cast<std::uint32_t>(*v);
  }
  return {};
}

[[nodiscard]] Status parse_rules_table(const toml::table &tbl, RulesConfig &out) {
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
  return {};
}

} // namespace NXDROP_TU
} // namespace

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
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs.is_open()) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open configuration file"});
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  if (ifs.bad()) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to read configuration file"});
  }
  return load_config_from_string(ss.str());
}

} // namespace nxdrop
