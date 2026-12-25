// SPDX-License-Identifier: BSD-3-Clause

#include <config/ConfigManager.hpp>

#include <admin/PasswordHash.hpp>
#include <algorithm>
#include <cctype>
#include <common/FileUtil.hpp>
#include <cstdio>
#include <print>
#include <resolver/ForwardingResolver.hpp>
#include <rules/RuleEngine.hpp>
#include <rules/RuleManager.hpp>
#include <transport/UpstreamEndpoint.hpp>
#include <utility>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool endpoints_equal(const std::vector<UpstreamEndpoint> &a, const std::vector<UpstreamEndpoint> &b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (format_upstream_url(a[i]) != format_upstream_url(b[i])) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool conditional_rules_equal(const std::vector<ConditionalRule> &a,
                                           const std::vector<ConditionalRule> &b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (a[i].domain_suffix != b[i].domain_suffix || !endpoints_equal(a[i].upstreams, b[i].upstreams)) {
      return false;
    }
  }
  return true;
}

} // namespace NXDROP_TU
} // namespace

Result<ClientDefinition> build_client_definition(const StaticClientConfig &sc) {
  ClientDefinition def;
  def.name = sc.name;
  def.tags = sc.tags;
  def.filtering_enabled = sc.filtering_enabled;
  for (const std::string &ip_str : sc.ips) {
    auto ip = IpAddr::parse(ip_str);
    if (!ip) {
      return std::unexpected(ip.error());
    }
    def.ips.push_back(*ip);
  }
  for (const std::string &cidr_str : sc.cidrs) {
    auto cidr = CidrPrefix::parse(cidr_str);
    if (!cidr) {
      return std::unexpected(cidr.error());
    }
    def.cidrs.push_back(*cidr);
  }
  for (const std::string &url : sc.upstreams) {
    auto ep = parse_upstream_url(url);
    if (!ep) {
      return std::unexpected(ep.error());
    }
    def.upstreams.push_back(std::move(*ep));
  }
  def.upstream_group_hash = hash_upstream_group(def.upstreams);
  return def;
}

Result<std::vector<ClientDefinition>> build_client_definitions(std::span<const StaticClientConfig> clients) {
  std::vector<ClientDefinition> defs;
  defs.reserve(clients.size());
  for (const StaticClientConfig &sc : clients) {
    auto def = build_client_definition(sc);
    if (!def) {
      return std::unexpected(def.error());
    }
    defs.push_back(std::move(*def));
  }
  return defs;
}

ConfigManager::ConfigManager(NxdropConfig initial_cfg, std::string config_path, ForwardingResolver *resolver,
                             RuleManager *rule_manager, RuleStore *rule_store, ListUpdateScheduler *scheduler,
                             Validator validator, ClientRegistry *client_registry,
                             UpdatesConfigCallback on_updates_config_changed)
    : current_(std::move(initial_cfg)), applied_lists_dir_(current_.rules.lists_dir),
      applied_lists_(current_.rules.lists), config_path_(std::move(config_path)), resolver_(resolver),
      rule_manager_(rule_manager), rule_store_(rule_store), scheduler_(scheduler), validator_(std::move(validator)),
      client_registry_(client_registry), on_updates_config_changed_(std::move(on_updates_config_changed)) {}

void ConfigManager::persist_rules_snapshot() {
  const std::scoped_lock lock(mu_);
  if (rule_manager_ != nullptr) {
    const RulesOverview ov = rule_manager_->overview();
    if (!rules_restart_pending_) {
      current_.rules.lists = ov.lists;
    }
    current_.rules.custom_rules = ov.custom_rules;
    current_.rules.blocked_services = ov.blocked_services;
    current_.rules.safe_search_enabled = ov.safe_search_enabled;
    current_.rules.safe_search_engines = ov.safe_search_engines;
    current_.rules.service_schedules = ov.service_schedules;
  }
  if (!config_path_.empty()) {
    const std::string toml_text = serialize_config_to_toml(current_);
    if (const auto st = save_config_to_file(config_path_, toml_text); !st) {
      std::println(stderr, "nxdrop: warning: failed to persist config after list change: {}", st.error().message);
    }
  }
}

ConfigSnapshot ConfigManager::snapshot() const {
  const std::scoped_lock lock(mu_);
  NxdropConfig cfg = current_;
  if (resolver_ != nullptr) {
    cfg.upstreams.policy = resolver_->policy();
  }
  if (rule_manager_ != nullptr) {
    const RulesOverview ov = rule_manager_->overview();
    if (!rules_restart_pending_) {
      cfg.rules.lists = ov.lists;
    }
    cfg.rules.custom_rules = ov.custom_rules;
    cfg.rules.blocked_services = ov.blocked_services;
    cfg.rules.safe_search_enabled = ov.safe_search_enabled;
    cfg.rules.safe_search_engines = ov.safe_search_engines;
    cfg.rules.service_schedules = ov.service_schedules;
  }
  return ConfigSnapshot{
      .config = std::move(cfg),
      .config_path = config_path_,
      .writable = !config_path_.empty(),
  };
}

namespace {

[[nodiscard]] bool config_requires_restart(const NxdropConfig &cur, const NxdropConfig &next, bool clients_changed,
                                           bool has_client_registry) noexcept {
  return cur.server != next.server || cur.upstreams.timeout_ms != next.upstreams.timeout_ms ||
         !NXDROP_TU::endpoints_equal(cur.upstreams.servers, next.upstreams.servers) ||
         !NXDROP_TU::endpoints_equal(cur.upstreams.fallbacks, next.upstreams.fallbacks) ||
         cur.upstreams.bootstrap != next.upstreams.bootstrap ||
         cur.upstreams.use_private_rdns != next.upstreams.use_private_rdns ||
         !NXDROP_TU::endpoints_equal(cur.upstreams.private_rdns, next.upstreams.private_rdns) ||
         !NXDROP_TU::conditional_rules_equal(cur.upstreams.conditional, next.upstreams.conditional) ||
         cur.upstreams.edns_client_subnet != next.upstreams.edns_client_subnet ||
         cur.upstreams.ecs_ipv4_prefix != next.upstreams.ecs_ipv4_prefix ||
         cur.upstreams.ecs_ipv6_prefix != next.upstreams.ecs_ipv6_prefix ||
         cur.upstreams.ecs_custom_ip != next.upstreams.ecs_custom_ip || cur.cache != next.cache ||
         (clients_changed && !has_client_registry) || cur.rules.dhcp_leases_path != next.rules.dhcp_leases_path ||
         cur.admin != next.admin;
}

[[nodiscard]] bool preserve_admin_secrets(const AdminConfig &cur, AdminConfig &next) {
  bool preserved = false;
  if (next.auth_token.empty() && !cur.auth_token.empty()) {
    next.auth_token = cur.auth_token;
    preserved = true;
  }
  if (next.auth_username.empty() && next.auth_password_hash.empty() && !cur.auth_password_hash.empty()) {
    next.auth_username = cur.auth_username;
    next.auth_password_hash = cur.auth_password_hash;
    preserved = true;
  }
  return preserved;
}

[[nodiscard]] Result<bool> apply_rule_manager_updates(const NxdropConfig &cur, const NxdropConfig &next,
                                                      const std::string &config_path, bool list_grant_restart,
                                                      bool rules_changed, bool custom_rules_changed,
                                                      bool services_changed, RuleManager *rule_manager,
                                                      ListUpdateScheduler *scheduler) {
  if (cur.rules.update_interval_secs != next.rules.update_interval_secs) {
    if (rule_manager != nullptr) {
      rule_manager->set_update_interval_secs(next.rules.update_interval_secs);
    }
    if (scheduler != nullptr) {
      scheduler->set_interval_secs(next.rules.update_interval_secs);
    }
  }
  if (!list_grant_restart && cur.rules.lists_dir != next.rules.lists_dir && rule_manager != nullptr) {
    rule_manager->set_lists_dir(resolve_lists_dir(next.rules.lists_dir, config_path));
  }
  bool reloaded_rules = false;
  if (rule_manager == nullptr) {
    return reloaded_rules;
  }
  if (services_changed) {
    if (const auto st = rule_manager->set_services_and_schedules(
            next.rules.blocked_services, next.rules.safe_search_enabled, next.rules.safe_search_engines,
            next.rules.service_schedules, false);
        !st) {
      return std::unexpected(st.error());
    }
    reloaded_rules = true;
  }
  if (rules_changed) {
    if (const auto st = rule_manager->set_rules(next.rules.lists, next.rules.custom_rules); !st) {
      return std::unexpected(st.error());
    }
    reloaded_rules = true;
  } else if (list_grant_restart && custom_rules_changed) {
    const RulesOverview ov = rule_manager->overview();
    if (const auto st = rule_manager->set_rules(ov.lists, next.rules.custom_rules); !st) {
      return std::unexpected(st.error());
    }
    reloaded_rules = true;
  }
  return reloaded_rules;
}

[[nodiscard]] Status validate_url_list_paths(const NxdropConfig &current, const NxdropConfig &next,
                                             const std::string &config_path) {
  const std::string next_lists_dir = resolve_lists_dir(next.rules.lists_dir, config_path);
  const bool lists_dir_changed = (current.rules.lists_dir != next.rules.lists_dir);
  for (const FilterListConfig &fl : next.rules.lists) {
    if (fl.url.empty() || fl.path.empty()) {
      continue;
    }
    const bool already_present = std::ranges::any_of(current.rules.lists, [&](const FilterListConfig &cur_fl) {
      return !cur_fl.url.empty() && cur_fl.url == fl.url && cur_fl.path == fl.path;
    });
    if (lists_dir_changed || !already_present) {
      const auto within = is_path_within_directory(fl.path, next_lists_dir);
      if (!within || !*within) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "filter list path must be inside lists_dir"});
      }
    }
  }
  return {};
}

[[nodiscard]] bool list_paths_require_restart(const std::string &applied_lists_dir,
                                              std::span<const FilterListConfig> applied_lists, const NxdropConfig &next,
                                              const std::string &config_path) {
  if (applied_lists_dir != next.rules.lists_dir) {
    return true;
  }
  const std::string base_lists_dir = resolve_lists_dir(applied_lists_dir, config_path);
  for (const FilterListConfig &fl : next.rules.lists) {
    if (fl.path.empty()) {
      continue;
    }
    const bool already_applied =
        std::ranges::any_of(applied_lists, [&](const FilterListConfig &app_fl) { return app_fl.path == fl.path; });
    if (already_applied) {
      continue;
    }
    const auto within = is_path_within_directory(fl.path, base_lists_dir);
    if (!within || !*within) {
      return true;
    }
  }
  return false;
}

} // namespace

Result<ConfigSaveResult> ConfigManager::save(std::string_view toml_text) {
  auto parsed_res = load_config_from_string(toml_text);
  if (!parsed_res) {
    return std::unexpected(parsed_res.error());
  }
  NxdropConfig next_cfg = std::move(*parsed_res);

  if (validator_) {
    if (const auto st = validator_(next_cfg); !st) {
      return std::unexpected(st.error());
    }
  }

  std::unique_lock<std::mutex> lock(mu_);
  const bool preserved_secrets = preserve_admin_secrets(current_.admin, next_cfg.admin);
  if (!current_.admin.auth_password_hash.empty() &&
      (next_cfg.admin.auth_username != current_.admin.auth_username ||
       next_cfg.admin.auth_password_hash != current_.admin.auth_password_hash)) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "use /api/auth/password to change configured admin password credentials"});
  }

  if (const auto st = validate_url_list_paths(current_, next_cfg, config_path_); !st) {
    return std::unexpected(st.error());
  }

  if (!config_path_.empty()) {
    const std::string to_write = preserved_secrets ? serialize_config_to_toml(next_cfg) : std::string(toml_text);
    if (const auto st = save_config_to_file(config_path_, to_write); !st) {
      return std::unexpected(st.error());
    }
  }

  const bool clients_changed = current_.clients != next_cfg.clients;
  std::vector<ClientDefinition> next_client_defs;
  if (clients_changed && client_registry_ != nullptr) {
    auto defs = build_client_definitions(next_cfg.clients);
    if (!defs) {
      return std::unexpected(defs.error());
    }
    next_client_defs = std::move(*defs);
  }

  const bool list_grant_restart =
      list_paths_require_restart(applied_lists_dir_, applied_lists_, next_cfg, config_path_);
  const bool restart_required =
      list_grant_restart || config_requires_restart(current_, next_cfg, clients_changed, client_registry_ != nullptr);

  const bool custom_rules_changed = current_.rules.custom_rules != next_cfg.rules.custom_rules;
  const bool rules_changed =
      !list_grant_restart &&
      (rules_restart_pending_ || current_.rules.lists != next_cfg.rules.lists || custom_rules_changed);
  const bool services_changed = current_.rules.blocked_services != next_cfg.rules.blocked_services ||
                                current_.rules.safe_search_enabled != next_cfg.rules.safe_search_enabled ||
                                current_.rules.safe_search_engines != next_cfg.rules.safe_search_engines ||
                                current_.rules.service_schedules != next_cfg.rules.service_schedules;

  if (clients_changed && client_registry_ != nullptr) {
    client_registry_->replace_static_clients(std::move(next_client_defs));
  }

  if (resolver_ != nullptr) {
    resolver_->set_policy(next_cfg.upstreams.policy);
  }

  const auto reloaded_res =
      apply_rule_manager_updates(current_, next_cfg, config_path_, list_grant_restart, rules_changed,
                                 custom_rules_changed, services_changed, rule_manager_, scheduler_);
  if (!reloaded_res) {
    return std::unexpected(reloaded_res.error());
  }
  const bool reloaded_rules = *reloaded_res;
  rules_restart_pending_ = list_grant_restart;

  const bool updates_changed = current_.updates != next_cfg.updates;
  const UpdatesConfig next_updates = next_cfg.updates;
  std::uint64_t next_updates_gen = 0;
  UpdatesConfigCallback updates_cb;
  if (updates_changed) {
    next_updates_gen = ++updates_gen_;
    updates_cb = on_updates_config_changed_;
  }
  current_ = std::move(next_cfg);

  ConfigSaveResult out{
      .restart_required = restart_required,
      .reloaded_rules = reloaded_rules,
      .generation = 0,
      .rule_count = 0,
  };
  if (rule_store_ != nullptr) {
    if (const auto snap = rule_store_->load(); snap != nullptr) {
      out.generation = snap->generation;
      out.rule_count = snap->rule_count;
    }
  }
  lock.unlock();
  if (updates_cb) {
    const std::scoped_lock cb_lock(updates_cb_mu_);
    if (next_updates_gen > last_delivered_updates_gen_) {
      last_delivered_updates_gen_ = next_updates_gen;
      updates_cb(next_updates);
    }
  }
  return out;
}

Result<std::vector<StaticClientConfig>> ConfigManager::upsert_client(const StaticClientConfig &client) {
  if (client.name.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "client name must not be empty"});
  }
  if (const auto def = build_client_definition(client); !def) {
    return std::unexpected(def.error());
  }

  const std::scoped_lock lock(mu_);
  NxdropConfig next_cfg = current_;
  const auto it = std::ranges::find_if(
      next_cfg.clients, [&](const StaticClientConfig &c) { return NXDROP_TU::iequals_ascii(c.name, client.name); });
  if (it != next_cfg.clients.end()) {
    *it = client;
  } else {
    next_cfg.clients.push_back(client);
  }

  auto defs = build_client_definitions(next_cfg.clients);
  if (!defs) {
    return std::unexpected(defs.error());
  }
  if (!config_path_.empty()) {
    const std::string toml_text = serialize_config_to_toml(next_cfg);
    if (const auto st = save_config_to_file(config_path_, toml_text); !st) {
      return std::unexpected(st.error());
    }
  }
  current_.clients = std::move(next_cfg.clients);
  if (client_registry_ != nullptr) {
    client_registry_->replace_static_clients(std::move(*defs));
  }
  return current_.clients;
}

Result<std::vector<StaticClientConfig>> ConfigManager::remove_client(std::string_view name) {
  if (name.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "client name must not be empty"});
  }

  const std::scoped_lock lock(mu_);
  NxdropConfig next_cfg = current_;
  const auto it = std::ranges::find_if(
      next_cfg.clients, [&](const StaticClientConfig &c) { return NXDROP_TU::iequals_ascii(c.name, name); });
  if (it == next_cfg.clients.end()) {
    return std::unexpected(Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "client not found"});
  }
  next_cfg.clients.erase(it);

  auto defs = build_client_definitions(next_cfg.clients);
  if (!defs) {
    return std::unexpected(defs.error());
  }
  if (!config_path_.empty()) {
    const std::string toml_text = serialize_config_to_toml(next_cfg);
    if (const auto st = save_config_to_file(config_path_, toml_text); !st) {
      return std::unexpected(st.error());
    }
  }
  current_.clients = std::move(next_cfg.clients);
  if (client_registry_ != nullptr) {
    client_registry_->replace_static_clients(std::move(*defs));
  }
  return current_.clients;
}

Status ConfigManager::set_admin_credentials(std::string username, std::string password_hash) {
  if (username.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "admin username must not be empty"});
  }
  if (!is_valid_argon2id_phc(password_hash)) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "admin password hash must be a valid Argon2id PHC string"});
  }

  const std::scoped_lock lock(mu_);
  NxdropConfig next_cfg = current_;
  next_cfg.admin.auth_username = std::move(username);
  next_cfg.admin.auth_password_hash = std::move(password_hash);
  if (!config_path_.empty()) {
    const std::string toml_text = serialize_config_to_toml(next_cfg);
    if (const auto st = save_config_to_file(config_path_, toml_text); !st) {
      return std::unexpected(st.error());
    }
  }
  current_.admin.auth_username = std::move(next_cfg.admin.auth_username);
  current_.admin.auth_password_hash = std::move(next_cfg.admin.auth_password_hash);
  return {};
}

} // namespace nxdrop
