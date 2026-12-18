#include <config/ConfigManager.hpp>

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

ConfigManager::ConfigManager(NxdropConfig initial_cfg, std::string config_path, ForwardingResolver *resolver,
                             RuleManager *rule_manager, RuleStore *rule_store, ListUpdateScheduler *scheduler,
                             Validator validator)
    : current_(std::move(initial_cfg)), config_path_(std::move(config_path)), resolver_(resolver),
      rule_manager_(rule_manager), rule_store_(rule_store), scheduler_(scheduler), validator_(std::move(validator)) {}

void ConfigManager::persist_rules_snapshot() {
  const std::scoped_lock lock(mu_);
  if (rule_manager_ != nullptr) {
    const RulesOverview ov = rule_manager_->overview();
    current_.rules.lists = ov.lists;
    current_.rules.custom_rules = ov.custom_rules;
    current_.rules.blocked_services = ov.blocked_services;
    current_.rules.safe_search_enabled = ov.safe_search_enabled;
    current_.rules.safe_search_engines = ov.safe_search_engines;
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
    cfg.rules.lists = ov.lists;
    cfg.rules.custom_rules = ov.custom_rules;
    cfg.rules.blocked_services = ov.blocked_services;
    cfg.rules.safe_search_enabled = ov.safe_search_enabled;
    cfg.rules.safe_search_engines = ov.safe_search_engines;
  }
  return ConfigSnapshot{
      .config = std::move(cfg),
      .config_path = config_path_,
      .writable = !config_path_.empty(),
  };
}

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

  const std::scoped_lock lock(mu_);
  bool preserved_secrets = false;
  if (next_cfg.admin.auth_token.empty() && !current_.admin.auth_token.empty()) {
    next_cfg.admin.auth_token = current_.admin.auth_token;
    preserved_secrets = true;
  }
  if (next_cfg.admin.auth_username.empty() && next_cfg.admin.auth_password_hash.empty() &&
      !current_.admin.auth_password_hash.empty()) {
    next_cfg.admin.auth_username = current_.admin.auth_username;
    next_cfg.admin.auth_password_hash = current_.admin.auth_password_hash;
    preserved_secrets = true;
  }

  if (!config_path_.empty()) {
    const std::string to_write = preserved_secrets ? serialize_config_to_toml(next_cfg) : std::string(toml_text);
    if (const auto st = save_config_to_file(config_path_, to_write); !st) {
      return std::unexpected(st.error());
    }
  }

  const bool restart_required =
      current_.server != next_cfg.server || current_.upstreams.timeout_ms != next_cfg.upstreams.timeout_ms ||
      !NXDROP_TU::endpoints_equal(current_.upstreams.servers, next_cfg.upstreams.servers) ||
      !NXDROP_TU::endpoints_equal(current_.upstreams.fallbacks, next_cfg.upstreams.fallbacks) ||
      current_.upstreams.bootstrap != next_cfg.upstreams.bootstrap ||
      !NXDROP_TU::conditional_rules_equal(current_.upstreams.conditional, next_cfg.upstreams.conditional) ||
      current_.cache != next_cfg.cache || current_.clients != next_cfg.clients ||
      current_.rules.dhcp_leases_path != next_cfg.rules.dhcp_leases_path || current_.admin != next_cfg.admin;

  const bool rules_changed =
      current_.rules.lists != next_cfg.rules.lists || current_.rules.custom_rules != next_cfg.rules.custom_rules;
  const bool services_changed = current_.rules.blocked_services != next_cfg.rules.blocked_services ||
                                current_.rules.safe_search_enabled != next_cfg.rules.safe_search_enabled ||
                                current_.rules.safe_search_engines != next_cfg.rules.safe_search_engines;

  if (resolver_ != nullptr) {
    resolver_->set_policy(next_cfg.upstreams.policy);
  }

  if (current_.rules.update_interval_secs != next_cfg.rules.update_interval_secs) {
    if (rule_manager_ != nullptr) {
      rule_manager_->set_update_interval_secs(next_cfg.rules.update_interval_secs);
    }
    if (scheduler_ != nullptr) {
      scheduler_->set_interval_secs(next_cfg.rules.update_interval_secs);
    }
  }
  if (current_.rules.lists_dir != next_cfg.rules.lists_dir && rule_manager_ != nullptr) {
    rule_manager_->set_lists_dir(resolve_lists_dir(next_cfg.rules.lists_dir, config_path_));
  }

  bool reloaded_rules = false;
  if ((rules_changed || services_changed) && rule_manager_ != nullptr) {
    if (services_changed) {
      if (const auto st =
              rule_manager_->set_services(next_cfg.rules.blocked_services, next_cfg.rules.safe_search_enabled,
                                          next_cfg.rules.safe_search_engines, false);
          !st) {
        return std::unexpected(st.error());
      }
      reloaded_rules = true;
    }
    if (rules_changed) {
      if (const auto st = rule_manager_->set_rules(next_cfg.rules.lists, next_cfg.rules.custom_rules); !st) {
        return std::unexpected(st.error());
      }
      reloaded_rules = true;
    }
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
  return out;
}

} // namespace nxdrop
