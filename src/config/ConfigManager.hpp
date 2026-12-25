// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <admin/AdminServer.hpp>
#include <common/Result.hpp>
#include <config/Config.hpp>
#include <functional>
#include <mutex>
#include <rules/ClientMatcher.hpp>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nxdrop {

class ForwardingResolver;
class ListUpdateScheduler;
class RuleManager;
class RuleStore;

[[nodiscard]] Result<ClientDefinition> build_client_definition(const StaticClientConfig &sc);
[[nodiscard]] Result<std::vector<ClientDefinition>>
build_client_definitions(std::span<const StaticClientConfig> clients);

class ConfigManager {
public:
  using Validator = std::function<Status(const NxdropConfig &)>;
  using UpdatesConfigCallback = std::function<void(const UpdatesConfig &)>;

  ConfigManager(NxdropConfig initial_cfg, std::string config_path, ForwardingResolver *resolver,
                RuleManager *rule_manager, RuleStore *rule_store, ListUpdateScheduler *scheduler,
                Validator validator = {}, ClientRegistry *client_registry = nullptr,
                UpdatesConfigCallback on_updates_config_changed = {});

  ConfigManager(const ConfigManager &) = delete;
  ConfigManager &operator=(const ConfigManager &) = delete;
  ConfigManager(ConfigManager &&) = delete;
  ConfigManager &operator=(ConfigManager &&) = delete;
  ~ConfigManager() = default;

  void persist_rules_snapshot();
  [[nodiscard]] ConfigSnapshot snapshot() const;
  [[nodiscard]] Result<ConfigSaveResult> save(std::string_view toml_text);
  [[nodiscard]] Result<std::vector<StaticClientConfig>> upsert_client(const StaticClientConfig &client);
  [[nodiscard]] Result<std::vector<StaticClientConfig>> remove_client(std::string_view name);
  [[nodiscard]] Status set_admin_credentials(std::string username, std::string password_hash);

private:
  mutable std::mutex mu_;
  mutable std::mutex updates_cb_mu_;
  std::uint64_t updates_gen_{0};
  std::uint64_t last_delivered_updates_gen_{0};
  NxdropConfig current_;
  std::string applied_lists_dir_;
  std::vector<FilterListConfig> applied_lists_;
  bool rules_restart_pending_{false};
  std::string config_path_;
  ForwardingResolver *resolver_{nullptr};
  RuleManager *rule_manager_{nullptr};
  RuleStore *rule_store_{nullptr};
  ListUpdateScheduler *scheduler_{nullptr};
  Validator validator_;
  ClientRegistry *client_registry_{nullptr};
  UpdatesConfigCallback on_updates_config_changed_{}; // NOLINT(readability-redundant-member-init)
};

} // namespace nxdrop
