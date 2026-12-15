#pragma once

#include <admin/AdminServer.hpp>
#include <common/Result.hpp>
#include <config/Config.hpp>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>

namespace nxdrop {

class ForwardingResolver;
class ListUpdateScheduler;
class RuleManager;
class RuleStore;

class ConfigManager {
public:
  using Validator = std::function<Status(const NxdropConfig &)>;

  ConfigManager(NxdropConfig initial_cfg, std::string config_path, ForwardingResolver *resolver,
                RuleManager *rule_manager, RuleStore *rule_store, ListUpdateScheduler *scheduler,
                Validator validator = {});

  ConfigManager(const ConfigManager &) = delete;
  ConfigManager &operator=(const ConfigManager &) = delete;
  ConfigManager(ConfigManager &&) = delete;
  ConfigManager &operator=(ConfigManager &&) = delete;
  ~ConfigManager() = default;

  void persist_rules_snapshot();
  [[nodiscard]] ConfigSnapshot snapshot() const;
  [[nodiscard]] Result<ConfigSaveResult> save(std::string_view toml_text);

private:
  mutable std::mutex mu_;
  NxdropConfig current_;
  std::string config_path_;
  ForwardingResolver *resolver_{nullptr};
  RuleManager *rule_manager_{nullptr};
  RuleStore *rule_store_{nullptr};
  ListUpdateScheduler *scheduler_{nullptr};
  Validator validator_;
};

} // namespace nxdrop
