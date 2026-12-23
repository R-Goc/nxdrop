// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <admin/AdminServer.hpp>
#include <common/Result.hpp>
#include <condition_variable>
#include <config/Config.hpp>
#include <cstdint>
#include <functional>
#include <mutex>
#include <rules/RuleAnnotator.hpp>
#include <rules/RuleEngine.hpp>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace nxdrop {

[[nodiscard]] std::string resolve_lists_dir(const std::string &configured_dir, const std::string &config_path);
[[nodiscard]] std::string sanitize_list_filename(std::string_view name);

class RuleManager {
public:
  RuleManager(std::vector<FilterListConfig> lists, std::vector<std::string> custom_rules, std::string lists_dir,
              std::uint32_t update_interval_secs, RuleStore *store, RuleAnnotator *annotator,
              std::vector<std::string> blocked_services = {}, bool safe_search_enabled = false,
              std::vector<std::string> safe_search_engines = {},
              std::vector<BlockedServiceScheduleConfig> service_schedules = {});

  void set_persist_callback(std::function<void()> cb);
  void set_update_interval_secs(std::uint32_t secs);
  void set_next_update_check_ms(std::int64_t next_ms);
  void set_lists_dir(std::string dir);

  [[nodiscard]] Status reload();
  [[nodiscard]] Status add_custom_rule(std::string_view rule);
  [[nodiscard]] Status remove_custom_rule(std::string_view rule);
  [[nodiscard]] Status set_rules(std::vector<FilterListConfig> lists, std::vector<std::string> custom_rules);
  [[nodiscard]] Status set_services(std::vector<std::string> blocked_services, bool safe_search_enabled,
                                    std::vector<std::string> safe_search_engines, bool persist = true);
  [[nodiscard]] Status set_service_schedules(std::vector<BlockedServiceScheduleConfig> service_schedules,
                                             bool persist = true);
  [[nodiscard]] Status set_services_and_schedules(std::vector<std::string> blocked_services, bool safe_search_enabled,
                                                  std::vector<std::string> safe_search_engines,
                                                  std::vector<BlockedServiceScheduleConfig> service_schedules,
                                                  bool persist = true);
  [[nodiscard]] Result<RulesOverview> add_filter_list(FilterListConfig fl);
  [[nodiscard]] Result<RulesOverview> remove_filter_list(std::string_view name);
  [[nodiscard]] Result<ListUpdateSummary> check_for_updates();
  [[nodiscard]] RulesOverview overview() const;

private:
  [[nodiscard]] bool has_duplicate_locked(const FilterListConfig &candidate) const noexcept;
  [[nodiscard]] bool has_list_path_conflict_locked(std::string_view dest_path) const;
  [[nodiscard]] bool has_pending_path_conflict_locked(std::string_view dest_path) const;
  [[nodiscard]] RulesOverview overview_locked() const;
  [[nodiscard]] Status compile_and_publish_locked();
  [[nodiscard]] Status reload_locked();

  mutable std::mutex mu_;
  std::vector<FilterListConfig> lists_;
  std::vector<std::string> pending_list_paths_;
  std::vector<std::string> custom_rules_;
  std::vector<std::string> blocked_services_;
  bool safe_search_enabled_{false};
  std::vector<std::string> safe_search_engines_;
  std::vector<BlockedServiceScheduleConfig> service_schedules_;
  std::string lists_dir_;
  std::uint32_t update_interval_secs_{3600};
  std::int64_t last_update_check_ms_{0};
  std::int64_t last_update_changed_ms_{0};
  std::int64_t next_update_check_ms_{0};
  std::string last_update_status_;
  RuleStore *store_{nullptr};
  RuleAnnotator *annotator_{nullptr};
  std::function<void()> on_persist_{}; // NOLINT(readability-redundant-member-init)
  std::uint64_t generation_{0};
};

class ListUpdateScheduler {
public:
  ListUpdateScheduler(RuleManager *rule_manager, std::uint32_t interval_secs);
  ~ListUpdateScheduler();

  ListUpdateScheduler(const ListUpdateScheduler &) = delete;
  ListUpdateScheduler &operator=(const ListUpdateScheduler &) = delete;
  ListUpdateScheduler(ListUpdateScheduler &&) = delete;
  ListUpdateScheduler &operator=(ListUpdateScheduler &&) = delete;

  void start();
  void set_interval_secs(std::uint32_t secs);
  void stop();

private:
  void run_loop();

  RuleManager *rule_manager_{nullptr};
  std::mutex mu_;
  std::condition_variable cv_;
  std::uint32_t interval_secs_{3600};
  bool stop_{false};
  std::thread thread_;
};

} // namespace nxdrop
