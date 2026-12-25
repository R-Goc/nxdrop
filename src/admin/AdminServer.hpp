// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <config/Config.hpp>
#include <cstdint>
#include <dns/DnsServer.hpp>
#include <functional>
#include <memory>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <obs/StatsCollector.hpp>
#include <resolver/ForwardingResolver.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleAnnotator.hpp>
#include <rules/RuleEngine.hpp>
#include <string>
#include <string_view>
#include <update/SelfUpdater.hpp>
#include <vector>

namespace nxdrop {

struct ConfigSnapshot {
  NxdropConfig config{};
  std::string config_path;
  bool writable{false};
};

struct ConfigSaveResult {
  bool restart_required{false};
  bool reloaded_rules{false};
  std::uint64_t generation{0};
  std::uint32_t rule_count{0};
};

struct ServicesState {
  std::vector<std::string> blocked_services;
  bool safe_search_enabled{false};
  std::vector<std::string> safe_search_engines;
  std::vector<BlockedServiceScheduleConfig> service_schedules;
};

struct RulesOverview {
  std::uint64_t generation{0};
  std::uint32_t rule_count{0};
  std::vector<FilterListConfig> lists;
  std::vector<std::string> custom_rules;
  std::vector<std::string> blocked_services;
  bool safe_search_enabled{false};
  std::vector<std::string> safe_search_engines;
  std::vector<BlockedServiceScheduleConfig> service_schedules;
  std::uint32_t update_interval_secs{3600};
  std::int64_t last_update_check_ms{0};
  std::int64_t last_update_changed_ms{0};
  std::int64_t next_update_check_ms{0};
  std::string last_update_status{}; // NOLINT(readability-redundant-member-init)
};

struct ListUpdateSummary {
  std::uint32_t checked{0};
  std::uint32_t updated{0};
  std::uint32_t not_modified{0};
  std::uint32_t failed{0};
  std::uint64_t generation{0};
  std::uint32_t rule_count{0};
  std::int64_t next_update_check_ms{0};
};

struct ClientsOverview {
  std::vector<StaticClientConfig> clients;
  std::vector<DhcpLease> leases;
};

struct AdminServerConfig {
  std::string listen_host{"127.0.0.1"};
  std::uint16_t listen_port{8080};
  std::string auth_token{};         // NOLINT(readability-redundant-member-init)
  std::string auth_username{};      // NOLINT(readability-redundant-member-init)
  std::string auth_password_hash{}; // NOLINT(readability-redundant-member-init)
  std::string tls_cert{};           // NOLINT(readability-redundant-member-init)
  std::string tls_key{};            // NOLINT(readability-redundant-member-init)
  std::uint32_t session_ttl_secs{86400};
  bool allow_initial_setup{false};
  std::function<Status(std::string_view username, std::string_view password_hash)>
      on_set_credentials{}; // NOLINT(readability-redundant-member-init)

  Metrics *metrics{nullptr};
  QueryLog *query_log{nullptr};
  StatsCollector *stats_collector{nullptr};
  std::string query_log_path{}; // NOLINT(readability-redundant-member-init)
  RuleAnnotator *annotator{nullptr};
  RuleStore *rule_store{nullptr};
  const ClientRegistry *client_registry{nullptr};
  ForwardingResolver *resolver{nullptr};
  ProtectionController *protection{nullptr};

  std::function<Status()> on_reload{};                   // NOLINT(readability-redundant-member-init)
  std::function<Status(std::string_view)> on_add_rule{}; // NOLINT(readability-redundant-member-init)
  std::function<ConfigSnapshot()> on_get_config{};       // NOLINT(readability-redundant-member-init)
  std::function<Result<ConfigSaveResult>(std::string_view)>
      on_save_config{};                                     // NOLINT(readability-redundant-member-init)
  std::function<RulesOverview()> on_get_rules{};            // NOLINT(readability-redundant-member-init)
  std::function<Status(std::string_view)> on_remove_rule{}; // NOLINT(readability-redundant-member-init)
  std::function<Result<RulesOverview>(const FilterListConfig &)>
      on_add_list{};                                                       // NOLINT(readability-redundant-member-init)
  std::function<Result<RulesOverview>(std::string_view)> on_remove_list{}; // NOLINT(readability-redundant-member-init)
  std::function<Result<ListUpdateSummary>()> on_check_updates{};           // NOLINT(readability-redundant-member-init)
  std::function<Status(const ServicesState &)> on_set_services{};          // NOLINT(readability-redundant-member-init)
  std::function<std::size_t()> on_clear_cache{};                           // NOLINT(readability-redundant-member-init)
  std::function<ClientsOverview()> on_get_clients{};                       // NOLINT(readability-redundant-member-init)
  std::function<Result<ClientsOverview>(const StaticClientConfig &)>
      on_upsert_client{}; // NOLINT(readability-redundant-member-init)
  std::function<Result<ClientsOverview>(std::string_view)>
      on_remove_client{}; // NOLINT(readability-redundant-member-init)

  std::function<UpdateStatusSnapshot()> on_get_update_status{};         // NOLINT(readability-redundant-member-init)
  std::function<Result<UpdateStatusSnapshot>()> on_check_self_update{}; // NOLINT(readability-redundant-member-init)
  std::function<UpdateActionResult()> on_apply_self_update{};           // NOLINT(readability-redundant-member-init)
  std::function<UpdateActionResult()> on_rollback_self_update{};        // NOLINT(readability-redundant-member-init)
};

class AdminServer {
public:
  struct Impl;

  [[nodiscard]] static Result<std::unique_ptr<AdminServer>> create(AdminServerConfig config);

  ~AdminServer();

  AdminServer(const AdminServer &) = delete;
  AdminServer &operator=(const AdminServer &) = delete;
  AdminServer(AdminServer &&) = delete;
  AdminServer &operator=(AdminServer &&) = delete;

  [[nodiscard]] Status bind();
  [[nodiscard]] Status start();
  void stop();

  [[nodiscard]] std::uint16_t bound_port() const noexcept;
  [[nodiscard]] bool running() const noexcept;
  [[nodiscard]] bool requires_initial_setup() const noexcept;

private:
  explicit AdminServer(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

} // namespace nxdrop
