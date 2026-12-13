#pragma once

#include <common/Result.hpp>
#include <cstdint>
#include <functional>
#include <memory>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <resolver/ForwardingResolver.hpp>
#include <rules/RuleAnnotator.hpp>
#include <rules/RuleEngine.hpp>
#include <string>
#include <string_view>

namespace nxdrop {

struct AdminServerConfig {
  std::string listen_host{"127.0.0.1"};
  std::uint16_t listen_port{8080};
  std::string auth_token;

  Metrics *metrics{nullptr};
  QueryLog *query_log{nullptr};
  RuleAnnotator *annotator{nullptr};
  RuleStore *rule_store{nullptr};
  ForwardingResolver *resolver{nullptr};

  std::function<Status()> on_reload;
  std::function<Status(std::string_view)> on_add_rule;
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

  [[nodiscard]] Status start();
  void stop();

  [[nodiscard]] std::uint16_t bound_port() const noexcept;
  [[nodiscard]] bool running() const noexcept;

private:
  explicit AdminServer(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

} // namespace nxdrop
