// SPDX-License-Identifier: BSD-3-Clause

#include <daemon/Daemon.hpp>

#include <admin/AdminServer.hpp>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <common/Version.hpp>
#include <config/ConfigManager.hpp>
#include <cstdio>
#include <cstdlib>
#include <dns/DnsServer.hpp>
#include <filesystem>
#include <memory>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <obs/StatsCollector.hpp>
#include <print>
#include <resolver/ForwardingResolver.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleAnnotator.hpp>
#include <rules/RuleEngine.hpp>
#include <rules/RuleManager.hpp>
#include <sandbox/Sandbox.hpp>
#include <string_view>
#include <thread>
#include <transport/EncryptedListener.hpp>
#include <unistd.h>
#include <update/SelfUpdater.hpp>
#include <update/Supervisor.hpp>
#include <utility>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

void maybe_reload_dhcp_leases(ClientRegistry &registry, const std::string &path) {
  if (!path.empty()) {
    [[maybe_unused]] const auto res = registry.reload_dhcp_leases_if_changed(path);
  }
}

[[nodiscard]] Status populate_clients(const NxdropConfig &cfg, ClientRegistry &registry) {
  auto defs = build_client_definitions(cfg.clients);
  if (!defs) {
    return std::unexpected(defs.error());
  }
  registry.replace_static_clients(std::move(*defs));
  maybe_reload_dhcp_leases(registry, cfg.rules.dhcp_leases_path);
  return {};
}

[[nodiscard]] Result<std::vector<EncryptedListenerConfig>> build_encrypted_listeners(const ServerConfig &sc) {
  std::vector<EncryptedListenerConfig> out;
  TlsCredentials tls{};
  tls.cert_pem_file = sc.tls_cert;
  tls.key_pem_file = sc.tls_key;

  const auto add_listener = [&](const std::string &addr_str, TransportProto proto, bool needs_tls) -> Status {
    if (addr_str.empty()) {
      return {};
    }
    if (needs_tls && !tls.configured()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "TLS listener configured without server.tls_cert and tls_key"});
    }
    auto addr = parse_host_port(addr_str, default_transport_port(proto));
    if (!addr) {
      return std::unexpected(addr.error());
    }
    out.push_back(EncryptedListenerConfig{
        .proto = proto,
        .bind_addr = *addr,
        .reuse_port = sc.reuse_port,
        .tls = needs_tls ? tls : TlsCredentials{},
        .doh_path = "/dns-query",
        .io_timeout_ms = 2000,
    });
    return {};
  };

  if (const auto st = add_listener(sc.listen_tcp, TransportProto::Tcp, false); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = add_listener(sc.listen_dot, TransportProto::DoT, true); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = add_listener(sc.listen_doh, TransportProto::DoH, true); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = add_listener(sc.listen_doq, TransportProto::DoQ, true); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = add_listener(sc.listen_doh3, TransportProto::DoH3, true); !st) {
    return std::unexpected(st.error());
  }
  return out;
}

[[nodiscard]] bool env_flag_enabled(const char *name) noexcept {
  const char *val = std::getenv(name); // NOLINT(concurrency-mt-unsafe)
  return val != nullptr && std::string_view(val) == "1";
}

[[nodiscard]] Result<std::unique_ptr<AdminServer>>
bind_admin_server(const AdminConfig &admin_cfg, const std::string &config_path, Metrics &metrics, QueryLog &query_log,
                  StatsCollector &stats_collector, RuleAnnotator *annotator, RuleStore &rule_store,
                  ForwardingResolver *resolver, ProtectionController *protection, RuleManager &rule_manager,
                  ConfigManager &config_manager, ClientRegistry &client_registry, SelfUpdater &self_updater) {
  auto hp = split_host_port(admin_cfg.listen, 8080);
  if (!hp) {
    std::println(stderr, "nxdrop: invalid admin.listen: {}", hp.error().message);
    return std::unexpected(hp.error());
  }
  auto admin_res = AdminServer::create(AdminServerConfig{
      .listen_host = hp->first,
      .listen_port = hp->second,
      .auth_token = admin_cfg.auth_token,
      .auth_username = admin_cfg.auth_username,
      .auth_password_hash = admin_cfg.auth_password_hash,
      .tls_cert = admin_cfg.tls_cert,
      .tls_key = admin_cfg.tls_key,
      .session_ttl_secs = admin_cfg.session_ttl_secs,
      .allow_initial_setup = !config_path.empty(),
      .on_set_credentials =
          [&config_manager](std::string_view username, std::string_view password_hash) {
            return config_manager.set_admin_credentials(std::string(username), std::string(password_hash));
          },
      .metrics = &metrics,
      .query_log = &query_log,
      .stats_collector = &stats_collector,
      .query_log_path = admin_cfg.query_log_path,
      .annotator = annotator,
      .rule_store = &rule_store,
      .client_registry = &client_registry,
      .resolver = resolver,
      .protection = protection,
      .on_reload = [&rule_manager] { return rule_manager.reload(); },
      .on_add_rule = [&rule_manager](std::string_view rule) { return rule_manager.add_custom_rule(rule); },
      .on_get_config = [&config_manager] { return config_manager.snapshot(); },
      .on_save_config = [&config_manager](std::string_view toml_text) { return config_manager.save(toml_text); },
      .on_get_rules = [&rule_manager] { return rule_manager.overview(); },
      .on_remove_rule = [&rule_manager](std::string_view rule) { return rule_manager.remove_custom_rule(rule); },
      .on_add_list = [&rule_manager](const FilterListConfig &fl) { return rule_manager.add_filter_list(fl); },
      .on_remove_list = [&rule_manager](std::string_view name) { return rule_manager.remove_filter_list(name); },
      .on_check_updates = [&rule_manager] { return rule_manager.check_for_updates(); },
      .on_set_services =
          [&rule_manager](const ServicesState &state) {
            return rule_manager.set_services_and_schedules(state.blocked_services, state.safe_search_enabled,
                                                           state.safe_search_engines, state.service_schedules);
          },
      .on_clear_cache = [resolver] { return (resolver != nullptr) ? resolver->clear_cache() : std::size_t{0}; },
      .on_get_clients =
          [&config_manager, &client_registry] {
            return ClientsOverview{
                .clients = config_manager.snapshot().config.clients,
                .leases = client_registry.list_leases(),
            };
          },
      .on_upsert_client = [&config_manager,
                           &client_registry](const StaticClientConfig &client) -> Result<ClientsOverview> {
        auto updated = config_manager.upsert_client(client);
        if (!updated) {
          return std::unexpected(updated.error());
        }
        return ClientsOverview{.clients = std::move(*updated), .leases = client_registry.list_leases()};
      },
      .on_remove_client = [&config_manager, &client_registry](std::string_view name) -> Result<ClientsOverview> {
        auto updated = config_manager.remove_client(name);
        if (!updated) {
          return std::unexpected(updated.error());
        }
        return ClientsOverview{.clients = std::move(*updated), .leases = client_registry.list_leases()};
      },
      .on_get_update_status = [&self_updater] { return self_updater.status(); },
      .on_check_self_update = [&self_updater] { return self_updater.check_for_updates(); },
      .on_apply_self_update = [&self_updater] { return self_updater.apply_async(); },
      .on_rollback_self_update = [&self_updater] { return self_updater.rollback_async(); },
  });
  if (!admin_res) {
    std::println(stderr, "nxdrop: failed to create AdminServer: {}", admin_res.error().message);
    return std::unexpected(admin_res.error());
  }
  if (const auto st = (*admin_res)->bind(); !st) {
    std::println(stderr, "nxdrop: failed to bind AdminServer: {}", st.error().message);
    return std::unexpected(st.error());
  }
  return std::move(*admin_res);
}

void ensure_writable_parent_dir(std::string_view file_path) noexcept {
  if (file_path.empty()) {
    return;
  }
  const std::filesystem::path parent = std::filesystem::path(file_path).parent_path();
  if (parent.empty()) {
    return;
  }
  std::error_code ec;
  std::filesystem::create_directories(parent, ec);
}

[[nodiscard]] bool is_config_dir_writable(const std::string &config_path, bool writable) {
  if (config_path.empty() || !writable) {
    return false;
  }
  const std::filesystem::path cfg_parent = std::filesystem::path(config_path).parent_path();
  const std::string check_dir = cfg_parent.empty() ? std::string(".") : cfg_parent.string();
  return (::access(check_dir.c_str(), W_OK) == 0);
}

[[nodiscard]] Result<SandboxReport> apply_daemon_sandbox(const NxdropConfig &cfg, const std::string &config_path,
                                                         bool config_writable, const std::string &lists_dir,
                                                         const SelfUpdater &self_updater) {
  if (!lists_dir.empty()) {
    std::error_code ec;
    std::filesystem::create_directories(lists_dir, ec);
  }
  ensure_writable_parent_dir(cfg.admin.stats_path);
  ensure_writable_parent_dir(cfg.admin.query_log_path);

  SandboxInputs in{
      .config_path = config_path,
      .config_writable = config_writable,
      .lists_dir = lists_dir,
      .extra_ro_list_paths = {},
      .extra_rw_list_paths = {},
      .stats_path = cfg.admin.stats_path,
      .query_log_path = cfg.admin.query_log_path,
      .dhcp_leases_path = cfg.rules.dhcp_leases_path,
      .staging_dir = self_updater.staging_dir(),
      .protected_bin_dir = self_updater.update_bin_dir(),
      .require_sandbox = env_flag_enabled("NXDROP_REQUIRE_SANDBOX"),
      .allow_core_dumps = env_flag_enabled("NXDROP_ALLOW_CORE_DUMPS"),
      .disable_sandbox = env_flag_enabled("NXDROP_DISABLE_SANDBOX"),
  };
  for (const FilterListConfig &fl : cfg.rules.lists) {
    if (fl.path.empty()) {
      continue;
    }
    if (!fl.url.empty()) {
      in.extra_rw_list_paths.push_back(fl.path);
    } else {
      in.extra_ro_list_paths.push_back(fl.path);
    }
  }
  auto res = apply_sandbox(build_sandbox_plan(in));
  if (!res) {
    std::println(stderr, "nxdrop: failed to apply sandbox: {}", res.error().message);
    return res;
  }
  for (const std::string &warning : res->warnings) {
    std::println(stderr, "nxdrop: sandbox warning: {}", warning);
  }
  return res;
}

[[nodiscard]] Status start_bound_admin_server(AdminServer &admin_server, const AdminConfig &admin_cfg) {
  if (const auto st = admin_server.start(); !st) {
    std::println(stderr, "nxdrop: failed to start AdminServer: {}", st.error().message);
    return st;
  }
  if (admin_server.requires_initial_setup()) {
    const auto hp = split_host_port(admin_cfg.listen, 8080);
    const std::string_view scheme = (!admin_cfg.tls_cert.empty() && !admin_cfg.tls_key.empty()) ? "https" : "http";
    const std::string_view host = hp ? std::string_view(hp->first) : std::string_view(admin_cfg.listen);
    std::println("nxdrop: admin Web UI running in initial setup mode on {}://{}:{} "
                 "(create an admin account in the browser)",
                 scheme, host, admin_server.bound_port());
  }
  return {};
}

[[nodiscard]] Result<std::vector<std::unique_ptr<DnsServer>>>
create_dns_workers(const NxdropConfig &cfg, std::uint32_t worker_count, const SocketAddr &udp_addr,
                   const std::vector<EncryptedListenerConfig> &enc_listeners, Metrics &metrics, QueryLog &query_log,
                   StatsCollector &stats_collector, ProtectionController &protection, ForwardingResolver &resolver,
                   const RuleStore &rule_store, const ClientRegistry &client_registry) {
  std::vector<std::unique_ptr<DnsServer>> workers;
  workers.reserve(worker_count);
  for (std::uint32_t i = 0; i < worker_count; ++i) {
    DnsServerConfig scfg{};
    scfg.bind_addr = udp_addr;
    scfg.reuse_port = cfg.server.reuse_port || worker_count > 1U;
    scfg.io_config.preference = cfg.server.io_backend;
    scfg.io_config.prefer_io_uring = (cfg.server.io_backend != IoBackendPreference::Epoll);
    scfg.block_mode = cfg.server.block_mode;
    scfg.block_ipv4 = cfg.server.block_ipv4;
    scfg.block_ipv6 = cfg.server.block_ipv6;
    scfg.blocked_response_ttl = cfg.server.blocked_response_ttl;
    scfg.ratelimit_qps = cfg.server.ratelimit_qps;
    scfg.allowed_clients = cfg.server.allowed_clients;
    scfg.disallowed_clients = cfg.server.disallowed_clients;
    scfg.disallowed_domains = cfg.server.disallowed_domains;
    scfg.metrics = &metrics;
    scfg.query_log = &query_log;
    scfg.stats_collector = &stats_collector;
    scfg.protection = &protection;
    scfg.worker_id = i;
    if (i == 0) {
      scfg.encrypted_listeners = enc_listeners;
    }
    auto srv = DnsServer::create(scfg, resolver.backend(), &rule_store, &client_registry);
    if (!srv) {
      std::println(stderr, "nxdrop: failed to create DNS worker {}: {}", i, srv.error().message);
      return std::unexpected(srv.error());
    }
    workers.push_back(std::move(*srv));
  }
  return workers;
}

void run_signal_and_dhcp_loop(DaemonSignals signals, const std::atomic<bool> &restart_stop,
                              ClientRegistry &client_registry, const std::string &dhcp_path, RuleManager &rule_manager,
                              const RuleStore &rule_store, const StatsCollector &stats_collector,
                              const std::string &stats_path) {
  auto last_dhcp_check = std::chrono::steady_clock::now();
  auto last_stats_save = last_dhcp_check;
  while ((signals.stop_requested == nullptr || *signals.stop_requested == 0) &&
         !restart_stop.load(std::memory_order_acquire)) {
    if (signals.reload_requested != nullptr && *signals.reload_requested != 0) {
      *signals.reload_requested = 0;
      maybe_reload_dhcp_leases(client_registry, dhcp_path);
      if (const auto st = rule_manager.reload(); !st) {
        std::println(stderr, "nxdrop: SIGHUP reload failed: {}", st.error().message);
      } else {
        const auto snap = rule_store.load();
        std::println("nxdrop: reloaded rules (generation={}, rules={})", snap->generation, snap->rule_count);
      }
    }
    const auto now = std::chrono::steady_clock::now();
    if (now - last_dhcp_check >= std::chrono::seconds(1)) {
      last_dhcp_check = now;
      maybe_reload_dhcp_leases(client_registry, dhcp_path);
    }
    if (!stats_path.empty() && now - last_stats_save >= std::chrono::seconds(60)) {
      last_stats_save = now;
      if (const auto st = stats_collector.save_to_file(stats_path); !st) {
        std::println(stderr, "nxdrop: warning: failed to save stats to '{}': {}", stats_path, st.error().message);
      }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
}

} // namespace NXDROP_TU
} // namespace

Status validate_daemon_config(const NxdropConfig &cfg) {
  if (cfg.upstreams.servers.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "upstreams.servers must not be empty"});
  }
  if (!cfg.upstreams.ecs_custom_ip.empty()) {
    if (const auto ip = IpAddr::parse(cfg.upstreams.ecs_custom_ip); !ip) {
      return std::unexpected(ip.error());
    }
  }
  ClientRegistry test_reg;
  if (const auto st = NXDROP_TU::populate_clients(cfg, test_reg); !st) {
    return std::unexpected(st.error());
  }
  if (const auto enc = NXDROP_TU::build_encrypted_listeners(cfg.server); !enc) {
    return std::unexpected(enc.error());
  }
  return {};
}

int run_daemon(const NxdropConfig &cfg, const std::string &config_path, DaemonSignals signals) {
  if (cfg.upstreams.servers.empty()) {
    std::println(stderr, "nxdrop: at least one upstream server must be configured in [upstreams].servers");
    return 1;
  }

  auto udp_addr = parse_host_port(cfg.server.listen_udp, 53);
  if (!udp_addr) {
    std::println(stderr, "nxdrop: invalid server.listen_udp: {}", udp_addr.error().message);
    return 1;
  }

  auto enc_listeners = NXDROP_TU::build_encrypted_listeners(cfg.server);
  if (!enc_listeners) {
    std::println(stderr, "nxdrop: invalid encrypted listener config: {}", enc_listeners.error().message);
    return 1;
  }

  ClientRegistry client_registry;
  if (const auto st = NXDROP_TU::populate_clients(cfg, client_registry); !st) {
    std::println(stderr, "nxdrop: invalid client config: {}", st.error().message);
    return 1;
  }

  std::vector<SocketAddr> bootstrap_addrs;
  bootstrap_addrs.reserve(cfg.upstreams.bootstrap.size());
  for (const std::string &bs : cfg.upstreams.bootstrap) {
    auto addr = parse_host_port(bs, 53);
    if (!addr) {
      std::println(stderr, "nxdrop: invalid upstreams.bootstrap entry '{}': {}", bs, addr.error().message);
      return 1;
    }
    bootstrap_addrs.push_back(*addr);
  }

  IpAddr ecs_custom_ip{};
  if (!cfg.upstreams.ecs_custom_ip.empty()) {
    auto ip_res = IpAddr::parse(cfg.upstreams.ecs_custom_ip);
    if (!ip_res) {
      std::println(stderr, "nxdrop: invalid upstreams.ecs_custom_ip '{}': {}", cfg.upstreams.ecs_custom_ip,
                   ip_res.error().message);
      return 1;
    }
    ecs_custom_ip = *ip_res;
  }

  const ForwardingResolverConfig resolver_cfg{
      .upstreams = cfg.upstreams.servers,
      .upstream_timeout_ms = cfg.upstreams.timeout_ms,
      .cache_config = cfg.cache,
      .policy = cfg.upstreams.policy,
      .conditional_rules = cfg.upstreams.conditional,
      .fallbacks = cfg.upstreams.fallbacks,
      .bootstrap_servers = std::move(bootstrap_addrs),
      .private_rdns = cfg.upstreams.private_rdns,
      .use_private_rdns = cfg.upstreams.use_private_rdns,
      .edns_client_subnet = cfg.upstreams.edns_client_subnet,
      .ecs_ipv4_prefix = cfg.upstreams.ecs_ipv4_prefix,
      .ecs_ipv6_prefix = cfg.upstreams.ecs_ipv6_prefix,
      .ecs_custom_ip = ecs_custom_ip,
  };
  auto resolver_res = ForwardingResolver::create(resolver_cfg);
  if (!resolver_res) {
    std::println(stderr, "nxdrop: failed to create ForwardingResolver: {}", resolver_res.error().message);
    return 1;
  }
  std::unique_ptr<ForwardingResolver> resolver = std::move(*resolver_res);

  auto annotator_res = RuleAnnotator::create();
  if (!annotator_res) {
    std::println(stderr, "nxdrop: failed to create RuleAnnotator: {}", annotator_res.error().message);
    return 1;
  }
  const std::unique_ptr<RuleAnnotator> annotator = std::move(*annotator_res);

  RuleStore rule_store;
  const std::string lists_dir = resolve_lists_dir(cfg.rules.lists_dir, config_path);
  RuleManager rule_manager(cfg.rules.lists, cfg.rules.custom_rules, lists_dir, cfg.rules.update_interval_secs,
                           &rule_store, annotator.get(), cfg.rules.blocked_services, cfg.rules.safe_search_enabled,
                           cfg.rules.safe_search_engines, cfg.rules.service_schedules);
  if (const auto st = rule_manager.reload(); !st) {
    std::println(stderr, "nxdrop: failed to load initial rules: {}", st.error().message);
    return 1;
  }

  ListUpdateScheduler list_scheduler(&rule_manager, cfg.rules.update_interval_secs);

  const std::uint32_t worker_count =
      (cfg.server.workers > 0) ? cfg.server.workers : std::max<std::uint32_t>(1U, std::thread::hardware_concurrency());

  Metrics metrics(worker_count);
  QueryLog query_log(QueryLog::kDefaultCapacity, worker_count);
  StatsCollector stats_collector(StatsCollector::kDefaultMaxKeys, worker_count);
  if (!cfg.admin.stats_path.empty()) {
    if (const auto st = stats_collector.load_from_file(cfg.admin.stats_path); !st && st.error().sys_errno != ENOENT) {
      std::println(stderr, "nxdrop: warning: failed to load stats from '{}': {}", cfg.admin.stats_path,
                   st.error().message);
    }
  }
  std::atomic<bool> restart_stop{false};
  std::optional<SupervisorClient> supervisor = SupervisorClient::from_env();
  SelfUpdater self_updater(
      cfg.updates, config_path,
      [&restart_stop](const std::string & /*exec_path*/) { restart_stop.store(true, std::memory_order_release); }, {},
      supervisor ? &*supervisor : nullptr);
  UpdateCheckScheduler update_scheduler(&self_updater, cfg.updates);

  ProtectionController protection;
  ConfigManager config_manager(cfg, config_path, resolver.get(), &rule_manager, &rule_store, &list_scheduler,
                               &validate_daemon_config, &client_registry,
                               [&self_updater, &update_scheduler](const UpdatesConfig &next_updates) {
                                 self_updater.apply_config(next_updates);
                                 update_scheduler.apply_config(next_updates);
                               });
  rule_manager.set_persist_callback([&config_manager] { config_manager.persist_rules_snapshot(); });

  std::unique_ptr<AdminServer> admin_server;
  if (cfg.admin.enabled) {
    auto admin_res = NXDROP_TU::bind_admin_server(cfg.admin, config_path, metrics, query_log, stats_collector,
                                                  annotator.get(), rule_store, resolver.get(), &protection,
                                                  rule_manager, config_manager, client_registry, self_updater);
    if (!admin_res) {
      return 1;
    }
    admin_server = std::move(*admin_res);
  }

  auto workers_res = NXDROP_TU::create_dns_workers(cfg, worker_count, *udp_addr, *enc_listeners, metrics, query_log,
                                                   stats_collector, protection, *resolver, rule_store, client_registry);
  if (!workers_res) {
    if (admin_server) {
      admin_server->stop();
    }
    return 1;
  }
  std::vector<std::unique_ptr<DnsServer>> workers = std::move(*workers_res);

  const bool config_dir_writable = NXDROP_TU::is_config_dir_writable(config_path, config_manager.snapshot().writable);
  const auto sandbox_res =
      NXDROP_TU::apply_daemon_sandbox(cfg, config_path, config_dir_writable, lists_dir, self_updater);
  if (!sandbox_res) {
    if (admin_server) {
      admin_server->stop();
    }
    return 1;
  }

  if (admin_server && !NXDROP_TU::start_bound_admin_server(*admin_server, cfg.admin)) {
    return 1;
  }

  for (const auto &w : workers) {
    w->ensure_async_workers_started();
  }

  std::vector<std::thread> worker_threads;
  worker_threads.reserve(workers.size());
  for (const auto &w : workers) {
    worker_threads.emplace_back([ptr = w.get()] { ptr->run(); });
  }

  // Admin listener, in-process sandbox, and DNS workers (including async pools) are all up;
  // clear any pending update marker only after startup succeeds so failures trigger rollback.
  self_updater.mark_startup_healthy();

  QueryLogFlusher query_log_flusher(query_log,
                                    QueryLogFlushOptions{
                                        .path = cfg.admin.query_log_path,
                                        .compress = cfg.admin.query_log_compress,
                                        .max_bytes = cfg.admin.query_log_max_bytes,
                                        .retention_days = cfg.admin.query_log_retention_days,
                                        .annotator = annotator.get(),
                                    },
                                    cfg.admin.query_log_flush_secs);

  list_scheduler.start();
  update_scheduler.start();
  query_log_flusher.start();

  std::println("nxdrop {} running (workers={}, udp={}, io_backend={}, rules={}, sandbox={})", kVersion, worker_count,
               cfg.server.listen_udp, workers.front()->io_backend_name(), rule_store.load()->rule_count,
               format_sandbox_summary(*sandbox_res));

  NXDROP_TU::run_signal_and_dhcp_loop(signals, restart_stop, client_registry, cfg.rules.dhcp_leases_path, rule_manager,
                                      rule_store, stats_collector, cfg.admin.stats_path);

  update_scheduler.stop();
  list_scheduler.stop();
  if (admin_server) {
    admin_server->stop();
  }
  for (const auto &w : workers) {
    w->stop();
  }
  for (std::thread &t : worker_threads) {
    if (t.joinable()) {
      t.join();
    }
  }
  query_log_flusher.stop();
  if (!cfg.admin.stats_path.empty()) {
    if (const auto st = stats_collector.save_to_file(cfg.admin.stats_path); !st) {
      std::println(stderr, "nxdrop: warning: failed to save stats on shutdown to '{}': {}", cfg.admin.stats_path,
                   st.error().message);
    }
  }
  self_updater.stop();
  return 0;
}

} // namespace nxdrop
