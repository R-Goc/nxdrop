#include <admin/AdminServer.hpp>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <config/Config.hpp>
#include <csignal>
#include <cstdio>
#include <dns/DnsServer.hpp>
#include <exception>
#include <fstream>
#include <io/IoBackend.hpp>
#include <memory>
#include <mutex>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <print>
#include <resolver/ForwardingResolver.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/ListFetcher.hpp>
#include <rules/RuleAnnotator.hpp>
#include <rules/RuleEngine.hpp>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <transport/EncryptedListener.hpp>
#include <vector>

namespace {

volatile sig_atomic_t g_stop_requested = 0;
volatile sig_atomic_t g_reload_requested = 0;

void handle_stop_signal(int /*sig*/) noexcept { g_stop_requested = 1; }
void handle_reload_signal(int /*sig*/) noexcept { g_reload_requested = 1; }

void install_signal_handlers() noexcept {
  struct sigaction stop_sa{};
  stop_sa.sa_handler = &handle_stop_signal;
  sigemptyset(&stop_sa.sa_mask);
  stop_sa.sa_flags = 0;
  ::sigaction(SIGINT, &stop_sa, nullptr);
  ::sigaction(SIGTERM, &stop_sa, nullptr);

  struct sigaction hup_sa{};
  hup_sa.sa_handler = &handle_reload_signal;
  sigemptyset(&hup_sa.sa_mask);
  hup_sa.sa_flags = 0;
  ::sigaction(SIGHUP, &hup_sa, nullptr);
}

[[nodiscard]] nxdrop::Result<std::string> read_text_file(const std::string &path) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs.is_open()) {
    return std::unexpected(
        nxdrop::Error{.code = nxdrop::ErrorCode::IoError, .sys_errno = errno, .message = "failed to open file"});
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  if (ifs.bad()) {
    return std::unexpected(
        nxdrop::Error{.code = nxdrop::ErrorCode::IoError, .sys_errno = errno, .message = "failed to read file"});
  }
  return ss.str();
}

void maybe_reload_dhcp_leases(nxdrop::ClientRegistry &registry, const std::string &path) {
  if (!path.empty()) {
    [[maybe_unused]] const auto res = registry.reload_dhcp_leases_if_changed(path);
  }
}

[[nodiscard]] nxdrop::Status populate_clients(const nxdrop::NxdropConfig &cfg, nxdrop::ClientRegistry &registry) {
  for (const nxdrop::StaticClientConfig &sc : cfg.clients) {
    nxdrop::ClientDefinition def;
    def.name = sc.name;
    def.tags = sc.tags;
    for (const std::string &ip_str : sc.ips) {
      auto ip = nxdrop::IpAddr::parse(ip_str);
      if (!ip) {
        return std::unexpected(ip.error());
      }
      def.ips.push_back(*ip);
    }
    for (const std::string &cidr_str : sc.cidrs) {
      auto cidr = nxdrop::CidrPrefix::parse(cidr_str);
      if (!cidr) {
        return std::unexpected(cidr.error());
      }
      def.cidrs.push_back(*cidr);
    }
    registry.add_client(std::move(def));
  }
  maybe_reload_dhcp_leases(registry, cfg.rules.dhcp_leases_path);
  return {};
}

[[nodiscard]] nxdrop::Result<std::vector<nxdrop::EncryptedListenerConfig>>
build_encrypted_listeners(const nxdrop::ServerConfig &sc) {
  std::vector<nxdrop::EncryptedListenerConfig> out;
  nxdrop::TlsCredentials tls{};
  tls.cert_pem_file = sc.tls_cert;
  tls.key_pem_file = sc.tls_key;

  const auto add_listener = [&](const std::string &addr_str, nxdrop::TransportProto proto,
                                bool needs_tls) -> nxdrop::Status {
    if (addr_str.empty()) {
      return {};
    }
    if (needs_tls && !tls.configured()) {
      return std::unexpected(nxdrop::Error{.code = nxdrop::ErrorCode::InvalidArgument,
                                           .sys_errno = 0,
                                           .message = "TLS listener configured without server.tls_cert and tls_key"});
    }
    auto addr = nxdrop::parse_host_port(addr_str, nxdrop::default_transport_port(proto));
    if (!addr) {
      return std::unexpected(addr.error());
    }
    out.push_back(nxdrop::EncryptedListenerConfig{
        .proto = proto,
        .bind_addr = *addr,
        .reuse_port = sc.reuse_port,
        .tls = needs_tls ? tls : nxdrop::TlsCredentials{},
        .doh_path = "/dns-query",
        .io_timeout_ms = 2000,
    });
    return {};
  };

  if (const auto st = add_listener(sc.listen_tcp, nxdrop::TransportProto::Tcp, false); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = add_listener(sc.listen_dot, nxdrop::TransportProto::DoT, true); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = add_listener(sc.listen_doh, nxdrop::TransportProto::DoH, true); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = add_listener(sc.listen_doq, nxdrop::TransportProto::DoQ, true); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = add_listener(sc.listen_doh3, nxdrop::TransportProto::DoH3, true); !st) {
    return std::unexpected(st.error());
  }
  return out;
}

class RuleManager {
public:
  RuleManager(std::vector<nxdrop::FilterListConfig> lists, std::vector<std::string> custom_rules,
              nxdrop::RuleStore *store, nxdrop::RuleAnnotator *annotator)
      : lists_(std::move(lists)), custom_rules_(std::move(custom_rules)), store_(store), annotator_(annotator) {}

  [[nodiscard]] nxdrop::Status reload() {
    const std::scoped_lock lock(mu_);
    return reload_locked();
  }

  [[nodiscard]] nxdrop::Status add_custom_rule(std::string_view rule) {
    const std::scoped_lock lock(mu_);
    custom_rules_.emplace_back(rule);
    return reload_locked();
  }

  [[nodiscard]] nxdrop::Status remove_custom_rule(std::string_view rule) {
    const std::scoped_lock lock(mu_);
    const auto it = std::ranges::find(custom_rules_, rule);
    if (it == custom_rules_.end()) {
      return std::unexpected(
          nxdrop::Error{.code = nxdrop::ErrorCode::NotFound, .sys_errno = 0, .message = "custom rule not found"});
    }
    custom_rules_.erase(it);
    return reload_locked();
  }

  [[nodiscard]] nxdrop::Status set_rules(std::vector<nxdrop::FilterListConfig> lists,
                                         std::vector<std::string> custom_rules) {
    const std::scoped_lock lock(mu_);
    lists_ = std::move(lists);
    custom_rules_ = std::move(custom_rules);
    return reload_locked();
  }

  [[nodiscard]] nxdrop::RulesOverview overview() const {
    const std::scoped_lock lock(mu_);
    nxdrop::RulesOverview out;
    out.lists = lists_;
    out.custom_rules = custom_rules_;
    if (store_ != nullptr) {
      if (const auto snap = store_->load(); snap != nullptr) {
        out.generation = snap->generation;
        out.rule_count = snap->rule_count;
      }
    }
    return out;
  }

private:
  [[nodiscard]] nxdrop::Status reload_locked() {
    nxdrop::RuleCompiler compiler;
    std::vector<std::string> annotator_paths;
    annotator_paths.reserve(lists_.size());

    std::uint16_t list_idx = 0;
    for (const nxdrop::FilterListConfig &fl : lists_) {
      if (!fl.url.empty()) {
        auto fetch_res = nxdrop::fetch_filter_list(nxdrop::ListFetchRequest{.url = fl.url, .dest_path = fl.path});
        if (!fetch_res) {
          std::println(stderr, "nxdrop: warning: failed to fetch filter list '{}' from '{}': {}", fl.path, fl.url,
                       fetch_res.error().message);
        }
      }
      auto contents = read_text_file(fl.path);
      if (!contents) {
        std::println(stderr, "nxdrop: warning: failed to read filter list '{}': {}", fl.path, contents.error().message);
        annotator_paths.emplace_back();
        ++list_idx;
        continue;
      }
      compiler.add_list(*contents, list_idx);
      annotator_paths.push_back(fl.path);
      ++list_idx;
    }

    const std::uint16_t custom_list_idx = list_idx;
    for (const std::string &rule : custom_rules_) {
      compiler.add_list(rule, custom_list_idx);
    }

    const std::uint64_t next_gen = ++generation_;
    auto snapshot = compiler.build(next_gen);
    store_->publish(std::move(snapshot));

    if (annotator_ != nullptr) {
      if (const auto st = annotator_->set_list_files(std::move(annotator_paths)); !st) {
        std::println(stderr, "nxdrop: warning: failed to update rule annotator files: {}", st.error().message);
      }
    }
    return {};
  }

  mutable std::mutex mu_;
  std::vector<nxdrop::FilterListConfig> lists_;
  std::vector<std::string> custom_rules_;
  nxdrop::RuleStore *store_{nullptr};
  nxdrop::RuleAnnotator *annotator_{nullptr};
  std::uint64_t generation_{0};
};

[[nodiscard]] bool server_config_equal(const nxdrop::ServerConfig &a, const nxdrop::ServerConfig &b) noexcept {
  return a.listen_udp == b.listen_udp && a.workers == b.workers && a.reuse_port == b.reuse_port &&
         a.block_mode == b.block_mode && a.tls_cert == b.tls_cert && a.tls_key == b.tls_key &&
         a.listen_tcp == b.listen_tcp && a.listen_dot == b.listen_dot && a.listen_doh == b.listen_doh &&
         a.listen_doq == b.listen_doq && a.listen_doh3 == b.listen_doh3;
}

[[nodiscard]] bool endpoints_equal(const std::vector<nxdrop::UpstreamEndpoint> &a,
                                   const std::vector<nxdrop::UpstreamEndpoint> &b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (nxdrop::format_upstream_url(a[i]) != nxdrop::format_upstream_url(b[i])) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool conditional_rules_equal(const std::vector<nxdrop::ConditionalRule> &a,
                                           const std::vector<nxdrop::ConditionalRule> &b) {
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

[[nodiscard]] bool cache_config_equal(const nxdrop::DnsCacheConfig &a, const nxdrop::DnsCacheConfig &b) noexcept {
  return a.shard_count == b.shard_count && a.max_entries_per_shard == b.max_entries_per_shard &&
         a.stale_grace_secs == b.stale_grace_secs && a.stale_reply_ttl_secs == b.stale_reply_ttl_secs &&
         a.max_ttl_secs == b.max_ttl_secs;
}

[[nodiscard]] bool filter_lists_equal(const std::vector<nxdrop::FilterListConfig> &a,
                                      const std::vector<nxdrop::FilterListConfig> &b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (a[i].name != b[i].name || a[i].path != b[i].path || a[i].url != b[i].url) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool clients_equal(const std::vector<nxdrop::StaticClientConfig> &a,
                                 const std::vector<nxdrop::StaticClientConfig> &b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (a[i].name != b[i].name || a[i].ips != b[i].ips || a[i].cidrs != b[i].cidrs || a[i].tags != b[i].tags) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool admin_config_equal(const nxdrop::AdminConfig &a, const nxdrop::AdminConfig &b) noexcept {
  return a.enabled == b.enabled && a.listen == b.listen && a.auth_token == b.auth_token;
}

class ConfigManager {
public:
  ConfigManager(nxdrop::NxdropConfig initial_cfg, std::string config_path, nxdrop::ForwardingResolver *resolver,
                RuleManager *rule_manager, nxdrop::RuleStore *rule_store)
      : current_(std::move(initial_cfg)), config_path_(std::move(config_path)), resolver_(resolver),
        rule_manager_(rule_manager), rule_store_(rule_store) {}

  [[nodiscard]] nxdrop::ConfigSnapshot snapshot() const {
    const std::scoped_lock lock(mu_);
    nxdrop::NxdropConfig cfg = current_;
    if (resolver_ != nullptr) {
      cfg.upstreams.policy = resolver_->policy();
    }
    if (rule_manager_ != nullptr) {
      const nxdrop::RulesOverview ov = rule_manager_->overview();
      cfg.rules.lists = ov.lists;
      cfg.rules.custom_rules = ov.custom_rules;
    }
    return nxdrop::ConfigSnapshot{
        .config = std::move(cfg),
        .config_path = config_path_,
        .writable = !config_path_.empty(),
    };
  }

  [[nodiscard]] nxdrop::Result<nxdrop::ConfigSaveResult> save(std::string_view toml_text) {
    auto parsed_res = nxdrop::load_config_from_string(toml_text);
    if (!parsed_res) {
      return std::unexpected(parsed_res.error());
    }
    nxdrop::NxdropConfig next_cfg = std::move(*parsed_res);

    if (next_cfg.upstreams.servers.empty()) {
      return std::unexpected(nxdrop::Error{.code = nxdrop::ErrorCode::InvalidArgument,
                                           .sys_errno = 0,
                                           .message = "upstreams.servers must not be empty"});
    }
    {
      nxdrop::ClientRegistry test_reg;
      if (const auto st = populate_clients(next_cfg, test_reg); !st) {
        return std::unexpected(st.error());
      }
    }
    if (const auto enc = build_encrypted_listeners(next_cfg.server); !enc) {
      return std::unexpected(enc.error());
    }

    const std::scoped_lock lock(mu_);
    bool preserved_auth_token = false;
    if (next_cfg.admin.auth_token.empty() && !current_.admin.auth_token.empty()) {
      next_cfg.admin.auth_token = current_.admin.auth_token;
      preserved_auth_token = true;
    }

    if (!config_path_.empty()) {
      const std::string to_write =
          preserved_auth_token ? nxdrop::serialize_config_to_toml(next_cfg) : std::string(toml_text);
      if (const auto st = nxdrop::save_config_to_file(config_path_, to_write); !st) {
        return std::unexpected(st.error());
      }
    }

    const bool restart_required =
        !server_config_equal(current_.server, next_cfg.server) ||
        current_.upstreams.timeout_ms != next_cfg.upstreams.timeout_ms ||
        !endpoints_equal(current_.upstreams.servers, next_cfg.upstreams.servers) ||
        !conditional_rules_equal(current_.upstreams.conditional, next_cfg.upstreams.conditional) ||
        !cache_config_equal(current_.cache, next_cfg.cache) || !clients_equal(current_.clients, next_cfg.clients) ||
        current_.rules.dhcp_leases_path != next_cfg.rules.dhcp_leases_path ||
        !admin_config_equal(current_.admin, next_cfg.admin);

    const bool rules_changed = !filter_lists_equal(current_.rules.lists, next_cfg.rules.lists) ||
                               current_.rules.custom_rules != next_cfg.rules.custom_rules;

    if (resolver_ != nullptr) {
      resolver_->set_policy(next_cfg.upstreams.policy);
    }

    bool reloaded_rules = false;
    if (rules_changed && rule_manager_ != nullptr) {
      if (const auto st = rule_manager_->set_rules(next_cfg.rules.lists, next_cfg.rules.custom_rules); !st) {
        return std::unexpected(st.error());
      }
      reloaded_rules = true;
    }

    current_ = std::move(next_cfg);

    nxdrop::ConfigSaveResult out{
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

private:
  mutable std::mutex mu_;
  nxdrop::NxdropConfig current_;
  std::string config_path_;
  nxdrop::ForwardingResolver *resolver_{nullptr};
  RuleManager *rule_manager_{nullptr};
  nxdrop::RuleStore *rule_store_{nullptr};
};

void print_usage() { std::println("Usage: nxdrop [--config <path>] [--validate-config] [--check-backend] [--help]"); }

int run_daemon(const nxdrop::NxdropConfig &cfg, const std::string &config_path) {
  if (cfg.upstreams.servers.empty()) {
    std::println(stderr, "nxdrop: at least one upstream server must be configured in [upstreams].servers");
    return 1;
  }

  auto udp_addr = nxdrop::parse_host_port(cfg.server.listen_udp, 53);
  if (!udp_addr) {
    std::println(stderr, "nxdrop: invalid server.listen_udp: {}", udp_addr.error().message);
    return 1;
  }

  auto enc_listeners = build_encrypted_listeners(cfg.server);
  if (!enc_listeners) {
    std::println(stderr, "nxdrop: invalid encrypted listener config: {}", enc_listeners.error().message);
    return 1;
  }

  nxdrop::ClientRegistry client_registry;
  if (const auto st = populate_clients(cfg, client_registry); !st) {
    std::println(stderr, "nxdrop: invalid client config: {}", st.error().message);
    return 1;
  }

  const nxdrop::ForwardingResolverConfig resolver_cfg{
      .upstreams = cfg.upstreams.servers,
      .upstream_timeout_ms = cfg.upstreams.timeout_ms,
      .cache_config = cfg.cache,
      .policy = cfg.upstreams.policy,
      .conditional_rules = cfg.upstreams.conditional,
  };
  auto resolver_res = nxdrop::ForwardingResolver::create(resolver_cfg);
  if (!resolver_res) {
    std::println(stderr, "nxdrop: failed to create ForwardingResolver: {}", resolver_res.error().message);
    return 1;
  }
  std::unique_ptr<nxdrop::ForwardingResolver> resolver = std::move(*resolver_res);

  auto annotator_res = nxdrop::RuleAnnotator::create();
  if (!annotator_res) {
    std::println(stderr, "nxdrop: failed to create RuleAnnotator: {}", annotator_res.error().message);
    return 1;
  }
  const std::unique_ptr<nxdrop::RuleAnnotator> annotator = std::move(*annotator_res);

  nxdrop::RuleStore rule_store;
  RuleManager rule_manager(cfg.rules.lists, cfg.rules.custom_rules, &rule_store, annotator.get());
  if (const auto st = rule_manager.reload(); !st) {
    std::println(stderr, "nxdrop: failed to load initial rules: {}", st.error().message);
    return 1;
  }

  const std::uint32_t worker_count =
      (cfg.server.workers > 0) ? cfg.server.workers : std::max<std::uint32_t>(1U, std::thread::hardware_concurrency());

  nxdrop::Metrics metrics(worker_count);
  nxdrop::QueryLog query_log;
  ConfigManager config_manager(cfg, config_path, resolver.get(), &rule_manager, &rule_store);

  std::unique_ptr<nxdrop::AdminServer> admin_server;
  if (cfg.admin.enabled) {
    auto hp = nxdrop::split_host_port(cfg.admin.listen, 8080);
    if (!hp) {
      std::println(stderr, "nxdrop: invalid admin.listen: {}", hp.error().message);
      return 1;
    }
    auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
        .listen_host = hp->first,
        .listen_port = hp->second,
        .auth_token = cfg.admin.auth_token,
        .metrics = &metrics,
        .query_log = &query_log,
        .annotator = annotator.get(),
        .rule_store = &rule_store,
        .resolver = resolver.get(),
        .on_reload = [&rule_manager] { return rule_manager.reload(); },
        .on_add_rule = [&rule_manager](std::string_view rule) { return rule_manager.add_custom_rule(rule); },
        .on_get_config = [&config_manager] { return config_manager.snapshot(); },
        .on_save_config = [&config_manager](std::string_view toml_text) { return config_manager.save(toml_text); },
        .on_get_rules = [&rule_manager] { return rule_manager.overview(); },
        .on_remove_rule = [&rule_manager](std::string_view rule) { return rule_manager.remove_custom_rule(rule); },
    });
    if (!admin_res) {
      std::println(stderr, "nxdrop: failed to create AdminServer: {}", admin_res.error().message);
      return 1;
    }
    admin_server = std::move(*admin_res);
    if (const auto st = admin_server->start(); !st) {
      std::println(stderr, "nxdrop: failed to start AdminServer: {}", st.error().message);
      return 1;
    }
  }

  std::vector<std::unique_ptr<nxdrop::DnsServer>> workers;
  workers.reserve(worker_count);
  for (std::uint32_t i = 0; i < worker_count; ++i) {
    nxdrop::DnsServerConfig scfg{};
    scfg.bind_addr = *udp_addr;
    scfg.reuse_port = cfg.server.reuse_port || worker_count > 1U;
    scfg.block_mode = cfg.server.block_mode;
    scfg.metrics = &metrics;
    scfg.query_log = &query_log;
    scfg.worker_id = i;
    if (i == 0) {
      scfg.encrypted_listeners = *enc_listeners;
    }
    auto srv = nxdrop::DnsServer::create(scfg, resolver->backend(), &rule_store, &client_registry);
    if (!srv) {
      std::println(stderr, "nxdrop: failed to create DNS worker {}: {}", i, srv.error().message);
      if (admin_server) {
        admin_server->stop();
      }
      return 1;
    }
    workers.push_back(std::move(*srv));
  }

  std::vector<std::thread> worker_threads;
  worker_threads.reserve(workers.size());
  for (const auto &w : workers) {
    worker_threads.emplace_back([ptr = w.get()] { ptr->run(); });
  }

  std::println("nxdrop running (workers={}, udp={}, io_backend={}, rules={})", worker_count, cfg.server.listen_udp,
               workers.front()->io_backend_name(), rule_store.load()->rule_count);

  auto last_dhcp_check = std::chrono::steady_clock::now();
  while (g_stop_requested == 0) {
    if (g_reload_requested != 0) {
      g_reload_requested = 0;
      maybe_reload_dhcp_leases(client_registry, cfg.rules.dhcp_leases_path);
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
      maybe_reload_dhcp_leases(client_registry, cfg.rules.dhcp_leases_path);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }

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
  return 0;
}

int run(std::span<char *const> args) {
  install_signal_handlers();

  bool check_backend = false;
  bool validate_config = false;
  std::string config_path;

  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string_view arg(args[i]);
    if (arg == "--check-backend") {
      check_backend = true;
    } else if (arg == "--validate-config") {
      validate_config = true;
    } else if (arg == "--config" || arg == "-c") {
      if (i + 1 >= args.size()) {
        std::println(stderr, "Missing path after {}", arg);
        return 2;
      }
      config_path = args[++i];
    } else if (arg == "--help" || arg == "-h") {
      print_usage();
      return 0;
    } else {
      std::println(stderr, "Unknown option: {}", arg);
      return 2;
    }
  }

  if (check_backend) {
    auto backend = nxdrop::select_io_backend();
    if (!backend) {
      std::println(stderr, "Failed to initialize I/O backend: {} ({})", nxdrop::error_code_name(backend.error().code),
                   backend.error().message);
      return 1;
    }
    std::println("{}", backend->name);
    backend->destroy(backend->ctx);
    return 0;
  }

  if (!config_path.empty()) {
    auto cfg_res = nxdrop::load_config_from_file(config_path);
    if (!cfg_res) {
      std::println(stderr, "Invalid config '{}': {} ({})", config_path, nxdrop::error_code_name(cfg_res.error().code),
                   cfg_res.error().message);
      return 1;
    }
    if (validate_config) {
      if (cfg_res->upstreams.servers.empty()) {
        std::println(stderr, "Invalid config '{}': upstreams.servers must not be empty", config_path);
        return 1;
      }
      nxdrop::ClientRegistry test_reg;
      if (const auto st = populate_clients(*cfg_res, test_reg); !st) {
        std::println(stderr, "Invalid config '{}': {}", config_path, st.error().message);
        return 1;
      }
      if (const auto enc = build_encrypted_listeners(cfg_res->server); !enc) {
        std::println(stderr, "Invalid config '{}': {}", config_path, enc.error().message);
        return 1;
      }
      std::println("Config OK: {} (upstreams={}, lists={}, custom_rules={})", config_path,
                   cfg_res->upstreams.servers.size(), cfg_res->rules.lists.size(), cfg_res->rules.custom_rules.size());
      return 0;
    }
    return run_daemon(*cfg_res, config_path);
  }

  if (validate_config) {
    std::println(stderr, "--validate-config requires --config <path>");
    return 2;
  }

  auto backend = nxdrop::select_io_backend();
  if (!backend) {
    std::println(stderr, "Failed to initialize I/O backend: {} ({})", nxdrop::error_code_name(backend.error().code),
                 backend.error().message);
    return 1;
  }

  std::println("nxdrop initialized (io_backend={}); pass --config <path> to start daemon", backend->name);
  backend->destroy(backend->ctx);
  return g_stop_requested != 0 ? 130 : 0;
}

} // namespace

int main(int argc, char *const argv[]) {
  try {
    return run(std::span<char *const>(argv, argc > 0 ? static_cast<std::size_t>(argc) : 0U));
  } catch (const std::exception &ex) {
    (void)std::fputs(ex.what(), stderr);
    (void)std::fputc('\n', stderr);
    return 1;
  } catch (...) {
    (void)std::fputs("nxdrop: unhandled unknown exception\n", stderr);
    return 1;
  }
}
