#include <admin/AdminServer.hpp>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <config/Config.hpp>
#include <csignal>
#include <cstdio>
#include <dns/DnsServer.hpp>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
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

[[nodiscard]] std::int64_t now_epoch_ms() noexcept {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

[[nodiscard]] std::string resolve_lists_dir(const std::string &configured_dir, const std::string &config_path) {
  if (!configured_dir.empty()) {
    return configured_dir;
  }
  if (!config_path.empty()) {
    const std::filesystem::path parent = std::filesystem::path(config_path).parent_path();
    if (!parent.empty()) {
      return (parent / "lists").string();
    }
    return "lists";
  }
  return "/etc/nxdrop/lists";
}

[[nodiscard]] std::string_view trim_ascii(std::string_view sv) noexcept {
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
    sv.remove_suffix(1);
  }
  return sv;
}

[[nodiscard]] std::string sanitize_list_filename(std::string_view name) {
  std::string out;
  out.reserve(name.size());
  bool prev_dash = false;
  for (const unsigned char c : name) {
    if (std::isalnum(c) != 0 || c == '_' || c == '-') {
      out.push_back(static_cast<char>(std::tolower(c)));
      prev_dash = (c == '-');
    } else if (!prev_dash && !out.empty()) {
      out.push_back('-');
      prev_dash = true;
    }
  }
  while (!out.empty() && out.back() == '-') {
    out.pop_back();
  }
  return out.empty() ? std::string("list") : out;
}

class RuleManager {
public:
  RuleManager(std::vector<nxdrop::FilterListConfig> lists, std::vector<std::string> custom_rules, std::string lists_dir,
              std::uint32_t update_interval_secs, nxdrop::RuleStore *store, nxdrop::RuleAnnotator *annotator)
      : lists_(std::move(lists)), custom_rules_(std::move(custom_rules)), lists_dir_(std::move(lists_dir)),
        update_interval_secs_(update_interval_secs), store_(store), annotator_(annotator) {
    if (update_interval_secs_ > 0) {
      next_update_check_ms_ = now_epoch_ms() + (static_cast<std::int64_t>(update_interval_secs_) * 1000);
    }
  }

  void set_persist_callback(std::function<void()> cb) {
    const std::scoped_lock lock(mu_);
    on_persist_ = std::move(cb);
  }

  void set_update_interval_secs(std::uint32_t secs) {
    const std::scoped_lock lock(mu_);
    update_interval_secs_ = secs;
    next_update_check_ms_ = (secs > 0) ? (now_epoch_ms() + (static_cast<std::int64_t>(secs) * 1000)) : 0;
  }

  void set_next_update_check_ms(std::int64_t next_ms) {
    const std::scoped_lock lock(mu_);
    next_update_check_ms_ = next_ms;
  }

  void set_lists_dir(std::string dir) {
    const std::scoped_lock lock(mu_);
    lists_dir_ = std::move(dir);
  }

  [[nodiscard]] nxdrop::Status reload() {
    const std::scoped_lock lock(mu_);
    return reload_locked();
  }

  [[nodiscard]] nxdrop::Status add_custom_rule(std::string_view rule) {
    const std::scoped_lock lock(mu_);
    custom_rules_.emplace_back(rule);
    return compile_and_publish_locked();
  }

  [[nodiscard]] nxdrop::Status remove_custom_rule(std::string_view rule) {
    const std::scoped_lock lock(mu_);
    const auto it = std::ranges::find(custom_rules_, rule);
    if (it == custom_rules_.end()) {
      return std::unexpected(
          nxdrop::Error{.code = nxdrop::ErrorCode::NotFound, .sys_errno = 0, .message = "custom rule not found"});
    }
    custom_rules_.erase(it);
    return compile_and_publish_locked();
  }

  [[nodiscard]] nxdrop::Status set_rules(std::vector<nxdrop::FilterListConfig> lists,
                                         std::vector<std::string> custom_rules) {
    const std::scoped_lock lock(mu_);
    lists_ = std::move(lists);
    custom_rules_ = std::move(custom_rules);
    return reload_locked();
  }

  [[nodiscard]] nxdrop::Result<nxdrop::RulesOverview> add_filter_list(nxdrop::FilterListConfig fl) {
    fl.name = std::string(trim_ascii(fl.name));
    fl.url = std::string(trim_ascii(fl.url));
    fl.path = std::string(trim_ascii(fl.path));
    if (fl.name.empty()) {
      return std::unexpected(nxdrop::Error{
          .code = nxdrop::ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list name must not be empty"});
    }
    if (fl.url.empty() && fl.path.empty()) {
      return std::unexpected(nxdrop::Error{
          .code = nxdrop::ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list requires url or path"});
    }

    {
      const std::scoped_lock lock(mu_);
      if (has_duplicate_locked(fl)) {
        return std::unexpected(nxdrop::Error{
            .code = nxdrop::ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list already exists"});
      }
      if (fl.path.empty()) {
        const std::string stem = sanitize_list_filename(fl.name);
        fl.path = (std::filesystem::path(lists_dir_) / (stem + ".txt")).string();
      }
    }

    if (!fl.url.empty()) {
      if (const auto fetch_res =
              nxdrop::fetch_filter_list(nxdrop::ListFetchRequest{.url = fl.url, .dest_path = fl.path});
          !fetch_res) {
        return std::unexpected(fetch_res.error());
      }
    }

    nxdrop::RulesOverview ov;
    std::function<void()> persist_cb;
    {
      const std::scoped_lock lock(mu_);
      if (has_duplicate_locked(fl)) {
        return std::unexpected(nxdrop::Error{
            .code = nxdrop::ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list already exists"});
      }
      lists_.push_back(std::move(fl));
      if (const auto st = compile_and_publish_locked(); !st) {
        return std::unexpected(st.error());
      }
      ov = overview_locked();
      persist_cb = on_persist_;
    }
    if (persist_cb) {
      persist_cb();
    }
    return ov;
  }

  [[nodiscard]] nxdrop::Result<nxdrop::RulesOverview> remove_filter_list(std::string_view name) {
    nxdrop::RulesOverview ov;
    std::function<void()> persist_cb;
    {
      const std::scoped_lock lock(mu_);
      const auto it =
          std::ranges::find_if(lists_, [name](const nxdrop::FilterListConfig &fl) { return fl.name == name; });
      if (it == lists_.end()) {
        return std::unexpected(
            nxdrop::Error{.code = nxdrop::ErrorCode::NotFound, .sys_errno = 0, .message = "filter list not found"});
      }
      lists_.erase(it);
      if (const auto st = compile_and_publish_locked(); !st) {
        return std::unexpected(st.error());
      }
      ov = overview_locked();
      persist_cb = on_persist_;
    }
    if (persist_cb) {
      persist_cb();
    }
    return ov;
  }

  [[nodiscard]] nxdrop::Result<nxdrop::ListUpdateSummary> check_for_updates() {
    std::vector<nxdrop::FilterListConfig> remote_lists;
    {
      const std::scoped_lock lock(mu_);
      for (const nxdrop::FilterListConfig &fl : lists_) {
        if (!fl.url.empty()) {
          remote_lists.push_back(fl);
        }
      }
    }

    nxdrop::ListUpdateSummary summary{};
    for (const nxdrop::FilterListConfig &fl : remote_lists) {
      ++summary.checked;
      const auto res = nxdrop::fetch_filter_list(nxdrop::ListFetchRequest{.url = fl.url, .dest_path = fl.path});
      if (!res) {
        ++summary.failed;
        std::println(stderr, "nxdrop: warning: failed to update filter list '{}' from '{}': {}", fl.name, fl.url,
                     res.error().message);
      } else if (res->updated) {
        ++summary.updated;
      } else if (res->not_modified) {
        ++summary.not_modified;
      }
    }

    const std::scoped_lock lock(mu_);
    const std::int64_t now_ms = now_epoch_ms();
    last_update_check_ms_ = now_ms;
    if (summary.updated > 0) {
      if (const auto st = compile_and_publish_locked(); !st) {
        return std::unexpected(st.error());
      }
      last_update_changed_ms_ = now_ms;
    }

    if (summary.checked == 0) {
      last_update_status_ = "no remote lists";
    } else if (summary.failed > 0) {
      last_update_status_ =
          std::format("{} updated, {} unchanged, {} failed", summary.updated, summary.not_modified, summary.failed);
    } else if (summary.updated > 0) {
      last_update_status_ = std::format("updated {} of {} lists", summary.updated, summary.checked);
    } else {
      last_update_status_ = std::format("up to date ({} checked)", summary.checked);
    }

    next_update_check_ms_ =
        (update_interval_secs_ > 0) ? (now_ms + (static_cast<std::int64_t>(update_interval_secs_) * 1000)) : 0;
    summary.next_update_check_ms = next_update_check_ms_;
    if (store_ != nullptr) {
      if (const auto snap = store_->load(); snap != nullptr) {
        summary.generation = snap->generation;
        summary.rule_count = snap->rule_count;
      }
    }
    return summary;
  }

  [[nodiscard]] nxdrop::RulesOverview overview() const {
    const std::scoped_lock lock(mu_);
    return overview_locked();
  }

private:
  [[nodiscard]] bool has_duplicate_locked(const nxdrop::FilterListConfig &candidate) const noexcept {
    return std::ranges::any_of(lists_, [&](const nxdrop::FilterListConfig &existing) noexcept {
      return existing.name == candidate.name || (!candidate.url.empty() && existing.url == candidate.url);
    });
  }

  [[nodiscard]] nxdrop::RulesOverview overview_locked() const {
    nxdrop::RulesOverview out;
    out.lists = lists_;
    out.custom_rules = custom_rules_;
    out.update_interval_secs = update_interval_secs_;
    out.last_update_check_ms = last_update_check_ms_;
    out.last_update_changed_ms = last_update_changed_ms_;
    out.next_update_check_ms = next_update_check_ms_;
    out.last_update_status = last_update_status_;
    if (store_ != nullptr) {
      if (const auto snap = store_->load(); snap != nullptr) {
        out.generation = snap->generation;
        out.rule_count = snap->rule_count;
      }
    }
    return out;
  }

  [[nodiscard]] nxdrop::Status compile_and_publish_locked() {
    nxdrop::RuleCompiler compiler;
    std::vector<std::string> annotator_paths;
    annotator_paths.reserve(lists_.size());

    std::uint16_t list_idx = 0;
    for (const nxdrop::FilterListConfig &fl : lists_) {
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

  [[nodiscard]] nxdrop::Status reload_locked() {
    for (const nxdrop::FilterListConfig &fl : lists_) {
      if (!fl.url.empty()) {
        const auto fetch_res = nxdrop::fetch_filter_list(nxdrop::ListFetchRequest{.url = fl.url, .dest_path = fl.path});
        if (!fetch_res) {
          std::println(stderr, "nxdrop: warning: failed to fetch filter list '{}' from '{}': {}", fl.path, fl.url,
                       fetch_res.error().message);
        }
      }
    }
    return compile_and_publish_locked();
  }

  mutable std::mutex mu_;
  std::vector<nxdrop::FilterListConfig> lists_;
  std::vector<std::string> custom_rules_;
  std::string lists_dir_;
  std::uint32_t update_interval_secs_{3600};
  std::int64_t last_update_check_ms_{0};
  std::int64_t last_update_changed_ms_{0};
  std::int64_t next_update_check_ms_{0};
  std::string last_update_status_;
  nxdrop::RuleStore *store_{nullptr};
  nxdrop::RuleAnnotator *annotator_{nullptr};
  std::function<void()> on_persist_{}; // NOLINT(readability-redundant-member-init)
  std::uint64_t generation_{0};
};

class ListUpdateScheduler {
public:
  ListUpdateScheduler(RuleManager *rule_manager, std::uint32_t interval_secs)
      : rule_manager_(rule_manager), interval_secs_(interval_secs) {}

  ~ListUpdateScheduler() { stop(); }

  ListUpdateScheduler(const ListUpdateScheduler &) = delete;
  ListUpdateScheduler &operator=(const ListUpdateScheduler &) = delete;
  ListUpdateScheduler(ListUpdateScheduler &&) = delete;
  ListUpdateScheduler &operator=(ListUpdateScheduler &&) = delete;

  void start() {
    const std::scoped_lock lock(mu_);
    if (thread_.joinable()) {
      return;
    }
    stop_ = false;
    thread_ = std::thread([this] { run_loop(); });
  }

  void set_interval_secs(std::uint32_t secs) {
    {
      const std::scoped_lock lock(mu_);
      interval_secs_ = secs;
    }
    cv_.notify_all();
  }

  void stop() {
    {
      const std::scoped_lock lock(mu_);
      stop_ = true;
    }
    cv_.notify_all();
    if (thread_.joinable()) {
      thread_.join();
    }
  }

private:
  void run_loop() {
    std::unique_lock lock(mu_);
    while (!stop_) {
      if (interval_secs_ == 0) {
        if (rule_manager_ != nullptr) {
          rule_manager_->set_next_update_check_ms(0);
        }
        cv_.wait(lock, [this] { return stop_ || interval_secs_ > 0; });
        continue;
      }
      const std::uint32_t wait_secs = interval_secs_;
      if (rule_manager_ != nullptr) {
        rule_manager_->set_next_update_check_ms(now_epoch_ms() + (static_cast<std::int64_t>(wait_secs) * 1000));
      }
      const bool woken = cv_.wait_for(lock, std::chrono::seconds(wait_secs),
                                      [this, wait_secs] { return stop_ || interval_secs_ != wait_secs; });
      if (stop_) {
        break;
      }
      if (woken) {
        continue;
      }
      lock.unlock();
      if (rule_manager_ != nullptr) {
        const auto res = rule_manager_->check_for_updates();
        if (!res) {
          std::println(stderr, "nxdrop: scheduled list update failed: {}", res.error().message);
        } else if (res->updated > 0 || res->failed > 0) {
          std::println("nxdrop: scheduled list update (checked={}, updated={}, unchanged={}, failed={}, rules={})",
                       res->checked, res->updated, res->not_modified, res->failed, res->rule_count);
        }
      }
      lock.lock();
    }
  }

  RuleManager *rule_manager_{nullptr};
  std::mutex mu_;
  std::condition_variable cv_;
  std::uint32_t interval_secs_{3600};
  bool stop_{false};
  std::thread thread_;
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
                RuleManager *rule_manager, nxdrop::RuleStore *rule_store, ListUpdateScheduler *scheduler)
      : current_(std::move(initial_cfg)), config_path_(std::move(config_path)), resolver_(resolver),
        rule_manager_(rule_manager), rule_store_(rule_store), scheduler_(scheduler) {}

  void persist_rules_snapshot() {
    const std::scoped_lock lock(mu_);
    if (rule_manager_ != nullptr) {
      const nxdrop::RulesOverview ov = rule_manager_->overview();
      current_.rules.lists = ov.lists;
      current_.rules.custom_rules = ov.custom_rules;
    }
    if (!config_path_.empty()) {
      const std::string toml_text = nxdrop::serialize_config_to_toml(current_);
      if (const auto st = nxdrop::save_config_to_file(config_path_, toml_text); !st) {
        std::println(stderr, "nxdrop: warning: failed to persist config after list change: {}", st.error().message);
      }
    }
  }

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
  ListUpdateScheduler *scheduler_{nullptr};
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
  const std::string lists_dir = resolve_lists_dir(cfg.rules.lists_dir, config_path);
  RuleManager rule_manager(cfg.rules.lists, cfg.rules.custom_rules, lists_dir, cfg.rules.update_interval_secs,
                           &rule_store, annotator.get());
  if (const auto st = rule_manager.reload(); !st) {
    std::println(stderr, "nxdrop: failed to load initial rules: {}", st.error().message);
    return 1;
  }

  ListUpdateScheduler list_scheduler(&rule_manager, cfg.rules.update_interval_secs);

  const std::uint32_t worker_count =
      (cfg.server.workers > 0) ? cfg.server.workers : std::max<std::uint32_t>(1U, std::thread::hardware_concurrency());

  nxdrop::Metrics metrics(worker_count);
  nxdrop::QueryLog query_log;
  ConfigManager config_manager(cfg, config_path, resolver.get(), &rule_manager, &rule_store, &list_scheduler);
  rule_manager.set_persist_callback([&config_manager] { config_manager.persist_rules_snapshot(); });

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
        .on_add_list = [&rule_manager](const nxdrop::FilterListConfig &fl) { return rule_manager.add_filter_list(fl); },
        .on_remove_list = [&rule_manager](std::string_view name) { return rule_manager.remove_filter_list(name); },
        .on_check_updates = [&rule_manager] { return rule_manager.check_for_updates(); },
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

  list_scheduler.start();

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
