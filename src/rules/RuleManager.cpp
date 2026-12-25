// SPDX-License-Identifier: BSD-3-Clause

#include <rules/RuleManager.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <common/FileUtil.hpp>
#include <cstdio>
#include <filesystem>
#include <format>
#include <limits>
#include <print>
#include <rules/ListFetcher.hpp>
#include <rules/RuleParser.hpp>
#include <rules/ServiceCatalog.hpp>
#include <utility>

#ifdef __GLIBC__
#include <malloc.h>
#endif

namespace nxdrop {
namespace {
namespace NXDROP_TU {

[[nodiscard]] std::int64_t now_epoch_ms() noexcept {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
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

[[nodiscard]] Result<std::vector<std::string>> validate_and_dedupe_services(std::vector<std::string> raw) {
  std::vector<std::string> out;
  out.reserve(raw.size());
  for (std::string &id : raw) {
    if (find_blocked_service(id) == nullptr) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = std::format("unknown blocked service id '{}'", id)});
    }
    if (std::ranges::find(out, id) == out.end()) {
      out.push_back(std::move(id));
    }
  }
  return out;
}

[[nodiscard]] Result<std::vector<std::string>> validate_and_dedupe_engines(std::vector<std::string> raw) {
  std::vector<std::string> out;
  out.reserve(raw.size());
  for (std::string &id : raw) {
    if (find_safe_search_engine(id) == nullptr) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = std::format("unknown safe search engine id '{}'", id)});
    }
    if (std::ranges::find(out, id) == out.end()) {
      out.push_back(std::move(id));
    }
  }
  return out;
}

[[nodiscard]] Status validate_service_schedules(std::span<const BlockedServiceScheduleConfig> schedules) {
  for (const BlockedServiceScheduleConfig &sched : schedules) {
    if (sched.service_id.empty() || find_blocked_service(sched.service_id) == nullptr) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = std::format("unknown blocked service id '{}'", sched.service_id)});
    }
    if (const auto win = parse_service_schedule_window(sched.days, sched.start, sched.end); !win) {
      return std::unexpected(win.error());
    }
  }
  return {};
}

[[nodiscard]] bool paths_refer_to_same_file(std::string_view a, std::string_view b) {
  if (a.empty() || b.empty()) {
    return false;
  }
  const std::filesystem::path pa = std::filesystem::path(a).lexically_normal();
  const std::filesystem::path pb = std::filesystem::path(b).lexically_normal();
  if (pa == pb) {
    return true;
  }
  std::error_code ec;
  const std::filesystem::path ca = std::filesystem::weakly_canonical(pa, ec);
  if (ec) {
    return false;
  }
  const std::filesystem::path cb = std::filesystem::weakly_canonical(pb, ec);
  if (ec) {
    return false;
  }
  return ca == cb;
}

[[nodiscard]] ListScope build_list_scope_from_tokens(std::span<const std::string> clients,
                                                     std::span<const std::string> tags, std::string_view label) {
  ListScope scope;
  for (const std::string &token : clients) {
    auto entry = parse_client_spec_entry(token);
    if (!entry) {
      std::println(stderr, "nxdrop: warning: ignoring invalid client scope '{}' in '{}': {}", token, label,
                   entry.error().message);
      continue;
    }
    scope.clients.push_back(std::move(*entry));
  }
  for (const std::string &tag : tags) {
    const std::string_view trimmed = trim_ascii(tag);
    if (!trimmed.empty()) {
      scope.tags.emplace_back(trimmed);
    }
  }
  return scope;
}

} // namespace NXDROP_TU
} // namespace

std::string resolve_lists_dir(const std::string &configured_dir, const std::string &config_path) {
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

std::string sanitize_list_filename(std::string_view name) {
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

RuleManager::RuleManager(std::vector<FilterListConfig> lists, std::vector<std::string> custom_rules,
                         std::string lists_dir, std::uint32_t update_interval_secs, RuleStore *store,
                         RuleAnnotator *annotator, std::vector<std::string> blocked_services, bool safe_search_enabled,
                         std::vector<std::string> safe_search_engines,
                         std::vector<BlockedServiceScheduleConfig> service_schedules)
    : lists_(std::move(lists)), custom_rules_(std::move(custom_rules)), blocked_services_(std::move(blocked_services)),
      safe_search_enabled_(safe_search_enabled), safe_search_engines_(std::move(safe_search_engines)),
      service_schedules_(std::move(service_schedules)), lists_dir_(std::move(lists_dir)),
      update_interval_secs_(update_interval_secs), store_(store), annotator_(annotator) {
  if (update_interval_secs_ > 0) {
    next_update_check_ms_ = NXDROP_TU::now_epoch_ms() + (static_cast<std::int64_t>(update_interval_secs_) * 1000);
  }
}

void RuleManager::set_persist_callback(std::function<void()> cb) {
  const std::scoped_lock lock(mu_);
  on_persist_ = std::move(cb);
}

void RuleManager::set_update_interval_secs(std::uint32_t secs) {
  const std::scoped_lock lock(mu_);
  update_interval_secs_ = secs;
  next_update_check_ms_ = (secs > 0) ? (NXDROP_TU::now_epoch_ms() + (static_cast<std::int64_t>(secs) * 1000)) : 0;
}

void RuleManager::set_next_update_check_ms(std::int64_t next_ms) {
  const std::scoped_lock lock(mu_);
  next_update_check_ms_ = next_ms;
}

void RuleManager::set_lists_dir(std::string dir) {
  const std::scoped_lock lock(mu_);
  lists_dir_ = std::move(dir);
}

Status RuleManager::reload() {
  const std::scoped_lock lock(mu_);
  return reload_locked();
}

Status RuleManager::add_custom_rule(std::string_view rule) {
  const std::string_view trimmed = NXDROP_TU::trim_ascii(rule);
  if (trimmed.empty() || parse_rule_line(trimmed, 0, 0).empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid custom rule syntax"});
  }
  std::function<void()> persist_cb;
  {
    const std::scoped_lock lock(mu_);
    custom_rules_.emplace_back(trimmed);
    if (const auto st = compile_and_publish_locked(); !st) {
      custom_rules_.pop_back();
      return std::unexpected(st.error());
    }
    persist_cb = on_persist_;
  }
  if (persist_cb) {
    persist_cb();
  }
  return {};
}

Status RuleManager::remove_custom_rule(std::string_view rule) {
  std::function<void()> persist_cb;
  {
    const std::scoped_lock lock(mu_);
    const auto it = std::ranges::find(custom_rules_, rule);
    if (it == custom_rules_.end()) {
      return std::unexpected(Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "custom rule not found"});
    }
    std::string removed = std::move(*it);
    const auto idx = static_cast<std::ptrdiff_t>(it - custom_rules_.begin());
    custom_rules_.erase(it);
    if (const auto st = compile_and_publish_locked(); !st) {
      custom_rules_.insert(custom_rules_.begin() + idx, std::move(removed));
      return std::unexpected(st.error());
    }
    persist_cb = on_persist_;
  }
  if (persist_cb) {
    persist_cb();
  }
  return {};
}

Status RuleManager::set_rules(std::vector<FilterListConfig> lists, std::vector<std::string> custom_rules) {
  const std::scoped_lock lock(mu_);
  lists_ = std::move(lists);
  custom_rules_ = std::move(custom_rules);
  return reload_locked();
}

Status RuleManager::set_services(std::vector<std::string> blocked_services, bool safe_search_enabled,
                                 std::vector<std::string> safe_search_engines, bool persist) {
  auto valid_services = NXDROP_TU::validate_and_dedupe_services(std::move(blocked_services));
  if (!valid_services) {
    return std::unexpected(valid_services.error());
  }
  auto valid_engines = NXDROP_TU::validate_and_dedupe_engines(std::move(safe_search_engines));
  if (!valid_engines) {
    return std::unexpected(valid_engines.error());
  }

  std::function<void()> persist_cb;
  {
    const std::scoped_lock lock(mu_);
    blocked_services_ = std::move(*valid_services);
    safe_search_enabled_ = safe_search_enabled;
    safe_search_engines_ = std::move(*valid_engines);
    if (const auto st = compile_and_publish_locked(); !st) {
      return std::unexpected(st.error());
    }
    if (persist) {
      persist_cb = on_persist_;
    }
  }
  if (persist_cb) {
    persist_cb();
  }
  return {};
}

Status RuleManager::set_service_schedules(std::vector<BlockedServiceScheduleConfig> service_schedules, bool persist) {
  if (const auto st = NXDROP_TU::validate_service_schedules(service_schedules); !st) {
    return st;
  }

  std::function<void()> persist_cb;
  {
    const std::scoped_lock lock(mu_);
    service_schedules_ = std::move(service_schedules);
    if (const auto st = compile_and_publish_locked(); !st) {
      return std::unexpected(st.error());
    }
    if (persist) {
      persist_cb = on_persist_;
    }
  }
  if (persist_cb) {
    persist_cb();
  }
  return {};
}

Status RuleManager::set_services_and_schedules(std::vector<std::string> blocked_services, bool safe_search_enabled,
                                               std::vector<std::string> safe_search_engines,
                                               std::vector<BlockedServiceScheduleConfig> service_schedules,
                                               bool persist) {
  auto valid_services = NXDROP_TU::validate_and_dedupe_services(std::move(blocked_services));
  if (!valid_services) {
    return std::unexpected(valid_services.error());
  }
  auto valid_engines = NXDROP_TU::validate_and_dedupe_engines(std::move(safe_search_engines));
  if (!valid_engines) {
    return std::unexpected(valid_engines.error());
  }
  if (const auto st = NXDROP_TU::validate_service_schedules(service_schedules); !st) {
    return st;
  }

  std::function<void()> persist_cb;
  {
    const std::scoped_lock lock(mu_);
    blocked_services_ = std::move(*valid_services);
    safe_search_enabled_ = safe_search_enabled;
    safe_search_engines_ = std::move(*valid_engines);
    service_schedules_ = std::move(service_schedules);
    if (const auto st = compile_and_publish_locked(); !st) {
      return std::unexpected(st.error());
    }
    if (persist) {
      persist_cb = on_persist_;
    }
  }
  if (persist_cb) {
    persist_cb();
  }
  return {};
}

Result<RulesOverview> RuleManager::add_filter_list(FilterListConfig fl) {
  fl.name = std::string(NXDROP_TU::trim_ascii(fl.name));
  fl.url = std::string(NXDROP_TU::trim_ascii(fl.url));
  fl.path = std::string(NXDROP_TU::trim_ascii(fl.path));
  if (fl.name.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list name must not be empty"});
  }
  if (fl.url.empty() && fl.path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list requires url or path"});
  }

  const bool caller_provided_path = !fl.path.empty();
  std::string reserved_path;
  {
    const std::scoped_lock lock(mu_);
    if (has_duplicate_locked(fl)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list already exists"});
    }
    if (caller_provided_path) {
      const auto within = is_path_within_directory(fl.path, lists_dir_);
      if (!within || !*within) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "filter list path must be inside lists_dir"});
      }
    } else {
      const std::string stem = sanitize_list_filename(fl.name);
      fl.path = (std::filesystem::path(lists_dir_) / (stem + ".txt")).string();
    }
    if (has_list_path_conflict_locked(fl.path) || has_pending_path_conflict_locked(fl.path)) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "filter list path is already used by another list"});
    }
    reserved_path = fl.path;
    pending_list_paths_.push_back(reserved_path);
  }

  struct PendingPathGuard {
    std::mutex &mu;
    std::vector<std::string> &pending;
    std::string path;
    PendingPathGuard(std::mutex &m, std::vector<std::string> &p, std::string v)
        : mu(m), pending(p), path(std::move(v)) {}
    PendingPathGuard(const PendingPathGuard &) = delete;
    PendingPathGuard &operator=(const PendingPathGuard &) = delete;
    PendingPathGuard(PendingPathGuard &&) = delete;
    PendingPathGuard &operator=(PendingPathGuard &&) = delete;
    ~PendingPathGuard() {
      const std::scoped_lock lock(mu);
      if (const auto it = std::ranges::find(pending, path); it != pending.end()) {
        pending.erase(it);
      }
    }
  };
  const PendingPathGuard pending_guard(mu_, pending_list_paths_, std::move(reserved_path));

  if (!fl.url.empty()) {
    if (const auto fetch_res = fetch_filter_list(ListFetchRequest{.url = fl.url, .dest_path = fl.path}); !fetch_res) {
      return std::unexpected(fetch_res.error());
    }
  }

  RulesOverview ov;
  std::function<void()> persist_cb;
  {
    const std::scoped_lock lock(mu_);
    if (has_duplicate_locked(fl)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list already exists"});
    }
    if (has_list_path_conflict_locked(fl.path)) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "filter list path is already used by another list"});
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

Result<RulesOverview> RuleManager::remove_filter_list(std::string_view name) {
  RulesOverview ov;
  std::function<void()> persist_cb;
  {
    const std::scoped_lock lock(mu_);
    const auto it = std::ranges::find_if(lists_, [name](const FilterListConfig &fl) { return fl.name == name; });
    if (it == lists_.end()) {
      return std::unexpected(Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "filter list not found"});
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

Result<ListUpdateSummary> RuleManager::check_for_updates() {
  std::vector<FilterListConfig> remote_lists;
  {
    const std::scoped_lock lock(mu_);
    for (const FilterListConfig &fl : lists_) {
      if (!fl.url.empty()) {
        remote_lists.push_back(fl);
      }
    }
  }

  ListUpdateSummary summary{};
  for (const FilterListConfig &fl : remote_lists) {
    ++summary.checked;
    const auto res = fetch_filter_list(ListFetchRequest{.url = fl.url, .dest_path = fl.path});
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
  const std::int64_t now_ms = NXDROP_TU::now_epoch_ms();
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

RulesOverview RuleManager::overview() const {
  const std::scoped_lock lock(mu_);
  return overview_locked();
}

bool RuleManager::has_duplicate_locked(const FilterListConfig &candidate) const noexcept {
  return std::ranges::any_of(lists_, [&](const FilterListConfig &existing) noexcept {
    return existing.name == candidate.name || (!candidate.url.empty() && existing.url == candidate.url);
  });
}

bool RuleManager::has_list_path_conflict_locked(std::string_view dest_path) const {
  return std::ranges::any_of(lists_, [&](const FilterListConfig &existing) {
    return NXDROP_TU::paths_refer_to_same_file(existing.path, dest_path);
  });
}

bool RuleManager::has_pending_path_conflict_locked(std::string_view dest_path) const {
  return std::ranges::any_of(pending_list_paths_, [&](const std::string &pending) {
    return NXDROP_TU::paths_refer_to_same_file(pending, dest_path);
  });
}

RulesOverview RuleManager::overview_locked() const {
  RulesOverview out;
  out.lists = lists_;
  out.custom_rules = custom_rules_;
  out.blocked_services = blocked_services_;
  out.safe_search_enabled = safe_search_enabled_;
  out.safe_search_engines = safe_search_engines_;
  out.service_schedules = service_schedules_;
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

namespace {

[[nodiscard]] ListScope build_list_scope_for_filter(const FilterListConfig &fl) {
  return NXDROP_TU::build_list_scope_from_tokens(fl.clients, fl.tags, fl.name);
}

void compile_service_schedules(RuleCompiler &compiler, std::uint16_t base_list_idx,
                               std::span<const BlockedServiceScheduleConfig> schedules) {
  std::uint32_t next_idx = base_list_idx;
  for (const BlockedServiceScheduleConfig &sched : schedules) {
    if (next_idx >= std::numeric_limits<std::uint16_t>::max()) {
      break;
    }
    const BlockedServiceInfo *svc = find_blocked_service(sched.service_id);
    if (svc == nullptr) {
      continue;
    }
    const auto win = parse_service_schedule_window(sched.days, sched.start, sched.end);
    if (!win) {
      continue;
    }
    ListScope scope = NXDROP_TU::build_list_scope_from_tokens(sched.clients, sched.tags, sched.service_id);
    scope.schedule_windows.push_back(*win);
    const auto sched_list_idx = static_cast<std::uint16_t>(next_idx++);
    compiler.set_list_scope(sched_list_idx, std::move(scope));
    for (const std::string_view rule : svc->rules) {
      compiler.add_list(rule, sched_list_idx);
    }
  }
}

void compile_safe_search_rules(RuleCompiler &compiler, std::uint16_t safe_search_list_idx,
                               const std::vector<std::string> &blocked_services,
                               const std::vector<std::string> &safe_search_engines) {
  const auto add_engine = [&](const SafeSearchEngineInfo &eng) {
    // Explicit service blocks take precedence over Safe Search rewrites (e.g. youtube).
    if (std::ranges::find(blocked_services, eng.id) != blocked_services.end()) {
      return;
    }
    for (const std::string_view rule : eng.rules) {
      compiler.add_list(rule, safe_search_list_idx);
    }
  };
  if (safe_search_engines.empty()) {
    for (const SafeSearchEngineInfo &eng : safe_search_engine_catalog()) {
      add_engine(eng);
    }
    return;
  }
  for (const std::string &eng_id : safe_search_engines) {
    if (const SafeSearchEngineInfo *eng = find_safe_search_engine(eng_id); eng != nullptr) {
      add_engine(*eng);
    }
  }
}

} // namespace

Status RuleManager::compile_and_publish_locked() {
  std::shared_ptr<const RuleSnapshot> snapshot;
  std::vector<std::string> annotator_paths;
  {
    RuleCompiler compiler;
    annotator_paths.reserve(lists_.size());

    std::uint16_t list_idx = 0;
    for (const FilterListConfig &fl : lists_) {
      if (!fl.enabled) {
        annotator_paths.emplace_back();
        ++list_idx;
        continue;
      }
      auto contents = read_file_to_string(fl.path);
      if (!contents) {
        std::println(stderr, "nxdrop: warning: failed to read filter list '{}': {}", fl.path, contents.error().message);
        annotator_paths.emplace_back();
        ++list_idx;
        continue;
      }
      if (!fl.clients.empty() || !fl.tags.empty()) {
        if (ListScope scope = build_list_scope_for_filter(fl); !scope.is_global()) {
          compiler.set_list_scope(list_idx, std::move(scope));
        }
      }
      compiler.add_list(*contents, list_idx, fl.whitelist);
      annotator_paths.push_back(fl.path);
      ++list_idx;
    }

    const std::uint16_t custom_list_idx = list_idx;
    for (const std::string &rule : custom_rules_) {
      compiler.add_list(rule, custom_list_idx);
    }

    const auto services_list_idx = static_cast<std::uint16_t>(custom_list_idx + 1U);
    for (const std::string &svc_id : blocked_services_) {
      const BlockedServiceInfo *svc = find_blocked_service(svc_id);
      if (svc == nullptr) {
        continue;
      }
      for (const std::string_view rule : svc->rules) {
        compiler.add_list(rule, services_list_idx);
      }
    }

    if (safe_search_enabled_) {
      compile_safe_search_rules(compiler, static_cast<std::uint16_t>(custom_list_idx + 2U), blocked_services_,
                                safe_search_engines_);
    }

    if (!service_schedules_.empty()) {
      compile_service_schedules(compiler, static_cast<std::uint16_t>(custom_list_idx + 3U), service_schedules_);
    }

    const std::uint64_t next_gen = ++generation_;
    snapshot = compiler.build_and_release(next_gen);
  }
  store_->publish(std::move(snapshot));

  if (annotator_ != nullptr) {
    if (const auto st = annotator_->set_list_files(annotator_paths); !st) {
      std::println(stderr, "nxdrop: warning: failed to update rule annotator files: {}", st.error().message);
    }
  }
#ifdef __GLIBC__
  ::malloc_trim(0);
#endif
  return {};
}

Status RuleManager::reload_locked() {
  for (const FilterListConfig &fl : lists_) {
    if (!fl.url.empty()) {
      const auto fetch_res = fetch_filter_list(ListFetchRequest{.url = fl.url, .dest_path = fl.path});
      if (!fetch_res) {
        std::println(stderr, "nxdrop: warning: failed to fetch filter list '{}' from '{}': {}", fl.path, fl.url,
                     fetch_res.error().message);
      }
    }
  }
  return compile_and_publish_locked();
}

ListUpdateScheduler::ListUpdateScheduler(RuleManager *rule_manager, std::uint32_t interval_secs)
    : rule_manager_(rule_manager), interval_secs_(interval_secs) {}

ListUpdateScheduler::~ListUpdateScheduler() { stop(); }

void ListUpdateScheduler::start() {
  const std::scoped_lock lock(mu_);
  if (thread_.joinable()) {
    return;
  }
  stop_ = false;
  thread_ = std::thread([this] { run_loop(); });
}

void ListUpdateScheduler::set_interval_secs(std::uint32_t secs) {
  {
    const std::scoped_lock lock(mu_);
    interval_secs_ = secs;
  }
  cv_.notify_all();
}

void ListUpdateScheduler::stop() {
  {
    const std::scoped_lock lock(mu_);
    stop_ = true;
  }
  cv_.notify_all();
  if (thread_.joinable()) {
    thread_.join();
  }
}

void ListUpdateScheduler::run_loop() {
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
      rule_manager_->set_next_update_check_ms(NXDROP_TU::now_epoch_ms() +
                                              (static_cast<std::int64_t>(wait_secs) * 1000));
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

} // namespace nxdrop
