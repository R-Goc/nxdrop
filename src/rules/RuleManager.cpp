#include <rules/RuleManager.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <common/FileUtil.hpp>
#include <cstdio>
#include <filesystem>
#include <format>
#include <print>
#include <rules/ListFetcher.hpp>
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
                         RuleAnnotator *annotator)
    : lists_(std::move(lists)), custom_rules_(std::move(custom_rules)), lists_dir_(std::move(lists_dir)),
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
  const std::scoped_lock lock(mu_);
  custom_rules_.emplace_back(rule);
  return compile_and_publish_locked();
}

Status RuleManager::remove_custom_rule(std::string_view rule) {
  const std::scoped_lock lock(mu_);
  const auto it = std::ranges::find(custom_rules_, rule);
  if (it == custom_rules_.end()) {
    return std::unexpected(Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "custom rule not found"});
  }
  custom_rules_.erase(it);
  return compile_and_publish_locked();
}

Status RuleManager::set_rules(std::vector<FilterListConfig> lists, std::vector<std::string> custom_rules) {
  const std::scoped_lock lock(mu_);
  lists_ = std::move(lists);
  custom_rules_ = std::move(custom_rules);
  return reload_locked();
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

  {
    const std::scoped_lock lock(mu_);
    if (has_duplicate_locked(fl)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list already exists"});
    }
    if (fl.path.empty()) {
      const std::string stem = sanitize_list_filename(fl.name);
      fl.path = (std::filesystem::path(lists_dir_) / (stem + ".txt")).string();
    }
  }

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

RulesOverview RuleManager::overview_locked() const {
  RulesOverview out;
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
        ListScope scope;
        for (const std::string &token : fl.clients) {
          auto entry = parse_client_spec_entry(token);
          if (!entry) {
            std::println(stderr, "nxdrop: warning: ignoring invalid client scope '{}' in list '{}': {}", token, fl.name,
                         entry.error().message);
            continue;
          }
          scope.clients.push_back(std::move(*entry));
        }
        for (const std::string &tag : fl.tags) {
          const std::string_view trimmed = NXDROP_TU::trim_ascii(tag);
          if (!trimmed.empty()) {
            scope.tags.emplace_back(trimmed);
          }
        }
        if (!scope.is_global()) {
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
