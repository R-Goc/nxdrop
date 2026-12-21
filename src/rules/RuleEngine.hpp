// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <atomic>
#include <common/BumpArena.hpp>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <rules/BinaryFuseFilter.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleParser.hpp>
#include <rules/ServiceCatalog.hpp>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

struct pcre2_real_code_8;

namespace nxdrop {

inline constexpr std::uint32_t kNoModifierIdx = 0xFFFFFFFFU;
inline constexpr std::size_t kShortcutWidth = 6;
inline constexpr std::uint32_t kDefaultPcre2MatchLimit = 10000;
inline constexpr std::uint32_t kDefaultPcre2DepthLimit = 1000;
inline constexpr std::uint16_t kTier1FlagHasModIdx = 1U << 14U;
inline constexpr std::uint16_t kTier1FlagExactOnly = 1U << 15U;
inline constexpr std::uint16_t kTier1InternalFlagsMask = kTier1FlagHasModIdx | kTier1FlagExactOnly;

enum class MatchAction : std::uint8_t {
  Allow = 0,
  Block,
  Rewrite,
};

struct MatchQuery {
  std::string_view qname;
  std::uint16_t qtype{0};
  const ClientContext *client{nullptr};
  std::optional<std::int64_t> now_epoch_secs{std::nullopt};
};

struct MatchResult {
  MatchAction action{MatchAction::Allow};
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};
  std::uint16_t flags{0};
  std::optional<DnsRewriteSpec> rewrite;
  std::vector<DnsRewriteSpec> extra_rewrites;

  bool operator==(const MatchResult &) const = default;
};

struct Tier1Rule {
  std::uint64_t file_offset{0};
  std::uint32_t modifier_idx{kNoModifierIdx};
  std::uint16_t list_idx{0};
  std::uint16_t flags{0};

  [[nodiscard]] constexpr bool exact_only() const noexcept { return (flags & kTier1FlagExactOnly) != 0U; }
};
static_assert(sizeof(Tier1Rule) == 16);

class SimpleDomainIndex {
public:
  static constexpr std::uint32_t kNoRecordOffset = 0xFFFFFFFFU;

  struct EntryInput {
    std::string_view domain;
    Tier1Rule rule{};
  };

  void build(std::vector<EntryInput> entries);

  [[nodiscard]] std::uint32_t find_record(std::string_view domain) const noexcept;

  template <typename Fn> void for_each_rule(std::string_view domain, Fn &&fn) const noexcept {
    const std::uint32_t rec_off = find_record(domain);
    if (rec_off == kNoRecordOffset) {
      return;
    }
    const char *p = records_.data() + rec_off;
    const auto name_len = static_cast<std::uint8_t>(p[0]);
    const auto raw_count = static_cast<std::uint8_t>(p[1]);
    p += 2U + name_len;
    std::uint32_t count = raw_count;
    if (raw_count == 255U) [[unlikely]] {
      std::memcpy(&count, p, sizeof(count));
      p += sizeof(count);
    }
    for (std::uint32_t i = 0; i < count; ++i) {
      std::uint32_t file_off = 0;
      std::uint16_t list_idx = 0;
      std::uint16_t flags = 0;
      std::memcpy(&file_off, p, sizeof(file_off));
      std::memcpy(&list_idx, p + 4, sizeof(list_idx));
      std::memcpy(&flags, p + 6, sizeof(flags));
      p += 8;
      std::uint32_t mod_idx = kNoModifierIdx;
      if ((flags & kTier1FlagHasModIdx) != 0U) [[unlikely]] {
        std::memcpy(&mod_idx, p, sizeof(mod_idx));
        p += sizeof(mod_idx);
      }
      const Tier1Rule r{
          .file_offset = file_off,
          .modifier_idx = mod_idx,
          .list_idx = list_idx,
          .flags = flags,
      };
      if (!fn(r)) {
        return;
      }
    }
  }

  [[nodiscard]] bool empty() const noexcept { return rule_count_ == 0; }
  [[nodiscard]] std::size_t rule_count() const noexcept { return rule_count_; }
  [[nodiscard]] std::size_t arena_bytes() const noexcept { return records_.size(); }
  [[nodiscard]] std::size_t table_bytes() const noexcept {
    return (tags_.size() * sizeof(std::uint16_t)) + (slots_.size() * sizeof(std::uint32_t));
  }

private:
  std::vector<char> records_;
  std::vector<std::uint16_t> tags_;
  std::vector<std::uint32_t> slots_;
  std::size_t rule_count_{0};
};

class ShortcutPrefilter {
public:
  static constexpr std::size_t kBinaryFuseMinKeys = 16;

  void build(std::span<const std::uint64_t> keys);
  [[nodiscard]] bool might_contain(std::uint64_t key) const noexcept;
  [[nodiscard]] bool empty() const noexcept { return mode_ == Mode::Empty; }
  [[nodiscard]] bool uses_binary_fuse() const noexcept { return mode_ == Mode::BinaryFuse; }
  [[nodiscard]] std::size_t memory_bytes() const noexcept {
    if (mode_ == Mode::BinaryFuse) {
      return fuse_.size_bytes();
    }
    if (mode_ == Mode::Bloom) {
      return bloom_bits_.size() * sizeof(std::uint64_t);
    }
    return 0;
  }
  [[nodiscard]] std::size_t bit_count() const noexcept { return memory_bytes() * 8U; }

private:
  enum class Mode : std::uint8_t {
    Empty = 0,
    BinaryFuse,
    Bloom,
  };

  void build_bloom(std::span<const std::uint64_t> keys);
  [[nodiscard]] bool bloom_might_contain(std::uint64_t key) const noexcept;

  Mode mode_{Mode::Empty};
  BinaryFuse8 fuse_;
  std::vector<std::uint64_t> bloom_bits_;
  std::uint64_t bit_mask_{0};
};

class ShortcutIndex {
public:
  struct Bucket {
    std::uint64_t key{0};
    std::uint32_t inline_rule_idx{0};
    std::uint32_t overflow_start{0};
    std::uint32_t count{0};
  };

  struct PairInput {
    std::uint64_t key{0};
    std::uint32_t rule_idx{0};
  };

  struct BucketStats {
    std::size_t unique_keys{0};
    std::size_t total_entries{0};
    std::size_t single_entry_buckets{0};
    std::size_t max_bucket{0};
    std::size_t p99_bucket{0};
    double mean_bucket{0.0};
  };

  void build(std::vector<PairInput> pairs);

  [[nodiscard]] bool empty() const noexcept { return buckets_.empty(); }
  [[nodiscard]] std::size_t bucket_count() const noexcept { return buckets_.size(); }
  [[nodiscard]] const ShortcutPrefilter &prefilter() const noexcept { return prefilter_; }
  [[nodiscard]] BucketStats bucket_stats() const;

  template <typename Fn> void for_each_candidate(std::uint64_t key, Fn &&fn) const {
    if (buckets_.empty() || !prefilter_.might_contain(key)) {
      return;
    }
    const std::size_t idx = probe(key);
    if (idx == buckets_.size()) {
      return;
    }
    const Bucket &b = buckets_[idx];
    if (b.count == 1) {
      fn(b.inline_rule_idx);
    } else {
      for (std::uint32_t i = 0; i < b.count; ++i) {
        fn(overflow_[b.overflow_start + i]);
      }
    }
  }

private:
  [[nodiscard]] std::size_t probe(std::uint64_t key) const noexcept;

  ShortcutPrefilter prefilter_;
  std::vector<Bucket> buckets_;
  std::vector<std::uint32_t> overflow_;
  std::uint64_t mask_{0};
};

enum class Pcre2MatchOutcome : std::uint8_t {
  NoMatch = 0,
  Matched,
  LimitOrError,
};

class Pcre2Pattern {
public:
  Pcre2Pattern() = default;
  ~Pcre2Pattern();

  Pcre2Pattern(const Pcre2Pattern &) = delete;
  Pcre2Pattern &operator=(const Pcre2Pattern &) = delete;

  Pcre2Pattern(Pcre2Pattern &&other) noexcept;
  Pcre2Pattern &operator=(Pcre2Pattern &&other) noexcept;

  [[nodiscard]] static Result<Pcre2Pattern> compile(std::string_view pattern, bool caseless = true,
                                                    bool enable_jit = true);

  [[nodiscard]] bool valid() const noexcept { return code_ != nullptr; }
  [[nodiscard]] bool jit_enabled() const noexcept { return jit_compiled_; }
  [[nodiscard]] Pcre2MatchOutcome match_outcome(std::string_view subject,
                                                std::uint32_t match_limit = kDefaultPcre2MatchLimit,
                                                std::uint32_t depth_limit = kDefaultPcre2DepthLimit) const noexcept;
  [[nodiscard]] bool matches(std::string_view subject, std::uint32_t match_limit = kDefaultPcre2MatchLimit,
                             std::uint32_t depth_limit = kDefaultPcre2DepthLimit) const noexcept {
    return match_outcome(subject, match_limit, depth_limit) == Pcre2MatchOutcome::Matched;
  }

private:
  pcre2_real_code_8 *code_{nullptr};
  bool jit_compiled_{false};
};

struct RegexRule {
  Pcre2Pattern pattern;
  std::uint16_t list_idx{0};
  std::uint16_t flags{0};
  std::uint32_t modifier_idx{kNoModifierIdx};
  std::uint64_t file_offset{0};
};

struct ListScope {
  std::vector<ClientMatcherEntry> clients;
  std::vector<std::string> tags;
  std::vector<ServiceScheduleWindow> schedule_windows;

  [[nodiscard]] bool is_global() const noexcept { return clients.empty() && tags.empty() && schedule_windows.empty(); }
  [[nodiscard]] bool matches_client(const ClientContext *client) const noexcept;
  [[nodiscard]] bool matches_schedule(int wday, int minute_of_day) const noexcept;
  [[nodiscard]] bool matches(const ClientContext *client) const noexcept;
  [[nodiscard]] bool matches(const ClientContext *client, int wday, int minute_of_day) const noexcept;
};

struct RuleSnapshot {
  std::uint64_t generation{0};
  std::uint32_t rule_count{0};
  MatchResult default_result{};
  std::vector<std::string> blocked_domains;

  SimpleDomainIndex tier1_domains;
  ShortcutIndex tier2_shortcuts;
  ShortcutIndex tier2_override_shortcuts;
  std::vector<RegexRule> regex_rules;
  std::vector<std::uint32_t> tier3_fallback_indices;
  std::vector<std::uint32_t> tier3_override_indices;
  Pcre2Pattern tier3_all_prefilter;
  Pcre2Pattern tier3_override_prefilter;
  std::vector<RuleModifiers> modifiers;
  std::vector<ListScope> list_scopes;
  std::uint8_t tier2_max_priority{0};
  std::uint8_t tier3_max_priority{0};
  bool has_tier2_rewrites{false};
  bool has_tier3_rewrites{false};
  bool has_scoped_lists{false};
  bool has_scheduled_lists{false};
  bool has_ip_rules{false};

  [[nodiscard]] MatchResult match(const MatchQuery &query) const noexcept;
  [[nodiscard]] MatchResult match(std::string_view qname) const noexcept {
    return match(MatchQuery{.qname = qname, .qtype = 0, .client = nullptr, .now_epoch_secs = std::nullopt});
  }
};

class RuleCompiler {
public:
  void set_jit_enabled(bool enabled) noexcept { jit_enabled_ = enabled; }
  [[nodiscard]] bool jit_enabled() const noexcept { return jit_enabled_; }

  void set_list_scope(std::uint16_t list_idx, ListScope scope);
  void add_rule(const ParsedRule &rule);
  void add_rule_view(const RuleView &rule);
  void add_rules(const std::vector<ParsedRule> &rules);
  void add_list(std::string_view contents, std::uint16_t list_idx = 0, bool whitelist = false);

  [[nodiscard]] std::shared_ptr<const RuleSnapshot> build(std::uint64_t generation = 1) const;
  [[nodiscard]] std::shared_ptr<const RuleSnapshot> build_and_release(std::uint64_t generation = 1);

private:
  struct CompactRule {
    std::string_view pattern;
    std::string_view canonical_key;
    std::uint64_t file_offset{0};
    std::uint32_t modifier_idx{kNoModifierIdx};
    std::uint16_t list_idx{0};
    std::uint16_t flags{kRuleFlagNone};
    RuleKind kind{RuleKind::ExactDomain};
  };

  [[nodiscard]] static std::shared_ptr<const RuleSnapshot> build_impl(std::uint64_t generation, bool jit_enabled,
                                                                      const std::vector<CompactRule> &rules,
                                                                      const std::vector<RuleModifiers> &modifiers,
                                                                      const std::vector<ListScope> &list_scopes,
                                                                      RuleCompiler *release_owner);

  BumpArena arena_;
  std::vector<CompactRule> rules_;
  std::vector<RuleModifiers> modifiers_;
  std::vector<ListScope> list_scopes_;
  bool jit_enabled_{true};
};

class RuleStore {
public:
  RuleStore() : snapshot_(std::make_shared<const RuleSnapshot>()) {}

  [[nodiscard]] std::shared_ptr<const RuleSnapshot> load() const noexcept {
    return snapshot_.load(std::memory_order_acquire);
  }

  void publish(std::shared_ptr<const RuleSnapshot> next) noexcept {
    snapshot_.store(std::move(next), std::memory_order_release);
  }

private:
  std::atomic<std::shared_ptr<const RuleSnapshot>> snapshot_;
};

} // namespace nxdrop
