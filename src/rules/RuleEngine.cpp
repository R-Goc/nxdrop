// SPDX-License-Identifier: BSD-3-Clause

#include <rules/RuleEngine.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <common/BumpArena.hpp>
#include <common/Trace.hpp>
#include <cstring>
#include <ctime>
#include <dns/DnsMessage.hpp>
#include <pcre2.h>
#include <unordered_map>
#include <unordered_set>

namespace nxdrop {

namespace {
namespace NXDROP_TU {

constexpr char to_lower_ascii(char c) noexcept {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c + ('a' - 'A'));
  }
  return c;
}

std::uint64_t mix64(std::uint64_t k) noexcept {
  k ^= k >> 33U;
  k *= 0xFF51AFD7ED558CCDULL;
  k ^= k >> 33U;
  k *= 0xC4CEB9FE1A85EC53ULL;
  k ^= k >> 33U;
  return k;
}

std::uint64_t wymix(std::uint64_t a, std::uint64_t b) noexcept {
  const auto r = static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b);
  return static_cast<std::uint64_t>(r) ^ static_cast<std::uint64_t>(r >> 64U);
}

std::uint64_t load_u64_unaligned(const char *p) noexcept {
  std::uint64_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

std::uint64_t load_u32_unaligned(const char *p) noexcept {
  std::uint32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

std::uint64_t hash_domain(std::string_view sv) noexcept {
  constexpr std::uint64_t kSeed0 = 0xA0761D6478BD642FULL;
  constexpr std::uint64_t kSeed1 = 0xE7037ED1A0B428DBULL;
  constexpr std::uint64_t kSeed2 = 0x8EBC6AF09C88C6E3ULL;

  const char *p = sv.data();
  const std::size_t len = sv.size();
  std::uint64_t a = 0;
  std::uint64_t b = 0;
  std::uint64_t seed = kSeed0;

  if (len <= 16) {
    if (len >= 4) {
      a = (load_u32_unaligned(p) << 32U) | load_u32_unaligned(p + ((len >> 3U) << 2U));
      b = (load_u32_unaligned(p + len - 4) << 32U) | load_u32_unaligned(p + len - 4 - ((len >> 3U) << 2U));
    } else if (len > 0) {
      a = (static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[0])) << 16U) |
          (static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[len >> 1U])) << 8U) |
          static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[len - 1]));
    }
  } else {
    std::size_t rem = len;
    while (rem > 16) {
      seed = wymix(load_u64_unaligned(p) ^ kSeed1, load_u64_unaligned(p + 8) ^ seed);
      p += 16;
      rem -= 16;
    }
    a = load_u64_unaligned(p + rem - 16);
    b = load_u64_unaligned(p + rem - 8);
  }
  return wymix(kSeed1 ^ len, wymix(a ^ kSeed1, b ^ seed ^ kSeed2));
}

std::size_t fast_range32(std::uint32_t h_lo, std::size_t cap) noexcept {
  return static_cast<std::size_t>((static_cast<std::uint64_t>(h_lo) * static_cast<std::uint64_t>(cap)) >> 32U);
}

std::uint16_t h2_tag16(std::uint64_t h) noexcept {
  const auto tag = static_cast<std::uint16_t>(h >> 48U);
  return tag == 0U ? std::uint16_t{1U} : tag;
}

std::uint64_t pack_shortcut6(const char *p) noexcept {
  return (static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[0])) << 40U) |
         (static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[1])) << 32U) |
         (static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[2])) << 24U) |
         (static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[3])) << 16U) |
         (static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[4])) << 8U) |
         static_cast<std::uint64_t>(static_cast<std::uint8_t>(p[5]));
}

std::size_t next_pow2(std::size_t n) noexcept {
  std::size_t cap = 16;
  while (cap < n) {
    cap <<= 1U;
  }
  return cap;
}

std::string_view normalize_qname_stack(std::string_view qname, std::array<char, kMaxDnsNameLen + 1> &buf) noexcept {
  while (!qname.empty() && qname.back() == '.') {
    qname.remove_suffix(1);
  }
  const std::size_t len = std::min(qname.size(), kMaxDnsNameLen);
  for (std::size_t i = 0; i < len; ++i) {
    buf[i] = to_lower_ascii(qname[i]);
  }
  buf[len] = '\0';
  return {buf.data(), len};
}

bool domain_matches_suffix(std::string_view qname, std::string_view domain) noexcept {
  if (qname == domain) {
    return true;
  }
  return qname.size() > domain.size() && qname.ends_with(domain) && qname[qname.size() - domain.size() - 1] == '.';
}

bool dnstype_matches(std::span<const DnsTypeEntry> entries, std::uint16_t qtype) noexcept {
  if (entries.empty()) {
    return true;
  }
  bool has_positive = false;
  bool matched_positive = false;
  for (const DnsTypeEntry &entry : entries) {
    const bool hit = (qtype != 0) && (entry.qtype == qtype);
    if (entry.negated) {
      if (hit) {
        return false;
      }
    } else {
      has_positive = true;
      if (hit) {
        matched_positive = true;
      }
    }
  }
  return !has_positive || matched_positive;
}

bool ctag_matches(std::span<const CtagEntry> entries, const ClientContext *client) noexcept {
  if (entries.empty()) {
    return true;
  }
  bool has_positive = false;
  bool matched_positive = false;
  for (const CtagEntry &entry : entries) {
    const bool hit = (client != nullptr) && client->has_tag(entry.tag);
    if (entry.negated) {
      if (hit) {
        return false;
      }
    } else {
      has_positive = true;
      if (hit) {
        matched_positive = true;
      }
    }
  }
  return !has_positive || matched_positive;
}

bool denyallow_excludes(std::span<const std::string> denyallow, std::string_view norm_qname) noexcept {
  return std::ranges::any_of(denyallow, [norm_qname](const std::string &allowed) noexcept {
    return domain_matches_suffix(norm_qname, allowed);
  });
}

bool modifiers_match(const RuleModifiers &mods, const MatchQuery &query, std::string_view norm_qname) noexcept {
  if (mods.hosts_rewrite && mods.dnsrewrite.has_value() && query.qtype != 0 && query.qtype != mods.dnsrewrite->rrtype) {
    return false;
  }
  if (!dnstype_matches(mods.dnstypes, query.qtype)) {
    return false;
  }
  if (!matches_client_spec(mods.clients, query.client)) {
    return false;
  }
  if (!ctag_matches(mods.ctags, query.client)) {
    return false;
  }
  if (!mods.denyallow.empty() && denyallow_excludes(mods.denyallow, norm_qname)) {
    return false;
  }
  return true;
}

enum class MatchPriority : std::uint8_t {
  None = 0,
  NormalBlock = 1,
  NormalAllow = 2,
  ImportantBlock = 3,
  ImportantAllow = 4,
};

struct RewriteCandidate {
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};
  std::uint16_t flags{0};
  const DnsRewriteSpec *spec{nullptr};
};

struct RewriteCancel {
  bool important{false};
  const DnsRewriteSpec *spec{nullptr};
};

struct BestMatch {
  MatchPriority priority{MatchPriority::None};
  MatchResult result{};
  std::vector<RewriteCandidate> rewrites;
  std::vector<RewriteCancel> rewrite_cancels;
};

MatchPriority priority_for_flags(std::uint16_t flags) noexcept {
  const bool is_exc = (flags & kRuleFlagException) != 0U;
  const bool is_imp = (flags & kRuleFlagImportant) != 0U;
  if (is_imp) {
    return is_exc ? MatchPriority::ImportantAllow : MatchPriority::ImportantBlock;
  }
  return is_exc ? MatchPriority::NormalAllow : MatchPriority::NormalBlock;
}

void consider_rule(BestMatch &best, std::uint16_t list_idx, std::uint64_t file_offset, std::uint16_t flags,
                   std::uint32_t modifier_idx, const std::vector<RuleModifiers> &modifiers, const MatchQuery &query,
                   std::string_view norm_qname) noexcept {
  if ((flags & kRuleFlagHasRewrite) != 0U) {
    const RuleModifiers *mod_ptr = nullptr;
    if (modifier_idx != kNoModifierIdx && modifier_idx < modifiers.size()) {
      mod_ptr = &modifiers[modifier_idx];
      if (!modifiers_match(*mod_ptr, query, norm_qname)) {
        return;
      }
    }
    const bool is_exc = (flags & kRuleFlagException) != 0U;
    const bool is_imp = (flags & kRuleFlagImportant) != 0U;
    if (is_exc) {
      const DnsRewriteSpec *spec =
          (mod_ptr != nullptr && mod_ptr->dnsrewrite.has_value()) ? &(*mod_ptr->dnsrewrite) : nullptr;
      best.rewrite_cancels.push_back(RewriteCancel{.important = is_imp, .spec = spec});
    } else if (mod_ptr != nullptr && mod_ptr->dnsrewrite.has_value()) {
      best.rewrites.push_back(RewriteCandidate{
          .list_idx = list_idx,
          .file_offset = file_offset,
          .flags = flags,
          .spec = &(*mod_ptr->dnsrewrite),
      });
    }
    return;
  }

  const MatchPriority prio = priority_for_flags(flags);
  if (prio <= best.priority) {
    return;
  }

  const RuleModifiers *mod_ptr = nullptr;
  if (modifier_idx != kNoModifierIdx && modifier_idx < modifiers.size()) {
    mod_ptr = &modifiers[modifier_idx];
    if (!modifiers_match(*mod_ptr, query, norm_qname)) {
      return;
    }
  }

  const bool is_exc = (flags & kRuleFlagException) != 0U;
  best.priority = prio;
  best.result = MatchResult{
      .action = is_exc ? MatchAction::Allow : MatchAction::Block,
      .list_idx = list_idx,
      .file_offset = file_offset,
      .flags = flags,
      .rewrite = std::nullopt,
      .extra_rewrites = {},
  };
}

[[nodiscard]] std::optional<MatchResult> finalize_rewrites(const BestMatch &best) noexcept {
  if (best.rewrites.empty() || best.priority == MatchPriority::ImportantAllow) {
    return std::nullopt;
  }

  std::vector<RewriteCandidate> surviving;
  surviving.reserve(best.rewrites.size());
  bool has_important_surviving = false;

  for (const RewriteCandidate &cand : best.rewrites) {
    if (cand.spec == nullptr) {
      continue;
    }
    const bool cand_imp = (cand.flags & kRuleFlagImportant) != 0U;
    if (!cand_imp && (best.priority == MatchPriority::NormalAllow || best.priority == MatchPriority::ImportantBlock)) {
      continue;
    }
    bool cancelled = false;
    for (const RewriteCancel &cancel : best.rewrite_cancels) {
      if (cand_imp && !cancel.important) {
        continue;
      }
      if (cancel.spec == nullptr || *cancel.spec == *cand.spec) {
        cancelled = true;
        break;
      }
    }
    if (!cancelled) {
      if (cand_imp) {
        has_important_surviving = true;
      }
      surviving.push_back(cand);
    }
  }

  if (surviving.empty()) {
    return std::nullopt;
  }

  MatchResult out{};
  bool first_set = false;
  for (const RewriteCandidate &cand : surviving) {
    if (has_important_surviving && (cand.flags & kRuleFlagImportant) == 0U) {
      continue;
    }
    if (!first_set) {
      out.action = MatchAction::Rewrite;
      out.list_idx = cand.list_idx;
      out.file_offset = cand.file_offset;
      out.flags = cand.flags;
      out.rewrite = *cand.spec;
      first_set = true;
      continue;
    }
    if (*out.rewrite == *cand.spec) {
      continue;
    }
    const bool dup = std::ranges::any_of(
        out.extra_rewrites, [&](const DnsRewriteSpec &existing) noexcept { return existing == *cand.spec; });
    if (!dup) {
      out.extra_rewrites.push_back(*cand.spec);
    }
  }

  return first_set ? std::optional<MatchResult>(std::move(out)) : std::nullopt;
}

std::string pattern_to_regex(std::string_view pattern) {
  std::string_view prefix;
  std::size_t i = 0;
  if (pattern.starts_with("||")) {
    prefix = "(?:^|\\.)";
    i = 2;
  } else if (pattern.starts_with('|')) {
    prefix = "^";
    i = 1;
  }

  const auto append_escaped = [](std::string &out, char c, bool is_last) {
    if (c == '|' && is_last) {
      out += '$';
    } else if (c == '^') {
      out += "(?:[^a-z0-9_.%-]|$)";
    } else if (c == '.' || c == '+' || c == '?' || c == '(' || c == ')' || c == '[' || c == ']' || c == '{' ||
               c == '}' || c == '\\' || c == '$' || c == '|') {
      out.push_back('\\');
      out.push_back(c);
    } else {
      out.push_back(to_lower_ascii(c));
    }
  };

  std::string rx;
  rx.reserve(pattern.size() * 2 + 16);
  rx += prefix;

  const std::size_t first_star = pattern.find('*', i);
  if (first_star == std::string_view::npos) {
    for (; i < pattern.size(); ++i) {
      append_escaped(rx, pattern[i], i + 1 == pattern.size());
    }
    return rx;
  }

  const bool has_seg0 = (first_star > i);
  for (; i < first_star; ++i) {
    append_escaped(rx, pattern[i], false);
  }

  bool emitted_any = has_seg0;
  std::string seg;
  i = first_star;
  while (i < pattern.size()) {
    while (i < pattern.size() && pattern[i] == '*') {
      ++i;
    }
    if (i >= pattern.size()) {
      break;
    }
    seg.clear();
    while (i < pattern.size() && pattern[i] != '*') {
      append_escaped(seg, pattern[i], i + 1 == pattern.size());
      ++i;
    }
    if (seg.empty()) {
      continue;
    }
    if (prefix.empty() && !has_seg0 && !emitted_any) {
      rx += seg;
    } else {
      rx += "(?>(?s:.*?)";
      rx += seg;
      rx.push_back(')');
    }
    emitted_any = true;
  }

  if (!emitted_any) {
    rx += "(?s:.*)";
  }
  return rx;
}

bool is_shortcut_char(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
}

std::uint8_t shortcut_dot_count(std::uint64_t key) noexcept {
  std::uint8_t dots = 0;
  for (std::size_t shift = 0; shift < kShortcutWidth * 8U; shift += 8U) {
    if (static_cast<char>((key >> shift) & 0xFFULL) == '.') {
      ++dots;
    }
  }
  return dots;
}

void append_run_windows(std::string_view run, std::vector<std::uint64_t> &out) {
  if (run.size() < kShortcutWidth) {
    return;
  }
  std::array<char, kShortcutWidth> buf{};
  for (std::size_t i = 0; i + kShortcutWidth <= run.size(); ++i) {
    for (std::size_t j = 0; j < kShortcutWidth; ++j) {
      buf[j] = to_lower_ascii(run[i + j]);
    }
    out.push_back(pack_shortcut6(buf.data()));
  }
}

void extract_pattern_shortcut_candidates(std::string_view pattern, std::vector<std::uint64_t> &out) {
  out.clear();
  std::size_t cur_start = 0;
  std::size_t cur_len = 0;

  for (std::size_t i = 0; i < pattern.size(); ++i) {
    const char c = to_lower_ascii(pattern[i]);
    if (c == '*' || c == '|' || c == '^' || !is_shortcut_char(c)) {
      if (cur_len >= kShortcutWidth) {
        append_run_windows(pattern.substr(cur_start, cur_len), out);
      }
      cur_len = 0;
      continue;
    }
    if (cur_len == 0) {
      cur_start = i;
    }
    ++cur_len;
  }
  if (cur_len >= kShortcutWidth) {
    append_run_windows(pattern.substr(cur_start, cur_len), out);
  }

  std::ranges::sort(out);
  const auto dup = std::ranges::unique(out);
  out.erase(dup.begin(), dup.end());
}

bool is_quantifier_optional(std::string_view regex, std::size_t idx) noexcept {
  if (idx + 1 >= regex.size()) {
    return false;
  }
  const char next = regex[idx + 1];
  return next == '?' || next == '*' || (next == '{' && idx + 2 < regex.size() && regex[idx + 2] == '0');
}

bool is_regex_meta_break(char c) noexcept {
  return c == '^' || c == '$' || c == '.' || c == '+' || c == '*' || c == '?' || c == '{' || c == '}';
}

void extract_regex_shortcut_candidates(std::string_view regex, std::vector<std::uint64_t> &out) {
  out.clear();
  int paren_depth = 0;
  bool in_class = false;
  std::string cur;

  const auto flush = [&] {
    if (cur.size() >= kShortcutWidth) {
      append_run_windows(cur, out);
    }
    cur.clear();
  };

  for (std::size_t i = 0; i < regex.size(); ++i) {
    const char c = regex[i];
    if (c == '\\' && i + 1 < regex.size()) {
      const char next = regex[++i];
      const bool literal_sep = (next == '.' || next == '-' || next == '_');
      if (!in_class && paren_depth == 0 && literal_sep && !is_quantifier_optional(regex, i)) {
        cur.push_back(next);
      } else {
        flush();
      }
      continue;
    }

    if (in_class) {
      in_class = (c != ']');
      continue;
    }
    if (c == '[' || c == '(' || c == ')') {
      flush();
      in_class = (c == '[');
      if (c == '(') {
        ++paren_depth;
      } else if (c == ')' && paren_depth > 0) {
        --paren_depth;
      }
      continue;
    }
    if (paren_depth > 0) {
      continue;
    }
    if (c == '|') {
      out.clear();
      return;
    }
    const char lc = to_lower_ascii(c);
    if (!is_regex_meta_break(c) && !is_quantifier_optional(regex, i) && is_shortcut_char(lc)) {
      cur.push_back(lc);
    } else {
      flush();
    }
  }
  flush();

  std::ranges::sort(out);
  const auto dup = std::ranges::unique(out);
  out.erase(dup.begin(), dup.end());
}

struct ThreadPcre2Scratch {
  pcre2_match_context_8 *mctx{nullptr};
  pcre2_match_data_8 *mdata{nullptr};
  std::uint32_t match_limit{kDefaultPcre2MatchLimit};
  std::uint32_t depth_limit{kDefaultPcre2DepthLimit};

  ThreadPcre2Scratch() {
    mctx = pcre2_match_context_create_8(nullptr);
    mdata = pcre2_match_data_create_8(16, nullptr);
    if (mctx != nullptr) {
      pcre2_set_match_limit_8(mctx, match_limit);
      pcre2_set_depth_limit_8(mctx, depth_limit);
    }
  }

  ~ThreadPcre2Scratch() {
    if (mdata != nullptr) {
      pcre2_match_data_free_8(mdata);
    }
    if (mctx != nullptr) {
      pcre2_match_context_free_8(mctx);
    }
  }

  ThreadPcre2Scratch(const ThreadPcre2Scratch &) = delete;
  ThreadPcre2Scratch &operator=(const ThreadPcre2Scratch &) = delete;
  ThreadPcre2Scratch(ThreadPcre2Scratch &&) = delete;
  ThreadPcre2Scratch &operator=(ThreadPcre2Scratch &&) = delete;
};

ThreadPcre2Scratch &pcre2_scratch() {
  thread_local ThreadPcre2Scratch scratch;
  return scratch;
}

} // namespace NXDROP_TU
} // namespace

void SimpleDomainIndex::build(std::vector<EntryInput> entries) {
  records_.clear();
  tags_.clear();
  slots_.clear();
  rule_count_ = 0;

  if (entries.empty()) {
    return;
  }

  std::ranges::sort(entries, [](const EntryInput &a, const EntryInput &b) { return a.domain < b.domain; });

  std::size_t unique_domains = 0;
  std::size_t estimated_record_bytes = 0;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    if (i == 0 || entries[i].domain != entries[i - 1].domain) {
      ++unique_domains;
      estimated_record_bytes += 2U + std::min<std::size_t>(entries[i].domain.size(), 255U);
    }
    estimated_record_bytes += 8U + (entries[i].rule.modifier_idx != kNoModifierIdx ? 4U : 0U);
  }

  // 50% load factor flat SoA table: 2B tags (1/65535 FP) + 4B record_off slots = 6 B/slot.
  const std::size_t table_cap = std::max<std::size_t>(16, (unique_domains * 2U) + 1U);
  tags_.assign(table_cap, 0U);
  slots_.assign(table_cap, kNoRecordOffset);
  records_.reserve(estimated_record_bytes + 64U);

  const auto append_bytes = [&](const void *src, std::size_t n) {
    const auto *b = static_cast<const char *>(src);
    records_.insert(records_.end(), b, b + n);
  };

  std::size_t i = 0;
  while (i < entries.size()) {
    const std::string_view dom = entries[i].domain;
    const std::size_t group_start = i;
    while (i < entries.size() && entries[i].domain == dom) {
      ++i;
    }
    const auto name_len = static_cast<std::uint8_t>(std::min<std::size_t>(dom.size(), 255U));
    const auto count = static_cast<std::uint32_t>(i - group_start);
    if (records_.size() >= kNoRecordOffset) {
      break;
    }
    const auto rec_off = static_cast<std::uint32_t>(records_.size());

    records_.push_back(static_cast<char>(name_len));
    records_.push_back(static_cast<char>(count >= 255U ? 255U : static_cast<std::uint8_t>(count)));
    records_.insert(records_.end(), dom.begin(), dom.begin() + static_cast<std::ptrdiff_t>(name_len));
    if (count >= 255U) {
      append_bytes(&count, sizeof(count));
    }

    for (std::size_t j = group_start; j < i; ++j) {
      const Tier1Rule &r = entries[j].rule;
      const auto file_off = static_cast<std::uint32_t>(r.file_offset);
      const bool has_mod = (r.modifier_idx != kNoModifierIdx);
      const auto packed_flags =
          static_cast<std::uint16_t>(r.flags | (has_mod ? kTier1FlagHasModIdx : std::uint16_t{0}));
      append_bytes(&file_off, sizeof(file_off));
      append_bytes(&r.list_idx, sizeof(r.list_idx));
      append_bytes(&packed_flags, sizeof(packed_flags));
      if (has_mod) {
        append_bytes(&r.modifier_idx, sizeof(r.modifier_idx));
      }
      ++rule_count_;
    }

    const std::uint64_t h = NXDROP_TU::hash_domain(dom.substr(0, name_len));
    const std::uint16_t tag = NXDROP_TU::h2_tag16(h);
    std::size_t slot = NXDROP_TU::fast_range32(static_cast<std::uint32_t>(h), table_cap);
    while (tags_[slot] != 0U) {
      if (++slot == table_cap) [[unlikely]] {
        slot = 0;
      }
    }
    tags_[slot] = tag;
    slots_[slot] = rec_off;
  }
}

std::uint32_t SimpleDomainIndex::find_record(std::string_view domain) const noexcept {
  const std::size_t cap = tags_.size();
  if (cap == 0 || domain.empty() || domain.size() > 255U) {
    return kNoRecordOffset;
  }
  const std::uint64_t h = NXDROP_TU::hash_domain(domain);
  const std::uint16_t tag = NXDROP_TU::h2_tag16(h);
  std::size_t slot = NXDROP_TU::fast_range32(static_cast<std::uint32_t>(h), cap);

  while (true) {
    const std::uint16_t t = tags_[slot];
    if (t == 0U) [[likely]] {
      return kNoRecordOffset;
    }
    if (t == tag) [[unlikely]] {
      const std::uint32_t rec_off = slots_[slot];
      const char *rec = records_.data() + rec_off;
      const auto name_len = static_cast<std::uint8_t>(rec[0]);
      if (name_len == domain.size()) {
        const std::string_view stored(rec + 2, name_len);
        if (stored == domain) {
          return rec_off;
        }
      }
    }
    if (++slot == cap) [[unlikely]] {
      slot = 0;
    }
  }
}

void ShortcutPrefilter::build(std::span<const std::uint64_t> keys) {
  mode_ = Mode::Empty;
  fuse_.clear();
  bloom_bits_.clear();
  bit_mask_ = 0;
  if (keys.empty()) {
    return;
  }

  if (keys.size() >= kBinaryFuseMinKeys && fuse_.build(keys)) {
    mode_ = Mode::BinaryFuse;
    return;
  }

  build_bloom(keys);
}

void ShortcutPrefilter::build_bloom(std::span<const std::uint64_t> keys) {
  const std::size_t num_bits = std::max<std::size_t>(256, NXDROP_TU::next_pow2(keys.size() * 16));
  bloom_bits_.assign(num_bits / 64U, 0ULL);
  bit_mask_ = static_cast<std::uint64_t>(num_bits - 1);

  for (const std::uint64_t key : keys) {
    const std::uint64_t h1 = NXDROP_TU::mix64(key);
    const std::uint64_t h2 = NXDROP_TU::mix64(key ^ 0x9E3779B97F4A7C15ULL);
    const std::uint64_t b1 = h1 & bit_mask_;
    const std::uint64_t b2 = h2 & bit_mask_;
    bloom_bits_[b1 >> 6U] |= (1ULL << (b1 & 63U));
    bloom_bits_[b2 >> 6U] |= (1ULL << (b2 & 63U));
  }
  mode_ = Mode::Bloom;
}

bool ShortcutPrefilter::bloom_might_contain(std::uint64_t key) const noexcept {
  const std::uint64_t h1 = NXDROP_TU::mix64(key);
  const std::uint64_t h2 = NXDROP_TU::mix64(key ^ 0x9E3779B97F4A7C15ULL);
  const std::uint64_t b1 = h1 & bit_mask_;
  const std::uint64_t b2 = h2 & bit_mask_;
  return ((bloom_bits_[b1 >> 6U] >> (b1 & 63U)) & 1ULL) != 0ULL &&
         ((bloom_bits_[b2 >> 6U] >> (b2 & 63U)) & 1ULL) != 0ULL;
}

bool ShortcutPrefilter::might_contain(std::uint64_t key) const noexcept {
  if (mode_ == Mode::BinaryFuse) [[likely]] {
    return fuse_.contains(key);
  }
  if (mode_ == Mode::Bloom) {
    return bloom_might_contain(key);
  }
  return false;
}

void ShortcutIndex::build(std::vector<PairInput> pairs) {
  buckets_.clear();
  overflow_.clear();
  mask_ = 0;
  prefilter_.build({});

  if (pairs.empty()) {
    return;
  }

  std::ranges::sort(pairs, [](const PairInput &a, const PairInput &b) {
    return (a.key != b.key) ? (a.key < b.key) : (a.rule_idx < b.rule_idx);
  });

  std::vector<std::uint64_t> unique_keys;
  for (std::size_t i = 0; i < pairs.size(); ++i) {
    if (i == 0 || pairs[i].key != pairs[i - 1].key) {
      unique_keys.push_back(pairs[i].key);
    }
  }

  prefilter_.build(unique_keys);

  const std::size_t cap = NXDROP_TU::next_pow2(unique_keys.size() * 2);
  buckets_.assign(cap, Bucket{});
  mask_ = static_cast<std::uint64_t>(cap - 1);

  std::size_t i = 0;
  while (i < pairs.size()) {
    const std::uint64_t key = pairs[i].key;
    const std::size_t group_start = i;
    while (i < pairs.size() && pairs[i].key == key) {
      ++i;
    }
    const auto count = static_cast<std::uint32_t>(i - group_start);

    auto slot = static_cast<std::size_t>(NXDROP_TU::mix64(key) & mask_);
    while (buckets_[slot].count != 0) {
      slot = (slot + 1) & static_cast<std::size_t>(mask_);
    }

    if (count == 1) {
      buckets_[slot] = Bucket{
          .key = key,
          .inline_rule_idx = pairs[group_start].rule_idx,
          .overflow_start = 0,
          .count = 1,
      };
    } else {
      const auto ov_start = static_cast<std::uint32_t>(overflow_.size());
      for (std::size_t j = group_start; j < i; ++j) {
        overflow_.push_back(pairs[j].rule_idx);
      }
      buckets_[slot] = Bucket{
          .key = key,
          .inline_rule_idx = 0,
          .overflow_start = ov_start,
          .count = count,
      };
    }
  }
}

std::size_t ShortcutIndex::probe(std::uint64_t key) const noexcept {
  auto slot = static_cast<std::size_t>(NXDROP_TU::mix64(key) & mask_);
  while (true) {
    const Bucket &b = buckets_[slot];
    if (b.count == 0) {
      return buckets_.size();
    }
    if (b.key == key) {
      return slot;
    }
    slot = (slot + 1) & static_cast<std::size_t>(mask_);
  }
}

ShortcutIndex::BucketStats ShortcutIndex::bucket_stats() const {
  BucketStats st{};
  std::vector<std::uint32_t> counts;
  counts.reserve(buckets_.size() / 2U);
  for (const Bucket &b : buckets_) {
    if (b.count == 0) {
      continue;
    }
    counts.push_back(b.count);
    st.total_entries += b.count;
    if (b.count == 1) {
      ++st.single_entry_buckets;
    }
    st.max_bucket = std::max<std::size_t>(b.count, st.max_bucket);
  }
  st.unique_keys = counts.size();
  if (!counts.empty()) {
    std::ranges::sort(counts);
    const std::size_t p99_idx = ((counts.size() - 1U) * 99U) / 100U;
    st.p99_bucket = counts[p99_idx];
    st.mean_bucket = static_cast<double>(st.total_entries) / static_cast<double>(counts.size());
  }
  return st;
}

Pcre2Pattern::~Pcre2Pattern() {
  if (code_ != nullptr) {
    pcre2_code_free_8(code_);
    code_ = nullptr;
  }
}

Pcre2Pattern::Pcre2Pattern(Pcre2Pattern &&other) noexcept
    : code_(std::exchange(other.code_, nullptr)), jit_compiled_(std::exchange(other.jit_compiled_, false)) {}

Pcre2Pattern &Pcre2Pattern::operator=(Pcre2Pattern &&other) noexcept {
  if (this != &other) {
    if (code_ != nullptr) {
      pcre2_code_free_8(code_);
    }
    code_ = std::exchange(other.code_, nullptr);
    jit_compiled_ = std::exchange(other.jit_compiled_, false);
  }
  return *this;
}

Result<Pcre2Pattern> Pcre2Pattern::compile(std::string_view pattern, bool caseless, bool enable_jit) {
  int err_code = 0;
  PCRE2_SIZE err_offset = 0;
  const std::uint32_t options = caseless ? PCRE2_CASELESS : 0U;

  pcre2_code_8 *code =
      pcre2_compile_8(reinterpret_cast<PCRE2_SPTR8>(pattern.data()), static_cast<PCRE2_SIZE>(pattern.size()), options,
                      &err_code, &err_offset, nullptr);
  if (code == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = err_code, .message = "pcre2 pattern compile failed"});
  }

  Pcre2Pattern out;
  out.code_ = code;
  out.jit_compiled_ = enable_jit && (pcre2_jit_compile_8(code, PCRE2_JIT_COMPLETE) == 0);
  return out;
}

Pcre2MatchOutcome Pcre2Pattern::match_outcome(std::string_view subject, std::uint32_t match_limit,
                                              std::uint32_t depth_limit) const noexcept {
  if (code_ == nullptr) {
    return Pcre2MatchOutcome::NoMatch;
  }
  auto &scratch = NXDROP_TU::pcre2_scratch();
  if (scratch.mctx == nullptr || scratch.mdata == nullptr) {
    return Pcre2MatchOutcome::LimitOrError;
  }

  if (scratch.match_limit != match_limit) [[unlikely]] {
    pcre2_set_match_limit_8(scratch.mctx, match_limit);
    scratch.match_limit = match_limit;
  }
  if (scratch.depth_limit != depth_limit) [[unlikely]] {
    pcre2_set_depth_limit_8(scratch.mctx, depth_limit);
    scratch.depth_limit = depth_limit;
  }

  const int rc = pcre2_match_8(code_, reinterpret_cast<PCRE2_SPTR8>(subject.data()),
                               static_cast<PCRE2_SIZE>(subject.size()), 0, 0, scratch.mdata, scratch.mctx);
  if (rc >= 0) {
    return Pcre2MatchOutcome::Matched;
  }
  if (rc == PCRE2_ERROR_NOMATCH) {
    return Pcre2MatchOutcome::NoMatch;
  }
  return Pcre2MatchOutcome::LimitOrError;
}

bool ListScope::matches_client(const ClientContext *client) const noexcept {
  if (clients.empty() && tags.empty()) {
    return true;
  }
  if (client == nullptr) {
    return false;
  }
  if (!clients.empty() && matches_client_spec(clients, client)) {
    return true;
  }
  return std::ranges::any_of(tags, [client](const std::string &tag) noexcept { return client->has_tag(tag); });
}

bool ListScope::matches_schedule(int wday, int minute_of_day) const noexcept {
  if (schedule_windows.empty()) {
    return true;
  }
  return std::ranges::any_of(schedule_windows, [wday, minute_of_day](const ServiceScheduleWindow &win) noexcept {
    return win.is_active(wday, minute_of_day);
  });
}

bool ListScope::matches(const ClientContext *client, int wday, int minute_of_day) const noexcept {
  return matches_client(client) && matches_schedule(wday, minute_of_day);
}

bool ListScope::matches(const ClientContext *client) const noexcept {
  if (schedule_windows.empty()) {
    return matches_client(client);
  }
  const std::time_t now_t = ::time(nullptr);
  std::tm local_tm{};
  ::localtime_r(&now_t, &local_tm);
  return matches(client, local_tm.tm_wday, (local_tm.tm_hour * 60) + local_tm.tm_min);
}

namespace {
namespace NXDROP_TU {

[[nodiscard]] bool is_list_active(const RuleSnapshot &snap, std::uint16_t list_idx, std::uint64_t active_list_mask,
                                  const ClientContext *client, int wday, int minute_of_day) noexcept {
  if (!snap.has_scoped_lists) [[likely]] {
    return true;
  }
  if (list_idx < 64U) [[likely]] {
    return ((active_list_mask >> list_idx) & 1ULL) != 0ULL;
  }
  if (list_idx >= snap.list_scopes.size()) {
    return true;
  }
  return snap.list_scopes[list_idx].matches(client, wday, minute_of_day);
}

bool regex_has_backreference(std::string_view rx) noexcept {
  for (std::size_t i = 0; i + 1 < rx.size(); ++i) {
    if (rx[i] == '\\') {
      const char next = rx[i + 1];
      if ((next >= '1' && next <= '9') || next == 'g' || next == 'k') {
        return true;
      }
      ++i;
    }
  }
  return false;
}

Pcre2Pattern build_tier3_prefilter(std::span<const std::string> sources, bool enable_jit) {
  if (sources.size() < 2 || sources.size() > 64) {
    return {};
  }
  std::size_t total_len = 0;
  for (const std::string &src : sources) {
    if (src.empty() || regex_has_backreference(src)) {
      return {};
    }
    total_len += src.size() + 5U;
  }

  std::string combined;
  combined.reserve(total_len);
  for (std::size_t i = 0; i < sources.size(); ++i) {
    if (i > 0) {
      combined.push_back('|');
    }
    combined += "(?:";
    combined += sources[i];
    combined.push_back(')');
  }

  auto compiled = Pcre2Pattern::compile(combined, true, enable_jit);
  if (!compiled.has_value()) {
    return {};
  }
  return std::move(*compiled);
}

std::string_view canonical_key_for_plain(RuleKind kind, std::uint16_t flags, std::string_view pattern,
                                         std::array<char, kMaxDnsNameLen + 16> &buf) noexcept {
  std::size_t pos = 0;
  const auto append = [&](std::string_view sv) noexcept {
    const std::size_t avail = buf.size() - pos;
    const std::size_t n = std::min(avail, sv.size());
    std::memcpy(buf.data() + pos, sv.data(), n);
    pos += n;
  };
  if ((flags & kRuleFlagException) != 0U) {
    append("@@");
  }
  if (kind == RuleKind::PureDomain) {
    append("||");
    append(pattern);
    append("^");
  } else {
    append(pattern);
  }
  return {buf.data(), pos};
}

void match_tier1(const RuleSnapshot &snap, const MatchQuery &query, std::string_view norm_qname,
                 std::uint64_t active_list_mask, int wday, int minute_of_day, BestMatch &best) noexcept {
  NXDROP_TRACE_SCOPE_N("RuleSnapshot::match_tier1");
  if (snap.tier1_domains.empty()) {
    return;
  }
  std::size_t pos = 0;
  bool is_exact = true;
  while (pos < norm_qname.size()) {
    const std::string_view suffix = norm_qname.substr(pos);
    snap.tier1_domains.for_each_rule(suffix, [&](const Tier1Rule &r) noexcept {
      if (r.exact_only() && !is_exact) {
        return true;
      }
      if (!is_list_active(snap, r.list_idx, active_list_mask, query.client, wday, minute_of_day)) {
        return true;
      }
      const auto rule_flags = static_cast<std::uint16_t>(
          r.flags & static_cast<std::uint16_t>(~static_cast<unsigned>(kTier1InternalFlagsMask)));
      consider_rule(best, r.list_idx, r.file_offset, rule_flags, r.modifier_idx, snap.modifiers, query, norm_qname);
      return best.priority != MatchPriority::ImportantAllow;
    });
    if (best.priority == MatchPriority::ImportantAllow) {
      return;
    }
    const std::size_t dot = norm_qname.find('.', pos);
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
    is_exact = false;
  }
}

void match_tier2(const RuleSnapshot &snap, const ShortcutIndex &index, std::uint8_t max_priority, bool has_rewrites,
                 const MatchQuery &query, std::string_view norm_qname, std::uint64_t active_list_mask, int wday,
                 int minute_of_day, BestMatch &best) noexcept {
  NXDROP_TRACE_SCOPE_N("RuleSnapshot::match_tier2");
  if (index.empty() || norm_qname.size() < kShortcutWidth) {
    return;
  }
  std::array<std::uint32_t, 64> seen{};
  std::size_t seen_count = 0;

  const auto done = [&] noexcept {
    if (best.priority == MatchPriority::ImportantAllow) {
      return true;
    }
    return !has_rewrites && static_cast<std::uint8_t>(best.priority) >= max_priority;
  };

  for (std::size_t i = 0; i + kShortcutWidth <= norm_qname.size(); ++i) {
    const std::uint64_t key = pack_shortcut6(norm_qname.data() + i);
    index.for_each_candidate(key, [&](std::uint32_t rule_idx) {
      if (done()) {
        return;
      }
      const RegexRule &rr = snap.regex_rules[rule_idx];
      if (!is_list_active(snap, rr.list_idx, active_list_mask, query.client, wday, minute_of_day)) {
        return;
      }
      if ((rr.flags & kRuleFlagHasRewrite) == 0U && priority_for_flags(rr.flags) <= best.priority) {
        return;
      }
      const auto seen_span = std::span<const std::uint32_t>(seen.data(), seen_count);
      if (std::ranges::find(seen_span, rule_idx) != seen_span.end()) {
        return;
      }
      if (seen_count < seen.size()) {
        seen[seen_count++] = rule_idx;
      }
      if (rr.pattern.matches(norm_qname)) {
        consider_rule(best, rr.list_idx, rr.file_offset, rr.flags, rr.modifier_idx, snap.modifiers, query, norm_qname);
      }
    });
    if (done()) {
      return;
    }
  }
}

void match_tier3(const RuleSnapshot &snap, std::span<const std::uint32_t> indices, const Pcre2Pattern *prefilter,
                 std::uint8_t max_priority, bool has_rewrites, const MatchQuery &query, std::string_view norm_qname,
                 std::uint64_t active_list_mask, int wday, int minute_of_day, BestMatch &best) noexcept {
  NXDROP_TRACE_SCOPE_N("RuleSnapshot::match_tier3");
  if (indices.empty()) {
    return;
  }
  if (prefilter != nullptr && prefilter->valid() && prefilter->match_outcome(norm_qname) == Pcre2MatchOutcome::NoMatch)
      [[likely]] {
    return;
  }
  for (const std::uint32_t rule_idx : indices) {
    const RegexRule &rr = snap.regex_rules[rule_idx];
    if (!is_list_active(snap, rr.list_idx, active_list_mask, query.client, wday, minute_of_day)) {
      continue;
    }
    if ((rr.flags & kRuleFlagHasRewrite) == 0U && priority_for_flags(rr.flags) <= best.priority) {
      continue;
    }
    if (rr.pattern.matches(norm_qname)) {
      consider_rule(best, rr.list_idx, rr.file_offset, rr.flags, rr.modifier_idx, snap.modifiers, query, norm_qname);
      if (best.priority == MatchPriority::ImportantAllow ||
          (!has_rewrites && static_cast<std::uint8_t>(best.priority) >= max_priority)) {
        return;
      }
    }
  }
}

struct PendingShortcutRule {
  std::uint32_t rule_idx{0};
  std::uint32_t cand_start{0};
  std::uint32_t cand_count{0};
  std::uint8_t priority{0};
  bool is_override{false};
};

void select_rarest_shortcuts(std::span<const PendingShortcutRule> pending,
                             std::span<const std::uint64_t> all_candidates,
                             const std::unordered_map<std::uint64_t, std::uint32_t> &key_freq,
                             std::vector<ShortcutIndex::PairInput> &all_pairs,
                             std::vector<ShortcutIndex::PairInput> &override_pairs) {
  all_pairs.reserve(pending.size());
  for (const PendingShortcutRule &pr : pending) {
    std::uint64_t best_key = all_candidates[pr.cand_start];
    std::uint32_t best_freq = key_freq.at(best_key);
    std::uint8_t best_dots = shortcut_dot_count(best_key);

    for (std::uint32_t i = 1; i < pr.cand_count; ++i) {
      const std::uint64_t key = all_candidates[pr.cand_start + i];
      const std::uint32_t freq = key_freq.at(key);
      const std::uint8_t dots = shortcut_dot_count(key);
      if (freq < best_freq || (freq == best_freq && (dots < best_dots || (dots == best_dots && key < best_key)))) {
        best_key = key;
        best_freq = freq;
        best_dots = dots;
      }
    }

    all_pairs.push_back(ShortcutIndex::PairInput{.key = best_key, .rule_idx = pr.rule_idx});
    if (pr.is_override) {
      override_pairs.push_back(ShortcutIndex::PairInput{.key = best_key, .rule_idx = pr.rule_idx});
    }
  }
}

} // namespace NXDROP_TU
} // namespace

MatchResult RuleSnapshot::match(const MatchQuery &query) const noexcept {
  NXDROP_TRACE_SCOPE_N("RuleSnapshot::match");
  if (default_result.action != MatchAction::Allow && tier1_domains.empty() && regex_rules.empty() &&
      blocked_domains.empty()) {
    return default_result;
  }

  std::array<char, kMaxDnsNameLen + 1> qbuf{};
  const std::string_view norm_qname = NXDROP_TU::normalize_qname_stack(query.qname, qbuf);
  if (norm_qname.empty()) {
    return default_result;
  }

  NXDROP_TU::BestMatch best{};

  // Legacy blocked_domains support for simple aggregate-constructed snapshots.
  for (const std::string &blocked : blocked_domains) {
    if (NXDROP_TU::domain_matches_suffix(norm_qname, blocked)) {
      best.priority = NXDROP_TU::MatchPriority::NormalBlock;
      best.result = MatchResult{.action = MatchAction::Block,
                                .list_idx = 0,
                                .file_offset = 0,
                                .flags = 0,
                                .rewrite = std::nullopt,
                                .extra_rewrites = {}};
      break;
    }
  }

  int wday = 0;
  int minute_of_day = 0;
  std::uint64_t active_list_mask = ~std::uint64_t{0};
  if (has_scoped_lists) {
    if (has_scheduled_lists) {
      const std::time_t now_t =
          query.now_epoch_secs.has_value() ? static_cast<std::time_t>(*query.now_epoch_secs) : ::time(nullptr);
      std::tm local_tm{};
      ::localtime_r(&now_t, &local_tm);
      wday = local_tm.tm_wday;
      minute_of_day = (local_tm.tm_hour * 60) + local_tm.tm_min;
    }
    active_list_mask = 0;
    const std::size_t n = std::min<std::size_t>(64U, list_scopes.size());
    for (std::size_t i = 0; i < n; ++i) {
      if (list_scopes[i].matches(query.client, wday, minute_of_day)) {
        active_list_mask |= (std::uint64_t{1} << i);
      }
    }
    if (list_scopes.size() < 64U) {
      active_list_mask |= (~std::uint64_t{0}) << list_scopes.size();
    }
  }

  NXDROP_TU::match_tier1(*this, query, norm_qname, active_list_mask, wday, minute_of_day, best);
  const bool need_tier2 = (static_cast<std::uint8_t>(best.priority) < tier2_max_priority) ||
                          (has_tier2_rewrites && best.priority != NXDROP_TU::MatchPriority::ImportantAllow);
  if (need_tier2) {
    const ShortcutIndex &idx =
        (best.priority >= NXDROP_TU::MatchPriority::NormalBlock) ? tier2_override_shortcuts : tier2_shortcuts;
    NXDROP_TU::match_tier2(*this, idx, tier2_max_priority, has_tier2_rewrites, query, norm_qname, active_list_mask,
                           wday, minute_of_day, best);
  }
  const bool need_tier3 = (static_cast<std::uint8_t>(best.priority) < tier3_max_priority) ||
                          (has_tier3_rewrites && best.priority != NXDROP_TU::MatchPriority::ImportantAllow);
  if (need_tier3) {
    const bool overrides_only = (best.priority >= NXDROP_TU::MatchPriority::NormalBlock);
    const auto &indices = overrides_only ? tier3_override_indices : tier3_fallback_indices;
    const Pcre2Pattern *prefilter = overrides_only ? &tier3_override_prefilter : &tier3_all_prefilter;
    NXDROP_TU::match_tier3(*this, indices, prefilter, tier3_max_priority, has_tier3_rewrites, query, norm_qname,
                           active_list_mask, wday, minute_of_day, best);
  }

  if (auto rw_res = NXDROP_TU::finalize_rewrites(best); rw_res.has_value()) {
    return std::move(*rw_res);
  }
  return (best.priority == NXDROP_TU::MatchPriority::None) ? default_result : best.result;
}

void RuleCompiler::set_list_scope(std::uint16_t list_idx, ListScope scope) {
  if (list_idx >= list_scopes_.size()) {
    list_scopes_.resize(static_cast<std::size_t>(list_idx) + 1U);
  }
  list_scopes_[list_idx] = std::move(scope);
}

void RuleCompiler::add_rule_view(const RuleView &rule) {
  std::uint32_t mod_idx = kNoModifierIdx;
  if (rule.modifiers != nullptr && !rule.modifiers->empty()) {
    mod_idx = static_cast<std::uint32_t>(modifiers_.size());
    modifiers_.push_back(*rule.modifiers);
  }
  const std::string_view pat = arena_.copy_string(rule.pattern);
  const std::string_view canon =
      rule.canonical_key.empty() ? std::string_view{} : arena_.copy_string(rule.canonical_key);
  rules_.push_back(CompactRule{
      .pattern = pat,
      .canonical_key = canon,
      .file_offset = rule.file_offset,
      .modifier_idx = mod_idx,
      .list_idx = rule.list_idx,
      .flags = rule.flags,
      .kind = rule.kind,
  });
}

void RuleCompiler::add_rule(const ParsedRule &rule) {
  add_rule_view(RuleView{
      .kind = rule.kind,
      .list_idx = rule.list_idx,
      .file_offset = rule.file_offset,
      .flags = rule.flags,
      .pattern = rule.pattern,
      .canonical_key = rule.canonical_key,
      .modifiers = rule.modifiers.empty() ? nullptr : &rule.modifiers,
  });
}

void RuleCompiler::add_rules(const std::vector<ParsedRule> &rules) {
  rules_.reserve(rules_.size() + rules.size());
  for (const auto &r : rules) {
    add_rule(r);
  }
}

void RuleCompiler::add_list(std::string_view contents, std::uint16_t list_idx, bool whitelist) {
  NXDROP_TRACE_SCOPE_N("RuleCompiler::add_list");
  // Pre-scan newline count once so rules_ is reserved to exact upper bound with zero reallocations.
  std::size_t line_count = contents.empty() ? 0U : 1U;
  for (const char c : contents) {
    if (c == '\n') {
      ++line_count;
    }
  }
  rules_.reserve(rules_.size() + line_count);
  if (!whitelist) {
    parse_rule_list_streaming(
        contents, list_idx,
        [](void *ctx, const RuleView &rule) { static_cast<RuleCompiler *>(ctx)->add_rule_view(rule); }, this);
    return;
  }
  parse_rule_list_streaming(
      contents, list_idx,
      [](void *ctx, const RuleView &rule) {
        auto *self = static_cast<RuleCompiler *>(ctx);
        if ((rule.flags & kRuleFlagBadfilter) != 0U || (rule.flags & kRuleFlagException) != 0U) {
          self->add_rule_view(rule);
          return;
        }
        RuleView exc_rule = rule;
        exc_rule.flags = static_cast<std::uint16_t>(rule.flags | kRuleFlagException);
        std::string exc_canon;
        if (!rule.canonical_key.empty()) {
          exc_canon.reserve(rule.canonical_key.size() + 2U);
          exc_canon += "@@";
          exc_canon += rule.canonical_key;
          exc_rule.canonical_key = exc_canon;
        }
        self->add_rule_view(exc_rule);
      },
      this);
}

std::shared_ptr<const RuleSnapshot> RuleCompiler::build(std::uint64_t generation) const {
  return build_impl(generation, jit_enabled_, rules_, modifiers_, list_scopes_, nullptr);
}

std::shared_ptr<const RuleSnapshot> RuleCompiler::build_and_release(std::uint64_t generation) {
  return build_impl(generation, jit_enabled_, rules_, modifiers_, list_scopes_, this);
}

namespace {

[[nodiscard]] bool tier1_pattern_can_match_ip(RuleKind kind, std::string_view pattern) noexcept {
  if (pattern.empty()) {
    return false;
  }
  if (pattern.contains(':')) {
    return true;
  }
  const auto is_ipv4_char = [](char c) noexcept { return (c >= '0' && c <= '9') || c == '.'; };
  if (kind == RuleKind::PureDomain) {
    return std::ranges::all_of(pattern, is_ipv4_char);
  }
  return pattern.front() >= '0' && pattern.front() <= '9' && IpAddr::parse(pattern).has_value();
}

void mark_if_ip_rule(bool &has_ip_rules, RuleKind kind, std::string_view pattern) noexcept {
  if (!has_ip_rules && tier1_pattern_can_match_ip(kind, pattern)) {
    has_ip_rules = true;
  }
}

} // namespace

std::shared_ptr<const RuleSnapshot> RuleCompiler::build_impl(std::uint64_t generation, bool jit_enabled,
                                                             const std::vector<CompactRule> &rules,
                                                             const std::vector<RuleModifiers> &modifiers,
                                                             const std::vector<ListScope> &list_scopes,
                                                             RuleCompiler *release_owner) {
  NXDROP_TRACE_SCOPE_N("RuleCompiler::build");
  auto snap = std::make_shared<RuleSnapshot>();
  snap->generation = generation;
  snap->list_scopes = list_scopes;
  snap->has_scoped_lists =
      std::ranges::any_of(snap->list_scopes, [](const ListScope &s) noexcept { return !s.is_global(); });
  snap->has_scheduled_lists =
      std::ranges::any_of(snap->list_scopes, [](const ListScope &s) noexcept { return !s.schedule_windows.empty(); });

  std::unordered_set<std::string_view> badfilter_keys;
  for (const CompactRule &r : rules) {
    if ((r.flags & kRuleFlagBadfilter) != 0U && !r.canonical_key.empty()) {
      badfilter_keys.insert(r.canonical_key);
    }
  }

  std::vector<SimpleDomainIndex::EntryInput> tier1_inputs;
  tier1_inputs.reserve(rules.size());
  std::vector<NXDROP_TU::PendingShortcutRule> pending_tier2;
  std::vector<std::uint64_t> all_candidates;
  std::vector<std::uint64_t> rule_candidates;
  std::unordered_map<std::uint64_t, std::uint32_t> key_freq;
  std::vector<std::string> tier3_all_sources;
  std::vector<std::string> tier3_override_sources;
  std::uint32_t active_rules = 0;

  const auto is_filtered_out = [&badfilter_keys](const CompactRule &r,
                                                 std::array<char, kMaxDnsNameLen + 16> &canon_buf) noexcept {
    if ((r.flags & kRuleFlagBadfilter) != 0U) {
      return true;
    }
    if (badfilter_keys.empty()) {
      return false;
    }
    const std::string_view ckey = r.canonical_key.empty()
                                      ? NXDROP_TU::canonical_key_for_plain(r.kind, r.flags, r.pattern, canon_buf)
                                      : r.canonical_key;
    return badfilter_keys.contains(ckey);
  };

  const auto register_regex_rule = [&](std::uint32_t rule_idx, std::uint8_t prio, bool has_rw, bool is_override,
                                       std::string &regex_src) {
    if (!rule_candidates.empty()) {
      const auto cand_start = static_cast<std::uint32_t>(all_candidates.size());
      for (const std::uint64_t key : rule_candidates) {
        all_candidates.push_back(key);
        ++key_freq[key];
      }
      pending_tier2.push_back(NXDROP_TU::PendingShortcutRule{
          .rule_idx = rule_idx,
          .cand_start = cand_start,
          .cand_count = static_cast<std::uint32_t>(rule_candidates.size()),
          .priority = prio,
          .is_override = is_override,
      });
      snap->tier2_max_priority = std::max(snap->tier2_max_priority, prio);
      snap->has_tier2_rewrites = snap->has_tier2_rewrites || has_rw;
      return;
    }
    snap->tier3_fallback_indices.push_back(rule_idx);
    tier3_all_sources.push_back(regex_src);
    if (is_override) {
      snap->tier3_override_indices.push_back(rule_idx);
      tier3_override_sources.push_back(std::move(regex_src));
    }
    snap->tier3_max_priority = std::max(snap->tier3_max_priority, prio);
    snap->has_tier3_rewrites = snap->has_tier3_rewrites || has_rw;
  };

  std::array<char, kMaxDnsNameLen + 16> canon_buf{};
  for (const CompactRule &r : rules) {
    if (is_filtered_out(r, canon_buf)) {
      continue;
    }

    std::uint32_t mod_idx = kNoModifierIdx;
    if (r.modifier_idx != kNoModifierIdx) {
      mod_idx = static_cast<std::uint32_t>(snap->modifiers.size());
      snap->modifiers.push_back(modifiers[r.modifier_idx]);
    }

    if (r.kind == RuleKind::ExactDomain || r.kind == RuleKind::PureDomain) {
      mark_if_ip_rule(snap->has_ip_rules, r.kind, r.pattern);
      const auto t1_flags = static_cast<std::uint16_t>(
          r.flags | (r.kind == RuleKind::ExactDomain ? kTier1FlagExactOnly : std::uint16_t{0}));
      tier1_inputs.push_back(SimpleDomainIndex::EntryInput{
          .domain = r.pattern,
          .rule =
              Tier1Rule{
                  .file_offset = r.file_offset,
                  .modifier_idx = mod_idx,
                  .list_idx = r.list_idx,
                  .flags = t1_flags,
              },
      });
      ++active_rules;
      continue;
    }

    std::string regex_src;
    if (r.kind == RuleKind::Pattern) {
      regex_src = NXDROP_TU::pattern_to_regex(r.pattern);
      NXDROP_TU::extract_pattern_shortcut_candidates(r.pattern, rule_candidates);
    } else {
      regex_src = std::string(r.pattern);
      NXDROP_TU::extract_regex_shortcut_candidates(r.pattern, rule_candidates);
    }

    auto compiled = Pcre2Pattern::compile(regex_src, true, jit_enabled);
    if (!compiled.has_value()) {
      continue;
    }

    const auto rule_idx = static_cast<std::uint32_t>(snap->regex_rules.size());
    const auto prio = static_cast<std::uint8_t>(NXDROP_TU::priority_for_flags(r.flags));
    const bool has_rw = (r.flags & kRuleFlagHasRewrite) != 0U;
    const bool is_override = (prio > static_cast<std::uint8_t>(NXDROP_TU::MatchPriority::NormalBlock)) || has_rw;
    snap->regex_rules.push_back(RegexRule{
        .pattern = std::move(*compiled),
        .list_idx = r.list_idx,
        .flags = r.flags,
        .modifier_idx = mod_idx,
        .file_offset = r.file_offset,
    });
    ++active_rules;
    register_regex_rule(rule_idx, prio, has_rw, is_override, regex_src);
  }

  badfilter_keys.clear();
  badfilter_keys.rehash(0);

  std::vector<ShortcutIndex::PairInput> tier2_pairs;
  std::vector<ShortcutIndex::PairInput> tier2_override_pairs;
  NXDROP_TU::select_rarest_shortcuts(pending_tier2, all_candidates, key_freq, tier2_pairs, tier2_override_pairs);
  std::vector<NXDROP_TU::PendingShortcutRule>{}.swap(pending_tier2);
  std::vector<std::uint64_t>{}.swap(all_candidates);
  std::vector<std::uint64_t>{}.swap(rule_candidates);
  key_freq.clear();
  key_freq.rehash(0);

  if (release_owner != nullptr) {
    std::vector<CompactRule>{}.swap(release_owner->rules_);
    std::vector<RuleModifiers>{}.swap(release_owner->modifiers_);
    std::vector<ListScope>{}.swap(release_owner->list_scopes_);
  }

  snap->tier1_domains.build(std::move(tier1_inputs));
  if (release_owner != nullptr) {
    release_owner->arena_.release();
  }
  snap->tier2_shortcuts.build(std::move(tier2_pairs));
  snap->tier2_override_shortcuts.build(std::move(tier2_override_pairs));
  snap->has_ip_rules = snap->has_ip_rules || !snap->regex_rules.empty();
  snap->tier3_all_prefilter = NXDROP_TU::build_tier3_prefilter(tier3_all_sources, jit_enabled);
  snap->tier3_override_prefilter = NXDROP_TU::build_tier3_prefilter(tier3_override_sources, jit_enabled);
  snap->rule_count = active_rules;
  return snap;
}

} // namespace nxdrop
