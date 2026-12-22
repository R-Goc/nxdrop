// SPDX-License-Identifier: BSD-3-Clause

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <dns/DnsMessage.hpp>
#include <optional>
#include <rules/BinaryFuseFilter.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleEngine.hpp>
#include <rules/RuleParser.hpp>
#include <rules/ServiceCatalog.hpp>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace {

[[noreturn]] void fail_invariant(const char *name, const char *detail) noexcept {
  (void)std::fprintf(stderr, "FORMAL VERIFICATION INVARIANT VIOLATION [%s]: %s\n", name, detail);
  std::abort();
}

char lower_ascii(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; }

std::string normalize_qname(std::string_view qname) {
  while (!qname.empty() && qname.back() == '.') {
    qname.remove_suffix(1);
  }
  const std::size_t len = std::min(qname.size(), nxdrop::kMaxDnsNameLen);
  std::string out(len, '\0');
  for (std::size_t i = 0; i < len; ++i) {
    out[i] = lower_ascii(qname[i]);
  }
  return out;
}

bool suffix_matches(std::string_view qname, std::string_view domain) noexcept {
  if (qname == domain) {
    return true;
  }
  return qname.size() > domain.size() && qname.ends_with(domain) && qname[qname.size() - domain.size() - 1] == '.';
}

std::string ref_pattern_to_regex(std::string_view pattern) {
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
      out.push_back(lower_ascii(c));
    }
  };

  std::string rx;
  rx.reserve(pattern.size() * 2U + 16U);
  rx += prefix;

  const std::size_t first_star = pattern.find('*', i);
  if (first_star == std::string_view::npos) {
    for (; i < pattern.size(); ++i) {
      append_escaped(rx, pattern[i], i + 1U == pattern.size());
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
      append_escaped(seg, pattern[i], i + 1U == pattern.size());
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

std::string ref_canonical_key(const nxdrop::ParsedRule &r) {
  if (!r.canonical_key.empty()) {
    return r.canonical_key;
  }
  std::string out;
  if ((r.flags & nxdrop::kRuleFlagException) != 0U) {
    out += "@@";
  }
  if (r.kind == nxdrop::RuleKind::PureDomain) {
    out += "||";
    out += r.pattern;
    out += "^";
  } else {
    out += r.pattern;
  }
  return out;
}

bool ref_dnstype_matches(const std::vector<nxdrop::DnsTypeEntry> &entries, std::uint16_t qtype) noexcept {
  if (entries.empty()) {
    return true;
  }
  bool has_pos = false;
  bool hit_pos = false;
  for (const auto &e : entries) {
    const bool hit = (qtype != 0U) && (e.qtype == qtype);
    if (e.negated) {
      if (hit) {
        return false;
      }
    } else {
      has_pos = true;
      if (hit) {
        hit_pos = true;
      }
    }
  }
  return !has_pos || hit_pos;
}

bool ref_ctag_matches(const std::vector<nxdrop::CtagEntry> &entries, const nxdrop::ClientContext *client) noexcept {
  if (entries.empty()) {
    return true;
  }
  bool has_pos = false;
  bool hit_pos = false;
  for (const auto &e : entries) {
    const bool hit = (client != nullptr) && client->has_tag(e.tag);
    if (e.negated) {
      if (hit) {
        return false;
      }
    } else {
      has_pos = true;
      if (hit) {
        hit_pos = true;
      }
    }
  }
  return !has_pos || hit_pos;
}

bool ref_modifiers_match(const nxdrop::RuleModifiers &m, const nxdrop::MatchQuery &q,
                         std::string_view norm_qname) noexcept {
  if (m.hosts_rewrite && m.dnsrewrite.has_value() && q.qtype != 0U && q.qtype != m.dnsrewrite->rrtype) {
    return false;
  }
  if (!ref_dnstype_matches(m.dnstypes, q.qtype)) {
    return false;
  }
  if (!nxdrop::matches_client_spec(m.clients, q.client)) {
    return false;
  }
  if (!ref_ctag_matches(m.ctags, q.client)) {
    return false;
  }
  for (const std::string &allowed : m.denyallow) {
    if (suffix_matches(norm_qname, allowed)) {
      return false;
    }
  }
  return true;
}

struct OracleResult {
  nxdrop::MatchAction action{nxdrop::MatchAction::Allow};
  std::vector<nxdrop::DnsRewriteSpec> rewrites;
  bool hit_raw_regex_limit{false};
};

// Naive O(N) linear reference evaluator that bypasses SimpleDomainIndex, BinaryFuseFilter,
// ShortcutIndex, Tier-3 combined prefilters, and the 64-bit ListScope bitmask (and PCRE2 JIT when enable_jit=false).
OracleResult evaluate_reference(const std::vector<nxdrop::ParsedRule> &rules,
                                const std::vector<nxdrop::ListScope> &scopes, const nxdrop::MatchQuery &query,
                                bool enable_jit = false) {
  const std::string norm_qname = normalize_qname(query.qname);
  if (norm_qname.empty()) {
    return {};
  }

  const std::time_t now_t =
      query.now_epoch_secs.has_value() ? static_cast<std::time_t>(*query.now_epoch_secs) : ::time(nullptr);
  std::tm local_tm{};
  ::localtime_r(&now_t, &local_tm);
  const int wday = local_tm.tm_wday;
  const int minute_of_day = (local_tm.tm_hour * 60) + local_tm.tm_min;

  std::unordered_set<std::string> badfilter_keys;
  for (const auto &r : rules) {
    if ((r.flags & nxdrop::kRuleFlagBadfilter) != 0U && !r.canonical_key.empty()) {
      badfilter_keys.insert(r.canonical_key);
    }
  }

  bool hit_raw_regex_limit = false;
  int best_prio = 0; // 0=None, 1=NormalBlock, 2=NormalAllow, 3=ImportantBlock, 4=ImportantAllow
  struct RefRewrite {
    bool important{false};
    nxdrop::DnsRewriteSpec spec;
  };
  struct RefCancel {
    bool important{false};
    std::optional<nxdrop::DnsRewriteSpec> spec;
  };
  std::vector<RefRewrite> rw_cands;
  std::vector<RefCancel> rw_cancels;

  for (const auto &r : rules) {
    if ((r.flags & nxdrop::kRuleFlagBadfilter) != 0U) {
      continue;
    }
    if (!badfilter_keys.empty() && badfilter_keys.contains(ref_canonical_key(r))) {
      continue;
    }
    if (r.list_idx < scopes.size() && !scopes[r.list_idx].matches(query.client, wday, minute_of_day)) {
      continue;
    }

    bool name_matched = false;
    if (r.kind == nxdrop::RuleKind::ExactDomain) {
      name_matched = (norm_qname == r.pattern);
    } else if (r.kind == nxdrop::RuleKind::PureDomain) {
      name_matched = suffix_matches(norm_qname, r.pattern);
    } else {
      const std::string rx = (r.kind == nxdrop::RuleKind::Pattern) ? ref_pattern_to_regex(r.pattern) : r.pattern;
      auto compiled = nxdrop::Pcre2Pattern::compile(rx, true, enable_jit);
      if (!compiled.has_value()) {
        continue;
      }
      const nxdrop::Pcre2MatchOutcome outcome = compiled->match_outcome(norm_qname);
      if (outcome == nxdrop::Pcre2MatchOutcome::LimitOrError && r.kind == nxdrop::RuleKind::Regex &&
          (r.modifiers.empty() || ref_modifiers_match(r.modifiers, query, norm_qname))) {
        hit_raw_regex_limit = true;
      }
      name_matched = (outcome == nxdrop::Pcre2MatchOutcome::Matched);
    }
    if (!name_matched) {
      continue;
    }
    if (!r.modifiers.empty() && !ref_modifiers_match(r.modifiers, query, norm_qname)) {
      continue;
    }

    const bool is_exc = (r.flags & nxdrop::kRuleFlagException) != 0U;
    const bool is_imp = (r.flags & nxdrop::kRuleFlagImportant) != 0U;
    if ((r.flags & nxdrop::kRuleFlagHasRewrite) != 0U) {
      if (is_exc) {
        rw_cancels.push_back(RefCancel{.important = is_imp, .spec = r.modifiers.dnsrewrite});
      } else if (r.modifiers.dnsrewrite.has_value()) {
        rw_cands.push_back(RefRewrite{.important = is_imp, .spec = *r.modifiers.dnsrewrite});
      }
      continue;
    }
    const int prio = is_imp ? (is_exc ? 4 : 3) : (is_exc ? 2 : 1);
    best_prio = std::max(best_prio, prio);
  }

  if (!rw_cands.empty() && best_prio != 4) {
    std::vector<RefRewrite> surviving;
    bool has_imp_surviving = false;
    for (const auto &c : rw_cands) {
      if (!c.important && (best_prio == 2 || best_prio == 3)) {
        continue;
      }
      bool cancelled = false;
      for (const auto &cancel : rw_cancels) {
        if (c.important && !cancel.important) {
          continue;
        }
        if (!cancel.spec.has_value() || *cancel.spec == c.spec) {
          cancelled = true;
          break;
        }
      }
      if (!cancelled) {
        has_imp_surviving = has_imp_surviving || c.important;
        surviving.push_back(c);
      }
    }
    if (!surviving.empty()) {
      OracleResult out{
          .action = nxdrop::MatchAction::Rewrite,
          .rewrites = {},
          .hit_raw_regex_limit = hit_raw_regex_limit,
      };
      for (const auto &c : surviving) {
        if (has_imp_surviving && !c.important) {
          continue;
        }
        if (std::ranges::find(out.rewrites, c.spec) == out.rewrites.end()) {
          out.rewrites.push_back(c.spec);
        }
      }
      return out;
    }
  }

  OracleResult out{};
  out.action = (best_prio == 1 || best_prio == 3) ? nxdrop::MatchAction::Block : nxdrop::MatchAction::Allow;
  out.hit_raw_regex_limit = hit_raw_regex_limit;
  return out;
}

bool rewrite_sets_equal(const nxdrop::MatchResult &actual, const OracleResult &oracle) {
  std::vector<nxdrop::DnsRewriteSpec> actual_specs;
  if (actual.rewrite.has_value()) {
    actual_specs.push_back(*actual.rewrite);
  }
  actual_specs.insert(actual_specs.end(), actual.extra_rewrites.begin(), actual.extra_rewrites.end());
  if (actual_specs.size() != oracle.rewrites.size()) {
    return false;
  }
  for (const auto &spec : oracle.rewrites) {
    if (std::ranges::find(actual_specs, spec) == actual_specs.end()) {
      return false;
    }
  }
  return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  if (size == 0) {
    return 0;
  }

  const std::string_view input(reinterpret_cast<const char *>(data), size);

  // Split input into a rule list portion and a query/client portion on the first '\0' byte if present.
  const std::size_t nul = input.find('\0');
  const std::string_view list_text = (nul == std::string_view::npos) ? input : input.substr(0, nul);
  const std::string_view query_text = (nul == std::string_view::npos || nul + 1 >= input.size())
                                          ? std::string_view("ads.example.com")
                                          : input.substr(nul + 1, 255);

  // 1. Fuzz IP/CIDR and OpenWrt /tmp/dhcp.leases parsing.
  (void)nxdrop::IpAddr::parse(query_text);
  (void)nxdrop::CidrPrefix::parse(query_text);
  nxdrop::ClientRegistry registry;
  registry.load_dhcp_leases(list_text);
  nxdrop::ClientDefinition static_client{};
  static_client.name = "fuzz-client";
  static_client.ips = {*nxdrop::IpAddr::parse("192.168.1.10")};
  static_client.tags = ((data[0] & 1U) != 0U) ? std::vector<std::string>{"kids"} : std::vector<std::string>{"adult"};
  registry.add_client(std::move(static_client));
  static const nxdrop::IpAddr kClientIp = *nxdrop::IpAddr::parse("192.168.1.10");
  const nxdrop::ClientContext client = registry.resolve(kClientIp);

  // 2. Parse rules across global (list 0), scoped (list 1, list 2), and >=64 fallback (list 65).
  constexpr std::array<std::uint16_t, 4> kListIds{0, 1, 2, 65};
  std::vector<nxdrop::ParsedRule> all_parsed;
  nxdrop::RuleCompiler compiler;

  std::vector<nxdrop::ListScope> scopes(66);
  scopes[1].tags = {"kids"};
  scopes[2].tags = {"adult"};
  static const std::array<std::string, 1> kWeekdays{"weekdays"};
  if (auto win = nxdrop::parse_service_schedule_window(kWeekdays, "08:00", "20:00"); win.has_value()) {
    scopes[65].schedule_windows.push_back(*win);
  }
  compiler.set_list_scope(1, scopes[1]);
  compiler.set_list_scope(2, scopes[2]);
  compiler.set_list_scope(65, scopes[65]);

  // Distribute parsed lines across the 4 lists deterministically so ListScope bitmask & >=64 fallback are exercised.
  std::size_t line_start = 0;
  std::size_t line_idx = 0;
  while (line_start < list_text.size() && line_idx < 256U) {
    const std::size_t nl = list_text.find('\n', line_start);
    const std::size_t line_end = (nl == std::string_view::npos) ? list_text.size() : nl;
    const std::string_view line = list_text.substr(line_start, line_end - line_start);
    const std::uint16_t list_id = kListIds[line_idx % kListIds.size()];
    auto parsed = nxdrop::parse_rule_line(line, list_id, static_cast<std::uint64_t>(line_start));
    for (auto &rule : parsed) {
      compiler.add_rule(rule);
      all_parsed.push_back(std::move(rule));
    }
    if (nl == std::string_view::npos) {
      break;
    }
    line_start = nl + 1U;
    ++line_idx;
  }

  const auto snapshot = compiler.build(1);
  if (snapshot == nullptr) {
    fail_invariant("snapshot_nonnull", "RuleCompiler::build returned nullptr");
  }

  // Deterministic timestamp toggled between inside/outside the list-65 schedule window.
  const std::int64_t now_epoch = ((data[0] & 2U) != 0U) ? 1700050000 : 1700100000;
  const nxdrop::MatchQuery q{
      .qname = query_text,
      .qtype = static_cast<std::uint16_t>((data[0] % 32U) + 1U),
      .client = &client,
      .now_epoch_secs = now_epoch,
  };
  const nxdrop::MatchResult res = snapshot->match(q);
  if (res.action == nxdrop::MatchAction::Rewrite && !res.rewrite.has_value()) {
    fail_invariant("rewrite_payload", "MatchAction::Rewrite returned without DnsRewriteSpec");
  }

  // Differential oracle check: 3-tier RuleSnapshot must match naive linear evaluation on action and rewrite set.
  const OracleResult oracle = evaluate_reference(all_parsed, scopes, q, false);
  const bool action_mismatch = (res.action != oracle.action);
  const bool rewrite_mismatch = (res.action == nxdrop::MatchAction::Rewrite && !rewrite_sets_equal(res, oracle));
  if (action_mismatch || rewrite_mismatch) {
    const OracleResult oracle_jit = evaluate_reference(all_parsed, scopes, q, true);
    const bool explained_by_raw_regex_limit =
        (oracle.hit_raw_regex_limit || oracle_jit.hit_raw_regex_limit) && (res.action == oracle_jit.action) &&
        (res.action != nxdrop::MatchAction::Rewrite || rewrite_sets_equal(res, oracle_jit));
    if (!explained_by_raw_regex_limit) {
      if (action_mismatch) {
        fail_invariant("differential_action", "RuleSnapshot::match action diverged from linear reference oracle");
      }
      fail_invariant("differential_rewrites", "RuleSnapshot::match rewrite set diverged from linear reference oracle");
    }
  }

  // Soundness check for RuleSnapshot::has_ip_rules fast path used by DnsServer::find_blocked_answer_ip.
  if (!snapshot->has_ip_rules) {
    const std::string norm_q = normalize_qname(query_text);
    if (res.action == nxdrop::MatchAction::Block && nxdrop::IpAddr::parse(norm_q).has_value()) {
      fail_invariant("has_ip_rules_soundness", "has_ip_rules=false but snapshot blocked an IP literal query");
    }
    constexpr std::array<std::string_view, 3> kIpProbes{"93.184.216.34", "2001:db8::1", "::ffff:93.184.216.34"};
    for (const std::string_view ip_probe : kIpProbes) {
      nxdrop::MatchQuery ip_q = q;
      ip_q.qname = ip_probe;
      if (snapshot->match(ip_q).action == nxdrop::MatchAction::Block) {
        fail_invariant("has_ip_rules_soundness", "has_ip_rules=false but snapshot blocked a probed answer IP");
      }
    }
  }

  // 3. Fuzz BinaryFuse8 zero-false-negative invariant on keys derived from input bytes.
  if (size >= 16) {
    std::vector<std::uint64_t> keys;
    const std::size_t count = std::min<std::size_t>(size / 8, 256);
    keys.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
      std::uint64_t k = 0;
      for (std::size_t b = 0; b < 8; ++b) {
        k = (k << 8U) | static_cast<std::uint64_t>(data[(i * 8) + b]);
      }
      keys.push_back(k);
    }
    nxdrop::BinaryFuse8 bf;
    if (bf.build(keys)) {
      for (const std::uint64_t k : keys) {
        if (!bf.contains(k)) {
          fail_invariant("binary_fuse_fn", "BinaryFuse8 returned false negative for inserted key");
        }
      }
    }
  }

  return 0;
}
