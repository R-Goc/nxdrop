#include <rules/RuleParser.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <utility>

namespace nxdrop {

namespace {
namespace NXDROP_TU {

constexpr char to_lower_ascii(char c) noexcept {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c + ('a' - 'A'));
  }
  return c;
}

constexpr char to_upper_ascii(char c) noexcept {
  if (c >= 'a' && c <= 'z') {
    return static_cast<char>(c - ('a' - 'A'));
  }
  return c;
}

std::string lower_copy(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (const char c : sv) {
    out.push_back(to_lower_ascii(c));
  }
  return out;
}

std::string upper_copy(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (const char c : sv) {
    out.push_back(to_upper_ascii(c));
  }
  return out;
}

std::string_view trim_ascii(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
    sv.remove_suffix(1);
  }
  return sv;
}

bool is_domain_char(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
}

bool is_valid_domain_name(std::string_view sv) noexcept {
  if (sv.empty() || sv.size() > kMaxDnsNameLen) {
    return false;
  }
  if (sv.front() == '.') {
    return false;
  }
  bool prev_dot = false;
  for (const char c : sv) {
    if (!is_domain_char(c)) {
      return false;
    }
    if (c == '.') {
      if (prev_dot) {
        return false;
      }
      prev_dot = true;
    } else {
      prev_dot = false;
    }
  }
  return true;
}

std::string normalize_domain(std::string_view sv) {
  while (!sv.empty() && sv.back() == '.') {
    sv.remove_suffix(1);
  }
  return lower_copy(sv);
}

std::string_view normalize_domain_stack(std::string_view sv, std::array<char, kMaxDnsNameLen + 1> &buf) noexcept {
  while (!sv.empty() && sv.back() == '.') {
    sv.remove_suffix(1);
  }
  const std::size_t len = std::min(sv.size(), kMaxDnsNameLen);
  for (std::size_t i = 0; i < len; ++i) {
    buf[i] = to_lower_ascii(sv[i]);
  }
  buf[len] = '\0';
  return {buf.data(), len};
}

std::vector<std::string_view> split_quoted(std::string_view sv, char delim) {
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  char quote = '\0';
  for (std::size_t i = 0; i < sv.size(); ++i) {
    const char c = sv[i];
    if (quote != '\0') {
      if (c == quote) {
        quote = '\0';
      }
      continue;
    }
    if (c == '\'' || c == '"') {
      quote = c;
      continue;
    }
    if (c == delim) {
      parts.push_back(sv.substr(start, i - start));
      start = i + 1;
    }
  }
  parts.push_back(sv.substr(start));
  return parts;
}

std::vector<std::string_view> split_whitespace(std::string_view sv) {
  std::vector<std::string_view> tokens;
  std::size_t pos = 0;
  while (pos < sv.size()) {
    while (pos < sv.size() && (sv[pos] == ' ' || sv[pos] == '\t')) {
      ++pos;
    }
    if (pos >= sv.size()) {
      break;
    }
    const std::size_t start = pos;
    while (pos < sv.size() && sv[pos] != ' ' && sv[pos] != '\t') {
      ++pos;
    }
    tokens.push_back(sv.substr(start, pos - start));
  }
  return tokens;
}

bool parse_dnstype_modifier(std::string_view val, std::vector<DnsTypeEntry> &out) {
  const auto parts = split_quoted(val, '|');
  for (std::string_view tok : parts) {
    tok = trim_ascii(tok);
    if (tok.empty()) {
      return false;
    }
    bool negated = false;
    if (tok.front() == '~') {
      negated = true;
      tok.remove_prefix(1);
    }
    const auto qtype = parse_dns_type_name(tok);
    if (!qtype.has_value()) {
      return false;
    }
    out.push_back(DnsTypeEntry{.qtype = *qtype, .negated = negated});
  }
  return !out.empty();
}

bool parse_client_modifier(std::string_view val, std::vector<ClientMatcherEntry> &out) {
  const auto parts = split_quoted(val, '|');
  for (const std::string_view tok : parts) {
    auto entry = parse_client_spec_entry(tok);
    if (!entry.has_value()) {
      return false;
    }
    out.push_back(std::move(*entry));
  }
  return !out.empty();
}

bool parse_ctag_modifier(std::string_view val, std::vector<CtagEntry> &out) {
  const auto parts = split_quoted(val, '|');
  for (std::string_view tok : parts) {
    tok = trim_ascii(tok);
    if (tok.empty()) {
      return false;
    }
    bool negated = false;
    if (tok.front() == '~') {
      negated = true;
      tok.remove_prefix(1);
    }
    if (tok.empty()) {
      return false;
    }
    out.push_back(CtagEntry{.tag = lower_copy(tok), .negated = negated});
  }
  return !out.empty();
}

bool parse_denyallow_modifier(std::string_view val, std::vector<std::string> &out) {
  const auto parts = split_quoted(val, '|');
  for (std::string_view tok : parts) {
    tok = trim_ascii(tok);
    if (!is_valid_domain_name(tok)) {
      return false;
    }
    out.push_back(normalize_domain(tok));
  }
  return !out.empty();
}

bool is_hosts_blocking_ip(const IpAddr &ip) noexcept {
  if (ip.family == IpFamily::V4) {
    const bool is_zero = (ip.bytes[0] == 0 && ip.bytes[1] == 0 && ip.bytes[2] == 0 && ip.bytes[3] == 0);
    const bool is_loopback = (ip.bytes[0] == 127 && ip.bytes[1] == 0 && ip.bytes[2] == 0 && ip.bytes[3] == 1);
    return is_zero || is_loopback;
  }
  if (ip.family == IpFamily::V6) {
    for (std::size_t i = 0; i < 15; ++i) {
      if (ip.bytes[i] != 0) {
        return false;
      }
    }
    return ip.bytes[15] == 0 || ip.bytes[15] == 1;
  }
  return false;
}

std::optional<std::uint16_t> parse_u16_decimal(std::string_view sv) noexcept {
  if (sv.empty()) {
    return std::nullopt;
  }
  std::uint32_t val = 0;
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
  if (ec != std::errc{} || ptr != sv.data() + sv.size() || val > 65535U) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(val);
}

bool parse_single_modifier(std::string_view raw_mod, bool is_exception, std::uint16_t &flags, RuleModifiers &mods,
                           std::vector<std::string> &canonical_mods) {
  const std::string_view mod = trim_ascii(raw_mod);
  if (mod.empty()) {
    return false;
  }

  const std::size_t eq = mod.find('=');
  const std::string key = lower_copy(eq == std::string_view::npos ? mod : mod.substr(0, eq));
  const std::string_view val = (eq == std::string_view::npos) ? std::string_view{} : mod.substr(eq + 1);

  if (key == "important" && eq == std::string_view::npos) {
    flags = static_cast<std::uint16_t>(flags | kRuleFlagImportant);
    canonical_mods.emplace_back("important");
    return true;
  }
  if (key == "badfilter" && eq == std::string_view::npos) {
    flags = static_cast<std::uint16_t>(flags | kRuleFlagBadfilter);
    return true;
  }
  if (key == "dnsrewrite" && is_exception && (eq == std::string_view::npos || trim_ascii(val).empty())) {
    flags = static_cast<std::uint16_t>(flags | kRuleFlagHasRewrite);
    canonical_mods.emplace_back("dnsrewrite");
    return true;
  }
  if (eq == std::string_view::npos) {
    return false;
  }

  if (key == "dnstype") {
    if (!parse_dnstype_modifier(val, mods.dnstypes)) {
      return false;
    }
  } else if (key == "client") {
    if (!parse_client_modifier(val, mods.clients)) {
      return false;
    }
  } else if (key == "ctag") {
    if (!parse_ctag_modifier(val, mods.ctags)) {
      return false;
    }
  } else if (key == "denyallow") {
    if (!parse_denyallow_modifier(val, mods.denyallow)) {
      return false;
    }
  } else if (key == "dnsrewrite") {
    auto rw = parse_dnsrewrite_value(val);
    if (!rw.has_value()) {
      return false;
    }
    mods.dnsrewrite = std::move(*rw);
    flags = static_cast<std::uint16_t>(flags | kRuleFlagHasRewrite);
  } else {
    return false;
  }

  canonical_mods.push_back(key + "=" + lower_copy(val));
  return true;
}

bool parse_modifiers(std::string_view mod_str, bool is_exception, std::uint16_t &flags, RuleModifiers &mods,
                     std::vector<std::string> &canonical_mods) {
  const auto parts = split_quoted(mod_str, ',');
  for (const std::string_view part : parts) {
    if (!parse_single_modifier(part, is_exception, flags, mods, canonical_mods)) {
      return false;
    }
  }
  if (!mods.empty()) {
    flags = static_cast<std::uint16_t>(flags | kRuleFlagHasModifiers);
  }
  return true;
}

std::string build_canonical_key(bool is_exception, std::string_view norm_pattern,
                                std::vector<std::string> &canonical_mods) {
  std::ranges::sort(canonical_mods);
  std::string key;
  if (is_exception) {
    key += "@@";
  }
  key += norm_pattern;
  if (!canonical_mods.empty()) {
    key.push_back('$');
    for (std::size_t i = 0; i < canonical_mods.size(); ++i) {
      if (i > 0) {
        key.push_back(',');
      }
      key += canonical_mods[i];
    }
  }
  return key;
}

std::optional<std::vector<ParsedRule>> try_parse_hosts_line(std::string_view line, std::uint16_t list_idx,
                                                            std::uint64_t file_offset) {
  const std::size_t hash_pos = line.find('#');
  const std::string_view body = trim_ascii(hash_pos == std::string_view::npos ? line : line.substr(0, hash_pos));
  if (body.empty()) {
    return std::vector<ParsedRule>{};
  }
  if (body.find_first_of(" \t") == std::string_view::npos) {
    return std::nullopt;
  }

  const auto tokens = split_whitespace(body);
  if (tokens.size() < 2) {
    return std::nullopt;
  }

  const auto ip = IpAddr::parse(tokens[0]);
  if (!ip.has_value()) {
    return std::nullopt;
  }

  const bool is_block = is_hosts_blocking_ip(*ip);
  const std::uint16_t rule_flags =
      is_block ? kRuleFlagNone : static_cast<std::uint16_t>(kRuleFlagHasRewrite | kRuleFlagHasModifiers);
  RuleModifiers rewrite_mods{};
  if (!is_block) {
    const std::uint16_t rrtype = (ip->family == IpFamily::V4) ? kDnsTypeA : kDnsTypeAaaa;
    rewrite_mods.dnsrewrite = DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = rrtype, .value = ip->to_string()};
    rewrite_mods.hosts_rewrite = true;
  }

  std::vector<ParsedRule> out;
  out.reserve(tokens.size() - 1);
  for (std::size_t i = 1; i < tokens.size(); ++i) {
    if (!is_valid_domain_name(tokens[i])) {
      continue;
    }
    const std::string dom = normalize_domain(tokens[i]);
    if (dom.empty()) {
      continue;
    }
    ParsedRule rule{
        .kind = RuleKind::ExactDomain,
        .list_idx = list_idx,
        .file_offset = file_offset,
        .flags = rule_flags,
        .pattern = dom,
        .canonical_key = dom,
        .modifiers = is_block ? RuleModifiers{} : rewrite_mods,
    };
    out.push_back(std::move(rule));
  }
  return out;
}

bool split_rule_and_modifiers(std::string_view body, std::string_view &pattern_out, std::string_view &mods_out,
                              bool &is_regex_out) {
  is_regex_out = false;
  mods_out = {};

  if (!body.empty() && body.front() == '/') {
    const std::size_t last_slash = body.rfind('/');
    if (last_slash == 0 || last_slash == std::string_view::npos) {
      return false;
    }
    const std::string_view after = body.substr(last_slash + 1);
    if (!after.empty()) {
      if (after.front() != '$') {
        return false;
      }
      mods_out = after.substr(1);
    }
    pattern_out = body.substr(1, last_slash - 1);
    is_regex_out = true;
    return !pattern_out.empty();
  }

  const std::size_t dollar = body.find('$');
  if (dollar != std::string_view::npos) {
    pattern_out = body.substr(0, dollar);
    mods_out = body.substr(dollar + 1);
  } else {
    pattern_out = body;
  }
  return !pattern_out.empty();
}

} // namespace NXDROP_TU
} // namespace

std::optional<std::uint16_t> parse_dns_type_name(std::string_view name) noexcept {
  const std::string upper = NXDROP_TU::upper_copy(NXDROP_TU::trim_ascii(name));
  if (upper == "A") {
    return kDnsTypeA;
  }
  if (upper == "NS") {
    return kDnsTypeNs;
  }
  if (upper == "CNAME") {
    return kDnsTypeCname;
  }
  if (upper == "SOA") {
    return kDnsTypeSoa;
  }
  if (upper == "PTR") {
    return kDnsTypePtr;
  }
  if (upper == "MX") {
    return kDnsTypeMx;
  }
  if (upper == "TXT") {
    return kDnsTypeTxt;
  }
  if (upper == "AAAA") {
    return kDnsTypeAaaa;
  }
  if (upper == "SRV") {
    return kDnsTypeSrv;
  }
  if (upper == "SVCB") {
    return kDnsTypeSvcb;
  }
  if (upper == "HTTPS") {
    return kDnsTypeHttps;
  }
  if (upper == "ANY") {
    return std::uint16_t{255};
  }
  return std::nullopt;
}

std::optional<std::uint16_t> parse_dns_rcode_name(std::string_view name) noexcept {
  const std::string upper = NXDROP_TU::upper_copy(NXDROP_TU::trim_ascii(name));
  if (upper == "NOERROR") {
    return kDnsRcodeNoError;
  }
  if (upper == "FORMERR") {
    return kDnsRcodeFormErr;
  }
  if (upper == "SERVFAIL") {
    return kDnsRcodeServFail;
  }
  if (upper == "NXDOMAIN") {
    return kDnsRcodeNxDomain;
  }
  if (upper == "NOTIMP") {
    return kDnsRcodeNotImp;
  }
  if (upper == "REFUSED") {
    return kDnsRcodeRefused;
  }
  return std::nullopt;
}

std::optional<DnsRewriteSpec> parse_dnsrewrite_value(std::string_view value) {
  const std::string_view trimmed = NXDROP_TU::trim_ascii(value);
  if (trimmed.empty()) {
    return std::nullopt;
  }

  const std::size_t first_semi = trimmed.find(';');
  if (first_semi == std::string_view::npos) {
    if (NXDROP_TU::upper_copy(trimmed) == "NODATA") {
      return DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = 0, .value = {}};
    }
    if (const auto rcode = parse_dns_rcode_name(trimmed); rcode.has_value()) {
      return DnsRewriteSpec{.rcode = *rcode, .rrtype = 0, .value = {}};
    }
    if (const auto ip = IpAddr::parse(trimmed); ip.has_value()) {
      const std::uint16_t rrtype = (ip->family == IpFamily::V4) ? kDnsTypeA : kDnsTypeAaaa;
      return DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = rrtype, .value = ip->to_string()};
    }
    if (NXDROP_TU::is_valid_domain_name(trimmed)) {
      return DnsRewriteSpec{
          .rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = NXDROP_TU::normalize_domain(trimmed)};
    }
    return std::nullopt;
  }

  const std::size_t second_semi = trimmed.find(';', first_semi + 1);
  if (second_semi == std::string_view::npos) {
    return std::nullopt;
  }

  const std::string_view rcode_sv = NXDROP_TU::trim_ascii(trimmed.substr(0, first_semi));
  const std::string_view type_sv = NXDROP_TU::trim_ascii(trimmed.substr(first_semi + 1, second_semi - first_semi - 1));
  const std::string_view val_sv = NXDROP_TU::trim_ascii(trimmed.substr(second_semi + 1));

  const auto rcode = parse_dns_rcode_name(rcode_sv);
  if (!rcode.has_value()) {
    return std::nullopt;
  }
  if (type_sv.empty() && val_sv.empty()) {
    return DnsRewriteSpec{.rcode = *rcode, .rrtype = 0, .value = {}};
  }
  const auto rrtype = parse_dns_type_name(type_sv);
  if (!rrtype.has_value()) {
    return std::nullopt;
  }

  std::string norm_val;
  if (*rrtype == kDnsTypeA) {
    const auto ip = IpAddr::parse(val_sv);
    if (!ip.has_value() || ip->family != IpFamily::V4) {
      return std::nullopt;
    }
    norm_val = ip->to_string();
  } else if (*rrtype == kDnsTypeAaaa) {
    const auto ip = IpAddr::parse(val_sv);
    if (!ip.has_value() || ip->family != IpFamily::V6) {
      return std::nullopt;
    }
    norm_val = ip->to_string();
  } else if (*rrtype == kDnsTypeCname || *rrtype == kDnsTypePtr || *rrtype == kDnsTypeNs) {
    if (!NXDROP_TU::is_valid_domain_name(val_sv)) {
      return std::nullopt;
    }
    norm_val = NXDROP_TU::normalize_domain(val_sv);
  } else if (*rrtype == kDnsTypeMx) {
    const auto toks = NXDROP_TU::split_whitespace(val_sv);
    if (toks.size() != 2) {
      return std::nullopt;
    }
    const auto pref = NXDROP_TU::parse_u16_decimal(toks[0]);
    if (!pref.has_value()) {
      return std::nullopt;
    }
    if (toks[1] != "." && !NXDROP_TU::is_valid_domain_name(toks[1])) {
      return std::nullopt;
    }
    norm_val = std::to_string(*pref) + " " + (toks[1] == "." ? std::string(".") : NXDROP_TU::normalize_domain(toks[1]));
  } else if (*rrtype == kDnsTypeHttps || *rrtype == kDnsTypeSvcb) {
    const auto toks = NXDROP_TU::split_whitespace(val_sv);
    if (toks.size() < 2) {
      return std::nullopt;
    }
    const auto prio = NXDROP_TU::parse_u16_decimal(toks[0]);
    if (!prio.has_value()) {
      return std::nullopt;
    }
    if (toks[1] != "." && !NXDROP_TU::is_valid_domain_name(toks[1])) {
      return std::nullopt;
    }
    norm_val = std::to_string(*prio) + " " + (toks[1] == "." ? std::string(".") : NXDROP_TU::normalize_domain(toks[1]));
    for (std::size_t i = 2; i < toks.size(); ++i) {
      norm_val.push_back(' ');
      norm_val += toks[i];
    }
  } else {
    norm_val = std::string(val_sv);
  }

  return DnsRewriteSpec{.rcode = *rcode, .rrtype = *rrtype, .value = std::move(norm_val)};
}

std::vector<ParsedRule> parse_rule_line(std::string_view line, std::uint16_t list_idx, std::uint64_t file_offset) {
  const std::string_view trimmed = NXDROP_TU::trim_ascii(line);
  if (trimmed.empty() || trimmed.front() == '!' || trimmed.front() == '#' || trimmed.front() == '[') {
    return {};
  }

  if (auto hosts = NXDROP_TU::try_parse_hosts_line(trimmed, list_idx, file_offset); hosts.has_value()) {
    return std::move(*hosts);
  }

  std::string_view body = trimmed;
  std::uint16_t flags = kRuleFlagNone;
  const bool is_exception = body.starts_with("@@");
  if (is_exception) {
    flags = static_cast<std::uint16_t>(flags | kRuleFlagException);
    body.remove_prefix(2);
  }

  std::string_view pattern_sv;
  std::string_view mods_sv;
  bool is_regex = false;
  if (!NXDROP_TU::split_rule_and_modifiers(body, pattern_sv, mods_sv, is_regex)) {
    return {};
  }

  RuleModifiers mods{};
  std::vector<std::string> canonical_mods;
  if (!mods_sv.empty() && !NXDROP_TU::parse_modifiers(mods_sv, is_exception, flags, mods, canonical_mods)) {
    return {};
  }

  ParsedRule rule{
      .kind = RuleKind::Pattern,
      .list_idx = list_idx,
      .file_offset = file_offset,
      .flags = flags,
      .pattern = {},
      .canonical_key = {},
      .modifiers = std::move(mods),
  };

  if (is_regex) {
    rule.kind = RuleKind::Regex;
    rule.pattern = std::string(pattern_sv);
    rule.canonical_key = NXDROP_TU::build_canonical_key(is_exception, "/" + rule.pattern + "/", canonical_mods);
    return {std::move(rule)};
  }

  // Pure domain anchor: ||domain^
  if (pattern_sv.starts_with("||") && pattern_sv.ends_with('^') && pattern_sv.size() > 3) {
    const std::string_view inner = pattern_sv.substr(2, pattern_sv.size() - 3);
    if (NXDROP_TU::is_valid_domain_name(inner)) {
      rule.kind = RuleKind::PureDomain;
      rule.pattern = NXDROP_TU::normalize_domain(inner);
      rule.canonical_key = NXDROP_TU::build_canonical_key(is_exception, "||" + rule.pattern + "^", canonical_mods);
      return {std::move(rule)};
    }
  }

  // Plain domain line (no anchors/wildcards)
  if (NXDROP_TU::is_valid_domain_name(pattern_sv)) {
    rule.kind = RuleKind::ExactDomain;
    rule.pattern = NXDROP_TU::normalize_domain(pattern_sv);
    rule.canonical_key = NXDROP_TU::build_canonical_key(is_exception, rule.pattern, canonical_mods);
    return {std::move(rule)};
  }

  rule.kind = RuleKind::Pattern;
  rule.pattern = NXDROP_TU::lower_copy(pattern_sv);
  rule.canonical_key = NXDROP_TU::build_canonical_key(is_exception, rule.pattern, canonical_mods);
  return {std::move(rule)};
}

std::vector<ParsedRule> parse_rule_list(std::string_view contents, std::uint16_t list_idx) {
  std::vector<ParsedRule> all;
  std::size_t pos = 0;
  while (pos < contents.size()) {
    const std::uint64_t line_offset = pos;
    const std::size_t nl = contents.find('\n', pos);
    const std::size_t end = (nl == std::string_view::npos) ? contents.size() : nl;
    auto parsed = parse_rule_line(contents.substr(pos, end - pos), list_idx, line_offset);
    for (auto &r : parsed) {
      all.push_back(std::move(r));
    }
    pos = (nl == std::string_view::npos) ? contents.size() : nl + 1;
  }
  return all;
}

namespace {
namespace NXDROP_TU {

bool try_emit_hosts_line_streaming(std::string_view trimmed, std::uint16_t list_idx, std::uint64_t file_offset,
                                   void (*emit)(void *ctx, const RuleView &rule), void *ctx) {
  if (trimmed.find_first_of(" \t") == std::string_view::npos) {
    return false;
  }
  const std::size_t hash_pos = trimmed.find('#');
  const std::string_view body = trim_ascii(hash_pos == std::string_view::npos ? trimmed : trimmed.substr(0, hash_pos));
  if (body.empty()) {
    return true;
  }
  const std::size_t first_ws = body.find_first_of(" \t");
  if (first_ws == std::string_view::npos) {
    return false;
  }
  const auto ip = IpAddr::parse(body.substr(0, first_ws));
  if (!ip.has_value()) {
    return false;
  }

  const bool is_block = is_hosts_blocking_ip(*ip);
  const std::uint16_t rule_flags =
      is_block ? kRuleFlagNone : static_cast<std::uint16_t>(kRuleFlagHasRewrite | kRuleFlagHasModifiers);
  RuleModifiers rewrite_mods{};
  const RuleModifiers *mods_ptr = nullptr;
  if (!is_block) {
    const std::uint16_t rrtype = (ip->family == IpFamily::V4) ? kDnsTypeA : kDnsTypeAaaa;
    rewrite_mods.dnsrewrite = DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = rrtype, .value = ip->to_string()};
    rewrite_mods.hosts_rewrite = true;
    mods_ptr = &rewrite_mods;
  }

  std::array<char, kMaxDnsNameLen + 1> dom_buf{};
  std::size_t pos = first_ws;
  while (pos < body.size()) {
    while (pos < body.size() && (body[pos] == ' ' || body[pos] == '\t')) {
      ++pos;
    }
    if (pos >= body.size()) {
      break;
    }
    const std::size_t start = pos;
    while (pos < body.size() && body[pos] != ' ' && body[pos] != '\t') {
      ++pos;
    }
    const std::string_view tok = body.substr(start, pos - start);
    if (!is_valid_domain_name(tok)) {
      continue;
    }
    const std::string_view dom = normalize_domain_stack(tok, dom_buf);
    if (dom.empty()) {
      continue;
    }
    emit(ctx, RuleView{
                  .kind = RuleKind::ExactDomain,
                  .list_idx = list_idx,
                  .file_offset = file_offset,
                  .flags = rule_flags,
                  .pattern = dom,
                  .canonical_key = dom,
                  .modifiers = mods_ptr,
              });
  }
  return true;
}

bool try_emit_plain_domain_streaming(std::string_view pattern_sv, std::uint16_t list_idx, std::uint64_t file_offset,
                                     std::uint16_t flags, void (*emit)(void *ctx, const RuleView &rule), void *ctx) {
  std::array<char, kMaxDnsNameLen + 1> dom_buf{};
  if (pattern_sv.starts_with("||") && pattern_sv.ends_with('^') && pattern_sv.size() > 3) {
    const std::string_view inner = pattern_sv.substr(2, pattern_sv.size() - 3);
    if (is_valid_domain_name(inner)) {
      const std::string_view dom = normalize_domain_stack(inner, dom_buf);
      emit(ctx, RuleView{
                    .kind = RuleKind::PureDomain,
                    .list_idx = list_idx,
                    .file_offset = file_offset,
                    .flags = flags,
                    .pattern = dom,
                    .canonical_key = {},
                    .modifiers = nullptr,
                });
      return true;
    }
  }
  if (is_valid_domain_name(pattern_sv)) {
    const std::string_view dom = normalize_domain_stack(pattern_sv, dom_buf);
    emit(ctx, RuleView{
                  .kind = RuleKind::ExactDomain,
                  .list_idx = list_idx,
                  .file_offset = file_offset,
                  .flags = flags,
                  .pattern = dom,
                  .canonical_key = {},
                  .modifiers = nullptr,
              });
    return true;
  }
  return false;
}

} // namespace NXDROP_TU
} // namespace

void parse_rule_line_streaming(std::string_view line, std::uint16_t list_idx, std::uint64_t file_offset,
                               void (*emit)(void *ctx, const RuleView &rule), void *ctx) {
  const std::string_view trimmed = NXDROP_TU::trim_ascii(line);
  if (trimmed.empty() || trimmed.front() == '!' || trimmed.front() == '#' || trimmed.front() == '[') {
    return;
  }

  if (NXDROP_TU::try_emit_hosts_line_streaming(trimmed, list_idx, file_offset, emit, ctx)) {
    return;
  }

  std::string_view body = trimmed;
  std::uint16_t flags = kRuleFlagNone;
  const bool is_exception = body.starts_with("@@");
  if (is_exception) {
    flags = static_cast<std::uint16_t>(flags | kRuleFlagException);
    body.remove_prefix(2);
  }

  std::string_view pattern_sv;
  std::string_view mods_sv;
  bool is_regex = false;
  if (!NXDROP_TU::split_rule_and_modifiers(body, pattern_sv, mods_sv, is_regex)) {
    return;
  }

  if (!is_regex && mods_sv.empty() &&
      NXDROP_TU::try_emit_plain_domain_streaming(pattern_sv, list_idx, file_offset, flags, emit, ctx)) {
    return;
  }

  RuleModifiers mods{};
  std::vector<std::string> canonical_mods;
  if (!mods_sv.empty() && !NXDROP_TU::parse_modifiers(mods_sv, is_exception, flags, mods, canonical_mods)) {
    return;
  }
  const RuleModifiers *mods_ptr = mods.empty() ? nullptr : &mods;

  if (is_regex) {
    const std::string canon =
        NXDROP_TU::build_canonical_key(is_exception, "/" + std::string(pattern_sv) + "/", canonical_mods);
    emit(ctx, RuleView{
                  .kind = RuleKind::Regex,
                  .list_idx = list_idx,
                  .file_offset = file_offset,
                  .flags = flags,
                  .pattern = pattern_sv,
                  .canonical_key = canon,
                  .modifiers = mods_ptr,
              });
    return;
  }

  if (pattern_sv.starts_with("||") && pattern_sv.ends_with('^') && pattern_sv.size() > 3) {
    const std::string_view inner = pattern_sv.substr(2, pattern_sv.size() - 3);
    if (NXDROP_TU::is_valid_domain_name(inner)) {
      const std::string dom = NXDROP_TU::normalize_domain(inner);
      const std::string canon = NXDROP_TU::build_canonical_key(is_exception, "||" + dom + "^", canonical_mods);
      emit(ctx, RuleView{
                    .kind = RuleKind::PureDomain,
                    .list_idx = list_idx,
                    .file_offset = file_offset,
                    .flags = flags,
                    .pattern = dom,
                    .canonical_key = canon,
                    .modifiers = mods_ptr,
                });
      return;
    }
  }

  if (NXDROP_TU::is_valid_domain_name(pattern_sv)) {
    const std::string dom = NXDROP_TU::normalize_domain(pattern_sv);
    const std::string canon = NXDROP_TU::build_canonical_key(is_exception, dom, canonical_mods);
    emit(ctx, RuleView{
                  .kind = RuleKind::ExactDomain,
                  .list_idx = list_idx,
                  .file_offset = file_offset,
                  .flags = flags,
                  .pattern = dom,
                  .canonical_key = canon,
                  .modifiers = mods_ptr,
              });
    return;
  }

  const std::string lower_pat = NXDROP_TU::lower_copy(pattern_sv);
  const std::string canon = NXDROP_TU::build_canonical_key(is_exception, lower_pat, canonical_mods);
  emit(ctx, RuleView{
                .kind = RuleKind::Pattern,
                .list_idx = list_idx,
                .file_offset = file_offset,
                .flags = flags,
                .pattern = lower_pat,
                .canonical_key = canon,
                .modifiers = mods_ptr,
            });
}

void parse_rule_list_streaming(std::string_view contents, std::uint16_t list_idx,
                               void (*emit)(void *ctx, const RuleView &rule), void *ctx) {
  std::size_t pos = 0;
  while (pos < contents.size()) {
    const std::uint64_t line_offset = pos;
    const std::size_t nl = contents.find('\n', pos);
    const std::size_t end = (nl == std::string_view::npos) ? contents.size() : nl;
    parse_rule_line_streaming(contents.substr(pos, end - pos), list_idx, line_offset, emit, ctx);
    pos = (nl == std::string_view::npos) ? contents.size() : nl + 1;
  }
}

} // namespace nxdrop
