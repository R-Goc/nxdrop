// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <dns/DnsMessage.hpp>
#include <optional>
#include <rules/ClientMatcher.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace nxdrop {

enum class RuleKind : std::uint8_t {
  ExactDomain = 0,
  PureDomain,
  Pattern,
  Regex,
};

inline constexpr std::uint16_t kRuleFlagNone = 0U;
inline constexpr std::uint16_t kRuleFlagException = 1U << 0U;
inline constexpr std::uint16_t kRuleFlagImportant = 1U << 1U;
inline constexpr std::uint16_t kRuleFlagBadfilter = 1U << 2U;
inline constexpr std::uint16_t kRuleFlagHasRewrite = 1U << 3U;
inline constexpr std::uint16_t kRuleFlagHasModifiers = 1U << 4U;

struct DnsTypeEntry {
  std::uint16_t qtype{0};
  bool negated{false};

  constexpr bool operator==(const DnsTypeEntry &) const = default;
};

struct CtagEntry {
  std::string tag;
  bool negated{false};

  bool operator==(const CtagEntry &) const = default;
};

struct RuleModifiers {
  std::vector<DnsTypeEntry> dnstypes;
  std::vector<ClientMatcherEntry> clients;
  std::vector<CtagEntry> ctags;
  std::vector<std::string> denyallow;
  std::optional<DnsRewriteSpec> dnsrewrite;
  bool hosts_rewrite{false};

  [[nodiscard]] bool empty() const noexcept {
    return dnstypes.empty() && clients.empty() && ctags.empty() && denyallow.empty() && !dnsrewrite.has_value();
  }
};

struct ParsedRule {
  RuleKind kind{RuleKind::ExactDomain};
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};
  std::uint16_t flags{kRuleFlagNone};
  std::string pattern;
  std::string canonical_key;
  RuleModifiers modifiers;
};

struct RuleView {
  RuleKind kind{RuleKind::ExactDomain};
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};
  std::uint16_t flags{kRuleFlagNone};
  std::string_view pattern;
  std::string_view canonical_key;
  const RuleModifiers *modifiers{nullptr};
};

[[nodiscard]] std::optional<std::uint16_t> parse_dns_type_name(std::string_view name) noexcept;
[[nodiscard]] std::optional<std::uint16_t> parse_dns_rcode_name(std::string_view name) noexcept;
[[nodiscard]] std::optional<DnsRewriteSpec> parse_dnsrewrite_value(std::string_view value);

[[nodiscard]] std::vector<ParsedRule> parse_rule_line(std::string_view line, std::uint16_t list_idx = 0,
                                                      std::uint64_t file_offset = 0);

[[nodiscard]] std::vector<ParsedRule> parse_rule_list(std::string_view contents, std::uint16_t list_idx = 0);

void parse_rule_line_streaming(std::string_view line, std::uint16_t list_idx, std::uint64_t file_offset,
                               void (*emit)(void *ctx, const RuleView &rule), void *ctx);

void parse_rule_list_streaming(std::string_view contents, std::uint16_t list_idx,
                               void (*emit)(void *ctx, const RuleView &rule), void *ctx);

} // namespace nxdrop
