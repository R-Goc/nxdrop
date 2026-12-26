// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nxdrop {

struct SemVer {
  std::uint64_t major{0};
  std::uint64_t minor{0};
  std::uint64_t patch{0};
  std::vector<std::string> prerelease;

  bool operator==(const SemVer &) const = default;
  std::strong_ordering operator<=>(const SemVer &other) const noexcept;
};

[[nodiscard]] std::strong_ordering compare_semver(const SemVer &a, const SemVer &b) noexcept;
[[nodiscard]] std::optional<SemVer> parse_semver(std::string_view text);
[[nodiscard]] std::string format_semver(const SemVer &v);

} // namespace nxdrop
