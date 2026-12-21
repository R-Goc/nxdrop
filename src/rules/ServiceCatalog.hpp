// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace nxdrop {

struct BlockedServiceInfo {
  std::string_view id;
  std::string_view name;
  std::string_view category;
  std::span<const std::string_view> rules;
};

struct SafeSearchEngineInfo {
  std::string_view id;
  std::string_view name;
  std::string_view target;
  std::span<const std::string_view> rules;
};

struct ServiceScheduleWindow {
  std::uint8_t days_mask{0x7FU};  // bit 0 = sun, 1 = mon, ..., 6 = sat (matches tm_wday)
  std::uint16_t start_minute{0};  // 0..1439
  std::uint16_t end_minute{1440}; // 1..1440; when start_minute > end_minute, wraps overnight

  [[nodiscard]] bool is_active(int wday, int minute_of_day) const noexcept;
  bool operator==(const ServiceScheduleWindow &) const = default;
};

[[nodiscard]] std::optional<std::uint16_t> parse_schedule_time_hhmm(std::string_view text) noexcept;
[[nodiscard]] std::optional<std::uint8_t> parse_schedule_days(std::span<const std::string> days) noexcept;
[[nodiscard]] std::string format_schedule_time_hhmm(std::uint16_t minute);
[[nodiscard]] Result<ServiceScheduleWindow> parse_service_schedule_window(std::span<const std::string> days,
                                                                          std::string_view start_hhmm,
                                                                          std::string_view end_hhmm);

[[nodiscard]] std::span<const BlockedServiceInfo> blocked_service_catalog() noexcept;
[[nodiscard]] const BlockedServiceInfo *find_blocked_service(std::string_view id) noexcept;

[[nodiscard]] std::span<const SafeSearchEngineInfo> safe_search_engine_catalog() noexcept;
[[nodiscard]] const SafeSearchEngineInfo *find_safe_search_engine(std::string_view id) noexcept;

} // namespace nxdrop
