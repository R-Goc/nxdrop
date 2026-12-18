#pragma once

#include <span>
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

[[nodiscard]] std::span<const BlockedServiceInfo> blocked_service_catalog() noexcept;
[[nodiscard]] const BlockedServiceInfo *find_blocked_service(std::string_view id) noexcept;

[[nodiscard]] std::span<const SafeSearchEngineInfo> safe_search_engine_catalog() noexcept;
[[nodiscard]] const SafeSearchEngineInfo *find_safe_search_engine(std::string_view id) noexcept;

} // namespace nxdrop
