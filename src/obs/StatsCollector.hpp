#pragma once

#include <array>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <dns/DnsCache.hpp>
#include <functional>
#include <mutex>
#include <rules/RuleEngine.hpp>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nxdrop {

struct HourlyBucket {
  std::int64_t bucket_epoch_hour{0};
  std::uint64_t queries{0};
  std::uint64_t blocked{0};
  std::uint64_t rewritten{0};
  std::uint64_t cache_hits{0};
  std::uint64_t latency_us_sum{0};

  constexpr bool operator==(const HourlyBucket &) const = default;
};

struct RankedCount {
  std::string key;
  std::uint64_t count{0};

  constexpr bool operator==(const RankedCount &) const = default;
};

struct StatsTimeSeriesSnapshot {
  std::vector<HourlyBucket> buckets;
  std::vector<RankedCount> top_queried;
  std::vector<RankedCount> top_blocked;
  std::vector<RankedCount> top_clients;
};

class StatsCollector {
public:
  static constexpr std::size_t kMaxHours = 24;
  static constexpr std::size_t kDefaultHours = 24;
  static constexpr std::size_t kDefaultTopN = 10;
  static constexpr std::size_t kDefaultMaxKeys = 2048;
  static constexpr std::size_t kMaxKeyLen = 255;
  static constexpr std::int64_t kHourMs = std::int64_t{3600} * 1000;

  explicit StatsCollector(std::size_t max_keys = kDefaultMaxKeys);

  StatsCollector(const StatsCollector &) = delete;
  StatsCollector &operator=(const StatsCollector &) = delete;
  StatsCollector(StatsCollector &&) = delete;
  StatsCollector &operator=(StatsCollector &&) = delete;
  ~StatsCollector() = default;

  void record(std::int64_t timestamp_ms, std::string_view qname, std::string_view client_ip, MatchAction action,
              CacheLookupStatus cache_status, std::uint64_t latency_us);

  [[nodiscard]] StatsTimeSeriesSnapshot snapshot(std::size_t hours = kDefaultHours, std::size_t top_n = kDefaultTopN,
                                                 std::int64_t now_ms = 0) const;

  [[nodiscard]] std::string format_json(std::size_t hours = kDefaultHours, std::size_t top_n = kDefaultTopN,
                                        std::int64_t now_ms = 0) const;

  [[nodiscard]] Status save_to_file(const std::string &path) const;
  [[nodiscard]] Status load_from_file(const std::string &path);

  [[nodiscard]] std::size_t max_keys() const noexcept { return max_keys_; }

private:
  struct TransparentStringHash {
    using is_transparent = void;

    [[nodiscard]] std::size_t operator()(std::string_view sv) const noexcept {
      return std::hash<std::string_view>{}(sv);
    }
    [[nodiscard]] std::size_t operator()(const std::string &s) const noexcept {
      return std::hash<std::string_view>{}(s);
    }
  };

  using TopMap = std::unordered_map<std::string, std::uint64_t, TransparentStringHash, std::equal_to<>>;

  void increment_bounded(TopMap &map, std::string_view key) const;

  std::size_t max_keys_{kDefaultMaxKeys};
  mutable std::mutex mu_;
  std::array<HourlyBucket, kMaxHours> buckets_{};
  TopMap top_queried_;
  TopMap top_blocked_;
  TopMap top_clients_;
};

} // namespace nxdrop
