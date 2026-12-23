// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <atomic>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <dns/DnsCache.hpp>
#include <functional>
#include <memory>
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

struct MinuteBucket {
  std::int64_t bucket_epoch_minute{0};
  std::uint64_t queries{0};
  std::uint64_t blocked{0};
  std::uint64_t rewritten{0};
  std::uint64_t cache_hits{0};
  std::uint64_t latency_us_sum{0};

  constexpr bool operator==(const MinuteBucket &) const = default;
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

struct StatsMinuteSeriesSnapshot {
  std::vector<MinuteBucket> buckets;
  std::vector<RankedCount> top_queried;
  std::vector<RankedCount> top_blocked;
  std::vector<RankedCount> top_clients;
};

class StatsCollector {
public:
  static constexpr std::size_t kMaxHours = 24;
  static constexpr std::size_t kDefaultHours = 24;
  static constexpr std::size_t kMaxMinutes = 60;
  static constexpr std::size_t kDefaultTopN = 10;
  static constexpr std::size_t kDefaultMaxKeys = 2048;
  static constexpr std::size_t kMaxKeyLen = 255;
  static constexpr std::int64_t kHourMs = std::int64_t{3600} * 1000;
  static constexpr std::int64_t kMinuteMs = std::int64_t{60} * 1000;

  explicit StatsCollector(std::size_t max_keys = kDefaultMaxKeys, std::size_t shard_count = 1);

  StatsCollector(const StatsCollector &) = delete;
  StatsCollector &operator=(const StatsCollector &) = delete;
  StatsCollector(StatsCollector &&) = delete;
  StatsCollector &operator=(StatsCollector &&) = delete;
  ~StatsCollector() = default;

  void record(std::size_t worker_idx, std::int64_t timestamp_ms, std::string_view qname, std::string_view client_ip,
              MatchAction action, CacheLookupStatus cache_status, std::uint64_t latency_us);
  void record(std::int64_t timestamp_ms, std::string_view qname, std::string_view client_ip, MatchAction action,
              CacheLookupStatus cache_status, std::uint64_t latency_us);

  [[nodiscard]] StatsTimeSeriesSnapshot snapshot(std::size_t hours = kDefaultHours, std::size_t top_n = kDefaultTopN,
                                                 std::int64_t now_ms = 0) const;

  [[nodiscard]] StatsMinuteSeriesSnapshot
  snapshot_minutes(std::size_t minutes = kMaxMinutes, std::size_t top_n = kDefaultTopN, std::int64_t now_ms = 0) const;

  [[nodiscard]] std::string format_json(std::size_t hours = kDefaultHours, std::size_t top_n = kDefaultTopN,
                                        std::int64_t now_ms = 0) const;

  [[nodiscard]] std::string format_minutes_json(std::size_t minutes = kMaxMinutes, std::size_t top_n = kDefaultTopN,
                                                std::int64_t now_ms = 0) const;

  [[nodiscard]] std::string serialize_to_bytes() const;
  [[nodiscard]] Status load_from_bytes(std::string_view buf);
  [[nodiscard]] Status save_to_file(const std::string &path) const;
  [[nodiscard]] Status load_from_file(const std::string &path);

  [[nodiscard]] std::size_t max_keys() const noexcept { return max_keys_; }
  [[nodiscard]] std::size_t shard_count() const noexcept { return shard_count_; }
  [[nodiscard]] std::int64_t minute_history_since_ms() const noexcept {
    return minute_history_since_ms_.load(std::memory_order_relaxed);
  }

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

  struct alignas(64) Shard {
    mutable std::mutex mu;
    std::array<HourlyBucket, kMaxHours> buckets{};
    std::array<MinuteBucket, kMaxMinutes> minute_buckets{};
    TopMap top_queried;
    TopMap top_blocked;
    TopMap top_clients;
  };

  void increment_bounded(TopMap &map, std::string_view key) const;
  void fill_top_n(std::size_t top_n, std::vector<RankedCount> &top_queried, std::vector<RankedCount> &top_blocked,
                  std::vector<RankedCount> &top_clients) const;

  std::size_t max_keys_{kDefaultMaxKeys};
  std::size_t shard_count_{1};
  std::atomic<std::int64_t> minute_history_since_ms_{0};
  std::unique_ptr<Shard[]> shards_; // NOLINT(modernize-avoid-c-arrays)
};

} // namespace nxdrop
