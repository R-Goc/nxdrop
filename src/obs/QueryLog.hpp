// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <atomic>
#include <common/Result.hpp>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <dns/DnsCache.hpp>
#include <functional>
#include <memory>
#include <mutex>
#include <rules/RuleEngine.hpp>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace nxdrop {

class RuleAnnotator;

struct QueryLogEntry {
  std::int64_t timestamp_ms{0};
  std::string client_ip;
  std::string qname;
  std::uint16_t qtype{0};
  MatchAction action{MatchAction::Allow};
  CacheLookupStatus cache_status{CacheLookupStatus::Miss};
  std::uint64_t latency_us{0};
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};
  std::string rule_text;
  bool has_rule_loc{false};
};

struct QueryLogRecordView {
  std::int64_t timestamp_ms{0};
  std::string_view client_ip;
  std::string_view qname;
  std::uint16_t qtype{0};
  MatchAction action{MatchAction::Allow};
  CacheLookupStatus cache_status{CacheLookupStatus::Miss};
  std::uint64_t latency_us{0};
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};
  std::string_view rule_text;
  bool has_rule_loc{false};
};

struct QueryLogFlushOptions {
  std::string path;
  bool compress{true};
  std::uint64_t max_bytes{0};
  std::uint32_t retention_days{30};
  RuleAnnotator *annotator{nullptr};
};

struct QueryLogSearchFilter {
  std::string qname_substr{}; // NOLINT(readability-redundant-member-init)
  std::string client_ip{};    // NOLINT(readability-redundant-member-init)
  std::string action{};       // NOLINT(readability-redundant-member-init)
  std::string cache_status{}; // NOLINT(readability-redundant-member-init)
  std::int64_t since_ms{0};
  std::int64_t until_ms{0};
  std::size_t limit{100};
  std::size_t offset{0};
  std::string any_substr{}; // NOLINT(readability-redundant-member-init)
};

struct QueryLogSearchResult {
  std::vector<QueryLogEntry> entries;
  std::size_t total_matched{0};
  bool has_more{false};
  bool searched_disk{false};
};

[[nodiscard]] constexpr std::string_view match_action_name(MatchAction action) noexcept {
  switch (action) {
  case MatchAction::Allow:
    return "allow";
  case MatchAction::Block:
    return "block";
  case MatchAction::Rewrite:
    return "rewrite";
  }
  return "allow";
}

[[nodiscard]] constexpr std::string_view cache_status_name(CacheLookupStatus status) noexcept {
  switch (status) {
  case CacheLookupStatus::Miss:
    return "miss";
  case CacheLookupStatus::Hit:
    return "hit";
  case CacheLookupStatus::StaleHit:
    return "stale";
  }
  return "miss";
}

[[nodiscard]] std::string escape_json_string(std::string_view input);
[[nodiscard]] std::string format_iso8601_utc(std::int64_t timestamp_ms);
[[nodiscard]] std::string dns_qtype_name(std::uint16_t qtype);

class QueryLog {
public:
  static constexpr std::size_t kDefaultCapacity = 4096;

  explicit QueryLog(std::size_t capacity = kDefaultCapacity, std::size_t shard_count = 1);

  QueryLog(const QueryLog &) = delete;
  QueryLog &operator=(const QueryLog &) = delete;
  QueryLog(QueryLog &&) = delete;
  QueryLog &operator=(QueryLog &&) = delete;
  ~QueryLog() = default;

  void record(std::size_t worker_idx, const QueryLogRecordView &entry);
  void record(const QueryLogEntry &entry);

  void set_flush_notifier(std::function<void()> cb);

  [[nodiscard]] std::vector<QueryLogEntry> recent(std::size_t limit = 100) const;
  [[nodiscard]] QueryLogSearchResult search(const QueryLogSearchFilter &filter,
                                            std::string_view disk_log_path = {}) const;
  [[nodiscard]] Status flush_to_file(const std::string &path) const;
  [[nodiscard]] Result<std::size_t> flush_new(const QueryLogFlushOptions &opts);
  [[nodiscard]] Result<std::size_t> flush_new_to_file(const std::string &path);

  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }
  [[nodiscard]] std::size_t shard_count() const noexcept { return shard_count_; }
  [[nodiscard]] std::uint64_t dropped_on_flush() const noexcept {
    return dropped_on_flush_.load(std::memory_order_relaxed);
  }

private:
  struct InlineSlot {
    std::int64_t timestamp_ms{0};
    std::uint64_t seq{0};
    std::uint64_t latency_us{0};
    std::uint64_t file_offset{0};
    std::uint16_t qtype{0};
    std::uint16_t list_idx{0};
    std::uint16_t qname_len{0};
    std::uint8_t client_ip_len{0};
    std::uint8_t rule_text_len{0};
    MatchAction action{MatchAction::Allow};
    CacheLookupStatus cache_status{CacheLookupStatus::Miss};
    bool has_rule_loc{false};
    std::array<char, 48> client_ip{};
    std::array<char, 256> qname{};
    std::array<char, 128> rule_text{};
  };

  struct alignas(64) Shard {
    mutable std::mutex mu;
    std::vector<InlineSlot> ring;
    std::uint64_t total_written{0};
    std::uint64_t flushed_seq{0};
    bool high_watermark_notified{false};
  };

  [[nodiscard]] static QueryLogEntry materialize(const InlineSlot &slot);

  std::size_t shard_count_{1};
  std::size_t per_shard_capacity_{kDefaultCapacity};
  std::size_t capacity_{kDefaultCapacity};
  std::unique_ptr<Shard[]> shards_; // NOLINT(modernize-avoid-c-arrays)

  std::atomic<bool> has_notifier_{false};
  std::mutex notifier_mu_;
  std::function<void()> flush_notifier_;

  std::atomic<std::uint64_t> dropped_on_flush_{0};
  std::mutex flush_mu_;
  std::string active_utc_date_;
  std::string last_prune_date_;
};

class QueryLogFlusher {
public:
  QueryLogFlusher(QueryLog &log, QueryLogFlushOptions options, std::uint32_t flush_interval_secs);
  ~QueryLogFlusher();

  QueryLogFlusher(const QueryLogFlusher &) = delete;
  QueryLogFlusher &operator=(const QueryLogFlusher &) = delete;
  QueryLogFlusher(QueryLogFlusher &&) = delete;
  QueryLogFlusher &operator=(QueryLogFlusher &&) = delete;

  void start();
  void stop();
  void notify_flush();

private:
  void run();

  QueryLog &log_;
  QueryLogFlushOptions options_;
  std::uint32_t flush_interval_secs_{60};

  std::mutex mu_;
  std::condition_variable cv_;
  bool running_{false};
  bool stop_requested_{false};
  bool wake_requested_{false};
  std::thread thread_;
};

} // namespace nxdrop
