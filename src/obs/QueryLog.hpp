#pragma once

#include <array>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <dns/DnsCache.hpp>
#include <memory>
#include <mutex>
#include <rules/RuleEngine.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace nxdrop {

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

  [[nodiscard]] std::vector<QueryLogEntry> recent(std::size_t limit = 100) const;
  [[nodiscard]] Status flush_to_file(const std::string &path) const;
  [[nodiscard]] Result<std::size_t> flush_new_to_file(const std::string &path);

  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }
  [[nodiscard]] std::size_t shard_count() const noexcept { return shard_count_; }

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
  };

  [[nodiscard]] static QueryLogEntry materialize(const InlineSlot &slot);

  std::size_t shard_count_{1};
  std::size_t per_shard_capacity_{kDefaultCapacity};
  std::size_t capacity_{kDefaultCapacity};
  std::unique_ptr<Shard[]> shards_; // NOLINT(modernize-avoid-c-arrays)
};

} // namespace nxdrop
