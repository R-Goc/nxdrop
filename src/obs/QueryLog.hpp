#pragma once

#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <dns/DnsCache.hpp>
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

  explicit QueryLog(std::size_t capacity = kDefaultCapacity);

  QueryLog(const QueryLog &) = delete;
  QueryLog &operator=(const QueryLog &) = delete;
  QueryLog(QueryLog &&) = delete;
  QueryLog &operator=(QueryLog &&) = delete;
  ~QueryLog() = default;

  void record(QueryLogEntry entry);

  [[nodiscard]] std::vector<QueryLogEntry> recent(std::size_t limit = 100) const;
  [[nodiscard]] Status flush_to_file(const std::string &path) const;

  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }

private:
  std::size_t capacity_{kDefaultCapacity};
  mutable std::mutex mu_;
  std::vector<QueryLogEntry> ring_;
  std::size_t write_idx_{0};
  std::size_t count_{0};
};

} // namespace nxdrop
