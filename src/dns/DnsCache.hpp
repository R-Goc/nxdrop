// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <chrono>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nxdrop {

struct DnsCacheKey {
  std::string qname;
  std::uint16_t qtype{0};
  std::uint16_t qclass{0};
  bool dnssec_ok{false};
  bool checking_disabled{false};
  std::uint64_t ecs_hash{0};
  std::uint64_t upstream_group_hash{0};

  bool operator==(const DnsCacheKey &) const = default;
};

struct DnsCacheKeyView {
  std::string_view qname;
  std::uint16_t qtype{0};
  std::uint16_t qclass{0};
  bool dnssec_ok{false};
  bool checking_disabled{false};
  std::uint64_t ecs_hash{0};
  std::uint64_t upstream_group_hash{0};
};

enum class CacheLookupStatus : std::uint8_t {
  Miss = 0,
  Hit,
  StaleHit,
};

struct CacheLookupResult {
  CacheLookupStatus status{CacheLookupStatus::Miss};
  std::size_t bytes_written{0};
  std::uint32_t remaining_ttl{0};
  bool needs_refresh{false};
};

struct DnsCacheConfig {
  std::size_t shard_count{16};
  std::size_t max_entries_per_shard{1024};
  std::uint32_t stale_grace_secs{30};
  std::uint32_t stale_reply_ttl_secs{5};
  std::uint32_t min_ttl_secs{0};
  std::uint32_t max_ttl_secs{86400};
  bool optimistic{false};
  std::uint32_t optimistic_max_age_secs{86400};

  bool operator==(const DnsCacheConfig &) const = default;
};

class DnsCache {
public:
  using Clock = std::chrono::steady_clock;

  explicit DnsCache(const DnsCacheConfig &config = {});

  DnsCache(const DnsCache &) = delete;
  DnsCache &operator=(const DnsCache &) = delete;
  DnsCache(DnsCache &&) = delete;
  DnsCache &operator=(DnsCache &&) = delete;
  ~DnsCache() = default;

  [[nodiscard]] Result<CacheLookupResult> lookup(const DnsCacheKeyView &key, Clock::time_point now,
                                                 std::span<std::byte> out_buf, std::uint16_t new_txid);

  void insert(const DnsCacheKeyView &key, std::span<const std::byte> response_wire, std::uint32_t ttl_secs,
              Clock::time_point now);

  void clear() noexcept;

  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t shard_count() const noexcept { return shards_.size(); }

private:
  struct Entry {
    DnsCacheKey key;
    std::vector<std::byte> wire;
    Clock::time_point inserted_at;
    Clock::time_point expires_at;
    Clock::time_point stale_until;
    std::uint32_t original_ttl{0};
    bool refreshing{false};
    Clock::time_point last_refresh_at;
  };

  struct KeyHash {
    using is_transparent = void;

    [[nodiscard]] std::size_t operator()(const DnsCacheKeyView &k) const noexcept;
    [[nodiscard]] std::size_t operator()(const DnsCacheKey &k) const noexcept;
  };

  struct KeyEqual {
    using is_transparent = void;

    [[nodiscard]] bool operator()(const DnsCacheKey &a, const DnsCacheKey &b) const noexcept { return a == b; }
    [[nodiscard]] bool operator()(const DnsCacheKey &a, const DnsCacheKeyView &b) const noexcept {
      return a.qtype == b.qtype && a.qclass == b.qclass && a.dnssec_ok == b.dnssec_ok &&
             a.checking_disabled == b.checking_disabled && a.ecs_hash == b.ecs_hash &&
             a.upstream_group_hash == b.upstream_group_hash && a.qname == b.qname;
    }
    [[nodiscard]] bool operator()(const DnsCacheKeyView &a, const DnsCacheKey &b) const noexcept {
      return (*this)(b, a);
    }
  };

  struct Shard {
    mutable std::mutex mu;
    std::list<Entry> lru;
    std::unordered_map<DnsCacheKey, std::list<Entry>::iterator, KeyHash, KeyEqual> index;
  };

  [[nodiscard]] std::size_t shard_index(const DnsCacheKeyView &key) const noexcept;

  DnsCacheConfig config_;
  std::size_t shard_mask_{0};
  std::vector<Shard> shards_;
};

} // namespace nxdrop
