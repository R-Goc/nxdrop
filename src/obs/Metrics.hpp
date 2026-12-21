// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace nxdrop {

struct MetricsSnapshot {
  std::uint64_t queries_total{0};
  std::uint64_t blocked_total{0};
  std::uint64_t rewritten_total{0};
  std::uint64_t cache_hits_total{0};
  std::uint64_t stale_hits_total{0};
  std::uint64_t upstream_errors_total{0};
  std::uint64_t latency_us_sum{0};

  constexpr bool operator==(const MetricsSnapshot &) const = default;
};

struct alignas(64) MetricsShard {
  std::atomic<std::uint64_t> queries_total{0};
  std::atomic<std::uint64_t> blocked_total{0};
  std::atomic<std::uint64_t> rewritten_total{0};
  std::atomic<std::uint64_t> cache_hits_total{0};
  std::atomic<std::uint64_t> stale_hits_total{0};
  std::atomic<std::uint64_t> upstream_errors_total{0};
  std::atomic<std::uint64_t> latency_us_sum{0};
};

class Metrics {
public:
  explicit Metrics(std::size_t shard_count = 0);

  Metrics(const Metrics &) = delete;
  Metrics &operator=(const Metrics &) = delete;
  Metrics(Metrics &&) = delete;
  Metrics &operator=(Metrics &&) = delete;
  ~Metrics() = default;

  [[nodiscard]] MetricsShard &shard(std::size_t worker_idx) noexcept { return shards_[worker_idx % shard_count_]; }
  [[nodiscard]] const MetricsShard &shard(std::size_t worker_idx) const noexcept {
    return shards_[worker_idx % shard_count_];
  }
  [[nodiscard]] std::size_t shard_count() const noexcept { return shard_count_; }

  void inc_queries(std::size_t worker_idx = 0, std::uint64_t delta = 1) noexcept {
    shard(worker_idx).queries_total.fetch_add(delta, std::memory_order_relaxed);
  }
  void inc_blocked(std::size_t worker_idx = 0, std::uint64_t delta = 1) noexcept {
    shard(worker_idx).blocked_total.fetch_add(delta, std::memory_order_relaxed);
  }
  void inc_rewritten(std::size_t worker_idx = 0, std::uint64_t delta = 1) noexcept {
    shard(worker_idx).rewritten_total.fetch_add(delta, std::memory_order_relaxed);
  }
  void inc_cache_hits(std::size_t worker_idx = 0, std::uint64_t delta = 1) noexcept {
    shard(worker_idx).cache_hits_total.fetch_add(delta, std::memory_order_relaxed);
  }
  void inc_stale_hits(std::size_t worker_idx = 0, std::uint64_t delta = 1) noexcept {
    shard(worker_idx).stale_hits_total.fetch_add(delta, std::memory_order_relaxed);
  }
  void inc_upstream_errors(std::size_t worker_idx = 0, std::uint64_t delta = 1) noexcept {
    shard(worker_idx).upstream_errors_total.fetch_add(delta, std::memory_order_relaxed);
  }
  void add_latency_us(std::size_t worker_idx, std::uint64_t latency_us) noexcept {
    shard(worker_idx).latency_us_sum.fetch_add(latency_us, std::memory_order_relaxed);
  }

  [[nodiscard]] MetricsSnapshot snapshot() const noexcept;
  [[nodiscard]] std::string format_prometheus() const;
  [[nodiscard]] std::string format_json() const;

private:
  std::size_t shard_count_{1};
  std::unique_ptr<MetricsShard[]> shards_; // NOLINT(modernize-avoid-c-arrays)
};

} // namespace nxdrop
