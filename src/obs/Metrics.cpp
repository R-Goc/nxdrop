// SPDX-License-Identifier: BSD-3-Clause

#include <obs/Metrics.hpp>

#include <algorithm>
#include <common/Version.hpp>
#include <format>
#include <thread>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

[[nodiscard]] std::string escape_prometheus_label(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    switch (ch) {
    case '\\':
      out += "\\\\";
      break;
    case '"':
      out += "\\\"";
      break;
    case '\n':
      out += "\\n";
      break;
    default:
      out.push_back(ch);
      break;
    }
  }
  return out;
}

} // namespace NXDROP_TU
} // namespace

Metrics::Metrics(std::size_t shard_count) {
  if (shard_count == 0) {
    shard_count = std::max<std::size_t>(1, std::thread::hardware_concurrency());
  }
  shard_count_ = shard_count;
  shards_ = std::make_unique<MetricsShard[]>(shard_count_); // NOLINT(modernize-avoid-c-arrays)
}

MetricsSnapshot Metrics::snapshot() const noexcept {
  MetricsSnapshot out{};
  for (std::size_t i = 0; i < shard_count_; ++i) {
    const MetricsShard &s = shards_[i];
    out.queries_total += s.queries_total.load(std::memory_order_relaxed);
    out.blocked_total += s.blocked_total.load(std::memory_order_relaxed);
    out.rewritten_total += s.rewritten_total.load(std::memory_order_relaxed);
    out.cache_hits_total += s.cache_hits_total.load(std::memory_order_relaxed);
    out.stale_hits_total += s.stale_hits_total.load(std::memory_order_relaxed);
    out.upstream_errors_total += s.upstream_errors_total.load(std::memory_order_relaxed);
    out.latency_us_sum += s.latency_us_sum.load(std::memory_order_relaxed);
  }
  return out;
}

std::string Metrics::format_prometheus() const {
  const MetricsSnapshot s = snapshot();
  return std::format("# HELP nxdrop_build_info Build version information for nxdrop.\n"
                     "# TYPE nxdrop_build_info gauge\n"
                     "nxdrop_build_info{{version=\"{}\"}} 1\n"
                     "# HELP nxdrop_queries_total Total DNS queries handled.\n"
                     "# TYPE nxdrop_queries_total counter\n"
                     "nxdrop_queries_total {}\n"
                     "# HELP nxdrop_blocked_total Total DNS queries blocked by filter rules.\n"
                     "# TYPE nxdrop_blocked_total counter\n"
                     "nxdrop_blocked_total {}\n"
                     "# HELP nxdrop_rewritten_total Total DNS queries rewritten by filter rules.\n"
                     "# TYPE nxdrop_rewritten_total counter\n"
                     "nxdrop_rewritten_total {}\n"
                     "# HELP nxdrop_cache_hits_total Total DNS cache hits.\n"
                     "# TYPE nxdrop_cache_hits_total counter\n"
                     "nxdrop_cache_hits_total {}\n"
                     "# HELP nxdrop_stale_hits_total Total DNS serve-stale cache hits.\n"
                     "# TYPE nxdrop_stale_hits_total counter\n"
                     "nxdrop_stale_hits_total {}\n"
                     "# HELP nxdrop_upstream_errors_total Total upstream DNS resolution errors.\n"
                     "# TYPE nxdrop_upstream_errors_total counter\n"
                     "nxdrop_upstream_errors_total {}\n"
                     "# HELP nxdrop_latency_us_sum Cumulative DNS query handling latency in microseconds.\n"
                     "# TYPE nxdrop_latency_us_sum counter\n"
                     "nxdrop_latency_us_sum {}\n",
                     NXDROP_TU::escape_prometheus_label(kVersion), s.queries_total, s.blocked_total, s.rewritten_total,
                     s.cache_hits_total, s.stale_hits_total, s.upstream_errors_total, s.latency_us_sum);
}

std::string Metrics::format_json() const {
  const MetricsSnapshot s = snapshot();
  return std::format("{{\"queries_total\":{},\"blocked_total\":{},\"rewritten_total\":{},"
                     "\"cache_hits_total\":{},\"stale_hits_total\":{},\"upstream_errors_total\":{},"
                     "\"latency_us_sum\":{}}}",
                     s.queries_total, s.blocked_total, s.rewritten_total, s.cache_hits_total, s.stale_hits_total,
                     s.upstream_errors_total, s.latency_us_sum);
}

} // namespace nxdrop
