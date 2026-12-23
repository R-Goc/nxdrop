// SPDX-License-Identifier: BSD-3-Clause

#include <obs/StatsCollector.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <common/FileUtil.hpp>
#include <cstring>
#include <format>
#include <limits>
#include <obs/QueryLog.hpp>
#include <utility>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr std::array<char, 8> kStatsMagic{'N', 'X', 'S', 'T', 'A', 'T', '0', '1'};
constexpr std::uint32_t kStatsVersion = 1;
constexpr std::size_t kMaxStatsFileBytes = std::size_t{32} * 1024U * 1024U;

[[nodiscard]] std::int64_t current_epoch_ms() noexcept {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

[[nodiscard]] std::string_view normalize_key(std::string_view key) noexcept {
  while (!key.empty() && key.back() == '.') {
    key.remove_suffix(1);
  }
  if (key.size() > StatsCollector::kMaxKeyLen) {
    key = key.substr(0, StatsCollector::kMaxKeyLen);
  }
  return key;
}

template <typename T> void append_pod(std::string &out, const T &val) {
  const auto *ptr = reinterpret_cast<const char *>(&val);
  out.append(ptr, sizeof(T));
}

template <typename T> [[nodiscard]] bool read_pod(std::string_view buf, std::size_t &offset, T &out) noexcept {
  if (offset > buf.size() || sizeof(T) > buf.size() - offset) {
    return false;
  }
  std::memcpy(&out, buf.data() + offset, sizeof(T));
  offset += sizeof(T);
  return true;
}

template <typename MapT> [[nodiscard]] std::vector<RankedCount> extract_top_n(const MapT &map, std::size_t top_n) {
  if (top_n == 0 || map.empty()) {
    return {};
  }
  std::vector<RankedCount> items;
  items.reserve(map.size());
  for (const auto &[key, count] : map) {
    if (count > 0) {
      items.push_back(RankedCount{.key = key, .count = count});
    }
  }
  const auto cmp = [](const RankedCount &a, const RankedCount &b) noexcept {
    return (a.count != b.count) ? (a.count > b.count) : (a.key < b.key);
  };
  if (items.size() > top_n) {
    std::ranges::partial_sort(items, items.begin() + static_cast<std::ptrdiff_t>(top_n), cmp);
    items.resize(top_n);
  } else {
    std::ranges::sort(items, cmp);
  }
  return items;
}

template <typename MapT> void evict_low_count(MapT &map, std::size_t max_keys) {
  if (map.empty() || max_keys == 0) {
    return;
  }
  const std::size_t target_evict = std::min<std::size_t>(map.size(), std::max<std::size_t>(1, (max_keys + 3U) / 4U));

  std::uint64_t min_count = std::numeric_limits<std::uint64_t>::max();
  std::size_t at_min = 0;
  for (const auto &[key, count] : map) {
    (void)key;
    if (count < min_count) {
      min_count = count;
      at_min = 1;
    } else if (count == min_count) {
      ++at_min;
    }
  }

  std::size_t erased = 0;
  if (at_min >= target_evict) {
    const std::size_t max_evict = (at_min < map.size()) ? at_min : std::max(target_evict, map.size() / 2);
    for (auto it = map.begin(); it != map.end() && erased < max_evict;) {
      if (it->second <= min_count) {
        it = map.erase(it);
        ++erased;
      } else {
        ++it;
      }
    }
  } else {
    std::vector<std::uint64_t> counts;
    counts.reserve(map.size());
    for (const auto &[key, count] : map) {
      (void)key;
      counts.push_back(count);
    }
    const auto nth = counts.begin() + static_cast<std::ptrdiff_t>(target_evict - 1);
    std::nth_element(counts.begin(), nth, counts.end());
    const std::uint64_t cutoff = *nth;

    for (auto it = map.begin(); it != map.end();) {
      if (it->second < cutoff) {
        it = map.erase(it);
        ++erased;
      } else {
        ++it;
      }
    }
    for (auto it = map.begin(); it != map.end() && erased < target_evict;) {
      if (it->second == cutoff) {
        it = map.erase(it);
        ++erased;
      } else {
        ++it;
      }
    }
  }

  if (map.size() >= max_keys && !map.empty()) {
    map.erase(map.begin());
  }
}

template <typename MapT> void merge_map_into(MapT &dst, const MapT &src) {
  for (const auto &[key, count] : src) {
    if (count == 0) {
      continue;
    }
    if (const auto it = dst.find(key); it != dst.end()) {
      it->second += count;
    } else {
      dst.emplace(key, count);
    }
  }
}

template <typename MapT> void trim_to_top_k(MapT &map, std::size_t max_keys) {
  if (map.size() <= max_keys) {
    return;
  }
  const std::vector<RankedCount> top = extract_top_n(map, max_keys);
  map.clear();
  map.reserve(top.size());
  for (const auto &item : top) {
    map.emplace(item.key, item.count);
  }
}

template <typename MapT> void append_map(std::string &out, const MapT &map) {
  const auto count = static_cast<std::uint32_t>(map.size());
  append_pod(out, count);
  for (const auto &[key, val] : map) {
    const auto len = static_cast<std::uint16_t>(std::min<std::size_t>(key.size(), StatsCollector::kMaxKeyLen));
    append_pod(out, len);
    out.append(key.data(), len);
    append_pod(out, val);
  }
}

template <typename MapT>
[[nodiscard]] bool read_map(std::string_view buf, std::size_t &offset, std::size_t max_keys, MapT &out) {
  std::uint32_t count = 0;
  if (!read_pod(buf, offset, count) || count > max_keys) {
    return false;
  }
  out.clear();
  out.reserve(std::min<std::size_t>(count, max_keys));
  for (std::uint32_t i = 0; i < count; ++i) {
    std::uint16_t len = 0;
    if (!read_pod(buf, offset, len) || len > StatsCollector::kMaxKeyLen) {
      return false;
    }
    if (offset > buf.size() || len > buf.size() - offset) {
      return false;
    }
    const std::string_view key = buf.substr(offset, len);
    offset += len;
    std::uint64_t val = 0;
    if (!read_pod(buf, offset, val)) {
      return false;
    }
    if (!key.empty() && val > 0) {
      out.emplace(std::string(key), val);
    }
  }
  return true;
}

void append_ranked_domains_json(std::string &out, const std::vector<RankedCount> &items) {
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out += std::format(R"({{"domain":"{}","count":{}}})", escape_json_string(items[i].key), items[i].count);
  }
}

void append_ranked_clients_json(std::string &out, const std::vector<RankedCount> &items) {
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out += std::format(R"({{"client":"{}","count":{}}})", escape_json_string(items[i].key), items[i].count);
  }
}

void record_minute_bucket(MinuteBucket &mb, std::int64_t epoch_minute, MatchAction action,
                          CacheLookupStatus cache_status, std::uint64_t latency_us) noexcept {
  if (mb.bucket_epoch_minute != epoch_minute) {
    if (epoch_minute <= mb.bucket_epoch_minute && (mb.queries != 0 || mb.bucket_epoch_minute != 0)) {
      return;
    }
    mb = MinuteBucket{.bucket_epoch_minute = epoch_minute};
  }
  ++mb.queries;
  mb.latency_us_sum += latency_us;
  if (action == MatchAction::Block) {
    ++mb.blocked;
  } else if (action == MatchAction::Rewrite) {
    ++mb.rewritten;
  }
  if (cache_status == CacheLookupStatus::Hit || cache_status == CacheLookupStatus::StaleHit) {
    ++mb.cache_hits;
  }
}

} // namespace NXDROP_TU
} // namespace

StatsCollector::StatsCollector(std::size_t max_keys, std::size_t shard_count)
    : max_keys_(std::max<std::size_t>(1, max_keys)), shard_count_(std::max<std::size_t>(1, shard_count)),
      minute_history_since_ms_(NXDROP_TU::current_epoch_ms()),
      shards_(std::make_unique<Shard[]>(shard_count_)) { // NOLINT(modernize-avoid-c-arrays)
  const std::size_t reserve_cap = std::min<std::size_t>(max_keys_, 256);
  for (std::size_t i = 0; i < shard_count_; ++i) {
    shards_[i].top_queried.reserve(reserve_cap);
    shards_[i].top_blocked.reserve(reserve_cap);
    shards_[i].top_clients.reserve(reserve_cap);
  }
}

void StatsCollector::increment_bounded(TopMap &map, std::string_view key) const {
  key = NXDROP_TU::normalize_key(key);
  if (key.empty()) {
    return;
  }
  if (const auto it = map.find(key); it != map.end()) {
    ++it->second;
    return;
  }
  if (map.size() >= max_keys_) {
    NXDROP_TU::evict_low_count(map, max_keys_);
  }
  map.emplace(std::string(key), std::uint64_t{1});
}

void StatsCollector::record(std::int64_t timestamp_ms, std::string_view qname, std::string_view client_ip,
                            MatchAction action, CacheLookupStatus cache_status, std::uint64_t latency_us) {
  record(0, timestamp_ms, qname, client_ip, action, cache_status, latency_us);
}

void StatsCollector::record(std::size_t worker_idx, std::int64_t timestamp_ms, std::string_view qname,
                            std::string_view client_ip, MatchAction action, CacheLookupStatus cache_status,
                            std::uint64_t latency_us) {
  timestamp_ms = std::max<std::int64_t>(timestamp_ms, 0);
  const std::int64_t epoch_hour = timestamp_ms / kHourMs;
  const std::size_t slot = static_cast<std::size_t>(epoch_hour) % kMaxHours;
  const std::int64_t epoch_minute = timestamp_ms / kMinuteMs;
  const std::size_t minute_slot = static_cast<std::size_t>(epoch_minute) % kMaxMinutes;

  Shard &shard = shards_[worker_idx % shard_count_];
  const std::scoped_lock lock(shard.mu);
  HourlyBucket &b = shard.buckets[slot];
  if (b.bucket_epoch_hour != epoch_hour) {
    if (epoch_hour > b.bucket_epoch_hour || (b.queries == 0 && b.bucket_epoch_hour == 0)) {
      b = HourlyBucket{.bucket_epoch_hour = epoch_hour};
    } else {
      // Drop stale out-of-order timestamps older than the slot's current hour.
      return;
    }
  }

  ++b.queries;
  b.latency_us_sum += latency_us;
  if (action == MatchAction::Block) {
    ++b.blocked;
    increment_bounded(shard.top_blocked, qname);
  } else if (action == MatchAction::Rewrite) {
    ++b.rewritten;
  }
  if (cache_status == CacheLookupStatus::Hit || cache_status == CacheLookupStatus::StaleHit) {
    ++b.cache_hits;
  }

  NXDROP_TU::record_minute_bucket(shard.minute_buckets[minute_slot], epoch_minute, action, cache_status, latency_us);

  increment_bounded(shard.top_queried, qname);
  increment_bounded(shard.top_clients, client_ip);
}

void StatsCollector::fill_top_n(std::size_t top_n, std::vector<RankedCount> &top_queried,
                                std::vector<RankedCount> &top_blocked, std::vector<RankedCount> &top_clients) const {
  if (shard_count_ == 1) {
    top_queried = NXDROP_TU::extract_top_n(shards_[0].top_queried, top_n);
    top_blocked = NXDROP_TU::extract_top_n(shards_[0].top_blocked, top_n);
    top_clients = NXDROP_TU::extract_top_n(shards_[0].top_clients, top_n);
  } else {
    TopMap merged_queried;
    TopMap merged_blocked;
    TopMap merged_clients;
    for (std::size_t s = 0; s < shard_count_; ++s) {
      NXDROP_TU::merge_map_into(merged_queried, shards_[s].top_queried);
      NXDROP_TU::merge_map_into(merged_blocked, shards_[s].top_blocked);
      NXDROP_TU::merge_map_into(merged_clients, shards_[s].top_clients);
    }
    top_queried = NXDROP_TU::extract_top_n(merged_queried, top_n);
    top_blocked = NXDROP_TU::extract_top_n(merged_blocked, top_n);
    top_clients = NXDROP_TU::extract_top_n(merged_clients, top_n);
  }
}

StatsTimeSeriesSnapshot StatsCollector::snapshot(std::size_t hours, std::size_t top_n, std::int64_t now_ms) const {
  hours = std::clamp<std::size_t>(hours, 1, kMaxHours);
  if (now_ms <= 0) {
    now_ms = NXDROP_TU::current_epoch_ms();
  }
  const std::int64_t end_hour = now_ms / kHourMs;
  const std::int64_t start_hour = end_hour - static_cast<std::int64_t>(hours) + 1;

  StatsTimeSeriesSnapshot out;
  out.buckets.reserve(hours);

  std::vector<std::unique_lock<std::mutex>> locks;
  locks.reserve(shard_count_);
  for (std::size_t i = 0; i < shard_count_; ++i) {
    locks.emplace_back(shards_[i].mu);
  }

  for (std::size_t i = 0; i < hours; ++i) {
    const std::int64_t h = start_hour + static_cast<std::int64_t>(i);
    HourlyBucket merged{.bucket_epoch_hour = h};
    if (h >= 0) {
      const std::size_t slot_idx = static_cast<std::size_t>(h) % kMaxHours;
      for (std::size_t s = 0; s < shard_count_; ++s) {
        const HourlyBucket &slot = shards_[s].buckets[slot_idx];
        if (slot.bucket_epoch_hour == h) {
          merged.queries += slot.queries;
          merged.blocked += slot.blocked;
          merged.rewritten += slot.rewritten;
          merged.cache_hits += slot.cache_hits;
          merged.latency_us_sum += slot.latency_us_sum;
        }
      }
    }
    out.buckets.push_back(merged);
  }

  fill_top_n(top_n, out.top_queried, out.top_blocked, out.top_clients);
  return out;
}

StatsMinuteSeriesSnapshot StatsCollector::snapshot_minutes(std::size_t minutes, std::size_t top_n,
                                                           std::int64_t now_ms) const {
  minutes = std::clamp<std::size_t>(minutes, 1, kMaxMinutes);
  if (now_ms <= 0) {
    now_ms = NXDROP_TU::current_epoch_ms();
  }
  const std::int64_t end_minute = now_ms / kMinuteMs;
  const std::int64_t start_minute = end_minute - static_cast<std::int64_t>(minutes) + 1;

  StatsMinuteSeriesSnapshot out;
  out.buckets.reserve(minutes);

  std::vector<std::unique_lock<std::mutex>> locks;
  locks.reserve(shard_count_);
  for (std::size_t i = 0; i < shard_count_; ++i) {
    locks.emplace_back(shards_[i].mu);
  }

  for (std::size_t i = 0; i < minutes; ++i) {
    const std::int64_t m = start_minute + static_cast<std::int64_t>(i);
    MinuteBucket merged{.bucket_epoch_minute = m};
    if (m >= 0) {
      const std::size_t slot_idx = static_cast<std::size_t>(m) % kMaxMinutes;
      for (std::size_t s = 0; s < shard_count_; ++s) {
        const MinuteBucket &slot = shards_[s].minute_buckets[slot_idx];
        if (slot.bucket_epoch_minute == m) {
          merged.queries += slot.queries;
          merged.blocked += slot.blocked;
          merged.rewritten += slot.rewritten;
          merged.cache_hits += slot.cache_hits;
          merged.latency_us_sum += slot.latency_us_sum;
        }
      }
    }
    out.buckets.push_back(merged);
  }

  fill_top_n(top_n, out.top_queried, out.top_blocked, out.top_clients);
  return out;
}

std::string StatsCollector::format_json(std::size_t hours, std::size_t top_n, std::int64_t now_ms) const {
  const StatsTimeSeriesSnapshot snap = snapshot(hours, top_n, now_ms);
  std::string out;
  out.reserve(2048);
  out += R"({"buckets":[)";
  for (std::size_t i = 0; i < snap.buckets.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const HourlyBucket &b = snap.buckets[i];
    const std::uint64_t avg_lat = (b.queries > 0) ? (b.latency_us_sum / b.queries) : 0;
    const std::int64_t hour_ms = b.bucket_epoch_hour * kHourMs;
    out +=
        std::format(R"({{"hour_ms":{},"queries":{},"blocked":{},"rewritten":{},"cache_hits":{},"avg_latency_us":{}}})",
                    hour_ms, b.queries, b.blocked, b.rewritten, b.cache_hits, avg_lat);
  }
  out += R"(],"top_queried":[)";
  NXDROP_TU::append_ranked_domains_json(out, snap.top_queried);
  out += R"(],"top_blocked":[)";
  NXDROP_TU::append_ranked_domains_json(out, snap.top_blocked);
  out += R"(],"top_clients":[)";
  NXDROP_TU::append_ranked_clients_json(out, snap.top_clients);
  out += "]}";
  return out;
}

std::string StatsCollector::format_minutes_json(std::size_t minutes, std::size_t top_n, std::int64_t now_ms) const {
  const StatsMinuteSeriesSnapshot snap = snapshot_minutes(minutes, top_n, now_ms);
  std::string out;
  out.reserve(4096);
  out += R"({"granularity":"minute","bucket_ms":60000,"buckets":[)";
  for (std::size_t i = 0; i < snap.buckets.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const MinuteBucket &b = snap.buckets[i];
    const std::uint64_t avg_lat = (b.queries > 0) ? (b.latency_us_sum / b.queries) : 0;
    const std::int64_t ts_ms = b.bucket_epoch_minute * kMinuteMs;
    out += std::format(
        R"({{"ts_ms":{},"hour_ms":{},"queries":{},"blocked":{},"rewritten":{},"cache_hits":{},"avg_latency_us":{}}})",
        ts_ms, ts_ms, b.queries, b.blocked, b.rewritten, b.cache_hits, avg_lat);
  }
  out += std::format(R"(],"coverage_since_ms":{},"top_queried":[)", minute_history_since_ms());
  NXDROP_TU::append_ranked_domains_json(out, snap.top_queried);
  out += R"(],"top_blocked":[)";
  NXDROP_TU::append_ranked_domains_json(out, snap.top_blocked);
  out += R"(],"top_clients":[)";
  NXDROP_TU::append_ranked_clients_json(out, snap.top_clients);
  out += "]}";
  return out;
}

std::string StatsCollector::serialize_to_bytes() const {
  std::string payload;
  std::vector<std::unique_lock<std::mutex>> locks;
  locks.reserve(shard_count_);
  for (std::size_t i = 0; i < shard_count_; ++i) {
    locks.emplace_back(shards_[i].mu);
  }

  std::array<HourlyBucket, kMaxHours> merged_buckets{};
  for (std::size_t slot_idx = 0; slot_idx < kMaxHours; ++slot_idx) {
    std::int64_t max_hour = 0;
    for (std::size_t s = 0; s < shard_count_; ++s) {
      max_hour = std::max(max_hour, shards_[s].buckets[slot_idx].bucket_epoch_hour);
    }
    HourlyBucket merged{.bucket_epoch_hour = max_hour};
    for (std::size_t s = 0; s < shard_count_; ++s) {
      const HourlyBucket &b = shards_[s].buckets[slot_idx];
      if (b.bucket_epoch_hour == max_hour) {
        merged.queries += b.queries;
        merged.blocked += b.blocked;
        merged.rewritten += b.rewritten;
        merged.cache_hits += b.cache_hits;
        merged.latency_us_sum += b.latency_us_sum;
      }
    }
    merged_buckets[slot_idx] = merged;
  }

  TopMap merged_queried_storage;
  TopMap merged_blocked_storage;
  TopMap merged_clients_storage;
  const TopMap *out_queried = &shards_[0].top_queried;
  const TopMap *out_blocked = &shards_[0].top_blocked;
  const TopMap *out_clients = &shards_[0].top_clients;
  if (shard_count_ > 1) {
    for (std::size_t s = 0; s < shard_count_; ++s) {
      NXDROP_TU::merge_map_into(merged_queried_storage, shards_[s].top_queried);
      NXDROP_TU::merge_map_into(merged_blocked_storage, shards_[s].top_blocked);
      NXDROP_TU::merge_map_into(merged_clients_storage, shards_[s].top_clients);
    }
    NXDROP_TU::trim_to_top_k(merged_queried_storage, max_keys_);
    NXDROP_TU::trim_to_top_k(merged_blocked_storage, max_keys_);
    NXDROP_TU::trim_to_top_k(merged_clients_storage, max_keys_);
    out_queried = &merged_queried_storage;
    out_blocked = &merged_blocked_storage;
    out_clients = &merged_clients_storage;
  }

  payload.reserve(64 + (kMaxHours * sizeof(HourlyBucket)) +
                  (out_queried->size() + out_blocked->size() + out_clients->size()) * 32);
  payload.append(NXDROP_TU::kStatsMagic.data(), NXDROP_TU::kStatsMagic.size());
  NXDROP_TU::append_pod(payload, NXDROP_TU::kStatsVersion);
  const auto bucket_count = static_cast<std::uint32_t>(kMaxHours);
  NXDROP_TU::append_pod(payload, bucket_count);
  for (const HourlyBucket &b : merged_buckets) {
    NXDROP_TU::append_pod(payload, b.bucket_epoch_hour);
    NXDROP_TU::append_pod(payload, b.queries);
    NXDROP_TU::append_pod(payload, b.blocked);
    NXDROP_TU::append_pod(payload, b.rewritten);
    NXDROP_TU::append_pod(payload, b.cache_hits);
    NXDROP_TU::append_pod(payload, b.latency_us_sum);
  }
  NXDROP_TU::append_map(payload, *out_queried);
  NXDROP_TU::append_map(payload, *out_blocked);
  NXDROP_TU::append_map(payload, *out_clients);
  return payload;
}

Status StatsCollector::save_to_file(const std::string &path) const {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "stats path must not be empty"});
  }

  const std::string payload = serialize_to_bytes();
  return write_file_atomic(path, payload, 0640U);
}

Status StatsCollector::load_from_bytes(std::string_view buf) {
  if (buf.size() > NXDROP_TU::kMaxStatsFileBytes) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "stats payload exceeds size limit"});
  }
  std::size_t offset = 0;
  if (buf.size() < NXDROP_TU::kStatsMagic.size() ||
      std::memcmp(buf.data(), NXDROP_TU::kStatsMagic.data(), NXDROP_TU::kStatsMagic.size()) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid stats file magic"});
  }
  offset += NXDROP_TU::kStatsMagic.size();

  std::uint32_t version = 0;
  std::uint32_t bucket_count = 0;
  if (!NXDROP_TU::read_pod(buf, offset, version) || version != NXDROP_TU::kStatsVersion ||
      !NXDROP_TU::read_pod(buf, offset, bucket_count) || bucket_count != kMaxHours) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unsupported stats file version/layout"});
  }

  constexpr std::int64_t kMaxValidEpochHour = std::numeric_limits<std::int64_t>::max() / kHourMs;
  std::array<HourlyBucket, kMaxHours> loaded_buckets{};
  for (HourlyBucket &b : loaded_buckets) {
    if (!NXDROP_TU::read_pod(buf, offset, b.bucket_epoch_hour) || !NXDROP_TU::read_pod(buf, offset, b.queries) ||
        !NXDROP_TU::read_pod(buf, offset, b.blocked) || !NXDROP_TU::read_pod(buf, offset, b.rewritten) ||
        !NXDROP_TU::read_pod(buf, offset, b.cache_hits) || !NXDROP_TU::read_pod(buf, offset, b.latency_us_sum)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated stats file buckets"});
    }
    if (b.bucket_epoch_hour < 0 || b.bucket_epoch_hour > kMaxValidEpochHour) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "out-of-range stats bucket hour"});
    }
  }

  TopMap loaded_queried;
  TopMap loaded_blocked;
  TopMap loaded_clients;
  if (!NXDROP_TU::read_map(buf, offset, max_keys_, loaded_queried) ||
      !NXDROP_TU::read_map(buf, offset, max_keys_, loaded_blocked) ||
      !NXDROP_TU::read_map(buf, offset, max_keys_, loaded_clients)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "corrupt or truncated stats file maps"});
  }

  std::vector<std::unique_lock<std::mutex>> locks;
  locks.reserve(shard_count_);
  for (std::size_t i = 0; i < shard_count_; ++i) {
    locks.emplace_back(shards_[i].mu);
  }
  shards_[0].buckets = loaded_buckets;
  shards_[0].minute_buckets.fill(MinuteBucket{});
  minute_history_since_ms_.store(NXDROP_TU::current_epoch_ms(), std::memory_order_relaxed);
  shards_[0].top_queried = std::move(loaded_queried);
  shards_[0].top_blocked = std::move(loaded_blocked);
  shards_[0].top_clients = std::move(loaded_clients);
  for (std::size_t i = 1; i < shard_count_; ++i) {
    shards_[i].buckets.fill(HourlyBucket{});
    shards_[i].minute_buckets.fill(MinuteBucket{});
    shards_[i].top_queried.clear();
    shards_[i].top_blocked.clear();
    shards_[i].top_clients.clear();
  }
  return {};
}

Status StatsCollector::load_from_file(const std::string &path) {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "stats path must not be empty"});
  }
  auto raw = read_file_to_string(path, NXDROP_TU::kMaxStatsFileBytes);
  if (!raw) {
    return std::unexpected(raw.error());
  }
  return load_from_bytes(*raw);
}

} // namespace nxdrop
