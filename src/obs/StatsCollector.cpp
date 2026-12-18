#include <obs/StatsCollector.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <common/FileUtil.hpp>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <limits>
#include <obs/QueryLog.hpp>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr std::array<char, 8> kStatsMagic{'N', 'X', 'S', 'T', 'A', 'T', '0', '1'};
constexpr std::uint32_t kStatsVersion = 1;
constexpr std::size_t kMaxStatsFileBytes = std::size_t{32} * 1024U * 1024U;
std::atomic<std::uint64_t> g_save_seq{0};

struct FdGuard {
  int fd{-1};

  explicit FdGuard(int f) noexcept : fd(f) {}
  ~FdGuard() {
    if (fd >= 0) {
      (void)::close(fd);
    }
  }

  FdGuard(const FdGuard &) = delete;
  FdGuard &operator=(const FdGuard &) = delete;
  FdGuard(FdGuard &&) = delete;
  FdGuard &operator=(FdGuard &&) = delete;
};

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

[[nodiscard]] Status write_all(int fd, std::string_view data) noexcept {
  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t n = ::write(fd, data.data() + written, data.size() - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to write stats file"});
    }
    written += static_cast<std::size_t>(n);
  }
  return {};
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
  std::uint64_t min_count = std::numeric_limits<std::uint64_t>::max();
  for (const auto &[key, count] : map) {
    (void)key;
    min_count = std::min(min_count, count);
    if (min_count <= 1) {
      break;
    }
  }

  std::size_t erased = 0;
  std::uint64_t distinct_higher = 0;
  for (const auto &[key, count] : map) {
    (void)key;
    if (count > min_count) {
      ++distinct_higher;
      break;
    }
  }
  const std::size_t max_evict = (distinct_higher > 0) ? map.size() : std::max<std::size_t>(1, (max_keys + 3U) / 4U);

  for (auto it = map.begin(); it != map.end() && erased < max_evict;) {
    if (it->second <= min_count) {
      it = map.erase(it);
      ++erased;
    } else {
      ++it;
    }
  }
  if (map.size() >= max_keys && !map.empty()) {
    map.erase(map.begin());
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

} // namespace NXDROP_TU
} // namespace

StatsCollector::StatsCollector(std::size_t max_keys) : max_keys_(std::max<std::size_t>(1, max_keys)) {
  const std::size_t reserve_cap = std::min<std::size_t>(max_keys_, 256);
  top_queried_.reserve(reserve_cap);
  top_blocked_.reserve(reserve_cap);
  top_clients_.reserve(reserve_cap);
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
  timestamp_ms = std::max<std::int64_t>(timestamp_ms, 0);
  const std::int64_t epoch_hour = timestamp_ms / kHourMs;
  const std::size_t slot = static_cast<std::size_t>(epoch_hour) % kMaxHours;

  const std::scoped_lock lock(mu_);
  HourlyBucket &b = buckets_[slot];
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
    increment_bounded(top_blocked_, qname);
  } else if (action == MatchAction::Rewrite) {
    ++b.rewritten;
  }
  if (cache_status == CacheLookupStatus::Hit || cache_status == CacheLookupStatus::StaleHit) {
    ++b.cache_hits;
  }

  increment_bounded(top_queried_, qname);
  increment_bounded(top_clients_, client_ip);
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

  const std::scoped_lock lock(mu_);
  for (std::size_t i = 0; i < hours; ++i) {
    const std::int64_t h = start_hour + static_cast<std::int64_t>(i);
    if (h < 0) {
      out.buckets.push_back(HourlyBucket{.bucket_epoch_hour = h});
      continue;
    }
    const HourlyBucket &slot = buckets_[static_cast<std::size_t>(h) % kMaxHours];
    if (slot.bucket_epoch_hour == h) {
      out.buckets.push_back(slot);
    } else {
      out.buckets.push_back(HourlyBucket{.bucket_epoch_hour = h});
    }
  }

  out.top_queried = NXDROP_TU::extract_top_n(top_queried_, top_n);
  out.top_blocked = NXDROP_TU::extract_top_n(top_blocked_, top_n);
  out.top_clients = NXDROP_TU::extract_top_n(top_clients_, top_n);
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

Status StatsCollector::save_to_file(const std::string &path) const {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "stats path must not be empty"});
  }

  std::string payload;
  {
    const std::scoped_lock lock(mu_);
    payload.reserve(64 + (kMaxHours * sizeof(HourlyBucket)) +
                    (top_queried_.size() + top_blocked_.size() + top_clients_.size()) * 32);
    payload.append(NXDROP_TU::kStatsMagic.data(), NXDROP_TU::kStatsMagic.size());
    NXDROP_TU::append_pod(payload, NXDROP_TU::kStatsVersion);
    const auto bucket_count = static_cast<std::uint32_t>(kMaxHours);
    NXDROP_TU::append_pod(payload, bucket_count);
    for (const HourlyBucket &b : buckets_) {
      NXDROP_TU::append_pod(payload, b.bucket_epoch_hour);
      NXDROP_TU::append_pod(payload, b.queries);
      NXDROP_TU::append_pod(payload, b.blocked);
      NXDROP_TU::append_pod(payload, b.rewritten);
      NXDROP_TU::append_pod(payload, b.cache_hits);
      NXDROP_TU::append_pod(payload, b.latency_us_sum);
    }
    NXDROP_TU::append_map(payload, top_queried_);
    NXDROP_TU::append_map(payload, top_blocked_);
    NXDROP_TU::append_map(payload, top_clients_);
  }

  const std::uint64_t seq = NXDROP_TU::g_save_seq.fetch_add(1, std::memory_order_relaxed);
  const std::string tmp_path = path + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(seq);

  {
    const NXDROP_TU::FdGuard guard(::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644));
    if (guard.fd < 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open temporary stats file"});
    }
    if (const auto st = NXDROP_TU::write_all(guard.fd, payload); !st) {
      (void)::unlink(tmp_path.c_str());
      return std::unexpected(st.error());
    }
    if (::fsync(guard.fd) != 0) {
      const int err = errno;
      (void)::unlink(tmp_path.c_str());
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to fsync temporary stats file"});
    }
  }

  if (::rename(tmp_path.c_str(), path.c_str()) != 0) {
    const int err = errno;
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to atomically replace stats file"});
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

  const std::string_view buf(*raw);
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

  std::array<HourlyBucket, kMaxHours> loaded_buckets{};
  for (HourlyBucket &b : loaded_buckets) {
    if (!NXDROP_TU::read_pod(buf, offset, b.bucket_epoch_hour) || !NXDROP_TU::read_pod(buf, offset, b.queries) ||
        !NXDROP_TU::read_pod(buf, offset, b.blocked) || !NXDROP_TU::read_pod(buf, offset, b.rewritten) ||
        !NXDROP_TU::read_pod(buf, offset, b.cache_hits) || !NXDROP_TU::read_pod(buf, offset, b.latency_us_sum)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated stats file buckets"});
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

  const std::scoped_lock lock(mu_);
  buckets_ = loaded_buckets;
  top_queried_ = std::move(loaded_queried);
  top_blocked_ = std::move(loaded_blocked);
  top_clients_ = std::move(loaded_clients);
  return {};
}

} // namespace nxdrop
