#include <obs/QueryLog.hpp>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <optional>
#include <print>
#include <rules/RuleAnnotator.hpp>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <zstd.h>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr int kZstdCompressionLevel = 3;

template <std::size_t N>
[[nodiscard]] std::size_t copy_inline(std::array<char, N> &dst, std::string_view src) noexcept {
  return src.copy(dst.data(), N);
}

void append_ndjson_line(std::string &out, const QueryLogEntry &e) {
  if (e.rule_text.empty()) {
    out += std::format(
        R"({{"ts":"{}","client":"{}","qname":"{}","qtype":"{}","action":"{}","cache":"{}","latency_us":{}}})"
        "\n",
        format_iso8601_utc(e.timestamp_ms), escape_json_string(e.client_ip), escape_json_string(e.qname),
        dns_qtype_name(e.qtype), match_action_name(e.action), cache_status_name(e.cache_status), e.latency_us);
  } else {
    out += std::format(
        R"({{"ts":"{}","client":"{}","qname":"{}","qtype":"{}","action":"{}","cache":"{}","latency_us":{},"rule":"{}"}})"
        "\n",
        format_iso8601_utc(e.timestamp_ms), escape_json_string(e.client_ip), escape_json_string(e.qname),
        dns_qtype_name(e.qtype), match_action_name(e.action), cache_status_name(e.cache_status), e.latency_us,
        escape_json_string(e.rule_text));
  }
}

struct TaggedEntry {
  std::uint64_t seq{0};
  std::size_t shard_idx{0};
  QueryLogEntry entry;
};

[[nodiscard]] bool newest_first(const TaggedEntry &a, const TaggedEntry &b) noexcept {
  return std::tie(a.entry.timestamp_ms, a.seq, a.shard_idx) > std::tie(b.entry.timestamp_ms, b.seq, b.shard_idx);
}

[[nodiscard]] bool oldest_first(const TaggedEntry &a, const TaggedEntry &b) noexcept {
  return std::tie(a.entry.timestamp_ms, a.seq, a.shard_idx) < std::tie(b.entry.timestamp_ms, b.seq, b.shard_idx);
}

struct ResolvedLogPaths {
  std::string active;
  std::string stem;
  std::string ext;
};

[[nodiscard]] ResolvedLogPaths resolve_log_paths(const std::string &base_path, bool compress) {
  if (!compress) {
    return ResolvedLogPaths{.active = base_path, .stem = base_path, .ext = {}};
  }
  constexpr std::string_view kZstExt = ".zst";
  if (base_path.ends_with(kZstExt)) {
    return ResolvedLogPaths{
        .active = base_path,
        .stem = base_path.substr(0, base_path.size() - kZstExt.size()),
        .ext = std::string(kZstExt),
    };
  }
  return ResolvedLogPaths{
      .active = base_path + std::string(kZstExt),
      .stem = base_path,
      .ext = std::string(kZstExt),
  };
}

[[nodiscard]] std::string format_utc_date(std::time_t sec) {
  std::tm utc{};
  (void)::gmtime_r(&sec, &utc);
  return std::format("{:04d}-{:02d}-{:02d}", utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday);
}

[[nodiscard]] std::string current_utc_date() {
  const auto now = std::chrono::system_clock::now();
  return format_utc_date(std::chrono::system_clock::to_time_t(now));
}

[[nodiscard]] std::optional<std::int64_t> parse_date_days(std::string_view ymd) noexcept {
  if (ymd.size() != 10U || ymd[4] != '-' || ymd[7] != '-') {
    return std::nullopt;
  }
  int year = 0;
  int month = 0;
  int day = 0;
  const auto parse_int = [](std::string_view sv, int &out) noexcept -> bool {
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), out);
    return ec == std::errc{} && ptr == sv.data() + sv.size();
  };
  if (!parse_int(ymd.substr(0, 4), year) || !parse_int(ymd.substr(5, 2), month) || !parse_int(ymd.substr(8, 2), day)) {
    return std::nullopt;
  }
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return std::nullopt;
  }

  std::int64_t y = year;
  y -= (month <= 2) ? 1 : 0;
  const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
  const auto yoe = static_cast<std::uint64_t>(y - era * 400);
  const auto m = static_cast<std::uint64_t>(month);
  const auto d = static_cast<std::uint64_t>(day);
  const std::uint64_t m_adj = (m > 2U) ? (m - 3U) : (m + 9U);
  const std::uint64_t doy = (153U * m_adj + 2U) / 5U + d - 1U;
  const std::uint64_t doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
  return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

[[nodiscard]] Status rotate_active_file(const ResolvedLogPaths &paths, std::string_view date_str) {
  struct stat st{};
  if (::stat(paths.active.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      return {};
    }
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to stat query log file for rotation"});
  }
  if (st.st_size == 0) {
    return {};
  }

  std::error_code ec;
  std::string candidate = std::format("{}.{}{}", paths.stem, date_str, paths.ext);
  if (std::filesystem::exists(candidate, ec)) {
    for (std::uint32_t seq = 1; seq < 100000U; ++seq) {
      candidate = std::format("{}.{}.{}{}", paths.stem, date_str, seq, paths.ext);
      if (!std::filesystem::exists(candidate, ec)) {
        break;
      }
    }
  }

  if (::rename(paths.active.c_str(), candidate.c_str()) != 0) {
    if (errno == ENOENT) {
      return {};
    }
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to rotate query log file"});
  }
  return {};
}

void prune_rotated_logs(const std::string &stem_path, std::string_view today_utc, std::uint32_t retention_days) {
  if (retention_days == 0) {
    return;
  }
  const auto today_days = parse_date_days(today_utc);
  if (!today_days.has_value()) {
    return;
  }

  const std::filesystem::path stem_fs(stem_path);
  const std::filesystem::path parent = stem_fs.has_parent_path() ? stem_fs.parent_path() : std::filesystem::path(".");
  const std::string prefix = stem_fs.filename().string() + ".";

  std::error_code ec;
  const std::filesystem::directory_iterator it(parent, ec);
  if (ec) {
    return;
  }

  for (const std::filesystem::directory_entry &entry : it) {
    std::error_code entry_ec;
    if (!entry.is_regular_file(entry_ec) || entry_ec) {
      continue;
    }
    const std::string name = entry.path().filename().string();
    if (!name.starts_with(prefix) || name.size() < prefix.size() + 10U) {
      continue;
    }
    const std::string_view suffix(name.data() + prefix.size(), name.size() - prefix.size());
    if (suffix.size() > 10U && suffix[10] != '.') {
      continue;
    }
    const auto file_days = parse_date_days(suffix.substr(0, 10));
    if (!file_days.has_value()) {
      continue;
    }
    if ((*today_days - *file_days) > static_cast<std::int64_t>(retention_days)) {
      std::filesystem::remove(entry.path(), entry_ec);
    }
  }
}

[[nodiscard]] Result<std::string> compress_zstd_frame(std::string_view input) {
  const std::size_t bound = ZSTD_compressBound(input.size());
  std::string out(bound, '\0');
  const std::size_t rc = ZSTD_compress(out.data(), out.size(), input.data(), input.size(), kZstdCompressionLevel);
  if (ZSTD_isError(rc) != 0U) {
    return std::unexpected(Error{
        .code = ErrorCode::IoError,
        .sys_errno = 0,
        .message = std::format("zstd compression failed: {}", ZSTD_getErrorName(rc)),
    });
  }
  out.resize(rc);
  return out;
}

[[nodiscard]] Result<std::uint64_t> append_bytes_to_file(const std::string &path, std::string_view data) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open query log output file"});
  }

  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t n = ::write(fd, data.data() + written, data.size() - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      (void)::close(fd);
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to write query log batch"});
    }
    written += static_cast<std::size_t>(n);
  }

  struct stat st{};
  std::uint64_t final_size = 0;
  if (::fstat(fd, &st) == 0 && st.st_size > 0) {
    final_size = static_cast<std::uint64_t>(st.st_size);
  }

  if (::close(fd) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to close query log output file"});
  }
  return final_size;
}

void annotate_batch(std::vector<TaggedEntry> &batch, RuleAnnotator *annotator) {
  if (annotator == nullptr) {
    return;
  }
  std::vector<std::size_t> indices;
  std::vector<RuleLoc> locs;
  for (std::size_t i = 0; i < batch.size(); ++i) {
    const QueryLogEntry &entry = batch[i].entry;
    if (entry.has_rule_loc && entry.rule_text.empty()) {
      indices.push_back(i);
      locs.push_back(RuleLoc{.list_idx = entry.list_idx, .file_offset = entry.file_offset});
    }
  }
  if (locs.empty()) {
    return;
  }
  const std::vector<std::string> resolved = annotator->resolve_batch(locs);
  const std::size_t count = std::min(indices.size(), resolved.size());
  for (std::size_t i = 0; i < count; ++i) {
    if (!resolved[i].empty()) {
      batch[indices[i]].entry.rule_text = resolved[i];
    }
  }
}

[[nodiscard]] Status prepare_rotation_and_prune(const ResolvedLogPaths &paths, const QueryLogFlushOptions &opts,
                                                std::string_view today_utc, std::string &active_utc_date,
                                                std::string &last_prune_date) {
  bool rotated = false;
  if (active_utc_date.empty()) {
    struct stat st{};
    if (::stat(paths.active.c_str(), &st) == 0 && st.st_size > 0) {
      const std::string file_date = format_utc_date(st.st_mtime);
      if (file_date != today_utc) {
        if (const auto r = rotate_active_file(paths, file_date); !r) {
          return std::unexpected(r.error());
        }
        rotated = true;
      }
    }
    active_utc_date = std::string(today_utc);
  } else if (active_utc_date != today_utc) {
    if (const auto r = rotate_active_file(paths, active_utc_date); !r) {
      return std::unexpected(r.error());
    }
    active_utc_date = std::string(today_utc);
    rotated = true;
  }

  if (opts.max_bytes > 0) {
    struct stat st{};
    if (::stat(paths.active.c_str(), &st) == 0 && std::cmp_greater_equal(st.st_size, opts.max_bytes)) {
      if (const auto r = rotate_active_file(paths, today_utc); !r) {
        return std::unexpected(r.error());
      }
      rotated = true;
    }
  }

  if (opts.retention_days > 0 && (rotated || last_prune_date != today_utc)) {
    prune_rotated_logs(paths.stem, today_utc, opts.retention_days);
    last_prune_date = std::string(today_utc);
  }
  return {};
}

} // namespace NXDROP_TU
} // namespace

std::string escape_json_string(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 8);
  for (const char ch : input) {
    const auto c = static_cast<unsigned char>(ch);
    switch (ch) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\b':
      out += "\\b";
      break;
    case '\f':
      out += "\\f";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
    default:
      if (c < 0x20U) {
        out += std::format("\\u{:04x}", static_cast<unsigned int>(c));
      } else {
        out.push_back(ch);
      }
      break;
    }
  }
  return out;
}

std::string format_iso8601_utc(std::int64_t timestamp_ms) {
  std::int64_t secs = timestamp_ms / 1000;
  std::int64_t ms = timestamp_ms % 1000;
  if (ms < 0) {
    ms += 1000;
    --secs;
  }
  const auto sec_time = static_cast<std::time_t>(secs);
  std::tm utc{};
  (void)::gmtime_r(&sec_time, &utc);
  return std::format("{:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}.{:03d}Z", utc.tm_year + 1900, utc.tm_mon + 1,
                     utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec, ms);
}

std::string dns_qtype_name(std::uint16_t qtype) {
  switch (qtype) {
  case 1:
    return "A";
  case 2:
    return "NS";
  case 5:
    return "CNAME";
  case 6:
    return "SOA";
  case 12:
    return "PTR";
  case 15:
    return "MX";
  case 16:
    return "TXT";
  case 28:
    return "AAAA";
  case 33:
    return "SRV";
  case 64:
    return "SVCB";
  case 65:
    return "HTTPS";
  case 255:
    return "ANY";
  default:
    return std::format("TYPE{}", qtype);
  }
}

QueryLog::QueryLog(std::size_t capacity, std::size_t shard_count)
    : shard_count_(std::max<std::size_t>(1, shard_count)),
      per_shard_capacity_(
          std::max<std::size_t>(1, (std::max<std::size_t>(1, capacity) + shard_count_ - 1) / shard_count_)),
      capacity_(per_shard_capacity_ * shard_count_),
      shards_(std::make_unique<Shard[]>(shard_count_)) { // NOLINT(modernize-avoid-c-arrays)
  for (std::size_t i = 0; i < shard_count_; ++i) {
    shards_[i].ring.resize(per_shard_capacity_);
  }
}

void QueryLog::set_flush_notifier(std::function<void()> cb) {
  const std::scoped_lock lock(notifier_mu_);
  has_notifier_.store(static_cast<bool>(cb), std::memory_order_release);
  flush_notifier_ = std::move(cb);
}

void QueryLog::record(std::size_t worker_idx, const QueryLogRecordView &entry) {
  Shard &shard = shards_[worker_idx % shard_count_];
  bool should_notify = false;
  {
    const std::scoped_lock lock(shard.mu);
    const std::uint64_t seq = shard.total_written;
    InlineSlot &slot = shard.ring[static_cast<std::size_t>(seq % per_shard_capacity_)];
    slot.timestamp_ms = entry.timestamp_ms;
    slot.seq = seq;
    slot.latency_us = entry.latency_us;
    slot.file_offset = entry.file_offset;
    slot.qtype = entry.qtype;
    slot.list_idx = entry.list_idx;
    slot.client_ip_len = static_cast<std::uint8_t>(NXDROP_TU::copy_inline(slot.client_ip, entry.client_ip));
    slot.qname_len = static_cast<std::uint16_t>(NXDROP_TU::copy_inline(slot.qname, entry.qname));
    slot.rule_text_len = static_cast<std::uint8_t>(NXDROP_TU::copy_inline(slot.rule_text, entry.rule_text));
    slot.action = entry.action;
    slot.cache_status = entry.cache_status;
    slot.has_rule_loc = entry.has_rule_loc;
    ++shard.total_written;

    if (per_shard_capacity_ >= 4U && !shard.high_watermark_notified &&
        (shard.total_written - shard.flushed_seq) >= (per_shard_capacity_ * 3U / 4U)) {
      shard.high_watermark_notified = true;
      should_notify = true;
    }
  }

  if (should_notify && has_notifier_.load(std::memory_order_acquire)) {
    std::function<void()> cb;
    {
      const std::scoped_lock lock(notifier_mu_);
      cb = flush_notifier_;
    }
    if (cb) {
      cb();
    }
  }
}

void QueryLog::record(const QueryLogEntry &entry) {
  record(0, QueryLogRecordView{
                .timestamp_ms = entry.timestamp_ms,
                .client_ip = entry.client_ip,
                .qname = entry.qname,
                .qtype = entry.qtype,
                .action = entry.action,
                .cache_status = entry.cache_status,
                .latency_us = entry.latency_us,
                .list_idx = entry.list_idx,
                .file_offset = entry.file_offset,
                .rule_text = entry.rule_text,
                .has_rule_loc = entry.has_rule_loc,
            });
}

QueryLogEntry QueryLog::materialize(const InlineSlot &slot) {
  return QueryLogEntry{
      .timestamp_ms = slot.timestamp_ms,
      .client_ip = std::string(slot.client_ip.data(), slot.client_ip_len),
      .qname = std::string(slot.qname.data(), slot.qname_len),
      .qtype = slot.qtype,
      .action = slot.action,
      .cache_status = slot.cache_status,
      .latency_us = slot.latency_us,
      .list_idx = slot.list_idx,
      .file_offset = slot.file_offset,
      .rule_text = std::string(slot.rule_text.data(), slot.rule_text_len),
      .has_rule_loc = slot.has_rule_loc,
  };
}

std::vector<QueryLogEntry> QueryLog::recent(std::size_t limit) const {
  if (limit == 0) {
    return {};
  }

  std::vector<NXDROP_TU::TaggedEntry> collected;
  collected.reserve(std::min(capacity_, limit * shard_count_));

  for (std::size_t s = 0; s < shard_count_; ++s) {
    const Shard &shard = shards_[s];
    const std::scoped_lock lock(shard.mu);
    const auto live = static_cast<std::size_t>(std::min<std::uint64_t>(shard.total_written, per_shard_capacity_));
    const std::size_t take = std::min(limit, live);
    for (std::size_t i = 0; i < take; ++i) {
      const std::uint64_t seq = shard.total_written - 1U - i;
      const InlineSlot &slot = shard.ring[static_cast<std::size_t>(seq % per_shard_capacity_)];
      collected.push_back(NXDROP_TU::TaggedEntry{
          .seq = slot.seq,
          .shard_idx = s,
          .entry = materialize(slot),
      });
    }
  }

  std::ranges::sort(collected, NXDROP_TU::newest_first);
  if (collected.size() > limit) {
    collected.resize(limit);
  }

  std::vector<QueryLogEntry> out;
  out.reserve(collected.size());
  for (NXDROP_TU::TaggedEntry &item : collected) {
    out.push_back(std::move(item.entry));
  }
  return out;
}

Status QueryLog::flush_to_file(const std::string &path) const {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "query log flush path must not be empty"});
  }

  std::vector<NXDROP_TU::TaggedEntry> snapshot;
  for (std::size_t s = 0; s < shard_count_; ++s) {
    const Shard &shard = shards_[s];
    const std::scoped_lock lock(shard.mu);
    const std::uint64_t oldest_seq =
        (shard.total_written > per_shard_capacity_) ? (shard.total_written - per_shard_capacity_) : 0U;
    for (std::uint64_t seq = oldest_seq; seq < shard.total_written; ++seq) {
      const InlineSlot &slot = shard.ring[static_cast<std::size_t>(seq % per_shard_capacity_)];
      snapshot.push_back(NXDROP_TU::TaggedEntry{
          .seq = slot.seq,
          .shard_idx = s,
          .entry = materialize(slot),
      });
    }
  }

  std::ranges::sort(snapshot, NXDROP_TU::oldest_first);

  std::FILE *fp = std::fopen(path.c_str(), "wb");
  if (fp == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open query log output file"});
  }

  std::string buf;
  buf.reserve(snapshot.size() * 192U);
  for (const NXDROP_TU::TaggedEntry &item : snapshot) {
    NXDROP_TU::append_ndjson_line(buf, item.entry);
  }

  if (!buf.empty() && std::fwrite(buf.data(), 1, buf.size(), fp) != buf.size()) {
    const int err = errno;
    (void)std::fclose(fp);
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to write query log entry"});
  }

  if (std::fclose(fp) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to close query log output file"});
  }
  return {};
}

Result<std::size_t> QueryLog::flush_new(const QueryLogFlushOptions &opts) {
  if (opts.path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "query log flush path must not be empty"});
  }

  const std::scoped_lock flush_lock(flush_mu_);
  const NXDROP_TU::ResolvedLogPaths paths = NXDROP_TU::resolve_log_paths(opts.path, opts.compress);
  const std::string today_utc = NXDROP_TU::current_utc_date();

  if (const auto st = NXDROP_TU::prepare_rotation_and_prune(paths, opts, today_utc, active_utc_date_, last_prune_date_);
      !st) {
    return std::unexpected(st.error());
  }

  std::vector<NXDROP_TU::TaggedEntry> batch;
  for (std::size_t s = 0; s < shard_count_; ++s) {
    Shard &shard = shards_[s];
    const std::scoped_lock lock(shard.mu);
    const std::uint64_t pending = shard.total_written - shard.flushed_seq;
    if (pending > per_shard_capacity_) {
      dropped_on_flush_.fetch_add(pending - per_shard_capacity_, std::memory_order_relaxed);
    }
    const std::uint64_t oldest_seq =
        (shard.total_written > per_shard_capacity_) ? (shard.total_written - per_shard_capacity_) : 0U;
    const std::uint64_t start_seq = std::max(shard.flushed_seq, oldest_seq);
    for (std::uint64_t seq = start_seq; seq < shard.total_written; ++seq) {
      const InlineSlot &slot = shard.ring[static_cast<std::size_t>(seq % per_shard_capacity_)];
      batch.push_back(NXDROP_TU::TaggedEntry{
          .seq = slot.seq,
          .shard_idx = s,
          .entry = materialize(slot),
      });
    }
    shard.flushed_seq = shard.total_written;
    shard.high_watermark_notified = false;
  }

  if (batch.empty()) {
    return std::size_t{0};
  }

  std::ranges::sort(batch, NXDROP_TU::oldest_first);
  NXDROP_TU::annotate_batch(batch, opts.annotator);

  std::string ndjson;
  ndjson.reserve(batch.size() * 192U);
  for (const NXDROP_TU::TaggedEntry &item : batch) {
    NXDROP_TU::append_ndjson_line(ndjson, item.entry);
  }

  std::string compressed;
  std::string_view payload = ndjson;
  if (opts.compress) {
    auto comp = NXDROP_TU::compress_zstd_frame(ndjson);
    if (!comp) {
      return std::unexpected(comp.error());
    }
    compressed = std::move(*comp);
    payload = compressed;
  }

  const auto final_size = NXDROP_TU::append_bytes_to_file(paths.active, payload);
  if (!final_size) {
    return std::unexpected(final_size.error());
  }

  if (opts.max_bytes > 0 && *final_size >= opts.max_bytes) {
    if (const auto r = NXDROP_TU::rotate_active_file(paths, today_utc); !r) {
      return std::unexpected(r.error());
    }
    if (opts.retention_days > 0) {
      NXDROP_TU::prune_rotated_logs(paths.stem, today_utc, opts.retention_days);
      last_prune_date_ = today_utc;
    }
  }

  return batch.size();
}

Result<std::size_t> QueryLog::flush_new_to_file(const std::string &path) {
  return flush_new(QueryLogFlushOptions{
      .path = path,
      .compress = false,
      .max_bytes = 0,
      .retention_days = 0,
      .annotator = nullptr,
  });
}

std::size_t QueryLog::size() const noexcept {
  std::size_t total = 0;
  for (std::size_t s = 0; s < shard_count_; ++s) {
    const Shard &shard = shards_[s];
    const std::scoped_lock lock(shard.mu);
    total += static_cast<std::size_t>(std::min<std::uint64_t>(shard.total_written, per_shard_capacity_));
  }
  return total;
}

QueryLogFlusher::QueryLogFlusher(QueryLog &log, QueryLogFlushOptions options, std::uint32_t flush_interval_secs)
    : log_(log), options_(std::move(options)), flush_interval_secs_(flush_interval_secs) {}

QueryLogFlusher::~QueryLogFlusher() { stop(); }

void QueryLogFlusher::start() {
  if (options_.path.empty()) {
    return;
  }
  {
    const std::scoped_lock lock(mu_);
    if (running_) {
      return;
    }
    running_ = true;
    stop_requested_ = false;
    wake_requested_ = false;
  }
  log_.set_flush_notifier([this] { notify_flush(); });
  thread_ = std::thread([this] { run(); });
}

void QueryLogFlusher::stop() {
  {
    const std::scoped_lock lock(mu_);
    if (!running_) {
      return;
    }
    stop_requested_ = true;
  }
  log_.set_flush_notifier({});
  cv_.notify_one();
  if (thread_.joinable()) {
    thread_.join();
  }
  const std::scoped_lock lock(mu_);
  running_ = false;
}

void QueryLogFlusher::notify_flush() {
  {
    const std::scoped_lock lock(mu_);
    wake_requested_ = true;
  }
  cv_.notify_one();
}

void QueryLogFlusher::run() {
  while (true) {
    {
      std::unique_lock lock(mu_);
      if (flush_interval_secs_ > 0) {
        cv_.wait_for(lock, std::chrono::seconds(flush_interval_secs_),
                     [this] { return stop_requested_ || wake_requested_; });
      } else {
        cv_.wait(lock, [this] { return stop_requested_ || wake_requested_; });
      }
      wake_requested_ = false;
      if (stop_requested_) {
        break;
      }
    }
    if (const auto flushed = log_.flush_new(options_); !flushed) {
      std::println(stderr, "nxdrop: query log flush failed: {}", flushed.error().message);
    }
  }
  if (const auto flushed = log_.flush_new(options_); !flushed) {
    std::println(stderr, "nxdrop: final query log flush failed: {}", flushed.error().message);
  }
}

} // namespace nxdrop
