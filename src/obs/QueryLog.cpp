// SPDX-License-Identifier: BSD-3-Clause

#include <obs/QueryLog.hpp>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <limits>
#include <optional>
#include <print>
#include <queue>
#include <rules/RuleAnnotator.hpp>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>
#include <unordered_map>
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

void append_tsv_field(std::string &out, std::string_view sv) {
  for (const char ch : sv) {
    if (ch == '\t' || ch == '\r' || ch == '\n') {
      out.push_back(' ');
    } else {
      out.push_back(ch);
    }
  }
}

void append_tsv_line(std::string &out, const QueryLogEntry &e) {
  out += format_iso8601_utc(e.timestamp_ms);
  out.push_back('\t');
  append_tsv_field(out, e.client_ip);
  out.push_back('\t');
  append_tsv_field(out, e.qname);
  out.push_back('\t');
  out += dns_qtype_name(e.qtype);
  out.push_back('\t');
  out += match_action_name(e.action);
  out.push_back('\t');
  out += cache_status_name(e.cache_status);
  out.push_back('\t');
  out += std::to_string(e.latency_us);
  out.push_back('\t');
  append_tsv_field(out, e.rule_text);
  out.push_back('\n');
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
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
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

constexpr std::size_t kMinSearchLimit = 1;
constexpr std::size_t kMaxSearchLimit = 1000;
constexpr std::size_t kMaxSearchWindow = 100000;
constexpr std::size_t kReadChunkBytes = std::size_t{64} * 1024U;
constexpr std::size_t kMaxLineCarryBytes = std::size_t{64} * 1024U;

[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool icontains_ascii(std::string_view haystack, std::string_view needle) noexcept {
  if (needle.empty()) {
    return true;
  }
  if (needle.size() > haystack.size()) {
    return false;
  }
  for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
    bool match = true;
    for (std::size_t j = 0; j < needle.size(); ++j) {
      if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
          std::tolower(static_cast<unsigned char>(needle[j]))) {
        match = false;
        break;
      }
    }
    if (match) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] bool parse_uint_exact(std::string_view sv, std::uint64_t &out) noexcept {
  if (sv.empty()) {
    return false;
  }
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), out);
  return ec == std::errc{} && ptr == sv.data() + sv.size();
}

[[nodiscard]] std::optional<std::int64_t> parse_iso8601_utc(std::string_view sv) noexcept {
  // Expected: YYYY-MM-DDTHH:MM:SS.mmmZ (24 chars) or YYYY-MM-DDTHH:MM:SSZ (20 chars).
  if (sv.size() != 24U && sv.size() != 20U) {
    return std::nullopt;
  }
  if (sv[10] != 'T' || sv[13] != ':' || sv[16] != ':' || sv.back() != 'Z') {
    return std::nullopt;
  }
  const auto days = parse_date_days(sv.substr(0, 10));
  if (!days.has_value()) {
    return std::nullopt;
  }
  std::uint64_t hour = 0;
  std::uint64_t minute = 0;
  std::uint64_t second = 0;
  std::uint64_t ms = 0;
  if (!parse_uint_exact(sv.substr(11, 2), hour) || !parse_uint_exact(sv.substr(14, 2), minute) ||
      !parse_uint_exact(sv.substr(17, 2), second)) {
    return std::nullopt;
  }
  if (hour > 23U || minute > 59U || second > 60U) {
    return std::nullopt;
  }
  if (sv.size() == 24U && (sv[19] != '.' || !parse_uint_exact(sv.substr(20, 3), ms) || ms > 999U)) {
    return std::nullopt;
  }
  const std::int64_t total_secs = (*days * 86400LL) + (static_cast<std::int64_t>(hour) * 3600LL) +
                                  (static_cast<std::int64_t>(minute) * 60LL) + static_cast<std::int64_t>(second);
  return (total_secs * 1000LL) + static_cast<std::int64_t>(ms);
}

[[nodiscard]] std::uint16_t parse_dns_qtype_name(std::string_view sv) noexcept {
  if (sv == "A") {
    return 1;
  }
  if (sv == "NS") {
    return 2;
  }
  if (sv == "CNAME") {
    return 5;
  }
  if (sv == "SOA") {
    return 6;
  }
  if (sv == "PTR") {
    return 12;
  }
  if (sv == "MX") {
    return 15;
  }
  if (sv == "TXT") {
    return 16;
  }
  if (sv == "AAAA") {
    return 28;
  }
  if (sv == "SRV") {
    return 33;
  }
  if (sv == "SVCB") {
    return 64;
  }
  if (sv == "HTTPS") {
    return 65;
  }
  if (sv == "ANY") {
    return 255;
  }
  if (sv.starts_with("TYPE")) {
    sv.remove_prefix(4);
  }
  std::uint64_t num = 0;
  if (parse_uint_exact(sv, num) && num <= 65535U) {
    return static_cast<std::uint16_t>(num);
  }
  return 0;
}

[[nodiscard]] std::optional<MatchAction> parse_match_action(std::string_view sv) noexcept {
  if (iequals_ascii(sv, "allow")) {
    return MatchAction::Allow;
  }
  if (iequals_ascii(sv, "block")) {
    return MatchAction::Block;
  }
  if (iequals_ascii(sv, "rewrite")) {
    return MatchAction::Rewrite;
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<CacheLookupStatus> parse_cache_status(std::string_view sv) noexcept {
  if (iequals_ascii(sv, "miss")) {
    return CacheLookupStatus::Miss;
  }
  if (iequals_ascii(sv, "hit")) {
    return CacheLookupStatus::Hit;
  }
  if (iequals_ascii(sv, "stale")) {
    return CacheLookupStatus::StaleHit;
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<QueryLogEntry> parse_tsv_line(std::string_view line) {
  if (!line.empty() && line.back() == '\r') {
    line.remove_suffix(1);
  }
  if (line.empty()) {
    return std::nullopt;
  }

  std::array<std::string_view, 8> fields{};
  std::size_t pos = 0;
  for (std::size_t i = 0; i < 7U; ++i) {
    const std::size_t tab = line.find('\t', pos);
    if (tab == std::string_view::npos) {
      return std::nullopt;
    }
    fields[i] = line.substr(pos, tab - pos);
    pos = tab + 1U;
  }
  fields[7] = line.substr(pos);

  const auto ts = parse_iso8601_utc(fields[0]);
  const auto act = parse_match_action(fields[4]);
  const auto cache = parse_cache_status(fields[5]);
  std::uint64_t latency_us = 0;
  if (!ts.has_value() || !act.has_value() || !cache.has_value() || !parse_uint_exact(fields[6], latency_us)) {
    return std::nullopt;
  }

  return QueryLogEntry{
      .timestamp_ms = *ts,
      .client_ip = std::string(fields[1]),
      .qname = std::string(fields[2]),
      .qtype = parse_dns_qtype_name(fields[3]),
      .action = *act,
      .cache_status = *cache,
      .latency_us = latency_us,
      .list_idx = 0,
      .file_offset = 0,
      .rule_text = std::string(fields[7]),
      .has_rule_loc = false,
  };
}

[[nodiscard]] bool matches_search_filter(const QueryLogEntry &e, const QueryLogSearchFilter &filter) noexcept {
  if (filter.since_ms > 0 && e.timestamp_ms < filter.since_ms) {
    return false;
  }
  if (filter.until_ms > 0 && e.timestamp_ms > filter.until_ms) {
    return false;
  }
  if (!filter.action.empty() && !iequals_ascii(match_action_name(e.action), filter.action)) {
    return false;
  }
  if (!filter.cache_status.empty() && !iequals_ascii(cache_status_name(e.cache_status), filter.cache_status)) {
    return false;
  }
  if (!filter.qname_substr.empty() && !icontains_ascii(e.qname, filter.qname_substr)) {
    return false;
  }
  if (!filter.client_ip.empty() && !icontains_ascii(e.client_ip, filter.client_ip)) {
    return false;
  }
  if (!filter.any_substr.empty() && !icontains_ascii(e.qname, filter.any_substr) &&
      !icontains_ascii(e.client_ip, filter.any_substr) && !icontains_ascii(e.rule_text, filter.any_substr)) {
    return false;
  }
  return true;
}

[[nodiscard]] bool is_matching_rotated_name(std::string_view name, std::string_view base_name,
                                            std::string_view base_stem, std::string_view base_ext) noexcept {
  if (name == base_name ||
      (name.size() == base_name.size() + 4U && name.starts_with(base_name) && name.ends_with(".zst"))) {
    return true;
  }

  // QueryLog::flush_new rotated format: <base_name>.YYYY-MM-DD[.<seq>][.zst]
  if (name.size() >= base_name.size() + 11U && name.starts_with(base_name) && name[base_name.size()] == '.') {
    const std::string_view suffix = name.substr(base_name.size() + 1U);
    if (parse_date_days(suffix.substr(0, 10)).has_value() &&
        (suffix.size() == 10U || suffix[10] == '.' || suffix[10] == '-')) {
      return true;
    }
  }

  // Alternate rotated format: <base_stem>.YYYY-MM-DD*<base_ext>[.zst]
  if (!base_ext.empty() && name.size() >= base_stem.size() + 11U + base_ext.size() && name.starts_with(base_stem) &&
      name[base_stem.size()] == '.') {
    const std::string_view suffix = name.substr(base_stem.size() + 1U);
    if (parse_date_days(suffix.substr(0, 10)).has_value() &&
        (suffix.size() > 10U && (suffix[10] == '.' || suffix[10] == '-'))) {
      std::string_view tail = suffix;
      if (tail.ends_with(".zst")) {
        tail.remove_suffix(4U);
      }
      if (tail.ends_with(base_ext)) {
        return true;
      }
    }
  }
  return false;
}

[[nodiscard]] std::vector<std::filesystem::path> discover_disk_log_files(std::string_view disk_log_path) {
  if (disk_log_path.empty()) {
    return {};
  }

  std::string stem_str(disk_log_path);
  constexpr std::string_view kZstExt = ".zst";
  if (stem_str.ends_with(kZstExt)) {
    stem_str.resize(stem_str.size() - kZstExt.size());
  }

  const std::filesystem::path stem_fs(stem_str);
  const std::filesystem::path parent = stem_fs.has_parent_path() ? stem_fs.parent_path() : std::filesystem::path(".");
  const std::string base_name = stem_fs.filename().string();
  if (base_name.empty()) {
    return {};
  }

  std::string_view base_stem = base_name;
  std::string_view base_ext;
  if (const std::size_t dot = base_name.rfind('.'); dot != std::string::npos && dot > 0U) {
    base_stem = std::string_view(base_name).substr(0, dot);
    base_ext = std::string_view(base_name).substr(dot);
  }

  std::vector<std::filesystem::path> files;
  std::error_code ec;
  const std::filesystem::directory_iterator it(parent, ec);
  if (ec) {
    return {};
  }

  for (const std::filesystem::directory_entry &entry : it) {
    std::error_code entry_ec;
    if (!entry.is_regular_file(entry_ec) || entry_ec) {
      continue;
    }
    const std::string name = entry.path().filename().string();
    if (is_matching_rotated_name(name, base_name, base_stem, base_ext)) {
      files.push_back(entry.path());
    }
  }
  std::ranges::sort(files);
  return files;
}

class LineSplitter {
public:
  template <typename Fn> void feed(std::string_view chunk, Fn &&on_line) {
    std::size_t start = 0;
    while (start < chunk.size()) {
      const std::size_t nl = chunk.find('\n', start);
      if (nl == std::string_view::npos) {
        const std::string_view rem = chunk.substr(start);
        if (!discard_line_) {
          if (carry_.size() + rem.size() <= kMaxLineCarryBytes) {
            carry_.append(rem);
          } else {
            carry_.clear();
            discard_line_ = true;
          }
        }
        return;
      }

      const std::string_view piece = chunk.substr(start, nl - start);
      if (discard_line_) {
        discard_line_ = false;
      } else if (carry_.empty()) {
        on_line(piece);
      } else {
        if (carry_.size() + piece.size() <= kMaxLineCarryBytes) {
          carry_.append(piece);
          on_line(carry_);
        }
        carry_.clear();
      }
      start = nl + 1U;
    }
  }

  template <typename Fn> void finish(Fn &&on_line) {
    if (!discard_line_ && !carry_.empty()) {
      on_line(carry_);
    }
    carry_.clear();
    discard_line_ = false;
  }

private:
  std::string carry_;
  bool discard_line_{false};
};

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

struct ZstdDStreamGuard {
  ZSTD_DStream *ds{nullptr};
  explicit ZstdDStreamGuard(ZSTD_DStream *d) noexcept : ds(d) {}
  ~ZstdDStreamGuard() {
    if (ds != nullptr) {
      (void)ZSTD_freeDStream(ds);
    }
  }
  ZstdDStreamGuard(const ZstdDStreamGuard &) = delete;
  ZstdDStreamGuard &operator=(const ZstdDStreamGuard &) = delete;
  ZstdDStreamGuard(ZstdDStreamGuard &&) = delete;
  ZstdDStreamGuard &operator=(ZstdDStreamGuard &&) = delete;
};

template <typename Fn> void stream_plain_file(int fd, Fn &&on_line) {
  std::vector<char> buf(kReadChunkBytes);
  LineSplitter splitter;
  while (true) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return;
    }
    if (n == 0) {
      break;
    }
    splitter.feed(std::string_view(buf.data(), static_cast<std::size_t>(n)), on_line);
  }
  splitter.finish(on_line);
}

template <typename Fn> void stream_zstd_file(int fd, Fn &&on_line) {
  const ZstdDStreamGuard dstream(ZSTD_createDStream());
  if (dstream.ds == nullptr) {
    return;
  }

  std::vector<char> in_chunk(kReadChunkBytes);
  std::vector<char> out_chunk(kReadChunkBytes);
  LineSplitter splitter;

  while (true) {
    const ssize_t n = ::read(fd, in_chunk.data(), in_chunk.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return;
    }
    if (n == 0) {
      break;
    }

    ZSTD_inBuffer in_buf{.src = in_chunk.data(), .size = static_cast<std::size_t>(n), .pos = 0};
    while (in_buf.pos < in_buf.size) {
      const std::size_t prev_pos = in_buf.pos;
      ZSTD_outBuffer out_buf{.dst = out_chunk.data(), .size = out_chunk.size(), .pos = 0};
      const std::size_t rc = ZSTD_decompressStream(dstream.ds, &out_buf, &in_buf);
      if (ZSTD_isError(rc) != 0U) {
        return;
      }
      if (out_buf.pos > 0U) {
        splitter.feed(std::string_view(out_chunk.data(), out_buf.pos), on_line);
      }
      if (out_buf.pos == 0U && in_buf.pos == prev_pos) {
        break;
      }
    }
  }
  splitter.finish(on_line);
}

template <typename Fn> void stream_log_file(const std::filesystem::path &path, Fn &&on_line) {
  const FdGuard fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
  if (fd.fd < 0) {
    return;
  }
  const std::string name = path.filename().string();
  if (name.ends_with(".zst")) {
    stream_zstd_file(fd.fd, on_line);
  } else {
    stream_plain_file(fd.fd, on_line);
  }
}

struct EntryDedupKey {
  std::int64_t timestamp_ms{0};
  std::uint16_t qtype{0};
  MatchAction action{MatchAction::Allow};
  CacheLookupStatus cache_status{CacheLookupStatus::Miss};
  std::uint64_t latency_us{0};
  std::string client_ip;
  std::string qname;

  [[nodiscard]] bool operator==(const EntryDedupKey &) const = default;
};

struct EntryDedupKeyHash {
  [[nodiscard]] std::size_t operator()(const EntryDedupKey &k) const noexcept {
    std::size_t h = std::hash<std::int64_t>{}(k.timestamp_ms);
    const auto combine = [&h](std::size_t v) noexcept { h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6U) + (h >> 2U); };
    combine(std::hash<std::uint16_t>{}(k.qtype));
    combine(std::hash<std::uint8_t>{}(static_cast<std::uint8_t>(k.action)));
    combine(std::hash<std::uint8_t>{}(static_cast<std::uint8_t>(k.cache_status)));
    combine(std::hash<std::uint64_t>{}(k.latency_us));
    combine(std::hash<std::string>{}(k.client_ip));
    combine(std::hash<std::string>{}(k.qname));
    return h;
  }
};

[[nodiscard]] EntryDedupKey make_dedup_key(const QueryLogEntry &e) {
  return EntryDedupKey{
      .timestamp_ms = e.timestamp_ms,
      .qtype = e.qtype,
      .action = e.action,
      .cache_status = e.cache_status,
      .latency_us = e.latency_us,
      .client_ip = e.client_ip,
      .qname = e.qname,
  };
}

struct RankedEntry {
  std::int64_t timestamp_ms{0};
  std::uint64_t order{0};
  std::size_t shard_idx{0};
  QueryLogEntry entry;
};

// Min-heap comparator: returns true when `a` is NEWER than `b`, so `top()` is the OLDEST kept entry.
struct NewerBeforeOlder {
  [[nodiscard]] bool operator()(const RankedEntry &a, const RankedEntry &b) const noexcept {
    return std::tie(a.timestamp_ms, a.order, a.shard_idx) > std::tie(b.timestamp_ms, b.order, b.shard_idx);
  }
};

class TopKCollector {
public:
  explicit TopKCollector(std::size_t max_keep) : max_keep_(max_keep) {}

  void push(RankedEntry item) {
    ++total_matched_;
    if (max_keep_ == 0U) {
      return;
    }
    if (heap_.size() < max_keep_) {
      heap_.push(std::move(item));
      return;
    }
    if (NewerBeforeOlder{}(item, heap_.top())) {
      heap_.pop();
      heap_.push(std::move(item));
    }
  }

  [[nodiscard]] std::size_t total_matched() const noexcept { return total_matched_; }

  [[nodiscard]] std::vector<QueryLogEntry> extract_page(std::size_t offset, std::size_t limit) {
    std::vector<RankedEntry> items;
    items.reserve(heap_.size());
    while (!heap_.empty()) {
      items.push_back(
          std::move(const_cast<RankedEntry &>(heap_.top()))); // NOLINT(cppcoreguidelines-pro-type-const-cast)
      heap_.pop();
    }
    std::ranges::sort(items, NewerBeforeOlder{});
    if (offset >= items.size()) {
      return {};
    }
    const std::size_t end = std::min(items.size(), offset + limit);
    std::vector<QueryLogEntry> out;
    out.reserve(end - offset);
    for (std::size_t i = offset; i < end; ++i) {
      out.push_back(std::move(items[i].entry));
    }
    return out;
  }

private:
  std::size_t max_keep_{0};
  std::size_t total_matched_{0};
  std::priority_queue<RankedEntry, std::vector<RankedEntry>, NewerBeforeOlder> heap_;
};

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

QueryLogSearchResult QueryLog::search(const QueryLogSearchFilter &filter, std::string_view disk_log_path) const {
  const std::size_t clamped_limit =
      std::clamp<std::size_t>(filter.limit, NXDROP_TU::kMinSearchLimit, NXDROP_TU::kMaxSearchLimit);
  const std::size_t offset = filter.offset;
  const std::size_t desired_window = (offset > std::numeric_limits<std::size_t>::max() - clamped_limit)
                                         ? NXDROP_TU::kMaxSearchWindow
                                         : std::min<std::size_t>(offset + clamped_limit, NXDROP_TU::kMaxSearchWindow);
  const std::size_t max_keep = (offset < NXDROP_TU::kMaxSearchWindow) ? desired_window : 0U;

  // 1. Collect matching in-memory entries across all shards.
  std::vector<NXDROP_TU::RankedEntry> mem_matches;
  for (std::size_t s = 0; s < shard_count_; ++s) {
    const Shard &shard = shards_[s];
    const std::scoped_lock lock(shard.mu);
    const std::uint64_t oldest_seq =
        (shard.total_written > per_shard_capacity_) ? (shard.total_written - per_shard_capacity_) : 0U;
    for (std::uint64_t seq = oldest_seq; seq < shard.total_written; ++seq) {
      const InlineSlot &slot = shard.ring[static_cast<std::size_t>(seq % per_shard_capacity_)];
      QueryLogEntry entry = materialize(slot);
      if (NXDROP_TU::matches_search_filter(entry, filter)) {
        mem_matches.push_back(NXDROP_TU::RankedEntry{
            .timestamp_ms = entry.timestamp_ms,
            .order = slot.seq,
            .shard_idx = s,
            .entry = std::move(entry),
        });
      }
    }
  }

  NXDROP_TU::TopKCollector collector(max_keep);
  bool searched_disk = false;

  // 2. Discover and stream matching disk log files (active + rotated, plain + .zst).
  const std::vector<std::filesystem::path> disk_files = NXDROP_TU::discover_disk_log_files(disk_log_path);
  if (!disk_files.empty()) {
    searched_disk = true;

    std::unordered_map<NXDROP_TU::EntryDedupKey, std::vector<std::size_t>, NXDROP_TU::EntryDedupKeyHash> mem_index_map;
    mem_index_map.reserve(mem_matches.size());
    for (std::size_t i = 0; i < mem_matches.size(); ++i) {
      mem_index_map[NXDROP_TU::make_dedup_key(mem_matches[i].entry)].push_back(i);
    }

    std::uint64_t disk_order = 0;
    for (const std::filesystem::path &file_path : disk_files) {
      NXDROP_TU::stream_log_file(file_path, [&](std::string_view line) {
        auto parsed = NXDROP_TU::parse_tsv_line(line);
        if (!parsed.has_value() || !NXDROP_TU::matches_search_filter(*parsed, filter)) {
          return;
        }
        const auto it = mem_index_map.find(NXDROP_TU::make_dedup_key(*parsed));
        if (it != mem_index_map.end() && !it->second.empty()) {
          const std::size_t idx = it->second.back();
          it->second.pop_back();
          if (mem_matches[idx].entry.rule_text.empty() && !parsed->rule_text.empty()) {
            mem_matches[idx].entry.rule_text = std::move(parsed->rule_text);
          }
          return;
        }
        const std::int64_t ts = parsed->timestamp_ms;
        collector.push(NXDROP_TU::RankedEntry{
            .timestamp_ms = ts,
            .order = disk_order++,
            .shard_idx = 0,
            .entry = std::move(*parsed),
        });
      });
    }
  }

  // 3. Push in-memory matches into the top-K collector.
  for (NXDROP_TU::RankedEntry &item : mem_matches) {
    collector.push(std::move(item));
  }

  QueryLogSearchResult result;
  result.total_matched = collector.total_matched();
  result.entries = collector.extract_page(offset, clamped_limit);
  const std::size_t searchable_total = std::min(result.total_matched, NXDROP_TU::kMaxSearchWindow);
  result.has_more = (offset < searchable_total) && ((offset + result.entries.size()) < searchable_total);
  result.searched_disk = searched_disk;
  return result;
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

  std::string buf;
  buf.reserve(snapshot.size() * 192U);
  for (const NXDROP_TU::TaggedEntry &item : snapshot) {
    NXDROP_TU::append_tsv_line(buf, item.entry);
  }

  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open query log output file"});
  }

  std::size_t written = 0;
  while (written < buf.size()) {
    const ssize_t n = ::write(fd, buf.data() + written, buf.size() - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      (void)::close(fd);
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to write query log entry"});
    }
    written += static_cast<std::size_t>(n);
  }

  if (::close(fd) != 0) {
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
    NXDROP_TU::append_tsv_line(ndjson, item.entry);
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
