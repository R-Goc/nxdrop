#include <obs/QueryLog.hpp>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <format>
#include <tuple>
#include <unistd.h>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

template <std::size_t N>
[[nodiscard]] std::size_t copy_inline(std::array<char, N> &dst, std::string_view src) noexcept {
  return src.copy(dst.data(), N);
}

void append_ndjson_line(std::string &out, const QueryLogEntry &e) {
  out += std::format("{{\"timestamp_ms\":{},\"client_ip\":\"{}\",\"qname\":\"{}\",\"qtype\":{},"
                     "\"action\":\"{}\",\"cache_status\":\"{}\",\"latency_us\":{},\"list_idx\":{},"
                     "\"file_offset\":{},\"rule_text\":\"{}\"}}\n",
                     e.timestamp_ms, escape_json_string(e.client_ip), escape_json_string(e.qname), e.qtype,
                     match_action_name(e.action), cache_status_name(e.cache_status), e.latency_us, e.list_idx,
                     e.file_offset, escape_json_string(e.rule_text));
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

void QueryLog::record(std::size_t worker_idx, const QueryLogRecordView &entry) {
  Shard &shard = shards_[worker_idx % shard_count_];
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

Result<std::size_t> QueryLog::flush_new_to_file(const std::string &path) {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "query log flush path must not be empty"});
  }

  std::vector<NXDROP_TU::TaggedEntry> batch;
  for (std::size_t s = 0; s < shard_count_; ++s) {
    Shard &shard = shards_[s];
    const std::scoped_lock lock(shard.mu);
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
  }

  if (batch.empty()) {
    return std::size_t{0};
  }

  std::ranges::sort(batch, NXDROP_TU::oldest_first);

  std::string buf;
  buf.reserve(batch.size() * 192U);
  for (const NXDROP_TU::TaggedEntry &item : batch) {
    NXDROP_TU::append_ndjson_line(buf, item.entry);
  }

  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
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
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to write query log batch"});
    }
    written += static_cast<std::size_t>(n);
  }

  if (::close(fd) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to close query log output file"});
  }
  return batch.size();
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

} // namespace nxdrop
