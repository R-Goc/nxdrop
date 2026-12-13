#include <obs/QueryLog.hpp>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <format>

namespace nxdrop {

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

QueryLog::QueryLog(std::size_t capacity) : capacity_(std::max<std::size_t>(1, capacity)), ring_(capacity_) {}

void QueryLog::record(QueryLogEntry entry) {
  const std::scoped_lock lock(mu_);
  ring_[write_idx_] = std::move(entry);
  write_idx_ = (write_idx_ + 1) % capacity_;
  if (count_ < capacity_) {
    ++count_;
  }
}

std::vector<QueryLogEntry> QueryLog::recent(std::size_t limit) const {
  const std::scoped_lock lock(mu_);
  const std::size_t n = std::min(limit, count_);
  std::vector<QueryLogEntry> out;
  out.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    const std::size_t idx = (write_idx_ + capacity_ - 1 - i) % capacity_;
    out.push_back(ring_[idx]);
  }
  return out;
}

Status QueryLog::flush_to_file(const std::string &path) const {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "query log flush path must not be empty"});
  }

  std::vector<QueryLogEntry> snapshot;
  {
    const std::scoped_lock lock(mu_);
    snapshot.reserve(count_);
    const std::size_t oldest = (count_ == capacity_) ? write_idx_ : 0;
    for (std::size_t i = 0; i < count_; ++i) {
      snapshot.push_back(ring_[(oldest + i) % capacity_]);
    }
  }

  std::FILE *fp = std::fopen(path.c_str(), "wb");
  if (fp == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open query log output file"});
  }

  for (const QueryLogEntry &e : snapshot) {
    const std::string line = std::format("{{\"timestamp_ms\":{},\"client_ip\":\"{}\",\"qname\":\"{}\",\"qtype\":{},"
                                         "\"action\":\"{}\",\"cache_status\":\"{}\",\"latency_us\":{},\"list_idx\":{},"
                                         "\"file_offset\":{},\"rule_text\":\"{}\"}}\n",
                                         e.timestamp_ms, escape_json_string(e.client_ip), escape_json_string(e.qname),
                                         e.qtype, match_action_name(e.action), cache_status_name(e.cache_status),
                                         e.latency_us, e.list_idx, e.file_offset, escape_json_string(e.rule_text));
    if (std::fwrite(line.data(), 1, line.size(), fp) != line.size()) {
      const int err = errno;
      (void)std::fclose(fp);
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to write query log entry"});
    }
  }

  if (std::fclose(fp) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to close query log output file"});
  }
  return {};
}

std::size_t QueryLog::size() const noexcept {
  const std::scoped_lock lock(mu_);
  return count_;
}

} // namespace nxdrop
