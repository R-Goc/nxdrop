// SPDX-License-Identifier: BSD-3-Clause

#include <rules/RuleAnnotator.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <string_view>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

[[nodiscard]] std::uint64_t hash_rule_loc(RuleLoc loc) noexcept {
  std::uint64_t x = loc.file_offset ^ (static_cast<std::uint64_t>(loc.list_idx) * 0x9E3779B97F4A7C15ULL);
  x ^= x >> 30U;
  x *= 0xBF58476D1CE4E5B9ULL;
  x ^= x >> 27U;
  x *= 0x94D049BB133111EBULL;
  x ^= x >> 31U;
  return x;
}

struct RuleLocHash {
  [[nodiscard]] std::size_t operator()(RuleLoc loc) const noexcept {
    return static_cast<std::size_t>(hash_rule_loc(loc));
  }
};

[[nodiscard]] std::string extract_trimmed_line(std::span<const char> data) {
  std::size_t len = 0;
  while (len < data.size()) {
    const char c = data[len];
    if (c == '\n' || c == '\r' || c == '\0') {
      break;
    }
    ++len;
  }
  return {data.data(), len};
}

[[nodiscard]] std::string pread_rule_line(int fd, std::uint64_t offset, std::vector<char> &scratch) {
  ssize_t n = 0;
  do {
    n = ::pread(fd, scratch.data(), scratch.size(), static_cast<off_t>(offset));
  } while (n < 0 && errno == EINTR);
  if (n <= 0) {
    return {};
  }
  return extract_trimmed_line(std::span<const char>(scratch.data(), static_cast<std::size_t>(n)));
}

} // namespace NXDROP_TU
} // namespace

RuleAnnotator::FileTable::~FileTable() {
  for (const int fd : fds) {
    if (fd >= 0) {
      ::close(fd);
    }
  }
}

Result<std::unique_ptr<RuleAnnotator>> RuleAnnotator::create(const RuleAnnotatorConfig &config) {
  if (config.num_sets == 0 || config.max_line_bytes == 0) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "RuleAnnotator config sizes must be non-zero"});
  }

  auto annotator = std::unique_ptr<RuleAnnotator>(new RuleAnnotator());
  annotator->config_ = config;
  annotator->sets_.resize(config.num_sets);
  annotator->files_ = std::make_shared<FileTable>();
  return annotator;
}

Status RuleAnnotator::set_list_files(const std::vector<std::string> &paths) {
  auto next_table = std::make_shared<FileTable>();
  next_table->fds.reserve(paths.size());

  for (const std::string &path : paths) {
    if (path.empty()) {
      next_table->fds.push_back(-1);
      continue;
    }
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      const int err = errno;
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to open filter list backing file"});
    }
    next_table->fds.push_back(fd);
  }

  // Keep old_table alive until after releasing mu_ so closing old fds happens outside the lock
  // (or immediately when the last concurrent reader drops its shared_ptr).
  std::shared_ptr<const FileTable> old_table;
  {
    const std::scoped_lock lock(mu_);
    old_table = std::move(files_);
    files_ = std::move(next_table);
    for (CacheSet &set : sets_) {
      for (CacheSlot &slot : set.slots) {
        slot.valid = false;
        slot.ref_bit = false;
        slot.line.clear();
      }
      set.clock_hand = 0;
    }
  }
  return {};
}

std::size_t RuleAnnotator::set_index(RuleLoc loc) const noexcept {
  return static_cast<std::size_t>(NXDROP_TU::hash_rule_loc(loc)) % sets_.size();
}

const std::string *RuleAnnotator::cache_lookup_locked(RuleLoc loc) noexcept {
  CacheSet &set = sets_[set_index(loc)];
  for (CacheSlot &slot : set.slots) {
    if (slot.valid && slot.key == loc) {
      slot.ref_bit = true;
      return &slot.line;
    }
  }
  return nullptr;
}

void RuleAnnotator::cache_insert_locked(RuleLoc loc, std::string line) {
  CacheSet &set = sets_[set_index(loc)];
  for (CacheSlot &slot : set.slots) {
    if (slot.valid && slot.key == loc) {
      slot.line = std::move(line);
      slot.ref_bit = true;
      return;
    }
  }
  for (CacheSlot &slot : set.slots) {
    if (!slot.valid) {
      slot.key = loc;
      slot.line = std::move(line);
      slot.valid = true;
      slot.ref_bit = true;
      return;
    }
  }

  while (true) {
    CacheSlot &slot = set.slots[set.clock_hand];
    set.clock_hand = static_cast<std::uint8_t>((set.clock_hand + 1U) % kWays);
    if (!slot.ref_bit) {
      slot.key = loc;
      slot.line = std::move(line);
      slot.valid = true;
      slot.ref_bit = true;
      return;
    }
    slot.ref_bit = false;
  }
}

std::vector<std::string> RuleAnnotator::resolve_batch(std::span<const RuleLoc> locs) {
  std::vector<std::string> results(locs.size());
  if (locs.empty()) {
    return results;
  }

  std::shared_ptr<const FileTable> table;
  std::vector<PendingMiss> misses;
  std::unordered_map<RuleLoc, std::size_t, NXDROP_TU::RuleLocHash> miss_map;

  {
    const std::scoped_lock lock(mu_);
    table = files_;
    for (std::size_t i = 0; i < locs.size(); ++i) {
      const RuleLoc loc = locs[i];
      if (const std::string *hit = cache_lookup_locked(loc); hit != nullptr) {
        cache_hits_.fetch_add(1, std::memory_order_relaxed);
        results[i] = *hit;
        continue;
      }

      cache_misses_.fetch_add(1, std::memory_order_relaxed);
      if (table == nullptr || loc.list_idx >= table->fds.size() || table->fds[loc.list_idx] < 0) {
        continue;
      }

      if (const auto it = miss_map.find(loc); it != miss_map.end()) {
        misses[it->second].out_indices.push_back(i);
      } else {
        miss_map.emplace(loc, misses.size());
        misses.push_back(PendingMiss{.loc = loc, .out_indices = {i}});
      }
    }
  }

  if (misses.empty()) {
    return results;
  }

  // Perform all pread() syscalls outside mu_ using the pinned FileTable snapshot.
  std::vector<char> scratch(config_.max_line_bytes);
  std::vector<std::string> resolved_lines;
  resolved_lines.reserve(misses.size());
  for (const PendingMiss &pm : misses) {
    const int fd = table->fds[pm.loc.list_idx];
    std::string line = NXDROP_TU::pread_rule_line(fd, pm.loc.file_offset, scratch);
    for (const std::size_t out_idx : pm.out_indices) {
      results[out_idx] = line;
    }
    resolved_lines.push_back(std::move(line));
  }

  // Insert into CLOCK cache only if the FileTable has not been swapped since we read.
  {
    const std::scoped_lock lock(mu_);
    if (files_ == table) {
      for (std::size_t j = 0; j < misses.size(); ++j) {
        cache_insert_locked(misses[j].loc, std::move(resolved_lines[j]));
      }
    }
  }

  return results;
}

} // namespace nxdrop
