#include <rules/RuleAnnotator.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <string_view>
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

[[nodiscard]] std::string extract_trimmed_line(std::span<const std::byte> data) {
  std::size_t len = 0;
  while (len < data.size()) {
    const auto c = static_cast<char>(data[len]);
    if (c == '\n' || c == '\r' || c == '\0') {
      break;
    }
    ++len;
  }
  std::string out(len, '\0');
  for (std::size_t i = 0; i < len; ++i) {
    out[i] = static_cast<char>(data[i]);
  }
  return out;
}

} // namespace NXDROP_TU
} // namespace

Result<std::unique_ptr<RuleAnnotator>> RuleAnnotator::create(const RuleAnnotatorConfig &config) {
  if (config.num_sets == 0 || config.max_line_bytes == 0 || config.batch_buffer_count == 0) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "RuleAnnotator config sizes must be non-zero"});
  }

  auto backend_res = select_io_backend(config.io_config);
  if (!backend_res) {
    return std::unexpected(backend_res.error());
  }
  const IoBackend backend = *backend_res;

  auto pool_res = BufferPool::create(config.batch_buffer_count, config.max_line_bytes);
  if (!pool_res) {
    backend.destroy(backend.ctx);
    return std::unexpected(pool_res.error());
  }

  if (const auto reg_st = backend.register_buffers(backend.ctx, pool_res->iovecs()); !reg_st) {
    backend.destroy(backend.ctx);
    return std::unexpected(reg_st.error());
  }

  auto annotator = std::unique_ptr<RuleAnnotator>(new RuleAnnotator());
  annotator->config_ = config;
  annotator->backend_ = backend;
  annotator->pool_ = std::move(*pool_res);
  annotator->sets_.resize(config.num_sets);
  return annotator;
}

RuleAnnotator::~RuleAnnotator() {
  {
    const std::scoped_lock lock(mu_);
    close_files_locked();
  }
  if (backend_.ctx != nullptr && backend_.destroy != nullptr) {
    backend_.destroy(backend_.ctx);
    backend_.ctx = nullptr;
  }
}

void RuleAnnotator::close_files_locked() noexcept {
  for (const OpenFile &f : files_) {
    if (f.handle.valid() && backend_.ctx != nullptr && backend_.unregister_file != nullptr) {
      (void)backend_.unregister_file(backend_.ctx, f.handle);
    }
    if (f.fd >= 0) {
      ::close(f.fd);
    }
  }
  files_.clear();
}

Status RuleAnnotator::set_list_files(std::vector<std::string> paths) {
  const std::scoped_lock lock(mu_);
  close_files_locked();
  for (CacheSet &set : sets_) {
    for (CacheSlot &slot : set.slots) {
      slot.valid = false;
      slot.ref_bit = false;
      slot.line.clear();
    }
    set.clock_hand = 0;
  }

  files_.reserve(paths.size());
  for (std::string &path : paths) {
    if (path.empty()) {
      files_.push_back(OpenFile{.fd = -1, .handle = kInvalidFileHandle, .path = {}});
      continue;
    }

    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      const int err = errno;
      close_files_locked();
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to open filter list backing file"});
    }

    auto fh_res = backend_.register_file(backend_.ctx, fd);
    if (!fh_res) {
      ::close(fd);
      close_files_locked();
      return std::unexpected(fh_res.error());
    }

    files_.push_back(OpenFile{.fd = fd, .handle = *fh_res, .path = std::move(path)});
  }
  return {};
}

std::size_t RuleAnnotator::set_index(RuleLoc loc) const noexcept {
  return static_cast<std::size_t>(NXDROP_TU::hash_rule_loc(loc) % sets_.size());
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

  // 8-way CLOCK eviction: advance hand until a slot with ref_bit == false is found.
  for (std::size_t scanned = 0; scanned <= kWays; ++scanned) {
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

void RuleAnnotator::resolve_miss_chunk_locked(std::span<const PendingMiss> chunk, std::vector<std::string> &results) {
  std::vector<FileReadReq> reqs;
  std::vector<BufHandle> bufs;
  reqs.reserve(chunk.size());
  bufs.reserve(chunk.size());

  for (std::size_t j = 0; j < chunk.size(); ++j) {
    auto buf_res = pool_.acquire();
    if (!buf_res) {
      break;
    }
    BufHandle bh = *buf_res;
    bh.len = config_.max_line_bytes;
    bufs.push_back(bh);
    const RuleLoc loc = chunk[j].loc;
    reqs.push_back(FileReadReq{
        .file = files_[loc.list_idx].handle,
        .offset = loc.file_offset,
        .buf = bh,
        .user_data = static_cast<std::uint64_t>(j),
    });
  }

  const auto release_bufs = [&] noexcept {
    for (const BufHandle &bh : bufs) {
      [[maybe_unused]] const auto rel = pool_.release(bh);
    }
  };

  if (reqs.empty() || !backend_.submit_read_batch(backend_.ctx, reqs)) {
    release_bufs();
    return;
  }

  std::size_t remaining = reqs.size();
  std::vector<Completion> comps(reqs.size());
  while (remaining > 0) {
    const auto polled = backend_.poll_completions(backend_.ctx, comps, 1000);
    if (!polled || *polled == 0) {
      break;
    }
    for (std::size_t k = 0; k < *polled; ++k) {
      const Completion &c = comps[k];
      if (c.user_data < bufs.size()) {
        const auto j = static_cast<std::size_t>(c.user_data);
        std::string line;
        if (c.res > 0) {
          const auto span = pool_.resolve(bufs[j]).first(static_cast<std::size_t>(c.res));
          line = NXDROP_TU::extract_trimmed_line(span);
        }
        const PendingMiss &pm = chunk[j];
        for (const std::size_t out_idx : pm.out_indices) {
          results[out_idx] = line;
        }
        cache_insert_locked(pm.loc, std::move(line));
      }
      if (remaining > 0) {
        --remaining;
      }
    }
  }

  release_bufs();
}

std::vector<std::string> RuleAnnotator::resolve_batch(std::span<const RuleLoc> locs) {
  std::vector<std::string> results(locs.size());
  if (locs.empty()) {
    return results;
  }

  const std::scoped_lock lock(mu_);
  std::vector<PendingMiss> misses;
  std::unordered_map<RuleLoc, std::size_t, NXDROP_TU::RuleLocHash> miss_map;

  for (std::size_t i = 0; i < locs.size(); ++i) {
    const RuleLoc loc = locs[i];
    if (const std::string *hit = cache_lookup_locked(loc); hit != nullptr) {
      cache_hits_.fetch_add(1, std::memory_order_relaxed);
      results[i] = *hit;
      continue;
    }

    cache_misses_.fetch_add(1, std::memory_order_relaxed);
    if (loc.list_idx >= files_.size() || !files_[loc.list_idx].handle.valid()) {
      continue;
    }

    if (const auto it = miss_map.find(loc); it != miss_map.end()) {
      misses[it->second].out_indices.push_back(i);
    } else {
      miss_map.emplace(loc, misses.size());
      misses.push_back(PendingMiss{.loc = loc, .out_indices = {i}});
    }
  }

  const std::size_t chunk_cap = std::max<std::size_t>(1, pool_.capacity());
  for (std::size_t base = 0; base < misses.size(); base += chunk_cap) {
    const std::size_t chunk_len = std::min(chunk_cap, misses.size() - base);
    resolve_miss_chunk_locked(std::span<const PendingMiss>(misses).subspan(base, chunk_len), results);
  }
  return results;
}

} // namespace nxdrop
