#pragma once

#include <array>
#include <atomic>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <io/BufferPool.hpp>
#include <io/IoBackend.hpp>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace nxdrop {

struct RuleLoc {
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};

  constexpr bool operator==(const RuleLoc &) const = default;
};

struct RuleAnnotatorConfig {
  std::size_t num_sets{64};
  std::uint32_t max_line_bytes{512};
  std::uint32_t batch_buffer_count{64};
  IoBackendConfig io_config{.sq_entries = 64, .cq_entries = 128};
};

class RuleAnnotator {
public:
  static constexpr std::size_t kWays = 8;

  [[nodiscard]] static Result<std::unique_ptr<RuleAnnotator>> create(const RuleAnnotatorConfig &config = {});

  ~RuleAnnotator();

  RuleAnnotator(const RuleAnnotator &) = delete;
  RuleAnnotator &operator=(const RuleAnnotator &) = delete;
  RuleAnnotator(RuleAnnotator &&) = delete;
  RuleAnnotator &operator=(RuleAnnotator &&) = delete;

  [[nodiscard]] Status set_list_files(std::vector<std::string> paths);

  [[nodiscard]] std::vector<std::string> resolve_batch(std::span<const RuleLoc> locs);

  [[nodiscard]] std::uint64_t cache_hits() const noexcept { return cache_hits_.load(std::memory_order_relaxed); }
  [[nodiscard]] std::uint64_t cache_misses() const noexcept { return cache_misses_.load(std::memory_order_relaxed); }
  [[nodiscard]] std::size_t capacity() const noexcept { return sets_.size() * kWays; }
  [[nodiscard]] const char *io_backend_name() const noexcept { return backend_.name; }

private:
  struct CacheSlot {
    RuleLoc key{};
    std::string line;
    bool valid{false};
    bool ref_bit{false};
  };

  struct CacheSet {
    std::array<CacheSlot, kWays> slots{};
    std::uint8_t clock_hand{0};
  };

  struct OpenFile {
    int fd{-1};
    FileHandle handle{kInvalidFileHandle};
    std::string path;
  };

  struct PendingMiss {
    RuleLoc loc{};
    std::vector<std::size_t> out_indices;
  };

  RuleAnnotator() = default;

  [[nodiscard]] std::size_t set_index(RuleLoc loc) const noexcept;
  [[nodiscard]] const std::string *cache_lookup_locked(RuleLoc loc) noexcept;
  void cache_insert_locked(RuleLoc loc, std::string line);
  void resolve_miss_chunk_locked(std::span<const PendingMiss> chunk, std::vector<std::string> &results);
  void close_files_locked() noexcept;

  RuleAnnotatorConfig config_{};
  IoBackend backend_{};
  BufferPool pool_;

  mutable std::mutex mu_;
  std::vector<CacheSet> sets_;
  std::vector<OpenFile> files_;

  std::atomic<std::uint64_t> cache_hits_{0};
  std::atomic<std::uint64_t> cache_misses_{0};
};

} // namespace nxdrop
