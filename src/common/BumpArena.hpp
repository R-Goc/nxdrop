// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <algorithm>
#include <bit>
#include <common/Trace.hpp>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace nxdrop {

class BumpArena {
public:
  static constexpr std::size_t kMinAlign = 8;
  static constexpr std::size_t kDefaultInitialSlabSize = std::size_t{64} * 1024;
  static constexpr std::size_t kMaxSlabSize = std::size_t{4} * 1024 * 1024;

  static_assert(std::has_single_bit(kMinAlign));

  explicit BumpArena(std::size_t initial_slab_size = kDefaultInitialSlabSize) noexcept
      : initial_slab_size_(std::max(initial_slab_size, kMinAlign)) {}

  ~BumpArena() { release(); }

  BumpArena(const BumpArena &) = delete;
  BumpArena &operator=(const BumpArena &) = delete;

  BumpArena(BumpArena &&other) noexcept
      : cur_(std::exchange(other.cur_, nullptr)), end_(std::exchange(other.end_, nullptr)),
        slabs_(std::move(other.slabs_)), next_slab_idx_(std::exchange(other.next_slab_idx_, 0)),
        initial_slab_size_(other.initial_slab_size_) {}

  BumpArena &operator=(BumpArena &&other) noexcept {
    if (this != &other) {
      release();
      cur_ = std::exchange(other.cur_, nullptr);
      end_ = std::exchange(other.end_, nullptr);
      slabs_ = std::move(other.slabs_);
      next_slab_idx_ = std::exchange(other.next_slab_idx_, 0);
      initial_slab_size_ = other.initial_slab_size_;
    }
    return *this;
  }

  [[nodiscard]] void *allocate(std::size_t size) {
    const std::size_t aligned_size = align_up_min(size);
    if (std::cmp_greater_equal(end_ - cur_, aligned_size)) [[likely]] {
      return std::exchange(cur_, cur_ + aligned_size);
    }
    return allocate_slow(aligned_size, kMinAlign);
  }

  [[nodiscard]] void *allocate(std::size_t size, std::size_t align) {
    if (align <= kMinAlign) [[likely]] {
      return allocate(size);
    }
    const std::size_t eff_align = std::bit_ceil(align);
    const std::size_t aligned_size = align_up_min(size);
    const auto cur_addr = reinterpret_cast<std::uintptr_t>(cur_);
    const auto end_addr = reinterpret_cast<std::uintptr_t>(end_);
    const std::uintptr_t aligned_addr = (cur_addr + (eff_align - 1U)) & ~(eff_align - 1U);
    if (aligned_addr >= cur_addr && aligned_addr <= end_addr &&
        static_cast<std::size_t>(end_addr - aligned_addr) >= aligned_size) [[likely]] {
      const auto pad = static_cast<std::size_t>(aligned_addr - cur_addr);
      std::byte *ptr = cur_ + pad;
      cur_ = ptr + aligned_size;
      return ptr;
    }
    return allocate_slow(aligned_size, eff_align);
  }

  template <typename T> [[nodiscard]] T *allocate_array(std::size_t count) {
    static_assert(std::is_trivially_destructible_v<T>, "BumpArena only manages trivially destructible types");
    const std::size_t bytes = count * sizeof(T);
    return static_cast<T *>(allocate(bytes, alignof(T)));
  }

  template <typename T, typename... Args> [[nodiscard]] T *create(Args &&...args) {
    static_assert(std::is_trivially_destructible_v<T>, "BumpArena only manages trivially destructible types");
    return ::new (allocate(sizeof(T), alignof(T))) T(std::forward<Args>(args)...);
  }

  [[nodiscard]] std::string_view copy_string(std::string_view sv) {
    if (sv.empty()) {
      return {};
    }
    auto *dst = static_cast<char *>(allocate(sv.size()));
    std::memcpy(dst, sv.data(), sv.size());
    return {dst, sv.size()};
  }

  void reset() noexcept {
    if (slabs_.empty()) {
      cur_ = nullptr;
      end_ = nullptr;
      next_slab_idx_ = 0;
      return;
    }
    cur_ = slabs_[0].base;
    end_ = slabs_[0].base + slabs_[0].size;
    next_slab_idx_ = 1;
  }

  void release() noexcept {
    for (const Slab &slab : slabs_) {
      NXDROP_TRACE_FREE_N(slab.base, "BumpArena");
      ::operator delete(slab.base, slab.size, std::align_val_t{slab.align});
    }
    slabs_.clear();
    cur_ = nullptr;
    end_ = nullptr;
    next_slab_idx_ = 0;
  }

  [[nodiscard]] std::size_t slab_count() const noexcept { return slabs_.size(); }

  [[nodiscard]] std::size_t total_slab_bytes() const noexcept {
    std::size_t total = 0;
    for (const Slab &slab : slabs_) {
      total += slab.size;
    }
    return total;
  }

private:
  struct Slab {
    std::byte *base{nullptr};
    std::size_t size{0};
    std::size_t align{kMinAlign};
  };

  static constexpr std::size_t align_up_min(std::size_t size) noexcept {
    const std::size_t non_zero = (size == 0U) ? 1U : size;
    return (non_zero + (kMinAlign - 1U)) & ~(kMinAlign - 1U);
  }

  [[gnu::noinline]] void *allocate_slow(std::size_t aligned_size, std::size_t align) {
    while (next_slab_idx_ < slabs_.size()) {
      const Slab &slab = slabs_[next_slab_idx_++];
      if (slab.align >= align && slab.size >= aligned_size) {
        cur_ = slab.base + aligned_size;
        end_ = slab.base + slab.size;
        return slab.base;
      }
    }

    const std::size_t slab_align = std::max(align, kMinAlign);
    std::size_t target_size = initial_slab_size_;
    if (!slabs_.empty()) {
      const std::size_t prev = slabs_.back().size;
      target_size = std::min(kMaxSlabSize, (prev > kMaxSlabSize / 2U) ? kMaxSlabSize : prev * 2U);
    }
    const std::size_t slab_bytes = std::max(target_size, aligned_size);

    auto *base = static_cast<std::byte *>(::operator new(slab_bytes, std::align_val_t{slab_align}));
    NXDROP_TRACE_ALLOC_N(base, slab_bytes, "BumpArena");
    slabs_.push_back(Slab{.base = base, .size = slab_bytes, .align = slab_align});
    next_slab_idx_ = slabs_.size();

    cur_ = base + aligned_size;
    end_ = base + slab_bytes;
    return base;
  }

  std::byte *cur_{nullptr};
  std::byte *end_{nullptr};
  std::vector<Slab> slabs_;
  std::size_t next_slab_idx_{0};
  std::size_t initial_slab_size_{kDefaultInitialSlabSize};
};

} // namespace nxdrop
