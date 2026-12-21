// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <common/Trace.hpp>
#include <cstddef>
#include <cstdint>
#include <new>

namespace nxdrop {

struct SlabStats {
  std::uint64_t slab_allocs{0};
  std::uint64_t slab_frees{0};
  std::uint64_t heap_fallbacks{0};
  std::uint64_t heap_frees{0};
  std::uint64_t in_use{0};
  std::array<std::uint64_t, 3> class_allocs{0, 0, 0};
};

class SlabAllocator {
public:
  static constexpr std::size_t kAlignment = alignof(std::max_align_t);
  static constexpr std::size_t kNumClasses = 3;
  static constexpr std::array<std::size_t, kNumClasses> kSlotSizes{128, 512, 2048};
  static constexpr std::array<std::size_t, kNumClasses> kSlotCounts{1024, 256, 64};
  static constexpr std::size_t kClassBytes = std::size_t{128} * 1024;
  static constexpr std::size_t kTotalBytes = kClassBytes * kNumClasses;
  static constexpr std::size_t kMaxSlotSize = kSlotSizes[kNumClasses - 1];

  static_assert(kSlotSizes[0] * kSlotCounts[0] == kClassBytes);
  static_assert(kSlotSizes[1] * kSlotCounts[1] == kClassBytes);
  static_assert(kSlotSizes[2] * kSlotCounts[2] == kClassBytes);
  static_assert(kSlotSizes[0] >= sizeof(void *) && kSlotSizes[0] % kAlignment == 0);
  static_assert(kSlotSizes[1] % kAlignment == 0);
  static_assert(kSlotSizes[2] % kAlignment == 0);

  SlabAllocator() {
    storage_ = static_cast<std::byte *>(::operator new(kTotalBytes, std::align_val_t{kAlignment}));
    for (std::size_t i = 0; i < kNumClasses; ++i) {
      std::byte *begin = storage_ + (i * kClassBytes);
      classes_[i].free_head = nullptr;
      classes_[i].bump_cur = begin;
      classes_[i].bump_end = begin + kClassBytes;
      classes_[i].begin_addr = reinterpret_cast<std::uintptr_t>(begin);
      classes_[i].slot_size = kSlotSizes[i];
    }
  }

  ~SlabAllocator() { ::operator delete(storage_, std::align_val_t{kAlignment}); }

  SlabAllocator(const SlabAllocator &) = delete;
  SlabAllocator &operator=(const SlabAllocator &) = delete;
  SlabAllocator(SlabAllocator &&) = delete;
  SlabAllocator &operator=(SlabAllocator &&) = delete;

  static SlabAllocator &current() {
    thread_local SlabAllocator instance;
    return instance;
  }

  [[nodiscard]] void *allocate(std::size_t bytes) {
    if (bytes <= kMaxSlotSize) [[likely]] {
      const std::size_t idx = class_for_size(bytes);
      SizeClass &sc = classes_[idx];
      if (sc.free_head != nullptr) [[likely]] {
        void *slot = sc.free_head;
        sc.free_head = *static_cast<void **>(slot);
        record_slab_alloc(idx);
        NXDROP_TRACE_ALLOC_N(slot, sc.slot_size, "CoroSlab");
        return slot;
      }
      if (sc.bump_cur != sc.bump_end) [[likely]] {
        void *slot = sc.bump_cur;
        sc.bump_cur += sc.slot_size;
        record_slab_alloc(idx);
        NXDROP_TRACE_ALLOC_N(slot, sc.slot_size, "CoroSlab");
        return slot;
      }
    }
    return allocate_cold(bytes);
  }

  void deallocate(void *ptr, std::size_t bytes) noexcept {
    if (ptr == nullptr) [[unlikely]] {
      return;
    }
    if (bytes <= kMaxSlotSize) [[likely]] {
      const std::size_t idx = class_for_size(bytes);
      SizeClass &sc = classes_[idx];
      const auto addr = reinterpret_cast<std::uintptr_t>(ptr);
      if (addr - sc.begin_addr < kClassBytes) [[likely]] {
        NXDROP_TRACE_FREE_N(ptr, "CoroSlab");
        *static_cast<void **>(ptr) = sc.free_head;
        sc.free_head = ptr;
        record_slab_free();
        return;
      }
    }
    deallocate_cold(ptr);
  }

#ifdef NXDROP_ENABLE_SLAB_STATS
  [[nodiscard]] SlabStats stats() const noexcept { return stats_; }

  void reset_stats() noexcept {
    const std::uint64_t live = stats_.in_use;
    stats_ = SlabStats{};
    stats_.in_use = live;
  }
#endif

private:
  struct SizeClass {
    void *free_head{nullptr};
    std::byte *bump_cur{nullptr};
    std::byte *bump_end{nullptr};
    std::uintptr_t begin_addr{0};
    std::size_t slot_size{0};
  };

  static constexpr std::size_t class_for_size(std::size_t bytes) noexcept {
    if (bytes <= kSlotSizes[0]) {
      return 0;
    }
    if (bytes <= kSlotSizes[1]) {
      return 1;
    }
    return 2;
  }

  [[gnu::noinline]] void *allocate_cold(std::size_t bytes) {
#ifdef NXDROP_ENABLE_SLAB_STATS
    ++stats_.heap_fallbacks;
#endif
    return ::operator new(bytes);
  }

  [[gnu::noinline]] void deallocate_cold(void *ptr) noexcept {
#ifdef NXDROP_ENABLE_SLAB_STATS
    ++stats_.heap_frees;
#endif
    ::operator delete(ptr);
  }

  void record_slab_alloc([[maybe_unused]] std::size_t idx) noexcept {
#ifdef NXDROP_ENABLE_SLAB_STATS
    ++stats_.slab_allocs;
    ++stats_.in_use;
    ++stats_.class_allocs[idx];
#endif
  }

  void record_slab_free() noexcept {
#ifdef NXDROP_ENABLE_SLAB_STATS
    ++stats_.slab_frees;
    --stats_.in_use;
#endif
  }

  std::byte *storage_{nullptr};
  std::array<SizeClass, kNumClasses> classes_{};
#ifdef NXDROP_ENABLE_SLAB_STATS
  SlabStats stats_{};
#endif
};

} // namespace nxdrop
