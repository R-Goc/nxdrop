// SPDX-License-Identifier: BSD-3-Clause

#include <common/Trace.hpp>

#ifdef NXDROP_ENABLE_TRACY_ALLOC_HOOKS

#include <cstdlib>
#include <new>

// Global operator new/delete overrides when Tracy heap profiling is enabled
// (disabled under sanitizers or mimalloc override).
void *operator new(std::size_t size) {
  const std::size_t alloc_size = size == 0U ? 1U : size;
  void *ptr = std::malloc(alloc_size);
  if (ptr == nullptr) {
    throw std::bad_alloc();
  }
  NXDROP_TRACE_ALLOC(ptr, alloc_size);
  return ptr;
}

void *operator new(std::size_t size, const std::nothrow_t &) noexcept {
  const std::size_t alloc_size = size == 0U ? 1U : size;
  void *ptr = std::malloc(alloc_size);
  if (ptr != nullptr) {
    NXDROP_TRACE_ALLOC(ptr, alloc_size);
  }
  return ptr;
}

void *operator new(std::size_t size, std::align_val_t align) {
  const auto alignment = static_cast<std::size_t>(align);
  const std::size_t min_size = size == 0U ? alignment : size;
  const std::size_t alloc_size = ((min_size + alignment - 1U) / alignment) * alignment;
  void *ptr = nullptr;
  if (alignment <= alignof(std::max_align_t)) {
    ptr = std::malloc(alloc_size);
  } else {
    ptr = std::aligned_alloc(alignment, alloc_size);
  }
  if (ptr == nullptr) {
    throw std::bad_alloc();
  }
  NXDROP_TRACE_ALLOC(ptr, alloc_size);
  return ptr;
}

void *operator new(std::size_t size, std::align_val_t align, const std::nothrow_t &) noexcept {
  const auto alignment = static_cast<std::size_t>(align);
  const std::size_t min_size = size == 0U ? alignment : size;
  const std::size_t alloc_size = ((min_size + alignment - 1U) / alignment) * alignment;
  void *ptr = nullptr;
  if (alignment <= alignof(std::max_align_t)) {
    ptr = std::malloc(alloc_size);
  } else {
    ptr = std::aligned_alloc(alignment, alloc_size);
  }
  if (ptr != nullptr) {
    NXDROP_TRACE_ALLOC(ptr, alloc_size);
  }
  return ptr;
}

void operator delete(void *ptr) noexcept {
  if (ptr != nullptr) {
    NXDROP_TRACE_FREE(ptr);
    std::free(ptr);
  }
}

void operator delete(void *ptr, std::size_t) noexcept {
  if (ptr != nullptr) {
    NXDROP_TRACE_FREE(ptr);
    std::free(ptr);
  }
}

void operator delete(void *ptr, std::align_val_t) noexcept {
  if (ptr != nullptr) {
    NXDROP_TRACE_FREE(ptr);
    std::free(ptr);
  }
}

void operator delete(void *ptr, std::size_t, std::align_val_t) noexcept {
  if (ptr != nullptr) {
    NXDROP_TRACE_FREE(ptr);
    std::free(ptr);
  }
}

#endif
