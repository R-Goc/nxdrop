// SPDX-License-Identifier: BSD-3-Clause

#include <io/BufferPool.hpp>

#include <bit>
#include <cstdlib>
#include <limits>
#include <utility>

namespace nxdrop {

BufferPool::~BufferPool() { reset(); }

BufferPool::BufferPool(BufferPool &&other) noexcept
    : base_(std::exchange(other.base_, nullptr)), buf_count_(std::exchange(other.buf_count_, 0)),
      buf_size_(std::exchange(other.buf_size_, 0)), alignment_(other.alignment_), iovecs_(std::move(other.iovecs_)),
      free_list_(std::move(other.free_list_)), in_use_(std::move(other.in_use_)) {}

BufferPool &BufferPool::operator=(BufferPool &&other) noexcept {
  if (this != &other) {
    reset();
    base_ = std::exchange(other.base_, nullptr);
    buf_count_ = std::exchange(other.buf_count_, 0);
    buf_size_ = std::exchange(other.buf_size_, 0);
    alignment_ = other.alignment_;
    iovecs_ = std::move(other.iovecs_);
    free_list_ = std::move(other.free_list_);
    in_use_ = std::move(other.in_use_);
  }
  return *this;
}

void BufferPool::reset() noexcept {
  if (base_ != nullptr) {
    std::free(base_);
    base_ = nullptr;
  }
  buf_count_ = 0;
  buf_size_ = 0;
  iovecs_.clear();
  free_list_.clear();
  in_use_.clear();
}

Result<BufferPool> BufferPool::create(std::uint32_t buf_count, std::uint32_t buf_size, std::size_t alignment) {
  if (buf_count == 0 || buf_size == 0) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "buf_count and buf_size must be non-zero"});
  }
  if (alignment < sizeof(void *) || !std::has_single_bit(alignment)) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "alignment must be a power of two >= sizeof(void*)"});
  }

  const std::size_t count = buf_count;
  const std::size_t size = buf_size;
  if (count > std::numeric_limits<std::size_t>::max() / size) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "buffer pool total size overflow"});
  }
  const std::size_t total_bytes = count * size;

  void *raw = nullptr;
  const int rc = posix_memalign(&raw, alignment, total_bytes);
  if (rc != 0 || raw == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = rc, .message = "posix_memalign failed"});
  }

  BufferPool pool;
  pool.base_ = static_cast<std::byte *>(raw);
  pool.buf_count_ = buf_count;
  pool.buf_size_ = buf_size;
  pool.alignment_ = alignment;

  pool.iovecs_.resize(count);
  pool.free_list_.resize(count);
  pool.in_use_.assign(count, 0);

  for (std::uint32_t i = 0; i < buf_count; ++i) {
    pool.iovecs_[i] = iovec{
        .iov_base = pool.base_ + (static_cast<std::size_t>(i) * size),
        .iov_len = size,
    };
    // LIFO free list so index 0 is popped first.
    pool.free_list_[i] = buf_count - 1 - i;
  }

  return pool;
}

Result<BufHandle> BufferPool::acquire() noexcept {
  if (free_list_.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "buffer pool exhausted"});
  }
  const std::uint32_t idx = free_list_.back();
  free_list_.pop_back();
  in_use_[idx] = 1;
  return BufHandle{.buf_index = idx, .offset = 0, .len = buf_size_};
}

Status BufferPool::release(std::uint32_t buf_index) noexcept {
  if (buf_index >= buf_count_) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "buf_index out of range"});
  }
  if (in_use_[buf_index] == 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "buffer already released"});
  }
  in_use_[buf_index] = 0;
  free_list_.push_back(buf_index);
  return {};
}

std::span<std::byte> BufferPool::resolve(BufHandle handle) noexcept {
  if (handle.buf_index >= buf_count_) {
    return {};
  }
  if (handle.offset > buf_size_ || handle.len > buf_size_ - handle.offset) {
    return {};
  }
  std::byte *slot_base = base_ + (static_cast<std::size_t>(handle.buf_index) * buf_size_);
  return {slot_base + handle.offset, handle.len};
}

std::span<const std::byte> BufferPool::resolve(BufHandle handle) const noexcept {
  if (handle.buf_index >= buf_count_) {
    return {};
  }
  if (handle.offset > buf_size_ || handle.len > buf_size_ - handle.offset) {
    return {};
  }
  const std::byte *slot_base = base_ + (static_cast<std::size_t>(handle.buf_index) * buf_size_);
  return {slot_base + handle.offset, handle.len};
}

} // namespace nxdrop
