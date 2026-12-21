// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <io/IoBackend.hpp>
#include <span>
#include <sys/uio.h>
#include <vector>

namespace nxdrop {

class BufferPool {
public:
  static constexpr std::size_t kDefaultAlignment = 4096;

  BufferPool() = default;
  ~BufferPool();

  BufferPool(const BufferPool &) = delete;
  BufferPool &operator=(const BufferPool &) = delete;
  BufferPool(BufferPool &&other) noexcept;
  BufferPool &operator=(BufferPool &&other) noexcept;

  static Result<BufferPool> create(std::uint32_t buf_count, std::uint32_t buf_size,
                                   std::size_t alignment = kDefaultAlignment);

  Result<BufHandle> acquire() noexcept;
  Status release(std::uint32_t buf_index) noexcept;
  Status release(BufHandle handle) noexcept { return release(handle.buf_index); }

  [[nodiscard]] std::span<std::byte> resolve(BufHandle handle) noexcept;
  [[nodiscard]] std::span<const std::byte> resolve(BufHandle handle) const noexcept;

  [[nodiscard]] std::span<const iovec> iovecs() const noexcept { return iovecs_; }
  [[nodiscard]] std::byte *base() const noexcept { return base_; }
  [[nodiscard]] std::uint32_t capacity() const noexcept { return buf_count_; }
  [[nodiscard]] std::uint32_t available() const noexcept { return static_cast<std::uint32_t>(free_list_.size()); }
  [[nodiscard]] std::uint32_t buf_size() const noexcept { return buf_size_; }
  [[nodiscard]] std::size_t alignment() const noexcept { return alignment_; }

private:
  void reset() noexcept;

  std::byte *base_{nullptr};
  std::uint32_t buf_count_{0};
  std::uint32_t buf_size_{0};
  std::size_t alignment_{kDefaultAlignment};
  std::vector<iovec> iovecs_;
  std::vector<std::uint32_t> free_list_;
  std::vector<std::uint8_t> in_use_;
};

} // namespace nxdrop
