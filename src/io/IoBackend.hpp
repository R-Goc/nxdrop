// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <bit>
#include <common/Result.hpp>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <io/SocketUtil.hpp>
#include <limits>
#include <span>
#include <sys/uio.h>

namespace nxdrop {

struct FileHandle {
  static constexpr std::uint32_t kInvalidSlot = std::numeric_limits<std::uint32_t>::max();

  std::uint32_t slot{kInvalidSlot};

  [[nodiscard]] constexpr bool valid() const noexcept { return slot != kInvalidSlot; }
  constexpr auto operator<=>(const FileHandle &) const = default;
};

inline constexpr FileHandle kInvalidFileHandle{FileHandle::kInvalidSlot};

struct BufHandle {
  std::uint32_t buf_index{0};
  std::uint32_t offset{0};
  std::uint32_t len{0};

  constexpr auto operator<=>(const BufHandle &) const = default;
};

struct FileReadReq {
  FileHandle file{kInvalidFileHandle};
  std::uint64_t offset{0};
  BufHandle buf{};
  std::uint64_t user_data{0};
};

inline constexpr std::uint32_t kCompletionFlagBuffer = 1U << 0U;
inline constexpr std::uint32_t kCompletionFlagMore = 1U << 1U;

struct Completion {
  std::uint64_t user_data{0};
  std::int32_t res{0};
  std::uint32_t flags{0};
  std::uint16_t buf_id{0};
};

inline constexpr std::uint32_t kIoBackendMaxFiles = 1024;
inline constexpr std::uint32_t kDefaultIoSqEntries = 512;
inline constexpr std::uint32_t kDefaultIoCqEntries = 4096;
inline constexpr std::uint32_t kDefaultIoBatchSize = 64;
inline constexpr std::uint32_t kEpollDiskIoThreads = 2;

static_assert(kIoBackendMaxFiles > 0);
static_assert(kDefaultIoSqEntries > 0 && std::has_single_bit(kDefaultIoSqEntries));
static_assert(kDefaultIoCqEntries >= kDefaultIoSqEntries && std::has_single_bit(kDefaultIoCqEntries));
static_assert(kDefaultIoBatchSize > 0);
static_assert(kEpollDiskIoThreads > 0);

enum class IoBackendPreference : std::uint8_t {
  Auto = 0,
  IoUring,
  Epoll,
};

struct IoBackendConfig {
  std::uint32_t sq_entries{kDefaultIoSqEntries};
  std::uint32_t cq_entries{kDefaultIoCqEntries};
  std::uint32_t batch_size{kDefaultIoBatchSize};
  bool prefer_io_uring{true};
  IoBackendPreference preference{IoBackendPreference::Auto};
};

struct IoBackend {
  Result<FileHandle> (*register_file)(void *ctx, int fd) = nullptr;
  Status (*unregister_file)(void *ctx, FileHandle handle) = nullptr;
  Status (*register_buffers)(void *ctx, std::span<const iovec> iovecs) = nullptr;
  Status (*register_buf_ring)(void *ctx, std::uint16_t bgid, std::span<std::byte> storage, std::uint32_t buf_size,
                              std::uint32_t count) = nullptr;
  Status (*return_buf)(void *ctx, std::uint16_t bgid, std::uint16_t buf_id) = nullptr;
  bool (*decode_multishot_recv)(void *ctx, std::uint16_t bgid, std::uint16_t buf_id, std::int32_t res,
                                SocketAddr *peer_out, std::span<const std::byte> *payload_out) = nullptr;
  Status (*submit_read_batch)(void *ctx, std::span<const FileReadReq> reqs) = nullptr;
  Status (*submit_recvfrom)(void *ctx, FileHandle sock, BufHandle buf, SocketAddr *peer_out,
                            std::uint64_t user_data) = nullptr;
  Status (*submit_recv_multishot)(void *ctx, FileHandle sock, std::uint16_t bgid, std::uint64_t user_data) = nullptr;
  Status (*submit_sendto)(void *ctx, FileHandle sock, BufHandle buf, const SocketAddr &peer,
                          std::uint64_t user_data) = nullptr;
  Result<std::size_t> (*poll_completions)(void *ctx, std::span<Completion> out, int timeout_ms) = nullptr;
  void (*destroy)(void *ctx) = nullptr;
  void *ctx = nullptr;
  const char *name = nullptr;
};

Result<IoBackend> select_io_backend(const IoBackendConfig &config = {});

} // namespace nxdrop
