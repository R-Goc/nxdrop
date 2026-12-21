// SPDX-License-Identifier: BSD-3-Clause

#include <io/IoUringBackend.hpp>

#ifdef NXDROP_HAS_LIBURING

#include <algorithm>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <liburing.h>
#include <limits>
#include <sys/socket.h>
#include <unordered_map>
#include <vector>

namespace nxdrop {
namespace {

inline constexpr std::uint64_t kSkipSendCqeTag = std::numeric_limits<std::uint64_t>::max();

struct SubmittedSend {
  std::uint64_t user_data{0};
  std::int32_t len{0};
};

struct UringBufRing {
  io_uring_buf_ring *ring{nullptr};
  std::span<std::byte> storage;
  std::uint32_t buf_size{0};
  std::uint32_t count{0};
  std::uint16_t bgid{0};
  int pending_returns{0};
};

struct UringPendingOp {
  std::uint64_t user_data{0};
  bool is_recvmsg{false};
  bool is_multishot{false};
  iovec iov{};
  msghdr msg{};
  SocketAddr peer_copy{};
  SocketAddr *peer_out{nullptr};
};

struct IoUringContext {
  io_uring ring{};
  bool ring_initialized{false};
  bool ring_disabled{false};
  bool buffers_registered_in_kernel{false};
  std::vector<int> file_slots;
  std::vector<std::uint32_t> free_file_slots;
  std::vector<iovec> registered_buffers;
  std::unordered_map<std::uint16_t, UringBufRing> buf_rings;
  UringBufRing *cached_buf_ring{nullptr};
  std::vector<UringPendingOp> op_slots;
  std::vector<std::uint64_t> free_op_slots;
  std::vector<SocketAddr> send_peers;
  std::vector<SubmittedSend> pending_skip_sends;
  std::vector<Completion> synthetic_completions;
  std::size_t synthetic_head{0};
  std::uint32_t pending_sqes{0};
};

void uring_reclaim_submitted_sends(IoUringContext *ctx) {
  ctx->send_peers.clear();
  if (ctx->pending_skip_sends.empty()) {
    return;
  }
  for (const SubmittedSend &s : ctx->pending_skip_sends) {
    ctx->synthetic_completions.push_back(Completion{
        .user_data = s.user_data,
        .res = s.len,
        .flags = 0,
        .buf_id = 0,
    });
  }
  ctx->pending_skip_sends.clear();
}

Status uring_ensure_enabled(IoUringContext *ctx) {
  if (!ctx->ring_disabled) {
    return {};
  }
  const int rc = io_uring_enable_rings(&ctx->ring);
  if (rc < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_enable_rings failed"});
  }
  ctx->ring_disabled = false;
  return {};
}

void uring_flush_buf_returns(IoUringContext *ctx) noexcept {
  for (auto &[bgid, br] : ctx->buf_rings) {
    (void)bgid;
    if (br.pending_returns > 0) {
      io_uring_buf_ring_advance(br.ring, br.pending_returns);
      br.pending_returns = 0;
    }
  }
}

UringBufRing *uring_find_buf_ring(IoUringContext *ctx, std::uint16_t bgid) noexcept {
  if (ctx->cached_buf_ring != nullptr && ctx->cached_buf_ring->bgid == bgid) {
    return ctx->cached_buf_ring;
  }
  const auto it = ctx->buf_rings.find(bgid);
  if (it == ctx->buf_rings.end()) {
    return nullptr;
  }
  ctx->cached_buf_ring = &it->second;
  return ctx->cached_buf_ring;
}

Result<std::uint64_t> uring_alloc_op_slot(IoUringContext *ctx) {
  if (ctx->free_op_slots.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "io_uring op slot pool exhausted"});
  }
  const std::uint64_t idx = ctx->free_op_slots.back();
  ctx->free_op_slots.pop_back();
  return idx;
}

Result<io_uring_sqe *> uring_acquire_sqe(IoUringContext *ctx) {
  io_uring_sqe *sqe = io_uring_get_sqe(&ctx->ring);
  if (sqe != nullptr) {
    return sqe;
  }
  if (const auto en = uring_ensure_enabled(ctx); !en) {
    return std::unexpected(en.error());
  }
  uring_flush_buf_returns(ctx);
  const int rc = io_uring_submit(&ctx->ring);
  if (rc < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
  }
  ctx->pending_sqes = 0;
  uring_reclaim_submitted_sends(ctx);
  sqe = io_uring_get_sqe(&ctx->ring);
  if (sqe == nullptr) {
    return std::unexpected(Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "io_uring SQ full"});
  }
  return sqe;
}

Result<FileHandle> uring_register_file(void *raw_ctx, int fd) {
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid file descriptor"});
  }
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  if (ctx->free_file_slots.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "file slot table full"});
  }
  const std::uint32_t slot = ctx->free_file_slots.back();
  const int rc = io_uring_register_files_update(&ctx->ring, slot, &fd, 1);
  if (rc < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_register_files_update failed"});
  }
  ctx->free_file_slots.pop_back();
  ctx->file_slots[slot] = fd;
  return FileHandle{.slot = slot};
}

Status uring_unregister_file(void *raw_ctx, FileHandle handle) {
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  if (!handle.valid() || handle.slot >= ctx->file_slots.size() || ctx->file_slots[handle.slot] < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid or unregistered FileHandle"});
  }
  const int empty_fd = -1;
  const int rc = io_uring_register_files_update(&ctx->ring, handle.slot, &empty_fd, 1);
  if (rc < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_register_files_update clear failed"});
  }
  ctx->file_slots[handle.slot] = -1;
  ctx->free_file_slots.push_back(handle.slot);
  return {};
}

Status uring_register_buffers(void *raw_ctx, std::span<const iovec> iovecs) {
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  if (ctx->buffers_registered_in_kernel) {
    (void)io_uring_unregister_buffers(&ctx->ring);
    ctx->buffers_registered_in_kernel = false;
  }
  const int rc = io_uring_register_buffers(&ctx->ring, iovecs.data(), static_cast<unsigned>(iovecs.size()));
  if (rc == 0) {
    ctx->buffers_registered_in_kernel = true;
  } else if (rc != -ENOMEM) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_register_buffers failed"});
  }
  ctx->registered_buffers.assign(iovecs.begin(), iovecs.end());
  return {};
}

Status uring_register_buf_ring(void *raw_ctx, std::uint16_t bgid, std::span<std::byte> storage, std::uint32_t buf_size,
                               std::uint32_t count) {
  if (buf_size == 0 || count == 0 || storage.size() < static_cast<std::size_t>(buf_size) * count) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid buffer ring parameters"});
  }
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  int err = 0;
  io_uring_buf_ring *br = io_uring_setup_buf_ring(&ctx->ring, count, bgid, 0, &err);
  if (br == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = -err, .message = "io_uring_setup_buf_ring failed"});
  }
  const int mask = io_uring_buf_ring_mask(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    io_uring_buf_ring_add(br, storage.data() + (static_cast<std::size_t>(i) * buf_size), buf_size,
                          static_cast<unsigned short>(i), mask, static_cast<int>(i));
  }
  io_uring_buf_ring_advance(br, static_cast<int>(count));
  ctx->buf_rings[bgid] = UringBufRing{
      .ring = br, .storage = storage, .buf_size = buf_size, .count = count, .bgid = bgid, .pending_returns = 0};
  ctx->cached_buf_ring = &ctx->buf_rings[bgid];
  return {};
}

Status uring_return_buf(void *raw_ctx, std::uint16_t bgid, std::uint16_t buf_id) {
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  UringBufRing *br = uring_find_buf_ring(ctx, bgid);
  if (br == nullptr || buf_id >= br->count) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unknown buffer group or buffer id"});
  }
  const int mask = io_uring_buf_ring_mask(br->count);
  io_uring_buf_ring_add(br->ring, br->storage.data() + (static_cast<std::size_t>(buf_id) * br->buf_size), br->buf_size,
                        buf_id, mask, br->pending_returns++);
  return {};
}

bool uring_decode_multishot_recv(void *raw_ctx, std::uint16_t bgid, std::uint16_t buf_id, std::int32_t res,
                                 SocketAddr *peer_out, std::span<const std::byte> *payload_out) {
  if (res <= 0 || payload_out == nullptr) {
    return false;
  }
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  const UringBufRing *br = uring_find_buf_ring(ctx, bgid);
  if (br == nullptr || buf_id >= br->count) {
    return false;
  }
  std::byte *buf_ptr = br->storage.data() + (static_cast<std::size_t>(buf_id) * br->buf_size);

  msghdr tmpl{};
  tmpl.msg_namelen = sizeof(sockaddr_storage);
  io_uring_recvmsg_out *hdr = io_uring_recvmsg_validate(buf_ptr, res, &tmpl);
  if (hdr == nullptr) {
    return false;
  }
  if (peer_out != nullptr) {
    const std::size_t name_len = std::min<std::size_t>(hdr->namelen, sizeof(peer_out->storage));
    if (name_len > 0) {
      std::memcpy(&peer_out->storage, io_uring_recvmsg_name(hdr), name_len);
    }
    peer_out->len = static_cast<socklen_t>(name_len);
  }
  const auto *payload_ptr = static_cast<const std::byte *>(io_uring_recvmsg_payload(hdr, &tmpl));
  const std::size_t payload_len = io_uring_recvmsg_payload_length(hdr, res, &tmpl);
  *payload_out = std::span<const std::byte>(payload_ptr, payload_len);
  return true;
}

Status uring_submit_read_batch(void *raw_ctx, std::span<const FileReadReq> reqs) {
  if (reqs.empty()) {
    return {};
  }
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  for (const FileReadReq &req : reqs) {
    if (!req.file.valid() || req.file.slot >= ctx->file_slots.size() || ctx->file_slots[req.file.slot] < 0) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "FileHandle not registered"});
    }
    if (req.buf.buf_index >= ctx->registered_buffers.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "BufHandle index out of range"});
    }
    const iovec &iov = ctx->registered_buffers[req.buf.buf_index];
    if (req.buf.offset > iov.iov_len || req.buf.len > iov.iov_len - req.buf.offset) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "BufHandle range exceeds registered iovec"});
    }

    const auto sqe_res = uring_acquire_sqe(ctx);
    if (!sqe_res) {
      return std::unexpected(sqe_res.error());
    }
    const auto slot_res = uring_alloc_op_slot(ctx);
    if (!slot_res) {
      return std::unexpected(slot_res.error());
    }
    const std::uint64_t slot_idx = *slot_res;
    UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
    op.user_data = req.user_data;
    op.is_recvmsg = false;
    op.is_multishot = false;
    op.peer_out = nullptr;

    io_uring_sqe *sqe = *sqe_res;
    auto *dst = static_cast<std::byte *>(iov.iov_base) + req.buf.offset;
    if (ctx->buffers_registered_in_kernel) {
      io_uring_prep_read_fixed(sqe, static_cast<int>(req.file.slot), dst, req.buf.len, req.offset,
                               static_cast<int>(req.buf.buf_index));
    } else {
      io_uring_prep_read(sqe, static_cast<int>(req.file.slot), dst, req.buf.len, req.offset);
    }
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
    io_uring_sqe_set_data64(sqe, slot_idx);
  }

  if (const auto en = uring_ensure_enabled(ctx); !en) {
    return std::unexpected(en.error());
  }
  const int rc = io_uring_submit(&ctx->ring);
  if (rc < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
  }
  ctx->pending_sqes = 0;
  uring_reclaim_submitted_sends(ctx);
  return {};
}

Status uring_submit_recvfrom(void *raw_ctx, FileHandle sock, BufHandle buf, SocketAddr *peer_out,
                             std::uint64_t user_data) {
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  if (!sock.valid() || sock.slot >= ctx->file_slots.size() || ctx->file_slots[sock.slot] < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "FileHandle not registered"});
  }
  if (buf.buf_index >= ctx->registered_buffers.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "BufHandle index out of range"});
  }
  const iovec &reg_iov = ctx->registered_buffers[buf.buf_index];
  if (buf.offset > reg_iov.iov_len || buf.len > reg_iov.iov_len - buf.offset) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "BufHandle range exceeds iovec"});
  }

  const auto sqe_res = uring_acquire_sqe(ctx);
  if (!sqe_res) {
    return std::unexpected(sqe_res.error());
  }

  const auto slot_res = uring_alloc_op_slot(ctx);
  if (!slot_res) {
    return std::unexpected(slot_res.error());
  }
  const std::uint64_t slot_idx = *slot_res;
  UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
  op.user_data = user_data;
  op.is_recvmsg = true;
  op.is_multishot = false;
  op.iov = {.iov_base = static_cast<std::byte *>(reg_iov.iov_base) + buf.offset, .iov_len = buf.len};
  op.peer_out = peer_out;
  op.msg = msghdr{};
  op.msg.msg_iov = &op.iov;
  op.msg.msg_iovlen = 1;
  if (peer_out != nullptr) {
    peer_out->len = sizeof(peer_out->storage);
    op.msg.msg_name = peer_out->raw();
    op.msg.msg_namelen = sizeof(peer_out->storage);
  }

  io_uring_sqe *sqe = *sqe_res;
  io_uring_prep_recvmsg(sqe, static_cast<int>(sock.slot), &op.msg, 0);
  io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
  io_uring_sqe_set_data64(sqe, slot_idx);
  ++ctx->pending_sqes;
  return {};
}

Status uring_submit_recv_multishot(void *raw_ctx, FileHandle sock, std::uint16_t bgid, std::uint64_t user_data) {
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  if (!sock.valid() || sock.slot >= ctx->file_slots.size() || ctx->file_slots[sock.slot] < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "FileHandle not registered"});
  }
  if (!ctx->buf_rings.contains(bgid)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unknown buffer group id"});
  }

  const auto sqe_res = uring_acquire_sqe(ctx);
  if (!sqe_res) {
    return std::unexpected(sqe_res.error());
  }

  const auto slot_res = uring_alloc_op_slot(ctx);
  if (!slot_res) {
    return std::unexpected(slot_res.error());
  }
  const std::uint64_t slot_idx = *slot_res;
  UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
  op.user_data = user_data;
  op.is_recvmsg = false;
  op.is_multishot = true;
  op.peer_out = nullptr;
  op.msg = msghdr{};
  op.msg.msg_namelen = sizeof(sockaddr_storage);

  io_uring_sqe *sqe = *sqe_res;
  io_uring_prep_recvmsg_multishot(sqe, static_cast<int>(sock.slot), &op.msg, 0);
  io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_BUFFER_SELECT);
  sqe->buf_group = bgid;
  io_uring_sqe_set_data64(sqe, slot_idx);
  ++ctx->pending_sqes;
  return {};
}

Status uring_submit_sendto(void *raw_ctx, FileHandle sock, BufHandle buf, const SocketAddr &peer,
                           std::uint64_t user_data) {
  if (!peer.valid()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid peer SocketAddr"});
  }
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  if (!sock.valid() || sock.slot >= ctx->file_slots.size() || ctx->file_slots[sock.slot] < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "FileHandle not registered"});
  }
  if (buf.buf_index >= ctx->registered_buffers.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "BufHandle index out of range"});
  }
  const iovec &reg_iov = ctx->registered_buffers[buf.buf_index];
  if (buf.offset > reg_iov.iov_len || buf.len > reg_iov.iov_len - buf.offset) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "BufHandle range exceeds iovec"});
  }

  if (ctx->send_peers.size() >= ctx->send_peers.capacity()) {
    if (const auto en = uring_ensure_enabled(ctx); !en) {
      return std::unexpected(en.error());
    }
    uring_flush_buf_returns(ctx);
    const int rc = io_uring_submit(&ctx->ring);
    if (rc < 0) {
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
    }
    ctx->pending_sqes = 0;
    uring_reclaim_submitted_sends(ctx);
  }

  const auto sqe_res = uring_acquire_sqe(ctx);
  if (!sqe_res) {
    return std::unexpected(sqe_res.error());
  }

  SocketAddr &peer_slot = ctx->send_peers.emplace_back();
  const std::size_t peer_bytes = std::min<std::size_t>(peer.len, sizeof(peer_slot.storage));
  std::memcpy(&peer_slot.storage, &peer.storage, peer_bytes);
  peer_slot.len = static_cast<socklen_t>(peer_bytes);

  io_uring_sqe *sqe = *sqe_res;
  const std::byte *payload_ptr = static_cast<const std::byte *>(reg_iov.iov_base) + buf.offset;
  io_uring_prep_sendto(sqe, static_cast<int>(sock.slot), payload_ptr, buf.len, MSG_DONTWAIT, peer_slot.raw(),
                       peer_slot.len);
  io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_CQE_SKIP_SUCCESS);
  io_uring_sqe_set_data64(sqe, kSkipSendCqeTag);
  ctx->pending_skip_sends.push_back(SubmittedSend{
      .user_data = user_data,
      .len = static_cast<std::int32_t>(buf.len),
  });
  ++ctx->pending_sqes;
  return {};
}

int uring_flush_and_wait(IoUringContext *ctx, int timeout_ms, io_uring_cqe **cqe_out) {
  if (const auto en = uring_ensure_enabled(ctx); !en) {
    return -en.error().sys_errno;
  }
  uring_flush_buf_returns(ctx);
  if (ctx->pending_sqes > 0) {
    if (io_uring_cq_ready(&ctx->ring) > 0 || timeout_ms == 0) {
      const int submit_rc = io_uring_submit_and_get_events(&ctx->ring);
      ctx->pending_sqes = 0;
      if (submit_rc < 0) {
        return submit_rc;
      }
      uring_reclaim_submitted_sends(ctx);
      return io_uring_peek_cqe(&ctx->ring, cqe_out);
    }
    if (timeout_ms < 0) {
      const int submit_rc = io_uring_submit_and_wait(&ctx->ring, 1);
      ctx->pending_sqes = 0;
      if (submit_rc >= 0) {
        uring_reclaim_submitted_sends(ctx);
        return io_uring_peek_cqe(&ctx->ring, cqe_out);
      }
      return submit_rc;
    }
    __kernel_timespec ts{
        .tv_sec = timeout_ms / 1000,
        .tv_nsec = static_cast<long long>(timeout_ms % 1000) * 1000000LL,
    };
    const int wait_rc = io_uring_submit_and_wait_timeout(&ctx->ring, cqe_out, 1, &ts, nullptr);
    ctx->pending_sqes = 0;
    if (wait_rc >= 0 || wait_rc == -ETIME || wait_rc == -EINTR) {
      uring_reclaim_submitted_sends(ctx);
    }
    return wait_rc;
  }

  int rc = io_uring_peek_cqe(&ctx->ring, cqe_out);
  if (rc == -EAGAIN && timeout_ms != 0 && ctx->synthetic_head >= ctx->synthetic_completions.size()) {
    if (timeout_ms < 0) {
      rc = io_uring_wait_cqe(&ctx->ring, cqe_out);
    } else {
      __kernel_timespec ts{
          .tv_sec = timeout_ms / 1000,
          .tv_nsec = static_cast<long long>(timeout_ms % 1000) * 1000000LL,
      };
      rc = io_uring_wait_cqe_timeout(&ctx->ring, cqe_out, &ts);
    }
  }
  return rc;
}

std::size_t uring_drain_synthetic(IoUringContext *ctx, std::span<Completion> out) noexcept {
  std::size_t count = 0;
  while (count < out.size() && ctx->synthetic_head < ctx->synthetic_completions.size()) {
    out[count++] = ctx->synthetic_completions[ctx->synthetic_head++];
  }
  if (ctx->synthetic_head >= ctx->synthetic_completions.size()) {
    ctx->synthetic_completions.clear();
    ctx->synthetic_head = 0;
  }
  return count;
}

Result<std::size_t> uring_poll_completions(void *raw_ctx, std::span<Completion> out, int timeout_ms) {
  if (out.empty()) {
    return std::size_t{0};
  }
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);

  io_uring_cqe *cqe = nullptr;
  const int rc = uring_flush_and_wait(ctx, timeout_ms, &cqe);
  std::size_t count = uring_drain_synthetic(ctx, out);

  if (rc == -EAGAIN || rc == -ETIME || rc == -EINTR) {
    return count;
  }
  if (rc < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring wait_cqe failed"});
  }

  unsigned head = 0;
  unsigned cqe_consumed = 0;
  io_uring_for_each_cqe(&ctx->ring, head, cqe) {
    if (count >= out.size()) {
      break;
    }
    ++cqe_consumed;
    const std::uint64_t slot_idx = io_uring_cqe_get_data64(cqe);
    if (slot_idx == kSkipSendCqeTag) {
      continue;
    }
    std::uint64_t user_data = slot_idx;
    if (slot_idx < ctx->op_slots.size()) {
      const UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
      user_data = op.user_data;
      if (op.is_recvmsg && op.peer_out != nullptr) {
        op.peer_out->len = op.msg.msg_namelen;
      }
      const bool keep_slot = op.is_multishot && ((cqe->flags & IORING_CQE_F_MORE) != 0U);
      if (!keep_slot) {
        ctx->free_op_slots.push_back(slot_idx);
      }
    }
    const std::uint16_t buf_id = ((cqe->flags & IORING_CQE_F_BUFFER) != 0U)
                                     ? static_cast<std::uint16_t>(cqe->flags >> IORING_CQE_BUFFER_SHIFT)
                                     : 0;
    std::uint32_t mapped_flags = 0;
    if ((cqe->flags & IORING_CQE_F_BUFFER) != 0U) {
      mapped_flags |= kCompletionFlagBuffer;
    }
    if ((cqe->flags & IORING_CQE_F_MORE) != 0U) {
      mapped_flags |= kCompletionFlagMore;
    }
    out[count++] = Completion{
        .user_data = user_data,
        .res = cqe->res,
        .flags = mapped_flags,
        .buf_id = buf_id,
    };
  }
  if (cqe_consumed > 0) {
    io_uring_cq_advance(&ctx->ring, cqe_consumed);
  }
  return count;
}

void uring_destroy(void *raw_ctx) {
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  if (ctx == nullptr) {
    return;
  }
  for (auto &[bgid, br] : ctx->buf_rings) {
    io_uring_free_buf_ring(&ctx->ring, br.ring, br.count, bgid);
  }
  if (ctx->ring_initialized) {
    io_uring_queue_exit(&ctx->ring);
  }
  delete ctx;
}

} // namespace

Result<IoBackend> try_create_io_uring_backend(const IoBackendConfig &config) {
  const std::uint32_t sq_entries =
      std::bit_ceil(std::max<std::uint32_t>(16U, (config.sq_entries > 0) ? config.sq_entries : kDefaultIoSqEntries));
  const std::uint32_t cq_entries = std::bit_ceil(
      std::max<std::uint32_t>(sq_entries * 2U, (config.cq_entries > 0) ? config.cq_entries : kDefaultIoCqEntries));

  auto *ctx = new IoUringContext();
  io_uring_params params{};
  params.flags =
      IORING_SETUP_R_DISABLED | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQSIZE;
  params.cq_entries = cq_entries;
  int rc = io_uring_queue_init_params(sq_entries, &ctx->ring, &params);
  if (rc == 0) {
    ctx->ring_disabled = true;
  } else {
    params = {};
    params.flags = IORING_SETUP_COOP_TASKRUN | IORING_SETUP_CQSIZE;
    params.cq_entries = cq_entries;
    rc = io_uring_queue_init_params(sq_entries, &ctx->ring, &params);
    if (rc < 0) {
      params = {};
      params.flags = IORING_SETUP_CQSIZE;
      params.cq_entries = cq_entries;
      rc = io_uring_queue_init_params(sq_entries, &ctx->ring, &params);
    }
    if (rc < 0) {
      rc = io_uring_queue_init(sq_entries, &ctx->ring, 0);
    }
  }
  if (rc < 0) {
    delete ctx;
    return std::unexpected(
        Error{.code = ErrorCode::NotSupported, .sys_errno = -rc, .message = "io_uring_queue_init failed"});
  }
  ctx->ring_initialized = true;
#ifdef IORING_FEAT_NO_IOWAIT
  if ((ctx->ring.features & IORING_FEAT_NO_IOWAIT) != 0U) {
    (void)io_uring_set_iowait(&ctx->ring, false);
  }
#endif

  const std::size_t max_op_slots = std::max<std::size_t>(1024U, static_cast<std::size_t>(sq_entries) * 2U);
  ctx->op_slots.resize(max_op_slots);
  ctx->free_op_slots.resize(max_op_slots);
  ctx->send_peers.reserve(sq_entries);
  ctx->pending_skip_sends.reserve(sq_entries);
  for (std::size_t i = 0; i < max_op_slots; ++i) {
    ctx->free_op_slots[i] = static_cast<std::uint64_t>(max_op_slots - 1U - i);
  }

  const int reg_rc = io_uring_register_files_sparse(&ctx->ring, kIoBackendMaxFiles);
  if (reg_rc < 0) {
    io_uring_queue_exit(&ctx->ring);
    delete ctx;
    return std::unexpected(Error{
        .code = ErrorCode::NotSupported, .sys_errno = -reg_rc, .message = "io_uring_register_files_sparse failed"});
  }

  ctx->file_slots.assign(kIoBackendMaxFiles, -1);
  ctx->free_file_slots.resize(kIoBackendMaxFiles);
  for (std::uint32_t i = 0; i < kIoBackendMaxFiles; ++i) {
    ctx->free_file_slots[i] = kIoBackendMaxFiles - 1 - i;
  }

  return IoBackend{
      .register_file = &uring_register_file,
      .unregister_file = &uring_unregister_file,
      .register_buffers = &uring_register_buffers,
      .register_buf_ring = &uring_register_buf_ring,
      .return_buf = &uring_return_buf,
      .decode_multishot_recv = &uring_decode_multishot_recv,
      .submit_read_batch = &uring_submit_read_batch,
      .submit_recvfrom = &uring_submit_recvfrom,
      .submit_recv_multishot = &uring_submit_recv_multishot,
      .submit_sendto = &uring_submit_sendto,
      .poll_completions = &uring_poll_completions,
      .destroy = &uring_destroy,
      .ctx = ctx,
      .name = "io_uring",
  };
}

} // namespace nxdrop

#else

namespace nxdrop {

Result<IoBackend> try_create_io_uring_backend(const IoBackendConfig & /*config*/) {
  return std::unexpected(
      Error{.code = ErrorCode::NotSupported, .sys_errno = 0, .message = "liburing support not compiled in"});
}

} // namespace nxdrop

#endif
