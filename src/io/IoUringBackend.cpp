#include <io/IoUringBackend.hpp>

#ifdef NXDROP_HAS_LIBURING

#include <cerrno>
#include <cstdint>
#include <deque>
#include <liburing.h>
#include <sys/socket.h>
#include <unordered_map>
#include <vector>

namespace nxdrop {
namespace {

struct UringBufRing {
  io_uring_buf_ring *ring{nullptr};
  std::span<std::byte> storage;
  std::uint32_t buf_size{0};
  std::uint32_t count{0};
  std::uint16_t bgid{0};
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
  std::vector<int> file_slots;
  std::vector<std::uint32_t> free_file_slots;
  std::vector<iovec> registered_buffers;
  std::unordered_map<std::uint16_t, UringBufRing> buf_rings;
  std::deque<UringPendingOp> op_slots;
  std::vector<std::uint64_t> free_op_slots;
};

std::uint64_t uring_alloc_op_slot(IoUringContext *ctx, UringPendingOp op) {
  if (!ctx->free_op_slots.empty()) {
    const std::uint64_t idx = ctx->free_op_slots.back();
    ctx->free_op_slots.pop_back();
    ctx->op_slots[static_cast<std::size_t>(idx)] = op;
    return idx;
  }
  const std::uint64_t idx = ctx->op_slots.size();
  ctx->op_slots.push_back(op);
  return idx;
}

Result<io_uring_sqe *> uring_acquire_sqe(IoUringContext *ctx) {
  io_uring_sqe *sqe = io_uring_get_sqe(&ctx->ring);
  if (sqe != nullptr) {
    return sqe;
  }
  const int rc = io_uring_submit(&ctx->ring);
  if (rc < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
  }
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
  int empty_fd = -1;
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
  if (!ctx->registered_buffers.empty()) {
    (void)io_uring_unregister_buffers(&ctx->ring);
  }
  const int rc = io_uring_register_buffers(&ctx->ring, iovecs.data(), static_cast<unsigned>(iovecs.size()));
  if (rc < 0) {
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
  ctx->buf_rings[bgid] =
      UringBufRing{.ring = br, .storage = storage, .buf_size = buf_size, .count = count, .bgid = bgid};
  return {};
}

Status uring_return_buf(void *raw_ctx, std::uint16_t bgid, std::uint16_t buf_id) {
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);
  auto it = ctx->buf_rings.find(bgid);
  if (it == ctx->buf_rings.end() || buf_id >= it->second.count) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unknown buffer group or buffer id"});
  }
  UringBufRing &br = it->second;
  const int mask = io_uring_buf_ring_mask(br.count);
  io_uring_buf_ring_add(br.ring, br.storage.data() + (static_cast<std::size_t>(buf_id) * br.buf_size), br.buf_size,
                        buf_id, mask, 0);
  io_uring_buf_ring_advance(br.ring, 1);
  return {};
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
    io_uring_sqe *sqe = *sqe_res;
    auto *dst = static_cast<std::byte *>(iov.iov_base) + req.buf.offset;
    const std::uint64_t slot_idx = uring_alloc_op_slot(ctx, UringPendingOp{.user_data = req.user_data});
    io_uring_prep_read_fixed(sqe, static_cast<int>(req.file.slot), dst, req.buf.len, req.offset,
                             static_cast<int>(req.buf.buf_index));
    io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_ASYNC);
    io_uring_sqe_set_data64(sqe, slot_idx);
  }

  const int rc = io_uring_submit(&ctx->ring);
  if (rc < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
  }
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

  const std::uint64_t slot_idx = uring_alloc_op_slot(
      ctx, UringPendingOp{
               .user_data = user_data,
               .is_recvmsg = true,
               .iov = {.iov_base = static_cast<std::byte *>(reg_iov.iov_base) + buf.offset, .iov_len = buf.len},
               .peer_out = peer_out,
           });
  UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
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

  const int rc = io_uring_submit(&ctx->ring);
  if (rc < 0) {
    ctx->free_op_slots.push_back(slot_idx);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
  }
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

  const std::uint64_t slot_idx =
      uring_alloc_op_slot(ctx, UringPendingOp{.user_data = user_data, .is_recvmsg = false, .is_multishot = true});
  UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
  op.msg = msghdr{};
  op.msg.msg_namelen = sizeof(sockaddr_storage);

  io_uring_sqe *sqe = *sqe_res;
  io_uring_prep_recvmsg_multishot(sqe, static_cast<int>(sock.slot), &op.msg, 0);
  io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_BUFFER_SELECT);
  sqe->buf_group = bgid;
  io_uring_sqe_set_data64(sqe, slot_idx);

  const int rc = io_uring_submit(&ctx->ring);
  if (rc < 0) {
    ctx->free_op_slots.push_back(slot_idx);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
  }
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

  const auto sqe_res = uring_acquire_sqe(ctx);
  if (!sqe_res) {
    return std::unexpected(sqe_res.error());
  }

  const std::uint64_t slot_idx = uring_alloc_op_slot(
      ctx, UringPendingOp{
               .user_data = user_data,
               .is_recvmsg = false,
               .iov = {.iov_base = static_cast<std::byte *>(reg_iov.iov_base) + buf.offset, .iov_len = buf.len},
               .peer_copy = peer,
           });
  UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
  op.msg = msghdr{};
  op.msg.msg_iov = &op.iov;
  op.msg.msg_iovlen = 1;
  op.msg.msg_name = op.peer_copy.raw();
  op.msg.msg_namelen = op.peer_copy.len;

  io_uring_sqe *sqe = *sqe_res;
  io_uring_prep_sendmsg(sqe, static_cast<int>(sock.slot), &op.msg, 0);
  io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE);
  io_uring_sqe_set_data64(sqe, slot_idx);

  const int rc = io_uring_submit(&ctx->ring);
  if (rc < 0) {
    ctx->free_op_slots.push_back(slot_idx);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
  }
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

  const std::uint64_t slot_idx =
      uring_alloc_op_slot(ctx, UringPendingOp{.user_data = user_data, .is_recvmsg = false, .is_multishot = true});
  UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
  op.msg = msghdr{};
  op.msg.msg_namelen = sizeof(sockaddr_storage);

  io_uring_sqe *sqe = *sqe_res;
  io_uring_prep_recvmsg_multishot(sqe, static_cast<int>(sock.slot), &op.msg, 0);
  io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_BUFFER_SELECT);
  sqe->buf_group = bgid;
  io_uring_sqe_set_data64(sqe, slot_idx);

  const int rc = io_uring_submit(&ctx->ring);
  if (rc < 0) {
    ctx->free_op_slots.push_back(slot_idx);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring_submit failed"});
  }
  return {};
}

Result<std::size_t> uring_poll_completions(void *raw_ctx, std::span<Completion> out, int timeout_ms) {
  if (out.empty()) {
    return std::size_t{0};
  }
  auto *ctx = static_cast<IoUringContext *>(raw_ctx);

  io_uring_cqe *cqe = nullptr;
  int rc = io_uring_peek_cqe(&ctx->ring, &cqe);
  if (rc == -EAGAIN && timeout_ms != 0) {
    if (timeout_ms < 0) {
      rc = io_uring_wait_cqe(&ctx->ring, &cqe);
    } else {
      __kernel_timespec ts{
          .tv_sec = timeout_ms / 1000,
          .tv_nsec = static_cast<long long>(timeout_ms % 1000) * 1000000LL,
      };
      rc = io_uring_wait_cqe_timeout(&ctx->ring, &cqe, &ts);
    }
  }
  if (rc == -EAGAIN || rc == -ETIME || rc == -EINTR) {
    return std::size_t{0};
  }
  if (rc < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = -rc, .message = "io_uring wait_cqe failed"});
  }

  std::size_t count = 0;
  unsigned head = 0;
  io_uring_for_each_cqe(&ctx->ring, head, cqe) {
    if (count >= out.size()) {
      break;
    }
    const std::uint64_t slot_idx = io_uring_cqe_get_data64(cqe);
    std::uint64_t user_data = slot_idx;
    if (slot_idx < ctx->op_slots.size()) {
      UringPendingOp &op = ctx->op_slots[static_cast<std::size_t>(slot_idx)];
      user_data = op.user_data;
      if (op.is_recvmsg && op.peer_out != nullptr) {
        op.peer_out->len = op.msg.msg_namelen;
      }
      const bool keep_slot = op.is_multishot && ((cqe->flags & IORING_CQE_F_MORE) != 0U);
      if (!keep_slot) {
        ctx->free_op_slots.push_back(slot_idx);
      }
    }
    const std::uint16_t buf_id =
        (cqe->flags & IORING_CQE_F_BUFFER) ? static_cast<std::uint16_t>(cqe->flags >> IORING_CQE_BUFFER_SHIFT) : 0;
    out[count++] = Completion{
        .user_data = user_data,
        .res = cqe->res,
        .flags = cqe->flags,
        .buf_id = buf_id,
    };
  }
  io_uring_cq_advance(&ctx->ring, static_cast<unsigned>(count));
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
  if (config.max_files == 0 || config.queue_depth == 0) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "max_files and queue_depth must be non-zero"});
  }

  auto *ctx = new IoUringContext();
  const int rc = io_uring_queue_init(config.queue_depth, &ctx->ring, 0);
  if (rc < 0) {
    delete ctx;
    return std::unexpected(
        Error{.code = ErrorCode::NotSupported, .sys_errno = -rc, .message = "io_uring_queue_init failed"});
  }
  ctx->ring_initialized = true;

  const int reg_rc = io_uring_register_files_sparse(&ctx->ring, config.max_files);
  if (reg_rc < 0) {
    io_uring_queue_exit(&ctx->ring);
    delete ctx;
    return std::unexpected(Error{
        .code = ErrorCode::NotSupported, .sys_errno = -reg_rc, .message = "io_uring_register_files_sparse failed"});
  }

  ctx->file_slots.assign(config.max_files, -1);
  ctx->free_file_slots.resize(config.max_files);
  for (std::uint32_t i = 0; i < config.max_files; ++i) {
    ctx->free_file_slots[i] = config.max_files - 1 - i;
  }

  return IoBackend{
      .register_file = &uring_register_file,
      .unregister_file = &uring_unregister_file,
      .register_buffers = &uring_register_buffers,
      .register_buf_ring = &uring_register_buf_ring,
      .return_buf = &uring_return_buf,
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
