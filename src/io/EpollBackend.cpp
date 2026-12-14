#include <io/EpollBackend.hpp>

#include <algorithm>
#include <cerrno>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace nxdrop {
namespace {

struct ResolvedRead {
  std::uint32_t file_slot{0};
  int fd{-1};
  std::uint64_t offset{0};
  std::byte *dst{nullptr};
  std::uint32_t len{0};
  std::uint64_t user_data{0};
};

struct RegisteredBufRing {
  std::span<std::byte> storage;
  std::uint32_t buf_size{0};
  std::uint32_t count{0};
  std::vector<std::uint16_t> free_ids;
  std::vector<std::uint8_t> in_use;
  std::vector<SocketAddr> peers;
};

struct MultishotRecvOp {
  std::uint16_t bgid{0};
  std::uint64_t user_data{0};
};

struct PendingRecvOp {
  std::byte *dst{nullptr};
  std::uint32_t len{0};
  SocketAddr *peer_out{nullptr};
  std::uint64_t user_data{0};
};

struct PendingSendOp {
  const std::byte *src{nullptr};
  std::uint32_t len{0};
  SocketAddr peer{};
  std::uint64_t user_data{0};
};

struct EpollContext {
  int epoll_fd{-1};
  int notify_fd{-1};
  std::uint32_t batch_size{64};

  std::vector<int> file_slots;
  std::vector<std::uint32_t> free_file_slots;
  std::vector<iovec> registered_buffers;
  std::unordered_map<std::uint16_t, RegisteredBufRing> buf_rings;
  std::unordered_map<int, std::uint32_t> watched_fds;
  std::unordered_map<int, std::deque<PendingRecvOp>> pending_recvs;
  std::unordered_map<int, MultishotRecvOp> multishot_recvs;
  std::unordered_map<int, std::deque<PendingSendOp>> pending_sends;

  std::vector<mmsghdr> rx_msgs;
  std::vector<iovec> rx_iovs;
  std::vector<std::uint16_t> rx_buf_ids;

  int tx_batch_fd{-1};
  std::vector<PendingSendOp> tx_batch;
  std::vector<mmsghdr> tx_msgs;
  std::vector<iovec> tx_iovs;

  std::mutex work_mu;
  std::condition_variable work_cv;
  bool stopping{false};
  std::deque<std::vector<ResolvedRead>> work_batches;

  std::mutex comp_mu;
  std::deque<Completion> completions;

  std::vector<std::thread> disk_workers;

  void signal_completions() const noexcept {
    const std::uint64_t one = 1;
    // Best-effort wake; EAGAIN means counter is already saturated and readable.
    const ssize_t rc = ::write(notify_fd, &one, sizeof(one));
    (void)rc;
  }

  void worker_loop() {
    while (true) {
      std::vector<ResolvedRead> batch;
      {
        std::unique_lock lock(work_mu);
        work_cv.wait(lock, [this] { return stopping || !work_batches.empty(); });
        if (stopping && work_batches.empty()) {
          return;
        }
        batch = std::move(work_batches.front());
        work_batches.pop_front();
      }

      std::vector<Completion> done;
      done.reserve(batch.size());

      for (const ResolvedRead &req : batch) {
        ssize_t n = 0;
        do {
          n = ::pread(req.fd, req.dst, req.len, static_cast<off_t>(req.offset));
        } while (n < 0 && errno == EINTR);

        const std::int32_t res = (n >= 0) ? static_cast<std::int32_t>(n) : -errno;
        done.push_back(Completion{
            .user_data = req.user_data,
            .res = res,
            .flags = 0,
            .buf_id = 0,
        });
      }

      {
        const std::scoped_lock lock(comp_mu);
        for (const Completion &c : done) {
          completions.push_back(c);
        }
      }
      signal_completions();
    }
  }
};

Result<FileHandle> epoll_register_file(void *raw_ctx, int fd) {
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid file descriptor"});
  }
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  if (ctx->free_file_slots.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "file slot table full"});
  }
  const std::uint32_t slot = ctx->free_file_slots.back();
  ctx->free_file_slots.pop_back();
  ctx->file_slots[slot] = fd;
  return FileHandle{.slot = slot};
}

Status epoll_update_interest(EpollContext *ctx, int fd) noexcept {
  std::uint32_t desired = 0;
  if (const auto it = ctx->pending_recvs.find(fd); it != ctx->pending_recvs.end() && !it->second.empty()) {
    desired |= EPOLLIN;
  }
  if (ctx->multishot_recvs.contains(fd)) {
    desired |= EPOLLIN;
  }
  if (const auto it = ctx->pending_sends.find(fd); it != ctx->pending_sends.end() && !it->second.empty()) {
    desired |= EPOLLOUT;
  }

  const auto watched_it = ctx->watched_fds.find(fd);
  if (desired == 0) {
    if (watched_it != ctx->watched_fds.end()) {
      (void)::epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
      ctx->watched_fds.erase(watched_it);
    }
    return {};
  }

  epoll_event ev{};
  ev.events = desired;
  ev.data.fd = fd;
  if (watched_it == ctx->watched_fds.end()) {
    if (::epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "epoll_ctl ADD socket failed"});
    }
    ctx->watched_fds.emplace(fd, desired);
  } else if (watched_it->second != desired) {
    if (::epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, fd, &ev) < 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "epoll_ctl MOD socket failed"});
    }
    watched_it->second = desired;
  }
  return {};
}

Status epoll_unregister_file(void *raw_ctx, FileHandle handle) {
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  if (!handle.valid() || handle.slot >= ctx->file_slots.size() || ctx->file_slots[handle.slot] < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid or unregistered FileHandle"});
  }
  const int fd = ctx->file_slots[handle.slot];
  if (ctx->tx_batch_fd == fd && !ctx->tx_batch.empty()) {
    ctx->tx_batch.clear();
    ctx->tx_batch_fd = -1;
  }
  ctx->pending_recvs.erase(fd);
  ctx->multishot_recvs.erase(fd);
  ctx->pending_sends.erase(fd);
  if (const auto it = ctx->watched_fds.find(fd); it != ctx->watched_fds.end()) {
    (void)::epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
    ctx->watched_fds.erase(it);
  }
  ctx->file_slots[handle.slot] = -1;
  ctx->free_file_slots.push_back(handle.slot);
  return {};
}

Status epoll_register_buffers(void *raw_ctx, std::span<const iovec> iovecs) {
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  ctx->registered_buffers.assign(iovecs.begin(), iovecs.end());
  return {};
}

Status epoll_register_buf_ring(void *raw_ctx, std::uint16_t bgid, std::span<std::byte> storage, std::uint32_t buf_size,
                               std::uint32_t count) {
  if (buf_size == 0 || count == 0 || storage.size() < static_cast<std::size_t>(buf_size) * count) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid buffer ring parameters"});
  }
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  RegisteredBufRing ring{
      .storage = storage, .buf_size = buf_size, .count = count, .free_ids = {}, .in_use = {}, .peers = {}};
  ring.free_ids.resize(count);
  ring.in_use.assign(count, 0);
  ring.peers.resize(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    ring.free_ids[i] = static_cast<std::uint16_t>(count - 1 - i);
  }
  ctx->buf_rings[bgid] = std::move(ring);
  return {};
}

Status epoll_return_buf(void *raw_ctx, std::uint16_t bgid, std::uint16_t buf_id) {
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  const auto it = ctx->buf_rings.find(bgid);
  if (it == ctx->buf_rings.end() || buf_id >= it->second.count) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unknown buffer group or buffer id"});
  }
  RegisteredBufRing &ring = it->second;
  if (ring.in_use[buf_id] != 0) {
    ring.in_use[buf_id] = 0;
    ring.free_ids.push_back(buf_id);
  }
  return {};
}

bool epoll_decode_multishot_recv(void *raw_ctx, std::uint16_t bgid, std::uint16_t buf_id, std::int32_t res,
                                 SocketAddr *peer_out, std::span<const std::byte> *payload_out) {
  if (res <= 0 || payload_out == nullptr) {
    return false;
  }
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  const auto it = ctx->buf_rings.find(bgid);
  if (it == ctx->buf_rings.end() || buf_id >= it->second.count) {
    return false;
  }
  const RegisteredBufRing &ring = it->second;
  if (peer_out != nullptr) {
    *peer_out = ring.peers[buf_id];
  }
  const std::byte *base = ring.storage.data() + (static_cast<std::size_t>(buf_id) * ring.buf_size);
  const auto len = std::min<std::size_t>(static_cast<std::size_t>(res), ring.buf_size);
  *payload_out = std::span<const std::byte>(base, len);
  return true;
}

Status epoll_submit_read_batch(void *raw_ctx, std::span<const FileReadReq> reqs) {
  if (reqs.empty()) {
    return {};
  }
  auto *ctx = static_cast<EpollContext *>(raw_ctx);

  std::vector<ResolvedRead> batch;
  batch.reserve(reqs.size());

  for (const FileReadReq &req : reqs) {
    if (!req.file.valid() || req.file.slot >= ctx->file_slots.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "FileHandle out of range"});
    }
    const int fd = ctx->file_slots[req.file.slot];
    if (fd < 0) {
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

    auto *base = static_cast<std::byte *>(iov.iov_base);
    batch.push_back(ResolvedRead{
        .file_slot = req.file.slot,
        .fd = fd,
        .offset = req.offset,
        .dst = base + req.buf.offset,
        .len = req.buf.len,
        .user_data = req.user_data,
    });
  }

  // Sort by (FileHandle, offset) for flash/USB read locality.
  std::ranges::sort(batch, [](const ResolvedRead &a, const ResolvedRead &b) {
    if (a.file_slot != b.file_slot) {
      return a.file_slot < b.file_slot;
    }
    return a.offset < b.offset;
  });

  {
    const std::scoped_lock lock(ctx->work_mu);
    ctx->work_batches.push_back(std::move(batch));
  }
  ctx->work_cv.notify_one();
  return {};
}

Result<std::pair<int, std::byte *>> epoll_resolve_sock_and_buf(EpollContext *ctx, FileHandle sock,
                                                               BufHandle buf) noexcept {
  if (!sock.valid() || sock.slot >= ctx->file_slots.size() || ctx->file_slots[sock.slot] < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "FileHandle not registered"});
  }
  if (buf.buf_index >= ctx->registered_buffers.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "BufHandle index out of range"});
  }
  const iovec &iov = ctx->registered_buffers[buf.buf_index];
  if (buf.offset > iov.iov_len || buf.len > iov.iov_len - buf.offset) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "BufHandle range exceeds iovec"});
  }
  return std::pair<int, std::byte *>{ctx->file_slots[sock.slot], static_cast<std::byte *>(iov.iov_base) + buf.offset};
}

Status epoll_submit_recvfrom(void *raw_ctx, FileHandle sock, BufHandle buf, SocketAddr *peer_out,
                             std::uint64_t user_data) {
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  const auto resolved = epoll_resolve_sock_and_buf(ctx, sock, buf);
  if (!resolved) {
    return std::unexpected(resolved.error());
  }
  const int fd = resolved->first;
  std::byte *dst = resolved->second;

  sockaddr *sa = nullptr;
  socklen_t *sa_len = nullptr;
  if (peer_out != nullptr) {
    peer_out->len = sizeof(peer_out->storage);
    sa = peer_out->raw();
    sa_len = &peer_out->len;
  }

  ssize_t n = 0;
  do {
    n = ::recvfrom(fd, dst, buf.len, 0, sa, sa_len);
  } while (n < 0 && errno == EINTR);

  if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
    const std::int32_t res = (n >= 0) ? static_cast<std::int32_t>(n) : -errno;
    const std::scoped_lock lock(ctx->comp_mu);
    ctx->completions.push_back(Completion{.user_data = user_data, .res = res, .flags = 0, .buf_id = 0});
    return {};
  }

  ctx->pending_recvs[fd].push_back(
      PendingRecvOp{.dst = dst, .len = buf.len, .peer_out = peer_out, .user_data = user_data});
  return epoll_update_interest(ctx, fd);
}

Status epoll_submit_recv_multishot(void *raw_ctx, FileHandle sock, std::uint16_t bgid, std::uint64_t user_data) {
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  if (!sock.valid() || sock.slot >= ctx->file_slots.size() || ctx->file_slots[sock.slot] < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "FileHandle not registered"});
  }
  if (!ctx->buf_rings.contains(bgid)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unknown buffer group id"});
  }
  const int fd = ctx->file_slots[sock.slot];
  ctx->multishot_recvs[fd] = MultishotRecvOp{.bgid = bgid, .user_data = user_data};
  return epoll_update_interest(ctx, fd);
}

void epoll_flush_tx_batch(EpollContext *ctx) {
  if (ctx->tx_batch.empty() || ctx->tx_batch_fd < 0) {
    ctx->tx_batch.clear();
    ctx->tx_batch_fd = -1;
    return;
  }
  const int fd = ctx->tx_batch_fd;
  const std::size_t count = ctx->tx_batch.size();
  if (ctx->tx_msgs.size() < count) {
    ctx->tx_msgs.resize(count);
    ctx->tx_iovs.resize(count);
  }
  for (std::size_t i = 0; i < count; ++i) {
    PendingSendOp &op = ctx->tx_batch[i];
    ctx->tx_iovs[i].iov_base = const_cast<std::byte *>(op.src);
    ctx->tx_iovs[i].iov_len = op.len;
    ctx->tx_msgs[i] = mmsghdr{};
    ctx->tx_msgs[i].msg_hdr.msg_name = op.peer.raw();
    ctx->tx_msgs[i].msg_hdr.msg_namelen = op.peer.len;
    ctx->tx_msgs[i].msg_hdr.msg_iov = &ctx->tx_iovs[i];
    ctx->tx_msgs[i].msg_hdr.msg_iovlen = 1;
  }

  int sent = 0;
  do {
    sent = ::sendmmsg(fd, ctx->tx_msgs.data(), static_cast<unsigned int>(count), MSG_DONTWAIT);
  } while (sent < 0 && errno == EINTR);

  const int saved_errno = (sent < 0) ? errno : 0;
  const std::size_t completed = (sent > 0) ? static_cast<std::size_t>(sent) : 0;

  if (completed > 0) {
    const std::scoped_lock lock(ctx->comp_mu);
    for (std::size_t i = 0; i < completed; ++i) {
      ctx->completions.push_back(Completion{
          .user_data = ctx->tx_batch[i].user_data,
          .res = static_cast<std::int32_t>(ctx->tx_msgs[i].msg_len),
          .flags = 0,
          .buf_id = 0,
      });
    }
  }

  if (completed < count) {
    if (sent >= 0 || saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
      auto &q = ctx->pending_sends[fd];
      for (std::size_t i = completed; i < count; ++i) {
        q.push_back(ctx->tx_batch[i]);
      }
      [[maybe_unused]] const auto upd = epoll_update_interest(ctx, fd);
    } else {
      const std::scoped_lock lock(ctx->comp_mu);
      for (std::size_t i = completed; i < count; ++i) {
        ctx->completions.push_back(Completion{
            .user_data = ctx->tx_batch[i].user_data,
            .res = -saved_errno,
            .flags = 0,
            .buf_id = 0,
        });
      }
    }
  }

  ctx->tx_batch.clear();
  ctx->tx_batch_fd = -1;
}

Status epoll_submit_sendto(void *raw_ctx, FileHandle sock, BufHandle buf, const SocketAddr &peer,
                           std::uint64_t user_data) {
  if (!peer.valid()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid peer SocketAddr"});
  }
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  const auto resolved = epoll_resolve_sock_and_buf(ctx, sock, buf);
  if (!resolved) {
    return std::unexpected(resolved.error());
  }
  const int fd = resolved->first;
  const std::byte *src = resolved->second;

  if (!ctx->tx_batch.empty() && (ctx->tx_batch_fd != fd || ctx->tx_batch.size() >= ctx->batch_size)) {
    epoll_flush_tx_batch(ctx);
  }
  ctx->tx_batch_fd = fd;
  ctx->tx_batch.push_back(PendingSendOp{.src = src, .len = buf.len, .peer = peer, .user_data = user_data});
  if (ctx->tx_batch.size() >= ctx->batch_size) {
    epoll_flush_tx_batch(ctx);
  }
  return {};
}

void epoll_drain_pending_recvs(EpollContext *ctx, int fd) {
  const auto it = ctx->pending_recvs.find(fd);
  if (it == ctx->pending_recvs.end()) {
    return;
  }
  auto &queue = it->second;
  while (!queue.empty()) {
    const PendingRecvOp &op = queue.front();
    sockaddr *sa = nullptr;
    socklen_t *sa_len = nullptr;
    if (op.peer_out != nullptr) {
      op.peer_out->len = sizeof(op.peer_out->storage);
      sa = op.peer_out->raw();
      sa_len = &op.peer_out->len;
    }
    ssize_t n = 0;
    do {
      n = ::recvfrom(fd, op.dst, op.len, 0, sa, sa_len);
    } while (n < 0 && errno == EINTR);

    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      break;
    }
    const std::int32_t res = (n >= 0) ? static_cast<std::int32_t>(n) : -errno;
    {
      const std::scoped_lock lock(ctx->comp_mu);
      ctx->completions.push_back(Completion{.user_data = op.user_data, .res = res, .flags = 0, .buf_id = 0});
    }
    queue.pop_front();
  }
}

void epoll_drain_pending_sends(EpollContext *ctx, int fd) {
  const auto it = ctx->pending_sends.find(fd);
  if (it == ctx->pending_sends.end()) {
    return;
  }
  auto &queue = it->second;
  while (!queue.empty()) {
    const PendingSendOp &op = queue.front();
    ssize_t n = 0;
    do {
      n = ::sendto(fd, op.src, op.len, 0, op.peer.raw(), op.peer.len);
    } while (n < 0 && errno == EINTR);

    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      break;
    }
    const std::int32_t res = (n >= 0) ? static_cast<std::int32_t>(n) : -errno;
    {
      const std::scoped_lock lock(ctx->comp_mu);
      ctx->completions.push_back(Completion{.user_data = op.user_data, .res = res, .flags = 0, .buf_id = 0});
    }
    queue.pop_front();
  }
}

void epoll_drain_multishot_recv(EpollContext *ctx, int fd) {
  const auto ms_it = ctx->multishot_recvs.find(fd);
  if (ms_it == ctx->multishot_recvs.end()) {
    return;
  }
  const auto ring_it = ctx->buf_rings.find(ms_it->second.bgid);
  if (ring_it == ctx->buf_rings.end()) {
    return;
  }
  RegisteredBufRing &ring = ring_it->second;
  if (ring.free_ids.empty()) {
    return;
  }

  const std::size_t want = std::min<std::size_t>(ctx->batch_size, ring.free_ids.size());
  if (ctx->rx_msgs.size() < want) {
    ctx->rx_msgs.resize(want);
    ctx->rx_iovs.resize(want);
    ctx->rx_buf_ids.resize(want);
  }

  for (std::size_t i = 0; i < want; ++i) {
    const std::uint16_t buf_id = ring.free_ids.back();
    ring.free_ids.pop_back();
    ctx->rx_buf_ids[i] = buf_id;
    std::byte *dst = ring.storage.data() + (static_cast<std::size_t>(buf_id) * ring.buf_size);
    ring.peers[buf_id].len = sizeof(ring.peers[buf_id].storage);
    ctx->rx_iovs[i].iov_base = dst;
    ctx->rx_iovs[i].iov_len = ring.buf_size;
    ctx->rx_msgs[i] = mmsghdr{};
    ctx->rx_msgs[i].msg_hdr.msg_name = ring.peers[buf_id].raw();
    ctx->rx_msgs[i].msg_hdr.msg_namelen = sizeof(ring.peers[buf_id].storage);
    ctx->rx_msgs[i].msg_hdr.msg_iov = &ctx->rx_iovs[i];
    ctx->rx_msgs[i].msg_hdr.msg_iovlen = 1;
  }

  int n = 0;
  do {
    n = ::recvmmsg(fd, ctx->rx_msgs.data(), static_cast<unsigned int>(want), MSG_DONTWAIT, nullptr);
  } while (n < 0 && errno == EINTR);

  if (n <= 0) {
    const int saved_errno = errno;
    for (std::size_t i = want; i > 0; --i) {
      ring.free_ids.push_back(ctx->rx_buf_ids[i - 1]);
    }
    if (n < 0 && saved_errno != EAGAIN && saved_errno != EWOULDBLOCK) {
      const std::scoped_lock lock(ctx->comp_mu);
      ctx->completions.push_back(Completion{
          .user_data = ms_it->second.user_data, .res = -saved_errno, .flags = kCompletionFlagMore, .buf_id = 0});
    }
    return;
  }

  const auto received = static_cast<std::size_t>(n);
  for (std::size_t i = want; i > received; --i) {
    ring.free_ids.push_back(ctx->rx_buf_ids[i - 1]);
  }

  {
    const std::scoped_lock lock(ctx->comp_mu);
    for (std::size_t i = 0; i < received; ++i) {
      const std::uint16_t buf_id = ctx->rx_buf_ids[i];
      ring.in_use[buf_id] = 1;
      ring.peers[buf_id].len = ctx->rx_msgs[i].msg_hdr.msg_namelen;
      ctx->completions.push_back(Completion{
          .user_data = ms_it->second.user_data,
          .res = static_cast<std::int32_t>(ctx->rx_msgs[i].msg_len),
          .flags = kCompletionFlagBuffer | kCompletionFlagMore,
          .buf_id = buf_id,
      });
    }
  }
}

void epoll_service_socket_event(EpollContext *ctx, int fd, std::uint32_t events) {
  if ((events & (EPOLLIN | EPOLLERR | EPOLLHUP)) != 0U) {
    epoll_drain_pending_recvs(ctx, fd);
    epoll_drain_multishot_recv(ctx, fd);
  }
  if ((events & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0U) {
    epoll_drain_pending_sends(ctx, fd);
  }
  [[maybe_unused]] const auto upd = epoll_update_interest(ctx, fd);
}

Result<std::size_t> epoll_poll_completions(void *raw_ctx, std::span<Completion> out, int timeout_ms) {
  if (out.empty()) {
    return std::size_t{0};
  }
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  epoll_flush_tx_batch(ctx);

  const auto drain = [&](std::span<Completion> dst) -> std::size_t {
    const std::scoped_lock lock(ctx->comp_mu);
    std::size_t count = 0;
    while (count < dst.size() && !ctx->completions.empty()) {
      dst[count++] = ctx->completions.front();
      ctx->completions.pop_front();
    }
    return count;
  };

  if (const std::size_t already = drain(out); already > 0) {
    return already;
  }

  std::array<epoll_event, 16> events{};
  const int n = ::epoll_wait(ctx->epoll_fd, events.data(), static_cast<int>(events.size()), timeout_ms);
  if (n < 0) {
    if (errno == EINTR) {
      return std::size_t{0};
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "epoll_wait failed"});
  }

  for (int i = 0; i < n; ++i) {
    const epoll_event &ev = events[static_cast<std::size_t>(i)];
    if (ev.data.fd == ctx->notify_fd) {
      std::uint64_t counter = 0;
      while (::read(ctx->notify_fd, &counter, sizeof(counter)) > 0) {
      }
    } else {
      epoll_service_socket_event(ctx, ev.data.fd, ev.events);
    }
  }

  return drain(out);
}

void epoll_destroy(void *raw_ctx) {
  auto *ctx = static_cast<EpollContext *>(raw_ctx);
  if (ctx == nullptr) {
    return;
  }

  {
    const std::scoped_lock lock(ctx->work_mu);
    ctx->stopping = true;
  }
  ctx->work_cv.notify_all();

  for (std::thread &worker : ctx->disk_workers) {
    if (worker.joinable()) {
      worker.join();
    }
  }

  if (ctx->notify_fd >= 0) {
    ::close(ctx->notify_fd);
  }
  if (ctx->epoll_fd >= 0) {
    ::close(ctx->epoll_fd);
  }
  delete ctx;
}

} // namespace

Result<IoBackend> create_epoll_backend(const IoBackendConfig &config) {
  if (config.max_files == 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "max_files must be non-zero"});
  }

  const int epoll_fd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epoll_fd < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "epoll_create1 failed"});
  }

  const int notify_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (notify_fd < 0) {
    const int err = errno;
    ::close(epoll_fd);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "eventfd failed"});
  }

  epoll_event ev{};
  ev.events = EPOLLIN;
  ev.data.fd = notify_fd;
  if (::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, notify_fd, &ev) < 0) {
    const int err = errno;
    ::close(notify_fd);
    ::close(epoll_fd);
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "epoll_ctl ADD notify_fd failed"});
  }

  auto *ctx = new EpollContext();
  ctx->epoll_fd = epoll_fd;
  ctx->notify_fd = notify_fd;
  ctx->batch_size = std::max<std::uint32_t>(16U, config.batch_size);
  ctx->rx_msgs.resize(ctx->batch_size);
  ctx->rx_iovs.resize(ctx->batch_size);
  ctx->rx_buf_ids.resize(ctx->batch_size);
  ctx->tx_batch.reserve(ctx->batch_size);
  ctx->tx_msgs.resize(ctx->batch_size);
  ctx->tx_iovs.resize(ctx->batch_size);
  ctx->file_slots.assign(config.max_files, -1);
  ctx->free_file_slots.resize(config.max_files);
  for (std::uint32_t i = 0; i < config.max_files; ++i) {
    ctx->free_file_slots[i] = config.max_files - 1 - i;
  }

  const std::uint32_t thread_count = std::max<std::uint32_t>(1, config.disk_io_threads);
  ctx->disk_workers.reserve(thread_count);
  for (std::uint32_t i = 0; i < thread_count; ++i) {
    ctx->disk_workers.emplace_back(&EpollContext::worker_loop, ctx);
  }

  return IoBackend{
      .register_file = &epoll_register_file,
      .unregister_file = &epoll_unregister_file,
      .register_buffers = &epoll_register_buffers,
      .register_buf_ring = &epoll_register_buf_ring,
      .return_buf = &epoll_return_buf,
      .decode_multishot_recv = &epoll_decode_multishot_recv,
      .submit_read_batch = &epoll_submit_read_batch,
      .submit_recvfrom = &epoll_submit_recvfrom,
      .submit_recv_multishot = &epoll_submit_recv_multishot,
      .submit_sendto = &epoll_submit_sendto,
      .poll_completions = &epoll_poll_completions,
      .destroy = &epoll_destroy,
      .ctx = ctx,
      .name = "epoll",
  };
}

} // namespace nxdrop
