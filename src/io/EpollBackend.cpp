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

  std::vector<int> file_slots;
  std::vector<std::uint32_t> free_file_slots;
  std::vector<iovec> registered_buffers;
  std::unordered_map<std::uint16_t, RegisteredBufRing> buf_rings;
  std::unordered_map<int, std::uint32_t> watched_fds;
  std::unordered_map<int, std::deque<PendingRecvOp>> pending_recvs;
  std::unordered_map<int, MultishotRecvOp> multishot_recvs;
  std::unordered_map<int, std::deque<PendingSendOp>> pending_sends;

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
  RegisteredBufRing ring{.storage = storage, .buf_size = buf_size, .count = count, .free_ids = {}, .in_use = {}};
  ring.free_ids.resize(count);
  ring.in_use.assign(count, 0);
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

  ssize_t n = 0;
  do {
    n = ::sendto(fd, src, buf.len, 0, peer.raw(), peer.len);
  } while (n < 0 && errno == EINTR);

  if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
    const std::int32_t res = (n >= 0) ? static_cast<std::int32_t>(n) : -errno;
    const std::scoped_lock lock(ctx->comp_mu);
    ctx->completions.push_back(Completion{.user_data = user_data, .res = res, .flags = 0, .buf_id = 0});
    return {};
  }

  ctx->pending_sends[fd].push_back(PendingSendOp{.src = src, .len = buf.len, .peer = peer, .user_data = user_data});
  return epoll_update_interest(ctx, fd);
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
  while (!ring.free_ids.empty()) {
    const std::uint16_t buf_id = ring.free_ids.back();
    std::byte *dst = ring.storage.data() + (static_cast<std::size_t>(buf_id) * ring.buf_size);
    ssize_t n = 0;
    do {
      n = ::recvfrom(fd, dst, ring.buf_size, 0, nullptr, nullptr);
    } while (n < 0 && errno == EINTR);

    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      break;
    }
    ring.free_ids.pop_back();
    ring.in_use[buf_id] = 1;
    const std::int32_t res = (n >= 0) ? static_cast<std::int32_t>(n) : -errno;
    {
      const std::scoped_lock lock(ctx->comp_mu);
      ctx->completions.push_back(
          Completion{.user_data = ms_it->second.user_data, .res = res, .flags = 0, .buf_id = buf_id});
    }
    if (n < 0) {
      break;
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
