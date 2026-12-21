// SPDX-License-Identifier: BSD-3-Clause

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <coro/SlabAllocator.hpp>
#include <coro/Task.hpp>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <io/BufferPool.hpp>
#include <io/IoBackend.hpp>
#include <io/SocketUtil.hpp>
#include <memory>
#include <resolver/ResolverBackend.hpp>
#include <rules/RuleEngine.hpp>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace nxdrop;

namespace {

Task<int> leaf_add(int a, int b) { co_return a + b; }

Task<int> nested_compute(int x) {
  const int first = co_await leaf_add(x, 10);
  const int second = co_await leaf_add(first, 32);
  co_return second;
}

Task<void> nested_void(int &out) {
  const int val = co_await nested_compute(5);
  out = val;
  co_return;
}

Result<int> checked_double(int x) {
  if (x < 0) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "negative input"});
  }
  return x * 2;
}

Status check_limit(int x) {
  if (x > 100) {
    return std::unexpected(Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "limit exceeded"});
  }
  return {};
}

Task<Result<int>> try_await_pipeline(int input, bool &reached_after_error) {
  const int doubled = co_await checked_double(input);
  co_await check_limit(doubled);
  reached_after_error = true;
  co_return doubled + 1;
}

Task<Result<int>> nested_try_await(int input, bool &reached_after_error) {
  const Result<int> inner = co_await try_await_pipeline(input, reached_after_error);
  const int val = co_await inner;
  co_return val * 10;
}

} // namespace

TEST_CASE("BufferPool alignment, acquire/release, span bounds, and iovec view", "[io][buffer_pool]") {
  auto pool_res = BufferPool::create(4, 4096, 4096);
  REQUIRE(pool_res.has_value());
  BufferPool pool = std::move(*pool_res);

  REQUIRE(pool.capacity() == 4);
  REQUIRE(pool.available() == 4);
  REQUIRE(pool.buf_size() == 4096);
  REQUIRE((reinterpret_cast<std::uintptr_t>(pool.base()) % 4096) == 0);

  const auto iovs = pool.iovecs();
  REQUIRE(iovs.size() == 4);
  for (std::size_t i = 0; i < iovs.size(); ++i) {
    REQUIRE(iovs[i].iov_base == pool.base() + (i * 4096));
    REQUIRE(iovs[i].iov_len == 4096);
  }

  std::array<BufHandle, 4> handles{};
  for (auto &h : handles) {
    auto acq = pool.acquire();
    REQUIRE(acq.has_value());
    h = *acq;
  }
  REQUIRE(pool.available() == 0);

  auto exhausted = pool.acquire();
  REQUIRE_FALSE(exhausted.has_value());
  REQUIRE(exhausted.error().code == ErrorCode::ResourceExhausted);

  // Valid sub-span resolution
  const BufHandle sub{.buf_index = handles[1].buf_index, .offset = 64, .len = 128};
  const auto span = pool.resolve(sub);
  REQUIRE(span.size() == 128);
  REQUIRE(span.data() == pool.base() + (static_cast<std::size_t>(handles[1].buf_index) * 4096) + 64);

  // Out-of-bounds span returns empty
  const BufHandle oob_len{.buf_index = handles[1].buf_index, .offset = 4000, .len = 200};
  REQUIRE(pool.resolve(oob_len).empty());
  const BufHandle oob_idx{.buf_index = 99, .offset = 0, .len = 16};
  REQUIRE(pool.resolve(oob_idx).empty());

  // Release and double-release detection
  REQUIRE(pool.release(handles[0]).has_value());
  REQUIRE(pool.available() == 1);
  auto double_rel = pool.release(handles[0]);
  REQUIRE_FALSE(double_rel.has_value());
  REQUIRE(double_rel.error().code == ErrorCode::InvalidArgument);
}

TEST_CASE("SlabAllocator and Task<T> execute nested co_await with zero heap fallbacks", "[coro]") {
#ifdef NXDROP_ENABLE_SLAB_STATS
  SlabAllocator &slab = SlabAllocator::current();
  slab.reset_stats();
#endif

  {
    auto task = nested_compute(7);
    const int result = task.sync_wait();
    REQUIRE(result == 49);
  }

  {
    int out = 0;
    auto task = nested_void(out);
    task.sync_wait();
    REQUIRE(out == 47);
  }

#ifdef NXDROP_ENABLE_SLAB_STATS
  const SlabStats stats = slab.stats();
  REQUIRE(stats.heap_fallbacks == 0);
  REQUIRE(stats.slab_allocs >= 4);
  REQUIRE(stats.slab_frees == stats.slab_allocs);
  REQUIRE(stats.in_use == 0);
#endif
}

TEST_CASE("SlabAllocator routes size classes, reuses LIFO slots, and falls back for oversized frames", "[coro]") {
  SlabAllocator &slab = SlabAllocator::current();
#ifdef NXDROP_ENABLE_SLAB_STATS
  slab.reset_stats();
#endif

  void *small_a = slab.allocate(64);
  void *medium_a = slab.allocate(300);
  void *large_a = slab.allocate(1500);
  void *huge_a = slab.allocate(4096);

  REQUIRE(small_a != nullptr);
  REQUIRE(medium_a != nullptr);
  REQUIRE(large_a != nullptr);
  REQUIRE(huge_a != nullptr);

  slab.deallocate(small_a, 64);
  void *small_b = slab.allocate(96);
  REQUIRE(small_b == small_a);

  slab.deallocate(small_b, 96);
  slab.deallocate(medium_a, 300);
  slab.deallocate(large_a, 1500);
  slab.deallocate(huge_a, 4096);

#ifdef NXDROP_ENABLE_SLAB_STATS
  const SlabStats stats = slab.stats();
  REQUIRE(stats.class_allocs[0] == 2);
  REQUIRE(stats.class_allocs[1] == 1);
  REQUIRE(stats.class_allocs[2] == 1);
  REQUIRE(stats.slab_allocs == 4);
  REQUIRE(stats.slab_frees == 4);
  REQUIRE(stats.heap_fallbacks == 1);
  REQUIRE(stats.heap_frees == 1);
  REQUIRE(stats.in_use == 0);
#endif
}

TEST_CASE("select_io_backend executes out-of-order read_batch against a real file", "[io][backend]") {
  std::string tmpl = "/tmp/nxdrop_test_XXXXXX";
  const int fd = ::mkstemp(tmpl.data());
  REQUIRE(fd >= 0);
  ::unlink(tmpl.c_str());

  const std::string payload = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz__END__";
  const ssize_t written = ::write(fd, payload.data(), payload.size());
  REQUIRE(std::cmp_equal(written, payload.size()));

  auto backend_res = select_io_backend(IoBackendConfig{
      .sq_entries = 32,
      .cq_entries = 64,
      .prefer_io_uring = true,
  });
  REQUIRE(backend_res.has_value());
  IoBackend backend = *backend_res;
  REQUIRE(backend.name != nullptr);

  auto pool_res = BufferPool::create(8, 256, 4096);
  REQUIRE(pool_res.has_value());
  BufferPool pool = std::move(*pool_res);

  REQUIRE(backend.register_buffers(backend.ctx, pool.iovecs()).has_value());

  auto fh_res = backend.register_file(backend.ctx, fd);
  REQUIRE(fh_res.has_value());
  const FileHandle fh = *fh_res;
  REQUIRE(fh.valid());

  auto b0 = pool.acquire();
  auto b1 = pool.acquire();
  auto b2 = pool.acquire();
  REQUIRE(b0.has_value());
  REQUIRE(b1.has_value());
  REQUIRE(b2.has_value());

  // Submit three reads intentionally out of offset order.
  const std::array<FileReadReq, 3> reqs{{
      FileReadReq{
          .file = fh, .offset = 36, .buf = {.buf_index = b0->buf_index, .offset = 0, .len = 26}, .user_data = 100},
      FileReadReq{
          .file = fh, .offset = 0, .buf = {.buf_index = b1->buf_index, .offset = 4, .len = 10}, .user_data = 200},
      FileReadReq{
          .file = fh, .offset = 10, .buf = {.buf_index = b2->buf_index, .offset = 0, .len = 26}, .user_data = 300},
  }};
  REQUIRE(backend.submit_read_batch(backend.ctx, reqs).has_value());

  std::unordered_map<std::uint64_t, std::int32_t> completed;
  std::array<Completion, 8> comps{};
  int attempts = 0;
  while (completed.size() < reqs.size() && attempts < 20) {
    ++attempts;
    auto polled = backend.poll_completions(backend.ctx, comps, 200);
    REQUIRE(polled.has_value());
    for (std::size_t i = 0; i < *polled; ++i) {
      completed[comps[i].user_data] = comps[i].res;
    }
  }

  REQUIRE(completed.size() == 3);
  REQUIRE(completed[100] == 26);
  REQUIRE(completed[200] == 10);
  REQUIRE(completed[300] == 26);

  const auto as_sv = [](std::span<const std::byte> s) {
    return std::string_view(reinterpret_cast<const char *>(s.data()), s.size());
  };

  REQUIRE(as_sv(pool.resolve(reqs[0].buf)) == "abcdefghijklmnopqrstuvwxyz");
  REQUIRE(as_sv(pool.resolve(reqs[1].buf)) == "0123456789");
  REQUIRE(as_sv(pool.resolve(reqs[2].buf)) == "ABCDEFGHIJKLMNOPQRSTUVWXYZ");

  REQUIRE(backend.unregister_file(backend.ctx, fh).has_value());
  backend.destroy(backend.ctx);
  ::close(fd);
}

TEST_CASE("RuleStore publishes and loads immutable snapshots atomically", "[rules]") {
  RuleStore store;
  auto initial = store.load();
  REQUIRE(initial != nullptr);
  REQUIRE(initial->generation == 0);
  REQUIRE(initial->rule_count == 0);
  REQUIRE(initial->default_result.action == MatchAction::Allow);

  const auto next = std::make_shared<RuleSnapshot>();
  next->generation = 1;
  next->rule_count = 42000;
  next->default_result = MatchResult{.action = MatchAction::Block,
                                     .list_idx = 3,
                                     .file_offset = 8192,
                                     .flags = 1,
                                     .rewrite = std::nullopt,
                                     .extra_rewrites = {}};
  store.publish(next);

  auto loaded = store.load();
  REQUIRE(loaded != nullptr);
  REQUIRE(loaded->generation == 1);
  REQUIRE(loaded->rule_count == 42000);
  REQUIRE(loaded->default_result == next->default_result);

  // Old reader still observes the immutable initial snapshot.
  REQUIRE(initial->generation == 0);
}

TEST_CASE("Task<Result<T>> TryAwaiter unwraps values and short-circuits errors with zero heap fallbacks", "[coro]") {
#ifdef NXDROP_ENABLE_SLAB_STATS
  SlabAllocator &slab = SlabAllocator::current();
  slab.reset_stats();
#endif

  {
    bool reached = false;
    auto ok_task = nested_try_await(21, reached);
    const auto res = ok_task.sync_wait();
    REQUIRE(res.has_value());
    REQUIRE(*res == 430);
    REQUIRE(reached);
  }

  {
    bool reached = false;
    auto err_task = nested_try_await(-5, reached);
    const auto res = err_task.sync_wait();
    REQUIRE_FALSE(res.has_value());
    REQUIRE(res.error().code == ErrorCode::InvalidArgument);
    REQUIRE_FALSE(reached);
  }

  {
    bool reached = false;
    auto status_err_task = try_await_pipeline(60, reached);
    const auto res = status_err_task.sync_wait();
    REQUIRE_FALSE(res.has_value());
    REQUIRE(res.error().code == ErrorCode::ResourceExhausted);
    REQUIRE_FALSE(reached);
  }

#ifdef NXDROP_ENABLE_SLAB_STATS
  const SlabStats stats = slab.stats();
  REQUIRE(stats.heap_fallbacks == 0);
  REQUIRE(stats.slab_allocs >= 5);
  REQUIRE(stats.slab_frees == stats.slab_allocs);
  REQUIRE(stats.in_use == 0);
#endif
}

TEST_CASE("IoBackend submit_recv_multishot receives UDP datagrams into provided buffer ring", "[io][backend]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  const auto rx_fd_res = create_udp_socket(*lo_zero, false);
  REQUIRE(rx_fd_res.has_value());
  const int rx_fd = *rx_fd_res;
  const auto rx_addr_res = get_bound_addr(rx_fd);
  REQUIRE(rx_addr_res.has_value());

  const int tx_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  REQUIRE(tx_fd >= 0);

  auto backend_res = select_io_backend(IoBackendConfig{
      .sq_entries = 32,
      .cq_entries = 64,
      .prefer_io_uring = false,
  });
  REQUIRE(backend_res.has_value());
  IoBackend backend = *backend_res;
  REQUIRE(backend.submit_recv_multishot != nullptr);

  constexpr std::uint16_t kBgid = 7;
  constexpr std::uint32_t kBufSize = 256;
  constexpr std::uint32_t kBufCount = 4;
  std::vector<std::byte> ring_storage(static_cast<std::size_t>(kBufSize) * kBufCount);
  REQUIRE(backend.register_buf_ring(backend.ctx, kBgid, ring_storage, kBufSize, kBufCount).has_value());

  const auto fh_res = backend.register_file(backend.ctx, rx_fd);
  REQUIRE(fh_res.has_value());
  REQUIRE(backend.submit_recv_multishot(backend.ctx, *fh_res, kBgid, 0xBEEF).has_value());

  const std::string_view msg1 = "hello-multishot-1";
  const std::string_view msg2 = "hello-multishot-2";
  REQUIRE(::sendto(tx_fd, msg1.data(), msg1.size(), 0, rx_addr_res->raw(), rx_addr_res->len) ==
          static_cast<ssize_t>(msg1.size()));
  REQUIRE(::sendto(tx_fd, msg2.data(), msg2.size(), 0, rx_addr_res->raw(), rx_addr_res->len) ==
          static_cast<ssize_t>(msg2.size()));

  std::vector<std::string> received;
  std::array<Completion, 8> comps{};
  for (int attempt = 0; attempt < 20 && received.size() < 2; ++attempt) {
    const auto polled = backend.poll_completions(backend.ctx, comps, 100);
    REQUIRE(polled.has_value());
    for (std::size_t i = 0; i < *polled; ++i) {
      REQUIRE(comps[i].user_data == 0xBEEF);
      REQUIRE(comps[i].res > 0);
      REQUIRE(comps[i].buf_id < kBufCount);
      const std::byte *ptr = ring_storage.data() + (static_cast<std::size_t>(comps[i].buf_id) * kBufSize);
      received.emplace_back(reinterpret_cast<const char *>(ptr), static_cast<std::size_t>(comps[i].res));
      REQUIRE(backend.return_buf(backend.ctx, kBgid, comps[i].buf_id).has_value());
    }
  }

  REQUIRE(received.size() == 2);
  REQUIRE(received[0] == msg1);
  REQUIRE(received[1] == msg2);

  REQUIRE(backend.unregister_file(backend.ctx, *fh_res).has_value());
  backend.destroy(backend.ctx);
  ::close(tx_fd);
  ::close(rx_fd);
}
