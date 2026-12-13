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
#include <memory>
#include <resolver/ResolverBackend.hpp>
#include <rules/RuleEngine.hpp>
#include <string>
#include <string_view>
#include <unistd.h>
#include <unordered_map>
#include <utility>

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
      .max_files = 16,
      .queue_depth = 32,
      .disk_io_threads = 2,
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

  const auto next = std::make_shared<RuleSnapshot>(RuleSnapshot{
      .generation = 1,
      .rule_count = 42000,
      .default_result = MatchResult{.action = MatchAction::Block, .list_idx = 3, .file_offset = 8192, .flags = 1},
      .blocked_domains = {},
  });
  store.publish(next);

  auto loaded = store.load();
  REQUIRE(loaded != nullptr);
  REQUIRE(loaded->generation == 1);
  REQUIRE(loaded->rule_count == 42000);
  REQUIRE(loaded->default_result == next->default_result);

  // Old reader still observes the immutable initial snapshot.
  REQUIRE(initial->generation == 0);
}
