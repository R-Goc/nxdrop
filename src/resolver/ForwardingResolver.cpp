#include <resolver/ForwardingResolver.hpp>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <dns/DnsMessage.hpp>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr std::size_t kMaxUdpDnsPacketSize = 4096;

struct ForwardingResolverContext {
  std::vector<SocketAddr> upstreams;
  int upstream_timeout_ms{2000};
  DnsCache cache;

  explicit ForwardingResolverContext(const ForwardingResolverConfig &cfg)
      : upstreams(cfg.upstreams), upstream_timeout_ms(cfg.upstream_timeout_ms), cache(cfg.cache_config) {}
};

[[nodiscard]] Result<std::vector<std::byte>> query_single_upstream(const SocketAddr &upstream,
                                                                   std::span<const std::byte> query_wire,
                                                                   std::uint16_t expected_id, int timeout_ms) {
  const int fd = ::socket(upstream.family(), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "upstream socket creation failed"});
  }

  const auto close_fd = [](int f) noexcept {
    if (f >= 0) {
      ::close(f);
    }
  };

  ssize_t sent = 0;
  do {
    sent = ::sendto(fd, query_wire.data(), query_wire.size(), 0, upstream.raw(), upstream.len);
  } while (sent < 0 && errno == EINTR);

  if (sent < 0 || static_cast<std::size_t>(sent) != query_wire.size()) {
    const int err = errno;
    close_fd(fd);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "upstream sendto failed"});
  }

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  std::array<std::byte, kMaxUdpDnsPacketSize> recv_buf{};

  while (true) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      close_fd(fd);
      return std::unexpected(
          Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "upstream timeout"});
    }
    const int remaining_ms =
        static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    const int prc = ::poll(&pfd, 1, remaining_ms > 0 ? remaining_ms : 1);
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      close_fd(fd);
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "upstream poll failed"});
    }
    if (prc == 0) {
      close_fd(fd);
      return std::unexpected(
          Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "upstream timeout"});
    }

    ssize_t n = 0;
    do {
      n = ::recvfrom(fd, recv_buf.data(), recv_buf.size(), 0, nullptr, nullptr);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      const int err = errno;
      close_fd(fd);
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "upstream recvfrom failed"});
    }

    const auto resp_span = std::span<const std::byte>(recv_buf.data(), static_cast<std::size_t>(n));
    DnsHeader hdr{};
    if (!parse_dns_header(resp_span, hdr) || hdr.id != expected_id) {
      continue;
    }

    close_fd(fd);
    return std::vector<std::byte>(resp_span.begin(), resp_span.end());
  }
}

Task<Result<DnsResponse>> forwarding_resolve(void *raw_ctx, DnsQueryView query) {
  auto *ctx = static_cast<ForwardingResolverContext *>(raw_ctx);

  DnsQuestion question{};
  if (const auto st = parse_dns_query(query.wire, question); !st) {
    co_return std::unexpected(st.error());
  }

  const DnsCacheKeyView cache_key{
      .qname = question.qname(),
      .qtype = question.qtype,
      .qclass = question.qclass,
      .dnssec_ok = question.dnssec_ok,
  };

  std::array<std::byte, kMaxUdpDnsPacketSize> cached_buf{};
  const auto now = DnsCache::Clock::now();
  const auto lookup_res = ctx->cache.lookup(cache_key, now, cached_buf, question.id);
  if (lookup_res && lookup_res->status != CacheLookupStatus::Miss) {
    std::vector<std::byte> wire(cached_buf.begin(),
                                cached_buf.begin() + static_cast<std::ptrdiff_t>(lookup_res->bytes_written));
    co_return DnsResponse{
        .wire = std::move(wire),
        .ttl = lookup_res->remaining_ttl,
        .from_cache = true,
    };
  }

  Error last_err{.code = ErrorCode::IoError, .sys_errno = 0, .message = "no upstreams configured"};
  for (const SocketAddr &upstream : ctx->upstreams) {
    auto upstream_res = query_single_upstream(upstream, query.wire, question.id, ctx->upstream_timeout_ms);
    if (!upstream_res) {
      last_err = upstream_res.error();
      continue;
    }

    std::uint32_t ttl = 0;
    if (const auto min_ttl = extract_min_ttl(*upstream_res); min_ttl.has_value()) {
      ttl = *min_ttl;
    }
    if (ttl > 0) {
      ctx->cache.insert(cache_key, *upstream_res, ttl, DnsCache::Clock::now());
    }

    co_return DnsResponse{
        .wire = std::move(*upstream_res),
        .ttl = ttl,
        .from_cache = false,
    };
  }

  co_return std::unexpected(last_err);
}

void forwarding_destroy(void *raw_ctx) { delete static_cast<ForwardingResolverContext *>(raw_ctx); }

} // namespace NXDROP_TU
} // namespace

Result<ResolverBackend> create_forwarding_resolver(const ForwardingResolverConfig &config) {
  if (config.upstreams.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "at least one upstream is required"});
  }
  if (config.upstream_timeout_ms <= 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "upstream_timeout_ms must be positive"});
  }
  for (const SocketAddr &addr : config.upstreams) {
    if (!addr.valid()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid upstream SocketAddr"});
    }
  }

  auto *ctx = new NXDROP_TU::ForwardingResolverContext(config);
  return ResolverBackend{
      .resolve = &NXDROP_TU::forwarding_resolve,
      .destroy = &NXDROP_TU::forwarding_destroy,
      .ctx = ctx,
      .name = "forwarding",
  };
}

} // namespace nxdrop
