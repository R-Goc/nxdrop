#pragma once

#include <common/Result.hpp>
#include <coro/Task.hpp>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace nxdrop {

struct DnsQueryView {
  std::span<const std::byte> wire;
  std::uint16_t client_port{0};
  bool is_tcp{false};
};

struct DnsResponse {
  std::vector<std::byte> wire;
  std::uint32_t ttl{0};
  bool from_cache{false};
  bool stale_hit{false};
};

struct ResolverBackend {
  Task<Result<DnsResponse>> (*resolve)(void *ctx, DnsQueryView query) = nullptr;
  void (*destroy)(void *ctx) = nullptr;
  void *ctx = nullptr;
  const char *name = nullptr;
  Result<DnsResponse> (*try_resolve_cached)(void *ctx, DnsQueryView query) = nullptr;
};

} // namespace nxdrop
