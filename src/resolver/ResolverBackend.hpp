// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <coro/Task.hpp>
#include <cstddef>
#include <cstdint>
#include <dns/DnsMessage.hpp>
#include <rules/ClientMatcher.hpp>
#include <span>
#include <transport/UpstreamEndpoint.hpp>
#include <vector>

namespace nxdrop {

struct DnsQueryView {
  std::span<const std::byte> wire;
  std::uint16_t client_port{0};
  bool is_tcp{false};
  bool bypass_cache{false};
  IpAddr client_ip{};
  std::span<const UpstreamEndpoint> override_upstreams{}; // NOLINT(readability-redundant-member-init)
  std::uint64_t upstream_group_hash{0};
  const DnsQuestion *parsed_question{nullptr};
  bool skip_cache_lookup{false};
};

struct DnsResponse {
  std::vector<std::byte> wire;
  std::uint32_t ttl{0};
  bool from_cache{false};
  bool stale_hit{false};
  bool needs_refresh{false};
};

struct CachedResolveResult {
  std::size_t bytes_written{0};
  std::uint32_t ttl{0};
  bool stale_hit{false};
  bool needs_refresh{false};
};

struct ResolverBackend {
  Task<Result<DnsResponse>> (*resolve)(void *ctx, DnsQueryView query) = nullptr;
  void (*destroy)(void *ctx) = nullptr;
  void *ctx = nullptr;
  const char *name = nullptr;
  Result<CachedResolveResult> (*try_resolve_cached)(void *ctx, const DnsQuestion &question, const IpAddr &client_ip,
                                                    std::span<std::byte> out_buf,
                                                    std::uint64_t upstream_group_hash) = nullptr;
};

} // namespace nxdrop
