// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstdint>
#include <dns/DnsCache.hpp>
#include <memory>
#include <resolver/ResolverBackend.hpp>
#include <rules/ClientMatcher.hpp>
#include <span>
#include <string>
#include <string_view>
#include <transport/ConnectionPool.hpp>
#include <transport/UpstreamEndpoint.hpp>
#include <vector>

namespace nxdrop {

struct IpAddr;

enum class UpstreamPolicy : std::uint8_t {
  Fastest = 0,
  Parallel = 1,
  RoundRobin = 2,
};

struct ConditionalRule {
  std::string domain_suffix;
  std::vector<UpstreamEndpoint> upstreams;
};

struct UpstreamHealthSnapshot {
  std::string url;
  std::string proto;
  double ewma_us{0.0};
  std::uint64_t samples{0};
  std::uint32_t consecutive_failures{0};
  bool healthy{true};
  bool fallback{false};
};

struct ForwardingResolverConfig {
  std::vector<UpstreamEndpoint> upstreams;
  int upstream_timeout_ms{2000};
  DnsCacheConfig cache_config{};
  UpstreamPolicy policy{UpstreamPolicy::Fastest};
  std::vector<ConditionalRule> conditional_rules{}; // NOLINT(readability-redundant-member-init)
  ConnectionPoolConfig connection_pool_config{};
  std::vector<UpstreamEndpoint> fallbacks{};    // NOLINT(readability-redundant-member-init)
  std::vector<SocketAddr> bootstrap_servers{};  // NOLINT(readability-redundant-member-init)
  std::vector<UpstreamEndpoint> private_rdns{}; // NOLINT(readability-redundant-member-init)
  bool use_private_rdns{true};
  bool edns_client_subnet{false};
  std::uint8_t ecs_ipv4_prefix{24};
  std::uint8_t ecs_ipv6_prefix{56};
  IpAddr ecs_custom_ip{};
};

class ForwardingResolver {
public:
  struct Impl;

  [[nodiscard]] static Result<std::unique_ptr<ForwardingResolver>> create(const ForwardingResolverConfig &config);

  ~ForwardingResolver();

  ForwardingResolver(const ForwardingResolver &) = delete;
  ForwardingResolver &operator=(const ForwardingResolver &) = delete;
  ForwardingResolver(ForwardingResolver &&) = delete;
  ForwardingResolver &operator=(ForwardingResolver &&) = delete;

  void set_policy(UpstreamPolicy policy) noexcept;
  [[nodiscard]] UpstreamPolicy policy() const noexcept;
  [[nodiscard]] ConnectionPoolStats connection_pool_stats() const noexcept;
  [[nodiscard]] std::vector<UpstreamHealthSnapshot> upstream_health() const;
  [[nodiscard]] std::size_t cache_size() const noexcept;
  std::size_t clear_cache() noexcept;

  [[nodiscard]] Result<CachedResolveResult> try_resolve_cached(const DnsQuestion &question, const IpAddr &client_ip,
                                                               std::span<std::byte> out_buf,
                                                               std::uint64_t upstream_group_hash = 0);
  [[nodiscard]] Task<Result<DnsResponse>> resolve(DnsQueryView query);

  // Returns a non-owning ResolverBackend referencing this ForwardingResolver.
  [[nodiscard]] ResolverBackend backend() noexcept;

private:
  explicit ForwardingResolver(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] bool is_private_rdns_qname(std::string_view qname) noexcept;

[[nodiscard]] Result<std::string> resolve_ptr_hostname(const IpAddr &ip, std::span<const UpstreamEndpoint> private_rdns,
                                                       int timeout_ms = 1000);

[[nodiscard]] Result<ResolverBackend> create_forwarding_resolver(const ForwardingResolverConfig &config);

} // namespace nxdrop
