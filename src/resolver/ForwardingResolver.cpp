#include <resolver/ForwardingResolver.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <dns/DnsMessage.hpp>
#include <memory>
#include <mutex>
#include <numeric>
#include <string>
#include <string_view>
#include <thread>
#include <transport/ConnectionPool.hpp>
#include <transport/DnsTransport.hpp>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

using Clock = std::chrono::steady_clock;

constexpr std::size_t kMaxCachedDnsPacketSize = 4096;
constexpr double kEwmaAlpha = 0.3;
constexpr double kFailurePenaltyUs = 500000.0;

struct UpstreamStats {
  double ewma_us{0.0};
  std::uint64_t samples{0};
  std::uint32_t consecutive_failures{0};
};

struct UpstreamPool {
  std::vector<UpstreamEndpoint> endpoints;
  mutable std::mutex stats_mu;
  std::vector<UpstreamStats> stats;
  std::atomic<std::size_t> rr_cursor{0};

  explicit UpstreamPool(std::vector<UpstreamEndpoint> eps) : endpoints(std::move(eps)), stats(endpoints.size()) {}

  [[nodiscard]] std::vector<std::size_t> fastest_order() const {
    std::vector<std::size_t> order(endpoints.size());
    std::ranges::iota(order, std::size_t{0});
    const std::scoped_lock lock(stats_mu);
    std::ranges::stable_sort(order, [&](std::size_t a, std::size_t b) {
      const UpstreamStats &sa = stats[a];
      const UpstreamStats &sb = stats[b];
      const bool fa = sa.consecutive_failures > 0;
      const bool fb = sb.consecutive_failures > 0;
      if (fa != fb) {
        return !fa;
      }
      if ((sa.samples == 0) != (sb.samples == 0)) {
        return sa.samples == 0;
      }
      return sa.ewma_us < sb.ewma_us;
    });
    return order;
  }

  void record_success(std::size_t idx, double latency_us) {
    const std::scoped_lock lock(stats_mu);
    UpstreamStats &s = stats[idx];
    s.consecutive_failures = 0;
    if (s.samples == 0) {
      s.ewma_us = latency_us;
    } else {
      s.ewma_us = (kEwmaAlpha * latency_us) + ((1.0 - kEwmaAlpha) * s.ewma_us);
    }
    ++s.samples;
  }

  void record_failure(std::size_t idx) {
    const std::scoped_lock lock(stats_mu);
    UpstreamStats &s = stats[idx];
    ++s.consecutive_failures;
    s.ewma_us += kFailurePenaltyUs;
    ++s.samples;
  }
};

struct CompiledConditionalRule {
  std::string normalized_suffix;
  std::unique_ptr<UpstreamPool> pool;
};

[[nodiscard]] std::string normalize_suffix(std::string_view suffix) {
  while (!suffix.empty() && suffix.front() == '.') {
    suffix.remove_prefix(1);
  }
  while (!suffix.empty() && suffix.back() == '.') {
    suffix.remove_suffix(1);
  }
  std::string out;
  out.reserve(suffix.size());
  for (const char c : suffix) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

[[nodiscard]] bool domain_matches_suffix(std::string_view qname, std::string_view suffix) noexcept {
  if (suffix.empty() || qname.size() < suffix.size()) {
    return false;
  }
  if (qname.size() == suffix.size()) {
    return qname == suffix;
  }
  if (!qname.ends_with(suffix)) {
    return false;
  }
  return qname[qname.size() - suffix.size() - 1] == '.';
}

struct ParallelRaceState {
  std::mutex mu;
  std::condition_variable cv;
  bool has_winner{false};
  std::size_t finished_count{0};
  Result<std::vector<std::byte>> winner{
      std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "all parallel upstreams failed"})};
};

[[nodiscard]] ConnectionPoolConfig make_pool_config(const ForwardingResolverConfig &cfg) {
  ConnectionPoolConfig pool_cfg = cfg.connection_pool_config;
  if (pool_cfg.bootstrap_servers.empty() && !cfg.bootstrap_servers.empty()) {
    pool_cfg.bootstrap_servers = cfg.bootstrap_servers;
  }
  return pool_cfg;
}

void append_pool_health(const UpstreamPool &pool, bool is_fallback, std::vector<UpstreamHealthSnapshot> &out) {
  const std::scoped_lock lock(pool.stats_mu);
  for (std::size_t i = 0; i < pool.endpoints.size(); ++i) {
    const UpstreamEndpoint &ep = pool.endpoints[i];
    const UpstreamStats &st = pool.stats[i];
    out.push_back(UpstreamHealthSnapshot{
        .url = format_upstream_url(ep),
        .proto = std::string(transport_proto_name(ep.proto)),
        .ewma_us = st.ewma_us,
        .samples = st.samples,
        .consecutive_failures = st.consecutive_failures,
        .healthy = (st.consecutive_failures == 0),
        .fallback = is_fallback,
    });
  }
}

} // namespace NXDROP_TU
} // namespace

struct ForwardingResolver::Impl {
  std::unique_ptr<NXDROP_TU::UpstreamPool> default_pool;
  std::unique_ptr<NXDROP_TU::UpstreamPool> fallback_pool;
  std::vector<NXDROP_TU::CompiledConditionalRule> conditional_rules;
  int upstream_timeout_ms{2000};
  DnsCache cache;
  ConnectionPool conn_pool;
  std::atomic<std::uint8_t> policy{static_cast<std::uint8_t>(UpstreamPolicy::Fastest)};
  bool edns_client_subnet{false};
  std::uint8_t ecs_ipv4_prefix{24};
  std::uint8_t ecs_ipv6_prefix{56};
  IpAddr ecs_custom_ip{};
  std::mutex race_threads_mu;
  std::vector<std::thread> race_threads;

  explicit Impl(const ForwardingResolverConfig &cfg)
      : default_pool(std::make_unique<NXDROP_TU::UpstreamPool>(cfg.upstreams)),
        fallback_pool(cfg.fallbacks.empty() ? nullptr : std::make_unique<NXDROP_TU::UpstreamPool>(cfg.fallbacks)),
        upstream_timeout_ms(cfg.upstream_timeout_ms), cache(cfg.cache_config),
        conn_pool(NXDROP_TU::make_pool_config(cfg)), policy(static_cast<std::uint8_t>(cfg.policy)),
        edns_client_subnet(cfg.edns_client_subnet), ecs_ipv4_prefix(cfg.ecs_ipv4_prefix),
        ecs_ipv6_prefix(cfg.ecs_ipv6_prefix), ecs_custom_ip(cfg.ecs_custom_ip) {
    conditional_rules.reserve(cfg.conditional_rules.size());
    for (const ConditionalRule &rule : cfg.conditional_rules) {
      conditional_rules.push_back(NXDROP_TU::CompiledConditionalRule{
          .normalized_suffix = NXDROP_TU::normalize_suffix(rule.domain_suffix),
          .pool = std::make_unique<NXDROP_TU::UpstreamPool>(rule.upstreams),
      });
    }
    std::ranges::stable_sort(conditional_rules, [](const auto &a, const auto &b) {
      return a.normalized_suffix.size() > b.normalized_suffix.size();
    });
  }

  ~Impl() {
    std::vector<std::thread> to_join;
    {
      const std::scoped_lock lock(race_threads_mu);
      to_join.swap(race_threads);
    }
    for (std::thread &t : to_join) {
      if (t.joinable()) {
        t.join();
      }
    }
  }

  [[nodiscard]] std::optional<EcsSubnet> compute_ecs(const IpAddr &client_ip) const noexcept {
    if (!edns_client_subnet) {
      return std::nullopt;
    }
    IpAddr effective{};
    if (client_ip.valid() && is_public_routable_ip(client_ip.bytes, client_ip.family == IpFamily::V6)) {
      effective = client_ip;
    } else if (ecs_custom_ip.valid()) {
      effective = ecs_custom_ip;
    } else {
      return std::nullopt;
    }
    const bool is_v6 = (effective.family == IpFamily::V6);
    const std::uint8_t prefix = is_v6 ? ecs_ipv6_prefix : ecs_ipv4_prefix;
    return make_ecs_subnet(effective.bytes, is_v6, prefix);
  }

  [[nodiscard]] NXDROP_TU::UpstreamPool &select_pool(std::string_view qname) const noexcept {
    for (const auto &rule : conditional_rules) {
      if (NXDROP_TU::domain_matches_suffix(qname, rule.normalized_suffix)) {
        return *rule.pool;
      }
    }
    return *default_pool;
  }

  [[nodiscard]] Result<std::vector<std::byte>> query_ordered(NXDROP_TU::UpstreamPool &pool,
                                                             const std::vector<std::size_t> &order,
                                                             std::span<const std::byte> query_wire,
                                                             std::uint16_t expected_id) {
    Error last_err{.code = ErrorCode::IoError, .sys_errno = 0, .message = "no upstreams configured"};
    for (const std::size_t idx : order) {
      const auto t0 = NXDROP_TU::Clock::now();
      auto res = conn_pool.exchange(pool.endpoints[idx], query_wire, expected_id, upstream_timeout_ms);
      const auto dt = std::chrono::duration_cast<std::chrono::microseconds>(NXDROP_TU::Clock::now() - t0).count();
      if (res) {
        pool.record_success(idx, static_cast<double>(dt));
        return res;
      }
      pool.record_failure(idx);
      last_err = res.error();
    }
    return std::unexpected(last_err);
  }

  [[nodiscard]] Result<std::vector<std::byte>>
  query_parallel(NXDROP_TU::UpstreamPool &pool, std::span<const std::byte> query_wire, std::uint16_t expected_id) {
    const std::size_t n = pool.endpoints.size();
    if (n == 1) {
      return query_ordered(pool, {0}, query_wire, expected_id);
    }

    auto state = std::make_shared<NXDROP_TU::ParallelRaceState>();
    const auto query_copy = std::make_shared<std::vector<std::byte>>(query_wire.begin(), query_wire.end());
    const int timeout = upstream_timeout_ms;

    std::vector<std::thread> workers;
    workers.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      const UpstreamEndpoint ep = pool.endpoints[i];
      workers.emplace_back([this, state, query_copy, ep, expected_id, timeout, &pool, i] {
        const auto t0 = NXDROP_TU::Clock::now();
        auto res = conn_pool.exchange(ep, *query_copy, expected_id, timeout);
        const auto dt = std::chrono::duration_cast<std::chrono::microseconds>(NXDROP_TU::Clock::now() - t0).count();
        if (res) {
          pool.record_success(i, static_cast<double>(dt));
        } else {
          pool.record_failure(i);
        }
        {
          const std::scoped_lock lock(state->mu);
          ++state->finished_count;
          if (res && !state->has_winner) {
            state->winner = std::move(res);
            state->has_winner = true;
          } else if (!res && !state->has_winner) {
            state->winner = std::unexpected(res.error());
          }
        }
        state->cv.notify_one();
      });
    }

    Result<std::vector<std::byte>> result =
        std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "all parallel upstreams failed"});
    {
      std::unique_lock lock(state->mu);
      state->cv.wait(lock, [&] { return state->has_winner || state->finished_count == n; });
      result = std::move(state->winner);
    }

    const std::scoped_lock lock(race_threads_mu);
    for (std::thread &t : workers) {
      race_threads.push_back(std::move(t));
    }
    return result;
  }

  [[nodiscard]] Result<std::vector<std::byte>> query_pool(NXDROP_TU::UpstreamPool &pool, UpstreamPolicy active_policy,
                                                          std::span<const std::byte> query_wire,
                                                          std::uint16_t expected_id) {
    if (active_policy == UpstreamPolicy::Parallel) {
      return query_parallel(pool, query_wire, expected_id);
    }
    if (active_policy == UpstreamPolicy::RoundRobin) {
      const std::size_t n = pool.endpoints.size();
      const std::size_t start = pool.rr_cursor.fetch_add(1, std::memory_order_relaxed) % n;
      std::vector<std::size_t> order(n);
      for (std::size_t i = 0; i < n; ++i) {
        order[i] = (start + i) % n;
      }
      return query_ordered(pool, order, query_wire, expected_id);
    }
    const auto order = pool.fastest_order();
    return query_ordered(pool, order, query_wire, expected_id);
  }
};

ForwardingResolver::ForwardingResolver(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}

ForwardingResolver::~ForwardingResolver() = default;

Result<std::unique_ptr<ForwardingResolver>> ForwardingResolver::create(const ForwardingResolverConfig &config) {
  if (config.upstreams.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "at least one upstream is required"});
  }
  if (config.upstream_timeout_ms <= 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "upstream_timeout_ms must be positive"});
  }
  for (const UpstreamEndpoint &ep : config.upstreams) {
    if (!ep.valid()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid upstream endpoint"});
    }
  }
  for (const ConditionalRule &rule : config.conditional_rules) {
    if (rule.domain_suffix.empty() || rule.upstreams.empty()) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "conditional rule requires non-empty suffix and upstreams"});
    }
    for (const UpstreamEndpoint &ep : rule.upstreams) {
      if (!ep.valid()) {
        return std::unexpected(Error{
            .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid conditional upstream endpoint"});
      }
    }
  }

  for (const UpstreamEndpoint &ep : config.fallbacks) {
    if (!ep.valid()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid fallback upstream endpoint"});
    }
  }
  for (const SocketAddr &bs : config.bootstrap_servers) {
    if (!bs.valid()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid bootstrap server address"});
    }
  }
  if (config.ecs_ipv4_prefix > 32) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "ecs_ipv4_prefix must be in range 0..32"});
  }
  if (config.ecs_ipv6_prefix > 128) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "ecs_ipv6_prefix must be in range 0..128"});
  }

  auto impl = std::make_unique<Impl>(config);
  return std::unique_ptr<ForwardingResolver>(new ForwardingResolver(std::move(impl)));
}

void ForwardingResolver::set_policy(UpstreamPolicy policy) noexcept {
  impl_->policy.store(static_cast<std::uint8_t>(policy), std::memory_order_relaxed);
}

UpstreamPolicy ForwardingResolver::policy() const noexcept {
  return static_cast<UpstreamPolicy>(impl_->policy.load(std::memory_order_relaxed));
}

ConnectionPoolStats ForwardingResolver::connection_pool_stats() const noexcept { return impl_->conn_pool.stats(); }

std::size_t ForwardingResolver::cache_size() const noexcept { return impl_->cache.size(); }

std::size_t ForwardingResolver::clear_cache() noexcept {
  const std::size_t before = impl_->cache.size();
  impl_->cache.clear();
  return before;
}

std::vector<UpstreamHealthSnapshot> ForwardingResolver::upstream_health() const {
  std::vector<UpstreamHealthSnapshot> out;
  std::size_t total = impl_->default_pool->endpoints.size();
  if (impl_->fallback_pool != nullptr) {
    total += impl_->fallback_pool->endpoints.size();
  }
  out.reserve(total);
  NXDROP_TU::append_pool_health(*impl_->default_pool, false, out);
  if (impl_->fallback_pool != nullptr) {
    NXDROP_TU::append_pool_health(*impl_->fallback_pool, true, out);
  }
  return out;
}

Result<CachedResolveResult> ForwardingResolver::try_resolve_cached(const DnsQuestion &question, const IpAddr &client_ip,
                                                                   std::span<std::byte> out_buf) {
  const auto ecs = impl_->compute_ecs(client_ip);
  const DnsCacheKeyView cache_key{
      .qname = question.qname(),
      .qtype = question.qtype,
      .qclass = question.qclass,
      .dnssec_ok = question.dnssec_ok,
      .ecs_hash = ecs.has_value() ? ecs->cache_key_hash() : 0U,
  };

  const auto lookup_res = impl_->cache.lookup(cache_key, DnsCache::Clock::now(), out_buf, question.id);
  if (lookup_res && lookup_res->status != CacheLookupStatus::Miss) {
    return CachedResolveResult{
        .bytes_written = lookup_res->bytes_written,
        .ttl = lookup_res->remaining_ttl,
        .stale_hit = (lookup_res->status == CacheLookupStatus::StaleHit),
        .needs_refresh = lookup_res->needs_refresh,
    };
  }
  return std::unexpected(Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "cache miss"});
}

Task<Result<DnsResponse>> ForwardingResolver::resolve(DnsQueryView query) {
  DnsQuestion question{};
  if (const auto st = parse_dns_query(query.wire, question); !st) {
    co_return std::unexpected(st.error());
  }

  const auto ecs = impl_->compute_ecs(query.client_ip);
  const DnsCacheKeyView cache_key{
      .qname = question.qname(),
      .qtype = question.qtype,
      .qclass = question.qclass,
      .dnssec_ok = question.dnssec_ok,
      .ecs_hash = ecs.has_value() ? ecs->cache_key_hash() : 0U,
  };

  if (!query.bypass_cache) {
    std::array<std::byte, NXDROP_TU::kMaxCachedDnsPacketSize> cached_buf{};
    const auto now = DnsCache::Clock::now();
    const auto lookup_res = impl_->cache.lookup(cache_key, now, cached_buf, question.id);
    if (lookup_res && lookup_res->status != CacheLookupStatus::Miss) {
      std::vector<std::byte> wire(cached_buf.begin(),
                                  cached_buf.begin() + static_cast<std::ptrdiff_t>(lookup_res->bytes_written));
      co_return DnsResponse{
          .wire = std::move(wire),
          .ttl = lookup_res->remaining_ttl,
          .from_cache = true,
          .stale_hit = (lookup_res->status == CacheLookupStatus::StaleHit),
          .needs_refresh = lookup_res->needs_refresh,
      };
    }
  }

  std::vector<std::byte> ecs_wire;
  std::span<const std::byte> upstream_wire = query.wire;
  if (ecs.has_value()) {
    if (const auto st = attach_edns_client_subnet(query.wire, *ecs, ecs_wire); !st) {
      co_return std::unexpected(st.error());
    }
    upstream_wire = ecs_wire;
  }

  NXDROP_TU::UpstreamPool &pool = impl_->select_pool(question.qname());
  const UpstreamPolicy active_policy = policy();

  Result<std::vector<std::byte>> upstream_res = impl_->query_pool(pool, active_policy, upstream_wire, question.id);
  if (!upstream_res && impl_->fallback_pool != nullptr) {
    upstream_res = impl_->query_pool(*impl_->fallback_pool, active_policy, upstream_wire, question.id);
  }

  if (!upstream_res) {
    co_return std::unexpected(upstream_res.error());
  }

  std::uint32_t ttl = 0;
  if (const auto min_ttl = extract_min_ttl(*upstream_res); min_ttl.has_value()) {
    ttl = *min_ttl;
  }
  if (ttl > 0) {
    impl_->cache.insert(cache_key, *upstream_res, ttl, DnsCache::Clock::now());
  }

  co_return DnsResponse{
      .wire = std::move(*upstream_res),
      .ttl = ttl,
      .from_cache = false,
  };
}

namespace {
namespace NXDROP_TU {

Task<Result<DnsResponse>> forwarding_resolve_trampoline(void *raw_ctx, DnsQueryView query) {
  auto *resolver = static_cast<ForwardingResolver *>(raw_ctx);
  return resolver->resolve(query);
}

Result<CachedResolveResult> forwarding_try_cached_trampoline(void *raw_ctx, const DnsQuestion &question,
                                                             const IpAddr &client_ip, std::span<std::byte> out_buf) {
  auto *resolver = static_cast<ForwardingResolver *>(raw_ctx);
  return resolver->try_resolve_cached(question, client_ip, out_buf);
}

void forwarding_destroy_trampoline(void *raw_ctx) { delete static_cast<ForwardingResolver *>(raw_ctx); }

} // namespace NXDROP_TU
} // namespace

ResolverBackend ForwardingResolver::backend() noexcept {
  return ResolverBackend{
      .resolve = &NXDROP_TU::forwarding_resolve_trampoline,
      .destroy = nullptr,
      .ctx = this,
      .name = "forwarding",
      .try_resolve_cached = &NXDROP_TU::forwarding_try_cached_trampoline,
  };
}

Result<ResolverBackend> create_forwarding_resolver(const ForwardingResolverConfig &config) {
  auto res = ForwardingResolver::create(config);
  if (!res) {
    return std::unexpected(res.error());
  }
  return ResolverBackend{
      .resolve = &NXDROP_TU::forwarding_resolve_trampoline,
      .destroy = &NXDROP_TU::forwarding_destroy_trampoline,
      .ctx = res->release(),
      .name = "forwarding",
      .try_resolve_cached = &NXDROP_TU::forwarding_try_cached_trampoline,
  };
}

} // namespace nxdrop
