// SPDX-License-Identifier: BSD-3-Clause

#include <resolver/ForwardingResolver.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cctype>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <dns/DnsMessage.hpp>
#include <memory>
#include <mutex>
#include <numeric>
#include <rules/ClientMatcher.hpp>
#include <string>
#include <string_view>
#include <thread>
#include <transport/ConnectionPool.hpp>
#include <transport/DnsTransport.hpp>
#include <unordered_map>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

using Clock = std::chrono::steady_clock;

constexpr std::size_t kMaxCachedDnsPacketSize = 4096;
constexpr double kEwmaAlpha = 0.3;
constexpr double kFailurePenaltyUs = 500000.0;

struct UpstreamStats {
  std::atomic<std::uint64_t> ewma_us_bits{std::bit_cast<std::uint64_t>(0.0)};
  std::atomic<std::uint64_t> samples{0};
  std::atomic<std::uint32_t> consecutive_failures{0};

  UpstreamStats() = default;
  UpstreamStats(const UpstreamStats &) = delete;
  UpstreamStats &operator=(const UpstreamStats &) = delete;
  UpstreamStats(UpstreamStats &&) = delete;
  UpstreamStats &operator=(UpstreamStats &&) = delete;
};

struct UpstreamSortKey {
  bool failed{false};
  bool unsampled{true};
  double ewma_us{0.0};
};

struct UpstreamPool {
  std::vector<UpstreamEndpoint> endpoints;
  std::unique_ptr<UpstreamStats[]> stats; // NOLINT(modernize-avoid-c-arrays)
  std::atomic<std::size_t> rr_cursor{0};

  explicit UpstreamPool(std::vector<UpstreamEndpoint> eps)
      // NOLINTNEXTLINE(modernize-avoid-c-arrays)
      : endpoints(std::move(eps)), stats(std::make_unique<UpstreamStats[]>(endpoints.size())) {}

  void fill_fastest_order(std::span<std::size_t> order) const noexcept {
    const std::size_t n = order.size();
    std::array<UpstreamSortKey, 16> stack_keys{};
    std::vector<UpstreamSortKey> heap_keys;
    std::span<UpstreamSortKey> keys;
    if (n <= stack_keys.size()) {
      keys = std::span<UpstreamSortKey>(stack_keys.data(), n);
    } else {
      heap_keys.resize(n);
      keys = heap_keys;
    }
    for (std::size_t i = 0; i < n; ++i) {
      order[i] = i;
      const UpstreamStats &s = stats[i];
      keys[i] = UpstreamSortKey{
          .failed = s.consecutive_failures.load(std::memory_order_relaxed) > 0,
          .unsampled = s.samples.load(std::memory_order_relaxed) == 0,
          .ewma_us = std::bit_cast<double>(s.ewma_us_bits.load(std::memory_order_relaxed)),
      };
    }
    std::ranges::stable_sort(order, [&](std::size_t a, std::size_t b) noexcept {
      const UpstreamSortKey &ka = keys[a];
      const UpstreamSortKey &kb = keys[b];
      if (ka.failed != kb.failed) {
        return !ka.failed;
      }
      if (ka.unsampled != kb.unsampled) {
        return ka.unsampled;
      }
      return ka.ewma_us < kb.ewma_us;
    });
  }

  void record_success(std::size_t idx, double latency_us) const noexcept {
    UpstreamStats &s = stats[idx];
    s.consecutive_failures.store(0, std::memory_order_relaxed);
    const std::uint64_t prev_samples = s.samples.fetch_add(1, std::memory_order_relaxed);
    if (prev_samples == 0) {
      s.ewma_us_bits.store(std::bit_cast<std::uint64_t>(latency_us), std::memory_order_relaxed);
      return;
    }
    std::uint64_t cur_bits = s.ewma_us_bits.load(std::memory_order_relaxed);
    while (true) {
      const double next = (kEwmaAlpha * latency_us) + ((1.0 - kEwmaAlpha) * std::bit_cast<double>(cur_bits));
      if (s.ewma_us_bits.compare_exchange_weak(cur_bits, std::bit_cast<std::uint64_t>(next), std::memory_order_relaxed,
                                               std::memory_order_relaxed)) {
        break;
      }
    }
  }

  void record_failure(std::size_t idx) const noexcept {
    UpstreamStats &s = stats[idx];
    s.consecutive_failures.fetch_add(1, std::memory_order_relaxed);
    std::uint64_t cur_bits = s.ewma_us_bits.load(std::memory_order_relaxed);
    while (true) {
      const double next = std::bit_cast<double>(cur_bits) + kFailurePenaltyUs;
      if (s.ewma_us_bits.compare_exchange_weak(cur_bits, std::bit_cast<std::uint64_t>(next), std::memory_order_relaxed,
                                               std::memory_order_relaxed)) {
        break;
      }
    }
    s.samples.fetch_add(1, std::memory_order_relaxed);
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

[[nodiscard]] bool endpoints_match(const std::vector<UpstreamEndpoint> &a, std::span<const UpstreamEndpoint> b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (format_upstream_url(a[i]) != format_upstream_url(b[i])) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] constexpr char lower_ascii_char(char c) noexcept {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c + ('a' - 'A'));
  }
  return c;
}

[[nodiscard]] bool iequals_domain_suffix(std::string_view qname, std::string_view suffix) noexcept {
  if (suffix.empty() || qname.size() < suffix.size()) {
    return false;
  }
  const std::size_t offset = qname.size() - suffix.size();
  for (std::size_t i = 0; i < suffix.size(); ++i) {
    if (lower_ascii_char(qname[offset + i]) != lower_ascii_char(suffix[i])) {
      return false;
    }
  }
  return offset == 0 || qname[offset - 1] == '.';
}

[[nodiscard]] bool match_in_addr_octet_range(std::string_view qname, std::string_view parent_suffix,
                                             std::uint32_t min_octet, std::uint32_t max_octet) noexcept {
  if (!iequals_domain_suffix(qname, parent_suffix) || qname.size() <= parent_suffix.size() + 1U) {
    return false;
  }
  const std::string_view prefix = qname.substr(0, qname.size() - parent_suffix.size() - 1U);
  const std::size_t dot = prefix.rfind('.');
  const std::string_view label = (dot == std::string_view::npos) ? prefix : prefix.substr(dot + 1U);
  if (label.empty() || label.size() > 3U) {
    return false;
  }
  for (const char c : label) {
    if (c < '0' || c > '9') {
      return false;
    }
  }
  std::uint32_t val = 0;
  const auto [ptr, ec] = std::from_chars(label.data(), label.data() + label.size(), val);
  if (ec != std::errc{} || ptr != label.data() + label.size()) {
    return false;
  }
  return val >= min_octet && val <= max_octet;
}

[[nodiscard]] std::string format_ptr_qname(const IpAddr &ip) {
  if (ip.family == IpFamily::V4) {
    return std::to_string(ip.bytes[3]) + "." + std::to_string(ip.bytes[2]) + "." + std::to_string(ip.bytes[1]) + "." +
           std::to_string(ip.bytes[0]) + ".in-addr.arpa";
  }
  static constexpr std::string_view kHex = "0123456789abcdef";
  std::string out;
  out.reserve(72);
  for (std::size_t idx = 16; idx > 0; --idx) {
    const auto b = static_cast<unsigned>(ip.bytes[idx - 1]);
    out.push_back(kHex[b & 0x0FU]);
    out.push_back('.');
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back('.');
  }
  out += "ip6.arpa";
  return out;
}

[[nodiscard]] std::vector<std::byte> build_ptr_query(std::uint16_t id, std::string_view qname) {
  std::vector<std::byte> pkt;
  pkt.reserve(64);
  const auto push16 = [&](std::uint16_t v) {
    pkt.push_back(static_cast<std::byte>((static_cast<std::uint32_t>(v) >> 8U) & 0xFFU));
    pkt.push_back(static_cast<std::byte>(static_cast<std::uint32_t>(v) & 0xFFU));
  };
  push16(id);
  push16(kDnsFlagRd);
  push16(1);
  push16(0);
  push16(0);
  push16(0);

  std::size_t pos = 0;
  while (pos < qname.size()) {
    const std::size_t dot = qname.find('.', pos);
    const std::size_t end = (dot == std::string_view::npos) ? qname.size() : dot;
    const std::size_t len = end - pos;
    pkt.push_back(static_cast<std::byte>(len));
    for (std::size_t i = pos; i < end; ++i) {
      pkt.push_back(static_cast<std::byte>(qname[i]));
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  pkt.push_back(std::byte{0});
  push16(kDnsTypePtr);
  push16(kDnsClassIn);
  return pkt;
}

std::atomic<std::uint16_t> g_ptr_txid{1};

void append_pool_health(const UpstreamPool &pool, bool is_fallback, std::vector<UpstreamHealthSnapshot> &out) {
  for (std::size_t i = 0; i < pool.endpoints.size(); ++i) {
    const UpstreamEndpoint &ep = pool.endpoints[i];
    const UpstreamStats &st = pool.stats[i];
    const std::uint32_t failures = st.consecutive_failures.load(std::memory_order_relaxed);
    out.push_back(UpstreamHealthSnapshot{
        .url = format_upstream_url(ep),
        .proto = std::string(transport_proto_name(ep.proto)),
        .ewma_us = std::bit_cast<double>(st.ewma_us_bits.load(std::memory_order_relaxed)),
        .samples = st.samples.load(std::memory_order_relaxed),
        .consecutive_failures = failures,
        .healthy = (failures == 0),
        .fallback = is_fallback,
    });
  }
}

[[nodiscard]] std::optional<DnsResponse> lookup_cached_dns_response(DnsCache &cache, const DnsCacheKeyView &cache_key,
                                                                    std::uint16_t txid) {
  std::array<std::byte, kMaxCachedDnsPacketSize> cached_buf{};
  const auto now = DnsCache::Clock::now();
  auto lookup_res = cache.lookup(cache_key, now, cached_buf, txid);
  if (lookup_res && lookup_res->status != CacheLookupStatus::Miss) {
    std::vector<std::byte> wire(cached_buf.begin(),
                                cached_buf.begin() + static_cast<std::ptrdiff_t>(lookup_res->bytes_written));
    return DnsResponse{
        .wire = std::move(wire),
        .ttl = lookup_res->remaining_ttl,
        .from_cache = true,
        .stale_hit = (lookup_res->status == CacheLookupStatus::StaleHit),
        .needs_refresh = lookup_res->needs_refresh,
    };
  }
  if (!lookup_res && lookup_res.error().code == ErrorCode::ResourceExhausted) {
    std::vector<std::byte> large_buf(65535);
    lookup_res = cache.lookup(cache_key, now, large_buf, txid);
    if (lookup_res && lookup_res->status != CacheLookupStatus::Miss) {
      large_buf.resize(lookup_res->bytes_written);
      return DnsResponse{
          .wire = std::move(large_buf),
          .ttl = lookup_res->remaining_ttl,
          .from_cache = true,
          .stale_hit = (lookup_res->status == CacheLookupStatus::StaleHit),
          .needs_refresh = lookup_res->needs_refresh,
      };
    }
  }
  return std::nullopt;
}

[[nodiscard]] Status strip_non_edns_opt(std::vector<std::byte> &wire, const DnsHeader &hdr, bool has_hdr) noexcept {
  std::uint8_t ext_rcode = 0;
  const auto stripped = strip_dns_opt_records(wire, wire, &ext_rcode);
  if (!stripped) {
    return std::unexpected(stripped.error());
  }
  wire.resize(*stripped);
  if (ext_rcode != 0U && has_hdr) {
    const std::uint32_t cleared_rcode =
        static_cast<std::uint32_t>(hdr.flags) & ~static_cast<std::uint32_t>(kDnsRcodeMask);
    const std::uint32_t flags = cleared_rcode | kDnsRcodeServFail;
    wire[2] = static_cast<std::byte>((flags >> 8U) & 0xFFU);
    wire[3] = static_cast<std::byte>(flags & 0xFFU);
  }
  return {};
}

} // namespace NXDROP_TU
} // namespace

struct ForwardingResolver::Impl {
  std::unique_ptr<NXDROP_TU::UpstreamPool> default_pool;
  std::unique_ptr<NXDROP_TU::UpstreamPool> fallback_pool;
  std::unique_ptr<NXDROP_TU::UpstreamPool> private_rdns_pool;
  bool use_private_rdns{true};
  std::vector<NXDROP_TU::CompiledConditionalRule> conditional_rules;
  int upstream_timeout_ms{2000};
  DnsCache cache;
  ConnectionPool conn_pool;
  std::atomic<std::uint8_t> policy{static_cast<std::uint8_t>(UpstreamPolicy::Fastest)};
  bool edns_client_subnet{false};
  std::uint8_t ecs_ipv4_prefix{24};
  std::uint8_t ecs_ipv6_prefix{56};
  IpAddr ecs_custom_ip{};
  std::mutex override_pools_mu;
  std::unordered_map<std::uint64_t, std::shared_ptr<NXDROP_TU::UpstreamPool>> override_pools;
  std::mutex race_threads_mu;
  std::vector<std::thread> race_threads;

  explicit Impl(const ForwardingResolverConfig &cfg)
      : default_pool(std::make_unique<NXDROP_TU::UpstreamPool>(cfg.upstreams)),
        fallback_pool(cfg.fallbacks.empty() ? nullptr : std::make_unique<NXDROP_TU::UpstreamPool>(cfg.fallbacks)),
        private_rdns_pool(cfg.private_rdns.empty() ? nullptr
                                                   : std::make_unique<NXDROP_TU::UpstreamPool>(cfg.private_rdns)),
        use_private_rdns(cfg.use_private_rdns), upstream_timeout_ms(cfg.upstream_timeout_ms), cache(cfg.cache_config),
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

  [[nodiscard]] std::shared_ptr<NXDROP_TU::UpstreamPool>
  get_or_create_override_pool(std::span<const UpstreamEndpoint> endpoints, std::uint64_t group_hash) {
    {
      const std::scoped_lock lock(override_pools_mu);
      if (const auto it = override_pools.find(group_hash); it != override_pools.end()) {
        if (NXDROP_TU::endpoints_match(it->second->endpoints, endpoints)) {
          return it->second;
        }
      }
    }
    auto pool =
        std::make_shared<NXDROP_TU::UpstreamPool>(std::vector<UpstreamEndpoint>(endpoints.begin(), endpoints.end()));
    {
      const std::scoped_lock lock(override_pools_mu);
      constexpr std::size_t kMaxOverridePools = 256;
      if (override_pools.size() < kMaxOverridePools) {
        if (const auto [it, inserted] = override_pools.emplace(group_hash, pool); !inserted) {
          if (NXDROP_TU::endpoints_match(it->second->endpoints, endpoints)) {
            return it->second;
          }
        }
      }
    }
    return pool;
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
                                                             std::span<const std::size_t> order,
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
      constexpr std::array<std::size_t, 1> kSingle{0};
      return query_ordered(pool, kSingle, query_wire, expected_id);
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
    const std::size_t n = pool.endpoints.size();
    if (n == 0) {
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "no upstreams configured"});
    }
    if (n == 1) {
      constexpr std::array<std::size_t, 1> kSingle{0};
      return query_ordered(pool, kSingle, query_wire, expected_id);
    }
    if (active_policy == UpstreamPolicy::Parallel) {
      return query_parallel(pool, query_wire, expected_id);
    }
    std::array<std::size_t, 16> stack_order{};
    std::vector<std::size_t> heap_order;
    std::span<std::size_t> order;
    if (n <= stack_order.size()) {
      order = std::span<std::size_t>(stack_order.data(), n);
    } else {
      heap_order.resize(n);
      order = heap_order;
    }
    if (active_policy == UpstreamPolicy::RoundRobin) {
      const std::size_t start = pool.rr_cursor.fetch_add(1, std::memory_order_relaxed) % n;
      for (std::size_t i = 0; i < n; ++i) {
        order[i] = (start + i) % n;
      }
      return query_ordered(pool, order, query_wire, expected_id);
    }
    pool.fill_fastest_order(order);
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
  for (const UpstreamEndpoint &ep : config.private_rdns) {
    if (!ep.valid()) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid private_rdns upstream endpoint"});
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
                                                                   std::span<std::byte> out_buf,
                                                                   std::uint64_t upstream_group_hash) {
  const auto ecs = impl_->compute_ecs(client_ip);
  const DnsCacheKeyView cache_key{
      .qname = question.qname(),
      .qtype = question.qtype,
      .qclass = question.qclass,
      .dnssec_ok = question.dnssec_ok,
      .checking_disabled = (question.flags & kDnsFlagCd) != 0U,
      .ecs_hash = ecs.has_value() ? ecs->cache_key_hash() : 0U,
      .upstream_group_hash = upstream_group_hash,
  };

  const auto lookup_res = impl_->cache.lookup(cache_key, DnsCache::Clock::now(), out_buf, question.id);
  if (!lookup_res && lookup_res.error().code == ErrorCode::ResourceExhausted) {
    return std::unexpected(lookup_res.error());
  }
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
  DnsQuestion parsed_buf{};
  const DnsQuestion *question_ptr = query.parsed_question;
  if (question_ptr == nullptr) {
    if (const auto st = parse_dns_query(query.wire, parsed_buf); !st) {
      co_return std::unexpected(st.error());
    }
    question_ptr = &parsed_buf;
  }
  const DnsQuestion &question = *question_ptr;

  const auto ecs = impl_->compute_ecs(query.client_ip);
  const bool has_override = !query.override_upstreams.empty();
  std::uint64_t effective_group_hash = 0;
  if (has_override) {
    effective_group_hash =
        (query.upstream_group_hash != 0) ? query.upstream_group_hash : hash_upstream_group(query.override_upstreams);
  }

  const DnsCacheKeyView cache_key{
      .qname = question.qname(),
      .qtype = question.qtype,
      .qclass = question.qclass,
      .dnssec_ok = question.dnssec_ok,
      .checking_disabled = (question.flags & kDnsFlagCd) != 0U,
      .ecs_hash = ecs.has_value() ? ecs->cache_key_hash() : 0U,
      .upstream_group_hash = effective_group_hash,
  };

  if (!query.bypass_cache && !query.skip_cache_lookup) {
    if (auto cached = NXDROP_TU::lookup_cached_dns_response(impl_->cache, cache_key, question.id); cached.has_value()) {
      co_return std::move(*cached);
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

  const UpstreamPolicy active_policy = policy();
  Result<std::vector<std::byte>> upstream_res =
      std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "no upstreams configured"});

  if (has_override) {
    const auto override_pool = impl_->get_or_create_override_pool(query.override_upstreams, effective_group_hash);
    upstream_res = impl_->query_pool(*override_pool, active_policy, upstream_wire, question.id);
  } else if (question.qtype == kDnsTypePtr && impl_->use_private_rdns && impl_->private_rdns_pool != nullptr &&
             is_private_rdns_qname(question.qname())) {
    upstream_res = impl_->query_pool(*impl_->private_rdns_pool, active_policy, query.wire, question.id);
  } else {
    NXDROP_TU::UpstreamPool &pool = impl_->select_pool(question.qname());
    upstream_res = impl_->query_pool(pool, active_policy, upstream_wire, question.id);
    if (!upstream_res && impl_->fallback_pool != nullptr) {
      upstream_res = impl_->query_pool(*impl_->fallback_pool, active_policy, upstream_wire, question.id);
    }
  }

  if (!upstream_res) {
    co_return std::unexpected(upstream_res.error());
  }

  DnsHeader upstream_hdr{};
  const bool has_hdr = parse_dns_header(*upstream_res, upstream_hdr).has_value();
  const bool is_truncated = has_hdr && (upstream_hdr.flags & kDnsFlagTc) != 0U;

  std::uint32_t ttl = 0;
  if (!is_truncated) {
    if (const auto min_ttl = extract_min_ttl(*upstream_res); min_ttl.has_value()) {
      ttl = *min_ttl;
    }
    if (ttl > 0) {
      impl_->cache.insert(cache_key, *upstream_res, ttl, DnsCache::Clock::now());
    }
  }

  if (!question.has_edns) {
    if (const auto st = NXDROP_TU::strip_non_edns_opt(*upstream_res, upstream_hdr, has_hdr); !st) {
      co_return std::unexpected(st.error());
    }
  }

  co_return DnsResponse{
      .wire = std::move(*upstream_res),
      .ttl = ttl,
      .from_cache = false,
  };
}

bool is_private_rdns_qname(std::string_view qname) noexcept {
  while (!qname.empty() && qname.back() == '.') {
    qname.remove_suffix(1);
  }
  if (qname.empty()) {
    return false;
  }
  if (NXDROP_TU::iequals_domain_suffix(qname, "10.in-addr.arpa") ||
      NXDROP_TU::iequals_domain_suffix(qname, "127.in-addr.arpa") ||
      NXDROP_TU::iequals_domain_suffix(qname, "168.192.in-addr.arpa") ||
      NXDROP_TU::iequals_domain_suffix(qname, "254.169.in-addr.arpa")) {
    return true;
  }
  if (NXDROP_TU::match_in_addr_octet_range(qname, "172.in-addr.arpa", 16U, 31U) ||
      NXDROP_TU::match_in_addr_octet_range(qname, "100.in-addr.arpa", 64U, 127U)) {
    return true;
  }
  return NXDROP_TU::iequals_domain_suffix(qname, "c.f.ip6.arpa") ||
         NXDROP_TU::iequals_domain_suffix(qname, "d.f.ip6.arpa") ||
         NXDROP_TU::iequals_domain_suffix(qname, "8.e.f.ip6.arpa") ||
         NXDROP_TU::iequals_domain_suffix(qname, "9.e.f.ip6.arpa") ||
         NXDROP_TU::iequals_domain_suffix(qname, "a.e.f.ip6.arpa") ||
         NXDROP_TU::iequals_domain_suffix(qname, "b.e.f.ip6.arpa");
}

Result<std::string> resolve_ptr_hostname(const IpAddr &ip, std::span<const UpstreamEndpoint> private_rdns,
                                         int timeout_ms) {
  if (!ip.valid()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IP address for PTR lookup"});
  }
  if (private_rdns.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "no private_rdns upstreams configured"});
  }
  if (timeout_ms <= 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "timeout_ms must be positive"});
  }

  const std::string qname = NXDROP_TU::format_ptr_qname(ip);
  const std::uint16_t txid = NXDROP_TU::g_ptr_txid.fetch_add(1, std::memory_order_relaxed);
  const std::vector<std::byte> query = NXDROP_TU::build_ptr_query(txid, qname);
  ConnectionPool pool;

  Error last_err{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "PTR record not found"};
  for (const UpstreamEndpoint &ep : private_rdns) {
    if (!ep.valid()) {
      last_err = Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid private_rdns endpoint"};
      continue;
    }
    const auto resp = pool.exchange(ep, query, txid, timeout_ms);
    if (!resp) {
      last_err = resp.error();
      continue;
    }
    std::vector<std::string> targets;
    if (const auto st = extract_ptr_targets(*resp, targets); !st) {
      last_err = st.error();
      continue;
    }
    if (!targets.empty()) {
      return targets.front();
    }
    last_err = Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "PTR answer contained no hostname"};
  }
  return std::unexpected(last_err);
}

namespace {
namespace NXDROP_TU {

Task<Result<DnsResponse>> forwarding_resolve_trampoline(void *raw_ctx, DnsQueryView query) {
  auto *resolver = static_cast<ForwardingResolver *>(raw_ctx);
  return resolver->resolve(query);
}

Result<CachedResolveResult> forwarding_try_cached_trampoline(void *raw_ctx, const DnsQuestion &question,
                                                             const IpAddr &client_ip, std::span<std::byte> out_buf,
                                                             std::uint64_t upstream_group_hash) {
  auto *resolver = static_cast<ForwardingResolver *>(raw_ctx);
  return resolver->try_resolve_cached(question, client_ip, out_buf, upstream_group_hash);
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
