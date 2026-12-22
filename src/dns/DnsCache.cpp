// SPDX-License-Identifier: BSD-3-Clause

#include <dns/DnsCache.hpp>

#include <algorithm>
#include <bit>
#include <common/Trace.hpp>
#include <cstring>
#include <dns/DnsMessage.hpp>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

[[nodiscard]] std::size_t fnv1a_hash(std::string_view sv) noexcept {
  std::size_t hash = 14695981039346656037ULL;
  for (const char ch : sv) {
    hash ^= static_cast<std::size_t>(static_cast<unsigned char>(ch));
    hash *= 1099511628211ULL;
  }
  return hash;
}

[[nodiscard]] std::size_t hash_key_parts(std::string_view qname, std::uint16_t qtype, std::uint16_t qclass,
                                         bool dnssec_ok, bool checking_disabled, std::uint64_t ecs_hash,
                                         std::uint64_t upstream_group_hash) noexcept {
  std::size_t h = fnv1a_hash(qname);
  const std::uint64_t meta = (static_cast<std::uint64_t>(qtype) << 18U) | (static_cast<std::uint64_t>(qclass) << 2U) |
                             (static_cast<std::uint64_t>(dnssec_ok ? 1U : 0U) << 1U) |
                             static_cast<std::uint64_t>(checking_disabled ? 1U : 0U);
  const std::size_t folded_meta = static_cast<std::size_t>(meta ^ (meta >> 32U));
  h ^= folded_meta + 0x9e3779b97f4a7c15ULL + (h << 6U) + (h >> 2U);
  if (ecs_hash != 0) {
    h ^= static_cast<std::size_t>(ecs_hash) + 0x9e3779b97f4a7c15ULL + (h << 6U) + (h >> 2U);
  }
  if (upstream_group_hash != 0) {
    h ^= static_cast<std::size_t>(upstream_group_hash) + 0x9e3779b97f4a7c15ULL + (h << 6U) + (h >> 2U);
  }
  return h;
}

[[nodiscard]] std::size_t normalize_shard_count(std::size_t requested) noexcept {
  if (requested <= 1) {
    return 1;
  }
  return std::bit_ceil(requested);
}

} // namespace NXDROP_TU
} // namespace

std::size_t DnsCache::KeyHash::operator()(const DnsCacheKeyView &k) const noexcept {
  return NXDROP_TU::hash_key_parts(k.qname, k.qtype, k.qclass, k.dnssec_ok, k.checking_disabled, k.ecs_hash,
                                   k.upstream_group_hash);
}

std::size_t DnsCache::KeyHash::operator()(const DnsCacheKey &k) const noexcept {
  return NXDROP_TU::hash_key_parts(k.qname, k.qtype, k.qclass, k.dnssec_ok, k.checking_disabled, k.ecs_hash,
                                   k.upstream_group_hash);
}

DnsCache::DnsCache(const DnsCacheConfig &config)
    : config_(config), shard_mask_(NXDROP_TU::normalize_shard_count(config.shard_count) - 1),
      shards_(NXDROP_TU::normalize_shard_count(config.shard_count)) {
  config_.shard_count = shards_.size();
  if (config_.max_entries_per_shard == 0) {
    config_.max_entries_per_shard = 1;
  }
}

std::size_t DnsCache::shard_index(const DnsCacheKeyView &key) const noexcept { return KeyHash{}(key)&shard_mask_; }

Result<CacheLookupResult> DnsCache::lookup(const DnsCacheKeyView &key, Clock::time_point now,
                                           std::span<std::byte> out_buf, std::uint16_t new_txid) {
  NXDROP_TRACE_SCOPE_N("DnsCache::lookup");
  Shard &shard = shards_[shard_index(key)];
  const std::scoped_lock lock(shard.mu);

  const auto it = shard.index.find(key);
  if (it == shard.index.end()) {
    return CacheLookupResult{.status = CacheLookupStatus::Miss, .bytes_written = 0, .remaining_ttl = 0};
  }

  const auto entry_it = it->second;
  if (now >= entry_it->stale_until) {
    shard.index.erase(it);
    shard.lru.erase(entry_it);
    return CacheLookupResult{.status = CacheLookupStatus::Miss, .bytes_written = 0, .remaining_ttl = 0};
  }

  if (out_buf.size() < entry_it->wire.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for cache"});
  }

  shard.lru.splice(shard.lru.begin(), shard.lru, entry_it);

  const std::size_t nbytes = entry_it->wire.size();
  std::memcpy(out_buf.data(), entry_it->wire.data(), nbytes);
  const auto out_slice = out_buf.first(nbytes);

  const auto should_trigger_refresh = [&](Entry &entry) noexcept -> bool {
    if (!entry.refreshing) {
      entry.refreshing = true;
      entry.last_refresh_at = now;
      return true;
    }
    const auto refresh_window = std::chrono::seconds(std::max<std::uint32_t>(5U, config_.stale_reply_ttl_secs));
    if (now >= entry.last_refresh_at && (now - entry.last_refresh_at) >= refresh_window) {
      entry.last_refresh_at = now;
      return true;
    }
    return false;
  };

  if (now < entry_it->expires_at) {
    const auto elapsed =
        now > entry_it->inserted_at
            ? static_cast<std::uint32_t>(
                  std::chrono::duration_cast<std::chrono::seconds>(now - entry_it->inserted_at).count())
            : 0U;
    if (const auto st = rewrite_response_id_and_ttl(out_slice, new_txid, elapsed); !st) {
      return std::unexpected(st.error());
    }
    const auto remaining = static_cast<std::uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(entry_it->expires_at - now).count());
    bool needs_refresh = false;
    if (config_.optimistic && entry_it->original_ttl > 0 &&
        static_cast<std::uint64_t>(remaining) * 10ULL <= static_cast<std::uint64_t>(entry_it->original_ttl)) {
      needs_refresh = should_trigger_refresh(*entry_it);
    }
    return CacheLookupResult{
        .status = CacheLookupStatus::Hit,
        .bytes_written = nbytes,
        .remaining_ttl = remaining,
        .needs_refresh = needs_refresh,
    };
  }

  if (const auto st = rewrite_response_id_and_ttl(out_slice, new_txid, 0, config_.stale_reply_ttl_secs); !st) {
    return std::unexpected(st.error());
  }
  const bool needs_refresh = should_trigger_refresh(*entry_it);
  return CacheLookupResult{
      .status = CacheLookupStatus::StaleHit,
      .bytes_written = nbytes,
      .remaining_ttl = config_.stale_reply_ttl_secs,
      .needs_refresh = needs_refresh,
  };
}

void DnsCache::insert(const DnsCacheKeyView &key, std::span<const std::byte> response_wire, std::uint32_t ttl_secs,
                      Clock::time_point now) {
  NXDROP_TRACE_SCOPE_N("DnsCache::insert");
  if (ttl_secs == 0 || response_wire.size() < kDnsHeaderSize) {
    return;
  }

  std::uint32_t clamped_ttl = ttl_secs;
  if (config_.min_ttl_secs > 0) {
    clamped_ttl = std::max(clamped_ttl, config_.min_ttl_secs);
  }
  clamped_ttl = std::min(clamped_ttl, config_.max_ttl_secs);

  DnsHeader hdr{};
  if (!parse_dns_header(response_wire, hdr).has_value() || (hdr.flags & kDnsFlagTc) != 0U) {
    return;
  }

  std::vector<std::byte> stored_wire(response_wire.size());
  std::uint8_t ext_rcode = 0;
  const auto stripped_len = strip_dns_opt_records(response_wire, stored_wire, &ext_rcode);
  if (!stripped_len.has_value() || ext_rcode != 0U) {
    return;
  }
  stored_wire.resize(*stripped_len);

  if (clamped_ttl != ttl_secs) {
    if (!rewrite_response_id_and_ttl(stored_wire, hdr.id, 0, clamped_ttl).has_value()) {
      return;
    }
  }

  const auto expires_at = now + std::chrono::seconds(clamped_ttl);
  const std::uint32_t effective_grace = config_.optimistic
                                            ? std::max(config_.stale_grace_secs, config_.optimistic_max_age_secs)
                                            : config_.stale_grace_secs;
  const auto stale_until = expires_at + std::chrono::seconds(effective_grace);

  Shard &shard = shards_[shard_index(key)];
  const std::scoped_lock lock(shard.mu);

  if (const auto it = shard.index.find(key); it != shard.index.end()) {
    const auto entry_it = it->second;
    entry_it->wire = std::move(stored_wire);
    entry_it->inserted_at = now;
    entry_it->expires_at = expires_at;
    entry_it->stale_until = stale_until;
    entry_it->original_ttl = clamped_ttl;
    entry_it->refreshing = false;
    entry_it->last_refresh_at = Clock::time_point{};
    shard.lru.splice(shard.lru.begin(), shard.lru, entry_it);
    return;
  }

  while (shard.lru.size() >= config_.max_entries_per_shard) {
    const Entry &victim = shard.lru.back();
    shard.index.erase(victim.key);
    shard.lru.pop_back();
  }

  DnsCacheKey owned_key{
      .qname = std::string(key.qname),
      .qtype = key.qtype,
      .qclass = key.qclass,
      .dnssec_ok = key.dnssec_ok,
      .checking_disabled = key.checking_disabled,
      .ecs_hash = key.ecs_hash,
      .upstream_group_hash = key.upstream_group_hash,
  };

  shard.lru.push_front(Entry{
      .key = owned_key,
      .wire = std::move(stored_wire),
      .inserted_at = now,
      .expires_at = expires_at,
      .stale_until = stale_until,
      .original_ttl = clamped_ttl,
      .refreshing = false,
      .last_refresh_at = Clock::time_point{},
  });
  shard.index.emplace(std::move(owned_key), shard.lru.begin());
}

void DnsCache::clear() noexcept {
  for (Shard &shard : shards_) {
    const std::scoped_lock lock(shard.mu);
    shard.index.clear();
    shard.lru.clear();
  }
}

std::size_t DnsCache::size() const noexcept {
  std::size_t total = 0;
  for (const Shard &shard : shards_) {
    const std::scoped_lock lock(shard.mu);
    total += shard.lru.size();
  }
  return total;
}

} // namespace nxdrop
