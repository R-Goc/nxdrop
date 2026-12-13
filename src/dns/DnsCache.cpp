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
                                         bool dnssec_ok) noexcept {
  std::size_t h = fnv1a_hash(qname);
  const std::size_t meta = (static_cast<std::size_t>(qtype) << 17U) | (static_cast<std::size_t>(qclass) << 1U) |
                           static_cast<std::size_t>(dnssec_ok ? 1U : 0U);
  h ^= meta + 0x9e3779b97f4a7c15ULL + (h << 6U) + (h >> 2U);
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
  return NXDROP_TU::hash_key_parts(k.qname, k.qtype, k.qclass, k.dnssec_ok);
}

std::size_t DnsCache::KeyHash::operator()(const DnsCacheKey &k) const noexcept {
  return NXDROP_TU::hash_key_parts(k.qname, k.qtype, k.qclass, k.dnssec_ok);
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
    return CacheLookupResult{.status = CacheLookupStatus::Hit, .bytes_written = nbytes, .remaining_ttl = remaining};
  }

  if (const auto st = rewrite_response_id_and_ttl(out_slice, new_txid, 0, config_.stale_reply_ttl_secs); !st) {
    return std::unexpected(st.error());
  }
  return CacheLookupResult{
      .status = CacheLookupStatus::StaleHit, .bytes_written = nbytes, .remaining_ttl = config_.stale_reply_ttl_secs};
}

void DnsCache::insert(const DnsCacheKeyView &key, std::span<const std::byte> response_wire, std::uint32_t ttl_secs,
                      Clock::time_point now) {
  NXDROP_TRACE_SCOPE_N("DnsCache::insert");
  if (ttl_secs == 0 || response_wire.size() < kDnsHeaderSize) {
    return;
  }

  const std::uint32_t clamped_ttl = std::min(ttl_secs, config_.max_ttl_secs);
  const auto expires_at = now + std::chrono::seconds(clamped_ttl);
  const auto stale_until = expires_at + std::chrono::seconds(config_.stale_grace_secs);

  Shard &shard = shards_[shard_index(key)];
  const std::scoped_lock lock(shard.mu);

  if (const auto it = shard.index.find(key); it != shard.index.end()) {
    const auto entry_it = it->second;
    entry_it->wire.assign(response_wire.begin(), response_wire.end());
    entry_it->inserted_at = now;
    entry_it->expires_at = expires_at;
    entry_it->stale_until = stale_until;
    entry_it->original_ttl = clamped_ttl;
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
  };

  shard.lru.push_front(Entry{
      .key = owned_key,
      .wire = std::vector<std::byte>(response_wire.begin(), response_wire.end()),
      .inserted_at = now,
      .expires_at = expires_at,
      .stale_until = stale_until,
      .original_ttl = clamped_ttl,
  });
  shard.index.emplace(std::move(owned_key), shard.lru.begin());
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
