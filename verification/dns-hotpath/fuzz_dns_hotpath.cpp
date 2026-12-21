// SPDX-License-Identifier: BSD-3-Clause

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dns/DnsCache.hpp>
#include <dns/DnsMessage.hpp>
#include <span>
#include <string>
#include <vector>

namespace {

[[noreturn]] void fail_invariant(const char *name, const char *detail) noexcept {
  (void)std::fprintf(stderr, "FORMAL VERIFICATION INVARIANT VIOLATION [%s]: %s\n", name, detail);
  std::abort();
}

void check_synthesized_reply(std::span<const std::byte> reply, std::uint16_t expected_id, const char *inv_name) {
  if (reply.size() < nxdrop::kDnsHeaderSize) {
    fail_invariant(inv_name, "synthesized reply shorter than 12-byte DNS header");
  }
  nxdrop::DnsHeader hdr{};
  if (!nxdrop::parse_dns_header(reply, hdr).has_value()) {
    fail_invariant(inv_name, "synthesized reply failed parse_dns_header");
  }
  if (hdr.id != expected_id) {
    fail_invariant(inv_name, "synthesized reply TXID does not match query TXID");
  }
  if ((hdr.flags & nxdrop::kDnsFlagQr) == 0U) {
    fail_invariant(inv_name, "synthesized reply missing QR=1 flag");
  }
  if ((hdr.flags & nxdrop::kDnsFlagAd) != 0U) {
    fail_invariant(inv_name, "synthesized reply leaked AD=1 DNSSEC authenticated flag");
  }
}

void verify_query_and_synthesis(std::span<const std::byte> wire) {
  nxdrop::DnsQuestion q{};
  if (!nxdrop::parse_dns_query(wire, q).has_value()) {
    return;
  }

  // Invariant 2: QNAME canonicalization and bounds.
  const std::string_view qname = q.qname();
  if (qname.size() > nxdrop::kMaxDnsNameLen) {
    fail_invariant("qname_bounds", "qname length exceeded kMaxDnsNameLen");
  }
  if (q.question_end_offset > wire.size() || q.question_end_offset < nxdrop::kDnsHeaderSize) {
    fail_invariant("question_offset_bounds", "question_end_offset outside wire bounds");
  }
  for (const char ch : qname) {
    if (ch >= 'A' && ch <= 'Z') {
      fail_invariant("qname_lowercase", "qname contained unnormalized uppercase ASCII");
    }
  }

  // Invariant 3: AD=0, QR=1, TXID match on all blocked and rewritten responses.
  std::array<std::byte, 4096> out_buf{};
  constexpr std::array<nxdrop::BlockMode, 3> kModes{
      nxdrop::BlockMode::NullIp,
      nxdrop::BlockMode::NxDomain,
      nxdrop::BlockMode::Refused,
  };
  for (const nxdrop::BlockMode mode : kModes) {
    const auto res = nxdrop::build_blocked_response(wire, q, mode, out_buf);
    if (res.has_value()) {
      if (*res > out_buf.size()) {
        fail_invariant("blocked_reply_bounds", "build_blocked_response reported size > out_buf");
      }
      check_synthesized_reply(std::span<const std::byte>(out_buf.data(), *res), q.id, "blocked_reply_ad_zero");
    }
  }

  static const nxdrop::BlockResponseConfig kCustomIpCfg{
      .mode = nxdrop::BlockMode::CustomIp,
      .custom_ipv4 = "192.0.2.1",
      .custom_ipv6 = "2001:db8::1",
      .ttl_secs = 42,
  };
  if (const auto res = nxdrop::build_blocked_response(wire, q, kCustomIpCfg, out_buf); res.has_value()) {
    if (*res > out_buf.size()) {
      fail_invariant("custom_ip_reply_bounds", "build_blocked_response(CustomIp) reported size > out_buf");
    }
    check_synthesized_reply(std::span<const std::byte>(out_buf.data(), *res), q.id, "custom_ip_reply_ad_zero");
  }

  static const std::array<nxdrop::DnsRewriteSpec, 6> kRewrites{{
      nxdrop::DnsRewriteSpec{.rcode = nxdrop::kDnsRcodeNoError, .rrtype = nxdrop::kDnsTypeA, .value = "1.2.3.4"},
      nxdrop::DnsRewriteSpec{.rcode = nxdrop::kDnsRcodeNoError, .rrtype = nxdrop::kDnsTypeAaaa, .value = "2001:db8::1"},
      nxdrop::DnsRewriteSpec{
          .rcode = nxdrop::kDnsRcodeNoError, .rrtype = nxdrop::kDnsTypeCname, .value = "safe.example.com"},
      nxdrop::DnsRewriteSpec{.rcode = nxdrop::kDnsRcodeNoError, .rrtype = nxdrop::kDnsTypeTxt, .value = "blocked"},
      nxdrop::DnsRewriteSpec{.rcode = nxdrop::kDnsRcodeNxDomain, .rrtype = 0, .value = {}},
      nxdrop::DnsRewriteSpec{.rcode = nxdrop::kDnsRcodeRefused, .rrtype = 0, .value = {}},
  }};
  for (const auto &spec : kRewrites) {
    const auto res = nxdrop::build_rewrite_response(wire, q, spec, out_buf);
    if (res.has_value()) {
      if (*res > out_buf.size()) {
        fail_invariant("rewrite_reply_bounds", "build_rewrite_response reported size > out_buf");
      }
      check_synthesized_reply(std::span<const std::byte>(out_buf.data(), *res), q.id, "rewrite_reply_ad_zero");
    }
  }
  static const std::array<nxdrop::DnsRewriteSpec, 2> kMultiRewrites{{
      nxdrop::DnsRewriteSpec{.rcode = nxdrop::kDnsRcodeNoError, .rrtype = nxdrop::kDnsTypeA, .value = "1.2.3.4"},
      nxdrop::DnsRewriteSpec{.rcode = nxdrop::kDnsRcodeNoError, .rrtype = nxdrop::kDnsTypeA, .value = "5.6.7.8"},
  }};
  if (const auto res =
          nxdrop::build_rewrite_response(wire, q, std::span<const nxdrop::DnsRewriteSpec>(kMultiRewrites), out_buf);
      res.has_value()) {
    if (*res > out_buf.size()) {
      fail_invariant("multi_rewrite_reply_bounds", "build_rewrite_response(span) reported size > out_buf");
    }
    check_synthesized_reply(std::span<const std::byte>(out_buf.data(), *res), q.id, "multi_rewrite_reply_ad_zero");
  }

  // Invariant 5: RFC 7871 ECS attach/extract round-trip and header validity.
  static const nxdrop::EcsSubnet kEcsV4 =
      nxdrop::make_ecs_subnet(std::array<std::uint8_t, 16>{198, 51, 100, 42}, false, 24);
  std::vector<std::byte> ecs_wire;
  if (nxdrop::attach_edns_client_subnet(wire, kEcsV4, ecs_wire).has_value()) {
    nxdrop::DnsHeader ecs_hdr{};
    if (!nxdrop::parse_dns_header(ecs_wire, ecs_hdr).has_value()) {
      fail_invariant("ecs_attach_header", "attach_edns_client_subnet produced unparseable header");
    }
    const auto extracted = nxdrop::extract_edns_client_subnet(ecs_wire);
    if (!extracted.has_value() || !extracted->has_value() || **extracted != kEcsV4) {
      fail_invariant("ecs_roundtrip", "extract_edns_client_subnet did not match attached ECS subnet");
    }
  }
}

void verify_response_ttl_and_cache(std::span<const std::byte> wire, std::uint16_t new_id, std::uint32_t elapsed_secs) {
  std::vector<std::string> cnames;
  (void)nxdrop::extract_cname_targets(wire, cnames);
  std::vector<std::string> ptrs;
  (void)nxdrop::extract_ptr_targets(wire, ptrs);
  std::vector<std::string> answer_ips;
  (void)nxdrop::extract_answer_ips(wire, answer_ips);
  (void)nxdrop::extract_edns_client_subnet(wire);

  const auto min_ttl = nxdrop::extract_min_ttl(wire);
  if (!min_ttl.has_value()) {
    return;
  }

  std::vector<std::byte> mut_wire(wire.begin(), wire.end());
  const auto rw = nxdrop::rewrite_response_id_and_ttl(mut_wire, new_id, elapsed_secs);
  if (!rw.has_value()) {
    return;
  }

  // Invariant 4: TXID rewritten and min TTL monotonically non-increasing.
  nxdrop::DnsHeader hdr{};
  if (!nxdrop::parse_dns_header(mut_wire, hdr).has_value() || hdr.id != new_id) {
    fail_invariant("rewrite_txid", "rewrite_response_id_and_ttl did not preserve new TXID");
  }
  const auto new_min_ttl = nxdrop::extract_min_ttl(mut_wire);
  if (new_min_ttl.has_value() && *new_min_ttl > *min_ttl) {
    fail_invariant("ttl_monotonic", "rewrite_response_id_and_ttl increased min TTL");
  }

  // Exercise DnsCache insert + lookup with bounded shard capacity, optimistic caching, and key isolation.
  nxdrop::DnsQuestion q{};
  if (nxdrop::parse_dns_query(wire, q).has_value() && *min_ttl > 0U && wire.size() <= 4096U) {
    static nxdrop::DnsCache cache(nxdrop::DnsCacheConfig{
        .shard_count = 4,
        .max_entries_per_shard = 16,
        .stale_grace_secs = 30,
        .stale_reply_ttl_secs = 5,
        .min_ttl_secs = 1,
        .max_ttl_secs = 86400,
        .optimistic = true,
        .optimistic_max_age_secs = 3600,
    });
    const auto now = nxdrop::DnsCache::Clock::now();
    const nxdrop::DnsCacheKeyView key{
        .qname = q.qname(),
        .qtype = q.qtype,
        .qclass = q.qclass,
        .dnssec_ok = q.dnssec_ok,
        .ecs_hash = static_cast<std::uint64_t>(new_id & 3U),
        .upstream_group_hash = static_cast<std::uint64_t>(elapsed_secs & 3U),
    };
    cache.insert(key, wire, *min_ttl, now);
    if (cache.size() > 4U * 16U) {
      fail_invariant("cache_bound", "DnsCache exceeded shard_count * max_entries_per_shard");
    }
    std::array<std::byte, 4096> hit_buf{};
    const auto hit = cache.lookup(key, now + std::chrono::seconds(1), hit_buf, new_id);
    if (hit.has_value() && hit->status != nxdrop::CacheLookupStatus::Miss) {
      nxdrop::DnsHeader hit_hdr{};
      if (!nxdrop::parse_dns_header(std::span<const std::byte>(hit_buf.data(), hit->bytes_written), hit_hdr)
               .has_value() ||
          hit_hdr.id != new_id) {
        fail_invariant("cache_txid", "DnsCache lookup did not rewrite TXID");
      }
    }
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  const std::span<const std::byte> wire(reinterpret_cast<const std::byte *>(data), size);

  // Invariant 1: parse_dns_header never crashes or triggers UB on arbitrary bytes.
  nxdrop::DnsHeader hdr{};
  (void)nxdrop::parse_dns_header(wire, hdr);

  verify_query_and_synthesis(wire);

  const std::uint16_t new_id = size >= 2 ? static_cast<std::uint16_t>((data[0] << 8U) | data[1]) : 0x1234U;
  const std::uint32_t elapsed = size >= 3 ? static_cast<std::uint32_t>(data[size - 1]) : 5U;
  verify_response_ttl_and_cache(wire, new_id, elapsed);

  return 0;
}
