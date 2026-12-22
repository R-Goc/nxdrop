// SPDX-License-Identifier: BSD-3-Clause

#include <algorithm>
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

  std::vector<std::byte> stripped_buf(wire.size());
  std::uint8_t ext_rcode = 0;
  if (const auto stripped = nxdrop::strip_dns_opt_records(wire, stripped_buf, &ext_rcode); stripped.has_value()) {
    if (*stripped > wire.size()) {
      fail_invariant("strip_opt_bounds", "strip_dns_opt_records grew packet");
    }
    std::vector<std::byte> inplace_buf(wire.begin(), wire.end());
    std::uint8_t inplace_ext = 0;
    const auto inplace_len = nxdrop::strip_dns_opt_records(inplace_buf, inplace_buf, &inplace_ext);
    if (!inplace_len.has_value() || *inplace_len != *stripped || inplace_ext != ext_rcode) {
      fail_invariant("strip_opt_inplace", "in-place strip_dns_opt_records diverged from disjoint copy");
    }
    if (std::memcmp(stripped_buf.data(), inplace_buf.data(), *stripped) != 0) {
      fail_invariant("strip_opt_inplace_bytes", "in-place strip_dns_opt_records bytes diverged");
    }
  }

  const auto check_shaped = [&](std::span<const std::byte> shaped, bool is_tcp, const nxdrop::DnsQuestion &sq,
                                const nxdrop::DnsHeader &orig_hdr) {
    nxdrop::DnsHeader sh{};
    if (!nxdrop::parse_dns_header(shaped, sh).has_value()) {
      fail_invariant("shape_header", "shape_dns_response produced unparseable header");
    }
    if (sh.id != sq.id) {
      fail_invariant("shape_txid", "shape_dns_response did not set query TXID");
    }
    if (!nxdrop::extract_min_ttl(shaped).has_value()) {
      fail_invariant("shape_valid_wire", "shape_dns_response produced invalid RR structure or compression pointer");
    }
    if (!is_tcp && shaped.size() > sq.effective_udp_payload_size(nxdrop::kServerEdnsUdpSize)) {
      fail_invariant("shape_udp_limit", "shape_dns_response exceeded effective UDP payload limit");
    }
    if (is_tcp && (orig_hdr.flags & nxdrop::kDnsFlagTc) == 0U && (sh.flags & nxdrop::kDnsFlagTc) != 0U) {
      fail_invariant("shape_tcp_tc", "shape_dns_response set TC=1 on TCP response");
    }
    if (!sq.dnssec_ok && (sq.flags & nxdrop::kDnsFlagAd) == 0U && (sh.flags & nxdrop::kDnsFlagAd) != 0U) {
      fail_invariant("shape_ad_clear", "shape_dns_response leaked AD=1 without DO or query AD");
    }
    if (!sq.has_edns) {
      std::vector<std::byte> opt_check(shaped.size());
      const auto opt_stripped = nxdrop::strip_dns_opt_records(shaped, opt_check);
      if (!opt_stripped.has_value() || *opt_stripped != shaped.size()) {
        fail_invariant("shape_non_edns_opt", "shape_dns_response emitted OPT RR to non-EDNS client");
      }
    } else if (shaped.size() >= nxdrop::kEdnsOptHeaderSize) {
      std::vector<std::byte> opt_check(shaped.size());
      const auto opt_stripped = nxdrop::strip_dns_opt_records(shaped, opt_check);
      if (opt_stripped.has_value() && *opt_stripped < shaped.size()) {
        if (shaped.size() - *opt_stripped != nxdrop::kEdnsOptHeaderSize) {
          fail_invariant("shape_edns_opt_len", "shape_dns_response emitted OPT RR with non-empty RDATA");
        }
      }
    }
  };

  nxdrop::DnsHeader orig_hdr{};
  if (nxdrop::parse_dns_header(wire, orig_hdr).has_value()) {
    std::array<std::byte, 4096> shape_out{};
    for (const bool is_tcp : {false, true}) {
      const nxdrop::ResponseShapeOptions opts{.is_tcp = is_tcp, .emit_edns_opt = true};
      if (const auto slen = nxdrop::shape_dns_response(wire, q, shape_out, opts); slen.has_value()) {
        check_shaped(std::span<const std::byte>(shape_out.data(), *slen), is_tcp, q, orig_hdr);
        std::vector<std::byte> inplace_shape(std::max<std::size_t>(wire.size(), 4096U));
        std::memcpy(inplace_shape.data(), wire.data(), wire.size());
        const auto ilen = nxdrop::shape_dns_response(std::span<const std::byte>(inplace_shape.data(), wire.size()), q,
                                                     inplace_shape, opts);
        if (!ilen.has_value() || *ilen != *slen || std::memcmp(shape_out.data(), inplace_shape.data(), *slen) != 0) {
          fail_invariant("shape_inplace", "in-place shape_dns_response diverged from disjoint copy");
        }
      }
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

  std::vector<std::byte> stripped_resp(wire.size());
  std::uint8_t resp_ext_rcode = 0;
  if (const auto slen = nxdrop::strip_dns_opt_records(wire, stripped_resp, &resp_ext_rcode); slen.has_value()) {
    if (*slen > wire.size()) {
      fail_invariant("resp_strip_bounds", "strip_dns_opt_records grew response packet");
    }
    const auto stripped_view = std::span<const std::byte>(stripped_resp.data(), *slen);
    if (!nxdrop::extract_min_ttl(stripped_view).has_value()) {
      fail_invariant("resp_strip_valid", "strip_dns_opt_records produced invalid response wire");
    }
  }

  nxdrop::DnsHeader raw_resp_hdr{};
  if (nxdrop::parse_dns_header(wire, raw_resp_hdr).has_value()) {
    std::array<std::byte, 4096> shaped_buf{};
    for (const bool has_edns : {false, true}) {
      nxdrop::DnsQuestion synth_q{};
      synth_q.id = new_id;
      synth_q.has_edns = has_edns;
      synth_q.edns_udp_size = has_edns ? static_cast<std::uint16_t>((elapsed_secs & 1U) != 0U ? 1232U : 512U) : 512U;
      synth_q.dnssec_ok = has_edns && ((elapsed_secs & 2U) != 0U);
      const auto slen = nxdrop::shape_dns_response(
          wire, synth_q, shaped_buf, nxdrop::ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = true});
      if (slen.has_value()) {
        const auto shaped = std::span<const std::byte>(shaped_buf.data(), *slen);
        if (shaped.size() > synth_q.effective_udp_payload_size(nxdrop::kServerEdnsUdpSize)) {
          fail_invariant("resp_shape_udp_limit", "shaped QR=1 response exceeded client UDP limit");
        }
        if (!nxdrop::extract_min_ttl(shaped).has_value()) {
          fail_invariant("resp_shape_valid", "shaped QR=1 response has invalid RR/compression structure");
        }
        if (!has_edns) {
          std::vector<std::byte> opt_check(shaped.size());
          const auto check_len = nxdrop::strip_dns_opt_records(shaped, opt_check);
          if (!check_len.has_value() || *check_len != shaped.size()) {
            fail_invariant("resp_shape_no_opt", "shaped QR=1 response leaked OPT to non-EDNS client");
          }
        }
      }
    }
  }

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
        .checking_disabled = (q.flags & nxdrop::kDnsFlagCd) != 0U,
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
      const auto hit_wire = std::span<const std::byte>(hit_buf.data(), hit->bytes_written);
      nxdrop::DnsHeader hit_hdr{};
      if (!nxdrop::parse_dns_header(hit_wire, hit_hdr).has_value() || hit_hdr.id != new_id) {
        fail_invariant("cache_txid", "DnsCache lookup did not rewrite TXID");
      }
      if ((hit_hdr.flags & nxdrop::kDnsFlagTc) != 0U) {
        fail_invariant("cache_no_tc", "DnsCache cached a truncated (TC=1) response");
      }
      std::vector<std::byte> check_strip(hit_wire.size());
      std::uint8_t check_ext = 0;
      const auto check_len = nxdrop::strip_dns_opt_records(hit_wire, check_strip, &check_ext);
      if (!check_len.has_value() || *check_len != hit_wire.size() || check_ext != 0U) {
        fail_invariant("cache_no_opt", "DnsCache stored OPT RR or ext_rcode != 0");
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
