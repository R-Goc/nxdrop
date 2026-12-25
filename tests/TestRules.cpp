// SPDX-License-Identifier: BSD-3-Clause

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <common/BumpArena.hpp>
#include <common/FileUtil.hpp>
#include <config/Config.hpp>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <dns/DnsMessage.hpp>
#include <filesystem>
#include <format>
#include <fstream>
#include <httplib.h>
#include <io/SocketUtil.hpp>
#include <iterator>
#include <rules/BinaryFuseFilter.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleEngine.hpp>
#include <rules/RuleManager.hpp>
#include <rules/RuleParser.hpp>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace nxdrop;

namespace {
namespace NXDROP_TU {

std::shared_ptr<const RuleSnapshot> compile_rules(std::string_view list, std::uint16_t list_idx = 0,
                                                  std::uint64_t gen = 1) {
  RuleCompiler compiler;
  compiler.add_list(list, list_idx);
  return compiler.build(gen);
}

} // namespace NXDROP_TU
} // namespace

TEST_CASE("RuleEngine parses hosts lines with exact matching and preserves file offsets", "[rules][hosts]") {
  const std::string list = "! Comment line\n"
                           "# Hash comment\n"
                           "0.0.0.0 a.com b.com # inline comment\n"
                           "127.0.0.1 track.example.org\n"
                           ":: ipv6.bad.net\n";

  const auto snap = NXDROP_TU::compile_rules(list, 7, 1);
  REQUIRE(snap->rule_count == 4);

  const auto res_a = snap->match("a.com");
  REQUIRE(res_a.action == MatchAction::Block);
  REQUIRE(res_a.list_idx == 7);
  const std::uint64_t expected_off = list.find("0.0.0.0");
  REQUIRE(res_a.file_offset == expected_off);

  const auto res_b = snap->match("B.COM.");
  REQUIRE(res_b.action == MatchAction::Block);
  REQUIRE(res_b.file_offset == expected_off);

  // Hosts entries are exact-match only, not subdomain wildcards.
  REQUIRE(snap->match("sub.a.com").action == MatchAction::Allow);
  REQUIRE(snap->match("track.example.org").action == MatchAction::Block);
  REQUIRE(snap->match("ipv6.bad.net").action == MatchAction::Block);
  REQUIRE(snap->match("clean.example.org").action == MatchAction::Allow);
}

TEST_CASE("RuleEngine handles ||domain^, @@ exceptions, and $important precedence", "[rules][precedence]") {
  const auto snap = NXDROP_TU::compile_rules("||example.com^\n"
                                             "@@||allow.example.com^\n"
                                             "||force.allow.example.com^$important\n"
                                             "@@||override.force.allow.example.com^$important\n");

  REQUIRE(snap->match("example.com").action == MatchAction::Block);
  REQUIRE(snap->match("sub.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("notexample.com").action == MatchAction::Allow);

  // @@ overrides normal block
  REQUIRE(snap->match("allow.example.com").action == MatchAction::Allow);
  REQUIRE(snap->match("deep.allow.example.com").action == MatchAction::Allow);

  // $important block overrides @@ allow
  REQUIRE(snap->match("force.allow.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("x.force.allow.example.com").action == MatchAction::Block);

  // @@ + $important overrides $important block
  REQUIRE(snap->match("override.force.allow.example.com").action == MatchAction::Allow);
}

TEST_CASE("RuleEngine cancels rules using $badfilter during compilation", "[rules][badfilter]") {
  const auto snap = NXDROP_TU::compile_rules("||ads.example.com^\n"
                                             "||ads.example.com^$badfilter\n"
                                             "||typed.example.com^$dnstype=A,important\n"
                                             "||typed.example.com^$important,badfilter,dnstype=A\n"
                                             "||keep.example.com^\n"
                                             "@@||keep.example.com^\n"
                                             "@@||keep.example.com^$badfilter\n");

  REQUIRE(snap->match("ads.example.com").action == MatchAction::Allow);
  REQUIRE(snap->match(MatchQuery{.qname = "typed.example.com", .qtype = kDnsTypeA}).action == MatchAction::Allow);
  // The @@ exception for keep.example.com was cancelled by $badfilter, so the block rule wins.
  REQUIRE(snap->match("keep.example.com").action == MatchAction::Block);
}

TEST_CASE("RuleEngine enforces $dnstype positive and negated modifiers", "[rules][dnstype]") {
  const auto snap = NXDROP_TU::compile_rules("||v4v6.example.com^$dnstype=A|AAAA\n"
                                             "||notxt.example.com^$dnstype=~TXT\n");

  REQUIRE(snap->match(MatchQuery{.qname = "v4v6.example.com", .qtype = kDnsTypeA}).action == MatchAction::Block);
  REQUIRE(snap->match(MatchQuery{.qname = "v4v6.example.com", .qtype = kDnsTypeAaaa}).action == MatchAction::Block);
  REQUIRE(snap->match(MatchQuery{.qname = "v4v6.example.com", .qtype = kDnsTypeTxt}).action == MatchAction::Allow);

  REQUIRE(snap->match(MatchQuery{.qname = "notxt.example.com", .qtype = kDnsTypeA}).action == MatchAction::Block);
  REQUIRE(snap->match(MatchQuery{.qname = "notxt.example.com", .qtype = kDnsTypeTxt}).action == MatchAction::Allow);
}

TEST_CASE("ClientRegistry parses OpenWrt dhcp.leases and matches $client and $ctag", "[rules][client]") {
  ClientRegistry reg;
  const std::string leases = "1710000000 aa:bb:cc:dd:ee:01 192.168.1.50 laptop 01:aa:bb\n"
                             "1710000000 aa:bb:cc:dd:ee:02 192.168.1.51 * *\n"
                             "1710000000 aa:bb:cc:dd:ee:03 10.0.0.5 admin-box *\n";
  REQUIRE(reg.load_dhcp_leases(leases) == 2);
  REQUIRE(reg.lease_count() == 2);

  const auto cidr_lan = CidrPrefix::parse("192.168.1.0/24");
  REQUIRE(cidr_lan.has_value());
  const auto ip_pc = IpAddr::parse("10.0.0.20");
  REQUIRE(ip_pc.has_value());

  reg.add_client(ClientDefinition{
      .name = "workstation",
      .ips = {*ip_pc},
      .cidrs = {},
      .tags = {"device_pc", "os_linux"},
  });

  const auto ip_laptop = IpAddr::parse("192.168.1.50");
  const auto ip_admin = IpAddr::parse("10.0.0.5");
  const auto ip_other = IpAddr::parse("172.16.0.1");
  REQUIRE(ip_laptop.has_value());
  REQUIRE(ip_admin.has_value());
  REQUIRE(ip_other.has_value());

  const ClientContext ctx_laptop = reg.resolve(*ip_laptop);
  const ClientContext ctx_admin = reg.resolve(*ip_admin);
  const ClientContext ctx_pc = reg.resolve(*ip_pc);
  const ClientContext ctx_other = reg.resolve(*ip_other);

  REQUIRE(ctx_laptop.name == "laptop");
  REQUIRE(ctx_pc.name == "workstation");
  REQUIRE(ctx_pc.has_tag("device_pc"));
  REQUIRE(ctx_pc.has_tag("os_linux"));

  // SocketAddr conversion round-trip.
  const auto sock_res = SocketAddr::from_ipv4("192.168.1.50", 5353);
  REQUIRE(sock_res.has_value());
  REQUIRE(reg.resolve(*sock_res).name == "laptop");

  const auto snap = NXDROP_TU::compile_rules("||social.example^$client='192.168.1.0/24'|laptop|~10.0.0.5\n"
                                             "||excluded.example^$client=~10.0.0.5\n"
                                             "||tagged.example^$ctag=device_pc|os_linux\n"
                                             "||nolinux.example^$ctag=~os_linux\n");

  // Positive CIDR/hostname matches laptop, not other or admin
  REQUIRE(snap->match(MatchQuery{.qname = "social.example", .qtype = kDnsTypeA, .client = &ctx_laptop}).action ==
          MatchAction::Block);
  REQUIRE(snap->match(MatchQuery{.qname = "social.example", .qtype = kDnsTypeA, .client = &ctx_admin}).action ==
          MatchAction::Allow);
  REQUIRE(snap->match(MatchQuery{.qname = "social.example", .qtype = kDnsTypeA, .client = &ctx_other}).action ==
          MatchAction::Allow);

  // Negated-only client rule blocks everyone except 10.0.0.5
  REQUIRE(snap->match(MatchQuery{.qname = "excluded.example", .qtype = kDnsTypeA, .client = &ctx_admin}).action ==
          MatchAction::Allow);
  REQUIRE(snap->match(MatchQuery{.qname = "excluded.example", .qtype = kDnsTypeA, .client = &ctx_other}).action ==
          MatchAction::Block);

  // $ctag matching
  REQUIRE(snap->match(MatchQuery{.qname = "tagged.example", .qtype = kDnsTypeA, .client = &ctx_pc}).action ==
          MatchAction::Block);
  REQUIRE(snap->match(MatchQuery{.qname = "tagged.example", .qtype = kDnsTypeA, .client = &ctx_laptop}).action ==
          MatchAction::Allow);
  REQUIRE(snap->match(MatchQuery{.qname = "nolinux.example", .qtype = kDnsTypeA, .client = &ctx_pc}).action ==
          MatchAction::Allow);
  REQUIRE(snap->match(MatchQuery{.qname = "nolinux.example", .qtype = kDnsTypeA, .client = &ctx_laptop}).action ==
          MatchAction::Block);
}

TEST_CASE("RuleEngine enforces $denyallow and $dnsrewrite modifiers", "[rules][modifiers]") {
  const auto snap = NXDROP_TU::compile_rules("||example.com^$denyallow=good.example.com|ok.org\n"
                                             "||rw-a.test^$dnsrewrite=NOERROR;A;1.2.3.4\n"
                                             "||rw-aaaa.test^$dnsrewrite=NOERROR;AAAA;::1\n"
                                             "||rw-cname.test^$dnsrewrite=NOERROR;CNAME;target.com\n"
                                             "||rw-nx.test^$dnsrewrite=NXDOMAIN\n"
                                             "||rw-ref.test^$dnsrewrite=REFUSED\n"
                                             "||rw-short.test^$dnsrewrite=10.20.30.40\n");

  REQUIRE(snap->match("ads.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("good.example.com").action == MatchAction::Allow);
  REQUIRE(snap->match("sub.good.example.com").action == MatchAction::Allow);

  const auto r_a = snap->match("rw-a.test");
  REQUIRE(r_a.action == MatchAction::Rewrite);
  REQUIRE(r_a.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "1.2.3.4"});

  const auto r_aaaa = snap->match("rw-aaaa.test");
  REQUIRE(r_aaaa.action == MatchAction::Rewrite);
  REQUIRE(r_aaaa.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeAaaa, .value = "::1"});

  const auto r_cname = snap->match("rw-cname.test");
  REQUIRE(r_cname.action == MatchAction::Rewrite);
  REQUIRE(r_cname.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = "target.com"});

  const auto r_nx = snap->match("rw-nx.test");
  REQUIRE(r_nx.action == MatchAction::Rewrite);
  REQUIRE(r_nx.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNxDomain, .rrtype = 0, .value = {}});

  const auto r_ref = snap->match("rw-ref.test");
  REQUIRE(r_ref.action == MatchAction::Rewrite);
  REQUIRE(r_ref.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeRefused, .rrtype = 0, .value = {}});

  const auto r_short = snap->match("rw-short.test");
  REQUIRE(r_short.action == MatchAction::Rewrite);
  REQUIRE(r_short.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "10.20.30.40"});
}

TEST_CASE("RuleEngine matches wildcard rules via Tier 2 ShortcutIndex including overflow buckets",
          "[rules][tier2][wildcard]") {
  // Multiple rules sharing the same 4-byte shortcut ("trac") exercise the overflow slab.
  const auto snap = NXDROP_TU::compile_rules("||tracker-*.example.com^\n"
                                             "||track-metrics-*.example.org^\n"
                                             "|trac-prefix-*\n"
                                             "*-telemetry|\n");

  REQUIRE_FALSE(snap->tier2_shortcuts.empty());

  REQUIRE(snap->match("tracker-42.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("sub.tracker-99.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("track-metrics-eu.example.org").action == MatchAction::Block);
  REQUIRE(snap->match("trac-prefix-alpha.net").action == MatchAction::Block);
  REQUIRE(snap->match("sub.trac-prefix-alpha.net").action == MatchAction::Allow);
  REQUIRE(snap->match("app-telemetry").action == MatchAction::Block);
  REQUIRE(snap->match("app-telemetry.com").action == MatchAction::Allow);
  REQUIRE(snap->match("benign.example.com").action == MatchAction::Allow);
}

TEST_CASE("RuleEngine runs PCRE2 JIT regexes and enforces ReDoS match/depth limits", "[rules][tier3][pcre2]") {
  const auto snap = NXDROP_TU::compile_rules("/^ad[0-9]+\\.metrics\\.example$/\n"
                                             "/^(foo|bar)\\.alt\\.test$/\n"
                                             "/(a+)+$/\n");

  REQUIRE(snap->regex_rules.size() == 3);
  // First regex has mandatory shortcut "metrics", second has top-level alternation -> Tier 3 fallback.
  REQUIRE_FALSE(snap->tier2_shortcuts.empty());
  REQUIRE_FALSE(snap->tier3_fallback_indices.empty());

  REQUIRE(snap->match("ad123.metrics.example").action == MatchAction::Block);
  REQUIRE(snap->match("ad.metrics.example").action == MatchAction::Allow);
  REQUIRE(snap->match("foo.alt.test").action == MatchAction::Block);
  REQUIRE(snap->match("bar.alt.test").action == MatchAction::Block);
  REQUIRE(snap->match("baz.alt.test").action == MatchAction::Allow);

  // Pathological ReDoS input against /(a+)+$/ must terminate quickly due to match_limit/depth_limit.
  const auto t0 = std::chrono::steady_clock::now();
  const auto redos_res = snap->match("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab");
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

  REQUIRE(redos_res.action == MatchAction::Allow);
  REQUIRE(elapsed_ms < 500);
}

TEST_CASE("RuleStore performs atomic RCU snapshot reloads", "[rules][rcu]") {
  RuleStore store;
  const auto s0 = store.load();
  REQUIRE(s0->match("ads.example.com").action == MatchAction::Allow);

  store.publish(NXDROP_TU::compile_rules("||ads.example.com^\n", 0, 1));
  const auto s1 = store.load();
  REQUIRE(s1->generation == 1);
  REQUIRE(s1->match("ads.example.com").action == MatchAction::Block);
  // Previous snapshot remains immutable for in-flight readers.
  REQUIRE(s0->match("ads.example.com").action == MatchAction::Allow);

  store.publish(NXDROP_TU::compile_rules("||ads.example.com^\n@@||ads.example.com^\n", 0, 2));
  const auto s2 = store.load();
  REQUIRE(s2->generation == 2);
  REQUIRE(s2->match("ads.example.com").action == MatchAction::Allow);
  REQUIRE(s1->match("ads.example.com").action == MatchAction::Block);
}

TEST_CASE("BumpArena enforces alignment, grows slabs geometrically, and supports reset and release",
          "[common][arena]") {
  BumpArena arena(256);
  REQUIRE(arena.slab_count() == 0);
  REQUIRE(arena.total_slab_bytes() == 0);

  // Zero-byte allocation still returns a valid MinAlign-aligned non-null pointer.
  void *p0 = arena.allocate(0);
  REQUIRE(p0 != nullptr);
  REQUIRE((reinterpret_cast<std::uintptr_t>(p0) % BumpArena::kMinAlign) == 0);
  REQUIRE(arena.slab_count() == 1);

  // Check default MinAlign (8) and explicit higher alignments (16, 32, 64, 128).
  for (const std::size_t align :
       {std::size_t{8}, std::size_t{16}, std::size_t{32}, std::size_t{64}, std::size_t{128}}) {
    void *p = arena.allocate(13, align);
    REQUIRE(p != nullptr);
    REQUIRE((reinterpret_cast<std::uintptr_t>(p) % align) == 0);
    std::memset(p, 0xA5, 13);
  }

  // Trigger multiple slab growths including an oversized allocation.
  for (int i = 0; i < 64; ++i) {
    auto *arr = arena.allocate_array<std::uint64_t>(16);
    REQUIRE(arr != nullptr);
    REQUIRE((reinterpret_cast<std::uintptr_t>(arr) % alignof(std::uint64_t)) == 0);
    arr[0] = static_cast<std::uint64_t>(i);
    arr[15] = static_cast<std::uint64_t>(i) * 3ULL;
  }
  void *huge = arena.allocate(16384, 64);
  REQUIRE(huge != nullptr);
  REQUIRE((reinterpret_cast<std::uintptr_t>(huge) % 64) == 0);
  std::memset(huge, 0x5A, 16384);

  const std::size_t slabs_before_reset = arena.slab_count();
  const std::size_t bytes_before_reset = arena.total_slab_bytes();
  REQUIRE(slabs_before_reset >= 3);
  REQUIRE(bytes_before_reset >= 16384);

  // reset() reuses existing slabs without growing slab_count for equal/smaller workload.
  arena.reset();
  REQUIRE(arena.slab_count() == slabs_before_reset);
  REQUIRE(arena.total_slab_bytes() == bytes_before_reset);

  const std::string_view copied = arena.copy_string("ads.example.com");
  REQUIRE(copied == "ads.example.com");
  struct Pair {
    std::uint32_t a;
    std::uint32_t b;
  };
  const Pair *pair = arena.create<Pair>(Pair{.a = 42, .b = 99});
  REQUIRE(pair->a == 42);
  REQUIRE(pair->b == 99);
  REQUIRE(arena.slab_count() == slabs_before_reset);

  // Move semantics transfer slab ownership cleanly.
  BumpArena moved(std::move(arena));
  REQUIRE(moved.slab_count() == slabs_before_reset);

  // release() frees all slabs and allows fresh allocation afterward.
  moved.release();
  REQUIRE(moved.slab_count() == 0);
  REQUIRE(moved.total_slab_bytes() == 0);

  void *fresh = moved.allocate(64);
  REQUIRE(fresh != nullptr);
  REQUIRE(moved.slab_count() == 1);
}

TEST_CASE("BinaryFuse8 has zero false negatives across 10k keys and FPR under 1%", "[rules][binary_fuse]") {
  // Empty edge case
  BinaryFuse8 empty_filter;
  REQUIRE(empty_filter.build(std::span<const std::uint64_t>{}));
  REQUIRE(empty_filter.empty());
  REQUIRE_FALSE(empty_filter.contains(0ULL));
  REQUIRE_FALSE(empty_filter.contains(12345ULL));

  // Single-key edge case
  BinaryFuse8 single_filter;
  const std::array<std::uint64_t, 1> one_key = {0xDEADBEEFCAFEBABEULL};
  REQUIRE(single_filter.build(std::span<const std::uint64_t>{one_key}));
  REQUIRE_FALSE(single_filter.empty());
  REQUIRE(single_filter.contains(one_key[0]));

  // Duplicate keys edge case
  BinaryFuse8 dup_filter;
  const std::array<std::uint32_t, 5> dup_keys = {42U, 42U, 7U, 7U, 99U};
  REQUIRE(dup_filter.build(std::span<const std::uint32_t>{dup_keys}));
  REQUIRE(dup_filter.contains(42U));
  REQUIRE(dup_filter.contains(7U));
  REQUIRE(dup_filter.contains(99U));

  // 10,000 keys: 0 false negatives, < 1% false positive rate on 100,000 disjoint keys.
  constexpr std::size_t kNumKeys = 10000;
  std::vector<std::uint64_t> keys;
  keys.reserve(kNumKeys);
  for (std::size_t i = 0; i < kNumKeys; ++i) {
    keys.push_back((static_cast<std::uint64_t>(i) + 1ULL) * 0x9E3779B97F4A7C15ULL);
  }

  BinaryFuse8 filter;
  REQUIRE(filter.build(std::span<const std::uint64_t>{keys}));
  REQUIRE(filter.size_bytes() < kNumKeys * 2);

  for (const std::uint64_t k : keys) {
    REQUIRE(filter.contains(k));
  }

  constexpr std::size_t kNegProbes = 100000;
  std::size_t false_positives = 0;
  for (std::size_t i = 0; i < kNegProbes; ++i) {
    const std::uint64_t probe = (static_cast<std::uint64_t>(kNumKeys + i + 1000)) * 0x9E3779B97F4A7C15ULL;
    if (filter.contains(probe)) {
      ++false_positives;
    }
  }
  const double fpr = static_cast<double>(false_positives) / static_cast<double>(kNegProbes);
  REQUIRE(fpr < 0.01);
}

TEST_CASE("ClientRegistry::reload_dhcp_leases_if_changed reloads only when file mtime or size changes",
          "[rules][clients][dhcp]") {
  const std::filesystem::path tmp_path =
      std::filesystem::temp_directory_path() / ("nxdrop_dhcp_test_" + std::to_string(::getpid()) + ".leases");
  std::filesystem::remove(tmp_path);

  {
    std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
    ofs << "1735689600 aa:bb:cc:dd:ee:01 192.168.1.50 first-laptop 01:aa\n";
  }

  ClientRegistry reg;
  const auto first = reg.reload_dhcp_leases_if_changed(tmp_path.string());
  REQUIRE(first.has_value());
  REQUIRE(*first);

  const auto ip1 = IpAddr::parse("192.168.1.50");
  REQUIRE(ip1.has_value());
  REQUIRE(reg.resolve(*ip1).name == "first-laptop");

  // Unchanged file -> returns false without reloading.
  const auto unchanged = reg.reload_dhcp_leases_if_changed(tmp_path.string());
  REQUIRE(unchanged.has_value());
  REQUIRE_FALSE(*unchanged);

  // Modify file content (and size) -> returns true and resolves new hostname.
  {
    std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
    ofs << "1735689600 aa:bb:cc:dd:ee:01 192.168.1.50 renamed-laptop 01:aa\n"
           "1735689600 aa:bb:cc:dd:ee:02 192.168.1.51 kitchen-tablet 01:bb\n";
  }

  const auto reloaded = reg.reload_dhcp_leases_if_changed(tmp_path.string());
  REQUIRE(reloaded.has_value());
  REQUIRE(*reloaded);
  REQUIRE(reg.resolve(*ip1).name == "renamed-laptop");

  const auto ip2 = IpAddr::parse("192.168.1.51");
  REQUIRE(ip2.has_value());
  REQUIRE(reg.resolve(*ip2).name == "kitchen-tablet");
  REQUIRE(reg.lease_count() == 2);

  std::filesystem::remove(tmp_path);
}

TEST_CASE("RuleEngine frequency-scored shortcuts avoid mega-buckets and preserve Tier 2/3 override precedence",
          "[rules][tier2][shortcuts]") {
  const auto snap = NXDROP_TU::compile_rules("||alpha01-*.track.example.com^\n"
                                             "||bravo02-*.track.example.com^\n"
                                             "||charlie3-*.track.example.com^\n"
                                             "||delta04-*.track.example.com^\n"
                                             "||blocked.example.net^\n"
                                             "@@||allow-*.blocked.example.net^\n"
                                             "@@||allowed-tier1.example.org^\n"
                                             "||force-*.allowed-tier1.example.org^$important\n"
                                             "||t3blocked.example.io^\n"
                                             "@@/^(ok|yes)\\.t3blocked\\.example\\.io$/\n");

  const auto bstats = snap->tier2_shortcuts.bucket_stats();
  REQUIRE(bstats.unique_keys == bstats.total_entries);
  REQUIRE(bstats.max_bucket == 1);

  // Wildcards sharing ".track.example.com" all match via their unique prefix shortcuts.
  REQUIRE(snap->match("alpha01-9.track.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("bravo02-9.track.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("charlie3-9.track.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("delta04-9.track.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("other-9.track.example.com").action == MatchAction::Allow);

  // Tier 1 NormalBlock overridden by Tier 2 @@ exception via tier2_override_shortcuts.
  REQUIRE(snap->match("sub.blocked.example.net").action == MatchAction::Block);
  REQUIRE(snap->match("allow-1.blocked.example.net").action == MatchAction::Allow);

  // Tier 1 NormalAllow overridden by Tier 2 $important block via tier2_override_shortcuts.
  REQUIRE(snap->match("ok.allowed-tier1.example.org").action == MatchAction::Allow);
  REQUIRE(snap->match("force-9.allowed-tier1.example.org").action == MatchAction::Block);

  // Tier 1 NormalBlock overridden by Tier 3 alternation @@ regex via tier3_override_indices.
  REQUIRE(snap->match("no.t3blocked.example.io").action == MatchAction::Block);
  REQUIRE(snap->match("ok.t3blocked.example.io").action == MatchAction::Allow);
  REQUIRE(snap->match("yes.t3blocked.example.io").action == MatchAction::Allow);
}

TEST_CASE("RuleCompiler::build_and_release produces identical snapshots and releases input buffers",
          "[rules][compiler]") {
  constexpr std::string_view kList = "||ads.example.com^\n"
                                     "||removed.example.com^\n"
                                     "||removed.example.com^$badfilter\n"
                                     "||track-*.metrics.example.net^\n"
                                     "/^(bad|evil)\\.regex\\.example\\.org$/\n"
                                     "@@||ok.ads.example.com^\n";
  RuleCompiler compiler;
  compiler.add_list(kList, 0);
  const auto snap = compiler.build_and_release(42);
  REQUIRE(snap->generation == 42);
  REQUIRE(snap->rule_count == 4);
  REQUIRE(snap->match("ads.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("ok.ads.example.com").action == MatchAction::Allow);
  REQUIRE(snap->match("removed.example.com").action == MatchAction::Allow);
  REQUIRE(snap->match("track-7.metrics.example.net").action == MatchAction::Block);
  REQUIRE(snap->match("evil.regex.example.org").action == MatchAction::Block);

  // Subsequent build on the released compiler yields an empty snapshot.
  const auto empty = compiler.build(43);
  REQUIRE(empty->generation == 43);
  REQUIRE(empty->rule_count == 0);
  REQUIRE(empty->match("ads.example.com").action == MatchAction::Allow);
}

TEST_CASE("RuleParser and RuleEngine support non-zero hosts IP rewrites with qtype matching",
          "[rules][hosts][rewrite]") {
  const std::string list = "0.0.0.0 ads.test\n"
                           "127.0.0.1 loop.test\n"
                           ":: v6zero.test\n"
                           "::1 v6loop.test\n"
                           "192.168.1.50 nas.lan printer.lan\n"
                           "fd00::50 nas.lan\n"
                           "10.0.0.99 only-v4.lan\n";

  // Verify non-streaming parse_rule_line matches streaming behavior.
  const auto parsed_rw = parse_rule_line("192.168.1.50 nas.lan", 2, 100);
  REQUIRE(parsed_rw.size() == 1);
  REQUIRE(parsed_rw[0].kind == RuleKind::ExactDomain);
  const auto expected_rw_flags = static_cast<std::uint16_t>(kRuleFlagHasRewrite | kRuleFlagHasModifiers);
  REQUIRE((parsed_rw[0].flags & expected_rw_flags) == expected_rw_flags);
  REQUIRE(parsed_rw[0].modifiers.hosts_rewrite);
  REQUIRE(parsed_rw[0].modifiers.dnsrewrite ==
          DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "192.168.1.50"});

  const auto snap = NXDROP_TU::compile_rules(list);

  // Zero/loopback IPs remain normal exact-domain blocks.
  REQUIRE(snap->match(MatchQuery{.qname = "ads.test", .qtype = kDnsTypeA}).action == MatchAction::Block);
  REQUIRE(snap->match(MatchQuery{.qname = "loop.test", .qtype = kDnsTypeA}).action == MatchAction::Block);
  REQUIRE(snap->match(MatchQuery{.qname = "v6zero.test", .qtype = kDnsTypeAaaa}).action == MatchAction::Block);
  REQUIRE(snap->match(MatchQuery{.qname = "v6loop.test", .qtype = kDnsTypeAaaa}).action == MatchAction::Block);

  // Dual-stack hosts entry matches A with IPv4 and AAAA with IPv6.
  const auto nas_a = snap->match(MatchQuery{.qname = "nas.lan", .qtype = kDnsTypeA});
  REQUIRE(nas_a.action == MatchAction::Rewrite);
  REQUIRE(nas_a.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "192.168.1.50"});
  REQUIRE(nas_a.extra_rewrites.empty());

  const auto nas_aaaa = snap->match(MatchQuery{.qname = "nas.lan", .qtype = kDnsTypeAaaa});
  REQUIRE(nas_aaaa.action == MatchAction::Rewrite);
  REQUIRE(nas_aaaa.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeAaaa, .value = "fd00::50"});
  REQUIRE(nas_aaaa.extra_rewrites.empty());

  // IPv4-only hosts entry matches A and qtype==0, but does not hijack AAAA or subdomains.
  const auto v4_a = snap->match(MatchQuery{.qname = "only-v4.lan", .qtype = kDnsTypeA});
  REQUIRE(v4_a.action == MatchAction::Rewrite);
  REQUIRE(v4_a.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "10.0.0.99"});
  REQUIRE(snap->match("only-v4.lan").action == MatchAction::Rewrite);
  REQUIRE(snap->match(MatchQuery{.qname = "only-v4.lan", .qtype = kDnsTypeAaaa}).action == MatchAction::Allow);
  REQUIRE(snap->match(MatchQuery{.qname = "sub.only-v4.lan", .qtype = kDnsTypeA}).action == MatchAction::Allow);
  REQUIRE(snap->match(MatchQuery{.qname = "printer.lan", .qtype = kDnsTypeA}).action == MatchAction::Rewrite);
}

TEST_CASE("RuleEngine merges multiple $dnsrewrite rules and supports selective @@$dnsrewrite cancellation",
          "[rules][dnsrewrite]") {
  const auto snap = NXDROP_TU::compile_rules("||multi.lan^$dnsrewrite=192.168.1.50\n"
                                             "||multi.lan^$dnsrewrite=192.168.1.51\n"
                                             "||multi.lan^$dnsrewrite=192.168.1.50\n"
                                             "||partial.lan^$dnsrewrite=10.0.0.1\n"
                                             "||partial.lan^$dnsrewrite=10.0.0.2\n"
                                             "@@||partial.lan^$dnsrewrite=10.0.0.1\n"
                                             "||blocked-rw.lan^\n"
                                             "||blocked-rw.lan^$dnsrewrite=10.0.0.9\n"
                                             "@@||blocked-rw.lan^$dnsrewrite\n"
                                             "||only-rw.lan^$dnsrewrite=10.0.0.8\n"
                                             "@@||only-rw.lan^$dnsrewrite\n"
                                             "||imp-rw.lan^$dnsrewrite=10.0.0.7,important\n"
                                             "@@||imp-rw.lan^$dnsrewrite\n"
                                             "||imp-cancel.lan^$dnsrewrite=10.0.0.6,important\n"
                                             "@@||imp-cancel.lan^$dnsrewrite,important\n");

  // Two distinct rewrites merged, duplicate deduplicated.
  const auto multi = snap->match(MatchQuery{.qname = "multi.lan", .qtype = kDnsTypeA});
  REQUIRE(multi.action == MatchAction::Rewrite);
  REQUIRE(multi.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "192.168.1.50"});
  REQUIRE(multi.extra_rewrites.size() == 1);
  REQUIRE(multi.extra_rewrites[0] ==
          DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "192.168.1.51"});

  // Specific @@$dnsrewrite=VAL cancels only matching rewrite, leaving the other active.
  const auto partial = snap->match(MatchQuery{.qname = "partial.lan", .qtype = kDnsTypeA});
  REQUIRE(partial.action == MatchAction::Rewrite);
  REQUIRE(partial.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "10.0.0.2"});
  REQUIRE(partial.extra_rewrites.empty());

  // Blank @@$dnsrewrite cancels rewrites without disabling unrelated blocking rule.
  const auto blocked_rw = snap->match(MatchQuery{.qname = "blocked-rw.lan", .qtype = kDnsTypeA});
  REQUIRE(blocked_rw.action == MatchAction::Block);

  // Blank @@$dnsrewrite with no blocking rule allows the query.
  REQUIRE(snap->match(MatchQuery{.qname = "only-rw.lan", .qtype = kDnsTypeA}).action == MatchAction::Allow);

  // $important rewrite beats non-important @@$dnsrewrite, but @@$dnsrewrite,important cancels it.
  const auto imp_rw = snap->match(MatchQuery{.qname = "imp-rw.lan", .qtype = kDnsTypeA});
  REQUIRE(imp_rw.action == MatchAction::Rewrite);
  REQUIRE(imp_rw.rewrite == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "10.0.0.7"});
  REQUIRE(snap->match(MatchQuery{.qname = "imp-cancel.lan", .qtype = kDnsTypeA}).action == MatchAction::Allow);
}

TEST_CASE("parse_dnsrewrite_value parses PTR, MX, HTTPS, SVCB, and NODATA specs", "[rules][dnsrewrite]") {
  const auto ptr = parse_dnsrewrite_value("NOERROR;PTR;Host.Example.COM.");
  REQUIRE(ptr == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypePtr, .value = "host.example.com"});

  const auto mx = parse_dnsrewrite_value("NOERROR;MX;10 Mail.Example.COM.");
  REQUIRE(mx == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeMx, .value = "10 mail.example.com"});
  REQUIRE_FALSE(parse_dnsrewrite_value("NOERROR;MX;notanumber mail.example.com").has_value());
  REQUIRE_FALSE(parse_dnsrewrite_value("NOERROR;MX;10").has_value());

  const auto https = parse_dnsrewrite_value("NOERROR;HTTPS;1 . alpn=h2,h3 port=8443");
  REQUIRE(https ==
          DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeHttps, .value = "1 . alpn=h2,h3 port=8443"});

  const auto svcb = parse_dnsrewrite_value("NOERROR;SVCB;0 Target.Example.Net.");
  REQUIRE(svcb == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeSvcb, .value = "0 target.example.net"});

  const auto nodata = parse_dnsrewrite_value("NODATA");
  REQUIRE(nodata == DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = 0, .value = {}});
}

TEST_CASE("FilterListConfig enabled and whitelist flags round-trip in TOML/JSON and control RuleManager",
          "[rules][config][allowlist]") {
  const std::filesystem::path tmp_dir =
      std::filesystem::temp_directory_path() / ("nxdrop_allowlist_" + std::to_string(::getpid()));
  std::filesystem::create_directories(tmp_dir);
  const std::filesystem::path block_path = tmp_dir / "block.txt";
  const std::filesystem::path disabled_path = tmp_dir / "disabled.txt";
  const std::filesystem::path allow_path = tmp_dir / "allow.txt";

  {
    std::ofstream f(block_path);
    f << "||ads.example.com^\n||allowed-by-list.example.com^\n";
  }
  {
    std::ofstream f(disabled_path);
    f << "||disabled.example.com^\n";
  }
  {
    std::ofstream f(allow_path);
    f << "||allowed-by-list.example.com^\n";
  }

  const std::string toml_cfg = "[rules]\n"
                               "[[rules.lists]]\n"
                               "name = \"block\"\n"
                               "path = \"" +
                               block_path.string() +
                               "\"\n"
                               "[[rules.lists]]\n"
                               "name = \"disabled\"\n"
                               "path = \"" +
                               disabled_path.string() +
                               "\"\n"
                               "enabled = false\n"
                               "[[rules.lists]]\n"
                               "name = \"allow\"\n"
                               "path = \"" +
                               allow_path.string() +
                               "\"\n"
                               "whitelist = true\n";

  const auto cfg_res = load_config_from_string(toml_cfg);
  REQUIRE(cfg_res.has_value());
  REQUIRE(cfg_res->rules.lists.size() == 3);
  REQUIRE(cfg_res->rules.lists[0].enabled == true);
  REQUIRE(cfg_res->rules.lists[0].whitelist == false);
  REQUIRE(cfg_res->rules.lists[1].enabled == false);
  REQUIRE(cfg_res->rules.lists[1].whitelist == false);
  REQUIRE(cfg_res->rules.lists[2].enabled == true);
  REQUIRE(cfg_res->rules.lists[2].whitelist == true);

  // Round-trip TOML and verify JSON includes enabled/whitelist fields.
  const std::string emitted_toml = serialize_config_to_toml(*cfg_res);
  const auto rt = load_config_from_string(emitted_toml);
  REQUIRE(rt.has_value());
  REQUIRE(rt->rules.lists == cfg_res->rules.lists);

  const std::string json = format_config_json(*cfg_res, "/tmp/nxdrop.toml", true);
  REQUIRE(json.contains("\"enabled\":false"));
  REQUIRE(json.contains("\"whitelist\":true"));

  RuleStore store;
  RuleManager mgr(cfg_res->rules.lists, {}, tmp_dir.string(), 0, &store, nullptr);
  REQUIRE(mgr.reload().has_value());

  const auto snap = store.load();
  REQUIRE(snap->match("ads.example.com").action == MatchAction::Block);
  REQUIRE(snap->match("disabled.example.com").action == MatchAction::Allow);
  REQUIRE(snap->match("allowed-by-list.example.com").action == MatchAction::Allow);

  std::filesystem::remove_all(tmp_dir);
}

TEST_CASE("RuleManager compiles blocked services and Safe Search presets into Tier 1", "[rules][services]") {
  RuleStore store;
  RuleManager mgr({}, {}, "", 0, &store, nullptr);
  REQUIRE(mgr.reload().has_value());

  // Initially nothing is blocked or rewritten.
  CHECK(store.load()->match("www.tiktok.com").action == MatchAction::Allow);
  CHECK(store.load()->match("www.google.com").action == MatchAction::Allow);

  // Enable tiktok block + Safe Search (empty engines => all supported engines).
  REQUIRE(mgr.set_services({"tiktok", "tiktok"}, true, {}).has_value());
  {
    const auto ov = mgr.overview();
    CHECK(ov.blocked_services == std::vector<std::string>{"tiktok"});
    CHECK(ov.safe_search_enabled == true);
    CHECK(ov.safe_search_engines.empty());

    const auto snap = store.load();
    CHECK(snap->match("tiktok.com").action == MatchAction::Block);
    CHECK(snap->match("www.tiktok.com").action == MatchAction::Block);
    CHECK(snap->match("example.com").action == MatchAction::Allow);

    const auto google = snap->match(MatchQuery{.qname = "www.google.com", .qtype = kDnsTypeA});
    REQUIRE(google.action == MatchAction::Rewrite);
    REQUIRE(google.rewrite ==
            DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = "forcesafesearch.google.com"});
    // Unrelated Google subdomains are not rewritten.
    CHECK(snap->match(MatchQuery{.qname = "mail.google.com", .qtype = kDnsTypeA}).action == MatchAction::Allow);

    const auto bing = snap->match(MatchQuery{.qname = "www.bing.com", .qtype = kDnsTypeA});
    REQUIRE(bing.action == MatchAction::Rewrite);
    REQUIRE(bing.rewrite ==
            DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = "strict.bing.com"});

    const auto yt = snap->match(MatchQuery{.qname = "www.youtube.com", .qtype = kDnsTypeA});
    REQUIRE(yt.action == MatchAction::Rewrite);
    REQUIRE(yt.rewrite ==
            DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = "restrict.youtube.com"});

    const auto ddg = snap->match(MatchQuery{.qname = "www.duckduckgo.com", .qtype = kDnsTypeA});
    REQUIRE(ddg.action == MatchAction::Rewrite);
    REQUIRE(ddg.rewrite ==
            DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = "safe.duckduckgo.com"});

    const auto pixabay = snap->match(MatchQuery{.qname = "www.pixabay.com", .qtype = kDnsTypeA});
    REQUIRE(pixabay.action == MatchAction::Rewrite);
    REQUIRE(pixabay.rewrite ==
            DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = "safesearch.pixabay.com"});

    const auto yandex = snap->match(MatchQuery{.qname = "www.yandex.com", .qtype = kDnsTypeA});
    REQUIRE(yandex.action == MatchAction::Rewrite);
    REQUIRE(yandex.rewrite ==
            DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = "familysearch.yandex.ru"});
  }

  // Blocking youtube takes precedence over Safe Search youtube rewrite.
  REQUIRE(mgr.set_services({"youtube"}, true, {"google", "youtube"}).has_value());
  {
    const auto snap = store.load();
    CHECK(snap->match("www.youtube.com").action == MatchAction::Block);
    CHECK(snap->match(MatchQuery{.qname = "www.google.com", .qtype = kDnsTypeA}).action == MatchAction::Rewrite);
    CHECK(snap->match(MatchQuery{.qname = "www.bing.com", .qtype = kDnsTypeA}).action == MatchAction::Allow);
    CHECK(snap->match("www.tiktok.com").action == MatchAction::Allow);
  }

  // Unknown service or engine ID fails without mutating current state.
  const auto bad_svc = mgr.set_services({"nope"}, true, {});
  REQUIRE_FALSE(bad_svc.has_value());
  CHECK(bad_svc.error().code == ErrorCode::InvalidArgument);
  const auto bad_eng = mgr.set_services({}, true, {"nope"});
  REQUIRE_FALSE(bad_eng.has_value());
  CHECK(bad_eng.error().code == ErrorCode::InvalidArgument);
  CHECK(store.load()->match("www.youtube.com").action == MatchAction::Block);

  // Disabling all restores clean state atomically.
  REQUIRE(mgr.set_services({}, false, {}).has_value());
  CHECK(store.load()->match("www.youtube.com").action == MatchAction::Allow);
  CHECK(store.load()->match(MatchQuery{.qname = "www.google.com", .qtype = kDnsTypeA}).action == MatchAction::Allow);
}

namespace {

[[nodiscard]] std::int64_t make_local_epoch_secs(int year, int mon, int mday, int hour, int min) {
  std::tm t{};
  t.tm_year = year - 1900;
  t.tm_mon = mon - 1;
  t.tm_mday = mday;
  t.tm_hour = hour;
  t.tm_min = min;
  t.tm_sec = 0;
  t.tm_isdst = -1;
  return static_cast<std::int64_t>(::mktime(&t));
}

} // namespace

TEST_CASE("ServiceScheduleWindow parses times/days and evaluates same-day and overnight windows",
          "[rules][services][schedule]") {
  CHECK(parse_schedule_time_hhmm("00:00") == std::uint16_t{0});
  CHECK(parse_schedule_time_hhmm("07:30") == std::uint16_t{450});
  CHECK(parse_schedule_time_hhmm("23:59") == std::uint16_t{1439});
  CHECK(parse_schedule_time_hhmm("24:00") == std::uint16_t{1440});
  CHECK_FALSE(parse_schedule_time_hhmm("24:01").has_value());
  CHECK_FALSE(parse_schedule_time_hhmm("25:00").has_value());
  CHECK_FALSE(parse_schedule_time_hhmm("7:00").has_value());
  CHECK_FALSE(parse_schedule_time_hhmm("12:60").has_value());
  CHECK_FALSE(parse_schedule_time_hhmm("").has_value());

  CHECK(format_schedule_time_hhmm(0) == "00:00");
  CHECK(format_schedule_time_hhmm(1320) == "22:00");
  CHECK(format_schedule_time_hhmm(1440) == "24:00");

  CHECK(parse_schedule_days({}) == std::uint8_t{0x7FU});
  const std::vector<std::string> wd = {"Weekdays"};
  CHECK(parse_schedule_days(wd) == std::uint8_t{0x3EU});
  const std::vector<std::string> we = {"WEEKENDS"};
  CHECK(parse_schedule_days(we) == std::uint8_t{0x41U});
  const std::vector<std::string> all_days = {"all"};
  CHECK(parse_schedule_days(all_days) == std::uint8_t{0x7FU});
  const std::vector<std::string> mon_fri = {"Mon", "FRI"};
  CHECK(parse_schedule_days(mon_fri) == std::uint8_t{(1U << 1U) | (1U << 5U)});
  const std::vector<std::string> bad_day = {"funday"};
  CHECK_FALSE(parse_schedule_days(bad_day).has_value());

  // Same-day window: Mon..Fri 09:00..17:00.
  const auto day_win = parse_service_schedule_window(wd, "09:00", "17:00");
  REQUIRE(day_win.has_value());
  CHECK_FALSE(day_win->is_active(1, (8 * 60) + 59));
  CHECK(day_win->is_active(1, 9 * 60));
  CHECK(day_win->is_active(5, (16 * 60) + 59));
  CHECK_FALSE(day_win->is_active(5, 17 * 60));
  CHECK_FALSE(day_win->is_active(6, 12 * 60));
  CHECK_FALSE(day_win->is_active(0, 12 * 60));

  // Overnight wrap: Mon..Fri 22:00..07:00 crosses midnight into Tue..Sat 00:00..06:59.
  const auto night_win = parse_service_schedule_window(wd, "22:00", "07:00");
  REQUIRE(night_win.has_value());
  CHECK_FALSE(night_win->is_active(1, (21 * 60) + 59));
  CHECK(night_win->is_active(1, 22 * 60));
  CHECK(night_win->is_active(1, (23 * 60) + 59));
  CHECK(night_win->is_active(2, 0));
  CHECK(night_win->is_active(2, (6 * 60) + 59));
  CHECK_FALSE(night_win->is_active(2, 7 * 60));
  // Friday night wraps into Saturday morning, not Saturday night or Monday morning.
  CHECK(night_win->is_active(5, 23 * 60));
  CHECK(night_win->is_active(6, 3 * 60));
  CHECK_FALSE(night_win->is_active(6, 7 * 60));
  CHECK_FALSE(night_win->is_active(6, 23 * 60));
  CHECK_FALSE(night_win->is_active(0, 1 * 60));
  CHECK_FALSE(night_win->is_active(0, 23 * 60));
  CHECK_FALSE(night_win->is_active(1, 1 * 60));

  // End == 00:00 with start != 00:00 normalizes to end-of-day (1440).
  const auto to_midnight = parse_service_schedule_window(mon_fri, "22:00", "00:00");
  REQUIRE(to_midnight.has_value());
  CHECK(to_midnight->end_minute == std::uint16_t{1440});
  CHECK(to_midnight->is_active(1, (23 * 60) + 59));
  CHECK_FALSE(to_midnight->is_active(2, 0));

  // Invalid windows.
  CHECK_FALSE(parse_service_schedule_window(wd, "10:00", "10:00").has_value());
  CHECK_FALSE(parse_service_schedule_window(wd, "24:00", "07:00").has_value());
}

TEST_CASE("RuleManager evaluates scheduled blocked services via ListScope with zero extra rule bytes",
          "[rules][services][schedule]") {
  STATIC_CHECK(sizeof(Tier1Rule) == 16);

  RuleStore store;
  RuleManager mgr({}, {}, "", 0, &store, nullptr);
  REQUIRE(mgr.reload().has_value());
  CHECK_FALSE(store.load()->has_scheduled_lists);

  const std::vector<BlockedServiceScheduleConfig> schedules = {
      BlockedServiceScheduleConfig{
          .service_id = "tiktok",
          .days = {"mon", "tue", "wed", "thu", "fri"},
          .start = "22:00",
          .end = "07:00",
          .clients = {},
          .tags = {"kids"},
      },
  };
  REQUIRE(mgr.set_service_schedules(schedules).has_value());

  const auto snap = store.load();
  REQUIRE(snap->has_scoped_lists);
  REQUIRE(snap->has_scheduled_lists);

  ClientContext kids_client{};
  kids_client.tags = {"kids"};
  ClientContext adult_client{};
  adult_client.tags = {"adults"};

  // 2026-12-21 is Monday.
  const std::int64_t mon_2159 = make_local_epoch_secs(2026, 12, 21, 21, 59);
  const std::int64_t mon_2200 = make_local_epoch_secs(2026, 12, 21, 22, 0);
  const std::int64_t tue_0659 = make_local_epoch_secs(2026, 12, 22, 6, 59);
  const std::int64_t tue_0700 = make_local_epoch_secs(2026, 12, 22, 7, 0);
  const std::int64_t sat_0100 = make_local_epoch_secs(2026, 12, 26, 1, 0);
  const std::int64_t sat_2300 = make_local_epoch_secs(2026, 12, 26, 23, 0);
  const std::int64_t mon_0100 = make_local_epoch_secs(2026, 12, 21, 1, 0);

  // Inside window: blocked for kids, allowed for adults and untagged/null client.
  CHECK(snap->match(MatchQuery{.qname = "www.tiktok.com", .client = &kids_client, .now_epoch_secs = mon_2200}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "www.tiktok.com", .client = &kids_client, .now_epoch_secs = tue_0659}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "www.tiktok.com", .client = &kids_client, .now_epoch_secs = sat_0100}).action ==
        MatchAction::Block);
  CHECK(
      snap->match(MatchQuery{.qname = "www.tiktok.com", .client = &adult_client, .now_epoch_secs = mon_2200}).action ==
      MatchAction::Allow);
  CHECK(snap->match(MatchQuery{.qname = "www.tiktok.com", .client = nullptr, .now_epoch_secs = mon_2200}).action ==
        MatchAction::Allow);

  // Outside window: allowed even for kids.
  CHECK(snap->match(MatchQuery{.qname = "www.tiktok.com", .client = &kids_client, .now_epoch_secs = mon_2159}).action ==
        MatchAction::Allow);
  CHECK(snap->match(MatchQuery{.qname = "www.tiktok.com", .client = &kids_client, .now_epoch_secs = tue_0700}).action ==
        MatchAction::Allow);
  CHECK(snap->match(MatchQuery{.qname = "www.tiktok.com", .client = &kids_client, .now_epoch_secs = sat_2300}).action ==
        MatchAction::Allow);
  CHECK(snap->match(MatchQuery{.qname = "www.tiktok.com", .client = &kids_client, .now_epoch_secs = mon_0100}).action ==
        MatchAction::Allow);

  // Unrelated domain stays allowed during window.
  CHECK(snap->match(MatchQuery{.qname = "example.com", .client = &kids_client, .now_epoch_secs = mon_2200}).action ==
        MatchAction::Allow);
}

TEST_CASE("RuleSnapshot scopes lists by tags and clients using bitmask and >=64 fallback", "[rules][scope][bitmask]") {
  RuleCompiler compiler;
  // List 0: global
  compiler.add_list("||global-ad.test^\n", 0);
  // List 1: kids tag (Tier 1, Tier 2 wildcard, Tier 3 alternation regex)
  compiler.set_list_scope(1, ListScope{.clients = {}, .tags = {"kids"}, .schedule_windows = {}});
  compiler.add_list("||kids-only.test^\n"
                    "||kids-wild-*.example.org^\n"
                    "/^(foo|bar)\\.kids-rx\\.test$/\n",
                    1);
  // List 2: specific IP / CIDR
  const auto ip_vip = IpAddr::parse("192.168.10.5");
  const auto cidr_lab = CidrPrefix::parse("10.20.0.0/16");
  REQUIRE(ip_vip.has_value());
  REQUIRE(cidr_lab.has_value());
  compiler.set_list_scope(
      2,
      ListScope{.clients =
                    {
                        ClientMatcherEntry{
                            .kind = ClientMatcherKind::Ip, .negated = false, .ip = *ip_vip, .cidr = {}, .name = {}},
                        ClientMatcherEntry{
                            .kind = ClientMatcherKind::Cidr, .negated = false, .ip = {}, .cidr = *cidr_lab, .name = {}},
                    },
                .tags = {},
                .schedule_windows = {}});
  compiler.add_list("||vip-only.test^\n", 2);
  // List 65 (>= 64 bitmask fallback)
  compiler.set_list_scope(65, ListScope{.clients = {}, .tags = {"iot"}, .schedule_windows = {}});
  compiler.add_list("||iot-high.test^\n", 65);

  const auto snap = compiler.build(7);
  REQUIRE(snap->has_scoped_lists);

  const ClientContext kids{.ip = *IpAddr::parse("192.168.1.10"), .name = "tablet", .tags = {"kids"}};
  const ClientContext adult{.ip = *IpAddr::parse("192.168.1.20"), .name = "laptop", .tags = {"adult"}};
  const ClientContext vip{.ip = *ip_vip, .name = "phone", .tags = {}};
  const ClientContext lab{.ip = *IpAddr::parse("10.20.30.40"), .name = "bench", .tags = {}};
  const ClientContext iot{.ip = *IpAddr::parse("192.168.1.99"), .name = "cam", .tags = {"iot"}};

  // Global list blocks everyone including null client.
  CHECK(snap->match(MatchQuery{.qname = "global-ad.test", .qtype = kDnsTypeA, .client = &kids}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "global-ad.test", .qtype = kDnsTypeA, .client = &adult}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "global-ad.test", .qtype = kDnsTypeA, .client = nullptr}).action ==
        MatchAction::Block);

  // Scoped tag list blocks kids across all three tiers, allows non-kids and null client.
  CHECK(snap->match(MatchQuery{.qname = "kids-only.test", .qtype = kDnsTypeA, .client = &kids}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "kids-wild-1.example.org", .qtype = kDnsTypeA, .client = &kids}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "foo.kids-rx.test", .qtype = kDnsTypeA, .client = &kids}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "kids-only.test", .qtype = kDnsTypeA, .client = &adult}).action ==
        MatchAction::Allow);
  CHECK(snap->match(MatchQuery{.qname = "kids-wild-1.example.org", .qtype = kDnsTypeA, .client = &adult}).action ==
        MatchAction::Allow);
  CHECK(snap->match(MatchQuery{.qname = "foo.kids-rx.test", .qtype = kDnsTypeA, .client = &adult}).action ==
        MatchAction::Allow);
  CHECK(snap->match(MatchQuery{.qname = "kids-only.test", .qtype = kDnsTypeA, .client = nullptr}).action ==
        MatchAction::Allow);

  // Scoped client IP/CIDR list blocks VIP and lab subnet, allows adult.
  CHECK(snap->match(MatchQuery{.qname = "vip-only.test", .qtype = kDnsTypeA, .client = &vip}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "vip-only.test", .qtype = kDnsTypeA, .client = &lab}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "vip-only.test", .qtype = kDnsTypeA, .client = &adult}).action ==
        MatchAction::Allow);

  // list_idx >= 64 fallback path.
  CHECK(snap->match(MatchQuery{.qname = "iot-high.test", .qtype = kDnsTypeA, .client = &iot}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "iot-high.test", .qtype = kDnsTypeA, .client = &adult}).action ==
        MatchAction::Allow);
}

TEST_CASE("RuleManager passes FilterListConfig clients/tags scopes and ClientRegistry manages live clients",
          "[rules][scope][clients]") {
  const std::filesystem::path tmp_dir =
      std::filesystem::temp_directory_path() / ("nxdrop_scoped_mgr_" + std::to_string(::getpid()));
  std::filesystem::create_directories(tmp_dir);
  const std::filesystem::path global_path = tmp_dir / "global.txt";
  const std::filesystem::path kids_path = tmp_dir / "kids.txt";
  {
    std::ofstream f(global_path);
    f << "||global.scope.test^\n";
  }
  {
    std::ofstream f(kids_path);
    f << "||social.scope.test^\n";
  }

  const std::vector<FilterListConfig> lists{
      FilterListConfig{.name = "global",
                       .path = global_path.string(),
                       .url = {},
                       .enabled = true,
                       .whitelist = false,
                       .clients = {},
                       .tags = {}},
      FilterListConfig{.name = "kids",
                       .path = kids_path.string(),
                       .url = {},
                       .enabled = true,
                       .whitelist = false,
                       .clients = {"192.168.1.55"},
                       .tags = {"kids"}},
  };
  RuleStore store;
  RuleManager mgr(lists, {"||custom.scope.test^"}, tmp_dir.string(), 0, &store, nullptr);
  REQUIRE(mgr.reload().has_value());

  ClientRegistry reg;
  REQUIRE(reg.load_dhcp_leases("1710000000 aa:bb:cc:dd:ee:01 192.168.1.77 tv 01:aa\n") == 1);
  reg.replace_static_clients({
      ClientDefinition{.name = "kid-pad",
                       .ips = {*IpAddr::parse("192.168.1.10")},
                       .cidrs = {},
                       .tags = {"kids"},
                       .filtering_enabled = true},
      ClientDefinition{.name = "guest",
                       .ips = {*IpAddr::parse("192.168.1.55")},
                       .cidrs = {},
                       .tags = {},
                       .filtering_enabled = false},
      ClientDefinition{.name = "parent",
                       .ips = {*IpAddr::parse("192.168.1.20")},
                       .cidrs = {},
                       .tags = {"adult"},
                       .filtering_enabled = true},
  });

  REQUIRE(reg.list_clients().size() == 3);
  const auto leases = reg.list_leases();
  REQUIRE(leases.size() == 1);
  CHECK(leases[0].name == "tv");
  CHECK(leases[0].ip.to_string() == "192.168.1.77");

  const ClientContext kid_ctx = reg.resolve(*IpAddr::parse("192.168.1.10"));
  const ClientContext guest_ctx = reg.resolve(*IpAddr::parse("192.168.1.55"));
  const ClientContext parent_ctx = reg.resolve(*IpAddr::parse("192.168.1.20"));
  CHECK(kid_ctx.filtering_enabled);
  CHECK_FALSE(guest_ctx.filtering_enabled);

  const auto snap = store.load();
  // Global and custom_rules (list_idx=2 > list_scopes.size()-1) remain active for all clients.
  CHECK(snap->match(MatchQuery{.qname = "global.scope.test", .qtype = kDnsTypeA, .client = &parent_ctx}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "custom.scope.test", .qtype = kDnsTypeA, .client = &parent_ctx}).action ==
        MatchAction::Block);
  // Kids list matches both tag ("kids") and direct client IP ("192.168.1.55"), not parent.
  CHECK(snap->match(MatchQuery{.qname = "social.scope.test", .qtype = kDnsTypeA, .client = &kid_ctx}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "social.scope.test", .qtype = kDnsTypeA, .client = &guest_ctx}).action ==
        MatchAction::Block);
  CHECK(snap->match(MatchQuery{.qname = "social.scope.test", .qtype = kDnsTypeA, .client = &parent_ctx}).action ==
        MatchAction::Allow);

  std::filesystem::remove_all(tmp_dir);
}

TEST_CASE("RuleManager validates custom rules and invokes persist callback on add and remove",
          "[rules][custom][persist]") {
  RuleStore store;
  RuleManager mgr({}, {}, "", 0, &store, nullptr);
  int persist_calls = 0;
  mgr.set_persist_callback([&persist_calls] { ++persist_calls; });

  // Invalid rules and malformed $dnsrewrite fail with InvalidArgument without persisting.
  for (const std::string_view bad : {
           std::string_view{""},
           std::string_view{"   "},
           std::string_view{"! just a comment"},
           std::string_view{"||bad-rw.lan^$dnsrewrite=NOERROR;A;not-an-ip"},
           std::string_view{"||bad-mod.lan^$unknownmod=1"},
       }) {
    const auto st = mgr.add_custom_rule(bad);
    REQUIRE_FALSE(st.has_value());
    CHECK(st.error().code == ErrorCode::InvalidArgument);
  }
  CHECK(persist_calls == 0);
  CHECK(mgr.overview().custom_rules.empty());

  // Valid custom rule and rewrite publish and persist.
  REQUIRE(mgr.add_custom_rule("  ||custom-persist.test^  ").has_value());
  CHECK(persist_calls == 1);
  REQUIRE(mgr.add_custom_rule("||nas.lan^$dnsrewrite=NOERROR;A;192.168.1.10").has_value());
  CHECK(persist_calls == 2);
  CHECK(mgr.overview().custom_rules == std::vector<std::string>{
                                           "||custom-persist.test^",
                                           "||nas.lan^$dnsrewrite=NOERROR;A;192.168.1.10",
                                       });
  CHECK(store.load()->match("custom-persist.test").action == MatchAction::Block);
  CHECK(store.load()->match("nas.lan").action == MatchAction::Rewrite);

  // Removing a missing rule fails with NotFound and does not persist.
  const auto miss = mgr.remove_custom_rule("||nonexistent.test^");
  REQUIRE_FALSE(miss.has_value());
  CHECK(miss.error().code == ErrorCode::NotFound);
  CHECK(persist_calls == 2);

  // Removing an existing rule updates the snapshot and persists.
  REQUIRE(mgr.remove_custom_rule("||custom-persist.test^").has_value());
  CHECK(persist_calls == 3);
  CHECK(store.load()->match("custom-persist.test").action == MatchAction::Allow);
  CHECK(mgr.overview().custom_rules == std::vector<std::string>{"||nas.lan^$dnsrewrite=NOERROR;A;192.168.1.10"});
}

TEST_CASE("RuleManager::add_filter_list rejects destination path owned by another configured list",
          "[rules][lists][ownership]") {
  const auto tmp_dir = std::filesystem::temp_directory_path() /
                       std::format("nxdrop_path_conflict_{}", static_cast<std::uint64_t>(::getpid()));
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir / "sub");

  const std::filesystem::path owned_path = tmp_dir / "hagezi-native-apple.txt";
  const std::string local_content = "||owned-local.test^\n";
  {
    std::ofstream ofs(owned_path);
    ofs << local_content;
  }

  std::atomic<int> remote_hits{0};
  httplib::Server remote_svr;
  remote_svr.Get("/feed.txt", [&](const httplib::Request &, httplib::Response &res) {
    remote_hits.fetch_add(1, std::memory_order_relaxed);
    res.set_content("||remote-overwrite.test^\n", "text/plain");
  });
  const int port = remote_svr.bind_to_any_port("127.0.0.1");
  REQUIRE(port > 0);
  std::thread svr_thread([&] { remote_svr.listen_after_bind(); });
  struct ServerGuard {
    httplib::Server *svr;
    std::thread *t;
    ServerGuard(httplib::Server *s, std::thread *thr) : svr(s), t(thr) {}
    ServerGuard(const ServerGuard &) = delete;
    ServerGuard &operator=(const ServerGuard &) = delete;
    ServerGuard(ServerGuard &&) = delete;
    ServerGuard &operator=(ServerGuard &&) = delete;
    ~ServerGuard() {
      svr->wait_until_ready();
      svr->stop();
      if (t->joinable()) {
        t->join();
      }
    }
  };
  const ServerGuard guard(&remote_svr, &svr_thread);
  remote_svr.wait_until_ready();

  const std::vector<FilterListConfig> initial_lists{
      FilterListConfig{
          .name = "local-policy",
          .path = owned_path.string(),
          .url = "",
          .enabled = true,
          .whitelist = false,
          .clients = {},
          .tags = {},
      },
  };
  RuleStore store;
  RuleManager mgr(initial_lists, {}, tmp_dir.string(), 0, &store, nullptr);
  REQUIRE(mgr.reload().has_value());

  const auto auto_conflict = mgr.add_filter_list(FilterListConfig{
      .name = "hagezi-native-apple",
      .path = "",
      .url = std::format("http://127.0.0.1:{}/feed.txt", port),
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  REQUIRE_FALSE(auto_conflict.has_value());
  CHECK(auto_conflict.error().code == ErrorCode::InvalidArgument);
  CHECK(remote_hits.load(std::memory_order_relaxed) == 0);

  const auto dotdot_conflict = mgr.add_filter_list(FilterListConfig{
      .name = "other-feed",
      .path = (tmp_dir / "sub" / ".." / "hagezi-native-apple.txt").string(),
      .url = std::format("http://127.0.0.1:{}/feed.txt", port),
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  REQUIRE_FALSE(dotdot_conflict.has_value());
  CHECK(dotdot_conflict.error().code == ErrorCode::InvalidArgument);
  CHECK(remote_hits.load(std::memory_order_relaxed) == 0);

  std::ifstream ifs(owned_path);
  const std::string preserved((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
  CHECK(preserved == local_content);
  CHECK(store.load()->match("owned-local.test").action == MatchAction::Block);
  CHECK(store.load()->match("remote-overwrite.test").action == MatchAction::Allow);

  std::filesystem::remove_all(tmp_dir);
}

TEST_CASE("RuleEngine escapes literal mid-pattern pipe characters in wildcard rules", "[rules][pattern]") {
  RuleCompiler compiler;
  compiler.add_list("bad|c|example.com\n"
                    "foo||bar\n",
                    0);
  const auto snap = compiler.build(1);
  REQUIRE(snap != nullptr);
  CHECK(snap->match("ads.example.com").action == MatchAction::Allow);
  CHECK(snap->match("google.com").action == MatchAction::Allow);
  CHECK(snap->match("c").action == MatchAction::Allow);
}

TEST_CASE("RuleSnapshot::has_ip_rules tracks IP, wildcard, and regex rules accurately", "[rules][ip]") {
  {
    RuleCompiler compiler;
    compiler.add_list("||ads.example.com^\n"
                      "exact.tracker.test\n"
                      "@@||allow.example.com^\n",
                      0);
    const auto snap = compiler.build(1);
    REQUIRE(snap != nullptr);
    CHECK_FALSE(snap->has_ip_rules);
  }
  {
    RuleCompiler compiler;
    compiler.add_list("||93.184.216.34^\n", 0);
    const auto snap = compiler.build(2);
    REQUIRE(snap != nullptr);
    CHECK(snap->has_ip_rules);
  }
  {
    RuleCompiler compiler;
    compiler.add_list("||2001:db8::1^\n", 0);
    const auto snap = compiler.build(3);
    REQUIRE(snap != nullptr);
    CHECK(snap->has_ip_rules);
  }
  {
    RuleCompiler compiler;
    compiler.add_list("||*.ads.example.com^\n", 0);
    const auto snap = compiler.build(4);
    REQUIRE(snap != nullptr);
    CHECK(snap->has_ip_rules);
  }
  {
    RuleCompiler compiler;
    compiler.add_list("/^93\\.184\\.216\\./\n", 0);
    const auto snap = compiler.build(5);
    REQUIRE(snap != nullptr);
    CHECK(snap->has_ip_rules);
  }
  {
    RuleCompiler compiler;
    compiler.add_list("||216.34^\n", 0);
    const auto snap = compiler.build(6);
    REQUIRE(snap != nullptr);
    CHECK(snap->has_ip_rules);
    CHECK(snap->match("93.184.216.34").action == MatchAction::Block);
  }
}

TEST_CASE("RuleEngine collapses consecutive wildcards without catastrophic backtracking",
          "[rules][pattern][wildcard]") {
  for (const bool jit : {true, false}) {
    INFO("jit_enabled=" << jit);
    RuleCompiler compiler;
    compiler.set_jit_enabled(jit);
    compiler.add_list("*****c\n"
                      "17****ads.example.org\n",
                      0);
    const auto snap = compiler.build(1);
    REQUIRE(snap != nullptr);

    CHECK(snap->match("a1.b2.c3.d4.e5.f6.g7.h8.i9.j0.k1.l2.m3.n4.o5.p6.q7.r8.s9.example.org").action ==
          MatchAction::Block);
    CHECK(snap->match("a1.b2.d3.e4.f5.g6.h7.i8.j9.k0.l1.m2.n3.o4.p5.q6.r7.s8.example.org").action ==
          MatchAction::Allow);
    CHECK(snap->match("17-xyz-ads.example.org").action == MatchAction::Block);
    CHECK(snap->match("17-xyz-ok.example.org").action == MatchAction::Allow);
  }
}

TEST_CASE("RuleEngine evaluates separated multi-star wildcards without backtracking blowup",
          "[rules][pattern][wildcard]") {
  for (const bool jit : {true, false}) {
    INFO("jit_enabled=" << jit);
    {
      RuleCompiler compiler;
      compiler.set_jit_enabled(jit);
      compiler.add_list("*a*b*a*b*a*b*a*b*a*b*z\n", 0);
      const auto snap = compiler.build(1);
      REQUIRE(snap != nullptr);

      std::string repetitive;
      for (int i = 0; i < 110; ++i) {
        repetitive += "ab";
      }
      const auto t0 = std::chrono::steady_clock::now();
      CHECK(snap->match(repetitive).action == MatchAction::Allow);
      CHECK(snap->match(repetitive + "z").action == MatchAction::Block);
      const auto elapsed_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
      CHECK(elapsed_ms < 500);
    }

    // Realistic separated multi-star pattern shaped like fuzz artifact
    // fuzz_rule_engine-crash-f097ead84be5f9cee7ede9efc585167ebd4f9e79.
    {
      RuleCompiler compiler;
      compiler.set_jit_enabled(jit);
      compiler.add_list("a.*b*c*d.*e*f*g*h*i*j.*k*l*m*n.example.com\n", 0);
      const auto snap = compiler.build(1);
      REQUIRE(snap != nullptr);

      std::string matching;
      for (int i = 0; i < 6; ++i) {
        matching += "a.b.c.d.e.f.g.h.i.j.k.l.m.n.";
      }
      matching += "a.b.c.d.e.f.g.h.i.j.k.l.m.n.example.com";
      REQUIRE(matching.size() <= kMaxDnsNameLen);
      CHECK(snap->match(matching).action == MatchAction::Block);
      CHECK(snap->match("a.b.c.d.e.f.g.h.i.j.k.l.m.z.example.com").action == MatchAction::Allow);
    }

    // Exact shape from CI crash artifact f097ead84be5f9cee7ede9efc585167ebd4f9e79 (fails under jit=false before fix).
    {
      RuleCompiler compiler;
      compiler.set_jit_enabled(jit);
      compiler.add_list("0].@@*an\x02*0].@@*an\x02*n*.@@*@*n\x02*n*0**t0.n*\x02*0].@*an\x02*n*.@@*@*n\n", 0);
      const auto snap = compiler.build(1);
      REQUIRE(snap != nullptr);

      using namespace std::string_view_literals;
      const std::string_view artifact_query =
          "\x00\x00\x02*n*0**t0.n*\x02*0].@@*an\x02\x8d\x02*n*.An\x02*0].@@*an\x02*n*0**t\x02*n*0**t0.n*\x02*0].@@*"
          "an\x02*"
          "n*.@@*n*0**t\x02*n*0**t0.n*\x02*0].@@*an\x02*n*.@@?*.@@*an\x02*n*.@@*@*n\x02*n\x00*0**t0.n*\x02*0].@@*an\x02"
          "\x8d\x02*n*.An\x02*0].@@*an\x02*n*0**t\x02*n*0**t0.n*\x02*0].@@*a0].@@*an\x02*n*.@@*@*n\x00\x00\x00\x00\x02*"
          "n*"
          "0**t0.n*\x02*0].@@*an\x02\x8d\x02"sv;
      CHECK(snap->match(artifact_query).action == MatchAction::Block);
    }

    // Wildcard edge cases: leading/trailing/only stars, anchors, and separator.
    {
      const auto check_single = [jit](std::string_view rule, std::string_view match_q, std::string_view miss_q) {
        INFO("rule=" << rule << " match_q=" << match_q << " miss_q=" << miss_q);
        RuleCompiler compiler;
        compiler.set_jit_enabled(jit);
        compiler.add_list(rule, 0);
        const auto snap = compiler.build(1);
        REQUIRE(snap != nullptr);
        CHECK(snap->match(match_q).action == MatchAction::Block);
        if (!miss_q.empty()) {
          CHECK(snap->match(miss_q).action == MatchAction::Allow);
        }
      };

      check_single("*\n", "anything.example.com", "");
      check_single("***\n", "anything.example.com", "");
      check_single("|*\n", "anything.example.com", "");
      check_single("||*\n", "anything.example.com", "");
      check_single("a*|\n", "foo-a-bar", "foo-b-zzz");
      check_single("a*b*c|\n", "xxayybyyc", "xxayybyycd");
      check_single("||*ads^\n", "cdn.myads/path", "cdn.myadserver/path");
      check_single("a^*b\n", "foo.a/xyz-b.com", "foo.ab.com");
      check_single("|*a^*b\n", "a/a/b", "a/a/c");
      check_single("|*a^*b\n", "a/a\nb", "a/a\nc");
      check_single("*a*b*\n", "zzza111b222", "zzzb111a222");
    }
  }
}

TEST_CASE("is_path_within_directory enforces strict containment across missing segments and symlinks",
          "[common][fileutil][security]") {
  const auto root = std::filesystem::temp_directory_path() /
                    std::format("nxdrop_containment_test_{}", static_cast<std::uint64_t>(::getpid()));
  std::filesystem::remove_all(root);
  const auto base = root / "lists";
  const auto sibling = root / "lists2";
  const auto outside = root / "outside";
  std::filesystem::create_directories(base / "sub");
  std::filesystem::create_directories(sibling);
  std::filesystem::create_directories(outside);

  const auto outside_file = outside / "secret.txt";
  {
    std::ofstream ofs(outside_file);
    ofs << "secret\n";
  }

  const auto symlink_file = base / "escape_file.txt";
  std::filesystem::create_symlink(outside_file, symlink_file);
  const auto dangling_symlink = base / "escape_dangling.txt";
  std::filesystem::create_symlink(outside / "missing_secret.txt", dangling_symlink);
  const auto symlink_dir = base / "escape_dir";
  std::filesystem::create_symlink(outside, symlink_dir);
  const auto internal_symlink = base / "internal_link.txt";
  std::filesystem::create_symlink(base / "sub" / "ok.txt", internal_symlink);

  // Empty inputs fail with InvalidArgument.
  const auto empty_cand = is_path_within_directory("", base.string());
  REQUIRE_FALSE(empty_cand.has_value());
  CHECK(empty_cand.error().code == ErrorCode::InvalidArgument);
  const auto empty_base = is_path_within_directory((base / "a.txt").string(), "");
  REQUIRE_FALSE(empty_base.has_value());
  CHECK(empty_base.error().code == ErrorCode::InvalidArgument);

  // Direct child and nested non-existent child are allowed.
  const auto direct = is_path_within_directory((base / "a.txt").string(), base.string());
  REQUIRE(direct.has_value());
  CHECK(*direct);

  const auto nested = is_path_within_directory((base / "new" / "deep" / "list.txt").string(), base.string());
  REQUIRE(nested.has_value());
  CHECK(*nested);

  const auto norm_inside = is_path_within_directory((base / "sub" / ".." / "inside.txt").string(), base.string());
  REQUIRE(norm_inside.has_value());
  CHECK(*norm_inside);

  const auto internal_link_res = is_path_within_directory(internal_symlink.string(), base.string());
  REQUIRE(internal_link_res.has_value());
  CHECK(*internal_link_res);

  // Equal path (including trailing slash / dot) is rejected.
  const auto equal = is_path_within_directory(base.string(), base.string());
  REQUIRE(equal.has_value());
  CHECK_FALSE(*equal);

  const auto equal_dot = is_path_within_directory((base / ".").string(), base.string());
  REQUIRE(equal_dot.has_value());
  CHECK_FALSE(*equal_dot);

  const auto equal_slash = is_path_within_directory(base.string() + "/", base.string());
  REQUIRE(equal_slash.has_value());
  CHECK_FALSE(*equal_slash);

  // Sibling prefix directory does not match.
  const auto sib_res = is_path_within_directory((sibling / "feed.txt").string(), base.string());
  REQUIRE(sib_res.has_value());
  CHECK_FALSE(*sib_res);

  // Traversal via '..' is rejected.
  const auto dotdot = is_path_within_directory((base / ".." / "outside" / "secret.txt").string(), base.string());
  REQUIRE(dotdot.has_value());
  CHECK_FALSE(*dotdot);

  const auto dotdot_missing =
      is_path_within_directory((base / "missing" / ".." / ".." / "outside.txt").string(), base.string());
  REQUIRE_FALSE(dotdot_missing.has_value());
  CHECK(dotdot_missing.error().code == ErrorCode::InvalidArgument);

  // Symlink escapes (existing file, dangling file, directory symlink) are rejected.
  const auto sym_file_res = is_path_within_directory(symlink_file.string(), base.string());
  REQUIRE(sym_file_res.has_value());
  CHECK_FALSE(*sym_file_res);

  const auto sym_dangling_res = is_path_within_directory(dangling_symlink.string(), base.string());
  REQUIRE(sym_dangling_res.has_value());
  CHECK_FALSE(*sym_dangling_res);

  const auto sym_dir_res = is_path_within_directory((symlink_dir / "new.txt").string(), base.string());
  REQUIRE(sym_dir_res.has_value());
  CHECK_FALSE(*sym_dir_res);

  // Missing component followed by '..' exposing a symlink must still resolve the symlink and fail containment.
  const auto missing_dotdot_sym =
      is_path_within_directory((base / "missing" / ".." / "escape_dir" / "payload.txt").string(), base.string());
  REQUIRE(missing_dotdot_sym.has_value());
  CHECK_FALSE(*missing_dotdot_sym);

  // An outside symlink pointing inside base_dir must be rejected so atomic rename cannot replace it outside base_dir.
  const auto outside_link_to_inside = outside / "link_to_inside.txt";
  std::filesystem::create_symlink(base / "sub" / "ok.txt", outside_link_to_inside);
  const auto outside_link_res = is_path_within_directory(outside_link_to_inside.string(), base.string());
  REQUIRE(outside_link_res.has_value());
  CHECK_FALSE(*outside_link_res);

  std::filesystem::remove_all(root);
}

TEST_CASE("RuleManager::add_filter_list rejects paths outside lists_dir and accepts contained paths",
          "[rules][lists][security]") {
  const auto root = std::filesystem::temp_directory_path() /
                    std::format("nxdrop_add_list_contain_{}", static_cast<std::uint64_t>(::getpid()));
  std::filesystem::remove_all(root);
  const auto lists_dir = root / "lists";
  const auto outside_dir = root / "outside";
  std::filesystem::create_directories(lists_dir);
  std::filesystem::create_directories(outside_dir);

  const auto outside_file = outside_dir / "outside.txt";
  {
    std::ofstream ofs(outside_file);
    ofs << "||outside.test^\n";
  }
  const auto valid_file = lists_dir / "allowed.txt";
  {
    std::ofstream ofs(valid_file);
    ofs << "||contained.test^\n";
  }
  const auto symlink_escape = lists_dir / "escape.txt";
  std::filesystem::create_symlink(outside_file, symlink_escape);
  const auto symlink_escape_dir = lists_dir / "escape_dir";
  std::filesystem::create_symlink(outside_dir, symlink_escape_dir);
  const auto outside_link_to_inside = outside_dir / "outside_link.txt";
  std::filesystem::create_symlink(valid_file, outside_link_to_inside);

  RuleStore store;
  RuleManager mgr({}, {}, lists_dir.string(), 0, &store, nullptr);
  REQUIRE(mgr.reload().has_value());

  const auto rel_escape = mgr.add_filter_list(FilterListConfig{
      .name = "rel-escape",
      .path = "../outside.txt",
      .url = "",
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  REQUIRE_FALSE(rel_escape.has_value());
  CHECK(rel_escape.error().code == ErrorCode::InvalidArgument);
  CHECK(rel_escape.error().message == "filter list path must be inside lists_dir");

  const auto abs_escape = mgr.add_filter_list(FilterListConfig{
      .name = "abs-escape",
      .path = outside_file.string(),
      .url = "",
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  REQUIRE_FALSE(abs_escape.has_value());
  CHECK(abs_escape.error().code == ErrorCode::InvalidArgument);
  CHECK(abs_escape.error().message == "filter list path must be inside lists_dir");

  const auto sym_escape = mgr.add_filter_list(FilterListConfig{
      .name = "sym-escape",
      .path = symlink_escape.string(),
      .url = "",
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  REQUIRE_FALSE(sym_escape.has_value());
  CHECK(sym_escape.error().code == ErrorCode::InvalidArgument);
  CHECK(sym_escape.error().message == "filter list path must be inside lists_dir");

  const auto missing_dotdot_escape = mgr.add_filter_list(FilterListConfig{
      .name = "missing-dotdot-escape",
      .path = (lists_dir / "missing" / ".." / "escape_dir" / "payload.txt").string(),
      .url = "",
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  REQUIRE_FALSE(missing_dotdot_escape.has_value());
  CHECK(missing_dotdot_escape.error().code == ErrorCode::InvalidArgument);

  const auto outside_link_escape = mgr.add_filter_list(FilterListConfig{
      .name = "outside-link-escape",
      .path = outside_link_to_inside.string(),
      .url = "",
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  REQUIRE_FALSE(outside_link_escape.has_value());
  CHECK(outside_link_escape.error().code == ErrorCode::InvalidArgument);

  const auto ok = mgr.add_filter_list(FilterListConfig{
      .name = "valid-contained",
      .path = valid_file.string(),
      .url = "",
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  REQUIRE(ok.has_value());
  CHECK(store.load()->match("contained.test").action == MatchAction::Block);
  CHECK(store.load()->match("outside.test").action == MatchAction::Allow);

  std::filesystem::remove_all(root);
}
