#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <dns/DnsMessage.hpp>
#include <io/SocketUtil.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleEngine.hpp>
#include <rules/RuleParser.hpp>
#include <string>
#include <string_view>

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
