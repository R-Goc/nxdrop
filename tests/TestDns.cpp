// SPDX-License-Identifier: BSD-3-Clause

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <dns/DnsCache.hpp>
#include <dns/DnsMessage.hpp>
#include <dns/DnsServer.hpp>
#include <io/SocketUtil.hpp>
#include <memory>
#include <poll.h>
#include <resolver/ForwardingResolver.hpp>
#include <rules/RuleEngine.hpp>
#include <span>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace nxdrop;

namespace {
namespace NXDROP_TU {

void append_u16(std::vector<std::byte> &buf, std::uint16_t val) {
  const std::uint32_t v = val;
  buf.push_back(static_cast<std::byte>((v >> 8U) & 0xFFU));
  buf.push_back(static_cast<std::byte>(v & 0xFFU));
}

void append_u32(std::vector<std::byte> &buf, std::uint32_t val) {
  buf.push_back(static_cast<std::byte>((val >> 24U) & 0xFFU));
  buf.push_back(static_cast<std::byte>((val >> 16U) & 0xFFU));
  buf.push_back(static_cast<std::byte>((val >> 8U) & 0xFFU));
  buf.push_back(static_cast<std::byte>(val & 0xFFU));
}

void append_qname(std::vector<std::byte> &buf, std::string_view name) {
  std::size_t pos = 0;
  while (pos < name.size()) {
    const std::size_t dot = name.find('.', pos);
    const std::size_t end = (dot == std::string_view::npos) ? name.size() : dot;
    const std::size_t len = end - pos;
    buf.push_back(static_cast<std::byte>(len));
    for (std::size_t i = pos; i < end; ++i) {
      buf.push_back(static_cast<std::byte>(name[i]));
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  buf.push_back(std::byte{0});
}

std::vector<std::byte> make_query(std::uint16_t id, std::string_view name, std::uint16_t qtype, bool with_edns = false,
                                  bool dnssec_ok = false, std::uint16_t edns_size = 1232) {
  std::vector<std::byte> pkt;
  append_u16(pkt, id);
  append_u16(pkt, kDnsFlagRd);
  append_u16(pkt, 1);
  append_u16(pkt, 0);
  append_u16(pkt, 0);
  append_u16(pkt, with_edns ? 1 : 0);
  append_qname(pkt, name);
  append_u16(pkt, qtype);
  append_u16(pkt, kDnsClassIn);
  if (with_edns) {
    pkt.push_back(std::byte{0}); // root owner
    append_u16(pkt, kDnsTypeOpt);
    append_u16(pkt, edns_size);
    append_u32(pkt, dnssec_ok ? kEdnsDoBit : 0U);
    append_u16(pkt, 0); // RDLENGTH
  }
  return pkt;
}

std::vector<std::byte> make_a_response(std::uint16_t id, std::string_view name, std::uint32_t ttl,
                                       std::array<std::uint8_t, 4> ip, bool ad_bit, bool with_opt_do) {
  std::vector<std::byte> pkt;
  const auto flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | kDnsFlagRd | kDnsFlagRa |
                                                (ad_bit ? static_cast<std::uint32_t>(kDnsFlagAd) : 0U));
  append_u16(pkt, id);
  append_u16(pkt, flags);
  append_u16(pkt, 1);
  append_u16(pkt, 1);
  append_u16(pkt, 0);
  append_u16(pkt, with_opt_do ? 1 : 0);
  append_qname(pkt, name);
  append_u16(pkt, kDnsTypeA);
  append_u16(pkt, kDnsClassIn);

  // Answer RR pointing to QNAME at offset 12
  append_u16(pkt, 0xC00CU);
  append_u16(pkt, kDnsTypeA);
  append_u16(pkt, kDnsClassIn);
  append_u32(pkt, ttl);
  append_u16(pkt, 4);
  for (const std::uint8_t b : ip) {
    pkt.push_back(static_cast<std::byte>(b));
  }

  if (with_opt_do) {
    pkt.push_back(std::byte{0});
    append_u16(pkt, kDnsTypeOpt);
    append_u16(pkt, 1232);
    append_u32(pkt, kEdnsDoBit);
    append_u16(pkt, 0);
  }
  return pkt;
}

std::vector<std::byte> udp_exchange(const SocketAddr &server, std::span<const std::byte> query, int timeout_ms = 2000) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  REQUIRE(fd >= 0);

  const ssize_t sent = ::sendto(fd, query.data(), query.size(), 0, server.raw(), server.len);
  REQUIRE(std::cmp_equal(sent, query.size()));

  pollfd pfd{};
  pfd.fd = fd;
  pfd.events = POLLIN;
  const int prc = ::poll(&pfd, 1, timeout_ms);
  REQUIRE(prc == 1);

  std::array<std::byte, 4096> buf{};
  const ssize_t recvd = ::recvfrom(fd, buf.data(), buf.size(), 0, nullptr, nullptr);
  ::close(fd);
  REQUIRE(std::cmp_greater_equal(recvd, kDnsHeaderSize));
  return {buf.begin(), buf.begin() + recvd};
}

} // namespace NXDROP_TU
} // namespace

TEST_CASE("DnsMessage parses queries with lowercase normalization and EDNS0 DO flag", "[dns][codec]") {
  const auto query = NXDROP_TU::make_query(0x1234, "Mixed.Case.EXAMPLE.com", kDnsTypeA, true, true, 1400);
  DnsQuestion q{};
  REQUIRE(parse_dns_query(query, q).has_value());
  REQUIRE(q.id == 0x1234);
  REQUIRE(q.qname() == "mixed.case.example.com");
  REQUIRE(q.qtype == kDnsTypeA);
  REQUIRE(q.qclass == kDnsClassIn);
  REQUIRE(q.has_edns);
  REQUIRE(q.edns_udp_size == 1400);
  REQUIRE(q.dnssec_ok);
}

TEST_CASE("DnsMessage rejects malformed and looping compression pointers", "[dns][codec]") {
  SECTION("self-pointing compression loop") {
    std::vector<std::byte> bad;
    NXDROP_TU::append_u16(bad, 0x0001);
    NXDROP_TU::append_u16(bad, kDnsFlagRd);
    NXDROP_TU::append_u16(bad, 1);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0xC00CU); // points to itself at offset 12
    NXDROP_TU::append_u16(bad, kDnsTypeA);
    NXDROP_TU::append_u16(bad, kDnsClassIn);

    DnsQuestion q{};
    REQUIRE_FALSE(parse_dns_query(bad, q).has_value());
  }

  SECTION("two-node compression cycle") {
    std::vector<std::byte> bad;
    NXDROP_TU::append_u16(bad, 0x0002);
    NXDROP_TU::append_u16(bad, kDnsFlagRd);
    NXDROP_TU::append_u16(bad, 1);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0xC00EU); // offset 12 -> offset 14
    NXDROP_TU::append_u16(bad, 0xC00CU); // offset 14 -> offset 12
    NXDROP_TU::append_u16(bad, kDnsTypeA);
    NXDROP_TU::append_u16(bad, kDnsClassIn);

    DnsQuestion q{};
    REQUIRE_FALSE(parse_dns_query(bad, q).has_value());
  }

  SECTION("out-of-bounds compression pointer") {
    std::vector<std::byte> bad;
    NXDROP_TU::append_u16(bad, 0x0003);
    NXDROP_TU::append_u16(bad, kDnsFlagRd);
    NXDROP_TU::append_u16(bad, 1);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0xC0FFU);
    NXDROP_TU::append_u16(bad, kDnsTypeA);
    NXDROP_TU::append_u16(bad, kDnsClassIn);

    DnsQuestion q{};
    REQUIRE_FALSE(parse_dns_query(bad, q).has_value());
  }

  SECTION("compression pointer into DNS header (ARCOUNT byte)") {
    std::vector<std::byte> bad;
    NXDROP_TU::append_u16(bad, 0xAB01);
    NXDROP_TU::append_u16(bad, kDnsFlagRd);
    NXDROP_TU::append_u16(bad, 1);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    bad.push_back(std::byte{3});
    bad.push_back(std::byte{'f'});
    bad.push_back(std::byte{'o'});
    bad.push_back(std::byte{'o'});
    NXDROP_TU::append_u16(bad, 0xC00BU); // points into 12-byte header (offset 11, ARCOUNT low byte)
    NXDROP_TU::append_u16(bad, kDnsTypeA);
    NXDROP_TU::append_u16(bad, kDnsClassIn);

    DnsQuestion q{};
    REQUIRE_FALSE(parse_dns_query(bad, q).has_value());

    std::vector<std::byte> ecs_out;
    const EcsSubnet ecs_v4 = make_ecs_subnet(std::array<std::uint8_t, 16>{198, 51, 100, 42}, false, 24);
    REQUIRE_FALSE(attach_edns_client_subnet(bad, ecs_v4, ecs_out).has_value());
  }

  SECTION("forward compression pointer") {
    std::vector<std::byte> bad;
    NXDROP_TU::append_u16(bad, 0x0004);
    NXDROP_TU::append_u16(bad, kDnsFlagRd);
    NXDROP_TU::append_u16(bad, 1);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0xC012U); // points forward past question to offset 18
    NXDROP_TU::append_u16(bad, kDnsTypeA);
    NXDROP_TU::append_u16(bad, kDnsClassIn);
    bad.push_back(std::byte{0});

    DnsQuestion q{};
    REQUIRE_FALSE(parse_dns_query(bad, q).has_value());
  }

  SECTION("backward compression pointer reading label past pointer offset") {
    std::vector<std::byte> bad;
    NXDROP_TU::append_u16(bad, 0xABCD);
    NXDROP_TU::append_u16(bad, static_cast<std::uint16_t>(kDnsFlagQr | kDnsFlagRd));
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 1);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 1);
    NXDROP_TU::append_qname(bad, "example.com");
    NXDROP_TU::append_u16(bad, kDnsTypeA);
    NXDROP_TU::append_u16(bad, kDnsClassIn);
    NXDROP_TU::append_u32(bad, 0x00000020U);
    NXDROP_TU::append_u16(bad, 0);
    const std::size_t ttl_low_byte = bad.size() - 3U;
    bad.push_back(std::byte{1});
    bad.push_back(std::byte{'a'});
    NXDROP_TU::append_u16(bad, static_cast<std::uint16_t>(0xC000U | ttl_low_byte));
    NXDROP_TU::append_u16(bad, kDnsTypeA);
    NXDROP_TU::append_u16(bad, kDnsClassIn);
    NXDROP_TU::append_u32(bad, 60);
    NXDROP_TU::append_u16(bad, 0);
    bad.insert(bad.end(), 64, std::byte{0});

    std::vector<std::byte> out(bad.size());
    REQUIRE_FALSE(strip_dns_opt_records(bad, out).has_value());
  }
}

TEST_CASE("DnsMessage synthesizes NullIp, NxDomain, and Refused responses with AD=0", "[dns][codec]") {
  std::array<std::byte, 512> out{};

  SECTION("NullIp for A returns 0.0.0.0") {
    const auto qwire = NXDROP_TU::make_query(0xABCD, "ads.example.com", kDnsTypeA, true, true);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const auto built = build_blocked_response(qwire, q, BlockMode::NullIp, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.id == 0xABCD);
    REQUIRE((hdr.flags & kDnsFlagQr) != 0);
    REQUIRE((hdr.flags & kDnsFlagRa) != 0);
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
    REQUIRE(hdr.ancount == 1);
    REQUIRE(resp.size() == static_cast<std::size_t>(q.question_end_offset) + 16);
    for (std::size_t i = resp.size() - 4; i < resp.size(); ++i) {
      REQUIRE(resp[i] == std::byte{0});
    }
  }

  SECTION("NullIp for AAAA returns ::") {
    const auto qwire = NXDROP_TU::make_query(0x1111, "ads.example.com", kDnsTypeAaaa);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const auto built = build_blocked_response(qwire, q, BlockMode::NullIp, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE(hdr.ancount == 1);
    REQUIRE(resp.size() == static_cast<std::size_t>(q.question_end_offset) + 28);
    for (std::size_t i = resp.size() - 16; i < resp.size(); ++i) {
      REQUIRE(resp[i] == std::byte{0});
    }
  }

  SECTION("NullIp for TXT returns NODATA") {
    const auto qwire = NXDROP_TU::make_query(0x2222, "ads.example.com", kDnsTypeTxt);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const auto built = build_blocked_response(qwire, q, BlockMode::NullIp, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
    REQUIRE(hdr.ancount == 0);
  }

  SECTION("NxDomain sets RCODE=3 and AD=0") {
    const auto qwire = NXDROP_TU::make_query(0x3333, "ads.example.com", kDnsTypeA);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const auto built = build_blocked_response(qwire, q, BlockMode::NxDomain, out);
    REQUIRE(built.has_value());
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *built), hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNxDomain);
    REQUIRE(hdr.ancount == 0);
  }

  SECTION("Refused sets RCODE=5 and AD=0") {
    const auto qwire = NXDROP_TU::make_query(0x4444, "ads.example.com", kDnsTypeA);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const auto built = build_blocked_response(qwire, q, BlockMode::Refused, out);
    REQUIRE(built.has_value());
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *built), hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeRefused);
    REQUIRE(hdr.ancount == 0);
  }
}

TEST_CASE("DnsMessage synthesizes CustomIp responses and custom blocked TTL with AD=0", "[dns][codec]") {
  std::array<std::byte, 512> out{};

  SECTION("CustomIp returns configured IPv4 and custom TTL for A") {
    const auto qwire = NXDROP_TU::make_query(0x5555, "ads.example.com", kDnsTypeA, true, true);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const BlockResponseConfig cfg{
        .mode = BlockMode::CustomIp,
        .custom_ipv4 = "192.0.2.42",
        .custom_ipv6 = "2001:db8::42",
        .ttl_secs = 123,
    };
    const auto built = build_blocked_response(qwire, q, cfg, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.id == 0x5555);
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
    REQUIRE(hdr.ancount == 1);

    const auto ttl = extract_min_ttl(resp);
    REQUIRE(ttl.has_value());
    REQUIRE(*ttl == 123);

    std::vector<std::string> ips;
    REQUIRE(extract_answer_ips(resp, ips).has_value());
    REQUIRE(ips.size() == 1);
    REQUIRE(ips[0] == "192.0.2.42");
  }

  SECTION("CustomIp returns configured IPv6 and custom TTL for AAAA") {
    const auto qwire = NXDROP_TU::make_query(0x6666, "ads.example.com", kDnsTypeAaaa);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const BlockResponseConfig cfg{
        .mode = BlockMode::CustomIp,
        .custom_ipv4 = "192.0.2.42",
        .custom_ipv6 = "2001:db8::42",
        .ttl_secs = 321,
    };
    const auto built = build_blocked_response(qwire, q, cfg, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
    REQUIRE(hdr.ancount == 1);

    const auto ttl = extract_min_ttl(resp);
    REQUIRE(ttl.has_value());
    REQUIRE(*ttl == 321);

    std::vector<std::string> ips;
    REQUIRE(extract_answer_ips(resp, ips).has_value());
    REQUIRE(ips.size() == 1);
    REQUIRE(ips[0] == "2001:db8::42");
  }

  SECTION("CustomIp returns NODATA when matching family IP is absent or qtype is non-address") {
    const BlockResponseConfig cfg{
        .mode = BlockMode::CustomIp,
        .custom_ipv4 = "192.0.2.42",
        .custom_ipv6 = "",
        .ttl_secs = 90,
    };

    const auto aaaa_wire = NXDROP_TU::make_query(0x7777, "ads.example.com", kDnsTypeAaaa);
    DnsQuestion aaaa_q{};
    REQUIRE(parse_dns_query(aaaa_wire, aaaa_q).has_value());
    const auto aaaa_built = build_blocked_response(aaaa_wire, aaaa_q, cfg, out);
    REQUIRE(aaaa_built.has_value());
    DnsHeader aaaa_hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *aaaa_built), aaaa_hdr).has_value());
    REQUIRE((aaaa_hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((aaaa_hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
    REQUIRE(aaaa_hdr.ancount == 0);

    const auto txt_wire = NXDROP_TU::make_query(0x7778, "ads.example.com", kDnsTypeTxt);
    DnsQuestion txt_q{};
    REQUIRE(parse_dns_query(txt_wire, txt_q).has_value());
    const auto txt_built = build_blocked_response(txt_wire, txt_q, cfg, out);
    REQUIRE(txt_built.has_value());
    DnsHeader txt_hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *txt_built), txt_hdr).has_value());
    REQUIRE((txt_hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((txt_hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
    REQUIRE(txt_hdr.ancount == 0);
  }
}

TEST_CASE("DnsMessage extracts min TTL, rewrites TXID/TTL preserving OPT RR, and extracts CNAMEs", "[dns][codec]") {
  auto resp = NXDROP_TU::make_a_response(0x0102, "example.com", 300, {93, 184, 216, 34}, true, true);

  const auto min_ttl = extract_min_ttl(resp);
  REQUIRE(min_ttl.has_value());
  REQUIRE(*min_ttl == 300);

  REQUIRE(rewrite_response_id_and_ttl(resp, 0xCAFE, 42).has_value());
  DnsHeader hdr{};
  REQUIRE(parse_dns_header(resp, hdr).has_value());
  REQUIRE(hdr.id == 0xCAFE);
  REQUIRE((hdr.flags & kDnsFlagAd) != 0);

  const auto after_ttl = extract_min_ttl(resp);
  REQUIRE(after_ttl.has_value());
  REQUIRE(*after_ttl == 258);

  // Verify OPT RR DO bit at end of packet was NOT modified by TTL decrement.
  const std::size_t opt_ttl_offset = resp.size() - 6;
  const std::uint32_t opt_ttl =
      (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(resp[opt_ttl_offset])) << 24U) |
      (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(resp[opt_ttl_offset + 1])) << 16U) |
      (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(resp[opt_ttl_offset + 2])) << 8U) |
      static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(resp[opt_ttl_offset + 3]));
  REQUIRE(opt_ttl == kEdnsDoBit);

  // Build a CNAME response and verify extract_cname_targets.
  std::vector<std::byte> cname_resp;
  NXDROP_TU::append_u16(cname_resp, 0x7777);
  NXDROP_TU::append_u16(cname_resp, static_cast<std::uint16_t>(kDnsFlagQr | kDnsFlagRa));
  NXDROP_TU::append_u16(cname_resp, 1);
  NXDROP_TU::append_u16(cname_resp, 1);
  NXDROP_TU::append_u16(cname_resp, 0);
  NXDROP_TU::append_u16(cname_resp, 0);
  NXDROP_TU::append_qname(cname_resp, "metrics.shop.example");
  NXDROP_TU::append_u16(cname_resp, kDnsTypeA);
  NXDROP_TU::append_u16(cname_resp, kDnsClassIn);

  // Answer: CNAME -> tracker.cloaked.NET
  NXDROP_TU::append_u16(cname_resp, 0xC00CU);
  NXDROP_TU::append_u16(cname_resp, kDnsTypeCname);
  NXDROP_TU::append_u16(cname_resp, kDnsClassIn);
  NXDROP_TU::append_u32(cname_resp, 120);
  std::vector<std::byte> target_wire;
  NXDROP_TU::append_qname(target_wire, "Tracker.Cloaked.NET");
  NXDROP_TU::append_u16(cname_resp, static_cast<std::uint16_t>(target_wire.size()));
  cname_resp.insert(cname_resp.end(), target_wire.begin(), target_wire.end());

  std::vector<std::string> targets;
  REQUIRE(extract_cname_targets(cname_resp, targets).has_value());
  REQUIRE(targets.size() == 1);
  REQUIRE(targets[0] == "tracker.cloaked.net");
}

TEST_CASE("DnsCache supports miss, hit with TXID/TTL rewrite, serve-stale, expiry, and LRU eviction", "[dns][cache]") {
  DnsCache cache(DnsCacheConfig{
      .shard_count = 1,
      .max_entries_per_shard = 2,
      .stale_grace_secs = 20,
      .stale_reply_ttl_secs = 5,
      .max_ttl_secs = 3600,
  });

  const auto t0 = DnsCache::Clock::now();
  const DnsCacheKeyView key_a{.qname = "a.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .dnssec_ok = false};
  std::array<std::byte, 512> out{};

  auto miss = cache.lookup(key_a, t0, out, 0x0001);
  REQUIRE(miss.has_value());
  REQUIRE(miss->status == CacheLookupStatus::Miss);

  const auto resp_a = NXDROP_TU::make_a_response(0x1111, "a.example", 30, {1, 2, 3, 4}, false, false);
  cache.insert(key_a, resp_a, 30, t0);
  REQUIRE(cache.size() == 1);

  // Fresh hit after 10 seconds -> TXID rewritten to 0x2222, TTL decremented to 20.
  auto hit = cache.lookup(key_a, t0 + std::chrono::seconds(10), out, 0x2222);
  REQUIRE(hit.has_value());
  REQUIRE(hit->status == CacheLookupStatus::Hit);
  REQUIRE(hit->remaining_ttl == 20);
  const auto hit_span = std::span<const std::byte>(out.data(), hit->bytes_written);
  DnsHeader hdr{};
  REQUIRE(parse_dns_header(hit_span, hdr).has_value());
  REQUIRE(hdr.id == 0x2222);
  const auto hit_ttl = extract_min_ttl(hit_span);
  REQUIRE(hit_ttl.has_value());
  REQUIRE(*hit_ttl == 20);

  // Stale hit at t0 + 35s (within 20s grace window) -> StaleHit with 5s grace TTL.
  auto stale = cache.lookup(key_a, t0 + std::chrono::seconds(35), out, 0x3333);
  REQUIRE(stale.has_value());
  REQUIRE(stale->status == CacheLookupStatus::StaleHit);
  REQUIRE(stale->remaining_ttl == 5);
  const auto stale_ttl = extract_min_ttl(std::span<const std::byte>(out.data(), stale->bytes_written));
  REQUIRE(stale_ttl.has_value());
  REQUIRE(*stale_ttl == 5);

  // Fully expired at t0 + 60s -> Miss.
  auto expired = cache.lookup(key_a, t0 + std::chrono::seconds(60), out, 0x4444);
  REQUIRE(expired.has_value());
  REQUIRE(expired->status == CacheLookupStatus::Miss);
  REQUIRE(cache.size() == 0);

  // LRU eviction with capacity = 2.
  const DnsCacheKeyView k1{.qname = "one.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .dnssec_ok = false};
  const DnsCacheKeyView k2{.qname = "two.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .dnssec_ok = false};
  const DnsCacheKeyView k3{.qname = "three.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .dnssec_ok = false};
  cache.insert(k1, resp_a, 60, t0);
  cache.insert(k2, resp_a, 60, t0);
  REQUIRE(cache.lookup(k1, t0, out, 0x0010)->status == CacheLookupStatus::Hit); // touch k1 so k2 is LRU
  cache.insert(k3, resp_a, 60, t0);
  REQUIRE(cache.size() == 2);
  REQUIRE(cache.lookup(k2, t0, out, 0x0011)->status == CacheLookupStatus::Miss);
  REQUIRE(cache.lookup(k1, t0, out, 0x0012)->status == CacheLookupStatus::Hit);
  REQUIRE(cache.lookup(k3, t0, out, 0x0013)->status == CacheLookupStatus::Hit);
}

TEST_CASE("End-to-end localhost UDP forwarding, caching, DNSSEC AD passthrough, and RuleStore blocking", "[dns][e2e]") {
  // 1. Start mock upstream UDP responder on 127.0.0.1:0.
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  const auto upstream_fd_res = create_udp_socket(*lo_zero, false);
  REQUIRE(upstream_fd_res.has_value());
  const int upstream_fd = *upstream_fd_res;

  const auto upstream_addr_res = get_bound_addr(upstream_fd);
  REQUIRE(upstream_addr_res.has_value());
  const SocketAddr upstream_addr = *upstream_addr_res;

  std::atomic<bool> upstream_stop{false};
  std::atomic<int> upstream_hits{0};
  std::thread upstream_thread([&] {
    std::array<std::byte, 4096> buf{};
    while (!upstream_stop.load(std::memory_order_relaxed)) {
      pollfd pfd{};
      pfd.fd = upstream_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 20) <= 0) {
        continue;
      }
      SocketAddr client{};
      client.len = sizeof(client.storage);
      const ssize_t n = ::recvfrom(upstream_fd, buf.data(), buf.size(), 0, client.raw(), &client.len);
      if (n <= 0) {
        continue;
      }
      DnsQuestion q{};
      if (!parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
        continue;
      }
      upstream_hits.fetch_add(1, std::memory_order_relaxed);
      const auto reply = NXDROP_TU::make_a_response(q.id, q.qname(), 120, {198, 51, 100, 42}, true, q.has_edns);
      (void)::sendto(upstream_fd, reply.data(), reply.size(), 0, client.raw(), client.len);
    }
  });

  // 2. Configure RuleStore blocking ads.example.com.
  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||ads.example.com^\n", 0);
  rule_store.publish(compiler.build(1));

  // 3. Create ForwardingResolver and DnsServer on 127.0.0.1:0.
  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {upstream_addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = true,
          .block_mode = BlockMode::NullIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = true},
      },
      *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();

  std::thread server_thread([&] { server->run(); });

  // (a) Cache miss forwards to upstream and preserves AD=1 + 198.51.100.42.
  const auto q1 = NXDROP_TU::make_query(0xA001, "allowed.example.com", kDnsTypeA, true, true);
  const auto r1 = NXDROP_TU::udp_exchange(server_addr, q1);
  DnsHeader h1{};
  REQUIRE(parse_dns_header(r1, h1).has_value());
  REQUIRE(h1.id == 0xA001);
  REQUIRE((h1.flags & kDnsFlagQr) != 0);
  REQUIRE((h1.flags & kDnsFlagAd) != 0);
  REQUIRE(h1.ancount == 1);
  REQUIRE(upstream_hits.load() == 1);

  // Wait > 1s so cached TTL decrements visibly.
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));

  // (b) Second query hits cache with zero extra upstream hits and decremented TTL.
  const auto q2 = NXDROP_TU::make_query(0xA002, "allowed.example.com", kDnsTypeA, true, true);
  const auto r2 = NXDROP_TU::udp_exchange(server_addr, q2);
  DnsHeader h2{};
  REQUIRE(parse_dns_header(r2, h2).has_value());
  REQUIRE(h2.id == 0xA002);
  REQUIRE((h2.flags & kDnsFlagAd) != 0);
  REQUIRE(h2.ancount == 1);
  REQUIRE(upstream_hits.load() == 1);
  const auto r2_ttl = extract_min_ttl(r2);
  REQUIRE(r2_ttl.has_value());
  REQUIRE(*r2_ttl < 120);
  REQUIRE(*r2_ttl >= 115);

  // (c) Blocked query returns NULL IP 0.0.0.0 with AD=0 and zero extra upstream hits.
  const auto q3 = NXDROP_TU::make_query(0xB003, "ads.example.com", kDnsTypeA, true, true);
  const auto r3 = NXDROP_TU::udp_exchange(server_addr, q3);
  DnsHeader h3{};
  REQUIRE(parse_dns_header(r3, h3).has_value());
  REQUIRE(h3.id == 0xB003);
  REQUIRE((h3.flags & kDnsFlagQr) != 0);
  REQUIRE((h3.flags & kDnsFlagAd) == 0);
  REQUIRE((h3.flags & kDnsRcodeMask) == kDnsRcodeNoError);
  REQUIRE(h3.ancount == 1);
  REQUIRE(upstream_hits.load() == 1);
  REQUIRE(r3.size() >= 4);
  for (std::size_t i = r3.size() - 4; i < r3.size(); ++i) {
    REQUIRE(r3[i] == std::byte{0});
  }

  server->stop();
  server_thread.join();
  upstream_stop.store(true, std::memory_order_relaxed);
  upstream_thread.join();
  ::close(upstream_fd);
}

TEST_CASE("build_rewrite_response synthesizes A, AAAA, CNAME, TXT, NXDOMAIN, and NODATA with AD=0", "[dns][rewrite]") {
  std::array<std::byte, 512> out{};

  SECTION("A rewrite") {
    const auto qwire = NXDROP_TU::make_query(0x1001, "api.example.com", kDnsTypeA);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "10.20.30.40"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.id == 0x1001);
    REQUIRE((hdr.flags & kDnsFlagQr) != 0);
    REQUIRE((hdr.flags & kDnsFlagRa) != 0);
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
    REQUIRE(hdr.ancount == 1);
    REQUIRE(*built == q.question_end_offset + 16U);
    REQUIRE(resp[*built - 4] == std::byte{10});
    REQUIRE(resp[*built - 3] == std::byte{20});
    REQUIRE(resp[*built - 2] == std::byte{30});
    REQUIRE(resp[*built - 1] == std::byte{40});
  }

  SECTION("AAAA rewrite") {
    const auto qwire = NXDROP_TU::make_query(0x1002, "v6.example.com", kDnsTypeAaaa);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeAaaa, .value = "2001:db8::1"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE(hdr.ancount == 1);
    REQUIRE(*built == q.question_end_offset + 28U);
    REQUIRE(resp[*built - 16] == std::byte{0x20});
    REQUIRE(resp[*built - 15] == std::byte{0x01});
    REQUIRE(resp[*built - 14] == std::byte{0x0d});
    REQUIRE(resp[*built - 13] == std::byte{0xb8});
    REQUIRE(resp[*built - 1] == std::byte{0x01});
  }

  SECTION("CNAME rewrite answers A query with CNAME RR") {
    const auto qwire = NXDROP_TU::make_query(0x1003, "alias.example.com", kDnsTypeA);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeCname, .value = "safe.target.test"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE(hdr.ancount == 1);

    std::vector<std::string> targets;
    REQUIRE(extract_cname_targets(resp, targets).has_value());
    REQUIRE(targets.size() == 1);
    REQUIRE(targets[0] == "safe.target.test");
  }

  SECTION("TXT rewrite") {
    const auto qwire = NXDROP_TU::make_query(0x1004, "txt.example.com", kDnsTypeTxt);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeTxt, .value = "hello-nxdrop"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE(hdr.ancount == 1);
    const std::size_t rdata_off = q.question_end_offset + 12U;
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off]) == 12U);
    const std::string txt(reinterpret_cast<const char *>(resp.data() + rdata_off + 1), 12U);
    REQUIRE(txt == "hello-nxdrop");
  }

  SECTION("NXDOMAIN rewrite emits 0 answers") {
    const auto qwire = NXDROP_TU::make_query(0x1005, "nx.example.com", kDnsTypeA);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNxDomain, .rrtype = 0, .value = {}};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *built), hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNxDomain);
    REQUIRE(hdr.ancount == 0);
  }

  SECTION("Mismatched qtype returns NODATA") {
    const auto qwire = NXDROP_TU::make_query(0x1006, "api.example.com", kDnsTypeAaaa);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "10.20.30.40"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *built), hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
    REQUIRE(hdr.ancount == 0);
  }
}

TEST_CASE("End-to-end UDP DnsServer serves $dnsrewrite rules for A, AAAA, CNAME, TXT, and NXDOMAIN",
          "[dns][rewrite][e2e]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());
  const auto dummy_upstream = SocketAddr::from_ipv4("127.0.0.1", 1);
  REQUIRE(dummy_upstream.has_value());

  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||rw-a.test^$dnsrewrite=NOERROR;A;192.0.2.77\n"
                    "||rw-aaaa.test^$dnsrewrite=NOERROR;AAAA;2001:db8::99\n"
                    "||rw-cname.test^$dnsrewrite=NOERROR;CNAME;canon.safe.test\n"
                    "||rw-txt.test^$dnsrewrite=NOERROR;TXT;v=nxdrop1\n"
                    "||rw-nx.test^$dnsrewrite=NXDOMAIN\n",
                    0);
  rule_store.publish(compiler.build(1));

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {*dummy_upstream},
      .upstream_timeout_ms = 200,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .block_mode = BlockMode::NullIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
      },
      *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();

  std::thread server_thread([&] { server->run(); });

  // A
  {
    const auto resp = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x2001, "rw-a.test", kDnsTypeA));
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE(hdr.ancount == 1);
    REQUIRE(resp.size() >= 4);
    REQUIRE(resp[resp.size() - 4] == std::byte{192});
    REQUIRE(resp[resp.size() - 3] == std::byte{0});
    REQUIRE(resp[resp.size() - 2] == std::byte{2});
    REQUIRE(resp[resp.size() - 1] == std::byte{77});
  }

  // AAAA
  {
    const auto resp = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x2002, "rw-aaaa.test", kDnsTypeAaaa));
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE(hdr.ancount == 1);
    REQUIRE(resp.size() >= 16);
    REQUIRE(resp[resp.size() - 16] == std::byte{0x20});
    REQUIRE(resp[resp.size() - 15] == std::byte{0x01});
    REQUIRE(resp[resp.size() - 1] == std::byte{0x99});
  }

  // CNAME
  {
    const auto resp = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x2003, "rw-cname.test", kDnsTypeA));
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE(hdr.ancount == 1);
    std::vector<std::string> targets;
    REQUIRE(extract_cname_targets(resp, targets).has_value());
    REQUIRE(targets == std::vector<std::string>{"canon.safe.test"});
  }

  // TXT
  {
    const auto resp = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x2004, "rw-txt.test", kDnsTypeTxt));
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE(hdr.ancount == 1);
    REQUIRE(resp.size() >= 10);
    REQUIRE(std::to_integer<std::uint8_t>(resp[resp.size() - 10]) == 9U);
    const std::string txt(reinterpret_cast<const char *>(resp.data() + resp.size() - 9), 9U);
    REQUIRE(txt == "v=nxdrop1");
  }

  // NXDOMAIN
  {
    const auto resp = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x2005, "rw-nx.test", kDnsTypeA));
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE((hdr.flags & kDnsFlagAd) == 0);
    REQUIRE((hdr.flags & kDnsRcodeMask) == kDnsRcodeNxDomain);
    REQUIRE(hdr.ancount == 0);
  }

  server->stop();
  server_thread.join();
}

TEST_CASE("build_rewrite_response synthesizes PTR, MX, HTTPS, SVCB, and multi-record A answers", "[dns][rewrite]") {
  std::array<std::byte, 1024> out{};

  SECTION("PTR rewrite") {
    const auto qwire = NXDROP_TU::make_query(0x3001, "1.2.0.192.in-addr.arpa", kDnsTypePtr);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypePtr, .value = "host.example.test"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.ancount == 1);
    const std::size_t rr_off = q.question_end_offset;
    REQUIRE(std::to_integer<std::uint8_t>(resp[rr_off + 2]) == 0);
    REQUIRE(std::to_integer<std::uint8_t>(resp[rr_off + 3]) == kDnsTypePtr);
    // RDATA begins with label "host" (length 4)
    REQUIRE(std::to_integer<std::uint8_t>(resp[rr_off + 12]) == 4U);
  }

  SECTION("MX rewrite") {
    const auto qwire = NXDROP_TU::make_query(0x3002, "example.test", kDnsTypeMx);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeMx, .value = "10 mail.example.test"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.ancount == 1);
    const std::size_t rdata_off = q.question_end_offset + 12U;
    // Preference = 10 big-endian
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off]) == 0);
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off + 1]) == 10);
    // Target starts with label "mail" (length 4)
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off + 2]) == 4U);
  }

  SECTION("HTTPS rewrite with params") {
    const auto qwire = NXDROP_TU::make_query(0x3003, "svc.example.test", kDnsTypeHttps);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{
        .rcode = kDnsRcodeNoError, .rrtype = kDnsTypeHttps, .value = "1 . port=8443 alpn=h2,h3 ipv4hint=192.0.2.1"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.ancount == 1);
    const std::size_t rdata_off = q.question_end_offset + 12U;
    // SvcPriority = 1, TargetName = "." (0x00)
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off]) == 0);
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off + 1]) == 1);
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off + 2]) == 0);
    // First sorted SvcParam key must be alpn (1), even though port appeared first in text
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off + 3]) == 0);
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off + 4]) == 1);
  }

  SECTION("SVCB alias mode rewrite") {
    const auto qwire = NXDROP_TU::make_query(0x3004, "alias.example.test", kDnsTypeSvcb);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const DnsRewriteSpec spec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeSvcb, .value = "0 target.example.test"};
    const auto built = build_rewrite_response(qwire, q, spec, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.ancount == 1);
    const std::size_t rdata_off = q.question_end_offset + 12U;
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off]) == 0);
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off + 1]) == 0);
    REQUIRE(std::to_integer<std::uint8_t>(resp[rdata_off + 2]) == 6U); // "target"
  }

  SECTION("Multi-record A rewrite merges both specs into one response") {
    const auto qwire = NXDROP_TU::make_query(0x3005, "nas.lan", kDnsTypeA);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());

    const std::array<DnsRewriteSpec, 2> specs = {
        DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "192.168.1.50"},
        DnsRewriteSpec{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeA, .value = "192.168.1.51"},
    };
    const auto built = build_rewrite_response(qwire, q, specs, out);
    REQUIRE(built.has_value());
    const auto resp = std::span<const std::byte>(out.data(), *built);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.ancount == 2);

    std::vector<std::string> ips;
    REQUIRE(extract_answer_ips(resp, ips).has_value());
    REQUIRE(ips == std::vector<std::string>{"192.168.1.50", "192.168.1.51"});
  }
}

TEST_CASE("extract_answer_ips extracts A and AAAA addresses and rejects truncated packets", "[dns][ip]") {
  std::array<std::byte, 512> out{};

  const auto qwire_v6 = NXDROP_TU::make_query(0x3101, "v6.test", kDnsTypeAaaa);
  DnsQuestion q6{};
  REQUIRE(parse_dns_query(qwire_v6, q6).has_value());
  const DnsRewriteSpec spec6{.rcode = kDnsRcodeNoError, .rrtype = kDnsTypeAaaa, .value = "2001:db8::42"};
  const auto built6 = build_rewrite_response(qwire_v6, q6, spec6, out);
  REQUIRE(built6.has_value());

  std::vector<std::string> ips;
  REQUIRE(extract_answer_ips(std::span<const std::byte>(out.data(), *built6), ips).has_value());
  REQUIRE(ips == std::vector<std::string>{"2001:db8::42"});

  // Truncated packet must return error.
  std::vector<std::string> bad_ips;
  REQUIRE_FALSE(extract_answer_ips(std::span<const std::byte>(out.data(), *built6 - 4U), bad_ips).has_value());
}

TEST_CASE("End-to-end UDP DnsServer blocks answer IPs on miss and cache hit and serves multi-rewrite answers",
          "[dns][ip-block][rewrite][e2e]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());
  auto upstream_fd_res = create_udp_socket(*lo_zero, false);
  REQUIRE(upstream_fd_res.has_value());
  const int upstream_fd = *upstream_fd_res;
  const auto upstream_addr_res = get_bound_addr(upstream_fd);
  REQUIRE(upstream_addr_res.has_value());
  const SocketAddr upstream_addr = *upstream_addr_res;

  std::atomic<bool> upstream_stop{false};
  std::thread upstream_thread([&] {
    std::array<std::byte, 4096> buf{};
    while (!upstream_stop.load(std::memory_order_relaxed)) {
      pollfd pfd{};
      pfd.fd = upstream_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 20) <= 0) {
        continue;
      }
      SocketAddr client{};
      client.len = sizeof(client.storage);
      const ssize_t n = ::recvfrom(upstream_fd, buf.data(), buf.size(), 0, client.raw(), &client.len);
      if (n <= 0) {
        continue;
      }
      DnsQuestion q{};
      if (!parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
        continue;
      }
      const std::array<std::uint8_t, 4> ip = (q.qname() == "evil-ip.example.test")
                                                 ? std::array<std::uint8_t, 4>{203, 0, 113, 66}
                                                 : std::array<std::uint8_t, 4>{198, 51, 100, 7};
      const auto reply = NXDROP_TU::make_a_response(q.id, q.qname(), 120, ip, false, q.has_edns);
      (void)::sendto(upstream_fd, reply.data(), reply.size(), 0, client.raw(), client.len);
    }
  });

  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||203.0.113.66^\n"
                    "||198.51.100.7^\n"
                    "@@||198.51.100.7^\n"
                    "192.168.1.50 nas.lan\n"
                    "192.168.1.51 nas.lan\n",
                    0);
  rule_store.publish(compiler.build(1));

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {upstream_addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .block_mode = BlockMode::NullIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
      },
      *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();

  std::thread server_thread([&] { server->run(); });

  // 1. Upstream response resolving to blocked IP 203.0.113.66 is blocked with 0.0.0.0 on miss.
  {
    const auto resp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x4001, "evil-ip.example.test", kDnsTypeA));
    std::vector<std::string> ips;
    REQUIRE(extract_answer_ips(resp, ips).has_value());
    REQUIRE(ips == std::vector<std::string>{"0.0.0.0"});
  }

  // 2. Second query for evil-ip.example.test hits cache and is still blocked by answer-IP rule.
  {
    const auto resp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x4002, "evil-ip.example.test", kDnsTypeA));
    std::vector<std::string> ips;
    REQUIRE(extract_answer_ips(resp, ips).has_value());
    REQUIRE(ips == std::vector<std::string>{"0.0.0.0"});
  }

  // 3. Response resolving to exempted IP 198.51.100.7 is allowed.
  {
    const auto resp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x4003, "good-ip.example.test", kDnsTypeA));
    std::vector<std::string> ips;
    REQUIRE(extract_answer_ips(resp, ips).has_value());
    REQUIRE(ips == std::vector<std::string>{"198.51.100.7"});
  }

  // 4. Multi-record hosts IP rewrite returns both A records in a single DNS answer.
  {
    const auto resp = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x4004, "nas.lan", kDnsTypeA));
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    REQUIRE(hdr.ancount == 2);
    std::vector<std::string> ips;
    REQUIRE(extract_answer_ips(resp, ips).has_value());
    REQUIRE(ips == std::vector<std::string>{"192.168.1.50", "192.168.1.51"});
  }

  server->stop();
  server_thread.join();
  upstream_stop.store(true, std::memory_order_relaxed);
  upstream_thread.join();
  ::close(upstream_fd);
}

TEST_CASE("DnsCache clamps min_ttl_secs, deduplicates optimistic refreshes, and clears cleanly",
          "[dns][cache][optimistic]") {
  DnsCache cache(DnsCacheConfig{
      .shard_count = 4,
      .max_entries_per_shard = 16,
      .stale_grace_secs = 10,
      .stale_reply_ttl_secs = 5,
      .min_ttl_secs = 60,
      .max_ttl_secs = 300,
      .optimistic = true,
      .optimistic_max_age_secs = 3600,
  });

  const auto t0 = DnsCache::Clock::now();
  std::array<std::byte, 512> out{};

  // 1. min_ttl_secs clamping (10s -> 60s) and max_ttl_secs clamping (600s -> 300s).
  const DnsCacheKeyView key_min{.qname = "min.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .dnssec_ok = false};
  const auto resp_short = NXDROP_TU::make_a_response(0x1001, "min.example", 10, {10, 0, 0, 1}, false, false);
  cache.insert(key_min, resp_short, 10, t0);

  auto hit_min = cache.lookup(key_min, t0 + std::chrono::seconds(15), out, 0x2001);
  REQUIRE(hit_min.has_value());
  REQUIRE(hit_min->status == CacheLookupStatus::Hit);
  REQUIRE(hit_min->remaining_ttl == 45);
  REQUIRE_FALSE(hit_min->needs_refresh);
  const auto wire_ttl = extract_min_ttl(std::span<const std::byte>(out.data(), hit_min->bytes_written));
  REQUIRE(wire_ttl.has_value());
  REQUIRE(*wire_ttl == 45);

  // Near-expiry optimistic prefetch (<= 10% of original_ttl=60 -> remaining <= 6s).
  auto prefetch1 = cache.lookup(key_min, t0 + std::chrono::seconds(55), out, 0x2002);
  REQUIRE(prefetch1.has_value());
  REQUIRE(prefetch1->status == CacheLookupStatus::Hit);
  REQUIRE(prefetch1->remaining_ttl == 5);
  REQUIRE(prefetch1->needs_refresh);

  // Deduplicated on subsequent hit within refresh window.
  auto prefetch2 = cache.lookup(key_min, t0 + std::chrono::seconds(56), out, 0x2003);
  REQUIRE(prefetch2.has_value());
  REQUIRE(prefetch2->status == CacheLookupStatus::Hit);
  REQUIRE_FALSE(prefetch2->needs_refresh);

  // 2. Optimistic stale hit beyond stale_grace_secs (10s) up to optimistic_max_age_secs (3600s).
  const DnsCacheKeyView key_opt{.qname = "opt.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .dnssec_ok = false};
  const auto resp_opt = NXDROP_TU::make_a_response(0x3001, "opt.example", 100, {10, 0, 0, 2}, false, false);
  cache.insert(key_opt, resp_opt, 100, t0);

  auto stale1 = cache.lookup(key_opt, t0 + std::chrono::seconds(500), out, 0x3002);
  REQUIRE(stale1.has_value());
  REQUIRE(stale1->status == CacheLookupStatus::StaleHit);
  REQUIRE(stale1->remaining_ttl == 5);
  REQUIRE(stale1->needs_refresh);

  // Deduplicated immediately after.
  auto stale2 = cache.lookup(key_opt, t0 + std::chrono::seconds(501), out, 0x3003);
  REQUIRE(stale2.has_value());
  REQUIRE(stale2->status == CacheLookupStatus::StaleHit);
  REQUIRE_FALSE(stale2->needs_refresh);

  // Allowed again after refresh cooldown window (5s).
  auto stale3 = cache.lookup(key_opt, t0 + std::chrono::seconds(506), out, 0x3004);
  REQUIRE(stale3.has_value());
  REQUIRE(stale3->status == CacheLookupStatus::StaleHit);
  REQUIRE(stale3->needs_refresh);

  // Expired beyond optimistic_max_age_secs (100 + 3600 = 3700s).
  auto expired = cache.lookup(key_opt, t0 + std::chrono::seconds(3701), out, 0x3005);
  REQUIRE(expired.has_value());
  REQUIRE(expired->status == CacheLookupStatus::Miss);

  // 3. clear() empties all shards.
  const DnsCacheKeyView key_c1{.qname = "c1.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .dnssec_ok = false};
  const DnsCacheKeyView key_c2{.qname = "c2.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .dnssec_ok = false};
  cache.insert(key_c1, resp_opt, 100, t0);
  cache.insert(key_c2, resp_opt, 100, t0);
  REQUIRE(cache.size() >= 2);
  cache.clear();
  REQUIRE(cache.size() == 0);
  REQUIRE(cache.lookup(key_c1, t0, out, 0x4001)->status == CacheLookupStatus::Miss);
  REQUIRE(cache.lookup(key_c2, t0, out, 0x4002)->status == CacheLookupStatus::Miss);
}

TEST_CASE("End-to-end DnsServer optimistic background refresh serves stale instantly and refreshes cache",
          "[dns][e2e][optimistic]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  const auto upstream_fd_res = create_udp_socket(*lo_zero, false);
  REQUIRE(upstream_fd_res.has_value());
  const int upstream_fd = *upstream_fd_res;

  const auto upstream_addr_res = get_bound_addr(upstream_fd);
  REQUIRE(upstream_addr_res.has_value());
  const SocketAddr upstream_addr = *upstream_addr_res;

  std::atomic<bool> upstream_stop{false};
  std::atomic<int> upstream_hits{0};
  std::thread upstream_thread([&] {
    std::array<std::byte, 4096> buf{};
    while (!upstream_stop.load(std::memory_order_relaxed)) {
      pollfd pfd{};
      pfd.fd = upstream_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 20) <= 0) {
        continue;
      }
      SocketAddr client{};
      client.len = sizeof(client.storage);
      const ssize_t n = ::recvfrom(upstream_fd, buf.data(), buf.size(), 0, client.raw(), &client.len);
      if (n <= 0) {
        continue;
      }
      DnsQuestion q{};
      if (!parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
        continue;
      }
      const int hit = upstream_hits.fetch_add(1, std::memory_order_relaxed) + 1;
      const std::uint32_t ttl = (hit == 1) ? 1U : 120U;
      const std::array<std::uint8_t, 4> ip =
          (hit == 1) ? std::array<std::uint8_t, 4>{198, 51, 100, 1} : std::array<std::uint8_t, 4>{198, 51, 100, 2};
      const auto reply = NXDROP_TU::make_a_response(q.id, q.qname(), ttl, ip, false, q.has_edns);
      (void)::sendto(upstream_fd, reply.data(), reply.size(), 0, client.raw(), client.len);
    }
  });

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {upstream_addr},
      .upstream_timeout_ms = 1000,
      .cache_config =
          DnsCacheConfig{
              .stale_grace_secs = 0,
              .stale_reply_ttl_secs = 5,
              .optimistic = true,
              .optimistic_max_age_secs = 3600,
          },
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .block_mode = BlockMode::NullIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
      },
      *resolver_res, nullptr);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();

  std::thread server_thread([&] { server->run(); });

  // 1. Cold cache miss -> 198.51.100.1 with TTL=1s.
  const auto r1 = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x5001, "opt-e2e.example", kDnsTypeA));
  REQUIRE(r1.size() >= 4);
  REQUIRE(r1[r1.size() - 1] == std::byte{1});
  REQUIRE(upstream_hits.load() == 1);

  // Wait for 1s TTL to expire (stale_grace_secs=0, so only optimistic keeps it servable).
  std::this_thread::sleep_for(std::chrono::milliseconds(1150));

  // 2. Client gets instant stale reply (198.51.100.1, TTL=5s) and triggers async background refresh.
  const auto r2 = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x5002, "opt-e2e.example", kDnsTypeA));
  REQUIRE(r2.size() >= 4);
  REQUIRE(r2[r2.size() - 1] == std::byte{1});
  const auto r2_ttl = extract_min_ttl(r2);
  REQUIRE(r2_ttl.has_value());
  REQUIRE(*r2_ttl == 5);

  // Wait for background refresh to complete against upstream.
  for (int i = 0; i < 100 && upstream_hits.load() < 2; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  REQUIRE(upstream_hits.load() == 2);

  // Small pause so ForwardingResolver::resolve finishes inserting into cache after upstream sends reply.
  bool saw_refreshed = false;
  for (int i = 0; i < 50; ++i) {
    const auto r3 = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x5003, "opt-e2e.example", kDnsTypeA));
    REQUIRE(r3.size() >= 4);
    if (r3[r3.size() - 1] == std::byte{2}) {
      const auto r3_ttl = extract_min_ttl(r3);
      REQUIRE(r3_ttl.has_value());
      REQUIRE(*r3_ttl >= 100);
      saw_refreshed = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  REQUIRE(saw_refreshed);
  REQUIRE(upstream_hits.load() == 2);

  server->stop();
  server_thread.join();
  upstream_stop.store(true, std::memory_order_relaxed);
  upstream_thread.join();
  ::close(upstream_fd);
}

TEST_CASE("DnsServer CustomIp block mode and custom TTL over UDP", "[dns][server]") {
  const auto lo_zero = SocketAddr::parse("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||custom-block.example^\n", 0);
  rule_store.publish(compiler.build(1));

  ResolverBackend dummy_resolver{};
  dummy_resolver.resolve = [](void *, DnsQueryView q) -> Task<Result<DnsResponse>> {
    DnsQuestion parsed{};
    if (!parse_dns_query(q.wire, parsed)) {
      co_return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "bad query"});
    }
    co_return DnsResponse{
        .wire = NXDROP_TU::make_a_response(parsed.id, parsed.qname(), 60, {203, 0, 113, 5}, false, false),
        .from_cache = false,
        .stale_hit = false,
        .needs_refresh = false,
    };
  };

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .block_mode = BlockMode::CustomIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
          .block_ipv4 = "192.0.2.77",
          .block_ipv6 = "2001:db8::77",
          .blocked_response_ttl = 321,
      },
      dummy_resolver, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();

  std::thread server_thread([&] { server->run(); });

  const auto a_resp =
      NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6101, "custom-block.example", kDnsTypeA));
  REQUIRE(!a_resp.empty());
  DnsHeader a_hdr{};
  REQUIRE(parse_dns_header(a_resp, a_hdr).has_value());
  REQUIRE((a_hdr.flags & kDnsFlagAd) == 0);
  REQUIRE((a_hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
  REQUIRE(a_hdr.ancount == 1);
  const auto a_ttl = extract_min_ttl(a_resp);
  REQUIRE(a_ttl.has_value());
  REQUIRE(*a_ttl == 321);
  std::vector<std::string> a_ips;
  REQUIRE(extract_answer_ips(a_resp, a_ips).has_value());
  REQUIRE(a_ips == std::vector<std::string>{"192.0.2.77"});

  const auto aaaa_resp =
      NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6102, "custom-block.example", kDnsTypeAaaa));
  REQUIRE(!aaaa_resp.empty());
  DnsHeader aaaa_hdr{};
  REQUIRE(parse_dns_header(aaaa_resp, aaaa_hdr).has_value());
  REQUIRE((aaaa_hdr.flags & kDnsFlagAd) == 0);
  REQUIRE((aaaa_hdr.flags & kDnsRcodeMask) == kDnsRcodeNoError);
  REQUIRE(aaaa_hdr.ancount == 1);
  const auto aaaa_ttl = extract_min_ttl(aaaa_resp);
  REQUIRE(aaaa_ttl.has_value());
  REQUIRE(*aaaa_ttl == 321);
  std::vector<std::string> aaaa_ips;
  REQUIRE(extract_answer_ips(aaaa_resp, aaaa_ips).has_value());
  REQUIRE(aaaa_ips == std::vector<std::string>{"2001:db8::77"});

  server->stop();
  server_thread.join();
}

TEST_CASE("DnsServer per-client ratelimit_qps refuses excess queries while isolating other clients", "[dns][server]") {
  const auto lo_zero = SocketAddr::parse("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  ResolverBackend ok_resolver{};
  ok_resolver.resolve = [](void *, DnsQueryView q) -> Task<Result<DnsResponse>> {
    DnsQuestion parsed{};
    if (!parse_dns_query(q.wire, parsed)) {
      co_return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "bad query"});
    }
    co_return DnsResponse{
        .wire = NXDROP_TU::make_a_response(parsed.id, parsed.qname(), 60, {203, 0, 113, 9}, false, false),
        .from_cache = false,
        .stale_hit = false,
        .needs_refresh = false,
    };
  };

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .block_mode = BlockMode::NullIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
          .ratelimit_qps = 2,
      },
      ok_resolver, nullptr);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);

  const auto client_a = SocketAddr::parse("192.0.2.10", 50001);
  const auto client_b = SocketAddr::parse("192.0.2.20", 50002);
  REQUIRE(client_a.has_value());
  REQUIRE(client_b.has_value());

  const auto query_rcode = [&](const SocketAddr &peer, std::uint16_t id) -> std::uint16_t {
    const auto qwire = NXDROP_TU::make_query(id, "ok.example", kDnsTypeA);
    std::array<std::byte, 512> resp_buf{};
    const auto res = server->process_query(qwire, peer, resp_buf);
    REQUIRE(res.has_value());
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(resp_buf.data(), *res), hdr).has_value());
    if ((hdr.flags & kDnsRcodeMask) == kDnsRcodeRefused) {
      REQUIRE((hdr.flags & kDnsFlagAd) == 0);
      REQUIRE(hdr.ancount == 0);
    }
    return static_cast<std::uint16_t>(hdr.flags & kDnsRcodeMask);
  };

  // Client A uses up its burst of 2, then 3rd query is REFUSED.
  REQUIRE(query_rcode(*client_a, 0x7001) == kDnsRcodeNoError);
  REQUIRE(query_rcode(*client_a, 0x7002) == kDnsRcodeNoError);
  REQUIRE(query_rcode(*client_a, 0x7003) == kDnsRcodeRefused);

  // Client B has its own bucket and is unaffected.
  REQUIRE(query_rcode(*client_b, 0x7004) == kDnsRcodeNoError);
  REQUIRE(query_rcode(*client_b, 0x7005) == kDnsRcodeNoError);
  REQUIRE(query_rcode(*client_b, 0x7006) == kDnsRcodeRefused);
}

TEST_CASE("DnsServer enforces allowed_clients, disallowed_clients, and disallowed_domains", "[dns][server]") {
  const auto lo_zero = SocketAddr::parse("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  ResolverBackend ok_resolver{};
  ok_resolver.resolve = [](void *, DnsQueryView q) -> Task<Result<DnsResponse>> {
    DnsQuestion parsed{};
    if (!parse_dns_query(q.wire, parsed)) {
      co_return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "bad query"});
    }
    co_return DnsResponse{
        .wire = NXDROP_TU::make_a_response(parsed.id, parsed.qname(), 60, {203, 0, 113, 10}, false, false),
        .from_cache = false,
        .stale_hit = false,
        .needs_refresh = false,
    };
  };

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .block_mode = BlockMode::NullIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
          .allowed_clients = {"10.0.0.0/24", "127.0.0.1"},
          .disallowed_clients = {"10.0.0.99"},
          .disallowed_domains = {"Secret.Internal."},
      },
      ok_resolver, nullptr);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);

  const auto check_query = [&](std::string_view peer_ip, std::string_view qname, std::uint16_t expected_rcode) {
    const auto peer = SocketAddr::parse(peer_ip, 51234);
    REQUIRE(peer.has_value());
    const auto qwire = NXDROP_TU::make_query(0x7100, qname, kDnsTypeA);
    std::array<std::byte, 512> resp_buf{};
    const auto res = server->process_query(qwire, *peer, resp_buf);
    REQUIRE(res.has_value());
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(resp_buf.data(), *res), hdr).has_value());
    REQUIRE((hdr.flags & kDnsRcodeMask) == expected_rcode);
    if (expected_rcode == kDnsRcodeRefused) {
      REQUIRE((hdr.flags & kDnsFlagAd) == 0);
      REQUIRE(hdr.ancount == 0);
    }
  };

  // Allowed subnet passes for normal domain.
  check_query("10.0.0.42", "ok.example", kDnsRcodeNoError);
  // Explicitly disallowed IP inside allowed subnet is refused.
  check_query("10.0.0.99", "ok.example", kDnsRcodeRefused);
  // IP outside allowed_clients is refused.
  check_query("192.0.2.5", "ok.example", kDnsRcodeRefused);
  // Disallowed domain (exact and subdomain) is refused even for allowed client.
  check_query("10.0.0.42", "secret.internal", kDnsRcodeRefused);
  check_query("10.0.0.42", "api.secret.internal", kDnsRcodeRefused);
  // Non-matching domain sharing suffix characters without dot boundary passes.
  check_query("10.0.0.42", "mysecret.internal", kDnsRcodeNoError);

  // Verify UDP path also refuses disallowed domains.
  const SocketAddr server_addr = server->bound_addr();
  std::thread server_thread([&] { server->run(); });
  const auto udp_refused =
      NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x7101, "sub.secret.internal", kDnsTypeA));
  REQUIRE(!udp_refused.empty());
  DnsHeader udp_hdr{};
  REQUIRE(parse_dns_header(udp_refused, udp_hdr).has_value());
  REQUIRE((udp_hdr.flags & kDnsRcodeMask) == kDnsRcodeRefused);
  REQUIRE((udp_hdr.flags & kDnsFlagAd) == 0);

  server->stop();
  server_thread.join();
}

TEST_CASE("End-to-end DnsServer respects ProtectionController timed, indefinite, and resumed states",
          "[dns][protection][e2e]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  // Mock upstream returning 203.0.113.42 for any A query.
  auto up_fd_res = create_udp_socket(*lo_zero, false);
  REQUIRE(up_fd_res.has_value());
  const int upstream_fd = *up_fd_res;
  auto up_addr_res = get_bound_addr(upstream_fd);
  REQUIRE(up_addr_res.has_value());
  const SocketAddr upstream_addr = *up_addr_res;

  std::atomic<bool> upstream_stop{false};
  std::thread upstream_thread([&] {
    std::array<std::byte, 4096> buf{};
    while (!upstream_stop.load(std::memory_order_relaxed)) {
      pollfd pfd{};
      pfd.fd = upstream_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 20) <= 0) {
        continue;
      }
      SocketAddr client{};
      client.len = sizeof(client.storage);
      const ssize_t n = ::recvfrom(upstream_fd, buf.data(), buf.size(), 0, client.raw(), &client.len);
      if (n <= 0) {
        continue;
      }
      DnsQuestion q{};
      if (!parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
        continue;
      }
      const auto reply = NXDROP_TU::make_a_response(q.id, q.qname(), 60, {203, 0, 113, 42}, false, q.has_edns);
      (void)::sendto(upstream_fd, reply.data(), reply.size(), 0, client.raw(), client.len);
    }
  });

  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||blocked.prot.test^\n||rw.prot.test^$dnsrewrite=NOERROR;A;192.0.2.9\n", 0);
  rule_store.publish(compiler.build(1));

  ProtectionController protection;

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {upstream_addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .block_mode = BlockMode::NxDomain,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
          .protection = &protection,
      },
      *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();

  std::thread server_thread([&] { server->run(); });

  const auto is_nxdomain = [](std::span<const std::byte> resp) {
    DnsHeader hdr{};
    return parse_dns_header(resp, hdr).has_value() && ((hdr.flags & kDnsRcodeMask) == kDnsRcodeNxDomain);
  };
  const auto ends_with_ip = [](std::span<const std::byte> resp, std::array<std::uint8_t, 4> ip) {
    return resp.size() >= 4 && resp[resp.size() - 4] == std::byte{ip[0]} && resp[resp.size() - 3] == std::byte{ip[1]} &&
           resp[resp.size() - 2] == std::byte{ip[2]} && resp[resp.size() - 1] == std::byte{ip[3]};
  };

  // 1. Active by default -> blocked.prot.test is NXDOMAIN, rw.prot.test is rewritten to 192.0.2.9.
  REQUIRE(protection.is_enabled());
  {
    const auto resp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6001, "blocked.prot.test", kDnsTypeA));
    CHECK(is_nxdomain(resp));
    const auto rw_resp = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6002, "rw.prot.test", kDnsTypeA));
    CHECK(ends_with_ip(rw_resp, {192, 0, 2, 9}));
  }

  // 2. Paused indefinitely (secs == 0) -> both UDP and process_query (TCP/encrypted path) forward to upstream.
  protection.pause_for_secs(0);
  CHECK_FALSE(protection.is_enabled());
  CHECK(protection.is_paused_indefinitely());
  CHECK(protection.remaining_pause_secs() == 0);
  {
    const auto resp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6003, "blocked.prot.test", kDnsTypeA));
    CHECK(ends_with_ip(resp, {203, 0, 113, 42}));

    const auto rw_resp = NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6004, "rw.prot.test", kDnsTypeA));
    CHECK(ends_with_ip(rw_resp, {203, 0, 113, 42}));

    std::array<std::byte, 4096> tcp_buf{};
    const auto qwire = NXDROP_TU::make_query(0x6005, "blocked.prot.test", kDnsTypeA);
    const auto tcp_len = server->process_query(qwire, *lo_zero, tcp_buf, true);
    REQUIRE(tcp_len.has_value());
    CHECK(ends_with_ip(std::span<const std::byte>(tcp_buf.data(), *tcp_len), {203, 0, 113, 42}));
  }

  // 3. Resumed -> blocked again immediately.
  protection.set_enabled();
  CHECK(protection.is_enabled());
  {
    const auto resp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6006, "blocked.prot.test", kDnsTypeA));
    CHECK(is_nxdomain(resp));
  }

  // 4. Timed pause (1s) -> forwarded while active, then blocked again once expired.
  protection.pause_for_secs(1);
  CHECK_FALSE(protection.is_enabled());
  CHECK_FALSE(protection.is_paused_indefinitely());
  CHECK(protection.remaining_pause_secs() >= 1);
  {
    const auto resp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6007, "blocked.prot.test", kDnsTypeA));
    CHECK(ends_with_ip(resp, {203, 0, 113, 42}));
  }

  // Force expiry slightly in the past to avoid flaky timing while still testing wall-clock expiry check.
  protection.paused_until_ms.store(ProtectionController::now_epoch_ms() - 50, std::memory_order_release);
  CHECK(protection.is_enabled());
  CHECK(protection.remaining_pause_secs() == 0);
  {
    const auto resp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x6008, "blocked.prot.test", kDnsTypeA));
    CHECK(is_nxdomain(resp));
  }

  server->stop();
  server_thread.join();
  upstream_stop.store(true, std::memory_order_relaxed);
  upstream_thread.join();
  ::close(upstream_fd);
}

TEST_CASE("End-to-end DnsServer bypasses blocking/rewriting/CNAME-blocking when client filtering_enabled=false",
          "[dns][clients][e2e]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  // Mock upstream returns 203.0.113.55 for normal/blocked domains, and a CNAME to cloaked.bad.test for alias.test.
  auto up_fd_res = create_udp_socket(*lo_zero, false);
  REQUIRE(up_fd_res.has_value());
  const int upstream_fd = *up_fd_res;
  auto up_addr_res = get_bound_addr(upstream_fd);
  REQUIRE(up_addr_res.has_value());
  const SocketAddr upstream_addr = *up_addr_res;

  std::atomic<bool> upstream_stop{false};
  std::thread upstream_thread([&] {
    std::array<std::byte, 4096> buf{};
    while (!upstream_stop.load(std::memory_order_relaxed)) {
      pollfd pfd{};
      pfd.fd = upstream_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 20) <= 0) {
        continue;
      }
      SocketAddr client{};
      client.len = sizeof(client.storage);
      const ssize_t n = ::recvfrom(upstream_fd, buf.data(), buf.size(), 0, client.raw(), &client.len);
      if (n <= 0) {
        continue;
      }
      DnsQuestion q{};
      if (!parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
        continue;
      }
      std::vector<std::byte> reply;
      if (q.qname() == "alias.client.test") {
        NXDROP_TU::append_u16(reply, q.id);
        NXDROP_TU::append_u16(reply, static_cast<std::uint16_t>(static_cast<unsigned>(kDnsFlagQr) |
                                                                static_cast<unsigned>(kDnsFlagRd) |
                                                                static_cast<unsigned>(kDnsFlagRa)));
        NXDROP_TU::append_u16(reply, 1);
        NXDROP_TU::append_u16(reply, 1);
        NXDROP_TU::append_u16(reply, 0);
        NXDROP_TU::append_u16(reply, 0);
        NXDROP_TU::append_qname(reply, q.qname());
        NXDROP_TU::append_u16(reply, kDnsTypeA);
        NXDROP_TU::append_u16(reply, kDnsClassIn);
        NXDROP_TU::append_u16(reply, 0xC00CU);
        NXDROP_TU::append_u16(reply, kDnsTypeCname);
        NXDROP_TU::append_u16(reply, kDnsClassIn);
        NXDROP_TU::append_u32(reply, 60);
        std::vector<std::byte> target;
        NXDROP_TU::append_qname(target, "cloaked.bad.test");
        NXDROP_TU::append_u16(reply, static_cast<std::uint16_t>(target.size()));
        reply.insert(reply.end(), target.begin(), target.end());
      } else {
        reply = NXDROP_TU::make_a_response(q.id, q.qname(), 60, {203, 0, 113, 55}, false, q.has_edns);
      }
      (void)::sendto(upstream_fd, reply.data(), reply.size(), 0, client.raw(), client.len);
    }
  });

  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||blocked.client.test^\n"
                    "||cloaked.bad.test^\n"
                    "||rw.client.test^$dnsrewrite=NOERROR;A;192.0.2.88\n",
                    0);
  rule_store.publish(compiler.build(1));

  ClientRegistry clients;
  clients.add_client(ClientDefinition{
      .name = "bypass-box",
      .ips = {*IpAddr::parse("10.0.0.2")},
      .cidrs = {},
      .tags = {},
      .filtering_enabled = false,
  });
  clients.add_client(ClientDefinition{
      .name = "filtered-box",
      .ips = {*IpAddr::parse("10.0.0.3")},
      .cidrs = {},
      .tags = {},
      .filtering_enabled = true,
  });
  clients.add_client(ClientDefinition{
      .name = "bypass-but-denied",
      .ips = {*IpAddr::parse("10.0.0.4")},
      .cidrs = {},
      .tags = {},
      .filtering_enabled = false,
  });

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {upstream_addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .block_mode = BlockMode::NxDomain,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
          .disallowed_clients = {"10.0.0.4"},
      },
      *resolver_res, &rule_store, &clients);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);

  const auto bypass_peer = SocketAddr::from_ipv4("10.0.0.2", 50000);
  const auto filtered_peer = SocketAddr::from_ipv4("10.0.0.3", 50000);
  const auto denied_peer = SocketAddr::from_ipv4("10.0.0.4", 50000);
  REQUIRE(bypass_peer.has_value());
  REQUIRE(filtered_peer.has_value());
  REQUIRE(denied_peer.has_value());

  const auto rcode_of = [](std::span<const std::byte> resp) -> std::uint16_t {
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(resp, hdr).has_value());
    return static_cast<std::uint16_t>(hdr.flags & kDnsRcodeMask);
  };
  const auto ends_with_ip = [](std::span<const std::byte> resp, std::array<std::uint8_t, 4> ip) {
    return resp.size() >= 4 && resp[resp.size() - 4] == std::byte{ip[0]} && resp[resp.size() - 3] == std::byte{ip[1]} &&
           resp[resp.size() - 2] == std::byte{ip[2]} && resp[resp.size() - 1] == std::byte{ip[3]};
  };

  std::array<std::byte, 4096> buf{};

  // Filtered client is blocked (direct rule, rewrite, and CNAME cloaking).
  {
    const auto q_blk = NXDROP_TU::make_query(0x7001, "blocked.client.test", kDnsTypeA);
    const auto n_blk = server->process_query(q_blk, *filtered_peer, buf, true);
    REQUIRE(n_blk.has_value());
    CHECK(rcode_of(std::span<const std::byte>(buf.data(), *n_blk)) == kDnsRcodeNxDomain);

    const auto q_rw = NXDROP_TU::make_query(0x7002, "rw.client.test", kDnsTypeA);
    const auto n_rw = server->process_query(q_rw, *filtered_peer, buf, true);
    REQUIRE(n_rw.has_value());
    CHECK(ends_with_ip(std::span<const std::byte>(buf.data(), *n_rw), {192, 0, 2, 88}));

    const auto q_cname = NXDROP_TU::make_query(0x7003, "alias.client.test", kDnsTypeA);
    const auto n_cname = server->process_query(q_cname, *filtered_peer, buf, true);
    REQUIRE(n_cname.has_value());
    CHECK(rcode_of(std::span<const std::byte>(buf.data(), *n_cname)) == kDnsRcodeNxDomain);
  }

  // Bypass client skips direct rule blocking, rewriting, AND CNAME blocking (gets upstream response).
  {
    const auto q_blk = NXDROP_TU::make_query(0x7004, "blocked.client.test", kDnsTypeA);
    const auto n_blk = server->process_query(q_blk, *bypass_peer, buf, true);
    REQUIRE(n_blk.has_value());
    CHECK(rcode_of(std::span<const std::byte>(buf.data(), *n_blk)) == kDnsRcodeNoError);
    CHECK(ends_with_ip(std::span<const std::byte>(buf.data(), *n_blk), {203, 0, 113, 55}));

    const auto q_rw = NXDROP_TU::make_query(0x7005, "rw.client.test", kDnsTypeA);
    const auto n_rw = server->process_query(q_rw, *bypass_peer, buf, true);
    REQUIRE(n_rw.has_value());
    CHECK(ends_with_ip(std::span<const std::byte>(buf.data(), *n_rw), {203, 0, 113, 55}));

    const auto q_cname = NXDROP_TU::make_query(0x7006, "alias.client.test", kDnsTypeA);
    const auto n_cname = server->process_query(q_cname, *bypass_peer, buf, true);
    REQUIRE(n_cname.has_value());
    const auto cname_wire = std::span<const std::byte>(buf.data(), *n_cname);
    CHECK(rcode_of(cname_wire) == kDnsRcodeNoError);
    std::vector<std::string> targets;
    REQUIRE(extract_cname_targets(cname_wire, targets).has_value());
    REQUIRE(targets.size() == 1);
    CHECK(targets[0] == "cloaked.bad.test");
  }

  // ACL still refuses a disallowed client even when filtering_enabled=false.
  {
    const auto q_denied = NXDROP_TU::make_query(0x7007, "blocked.client.test", kDnsTypeA);
    const auto n_denied = server->process_query(q_denied, *denied_peer, buf, true);
    REQUIRE(n_denied.has_value());
    CHECK(rcode_of(std::span<const std::byte>(buf.data(), *n_denied)) == kDnsRcodeRefused);
  }

  upstream_stop.store(true, std::memory_order_relaxed);
  upstream_thread.join();
  ::close(upstream_fd);
}

TEST_CASE("RFC 7871 ECS subnet masking, public IP classification, and OPT RR codec", "[dns][ecs]") {
  const auto parse_bytes = [](std::string_view ip_str) {
    const auto ip = IpAddr::parse(ip_str);
    REQUIRE(ip.has_value());
    return *ip;
  };

  SECTION("is_public_routable_ip rejects private, loopback, CGNAT, link-local, multicast, and IPv6 local ranges") {
    const std::array<std::string_view, 13> non_public = {
        "0.0.0.0",     "10.0.0.1",   "100.64.0.1",   "100.127.255.254", "127.0.0.1",
        "169.254.1.1", "172.16.0.1", "172.31.255.1", "192.168.1.50",    "224.0.0.1",
        "::1",         "fc00::1",    "fe80::1",
    };
    for (const std::string_view s : non_public) {
      const auto ip = parse_bytes(s);
      CHECK_FALSE(is_public_routable_ip(ip.bytes, ip.family == IpFamily::V6));
    }
    CHECK_FALSE(is_public_routable_ip(parse_bytes("fd12:3456:789a::1").bytes, true));
    CHECK_FALSE(is_public_routable_ip(parse_bytes("ff02::1").bytes, true));
    CHECK_FALSE(is_public_routable_ip(parse_bytes("::ffff:192.168.1.10").bytes, true));

    const std::array<std::string_view, 6> public_ips = {
        "1.1.1.1", "8.8.8.8", "100.63.255.254", "172.32.0.1", "198.51.100.42", "2001:db8:abcd:1234::1",
    };
    for (const std::string_view s : public_ips) {
      const auto ip = parse_bytes(s);
      CHECK(is_public_routable_ip(ip.bytes, ip.family == IpFamily::V6));
    }
  }

  SECTION("make_ecs_subnet masks host bits for IPv4 /24, non-aligned /20, and IPv6 /56") {
    const auto v4 = parse_bytes("198.51.100.219");
    const EcsSubnet ecs24 = make_ecs_subnet(v4.bytes, false, 24);
    CHECK(ecs24.valid());
    CHECK(ecs24.family == kEdnsFamilyIpv4);
    CHECK(ecs24.source_prefix_len == 24);
    CHECK(ecs24.addr[0] == 198);
    CHECK(ecs24.addr[1] == 51);
    CHECK(ecs24.addr[2] == 100);
    CHECK(ecs24.addr[3] == 0);
    CHECK(ecs24.cache_key_hash() != 0);

    const auto v4_same = parse_bytes("198.51.100.1");
    CHECK(make_ecs_subnet(v4_same.bytes, false, 24).cache_key_hash() == ecs24.cache_key_hash());

    const auto v4_other = parse_bytes("198.51.101.1");
    CHECK(make_ecs_subnet(v4_other.bytes, false, 24).cache_key_hash() != ecs24.cache_key_hash());
    CHECK(make_ecs_subnet(v4.bytes, false, 16).cache_key_hash() != ecs24.cache_key_hash());

    const EcsSubnet ecs20 = make_ecs_subnet(parse_bytes("198.51.255.123").bytes, false, 20);
    CHECK(ecs20.addr[2] == 0xF0);
    CHECK(ecs20.addr[3] == 0);

    const auto v6 = parse_bytes("2001:db8:abcd:12ff:fedc:ba98:7654:3210");
    const EcsSubnet ecs56 = make_ecs_subnet(v6.bytes, true, 56);
    CHECK(ecs56.valid());
    CHECK(ecs56.family == kEdnsFamilyIpv6);
    CHECK(ecs56.source_prefix_len == 56);
    CHECK(ecs56.addr[6] == 0x12);
    CHECK(ecs56.addr[7] == 0x00);
    for (std::size_t i = 8; i < 16; ++i) {
      CHECK(ecs56.addr[i] == 0);
    }

    const EcsSubnet invalid{};
    CHECK_FALSE(invalid.valid());
    CHECK(invalid.cache_key_hash() == 0);
  }

  SECTION("attach_edns_client_subnet appends OPT RR when absent and round-trips") {
    const auto qwire = NXDROP_TU::make_query(0xE101, "cdn.example.com", kDnsTypeA, false, false);
    const EcsSubnet ecs = make_ecs_subnet(parse_bytes("198.51.100.77").bytes, false, 24);
    std::vector<std::byte> out;
    REQUIRE(attach_edns_client_subnet(qwire, ecs, out).has_value());

    DnsQuestion parsed{};
    REQUIRE(parse_dns_query(out, parsed).has_value());
    CHECK(parsed.has_edns);
    CHECK(parsed.edns_udp_size == kDefaultEdnsUdpSize);
    CHECK_FALSE(parsed.dnssec_ok);

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(out, hdr).has_value());
    CHECK(hdr.arcount == 1);

    const auto extracted = extract_edns_client_subnet(out);
    REQUIRE(extracted.has_value());
    CHECK(*extracted == ecs);
  }

  SECTION("attach_edns_client_subnet preserves existing OPT RR DO bit, UDP size, and other options") {
    std::vector<std::byte> qwire = NXDROP_TU::make_query(0xE102, "dnssec.example.com", kDnsTypeA, true, true, 1400);
    qwire[qwire.size() - 2] = std::byte{0};
    qwire[qwire.size() - 1] = std::byte{6};
    NXDROP_TU::append_u16(qwire, 3);
    NXDROP_TU::append_u16(qwire, 2);
    qwire.push_back(std::byte{'h'});
    qwire.push_back(std::byte{'i'});

    const EcsSubnet ecs = make_ecs_subnet(parse_bytes("2001:db8:abcd:1234::9").bytes, true, 56);
    std::vector<std::byte> out;
    REQUIRE(attach_edns_client_subnet(qwire, ecs, out).has_value());

    DnsHeader hdr{};
    REQUIRE(parse_dns_header(out, hdr).has_value());
    CHECK(hdr.arcount == 1);

    DnsQuestion parsed{};
    REQUIRE(parse_dns_query(out, parsed).has_value());
    CHECK(parsed.has_edns);
    CHECK(parsed.edns_udp_size == 1400);
    CHECK(parsed.dnssec_ok);

    const auto extracted = extract_edns_client_subnet(out);
    REQUIRE(extracted.has_value());
    CHECK(*extracted == ecs);

    const EcsSubnet ecs_v4 = make_ecs_subnet(parse_bytes("203.0.113.55").bytes, false, 24);
    std::vector<std::byte> replaced;
    REQUIRE(attach_edns_client_subnet(out, ecs_v4, replaced).has_value());
    CHECK(replaced.size() == out.size() - 4U);

    DnsQuestion parsed2{};
    REQUIRE(parse_dns_query(replaced, parsed2).has_value());
    CHECK(parsed2.edns_udp_size == 1400);
    CHECK(parsed2.dnssec_ok);

    const auto extracted2 = extract_edns_client_subnet(replaced);
    REQUIRE(extracted2.has_value());
    CHECK(*extracted2 == ecs_v4);
  }

  SECTION("attach_edns_client_subnet and extract_edns_client_subnet reject malformed compression pointers") {
    std::vector<std::byte> bad;
    NXDROP_TU::append_u16(bad, 0x0001);
    NXDROP_TU::append_u16(bad, kDnsFlagRd);
    NXDROP_TU::append_u16(bad, 1);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0);
    NXDROP_TU::append_u16(bad, 0xC00CU);
    NXDROP_TU::append_u16(bad, kDnsTypeA);
    NXDROP_TU::append_u16(bad, kDnsClassIn);

    const EcsSubnet ecs = make_ecs_subnet(parse_bytes("198.51.100.1").bytes, false, 24);
    std::vector<std::byte> out;
    CHECK_FALSE(attach_edns_client_subnet(bad, ecs, out).has_value());
    CHECK_FALSE(extract_edns_client_subnet(bad).has_value());
  }

  SECTION("DnsCache isolates entries by ecs_hash") {
    DnsCache cache(DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 16});
    const auto t0 = DnsCache::Clock::now();
    std::array<std::byte, 512> out{};

    const auto h1 = make_ecs_subnet(parse_bytes("198.51.100.1").bytes, false, 24).cache_key_hash();
    const auto h2 = make_ecs_subnet(parse_bytes("203.0.113.1").bytes, false, 24).cache_key_hash();

    const DnsCacheKeyView k1{.qname = "geo.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .ecs_hash = h1};
    const DnsCacheKeyView k2{.qname = "geo.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .ecs_hash = h2};
    const DnsCacheKeyView k0{.qname = "geo.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .ecs_hash = 0};

    const auto r1 = NXDROP_TU::make_a_response(0x0001, "geo.example", 60, {10, 0, 0, 1}, false, false);
    const auto r2 = NXDROP_TU::make_a_response(0x0002, "geo.example", 60, {10, 0, 0, 2}, false, false);
    cache.insert(k1, r1, 60, t0);
    cache.insert(k2, r2, 60, t0);

    CHECK(cache.lookup(k0, t0, out, 0x10)->status == CacheLookupStatus::Miss);
    const auto hit1 = cache.lookup(k1, t0, out, 0x11);
    REQUIRE(hit1->status == CacheLookupStatus::Hit);
    CHECK(out[hit1->bytes_written - 1] == std::byte{1});
    const auto hit2 = cache.lookup(k2, t0, out, 0x12);
    REQUIRE(hit2->status == CacheLookupStatus::Hit);
    CHECK(out[hit2->bytes_written - 1] == std::byte{2});
  }
}

TEST_CASE("DnsServer routes per-client custom upstreams with isolated cache entries", "[dns][clients][upstreams]") {
  const auto make_mock = [](std::array<std::uint8_t, 4> answer_ip) {
    struct MockSrv {
      int fd{-1};
      SocketAddr addr{};
      std::atomic<bool> stop{false};
      std::atomic<int> hits{0};
      std::thread thr;

      ~MockSrv() {
        stop.store(true, std::memory_order_relaxed);
        if (thr.joinable()) {
          thr.join();
        }
        if (fd >= 0) {
          ::close(fd);
        }
      }
    };
    auto srv = std::make_unique<MockSrv>();
    const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
    REQUIRE(lo_zero.has_value());
    const auto fd_res = create_udp_socket(*lo_zero, false);
    REQUIRE(fd_res.has_value());
    srv->fd = *fd_res;
    const auto addr_res = get_bound_addr(srv->fd);
    REQUIRE(addr_res.has_value());
    srv->addr = *addr_res;
    srv->thr = std::thread([ptr = srv.get(), answer_ip] {
      std::array<std::byte, 4096> buf{};
      while (!ptr->stop.load(std::memory_order_relaxed)) {
        pollfd pfd{};
        pfd.fd = ptr->fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, 20) <= 0) {
          continue;
        }
        SocketAddr peer{};
        peer.len = sizeof(peer.storage);
        const ssize_t n = ::recvfrom(ptr->fd, buf.data(), buf.size(), 0, peer.raw(), &peer.len);
        if (n <= 0) {
          continue;
        }
        DnsQuestion q{};
        if (!parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
          continue;
        }
        ptr->hits.fetch_add(1, std::memory_order_relaxed);
        const auto resp = NXDROP_TU::make_a_response(q.id, q.qname(), 120, answer_ip, false, false);
        (void)::sendto(ptr->fd, resp.data(), resp.size(), 0, peer.raw(), peer.len);
      }
    });
    return srv;
  };

  auto custom_srv = make_mock({10, 10, 10, 1});
  auto global_srv = make_mock({203, 0, 113, 9});

  ClientRegistry registry;
  registry.add_client(ClientDefinition{
      .name = "custom-client",
      .ips = {*IpAddr::parse("192.168.1.10")},
      .cidrs = {},
      .tags = {},
      .upstreams = {UpstreamEndpoint(custom_srv->addr)},
  });

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {global_srv->addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 64},
  });
  REQUIRE(resolver_res.has_value());

  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());
  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .preference = IoBackendPreference::Epoll},
      },
      *resolver_res, nullptr, &registry);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);

  const auto peer_custom = SocketAddr::from_ipv4("192.168.1.10", 50000);
  const auto peer_global = SocketAddr::from_ipv4("192.168.1.20", 50000);
  REQUIRE(peer_custom.has_value());
  REQUIRE(peer_global.has_value());

  std::array<std::byte, 4096> buf{};
  const auto q_same_1 = NXDROP_TU::make_query(0x8001, "split.example.com", kDnsTypeA);
  const auto n1 = server->process_query(q_same_1, *peer_custom, buf, true);
  REQUIRE(n1.has_value());
  std::vector<std::string> ips1;
  REQUIRE(extract_answer_ips(std::span<const std::byte>(buf.data(), *n1), ips1).has_value());
  REQUIRE(ips1 == std::vector<std::string>{"10.10.10.1"});

  const auto q_same_2 = NXDROP_TU::make_query(0x8002, "split.example.com", kDnsTypeA);
  const auto n2 = server->process_query(q_same_2, *peer_global, buf, true);
  REQUIRE(n2.has_value());
  std::vector<std::string> ips2;
  REQUIRE(extract_answer_ips(std::span<const std::byte>(buf.data(), *n2), ips2).has_value());
  REQUIRE(ips2 == std::vector<std::string>{"203.0.113.9"});

  CHECK(custom_srv->hits.load() == 1);
  CHECK(global_srv->hits.load() == 1);

  // Repeat queries must stay cache-isolated with zero extra upstream hits.
  const auto n1_cached = server->process_query(q_same_1, *peer_custom, buf, true);
  REQUIRE(n1_cached.has_value());
  ips1.clear();
  REQUIRE(extract_answer_ips(std::span<const std::byte>(buf.data(), *n1_cached), ips1).has_value());
  REQUIRE(ips1 == std::vector<std::string>{"10.10.10.1"});

  const auto n2_cached = server->process_query(q_same_2, *peer_global, buf, true);
  REQUIRE(n2_cached.has_value());
  ips2.clear();
  REQUIRE(extract_answer_ips(std::span<const std::byte>(buf.data(), *n2_cached), ips2).has_value());
  REQUIRE(ips2 == std::vector<std::string>{"203.0.113.9"});

  CHECK(custom_srv->hits.load() == 1);
  CHECK(global_srv->hits.load() == 1);
}

TEST_CASE("UDP responses truncate to client payload limit and never leak OPT or padding to non-EDNS clients",
          "[dns][truncation][edns][regression]") {
  const auto read_u16 = [](std::span<const std::byte> b, std::size_t off) -> std::uint16_t {
    return static_cast<std::uint16_t>((static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off])) << 8U) |
                                      static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1])));
  };

  struct WireInspect {
    bool valid{false};
    DnsHeader hdr{};
    std::size_t opt_count{0};
    bool has_padding{false};
    std::size_t parsed_end{0};
  };

  const auto inspect_wire = [&](std::span<const std::byte> wire) -> WireInspect {
    WireInspect info{};
    if (!parse_dns_header(wire, info.hdr)) {
      return info;
    }
    const auto skip_name = [&](std::size_t &pos) -> bool {
      std::size_t jumps = 0;
      std::size_t cur = pos;
      bool jumped = false;
      while (true) {
        if (cur >= wire.size()) {
          return false;
        }
        const auto len = std::to_integer<std::uint8_t>(wire[cur]);
        if (len == 0) {
          if (!jumped) {
            pos = cur + 1;
          }
          return true;
        }
        if ((len & 0xC0U) == 0xC0U) {
          if (cur + 1 >= wire.size()) {
            return false;
          }
          const std::size_t target = ((static_cast<std::size_t>(len & 0x3FU)) << 8U) |
                                     static_cast<std::size_t>(std::to_integer<std::uint8_t>(wire[cur + 1]));
          if (target < kDnsHeaderSize || target >= cur || ++jumps > 16) {
            return false;
          }
          if (!jumped) {
            pos = cur + 2;
            jumped = true;
          }
          cur = target;
          continue;
        }
        if ((len & 0xC0U) != 0 || cur + 1 + len > wire.size()) {
          return false;
        }
        cur += 1 + len;
      }
    };

    std::size_t off = kDnsHeaderSize;
    for (std::uint16_t i = 0; i < info.hdr.qdcount; ++i) {
      if (!skip_name(off) || off + 4 > wire.size()) {
        return info;
      }
      off += 4;
    }
    const auto skip_rr = [&](bool check_opt) -> bool {
      if (!skip_name(off) || off + 10 > wire.size()) {
        return false;
      }
      const std::uint16_t type = read_u16(wire, off);
      const std::uint16_t rdlen = read_u16(wire, off + 8);
      off += 10;
      if (off + rdlen > wire.size()) {
        return false;
      }
      if (check_opt && type == kDnsTypeOpt) {
        ++info.opt_count;
        std::size_t p = 0;
        while (p + 4 <= rdlen) {
          const std::uint16_t opt_code = read_u16(wire, off + p);
          const std::uint16_t opt_len = read_u16(wire, off + p + 2);
          if (p + 4 + opt_len > rdlen) {
            return false;
          }
          if (opt_code == 12U) {
            info.has_padding = true;
          }
          p += 4 + opt_len;
        }
      }
      off += rdlen;
      return true;
    };
    for (std::uint32_t i = 0; i < static_cast<std::uint32_t>(info.hdr.ancount) + info.hdr.nscount; ++i) {
      if (!skip_rr(false)) {
        return info;
      }
    }
    for (std::uint16_t i = 0; i < info.hdr.arcount; ++i) {
      if (!skip_rr(true)) {
        return info;
      }
    }
    info.parsed_end = off;
    info.valid = (off == wire.size());
    return info;
  };

  const auto make_txt_response = [](std::uint16_t id, std::string_view qname, std::uint32_t ttl, std::size_t txt_count,
                                    std::size_t txt_len, bool with_opt, std::size_t pad_len) {
    std::vector<std::byte> pkt;
    const auto flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | kDnsFlagRd | kDnsFlagRa);
    NXDROP_TU::append_u16(pkt, id);
    NXDROP_TU::append_u16(pkt, flags);
    NXDROP_TU::append_u16(pkt, 1);
    NXDROP_TU::append_u16(pkt, static_cast<std::uint16_t>(txt_count));
    NXDROP_TU::append_u16(pkt, 0);
    NXDROP_TU::append_u16(pkt, with_opt ? 1 : 0);
    NXDROP_TU::append_qname(pkt, qname);
    NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
    NXDROP_TU::append_u16(pkt, kDnsClassIn);
    for (std::size_t i = 0; i < txt_count; ++i) {
      NXDROP_TU::append_u16(pkt, 0xC00CU);
      NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
      NXDROP_TU::append_u16(pkt, kDnsClassIn);
      NXDROP_TU::append_u32(pkt, ttl);
      NXDROP_TU::append_u16(pkt, static_cast<std::uint16_t>(1U + txt_len));
      pkt.push_back(static_cast<std::byte>(txt_len));
      for (std::size_t j = 0; j < txt_len; ++j) {
        pkt.push_back(static_cast<std::byte>('a' + ((i + j) % 26U)));
      }
    }
    if (with_opt) {
      pkt.push_back(std::byte{0});
      NXDROP_TU::append_u16(pkt, kDnsTypeOpt);
      NXDROP_TU::append_u16(pkt, 1232);
      NXDROP_TU::append_u32(pkt, 0U);
      NXDROP_TU::append_u16(pkt, static_cast<std::uint16_t>(4U + pad_len));
      NXDROP_TU::append_u16(pkt, kEdnsOptionPadding);
      NXDROP_TU::append_u16(pkt, static_cast<std::uint16_t>(pad_len));
      pkt.insert(pkt.end(), pad_len, std::byte{0});
    }
    return pkt;
  };

  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());
  const auto upstream_fd_res = create_udp_socket(*lo_zero, false);
  REQUIRE(upstream_fd_res.has_value());
  const int upstream_fd = *upstream_fd_res;
  const auto upstream_addr_res = get_bound_addr(upstream_fd);
  REQUIRE(upstream_addr_res.has_value());
  const SocketAddr upstream_addr = *upstream_addr_res;

  std::atomic<bool> upstream_stop{false};
  std::thread upstream_thread([&] {
    std::array<std::byte, 4096> buf{};
    while (!upstream_stop.load(std::memory_order_relaxed)) {
      pollfd pfd{};
      pfd.fd = upstream_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 20) <= 0) {
        continue;
      }
      SocketAddr client{};
      client.len = sizeof(client.storage);
      const ssize_t n = ::recvfrom(upstream_fd, buf.data(), buf.size(), 0, client.raw(), &client.len);
      if (n <= 0) {
        continue;
      }
      DnsQuestion q{};
      if (!parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
        continue;
      }
      std::vector<std::byte> reply;
      if (q.qname() == "big-txt.example") {
        reply = make_txt_response(q.id, q.qname(), 60, 30, 80, true, 16);
      } else if (q.qname() == "padded-stale.example") {
        reply = make_txt_response(q.id, q.qname(), 1, 1, 16, true, 64);
      } else {
        reply = make_txt_response(q.id, q.qname(), 60, 1, 16, true, 64);
      }
      (void)::sendto(upstream_fd, reply.data(), reply.size(), 0, client.raw(), client.len);
    }
  });

  RuleStore rule_store;
  RuleCompiler compiler;
  std::string rw_rules;
  for (int i = 0; i < 10; ++i) {
    rw_rules += "||big-rw.test^$dnsrewrite=NOERROR;TXT;rec" + std::to_string(i) + "-" + std::string(70, 'x') + "\n";
  }
  compiler.add_list(rw_rules, 0);
  rule_store.publish(compiler.build(1));

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {upstream_addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{.stale_grace_secs = 30, .stale_reply_ttl_secs = 5},
      .edns_client_subnet = true,
      .ecs_custom_ip = *IpAddr::parse("198.51.100.42"),
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .preference = IoBackendPreference::Epoll},
      },
      *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();
  std::thread server_thread([&] { server->run(); });

  {
    const auto r_no_edns =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x9001, "big-txt.example", kDnsTypeTxt, false));
    const auto info = inspect_wire(r_no_edns);
    CHECK(info.valid);
    CHECK(r_no_edns.size() <= 512U);
    CHECK((info.hdr.flags & kDnsFlagTc) != 0);
    CHECK(info.opt_count == 0);
    CHECK_FALSE(info.has_padding);
    CHECK(info.hdr.ancount > 0);
    CHECK(info.hdr.ancount < 30);
  }
  {
    const auto r_512 = NXDROP_TU::udp_exchange(
        server_addr, NXDROP_TU::make_query(0x9002, "big-txt.example", kDnsTypeTxt, true, false, 512));
    const auto info = inspect_wire(r_512);
    CHECK(info.valid);
    CHECK(r_512.size() <= 512U);
    CHECK((info.hdr.flags & kDnsFlagTc) != 0);
    CHECK(info.opt_count == 1);
    CHECK_FALSE(info.has_padding);
  }
  {
    const auto r_1232 = NXDROP_TU::udp_exchange(
        server_addr, NXDROP_TU::make_query(0x9003, "big-txt.example", kDnsTypeTxt, true, false, 1232));
    const auto info = inspect_wire(r_1232);
    CHECK(info.valid);
    CHECK(r_1232.size() <= 1232U);
    CHECK((info.hdr.flags & kDnsFlagTc) != 0);
    CHECK(info.opt_count == 1);
    CHECK_FALSE(info.has_padding);
  }
  {
    const auto r_4096 = NXDROP_TU::udp_exchange(
        server_addr, NXDROP_TU::make_query(0x9004, "big-txt.example", kDnsTypeTxt, true, false, 4096));
    const auto info = inspect_wire(r_4096);
    CHECK(info.valid);
    CHECK(r_4096.size() <= 1232U);
    CHECK((info.hdr.flags & kDnsFlagTc) != 0);
    CHECK(info.opt_count == 1);
    CHECK_FALSE(info.has_padding);
  }

  std::array<std::byte, 4096> tcp_buf{};
  {
    const auto q_tcp_no = NXDROP_TU::make_query(0x9005, "big-txt.example", kDnsTypeTxt, false);
    const auto len = server->process_query(q_tcp_no, *lo_zero, tcp_buf, true);
    REQUIRE(len.has_value());
    const auto info = inspect_wire(std::span<const std::byte>(tcp_buf.data(), *len));
    CHECK(info.valid);
    CHECK((info.hdr.flags & kDnsFlagTc) == 0);
    CHECK(info.hdr.ancount == 30);
    CHECK(info.opt_count == 0);
    CHECK_FALSE(info.has_padding);
  }
  {
    const auto q_tcp_edns = NXDROP_TU::make_query(0x9006, "big-txt.example", kDnsTypeTxt, true, false, 1232);
    const auto len = server->process_query(q_tcp_edns, *lo_zero, tcp_buf, true);
    REQUIRE(len.has_value());
    const auto info = inspect_wire(std::span<const std::byte>(tcp_buf.data(), *len));
    CHECK(info.valid);
    CHECK((info.hdr.flags & kDnsFlagTc) == 0);
    CHECK(info.hdr.ancount == 30);
    CHECK(info.opt_count == 1);
    CHECK_FALSE(info.has_padding);
  }

  {
    const auto r_miss_no_edns =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x9007, "padded-miss.example", kDnsTypeTxt, false));
    const auto info = inspect_wire(r_miss_no_edns);
    CHECK(info.valid);
    CHECK(info.opt_count == 0);
    CHECK_FALSE(info.has_padding);
  }
  {
    const auto r_warm = NXDROP_TU::udp_exchange(
        server_addr, NXDROP_TU::make_query(0x9008, "padded-stale.example", kDnsTypeTxt, true, false, 1232));
    REQUIRE(inspect_wire(r_warm).valid);

    const auto r_hit_udp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x9009, "padded-stale.example", kDnsTypeTxt, false));
    const auto info_udp = inspect_wire(r_hit_udp);
    CHECK(info_udp.valid);
    CHECK(info_udp.opt_count == 0);
    CHECK_FALSE(info_udp.has_padding);

    const auto q_hit_tcp = NXDROP_TU::make_query(0x900A, "padded-stale.example", kDnsTypeTxt, false);
    const auto len_tcp = server->process_query(q_hit_tcp, *lo_zero, tcp_buf, true);
    REQUIRE(len_tcp.has_value());
    const auto info_tcp = inspect_wire(std::span<const std::byte>(tcp_buf.data(), *len_tcp));
    CHECK(info_tcp.valid);
    CHECK(info_tcp.opt_count == 0);
    CHECK_FALSE(info_tcp.has_padding);

    std::this_thread::sleep_for(std::chrono::milliseconds(1150));
    const auto r_stale_udp =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x900B, "padded-stale.example", kDnsTypeTxt, false));
    const auto info_stale = inspect_wire(r_stale_udp);
    CHECK(info_stale.valid);
    CHECK(info_stale.opt_count == 0);
    CHECK_FALSE(info_stale.has_padding);
  }

  {
    const auto r_rw =
        NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x900C, "big-rw.test", kDnsTypeTxt, false));
    const auto info = inspect_wire(r_rw);
    CHECK(info.valid);
    CHECK(r_rw.size() <= 512U);
    CHECK((info.hdr.flags & kDnsFlagTc) != 0);
    CHECK(info.opt_count == 0);
    CHECK(info.hdr.ancount > 0);
    CHECK(info.hdr.ancount < 10);
  }

  server->stop();
  server_thread.join();
  upstream_stop.store(true, std::memory_order_relaxed);
  upstream_thread.join();
  ::close(upstream_fd);
}

TEST_CASE("strip_dns_opt_records removes OPT and trailing RRs while preserving compression pointers and ext_rcode",
          "[dns][edns][strip]") {
  const auto read_u16 = [](std::span<const std::byte> b, std::size_t off) -> std::uint16_t {
    return static_cast<std::uint16_t>((static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off])) << 8U) |
                                      static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1])));
  };

  const auto build_pkt = [](bool non_trailing_opt, std::uint8_t ext_rcode, std::size_t trailing_garbage) {
    std::vector<std::byte> pkt;
    const auto flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | kDnsFlagRd | kDnsFlagRa);
    NXDROP_TU::append_u16(pkt, 0x4242);
    NXDROP_TU::append_u16(pkt, flags);
    NXDROP_TU::append_u16(pkt, 1);
    NXDROP_TU::append_u16(pkt, 1);
    NXDROP_TU::append_u16(pkt, 0);
    NXDROP_TU::append_u16(pkt, non_trailing_opt ? 3 : 2);
    NXDROP_TU::append_qname(pkt, "strip.example");
    NXDROP_TU::append_u16(pkt, kDnsTypeA);
    NXDROP_TU::append_u16(pkt, kDnsClassIn);

    NXDROP_TU::append_u16(pkt, 0xC00CU);
    NXDROP_TU::append_u16(pkt, kDnsTypeA);
    NXDROP_TU::append_u16(pkt, kDnsClassIn);
    NXDROP_TU::append_u32(pkt, 60);
    NXDROP_TU::append_u16(pkt, 4);
    for (const std::uint8_t b : {192, 0, 2, 10}) {
      pkt.push_back(static_cast<std::byte>(b));
    }

    NXDROP_TU::append_u16(pkt, 0xC00CU);
    NXDROP_TU::append_u16(pkt, kDnsTypeA);
    NXDROP_TU::append_u16(pkt, kDnsClassIn);
    NXDROP_TU::append_u32(pkt, 60);
    NXDROP_TU::append_u16(pkt, 4);
    for (const std::uint8_t b : {192, 0, 2, 20}) {
      pkt.push_back(static_cast<std::byte>(b));
    }

    pkt.push_back(std::byte{0});
    NXDROP_TU::append_u16(pkt, kDnsTypeOpt);
    NXDROP_TU::append_u16(pkt, kServerEdnsUdpSize);
    NXDROP_TU::append_u32(pkt, (static_cast<std::uint32_t>(ext_rcode) << 24U) | kEdnsDoBit);
    NXDROP_TU::append_u16(pkt, 8);
    NXDROP_TU::append_u16(pkt, kEdnsOptionPadding);
    NXDROP_TU::append_u16(pkt, 4);
    pkt.insert(pkt.end(), 4, std::byte{0});

    if (non_trailing_opt) {
      NXDROP_TU::append_u16(pkt, 0xC00CU);
      NXDROP_TU::append_u16(pkt, kDnsTypeA);
      NXDROP_TU::append_u16(pkt, kDnsClassIn);
      NXDROP_TU::append_u32(pkt, 60);
      NXDROP_TU::append_u16(pkt, 4);
      for (const std::uint8_t b : {192, 0, 2, 30}) {
        pkt.push_back(static_cast<std::byte>(b));
      }
    }

    pkt.insert(pkt.end(), trailing_garbage, std::byte{0xEE});
    return pkt;
  };

  SECTION("disjoint copy strips OPT, preserves preceding Additional RR, and trims trailing garbage") {
    const auto wire = build_pkt(false, 0, 7);
    std::vector<std::byte> out(wire.size());
    std::uint8_t ext_rcode = 99;
    const auto stripped = strip_dns_opt_records(wire, out, &ext_rcode);
    REQUIRE(stripped.has_value());
    CHECK(ext_rcode == 0);
    CHECK(*stripped < wire.size() - 7);
    CHECK(read_u16(out, 10) == 1);
    std::vector<std::string> ips;
    REQUIRE(extract_answer_ips(std::span<const std::byte>(out.data(), *stripped), ips).has_value());
    CHECK(ips == std::vector<std::string>{"192.0.2.10"});
  }

  SECTION("in-place strips non-trailing OPT and records ext_rcode") {
    auto wire = build_pkt(true, 1, 0);
    std::uint8_t ext_rcode = 0;
    const auto stripped = strip_dns_opt_records(wire, wire, &ext_rcode);
    REQUIRE(stripped.has_value());
    CHECK(ext_rcode == 1);
    wire.resize(*stripped);
    CHECK(read_u16(wire, 10) == 1);
  }

  SECTION("rejects malformed RR after OPT and undersized output buffer") {
    auto bad = build_pkt(true, 0, 0);
    bad.resize(bad.size() - 3);
    std::vector<std::byte> out(512);
    CHECK_FALSE(strip_dns_opt_records(bad, out).has_value());

    const auto good = build_pkt(false, 0, 0);
    std::array<std::byte, 16> tiny{};
    const auto res = strip_dns_opt_records(good, tiny);
    REQUIRE_FALSE(res.has_value());
    CHECK(res.error().code == ErrorCode::ResourceExhausted);
  }
}

TEST_CASE("shape_dns_response enforces payload bounds, AD clearing, OPT rules, and TCP non-truncation",
          "[dns][truncation][shape]") {
  const auto make_txt_wire = [](std::uint16_t id, std::string_view qname, std::size_t txt_count, std::size_t txt_len,
                                bool ad_bit, bool with_opt, std::uint8_t ext_rcode, std::size_t extra_ar = 0) {
    std::vector<std::byte> pkt;
    const auto flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | kDnsFlagRd | kDnsFlagRa |
                                                  (ad_bit ? static_cast<std::uint32_t>(kDnsFlagAd) : 0U));
    NXDROP_TU::append_u16(pkt, id);
    NXDROP_TU::append_u16(pkt, flags);
    NXDROP_TU::append_u16(pkt, 1);
    NXDROP_TU::append_u16(pkt, static_cast<std::uint16_t>(txt_count));
    NXDROP_TU::append_u16(pkt, 0);
    NXDROP_TU::append_u16(pkt, static_cast<std::uint16_t>(extra_ar + (with_opt ? 1U : 0U)));
    NXDROP_TU::append_qname(pkt, qname);
    NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
    NXDROP_TU::append_u16(pkt, kDnsClassIn);
    for (std::size_t i = 0; i < txt_count; ++i) {
      NXDROP_TU::append_u16(pkt, 0xC00CU);
      NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
      NXDROP_TU::append_u16(pkt, kDnsClassIn);
      NXDROP_TU::append_u32(pkt, 60);
      NXDROP_TU::append_u16(pkt, static_cast<std::uint16_t>(1U + txt_len));
      pkt.push_back(static_cast<std::byte>(txt_len));
      pkt.insert(pkt.end(), txt_len, static_cast<std::byte>('z'));
    }
    for (std::size_t i = 0; i < extra_ar; ++i) {
      NXDROP_TU::append_u16(pkt, 0xC00CU);
      NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
      NXDROP_TU::append_u16(pkt, kDnsClassIn);
      NXDROP_TU::append_u32(pkt, 60);
      NXDROP_TU::append_u16(pkt, 101);
      pkt.push_back(std::byte{100});
      pkt.insert(pkt.end(), 100, std::byte{'a'});
    }
    if (with_opt) {
      pkt.push_back(std::byte{0});
      NXDROP_TU::append_u16(pkt, kDnsTypeOpt);
      NXDROP_TU::append_u16(pkt, 4096);
      NXDROP_TU::append_u32(pkt, (static_cast<std::uint32_t>(ext_rcode) << 24U) | kEdnsDoBit);
      NXDROP_TU::append_u16(pkt, 8);
      NXDROP_TU::append_u16(pkt, kEdnsOptionPadding);
      NXDROP_TU::append_u16(pkt, 4);
      pkt.insert(pkt.end(), 4, std::byte{0});
    }
    return pkt;
  };

  SECTION("parse_dns_query uses first OPT RR when duplicates appear") {
    auto qwire = NXDROP_TU::make_query(0x5501, "dup-opt.example", kDnsTypeA, true, true, 1400);
    qwire[11] = std::byte{2};
    qwire.push_back(std::byte{0});
    NXDROP_TU::append_u16(qwire, kDnsTypeOpt);
    NXDROP_TU::append_u16(qwire, 512);
    NXDROP_TU::append_u32(qwire, 0U);
    NXDROP_TU::append_u16(qwire, 0);

    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());
    CHECK(q.has_edns);
    CHECK(q.edns_udp_size == 1400);
    CHECK(q.dnssec_ok);
  }

  SECTION("edns_udp_size < 512 clamps up to 512 and single RR > 512 yields ANCOUNT=0 TC=1") {
    const auto qwire = NXDROP_TU::make_query(0x5502, "huge-rr.example", kDnsTypeTxt, true, false, 256);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());
    CHECK(q.effective_udp_payload_size() == kMinUdpDnsPacketSize);

    auto resp2 = make_txt_wire(0x9999, "huge-rr.example", 3, 200, false, true, 1);
    std::array<std::byte, 4096> out{};
    const auto shaped = shape_dns_response(resp2, q, out, ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = true});
    REQUIRE(shaped.has_value());
    CHECK(*shaped <= kMinUdpDnsPacketSize);
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *shaped), hdr).has_value());
    CHECK(hdr.id == 0x5502);
    CHECK((hdr.flags & kDnsFlagTc) != 0);
    CHECK(hdr.ancount == 2);

    std::vector<std::byte> single_big;
    NXDROP_TU::append_u16(single_big, 0x1111);
    NXDROP_TU::append_u16(single_big, static_cast<std::uint16_t>(kDnsFlagQr | kDnsFlagRa));
    NXDROP_TU::append_u16(single_big, 1);
    NXDROP_TU::append_u16(single_big, 1);
    NXDROP_TU::append_u16(single_big, 0);
    NXDROP_TU::append_u16(single_big, 0);
    NXDROP_TU::append_qname(single_big, "single.example");
    NXDROP_TU::append_u16(single_big, kDnsTypeTxt);
    NXDROP_TU::append_u16(single_big, kDnsClassIn);
    NXDROP_TU::append_u16(single_big, 0xC00CU);
    NXDROP_TU::append_u16(single_big, kDnsTypeTxt);
    NXDROP_TU::append_u16(single_big, kDnsClassIn);
    NXDROP_TU::append_u32(single_big, 60);
    NXDROP_TU::append_u16(single_big, 512);
    single_big.push_back(std::byte{255});
    single_big.insert(single_big.end(), 255, std::byte{'a'});
    single_big.push_back(std::byte{255});
    single_big.insert(single_big.end(), 255, std::byte{'b'});

    const auto big_res = shape_dns_response(single_big, q, single_big);
    REQUIRE(big_res.has_value());
    CHECK(*big_res <= kMinUdpDnsPacketSize);
    REQUIRE(parse_dns_header(std::span<const std::byte>(single_big.data(), *big_res), hdr).has_value());
    CHECK((hdr.flags & kDnsFlagTc) != 0);
    CHECK(hdr.ancount == 0);
    CHECK(hdr.arcount == 1);
  }

  SECTION("AD bit cleared per RFC 6840 §5.8 when !DO and query AD=0, preserved otherwise") {
    const auto resp = make_txt_wire(0x0001, "ad.example", 1, 10, true, false, 0);
    std::array<std::byte, 512> out{};

    const auto q_no_do_no_ad = NXDROP_TU::make_query(0x5601, "ad.example", kDnsTypeTxt, false, false);
    DnsQuestion q1{};
    REQUIRE(parse_dns_query(q_no_do_no_ad, q1).has_value());
    const auto n1 = shape_dns_response(resp, q1, out);
    REQUIRE(n1.has_value());
    DnsHeader h1{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *n1), h1).has_value());
    CHECK((h1.flags & kDnsFlagAd) == 0);

    const auto q_do = NXDROP_TU::make_query(0x5602, "ad.example", kDnsTypeTxt, true, true);
    DnsQuestion q2{};
    REQUIRE(parse_dns_query(q_do, q2).has_value());
    const auto n2 = shape_dns_response(resp, q2, out);
    REQUIRE(n2.has_value());
    DnsHeader h2{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *n2), h2).has_value());
    CHECK((h2.flags & kDnsFlagAd) != 0);

    auto q_ad = NXDROP_TU::make_query(0x5603, "ad.example", kDnsTypeTxt, false, false);
    q_ad[3] = static_cast<std::byte>(std::to_integer<std::uint8_t>(q_ad[3]) | kDnsFlagAd);
    DnsQuestion q3{};
    REQUIRE(parse_dns_query(q_ad, q3).has_value());
    const auto n3 = shape_dns_response(resp, q3, out);
    REQUIRE(n3.has_value());
    DnsHeader h3{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *n3), h3).has_value());
    CHECK((h3.flags & kDnsFlagAd) != 0);
  }

  SECTION("Additional RR overflow does not set TC=1 on UDP and fails ResourceExhausted on TCP") {
    const auto qwire = NXDROP_TU::make_query(0x5701, "ar.example", kDnsTypeTxt, false, false);
    DnsQuestion q{};
    REQUIRE(parse_dns_query(qwire, q).has_value());
    const auto resp = make_txt_wire(0x0001, "ar.example", 1, 20, false, false, 0, 6);
    std::array<std::byte, 512> out{};
    const auto n_udp = shape_dns_response(resp, q, out, ResponseShapeOptions{.is_tcp = false});
    REQUIRE(n_udp.has_value());
    CHECK(*n_udp <= 512U);
    DnsHeader h{};
    REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *n_udp), h).has_value());
    CHECK((h.flags & kDnsFlagTc) == 0);
    CHECK(h.ancount == 1);
    CHECK(h.arcount < 6);

    const auto n_tcp = shape_dns_response(resp, q, out, ResponseShapeOptions{.is_tcp = true});
    REQUIRE_FALSE(n_tcp.has_value());
    CHECK(n_tcp.error().code == ErrorCode::ResourceExhausted);
  }
}

TEST_CASE("DnsCache never caches TC=1 or ext_rcode!=0, strips OPT, and isolates CD=1 entries", "[dns][cache][edns]") {
  DnsCache cache(DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 16});
  const auto t0 = DnsCache::Clock::now();
  std::array<std::byte, 512> out{};

  auto tc_resp = NXDROP_TU::make_a_response(0x0001, "tc.example", 60, {1, 2, 3, 4}, false, false);
  tc_resp[2] = static_cast<std::byte>(std::to_integer<std::uint8_t>(tc_resp[2]) | 0x02U);
  const DnsCacheKeyView k_tc{.qname = "tc.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn};
  cache.insert(k_tc, tc_resp, 60, t0);
  CHECK(cache.size() == 0);

  auto ext_resp = NXDROP_TU::make_a_response(0x0002, "ext.example", 60, {1, 2, 3, 4}, false, true);
  ext_resp[ext_resp.size() - 6] = std::byte{1};
  const DnsCacheKeyView k_ext{.qname = "ext.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn};
  cache.insert(k_ext, ext_resp, 60, t0);
  CHECK(cache.size() == 0);

  const auto opt_resp = NXDROP_TU::make_a_response(0x0003, "clean.example", 60, {1, 2, 3, 4}, false, true);
  const DnsCacheKeyView k_clean{.qname = "clean.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn};
  cache.insert(k_clean, opt_resp, 60, t0);
  REQUIRE(cache.size() == 1);
  const auto hit = cache.lookup(k_clean, t0, out, 0x1234);
  REQUIRE(hit.has_value());
  REQUIRE(hit->status == CacheLookupStatus::Hit);
  DnsHeader h{};
  REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), hit->bytes_written), h).has_value());
  CHECK(h.arcount == 0);

  const auto r_cd0 = NXDROP_TU::make_a_response(0x0010, "cd.example", 60, {10, 0, 0, 1}, false, false);
  const auto r_cd1 = NXDROP_TU::make_a_response(0x0011, "cd.example", 60, {10, 0, 0, 2}, false, false);
  const DnsCacheKeyView k_cd0{
      .qname = "cd.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .checking_disabled = false};
  const DnsCacheKeyView k_cd1{
      .qname = "cd.example", .qtype = kDnsTypeA, .qclass = kDnsClassIn, .checking_disabled = true};
  cache.insert(k_cd0, r_cd0, 60, t0);
  cache.insert(k_cd1, r_cd1, 60, t0);
  const auto hit0 = cache.lookup(k_cd0, t0, out, 0x20);
  REQUIRE(hit0->status == CacheLookupStatus::Hit);
  CHECK(out[hit0->bytes_written - 1] == std::byte{1});
  const auto hit1 = cache.lookup(k_cd1, t0, out, 0x21);
  REQUIRE(hit1->status == CacheLookupStatus::Hit);
  CHECK(out[hit1->bytes_written - 1] == std::byte{2});
}

TEST_CASE("Cached response larger than 4096 bytes serves full to TCP and truncates on UDP slow path",
          "[dns][cache][truncation][e2e]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());
  const int listen_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  REQUIRE(listen_fd >= 0);
  REQUIRE(::bind(listen_fd, lo_zero->raw(), lo_zero->len) == 0);
  REQUIRE(::listen(listen_fd, 4) == 0);
  const auto upstream_addr_res = get_bound_addr(listen_fd);
  REQUIRE(upstream_addr_res.has_value());
  const auto upstream_ep = parse_upstream_url("tcp://127.0.0.1:" + std::to_string(upstream_addr_res->port()));
  REQUIRE(upstream_ep.has_value());

  std::atomic<bool> upstream_stop{false};
  std::atomic<int> upstream_hits{0};
  std::thread upstream_thread([&] {
    while (!upstream_stop.load(std::memory_order_relaxed)) {
      pollfd pfd{};
      pfd.fd = listen_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 20) <= 0) {
        continue;
      }
      const int cfd = ::accept(listen_fd, nullptr, nullptr);
      if (cfd < 0) {
        continue;
      }
      std::array<std::byte, 2> len_hdr{};
      if (::recv(cfd, len_hdr.data(), len_hdr.size(), MSG_WAITALL) != 2) {
        ::close(cfd);
        continue;
      }
      const std::size_t qlen = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_hdr[0])) << 8U) |
                               static_cast<std::size_t>(std::to_integer<std::uint8_t>(len_hdr[1]));
      std::vector<std::byte> qbuf(qlen);
      if (qlen == 0 || ::recv(cfd, qbuf.data(), qlen, MSG_WAITALL) != static_cast<ssize_t>(qlen)) {
        ::close(cfd);
        continue;
      }
      DnsQuestion q{};
      if (!parse_dns_query(qbuf, q)) {
        ::close(cfd);
        continue;
      }
      upstream_hits.fetch_add(1, std::memory_order_relaxed);
      std::vector<std::byte> pkt;
      NXDROP_TU::append_u16(pkt, q.id);
      NXDROP_TU::append_u16(
          pkt, static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | kDnsFlagRd | kDnsFlagRa));
      NXDROP_TU::append_u16(pkt, 1);
      NXDROP_TU::append_u16(pkt, 50);
      NXDROP_TU::append_u16(pkt, 0);
      NXDROP_TU::append_u16(pkt, 0);
      NXDROP_TU::append_qname(pkt, q.qname());
      NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
      NXDROP_TU::append_u16(pkt, kDnsClassIn);
      for (std::size_t i = 0; i < 50; ++i) {
        NXDROP_TU::append_u16(pkt, 0xC00CU);
        NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
        NXDROP_TU::append_u16(pkt, kDnsClassIn);
        NXDROP_TU::append_u32(pkt, 120);
        NXDROP_TU::append_u16(pkt, 86);
        pkt.push_back(std::byte{85});
        pkt.insert(pkt.end(), 85, static_cast<std::byte>('a' + (i % 26U)));
      }
      std::vector<std::byte> frame;
      frame.reserve(2 + pkt.size());
      NXDROP_TU::append_u16(frame, static_cast<std::uint16_t>(pkt.size()));
      frame.insert(frame.end(), pkt.begin(), pkt.end());
      std::size_t sent_total = 0;
      while (sent_total < frame.size()) {
        const ssize_t s = ::send(cfd, frame.data() + sent_total, frame.size() - sent_total, MSG_NOSIGNAL);
        if (s <= 0) {
          break;
        }
        sent_total += static_cast<std::size_t>(s);
      }
      ::close(cfd);
    }
  });

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {*upstream_ep},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .preference = IoBackendPreference::Epoll},
      },
      *resolver_res, nullptr);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();
  std::thread server_thread([&] { server->run(); });

  std::vector<std::byte> tcp_buf(65535);
  const auto q_tcp1 = NXDROP_TU::make_query(0xA101, "mega.example", kDnsTypeTxt, false);
  const auto len1 = server->process_query(q_tcp1, *lo_zero, tcp_buf, true);
  REQUIRE(len1.has_value());
  CHECK(*len1 > 4096U);
  DnsHeader h1{};
  REQUIRE(parse_dns_header(std::span<const std::byte>(tcp_buf.data(), *len1), h1).has_value());
  CHECK(h1.ancount == 50);
  CHECK((h1.flags & kDnsFlagTc) == 0);
  CHECK(upstream_hits.load() == 1);

  const auto q_tcp2 = NXDROP_TU::make_query(0xA102, "mega.example", kDnsTypeTxt, false);
  const auto len2 = server->process_query(q_tcp2, *lo_zero, tcp_buf, true);
  REQUIRE(len2.has_value());
  CHECK(*len2 == *len1);
  CHECK(upstream_hits.load() == 1);

  const auto udp_resp = NXDROP_TU::udp_exchange(
      server_addr, NXDROP_TU::make_query(0xA103, "mega.example", kDnsTypeTxt, true, false, 1232));
  CHECK(udp_resp.size() <= kServerEdnsUdpSize);
  DnsHeader hu{};
  REQUIRE(parse_dns_header(udp_resp, hu).has_value());
  CHECK((hu.flags & kDnsFlagTc) != 0);
  CHECK(hu.ancount > 0);
  CHECK(hu.ancount < 50);
  CHECK(hu.arcount == 1);
  CHECK(extract_min_ttl(udp_resp).has_value());
  CHECK(upstream_hits.load() == 1);

  server->stop();
  server_thread.join();
  upstream_stop.store(true, std::memory_order_relaxed);
  upstream_thread.join();
  ::close(listen_fd);
}

TEST_CASE("shape_dns_response maps non-zero extended RCODE to SERVFAIL when OPT is suppressed", "[dns][edns]") {
  auto resp = NXDROP_TU::make_a_response(0x4242, "badvers.example", 0, {1, 2, 3, 4}, false, true);
  resp[resp.size() - 6] = std::byte{1};

  const auto q_no_edns_wire = NXDROP_TU::make_query(0x4242, "badvers.example", kDnsTypeA, false);
  DnsQuestion q_no_edns{};
  REQUIRE(parse_dns_query(q_no_edns_wire, q_no_edns).has_value());

  std::array<std::byte, 512> out{};
  const auto len =
      shape_dns_response(resp, q_no_edns, out, ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = true});
  REQUIRE(len.has_value());
  DnsHeader hdr{};
  REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *len), hdr).has_value());
  CHECK((hdr.flags & kDnsRcodeMask) == kDnsRcodeServFail);
  CHECK(hdr.arcount == 0);

  auto nx_ext_resp = resp;
  nx_ext_resp[3] = static_cast<std::byte>(std::to_integer<std::uint8_t>(nx_ext_resp[3]) | kDnsRcodeNxDomain);
  const auto nx_len =
      shape_dns_response(nx_ext_resp, q_no_edns, out, ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = true});
  REQUIRE(nx_len.has_value());
  DnsHeader nx_hdr{};
  REQUIRE(parse_dns_header(std::span<const std::byte>(out.data(), *nx_len), nx_hdr).has_value());
  CHECK((nx_hdr.flags & kDnsRcodeMask) == kDnsRcodeServFail);
  CHECK(nx_hdr.arcount == 0);
}

TEST_CASE("strip_dns_opt_records and shape_dns_response reject OPT outside Additional section", "[dns][edns]") {
  std::vector<std::byte> pkt;
  NXDROP_TU::append_u16(pkt, 0x5151);
  NXDROP_TU::append_u16(pkt,
                        static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | kDnsFlagRd | kDnsFlagRa));
  NXDROP_TU::append_u16(pkt, 1);
  NXDROP_TU::append_u16(pkt, 1);
  NXDROP_TU::append_u16(pkt, 0);
  NXDROP_TU::append_u16(pkt, 0);
  NXDROP_TU::append_qname(pkt, "badopt.example");
  NXDROP_TU::append_u16(pkt, kDnsTypeA);
  NXDROP_TU::append_u16(pkt, kDnsClassIn);
  pkt.push_back(std::byte{0});
  NXDROP_TU::append_u16(pkt, kDnsTypeOpt);
  NXDROP_TU::append_u16(pkt, 1232);
  NXDROP_TU::append_u32(pkt, 0);
  NXDROP_TU::append_u16(pkt, 0);

  std::vector<std::byte> out(pkt.size() + 64);
  const auto stripped = strip_dns_opt_records(pkt, out);
  REQUIRE_FALSE(stripped.has_value());
  CHECK(stripped.error().code == ErrorCode::InvalidArgument);

  const auto q_wire = NXDROP_TU::make_query(0x5151, "badopt.example", kDnsTypeA, false);
  DnsQuestion q{};
  REQUIRE(parse_dns_query(q_wire, q).has_value());
  const auto shaped = shape_dns_response(pkt, q, out, ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = false});
  REQUIRE_FALSE(shaped.has_value());
  CHECK(shaped.error().code == ErrorCode::InvalidArgument);
}

TEST_CASE("shape_dns_response returns fitting TCP reply when no room remains for a new OPT", "[dns][edns][tcp]") {
  const auto resp = NXDROP_TU::make_a_response(0x6161, "exact.example", 60, {1, 2, 3, 4}, false, false);
  const auto q_edns_wire = NXDROP_TU::make_query(0x6161, "exact.example", kDnsTypeA, true, false, 1232);
  DnsQuestion q_edns{};
  REQUIRE(parse_dns_query(q_edns_wire, q_edns).has_value());

  std::vector<std::byte> exact_buf(resp.size());
  const auto len =
      shape_dns_response(resp, q_edns, exact_buf, ResponseShapeOptions{.is_tcp = true, .emit_edns_opt = true});
  REQUIRE(len.has_value());
  CHECK(*len == resp.size());
  DnsHeader hdr{};
  REQUIRE(parse_dns_header(std::span<const std::byte>(exact_buf.data(), *len), hdr).has_value());
  CHECK(hdr.arcount == 0);
  CHECK((hdr.flags & kDnsFlagTc) == 0);
}

TEST_CASE("Oversized >4096B UDP $dnsrewrite reply truncates with TC=1 instead of dropping",
          "[dns][rewrite][truncation]") {
  RuleStore rule_store;
  RuleCompiler compiler;
  std::string rules;
  for (int i = 0; i < 20; ++i) {
    rules += "||huge-rw.example^$dnsrewrite=NOERROR;TXT;";
    rules += std::string(240, static_cast<char>('a' + (i % 26)));
    rules += '\n';
  }
  compiler.add_list(rules, 0);
  rule_store.publish(compiler.build(1));

  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());
  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {*lo_zero},
      .upstream_timeout_ms = 500,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = false,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .preference = IoBackendPreference::Epoll},
      },
      *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();
  std::thread server_thread([&] { server->run(); });

  const auto udp_resp =
      NXDROP_TU::udp_exchange(server_addr, NXDROP_TU::make_query(0x7101, "huge-rw.example", kDnsTypeTxt, false));
  CHECK(udp_resp.size() <= kMinUdpDnsPacketSize);
  DnsHeader hdr{};
  REQUIRE(parse_dns_header(udp_resp, hdr).has_value());
  CHECK((hdr.flags & kDnsFlagTc) != 0);
  CHECK(hdr.ancount > 0);
  CHECK(hdr.ancount < 20);
  CHECK(hdr.arcount == 0);
  CHECK(extract_min_ttl(udp_resp).has_value());

  server->stop();
  server_thread.join();
}
