// SPDX-License-Identifier: BSD-3-Clause

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <dns/DnsMessage.hpp>
#include <dns/DnsServer.hpp>
#include <io/IoBackend.hpp>
#include <io/SocketUtil.hpp>
#include <memory>
#include <mutex>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <poll.h>
#include <resolver/ForwardingResolver.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleEngine.hpp>
#include <span>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <transport/ConnectionPool.hpp>
#include <transport/DnsTransport.hpp>
#include <transport/EncryptedListener.hpp>
#include <transport/UpstreamEndpoint.hpp>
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

std::vector<std::byte> make_query(std::uint16_t id, std::string_view name, std::uint16_t qtype = kDnsTypeA) {
  std::vector<std::byte> pkt;
  append_u16(pkt, id);
  append_u16(pkt, kDnsFlagRd);
  append_u16(pkt, 1);
  append_u16(pkt, 0);
  append_u16(pkt, 0);
  append_u16(pkt, 0);
  append_qname(pkt, name);
  append_u16(pkt, qtype);
  append_u16(pkt, kDnsClassIn);
  return pkt;
}

std::vector<std::byte> make_a_response(std::uint16_t id, std::string_view name, std::uint32_t ttl,
                                       std::array<std::uint8_t, 4> ip) {
  std::vector<std::byte> pkt;
  const auto flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | kDnsFlagRd | kDnsFlagRa);
  append_u16(pkt, id);
  append_u16(pkt, flags);
  append_u16(pkt, 1);
  append_u16(pkt, 1);
  append_u16(pkt, 0);
  append_u16(pkt, 0);
  append_qname(pkt, name);
  append_u16(pkt, kDnsTypeA);
  append_u16(pkt, kDnsClassIn);

  append_u16(pkt, 0xC00CU);
  append_u16(pkt, kDnsTypeA);
  append_u16(pkt, kDnsClassIn);
  append_u32(pkt, ttl);
  append_u16(pkt, 4);
  for (const std::uint8_t b : ip) {
    pkt.push_back(static_cast<std::byte>(b));
  }
  return pkt;
}

TlsCredentials generate_ephemeral_self_signed_tls() {
  struct EvpPkeyDel {
    void operator()(EVP_PKEY *k) const noexcept { EVP_PKEY_free(k); }
  };
  struct X509Del {
    void operator()(X509 *x) const noexcept { X509_free(x); }
  };
  struct BioDel {
    void operator()(BIO *b) const noexcept { BIO_free(b); }
  };

  const std::unique_ptr<EVP_PKEY, EvpPkeyDel> pkey(EVP_EC_gen("P-256"));
  REQUIRE(pkey != nullptr);

  const std::unique_ptr<X509, X509Del> x509(X509_new());
  REQUIRE(x509 != nullptr);
  REQUIRE(X509_set_version(x509.get(), 2) == 1);
  REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(x509.get()), 1) == 1);
  REQUIRE(X509_gmtime_adj(X509_getm_notBefore(x509.get()), 0) != nullptr);
  REQUIRE(X509_gmtime_adj(X509_getm_notAfter(x509.get()), 86400) != nullptr);
  REQUIRE(X509_set_pubkey(x509.get(), pkey.get()) == 1);

  struct X509NameDel {
    void operator()(X509_NAME *n) const noexcept { X509_NAME_free(n); }
  };

  const std::unique_ptr<X509_NAME, X509NameDel> name(X509_NAME_new());
  REQUIRE(name != nullptr);
  const auto *cn = reinterpret_cast<const unsigned char *>("localhost");
  REQUIRE(X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, cn, -1, -1, 0) == 1);
  REQUIRE(X509_set_subject_name(x509.get(), name.get()) == 1);
  REQUIRE(X509_set_issuer_name(x509.get(), name.get()) == 1);
  REQUIRE(X509_sign(x509.get(), pkey.get(), EVP_sha256()) > 0);

  const std::unique_ptr<BIO, BioDel> cert_bio(BIO_new(BIO_s_mem()));
  const std::unique_ptr<BIO, BioDel> key_bio(BIO_new(BIO_s_mem()));
  REQUIRE(PEM_write_bio_X509(cert_bio.get(), x509.get()) == 1);
  REQUIRE(PEM_write_bio_PrivateKey(key_bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1);

  char *cert_ptr = nullptr;
  const long cert_len = BIO_get_mem_data(cert_bio.get(), &cert_ptr);
  char *key_ptr = nullptr;
  const long key_len = BIO_get_mem_data(key_bio.get(), &key_ptr);
  REQUIRE(cert_len > 0);
  REQUIRE(key_len > 0);

  return TlsCredentials{
      .cert_pem_file = {},
      .key_pem_file = {},
      .cert_pem_data = std::string(cert_ptr, static_cast<std::size_t>(cert_len)),
      .key_pem_data = std::string(key_ptr, static_cast<std::size_t>(key_len)),
  };
}

struct MockAnswerHandler {
  std::array<std::uint8_t, 4> ip{198, 51, 100, 77};
  std::atomic<int> hits{0};

  static Result<std::size_t> handle(void *ctx, std::span<const std::byte> query_wire, const SocketAddr & /*peer*/,
                                    std::span<std::byte> response_buf) {
    auto *self = static_cast<MockAnswerHandler *>(ctx);
    DnsQuestion q{};
    if (const auto st = parse_dns_query(query_wire, q); !st) {
      return std::unexpected(st.error());
    }
    self->hits.fetch_add(1, std::memory_order_relaxed);
    const auto resp = make_a_response(q.id, q.qname(), 60, self->ip);
    if (resp.size() > response_buf.size()) {
      return std::unexpected(Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "buf too small"});
    }
    std::memcpy(response_buf.data(), resp.data(), resp.size());
    return resp.size();
  }
};

struct MockUdpUpstream {
  int fd{-1};
  SocketAddr addr{};
  std::array<std::uint8_t, 4> ip{198, 51, 100, 1};
  std::atomic<int> delay_ms{0};
  std::atomic<bool> drop_all{false};
  std::atomic<int> hits{0};
  std::atomic<bool> stop_flag{false};
  std::thread worker;

  explicit MockUdpUpstream(std::array<std::uint8_t, 4> answer_ip, int initial_delay_ms = 0, bool initial_drop = false)
      : ip(answer_ip), delay_ms(initial_delay_ms), drop_all(initial_drop) {
    const auto lo = SocketAddr::from_ipv4("127.0.0.1", 0);
    REQUIRE(lo.has_value());
    const auto fd_res = create_udp_socket(*lo, false);
    REQUIRE(fd_res.has_value());
    fd = *fd_res;
    const auto bound = get_bound_addr(fd);
    REQUIRE(bound.has_value());
    addr = *bound;

    worker = std::thread([this] {
      std::array<std::byte, 4096> buf{};
      while (!stop_flag.load(std::memory_order_relaxed)) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, 10) <= 0) {
          continue;
        }
        SocketAddr client{};
        client.len = sizeof(client.storage);
        const ssize_t n = ::recvfrom(fd, buf.data(), buf.size(), 0, client.raw(), &client.len);
        if (n <= 0) {
          continue;
        }
        DnsQuestion q{};
        if (!parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
          continue;
        }
        hits.fetch_add(1, std::memory_order_relaxed);
        if (drop_all.load(std::memory_order_relaxed)) {
          continue;
        }
        const int d = delay_ms.load(std::memory_order_relaxed);
        if (d > 0) {
          std::this_thread::sleep_for(std::chrono::milliseconds(d));
        }
        const auto resp = make_a_response(q.id, q.qname(), 60, ip);
        (void)::sendto(fd, resp.data(), resp.size(), 0, client.raw(), client.len);
      }
    });
  }

  ~MockUdpUpstream() {
    stop_flag.store(true, std::memory_order_relaxed);
    if (worker.joinable()) {
      worker.join();
    }
    if (fd >= 0) {
      ::close(fd);
    }
  }
  MockUdpUpstream(const MockUdpUpstream &) = delete;
  MockUdpUpstream &operator=(const MockUdpUpstream &) = delete;
  MockUdpUpstream(MockUdpUpstream &&) = delete;
  MockUdpUpstream &operator=(MockUdpUpstream &&) = delete;
};

} // namespace NXDROP_TU
} // namespace

TEST_CASE("parse_upstream_url parses all transport schemes, IPv6, custom ports, and paths", "[transport][url]") {
  const auto u1 = parse_upstream_url("udp://1.1.1.1");
  REQUIRE(u1.has_value());
  REQUIRE(u1->proto == TransportProto::Udp);
  REQUIRE(u1->host == "1.1.1.1");
  REQUIRE(u1->port == 53);
  REQUIRE(u1->addr.valid());

  const auto u2 = parse_upstream_url("tcp://8.8.8.8:5353");
  REQUIRE(u2.has_value());
  REQUIRE(u2->proto == TransportProto::Tcp);
  REQUIRE(u2->host == "8.8.8.8");
  REQUIRE(u2->port == 5353);

  const auto u3 = parse_upstream_url("tls://dns.quad9.net");
  REQUIRE(u3.has_value());
  REQUIRE(u3->proto == TransportProto::DoT);
  REQUIRE(u3->host == "dns.quad9.net");
  REQUIRE(u3->port == 853);

  const auto u4 = parse_upstream_url("https://[2606:4700:4700::1111]:8443/custom-dns");
  REQUIRE(u4.has_value());
  REQUIRE(u4->proto == TransportProto::DoH);
  REQUIRE(u4->host == "2606:4700:4700::1111");
  REQUIRE(u4->port == 8443);
  REQUIRE(u4->path == "/custom-dns");
  REQUIRE(u4->addr.valid());

  const auto u5 = parse_upstream_url("quic://dns.adguard-dns.com");
  REQUIRE(u5.has_value());
  REQUIRE(u5->proto == TransportProto::DoQ);
  REQUIRE(u5->port == 853);

  const auto u6 = parse_upstream_url("h3://dns.google/dns-query");
  REQUIRE(u6.has_value());
  REQUIRE(u6->proto == TransportProto::DoH3);
  REQUIRE(u6->host == "dns.google");
  REQUIRE(u6->port == 443);
  REQUIRE(u6->path == "/dns-query");

  REQUIRE_FALSE(parse_upstream_url("").has_value());
  REQUIRE_FALSE(parse_upstream_url("ftp://1.1.1.1").has_value());
  REQUIRE_FALSE(parse_upstream_url("tls://1.1.1.1:99999").has_value());
  REQUIRE_FALSE(parse_upstream_url("https://[::1").has_value());
}

TEST_CASE("Localhost round-trip integration tests for TCP, DoT, DoH (H2), DoQ, and DoH3", "[transport][e2e]") {
  const TlsCredentials creds = NXDROP_TU::generate_ephemeral_self_signed_tls();
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  const std::array<TransportProto, 5> protos = {
      TransportProto::Tcp, TransportProto::DoT, TransportProto::DoH, TransportProto::DoQ, TransportProto::DoH3,
  };

  for (const TransportProto proto : protos) {
    DYNAMIC_SECTION("Transport " << transport_proto_name(proto)) {
      NXDROP_TU::MockAnswerHandler mock;
      const EncryptedListenerConfig lcfg{
          .proto = proto,
          .bind_addr = *lo_zero,
          .reuse_port = true,
          .tls = (proto == TransportProto::Tcp) ? TlsCredentials{} : creds,
          .doh_path = "/dns-query",
          .io_timeout_ms = 2000,
      };
      auto listener_res = EncryptedListener::create(lcfg, &NXDROP_TU::MockAnswerHandler::handle, &mock);
      REQUIRE(listener_res.has_value());
      auto listener = std::move(*listener_res);

      std::thread srv_thread([&] { listener->run(); });
      struct StopJoin {
        EncryptedListener *l;
        std::thread *t;
        ~StopJoin() {
          l->stop();
          if (t->joinable()) {
            t->join();
          }
        }
      };
      const StopJoin guard{.l = listener.get(), .t = &srv_thread};

      const UpstreamEndpoint ep =
          UpstreamEndpoint::from_socket_addr(listener->bound_addr(), proto, "localhost", "/dns-query", true);
      const auto txid = static_cast<std::uint16_t>(0x3000U + static_cast<std::uint16_t>(proto));
      const auto query = NXDROP_TU::make_query(txid, "encrypted.example.com");

      const auto resp_res = exchange_dns(ep, query, txid, 3000);
      REQUIRE(resp_res.has_value());

      DnsHeader hdr{};
      REQUIRE(parse_dns_header(*resp_res, hdr).has_value());
      REQUIRE(hdr.id == txid);
      REQUIRE((hdr.flags & kDnsFlagQr) != 0);
      REQUIRE(hdr.ancount == 1);
      REQUIRE(resp_res->size() >= 4);
      REQUIRE(std::to_integer<std::uint8_t>((*resp_res)[resp_res->size() - 4]) == 198);
      REQUIRE(std::to_integer<std::uint8_t>((*resp_res)[resp_res->size() - 1]) == 77);
      REQUIRE(mock.hits.load() == 1);
    }
  }
}

TEST_CASE("DnsServer hosts inbound encrypted listeners with RuleStore blocking", "[transport][server]") {
  const TlsCredentials creds = NXDROP_TU::generate_ephemeral_self_signed_tls();
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  NXDROP_TU::MockUdpUpstream upstream({203, 0, 113, 55});
  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {upstream.addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||blocked.example.com^\n", 0);
  rule_store.publish(compiler.build(1));

  const DnsServerConfig srv_cfg{
      .bind_addr = *lo_zero,
      .reuse_port = true,
      .block_mode = BlockMode::NullIp,
      .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
      .encrypted_listeners =
          {
              EncryptedListenerConfig{.proto = TransportProto::DoT, .bind_addr = *lo_zero, .tls = creds},
              EncryptedListenerConfig{.proto = TransportProto::DoH3, .bind_addr = *lo_zero, .tls = creds},
          },
  };

  auto server_res = DnsServer::create(srv_cfg, *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  REQUIRE(server->encrypted_listeners().size() == 2);

  std::thread srv_thread([&] { server->run(); });

  const UpstreamEndpoint dot_ep = UpstreamEndpoint::from_socket_addr(
      server->encrypted_listeners()[0]->bound_addr(), TransportProto::DoT, "localhost", "/dns-query", true);
  const UpstreamEndpoint doh3_ep = UpstreamEndpoint::from_socket_addr(
      server->encrypted_listeners()[1]->bound_addr(), TransportProto::DoH3, "localhost", "/dns-query", true);

  // Allowed query over DoT forwards to upstream.
  const auto q_ok = NXDROP_TU::make_query(0x5001, "ok.example.com");
  const auto r_ok = exchange_dns(dot_ep, q_ok, 0x5001, 3000);
  REQUIRE(r_ok.has_value());
  REQUIRE(std::to_integer<std::uint8_t>((*r_ok)[r_ok->size() - 1]) == 55);

  // Blocked query over DoH3 returns 0.0.0.0 without hitting upstream.
  const auto q_blk = NXDROP_TU::make_query(0x5002, "blocked.example.com");
  const auto r_blk = exchange_dns(doh3_ep, q_blk, 0x5002, 3000);
  REQUIRE(r_blk.has_value());
  for (std::size_t i = r_blk->size() - 4; i < r_blk->size(); ++i) {
    REQUIRE((*r_blk)[i] == std::byte{0});
  }
  REQUIRE(upstream.hits.load() == 1);

  server->stop();
  srv_thread.join();
}

TEST_CASE("ForwardingResolver EWMA Fastest prefers fast upstream and fails over", "[resolver][policy]") {
  NXDROP_TU::MockUdpUpstream slow_up({198, 51, 100, 10}, 60);
  NXDROP_TU::MockUdpUpstream fast_up({198, 51, 100, 20}, 0);

  auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
      .upstreams = {slow_up.addr, fast_up.addr},
      .upstream_timeout_ms = 250,
      .cache_config = DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 64},
      .policy = UpstreamPolicy::Fastest,
  });
  REQUIRE(resolver_res.has_value());
  auto resolver = std::move(*resolver_res);
  REQUIRE(resolver->policy() == UpstreamPolicy::Fastest);

  // First two distinct queries probe each upstream once (slow then fast).
  const auto q1 = NXDROP_TU::make_query(0x6001, "probe1.example.com");
  REQUIRE(resolver->resolve(DnsQueryView{.wire = q1}).sync_wait().has_value());
  const auto q2 = NXDROP_TU::make_query(0x6002, "probe2.example.com");
  REQUIRE(resolver->resolve(DnsQueryView{.wire = q2}).sync_wait().has_value());
  REQUIRE(slow_up.hits.load() == 1);
  REQUIRE(fast_up.hits.load() == 1);

  // Subsequent distinct queries must prefer fast_up.
  for (int i = 0; i < 4; ++i) {
    const auto q =
        NXDROP_TU::make_query(static_cast<std::uint16_t>(0x6100 + i), "fast" + std::to_string(i) + ".example.com");
    const auto r = resolver->resolve(DnsQueryView{.wire = q}).sync_wait();
    REQUIRE(r.has_value());
    REQUIRE(std::to_integer<std::uint8_t>(r->wire.back()) == 20);
  }
  REQUIRE(slow_up.hits.load() == 1);
  REQUIRE(fast_up.hits.load() == 5);

  // Now fail fast_up -> must fail over automatically to slow_up.
  fast_up.drop_all.store(true, std::memory_order_relaxed);
  const auto q_failover = NXDROP_TU::make_query(0x6200, "failover.example.com");
  const auto r_failover = resolver->resolve(DnsQueryView{.wire = q_failover}).sync_wait();
  REQUIRE(r_failover.has_value());
  REQUIRE(std::to_integer<std::uint8_t>(r_failover->wire.back()) == 10);
  REQUIRE(slow_up.hits.load() == 2);
}

TEST_CASE("ForwardingResolver Parallel racing beats stalled upstream", "[resolver][policy]") {
  NXDROP_TU::MockUdpUpstream stalled_up({198, 51, 100, 30}, 0, true);
  NXDROP_TU::MockUdpUpstream fast_up({198, 51, 100, 40}, 0, false);

  auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
      .upstreams = {stalled_up.addr, fast_up.addr},
      .upstream_timeout_ms = 500,
      .cache_config = DnsCacheConfig{},
      .policy = UpstreamPolicy::Parallel,
  });
  REQUIRE(resolver_res.has_value());
  auto resolver = std::move(*resolver_res);

  const auto t0 = std::chrono::steady_clock::now();
  const auto q = NXDROP_TU::make_query(0x7001, "race.example.com");
  const auto r = resolver->resolve(DnsQueryView{.wire = q}).sync_wait();
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

  REQUIRE(r.has_value());
  REQUIRE(std::to_integer<std::uint8_t>(r->wire.back()) == 40);
  REQUIRE(elapsed_ms < 250);
}

TEST_CASE("ForwardingResolver RoundRobin, live set_policy, and conditional forwarding", "[resolver][policy]") {
  NXDROP_TU::MockUdpUpstream up_a({198, 51, 100, 1});
  NXDROP_TU::MockUdpUpstream up_b({198, 51, 100, 2});
  NXDROP_TU::MockUdpUpstream lan_up({192, 168, 1, 50});

  auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
      .upstreams = {up_a.addr, up_b.addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{},
      .policy = UpstreamPolicy::RoundRobin,
      .conditional_rules =
          {
              ConditionalRule{.domain_suffix = ".lan", .upstreams = {lan_up.addr}},
          },
  });
  REQUIRE(resolver_res.has_value());
  auto resolver = std::move(*resolver_res);

  // Conditional forwarding for .lan routes exclusively to lan_up.
  const auto q_lan = NXDROP_TU::make_query(0x8001, "router.lan");
  const auto r_lan = resolver->resolve(DnsQueryView{.wire = q_lan}).sync_wait();
  REQUIRE(r_lan.has_value());
  REQUIRE(std::to_integer<std::uint8_t>(r_lan->wire.back()) == 50);
  REQUIRE(lan_up.hits.load() == 1);
  REQUIRE(up_a.hits.load() == 0);
  REQUIRE(up_b.hits.load() == 0);

  // RoundRobin distributes 6 distinct default-pool queries evenly (3 each).
  for (int i = 0; i < 6; ++i) {
    const auto q =
        NXDROP_TU::make_query(static_cast<std::uint16_t>(0x8100 + i), "rr" + std::to_string(i) + ".example.com");
    const auto r = resolver->resolve(DnsQueryView{.wire = q}).sync_wait();
    REQUIRE(r.has_value());
  }
  REQUIRE(up_a.hits.load() == 3);
  REQUIRE(up_b.hits.load() == 3);

  // Live atomic policy switch.
  resolver->set_policy(UpstreamPolicy::Parallel);
  REQUIRE(resolver->policy() == UpstreamPolicy::Parallel);
  resolver->set_policy(UpstreamPolicy::Fastest);
  REQUIRE(resolver->policy() == UpstreamPolicy::Fastest);
}

TEST_CASE("ConnectionPool reuses persistent TCP, DoT, and DoH connections and reconnects on server restart",
          "[transport][pool]") {
  const TlsCredentials creds = NXDROP_TU::generate_ephemeral_self_signed_tls();
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  const std::array<TransportProto, 3> protos = {
      TransportProto::Tcp,
      TransportProto::DoT,
      TransportProto::DoH,
  };

  for (const TransportProto proto : protos) {
    DYNAMIC_SECTION("Pooled transport " << transport_proto_name(proto)) {
      NXDROP_TU::MockAnswerHandler mock;
      const EncryptedListenerConfig lcfg{
          .proto = proto,
          .bind_addr = *lo_zero,
          .reuse_port = true,
          .tls = (proto == TransportProto::Tcp) ? TlsCredentials{} : creds,
          .doh_path = "/dns-query",
          .io_timeout_ms = 2000,
      };
      auto listener_res = EncryptedListener::create(lcfg, &NXDROP_TU::MockAnswerHandler::handle, &mock);
      REQUIRE(listener_res.has_value());
      auto listener = std::move(*listener_res);
      const SocketAddr bound = listener->bound_addr();

      std::thread srv_thread([&] { listener->run(); });

      const UpstreamEndpoint ep = UpstreamEndpoint::from_socket_addr(bound, proto, "localhost", "/dns-query", true);
      auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
          .upstreams = {ep},
          .upstream_timeout_ms = 2000,
          .cache_config = DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 64},
          .connection_pool_config = ConnectionPoolConfig{.max_idle_per_endpoint = 4, .idle_timeout_ms = 30000},
      });
      REQUIRE(resolver_res.has_value());
      auto resolver = std::move(*resolver_res);

      // Send 3 sequential distinct queries (cache misses) -> 1 connection created, 2 reused.
      for (int i = 0; i < 3; ++i) {
        const auto txid = static_cast<std::uint16_t>(0x9000 + i);
        const auto q = NXDROP_TU::make_query(txid, "pool" + std::to_string(i) + ".example.com");
        const auto r = resolver->resolve(DnsQueryView{.wire = q}).sync_wait();
        REQUIRE(r.has_value());
        DnsHeader hdr{};
        REQUIRE(parse_dns_header(r->wire, hdr).has_value());
        REQUIRE(hdr.id == txid);
      }

      const ConnectionPoolStats mid_stats = resolver->connection_pool_stats();
      REQUIRE(mid_stats.connections_created == 1);
      REQUIRE(mid_stats.connections_reused == 2);
      REQUIRE(mock.hits.load() == 3);

      // Restart the listener on the same bound port to simulate idle peer closure / server restart.
      listener->stop();
      srv_thread.join();
      listener.reset();

      EncryptedListenerConfig restart_cfg = lcfg;
      restart_cfg.bind_addr = bound;
      auto listener2_res = EncryptedListener::create(restart_cfg, &NXDROP_TU::MockAnswerHandler::handle, &mock);
      REQUIRE(listener2_res.has_value());
      auto listener2 = std::move(*listener2_res);
      std::thread srv_thread2([&] { listener2->run(); });

      // 4th query transparently discards the stale pooled connection and reconnects once.
      const auto q4 = NXDROP_TU::make_query(0x9003, "reconnect.example.com");
      const auto r4 = resolver->resolve(DnsQueryView{.wire = q4}).sync_wait();
      REQUIRE(r4.has_value());
      DnsHeader hdr4{};
      REQUIRE(parse_dns_header(r4->wire, hdr4).has_value());
      REQUIRE(hdr4.id == 0x9003);

      const ConnectionPoolStats after_stats = resolver->connection_pool_stats();
      REQUIRE(after_stats.connections_created == 2);
      REQUIRE(after_stats.reconnect_retries == 1);
      REQUIRE(mock.hits.load() == 4);

      listener2->stop();
      srv_thread2.join();
    }
  }
}

TEST_CASE("DnsServer dispatches UDP cache misses asynchronously without blocking concurrent queries",
          "[dns][server][async]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  NXDROP_TU::MockUdpUpstream slow_up({198, 51, 100, 99}, 250);
  NXDROP_TU::MockUdpUpstream fast_up({198, 51, 100, 88}, 0);

  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {fast_up.addr},
      .upstream_timeout_ms = 2000,
      .cache_config = DnsCacheConfig{},
      .conditional_rules =
          {
              ConditionalRule{.domain_suffix = ".slow.example", .upstreams = {slow_up.addr}},
          },
  });
  REQUIRE(resolver_res.has_value());

  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||blocked.example^\n", 0);
  rule_store.publish(compiler.build(1));

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = true,
          .block_mode = BlockMode::NullIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
          .async_workers = 4,
      },
      *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();

  std::thread srv_thread([&] { server->run(); });

  const int slow_sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  const int fast_sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  const int blk_sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  REQUIRE(slow_sock >= 0);
  REQUIRE(fast_sock >= 0);
  REQUIRE(blk_sock >= 0);

  const auto q_slow = NXDROP_TU::make_query(0xA101, "wait.slow.example");
  const auto q_fast = NXDROP_TU::make_query(0xA102, "quick.example.com");
  const auto q_blk = NXDROP_TU::make_query(0xA103, "blocked.example");

  const auto t0 = std::chrono::steady_clock::now();
  REQUIRE(::sendto(slow_sock, q_slow.data(), q_slow.size(), 0, server_addr.raw(), server_addr.len) ==
          static_cast<ssize_t>(q_slow.size()));
  // Give the server loop a brief moment to accept q_slow before sending q_fast and q_blk.
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  REQUIRE(::sendto(fast_sock, q_fast.data(), q_fast.size(), 0, server_addr.raw(), server_addr.len) ==
          static_cast<ssize_t>(q_fast.size()));
  REQUIRE(::sendto(blk_sock, q_blk.data(), q_blk.size(), 0, server_addr.raw(), server_addr.len) ==
          static_cast<ssize_t>(q_blk.size()));

  const auto recv_with_timeout = [](int fd, int timeout_ms) {
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    REQUIRE(::poll(&pfd, 1, timeout_ms) == 1);
    std::array<std::byte, 4096> buf{};
    const ssize_t n = ::recvfrom(fd, buf.data(), buf.size(), 0, nullptr, nullptr);
    REQUIRE(std::cmp_greater_equal(n, kDnsHeaderSize));
    return std::vector<std::byte>(buf.begin(), buf.begin() + n);
  };

  // Both fast and blocked queries must complete well before slow_up's 250ms delay.
  const auto r_blk = recv_with_timeout(blk_sock, 150);
  const auto r_fast = recv_with_timeout(fast_sock, 150);
  const auto fast_elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  REQUIRE(fast_elapsed_ms < 180);
  REQUIRE(std::to_integer<std::uint8_t>(r_blk.back()) == 0);
  REQUIRE(std::to_integer<std::uint8_t>(r_fast.back()) == 88);

  // Slow query also completes cleanly.
  const auto r_slow = recv_with_timeout(slow_sock, 1000);
  REQUIRE(std::to_integer<std::uint8_t>(r_slow.back()) == 99);

  ::close(slow_sock);
  ::close(fast_sock);
  ::close(blk_sock);
  server->stop();
  srv_thread.join();
}

TEST_CASE("EncryptedListener serves DNS responses larger than 4096 bytes over TCP and DoT", "[transport][large]") {
  const TlsCredentials creds = NXDROP_TU::generate_ephemeral_self_signed_tls();
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  struct LargeTxtHandler {
    static Result<std::size_t> handle(void * /*ctx*/, std::span<const std::byte> query_wire,
                                      const SocketAddr & /*peer*/, std::span<std::byte> response_buf) {
      DnsQuestion q{};
      if (const auto st = parse_dns_query(query_wire, q); !st) {
        return std::unexpected(st.error());
      }
      std::vector<std::byte> pkt;
      pkt.reserve(5400);
      const auto flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | kDnsFlagRd | kDnsFlagRa);
      NXDROP_TU::append_u16(pkt, q.id);
      NXDROP_TU::append_u16(pkt, flags);
      NXDROP_TU::append_u16(pkt, 1);
      NXDROP_TU::append_u16(pkt, 1);
      NXDROP_TU::append_u16(pkt, 0);
      NXDROP_TU::append_u16(pkt, 0);
      NXDROP_TU::append_qname(pkt, q.qname());
      NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
      NXDROP_TU::append_u16(pkt, kDnsClassIn);

      // Build a 5000-byte TXT RR composed of 25-byte character-strings (200 * 26 = 5200 bytes RDATA).
      constexpr std::uint16_t kChunkCount = 200;
      constexpr std::uint8_t kChunkLen = 25;
      constexpr std::uint16_t kRdLen = kChunkCount * (1U + kChunkLen);
      NXDROP_TU::append_u16(pkt, 0xC00CU);
      NXDROP_TU::append_u16(pkt, kDnsTypeTxt);
      NXDROP_TU::append_u16(pkt, kDnsClassIn);
      NXDROP_TU::append_u32(pkt, 60);
      NXDROP_TU::append_u16(pkt, kRdLen);
      for (std::uint16_t c = 0; c < kChunkCount; ++c) {
        pkt.push_back(static_cast<std::byte>(kChunkLen));
        for (std::uint8_t j = 0; j < kChunkLen; ++j) {
          pkt.push_back(static_cast<std::byte>('A' + ((c + j) % 26)));
        }
      }

      if (pkt.size() > response_buf.size()) {
        return std::unexpected(Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "buf too small"});
      }
      std::memcpy(response_buf.data(), pkt.data(), pkt.size());
      return pkt.size();
    }
  };

  const std::array<TransportProto, 2> protos = {TransportProto::Tcp, TransportProto::DoT};
  for (const TransportProto proto : protos) {
    DYNAMIC_SECTION("Large DNS response over " << transport_proto_name(proto)) {
      const EncryptedListenerConfig lcfg{
          .proto = proto,
          .bind_addr = *lo_zero,
          .reuse_port = true,
          .tls = (proto == TransportProto::Tcp) ? TlsCredentials{} : creds,
          .doh_path = "/dns-query",
          .io_timeout_ms = 2000,
      };
      auto listener_res = EncryptedListener::create(lcfg, &LargeTxtHandler::handle, nullptr);
      REQUIRE(listener_res.has_value());
      auto listener = std::move(*listener_res);

      std::thread srv_thread([&] { listener->run(); });
      struct StopJoin {
        EncryptedListener *l;
        std::thread *t;
        ~StopJoin() {
          l->stop();
          if (t->joinable()) {
            t->join();
          }
        }
      };
      const StopJoin guard{.l = listener.get(), .t = &srv_thread};

      const UpstreamEndpoint ep =
          UpstreamEndpoint::from_socket_addr(listener->bound_addr(), proto, "localhost", "/dns-query", true);
      const auto txid = static_cast<std::uint16_t>(0xB000U + static_cast<std::uint16_t>(proto));
      const auto query = NXDROP_TU::make_query(txid, "large-dnssec.example.com", kDnsTypeTxt);

      const auto resp_res = exchange_dns(ep, query, txid, 3000);
      REQUIRE(resp_res.has_value());
      CHECK(resp_res->size() > 5000U);
      DnsHeader hdr{};
      REQUIRE(parse_dns_header(*resp_res, hdr).has_value());
      CHECK(hdr.id == txid);
      CHECK(hdr.ancount == 1);
    }
  }
}

TEST_CASE("ForwardingResolver falls back to fallback upstreams only when all primaries fail", "[resolver][fallback]") {
  NXDROP_TU::MockUdpUpstream primary_up({198, 51, 100, 10});
  NXDROP_TU::MockUdpUpstream fallback_up({198, 51, 100, 99});

  auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
      .upstreams = {primary_up.addr},
      .upstream_timeout_ms = 120,
      .cache_config = DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 64},
      .policy = UpstreamPolicy::Fastest,
      .fallbacks = {fallback_up.addr},
  });
  REQUIRE(resolver_res.has_value());
  auto resolver = std::move(*resolver_res);

  // 1. Primary succeeds -> fallback must NOT be queried.
  const auto q1 = NXDROP_TU::make_query(0xC001, "primary-ok.example.com");
  const auto r1 = resolver->resolve(DnsQueryView{.wire = q1}).sync_wait();
  REQUIRE(r1.has_value());
  REQUIRE(std::to_integer<std::uint8_t>(r1->wire.back()) == 10);
  CHECK(primary_up.hits.load() == 1);
  CHECK(fallback_up.hits.load() == 0);

  // Verify upstream_health exposes both primary and fallback with fallback flag.
  const auto health1 = resolver->upstream_health();
  REQUIRE(health1.size() == 2);
  CHECK_FALSE(health1[0].fallback);
  CHECK(health1[0].healthy);
  CHECK(health1[1].fallback);
  CHECK(health1[1].healthy);

  // 2. Primary fails -> automatically falls back to fallback_up.
  primary_up.drop_all.store(true);
  const auto q2 = NXDROP_TU::make_query(0xC002, "fallback-used.example.com");
  const auto r2 = resolver->resolve(DnsQueryView{.wire = q2}).sync_wait();
  REQUIRE(r2.has_value());
  REQUIRE(std::to_integer<std::uint8_t>(r2->wire.back()) == 99);
  CHECK(fallback_up.hits.load() == 1);

  const auto health2 = resolver->upstream_health();
  REQUIRE(health2.size() == 2);
  CHECK_FALSE(health2[0].healthy);
  CHECK(health2[0].consecutive_failures >= 1);
  CHECK(health2[1].fallback);
  CHECK(health2[1].healthy);
  CHECK(health2[1].samples == 1);

  // 3. Primary recovers -> fallback is not queried again.
  primary_up.drop_all.store(false);
  const auto q3 = NXDROP_TU::make_query(0xC003, "primary-recovered.example.com");
  const auto r3 = resolver->resolve(DnsQueryView{.wire = q3}).sync_wait();
  REQUIRE(r3.has_value());
  REQUIRE(std::to_integer<std::uint8_t>(r3->wire.back()) == 10);
  CHECK(fallback_up.hits.load() == 1);
}

TEST_CASE("Bootstrap DNS resolves hostname-based upstreams via configured bootstrap servers",
          "[transport][bootstrap]") {
  // IP literal resolves directly without network I/O.
  const auto literal_res = resolve_hostname_via_bootstrap("127.0.0.1", 853, {}, 100);
  REQUIRE(literal_res.has_value());
  REQUIRE(literal_res->size() == 1);
  CHECK((*literal_res)[0].port() == 853);

  // Mock bootstrap DNS server returns 127.0.0.1 for "upstream.test".
  NXDROP_TU::MockUdpUpstream bootstrap_srv({127, 0, 0, 1});
  const NXDROP_TU::MockUdpUpstream mock_upstream({203, 0, 113, 42});

  const std::string url = "udp://upstream.test:" + std::to_string(mock_upstream.addr.port());
  const auto ep_res = parse_upstream_url(url);
  REQUIRE(ep_res.has_value());
  CHECK_FALSE(ep_res->addr.valid());
  CHECK(ep_res->host == "upstream.test");

  auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
      .upstreams = {*ep_res},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 64},
      .policy = UpstreamPolicy::Fastest,
      .bootstrap_servers = {bootstrap_srv.addr},
  });
  REQUIRE(resolver_res.has_value());
  auto resolver = std::move(*resolver_res);

  const auto q1 = NXDROP_TU::make_query(0xD001, "app1.example.com");
  const auto r1 = resolver->resolve(DnsQueryView{.wire = q1}).sync_wait();
  REQUIRE(r1.has_value());
  REQUIRE(std::to_integer<std::uint8_t>(r1->wire.back()) == 42);
  CHECK(bootstrap_srv.hits.load() == 1);
  CHECK(mock_upstream.hits.load() == 1);

  // Second query reuses the cached bootstrap resolution without hitting bootstrap_srv again.
  const auto q2 = NXDROP_TU::make_query(0xD002, "app2.example.com");
  const auto r2 = resolver->resolve(DnsQueryView{.wire = q2}).sync_wait();
  REQUIRE(r2.has_value());
  REQUIRE(std::to_integer<std::uint8_t>(r2->wire.back()) == 42);
  CHECK(bootstrap_srv.hits.load() == 1);
  CHECK(mock_upstream.hits.load() == 2);
}

TEST_CASE("ForwardingResolver attaches RFC 7871 ECS Option 8, guards private IPs, and isolates cache by subnet",
          "[resolver][ecs]") {
  const auto lo = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo.has_value());
  const auto fd_res = create_udp_socket(*lo, false);
  REQUIRE(fd_res.has_value());
  const int upstream_fd = *fd_res;
  const auto bound_res = get_bound_addr(upstream_fd);
  REQUIRE(bound_res.has_value());
  const SocketAddr upstream_addr = *bound_res;

  std::mutex capture_mu;
  std::vector<std::vector<std::byte>> captured_queries;
  std::atomic<bool> stop_flag{false};
  std::thread upstream_thread([&] {
    std::array<std::byte, 4096> buf{};
    while (!stop_flag.load(std::memory_order_relaxed)) {
      pollfd pfd{};
      pfd.fd = upstream_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 10) <= 0) {
        continue;
      }
      SocketAddr client{};
      client.len = sizeof(client.storage);
      const ssize_t n = ::recvfrom(upstream_fd, buf.data(), buf.size(), 0, client.raw(), &client.len);
      if (n <= 0) {
        continue;
      }
      const auto pkt = std::vector<std::byte>(buf.begin(), buf.begin() + n);
      DnsQuestion q{};
      if (!parse_dns_query(pkt, q)) {
        continue;
      }
      std::uint8_t last_octet = 9;
      {
        const std::scoped_lock lock(capture_mu);
        captured_queries.push_back(pkt);
        last_octet = static_cast<std::uint8_t>(captured_queries.size());
      }
      const auto resp = NXDROP_TU::make_a_response(q.id, q.qname(), 60, {203, 0, 113, last_octet});
      (void)::sendto(upstream_fd, resp.data(), resp.size(), 0, client.raw(), client.len);
    }
  });

  struct Cleanup {
    std::atomic<bool> &stop;
    std::thread &worker;
    int fd;
    ~Cleanup() {
      stop.store(true, std::memory_order_relaxed);
      if (worker.joinable()) {
        worker.join();
      }
      ::close(fd);
    }
  };
  const Cleanup cleanup{.stop = stop_flag, .worker = upstream_thread, .fd = upstream_fd};

  const auto parse_ip = [](std::string_view s) {
    const auto ip = IpAddr::parse(s);
    REQUIRE(ip.has_value());
    return *ip;
  };

  SECTION("public subnets attach masked ECS and isolate cache entries; private IPs omit ECS") {
    auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
        .upstreams = {upstream_addr},
        .upstream_timeout_ms = 1000,
        .cache_config = DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 64},
        .edns_client_subnet = true,
        .ecs_ipv4_prefix = 24,
        .ecs_ipv6_prefix = 56,
    });
    REQUIRE(resolver_res.has_value());
    auto resolver = std::move(*resolver_res);

    const auto q1 = NXDROP_TU::make_query(0xE001, "cdn.example.com");
    const auto r1 = resolver->resolve(DnsQueryView{.wire = q1, .client_ip = parse_ip("198.51.100.123")}).sync_wait();
    REQUIRE(r1.has_value());
    CHECK_FALSE(r1->from_cache);
    CHECK(std::to_integer<std::uint8_t>(r1->wire.back()) == 1);

    // Same /24 hits the cached entry.
    const auto q2 = NXDROP_TU::make_query(0xE002, "cdn.example.com");
    const auto r2 = resolver->resolve(DnsQueryView{.wire = q2, .client_ip = parse_ip("198.51.100.200")}).sync_wait();
    REQUIRE(r2.has_value());
    CHECK(r2->from_cache);
    CHECK(std::to_integer<std::uint8_t>(r2->wire.back()) == 1);

    // Different /24 misses cache and sends its own masked ECS.
    const auto q3 = NXDROP_TU::make_query(0xE003, "cdn.example.com");
    const auto r3 = resolver->resolve(DnsQueryView{.wire = q3, .client_ip = parse_ip("203.0.113.45")}).sync_wait();
    REQUIRE(r3.has_value());
    CHECK_FALSE(r3->from_cache);
    CHECK(std::to_integer<std::uint8_t>(r3->wire.back()) == 2);

    // Private LAN IP without ecs_custom_ip omits ECS completely.
    const auto q4 = NXDROP_TU::make_query(0xE004, "cdn.example.com");
    const auto r4 = resolver->resolve(DnsQueryView{.wire = q4, .client_ip = parse_ip("192.168.1.50")}).sync_wait();
    REQUIRE(r4.has_value());
    CHECK_FALSE(r4->from_cache);
    CHECK(std::to_integer<std::uint8_t>(r4->wire.back()) == 3);

    const std::scoped_lock lock(capture_mu);
    REQUIRE(captured_queries.size() == 3);

    const auto ecs1 = extract_edns_client_subnet(captured_queries[0]);
    REQUIRE(ecs1.has_value());
    CHECK(*ecs1 == make_ecs_subnet(parse_ip("198.51.100.0").bytes, false, 24));

    const auto ecs2 = extract_edns_client_subnet(captured_queries[1]);
    REQUIRE(ecs2.has_value());
    CHECK(*ecs2 == make_ecs_subnet(parse_ip("203.0.113.0").bytes, false, 24));

    const auto ecs3 = extract_edns_client_subnet(captured_queries[2]);
    REQUIRE(ecs3.has_value());
    CHECK_FALSE(ecs3->has_value());
  }

  SECTION("ecs_custom_ip supplies ECS for NATted private LAN clients") {
    auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
        .upstreams = {upstream_addr},
        .upstream_timeout_ms = 1000,
        .cache_config = DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 64},
        .edns_client_subnet = true,
        .ecs_ipv4_prefix = 24,
        .ecs_ipv6_prefix = 56,
        .ecs_custom_ip = parse_ip("198.51.100.77"),
    });
    REQUIRE(resolver_res.has_value());
    auto resolver = std::move(*resolver_res);

    const auto q = NXDROP_TU::make_query(0xE010, "nat.example.com");
    const auto r = resolver->resolve(DnsQueryView{.wire = q, .client_ip = parse_ip("192.168.1.50")}).sync_wait();
    REQUIRE(r.has_value());

    const std::scoped_lock lock(capture_mu);
    REQUIRE(captured_queries.size() == 1);
    const auto ecs = extract_edns_client_subnet(captured_queries[0]);
    REQUIRE(ecs.has_value());
    CHECK(*ecs == make_ecs_subnet(parse_ip("198.51.100.0").bytes, false, 24));
  }
}

TEST_CASE("select_io_backend honors explicit Epoll preference", "[io][backend]") {
  auto backend_res = select_io_backend(IoBackendConfig{
      .sq_entries = 64,
      .cq_entries = 128,
      .batch_size = 16,
      .prefer_io_uring = true,
      .preference = IoBackendPreference::Epoll,
  });
  REQUIRE(backend_res.has_value());
  CHECK(std::string_view(backend_res->name) == "epoll");
  backend_res->destroy(backend_res->ctx);
}

TEST_CASE("is_private_rdns_qname matches RFC1918, CGNAT, link-local, loopback, and IPv6 ULA/link-local",
          "[resolver][rdns]") {
  CHECK(is_private_rdns_qname("1.1.168.192.in-addr.arpa"));
  CHECK(is_private_rdns_qname("168.192.IN-ADDR.ARPA."));
  CHECK(is_private_rdns_qname("5.4.3.10.in-addr.arpa"));
  CHECK(is_private_rdns_qname("1.0.0.127.in-addr.arpa"));
  CHECK(is_private_rdns_qname("10.1.254.169.in-addr.arpa"));
  CHECK(is_private_rdns_qname("1.0.16.172.in-addr.arpa"));
  CHECK(is_private_rdns_qname("1.0.31.172.in-addr.arpa"));
  CHECK(is_private_rdns_qname("1.0.64.100.in-addr.arpa"));
  CHECK(is_private_rdns_qname("1.0.127.100.in-addr.arpa"));
  CHECK(is_private_rdns_qname("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa"));
  CHECK(is_private_rdns_qname("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa."));
  CHECK(is_private_rdns_qname("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa"));
  CHECK(is_private_rdns_qname("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.e.f.ip6.arpa"));

  CHECK_FALSE(is_private_rdns_qname("8.8.8.8.in-addr.arpa"));
  CHECK_FALSE(is_private_rdns_qname("1.0.15.172.in-addr.arpa"));
  CHECK_FALSE(is_private_rdns_qname("1.0.32.172.in-addr.arpa"));
  CHECK_FALSE(is_private_rdns_qname("1.0.63.100.in-addr.arpa"));
  CHECK_FALSE(is_private_rdns_qname("1.0.128.100.in-addr.arpa"));
  CHECK_FALSE(is_private_rdns_qname("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.e.f.ip6.arpa"));
  CHECK_FALSE(is_private_rdns_qname("example.com"));
  CHECK_FALSE(is_private_rdns_qname(""));
}

TEST_CASE("ForwardingResolver routes private PTR queries to private_rdns and resolves hostnames", "[resolver][rdns]") {
  const auto make_ptr_server = [](std::string_view hostname) {
    struct PtrServer {
      int fd{-1};
      SocketAddr addr{};
      std::atomic<bool> stop{false};
      std::atomic<int> hits{0};
      std::thread thr;

      ~PtrServer() {
        stop.store(true, std::memory_order_relaxed);
        if (thr.joinable()) {
          thr.join();
        }
        if (fd >= 0) {
          ::close(fd);
        }
      }
    };
    auto srv = std::make_unique<PtrServer>();
    const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
    REQUIRE(lo_zero.has_value());
    const auto fd_res = create_udp_socket(*lo_zero, false);
    REQUIRE(fd_res.has_value());
    srv->fd = *fd_res;
    const auto addr_res = get_bound_addr(srv->fd);
    REQUIRE(addr_res.has_value());
    srv->addr = *addr_res;

    const std::string target_name(hostname);
    srv->thr = std::thread([ptr = srv.get(), target_name] {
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
        std::vector<std::byte> resp;
        NXDROP_TU::append_u16(resp, q.id);
        NXDROP_TU::append_u16(resp, static_cast<std::uint16_t>(static_cast<unsigned>(kDnsFlagQr) |
                                                               static_cast<unsigned>(kDnsFlagRd) |
                                                               static_cast<unsigned>(kDnsFlagRa)));
        NXDROP_TU::append_u16(resp, 1);
        NXDROP_TU::append_u16(resp, 1);
        NXDROP_TU::append_u16(resp, 0);
        NXDROP_TU::append_u16(resp, 0);
        NXDROP_TU::append_qname(resp, q.qname());
        NXDROP_TU::append_u16(resp, q.qtype);
        NXDROP_TU::append_u16(resp, kDnsClassIn);
        NXDROP_TU::append_u16(resp, 0xC00CU);
        NXDROP_TU::append_u16(resp, kDnsTypePtr);
        NXDROP_TU::append_u16(resp, kDnsClassIn);
        NXDROP_TU::append_u32(resp, 60);
        std::vector<std::byte> rdata;
        NXDROP_TU::append_qname(rdata, target_name);
        NXDROP_TU::append_u16(resp, static_cast<std::uint16_t>(rdata.size()));
        resp.insert(resp.end(), rdata.begin(), rdata.end());
        (void)::sendto(ptr->fd, resp.data(), resp.size(), 0, peer.raw(), peer.len);
      }
    });
    return srv;
  };

  auto private_srv = make_ptr_server("printer.lan");
  auto global_srv = make_ptr_server("dns.google");

  auto resolver_res = ForwardingResolver::create(ForwardingResolverConfig{
      .upstreams = {global_srv->addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{.shard_count = 1, .max_entries_per_shard = 64},
      .policy = UpstreamPolicy::Fastest,
      .private_rdns = {private_srv->addr},
      .use_private_rdns = true,
  });
  REQUIRE(resolver_res.has_value());
  auto resolver = std::move(*resolver_res);

  const auto q_priv = NXDROP_TU::make_query(0xE001, "1.1.168.192.in-addr.arpa", kDnsTypePtr);
  const auto r_priv = resolver->resolve(DnsQueryView{.wire = q_priv}).sync_wait();
  REQUIRE(r_priv.has_value());
  std::vector<std::string> priv_targets;
  REQUIRE(extract_ptr_targets(r_priv->wire, priv_targets).has_value());
  REQUIRE(priv_targets == std::vector<std::string>{"printer.lan"});
  CHECK(private_srv->hits.load() == 1);
  CHECK(global_srv->hits.load() == 0);

  const auto q_pub = NXDROP_TU::make_query(0xE002, "8.8.8.8.in-addr.arpa", kDnsTypePtr);
  const auto r_pub = resolver->resolve(DnsQueryView{.wire = q_pub}).sync_wait();
  REQUIRE(r_pub.has_value());
  std::vector<std::string> pub_targets;
  REQUIRE(extract_ptr_targets(r_pub->wire, pub_targets).has_value());
  REQUIRE(pub_targets == std::vector<std::string>{"dns.google"});
  CHECK(private_srv->hits.load() == 1);
  CHECK(global_srv->hits.load() == 1);

  const auto ip = IpAddr::parse("192.168.1.1");
  REQUIRE(ip.has_value());
  const std::array<UpstreamEndpoint, 1> rdns_eps{UpstreamEndpoint(private_srv->addr)};
  const auto ptr_name = resolve_ptr_hostname(*ip, rdns_eps, 1000);
  REQUIRE(ptr_name.has_value());
  CHECK(*ptr_name == "printer.lan");

  ClientRegistry registry;
  registry.cache_rdns_name(*ip, *ptr_name);
  CHECK(registry.resolve(*ip).name == "printer.lan");
}

TEST_CASE("ConnectionPool reuses connected UDP sockets and clears idle sockets", "[transport][pool][udp]") {
  const NXDROP_TU::MockUdpUpstream upstream({203, 0, 113, 21});
  ConnectionPool pool(ConnectionPoolConfig{.max_idle_per_endpoint = 4, .idle_timeout_ms = 30000});
  const UpstreamEndpoint ep(upstream.addr);

  for (int i = 0; i < 3; ++i) {
    const auto txid = static_cast<std::uint16_t>(0xF100 + i);
    const auto q = NXDROP_TU::make_query(txid, "udppool" + std::to_string(i) + ".example.com");
    const auto r = pool.exchange(ep, q, txid, 1000);
    REQUIRE(r.has_value());
    DnsHeader hdr{};
    REQUIRE(parse_dns_header(*r, hdr).has_value());
    CHECK(hdr.id == txid);
    CHECK(std::to_integer<std::uint8_t>(r->back()) == 21);
  }

  const ConnectionPoolStats st = pool.stats();
  CHECK(st.connections_created == 1);
  CHECK(st.connections_reused == 2);
  CHECK(st.reconnect_retries == 0);
  CHECK(upstream.hits.load() == 3);

  pool.clear();
  const auto q4 = NXDROP_TU::make_query(0xF104, "after-clear.example.com");
  const auto r4 = pool.exchange(ep, q4, 0xF104, 1000);
  REQUIRE(r4.has_value());
  CHECK(pool.stats().connections_created == 2);
  CHECK(pool.stats().connections_reused == 2);
}

TEST_CASE("DnsServer blocks responses whose answer IP matches a rule", "[dns][server][ip]") {
  const auto lo_zero = SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());

  NXDROP_TU::MockUdpUpstream blocked_ip_up({93, 184, 216, 34});
  auto resolver_res = create_forwarding_resolver(ForwardingResolverConfig{
      .upstreams = {blocked_ip_up.addr},
      .upstream_timeout_ms = 1000,
      .cache_config = DnsCacheConfig{},
  });
  REQUIRE(resolver_res.has_value());

  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||93.184.216.34^\n", 0);
  const auto snap = compiler.build(1);
  REQUIRE(snap->has_ip_rules);
  rule_store.publish(snap);

  auto server_res = DnsServer::create(
      DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = true,
          .block_mode = BlockMode::NullIp,
          .io_config = IoBackendConfig{.sq_entries = 64, .cq_entries = 128, .prefer_io_uring = false},
          .async_workers = 2,
      },
      *resolver_res, &rule_store);
  REQUIRE(server_res.has_value());
  auto server = std::move(*server_res);
  const SocketAddr server_addr = server->bound_addr();

  std::thread srv_thread([&] { server->run(); });

  const int sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  REQUIRE(sock >= 0);

  const auto send_and_recv = [&](std::uint16_t id) {
    const auto pkt = NXDROP_TU::make_query(id, "innocent.example.com");
    REQUIRE(::sendto(sock, pkt.data(), pkt.size(), 0, server_addr.raw(), server_addr.len) ==
            static_cast<ssize_t>(pkt.size()));
    pollfd pfd{};
    pfd.fd = sock;
    pfd.events = POLLIN;
    REQUIRE(::poll(&pfd, 1, 1000) == 1);
    std::array<std::byte, 4096> buf{};
    const ssize_t n = ::recvfrom(sock, buf.data(), buf.size(), 0, nullptr, nullptr);
    REQUIRE(std::cmp_greater_equal(n, kDnsHeaderSize + 4));
    return std::vector<std::byte>(buf.begin(), buf.begin() + n);
  };

  // First query (cache miss, async worker direct sendto) is blocked by answer IP.
  const auto r1 = send_and_recv(0xF201);
  for (std::size_t i = r1.size() - 4; i < r1.size(); ++i) {
    CHECK(r1[i] == std::byte{0});
  }
  // Second query (cache hit fast path) is also blocked by answer IP.
  const auto r2 = send_and_recv(0xF202);
  for (std::size_t i = r2.size() - 4; i < r2.size(); ++i) {
    CHECK(r2[i] == std::byte{0});
  }
  CHECK(blocked_ip_up.hits.load() == 1);

  ::close(sock);
  server->stop();
  srv_thread.join();
}

TEST_CASE("Transport framing helpers enforce ALPN bounds, length prefixes, and DoH wire safety", "[transport][fuzz]") {
  const std::array<unsigned char, 10> alpn_list = {3, 'd', 'o', 't', 2, 'h', '2', 3, 'd', 'o'};
  const auto dot = detail::select_alpn_protocol(alpn_list, "dot");
  REQUIRE(dot.has_value());
  if (dot.has_value()) {
    CHECK(dot->size() == 3);
  }
  const auto h2 = detail::select_alpn_protocol(alpn_list, "h2");
  REQUIRE(h2.has_value());
  if (h2.has_value()) {
    CHECK(h2->size() == 2);
  }
  // Truncated trailing protocol entry must not over-read.
  CHECK(!detail::select_alpn_protocol(alpn_list, "doq").has_value());

  // Zero-length, truncated, and oversized length-prefixed frames are rejected.
  const std::array<std::byte, 4> zero_frame = {std::byte{0}, std::byte{0}, std::byte{1}, std::byte{2}};
  CHECK(!detail::extract_length_prefixed_dns_frame(zero_frame).has_value());
  const std::array<std::byte, 4> truncated_frame = {std::byte{0}, std::byte{5}, std::byte{1}, std::byte{2}};
  CHECK(!detail::extract_length_prefixed_dns_frame(truncated_frame).has_value());
  const std::array<std::byte, 6> ok_frame = {std::byte{0},    std::byte{3},    std::byte{0xAA},
                                             std::byte{0xBB}, std::byte{0xCC}, std::byte{0xDD}};
  const auto extracted = detail::extract_length_prefixed_dns_frame(ok_frame, 16);
  REQUIRE(extracted.has_value());
  CHECK(extracted->size() == 3);
  CHECK(!detail::extract_length_prefixed_dns_frame(ok_frame, 2).has_value());

  // Malformed HTTP/2 bytes fail cleanly in both DoH client and server wire harnesses.
  const std::array<std::byte, 8> garbage = {std::byte{0xFF}, std::byte{0x00}, std::byte{0x01}, std::byte{0x02},
                                            std::byte{0x03}, std::byte{0x04}, std::byte{0x05}, std::byte{0x06}};
  CHECK(!detail::fuzz_doh_client_wire(garbage, 0x1234).has_value());
  CHECK(!detail::fuzz_doh_server_wire(
      garbage,
      [](void *, std::span<const std::byte>, const SocketAddr &, std::span<std::byte>) -> Result<std::size_t> {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "reject"});
      },
      nullptr));
}
