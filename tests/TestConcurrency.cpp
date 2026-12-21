// SPDX-License-Identifier: BSD-3-Clause

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <dns/DnsCache.hpp>
#include <dns/DnsMessage.hpp>
#include <dns/DnsServer.hpp>
#include <filesystem>
#include <io/SocketUtil.hpp>
#include <memory>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <obs/StatsCollector.hpp>
#include <poll.h>
#include <resolver/ForwardingResolver.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleEngine.hpp>
#include <span>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {
namespace NXDROP_TU {

struct TempDirGuard {
  std::filesystem::path dir;

  explicit TempDirGuard(std::string_view tag) {
    const auto now_ns = std::chrono::steady_clock::now().time_since_epoch().count();
    dir = std::filesystem::temp_directory_path() /
          ("nxdrop_tsan_" + std::string(tag) + "_" + std::to_string(::getpid()) + "_" + std::to_string(now_ns));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
  }

  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }

  TempDirGuard(const TempDirGuard &) = delete;
  TempDirGuard &operator=(const TempDirGuard &) = delete;
  TempDirGuard(TempDirGuard &&) = delete;
  TempDirGuard &operator=(TempDirGuard &&) = delete;
};

void append_u16(std::vector<std::byte> &out, std::uint16_t v) {
  out.push_back(static_cast<std::byte>((static_cast<unsigned>(v) >> 8U) & 0xFFU));
  out.push_back(static_cast<std::byte>(static_cast<unsigned>(v) & 0xFFU));
}

void append_u32(std::vector<std::byte> &out, std::uint32_t v) {
  out.push_back(static_cast<std::byte>((v >> 24U) & 0xFFU));
  out.push_back(static_cast<std::byte>((v >> 16U) & 0xFFU));
  out.push_back(static_cast<std::byte>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<std::byte>(v & 0xFFU));
}

void append_qname(std::vector<std::byte> &out, std::string_view name) {
  std::size_t pos = 0;
  while (pos < name.size()) {
    const std::size_t dot = name.find('.', pos);
    const std::size_t end = (dot == std::string_view::npos) ? name.size() : dot;
    const std::size_t len = end - pos;
    out.push_back(static_cast<std::byte>(len));
    for (std::size_t i = 0; i < len; ++i) {
      out.push_back(static_cast<std::byte>(name[pos + i]));
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1U;
  }
  out.push_back(std::byte{0});
}

std::vector<std::byte> make_dns_query(std::uint16_t id, std::string_view qname,
                                      std::uint16_t qtype = nxdrop::kDnsTypeA) {
  std::vector<std::byte> pkt;
  pkt.reserve(64);
  append_u16(pkt, id);
  append_u16(pkt, nxdrop::kDnsFlagRd);
  append_u16(pkt, 1);
  append_u16(pkt, 0);
  append_u16(pkt, 0);
  append_u16(pkt, 0);
  append_qname(pkt, qname);
  append_u16(pkt, qtype);
  append_u16(pkt, nxdrop::kDnsClassIn);
  return pkt;
}

std::vector<std::byte> make_dns_a_response(std::uint16_t id, std::string_view qname, std::uint32_t ttl,
                                           std::array<std::uint8_t, 4> ip) {
  std::vector<std::byte> pkt;
  pkt.reserve(96);
  append_u16(pkt, id);
  append_u16(pkt, static_cast<std::uint16_t>(static_cast<unsigned>(nxdrop::kDnsFlagQr) |
                                             static_cast<unsigned>(nxdrop::kDnsFlagRd) |
                                             static_cast<unsigned>(nxdrop::kDnsFlagRa)));
  append_u16(pkt, 1);
  append_u16(pkt, 1);
  append_u16(pkt, 0);
  append_u16(pkt, 0);
  append_qname(pkt, qname);
  append_u16(pkt, nxdrop::kDnsTypeA);
  append_u16(pkt, nxdrop::kDnsClassIn);
  append_u16(pkt, 0xC00CU);
  append_u16(pkt, nxdrop::kDnsTypeA);
  append_u16(pkt, nxdrop::kDnsClassIn);
  append_u32(pkt, ttl);
  append_u16(pkt, 4);
  for (const std::uint8_t b : ip) {
    pkt.push_back(static_cast<std::byte>(b));
  }
  return pkt;
}

std::shared_ptr<const nxdrop::RuleSnapshot> build_test_snapshot(std::uint64_t gen) {
  nxdrop::RuleCompiler compiler;
  if ((gen % 2U) == 0U) {
    compiler.add_list("||ads.example.com^\n"
                      "||tracker-*.example.net^\n"
                      "/^telemetry[0-9]+\\.example\\.org$/\n"
                      "@@||safe.ads.example.com^$important\n"
                      "||rewrite.example.com^$dnsrewrite=NOERROR;A;10.10.10.10\n",
                      0);
  } else {
    compiler.add_list("||ads.example.com^\n"
                      "||alt-ads.example.com^\n"
                      "||metric-*.example.net^\n"
                      "/^beacon[0-9]+\\.example\\.org$/\n"
                      "||rewrite.example.com^$dnsrewrite=NOERROR;A;10.20.20.20\n",
                      0);
  }
  nxdrop::ListScope scoped{};
  scoped.tags = {"kids"};
  compiler.set_list_scope(1, std::move(scoped));
  compiler.add_list("||games.example.com^\n", 1);
  return compiler.build(gen);
}

} // namespace NXDROP_TU
} // namespace

TEST_CASE("Concurrency chaos: RuleStore swaps, ClientRegistry updates, and ProtectionController toggles",
          "[concurrency][tsan]") {
  nxdrop::RuleStore store;
  store.publish(NXDROP_TU::build_test_snapshot(0));
  nxdrop::ClientRegistry registry;
  nxdrop::ProtectionController protection;

  const auto ip_kids = *nxdrop::IpAddr::parse("192.168.1.50");
  const auto ip_adult = *nxdrop::IpAddr::parse("192.168.1.60");

  std::atomic<bool> stop{false};
  std::atomic<std::uint64_t> total_matches{0};
  std::atomic<std::uint64_t> failures{0};

  constexpr std::array<std::string_view, 6> kDomains{
      "ads.example.com",        "safe.ads.example.com", "tracker-42.example.net",
      "telemetry9.example.org", "rewrite.example.com",  "games.example.com",
  };

  std::vector<std::thread> readers;
  readers.reserve(4);
  for (std::size_t t = 0; t < 4; ++t) {
    readers.emplace_back([&, t] {
      std::uint64_t local_count = 0;
      for (std::size_t i = 0; i < 4000 || !stop.load(std::memory_order_acquire); ++i) {
        if (stop.load(std::memory_order_acquire) && i >= 4000) {
          break;
        }
        const auto snap = store.load();
        const nxdrop::ClientContext client = registry.resolve(((i + t) % 2U == 0U) ? ip_kids : ip_adult);
        (void)protection.is_enabled();
        const nxdrop::MatchQuery q{
            .qname = kDomains[(i + t) % kDomains.size()],
            .qtype = nxdrop::kDnsTypeA,
            .client = &client,
            .now_epoch_secs = std::int64_t{1700000000},
        };
        const auto res = snap->match(q);
        if (res.action == nxdrop::MatchAction::Rewrite && !res.rewrite.has_value()) {
          failures.fetch_add(1, std::memory_order_relaxed);
        }
        ++local_count;
      }
      total_matches.fetch_add(local_count, std::memory_order_relaxed);
    });
  }

  std::thread writer([&] {
    for (std::uint64_t iter = 1; iter <= 40; ++iter) {
      store.publish(NXDROP_TU::build_test_snapshot(iter));
      nxdrop::ClientDefinition kids_def{};
      kids_def.name = "kids-tablet";
      kids_def.ips = {ip_kids};
      kids_def.tags = ((iter % 2U) == 0U) ? std::vector<std::string>{"kids"} : std::vector<std::string>{"kids", "safe"};
      kids_def.filtering_enabled = true;
      registry.replace_static_clients({std::move(kids_def)});
      registry.load_dhcp_leases("1700000000 aa:bb:cc:dd:ee:ff 192.168.1.60 laptop *\n");
      if ((iter % 3U) == 0U) {
        protection.pause_for_secs(1);
      } else {
        protection.set_enabled();
      }
      std::this_thread::yield();
    }
    stop.store(true, std::memory_order_release);
  });

  writer.join();
  for (std::thread &thr : readers) {
    thr.join();
  }
  CHECK(failures.load(std::memory_order_relaxed) == 0U);
  CHECK(total_matches.load(std::memory_order_relaxed) >= 16000U);
}

TEST_CASE("Concurrency chaos: DnsCache optimistic lookups, inserts, and clears", "[concurrency][tsan]") {
  nxdrop::DnsCache cache(nxdrop::DnsCacheConfig{
      .shard_count = 4,
      .max_entries_per_shard = 32,
      .stale_grace_secs = 30,
      .stale_reply_ttl_secs = 5,
      .min_ttl_secs = 1,
      .max_ttl_secs = 300,
      .optimistic = true,
      .optimistic_max_age_secs = 600,
  });

  constexpr std::array<std::string_view, 8> kNames{
      "a.example.com", "b.example.com", "c.example.com", "d.example.com",
      "e.example.com", "f.example.com", "g.example.com", "h.example.com",
  };
  std::array<std::vector<std::byte>, 8> packets{};
  for (std::size_t i = 0; i < kNames.size(); ++i) {
    packets[i] = NXDROP_TU::make_dns_a_response(0x1000U, kNames[i], 10U, {192, 0, 2, static_cast<std::uint8_t>(i + 1)});
  }

  const auto base_now = nxdrop::DnsCache::Clock::now();
  std::atomic<std::uint64_t> ops{0};
  std::atomic<std::uint64_t> failures{0};

  std::vector<std::thread> workers;
  workers.reserve(4);
  for (std::size_t t = 0; t < 4; ++t) {
    workers.emplace_back([&, t] {
      std::array<std::byte, 4096> out_buf{};
      for (std::size_t i = 0; i < 3000; ++i) {
        const std::size_t idx = (i + t) % kNames.size();
        const nxdrop::DnsCacheKeyView key{
            .qname = kNames[idx],
            .qtype = nxdrop::kDnsTypeA,
            .qclass = nxdrop::kDnsClassIn,
            .dnssec_ok = false,
            .ecs_hash = static_cast<std::uint64_t>((i + t) & 1U),
            .upstream_group_hash = static_cast<std::uint64_t>(t & 1U),
        };
        const auto now = base_now + std::chrono::seconds(static_cast<std::int64_t>(i % 25U));
        if ((i % 3U) == 0U) {
          cache.insert(key, packets[idx], 10U, base_now);
        } else {
          const auto res = cache.lookup(key, now, out_buf, static_cast<std::uint16_t>(0x2000U + i));
          if (res.has_value() && res->status != nxdrop::CacheLookupStatus::Miss &&
              res->bytes_written < nxdrop::kDnsHeaderSize) {
            failures.fetch_add(1, std::memory_order_relaxed);
          }
        }
        if ((i % 500U) == 0U && t == 0U) {
          cache.clear();
        }
      }
      ops.fetch_add(3000U, std::memory_order_relaxed);
    });
  }

  for (std::thread &thr : workers) {
    thr.join();
  }
  CHECK(failures.load(std::memory_order_relaxed) == 0U);
  CHECK(ops.load(std::memory_order_relaxed) == 12000U);
  CHECK(cache.size() <= std::size_t{4} * std::size_t{32});
}

TEST_CASE("Concurrency chaos: QueryLog sharded writes, background zstd flush, search, StatsCollector, and Metrics",
          "[concurrency][tsan]") {
  const NXDROP_TU::TempDirGuard tmp("obs");
  const std::string log_path = (tmp.dir / "queries.tsv").string();
  const std::string stats_path = (tmp.dir / "stats.bin").string();

  constexpr std::size_t kWorkers = 4;
  nxdrop::QueryLog qlog(512, kWorkers);
  nxdrop::StatsCollector stats;
  nxdrop::Metrics metrics(kWorkers);

  nxdrop::QueryLogFlusher flusher(qlog,
                                  nxdrop::QueryLogFlushOptions{
                                      .path = log_path,
                                      .compress = true,
                                      .max_bytes = 0,
                                      .retention_days = 7,
                                      .annotator = nullptr,
                                  },
                                  1);
  flusher.start();

  std::atomic<bool> writers_done{false};
  const auto now_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
          .count();

  std::vector<std::thread> workers;
  workers.reserve(kWorkers);
  for (std::size_t w = 0; w < kWorkers; ++w) {
    workers.emplace_back([&, w] {
      const std::string ip = "192.168.1." + std::to_string(10 + w);
      for (std::size_t i = 0; i < 600; ++i) {
        const auto action = ((i % 3U) == 0U) ? nxdrop::MatchAction::Block : nxdrop::MatchAction::Allow;
        const auto cache_st = ((i % 2U) == 0U) ? nxdrop::CacheLookupStatus::Hit : nxdrop::CacheLookupStatus::Miss;
        const std::string qname = "host" + std::to_string(i % 16U) + ".example.com";
        qlog.record(w, nxdrop::QueryLogRecordView{
                           .timestamp_ms = now_ms + static_cast<std::int64_t>(i),
                           .client_ip = ip,
                           .qname = qname,
                           .qtype = nxdrop::kDnsTypeA,
                           .action = action,
                           .cache_status = cache_st,
                           .latency_us = 150,
                           .list_idx = 0,
                           .file_offset = 0,
                           .rule_text = (action == nxdrop::MatchAction::Block) ? "||example.com^" : "",
                           .has_rule_loc = false,
                       });
        stats.record(now_ms + static_cast<std::int64_t>(i), qname, ip, action, cache_st, 150);
        metrics.inc_queries(w);
        if (action == nxdrop::MatchAction::Block) {
          metrics.inc_blocked(w);
        }
        if (cache_st == nxdrop::CacheLookupStatus::Hit) {
          metrics.inc_cache_hits(w);
        }
      }
    });
  }

  std::atomic<std::uint64_t> reader_failures{0};
  std::thread reader([&] {
    for (std::size_t i = 0; i < 40 || !writers_done.load(std::memory_order_acquire); ++i) {
      if (writers_done.load(std::memory_order_acquire) && i >= 40) {
        break;
      }
      (void)qlog.recent(32);
      nxdrop::QueryLogSearchFilter filter{};
      filter.qname_substr = "host1";
      filter.limit = 20;
      (void)qlog.search(filter, log_path);
      const auto snap = stats.snapshot(24, 10, now_ms);
      if (snap.buckets.size() != 24U) {
        reader_failures.fetch_add(1, std::memory_order_relaxed);
      }
      (void)metrics.format_prometheus();
      if ((i % 10U) == 0U && !stats.save_to_file(stats_path).has_value()) {
        reader_failures.fetch_add(1, std::memory_order_relaxed);
      }
      std::this_thread::yield();
    }
  });

  for (std::thread &thr : workers) {
    thr.join();
  }
  writers_done.store(true, std::memory_order_release);
  reader.join();
  flusher.stop();

  CHECK(reader_failures.load(std::memory_order_relaxed) == 0U);

  const auto totals = metrics.snapshot();
  CHECK(totals.queries_total == kWorkers * 600U);
  const auto final_search = qlog.search(nxdrop::QueryLogSearchFilter{.limit = 100}, log_path);
  CHECK(final_search.total_matched > 0U);
}

TEST_CASE("Concurrency chaos: live multi-worker DnsServer under concurrent queries, reloads, and cache clears",
          "[concurrency][tsan]") {
  // Minimal mock UDP upstream responding to all A queries with 192.0.2.55.
  const auto lo_zero = nxdrop::SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(lo_zero.has_value());
  const auto up_fd_res = nxdrop::create_udp_socket(*lo_zero, false);
  REQUIRE(up_fd_res.has_value());
  const int up_fd = *up_fd_res;
  const auto up_addr_res = nxdrop::get_bound_addr(up_fd);
  REQUIRE(up_addr_res.has_value());
  const nxdrop::SocketAddr up_addr = *up_addr_res;

  std::atomic<bool> stop_upstream{false};
  std::thread upstream_thr([&] {
    std::array<std::byte, 4096> buf{};
    while (!stop_upstream.load(std::memory_order_acquire)) {
      pollfd pfd{};
      pfd.fd = up_fd;
      pfd.events = POLLIN;
      if (::poll(&pfd, 1, 15) <= 0) {
        continue;
      }
      nxdrop::SocketAddr peer{};
      peer.len = sizeof(peer.storage);
      const ssize_t n = ::recvfrom(up_fd, buf.data(), buf.size(), 0, peer.raw(), &peer.len);
      if (n <= 0) {
        continue;
      }
      nxdrop::DnsQuestion q{};
      if (!nxdrop::parse_dns_query(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), q)) {
        continue;
      }
      const auto resp = NXDROP_TU::make_dns_a_response(q.id, q.qname(), 30U, {192, 0, 2, 55});
      (void)::sendto(up_fd, resp.data(), resp.size(), 0, peer.raw(), peer.len);
    }
  });

  auto resolver_res = nxdrop::ForwardingResolver::create(nxdrop::ForwardingResolverConfig{
      .upstreams = {up_addr},
      .upstream_timeout_ms = 500,
      .cache_config =
          nxdrop::DnsCacheConfig{
              .shard_count = 4,
              .max_entries_per_shard = 64,
              .optimistic = true,
          },
  });
  REQUIRE(resolver_res.has_value());
  auto resolver = std::move(*resolver_res);

  nxdrop::RuleStore rule_store;
  rule_store.publish(NXDROP_TU::build_test_snapshot(0));
  const nxdrop::ClientRegistry clients;
  nxdrop::ProtectionController protection;
  nxdrop::QueryLog qlog(512, 2);
  nxdrop::StatsCollector stats;
  nxdrop::Metrics metrics(2);

  // Create two SO_REUSEPORT DnsServer worker instances sharing the same port and state.
  auto srv0_res = nxdrop::DnsServer::create(
      nxdrop::DnsServerConfig{
          .bind_addr = *lo_zero,
          .reuse_port = true,
          .io_config = nxdrop::IoBackendConfig{.preference = nxdrop::IoBackendPreference::Epoll},
          .metrics = &metrics,
          .query_log = &qlog,
          .stats_collector = &stats,
          .protection = &protection,
          .worker_id = 0,
      },
      resolver->backend(), &rule_store, &clients);
  REQUIRE(srv0_res.has_value());
  auto srv0 = std::move(*srv0_res);
  const nxdrop::SocketAddr listen_addr = srv0->bound_addr();

  auto srv1_res = nxdrop::DnsServer::create(
      nxdrop::DnsServerConfig{
          .bind_addr = listen_addr,
          .reuse_port = true,
          .io_config = nxdrop::IoBackendConfig{.preference = nxdrop::IoBackendPreference::Epoll},
          .metrics = &metrics,
          .query_log = &qlog,
          .stats_collector = &stats,
          .protection = &protection,
          .worker_id = 1,
      },
      resolver->backend(), &rule_store, &clients);
  REQUIRE(srv1_res.has_value());
  auto srv1 = std::move(*srv1_res);

  std::thread srv0_thr([&] { srv0->run(); });
  std::thread srv1_thr([&] { srv1->run(); });

  std::atomic<std::uint32_t> ok_replies{0};
  std::atomic<bool> stop_mutator{false};

  std::thread mutator([&] {
    for (std::uint64_t iter = 1; iter <= 20 && !stop_mutator.load(std::memory_order_acquire); ++iter) {
      rule_store.publish(NXDROP_TU::build_test_snapshot(iter));
      resolver->clear_cache();
      resolver->set_policy(((iter % 2U) == 0U) ? nxdrop::UpstreamPolicy::Fastest : nxdrop::UpstreamPolicy::RoundRobin);
      if ((iter % 4U) == 0U) {
        protection.pause_for_secs(0);
      } else {
        protection.set_enabled();
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    protection.set_enabled();
  });

  constexpr std::array<std::string_view, 4> kTestNames{
      "ads.example.com",
      "ok.example.com",
      "rewrite.example.com",
      "safe.ads.example.com",
  };

  std::atomic<std::uint64_t> sock_failures{0};
  std::vector<std::thread> clients_thr;
  clients_thr.reserve(3);
  for (std::size_t c = 0; c < 3; ++c) {
    clients_thr.emplace_back([&, c] {
      const auto cli_fd_res = nxdrop::create_udp_socket(*lo_zero, false);
      if (!cli_fd_res.has_value()) {
        sock_failures.fetch_add(1, std::memory_order_relaxed);
        return;
      }
      const int cli_fd = *cli_fd_res;
      std::array<std::byte, 4096> rbuf{};

      for (std::size_t i = 0; i < 40; ++i) {
        const auto id = static_cast<std::uint16_t>(0x3000U + (c * 100U) + i);
        const auto query = NXDROP_TU::make_dns_query(id, kTestNames[(i + c) % kTestNames.size()]);
        if (::sendto(cli_fd, query.data(), query.size(), 0, listen_addr.raw(), listen_addr.len) <= 0) {
          continue;
        }
        pollfd pfd{};
        pfd.fd = cli_fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, 300) > 0) {
          const ssize_t n = ::recvfrom(cli_fd, rbuf.data(), rbuf.size(), 0, nullptr, nullptr);
          nxdrop::DnsHeader hdr{};
          if (std::cmp_greater_equal(n, nxdrop::kDnsHeaderSize) &&
              nxdrop::parse_dns_header(std::span<const std::byte>(rbuf.data(), static_cast<std::size_t>(n)), hdr) &&
              hdr.id == id && (hdr.flags & nxdrop::kDnsFlagQr) != 0U) {
            ok_replies.fetch_add(1, std::memory_order_relaxed);
          }
        }
      }
      ::close(cli_fd);
    });
  }

  for (std::thread &thr : clients_thr) {
    thr.join();
  }
  stop_mutator.store(true, std::memory_order_release);
  mutator.join();
  srv0->stop();
  srv1->stop();
  srv0_thr.join();
  srv1_thr.join();
  stop_upstream.store(true, std::memory_order_release);
  upstream_thr.join();
  ::close(up_fd);

  CHECK(sock_failures.load(std::memory_order_relaxed) == 0U);
  CHECK(ok_replies.load(std::memory_order_relaxed) >= 100U);
}
