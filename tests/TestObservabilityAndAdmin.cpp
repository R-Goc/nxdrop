// SPDX-License-Identifier: BSD-3-Clause

#include <admin/AdminServer.hpp>
#include <admin/PasswordHash.hpp>
#include <array>
#include <catch2/catch_test_macros.hpp>
#include <cerrno>
#include <chrono>
#include <common/FileUtil.hpp>
#include <common/Version.hpp>
#include <config/Config.hpp>
#include <config/ConfigManager.hpp>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <daemon/Daemon.hpp>
#include <dns/DnsMessage.hpp>
#include <dns/DnsServer.hpp>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <limits>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <obs/StatsCollector.hpp>
#include <resolver/ForwardingResolver.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/ListFetcher.hpp>
#include <rules/RuleAnnotator.hpp>
#include <rules/RuleEngine.hpp>
#include <rules/RuleManager.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>
#include <vector>
#include <zstd.h>

namespace {
namespace NXDROP_TU {

struct TempFileGuard {
  std::filesystem::path path;

  explicit TempFileGuard(std::string_view suffix) {
    const auto dir = std::filesystem::temp_directory_path();
    path = dir / ("nxdrop_test_" + std::to_string(::getpid()) + "_" + std::string(suffix));
  }

  ~TempFileGuard() {
    std::error_code ec;
    std::filesystem::remove(path, ec);
  }

  TempFileGuard(const TempFileGuard &) = delete;
  TempFileGuard &operator=(const TempFileGuard &) = delete;
  TempFileGuard(TempFileGuard &&) = delete;
  TempFileGuard &operator=(TempFileGuard &&) = delete;
};

void write_file_contents(const std::filesystem::path &path, std::string_view data) {
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  REQUIRE(ofs.is_open());
  ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
  REQUIRE(ofs.good());
}

[[nodiscard]] std::string read_file_contents(const std::filesystem::path &path) {
  std::ifstream ifs(path, std::ios::binary);
  REQUIRE(ifs.is_open());
  std::ostringstream ss;
  ss << ifs.rdbuf();
  return ss.str();
}

[[nodiscard]] std::vector<std::byte> build_dns_query(std::uint16_t id, std::string_view qname, std::uint16_t qtype) {
  std::vector<std::byte> wire;
  wire.reserve(64);
  const auto push16 = [&](std::uint16_t v) {
    wire.push_back(static_cast<std::byte>((static_cast<std::uint32_t>(v) >> 8U) & 0xFFU));
    wire.push_back(static_cast<std::byte>(static_cast<std::uint32_t>(v) & 0xFFU));
  };
  push16(id);
  push16(nxdrop::kDnsFlagRd);
  push16(1);
  push16(0);
  push16(0);
  push16(0);

  std::size_t pos = 0;
  while (pos < qname.size()) {
    const std::size_t dot = qname.find('.', pos);
    const std::size_t end = (dot == std::string_view::npos) ? qname.size() : dot;
    const std::size_t len = end - pos;
    wire.push_back(static_cast<std::byte>(len));
    for (std::size_t i = pos; i < end; ++i) {
      wire.push_back(static_cast<std::byte>(qname[i]));
    }
    pos = (dot == std::string_view::npos) ? qname.size() : dot + 1;
  }
  wire.push_back(std::byte{0});
  push16(qtype);
  push16(nxdrop::kDnsClassIn);
  return wire;
}

[[nodiscard]] std::string escape_prometheus_label(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    switch (ch) {
    case '\\':
      out += "\\\\";
      break;
    case '"':
      out += "\\\"";
      break;
    case '\n':
      out += "\\n";
      break;
    default:
      out.push_back(ch);
      break;
    }
  }
  return out;
}

} // namespace NXDROP_TU
} // namespace

TEST_CASE("Metrics sharded counters merge and format Prometheus and JSON", "[obs][metrics]") {
  nxdrop::Metrics metrics(4);
  REQUIRE(metrics.shard_count() == 4);

  metrics.inc_queries(0, 10);
  metrics.inc_queries(1, 5);
  metrics.inc_blocked(1, 3);
  metrics.inc_rewritten(2, 1);
  metrics.inc_cache_hits(3, 7);
  metrics.inc_stale_hits(3, 2);
  metrics.inc_upstream_errors(0, 1);
  metrics.add_latency_us(0, 120);
  metrics.add_latency_us(2, 380);

  const nxdrop::MetricsSnapshot snap = metrics.snapshot();
  CHECK(snap.queries_total == 15);
  CHECK(snap.blocked_total == 3);
  CHECK(snap.rewritten_total == 1);
  CHECK(snap.cache_hits_total == 7);
  CHECK(snap.stale_hits_total == 2);
  CHECK(snap.upstream_errors_total == 1);
  CHECK(snap.latency_us_sum == 500);

  CHECK_FALSE(nxdrop::kVersion.empty());

  const std::string prom = metrics.format_prometheus();
  CHECK(
      prom.contains("nxdrop_build_info{version=\"" + NXDROP_TU::escape_prometheus_label(nxdrop::kVersion) + "\"} 1\n"));
  CHECK(prom.contains("nxdrop_queries_total 15\n"));
  CHECK(prom.contains("nxdrop_blocked_total 3\n"));
  CHECK(prom.contains("nxdrop_rewritten_total 1\n"));
  CHECK(prom.contains("nxdrop_cache_hits_total 7\n"));
  CHECK(prom.contains("nxdrop_stale_hits_total 2\n"));
  CHECK(prom.contains("nxdrop_upstream_errors_total 1\n"));
  CHECK(prom.contains("nxdrop_latency_us_sum 500\n"));

  const std::string json = metrics.format_json();
  CHECK(json.contains("\"queries_total\":15"));
  CHECK(json.contains("\"blocked_total\":3"));
  CHECK(json.contains("\"latency_us_sum\":500"));
}

TEST_CASE("QueryLog ring buffer wraps around, orders newest-first, and flushes to file", "[obs][querylog]") {
  nxdrop::QueryLog log(3);
  REQUIRE(log.capacity() == 3);
  REQUIRE(log.size() == 0);

  for (int i = 1; i <= 5; ++i) {
    log.record(nxdrop::QueryLogEntry{
        .timestamp_ms = 1000 + i,
        .client_ip = "192.168.1.10",
        .qname = "q" + std::to_string(i) + ".example.com",
        .qtype = nxdrop::kDnsTypeA,
        .action = (i % 2 == 0) ? nxdrop::MatchAction::Block : nxdrop::MatchAction::Allow,
        .cache_status = nxdrop::CacheLookupStatus::Miss,
        .latency_us = static_cast<std::uint64_t>(i * 10),
        .list_idx = 0,
        .file_offset = 0,
        .rule_text = (i % 2 == 0) ? "||example.com^" : "",
        .has_rule_loc = (i % 2 == 0),
    });
  }

  REQUIRE(log.size() == 3);
  const auto recent = log.recent(10);
  REQUIRE(recent.size() == 3);
  CHECK(recent[0].qname == "q5.example.com");
  CHECK(recent[1].qname == "q4.example.com");
  CHECK(recent[2].qname == "q3.example.com");

  const auto top2 = log.recent(2);
  REQUIRE(top2.size() == 2);
  CHECK(top2[0].qname == "q5.example.com");
  CHECK(top2[1].qname == "q4.example.com");

  const NXDROP_TU::TempFileGuard tmp("querylog.jsonl");
  const auto st = log.flush_to_file(tmp.path.string());
  REQUIRE(st.has_value());

  const std::string written = NXDROP_TU::read_file_contents(tmp.path);
  CHECK(written.contains("\tq3.example.com\t"));
  CHECK(written.contains("\tq4.example.com\t"));
  CHECK(written.contains("\tq5.example.com\t"));
  CHECK_FALSE(written.contains("\tq1.example.com\t"));
}

TEST_CASE("RuleAnnotator resolves rule lines via IoBackend batch pread with 8-way CLOCK cache", "[rules][annotator]") {
  const NXDROP_TU::TempFileGuard f0("list0.txt");
  const NXDROP_TU::TempFileGuard f1("list1.txt");

  const std::string list0 = "! comment\n||ads.example.com^\r\n||tracker.test^\n";
  const std::string list1 = "0.0.0.0 malware.invalid\n||telemetry.corp^\n";
  NXDROP_TU::write_file_contents(f0.path, list0);
  NXDROP_TU::write_file_contents(f1.path, list1);

  const std::uint64_t off_ads = list0.find("||ads.example.com^");
  const std::uint64_t off_tracker = list0.find("||tracker.test^");
  const std::uint64_t off_malware = list1.find("0.0.0.0 malware.invalid");

  auto ann_res = nxdrop::RuleAnnotator::create(nxdrop::RuleAnnotatorConfig{.num_sets = 4});
  REQUIRE(ann_res.has_value());
  auto &ann = **ann_res;
  REQUIRE(ann.capacity() == 32);

  REQUIRE(ann.set_list_files({f0.path.string(), f1.path.string()}).has_value());

  const std::array<nxdrop::RuleLoc, 3> locs = {
      nxdrop::RuleLoc{.list_idx = 0, .file_offset = off_ads},
      nxdrop::RuleLoc{.list_idx = 0, .file_offset = off_tracker},
      nxdrop::RuleLoc{.list_idx = 1, .file_offset = off_malware},
  };

  const auto first = ann.resolve_batch(locs);
  REQUIRE(first.size() == 3);
  CHECK(first[0] == "||ads.example.com^");
  CHECK(first[1] == "||tracker.test^");
  CHECK(first[2] == "0.0.0.0 malware.invalid");
  CHECK(ann.cache_misses() == 3);
  CHECK(ann.cache_hits() == 0);

  const auto second = ann.resolve_batch(locs);
  REQUIRE(second == first);
  CHECK(ann.cache_misses() == 3);
  CHECK(ann.cache_hits() == 3);

  // Verify 8-way CLOCK cache eviction with 1 set (8 ways) and 10 distinct lines.
  const NXDROP_TU::TempFileGuard f2("list2.txt");
  std::string many;
  std::vector<nxdrop::RuleLoc> many_locs;
  for (int i = 0; i < 10; ++i) {
    many_locs.push_back(nxdrop::RuleLoc{.list_idx = 0, .file_offset = many.size()});
    many += "||evict" + std::to_string(i) + ".example^\n";
  }
  NXDROP_TU::write_file_contents(f2.path, many);

  auto small_res = nxdrop::RuleAnnotator::create(nxdrop::RuleAnnotatorConfig{.num_sets = 1});
  REQUIRE(small_res.has_value());
  auto &small = **small_res;
  REQUIRE(small.capacity() == 8);
  REQUIRE(small.set_list_files({f2.path.string()}).has_value());

  const auto resolved_many = small.resolve_batch(many_locs);
  REQUIRE(resolved_many.size() == 10);
  CHECK(resolved_many[0] == "||evict0.example^");
  CHECK(resolved_many[9] == "||evict9.example^");
}

TEST_CASE("AdminServer end-to-end HTTP API, annotation, live policy switch, rule add, and auth", "[admin][e2e]") {
  const NXDROP_TU::TempFileGuard list_file("admin_rules.txt");
  const std::string list_text = "! header\n||blocked-by-file.example^\n";
  NXDROP_TU::write_file_contents(list_file.path, list_text);

  auto ann_res = nxdrop::RuleAnnotator::create();
  REQUIRE(ann_res.has_value());
  auto &annotator = **ann_res;
  REQUIRE(annotator.set_list_files({list_file.path.string()}).has_value());

  nxdrop::RuleStore rule_store;
  std::vector<std::string> custom_rules;
  std::uint64_t generation = 0;

  const auto reload_fn = [&] -> nxdrop::Status {
    nxdrop::RuleCompiler compiler;
    compiler.add_list(NXDROP_TU::read_file_contents(list_file.path), 0);
    for (const std::string &r : custom_rules) {
      compiler.add_list(r, 1);
    }
    rule_store.publish(compiler.build(++generation));
    return {};
  };
  REQUIRE(reload_fn().has_value());

  auto upstream_ep = nxdrop::parse_upstream_url("udp://127.0.0.1:1");
  REQUIRE(upstream_ep.has_value());
  auto resolver_res = nxdrop::ForwardingResolver::create(nxdrop::ForwardingResolverConfig{
      .upstreams = {*upstream_ep},
      .upstream_timeout_ms = 200,
      .policy = nxdrop::UpstreamPolicy::Fastest,
  });
  REQUIRE(resolver_res.has_value());
  auto &resolver = **resolver_res;

  nxdrop::Metrics metrics(2);
  nxdrop::QueryLog query_log(64);

  auto bind_addr = nxdrop::SocketAddr::from_ipv4("127.0.0.1", 0);
  REQUIRE(bind_addr.has_value());
  nxdrop::DnsServerConfig dns_cfg{};
  dns_cfg.bind_addr = *bind_addr;
  dns_cfg.reuse_port = false;
  dns_cfg.metrics = &metrics;
  dns_cfg.query_log = &query_log;
  dns_cfg.worker_id = 0;

  auto dns_res = nxdrop::DnsServer::create(dns_cfg, resolver.backend(), &rule_store);
  REQUIRE(dns_res.has_value());
  auto &dns_server = **dns_res;

  // Process a blocked query through DnsServer so Metrics and QueryLog are populated.
  const auto query_wire = NXDROP_TU::build_dns_query(0x1234, "blocked-by-file.example", nxdrop::kDnsTypeA);
  std::array<std::byte, 512> resp_buf{};
  const auto peer = nxdrop::SocketAddr::from_ipv4("192.168.1.42", 55555);
  REQUIRE(peer.has_value());
  const auto processed = dns_server.process_query(query_wire, *peer, resp_buf, false);
  REQUIRE(processed.has_value());

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "tok-xyz",
      .metrics = &metrics,
      .query_log = &query_log,
      .annotator = &annotator,
      .rule_store = &rule_store,
      .resolver = &resolver,
      .on_reload = reload_fn,
      .on_add_rule = [&](std::string_view rule) -> nxdrop::Status {
        custom_rules.emplace_back(rule);
        return reload_fn();
      },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());
  REQUIRE(admin.bound_port() > 0);

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr = {{"Authorization", "Bearer tok-xyz"}};

  // Web UI at GET / does not require Bearer header so the page can load and prompt for token.
  const auto ui_res = cli.Get("/");
  REQUIRE(ui_res != nullptr);
  CHECK(ui_res->status == 200);
  CHECK(ui_res->body.contains("nxdrop"));

  // Auth enforcement: 401 without token or with wrong token.
  const auto unauth_stats = cli.Get("/api/stats");
  REQUIRE(unauth_stats != nullptr);
  CHECK(unauth_stats->status == 401);

  const auto unauth_metrics = cli.Get("/metrics");
  REQUIRE(unauth_metrics != nullptr);
  CHECK(unauth_metrics->status == 401);

  const auto wrong_auth = cli.Get("/api/stats", {{"Authorization", "Bearer wrong"}});
  REQUIRE(wrong_auth != nullptr);
  CHECK(wrong_auth->status == 401);

  // GET /metrics with auth
  const auto metrics_res = cli.Get("/metrics", auth_hdr);
  REQUIRE(metrics_res != nullptr);
  CHECK(metrics_res->status == 200);
  CHECK(metrics_res->body.contains("nxdrop_build_info{version=\"" +
                                   NXDROP_TU::escape_prometheus_label(nxdrop::kVersion) + "\"} 1\n"));
  CHECK(metrics_res->body.contains("nxdrop_queries_total 1\n"));
  CHECK(metrics_res->body.contains("nxdrop_blocked_total 1\n"));

  // GET /api/stats with auth
  const auto stats_res = cli.Get("/api/stats", auth_hdr);
  REQUIRE(stats_res != nullptr);
  CHECK(stats_res->status == 200);
  CHECK(stats_res->body.contains("\"version\":\"" + nxdrop::escape_json_string(nxdrop::kVersion) + "\""));
  CHECK(stats_res->body.contains("\"queries_total\":1"));
  CHECK(stats_res->body.contains("\"blocked_total\":1"));
  CHECK(stats_res->body.contains("\"policy\":\"fastest\""));
  CHECK(stats_res->body.contains("\"generation\":1"));

  // GET /api/querylog verifies backing-file rule annotation
  const auto qlog_res = cli.Get("/api/querylog?limit=10", auth_hdr);
  REQUIRE(qlog_res != nullptr);
  CHECK(qlog_res->status == 200);
  CHECK(qlog_res->body.contains("\"qname\":\"blocked-by-file.example\""));
  CHECK(qlog_res->body.contains("\"rule_text\":\"||blocked-by-file.example^\""));

  // POST /api/upstream-mode live policy switch
  const auto mode_res = cli.Post("/api/upstream-mode", auth_hdr, R"({"mode":"parallel"})", "application/json");
  REQUIRE(mode_res != nullptr);
  CHECK(mode_res->status == 200);
  CHECK(resolver.policy() == nxdrop::UpstreamPolicy::Parallel);

  // Non-JSON Content-Type is rejected with 415 to prevent cross-site form/text CSRF.
  const auto mode_plain = cli.Post("/api/upstream-mode", auth_hdr, "round_robin", "text/plain");
  REQUIRE(mode_plain != nullptr);
  CHECK(mode_plain->status == 415);
  CHECK(resolver.policy() == nxdrop::UpstreamPolicy::Parallel);

  const auto mode_rr =
      cli.Post("/api/upstream-mode", auth_hdr, R"({"mode":"round_robin"})", "application/json; charset=utf-8");
  REQUIRE(mode_rr != nullptr);
  CHECK(mode_rr->status == 200);
  CHECK(resolver.policy() == nxdrop::UpstreamPolicy::RoundRobin);

  // Oversized payload (> 64 KiB) is rejected.
  const std::string huge_body = R"({"rule":")" + std::string(std::size_t{70} * 1024U, 'a') + R"("})";
  const auto huge_res = cli.Post("/api/rules", auth_hdr, huge_body, "application/json");
  REQUIRE(huge_res != nullptr);
  CHECK(huge_res->status == 413);

  // POST /api/rules appends custom rule and immediately blocks in RuleStore
  CHECK(rule_store.load()->match("freshly-blocked.example").action == nxdrop::MatchAction::Allow);
  const auto add_res = cli.Post("/api/rules", auth_hdr, R"({"rule":"||freshly-blocked.example^"})", "application/json");
  REQUIRE(add_res != nullptr);
  CHECK(add_res->status == 200);
  CHECK(rule_store.load()->match("freshly-blocked.example").action == nxdrop::MatchAction::Block);

  // POST /api/reload increments generation
  const std::uint64_t gen_before = rule_store.load()->generation;
  const auto reload_res = cli.Post("/api/reload", auth_hdr, "", "application/json");
  REQUIRE(reload_res != nullptr);
  CHECK(reload_res->status == 200);
  CHECK(rule_store.load()->generation == gen_before + 1);

  admin.stop();
}

TEST_CASE("AdminServer rejects non-loopback bind without auth_token", "[admin][security]") {
  const auto bad = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "0.0.0.0",
      .listen_port = 0,
      .auth_token = "",
      .on_reload = {},
      .on_add_rule = {},
  });
  REQUIRE_FALSE(bad.has_value());
  CHECK(bad.error().code == nxdrop::ErrorCode::InvalidArgument);

  const auto bad_lan = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "192.168.1.1",
      .listen_port = 0,
      .auth_token = "",
      .on_reload = {},
      .on_add_rule = {},
  });
  REQUIRE_FALSE(bad_lan.has_value());
  CHECK(bad_lan.error().code == nxdrop::ErrorCode::InvalidArgument);

  const auto ok_loopback = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "",
      .on_reload = {},
      .on_add_rule = {},
  });
  CHECK(ok_loopback.has_value());

  const auto ok_with_token = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "0.0.0.0",
      .listen_port = 0,
      .auth_token = "strong-token",
      .on_reload = {},
      .on_add_rule = {},
  });
  CHECK(ok_with_token.has_value());
}

TEST_CASE("ListFetcher fetches over HTTP, caches ETag for 304 Not Modified, and atomically replaces on update",
          "[rules][fetcher]") {
  std::mutex state_mu;
  std::string current_etag = "\"v1\"";
  std::string current_body = "||ads-v1.example^\n";

  httplib::Server svr;
  svr.Get("/list.txt", [&](const httplib::Request &req, httplib::Response &res) {
    const std::scoped_lock lock(state_mu);
    if (req.has_header("If-None-Match") && req.get_header_value("If-None-Match") == current_etag) {
      res.status = 304;
      res.set_header("ETag", current_etag);
      return;
    }
    res.status = 200;
    res.set_header("ETag", current_etag);
    res.set_content(current_body, "text/plain");
  });

  const int port = svr.bind_to_any_port("127.0.0.1");
  REQUIRE(port > 0);
  std::thread svr_thread([&] { svr.listen_after_bind(); });
  struct ServerStopGuard {
    httplib::Server *s;
    std::thread *t;
    ~ServerStopGuard() {
      s->stop();
      if (t->joinable()) {
        t->join();
      }
    }
  };
  const ServerStopGuard stop_guard{.s = &svr, .t = &svr_thread};

  const NXDROP_TU::TempFileGuard dest_file("fetched_list.txt");
  const std::filesystem::path meta_path(dest_file.path.string() + ".meta");
  std::filesystem::remove(dest_file.path);
  std::filesystem::remove(meta_path);

  const nxdrop::ListFetchRequest req{
      .url = "http://127.0.0.1:" + std::to_string(port) + "/list.txt",
      .dest_path = dest_file.path.string(),
      .timeout_ms = 5000,
  };

  // 1. First fetch -> 200, writes list + meta atomically.
  const auto r1 = nxdrop::fetch_filter_list(req);
  REQUIRE(r1.has_value());
  CHECK(r1->status_code == 200);
  CHECK(r1->updated);
  CHECK_FALSE(r1->not_modified);
  CHECK(r1->etag == "\"v1\"");
  CHECK(NXDROP_TU::read_file_contents(dest_file.path) == "||ads-v1.example^\n");
  CHECK(std::filesystem::exists(meta_path));

  // 2. Second fetch -> sends If-None-Match -> 304 Not Modified.
  const auto r2 = nxdrop::fetch_filter_list(req);
  REQUIRE(r2.has_value());
  CHECK(r2->status_code == 304);
  CHECK_FALSE(r2->updated);
  CHECK(r2->not_modified);
  CHECK(NXDROP_TU::read_file_contents(dest_file.path) == "||ads-v1.example^\n");

  // 3. Server updates ETag + body -> 200 replaces file atomically.
  {
    const std::scoped_lock lock(state_mu);
    current_etag = "\"v2\"";
    current_body = "||ads-v2.example^\n||tracker-v2.example^\n";
  }
  const auto r3 = nxdrop::fetch_filter_list(req);
  REQUIRE(r3.has_value());
  CHECK(r3->status_code == 200);
  CHECK(r3->updated);
  CHECK_FALSE(r3->not_modified);
  CHECK(r3->etag == "\"v2\"");
  CHECK(NXDROP_TU::read_file_contents(dest_file.path) == "||ads-v2.example^\n||tracker-v2.example^\n");

  std::filesystem::remove(meta_path);
}

TEST_CASE("ListFetcher aborts oversized plain HTTP responses and rejects chunked length overflows",
          "[rules][fetcher][security]") {
  std::atomic<std::size_t> chunks_sent{0};
  httplib::Server svr;
  svr.Get("/huge.txt", [&](const httplib::Request & /*req*/, httplib::Response &res) {
    res.set_content_provider(std::size_t{2} * 1024U * 1024U, "text/plain",
                             [&chunks_sent](std::size_t /*offset*/, std::size_t length, httplib::DataSink &sink) {
                               const std::size_t n = std::min<std::size_t>(length, 16384U);
                               const std::string chunk(n, 'x');
                               chunks_sent.fetch_add(1, std::memory_order_relaxed);
                               return sink.write(chunk.data(), chunk.size());
                             });
  });

  const int port = svr.bind_to_any_port("127.0.0.1");
  REQUIRE(port > 0);
  std::thread svr_thread([&] { svr.listen_after_bind(); });
  struct ServerStopGuard {
    httplib::Server *s;
    std::thread *t;
    ~ServerStopGuard() {
      s->stop();
      if (t->joinable()) {
        t->join();
      }
    }
  };
  const ServerStopGuard stop_guard{.s = &svr, .t = &svr_thread};

  const NXDROP_TU::TempFileGuard dest_file("oversized_list.txt");
  std::filesystem::remove(dest_file.path);

  const nxdrop::ListFetchRequest req{
      .url = "http://127.0.0.1:" + std::to_string(port) + "/huge.txt",
      .dest_path = dest_file.path.string(),
      .timeout_ms = 5000,
      .max_bytes = 4096,
  };
  const auto res = nxdrop::fetch_filter_list(req);
  REQUIRE_FALSE(res.has_value());
  CHECK(res.error().code == nxdrop::ErrorCode::ResourceExhausted);
  CHECK_FALSE(std::filesystem::exists(dest_file.path));

  // Verify chunked decoder rejects 64-bit wraparound lengths safely without overflow.
  const auto valid_chunked = nxdrop::detail::decode_chunked_body("5\r\nhello\r\n0\r\n\r\n", 1024);
  REQUIRE(valid_chunked.has_value());
  CHECK(*valid_chunked == "hello");

  const auto overflow_max = nxdrop::detail::decode_chunked_body("ffffffffffffffff\r\nabcd\r\n0\r\n\r\n", 1024);
  REQUIRE_FALSE(overflow_max.has_value());
  CHECK(overflow_max.error().code == nxdrop::ErrorCode::ResourceExhausted);

  const auto overflow_pos = nxdrop::detail::decode_chunked_body("ffffffffffffffff\r\nabcd\r\n0\r\n\r\n",
                                                                std::numeric_limits<std::size_t>::max());
  REQUIRE_FALSE(overflow_pos.has_value());
  CHECK(overflow_pos.error().code == nxdrop::ErrorCode::IoError);

  // Verify HTTP/1.1 response parser rejects negative, out-of-range, and non-HTTP/1.x status lines.
  CHECK_FALSE(nxdrop::detail::parse_http1_response("HTTP/1.1 -05 OK\r\n\r\n", 1024).has_value());
  CHECK_FALSE(nxdrop::detail::parse_http1_response("HTTP/ -01 OK\r\n\r\n", 1024).has_value());
  CHECK_FALSE(nxdrop::detail::parse_http1_response("HTTP/1.1 999 Weird\r\n\r\n", 1024).has_value());
  CHECK_FALSE(nxdrop::detail::parse_http1_response("HTTP/1.1 050 Low\r\n\r\n", 1024).has_value());
  CHECK_FALSE(nxdrop::detail::parse_http1_response("JUNK 200 OK\r\n\r\n", 1024).has_value());
  const auto ok_resp = nxdrop::detail::parse_http1_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", 1024);
  REQUIRE(ok_resp.has_value());
  CHECK(ok_resp->status_code == 200);
  CHECK(ok_resp->body == "hi");
}

TEST_CASE("Config serializes to TOML, round-trips through load_config_from_string, and saves atomically", "[config]") {
  constexpr std::string_view kSourceToml = R"(
[server]
listen_udp = "127.0.0.1:5353"
workers = 4
reuse_port = false
block_mode = "refused"
listen_tcp = "127.0.0.1:5353"
tls_cert = "/etc/nxdrop/cert.pem"
tls_key = "/etc/nxdrop/key.pem"
listen_dot = "127.0.0.1:8853"

[upstreams]
policy = "round_robin"
timeout_ms = 1200
servers = ["udp://1.1.1.1:53", "tls://9.9.9.9:853", "https://dns.quad9.net:443/dns-query"]

[[upstreams.conditional]]
domain = "corp.local"
servers = ["udp://10.0.0.53:53"]

[cache]
shard_count = 16
max_entries_per_shard = 1024
stale_grace_secs = 60
stale_reply_ttl_secs = 15
max_ttl_secs = 7200

[rules]
dhcp_leases_path = "/var/lib/misc/dnsmasq.leases"
custom_rules = ["||ads.example^", "@@||ok.ads.example^"]

[[rules.lists]]
name = "oisd"
path = "/etc/nxdrop/oisd.txt"
url = "https://big.oisd.nl"

[[clients]]
name = "tv"
ips = ["192.168.1.50"]
cidrs = ["192.168.2.0/24"]
tags = ["iot", "media"]

[admin]
enabled = true
listen = "127.0.0.1:8085"
auth_token = "super-secret-token"
)";

  const auto orig = nxdrop::load_config_from_string(kSourceToml);
  REQUIRE(orig.has_value());

  const std::string emitted = nxdrop::serialize_config_to_toml(*orig);
  const auto roundtrip = nxdrop::load_config_from_string(emitted);
  REQUIRE(roundtrip.has_value());

  CHECK(roundtrip->server.listen_udp == orig->server.listen_udp);
  CHECK(roundtrip->server.workers == orig->server.workers);
  CHECK(roundtrip->server.reuse_port == orig->server.reuse_port);
  CHECK(roundtrip->server.block_mode == orig->server.block_mode);
  CHECK(roundtrip->server.listen_tcp == orig->server.listen_tcp);
  CHECK(roundtrip->server.listen_dot == orig->server.listen_dot);
  CHECK(roundtrip->upstreams.policy == orig->upstreams.policy);
  CHECK(roundtrip->upstreams.timeout_ms == orig->upstreams.timeout_ms);
  REQUIRE(roundtrip->upstreams.servers.size() == 3);
  CHECK(nxdrop::format_upstream_url(roundtrip->upstreams.servers[0]) == "udp://1.1.1.1:53");
  CHECK(nxdrop::format_upstream_url(roundtrip->upstreams.servers[1]) == "tls://9.9.9.9:853");
  CHECK(nxdrop::format_upstream_url(roundtrip->upstreams.servers[2]) == "https://dns.quad9.net:443/dns-query");
  REQUIRE(roundtrip->upstreams.conditional.size() == 1);
  CHECK(roundtrip->upstreams.conditional[0].domain_suffix == "corp.local");
  CHECK(roundtrip->cache.shard_count == orig->cache.shard_count);
  CHECK(roundtrip->cache.max_entries_per_shard == orig->cache.max_entries_per_shard);
  CHECK(roundtrip->rules.dhcp_leases_path == orig->rules.dhcp_leases_path);
  CHECK(roundtrip->rules.custom_rules == orig->rules.custom_rules);
  REQUIRE(roundtrip->rules.lists.size() == 1);
  CHECK(roundtrip->rules.lists[0].name == "oisd");
  CHECK(roundtrip->rules.lists[0].path == "/etc/nxdrop/oisd.txt");
  CHECK(roundtrip->rules.lists[0].url == "https://big.oisd.nl");
  REQUIRE(roundtrip->clients.size() == 1);
  CHECK(roundtrip->clients[0].name == "tv");
  CHECK(roundtrip->clients[0].ips == orig->clients[0].ips);
  CHECK(roundtrip->clients[0].cidrs == orig->clients[0].cidrs);
  CHECK(roundtrip->clients[0].tags == orig->clients[0].tags);
  CHECK(roundtrip->admin.enabled == orig->admin.enabled);
  CHECK(roundtrip->admin.listen == orig->admin.listen);
  CHECK(roundtrip->admin.auth_token == "super-secret-token");

  const std::string json = nxdrop::format_config_json(*orig, "/etc/nxdrop/nxdrop.toml", true);
  CHECK(json.contains(R"("auth_token_set":true)"));
  CHECK(json.contains(R"("writable":true)"));
  CHECK_FALSE(json.contains("super-secret-token"));

  const NXDROP_TU::TempFileGuard saved_file("saved_config.toml");
  REQUIRE(nxdrop::save_config_to_file(saved_file.path.string(), emitted).has_value());
  const auto loaded = nxdrop::load_config_from_file(saved_file.path.string());
  REQUIRE(loaded.has_value());
  CHECK(loaded->admin.auth_token == "super-secret-token");
}

TEST_CASE("AdminServer extended API: stats summary, querylog filters, rules CRUD/test, and config management",
          "[admin][e2e]") {
  const NXDROP_TU::TempFileGuard list_file("ext_admin_rules.txt");
  NXDROP_TU::write_file_contents(list_file.path, "||blocked-ads.example^\n");

  const NXDROP_TU::TempFileGuard cfg_file("ext_admin_config.toml");

  auto ann_res = nxdrop::RuleAnnotator::create();
  REQUIRE(ann_res.has_value());
  auto &annotator = **ann_res;
  REQUIRE(annotator.set_list_files({list_file.path.string()}).has_value());

  nxdrop::RuleStore rule_store;
  std::vector<nxdrop::FilterListConfig> lists = {
      nxdrop::FilterListConfig{.name = "ads",
                               .path = list_file.path.string(),
                               .url = "",
                               .enabled = true,
                               .whitelist = false,
                               .clients = {},
                               .tags = {}},
  };
  std::vector<std::string> custom_rules = {"||custom-block.example^"};
  std::uint64_t generation = 0;

  const auto reload_fn = [&] -> nxdrop::Status {
    nxdrop::RuleCompiler compiler;
    compiler.add_list(NXDROP_TU::read_file_contents(list_file.path), 0);
    for (const std::string &r : custom_rules) {
      compiler.add_list(r, 1);
    }
    rule_store.publish(compiler.build(++generation));
    return {};
  };
  REQUIRE(reload_fn().has_value());

  const auto upstream_ep = nxdrop::parse_upstream_url("udp://127.0.0.1:1");
  REQUIRE(upstream_ep.has_value());
  auto resolver_res = nxdrop::ForwardingResolver::create(nxdrop::ForwardingResolverConfig{
      .upstreams = {*upstream_ep},
      .upstream_timeout_ms = 200,
      .policy = nxdrop::UpstreamPolicy::Fastest,
  });
  REQUIRE(resolver_res.has_value());
  auto &resolver = **resolver_res;

  nxdrop::NxdropConfig current_cfg{};
  current_cfg.upstreams.servers = {*upstream_ep};
  current_cfg.rules.lists = lists;
  current_cfg.rules.custom_rules = custom_rules;
  current_cfg.admin.auth_token = "tok-secret-999";

  nxdrop::Metrics metrics(1);
  nxdrop::QueryLog query_log(64);
  query_log.record(nxdrop::QueryLogEntry{
      .timestamp_ms = 1000,
      .client_ip = "192.168.1.10",
      .qname = "blocked-ads.example",
      .qtype = nxdrop::kDnsTypeA,
      .action = nxdrop::MatchAction::Block,
      .cache_status = nxdrop::CacheLookupStatus::Miss,
      .latency_us = 15,
      .list_idx = 0,
      .file_offset = 0,
      .rule_text = "",
      .has_rule_loc = true,
  });
  query_log.record(nxdrop::QueryLogEntry{
      .timestamp_ms = 2000,
      .client_ip = "192.168.1.10",
      .qname = "ok.example",
      .qtype = nxdrop::kDnsTypeAaaa,
      .action = nxdrop::MatchAction::Allow,
      .cache_status = nxdrop::CacheLookupStatus::Hit,
      .latency_us = 8,
      .list_idx = 0,
      .file_offset = 0,
      .rule_text = "",
      .has_rule_loc = false,
  });
  query_log.record(nxdrop::QueryLogEntry{
      .timestamp_ms = 3000,
      .client_ip = "192.168.1.20",
      .qname = "stale.example",
      .qtype = nxdrop::kDnsTypeA,
      .action = nxdrop::MatchAction::Allow,
      .cache_status = nxdrop::CacheLookupStatus::StaleHit,
      .latency_us = 12,
      .list_idx = 0,
      .file_offset = 0,
      .rule_text = "",
      .has_rule_loc = false,
  });

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "tok-secret-999",
      .metrics = &metrics,
      .query_log = &query_log,
      .annotator = &annotator,
      .rule_store = &rule_store,
      .resolver = &resolver,
      .on_reload = reload_fn,
      .on_add_rule = [&](std::string_view rule) -> nxdrop::Status {
        custom_rules.emplace_back(rule);
        return reload_fn();
      },
      .on_get_config =
          [&] {
            return nxdrop::ConfigSnapshot{
                .config = current_cfg,
                .config_path = cfg_file.path.string(),
                .writable = true,
            };
          },
      .on_save_config = [&](std::string_view toml_text) -> nxdrop::Result<nxdrop::ConfigSaveResult> {
        auto parsed = nxdrop::load_config_from_string(toml_text);
        if (!parsed) {
          return std::unexpected(parsed.error());
        }
        if (parsed->upstreams.servers.empty()) {
          return std::unexpected(nxdrop::Error{.code = nxdrop::ErrorCode::InvalidArgument,
                                               .sys_errno = 0,
                                               .message = "upstreams.servers must not be empty"});
        }
        bool preserved = false;
        if (parsed->admin.auth_token.empty() && !current_cfg.admin.auth_token.empty()) {
          parsed->admin.auth_token = current_cfg.admin.auth_token;
          preserved = true;
        }
        const std::string to_write = preserved ? nxdrop::serialize_config_to_toml(*parsed) : std::string(toml_text);
        if (const auto st = nxdrop::save_config_to_file(cfg_file.path.string(), to_write); !st) {
          return std::unexpected(st.error());
        }
        resolver.set_policy(parsed->upstreams.policy);
        current_cfg = std::move(*parsed);
        const auto snap = rule_store.load();
        return nxdrop::ConfigSaveResult{
            .restart_required = false,
            .reloaded_rules = false,
            .generation = snap->generation,
            .rule_count = snap->rule_count,
        };
      },
      .on_get_rules =
          [&] {
            const auto snap = rule_store.load();
            return nxdrop::RulesOverview{
                .generation = snap->generation,
                .rule_count = snap->rule_count,
                .lists = lists,
                .custom_rules = custom_rules,
                .blocked_services = {},
                .safe_search_enabled = false,
                .safe_search_engines = {},
                .service_schedules = {},
            };
          },
      .on_remove_rule = [&](std::string_view rule) -> nxdrop::Status {
        const auto it = std::ranges::find(custom_rules, rule);
        if (it == custom_rules.end()) {
          return std::unexpected(
              nxdrop::Error{.code = nxdrop::ErrorCode::NotFound, .sys_errno = 0, .message = "rule not found"});
        }
        custom_rules.erase(it);
        return reload_fn();
      },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr = {{"Authorization", "Bearer tok-secret-999"}};

  // 1. GET /api/stats includes upstreams health & pool stats
  const auto stats_res = cli.Get("/api/stats", auth_hdr);
  REQUIRE(stats_res != nullptr);
  CHECK(stats_res->status == 200);
  CHECK(stats_res->body.contains(R"("upstreams":[{"url":"udp://127.0.0.1:1","proto":"udp")"));
  CHECK(stats_res->body.contains(R"("pool":{"connections_created":0,"connections_reused":0,"reconnect_retries":0})"));

  // 2. GET /api/stats/summary
  const auto sum_res = cli.Get("/api/stats/summary", auth_hdr);
  REQUIRE(sum_res != nullptr);
  CHECK(sum_res->status == 200);
  CHECK(sum_res->body.contains(R"("window_queries":3)"));
  CHECK(sum_res->body.contains(R"("top_blocked":[{"domain":"blocked-ads.example","count":1}])"));
  CHECK(sum_res->body.contains(R"("client_ip":"192.168.1.10","count":2,"blocked":1)"));
  CHECK(sum_res->body.contains(R"("qtype":1,"count":2)"));
  CHECK(sum_res->body.contains(R"("qtype":28,"count":1)"));
  CHECK(sum_res->body.contains(R"("timeline":[)"));

  // 3. GET /api/querylog filtering (action, cache, q)
  const auto ql_block = cli.Get("/api/querylog?action=block", auth_hdr);
  REQUIRE(ql_block != nullptr);
  CHECK(ql_block->status == 200);
  CHECK(ql_block->body.contains("blocked-ads.example"));
  CHECK_FALSE(ql_block->body.contains("ok.example"));

  const auto ql_cache = cli.Get("/api/querylog?cache=stale", auth_hdr);
  REQUIRE(ql_cache != nullptr);
  CHECK(ql_cache->status == 200);
  CHECK(ql_cache->body.contains("stale.example"));
  CHECK_FALSE(ql_cache->body.contains("ok.example"));

  const auto ql_search = cli.Get("/api/querylog?q=192.168.1.20", auth_hdr);
  REQUIRE(ql_search != nullptr);
  CHECK(ql_search->status == 200);
  CHECK(ql_search->body.contains("stale.example"));
  CHECK_FALSE(ql_search->body.contains("blocked-ads.example"));

  // 4. GET /api/rules, GET /api/rules/test, DELETE /api/rules
  const auto rules_res = cli.Get("/api/rules", auth_hdr);
  REQUIRE(rules_res != nullptr);
  CHECK(rules_res->status == 200);
  CHECK(rules_res->body.contains(R"("name":"ads")"));
  CHECK(rules_res->body.contains(R"("||custom-block.example^")"));

  const auto test_blocked = cli.Get("/api/rules/test?domain=blocked-ads.example&qtype=A", auth_hdr);
  REQUIRE(test_blocked != nullptr);
  CHECK(test_blocked->status == 200);
  CHECK(test_blocked->body.contains(R"("action":"block")"));
  CHECK(test_blocked->body.contains(R"("has_rule_loc":true)"));
  CHECK(test_blocked->body.contains(R"("rule_text":"||blocked-ads.example^")"));

  const auto test_allowed = cli.Get("/api/rules/test?domain=safe.example&qtype=AAAA", auth_hdr);
  REQUIRE(test_allowed != nullptr);
  CHECK(test_allowed->status == 200);
  CHECK(test_allowed->body.contains(R"("action":"allow")"));
  CHECK(test_allowed->body.contains(R"("has_rule_loc":false)"));

  const auto del_res = cli.Delete("/api/rules", auth_hdr, R"({"rule":"||custom-block.example^"})", "application/json");
  REQUIRE(del_res != nullptr);
  CHECK(del_res->status == 200);
  CHECK(rule_store.load()->match("custom-block.example").action == nxdrop::MatchAction::Allow);

  const auto del_missing =
      cli.Delete("/api/rules", auth_hdr, R"({"rule":"||does-not-exist.example^"})", "application/json");
  REQUIRE(del_missing != nullptr);
  CHECK(del_missing->status == 404);

  // 5. GET /api/config redacts auth_token
  const auto cfg_res = cli.Get("/api/config", auth_hdr);
  REQUIRE(cfg_res != nullptr);
  CHECK(cfg_res->status == 200);
  CHECK(cfg_res->body.contains(R"("auth_token_set":true)"));
  CHECK_FALSE(cfg_res->body.contains("tok-secret-999"));

  // 6. POST /api/config/validate
  const auto val_ok = cli.Post(
      "/api/config/validate", auth_hdr,
      R"({"toml":"[server]\nlisten_udp = \"127.0.0.1:5353\"\n[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\n"})",
      "application/json");
  REQUIRE(val_ok != nullptr);
  CHECK(val_ok->status == 200);
  CHECK(val_ok->body.contains(R"("valid":true)"));

  const auto val_bad = cli.Post("/api/config/validate", auth_hdr, R"({"toml":"[server\nbroken"})", "application/json");
  REQUIRE(val_bad != nullptr);
  CHECK(val_bad->status == 400);
  CHECK(val_bad->body.contains(R"("valid":false)"));

  // 7. PUT /api/config preserves auth_token when omitted, rejects invalid TOML
  const auto put_bad =
      cli.Put("/api/config", auth_hdr, R"({"toml":"[upstreams]\nservers = []\n"})", "application/json");
  REQUIRE(put_bad != nullptr);
  CHECK(put_bad->status == 400);

  const auto put_ok = cli.Put(
      "/api/config", auth_hdr,
      R"({"toml":"[server]\nlisten_udp = \"0.0.0.0:53\"\n[upstreams]\npolicy = \"parallel\"\nservers = [\"udp://127.0.0.1:1\"]\n[admin]\nenabled = true\nlisten = \"127.0.0.1:8080\"\n"})",
      "application/json");
  REQUIRE(put_ok != nullptr);
  CHECK(put_ok->status == 200);
  CHECK(put_ok->body.contains(R"("status":"ok")"));
  CHECK(resolver.policy() == nxdrop::UpstreamPolicy::Parallel);
  CHECK(current_cfg.admin.auth_token == "tok-secret-999");

  const auto persisted = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(persisted.has_value());
  CHECK(persisted->admin.auth_token == "tok-secret-999");
  CHECK(persisted->upstreams.policy == nxdrop::UpstreamPolicy::Parallel);

  admin.stop();
}

TEST_CASE("AdminServer serves pre-gzipped and plain embedded web UI based on Accept-Encoding", "[admin][webui]") {
  nxdrop::AdminServerConfig cfg{};
  cfg.listen_host = "127.0.0.1";
  cfg.listen_port = 0;
  auto admin_res = nxdrop::AdminServer::create(std::move(cfg));
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());
  REQUIRE(admin.bound_port() > 0);

  httplib::Client cli("127.0.0.1", admin.bound_port());
  cli.set_decompress(false);

  const auto plain_res = cli.Get("/");
  REQUIRE(plain_res != nullptr);
  CHECK(plain_res->status == 200);
  CHECK(plain_res->get_header_value("Content-Encoding").empty());
  CHECK(plain_res->get_header_value("Vary") == "Accept-Encoding");
  CHECK(plain_res->get_header_value("Cache-Control") == "no-cache");
  CHECK(plain_res->body.contains("<title>nxdrop</title>"));

  const httplib::Headers gz_hdr = {{"Accept-Encoding", "deflate, GZip"}};
  const auto gz_res = cli.Get("/", gz_hdr);
  REQUIRE(gz_res != nullptr);
  CHECK(gz_res->status == 200);
  CHECK(gz_res->get_header_value("Content-Encoding") == "gzip");
  CHECK(gz_res->get_header_value("Vary") == "Accept-Encoding");
  CHECK(gz_res->get_header_value("Cache-Control") == "no-cache");
  REQUIRE(gz_res->body.size() >= 2U);
  CHECK(static_cast<unsigned char>(gz_res->body[0]) == 0x1FU);
  CHECK(static_cast<unsigned char>(gz_res->body[1]) == 0x8BU);
  CHECK(gz_res->body.size() < plain_res->body.size());

  admin.stop();
}

TEST_CASE("ListFetcher follows HTTP redirects, rejects HTTPS downgrade, and creates missing parent dirs",
          "[rules][fetcher][security]") {
  httplib::Server svr;
  int port = 0;
  svr.Get("/redirect-abs", [&](const httplib::Request & /*req*/, httplib::Response &res) {
    res.status = 301;
    res.set_header("Location", "http://127.0.0.1:" + std::to_string(port) + "/redirect-rel");
  });
  svr.Get("/redirect-rel", [](const httplib::Request & /*req*/, httplib::Response &res) {
    res.status = 302;
    res.set_header("Location", "/final/list.txt");
  });
  svr.Get("/final/list.txt", [](const httplib::Request & /*req*/, httplib::Response &res) {
    res.status = 200;
    res.set_header("ETag", "\"redir-v1\"");
    res.set_content("||redirected.example^\n", "text/plain");
  });
  svr.Get("/loop", [](const httplib::Request & /*req*/, httplib::Response &res) {
    res.status = 302;
    res.set_header("Location", "/loop");
  });

  port = svr.bind_to_any_port("127.0.0.1");
  REQUIRE(port > 0);
  std::thread svr_thread([&] { svr.listen_after_bind(); });
  struct ServerStopGuard {
    httplib::Server *s;
    std::thread *t;
    ~ServerStopGuard() {
      s->stop();
      if (t->joinable()) {
        t->join();
      }
    }
  };
  const ServerStopGuard stop_guard{.s = &svr, .t = &svr_thread};

  const std::filesystem::path temp_root =
      std::filesystem::temp_directory_path() / ("nxdrop_redir_dir_" + std::to_string(::getpid()));
  struct TempDirGuard {
    std::filesystem::path dir;
    ~TempDirGuard() {
      std::error_code ec;
      std::filesystem::remove_all(dir, ec);
    }
  };
  const TempDirGuard dir_guard{.dir = temp_root};
  std::error_code pre_ec;
  std::filesystem::remove_all(temp_root, pre_ec);

  const std::filesystem::path nested_dest = temp_root / "nested" / "lists" / "redir.txt";
  const auto res = nxdrop::fetch_filter_list(nxdrop::ListFetchRequest{
      .url = "http://127.0.0.1:" + std::to_string(port) + "/redirect-abs",
      .dest_path = nested_dest.string(),
      .timeout_ms = 5000,
  });
  REQUIRE(res.has_value());
  CHECK(res->status_code == 200);
  CHECK(res->updated);
  CHECK(res->etag == "\"redir-v1\"");
  CHECK(std::filesystem::exists(nested_dest));
  CHECK(NXDROP_TU::read_file_contents(nested_dest) == "||redirected.example^\n");

  // Excessive redirects (> 5 hops) fail cleanly.
  const auto loop_res = nxdrop::fetch_filter_list(nxdrop::ListFetchRequest{
      .url = "http://127.0.0.1:" + std::to_string(port) + "/loop",
      .dest_path = (temp_root / "loop.txt").string(),
      .timeout_ms = 5000,
  });
  REQUIRE_FALSE(loop_res.has_value());
  CHECK(loop_res.error().code == nxdrop::ErrorCode::IoError);

  // HTTP/1.1 parser captures Location header on 3xx responses.
  const auto raw_301 = nxdrop::detail::parse_http1_response(
      "HTTP/1.1 301 Moved\r\nLocation: https://cdn.example/list.txt\r\n\r\n", 1024);
  REQUIRE(raw_301.has_value());
  CHECK(raw_301->status_code == 301);
  CHECK(raw_301->location == "https://cdn.example/list.txt");

  // HTTPS -> HTTP downgrade redirect is refused.
  const auto downgrade =
      nxdrop::detail::resolve_redirect_url("https://secure.example/list.txt", "http://insecure.example/list.txt");
  REQUIRE_FALSE(downgrade.has_value());
  CHECK(downgrade.error().code == nxdrop::ErrorCode::InvalidArgument);

  // HTTPS -> HTTPS and relative redirects resolve properly.
  const auto https_ok = nxdrop::detail::resolve_redirect_url("https://a.example/old.txt", "https://b.example/new.txt");
  REQUIRE(https_ok.has_value());
  CHECK(*https_ok == "https://b.example/new.txt");

  const auto rel_root = nxdrop::detail::resolve_redirect_url("https://a.example/dir/old.txt", "/v2/list.txt");
  REQUIRE(rel_root.has_value());
  CHECK(*rel_root == "https://a.example/v2/list.txt");

  const auto proto_rel = nxdrop::detail::resolve_redirect_url("https://a.example/old.txt", "//cdn.example/list.txt");
  REQUIRE(proto_rel.has_value());
  CHECK(*proto_rel == "https://cdn.example/list.txt");
}

TEST_CASE("RulesConfig update_interval_secs and lists_dir round-trip and trusted catalog sanity", "[config]") {
  constexpr std::string_view kToml = R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[rules]
update_interval_secs = 7200
lists_dir = "/var/lib/nxdrop/lists"
)";

  const auto parsed = nxdrop::load_config_from_string(kToml);
  REQUIRE(parsed.has_value());
  CHECK(parsed->rules.update_interval_secs == 7200);
  CHECK(parsed->rules.lists_dir == "/var/lib/nxdrop/lists");

  const std::string emitted = nxdrop::serialize_config_to_toml(*parsed);
  const auto roundtrip = nxdrop::load_config_from_string(emitted);
  REQUIRE(roundtrip.has_value());
  CHECK(roundtrip->rules.update_interval_secs == 7200);
  CHECK(roundtrip->rules.lists_dir == "/var/lib/nxdrop/lists");

  const std::string json = nxdrop::format_config_json(*parsed, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(R"("update_interval_secs":7200)"));
  CHECK(json.contains(R"("lists_dir":"/var/lib/nxdrop/lists")"));

  // 0 disables periodic updates; negative and > 30 days are rejected.
  const auto disabled = nxdrop::load_config_from_string("[rules]\nupdate_interval_secs = 0\n");
  REQUIRE(disabled.has_value());
  CHECK(disabled->rules.update_interval_secs == 0);

  CHECK_FALSE(nxdrop::load_config_from_string("[rules]\nupdate_interval_secs = -1\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[rules]\nupdate_interval_secs = 2592001\n").has_value());

  const auto catalog = nxdrop::trusted_filter_list_catalog();
  REQUIRE_FALSE(catalog.empty());
  std::unordered_set<std::string_view> seen_ids;
  std::unordered_set<std::string_view> seen_urls;
  std::unordered_set<std::string_view> finished_categories;
  std::string_view prev_category;
  for (const nxdrop::TrustedFilterList &item : catalog) {
    CHECK_FALSE(item.id.empty());
    CHECK(seen_ids.insert(item.id).second);
    CHECK_FALSE(item.name.empty());
    CHECK_FALSE(item.category.empty());
    CHECK_FALSE(item.description.empty());
    CHECK(item.url.starts_with("https://"));
    CHECK(item.homepage.starts_with("https://"));
    CHECK(seen_urls.insert(item.url).second);
    if (item.category != prev_category) {
      if (!prev_category.empty()) {
        finished_categories.insert(prev_category);
      }
      CHECK_FALSE(finished_categories.contains(item.category));
      prev_category = item.category;
    }
  }
}

TEST_CASE("AdminServer list catalog, add/remove lists, and ETag-aware check-updates", "[admin][lists][e2e]") {
  std::mutex feed_mu;
  std::string feed_etag = "\"feed-v1\"";
  std::string feed_body = "||tracker-v1.example^\n";

  httplib::Server feed_svr;
  feed_svr.Get("/feed.txt", [&](const httplib::Request &req, httplib::Response &res) {
    const std::scoped_lock lock(feed_mu);
    if (req.has_header("If-None-Match") && req.get_header_value("If-None-Match") == feed_etag) {
      res.status = 304;
      res.set_header("ETag", feed_etag);
      return;
    }
    res.status = 200;
    res.set_header("ETag", feed_etag);
    res.set_content(feed_body, "text/plain");
  });

  const int feed_port = feed_svr.bind_to_any_port("127.0.0.1");
  REQUIRE(feed_port > 0);
  std::thread feed_thread([&] { feed_svr.listen_after_bind(); });
  struct ServerStopGuard {
    httplib::Server *s;
    std::thread *t;
    ~ServerStopGuard() {
      s->stop();
      if (t->joinable()) {
        t->join();
      }
    }
  };
  const ServerStopGuard feed_guard{.s = &feed_svr, .t = &feed_thread};

  const NXDROP_TU::TempFileGuard feed_dest("admin_feed.txt");
  const std::filesystem::path feed_meta(feed_dest.path.string() + ".meta");
  std::filesystem::remove(feed_dest.path);
  std::filesystem::remove(feed_meta);

  nxdrop::RuleStore rule_store;
  std::vector<nxdrop::FilterListConfig> lists;
  std::uint64_t generation = 0;
  std::int64_t last_check_ms = 0;
  std::int64_t last_changed_ms = 0;
  std::int64_t next_check_ms = 500000;
  std::string last_status;

  const auto compile_fn = [&] {
    nxdrop::RuleCompiler compiler;
    std::uint16_t idx = 0;
    for (const auto &fl : lists) {
      compiler.add_list(NXDROP_TU::read_file_contents(fl.path), idx++);
    }
    rule_store.publish(compiler.build(++generation));
  };
  compile_fn();

  const auto make_overview = [&] {
    const auto snap = rule_store.load();
    return nxdrop::RulesOverview{
        .generation = snap->generation,
        .rule_count = snap->rule_count,
        .lists = lists,
        .custom_rules = {},
        .blocked_services = {},
        .safe_search_enabled = false,
        .safe_search_engines = {},
        .service_schedules = {},
        .update_interval_secs = 3600,
        .last_update_check_ms = last_check_ms,
        .last_update_changed_ms = last_changed_ms,
        .next_update_check_ms = next_check_ms,
        .last_update_status = last_status,
    };
  };

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "tok-lists",
      .rule_store = &rule_store,
      .on_get_rules = make_overview,
      .on_add_list = [&](const nxdrop::FilterListConfig &fl) -> nxdrop::Result<nxdrop::RulesOverview> {
        for (const auto &existing : lists) {
          if (existing.name == fl.name || (!fl.url.empty() && existing.url == fl.url)) {
            return std::unexpected(nxdrop::Error{
                .code = nxdrop::ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list already exists"});
          }
        }
        if (!fl.url.empty()) {
          if (const auto st = nxdrop::fetch_filter_list(nxdrop::ListFetchRequest{.url = fl.url, .dest_path = fl.path});
              !st) {
            return std::unexpected(st.error());
          }
        }
        lists.push_back(fl);
        compile_fn();
        return make_overview();
      },
      .on_remove_list = [&](std::string_view name) -> nxdrop::Result<nxdrop::RulesOverview> {
        const auto it = std::ranges::find_if(lists, [name](const auto &fl) { return fl.name == name; });
        if (it == lists.end()) {
          return std::unexpected(
              nxdrop::Error{.code = nxdrop::ErrorCode::NotFound, .sys_errno = 0, .message = "filter list not found"});
        }
        lists.erase(it);
        compile_fn();
        return make_overview();
      },
      .on_check_updates = [&] -> nxdrop::Result<nxdrop::ListUpdateSummary> {
        nxdrop::ListUpdateSummary summary{};
        for (const auto &fl : lists) {
          if (fl.url.empty()) {
            continue;
          }
          ++summary.checked;
          const auto r = nxdrop::fetch_filter_list(nxdrop::ListFetchRequest{.url = fl.url, .dest_path = fl.path});
          if (!r) {
            ++summary.failed;
          } else if (r->updated) {
            ++summary.updated;
          } else if (r->not_modified) {
            ++summary.not_modified;
          }
        }
        last_check_ms = 123456;
        if (summary.updated > 0) {
          compile_fn();
          last_changed_ms = last_check_ms;
          last_status = "updated";
        } else {
          last_status = "up to date";
        }
        const auto snap = rule_store.load();
        summary.generation = snap->generation;
        summary.rule_count = snap->rule_count;
        summary.next_update_check_ms = next_check_ms;
        return summary;
      },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr = {{"Authorization", "Bearer tok-lists"}};

  // 1. GET /api/lists/catalog returns curated lists with installed=false.
  const auto cat_res = cli.Get("/api/lists/catalog", auth_hdr);
  REQUIRE(cat_res != nullptr);
  CHECK(cat_res->status == 200);
  CHECK(cat_res->body.contains(R"("id":"hagezi-multi-normal")"));
  CHECK(cat_res->body.contains(R"("homepage":"https://github.com/hagezi/dns-blocklists")"));
  CHECK(cat_res->body.contains(R"("category":"General")"));
  CHECK(cat_res->body.contains(R"("category":"Security")"));
  CHECK(cat_res->body.contains(R"("category":"Privacy & Telemetry")"));
  CHECK(cat_res->body.contains(R"("category":"Lightweight")"));
  CHECK(cat_res->body.contains(R"("category":"Family & Content")"));
  CHECK(cat_res->body.contains(R"("installed":false)"));

  // 2. POST /api/lists with unknown catalog id -> 400.
  const auto bad_id = cli.Post("/api/lists", auth_hdr, R"({"id":"nonexistent-catalog-id"})", "application/json");
  REQUIRE(bad_id != nullptr);
  CHECK(bad_id->status == 400);

  // 3. POST /api/lists adds remote list, downloads it, and compiles rules.
  const std::string add_body =
      std::format(R"({{"name":"local-feed","url":"http://127.0.0.1:{}/feed.txt","path":"{}"}})", feed_port,
                  nxdrop::escape_json_string(feed_dest.path.string()));
  const auto add_res = cli.Post("/api/lists", auth_hdr, add_body, "application/json");
  REQUIRE(add_res != nullptr);
  CHECK(add_res->status == 200);
  CHECK(add_res->body.contains(R"("name":"local-feed")"));
  CHECK(add_res->body.contains(R"("update_interval_secs":3600)"));
  CHECK(rule_store.load()->match("tracker-v1.example").action == nxdrop::MatchAction::Block);

  // 4. Duplicate POST /api/lists -> 409.
  const auto dup_res = cli.Post("/api/lists", auth_hdr, add_body, "application/json");
  REQUIRE(dup_res != nullptr);
  CHECK(dup_res->status == 409);

  // 5. POST /api/lists/check-updates with 304 Not Modified does NOT bump generation.
  const std::uint64_t gen_before_304 = rule_store.load()->generation;
  const auto chk_304 = cli.Post("/api/lists/check-updates", auth_hdr, "{}", "application/json");
  REQUIRE(chk_304 != nullptr);
  CHECK(chk_304->status == 200);
  CHECK(chk_304->body.contains(R"("checked":1,"updated":0,"not_modified":1,"failed":0)"));
  CHECK(rule_store.load()->generation == gen_before_304);

  // 6. Upstream changes -> POST /api/lists/check-updates bumps generation and loads new rules.
  {
    const std::scoped_lock lock(feed_mu);
    feed_etag = "\"feed-v2\"";
    feed_body = "||tracker-v2.example^\n";
  }
  const auto chk_200 = cli.Post("/api/lists/check-updates", auth_hdr, "{}", "application/json");
  REQUIRE(chk_200 != nullptr);
  CHECK(chk_200->status == 200);
  CHECK(chk_200->body.contains(R"("checked":1,"updated":1,"not_modified":0,"failed":0)"));
  CHECK(rule_store.load()->generation == gen_before_304 + 1);
  CHECK(rule_store.load()->match("tracker-v2.example").action == nxdrop::MatchAction::Block);

  // 7. GET /api/rules includes update scheduler metadata.
  const auto rules_res = cli.Get("/api/rules", auth_hdr);
  REQUIRE(rules_res != nullptr);
  CHECK(rules_res->status == 200);
  CHECK(rules_res->body.contains(R"("update_interval_secs":3600)"));
  CHECK(rules_res->body.contains(R"("last_update_check_ms":123456)"));
  CHECK(rules_res->body.contains(R"("last_update_changed_ms":123456)"));
  CHECK(rules_res->body.contains(R"("last_update_status":"updated")"));

  // 8. DELETE /api/lists removes list and recompiles; missing list -> 404.
  const auto del_ok = cli.Delete("/api/lists", auth_hdr, R"({"name":"local-feed"})", "application/json");
  REQUIRE(del_ok != nullptr);
  CHECK(del_ok->status == 200);
  CHECK(rule_store.load()->match("tracker-v2.example").action == nxdrop::MatchAction::Allow);

  const auto del_missing = cli.Delete("/api/lists", auth_hdr, R"({"name":"local-feed"})", "application/json");
  REQUIRE(del_missing != nullptr);
  CHECK(del_missing->status == 404);

  // 9. Catalog installed flag matches strictly by URL, not by name/id alone.
  lists.push_back(nxdrop::FilterListConfig{
      .name = "hagezi-social",
      .path = feed_dest.path.string(),
      .url = "https://internal.example/social.txt",
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  const auto cat_name_only = cli.Get("/api/lists/catalog", auth_hdr);
  REQUIRE(cat_name_only != nullptr);
  CHECK(cat_name_only->status == 200);
  const auto social_pos = cat_name_only->body.find(R"("id":"hagezi-social")");
  REQUIRE(social_pos != std::string::npos);
  const auto social_end = cat_name_only->body.find('}', social_pos);
  REQUIRE(social_end != std::string::npos);
  const std::string_view social_obj(cat_name_only->body.data() + social_pos, social_end - social_pos + 1);
  CHECK(social_obj.contains(R"("installed":false)"));

  lists.push_back(nxdrop::FilterListConfig{
      .name = "custom-social-alias",
      .path = feed_dest.path.string(),
      .url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/social.txt",
      .enabled = true,
      .whitelist = false,
      .clients = {},
      .tags = {},
  });
  const auto cat_url_match = cli.Get("/api/lists/catalog", auth_hdr);
  REQUIRE(cat_url_match != nullptr);
  CHECK(cat_url_match->status == 200);
  const auto social_pos2 = cat_url_match->body.find(R"("id":"hagezi-social")");
  REQUIRE(social_pos2 != std::string::npos);
  const auto social_end2 = cat_url_match->body.find('}', social_pos2);
  REQUIRE(social_end2 != std::string::npos);
  const std::string_view social_obj2(cat_url_match->body.data() + social_pos2, social_end2 - social_pos2 + 1);
  CHECK(social_obj2.contains(R"("installed":true)"));

  admin.stop();
  std::filesystem::remove(feed_meta);
}

TEST_CASE("read_file_to_string reads normal files, reports IoError on missing files, and enforces max_bytes",
          "[common][fileutil]") {
  const NXDROP_TU::TempFileGuard tmp("fileutil_sample.txt");
  const std::string payload = "hello nxdrop\nline2\n";
  NXDROP_TU::write_file_contents(tmp.path, payload);

  const auto ok = nxdrop::read_file_to_string(tmp.path.string());
  REQUIRE(ok.has_value());
  CHECK(*ok == payload);

  const auto exact = nxdrop::read_file_to_string(tmp.path.string(), payload.size());
  REQUIRE(exact.has_value());
  CHECK(*exact == payload);

  const auto too_big = nxdrop::read_file_to_string(tmp.path.string(), payload.size() - 1U);
  REQUIRE_FALSE(too_big.has_value());
  CHECK(too_big.error().code == nxdrop::ErrorCode::ResourceExhausted);

  const NXDROP_TU::TempFileGuard empty_tmp("fileutil_empty.txt");
  NXDROP_TU::write_file_contents(empty_tmp.path, "");
  const auto empty_res = nxdrop::read_file_to_string(empty_tmp.path.string(), 0U);
  REQUIRE(empty_res.has_value());
  CHECK(empty_res->empty());

  const std::string missing_path = tmp.path.string() + ".does_not_exist";
  const auto missing = nxdrop::read_file_to_string(missing_path);
  REQUIRE_FALSE(missing.has_value());
  CHECK(missing.error().code == nxdrop::ErrorCode::IoError);
  CHECK(missing.error().sys_errno == ENOENT);
}

TEST_CASE("QueryLog sharded multi-worker recording merges newest-first and preserves 255-byte domain names",
          "[obs][querylog]") {
  nxdrop::QueryLog log(16, 4);
  REQUIRE(log.shard_count() == 4);
  REQUIRE(log.capacity() == 16);
  REQUIRE(log.size() == 0);

  const std::string long_qname = std::string(60, 'a') + "." + std::string(60, 'b') + "." + std::string(60, 'c') + "." +
                                 std::string(60, 'd') + ".example.com";
  REQUIRE(long_qname.size() == 255);

  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 2000,
                    .client_ip = "2001:db8::1",
                    .qname = "worker0-old.example.com",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Allow,
                    .cache_status = nxdrop::CacheLookupStatus::Hit,
                    .latency_us = 12,
                    .rule_text = {},
                });
  log.record(1, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 2005,
                    .client_ip = "192.168.1.11",
                    .qname = long_qname,
                    .qtype = nxdrop::kDnsTypeAaaa,
                    .action = nxdrop::MatchAction::Block,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 25,
                    .list_idx = 2,
                    .file_offset = 4096,
                    .rule_text = "||long-domain.example.com^",
                    .has_rule_loc = true,
                });
  log.record(2, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 2002,
                    .client_ip = "192.168.1.12",
                    .qname = "worker2-mid.example.com",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Rewrite,
                    .cache_status = nxdrop::CacheLookupStatus::StaleHit,
                    .latency_us = 18,
                    .rule_text = {},
                });
  log.record(3, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 2009,
                    .client_ip = "10.0.0.5",
                    .qname = "worker3-newest.example.com",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Allow,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 30,
                    .rule_text = {},
                });

  CHECK(log.size() == 4);
  const auto all = log.recent(10);
  REQUIRE(all.size() == 4);
  CHECK(all[0].qname == "worker3-newest.example.com");
  CHECK(all[1].qname == long_qname);
  CHECK(all[1].client_ip == "192.168.1.11");
  CHECK(all[1].rule_text == "||long-domain.example.com^");
  CHECK(all[1].has_rule_loc);
  CHECK(all[2].qname == "worker2-mid.example.com");
  CHECK(all[3].qname == "worker0-old.example.com");
  CHECK(all[3].client_ip == "2001:db8::1");

  const auto top2 = log.recent(2);
  REQUIRE(top2.size() == 2);
  CHECK(top2[0].qname == "worker3-newest.example.com");
  CHECK(top2[1].qname == long_qname);
}

TEST_CASE("QueryLog flush_new_to_file appends only new entries across batches and skips disk when empty",
          "[obs][querylog]") {
  const NXDROP_TU::TempFileGuard tmp("querylog_incremental.ndjson");
  std::error_code ec;
  std::filesystem::remove(tmp.path, ec);

  nxdrop::QueryLog log(8, 2);

  // No entries yet -> returns 0 without creating the file.
  const auto empty_flush = log.flush_new_to_file(tmp.path.string());
  REQUIRE(empty_flush.has_value());
  CHECK(*empty_flush == 0);
  CHECK_FALSE(std::filesystem::exists(tmp.path));

  // Batch 1 across two shards.
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1002, .client_ip = "10.0.0.1", .qname = "b1-second.test", .rule_text = {}});
  log.record(1, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1001, .client_ip = "10.0.0.2", .qname = "b1-first.test", .rule_text = {}});

  const auto f1 = log.flush_new_to_file(tmp.path.string());
  REQUIRE(f1.has_value());
  CHECK(*f1 == 2);

  // Repeated flush with no new entries -> returns 0.
  const auto f_noop = log.flush_new_to_file(tmp.path.string());
  REQUIRE(f_noop.has_value());
  CHECK(*f_noop == 0);

  // Batch 2 appends via O_APPEND without duplicating Batch 1.
  log.record(1, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1003, .client_ip = "10.0.0.3", .qname = "b2-third.test", .rule_text = {}});

  const auto f2 = log.flush_new_to_file(tmp.path.string());
  REQUIRE(f2.has_value());
  CHECK(*f2 == 1);

  const std::string contents = NXDROP_TU::read_file_contents(tmp.path);
  std::istringstream iss(contents);
  std::vector<std::string> lines;
  std::string line;
  while (std::getline(iss, line)) {
    lines.push_back(line);
  }
  REQUIRE(lines.size() == 3);
  CHECK(lines[0].contains("\tb1-first.test\t"));
  CHECK(lines[1].contains("\tb1-second.test\t"));
  CHECK(lines[2].contains("\tb2-third.test\t"));
}

TEST_CASE("Config admin.query_log_path and query_log_flush_secs round-trip through TOML and validate bounds",
          "[config]") {
  constexpr std::string_view kToml = R"(
[admin]
enabled = true
listen = "127.0.0.1:8080"
query_log_path = "/var/log/nxdrop-queries.ndjson"
query_log_flush_secs = 120
)";

  const auto cfg = nxdrop::load_config_from_string(kToml);
  REQUIRE(cfg.has_value());
  CHECK(cfg->admin.query_log_path == "/var/log/nxdrop-queries.ndjson");
  CHECK(cfg->admin.query_log_flush_secs == 120);

  const std::string serialized = nxdrop::serialize_config_to_toml(*cfg);
  const auto roundtrip = nxdrop::load_config_from_string(serialized);
  REQUIRE(roundtrip.has_value());
  CHECK(roundtrip->admin.query_log_path == "/var/log/nxdrop-queries.ndjson");
  CHECK(roundtrip->admin.query_log_flush_secs == 120);

  const std::string json = nxdrop::format_config_json(*cfg, "/etc/nxdrop/config.toml", false);
  CHECK(json.contains(R"("query_log_path":"/var/log/nxdrop-queries.ndjson")"));
  CHECK(json.contains(R"("query_log_flush_secs":120)"));

  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nquery_log_flush_secs = -1\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nquery_log_flush_secs = 86401\n").has_value());
}

TEST_CASE("QueryLog clean NDJSON disk format resolves rules via RuleAnnotator and omits empty rule",
          "[obs][querylog]") {
  CHECK(nxdrop::format_iso8601_utc(0) == "1970-01-01T00:00:00.000Z");
  CHECK(nxdrop::format_iso8601_utc(1797325954123LL) == "2026-12-15T09:12:34.123Z");
  CHECK(nxdrop::dns_qtype_name(1) == "A");
  CHECK(nxdrop::dns_qtype_name(28) == "AAAA");
  CHECK(nxdrop::dns_qtype_name(65) == "HTTPS");
  CHECK(nxdrop::dns_qtype_name(99) == "TYPE99");

  const NXDROP_TU::TempFileGuard list_file("qlog_fmt_list.txt");
  const std::string list_text = "! header\n||ads.example.com^\n";
  NXDROP_TU::write_file_contents(list_file.path, list_text);
  const std::uint64_t rule_off = list_text.find("||ads.example.com^");

  auto ann_res = nxdrop::RuleAnnotator::create();
  REQUIRE(ann_res.has_value());
  auto &annotator = **ann_res;
  REQUIRE(annotator.set_list_files({list_file.path.string()}).has_value());

  nxdrop::QueryLog log(16, 1);
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1797325954123LL,
                    .client_ip = "192.168.1.10",
                    .qname = "ads.example.com",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Block,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 15,
                    .list_idx = 0,
                    .file_offset = rule_off,
                    .rule_text = {},
                    .has_rule_loc = true,
                });
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1797325954456LL,
                    .client_ip = "2001:db8::1",
                    .qname = "ok.example.com",
                    .qtype = 65,
                    .action = nxdrop::MatchAction::Allow,
                    .cache_status = nxdrop::CacheLookupStatus::Hit,
                    .latency_us = 4,
                    .rule_text = {},
                    .has_rule_loc = false,
                });

  const NXDROP_TU::TempFileGuard out_file("qlog_clean.ndjson");
  std::error_code ec;
  std::filesystem::remove(out_file.path, ec);

  const auto flushed = log.flush_new(nxdrop::QueryLogFlushOptions{
      .path = out_file.path.string(),
      .compress = false,
      .max_bytes = 0,
      .retention_days = 0,
      .annotator = &annotator,
  });
  REQUIRE(flushed.has_value());
  CHECK(*flushed == 2);

  const std::string contents = NXDROP_TU::read_file_contents(out_file.path);
  std::istringstream iss(contents);
  std::vector<std::string> lines;
  std::string line;
  while (std::getline(iss, line)) {
    lines.push_back(line);
  }
  REQUIRE(lines.size() == 2);

  CHECK(lines[0] == "2026-12-15T09:12:34.123Z\t192.168.1.10\tads.example.com\tA\tblock\tmiss\t15\t||ads.example.com^");
  CHECK(lines[1] == "2026-12-15T09:12:34.456Z\t2001:db8::1\tok.example.com\tHTTPS\tallow\thit\t4\t");
  CHECK_FALSE(contents.contains("list_idx"));
  CHECK_FALSE(contents.contains("file_offset"));
}

TEST_CASE("QueryLog zstd compression appends concatenated frames readable by ZSTD_decompressStream",
          "[obs][querylog][zstd]") {
  const NXDROP_TU::TempFileGuard base_file("qlog_zstd.ndjson");
  const std::filesystem::path zst_path(base_file.path.string() + ".zst");
  std::error_code ec;
  std::filesystem::remove(base_file.path, ec);
  std::filesystem::remove(zst_path, ec);

  struct ZstCleanup {
    std::filesystem::path p;
    ~ZstCleanup() {
      std::error_code rm_ec;
      std::filesystem::remove(p, rm_ec);
    }
  };
  const ZstCleanup cleanup{.p = zst_path};

  nxdrop::QueryLog log(16, 2);
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1001,
                    .client_ip = "10.0.0.1",
                    .qname = "frame1-a.example",
                    .qtype = nxdrop::kDnsTypeA,
                    .rule_text = {},
                });
  log.record(1, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1002,
                    .client_ip = "10.0.0.2",
                    .qname = "frame1-b.example",
                    .qtype = nxdrop::kDnsTypeAaaa,
                    .rule_text = {},
                });

  const nxdrop::QueryLogFlushOptions opts{
      .path = base_file.path.string(),
      .compress = true,
      .max_bytes = 0,
      .retention_days = 0,
      .annotator = nullptr,
  };
  const auto f1 = log.flush_new(opts);
  REQUIRE(f1.has_value());
  CHECK(*f1 == 2);
  CHECK_FALSE(std::filesystem::exists(base_file.path));
  REQUIRE(std::filesystem::exists(zst_path));

  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1003,
                    .client_ip = "10.0.0.3",
                    .qname = "frame2-c.example",
                    .qtype = 65,
                    .rule_text = {},
                });
  const auto f2 = log.flush_new(opts);
  REQUIRE(f2.has_value());
  CHECK(*f2 == 1);

  const std::string compressed = NXDROP_TU::read_file_contents(zst_path);
  REQUIRE(!compressed.empty());

  ZSTD_DStream *dstream = ZSTD_createDStream();
  REQUIRE(dstream != nullptr);
  struct DStreamGuard {
    ZSTD_DStream *ds;
    ~DStreamGuard() { ZSTD_freeDStream(ds); }
  };
  const DStreamGuard ds_guard{.ds = dstream};

  ZSTD_inBuffer in{.src = compressed.data(), .size = compressed.size(), .pos = 0};
  std::string decompressed;
  std::array<char, 4096> out_chunk{};
  while (in.pos < in.size) {
    ZSTD_outBuffer out{.dst = out_chunk.data(), .size = out_chunk.size(), .pos = 0};
    const std::size_t rc = ZSTD_decompressStream(dstream, &out, &in);
    REQUIRE(ZSTD_isError(rc) == 0U);
    decompressed.append(out_chunk.data(), out.pos);
  }

  std::istringstream iss(decompressed);
  std::vector<std::string> lines;
  std::string line;
  while (std::getline(iss, line)) {
    lines.push_back(line);
  }
  REQUIRE(lines.size() == 3);
  CHECK(lines[0].contains("\tframe1-a.example\t"));
  CHECK(lines[1].contains("\tframe1-b.example\t"));
  CHECK(lines[2].contains("\tframe2-c.example\t"));
}

TEST_CASE("QueryLog rotates on max_bytes and prunes rotated files older than retention_days", "[obs][querylog]") {
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() / ("nxdrop_qlog_rot_" + std::to_string(::getpid()));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  REQUIRE(std::filesystem::create_directories(dir, ec));
  struct DirCleanup {
    std::filesystem::path d;
    ~DirCleanup() {
      std::error_code rm_ec;
      std::filesystem::remove_all(d, rm_ec);
    }
  };
  const DirCleanup cleanup{.d = dir};

  const std::filesystem::path base_path = dir / "queries.ndjson";
  const std::filesystem::path old_rotated = dir / "queries.ndjson.2020-01-01";
  const std::filesystem::path unrelated = dir / "other.log.2020-01-01";
  NXDROP_TU::write_file_contents(old_rotated, "stale\n");
  NXDROP_TU::write_file_contents(unrelated, "keep\n");

  nxdrop::QueryLog log(16, 1);
  const nxdrop::QueryLogFlushOptions opts{
      .path = base_path.string(),
      .compress = false,
      .max_bytes = 50,
      .retention_days = 30,
      .annotator = nullptr,
  };

  log.record(
      0, nxdrop::QueryLogRecordView{
             .timestamp_ms = 1001, .client_ip = "10.0.0.1", .qname = "rotate-batch-1.example.com", .rule_text = {}});
  REQUIRE(log.flush_new(opts).has_value());

  log.record(
      0, nxdrop::QueryLogRecordView{
             .timestamp_ms = 1002, .client_ip = "10.0.0.2", .qname = "rotate-batch-2.example.com", .rule_text = {}});
  REQUIRE(log.flush_new(opts).has_value());

  CHECK_FALSE(std::filesystem::exists(old_rotated));
  CHECK(std::filesystem::exists(unrelated));

  std::size_t rotated_count = 0;
  for (const auto &entry : std::filesystem::directory_iterator(dir)) {
    const std::string name = entry.path().filename().string();
    if (name.starts_with("queries.ndjson.")) {
      ++rotated_count;
    }
  }
  CHECK(rotated_count == 2);
}

TEST_CASE("QueryLogFlusher wakes on high-watermark and QueryLog tracks dropped_on_flush", "[obs][querylog]") {
  const NXDROP_TU::TempFileGuard tmp("qlog_hwm.ndjson");
  std::error_code ec;
  std::filesystem::remove(tmp.path, ec);

  nxdrop::QueryLog log(8, 1);
  nxdrop::QueryLogFlusher flusher(log,
                                  nxdrop::QueryLogFlushOptions{
                                      .path = tmp.path.string(),
                                      .compress = false,
                                      .max_bytes = 0,
                                      .retention_days = 0,
                                      .annotator = nullptr,
                                  },
                                  0);
  flusher.start();

  // 6 entries reaches 75% of capacity 8, triggering high-watermark flush even with flush_interval_secs == 0.
  for (int i = 0; i < 6; ++i) {
    log.record(0, nxdrop::QueryLogRecordView{
                      .timestamp_ms = 5000 + i,
                      .client_ip = "10.0.0.9",
                      .qname = "hwm" + std::to_string(i) + ".example",
                      .rule_text = {},
                  });
  }

  bool flushed_before_stop = false;
  for (int attempt = 0; attempt < 200; ++attempt) {
    if (std::filesystem::exists(tmp.path) && std::filesystem::file_size(tmp.path, ec) > 0) {
      flushed_before_stop = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  CHECK(flushed_before_stop);

  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 6000,
                    .client_ip = "10.0.0.9",
                    .qname = "final-on-stop.example",
                    .rule_text = {},
                });
  flusher.stop();

  const std::string written = NXDROP_TU::read_file_contents(tmp.path);
  CHECK(written.contains("\thwm0.example\t"));
  CHECK(written.contains("\tfinal-on-stop.example\t"));

  // Dropped accounting when ring buffer overwrites before flush.
  nxdrop::QueryLog small_log(4, 1);
  for (int i = 0; i < 7; ++i) {
    small_log.record(0, nxdrop::QueryLogRecordView{
                            .timestamp_ms = 7000 + i,
                            .client_ip = "10.0.0.1",
                            .qname = "drop" + std::to_string(i) + ".example",
                            .rule_text = {},
                        });
  }
  const NXDROP_TU::TempFileGuard drop_tmp("qlog_drop.ndjson");
  std::filesystem::remove(drop_tmp.path, ec);
  const auto res = small_log.flush_new_to_file(drop_tmp.path.string());
  REQUIRE(res.has_value());
  CHECK(*res == 4);
  CHECK(small_log.dropped_on_flush() == 3);
}

TEST_CASE("Config admin query_log_compress, max_bytes, and retention_days round-trip and validate", "[config]") {
  constexpr std::string_view kToml = R"(
[admin]
enabled = true
listen = "127.0.0.1:8080"
query_log_path = "/var/log/nxdrop-queries.ndjson"
query_log_flush_secs = 45
query_log_compress = false
query_log_max_bytes = 10485760
query_log_retention_days = 14
)";

  const auto cfg = nxdrop::load_config_from_string(kToml);
  REQUIRE(cfg.has_value());
  CHECK_FALSE(cfg->admin.query_log_compress);
  CHECK(cfg->admin.query_log_max_bytes == 10485760U);
  CHECK(cfg->admin.query_log_retention_days == 14U);

  const std::string serialized = nxdrop::serialize_config_to_toml(*cfg);
  const auto roundtrip = nxdrop::load_config_from_string(serialized);
  REQUIRE(roundtrip.has_value());
  CHECK(roundtrip->admin == cfg->admin);

  const std::string json = nxdrop::format_config_json(*cfg, "/etc/nxdrop/config.toml", false);
  CHECK(json.contains(R"("query_log_compress":false)"));
  CHECK(json.contains(R"("query_log_max_bytes":10485760)"));
  CHECK(json.contains(R"("query_log_retention_days":14)"));

  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nquery_log_max_bytes = -1\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nquery_log_retention_days = -1\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nquery_log_retention_days = 3651\n").has_value());
}

TEST_CASE("RuleAnnotator closes old FileTable fds on swap and resolves concurrently across threads",
          "[rules][annotator]") {
  const NXDROP_TU::TempFileGuard f0("ann_rcu_0.txt");
  const NXDROP_TU::TempFileGuard f1("ann_rcu_1.txt");
  NXDROP_TU::write_file_contents(f0.path, "||ads-a.example^\n||ads-b.example^\n");
  NXDROP_TU::write_file_contents(f1.path, "||tracker-x.example^\n");

  auto ann_res = nxdrop::RuleAnnotator::create(nxdrop::RuleAnnotatorConfig{.num_sets = 4});
  REQUIRE(ann_res.has_value());
  auto &ann = **ann_res;

  struct stat st0{};
  struct stat st1{};
  REQUIRE(::stat(f0.path.c_str(), &st0) == 0);
  REQUIRE(::stat(f1.path.c_str(), &st1) == 0);

  const auto count_list_fds = [&] -> std::size_t {
    std::size_t n = 0;
    std::error_code ec;
    for (const auto &entry : std::filesystem::directory_iterator("/proc/self/fd", ec)) {
      struct stat fd_st{};
      if (::stat(entry.path().c_str(), &fd_st) == 0 && ((fd_st.st_dev == st0.st_dev && fd_st.st_ino == st0.st_ino) ||
                                                        (fd_st.st_dev == st1.st_dev && fd_st.st_ino == st1.st_ino))) {
        ++n;
      }
    }
    return n;
  };

  REQUIRE(ann.set_list_files({f0.path.string(), f1.path.string()}).has_value());
  CHECK(count_list_fds() == 2U);

  // Repeated swaps must close old FileTable descriptors with no fd leak.
  for (int i = 0; i < 20; ++i) {
    REQUIRE(ann.set_list_files({f0.path.string(), f1.path.string()}).has_value());
  }
  CHECK(count_list_fds() == 2U);

  // Concurrent resolve_batch across multiple threads + simultaneous swaps must succeed cleanly.
  std::atomic<bool> stop{false};
  std::atomic<std::size_t> resolved_ok{0};
  std::vector<std::thread> readers;
  readers.reserve(4);
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&] {
      const std::array<nxdrop::RuleLoc, 2> locs = {
          nxdrop::RuleLoc{.list_idx = 0, .file_offset = 0},
          nxdrop::RuleLoc{.list_idx = 1, .file_offset = 0},
      };
      while (!stop.load(std::memory_order_relaxed)) {
        const auto res = ann.resolve_batch(locs);
        if (res.size() == 2 && res[0] == "||ads-a.example^" && res[1] == "||tracker-x.example^") {
          resolved_ok.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (int i = 0; i < 10; ++i) {
    REQUIRE(ann.set_list_files({f0.path.string(), f1.path.string()}).has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  stop.store(true, std::memory_order_relaxed);
  for (std::thread &th : readers) {
    th.join();
  }
  CHECK(resolved_ok.load() > 0);
  CHECK(count_list_fds() == 2U);

  ann_res->reset();
  CHECK(count_list_fds() == 0U);
}

TEST_CASE("QueryLog::search filters in-memory entries by domain, client, action, cache, time, and paginates",
          "[obs][querylog][search]") {
  nxdrop::QueryLog log(32, 2);

  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1000,
                    .client_ip = "192.168.1.10",
                    .qname = "ads.Example.COM",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Block,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 12,
                    .rule_text = "||ads.example.com^",
                });
  log.record(1, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 2000,
                    .client_ip = "192.168.1.10",
                    .qname = "api.example.com",
                    .qtype = nxdrop::kDnsTypeAaaa,
                    .action = nxdrop::MatchAction::Allow,
                    .cache_status = nxdrop::CacheLookupStatus::Hit,
                    .latency_us = 5,
                    .rule_text = {},
                });
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 3000,
                    .client_ip = "192.168.1.20",
                    .qname = "tracker.ads.net",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Block,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 20,
                    .rule_text = "||ads.net^",
                });
  log.record(1, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 4000,
                    .client_ip = "10.0.0.5",
                    .qname = "cdn.example.com",
                    .qtype = 65,
                    .action = nxdrop::MatchAction::Rewrite,
                    .cache_status = nxdrop::CacheLookupStatus::StaleHit,
                    .latency_us = 9,
                    .rule_text = "||cdn.example.com^$dnsrewrite=1.2.3.4",
                });
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 5000,
                    .client_ip = "192.168.1.10",
                    .qname = "metrics.ads.example.com",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Block,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 14,
                    .rule_text = "||ads.example.com^",
                });

  // Case-insensitive domain substring + newest-first order
  const auto by_domain = log.search(nxdrop::QueryLogSearchFilter{.qname_substr = "ADS"});
  CHECK_FALSE(by_domain.searched_disk);
  CHECK(by_domain.total_matched == 3);
  CHECK_FALSE(by_domain.has_more);
  REQUIRE(by_domain.entries.size() == 3);
  CHECK(by_domain.entries[0].timestamp_ms == 5000);
  CHECK(by_domain.entries[1].timestamp_ms == 3000);
  CHECK(by_domain.entries[2].timestamp_ms == 1000);

  // Client IP prefix filter
  const auto by_client = log.search(nxdrop::QueryLogSearchFilter{.client_ip = "192.168.1.10"});
  CHECK(by_client.total_matched == 3);
  REQUIRE(by_client.entries.size() == 3);
  CHECK(by_client.entries[0].qname == "metrics.ads.example.com");
  CHECK(by_client.entries[2].qname == "ads.Example.COM");

  // Action + cache status filters
  const auto by_rewrite_stale = log.search(nxdrop::QueryLogSearchFilter{
      .action = "rewrite",
      .cache_status = "stale",
  });
  CHECK(by_rewrite_stale.total_matched == 1);
  REQUIRE(by_rewrite_stale.entries.size() == 1);
  CHECK(by_rewrite_stale.entries[0].qname == "cdn.example.com");

  // Time window filter
  const auto by_time = log.search(nxdrop::QueryLogSearchFilter{
      .since_ms = 2000,
      .until_ms = 4000,
  });
  CHECK(by_time.total_matched == 3);
  REQUIRE(by_time.entries.size() == 3);
  CHECK(by_time.entries[0].timestamp_ms == 4000);
  CHECK(by_time.entries[1].timestamp_ms == 3000);
  CHECK(by_time.entries[2].timestamp_ms == 2000);

  // Pagination (limit + offset + has_more)
  const auto page1 = log.search(nxdrop::QueryLogSearchFilter{.limit = 2, .offset = 0});
  CHECK(page1.total_matched == 5);
  CHECK(page1.has_more);
  REQUIRE(page1.entries.size() == 2);
  CHECK(page1.entries[0].timestamp_ms == 5000);
  CHECK(page1.entries[1].timestamp_ms == 4000);

  const auto page2 = log.search(nxdrop::QueryLogSearchFilter{.limit = 2, .offset = 2});
  CHECK(page2.total_matched == 5);
  CHECK(page2.has_more);
  REQUIRE(page2.entries.size() == 2);
  CHECK(page2.entries[0].timestamp_ms == 3000);
  CHECK(page2.entries[1].timestamp_ms == 2000);

  const auto page3 = log.search(nxdrop::QueryLogSearchFilter{.limit = 2, .offset = 4});
  CHECK(page3.total_matched == 5);
  CHECK_FALSE(page3.has_more);
  REQUIRE(page3.entries.size() == 1);
  CHECK(page3.entries[0].timestamp_ms == 1000);
}

TEST_CASE("QueryLog::search merges in-memory ring with plain, zstd, and rotated disk logs without duplicates",
          "[obs][querylog][search][zstd]") {
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() / ("nxdrop_qlog_search_" + std::to_string(::getpid()));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  REQUIRE(std::filesystem::create_directories(dir, ec));
  struct DirCleanup {
    std::filesystem::path d;
    ~DirCleanup() {
      std::error_code rm_ec;
      std::filesystem::remove_all(d, rm_ec);
    }
  };
  const DirCleanup cleanup{.d = dir};

  const std::filesystem::path base_path = dir / "queries.tsv";

  // Small ring (capacity 3) so older flushed entries are evicted from memory and only exist on disk.
  nxdrop::QueryLog log(3, 1);

  // Batch 1: plain TSV, rotated immediately because max_bytes is small.
  const nxdrop::QueryLogFlushOptions plain_opts{
      .path = base_path.string(),
      .compress = false,
      .max_bytes = 50,
      .retention_days = 0,
      .annotator = nullptr,
  };
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1700000001000LL,
                    .client_ip = "10.0.0.1",
                    .qname = "old-plain-1.example.com",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Block,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 11,
                    .rule_text = "||old-plain-1.example.com^",
                });
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1700000002000LL,
                    .client_ip = "10.0.0.2",
                    .qname = "old-plain-2.example.com",
                    .qtype = nxdrop::kDnsTypeAaaa,
                    .action = nxdrop::MatchAction::Allow,
                    .cache_status = nxdrop::CacheLookupStatus::Hit,
                    .latency_us = 4,
                    .rule_text = {},
                });
  REQUIRE(log.flush_new(plain_opts).has_value());

  // Batch 2: zstd compressed active file (.tsv.zst), rotated via max_bytes, plus another zstd batch.
  const nxdrop::QueryLogFlushOptions zst_opts{
      .path = base_path.string(),
      .compress = true,
      .max_bytes = 50,
      .retention_days = 0,
      .annotator = nullptr,
  };
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1700000003000LL,
                    .client_ip = "10.0.0.1",
                    .qname = "mid-zst-3.example.com",
                    .qtype = 65,
                    .action = nxdrop::MatchAction::Block,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 19,
                    .rule_text = "||mid-zst-3.example.com^",
                });
  REQUIRE(log.flush_new(zst_opts).has_value());

  // Batch 3: stays in active .tsv.zst AND remains in memory (tests deduplication!).
  const nxdrop::QueryLogFlushOptions zst_active_opts{
      .path = base_path.string(),
      .compress = true,
      .max_bytes = 0,
      .retention_days = 0,
      .annotator = nullptr,
  };
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1700000004000LL,
                    .client_ip = "10.0.0.1",
                    .qname = "both-mem-and-disk-4.example.com",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Block,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 15,
                    .rule_text = "||both-mem-and-disk-4.example.com^",
                });
  REQUIRE(log.flush_new(zst_active_opts).has_value());

  // Batch 4: unflushed, exists ONLY in memory.
  log.record(0, nxdrop::QueryLogRecordView{
                    .timestamp_ms = 1700000005000LL,
                    .client_ip = "10.0.0.3",
                    .qname = "unflushed-mem-5.example.com",
                    .qtype = nxdrop::kDnsTypeA,
                    .action = nxdrop::MatchAction::Allow,
                    .cache_status = nxdrop::CacheLookupStatus::Miss,
                    .latency_us = 7,
                    .rule_text = {},
                });

  // Unfiltered search across memory + all disk files -> exactly 5 unique entries, newest-first.
  const auto all = log.search(nxdrop::QueryLogSearchFilter{.limit = 10}, base_path.string());
  CHECK(all.searched_disk);
  CHECK(all.total_matched == 5);
  CHECK_FALSE(all.has_more);
  REQUIRE(all.entries.size() == 5);
  CHECK(all.entries[0].qname == "unflushed-mem-5.example.com");
  CHECK(all.entries[1].qname == "both-mem-and-disk-4.example.com");
  CHECK(all.entries[2].qname == "mid-zst-3.example.com");
  CHECK(all.entries[2].qtype == 65);
  CHECK(all.entries[2].rule_text == "||mid-zst-3.example.com^");
  CHECK(all.entries[3].qname == "old-plain-2.example.com");
  CHECK(all.entries[4].qname == "old-plain-1.example.com");

  // Filtered + paginated search over disk + memory (only blocked entries for client 10.0.0.1 -> 3 total).
  const auto blocked_p1 = log.search(
      nxdrop::QueryLogSearchFilter{
          .client_ip = "10.0.0.1",
          .action = "block",
          .limit = 2,
          .offset = 0,
      },
      base_path.string());
  CHECK(blocked_p1.searched_disk);
  CHECK(blocked_p1.total_matched == 3);
  CHECK(blocked_p1.has_more);
  REQUIRE(blocked_p1.entries.size() == 2);
  CHECK(blocked_p1.entries[0].qname == "both-mem-and-disk-4.example.com");
  CHECK(blocked_p1.entries[1].qname == "mid-zst-3.example.com");

  const auto blocked_p2 = log.search(
      nxdrop::QueryLogSearchFilter{
          .client_ip = "10.0.0.1",
          .action = "block",
          .limit = 2,
          .offset = 2,
      },
      base_path.string());
  CHECK(blocked_p2.searched_disk);
  CHECK(blocked_p2.total_matched == 3);
  CHECK_FALSE(blocked_p2.has_more);
  REQUIRE(blocked_p2.entries.size() == 1);
  CHECK(blocked_p2.entries[0].qname == "old-plain-1.example.com");
}

TEST_CASE("QueryLog::search paginates 3200+ entries across memory and rotated disk files and filters by day",
          "[obs][querylog][search]") {
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() / ("nxdrop_qlog_3200_" + std::to_string(::getpid()));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  REQUIRE(std::filesystem::create_directories(dir, ec));
  struct DirCleanup {
    std::filesystem::path d;
    ~DirCleanup() {
      std::error_code rm_ec;
      std::filesystem::remove_all(d, rm_ec);
    }
  };
  const DirCleanup cleanup{.d = dir};

  const std::filesystem::path base_path = dir / "queries.tsv";

  constexpr std::int64_t kDayMs = std::int64_t{86400} * 1000;
  constexpr std::int64_t kDay0StartMs = std::int64_t{1797724800} * 1000;
  constexpr std::int64_t kDay1StartMs = kDay0StartMs + kDayMs;
  constexpr std::int64_t kDay2StartMs = kDay1StartMs + kDayMs;
  REQUIRE(nxdrop::format_iso8601_utc(kDay0StartMs) == "2026-12-20T00:00:00.000Z");
  REQUIRE(nxdrop::format_iso8601_utc(kDay1StartMs) == "2026-12-21T00:00:00.000Z");
  REQUIRE(nxdrop::format_iso8601_utc(kDay2StartMs) == "2026-12-22T00:00:00.000Z");

  constexpr std::size_t kDay0Count = 1100;
  constexpr std::size_t kDay1Count = 1100;
  constexpr std::size_t kDay2Count = 1050;
  constexpr std::size_t kTotalEntries = kDay0Count + kDay1Count + kDay2Count;

  nxdrop::QueryLog log(600, 1);

  const auto record_entry = [&](std::size_t seq, std::int64_t ts_ms) {
    log.record(0, nxdrop::QueryLogRecordView{
                      .timestamp_ms = ts_ms,
                      .client_ip = "10.1.0." + std::to_string(seq % 250),
                      .qname = "q" + std::to_string(seq) + ".example.com",
                      .qtype = nxdrop::kDnsTypeA,
                      .action = (seq % 5 == 0) ? nxdrop::MatchAction::Block : nxdrop::MatchAction::Allow,
                      .cache_status = (seq % 3 == 0) ? nxdrop::CacheLookupStatus::Hit : nxdrop::CacheLookupStatus::Miss,
                      .latency_us = static_cast<std::uint64_t>(10 + (seq % 90)),
                      .rule_text = (seq % 5 == 0) ? "||blocked.example.com^" : "",
                  });
  };

  std::size_t seq = 0;
  const nxdrop::QueryLogFlushOptions plain_rotate{
      .path = base_path.string(),
      .compress = false,
      .max_bytes = 1,
      .retention_days = 0,
      .annotator = nullptr,
  };
  for (std::size_t i = 0; i < kDay0Count; ++i) {
    record_entry(seq++, kDay0StartMs + static_cast<std::int64_t>(i) * 1000);
    if ((i + 1) % 400 == 0 || i + 1 == kDay0Count) {
      REQUIRE(log.flush_new(plain_rotate).has_value());
    }
  }

  const nxdrop::QueryLogFlushOptions zst_rotate{
      .path = base_path.string(),
      .compress = true,
      .max_bytes = 1,
      .retention_days = 0,
      .annotator = nullptr,
  };
  for (std::size_t i = 0; i < kDay1Count; ++i) {
    record_entry(seq++, kDay1StartMs + static_cast<std::int64_t>(i) * 1000);
    if ((i + 1) % 400 == 0 || i + 1 == kDay1Count) {
      REQUIRE(log.flush_new(zst_rotate).has_value());
    }
  }

  const nxdrop::QueryLogFlushOptions zst_active{
      .path = base_path.string(),
      .compress = true,
      .max_bytes = 0,
      .retention_days = 0,
      .annotator = nullptr,
  };
  for (std::size_t i = 0; i < kDay2Count; ++i) {
    record_entry(seq++, kDay2StartMs + static_cast<std::int64_t>(i) * 1000);
    if (i == 399 || i == 599) {
      REQUIRE(log.flush_new(zst_active).has_value());
    }
  }
  REQUIRE(seq == kTotalEntries);

  for (const std::size_t off : {std::size_t{0}, std::size_t{500}, std::size_t{1500}, std::size_t{3100}}) {
    const auto page = log.search(nxdrop::QueryLogSearchFilter{.limit = 100, .offset = off}, base_path.string());
    INFO("offset=" << off << " limit=100");
    CHECK(page.searched_disk);
    CHECK(page.total_matched == kTotalEntries);
    CHECK(page.has_more);
    REQUIRE(page.entries.size() == 100);
    for (std::size_t i = 0; i < page.entries.size(); ++i) {
      const std::size_t expected_seq = kTotalEntries - 1 - off - i;
      CHECK(page.entries[i].qname == "q" + std::to_string(expected_seq) + ".example.com");
      if (i > 0) {
        CHECK(page.entries[i - 1].timestamp_ms > page.entries[i].timestamp_ms);
      }
    }
  }

  for (const std::size_t off : {std::size_t{0}, std::size_t{500}, std::size_t{1500}, std::size_t{3100}}) {
    const auto page = log.search(nxdrop::QueryLogSearchFilter{.limit = 500, .offset = off}, base_path.string());
    const std::size_t expected_count = std::min<std::size_t>(500, kTotalEntries - off);
    const bool expected_more = (off + expected_count) < kTotalEntries;
    INFO("offset=" << off << " limit=500");
    CHECK(page.searched_disk);
    CHECK(page.total_matched == kTotalEntries);
    CHECK(page.has_more == expected_more);
    REQUIRE(page.entries.size() == expected_count);
    CHECK(page.entries.front().qname == "q" + std::to_string(kTotalEntries - 1 - off) + ".example.com");
    CHECK(page.entries.back().qname == "q" + std::to_string(kTotalEntries - off - expected_count) + ".example.com");
  }

  const auto day0 = log.search(
      nxdrop::QueryLogSearchFilter{
          .since_ms = kDay0StartMs,
          .until_ms = kDay0StartMs + kDayMs - 1,
          .limit = 1000,
          .offset = 0,
      },
      base_path.string());
  CHECK(day0.searched_disk);
  CHECK(day0.total_matched == kDay0Count);
  CHECK(day0.has_more);
  REQUIRE(day0.entries.size() == 1000);
  CHECK(day0.entries.front().qname == "q" + std::to_string(kDay0Count - 1) + ".example.com");

  const auto day1 = log.search(
      nxdrop::QueryLogSearchFilter{
          .since_ms = kDay1StartMs,
          .until_ms = kDay1StartMs + kDayMs - 1,
          .limit = 1000,
          .offset = 0,
      },
      base_path.string());
  CHECK(day1.searched_disk);
  CHECK(day1.total_matched == kDay1Count);
  CHECK(day1.has_more);
  REQUIRE(day1.entries.size() == 1000);
  CHECK(day1.entries.front().qname == "q" + std::to_string(kDay0Count + kDay1Count - 1) + ".example.com");

  const auto day2_p1 = log.search(
      nxdrop::QueryLogSearchFilter{
          .since_ms = kDay2StartMs,
          .until_ms = kDay2StartMs + kDayMs - 1,
          .limit = 1000,
          .offset = 0,
      },
      base_path.string());
  CHECK(day2_p1.searched_disk);
  CHECK(day2_p1.total_matched == kDay2Count);
  CHECK(day2_p1.has_more);
  REQUIRE(day2_p1.entries.size() == 1000);
  CHECK(day2_p1.entries.front().qname == "q" + std::to_string(kTotalEntries - 1) + ".example.com");

  const auto day2_p2 = log.search(
      nxdrop::QueryLogSearchFilter{
          .since_ms = kDay2StartMs,
          .until_ms = kDay2StartMs + kDayMs - 1,
          .limit = 1000,
          .offset = 1000,
      },
      base_path.string());
  CHECK(day2_p2.searched_disk);
  CHECK(day2_p2.total_matched == kDay2Count);
  CHECK_FALSE(day2_p2.has_more);
  REQUIRE(day2_p2.entries.size() == 50);
  CHECK(day2_p2.entries.back().qname == "q" + std::to_string(kDay0Count + kDay1Count) + ".example.com");
}

TEST_CASE("AdminServer GET /api/querylog supports persistent disk search, filtering, and pagination metadata",
          "[admin][querylog][search]") {
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() / ("nxdrop_admin_qlog_" + std::to_string(::getpid()));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  REQUIRE(std::filesystem::create_directories(dir, ec));
  struct DirCleanup {
    std::filesystem::path d;
    ~DirCleanup() {
      std::error_code rm_ec;
      std::filesystem::remove_all(d, rm_ec);
    }
  };
  const DirCleanup cleanup{.d = dir};

  const std::filesystem::path log_path = dir / "admin_queries.tsv";
  nxdrop::QueryLog query_log(2, 1);

  // Flush 2 entries to compressed disk log, then overwrite ring with 2 newer entries.
  query_log.record(0, nxdrop::QueryLogRecordView{
                          .timestamp_ms = 1700001001000LL,
                          .client_ip = "192.168.50.10",
                          .qname = "ads-disk-1.example.com",
                          .qtype = nxdrop::kDnsTypeA,
                          .action = nxdrop::MatchAction::Block,
                          .cache_status = nxdrop::CacheLookupStatus::Miss,
                          .latency_us = 10,
                          .rule_text = "||ads-disk-1.example.com^",
                      });
  query_log.record(0, nxdrop::QueryLogRecordView{
                          .timestamp_ms = 1700001002000LL,
                          .client_ip = "192.168.50.20",
                          .qname = "safe-disk-2.example.com",
                          .qtype = nxdrop::kDnsTypeA,
                          .action = nxdrop::MatchAction::Allow,
                          .cache_status = nxdrop::CacheLookupStatus::Hit,
                          .latency_us = 3,
                          .rule_text = {},
                      });
  REQUIRE(query_log
              .flush_new(nxdrop::QueryLogFlushOptions{
                  .path = log_path.string(),
                  .compress = true,
                  .max_bytes = 0,
                  .retention_days = 0,
                  .annotator = nullptr,
              })
              .has_value());

  query_log.record(0, nxdrop::QueryLogRecordView{
                          .timestamp_ms = 1700001003000LL,
                          .client_ip = "192.168.50.10",
                          .qname = "ads-mem-3.example.com",
                          .qtype = nxdrop::kDnsTypeA,
                          .action = nxdrop::MatchAction::Block,
                          .cache_status = nxdrop::CacheLookupStatus::Miss,
                          .latency_us = 12,
                          .rule_text = "||ads-mem-3.example.com^",
                      });
  query_log.record(0, nxdrop::QueryLogRecordView{
                          .timestamp_ms = 1700001004000LL,
                          .client_ip = "192.168.50.10",
                          .qname = "ads-mem-4.example.com",
                          .qtype = nxdrop::kDnsTypeA,
                          .action = nxdrop::MatchAction::Block,
                          .cache_status = nxdrop::CacheLookupStatus::Miss,
                          .latency_us = 15,
                          .rule_text = "||ads-mem-4.example.com^",
                      });

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "",
      .query_log = &query_log,
      .query_log_path = log_path.string(),
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());

  // Filter with q + action + limit + offset across memory and disk archive.
  const auto res = cli.Get("/api/querylog?q=ads&action=block&limit=2&offset=0");
  REQUIRE(res != nullptr);
  CHECK(res->status == 200);
  CHECK(res->body.contains(R"("total":3)"));
  CHECK(res->body.contains(R"("offset":0)"));
  CHECK(res->body.contains(R"("limit":2)"));
  CHECK(res->body.contains(R"("has_more":true)"));
  CHECK(res->body.contains(R"("searched_disk":true)"));
  CHECK(res->body.contains("ads-mem-4.example.com"));
  CHECK(res->body.contains("ads-mem-3.example.com"));
  CHECK_FALSE(res->body.contains("ads-disk-1.example.com"));

  // Second page retrieves the evicted disk entry.
  const auto page2 = cli.Get("/api/querylog?domain=ads&client=192.168.50.10&action=block&limit=2&offset=2");
  REQUIRE(page2 != nullptr);
  CHECK(page2->status == 200);
  CHECK(page2->body.contains(R"("total":3)"));
  CHECK(page2->body.contains(R"("offset":2)"));
  CHECK(page2->body.contains(R"("has_more":false)"));
  CHECK(page2->body.contains(R"("searched_disk":true)"));
  CHECK(page2->body.contains("ads-disk-1.example.com"));
  CHECK_FALSE(page2->body.contains("safe-disk-2.example.com"));

  admin.stop();
}

TEST_CASE("Config round-trips cache min_ttl_secs, optimistic, and optimistic_max_age_secs and validates bounds",
          "[config][cache]") {
  constexpr std::string_view kToml = R"(
[cache]
shard_count = 8
max_entries_per_shard = 256
stale_grace_secs = 20
stale_reply_ttl_secs = 3
min_ttl_secs = 60
max_ttl_secs = 3600
optimistic = true
optimistic_max_age_secs = 43200
)";

  const auto cfg = nxdrop::load_config_from_string(kToml);
  REQUIRE(cfg.has_value());
  CHECK(cfg->cache.min_ttl_secs == 60U);
  CHECK(cfg->cache.max_ttl_secs == 3600U);
  CHECK(cfg->cache.optimistic);
  CHECK(cfg->cache.optimistic_max_age_secs == 43200U);

  const std::string serialized = nxdrop::serialize_config_to_toml(*cfg);
  const auto roundtrip = nxdrop::load_config_from_string(serialized);
  REQUIRE(roundtrip.has_value());
  CHECK(roundtrip->cache == cfg->cache);

  const std::string json = nxdrop::format_config_json(*cfg, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(R"("min_ttl_secs":60)"));
  CHECK(json.contains(R"("optimistic":true)"));
  CHECK(json.contains(R"("optimistic_max_age_secs":43200)"));

  CHECK_FALSE(nxdrop::load_config_from_string("[cache]\nmin_ttl_secs = -1\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[cache]\noptimistic_max_age_secs = -1\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[cache]\nmin_ttl_secs = 500\nmax_ttl_secs = 100\n").has_value());
}

TEST_CASE("AdminServer POST /api/cache/clear clears cache and enforces auth", "[admin][cache]") {
  std::size_t fake_entries = 42;
  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "cache-tok",
      .on_clear_cache = [&fake_entries] -> std::size_t {
        const std::size_t n = fake_entries;
        fake_entries = 0;
        return n;
      },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr{{"Authorization", "Bearer cache-tok"}};

  // Unauthenticated request rejected with 401.
  const auto unauth = cli.Post("/api/cache/clear", "{}", "application/json");
  REQUIRE(unauth != nullptr);
  CHECK(unauth->status == 401);
  CHECK(fake_entries == 42);

  // Wrong Content-Type rejected with 415.
  const auto wrong_ct = cli.Post("/api/cache/clear", auth_hdr, "{}", "text/plain");
  REQUIRE(wrong_ct != nullptr);
  CHECK(wrong_ct->status == 415);
  CHECK(fake_entries == 42);

  // Authenticated JSON POST clears cache and reports removed count.
  const auto cleared1 = cli.Post("/api/cache/clear", auth_hdr, "{}", "application/json");
  REQUIRE(cleared1 != nullptr);
  CHECK(cleared1->status == 200);
  CHECK(cleared1->body == R"({"cleared":true,"entries_removed":42})");
  CHECK(fake_entries == 0);

  // Second clear reports 0 entries removed.
  const auto cleared2 = cli.Post("/api/cache/clear", auth_hdr, "{}", "application/json");
  REQUIRE(cleared2 != nullptr);
  CHECK(cleared2->status == 200);
  CHECK(cleared2->body == R"({"cleared":true,"entries_removed":0})");

  admin.stop();
}

TEST_CASE("Argon2id password hashing round-trips, rejects wrong/tampered inputs, and validates PHC strings",
          "[admin][auth][argon2id]") {
  const auto hash1 = nxdrop::hash_password_argon2id("correct horse battery staple");
  REQUIRE(hash1.has_value());
  CHECK(hash1->starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
  CHECK(nxdrop::is_valid_argon2id_phc(*hash1));
  CHECK(nxdrop::verify_password_argon2id("correct horse battery staple", *hash1));
  CHECK_FALSE(nxdrop::verify_password_argon2id("wrong password", *hash1));
  CHECK_FALSE(nxdrop::verify_password_argon2id("", *hash1));

  // Random salt ensures two hashes of the same password differ.
  const auto hash2 = nxdrop::hash_password_argon2id("correct horse battery staple");
  REQUIRE(hash2.has_value());
  CHECK(*hash1 != *hash2);
  CHECK(nxdrop::verify_password_argon2id("correct horse battery staple", *hash2));

  // Tampered hash digest must fail verification.
  std::string tampered = *hash1;
  tampered.back() = (tampered.back() == 'A') ? 'B' : 'A';
  CHECK_FALSE(nxdrop::verify_password_argon2id("correct horse battery staple", tampered));

  // Invalid PHC strings must be rejected by both validator and verifier.
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(""));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc("plaintext"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2id$v=18$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2id$v=19$m=64,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2id$v=19$m=999999,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2id$v=19$m=19456,t=0,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2id$v=19$m=19456,t=17,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2id$v=19$m=19456,t=2,p=0$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2id$v=19$m=19456,t=2,p=9$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(
      nxdrop::is_valid_argon2id_phc("$argon2id$v=19$m=19456,t=2,p=1$AAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
  CHECK_FALSE(nxdrop::is_valid_argon2id_phc(
      "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
  CHECK_FALSE(nxdrop::verify_password_argon2id(
      "any", "$argon2id$v=19$m=64,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
}

TEST_CASE("Config round-trips admin password auth, TLS, and session TTL without leaking hash in JSON",
          "[config][admin][auth]") {
  const auto hash_res = nxdrop::hash_password_argon2id("s3cr3t-pass");
  REQUIRE(hash_res.has_value());

  const std::string toml = std::string(R"(
[admin]
enabled = true
listen = "0.0.0.0:8443"
auth_username = "routeradmin"
auth_password_hash = ")") + *hash_res +
                           R"("
tls_cert = "/etc/nxdrop/admin-cert.pem"
tls_key = "/etc/nxdrop/admin-key.pem"
session_ttl_secs = 7200
)";

  const auto cfg_res = nxdrop::load_config_from_string(toml);
  REQUIRE(cfg_res.has_value());
  CHECK(cfg_res->admin.auth_username == "routeradmin");
  CHECK(cfg_res->admin.auth_password_hash == *hash_res);
  CHECK(cfg_res->admin.tls_cert == "/etc/nxdrop/admin-cert.pem");
  CHECK(cfg_res->admin.tls_key == "/etc/nxdrop/admin-key.pem");
  CHECK(cfg_res->admin.session_ttl_secs == 7200U);

  const std::string serialized = nxdrop::serialize_config_to_toml(*cfg_res);
  const auto roundtrip = nxdrop::load_config_from_string(serialized);
  REQUIRE(roundtrip.has_value());
  CHECK(roundtrip->admin == cfg_res->admin);

  const std::string json = nxdrop::format_config_json(*cfg_res, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(R"("auth_username":"routeradmin")"));
  CHECK(json.contains(R"("auth_password_configured":true)"));
  CHECK(json.contains(R"("tls_cert":"/etc/nxdrop/admin-cert.pem")"));
  CHECK(json.contains(R"("tls_key":"/etc/nxdrop/admin-key.pem")"));
  CHECK(json.contains(R"("session_ttl_secs":7200)"));
  CHECK_FALSE(json.contains(*hash_res));
  CHECK_FALSE(json.contains("auth_password_hash"));

  // Validation error cases.
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nauth_username = \"admin\"\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nauth_password_hash = \"" + *hash_res + "\"\n").has_value());
  CHECK_FALSE(
      nxdrop::load_config_from_string("[admin]\nauth_username = \"admin\"\nauth_password_hash = \"not-a-phc\"\n")
          .has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\ntls_cert = \"/tmp/cert.pem\"\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\ntls_key = \"/tmp/key.pem\"\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nsession_ttl_secs = 59\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[admin]\nsession_ttl_secs = 2592001\n").has_value());
}

TEST_CASE(
    "AdminServer password auth, session cookies, logout, rate limiting, Bearer coexistence, and non-loopback check",
    "[admin][auth][e2e]") {
  const auto hash_res = nxdrop::hash_password_argon2id("hunter2-strong");
  REQUIRE(hash_res.has_value());

  // Non-loopback without any auth must fail; non-loopback with password auth must succeed.
  const auto no_auth_non_loopback = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "0.0.0.0",
      .listen_port = 0,
  });
  CHECK_FALSE(no_auth_non_loopback.has_value());

  const auto pass_auth_non_loopback = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "0.0.0.0",
      .listen_port = 0,
      .auth_username = "admin",
      .auth_password_hash = *hash_res,
  });
  CHECK(pass_auth_non_loopback.has_value());

  nxdrop::Metrics metrics(1);
  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "bearer-coexist-tok",
      .auth_username = "admin",
      .auth_password_hash = *hash_res,
      .session_ttl_secs = 3600,
      .metrics = &metrics,
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());

  // 1. Unauthenticated /api/auth/status reports required methods and authenticated=false.
  const auto status_unauth = cli.Get("/api/auth/status");
  REQUIRE(status_unauth != nullptr);
  CHECK(status_unauth->status == 200);
  CHECK(status_unauth->body.contains(R"("auth_required":true)"));
  CHECK(status_unauth->body.contains(R"("password_auth":true)"));
  CHECK(status_unauth->body.contains(R"("token_auth":true)"));
  CHECK(status_unauth->body.contains(R"("authenticated":false)"));

  // Unauthenticated /api/stats rejected.
  const auto stats_unauth = cli.Get("/api/stats");
  REQUIRE(stats_unauth != nullptr);
  CHECK(stats_unauth->status == 401);

  // 2. Wrong password rejected with 401.
  const auto bad_login = cli.Post("/api/auth/login", R"({"username":"admin","password":"wrong"})", "application/json");
  REQUIRE(bad_login != nullptr);
  CHECK(bad_login->status == 401);

  // 3. Valid login sets HttpOnly SameSite=Strict session cookie.
  const auto ok_login =
      cli.Post("/api/auth/login", R"({"username":"admin","password":"hunter2-strong"})", "application/json");
  REQUIRE(ok_login != nullptr);
  CHECK(ok_login->status == 200);
  CHECK(ok_login->body.contains(R"("authenticated":true)"));
  CHECK(ok_login->body.contains(R"("username":"admin")"));
  REQUIRE(ok_login->has_header("Set-Cookie"));
  const std::string set_cookie = ok_login->get_header_value("Set-Cookie");
  CHECK(set_cookie.starts_with("nxdrop_session="));
  CHECK(set_cookie.contains("HttpOnly"));
  CHECK(set_cookie.contains("SameSite=Strict"));
  CHECK(set_cookie.contains("Max-Age=3600"));

  const std::size_t semi = set_cookie.find(';');
  const std::string cookie_pair = (semi == std::string::npos) ? set_cookie : set_cookie.substr(0, semi);
  const httplib::Headers cookie_hdr{{"Cookie", cookie_pair}};

  // 4. Cookie-authenticated /api/auth/status and /api/stats succeed.
  const auto status_cookie = cli.Get("/api/auth/status", cookie_hdr);
  REQUIRE(status_cookie != nullptr);
  CHECK(status_cookie->status == 200);
  CHECK(status_cookie->body.contains(R"("authenticated":true)"));
  CHECK(status_cookie->body.contains(R"("username":"admin")"));

  const auto stats_cookie = cli.Get("/api/stats", cookie_hdr);
  REQUIRE(stats_cookie != nullptr);
  CHECK(stats_cookie->status == 200);

  // 5. Bearer token coexists with password auth.
  const httplib::Headers bearer_hdr{{"Authorization", "Bearer bearer-coexist-tok"}};
  const auto stats_bearer = cli.Get("/api/stats", bearer_hdr);
  REQUIRE(stats_bearer != nullptr);
  CHECK(stats_bearer->status == 200);

  // 6. Logout invalidates session cookie and clears cookie with Max-Age=0.
  const auto logout_res = cli.Post("/api/auth/logout", cookie_hdr, "", "application/json");
  REQUIRE(logout_res != nullptr);
  CHECK(logout_res->status == 200);
  CHECK(logout_res->body.contains(R"("authenticated":false)"));
  REQUIRE(logout_res->has_header("Set-Cookie"));
  CHECK(logout_res->get_header_value("Set-Cookie").contains("Max-Age=0"));

  const auto stats_after_logout = cli.Get("/api/stats", cookie_hdr);
  REQUIRE(stats_after_logout != nullptr);
  CHECK(stats_after_logout->status == 401);

  // 7. Per-IP failed-login rate limiting triggers 429 after 10 failures.
  for (int i = 0; i < 10; ++i) {
    const auto fail = cli.Post("/api/auth/login", R"({"username":"admin","password":"nope"})", "application/json");
    REQUIRE(fail != nullptr);
    CHECK(fail->status == 401);
  }
  const auto throttled =
      cli.Post("/api/auth/login", R"({"username":"admin","password":"hunter2-strong"})", "application/json");
  REQUIRE(throttled != nullptr);
  CHECK(throttled->status == 429);

  admin.stop();
}

TEST_CASE("AdminServer GET/POST /api/protection enforces auth and supports timed, indefinite, and resume",
          "[admin][protection][e2e]") {
  nxdrop::ProtectionController protection;
  nxdrop::RuleStore rule_store;
  nxdrop::RuleCompiler compiler;
  compiler.add_list("||blocked.api.test^\n", 0);
  compiler.add_list("||custom.api.test^\n", 1);
  rule_store.publish(compiler.build(1));

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "prot-secret",
      .rule_store = &rule_store,
      .protection = &protection,
      .on_get_rules =
          [] {
            nxdrop::RulesOverview ov{};
            ov.lists.push_back(nxdrop::FilterListConfig{.name = "primary-list",
                                                        .path = "/tmp/primary.txt",
                                                        .url = {},
                                                        .enabled = true,
                                                        .whitelist = false,
                                                        .clients = {},
                                                        .tags = {}});
            ov.custom_rules.emplace_back("||custom.api.test^");
            return ov;
          },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr{{"Authorization", "Bearer prot-secret"}};

  // 1. Auth enforced on both GET and POST.
  const auto unauth_get = cli.Get("/api/protection");
  REQUIRE(unauth_get != nullptr);
  CHECK(unauth_get->status == 401);

  const auto unauth_post = cli.Post("/api/protection", R"({"enabled":false})", "application/json");
  REQUIRE(unauth_post != nullptr);
  CHECK(unauth_post->status == 401);

  // 2. Default state is enabled.
  const auto initial_get = cli.Get("/api/protection", auth_hdr);
  REQUIRE(initial_get != nullptr);
  CHECK(initial_get->status == 200);
  CHECK(initial_get->body.contains(R"("enabled":true)"));
  CHECK(initial_get->body.contains(R"("paused_indefinitely":false)"));
  CHECK(initial_get->body.contains(R"("paused_until_ms":0)"));
  CHECK(initial_get->body.contains(R"("remaining_secs":0)"));

  // 3. Timed pause (300s).
  const auto timed_post =
      cli.Post("/api/protection", auth_hdr, R"({"enabled":false,"duration_secs":300})", "application/json");
  REQUIRE(timed_post != nullptr);
  CHECK(timed_post->status == 200);
  CHECK(timed_post->body.contains(R"("enabled":false)"));
  CHECK(timed_post->body.contains(R"("paused_indefinitely":false)"));
  CHECK_FALSE(timed_post->body.contains(R"("remaining_secs":0)"));
  CHECK_FALSE(protection.is_enabled());
  CHECK(protection.remaining_pause_secs() > 250);

  // 4. Indefinite pause (duration_secs omitted and duration_secs=0).
  const auto indef_post = cli.Post("/api/protection", auth_hdr, R"({"enabled":false})", "application/json");
  REQUIRE(indef_post != nullptr);
  CHECK(indef_post->status == 200);
  CHECK(indef_post->body.contains(R"("enabled":false)"));
  CHECK(indef_post->body.contains(R"("paused_indefinitely":true)"));
  CHECK(indef_post->body.contains(R"("paused_until_ms":-1)"));
  CHECK(indef_post->body.contains(R"("remaining_secs":0)"));
  CHECK(protection.is_paused_indefinitely());

  // 5. Validation errors return 400.
  const auto bad_enabled = cli.Post("/api/protection", auth_hdr, R"({"duration_secs":60})", "application/json");
  REQUIRE(bad_enabled != nullptr);
  CHECK(bad_enabled->status == 400);

  const auto bad_duration =
      cli.Post("/api/protection", auth_hdr, R"({"enabled":false,"duration_secs":-5})", "application/json");
  REQUIRE(bad_duration != nullptr);
  CHECK(bad_duration->status == 400);

  // 6. Resume returns enabled=true.
  const auto resume_post = cli.Post("/api/protection", auth_hdr, R"({"enabled":true})", "application/json");
  REQUIRE(resume_post != nullptr);
  CHECK(resume_post->status == 200);
  CHECK(resume_post->body.contains(R"("enabled":true)"));
  CHECK(resume_post->body.contains(R"("paused_indefinitely":false)"));
  CHECK(resume_post->body.contains(R"("paused_until_ms":0)"));
  CHECK(resume_post->body.contains(R"("remaining_secs":0)"));
  CHECK(protection.is_enabled());

  // 7. GET /api/rules/test reports list_idx and list_name for both filter list and custom_rules.
  const auto test_list = cli.Get("/api/rules/test?domain=blocked.api.test&qtype=A", auth_hdr);
  REQUIRE(test_list != nullptr);
  CHECK(test_list->status == 200);
  CHECK(test_list->body.contains(R"("action":"block")"));
  CHECK(test_list->body.contains(R"("list_idx":0)"));
  CHECK(test_list->body.contains(R"("list_name":"primary-list")"));

  const auto test_custom = cli.Get("/api/rules/test?domain=custom.api.test&qtype=AAAA", auth_hdr);
  REQUIRE(test_custom != nullptr);
  CHECK(test_custom->status == 200);
  CHECK(test_custom->body.contains(R"("action":"block")"));
  CHECK(test_custom->body.contains(R"("list_idx":1)"));
  CHECK(test_custom->body.contains(R"("list_name":"custom_rules")"));

  admin.stop();
}

TEST_CASE("Config round-trips and validates upstreams.fallbacks and upstreams.bootstrap", "[config][upstreams]") {
  const std::string toml_text = R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
policy = "fastest"
timeout_ms = 1500
servers = ["tls://dns.quad9.net:853"]
fallbacks = ["udp://9.9.9.9:53", "tls://1.1.1.1:853"]
bootstrap = ["9.9.9.9", "1.1.1.1:53", "[2606:4700:4700::1111]:53"]
)";

  const auto parsed = nxdrop::load_config_from_string(toml_text);
  REQUIRE(parsed.has_value());
  REQUIRE(parsed->upstreams.servers.size() == 1);
  REQUIRE(parsed->upstreams.fallbacks.size() == 2);
  CHECK(nxdrop::format_upstream_url(parsed->upstreams.fallbacks[0]) == "udp://9.9.9.9:53");
  CHECK(nxdrop::format_upstream_url(parsed->upstreams.fallbacks[1]) == "tls://1.1.1.1:853");
  REQUIRE(parsed->upstreams.bootstrap.size() == 3);
  CHECK(parsed->upstreams.bootstrap[0] == "9.9.9.9");
  CHECK(parsed->upstreams.bootstrap[1] == "1.1.1.1:53");
  CHECK(parsed->upstreams.bootstrap[2] == "[2606:4700:4700::1111]:53");

  const std::string emitted = nxdrop::serialize_config_to_toml(*parsed);
  CHECK(emitted.contains("fallbacks = [\"udp://9.9.9.9:53\", \"tls://1.1.1.1:853\"]"));
  CHECK(emitted.contains("bootstrap = [\"9.9.9.9\", \"1.1.1.1:53\", \"[2606:4700:4700::1111]:53\"]"));

  const auto reparsed = nxdrop::load_config_from_string(emitted);
  REQUIRE(reparsed.has_value());
  REQUIRE(reparsed->upstreams.fallbacks.size() == 2);
  CHECK(nxdrop::format_upstream_url(reparsed->upstreams.fallbacks[0]) == "udp://9.9.9.9:53");
  CHECK(reparsed->upstreams.bootstrap == parsed->upstreams.bootstrap);

  const std::string json = nxdrop::format_config_json(*parsed, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(R"("fallbacks":["udp://9.9.9.9:53","tls://1.1.1.1:853"])"));
  CHECK(json.contains(R"("bootstrap":["9.9.9.9","1.1.1.1:53","[2606:4700:4700::1111]:53"])"));

  // Invalid fallback URL rejected.
  const auto bad_fallback = nxdrop::load_config_from_string(R"(
[upstreams]
servers = ["udp://1.1.1.1:53"]
fallbacks = ["ftp://9.9.9.9:53"]
)");
  CHECK_FALSE(bad_fallback.has_value());

  // Non-IP hostname in bootstrap rejected.
  const auto bad_bootstrap = nxdrop::load_config_from_string(R"(
[upstreams]
servers = ["tls://dns.quad9.net:853"]
bootstrap = ["dns.google"]
)");
  CHECK_FALSE(bad_bootstrap.has_value());
}

TEST_CASE("Config parses, validates, and round-trips custom block IP, TTL, rate limit, and ACLs", "[config]") {
  constexpr std::string_view kAclToml = R"(
[server]
listen_udp = "127.0.0.1:5353"
block_mode = "custom_ip"
block_ipv4 = "192.0.2.55"
block_ipv6 = "2001:db8::55"
blocked_response_ttl = 180
ratelimit_qps = 25
allowed_clients = ["192.168.1.0/24", "127.0.0.1"]
disallowed_clients = ["192.168.1.99", "2001:db8:dead::/48"]
disallowed_domains = ["Internal.Example.", "corp.invalid"]
)";

  const auto orig = nxdrop::load_config_from_string(kAclToml);
  REQUIRE(orig.has_value());
  CHECK(orig->server.block_mode == nxdrop::BlockMode::CustomIp);
  CHECK(orig->server.block_ipv4 == "192.0.2.55");
  CHECK(orig->server.block_ipv6 == "2001:db8::55");
  CHECK(orig->server.blocked_response_ttl == 180);
  CHECK(orig->server.ratelimit_qps == 25);
  CHECK(orig->server.allowed_clients == std::vector<std::string>{"192.168.1.0/24", "127.0.0.1"});
  CHECK(orig->server.disallowed_clients == std::vector<std::string>{"192.168.1.99", "2001:db8:dead::/48"});
  CHECK(orig->server.disallowed_domains == std::vector<std::string>{"internal.example", "corp.invalid"});

  const std::string emitted = nxdrop::serialize_config_to_toml(*orig);
  const auto roundtrip = nxdrop::load_config_from_string(emitted);
  REQUIRE(roundtrip.has_value());
  CHECK(roundtrip->server == orig->server);

  const std::string json = nxdrop::format_config_json(*orig, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(R"("block_mode":"custom_ip")"));
  CHECK(json.contains(R"("block_ipv4":"192.0.2.55")"));
  CHECK(json.contains(R"("block_ipv6":"2001:db8::55")"));
  CHECK(json.contains(R"("blocked_response_ttl":180)"));
  CHECK(json.contains(R"("ratelimit_qps":25)"));
  CHECK(json.contains(R"("allowed_clients":["192.168.1.0/24","127.0.0.1"])"));
  CHECK(json.contains(R"("disallowed_clients":["192.168.1.99","2001:db8:dead::/48"])"));
  CHECK(json.contains(R"("disallowed_domains":["internal.example","corp.invalid"])"));

  // Validation errors:
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nblock_mode = \"custom_ip\"\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nblock_ipv4 = \"not-an-ip\"\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nblock_ipv4 = \"2001:db8::1\"\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nblock_ipv6 = \"192.0.2.1\"\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nblocked_response_ttl = -1\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nblocked_response_ttl = 86401\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nratelimit_qps = -1\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nallowed_clients = [\"not-an-ip\"]\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\ndisallowed_clients = [\"10.0.0.0/99\"]\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\ndisallowed_domains = [\"...\"]\n").has_value());
}

TEST_CASE("StatsCollector tracks hourly buckets, Top-N rankings, bounded cardinality, and persistence",
          "[obs][stats]") {
  const auto now_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
          .count();
  const std::int64_t hour_ms = nxdrop::StatsCollector::kHourMs;
  const std::int64_t cur_hour_ms = (now_ms / hour_ms) * hour_ms;

  nxdrop::StatsCollector stats(32);

  // Two queries in previous hour, three queries in current hour.
  stats.record(cur_hour_ms - hour_ms + 1000, "example.com", "192.168.1.10", nxdrop::MatchAction::Allow,
               nxdrop::CacheLookupStatus::Hit, 200);
  stats.record(cur_hour_ms - hour_ms + 2000, "ads.example.com.", "192.168.1.10", nxdrop::MatchAction::Block,
               nxdrop::CacheLookupStatus::Miss, 400);

  stats.record(cur_hour_ms + 1000, "example.com", "192.168.1.10", nxdrop::MatchAction::Allow,
               nxdrop::CacheLookupStatus::StaleHit, 100);
  stats.record(cur_hour_ms + 2000, "example.com", "kids-tablet", nxdrop::MatchAction::Rewrite,
               nxdrop::CacheLookupStatus::Miss, 300);
  stats.record(cur_hour_ms + 3000, "ads.example.com", "kids-tablet", nxdrop::MatchAction::Block,
               nxdrop::CacheLookupStatus::Miss, 500);

  const auto snap = stats.snapshot(24, 10, cur_hour_ms + 5000);
  REQUIRE(snap.buckets.size() == 24);
  const auto &prev_b = snap.buckets[22];
  const auto &cur_b = snap.buckets[23];
  CHECK(prev_b.queries == 2);
  CHECK(prev_b.blocked == 1);
  CHECK(prev_b.rewritten == 0);
  CHECK(prev_b.cache_hits == 1);
  CHECK(prev_b.latency_us_sum == 600);

  CHECK(cur_b.queries == 3);
  CHECK(cur_b.blocked == 1);
  CHECK(cur_b.rewritten == 1);
  CHECK(cur_b.cache_hits == 1);
  CHECK(cur_b.latency_us_sum == 900);

  REQUIRE(snap.top_queried.size() == 2);
  CHECK(snap.top_queried[0].key == "example.com");
  CHECK(snap.top_queried[0].count == 3);
  CHECK(snap.top_queried[1].key == "ads.example.com");
  CHECK(snap.top_queried[1].count == 2);

  REQUIRE(snap.top_blocked.size() == 1);
  CHECK(snap.top_blocked[0].key == "ads.example.com");
  CHECK(snap.top_blocked[0].count == 2);

  REQUIRE(snap.top_clients.size() == 2);
  CHECK(snap.top_clients[0].key == "192.168.1.10");
  CHECK(snap.top_clients[0].count == 3);
  CHECK(snap.top_clients[1].key == "kids-tablet");
  CHECK(snap.top_clients[1].count == 2);

  // Persistence round-trip.
  const NXDROP_TU::TempFileGuard tmp("stats_collector.bin");
  REQUIRE(stats.save_to_file(tmp.path.string()).has_value());

  nxdrop::StatsCollector reloaded(32);
  REQUIRE(reloaded.load_from_file(tmp.path.string()).has_value());
  const auto rsnap = reloaded.snapshot(24, 10, cur_hour_ms + 5000);
  CHECK(rsnap.buckets == snap.buckets);
  CHECK(rsnap.top_queried == snap.top_queried);
  CHECK(rsnap.top_blocked == snap.top_blocked);
  CHECK(rsnap.top_clients == snap.top_clients);

  // High-cardinality flood must stay bounded and preserve heavy hitter exact count.
  nxdrop::StatsCollector bounded(16);
  for (int i = 0; i < 20; ++i) {
    bounded.record(cur_hour_ms + i, "popular.example", "10.0.0.1", nxdrop::MatchAction::Allow,
                   nxdrop::CacheLookupStatus::Miss, 100);
  }
  for (int i = 0; i < 500; ++i) {
    bounded.record(cur_hour_ms + i, "rand-" + std::to_string(i) + ".example", "10.0.0." + std::to_string(i),
                   nxdrop::MatchAction::Block, nxdrop::CacheLookupStatus::Miss, 50);
  }
  const auto bsnap = bounded.snapshot(24, 100, cur_hour_ms + 1000);
  CHECK(bsnap.top_queried.size() <= 16);
  CHECK(bsnap.top_blocked.size() <= 16);
  CHECK(bsnap.top_clients.size() <= 16);
  REQUIRE_FALSE(bsnap.top_queried.empty());
  CHECK(bsnap.top_queried[0].key == "popular.example");
  CHECK(bsnap.top_queried[0].count == 20);
  CHECK(bsnap.buckets.back().queries == 520);
  CHECK(bsnap.buckets.back().blocked == 500);
}

TEST_CASE("StatsCollector shards concurrent writes, merges snapshots, and persists round-trip", "[obs][stats]") {
  const auto now_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
          .count();
  const std::int64_t hour_ms = nxdrop::StatsCollector::kHourMs;
  const std::int64_t cur_hour_ms = (now_ms / hour_ms) * hour_ms;

  constexpr std::size_t kWorkers = 4;
  constexpr std::size_t kMaxKeys = 8;
  nxdrop::StatsCollector stats(kMaxKeys, kWorkers);
  REQUIRE(stats.shard_count() == kWorkers);

  std::vector<std::thread> threads;
  threads.reserve(kWorkers);
  for (std::size_t w = 0; w < kWorkers; ++w) {
    threads.emplace_back([&, w] {
      const std::string worker_domain = "w" + std::to_string(w) + ".example";
      for (int i = 0; i < 10; ++i) {
        stats.record(w, cur_hour_ms + i, "shared.example", "10.0.0.1", nxdrop::MatchAction::Allow,
                     nxdrop::CacheLookupStatus::Hit, 100);
      }
      for (int i = 0; i < 5; ++i) {
        stats.record(w, cur_hour_ms - hour_ms + i, "ads.shared.example", "10.0.0.2", nxdrop::MatchAction::Block,
                     nxdrop::CacheLookupStatus::Miss, 200);
      }
      // Put distinct keys in each shard so merged size exceeds max_keys and exercises save trimming.
      for (int i = 0; i < 4; ++i) {
        stats.record(w, cur_hour_ms + 100 + i, worker_domain + "." + std::to_string(i), "10.0.1." + std::to_string(w),
                     nxdrop::MatchAction::Rewrite, nxdrop::CacheLookupStatus::Miss, 50);
      }
    });
  }
  for (auto &t : threads) {
    t.join();
  }

  const auto snap = stats.snapshot(24, 16, cur_hour_ms + 5000);
  REQUIRE(snap.buckets.size() == 24);
  const auto &prev_b = snap.buckets[22];
  const auto &cur_b = snap.buckets[23];
  CHECK(prev_b.queries == kWorkers * 5);
  CHECK(prev_b.blocked == kWorkers * 5);
  CHECK(prev_b.rewritten == 0);
  CHECK(prev_b.cache_hits == 0);
  CHECK(prev_b.latency_us_sum == kWorkers * 5 * 200);

  CHECK(cur_b.queries == kWorkers * 14);
  CHECK(cur_b.blocked == 0);
  CHECK(cur_b.rewritten == kWorkers * 4);
  CHECK(cur_b.cache_hits == kWorkers * 10);
  CHECK(cur_b.latency_us_sum == kWorkers * (10 * 100 + 4 * 50));

  REQUIRE_FALSE(snap.top_queried.empty());
  CHECK(snap.top_queried[0].key == "shared.example");
  CHECK(snap.top_queried[0].count == kWorkers * 10);
  REQUIRE_FALSE(snap.top_blocked.empty());
  CHECK(snap.top_blocked[0].key == "ads.shared.example");
  CHECK(snap.top_blocked[0].count == kWorkers * 5);
  REQUIRE_FALSE(snap.top_clients.empty());
  CHECK(snap.top_clients[0].key == "10.0.0.1");
  CHECK(snap.top_clients[0].count == kWorkers * 10);

  const NXDROP_TU::TempFileGuard tmp("stats_collector_sharded.bin");
  REQUIRE(stats.save_to_file(tmp.path.string()).has_value());

  nxdrop::StatsCollector reloaded(kMaxKeys, kWorkers);
  // Pre-populate a secondary shard to verify load_from_file clears shards 1..N-1.
  reloaded.record(1, cur_hour_ms + 1, "stale-shard.example", "10.9.9.9", nxdrop::MatchAction::Block,
                  nxdrop::CacheLookupStatus::Miss, 999);
  REQUIRE(reloaded.load_from_file(tmp.path.string()).has_value());

  const auto rsnap = reloaded.snapshot(24, 16, cur_hour_ms + 5000);
  CHECK(rsnap.buckets == snap.buckets);
  CHECK(rsnap.top_queried.size() <= kMaxKeys);
  CHECK(rsnap.top_blocked == snap.top_blocked);
  CHECK(rsnap.top_clients.size() <= kMaxKeys);
  REQUIRE_FALSE(rsnap.top_queried.empty());
  CHECK(rsnap.top_queried[0] == snap.top_queried[0]);
  CHECK(rsnap.top_clients[0] == snap.top_clients[0]);
  for (const auto &item : rsnap.top_queried) {
    CHECK(item.key != "stale-shard.example");
  }
}

TEST_CASE("StatsCollector evicts in batches on mixed hot and cold workloads", "[obs][stats]") {
  const auto now_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
          .count();
  const std::int64_t hour_ms = nxdrop::StatsCollector::kHourMs;
  const std::int64_t cur_hour_ms = (now_ms / hour_ms) * hour_ms;

  constexpr std::size_t kMaxKeys = 256;
  constexpr std::size_t kHotKeys = 50;
  constexpr std::uint64_t kHotCount = 100;
  constexpr std::size_t kColdKeys = 20000;

  nxdrop::StatsCollector stats(kMaxKeys);
  for (std::size_t h = 0; h < kHotKeys; ++h) {
    const std::string hot_domain = "hot-" + std::to_string(h) + ".example";
    for (std::uint64_t c = 0; c < kHotCount; ++c) {
      stats.record(cur_hour_ms + static_cast<std::int64_t>(c), hot_domain, "192.0.2.1", nxdrop::MatchAction::Allow,
                   nxdrop::CacheLookupStatus::Miss, 10);
    }
  }

  const auto start = std::chrono::steady_clock::now();
  for (std::size_t i = 0; i < kColdKeys; ++i) {
    stats.record(cur_hour_ms + static_cast<std::int64_t>(i), "cold-" + std::to_string(i) + ".example",
                 "198.51.100." + std::to_string(i % 256), nxdrop::MatchAction::Allow, nxdrop::CacheLookupStatus::Miss,
                 10);
  }
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();

  const auto snap = stats.snapshot(24, kMaxKeys, cur_hour_ms + 5000);
  CHECK(snap.top_queried.size() <= kMaxKeys);
  CHECK(snap.buckets.back().queries == (kHotKeys * kHotCount) + kColdKeys);
  REQUIRE(snap.top_queried.size() >= kHotKeys);
  for (std::size_t i = 0; i < kHotKeys; ++i) {
    CHECK(snap.top_queried[i].key.starts_with("hot-"));
    CHECK(snap.top_queried[i].count == kHotCount);
  }
  CHECK(elapsed_ms < 5000);

  // Also exercise nth_element branch (at_min < target_evict): 28 warm keys (count=5) + 4 cold keys (count=1).
  nxdrop::StatsCollector warm_stats(32);
  for (std::size_t w = 0; w < 28; ++w) {
    const std::string warm_domain = "warm-" + std::to_string(w) + ".example";
    for (int c = 0; c < 5; ++c) {
      warm_stats.record(cur_hour_ms + c, warm_domain, "192.0.2.2", nxdrop::MatchAction::Allow,
                        nxdrop::CacheLookupStatus::Miss, 10);
    }
  }
  for (std::size_t i = 0; i < 100; ++i) {
    warm_stats.record(cur_hour_ms + static_cast<std::int64_t>(i), "burst-" + std::to_string(i) + ".example",
                      "192.0.2.3", nxdrop::MatchAction::Allow, nxdrop::CacheLookupStatus::Miss, 10);
  }
  const auto wsnap = warm_stats.snapshot(24, 64, cur_hour_ms + 5000);
  CHECK(wsnap.top_queried.size() <= 32);
  CHECK(wsnap.buckets.back().queries == (28 * 5) + 100);
}

TEST_CASE("StatsCollector::load_from_bytes rejects corrupt headers, overflow hours, and truncated maps",
          "[obs][stats]") {
  nxdrop::StatsCollector src(16, 2);
  const std::int64_t now_ms = std::int64_t{1700000000} * 1000;
  src.record(0, now_ms, "good.example", "192.0.2.1", nxdrop::MatchAction::Allow, nxdrop::CacheLookupStatus::Hit, 42);
  src.record(1, now_ms, "bad.example", "192.0.2.2", nxdrop::MatchAction::Block, nxdrop::CacheLookupStatus::Miss, 15);

  const std::string valid = src.serialize_to_bytes();
  nxdrop::StatsCollector dst(16, 4);
  REQUIRE(dst.load_from_bytes(valid).has_value());
  CHECK(dst.snapshot(24, 16, now_ms).buckets == src.snapshot(24, 16, now_ms).buckets);

  // Truncated payload must fail.
  CHECK(!dst.load_from_bytes(std::string_view(valid).substr(0, valid.size() - 1)).has_value());

  // Out-of-range bucket_epoch_hour (would overflow hour * kHourMs) must fail.
  std::string overflow_hour = valid;
  const std::int64_t huge_hour = std::numeric_limits<std::int64_t>::max();
  std::memcpy(overflow_hour.data() + 16, &huge_hour, sizeof(huge_hour));
  CHECK(!dst.load_from_bytes(overflow_hour).has_value());

  // Negative bucket_epoch_hour must fail.
  std::string neg_hour = valid;
  const std::int64_t bad_neg = -1;
  std::memcpy(neg_hour.data() + 16, &bad_neg, sizeof(bad_neg));
  CHECK(!dst.load_from_bytes(neg_hour).has_value());
}

TEST_CASE("AdminServer serves authenticated GET /api/stats/timeseries", "[admin][stats]") {
  nxdrop::StatsCollector stats;
  const auto now_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
          .count();
  stats.record(now_ms, "api.example.com", "192.168.1.42", nxdrop::MatchAction::Allow, nxdrop::CacheLookupStatus::Hit,
               250);
  stats.record(now_ms, "tracker.example.com", "192.168.1.42", nxdrop::MatchAction::Block,
               nxdrop::CacheLookupStatus::Miss, 150);

  auto srv_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "secret-ts-token",
      .stats_collector = &stats,
  });
  REQUIRE(srv_res.has_value());
  REQUIRE((*srv_res)->start().has_value());
  const std::uint16_t port = (*srv_res)->bound_port();

  httplib::Client cli("127.0.0.1", port);
  auto unauth = cli.Get("/api/stats/timeseries?hours=6&top=5");
  REQUIRE(unauth);
  CHECK(unauth->status == 401);

  const httplib::Headers hdrs{{"Authorization", "Bearer secret-ts-token"}};
  auto res = cli.Get("/api/stats/timeseries?hours=6&top=5", hdrs);
  REQUIRE(res);
  CHECK(res->status == 200);
  CHECK(res->body.contains(R"("buckets":[)"));
  CHECK(res->body.contains(R"("hour_ms":)"));
  CHECK(res->body.contains(R"("queries":2)"));
  CHECK(res->body.contains(R"("blocked":1)"));
  CHECK(res->body.contains(R"("cache_hits":1)"));
  CHECK(res->body.contains(R"("avg_latency_us":200)"));
  CHECK(res->body.contains(R"("top_queried":[)"));
  CHECK(res->body.contains(R"("domain":"api.example.com")"));
  CHECK(res->body.contains(R"("top_blocked":[{"domain":"tracker.example.com","count":1}])"));
  CHECK(res->body.contains(R"("top_clients":[{"client":"192.168.1.42","count":2}])"));
  CHECK_FALSE(res->body.contains(R"("granularity":"minute")"));

  auto min_res = cli.Get("/api/stats/timeseries?hours=1&granularity=minute&top=5", hdrs);
  REQUIRE(min_res);
  CHECK(min_res->status == 200);
  CHECK(min_res->body.contains(R"("granularity":"minute")"));
  CHECK(min_res->body.contains(R"("bucket_ms":60000)"));
  CHECK(min_res->body.contains(R"("ts_ms":)"));
  CHECK(min_res->body.contains(R"("hour_ms":)"));
  CHECK(min_res->body.contains(R"("queries":2)"));
  CHECK(min_res->body.contains(R"("blocked":1)"));
  CHECK(min_res->body.contains(R"("cache_hits":1)"));
  CHECK(min_res->body.contains(R"("avg_latency_us":200)"));
  std::size_t bucket_entries = 0;
  std::size_t search_pos = 0;
  while ((search_pos = min_res->body.find(R"("ts_ms":)", search_pos)) != std::string::npos) {
    ++bucket_entries;
    search_pos += 8;
  }
  CHECK(bucket_entries == nxdrop::StatsCollector::kMaxMinutes);

  auto min_15_res = cli.Get("/api/stats/timeseries?granularity=minute&minutes=15&top=5", hdrs);
  REQUIRE(min_15_res);
  CHECK(min_15_res->status == 200);
  std::size_t bucket_entries_15 = 0;
  search_pos = 0;
  while ((search_pos = min_15_res->body.find(R"("ts_ms":)", search_pos)) != std::string::npos) {
    ++bucket_entries_15;
    search_pos += 8;
  }
  CHECK(bucket_entries_15 == 15);

  (*srv_res)->stop();
}

TEST_CASE("StatsCollector tracks 1-minute ring, merges shards, handles stale minutes, and keeps v1 persistence",
          "[obs][stats][minute]") {
  const std::int64_t hour_ms = nxdrop::StatsCollector::kHourMs;
  const std::int64_t minute_ms = nxdrop::StatsCollector::kMinuteMs;
  const std::int64_t base_hour_ms = std::int64_t{1797724800} * 1000;

  nxdrop::StatsCollector stats(32, 2);

  stats.record(0, base_hour_ms + 5 * minute_ms + 100, "a.example", "10.0.0.1", nxdrop::MatchAction::Allow,
               nxdrop::CacheLookupStatus::Hit, 100);
  stats.record(1, base_hour_ms + 5 * minute_ms + 200, "b.example", "10.0.0.2", nxdrop::MatchAction::Block,
               nxdrop::CacheLookupStatus::Miss, 300);
  stats.record(0, base_hour_ms + 6 * minute_ms + 300, "c.example", "10.0.0.1", nxdrop::MatchAction::Rewrite,
               nxdrop::CacheLookupStatus::StaleHit, 200);

  const std::int64_t next_hour_ms = base_hour_ms + hour_ms;
  stats.record(0, next_hour_ms + 5 * minute_ms + 50, "wrap.example", "10.0.0.3", nxdrop::MatchAction::Allow,
               nxdrop::CacheLookupStatus::Miss, 400);

  stats.record(0, base_hour_ms + 5 * minute_ms + 900, "stale-min.example", "10.0.0.4", nxdrop::MatchAction::Block,
               nxdrop::CacheLookupStatus::Miss, 500);

  const auto min_snap = stats.snapshot_minutes(60, 10, next_hour_ms + 5 * minute_ms + 1000);
  REQUIRE(min_snap.buckets.size() == 60);
  const auto &newest = min_snap.buckets.back();
  CHECK(newest.bucket_epoch_minute == (next_hour_ms / minute_ms) + 5);
  CHECK(newest.queries == 1);
  CHECK(newest.blocked == 0);
  CHECK(newest.latency_us_sum == 400);

  const auto &oldest = min_snap.buckets.front();
  CHECK(oldest.bucket_epoch_minute == (base_hour_ms / minute_ms) + 6);
  CHECK(oldest.queries == 1);
  CHECK(oldest.rewritten == 1);
  CHECK(oldest.cache_hits == 1);
  CHECK(oldest.latency_us_sum == 200);

  const std::string json = stats.format_minutes_json(10, 5, next_hour_ms + 5 * minute_ms + 1000);
  CHECK(json.starts_with(R"({"granularity":"minute","bucket_ms":60000,"buckets":[)"));
  CHECK(json.contains(R"("coverage_since_ms":)" + std::to_string(stats.minute_history_since_ms())));
  CHECK(json.contains(R"("ts_ms":)" + std::to_string(next_hour_ms + 5 * minute_ms)));
  CHECK(json.contains(R"("hour_ms":)" + std::to_string(next_hour_ms + 5 * minute_ms)));
  CHECK(json.contains(R"("domain":"stale-min.example","count":1)"));
  CHECK(stats.minute_history_since_ms() > 0);

  const auto hr_snap = stats.snapshot(2, 10, next_hour_ms + 5 * minute_ms + 1000);
  REQUIRE(hr_snap.buckets.size() == 2);
  CHECK(hr_snap.buckets[0].queries == 4);
  CHECK(hr_snap.buckets[0].blocked == 2);
  CHECK(hr_snap.buckets[0].rewritten == 1);
  CHECK(hr_snap.buckets[0].cache_hits == 2);
  CHECK(hr_snap.buckets[0].latency_us_sum == 1100);
  CHECK(hr_snap.buckets[1].queries == 1);

  const std::string bytes = stats.serialize_to_bytes();
  REQUIRE(bytes.size() >= 16);
  CHECK(bytes.substr(0, 8) == "NXSTAT01");
  std::uint32_t version = 0;
  std::memcpy(&version, bytes.data() + 8, sizeof(version));
  CHECK(version == 1);

  nxdrop::StatsCollector reloaded(32, 2);
  reloaded.record(1, next_hour_ms + 5 * minute_ms, "preexisting.example", "10.9.9.9", nxdrop::MatchAction::Allow,
                  nxdrop::CacheLookupStatus::Miss, 10);
  REQUIRE(reloaded.load_from_bytes(bytes).has_value());

  const auto rhr = reloaded.snapshot(2, 10, next_hour_ms + 5 * minute_ms + 1000);
  CHECK(rhr.buckets == hr_snap.buckets);
  const auto rmin = reloaded.snapshot_minutes(60, 10, next_hour_ms + 5 * minute_ms + 1000);
  for (const auto &b : rmin.buckets) {
    CHECK(b.queries == 0);
  }
}

TEST_CASE("Config round-trips admin.stats_path in TOML and JSON", "[config][stats]") {
  const auto cfg = nxdrop::load_config_from_string(R"(
[admin]
enabled = true
listen = "127.0.0.1:8080"
stats_path = "/var/lib/nxdrop/stats.bin"
)");
  REQUIRE(cfg.has_value());
  CHECK(cfg->admin.stats_path == "/var/lib/nxdrop/stats.bin");

  const std::string emitted = nxdrop::serialize_config_to_toml(*cfg);
  CHECK(emitted.contains(R"(stats_path = "/var/lib/nxdrop/stats.bin")"));
  const auto reparsed = nxdrop::load_config_from_string(emitted);
  REQUIRE(reparsed.has_value());
  CHECK(reparsed->admin.stats_path == "/var/lib/nxdrop/stats.bin");

  const std::string json = nxdrop::format_config_json(*cfg, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(R"("stats_path":"/var/lib/nxdrop/stats.bin")"));
}

TEST_CASE("Config round-trips and validates blocked services and Safe Search settings", "[config][services]") {
  constexpr std::string_view kServicesToml = R"(
[server]
listen_udp = "127.0.0.1:5353"

[rules]
blocked_services = ["tiktok", "roblox"]
safe_search_enabled = true
safe_search_engines = ["google", "bing"]
)";

  const auto orig = nxdrop::load_config_from_string(kServicesToml);
  REQUIRE(orig.has_value());
  CHECK(orig->rules.blocked_services == std::vector<std::string>{"tiktok", "roblox"});
  CHECK(orig->rules.safe_search_enabled == true);
  CHECK(orig->rules.safe_search_engines == std::vector<std::string>{"google", "bing"});

  const std::string emitted = nxdrop::serialize_config_to_toml(*orig);
  const auto roundtrip = nxdrop::load_config_from_string(emitted);
  REQUIRE(roundtrip.has_value());
  CHECK(roundtrip->rules.blocked_services == orig->rules.blocked_services);
  CHECK(roundtrip->rules.safe_search_enabled == orig->rules.safe_search_enabled);
  CHECK(roundtrip->rules.safe_search_engines == orig->rules.safe_search_engines);

  const std::string json = nxdrop::format_config_json(*orig, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(R"("blocked_services":["tiktok","roblox"])"));
  CHECK(json.contains(R"("safe_search_enabled":true)"));
  CHECK(json.contains(R"("safe_search_engines":["google","bing"])"));

  // Validation errors:
  CHECK_FALSE(nxdrop::load_config_from_string("[rules]\nblocked_services = [\"unknown_svc\"]\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[rules]\nblocked_services = [\"\"]\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[rules]\nsafe_search_engines = [\"unknown_engine\"]\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[rules]\nsafe_search_engines = [\"\"]\n").has_value());
}

TEST_CASE("AdminServer GET and POST /api/services manage blocked services and Safe Search live", "[admin][services]") {
  nxdrop::RuleStore store;
  nxdrop::RuleManager mgr({}, {}, "", 0, &store, nullptr);
  REQUIRE(mgr.reload().has_value());

  int persist_calls = 0;
  mgr.set_persist_callback([&] { ++persist_calls; });

  auto server_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "svc-secret",
      .rule_store = &store,
      .on_get_rules = [&mgr] { return mgr.overview(); },
      .on_set_services =
          [&mgr](const nxdrop::ServicesState &s) {
            return mgr.set_services(s.blocked_services, s.safe_search_enabled, s.safe_search_engines);
          },
  });
  REQUIRE(server_res.has_value());
  nxdrop::AdminServer &admin = **server_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr = {{"Authorization", "Bearer svc-secret"}};

  // Unauthenticated calls are rejected.
  const auto unauth_get = cli.Get("/api/services");
  REQUIRE(unauth_get != nullptr);
  CHECK(unauth_get->status == 401);
  const auto unauth_post = cli.Post("/api/services", R"({"blocked_services":["tiktok"]})", "application/json");
  REQUIRE(unauth_post != nullptr);
  CHECK(unauth_post->status == 401);

  // Initial GET returns full catalog with disabled flags.
  const auto get1 = cli.Get("/api/services", auth_hdr);
  REQUIRE(get1 != nullptr);
  CHECK(get1->status == 200);
  CHECK(get1->body.contains(R"("id":"tiktok","name":"TikTok","category":"Social","enabled":false)"));
  CHECK(get1->body.contains(R"("id":"epic_games","name":"Epic Games","category":"Gaming","enabled":false)"));
  CHECK(get1->body.contains(R"("safe_search_enabled":false)"));
  CHECK(get1->body.contains(R"("safe_search_engines":[])"));

  // POST updates RuleManager live and invokes persist callback.
  const auto post1 =
      cli.Post("/api/services", auth_hdr,
               R"({"blocked_services":["tiktok"],"safe_search_enabled":true,"safe_search_engines":["google"]})",
               "application/json");
  REQUIRE(post1 != nullptr);
  CHECK(post1->status == 200);
  CHECK(post1->body.contains(R"("id":"tiktok","name":"TikTok","category":"Social","enabled":true)"));
  CHECK(post1->body.contains(R"("blocked_services":["tiktok"])"));
  CHECK(post1->body.contains(R"("safe_search_enabled":true)"));
  CHECK(post1->body.contains(R"("safe_search_engines":["google"])"));
  CHECK(persist_calls == 1);

  const auto snap = store.load();
  CHECK(snap->match("www.tiktok.com").action == nxdrop::MatchAction::Block);
  const auto google = snap->match(nxdrop::MatchQuery{.qname = "www.google.com", .qtype = nxdrop::kDnsTypeA});
  REQUIRE(google.action == nxdrop::MatchAction::Rewrite);
  REQUIRE(google.rewrite == nxdrop::DnsRewriteSpec{.rcode = nxdrop::kDnsRcodeNoError,
                                                   .rrtype = nxdrop::kDnsTypeCname,
                                                   .value = "forcesafesearch.google.com"});

  // GET /api/rules/test identifies blocked_services and safe_search list names.
  const auto test_svc = cli.Get("/api/rules/test?domain=www.tiktok.com&qtype=A", auth_hdr);
  REQUIRE(test_svc != nullptr);
  CHECK(test_svc->status == 200);
  CHECK(test_svc->body.contains(R"("list_name":"blocked_services")"));

  const auto test_ss = cli.Get("/api/rules/test?domain=www.google.com&qtype=A", auth_hdr);
  REQUIRE(test_ss != nullptr);
  CHECK(test_ss->status == 200);
  CHECK(test_ss->body.contains(R"("list_name":"safe_search")"));

  // Invalid payloads are rejected with 400 and leave state intact.
  CHECK(cli.Post("/api/services", auth_hdr, R"({"blocked_services":["no_such_svc"]})", "application/json")->status ==
        400);
  CHECK(cli.Post("/api/services", auth_hdr, R"({"safe_search_engines":["no_such_eng"]})", "application/json")->status ==
        400);
  CHECK(cli.Post("/api/services", auth_hdr, R"({"safe_search_enabled":"yes"})", "application/json")->status == 400);
  CHECK(cli.Post("/api/services", auth_hdr, R"({"blocked_services":[123]})", "application/json")->status == 400);
  CHECK(persist_calls == 1);

  admin.stop();
}

TEST_CASE("Config round-trips and validates rules.service_schedules", "[config][services][schedule]") {
  constexpr std::string_view kToml = R"(
[server]
listen_udp = "127.0.0.1:5353"

[rules]
blocked_services = ["roblox"]

[[rules.service_schedules]]
service_id = "tiktok"
days = ["mon", "tue", "wed", "thu", "fri"]
start = "22:00"
end = "07:00"
clients = ["192.168.1.50"]
tags = ["kids"]

[[rules.service_schedules]]
service_id = "youtube"
start = "22:00"
end = "00:00"
)";

  const auto orig = nxdrop::load_config_from_string(kToml);
  REQUIRE(orig.has_value());
  REQUIRE(orig->rules.service_schedules.size() == 2U);
  CHECK(orig->rules.service_schedules[0].service_id == "tiktok");
  CHECK(orig->rules.service_schedules[0].days == std::vector<std::string>{"mon", "tue", "wed", "thu", "fri"});
  CHECK(orig->rules.service_schedules[0].start == "22:00");
  CHECK(orig->rules.service_schedules[0].end == "07:00");
  CHECK(orig->rules.service_schedules[0].clients == std::vector<std::string>{"192.168.1.50"});
  CHECK(orig->rules.service_schedules[0].tags == std::vector<std::string>{"kids"});
  CHECK(orig->rules.service_schedules[1].service_id == "youtube");
  CHECK(orig->rules.service_schedules[1].days.empty());
  CHECK(orig->rules.service_schedules[1].end == "00:00");

  const std::string emitted = nxdrop::serialize_config_to_toml(*orig);
  const auto roundtrip = nxdrop::load_config_from_string(emitted);
  REQUIRE(roundtrip.has_value());
  CHECK(roundtrip->rules.service_schedules == orig->rules.service_schedules);

  const std::string json = nxdrop::format_config_json(*orig, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(
      R"("service_schedules":[{"service_id":"tiktok","days":["mon","tue","wed","thu","fri"],"start":"22:00","end":"07:00","clients":["192.168.1.50"],"tags":["kids"]})"));

  // Validation errors:
  CHECK_FALSE(nxdrop::load_config_from_string(
                  "[[rules.service_schedules]]\nservice_id = \"no_such\"\nstart = \"09:00\"\nend = \"17:00\"\n")
                  .has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[[rules.service_schedules]]\nservice_id = \"tiktok\"\ndays = "
                                              "[\"funday\"]\nstart = \"09:00\"\nend = \"17:00\"\n")
                  .has_value());
  CHECK_FALSE(nxdrop::load_config_from_string(
                  "[[rules.service_schedules]]\nservice_id = \"tiktok\"\nstart = \"09:00\"\nend = \"09:00\"\n")
                  .has_value());
  CHECK_FALSE(nxdrop::load_config_from_string(
                  "[[rules.service_schedules]]\nservice_id = \"tiktok\"\nstart = \"24:00\"\nend = \"07:00\"\n")
                  .has_value());
  CHECK_FALSE(nxdrop::load_config_from_string(
                  "[[rules.service_schedules]]\nservice_id = \"tiktok\"\nstart = \"9:00\"\nend = \"17:00\"\n")
                  .has_value());
}

TEST_CASE("AdminServer GET and POST /api/services manage service_schedules live and preserve backward compat",
          "[admin][services][schedule]") {
  nxdrop::RuleStore store;
  nxdrop::RuleManager mgr({}, {}, "", 0, &store, nullptr);
  REQUIRE(mgr.reload().has_value());

  int persist_calls = 0;
  mgr.set_persist_callback([&] { ++persist_calls; });

  auto server_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "sched-secret",
      .rule_store = &store,
      .on_get_rules = [&mgr] { return mgr.overview(); },
      .on_set_services =
          [&mgr](const nxdrop::ServicesState &s) {
            return mgr.set_services_and_schedules(s.blocked_services, s.safe_search_enabled, s.safe_search_engines,
                                                  s.service_schedules);
          },
  });
  REQUIRE(server_res.has_value());
  nxdrop::AdminServer &admin = **server_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr = {{"Authorization", "Bearer sched-secret"}};

  const auto get1 = cli.Get("/api/services", auth_hdr);
  REQUIRE(get1 != nullptr);
  CHECK(get1->status == 200);
  CHECK(get1->body.contains(R"("service_schedules":[])"));

  // Add a full-day schedule (00:00..24:00) so live matching is deterministic at any wall-clock time.
  const auto post1 = cli.Post(
      "/api/services", auth_hdr,
      R"({"service_schedules":[{"service_id":"tiktok","days":["all"],"start":"00:00","end":"24:00","clients":[],"tags":[]}]})",
      "application/json");
  REQUIRE(post1 != nullptr);
  CHECK(post1->status == 200);
  CHECK(post1->body.contains(
      R"("service_schedules":[{"service_id":"tiktok","days":["all"],"start":"00:00","end":"24:00","clients":[],"tags":[]}])"));
  CHECK(persist_calls == 1);

  const auto test_sched = cli.Get("/api/rules/test?domain=www.tiktok.com&qtype=A", auth_hdr);
  REQUIRE(test_sched != nullptr);
  CHECK(test_sched->status == 200);
  CHECK(test_sched->body.contains(R"("action":"block")"));
  CHECK(test_sched->body.contains(R"("list_name":"service_schedule")"));

  // Updating blocked_services without service_schedules preserves existing schedules.
  const auto post2 = cli.Post("/api/services", auth_hdr, R"({"blocked_services":["roblox"]})", "application/json");
  REQUIRE(post2 != nullptr);
  CHECK(post2->status == 200);
  CHECK(post2->body.contains(R"("blocked_services":["roblox"])"));
  CHECK(post2->body.contains(R"("service_id":"tiktok")"));
  CHECK(persist_calls == 2);

  // Invalid schedule payloads return 400 and leave state intact.
  CHECK(cli.Post("/api/services", auth_hdr,
                 R"({"service_schedules":[{"service_id":"bad","start":"22:00","end":"07:00"}]})", "application/json")
            ->status == 400);
  CHECK(cli.Post("/api/services", auth_hdr,
                 R"({"service_schedules":[{"service_id":"tiktok","start":"10:00","end":"10:00"}]})", "application/json")
            ->status == 400);
  CHECK(cli.Post("/api/services", auth_hdr, R"({"service_schedules":"nope"})", "application/json")->status == 400);
  CHECK(cli.Post("/api/services", auth_hdr,
                 R"({"service_schedules":[{"service_id":"tiktok","days":[123],"start":"22:00","end":"07:00"}]})",
                 "application/json")
            ->status == 400);
  CHECK(persist_calls == 2);

  admin.stop();
}

TEST_CASE("Config round-trips FilterListConfig clients/tags and StaticClientConfig filtering_enabled",
          "[config][clients][scope]") {
  constexpr std::string_view kToml = R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[[rules.lists]]
name = "kids-list"
path = "/tmp/kids.txt"
clients = ["192.168.1.10", "192.168.2.0/24"]
tags = ["kids", "school"]

[[clients]]
name = "work-laptop"
ips = ["192.168.1.50"]
cidrs = ["10.0.0.0/24"]
tags = ["corp"]
filtering_enabled = false

[[clients]]
name = "kids-ipad"
ips = ["192.168.1.10"]
tags = ["kids"]
)";

  const auto cfg = nxdrop::load_config_from_string(kToml);
  REQUIRE(cfg.has_value());
  REQUIRE(cfg->rules.lists.size() == 1);
  CHECK(cfg->rules.lists[0].clients == std::vector<std::string>{"192.168.1.10", "192.168.2.0/24"});
  CHECK(cfg->rules.lists[0].tags == std::vector<std::string>{"kids", "school"});
  REQUIRE(cfg->clients.size() == 2);
  CHECK_FALSE(cfg->clients[0].filtering_enabled);
  CHECK(cfg->clients[1].filtering_enabled);

  const std::string emitted = nxdrop::serialize_config_to_toml(*cfg);
  const auto rt = nxdrop::load_config_from_string(emitted);
  REQUIRE(rt.has_value());
  CHECK(rt->rules.lists == cfg->rules.lists);
  CHECK(rt->clients == cfg->clients);

  const std::string json = nxdrop::format_config_json(*cfg, "/tmp/nxdrop.toml", true);
  CHECK(json.contains(R"("clients":["192.168.1.10","192.168.2.0/24"])"));
  CHECK(json.contains(R"("tags":["kids","school"])"));
  CHECK(json.contains(R"("filtering_enabled":false)"));
  CHECK(json.contains(R"("filtering_enabled":true)"));
}

TEST_CASE("AdminServer GET/POST/DELETE /api/clients enforces auth, updates live registry, and persists config",
          "[admin][clients][e2e]") {
  const NXDROP_TU::TempFileGuard cfg_file("admin_clients.toml");
  const std::string initial_toml = R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]
)";
  NXDROP_TU::write_file_contents(cfg_file.path, initial_toml);

  auto cfg_res = nxdrop::load_config_from_string(initial_toml);
  REQUIRE(cfg_res.has_value());

  nxdrop::ClientRegistry client_registry;
  REQUIRE(client_registry.load_dhcp_leases("1710000000 aa:bb:cc:dd:ee:01 192.168.1.88 media-tv 01:aa\n") == 1);

  nxdrop::ConfigManager config_manager(*cfg_res, cfg_file.path.string(), nullptr, nullptr, nullptr, nullptr, {},
                                       &client_registry);

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "clients-secret",
      .on_get_clients =
          [&config_manager, &client_registry] {
            return nxdrop::ClientsOverview{
                .clients = config_manager.snapshot().config.clients,
                .leases = client_registry.list_leases(),
            };
          },
      .on_upsert_client = [&config_manager, &client_registry](
                              const nxdrop::StaticClientConfig &client) -> nxdrop::Result<nxdrop::ClientsOverview> {
        auto updated = config_manager.upsert_client(client);
        if (!updated) {
          return std::unexpected(updated.error());
        }
        return nxdrop::ClientsOverview{.clients = std::move(*updated), .leases = client_registry.list_leases()};
      },
      .on_remove_client = [&config_manager,
                           &client_registry](std::string_view name) -> nxdrop::Result<nxdrop::ClientsOverview> {
        auto updated = config_manager.remove_client(name);
        if (!updated) {
          return std::unexpected(updated.error());
        }
        return nxdrop::ClientsOverview{.clients = std::move(*updated), .leases = client_registry.list_leases()};
      },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr{{"Authorization", "Bearer clients-secret"}};

  // 1. Auth enforced on all three verbs.
  CHECK(cli.Get("/api/clients")->status == 401);
  CHECK(cli.Post("/api/clients", R"({"name":"x"})", "application/json")->status == 401);
  CHECK(cli.Delete("/api/clients", R"({"name":"x"})", "application/json")->status == 401);

  // 2. Initial GET shows empty static clients and discovered DHCP lease.
  const auto init_get = cli.Get("/api/clients", auth_hdr);
  REQUIRE(init_get != nullptr);
  CHECK(init_get->status == 200);
  CHECK(init_get->body.contains(R"("clients":[])"));
  CHECK(init_get->body.contains(R"({"ip":"192.168.1.88","name":"media-tv"})"));

  // 3. Validation errors return 400.
  CHECK(cli.Post("/api/clients", auth_hdr, R"({"ips":["192.168.1.10"]})", "application/json")->status == 400);
  CHECK(cli.Post("/api/clients", auth_hdr, R"({"name":"bad","ips":["not-an-ip"]})", "application/json")->status == 400);
  CHECK(cli.Post("/api/clients", auth_hdr, R"({"name":"bad","cidrs":["10.0.0.0/99"]})", "application/json")->status ==
        400);
  CHECK(cli.Post("/api/clients", auth_hdr, R"({"name":"bad","tags":[123]})", "application/json")->status == 400);
  CHECK(
      cli.Post("/api/clients", auth_hdr, R"({"name":"bad","filtering_enabled":"nope"})", "application/json")->status ==
      400);

  // 4. POST upserts client, updates ClientRegistry live, and persists TOML.
  const auto add_res = cli.Post(
      "/api/clients", auth_hdr,
      R"({"name":"office-pc","ips":["192.168.1.40"],"cidrs":["10.10.0.0/24"],"tags":["work"],"filtering_enabled":false})",
      "application/json");
  REQUIRE(add_res != nullptr);
  CHECK(add_res->status == 200);
  CHECK(add_res->body.contains(R"("name":"office-pc")"));
  CHECK(add_res->body.contains(R"("filtering_enabled":false)"));

  const auto resolved_after_add = client_registry.resolve(*nxdrop::IpAddr::parse("192.168.1.40"));
  CHECK(resolved_after_add.name == "office-pc");
  CHECK(resolved_after_add.has_tag("work"));
  CHECK_FALSE(resolved_after_add.filtering_enabled);

  const auto disk_after_add = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(disk_after_add.has_value());
  REQUIRE(disk_after_add->clients.size() == 1);
  CHECK(disk_after_add->clients[0].name == "office-pc");
  CHECK_FALSE(disk_after_add->clients[0].filtering_enabled);

  // 5. POST again with same name updates in place (upsert).
  const auto upd_res = cli.Post(
      "/api/clients", auth_hdr,
      R"({"name":"OFFICE-PC","ips":["192.168.1.40"],"tags":["kids"],"filtering_enabled":true})", "application/json");
  REQUIRE(upd_res != nullptr);
  CHECK(upd_res->status == 200);
  REQUIRE(client_registry.client_count() == 1);
  const auto resolved_after_upd = client_registry.resolve(*nxdrop::IpAddr::parse("192.168.1.40"));
  CHECK(resolved_after_upd.has_tag("kids"));
  CHECK(resolved_after_upd.filtering_enabled);

  // 6. DELETE removes client live and from disk; deleting again returns 404.
  const auto del_res = cli.Delete("/api/clients", auth_hdr, R"({"name":"office-pc"})", "application/json");
  REQUIRE(del_res != nullptr);
  CHECK(del_res->status == 200);
  CHECK(del_res->body.contains(R"("clients":[])"));
  CHECK(client_registry.client_count() == 0);

  const auto disk_after_del = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(disk_after_del.has_value());
  CHECK(disk_after_del->clients.empty());

  const auto del_missing = cli.Delete("/api/clients", auth_hdr, R"({"name":"office-pc"})", "application/json");
  REQUIRE(del_missing != nullptr);
  CHECK(del_missing->status == 404);

  admin.stop();
}

TEST_CASE("AdminServer rejects invalid custom rules with 400 and resolves ClientRegistry in GET /api/rules/test",
          "[admin][rules][clients][e2e]") {
  const NXDROP_TU::TempFileGuard kids_list("admin_kids_list.txt");
  NXDROP_TU::write_file_contents(kids_list.path, "||kids-only.test^\n");
  const NXDROP_TU::TempFileGuard global_list("admin_global_list.txt");
  NXDROP_TU::write_file_contents(global_list.path, "||global-block.test^\n");

  const std::vector<nxdrop::FilterListConfig> lists{
      nxdrop::FilterListConfig{
          .name = "global",
          .path = global_list.path.string(),
          .url = {},
          .enabled = true,
          .whitelist = false,
          .clients = {},
          .tags = {},
      },
      nxdrop::FilterListConfig{
          .name = "kids",
          .path = kids_list.path.string(),
          .url = {},
          .enabled = true,
          .whitelist = false,
          .clients = {},
          .tags = {"kids"},
      },
  };

  nxdrop::RuleStore store;
  nxdrop::RuleManager rule_manager(lists, {}, "", 0, &store, nullptr);
  int persist_calls = 0;
  rule_manager.set_persist_callback([&persist_calls] { ++persist_calls; });
  REQUIRE(rule_manager.reload().has_value());

  nxdrop::ClientRegistry client_registry;
  client_registry.replace_static_clients({
      nxdrop::ClientDefinition{
          .name = "kid-tablet",
          .ips = {*nxdrop::IpAddr::parse("192.168.1.50")},
          .cidrs = {},
          .tags = {"kids"},
          .filtering_enabled = true,
      },
      nxdrop::ClientDefinition{
          .name = "bypass-box",
          .ips = {*nxdrop::IpAddr::parse("192.168.1.60")},
          .cidrs = {},
          .tags = {"kids"},
          .filtering_enabled = false,
      },
      nxdrop::ClientDefinition{
          .name = "adult-laptop",
          .ips = {*nxdrop::IpAddr::parse("192.168.1.70")},
          .cidrs = {},
          .tags = {"adult"},
          .filtering_enabled = true,
      },
  });

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "tester-secret",
      .rule_store = &store,
      .client_registry = &client_registry,
      .on_add_rule = [&rule_manager](std::string_view rule) { return rule_manager.add_custom_rule(rule); },
      .on_get_rules = [&rule_manager] { return rule_manager.overview(); },
      .on_remove_rule = [&rule_manager](std::string_view rule) { return rule_manager.remove_custom_rule(rule); },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr{{"Authorization", "Bearer tester-secret"}};

  // POST /api/rules rejects malformed $dnsrewrite with HTTP 400 and does not persist.
  const auto bad_rw = cli.Post("/api/rules", auth_hdr, R"({"rule":"||bad-rw.lan^$dnsrewrite=NOERROR;A;not-an-ip"})",
                               "application/json");
  REQUIRE(bad_rw != nullptr);
  CHECK(bad_rw->status == 400);
  CHECK(persist_calls == 0);

  // Valid custom rule succeeds and persists.
  const auto ok_rw = cli.Post("/api/rules", auth_hdr, R"({"rule":"||good-rw.lan^$dnsrewrite=NOERROR;A;10.0.0.5"})",
                              "application/json");
  REQUIRE(ok_rw != nullptr);
  CHECK(ok_rw->status == 200);
  CHECK(persist_calls == 1);

  // GET /api/rules/test resolves tagged client by IP and by static client name.
  const auto kid_ip = cli.Get("/api/rules/test?domain=kids-only.test&qtype=A&client=192.168.1.50", auth_hdr);
  REQUIRE(kid_ip != nullptr);
  CHECK(kid_ip->status == 200);
  CHECK(kid_ip->body.contains(R"("action":"block")"));
  CHECK(kid_ip->body.contains(R"("list_name":"kids")"));

  const auto kid_name = cli.Get("/api/rules/test?domain=kids-only.test&qtype=A&client=kid-tablet", auth_hdr);
  REQUIRE(kid_name != nullptr);
  CHECK(kid_name->status == 200);
  CHECK(kid_name->body.contains(R"("action":"block")"));
  CHECK(kid_name->body.contains(R"("list_name":"kids")"));

  const auto adult_ip = cli.Get("/api/rules/test?domain=kids-only.test&qtype=A&client=192.168.1.70", auth_hdr);
  REQUIRE(adult_ip != nullptr);
  CHECK(adult_ip->status == 200);
  CHECK(adult_ip->body.contains(R"("action":"allow")"));

  // Client with filtering_enabled = false short-circuits to allow by both IP and name.
  const auto bypass_ip = cli.Get("/api/rules/test?domain=global-block.test&qtype=A&client=192.168.1.60", auth_hdr);
  REQUIRE(bypass_ip != nullptr);
  CHECK(bypass_ip->status == 200);
  CHECK(bypass_ip->body.contains(R"("action":"allow")"));
  CHECK(bypass_ip->body.contains(R"("has_rule_loc":false)"));

  const auto bypass_name = cli.Get("/api/rules/test?domain=kids-only.test&qtype=A&client=BYPASS-BOX", auth_hdr);
  REQUIRE(bypass_name != nullptr);
  CHECK(bypass_name->status == 200);
  CHECK(bypass_name->body.contains(R"("action":"allow")"));
  CHECK(bypass_name->body.contains(R"("has_rule_loc":false)"));

  admin.stop();
}

TEST_CASE("Config upstreams ECS fields round-trip TOML/JSON and validate bounds", "[config][ecs]") {
  constexpr std::string_view kToml = R"(
[upstreams]
policy = "fastest"
servers = ["udp://1.1.1.1:53"]
edns_client_subnet = true
ecs_ipv4_prefix = 20
ecs_ipv6_prefix = 48
ecs_custom_ip = "203.0.113.10"
)";

  const auto cfg = nxdrop::load_config_from_string(kToml);
  REQUIRE(cfg.has_value());
  CHECK(cfg->upstreams.edns_client_subnet);
  CHECK(cfg->upstreams.ecs_ipv4_prefix == 20);
  CHECK(cfg->upstreams.ecs_ipv6_prefix == 48);
  CHECK(cfg->upstreams.ecs_custom_ip == "203.0.113.10");

  const std::string emitted = nxdrop::serialize_config_to_toml(*cfg);
  const auto rt = nxdrop::load_config_from_string(emitted);
  REQUIRE(rt.has_value());
  CHECK(rt->upstreams.edns_client_subnet);
  CHECK(rt->upstreams.ecs_ipv4_prefix == 20);
  CHECK(rt->upstreams.ecs_ipv6_prefix == 48);
  CHECK(rt->upstreams.ecs_custom_ip == "203.0.113.10");

  const std::string json = nxdrop::format_config_json(*cfg, "/etc/nxdrop/config.toml", true);
  CHECK(json.contains(R"("edns_client_subnet":true)"));
  CHECK(json.contains(R"("ecs_ipv4_prefix":20)"));
  CHECK(json.contains(R"("ecs_ipv6_prefix":48)"));
  CHECK(json.contains(R"("ecs_custom_ip":"203.0.113.10")"));

  CHECK_FALSE(nxdrop::load_config_from_string("[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\necs_ipv4_prefix = 33\n")
                  .has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\necs_ipv4_prefix = -1\n")
                  .has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\necs_ipv6_prefix = 129\n")
                  .has_value());
  CHECK_FALSE(
      nxdrop::load_config_from_string("[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\necs_custom_ip = \"not-an-ip\"\n")
          .has_value());
  CHECK(nxdrop::load_config_from_string(
            "[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\necs_custom_ip = \"2001:db8::10\"\n")
            .has_value());
}

TEST_CASE("Config round-trips io_backend, private_rdns, use_private_rdns, and per-client upstreams",
          "[config][io_backend][rdns][clients]") {
  const std::string toml = R"(
[server]
listen_udp = "127.0.0.1:5353"
io_backend = "epoll"

[upstreams]
policy = "fastest"
timeout_ms = 1500
servers = ["udp://1.1.1.1:53"]
use_private_rdns = false
private_rdns = ["udp://192.168.1.1:53", "tcp://10.0.0.1:53"]

[[clients]]
name = "family-tv"
ips = ["192.168.1.44"]
tags = ["kids"]
upstreams = ["tls://family.adguard-dns.com:853", "udp://9.9.9.9:53"]
)";

  const auto cfg = nxdrop::load_config_from_string(toml);
  REQUIRE(cfg.has_value());
  CHECK(cfg->server.io_backend == nxdrop::IoBackendPreference::Epoll);
  CHECK_FALSE(cfg->upstreams.use_private_rdns);
  REQUIRE(cfg->upstreams.private_rdns.size() == 2);
  CHECK(nxdrop::format_upstream_url(cfg->upstreams.private_rdns[0]) == "udp://192.168.1.1:53");
  REQUIRE(cfg->clients.size() == 1);
  CHECK(cfg->clients[0].upstreams == std::vector<std::string>{"tls://family.adguard-dns.com:853", "udp://9.9.9.9:53"});

  const std::string serialized = nxdrop::serialize_config_to_toml(*cfg);
  const auto reparsed = nxdrop::load_config_from_string(serialized);
  REQUIRE(reparsed.has_value());
  CHECK(reparsed->server.io_backend == nxdrop::IoBackendPreference::Epoll);
  CHECK_FALSE(reparsed->upstreams.use_private_rdns);
  REQUIRE(reparsed->upstreams.private_rdns.size() == 2);
  REQUIRE(reparsed->clients.size() == 1);
  CHECK(reparsed->clients[0].upstreams == cfg->clients[0].upstreams);

  const std::string json = nxdrop::format_config_json(*cfg, "/tmp/nxdrop.toml", true);
  CHECK(json.contains(R"("io_backend":"epoll")"));
  CHECK(json.contains(R"("use_private_rdns":false)"));
  CHECK(json.contains(R"("private_rdns":["udp://192.168.1.1:53","tcp://10.0.0.1:53"])"));
  CHECK(json.contains(R"("upstreams":["tls://family.adguard-dns.com:853","udp://9.9.9.9:53"])"));

  // Validation rejects invalid io_backend, private_rdns, and client upstream URLs.
  CHECK_FALSE(nxdrop::load_config_from_string("[server]\nio_backend = \"kqueue\"\n").has_value());
  CHECK_FALSE(nxdrop::load_config_from_string("[upstreams]\nprivate_rdns = [\"ftp://bad\"]\n").has_value());
  CHECK_FALSE(
      nxdrop::load_config_from_string("[[clients]]\nname = \"x\"\nupstreams = [\"not://valid\"]\n").has_value());
}

TEST_CASE("AdminServer POST/GET /api/clients validates and persists per-client upstreams",
          "[admin][clients][upstreams][e2e]") {
  const NXDROP_TU::TempFileGuard cfg_file("admin_clients_upstreams.toml");
  const std::string initial_toml = R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]
)";
  NXDROP_TU::write_file_contents(cfg_file.path, initial_toml);
  auto cfg_res = nxdrop::load_config_from_string(initial_toml);
  REQUIRE(cfg_res.has_value());

  nxdrop::ClientRegistry client_registry;
  nxdrop::ConfigManager config_manager(*cfg_res, cfg_file.path.string(), nullptr, nullptr, nullptr, nullptr, {},
                                       &client_registry);

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "clients-up-secret",
      .on_get_clients =
          [&config_manager, &client_registry] {
            return nxdrop::ClientsOverview{
                .clients = config_manager.snapshot().config.clients,
                .leases = client_registry.list_leases(),
            };
          },
      .on_upsert_client = [&config_manager, &client_registry](
                              const nxdrop::StaticClientConfig &client) -> nxdrop::Result<nxdrop::ClientsOverview> {
        auto updated = config_manager.upsert_client(client);
        if (!updated) {
          return std::unexpected(updated.error());
        }
        return nxdrop::ClientsOverview{.clients = std::move(*updated), .leases = client_registry.list_leases()};
      },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr{{"Authorization", "Bearer clients-up-secret"}};

  CHECK(cli.Post("/api/clients", auth_hdr, R"({"name":"bad","upstreams":[123]})", "application/json")->status == 400);
  CHECK(cli.Post("/api/clients", auth_hdr, R"({"name":"bad","upstreams":["ftp://bad"]})", "application/json")->status ==
        400);

  const auto post_res =
      cli.Post("/api/clients", auth_hdr,
               R"({"name":"lab-box","ips":["192.168.5.10"],"upstreams":["udp://192.168.5.1:53","tcp://9.9.9.9:53"]})",
               "application/json");
  REQUIRE(post_res != nullptr);
  CHECK(post_res->status == 200);
  CHECK(post_res->body.contains(R"("upstreams":["udp://192.168.5.1:53","tcp://9.9.9.9:53"])"));

  const auto get_res = cli.Get("/api/clients", auth_hdr);
  REQUIRE(get_res != nullptr);
  CHECK(get_res->status == 200);
  CHECK(get_res->body.contains(R"("upstreams":["udp://192.168.5.1:53","tcp://9.9.9.9:53"])"));

  const auto ctx = client_registry.resolve(*nxdrop::IpAddr::parse("192.168.5.10"));
  REQUIRE(ctx.upstreams.size() == 2);
  CHECK(ctx.upstream_group_hash != 0);

  const auto disk_cfg = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(disk_cfg.has_value());
  REQUIRE(disk_cfg->clients.size() == 1);
  CHECK(disk_cfg->clients[0].upstreams == std::vector<std::string>{"udp://192.168.5.1:53", "tcp://9.9.9.9:53"});

  admin.stop();
}

TEST_CASE("Atomic persistence sets restrictive POSIX permissions and leaves no temp files", "[config][obs][security]") {
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() / ("nxdrop_perms_test_" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  REQUIRE(std::filesystem::create_directories(dir));
  struct DirGuard {
    std::filesystem::path path;
    ~DirGuard() {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  };
  const DirGuard dir_guard{.path = dir};

  const std::filesystem::path config_path = dir / "config.toml";
  NXDROP_TU::write_file_contents(config_path, "[admin]\nauth_token = \"old\"\n");
  REQUIRE(::chmod(config_path.c_str(), 0644) == 0);

  const std::string new_config = "[admin]\nauth_token = \"new-secret\"\n";
  REQUIRE(nxdrop::save_config_to_file(config_path.string(), new_config).has_value());
  CHECK(NXDROP_TU::read_file_contents(config_path) == new_config);

  struct stat config_st{};
  REQUIRE(::stat(config_path.c_str(), &config_st) == 0);
  CHECK((config_st.st_mode & 0777U) == 0600U);

  const std::filesystem::path stats_path = dir / "stats.bin";
  nxdrop::StatsCollector stats(16, 1);
  stats.record(1000, "example.com", "127.0.0.1", nxdrop::MatchAction::Allow, nxdrop::CacheLookupStatus::Miss, 10);
  REQUIRE(stats.save_to_file(stats_path.string()).has_value());

  struct stat stats_st{};
  REQUIRE(::stat(stats_path.c_str(), &stats_st) == 0);
  CHECK((stats_st.st_mode & 0777U) == 0640U);

  const std::filesystem::path qlog_path = dir / "querylog.tsv";
  nxdrop::QueryLog qlog(8);
  qlog.record(nxdrop::QueryLogEntry{
      .timestamp_ms = 1000,
      .client_ip = "127.0.0.1",
      .qname = "example.com",
      .qtype = nxdrop::kDnsTypeA,
      .action = nxdrop::MatchAction::Allow,
      .cache_status = nxdrop::CacheLookupStatus::Miss,
      .latency_us = 5,
      .rule_text = "",
  });
  REQUIRE(qlog.flush_to_file(qlog_path.string()).has_value());

  struct stat qlog_st{};
  REQUIRE(::stat(qlog_path.c_str(), &qlog_st) == 0);
  CHECK((qlog_st.st_mode & 0007U) == 0U);

  for (const auto &entry : std::filesystem::directory_iterator(dir)) {
    CHECK_FALSE(entry.path().filename().string().contains(".tmp."));
  }
}

TEST_CASE("write_file_atomic enforces mode under restrictive umask and retries EEXIST collisions",
          "[config][obs][security]") {
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() / ("nxdrop_atomic_edge_test_" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  REQUIRE(std::filesystem::create_directories(dir));
  struct DirGuard {
    std::filesystem::path path;
    ~DirGuard() {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  };
  const DirGuard dir_guard{.path = dir};

  // Restrictive umask (0277) must not degrade requested 0600 permissions to 0400.
  {
    struct UmaskGuard {
      mode_t prev;
      explicit UmaskGuard(mode_t mask) noexcept : prev(::umask(mask)) {}
      ~UmaskGuard() { (void)::umask(prev); }
    };
    const UmaskGuard umask_guard(0277);

    const std::filesystem::path umask_target = dir / "umask_config.toml";
    REQUIRE(nxdrop::write_file_atomic(umask_target.string(), "secret = true\n", 0600U).has_value());
    CHECK(NXDROP_TU::read_file_contents(umask_target) == "secret = true\n");

    struct stat st{};
    REQUIRE(::stat(umask_target.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777U) == 0600U);
  }

  // Pre-existing colliding temp files must be skipped via fresh sequence without overwriting or unlinking them.
  const std::filesystem::path collision_target = dir / "collide.toml";
  const std::uint64_t next_seq = nxdrop::detail::peek_atomic_write_seq();
  const std::string pid_str = std::to_string(::getpid());
  const std::filesystem::path stale_0 = collision_target.string() + ".tmp." + pid_str + "." + std::to_string(next_seq);
  const std::filesystem::path stale_1 =
      collision_target.string() + ".tmp." + pid_str + "." + std::to_string(next_seq + 1U);
  NXDROP_TU::write_file_contents(stale_0, "stale-0");
  NXDROP_TU::write_file_contents(stale_1, "stale-1");

  REQUIRE(nxdrop::write_file_atomic(collision_target.string(), "fresh-payload\n", 0600U).has_value());
  CHECK(NXDROP_TU::read_file_contents(collision_target) == "fresh-payload\n");
  CHECK(NXDROP_TU::read_file_contents(stale_0) == "stale-0");
  CHECK(NXDROP_TU::read_file_contents(stale_1) == "stale-1");

  struct stat collision_st{};
  REQUIRE(::stat(collision_target.c_str(), &collision_st) == 0);
  CHECK((collision_st.st_mode & 0777U) == 0600U);
}

TEST_CASE("AdminServer initial setup mode locks endpoints, completes setup once, and supports password rotation",
          "[admin][auth][setup][e2e]") {
  // Non-loopback without auth and allow_initial_setup=false must still fail.
  CHECK_FALSE(nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
                                              .listen_host = "0.0.0.0",
                                              .listen_port = 0,
                                              .allow_initial_setup = false,
                                          })
                  .has_value());
  // Non-loopback with allow_initial_setup=true but missing callback must still fail.
  CHECK_FALSE(nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
                                              .listen_host = "0.0.0.0",
                                              .listen_port = 0,
                                              .allow_initial_setup = true,
                                          })
                  .has_value());

  const NXDROP_TU::TempFileGuard cfg_file("admin_setup_mode.toml");
  const std::string initial_toml =
      nxdrop::serialize_config_to_toml(nxdrop::make_default_config(cfg_file.path.string()));
  REQUIRE(nxdrop::save_config_to_file(cfg_file.path.string(), initial_toml).has_value());
  auto cfg_res = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(cfg_res.has_value());

  nxdrop::ConfigManager config_manager(*cfg_res, cfg_file.path.string(), nullptr, nullptr, nullptr, nullptr);
  nxdrop::Metrics metrics(1);

  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "0.0.0.0",
      .listen_port = 0,
      .session_ttl_secs = 3600,
      .allow_initial_setup = true,
      .on_set_credentials =
          [&config_manager](std::string_view u, std::string_view h) {
            return config_manager.set_admin_credentials(std::string(u), std::string(h));
          },
      .metrics = &metrics,
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  CHECK(admin.requires_initial_setup());
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());

  // 1. Setup mode status and locked endpoints.
  const auto status_setup = cli.Get("/api/auth/status");
  REQUIRE(status_setup != nullptr);
  CHECK(status_setup->status == 200);
  CHECK(status_setup->body.contains(R"("auth_required":true)"));
  CHECK(status_setup->body.contains(R"("setup_required":true)"));
  CHECK(status_setup->body.contains(R"("password_auth":false)"));
  CHECK(status_setup->body.contains(R"("token_auth":false)"));
  CHECK(status_setup->body.contains(R"("authenticated":false)"));
  CHECK(status_setup->body.contains(R"("username":"")"));

  const auto stats_locked = cli.Get("/api/stats");
  REQUIRE(stats_locked != nullptr);
  CHECK(stats_locked->status == 403);
  CHECK(stats_locked->body.contains(R"("setup_required":true)"));

  const auto metrics_locked = cli.Get("/metrics");
  REQUIRE(metrics_locked != nullptr);
  CHECK(metrics_locked->status == 403);
  CHECK(metrics_locked->body.contains(R"("setup_required":true)"));

  // 2. Weak password and invalid username rejected with 400 while staying in setup mode.
  CHECK(cli.Post("/api/auth/setup", R"({"username":"owner","password":"short"})", "application/json")->status == 400);
  CHECK(cli.Post("/api/auth/setup", R"({"username":"bad\nuser","password":"strong-password-1"})", "application/json")
            ->status == 400);
  CHECK(admin.requires_initial_setup());

  // 3. Valid initial setup persists Argon2id hash, unlocks API, and issues session cookie.
  const auto setup_ok =
      cli.Post("/api/auth/setup", R"({"username":" owner ","password":"first-strong-password"})", "application/json");
  REQUIRE(setup_ok != nullptr);
  CHECK(setup_ok->status == 200);
  CHECK(setup_ok->body.contains(R"("ok":true)"));
  CHECK(setup_ok->body.contains(R"("username":"owner")"));
  REQUIRE(setup_ok->has_header("Set-Cookie"));
  CHECK_FALSE(admin.requires_initial_setup());

  const std::string cookie_1_raw = setup_ok->get_header_value("Set-Cookie");
  const std::string cookie_1 = cookie_1_raw.substr(0, cookie_1_raw.find(';'));
  const httplib::Headers hdr_1{{"Cookie", cookie_1}};

  const auto persisted_1 = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(persisted_1.has_value());
  CHECK(persisted_1->admin.auth_username == "owner");
  CHECK(nxdrop::verify_password_argon2id("first-strong-password", persisted_1->admin.auth_password_hash));

  CHECK(cli.Get("/api/stats")->status == 401);
  CHECK(cli.Get("/api/stats", hdr_1)->status == 200);

  // 4. Repeat setup rejected with 409.
  CHECK(
      cli.Post("/api/auth/setup", R"({"username":"attacker","password":"another-strong-password"})", "application/json")
          ->status == 409);

  // 5. Password rotation validates current_password, rotates creds, invalidates old cookie, and persists hash.
  CHECK(cli.Post("/api/auth/password", hdr_1,
                 R"({"current_password":"wrong-password","username":"owner2","password":"second-strong-password"})",
                 "application/json")
            ->status == 401);
  CHECK(cli.Post("/api/auth/password", hdr_1,
                 R"({"current_password":"first-strong-password","username":"owner2","password":"tiny"})",
                 "application/json")
            ->status == 400);

  const auto rotate_ok = cli.Post(
      "/api/auth/password", hdr_1,
      R"({"current_password":"first-strong-password","username":"owner2","password":"second-strong-password"})",
      "application/json");
  REQUIRE(rotate_ok != nullptr);
  CHECK(rotate_ok->status == 200);
  CHECK(rotate_ok->body.contains(R"("ok":true)"));
  CHECK(rotate_ok->body.contains(R"("username":"owner2")"));
  REQUIRE(rotate_ok->has_header("Set-Cookie"));

  const std::string cookie_2_raw = rotate_ok->get_header_value("Set-Cookie");
  const std::string cookie_2 = cookie_2_raw.substr(0, cookie_2_raw.find(';'));
  const httplib::Headers hdr_2{{"Cookie", cookie_2}};

  CHECK(cli.Get("/api/stats", hdr_1)->status == 401);
  CHECK(cli.Get("/api/stats", hdr_2)->status == 200);

  const auto persisted_2 = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(persisted_2.has_value());
  CHECK(persisted_2->admin.auth_username == "owner2");
  CHECK(nxdrop::verify_password_argon2id("second-strong-password", persisted_2->admin.auth_password_hash));

  CHECK(cli.Post("/api/auth/login", R"({"username":"owner","password":"first-strong-password"})", "application/json")
            ->status == 401);
  CHECK(cli.Post("/api/auth/login", R"({"username":"owner2","password":"second-strong-password"})", "application/json")
            ->status == 200);

  // 6. Raw ConfigManager::save must not overwrite configured password credentials.
  const auto stale_save = config_manager.save(nxdrop::serialize_config_to_toml(*persisted_1));
  CHECK_FALSE(stale_save.has_value());
  CHECK(stale_save.error().code == nxdrop::ErrorCode::InvalidArgument);

  admin.stop();
}

namespace {
namespace NXDROP_TU {

[[nodiscard]] std::vector<std::string> build_child_env_storage(const std::vector<std::string> &overrides) {
  std::vector<std::string> storage;
  if (::environ != nullptr) {
    for (char *const *p = ::environ; *p != nullptr; ++p) {
      const std::string_view entry(*p);
      const std::size_t eq = entry.find('=');
      const std::string_view key = (eq == std::string_view::npos) ? entry : entry.substr(0, eq);
      const bool overridden = std::ranges::any_of(overrides, [&](const std::string &ov) {
        const std::size_t oeq = ov.find('=');
        return oeq != std::string::npos && std::string_view(ov).substr(0, oeq) == key;
      });
      if (!overridden) {
        storage.emplace_back(entry);
      }
    }
  }
  for (const std::string &ov : overrides) {
    storage.push_back(ov);
  }
  return storage;
}

[[nodiscard]] std::vector<char *> build_envp(std::vector<std::string> &storage) {
  std::vector<char *> envp;
  envp.reserve(storage.size() + 1U);
  for (std::string &s : storage) {
    envp.push_back(s.data());
  }
  envp.push_back(nullptr);
  return envp;
}

[[nodiscard]] int run_cli_capture(const std::filesystem::path &exe, const std::vector<std::string> &args,
                                  const std::vector<std::string> &env_overrides = {}) {
  std::vector<std::string> env_storage = build_child_env_storage(env_overrides);
  std::vector<char *> envp = build_envp(env_storage);
  std::string exe_str = exe.string();
  std::vector<std::string> arg_storage = args;
  std::vector<char *> argv;
  argv.reserve(arg_storage.size() + 2U);
  argv.push_back(exe_str.data());
  for (std::string &a : arg_storage) {
    argv.push_back(a.data());
  }
  argv.push_back(nullptr);

  const pid_t pid = ::fork();
  if (pid < 0) {
    return -1;
  }
  if (pid == 0) {
    const int devnull = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (devnull >= 0) {
      (void)::dup2(devnull, STDOUT_FILENO);
      (void)::dup2(devnull, STDERR_FILENO);
      (void)::close(devnull);
    }
    ::execve(exe_str.c_str(), argv.data(), envp.data());
    ::_exit(127);
  }
  int status = 0;
  (void)::waitpid(pid, &status, 0);
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

[[nodiscard]] bool run_daemon_briefly_with_env(const std::filesystem::path &exe,
                                               const std::filesystem::path &config_path,
                                               const std::vector<std::string> &env_overrides) {
  std::vector<std::string> env_storage = build_child_env_storage(env_overrides);
  std::vector<char *> envp = build_envp(env_storage);
  std::string exe_str = exe.string();
  std::string flag_str = "--config";
  std::string cfg_str = config_path.string();
  std::array<char *, 4> argv{exe_str.data(), flag_str.data(), cfg_str.data(), nullptr};

  std::array<int, 2> pipe_fds{-1, -1};
  if (::pipe2(pipe_fds.data(), O_CLOEXEC) != 0) {
    return false;
  }
  const pid_t pid = ::fork();
  if (pid < 0) {
    (void)::close(pipe_fds[0]);
    (void)::close(pipe_fds[1]);
    return false;
  }
  if (pid == 0) {
    (void)::close(pipe_fds[0]);
    (void)::dup2(pipe_fds[1], STDOUT_FILENO);
    (void)::close(pipe_fds[1]);
    const int devnull = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (devnull >= 0) {
      (void)::dup2(devnull, STDERR_FILENO);
      (void)::close(devnull);
    }
    ::execve(exe_str.c_str(), argv.data(), envp.data());
    ::_exit(127);
  }
  (void)::close(pipe_fds[1]);
  (void)::fcntl(pipe_fds[0], F_SETFL, O_NONBLOCK);

  std::string output;
  std::array<char, 512> buf{};
  bool ready = false;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  while (std::chrono::steady_clock::now() < deadline) {
    const ssize_t n = ::read(pipe_fds[0], buf.data(), buf.size());
    if (n > 0) {
      output.append(buf.data(), static_cast<std::size_t>(n));
      if (output.contains("running (")) {
        ready = true;
        break;
      }
    } else if (n == 0) {
      break;
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
  }
  (void)::close(pipe_fds[0]);

  (void)::kill(pid, SIGTERM);
  int status = 0;
  for (int i = 0; i < 100; ++i) {
    if (::waitpid(pid, &status, WNOHANG) == pid) {
      return ready && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  (void)::kill(pid, SIGKILL);
  (void)::waitpid(pid, &status, 0);
  return false;
}

} // namespace NXDROP_TU
} // namespace

TEST_CASE("CLI --init-config creates valid config and env password bootstrap is idempotent",
          "[cli][config][auth][e2e]") {
  const std::filesystem::path exe = std::filesystem::read_symlink("/proc/self/exe").parent_path() / "nxdrop";
  REQUIRE(std::filesystem::exists(exe));

  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() / ("nxdrop_cli_init_test_" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  struct DirGuard {
    std::filesystem::path path;
    ~DirGuard() {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  };
  const DirGuard dir_guard{.path = dir};

  const std::filesystem::path cfg_path = dir / "cfg" / "config.toml";
  const std::filesystem::path data_dir = dir / "data";
  REQUIRE(NXDROP_TU::run_cli_capture(exe, {"--config", cfg_path.string(), "--init-config", "--validate-config"},
                                     {"NXDROP_DATA_DIR=" + data_dir.string()}) == 0);
  REQUIRE(std::filesystem::exists(cfg_path));

  auto init_cfg = nxdrop::load_config_from_file(cfg_path.string());
  REQUIRE(init_cfg.has_value());
  CHECK(init_cfg->admin.listen == "0.0.0.0:8080");
  CHECK(init_cfg->admin.stats_path == (data_dir / "stats.bin").string());
  CHECK(init_cfg->admin.query_log_path == (data_dir / "queries.tsv").string());
  CHECK(init_cfg->upstreams.conditional.empty());

  // Strip remote lists and bind loopback ephemeral ports so daemon boots offline without root.
  init_cfg->server.listen_udp = "127.0.0.1:0";
  init_cfg->server.listen_tcp.clear();
  init_cfg->server.workers = 1;
  init_cfg->rules.lists.clear();
  init_cfg->rules.update_interval_secs = 0;
  init_cfg->admin.enabled = false;
  init_cfg->admin.stats_path.clear();
  init_cfg->admin.query_log_path.clear();
  REQUIRE(nxdrop::save_config_to_file(cfg_path.string(), nxdrop::serialize_config_to_toml(*init_cfg)).has_value());

  REQUIRE(NXDROP_TU::run_daemon_briefly_with_env(
      exe, cfg_path,
      {"NXDROP_ADMIN_USER=envadmin", "NXDROP_ADMIN_PASSWORD=bootstrap-secret-123", "NXDROP_ADMIN_PASSWORD_FILE="}));

  const auto bootstrapped = nxdrop::load_config_from_file(cfg_path.string());
  REQUIRE(bootstrapped.has_value());
  CHECK(bootstrapped->admin.auth_username == "envadmin");
  CHECK(nxdrop::verify_password_argon2id("bootstrap-secret-123", bootstrapped->admin.auth_password_hash));

  const std::string saved_hash = bootstrapped->admin.auth_password_hash;

  // Second boot with different env vars (and a missing password file) must leave existing credentials untouched.
  REQUIRE(NXDROP_TU::run_daemon_briefly_with_env(exe, cfg_path,
                                                 {"NXDROP_ADMIN_USER=otheradmin",
                                                  "NXDROP_ADMIN_PASSWORD=should-not-overwrite-999",
                                                  "NXDROP_ADMIN_PASSWORD_FILE=" + (dir / "removed-secret").string()}));

  const auto after_restart = nxdrop::load_config_from_file(cfg_path.string());
  REQUIRE(after_restart.has_value());
  CHECK(after_restart->admin.auth_username == "envadmin");
  CHECK(after_restart->admin.auth_password_hash == saved_hash);
}

TEST_CASE("AdminServer /api/config round-trip preserves rich rules.lists fields on save", "[admin][config]") {
  const NXDROP_TU::TempFileGuard cfg_file("preserve_lists_roundtrip.toml");
  const std::string initial_toml = R"([server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[rules]
update_interval_secs = 3600
lists_dir = "/tmp/nxdrop-lists"

[[rules.lists]]
name = "kids-allow"
path = "/tmp/nxdrop-lists/kids-allow.txt"
url = "https://lists.example.com/kids-allow.txt"
enabled = false
whitelist = true
clients = ["192.168.1.50", "kids-ipad"]
tags = ["kids", "strict"]

[admin]
enabled = true
listen = "127.0.0.1:8080"
auth_token = "tok-lists-roundtrip"
)";
  REQUIRE(nxdrop::save_config_to_file(cfg_file.path.string(), initial_toml).has_value());
  auto cfg_res = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(cfg_res.has_value());

  nxdrop::ConfigManager config_manager(*cfg_res, cfg_file.path.string(), nullptr, nullptr, nullptr, nullptr);
  auto admin_res = nxdrop::AdminServer::create(nxdrop::AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .auth_token = "tok-lists-roundtrip",
      .on_get_config = [&config_manager] { return config_manager.snapshot(); },
      .on_save_config = [&config_manager](std::string_view toml) { return config_manager.save(toml); },
  });
  REQUIRE(admin_res.has_value());
  auto &admin = **admin_res;
  REQUIRE(admin.start().has_value());

  httplib::Client cli("127.0.0.1", admin.bound_port());
  const httplib::Headers auth_hdr = {{"Authorization", "Bearer tok-lists-roundtrip"}};

  const auto get_res = cli.Get("/api/config", auth_hdr);
  REQUIRE(get_res != nullptr);
  CHECK(get_res->status == 200);
  CHECK(get_res->body.contains(R"("name":"kids-allow")"));
  CHECK(get_res->body.contains(R"("path":"/tmp/nxdrop-lists/kids-allow.txt")"));
  CHECK(get_res->body.contains(R"("url":"https://lists.example.com/kids-allow.txt")"));
  CHECK(get_res->body.contains(R"("enabled":false)"));
  CHECK(get_res->body.contains(R"("whitelist":true)"));
  CHECK(get_res->body.contains(R"("clients":["192.168.1.50","kids-ipad"])"));
  CHECK(get_res->body.contains(R"("tags":["kids","strict"])"));

  const auto extract_toml = [](std::string_view json) -> std::string {
    const std::string_view key = R"("toml":")";
    const std::size_t start = json.find(key);
    REQUIRE(start != std::string_view::npos);
    std::string out;
    for (std::size_t i = start + key.size(); i < json.size(); ++i) {
      const char ch = json[i];
      if (ch == '"') {
        return out;
      }
      if (ch == '\\' && i + 1 < json.size()) {
        const char esc = json[++i];
        switch (esc) {
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case '"':
          out.push_back('"');
          break;
        case '\\':
          out.push_back('\\');
          break;
        default:
          out.push_back(esc);
          break;
        }
      } else {
        out.push_back(ch);
      }
    }
    FAIL("Unterminated toml JSON string");
    return {};
  };

  std::string updated_toml = extract_toml(get_res->body);
  const std::string_view old_interval = "update_interval_secs = 3600";
  const std::size_t pos = updated_toml.find(old_interval);
  REQUIRE(pos != std::string::npos);
  updated_toml.replace(pos, old_interval.size(), "update_interval_secs = 7200");

  const std::string put_body = std::string(R"({"toml":")") + nxdrop::escape_json_string(updated_toml) + R"("})";
  const auto put_res = cli.Put("/api/config", auth_hdr, put_body, "application/json");
  REQUIRE(put_res != nullptr);
  CHECK(put_res->status == 200);

  const auto get_after = cli.Get("/api/config", auth_hdr);
  REQUIRE(get_after != nullptr);
  CHECK(get_after->status == 200);
  CHECK(get_after->body.contains(R"("update_interval_secs":7200)"));
  CHECK(get_after->body.contains(R"("enabled":false)"));
  CHECK(get_after->body.contains(R"("whitelist":true)"));
  CHECK(get_after->body.contains(R"("clients":["192.168.1.50","kids-ipad"])"));
  CHECK(get_after->body.contains(R"("tags":["kids","strict"])"));

  const auto persisted = nxdrop::load_config_from_file(cfg_file.path.string());
  REQUIRE(persisted.has_value());
  CHECK(persisted->rules.update_interval_secs == 7200);
  REQUIRE(persisted->rules.lists.size() == 1);
  const nxdrop::FilterListConfig &fl = persisted->rules.lists[0];
  CHECK(fl.name == "kids-allow");
  CHECK(fl.path == "/tmp/nxdrop-lists/kids-allow.txt");
  CHECK(fl.url == "https://lists.example.com/kids-allow.txt");
  CHECK_FALSE(fl.enabled);
  CHECK(fl.whitelist);
  CHECK(fl.clients == std::vector<std::string>{"192.168.1.50", "kids-ipad"});
  CHECK(fl.tags == std::vector<std::string>{"kids", "strict"});

  admin.stop();
}

TEST_CASE("ConfigManager::save rejects newly added url-backed filter list outside lists_dir", "[admin][config]") {
  const auto tmp_dir =
      std::filesystem::temp_directory_path() / ("nxdrop_cfg_list_contain_" + std::to_string(::getpid()));
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
  std::filesystem::create_directories(tmp_dir / "lists");
  const auto cfg_path = tmp_dir / "config.toml";
  const auto lists_dir = (tmp_dir / "lists").string();
  const auto outside_path = (tmp_dir / "outside.txt").string();
  const auto inside_path = (tmp_dir / "lists" / "inside.txt").string();

  const std::string initial_toml = std::format(R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[rules]
lists_dir = "{}"
)",
                                               lists_dir);
  REQUIRE(nxdrop::save_config_to_file(cfg_path.string(), initial_toml).has_value());
  auto cfg_res = nxdrop::load_config_from_file(cfg_path.string());
  REQUIRE(cfg_res.has_value());

  nxdrop::ConfigManager config_manager(*cfg_res, cfg_path.string(), nullptr, nullptr, nullptr, nullptr);

  const std::string bad_toml = std::format(R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[rules]
lists_dir = "{}"

[[rules.lists]]
name = "escape"
path = "{}"
url = "https://lists.example.com/escape.txt"
enabled = true
)",
                                           lists_dir, outside_path);
  const auto bad_res = config_manager.save(bad_toml);
  REQUIRE_FALSE(bad_res.has_value());
  CHECK(bad_res.error().code == nxdrop::ErrorCode::InvalidArgument);
  CHECK(bad_res.error().message == "filter list path must be inside lists_dir");

  const std::string good_toml = std::format(R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[rules]
lists_dir = "{}"

[[rules.lists]]
name = "inside"
path = "{}"
url = "https://lists.example.com/inside.txt"
enabled = true
)",
                                            lists_dir, inside_path);
  const auto good_res = config_manager.save(good_toml);
  REQUIRE(good_res.has_value());
  CHECK_FALSE(good_res->restart_required);

  // Adding a local list outside lists_dir marks restart_required, stays pending across repeated
  // saves, and survives RuleManager custom-rule persistence until restart or revert.
  nxdrop::RuleStore rule_store;
  nxdrop::RuleManager rule_manager({}, {}, lists_dir, 0, &rule_store, nullptr);
  REQUIRE(rule_manager.reload().has_value());
  nxdrop::ConfigManager live_mgr(*cfg_res, cfg_path.string(), nullptr, &rule_manager, &rule_store, nullptr);
  rule_manager.set_persist_callback([&live_mgr] { live_mgr.persist_rules_snapshot(); });

  const std::string local_outside_toml = std::format(R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[rules]
lists_dir = "{}"

[[rules.lists]]
name = "local-outside"
path = "{}"
enabled = true
)",
                                                     lists_dir, outside_path);
  const auto local_outside_res = live_mgr.save(local_outside_toml);
  REQUIRE(local_outside_res.has_value());
  CHECK(local_outside_res->restart_required);
  CHECK_FALSE(local_outside_res->reloaded_rules);
  REQUIRE(live_mgr.snapshot().config.rules.lists.size() == 1U);
  CHECK(live_mgr.snapshot().config.rules.lists[0].path == outside_path);
  CHECK(rule_manager.overview().lists.empty());

  // Re-saving the same deferred config must still report restart_required=true.
  const auto repeat_outside_res = live_mgr.save(local_outside_toml);
  REQUIRE(repeat_outside_res.has_value());
  CHECK(repeat_outside_res->restart_required);

  // Adding a custom rule via RuleManager must persist without erasing the pending list on disk.
  REQUIRE(rule_manager.add_custom_rule("||custom-live.test^").has_value());
  REQUIRE(live_mgr.snapshot().config.rules.lists.size() == 1U);
  CHECK(live_mgr.snapshot().config.rules.lists[0].path == outside_path);
  const auto persisted_after_custom = nxdrop::load_config_from_file(cfg_path.string());
  REQUIRE(persisted_after_custom.has_value());
  REQUIRE(persisted_after_custom->rules.lists.size() == 1U);
  CHECK(persisted_after_custom->rules.lists[0].path == outside_path);
  REQUIRE(persisted_after_custom->rules.custom_rules.size() == 1U);

  // Reverting to a contained list clears restart_required and applies live to RuleManager.
  REQUIRE(nxdrop::write_file_atomic(inside_path, "||reverted.test^\n", 0644U).has_value());
  const auto revert_res = live_mgr.save(good_toml);
  REQUIRE(revert_res.has_value());
  CHECK_FALSE(revert_res->restart_required);
  CHECK(revert_res->reloaded_rules);
  REQUIRE(rule_manager.overview().lists.size() == 1U);
  CHECK(rule_manager.overview().lists[0].path == inside_path);

  // Legacy outside-path URL-backed list is only exempt if BOTH path and URL stay unchanged.
  const std::string legacy_toml = std::format(R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[rules]
lists_dir = "{}"

[[rules.lists]]
name = "legacy"
path = "{}"
url = "https://lists.example.com/original.txt"
enabled = true
)",
                                              lists_dir, outside_path);
  REQUIRE(nxdrop::save_config_to_file(cfg_path.string(), legacy_toml).has_value());
  auto legacy_cfg_res = nxdrop::load_config_from_file(cfg_path.string());
  REQUIRE(legacy_cfg_res.has_value());
  nxdrop::ConfigManager legacy_mgr(*legacy_cfg_res, cfg_path.string(), nullptr, nullptr, nullptr, nullptr);
  CHECK(legacy_mgr.save(legacy_toml).has_value());

  const std::string legacy_changed_url_toml = std::format(R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[rules]
lists_dir = "{}"

[[rules.lists]]
name = "legacy"
path = "{}"
url = "https://lists.example.com/attacker.txt"
enabled = true
)",
                                                          lists_dir, outside_path);
  const auto changed_url_res = legacy_mgr.save(legacy_changed_url_toml);
  REQUIRE_FALSE(changed_url_res.has_value());
  CHECK(changed_url_res.error().code == nxdrop::ErrorCode::InvalidArgument);

  std::filesystem::remove_all(tmp_dir, ec);
}
