#include <admin/AdminServer.hpp>
#include <array>
#include <catch2/catch_test_macros.hpp>
#include <config/Config.hpp>
#include <cstddef>
#include <cstdint>
#include <dns/DnsMessage.hpp>
#include <dns/DnsServer.hpp>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <limits>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <resolver/ForwardingResolver.hpp>
#include <rules/ListFetcher.hpp>
#include <rules/RuleAnnotator.hpp>
#include <rules/RuleEngine.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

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

  const std::string prom = metrics.format_prometheus();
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
  CHECK(written.contains("\"qname\":\"q3.example.com\""));
  CHECK(written.contains("\"qname\":\"q4.example.com\""));
  CHECK(written.contains("\"qname\":\"q5.example.com\""));
  CHECK_FALSE(written.contains("\"qname\":\"q1.example.com\""));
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

TEST_CASE("Config parses full TOML and rejects invalid syntax or upstream URLs", "[config]") {
  constexpr std::string_view kValidToml = R"(
[server]
listen_udp = "127.0.0.1:5353"
workers = 2
reuse_port = true
block_mode = "nxdomain"
listen_tcp = "127.0.0.1:5353"

[upstreams]
policy = "parallel"
timeout_ms = 1500
servers = ["udp://1.1.1.1:53", "tls://9.9.9.9:853"]

[[upstreams.conditional]]
domain = "lan"
servers = ["udp://127.0.0.1:5300"]

[cache]
shard_count = 8
max_entries_per_shard = 512
stale_grace_secs = 45
stale_reply_ttl_secs = 10
max_ttl_secs = 3600

[rules]
dhcp_leases_path = "/tmp/dhcp.leases"
custom_rules = ["||ads.test^"]

[[rules.lists]]
name = "base"
path = "/etc/nxdrop/base.txt"
url = "https://lists.example.com/base.txt"

[[clients]]
name = "laptop"
ips = ["192.168.1.20"]
cidrs = ["10.0.0.0/8"]
tags = ["work"]

[admin]
enabled = true
listen = "127.0.0.1:8081"
auth_token = "secret123"
)";

  const auto cfg_res = nxdrop::load_config_from_string(kValidToml);
  REQUIRE(cfg_res.has_value());
  const nxdrop::NxdropConfig &cfg = *cfg_res;
  CHECK(cfg.server.listen_udp == "127.0.0.1:5353");
  CHECK(cfg.server.workers == 2);
  CHECK(cfg.server.block_mode == nxdrop::BlockMode::NxDomain);
  CHECK(cfg.upstreams.policy == nxdrop::UpstreamPolicy::Parallel);
  CHECK(cfg.upstreams.timeout_ms == 1500);
  REQUIRE(cfg.upstreams.servers.size() == 2);
  REQUIRE(cfg.upstreams.conditional.size() == 1);
  CHECK(cfg.upstreams.conditional[0].domain_suffix == "lan");
  CHECK(cfg.cache.shard_count == 8);
  CHECK(cfg.cache.max_entries_per_shard == 512);
  CHECK(cfg.rules.dhcp_leases_path == "/tmp/dhcp.leases");
  REQUIRE(cfg.rules.lists.size() == 1);
  CHECK(cfg.rules.lists[0].name == "base");
  CHECK(cfg.rules.lists[0].url == "https://lists.example.com/base.txt");
  REQUIRE(cfg.rules.custom_rules.size() == 1);
  REQUIRE(cfg.clients.size() == 1);
  CHECK(cfg.clients[0].name == "laptop");
  CHECK(cfg.admin.enabled);
  CHECK(cfg.admin.listen == "127.0.0.1:8081");
  CHECK(cfg.admin.auth_token == "secret123");

  const auto bad_toml = nxdrop::load_config_from_string("[server\nlisten_udp = 123");
  CHECK_FALSE(bad_toml.has_value());

  const auto bad_url = nxdrop::load_config_from_string("[upstreams]\nservers = [\"ftp://invalid.example\"]\n");
  CHECK_FALSE(bad_url.has_value());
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
  CHECK(metrics_res->body.contains("nxdrop_queries_total 1\n"));
  CHECK(metrics_res->body.contains("nxdrop_blocked_total 1\n"));

  // GET /api/stats with auth
  const auto stats_res = cli.Get("/api/stats", auth_hdr);
  REQUIRE(stats_res != nullptr);
  CHECK(stats_res->status == 200);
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

TEST_CASE("ForwardingResolver::upstream_health reports endpoints and tracks health", "[resolver][admin]") {
  const auto ep1 = nxdrop::parse_upstream_url("udp://127.0.0.1:1");
  const auto ep2 = nxdrop::parse_upstream_url("tls://9.9.9.9:853");
  REQUIRE(ep1.has_value());
  REQUIRE(ep2.has_value());

  auto resolver_res = nxdrop::ForwardingResolver::create(nxdrop::ForwardingResolverConfig{
      .upstreams = {*ep1, *ep2},
      .upstream_timeout_ms = 100,
      .policy = nxdrop::UpstreamPolicy::Fastest,
  });
  REQUIRE(resolver_res.has_value());
  const auto &resolver = **resolver_res;

  const auto health = resolver.upstream_health();
  REQUIRE(health.size() == 2);
  CHECK(health[0].url == "udp://127.0.0.1:1");
  CHECK(health[0].proto == "udp");
  CHECK(health[0].samples == 0);
  CHECK(health[0].consecutive_failures == 0);
  CHECK(health[0].healthy);
  CHECK(health[1].url == "tls://9.9.9.9:853");
  CHECK(health[1].proto == "dot");
  CHECK(health[1].healthy);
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
      nxdrop::FilterListConfig{.name = "ads", .path = list_file.path.string(), .url = ""},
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
  CHECK(plain_res->body.contains("view-dashboard"));
  CHECK(plain_res->body.contains("view-config"));
  CHECK(plain_res->body.contains("buildTomlFromConfig"));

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
