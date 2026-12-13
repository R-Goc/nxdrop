#include <admin/AdminServer.hpp>

#include <admin/WebUi.hpp>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <config/Config.hpp>
#include <format>
#include <httplib.h>
#include <openssl/crypto.h>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

[[nodiscard]] std::string_view trim_ascii(std::string_view sv) noexcept {
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
    sv.remove_suffix(1);
  }
  return sv;
}

[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool is_loopback_host(std::string_view host) noexcept {
  return host == "127.0.0.1" || host == "::1" || host == "localhost";
}

constexpr std::size_t kMaxAdminPayloadBytes = std::size_t{64} * 1024U;

// Extracts a string value for `"key":"value"` from a flat JSON object body, handling basic escapes.
[[nodiscard]] std::optional<std::string> extract_json_string_field(std::string_view body, std::string_view key) {
  const std::string needle = std::format("\"{}\"", key);
  const std::size_t key_pos = body.find(needle);
  if (key_pos == std::string_view::npos) {
    return std::nullopt;
  }
  std::size_t pos = key_pos + needle.size();
  while (pos < body.size() && std::isspace(static_cast<unsigned char>(body[pos])) != 0) {
    ++pos;
  }
  if (pos >= body.size() || body[pos] != ':') {
    return std::nullopt;
  }
  ++pos;
  while (pos < body.size() && std::isspace(static_cast<unsigned char>(body[pos])) != 0) {
    ++pos;
  }
  if (pos >= body.size() || body[pos] != '"') {
    return std::nullopt;
  }
  ++pos;
  std::string out;
  while (pos < body.size()) {
    const char c = body[pos++];
    if (c == '"') {
      return out;
    }
    if (c == '\\' && pos < body.size()) {
      const char esc = body[pos++];
      switch (esc) {
      case '"':
      case '\\':
      case '/':
        out.push_back(esc);
        break;
      case 'n':
        out.push_back('\n');
        break;
      case 'r':
        out.push_back('\r');
        break;
      case 't':
        out.push_back('\t');
        break;
      default:
        out.push_back(esc);
        break;
      }
      continue;
    }
    out.push_back(c);
  }
  return std::nullopt;
}

[[nodiscard]] std::string extract_body_value(const httplib::Request &req, std::string_view field_name) {
  if (req.has_param(std::string(field_name))) {
    return req.get_param_value(std::string(field_name));
  }
  const std::string_view body = trim_ascii(req.body);
  if (body.empty()) {
    return {};
  }
  if (body.front() == '{') {
    if (auto val = extract_json_string_field(body, field_name); val.has_value()) {
      return *val;
    }
    return {};
  }
  const std::string prefix = std::format("{}=", field_name);
  if (body.starts_with(prefix)) {
    return std::string(trim_ascii(body.substr(prefix.size())));
  }
  return std::string(body);
}

[[nodiscard]] std::string format_query_log_json(std::span<const QueryLogEntry> entries) {
  std::string out;
  out.reserve(entries.size() * 160U + 2U);
  out.push_back('[');
  for (std::size_t i = 0; i < entries.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const QueryLogEntry &e = entries[i];
    out += std::format("{{\"timestamp_ms\":{},\"client_ip\":\"{}\",\"qname\":\"{}\",\"qtype\":{},"
                       "\"action\":\"{}\",\"cache_status\":\"{}\",\"latency_us\":{},\"list_idx\":{},"
                       "\"file_offset\":{},\"rule_text\":\"{}\"}}",
                       e.timestamp_ms, escape_json_string(e.client_ip), escape_json_string(e.qname), e.qtype,
                       match_action_name(e.action), cache_status_name(e.cache_status), e.latency_us, e.list_idx,
                       e.file_offset, escape_json_string(e.rule_text));
  }
  out.push_back(']');
  return out;
}

} // namespace NXDROP_TU
} // namespace

struct AdminServer::Impl {
  AdminServerConfig config;
  httplib::Server server;
  std::thread thread;
  std::atomic<std::uint16_t> bound_port{0};
  std::atomic<bool> running{false};

  explicit Impl(AdminServerConfig cfg) : config(std::move(cfg)) {
    server.set_payload_max_length(NXDROP_TU::kMaxAdminPayloadBytes);
    register_routes();
  }

  ~Impl() { stop(); }

  [[nodiscard]] bool check_auth(const httplib::Request &req, httplib::Response &res) const {
    if (config.auth_token.empty()) {
      return true;
    }
    const std::string expected = std::format("Bearer {}", config.auth_token);
    const std::string provided = req.get_header_value("Authorization");
    if (provided.size() == expected.size() && CRYPTO_memcmp(provided.data(), expected.data(), expected.size()) == 0) {
      return true;
    }
    res.status = 401;
    res.set_content(R"({"error":"unauthorized"})", "application/json");
    return false;
  }

  [[nodiscard]] static bool check_json_content_type(const httplib::Request &req, httplib::Response &res) {
    const std::string ct = req.get_header_value("Content-Type");
    std::string_view media_type = NXDROP_TU::trim_ascii(ct);
    if (const std::size_t semi = media_type.find(';'); semi != std::string_view::npos) {
      media_type = NXDROP_TU::trim_ascii(media_type.substr(0, semi));
    }
    if (NXDROP_TU::iequals_ascii(media_type, "application/json")) {
      return true;
    }
    res.status = 415;
    res.set_content(R"({"error":"Content-Type must be application/json"})", "application/json");
    return false;
  }

  void handle_metrics(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    const std::string body = (config.metrics != nullptr) ? config.metrics->format_prometheus() : std::string{};
    res.status = 200;
    res.set_content(body, "text/plain; version=0.0.4; charset=utf-8");
  }

  void handle_stats(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    const MetricsSnapshot s = (config.metrics != nullptr) ? config.metrics->snapshot() : MetricsSnapshot{};
    const std::string_view pol =
        (config.resolver != nullptr) ? upstream_policy_name(config.resolver->policy()) : "fastest";
    std::uint64_t generation = 0;
    std::uint32_t rule_count = 0;
    if (config.rule_store != nullptr) {
      if (const auto snap = config.rule_store->load(); snap != nullptr) {
        generation = snap->generation;
        rule_count = snap->rule_count;
      }
    }
    const std::string body = std::format(
        R"({{"queries_total":{},"blocked_total":{},"rewritten_total":{},"cache_hits_total":{},"stale_hits_total":{},"upstream_errors_total":{},"latency_us_sum":{},"policy":"{}","rule_count":{},"generation":{}}})",
        s.queries_total, s.blocked_total, s.rewritten_total, s.cache_hits_total, s.stale_hits_total,
        s.upstream_errors_total, s.latency_us_sum, pol, rule_count, generation);
    res.status = 200;
    res.set_content(body, "application/json");
  }

  void handle_querylog(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    std::size_t limit = 100;
    if (req.has_param("limit")) {
      const std::string param = req.get_param_value("limit");
      std::size_t parsed = 0;
      const auto [ptr, ec] = std::from_chars(param.data(), param.data() + param.size(), parsed);
      if (ec == std::errc{} && ptr == param.data() + param.size()) {
        limit = std::clamp<std::size_t>(parsed, 1, QueryLog::kDefaultCapacity);
      }
    }

    std::vector<QueryLogEntry> entries =
        (config.query_log != nullptr) ? config.query_log->recent(limit) : std::vector<QueryLogEntry>{};

    if (config.annotator != nullptr && !entries.empty()) {
      std::vector<RuleLoc> to_resolve;
      std::vector<std::size_t> entry_indices;
      for (std::size_t i = 0; i < entries.size(); ++i) {
        const QueryLogEntry &e = entries[i];
        if (e.has_rule_loc && e.rule_text.empty()) {
          to_resolve.push_back(RuleLoc{.list_idx = e.list_idx, .file_offset = e.file_offset});
          entry_indices.push_back(i);
        }
      }
      if (!to_resolve.empty()) {
        std::vector<std::string> resolved = config.annotator->resolve_batch(to_resolve);
        for (std::size_t k = 0; k < entry_indices.size() && k < resolved.size(); ++k) {
          entries[entry_indices[k]].rule_text = std::move(resolved[k]);
        }
      }
    }

    res.status = 200;
    res.set_content(NXDROP_TU::format_query_log_json(entries), "application/json");
  }

  void handle_upstream_mode(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    const std::string mode_str = NXDROP_TU::extract_body_value(req, "mode");
    const auto policy = parse_upstream_policy(mode_str);
    if (!policy.has_value()) {
      res.status = 400;
      res.set_content(R"({"error":"invalid upstream mode"})", "application/json");
      return;
    }
    if (config.resolver == nullptr) {
      res.status = 503;
      res.set_content(R"({"error":"resolver not configured"})", "application/json");
      return;
    }
    config.resolver->set_policy(*policy);
    res.status = 200;
    res.set_content(std::format(R"({{"status":"ok","mode":"{}"}})", upstream_policy_name(*policy)), "application/json");
  }

  void respond_rule_status(httplib::Response &res) const {
    std::uint64_t generation = 0;
    std::uint32_t rule_count = 0;
    if (config.rule_store != nullptr) {
      if (const auto snap = config.rule_store->load(); snap != nullptr) {
        generation = snap->generation;
        rule_count = snap->rule_count;
      }
    }
    res.status = 200;
    res.set_content(std::format(R"({{"status":"ok","generation":{},"rule_count":{}}})", generation, rule_count),
                    "application/json");
  }

  void handle_reload(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_reload) {
      res.status = 501;
      res.set_content(R"({"error":"reload handler not configured"})", "application/json");
      return;
    }
    if (const auto st = config.on_reload(); !st) {
      res.status = 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(st.error().message)), "application/json");
      return;
    }
    respond_rule_status(res);
  }

  void handle_add_rule(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    const std::string rule = std::string(NXDROP_TU::trim_ascii(NXDROP_TU::extract_body_value(req, "rule")));
    if (rule.empty()) {
      res.status = 400;
      res.set_content(R"({"error":"rule must not be empty"})", "application/json");
      return;
    }
    if (!config.on_add_rule) {
      res.status = 501;
      res.set_content(R"({"error":"add rule handler not configured"})", "application/json");
      return;
    }
    if (const auto st = config.on_add_rule(rule); !st) {
      res.status = 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(st.error().message)), "application/json");
      return;
    }
    respond_rule_status(res);
  }

  void register_routes() {
    server.Get("/", [](const httplib::Request & /*req*/, httplib::Response &res) {
      res.status = 200;
      res.set_content(kWebUiHtml.data(), kWebUiHtml.size(), "text/html; charset=utf-8");
    });
    server.Get("/metrics", [this](const httplib::Request &req, httplib::Response &res) { handle_metrics(req, res); });
    server.Get("/api/stats", [this](const httplib::Request &req, httplib::Response &res) { handle_stats(req, res); });
    server.Get("/api/querylog",
               [this](const httplib::Request &req, httplib::Response &res) { handle_querylog(req, res); });
    server.Post("/api/upstream-mode",
                [this](const httplib::Request &req, httplib::Response &res) { handle_upstream_mode(req, res); });
    server.Post("/api/reload",
                [this](const httplib::Request &req, httplib::Response &res) { handle_reload(req, res); });
    server.Post("/api/rules",
                [this](const httplib::Request &req, httplib::Response &res) { handle_add_rule(req, res); });
  }

  [[nodiscard]] Status start() {
    if (running.load(std::memory_order_acquire)) {
      return {};
    }
    if (config.listen_port == 0) {
      const int port = server.bind_to_any_port(config.listen_host);
      if (port <= 0) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "failed to bind admin HTTP server"});
      }
      bound_port.store(static_cast<std::uint16_t>(port), std::memory_order_release);
    } else {
      if (!server.bind_to_port(config.listen_host, config.listen_port)) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "failed to bind admin HTTP server"});
      }
      bound_port.store(config.listen_port, std::memory_order_release);
    }

    running.store(true, std::memory_order_release);
    thread = std::thread([this] {
      server.listen_after_bind();
      running.store(false, std::memory_order_release);
    });
    return {};
  }

  void stop() {
    if (server.is_running() || running.load(std::memory_order_acquire)) {
      server.stop();
    }
    if (thread.joinable()) {
      thread.join();
    }
    running.store(false, std::memory_order_release);
  }
};

AdminServer::AdminServer(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}

AdminServer::~AdminServer() = default;

Result<std::unique_ptr<AdminServer>> AdminServer::create(AdminServerConfig config) {
  if (config.listen_host.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "admin listen_host must not be empty"});
  }
  if (!NXDROP_TU::is_loopback_host(config.listen_host) && config.auth_token.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "admin auth_token is required for non-loopback bind address"});
  }
  auto impl = std::make_unique<Impl>(std::move(config));
  return std::unique_ptr<AdminServer>(new AdminServer(std::move(impl)));
}

Status AdminServer::start() { return impl_->start(); }

void AdminServer::stop() { impl_->stop(); }

std::uint16_t AdminServer::bound_port() const noexcept { return impl_->bound_port.load(std::memory_order_acquire); }

bool AdminServer::running() const noexcept { return impl_->running.load(std::memory_order_acquire); }

} // namespace nxdrop
