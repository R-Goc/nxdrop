// SPDX-License-Identifier: BSD-3-Clause

#include <update/SelfUpdater.hpp>
#include <update/Supervisor.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <common/FileUtil.hpp>
#include <common/Version.hpp>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <limits>
#include <memory>
#include <netdb.h>
#include <netinet/in.h>
#include <obs/QueryLog.hpp>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <print>
#include <rules/ListFetcher.hpp>
#include <sandbox/Sandbox.hpp>
#include <span>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ; // NOLINT(readability-redundant-declaration)
#include <zstd.h>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr std::array<std::string_view, 4> kAllowedUpdateHosts = {
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
};

constexpr std::size_t kTarBlockSize = 512U;
constexpr std::size_t kMaxTarMemberNameBytes = 256U;
constexpr int kHttpTimeoutMs = 15000;
constexpr int kPreflightTimeoutMs = 15000;
constexpr std::size_t kMaxPreflightOutputBytes = 4096U;
constexpr std::string_view kNoSigningKeysReason = "self-update signing keys are not configured in this build";

[[nodiscard]] std::span<const std::uint8_t> as_u8_span(std::string_view sv) noexcept {
  return {reinterpret_cast<const std::uint8_t *>(sv.data()), sv.size()};
}

struct UniqueFd {
  int fd{-1};
  UniqueFd() = default;
  explicit UniqueFd(int f) noexcept : fd(f) {}
  ~UniqueFd() { reset(); }
  UniqueFd(const UniqueFd &) = delete;
  UniqueFd &operator=(const UniqueFd &) = delete;
  UniqueFd(UniqueFd &&other) noexcept : fd(other.fd) { other.fd = -1; }
  UniqueFd &operator=(UniqueFd &&other) noexcept {
    if (this != &other) {
      reset();
      fd = other.fd;
      other.fd = -1;
    }
    return *this;
  }
  void reset() noexcept {
    if (fd >= 0) {
      (void)::close(fd);
      fd = -1;
    }
  }
};

struct AddrInfoDeleter {
  void operator()(addrinfo *ai) const noexcept {
    if (ai != nullptr) {
      ::freeaddrinfo(ai);
    }
  }
};

struct SslCtxDeleter {
  void operator()(SSL_CTX *ctx) const noexcept {
    if (ctx != nullptr) {
      SSL_CTX_free(ctx);
    }
  }
};

struct SslDeleter {
  void operator()(SSL *ssl) const noexcept {
    if (ssl != nullptr) {
      SSL_free(ssl);
    }
  }
};

struct ZstdDStreamDeleter {
  void operator()(ZSTD_DStream *ds) const noexcept {
    if (ds != nullptr) {
      (void)ZSTD_freeDStream(ds);
    }
  }
};

[[nodiscard]] std::int64_t now_epoch_ms() noexcept {
  const auto now = std::chrono::system_clock::now();
  return std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
}

[[nodiscard]] std::string_view trim_ascii(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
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

[[nodiscard]] bool is_ascii_digit(char c) noexcept { return c >= '0' && c <= '9'; }

[[nodiscard]] bool is_all_digits(std::string_view s) noexcept {
  return !s.empty() && std::ranges::all_of(s, is_ascii_digit);
}

[[nodiscard]] bool is_ident_char(char c) noexcept {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-';
}

[[nodiscard]] bool is_valid_ident_list(std::string_view list, bool forbid_leading_zero_numeric) noexcept {
  if (list.empty()) {
    return false;
  }
  std::size_t pos = 0;
  for (;;) {
    const std::size_t dot = list.find('.', pos);
    const std::string_view part = (dot == std::string_view::npos) ? list.substr(pos) : list.substr(pos, dot - pos);
    if (part.empty()) {
      return false;
    }
    bool all_digits = true;
    for (const char c : part) {
      if (!is_ident_char(c)) {
        return false;
      }
      if (!is_ascii_digit(c)) {
        all_digits = false;
      }
    }
    if (forbid_leading_zero_numeric && all_digits && part.size() > 1U && part.front() == '0') {
      return false;
    }
    if (dot == std::string_view::npos) {
      return true;
    }
    pos = dot + 1U;
  }
}

[[nodiscard]] std::optional<std::uint64_t> parse_semver_num(std::string_view part) noexcept {
  if (part.empty() || !is_all_digits(part)) {
    return std::nullopt;
  }
  if (part.size() > 1U && part.front() == '0') {
    return std::nullopt;
  }
  std::uint64_t val = 0;
  const auto [ptr, ec] = std::from_chars(part.data(), part.data() + part.size(), val);
  if (ec != std::errc{} || ptr != part.data() + part.size()) {
    return std::nullopt;
  }
  return val;
}

[[nodiscard]] int hex_digit_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

[[nodiscard]] bool is_blocked_ipv4(std::uint32_t addr) noexcept {
  if ((addr & 0xFF000000U) == 0x00000000U) { // 0.0.0.0/8 unspecified
    return true;
  }
  if ((addr & 0xFF000000U) == 0x0A000000U) { // 10.0.0.0/8 RFC1918
    return true;
  }
  if ((addr & 0xFFC00000U) == 0x64400000U) { // 100.64.0.0/10 CGNAT
    return true;
  }
  if ((addr & 0xFF000000U) == 0x7F000000U) { // 127.0.0.0/8 loopback
    return true;
  }
  if ((addr & 0xFFFF0000U) == 0xA9FE0000U) { // 169.254.0.0/16 link-local
    return true;
  }
  if ((addr & 0xFFF00000U) == 0xAC100000U) { // 172.16.0.0/12 RFC1918
    return true;
  }
  if ((addr & 0xFFFFFF00U) == 0xC0000000U) { // 192.0.0.0/24 reserved
    return true;
  }
  if ((addr & 0xFFFF0000U) == 0xC0A80000U) { // 192.168.0.0/16 RFC1918
    return true;
  }
  if ((addr & 0xFFFE0000U) == 0xC6120000U) { // 198.18.0.0/15 benchmarking
    return true;
  }
  if ((addr & 0xF0000000U) == 0xE0000000U) { // 224.0.0.0/4 multicast
    return true;
  }
  if ((addr & 0xF0000000U) == 0xF0000000U) { // 240.0.0.0/4 reserved & broadcast
    return true;
  }
  return false;
}

struct ParsedUrl {
  bool is_https{false};
  std::string host;
  std::uint16_t port{443};
  std::string path{"/"};
};

[[nodiscard]] Result<ParsedUrl> parse_update_url(std::string_view url) {
  ParsedUrl out{};
  if (url.starts_with("https://")) {
    out.is_https = true;
    out.port = 443;
    url.remove_prefix(8);
  } else if (url.starts_with("http://")) {
    out.is_https = false;
    out.port = 80;
    url.remove_prefix(7);
  } else {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update URL must use https or http"});
  }

  // Strip fragment if any.
  if (const std::size_t hash = url.find('#'); hash != std::string_view::npos) {
    url = url.substr(0, hash);
  }

  const std::size_t slash = url.find('/');
  const std::size_t qmark = url.find('?');
  const std::size_t auth_end = std::min(slash, qmark);
  const std::string_view authority = (auth_end == std::string_view::npos) ? url : url.substr(0, auth_end);
  if (auth_end == std::string_view::npos) {
    out.path = "/";
  } else if (url[auth_end] == '?') {
    out.path = "/" + std::string(url.substr(auth_end));
  } else {
    out.path = std::string(url.substr(auth_end));
  }

  // Reject userinfo (`user:pass@host`) and control characters.
  if (authority.contains('@')) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update URL must not contain userinfo"});
  }
  for (const unsigned char c : out.path) {
    if (c < 0x20U || c == 0x7FU) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update URL contains control characters"});
    }
  }

  std::string_view host_sv;
  std::string_view port_sv;
  if (!authority.empty() && authority.front() == '[') {
    const std::size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unclosed IPv6 literal in update URL"});
    }
    host_sv = authority.substr(1, close - 1);
    const std::string_view rest = authority.substr(close + 1);
    if (!rest.empty()) {
      if (rest.front() != ':') {
        return std::unexpected(Error{
            .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid authority syntax in update URL"});
      }
      port_sv = rest.substr(1);
    }
  } else {
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos && authority.find(':') == colon) {
      host_sv = authority.substr(0, colon);
      port_sv = authority.substr(colon + 1);
    } else {
      host_sv = authority;
    }
  }

  if (host_sv.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update URL has empty host"});
  }
  for (const unsigned char c : host_sv) {
    if (c <= 0x20U || c == 0x7FU) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update URL host contains whitespace"});
    }
  }
  out.host = std::string(host_sv);

  if (!port_sv.empty()) {
    std::uint32_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), parsed);
    if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || parsed == 0 || parsed > 65535U) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid port in update URL"});
    }
    out.port = static_cast<std::uint16_t>(parsed);
  }
  return out;
}

// --- Bounded recursive-descent JSON parser for GitHub releases ---

struct JsonCursor {
  std::string_view input;
  std::size_t pos{0};

  void skip_ws() noexcept {
    while (pos < input.size()) {
      const char c = input[pos];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos;
      } else {
        break;
      }
    }
  }

  [[nodiscard]] bool eof() const noexcept { return pos >= input.size(); }
  [[nodiscard]] char peek() const noexcept { return (pos < input.size()) ? input[pos] : '\0'; }
};

[[nodiscard]] std::optional<std::uint32_t> parse_json_hex4(JsonCursor &cur) noexcept {
  if (cur.pos + 4U > cur.input.size()) {
    return std::nullopt;
  }
  std::uint32_t val = 0;
  for (std::size_t i = 0; i < 4U; ++i) {
    const int d = hex_digit_value(cur.input[cur.pos + i]);
    if (d < 0) {
      return std::nullopt;
    }
    val = (val << 4U) | static_cast<std::uint32_t>(d);
  }
  cur.pos += 4U;
  return val;
}

void append_utf8(std::string &out, std::uint32_t cp) {
  if (cp <= 0x7FU) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFU) {
    out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp <= 0xFFFFU) {
    out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp <= 0x10FFFFU) {
    out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

[[nodiscard]] Result<std::string> parse_json_string(JsonCursor &cur) {
  if (cur.eof() || cur.peek() != '"') {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected JSON string"});
  }
  ++cur.pos;
  std::string out;
  while (!cur.eof()) {
    const auto c = static_cast<unsigned char>(cur.input[cur.pos++]);
    if (c == '"') {
      return out;
    }
    if (c < 0x20U) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unescaped control char in JSON"});
    }
    if (c == '\\') {
      if (cur.eof()) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated JSON escape"});
      }
      const char esc = cur.input[cur.pos++];
      switch (esc) {
      case '"':
      case '\\':
      case '/':
        out.push_back(esc);
        break;
      case 'b':
        out.push_back('\b');
        break;
      case 'f':
        out.push_back('\f');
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
      case 'u': {
        const auto hi = parse_json_hex4(cur);
        if (!hi.has_value()) {
          return std::unexpected(
              Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid JSON unicode escape"});
        }
        std::uint32_t cp = *hi;
        if (cp >= 0xD800U && cp <= 0xDBFFU) {
          if (cur.pos + 2U > cur.input.size() || cur.input[cur.pos] != '\\' || cur.input[cur.pos + 1U] != 'u') {
            return std::unexpected(
                Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "lone JSON high surrogate"});
          }
          cur.pos += 2U;
          const auto lo = parse_json_hex4(cur);
          if (!lo.has_value() || *lo < 0xDC00U || *lo > 0xDFFFU) {
            return std::unexpected(
                Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid JSON low surrogate"});
          }
          cp = 0x10000U + (((cp - 0xD800U) << 10U) | (*lo - 0xDC00U));
        } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
          return std::unexpected(
              Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "lone JSON low surrogate"});
        }
        append_utf8(out, cp);
        break;
      }
      default:
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid JSON escape sequence"});
      }
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return std::unexpected(
      Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unterminated JSON string"});
}

[[nodiscard]] Status skip_json_value(JsonCursor &cur, int depth);

[[nodiscard]] Status skip_json_number(JsonCursor &cur) noexcept {
  if (!cur.eof() && cur.peek() == '-') {
    ++cur.pos;
  }
  if (cur.eof()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid JSON number"});
  }
  if (cur.peek() == '0') {
    ++cur.pos;
  } else if (is_ascii_digit(cur.peek())) {
    while (!cur.eof() && is_ascii_digit(cur.peek())) {
      ++cur.pos;
    }
  } else {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid JSON number"});
  }
  if (!cur.eof() && cur.peek() == '.') {
    ++cur.pos;
    if (cur.eof() || !is_ascii_digit(cur.peek())) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid JSON number fraction"});
    }
    while (!cur.eof() && is_ascii_digit(cur.peek())) {
      ++cur.pos;
    }
  }
  if (!cur.eof() && (cur.peek() == 'e' || cur.peek() == 'E')) {
    ++cur.pos;
    if (!cur.eof() && (cur.peek() == '+' || cur.peek() == '-')) {
      ++cur.pos;
    }
    if (cur.eof() || !is_ascii_digit(cur.peek())) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid JSON number exponent"});
    }
    while (!cur.eof() && is_ascii_digit(cur.peek())) {
      ++cur.pos;
    }
  }
  return {};
}

[[nodiscard]] Status skip_json_object(JsonCursor &cur, int depth) {
  ++cur.pos;
  cur.skip_ws();
  if (!cur.eof() && cur.peek() == '}') {
    ++cur.pos;
    return {};
  }
  for (;;) {
    cur.skip_ws();
    const auto k = parse_json_string(cur);
    if (!k) {
      return std::unexpected(k.error());
    }
    cur.skip_ws();
    if (cur.eof() || cur.peek() != ':') {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ':' in JSON object"});
    }
    ++cur.pos;
    if (const auto st = skip_json_value(cur, depth + 1); !st) {
      return st;
    }
    cur.skip_ws();
    if (cur.eof()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unterminated JSON object"});
    }
    if (cur.peek() == ',') {
      ++cur.pos;
      continue;
    }
    if (cur.peek() == '}') {
      ++cur.pos;
      return {};
    }
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ',' or '}' in JSON object"});
  }
}

[[nodiscard]] Status skip_json_array(JsonCursor &cur, int depth) {
  ++cur.pos;
  cur.skip_ws();
  if (!cur.eof() && cur.peek() == ']') {
    ++cur.pos;
    return {};
  }
  for (;;) {
    if (const auto st = skip_json_value(cur, depth + 1); !st) {
      return st;
    }
    cur.skip_ws();
    if (cur.eof()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unterminated JSON array"});
    }
    if (cur.peek() == ',') {
      ++cur.pos;
      continue;
    }
    if (cur.peek() == ']') {
      ++cur.pos;
      return {};
    }
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ',' or ']' in JSON array"});
  }
}

[[nodiscard]] Status skip_json_value(JsonCursor &cur, int depth) {
  if (depth > kMaxUpdateJsonDepth) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "JSON nesting depth limit exceeded"});
  }
  cur.skip_ws();
  if (cur.eof()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unexpected end of JSON"});
  }
  const char c = cur.peek();
  if (c == '"') {
    const auto s = parse_json_string(cur);
    return s ? Status{} : std::unexpected(s.error());
  }
  if (c == '{') {
    return skip_json_object(cur, depth);
  }
  if (c == '[') {
    return skip_json_array(cur, depth);
  }
  if (cur.input.substr(cur.pos).starts_with("true")) {
    cur.pos += 4U;
    return {};
  }
  if (cur.input.substr(cur.pos).starts_with("false")) {
    cur.pos += 5U;
    return {};
  }
  if (cur.input.substr(cur.pos).starts_with("null")) {
    cur.pos += 4U;
    return {};
  }
  if (c == '-' || is_ascii_digit(c)) {
    return skip_json_number(cur);
  }
  return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid JSON value"});
}

[[nodiscard]] Result<bool> parse_json_bool(JsonCursor &cur) noexcept {
  if (cur.input.substr(cur.pos).starts_with("true")) {
    cur.pos += 4U;
    return true;
  }
  if (cur.input.substr(cur.pos).starts_with("false")) {
    cur.pos += 5U;
    return false;
  }
  return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected JSON boolean"});
}

[[nodiscard]] Result<ReleaseAsset> parse_release_asset(JsonCursor &cur, int depth) {
  if (depth > kMaxUpdateJsonDepth) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "JSON nesting depth limit exceeded"});
  }
  cur.skip_ws();
  if (cur.eof() || cur.peek() != '{') {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected JSON object for release asset"});
  }
  ++cur.pos;
  ReleaseAsset asset{};
  cur.skip_ws();
  if (!cur.eof() && cur.peek() == '}') {
    ++cur.pos;
    return asset;
  }
  for (;;) {
    cur.skip_ws();
    auto key = parse_json_string(cur);
    if (!key) {
      return std::unexpected(key.error());
    }
    cur.skip_ws();
    if (cur.eof() || cur.peek() != ':') {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ':' in release asset"});
    }
    ++cur.pos;
    cur.skip_ws();
    if (*key == "name") {
      auto val = parse_json_string(cur);
      if (!val) {
        return std::unexpected(val.error());
      }
      asset.name = std::move(*val);
    } else if (*key == "browser_download_url") {
      auto val = parse_json_string(cur);
      if (!val) {
        return std::unexpected(val.error());
      }
      asset.download_url = std::move(*val);
    } else {
      if (const auto st = skip_json_value(cur, depth + 1); !st) {
        return std::unexpected(st.error());
      }
    }
    cur.skip_ws();
    if (cur.eof()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unterminated release asset object"});
    }
    if (cur.peek() == ',') {
      ++cur.pos;
      continue;
    }
    if (cur.peek() == '}') {
      ++cur.pos;
      return asset;
    }
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ',' or '}' in release asset"});
  }
}

[[nodiscard]] Result<std::vector<ReleaseAsset>> parse_release_assets_array(JsonCursor &cur, int depth) {
  if (depth > kMaxUpdateJsonDepth) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "JSON nesting depth limit exceeded"});
  }
  cur.skip_ws();
  if (cur.eof() || cur.peek() != '[') {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected JSON array for assets"});
  }
  ++cur.pos;
  std::vector<ReleaseAsset> assets;
  cur.skip_ws();
  if (!cur.eof() && cur.peek() == ']') {
    ++cur.pos;
    return assets;
  }
  for (;;) {
    auto asset = parse_release_asset(cur, depth + 1);
    if (!asset) {
      return std::unexpected(asset.error());
    }
    if (!asset->name.empty() && !asset->download_url.empty()) {
      assets.push_back(std::move(*asset));
    }
    cur.skip_ws();
    if (cur.eof()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unterminated assets array"});
    }
    if (cur.peek() == ',') {
      ++cur.pos;
      continue;
    }
    if (cur.peek() == ']') {
      ++cur.pos;
      return assets;
    }
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ',' or ']' in assets array"});
  }
}

[[nodiscard]] Status parse_release_field(JsonCursor &cur, std::string_view key, int depth, ReleaseInfo &info) {
  if (key == "tag_name") {
    auto val = parse_json_string(cur);
    if (!val) {
      return std::unexpected(val.error());
    }
    info.tag_name = std::move(*val);
    return {};
  }
  if (key == "draft" || key == "prerelease") {
    auto val = parse_json_bool(cur);
    if (!val) {
      return std::unexpected(val.error());
    }
    if (key == "draft") {
      info.draft = *val;
    } else {
      info.prerelease = *val;
    }
    return {};
  }
  if (key == "html_url") {
    auto val = parse_json_string(cur);
    if (!val) {
      return std::unexpected(val.error());
    }
    info.html_url = std::move(*val);
    return {};
  }
  if (key == "published_at") {
    if (cur.input.substr(cur.pos).starts_with("null")) {
      cur.pos += 4U;
      info.published_at.clear();
      return {};
    }
    auto val = parse_json_string(cur);
    if (!val) {
      return std::unexpected(val.error());
    }
    info.published_at = std::move(*val);
    return {};
  }
  if (key == "assets") {
    auto assets = parse_release_assets_array(cur, depth + 1);
    if (!assets) {
      return std::unexpected(assets.error());
    }
    info.assets = std::move(*assets);
    return {};
  }
  return skip_json_value(cur, depth + 1);
}

[[nodiscard]] Result<ReleaseInfo> parse_release_object(JsonCursor &cur, int depth) {
  if (depth > kMaxUpdateJsonDepth) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "JSON nesting depth limit exceeded"});
  }
  cur.skip_ws();
  if (cur.eof() || cur.peek() != '{') {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected JSON object for release"});
  }
  ++cur.pos;
  ReleaseInfo info{};
  cur.skip_ws();
  if (!cur.eof() && cur.peek() == '}') {
    ++cur.pos;
    return info;
  }
  for (;;) {
    cur.skip_ws();
    auto key = parse_json_string(cur);
    if (!key) {
      return std::unexpected(key.error());
    }
    cur.skip_ws();
    if (cur.eof() || cur.peek() != ':') {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ':' in release object"});
    }
    ++cur.pos;
    cur.skip_ws();
    if (const auto st = parse_release_field(cur, *key, depth, info); !st) {
      return std::unexpected(st.error());
    }
    cur.skip_ws();
    if (cur.eof()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unterminated release object"});
    }
    if (cur.peek() == ',') {
      ++cur.pos;
      continue;
    }
    if (cur.peek() == '}') {
      ++cur.pos;
      return info;
    }
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ',' or '}' in release object"});
  }
}

// --- POSIX ustar streaming extractor ---

[[nodiscard]] bool has_unsafe_tar_path(std::string_view p) noexcept {
  if (p.empty()) {
    return false;
  }
  if (p.front() == '/') {
    return true;
  }
  std::size_t pos = 0;
  for (;;) {
    const std::size_t slash = p.find('/', pos);
    const std::string_view seg = (slash == std::string_view::npos) ? p.substr(pos) : p.substr(pos, slash - pos);
    if (seg == "..") {
      return true;
    }
    if (slash == std::string_view::npos) {
      return false;
    }
    pos = slash + 1U;
  }
}

[[nodiscard]] std::string_view extract_tar_field(std::string_view raw) noexcept {
  const std::size_t nul = raw.find('\0');
  return (nul == std::string_view::npos) ? raw : raw.substr(0, nul);
}

[[nodiscard]] bool is_all_zero_block(const std::array<char, kTarBlockSize> &blk) noexcept {
  return std::ranges::all_of(blk, [](char c) noexcept { return c == '\0'; });
}

[[nodiscard]] Result<std::uint64_t> parse_tar_octal(std::string_view raw) noexcept {
  // Reject GNU base-256 encoding.
  if (!raw.empty() && (static_cast<unsigned char>(raw[0]) & 0x80U) != 0U) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unsupported binary tar header field"});
  }
  std::size_t pos = 0;
  while (pos < raw.size() && (raw[pos] == ' ' || raw[pos] == '\0')) {
    if (raw[pos] == '\0') {
      return std::uint64_t{0};
    }
    ++pos;
  }
  std::uint64_t val = 0;
  bool any_digit = false;
  while (pos < raw.size()) {
    const char c = raw[pos];
    if (c == '\0' || c == ' ') {
      break;
    }
    if (c < '0' || c > '7') {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid octal field in tar header"});
    }
    any_digit = true;
    if (val > (std::numeric_limits<std::uint64_t>::max() >> 3U)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "tar octal field overflow"});
    }
    val = (val << 3U) | static_cast<std::uint64_t>(c - '0');
    ++pos;
  }
  if (!any_digit) {
    return std::uint64_t{0};
  }
  return val;
}

[[nodiscard]] Status verify_tar_header_checksum(const std::array<char, kTarBlockSize> &hdr) noexcept {
  const auto expected_res = parse_tar_octal(std::string_view(hdr.data() + 148U, 8U));
  if (!expected_res) {
    return std::unexpected(expected_res.error());
  }
  std::uint64_t unsigned_sum = 0;
  for (std::size_t i = 0; i < kTarBlockSize; ++i) {
    if (i >= 148U && i < 156U) {
      unsigned_sum += static_cast<std::uint64_t>(' ');
    } else {
      unsigned_sum += static_cast<std::uint64_t>(static_cast<unsigned char>(hdr[i]));
    }
  }
  if (unsigned_sum != *expected_res) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "tar header checksum mismatch"});
  }
  return {};
}

class TarBinaryExtractor {
public:
  TarBinaryExtractor(std::string_view expected_member, std::size_t max_decompressed)
      : expected_member_(expected_member), max_decompressed_(max_decompressed) {}

  [[nodiscard]] Status feed(std::string_view chunk) {
    if (chunk.size() > max_decompressed_ || total_decompressed_ > max_decompressed_ - chunk.size()) {
      return std::unexpected(Error{.code = ErrorCode::ResourceExhausted,
                                   .sys_errno = 0,
                                   .message = "decompressed archive exceeds maximum allowed size"});
    }
    total_decompressed_ += chunk.size();

    std::size_t offset = 0;
    while (offset < chunk.size()) {
      if (state_ == State::ReadHeader) {
        const std::size_t need = kTarBlockSize - header_fill_;
        const std::size_t take = std::min(need, chunk.size() - offset);
        std::memcpy(header_.data() + header_fill_, chunk.data() + offset, take);
        header_fill_ += take;
        offset += take;
        if (header_fill_ == kTarBlockSize) {
          header_fill_ = 0;
          if (const auto st = process_header(); !st) {
            return st;
          }
        }
      } else if (state_ == State::ExtractPayload) {
        const std::size_t take = static_cast<std::size_t>(
            std::min<std::uint64_t>(payload_remaining_, static_cast<std::uint64_t>(chunk.size() - offset)));
        extracted_.append(chunk.data() + offset, take);
        payload_remaining_ -= take;
        offset += take;
        if (payload_remaining_ == 0) {
          state_ = (padding_remaining_ > 0) ? State::SkipPadding : State::ReadHeader;
        }
      } else if (state_ == State::SkipPayload) {
        const std::size_t take = static_cast<std::size_t>(
            std::min<std::uint64_t>(payload_remaining_, static_cast<std::uint64_t>(chunk.size() - offset)));
        payload_remaining_ -= take;
        offset += take;
        if (payload_remaining_ == 0) {
          state_ = (padding_remaining_ > 0) ? State::SkipPadding : State::ReadHeader;
        }
      } else if (state_ == State::SkipPadding) {
        const std::size_t take = static_cast<std::size_t>(
            std::min<std::uint64_t>(padding_remaining_, static_cast<std::uint64_t>(chunk.size() - offset)));
        padding_remaining_ -= take;
        offset += take;
        if (padding_remaining_ == 0) {
          state_ = State::ReadHeader;
        }
      } else { // State::Done (consume trailing zero blocks only)
        if (chunk[offset++] != '\0') {
          return std::unexpected(Error{
              .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unexpected data after tar EOF marker"});
        }
      }
    }
    return {};
  }

  [[nodiscard]] Result<std::string> finish() {
    if (header_fill_ != 0 || state_ == State::ExtractPayload || state_ == State::SkipPayload ||
        state_ == State::SkipPadding) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated tar archive"});
    }
    if (zero_blocks_ == 0 && state_ != State::Done) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "tar archive missing EOF zero blocks"});
    }
    if (!found_) {
      return std::unexpected(
          Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "expected nxdrop binary not found in archive"});
    }
    if (extracted_.empty()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "extracted nxdrop binary is empty"});
    }
    return std::move(extracted_);
  }

private:
  enum class State : std::uint8_t { ReadHeader, ExtractPayload, SkipPayload, SkipPadding, Done };

  [[nodiscard]] Status process_header() {
    if (is_all_zero_block(header_)) {
      ++zero_blocks_;
      if (zero_blocks_ >= 2U) {
        state_ = State::Done;
      }
      return {};
    }
    if (zero_blocks_ > 0) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "non-zero block after tar zero EOF block"});
    }
    if (const auto st = verify_tar_header_checksum(header_); !st) {
      return st;
    }

    const std::string_view name = extract_tar_field(std::string_view(header_.data(), 100U));
    const std::string_view prefix = extract_tar_field(std::string_view(header_.data() + 345U, 155U));
    const std::string_view linkname = extract_tar_field(std::string_view(header_.data() + 157U, 100U));
    const char typeflag = header_[156U];

    const auto size_res = parse_tar_octal(std::string_view(header_.data() + 124U, 12U));
    if (!size_res) {
      return std::unexpected(size_res.error());
    }
    const std::uint64_t size = *size_res;
    if (size > max_decompressed_) {
      return std::unexpected(Error{.code = ErrorCode::ResourceExhausted,
                                   .sys_errno = 0,
                                   .message = "tar entry exceeds maximum allowed decompressed size"});
    }

    std::string full_path;
    if (!prefix.empty()) {
      full_path.reserve(prefix.size() + 1U + name.size());
      full_path.append(prefix);
      full_path.push_back('/');
      full_path.append(name);
    } else {
      full_path.assign(name);
    }
    if (full_path.size() > kMaxTarMemberNameBytes) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "tar entry path too long"});
    }

    const bool is_pax = (typeflag == 'x' || typeflag == 'g');
    if (!is_pax && has_unsafe_tar_path(full_path)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "tar archive contains unsafe path"});
    }
    if ((typeflag == '1' || typeflag == '2') && has_unsafe_tar_path(linkname)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "tar archive contains unsafe link"});
    }

    const std::uint64_t rem = size % kTarBlockSize;
    padding_remaining_ = (rem == 0) ? 0 : (kTarBlockSize - rem);
    payload_remaining_ = size;

    if (!is_pax && full_path == expected_member_) {
      if (typeflag != '0' && typeflag != '\0') {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "expected binary entry is not a regular file"});
      }
      if (found_) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "duplicate nxdrop binary in archive"});
      }
      if (size == 0) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "extracted nxdrop binary is empty"});
      }
      found_ = true;
      extracted_.reserve(static_cast<std::size_t>(size));
      state_ = State::ExtractPayload;
      return {};
    }

    if (size > 0) {
      state_ = State::SkipPayload;
    } else {
      state_ = State::ReadHeader;
    }
    return {};
  }

  std::string_view expected_member_;
  std::size_t max_decompressed_{0};
  std::size_t total_decompressed_{0};
  std::array<char, kTarBlockSize> header_{};
  std::size_t header_fill_{0};
  std::uint64_t payload_remaining_{0};
  std::uint64_t padding_remaining_{0};
  unsigned int zero_blocks_{0};
  bool found_{false};
  State state_{State::ReadHeader};
  std::string extracted_;
};

// --- Pinned-IP HTTP/HTTPS client with SSRF protection ---

[[nodiscard]] int remaining_ms(std::chrono::steady_clock::time_point deadline) noexcept {
  const auto now = std::chrono::steady_clock::now();
  if (now >= deadline) {
    return 0;
  }
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
  return static_cast<int>(std::min<std::int64_t>(ms, 60000));
}

[[nodiscard]] Result<UniqueFd> connect_pinned(const ParsedUrl &u, bool allow_any_host_and_private_ip,
                                              std::chrono::steady_clock::time_point deadline) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  addrinfo *raw_ai = nullptr;
  const std::string port_str = std::to_string(u.port);
  if (::getaddrinfo(u.host.c_str(), port_str.c_str(), &hints, &raw_ai) != 0 || raw_ai == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "DNS resolution failed for update host"});
  }
  const std::unique_ptr<addrinfo, AddrInfoDeleter> ai_guard(raw_ai);

  // Validate ALL resolved addresses before opening any connection (anti-rebinding & SSRF guard).
  if (!allow_any_host_and_private_ip) {
    for (const addrinfo *rp = raw_ai; rp != nullptr; rp = rp->ai_next) {
      if (update_detail::is_blocked_ip_for_update(rp->ai_addr)) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "update host resolved to disallowed private or reserved IP"});
      }
    }
  }

  int last_errno = 0;
  for (const addrinfo *rp = raw_ai; rp != nullptr; rp = rp->ai_next) {
    const int rem = remaining_ms(deadline);
    if (rem <= 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = ETIMEDOUT, .message = "timed out connecting to update host"});
    }
    const auto sock_type =
        static_cast<int>(static_cast<unsigned int>(rp->ai_socktype) | static_cast<unsigned int>(SOCK_NONBLOCK) |
                         static_cast<unsigned int>(SOCK_CLOEXEC));
    UniqueFd fd(::socket(rp->ai_family, sock_type, rp->ai_protocol));
    if (fd.fd < 0) {
      last_errno = errno;
      continue;
    }

    int rc = ::connect(fd.fd, rp->ai_addr, rp->ai_addrlen);
    if (rc != 0 && errno == EINPROGRESS) {
      pollfd pfd{};
      pfd.fd = fd.fd;
      pfd.events = POLLOUT;
      int poll_rc = -1;
      do {
        poll_rc = ::poll(&pfd, 1, remaining_ms(deadline));
      } while (poll_rc < 0 && errno == EINTR);
      if (poll_rc <= 0) {
        last_errno = (poll_rc == 0) ? ETIMEDOUT : errno;
        continue;
      }
      int so_err = 0;
      socklen_t so_len = sizeof(so_err);
      if (::getsockopt(fd.fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
        last_errno = (so_err != 0) ? so_err : errno;
        continue;
      }
      rc = 0;
    }
    if (rc != 0) {
      last_errno = errno;
      continue;
    }

    // Restore blocking mode and apply SO_RCVTIMEO / SO_SNDTIMEO.
    const int flags = ::fcntl(fd.fd, F_GETFL, 0);
    if (flags >= 0) {
      const unsigned int cleared = static_cast<unsigned int>(flags) & ~static_cast<unsigned int>(O_NONBLOCK);
      (void)::fcntl(fd.fd, F_SETFL, static_cast<int>(cleared));
    }
    const int tv_ms = std::max(1000, remaining_ms(deadline));
    timeval tv{};
    tv.tv_sec = tv_ms / 1000;
    tv.tv_usec = static_cast<decltype(tv.tv_usec)>(tv_ms % 1000) * 1000;
    (void)::setsockopt(fd.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
  }

  return std::unexpected(
      Error{.code = ErrorCode::IoError, .sys_errno = last_errno, .message = "TCP connect failed for update host"});
}

[[nodiscard]] std::string build_http_get_request(const ParsedUrl &u, std::string_view accept_header,
                                                 std::string_view user_agent) {
  std::string req = "GET " + u.path + " HTTP/1.1\r\nHost: ";
  const bool is_ipv6 = u.host.contains(':');
  if (is_ipv6) {
    req.push_back('[');
  }
  req += u.host;
  if (is_ipv6) {
    req.push_back(']');
  }
  const std::uint16_t default_port = u.is_https ? 443 : 80;
  if (u.port != default_port) {
    req.push_back(':');
    req += std::to_string(u.port);
  }
  req += "\r\nUser-Agent: ";
  req += user_agent;
  req += "\r\nAccept: ";
  req += accept_header;
  req += "\r\nConnection: close\r\n\r\n";
  return req;
}

[[nodiscard]] Status append_response_chunk(std::string &raw_resp, std::string_view chunk, std::size_t max_raw) {
  if (chunk.size() > max_raw || raw_resp.size() > max_raw - chunk.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "update response exceeds size limit"});
  }
  raw_resp.append(chunk);
  return {};
}

[[nodiscard]] Result<std::string> fetch_https_raw(int fd, const ParsedUrl &u, std::string_view http_req,
                                                  std::size_t max_raw, std::chrono::steady_clock::time_point deadline) {
  static std::once_flag sigpipe_once;
  std::call_once(sigpipe_once, [] {
    struct sigaction sa{};
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)::sigaction(SIGPIPE, &sa, nullptr);
  });
  const std::unique_ptr<SSL_CTX, SslCtxDeleter> ctx(SSL_CTX_new(TLS_client_method()));
  if (!ctx) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_CTX_new failed for updater"});
  }
  (void)SSL_CTX_set_default_verify_paths(ctx.get());
  SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);

  const std::unique_ptr<SSL, SslDeleter> ssl(SSL_new(ctx.get()));
  if (!ssl) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_new failed for updater"});
  }
  (void)SSL_set_fd(ssl.get(), fd);
  (void)SSL_set_tlsext_host_name(ssl.get(), u.host.c_str());
  X509_VERIFY_PARAM *vparam = SSL_get0_param(ssl.get());
  if (vparam != nullptr) {
    (void)X509_VERIFY_PARAM_set1_host(vparam, u.host.c_str(), u.host.size());
  }
  if (SSL_connect(ssl.get()) != 1) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "TLS handshake failed for update host"});
  }
  std::size_t sent = 0;
  while (sent < http_req.size()) {
    const int n = SSL_write(ssl.get(), http_req.data() + sent, static_cast<int>(http_req.size() - sent));
    if (n <= 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "SSL_write failed for update request"});
    }
    sent += static_cast<std::size_t>(n);
  }
  std::string raw_resp;
  std::array<char, 16384> buf{};
  for (;;) {
    if (remaining_ms(deadline) <= 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = ETIMEDOUT, .message = "timed out reading update response"});
    }
    const int n = SSL_read(ssl.get(), buf.data(), static_cast<int>(buf.size()));
    if (n > 0) {
      if (const auto st =
              append_response_chunk(raw_resp, std::string_view(buf.data(), static_cast<std::size_t>(n)), max_raw);
          !st) {
        return std::unexpected(st.error());
      }
      continue;
    }
    const int ssl_err = SSL_get_error(ssl.get(), n);
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
      break;
    }
    if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE ||
        (ssl_err == SSL_ERROR_SYSCALL && errno == EINTR)) {
      continue;
    }
    return std::unexpected(Error{.code = ErrorCode::IoError,
                                 .sys_errno = (ssl_err == SSL_ERROR_SYSCALL) ? errno : 0,
                                 .message = "TLS read error fetching update"});
  }
  (void)SSL_shutdown(ssl.get());
  return raw_resp;
}

[[nodiscard]] Result<std::string> fetch_http_raw(int fd, std::string_view http_req, std::size_t max_raw,
                                                 std::chrono::steady_clock::time_point deadline) {
  std::size_t sent = 0;
  while (sent < http_req.size()) {
    const ssize_t n = ::send(fd, http_req.data() + sent, http_req.size() - sent, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "send failed for update request"});
    }
    sent += static_cast<std::size_t>(n);
  }
  std::string raw_resp;
  std::array<char, 16384> buf{};
  for (;;) {
    if (remaining_ms(deadline) <= 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = ETIMEDOUT, .message = "timed out reading update response"});
    }
    const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
    if (n > 0) {
      if (const auto st =
              append_response_chunk(raw_resp, std::string_view(buf.data(), static_cast<std::size_t>(n)), max_raw);
          !st) {
        return std::unexpected(st.error());
      }
      continue;
    }
    if (n == 0) {
      break;
    }
    if (errno == EINTR) {
      continue;
    }
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "recv failed fetching update"});
  }
  return raw_resp;
}

[[nodiscard]] Result<detail::HttpRawResponse>
fetch_single_hop(const ParsedUrl &u, std::size_t max_bytes, std::string_view accept_header, std::string_view user_agent,
                 bool allow_any_host_and_private_ip, std::chrono::steady_clock::time_point deadline) {
  auto fd_res = connect_pinned(u, allow_any_host_and_private_ip, deadline);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }
  const std::string http_req = build_http_get_request(u, accept_header, user_agent);
  const std::size_t max_raw = (max_bytes <= std::numeric_limits<std::size_t>::max() - 65536U)
                                  ? (max_bytes + 65536U)
                                  : std::numeric_limits<std::size_t>::max();
  auto raw_resp = u.is_https ? fetch_https_raw(fd_res->fd, u, http_req, max_raw, deadline)
                             : fetch_http_raw(fd_res->fd, http_req, max_raw, deadline);
  if (!raw_resp) {
    return std::unexpected(raw_resp.error());
  }
  return detail::parse_http1_response(*raw_resp, max_bytes);
}

[[nodiscard]] bool is_redirect_status(int status_code) noexcept {
  return status_code == 301 || status_code == 302 || status_code == 303 || status_code == 307 || status_code == 308;
}

// --- Filesystem & process helpers ---

[[nodiscard]] bool is_dir_writable_and_exec(const std::filesystem::path &dir, std::string &reason_out) {
  std::error_code ec;
  if (!std::filesystem::is_directory(dir, ec) || ec) {
    reason_out = "install directory does not exist or is not a directory";
    return false;
  }
  const std::string dir_str = dir.string();
  if (::access(dir_str.c_str(), W_OK | X_OK) != 0) {
    reason_out = "install directory is not writable by the nxdrop process";
    return false;
  }
  struct statvfs vfs{};
  if (::statvfs(dir_str.c_str(), &vfs) == 0 && (vfs.f_flag & ST_NOEXEC) != 0UL) {
    reason_out = "install directory is mounted with noexec";
    return false;
  }
  return true;
}

[[nodiscard]] bool env_flag_enabled(const char *name) noexcept {
  const char *val = std::getenv(name); // NOLINT(concurrency-mt-unsafe)
  return val != nullptr && std::string_view(val) == "1";
}

void clear_cloexec_flag(int fd) noexcept {
  const int flags = ::fcntl(fd, F_GETFD, 0);
  if (flags >= 0) {
    const auto uflags = static_cast<unsigned int>(flags);
    const auto mask = static_cast<unsigned int>(FD_CLOEXEC);
    if ((uflags & mask) != 0U) {
      (void)::fcntl(fd, F_SETFD, static_cast<int>(uflags & ~mask));
    }
  }
}

std::atomic<std::uint64_t> g_update_tmp_seq{0};

void setup_child_stdio_and_exec(int read_fd, int write_fd, int bin_fd, char *const *argv, char *const *envp,
                                const PreparedPreflightSandbox &prepared) noexcept {
  (void)::close(read_fd);
  const int wflags = ::fcntl(write_fd, F_GETFL, 0);
  if (wflags >= 0) {
    const unsigned int cleared = static_cast<unsigned int>(wflags) & ~static_cast<unsigned int>(O_NONBLOCK);
    (void)::fcntl(write_fd, F_SETFL, static_cast<int>(cleared));
  }
  if (write_fd == STDOUT_FILENO) {
    clear_cloexec_flag(STDOUT_FILENO);
  } else {
    (void)::dup2(write_fd, STDOUT_FILENO);
    (void)::close(write_fd);
  }
  const int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  if (devnull >= 0) {
    if (devnull == STDIN_FILENO) {
      clear_cloexec_flag(STDIN_FILENO);
    } else {
      (void)::dup2(devnull, STDIN_FILENO);
    }
    if (devnull == STDERR_FILENO) {
      clear_cloexec_flag(STDERR_FILENO);
    } else {
      (void)::dup2(devnull, STDERR_FILENO);
    }
    if (devnull != STDIN_FILENO && devnull != STDERR_FILENO) {
      (void)::close(devnull);
    }
  }
  if (!apply_prepared_preflight_sandbox_in_child(prepared)) {
    ::_exit(126);
  }
  clear_cloexec_flag(bin_fd);
  ::fexecve(bin_fd, argv, envp);
  ::_exit(127);
}

void drain_child_stdout(UniqueFd &read_fd, pid_t pid, std::chrono::steady_clock::time_point deadline,
                        update_detail::ExecResult &out) {
  std::array<char, 1024> buf{};
  while (read_fd.fd >= 0) {
    const int rem = remaining_ms(deadline);
    if (rem <= 0) {
      out.timed_out = true;
      (void)::kill(pid, SIGKILL);
      break;
    }
    pollfd pfd{};
    pfd.fd = read_fd.fd;
    pfd.events = POLLIN;
    const int prc = ::poll(&pfd, 1, rem);
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (prc == 0) {
      out.timed_out = true;
      (void)::kill(pid, SIGKILL);
      break;
    }
    const ssize_t n = ::read(read_fd.fd, buf.data(), buf.size());
    if (n > 0) {
      if (out.output.size() < kMaxPreflightOutputBytes) {
        const std::size_t take = std::min(static_cast<std::size_t>(n), kMaxPreflightOutputBytes - out.output.size());
        out.output.append(buf.data(), take);
      }
    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
      read_fd.reset();
    }
  }
  read_fd.reset();
}

void reap_child_process(pid_t pid, std::chrono::steady_clock::time_point deadline, update_detail::ExecResult &out) {
  int wstatus = 0;
  for (;;) {
    const pid_t wrc = ::waitpid(pid, &wstatus, out.timed_out ? 0 : WNOHANG);
    if (wrc == pid) {
      break;
    }
    if (wrc < 0 && errno == EINTR) {
      continue;
    }
    if (wrc < 0) {
      break;
    }
    if (remaining_ms(deadline) <= 0) {
      out.timed_out = true;
      (void)::kill(pid, SIGKILL);
      (void)::waitpid(pid, &wstatus, 0);
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  if (!out.timed_out && WIFEXITED(wstatus)) {
    out.exit_code = WEXITSTATUS(wstatus);
    out.exited_ok = (out.exit_code == 0);
  }
}

} // namespace NXDROP_TU
} // namespace

// --- SemVer ---

std::strong_ordering compare_semver(const SemVer &a, const SemVer &b) noexcept {
  if (a.major != b.major) {
    return a.major <=> b.major;
  }
  if (a.minor != b.minor) {
    return a.minor <=> b.minor;
  }
  if (a.patch != b.patch) {
    return a.patch <=> b.patch;
  }
  const bool a_pre = !a.prerelease.empty();
  const bool b_pre = !b.prerelease.empty();
  if (!a_pre && !b_pre) {
    return std::strong_ordering::equal;
  }
  if (!a_pre) {
    return std::strong_ordering::greater;
  }
  if (!b_pre) {
    return std::strong_ordering::less;
  }
  const std::size_t count = std::min(a.prerelease.size(), b.prerelease.size());
  for (std::size_t i = 0; i < count; ++i) {
    const std::string &pa = a.prerelease[i];
    const std::string &pb = b.prerelease[i];
    if (pa == pb) {
      continue;
    }
    const bool a_num = NXDROP_TU::is_all_digits(pa);
    const bool b_num = NXDROP_TU::is_all_digits(pb);
    if (a_num && b_num) {
      if (pa.size() != pb.size()) {
        return pa.size() <=> pb.size();
      }
      return pa <=> pb;
    }
    if (a_num != b_num) {
      return a_num ? std::strong_ordering::less : std::strong_ordering::greater;
    }
    return pa <=> pb;
  }
  return a.prerelease.size() <=> b.prerelease.size();
}

std::strong_ordering SemVer::operator<=>(const SemVer &other) const noexcept { return compare_semver(*this, other); }

std::optional<SemVer> parse_semver(std::string_view text) {
  if (text.empty()) {
    return std::nullopt;
  }
  if (text.front() == 'v' || text.front() == 'V') {
    text.remove_prefix(1);
  }
  if (text.empty()) {
    return std::nullopt;
  }

  // Strip and validate +build metadata.
  if (const std::size_t plus = text.find('+'); plus != std::string_view::npos) {
    const std::string_view build = text.substr(plus + 1U);
    if (!NXDROP_TU::is_valid_ident_list(build, false)) {
      return std::nullopt;
    }
    text = text.substr(0, plus);
  }

  // Split -prerelease metadata.
  std::string_view pre_sv;
  if (const std::size_t dash = text.find('-'); dash != std::string_view::npos) {
    pre_sv = text.substr(dash + 1U);
    if (!NXDROP_TU::is_valid_ident_list(pre_sv, true)) {
      return std::nullopt;
    }
    text = text.substr(0, dash);
  }

  const std::size_t d1 = text.find('.');
  if (d1 == std::string_view::npos) {
    return std::nullopt;
  }
  const std::size_t d2 = text.find('.', d1 + 1U);
  if (d2 == std::string_view::npos || text.find('.', d2 + 1U) != std::string_view::npos) {
    return std::nullopt;
  }

  const auto major = NXDROP_TU::parse_semver_num(text.substr(0, d1));
  const auto minor = NXDROP_TU::parse_semver_num(text.substr(d1 + 1U, d2 - d1 - 1U));
  const auto patch = NXDROP_TU::parse_semver_num(text.substr(d2 + 1U));
  if (!major || !minor || !patch) {
    return std::nullopt;
  }

  SemVer out{};
  out.major = *major;
  out.minor = *minor;
  out.patch = *patch;
  if (!pre_sv.empty()) {
    std::size_t pos = 0;
    for (;;) {
      const std::size_t dot = pre_sv.find('.', pos);
      const std::string_view part =
          (dot == std::string_view::npos) ? pre_sv.substr(pos) : pre_sv.substr(pos, dot - pos);
      out.prerelease.emplace_back(part);
      if (dot == std::string_view::npos) {
        break;
      }
      pos = dot + 1U;
    }
  }
  return out;
}

std::string format_semver(const SemVer &v) {
  std::string out = std::format("{}.{}.{}", v.major, v.minor, v.patch);
  if (!v.prerelease.empty()) {
    out.push_back('-');
    for (std::size_t i = 0; i < v.prerelease.size(); ++i) {
      if (i > 0) {
        out.push_back('.');
      }
      out += v.prerelease[i];
    }
  }
  return out;
}

std::string format_update_status_json(const UpdateStatusSnapshot &snap) {
  return std::format(
      R"({{"current_version":"{}","target":"{}","channel":"{}","auto_check":{},"allow_self_update":{},"check_interval_secs":{},"install_mode":"{}","apply_supported":{},"apply_disabled_reason":"{}","state":"{}","stage_message":"{}","error":"{}","update_available":{},"latest_version":"{}","latest_tag":"{}","latest_prerelease":{},"latest_html_url":"{}","latest_published_at":"{}","rollback_available":{},"rollback_version":"{}","last_rollback_reason":"{}","last_check_ms":{}}})",
      escape_json_string(snap.current_version), escape_json_string(snap.target), update_channel_name(snap.channel),
      snap.auto_check ? "true" : "false", snap.allow_self_update ? "true" : "false", snap.check_interval_secs,
      install_mode_name(snap.install_mode), snap.apply_supported ? "true" : "false",
      escape_json_string(snap.apply_disabled_reason), update_state_name(snap.state),
      escape_json_string(snap.stage_message), escape_json_string(snap.error), snap.update_available ? "true" : "false",
      escape_json_string(snap.latest_version), escape_json_string(snap.latest_tag),
      snap.latest_prerelease ? "true" : "false", escape_json_string(snap.latest_html_url),
      escape_json_string(snap.latest_published_at), snap.rollback_available ? "true" : "false",
      escape_json_string(snap.rollback_version), escape_json_string(snap.last_rollback_reason), snap.last_check_ms);
}

// --- Pure parsers & validators ---

namespace update_detail {

Result<std::vector<ReleaseInfo>> parse_releases_json(std::string_view json) {
  if (json.size() > kMaxReleasesJsonBytes) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "releases JSON exceeds size limit"});
  }
  NXDROP_TU::JsonCursor cur{.input = json, .pos = 0};
  cur.skip_ws();
  if (cur.eof() || cur.peek() != '[') {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected JSON array of releases"});
  }
  ++cur.pos;
  std::vector<ReleaseInfo> out;
  cur.skip_ws();
  if (!cur.eof() && cur.peek() == ']') {
    ++cur.pos;
    cur.skip_ws();
    if (!cur.eof()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "trailing data after JSON array"});
    }
    return out;
  }
  for (;;) {
    auto rel = NXDROP_TU::parse_release_object(cur, 1);
    if (!rel) {
      return std::unexpected(rel.error());
    }
    if (auto ver = parse_semver(rel->tag_name); ver.has_value()) {
      rel->version = std::move(*ver);
      out.push_back(std::move(*rel));
    }
    cur.skip_ws();
    if (cur.eof()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unterminated releases JSON array"});
    }
    if (cur.peek() == ',') {
      ++cur.pos;
      continue;
    }
    if (cur.peek() == ']') {
      ++cur.pos;
      cur.skip_ws();
      if (!cur.eof()) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "trailing data after JSON array"});
      }
      return out;
    }
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ',' or ']' in releases array"});
  }
}

std::optional<ReleaseInfo> select_best_release(const std::vector<ReleaseInfo> &releases, UpdateChannel channel) {
  std::optional<ReleaseInfo> best;
  for (const ReleaseInfo &rel : releases) {
    if (rel.draft) {
      continue;
    }
    const bool is_pre = rel.prerelease || !rel.version.prerelease.empty();
    if (channel == UpdateChannel::Stable && is_pre) {
      continue;
    }
    if (!best.has_value() || compare_semver(rel.version, best->version) == std::strong_ordering::greater) {
      best = rel;
    }
  }
  return best;
}

const ReleaseAsset *find_release_asset(const ReleaseInfo &release, std::string_view name) noexcept {
  for (const ReleaseAsset &asset : release.assets) {
    if (asset.name == name) {
      return &asset;
    }
  }
  return nullptr;
}

Result<std::string> parse_sha256sums(std::string_view text, std::string_view expected_filename) {
  if (text.size() > kMaxSha256SumsBytes) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "SHA256SUMS.txt exceeds size limit"});
  }
  if (expected_filename.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected filename must not be empty"});
  }

  std::optional<std::string> matched_digest;
  std::size_t pos = 0;
  while (pos < text.size()) {
    const std::size_t nl = text.find('\n', pos);
    std::string_view line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
    pos = (nl == std::string_view::npos) ? text.size() : nl + 1U;
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    if (line.empty()) {
      continue;
    }
    if (line.size() < 66U) {
      continue;
    }
    const std::string_view hex = line.substr(0, 64U);
    std::string lower_hex;
    lower_hex.reserve(64U);
    bool valid_hex = true;
    for (const char c : hex) {
      if (NXDROP_TU::hex_digit_value(c) < 0) {
        valid_hex = false;
        break;
      }
      lower_hex.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (!valid_hex) {
      continue;
    }
    std::size_t fn_pos = 64U;
    if (line[fn_pos] != ' ' && line[fn_pos] != '\t') {
      continue;
    }
    while (fn_pos < line.size() && (line[fn_pos] == ' ' || line[fn_pos] == '\t')) {
      ++fn_pos;
    }
    if (fn_pos < line.size() && line[fn_pos] == '*') {
      ++fn_pos;
    }
    const std::string_view filename = line.substr(fn_pos);
    if (filename == expected_filename) {
      if (matched_digest.has_value() && *matched_digest != lower_hex) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "conflicting duplicate entry in SHA256SUMS.txt"});
      }
      matched_digest = std::move(lower_hex);
    }
  }
  if (!matched_digest.has_value()) {
    return std::unexpected(
        Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "archive digest not found in SHA256SUMS.txt"});
  }
  return std::move(*matched_digest);
}

Result<std::string> compute_sha256_hex(std::string_view data) {
  std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  if (EVP_Digest(data.data(), data.size(), digest.data(), &digest_len, EVP_sha256(), nullptr) != 1 ||
      digest_len != 32U) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "EVP_Digest SHA-256 computation failed"});
  }
  static constexpr std::string_view kHex = "0123456789abcdef";
  std::string out;
  out.reserve(64U);
  for (std::size_t i = 0; i < 32U; ++i) {
    const unsigned int b = digest[i];
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

Result<std::string> extract_binary_from_tar(std::string_view tar_bytes, std::string_view expected_member_path,
                                            std::size_t max_bytes) {
  NXDROP_TU::TarBinaryExtractor extractor(expected_member_path, max_bytes);
  if (const auto st = extractor.feed(tar_bytes); !st) {
    return std::unexpected(st.error());
  }
  return extractor.finish();
}

Result<std::string> extract_binary_from_tar_zst(std::string_view compressed, std::string_view expected_member_path,
                                                std::size_t max_compressed, std::size_t max_decompressed) {
  if (compressed.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "compressed archive is empty"});
  }
  if (compressed.size() > max_compressed) {
    return std::unexpected(Error{
        .code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "compressed archive exceeds size limit"});
  }

  const std::unique_ptr<ZSTD_DStream, NXDROP_TU::ZstdDStreamDeleter> dstream(ZSTD_createDStream());
  if (!dstream) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "ZSTD_createDStream failed"});
  }
  const std::size_t init_ret = ZSTD_initDStream(dstream.get());
  if (ZSTD_isError(init_ret) != 0) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "ZSTD_initDStream failed"});
  }

  NXDROP_TU::TarBinaryExtractor extractor(expected_member_path, max_decompressed);
  std::vector<char> out_buf(std::min<std::size_t>(ZSTD_DStreamOutSize(), 131072U));
  ZSTD_inBuffer in{.src = compressed.data(), .size = compressed.size(), .pos = 0};
  std::size_t last_ret = 1;

  while (in.pos < in.size || last_ret != 0) {
    const std::size_t prev_in_pos = in.pos;
    ZSTD_outBuffer out{.dst = out_buf.data(), .size = out_buf.size(), .pos = 0};
    last_ret = ZSTD_decompressStream(dstream.get(), &out, &in);
    if (ZSTD_isError(last_ret) != 0) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "corrupted zstd release archive"});
    }
    if (out.pos > 0) {
      if (const auto st = extractor.feed(std::string_view(out_buf.data(), out.pos)); !st) {
        return std::unexpected(st.error());
      }
    }
    if (out.pos == 0 && in.pos == prev_in_pos && last_ret > 0) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated zstd release archive"});
    }
  }
  if (last_ret != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "incomplete zstd release archive"});
  }
  return extractor.finish();
}

bool is_allowed_update_host(std::string_view host) noexcept {
  return std::ranges::any_of(NXDROP_TU::kAllowedUpdateHosts, [host](std::string_view allowed) noexcept {
    return NXDROP_TU::iequals_ascii(host, allowed);
  });
}

bool is_blocked_ip_for_update(const sockaddr *sa) noexcept {
  if (sa == nullptr) {
    return true;
  }
  if (sa->sa_family == AF_INET) {
    const auto *sin = reinterpret_cast<const sockaddr_in *>(sa);
    return NXDROP_TU::is_blocked_ipv4(ntohl(sin->sin_addr.s_addr));
  }
  if (sa->sa_family == AF_INET6) {
    const auto *sin6 = reinterpret_cast<const sockaddr_in6 *>(sa);
    const unsigned char *b = sin6->sin6_addr.s6_addr;
    bool all_zero = true;
    for (std::size_t i = 0; i < 16U; ++i) {
      if (b[i] != 0U) {
        all_zero = false;
        break;
      }
    }
    if (all_zero) { // ::
      return true;
    }
    bool first15_zero = true;
    for (std::size_t i = 0; i < 15U; ++i) {
      if (b[i] != 0U) {
        first15_zero = false;
        break;
      }
    }
    if (first15_zero && b[15] == 1U) { // ::1
      return true;
    }
    bool mapped_prefix = true;
    for (std::size_t i = 0; i < 10U; ++i) {
      if (b[i] != 0U) {
        mapped_prefix = false;
        break;
      }
    }
    if (mapped_prefix && b[10] == 0xFFU && b[11] == 0xFFU) { // ::ffff:0:0/96
      const std::uint32_t v4 = (static_cast<std::uint32_t>(b[12]) << 24U) | (static_cast<std::uint32_t>(b[13]) << 16U) |
                               (static_cast<std::uint32_t>(b[14]) << 8U) | static_cast<std::uint32_t>(b[15]);
      return NXDROP_TU::is_blocked_ipv4(v4);
    }
    if ((b[0] & 0xFEU) == 0xFCU) { // fc00::/7 ULA
      return true;
    }
    if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) { // fe80::/10 link-local
      return true;
    }
    if (b[0] == 0xFFU) { // ff00::/8 multicast
      return true;
    }
    return false;
  }
  return true;
}

Status validate_update_url(std::string_view url, bool allow_insecure_http, bool allow_any_host) {
  auto parsed = NXDROP_TU::parse_update_url(url);
  if (!parsed) {
    return std::unexpected(parsed.error());
  }
  if (!parsed->is_https && !allow_insecure_http) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update URL must use HTTPS"});
  }
  if (!allow_any_host) {
    if (!is_allowed_update_host(parsed->host)) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update URL host is not allowlisted"});
    }
    if (parsed->port != 443U) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "update URL port must be 443"});
    }
  }
  return {};
}

namespace {

[[nodiscard]] bool populate_install_paths_impl(std::optional<std::string_view> bin_dir_override,
                                               std::optional<std::string_view> exe_path_override,
                                               UpdateInstallTarget &out, bool &is_managed_dir,
                                               std::filesystem::path &check_dir, std::string &path_error) {
  std::string bin_dir;
  if (bin_dir_override.has_value()) {
    bin_dir = std::string(*bin_dir_override);
  } else {
    const char *env_dir = std::getenv("NXDROP_UPDATE_BIN_DIR"); // NOLINT(concurrency-mt-unsafe)
    if (env_dir != nullptr && *env_dir != '\0') {
      bin_dir = env_dir;
    }
  }

  if (!bin_dir.empty()) {
    is_managed_dir = true;
    if (!is_safe_abs_path(bin_dir)) {
      path_error = "NXDROP_UPDATE_BIN_DIR must be a clean absolute path";
      return false;
    }
    std::error_code ec;
    const std::filesystem::path raw_dir(bin_dir);
    if (!std::filesystem::is_directory(raw_dir, ec) || ec) {
      path_error = "install directory does not exist or is not a directory";
      return false;
    }
    const std::filesystem::path dir = std::filesystem::canonical(raw_dir, ec);
    if (ec) {
      path_error = "failed to resolve canonical install directory";
      return false;
    }
    out.bin_dir = dir.string();
    out.target_path = (dir / "nxdrop").string();
    out.prev_path = (dir / "nxdrop.prev").string();
    out.pending_marker_path = (dir / "pending_update").string();
    out.rollback_reason_path = (dir / "last_rollback_reason").string();
    check_dir = dir;
    return true;
  }

  is_managed_dir = false;
  const std::string exe_path = exe_path_override.has_value() ? std::string(*exe_path_override) : read_self_exe_path();
  if (exe_path.empty() || exe_path.ends_with(" (deleted)")) {
    path_error = "running binary path is unavailable or deleted";
    return false;
  }
  const std::filesystem::path exe(exe_path);
  check_dir = exe.parent_path();
  out.bin_dir = check_dir.string();
  out.target_path = exe_path;
  out.prev_path = exe_path + ".prev";
  out.pending_marker_path = exe_path + ".pending_update";
  out.rollback_reason_path = exe_path + ".last_rollback_reason";
  return true;
}

} // namespace

UpdateInstallTarget resolve_install_target(bool allow_self_update, std::string_view target,
                                           std::optional<bool> disable_env_override,
                                           std::optional<std::string_view> bin_dir_override,
                                           std::optional<std::string_view> exe_path_override) {
  UpdateInstallTarget out{};
  bool is_managed_dir = false;
  std::filesystem::path check_dir;
  std::string path_error;
  // Always resolve marker/install paths first so healthy-startup cleanup and
  // rollback-reason reporting work even when self-update apply is disabled.
  const bool paths_valid =
      populate_install_paths_impl(bin_dir_override, exe_path_override, out, is_managed_dir, check_dir, path_error);

  if (target.empty()) {
    out.mode = InstallMode::CheckOnly;
    out.disabled_reason = "self-updates are not built for this platform";
    return out;
  }

  bool disabled_by_env = false;
  if (disable_env_override.has_value()) {
    disabled_by_env = *disable_env_override;
  } else {
    const char *env_disable = std::getenv("NXDROP_DISABLE_SELF_UPDATE"); // NOLINT(concurrency-mt-unsafe)
    disabled_by_env = (env_disable != nullptr && std::string_view(env_disable) == "1");
  }
  if (disabled_by_env) {
    out.mode = InstallMode::CheckOnly;
    out.disabled_reason = "disabled by NXDROP_DISABLE_SELF_UPDATE=1";
    return out;
  }
  if (!allow_self_update) {
    out.mode = InstallMode::CheckOnly;
    out.disabled_reason = "disabled by updates.allow_self_update = false";
    return out;
  }
  if (!paths_valid) {
    out.mode = InstallMode::CheckOnly;
    out.disabled_reason = std::move(path_error);
    return out;
  }
  if (!NXDROP_TU::is_dir_writable_and_exec(check_dir, out.disabled_reason)) {
    out.mode = InstallMode::CheckOnly;
    return out;
  }
  out.mode = is_managed_dir ? InstallMode::ManagedDir : InstallMode::InPlaceExe;
  return out;
}

bool is_dir_writable_and_exec(std::string_view dir, std::string &reason_out) {
  return NXDROP_TU::is_dir_writable_and_exec(std::filesystem::path(dir), reason_out);
}

bool is_safe_abs_path(std::string_view path) noexcept {
  if (path.empty() || path.front() != '/') {
    return false;
  }
  for (const unsigned char c : path) {
    if (c < 0x20U || c == 0x7FU) {
      return false;
    }
  }
  std::size_t pos = 0;
  for (;;) {
    const std::size_t slash = path.find('/', pos);
    const std::string_view seg = (slash == std::string_view::npos) ? path.substr(pos) : path.substr(pos, slash - pos);
    if (seg == "..") {
      return false;
    }
    if (slash == std::string_view::npos) {
      return true;
    }
    pos = slash + 1U;
  }
}

std::string read_self_exe_path() {
  std::array<char, 4096> buf{};
  const ssize_t n = ::readlink("/proc/self/exe", buf.data(), buf.size() - 1U);
  if (n <= 0) {
    return {};
  }
  buf[static_cast<std::size_t>(n)] = '\0';
  return {buf.data(), static_cast<std::size_t>(n)};
}

void fsync_parent_dir(std::string_view path) noexcept {
  const std::filesystem::path parent = std::filesystem::path(path).parent_path();
  const std::string parent_str = parent.empty() ? std::string(".") : parent.string();
  const NXDROP_TU::UniqueFd dir_fd(::open(parent_str.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (dir_fd.fd >= 0) {
    (void)::fsync(dir_fd.fd);
  }
}

std::string make_unique_tmp_path(const std::string &base, std::string_view tag) {
  const std::uint64_t seq = NXDROP_TU::g_update_tmp_seq.fetch_add(1, std::memory_order_relaxed);
  return std::format("{}.{}.{}.{}", base, tag, ::getpid(), seq);
}

Status copy_file_atomic(const std::string &src_path, const std::string &dst_path, std::uint32_t mode) {
  if (!is_safe_abs_path(src_path) || !is_safe_abs_path(dst_path) || src_path.contains("..") ||
      dst_path.contains("..")) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "binary copy path is invalid"});
  }
  std::error_code ec;
  const std::filesystem::file_status src_st = std::filesystem::symlink_status(src_path, ec);
  if (ec || !std::filesystem::is_regular_file(src_st)) {
    return std::unexpected(Error{.code = ErrorCode::IoError,
                                 .sys_errno = ec ? ec.value() : ELOOP,
                                 .message = "source binary is missing or not a regular file"});
  }
  const std::filesystem::path canon_src = std::filesystem::canonical(src_path, ec);
  if (ec || canon_src.empty() || !is_safe_abs_path(canon_src.string())) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to resolve source binary"});
  }
  const std::string resolved_src = canon_src.string();
  const NXDROP_TU::UniqueFd src(::open(resolved_src.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
  if (src.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open source binary for backup"});
  }
  const std::string tmp_path = make_unique_tmp_path(dst_path, "tmp");
  NXDROP_TU::UniqueFd dst(::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, static_cast<mode_t>(mode)));
  if (dst.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to create temp backup binary"});
  }
  std::array<char, 65536> buf{};
  for (;;) {
    const ssize_t n = ::read(src.fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      dst.reset();
      (void)::unlink(tmp_path.c_str());
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed reading current binary for backup"});
    }
    if (n == 0) {
      break;
    }
    std::size_t off = 0;
    const auto count = static_cast<std::size_t>(n);
    while (off < count) {
      const ssize_t w = ::write(dst.fd, buf.data() + off, count - off);
      if (w < 0) {
        if (errno == EINTR) {
          continue;
        }
        const int err = errno;
        dst.reset();
        (void)::unlink(tmp_path.c_str());
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed writing backup binary"});
      }
      off += static_cast<std::size_t>(w);
    }
  }
  if (::fchmod(dst.fd, static_cast<mode_t>(mode)) != 0 || ::fsync(dst.fd) != 0) {
    const int err = errno;
    dst.reset();
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed syncing backup binary"});
  }
  dst.reset();
  if (::rename(tmp_path.c_str(), dst_path.c_str()) != 0) {
    const int err = errno;
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed renaming backup binary"});
  }
  return {};
}

Result<ExecResult> exec_capture(const std::string &bin_path, const std::vector<std::string> &args, int timeout_ms,
                                std::string_view allowed_ro_config_path) {
  if (!is_safe_abs_path(bin_path) || bin_path.contains("..")) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "preflight binary path is invalid"});
  }
  std::error_code ec;
  const std::filesystem::file_status bin_fs = std::filesystem::symlink_status(bin_path, ec);
  if (ec || !std::filesystem::is_regular_file(bin_fs)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "preflight binary is not a regular file"});
  }
  const std::filesystem::path canon_bin = std::filesystem::canonical(bin_path, ec);
  if (ec || canon_bin.empty() || !is_safe_abs_path(canon_bin.string())) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "failed to resolve preflight binary"});
  }
  const std::string resolved_bin = canon_bin.string();
  NXDROP_TU::UniqueFd bin_fd(::open(resolved_bin.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
  if (bin_fd.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = errno, .message = "failed to open preflight binary"});
  }
  struct stat bin_st{};
  if (::fstat(bin_fd.fd, &bin_st) != 0 || !S_ISREG(bin_st.st_mode)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "preflight binary is not a regular file"});
  }
  if (bin_fd.fd < 3) {
    const int moved = ::fcntl(bin_fd.fd, F_DUPFD_CLOEXEC, 3);
    if (moved < 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to relocate preflight binary fd"});
    }
    bin_fd = NXDROP_TU::UniqueFd(moved);
  }

  auto prepared = prepare_preflight_sandbox(PreflightSandboxInputs{
      .binary_path = resolved_bin,
      .config_path = std::string(allowed_ro_config_path),
      .require_sandbox = NXDROP_TU::env_flag_enabled("NXDROP_REQUIRE_SANDBOX"),
      .allow_core_dumps = NXDROP_TU::env_flag_enabled("NXDROP_ALLOW_CORE_DUMPS"),
      .disable_sandbox = NXDROP_TU::env_flag_enabled("NXDROP_DISABLE_SANDBOX"),
  });
  if (!prepared) {
    return std::unexpected(prepared.error());
  }

  // Minimal allowlisted envp: empty except TZ if set in parent environment.
  std::string tz_entry;
  if (const char *tz = std::getenv("TZ"); tz != nullptr && *tz != '\0') { // NOLINT(concurrency-mt-unsafe)
    tz_entry = "TZ=";
    tz_entry += tz;
  }
  std::array<char *, 2> exec_envp{nullptr, nullptr};
  if (!tz_entry.empty()) {
    exec_envp[0] = tz_entry.data();
  }
  std::array<int, 2> pipe_fds{-1, -1};
  if (::pipe2(pipe_fds.data(), O_CLOEXEC | O_NONBLOCK) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "pipe2 failed for preflight check"});
  }
  NXDROP_TU::UniqueFd read_fd(pipe_fds[0]);
  NXDROP_TU::UniqueFd write_fd(pipe_fds[1]);

  std::string argv0 = "nxdrop";
  std::vector<char *> argv;
  argv.reserve(args.size() + 2U);
  argv.push_back(argv0.data());
  for (const std::string &a : args) {
    argv.push_back(const_cast<char *>(a.c_str()));
  }
  argv.push_back(nullptr);

  const pid_t pid = ::fork();
  if (pid < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "fork failed for preflight check"});
  }
  if (pid == 0) {
    NXDROP_TU::setup_child_stdio_and_exec(read_fd.fd, write_fd.fd, bin_fd.fd, argv.data(), exec_envp.data(), *prepared);
  }

  bin_fd.reset();
  write_fd.reset();
  ExecResult out{};
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  NXDROP_TU::drain_child_stdout(read_fd, pid, deadline, out);
  NXDROP_TU::reap_child_process(pid, deadline, out);
  return out;
}

Status run_preflight(const std::string &binary_path, const std::string &config_path,
                     const std::optional<SemVer> &expected_version, std::optional<SemVer> *out_detected_version) {
  const auto ver_res = exec_capture(binary_path, {"--version"}, NXDROP_TU::kPreflightTimeoutMs);
  if (!ver_res) {
    return std::unexpected(ver_res.error());
  }
  if (ver_res->timed_out) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ETIMEDOUT, .message = "candidate binary --version timed out"});
  }
  if (!ver_res->exited_ok) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "candidate binary --version failed"});
  }
  const std::string_view trimmed = NXDROP_TU::trim_ascii(ver_res->output);
  if (!trimmed.starts_with("nxdrop ")) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "candidate binary returned unexpected version"});
  }
  const std::string_view ver_sv = trimmed.substr(7U);
  const auto parsed = parse_semver(ver_sv);
  if (!parsed.has_value()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "candidate binary version is invalid"});
  }
  if (expected_version.has_value()) {
    if (trimmed != ("nxdrop " + format_semver(*expected_version))) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "candidate binary version does not match release"});
    }
  }
  if (out_detected_version != nullptr) {
    *out_detected_version = *parsed;
  }

  if (!config_path.empty()) {
    const auto cfg_res = exec_capture(binary_path, {"--config", config_path, "--validate-config"},
                                      NXDROP_TU::kPreflightTimeoutMs, config_path);
    if (!cfg_res) {
      return std::unexpected(cfg_res.error());
    }
    if (cfg_res->timed_out) {
      return std::unexpected(Error{
          .code = ErrorCode::IoError, .sys_errno = ETIMEDOUT, .message = "candidate config validation timed out"});
    }
    if (!cfg_res->exited_ok) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "candidate binary rejected current config"});
    }
  }
  return {};
}

std::optional<std::string> read_small_text_file(const std::string &path, std::size_t max_bytes) {
  auto res = read_file_to_string(path, max_bytes);
  if (!res) {
    return std::nullopt;
  }
  return std::string(NXDROP_TU::trim_ascii(*res));
}

} // namespace update_detail

// --- SelfUpdater ---

SelfUpdater::SelfUpdater(UpdatesConfig initial_cfg, std::string config_path, RestartCallback on_request_restart,
                         SelfUpdateTestHooks test_hooks, SupervisorClient *supervisor)
    : cfg_(initial_cfg), config_path_(test_hooks.config_path_override.has_value() ? *test_hooks.config_path_override
                                                                                  : std::move(config_path)),
      current_version_str_(test_hooks.current_version_override.has_value() ? *test_hooks.current_version_override
                                                                           : std::string(kVersion)),
      current_semver_(parse_semver(current_version_str_)),
      target_(test_hooks.target_override.has_value() ? *test_hooks.target_override : std::string(kSelfUpdateTarget)),
      on_request_restart_(std::move(on_request_restart)), test_hooks_(std::move(test_hooks)), supervisor_(supervisor) {
  // Query supervisor boot info outside mu_ unconditionally so rollback metadata,
  // staging_dir_, and update_bin_dir_ are populated even when self-update is disabled.
  if (supervisor_ != nullptr) {
    const auto boot = supervisor_->query_boot_info();
    if (boot) {
      boot_info_loaded_ = true;
      update_bin_dir_ = boot->update_bin_dir;
      staging_dir_ = boot->staging_dir;
      rollback_available_ = boot->rollback_available;
      rollback_version_ = boot->rollback_version;
      last_rollback_reason_ = boot->last_rollback_reason;
      boot_apply_disabled_reason_ = boot->apply_disabled_reason;
    } else {
      boot_info_loaded_ = false;
      boot_info_error_ = std::string(boot.error().message);
    }
  }
  const std::scoped_lock lock(mu_);
  refresh_install_state_locked();
}

SelfUpdater::~SelfUpdater() { stop(); }

void SelfUpdater::apply_config(const UpdatesConfig &cfg) {
  const std::scoped_lock lock(mu_);
  const bool channel_changed = (cfg_.channel != cfg.channel);
  cfg_ = cfg;
  if (channel_changed) {
    ++config_generation_;
    latest_release_.reset();
    update_available_ = false;
  }
  refresh_install_state_locked();
}

void SelfUpdater::refresh_install_state_locked() {
  install_target_ = UpdateInstallTarget{};
  if (supervisor_ != nullptr && boot_info_loaded_) {
    const std::filesystem::path bin_dir(update_bin_dir_);
    install_target_.bin_dir = update_bin_dir_;
    install_target_.target_path = (bin_dir / "nxdrop").string();
    install_target_.prev_path = (bin_dir / "nxdrop.prev").string();
    install_target_.pending_marker_path = (bin_dir / "pending_update").string();
    install_target_.rollback_reason_path = (bin_dir / "last_rollback_reason").string();
  }

  if (target_.empty()) {
    install_target_.mode = InstallMode::CheckOnly;
    install_target_.disabled_reason = "self-updates are not built for this platform";
    return;
  }

  bool disabled_by_env = false;
  if (test_hooks_.disable_env_override.has_value()) {
    disabled_by_env = *test_hooks_.disable_env_override;
  } else {
    const char *env_disable = std::getenv("NXDROP_DISABLE_SELF_UPDATE"); // NOLINT(concurrency-mt-unsafe)
    disabled_by_env = (env_disable != nullptr && std::string_view(env_disable) == "1");
  }
  if (disabled_by_env) {
    install_target_.mode = InstallMode::CheckOnly;
    install_target_.disabled_reason = "disabled by NXDROP_DISABLE_SELF_UPDATE=1";
    return;
  }
  if (!cfg_.allow_self_update) {
    install_target_.mode = InstallMode::CheckOnly;
    install_target_.disabled_reason = "disabled by updates.allow_self_update = false";
    return;
  }
  if (supervisor_ == nullptr) {
    install_target_.mode = InstallMode::CheckOnly;
    install_target_.disabled_reason = "start with --supervise to enable self-updates";
    return;
  }
  if (!boot_info_loaded_) {
    install_target_.mode = InstallMode::CheckOnly;
    install_target_.disabled_reason = boot_info_error_.empty() ? "supervisor boot info unavailable" : boot_info_error_;
    return;
  }
  if (!boot_apply_disabled_reason_.empty()) {
    install_target_.mode = InstallMode::CheckOnly;
    install_target_.disabled_reason = boot_apply_disabled_reason_;
    return;
  }
  install_target_.mode = InstallMode::ManagedDir;
}

void SelfUpdater::mark_startup_healthy() {
  const SupervisorClient *sup = nullptr;
  {
    const std::scoped_lock lock(mu_);
    if (healthy_marked_ || committed_update_ || supervisor_ == nullptr) {
      return;
    }
    healthy_marked_ = true;
    sup = supervisor_;
  }
  [[maybe_unused]] const auto healthy_st = sup->mark_healthy();
}

void SelfUpdater::join_worker_if_finished_locked() {
  if (worker_done_ && worker_thread_.joinable()) {
    worker_thread_.join();
    worker_done_ = false;
  }
}

void SelfUpdater::stop() {
  stop_requested_.store(true, std::memory_order_release);
  std::thread to_join;
  {
    const std::scoped_lock lock(mu_);
    if (worker_thread_.joinable()) {
      to_join = std::move(worker_thread_);
    }
    worker_done_ = false;
  }
  if (to_join.joinable()) {
    to_join.join();
  }
}

void SelfUpdater::set_error_locked(std::string message) {
  state_ = UpdateState::Error;
  stage_message_.clear();
  error_ = std::move(message);
  busy_ = false;
  worker_done_ = true;
}

UpdateStatusSnapshot SelfUpdater::status() const {
  const std::scoped_lock lock(mu_);
  UpdateStatusSnapshot snap{};
  snap.current_version = current_version_str_;
  snap.target = target_;
  snap.channel = cfg_.channel;
  snap.auto_check = cfg_.auto_check;
  snap.allow_self_update = cfg_.allow_self_update;
  snap.check_interval_secs = cfg_.check_interval_secs;
  snap.install_mode = install_target_.mode;
  snap.apply_supported = (install_target_.mode != InstallMode::CheckOnly);
  snap.apply_disabled_reason = install_target_.disabled_reason;
  snap.state = state_;
  snap.stage_message = stage_message_;
  snap.error = error_;
  snap.update_available = update_available_;
  if (latest_release_.has_value()) {
    snap.latest_version = format_semver(latest_release_->version);
    snap.latest_tag = latest_release_->tag_name;
    snap.latest_prerelease = latest_release_->prerelease || !latest_release_->version.prerelease.empty();
    snap.latest_html_url = latest_release_->html_url;
    snap.latest_published_at = latest_release_->published_at;
  }
  snap.rollback_available = rollback_available_;
  snap.rollback_version = rollback_version_;
  snap.last_rollback_reason = last_rollback_reason_;
  snap.last_check_ms = last_check_ms_;
  return snap;
}

std::string SelfUpdater::staging_dir() const {
  const std::scoped_lock lock(mu_);
  return staging_dir_;
}

std::string SelfUpdater::update_bin_dir() const {
  const std::scoped_lock lock(mu_);
  return update_bin_dir_;
}

std::string SelfUpdater::rollback_reason_path() const {
  const std::scoped_lock lock(mu_);
  return install_target_.rollback_reason_path;
}

Result<std::string> SelfUpdater::fetch_url(std::string_view url, std::size_t max_bytes,
                                           std::string_view accept_header) const {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(NXDROP_TU::kHttpTimeoutMs);
  const std::string user_agent = "nxdrop/" + current_version_str_;
  std::string current_url(url);

  for (int hop = 0; hop <= kMaxUpdateRedirects; ++hop) {
    if (is_stop_requested()) {
      return std::unexpected(Error{.code = ErrorCode::Closed, .sys_errno = 0, .message = "update operation cancelled"});
    }
    if (const auto vst = update_detail::validate_update_url(current_url, test_hooks_.allow_insecure_http_for_test,
                                                            test_hooks_.allow_any_host_and_private_ip_for_test);
        !vst) {
      return std::unexpected(vst.error());
    }
    auto parsed = NXDROP_TU::parse_update_url(current_url);
    if (!parsed) {
      return std::unexpected(parsed.error());
    }
    auto resp = NXDROP_TU::fetch_single_hop(*parsed, max_bytes, accept_header, user_agent,
                                            test_hooks_.allow_any_host_and_private_ip_for_test, deadline);
    if (!resp) {
      return std::unexpected(resp.error());
    }
    if (!NXDROP_TU::is_redirect_status(resp->status_code)) {
      if (resp->status_code != 200) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "unexpected HTTP status from update host"});
      }
      return std::move(resp->body);
    }
    if (hop == kMaxUpdateRedirects) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "too many HTTP redirects during update fetch"});
    }
    auto next_url = detail::resolve_redirect_url(current_url, resp->location);
    if (!next_url) {
      return std::unexpected(next_url.error());
    }
    current_url = std::move(*next_url);
  }
  return std::unexpected(
      Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "too many HTTP redirects during update fetch"});
}

Result<UpdateStatusSnapshot> SelfUpdater::check_for_updates() {
  std::string api_url;
  UpdateChannel channel = UpdateChannel::Stable;
  std::string target;
  std::uint64_t check_gen = 0;
  {
    const std::scoped_lock lock(mu_);
    join_worker_if_finished_locked();
    if (busy_ || state_ == UpdateState::Restarting) {
      return std::unexpected(
          Error{.code = ErrorCode::WouldBlock, .sys_errno = 0, .message = "another update operation is in progress"});
    }
    busy_ = true;
    state_ = UpdateState::Checking;
    stage_message_ = "Checking GitHub Releases...";
    error_.clear();
    channel = cfg_.channel;
    check_gen = config_generation_;
    target = target_;
    api_url = test_hooks_.releases_url_override.has_value() ? *test_hooks_.releases_url_override
                                                            : std::string(kDefaultReleasesApiUrl);
  }

  const auto body_res = fetch_url(api_url, kMaxReleasesJsonBytes, "application/vnd.github+json");
  if (!body_res) {
    const std::scoped_lock lock(mu_);
    state_ = UpdateState::Error;
    stage_message_.clear();
    error_ = std::string(body_res.error().message);
    last_check_ms_ = NXDROP_TU::now_epoch_ms();
    busy_ = false;
    return std::unexpected(body_res.error());
  }

  auto releases_res = update_detail::parse_releases_json(*body_res);
  if (!releases_res) {
    const std::scoped_lock lock(mu_);
    state_ = UpdateState::Error;
    stage_message_.clear();
    error_ = std::string(releases_res.error().message);
    last_check_ms_ = NXDROP_TU::now_epoch_ms();
    busy_ = false;
    return std::unexpected(releases_res.error());
  }

  const auto best = update_detail::select_best_release(*releases_res, channel);
  {
    const std::scoped_lock lock(mu_);
    if (config_generation_ == check_gen) {
      last_check_ms_ = NXDROP_TU::now_epoch_ms();
      latest_release_ = best;
      update_available_ = false;
      if (best.has_value() && current_semver_.has_value()) {
        update_available_ = (compare_semver(best->version, *current_semver_) == std::strong_ordering::greater);
      }
    }
    state_ = UpdateState::Idle;
    stage_message_.clear();
    error_.clear();
    busy_ = false;
    refresh_install_state_locked();
  }
  return status();
}

UpdateActionResult SelfUpdater::apply_async() {
  std::string manifest_url;
  std::string sig_url;
  std::string archive_url;
  std::string archive_filename;
  std::string pkg_name;
  SemVer expected_version{};
  SemVer current_version{};
  UpdateChannel channel = UpdateChannel::Stable;
  std::string target;
  std::string staging_dir;
  std::string target_path;

  {
    const std::scoped_lock lock(mu_);
    join_worker_if_finished_locked();
    if (busy_ || state_ == UpdateState::Restarting) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Busy,
          .error = "another update operation is already in progress",
          .snapshot = {},
      };
    }
    refresh_install_state_locked();
    if (install_target_.mode == InstallMode::CheckOnly || supervisor_ == nullptr) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Rejected,
          .error = install_target_.disabled_reason.empty() ? "self-update apply is disabled"
                                                           : install_target_.disabled_reason,
          .snapshot = {},
      };
    }

    std::vector<TrustedReleaseKey> key_backing;
    const std::span<const TrustedReleaseKey> trusted_keys =
        update_detail::resolve_trusted_release_keys(test_hooks_.trusted_keys_override, key_backing);
    if (trusted_keys.empty()) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Rejected,
          .error = std::string(NXDROP_TU::kNoSigningKeysReason),
          .snapshot = {},
      };
    }

    if (!latest_release_.has_value() || !current_semver_.has_value() ||
        compare_semver(latest_release_->version, *current_semver_) != std::strong_ordering::greater) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Rejected,
          .error = "no newer release available to install",
          .snapshot = {},
      };
    }

    pkg_name = std::format("nxdrop-{}-{}", latest_release_->tag_name, target_);
    archive_filename = pkg_name + ".tar.zst";
    const ReleaseAsset *archive_asset = update_detail::find_release_asset(*latest_release_, archive_filename);
    const ReleaseAsset *manifest_asset = update_detail::find_release_asset(*latest_release_, "RELEASE_MANIFEST.txt");
    const ReleaseAsset *sig_asset = update_detail::find_release_asset(*latest_release_, "RELEASE_MANIFEST.txt.sig");
    if (archive_asset == nullptr) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Rejected,
          .error = "release is missing archive for target " + target_,
          .snapshot = {},
      };
    }
    if (manifest_asset == nullptr) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Rejected,
          .error = "release is missing RELEASE_MANIFEST.txt",
          .snapshot = {},
      };
    }
    if (sig_asset == nullptr) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Rejected,
          .error = "release is missing RELEASE_MANIFEST.txt.sig",
          .snapshot = {},
      };
    }

    manifest_url = manifest_asset->download_url;
    sig_url = sig_asset->download_url;
    archive_url = archive_asset->download_url;
    expected_version = latest_release_->version;
    current_version = *current_semver_;
    channel = cfg_.channel;
    target = target_;
    staging_dir = staging_dir_;
    target_path = install_target_.target_path;
    busy_ = true;
    worker_done_ = false;
    state_ = UpdateState::Downloading;
    stage_message_ = "Downloading release manifest and signature...";
    error_.clear();

    worker_thread_ =
        std::thread([this, m_url = std::move(manifest_url), sg_url = std::move(sig_url), a_url = std::move(archive_url),
                     a_file = std::move(archive_filename), p_name = std::move(pkg_name),
                     exp_ver = std::move(expected_version), cur_ver = std::move(current_version), ch = channel,
                     tgt_arch = std::move(target), stg = std::move(staging_dir), tgt = std::move(target_path)] {
          run_apply_worker(m_url, sg_url, a_url, a_file, p_name, exp_ver, cur_ver, ch, tgt_arch, stg, tgt);
        });
  }

  return UpdateActionResult{
      .outcome = UpdateActionResult::Outcome::Accepted,
      .error = {},
      .snapshot = status(),
  };
}

void SelfUpdater::run_apply_worker(const std::string &manifest_url, const std::string &sig_url,
                                   const std::string &archive_url, const std::string &archive_filename,
                                   const std::string &pkg_name, const SemVer &expected_version,
                                   const SemVer &current_version, UpdateChannel channel, const std::string &target,
                                   const std::string &staging_dir, const std::string &target_path) {
  auto manifest_res = fetch_url(manifest_url, kMaxReleaseManifestBytes, "*/*");
  if (!manifest_res) {
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(manifest_res.error().message));
    return;
  }
  auto sig_res = fetch_url(sig_url, kMaxReleaseSigFileBytes, "*/*");
  if (!sig_res) {
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(sig_res.error().message));
    return;
  }

  {
    const std::scoped_lock lock(mu_);
    state_ = UpdateState::Verifying;
    stage_message_ = "Verifying release signature...";
  }

  std::vector<TrustedReleaseKey> key_backing;
  const std::span<const TrustedReleaseKey> trusted_keys =
      update_detail::resolve_trusted_release_keys(test_hooks_.trusted_keys_override, key_backing);
  if (trusted_keys.empty()) {
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(NXDROP_TU::kNoSigningKeysReason));
    return;
  }

  // Verify ML-DSA-87 manifest signature before downloading or decompressing the archive.
  auto manifest = update_detail::verify_release_manifest(*manifest_res, *sig_res, trusted_keys);
  if (!manifest) {
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(manifest.error().message));
    return;
  }
  if (manifest->version != expected_version) {
    const std::scoped_lock lock(mu_);
    set_error_locked("release manifest version does not match selected release");
    return;
  }
  if (compare_semver(manifest->version, current_version) != std::strong_ordering::greater) {
    const std::scoped_lock lock(mu_);
    set_error_locked("release manifest version is not newer than current version");
    return;
  }
  if (channel == UpdateChannel::Stable && manifest->channel != UpdateChannel::Stable) {
    const std::scoped_lock lock(mu_);
    set_error_locked("release manifest channel does not match stable update channel");
    return;
  }
  const ReleaseArtifactEntry *artifact = update_detail::find_manifest_artifact(*manifest, target);
  if (artifact == nullptr) {
    const std::scoped_lock lock(mu_);
    set_error_locked("release manifest is missing artifact for target " + target);
    return;
  }
  if (artifact->archive_name != archive_filename) {
    const std::scoped_lock lock(mu_);
    set_error_locked("release manifest archive filename does not match selected asset");
    return;
  }

  {
    const std::scoped_lock lock(mu_);
    state_ = UpdateState::Downloading;
    stage_message_ = "Downloading release archive...";
  }

  auto archive_res = fetch_url(archive_url, kMaxArchiveCompressedBytes, "application/octet-stream");
  if (!archive_res) {
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(archive_res.error().message));
    return;
  }

  {
    const std::scoped_lock lock(mu_);
    state_ = UpdateState::Verifying;
    stage_message_ = "Verifying SHA-256 checksum and extracting binary...";
  }

  if (archive_res->size() != artifact->archive_size) {
    const std::scoped_lock lock(mu_);
    set_error_locked("downloaded release archive size does not match signed manifest");
    return;
  }
  auto actual_archive_sha = update_detail::compute_sha256_bytes(NXDROP_TU::as_u8_span(*archive_res));
  if (!actual_archive_sha) {
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(actual_archive_sha.error().message));
    return;
  }
  if (!update_detail::sha256_bytes_equal(*actual_archive_sha, artifact->archive_sha256)) {
    const std::scoped_lock lock(mu_);
    set_error_locked("SHA-256 checksum mismatch for downloaded release archive");
    return;
  }

  const std::string member_path = pkg_name + "/nxdrop";
  auto bin_res = update_detail::extract_binary_from_tar_zst(*archive_res, member_path);
  if (!bin_res) {
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(bin_res.error().message));
    return;
  }

  if (bin_res->size() != artifact->binary_size) {
    const std::scoped_lock lock(mu_);
    set_error_locked("extracted binary size does not match signed manifest");
    return;
  }
  auto actual_bin_sha = update_detail::compute_sha256_bytes(NXDROP_TU::as_u8_span(*bin_res));
  if (!actual_bin_sha) {
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(actual_bin_sha.error().message));
    return;
  }
  if (!update_detail::sha256_bytes_equal(*actual_bin_sha, artifact->binary_sha256)) {
    const std::scoped_lock lock(mu_);
    set_error_locked("SHA-256 checksum mismatch for extracted binary");
    return;
  }

  const std::uint64_t seq = NXDROP_TU::g_update_tmp_seq.fetch_add(1, std::memory_order_relaxed);
  const std::string staged_filename = std::format("nxdrop.{}.{}", ::getpid(), seq);
  const std::string staged_path = (std::filesystem::path(staging_dir) / staged_filename).string();
  const std::string staged_manifest_path = staged_path + ".manifest";
  const std::string staged_sig_path = staged_path + ".sig";
  const auto cleanup_staged = [&] {
    (void)::unlink(staged_path.c_str());
    (void)::unlink(staged_manifest_path.c_str());
    (void)::unlink(staged_sig_path.c_str());
  };

  if (const auto wr = write_file_atomic(staged_path, *bin_res, 0600U); !wr) {
    cleanup_staged();
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(wr.error().message));
    return;
  }
  if (const auto wr = write_file_atomic(staged_manifest_path, *manifest_res, 0600U); !wr) {
    cleanup_staged();
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(wr.error().message));
    return;
  }
  if (const auto wr = write_file_atomic(staged_sig_path, *sig_res, 0600U); !wr) {
    cleanup_staged();
    const std::scoped_lock lock(mu_);
    set_error_locked(std::string(wr.error().message));
    return;
  }

  if (is_stop_requested()) {
    cleanup_staged();
    const std::scoped_lock lock(mu_);
    state_ = UpdateState::Idle;
    stage_message_.clear();
    error_.clear();
    busy_ = false;
    worker_done_ = true;
    return;
  }

  {
    const std::scoped_lock lock(mu_);
    state_ = UpdateState::Preflight;
    stage_message_ = "Running pre-flight checks on new binary...";
  }

  std::string apply_err;
  if (const auto apply_st = supervisor_->request_apply(staged_filename, format_semver(expected_version), &apply_err);
      !apply_st) {
    cleanup_staged();
    const std::scoped_lock lock(mu_);
    set_error_locked(apply_err.empty() ? std::string(apply_st.error().message) : std::move(apply_err));
    return;
  }

  RestartCallback restart_cb;
  {
    const std::scoped_lock lock(mu_);
    committed_update_ = true;
    state_ = UpdateState::Restarting;
    stage_message_ = "Restarting into updated binary...";
    error_.clear();
    rollback_available_ = true;
    rollback_version_ = current_version_str_;
    busy_ = false;
    worker_done_ = true;
    restart_cb = on_request_restart_;
  }
  if (restart_cb && !is_stop_requested()) {
    restart_cb(target_path);
  }
}

UpdateActionResult SelfUpdater::rollback_async() {
  std::string target_path;
  {
    const std::scoped_lock lock(mu_);
    join_worker_if_finished_locked();
    if (busy_ || state_ == UpdateState::Restarting) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Busy,
          .error = "another update operation is already in progress",
          .snapshot = {},
      };
    }
    refresh_install_state_locked();
    if (install_target_.mode == InstallMode::CheckOnly || supervisor_ == nullptr) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Rejected,
          .error = install_target_.disabled_reason.empty() ? "self-update rollback is disabled"
                                                           : install_target_.disabled_reason,
          .snapshot = {},
      };
    }
    if (!rollback_available_) {
      return UpdateActionResult{
          .outcome = UpdateActionResult::Outcome::Rejected,
          .error = "no previous binary available for rollback",
          .snapshot = {},
      };
    }
    target_path = install_target_.target_path;
    busy_ = true;
    worker_done_ = false;
    state_ = UpdateState::Preflight;
    stage_message_ = "Validating previous binary for rollback...";
    error_.clear();

    worker_thread_ = std::thread([this, tgt = std::move(target_path)] { run_rollback_worker(tgt); });
  }

  return UpdateActionResult{
      .outcome = UpdateActionResult::Outcome::Accepted,
      .error = {},
      .snapshot = status(),
  };
}

void SelfUpdater::run_rollback_worker(const std::string &target_path) {
  if (is_stop_requested()) {
    const std::scoped_lock lock(mu_);
    state_ = UpdateState::Idle;
    stage_message_.clear();
    error_.clear();
    busy_ = false;
    worker_done_ = true;
    return;
  }

  std::string rb_err;
  if (const auto rb_st = supervisor_->request_rollback(&rb_err); !rb_st) {
    const std::scoped_lock lock(mu_);
    set_error_locked(rb_err.empty() ? std::string(rb_st.error().message) : std::move(rb_err));
    return;
  }

  RestartCallback restart_cb;
  {
    const std::scoped_lock lock(mu_);
    committed_update_ = true;
    state_ = UpdateState::Restarting;
    stage_message_ = "Restarting into previous binary...";
    error_.clear();
    busy_ = false;
    worker_done_ = true;
    restart_cb = on_request_restart_;
  }
  if (restart_cb && !is_stop_requested()) {
    restart_cb(target_path);
  }
}

// --- UpdateCheckScheduler ---

UpdateCheckScheduler::UpdateCheckScheduler(SelfUpdater *updater, const UpdatesConfig &initial_cfg)
    : updater_(updater), auto_check_(initial_cfg.auto_check), interval_secs_(initial_cfg.check_interval_secs) {}

UpdateCheckScheduler::~UpdateCheckScheduler() { stop(); }

void UpdateCheckScheduler::start() {
  const std::scoped_lock lock(mu_);
  if (thread_.joinable()) {
    return;
  }
  stop_ = false;
  thread_ = std::thread([this] { run_loop(); });
}

void UpdateCheckScheduler::apply_config(const UpdatesConfig &cfg) {
  {
    const std::scoped_lock lock(mu_);
    auto_check_ = cfg.auto_check;
    interval_secs_ = cfg.check_interval_secs;
  }
  cv_.notify_all();
}

void UpdateCheckScheduler::stop() {
  {
    const std::scoped_lock lock(mu_);
    stop_ = true;
  }
  cv_.notify_all();
  if (thread_.joinable()) {
    thread_.join();
  }
}

void UpdateCheckScheduler::run_loop() {
  std::unique_lock lock(mu_);
  while (!stop_) {
    if (!auto_check_ || interval_secs_ == 0) {
      cv_.wait(lock, [this] { return stop_ || (auto_check_ && interval_secs_ > 0); });
      continue;
    }
    const std::uint32_t wait_secs = interval_secs_;
    const bool woken = cv_.wait_for(lock, std::chrono::seconds(wait_secs),
                                    [this, wait_secs] { return stop_ || !auto_check_ || interval_secs_ != wait_secs; });
    if (stop_) {
      break;
    }
    if (woken) {
      continue;
    }
    lock.unlock();
    if (updater_ != nullptr) {
      const auto res = updater_->check_for_updates();
      if (!res) {
        std::println(stderr, "nxdrop: scheduled update check failed: {}", res.error().message);
      } else if (res->update_available) {
        std::println("nxdrop: update available ({} -> {})", res->current_version, res->latest_version);
      }
    }
    lock.lock();
  }
}

} // namespace nxdrop
