// SPDX-License-Identifier: BSD-3-Clause

#include <admin/AdminServer.hpp>

#include <admin/PasswordHash.hpp>
#include <admin/WebUi.hpp>
#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <common/Version.hpp>
#include <config/Config.hpp>
#include <deque>
#include <dns/DnsMessage.hpp>
#include <format>
#include <httplib.h>
#include <mutex>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <rules/ClientMatcher.hpp>
#include <rules/ServiceCatalog.hpp>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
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

[[nodiscard]] bool constant_time_equals(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  return a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

[[nodiscard]] std::string_view extract_cookie_value(std::string_view cookie_header, std::string_view name) noexcept {
  std::size_t pos = 0;
  while (pos < cookie_header.size()) {
    const std::size_t semi = cookie_header.find(';', pos);
    const std::string_view pair = trim_ascii((semi == std::string_view::npos) ? cookie_header.substr(pos)
                                                                              : cookie_header.substr(pos, semi - pos));
    if (const std::size_t eq = pair.find('='); eq != std::string_view::npos && trim_ascii(pair.substr(0, eq)) == name) {
      return trim_ascii(pair.substr(eq + 1U));
    }
    if (semi == std::string_view::npos) {
      break;
    }
    pos = semi + 1U;
  }
  return {};
}

[[nodiscard]] std::optional<std::string> generate_session_token() {
  std::array<std::uint8_t, 32> raw{};
  if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
    return std::nullopt;
  }
  static constexpr std::string_view kHex = "0123456789abcdef";
  std::string out;
  out.reserve(raw.size() * 2U);
  for (const std::uint8_t b : raw) {
    out.push_back(kHex[(static_cast<unsigned>(b) >> 4U) & 0x0FU]);
    out.push_back(kHex[static_cast<unsigned>(b) & 0x0FU]);
  }
  OPENSSL_cleanse(raw.data(), raw.size());
  return out;
}

constexpr std::size_t kMaxAdminPayloadBytes = std::size_t{64} * 1024U;

[[nodiscard]] bool icontains_ascii(std::string_view haystack, std::string_view needle) noexcept {
  if (needle.empty()) {
    return true;
  }
  if (needle.size() > haystack.size()) {
    return false;
  }
  for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
    bool match = true;
    for (std::size_t j = 0; j < needle.size(); ++j) {
      if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
          std::tolower(static_cast<unsigned char>(needle[j]))) {
        match = false;
        break;
      }
    }
    if (match) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] std::string normalize_domain_query(std::string_view raw) {
  raw = trim_ascii(raw);
  while (!raw.empty() && raw.back() == '.') {
    raw.remove_suffix(1);
  }
  std::string out;
  out.reserve(raw.size());
  for (const char c : raw) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

[[nodiscard]] std::uint16_t parse_qtype_param(std::string_view raw) noexcept {
  raw = trim_ascii(raw);
  if (raw.empty()) {
    return kDnsTypeA;
  }
  std::uint32_t numeric = 0;
  const auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), numeric);
  if (ec == std::errc{} && ptr == raw.data() + raw.size() && numeric <= 65535U) {
    return static_cast<std::uint16_t>(numeric);
  }
  if (iequals_ascii(raw, "A")) {
    return kDnsTypeA;
  }
  if (iequals_ascii(raw, "AAAA")) {
    return kDnsTypeAaaa;
  }
  if (iequals_ascii(raw, "CNAME")) {
    return kDnsTypeCname;
  }
  if (iequals_ascii(raw, "TXT")) {
    return kDnsTypeTxt;
  }
  if (iequals_ascii(raw, "NS")) {
    return kDnsTypeNs;
  }
  if (iequals_ascii(raw, "PTR")) {
    return kDnsTypePtr;
  }
  if (iequals_ascii(raw, "SOA")) {
    return kDnsTypeSoa;
  }
  if (iequals_ascii(raw, "MX")) {
    return 15;
  }
  if (iequals_ascii(raw, "SRV")) {
    return 33;
  }
  if (iequals_ascii(raw, "SVCB")) {
    return 64;
  }
  if (iequals_ascii(raw, "HTTPS")) {
    return 65;
  }
  if (iequals_ascii(raw, "ANY")) {
    return 255;
  }
  return kDnsTypeA;
}

void skip_json_ws(std::string_view body, std::size_t &pos) noexcept {
  while (pos < body.size() && std::isspace(static_cast<unsigned char>(body[pos])) != 0) {
    ++pos;
  }
}

[[nodiscard]] std::optional<std::uint32_t> parse_hex4(std::string_view body, std::size_t pos) noexcept {
  if (pos + 4 > body.size()) {
    return std::nullopt;
  }
  std::uint32_t val = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    const auto c = static_cast<unsigned char>(body[pos + i]);
    std::uint32_t digit = 0;
    if (c >= '0' && c <= '9') {
      digit = static_cast<std::uint32_t>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      digit = static_cast<std::uint32_t>(10 + (c - 'a'));
    } else if (c >= 'A' && c <= 'F') {
      digit = static_cast<std::uint32_t>(10 + (c - 'A'));
    } else {
      return std::nullopt;
    }
    val = (val << 4U) | digit;
  }
  return val;
}

void append_utf8_codepoint(std::string &out, std::uint32_t cp) {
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

[[nodiscard]] std::optional<std::string> parse_json_string(std::string_view body, std::size_t &pos) {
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
    if (c == '\\') {
      if (pos >= body.size()) {
        return std::nullopt;
      }
      const char esc = body[pos++];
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
        const auto hi = parse_hex4(body, pos);
        if (!hi.has_value()) {
          return std::nullopt;
        }
        pos += 4;
        std::uint32_t cp = *hi;
        if (cp >= 0xD800U && cp <= 0xDBFFU && pos + 6 <= body.size() && body[pos] == '\\' && body[pos + 1] == 'u') {
          if (const auto lo = parse_hex4(body, pos + 2); lo.has_value() && *lo >= 0xDC00U && *lo <= 0xDFFFU) {
            pos += 6;
            cp = 0x10000U + (((cp - 0xD800U) << 10U) | (*lo - 0xDC00U));
          }
        }
        append_utf8_codepoint(out, cp);
        break;
      }
      default:
        return std::nullopt;
      }
      continue;
    }
    out.push_back(c);
  }
  return std::nullopt;
}

[[nodiscard]] bool skip_json_value(std::string_view body, std::size_t &pos, int depth = 0);

[[nodiscard]] bool skip_json_object(std::string_view body, std::size_t &pos, int depth) {
  ++pos;
  skip_json_ws(body, pos);
  if (pos < body.size() && body[pos] == '}') {
    ++pos;
    return true;
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    if (!parse_json_string(body, pos).has_value()) {
      return false;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      return false;
    }
    ++pos;
    if (!skip_json_value(body, pos, depth + 1)) {
      return false;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return false;
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == '}') {
      ++pos;
      return true;
    }
    return false;
  }
  return false;
}

[[nodiscard]] bool skip_json_array(std::string_view body, std::size_t &pos, int depth) {
  ++pos;
  skip_json_ws(body, pos);
  if (pos < body.size() && body[pos] == ']') {
    ++pos;
    return true;
  }
  while (pos < body.size()) {
    if (!skip_json_value(body, pos, depth + 1)) {
      return false;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return false;
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == ']') {
      ++pos;
      return true;
    }
    return false;
  }
  return false;
}

[[nodiscard]] bool skip_json_value(std::string_view body, std::size_t &pos, int depth) {
  if (depth > 32) {
    return false;
  }
  skip_json_ws(body, pos);
  if (pos >= body.size()) {
    return false;
  }
  const char c = body[pos];
  if (c == '"') {
    return parse_json_string(body, pos).has_value();
  }
  if (c == '{') {
    return skip_json_object(body, pos, depth);
  }
  if (c == '[') {
    return skip_json_array(body, pos, depth);
  }
  while (pos < body.size()) {
    const char ch = body[pos];
    if (ch == ',' || ch == '}' || ch == ']' || std::isspace(static_cast<unsigned char>(ch)) != 0) {
      return true;
    }
    ++pos;
  }
  return true;
}

// Extracts a top-level string value for `"key":"value"` from a JSON object body.
[[nodiscard]] std::optional<std::string> extract_json_string_field(std::string_view body, std::string_view key) {
  std::size_t pos = 0;
  skip_json_ws(body, pos);
  if (pos >= body.size() || body[pos] != '{') {
    return std::nullopt;
  }
  ++pos;
  skip_json_ws(body, pos);
  if (pos < body.size() && body[pos] == '}') {
    return std::nullopt;
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    const auto field_key = parse_json_string(body, pos);
    if (!field_key.has_value()) {
      return std::nullopt;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      return std::nullopt;
    }
    ++pos;
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return std::nullopt;
    }
    if (*field_key == key) {
      if (body[pos] != '"') {
        return std::nullopt;
      }
      return parse_json_string(body, pos);
    }
    if (!skip_json_value(body, pos)) {
      return std::nullopt;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return std::nullopt;
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == '}') {
      return std::nullopt;
    }
    return std::nullopt;
  }
  return std::nullopt;
}

// Extracts a top-level raw primitive token (boolean, number, null) for `"key":<val>` from a JSON object body.
[[nodiscard]] std::optional<std::string_view> extract_json_primitive_field(std::string_view body,
                                                                           std::string_view key) {
  std::size_t pos = 0;
  skip_json_ws(body, pos);
  if (pos >= body.size() || body[pos] != '{') {
    return std::nullopt;
  }
  ++pos;
  skip_json_ws(body, pos);
  if (pos < body.size() && body[pos] == '}') {
    return std::nullopt;
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    const auto field_key = parse_json_string(body, pos);
    if (!field_key.has_value()) {
      return std::nullopt;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      return std::nullopt;
    }
    ++pos;
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return std::nullopt;
    }
    if (*field_key == key) {
      if (body[pos] == '"' || body[pos] == '{' || body[pos] == '[') {
        return std::nullopt;
      }
      const std::size_t start = pos;
      while (pos < body.size()) {
        const char ch = body[pos];
        if (ch == ',' || ch == '}' || std::isspace(static_cast<unsigned char>(ch)) != 0) {
          break;
        }
        ++pos;
      }
      return (pos > start) ? std::optional<std::string_view>(body.substr(start, pos - start)) : std::nullopt;
    }
    if (!skip_json_value(body, pos)) {
      return std::nullopt;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return std::nullopt;
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    return std::nullopt;
  }
  return std::nullopt;
}

struct JsonBoolResult {
  bool present{false};
  bool valid{false};
  bool value{false};
};

// Locates the value start offset of a top-level field `"key":<value>` in a JSON object body.
[[nodiscard]] std::optional<std::size_t> locate_json_field_value(std::string_view body, std::string_view key) {
  std::size_t pos = 0;
  skip_json_ws(body, pos);
  if (pos >= body.size() || body[pos] != '{') {
    return std::nullopt;
  }
  ++pos;
  skip_json_ws(body, pos);
  if (pos < body.size() && body[pos] == '}') {
    return std::nullopt;
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    const auto field_key = parse_json_string(body, pos);
    if (!field_key.has_value()) {
      return std::nullopt;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      return std::nullopt;
    }
    ++pos;
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return std::nullopt;
    }
    if (*field_key == key) {
      return pos;
    }
    if (!skip_json_value(body, pos)) {
      return std::nullopt;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return std::nullopt;
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    return std::nullopt;
  }
  return std::nullopt;
}

[[nodiscard]] JsonBoolResult extract_json_bool_field(std::string_view body, std::string_view key) {
  std::size_t pos = 0;
  skip_json_ws(body, pos);
  if (pos >= body.size() || body[pos] != '{') {
    return {.present = false, .valid = false, .value = false};
  }
  ++pos;
  skip_json_ws(body, pos);
  if (pos < body.size() && body[pos] == '}') {
    return {.present = false, .valid = true, .value = false};
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    const auto field_key = parse_json_string(body, pos);
    if (!field_key.has_value()) {
      return {.present = false, .valid = false, .value = false};
    }
    skip_json_ws(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      return {.present = false, .valid = false, .value = false};
    }
    ++pos;
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return {.present = false, .valid = false, .value = false};
    }
    if (*field_key == key) {
      const auto is_delim = [&](std::size_t end) noexcept {
        return end < body.size() &&
               (body[end] == ',' || body[end] == '}' || std::isspace(static_cast<unsigned char>(body[end])) != 0);
      };
      if (body.substr(pos).starts_with("true") && is_delim(pos + 4U)) {
        return {.present = true, .valid = true, .value = true};
      }
      if (body.substr(pos).starts_with("false") && is_delim(pos + 5U)) {
        return {.present = true, .valid = true, .value = false};
      }
      return {.present = true, .valid = false, .value = false};
    }
    if (!skip_json_value(body, pos)) {
      return {.present = false, .valid = false, .value = false};
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return {.present = false, .valid = false, .value = false};
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == '}') {
      return {.present = false, .valid = true, .value = false};
    }
    return {.present = false, .valid = false, .value = false};
  }
  return {.present = false, .valid = false, .value = false};
}

// Extracts a top-level string array for `"key":[...]` from a JSON object body.
// Returns `present=false` when the key is absent, `valid=false` on malformed JSON or non-string elements.
struct JsonStringArrayResult {
  bool present{false};
  bool valid{false};
  std::vector<std::string> values;
};

[[nodiscard]] JsonStringArrayResult parse_json_string_array_value(std::string_view body, std::size_t &pos) {
  if (body[pos] != '[') {
    return {.present = true, .valid = false, .values = {}};
  }
  ++pos;
  skip_json_ws(body, pos);
  std::vector<std::string> out;
  if (pos < body.size() && body[pos] == ']') {
    return {.present = true, .valid = true, .values = std::move(out)};
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    auto item = parse_json_string(body, pos);
    if (!item.has_value()) {
      return {.present = true, .valid = false, .values = {}};
    }
    out.push_back(std::move(*item));
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return {.present = true, .valid = false, .values = {}};
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == ']') {
      return {.present = true, .valid = true, .values = std::move(out)};
    }
    return {.present = true, .valid = false, .values = {}};
  }
  return {.present = true, .valid = false, .values = {}};
}

[[nodiscard]] JsonStringArrayResult extract_json_string_array_field(std::string_view body, std::string_view key) {
  std::size_t pos = 0;
  skip_json_ws(body, pos);
  if (pos >= body.size() || body[pos] != '{') {
    return {.present = false, .valid = false, .values = {}};
  }
  ++pos;
  skip_json_ws(body, pos);
  if (pos < body.size() && body[pos] == '}') {
    return {.present = false, .valid = true, .values = {}};
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    const auto field_key = parse_json_string(body, pos);
    if (!field_key.has_value()) {
      return {.present = false, .valid = false, .values = {}};
    }
    skip_json_ws(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      return {.present = false, .valid = false, .values = {}};
    }
    ++pos;
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return {.present = false, .valid = false, .values = {}};
    }
    if (*field_key == key) {
      return parse_json_string_array_value(body, pos);
    }
    if (!skip_json_value(body, pos)) {
      return {.present = false, .valid = false, .values = {}};
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return {.present = false, .valid = false, .values = {}};
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == '}') {
      return {.present = false, .valid = true, .values = {}};
    }
    return {.present = false, .valid = false, .values = {}};
  }
  return {.present = false, .valid = false, .values = {}};
}

[[nodiscard]] bool parse_json_string_array_field(std::string_view body, std::string_view key,
                                                 std::vector<std::string> &out, bool &found) {
  auto res = extract_json_string_array_field(body, key);
  found = res.present;
  out = std::move(res.values);
  return res.valid;
}

[[nodiscard]] std::string format_string_array_json(std::span<const std::string> items) {
  std::string out = "[";
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out.push_back('"');
    out += escape_json_string(items[i]);
    out.push_back('"');
  }
  out.push_back(']');
  return out;
}

[[nodiscard]] std::string format_json_string_array(std::span<const std::string> items) {
  return format_string_array_json(items);
}

struct JsonSchedulesResult {
  bool present{false};
  bool valid{false};
  std::vector<BlockedServiceScheduleConfig> values;
};

[[nodiscard]] bool parse_schedule_object_field(std::string_view body, std::size_t &pos, std::string_view field_key,
                                               BlockedServiceScheduleConfig &out) {
  if (field_key == "service_id" || field_key == "start" || field_key == "end") {
    auto val = parse_json_string(body, pos);
    if (!val.has_value()) {
      return false;
    }
    if (field_key == "service_id") {
      out.service_id = std::move(*val);
    } else if (field_key == "start") {
      out.start = std::move(*val);
    } else {
      out.end = std::move(*val);
    }
    return true;
  }
  if (field_key == "days" || field_key == "clients" || field_key == "tags") {
    auto arr = parse_json_string_array_value(body, pos);
    if (!arr.valid || pos >= body.size() || body[pos] != ']') {
      return false;
    }
    ++pos;
    if (field_key == "days") {
      out.days = std::move(arr.values);
    } else if (field_key == "clients") {
      out.clients = std::move(arr.values);
    } else {
      out.tags = std::move(arr.values);
    }
    return true;
  }
  return skip_json_value(body, pos);
}

[[nodiscard]] std::optional<BlockedServiceScheduleConfig> parse_single_schedule_object(std::string_view body,
                                                                                       std::size_t &pos) {
  if (pos >= body.size() || body[pos] != '{') {
    return std::nullopt;
  }
  ++pos;
  skip_json_ws(body, pos);
  BlockedServiceScheduleConfig sched;
  if (pos < body.size() && body[pos] == '}') {
    ++pos;
    return sched;
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    const auto field_key = parse_json_string(body, pos);
    if (!field_key.has_value()) {
      return std::nullopt;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      return std::nullopt;
    }
    ++pos;
    skip_json_ws(body, pos);
    if (!parse_schedule_object_field(body, pos, *field_key, sched)) {
      return std::nullopt;
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return std::nullopt;
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == '}') {
      ++pos;
      return sched;
    }
    return std::nullopt;
  }
  return std::nullopt;
}

[[nodiscard]] JsonSchedulesResult parse_json_schedules_array_value(std::string_view body, std::size_t &pos) {
  if (pos >= body.size() || body[pos] != '[') {
    return {.present = true, .valid = false, .values = {}};
  }
  ++pos;
  skip_json_ws(body, pos);
  std::vector<BlockedServiceScheduleConfig> out;
  if (pos < body.size() && body[pos] == ']') {
    ++pos;
    return {.present = true, .valid = true, .values = std::move(out)};
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    auto item = parse_single_schedule_object(body, pos);
    if (!item.has_value()) {
      return {.present = true, .valid = false, .values = {}};
    }
    out.push_back(std::move(*item));
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return {.present = true, .valid = false, .values = {}};
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == ']') {
      ++pos;
      return {.present = true, .valid = true, .values = std::move(out)};
    }
    return {.present = true, .valid = false, .values = {}};
  }
  return {.present = true, .valid = false, .values = {}};
}

[[nodiscard]] JsonSchedulesResult extract_json_schedules_field(std::string_view body, std::string_view key) {
  std::size_t pos = 0;
  skip_json_ws(body, pos);
  if (pos >= body.size() || body[pos] != '{') {
    return {.present = false, .valid = false, .values = {}};
  }
  ++pos;
  skip_json_ws(body, pos);
  if (pos < body.size() && body[pos] == '}') {
    return {.present = false, .valid = true, .values = {}};
  }
  while (pos < body.size()) {
    skip_json_ws(body, pos);
    const auto field_key = parse_json_string(body, pos);
    if (!field_key.has_value()) {
      return {.present = false, .valid = false, .values = {}};
    }
    skip_json_ws(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      return {.present = false, .valid = false, .values = {}};
    }
    ++pos;
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return {.present = false, .valid = false, .values = {}};
    }
    if (*field_key == key) {
      return parse_json_schedules_array_value(body, pos);
    }
    if (!skip_json_value(body, pos)) {
      return {.present = false, .valid = false, .values = {}};
    }
    skip_json_ws(body, pos);
    if (pos >= body.size()) {
      return {.present = false, .valid = false, .values = {}};
    }
    if (body[pos] == ',') {
      ++pos;
      continue;
    }
    if (body[pos] == '}') {
      return {.present = false, .valid = true, .values = {}};
    }
    return {.present = false, .valid = false, .values = {}};
  }
  return {.present = false, .valid = false, .values = {}};
}

[[nodiscard]] std::string format_services_json(const RulesOverview &overview) {
  std::string services_json = "[";
  const auto catalog = blocked_service_catalog();
  for (std::size_t i = 0; i < catalog.size(); ++i) {
    if (i > 0) {
      services_json.push_back(',');
    }
    const BlockedServiceInfo &svc = catalog[i];
    const bool enabled = std::ranges::find(overview.blocked_services, svc.id) != overview.blocked_services.end();
    services_json +=
        std::format(R"({{"id":"{}","name":"{}","category":"{}","enabled":{}}})", escape_json_string(svc.id),
                    escape_json_string(svc.name), escape_json_string(svc.category), enabled ? "true" : "false");
  }
  services_json.push_back(']');

  std::string engines_catalog_json = "[";
  const auto engines = safe_search_engine_catalog();
  for (std::size_t i = 0; i < engines.size(); ++i) {
    if (i > 0) {
      engines_catalog_json.push_back(',');
    }
    const SafeSearchEngineInfo &eng = engines[i];
    const bool active = overview.safe_search_enabled &&
                        (overview.safe_search_engines.empty() ||
                         std::ranges::find(overview.safe_search_engines, eng.id) != overview.safe_search_engines.end());
    engines_catalog_json +=
        std::format(R"({{"id":"{}","name":"{}","target":"{}","enabled":{}}})", escape_json_string(eng.id),
                    escape_json_string(eng.name), escape_json_string(eng.target), active ? "true" : "false");
  }
  engines_catalog_json.push_back(']');

  return std::format(
      R"({{"services":{},"blocked_services":{},"service_schedules":{},"safe_search_enabled":{},"safe_search_engines":{},"safe_search_catalog":{},"generation":{},"rule_count":{}}})",
      services_json, format_string_array_json(overview.blocked_services),
      format_service_schedules_json(overview.service_schedules), overview.safe_search_enabled ? "true" : "false",
      format_string_array_json(overview.safe_search_engines), engines_catalog_json, overview.generation,
      overview.rule_count);
}

[[nodiscard]] std::string format_clients_overview_json(const ClientsOverview &ov) {
  std::string clients_json = "[";
  for (std::size_t i = 0; i < ov.clients.size(); ++i) {
    if (i > 0) {
      clients_json.push_back(',');
    }
    const StaticClientConfig &cl = ov.clients[i];
    clients_json +=
        std::format(R"({{"name":"{}","ips":{},"cidrs":{},"tags":{},"upstreams":{},"filtering_enabled":{}}})",
                    escape_json_string(cl.name), format_json_string_array(cl.ips), format_json_string_array(cl.cidrs),
                    format_json_string_array(cl.tags), format_json_string_array(cl.upstreams),
                    cl.filtering_enabled ? "true" : "false");
  }
  clients_json.push_back(']');

  std::string leases_json = "[";
  for (std::size_t i = 0; i < ov.leases.size(); ++i) {
    if (i > 0) {
      leases_json.push_back(',');
    }
    const DhcpLease &lease = ov.leases[i];
    leases_json += std::format(R"({{"ip":"{}","name":"{}"}})", escape_json_string(lease.ip.to_string()),
                               escape_json_string(lease.name));
  }
  leases_json.push_back(']');

  return std::format(R"({{"clients":{},"leases":{}}})", clients_json, leases_json);
}

[[nodiscard]] std::string format_protection_json(const ProtectionController *protection) {
  if (protection == nullptr) {
    return R"({"enabled":true,"paused_indefinitely":false,"paused_until_ms":0,"remaining_secs":0})";
  }
  const std::int64_t now_ms = ProtectionController::now_epoch_ms();
  const std::int64_t raw_until = protection->paused_until_ms.load(std::memory_order_acquire);
  const bool enabled = (raw_until == 0) || (raw_until > 0 && now_ms >= raw_until);
  const bool paused_indefinitely = (raw_until < 0);
  const std::int64_t paused_until_ms = enabled ? 0 : raw_until;
  const std::uint64_t remaining_secs =
      (raw_until > 0 && now_ms < raw_until) ? static_cast<std::uint64_t>((raw_until - now_ms + 999) / 1000) : 0U;
  return std::format(R"({{"enabled":{},"paused_indefinitely":{},"paused_until_ms":{},"remaining_secs":{}}})",
                     enabled ? "true" : "false", paused_indefinitely ? "true" : "false", paused_until_ms,
                     remaining_secs);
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

struct TimelineBucket {
  std::int64_t ts_ms{0};
  std::uint64_t total{0};
  std::uint64_t blocked{0};
  std::uint64_t cached{0};
};

[[nodiscard]] std::vector<std::pair<std::string, std::uint64_t>>
top_domain_counts(const std::unordered_map<std::string, std::uint64_t> &counts, std::size_t limit) {
  std::vector<std::pair<std::string, std::uint64_t>> out(counts.begin(), counts.end());
  std::ranges::sort(out, [](const auto &a, const auto &b) {
    return (a.second != b.second) ? (a.second > b.second) : (a.first < b.first);
  });
  if (out.size() > limit) {
    out.resize(limit);
  }
  return out;
}

[[nodiscard]] std::vector<TimelineBucket> build_timeline(std::span<const QueryLogEntry> entries, std::int64_t min_ts,
                                                         std::int64_t max_ts) {
  constexpr std::size_t kMaxBuckets = 24;
  const std::int64_t span_ms = std::max<std::int64_t>(0, max_ts - min_ts);
  const std::int64_t bucket_ms =
      (span_ms == 0) ? 1 : std::max<std::int64_t>(1, (span_ms / static_cast<std::int64_t>(kMaxBuckets)) + 1);
  const std::size_t num_buckets =
      (span_ms == 0) ? 1U : std::min<std::size_t>(kMaxBuckets, static_cast<std::size_t>(span_ms / bucket_ms) + 1U);
  std::vector<TimelineBucket> timeline(num_buckets);
  for (std::size_t i = 0; i < num_buckets; ++i) {
    timeline[i].ts_ms = min_ts + (static_cast<std::int64_t>(i) * bucket_ms);
  }
  for (const QueryLogEntry &e : entries) {
    const std::size_t idx =
        std::min<std::size_t>(num_buckets - 1U, static_cast<std::size_t>((e.timestamp_ms - min_ts) / bucket_ms));
    ++timeline[idx].total;
    if (e.action == MatchAction::Block) {
      ++timeline[idx].blocked;
    }
    if (e.cache_status != CacheLookupStatus::Miss) {
      ++timeline[idx].cached;
    }
  }
  return timeline;
}

void append_domain_counts_json(std::string &out, std::span<const std::pair<std::string, std::uint64_t>> items) {
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out += std::format(R"({{"domain":"{}","count":{}}})", escape_json_string(items[i].first), items[i].second);
  }
}

[[nodiscard]] std::string compute_stats_summary_json(std::span<const QueryLogEntry> entries) {
  struct ClientCounts {
    std::uint64_t count{0};
    std::uint64_t blocked{0};
  };

  std::unordered_map<std::string, std::uint64_t> blocked_domains;
  std::unordered_map<std::string, std::uint64_t> queried_domains;
  std::unordered_map<std::string, ClientCounts> clients;
  std::unordered_map<std::uint16_t, std::uint64_t> qtype_counts;

  std::int64_t min_ts = 0;
  std::int64_t max_ts = 0;
  bool has_ts = false;

  for (const QueryLogEntry &e : entries) {
    ++queried_domains[e.qname];
    ClientCounts &cc = clients[e.client_ip];
    ++cc.count;
    if (e.action == MatchAction::Block) {
      ++blocked_domains[e.qname];
      ++cc.blocked;
    }
    ++qtype_counts[e.qtype];
    if (!has_ts) {
      min_ts = e.timestamp_ms;
      max_ts = e.timestamp_ms;
      has_ts = true;
    } else {
      min_ts = std::min(min_ts, e.timestamp_ms);
      max_ts = std::max(max_ts, e.timestamp_ms);
    }
  }

  constexpr std::size_t kTopLimit = 10;
  const auto top_blocked = top_domain_counts(blocked_domains, kTopLimit);
  const auto top_queried = top_domain_counts(queried_domains, kTopLimit);

  std::vector<std::pair<std::string, ClientCounts>> top_clients(clients.begin(), clients.end());
  std::ranges::sort(top_clients, [](const auto &a, const auto &b) {
    return (a.second.count != b.second.count) ? (a.second.count > b.second.count) : (a.first < b.first);
  });
  if (top_clients.size() > kTopLimit) {
    top_clients.resize(kTopLimit);
  }

  std::vector<std::pair<std::uint16_t, std::uint64_t>> qtypes(qtype_counts.begin(), qtype_counts.end());
  std::ranges::sort(qtypes, [](const auto &a, const auto &b) {
    return (a.second != b.second) ? (a.second > b.second) : (a.first < b.first);
  });

  const std::vector<TimelineBucket> timeline =
      has_ts ? build_timeline(entries, min_ts, max_ts) : std::vector<TimelineBucket>{};

  std::string out = std::format(R"({{"window_queries":{},"top_blocked":[)", entries.size());
  append_domain_counts_json(out, top_blocked);
  out += R"(],"top_queried":[)";
  append_domain_counts_json(out, top_queried);
  out += R"(],"top_clients":[)";
  for (std::size_t i = 0; i < top_clients.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out += std::format(R"({{"client_ip":"{}","count":{},"blocked":{}}})", escape_json_string(top_clients[i].first),
                       top_clients[i].second.count, top_clients[i].second.blocked);
  }
  out += R"(],"qtypes":[)";
  for (std::size_t i = 0; i < qtypes.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out += std::format(R"({{"qtype":{},"count":{}}})", qtypes[i].first, qtypes[i].second);
  }
  out += R"(],"timeline":[)";
  for (std::size_t i = 0; i < timeline.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const TimelineBucket &b = timeline[i];
    out += std::format(R"({{"ts_ms":{},"total":{},"blocked":{},"cached":{}}})", b.ts_ms, b.total, b.blocked, b.cached);
  }
  out += "]}";
  return out;
}

[[nodiscard]] std::string format_upstreams_health_json(std::span<const UpstreamHealthSnapshot> health) {
  std::string out = "[";
  for (std::size_t i = 0; i < health.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const UpstreamHealthSnapshot &h = health[i];
    out += std::format(
        R"({{"url":"{}","proto":"{}","ewma_us":{:.1f},"samples":{},"consecutive_failures":{},"healthy":{},"fallback":{}}})",
        escape_json_string(h.url), escape_json_string(h.proto), h.ewma_us, h.samples, h.consecutive_failures,
        h.healthy ? "true" : "false", h.fallback ? "true" : "false");
  }
  out.push_back(']');
  return out;
}

[[nodiscard]] std::string format_rules_overview_json(const RulesOverview &overview) {
  std::string lists_json = "[";
  for (std::size_t i = 0; i < overview.lists.size(); ++i) {
    if (i > 0) {
      lists_json.push_back(',');
    }
    const FilterListConfig &fl = overview.lists[i];
    lists_json +=
        std::format(R"({{"name":"{}","path":"{}","url":"{}","enabled":{},"whitelist":{},"clients":{},"tags":{}}})",
                    escape_json_string(fl.name), escape_json_string(fl.path), escape_json_string(fl.url),
                    fl.enabled ? "true" : "false", fl.whitelist ? "true" : "false",
                    format_json_string_array(fl.clients), format_json_string_array(fl.tags));
  }
  lists_json.push_back(']');

  std::string custom_json = "[";
  for (std::size_t i = 0; i < overview.custom_rules.size(); ++i) {
    if (i > 0) {
      custom_json.push_back(',');
    }
    custom_json.push_back('"');
    custom_json += escape_json_string(overview.custom_rules[i]);
    custom_json.push_back('"');
  }
  custom_json.push_back(']');

  return std::format(
      R"({{"generation":{},"rule_count":{},"lists":{},"custom_rules":{},"update_interval_secs":{},"last_update_check_ms":{},"last_update_changed_ms":{},"next_update_check_ms":{},"last_update_status":"{}"}})",
      overview.generation, overview.rule_count, lists_json, custom_json, overview.update_interval_secs,
      overview.last_update_check_ms, overview.last_update_changed_ms, overview.next_update_check_ms,
      escape_json_string(overview.last_update_status));
}

[[nodiscard]] const TrustedFilterList *find_catalog_entry(std::string_view id) noexcept {
  for (const TrustedFilterList &item : trusted_filter_list_catalog()) {
    if (item.id == id) {
      return &item;
    }
  }
  return nullptr;
}

[[nodiscard]] bool is_catalog_item_installed(const TrustedFilterList &item,
                                             std::span<const FilterListConfig> lists) noexcept {
  return std::ranges::any_of(
      lists, [&](const FilterListConfig &fl) noexcept { return !fl.url.empty() && fl.url == item.url; });
}

} // namespace NXDROP_TU
} // namespace

struct AdminServer::Impl {
  enum class AdminAuthMode : std::uint8_t {
    Open,          // Loopback bind, no credentials configured
    SetupRequired, // Non-loopback bind, no credentials yet, allow_initial_setup && on_set_credentials
    Enforced,      // auth_token and/or (auth_username + auth_password_hash) configured
  };

  struct SessionEntry {
    std::string username;
    std::chrono::steady_clock::time_point expires_at;
    std::uint64_t credential_version{0};
  };

  static constexpr std::size_t kMaxSessions = 64U;
  static constexpr std::size_t kMaxLoginFailures = 10U;
  static constexpr std::chrono::seconds kLoginRateWindow{60};
  static constexpr std::size_t kMaxTrackedRateIps = 1024U;

  AdminServerConfig config;
  bool tls_enabled{false};
  std::unique_ptr<httplib::Server> server;
  mutable std::mutex setup_mu;
  mutable std::mutex auth_mu;
  AdminAuthMode auth_mode{AdminAuthMode::Open};
  std::uint64_t credential_version{0};
  mutable std::mutex session_mu;
  mutable std::unordered_map<std::string, SessionEntry> sessions;
  mutable std::mutex rate_mu;
  mutable std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> login_failures;
  std::thread thread;
  std::atomic<std::uint16_t> bound_port{0};
  std::atomic<bool> running{false};

  explicit Impl(AdminServerConfig cfg)
      : config(std::move(cfg)), tls_enabled(!config.tls_cert.empty() && !config.tls_key.empty()),
        server(tls_enabled ? std::unique_ptr<httplib::Server>(
                                 std::make_unique<httplib::SSLServer>(config.tls_cert.c_str(), config.tls_key.c_str()))
                           : std::make_unique<httplib::Server>()) {
    const bool has_tok = !config.auth_token.empty();
    const bool has_pw = !config.auth_username.empty() && !config.auth_password_hash.empty();
    if (has_tok || has_pw) {
      auth_mode = AdminAuthMode::Enforced;
    } else if (!NXDROP_TU::is_loopback_host(config.listen_host) && config.allow_initial_setup &&
               config.on_set_credentials) {
      auth_mode = AdminAuthMode::SetupRequired;
    } else {
      auth_mode = AdminAuthMode::Open;
    }
    server->set_payload_max_length(NXDROP_TU::kMaxAdminPayloadBytes);
    register_routes();
  }

  ~Impl() { stop(); }

  [[nodiscard]] bool has_token_auth() const noexcept { return !config.auth_token.empty(); }

  [[nodiscard]] bool has_password_auth_locked() const noexcept {
    return !config.auth_username.empty() && !config.auth_password_hash.empty();
  }

  [[nodiscard]] bool has_password_auth() const {
    const std::scoped_lock lock(auth_mu);
    return has_password_auth_locked();
  }

  [[nodiscard]] bool check_bearer_token(const httplib::Request &req) const {
    if (!has_token_auth()) {
      return false;
    }
    const std::string expected = std::format("Bearer {}", config.auth_token);
    const std::string provided = req.get_header_value("Authorization");
    return NXDROP_TU::constant_time_equals(provided, expected);
  }

  [[nodiscard]] std::optional<std::string> validate_session_cookie(const httplib::Request &req) const {
    const std::string cookie_hdr = req.get_header_value("Cookie");
    const std::string_view token = NXDROP_TU::extract_cookie_value(cookie_hdr, "nxdrop_session");
    if (token.empty()) {
      return std::nullopt;
    }
    const auto now = std::chrono::steady_clock::now();
    const std::scoped_lock lock(auth_mu, session_mu);
    if (!has_password_auth_locked()) {
      return std::nullopt;
    }
    const auto it = sessions.find(std::string(token));
    if (it == sessions.end()) {
      return std::nullopt;
    }
    if (now >= it->second.expires_at || it->second.credential_version != credential_version) {
      sessions.erase(it);
      return std::nullopt;
    }
    return it->second.username;
  }

  void insert_session_locked(const std::string &token, std::string_view username, std::uint64_t cred_ver) const {
    const auto now = std::chrono::steady_clock::now();
    const std::uint32_t ttl = (config.session_ttl_secs > 0U) ? config.session_ttl_secs : 86400U;
    const auto expires_at = now + std::chrono::seconds(ttl);

    std::erase_if(sessions, [&](const auto &kv) {
      return now >= kv.second.expires_at || kv.second.credential_version != cred_ver;
    });
    while (sessions.size() >= kMaxSessions) {
      auto oldest = sessions.begin();
      for (auto it = sessions.begin(); it != sessions.end(); ++it) {
        if (it->second.expires_at < oldest->second.expires_at) {
          oldest = it;
        }
      }
      sessions.erase(oldest);
    }
    sessions.emplace(
        token,
        SessionEntry{.username = std::string(username), .expires_at = expires_at, .credential_version = cred_ver});
  }

  [[nodiscard]] bool try_insert_session_for_version(const std::string &token, std::string_view username,
                                                    std::uint64_t expected_version) const {
    const std::scoped_lock lock(auth_mu, session_mu);
    if (!has_password_auth_locked() || credential_version != expected_version) {
      return false;
    }
    insert_session_locked(token, username, expected_version);
    return true;
  }

  void remove_session_cookie(const httplib::Request &req) const {
    const std::string cookie_hdr = req.get_header_value("Cookie");
    const std::string_view token = NXDROP_TU::extract_cookie_value(cookie_hdr, "nxdrop_session");
    if (token.empty()) {
      return;
    }
    const std::scoped_lock lock(session_mu);
    sessions.erase(std::string(token));
  }

  [[nodiscard]] bool is_rate_limited(const std::string &remote_addr) const {
    const auto now = std::chrono::steady_clock::now();
    const std::scoped_lock lock(rate_mu);
    const auto it = login_failures.find(remote_addr);
    if (it == login_failures.end()) {
      return false;
    }
    auto &dq = it->second;
    while (!dq.empty() && (now - dq.front()) >= kLoginRateWindow) {
      dq.pop_front();
    }
    if (dq.empty()) {
      login_failures.erase(it);
      return false;
    }
    return dq.size() >= kMaxLoginFailures;
  }

  void record_login_failure(const std::string &remote_addr) const {
    const auto now = std::chrono::steady_clock::now();
    const std::scoped_lock lock(rate_mu);
    if (login_failures.size() >= kMaxTrackedRateIps && !login_failures.contains(remote_addr)) {
      std::erase_if(login_failures, [&](auto &kv) {
        auto &dq = kv.second;
        while (!dq.empty() && (now - dq.front()) >= kLoginRateWindow) {
          dq.pop_front();
        }
        return dq.empty();
      });
    }
    auto &dq = login_failures[remote_addr];
    while (!dq.empty() && (now - dq.front()) >= kLoginRateWindow) {
      dq.pop_front();
    }
    dq.push_back(now);
  }

  void clear_login_failures(const std::string &remote_addr) const {
    const std::scoped_lock lock(rate_mu);
    login_failures.erase(remote_addr);
  }

  [[nodiscard]] std::string build_session_cookie_header(std::string_view token, std::uint32_t max_age) const {
    return std::format("nxdrop_session={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}", token, max_age,
                       tls_enabled ? "; Secure" : "");
  }

  [[nodiscard]] bool check_auth(const httplib::Request &req, httplib::Response &res) const {
    AdminAuthMode mode{};
    {
      const std::scoped_lock lock(auth_mu);
      mode = auth_mode;
    }
    if (mode == AdminAuthMode::Open) {
      return true;
    }
    if (mode == AdminAuthMode::SetupRequired) {
      res.status = 403;
      res.set_content(R"({"error":"initial admin setup required","setup_required":true})", "application/json");
      return false;
    }
    if (check_bearer_token(req)) {
      return true;
    }
    if (validate_session_cookie(req).has_value()) {
      return true;
    }
    res.status = 401;
    res.set_content(R"({"error":"unauthorized"})", "application/json");
    return false;
  }

  void handle_auth_status(const httplib::Request &req, httplib::Response &res) const {
    AdminAuthMode mode{};
    bool password_auth = false;
    {
      const std::scoped_lock lock(auth_mu);
      mode = auth_mode;
      password_auth = has_password_auth_locked();
    }
    if (mode == AdminAuthMode::SetupRequired) {
      res.status = 200;
      res.set_content(
          R"({"auth_required":true,"setup_required":true,"password_auth":false,"token_auth":false,"authenticated":false,"username":""})",
          "application/json");
      return;
    }
    const bool token_auth = has_token_auth();
    const bool auth_required = password_auth || token_auth;
    bool authenticated = !auth_required;
    std::string username;

    if (auth_required) {
      if (const auto session_user = validate_session_cookie(req); session_user.has_value()) {
        authenticated = true;
        username = *session_user;
      } else if (check_bearer_token(req)) {
        authenticated = true;
      }
    }

    res.status = 200;
    res.set_content(
        std::format(
            R"({{"auth_required":{},"setup_required":false,"password_auth":{},"token_auth":{},"authenticated":{},"username":"{}"}})",
            auth_required ? "true" : "false", password_auth ? "true" : "false", token_auth ? "true" : "false",
            authenticated ? "true" : "false", escape_json_string(username)),
        "application/json");
  }

  void handle_auth_setup(const httplib::Request &req, httplib::Response &res) {
    if (!check_json_content_type(req, res)) {
      return;
    }
    const std::scoped_lock setup_lock(setup_mu);
    {
      const std::scoped_lock auth_lock(auth_mu);
      if (auth_mode != AdminAuthMode::SetupRequired) {
        res.status = 409;
        res.set_content(R"({"error":"initial setup already completed"})", "application/json");
        return;
      }
    }

    const auto username_opt = NXDROP_TU::extract_json_string_field(req.body, "username");
    const auto password_opt = NXDROP_TU::extract_json_string_field(req.body, "password");
    if (!username_opt.has_value() || !password_opt.has_value()) {
      res.status = 400;
      res.set_content(R"({"error":"username and password are required"})", "application/json");
      return;
    }
    const auto trimmed_user = validate_admin_credentials(*username_opt, *password_opt);
    if (!trimmed_user) {
      res.status = 400;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(trimmed_user.error().message)),
                      "application/json");
      return;
    }

    const auto token = NXDROP_TU::generate_session_token();
    if (!token.has_value()) {
      res.status = 500;
      res.set_content(R"({"error":"failed to create session"})", "application/json");
      return;
    }

    const auto hash = hash_password_argon2id(*password_opt);
    if (!hash) {
      res.status = 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(hash.error().message)), "application/json");
      return;
    }

    if (const auto st = config.on_set_credentials(*trimmed_user, *hash); !st) {
      res.status = 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(st.error().message)), "application/json");
      return;
    }

    {
      const std::scoped_lock lock(auth_mu, session_mu);
      config.auth_username = *trimmed_user;
      config.auth_password_hash = *hash;
      auth_mode = AdminAuthMode::Enforced;
      ++credential_version;
      sessions.clear();
      insert_session_locked(*token, *trimmed_user, credential_version);
    }

    const std::uint32_t ttl = (config.session_ttl_secs > 0U) ? config.session_ttl_secs : 86400U;
    res.set_header("Set-Cookie", build_session_cookie_header(*token, ttl));
    res.status = 200;
    res.set_content(std::format(R"({{"ok":true,"username":"{}"}})", escape_json_string(*trimmed_user)),
                    "application/json");
  }

  void handle_auth_password(const httplib::Request &req, httplib::Response &res) {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    const std::scoped_lock setup_lock(setup_mu);
    std::string current_hash;
    {
      const std::scoped_lock auth_lock(auth_mu);
      if (has_password_auth_locked()) {
        current_hash = config.auth_password_hash;
      }
    }

    const bool via_bearer = check_bearer_token(req);
    if (!current_hash.empty() && !via_bearer) {
      if (is_rate_limited(req.remote_addr)) {
        res.status = 429;
        res.set_content(R"({"error":"too many failed login attempts, please try again later"})", "application/json");
        return;
      }
      const auto current_password_opt = NXDROP_TU::extract_json_string_field(req.body, "current_password");
      if (!current_password_opt.has_value() || !verify_password_argon2id(*current_password_opt, current_hash)) {
        record_login_failure(req.remote_addr);
        res.status = 401;
        res.set_content(R"({"error":"current password is incorrect"})", "application/json");
        return;
      }
    }

    const auto username_opt = NXDROP_TU::extract_json_string_field(req.body, "username");
    const auto password_opt = NXDROP_TU::extract_json_string_field(req.body, "password");
    if (!username_opt.has_value() || !password_opt.has_value()) {
      res.status = 400;
      res.set_content(R"({"error":"username and password are required"})", "application/json");
      return;
    }
    const auto trimmed_user = validate_admin_credentials(*username_opt, *password_opt);
    if (!trimmed_user) {
      res.status = 400;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(trimmed_user.error().message)),
                      "application/json");
      return;
    }
    if (!config.on_set_credentials) {
      res.status = 501;
      res.set_content(R"({"error":"password update handler not configured"})", "application/json");
      return;
    }

    const auto token = NXDROP_TU::generate_session_token();
    if (!token.has_value()) {
      res.status = 500;
      res.set_content(R"({"error":"failed to create session"})", "application/json");
      return;
    }

    const auto hash = hash_password_argon2id(*password_opt);
    if (!hash) {
      res.status = 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(hash.error().message)), "application/json");
      return;
    }
    if (const auto st = config.on_set_credentials(*trimmed_user, *hash); !st) {
      res.status = 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(st.error().message)), "application/json");
      return;
    }

    {
      const std::scoped_lock lock(auth_mu, session_mu);
      config.auth_username = *trimmed_user;
      config.auth_password_hash = *hash;
      auth_mode = AdminAuthMode::Enforced;
      ++credential_version;
      sessions.clear();
      insert_session_locked(*token, *trimmed_user, credential_version);
    }
    clear_login_failures(req.remote_addr);

    const std::uint32_t ttl = (config.session_ttl_secs > 0U) ? config.session_ttl_secs : 86400U;
    res.set_header("Set-Cookie", build_session_cookie_header(*token, ttl));
    res.status = 200;
    res.set_content(std::format(R"({{"ok":true,"username":"{}"}})", escape_json_string(*trimmed_user)),
                    "application/json");
  }

  void handle_auth_login(const httplib::Request &req, httplib::Response &res) const {
    if (!check_json_content_type(req, res)) {
      return;
    }
    std::string expected_user;
    std::string expected_hash;
    std::uint64_t expected_version = 0;
    {
      const std::scoped_lock lock(auth_mu);
      if (has_password_auth_locked()) {
        expected_user = config.auth_username;
        expected_hash = config.auth_password_hash;
        expected_version = credential_version;
      }
    }
    if (expected_hash.empty()) {
      res.status = 400;
      res.set_content(R"({"error":"password authentication is not configured"})", "application/json");
      return;
    }
    if (is_rate_limited(req.remote_addr)) {
      res.status = 429;
      res.set_content(R"({"error":"too many failed login attempts, please try again later"})", "application/json");
      return;
    }

    const auto username_opt = NXDROP_TU::extract_json_string_field(req.body, "username");
    const auto password_opt = NXDROP_TU::extract_json_string_field(req.body, "password");
    if (!username_opt.has_value() || !password_opt.has_value() || username_opt->empty() || password_opt->empty()) {
      record_login_failure(req.remote_addr);
      res.status = 400;
      res.set_content(R"({"error":"username and password are required"})", "application/json");
      return;
    }

    const bool user_ok = NXDROP_TU::constant_time_equals(*username_opt, expected_user);
    const bool pass_ok = verify_password_argon2id(*password_opt, expected_hash);
    if (!user_ok || !pass_ok) {
      record_login_failure(req.remote_addr);
      res.status = 401;
      res.set_content(R"({"error":"invalid username or password"})", "application/json");
      return;
    }

    const auto token = NXDROP_TU::generate_session_token();
    if (!token.has_value()) {
      res.status = 500;
      res.set_content(R"({"error":"failed to create session"})", "application/json");
      return;
    }
    if (!try_insert_session_for_version(*token, expected_user, expected_version)) {
      res.status = 401;
      res.set_content(R"({"error":"invalid username or password"})", "application/json");
      return;
    }

    clear_login_failures(req.remote_addr);
    const std::uint32_t ttl = (config.session_ttl_secs > 0U) ? config.session_ttl_secs : 86400U;
    res.set_header("Set-Cookie", build_session_cookie_header(*token, ttl));
    res.status = 200;
    res.set_content(std::format(R"({{"authenticated":true,"username":"{}"}})", escape_json_string(expected_user)),
                    "application/json");
  }

  void handle_auth_logout(const httplib::Request &req, httplib::Response &res) const {
    remove_session_cookie(req);
    res.set_header("Set-Cookie", build_session_cookie_header("", 0U));
    res.status = 200;
    res.set_content(R"({"authenticated":false})", "application/json");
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
    const std::vector<UpstreamHealthSnapshot> upstreams =
        (config.resolver != nullptr) ? config.resolver->upstream_health() : std::vector<UpstreamHealthSnapshot>{};
    const ConnectionPoolStats pool =
        (config.resolver != nullptr) ? config.resolver->connection_pool_stats() : ConnectionPoolStats{};

    const std::string body = std::format(
        R"({{"version":"{}","queries_total":{},"blocked_total":{},"rewritten_total":{},"cache_hits_total":{},"stale_hits_total":{},"upstream_errors_total":{},"latency_us_sum":{},"policy":"{}","rule_count":{},"generation":{},"upstreams":{},"pool":{{"connections_created":{},"connections_reused":{},"reconnect_retries":{}}}}})",
        escape_json_string(kVersion), s.queries_total, s.blocked_total, s.rewritten_total, s.cache_hits_total,
        s.stale_hits_total, s.upstream_errors_total, s.latency_us_sum, pol, rule_count, generation,
        NXDROP_TU::format_upstreams_health_json(upstreams), pool.connections_created, pool.connections_reused,
        pool.reconnect_retries);
    res.status = 200;
    res.set_content(body, "application/json");
  }

  void handle_stats_summary(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    const std::vector<QueryLogEntry> entries = (config.query_log != nullptr)
                                                   ? config.query_log->recent(QueryLog::kDefaultCapacity)
                                                   : std::vector<QueryLogEntry>{};
    res.status = 200;
    res.set_content(NXDROP_TU::compute_stats_summary_json(entries), "application/json");
  }

  void handle_stats_timeseries(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    std::size_t top_n = StatsCollector::kDefaultTopN;
    if (req.has_param("top")) {
      const std::string param = req.get_param_value("top");
      std::size_t parsed = 0;
      const auto [ptr, ec] = std::from_chars(param.data(), param.data() + param.size(), parsed);
      if (ec == std::errc{} && ptr == param.data() + param.size()) {
        top_n = std::clamp<std::size_t>(parsed, 1, 100);
      }
    }
    if (req.has_param("granularity") && req.get_param_value("granularity") == "minute") {
      std::size_t minutes = StatsCollector::kMaxMinutes;
      if (req.has_param("minutes")) {
        const std::string param = req.get_param_value("minutes");
        std::size_t parsed = 0;
        const auto [ptr, ec] = std::from_chars(param.data(), param.data() + param.size(), parsed);
        if (ec == std::errc{} && ptr == param.data() + param.size()) {
          minutes = std::clamp<std::size_t>(parsed, 1, StatsCollector::kMaxMinutes);
        }
      }
      const std::string body =
          (config.stats_collector != nullptr)
              ? config.stats_collector->format_minutes_json(minutes, top_n)
              : R"({"granularity":"minute","bucket_ms":60000,"buckets":[],"coverage_since_ms":0,"top_queried":[],"top_blocked":[],"top_clients":[]})";
      res.status = 200;
      res.set_content(body, "application/json");
      return;
    }
    std::size_t hours = StatsCollector::kDefaultHours;
    if (req.has_param("hours")) {
      const std::string param = req.get_param_value("hours");
      std::size_t parsed = 0;
      const auto [ptr, ec] = std::from_chars(param.data(), param.data() + param.size(), parsed);
      if (ec == std::errc{} && ptr == param.data() + param.size()) {
        hours = std::clamp<std::size_t>(parsed, 1, StatsCollector::kMaxHours);
      }
    }
    const std::string body = (config.stats_collector != nullptr)
                                 ? config.stats_collector->format_json(hours, top_n)
                                 : R"({"buckets":[],"top_queried":[],"top_blocked":[],"top_clients":[]})";
    res.status = 200;
    res.set_content(body, "application/json");
  }

  void annotate_entries(std::vector<QueryLogEntry> &entries) const {
    if (config.annotator == nullptr || entries.empty()) {
      return;
    }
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

  void handle_querylog(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }

    QueryLogSearchFilter filter{};
    filter.limit = 100;
    if (req.has_param("limit")) {
      const std::string param = req.get_param_value("limit");
      std::size_t parsed = 0;
      const auto [ptr, ec] = std::from_chars(param.data(), param.data() + param.size(), parsed);
      if (ec == std::errc{} && ptr == param.data() + param.size()) {
        filter.limit = std::clamp<std::size_t>(parsed, 1, 1000);
      }
    }
    if (req.has_param("offset")) {
      const std::string param = req.get_param_value("offset");
      std::size_t parsed = 0;
      const auto [ptr, ec] = std::from_chars(param.data(), param.data() + param.size(), parsed);
      if (ec == std::errc{} && ptr == param.data() + param.size()) {
        filter.offset = parsed;
      }
    }
    if (req.has_param("since_ms")) {
      const std::string param = req.get_param_value("since_ms");
      std::int64_t parsed = 0;
      const auto [ptr, ec] = std::from_chars(param.data(), param.data() + param.size(), parsed);
      if (ec == std::errc{} && ptr == param.data() + param.size() && parsed > 0) {
        filter.since_ms = parsed;
      }
    }
    if (req.has_param("until_ms")) {
      const std::string param = req.get_param_value("until_ms");
      std::int64_t parsed = 0;
      const auto [ptr, ec] = std::from_chars(param.data(), param.data() + param.size(), parsed);
      if (ec == std::errc{} && ptr == param.data() + param.size() && parsed > 0) {
        filter.until_ms = parsed;
      }
    }
    if (req.has_param("domain")) {
      filter.qname_substr = std::string(NXDROP_TU::trim_ascii(req.get_param_value("domain")));
    }
    if (req.has_param("q")) {
      filter.any_substr = std::string(NXDROP_TU::trim_ascii(req.get_param_value("q")));
    }
    if (req.has_param("client")) {
      filter.client_ip = std::string(NXDROP_TU::trim_ascii(req.get_param_value("client")));
    }
    if (req.has_param("action")) {
      filter.action = std::string(NXDROP_TU::trim_ascii(req.get_param_value("action")));
    }
    if (req.has_param("cache")) {
      filter.cache_status = std::string(NXDROP_TU::trim_ascii(req.get_param_value("cache")));
    }

    QueryLogSearchResult result = (config.query_log != nullptr)
                                      ? config.query_log->search(filter, config.query_log_path)
                                      : QueryLogSearchResult{};
    annotate_entries(result.entries);

    const std::string body =
        std::format(R"({{"entries":{},"total":{},"offset":{},"limit":{},"has_more":{},"searched_disk":{}}})",
                    NXDROP_TU::format_query_log_json(result.entries), result.total_matched, filter.offset, filter.limit,
                    result.has_more ? "true" : "false", result.searched_disk ? "true" : "false");
    res.status = 200;
    res.set_content(body, "application/json");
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

  void handle_get_protection(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    res.status = 200;
    res.set_content(NXDROP_TU::format_protection_json(config.protection), "application/json");
  }

  void handle_set_protection(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (config.protection == nullptr) {
      res.status = 503;
      res.set_content(R"({"error":"protection controller not configured"})", "application/json");
      return;
    }
    const auto enabled_tok = NXDROP_TU::extract_json_primitive_field(req.body, "enabled");
    if (!enabled_tok.has_value() || (*enabled_tok != "true" && *enabled_tok != "false")) {
      res.status = 400;
      res.set_content(R"({"error":"enabled boolean field is required"})", "application/json");
      return;
    }
    if (*enabled_tok == "true") {
      config.protection->set_enabled();
    } else {
      std::uint64_t duration_secs = 0;
      if (const auto dur_tok = NXDROP_TU::extract_json_primitive_field(req.body, "duration_secs");
          dur_tok.has_value() && *dur_tok != "null") {
        const auto [ptr, ec] = std::from_chars(dur_tok->data(), dur_tok->data() + dur_tok->size(), duration_secs);
        if (ec != std::errc{} || ptr != dur_tok->data() + dur_tok->size()) {
          res.status = 400;
          res.set_content(R"({"error":"duration_secs must be a non-negative integer"})", "application/json");
          return;
        }
      }
      config.protection->pause_for_secs(duration_secs);
    }
    res.status = 200;
    res.set_content(NXDROP_TU::format_protection_json(config.protection), "application/json");
  }

  void handle_clear_cache(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    std::size_t entries_removed = 0;
    if (config.on_clear_cache) {
      entries_removed = config.on_clear_cache();
    } else if (config.resolver != nullptr) {
      entries_removed = config.resolver->clear_cache();
    } else {
      res.status = 501;
      res.set_content(R"({"error":"clear cache handler not configured"})", "application/json");
      return;
    }
    res.status = 200;
    res.set_content(std::format(R"({{"cleared":true,"entries_removed":{}}})", entries_removed), "application/json");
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
      res.status = (st.error().code == ErrorCode::InvalidArgument) ? 400 : 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(st.error().message)), "application/json");
      return;
    }
    respond_rule_status(res);
  }

  void handle_get_rules(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    RulesOverview overview{};
    if (config.on_get_rules) {
      overview = config.on_get_rules();
    } else if (config.rule_store != nullptr) {
      if (const auto snap = config.rule_store->load(); snap != nullptr) {
        overview.generation = snap->generation;
        overview.rule_count = snap->rule_count;
      }
    }

    res.status = 200;
    res.set_content(NXDROP_TU::format_rules_overview_json(overview), "application/json");
  }

  void handle_get_lists_catalog(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    const std::vector<FilterListConfig> installed_lists =
        config.on_get_rules ? config.on_get_rules().lists : std::vector<FilterListConfig>{};

    const auto catalog = trusted_filter_list_catalog();
    std::string out = "[";
    for (std::size_t i = 0; i < catalog.size(); ++i) {
      if (i > 0) {
        out.push_back(',');
      }
      const TrustedFilterList &item = catalog[i];
      const bool installed = NXDROP_TU::is_catalog_item_installed(item, installed_lists);
      out += std::format(
          R"({{"id":"{}","name":"{}","category":"{}","description":"{}","url":"{}","homepage":"{}","recommended":{},"installed":{}}})",
          escape_json_string(item.id), escape_json_string(item.name), escape_json_string(item.category),
          escape_json_string(item.description), escape_json_string(item.url), escape_json_string(item.homepage),
          item.recommended ? "true" : "false", installed ? "true" : "false");
    }
    out.push_back(']');
    res.status = 200;
    res.set_content(out, "application/json");
  }

  void handle_add_list(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_add_list) {
      res.status = 501;
      res.set_content(R"({"error":"add list handler not configured"})", "application/json");
      return;
    }
    const auto id_opt = NXDROP_TU::extract_json_string_field(req.body, "id");
    const auto name_opt = NXDROP_TU::extract_json_string_field(req.body, "name");
    const auto url_opt = NXDROP_TU::extract_json_string_field(req.body, "url");
    const auto path_opt = NXDROP_TU::extract_json_string_field(req.body, "path");

    FilterListConfig fl{};
    if (id_opt.has_value() && !NXDROP_TU::trim_ascii(*id_opt).empty()) {
      const std::string_view id_sv = NXDROP_TU::trim_ascii(*id_opt);
      const TrustedFilterList *entry = NXDROP_TU::find_catalog_entry(id_sv);
      if (entry == nullptr) {
        res.status = 400;
        res.set_content(R"({"error":"unknown catalog list id"})", "application/json");
        return;
      }
      fl.name = (name_opt.has_value() && !NXDROP_TU::trim_ascii(*name_opt).empty())
                    ? std::string(NXDROP_TU::trim_ascii(*name_opt))
                    : std::string(entry->id);
      fl.url = (url_opt.has_value() && !NXDROP_TU::trim_ascii(*url_opt).empty())
                   ? std::string(NXDROP_TU::trim_ascii(*url_opt))
                   : std::string(entry->url);
      if (path_opt.has_value()) {
        fl.path = std::string(NXDROP_TU::trim_ascii(*path_opt));
      }
    } else {
      if (name_opt.has_value()) {
        fl.name = std::string(NXDROP_TU::trim_ascii(*name_opt));
      }
      if (url_opt.has_value()) {
        fl.url = std::string(NXDROP_TU::trim_ascii(*url_opt));
      }
      if (path_opt.has_value()) {
        fl.path = std::string(NXDROP_TU::trim_ascii(*path_opt));
      }
    }

    if (fl.name.empty() || (fl.url.empty() && fl.path.empty())) {
      res.status = 400;
      res.set_content(R"({"error":"filter list requires name and url or path"})", "application/json");
      return;
    }

    const auto result = config.on_add_list(fl);
    if (!result) {
      if (result.error().code == ErrorCode::InvalidArgument) {
        const bool is_conflict = NXDROP_TU::icontains_ascii(result.error().message, "already") ||
                                 NXDROP_TU::icontains_ascii(result.error().message, "duplicate");
        res.status = is_conflict ? 409 : 400;
      } else {
        res.status = 500;
      }
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(result.error().message)),
                      "application/json");
      return;
    }
    res.status = 200;
    res.set_content(NXDROP_TU::format_rules_overview_json(*result), "application/json");
  }

  void handle_remove_list(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_remove_list) {
      res.status = 501;
      res.set_content(R"({"error":"remove list handler not configured"})", "application/json");
      return;
    }
    const std::string name = std::string(NXDROP_TU::trim_ascii(NXDROP_TU::extract_body_value(req, "name")));
    if (name.empty()) {
      res.status = 400;
      res.set_content(R"({"error":"name must not be empty"})", "application/json");
      return;
    }
    const auto result = config.on_remove_list(name);
    if (!result) {
      if (result.error().code == ErrorCode::NotFound) {
        res.status = 404;
      } else if (result.error().code == ErrorCode::InvalidArgument) {
        res.status = 400;
      } else {
        res.status = 500;
      }
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(result.error().message)),
                      "application/json");
      return;
    }
    res.status = 200;
    res.set_content(NXDROP_TU::format_rules_overview_json(*result), "application/json");
  }

  void handle_check_list_updates(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_check_updates) {
      res.status = 501;
      res.set_content(R"({"error":"check updates handler not configured"})", "application/json");
      return;
    }
    const auto summary = config.on_check_updates();
    if (!summary) {
      res.status = 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(summary.error().message)),
                      "application/json");
      return;
    }
    res.status = 200;
    res.set_content(
        std::format(
            R"({{"status":"ok","checked":{},"updated":{},"not_modified":{},"failed":{},"generation":{},"rule_count":{},"next_update_check_ms":{}}})",
            summary->checked, summary->updated, summary->not_modified, summary->failed, summary->generation,
            summary->rule_count, summary->next_update_check_ms),
        "application/json");
  }

  void handle_delete_rule(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    const std::string rule = std::string(NXDROP_TU::trim_ascii(NXDROP_TU::extract_body_value(req, "rule")));
    if (rule.empty()) {
      res.status = 400;
      res.set_content(R"({"error":"rule must not be empty"})", "application/json");
      return;
    }
    if (!config.on_remove_rule) {
      res.status = 501;
      res.set_content(R"({"error":"remove rule handler not configured"})", "application/json");
      return;
    }
    if (const auto st = config.on_remove_rule(rule); !st) {
      if (st.error().code == ErrorCode::NotFound) {
        res.status = 404;
      } else if (st.error().code == ErrorCode::InvalidArgument) {
        res.status = 400;
      } else {
        res.status = 500;
      }
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(st.error().message)), "application/json");
      return;
    }
    respond_rule_status(res);
  }

  void handle_get_services(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    RulesOverview overview{};
    if (config.on_get_rules) {
      overview = config.on_get_rules();
    } else if (config.rule_store != nullptr) {
      if (const auto snap = config.rule_store->load(); snap != nullptr) {
        overview.generation = snap->generation;
        overview.rule_count = snap->rule_count;
      }
    }
    res.status = 200;
    res.set_content(NXDROP_TU::format_services_json(overview), "application/json");
  }

  [[nodiscard]] static std::optional<std::string>
  validate_service_schedules(std::span<const BlockedServiceScheduleConfig> schedules) {
    for (const BlockedServiceScheduleConfig &sched : schedules) {
      if (sched.service_id.empty() || find_blocked_service(sched.service_id) == nullptr) {
        return std::format(R"({{"error":"unknown blocked service id '{}'"}})", escape_json_string(sched.service_id));
      }
      if (const auto win = parse_service_schedule_window(sched.days, sched.start, sched.end); !win) {
        return std::format(R"({{"error":"{}"}})", escape_json_string(win.error().message));
      }
    }
    return std::nullopt;
  }

  [[nodiscard]] ClientContext resolve_test_client_context(std::string_view client_raw) const {
    ClientContext client_ctx{};
    if (const auto parsed_ip = IpAddr::parse(client_raw); parsed_ip.has_value()) {
      if (config.client_registry != nullptr) {
        return config.client_registry->resolve(*parsed_ip);
      }
      client_ctx.ip = *parsed_ip;
      return client_ctx;
    }
    client_ctx.name = std::string(client_raw);
    if (config.client_registry == nullptr) {
      return client_ctx;
    }
    for (const ClientDefinition &def : config.client_registry->list_clients()) {
      if (!NXDROP_TU::iequals_ascii(def.name, client_raw)) {
        continue;
      }
      client_ctx.name = def.name;
      if (!def.filtering_enabled) {
        client_ctx.filtering_enabled = false;
      }
      for (const std::string &tag : def.tags) {
        if (!client_ctx.has_tag(tag)) {
          client_ctx.tags.push_back(tag);
        }
      }
    }
    return client_ctx;
  }

  [[nodiscard]] static std::string resolve_rule_list_name(const RulesOverview &ov, std::uint16_t list_idx) {
    if (list_idx < ov.lists.size()) {
      const FilterListConfig &fl = ov.lists[list_idx];
      return !fl.name.empty() ? fl.name : fl.path;
    }
    if (list_idx == ov.lists.size()) {
      return "custom_rules";
    }
    if (list_idx == ov.lists.size() + 1U) {
      return "blocked_services";
    }
    if (list_idx == ov.lists.size() + 2U) {
      return "safe_search";
    }
    return "service_schedule";
  }

  void handle_set_services(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_set_services) {
      res.status = 501;
      res.set_content(R"({"error":"set services handler not configured"})", "application/json");
      return;
    }

    const RulesOverview current = config.on_get_rules ? config.on_get_rules() : RulesOverview{};
    ServicesState next{
        .blocked_services = current.blocked_services,
        .safe_search_enabled = current.safe_search_enabled,
        .safe_search_engines = current.safe_search_engines,
        .service_schedules = current.service_schedules,
    };

    const auto blocked_arr = NXDROP_TU::extract_json_string_array_field(req.body, "blocked_services");
    if (!blocked_arr.valid) {
      res.status = 400;
      res.set_content(R"({"error":"blocked_services must be an array of strings"})", "application/json");
      return;
    }
    if (blocked_arr.present) {
      for (const std::string &id : blocked_arr.values) {
        if (find_blocked_service(id) == nullptr) {
          res.status = 400;
          res.set_content(std::format(R"({{"error":"unknown blocked service id '{}'"}})", escape_json_string(id)),
                          "application/json");
          return;
        }
      }
      next.blocked_services = blocked_arr.values;
    }

    const auto ss_bool = NXDROP_TU::extract_json_bool_field(req.body, "safe_search_enabled");
    if (!ss_bool.valid) {
      res.status = 400;
      res.set_content(R"({"error":"safe_search_enabled must be a boolean"})", "application/json");
      return;
    }
    if (ss_bool.present) {
      next.safe_search_enabled = ss_bool.value;
    }

    const auto engines_arr = NXDROP_TU::extract_json_string_array_field(req.body, "safe_search_engines");
    if (!engines_arr.valid) {
      res.status = 400;
      res.set_content(R"({"error":"safe_search_engines must be an array of strings"})", "application/json");
      return;
    }
    if (engines_arr.present) {
      for (const std::string &id : engines_arr.values) {
        if (find_safe_search_engine(id) == nullptr) {
          res.status = 400;
          res.set_content(std::format(R"({{"error":"unknown safe search engine id '{}'"}})", escape_json_string(id)),
                          "application/json");
          return;
        }
      }
      next.safe_search_engines = engines_arr.values;
    }

    const auto schedules_arr = NXDROP_TU::extract_json_schedules_field(req.body, "service_schedules");
    if (!schedules_arr.valid) {
      res.status = 400;
      res.set_content(R"({"error":"service_schedules must be an array of schedule objects"})", "application/json");
      return;
    }
    if (schedules_arr.present) {
      if (const auto err_json = validate_service_schedules(schedules_arr.values); err_json.has_value()) {
        res.status = 400;
        res.set_content(*err_json, "application/json");
        return;
      }
      next.service_schedules = schedules_arr.values;
    }

    if (const auto st = config.on_set_services(next); !st) {
      res.status = (st.error().code == ErrorCode::InvalidArgument) ? 400 : 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(st.error().message)), "application/json");
      return;
    }

    RulesOverview updated{};
    if (config.on_get_rules) {
      updated = config.on_get_rules();
    } else {
      updated.blocked_services = std::move(next.blocked_services);
      updated.safe_search_enabled = next.safe_search_enabled;
      updated.safe_search_engines = std::move(next.safe_search_engines);
      updated.service_schedules = std::move(next.service_schedules);
      if (config.rule_store != nullptr) {
        if (const auto snap = config.rule_store->load(); snap != nullptr) {
          updated.generation = snap->generation;
          updated.rule_count = snap->rule_count;
        }
      }
    }
    res.status = 200;
    res.set_content(NXDROP_TU::format_services_json(updated), "application/json");
  }

  void handle_test_rule(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    const std::string domain =
        req.has_param("domain") ? NXDROP_TU::normalize_domain_query(req.get_param_value("domain")) : std::string{};
    if (domain.empty()) {
      res.status = 400;
      res.set_content(R"({"error":"domain query parameter is required"})", "application/json");
      return;
    }
    if (config.rule_store == nullptr) {
      res.status = 503;
      res.set_content(R"({"error":"rule store not configured"})", "application/json");
      return;
    }
    const std::uint16_t qtype =
        req.has_param("qtype") ? NXDROP_TU::parse_qtype_param(req.get_param_value("qtype")) : kDnsTypeA;

    ClientContext client_ctx{};
    const ClientContext *client_ptr = nullptr;
    if (req.has_param("client")) {
      const std::string client_val = req.get_param_value("client");
      const std::string_view client_raw = NXDROP_TU::trim_ascii(client_val);
      if (!client_raw.empty()) {
        client_ctx = resolve_test_client_context(client_raw);
        client_ptr = &client_ctx;
      }
    }

    MatchResult match{};
    bool has_rule_loc = false;
    if (client_ctx.filtering_enabled) {
      const auto snap = config.rule_store->load();
      if (snap != nullptr) {
        match = snap->match(MatchQuery{.qname = domain, .qtype = qtype, .client = client_ptr});
        has_rule_loc = (match != snap->default_result);
      }
    }

    std::string rule_text;
    std::string list_name;
    if (has_rule_loc) {
      if (config.annotator != nullptr) {
        const std::array<RuleLoc, 1> locs = {RuleLoc{.list_idx = match.list_idx, .file_offset = match.file_offset}};
        if (auto resolved = config.annotator->resolve_batch(locs); !resolved.empty()) {
          rule_text = std::move(resolved[0]);
        }
      }
      if (config.on_get_rules) {
        list_name = resolve_rule_list_name(config.on_get_rules(), match.list_idx);
      }
    }

    res.status = 200;
    res.set_content(
        std::format(
            R"({{"domain":"{}","qtype":{},"action":"{}","has_rule_loc":{},"list_idx":{},"list_name":"{}","rule_text":"{}"}})",
            escape_json_string(domain), qtype, match_action_name(match.action), has_rule_loc ? "true" : "false",
            has_rule_loc ? match.list_idx : std::uint16_t{0}, escape_json_string(list_name),
            escape_json_string(rule_text)),
        "application/json");
  }

  void handle_get_config(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    if (!config.on_get_config) {
      res.status = 501;
      res.set_content(R"({"error":"config handler not configured"})", "application/json");
      return;
    }
    const ConfigSnapshot snap = config.on_get_config();
    res.status = 200;
    res.set_content(format_config_json(snap.config, snap.config_path, snap.writable), "application/json");
  }

  void handle_validate_config(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    const auto toml_opt = NXDROP_TU::extract_json_string_field(req.body, "toml");
    if (!toml_opt.has_value()) {
      res.status = 400;
      res.set_content(R"({"valid":false,"error":"toml field is required"})", "application/json");
      return;
    }
    const auto parsed = load_config_from_string(*toml_opt);
    if (!parsed) {
      res.status = 400;
      res.set_content(std::format(R"({{"valid":false,"error":"{}"}})", escape_json_string(parsed.error().message)),
                      "application/json");
      return;
    }
    if (parsed->upstreams.servers.empty()) {
      res.status = 400;
      res.set_content(R"({"valid":false,"error":"upstreams.servers must not be empty"})", "application/json");
      return;
    }
    res.status = 200;
    res.set_content(R"({"valid":true})", "application/json");
  }

  void handle_put_config(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_save_config) {
      res.status = 501;
      res.set_content(R"({"error":"save config handler not configured"})", "application/json");
      return;
    }
    const auto toml_opt = NXDROP_TU::extract_json_string_field(req.body, "toml");
    if (!toml_opt.has_value()) {
      res.status = 400;
      res.set_content(R"({"error":"toml field is required"})", "application/json");
      return;
    }
    const auto saved = config.on_save_config(*toml_opt);
    if (!saved) {
      res.status = (saved.error().code == ErrorCode::InvalidArgument) ? 400 : 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(saved.error().message)),
                      "application/json");
      return;
    }
    res.status = 200;
    res.set_content(
        std::format(R"({{"status":"ok","restart_required":{},"reloaded_rules":{},"generation":{},"rule_count":{}}})",
                    saved->restart_required ? "true" : "false", saved->reloaded_rules ? "true" : "false",
                    saved->generation, saved->rule_count),
        "application/json");
  }

  void handle_get_clients(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    if (!config.on_get_clients) {
      res.status = 501;
      res.set_content(R"({"error":"clients handler not configured"})", "application/json");
      return;
    }
    const ClientsOverview ov = config.on_get_clients();
    res.status = 200;
    res.set_content(NXDROP_TU::format_clients_overview_json(ov), "application/json");
  }

  void handle_upsert_client(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_upsert_client) {
      res.status = 501;
      res.set_content(R"({"error":"upsert client handler not configured"})", "application/json");
      return;
    }

    const auto name_opt = NXDROP_TU::extract_json_string_field(req.body, "name");
    if (!name_opt.has_value()) {
      res.status = 400;
      res.set_content(R"({"error":"name string field is required"})", "application/json");
      return;
    }
    StaticClientConfig client{};
    client.name = std::string(NXDROP_TU::trim_ascii(*name_opt));
    if (client.name.empty()) {
      res.status = 400;
      res.set_content(R"({"error":"client name must not be empty"})", "application/json");
      return;
    }

    bool found = false;
    if (!NXDROP_TU::parse_json_string_array_field(req.body, "ips", client.ips, found)) {
      res.status = 400;
      res.set_content(R"({"error":"ips must be an array of strings"})", "application/json");
      return;
    }
    if (!NXDROP_TU::parse_json_string_array_field(req.body, "cidrs", client.cidrs, found)) {
      res.status = 400;
      res.set_content(R"({"error":"cidrs must be an array of strings"})", "application/json");
      return;
    }
    if (!NXDROP_TU::parse_json_string_array_field(req.body, "tags", client.tags, found)) {
      res.status = 400;
      res.set_content(R"({"error":"tags must be an array of strings"})", "application/json");
      return;
    }
    if (!NXDROP_TU::parse_json_string_array_field(req.body, "upstreams", client.upstreams, found)) {
      res.status = 400;
      res.set_content(R"({"error":"upstreams must be an array of strings"})", "application/json");
      return;
    }
    for (std::string &url_str : client.upstreams) {
      url_str = std::string(NXDROP_TU::trim_ascii(url_str));
      if (!parse_upstream_url(url_str)) {
        res.status = 400;
        res.set_content(R"({"error":"invalid upstream URL in upstreams"})", "application/json");
        return;
      }
    }
    for (std::string &ip_str : client.ips) {
      ip_str = std::string(NXDROP_TU::trim_ascii(ip_str));
      if (!IpAddr::parse(ip_str)) {
        res.status = 400;
        res.set_content(R"({"error":"invalid IP address in ips"})", "application/json");
        return;
      }
    }
    for (std::string &cidr_str : client.cidrs) {
      cidr_str = std::string(NXDROP_TU::trim_ascii(cidr_str));
      if (!CidrPrefix::parse(cidr_str)) {
        res.status = 400;
        res.set_content(R"({"error":"invalid CIDR prefix in cidrs"})", "application/json");
        return;
      }
    }
    for (std::string &tag : client.tags) {
      tag = std::string(NXDROP_TU::trim_ascii(tag));
    }
    std::erase_if(client.tags, [](const std::string &t) { return t.empty(); });

    if (const auto fe_pos = NXDROP_TU::locate_json_field_value(req.body, "filtering_enabled"); fe_pos.has_value()) {
      const auto fe_tok = NXDROP_TU::extract_json_primitive_field(req.body, "filtering_enabled");
      if (!fe_tok.has_value() || (*fe_tok != "true" && *fe_tok != "false")) {
        res.status = 400;
        res.set_content(R"({"error":"filtering_enabled must be a boolean"})", "application/json");
        return;
      }
      client.filtering_enabled = (*fe_tok == "true");
    }

    const auto result = config.on_upsert_client(client);
    if (!result) {
      res.status = (result.error().code == ErrorCode::InvalidArgument) ? 400 : 500;
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(result.error().message)),
                      "application/json");
      return;
    }
    res.status = 200;
    res.set_content(NXDROP_TU::format_clients_overview_json(*result), "application/json");
  }

  void handle_remove_client(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_remove_client) {
      res.status = 501;
      res.set_content(R"({"error":"remove client handler not configured"})", "application/json");
      return;
    }
    const std::string name = std::string(NXDROP_TU::trim_ascii(NXDROP_TU::extract_body_value(req, "name")));
    if (name.empty()) {
      res.status = 400;
      res.set_content(R"({"error":"name must not be empty"})", "application/json");
      return;
    }
    const auto result = config.on_remove_client(name);
    if (!result) {
      if (result.error().code == ErrorCode::NotFound) {
        res.status = 404;
      } else if (result.error().code == ErrorCode::InvalidArgument) {
        res.status = 400;
      } else {
        res.status = 500;
      }
      res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(result.error().message)),
                      "application/json");
      return;
    }
    res.status = 200;
    res.set_content(NXDROP_TU::format_clients_overview_json(*result), "application/json");
  }

  void handle_get_update_status(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res)) {
      return;
    }
    if (!config.on_get_update_status) {
      res.status = 501;
      res.set_content(R"({"error":"self-update status handler not configured"})", "application/json");
      return;
    }
    const UpdateStatusSnapshot snap = config.on_get_update_status();
    res.status = 200;
    res.set_content(format_update_status_json(snap), "application/json");
  }

  void handle_check_self_update(const httplib::Request &req, httplib::Response &res) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!config.on_check_self_update) {
      res.status = 501;
      res.set_content(R"({"error":"self-update check handler not configured"})", "application/json");
      return;
    }
    const auto result = config.on_check_self_update();
    if (!result) {
      res.status = (result.error().code == ErrorCode::WouldBlock) ? 409 : 502;
      if (config.on_get_update_status) {
        UpdateStatusSnapshot snap = config.on_get_update_status();
        snap.error = std::string(result.error().message);
        res.set_content(format_update_status_json(snap), "application/json");
      } else {
        res.set_content(std::format(R"({{"error":"{}"}})", escape_json_string(result.error().message)),
                        "application/json");
      }
      return;
    }
    res.status = 200;
    res.set_content(format_update_status_json(*result), "application/json");
  }

  void handle_update_action(const httplib::Request &req, httplib::Response &res,
                            const std::function<UpdateActionResult()> &handler, const char *missing_msg) const {
    if (!check_auth(req, res) || !check_json_content_type(req, res)) {
      return;
    }
    if (!handler) {
      res.status = 501;
      res.set_content(std::format(R"({{"error":"{}"}})", missing_msg), "application/json");
      return;
    }
    const UpdateActionResult result = handler();
    UpdateStatusSnapshot snap = result.snapshot;
    if (snap.current_version.empty() && config.on_get_update_status) {
      snap = config.on_get_update_status();
    }
    if (!result.error.empty()) {
      snap.error = result.error;
    }
    switch (result.outcome) {
    case UpdateActionResult::Outcome::Accepted:
      res.status = 202;
      break;
    case UpdateActionResult::Outcome::Busy:
      res.status = 409;
      break;
    case UpdateActionResult::Outcome::Rejected:
      res.status = 400;
      break;
    }
    res.set_content(format_update_status_json(snap), "application/json");
  }

  void register_routes() {
    server->Get("/", [](const httplib::Request &req, httplib::Response &res) {
      res.status = 200;
      res.set_header("Vary", "Accept-Encoding");
      res.set_header("Cache-Control", "no-cache");
      if (NXDROP_TU::icontains_ascii(req.get_header_value("Accept-Encoding"), "gzip")) {
        res.set_header("Content-Encoding", "gzip");
        res.set_content(reinterpret_cast<const char *>(kWebUiHtmlGzip.data()), kWebUiHtmlGzip.size(),
                        "text/html; charset=utf-8");
      } else {
        res.set_content(kWebUiHtml.data(), kWebUiHtml.size(), "text/html; charset=utf-8");
      }
    });
    server->Get("/api/auth/status",
                [this](const httplib::Request &req, httplib::Response &res) { handle_auth_status(req, res); });
    server->Post("/api/auth/setup",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_auth_setup(req, res); });
    server->Post("/api/auth/password",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_auth_password(req, res); });
    server->Post("/api/auth/login",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_auth_login(req, res); });
    server->Post("/api/auth/logout",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_auth_logout(req, res); });
    server->Get("/metrics", [this](const httplib::Request &req, httplib::Response &res) { handle_metrics(req, res); });
    server->Get("/api/stats", [this](const httplib::Request &req, httplib::Response &res) { handle_stats(req, res); });
    server->Get("/api/stats/summary",
                [this](const httplib::Request &req, httplib::Response &res) { handle_stats_summary(req, res); });
    server->Get("/api/stats/timeseries",
                [this](const httplib::Request &req, httplib::Response &res) { handle_stats_timeseries(req, res); });
    server->Get("/api/querylog",
                [this](const httplib::Request &req, httplib::Response &res) { handle_querylog(req, res); });
    server->Post("/api/upstream-mode",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_upstream_mode(req, res); });
    server->Get("/api/protection",
                [this](const httplib::Request &req, httplib::Response &res) { handle_get_protection(req, res); });
    server->Post("/api/protection",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_set_protection(req, res); });
    server->Post("/api/cache/clear",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_clear_cache(req, res); });
    server->Post("/api/reload",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_reload(req, res); });
    server->Get("/api/rules",
                [this](const httplib::Request &req, httplib::Response &res) { handle_get_rules(req, res); });
    server->Post("/api/rules",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_add_rule(req, res); });
    server->Delete("/api/rules",
                   [this](const httplib::Request &req, httplib::Response &res) { handle_delete_rule(req, res); });
    server->Get("/api/rules/test",
                [this](const httplib::Request &req, httplib::Response &res) { handle_test_rule(req, res); });
    server->Get("/api/lists/catalog",
                [this](const httplib::Request &req, httplib::Response &res) { handle_get_lists_catalog(req, res); });
    server->Post("/api/lists",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_add_list(req, res); });
    server->Delete("/api/lists",
                   [this](const httplib::Request &req, httplib::Response &res) { handle_remove_list(req, res); });
    server->Post("/api/lists/check-updates",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_check_list_updates(req, res); });
    server->Get("/api/services",
                [this](const httplib::Request &req, httplib::Response &res) { handle_get_services(req, res); });
    server->Post("/api/services",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_set_services(req, res); });
    server->Get("/api/config",
                [this](const httplib::Request &req, httplib::Response &res) { handle_get_config(req, res); });
    server->Post("/api/config/validate",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_validate_config(req, res); });
    server->Put("/api/config",
                [this](const httplib::Request &req, httplib::Response &res) { handle_put_config(req, res); });
    server->Get("/api/clients",
                [this](const httplib::Request &req, httplib::Response &res) { handle_get_clients(req, res); });
    server->Post("/api/clients",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_upsert_client(req, res); });
    server->Delete("/api/clients",
                   [this](const httplib::Request &req, httplib::Response &res) { handle_remove_client(req, res); });
    server->Get("/api/update/status",
                [this](const httplib::Request &req, httplib::Response &res) { handle_get_update_status(req, res); });
    server->Post("/api/update/check",
                 [this](const httplib::Request &req, httplib::Response &res) { handle_check_self_update(req, res); });
    server->Post("/api/update/apply", [this](const httplib::Request &req, httplib::Response &res) {
      handle_update_action(req, res, config.on_apply_self_update, "self-update apply handler not configured");
    });
    server->Post("/api/update/rollback", [this](const httplib::Request &req, httplib::Response &res) {
      handle_update_action(req, res, config.on_rollback_self_update, "self-update rollback handler not configured");
    });
  }

  [[nodiscard]] Status bind() {
    if (bound_port.load(std::memory_order_acquire) != 0) {
      return {};
    }
    if (config.listen_port == 0) {
      const int port = server->bind_to_any_port(config.listen_host);
      if (port <= 0) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "failed to bind admin HTTP server"});
      }
      bound_port.store(static_cast<std::uint16_t>(port), std::memory_order_release);
    } else {
      if (!server->bind_to_port(config.listen_host, config.listen_port)) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "failed to bind admin HTTP server"});
      }
      bound_port.store(config.listen_port, std::memory_order_release);
    }
    return {};
  }

  [[nodiscard]] Status start() {
    if (running.load(std::memory_order_acquire)) {
      return {};
    }
    if (const auto st = bind(); !st) {
      return st;
    }

    running.store(true, std::memory_order_release);
    thread = std::thread([this] {
      server->listen_after_bind();
      running.store(false, std::memory_order_release);
    });
    return {};
  }

  void stop() {
    if (server != nullptr && (server->is_running() || running.load(std::memory_order_acquire))) {
      server->stop();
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
  if (config.tls_cert.empty() != config.tls_key.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "admin tls_cert and tls_key must both be set or both be empty"});
  }
  if (config.auth_username.empty() != config.auth_password_hash.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "admin auth_username and auth_password_hash must both be set"});
  }
  const bool has_password_auth = !config.auth_username.empty() && !config.auth_password_hash.empty();
  if (has_password_auth && !is_valid_argon2id_phc(config.auth_password_hash)) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "admin auth_password_hash must be a valid Argon2id PHC string"});
  }
  const bool has_token_auth = !config.auth_token.empty();
  if (!NXDROP_TU::is_loopback_host(config.listen_host) && !has_token_auth && !has_password_auth &&
      !(config.allow_initial_setup && config.on_set_credentials)) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument,
        .sys_errno = 0,
        .message = "admin authentication (auth_token or auth_username/auth_password_hash) is required for non-loopback "
                   "bind address"});
  }
  auto impl = std::make_unique<Impl>(std::move(config));
  if (impl->tls_enabled && !impl->server->is_valid()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "failed to initialize admin HTTPS server (invalid tls_cert or tls_key)"});
  }
  return std::unique_ptr<AdminServer>(new AdminServer(std::move(impl)));
}

Status AdminServer::bind() { return impl_->bind(); }

Status AdminServer::start() { return impl_->start(); }

void AdminServer::stop() { impl_->stop(); }

std::uint16_t AdminServer::bound_port() const noexcept { return impl_->bound_port.load(std::memory_order_acquire); }

bool AdminServer::running() const noexcept { return impl_->running.load(std::memory_order_acquire); }

bool AdminServer::requires_initial_setup() const noexcept {
  const std::scoped_lock lock(impl_->auth_mu);
  return impl_->auth_mode == Impl::AdminAuthMode::SetupRequired;
}

} // namespace nxdrop
