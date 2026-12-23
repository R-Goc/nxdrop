// SPDX-License-Identifier: BSD-3-Clause

#include <dns/DnsMessage.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr std::uint8_t kCompressionMask = 0xC0U;
constexpr std::uint8_t kMaxLabelLen = 63;
constexpr std::size_t kMaxCompressionJumps = 16;
constexpr std::size_t kMaxLabelCount = 128;

[[nodiscard]] constexpr std::uint8_t u8_at(std::span<const std::byte> buf, std::size_t pos) noexcept {
  return std::to_integer<std::uint8_t>(buf[pos]);
}

[[nodiscard]] constexpr std::uint16_t read_u16_be(std::span<const std::byte> buf, std::size_t pos) noexcept {
  const std::uint32_t hi = u8_at(buf, pos);
  const std::uint32_t lo = u8_at(buf, pos + 1);
  return static_cast<std::uint16_t>((hi << 8U) | lo);
}

[[nodiscard]] constexpr std::uint32_t read_u32_be(std::span<const std::byte> buf, std::size_t pos) noexcept {
  return (static_cast<std::uint32_t>(u8_at(buf, pos)) << 24U) |
         (static_cast<std::uint32_t>(u8_at(buf, pos + 1)) << 16U) |
         (static_cast<std::uint32_t>(u8_at(buf, pos + 2)) << 8U) | static_cast<std::uint32_t>(u8_at(buf, pos + 3));
}

constexpr void write_u16_be(std::span<std::byte> buf, std::size_t pos, std::uint16_t val) noexcept {
  const std::uint32_t v = val;
  buf[pos] = static_cast<std::byte>((v >> 8U) & 0xFFU);
  buf[pos + 1] = static_cast<std::byte>(v & 0xFFU);
}

constexpr void write_u32_be(std::span<std::byte> buf, std::size_t pos, std::uint32_t val) noexcept {
  buf[pos] = static_cast<std::byte>((val >> 24U) & 0xFFU);
  buf[pos + 1] = static_cast<std::byte>((val >> 16U) & 0xFFU);
  buf[pos + 2] = static_cast<std::byte>((val >> 8U) & 0xFFU);
  buf[pos + 3] = static_cast<std::byte>(val & 0xFFU);
}

[[nodiscard]] constexpr char ascii_tolower(std::uint8_t ch) noexcept {
  if (ch >= 'A' && ch <= 'Z') {
    return static_cast<char>(ch + ('a' - 'A'));
  }
  return static_cast<char>(ch);
}

[[nodiscard]] Status append_dns_label(std::span<const std::byte> wire, std::size_t pos, std::uint8_t len, char *out_buf,
                                      std::size_t out_cap, std::size_t &written) noexcept {
  const std::size_t needed = (written > 0 ? 1U : 0U) + len;
  if (written + needed > kMaxDnsNameLen) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "DNS name exceeds 255 octets"});
  }
  if (out_buf == nullptr) {
    written += needed;
    return {};
  }
  if (written + needed > out_cap) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for name"});
  }
  if (written > 0) {
    out_buf[written++] = '.';
  }
  for (std::size_t i = 0; i < len; ++i) {
    out_buf[written++] = ascii_tolower(u8_at(wire, pos + 1 + i));
  }
  return {};
}

[[nodiscard]] Status decode_dns_name(std::span<const std::byte> wire, std::size_t start_offset, char *out_buf,
                                     std::size_t out_cap, std::uint16_t *out_len, std::size_t &next_offset) noexcept {
  std::size_t pos = start_offset;
  std::size_t bound = wire.size();
  std::size_t written = 0;
  std::size_t jumps = 0;
  std::size_t labels = 0;
  bool jumped = false;

  while (true) {
    if (pos >= bound) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated DNS name"});
    }
    const std::uint8_t len = u8_at(wire, pos);
    if (len == 0) {
      if (!jumped) {
        next_offset = pos + 1;
      }
      break;
    }

    const auto top_bits = static_cast<std::uint8_t>(static_cast<std::uint32_t>(len) & kCompressionMask);
    if (top_bits == kCompressionMask) {
      if (pos + 1 >= bound) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated DNS compression pointer"});
      }
      const auto hi = static_cast<std::size_t>(static_cast<std::uint32_t>(len) & 0x3FU);
      const std::size_t target = (hi << 8U) | static_cast<std::size_t>(u8_at(wire, pos + 1));
      if (target < kDnsHeaderSize || target >= pos || target >= bound) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid DNS compression pointer"});
      }
      if (!jumped) {
        next_offset = pos + 2;
        jumped = true;
      }
      if (++jumps > kMaxCompressionJumps) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "DNS compression pointer loop"});
      }
      bound = pos;
      pos = target;
      continue;
    }

    if (top_bits != 0 || len > kMaxLabelLen || ++labels > kMaxLabelCount || pos + 1 + len > bound) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "malformed DNS label"});
    }

    if (const auto st = append_dns_label(wire, pos, len, out_buf, out_cap, written); !st) {
      return st;
    }
    pos += 1U + len;
  }

  if (out_len != nullptr) {
    *out_len = static_cast<std::uint16_t>(written);
  }
  return {};
}

[[nodiscard]] Status skip_dns_name(std::span<const std::byte> wire, std::size_t start_offset,
                                   std::size_t &next_offset) noexcept {
  return decode_dns_name(wire, start_offset, nullptr, 0, nullptr, next_offset);
}

[[nodiscard]] Status skip_questions(std::span<const std::byte> wire, std::uint16_t count,
                                    std::size_t &offset) noexcept {
  for (std::uint16_t i = 0; i < count; ++i) {
    if (const auto st = skip_dns_name(wire, offset, offset); !st) {
      return st;
    }
    if (offset + 4 > wire.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated DNS question"});
    }
    offset += 4;
  }
  return {};
}

struct ParsedRrHeader {
  std::uint16_t type{0};
  std::uint16_t rr_class{0};
  std::uint32_t ttl{0};
  std::uint16_t rdlength{0};
  std::size_t ttl_offset{0};
  std::size_t rdata_offset{0};
  std::size_t next_offset{0};
};

[[nodiscard]] Status parse_rr_header(std::span<const std::byte> wire, std::size_t offset,
                                     ParsedRrHeader &out) noexcept {
  std::size_t after_name = 0;
  if (const auto st = skip_dns_name(wire, offset, after_name); !st) {
    return st;
  }
  if (after_name + 10 > wire.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated DNS resource record"});
  }
  out.type = read_u16_be(wire, after_name);
  out.rr_class = read_u16_be(wire, after_name + 2);
  out.ttl_offset = after_name + 4;
  out.ttl = read_u32_be(wire, out.ttl_offset);
  out.rdlength = read_u16_be(wire, after_name + 8);
  out.rdata_offset = after_name + 10;
  if (out.rdata_offset + out.rdlength > wire.size()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated DNS RDATA"});
  }
  out.next_offset = out.rdata_offset + out.rdlength;
  return {};
}

[[nodiscard]] Result<std::size_t> encode_dns_name_wire(std::string_view name, std::span<std::byte> out) noexcept {
  if (name.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "empty DNS name for CNAME rewrite"});
  }
  while (name.size() > 1 && name.back() == '.') {
    name.remove_suffix(1);
  }
  if (name == ".") {
    if (out.empty()) {
      return std::unexpected(Error{
          .code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for root label"});
    }
    out[0] = std::byte{0};
    return 1U;
  }

  std::size_t written = 0;
  std::size_t pos = 0;
  while (pos < name.size()) {
    const std::size_t dot = name.find('.', pos);
    const std::size_t end = (dot == std::string_view::npos) ? name.size() : dot;
    const std::size_t label_len = end - pos;
    if (label_len == 0 || label_len > kMaxLabelLen) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid DNS label length in rewrite"});
    }
    if (written + 1U + label_len + 1U > kMaxDnsNameLen || written + 1U + label_len + 1U > out.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "DNS name exceeds wire limit"});
    }
    out[written++] = static_cast<std::byte>(label_len);
    for (std::size_t i = 0; i < label_len; ++i) {
      out[written++] = static_cast<std::byte>(ascii_tolower(static_cast<std::uint8_t>(name[pos + i])));
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1U;
  }
  out[written++] = std::byte{0};
  return written;
}

[[nodiscard]] Result<std::size_t> encode_txt_rdata(std::string_view text, std::span<std::byte> out) noexcept {
  if (text.empty()) {
    if (out.empty()) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for TXT"});
    }
    out[0] = std::byte{0};
    return 1U;
  }
  std::size_t written = 0;
  std::size_t pos = 0;
  while (pos < text.size()) {
    const std::size_t chunk = std::min<std::size_t>(255U, text.size() - pos);
    if (written + 1U + chunk > out.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for TXT"});
    }
    out[written++] = static_cast<std::byte>(chunk);
    std::memcpy(out.data() + written, text.data() + pos, chunk);
    written += chunk;
    pos += chunk;
  }
  return written;
}

[[nodiscard]] std::string_view trim_ws_sv(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
    sv.remove_suffix(1);
  }
  return sv;
}

[[nodiscard]] std::optional<std::uint16_t> parse_u16_sv(std::string_view sv) noexcept {
  if (sv.empty()) {
    return std::nullopt;
  }
  std::uint32_t val = 0;
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
  if (ec != std::errc{} || ptr != sv.data() + sv.size() || val > 65535U) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(val);
}

[[nodiscard]] std::string_view next_ws_token(std::string_view &rest) noexcept {
  while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
    rest.remove_prefix(1);
  }
  if (rest.empty()) {
    return {};
  }
  std::size_t end = 0;
  while (end < rest.size() && rest[end] != ' ' && rest[end] != '\t') {
    ++end;
  }
  const std::string_view tok = rest.substr(0, end);
  rest.remove_prefix(end);
  return tok;
}

[[nodiscard]] std::optional<std::uint16_t> svcb_param_key_id(std::string_view name) noexcept {
  if (name == "mandatory") {
    return std::uint16_t{0};
  }
  if (name == "alpn") {
    return std::uint16_t{1};
  }
  if (name == "no-default-alpn") {
    return std::uint16_t{2};
  }
  if (name == "port") {
    return std::uint16_t{3};
  }
  if (name == "ipv4hint") {
    return std::uint16_t{4};
  }
  if (name == "ech") {
    return std::uint16_t{5};
  }
  if (name == "ipv6hint") {
    return std::uint16_t{6};
  }
  if (name.starts_with("key") && name.size() > 3) {
    return parse_u16_sv(name.substr(3));
  }
  return std::nullopt;
}

[[nodiscard]] Result<std::size_t> encode_mx_rdata(std::string_view value, std::span<std::byte> out) noexcept {
  std::string_view rest = trim_ws_sv(value);
  const std::string_view pref_sv = next_ws_token(rest);
  const std::string_view target_sv = next_ws_token(rest);
  if (pref_sv.empty() || target_sv.empty() || !next_ws_token(rest).empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid MX value in dnsrewrite"});
  }
  const auto pref = parse_u16_sv(pref_sv);
  if (!pref.has_value()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid MX preference in dnsrewrite"});
  }
  if (out.size() < 2U) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for MX"});
  }
  write_u16_be(out, 0, *pref);
  const auto name_res = encode_dns_name_wire(target_sv, out.subspan(2));
  if (!name_res) {
    return std::unexpected(name_res.error());
  }
  return 2U + *name_res;
}

struct EncodedSvcParam {
  std::uint16_t key{0};
  std::uint16_t len{0};
  std::array<std::byte, 256> data{};
};

[[nodiscard]] Result<std::uint16_t> encode_svcb_alpn(std::string_view val_sv, std::span<std::byte> dst) noexcept {
  std::size_t w = 0;
  std::size_t pos = 0;
  while (pos <= val_sv.size()) {
    const std::size_t comma = val_sv.find(',', pos);
    const std::size_t end = (comma == std::string_view::npos) ? val_sv.size() : comma;
    const std::string_view proto = val_sv.substr(pos, end - pos);
    if (proto.empty() || proto.size() > 255U || w + 1U + proto.size() > dst.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid SVCB/HTTPS alpn"});
    }
    dst[w++] = static_cast<std::byte>(proto.size());
    std::memcpy(dst.data() + w, proto.data(), proto.size());
    w += proto.size();
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  return static_cast<std::uint16_t>(w);
}

[[nodiscard]] Result<std::uint16_t> encode_svcb_ip_hint(std::string_view val_sv, int family, std::size_t addr_len,
                                                        std::span<std::byte> dst) noexcept {
  std::size_t w = 0;
  std::size_t pos = 0;
  std::array<char, 64> ip_cstr{};
  while (pos <= val_sv.size()) {
    const std::size_t comma = val_sv.find(',', pos);
    const std::size_t end = (comma == std::string_view::npos) ? val_sv.size() : comma;
    const std::string_view ip_sv = val_sv.substr(pos, end - pos);
    if (ip_sv.empty() || ip_sv.size() >= ip_cstr.size() || w + addr_len > dst.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid SVCB/HTTPS ip hint"});
    }
    std::memcpy(ip_cstr.data(), ip_sv.data(), ip_sv.size());
    ip_cstr[ip_sv.size()] = '\0';
    if (::inet_pton(family, ip_cstr.data(), dst.data() + w) != 1) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid SVCB/HTTPS ip hint IP"});
    }
    w += addr_len;
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  return static_cast<std::uint16_t>(w);
}

[[nodiscard]] Result<std::uint16_t> encode_svcb_mandatory(std::string_view val_sv, std::span<std::byte> dst) noexcept {
  std::array<std::uint16_t, 16> keys{};
  std::size_t count = 0;
  std::size_t pos = 0;
  while (pos <= val_sv.size()) {
    const std::size_t comma = val_sv.find(',', pos);
    const std::size_t end = (comma == std::string_view::npos) ? val_sv.size() : comma;
    const auto sub_id = svcb_param_key_id(val_sv.substr(pos, end - pos));
    if (!sub_id.has_value() || count >= keys.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid SVCB/HTTPS mandatory"});
    }
    keys[count++] = *sub_id;
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  std::sort(keys.begin(), keys.begin() + static_cast<std::ptrdiff_t>(count));
  for (std::size_t i = 0; i < count; ++i) {
    write_u16_be(dst, i * 2U, keys[i]);
  }
  return static_cast<std::uint16_t>(count * 2U);
}

[[nodiscard]] Result<EncodedSvcParam> encode_svcb_param(std::string_view token) noexcept {
  const std::size_t eq = token.find('=');
  const std::string_view key_sv = (eq == std::string_view::npos) ? token : token.substr(0, eq);
  std::string_view val_sv = (eq == std::string_view::npos) ? std::string_view{} : token.substr(eq + 1);
  if (val_sv.size() >= 2 &&
      ((val_sv.front() == '"' && val_sv.back() == '"') || (val_sv.front() == '\'' && val_sv.back() == '\''))) {
    val_sv = val_sv.substr(1, val_sv.size() - 2);
  }

  const auto key_id = svcb_param_key_id(key_sv);
  if (!key_id.has_value()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unknown SVCB/HTTPS param in dnsrewrite"});
  }

  EncodedSvcParam param{};
  param.key = *key_id;

  if (*key_id == 2U) { // no-default-alpn
    if (eq != std::string_view::npos && !val_sv.empty()) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "no-default-alpn must not have a value"});
    }
    param.len = 0;
    return param;
  }

  if (eq == std::string_view::npos) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "missing SVCB/HTTPS param value"});
  }

  if (*key_id == 3U) { // port
    const auto port = parse_u16_sv(val_sv);
    if (!port.has_value()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid SVCB/HTTPS port"});
    }
    write_u16_be(param.data, 0, *port);
    param.len = 2;
    return param;
  }

  Result<std::uint16_t> encoded_len = 0U;
  if (*key_id == 1U) {
    encoded_len = encode_svcb_alpn(val_sv, param.data);
  } else if (*key_id == 4U) {
    encoded_len = encode_svcb_ip_hint(val_sv, AF_INET, 4U, param.data);
  } else if (*key_id == 6U) {
    encoded_len = encode_svcb_ip_hint(val_sv, AF_INET6, 16U, param.data);
  } else if (*key_id == 0U) {
    encoded_len = encode_svcb_mandatory(val_sv, param.data);
  } else {
    if (val_sv.size() > param.data.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "SVCB/HTTPS param value too large"});
    }
    std::memcpy(param.data.data(), val_sv.data(), val_sv.size());
    param.len = static_cast<std::uint16_t>(val_sv.size());
    return param;
  }

  if (!encoded_len) {
    return std::unexpected(encoded_len.error());
  }
  param.len = *encoded_len;
  return param;
}

[[nodiscard]] Result<std::size_t> encode_svcb_rdata(std::string_view value, std::span<std::byte> out) noexcept {
  std::string_view rest = trim_ws_sv(value);
  const std::string_view prio_sv = next_ws_token(rest);
  const std::string_view target_sv = next_ws_token(rest);
  if (prio_sv.empty() || target_sv.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid SVCB/HTTPS value in dnsrewrite"});
  }
  const auto prio = parse_u16_sv(prio_sv);
  if (!prio.has_value()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid SVCB/HTTPS priority"});
  }
  if (out.size() < 2U) {
    return std::unexpected(Error{
        .code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for SVCB/HTTPS"});
  }
  write_u16_be(out, 0, *prio);
  const auto name_res = encode_dns_name_wire(target_sv, out.subspan(2));
  if (!name_res) {
    return std::unexpected(name_res.error());
  }
  std::size_t written = 2U + *name_res;

  std::array<EncodedSvcParam, 8> params{};
  std::size_t param_count = 0;
  while (true) {
    const std::string_view tok = next_ws_token(rest);
    if (tok.empty()) {
      break;
    }
    if (param_count >= params.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "too many SVCB/HTTPS params"});
    }
    const auto p_res = encode_svcb_param(tok);
    if (!p_res) {
      return std::unexpected(p_res.error());
    }
    params[param_count++] = *p_res;
  }

  std::sort(params.begin(), params.begin() + static_cast<std::ptrdiff_t>(param_count),
            [](const EncodedSvcParam &a, const EncodedSvcParam &b) noexcept { return a.key < b.key; });

  for (std::size_t i = 0; i < param_count; ++i) {
    if (i > 0 && params[i].key == params[i - 1].key) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "duplicate SVCB/HTTPS param key"});
    }
    if (written + 4U + params[i].len > out.size()) {
      return std::unexpected(Error{
          .code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for SVCB params"});
    }
    write_u16_be(out, written, params[i].key);
    write_u16_be(out, written + 2, params[i].len);
    if (params[i].len > 0) {
      std::memcpy(out.data() + written + 4, params[i].data.data(), params[i].len);
    }
    written += 4U + params[i].len;
  }
  return written;
}

[[nodiscard]] Result<std::size_t> encode_rewrite_rdata(const DnsRewriteSpec &spec, std::span<std::byte> out) noexcept {
  if (spec.rrtype == kDnsTypeA) {
    if (out.size() < 4U) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for A"});
    }
    if (::inet_pton(AF_INET, spec.value.c_str(), out.data()) != 1) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IPv4 address in dnsrewrite"});
    }
    return 4U;
  }
  if (spec.rrtype == kDnsTypeAaaa) {
    if (out.size() < 16U) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for AAAA"});
    }
    if (::inet_pton(AF_INET6, spec.value.c_str(), out.data()) != 1) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IPv6 address in dnsrewrite"});
    }
    return 16U;
  }
  if (spec.rrtype == kDnsTypeCname || spec.rrtype == kDnsTypePtr) {
    return encode_dns_name_wire(spec.value, out);
  }
  if (spec.rrtype == kDnsTypeTxt) {
    return encode_txt_rdata(spec.value, out);
  }
  if (spec.rrtype == kDnsTypeMx) {
    return encode_mx_rdata(spec.value, out);
  }
  if (spec.rrtype == kDnsTypeSvcb || spec.rrtype == kDnsTypeHttps) {
    return encode_svcb_rdata(spec.value, out);
  }
  return std::unexpected(
      Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unsupported rrtype in dnsrewrite"});
}

[[nodiscard]] bool is_public_ipv4_octets(std::uint8_t b0, std::uint8_t b1) noexcept {
  if (b0 == 0 || b0 == 10 || b0 == 127 || b0 >= 224) {
    return false;
  }
  if (b0 == 100 && (b1 & 0xC0U) == 64U) {
    return false;
  }
  if (b0 == 169 && b1 == 254) {
    return false;
  }
  if (b0 == 172 && (b1 & 0xF0U) == 16U) {
    return false;
  }
  if (b0 == 192 && b1 == 168) {
    return false;
  }
  return true;
}

[[nodiscard]] bool is_v4_mapped_v6(const std::array<std::uint8_t, 16> &ip_bytes) noexcept {
  for (std::size_t i = 0; i < 10; ++i) {
    if (ip_bytes[i] != 0) {
      return false;
    }
  }
  return ip_bytes[10] == 0xFFU && ip_bytes[11] == 0xFFU;
}

[[nodiscard]] bool is_all_zero_v6(const std::array<std::uint8_t, 16> &ip_bytes) noexcept {
  return std::ranges::all_of(ip_bytes, [](std::uint8_t b) noexcept { return b == 0; });
}

[[nodiscard]] bool is_loopback_v6(const std::array<std::uint8_t, 16> &ip_bytes) noexcept {
  for (std::size_t i = 0; i < 15; ++i) {
    if (ip_bytes[i] != 0) {
      return false;
    }
  }
  return ip_bytes[15] == 1;
}

[[nodiscard]] constexpr std::size_t ecs_addr_byte_len(std::uint8_t prefix_len) noexcept {
  return (static_cast<std::size_t>(prefix_len) + 7U) / 8U;
}

void mask_ecs_addr(std::array<std::uint8_t, 16> &addr, std::size_t max_bytes, std::uint8_t prefix_len) noexcept {
  const std::size_t full_bytes = static_cast<std::size_t>(prefix_len) / 8U;
  const auto rem_bits = static_cast<std::uint8_t>(prefix_len % 8U);
  std::size_t zero_from = full_bytes;
  if (rem_bits > 0 && full_bytes < max_bytes) {
    const auto mask = static_cast<std::uint8_t>((0xFFU << (8U - rem_bits)) & 0xFFU);
    addr[full_bytes] = static_cast<std::uint8_t>(addr[full_bytes] & mask);
    zero_from = full_bytes + 1U;
  }
  for (std::size_t i = zero_from; i < addr.size(); ++i) {
    addr[i] = 0;
  }
}

[[nodiscard]] std::uint8_t ecs_max_prefix(std::uint16_t family) noexcept {
  return (family == kEdnsFamilyIpv6) ? std::uint8_t{128} : std::uint8_t{32};
}

[[nodiscard]] Status find_opt_rr_validated(std::span<const std::byte> wire, DnsHeader &hdr,
                                           std::optional<ParsedRrHeader> &opt_out,
                                           std::size_t &parsed_end_out) noexcept {
  if (const auto st = parse_dns_header(wire, hdr); !st) {
    return st;
  }
  std::size_t offset = kDnsHeaderSize;
  if (const auto st = skip_questions(wire, hdr.qdcount, offset); !st) {
    return st;
  }
  const auto skip_count = static_cast<std::uint32_t>(hdr.ancount) + static_cast<std::uint32_t>(hdr.nscount);
  for (std::uint32_t i = 0; i < skip_count; ++i) {
    ParsedRrHeader rr{};
    if (const auto st = parse_rr_header(wire, offset, rr); !st) {
      return st;
    }
    offset = rr.next_offset;
  }
  opt_out.reset();
  for (std::uint16_t i = 0; i < hdr.arcount; ++i) {
    ParsedRrHeader rr{};
    if (const auto st = parse_rr_header(wire, offset, rr); !st) {
      return st;
    }
    if (rr.type == kDnsTypeOpt && !opt_out.has_value()) {
      opt_out = rr;
    }
    offset = rr.next_offset;
  }
  parsed_end_out = offset;
  return {};
}

void append_ecs_option_bytes(const EcsSubnet &ecs, std::vector<std::byte> &out) {
  const std::size_t addr_len = ecs_addr_byte_len(ecs.source_prefix_len);
  const auto opt_len = static_cast<std::uint16_t>(4U + addr_len);
  const std::size_t base = out.size();
  out.resize(base + 4U + opt_len);
  const std::span<std::byte> dst(out.data() + base, 4U + opt_len);
  write_u16_be(dst, 0, kEdnsOptionEcs);
  write_u16_be(dst, 2, opt_len);
  write_u16_be(dst, 4, ecs.family);
  dst[6] = static_cast<std::byte>(ecs.source_prefix_len);
  dst[7] = static_cast<std::byte>(ecs.scope_prefix_len);
  if (addr_len > 0) {
    std::array<std::uint8_t, 16> masked = ecs.addr;
    mask_ecs_addr(masked, (ecs.family == kEdnsFamilyIpv6) ? 16U : 4U, ecs.source_prefix_len);
    std::memcpy(dst.data() + 8, masked.data(), addr_len);
  }
}

[[nodiscard]] Status copy_opt_options_without_ecs(std::span<const std::byte> rdata, std::vector<std::byte> &out) {
  std::size_t pos = 0;
  while (pos < rdata.size()) {
    if (pos + 4U > rdata.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated EDNS option header"});
    }
    const std::uint16_t code = read_u16_be(rdata, pos);
    const std::uint16_t len = read_u16_be(rdata, pos + 2U);
    if (pos + 4U + len > rdata.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated EDNS option data"});
    }
    if (code != kEdnsOptionEcs) {
      const auto slice = rdata.subspan(pos, 4U + len);
      out.insert(out.end(), slice.begin(), slice.end());
    }
    pos += 4U + len;
  }
  return {};
}

[[nodiscard]] Result<EcsSubnet> parse_ecs_option_data(std::span<const std::byte> data) noexcept {
  if (data.size() < 4U) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated ECS option payload"});
  }
  const std::uint16_t family = read_u16_be(data, 0);
  if (family != kEdnsFamilyIpv4 && family != kEdnsFamilyIpv6) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unsupported ECS address family"});
  }
  const std::uint8_t src_prefix = u8_at(data, 2);
  const std::uint8_t scope_prefix = u8_at(data, 3);
  const std::uint8_t max_prefix = ecs_max_prefix(family);
  if (src_prefix > max_prefix || scope_prefix > max_prefix) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "ECS prefix length out of range"});
  }
  const std::size_t addr_len = ecs_addr_byte_len(src_prefix);
  if (data.size() != 4U + addr_len) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "ECS option address length mismatch"});
  }
  EcsSubnet ecs{};
  ecs.family = family;
  ecs.source_prefix_len = src_prefix;
  ecs.scope_prefix_len = scope_prefix;
  if (addr_len > 0) {
    std::memcpy(ecs.addr.data(), data.data() + 4U, addr_len);
  }
  mask_ecs_addr(ecs.addr, (family == kEdnsFamilyIpv6) ? 16U : 4U, src_prefix);
  return ecs;
}

struct ResponseBudgetScan {
  std::size_t best_end{0};
  std::uint16_t best_an{0};
  std::uint16_t best_ns{0};
  std::uint16_t best_ar{0};
  bool truncated{false};
  bool ar_overflow{false};
  std::uint8_t opt_ext_rcode{0};
};

[[nodiscard]] Status scan_section_within_budget(std::span<const std::byte> wire, std::uint16_t count,
                                                std::size_t body_budget, std::size_t &offset, std::size_t &best_end,
                                                std::uint16_t &best_count, bool &truncated) noexcept {
  for (std::uint16_t i = 0; i < count; ++i) {
    ParsedRrHeader rr{};
    if (const auto st = parse_rr_header(wire, offset, rr); !st) {
      return st;
    }
    if (rr.type == kDnsTypeOpt) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "OPT RR outside Additional section"});
    }
    if (!truncated && rr.next_offset <= body_budget) {
      best_end = rr.next_offset;
      ++best_count;
    } else {
      truncated = true;
    }
    offset = rr.next_offset;
  }
  return {};
}

[[nodiscard]] Result<ResponseBudgetScan> scan_response_rrs(std::span<const std::byte> wire, const DnsHeader &hdr,
                                                           std::size_t questions_end,
                                                           std::size_t body_budget) noexcept {
  ResponseBudgetScan scan{.best_end = questions_end};
  std::size_t offset = questions_end;
  if (const auto st = scan_section_within_budget(wire, hdr.ancount, body_budget, offset, scan.best_end, scan.best_an,
                                                 scan.truncated);
      !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = scan_section_within_budget(wire, hdr.nscount, body_budget, offset, scan.best_end, scan.best_ns,
                                                 scan.truncated);
      !st) {
    return std::unexpected(st.error());
  }

  bool seen_opt = false;
  for (std::uint16_t i = 0; i < hdr.arcount; ++i) {
    ParsedRrHeader rr{};
    if (const auto st = parse_rr_header(wire, offset, rr); !st) {
      return std::unexpected(st.error());
    }
    if (rr.type == kDnsTypeOpt) {
      if (!seen_opt) {
        seen_opt = true;
        scan.opt_ext_rcode = static_cast<std::uint8_t>((rr.ttl >> 24U) & 0xFFU);
      }
    } else if (!seen_opt) {
      if (!scan.truncated && !scan.ar_overflow && rr.next_offset <= body_budget) {
        scan.best_end = rr.next_offset;
        ++scan.best_ar;
      } else {
        scan.ar_overflow = true;
      }
    }
    offset = rr.next_offset;
  }
  return scan;
}

} // namespace NXDROP_TU
} // namespace

std::uint64_t EcsSubnet::cache_key_hash() const noexcept {
  if (!valid()) {
    return 0;
  }
  std::uint64_t h = 14695981039346656037ULL;
  const auto mix = [&h](std::uint8_t b) noexcept {
    h ^= static_cast<std::uint64_t>(b);
    h *= 1099511628211ULL;
  };
  mix(static_cast<std::uint8_t>(family >> 8U));
  mix(static_cast<std::uint8_t>(family & 0xFFU));
  mix(source_prefix_len);
  const std::size_t addr_len = (family == kEdnsFamilyIpv6) ? 16U : 4U;
  std::array<std::uint8_t, 16> masked = addr;
  NXDROP_TU::mask_ecs_addr(masked, addr_len, source_prefix_len);
  for (std::size_t i = 0; i < addr_len; ++i) {
    mix(masked[i]);
  }
  return (h == 0) ? 1ULL : h;
}

bool is_public_routable_ip(const std::array<std::uint8_t, 16> &ip_bytes, bool is_v6) noexcept {
  if (!is_v6) {
    return NXDROP_TU::is_public_ipv4_octets(ip_bytes[0], ip_bytes[1]);
  }
  if (NXDROP_TU::is_all_zero_v6(ip_bytes) || NXDROP_TU::is_loopback_v6(ip_bytes)) {
    return false;
  }
  if (NXDROP_TU::is_v4_mapped_v6(ip_bytes)) {
    return NXDROP_TU::is_public_ipv4_octets(ip_bytes[12], ip_bytes[13]);
  }
  if ((ip_bytes[0] & 0xFEU) == 0xFCU) {
    return false;
  }
  if (ip_bytes[0] == 0xFEU && (ip_bytes[1] & 0xC0U) == 0x80U) {
    return false;
  }
  return ip_bytes[0] != 0xFFU;
}

EcsSubnet make_ecs_subnet(const std::array<std::uint8_t, 16> &ip_bytes, bool is_v6, std::uint8_t prefix_len) noexcept {
  const std::uint8_t max_prefix = is_v6 ? std::uint8_t{128} : std::uint8_t{32};
  const std::uint8_t clamped = std::min(prefix_len, max_prefix);
  const std::size_t max_bytes = is_v6 ? 16U : 4U;

  EcsSubnet ecs{};
  ecs.family = is_v6 ? kEdnsFamilyIpv6 : kEdnsFamilyIpv4;
  ecs.source_prefix_len = clamped;
  ecs.scope_prefix_len = 0;
  std::memcpy(ecs.addr.data(), ip_bytes.data(), max_bytes);
  NXDROP_TU::mask_ecs_addr(ecs.addr, max_bytes, clamped);
  return ecs;
}

Status attach_edns_client_subnet(std::span<const std::byte> query_wire, const EcsSubnet &ecs,
                                 std::vector<std::byte> &out) {
  if (!ecs.valid() || ecs.source_prefix_len > NXDROP_TU::ecs_max_prefix(ecs.family)) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid EcsSubnet for ECS attach"});
  }

  DnsHeader hdr{};
  std::optional<NXDROP_TU::ParsedRrHeader> opt_rr;
  std::size_t parsed_end = 0;
  if (const auto st = NXDROP_TU::find_opt_rr_validated(query_wire, hdr, opt_rr, parsed_end); !st) {
    return st;
  }

  out.clear();
  const std::size_t ecs_opt_size = 8U + NXDROP_TU::ecs_addr_byte_len(ecs.source_prefix_len);

  if (!opt_rr.has_value()) {
    if (hdr.arcount == 65535U) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "DNS ARCOUNT overflow"});
    }
    if (parsed_end < query_wire.size()) {
      DnsHeader trimmed_hdr{};
      std::optional<NXDROP_TU::ParsedRrHeader> trimmed_opt;
      std::size_t trimmed_end = 0;
      if (const auto st = NXDROP_TU::find_opt_rr_validated(query_wire.subspan(0, parsed_end), trimmed_hdr, trimmed_opt,
                                                           trimmed_end);
          !st) {
        return st;
      }
    }
    out.reserve(parsed_end + 11U + ecs_opt_size);
    out.insert(out.end(), query_wire.begin(), query_wire.begin() + static_cast<std::ptrdiff_t>(parsed_end));
    NXDROP_TU::write_u16_be(out, 10, static_cast<std::uint16_t>(hdr.arcount + 1U));

    const std::size_t opt_off = out.size();
    out.resize(opt_off + 11U);
    out[opt_off] = std::byte{0}; // root owner
    const std::span<std::byte> opt_hdr(out.data() + opt_off + 1U, 10U);
    NXDROP_TU::write_u16_be(opt_hdr, 0, kDnsTypeOpt);
    NXDROP_TU::write_u16_be(opt_hdr, 2, kDefaultEdnsUdpSize);
    NXDROP_TU::write_u32_be(opt_hdr, 4, 0U);
    NXDROP_TU::write_u16_be(opt_hdr, 8, static_cast<std::uint16_t>(ecs_opt_size));
    NXDROP_TU::append_ecs_option_bytes(ecs, out);
    return {};
  }

  out.reserve(parsed_end + ecs_opt_size);
  out.insert(out.end(), query_wire.begin(), query_wire.begin() + static_cast<std::ptrdiff_t>(opt_rr->rdata_offset));

  const std::size_t new_rdata_start = out.size();
  const auto existing_rdata = query_wire.subspan(opt_rr->rdata_offset, opt_rr->rdlength);
  if (const auto st = NXDROP_TU::copy_opt_options_without_ecs(existing_rdata, out); !st) {
    out.clear();
    return st;
  }
  NXDROP_TU::append_ecs_option_bytes(ecs, out);

  const std::size_t new_rdlen = out.size() - new_rdata_start;
  if (new_rdlen > 65535U) {
    out.clear();
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "EDNS OPT RDATA exceeds 65535 bytes"});
  }
  NXDROP_TU::write_u16_be(out, opt_rr->rdata_offset - 2U, static_cast<std::uint16_t>(new_rdlen));

  if (opt_rr->next_offset < parsed_end) {
    out.insert(out.end(), query_wire.begin() + static_cast<std::ptrdiff_t>(opt_rr->next_offset),
               query_wire.begin() + static_cast<std::ptrdiff_t>(parsed_end));
  }
  DnsHeader out_hdr{};
  std::optional<NXDROP_TU::ParsedRrHeader> out_opt;
  std::size_t out_end = 0;
  if (const auto st = NXDROP_TU::find_opt_rr_validated(out, out_hdr, out_opt, out_end); !st || !out_opt.has_value()) {
    out.clear();
    return std::unexpected(
        st ? Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "modified EDNS packet missing OPT RR"}
           : st.error());
  }
  return {};
}

Result<std::optional<EcsSubnet>> extract_edns_client_subnet(std::span<const std::byte> wire) noexcept {
  DnsHeader hdr{};
  std::optional<NXDROP_TU::ParsedRrHeader> opt_rr;
  std::size_t parsed_end = 0;
  if (const auto st = NXDROP_TU::find_opt_rr_validated(wire, hdr, opt_rr, parsed_end); !st) {
    return std::unexpected(st.error());
  }
  if (!opt_rr.has_value()) {
    return std::optional<EcsSubnet>{std::nullopt};
  }

  const auto rdata = wire.subspan(opt_rr->rdata_offset, opt_rr->rdlength);
  std::size_t pos = 0;
  while (pos < rdata.size()) {
    if (pos + 4U > rdata.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated EDNS option header"});
    }
    const std::uint16_t code = NXDROP_TU::read_u16_be(rdata, pos);
    const std::uint16_t len = NXDROP_TU::read_u16_be(rdata, pos + 2U);
    if (pos + 4U + len > rdata.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated EDNS option data"});
    }
    if (code == kEdnsOptionEcs) {
      const auto ecs = NXDROP_TU::parse_ecs_option_data(rdata.subspan(pos + 4U, len));
      if (!ecs) {
        return std::unexpected(ecs.error());
      }
      return std::optional<EcsSubnet>{*ecs};
    }
    pos += 4U + len;
  }
  return std::optional<EcsSubnet>{std::nullopt};
}

Result<std::size_t> strip_dns_opt_records(std::span<const std::byte> wire, std::span<std::byte> out,
                                          std::uint8_t *ext_rcode_out) noexcept {
  DnsHeader hdr{};
  if (const auto st = parse_dns_header(wire, hdr); !st) {
    return std::unexpected(st.error());
  }

  std::size_t offset = kDnsHeaderSize;
  if (const auto st = NXDROP_TU::skip_questions(wire, hdr.qdcount, offset); !st) {
    return std::unexpected(st.error());
  }

  const auto skip_count = static_cast<std::uint32_t>(hdr.ancount) + static_cast<std::uint32_t>(hdr.nscount);
  for (std::uint32_t i = 0; i < skip_count; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(wire, offset, rr); !st) {
      return std::unexpected(st.error());
    }
    if (rr.type == kDnsTypeOpt) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "OPT RR outside Additional section"});
    }
    offset = rr.next_offset;
  }

  std::size_t prefix_end = offset;
  std::uint16_t kept_ar_count = 0;
  bool seen_opt = false;
  std::uint8_t ext_rcode = 0;
  for (std::uint16_t i = 0; i < hdr.arcount; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(wire, offset, rr); !st) {
      return std::unexpected(st.error());
    }
    if (rr.type == kDnsTypeOpt) {
      if (!seen_opt) {
        seen_opt = true;
        ext_rcode = static_cast<std::uint8_t>((rr.ttl >> 24U) & 0xFFU);
      }
    } else if (!seen_opt) {
      prefix_end = rr.next_offset;
      ++kept_ar_count;
    }
    offset = rr.next_offset;
  }

  if (out.size() < prefix_end) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for DNS"});
  }
  if (out.data() != wire.data()) {
    std::memmove(out.data(), wire.data(), prefix_end);
  }
  NXDROP_TU::write_u16_be(out, 10, kept_ar_count);
  if (ext_rcode_out != nullptr) {
    *ext_rcode_out = ext_rcode;
  }
  return prefix_end;
}

Result<std::size_t> shape_dns_response(std::span<const std::byte> response_wire, const DnsQuestion &question,
                                       std::span<std::byte> out, const ResponseShapeOptions &opts) noexcept {
  DnsHeader hdr{};
  if (const auto st = parse_dns_header(response_wire, hdr); !st) {
    return std::unexpected(st.error());
  }

  std::size_t offset = kDnsHeaderSize;
  if (const auto st = NXDROP_TU::skip_questions(response_wire, hdr.qdcount, offset); !st) {
    return std::unexpected(st.error());
  }
  const std::size_t questions_end = offset;

  bool emit_opt = question.has_edns && opts.emit_edns_opt;
  const std::size_t max_total =
      opts.is_tcp ? out.size() : std::min(out.size(), question.effective_udp_payload_size(opts.max_udp_payload));

  if (questions_end > max_total) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "DNS question exceeds payload limit"});
  }
  if (emit_opt && kEdnsOptHeaderSize > max_total - questions_end) {
    emit_opt = false;
  }

  auto scan_res =
      NXDROP_TU::scan_response_rrs(response_wire, hdr, questions_end, max_total - (emit_opt ? kEdnsOptHeaderSize : 0U));
  if (!scan_res) {
    return std::unexpected(scan_res.error());
  }
  if (opts.is_tcp && emit_opt && (scan_res->truncated || scan_res->ar_overflow)) {
    emit_opt = false;
    scan_res = NXDROP_TU::scan_response_rrs(response_wire, hdr, questions_end, max_total);
    if (!scan_res) {
      return std::unexpected(scan_res.error());
    }
  }
  const NXDROP_TU::ResponseBudgetScan &scan = *scan_res;

  if (opts.is_tcp && (scan.truncated || scan.ar_overflow)) {
    return std::unexpected(Error{
        .code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "TCP DNS response exceeds output buffer"});
  }
  if (emit_opt && scan.best_ar == 65535U) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "DNS ARCOUNT overflow"});
  }

  if (out.data() != response_wire.data()) {
    std::memmove(out.data(), response_wire.data(), scan.best_end);
  }

  std::uint32_t out_flags = hdr.flags;
  if (scan.truncated) {
    out_flags |= kDnsFlagTc;
  }
  if (!question.dnssec_ok && (question.flags & kDnsFlagAd) == 0U) {
    out_flags &= ~static_cast<std::uint32_t>(kDnsFlagAd);
  }
  if (!emit_opt && scan.opt_ext_rcode != 0U) {
    out_flags = (out_flags & ~static_cast<std::uint32_t>(kDnsRcodeMask)) | kDnsRcodeServFail;
  }
  NXDROP_TU::write_u16_be(out, 0, question.id);
  NXDROP_TU::write_u16_be(out, 2, static_cast<std::uint16_t>(out_flags));
  NXDROP_TU::write_u16_be(out, 6, scan.best_an);
  NXDROP_TU::write_u16_be(out, 8, scan.best_ns);
  NXDROP_TU::write_u16_be(out, 10, static_cast<std::uint16_t>(scan.best_ar + (emit_opt ? 1U : 0U)));

  if (emit_opt) {
    out[scan.best_end] = std::byte{0};
    const std::span<std::byte> opt_hdr = out.subspan(scan.best_end + 1U, 10U);
    NXDROP_TU::write_u16_be(opt_hdr, 0, kDnsTypeOpt);
    NXDROP_TU::write_u16_be(opt_hdr, 2, opts.server_edns_udp_size);
    const std::uint32_t opt_ttl =
        (static_cast<std::uint32_t>(scan.opt_ext_rcode) << 24U) | (question.dnssec_ok ? kEdnsDoBit : 0U);
    NXDROP_TU::write_u32_be(opt_hdr, 4, opt_ttl);
    NXDROP_TU::write_u16_be(opt_hdr, 8, 0U);
    return scan.best_end + kEdnsOptHeaderSize;
  }
  return scan.best_end;
}

Status parse_dns_header(std::span<const std::byte> wire, DnsHeader &out) noexcept {
  if (wire.size() < kDnsHeaderSize) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "DNS packet shorter than 12-byte header"});
  }
  out.id = NXDROP_TU::read_u16_be(wire, 0);
  out.flags = NXDROP_TU::read_u16_be(wire, 2);
  out.qdcount = NXDROP_TU::read_u16_be(wire, 4);
  out.ancount = NXDROP_TU::read_u16_be(wire, 6);
  out.nscount = NXDROP_TU::read_u16_be(wire, 8);
  out.arcount = NXDROP_TU::read_u16_be(wire, 10);
  return {};
}

Status parse_dns_query(std::span<const std::byte> wire, DnsQuestion &out) noexcept {
  DnsHeader hdr{};
  if (const auto st = parse_dns_header(wire, hdr); !st) {
    return st;
  }
  if ((hdr.flags & kDnsFlagQr) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected DNS query (QR=0)"});
  }
  if (hdr.qdcount == 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "DNS query has zero questions"});
  }

  out = DnsQuestion{};
  out.id = hdr.id;
  out.flags = hdr.flags;

  std::size_t offset = kDnsHeaderSize;
  if (const auto st = NXDROP_TU::decode_dns_name(wire, offset, out.qname_buf.data(), out.qname_buf.size() - 1,
                                                 &out.qname_len, offset);
      !st) {
    return st;
  }
  out.qname_buf[out.qname_len] = '\0';

  if (offset + 4 > wire.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated DNS question fields"});
  }
  out.qtype = NXDROP_TU::read_u16_be(wire, offset);
  out.qclass = NXDROP_TU::read_u16_be(wire, offset + 2);
  offset += 4;
  out.question_end_offset = static_cast<std::uint16_t>(offset);

  if (hdr.qdcount > 1) {
    if (const auto st = NXDROP_TU::skip_questions(wire, static_cast<std::uint16_t>(hdr.qdcount - 1), offset); !st) {
      return st;
    }
  }

  const auto skip_count = static_cast<std::uint32_t>(hdr.ancount) + static_cast<std::uint32_t>(hdr.nscount);
  for (std::uint32_t i = 0; i < skip_count; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(wire, offset, rr); !st) {
      return st;
    }
    offset = rr.next_offset;
  }

  for (std::uint16_t i = 0; i < hdr.arcount; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(wire, offset, rr); !st) {
      return st;
    }
    if (rr.type == kDnsTypeOpt && !out.has_edns) {
      out.has_edns = true;
      out.edns_udp_size = rr.rr_class;
      out.dnssec_ok = (rr.ttl & kEdnsDoBit) != 0;
    }
    offset = rr.next_offset;
  }

  return {};
}

Result<std::size_t> build_blocked_response(std::span<const std::byte> query_wire, const DnsQuestion &q, BlockMode mode,
                                           std::span<std::byte> out) noexcept {
  return build_blocked_response(query_wire, q, BlockResponseConfig{.mode = mode}, out);
}

Result<std::size_t> build_blocked_response(std::span<const std::byte> query_wire, const DnsQuestion &q,
                                           const BlockResponseConfig &cfg, std::span<std::byte> out) noexcept {
  if (q.question_end_offset < kDnsHeaderSize || q.question_end_offset > query_wire.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid question_end_offset"});
  }

  const std::size_t base_len = q.question_end_offset;
  std::size_t answer_len = 0;
  std::uint16_t ancount = 0;
  std::uint16_t rcode = kDnsRcodeNoError;
  std::uint16_t rdlen = 0;
  std::array<std::byte, 16> rdata{};

  if (cfg.mode == BlockMode::NullIp) {
    if (q.qclass == kDnsClassIn && q.qtype == kDnsTypeA) {
      answer_len = 16; // 2-byte ptr + 10-byte RR hdr + 4-byte IPv4
      ancount = 1;
      rdlen = 4;
    } else if (q.qclass == kDnsClassIn && q.qtype == kDnsTypeAaaa) {
      answer_len = 28; // 2-byte ptr + 10-byte RR hdr + 16-byte IPv6
      ancount = 1;
      rdlen = 16;
    }
  } else if (cfg.mode == BlockMode::CustomIp) {
    if (q.qclass == kDnsClassIn && q.qtype == kDnsTypeA && !cfg.custom_ipv4.empty() &&
        ::inet_pton(AF_INET, cfg.custom_ipv4.c_str(), rdata.data()) == 1) {
      answer_len = 16;
      ancount = 1;
      rdlen = 4;
    } else if (q.qclass == kDnsClassIn && q.qtype == kDnsTypeAaaa && !cfg.custom_ipv6.empty() &&
               ::inet_pton(AF_INET6, cfg.custom_ipv6.c_str(), rdata.data()) == 1) {
      answer_len = 28;
      ancount = 1;
      rdlen = 16;
    }
  } else if (cfg.mode == BlockMode::NxDomain) {
    rcode = kDnsRcodeNxDomain;
  } else if (cfg.mode == BlockMode::Refused) {
    rcode = kDnsRcodeRefused;
  }

  const std::size_t total_len = base_len + answer_len;
  if (out.size() < total_len) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for reply"});
  }

  std::memcpy(out.data(), query_wire.data(), base_len);

  const std::uint32_t qflags = q.flags;
  const std::uint32_t opcode_rd = qflags & (static_cast<std::uint32_t>(kDnsFlagOpcodeMask) | kDnsFlagRd);
  const std::uint32_t rcode_bits = static_cast<std::uint32_t>(rcode) & kDnsRcodeMask;
  const auto resp_flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | opcode_rd |
                                                     static_cast<std::uint32_t>(kDnsFlagRa) | rcode_bits);
  NXDROP_TU::write_u16_be(out, 0, q.id);
  NXDROP_TU::write_u16_be(out, 2, resp_flags);
  NXDROP_TU::write_u16_be(out, 4, 1);
  NXDROP_TU::write_u16_be(out, 6, ancount);
  NXDROP_TU::write_u16_be(out, 8, 0);
  NXDROP_TU::write_u16_be(out, 10, 0);

  if (ancount == 1) {
    NXDROP_TU::write_u16_be(out, base_len, 0xC00CU); // pointer to QNAME at offset 12
    NXDROP_TU::write_u16_be(out, base_len + 2, q.qtype);
    NXDROP_TU::write_u16_be(out, base_len + 4, kDnsClassIn);
    NXDROP_TU::write_u32_be(out, base_len + 6, cfg.ttl_secs);
    NXDROP_TU::write_u16_be(out, base_len + 10, rdlen);
    std::memcpy(out.data() + base_len + 12, rdata.data(), rdlen);
  }

  return total_len;
}

Result<std::size_t> build_rewrite_response(std::span<const std::byte> query_wire, const DnsQuestion &q,
                                           std::span<const DnsRewriteSpec> specs, std::span<std::byte> out) noexcept {
  if (q.question_end_offset < kDnsHeaderSize || q.question_end_offset > query_wire.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid question_end_offset"});
  }
  if (specs.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "empty dnsrewrite specs"});
  }

  const std::size_t base_len = q.question_end_offset;
  if (out.size() < base_len) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for reply"});
  }

  std::uint16_t rcode = kDnsRcodeNoError;
  for (const DnsRewriteSpec &spec : specs) {
    if (spec.rcode != kDnsRcodeNoError) {
      rcode = spec.rcode;
      break;
    }
  }

  std::memcpy(out.data(), query_wire.data(), base_len);

  std::size_t write_pos = base_len;
  std::uint16_t ancount = 0;
  std::array<std::byte, 1024> rdata_buf{};

  if (rcode == kDnsRcodeNoError && q.qclass == kDnsClassIn) {
    for (const DnsRewriteSpec &spec : specs) {
      if (spec.rcode != kDnsRcodeNoError || spec.rrtype == 0) {
        continue;
      }
      if (spec.rrtype != q.qtype && spec.rrtype != kDnsTypeCname) {
        continue;
      }
      const auto rdata_res = NXDROP_TU::encode_rewrite_rdata(spec, rdata_buf);
      if (!rdata_res) {
        return std::unexpected(rdata_res.error());
      }
      const std::size_t rdlen = *rdata_res;
      if (write_pos + 12U + rdlen > out.size()) {
        return std::unexpected(Error{
            .code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for reply"});
      }
      NXDROP_TU::write_u16_be(out, write_pos, 0xC00CU);
      NXDROP_TU::write_u16_be(out, write_pos + 2, spec.rrtype);
      NXDROP_TU::write_u16_be(out, write_pos + 4, kDnsClassIn);
      NXDROP_TU::write_u32_be(out, write_pos + 6, kDefaultBlockedTtl);
      NXDROP_TU::write_u16_be(out, write_pos + 10, static_cast<std::uint16_t>(rdlen));
      std::memcpy(out.data() + write_pos + 12, rdata_buf.data(), rdlen);
      write_pos += 12U + rdlen;
      ++ancount;
    }
  }

  const std::uint32_t qflags = q.flags;
  const std::uint32_t opcode_rd = qflags & (static_cast<std::uint32_t>(kDnsFlagOpcodeMask) | kDnsFlagRd);
  const std::uint32_t rcode_bits = static_cast<std::uint32_t>(rcode) & kDnsRcodeMask;
  const auto resp_flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | opcode_rd |
                                                     static_cast<std::uint32_t>(kDnsFlagRa) | rcode_bits);
  NXDROP_TU::write_u16_be(out, 0, q.id);
  NXDROP_TU::write_u16_be(out, 2, resp_flags);
  NXDROP_TU::write_u16_be(out, 4, 1);
  NXDROP_TU::write_u16_be(out, 6, ancount);
  NXDROP_TU::write_u16_be(out, 8, 0);
  NXDROP_TU::write_u16_be(out, 10, 0);

  return write_pos;
}

Result<std::size_t> build_rewrite_response(std::span<const std::byte> query_wire, const DnsQuestion &q,
                                           const DnsRewriteSpec &spec, std::span<std::byte> out) noexcept {
  return build_rewrite_response(query_wire, q, std::span<const DnsRewriteSpec>(&spec, 1), out);
}

Result<std::uint32_t> extract_min_ttl(std::span<const std::byte> response_wire) noexcept {
  DnsHeader hdr{};
  if (const auto st = parse_dns_header(response_wire, hdr); !st) {
    return std::unexpected(st.error());
  }

  std::size_t offset = kDnsHeaderSize;
  if (const auto st = NXDROP_TU::skip_questions(response_wire, hdr.qdcount, offset); !st) {
    return std::unexpected(st.error());
  }

  const auto total_rrs = static_cast<std::uint32_t>(hdr.ancount) + static_cast<std::uint32_t>(hdr.nscount) +
                         static_cast<std::uint32_t>(hdr.arcount);
  bool found_rr = false;
  std::uint32_t min_ttl = 0;

  for (std::uint32_t i = 0; i < total_rrs; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(response_wire, offset, rr); !st) {
      return std::unexpected(st.error());
    }
    if (rr.type != kDnsTypeOpt) {
      min_ttl = found_rr ? std::min(min_ttl, rr.ttl) : rr.ttl;
      found_rr = true;
    }
    offset = rr.next_offset;
  }

  return found_rr ? min_ttl : 0U;
}

Status rewrite_response_id_and_ttl(std::span<std::byte> wire, std::uint16_t new_id, std::uint32_t elapsed_secs,
                                   std::optional<std::uint32_t> override_ttl) noexcept {
  const std::span<const std::byte> cwire(wire.data(), wire.size());
  DnsHeader hdr{};
  if (const auto st = parse_dns_header(cwire, hdr); !st) {
    return st;
  }

  std::size_t offset = kDnsHeaderSize;
  if (const auto st = NXDROP_TU::skip_questions(cwire, hdr.qdcount, offset); !st) {
    return st;
  }

  NXDROP_TU::write_u16_be(wire, 0, new_id);

  const auto total_rrs = static_cast<std::uint32_t>(hdr.ancount) + static_cast<std::uint32_t>(hdr.nscount) +
                         static_cast<std::uint32_t>(hdr.arcount);
  for (std::uint32_t i = 0; i < total_rrs; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(cwire, offset, rr); !st) {
      return st;
    }
    if (rr.type != kDnsTypeOpt) {
      const std::uint32_t decayed = rr.ttl > elapsed_secs ? rr.ttl - elapsed_secs : 0U;
      const std::uint32_t next_ttl = override_ttl.value_or(decayed);
      NXDROP_TU::write_u32_be(wire, rr.ttl_offset, next_ttl);
    }
    offset = rr.next_offset;
  }

  return {};
}

Status extract_cname_targets(std::span<const std::byte> response_wire, std::vector<std::string> &out) {
  DnsHeader hdr{};
  if (const auto st = parse_dns_header(response_wire, hdr); !st) {
    return st;
  }

  std::size_t offset = kDnsHeaderSize;
  if (const auto st = NXDROP_TU::skip_questions(response_wire, hdr.qdcount, offset); !st) {
    return st;
  }

  for (std::uint16_t i = 0; i < hdr.ancount; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(response_wire, offset, rr); !st) {
      return st;
    }
    if (rr.type == kDnsTypeCname) {
      std::array<char, kMaxDnsNameLen + 1> name_buf{};
      std::uint16_t name_len = 0;
      std::size_t rdata_end = 0;
      if (const auto st = NXDROP_TU::decode_dns_name(response_wire, rr.rdata_offset, name_buf.data(),
                                                     name_buf.size() - 1, &name_len, rdata_end);
          !st) {
        return st;
      }
      out.emplace_back(name_buf.data(), name_len);
    }
    offset = rr.next_offset;
  }

  return {};
}

Status extract_ptr_targets(std::span<const std::byte> response_wire, std::vector<std::string> &out) {
  DnsHeader hdr{};
  if (const auto st = parse_dns_header(response_wire, hdr); !st) {
    return st;
  }

  std::size_t offset = kDnsHeaderSize;
  if (const auto st = NXDROP_TU::skip_questions(response_wire, hdr.qdcount, offset); !st) {
    return st;
  }

  for (std::uint16_t i = 0; i < hdr.ancount; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(response_wire, offset, rr); !st) {
      return st;
    }
    if (rr.rr_class == kDnsClassIn && rr.type == kDnsTypePtr) {
      std::array<char, kMaxDnsNameLen + 1> name_buf{};
      std::uint16_t name_len = 0;
      std::size_t rdata_end = 0;
      if (const auto st = NXDROP_TU::decode_dns_name(response_wire, rr.rdata_offset, name_buf.data(),
                                                     name_buf.size() - 1, &name_len, rdata_end);
          !st) {
        return st;
      }
      if (name_len > 0) {
        out.emplace_back(name_buf.data(), name_len);
      }
    }
    offset = rr.next_offset;
  }

  return {};
}

Status extract_answer_ips(std::span<const std::byte> response_wire, std::vector<std::string> &out) {
  DnsHeader hdr{};
  if (const auto st = parse_dns_header(response_wire, hdr); !st) {
    return st;
  }

  std::size_t offset = kDnsHeaderSize;
  if (const auto st = NXDROP_TU::skip_questions(response_wire, hdr.qdcount, offset); !st) {
    return st;
  }

  for (std::uint16_t i = 0; i < hdr.ancount; ++i) {
    NXDROP_TU::ParsedRrHeader rr{};
    if (const auto st = NXDROP_TU::parse_rr_header(response_wire, offset, rr); !st) {
      return st;
    }
    if (rr.rr_class == kDnsClassIn && rr.type == kDnsTypeA && rr.rdlength == 4U) {
      std::array<char, INET_ADDRSTRLEN> ip_buf{};
      if (::inet_ntop(AF_INET, response_wire.data() + rr.rdata_offset, ip_buf.data(),
                      static_cast<socklen_t>(ip_buf.size())) != nullptr) {
        out.emplace_back(ip_buf.data());
      }
    } else if (rr.rr_class == kDnsClassIn && rr.type == kDnsTypeAaaa && rr.rdlength == 16U) {
      std::array<char, INET6_ADDRSTRLEN> ip_buf{};
      if (::inet_ntop(AF_INET6, response_wire.data() + rr.rdata_offset, ip_buf.data(),
                      static_cast<socklen_t>(ip_buf.size())) != nullptr) {
        out.emplace_back(ip_buf.data());
      }
    }
    offset = rr.next_offset;
  }

  return {};
}

} // namespace nxdrop
