#include <dns/DnsMessage.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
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
  std::size_t written = 0;
  std::size_t jumps = 0;
  std::size_t labels = 0;
  bool jumped = false;

  while (true) {
    if (pos >= wire.size()) {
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
      if (pos + 1 >= wire.size()) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "truncated DNS compression pointer"});
      }
      const auto hi = static_cast<std::size_t>(static_cast<std::uint32_t>(len) & 0x3FU);
      const std::size_t target = (hi << 8U) | static_cast<std::size_t>(u8_at(wire, pos + 1));
      if (target >= wire.size() || target == pos) {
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
      pos = target;
      continue;
    }

    if (top_bits != 0 || len > kMaxLabelLen || ++labels > kMaxLabelCount || pos + 1 + len > wire.size()) {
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
  if (spec.rrtype == kDnsTypeCname) {
    return encode_dns_name_wire(spec.value, out);
  }
  if (spec.rrtype == kDnsTypeTxt) {
    return encode_txt_rdata(spec.value, out);
  }
  return std::unexpected(
      Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unsupported rrtype in dnsrewrite"});
}

} // namespace NXDROP_TU
} // namespace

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
    if (rr.type == kDnsTypeOpt) {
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
  if (q.question_end_offset < kDnsHeaderSize || q.question_end_offset > query_wire.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid question_end_offset"});
  }

  const std::size_t base_len = q.question_end_offset;
  std::size_t answer_len = 0;
  std::uint16_t ancount = 0;
  std::uint16_t rcode = kDnsRcodeNoError;

  if (mode == BlockMode::NullIp) {
    if (q.qclass == kDnsClassIn && q.qtype == kDnsTypeA) {
      answer_len = 16; // 2-byte ptr + 10-byte RR hdr + 4-byte IPv4
      ancount = 1;
    } else if (q.qclass == kDnsClassIn && q.qtype == kDnsTypeAaaa) {
      answer_len = 28; // 2-byte ptr + 10-byte RR hdr + 16-byte IPv6
      ancount = 1;
    }
  } else if (mode == BlockMode::NxDomain) {
    rcode = kDnsRcodeNxDomain;
  } else if (mode == BlockMode::Refused) {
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
    const std::uint16_t rdlen = (q.qtype == kDnsTypeA) ? 4U : 16U;
    NXDROP_TU::write_u16_be(out, base_len, 0xC00CU); // pointer to QNAME at offset 12
    NXDROP_TU::write_u16_be(out, base_len + 2, q.qtype);
    NXDROP_TU::write_u16_be(out, base_len + 4, kDnsClassIn);
    NXDROP_TU::write_u32_be(out, base_len + 6, kDefaultBlockedTtl);
    NXDROP_TU::write_u16_be(out, base_len + 10, rdlen);
    std::memset(out.data() + base_len + 12, 0, rdlen);
  }

  return total_len;
}

Result<std::size_t> build_rewrite_response(std::span<const std::byte> query_wire, const DnsQuestion &q,
                                           const DnsRewriteSpec &spec, std::span<std::byte> out) noexcept {
  if (q.question_end_offset < kDnsHeaderSize || q.question_end_offset > query_wire.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid question_end_offset"});
  }

  const std::size_t base_len = q.question_end_offset;
  std::array<std::byte, 1024> rdata_buf{};
  std::size_t rdlen = 0;
  std::uint16_t ancount = 0;

  const bool emit_answer = spec.rcode == kDnsRcodeNoError && spec.rrtype != 0 && q.qclass == kDnsClassIn &&
                           (spec.rrtype == q.qtype || spec.rrtype == kDnsTypeCname);
  if (emit_answer) {
    const auto rdata_res = NXDROP_TU::encode_rewrite_rdata(spec, rdata_buf);
    if (!rdata_res) {
      return std::unexpected(rdata_res.error());
    }
    rdlen = *rdata_res;
    ancount = 1;
  }

  const std::size_t answer_len = (ancount == 1) ? (12U + rdlen) : 0U;
  const std::size_t total_len = base_len + answer_len;
  if (out.size() < total_len) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "output buffer too small for reply"});
  }

  std::memcpy(out.data(), query_wire.data(), base_len);

  const std::uint32_t qflags = q.flags;
  const std::uint32_t opcode_rd = qflags & (static_cast<std::uint32_t>(kDnsFlagOpcodeMask) | kDnsFlagRd);
  const std::uint32_t rcode_bits = static_cast<std::uint32_t>(spec.rcode) & kDnsRcodeMask;
  const auto resp_flags = static_cast<std::uint16_t>(static_cast<std::uint32_t>(kDnsFlagQr) | opcode_rd |
                                                     static_cast<std::uint32_t>(kDnsFlagRa) | rcode_bits);
  NXDROP_TU::write_u16_be(out, 0, q.id);
  NXDROP_TU::write_u16_be(out, 2, resp_flags);
  NXDROP_TU::write_u16_be(out, 4, 1);
  NXDROP_TU::write_u16_be(out, 6, ancount);
  NXDROP_TU::write_u16_be(out, 8, 0);
  NXDROP_TU::write_u16_be(out, 10, 0);

  if (ancount == 1) {
    NXDROP_TU::write_u16_be(out, base_len, 0xC00CU);
    NXDROP_TU::write_u16_be(out, base_len + 2, spec.rrtype);
    NXDROP_TU::write_u16_be(out, base_len + 4, kDnsClassIn);
    NXDROP_TU::write_u32_be(out, base_len + 6, kDefaultBlockedTtl);
    NXDROP_TU::write_u16_be(out, base_len + 10, static_cast<std::uint16_t>(rdlen));
    std::memcpy(out.data() + base_len + 12, rdata_buf.data(), rdlen);
  }

  return total_len;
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

} // namespace nxdrop
