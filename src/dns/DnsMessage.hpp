// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <algorithm>
#include <array>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nxdrop {

inline constexpr std::size_t kDnsHeaderSize = 12;
inline constexpr std::size_t kMaxDnsNameLen = 255;

inline constexpr std::uint16_t kDnsTypeA = 1;
inline constexpr std::uint16_t kDnsTypeNs = 2;
inline constexpr std::uint16_t kDnsTypeCname = 5;
inline constexpr std::uint16_t kDnsTypeSoa = 6;
inline constexpr std::uint16_t kDnsTypePtr = 12;
inline constexpr std::uint16_t kDnsTypeMx = 15;
inline constexpr std::uint16_t kDnsTypeTxt = 16;
inline constexpr std::uint16_t kDnsTypeAaaa = 28;
inline constexpr std::uint16_t kDnsTypeSrv = 33;
inline constexpr std::uint16_t kDnsTypeOpt = 41;
inline constexpr std::uint16_t kDnsTypeSvcb = 64;
inline constexpr std::uint16_t kDnsTypeHttps = 65;

inline constexpr std::uint16_t kDnsClassIn = 1;

inline constexpr std::uint16_t kDnsFlagQr = 0x8000U;
inline constexpr std::uint16_t kDnsFlagOpcodeMask = 0x7800U;
inline constexpr std::uint16_t kDnsFlagAa = 0x0400U;
inline constexpr std::uint16_t kDnsFlagTc = 0x0200U;
inline constexpr std::uint16_t kDnsFlagRd = 0x0100U;
inline constexpr std::uint16_t kDnsFlagRa = 0x0080U;
inline constexpr std::uint16_t kDnsFlagAd = 0x0020U;
inline constexpr std::uint16_t kDnsFlagCd = 0x0010U;
inline constexpr std::uint16_t kDnsRcodeMask = 0x000FU;

inline constexpr std::uint16_t kDnsRcodeNoError = 0;
inline constexpr std::uint16_t kDnsRcodeFormErr = 1;
inline constexpr std::uint16_t kDnsRcodeServFail = 2;
inline constexpr std::uint16_t kDnsRcodeNxDomain = 3;
inline constexpr std::uint16_t kDnsRcodeNotImp = 4;
inline constexpr std::uint16_t kDnsRcodeRefused = 5;

inline constexpr std::uint32_t kEdnsDoBit = 0x00008000U;
inline constexpr std::uint16_t kEdnsOptionEcs = 8;
inline constexpr std::uint16_t kEdnsOptionPadding = 12;
inline constexpr std::uint16_t kEdnsFamilyIpv4 = 1;
inline constexpr std::uint16_t kEdnsFamilyIpv6 = 2;
inline constexpr std::uint16_t kMinUdpDnsPacketSize = 512;
inline constexpr std::uint16_t kServerEdnsUdpSize = 1232;
inline constexpr std::uint16_t kDefaultEdnsUdpSize = 4096;
inline constexpr std::size_t kEdnsOptHeaderSize = 11;
inline constexpr std::uint32_t kDefaultBlockedTtl = 60;

struct EcsSubnet {
  std::uint16_t family{0};
  std::uint8_t source_prefix_len{0};
  std::uint8_t scope_prefix_len{0};
  std::array<std::uint8_t, 16> addr{};

  [[nodiscard]] constexpr bool valid() const noexcept { return family == kEdnsFamilyIpv4 || family == kEdnsFamilyIpv6; }
  [[nodiscard]] std::uint64_t cache_key_hash() const noexcept;

  constexpr bool operator==(const EcsSubnet &) const = default;
};

[[nodiscard]] bool is_public_routable_ip(const std::array<std::uint8_t, 16> &ip_bytes, bool is_v6) noexcept;

[[nodiscard]] EcsSubnet make_ecs_subnet(const std::array<std::uint8_t, 16> &ip_bytes, bool is_v6,
                                        std::uint8_t prefix_len) noexcept;

enum class BlockMode : std::uint8_t {
  NullIp = 0,
  NxDomain,
  Refused,
  CustomIp,
};

struct BlockResponseConfig {
  BlockMode mode{BlockMode::NullIp};
  std::string custom_ipv4{}; // NOLINT(readability-redundant-member-init)
  std::string custom_ipv6{}; // NOLINT(readability-redundant-member-init)
  std::uint32_t ttl_secs{kDefaultBlockedTtl};

  bool operator==(const BlockResponseConfig &) const = default;
};

struct DnsRewriteSpec {
  std::uint16_t rcode{kDnsRcodeNoError};
  std::uint16_t rrtype{0};
  std::string value;

  bool operator==(const DnsRewriteSpec &) const = default;
};

struct DnsHeader {
  std::uint16_t id{0};
  std::uint16_t flags{0};
  std::uint16_t qdcount{0};
  std::uint16_t ancount{0};
  std::uint16_t nscount{0};
  std::uint16_t arcount{0};
};

struct DnsQuestion {
  std::array<char, kMaxDnsNameLen + 1> qname_buf{};
  std::uint16_t qname_len{0};
  std::uint16_t qtype{0};
  std::uint16_t qclass{0};
  std::uint16_t id{0};
  std::uint16_t flags{0};
  std::uint16_t question_end_offset{0};
  std::uint16_t edns_udp_size{512};
  bool has_edns{false};
  bool dnssec_ok{false};

  [[nodiscard]] std::string_view qname() const noexcept { return {qname_buf.data(), qname_len}; }

  [[nodiscard]] constexpr std::size_t
  effective_udp_payload_size(std::size_t max_udp_size = kServerEdnsUdpSize) const noexcept {
    if (!has_edns) {
      return kMinUdpDnsPacketSize;
    }
    return std::clamp<std::size_t>(edns_udp_size, kMinUdpDnsPacketSize,
                                   std::max<std::size_t>(kMinUdpDnsPacketSize, max_udp_size));
  }
};

struct ResponseShapeOptions {
  bool is_tcp{false};
  std::size_t max_udp_payload{kServerEdnsUdpSize};
  std::uint16_t server_edns_udp_size{kServerEdnsUdpSize};
  bool emit_edns_opt{true};
};

[[nodiscard]] Status parse_dns_header(std::span<const std::byte> wire, DnsHeader &out) noexcept;

[[nodiscard]] Status parse_dns_query(std::span<const std::byte> wire, DnsQuestion &out) noexcept;

[[nodiscard]] Result<std::size_t> build_blocked_response(std::span<const std::byte> query_wire, const DnsQuestion &q,
                                                         BlockMode mode, std::span<std::byte> out) noexcept;

[[nodiscard]] Result<std::size_t> build_blocked_response(std::span<const std::byte> query_wire, const DnsQuestion &q,
                                                         const BlockResponseConfig &cfg,
                                                         std::span<std::byte> out) noexcept;

[[nodiscard]] Result<std::size_t> build_rewrite_response(std::span<const std::byte> query_wire, const DnsQuestion &q,
                                                         const DnsRewriteSpec &spec, std::span<std::byte> out) noexcept;

[[nodiscard]] Result<std::size_t> build_rewrite_response(std::span<const std::byte> query_wire, const DnsQuestion &q,
                                                         std::span<const DnsRewriteSpec> specs,
                                                         std::span<std::byte> out) noexcept;

[[nodiscard]] Result<std::uint32_t> extract_min_ttl(std::span<const std::byte> response_wire) noexcept;

[[nodiscard]] Status rewrite_response_id_and_ttl(std::span<std::byte> wire, std::uint16_t new_id,
                                                 std::uint32_t elapsed_secs,
                                                 std::optional<std::uint32_t> override_ttl = std::nullopt) noexcept;

[[nodiscard]] Status extract_cname_targets(std::span<const std::byte> response_wire, std::vector<std::string> &out);

[[nodiscard]] Status extract_ptr_targets(std::span<const std::byte> response_wire, std::vector<std::string> &out);

[[nodiscard]] Status extract_answer_ips(std::span<const std::byte> response_wire, std::vector<std::string> &out);

[[nodiscard]] Status attach_edns_client_subnet(std::span<const std::byte> query_wire, const EcsSubnet &ecs,
                                               std::vector<std::byte> &out);

[[nodiscard]] Result<std::optional<EcsSubnet>> extract_edns_client_subnet(std::span<const std::byte> wire) noexcept;

[[nodiscard]] Result<std::size_t> strip_dns_opt_records(std::span<const std::byte> wire, std::span<std::byte> out,
                                                        std::uint8_t *ext_rcode_out = nullptr) noexcept;

[[nodiscard]] Result<std::size_t> shape_dns_response(std::span<const std::byte> response_wire,
                                                     const DnsQuestion &question, std::span<std::byte> out,
                                                     const ResponseShapeOptions &opts = {}) noexcept;

} // namespace nxdrop
