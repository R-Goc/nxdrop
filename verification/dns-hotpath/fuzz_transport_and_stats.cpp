// SPDX-License-Identifier: BSD-3-Clause

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dns/DnsMessage.hpp>
#include <obs/StatsCollector.hpp>
#include <span>
#include <string>
#include <string_view>
#include <transport/ConnectionPool.hpp>
#include <transport/DnsTransport.hpp>
#include <transport/EncryptedListener.hpp>
#include <transport/UpstreamEndpoint.hpp>

namespace {

[[noreturn]] void fail_invariant(const char *name, const char *detail) noexcept {
  (void)std::fprintf(stderr, "FORMAL VERIFICATION INVARIANT VIOLATION [%s]: %s\n", name, detail);
  std::abort();
}

nxdrop::Result<std::size_t> fuzz_dns_handler(void * /*ctx*/, std::span<const std::byte> query_wire,
                                             const nxdrop::SocketAddr & /*peer*/, std::span<std::byte> response_buf) {
  if (query_wire.size() > 65535U) {
    fail_invariant("doh_srv_max_query", "DoH server handler received query larger than 65535 bytes");
  }
  nxdrop::DnsQuestion q{};
  if (!nxdrop::parse_dns_query(query_wire, q)) {
    return std::unexpected(
        nxdrop::Error{.code = nxdrop::ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid dns query"});
  }
  const std::size_t n = std::min(query_wire.size(), response_buf.size());
  if (n < nxdrop::kDnsHeaderSize) {
    return std::unexpected(
        nxdrop::Error{.code = nxdrop::ErrorCode::InvalidArgument, .sys_errno = 0, .message = "short buffer"});
  }
  std::memcpy(response_buf.data(), query_wire.data(), n);
  response_buf[2] = static_cast<std::byte>(std::to_integer<std::uint8_t>(response_buf[2]) | 0x80U);
  return n;
}

void fuzz_stats_bytes(const std::uint8_t *data, std::size_t size) {
  if (size < 2) {
    return;
  }
  static constexpr std::array<std::size_t, 4> kMaxKeysChoices = {1U, 4U, 32U, 256U};
  const std::size_t max_keys = kMaxKeysChoices[data[0] & 3U];
  const std::size_t shards = ((data[0] & 4U) != 0U) ? 4U : 1U;
  const std::string_view payload(reinterpret_cast<const char *>(data + 1), size - 1);

  nxdrop::StatsCollector collector(max_keys, shards);
  if (!collector.load_from_bytes(payload)) {
    return;
  }

  constexpr std::int64_t kFixedNowMs = std::int64_t{1700000000} * 1000;
  const nxdrop::StatsTimeSeriesSnapshot snap = collector.snapshot(24, max_keys, kFixedNowMs);
  const auto check_ranked = [max_keys](const std::vector<nxdrop::RankedCount> &items) {
    if (items.size() > max_keys) {
      fail_invariant("stats_max_keys", "loaded StatsCollector ranked list exceeded max_keys");
    }
    for (const auto &item : items) {
      if (item.key.empty() || item.key.size() > nxdrop::StatsCollector::kMaxKeyLen) {
        fail_invariant("stats_key_bounds", "loaded StatsCollector key violated length bounds");
      }
      if (item.count == 0) {
        fail_invariant("stats_nonzero_count", "loaded StatsCollector ranked entry had zero count");
      }
    }
  };
  check_ranked(snap.top_queried);
  check_ranked(snap.top_blocked);
  check_ranked(snap.top_clients);

  const std::string json = collector.format_json(24, max_keys, kFixedNowMs);
  if (json.empty() || json.front() != '{' || json.back() != '}') {
    fail_invariant("stats_json_shape", "format_json produced malformed outer JSON braces");
  }

  const std::string reencoded = collector.serialize_to_bytes();
  nxdrop::StatsCollector roundtrip(max_keys, shards);
  if (!roundtrip.load_from_bytes(reencoded)) {
    fail_invariant("stats_roundtrip_load", "re-serialized StatsCollector bytes failed to reload");
  }
  const nxdrop::StatsTimeSeriesSnapshot snap2 = roundtrip.snapshot(24, max_keys, kFixedNowMs);
  if (snap2.buckets != snap.buckets || snap2.top_queried != snap.top_queried || snap2.top_blocked != snap.top_blocked ||
      snap2.top_clients != snap.top_clients) {
    fail_invariant("stats_roundtrip_eq", "StatsCollector serialize/load round-trip changed snapshot");
  }
}

void fuzz_alpn_and_framing(const std::uint8_t *data, std::size_t size) {
  if (size < 2) {
    return;
  }
  const auto offered = std::span<const unsigned char>(data + 1, size - 1);
  static constexpr std::array<std::string_view, 5> kTargets = {"dot", "h2", "doq", "h3", ""};
  for (const std::string_view target : kTargets) {
    if (const auto sel = nxdrop::detail::select_alpn_protocol(offered, target); sel.has_value()) {
      if (target.empty() || sel->size() != target.size()) {
        fail_invariant("alpn_len", "select_alpn_protocol returned span with mismatched length");
      }
      if (sel->data() < offered.data() || sel->data() + sel->size() > offered.data() + offered.size()) {
        fail_invariant("alpn_bounds", "select_alpn_protocol returned span outside offered buffer");
      }
      if (std::memcmp(sel->data(), target.data(), target.size()) != 0) {
        fail_invariant("alpn_match", "select_alpn_protocol returned bytes not matching target");
      }
    }
  }

  static constexpr std::array<std::size_t, 4> kMaxBounds = {12U, 64U, 512U, 65535U};
  const std::size_t max_msg = kMaxBounds[data[0] & 3U];
  const auto wire = std::as_bytes(std::span<const std::uint8_t>(data + 1, size - 1));
  if (const auto frame = nxdrop::detail::extract_length_prefixed_dns_frame(wire, max_msg); frame.has_value()) {
    if (frame->empty() || frame->size() > max_msg) {
      fail_invariant("frame_size_bounds", "extract_length_prefixed_dns_frame violated size bounds");
    }
    if (frame->data() != wire.data() + 2U || frame->size() > wire.size() - 2U) {
      fail_invariant("frame_ptr_bounds", "extract_length_prefixed_dns_frame returned out-of-bounds span");
    }
  }
}

void fuzz_upstream_url(const std::uint8_t *data, std::size_t size) {
  const std::string_view raw(reinterpret_cast<const char *>(data), size);
  const auto parsed = nxdrop::parse_upstream_url(raw);
  if (!parsed) {
    return;
  }
  if (parsed->host.empty() || parsed->port == 0) {
    fail_invariant("upstream_url_valid", "parse_upstream_url returned empty host or port 0");
  }
  const std::string formatted = nxdrop::format_upstream_url(*parsed);
  if (formatted.empty()) {
    fail_invariant("upstream_url_format", "format_upstream_url returned empty string");
  }
  if (!parsed->host.contains('[') && !parsed->host.contains(']') && !parsed->host.contains('/')) {
    const auto reparsed = nxdrop::parse_upstream_url(formatted);
    if (!reparsed || reparsed->proto != parsed->proto || reparsed->port != parsed->port) {
      fail_invariant("upstream_url_roundtrip", "format_upstream_url did not round-trip proto/port");
    }
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  if (size < 2) {
    return 0;
  }

  const std::uint8_t mode = data[0] % 5U;
  const std::uint8_t *rest = data + 1;
  const std::size_t rest_size = size - 1;

  switch (mode) {
  case 0:
    fuzz_stats_bytes(rest, rest_size);
    break;
  case 1: {
    const auto wire = std::as_bytes(std::span<const std::uint8_t>(rest, rest_size));
    (void)nxdrop::detail::fuzz_doh_server_wire(wire, &fuzz_dns_handler, nullptr);
    break;
  }
  case 2: {
    if (rest_size < 3) {
      return 0;
    }
    const auto expected_id =
        static_cast<std::uint16_t>((static_cast<unsigned>(rest[0]) << 8U) | static_cast<unsigned>(rest[1]));
    const auto wire = std::as_bytes(std::span<const std::uint8_t>(rest + 2, rest_size - 2));
    if (const auto resp = nxdrop::detail::fuzz_doh_client_wire(wire, expected_id); resp.has_value()) {
      if (resp->size() > 65535U) {
        fail_invariant("doh_client_max_resp", "DoH client returned response larger than 65535 bytes");
      }
      nxdrop::DnsHeader hdr{};
      if (!nxdrop::parse_dns_header(*resp, hdr) || hdr.id != expected_id) {
        fail_invariant("doh_client_txid", "DoH client returned response with invalid header or TXID mismatch");
      }
    }
    break;
  }
  case 3:
    fuzz_alpn_and_framing(rest, rest_size);
    break;
  case 4:
    fuzz_upstream_url(rest, rest_size);
    break;
  default:
    break;
  }

  return 0;
}
