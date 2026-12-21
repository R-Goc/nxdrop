// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <transport/UpstreamEndpoint.hpp>
#include <vector>

namespace nxdrop {

using TransportExchangeFn = Result<std::vector<std::byte>> (*)(const UpstreamEndpoint &endpoint,
                                                               std::span<const std::byte> query_wire,
                                                               std::uint16_t expected_id, int timeout_ms);

void ensure_quic_crypto_init() noexcept;

[[nodiscard]] TransportExchangeFn transport_exchange_fn(TransportProto proto) noexcept;

[[nodiscard]] Result<std::vector<std::byte>> exchange_dns(const UpstreamEndpoint &endpoint,
                                                          std::span<const std::byte> query_wire,
                                                          std::uint16_t expected_id, int timeout_ms,
                                                          std::span<const SocketAddr> bootstrap_servers = {});

namespace detail {

[[nodiscard]] std::optional<std::span<const unsigned char>>
select_alpn_protocol(std::span<const unsigned char> offered_wire, std::string_view target) noexcept;

[[nodiscard]] Result<std::span<const std::byte>>
extract_length_prefixed_dns_frame(std::span<const std::byte> frame_bytes, std::size_t max_msg_bytes = 65535) noexcept;

[[nodiscard]] Result<std::vector<std::byte>> exchange_doq(const UpstreamEndpoint &endpoint,
                                                          std::span<const std::byte> query_wire,
                                                          std::uint16_t expected_id, int timeout_ms);

[[nodiscard]] Result<std::vector<std::byte>> exchange_doh3(const UpstreamEndpoint &endpoint,
                                                           std::span<const std::byte> query_wire,
                                                           std::uint16_t expected_id, int timeout_ms);

} // namespace detail

} // namespace nxdrop
