// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstdint>
#include <string_view>
#include <sys/socket.h>

namespace nxdrop {

struct SocketAddr {
  sockaddr_storage storage{};
  socklen_t len{0};

  [[nodiscard]] static Result<SocketAddr> from_ipv4(std::string_view ip, std::uint16_t port) noexcept;
  [[nodiscard]] static Result<SocketAddr> from_ipv6(std::string_view ip, std::uint16_t port) noexcept;
  [[nodiscard]] static Result<SocketAddr> parse(std::string_view ip, std::uint16_t port) noexcept;

  [[nodiscard]] bool valid() const noexcept { return len > 0; }
  [[nodiscard]] int family() const noexcept { return static_cast<int>(storage.ss_family); }
  [[nodiscard]] std::uint16_t port() const noexcept;

  [[nodiscard]] const sockaddr *raw() const noexcept { return reinterpret_cast<const sockaddr *>(&storage); }
  [[nodiscard]] sockaddr *raw() noexcept { return reinterpret_cast<sockaddr *>(&storage); }
};

[[nodiscard]] Result<int> create_udp_socket(const SocketAddr &bind_addr, bool reuse_port = false) noexcept;

[[nodiscard]] Result<SocketAddr> get_bound_addr(int fd) noexcept;

} // namespace nxdrop
