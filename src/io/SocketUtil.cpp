// SPDX-License-Identifier: BSD-3-Clause

#include <io/SocketUtil.hpp>

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <unistd.h>

namespace nxdrop {

Result<SocketAddr> SocketAddr::from_ipv4(std::string_view ip, std::uint16_t port) noexcept {
  if (ip.empty() || ip.size() >= INET_ADDRSTRLEN) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IPv4 address length"});
  }
  std::array<char, INET_ADDRSTRLEN> buf{};
  std::memcpy(buf.data(), ip.data(), ip.size());
  buf[ip.size()] = '\0';

  SocketAddr addr{};
  sockaddr_in sin{};
  sin.sin_family = AF_INET;
  sin.sin_port = htons(port);
  if (::inet_pton(AF_INET, buf.data(), &sin.sin_addr) != 1) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IPv4 address"});
  }
  std::memcpy(&addr.storage, &sin, sizeof(sin));
  addr.len = sizeof(sin);
  return addr;
}

Result<SocketAddr> SocketAddr::from_ipv6(std::string_view ip, std::uint16_t port) noexcept {
  if (ip.empty() || ip.size() >= INET6_ADDRSTRLEN) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IPv6 address length"});
  }
  std::array<char, INET6_ADDRSTRLEN> buf{};
  std::memcpy(buf.data(), ip.data(), ip.size());
  buf[ip.size()] = '\0';

  SocketAddr addr{};
  sockaddr_in6 sin6{};
  sin6.sin6_family = AF_INET6;
  sin6.sin6_port = htons(port);
  if (::inet_pton(AF_INET6, buf.data(), &sin6.sin6_addr) != 1) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IPv6 address"});
  }
  std::memcpy(&addr.storage, &sin6, sizeof(sin6));
  addr.len = sizeof(sin6);
  return addr;
}

Result<SocketAddr> SocketAddr::parse(std::string_view ip, std::uint16_t port) noexcept {
  if (auto v4 = from_ipv4(ip, port); v4.has_value()) {
    return v4;
  }
  return from_ipv6(ip, port);
}

std::uint16_t SocketAddr::port() const noexcept {
  if (storage.ss_family == AF_INET) {
    sockaddr_in sin{};
    std::memcpy(&sin, &storage, sizeof(sin));
    return ntohs(sin.sin_port);
  }
  if (storage.ss_family == AF_INET6) {
    sockaddr_in6 sin6{};
    std::memcpy(&sin6, &storage, sizeof(sin6));
    return ntohs(sin6.sin6_port);
  }
  return 0;
}

Result<int> create_udp_socket(const SocketAddr &bind_addr, bool reuse_port) noexcept {
  if (!bind_addr.valid()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid bind address"});
  }

  const int fd = ::socket(bind_addr.family(), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "socket(SOCK_DGRAM) failed"});
  }

  const int one = 1;
  if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0) {
    const int err = errno;
    ::close(fd);
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "setsockopt(SO_REUSEADDR) failed"});
  }

  if (reuse_port && ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) {
    const int err = errno;
    ::close(fd);
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "setsockopt(SO_REUSEPORT) failed"});
  }

  if (::bind(fd, bind_addr.raw(), bind_addr.len) < 0) {
    const int err = errno;
    ::close(fd);
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "bind() failed"});
  }

  return fd;
}

Result<SocketAddr> get_bound_addr(int fd) noexcept {
  if (fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid socket descriptor"});
  }
  SocketAddr addr{};
  addr.len = sizeof(addr.storage);
  if (::getsockname(fd, addr.raw(), &addr.len) < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "getsockname() failed"});
  }
  return addr;
}

} // namespace nxdrop
