// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <transport/UpstreamEndpoint.hpp>
#include <vector>

namespace nxdrop {

struct ConnectionPoolConfig {
  std::size_t max_idle_per_endpoint{4};
  int idle_timeout_ms{30000};
  std::vector<SocketAddr> bootstrap_servers{}; // NOLINT(readability-redundant-member-init)
};

struct ConnectionPoolStats {
  std::uint64_t connections_created{0};
  std::uint64_t connections_reused{0};
  std::uint64_t reconnect_retries{0};
};

class ConnectionPool {
public:
  struct Impl;

  explicit ConnectionPool(const ConnectionPoolConfig &config = {});
  ~ConnectionPool();

  ConnectionPool(const ConnectionPool &) = delete;
  ConnectionPool &operator=(const ConnectionPool &) = delete;
  ConnectionPool(ConnectionPool &&) noexcept;
  ConnectionPool &operator=(ConnectionPool &&) noexcept;

  [[nodiscard]] Result<std::vector<std::byte>> exchange(const UpstreamEndpoint &endpoint,
                                                        std::span<const std::byte> query_wire,
                                                        std::uint16_t expected_id, int timeout_ms);

  void prune_idle();
  void clear();

  [[nodiscard]] ConnectionPoolStats stats() const noexcept;

private:
  std::unique_ptr<Impl> impl_;
};

namespace detail {

[[nodiscard]] Result<std::vector<std::byte>> fuzz_doh_client_wire(std::span<const std::byte> h2_wire,
                                                                  std::uint16_t expected_id);

} // namespace detail

} // namespace nxdrop
