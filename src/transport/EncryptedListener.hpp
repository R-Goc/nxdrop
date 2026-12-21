// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <atomic>
#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <io/SocketUtil.hpp>
#include <memory>
#include <span>
#include <string>
#include <transport/UpstreamEndpoint.hpp>

namespace nxdrop {

struct TlsCredentials {
  std::string cert_pem_file;
  std::string key_pem_file;
  std::string cert_pem_data;
  std::string key_pem_data;

  [[nodiscard]] bool has_files() const noexcept { return !cert_pem_file.empty() && !key_pem_file.empty(); }
  [[nodiscard]] bool has_memory_pem() const noexcept { return !cert_pem_data.empty() && !key_pem_data.empty(); }
  [[nodiscard]] bool configured() const noexcept { return has_files() || has_memory_pem(); }
};

using DnsQueryHandlerFn = Result<std::size_t> (*)(void *ctx, std::span<const std::byte> query_wire,
                                                  const SocketAddr &peer, std::span<std::byte> response_buf);

struct EncryptedListenerConfig {
  TransportProto proto{TransportProto::Tcp};
  SocketAddr bind_addr{};
  bool reuse_port{true};
  TlsCredentials tls{};
  std::string doh_path{"/dns-query"};
  int io_timeout_ms{2000};
  std::uint32_t max_connections{128};
};

class EncryptedListener {
public:
  struct Impl;

  [[nodiscard]] static Result<std::unique_ptr<EncryptedListener>> create(const EncryptedListenerConfig &config,
                                                                         DnsQueryHandlerFn handler, void *handler_ctx);

  ~EncryptedListener();

  EncryptedListener(const EncryptedListener &) = delete;
  EncryptedListener &operator=(const EncryptedListener &) = delete;
  EncryptedListener(EncryptedListener &&) = delete;
  EncryptedListener &operator=(EncryptedListener &&) = delete;

  [[nodiscard]] Status poll_once(int timeout_ms);
  void run();
  void stop() noexcept;

  [[nodiscard]] const SocketAddr &bound_addr() const noexcept;
  [[nodiscard]] TransportProto proto() const noexcept;

private:
  explicit EncryptedListener(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

namespace detail {

[[nodiscard]] bool fuzz_doh_server_wire(std::span<const std::byte> h2_wire, DnsQueryHandlerFn handler,
                                        void *handler_ctx);

} // namespace detail

} // namespace nxdrop
