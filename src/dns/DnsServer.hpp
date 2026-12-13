#pragma once

#include <atomic>
#include <common/Result.hpp>
#include <cstdint>
#include <dns/DnsMessage.hpp>
#include <io/BufferPool.hpp>
#include <io/IoBackend.hpp>
#include <io/SocketUtil.hpp>
#include <memory>
#include <resolver/ResolverBackend.hpp>
#include <rules/RuleEngine.hpp>
#include <unordered_map>

namespace nxdrop {

struct DnsServerConfig {
  SocketAddr bind_addr{};
  bool reuse_port{true};
  BlockMode block_mode{BlockMode::NullIp};
  IoBackendConfig io_config{};
  std::uint32_t buffer_count{64};
  std::uint32_t buffer_size{4096};
};

class DnsServer {
public:
  [[nodiscard]] static Result<std::unique_ptr<DnsServer>> create(const DnsServerConfig &config,
                                                                 ResolverBackend resolver, const RuleStore *rule_store,
                                                                 const ClientRegistry *client_registry = nullptr);

  ~DnsServer();

  DnsServer(const DnsServer &) = delete;
  DnsServer &operator=(const DnsServer &) = delete;
  DnsServer(DnsServer &&) = delete;
  DnsServer &operator=(DnsServer &&) = delete;

  [[nodiscard]] Status poll_once(int timeout_ms);
  void run();
  void stop() noexcept { stop_requested_.store(true, std::memory_order_relaxed); }

  [[nodiscard]] const SocketAddr &bound_addr() const noexcept { return bound_addr_; }
  [[nodiscard]] const char *io_backend_name() const noexcept { return backend_.name; }

private:
  DnsServer() = default;

  [[nodiscard]] Status post_recv();
  void handle_query(std::span<const std::byte> query_wire, const SocketAddr &peer);
  void send_reply(std::span<const std::byte> reply_wire, const SocketAddr &peer);

  static constexpr std::uint64_t kRecvOpTag = 1;

  DnsServerConfig config_{};
  ResolverBackend resolver_{};
  const RuleStore *rule_store_{nullptr};
  const ClientRegistry *client_registry_{nullptr};

  IoBackend backend_{};
  BufferPool pool_;
  int sock_fd_{-1};
  FileHandle sock_handle_{kInvalidFileHandle};
  SocketAddr bound_addr_{};

  BufHandle recv_buf_{};
  SocketAddr recv_peer_{};
  bool recv_armed_{false};

  std::uint64_t next_send_tag_{2};
  std::unordered_map<std::uint64_t, BufHandle> in_flight_sends_;
  std::atomic<bool> stop_requested_{false};
};

} // namespace nxdrop
