// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <common/Result.hpp>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <dns/DnsMessage.hpp>
#include <io/BufferPool.hpp>
#include <io/IoBackend.hpp>
#include <io/SocketUtil.hpp>
#include <memory>
#include <mutex>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <obs/StatsCollector.hpp>
#include <resolver/ResolverBackend.hpp>
#include <rules/RuleEngine.hpp>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <transport/EncryptedListener.hpp>
#include <unordered_map>
#include <vector>

namespace nxdrop {

struct ProtectionController {
  // 0 = protection enabled, -1 = paused indefinitely, > 0 = paused until UTC epoch ms
  std::atomic<std::int64_t> paused_until_ms{0};

  [[nodiscard]] static std::int64_t now_epoch_ms() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
  }

  [[nodiscard]] bool is_enabled(std::int64_t now_ms = now_epoch_ms()) const noexcept {
    const std::int64_t until = paused_until_ms.load(std::memory_order_acquire);
    if (until == 0) {
      return true;
    }
    if (until < 0) {
      return false;
    }
    return now_ms >= until;
  }

  [[nodiscard]] bool is_paused_indefinitely() const noexcept {
    return paused_until_ms.load(std::memory_order_acquire) < 0;
  }

  [[nodiscard]] std::uint64_t remaining_pause_secs(std::int64_t now_ms = now_epoch_ms()) const noexcept {
    const std::int64_t until = paused_until_ms.load(std::memory_order_acquire);
    if (until <= 0 || now_ms >= until) {
      return 0;
    }
    const std::int64_t diff_ms = until - now_ms;
    return static_cast<std::uint64_t>((diff_ms + 999) / 1000);
  }

  void set_enabled() noexcept { paused_until_ms.store(0, std::memory_order_release); }

  void pause_for_secs(std::uint64_t secs, std::int64_t now_ms = now_epoch_ms()) noexcept {
    if (secs == 0) {
      paused_until_ms.store(-1, std::memory_order_release);
      return;
    }
    constexpr std::uint64_t kMaxPauseSecs = std::uint64_t{365} * 100U * 86400U;
    const std::uint64_t clamped = std::min(secs, kMaxPauseSecs);
    const std::int64_t until = now_ms + static_cast<std::int64_t>(clamped * 1000U);
    paused_until_ms.store(until, std::memory_order_release);
  }
};

struct DnsServerConfig {
  SocketAddr bind_addr{};
  bool reuse_port{true};
  BlockMode block_mode{BlockMode::NullIp};
  IoBackendConfig io_config{};
  std::uint32_t buffer_count{512};
  std::uint32_t buffer_size{4096};
  std::uint32_t batch_size{64};
  std::vector<EncryptedListenerConfig> encrypted_listeners{}; // NOLINT(readability-redundant-member-init)
  Metrics *metrics{nullptr};
  QueryLog *query_log{nullptr};
  StatsCollector *stats_collector{nullptr};
  ProtectionController *protection{nullptr};
  std::size_t worker_id{0};
  std::uint32_t async_workers{4};
  std::string block_ipv4{}; // NOLINT(readability-redundant-member-init)
  std::string block_ipv6{}; // NOLINT(readability-redundant-member-init)
  std::uint32_t blocked_response_ttl{kDefaultBlockedTtl};
  std::uint32_t ratelimit_qps{0};
  std::vector<std::string> allowed_clients{};    // NOLINT(readability-redundant-member-init)
  std::vector<std::string> disallowed_clients{}; // NOLINT(readability-redundant-member-init)
  std::vector<std::string> disallowed_domains{}; // NOLINT(readability-redundant-member-init)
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
  void ensure_async_workers_started();
  void run();
  void stop() noexcept;

  [[nodiscard]] Result<std::size_t> process_query(std::span<const std::byte> query_wire, const SocketAddr &peer,
                                                  std::span<std::byte> response_buf, bool is_tcp = false);
  [[nodiscard]] static Result<std::size_t> query_handler_trampoline(void *ctx, std::span<const std::byte> query_wire,
                                                                    const SocketAddr &peer,
                                                                    std::span<std::byte> response_buf);

  [[nodiscard]] const SocketAddr &bound_addr() const noexcept { return bound_addr_; }
  [[nodiscard]] const char *io_backend_name() const noexcept { return backend_.name; }
  [[nodiscard]] const std::vector<std::unique_ptr<EncryptedListener>> &encrypted_listeners() const noexcept {
    return encrypted_listeners_;
  }

private:
  struct PendingQueryJob {
    std::vector<std::byte> query_wire;
    SocketAddr peer{};
    std::chrono::steady_clock::time_point started_at;
    DnsQuestion question{};
    ClientContext client_ctx{};
    std::shared_ptr<const RuleSnapshot> snapshot;
    bool background_refresh{false};
    bool skip_cache_lookup{true};
  };

  struct CompletedUdpReply {
    std::vector<std::byte> reply_wire;
    SocketAddr peer{};
  };

  struct ClientAclList {
    std::vector<IpAddr> ips;
    std::vector<CidrPrefix> cidrs;

    [[nodiscard]] bool empty() const noexcept { return ips.empty() && cidrs.empty(); }
    [[nodiscard]] bool matches(const IpAddr &ip) const noexcept;
  };

  struct RateLimitBucket {
    double tokens{0.0};
    std::chrono::steady_clock::time_point last_refill;
  };

  DnsServer() = default;

  [[nodiscard]] static Result<ClientAclList> parse_client_acl_entries(std::span<const std::string> entries);
  [[nodiscard]] bool is_access_denied(const IpAddr &client_ip, std::string_view qname) const noexcept;
  [[nodiscard]] bool allow_rate_limit(const IpAddr &client_ip, std::chrono::steady_clock::time_point now);

  [[nodiscard]] Status post_recv();
  [[nodiscard]] Status handle_recv_completion(const Completion &c);
  [[nodiscard]] Status post_wakeup_recv();
  void notify_wakeup() const noexcept;
  void drain_completed_replies();
  void enqueue_background_refresh(std::span<const std::byte> query_wire, const SocketAddr &peer,
                                  const DnsQuestion &question, const ClientContext &client_ctx,
                                  std::shared_ptr<const RuleSnapshot> snapshot);
  void async_worker_loop();
  [[nodiscard]] Result<std::size_t>
  finalize_resolved_response(std::span<const std::byte> query_wire, const DnsQuestion &question,
                             const ClientContext &client_ctx, const std::shared_ptr<const RuleSnapshot> &snapshot,
                             std::chrono::steady_clock::time_point started_at, const Result<DnsResponse> &resp_res,
                             std::span<std::byte> response_buf, bool is_tcp) const;
  void send_udp_rewrite_reply(std::span<const std::byte> query_wire, const DnsQuestion &question,
                              const MatchResult &match, std::span<std::byte> reply_buf, const SocketAddr &peer);
  [[nodiscard]] bool try_serve_cached_udp(std::span<const std::byte> query_wire, const DnsQuestion &question,
                                          const IpAddr &peer_ip, const ClientContext &client_ctx,
                                          std::shared_ptr<const RuleSnapshot> &snapshot,
                                          std::chrono::steady_clock::time_point started_at,
                                          std::span<std::byte> reply_buf, const SocketAddr &peer,
                                          bool &skip_cache_lookup);
  void handle_query(std::span<const std::byte> query_wire, const SocketAddr &peer);
  void send_reply(std::span<const std::byte> reply_wire, const SocketAddr &peer);

  static constexpr std::uint64_t kRecvOpTag = 1;
  static constexpr std::uint64_t kWakeupOpTag = 2;
  static constexpr std::uint64_t kSendTagBase = 16;
  static constexpr std::uint16_t kRecvBufGroupId = 1;
  static constexpr std::size_t kMaxRateLimitEntries = 4096;

  DnsServerConfig config_{};
  BlockResponseConfig block_cfg_{};
  ClientAclList allowed_clients_{};
  ClientAclList disallowed_clients_{};
  std::vector<std::string> disallowed_domains_;
  std::mutex ratelimit_mu_;
  std::unordered_map<IpAddr, RateLimitBucket, IpAddrHash> ratelimit_buckets_;
  ResolverBackend resolver_{};
  const RuleStore *rule_store_{nullptr};
  const ClientRegistry *client_registry_{nullptr};

  IoBackend backend_{};
  BufferPool pool_;
  int sock_fd_{-1};
  FileHandle sock_handle_{kInvalidFileHandle};
  SocketAddr bound_addr_{};

  int wakeup_rx_fd_{-1};
  int wakeup_tx_fd_{-1};
  FileHandle wakeup_handle_{kInvalidFileHandle};
  BufHandle wakeup_buf_{};
  bool wakeup_armed_{false};

  BufHandle recv_buf_{};
  SocketAddr recv_peer_{};
  bool recv_armed_{false};
  bool use_multishot_recv_{false};
  std::vector<std::byte> recv_ring_storage_;
  std::vector<Completion> comp_buf_;

  std::vector<BufHandle> in_flight_sends_;
  std::vector<std::uint8_t> send_slot_active_;
  std::vector<std::unique_ptr<EncryptedListener>> encrypted_listeners_;

  std::mutex job_mu_;
  std::condition_variable job_cv_;
  bool workers_started_{false};
  bool workers_stopping_{false};
  std::deque<PendingQueryJob> pending_jobs_;

  std::mutex reply_mu_;
  std::deque<CompletedUdpReply> completed_replies_;

  std::vector<std::thread> async_workers_;
  std::atomic<bool> stop_requested_{false};
};

} // namespace nxdrop
