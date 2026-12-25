// SPDX-License-Identifier: BSD-3-Clause

#include <dns/DnsServer.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <bit>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

struct QueryObsRecord {
  MatchAction action{MatchAction::Allow};
  CacheLookupStatus cache_status{CacheLookupStatus::Miss};
  bool upstream_error{false};
  bool has_rule_loc{false};
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};
};

[[nodiscard]] inline std::string_view format_ipv4(const std::array<std::uint8_t, 16> &bytes,
                                                  std::array<char, 48> &buf) noexcept {
  std::size_t pos = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    if (i > 0) {
      buf[pos++] = '.';
    }
    const std::uint8_t v = bytes[i];
    if (v >= 100) {
      buf[pos++] = static_cast<char>('0' + (v / 100));
      buf[pos++] = static_cast<char>('0' + ((v / 10) % 10));
      buf[pos++] = static_cast<char>('0' + (v % 10));
    } else if (v >= 10) {
      buf[pos++] = static_cast<char>('0' + (v / 10));
      buf[pos++] = static_cast<char>('0' + (v % 10));
    } else {
      buf[pos++] = static_cast<char>('0' + v);
    }
  }
  return {buf.data(), pos};
}

void record_query_obs(const DnsServerConfig &cfg, std::chrono::steady_clock::time_point started_at,
                      const DnsQuestion &question, const ClientContext &client_ctx, const QueryObsRecord &rec) {
  const auto elapsed_us = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started_at).count());
  if (cfg.metrics != nullptr) {
    cfg.metrics->inc_queries(cfg.worker_id);
    cfg.metrics->add_latency_us(cfg.worker_id, elapsed_us);
    if (rec.action == MatchAction::Block) {
      cfg.metrics->inc_blocked(cfg.worker_id);
    } else if (rec.action == MatchAction::Rewrite) {
      cfg.metrics->inc_rewritten(cfg.worker_id);
    }
    if (rec.cache_status == CacheLookupStatus::Hit) {
      cfg.metrics->inc_cache_hits(cfg.worker_id);
    } else if (rec.cache_status == CacheLookupStatus::StaleHit) {
      cfg.metrics->inc_cache_hits(cfg.worker_id);
      cfg.metrics->inc_stale_hits(cfg.worker_id);
    }
    if (rec.upstream_error) {
      cfg.metrics->inc_upstream_errors(cfg.worker_id);
    }
  }
  if (cfg.query_log != nullptr || cfg.stats_collector != nullptr) {
    const auto now_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
            .count();
    std::array<char, 48> ip_buf{};
    std::string_view client_ip;
    if (client_ctx.ip.valid()) {
      if (client_ctx.ip.family == IpFamily::V4) {
        client_ip = NXDROP_TU::format_ipv4(client_ctx.ip.bytes, ip_buf);
      } else if (::inet_ntop(AF_INET6, client_ctx.ip.bytes.data(), ip_buf.data(),
                             static_cast<socklen_t>(ip_buf.size())) != nullptr) {
        client_ip = std::string_view(ip_buf.data());
      }
    }
    if (cfg.stats_collector != nullptr) {
      const std::string_view client_label = !client_ctx.name.empty() ? std::string_view(client_ctx.name) : client_ip;
      cfg.stats_collector->record(cfg.worker_id, now_ms, question.qname(), client_label, rec.action, rec.cache_status,
                                  elapsed_us);
    }
    if (cfg.query_log != nullptr) {
      cfg.query_log->record(cfg.worker_id, QueryLogRecordView{
                                               .timestamp_ms = now_ms,
                                               .client_ip = client_ip,
                                               .qname = question.qname(),
                                               .qtype = question.qtype,
                                               .action = rec.action,
                                               .cache_status = rec.cache_status,
                                               .latency_us = elapsed_us,
                                               .list_idx = rec.list_idx,
                                               .file_offset = rec.file_offset,
                                               .rule_text = {},
                                               .has_rule_loc = rec.has_rule_loc,
                                           });
    }
  }
}

[[nodiscard]] std::optional<MatchResult> find_blocked_cname(const RuleSnapshot *snapshot,
                                                            std::span<const std::byte> wire,
                                                            const DnsQuestion &question,
                                                            const ClientContext &client_ctx) {
  if (snapshot == nullptr) {
    return std::nullopt;
  }
  std::vector<std::string> cnames;
  if (!extract_cname_targets(wire, cnames)) {
    return std::nullopt;
  }
  for (const std::string &cname : cnames) {
    const MatchQuery cname_q{.qname = cname, .qtype = question.qtype, .client = &client_ctx};
    MatchResult cname_match = snapshot->match(cname_q);
    if (cname_match.action == MatchAction::Block) {
      return cname_match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] std::optional<MatchResult> find_blocked_answer_ip(const RuleSnapshot *snapshot,
                                                                std::span<const std::byte> wire,
                                                                const DnsQuestion &question,
                                                                const ClientContext &client_ctx) {
  if (snapshot == nullptr || !snapshot->has_ip_rules) {
    return std::nullopt;
  }
  std::vector<std::string> ips;
  if (!extract_answer_ips(wire, ips)) {
    return std::nullopt;
  }
  for (const std::string &ip : ips) {
    const MatchQuery ip_q{.qname = ip, .qtype = question.qtype, .client = &client_ctx};
    MatchResult ip_match = snapshot->match(ip_q);
    if (ip_match.action == MatchAction::Block) {
      return ip_match;
    }
  }
  return std::nullopt;
}

[[nodiscard]] Result<std::size_t> build_match_rewrite_response(std::span<const std::byte> query_wire,
                                                               const DnsQuestion &question, const MatchResult &match,
                                                               std::span<std::byte> out) {
  if (!match.rewrite.has_value()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "missing rewrite spec on rewrite match"});
  }
  if (match.extra_rewrites.empty()) {
    return build_rewrite_response(query_wire, question, *match.rewrite, out);
  }
  std::vector<DnsRewriteSpec> specs;
  specs.reserve(1U + match.extra_rewrites.size());
  specs.push_back(*match.rewrite);
  for (const DnsRewriteSpec &extra : match.extra_rewrites) {
    specs.push_back(extra);
  }
  return build_rewrite_response(query_wire, question, specs, out);
}

[[nodiscard]] CacheLookupStatus classify_cache_status(const DnsResponse &resp) noexcept {
  if (!resp.from_cache) {
    return CacheLookupStatus::Miss;
  }
  return resp.stale_hit ? CacheLookupStatus::StaleHit : CacheLookupStatus::Hit;
}

[[nodiscard]] std::string normalize_domain_entry(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) {
    s.remove_suffix(1);
  }
  while (!s.empty() && s.back() == '.') {
    s.remove_suffix(1);
  }
  std::string out;
  out.reserve(s.size());
  for (const char c : s) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

[[nodiscard]] bool matches_domain_suffix(std::string_view qname, std::string_view suffix) noexcept {
  while (!qname.empty() && qname.back() == '.') {
    qname.remove_suffix(1);
  }
  if (qname.size() == suffix.size()) {
    return qname == suffix;
  }
  if (qname.size() > suffix.size() && qname.ends_with(suffix)) {
    return qname[qname.size() - suffix.size() - 1] == '.';
  }
  return false;
}

} // namespace NXDROP_TU
} // namespace

bool DnsServer::ClientAclList::matches(const IpAddr &ip) const noexcept {
  if (!ip.valid()) {
    return false;
  }
  if (std::ranges::any_of(ips, [&](const IpAddr &entry) noexcept { return entry == ip; })) {
    return true;
  }
  return std::ranges::any_of(cidrs, [&](const CidrPrefix &cidr) noexcept { return cidr.contains(ip); });
}

bool DnsServer::is_access_denied(const IpAddr &client_ip, std::string_view qname) const noexcept {
  if (!disallowed_clients_.empty() && disallowed_clients_.matches(client_ip)) {
    return true;
  }
  if (!allowed_clients_.empty() && !allowed_clients_.matches(client_ip)) {
    return true;
  }
  return std::ranges::any_of(disallowed_domains_, [qname](const std::string &dom) noexcept {
    return NXDROP_TU::matches_domain_suffix(qname, dom);
  });
}

bool DnsServer::allow_rate_limit(const IpAddr &client_ip, std::chrono::steady_clock::time_point now) {
  if (config_.ratelimit_qps == 0 || !client_ip.valid()) {
    return true;
  }
  const auto rate = static_cast<double>(config_.ratelimit_qps);
  const double capacity = std::max(rate, 1.0);

  const std::scoped_lock lock(ratelimit_mu_);
  if (const auto it = ratelimit_buckets_.find(client_ip); it != ratelimit_buckets_.end()) {
    const double elapsed_secs = std::chrono::duration<double>(now - it->second.last_refill).count();
    if (elapsed_secs > 0.0) {
      it->second.tokens = std::min(capacity, it->second.tokens + (elapsed_secs * rate));
      it->second.last_refill = now;
    }
    if (it->second.tokens >= 1.0) {
      it->second.tokens -= 1.0;
      return true;
    }
    return false;
  }

  if (ratelimit_buckets_.size() >= kMaxRateLimitEntries) {
    constexpr auto kStaleAge = std::chrono::seconds(60);
    std::erase_if(ratelimit_buckets_, [&](const auto &kv) { return (now - kv.second.last_refill) >= kStaleAge; });
    if (ratelimit_buckets_.size() >= kMaxRateLimitEntries) {
      auto oldest = ratelimit_buckets_.begin();
      for (auto it = ratelimit_buckets_.begin(); it != ratelimit_buckets_.end(); ++it) {
        if (it->second.last_refill < oldest->second.last_refill) {
          oldest = it;
        }
      }
      if (oldest != ratelimit_buckets_.end()) {
        ratelimit_buckets_.erase(oldest);
      }
    }
  }

  ratelimit_buckets_.emplace(client_ip, RateLimitBucket{.tokens = capacity - 1.0, .last_refill = now});
  return true;
}

Result<DnsServer::ClientAclList> DnsServer::parse_client_acl_entries(std::span<const std::string> entries) {
  ClientAclList list{};
  for (const std::string &entry : entries) {
    if (entry.contains('/')) {
      auto cidr = CidrPrefix::parse(entry);
      if (!cidr) {
        return std::unexpected(cidr.error());
      }
      list.cidrs.push_back(*cidr);
    } else {
      auto ip = IpAddr::parse(entry);
      if (!ip) {
        return std::unexpected(ip.error());
      }
      list.ips.push_back(*ip);
    }
  }
  return list;
}

Result<std::unique_ptr<DnsServer>> DnsServer::create(const DnsServerConfig &config, ResolverBackend resolver,
                                                     const RuleStore *rule_store,
                                                     const ClientRegistry *client_registry) {
  if (resolver.resolve == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "resolver backend must not be null"});
  }

  const auto cleanup_resolver = [&resolver] noexcept {
    if (resolver.destroy != nullptr && resolver.ctx != nullptr) {
      resolver.destroy(resolver.ctx);
      resolver.ctx = nullptr;
    }
  };

  auto allowed_acl = parse_client_acl_entries(config.allowed_clients);
  if (!allowed_acl) {
    cleanup_resolver();
    return std::unexpected(allowed_acl.error());
  }
  auto disallowed_acl = parse_client_acl_entries(config.disallowed_clients);
  if (!disallowed_acl) {
    cleanup_resolver();
    return std::unexpected(disallowed_acl.error());
  }
  std::vector<std::string> disallowed_domains;
  disallowed_domains.reserve(config.disallowed_domains.size());
  for (const std::string &dom : config.disallowed_domains) {
    std::string norm = NXDROP_TU::normalize_domain_entry(dom);
    if (!norm.empty()) {
      disallowed_domains.push_back(std::move(norm));
    }
  }

  auto sock_res = create_udp_socket(config.bind_addr, config.reuse_port);
  if (!sock_res) {
    cleanup_resolver();
    return std::unexpected(sock_res.error());
  }
  const int sock_fd = *sock_res;

  auto bound_res = get_bound_addr(sock_fd);
  if (!bound_res) {
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(bound_res.error());
  }

  const std::uint32_t effective_batch = std::max<std::uint32_t>(16U, config.batch_size);
  IoBackendConfig io_cfg = config.io_config;
  io_cfg.sq_entries = std::max<std::uint32_t>({io_cfg.sq_entries, kDefaultIoSqEntries, effective_batch * 4U});
  io_cfg.cq_entries = std::max<std::uint32_t>(io_cfg.cq_entries, kDefaultIoCqEntries);
  io_cfg.batch_size = effective_batch;

  auto backend_res = select_io_backend(io_cfg);
  if (!backend_res) {
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(backend_res.error());
  }
  const IoBackend backend = *backend_res;

  const auto effective_buf_count = std::max<std::uint32_t>({config.buffer_count, 512U, (effective_batch * 4U) + 16U});
  auto pool_res = BufferPool::create(effective_buf_count, config.buffer_size);
  if (!pool_res) {
    backend.destroy(backend.ctx);
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(pool_res.error());
  }

  if (const auto reg_bufs = backend.register_buffers(backend.ctx, pool_res->iovecs()); !reg_bufs) {
    backend.destroy(backend.ctx);
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(reg_bufs.error());
  }

  auto fh_res = backend.register_file(backend.ctx, sock_fd);
  if (!fh_res) {
    backend.destroy(backend.ctx);
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(fh_res.error());
  }

  auto recv_buf_res = pool_res->acquire();
  if (!recv_buf_res) {
    (void)backend.unregister_file(backend.ctx, *fh_res);
    backend.destroy(backend.ctx);
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(recv_buf_res.error());
  }

  auto wakeup_buf_res = pool_res->acquire();
  if (!wakeup_buf_res) {
    (void)backend.unregister_file(backend.ctx, *fh_res);
    backend.destroy(backend.ctx);
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(wakeup_buf_res.error());
  }

  std::array<int, 2> wake_fds{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, wake_fds.data()) < 0) {
    const int err = errno;
    (void)backend.unregister_file(backend.ctx, *fh_res);
    backend.destroy(backend.ctx);
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "socketpair failed"});
  }

  auto wake_fh_res = backend.register_file(backend.ctx, wake_fds[0]);
  if (!wake_fh_res) {
    ::close(wake_fds[0]);
    ::close(wake_fds[1]);
    (void)backend.unregister_file(backend.ctx, *fh_res);
    backend.destroy(backend.ctx);
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(wake_fh_res.error());
  }

  auto server = std::unique_ptr<DnsServer>(new DnsServer());
  server->config_ = config;
  server->block_cfg_ = BlockResponseConfig{
      .mode = config.block_mode,
      .custom_ipv4 = config.block_ipv4,
      .custom_ipv6 = config.block_ipv6,
      .ttl_secs = config.blocked_response_ttl,
  };
  server->allowed_clients_ = std::move(*allowed_acl);
  server->disallowed_clients_ = std::move(*disallowed_acl);
  server->disallowed_domains_ = std::move(disallowed_domains);
  server->resolver_ = resolver;
  server->rule_store_ = rule_store;
  server->client_registry_ = client_registry;
  server->backend_ = backend;
  server->pool_ = std::move(*pool_res);
  server->sock_fd_ = sock_fd;
  server->sock_handle_ = *fh_res;
  server->bound_addr_ = *bound_res;
  server->wakeup_rx_fd_ = wake_fds[0];
  server->wakeup_tx_fd_ = wake_fds[1];
  server->wakeup_handle_ = *wake_fh_res;
  server->wakeup_buf_ = *wakeup_buf_res;
  server->wakeup_buf_.len = 64;
  server->recv_buf_ = *recv_buf_res;
  server->in_flight_sends_.resize(effective_buf_count);
  server->send_slot_active_.assign(effective_buf_count, 0);
  server->comp_buf_.resize(std::max<std::size_t>(512U, static_cast<std::size_t>(effective_batch) * 8U));

  if (backend.decode_multishot_recv != nullptr && backend.register_buf_ring != nullptr &&
      backend.submit_recv_multishot != nullptr && backend.return_buf != nullptr) {
    const std::uint32_t ring_count = std::bit_ceil(std::max<std::uint32_t>(1024U, effective_batch * 8U));
    constexpr std::uint32_t kRingBufSize = 4096U;
    server->recv_ring_storage_.resize(static_cast<std::size_t>(ring_count) * kRingBufSize);
    if (const auto reg_ring = backend.register_buf_ring(backend.ctx, kRecvBufGroupId, server->recv_ring_storage_,
                                                        kRingBufSize, ring_count);
        reg_ring.has_value()) {
      server->use_multishot_recv_ = true;
    } else {
      server->recv_ring_storage_.clear();
      server->recv_ring_storage_.shrink_to_fit();
    }
  }

  if (const auto st = server->post_recv(); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = server->post_wakeup_recv(); !st) {
    return std::unexpected(st.error());
  }

  for (const EncryptedListenerConfig &lcfg : config.encrypted_listeners) {
    auto lres = EncryptedListener::create(lcfg, &DnsServer::query_handler_trampoline, server.get());
    if (!lres) {
      return std::unexpected(lres.error());
    }
    server->encrypted_listeners_.push_back(std::move(*lres));
  }
  return server;
}

DnsServer::~DnsServer() {
  {
    const std::scoped_lock lock(job_mu_);
    workers_stopping_ = true;
  }
  job_cv_.notify_all();
  for (std::thread &w : async_workers_) {
    if (w.joinable()) {
      w.join();
    }
  }

  if (backend_.ctx != nullptr) {
    if (wakeup_handle_.valid() && backend_.unregister_file != nullptr) {
      (void)backend_.unregister_file(backend_.ctx, wakeup_handle_);
    }
    if (sock_handle_.valid() && backend_.unregister_file != nullptr) {
      (void)backend_.unregister_file(backend_.ctx, sock_handle_);
    }
    if (backend_.destroy != nullptr) {
      backend_.destroy(backend_.ctx);
    }
  }
  if (resolver_.destroy != nullptr && resolver_.ctx != nullptr) {
    resolver_.destroy(resolver_.ctx);
  }
  if (wakeup_rx_fd_ >= 0) {
    ::close(wakeup_rx_fd_);
  }
  if (wakeup_tx_fd_ >= 0) {
    ::close(wakeup_tx_fd_);
  }
  if (sock_fd_ >= 0) {
    ::close(sock_fd_);
  }
}

Status DnsServer::post_recv() {
  if (recv_armed_) {
    return {};
  }
  if (use_multishot_recv_) {
    if (const auto st = backend_.submit_recv_multishot(backend_.ctx, sock_handle_, kRecvBufGroupId, kRecvOpTag); !st) {
      return st;
    }
    recv_armed_ = true;
    return {};
  }
  if (const auto st = backend_.submit_recvfrom(backend_.ctx, sock_handle_, recv_buf_, &recv_peer_, kRecvOpTag); !st) {
    return st;
  }
  recv_armed_ = true;
  return {};
}

Status DnsServer::post_wakeup_recv() {
  if (wakeup_armed_) {
    return {};
  }
  if (const auto st = backend_.submit_recvfrom(backend_.ctx, wakeup_handle_, wakeup_buf_, nullptr, kWakeupOpTag); !st) {
    return st;
  }
  wakeup_armed_ = true;
  return {};
}

void DnsServer::notify_wakeup() const noexcept {
  if (wakeup_tx_fd_ < 0) {
    return;
  }
  const std::byte byte{1};
  (void)::send(wakeup_tx_fd_, &byte, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
}

void DnsServer::drain_completed_replies() {
  std::deque<CompletedUdpReply> ready;
  {
    const std::scoped_lock lock(reply_mu_);
    ready.swap(completed_replies_);
  }
  for (const CompletedUdpReply &rep : ready) {
    send_reply(rep.reply_wire, rep.peer);
  }
}

void DnsServer::enqueue_background_refresh(std::span<const std::byte> query_wire, const SocketAddr &peer,
                                           const DnsQuestion &question, const ClientContext &client_ctx,
                                           std::shared_ptr<const RuleSnapshot> snapshot) {
  ensure_async_workers_started();
  {
    const std::scoped_lock lock(job_mu_);
    if (workers_stopping_) {
      return;
    }
    pending_jobs_.push_back(PendingQueryJob{
        .query_wire = std::vector<std::byte>(query_wire.begin(), query_wire.end()),
        .peer = peer,
        .started_at = std::chrono::steady_clock::now(),
        .question = question,
        .client_ctx = client_ctx,
        .snapshot = std::move(snapshot),
        .background_refresh = true,
    });
  }
  job_cv_.notify_one();
}

void DnsServer::ensure_async_workers_started() {
  const std::scoped_lock lock(job_mu_);
  if (workers_started_ || workers_stopping_) {
    return;
  }
  const std::uint32_t num_workers = std::max<std::uint32_t>(1, config_.async_workers);
  async_workers_.reserve(num_workers);
  for (std::uint32_t i = 0; i < num_workers; ++i) {
    async_workers_.emplace_back(&DnsServer::async_worker_loop, this);
  }
  workers_started_ = true;
}

void DnsServer::async_worker_loop() {
  std::vector<std::byte> reply_buf(4096);
  while (true) {
    PendingQueryJob job;
    {
      std::unique_lock lock(job_mu_);
      job_cv_.wait(lock, [this] { return workers_stopping_ || !pending_jobs_.empty(); });
      if (workers_stopping_ && pending_jobs_.empty()) {
        return;
      }
      job = std::move(pending_jobs_.front());
      pending_jobs_.pop_front();
    }

    if (job.background_refresh) {
      const auto refresh_res =
          resolver_
              .resolve(resolver_.ctx, DnsQueryView{.wire = job.query_wire,
                                                   .client_port = job.peer.port(),
                                                   .is_tcp = false,
                                                   .bypass_cache = true,
                                                   .client_ip = job.client_ctx.ip,
                                                   .override_upstreams = job.client_ctx.upstreams,
                                                   .upstream_group_hash = job.client_ctx.upstream_group_hash})
              .sync_wait();
      if (!refresh_res && config_.metrics != nullptr) {
        config_.metrics->inc_upstream_errors(config_.worker_id);
      }
      continue;
    }

    const auto resp_res =
        resolver_
            .resolve(resolver_.ctx, DnsQueryView{.wire = job.query_wire,
                                                 .client_port = job.peer.port(),
                                                 .is_tcp = false,
                                                 .client_ip = job.client_ctx.ip,
                                                 .override_upstreams = job.client_ctx.upstreams,
                                                 .upstream_group_hash = job.client_ctx.upstream_group_hash,
                                                 .parsed_question = &job.question,
                                                 .skip_cache_lookup = job.skip_cache_lookup})
            .sync_wait();
    const auto final_res = finalize_resolved_response(job.query_wire, job.question, job.client_ctx, job.snapshot,
                                                      job.started_at, resp_res, reply_buf, false);
    if (resp_res && resp_res->from_cache && resp_res->needs_refresh) {
      enqueue_background_refresh(job.query_wire, job.peer, job.question, job.client_ctx, job.snapshot);
    }
    if (final_res && *final_res > 0) {
      ssize_t sent = -1;
      do {
        sent = ::sendto(sock_fd_, reply_buf.data(), *final_res, MSG_DONTWAIT, job.peer.raw(), job.peer.len);
      } while (sent < 0 && errno == EINTR);
      if (sent >= 0) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        {
          const std::scoped_lock lock(reply_mu_);
          completed_replies_.push_back(CompletedUdpReply{
              .reply_wire = std::vector<std::byte>(reply_buf.begin(),
                                                   reply_buf.begin() + static_cast<std::ptrdiff_t>(*final_res)),
              .peer = job.peer,
          });
        }
        notify_wakeup();
      }
    }
  }
}

void DnsServer::send_reply(std::span<const std::byte> reply_wire, const SocketAddr &peer) {
  if (reply_wire.empty() || reply_wire.size() > pool_.buf_size()) {
    return;
  }
  auto buf_res = pool_.acquire();
  if (!buf_res) {
    return;
  }
  BufHandle send_buf = *buf_res;
  send_buf.len = static_cast<std::uint32_t>(reply_wire.size());
  const auto dst = pool_.resolve(send_buf);
  std::memcpy(dst.data(), reply_wire.data(), reply_wire.size());

  const std::uint32_t slot = send_buf.buf_index;
  const std::uint64_t tag = kSendTagBase + slot;
  in_flight_sends_[slot] = send_buf;
  send_slot_active_[slot] = 1;
  if (const auto st = backend_.submit_sendto(backend_.ctx, sock_handle_, send_buf, peer, tag); !st) {
    send_slot_active_[slot] = 0;
    [[maybe_unused]] const auto rel = pool_.release(send_buf);
  }
}

Result<std::size_t> DnsServer::finalize_resolved_response(std::span<const std::byte> query_wire,
                                                          const DnsQuestion &question, const ClientContext &client_ctx,
                                                          const std::shared_ptr<const RuleSnapshot> &snapshot,
                                                          std::chrono::steady_clock::time_point started_at,
                                                          const Result<DnsResponse> &resp_res,
                                                          std::span<std::byte> response_buf, bool is_tcp) const {
  const auto record_obs = [&](MatchAction action, CacheLookupStatus cache_status, bool upstream_error,
                              bool has_rule_loc, std::uint16_t list_idx, std::uint64_t file_offset) {
    NXDROP_TU::record_query_obs(config_, started_at, question, client_ctx,
                                NXDROP_TU::QueryObsRecord{
                                    .action = action,
                                    .cache_status = cache_status,
                                    .upstream_error = upstream_error,
                                    .has_rule_loc = has_rule_loc,
                                    .list_idx = list_idx,
                                    .file_offset = file_offset,
                                });
  };

  if (!resp_res) {
    record_obs(MatchAction::Allow, CacheLookupStatus::Miss, true, false, 0, 0);
    return std::unexpected(resp_res.error());
  }

  const CacheLookupStatus cache_status = NXDROP_TU::classify_cache_status(*resp_res);
  const auto finalize_blocked = [&](std::uint16_t list_idx, std::uint64_t file_offset) -> Result<std::size_t> {
    record_obs(MatchAction::Block, cache_status, false, true, list_idx, file_offset);
    const auto built = build_blocked_response(query_wire, question, block_cfg_, response_buf);
    if (!built || is_tcp) {
      return built;
    }
    return shape_dns_response(std::span<const std::byte>(response_buf.data(), *built), question, response_buf,
                              ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = false});
  };
  const bool filtering_active =
      ((config_.protection == nullptr) || config_.protection->is_enabled()) && client_ctx.filtering_enabled;

  if (filtering_active) {
    if (const auto blocked_cname = NXDROP_TU::find_blocked_cname(snapshot.get(), resp_res->wire, question, client_ctx);
        blocked_cname.has_value()) {
      return finalize_blocked(blocked_cname->list_idx, blocked_cname->file_offset);
    }

    if (const auto blocked_ip = NXDROP_TU::find_blocked_answer_ip(snapshot.get(), resp_res->wire, question, client_ctx);
        blocked_ip.has_value()) {
      return finalize_blocked(blocked_ip->list_idx, blocked_ip->file_offset);
    }
  }

  const auto shaped = shape_dns_response(resp_res->wire, question, response_buf,
                                         ResponseShapeOptions{.is_tcp = is_tcp, .emit_edns_opt = true});
  if (!shaped) {
    record_obs(MatchAction::Allow, cache_status, true, false, 0, 0);
    return std::unexpected(shaped.error());
  }
  record_obs(MatchAction::Allow, cache_status, false, false, 0, 0);
  return shaped;
}

Result<std::size_t> DnsServer::process_query(std::span<const std::byte> query_wire, const SocketAddr &peer,
                                             std::span<std::byte> response_buf, bool is_tcp) {
  const auto started_at = std::chrono::steady_clock::now();

  DnsQuestion question{};
  if (const auto st = parse_dns_query(query_wire, question); !st) {
    return std::unexpected(st.error());
  }

  const auto maybe_shape_synth = [&](const Result<std::size_t> &res) -> Result<std::size_t> {
    if (!res || is_tcp) {
      return res;
    }
    return shape_dns_response(std::span<const std::byte>(response_buf.data(), *res), question, response_buf,
                              ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = false});
  };

  const IpAddr peer_ip = IpAddr::from_socket_addr(peer);
  if (is_access_denied(peer_ip, question.qname()) || !allow_rate_limit(peer_ip, started_at)) {
    const ClientContext refused_ctx{.ip = peer_ip, .name = {}, .tags = {}};
    NXDROP_TU::record_query_obs(config_, started_at, question, refused_ctx,
                                NXDROP_TU::QueryObsRecord{.action = MatchAction::Block,
                                                          .cache_status = CacheLookupStatus::Miss,
                                                          .upstream_error = false,
                                                          .has_rule_loc = false,
                                                          .list_idx = 0,
                                                          .file_offset = 0});
    return maybe_shape_synth(build_blocked_response(query_wire, question, BlockMode::Refused, response_buf));
  }

  const bool protection_enabled = (config_.protection == nullptr) || config_.protection->is_enabled();
  const ClientContext client_ctx = (client_registry_ != nullptr) ? client_registry_->resolve(peer)
                                                                 : ClientContext{.ip = peer_ip, .name = {}, .tags = {}};

  std::shared_ptr<const RuleSnapshot> snapshot;
  if (protection_enabled && client_ctx.filtering_enabled && rule_store_ != nullptr) {
    snapshot = rule_store_->load();
  }

  if (snapshot != nullptr) {
    const MatchQuery mq{.qname = question.qname(), .qtype = question.qtype, .client = &client_ctx};
    const MatchResult match = snapshot->match(mq);
    if (match.action == MatchAction::Block) {
      NXDROP_TU::record_query_obs(config_, started_at, question, client_ctx,
                                  NXDROP_TU::QueryObsRecord{.action = MatchAction::Block,
                                                            .cache_status = CacheLookupStatus::Miss,
                                                            .upstream_error = false,
                                                            .has_rule_loc = true,
                                                            .list_idx = match.list_idx,
                                                            .file_offset = match.file_offset});
      return maybe_shape_synth(build_blocked_response(query_wire, question, block_cfg_, response_buf));
    }
    if (match.action == MatchAction::Rewrite && match.rewrite.has_value()) {
      NXDROP_TU::record_query_obs(config_, started_at, question, client_ctx,
                                  NXDROP_TU::QueryObsRecord{.action = MatchAction::Rewrite,
                                                            .cache_status = CacheLookupStatus::Miss,
                                                            .upstream_error = false,
                                                            .has_rule_loc = true,
                                                            .list_idx = match.list_idx,
                                                            .file_offset = match.file_offset});
      auto built = NXDROP_TU::build_match_rewrite_response(query_wire, question, match, response_buf);
      if (!built && !is_tcp && built.error().code == ErrorCode::ResourceExhausted) {
        std::vector<std::byte> large_buf(65535);
        const auto large_res = NXDROP_TU::build_match_rewrite_response(query_wire, question, match, large_buf);
        if (!large_res) {
          return large_res;
        }
        return shape_dns_response(std::span<const std::byte>(large_buf.data(), *large_res), question, response_buf,
                                  ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = false});
      }
      return maybe_shape_synth(built);
    }
  }

  const auto resp_res = resolver_
                            .resolve(resolver_.ctx, DnsQueryView{.wire = query_wire,
                                                                 .client_port = peer.port(),
                                                                 .is_tcp = is_tcp,
                                                                 .client_ip = peer_ip,
                                                                 .override_upstreams = client_ctx.upstreams,
                                                                 .upstream_group_hash = client_ctx.upstream_group_hash})
                            .sync_wait();
  const auto finalized = finalize_resolved_response(query_wire, question, client_ctx, snapshot, started_at, resp_res,
                                                    response_buf, is_tcp);
  if (resp_res && resp_res->from_cache && resp_res->needs_refresh) {
    enqueue_background_refresh(query_wire, peer, question, client_ctx, std::move(snapshot));
  }
  return finalized;
}

Result<std::size_t> DnsServer::query_handler_trampoline(void *ctx, std::span<const std::byte> query_wire,
                                                        const SocketAddr &peer, std::span<std::byte> response_buf) {
  auto *server = static_cast<DnsServer *>(ctx);
  return server->process_query(query_wire, peer, response_buf, true);
}

void DnsServer::send_udp_rewrite_reply(std::span<const std::byte> query_wire, const DnsQuestion &question,
                                       const MatchResult &match, std::span<std::byte> reply_buf,
                                       const SocketAddr &peer) {
  const auto res = NXDROP_TU::build_match_rewrite_response(query_wire, question, match, reply_buf);
  if (res.has_value()) {
    if (const auto shaped = shape_dns_response(reply_buf.first(*res), question, reply_buf,
                                               ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = false});
        shaped.has_value()) {
      send_reply(reply_buf.first(*shaped), peer);
    }
    return;
  }
  if (res.error().code != ErrorCode::ResourceExhausted) {
    return;
  }
  std::vector<std::byte> large_buf(65535);
  const auto large_res = NXDROP_TU::build_match_rewrite_response(query_wire, question, match, large_buf);
  if (!large_res.has_value()) {
    return;
  }
  if (const auto shaped = shape_dns_response(std::span<const std::byte>(large_buf.data(), *large_res), question,
                                             reply_buf, ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = false});
      shaped.has_value()) {
    send_reply(reply_buf.first(*shaped), peer);
  }
}

bool DnsServer::try_serve_cached_udp(std::span<const std::byte> query_wire, const DnsQuestion &question,
                                     const IpAddr &peer_ip, const ClientContext &client_ctx,
                                     std::shared_ptr<const RuleSnapshot> &snapshot,
                                     std::chrono::steady_clock::time_point started_at, std::span<std::byte> reply_buf,
                                     const SocketAddr &peer, bool &skip_cache_lookup) {
  if (resolver_.try_resolve_cached == nullptr) {
    return false;
  }
  const auto cached_res =
      resolver_.try_resolve_cached(resolver_.ctx, question, peer_ip, reply_buf, client_ctx.upstream_group_hash);
  if (!cached_res.has_value()) {
    if (cached_res.error().code == ErrorCode::ResourceExhausted) {
      skip_cache_lookup = false;
    }
    return false;
  }

  const CacheLookupStatus cache_status = cached_res->stale_hit ? CacheLookupStatus::StaleHit : CacheLookupStatus::Hit;
  const std::span<const std::byte> cached_wire = reply_buf.first(cached_res->bytes_written);
  auto blocked_resp = NXDROP_TU::find_blocked_cname(snapshot.get(), cached_wire, question, client_ctx);
  if (!blocked_resp.has_value()) {
    blocked_resp = NXDROP_TU::find_blocked_answer_ip(snapshot.get(), cached_wire, question, client_ctx);
  }
  if (blocked_resp.has_value()) {
    NXDROP_TU::record_query_obs(config_, started_at, question, client_ctx,
                                NXDROP_TU::QueryObsRecord{.action = MatchAction::Block,
                                                          .cache_status = cache_status,
                                                          .upstream_error = false,
                                                          .has_rule_loc = true,
                                                          .list_idx = blocked_resp->list_idx,
                                                          .file_offset = blocked_resp->file_offset});
    if (const auto res = build_blocked_response(query_wire, question, block_cfg_, reply_buf); res.has_value()) {
      if (const auto shaped = shape_dns_response(reply_buf.first(*res), question, reply_buf,
                                                 ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = false});
          shaped.has_value()) {
        send_reply(reply_buf.first(*shaped), peer);
      }
    }
    if (cached_res->needs_refresh) {
      enqueue_background_refresh(query_wire, peer, question, client_ctx, std::move(snapshot));
    }
    return true;
  }

  const auto shaped = shape_dns_response(cached_wire, question, reply_buf,
                                         ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = true});
  if (!shaped.has_value()) {
    return false;
  }
  NXDROP_TU::record_query_obs(config_, started_at, question, client_ctx,
                              NXDROP_TU::QueryObsRecord{.action = MatchAction::Allow,
                                                        .cache_status = cache_status,
                                                        .upstream_error = false,
                                                        .has_rule_loc = false,
                                                        .list_idx = 0,
                                                        .file_offset = 0});
  send_reply(reply_buf.first(*shaped), peer);
  if (cached_res->needs_refresh) {
    enqueue_background_refresh(query_wire, peer, question, client_ctx, std::move(snapshot));
  }
  return true;
}

void DnsServer::handle_query(std::span<const std::byte> query_wire, const SocketAddr &peer) {
  const auto started_at = std::chrono::steady_clock::now();

  DnsQuestion question{};
  if (!parse_dns_query(query_wire, question)) {
    return;
  }

  std::array<std::byte, 4096> reply_buf{};
  const auto send_udp_synth = [&](std::size_t len) {
    if (const auto shaped = shape_dns_response(std::span<const std::byte>(reply_buf.data(), len), question, reply_buf,
                                               ResponseShapeOptions{.is_tcp = false, .emit_edns_opt = false});
        shaped.has_value()) {
      send_reply(std::span<const std::byte>(reply_buf.data(), *shaped), peer);
    }
  };
  const IpAddr peer_ip = IpAddr::from_socket_addr(peer);
  if (is_access_denied(peer_ip, question.qname()) || !allow_rate_limit(peer_ip, started_at)) {
    const ClientContext refused_ctx{.ip = peer_ip, .name = {}, .tags = {}};
    NXDROP_TU::record_query_obs(config_, started_at, question, refused_ctx,
                                NXDROP_TU::QueryObsRecord{.action = MatchAction::Block,
                                                          .cache_status = CacheLookupStatus::Miss,
                                                          .upstream_error = false,
                                                          .has_rule_loc = false,
                                                          .list_idx = 0,
                                                          .file_offset = 0});
    if (const auto res = build_blocked_response(query_wire, question, BlockMode::Refused, reply_buf); res.has_value()) {
      send_udp_synth(*res);
    }
    return;
  }

  const bool protection_enabled = (config_.protection == nullptr) || config_.protection->is_enabled();
  const ClientContext client_ctx = (client_registry_ != nullptr) ? client_registry_->resolve(peer)
                                                                 : ClientContext{.ip = peer_ip, .name = {}, .tags = {}};

  std::shared_ptr<const RuleSnapshot> snapshot;
  if (protection_enabled && client_ctx.filtering_enabled && rule_store_ != nullptr) {
    snapshot = rule_store_->load();
  }

  if (snapshot != nullptr) {
    const MatchQuery mq{.qname = question.qname(), .qtype = question.qtype, .client = &client_ctx};
    const MatchResult match = snapshot->match(mq);
    if (match.action == MatchAction::Block) {
      NXDROP_TU::record_query_obs(config_, started_at, question, client_ctx,
                                  NXDROP_TU::QueryObsRecord{.action = MatchAction::Block,
                                                            .cache_status = CacheLookupStatus::Miss,
                                                            .upstream_error = false,
                                                            .has_rule_loc = true,
                                                            .list_idx = match.list_idx,
                                                            .file_offset = match.file_offset});
      if (const auto res = build_blocked_response(query_wire, question, block_cfg_, reply_buf); res.has_value()) {
        send_udp_synth(*res);
      }
      return;
    }
    if (match.action == MatchAction::Rewrite && match.rewrite.has_value()) {
      NXDROP_TU::record_query_obs(config_, started_at, question, client_ctx,
                                  NXDROP_TU::QueryObsRecord{.action = MatchAction::Rewrite,
                                                            .cache_status = CacheLookupStatus::Miss,
                                                            .upstream_error = false,
                                                            .has_rule_loc = true,
                                                            .list_idx = match.list_idx,
                                                            .file_offset = match.file_offset});
      send_udp_rewrite_reply(query_wire, question, match, reply_buf, peer);
      return;
    }
  }

  // Fast path: serve cache hits synchronously on the worker loop with zero heap allocations.
  bool skip_cache_lookup = true;
  if (try_serve_cached_udp(query_wire, question, peer_ip, client_ctx, snapshot, started_at, reply_buf, peer,
                           skip_cache_lookup)) {
    return;
  }

  // Slow path: dispatch cache misses asynchronously so concurrent UDP queries do not serialize.
  {
    const std::scoped_lock lock(job_mu_);
    pending_jobs_.push_back(PendingQueryJob{
        .query_wire = std::vector<std::byte>(query_wire.begin(), query_wire.end()),
        .peer = peer,
        .started_at = started_at,
        .question = question,
        .client_ctx = client_ctx,
        .snapshot = std::move(snapshot),
        .skip_cache_lookup = skip_cache_lookup,
    });
  }
  job_cv_.notify_one();
}

Status DnsServer::handle_recv_completion(const Completion &c) {
  if (use_multishot_recv_) {
    if (c.res > 0 && (c.flags & kCompletionFlagBuffer) != 0U) {
      SocketAddr peer{};
      std::span<const std::byte> wire{};
      if (backend_.decode_multishot_recv(backend_.ctx, kRecvBufGroupId, c.buf_id, c.res, &peer, &wire)) {
        handle_query(wire, peer);
      }
      [[maybe_unused]] const auto ret = backend_.return_buf(backend_.ctx, kRecvBufGroupId, c.buf_id);
    }
    if ((c.flags & kCompletionFlagMore) == 0U) {
      recv_armed_ = false;
      return post_recv();
    }
    return {};
  }

  recv_armed_ = false;
  if (c.res > 0) {
    const auto packet_len = static_cast<std::size_t>(c.res);
    const auto wire = pool_.resolve(recv_buf_).first(packet_len);
    const SocketAddr peer = recv_peer_;
    handle_query(wire, peer);
  }
  return post_recv();
}

Status DnsServer::poll_once(int timeout_ms) {
  ensure_async_workers_started();
  drain_completed_replies();

  const auto polled = backend_.poll_completions(backend_.ctx, comp_buf_, timeout_ms);
  if (!polled) {
    return std::unexpected(polled.error());
  }

  for (std::size_t i = 0; i < *polled; ++i) {
    const Completion &c = comp_buf_[i];
    if (c.user_data == kRecvOpTag) {
      if (const auto st = handle_recv_completion(c); !st) {
        return st;
      }
    } else if (c.user_data == kWakeupOpTag) {
      wakeup_armed_ = false;
      drain_completed_replies();
      if (const auto st = post_wakeup_recv(); !st) {
        return st;
      }
    } else if (c.user_data >= kSendTagBase) {
      const auto slot = static_cast<std::size_t>(c.user_data - kSendTagBase);
      if (slot < send_slot_active_.size() && send_slot_active_[slot] != 0) {
        send_slot_active_[slot] = 0;
        [[maybe_unused]] const auto rel = pool_.release(in_flight_sends_[slot]);
      }
    }
  }

  drain_completed_replies();
  return {};
}

void DnsServer::stop() noexcept {
  stop_requested_.store(true, std::memory_order_relaxed);
  for (auto &listener : encrypted_listeners_) {
    if (listener) {
      listener->stop();
    }
  }
}

void DnsServer::run() {
  ensure_async_workers_started();
  stop_requested_.store(false, std::memory_order_relaxed);
  std::vector<std::thread> listener_threads;
  listener_threads.reserve(encrypted_listeners_.size());
  for (const auto &listener : encrypted_listeners_) {
    listener_threads.emplace_back([ptr = listener.get()] { ptr->run(); });
  }

  while (!stop_requested_.load(std::memory_order_relaxed)) {
    if (!poll_once(20)) {
      break;
    }
  }

  for (auto &listener : encrypted_listeners_) {
    if (listener) {
      listener->stop();
    }
  }
  for (std::thread &t : listener_threads) {
    if (t.joinable()) {
      t.join();
    }
  }
}

} // namespace nxdrop
