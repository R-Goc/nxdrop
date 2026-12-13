#include <dns/DnsServer.hpp>

#include <array>
#include <cstring>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace nxdrop {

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

  auto backend_res = select_io_backend(config.io_config);
  if (!backend_res) {
    ::close(sock_fd);
    cleanup_resolver();
    return std::unexpected(backend_res.error());
  }
  const IoBackend backend = *backend_res;

  auto pool_res = BufferPool::create(config.buffer_count, config.buffer_size);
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

  auto server = std::unique_ptr<DnsServer>(new DnsServer());
  server->config_ = config;
  server->resolver_ = resolver;
  server->rule_store_ = rule_store;
  server->client_registry_ = client_registry;
  server->backend_ = backend;
  server->pool_ = std::move(*pool_res);
  server->sock_fd_ = sock_fd;
  server->sock_handle_ = *fh_res;
  server->bound_addr_ = *bound_res;
  server->recv_buf_ = *recv_buf_res;

  if (const auto st = server->post_recv(); !st) {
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
  if (backend_.ctx != nullptr) {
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
  if (sock_fd_ >= 0) {
    ::close(sock_fd_);
  }
}

Status DnsServer::post_recv() {
  if (recv_armed_) {
    return {};
  }
  if (const auto st = backend_.submit_recvfrom(backend_.ctx, sock_handle_, recv_buf_, &recv_peer_, kRecvOpTag); !st) {
    return st;
  }
  recv_armed_ = true;
  return {};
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

  const std::uint64_t tag = next_send_tag_++;
  in_flight_sends_.emplace(tag, send_buf);
  if (const auto st = backend_.submit_sendto(backend_.ctx, sock_handle_, send_buf, peer, tag); !st) {
    in_flight_sends_.erase(tag);
    [[maybe_unused]] const auto rel = pool_.release(send_buf);
  }
}

Result<std::size_t> DnsServer::process_query(std::span<const std::byte> query_wire, const SocketAddr &peer,
                                             std::span<std::byte> response_buf, bool is_tcp) {
  DnsQuestion question{};
  if (const auto st = parse_dns_query(query_wire, question); !st) {
    return std::unexpected(st.error());
  }

  std::shared_ptr<const RuleSnapshot> snapshot;
  if (rule_store_ != nullptr) {
    snapshot = rule_store_->load();
  }

  const ClientContext client_ctx = (client_registry_ != nullptr)
                                       ? client_registry_->resolve(peer)
                                       : ClientContext{.ip = IpAddr::from_socket_addr(peer), .name = {}, .tags = {}};

  if (snapshot != nullptr) {
    const MatchQuery mq{.qname = question.qname(), .qtype = question.qtype, .client = &client_ctx};
    const MatchResult match = snapshot->match(mq);
    if (match.action == MatchAction::Block) {
      return build_blocked_response(query_wire, question, config_.block_mode, response_buf);
    }
    if (match.action == MatchAction::Rewrite && match.rewrite.has_value() && match.rewrite->rrtype == 0) {
      BlockMode mode = config_.block_mode;
      if (match.rewrite->rcode == kDnsRcodeNxDomain) {
        mode = BlockMode::NxDomain;
      } else if (match.rewrite->rcode == kDnsRcodeRefused) {
        mode = BlockMode::Refused;
      }
      return build_blocked_response(query_wire, question, mode, response_buf);
    }
  }

  auto resp_res =
      resolver_.resolve(resolver_.ctx, DnsQueryView{.wire = query_wire, .client_port = peer.port(), .is_tcp = is_tcp})
          .sync_wait();
  if (!resp_res) {
    return std::unexpected(resp_res.error());
  }

  if (snapshot != nullptr) {
    std::vector<std::string> cnames;
    if (extract_cname_targets(resp_res->wire, cnames)) {
      for (const std::string &cname : cnames) {
        const MatchQuery cname_q{.qname = cname, .qtype = question.qtype, .client = &client_ctx};
        if (snapshot->match(cname_q).action == MatchAction::Block) {
          return build_blocked_response(query_wire, question, config_.block_mode, response_buf);
        }
      }
    }
  }

  if (resp_res->wire.size() > response_buf.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "response exceeds buffer size"});
  }
  std::memcpy(response_buf.data(), resp_res->wire.data(), resp_res->wire.size());
  return resp_res->wire.size();
}

Result<std::size_t> DnsServer::query_handler_trampoline(void *ctx, std::span<const std::byte> query_wire,
                                                        const SocketAddr &peer, std::span<std::byte> response_buf) {
  auto *server = static_cast<DnsServer *>(ctx);
  return server->process_query(query_wire, peer, response_buf, true);
}

void DnsServer::handle_query(std::span<const std::byte> query_wire, const SocketAddr &peer) {
  std::array<std::byte, 4096> reply_buf{};
  if (const auto res = process_query(query_wire, peer, reply_buf, false); res.has_value()) {
    send_reply(std::span<const std::byte>(reply_buf.data(), *res), peer);
  }
}

Status DnsServer::poll_once(int timeout_ms) {
  std::array<Completion, 16> comps{};
  const auto polled = backend_.poll_completions(backend_.ctx, comps, timeout_ms);
  if (!polled) {
    return std::unexpected(polled.error());
  }

  for (std::size_t i = 0; i < *polled; ++i) {
    const Completion &c = comps[i];
    if (c.user_data == kRecvOpTag) {
      recv_armed_ = false;
      if (c.res > 0) {
        const auto packet_len = static_cast<std::size_t>(c.res);
        const auto wire = pool_.resolve(recv_buf_).first(packet_len);
        const SocketAddr peer = recv_peer_;
        handle_query(wire, peer);
      }
      if (const auto st = post_recv(); !st) {
        return st;
      }
    } else if (const auto it = in_flight_sends_.find(c.user_data); it != in_flight_sends_.end()) {
      [[maybe_unused]] const auto rel = pool_.release(it->second);
      in_flight_sends_.erase(it);
    }
  }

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
