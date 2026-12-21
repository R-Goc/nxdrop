// SPDX-License-Identifier: BSD-3-Clause

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dns/DnsMessage.hpp>
#include <dns/DnsServer.hpp>
#include <fcntl.h>
#include <fstream>
#include <io/IoBackend.hpp>
#include <io/SocketUtil.hpp>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <poll.h>
#include <print>
#include <resolver/ForwardingResolver.hpp>
#include <rules/RuleEngine.hpp>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <transport/ConnectionPool.hpp>
#include <transport/EncryptedListener.hpp>
#include <transport/UpstreamEndpoint.hpp>
#include <unistd.h>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

[[nodiscard]] std::uint64_t now_ns() noexcept {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

[[nodiscard]] std::vector<std::byte> build_dns_query(std::uint16_t txid, std::string_view qname,
                                                     std::uint16_t qtype = 1) {
  std::vector<std::byte> buf;
  buf.reserve(64);
  const auto push_u16 = [&buf](std::uint16_t v) {
    const auto u = static_cast<std::uint32_t>(v);
    buf.push_back(static_cast<std::byte>((u >> 8U) & 0xFFU));
    buf.push_back(static_cast<std::byte>(u & 0xFFU));
  };
  push_u16(txid);
  push_u16(0x0100U); // RD=1
  push_u16(1);       // QDCOUNT
  push_u16(0);       // ANCOUNT
  push_u16(0);       // NSCOUNT
  push_u16(0);       // ARCOUNT

  std::size_t pos = 0;
  while (pos < qname.size()) {
    const std::size_t dot = qname.find('.', pos);
    const std::size_t end = (dot == std::string_view::npos) ? qname.size() : dot;
    const std::size_t len = end - pos;
    buf.push_back(static_cast<std::byte>(len));
    for (std::size_t i = pos; i < end; ++i) {
      buf.push_back(static_cast<std::byte>(qname[i]));
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  buf.push_back(std::byte{0});
  push_u16(qtype);
  push_u16(1); // IN
  return buf;
}

class DummyUdpUpstream {
public:
  DummyUdpUpstream() = default;
  ~DummyUdpUpstream() { stop(); }

  DummyUdpUpstream(const DummyUdpUpstream &) = delete;
  DummyUdpUpstream &operator=(const DummyUdpUpstream &) = delete;

  [[nodiscard]] bool start() {
    fd_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd_ < 0) {
      return false;
    }
    int rcvbuf = 4 * 1024 * 1024;
    (void)::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    (void)::setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &rcvbuf, sizeof(rcvbuf));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(fd_, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
      ::close(fd_);
      fd_ = -1;
      return false;
    }
    socklen_t len = sizeof(addr);
    if (::getsockname(fd_, reinterpret_cast<sockaddr *>(&addr), &len) != 0) {
      ::close(fd_);
      fd_ = -1;
      return false;
    }
    port_ = ntohs(addr.sin_port);
    stop_.store(false, std::memory_order_relaxed);
    thread_ = std::thread([this] { run(); });
    return true;
  }

  void stop() {
    stop_.store(true, std::memory_order_relaxed);
    if (thread_.joinable()) {
      thread_.join();
    }
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

  [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
  void run() {
    std::array<std::byte, 512> rx{};
    std::array<std::byte, 512> tx{};
    while (!stop_.load(std::memory_order_relaxed)) {
      pollfd pfd{.fd = fd_, .events = POLLIN, .revents = 0};
      const int prc = ::poll(&pfd, 1, 10);
      if (prc <= 0) {
        continue;
      }
      for (;;) {
        sockaddr_in peer{};
        socklen_t peer_len = sizeof(peer);
        const ssize_t n = ::recvfrom(fd_, rx.data(), rx.size(), 0, reinterpret_cast<sockaddr *>(&peer), &peer_len);
        if (n < 0) {
          if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
          }
          break;
        }
        if (n < 12 || static_cast<std::size_t>(n) + 16 > tx.size()) {
          continue;
        }
        // Echo header + question, flip QR=1 RA=1 ANCOUNT=1, append compressed A record 93.184.216.34 TTL=300.
        std::memcpy(tx.data(), rx.data(), static_cast<std::size_t>(n));
        tx[2] = std::byte{0x81};
        tx[3] = std::byte{0x80};
        tx[6] = std::byte{0x00};
        tx[7] = std::byte{0x01};
        tx[8] = std::byte{0x00};
        tx[9] = std::byte{0x00};
        tx[10] = std::byte{0x00};
        tx[11] = std::byte{0x00};
        auto off = static_cast<std::size_t>(n);
        static constexpr std::array<std::uint8_t, 16> kAnswer = {
            0xC0, 0x0C,             // Name pointer to offset 12
            0x00, 0x01,             // TYPE A
            0x00, 0x01,             // CLASS IN
            0x00, 0x00, 0x01, 0x2C, // TTL 300
            0x00, 0x04,             // RDLENGTH 4
            93,   184,  216,  34,   // RDATA
        };
        std::memcpy(tx.data() + off, kAnswer.data(), kAnswer.size());
        off += kAnswer.size();
        (void)::sendto(fd_, tx.data(), off, 0, reinterpret_cast<const sockaddr *>(&peer), peer_len);
      }
    }
  }

  int fd_{-1};
  std::uint16_t port_{0};
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

struct BenchConfig {
  std::string backend{"both"};
  std::string scenario{"all"};
  std::string rules_path;
  std::uint32_t workers{1};
  std::uint32_t clients{4};
  std::uint32_t sockets_per_client{4};
  std::uint32_t inflight{32};
  std::uint32_t batch_size{64};
  std::uint32_t duration_ms{2000};
  bool query_log{false};
  std::string label{"external"};
  std::uint16_t target_udp{0};
  std::uint16_t target_tcp{0};
  std::uint16_t target_dot{0};
  std::uint16_t target_doh{0};
  std::uint16_t target_doq{0};
  std::uint16_t target_doh3{0};
};

struct BenchStats {
  std::uint64_t sent{0};
  std::uint64_t recv{0};
  std::uint64_t dropped{0};
  double elapsed_sec{0.0};
  double qps{0.0};
  double p50_us{0.0};
  double p95_us{0.0};
  double p99_us{0.0};
  double p999_us{0.0};
};

[[nodiscard]] double percentile_us(const std::vector<std::uint32_t> &sorted_us, double p) {
  if (sorted_us.empty()) {
    return 0.0;
  }
  const auto idx = static_cast<std::size_t>(p * static_cast<double>(sorted_us.size() - 1));
  return static_cast<double>(sorted_us[idx]);
}

[[nodiscard]] bool make_connected_udp_socket(std::uint16_t port, int &fd_out) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return false;
  }
  int buf_sz = 2 * 1024 * 1024;
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  dst.sin_port = htons(port);
  if (::connect(fd, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst)) != 0) {
    ::close(fd);
    return false;
  }
  fd_out = fd;
  return true;
}

[[nodiscard]] bool send_all_blocking(int fd, std::span<const std::byte> data) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return true;
}

[[nodiscard]] bool recv_all_blocking(int fd, std::span<std::byte> data) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::recv(fd, data.data() + off, data.size() - off, 0);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return true;
}

struct UdpClientState {
  int fd{-1};
  std::uint16_t next_txid{0};
  std::uint32_t outstanding{0};
  std::vector<std::uint64_t> sent_ns;
  std::vector<std::uint8_t> active;
  std::vector<std::uint16_t> active_ring;
  std::size_t ring_head{0};
};

[[nodiscard]] BenchStats run_udp_load(std::uint16_t server_port, const std::vector<std::vector<std::byte>> &queries,
                                      bool unique_qname_patch, const BenchConfig &cfg) {
  const std::uint32_t n_clients = std::max<std::uint32_t>(1U, cfg.clients);
  const std::uint32_t socks_per = std::max<std::uint32_t>(1U, cfg.sockets_per_client);
  const std::uint32_t max_inflight = std::clamp<std::uint32_t>(cfg.inflight, 1U, 4096U);

  std::vector<std::uint64_t> sent_per_thread(n_clients, 0);
  std::vector<std::uint64_t> recv_per_thread(n_clients, 0);
  std::vector<std::uint64_t> drop_per_thread(n_clients, 0);
  std::vector<std::vector<std::uint32_t>> lat_per_thread(n_clients);

  const auto t_start = Clock::now();
  const auto t_end = t_start + std::chrono::milliseconds(cfg.duration_ms);
  const auto t_drain_end = t_end + std::chrono::milliseconds(50);

  std::vector<std::thread> threads;
  threads.reserve(n_clients);

  for (std::uint32_t tid = 0; tid < n_clients; ++tid) {
    threads.emplace_back([&, tid] {
      std::vector<UdpClientState> socks(socks_per);
      std::vector<pollfd> pfds(socks_per);
      for (std::uint32_t s = 0; s < socks_per; ++s) {
        if (!make_connected_udp_socket(server_port, socks[s].fd)) {
          return;
        }
        socks[s].sent_ns.assign(65536, 0);
        socks[s].active.assign(65536, 0);
        socks[s].active_ring.reserve(static_cast<std::size_t>(max_inflight) * 2U);
        pfds[s] = pollfd{.fd = socks[s].fd, .events = POLLIN, .revents = 0};
      }

      auto &lats = lat_per_thread[tid];
      lats.reserve(200000);
      std::uint64_t local_sent = 0;
      std::uint64_t local_recv = 0;
      std::uint64_t local_drop = 0;
      std::uint64_t seq = static_cast<std::uint64_t>(tid) * 10000000ULL;

      constexpr std::size_t kClientBatch = 64;
      std::vector<std::array<std::byte, 128>> tx_bufs(kClientBatch);
      std::vector<iovec> tx_iovs(kClientBatch);
      std::vector<mmsghdr> tx_msgs(kClientBatch);
      std::vector<std::uint16_t> tx_ids(kClientBatch);

      std::vector<std::array<std::byte, 512>> rx_bufs(kClientBatch);
      std::vector<iovec> rx_iovs(kClientBatch);
      std::vector<mmsghdr> rx_msgs(kClientBatch);
      for (std::size_t i = 0; i < kClientBatch; ++i) {
        rx_iovs[i].iov_base = rx_bufs[i].data();
        rx_iovs[i].iov_len = rx_bufs[i].size();
        rx_msgs[i] = mmsghdr{};
        rx_msgs[i].msg_hdr.msg_iov = &rx_iovs[i];
        rx_msgs[i].msg_hdr.msg_iovlen = 1;
      }

      constexpr std::uint64_t kDropTimeoutNs = 50ULL * 1000ULL * 1000ULL;

      while (Clock::now() < t_drain_end) {
        const bool sending = Clock::now() < t_end;
        const std::uint64_t ts_now = now_ns();

        // 1. Top up in-flight window on each socket via sendmmsg.
        if (sending) {
          for (std::uint32_t s = 0; s < socks_per; ++s) {
            UdpClientState &st = socks[s];
            while (st.outstanding < max_inflight) {
              const std::size_t want = std::min<std::size_t>(kClientBatch, max_inflight - st.outstanding);
              std::size_t batch = 0;
              for (; batch < want; ++batch) {
                const std::uint16_t txid = st.next_txid++;
                if (st.active[txid] != 0) {
                  if (ts_now - st.sent_ns[txid] < kDropTimeoutNs) {
                    --st.next_txid;
                    break;
                  }
                  st.active[txid] = 0;
                  --st.outstanding;
                  ++local_drop;
                }
                const auto &tmpl = queries[seq % queries.size()];
                const std::size_t qlen = std::min<std::size_t>(tmpl.size(), tx_bufs[batch].size());
                std::memcpy(tx_bufs[batch].data(), tmpl.data(), qlen);
                const auto txid_u = static_cast<std::uint32_t>(txid);
                tx_bufs[batch][0] = static_cast<std::byte>((txid_u >> 8U) & 0xFFU);
                tx_bufs[batch][1] = static_cast<std::byte>(txid_u & 0xFFU);
                if (unique_qname_patch && qlen > 21) {
                  std::uint64_t v = seq;
                  for (std::size_t d = 0; d < 7; ++d) {
                    tx_bufs[batch][14 + d] = static_cast<std::byte>('0' + (v % 10U));
                    v /= 10U;
                  }
                }
                tx_ids[batch] = txid;
                tx_iovs[batch].iov_base = tx_bufs[batch].data();
                tx_iovs[batch].iov_len = qlen;
                tx_msgs[batch] = mmsghdr{};
                tx_msgs[batch].msg_hdr.msg_iov = &tx_iovs[batch];
                tx_msgs[batch].msg_hdr.msg_iovlen = 1;
                ++seq;
              }
              if (batch == 0) {
                break;
              }
              const std::uint64_t send_ts = now_ns();
              const int sent = ::sendmmsg(st.fd, tx_msgs.data(), static_cast<unsigned int>(batch), MSG_DONTWAIT);
              if (sent <= 0) {
                break;
              }
              const auto n_sent = static_cast<std::size_t>(sent);
              for (std::size_t i = 0; i < n_sent; ++i) {
                const std::uint16_t txid = tx_ids[i];
                st.sent_ns[txid] = send_ts;
                st.active[txid] = 1;
                ++st.outstanding;
              }
              local_sent += n_sent;
              if (n_sent < batch) {
                break;
              }
            }
          }
        }

        // 2. Drain all ready replies via recvmmsg.
        bool any_rx = false;
        for (std::uint32_t s = 0; s < socks_per; ++s) {
          UdpClientState &st = socks[s];
          for (;;) {
            const int rn =
                ::recvmmsg(st.fd, rx_msgs.data(), static_cast<unsigned int>(kClientBatch), MSG_DONTWAIT, nullptr);
            if (rn <= 0) {
              break;
            }
            const std::uint64_t recv_ts = now_ns();
            const auto n_rx = static_cast<std::size_t>(rn);
            for (std::size_t i = 0; i < n_rx; ++i) {
              if (rx_msgs[i].msg_len >= 12) {
                const auto &rb = rx_bufs[i];
                const auto rx_txid = static_cast<std::uint16_t>((static_cast<std::uint32_t>(rb[0]) << 8U) |
                                                                static_cast<std::uint32_t>(rb[1]));
                if (st.active[rx_txid] != 0) {
                  const std::uint64_t lat_ns = recv_ts - st.sent_ns[rx_txid];
                  st.active[rx_txid] = 0;
                  --st.outstanding;
                  ++local_recv;
                  if ((local_recv & 3U) == 0U) {
                    lats.push_back(static_cast<std::uint32_t>(lat_ns / 1000ULL));
                  }
                  any_rx = true;
                }
              }
            }
            if (n_rx < kClientBatch) {
              break;
            }
          }
        }

        if (!any_rx) {
          std::uint32_t total_out = 0;
          for (const auto &st : socks) {
            total_out += st.outstanding;
          }
          if (!sending && total_out == 0) {
            break;
          }
          (void)::poll(pfds.data(), pfds.size(), 1);
          // Expire stale in-flight entries if server dropped packets.
          const std::uint64_t sweep_now = now_ns();
          for (auto &st : socks) {
            if (st.outstanding == 0) {
              continue;
            }
            for (std::uint32_t idx = 0; idx < 65536U; ++idx) {
              if (st.active[idx] != 0 && (sweep_now - st.sent_ns[idx]) >= kDropTimeoutNs) {
                st.active[idx] = 0;
                --st.outstanding;
                ++local_drop;
              }
            }
          }
        }
      }

      for (const auto &st : socks) {
        local_drop += st.outstanding;
        if (st.fd >= 0) {
          ::close(st.fd);
        }
      }
      sent_per_thread[tid] = local_sent;
      recv_per_thread[tid] = local_recv;
      drop_per_thread[tid] = local_drop;
    });
  }

  for (auto &t : threads) {
    t.join();
  }

  const double elapsed_sec = std::chrono::duration<double>(Clock::now() - t_start).count();
  BenchStats out{};
  out.elapsed_sec = static_cast<double>(cfg.duration_ms) / 1000.0;
  std::vector<std::uint32_t> all_lats;
  for (std::uint32_t tid = 0; tid < n_clients; ++tid) {
    out.sent += sent_per_thread[tid];
    out.recv += recv_per_thread[tid];
    out.dropped += drop_per_thread[tid];
    all_lats.insert(all_lats.end(), lat_per_thread[tid].begin(), lat_per_thread[tid].end());
  }
  std::ranges::sort(all_lats);
  out.qps = (elapsed_sec > 0.0) ? static_cast<double>(out.recv) / out.elapsed_sec : 0.0;
  out.p50_us = percentile_us(all_lats, 0.50);
  out.p95_us = percentile_us(all_lats, 0.95);
  out.p99_us = percentile_us(all_lats, 0.99);
  out.p999_us = percentile_us(all_lats, 0.999);
  return out;
}

[[nodiscard]] BenchStats run_tcp_load(std::uint16_t tcp_port, const std::vector<std::vector<std::byte>> &queries,
                                      const BenchConfig &cfg) {
  const std::uint32_t n_clients = std::max<std::uint32_t>(1U, cfg.clients);
  std::vector<std::uint64_t> sent_per_thread(n_clients, 0);
  std::vector<std::uint64_t> recv_per_thread(n_clients, 0);
  std::vector<std::vector<std::uint32_t>> lat_per_thread(n_clients);

  const auto t_start = Clock::now();
  const auto t_end = t_start + std::chrono::milliseconds(cfg.duration_ms);

  std::vector<std::thread> threads;
  threads.reserve(n_clients);

  for (std::uint32_t tid = 0; tid < n_clients; ++tid) {
    threads.emplace_back([&, tid] {
      const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (fd < 0) {
        return;
      }
      int one = 1;
      (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
      sockaddr_in dst{};
      dst.sin_family = AF_INET;
      dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      dst.sin_port = htons(tcp_port);
      if (::connect(fd, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst)) != 0) {
        ::close(fd);
        return;
      }

      auto &lats = lat_per_thread[tid];
      lats.reserve(100000);
      std::uint64_t seq = 0;
      std::array<std::byte, 512> rx{};
      std::vector<std::byte> frame;

      while (Clock::now() < t_end) {
        const auto &q = queries[seq % queries.size()];
        frame.resize(2 + q.size());
        frame[0] = static_cast<std::byte>((q.size() >> 8U) & 0xFFU);
        frame[1] = static_cast<std::byte>(q.size() & 0xFFU);
        std::memcpy(frame.data() + 2, q.data(), q.size());
        const auto txid_u = static_cast<std::uint32_t>(seq & 0xFFFFU);
        frame[2] = static_cast<std::byte>((txid_u >> 8U) & 0xFFU);
        frame[3] = static_cast<std::byte>(txid_u & 0xFFU);

        const std::uint64_t t0 = now_ns();
        if (!send_all_blocking(fd, frame)) {
          break;
        }
        ++sent_per_thread[tid];

        std::array<std::byte, 2> len_hdr{};
        if (!recv_all_blocking(fd, len_hdr)) {
          break;
        }
        const auto resp_len = static_cast<std::size_t>((static_cast<std::uint32_t>(len_hdr[0]) << 8U) |
                                                       static_cast<std::uint32_t>(len_hdr[1]));
        if (resp_len == 0 || resp_len > rx.size()) {
          break;
        }
        if (!recv_all_blocking(fd, std::span<std::byte>(rx.data(), resp_len))) {
          break;
        }
        const std::uint64_t t1 = now_ns();
        ++recv_per_thread[tid];
        lats.push_back(static_cast<std::uint32_t>((t1 - t0) / 1000ULL));
        ++seq;
      }
      ::close(fd);
    });
  }

  for (auto &t : threads) {
    t.join();
  }

  const double elapsed_sec = std::chrono::duration<double>(Clock::now() - t_start).count();
  BenchStats out{};
  out.elapsed_sec = elapsed_sec;
  std::vector<std::uint32_t> all_lats;
  for (std::uint32_t tid = 0; tid < n_clients; ++tid) {
    out.sent += sent_per_thread[tid];
    out.recv += recv_per_thread[tid];
    all_lats.insert(all_lats.end(), lat_per_thread[tid].begin(), lat_per_thread[tid].end());
  }
  out.dropped = (out.sent > out.recv) ? (out.sent - out.recv) : 0;
  std::ranges::sort(all_lats);
  out.qps = (elapsed_sec > 0.0) ? static_cast<double>(out.recv) / elapsed_sec : 0.0;
  out.p50_us = percentile_us(all_lats, 0.50);
  out.p95_us = percentile_us(all_lats, 0.95);
  out.p99_us = percentile_us(all_lats, 0.99);
  out.p999_us = percentile_us(all_lats, 0.999);
  return out;
}

void warm_udp_cache(std::uint16_t port, const std::vector<std::vector<std::byte>> &queries) {
  int fd = -1;
  if (!make_connected_udp_socket(port, fd)) {
    return;
  }
  std::array<std::byte, 512> rx{};
  for (const auto &q : queries) {
    (void)::send(fd, q.data(), q.size(), 0);
    pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
    if (::poll(&pfd, 1, 200) > 0) {
      (void)::recv(fd, rx.data(), rx.size(), 0);
    }
  }
  ::close(fd);
}

void print_row(std::string_view backend_name, std::string_view scenario, const BenchStats &st,
               std::string_view extra = {}) {
  const double drop_pct =
      (st.sent > 0) ? (100.0 * static_cast<double>(st.dropped) / static_cast<double>(st.sent)) : 0.0;
  if (extra.empty()) {
    std::println(
        "  {:<10} {:<14} {:>10.1f} QPS | p50 {:>6.0f} us  p95 {:>6.0f} us  p99 {:>6.0f} us  p99.9 {:>6.0f} us | "
        "recv={} drop={} ({:.2f}%)",
        backend_name, scenario, st.qps, st.p50_us, st.p95_us, st.p99_us, st.p999_us, st.recv, st.dropped, drop_pct);
  } else {
    std::println(
        "  {:<10} {:<14} {:>10.1f} QPS | p50 {:>6.0f} us  p95 {:>6.0f} us  p99 {:>6.0f} us  p99.9 {:>6.0f} us | "
        "recv={} drop={} ({:.2f}%) [{}]",
        backend_name, scenario, st.qps, st.p50_us, st.p95_us, st.p99_us, st.p999_us, st.recv, st.dropped, drop_pct,
        extra);
  }
}

[[nodiscard]] nxdrop::TlsCredentials generate_ephemeral_self_signed_tls() {
  struct EvpPkeyDel {
    void operator()(EVP_PKEY *k) const noexcept { EVP_PKEY_free(k); }
  };
  struct X509Del {
    void operator()(X509 *x) const noexcept { X509_free(x); }
  };
  struct X509NameDel {
    void operator()(X509_NAME *n) const noexcept { X509_NAME_free(n); }
  };
  struct BioDel {
    void operator()(BIO *b) const noexcept { BIO_free(b); }
  };

  const std::unique_ptr<EVP_PKEY, EvpPkeyDel> pkey(EVP_EC_gen("P-256"));
  const std::unique_ptr<X509, X509Del> x509(X509_new());
  if (!pkey || !x509) {
    return {};
  }
  (void)X509_set_version(x509.get(), 2);
  (void)ASN1_INTEGER_set(X509_get_serialNumber(x509.get()), 1);
  (void)X509_gmtime_adj(X509_getm_notBefore(x509.get()), 0);
  (void)X509_gmtime_adj(X509_getm_notAfter(x509.get()), 86400);
  (void)X509_set_pubkey(x509.get(), pkey.get());

  const std::unique_ptr<X509_NAME, X509NameDel> name(X509_NAME_new());
  if (!name) {
    return {};
  }
  const auto *cn = reinterpret_cast<const unsigned char *>("localhost");
  (void)X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, cn, -1, -1, 0);
  (void)X509_set_subject_name(x509.get(), name.get());
  (void)X509_set_issuer_name(x509.get(), name.get());
  (void)X509_sign(x509.get(), pkey.get(), EVP_sha256());

  const std::unique_ptr<BIO, BioDel> cert_bio(BIO_new(BIO_s_mem()));
  const std::unique_ptr<BIO, BioDel> key_bio(BIO_new(BIO_s_mem()));
  if (!cert_bio || !key_bio) {
    return {};
  }
  (void)PEM_write_bio_X509(cert_bio.get(), x509.get());
  (void)PEM_write_bio_PrivateKey(key_bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr);

  char *cert_ptr = nullptr;
  const long cert_len = BIO_get_mem_data(cert_bio.get(), &cert_ptr);
  char *key_ptr = nullptr;
  const long key_len = BIO_get_mem_data(key_bio.get(), &key_ptr);
  if (cert_len <= 0 || key_len <= 0) {
    return {};
  }
  return nxdrop::TlsCredentials{
      .cert_pem_file = {},
      .key_pem_file = {},
      .cert_pem_data = std::string(cert_ptr, static_cast<std::size_t>(cert_len)),
      .key_pem_data = std::string(key_ptr, static_cast<std::size_t>(key_len)),
  };
}

[[nodiscard]] BenchStats run_encrypted_load(const nxdrop::UpstreamEndpoint &ep,
                                            const std::vector<std::vector<std::byte>> &queries, const BenchConfig &cfg,
                                            std::uint64_t &conns_created, std::uint64_t &conns_reused) {
  const std::uint32_t n_clients = std::max<std::uint32_t>(1U, cfg.clients);
  std::vector<std::uint64_t> sent_per_thread(n_clients, 0);
  std::vector<std::uint64_t> recv_per_thread(n_clients, 0);
  std::vector<std::uint64_t> created_per_thread(n_clients, 0);
  std::vector<std::uint64_t> reused_per_thread(n_clients, 0);
  std::vector<std::vector<std::uint32_t>> lat_per_thread(n_clients);

  const auto t_start = Clock::now();
  const auto t_end = t_start + std::chrono::milliseconds(cfg.duration_ms);

  std::vector<std::thread> threads;
  threads.reserve(n_clients);

  for (std::uint32_t tid = 0; tid < n_clients; ++tid) {
    threads.emplace_back([&, tid] {
      nxdrop::ConnectionPool pool(nxdrop::ConnectionPoolConfig{.max_idle_per_endpoint = 2, .idle_timeout_ms = 30000});
      auto &lats = lat_per_thread[tid];
      lats.reserve(50000);
      std::uint64_t seq = static_cast<std::uint64_t>(tid) * 100000ULL;
      std::vector<std::byte> scratch = queries[0];

      while (Clock::now() < t_end) {
        const auto &tmpl = queries[seq % queries.size()];
        if (scratch.size() != tmpl.size()) {
          scratch.resize(tmpl.size());
        }
        std::memcpy(scratch.data(), tmpl.data(), tmpl.size());
        const auto txid = static_cast<std::uint16_t>(seq & 0xFFFFU);
        const auto txid_u = static_cast<std::uint32_t>(txid);
        scratch[0] = static_cast<std::byte>((txid_u >> 8U) & 0xFFU);
        scratch[1] = static_cast<std::byte>(txid_u & 0xFFU);

        ++sent_per_thread[tid];
        const std::uint64_t t0 = now_ns();
        const auto res = pool.exchange(ep, scratch, txid, 2000);
        const std::uint64_t t1 = now_ns();
        if (res.has_value() && res->size() >= 12) {
          ++recv_per_thread[tid];
          lats.push_back(static_cast<std::uint32_t>((t1 - t0) / 1000ULL));
        }
        ++seq;
      }

      const nxdrop::ConnectionPoolStats ps = pool.stats();
      created_per_thread[tid] = ps.connections_created;
      reused_per_thread[tid] = ps.connections_reused;
    });
  }

  for (auto &t : threads) {
    t.join();
  }

  const double elapsed_sec = std::chrono::duration<double>(Clock::now() - t_start).count();
  BenchStats out{};
  out.elapsed_sec = elapsed_sec;
  conns_created = 0;
  conns_reused = 0;
  std::vector<std::uint32_t> all_lats;
  for (std::uint32_t tid = 0; tid < n_clients; ++tid) {
    out.sent += sent_per_thread[tid];
    out.recv += recv_per_thread[tid];
    conns_created += created_per_thread[tid];
    conns_reused += reused_per_thread[tid];
    all_lats.insert(all_lats.end(), lat_per_thread[tid].begin(), lat_per_thread[tid].end());
  }
  out.dropped = (out.sent > out.recv) ? (out.sent - out.recv) : 0;
  std::ranges::sort(all_lats);
  out.qps = (elapsed_sec > 0.0) ? static_cast<double>(out.recv) / elapsed_sec : 0.0;
  out.p50_us = percentile_us(all_lats, 0.50);
  out.p95_us = percentile_us(all_lats, 0.95);
  out.p99_us = percentile_us(all_lats, 0.99);
  out.p999_us = percentile_us(all_lats, 0.999);
  return out;
}

void run_for_backend(bool prefer_io_uring, const BenchConfig &cfg, std::uint16_t upstream_port,
                     const nxdrop::RuleStore &rule_store, const std::vector<std::vector<std::byte>> &block_queries,
                     const std::vector<std::vector<std::byte>> &cache_queries,
                     const std::vector<std::vector<std::byte>> &mix20_queries,
                     const std::vector<std::vector<std::byte>> &miss_queries) {
  auto up_ep = nxdrop::parse_upstream_url("udp://127.0.0.1:" + std::to_string(upstream_port));
  if (!up_ep) {
    std::println(stderr, "Failed to parse upstream endpoint: {}", up_ep.error().message);
    return;
  }

  nxdrop::ForwardingResolverConfig rcfg{};
  rcfg.upstreams = {*up_ep};
  rcfg.upstream_timeout_ms = 500;
  rcfg.cache_config.shard_count = 16;

  auto resolver_res = nxdrop::ForwardingResolver::create(rcfg);
  if (!resolver_res) {
    std::println(stderr, "Failed to create ForwardingResolver: {}", resolver_res.error().message);
    return;
  }
  auto resolver = std::move(*resolver_res);

  nxdrop::Metrics metrics(cfg.workers);
  nxdrop::QueryLog query_log(nxdrop::QueryLog::kDefaultCapacity, cfg.workers);

  const auto loopback = nxdrop::SocketAddr::from_ipv4("127.0.0.1", 0);
  if (!loopback) {
    return;
  }

  const bool want_tcp = (cfg.scenario == "all" || cfg.scenario == "encrypted" || cfg.scenario == "tcp");
  const bool want_dot = (cfg.scenario == "encrypted" || cfg.scenario == "dot");
  const bool want_doh = (cfg.scenario == "encrypted" || cfg.scenario == "doh");
  const bool want_doq = (cfg.scenario == "encrypted" || cfg.scenario == "doq");
  const bool want_doh3 = (cfg.scenario == "encrypted" || cfg.scenario == "doh3");
  const nxdrop::TlsCredentials tls =
      (want_dot || want_doh || want_doq || want_doh3) ? generate_ephemeral_self_signed_tls() : nxdrop::TlsCredentials{};

  std::vector<std::unique_ptr<nxdrop::DnsServer>> servers;
  servers.reserve(cfg.workers);
  std::uint16_t udp_port = 0;
  std::uint16_t tcp_port = 0;
  std::uint16_t dot_port = 0;
  std::uint16_t doh_port = 0;
  std::uint16_t doq_port = 0;
  std::uint16_t doh3_port = 0;

  for (std::uint32_t i = 0; i < cfg.workers; ++i) {
    nxdrop::DnsServerConfig scfg{};
    scfg.bind_addr = (i == 0) ? *loopback : *nxdrop::SocketAddr::from_ipv4("127.0.0.1", udp_port);
    scfg.reuse_port = true;
    scfg.io_config.prefer_io_uring = prefer_io_uring;
    scfg.io_config.sq_entries = std::max<std::uint32_t>(nxdrop::kDefaultIoSqEntries, cfg.batch_size * 4U);
    scfg.io_config.cq_entries = nxdrop::kDefaultIoCqEntries;
    scfg.buffer_count = std::max<std::uint32_t>(512U, (cfg.batch_size * 4U) + 16U);
    scfg.batch_size = cfg.batch_size;
    scfg.metrics = &metrics;
    scfg.query_log = cfg.query_log ? &query_log : nullptr;
    scfg.worker_id = i;
    scfg.async_workers = 4;
    if (i == 0) {
      const auto add_enc = [&](bool enabled, nxdrop::TransportProto proto, bool use_tls) {
        if (!enabled) {
          return;
        }
        scfg.encrypted_listeners.push_back(nxdrop::EncryptedListenerConfig{
            .proto = proto,
            .bind_addr = *loopback,
            .reuse_port = true,
            .tls = use_tls ? tls : nxdrop::TlsCredentials{},
            .doh_path = "/dns-query",
            .io_timeout_ms = 2000,
            .max_connections = 128,
        });
      };
      add_enc(want_tcp, nxdrop::TransportProto::Tcp, false);
      add_enc(want_dot, nxdrop::TransportProto::DoT, true);
      add_enc(want_doh, nxdrop::TransportProto::DoH, true);
      add_enc(want_doq, nxdrop::TransportProto::DoQ, true);
      add_enc(want_doh3, nxdrop::TransportProto::DoH3, true);
    }
    auto srv = nxdrop::DnsServer::create(scfg, resolver->backend(), &rule_store);
    if (!srv) {
      std::println(stderr, "Failed to create DnsServer worker {}: {}", i, srv.error().message);
      return;
    }
    if (i == 0) {
      udp_port = (*srv)->bound_addr().port();
      for (const auto &l : (*srv)->encrypted_listeners()) {
        switch (l->proto()) {
        case nxdrop::TransportProto::Tcp:
          tcp_port = l->bound_addr().port();
          break;
        case nxdrop::TransportProto::DoT:
          dot_port = l->bound_addr().port();
          break;
        case nxdrop::TransportProto::DoH:
          doh_port = l->bound_addr().port();
          break;
        case nxdrop::TransportProto::DoQ:
          doq_port = l->bound_addr().port();
          break;
        case nxdrop::TransportProto::DoH3:
          doh3_port = l->bound_addr().port();
          break;
        case nxdrop::TransportProto::Udp:
          break;
        }
      }
    }
    servers.push_back(std::move(*srv));
  }

  const std::string active_backend = servers.front()->io_backend_name();
  std::vector<std::thread> srv_threads;
  srv_threads.reserve(servers.size());
  for (const auto &s : servers) {
    srv_threads.emplace_back([ptr = s.get()] { ptr->run(); });
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  if (cfg.scenario == "all" || cfg.scenario == "udp-block") {
    const BenchStats st = run_udp_load(udp_port, block_queries, false, cfg);
    print_row(active_backend, "udp-block", st);
  }
  if (cfg.scenario == "all" || cfg.scenario == "udp-cache") {
    warm_udp_cache(udp_port, cache_queries);
    const BenchStats st = run_udp_load(udp_port, cache_queries, false, cfg);
    print_row(active_backend, "udp-cache", st);
  }
  if (cfg.scenario == "all" || cfg.scenario == "udp-mix20") {
    warm_udp_cache(udp_port, cache_queries);
    const BenchStats st = run_udp_load(udp_port, mix20_queries, false, cfg);
    print_row(active_backend, "udp-mix20", st);
  }
  if (cfg.scenario == "all" || cfg.scenario == "udp-miss") {
    const BenchStats st = run_udp_load(udp_port, miss_queries, true, cfg);
    print_row(active_backend, "udp-miss", st);
  }
  if (want_tcp && tcp_port != 0) {
    warm_udp_cache(udp_port, cache_queries);
    const BenchStats st = run_tcp_load(tcp_port, cache_queries, cfg);
    print_row(active_backend, "tcp-cache", st);
  }

  const auto run_proto = [&](std::string_view label, const std::string &url, std::uint16_t port) {
    if (port == 0) {
      return;
    }
    warm_udp_cache(udp_port, cache_queries);
    auto ep = nxdrop::parse_upstream_url(url);
    if (!ep) {
      std::println(stderr, "Failed to parse {}: {}", url, ep.error().message);
      return;
    }
    ep->insecure_skip_verify = true;
    std::uint64_t created = 0;
    std::uint64_t reused = 0;
    const BenchStats st = run_encrypted_load(*ep, cache_queries, cfg, created, reused);
    print_row(active_backend, label, st, "conns=" + std::to_string(created) + " reused=" + std::to_string(reused));
  };

  if (want_dot) {
    run_proto("dot-cache", "tls://127.0.0.1:" + std::to_string(dot_port), dot_port);
  }
  if (want_doh) {
    run_proto("doh-cache", "https://127.0.0.1:" + std::to_string(doh_port) + "/dns-query", doh_port);
  }
  if (want_doq) {
    run_proto("doq-cache", "quic://127.0.0.1:" + std::to_string(doq_port), doq_port);
  }
  if (want_doh3) {
    run_proto("doh3-cache", "h3://127.0.0.1:" + std::to_string(doh3_port) + "/dns-query", doh3_port);
  }

  for (const auto &s : servers) {
    s->stop();
  }
  for (auto &t : srv_threads) {
    t.join();
  }
}

} // namespace

static int run_main(std::span<char *const> args) {
  BenchConfig cfg{};
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string_view arg(args[i]);
    const auto next_val = [&](const char *flag, std::string_view &out) -> bool {
      if (i + 1 >= args.size()) {
        std::println(stderr, "Missing value for {}", flag);
        return false;
      }
      out = args[++i];
      return true;
    };
    std::string_view val;
    if (arg == "--backend") {
      if (!next_val("--backend", val)) {
        return 2;
      }
      cfg.backend = std::string(val);
    } else if (arg == "--scenario") {
      if (!next_val("--scenario", val)) {
        return 2;
      }
      cfg.scenario = std::string(val);
    } else if (arg == "--rules") {
      if (!next_val("--rules", val)) {
        return 2;
      }
      cfg.rules_path = std::string(val);
    } else if (arg == "--workers") {
      if (!next_val("--workers", val)) {
        return 2;
      }
      cfg.workers = static_cast<std::uint32_t>(std::stoul(std::string(val)));
    } else if (arg == "--clients") {
      if (!next_val("--clients", val)) {
        return 2;
      }
      cfg.clients = static_cast<std::uint32_t>(std::stoul(std::string(val)));
    } else if (arg == "--sockets") {
      if (!next_val("--sockets", val)) {
        return 2;
      }
      cfg.sockets_per_client = static_cast<std::uint32_t>(std::stoul(std::string(val)));
    } else if (arg == "--inflight") {
      if (!next_val("--inflight", val)) {
        return 2;
      }
      cfg.inflight = static_cast<std::uint32_t>(std::stoul(std::string(val)));
    } else if (arg == "--batch-size") {
      if (!next_val("--batch-size", val)) {
        return 2;
      }
      cfg.batch_size = static_cast<std::uint32_t>(std::stoul(std::string(val)));
    } else if (arg == "--duration-ms") {
      if (!next_val("--duration-ms", val)) {
        return 2;
      }
      cfg.duration_ms = static_cast<std::uint32_t>(std::stoul(std::string(val)));
    } else if (arg == "--query-log") {
      cfg.query_log = true;
    } else if (arg == "--label") {
      if (!next_val("--label", val)) {
        return 2;
      }
      cfg.label = std::string(val);
    } else if (arg == "--target-udp") {
      if (!next_val("--target-udp", val)) {
        return 2;
      }
      cfg.target_udp = static_cast<std::uint16_t>(std::stoul(std::string(val)));
    } else if (arg == "--target-tcp") {
      if (!next_val("--target-tcp", val)) {
        return 2;
      }
      cfg.target_tcp = static_cast<std::uint16_t>(std::stoul(std::string(val)));
    } else if (arg == "--target-dot") {
      if (!next_val("--target-dot", val)) {
        return 2;
      }
      cfg.target_dot = static_cast<std::uint16_t>(std::stoul(std::string(val)));
    } else if (arg == "--target-doh") {
      if (!next_val("--target-doh", val)) {
        return 2;
      }
      cfg.target_doh = static_cast<std::uint16_t>(std::stoul(std::string(val)));
    } else if (arg == "--target-doq") {
      if (!next_val("--target-doq", val)) {
        return 2;
      }
      cfg.target_doq = static_cast<std::uint16_t>(std::stoul(std::string(val)));
    } else if (arg == "--target-doh3") {
      if (!next_val("--target-doh3", val)) {
        return 2;
      }
      cfg.target_doh3 = static_cast<std::uint16_t>(std::stoul(std::string(val)));
    } else if (arg == "--help" || arg == "-h") {
      std::println("Usage: nxdrop_bench_net [--backend both|io_uring|epoll] [--scenario "
                   "all|udp-block|udp-cache|udp-mix20|udp-miss|tcp]");
      std::println("                        [--workers N] [--clients N] [--sockets N] [--inflight N] [--batch-size N] "
                   "[--duration-ms N]");
      std::println("                        [--rules <path>] [--query-log]");
      return 0;
    }
  }

  std::vector<std::vector<std::byte>> block_queries;
  std::vector<std::vector<std::byte>> cache_queries;
  block_queries.reserve(64);
  cache_queries.reserve(64);
  for (int i = 0; i < 64; ++i) {
    block_queries.push_back(build_dns_query(static_cast<std::uint16_t>(i), "ads" + std::to_string(i) + ".bench.test"));
    cache_queries.push_back(build_dns_query(static_cast<std::uint16_t>(i), "ok" + std::to_string(i) + ".bench.test"));
  }
  std::vector<std::vector<std::byte>> mix20_queries;
  mix20_queries.reserve(80);
  for (std::size_t i = 0; i < 80; ++i) {
    if (i % 5U == 0U) {
      mix20_queries.push_back(block_queries[i % block_queries.size()]);
    } else {
      mix20_queries.push_back(cache_queries[i % cache_queries.size()]);
    }
  }
  std::vector<std::vector<std::byte>> miss_queries;
  miss_queries.push_back(build_dns_query(0, "q0000000.miss.bench.test"));

  const bool external_mode = (cfg.target_udp != 0 || cfg.target_tcp != 0 || cfg.target_dot != 0 ||
                              cfg.target_doh != 0 || cfg.target_doq != 0 || cfg.target_doh3 != 0);
  if (external_mode) {
    std::println("nxdrop_bench_net [external={}]: clients={} sockets/client={} inflight={} duration={}ms", cfg.label,
                 cfg.clients, cfg.sockets_per_client, cfg.inflight, cfg.duration_ms);
    if (cfg.target_udp != 0) {
      if (cfg.scenario == "all" || cfg.scenario == "udp-block") {
        print_row(cfg.label, "udp-block", run_udp_load(cfg.target_udp, block_queries, false, cfg));
      }
      if (cfg.scenario == "all" || cfg.scenario == "udp-cache") {
        warm_udp_cache(cfg.target_udp, cache_queries);
        print_row(cfg.label, "udp-cache", run_udp_load(cfg.target_udp, cache_queries, false, cfg));
      }
      if (cfg.scenario == "all" || cfg.scenario == "udp-mix20") {
        warm_udp_cache(cfg.target_udp, cache_queries);
        print_row(cfg.label, "udp-mix20", run_udp_load(cfg.target_udp, mix20_queries, false, cfg));
      }
      if (cfg.scenario == "all" || cfg.scenario == "udp-miss") {
        print_row(cfg.label, "udp-miss", run_udp_load(cfg.target_udp, miss_queries, true, cfg));
      }
    }
    if (cfg.target_tcp != 0 && (cfg.scenario == "all" || cfg.scenario == "encrypted" || cfg.scenario == "tcp")) {
      if (cfg.target_udp != 0) {
        warm_udp_cache(cfg.target_udp, cache_queries);
      }
      print_row(cfg.label, "tcp-cache", run_tcp_load(cfg.target_tcp, cache_queries, cfg));
    }
    const auto run_ext = [&](std::string_view scen, const std::string &url, std::uint16_t port) {
      if (port == 0) {
        return;
      }
      if (cfg.target_udp != 0) {
        warm_udp_cache(cfg.target_udp, cache_queries);
      }
      auto ep = nxdrop::parse_upstream_url(url);
      if (!ep) {
        return;
      }
      ep->insecure_skip_verify = true;
      std::uint64_t created = 0;
      std::uint64_t reused = 0;
      const BenchStats st = run_encrypted_load(*ep, cache_queries, cfg, created, reused);
      print_row(cfg.label, scen, st, "conns=" + std::to_string(created) + " reused=" + std::to_string(reused));
    };
    if (cfg.scenario == "all" || cfg.scenario == "encrypted" || cfg.scenario == "dot") {
      run_ext("dot-cache", "tls://127.0.0.1:" + std::to_string(cfg.target_dot), cfg.target_dot);
    }
    if (cfg.scenario == "all" || cfg.scenario == "encrypted" || cfg.scenario == "doh") {
      run_ext("doh-cache", "https://127.0.0.1:" + std::to_string(cfg.target_doh) + "/dns-query", cfg.target_doh);
    }
    if (cfg.scenario == "all" || cfg.scenario == "encrypted" || cfg.scenario == "doq") {
      run_ext("doq-cache", "quic://127.0.0.1:" + std::to_string(cfg.target_doq), cfg.target_doq);
    }
    if (cfg.scenario == "all" || cfg.scenario == "encrypted" || cfg.scenario == "doh3") {
      run_ext("doh3-cache", "h3://127.0.0.1:" + std::to_string(cfg.target_doh3) + "/dns-query", cfg.target_doh3);
    }
    return 0;
  }

  DummyUdpUpstream upstream;
  if (!upstream.start()) {
    std::println(stderr, "Failed to start local dummy UDP upstream");
    return 1;
  }

  nxdrop::RuleCompiler compiler;
  if (!cfg.rules_path.empty()) {
    std::ifstream ifs(cfg.rules_path, std::ios::binary);
    if (!ifs.is_open()) {
      std::println(stderr, "Failed to open rules file: {}", cfg.rules_path);
      return 1;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    compiler.add_list(ss.str(), 0);
  }
  std::string synthetic_rules;
  for (int i = 0; i < 64; ++i) {
    synthetic_rules += "||ads" + std::to_string(i) + ".bench.test^\n";
  }
  compiler.add_list(synthetic_rules, 1);

  nxdrop::RuleStore rule_store;
  auto snapshot = compiler.build(1);
  const std::size_t total_rules = snapshot->rule_count;
  rule_store.publish(std::move(snapshot));

  std::println("nxdrop_bench_net: workers={} clients={} sockets/client={} inflight={} batch={} duration={}ms rules={} "
               "query_log={}",
               cfg.workers, cfg.clients, cfg.sockets_per_client, cfg.inflight, cfg.batch_size, cfg.duration_ms,
               total_rules, cfg.query_log ? "on" : "off");

  if (cfg.backend == "both" || cfg.backend == "epoll") {
    run_for_backend(false, cfg, upstream.port(), rule_store, block_queries, cache_queries, mix20_queries, miss_queries);
  }
  if (cfg.backend == "both" || cfg.backend == "io_uring") {
    run_for_backend(true, cfg, upstream.port(), rule_store, block_queries, cache_queries, mix20_queries, miss_queries);
  }

  upstream.stop();
  return 0;
}

int main(int argc, char **argv) {
  try {
    return run_main(std::span<char *const>(argv, static_cast<std::size_t>(argc)));
  } catch (...) {
    return 1;
  }
}
