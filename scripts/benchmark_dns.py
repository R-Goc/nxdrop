#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Repeatable DNS blocker benchmark suite for nxdrop and competing servers.

Measures idle, steady, and peak (VmHWM) RSS, startup readiness time, serial
latency (mean, p50, p95, p99, p99.9) for hot/cold cache hits/misses and
hot/cold blocklist hits, and saturated max QPS with CPU utilization and
strict per-packet reply verification.

Outputs JSONL records consumable by scripts/generate_benchmark_plots.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import random
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_WORK_DIR = REPO_ROOT / "build" / "bench-work"
DEFAULT_NXDROP_BIN = REPO_ROOT / "build" / "Release" / "bin" / "nxdrop"

HAGEZI_PRO_URL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"
HAGEZI_TIF_URL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt"
ADGUARD_DNS_URL = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"

ALLOW_IP_STR = "93.184.216.34"
BLOCK_IP_STR = "0.0.0.0"

# Embedded C++23 load generator + SO_REUSEPORT recvmmsg/sendmmsg dummy upstream.
# Pure Python saturates around ~25-40 kQPS per core, whereas nxdrop handles 500k+ QPS.
CPP_DRIVER_SOURCE = r"""
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

inline std::uint64_t now_ns() noexcept {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

void pin_thread_to_cpu(int cpu) {
  if (cpu < 0) return;
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(cpu, &set);
  (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

std::vector<int> parse_cpu_list(std::string_view s) {
  std::vector<int> out;
  std::size_t pos = 0;
  while (pos < s.size()) {
    std::size_t comma = s.find(',', pos);
    std::string_view tok = (comma == std::string_view::npos) ? s.substr(pos) : s.substr(pos, comma - pos);
    if (!tok.empty()) out.push_back(std::stoi(std::string(tok)));
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }
  return out;
}

std::vector<std::uint8_t> build_dns_query(std::uint16_t txid, std::string_view qname, std::uint16_t qtype = 1) {
  std::vector<std::uint8_t> buf;
  buf.reserve(qname.size() + 18);
  auto push_u16 = [&](std::uint16_t v) {
    buf.push_back(static_cast<std::uint8_t>(v >> 8U));
    buf.push_back(static_cast<std::uint8_t>(v & 0xFFU));
  };
  push_u16(txid);
  push_u16(0x0100U);
  push_u16(1);
  push_u16(0);
  push_u16(0);
  push_u16(0);
  std::size_t pos = 0;
  while (pos < qname.size()) {
    std::size_t dot = qname.find('.', pos);
    std::size_t end = (dot == std::string_view::npos) ? qname.size() : dot;
    std::size_t len = end - pos;
    if (len == 0 || len > 63) break;
    buf.push_back(static_cast<std::uint8_t>(len));
    for (std::size_t i = pos; i < end; ++i) buf.push_back(static_cast<std::uint8_t>(qname[i]));
    if (dot == std::string_view::npos) break;
    pos = dot + 1;
  }
  buf.push_back(0);
  push_u16(qtype);
  push_u16(1);
  return buf;
}

struct ParsedReply {
  std::uint16_t txid{0};
  std::uint8_t rcode{0xFF};
  bool is_response{false};
  bool has_a{false};
  std::uint32_t ipv4{0};
};

ParsedReply parse_dns_reply(const std::uint8_t *buf, std::size_t len) {
  ParsedReply out;
  if (len < 12) return out;
  out.txid = static_cast<std::uint16_t>((buf[0] << 8U) | buf[1]);
  out.is_response = (buf[2] & 0x80U) != 0;
  out.rcode = buf[3] & 0x0FU;
  std::uint16_t qdcount = static_cast<std::uint16_t>((buf[4] << 8U) | buf[5]);
  std::uint16_t ancount = static_cast<std::uint16_t>((buf[6] << 8U) | buf[7]);
  std::size_t off = 12;
  auto skip_name = [&](std::size_t &o) -> bool {
    int jumps = 0;
    while (o < len) {
      std::uint8_t b = buf[o];
      if (b == 0) { o += 1; return true; }
      if ((b & 0xC0U) == 0xC0U) { if (o + 1 >= len) return false; o += 2; return true; }
      if ((b & 0xC0U) != 0) return false;
      o += 1 + b;
      if (++jumps > 128) return false;
    }
    return false;
  };
  for (std::uint16_t q = 0; q < qdcount; ++q) {
    if (!skip_name(off) || off + 4 > len) return out;
    off += 4;
  }
  for (std::uint16_t a = 0; a < ancount; ++a) {
    if (!skip_name(off) || off + 10 > len) return out;
    std::uint16_t rtype = static_cast<std::uint16_t>((buf[off] << 8U) | buf[off + 1]);
    std::uint16_t rdlen = static_cast<std::uint16_t>((buf[off + 8] << 8U) | buf[off + 9]);
    off += 10;
    if (off + rdlen > len) return out;
    if (rtype == 1 && rdlen == 4 && !out.has_a) {
      out.has_a = true;
      out.ipv4 = (static_cast<std::uint32_t>(buf[off]) << 24U) |
                 (static_cast<std::uint32_t>(buf[off + 1]) << 16U) |
                 (static_cast<std::uint32_t>(buf[off + 2]) << 8U) |
                 static_cast<std::uint32_t>(buf[off + 3]);
    }
    off += rdlen;
  }
  return out;
}

constexpr std::uint32_t kAllowIp = (93U << 24U) | (184U << 16U) | (216U << 8U) | 34U;
constexpr std::uint32_t kBlockIp = 0U;

enum class ExpectKind : std::uint8_t { AllowIp, BlockNullIp };

bool reply_matches(const ParsedReply &r, ExpectKind expect) {
  if (!r.is_response || r.rcode != 0 || !r.has_a) return false;
  return r.ipv4 == (expect == ExpectKind::AllowIp ? kAllowIp : kBlockIp);
}

class FastUdpUpstream {
public:
  FastUdpUpstream(std::uint16_t port, std::vector<int> cpus) : port_(port), cpus_(std::move(cpus)) {}
  ~FastUdpUpstream() { stop(); }

  bool start() {
    std::size_t n = std::max<std::size_t>(1, cpus_.size());
    stop_.store(false, std::memory_order_relaxed);
    fds_.resize(n, -1);
    for (std::size_t i = 0; i < n; ++i) {
      int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0) return false;
      int one = 1;
      (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
      (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
      int bufsz = 4 * 1024 * 1024;
      (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
      (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
      sockaddr_in addr{};
      addr.sin_family = AF_INET;
      addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      addr.sin_port = htons(port_);
      if (::bind(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return false;
      }
      fds_[i] = fd;
    }
    for (std::size_t i = 0; i < n; ++i) {
      int cpu = cpus_.empty() ? -1 : cpus_[i];
      threads_.emplace_back([this, i, cpu] { run(fds_[i], cpu); });
    }
    return true;
  }

  void stop() {
    stop_.store(true, std::memory_order_relaxed);
    for (auto &t : threads_) if (t.joinable()) t.join();
    threads_.clear();
    for (int fd : fds_) if (fd >= 0) ::close(fd);
    fds_.clear();
  }

  std::uint64_t count() const noexcept { return count_.load(std::memory_order_relaxed); }

private:
  void run(int fd, int cpu) {
    pin_thread_to_cpu(cpu);
    constexpr int kBatch = 64;
    std::vector<std::array<std::uint8_t, 512>> rx_buf(kBatch), tx_buf(kBatch);
    std::vector<sockaddr_in> peers(kBatch);
    std::vector<iovec> rx_iov(kBatch), tx_iov(kBatch);
    std::vector<mmsghdr> rx_msg(kBatch), tx_msg(kBatch);
    static constexpr std::array<std::uint8_t, 16> kAnswer = {
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04, 93, 184, 216, 34};
    for (int i = 0; i < kBatch; ++i) {
      rx_iov[i] = {.iov_base = rx_buf[i].data(), .iov_len = rx_buf[i].size()};
      rx_msg[i] = mmsghdr{};
      rx_msg[i].msg_hdr.msg_name = &peers[i];
      rx_msg[i].msg_hdr.msg_namelen = sizeof(sockaddr_in);
      rx_msg[i].msg_hdr.msg_iov = &rx_iov[i];
      rx_msg[i].msg_hdr.msg_iovlen = 1;
    }
    while (!stop_.load(std::memory_order_relaxed)) {
      pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
      if (::poll(&pfd, 1, 5) <= 0) continue;
      for (;;) {
        for (int i = 0; i < kBatch; ++i) {
          rx_msg[i].msg_hdr.msg_namelen = sizeof(sockaddr_in);
          rx_msg[i].msg_len = 0;
        }
        int n = ::recvmmsg(fd, rx_msg.data(), kBatch, MSG_DONTWAIT, nullptr);
        if (n <= 0) break;
        int tx_n = 0;
        for (int i = 0; i < n; ++i) {
          std::size_t mlen = rx_msg[i].msg_len;
          if (mlen < 12) continue;
          const std::uint8_t *q = rx_buf[i].data();
          std::size_t off = 12;
          bool ok = true;
          while (off < mlen) {
            std::uint8_t l = q[off];
            if (l == 0) { off += 1; break; }
            if ((l & 0xC0U) != 0) { ok = false; break; }
            off += 1 + l;
          }
          if (!ok || off + 4 > mlen || off + 4 + kAnswer.size() > tx_buf[tx_n].size()) continue;
          std::size_t qend = off + 4;
          std::memcpy(tx_buf[tx_n].data(), q, qend);
          tx_buf[tx_n][2] = 0x81; tx_buf[tx_n][3] = 0x80;
          tx_buf[tx_n][4] = 0x00; tx_buf[tx_n][5] = 0x01;
          tx_buf[tx_n][6] = 0x00; tx_buf[tx_n][7] = 0x01;
          tx_buf[tx_n][8] = 0x00; tx_buf[tx_n][9] = 0x00;
          tx_buf[tx_n][10] = 0x00; tx_buf[tx_n][11] = 0x00;
          std::memcpy(tx_buf[tx_n].data() + qend, kAnswer.data(), kAnswer.size());
          tx_iov[tx_n] = {.iov_base = tx_buf[tx_n].data(), .iov_len = qend + kAnswer.size()};
          tx_msg[tx_n] = mmsghdr{};
          tx_msg[tx_n].msg_hdr.msg_name = &peers[i];
          tx_msg[tx_n].msg_hdr.msg_namelen = rx_msg[i].msg_hdr.msg_namelen;
          tx_msg[tx_n].msg_hdr.msg_iov = &tx_iov[tx_n];
          tx_msg[tx_n].msg_hdr.msg_iovlen = 1;
          ++tx_n;
        }
        if (tx_n > 0) {
          int sent = ::sendmmsg(fd, tx_msg.data(), static_cast<unsigned int>(tx_n), 0);
          if (sent > 0) count_.fetch_add(static_cast<std::uint64_t>(sent), std::memory_order_relaxed);
        }
        if (n < kBatch) break;
      }
    }
  }

  std::uint16_t port_;
  std::vector<int> cpus_;
  std::vector<int> fds_;
  std::vector<std::thread> threads_;
  std::atomic<bool> stop_{false};
  std::atomic<std::uint64_t> count_{0};
};

std::vector<std::string> load_lines(const std::string &path) {
  std::vector<std::string> out;
  std::ifstream ifs(path);
  std::string line;
  while (std::getline(ifs, line)) {
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) line.pop_back();
    if (!line.empty()) out.push_back(std::move(line));
  }
  return out;
}

int make_udp_sock(std::uint16_t port, bool nonblock) {
  int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0), 0);
  if (fd < 0) return -1;
  int bufsz = 2 * 1024 * 1024;
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  dst.sin_port = htons(port);
  if (::connect(fd, reinterpret_cast<const sockaddr *>(&dst), sizeof(dst)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

double read_proc_cpu_sec(int pid) {
  if (pid <= 0) return 0.0;
  std::ifstream ifs("/proc/" + std::to_string(pid) + "/stat");
  if (!ifs.is_open()) return 0.0;
  std::string line;
  std::getline(ifs, line);
  std::size_t rparen = line.rfind(')');
  if (rparen == std::string::npos || rparen + 2 >= line.size()) return 0.0;
  std::istringstream iss(line.substr(rparen + 2));
  std::string tok;
  unsigned long long utime = 0, stime = 0;
  for (int i = 0; i <= 12; ++i) {
    if (!(iss >> tok)) return 0.0;
    if (i == 11) utime = std::stoull(tok);
    if (i == 12) stime = std::stoull(tok);
  }
  long hz = ::sysconf(_SC_CLK_TCK);
  return static_cast<double>(utime + stime) / static_cast<double>(hz > 0 ? hz : 100);
}

double read_self_cpu_sec() {
  rusage ru{};
  if (::getrusage(RUSAGE_SELF, &ru) != 0) return 0.0;
  return static_cast<double>(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) +
         static_cast<double>(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1e6;
}

struct QueryTemplate {
  std::vector<std::uint8_t> pkt;
  ExpectKind expect;
  bool patch_unique{false};
};

struct Result {
  std::string name;
  std::uint64_t sent{0}, ok{0}, bad_reply{0}, timeouts{0}, upstream_delta{0};
  double elapsed_sec{0.0}, qps{0.0}, mean_us{0.0}, p50_us{0.0}, p95_us{0.0}, p99_us{0.0}, p999_us{0.0};
  double server_cores{0.0}, harness_cores{0.0};
};

void compute_lat_stats(std::vector<std::uint32_t> &lats_ns, Result &r) {
  if (lats_ns.empty()) return;
  double sum = 0.0;
  for (std::uint32_t v : lats_ns) sum += static_cast<double>(v);
  r.mean_us = (sum / static_cast<double>(lats_ns.size())) / 1000.0;
  std::sort(lats_ns.begin(), lats_ns.end());
  auto pct = [&](double p) {
    return static_cast<double>(lats_ns[static_cast<std::size_t>(p * static_cast<double>(lats_ns.size() - 1))]) / 1000.0;
  };
  r.p50_us = pct(0.50); r.p95_us = pct(0.95); r.p99_us = pct(0.99); r.p999_us = pct(0.999);
}

void patch_unique_label(std::uint8_t *pkt, std::uint64_t seq) {
  static constexpr char kHex[] = "0123456789abcdef";
  pkt[13] = 'q';
  for (int i = 0; i < 11; ++i) pkt[14 + i] = static_cast<std::uint8_t>(kHex[(seq >> (4U * i)) & 0xFU]);
}

Result run_serial_latency(const std::string &name, std::uint16_t port, const std::vector<QueryTemplate> &templates,
                          std::size_t count, std::uint64_t unique_base, int client_cpu, FastUdpUpstream &upstream) {
  pin_thread_to_cpu(client_cpu);
  int fd = make_udp_sock(port, false);
  timeval tv{.tv_sec = 0, .tv_usec = 200000};
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  Result res; res.name = name;
  std::vector<std::uint32_t> lats_ns; lats_ns.reserve(count);
  std::uint8_t rx[512];
  std::vector<std::uint8_t> tx;
  std::uint64_t up0 = upstream.count(), t_all0 = now_ns();
  for (std::size_t i = 0; i < count; ++i) {
    const auto &tpl = templates[i % templates.size()];
    tx = tpl.pkt;
    std::uint16_t txid = static_cast<std::uint16_t>((i + 1) & 0xFFFFU);
    if (txid == 0) txid = 1;
    tx[0] = static_cast<std::uint8_t>(txid >> 8U); tx[1] = static_cast<std::uint8_t>(txid & 0xFFU);
    if (tpl.patch_unique) patch_unique_label(tx.data(), unique_base + i);
    std::uint64_t t0 = now_ns();
    if (::send(fd, tx.data(), tx.size(), 0) != static_cast<ssize_t>(tx.size())) { ++res.timeouts; continue; }
    ++res.sent;
    for (;;) {
      ssize_t rn = ::recv(fd, rx, sizeof(rx), 0);
      if (rn < 0) { ++res.timeouts; break; }
      std::uint64_t t1 = now_ns();
      ParsedReply rep = parse_dns_reply(rx, static_cast<std::size_t>(rn));
      if (rep.txid != txid) continue;
      if (reply_matches(rep, tpl.expect)) {
        ++res.ok;
        lats_ns.push_back(static_cast<std::uint32_t>(std::min<std::uint64_t>(t1 > t0 ? t1 - t0 : 0, 4000000000ULL)));
      } else {
        ++res.bad_reply;
      }
      break;
    }
  }
  res.upstream_delta = upstream.count() - up0;
  res.elapsed_sec = static_cast<double>(now_ns() - t_all0) / 1e9;
  res.qps = (res.elapsed_sec > 0.0) ? static_cast<double>(res.ok) / res.elapsed_sec : 0.0;
  compute_lat_stats(lats_ns, res);
  ::close(fd);
  return res;
}

Result run_qps_load(const std::string &name, std::uint16_t port, const std::vector<QueryTemplate> &templates,
                    std::uint32_t duration_ms, std::uint32_t sockets_per_thread, std::uint32_t inflight_per_socket,
                    std::uint64_t unique_base, const std::vector<int> &client_cpus, FastUdpUpstream &upstream) {
  std::size_t n_threads = std::max<std::size_t>(1, client_cpus.size());
  struct ThreadOut { std::uint64_t sent{0}, ok{0}, bad_reply{0}, timeouts{0}; std::vector<std::uint32_t> lats_ns; };
  std::vector<ThreadOut> outs(n_threads);
  std::uint64_t up0 = upstream.count(), t_start = now_ns();
  std::uint64_t t_end = t_start + static_cast<std::uint64_t>(duration_ms) * 1000000ULL;
  std::uint64_t t_drain_end = t_end + 100000000ULL;

  std::vector<std::thread> threads;
  threads.reserve(n_threads);
  for (std::size_t tid = 0; tid < n_threads; ++tid) {
    threads.emplace_back([&, tid] {
      pin_thread_to_cpu(client_cpus.empty() ? -1 : client_cpus[tid]);
      struct SockState {
        int fd{-1}; std::uint16_t next_txid{1}; std::uint32_t outstanding{0};
        std::vector<std::uint64_t> sent_ns; std::vector<std::uint8_t> active;
        std::vector<ExpectKind> expect; std::vector<std::uint16_t> active_list;
      };
      std::vector<SockState> socks(sockets_per_thread);
      std::vector<pollfd> pfds(sockets_per_thread);
      for (std::uint32_t s = 0; s < sockets_per_thread; ++s) {
        socks[s].fd = make_udp_sock(port, true);
        socks[s].sent_ns.assign(65536, 0);
        socks[s].active.assign(65536, 0);
        socks[s].expect.assign(65536, ExpectKind::AllowIp);
        pfds[s] = pollfd{.fd = socks[s].fd, .events = POLLIN, .revents = 0};
      }
      constexpr std::size_t kBatch = 32;
      std::vector<std::array<std::uint8_t, 256>> tx_buf(kBatch);
      std::vector<iovec> tx_iov(kBatch), rx_iov(kBatch);
      std::vector<mmsghdr> tx_msg(kBatch), rx_msg(kBatch);
      std::vector<std::uint16_t> tx_ids(kBatch);
      std::vector<ExpectKind> tx_exp(kBatch);
      std::vector<std::array<std::uint8_t, 512>> rx_buf(kBatch);
      for (std::size_t i = 0; i < kBatch; ++i) {
        rx_iov[i] = {.iov_base = rx_buf[i].data(), .iov_len = rx_buf[i].size()};
        rx_msg[i] = mmsghdr{};
        rx_msg[i].msg_hdr.msg_iov = &rx_iov[i];
        rx_msg[i].msg_hdr.msg_iovlen = 1;
      }
      auto &out = outs[tid]; out.lats_ns.reserve(250000);
      std::uint64_t seq = unique_base + tid * 100000000ULL, last_gc_ns = t_start;
      std::size_t tpl_idx = (tid * 1009U) % templates.size();
      constexpr std::uint64_t kTimeoutNs = 100000000ULL;
      for (;;) {
        std::uint64_t now = now_ns();
        bool sending = (now < t_end);
        if (!sending && now >= t_drain_end) break;
        if (sending) {
          for (auto &st : socks) {
            while (st.outstanding < inflight_per_socket) {
              std::size_t want = std::min<std::size_t>(kBatch, inflight_per_socket - st.outstanding), n_prep = 0;
              for (; n_prep < want; ++n_prep) {
                const auto &tpl = templates[tpl_idx];
                tpl_idx = (tpl_idx + 1 == templates.size()) ? 0 : tpl_idx + 1;
                std::uint16_t txid = st.next_txid++;
                if (txid == 0) txid = st.next_txid++;
                if (st.active[txid]) break;
                std::memcpy(tx_buf[n_prep].data(), tpl.pkt.data(), tpl.pkt.size());
                tx_buf[n_prep][0] = static_cast<std::uint8_t>(txid >> 8U);
                tx_buf[n_prep][1] = static_cast<std::uint8_t>(txid & 0xFFU);
                if (tpl.patch_unique) patch_unique_label(tx_buf[n_prep].data(), seq++);
                tx_iov[n_prep] = {.iov_base = tx_buf[n_prep].data(), .iov_len = tpl.pkt.size()};
                tx_msg[n_prep] = mmsghdr{};
                tx_msg[n_prep].msg_hdr.msg_iov = &tx_iov[n_prep];
                tx_msg[n_prep].msg_hdr.msg_iovlen = 1;
                tx_ids[n_prep] = txid; tx_exp[n_prep] = tpl.expect;
              }
              if (n_prep == 0) break;
              std::uint64_t ts = now_ns();
              int sent = ::sendmmsg(st.fd, tx_msg.data(), static_cast<unsigned int>(n_prep), MSG_DONTWAIT);
              if (sent <= 0) break;
              for (int k = 0; k < sent; ++k) {
                std::uint16_t txid = tx_ids[k];
                st.active[txid] = 1; st.sent_ns[txid] = ts; st.expect[txid] = tx_exp[k];
                st.active_list.push_back(txid);
              }
              st.outstanding += static_cast<std::uint32_t>(sent);
              out.sent += static_cast<std::uint64_t>(sent);
              if (static_cast<std::size_t>(sent) < n_prep) break;
            }
          }
        }
        std::uint32_t total_out = 0;
        for (auto &st : socks) total_out += st.outstanding;
        if (!sending && total_out == 0) break;
        if (::poll(pfds.data(), pfds.size(), sending ? 1 : 5) > 0) {
          std::uint64_t rts = now_ns();
          for (std::size_t s = 0; s < socks.size(); ++s) {
            if ((pfds[s].revents & POLLIN) == 0) continue;
            auto &st = socks[s];
            for (;;) {
              int n = ::recvmmsg(st.fd, rx_msg.data(), kBatch, MSG_DONTWAIT, nullptr);
              if (n <= 0) break;
              for (int k = 0; k < n; ++k) {
                ParsedReply rep = parse_dns_reply(rx_buf[k].data(), rx_msg[k].msg_len);
                if (!st.active[rep.txid]) continue;
                st.active[rep.txid] = 0;
                if (st.outstanding > 0) --st.outstanding;
                if (reply_matches(rep, st.expect[rep.txid])) {
                  ++out.ok;
                  if (out.lats_ns.size() < 400000) {
                    out.lats_ns.push_back(static_cast<std::uint32_t>(
                        std::min<std::uint64_t>(rts > st.sent_ns[rep.txid] ? rts - st.sent_ns[rep.txid] : 0, 4000000000ULL)));
                  }
                } else {
                  ++out.bad_reply;
                }
              }
              if (static_cast<std::size_t>(n) < kBatch) break;
            }
          }
        }
        if (now - last_gc_ns > 20000000ULL) {
          last_gc_ns = now;
          for (auto &st : socks) {
            if (st.active_list.empty()) continue;
            std::vector<std::uint16_t> keep; keep.reserve(st.active_list.size());
            for (std::uint16_t txid : st.active_list) {
              if (!st.active[txid]) continue;
              if (now > st.sent_ns[txid] && (now - st.sent_ns[txid]) > kTimeoutNs) {
                st.active[txid] = 0; if (st.outstanding > 0) --st.outstanding; ++out.timeouts;
              } else { keep.push_back(txid); }
            }
            st.active_list.swap(keep);
          }
        }
      }
      for (auto &st : socks) { out.timeouts += st.outstanding; if (st.fd >= 0) ::close(st.fd); }
    });
  }
  for (auto &t : threads) t.join();
  std::uint64_t t_actual_end = now_ns();
  Result res; res.name = name; res.upstream_delta = upstream.count() - up0;
  double send_sec = static_cast<double>(t_end - t_start) / 1e9;
  double total_sec = static_cast<double>(t_actual_end - t_start) / 1e9;
  res.elapsed_sec = (total_sec < send_sec + 0.03) ? total_sec : send_sec;
  std::vector<std::uint32_t> all_lats;
  for (auto &o : outs) {
    res.sent += o.sent; res.ok += o.ok; res.bad_reply += o.bad_reply; res.timeouts += o.timeouts;
    all_lats.insert(all_lats.end(), o.lats_ns.begin(), o.lats_ns.end());
  }
  res.qps = (res.elapsed_sec > 0.0) ? static_cast<double>(res.ok) / res.elapsed_sec : 0.0;
  compute_lat_stats(all_lats, res);
  return res;
}

void print_json(const Result &r) {
  std::printf(
      "{\"name\":\"%s\",\"sent\":%llu,\"ok\":%llu,\"bad_reply\":%llu,\"timeouts\":%llu,"
      "\"upstream_delta\":%llu,\"elapsed_sec\":%.4f,\"qps\":%.1f,\"mean_us\":%.2f,"
      "\"p50_us\":%.2f,\"p95_us\":%.2f,\"p99_us\":%.2f,\"p999_us\":%.2f,"
      "\"server_cores\":%.2f,\"harness_cores\":%.2f}\n",
      r.name.c_str(), static_cast<unsigned long long>(r.sent), static_cast<unsigned long long>(r.ok),
      static_cast<unsigned long long>(r.bad_reply), static_cast<unsigned long long>(r.timeouts),
      static_cast<unsigned long long>(r.upstream_delta), r.elapsed_sec, r.qps, r.mean_us,
      r.p50_us, r.p95_us, r.p99_us, r.p999_us, r.server_cores, r.harness_cores);
  std::fflush(stdout);
}

} // namespace

int main(int argc, char **argv) {
  std::uint16_t target_port = 15353, upstream_port = 15300;
  std::string lists_dir, only_scenario;
  std::vector<int> client_cpus = {5, 6, 7, 8}, upstream_cpus = {9, 11};
  std::uint32_t qps_duration_ms = 1500, lat_count = 2000, cold_miss_lat_count = 1000;
  std::uint32_t sockets_per_thread = 3, inflight_per_socket = 16;
  std::uint64_t run_id = 1;
  int server_pid = 0;

  for (int i = 1; i < argc; ++i) {
    std::string_view a = argv[i];
    auto next = [&]() -> std::string { return (i + 1 < argc) ? std::string(argv[++i]) : std::string(); };
    if (a == "--target-port") target_port = static_cast<std::uint16_t>(std::stoul(next()));
    else if (a == "--upstream-port") upstream_port = static_cast<std::uint16_t>(std::stoul(next()));
    else if (a == "--lists-dir") lists_dir = next();
    else if (a == "--client-cpus") client_cpus = parse_cpu_list(next());
    else if (a == "--upstream-cpus") upstream_cpus = parse_cpu_list(next());
    else if (a == "--qps-ms") qps_duration_ms = static_cast<std::uint32_t>(std::stoul(next()));
    else if (a == "--lat-count") lat_count = static_cast<std::uint32_t>(std::stoul(next()));
    else if (a == "--cold-miss-lat-count") cold_miss_lat_count = static_cast<std::uint32_t>(std::stoul(next()));
    else if (a == "--sockets") sockets_per_thread = static_cast<std::uint32_t>(std::stoul(next()));
    else if (a == "--inflight") inflight_per_socket = static_cast<std::uint32_t>(std::stoul(next()));
    else if (a == "--run-id") run_id = std::stoull(next());
    else if (a == "--server-pid") server_pid = std::stoi(next());
    else if (a == "--only") only_scenario = next();
  }

  FastUdpUpstream upstream(upstream_port, upstream_cpus);
  if (!upstream.start()) return 1;

  auto hot_block_names = load_lines(lists_dir + "/queries_hot_block.txt");
  auto cold_block_names = load_lines(lists_dir + "/queries_cold_block.txt");
  auto hot_allow_names = load_lines(lists_dir + "/queries_hot_allow.txt");
  if (hot_block_names.empty() || cold_block_names.empty() || hot_allow_names.empty()) return 2;

  std::vector<QueryTemplate> hot_block_tpls, cold_block_tpls, hot_allow_tpls, cold_miss_tpls, mix_tpls;
  for (const auto &d : hot_block_names) hot_block_tpls.push_back({build_dns_query(1, d), ExpectKind::BlockNullIp, false});
  for (const auto &d : cold_block_names) cold_block_tpls.push_back({build_dns_query(1, d), ExpectKind::BlockNullIp, false});
  for (const auto &d : hot_allow_names) hot_allow_tpls.push_back({build_dns_query(1, d), ExpectKind::AllowIp, false});
  cold_miss_tpls.push_back({build_dns_query(1, "q00000000000.miss.bench-nxdrop.org"), ExpectKind::AllowIp, true});

  mix_tpls.reserve(1000);
  for (std::size_t i = 0; i < 1000; ++i) {
    std::size_t m = i % 10;
    if (m < 7) mix_tpls.push_back(hot_allow_tpls[i % hot_allow_tpls.size()]);
    else if (m < 9) mix_tpls.push_back(cold_block_tpls[(i * 37) % cold_block_tpls.size()]);
    else mix_tpls.push_back(cold_miss_tpls[0]);
  }

  int lat_cpu = client_cpus.empty() ? -1 : client_cpus[0];
  std::uint64_t base = run_id * 1000000000ULL;

  (void)run_serial_latency("warmup_allow", target_port, hot_allow_tpls, hot_allow_tpls.size() * 2, base, lat_cpu, upstream);
  (void)run_serial_latency("warmup_block", target_port, hot_block_tpls, hot_block_tpls.size(), base, lat_cpu, upstream);

  auto want = [&](std::string_view n) { return only_scenario.empty() || only_scenario == n; };
  if (want("lat_hot_cache")) print_json(run_serial_latency("lat_hot_cache", target_port, hot_allow_tpls, lat_count, base + 100000, lat_cpu, upstream));
  if (want("lat_hot_block")) print_json(run_serial_latency("lat_hot_block", target_port, hot_block_tpls, lat_count, base + 200000, lat_cpu, upstream));
  if (want("lat_cold_block")) print_json(run_serial_latency("lat_cold_block", target_port, cold_block_tpls, lat_count, base + 300000, lat_cpu, upstream));
  if (want("lat_cold_miss")) print_json(run_serial_latency("lat_cold_miss", target_port, cold_miss_tpls, cold_miss_lat_count, base + 400000, lat_cpu, upstream));

  auto measure_qps = [&](const std::string &name, const std::vector<QueryTemplate> &tpls, std::uint64_t w_base, std::uint64_t r_base) {
    (void)run_qps_load("w", target_port, tpls, 300, sockets_per_thread, inflight_per_socket, w_base, client_cpus, upstream);
    double s0 = read_proc_cpu_sec(server_pid), h0 = read_self_cpu_sec();
    Result r = run_qps_load(name, target_port, tpls, qps_duration_ms, sockets_per_thread, inflight_per_socket, r_base, client_cpus, upstream);
    double s1 = read_proc_cpu_sec(server_pid), h1 = read_self_cpu_sec();
    if (r.elapsed_sec > 0.0) {
      r.server_cores = (s1 - s0) / r.elapsed_sec;
      r.harness_cores = (h1 - h0) / r.elapsed_sec;
    }
    print_json(r);
  };
  if (want("qps_hot_cache")) measure_qps("qps_hot_cache", hot_allow_tpls, base + 1000000, base + 2000000);
  if (want("qps_hot_block")) measure_qps("qps_hot_block", hot_block_tpls, base + 3000000, base + 4000000);
  if (want("qps_cold_block")) measure_qps("qps_cold_block", cold_block_tpls, base + 5000000, base + 6000000);
  if (want("qps_cold_miss")) measure_qps("qps_cold_miss", cold_miss_tpls, base + 7000000, base + 8000000);
  if (want("qps_mix")) measure_qps("qps_mix", mix_tpls, base + 9000000, base + 10000000);

  upstream.stop();
  return 0;
}
"""


def build_dns_query_py(qname: str, txid: int = 0x1234) -> bytes:
    out = bytearray([txid >> 8, txid & 0xFF, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
    for lbl in qname.split("."):
        b = lbl.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.extend([0, 0, 1, 0, 1])
    return bytes(out)


def parse_a_reply_py(pkt: bytes) -> tuple[int, int, str | None] | None:
    if len(pkt) < 12 or (pkt[2] & 0x80) == 0:
        return None
    txid = (pkt[0] << 8) | pkt[1]
    rcode = pkt[3] & 0x0F
    qd = (pkt[4] << 8) | pkt[5]
    an = (pkt[6] << 8) | pkt[7]
    off = 12

    def skip_name(o: int) -> int | None:
        jumps = 0
        while o < len(pkt):
            b = pkt[o]
            if b == 0:
                return o + 1
            if (b & 0xC0) == 0xC0:
                return o + 2
            o += 1 + b
            jumps += 1
            if jumps > 128:
                return None
        return None

    for _ in range(qd):
        off = skip_name(off)
        if off is None or off + 4 > len(pkt):
            return None
        off += 4
    for _ in range(an):
        off = skip_name(off)
        if off is None or off + 10 > len(pkt):
            return None
        rtype = (pkt[off] << 8) | pkt[off + 1]
        rdlen = (pkt[off + 8] << 8) | pkt[off + 9]
        off += 10
        if off + rdlen > len(pkt):
            return None
        if rtype == 1 and rdlen == 4:
            ip = ".".join(str(x) for x in pkt[off : off + 4])
            return (txid, rcode, ip)
        off += rdlen
    return (txid, rcode, None)


class PythonDummyUpstream:
    """Pure-Python fallback dummy UDP upstream returning 93.184.216.34 (TTL 300)."""

    ANSWER = bytes([0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04, 93, 184, 216, 34])

    def __init__(self, port: int):
        self.port = port
        self.count = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(512)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            off = 12
            while off < len(data):
                ln = data[off]
                if ln == 0:
                    off += 1
                    break
                if (ln & 0xC0) != 0:
                    off = len(data)
                    break
                off += 1 + ln
            if off + 4 > len(data):
                continue
            qend = off + 4
            reply = bytearray(data[:qend])
            reply[2:12] = bytes([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
            reply.extend(self.ANSWER)
            self._sock.sendto(reply, peer)
            self.count += 1


def run_python_driver(
    target_port: int,
    upstream_port: int,
    lists_dir: pathlib.Path,
    lat_count: int,
    cold_miss_lat_count: int,
    qps_ms: int,
    run_id: int,
    server_pid: int,
    only: str,
) -> dict[str, dict]:
    """Pure-Python load driver fallback (accurate for serial latency; lower QPS ceiling than C++)."""
    print("  [note] using pure-Python load driver (high-QPS servers may saturate the client)", file=sys.stderr)
    upstream = PythonDummyUpstream(upstream_port)
    upstream.start()
    try:
        hot_block = [(build_dns_query_py(d), BLOCK_IP_STR, False) for d in (lists_dir / "queries_hot_block.txt").read_text().splitlines() if d.strip()]
        cold_block = [(build_dns_query_py(d), BLOCK_IP_STR, False) for d in (lists_dir / "queries_cold_block.txt").read_text().splitlines() if d.strip()]
        hot_allow = [(build_dns_query_py(d), ALLOW_IP_STR, False) for d in (lists_dir / "queries_hot_allow.txt").read_text().splitlines() if d.strip()]
        cold_miss = [(build_dns_query_py("q00000000000.miss.bench-nxdrop.org"), ALLOW_IP_STR, True)]
        mix = [
            hot_allow[i % len(hot_allow)] if (i % 10 < 7)
            else cold_block[(i * 37) % len(cold_block)] if (i % 10 < 9)
            else cold_miss[0]
            for i in range(1000)
        ]

        def run_serial(name: str, tpls: list[tuple[bytes, str, bool]], count: int, seq_base: int) -> dict:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.2)
            sock.connect(("127.0.0.1", target_port))
            ok = bad = timeouts = 0
            lats_us: list[float] = []
            up0 = upstream.count
            t_all0 = time.perf_counter()
            for i in range(count):
                raw, expect_ip, unique = tpls[i % len(tpls)]
                pkt = bytearray(raw)
                txid = ((i + 1) & 0xFFFF) or 1
                pkt[0], pkt[1] = txid >> 8, txid & 0xFF
                if unique:
                    lbl = f"q{(seq_base + i) & 0xFFFFFFFFFFF:011x}".encode("ascii")
                    pkt[13:25] = lbl
                t0 = time.perf_counter_ns()
                sock.send(pkt)
                try:
                    data = sock.recv(512)
                except TimeoutError:
                    timeouts += 1
                    continue
                dt_us = (time.perf_counter_ns() - t0) / 1000.0
                parsed = parse_a_reply_py(data)
                if parsed and parsed[0] == txid and parsed[1] == 0 and parsed[2] == expect_ip:
                    ok += 1
                    lats_us.append(dt_us)
                else:
                    bad += 1
            elapsed = time.perf_counter() - t_all0
            sock.close()
            lats_us.sort()
            pct = lambda p: lats_us[int(p * (len(lats_us) - 1))] if lats_us else 0.0
            return {
                "name": name, "sent": count, "ok": ok, "bad_reply": bad, "timeouts": timeouts,
                "upstream_delta": upstream.count - up0, "elapsed_sec": round(elapsed, 4),
                "qps": round(ok / elapsed, 1) if elapsed > 0 else 0.0,
                "mean_us": round(statistics.fmean(lats_us), 2) if lats_us else 0.0,
                "p50_us": round(pct(0.50), 2), "p95_us": round(pct(0.95), 2),
                "p99_us": round(pct(0.99), 2), "p999_us": round(pct(0.999), 2),
                "server_cores": 0.0, "harness_cores": 0.0,
            }

        def run_qps(name: str, tpls: list[tuple[bytes, str, bool]], seq_base: int) -> dict:
            duration_s = qps_ms / 1000.0
            n_threads = 4
            results = [[0, 0, 0, []] for _ in range(n_threads)]
            up0 = upstream.count
            s0 = read_proc_cpu_sec_py(server_pid)
            t0 = time.perf_counter()
            t_end = t0 + duration_s

            def worker(tid: int) -> None:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(0.1)
                sock.connect(("127.0.0.1", target_port))
                i = 0
                ok = bad = to = 0
                lats: list[float] = []
                while time.perf_counter() < t_end:
                    raw, expect_ip, unique = tpls[(tid * 1009 + i) % len(tpls)]
                    pkt = bytearray(raw)
                    txid = ((i + 1) & 0xFFFF) or 1
                    pkt[0], pkt[1] = txid >> 8, txid & 0xFF
                    if unique:
                        pkt[13:25] = f"q{(seq_base + tid * 10000000 + i) & 0xFFFFFFFFFFF:011x}".encode("ascii")
                    st = time.perf_counter_ns()
                    sock.send(pkt)
                    try:
                        data = sock.recv(512)
                    except TimeoutError:
                        to += 1
                        i += 1
                        continue
                    dt = (time.perf_counter_ns() - st) / 1000.0
                    parsed = parse_a_reply_py(data)
                    if parsed and parsed[0] == txid and parsed[1] == 0 and parsed[2] == expect_ip:
                        ok += 1
                        if len(lats) < 50000:
                            lats.append(dt)
                    else:
                        bad += 1
                    i += 1
                sock.close()
                results[tid] = [ok, bad, to, lats]

            threads = [threading.Thread(target=worker, args=(tid,)) for tid in range(n_threads)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            elapsed = time.perf_counter() - t0
            s1 = read_proc_cpu_sec_py(server_pid)
            ok = sum(r[0] for r in results)
            bad = sum(r[1] for r in results)
            to = sum(r[2] for r in results)
            all_lats = sorted(x for r in results for x in r[3])
            pct = lambda p: all_lats[int(p * (len(all_lats) - 1))] if all_lats else 0.0
            return {
                "name": name, "sent": ok + bad + to, "ok": ok, "bad_reply": bad, "timeouts": to,
                "upstream_delta": upstream.count - up0, "elapsed_sec": round(elapsed, 4),
                "qps": round(ok / elapsed, 1) if elapsed > 0 else 0.0,
                "mean_us": round(statistics.fmean(all_lats), 2) if all_lats else 0.0,
                "p50_us": round(pct(0.50), 2), "p95_us": round(pct(0.95), 2),
                "p99_us": round(pct(0.99), 2), "p999_us": round(pct(0.999), 2),
                "server_cores": round((s1 - s0) / elapsed, 2) if elapsed > 0 else 0.0,
                "harness_cores": 0.0,
            }

        base = run_id * 100000000
        run_serial("warmup_allow", hot_allow, len(hot_allow) * 2, base)
        run_serial("warmup_block", hot_block, len(hot_block), base)
        want = lambda n: (not only) or (only == n)
        out: dict[str, dict] = {}
        for key, fn in [
            ("lat_hot_cache", lambda: run_serial("lat_hot_cache", hot_allow, lat_count, base + 100000)),
            ("lat_hot_block", lambda: run_serial("lat_hot_block", hot_block, lat_count, base + 200000)),
            ("lat_cold_block", lambda: run_serial("lat_cold_block", cold_block, lat_count, base + 300000)),
            ("lat_cold_miss", lambda: run_serial("lat_cold_miss", cold_miss, cold_miss_lat_count, base + 400000)),
            ("qps_hot_cache", lambda: run_qps("qps_hot_cache", hot_allow, base + 1000000)),
            ("qps_hot_block", lambda: run_qps("qps_hot_block", hot_block, base + 2000000)),
            ("qps_cold_block", lambda: run_qps("qps_cold_block", cold_block, base + 3000000)),
            ("qps_cold_miss", lambda: run_qps("qps_cold_miss", cold_miss, base + 4000000)),
            ("qps_mix", lambda: run_qps("qps_mix", mix, base + 5000000)),
        ]:
            if want(key):
                out[key] = fn()
        return out
    finally:
        upstream.stop()


def read_proc_cpu_sec_py(pid: int) -> float:
    if pid <= 0:
        return 0.0
    try:
        line = pathlib.Path(f"/proc/{pid}/stat").read_text()
        fields = line[line.rfind(")") + 2 :].split()
        hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        return (int(fields[11]) + int(fields[12])) / float(hz)
    except OSError:
        return 0.0


def ensure_cpp_driver(work_dir: pathlib.Path) -> pathlib.Path | None:
    compiler = shutil.which("clang++") or shutil.which("g++")
    if not compiler:
        return None
    work_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(CPP_DRIVER_SOURCE.encode("utf-8")).hexdigest()[:12]
    bin_path = work_dir / f"dns_bench_{digest}"
    if bin_path.exists():
        return bin_path
    src_path = work_dir / f"dns_bench_{digest}.cpp"
    src_path.write_text(CPP_DRIVER_SOURCE, encoding="utf-8")
    subprocess.run([compiler, "-std=c++23", "-O3", "-pthread", str(src_path), "-o", str(bin_path)], check=True)
    return bin_path


def download_if_missing(url: str, dst: pathlib.Path) -> None:
    if dst.exists() and dst.stat().st_size > 0:
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {url} -> {dst}", flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "nxdrop-benchmark/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp, dst.open("wb") as out:
        shutil.copyfileobj(resp, out)


def prepare_suite_lists(suite: str, work_dir: pathlib.Path, need_pihole: bool) -> tuple[pathlib.Path, pathlib.Path]:
    raw_dir = work_dir / "raw_lists"
    suite_dir = work_dir / f"suite_{suite}"
    pihole_dir = work_dir / f"pihole_{suite}"

    if not (suite_dir / "queries_cold_block.txt").exists():
        suite_dir.mkdir(parents=True, exist_ok=True)
        pro_file = raw_dir / "hagezi-pro.adblock.txt"
        download_if_missing(HAGEZI_PRO_URL, pro_file)
        sources = [pro_file]
        if suite in ("pro-tif", "pro-tif-adguard"):
            tif_file = raw_dir / "hagezi-tif.adblock.txt"
            download_if_missing(HAGEZI_TIF_URL, tif_file)
            sources.append(tif_file)

        domains: list[str] = []
        seen: set[str] = set()
        for src in sources:
            with src.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if s.startswith("||") and s.endswith("^"):
                        d = s[2:-1].lower()
                        if d and "/" not in d and "*" not in d and d not in seen:
                            seen.add(d)
                            domains.append(d)

        adblock_out = suite_dir / "blocklist.adblock.txt"
        with adblock_out.open("w", encoding="utf-8") as fh:
            for d in domains:
                fh.write(f"||{d}^\n")

        exc_domains: set[str] = set()
        if suite == "pro-tif-adguard":
            ag_file = raw_dir / "adguard-dns.txt"
            download_if_missing(ADGUARD_DNS_URL, ag_file)
            with adblock_out.open("a", encoding="utf-8") as out_fh, ag_file.open(encoding="utf-8", errors="replace") as ag_fh:
                for line in ag_fh:
                    out_fh.write(line)
                    s = line.strip()
                    if s.startswith("@@"):
                        body = s[2:].split("$")[0]
                        if body.startswith("||"):
                            body = body[2:]
                        if body.endswith("^"):
                            body = body[:-1]
                        if body:
                            exc_domains.add(body.lower())
        else:
            with (suite_dir / "blocklist.domains.txt").open("w", encoding="utf-8") as fh:
                for d in domains:
                    fh.write(f"{d}\n")
            with (suite_dir / "blocklist.wildcard.txt").open("w", encoding="utf-8") as fh:
                for d in domains:
                    fh.write(f"*.{d}\n")
            with (suite_dir / "blocklist.dnsmasq.conf").open("w", encoding="utf-8") as fh:
                for d in domains:
                    fh.write(f"address=/{d}/0.0.0.0\n")

        def is_excepted(dom: str) -> bool:
            if not exc_domains:
                return False
            parts = dom.lower().split(".")
            return any(".".join(parts[i:]) in exc_domains for i in range(len(parts)))

        rng = random.Random(42 if suite == "pro" else 1337)
        shuffled = [d for d in domains if not is_excepted(d)]
        rng.shuffle(shuffled)
        cold_count = 50000 if suite == "pro" else min(100000, len(shuffled) - 64)

        with (suite_dir / "queries_hot_block.txt").open("w", encoding="utf-8") as fh:
            for i, d in enumerate(shuffled[:64]):
                fh.write(f"sub.{d}\n" if (i % 2 == 1) else f"{d}\n")
        with (suite_dir / "queries_cold_block.txt").open("w", encoding="utf-8") as fh:
            for i, d in enumerate(shuffled[64 : 64 + cold_count]):
                fh.write(f"sub{i % 10}.{d}\n" if (i % 2 == 1) else f"{d}\n")
        with (suite_dir / "queries_hot_allow.txt").open("w", encoding="utf-8") as fh:
            for i in range(64):
                fh.write(f"allowed{i}.bench-nxdrop.org\n")
        print(f"Prepared suite '{suite}': {len(domains)} pure domains in {suite_dir}", flush=True)

    if need_pihole and not (pihole_dir / "gravity.db").exists():
        pihole_dir.mkdir(parents=True, exist_ok=True)
        print(f"Building Pi-hole gravity.db in {pihole_dir}...", flush=True)
        subprocess.run(
            [
                "docker", "run", "--rm", "--entrypoint", "sh",
                "-v", f"{suite_dir}:/lists:ro",
                "-v", f"{pihole_dir}:/etc/pihole",
                "pihole/pihole:latest", "-c",
                "pihole-FTL --config dns.port 15353 >/dev/null && "
                "pihole-FTL --config dns.upstreams '[\"127.0.0.1#15300\"]' >/dev/null && "
                "pihole-FTL --config dns.rateLimit.count 0 >/dev/null && "
                "pihole-FTL --config dns.rateLimit.interval 0 >/dev/null && "
                "pihole-FTL --config dns.cache.size 16384 >/dev/null && "
                "pihole-FTL --config dns.blocking.mode NULL >/dev/null && "
                "pihole-FTL --config dns.listeningMode ALL >/dev/null && "
                "pihole-FTL --config dns.dnssec false >/dev/null && "
                "pihole-FTL --config webserver.port 18089 >/dev/null && "
                "pihole-FTL --config database.DBimport false >/dev/null && "
                "pihole-FTL --config database.maxDBdays 0 >/dev/null && "
                "/opt/pihole/gravity.sh --skip-download >/dev/null 2>&1 || true; "
                "pihole-FTL sqlite3 /etc/pihole/gravity.db \"DELETE FROM adlist; "
                "INSERT INTO adlist (address, enabled, comment) VALUES ('file:///lists/blocklist.adblock.txt', 1, 'bench');\" && "
                "/opt/pihole/gravity.sh >/dev/null && chmod -R a+rX /etc/pihole",
            ],
            check=True,
        )

    return suite_dir, pihole_dir


def wait_for_block_ready(probe_domains: list[str], port: int, timeout_s: float = 120.0) -> float:
    t0 = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.1)
    q_exact = build_dns_query_py(probe_domains[0], 0x2222)
    q_sub = build_dns_query_py(probe_domains[1], 0x3333)
    try:
        while time.monotonic() - t0 < timeout_s:
            try:
                sock.sendto(q_exact, ("127.0.0.1", port))
                res = parse_a_reply_py(sock.recvfrom(512)[0])
                if res == (0x2222, 0, BLOCK_IP_STR):
                    sock.sendto(q_sub, ("127.0.0.1", port))
                    res2 = parse_a_reply_py(sock.recvfrom(512)[0])
                    if res2 == (0x3333, 0, BLOCK_IP_STR):
                        return (time.monotonic() - t0) * 1000.0
            except OSError:
                pass
            time.sleep(0.02)
    finally:
        sock.close()
    raise RuntimeError(f"Server on port {port} did not become ready with active blocking within {timeout_s}s")


def read_proc_mem_mb(pid: int) -> dict[str, float | int]:
    out: dict[str, float | int] = {}
    try:
        for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
            for key in ("VmHWM", "VmRSS", "RssAnon", "RssFile", "RssShmem", "Threads"):
                if line.startswith(key + ":"):
                    val = int(line.split()[1])
                    out["threads" if key == "Threads" else key.lower() + "_mb"] = val if key == "Threads" else round(val / 1024.0, 2)
    except OSError:
        pass
    try:
        for line in pathlib.Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
            if line.startswith("Pss:"):
                out["pss_mb"] = round(int(line.split()[1]) / 1024.0, 2)
            elif line.startswith("Private_Dirty:"):
                out["private_dirty_mb"] = round(int(line.split()[1]) / 1024.0, 2)
    except OSError:
        pass
    return out


class ServerHandle:
    def __init__(self, name: str, tmpdir: pathlib.Path, proc=None, docker_cid: str | None = None, pid: int = 0, log_fh=None):
        self.name = name
        self.tmpdir = tmpdir
        self.proc = proc
        self.docker_cid = docker_cid
        self.pid = pid
        self.log_fh = log_fh

    def stop(self) -> None:
        if self.docker_cid:
            subprocess.run(["docker", "rm", "-f", self.docker_cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=3)
                except Exception:
                    pass
        if self.log_fh:
            try:
                self.log_fh.close()
            except Exception:
                pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)


def ensure_blocky_binary(requested: pathlib.Path | None, work_dir: pathlib.Path) -> pathlib.Path:
    if requested and requested.exists():
        return requested
    cached = work_dir / "bin" / "blocky"
    if cached.exists():
        return cached
    if not shutil.which("docker"):
        raise FileNotFoundError(f"Blocky binary not found ({requested}) and docker is unavailable to extract it")
    cached.parent.mkdir(parents=True, exist_ok=True)
    print("Extracting Blocky binary from ghcr.io/0xerr0r/blocky:latest...", flush=True)
    cid = subprocess.check_output(["docker", "create", "ghcr.io/0xerr0r/blocky:latest"], text=True).strip()
    try:
        subprocess.run(["docker", "cp", f"{cid}:/app/blocky", str(cached)], check=True)
    finally:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.chmod(cached, 0o755)
    return cached


def ensure_adguardhome_binary(requested: pathlib.Path | None, work_dir: pathlib.Path) -> pathlib.Path:
    if requested and requested.exists():
        return requested
    cached = work_dir / "bin" / "AdGuardHome"
    if cached.exists():
        return cached
    if not shutil.which("docker"):
        raise FileNotFoundError(f"AdGuard Home binary not found ({requested}) and docker is unavailable to extract it")
    cached.parent.mkdir(parents=True, exist_ok=True)
    print("Extracting AdGuard Home binary from adguard/adguardhome:latest...", flush=True)
    cid = subprocess.check_output(["docker", "create", "adguard/adguardhome:latest"], text=True).strip()
    try:
        subprocess.run(["docker", "cp", f"{cid}:/opt/adguardhome/AdGuardHome", str(cached)], check=True)
    finally:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.chmod(cached, 0o755)
    return cached


def default_cpu_groups(workers: int = 4) -> tuple[str, str, str]:
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else list(range(os.cpu_count() or 4))
    if len(cpus) >= workers * 2 + 2:
        srv = cpus[:workers]
        cli = cpus[workers : workers * 2]
        up = cpus[workers * 2 : workers * 2 + 2]
        return ",".join(map(str, srv)), ",".join(map(str, cli)), ",".join(map(str, up))
    if len(cpus) >= 3:
        srv = cpus[: max(1, len(cpus) // 2)]
        rem = cpus[len(srv) :]
        cli = rem[:-1] if len(rem) > 1 else rem
        up = [rem[-1]]
        return ",".join(map(str, srv)), ",".join(map(str, cli)), ",".join(map(str, up))
    all_c = ",".join(map(str, cpus))
    return all_c, all_c, all_c


def ensure_dnsmasq_image() -> str:
    tag = "nxdrop-bench-dnsmasq"
    rc = subprocess.run(["docker", "image", "inspect", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if rc.returncode != 0:
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, "-"],
            input="FROM alpine:latest\nRUN apk add --no-cache dnsmasq\nENTRYPOINT [\"dnsmasq\"]\n",
            text=True,
            check=True,
        )
    return tag


def start_server(name: str, lists_dir: pathlib.Path, pihole_etc: pathlib.Path, args: argparse.Namespace) -> ServerHandle:
    tmpdir = pathlib.Path(tempfile.mkdtemp(prefix=f"bench_{name}_"))
    log_fh = (tmpdir / "server.log").open("wb")
    pin_prefix = ["taskset", "-c", args.server_cpus] if (args.server_cpus and shutil.which("taskset")) else []

    if name in ("nxdrop-uring", "nxdrop-epoll"):
        backend = "io_uring" if name == "nxdrop-uring" else "epoll"
        cfg = tmpdir / "config.toml"
        cfg.write_text(
            f"""
[server]
listen_udp = "127.0.0.1:{args.target_port}"
listen_tcp = "127.0.0.1:{args.target_port}"
workers = {args.server_workers}
reuse_port = true
io_backend = "{backend}"
block_mode = "null_ip"
blocked_response_ttl = 60
ratelimit_qps = 0

[upstreams]
policy = "fastest"
timeout_ms = 2000
servers = ["udp://127.0.0.1:{args.upstream_port}"]
use_private_rdns = false

[cache]
shard_count = 16
max_entries_per_shard = 1024
stale_grace_secs = 0
min_ttl_secs = 0
max_ttl_secs = 86400
optimistic = false

[rules]
update_interval_secs = 0
lists_dir = "{lists_dir}"

[[rules.lists]]
name = "bench-list"
path = "{lists_dir / 'blocklist.adblock.txt'}"

[admin]
enabled = true
listen = "127.0.0.1:18081"
""",
            encoding="utf-8",
        )
        proc = subprocess.Popen(pin_prefix + [str(args.nxdrop_bin), "--config", str(cfg)], stdout=log_fh, stderr=subprocess.STDOUT)
        return ServerHandle(name, tmpdir, proc=proc, pid=proc.pid, log_fh=log_fh)

    if name == "adguardhome":
        bin_path = ensure_adguardhome_binary(args.adguardhome_bin, args.work_dir)
        work_dir = tmpdir / "work"
        filters_dir = work_dir / "data" / "filters"
        filters_dir.mkdir(parents=True)
        shutil.copy2(lists_dir / "blocklist.adblock.txt", filters_dir / "1.txt")
        cfg = tmpdir / "AdGuardHome.yaml"
        cfg.write_text(
            f"""http:
  address: 127.0.0.1:18082
users: []
dns:
  bind_hosts: ["127.0.0.1"]
  port: {args.target_port}
  ratelimit: 0
  refuse_any: false
  upstream_dns: ["127.0.0.1:{args.upstream_port}"]
  bootstrap_dns: ["127.0.0.1:{args.upstream_port}"]
  enable_dnssec: false
  cache_size: 4194304
  cache_ttl_min: 0
  cache_ttl_max: 86400
  cache_optimistic: false
  resolve_clients: false
  use_private_ptr_resolvers: false
  local_ptr_upstreams: []
filtering:
  protection_enabled: true
  filtering_enabled: true
  blocking_mode: null_ip
  blocked_response_ttl: 60
  filters_update_interval: 0
  safebrowsing_enabled: false
  parental_enabled: false
  safe_search:
    enabled: false
filters:
  - enabled: true
    url: {lists_dir / 'blocklist.adblock.txt'}
    name: bench-list
    id: 1
whitelist_filters: []
user_rules: []
querylog:
  enabled: true
  file_enabled: false
  interval: 24h
  size_memory: 1000
statistics:
  enabled: true
  interval: 24h
schema_version: 29
""",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["GOMAXPROCS"] = str(args.server_workers)
        proc = subprocess.Popen(
            pin_prefix + [str(bin_path), "--no-check-update", "-c", str(cfg), "-w", str(work_dir)],
            stdout=log_fh, stderr=subprocess.STDOUT, env=env,
        )
        return ServerHandle(name, tmpdir, proc=proc, pid=proc.pid, log_fh=log_fh)

    if name == "blocky":
        blocky_path = ensure_blocky_binary(args.blocky_bin, args.work_dir)
        cfg = tmpdir / "config.yml"
        cfg.write_text(
            f"""ports:
  dns: 127.0.0.1:{args.target_port}
upstreams:
  groups:
    default: ["127.0.0.1:{args.upstream_port}"]
blocking:
  denylists:
    ads: ["{lists_dir / 'blocklist.wildcard.txt'}"]
  clientGroupsBlock:
    default: ["ads"]
  blockType: zeroIp
  blockTTL: 60s
  loading:
    refreshPeriod: 0
    concurrency: {args.server_workers}
    strategy: blocking
caching:
  minTime: 0m
  maxTime: 24h
  maxItemsCount: 16384
  prefetching: false
queryLog:
  type: none
log:
  level: error
""",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["GOMAXPROCS"] = str(args.server_workers)
        proc = subprocess.Popen(pin_prefix + [str(blocky_path), "--config", str(cfg)], stdout=log_fh, stderr=subprocess.STDOUT, env=env)
        return ServerHandle(name, tmpdir, proc=proc, pid=proc.pid, log_fh=log_fh)

    if name == "pihole-ftl":
        etc_copy = tmpdir / "etc-pihole"
        etc_copy.mkdir(mode=0o777)
        shutil.copy2(pihole_etc / "gravity.db", etc_copy / "gravity.db")
        shutil.copy2(pihole_etc / "pihole.toml", etc_copy / "pihole.toml")
        os.chmod(etc_copy, 0o777)
        os.chmod(etc_copy / "gravity.db", 0o666)
        os.chmod(etc_copy / "pihole.toml", 0o666)
        docker_cmd = ["docker", "run", "-d", "--rm", "--network", "host"]
        if args.server_cpus:
            docker_cmd += ["--cpuset-cpus", args.server_cpus]
        docker_cmd += [
            "--entrypoint", "/usr/bin/pihole-FTL",
            "-v", f"{etc_copy}:/etc/pihole:rw",
            "pihole/pihole:latest", "no-daemon",
        ]
        cid = subprocess.check_output(docker_cmd, text=True).strip()
        pid = int(subprocess.check_output(["docker", "inspect", "--format", "{{.State.Pid}}", cid], text=True).strip())
        return ServerHandle(name, tmpdir, docker_cid=cid, pid=pid, log_fh=log_fh)

    if name == "dnsmasq":
        img = ensure_dnsmasq_image()
        docker_cmd = ["docker", "run", "-d", "--rm", "--network", "host"]
        if args.server_cpus:
            docker_cmd += ["--cpuset-cpus", args.server_cpus]
        docker_cmd += [
            "-v", f"{lists_dir}:/lists:ro", img,
            "--no-daemon", f"--port={args.target_port}", "--listen-address=127.0.0.1",
            "--bind-interfaces", "--no-resolv", "--no-hosts",
            f"--server=127.0.0.1#{args.upstream_port}",
            "--cache-size=10000", "--dns-forward-max=1024",
            "--conf-file=/lists/blocklist.dnsmasq.conf",
        ]
        cid = subprocess.check_output(docker_cmd, text=True).strip()
        pid = int(subprocess.check_output(["docker", "inspect", "--format", "{{.State.Pid}}", cid], text=True).strip())
        return ServerHandle(name, tmpdir, docker_cid=cid, pid=pid, log_fh=log_fh)

    raise ValueError(f"Unknown server: {name}")


def run_trial(
    server: str,
    trial_idx: int,
    lists_dir: pathlib.Path,
    pihole_etc: pathlib.Path,
    cpp_driver: pathlib.Path | None,
    args: argparse.Namespace,
) -> dict:
    probe_domains = (lists_dir / "queries_hot_block.txt").read_text().splitlines()[:2]
    handle = start_server(server, lists_dir, pihole_etc, args)
    try:
        startup_ms = wait_for_block_ready(probe_domains, args.target_port, timeout_s=120.0)
        time.sleep(0.5)
        mem_idle = read_proc_mem_mb(handle.pid)

        run_id = trial_idx * 100 + (abs(hash(server)) % 97)
        if cpp_driver is not None:
            cmd = [
                str(cpp_driver),
                "--target-port", str(args.target_port),
                "--upstream-port", str(args.upstream_port),
                "--lists-dir", str(lists_dir),
                "--client-cpus", args.client_cpus,
                "--upstream-cpus", args.upstream_cpus,
                "--qps-ms", str(args.qps_ms),
                "--lat-count", str(args.lat_count),
                "--cold-miss-lat-count", str(args.cold_miss_lat_count),
                "--sockets", str(args.sockets),
                "--inflight", str(args.inflight),
                "--run-id", str(run_id),
                "--server-pid", str(handle.pid),
            ]
            if args.only:
                cmd += ["--only", args.only]
            out = subprocess.check_output(cmd, text=True)
            scenarios = {rec["name"]: rec for rec in (json.loads(ln) for ln in out.splitlines() if ln.strip().startswith("{"))}
        else:
            scenarios = run_python_driver(
                args.target_port, args.upstream_port, lists_dir,
                args.lat_count, args.cold_miss_lat_count, args.qps_ms,
                run_id, handle.pid, args.only,
            )

        time.sleep(1.5)
        mem_steady = read_proc_mem_mb(handle.pid)
        return {
            "server": server,
            "trial": trial_idx,
            "startup_ms": round(startup_ms, 1),
            "mem_idle": mem_idle,
            "mem_steady": mem_steady,
            "scenarios": scenarios,
        }
    finally:
        handle.stop()
        time.sleep(0.3)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark nxdrop against competing DNS blockers.")
    parser.add_argument("--suite", choices=["pro", "pro-tif", "pro-tif-adguard"], default="pro")
    parser.add_argument("--servers", default="nxdrop-uring,nxdrop-epoll,adguardhome,blocky,pihole-ftl,dnsmasq")
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--qps-ms", type=int, default=1500)
    parser.add_argument("--lat-count", type=int, default=2000)
    parser.add_argument("--cold-miss-lat-count", type=int, default=1000)
    parser.add_argument("--sockets", type=int, default=16)
    parser.add_argument("--inflight", type=int, default=3)
    parser.add_argument("--target-port", type=int, default=15353)
    parser.add_argument("--upstream-port", type=int, default=15300)
    parser.add_argument("--server-workers", type=int, default=4)
    parser.add_argument("--server-cpus", default="")
    parser.add_argument("--client-cpus", default="")
    parser.add_argument("--upstream-cpus", default="")
    parser.add_argument("--driver", choices=["auto", "cpp", "python"], default="auto")
    parser.add_argument("--only", default="", help="Run a single scenario key (e.g. qps_mix).")
    parser.add_argument("--append", action="store_true", help="Append to --out instead of overwriting it.")
    parser.add_argument("--work-dir", type=pathlib.Path, default=DEFAULT_WORK_DIR)
    parser.add_argument("--lists-dir", type=pathlib.Path, default=None)
    parser.add_argument("--pihole-etc", type=pathlib.Path, default=None)
    parser.add_argument("--nxdrop-bin", type=pathlib.Path, default=DEFAULT_NXDROP_BIN)
    parser.add_argument("--adguardhome-bin", type=pathlib.Path, default=pathlib.Path(shutil.which("adguardhome") or "/usr/bin/adguardhome"))
    parser.add_argument("--blocky-bin", type=pathlib.Path, default=pathlib.Path(shutil.which("blocky") or "blocky"))
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args()

    def_srv, def_cli, def_up = default_cpu_groups(args.server_workers)
    if not args.server_cpus:
        args.server_cpus = def_srv
    if not args.client_cpus:
        args.client_cpus = def_cli
    if not args.upstream_cpus:
        args.upstream_cpus = def_up

    servers = [s.strip() for s in args.servers.split(",") if s.strip()]
    need_pihole = "pihole-ftl" in servers

    if args.lists_dir:
        lists_dir = args.lists_dir
        pihole_etc = args.pihole_etc or (args.work_dir / f"pihole_{args.suite}")
    else:
        lists_dir, pihole_etc = prepare_suite_lists(args.suite, args.work_dir, need_pihole)

    cpp_driver: pathlib.Path | None = None
    if args.driver in ("auto", "cpp"):
        cpp_driver = ensure_cpp_driver(args.work_dir)
        if args.driver == "cpp" and cpp_driver is None:
            raise RuntimeError("--driver cpp requested, but neither clang++ nor g++ was found in PATH")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    if not args.append and args.out.exists():
        args.out.unlink()

    for trial in range(1, args.trials + 1):
        order = servers[:] if (trial % 2 == 1) else list(reversed(servers))
        for srv in order:
            print(f"=== Trial {trial}/{args.trials}: {srv} ===", flush=True)
            rec = run_trial(srv, trial, lists_dir, pihole_etc, cpp_driver, args)
            with args.out.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
            sc = rec["scenarios"]
            m = rec["mem_steady"]
            fmt_q = lambda k: f"{sc[k]['qps']:.0f}qps(err={sc[k]['bad_reply']}+{sc[k]['timeouts']},srv={sc[k]['server_cores']:.2f}c)" if k in sc else "-"
            fmt_l = lambda k: f"p50={sc[k]['p50_us']:.1f}/p99={sc[k]['p99_us']:.1f}us(err={sc[k]['bad_reply']}+{sc[k]['timeouts']})" if k in sc else "-"
            print(
                f"  mem: idle={rec['mem_idle'].get('vmrss_mb')}MB peak={m.get('vmhwm_mb')}MB steady={m.get('vmrss_mb')}MB start={rec['startup_ms']}ms\n"
                f"  lat: hot_cache={fmt_l('lat_hot_cache')} | cold_miss={fmt_l('lat_cold_miss')} | cold_block={fmt_l('lat_cold_block')}\n"
                f"  qps: hot_cache={fmt_q('qps_hot_cache')} | cold_block={fmt_q('qps_cold_block')} | cold_miss={fmt_q('qps_cold_miss')} | mix={fmt_q('qps_mix')}",
                flush=True,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
