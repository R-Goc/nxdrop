# nxdrop Benchmarks

This document compares `nxdrop` against publicly available DNS blockers across three blocklist scales:

1. **HaGeZi Multi PRO** (236,776 unique domain rules) across 6 servers.
2. **HaGeZi Pro + Threat Intelligence Feeds (TIF)** (1,081,520 unique domain rules, 4.57x larger) across 6 servers.
3. **HaGeZi Pro + TIF + AdGuard DNS Filter** (1,291,486 lines, adding 216 `@@` exception rules, 399 wildcards, 14 regexes, and 17 `$` modifiers) across the servers that natively parse full Adblock syntax (`nxdrop` and `AdGuard Home`).

All results below are 5-trial medians (with min..max ranges where shown) collected with [`scripts/benchmark_dns.py`](scripts/benchmark_dns.py) and plotted with [`scripts/generate_benchmark_plots.py`](scripts/generate_benchmark_plots.py). Raw JSONL datasets are checked into [`benchmarks/data/`](benchmarks/data/).

## Summary Findings

- **Throughput**: On 4 pinned CPU cores, `nxdrop` (`epoll` and `io_uring`) sustains **457k to 570k QPS** on local hot-cache and blocklist workloads, **117k to 121k QPS** on uncached upstream misses, and **307k to 344k QPS** on a 70/20/10 mixed workload, with **0 dropped packets and 0 bad replies** across every trial. On HaGeZi Pro + TIF (1.08M rules), `nxdrop` is **3.4x faster than Blocky**, **7.0x faster than AdGuard Home**, **20x faster than Pi-hole FTL**, and **20.6x faster than dnsmasq** on the mixed workload.
- **Latency**: At 1 in-flight query (no queueing delay), `nxdrop` achieves **25 to 28 us p50 / 31 to 37 us p99** on cache hits and blocklist hits, and **66 to 72 us p50 / 84 to 95 us p99** on uncached loopback upstream misses (the lowest cold-miss latency of every server tested across all list sizes).
- **Memory**: At 1.08M rules, `nxdrop (epoll)` uses **79.8 MiB steady RSS** (lowest steady memory of all 6 servers at 1.08M rules, compared to 98.4 MiB for Blocky, 100.0 MiB for dnsmasq, 105.5 MiB for Pi-hole FTL, and 880.5 MiB for AdGuard Home). Adding 845k rules (4.57x growth) increases `nxdrop`'s steady RSS by only **31.4 MiB** (~39 bytes/rule in its sorted contiguous string arena).
- **`epoll` vs `io_uring` on loopback**: `nxdrop (io_uring)` is ~1 to 4 us faster on serial single-query latency, while `nxdrop (epoll)` uses ~8 MiB less RSS (no per-worker 2 MiB io_uring submission/completion and buffer rings) and delivers ~3 to 7% higher peak loopback QPS because `recvmmsg`/`sendmmsg` batches amortize well on loopback.

---

## Test Environment

| Component | Specification |
|---|---|
| CPU | AMD Ryzen 5 3600 (10 online vCPUs exposed to Linux guest, pinned) |
| RAM | 10 GiB |
| OS / Kernel | Linux 7.0.14-31-pve (`x86_64`) |
| Compiler | Clang 21 (`Release` preset, `-O3`, LTO) |
| CPU Pinning | Server `1-4` (4 cores), Load generator `5,6,7,8` (4 cores), Dummy upstream `9,11` (2 cores) |
| Servers Tested | `nxdrop` (current Release build, `io_uring` and `epoll`), `AdGuard Home` v1.0.2, `Blocky` v0.38.0, `Pi-hole FTL` v6.9.1 (`pihole/pihole:latest`), `dnsmasq` v2.93 (Alpine) |

---

## Suite 1: HaGeZi Multi PRO (236,776 Rules)

### Throughput

![Max Throughput on HaGeZi Multi PRO](benchmarks/plots/qps_hagezi_pro.png)

Median QPS `[min..max]` across 5 interleaved trials, 4 pinned server cores, 64 client UDP sockets (192 total in-flight queries):

| Server | Hot Cache QPS | Hot Block QPS | Cold Block QPS | Cold Miss QPS | Mixed (70/20/10) QPS | Server Cores (Mix) | Drops (All QPS) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **nxdrop (epoll)** | **471,939** `[408k..490k]` | **567,201** `[440k..573k]` | **492,834** `[484k..516k]` | 119,314 `[118k..120k]` | **341,887** `[331k..349k]` | 3.86 | 0 |
| **nxdrop (io_uring)** | 457,020 `[393k..469k]` | 524,406 `[489k..538k]` | 477,429 `[470k..484k]` | **120,423** `[115k..122k]` | 329,142 `[320k..335k]` | 3.86 | 0 |
| Blocky v0.38 | 95,799 `[91k..98k]` | 95,093 `[92k..96k]` | 94,209 `[90k..95k]` | 46,278 `[43k..48k]` | 97,642 `[95k..102k]` | 2.74 | 2,119 |
| dnsmasq v2.93 | 99,791 `[99k..101k]` | 83,043 `[81k..84k]` | 79,697 `[76k..81k]` | 7,051 `[7.0k..7.4k]` | 33,194 `[33k..34k]` | 0.99 | 8,669 |
| AdGuard Home v1.0 | 48,177 `[45k..52k]` | 60,899 `[58k..72k]` | 50,884 `[48k..53k]` | 27,689 `[26k..29k]` | 48,391 `[46k..55k]` | 2.91 | 1,270 |
| Pi-hole FTL v6.9 | 34,947 `[34k..36k]` | 37,428 `[36k..38k]` | 24,344 `[23k..25k]` | 8,057 `[7.9k..8.5k]` | 16,633 `[16k..17k]` | 1.53 | 8,648 |

### Serial Latency (1 In-Flight Query)

![Serial Query Latency on HaGeZi Multi PRO](benchmarks/plots/latency_hagezi_pro.png)

5-trial medians in microseconds (mean / p50 / p99), 2,000 queries per hit scenario and 1,000 queries per cold miss, 0 errors across all servers:

| Server | Hot Cache (mean / p50 / p99) | Hot Block (mean / p50 / p99) | Cold Block (mean / p50 / p99) | Cold Miss (mean / p50 / p99) |
|---|---:|---:|---:|---:|
| **nxdrop (io_uring)** | 27.7 / 27.3 / 34.4 us | 27.8 / 27.2 / 34.7 us | 28.7 / 27.9 / 36.1 us | **67.9 / 66.4 / 84.1 us** |
| **nxdrop (epoll)** | 28.2 / 27.8 / 34.5 us | 28.0 / 27.6 / 34.5 us | 29.4 / 28.3 / 36.8 us | 72.2 / 70.0 / 89.1 us |
| dnsmasq v2.93 | **24.7 / 24.4 / 30.2 us** | **26.8 / 25.9 / 33.6 us** | **27.8 / 27.0 / 35.5 us** | 99.4 / 97.4 / 156.5 us |
| Pi-hole FTL v6.9 | 41.3 / 40.3 / 54.7 us | 40.3 / 39.4 / 51.8 us | 117.0 / 113.9 / 184.8 us | 151.9 / 146.4 / 254.0 us |
| Blocky v0.38 | 46.9 / 45.8 / 65.0 us | 45.5 / 43.2 / 65.3 us | 45.0 / 43.9 / 61.5 us | 133.1 / 129.1 / 202.9 us |
| AdGuard Home v1.0 | 81.1 / 77.1 / 128.2 us | 74.3 / 71.3 / 118.4 us | 133.3 / 121.9 / 266.0 us | 172.9 / 170.2 / 231.2 us |

### Memory & Startup

![Memory Footprint on HaGeZi Multi PRO](benchmarks/plots/memory_hagezi_pro.png)

| Server | Startup to Blocking | Idle RSS | Steady RSS | Peak RSS (VmHWM) |
|---|---:|---:|---:|---:|
| dnsmasq v2.93 | 293 ms | 24.1 MiB | **24.1 MiB** | **24.1 MiB** |
| **nxdrop (epoll)** | 121 ms | 38.4 MiB | 48.4 MiB | 48.4 MiB |
| **nxdrop (io_uring)** | 120 ms | 47.1 MiB | 56.3 MiB | 56.3 MiB |
| Blocky v0.38 | 481 ms | 34.0 MiB | 78.9 MiB | 83.2 MiB |
| Pi-hole FTL v6.9 | **49 ms** | **10.5 MiB** | 80.3 MiB | 82.1 MiB |
| AdGuard Home v1.0 | 362 ms | 73.9 MiB | 503.3 MiB | 503.3 MiB |

Note on Pi-hole FTL idle vs steady RSS: Pi-hole stores its pre-compiled `gravity.db` SQLite database on disk (14.4 MiB for Pro, 63 MiB for Pro+TIF), so its idle RSS right after launch is ~10.5 MiB before cold queries page in the SQLite B-tree and populate FTL's in-memory query ring.

---

## Suite 2: HaGeZi Pro + TIF (1,081,520 Rules)

Increasing the blocklist by 4.57x exposes scaling differences in rule-matching data structures and memory layout.

### Throughput

![Max Throughput on HaGeZi Pro + TIF](benchmarks/plots/qps_hagezi_pro_tif.png)

| Server | Hot Cache QPS | Hot Block QPS | Cold Block QPS | Cold Miss QPS | Mixed (70/20/10) QPS | Server Cores (Mix) | Drops (All QPS) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **nxdrop (epoll)** | **483,623** `[469k..489k]` | **569,543** `[530k..579k]` | **507,334** `[500k..510k]` | 120,075 `[117k..122k]` | **344,213** `[335k..349k]` | 3.89 | 0 |
| **nxdrop (io_uring)** | 448,250 `[414k..469k]` | 531,145 `[498k..535k]` | 473,088 `[454k..481k]` | **121,185** `[121k..122k]` | 331,379 `[321k..332k]` | 3.86 | 0 |
| Blocky v0.38 | 92,730 `[90k..99k]` | 96,011 `[92k..104k]` | 94,356 `[94k..96k]` | 46,260 `[46k..48k]` | 100,734 `[97k..101k]` | 2.78 | 2,060 |
| AdGuard Home v1.0 | 46,275 `[44k..51k]` | 50,085 `[46k..57k]` | 44,524 `[37k..51k]` | 25,837 `[25k..27k]` | 49,152 `[43k..57k]` | 3.35 | 781 |
| Pi-hole FTL v6.9 | 35,661 `[35k..37k]` | 37,563 `[37k..38k]` | 25,550 `[25k..26k]` | 8,147 `[7.9k..8.3k]` | 17,185 `[17k..18k]` | 1.39 | 8,717 |
| dnsmasq v2.93 | 99,931 `[99k..102k]` | 40,746 `[39k..42k]` | 41,522 `[40k..43k]` | 2,401 `[2.3k..2.6k]` | 16,715 `[16k..17k]` | 1.00 | 8,569 |

### Serial Latency

![Serial Query Latency on HaGeZi Pro + TIF](benchmarks/plots/latency_hagezi_pro_tif.png)

| Server | Hot Cache (mean / p50 / p99) | Hot Block (mean / p50 / p99) | Cold Block (mean / p50 / p99) | Cold Miss (mean / p50 / p99) |
|---|---:|---:|---:|---:|
| **nxdrop (io_uring)** | 27.7 / 27.3 / 34.6 us | 27.4 / 27.0 / 33.0 us | **28.4 / 27.6 / 35.7 us** | **71.4 / 69.6 / 92.4 us** |
| **nxdrop (epoll)** | 28.1 / 27.7 / 34.0 us | **25.3 / 24.9 / 30.9 us** | 28.9 / 28.1 / 36.8 us | 72.4 / 70.8 / 95.3 us |
| dnsmasq v2.93 | **24.8 / 24.4 / 30.3 us** | 37.8 / 30.3 / 76.7 us | 37.2 / 30.1 / 77.4 us | 467.3 / 438.4 / 630.0 us |
| Blocky v0.38 | 44.0 / 41.6 / 61.5 us | 43.2 / 42.0 / 61.6 us | 41.0 / 39.8 / 53.0 us | 131.7 / 129.5 / 175.1 us |
| Pi-hole FTL v6.9 | 41.3 / 40.5 / 54.8 us | 40.5 / 39.6 / 50.2 us | 113.6 / 109.3 / 173.8 us | 153.6 / 146.8 / 249.5 us |
| AdGuard Home v1.0 | 91.5 / 88.4 / 125.7 us | 77.6 / 76.3 / 111.4 us | 155.5 / 148.4 / 262.7 us | 190.4 / 188.5 / 242.3 us |

### Memory Scaling (237k vs 1.08M Rules)

![Memory Scaling from 237k to 1.08M Rules](benchmarks/plots/memory_scaling.png)

| Server | Startup (1.08M) | Idle RSS (1.08M) | Steady RSS (237k -> 1.08M) | Peak RSS (237k -> 1.08M) | Steady Delta / +845k Rules |
|---|---:|---:|---:|---:|---:|
| **nxdrop (epoll)** | 481 ms | 69.8 MiB | 48.4 -> **79.8 MiB** | 48.4 -> 121.9 MiB | +31.4 MiB |
| **nxdrop (io_uring)** | 481 ms | 78.5 MiB | 56.3 -> 87.7 MiB | 56.3 -> 121.8 MiB | +31.4 MiB |
| Blocky v0.38 | 1,804 ms | 42.8 MiB | 78.9 -> 98.4 MiB | 83.2 -> **99.2 MiB** | +19.5 MiB |
| dnsmasq v2.93 | 1,764 ms | 100.0 MiB | 24.1 -> 100.0 MiB | 24.1 -> 100.0 MiB | +75.9 MiB |
| Pi-hole FTL v6.9 | **50 ms** | **10.6 MiB** | 80.3 -> 105.5 MiB | 82.1 -> 108.2 MiB | +25.2 MiB |
| AdGuard Home v1.0 | 1,684 ms | 202.7 MiB | 503.3 -> 880.5 MiB | 503.3 -> 880.5 MiB | +377.2 MiB |

Why `nxdrop` has a transient Peak RSS of 121.8 MiB at 1.08M rules before settling to 79.8 to 87.7 MiB: `RuleCompiler` temporarily holds the parsed `Rule` vector while building and deduplicating the sorted contiguous arena, then releases the temporary build buffers (returning freed pages to the OS via `malloc_trim`).

---

## Suite 3: Full Adblock Syntax (HaGeZi Pro + TIF + AdGuard DNS, 1,291,486 Lines)

The official AdGuard DNS filter (`filter.txt`, 208,446 rules) contains 216 `@@` exception rules, 399 wildcard rules, 14 regular expressions, and 17 `$` rule modifiers. Because `dnsmasq`, `Blocky`, and Pi-hole's gravity importer do not support full Adblock rule syntax, this suite compares the two servers that compile and evaluate the complete filter set natively (`nxdrop` and `AdGuard Home`).

![Full Adblock Syntax Comparison](benchmarks/plots/adblock_full_comparison.png)

| Server | Startup | Steady RSS | Peak RSS | Hot Cache QPS | Cold Block QPS | Cold Miss QPS | Mixed QPS | Cold Miss p50/p99 | Cold Block p50/p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **nxdrop (epoll)** | **602 ms** | **88.5 MiB** | 146.7 MiB | **444,645** `[431k..455k]` | **494,549** `[438k..497k]` | **118,466** `[116k..119k]` | **320,485** `[318k..328k]` | 72.0 / 93.5 us | 28.4 / 36.5 us |
| **nxdrop (io_uring)** | 608 ms | 96.2 MiB | **146.6 MiB** | 427,847 `[411k..433k]` | 467,236 `[439k..471k]` | 117,186 `[115k..118k]` | 306,960 `[298k..317k]` | **70.9 / 92.1 us** | **27.9 / 35.3 us** |
| AdGuard Home v1.0 | 1,925 ms | 918.2 MiB | 921.3 MiB | 40,343 `[38k..47k]` | 41,660 `[41k..44k]` | 25,151 `[25k..26k]` | 44,620 `[36k..53k]` | 199.3 / 281.7 us | 156.5 / 288.6 us |

Even with wildcards, exceptions, regexes, and answer-IP rule checks enabled across 1.29M lines, `nxdrop` sustains **307k to 320k mixed QPS** (7.2x faster than AdGuard Home) at **88.5 to 96.2 MiB steady RSS** (10.4x less steady memory than AdGuard Home's 918.2 MiB).

---

## Limiter Analysis

1. **`nxdrop` (`epoll` and `io_uring`)**: CPU-bound across all 4 pinned cores (3.71 to 3.98 cores utilized), zero packet drops. On `hot_cache` and `hot_block`, throughput is bounded by per-packet UDP socket I/O + wire parse/rewrite + sharded cache/rule lookup. On `cold_miss` (~120k QPS), each query performs 4 loopback socket traversals (client -> server -> dummy upstream -> server -> client) plus rule evaluation, cache insert, and async worker handoff.
2. **Blocky v0.38**: Uses Go's single UDP socket reader goroutine (`net.UDPConn`), which limits local hit workloads to ~2.0 to 2.1 cores (~95k QPS) before socket-queue drops appear. On `cold_miss`, worker goroutines scale to 3.68 cores (~46k QPS).
3. **AdGuard Home v1.0.2**: Uses Go's `urlfilter` engine, per-request allocations, and an in-memory query log/stats pipeline. Steady memory grows to 503 MiB (237k rules) and 881 to 918 MiB (1.08M to 1.29M rules) under load, with GC pressure and lock contention limiting throughput to 25k to 61k QPS across 2.4 to 3.5 cores.
4. **dnsmasq v2.93**: Single-threaded event loop (1.00 core ceiling). Its `address=/domain/0.0.0.0` lookup table degrades sharply on uncached misses at 1.08M rules, dropping from 7,051 QPS (97 us p50) at 237k rules to 2,401 QPS (438 us p50) at 1.08M rules.
5. **Pi-hole FTL v6.9.1**: Inherits `dnsmasq`'s single-threaded UDP dispatch loop paired with SQLite (`gravity.db`) queries for cold lookups (109 to 114 us p50 on cold blocks) and an embedded query database thread (1.4 to 2.0 cores total), plateauing at 8k to 38k QPS.

---

## Measurement Methodology

### Equivalent Server Configurations

Every server is configured for apples-to-apples filtering and caching behavior on `127.0.0.1:15353`, forwarding unblocked misses to a local dummy UDP upstream on `127.0.0.1:15300` (returning `93.184.216.34`, TTL 300s):

- **Blocking semantics**: All servers enforce exact-domain + subdomain matching (`example.com` and `sub.example.com`) and reply `NOERROR` with `0.0.0.0` (TTL 60s).
  - `nxdrop` and `AdGuard Home`: `||domain^` Adblock syntax.
  - `Blocky`: `*.domain` wildcard format (Blocky's plain-domain format only matches exact domains).
  - `dnsmasq`: `address=/domain/0.0.0.0`.
  - `Pi-hole FTL`: `gravity.db` built via `gravity.sh` from the exact same `blocklist.adblock.txt`.
- **Caching & features**: Rate limiting disabled, DNSSEC disabled, reverse PTR lookups disabled, cache size ~10k to 16k entries (4 MiB in AdGuard Home), optimistic prefetch disabled, 4 worker threads (`GOMAXPROCS=4` for Go servers, `workers = 4` with `reuse_port = true` for `nxdrop`).
- **Domain hygiene**: Synthetic allowed/miss queries use `.bench-nxdrop.org` rather than `.invalid` (RFC 6761 causes Blocky and Pi-hole to locally reject `.invalid` without forwarding).

### Workloads & Verification

Each trial restarts the server cleanly, polls until both an exact blocked domain and a blocked subdomain return `0.0.0.0` (recording `startup_ms`), sleeps 0.5s to sample `mem_idle` (`/proc/<pid>/status`), warms up hot allow/block sets, runs all 9 scenarios, and sleeps 1.5s to sample `mem_steady` (`VmRSS`, `VmHWM`, `PSS`).

- **Serial latency** (1 client thread, 1 in-flight query, blocking `send`/`recv`):
  - `lat_hot_cache`: 2,000 queries cycling 64 cached allowed domains.
  - `lat_hot_block`: 2,000 queries cycling 64 blocked domains (50% exact, 50% `sub.<domain>`).
  - `lat_cold_block`: 2,000 queries across 50,000 (Pro) or 100,000 (Pro+TIF) unique blocked domains (50% exact, 50% `subN.<domain>`).
  - `lat_cold_miss`: 1,000 unique uncached domains (`q<hex>.miss.bench-nxdrop.org`) forwarded to the dummy upstream.
- **Saturated max QPS** (4 client threads, 16 connected UDP sockets per thread = 64 sockets total, 3 in-flight queries per socket = 192 total in-flight, 300 ms warmup + 1,500 ms measured window):
  - `qps_hot_cache`, `qps_hot_block`, `qps_cold_block`, `qps_cold_miss`, and `qps_mix` (70% hot cache / 20% cold block / 10% cold miss).
- **Packet verification**: Every reply is parsed and checked for matching TXID, `QR=1`, `RCODE=NOERROR`, and the exact expected IPv4 `A` answer (`0.0.0.0` for blocked queries, `93.184.216.34` for allowed queries). Any mismatch increments `bad_reply`; unanswered queries past 100 ms increment `timeouts`.
- **Interleaving**: Trials alternate forward and reverse server order (`1..N` on odd trials, `N..1` on even trials) to neutralize thermal or host drift.
- **Load driver**: `scripts/benchmark_dns.py` automatically compiles its embedded C++23 `sendmmsg`/`recvmmsg` load generator and `SO_REUSEPORT` dummy upstream into `build/bench-work/` when `clang++` or `g++` is available, because pure Python saturates around 25k to 40k QPS per core. Passing `--driver python` forces the pure-Python fallback.

---

## Reproducing Benchmarks & Plots

### 1. Build `nxdrop` in Release Mode

```bash
cmake --preset Release
cmake --build --preset Release --target nxdrop -j$(nproc)
```

### 2. Run the Benchmark Suites

[`scripts/benchmark_dns.py`](scripts/benchmark_dns.py) downloads the public HaGeZi and AdGuard lists into `build/bench-work/`, generates format-specific lists and Pi-hole's `gravity.db` (via Docker), and auto-extracts `Blocky` and `AdGuard Home` binaries from their official Docker images if not already installed locally.

```bash
# Suite 1: HaGeZi Multi PRO (236,776 rules)
python3 scripts/benchmark_dns.py \
  --suite pro \
  --trials 5 \
  --out benchmarks/data/hagezi_pro.jsonl

# Suite 2: HaGeZi Pro + TIF (1,081,520 rules)
python3 scripts/benchmark_dns.py \
  --suite pro-tif \
  --trials 5 \
  --out benchmarks/data/hagezi_pro_tif.jsonl

# Suite 3: Full Adblock syntax (HaGeZi Pro + TIF + AdGuard DNS)
python3 scripts/benchmark_dns.py \
  --suite pro-tif-adguard \
  --servers nxdrop-uring,nxdrop-epoll,adguardhome \
  --trials 5 \
  --out benchmarks/data/hagezi_pro_tif_adguard.jsonl
```

To benchmark only `nxdrop` without Docker or third-party servers:

```bash
python3 scripts/benchmark_dns.py \
  --suite pro \
  --servers nxdrop-uring,nxdrop-epoll \
  --trials 3 \
  --out build/bench-work/nxdrop_only.jsonl
```

### 3. Regenerate Plots & Summary Tables

Requires Python 3 with `matplotlib` and `numpy`:

```bash
python3 scripts/generate_benchmark_plots.py --print-tables
```

This reads `benchmarks/data/*.jsonl` and writes all PNG charts to `benchmarks/plots/`.
