# Architecture

`nxdrop` is a multi-threaded C++23 forwarding DNS proxy and filter engine designed for Linux hosts and OpenWrt routers.

## Design Invariants

- **No virtual dispatch on the hot path.** Startup-selected function-pointer tables (`IoBackend`, `ResolverBackend`) replace polymorphism in `src/io/`, `src/coro/`, `src/resolver/`, and `src/rules/`.
- **No `mmap` on rule files.** Filter lists are read with `read` / `pread` so truncated files or pulled USB storage return I/O errors instead of `SIGBUS`.
- **Plain C++23, bounded memory.** `std::expected` handles hot-path errors without throwing; rule tables use flat pointer-free arrays so 500k–2M rule lists fit in low-RAM router budgets.

## High-Level Flow

```
  UDP / TCP / DoT / DoH / DoQ / DoH3                 HTTP / HTTPS Admin + Web UI
                 |                                      (cpp-httplib, /api/*)
                 v                                                |
  +------------------------------+      atomic snapshot swap      v
  |  Worker Threads (SO_REUSEPORT| <--------------------+  RuleManager /
  |  IoBackend + Slab Coroutines)|                      |  ConfigManager
  +--------------+---------------+                      |
                 |                               +------+------+
                 v                               | RuleSnapshot| (immutable)
  +------------------------------+               | Tier 1: Domain / Hosts
  |  Protection + ACL + RateLimit| ------------> | Tier 2: BinaryFuse + Shortcut
  |  -> RuleSnapshot::match()    |               | Tier 3: PCRE2 JIT Regex
  +--------------+---------------+               +-------------+
                 | miss / allow                                |
                 v                                             v
  +------------------------------+               +-------------+------------+
  |  Sharded DnsCache (LRU)      |               | RuleAnnotator (CLOCK     |
  |  -> ForwardingResolver       |               | cache + async pread)     |
  |  (EWMA / Parallel / RR)      |               +--------------------------+
  +--------------+---------------+
                 |
                 v
  Sharded QueryLog (.tsv.zst) + StatsCollector + Metrics (/metrics)
```

## Subsystems

### I/O & Concurrency (`src/io/`, `src/coro/`, `src/dns/`)
- **`IoBackend`**: Selected once at startup (`auto`, `io_uring`, or `epoll`). `io_uring` uses registered sparse file tables, registered buffer pools, provided buffer rings for multishot UDP/TCP receives, and `read_batch` for batched file reads. `epoll` provides a drop-in fallback with a disk-I/O helper thread.
- **Workers & Coroutines**: `N` worker threads share listening sockets via `SO_REUSEPORT`. In-flight DNS requests run on C++23 coroutines (`Task<T>`) backed by a per-thread `SlabAllocator` for O(1) frame allocation.
- **DNS Wire Codec (`DnsMessage`)**: Hand-written, bounds-checked wire parser/builder supporting compression pointers, CNAME/IP extraction, response rewriting, `AD=0` clearing on local answers, and RFC 7871 EDNS Client Subnet (Option 8).

### Rule Engine (`src/rules/`)
- **Immutable `RuleSnapshot`**: Compiled off the hot path by `RuleManager` and swapped atomically via `RuleStore`.
  - **Tier 1**: Flat exact-domain and suffix-domain tables (`SimpleDomainIndex`, 16-byte `Tier1Rule` entries), plus hosts IP rewrites, blocked services, and Safe Search CNAME presets.
  - **Tier 2**: `BinaryFuseFilter` prefilter and packed shortcut index for wildcard rules.
  - **Tier 3**: PCRE2 JIT regexes with strict match/depth limits to prevent ReDoS.
- **Zero-Per-Rule-Byte Scoping**: Client, tag, and weekly service-schedule rules resolve into a per-query `uint64_t` `ListScope` bitmask once per query.
- **Rule Annotation (`RuleAnnotator`)**: Blocked queries respond immediately using packed `(list_idx, file_offset)` provenance; rule text is resolved asynchronously via a bounded 8-way CLOCK cache + `pread`.
- **Clients & Lists**: `ClientMatcher` / `ClientRegistry` map IP, CIDR, tags, custom upstreams, and `/tmp/dhcp.leases`. `ListFetcher` handles scheduled HTTPS list downloads.

### Resolver, Cache & Transports (`src/resolver/`, `src/transport/`)
- **`DnsCache`**: Sharded LRU cache keyed by `(qname, qtype, qclass, dnssec_ok, ecs_hash, upstream_group_hash)` with min/max TTL clamping and optimistic serve-stale background refresh.
- **`ForwardingResolver`**: Supports `fastest` (EWMA), `parallel`, and `round_robin` policies, fallback and bootstrap DNS, conditional domain routing, private reverse DNS (`PTR`), per-client upstream overrides, and CNAME/answer-IP response inspection.
- **Transports**: Shared OpenSSL, `nghttp2`, `nghttp3`, and `ngtcp2` stack for outbound upstreams (`ConnectionPool`, `QuicTransport`) and inbound encrypted listeners (`EncryptedListener`).

### Admin, Config & Observability (`src/admin/`, `src/config/`, `src/obs/`, `src/daemon/`)
- **`ConfigManager` & `Daemon`**: `toml++` config loading, validation, atomic save, `SIGHUP` hot-reload, and `procd` OpenWrt integration (`packaging/openwrt/`).
- **`AdminServer`**: Embedded gzip-compressed vanilla HTML/CSS/JS UI (`web/`) served over HTTP or HTTPS with bearer-token or OpenSSL Argon2id session-cookie auth (`PasswordHash`).
- **Observability**: Per-worker sharded `QueryLog` with zstd-compressed TSV disk rotation, 24h time-series + bounded Top-N `StatsCollector`, and sharded `Metrics` (`/metrics`).
