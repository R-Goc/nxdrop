# nxdrop architecture

`nxdrop` is a C++23 DNS ad and threat blocker built for OpenWrt routers (`aarch64`, `armv7`, `mipsel`, `mips`, and `x86_64`) and Linux hosts. It runs as a multi-threaded forwarding DNS proxy with full AdGuard DNS rule syntax, encrypted transports, on-device rule compilation, and a minimal embedded web UI.

## Goals and constraints

- **Zero-cost startup dispatch.** Select the network I/O backend once at startup through a flat table of function pointers. Keep virtual dispatch and RTTI off the DNS hot path.
- **On-device rule compilation.** Compile filter lists and regexes on the router when lists change. Never ship opaque pre-compiled rule blobs in packages.
- **No `mmap` on backing rule files.** Read rule text with `pread` instead of `mmap` so a pulled USB drive or truncated file returns an I/O error instead of crashing the process with `SIGBUS`.
- **Memory-disciplined C++23.** Target plain C++23 (`CMAKE_CXX_STANDARD 23`, no `__cpp_lib_*` macro branching). Link dynamically against OpenWrt system libraries (`libldns`, `libnghttp2`, `libnghttp3`, `libngtcp2`, `libpcre2`, TLS, and `libmicrohttpd`). Keep C++ exceptions enabled at the compiler level for library and cold-path compatibility, and use `std::expected` with no throwing on the hot path.
- **Support large lists on constrained routers.** Handle lists such as HaGeZi TIF (20 MB+ raw text, 500k to 2M rules) in compact pointer-free flat structures while keeping hot-path DNS latency flat.

## System overview

```
					+---------------------------------------+
					|  Admin HTTP + Embedded UI             |
					|  (libmicrohttpd / cpp-httplib)        |
					|  /api/*  /metrics  / (static gzip)    |
					+-------------------+-------------------+
										|
	UDP / TCP / DoT / DoH / DoH3 / DoQ  |  Atomic RCU snapshot swap
					|                   v
					v       +-----------------------+       +------------------------+
		+-----------------------+  RuleSnapshot     |<------|  Reload Worker Thread  |
		|  N = cores Workers    |  (immutable, flat)|       |  fetch -> parse ->     |
		|  SO_REUSEPORT         |  Tier 1: Domain   |       |  PCRE2 JIT compile     |
		|  IoBackend fn table   |  Tier 2: Shortcut |       +------------------------+
		|  (io_uring / epoll)   |  Tier 3: Regex    |
		|  C++20 slab coros     +-------------------+
		+-----------+-----------+         |
					|                     | async annotation (blocked queries only)
					v                     v
		+-----------------------+   +-----------------------+
		|  Sharded DNS Cache    |   |  8-way CLOCK Cache +  |
		|  + Upstream Pool      |   |  Async pread Pool     |
		|  (EWMA / Parallel)    |   |  (or io_uring async)  |
		+-----------------------+   +-----------------------+
```

## Concurrency, I/O backend, and coroutines

### Startup-selected I/O backend, registered resources, and batched file reads

Define a single `IoBackend` struct of function pointers selected once at startup, designed around registered file handles and registered buffer handles:

- **Registered file handles (`FileHandle`).** `IoBackend` exposes `register_file(int fd) -> FileHandle` and `unregister_file(FileHandle)` over a sparse fixed-size slot table. On `io_uring`, every listening socket, upstream socket, and backing filter-list file is registered via `io_uring_register_files_sparse` and addressed with `IOSQE_FIXED_FILE`, skipping per-operation kernel `fget` and `fput` refcounting. On `epoll`, `FileHandle` indexes a flat slot array holding the raw `int fd`.
- **Registered buffer pools (`BufHandle`) and provided buffer rings (`IOSQE_BUFFER_SELECT`).** Each worker allocates a contiguous page-aligned I/O buffer pool at startup. For fixed-buffer file reads and outbound sends, it registers the pool via `io_uring_register_buffers` (`IORING_OP_READ_FIXED` and `IORING_OP_WRITE_FIXED`). For inbound UDP and TCP receives, it registers a provided buffer ring (`IORING_REGISTER_PBUF_RING`) and submits multishot `IORING_OP_RECVMSG_MULTISHOT` (UDP) and `IORING_OP_RECV_MULTISHOT` (TCP) with `IOSQE_BUFFER_SELECT`, returning each buffer ID to the ring once processed. All `IoBackend` operations pass `BufHandle` (`buf_index`, `offset`, `len`) rather than arbitrary raw pointers; `epoll` resolves `BufHandle` to `pool[buf_index] + offset` in O(1).
- **Zero-copy send threshold (`SEND_ZC` and `SENDMSG_ZC`).** Probe `IORING_OP_SEND_ZC` and `IORING_OP_SENDMSG_ZC` at startup (Linux 6.1+, present in OpenWrt 24.10 on 6.6 and 25.12 on 6.12 when `CONFIG_IO_URING=y`), and gate use behind a payload-size threshold (for example >= 2 KB, benchmarked per target) because zero-copy send emits a second `IORING_CQE_F_NOTIF` completion and is slower than regular `SEND` and `SENDMSG` on typical 60 to 512 byte DNS packets.
- **`io_uring` backend.** Used when the running Linux kernel supports `io_uring` and `liburing` is present. Backing-file fixed reads set `IOSQE_ASYNC` so slow USB or flash page-cache misses offload immediately to kernel `io-wq` threads without holding inode locks on the DNS submission path.
- **`epoll` backend.** Always available as the fallback for OpenWrt kernels compiled without `CONFIG_IO_URING`. Pairs with a small dedicated disk-I/O thread pool to emulate async `pread` for rule annotation.
- **Batched file-read API.** Expose `read_batch(std::span<const FileReadReq>)` where each `FileReadReq` carries `{FileHandle, uint64_t offset, BufHandle}`. Standard `preadv` only reads from one file offset, whereas `io_uring` submits N independent `IORING_OP_READ_FIXED` SQEs in a single `io_uring_enter` syscall. On the `epoll` fallback, the disk-I/O pool sorts the batch by `(FileHandle, offset)` to improve flash and USB locality. This batches both multi-candidate `ShortcutIndex` cache misses and query-log annotation flushes.

### Thread-per-core workers and slab-allocated coroutines

- Spawn `N = hardware_concurrency()` (configurable) event-loop worker threads bound with `SO_REUSEPORT`. On OpenWrt, document an optional `nftables` `notrack` rule for direct traffic to the router's own port 53 to avoid conntrack table exhaustion and per-packet kernel state overhead (keep conntrack enabled on any DNAT or DNS-hijack rules).
- Run each in-flight DNS request as a C++20/23 coroutine. Override `promise_type::operator new` and `operator delete` to allocate coroutine frames from a per-thread fixed-size slab allocator. Frame allocation stays O(1) and never calls `malloc`, even when compiler heap allocation elision (HALO) does not trigger.
- Keep blocking disk I/O completely off the DNS response path. Workers answer blocked queries immediately from in-memory packed metadata and defer rule-text lookup to the asynchronous batched annotation path.

## DNS proxy, caching, and transports

### Resolver abstraction and caching

- Hide resolution behind a startup-selected `ResolverBackend` function-pointer table (`resolve(QueryCtx&, DnsPacketView) -> Task<std::expected<DnsPacket, ResolveErr>>`). Keeping resolution behind this zero-cost boundary lets v1 ship a `ForwardingResolver` while leaving room to swap in a local `RecursiveResolver` (or embedded `libunbound`) later without touching listeners, coroutines, or the rule engine.
- Act as a forwarding DNS proxy in v1 with a TTL-aware sharded response cache and optional serve-stale (optimistic) refresh.
- Support per-domain conditional forwarding so local zones (such as `.lan` and reverse PTR queries) route to `dnsmasq`, or forward upstream to a local `unbound` or `knot-resolver` daemon on loopback.
- Pass DNSSEC through in v1: forward the client `DO` EDNS0 flag, return upstream `RRSIG` records and `AD` bit untouched on forwarded answers, and clear `AD` to `0` on locally blocked or `$dnsrewrite` answers.

### Protocols and libraries

Use the same transport library stack for outbound upstreams and inbound listeners:

- **DNS wire format:** `libldns`.
- **HTTP/2:** `libnghttp2`.
- **HTTP/3 and QUIC:** `libnghttp3` and `libngtcp2`.
- **TLS:** Match the QUIC-capable TLS library that OpenWrt builds `libngtcp2` against (for example `libwolfssl` or `libopenssl3` on OpenWrt 25.12) so flash never carries two TLS stacks.
- **Outbound upstreams:** Support UDP, TCP, DoT, DoH (HTTP/2), DoH3 (HTTP/3), and DoQ out of the box.
- **Inbound listeners:** Listen on UDP and TCP by default. Enable inbound DoT, DoH, DoH3, and DoQ whenever TLS certificates are configured.

### Upstream selection and failover

Support three upstream selection modes in config and expose the active mode as a toggle on the web UI:

- **`fastest` (default).** Track per-upstream EWMA latency and prefer the fastest healthy upstream, failing over automatically on timeout or error. This avoids multiplying router crypto work and leaking query history to every provider.
- **`parallel`.** Race configured upstreams simultaneously and return the first valid response for minimum tail latency.
- **`round_robin`.** Distribute cache misses evenly across healthy upstreams.

### Block responses and CNAME cloaking

- Default block response (when no `$dnsrewrite` rule matches): NULL IP (`0.0.0.0` for `A`, `::` for `AAAA`, and `NODATA` for other record types). Allow configuring `NXDOMAIN` or `REFUSED`.
- Inspect CNAME chains returned in upstream responses against the same rule engine to block CNAME cloaking.

## Rule engine and on-device compilation

### Supported syntax

Parse plain domain lists, hosts files (`0.0.0.0 bad.com`), and full AdGuard DNS syntax:

- Domain anchors and wildcards: `||example.com^`, `@@||allow.example.com^`, `|`, `^`, `*`.
- Regular expressions: `/pattern/`.
- Modifiers: `$important`, `$dnstype`, `$client`, `$dnsrewrite`, `$denyallow`, `$ctag`, and `$badfilter`.

### Three-tier pointer-free layout

On every filter list change, a background reload worker parses the plaintext lists, builds an immutable `RuleSnapshot`, and publishes it to all workers via an atomic epoch or RCU swap. Old snapshots free once in-flight queries finish.

1. **Tier 1 (exact and suffix domain tables).** Store pure hosts rules in a pointer-free structure-of-arrays (SoA) exact-match table and pure `||domain^` and `@@||domain^` rules in a compact `SimpleDomainIndex` backed by contiguous string arenas. Pack `(listIdx, fileOffset, flags)` into fixed-width integers so workers can block and record provenance with zero disk reads.
2. **Tier 2 (prefilter and packed shortcut index).** For wildcard rules and regexes with mandatory ASCII substrings, index extracted shortcuts with inline single-entry buckets and a flat overflow slab, fronted by a static prefilter. Benchmark **Binary Fuse or Ribbon filters versus Bloom filters** and **shortcut width** (4, 5, 6, or 8 bytes, or whole-label hashing) against HaGeZi TIF before locking the final constants.
3. **Tier 3 (PCRE2 JIT regex list).** Compile rules with no extractable shortcut using `libpcre2` with JIT enabled (falling back to the PCRE2 interpreter if JIT is unavailable). Enforce strict `match_limit` and `depth_limit` caps to prevent ReDoS from third-party filter feeds.
4. **Modifier side-table.** Store optional AdGuard modifiers (`$dnstype`, `$client`, `$dnsrewrite`, `$denyallow`, `$ctag`, `$important`) in a compact side-table indexed only by rules that carry modifiers.

### Backing-file rule annotation

Keep the original plaintext filter files on disk (flash or USB) for auditability. When a blocked query is recorded to the query log, resolve the exact rule line from `(listIdx, fileOffset)` through a bounded 8-way set-associative CLOCK cache backed by async `pread` (`io_uring` with `IOSQE_ASYNC`, or the `epoll` disk-I/O pool).

### Client identification

Match `$client` and `$ctag` rules using:

- Client IP address and CIDR ranges.
- Static client names and tags defined in `config.toml`.
- Optional OpenWrt `/tmp/dhcp.leases` watching to map LAN IPs to client hostnames without extra reverse DNS round-trips.

## Observability, admin API, and minimal web UI

- **Query log.** Store recent queries in a fixed-size in-memory ring buffer. Support optional batched or periodic flushing to disk so per-query writes do not wear out router flash or USB drives.
- **Metrics.** Maintain per-worker sharded counters merged on read, exposed as JSON for the UI and Prometheus text format at `/metrics`.
- **Admin HTTP server and UI.** Use an established C or C++ HTTP library (`libmicrohttpd` from OpenWrt feeds or header-only `cpp-httplib`). Serve a single embedded gzip-compressed vanilla HTML, CSS, and JS page (no Node build pipeline) with optional password or bearer-token auth covering live stats, query log viewer, filter list management and reload trigger, custom allow and block rules, and upstream mode selection (`fastest` versus `parallel`).

## Configuration and OpenWrt integration

- **Native config.** Read `/etc/nxdrop/config.toml` using header-only `toml++`.
- **OpenWrt service.** Provide a `procd` `/etc/init.d/nxdrop` script that runs directly from `/etc/nxdrop/config.toml`. Optionally support generating `config.toml` from OpenWrt UCI (`/etc/config/nxdrop`, OpenWrt's Unified Configuration Interface used by LuCI and `sysupgrade` backups).

## Build system and testing

- **CMake without `pkg-config`.** Use CMake `find_package` for libraries that install `*Config.cmake` files in OpenWrt (`nghttp2`, `nghttp3`, `ngtcp2`, and `OpenSSL`). Use small `cmake/Find*.cmake` modules (`find_path` and `find_library`) for Autotools libraries (`libldns`, `libpcre2`, `libmicrohttpd`, and optional `liburing`).
- **OpenWrt packaging.** Maintain the OpenWrt package Makefile under `packaging/openwrt/`.
- **Test and benchmark suite.** Use `Catch2` for unit tests, an AdGuard DNS syntax conformance suite, and microbenchmarks (rule memory footprint, lookup latency, Bloom versus Binary Fuse or Ribbon prefilter, and shortcut width).

## Implementation roadmap

Build in four vertical slices, verifying each slice with tests and benchmarks before starting the next:

1. **Slice 1 (core engine and plain DNS).** CMake C++23 scaffold (no `pkg-config`), startup-selected `IoBackend` (`epoll` and `io_uring` with `read_batch`), per-thread slab-allocated coroutines, `SO_REUSEPORT` workers, `ResolverBackend` with UDP and TCP forwarding via `libldns`, TTL cache with optimistic refresh, and DNSSEC passthrough.
2. **Slice 2 (rule engine and benchmarks).** Full AdGuard DNS parser, 3-tier pointer-free matcher, `libpcre2` JIT with ReDoS limits, RCU reload, client matching, Catch2 conformance suite, and HaGeZi TIF benchmarks (Bloom versus Binary Fuse or Ribbon, shortcut width).
3. **Slice 3 (encrypted transports).** DoT, DoH (HTTP/2), DoH3 (HTTP/3), and DoQ on outbound upstreams and TLS-configured inbound listeners, plus `fastest` (EWMA), `parallel`, and `round_robin` upstream policies and CNAME cloaking inspection.
4. **Slice 4 (observability, UI, and OpenWrt package).** In-memory query log ring buffer, bounded CLOCK cache + async `pread` annotation, sharded stats (`/metrics` and JSON), minimal embedded web UI, TOML config + `procd` init script, and `packaging/openwrt/`.

## Planned extensions

Keep clean module boundaries for these post-v1 extensions so they do not require core rewrites:

- **Kernel-bypass I/O backends (`AF_XDP` and `PACKET_MMAP`).** Plug into the existing startup-selected `IoBackend` function-pointer table for high-QPS x86_64 and ARM64 routers.
- **Recursive resolver backend.** Plug an iterative recursive resolver or embedded `libunbound` into the startup-selected `ResolverBackend` function-pointer table (alongside the simpler option of forwarding to a local `unbound` or `knot-resolver` daemon).
- **Local cryptographic DNSSEC validation.** Add an optional validation stage between upstream response receipt and cache insertion without changing the passthrough pipeline.
- **Native OpenWrt LuCI app (`luci-app-nxdrop`).** Ship as a separate OpenWrt package talking to the existing JSON admin API and UCI config.
- **External telemetry and log sinks.** Add optional remote syslog, OpenTelemetry, or batched SQLite exporters consuming from the same query-log ring buffer.
- **Per-client policy schedules and Safe Search.** Extend the `$client` and `$ctag` matcher with time-of-day windows and forced Safe Search CNAME rewrites.
