# nxdrop

A fast, low-memory C++23 DNS ad, tracker, and threat blocker built for Linux hosts and OpenWrt routers.

## Features

- **DNS Server & Encrypted Transports**: UDP, TCP, DoT, DoH (HTTP/2), DoQ, and DoH3 listeners and upstreams, with `io_uring` (auto-detected with `epoll` fallback or manual `io_backend` selection) and `SO_REUSEPORT` multi-worker scaling.
- **Filtering & Rule Engine**: AdGuard Home / Adblock-style rules, `/etc/hosts` blocklists and IP rewrites, `$dnsrewrite`, `$denyallow`, CNAME and answer-IP blocking, regex rules, curated filter-list subscriptions with automatic updates, 16 built-in blocked services with weekly schedules, and Safe Search enforcement.
- **Caching & Routing**: Sharded LRU DNS cache with TTL clamping, serve-stale / optimistic background refresh, EWMA fastest / parallel / round-robin upstream policies, fallback and bootstrap DNS, conditional forwarding, private reverse DNS (`PTR`), per-client upstreams, and RFC 7871 EDNS Client Subnet (ECS).
- **Per-Client Policies & Access Controls**: Identify clients by IP, CIDR, tags, or DHCP leases; configure per-client filtering bypass, list scoping, custom upstreams, rate limiting, and allow/disallow lists.
- **Admin Web UI & Observability**: Zero-dependency embedded Web UI (Dashboard charts, Query Log search with zstd-compressed disk persistence, Filter Lists, DNS Rewrites, Services & Schedules, Clients, Config editor, Rule Test), protected by bearer token or OpenSSL Argon2id password sessions with optional HTTPS.

## Requirements

- Linux with C++23 compiler (Clang recommended), CMake >= 4.0, Ninja, and Python 3
- Libraries: OpenSSL, PCRE2, zstd, nghttp2, nghttp3, ngtcp2, and optionally `liburing`
- Header/library dependencies fetched automatically by CMake if not installed: `tomlplusplus`, `cpp-httplib`, `Catch2` (tests)

## Build & Test

Configure and build using CMake presets (`RelWithDebInfo`, `Debug`, `Release`, `Sanitizers`, `TSan`, `Fuzz`, `Tracy`):

```bash
cmake --preset RelWithDebInfo
cmake --build --preset RelWithDebInfo
ctest --test-dir build/dev --output-on-failure
```

The binary is built at `build/dev/bin/nxdrop`.

## Quick Start

1. Copy the example configuration and adjust listeners, upstreams, and admin settings:

   ```bash
   cp packaging/openwrt/files/config.toml.example config.toml
   ```

2. (Optional) Generate an Argon2id password hash for Web UI login:

   ```bash
   ./build/dev/bin/nxdrop --hash-password
   ```

   Set `admin.auth_username` and `admin.auth_password_hash` in `config.toml`.

3. Validate the configuration and start the daemon:

   ```bash
   ./build/dev/bin/nxdrop --config config.toml --validate-config
   ./build/dev/bin/nxdrop --config config.toml
   ```

4. Open the embedded Web UI at `http://127.0.0.1:8080` (default `admin.listen`).

## CLI Reference

```text
nxdrop [--config <path>] [--validate-config] [--check-backend] [--hash-password [password]] [--help]
```

- `-c`, `--config <path>`: Run the daemon with the given TOML configuration file.
- `--validate-config`: Parse and validate `--config <path>`, then exit.
- `--check-backend`: Probe and print the selected I/O backend (`io_uring` or `epoll`).
- `--hash-password [password]`: Generate an Argon2id PHC hash (reads from stdin if no argument is given).

### Signals

- `SIGHUP`: Reload filter lists and hot-reloadable configuration.
- `SIGINT` / `SIGTERM`: Flush query logs/stats and shut down cleanly.

## Documentation

- Example configuration: [packaging/openwrt/files/config.toml.example](packaging/openwrt/files/config.toml.example)
- Design & internals: [ARCHITECTURE.md](ARCHITECTURE.md)
- Performance benchmarks: [BENCHMARKS.md](BENCHMARKS.md)
