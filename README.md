# nxdrop

A fast, low-memory C++23 DNS ad, tracker, and threat blocker built for Linux hosts and OpenWrt routers.

## Features

- **DNS Server & Encrypted Transports**: UDP, TCP, DoT, DoH (HTTP/2), DoQ, and DoH3 listeners and upstreams, with `io_uring` (auto-detected with `epoll` fallback or manual `io_backend` selection) and `SO_REUSEPORT` multi-worker scaling.
- **Filtering & Rule Engine**: AdGuard Home / Adblock-style rules, `/etc/hosts` blocklists and IP rewrites, `$dnsrewrite`, `$denyallow`, CNAME and answer-IP blocking, regex rules, curated filter-list subscriptions with automatic updates, 16 built-in blocked services with weekly schedules, and Safe Search enforcement.
- **Caching & Routing**: Sharded LRU DNS cache with TTL clamping, serve-stale / optimistic background refresh, EWMA fastest / parallel / round-robin upstream policies, fallback and bootstrap DNS, conditional forwarding, private reverse DNS (`PTR`), per-client upstreams, and RFC 7871 EDNS Client Subnet (ECS).
- **Per-Client Policies & Access Controls**: Identify clients by IP, CIDR, tags, or DHCP leases; configure per-client filtering bypass, list scoping, custom upstreams, rate limiting, and allow/disallow lists.
- **Admin Web UI & Observability**: Zero-dependency embedded Web UI (Dashboard charts, Query Log search with zstd-compressed disk persistence, Filter Lists, DNS Rewrites, Services & Schedules, Clients, Config editor, Rule Test), protected by bearer token or OpenSSL Argon2id password sessions with optional HTTPS.

## Install

### Prebuilt Linux binaries

Download the release tarball for glibc (`linux-x86_64` / `linux-arm64`) or Alpine musl (`linux-musl-x86_64` / `linux-musl-arm64`) along with `SHA256SUMS.txt` from the [GitHub Releases](https://github.com/R-Goc/nxdrop/releases) page, verify the checksum, and extract the bundle:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
gh attestation verify nxdrop-v0.1.0-linux-x86_64.tar.zst --repo R-Goc/nxdrop
tar --zstd -xf nxdrop-v0.1.0-linux-x86_64.tar.zst
```

Release binaries target Linux with OpenSSL 3.5+ (glibc) or Alpine 3.23+ (musl) and ship with ThinLTO, forward-edge CFI, PIE, stack-protector-strong, stack-clash protection, CET or PAC/BTI, `_FORTIFY_SOURCE=3`, `_GLIBCXX_ASSERTIONS`, full RELRO, and `mimalloc` by default.

### Container images (GHCR)

Multi-arch (`amd64` and `arm64`) OCI images are published to GitHub Container Registry on release:

- Alpine 3.23 (musl): `ghcr.io/r-goc/nxdrop:latest`, `ghcr.io/r-goc/nxdrop:alpine`, `ghcr.io/r-goc/nxdrop:<tag>`, `ghcr.io/r-goc/nxdrop:<tag>-alpine`
- Ubuntu 26.04 (glibc): `ghcr.io/r-goc/nxdrop:ubuntu`, `ghcr.io/r-goc/nxdrop:<tag>-ubuntu`

Mount writable persistent directories for `/etc/nxdrop` and `/var/lib/nxdrop` so `nxdrop` can initialize defaults, download filter lists, persist stats and query logs, and save changes made in the Web UI (the recommended configuration workflow):

```bash
docker run -d \
  --name nxdrop \
  --restart unless-stopped \
  -p 53:53/udp -p 53:53/tcp -p 127.0.0.1:8080:8080/tcp \
  -v nxdrop-config:/etc/nxdrop \
  -v nxdrop-data:/var/lib/nxdrop \
  ghcr.io/r-goc/nxdrop:latest
```

To reach the Web UI from other devices on a trusted private LAN, publish `-p 8080:8080/tcp` instead (or place a TLS reverse proxy / configure `admin.tls_cert` and `admin.tls_key` when exposing administration beyond localhost or a trusted LAN).

On first start:

1. `nxdrop` generates `/etc/nxdrop/config.toml` automatically with encrypted upstreams, recommended HaGeZi filter lists, `admin.listen = "0.0.0.0:8080"`, and persistent paths under `/var/lib/nxdrop`.
2. Open `http://<host>:8080` and create an admin username and password in the browser. All API endpoints and `/metrics` remain locked (`HTTP 403`) until the initial admin account is created.
3. Configure upstreams, filter lists, rewrites, clients, and password updates directly from the Web UI.

To pre-seed credentials non-interactively on first boot, pass optional environment variables (ignored once `admin.auth_password_hash` is already configured):

- `NXDROP_ADMIN_USER`: Admin username (defaults to `admin`).
- `NXDROP_ADMIN_PASSWORD`: Initial admin password (minimum 8 characters).
- `NXDROP_ADMIN_PASSWORD_FILE`: Path to a file containing the initial admin password (preferred for secrets mounts).

The entrypoint initializes volume ownership and drops to the unprivileged `nxdrop` user via `setpriv` with ambient `CAP_NET_BIND_SERVICE` (refusing to silently fall back to root unless `NXDROP_ALLOW_ROOT=1` is set; non-root `--user` runs execute directly). A container example config is included at `/etc/nxdrop/config.toml.example`.

### Proxmox VE (OCI LXC)

Proxmox VE 9.1+ can pull and run the GHCR OCI image directly as an unprivileged LXC container:

1. Open your storage in the Proxmox VE Web UI and go to **CT Templates** -> **Pull from OCI Registry**.
2. Enter `ghcr.io/r-goc/nxdrop` (or a pinned tag such as `ghcr.io/r-goc/nxdrop:latest`) and pull the image.
3. Click **Create CT**, select the pulled `nxdrop` template, keep **Unprivileged container** enabled, and configure networking (static IP recommended for DNS).
4. Start the container.
5. Open `http://<ct-ip>:8080` on your private LAN to create your admin account and configure `nxdrop` from the Web UI (configure `admin.tls_cert` / `admin.tls_key` or a TLS reverse proxy if administering over an untrusted network).

To pre-seed admin credentials in LXC, set `NXDROP_ADMIN_USER` and `NXDROP_ADMIN_PASSWORD` (or `NXDROP_ADMIN_PASSWORD_FILE`) in the container environment.

### OpenWrt 25.12+ (`.apk`)

Download the matching `nxdrop-<tag>-openwrt-25.12-<pkgarch>.apk` package (`x86_64`, `aarch64_generic`, or `aarch64_cortex-a53`) from GitHub Releases and install it on the router:

```sh
apk add --allow-untrusted nxdrop-v0.1.0-openwrt-25.12-aarch64_cortex-a53.apk
/etc/init.d/nxdrop enable
/etc/init.d/nxdrop start
```

Edit `/etc/nxdrop/config.toml` before starting the service, then run `/etc/init.d/nxdrop reload` after configuration or filter list edits.

## Build from source

### Requirements

- Linux with a C++23 compiler (Clang 22+ with `lld` recommended for Release ThinLTO and CFI; GCC 14+ supported), CMake >= 4.0, Ninja, and Python 3
- System libraries: OpenSSL >= 3.5, PCRE2, zstd, `libnghttp2`, `libnghttp3` >= 1.11, `libngtcp2` >= 1.15 (with `libngtcp2_crypto_ossl`), and optionally `liburing`
- Header and test dependencies fetched automatically by CMake when not preinstalled: `tomlplusplus`, `cpp-httplib`, `Catch2` (tests), and `mimalloc` (default Release allocator)

On Ubuntu 26.04:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  clang-22 lld-22 llvm-22 cmake ninja-build pkg-config python3 \
  libssl-dev libpcre2-dev libzstd-dev libnghttp2-dev libnghttp3-dev \
  libngtcp2-dev libngtcp2-crypto-ossl-dev liburing-dev
```

### Configure, build, and test

Configure and build using CMake presets (`RelWithDebInfo`, `Debug`, `Release`, `Sanitizers`, `TSan`, `Fuzz`, `Tracy`):

```bash
cmake --preset RelWithDebInfo
cmake --build --preset RelWithDebInfo
ctest --test-dir build/dev --output-on-failure
```

The binary is built at `build/dev/bin/nxdrop`.

Release builds enable LTO (`NXDROP_ENABLE_LTO=ON`), Clang forward-edge CFI (`NXDROP_ENABLE_CFI=ON`), binary plus C++ standard library hardening (`NXDROP_ENABLE_HARDENING=ON`), and `mimalloc` (`NXDROP_GLOBAL_ALLOCATOR=mimalloc`) by default. Pass `-DNXDROP_GLOBAL_ALLOCATOR=system` to use the system allocator instead.

For local `clang-format`, `clang-tidy`, and repo hygiene pre-commit hooks, see [.githooks/README.md](.githooks/README.md).

## Quick Start

1. Generate a default configuration (or copy [packaging/docker/config.toml.example](packaging/docker/config.toml.example) / [packaging/openwrt/files/config.toml.example](packaging/openwrt/files/config.toml.example)):

   ```bash
   ./build/dev/bin/nxdrop --config config.toml --init-config --validate-config
   ```

2. (Optional) Pre-seed an Argon2id password hash instead of using the first-run Web UI setup screen:

   ```bash
   ./build/dev/bin/nxdrop --hash-password
   ```

   Set both `admin.auth_username` and `admin.auth_password_hash` in `config.toml` before starting the daemon. Alternatively, pass `NXDROP_ADMIN_USER` and `NXDROP_ADMIN_PASSWORD` (or `NXDROP_ADMIN_PASSWORD_FILE`) on first start so `nxdrop` hashes and writes them automatically.

3. Start the daemon:

   ```bash
   ./build/dev/bin/nxdrop --config config.toml
   ```

4. Open the embedded Web UI at `http://<host>:8080` to create your admin account (when starting with a generated config) and manage settings, filter lists, rewrites, and clients.

## CLI Reference

```text
nxdrop [--config <path>] [--init-config] [--validate-config] [--check-backend] [--hash-password [password]] [--version] [--help]
```

- `-c`, `--config <path>`: Run the daemon with the given TOML configuration file.
- `--init-config`: Create a default TOML configuration at `--config <path>` if it does not exist yet.
- `--validate-config`: Parse and validate `--config <path>`, then exit.
- `--check-backend`: Probe and print the selected I/O backend (`io_uring` or `epoll`).
- `--hash-password [password]`: Generate an Argon2id PHC hash (reads from stdin if no argument is given).
- `-V`, `--version`: Print the `nxdrop` version and exit.

### Signals

- `SIGHUP`: Reload filter lists and hot-reloadable configuration.
- `SIGINT` / `SIGTERM`: Flush query logs/stats and shut down cleanly.

## Documentation

- Example configuration: [packaging/openwrt/files/config.toml.example](packaging/openwrt/files/config.toml.example)
- Design & internals: [ARCHITECTURE.md](ARCHITECTURE.md)
- Performance benchmarks: [BENCHMARKS.md](BENCHMARKS.md)
- Security policy: [SECURITY.md](SECURITY.md)
