# Security policy

## Supported versions

Security fixes apply to the latest release on the `main` branch.

| Version | Supported |
| --- | --- |
| Latest `v0.x` release | Yes |
| Older releases | No |

## Reporting a vulnerability

Do not open a public GitHub issue for a security vulnerability.

Report vulnerabilities privately through GitHub Security Advisories on this repository (**Security** -> **Advisories** -> **Report a vulnerability**).

Include the following details in your report:

- Affected component (DNS wire parser, encrypted transport listener or upstream client, rule engine, filter list fetcher, or Admin Web UI).
- `nxdrop` version or commit SHA and operating system.
- Minimal reproduction steps, configuration snippet, or crashing input (for example, a LibFuzzer reproducer).
- Expected impact.

You can expect an initial acknowledgment within 7 days. Once a fix is ready, we will coordinate disclosure and credit you in the release notes unless you prefer to remain anonymous.

## Security model notes

- Release binaries ship with ThinLTO (Clang) or parallel LTO (GCC), forward-edge CFI (`cfi-vcall,cfi-icall,cfi-mfcall` on Clang), PIE, `-fstack-protector-strong`, stack-clash protection, hardware CET (`IBT`/`SHSTK`) or ARM PAC+BTI, `-D_FORTIFY_SOURCE=3`, `_GLIBCXX_ASSERTIONS`, full RELRO, and non-executable stacks.
- Every GitHub Release includes `SHA256SUMS.txt` and Sigstore SLSA build provenance attestations verifiable with `gh attestation verify`.
- Non-loopback `admin.listen` binds require authentication (`admin.auth_token` or `admin.auth_username` with an Argon2id `admin.auth_password_hash`), except during initial first-run enrollment on a writable config (`setup_required: true`) where all protected API endpoints and `/metrics` return `HTTP 403` until an admin account is created via `POST /api/auth/setup` or the Web UI.
- Plain HTTP on `0.0.0.0:8080` is intended for local hosts and trusted private LANs (for example, Docker with `-p 127.0.0.1:8080:8080` or a private Proxmox LXC). Whenever the admin UI is reachable over an untrusted network, enable HTTPS (`admin.tls_cert` and `admin.tls_key`) or terminate TLS at a reverse proxy, and pre-seed credentials before first boot using `NXDROP_ADMIN_USER` and `NXDROP_ADMIN_PASSWORD_FILE` (or `NXDROP_ADMIN_PASSWORD`) so setup mode is never exposed.
- After binding sockets while still strictly single-threaded, the daemon applies an in-process sandbox (`PR_SET_DUMPABLE=0`, full capability drop, `PR_SET_NO_NEW_PRIVS`, Landlock LSM with no execute rights and graceful fallback on older kernels, and a seccomp-BPF denylist returning `EPERM` for process-exec/privilege/kernel-control syscalls), and `--supervise` clears dumpability on the supervisor as well. Set `NXDROP_REQUIRE_SANDBOX=1` to fail closed if enforcement is unavailable, `NXDROP_ALLOW_CORE_DUMPS=1` to keep core dumps enabled, or `NXDROP_DISABLE_SANDBOX=1` to disable the sandbox for debugging.
- Container images do not set file capabilities (`setcap`) on `/usr/local/bin/nxdrop`, because file capabilities clear ambient capabilities on `execve` and conflict with `no-new-privileges:true`. Default root-started containers drop to the `nxdrop` user via `setpriv` with ambient `CAP_NET_BIND_SERVICE` and `--no-new-privs`; when running Docker directly with `--user` to bind port 53, also pass `--sysctl net.ipv4.ip_unprivileged_port_start=53` (or `0`) or configure unprivileged listen ports (`> 1024`).
- Supervised in-place updates isolate `NXDROP_UPDATE_BIN_DIR` (`/var/lib/nxdrop/bin`) from the worker sandbox only when every recursive Landlock read-write grant excludes that binary directory (notably `admin.stats_path` parent, `query_log.path` parent, `rules.lists_dir`, and a writable `config.toml` parent; setting a sibling `NXDROP_DATA_DIR=/var/lib/nxdrop/data` alone is insufficient if `stats_path` or `query_log.path` still resides directly under `/var/lib/nxdrop`). Overlapping configurations log a warning by default and fail closed when `NXDROP_REQUIRE_SANDBOX=1` is set. Preflight execution drops all capabilities before running the candidate binary; full persistence resistance against post-compromise RCE across updates requires cryptographic release signature verification in the supervisor (planned follow-up).
