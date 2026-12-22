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
- Keep `admin.listen` bound to loopback (`127.0.0.1:8080`) unless you configure HTTPS (`admin.tls_cert` and `admin.tls_key`) and authentication (`admin.auth_token` or `admin.auth_username` with an Argon2id `admin.auth_password_hash`).
- When started with a writable config file on a non-loopback `admin.listen` address and no credentials configured, `nxdrop` enters locked initial setup mode (`setup_required: true`): all protected API endpoints and `/metrics` return `HTTP 403` until an admin account is created via `POST /api/auth/setup` or the first-run Web UI. On untrusted networks, pre-seed credentials before first boot using `NXDROP_ADMIN_USER` and `NXDROP_ADMIN_PASSWORD_FILE` (or `NXDROP_ADMIN_PASSWORD`) so setup mode is never exposed.
