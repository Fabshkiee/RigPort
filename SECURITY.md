# Security Policy & Architecture

RigPort (`rigport`) is designed around defense-in-depth for exposing local workstation capabilities to remote AI clients.

## Security Controls

### 1. Immutable Cross-OS Denylist (`src/platform/denylist.rs`)
- Enforced unconditionally in code; cannot be disabled via UI, CLI flags, or SQLite edits.
- Normalizes paths with Unicode NFC (defeating macOS NFD decomposition), strips `\\?\` prefixes, rejects UNC network shares, and folds case on Windows/macOS.
- Blocks OS system roots (`/etc`, `/System`, `~/Library`, `C:\Windows`, bare `$HOME` / drive roots, and RigPort's own data directory) as well as universal secret files (`.ssh`, `.aws`, `.gnupg`, `.env*` except `.env.example`/`.env.template`, `id_rsa*`, `id_ed25519*`, `*.pem`, `*.key`, `.git/hooks`, `.git/config`, browser credential stores, and Windows reserved device names).

### 2. Double-Layer `cap-std` Sandbox (`src/security/sandbox.rs`)
- Every approved folder is opened as a `cap_std::fs::Dir` handle.
- Sanitizes trailing slashes (`RUSTSEC-2026-0482` mitigation), rejects `..`, null bytes, and drive-prefixed paths, and verifies symlink targets do not escape the root.
- `fs_read` is capped at 1 MiB; `fs_write` uses atomic temp-file rename inside the same `Dir` handle and requires both root `!read_only` and profile `allow_write`.

### 3. OAuth 2.1, CIMD SSRF Guard & Multi-Factor Consent (`src/hub/`, `src/security/ssrf_guard.rs`)
- `/mcp` rejects unauthenticated, expired, revoked, or Kill-Switched requests with `401 Unauthorized` and RFC 9728 `WWW-Authenticate` metadata.
- **CIMD SSRF Guard:** Resolves DNS and blocks loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, link-local metadata (`169.254.0.0/16`), CGNAT, and IPv4-mapped private addresses; pins resolved `SocketAddr`s, caps body size at 64 KiB, enforces a 5s timeout, and disables redirects.
- **PKCE `S256` & Token Rotation:** Requires `S256` on all authorization code flows, stores only SHA-256 token hashes in SQLite, and revokes the entire `family_id` on refresh token replay.
- **RFC 9207 `iss`:** Appends `iss` on all authorization redirects.

### 4. Private Loopback Admin Plane (`src/security/loopback_guard.rs`)
- Bound strictly to `127.0.0.1:8080` and never exposed to ingress tunnels.
- Verifies loopback peer IP, pins `Host` header against DNS rebinding, validates `Origin` and `Sec-Fetch-Site`, and requires a per-boot CSPRNG `X-RigPort-CSRF` header on `/api/*`.

### 5. Scoped Command Execution & Process Isolation (`src/spokes/dev_spoke.rs`, `src/platform/process_group.rs`)
- `dev_exec` runs shell-free against an explicit binary allowlist, clears environment variables, blocks inline eval/escape flags unless explicitly enabled on the profile, and terminates the entire process group / Win32 Job Object on timeout.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue.
