<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/rigport-logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/rigport-logo-light.svg" />
  <img alt="RigPort" src="assets/rigport-logo-dark.svg" width="460" />
</picture>

<p><strong>Self-hosted Rust Hub-and-Spoke MCP Gateway with OAuth 2.1, Biometric Passkeys, and Sandboxed OS Spokes for Google Gemini, Claude, and ChatGPT.</strong></p>

<p>
  <img src="https://img.shields.io/badge/Rust-1.89%2B%20Edition%202024-DEA584?style=flat-square&labelColor=0F172A&logo=rust&logoColor=white" alt="Rust 1.89+ Edition 2024" />
  <img src="https://img.shields.io/badge/MCP-2026--07--28-6366F1?style=flat-square&labelColor=0F172A" alt="MCP 2026-07-28" />
  <img src="https://img.shields.io/badge/Auth-OAuth%202.1%20%2B%20Passkeys-10B981?style=flat-square&labelColor=0F172A" alt="OAuth 2.1 + Passkeys" />
  <img src="https://img.shields.io/badge/Safety-deny(unsafe__code)-0EA5E9?style=flat-square&labelColor=0F172A" alt="deny(unsafe_code)" />
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows-8B5CF6?style=flat-square&labelColor=0F172A" alt="Linux, macOS, Windows" />
  <img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-64748B?style=flat-square&labelColor=0F172A" alt="MIT OR Apache-2.0" />
</p>

<p>
  <a href="#why-rigport">Why RigPort</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#pluggable-ingress-modes">Ingress Modes</a> ·
  <a href="#built-in-spokes--tool-safety-annotations">Spokes &amp; Tools</a> ·
  <a href="#cli-flags--environment-variables">CLI &amp; Env</a> ·
  <a href="#security-architecture">Security</a> ·
  <a href="#contributing">Contributing</a>
</p>

</div>

---

## Why RigPort?

- **Zero-Trust OAuth 2.1 + Multi-Factor Consent:** Full OAuth 2.1 + PKCE (`S256`), RFC 9728 / RFC 8414 discovery, RFC 9207 `iss` redirects, SSRF-guarded Client ID Metadata Documents (CIMD), persistent Dynamic Client Registration (DCR), and rotating refresh token families—gated behind **WebAuthn/FIDO2 Passkeys** (Touch ID / Windows Hello), **RFC 6238 TOTP**, or **Local Push Approval** (4-digit match code).
- **Double-Layer `cap-std` Sandboxing + Immutable Cross-OS Denylist:** Every approved folder is opened as an OS-enforced `cap-std` directory handle with trailing-slash (`RUSTSEC-2026-0482`) and symlink-escape guards, backed by a non-overridable denylist blocking OS hierarchies (`/etc`, `/System`, `~/Library`, `C:\Windows`, bare `$HOME`) and secrets (`.ssh`, `.aws`, `.env*`, `*.pem`, `*.key`, browser credential stores).
- **Pluggable HTTPS Ingress (Zero Paid Domain Required):** Built-in supervisors for **Tailscale Funnel** (`.ts.net`), **Cloudflare Quick Tunnels** (`.trycloudflare.com`), **Custom HTTPS Domains**, and **Localhost Only**.
- **Private Loopback Admin Control Plane (`127.0.0.1:8080`):** Embedded offline-capable dark/light WebUI (`rust-embed`, zero Node.js runtime) protected by loopback socket verification, `Host` pinning, `Origin` checks, and per-boot `X-RigPort-CSRF` tokens—featuring a **Global Kill Switch** and real-time **SSE Audit Log**.
- **Built-in & External MCP Bridge:** Ships with sandboxed filesystem (`fs_*`), shell-free dev command runner (`dev_exec`), and system/clipboard (`sys_*`) spokes, plus a lazy `rmcp` bridge for arbitrary external stdio and Streamable HTTP MCP servers (including a one-click `uvx blender-mcp` **Blender 3D** preset that consumes 0 MB RAM when off).

---

## Architecture

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg" />
  <img alt="RigPort Hub-and-Spoke Architecture" src="assets/architecture-dark.svg" width="840" />
</picture>

</div>

---

## Quick Start

### Option 1: Prebuilt Release Binaries

Download the latest release archive for your platform (`x86_64` or `aarch64` for Linux glibc/musl, macOS, or Windows) from **GitHub Releases**:

```sh
# Example (macOS Apple Silicon):
tar -xzf rigport-v0.1.0-aarch64-apple-darwin.tar.gz
./rigport
```

### Option 2: Build from Source

Requires Rust `1.89.0+` (Edition 2024):

```sh
git clone https://github.com/<owner>/rigport-mcp.git
cd rigport-mcp
cargo build --release
./target/release/rigport
```

Once running:
1. Open the private **Admin Control Plane** at `http://127.0.0.1:8080`.
2. Choose an **Ingress Mode**, enroll a **Passkey** or **TOTP** (or use **Local Push**), and approve at least one **Allowed Folder**.
3. Copy your `/mcp` URL from the top bar and paste it into **Google Gemini**, **Claude**, **ChatGPT**, or your local CLI tool (`Gemini CLI`, `Claude Code`, `Codex CLI`, `Cursor`).

---

## Pluggable Ingress Modes

| Mode (`--ingress`) | Cost / Requirements | Public URL Stability | Supported Consent Factors |
| :--- | :--- | :--- | :--- |
| `tailscale_funnel` *(Recommended)* | Free Tailscale account, \$0 domain | Permanent (`https://<host>.<tailnet>.ts.net`) | Passkey, TOTP, Local Push |
| `cloudflared_quick` | \$0, zero account (`cloudflared` CLI) | Ephemeral (`https://*.trycloudflare.com`) | TOTP, Local Push, Ephemeral Passkey |
| `custom_domain` | Own HTTPS proxy or named Cloudflare Tunnel | Permanent (`--public-url https://...`) | Passkey, TOTP, Local Push |
| `localhost_only` | Offline, \$0 | Permanent (`http://127.0.0.1:3000`) | Passkey (`localhost`), TOTP, Local Push |

---

## Built-in Spokes & Tool Safety Annotations

Every tool advertises accurate MCP `ToolAnnotations` and Gemini-compatible JSON schemas:

| Tool | Title | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `fs_list_roots` | List Allowed Folders | `true` | `false` | `true` | `false` |
| `fs_list` | List Directory Contents | `true` | `false` | `true` | `false` |
| `fs_read` | Read File | `true` | `false` | `true` | `false` |
| `fs_search` | Search Files & Code | `true` | `false` | `true` | `false` |
| `fs_diff` | Preview Unified Diff | `true` | `false` | `true` | `false` |
| `fs_write` | Write or Create File | `false` | `true` | `true` | `false` |
| `fs_patch` | Patch File | `false` | `true` | `false` | `false` |
| `dev_exec` | Run Scoped Dev Command | `false` | `true` | `false` | `true` |
| `sys_info` | Read PC System Stats | `true` | `false` | `true` | `false` |
| `sys_clipboard_read` | Read Clipboard | `true` | `false` | `true` | `false` |
| `sys_clipboard_write` | Write Clipboard | `false` | `false` | `true` | `false` |
| `sys_open_url` | Open URL in Browser | `false` | `false` | `false` | `true` |

---

## CLI Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--hub-port` | `RIGPORT_HUB_PORT` | `3000` | Public MCP Hub listener port (exposed via ingress) |
| `--admin-port` | `RIGPORT_ADMIN_PORT` | `8080` | Private loopback-only Admin Control Plane port |
| `--data-dir` | `RIGPORT_DATA_DIR` | OS app data dir | Directory for SQLite WAL database (`0700`/`0600`) |
| `--ingress` | `RIGPORT_INGRESS` | Persisted / `localhost_only` | Active ingress mode override |
| `--public-url` | `RIGPORT_PUBLIC_URL` | — | Public HTTPS base URL for `custom_domain` mode |

---

## Security Architecture

RigPort enforces 5 independent security layers (see [SECURITY.md](SECURITY.md) for the full threat model):

1. **Immutable Cross-OS Denylist:** Unicode NFC normalization, UNC blocking, and hard-coded OS & secret path blocks.
2. **Double-Layer `cap-std` Sandbox:** Capability-based directory handles, trailing-slash sanitization (`RUSTSEC-2026-0482`), 1 MiB read cap, and atomic temp-rename writes.
3. **OAuth 2.1 + CIMD SSRF Guard:** Public-IP DNS pinning for CIMD fetches, PKCE `S256`, SHA-256 hashed tokens, and immediate family revocation on refresh token replay.
4. **Loopback-Only Admin Plane:** Peer IP loopback check, `Host` header pinning, `Origin` / `Sec-Fetch-Site` validation, and per-boot `X-RigPort-CSRF` token.
5. **Shell-Free Command Runner & Process Isolation:** Explicit binary allowlist, flag blocklist, stripped environment, and Unix process-group / Win32 Job Object tree termination on timeout.

---

## Development & Testing

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

---

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, security invariants, quality gates, and commit conventions.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
