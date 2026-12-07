# RigPort (`rigport`)

Self-hosted Rust Hub-and-Spoke MCP Gateway with OAuth 2.1, Biometric Passkeys, and Sandboxed OS Spokes for **Google Gemini**, **Anthropic Claude**, **OpenAI ChatGPT**, and local CLI coding agents.

## Architecture

```text
  Cloud AI Chatbots (Gemini / Claude / ChatGPT) & Local CLIs
                             │
                             ▼  HTTPS (Tailscale Funnel / Cloudflared / Custom Domain)
              ┌──────────────────────────────┐
              │   Public MCP Hub (:3000)     │
              │  • Streamable HTTP (/mcp)    │
              │  • OAuth 2.1 + PKCE (S256)   │
              │  • CIMD (2026-07-28) + DCR   │
              │  • Passkey / TOTP / Push     │
              └──────────────┬───────────────┘
                             │  Permission Profile + Audit
              ┌──────────────▼───────────────┐        ┌─────────────────────────────┐
              │       Spoke Manager          │◄───────│  Private Admin UI (:8080)   │
              └──┬─────────┬──────────┬──────┘        │  • Loopback + Host + CSRF   │
                 │         │          │               │  • Folder Picker & Kill SW  │
                 ▼         ▼          ▼               └─────────────────────────────┘
           fs_* (cap-std) dev_exec  sys_* & External MCPs (Blender, stdio, HTTP)
```

## Quick Start

```sh
cargo build --release
./target/release/rigport
```

- **Local Admin Control Plane:** `http://127.0.0.1:8080` (loopback-only, Host-pinned, CSRF-protected)
- **Public MCP Endpoint:** `http://127.0.0.1:3000/mcp` (or your active HTTPS ingress URL)

### Pluggable Ingress Modes

Select your ingress mode via `--ingress <mode>` (`RIGPORT_INGRESS`) or the Admin UI **Ingress & Auth** tab:

1. `tailscale_funnel` *(Recommended for cloud chatbots)* — Permanent `https://<machine>.<tailnet>.ts.net` URL with persistent WebAuthn `rpId`.
2. `cloudflared_quick` — Zero-account ephemeral `https://*.trycloudflare.com` tunnel via `cloudflared`.
3. `custom_domain` — Your own HTTPS reverse proxy or named Cloudflare tunnel (`--public-url https://mcp.example.com`).
4. `localhost_only` — Offline `http://127.0.0.1:3000/mcp` for local desktop/CLI tools.

## Connecting AI Clients

### Google Gemini, Anthropic Claude & OpenAI ChatGPT

1. Switch Ingress to `tailscale_funnel`, `cloudflared_quick`, or `custom_domain` in `http://127.0.0.1:8080`.
2. Enroll a **Passkey**, **TOTP Authenticator**, or use **Local Push Approval** (4-digit match code).
3. Add an Allowed Folder in **Allowed Folders** (system and secret paths are locked by the immutable denylist).
4. Copy the `/mcp` URL from the top bar and paste it into your Gemini, Claude, or ChatGPT connector settings.
5. Approve the OAuth 2.1 consent prompt and choose a Permission Profile (`Read-Only Vault`, `Coding Workspace`, or `Full PC + 3D Studio`).

### Local CLI Agents (Gemini CLI, Claude Code, Codex CLI, Cursor)

Use `http://127.0.0.1:3000/mcp` in `localhost_only` mode. RigPort supports RFC 8252 §7.3 port-agnostic loopback redirects (`http://127.0.0.1:<port>/callback`).

## Built-in Spokes & Tool Safety Annotations

| Tool | Title | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `fs_list_roots` | List Allowed Folders | `true` | `false` | `true` | `false` |
| `fs_list` | List Directory Contents | `true` | `false` | `true` | `false` |
| `fs_read` | Read File | `true` | `false` | `true` | `false` |
| `fs_search` | Search Files & Code | `true` | `false` | `true` | `false` |
| `fs_diff` | Preview Unified Diff | `true` | `false` | `true` | `false` |
| `fs_write` | Write or Create File | `false` | `true` | `true` | `false` |
| `dev_exec` | Run Scoped Dev Command | `false` | `true` | `false` | `true` |
| `sys_info` | Read PC System Stats | `true` | `false` | `true` | `false` |
| `sys_clipboard_read` | Read Clipboard | `true` | `false` | `true` | `false` |
| `sys_clipboard_write` | Write Clipboard | `false` | `false` | `true` | `false` |
| `sys_open_url` | Open URL in Browser | `false` | `false` | `false` | `true` |

## Building & Testing from Source

Requires Rust `1.89.0+` (Edition 2024):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
