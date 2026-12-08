# Contributing to RigPort

Thank you for your interest in contributing to RigPort. This guide covers local setup, code quality gates, security invariants, and pull request conventions.

## Prerequisites

- **Rust `1.89.0+`** (Edition 2024) with `rustfmt` and `clippy`
- **Git**

## Local Development

```sh
git clone https://github.com/<owner>/rigport-mcp.git
cd rigport-mcp

# Run the full test suite (unit + end-to-end)
cargo test --all-targets

# Start RigPort locally (Admin UI at http://127.0.0.1:8080, MCP Hub at http://127.0.0.1:3000)
cargo run
```

## Quality Gates

Every pull request must pass all three checks cleanly:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

## Security & Code Invariants

RigPort is a zero-trust local gateway. All contributions must preserve these non-negotiable rules:

1. **No `unsafe` code:** The crate enforces `#![deny(unsafe_code)]` globally. Only platform-specific OS permission and process-group modules (`permissions.rs`, `process_group.rs`) may carry narrow `#[allow(unsafe_code)]` annotations with a `// SAFETY:` justification.
2. **No panics in production paths:** Never use `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` outside `#[cfg(test)]`. Return typed errors (`anyhow::Result` or domain error enums).
3. **Immutable denylist & sandboxing:** Filesystem spokes must route through `cap-std` directory handles and enforce the immutable cross-OS denylist without user-configurable bypasses.
4. **No shell interpolation:** Command execution spokes (`dev_exec`) must invoke binaries directly via `tokio::process::Command::new` without `sh -c` or `cmd /C`.
5. **Loopback-only Admin API:** Admin control plane routes on `127.0.0.1:8080` must preserve loopback socket verification, `Host` pinning, `Origin` validation, and `X-RigPort-CSRF` checks.
6. **Zero external frontend runtime:** Embedded WebUI assets (`ui/`) are served via `rust-embed` and must work offline without Node.js or external CDN dependencies.

## Adding a New Spoke

1. Implement the spoke under `src/spokes/<name>.rs` and register it in `src/spokes/mod.rs`.
2. Annotate every tool with accurate MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
3. Ensure tool schemas pass `sanitize_schema_for_gemini` (no `additionalProperties`, `const`, `$ref`, or integer bounds above `i32::MAX`).
4. Add unit tests covering both allowed operations and policy/sandbox denials.
5. Update the **Built-in Spokes & Tool Safety Annotations** table in `README.md`.

## Commit Message Convention

RigPort follows [Conventional Commits v1.0.0](https://www.conventionalcommits.org/):

```text
<type>(<scope>): <concise summary>
```

Common types: `feat`, `fix`, `sec`, `docs`, `refactor`, `test`, `chore`, `ci`.
Common scopes: `hub`, `oauth`, `admin`, `spoke-fs`, `spoke-dev`, `spoke-sys`, `bridge`, `ingress`, `ui`, `security`.

## Security Disclosures

Do **not** open a public GitHub issue for security vulnerabilities. Follow the private reporting process in [SECURITY.md](SECURITY.md).
