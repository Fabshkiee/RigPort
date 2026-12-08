## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue

<!-- Closes #123 -->

## Type of Change

- [ ] Bug fix (`fix`)
- [ ] New feature (`feat`)
- [ ] Security hardening (`sec`)
- [ ] Documentation (`docs`)
- [ ] Refactor / Chore / CI (`refactor`, `chore`, `ci`)

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` passes
- [ ] `cargo test --all-targets` passes
- [ ] No `.unwrap()` / `.expect()` added outside `#[cfg(test)]`
- [ ] `#![deny(unsafe_code)]` preserved
- [ ] Documentation (`README.md`, `SECURITY.md`, or `CONTRIBUTING.md`) updated if applicable
