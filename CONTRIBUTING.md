# Contributing

The [GitHub repository](https://github.com/take-back-control/jmap-mcp) is the
project home for issues, pull requests, releases, and GHCR images.

## Development

Rust 1.93 is pinned by `rust-toolchain.toml`.

```sh
git clone https://github.com/take-back-control/jmap-mcp.git
cd jmap-mcp
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo deny check
```

Before submitting a change:

1. Add regression tests for behaviour changes and bug fixes.
2. Keep environment-specific values in configuration, never source code.
3. Never commit access tokens, mailbox content, real customer addresses, or
   captured OAuth/browser state.
4. Run the complete command set above.
5. Use a conventional commit such as `fix(auth): reject an invalid audience`.

Use synthetic addresses on reserved domains (RFC 2606) in tests. Existing
tests use reserved `.test` names and must never contact external services.

## Pull requests

Describe the security boundary affected, user-visible behaviour, tests added,
and any deployment/configuration change. Keep changes narrowly scoped and do
not weaken validation to make a test pass.

Report security problems privately as described in [SECURITY.md](SECURITY.md).
