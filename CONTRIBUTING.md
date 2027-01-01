# Contributing to `assay`

Thank you for your interest in contributing.

## Development Rules

1. Keep `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` intact in every crate, and maintain Rust MSRV `1.90+`.
2. Do not introduce outbound HTTP/TLS crates into the core workspace or `std::process::Command` outside `crates/assay-gate/src/`.
3. Run all verification gates locally before opening a pull request:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets --locked -- -D warnings`
   - `cargo test --workspace --locked`
   - `cargo run -p assay-cli --locked -- self-test`
   - `cargo deny check`
4. Contributions are dual-licensed under `MIT OR Apache-2.0`.
