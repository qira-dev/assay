# assay

Deterministic specification, code, runtime, and artifact verification engine written in pure Rust.

> **Status:** Early foundation (`M0` workspace skeleton & CI matrix). Core verification crates are implemented sequentially across milestones.

## Design Guarantees

- **Pure Rust, memory-safe workspace:** `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` across every crate.
- **Air-gapped core:** Zero outbound HTTP/TLS dependencies in the core engine.
- **Deterministic & reproducible:** Normalized hashing, explicit error codes (`AS-E001`–`AS-E044`), and tamper-evident lock checks.
- **Cross-platform:** Linux (`x86_64`), Windows (`x86_64`), and macOS (`arm64` & `x86_64`) CI from day one.

## Workspace Crates

| Crate | Purpose |
|---|---|
| `assay-core` | Pure data model, canonical hashing, secret redaction, verdict engine |
| `assay-spec` | Hybrid spec parser, EARS linter, unit parity, glossary checks |
| `assay-lock` | Tamper-evident lock compiler, tombstones, waivers, diff classifier |
| `assay-trace` | Traceability graph across specs, code, tests, and docs |
| `assay-evidence` | Runtime & artifact evidence verification |
| `assay-gate` | Exit-code gating and policy enforcement |
| `assay-report` | Text, JSON, SARIF, and HTML reporting |
| `assay-mcp` | Read-only MCP server integration |
| `assay-cli` | Command-line interface (`assay`) |

## Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo run -p assay-cli -- --version
```

## Documentation

- [Error Codes (`AS-E001`–`AS-E044`)](docs/error-codes.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
