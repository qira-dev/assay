# assay

Deterministic specification, code, runtime, and artifact verification engine written in pure Rust.

`assay` verifies that your specifications, source code (`tree-sitter` AST), test evidence, executable gates, and release artifacts stay locked and tamper-evident—completely offline with zero outbound network crates and strict three-valued verdicts (`PASS` / `FAIL` / `INCONCLUSIVE`).

## Key Guarantees

- **Pure Rust, memory-safe workspace:** `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` across all 9 crates.
- **Air-gapped core:** Zero outbound HTTP/TLS dependencies (`cargo tree` + `std::net` enforced in CI) and `std::process::Command` strictly isolated inside `assay-gate`.
- **Three-valued verdicts:** `PASS` (`0`), `FAIL` (`1`), `INCONCLUSIVE` (`2`), `SPEC_ERROR` (`3`), `USAGE_OR_WAIVER` (`4`), `INTERNAL` (`5`). `INCONCLUSIVE` never silently coerces to `PASS`.
- **Tamper-evident lockfile:** Canonical LF `spec.lock.json` with domain-separated Merkle root, append-only tombstones, and expiring UTC waivers.
- **Built-in read-only MCP server:** `assay mcp` serves stdio JSON-RPC 2.0 with `FORBID` & `WONT_HAVE` rules first, token-budget pagination, and zero holdout visibility.

## Installation

### POSIX Shell Installer (Linux & macOS, verifies `SHA256SUMS`, zero `sudo`)

```sh
curl -fsSL https://github.com/qira-dev/assay/releases/download/v1.0.0/install.sh | sh
```

### Multi-Arch OCI Container (`linux/amd64` & `linux/arm64`)

```sh
docker run --rm --read-only -v "$PWD:/workspace:ro" ghcr.io/qira-dev/assay:v1.0.0 check --strict
```

### Prebuilt Packages & Archives

Download `.tar.gz`, `.zip`, `.deb`, `.rpm`, `PKGBUILD`, `SHA256SUMS`, and `sbom.cdx.json` from [GitHub Releases](https://github.com/qira-dev/assay/releases/tag/v1.0.0).

### From Source (MSRV Rust `1.88`)

```sh
cargo install --path crates/assay-cli --locked
```

## Quickstart

```sh
# 1. Scaffold assay.toml and starter spec safely (never overwrites without --force)
assay init

# 2. Compile canonical spec.lock.json atomically
assay lock

# 3. Run full deterministic verification (text, json, sarif, markdown, html)
assay check --strict
assay check --strict --format sarif --output assay.sarif
assay check --strict --format html --output assay-report.html

# 4. Run DO-330 built-in self-qualification
assay self-test
```

## CLI Subcommands (15)

`init`, `lock`, `check`, `trace`, `diff`, `gate`, `merge-evidence`, `export-bundle`, `verify-bundle`, `import`, `waiver`, `audit-artifact`, `mcp`, `self-test`, `doctor`.

## MCP Server Setup (`assay mcp`)

Configure your MCP client with stdio transport:

```json
{
  "mcpServers": {
    "assay": {
      "command": "assay",
      "args": ["mcp", "--token-budget", "2000"]
    }
  }
}
```

Exposes 6 read-only tools: `assay_get_contract`, `assay_check`, `assay_trace`, `assay_diff`, `assay_explain_code`, `assay_status`.

## Empirical Measurements (`v1.0.0`, Linux `x86_64`)

- **Stripped release binary (`lto = true`, `codegen-units = 1`, `strip = true`, `opt-level = "s"`):** `8.70 MiB` (`<= 15 MiB` budget, including 6 embedded `tree-sitter` grammars).
- **Peak RSS (`/usr/bin/time -v`):** `5.45 MiB` (`<= 128 MiB` budget).
- **Verification wall clock (`assay check --strict`):** `0.16s`.
- **Workspace verification:** `71/71` tests passing across Linux `x86_64`, Windows `x86_64`, and macOS `x86_64`/`arm64`, `0` false greens on `DO-330` seeded defects.

## Honest Formal Ceiling

Deterministic verification proves structural, hash, AST, value, runtime-log, artifact, and tombstone invariants. It **cannot** prove semantic correctness of arbitrary natural-language prose or distributed concurrency theorems without external formal proof artifacts (`SMT/Z3`, `Lean 4`, `Coq`, or `TLA+`). Whenever deterministic proof is unavailable, `assay` emits `INCONCLUSIVE`. `DO-330` self-qualification is not certified aviation qualification.

## Documentation

- [Error Codes (`AS-E001`–`AS-E044`)](docs/error-codes.md)
- [Templates (AI Skill, Pre-Commit Hook, GitHub Action)](templates/)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
