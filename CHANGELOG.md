# Changelog

All notable changes to `assay` are documented in this file.

## [1.8.0] - 2027-01-01

### Added
- **100% Pure-Rust Agent Hooks (`assay hook pretooluse`, `assay hook stop`)**: Replaced Python hook scripts with native zero-dependency Rust subcommands featuring canonical/symlink-defeating path protection, `NotebookEdit`/`MultiEdit` coverage, quote-aware Bash bypass blocking (`--allow-relax`, `git commit -n`/`--no-verify`, `dd of=`, shell redirections), and an in-process fail-closed Stop gate.
- **Pure-Rust 6-Suite Benchmark Harness (`crates/assay-cli/examples/run_benchmarks.rs`)**: Retired `benchmarks/run_benchmarks.py` and verified `benchmarks/results-v1.8.0.json` (`6/6 PASS`, `0% Python` in repository).
- **MSRV Enforcement & Supply-Chain Hardening**: Enforced `rust-version = "1.90"` and `--locked` across CI, full `LICENSE-APACHE` text, fail-closed `templates/pre-commit.sh`, TLS 1.2+ enforcement in `packaging/install.sh`, sanitized `release.yml` tags, CycloneDX 1.5 SPDX `expression` support, and real `PKGBUILD` SHA-256 injection on tagged releases.

### Fixed
- **Core Foundation (`assay-core`)**: Canonical `AS-E0xx` JSON error-code serialization with legacy PascalCase deserialize compatibility, strict `deny_unknown_fields` + upper-bound validation in `assay.toml`, symlink-safe `RepoPathGuard` with `.env*` deny, and expanded secret redaction (JSON, env, URL, JWT, PEM).
- **Spec & Lock (`assay-spec`, `assay-lock`)**: CommonMark fence-length matching, unclosed fence `AS-E004` Blocker, Unicode/Bengali `slugify`, unknown enum rejection, `Blocker` preservation behind `MAX_ERRORS`, OS-level `File::try_lock`/`unlock`, `config_hash` + `lifecycle` + `gate_ids` relaxation diffs, and waiver scope/unwaivable-code hardening.
- **Trace, Evidence & Gate (`assay-trace`, `assay-evidence`, `assay-gate`)**: Eliminated Rust `///` doc-comment double-counting, scoped minified-bundle skip to JS/TS, required bound declaration + assertion on `verify` markers (`AS-E031`), composite `TraceCache` key with `sync_all`, JUnit worst-status precedence (`Error > Failed > Skipped > Passed`), offline bundle unlisted/duplicate/128 MiB cap checks, and hardened `runner.rs` drain threads + trampoline/inline-eval blocklist.
- **Report, MCP & CLI Seams (`assay-report`, `assay-mcp`, `assay-cli`)**: Pure-Rust `today_utc_date()` (removed hardcoded date), RFC 3986 percent-encoded SARIF URIs + `source_lines` UTF-16 columns, 4 MiB bounded MCP stdio reader, strict read-only MCP (zero `.assay` writes), `assay lock --allow-relax --reason` + waiver preservation, and full `assay check` relaxation/waiver/config/`ProofSplit` wiring.

## [1.6.0] - 2027-01-01

### Added
- **Council-verified Agent Plugin Bundle**: Shipped `.claude-plugin/plugin.json`, `.mcp.json`, concise 39-line `skills/assay/SKILL.md`, portable zero-`jq` Python 3 hooks (`hooks/pretooluse_guard.py` anti-tamper guard + `hooks/stop_check.py` fail-closed Stop gate with `stop_hook_active` loop guard and automatic no-op outside `assay.toml` repositories), and 4 namespaced workflow commands (`/assay:contract`, `/assay:check`, `/assay:trace`, `/assay:diff`).
- **Reproducible 6-Suite Verification Harness & Scoreboard**: Added `benchmarks/run_benchmarks.py`, `benchmarks/results-v1.6.0.json`, and `BENCHMARKS.md` so any user can verify binary hygiene, 2,000-requirement / 194k-LOC performance, 8× lock concurrency, security guards, hostile renderers, and live read-only MCP latency locally in under 10 seconds.
- **Flagship Documentation & Branding**: Added `INSTALL.md`, adaptive dark/light SVG wordmarks (`assets/wordmark-dark.svg`, `assets/wordmark-light.svg`), 3 Mermaid architecture diagrams, and 5 GitHub-MathJax-verified mathematical formulations in `README.md`.

## [1.4.0] - 2027-01-01

### Fixed
- **Resilient AST tracing & zero false-green symlink-escape guard (`AS-E040`)**: Added `trace_files_resilient` in `assay-trace` and wired it into `assay check`, `assay trace`, and `assay mcp` so a single escaping symlink, non-UTF-8 file, or oversized file never aborts batch tracing or causes a silent false green; escaping symlinks and traversal attempts emit an explicit `AS-E040` `Blocker` finding while valid sibling files continue to be traced.
- **15x faster MCP `assay_trace` and `assay_check` via `TraceCache`**: Wired content-addressed `TraceCache` into `assay-mcp` (`tool_check` and `tool_trace`), cutting warm paginated MCP trace latency on 200k-LOC repositories from ~3.8s down to sub-second.

## [1.2.0] - 2027-01-01

### Fixed
- **`assay lock` duplicate requirement ID guard (`AS-E002`)**: Reject duplicate requirement IDs and blocking spec errors during `assay lock` with exit code `3` (`SpecError`) instead of silently dropping duplicates.
- **Structured CLI output stream contract**: Always emit `assay check` reports (`json`, `sarif`, `markdown`, `html`, `text`) to `stdout` regardless of pass/fail/inconclusive exit code so pipelines such as `assay check --format json | jq .` work reliably on failure.
- **`assay check --output <FILE>` stdout hygiene**: Write the report to `<FILE>` without echoing a duplicate copy of the full report to `stdout`.
- **MCP `assay_trace` token-budget pagination**: Honor `cursor` and `token_budget` (defaulting to `--token-budget`) in `assay_trace` via `paginate_by_token_budget` and return `total_markers`, `cursor`, `next_cursor`, and `estimated_tokens`.

## [1.0.0] - 2026-12-31

### Added
- **9-crate pure-Rust workspace (`forbid(unsafe_code)`, zero outbound network crates):**
  - `assay-core`: strict ASCII requirement IDs, NFC/LF normalization, canonical JCS JSON & SHA-256, secret redaction, `RepoPathGuard` (`.env` never read), `assay.toml` discovery, `AS-E001`–`AS-E044` error registry, three-valued verdict engine (`PASS`/`FAIL`/`INCONCLUSIVE`).
  - `assay-spec`: hybrid Markdown/TOML/YAML parser (YAML bomb/depth/alias/custom-tag hardening), tiered EARS/INCOSE linter, unit parity, glossary drift, boundary hints, and importers (`strictdoc`, `openspec`, `markdown-checklist`, `tracey`).
  - `assay-lock`: canonical LF `spec.lock.json`, domain-separated Merkle tree (odd-leaf promotion), atomic same-dir writes + advisory lock, schema migration, append-only tombstones, expiring UTC waivers, semantic diff & anti-relaxation tamper checks.
  - `assay-trace`: `tree-sitter` AST tracer (Rust, Python, TypeScript/TSX, JavaScript, Go, C) ignoring string literals, content-addressed cache with read-only mount fallback, `STALE`/`STALE_TOMBSTONE`, architecture layer rules, untagged public surface, and doc link checks.
  - `assay-evidence`: streaming `evidence.jsonl`, JUnit XML (XXE/DTD blocked), pytest JSON, `go test -json`, anti-gaming (skipped/zero-assert/flaky/vanished), holdout hash/retry/canary protection, verifier independence, statistical budgets, multi-OS merge, and claim parity.
  - `assay-gate`: sole subprocess-capable crate with hardened argv-only `git diff`, shell-wrapper rejection (`AS-E042`), `env_clear()` + minimal allowlist, 2-thread `4 MiB` drain, `assay-plugin/v1`, golden snapshots, artifact audit, and deterministic `.tar.gz` offline bundles.
  - `assay-report`: canonical JSON, SARIF 2.1.0 (1-based UTF-16 code-unit columns), Markdown PR summary (separate visible/holdout proof), and zero-JS WCAG AA static HTML5 (`500`/group cap, strict CSP, XSS escape, CSV formula neutralization).
  - `assay-mcp`: read-only stdio JSON-RPC 2.0 MCP server (`FORBID`/`WONT_HAVE` first, token-budget pagination, zero holdout visibility).
  - `assay-cli`: all 15 subcommands, `clap` exit-code `4` override, silent `BrokenPipe`, `NO_COLOR` > `CLICOLOR_FORCE`, `SIGINT` teardown, `init`, `watch`, and templates.
- **`DO-330` self-qualification & empirical benchmarks:** seeded defects (`0` false greens), adversarial fixtures, cross-OS determinism tests, fat-LTO stripped release binary (`8.70 MiB <= 15 MiB`, `5.45 MiB` peak RSS).
- **Release packaging:** 5-target `.tar.gz`/`.zip` archives, `.deb`, `.rpm`, `PKGBUILD`, POSIX `install.sh` with `SHA256SUMS` verification, CycloneDX SBOM, and multi-arch `ghcr.io/qira-dev/assay` OCI image (`debian:bookworm-slim` + `git` + non-root).
