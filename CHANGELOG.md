# Changelog

All notable changes to `assay` are documented in this file.

## [Unreleased]

### Added
- Initial `M0` 9-crate Rust workspace skeleton (`assay-core`, `assay-spec`, `assay-lock`, `assay-trace`, `assay-evidence`, `assay-gate`, `assay-report`, `assay-mcp`, `assay-cli`).
- Workspace-wide safety lints (`forbid(unsafe_code)`, `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`).
- Dual `MIT OR Apache-2.0` licensing, `deny.toml` supply-chain policy, and `docs/error-codes.md` (`AS-E001`–`AS-E044`).
- Cross-platform GitHub Actions CI matrix (`Format`, `Linux x86_64`, `Windows x86_64`, `macOS arm64`, `macOS x86_64`).
- Repository hygiene files (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.github/dependabot.yml`, issue templates).
