# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.8.x` | Yes |
| `< 1.8.0` | No |

## Security Guarantees

- `#![forbid(unsafe_code)]` across all workspace crates.
- Zero outbound network/HTTP/TLS dependencies in core.
- `cargo deny check` runs in CI to block known vulnerabilities and untrusted sources.

## Reporting a Vulnerability

Please report security vulnerabilities privately using GitHub Security Advisories on this repository rather than opening a public issue. Include reproduction steps and affected commit SHA when possible.
