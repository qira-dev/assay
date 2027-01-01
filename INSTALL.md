# Installing `assay`

`assay` ships as a single static Pure-Rust binary (~8.7 MiB on Linux `x86_64`) with **zero runtime network, HTTP, TLS, Node.js, or Python dependencies**.

---

## 1. One-Command Installer (Linux & macOS — SHA-256 Verified)

Downloads the official release archive and verifies its digest against `SHA256SUMS` before installing to `~/.local/bin/assay`:

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/qira-dev/assay/releases/download/v1.8.0/install.sh | sh
```

Install to a custom directory or pin a specific release:

```bash
ASSAY_INSTALL_DIR=/usr/local/bin ASSAY_VERSION=v1.8.0 \
  curl --proto '=https' --tlsv1.2 -fsSL https://github.com/qira-dev/assay/releases/download/v1.8.0/install.sh | sh
```

---

## 2. Multi-Arch Read-Only OCI Container (Docker / Podman)

Published to GitHub Container Registry for both `linux/amd64` and `linux/arm64`. Runs cleanly on a **read-only root filesystem** with your repository mounted `:ro`:

```bash
docker run --rm --read-only -v "$PWD:/workspace:ro" \
  ghcr.io/qira-dev/assay:v1.8.0 check --strict
```

Run the built-in DO-330 self-qualification inside the container:

```bash
docker run --rm --read-only ghcr.io/qira-dev/assay:v1.8.0 self-test
```

---

## 3. Native OS Packages

All release archives, packages, `SHA256SUMS`, and CycloneDX SBOM (`sbom.cdx.json`) are published on [GitHub Releases (`v1.8.0`)](https://github.com/qira-dev/assay/releases/tag/v1.8.0).

### Debian / Ubuntu (`.deb`)

```bash
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/qira-dev/assay/releases/download/v1.8.0/assay_1.8.0_amd64.deb
sudo dpkg -i assay_1.8.0_amd64.deb
```

### Fedora / RHEL / Rocky (`.rpm`)

```bash
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/qira-dev/assay/releases/download/v1.8.0/assay-1.8.0-1.x86_64.rpm
sudo rpm -Uvh assay-1.8.0-1.x86_64.rpm
```

### Arch Linux (`PKGBUILD`)

```bash
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/qira-dev/assay/releases/download/v1.8.0/PKGBUILD
makepkg -si
```

### Windows (`x86_64-pc-windows-msvc` `.zip`)

```powershell
Invoke-WebRequest -Uri "https://github.com/qira-dev/assay/releases/download/v1.8.0/assay-v1.8.0-x86_64-pc-windows-msvc.zip" -OutFile "assay.zip"
Expand-Archive -Path "assay.zip" -DestinationPath "$env:LOCALAPPDATA\assay" -Force
# Add $env:LOCALAPPDATA\assay to your User PATH, then verify:
assay --version
```

---

## 4. Build from Source (Rust `1.90+`)

```bash
git clone https://github.com/qira-dev/assay.git
cd assay
cargo build --release --locked --bin assay
install -m 0755 target/release/assay ~/.local/bin/assay
```

---

## 5. Post-Install & Air-Gapped Verification

Verify binary integrity, built-in DO-330 self-qualification, and zero runtime network/TLS byte signatures:

```bash
assay --version
assay self-test
assay audit-artifact "$(command -v assay)" \
  --max-bytes 15728640 \
  --forbid-bytes reqwest \
  --forbid-bytes hyper \
  --forbid-bytes rustls \
  --forbid-bytes openssl \
  --forbid-bytes libcurl
```

---

## 6. AI Coding Host MCP & Agent Plugin Setup

### Drop-In Plugin Bundle (Claude Code — MCP + Skill + Hooks + 4 Commands)

Load the full plugin bundle directly from a local clone (includes `.mcp.json`, `skills/assay/SKILL.md`, anti-tamper `PreToolUse` + fail-closed `Stop` hooks, and `/assay:contract`, `/assay:check`, `/assay:trace`, `/assay:diff`):

```bash
claude --plugin-dir /path/to/assay
```

All hooks are **no-op (`exit 0`)** in repositories without `assay.toml`, fail-closed when `assay.toml` is present, and enforce `stop_hook_active` loop protection.

### Standalone MCP Registration (`assay mcp`)

`assay mcp` runs strictly **read-only** over `stdio` JSON-RPC 2.0 with cursor-paginated token budgets (`--token-budget`, default `2000`).

### Claude Code / Cursor / Windsurf / Antigravity (`mcp.json`)

```json
{
  "mcpServers": {
    "assay": {
      "command": "assay",
      "args": ["mcp", "--root", ".", "--token-budget", "1500"]
    }
  }
}
```

### OpenAI Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.assay]
command = "assay"
args = ["mcp", "--root", ".", "--token-budget", "1500"]
```

---

## 7. GitHub Actions CI Integration

```yaml
- name: Verify specifications and AST trace coverage
  run: |
    curl --proto '=https' --tlsv1.2 -fsSL https://github.com/qira-dev/assay/releases/download/v1.8.0/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
    assay check --strict --format sarif --output assay.sarif
```
