<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/wordmark-light.svg">
  <img alt="assay" src="assets/wordmark-light.svg" width="440">
</picture>

**Zero-Network Deterministic Spec, Code, Runtime, Evidence & Artifact Verification Engine**

*Replaces fragile LLM-judged checklists, regex grep scripts, and unverified CI summaries with a single static Pure-Rust binary (~8.9 MiB)—combining a **Kleene 3-valued verdict lattice**, **RFC-8785 odd-leaf-promotion Merkle lockfiles**, **6-language `tree-sitter` comment-only AST tracing** (`0` string-literal false positives), **anti-gaming multi-OS evidence merging**, **hardened argv-only gate execution**, and a **read-only token-budgeted MCP server**.*

[![CI](https://github.com/qira-dev/assay/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/assay/actions/workflows/ci.yml)
[![Release](https://github.com/qira-dev/assay/actions/workflows/release.yml/badge.svg)](https://github.com/qira-dev/assay/actions/workflows/release.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT_OR_Apache_2.0-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/Rust-Pure_Rust_(9_Crates)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/OS-Linux_%7C_macOS_%7C_Windows-06B6D4.svg)](#language--format-parity-matrix)
[![MCP Server](https://img.shields.io/badge/MCP-6_Read--Only_Tools-10B981.svg)](#model-context-protocol-6-read-only-tools--bounded-token-budget)
[![Error Codes](https://img.shields.io/badge/Registry-33_Stable_Error_Codes-6366F1.svg)](docs/error-codes.md)

[**Architecture**](#system-architecture) · [**Math Foundations**](#mathematical-formulations) · [**Parity Matrix**](#language--format-parity-matrix) · [**MCP Server**](#model-context-protocol-6-read-only-tools--bounded-token-budget) · [**Scoreboard**](BENCHMARKS.md) · [**Install**](INSTALL.md) · [**CLI Reference**](#cli-command-reference) · [**Security**](#security--zero-network-model)

</div>

---

## Why `assay`?

Modern AI-assisted and multi-language codebases break down during verification in two predictable ways:

1. **Regex & LLM-Judged Verification Drift:** Ad-hoc grep scripts match fake requirement tags inside string literals, silently pass when files are skipped or deleted, let agents relax `FORBID` constraints without audit trails, and collapse skipped/zero-assertion test runs into false greens.
2. **Bloated & Unverifiable Toolchains:** Polyglot Node.js/Python verification pipelines pull hundreds of transitive network dependencies, break on Windows/macOS path encodings, flood LLM context windows with unpaginated outputs, and cannot run inside air-gapped or read-only containers.

**`assay`** eliminates both failure modes with a deterministic, zero-network Pure-Rust architecture:

- **Zero Runtime Network Dependencies:** Compiled with zero `reqwest`, `hyper`, `rustls`, `openssl`, or `libcurl` symbols—verifiable offline on any release binary via `assay audit-artifact`.
- **Resilient 6-Language `tree-sitter` AST Tracing:** Scans **only AST comment nodes** across Rust, Python, TypeScript/TSX, JavaScript, Go, and C (`0` false positives across 40,000+ decoy string literals), skips minified bundles automatically, and isolates escaping symlinks as explicit `AS-E040` `Blocker` findings without aborting valid sibling files.
- **Cryptographic Lockfiles & Anti-Relaxation Governance:** Compiles TOML, Markdown fenced `assay` blocks, and YAML specifications into byte-identical RFC-8785 canonical JSON (`spec.lock.json`) sealed by an odd-leaf-promotion SHA-256 Merkle root, tombstone history, and UTC-bounded waivers.
- **Sub-Second Content-Addressed Caching & Bounded MCP:** Verifies **198,167 LOC** and **2,000 requirements** in **`0.42 s`** on warm cache (`10.61×` speedup), and serves AI coding agents via a strictly read-only, zero-write `stdio` MCP server with deterministic cursor pagination (`<= token_budget`).

---

## System Architecture

```mermaid
flowchart TD
    subgraph Surfaces["Access Surfaces (assay — 16 Subcommands & Read-Only MCP)"]
        C1["CLI & CI Gatekeeper (assay-cli)\ninit · lock · check · trace · diff · gate · hook · merge-evidence · export-bundle · verify-bundle"]
        C2["Read-Only Stdio MCP Server (assay-mcp)\n6 JSON-RPC 2.0 Tools · Cursor Pagination · Zero Holdout Leakage"]
        C3["Offline Self-Qualification & Diagnostics\nself-test (4/4 DO-330) · audit-artifact · doctor · waiver · import"]
    end

    subgraph Core["assay Core Verification Engine (9 Pure-Rust Crates · Zero Network · ~8.9 MiB)"]
        A1["Core Contracts & Guards (assay-core)\nKleene Verdict Lattice · 33 Error Codes · RepoPathGuard · NFC/LF · Secret Redactor"]
        A2["Spec Parser & Linter (assay-spec)\nTOML · Markdown Fences · Hardened YAML · EARS Lint · Unit Parity · 4 Importers"]
        A3["Merkle Lock & Governance (assay-lock)\nRFC-8785 Canonical JSON · Odd-Leaf Merkle · Tombstones · Diff · UTC Waivers"]
        A4["6-Language AST Tracer (assay-trace)\ntree-sitter Comment-Only · Resilient Batch · Arch Layers · Surface · Doc Links"]
        A5["Evidence & Hardened Gates (assay-evidence + assay-gate)\nJUnit/Pytest/Go JSON · Anti-Gaming · Holdout Split · Argv-Only env_clear · Bundles"]
        CACHE[("Content-Addressed TraceCache\n.assay/cache · Read-Only Mount Safe")]
    end

    subgraph Outputs["Deterministic Redacted Outputs (stdout / --output)"]
        O1["Canonical JSON · SARIF 2.1.0 (UTF-16)"]
        O2["Zero-JS CSP HTML · Escaped Markdown · Text"]
        O3["Signed Offline Bundle (.tar.gz + SHA-256 Manifest)"]
    end

    C1 & C2 & C3 --> A1
    A1 --> A2 --> A3
    A1 --> A4
    A4 <--> CACHE
    A1 --> A5
    A3 & A4 & A5 --> O1 & O2 & O3
```

### Deep-Dive Pipeline: Spec Normalization, Resilient AST Tracing & Anti-Gaming Evidence

Every `assay check` invocation normalizes inputs deterministically (UTF-8 BOM strip, UTF-16 rejection, NFC + LF canonicalization), validates lock integrity and tombstones, runs resilient comment-only `tree-sitter` tracing with content-addressed caching, and folds all findings through the Kleene 3-valued verdict lattice before redacting secrets:

```mermaid
flowchart LR
    SPEC["Spec Sources\nTOML · MD assay Fences · YAML\n.specignore · assay.toml"] --> NORM["Deterministic Normalizer\nReject UTF-16 · Strip BOM\nNFC + LF · Duplicate AS-E002"]
    NORM --> LOCK["Merkle Lock & Diff\nRFC-8785 Canonical JSON\nOdd-Leaf SHA-256 · Tombstones"]

    SRC["Tracked Source Files\n.rs .py .ts .js .go .c\n--staged / --base Git NUL"] --> GUARD["RepoPathGuard\n10 MiB Cap · Symlink Escape AS-E040\nSkip Minified Bundles"]
    GUARD --> AST["tree-sitter AST Tracer\nComment Nodes ONLY\nContent-Addressed TraceCache"]

    LOCK & AST --> LATTICE["Kleene 3-Valued Lattice\nFAIL > INCONCLUSIVE > PASS\nVisible / Holdout Proof Split"]
    LATTICE --> REDACT["Secret Redactor & Renderers\nJSON · SARIF 2.1.0 (UTF-16)\nZero-JS CSP HTML · Markdown"]
```

### Runtime Execution Protocol: AI Agent Verification & Bounded MCP Loop

When an AI coding host connects to `assay mcp --root . --token-budget 500`, the server enforces strict zero-write read-only isolation (`allow_mutate = false`, never writing to `.assay/cache`), prioritizes `FORBID` and `WONT_HAVE` constraints first, bounds every response page by `token_budget`, and answers `status`/`get_contract` in `~31–33 ms` on 200k-LOC codebases:

```mermaid
sequenceDiagram
    participant AGENT as AI Agent Host (MCP Client)
    participant MCP as assay mcp (Read-Only Stdio JSON-RPC)
    participant GUARD as Read-Only AST Tracer + RepoPathGuard
    participant SPEC as spec.lock.json & Tracked Sources

    AGENT->>MCP: initialize (protocolVersion 2024-11-05)
    MCP-->>AGENT: serverInfo { name: "assay", version: "1.8.0" }

    AGENT->>MCP: tools/call assay_get_contract(cursor=0, token_budget=500)
    MCP->>SPEC: Load active specs (FORBID & WONT_HAVE first, zero holdout)
    MCP-->>AGENT: Page 0 (estimated_tokens <= 500, next_cursor)

    AGENT->>MCP: tools/call assay_trace(cursor=0, token_budget=500)
    MCP->>GUARD: trace_files_resilient (comment-only AST, zero disk writes)
    GUARD-->>MCP: Grounded markers + AS-E040 path findings
    MCP-->>AGENT: Paginated markers (total_markers, next_cursor, estimated_tokens <= 500)

    AGENT->>MCP: tools/call assay_check()
    MCP->>GUARD: Verify specs, lock Merkle integrity, tombstones & trace coverage
    MCP-->>AGENT: { verdict: "PASS" | "FAIL" | "INCONCLUSIVE", exit_code, findings }
```

---

## Mathematical Formulations

### 1. Kleene 3-Valued Verdict Lattice & Proof-Split Algebra (`assay-core::verdict`)

Every verification run maps its finding multiset $F$ into the bounded join-semilattice $\mathcal{L} = (\{\mathrm{PASS}, \mathrm{INCONCLUSIVE}, \mathrm{FAIL}\}, \sqsubseteq)$ ordered by $\mathrm{PASS} \sqsubset \mathrm{INCONCLUSIVE} \sqsubset \mathrm{FAIL}$. Combining any two verdicts $v_1, v_2 \in \mathcal{L}$ is commutative, associative, and idempotent:

```math
v_1 \sqcup v_2 = \max_{\sqsubseteq}(v_1, v_2), \qquad \mathrm{FAIL} \sqcup v = \mathrm{FAIL}, \qquad \mathrm{INCONCLUSIVE} \sqcup \mathrm{PASS} = \mathrm{INCONCLUSIVE}
```

Visible and holdout evidence counts remain strictly partitioned in the proof tuple $\mathcal{P} = (\mathbf{c}_{\mathrm{vis}}, \mathbf{c}_{\mathrm{hold}}) \in \mathbb{N}^3 \times \mathbb{N}^3$ so holdout failures never leak secret test details into visible diagnostics while still governing the final exit code $e \in \{0, 1, 2, 3, 4, 5\}$.

### 2. Deterministic Odd-Leaf-Promotion Merkle Tree (`assay-lock::lock`)

Given sorted canonical RFC-8785 JSON requirement entries $r_0, r_1, \dots, r_{n-1}$, leaf digests are domain-separated as $h_i^{(0)} = \mathrm{SHA256}(\mathrm{0x00} \parallel \mathrm{JCS}(r_i))$. At each tree level $\ell$ with $m$ nodes, odd trailing nodes are **promoted unchanged** (never duplicated, preventing second-preimage malleability):

```math
h_j^{(\ell+1)} = \begin{cases} \mathrm{SHA256}\!\left(\mathrm{0x01} \parallel h_{2j}^{(\ell)} \parallel h_{2j+1}^{(\ell)}\right) & \text{if } 2j + 1 < m \\[6pt] h_{2j}^{(\ell)} & \text{if } 2j + 1 = m \end{cases}
```

Thus for any odd leaf list $[a, b, c]$, $H_{\mathrm{root}}([a, b, c]) \neq H_{\mathrm{root}}([a, b, c, c])$, and any 1-byte mutation in `spec.lock.json` triggers `AS-E010`.

### 3. Content-Addressed Trace Cache Key & AST Comment-Only Projection (`assay-trace`)

For each repository-relative source file $f$ with detected grammar version $g_{\mathrm{ver}}$, `assay` computes a deterministic cache key over NFC-normalized LF bytes:

```math
K(f, g_{\mathrm{ver}}) = \mathrm{SHA256}\!\left(\mathrm{NFC}(\mathrm{LF}(f)) \parallel g_{\mathrm{ver}}\right)
```

Let $\mathcal{T}(f)$ be the `tree-sitter` concrete syntax tree of $f$ and $\mathcal{C}(f) = \{u \in \mathcal{T}(f) \mid \mathrm{kind}(u) \text{ contains } \mathrm{"comment"}\}$ be its comment-node projection. Marker extraction $\mu$ operates strictly on $\mathcal{C}(f)$, guaranteeing zero false positives on string literals $\mathcal{S}(f)$:

```math
\mathcal{M}(f) = \bigcup_{u \in \mathcal{C}(f)} \mu(u), \qquad \mathcal{C}(f) \cap \mathcal{S}(f) = \emptyset
```

### 4. MCP Token-Budget Cursor Pagination Bound (`assay-mcp::server`)

For an ordered item sequence $X = [x_0, \dots, x_{N-1}]$, cursor $c \in [0, N]$, and token budget $B \ge 64$, `paginate_by_token_budget` returns the maximal non-empty prefix $[x_c, \dots, x_{c'-1}]$ respecting $B$ (guaranteeing forward progress of at least 1 item when $c < N$):

```math
\hat{\tau}(x_i) = \left\lceil \frac{\mathrm{len}_{\mathrm{utf8}}(\mathrm{JSON}(x_i))}{4} \right\rceil, \qquad c' = \max\!\left(c + 1,\; \max\!\left\{ k \le N \;\middle|\; \sum_{i=c}^{k-1} \hat{\tau}(x_i) \le B \right\}\right)
```

### 5. SARIF UTF-16 Code-Unit Column Mapping (`assay-report::sarif`)

Because `tree-sitter` reports UTF-8 byte offsets while SARIF 2.1.0 IDE consumers index columns in UTF-16 code units, every 1-based byte column $b$ on source line $s$ is mapped losslessly across multi-byte scripts (Bengali, CJK) and astral-plane emojis (`len_utf16 == 2`):

```math
c_{\mathrm{utf16}}(s, b) = 1 + \sum_{u \in \mathrm{chars}(s[0..\min(b-1,\, |s|)])} \mathrm{len}_{\mathrm{utf16}}(u)
```

---

## Verdict, Exit Code & Fail-Closed Error Semantics

| Exit Code | Enum Variant | Trigger Condition | Stream Contract |
| :---: | :--- | :--- | :--- |
| **`0`** | `Pass` | All spec, lock, trace, gate, and evidence checks passed (or `BrokenPipe` on stdout) | Report -> `stdout` (silent if `--output`) |
| **`1`** | `Fail` | Blocker/Drift findings (`AS-E010..AS-E011`, `AS-E020..AS-E023`, `AS-E040`, `AS-E042`), tampered bundle, or failed gate | Structured `check` report -> `stdout`; CLI errors -> `stderr` |
| **`2`** | `Inconclusive` | Missing required OS evidence (`merge-evidence`), stale/weak evidence, or non-git `--staged`/`--base` | Report -> `stdout` |
| **`3`** | `SpecError` | Zero spec files, duplicate ID (`AS-E002`), UTF-16/YAML bomb (`AS-E001`/`AS-E004`), or malformed `spec.lock.json` (`AS-E012`) | Error diagnostic -> `stderr` |
| **`4`** | `UsageOrWaiver` | Invalid CLI flag (`clap`), unauthorized relaxation (`AS-E013`/`AS-E014`), expired/invalid UTC waiver (`AS-E036`), or missing `--allow-exec` | Error diagnostic -> `stderr` |
| **`5`** | `Internal` | Advisory lock contention (`lock busy`), I/O write error, or unexpected runtime error | Error diagnostic -> `stderr` |

Full 33-code catalog (`AS-E001`–`AS-E044`): **[docs/error-codes.md](docs/error-codes.md)**.

---

## Language & Format Parity Matrix

| Dimension | Supported Targets & Exact Guarantees |
| :--- | :--- |
| **AST Trace Languages (`6`)** | **Rust** (`.rs`) · **Python** (`.py`) · **TypeScript / TSX** (`.ts`, `.tsx`, `.mts`, `.cts`) · **JavaScript / JSX** (`.js`, `.jsx`, `.mjs`, `.cjs`) · **Go** (`.go`) · **C** (`.c`, `.h`) — comment-only extraction, zero string-literal false positives |
| **Native Spec Formats (`3`)** | **TOML** (`specs/**/*.toml`) · **Markdown** (`specs/**/*.md` fenced ```` ```assay ```` blocks) · **Hardened YAML** (`specs/**/*.yaml` with depth, alias-bomb, custom-tag, duplicate-key & NaN guards) |
| **Spec Importers (`4`)** | `strictdoc` · `openspec` · `markdown-checklist` · `tracey` (`assay import --format <fmt> <file>`) |
| **Evidence Ingestors (`3`)** | **JUnit XML** (DTD/XXE blocked) · **pytest JSON** · **Go `test -json`** + multi-OS `evidence.jsonl` merging |
| **Report Renderers (`5`)** | **Text** (`NO_COLOR` > `CLICOLOR_FORCE`) · **Canonical JSON** · **SARIF 2.1.0** (UTF-16 columns) · **Zero-JS CSP HTML** (XSS-escaped, 500/group cap) · **Markdown** (pipe-escaped, visible/holdout split) |
| **Release Platforms (`5` + OCI)** | Linux `x86_64` & `aarch64` (`.tar.gz`, `.deb`, `.rpm`, `PKGBUILD`) · macOS `x86_64` & `aarch64` (`.tar.gz`) · Windows `x86_64` (`.zip`) · Multi-arch OCI (`linux/amd64`, `linux/arm64`) |

---

## Model Context Protocol (6 Read-Only Tools · Bounded Token Budget)

`assay mcp` speaks JSON-RPC 2.0 over `stdio` with `allow_mutate = false` enforced by default and zero holdout test visibility:

| Tool | Pagination / Caching | Purpose |
| :--- | :---: | :--- |
| `assay_get_contract` | `cursor` + `token_budget` | Return active requirements with `FORBID` and `WONT_HAVE` rules first; zero holdout leakage |
| `assay_check` | Read-only AST (zero-write) | Run read-only spec, lock integrity, `AS-E040` path-guard, and AST trace verification |
| `assay_trace` | `cursor` + `token_budget` | Return paginated AST trace markers across tracked files (optional `rule_id` filter) |
| `assay_diff` | Deterministic | Compare current parsed specs against `spec.lock.json` and classify semantic changes |
| `assay_explain_code` | Instant (`0.1 ms`) | Explain any stable error code (`AS-E001`..`AS-E044`) with its documentation anchor |
| `assay_status` | Instant (`~31 ms`) | Return workspace config summary, lock status, requirement counts, and read-only policy state |

### Agent Plugin Bundle (Claude Code / Cursor / Codex)

`assay` ships a complete, council-audited agent plugin bundle at the repository root:

- **Skill (`skills/assay/SKILL.md`):** 39-line high-precision protocol with exact tool order, anti-lie/anti-tamper invariants, and exit-code action table.
- **Hooks (`hooks/hooks.json` — 100% Pure-Rust):**
  - `PreToolUse` (`assay hook pretooluse`) — hard-blocks direct/symlink edits to `spec.lock.json`/`.specignore` (`Edit`/`Write`/`MultiEdit`/`NotebookEdit`), unauthorized `--allow-relax`, `git commit -n`/`--no-verify`, and shell redirections/`dd of=` (no-op outside `assay.toml` repos).
  - `Stop` (`assay hook stop`) — fail-closed in-process `assay check --strict` gate before the agent can claim completion, with `stop_hook_active` infinite-loop guard (no-op outside `assay.toml` repos).
- **4 Namespaced Commands (`commands/`):** `/assay:contract`, `/assay:check`, `/assay:trace`, and `/assay:diff`.
- **Manifests:** `.claude-plugin/plugin.json` and `.mcp.json` (load directly with `claude --plugin-dir /path/to/assay`).

---

## Verified Scoreboard & Reproducible Benchmarks

All claims below are verified by our Pure-Rust reproducible harness (**[`crates/assay-cli/examples/run_benchmarks.rs`](crates/assay-cli/examples/run_benchmarks.rs)**) against the `v1.8.0` release binary on Linux `x86_64` (Intel Core i5-6500, 4 cores, 15 GiB RAM). Full methodology, hardware provenance, and raw JSON output live in **[`BENCHMARKS.md`](BENCHMARKS.md)** and **[`benchmarks/results-v1.8.0.json`](benchmarks/results-v1.8.0.json)** — re-run locally with `cargo run --release --locked -p assay-cli --example run_benchmarks -- --assay ./target/release/assay`.

| Suite / Verification Gate | Scale / Workload | Measured Result (`v1.8.0`) | Verdict |
| :--- | :--- | :--- | :---: |
| **1. Binary & Zero-Network** | Linux `x86_64` · `audit-artifact` + DO-330 `self-test` | **`8.86 MiB`** (`0` HTTP/TLS libs) · `self-test` **`0.0106 s`** (`4/4`) | **PASS** |
| **2. Mega-Scale `assay lock`** | 2,000 reqs (TOML + বাংলা MD + YAML) | **`0.0765 s`** · byte-identical RFC-8785 Merkle lock | **PASS** |
| **3. Mega-Scale `assay check --strict`** | 1,001 files · **198,167 LOC** · 524 KB min.js | Cold **`4.4057 s`** · Warm **`0.4151 s`** (**`10.61×`**) · RO cache `exit 0` | **PASS** |
| **4. Mega-Scale AST `assay trace`** | 6 langs · 4,000 markers · **40,000 decoys** | **`0.3352 s`** · `4,000` real · **`0`** string-literal hits | **PASS** |
| **5. 8× Concurrent `assay lock`** | 8 simultaneous writers on 2,000 reqs | 8× `exit 0` · **`0`** corruption · Merkle intact | **PASS** |
| **6. Security & Tamper Guards** | Symlink escape · Dup ID · Shell gate · 1B bundle tamper | `AS-E040` `exit 1` (sibling traced) · `AS-E002` `exit 3` · `AS-E042` `exit 4` · Tamper `exit 1` | **PASS** |
| **7. Hostile Renderers (4 Formats)** | 300+ XSS/pipe/emoji/secret findings | JSON, SARIF 2.1.0, CSP HTML, Markdown · `stderr = 0 B` · **`0` leaks** | **PASS** |
| **8. Live Read-Only MCP (`stdio`)** | 198,167 LOC · `token_budget = 500` · strict zero-write | `status` **`31.2 ms`** · `get_contract` **`33.4 ms`** (`477` tok) · `check` **`PASS`** | **PASS** |

**Reproducible Harness Score:** **`6/6` Suites Passed** (`20.14 s` total, 0% Python) · **`90/90`** workspace tests · **`6/6`** CI · **`7/7`** Release green. See **[`BENCHMARKS.md`](BENCHMARKS.md)** for full details.

---

## Quickstart & Installation

For `.deb`, `.rpm`, Arch `PKGBUILD`, Windows `.zip`, air-gapped audits, and AI host MCP setup, see the full **[Installation Guide (`INSTALL.md`)](INSTALL.md)**.

### 1. One-Command Install (Linux & macOS — `SHA256SUMS` Verified)

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/qira-dev/assay/releases/download/v1.8.0/install.sh | sh
```

### 2. Multi-Arch Read-Only Container (GHCR)

```bash
docker run --rm --read-only -v "$PWD:/workspace:ro" \
  ghcr.io/qira-dev/assay:v1.8.0 check --strict
```

### 3. First 60 Seconds in Any Repository

```bash
assay init                                     # scaffold assay.toml + specs/core.toml
assay lock                                     # compile RFC-8785 Merkle spec.lock.json
assay check --strict                           # verify specs, lock integrity & AST trace
assay check --format json | jq .               # machine-readable JSON on stdout (pass & fail)
assay check --format html --output report.html # zero-JS CSP HTML report (silent stdout)
assay self-test                                # built-in DO-330 self-qualification
```

### 4. Trace Marker Syntax (Comments Only)

```rust
// assay[impl CORE-001]
pub fn authenticate(token: &str) -> bool { /* ... */ true }

// assay[verify CORE-001]
#[test]
fn verifies_authentication() { assert!(authenticate("ok")); }
```

---

## CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| `assay init [--dry-run] [--force]` | Scaffold `assay.toml` and starter `specs/core.toml` |
| `assay lock [--migrate] [--allow-relax --reason <TEXT>]` | Compile canonical `spec.lock.json` with Merkle root; preserves valid waivers, rejects duplicate IDs (`AS-E002`), tombstone reuse (`AS-E011`), and unauthorized relaxations (`AS-E013`/`AS-E014`) |
| `assay check [--strict] [--staged \| --base <REF>] [--format text\|json\|sarif\|markdown\|html] [--output <FILE>] [--watch]` | Run full deterministic spec, lock, `AS-E040` path-guard, and 6-language AST verification |
| `assay trace [--staged \| --base <REF>] [--json]` | Extract AST comment markers across tracked source files |
| `assay diff [--allow-relax --reason <TEXT>]` | Compare parsed specs against `spec.lock.json` and block unauthorized `FORBID`/`.specignore` relaxations (`AS-E013`/`AS-E014`) |
| `assay gate --allow-exec --exe <BIN> [--arg <ARG>...]` | Execute a single hardened argv-only command with `env_clear()`, shell-wrapper rejection (`AS-E042`), and timeout |
| `assay hook <pretooluse\|stop>` | Run native pure-Rust agent hooks (`PreToolUse` anti-tamper guard & fail-closed in-process `Stop` gate) |
| `assay merge-evidence --input <FILE>... [--require-os <OS>...]` | Merge multi-OS `evidence.jsonl` streams and enforce required OS completeness |
| `assay export-bundle --output <FILE.tar.gz>` | Package `assay.toml`, `spec.lock.json`, and `evidence.jsonl` with a SHA-256 manifest |
| `assay verify-bundle <FILE.tar.gz>` | Verify an offline evidence bundle's cryptographic manifest (rejects 1-byte tamper) |
| `assay import --format <strictdoc\|openspec\|markdown-checklist\|tracey> <FILE>` | Convert legacy requirement specs into structured `assay` JSON |
| `assay waiver [--today YYYY-MM-DD]` | Evaluate UTC-dated scoped waivers in `spec.lock.json` (expired waivers exit `4`) |
| `assay audit-artifact <FILE> [--max-bytes N] [--expected-sha256 HEX] [--forbid-bytes STR...]` | Audit compiled release artifacts for size caps, exact hash, and forbidden byte signatures |
| `assay mcp [--root <DIR>] [--token-budget N]` | Start the strictly read-only `stdio` JSON-RPC 2.0 MCP server |
| `assay self-test` | Run built-in 4/4 DO-330 self-qualification across all error-code families (`0` false greens) |
| `assay doctor` | Inspect workspace root, spec count, lock status, and Git `HEAD` |

---

## Security & Zero-Network Model

- **Zero Runtime Network Stack:** No HTTP/TLS crates in the dependency graph; verified automatically via `assay audit-artifact` in CI and Release pipelines.
- **Hardened `RepoPathGuard` (`AS-E040`):** Rejects `..` traversal, null bytes, secret paths (`.env`), oversized files (`> 10 MiB`), and escaping symlinks — emitting an explicit `AS-E040` `Blocker` without aborting valid sibling files.
- **Hardened Gate Execution (`AS-E042`):** Refuses execution without explicit `--allow-exec`, blocks shell wrappers (`sh`, `bash`, `cmd`, `powershell`), strips inherited environment variables via `env_clear()` (passing only `PATH`/`HOME`/`LANG`), and rejects dash-prefixed Git refs (`AS-E040`).
- **XSS-Safe & Secret-Redacted Reporting:** HTML reports emit zero `<script>` tags with strict `Content-Security-Policy` headers; all renderers redact AWS, GitHub, JWT, and Bearer token patterns before serialization.

See [SECURITY.md](SECURITY.md) for vulnerability disclosure.

---

## Workspace Architecture

`assay` is organized as a **9-crate** Pure-Rust Cargo workspace with `#![forbid(unsafe_code)]` across library crates:

```text
assay/
├── Cargo.toml                         # 9-crate workspace root (strict Clippy, release LTO + strip)
├── Cargo.lock                         # Locked dependency graph verified across 3-OS CI & Release
├── deny.toml                          # cargo-deny supply-chain license & crates.io policy
├── .claude-plugin/plugin.json         # Agent plugin manifest (MCP + Skill + Hooks + 4 Commands)
├── .mcp.json                          # Drop-in stdio MCP server registration (`assay mcp`)
├── skills/assay/SKILL.md              # Concise anti-lie & anti-tamper agent verification skill
├── hooks/                             # PreToolUse anti-tamper guard & fail-closed Stop gate
├── commands/                          # 4 workflow commands (/assay:contract, check, trace, diff)
├── INSTALL.md                         # Full multi-platform installation, Docker & MCP host setup
├── BENCHMARKS.md                      # Reproducible 6-suite verification scoreboard & SLO evidence
├── benchmarks/
│   └── results-v1.8.0.json            # Raw machine-readable benchmark output (v1.8.0, Pure-Rust harness; plus historical v1.6.0)
├── CHANGELOG.md                       # Release history (v1.0.0 -> v1.2.0 -> v1.4.0 -> v1.6.0 -> v1.8.0)
├── CONTRIBUTING.md / SECURITY.md      # Contribution invariants & security disclosure policy
├── assets/                            # Adaptive dark/light SVG wordmarks
├── docs/
│   └── error-codes.md                 # Complete 33-code registry (AS-E001..AS-E044)
├── templates/                         # Ready-to-use CI workflow, pre-commit hook & agent skill
├── tests/fixtures/adversarial/        # BiDi spoof, YAML bomb, XXE JUnit & unclosed fence fixtures
├── packaging/
│   ├── Dockerfile                     # Multi-arch distroless/scratch read-only OCI image
│   ├── install.sh                     # SHA256SUMS-verified Linux/macOS installer
│   └── PKGBUILD                       # Arch Linux / AUR package manifest
├── .github/workflows/
│   ├── ci.yml                         # 6-job 3-OS CI (fmt, MSRV 1.90, Clippy, tests across Linux/macOS/Windows)
│   └── release.yml                    # 7-job Release (5 targets + .deb/.rpm + SBOM + GHCR OCI)
└── crates/
    ├── assay-core/                    # Verdict lattice, 33 ErrorCodes, RepoPathGuard, NFC/LF, Redactor
    ├── assay-spec/                    # TOML/MD/YAML parsers, EARS lint, unit parity, 4 importers
    ├── assay-lock/                    # RFC-8785 canonical JSON, odd-leaf Merkle, tombstones, diff, waivers
    ├── assay-trace/                   # 6-lang tree-sitter comment-only tracer, TraceCache, arch & doc checks
    ├── assay-evidence/                # JUnit/Pytest/Go JSON ingest, anti-gaming, holdout split, OS merge
    ├── assay-gate/                    # Hardened argv-only runner (env_clear), Git NUL diff, offline bundles
    ├── assay-report/                  # Canonical JSON, SARIF 2.1.0 (UTF-16), zero-JS HTML, Markdown
    ├── assay-mcp/                     # Read-only stdio MCP server with cursor/token-budget pagination
    └── assay-cli/                     # Single static `assay` binary (16 subcommands + native hooks + Pure-Rust benchmarks + DO-330 self-test)
```

---

## Contributing & Architecture Invariants

Contributions are welcome. Every pull request is verified for zero Clippy warnings, 3-OS parity, determinism, and zero false greens:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
assay self-test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
