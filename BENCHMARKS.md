# `assay` Verification Scoreboard & Reproducible Benchmarks

Every performance, memory, concurrency, security, and protocol claim for **`assay v1.6.0`** is backed by an automated, zero-dependency verification harness (**[`benchmarks/run_benchmarks.py`](benchmarks/run_benchmarks.py)**) and its raw machine-readable output (**[`benchmarks/results-v1.6.0.json`](benchmarks/results-v1.6.0.json)**).

No manual screenshots, no cherry-picked runs, and no subjective ratings—only hard pass/fail gates you can re-run locally in under 10 seconds.

---

## Executive Scoreboard (`v1.6.0`)

| Dimension | Hard Gate / SLO | Measured Result (`v1.6.0`) | Verdict |
| :--- | :--- | :--- | :---: |
| **1. Binary Hygiene & Zero-Network** | `<= 15 MiB` · `0` HTTP/TLS libs · `4/4` DO-330 `self-test` | **`8.71 MiB`** (`9,130,408 B`) · `0` network libs · `self-test` `0.0060 s` (`4/4` PASS) | **PASS** |
| **2. Mega-Scale Lock & Check** | 2,000 reqs (TOML + MD বাংলা + YAML) · 1,001 files · 194,167 LOC | `lock` **`0.0951 s`** (`14.78 MiB`) · Cold **`4.1186 s`** · Warm **`0.3803 s`** (**`10.83×`**) · RSS **`16.64 MiB`** | **PASS** |
| **3. AST Comment-Only Accuracy** | `4,000` real markers · `0` false positives across `40,000` string decoys | **`4,000 / 4,000`** extracted · **`0`** decoy hits · `524 KB` `bundle.min.js` skipped · `0.3229 s` | **PASS** |
| **4. Read-Only Cache Mount** | `chmod a-w .assay/cache` must still pass `check --strict` | **`exit 0`** (graceful read-only cache fallback) | **PASS** |
| **5. 8× Concurrent `assay lock`** | 8 simultaneous writers · `0` corruption · identical Merkle root | **8× `exit 0`** · **`0`** corruption · Merkle root **100% intact** | **PASS** |
| **6. Security & Tamper Guards** | Block `AS-E040` symlink escape, `AS-E002` dup ID, `AS-E042` shell gate, 1-byte bundle tamper | Symlink `exit 1` (`AS-E040`, sibling still traced) · Dup `exit 3` · Gate `exit 4` · Tamper `exit 1` | **PASS** |
| **7. Hostile Renderers (4 Formats)** | 300+ hostile findings (XSS, pipes, emojis, AWS/GH/JWT tokens) · `0` leaks | JSON, SARIF 2.1.0, HTML (strict CSP, `0` `<script>`), Markdown — all `exit 1`, `stderr = 0 B`, **`0` leaks** | **PASS** |
| **8. Live Read-Only MCP (`stdio`)** | 194,167 LOC · `token_budget = 500` · `allow_mutate = false` | `status` **`33.2 ms`** · `get_contract` **`34.4 ms`** (`477` tok) · `trace` **`285–289 ms/page`** (`490` tok) · `check` **`360.2 ms`** | **PASS** |
| **9. Automated Test & CI/CD Gates** | Workspace unit/integration tests + 3-OS CI + 5-target Release | **`75/75`** workspace tests · **`5/5`** CI · **`7/7`** Release green | **PASS** |

**Overall Reproducible Harness Score:** **`6/6` Suites Passed** (`total_wall_sec = 8.06 s`).

---

## Verify It Yourself (One Command)

Requires only Python 3.9+ (standard library only, zero `pip` installs) and an installed `assay` binary:

```bash
python3 benchmarks/run_benchmarks.py --out benchmarks/results.json
```

To target a specific binary path:

```bash
python3 benchmarks/run_benchmarks.py --assay ./target/release/assay --out benchmarks/results.json
```

The harness builds all synthetic workloads inside an isolated temporary directory, runs every assertion, cleans up automatically, and exits `0` only if all 6 suites pass.

---

## Reference Run Environment & Provenance

Recorded directly in [`benchmarks/results-v1.6.0.json`](benchmarks/results-v1.6.0.json):

| Field | Value |
| :--- | :--- |
| **Binary Version** | `assay 1.6.0` |
| **Binary Size** | `9,130,408 bytes` (`8.71 MiB`) |
| **Binary SHA-256** | `4ebe687e6891fa9f20b2e73545c144cd7ca2e6fa85570b07e2ecf894ca3706fb` |
| **Dynamic Linkage (`ldd`)** | `linux-vdso.so.1`, `libgcc_s.so.1`, `libc.so.6`, `/lib64/ld-linux-x86-64.so.2` (`0` SSL/TLS/HTTP libraries) |
| **CPU** | Intel(R) Core(TM) i5-6500 CPU @ 3.20GHz (4 cores) |
| **Memory** | `15.03 GiB` RAM |
| **OS / Kernel** | Linux `7.0.0-56-generic` (`x86_64`) |
| **Timestamp (UTC)** | `2026-12-31T21:49:23Z` |
| **Total Harness Runtime** | `8.06 s` |

---

## Detailed Suite Breakdown

### Suite 1 — Binary Hygiene, Zero-Network & DO-330 Self-Test

- **`assay audit-artifact`:** Verified binary size `<= 15 MiB`, exact SHA-256 match, and `0` occurrences of forbidden network crate signatures (`reqwest`, `hyper`, `rustls`, `libcurl`) -> **`exit 0`**.
- **`assay self-test`:** Completed in **`0.0060 s`** (`4/4 DO-330 checks, 0 false greens, 33 error codes`) -> **`exit 0`**.

### Suite 2 — Mega-Scale Polyglot Spec, Lock, Check & AST Trace

Generated a deterministic repository with:
- **2,000 requirements** split across `specs/core.toml` (700), `specs/bengali.md` (650 UTF-8 Bengali requirements in fenced `assay` blocks), and `specs/extra.yaml` (650).
- **1,001 source files** (`194,167 LOC`) across all **6 AST languages** (`.rs`, `.py`, `.ts`, `.js`, `.go`, `.c`), containing **4,000 real comment markers**, **40,000 fake string-literal decoy markers**, and a **524,320-byte** single-line minified JS bundle (`src/bundle.min.js`).

| Operation | Wall Time | Peak RSS | Verified Assertion |
| :--- | :---: | :---: | :--- |
| `assay lock` | **`0.0951 s`** | `14.78 MiB` | Deterministic Merkle root `a67f66026d832fbe...` |
| Cold `assay check --strict` | **`4.1186 s`** | `19.17 MiB` | `exit 0` (0 findings) |
| Warm `assay check --strict` (median of 3) | **`0.3803 s`** | `16.64 MiB` | **`10.83×`** speedup over cold run · `exit 0` |
| `assay trace --json` | **`0.3229 s`** | `18.68 MiB` | `4,000` markers · **`0`** decoy hits · `bundle.min.js` skipped |
| Read-only cache `assay check --strict` | — | — | `chmod a-w .assay/cache` -> **`exit 0`** |

### Suite 3 — 8× Concurrent `assay lock` Crash-Safety

- Launched **8 simultaneous `assay lock` processes** against the 2,000-requirement repository.
- Result: **8 succeeded (`exit 0`)**, **`0` corrupted writes**, and post-run `spec.lock.json` matched the exact pre-run Merkle root.

### Suite 4 — Security Guards (`AS-E040`, `AS-E002`, `AS-E042`, Bundle Tamper)

- **Symlink Escape (`AS-E040`):** Added `src/escape.rs -> /etc/passwd` alongside valid `src/good.rs`. Verified `assay check --strict --format json` returned **`exit 1`**, emitted `AsE040` `Blocker`, and **still traced `src/good.rs`** without aborting sibling files.
- **Duplicate Requirement ID (`AS-E002`):** Verified `assay lock` rejects duplicate IDs with **`exit 3`**.
- **Gate Hardening (`AS-E042`):** Verified `assay gate` without `--allow-exec` exits **`4`**, and `assay gate --allow-exec --exe sh --arg -c --arg "echo pwn"` is blocked with **`exit 4`**.
- **Offline Bundle Tamper:** Exported `.tar.gz` verified cleanly (`exit 0`); mutating 1 byte inside `spec.lock.json` caused `assay verify-bundle` to fail with **`exit 1`**.

### Suite 5 — Hostile Renderer Stress (XSS, Pipes, Emojis & Secret Redaction)

Generated 150 unimplemented requirements (300+ findings) embedding `<script>alert(...)</script>`, `<img src=x onerror=alert(1)>`, Markdown table pipes, emojis, and synthetic AWS/GitHub/Bearer token patterns:

| Format | Exit Code | Output Size | `stderr` | `--output` `stdout` | Secret Leaks | Extra Verification |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `json` | `1` | `138,745 B` | `0 B` | `0 B` | **0** | Valid canonical JSON |
| `sarif` | `1` | `92,554 B` | `0 B` | `0 B` | **0** | Valid SARIF `2.1.0` |
| `html` | `1` | `76,947 B` | `0 B` | `0 B` | **0** | `0` `<script>` / `onerror=` · strict CSP |
| `markdown` | `1` | `51,415 B` | `0 B` | `0 B` | **0** | Escaped pipes · intact tables |

### Suite 6 — Live Read-Only MCP Protocol (`assay mcp --token-budget 500`)

Ran a live JSON-RPC 2.0 `stdio` session against the 194,167-LOC mega repository:

| RPC Call | Latency | Token / Size Bound | Verified Assertion |
| :--- | :---: | :---: | :--- |
| `initialize` | **`3.93 ms`** | — | Protocol `2024-11-05` handshake |
| `assay_status` | **`33.23 ms`** | — | `allow_mutate = false` enforced |
| `assay_get_contract` (`cursor=0`) | **`34.36 ms`** | `477 <= 500` tokens | Bounded page |
| `assay_trace` (`cursor=0`) | **`285.16 ms`** | `490 <= 500` tokens (`2,066 B`) | Warm `TraceCache` hit |
| `assay_trace` (`cursor=next`) | **`289.44 ms`** | `490 <= 500` tokens | Deterministic cursor advance |
| `assay_check` | **`360.21 ms`** | — | `verdict = PASS` on 2,000 reqs |
