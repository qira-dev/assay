---
name: assay
description: Deterministic spec-to-code verification workflow for assay-governed repositories. Use before editing code, updating specs, or claiming any task/PR complete whenever `assay.toml` is present.
license: MIT OR Apache-2.0
compatibility: Works with Claude Code, Cursor, Codex, Windsurf, and any MCP-capable coding agent with `assay` CLI on PATH.
allowed-tools: mcp__assay__assay_get_contract mcp__assay__assay_check mcp__assay__assay_trace mcp__assay__assay_diff mcp__assay__assay_explain_code mcp__assay__assay_status Bash Read
---

# `assay` Verification Protocol

Use this workflow in any repository containing `assay.toml`. Never guess verdicts or rely on memory.

## Mandatory 4-Step Order

1. **Read the Contract First:** Call `assay_get_contract(cursor=0, token_budget=1500)` before writing or modifying code. Inspect `FORBID` and `WONT_HAVE` rules first; follow `next_cursor` until all relevant rules are read.
2. **Implement with Comment-Only Trace Markers:** Tag implementations and tests strictly inside language comments (`//`, `#`, `/* */`)—never inside string literals:
   - `// assay[impl REQ-ID]` directly above the implementing declaration
   - `// assay[verify REQ-ID]` directly above a real test declaration containing an assertion (detached or assertion-less `verify` markers fail with `AS-E031`)
3. **Lock Spec Changes Properly:** If specifications under `specs/` changed, run `assay lock` (never hand-edit `spec.lock.json`) and check `assay_diff` to confirm no unintended drift or relaxation (`assay lock` blocks unauthorized relaxations with exit `4` and preserves existing waivers).
4. **Verify Before Claiming Done:** Run `assay_check` (or `assay check --strict`). Report the exact exit code and verdict from fresh tool output.

## Non-Negotiable Anti-Lie & Anti-Tamper Invariants

- **Never claim `PASS` without fresh tool proof:** Only report `PASS` after `assay_check` or `assay check --strict` returns `exit 0` on the current working tree.
- **Never fake trace markers:** Do not place `assay[impl ...]` or `assay[verify ...]` on stubbed, dead, or empty functions just to silence `AS-E020`/`AS-E021`.
- **Never hand-edit `spec.lock.json`:** Always regenerate it via `assay lock`.
- **Never weaken specs or ignore paths unilaterally:** Never pass `--allow-relax`, edit `.specignore`, mutate `spec.lock.json` via symlinks or shell redirections, or pass `git commit --no-verify` / `-n` without explicit user approval (enforced by `assay hook pretooluse`).
- **Never guess holdout checks:** Holdout evidence is intentionally hidden from MCP; fix the real specification contract.

## Exit Code Action Table

| Exit | Verdict | Required Action |
| :---: | :--- | :--- |
| `0` | `PASS` | Safe to report completion with exact tool output. |
| `1` | `FAIL` | Call `assay_explain_code` on each `AS-E*` code and fix the underlying code/spec/path issue. |
| `2` | `INCONCLUSIVE` | Gather missing evidence (e.g., required OS runs or Git context); do not report `PASS`. |
| `3` | `SpecError` | Fix malformed spec syntax, duplicate IDs (`AS-E002`), or invalid lockfile (`AS-E012`), then re-run `assay lock`. |
| `4` | `UsageOrWaiver` | Unauthorized relaxation (`AS-E013`/`AS-E014`), expired UTC waiver (`AS-E036`), or missing `--allow-exec`; ask the user before proceeding. |
| `5` | `Internal` | Advisory lock contention or I/O failure; retry once, then report the exact error to the user. |
