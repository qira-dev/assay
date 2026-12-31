---
description: Run strict assay verification, explain every AS-E* blocker, and pinpoint exact file/line fixes
allowed-tools: mcp__assay__assay_check mcp__assay__assay_explain_code Bash Read
---

Run deterministic verification on the current repository:

1. Call `assay_check` via MCP (or run `assay check --strict --format json` if CLI flags such as `--staged` or `--base` were specified in `$ARGUMENTS`).
2. Report the **exact** `verdict` (`PASS` / `FAIL` / `INCONCLUSIVE`) and `exit_code` verbatim from tool output.
3. If any findings exist:
   - Call `assay_explain_code` for each unique `AS-E*` error code.
   - Group findings by file/line and state the concrete root-cause fix.
   - Never suggest hand-editing `spec.lock.json`, adding fake markers to stubs, or passing `--allow-relax` without explicit user approval.
4. Only report `PASS` if the tool returned `exit_code == 0`.
