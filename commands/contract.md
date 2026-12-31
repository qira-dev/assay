---
description: Load active assay specification contract (FORBID and WONT_HAVE rules first) before editing code
allowed-tools: mcp__assay__assay_get_contract mcp__assay__assay_status
---

Load the active `assay` specification contract for the current repository:

1. Call `assay_status` to confirm workspace root, lock status, and read-only policy (`allow_mutate: false`).
2. Call `assay_get_contract` with `cursor: 0` and `token_budget: 1500`, following `next_cursor` if needed to inspect all `FORBID`, `WONT_HAVE`, and relevant `MUST` requirements.
3. Summarize the binding constraints concisely:
   - List all `FORBID` and `WONT_HAVE` prohibitions first.
   - List active `MUST` requirements relevant to the current task (`$ARGUMENTS` if provided).
4. Do not modify any files or weaken any constraints during this command.
