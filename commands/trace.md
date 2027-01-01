---
description: Audit spec-to-code AST comment trace coverage and list requirements missing impl or verify markers
allowed-tools: mcp__assay__assay_get_contract mcp__assay__assay_trace
---

Audit AST comment-only trace coverage across the repository:

1. Call `assay_get_contract` to collect active requirement IDs (filter by `$ARGUMENTS` if a specific requirement ID or prefix was given).
2. Call `assay_trace` (passing `rule_id` if a single ID was given, otherwise paginating cleanly with `cursor` and `token_budget: 1500`).
3. Present a concise coverage report showing:
   - Requirements with both `impl` and `verify` comment markers.
   - Requirements missing `impl`, missing `verify`, or missing both.
4. Remind that trace markers (`// assay[impl REQ-ID]`, `// assay[verify REQ-ID]`) must live strictly in language comments bound directly to real declarations, and `verify` markers must bind to a test containing an assertion (`AS-E031`)—never in string literals, detached comments, or empty stubs.
