---
description: Inspect semantic spec drift against spec.lock.json and flag any FORBID relaxation or tombstone reuse
allowed-tools: mcp__assay__assay_diff mcp__assay__assay_explain_code
---

Inspect specification drift against `spec.lock.json`:

1. Call `assay_diff` to compare current parsed specifications against the locked RFC-8785 Merkle manifest.
2. Categorize all changes cleanly: added requirements, modified statements, removed/tombstoned IDs (`AS-E011`), and any `FORBID`/`WONT_HAVE`/criticality/lifecycle/`gate_ids`/`assay.toml`/`.specignore` relaxations (`AS-E013`/`AS-E014`).
3. If any relaxation or tombstone conflict appears, call `assay_explain_code` and explicitly ask the user for approval before taking any action—never run `--allow-relax` or hand-edit `spec.lock.json` unilaterally.
