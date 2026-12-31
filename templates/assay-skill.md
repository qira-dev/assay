# Assay Verification Skill Template

Use `assay` before claiming any milestone or PR is complete:

1. Call `assay_get_contract` via `assay mcp` (or run `assay check`) to inspect `FORBID` and `WONT_HAVE` rules first.
2. Add trace markers (`// assay[impl REQ-001]`, `// assay[verify REQ-001]`) in comments — never in string literals.
3. Run `assay lock` when updating specs, and `assay check --strict` before committing.
4. Never weaken `FORBID`, `WONT_HAVE`, tombstones, or budgets without explicit owner approval (`--allow-relax --reason`).
