# `assay` Error Code Registry (`AS-E001`–`AS-E044`)

Every diagnostic emitted by `assay` maps to a stable error code in this registry.

## `AS-E001`–`AS-E009` — Spec Parse & Syntax

| Code | Meaning |
|---|---|
| `AS-E001` | Invalid UTF-8 or oversized input |
| `AS-E002` | Duplicate requirement ID |
| `AS-E003` | Invalid requirement ID format |
| `AS-E004` | Malformed TOML/YAML specification |
| `AS-E005` | EARS ambiguity violation |

## `AS-E010`–`AS-E019` — Lock, Tombstone & Tamper

| Code | Meaning |
|---|---|
| `AS-E010` | Lock hash mismatch |
| `AS-E011` | Reused tombstone ID |
| `AS-E012` | Unsupported `lock_schema_version` |
| `AS-E013` | Unauthorized `FORBID` / budget relaxation |
| `AS-E014` | Silent `.specignore` change |

## `AS-E020`–`AS-E029` — Trace, Drift & Quality

| Code | Meaning |
|---|---|
| `AS-E020` | Missing `impl` trace |
| `AS-E021` | Missing `verify` trace |
| `AS-E022` | `STALE` content hash |
| `AS-E023` | `STALE_TOMBSTONE` reference |
| `AS-E024` | Cross-doc numeric/unit mismatch |
| `AS-E025` | Glossary synonym drift |
| `AS-E026` | Broken doc link or anchor |
| `AS-E027` | Architecture import violation |
| `AS-E028` | Untagged public surface (`SCOPE_CREEP`) |

## `AS-E030`–`AS-E039` — Evidence, Holdout & Waiver

| Code | Meaning |
|---|---|
| `AS-E030` | Skipped or ignored test |
| `AS-E031` | Zero-assertion test |
| `AS-E032` | Vanished evidence regression |
| `AS-E033` | `SELF_VERIFIED` critical rule |
| `AS-E034` | Holdout hash changed or retry cap exceeded |
| `AS-E035` | Holdout leak canary triggered |
| `AS-E036` | Expired waiver |
| `AS-E037` | Claim-without-log mismatch |
| `AS-E038` | Quantitative budget regression |

## `AS-E040`–`AS-E049` — Security & System

| Code | Meaning |
|---|---|
| `AS-E040` | Path traversal or symlink escape |
| `AS-E041` | Secret detected and redacted |
| `AS-E042` | Shell wrapper rejected |
| `AS-E043` | Plugin timeout or protocol error |
| `AS-E044` | `FORBID` invariant violated |
