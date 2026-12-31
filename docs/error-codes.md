# `assay` Error Code Registry (`AS-E001`–`AS-E044` + `RESERVED`)

Every diagnostic emitted by `assay` maps to a stable error code in this registry. Deprecated codes are tombstoned and never reassigned.

## `AS-E001`–`AS-E009` — Spec Parse & Syntax

| Code | Meaning |
|---|---|
| `AS-E001` | Invalid UTF-8, UTF-16/UTF-32 input, or oversized file (`> max_file_bytes`) |
| `AS-E002` | Duplicate requirement ID (including across Markdown and TOML/YAML) |
| `AS-E003` | Invalid requirement ID format (must match strict ASCII `^[A-Z][A-Z0-9]{1,11}-[0-9]{3,6}$`) |
| `AS-E004` | Malformed TOML/YAML specification (or YAML depth/alias/custom-tag violation) |
| `AS-E005` | EARS ambiguity violation |
| `AS-E006`–`AS-E009` | `RESERVED` |

## `AS-E010`–`AS-E019` — Lock, Tombstone & Tamper

| Code | Meaning |
|---|---|
| `AS-E010` | Lock hash mismatch |
| `AS-E011` | Reused tombstone ID |
| `AS-E012` | Unsupported `lock_schema_version` |
| `AS-E013` | Unauthorized `FORBID` / budget relaxation |
| `AS-E014` | Silent `.specignore` change |
| `AS-E015`–`AS-E019` | `RESERVED` |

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
| `AS-E029` | `RESERVED` |

## `AS-E030`–`AS-E039` — Evidence, Holdout & Waiver

| Code | Meaning |
|---|---|
| `AS-E030` | Skipped or ignored test |
| `AS-E031` | Zero-assertion test |
| `AS-E032` | Vanished evidence regression |
| `AS-E033` | `SELF_VERIFIED` critical rule |
| `AS-E034` | Holdout hash changed or retry cap exceeded |
| `AS-E035` | Holdout leak canary triggered |
| `AS-E036` | Expired waiver (`EXIT_USAGE_OR_WAIVER = 4`) |
| `AS-E037` | Claim-without-log mismatch |
| `AS-E038` | Quantitative budget regression |
| `AS-E039` | `RESERVED` |

## `AS-E040`–`AS-E049` — Security & System

| Code | Meaning |
|---|---|
| `AS-E040` | Path traversal, null byte, symlink escape, or non-regular file |
| `AS-E041` | Secret detected and redacted |
| `AS-E042` | Shell wrapper rejected |
| `AS-E043` | Plugin timeout or protocol error |
| `AS-E044` | `FORBID` invariant violated |
| `AS-E045`–`AS-E049` | `RESERVED` |
