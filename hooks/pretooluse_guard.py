#!/usr/bin/env python3
"""
PreToolUse anti-tamper guard for assay-governed repositories.

Behavior:
- No-op (exit 0, empty stdout) when no `assay.toml` exists in the workspace hierarchy.
- When `assay.toml` exists:
  - Denies direct file edits to `spec.lock.json` or `.specignore`.
  - Denies Bash commands that invoke `--allow-relax`, bypass Git hooks via `--no-verify`,
    or directly overwrite/delete `spec.lock.json` or `.specignore`.
- Never auto-approves; returns empty stdout + exit 0 when no rule is violated.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path


def find_assay_root(start: Path) -> Path | None:
    cur = start.resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / "assay.toml").is_file():
            return candidate
    return None


def deny(reason: str) -> int:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(payload))
    return 0


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    try:
        event = json.loads(raw)
    except json.JSONDecodeError:
        return 0

    cwd = Path(event.get("cwd") or os.getcwd())
    if find_assay_root(cwd) is None:
        return 0

    tool_name = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        return 0

    if tool_name in ("Edit", "Write", "MultiEdit"):
        file_path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        basename = Path(file_path).name if file_path else ""
        if basename == "spec.lock.json":
            return deny(
                "Direct edits to `spec.lock.json` are blocked by assay PreToolUse guard. "
                "Update spec files instead and run `assay lock` to regenerate the RFC-8785 Merkle lockfile."
            )
        if basename == ".specignore":
            return deny(
                "Direct edits to `.specignore` are blocked by assay PreToolUse guard because "
                "ignoring paths can weaken verification coverage (AS-E014). Ask the user for explicit approval first."
            )

    if tool_name == "Bash":
        cmd = str(tool_input.get("command") or "")
        if re.search(r"(?:^|\s)--allow-relax(?:\s|=|$)", cmd):
            return deny(
                "Running `--allow-relax` weakens FORBID/WONT_HAVE constraints (AS-E013) and is blocked "
                "by assay PreToolUse guard. Ask the user for explicit approval before relaxing specifications."
            )
        if re.search(r"\bgit\s+commit\b.*(?:^|\s)--no-verify(?:\s|$)", cmd):
            return deny(
                "Bypassing pre-commit verification with `git commit --no-verify` is blocked in an "
                "assay-governed repository. Fix the failing check instead."
            )
        if re.search(
            r"(?:>|>>|\bsed\s+-i\b|\btee\b|\brm\b|\bmv\b|\bcp\b|\btruncate\b|\bperl\s+-i\b|\bpython3?\s+-c\b|\bnode\s+-e\b).*?(?:spec\.lock\.json|\.specignore)",
            cmd,
        ):
            return deny(
                "Direct shell mutation of `spec.lock.json` or `.specignore` is blocked by assay PreToolUse guard. "
                "Use `assay lock` for lockfile updates or ask the user for explicit approval."
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
