#!/usr/bin/env python3
"""
Fail-closed Stop verification gate for assay-governed repositories.

Behavior:
- Immediately exits 0 if `stop_hook_active` is true (prevents infinite Stop-hook loops).
- Immediately exits 0 (no-op) when no `assay.toml` exists in the workspace hierarchy.
- When `assay.toml` exists:
  - Fails closed (`decision: "block"`) if `assay` binary is missing on PATH.
  - Runs `assay check --strict --format json`.
  - Exits 0 silently if verdict is PASS (`exit 0`).
  - Blocks (`decision: "block"`) with exact verdict, exit code, and top AS-E* findings otherwise.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def find_assay_root(start: Path) -> Path | None:
    cur = start.resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / "assay.toml").is_file():
            return candidate
    return None


def block(reason: str) -> int:
    sys.stdout.write(json.dumps({"decision": "block", "reason": reason}))
    return 0


def main() -> int:
    raw = sys.stdin.read().strip()
    event = {}
    if raw:
        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            event = {}

    # Loop guard: never trap the agent in an infinite Stop-hook cycle.
    if event.get("stop_hook_active") is True:
        return 0

    cwd = Path(event.get("cwd") or os.getcwd())
    assay_root = find_assay_root(cwd)
    if assay_root is None:
        return 0

    assay_bin = shutil.which("assay")
    if not assay_bin:
        return block(
            "assay.toml is present in this repository, but `assay` is not installed on PATH. "
            "Install assay (see INSTALL.md) and run `assay check --strict` before finishing."
        )

    try:
        proc = subprocess.run(
            [assay_bin, "check", "--strict", "--format", "json"],
            cwd=str(assay_root),
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return block(
            "`assay check --strict` timed out after 25s. Run `assay check --strict` manually and resolve any blockers."
        )

    if proc.returncode == 0:
        return 0

    summary_lines = []
    if proc.stdout.strip():
        try:
            data = json.loads(proc.stdout)
            findings = data.get("findings") or []
            for f in findings[:5]:
                code = f.get("code", "UNKNOWN")
                msg = f.get("message", "")
                span = f.get("span") or {}
                loc = f" ({span.get('file')}:{span.get('line')})" if span.get("file") else ""
                summary_lines.append(f"- [{code}]{loc} {msg}")
            if len(findings) > 5:
                summary_lines.append(f"- ... and {len(findings) - 5} more findings")
        except json.JSONDecodeError:
            summary_lines.append(proc.stdout.strip()[:400])
    elif proc.stderr.strip():
        summary_lines.append(proc.stderr.strip()[:400])

    details = "\n".join(summary_lines) if summary_lines else "No diagnostic details returned."
    return block(
        f"`assay check --strict` failed (exit {proc.returncode}). "
        f"Resolve the following blockers before finishing (never weaken FORBID rules or hand-edit spec.lock.json):\n{details}"
    )


if __name__ == "__main__":
    raise SystemExit(main())
