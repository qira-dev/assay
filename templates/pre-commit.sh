#!/usr/bin/env sh
# Assay fail-closed pre-commit hook template (POSIX sh).
set -eu

if ! command -v assay >/dev/null 2>&1; then
  echo "error: assay binary not found on PATH; failing closed. Install assay (see INSTALL.md) before committing." >&2
  exit 1
fi

assay check --staged --strict
