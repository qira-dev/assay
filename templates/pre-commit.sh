#!/usr/bin/env sh
# Assay pre-commit hook template (POSIX sh).
set -eu

if ! command -v assay >/dev/null 2>&1; then
  echo "assay binary not found on PATH; skipping pre-commit check." >&2
  exit 0
fi

assay check --staged --strict
