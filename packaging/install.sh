#!/usr/bin/env sh
# POSIX sh installer for assay — verifies SHA256SUMS, defaults to ~/.local/bin, zero sudo.
set -eu

REPO="qira-dev/assay"
VERSION="${ASSAY_VERSION:-v1.8.0}"
INSTALL_DIR="${ASSAY_INSTALL_DIR:-$HOME/.local/bin}"
BASE_URL="${ASSAY_BASE_URL:-https://github.com/$REPO/releases/download/$VERSION}"

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
        *) echo "Unsupported Linux arch: $arch" >&2; exit 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64) echo "x86_64-apple-darwin" ;;
        arm64) echo "aarch64-apple-darwin" ;;
        *) echo "Unsupported macOS arch: $arch" >&2; exit 1 ;;
      esac
      ;;
    *)
      echo "Unsupported OS: $os (use the Windows .zip release on Windows)" >&2
      exit 1
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

fetch() {
  src="$1"
  dst="$2"
  case "$src" in
    file://*)
      cp "${src#file://}" "$dst"
      ;;
    *)
      if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 -fsSL "$src" -o "$dst"
      elif command -v wget >/dev/null 2>&1; then
        wget --https-only --secure-protocol=TLSv1_2 -qO "$dst" "$src"
      else
        echo "error: neither curl nor wget found" >&2
        exit 1
      fi
      ;;
  esac
}

TARGET=$(detect_target)
ARCHIVE="assay-${VERSION}-${TARGET}.tar.gz"
TMPDIR_WORK=$(mktemp -d)
trap 'rm -rf "$TMPDIR_WORK"' EXIT

echo "Downloading ${ARCHIVE} and SHA256SUMS from ${BASE_URL}..."
fetch "${BASE_URL}/${ARCHIVE}" "${TMPDIR_WORK}/${ARCHIVE}"
fetch "${BASE_URL}/SHA256SUMS" "${TMPDIR_WORK}/SHA256SUMS"

EXPECTED=$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) {print $1; exit}' "${TMPDIR_WORK}/SHA256SUMS")
if [ -z "$EXPECTED" ]; then
  echo "error: ${ARCHIVE} not found in SHA256SUMS" >&2
  exit 1
fi

ACTUAL=$(sha256_file "${TMPDIR_WORK}/${ARCHIVE}")
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED}, got ${ACTUAL})" >&2
  exit 1
fi

tar -xzf "${TMPDIR_WORK}/${ARCHIVE}" -C "${TMPDIR_WORK}"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMPDIR_WORK}/assay" "${INSTALL_DIR}/assay"

echo "Installed assay (${VERSION}) to ${INSTALL_DIR}/assay"
echo "Verify with: ${INSTALL_DIR}/assay --version"
