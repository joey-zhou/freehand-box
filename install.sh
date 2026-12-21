#!/usr/bin/env sh
# One-line static binary installer for freehand-box (macOS / Linux, x86_64 & arm64)
set -eu

REPO="joey-zhou/freehand-box"
INSTALL_DIR="${FREEHAND_BOX_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${FREEHAND_BOX_VERSION:-latest}"

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
        *) echo "[freehand-box] Unsupported Linux architecture: $arch" >&2; exit 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64|aarch64) echo "aarch64-apple-darwin" ;;
        x86_64) echo "x86_64-apple-darwin" ;;
        *) echo "[freehand-box] Unsupported macOS architecture: $arch" >&2; exit 1 ;;
      esac
      ;;
    *)
      echo "[freehand-box] Unsupported OS: $os (on Windows, use install.ps1)" >&2
      exit 1
      ;;
  esac
}

resolve_tag() {
  if [ "$VERSION" != "latest" ]; then
    echo "$VERSION"
    return
  fi
  tag="$(curl -fsSL --connect-timeout 10 --max-time 30 \
    "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$tag" ]; then
    echo "[freehand-box] Failed to resolve latest release tag from GitHub." >&2
    exit 1
  fi
  echo "$tag"
}

TARGET="$(detect_target)"
TAG="$(resolve_tag)"
ARCHIVE="freehand-box-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[freehand-box] Downloading ${ARCHIVE}..."
curl -fsSL --connect-timeout 10 --max-time 60 "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"

echo "[freehand-box] Verifying SHA-256 checksum..."
curl -fsSL --connect-timeout 10 --max-time 30 "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"
EXPECTED="$(grep " ${ARCHIVE}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "[freehand-box] Checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt (fail-closed)." >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "[freehand-box] Neither sha256sum nor shasum found to verify download (fail-closed)." >&2
  exit 1
fi
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "[freehand-box] SHA-256 mismatch! expected=${EXPECTED} actual=${ACTUAL}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
install -m 755 "${TMP_DIR}/freehand-box" "${INSTALL_DIR}/freehand-box"

echo "[freehand-box] Installed to ${INSTALL_DIR}/freehand-box"
"${INSTALL_DIR}/freehand-box" --version

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "[freehand-box] Add to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

echo "[freehand-box] Run 'freehand-box doctor --probe-pty' to verify native PTY and OS kernel sandbox."
