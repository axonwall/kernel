#!/usr/bin/env bash
set -euo pipefail

# Generate .sha256 and OpenSSL RSA-SHA256 .sha256.sig sidecars for all release
# artifacts in a directory and verify every signature against keys/release-signing/*.pub.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIR=""
KEY_FILE=""
PUB_FILE="${REPO_ROOT}/keys/release-signing/kernel-release-signing.pub"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) DIR="$2"; shift 2 ;;
    --key) KEY_FILE="$2"; shift 2 ;;
    --pub) PUB_FILE="$2"; shift 2 ;;
    *) echo "[!] Unknown option: $1" >&2; exit 1 ;;
  esac
done

[[ -d "${DIR}" ]] || { echo "[!] Missing --dir: ${DIR}" >&2; exit 1; }
[[ -f "${KEY_FILE}" ]] || { echo "[!] Missing --key: ${KEY_FILE}" >&2; exit 1; }
[[ -f "${PUB_FILE}" ]] || { echo "[!] Missing --pub: ${PUB_FILE}" >&2; exit 1; }

cd "${DIR}"
shopt -s nullglob
count=0
for f in *.deb *.efi *.cpio.gz *.resolved.config *.kernel.config *.manifest.json; do
  [[ -f "$f" ]] || continue
  sha256sum "$f" > "${f}.sha256"
  openssl dgst -sha256 -sign "${KEY_FILE}" -out "${f}.sha256.sig" "${f}.sha256"
  openssl dgst -sha256 -verify "${PUB_FILE}" -signature "${f}.sha256.sig" "${f}.sha256" >/dev/null
  count=$((count + 1))
done
echo "[✓] Signed and verified ${count} artifact(s) in ${DIR}"
