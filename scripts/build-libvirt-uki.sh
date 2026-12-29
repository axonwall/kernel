#!/usr/bin/env bash
set -euo pipefail

# Build Track 2: Stripped Monolithic EluvixOS Libvirt Hosted Edge UKI
# Emits:
#   axonwall-edge-eluvix-libvirt.efi
#   axonwall-edge-sku-vm-virtio.efi (drop-in alias for EluvixOS hostedEdge)
#   axonwall-edge-eluvix-libvirt-initramfs.cpio.gz
#   axonwall-edge-eluvix-libvirt.kernel.config
#   axonwall-edge-eluvix-libvirt.manifest.json
#   eluvix-edge-libvirt-uki_<ver>-<rev>_amd64.deb

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
source "${REPO_ROOT}/configs/kernel-version.env"

OUTPUT_DIR="${REPO_ROOT}/output/libvirt-uki"
AXONWALL_SRC=""
UKI_SIGN_CERT="${REPO_ROOT}/keys/uki-signing/uki-signing.crt"
UKI_SIGN_KEY=""
JOBS="$(nproc)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --axonwall-src) AXONWALL_SRC="$2"; shift 2 ;;
    --uki-sign-cert) UKI_SIGN_CERT="$2"; shift 2 ;;
    --uki-sign-key) UKI_SIGN_KEY="$2"; shift 2 ;;
    --jobs|-j) JOBS="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--output-dir DIR] [--axonwall-src DIR] [--uki-sign-cert PEM] [--uki-sign-key PEM] [--jobs N]"
      exit 0
      ;;
    *) echo "[!] Unknown option: $1" >&2; exit 1 ;;
  esac
done

mkdir -p "${OUTPUT_DIR}" "${REPO_ROOT}/.cache"
UKI_SIGN_CERT="$(readlink -f "${UKI_SIGN_CERT}")"
[[ -f "${UKI_SIGN_CERT}" ]] || { echo "[!] Missing --uki-sign-cert: ${UKI_SIGN_CERT}" >&2; exit 1; }
if [[ -n "${UKI_SIGN_KEY}" ]]; then
  UKI_SIGN_KEY="$(readlink -f "${UKI_SIGN_KEY}")"
  [[ -f "${UKI_SIGN_KEY}" ]] || { echo "[!] Missing --uki-sign-key: ${UKI_SIGN_KEY}" >&2; exit 1; }
  command -v sbsign >/dev/null 2>&1 || { echo "[!] sbsign is required when --uki-sign-key is set" >&2; exit 1; }
fi

for tool in go gcc make flex bison bc pahole cpio gzip xz zstd openssl tar curl dpkg-deb python3; do
  command -v "${tool}" >/dev/null 2>&1 || { echo "[!] Missing build tool: ${tool}" >&2; exit 1; }
done

WORK_DIR="$(mktemp -d /tmp/axonwall-libvirt-uki.XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT

if [[ -z "${AXONWALL_SRC}" ]]; then
  if [[ -d "/home/djehauti/git/axonwall" && -f "/home/djehauti/git/axonwall/go.mod" ]]; then
    AXONWALL_SRC="/home/djehauti/git/axonwall"
  else
    AXONWALL_SRC="${WORK_DIR}/axonwall"
    echo "[+] Cloning axonwall/axonwall@${AXONWALL_SATELLITE_REF}..."
    git clone --depth 1 --branch "${AXONWALL_SATELLITE_REF}" https://github.com/axonwall/axonwall.git "${AXONWALL_SRC}"
  fi
fi

AXONWALL_VER="$(tr -d '[:space:]' < "${AXONWALL_SRC}/VERSION")"
[[ -n "${AXONWALL_VER}" ]] || AXONWALL_VER="${AXONWALL_SATELLITE_REF#v}"
OUTPUT_NAME="axonwall-edge-eluvix-libvirt"
KPKG_VER="${KERNEL_VERSION}-${PKG_REVISION}"

# 1. Build zero-shell static Go PID 1 (/init) with threat_harvester
INITRAMFS_ROOT="${WORK_DIR}/initramfs"
mkdir -p \
  "${INITRAMFS_ROOT}/dev" \
  "${INITRAMFS_ROOT}/proc" \
  "${INITRAMFS_ROOT}/sys" \
  "${INITRAMFS_ROOT}/run" \
  "${INITRAMFS_ROOT}/tmp" \
  "${INITRAMFS_ROOT}/sbin" \
  "${INITRAMFS_ROOT}/etc/axonwall/certs" \
  "${INITRAMFS_ROOT}/etc/ssl/certs" \
  "${INITRAMFS_ROOT}/etc/wireguard"

echo "[+] Compiling static Go PID 1 (/init) from ${AXONWALL_SRC} (v${AXONWALL_VER}, threat_harvester, GOAMD64=v2)..."
(
  cd "${AXONWALL_SRC}"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v2 \
    go build -trimpath -tags threat_harvester \
    -ldflags="-s -w -X main.Version=${AXONWALL_VER}" \
    -o "${INITRAMFS_ROOT}/init" main.go
)
chmod 0755 "${INITRAMFS_ROOT}/init"

if command -v readelf >/dev/null 2>&1 && readelf -l "${INITRAMFS_ROOT}/init" | grep -q "INTERP"; then
  echo "[!] SECURITY VIOLATION: /init is dynamically linked!" >&2
  exit 1
fi

if [[ -f /etc/ssl/certs/ca-certificates.crt ]]; then
  cp /etc/ssl/certs/ca-certificates.crt "${INITRAMFS_ROOT}/etc/ssl/certs/ca-certificates.crt"
fi
cp "${REPO_ROOT}/keys/release-signing/kernel-release-signing.pub" \
   "${INITRAMFS_ROOT}/etc/axonwall/certs/kernel-release-signing.pub"
if [[ -f "${AXONWALL_SRC}/packaging/iso/config/includes.chroot/etc/axonwall/release-signing.pub" ]]; then
  cp "${AXONWALL_SRC}/packaging/iso/config/includes.chroot/etc/axonwall/release-signing.pub" \
     "${INITRAMFS_ROOT}/etc/axonwall/certs/release-signing.pub"
else
  cp "${REPO_ROOT}/keys/release-signing/kernel-release-signing.pub" \
     "${INITRAMFS_ROOT}/etc/axonwall/certs/release-signing.pub"
fi
chmod 0644 "${INITRAMFS_ROOT}"/etc/axonwall/certs/*.pub

if [[ -f "${AXONWALL_SRC}/packaging/debian/lockdown.nft" ]]; then
  cp "${AXONWALL_SRC}/packaging/debian/lockdown.nft" "${INITRAMFS_ROOT}/etc/nftables.conf"
fi

cat > "${INITRAMFS_ROOT}/etc/axonwall/sku-profile" <<EOF
SKU=sku-eluvix-libvirt
ARCH=amd64
GOAMD64=v2
VERSION=${AXONWALL_VER}
KERNEL_VERSION=${KERNEL_VERSION}
BUILD_NAME=${OUTPUT_NAME}
EOF

MANIFEST_OUT="${OUTPUT_DIR}/${OUTPUT_NAME}.manifest.json"
python3 - "${INITRAMFS_ROOT}/etc/axonwall/uki-manifest.json" "${MANIFEST_OUT}" "${AXONWALL_VER}" "${KERNEL_VERSION}" "${KPKG_VER}" "${OUTPUT_NAME}" <<'PY'
import datetime, json, sys
in_path, out_path, ax_ver, kver, kpkg_ver, bname = sys.argv[1:7]
manifest = {
    "schemaVersion": 1,
    "sku": "sku-eluvix-libvirt",
    "arch": "amd64",
    "version": ax_ver,
    "kernelVersion": kver,
    "packageVersion": kpkg_ver,
    "buildName": bname,
    "builtAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "features": ["threat-harvester", "ebpf-btf", "virtio-libvirt", "fw-cfg"],
    "plugins": ["ebpf-threat-harvester"],
    "binaries": [],
    "services": [],
}
for p in (in_path, out_path):
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
PY

if find "${INITRAMFS_ROOT}" \( -type f -o -type l \) \( -name sh -o -name bash -o -name busybox -o -name dash -o -name ash -o -name zsh \) | grep -q .; then
  echo "[!] SECURITY VIOLATION: Shell binary detected in zero-shell UKI initramfs!" >&2
  exit 1
fi

INITRAMFS_OUT="${OUTPUT_DIR}/${OUTPUT_NAME}-initramfs.cpio.gz"
echo "[+] Packing zero-shell initramfs: ${INITRAMFS_OUT}..."
(
  cd "${INITRAMFS_ROOT}"
  {
    python3 - <<'PY'
import sys
def cpio_entry(name, mode, rdev_maj=0, rdev_min=0):
    nb = name.encode("ascii") + b"\x00"
    nlink = 2 if (mode & 0o170000) == 0o040000 else 1
    hdr = f"070701{0:08x}{mode:08x}{0:08x}{0:08x}{nlink:08x}{0:08x}{0:08x}{0:08x}{0:08x}{rdev_maj:08x}{rdev_min:08x}{len(nb):08x}{0:08x}".encode("ascii")
    rec = hdr + nb
    if len(rec) % 4:
        rec += b"\x00" * (4 - len(rec) % 4)
    return rec
sys.stdout.buffer.write(b"".join([
    cpio_entry("dev", 0o040755),
    cpio_entry("dev/console", 0o020600, 5, 1),
    cpio_entry("dev/null", 0o020666, 1, 3),
    cpio_entry("TRAILER!!!", 0, 0, 0),
]))
PY
    find . -print0 | cpio --null -o --format=newc --owner=0:0 2>/dev/null
  } | gzip -9 > "${INITRAMFS_OUT}"
)

# 2. Fetch & extract verified Linux kernel tarball
TARBALL="${REPO_ROOT}/.cache/linux-${KERNEL_VERSION}.tar.xz"
if [[ ! -f "${TARBALL}" ]]; then
  MAJOR_X="${KERNEL_VERSION%%.*}"
  echo "[+] Downloading Linux ${KERNEL_VERSION} LTS..."
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    -o "${TARBALL}" "https://cdn.kernel.org/pub/linux/kernel/v${MAJOR_X}.x/linux-${KERNEL_VERSION}.tar.xz"
fi
echo "${KERNEL_SHA256}  ${TARBALL}" | sha256sum -c -
tar -xf "${TARBALL}" -C "${WORK_DIR}"
KSRC="${WORK_DIR}/linux-${KERNEL_VERSION}"

# 3. Merge monolithic tinyconfig + base + sku-eluvix-libvirt
MERGED_KCONFIG="${OUTPUT_DIR}/${OUTPUT_NAME}.kernel.config"
DEFAULT_CMDLINE="quiet lsm=lockdown,yama,integrity,bpf console=ttyS0,115200 console=tty0 axonwall.sku=sku-eluvix-libvirt"
cat \
  "${REPO_ROOT}/configs/libvirt-uki/base-hardened-ngfw.config" \
  "${REPO_ROOT}/configs/libvirt-uki/sku-eluvix-libvirt.config" > "${MERGED_KCONFIG}"
cat >> "${MERGED_KCONFIG}" <<EOF

# Baked-in UKI Initramfs & Command Line
CONFIG_BLK_DEV_INITRD=y
CONFIG_INITRAMFS_SOURCE="${INITRAMFS_OUT}"
CONFIG_INITRAMFS_ROOT_UID=0
CONFIG_INITRAMFS_ROOT_GID=0
CONFIG_RD_GZIP=y
CONFIG_INITRAMFS_COMPRESSION_GZIP=y
CONFIG_CMDLINE_BOOL=y
CONFIG_CMDLINE="${DEFAULT_CMDLINE}"
CONFIG_SYSTEM_TRUSTED_KEYS="${UKI_SIGN_CERT}"
EOF

if grep -qE '^CONFIG_[A-Z0-9_]+=m$' "${MERGED_KCONFIG}"; then
  echo "[!] SECURITY VIOLATION: Loadable module (=m) in monolithic UKI config!" >&2
  exit 1
fi

echo "[+] Configuring stripped monolithic kernel (tinyconfig + sku-eluvix-libvirt)..."
make -C "${KSRC}" ARCH=x86_64 tinyconfig >/dev/null
ARCH=x86_64 KCONFIG_CONFIG="${KSRC}/.config" "${KSRC}/scripts/kconfig/merge_config.sh" -m "${KSRC}/.config" "${MERGED_KCONFIG}" >/dev/null
make -C "${KSRC}" ARCH=x86_64 olddefconfig >/dev/null

REQUIRED_SYMS=(
  "CONFIG_64BIT=y"
  "CONFIG_EFI_STUB=y"
  "CONFIG_BLK_DEV_INITRD=y"
  "CONFIG_KVM_GUEST=y"
  "CONFIG_VIRTIO_NET=y"
  "CONFIG_VIRTIO_BLK=y"
  "CONFIG_FW_CFG_SYSFS=y"
  "CONFIG_I6300ESB_WDT=y"
  "CONFIG_NF_TABLES=y"
  "CONFIG_NFT_FLOW_OFFLOAD=y"
  "CONFIG_WIREGUARD=y"
  "CONFIG_KEXEC_FILE=y"
  "CONFIG_KEXEC_SIG=y"
  "CONFIG_KEXEC_SIG_FORCE=y"
  "CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y"
  "CONFIG_SIGNED_PE_FILE_VERIFICATION=y"
  "CONFIG_SYSTEM_TRUSTED_KEYRING=y"
)
for sym in "${REQUIRED_SYMS[@]}"; do
  if ! grep -qFx "${sym}" "${KSRC}/.config"; then
    echo "[!] KCONFIG INVARIANT FAILED after olddefconfig: missing ${sym}" >&2
    exit 1
  fi
done
if grep -qE '^CONFIG_MODULES=y$' "${KSRC}/.config"; then
  echo "[!] SECURITY VIOLATION: CONFIG_MODULES=y enabled in monolithic UKI!" >&2
  exit 1
fi

echo "[+] Compiling Track 2 (eluvix-libvirt-uki) bzImage with -j${JOBS}..."
make -C "${KSRC}" ARCH=x86_64 -j"${JOBS}" KCFLAGS="-O2 -march=x86-64-v2" bzImage

UKI_OUT="${OUTPUT_DIR}/${OUTPUT_NAME}.efi"
cp "${KSRC}/arch/x86/boot/bzImage" "${UKI_OUT}"
if [[ -n "${UKI_SIGN_KEY}" ]]; then
  echo "[+] PE-signing ${UKI_OUT}..."
  sbsign --key "${UKI_SIGN_KEY}" --cert "${UKI_SIGN_CERT}" --output "${UKI_OUT}.signed" "${UKI_OUT}"
  sbverify --cert "${UKI_SIGN_CERT}" "${UKI_OUT}.signed"
  mv -f "${UKI_OUT}.signed" "${UKI_OUT}"
fi
cp -f "${UKI_OUT}" "${OUTPUT_DIR}/axonwall-edge-sku-vm-virtio.efi"

# Build drop-in Debian wrapper package eluvix-edge-libvirt-uki
DEB_ROOT="${WORK_DIR}/eluvix-edge-libvirt-uki"
mkdir -p "${DEB_ROOT}/DEBIAN" "${DEB_ROOT}/usr/share/eluvixos/edge-uki"
cp "${UKI_OUT}" "${DEB_ROOT}/usr/share/eluvixos/edge-uki/axonwall-edge-eluvix-libvirt.efi"
cp "${OUTPUT_DIR}/axonwall-edge-sku-vm-virtio.efi" "${DEB_ROOT}/usr/share/eluvixos/edge-uki/axonwall-edge-sku-vm-virtio.efi"
cp "${MANIFEST_OUT}" "${DEB_ROOT}/usr/share/eluvixos/edge-uki/axonwall-edge-eluvix-libvirt.manifest.json"
cp "${REPO_ROOT}/keys/uki-signing/uki-signing.crt" "${DEB_ROOT}/usr/share/eluvixos/edge-uki/uki-signing.crt"

cat > "${DEB_ROOT}/DEBIAN/control" <<EOF
Package: eluvix-edge-libvirt-uki
Version: ${KPKG_VER}
Section: kernel
Priority: optional
Architecture: amd64
Maintainer: Axonwall Kernel Team <security@axonwall.com>
Description: Stripped monolithic Axonwall Edge UKI for EluvixOS libvirt guests
 Contains the PE-signed Linux ${KERNEL_VERSION} monolithic (CONFIG_MODULES=n)
 VirtIO/KVM Unified Kernel Image embedding the static Go axonwall v${AXONWALL_VER}
 PID 1 satellite with threat_harvester enabled, ready for EluvixOS hostedEdge.
EOF

cat > "${DEB_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ -d /usr/lib/eluvixos/edge/slot-A ]; then
  DST=/usr/lib/eluvixos/edge/slot-A/axonwall-edge-sku-vm-virtio.efi
  SRC=/usr/share/eluvixos/edge-uki/axonwall-edge-sku-vm-virtio.efi
  if [ -f "$DST" ] && ! cmp -s "$SRC" "$DST"; then
    cp -f "$DST" "${DST}.bak"
  fi
  install -m 0644 "$SRC" "$DST"
fi
exit 0
EOF
chmod 0755 "${DEB_ROOT}/DEBIAN/postinst"

dpkg-deb -Zxz --build --root-owner-group "${DEB_ROOT}" \
  "${OUTPUT_DIR}/eluvix-edge-libvirt-uki_${KPKG_VER}_amd64.deb"

echo "[✓] Track 2 build complete in ${OUTPUT_DIR}:"
ls -lh "${OUTPUT_DIR}"
