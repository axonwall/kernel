#!/usr/bin/env bash
set -euo pipefail

# Build Track 1: Axonwall General-Use Hardened Linux Kernel (Debian 13 Trixie equivalent)
# Emits:
#   linux-image-<ver>-axonwall_<ver>-<rev>_amd64.deb
#   linux-headers-<ver>-axonwall_<ver>-<rev>_amd64.deb
#   linux-image-axonwall-amd64_<ver>-<rev>_amd64.deb
#   linux-headers-axonwall-amd64_<ver>-<rev>_amd64.deb

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
source "${REPO_ROOT}/configs/kernel-version.env"

OUTPUT_DIR="${REPO_ROOT}/output/general"
UKI_SIGN_CERT="${REPO_ROOT}/keys/uki-signing/uki-signing.crt"
UKI_SIGN_KEY=""
CONFIG_ONLY=0
JOBS="$(nproc)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --uki-sign-cert) UKI_SIGN_CERT="$2"; shift 2 ;;
    --uki-sign-key) UKI_SIGN_KEY="$2"; shift 2 ;;
    --jobs|-j) JOBS="$2"; shift 2 ;;
    --config-only) CONFIG_ONLY=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--output-dir DIR] [--uki-sign-cert PEM] [--uki-sign-key PEM] [--jobs N] [--config-only]"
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

MAJOR_MINOR="${KERNEL_VERSION%.*}"
DEBIAN_CFG="/usr/src/linux-config-${MAJOR_MINOR}/config.amd64_none_amd64.xz"
if [[ ! -f "${DEBIAN_CFG}" ]]; then
  echo "[!] Missing Debian base config: ${DEBIAN_CFG}" >&2
  echo "    Install on Debian 13 with: apt-get update && apt-get install -y linux-config-${MAJOR_MINOR}" >&2
  exit 1
fi

for tool in gcc make flex bison bc pahole dpkg-deb rsync cpio xz zstd openssl tar curl; do
  command -v "${tool}" >/dev/null 2>&1 || { echo "[!] Missing build tool: ${tool}" >&2; exit 1; }
done

TARBALL="${REPO_ROOT}/.cache/linux-${KERNEL_VERSION}.tar.xz"
if [[ ! -f "${TARBALL}" ]]; then
  MAJOR_X="${KERNEL_VERSION%%.*}"
  echo "[+] Downloading Linux ${KERNEL_VERSION} LTS..."
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    -o "${TARBALL}" "https://cdn.kernel.org/pub/linux/kernel/v${MAJOR_X}.x/linux-${KERNEL_VERSION}.tar.xz"
fi
echo "${KERNEL_SHA256}  ${TARBALL}" | sha256sum -c -

WORK_DIR="$(mktemp -d /tmp/axonwall-general-kernel.XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "[+] Extracting Linux ${KERNEL_VERSION}..."
tar -xf "${TARBALL}" -C "${WORK_DIR}"
KSRC="${WORK_DIR}/linux-${KERNEL_VERSION}"

echo "[+] Seeding base .config from ${DEBIAN_CFG}..."
xz -dc "${DEBIAN_CFG}" > "${KSRC}/.config"

# Sanitize Debian-specific certificate paths before merging Axonwall fragments
sed -i 's|^CONFIG_SYSTEM_TRUSTED_KEYS=.*|CONFIG_SYSTEM_TRUSTED_KEYS=""|' "${KSRC}/.config"
sed -i 's|^CONFIG_SYSTEM_REVOCATION_KEYS=.*|CONFIG_SYSTEM_REVOCATION_KEYS=""|' "${KSRC}/.config"
sed -i 's|^CONFIG_MODULE_SIG_KEY=.*|CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"|' "${KSRC}/.config"

LOCAL_OVERRIDE="${WORK_DIR}/90-signing.config"
cat > "${LOCAL_OVERRIDE}" <<EOF
CONFIG_SYSTEM_TRUSTED_KEYS="${UKI_SIGN_CERT}"
CONFIG_SYSTEM_REVOCATION_KEYS=""
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_ALL=y
CONFIG_MODULE_SIG_SHA256=y
CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"
# CONFIG_MODULE_SIG_FORCE is not set
CONFIG_MODULE_COMPRESS_ZSTD=y
EOF

echo "[+] Merging Axonwall general kernel fragments..."
ARCH=x86_64 KCONFIG_CONFIG="${KSRC}/.config" "${KSRC}/scripts/kconfig/merge_config.sh" -m \
  "${KSRC}/.config" \
  "${REPO_ROOT}"/configs/general/*.config \
  "${LOCAL_OVERRIDE}" >/dev/null
make -C "${KSRC}" ARCH=x86_64 olddefconfig >/dev/null

# Assert required security & ecosystem invariants
REQUIRED_SYMS=(
  "CONFIG_SECURITY_LOCKDOWN_LSM=y"
  "CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y"
  "CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y"
  "CONFIG_BPF_LSM=y"
  "CONFIG_BPF_UNPRIV_DEFAULT_OFF=y"
  "CONFIG_DEBUG_INFO_BTF=y"
  "CONFIG_NF_TABLES=y"
  "CONFIG_NFT_FLOW_OFFLOAD=y"
  "CONFIG_USER_NS=y"
  "CONFIG_OVERLAY_FS=y"
  "CONFIG_CGROUPS=y"
  "CONFIG_KEXEC_FILE=y"
  "CONFIG_KEXEC_SIG=y"
  "CONFIG_KEXEC_SIG_FORCE=y"
  "CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y"
  "CONFIG_SIGNED_PE_FILE_VERIFICATION=y"
)
for sym in "${REQUIRED_SYMS[@]}"; do
  if ! grep -qFx "${sym}" "${KSRC}/.config"; then
    echo "[!] KCONFIG INVARIANT FAILED: missing ${sym}" >&2
    exit 1
  fi
done
if grep -qFx "CONFIG_TRIM_UNUSED_KSYMS=y" "${KSRC}/.config"; then
  echo "[!] KCONFIG INVARIANT FAILED: CONFIG_TRIM_UNUSED_KSYMS=y breaks OpenZFS DKMS" >&2
  exit 1
fi
if ! grep -qFx "CONFIG_SYSTEM_TRUSTED_KEYS=\"${UKI_SIGN_CERT}\"" "${KSRC}/.config"; then
  echo "[!] KCONFIG INVARIANT FAILED: CONFIG_SYSTEM_TRUSTED_KEYS not set to ${UKI_SIGN_CERT}" >&2
  exit 1
fi

cp "${KSRC}/.config" "${OUTPUT_DIR}/axonwall-general-${KERNEL_VERSION}.resolved.config"
if [[ "${CONFIG_ONLY}" -eq 1 ]]; then
  echo "[✓] Config-only mode succeeded: ${OUTPUT_DIR}/axonwall-general-${KERNEL_VERSION}.resolved.config"
  exit 0
fi

# Skip generating the giant linux-image-*-dbg package while keeping BTF in vmlinux
if [[ -f "${KSRC}/scripts/package/mkdebian" ]]; then
  sed -i 's/if is_enabled CONFIG_DEBUG_INFO; then/if false; then/g' "${KSRC}/scripts/package/mkdebian"
fi

KPKG_VER="${KERNEL_VERSION}-${PKG_REVISION}"
LOCALVER="-axonwall"
export DEB_BUILD_PROFILES="pkg.linux.nokerneldbg nodoc"
export KDEB_PKGVERSION="${KPKG_VER}"
export KDEB_CHANGELOG_DIST="trixie"
export DEBFULLNAME="Axonwall Kernel Team"
export DEBEMAIL="security@axonwall.com"

echo "[+] Compiling Track 1 (general) kernel ${KERNEL_VERSION}${LOCALVER} with -j${JOBS}..."
make -C "${KSRC}" ARCH=x86_64 -j"${JOBS}" \
  KCFLAGS="-O2" \
  LOCALVERSION="${LOCALVER}" \
  KDEB_PKGVERSION="${KPKG_VER}" \
  bindeb-pkg

# Drop any -dbg deb if upstream mkdebian emitted one anyway
rm -f "${WORK_DIR}"/linux-image-*-dbg_*.deb

for deb in "${WORK_DIR}"/linux-image-*.deb "${WORK_DIR}"/linux-headers-*.deb; do
  [[ -e "${deb}" ]] || continue
  cp "${deb}" "${OUTPUT_DIR}/"
done

if [[ -n "${UKI_SIGN_KEY}" ]]; then
  for deb in "${OUTPUT_DIR}"/linux-image-*.deb; do
    [[ -e "${deb}" ]] || continue
    deb_tmp="${WORK_DIR}/deb-resign"
    rm -rf "${deb_tmp}"
    dpkg-deb -R "${deb}" "${deb_tmp}"
    shopt -s nullglob
    vmlinuz_files=("${deb_tmp}"/boot/vmlinuz-*)
    shopt -u nullglob
    if [[ ${#vmlinuz_files[@]} -eq 0 ]]; then
      rm -rf "${deb_tmp}"
      continue
    fi
    for vmlinuz_path in "${vmlinuz_files[@]}"; do
      echo "[+] PE-signing $(basename "${vmlinuz_path}") inside $(basename "${deb}")..."
      sbsign --key "${UKI_SIGN_KEY}" --cert "${UKI_SIGN_CERT}" \
        --output "${vmlinuz_path}.signed" "${vmlinuz_path}"
      sbverify --cert "${UKI_SIGN_CERT}" "${vmlinuz_path}.signed"
      mv -f "${vmlinuz_path}.signed" "${vmlinuz_path}"
    done
    if [[ -f "${deb_tmp}/DEBIAN/md5sums" ]]; then
      (cd "${deb_tmp}" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | xargs -0 md5sum > DEBIAN/md5sums)
    fi
    dpkg-deb -Zxz --build --root-owner-group "${deb_tmp}" "${deb}"
    rm -rf "${deb_tmp}"
  done
fi

# Build upgrade-tracking meta-packages
build_meta_pkg() {
  local pkg_name="$1"
  local dep_pkg="$2"
  local desc_short="$3"
  local desc_long="$4"
  local with_sysctl="${5:-0}"
  local meta_dir="${WORK_DIR}/meta-${pkg_name}"
  rm -rf "${meta_dir}"
  mkdir -p "${meta_dir}/DEBIAN"
  if [[ "${with_sysctl}" -eq 1 ]]; then
    mkdir -p "${meta_dir}/etc/sysctl.d"
    cp "${REPO_ROOT}/configs/general/95-axonwall-kernel-hardening.sysctl.conf" \
       "${meta_dir}/etc/sysctl.d/95-axonwall-kernel-hardening.conf"
  fi
  cat > "${meta_dir}/DEBIAN/control" <<EOF
Package: ${pkg_name}
Version: ${KPKG_VER}
Section: kernel
Priority: optional
Architecture: amd64
Maintainer: Axonwall Kernel Team <security@axonwall.com>
Depends: ${dep_pkg} (= ${KPKG_VER})
Description: ${desc_short}
 ${desc_long}
EOF
  dpkg-deb -Zxz --build --root-owner-group "${meta_dir}" "${OUTPUT_DIR}/${pkg_name}_${KPKG_VER}_amd64.deb"
}

build_meta_pkg \
  "linux-image-axonwall-amd64" \
  "linux-image-${KERNEL_VERSION}${LOCALVER}" \
  "Axonwall hardened Linux kernel image (meta-package)" \
  "Tracks the latest Axonwall general-use hardened Linux 6.12 LTS kernel (Debian 13 hardware compatibility, KSPP hardening, CO-RE BTF, nftables flowtable offload, OpenZFS DKMS compatible) and ships the matching sysctl hardening profile." \
  1

build_meta_pkg \
  "linux-headers-axonwall-amd64" \
  "linux-headers-${KERNEL_VERSION}${LOCALVER}" \
  "Axonwall hardened Linux kernel headers (meta-package)" \
  "Tracks the headers matching linux-image-axonwall-amd64 for building DKMS modules such as OpenZFS." \
  0

echo "[✓] Track 1 build complete in ${OUTPUT_DIR}:"
ls -lh "${OUTPUT_DIR}"/*.deb
