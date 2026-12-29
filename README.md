# Axonwall Kernel & EluvixOS Libvirt Edge UKI Repository (`kernel.axonwall.com`)

Signed custom Linux LTS kernel builds published via GitHub Pages (metadata, GPG-signed APT suites, `catalog.json`) + GitHub Releases (binary `.deb` and `.efi` pool redirected via Cloudflare).

## Tracks
1. **Track 1 — `axonwall-general` (Debian 13 Trixie equivalent)**:
   - Seeded from Debian 13 `linux-config-6.12` (`config.amd64_none_amd64.xz`) for full server/workstation hardware breadth.
   - Hardened with KSPP allocator/stack/ASLR options, runtime Lockdown LSM (OpenZFS DKMS compatible, `CONFIG_TRIM_UNUSED_KSYMS=n`), CO-RE BTF + `BPF_LSM`, K3s namespaces & cgroups v2, `nftables` flowtable offload, KVM/`vhost_net`/VFIO, and PE-signed `kexec_file_load`.
   - Packages: `linux-image-axonwall-amd64`, `linux-headers-axonwall-amd64`.
2. **Track 2 — `eluvix-libvirt-uki` (Stripped EluvixOS `hostedEdge` UKI)**:
   - Monolithic (`CONFIG_MODULES=n`, `CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y`, zero-shell) VirtIO/KVM kernel built from `tinyconfig` with embedded static Go `axonwall` PID 1 (`/init`, `-tags threat_harvester`).
   - Artifacts: `axonwall-edge-eluvix-libvirt.efi`, `axonwall-edge-sku-vm-virtio.efi`, and `eluvix-edge-libvirt-uki` `.deb`.
