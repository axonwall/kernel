#!/usr/bin/env python3
"""
Axonwall Kernel APT & UKI Repository Generator (kernel.axonwall.com).
Metadata, signed APT suites (`trixie`, `stable`, `rolling`), `catalog.json`,
and Fortified Brickwall + Crossed Axes portal live on GitHub Pages (< 10 MiB);
binary `.deb` and `.efi` artifacts redirect (302) via Cloudflare to GitHub Releases.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import gzip
import hashlib
import html
import json
import lzma
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import urllib.request
from typing import Dict, List, Optional, Sequence, Tuple

DEB_FILENAME_RE = re.compile(
    r"^(?P<pkg>(?:linux-(?:image|headers)-[0-9A-Za-z.+-]+|eluvix-edge-libvirt-uki))_"
    r"(?P<ver>[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.+~-]+)?)_"
    r"(?P<arch>amd64|arm64)\.deb$"
)
EFI_FILENAME_RE = re.compile(r"^axonwall-edge-[0-9A-Za-z._-]+\.efi$")
STABLE_TAG_RE = re.compile(r"^v(?P<ver>[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9]+)?)$")
SHA256_LINE_RE = re.compile(r"^\s*(?P<digest>[0-9a-fA-F]{64})\s+\*?(?P<fname>.+?)\s*$")


@dataclasses.dataclass(frozen=True)
class IndexedPackage:
    tag: str
    filename: str
    package: str
    version: str
    arch: str
    size: int
    md5: str
    sha1: str
    sha256: str
    stanza_lines: Tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class IndexedUki:
    tag: str
    filename: str
    size: int
    sha256: str


def ver_sort_key(ver: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"[0-9]+", ver)]
    while len(nums) < 5:
        nums.append(0)
    return tuple(nums[:5])


def format_size(num_bytes: int) -> str:
    mib = num_bytes / (1024 * 1024)
    return f"{mib:.1f} MiB" if mib >= 1.0 else f"{num_bytes / 1024:.1f} KiB"


def http_get_json(url: str, token: Optional[str]) -> object:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "axonwall-kernel-repo-builder/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def download_file(url: str, dest: pathlib.Path, token: Optional[str]) -> None:
    headers = {"User-Agent": "axonwall-kernel-repo-builder/1.0"}
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=300) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)


def verify_sha256_and_sig(
    file_path: pathlib.Path,
    sha256_path: pathlib.Path,
    sig_path: pathlib.Path,
    pubkeys: Sequence[pathlib.Path],
) -> Tuple[int, str, str, str]:
    if not pubkeys:
        raise RuntimeError("No release-signing *.pub keys found")
    verified = False
    last_err = ""
    for pub in pubkeys:
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig_path), str(sha256_path)],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode == 0:
            verified = True
            break
        last_err = (proc.stderr or proc.stdout).strip()
    if not verified:
        raise RuntimeError(f"Signature verification failed for {sha256_path.name}: {last_err}")

    expected_digest = None
    for line in sha256_path.read_text(encoding="utf-8").splitlines():
        m = SHA256_LINE_RE.match(line)
        if m and os.path.basename(m.group("fname").strip()) == file_path.name:
            expected_digest = m.group("digest").lower()
            break
    if not expected_digest:
        raise RuntimeError(f"SHA-256 entry for {file_path.name} missing in {sha256_path.name}")

    md5_h, sha1_h, sha256_h = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    size = 0
    with file_path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            size += len(chunk)
            md5_h.update(chunk)
            sha1_h.update(chunk)
            sha256_h.update(chunk)
    actual_sha256 = sha256_h.hexdigest()
    if actual_sha256 != expected_digest:
        raise RuntimeError(f"SHA-256 mismatch for {file_path.name}: expected {expected_digest}, got {actual_sha256}")
    return size, md5_h.hexdigest(), sha1_h.hexdigest(), actual_sha256


def extract_deb_control_lines(deb_path: pathlib.Path, work_dir: pathlib.Path) -> List[str]:
    extract_dir = work_dir / "extract"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir(parents=True)
    subprocess.run(["ar", "x", str(deb_path.resolve())], cwd=extract_dir, check=True, capture_output=True)
    control_tar = next((c for c in sorted(extract_dir.iterdir()) if c.name.startswith("control.tar")), None)
    if control_tar is None:
        raise RuntimeError(f"{deb_path.name} missing control.tar.*")
    members = subprocess.run(["tar", "-tf", str(control_tar)], capture_output=True, text=True, check=True).stdout.splitlines()
    ctrl_member = next((m for m in members if m in ("./control", "control")), None)
    if ctrl_member is None:
        raise RuntimeError(f"{deb_path.name} missing control file")
    raw = subprocess.run(["tar", "-xOf", str(control_tar), ctrl_member], capture_output=True, check=True).stdout
    return [line for line in raw.decode("utf-8").replace("\r\n", "\n").strip("\n").splitlines() if line]


def parse_control_fields(lines: Sequence[str]) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    cur = None
    for line in lines:
        if line[0].isspace():
            if cur:
                fields[cur] += "\n" + line
            continue
        key, sep, val = line.partition(":")
        if sep:
            cur = key.strip()
            fields[cur] = val.strip()
    return fields


def build_package_record(
    tag: str, deb_path: pathlib.Path, sha_path: pathlib.Path, sig_path: pathlib.Path,
    pubkeys: Sequence[pathlib.Path], work_dir: pathlib.Path,
) -> IndexedPackage:
    size, md5_h, sha1_h, sha256_h = verify_sha256_and_sig(deb_path, sha_path, sig_path, pubkeys)
    ctrl_lines = extract_deb_control_lines(deb_path, work_dir)
    fields = parse_control_fields(ctrl_lines)
    pkg, ver, arch = fields.get("Package", ""), fields.get("Version", ""), fields.get("Architecture", "")
    if not pkg or not ver or not arch:
        raise RuntimeError(f"Incomplete control metadata in {deb_path.name}")
    drop = ("Filename:", "Size:", "MD5sum:", "SHA1:", "SHA256:", "SHA512:")
    cleaned: List[str] = []
    skip = False
    for line in ctrl_lines:
        if line[0].isspace():
            if not skip:
                cleaned.append(line)
            continue
        skip = any(line.startswith(p) for p in drop)
        if not skip:
            cleaned.append(line)
    cleaned.extend([
        f"Filename: pool/{tag}/{deb_path.name}",
        f"Size: {size}",
        f"MD5sum: {md5_h}",
        f"SHA1: {sha1_h}",
        f"SHA256: {sha256_h}",
    ])
    return IndexedPackage(tag, deb_path.name, pkg, ver, arch, size, md5_h, sha1_h, sha256_h, tuple(cleaned))


def collect_local_dir(spec: str, pubkeys: Sequence[pathlib.Path], work_dir: pathlib.Path) -> Tuple[List[IndexedPackage], List[IndexedUki]]:
    tag, sep, dirs_csv = spec.partition("=")
    if not sep or not tag or not dirs_csv:
        raise ValueError(f"Expected <tag>=<dir[,dir2]>, got '{spec}'")
    pkgs: List[IndexedPackage] = []
    ukis: List[IndexedUki] = []
    seen_files = set()
    for d in dirs_csv.split(","):
        src_dir = pathlib.Path(d.strip())
        if not src_dir.is_dir():
            raise FileNotFoundError(f"Directory does not exist: {src_dir}")
        for entry in sorted(src_dir.iterdir()):
            if not entry.is_file() or entry.name in seen_files:
                continue
            sha_p, sig_p = pathlib.Path(f"{entry}.sha256"), pathlib.Path(f"{entry}.sha256.sig")
            if DEB_FILENAME_RE.match(entry.name):
                pkgs.append(build_package_record(tag, entry, sha_p, sig_p, pubkeys, work_dir))
                seen_files.add(entry.name)
            elif EFI_FILENAME_RE.match(entry.name):
                sz, _, _, sha256_h = verify_sha256_and_sig(entry, sha_p, sig_p, pubkeys)
                ukis.append(IndexedUki(tag, entry.name, sz, sha256_h))
                seen_files.add(entry.name)
    return pkgs, ukis


def ingest_release(rel: dict, pubkeys: Sequence[pathlib.Path], work_dir: pathlib.Path, token: Optional[str]) -> Tuple[List[IndexedPackage], List[IndexedUki]]:
    tag = str(rel["tag_name"])
    assets = {str(a["name"]): a for a in (rel.get("assets") or []) if "name" in a}
    dl_dir = work_dir / "dl"
    dl_dir.mkdir(parents=True, exist_ok=True)
    pkgs: List[IndexedPackage] = []
    ukis: List[IndexedUki] = []
    for name in sorted(assets.keys()):
        is_deb = bool(DEB_FILENAME_RE.match(name))
        is_efi = bool(EFI_FILENAME_RE.match(name))
        if not (is_deb or is_efi):
            continue
        sha_name, sig_name = f"{name}.sha256", f"{name}.sha256.sig"
        if sha_name not in assets or sig_name not in assets:
            raise RuntimeError(f"Release {tag} missing {sha_name} or {sig_name}")
        p_main, p_sha, p_sig = dl_dir / name, dl_dir / sha_name, dl_dir / sig_name
        try:
            for a_name, dst in ((name, p_main), (sha_name, p_sha), (sig_name, p_sig)):
                download_file(str(assets[a_name]["browser_download_url"]), dst, token)
            if is_deb:
                pkgs.append(build_package_record(tag, p_main, p_sha, p_sig, pubkeys, work_dir))
            else:
                sz, _, _, sha256_h = verify_sha256_and_sig(p_main, p_sha, p_sig, pubkeys)
                ukis.append(IndexedUki(tag, name, sz, sha256_h))
        finally:
            for p in (p_main, p_sha, p_sig):
                p.unlink(missing_ok=True)
    return pkgs, ukis


def collect_github_releases(repo: str, max_stable: int, pubkeys: Sequence[pathlib.Path], work_dir: pathlib.Path, token: Optional[str]):
    releases = http_get_json(f"https://api.github.com/repos/{repo}/releases?per_page=20", token)
    if not isinstance(releases, list):
        raise RuntimeError("Unexpected GitHub releases response")
    stable_rels = [
        r for r in releases
        if not r.get("draft") and not r.get("prerelease") and STABLE_TAG_RE.match(str(r.get("tag_name", "")))
    ][:max_stable]
    if not stable_rels:
        raise RuntimeError(f"No tagged stable releases found in {repo}")
    stable_pkgs: List[IndexedPackage] = []
    stable_ukis: List[IndexedUki] = []
    for r in stable_rels:
        p, u = ingest_release(r, pubkeys, work_dir, token)
        stable_pkgs.extend(p)
        stable_ukis.extend(u)
    rolling_rel = http_get_json(f"https://api.github.com/repos/{repo}/releases/tags/rolling-latest", token)
    rolling_pkgs, rolling_ukis = ingest_release(rolling_rel, pubkeys, work_dir, token)
    return stable_pkgs, stable_ukis, rolling_pkgs, rolling_ukis


def hash_bytes(data: bytes) -> Tuple[str, str, str, int]:
    return hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest(), len(data)


def write_suite(dists_dir: pathlib.Path, codename: str, suite_name: str, desc: str, pkgs: Sequence[IndexedPackage], gpg_home: pathlib.Path, keyring_path: pathlib.Path) -> None:
    suite_dir = dists_dir / codename
    suite_dir.mkdir(parents=True, exist_ok=True)
    by_arch: Dict[str, List[IndexedPackage]] = {}
    for p in pkgs:
        by_arch.setdefault(p.arch, []).append(p)
    arches = sorted(by_arch.keys())
    entries: List[Tuple[str, bytes]] = []
    for arch in arches:
        bin_dir = suite_dir / "main" / f"binary-{arch}"
        bin_dir.mkdir(parents=True, exist_ok=True)
        ordered = sorted(by_arch[arch], key=lambda p: (p.package, tuple(-v for v in ver_sort_key(p.version))))
        pkg_bytes = ("\n\n".join("\n".join(p.stanza_lines) for p in ordered) + "\n").encode("utf-8")
        gz_path = bin_dir / "Packages.gz"
        with gzip.GzipFile(filename=gz_path, mode="wb", compresslevel=9, mtime=0) as gz:
            gz.write(pkg_bytes)
        gz_bytes = gz_path.read_bytes()
        xz_bytes = lzma.compress(pkg_bytes)
        (bin_dir / "Packages").write_bytes(pkg_bytes)
        (bin_dir / "Packages.xz").write_bytes(xz_bytes)
        rel_pre = f"main/binary-{arch}"
        entries.extend([(f"{rel_pre}/Packages", pkg_bytes), (f"{rel_pre}/Packages.gz", gz_bytes), (f"{rel_pre}/Packages.xz", xz_bytes)])

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S UTC")
    hdr = [
        "Origin: Axonwall", "Label: Axonwall Kernel", f"Suite: {suite_name}", f"Codename: {codename}",
        f"Date: {now_utc}", f"Architectures: {' '.join(arches)}", "Components: main", f"Description: {desc}",
    ]
    md5_l, sha1_l, sha256_l = ["MD5Sum:"], ["SHA1:"], ["SHA256:"]
    for rel_p, content in sorted(entries, key=lambda x: x[0]):
        m, s1, s2, sz = hash_bytes(content)
        md5_l.append(f" {m} {sz:16d} {rel_p}")
        sha1_l.append(f" {s1} {sz:16d} {rel_p}")
        sha256_l.append(f" {s2} {sz:16d} {rel_p}")
    rel_path = suite_dir / "Release"
    rel_path.write_bytes(("\n".join(hdr + md5_l + sha1_l + sha256_l) + "\n").encode("utf-8"))
    env = {**os.environ, "GNUPGHOME": str(gpg_home)}
    subprocess.run(["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--digest-algo", "SHA512", "--clearsign", "--output", str(suite_dir / "InRelease"), str(rel_path)], env=env, check=True, capture_output=True)
    subprocess.run(["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--digest-algo", "SHA512", "--armor", "--detach-sign", "--output", str(suite_dir / "Release.gpg"), str(rel_path)], env=env, check=True, capture_output=True)
    subprocess.run(["gpgv", "--keyring", str(keyring_path), str(suite_dir / "InRelease")], check=True, capture_output=True)
    subprocess.run(["gpgv", "--keyring", str(keyring_path), str(suite_dir / "Release.gpg"), str(rel_path)], check=True, capture_output=True)


def get_gpg_fpr(keyring_path: pathlib.Path) -> str:
    proc = subprocess.run(["gpg", "--batch", "--show-keys", "--with-colons", str(keyring_path)], capture_output=True, text=True, check=True)
    for line in proc.stdout.splitlines():
        if line.startswith("fpr:"):
            parts = line.split(":")
            if len(parts) >= 10 and parts[9]:
                return parts[9]
    raise RuntimeError("Could not extract GPG fingerprint")


def get_cert_fpr(cert_path: pathlib.Path) -> str:
    proc = subprocess.run(["openssl", "x509", "-in", str(cert_path), "-noout", "-fingerprint", "-sha256"], capture_output=True, text=True, check=True)
    return proc.stdout.strip().split("=", 1)[-1]


def write_portal(
    out_dir: pathlib.Path, keyring_path: pathlib.Path, pubkey_asc: pathlib.Path, uki_cert: pathlib.Path,
    gpg_fpr: str, uki_fpr: str, stable_pkgs: Sequence[IndexedPackage], stable_ukis: Sequence[IndexedUki],
    rolling_pkgs: Sequence[IndexedPackage], rolling_ukis: Sequence[IndexedUki],
) -> None:
    (out_dir / "CNAME").write_text("kernel.axonwall.com\n", encoding="utf-8")
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")
    shutil.copy2(keyring_path, out_dir / "axonwall-kernel-archive-keyring.gpg")
    shutil.copy2(pubkey_asc, out_dir / "gpg.key")
    shutil.copy2(uki_cert, out_dir / "uki-signing.crt")

    src_tpl = (
        "Types: deb\nURIs: https://kernel.axonwall.com\nSuites: {suite}\nComponents: main\n"
        "Architectures: amd64\nSigned-By: /usr/share/keyrings/axonwall-kernel-archive-keyring.gpg\n"
    )
    (out_dir / "axonwall-kernel.sources").write_text(src_tpl.format(suite="trixie"), encoding="utf-8")
    (out_dir / "axonwall-kernel-rolling.sources").write_text(src_tpl.format(suite="rolling"), encoding="utf-8")

    built_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    latest_tag = stable_ukis[0].tag if stable_ukis else (stable_pkgs[0].tag if stable_pkgs else "rolling-latest")
    catalog = {
        "schemaVersion": 1,
        "updatedAt": built_at,
        "gpgFingerprint": gpg_fpr,
        "ukiSigningCertSha256": uki_fpr,
        "latestStableTag": latest_tag,
        "tracks": {
            "general": [
                {"suite": "trixie", "tag": p.tag, "package": p.package, "version": p.version, "arch": p.arch, "size": p.size, "sha256": p.sha256, "url": f"https://kernel.axonwall.com/pool/{p.tag}/{p.filename}"}
                for p in stable_pkgs
            ],
            "libvirtUki": [
                {"suite": "trixie", "tag": u.tag, "filename": u.filename, "size": u.size, "sha256": u.sha256, "url": f"https://kernel.axonwall.com/uki/{u.tag}/{u.filename}"}
                for u in stable_ukis
            ],
        },
        "rolling": {
            "packages": [{"tag": p.tag, "package": p.package, "version": p.version, "arch": p.arch, "size": p.size, "sha256": p.sha256, "url": f"https://kernel.axonwall.com/pool/{p.tag}/{p.filename}"} for p in rolling_pkgs],
            "ukis": [{"tag": u.tag, "filename": u.filename, "size": u.size, "sha256": u.sha256, "url": f"https://kernel.axonwall.com/uki/{u.tag}/{u.filename}"} for u in rolling_ukis],
        },
    }
    (out_dir / "catalog.json").write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")

    uki_rows = "".join(
        f'<tr><td><code>{html.escape(label)}</code></td><td><code>{html.escape(u.tag)}</code></td>'
        f'<td>{html.escape(format_size(u.size))}</td><td class="mono small">{html.escape(u.sha256[:16])}…</td>'
        f'<td><a href="/uki/{html.escape(u.tag)}/{html.escape(u.filename)}">{html.escape(u.filename)}</a></td></tr>'
        for label, group in (("stable", stable_ukis), ("rolling", rolling_ukis))
        for u in group
    )
    pkg_rows = "".join(
        f'<tr><td><code>{html.escape(label)}</code></td><td><code>{html.escape(p.package)}</code></td>'
        f'<td><code>{html.escape(p.version)}</code></td><td>{html.escape(p.arch)}</td>'
        f'<td>{html.escape(format_size(p.size))}</td><td class="mono small">{html.escape(p.sha256[:16])}…</td>'
        f'<td><a href="/pool/{html.escape(p.tag)}/{html.escape(p.filename)}">{html.escape(p.filename)}</a></td></tr>'
        for label, group in (("trixie / stable", stable_pkgs), ("rolling", rolling_pkgs))
        for p in sorted(group, key=lambda x: (x.package, tuple(-v for v in ver_sort_key(x.version))))
    )
    pretty_gpg = " ".join(gpg_fpr[i:i + 4] for i in range(0, len(gpg_fpr), 4))
    brick_svg = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='96' height='48' viewBox='0 0 96 48'%3E%3Crect x='1' y='1' width='46' height='22' rx='2' fill='%230b1322' fill-opacity='0.65' stroke='%2310b981' stroke-opacity='0.19' stroke-width='1'/%3E%3Crect x='49' y='1' width='46' height='22' rx='2' fill='%230f172a' fill-opacity='0.6' stroke='%2306b6d4' stroke-opacity='0.15' stroke-width='1'/%3E%3Crect x='-23' y='25' width='46' height='22' rx='2' fill='%230f172a' fill-opacity='0.6' stroke='%2306b6d4' stroke-opacity='0.15' stroke-width='1'/%3E%3Crect x='25' y='25' width='46' height='22' rx='2' fill='%230b1322' fill-opacity='0.65' stroke='%2310b981' stroke-opacity='0.19' stroke-width='1'/%3E%3Crect x='73' y='25' width='46' height='22' rx='2' fill='%230f172a' fill-opacity='0.6' stroke='%2306b6d4' stroke-opacity='0.15' stroke-width='1'/%3E%3C/svg%3E"

    page_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Axonwall Kernel &amp; EluvixOS Edge UKI Repository</title>
  <style>
    :root {{
      --bg: #060a12; --card: rgba(14, 21, 38, .92); --border: #1e293b;
      --text: #f1f5f9; --muted: #94a3b8; --emerald: #10b981; --cyan: #06b6d4; --warn: #fbbf24;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; color: var(--text); background-color: var(--bg);
      background-image: url("{brick_svg}"); background-size: 96px 48px;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.55;
    }}
    .hero {{
      padding: 3rem 1rem 2rem; border-bottom: 1px solid rgba(16, 185, 129, .28);
      background-image:
        radial-gradient(ellipse 65% 55% at 50% 15%, rgba(16, 185, 129, .20) 0%, transparent 70%),
        radial-gradient(ellipse 55% 45% at 85% 85%, rgba(6, 182, 212, .14) 0%, transparent 65%);
    }}
    .wrap {{ max-width: 1080px; margin: 0 auto; padding: 0 1rem; }}
    .brand {{ display: flex; align-items: center; gap: .85rem; margin-bottom: .75rem; }}
    h1 {{ margin: 0; font-size: 2rem; letter-spacing: -0.02em; }}
    h2 {{ margin: 2rem 0 .65rem; font-size: 1.15rem; color: #34d399; }}
    p {{ color: var(--muted); }}
    a {{ color: #38bdf8; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 1.2rem; margin-top: 1rem; }}
    .warn {{ border-color: rgba(251, 191, 36, .45); }}
    .warn strong {{ color: var(--warn); }}
    .grid {{ display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); }}
    pre {{ background: #04070d; border: 1px solid var(--border); border-radius: 8px; padding: .9rem 1rem; overflow-x: auto; font-size: .83rem; color: #f8fafc; }}
    code, .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .small {{ font-size: .82rem; color: var(--muted); }}
    table {{ width: 100%; border-collapse: collapse; font-size: .86rem; }}
    th, td {{ text-align: left; padding: .55rem .6rem; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; }}
    footer {{ padding: 2rem 0 3rem; color: var(--muted); font-size: .82rem; }}
  </style>
</head>
<body>
  <header class="hero">
    <div class="wrap">
      <div class="brand">
        <svg viewBox="0 0 48 48" width="42" height="42" fill="none" aria-hidden="true">
          <path d="M10.5 11 L35.5 41" stroke="#cbd5e1" stroke-width="2.4" stroke-linecap="round"/>
          <path d="M11.6 9.8 L6.2 9.8 L2.4 8.6 C1.6 13 3.2 17.8 6.6 21.6 L10.2 17.2 L12.6 15 Z" fill="#064e3b" stroke="#34d399" stroke-width="1.3"/>
          <path d="M37.5 11 L12.5 41" stroke="#cbd5e1" stroke-width="2.4" stroke-linecap="round"/>
          <path d="M36.4 9.8 L41.8 9.8 L45.6 8.6 C46.4 13 44.8 17.8 41.4 21.6 L37.8 17.2 L35.4 15 Z" fill="#0c4a6e" stroke="#38bdf8" stroke-width="1.3"/>
          <circle cx="24" cy="26" r="2.2" fill="#060a12" stroke="#34d399" stroke-width="1.2"/>
        </svg>
        <div>
          <h1>kernel.axonwall.com</h1>
          <div class="small">Official Signed Axonwall Linux Kernels &amp; EluvixOS Libvirt Edge UKIs</div>
        </div>
      </div>
      <div class="card">
        <strong>APT GPG Fingerprint:</strong> <code>{html.escape(pretty_gpg)}</code><br>
        <strong>UEFI / kexec Cert SHA-256:</strong> <code class="small">{html.escape(uki_fpr)}</code><br>
        <span class="small">
          <a href="/axonwall-kernel-archive-keyring.gpg">axonwall-kernel-archive-keyring.gpg</a> ·
          <a href="/gpg.key">gpg.key</a> ·
          <a href="/uki-signing.crt">uki-signing.crt</a> ·
          <a href="/axonwall-kernel.sources">axonwall-kernel.sources</a> ·
          <a href="/catalog.json">catalog.json</a> ·
          Updated {html.escape(built_at[:19].replace("T", " "))} UTC
        </span>
      </div>
    </div>
  </header>

  <main class="wrap">
    <div class="grid">
      <section>
        <h2>Track 1 — General Hardened Kernel (Debian 13)</h2>
        <p>Full Debian 13 hardware breadth layered with KSPP hardening, CO-RE BTF, BPF-LSM, K3s namespaces, nftables flowtables, and OpenZFS DKMS compatibility.</p>
        <pre>sudo install -m 0755 -d /usr/share/keyrings
curl -fsSL https://kernel.axonwall.com/axonwall-kernel-archive-keyring.gpg | sudo tee /usr/share/keyrings/axonwall-kernel-archive-keyring.gpg &gt;/dev/null
curl -fsSL https://kernel.axonwall.com/axonwall-kernel.sources | sudo tee /etc/apt/sources.list.d/axonwall-kernel.sources &gt;/dev/null
sudo apt update &amp;&amp; sudo apt install linux-image-axonwall-amd64 linux-headers-axonwall-amd64</pre>
      </section>
      <section>
        <h2>Track 2 — EluvixOS Libvirt Edge UKI</h2>
        <p>Stripped monolithic (<code>CONFIG_MODULES=n</code>) VirtIO/KVM kernel embedding static Go PID 1 (<code>threat_harvester</code>) with zero shell and confidentiality lockdown.</p>
        <pre># Install via APT (stages /usr/share/eluvixos/edge-uki/ &amp; slot-A):
sudo apt install eluvix-edge-libvirt-uki

# Or fetch the signed EFI UKI directly:
curl -fsSLO https://kernel.axonwall.com/uki/{html.escape(latest_tag)}/axonwall-edge-sku-vm-virtio.efi</pre>
      </section>
    </div>

    <div class="card warn">
      <strong>Dual-Root ZFS A/B Appliance Note:</strong> Hosts running the Axonwall Dual-Root ZFSBootMenu layout should upgrade via <code>axonwall-update</code> so active Slot A is not mutated outside slot rotation.
    </div>

    <h2>EluvixOS Libvirt Edge UKI Artifacts</h2>
    <div class="card" style="overflow-x:auto;">
      <table>
        <thead><tr><th>Channel</th><th>Release</th><th>Size</th><th>SHA-256</th><th>Download</th></tr></thead>
        <tbody>{uki_rows}</tbody>
      </table>
    </div>

    <h2>APT Packages ({len(stable_pkgs)} stable, {len(rolling_pkgs)} rolling)</h2>
    <div class="card" style="overflow-x:auto;">
      <table>
        <thead><tr><th>Suite</th><th>Package</th><th>Version</th><th>Arch</th><th>Size</th><th>SHA-256</th><th>Pool Path</th></tr></thead>
        <tbody>{pkg_rows}</tbody>
      </table>
    </div>
  </main>

  <footer class="wrap">
    Axonwall Kernel Archive · Hosted metadata on GitHub Pages, signed binary pool redirected via Cloudflare to GitHub Releases.
  </footer>
</body>
</html>
"""
    (out_dir / "index.html").write_text(page_html, encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build signed kernel.axonwall.com repository")
    ap.add_argument("--output-dir", default="_site")
    ap.add_argument("--keyring", default="keys/axonwall-kernel-archive-keyring.gpg")
    ap.add_argument("--pubkey-asc", default="keys/axonwall-kernel-archive-keyring.asc")
    ap.add_argument("--release-pubkeys-dir", default="keys/release-signing")
    ap.add_argument("--uki-cert", default="keys/uki-signing/uki-signing.crt")
    ap.add_argument("--github-repo")
    ap.add_argument("--max-stable", type=int, default=3)
    ap.add_argument("--local-stable", action="append", default=[])
    ap.add_argument("--local-rolling")
    ap.add_argument("--gpg-private-key-file")
    args = ap.parse_args()

    keyring = pathlib.Path(args.keyring).resolve()
    pubkey_asc = pathlib.Path(args.pubkey_asc).resolve()
    uki_cert = pathlib.Path(args.uki_cert).resolve()
    pubkeys = sorted(pathlib.Path(args.release_pubkeys_dir).resolve().glob("*.pub"))
    out_dir = pathlib.Path(args.output_dir).resolve()

    priv = pathlib.Path(args.gpg_private_key_file).read_text(encoding="utf-8") if args.gpg_private_key_file else os.environ.get("AXONWALL_KERNEL_GPG_PRIVATE_KEY", "")
    if not priv.strip():
        raise RuntimeError("Missing AXONWALL_KERNEL_GPG_PRIVATE_KEY or --gpg-private-key-file")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = pathlib.Path(tmp)
        work_dir = tmp_p / "work"
        work_dir.mkdir()
        gpg_home = tmp_p / "gnupg"
        gpg_home.mkdir(mode=0o700)
        os.chmod(gpg_home, 0o700)
        subprocess.run(["gpg", "--batch", "--import"], input=priv.encode("utf-8"), env={**os.environ, "GNUPGHOME": str(gpg_home)}, check=True, capture_output=True)

        if args.github_repo:
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            stable_pkgs, stable_ukis, rolling_pkgs, rolling_ukis = collect_github_releases(args.github_repo, args.max_stable, pubkeys, work_dir, token)
        else:
            stable_pkgs: List[IndexedPackage] = []
            stable_ukis: List[IndexedUki] = []
            for spec in args.local_stable:
                p, u = collect_local_dir(spec, pubkeys, work_dir)
                stable_pkgs.extend(p)
                stable_ukis.extend(u)
            rolling_pkgs, rolling_ukis = collect_local_dir(args.local_rolling, pubkeys, work_dir)

        if out_dir.exists():
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True)
        dists = out_dir / "dists"
        write_suite(dists, "trixie", "stable", "Axonwall Kernel Repository (Debian 13 Trixie / Stable)", stable_pkgs, gpg_home, keyring)
        write_suite(dists, "stable", "stable", "Axonwall Kernel Repository (Stable)", stable_pkgs, gpg_home, keyring)
        write_suite(dists, "rolling", "rolling", "Axonwall Kernel Repository (Rolling Latest)", rolling_pkgs, gpg_home, keyring)

        write_portal(out_dir, keyring, pubkey_asc, uki_cert, get_gpg_fpr(keyring), get_cert_fpr(uki_cert), stable_pkgs, stable_ukis, rolling_pkgs, rolling_ukis)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
