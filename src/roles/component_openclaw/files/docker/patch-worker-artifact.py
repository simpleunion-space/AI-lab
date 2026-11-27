#!/usr/bin/env python3
"""Rebase one narrow identity patch onto the exact, sealed OpenClaw release.

The Gateway host and the sealed worker both resolve trusted-proxy profiles.
Rebuild the content-addressed archive after patching its resolver.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile

VERSION = "2026.11.10"
ORIGINAL_BUNDLE = "6224d1b3ba406e9b2899f42bc5a407f24b660f996933993538b2d4d7de7761fd"
ORIGINAL_ARCHIVE_SHA256 = "c53a607e515b0eaf01c5727fb50b9ac64065aeee8af181122478756711f7bd0a"
WORKER_MODULE = "worker-chunk-B5yGj8dv.mjs"
HOST_MODULE = "http-auth-utils-CqbXA4fa.mjs"
TARGET_HASHES = {WORKER_MODULE: "24f2bd77718eed0ccda265f1f94461bbf1a22ec68e359ebf2b764dbfcccab33c"}
HOST_TARGET_HASHES = {HOST_MODULE: "350e27b35dc2c310d58c9bb8b6ea66072d62d03c974b9134fed041a735a69a4b"}
NATIVE_SIDECARS = frozenset({
    "fs-safe-darwin-arm64.node", "fs-safe-darwin-x64.node", "windows-security-helper.exe",
})


def replace_once(source: str, before: str, after: str) -> str:
    if source.count(before) != 1:
        raise ValueError("Expected exactly one reviewed worker patch snippet")
    return source.replace(before, after, 1)


def patch_profile(source: str, *, profile: str, profile_id: str, declaration: str) -> str:
    # Ingress overwrites the display header. Only ordinary trusted-proxy
    # requests may set it on an already resolved canonical profile.
    before = f"{declaration} c=await prepareHttpProfile({profile_id},{profile}.updatedAt,assertCurrent,"
    after = (
        'const aiStandHeader=e.req.headers["x-ai-stand-display-name"];'
        "const aiStandDisplayName=e.authResult.method===`trusted-proxy`&&"
        "!e.authResult.delegation&&!e.authResult.openclawId&&"
        'typeof aiStandHeader==="string"?aiStandHeader.trim():void 0;'
        f"let aiStandUpdatedAt={profile}.updatedAt;"
        "if(aiStandDisplayName&&/^[A-Za-z0-9._@-]{1,128}$/.test(aiStandDisplayName)"
        f"&&{profile}.displayName!==aiStandDisplayName)"
        f"aiStandUpdatedAt=(await aiStandSetDisplayName({profile_id},aiStandDisplayName,{{assertCurrent}})).profile.updatedAt;"
        f"{declaration} c=await prepareHttpProfile({profile_id},aiStandUpdatedAt,assertCurrent,"
    )
    return replace_once(source, before, after)


def reviewed_sources(files: dict[str, bytes], expected: dict[str, str]) -> None:
    for name, sha256 in expected.items():
        if name not in files or hashlib.sha256(files[name]).hexdigest() != sha256:
            raise ValueError(f"Reviewed module hash mismatch: {name}")


def patch_sources(files: dict[str, bytes]) -> dict[str, bytes]:
    reviewed_sources(files, TARGET_HASHES)
    source = replace_once(
        files[WORKER_MODULE].decode(),
        'import{a as He,i as Ue,o as We,r as Ge,s as Ke,t as qe}from"./worker-chunk-eMiXlecI.mjs";',
        'import{a as He,f as aiStandSetDisplayName,i as Ue,o as We,r as Ge,s as Ke,t as qe}from"./worker-chunk-eMiXlecI.mjs";',
    )
    return {**files, WORKER_MODULE: patch_profile(source, profile="r", profile_id="o", declaration="let").encode()}


def patch_host_sources(files: dict[str, bytes]) -> dict[str, bytes]:
    reviewed_sources(files, HOST_TARGET_HASHES)
    source = replace_once(
        files[HOST_MODULE].decode(),
        'import{a as ensureCanonicalUserProfileForOpenClawIdIdentity,i as ensureCanonicalUserProfileForEmail,',
        'import{a as ensureCanonicalUserProfileForOpenClawIdIdentity,d as aiStandSetDisplayName,i as ensureCanonicalUserProfileForEmail,',
    )
    return {HOST_MODULE: patch_profile(source, profile="a", profile_id="s", declaration="const").encode()}


def read_bundle(path: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    total = 0
    with tarfile.open(path, "r:gz") as archive:
        for entry in archive:
            name = entry.name
            parts = PurePosixPath(name).parts
            if (not entry.isfile() or entry.mode != 0o700 or not parts or
                    any(part in ("", ".", "..") for part in parts) or
                    name.startswith("/") or "\\" in name or
                    str(PurePosixPath(name)) != name or name in files or
                    not (re.fullmatch(r"[A-Za-z0-9_.-]+\.mjs", name) or name in NATIVE_SIDECARS)):
                raise ValueError("Unexpected worker artifact entry")
            total += entry.size
            if entry.size > 256 * 1024 * 1024 or total > 1024 * 1024 * 1024:
                raise ValueError("Worker artifact exceeds reviewed limits")
            reader = archive.extractfile(entry)
            assert reader is not None
            data = reader.read()
            if len(data) != entry.size:
                raise ValueError("Truncated worker artifact entry")
            files[name] = data
    if "worker.mjs" not in files:
        raise ValueError("Worker artifact entrypoint is missing")
    return files


def bundle_hash(files: dict[str, bytes]) -> str:
    digest = hashlib.sha256(b"openclaw-worker-bundle-v1\0")
    for name in sorted(files):
        data = files[name]
        digest.update(f"{name}\0{0o700:o}\0{len(data)}\0{hashlib.sha256(data).hexdigest()}\0".encode())
    return digest.hexdigest()


def write_bundle(path: Path, files: dict[str, bytes]) -> None:
    # Deterministic file metadata and gzip header; all original bytes/modes other
    # than the reviewed resolver remain identical.
    with path.open("xb") as destination:
        with gzip.GzipFile(fileobj=destination, mode="wb", filename="", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for name in sorted(files):
                    entry = tarfile.TarInfo(name)
                    entry.mode, entry.size = 0o700, len(files[name])
                    archive.addfile(entry, io.BytesIO(files[name]))


def patch_package(root: Path) -> str:
    root = root.resolve(strict=True)
    if json.loads((root / "package.json").read_text())["version"] != VERSION:
        raise ValueError(f"Worker patch requires exactly OpenClaw {VERSION}")
    host_files = {}
    for name in HOST_TARGET_HASHES:
        path = root / "dist" / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Reviewed host module is missing or unsafe: {name}")
        host_files[name] = path.read_bytes()
    # Validate every host fingerprint and exact snippet before modifying either
    # graph. A mixed install is rejected, not silently partially patched.
    patched_host = patch_host_sources(host_files)
    directory = root / "dist/worker-artifacts"
    archives = sorted(directory.glob("*.tar.gz"))
    original = directory / f"{ORIGINAL_BUNDLE}.tar.gz"
    if archives != [original] or original.is_symlink():
        raise ValueError("Expected exactly the reviewed original worker archive")
    if hashlib.sha256(original.read_bytes()).hexdigest() != ORIGINAL_ARCHIVE_SHA256:
        raise ValueError("Original worker archive checksum mismatch")
    files = read_bundle(original)
    if bundle_hash(files) != ORIGINAL_BUNDLE:
        raise ValueError("Original worker manifest hash mismatch")
    patched = patch_sources(files)
    digest = bundle_hash(patched)
    candidate = directory / f"{digest}.tar.gz"
    write_bundle(candidate, patched)
    if bundle_hash(read_bundle(candidate)) != digest:
        candidate.unlink()
        raise ValueError("Patched worker artifact validation failed")
    for name, data in patched_host.items():
        (root / "dist" / name).write_bytes(data)
    original.unlink()  # Replace only the exact image-owned, verified artifact.
    (root / "ai-stand-worker-patches.json").write_text(json.dumps({
        "version": VERSION,
        "originalBundle": ORIGINAL_BUNDLE,
        "bundle": digest,
        "patches": ["authentik-display-only-name"],
        "modules": {name: hashlib.sha256(patched[name]).hexdigest() for name in TARGET_HASHES},
        "hostModules": {name: hashlib.sha256(patched_host[name]).hexdigest() for name in HOST_TARGET_HASHES},
    }, sort_keys=True) + "\n")
    return digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package_root", type=Path)
    args = parser.parse_args()
    print(f"OPENCLAW_WORKER_PATCH_COMPLETE version={VERSION} bundle={patch_package(args.package_root)}")
