#!/usr/bin/env python3
"""Copy the protected OpenClaw controller config to the dedicated Authentik identity."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile


CURRENT_ACCOUNT = "ai-stand-openclaw-reconsiler"
CURRENT_TOKEN_FILE = "/run/secrets/openclaw-authentik-token"
LEGACY_ACCOUNTS = {"ai-stand", "ai-stand-openclaw-tenant-reader", CURRENT_ACCOUNT}
LEGACY_TOKEN_FILES = {
    CURRENT_TOKEN_FILE,
    "/mnt/storage/_secrets/openclaw-tenant-authentik-api-token",
    "/mnt/storage/_secrets/openclaw-reconsiler-authentik-token",
}


def protected_file(path: Path, *, missing_ok: bool = False) -> bytes | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    if (not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 8 * 1024 * 1024):
        raise ValueError("protected OpenClaw config metadata is unsafe")
    return path.read_bytes()


def ensure_backup(source: bytes, backup_dir: Path) -> Path:
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = backup_dir.lstat()
    if (not stat.S_ISDIR(info.st_mode) or backup_dir.is_symlink() or info.st_uid != 0 or info.st_gid != 0
            or info.st_mode & 0o077):
        raise ValueError("OpenClaw config backup directory is unsafe")
    digest = hashlib.sha256(source).hexdigest()
    target = backup_dir / f"openclaw-tenant-config-{digest}.json"
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        if protected_file(target) != source:
            raise ValueError("existing OpenClaw config backup does not match")
    else:
        with os.fdopen(fd, "wb") as stream:
            stream.write(source)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(target, 0, 0)
    if protected_file(target) != source:
        raise ValueError("OpenClaw config backup verification failed")
    return target


def migrated_bytes(source: bytes) -> bytes:
    try:
        config = json.loads(source)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("OpenClaw tenant config is invalid") from error
    if not isinstance(config, dict) or type(config.get("version")) is not int or config["version"] != 2:
        raise ValueError("OpenClaw tenant config version is unsupported")
    auth = config.get("authentik")
    if not isinstance(auth, dict):
        raise ValueError("OpenClaw Authentik config is missing")
    if auth.get("profileAccount", "ai-stand") != "ai-stand":
        raise ValueError("OpenClaw config names an unexpected shared profile account")
    # The protected m01 config predates the explicit serviceAccount field.
    # Its token path is still constrained to the known tenant Secret, and the
    # migration replaces that reference with this reconciler's own identity.
    legacy_account = auth.get("serviceAccount")
    if ((legacy_account is not None and legacy_account not in LEGACY_ACCOUNTS)
            or auth.get("apiTokenFile") not in LEGACY_TOKEN_FILES):
        raise ValueError("OpenClaw config names an unexpected Authentik identity")
    result = dict(config)
    result["authentik"] = {**auth, "serviceAccount": CURRENT_ACCOUNT,
                            "apiTokenFile": CURRENT_TOKEN_FILE, "profileAccount": "ai-stand"}
    return (json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def verify_existing_identity(target_path: Path, desired: bytes) -> None:
    """Validate a verified live target without rolling back subsequent settings."""
    spec = importlib.util.spec_from_file_location("ai_stand_openclaw_tenant_validation",
                                                  Path(__file__).with_name("reconcile.py"))
    if spec is None or spec.loader is None:
        raise ValueError("OpenClaw tenant validation unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        current = module.read_config(target_path)
        expected = json.loads(desired)
    except (module.ReconcileError, ValueError, TypeError) as error:
        raise ValueError("OpenClaw existing target config is invalid") from error
    # The previous source fixes the identity and issuer, while the active
    # target may legitimately contain newer Gateway and storage settings.
    for key in ("authentik", "issuer"):
        if current.get(key) != expected.get(key):
            raise ValueError("OpenClaw existing target has different Authentik identity")
    auth = current["authentik"]
    if (auth.get("serviceAccount") != CURRENT_ACCOUNT
            or auth.get("profileAccount") != "ai-stand"
            or auth.get("apiTokenFile") != CURRENT_TOKEN_FILE):
        raise ValueError("OpenClaw existing target has unexpected Authentik identity")


def migrate(source_path: Path, target_path: Path, backup_dir: Path, *,
            accept_existing_verified_target: bool = False) -> str:
    source = protected_file(source_path)
    assert source is not None
    desired = migrated_bytes(source)
    if source_path == target_path:
        raise ValueError("OpenClaw migration source and destination must differ")
    existing = protected_file(target_path, missing_ok=True)
    if existing is not None:
        if existing != desired:
            if not accept_existing_verified_target:
                raise ValueError("OpenClaw target config already exists with different contents")
            verify_existing_identity(target_path, desired)
            ensure_backup(source, backup_dir)
            return "unchanged"
        ensure_backup(source, backup_dir)
        return "unchanged"
    ensure_backup(source, backup_dir)
    target_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = target_path.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or target_path.parent.is_symlink()
            or parent.st_uid != 0 or parent.st_gid != 0 or parent.st_mode & 0o022):
        raise ValueError("OpenClaw config destination directory is unsafe")
    fd, temporary = tempfile.mkstemp(prefix=".openclaw-identity-", dir=target_path.parent)
    try:
        os.fchmod(fd, 0o600)
        os.fchown(fd, 0, 0)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(desired)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, target_path, follow_symlinks=False)
        os.unlink(temporary)
        directory_fd = os.open(target_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    if protected_file(target_path) != desired:
        raise ValueError("OpenClaw config migration verification failed")
    return "migrated"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--accept-existing-verified-target", action="store_true",
                        help="accept an existing target only after its active Docker Secret has been verified")
    args = parser.parse_args()
    if any(not path.is_absolute() or ".." in path.parts for path in
           (args.source, args.target, args.backup_dir)):
        parser.error("paths must be absolute and normalized")
    try:
        result = migrate(args.source, args.target, args.backup_dir,
                         accept_existing_verified_target=args.accept_existing_verified_target)
    except ValueError as error:
        if str(error) == "OpenClaw target config already exists with different contents":
            print("OpenClaw identity migration target differs from legacy config")
            return 1
        print("OpenClaw Authentik identity migration failed closed")
        return 1
    except (OSError, TypeError):
        print("OpenClaw Authentik identity migration failed closed")
        return 1
    print(f"OpenClaw Authentik identity config {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
