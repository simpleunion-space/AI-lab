#!/usr/bin/env python3
"""Back up Portainer and Authentik before an OAuth owner capture can create a user."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
PORTAINER_DIR = Path(__file__).resolve().parent
if str(PORTAINER_DIR) not in sys.path:
    sys.path.insert(0, str(PORTAINER_DIR))
RECONCILE_DIR = ROOT / "reconciles/portainer"
if str(RECONCILE_DIR) not in sys.path:
    sys.path.insert(0, str(RECONCILE_DIR))

import bootstrap_reconcile as bootstrap
import prepare_reconcile as prepare
import uuid_scope

RECEIPT = "owner-capture-backup.json"
MAX_AGE_SECONDS = 900


class BackupError(Exception):
    pass


def read_private(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > limit):
            raise BackupError("backup_metadata_invalid")
        return stream.read(limit + 1)


def write_receipt(path: Path, value: dict) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".owner-capture-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(json.dumps(value, sort_keys=True).encode())
            stream.flush(); os.fsync(stream.fileno())
        if path.exists() or path.is_symlink():
            read_private(path, 65536)
        os.replace(tmp, path)
        prepare.fsync_directory(path.parent)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def make(profile: dict, settings: dict, directory: Path) -> None:
    storage = settings["storage"]
    client = bootstrap.Client("https://" + settings["auth"], "https://" + settings["portainer"])
    admin = client.call(client.portainer + "/api/auth", {
        "Username": "admin", "Password": bootstrap.protected(storage / "_secrets/portainer-admin-password")}).get("jwt")
    if not isinstance(admin, str) or not admin:
        raise BackupError("portainer_admin_unavailable")
    me = client.call(client.portainer + "/api/users/me", jwt=admin)
    if me.get("Id") != 1 or me.get("Role") != 1:
        raise BackupError("portainer_admin_unverified")
    backup = uuid_scope.backup(settings, profile, client, admin)
    manifest_bytes = read_private(backup / "sha256.json", 65536)
    receipt = {"version": 1, "installation": profile["installation"], "created_at": int(time.time()),
               "backup": str(backup), "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest()}
    write_receipt(directory / RECEIPT, receipt)
    print("owner_capture_backup_path=" + str(backup), flush=True)


def verify(profile: dict, settings: dict, directory: Path) -> None:
    try:
        receipt = json.loads(read_private(directory / RECEIPT, 65536))
        root = Path(profile["deployment"]["backupRoot"])
        backup = Path(receipt["backup"])
        now = int(time.time())
        if (not isinstance(receipt, dict) or set(receipt) != {"version", "installation", "created_at", "backup", "manifest_sha256"}
                or receipt["version"] != 1 or receipt["installation"] != profile["installation"]
                or type(receipt["created_at"]) is not int or not 0 <= now - receipt["created_at"] <= MAX_AGE_SECONDS
                or not root.is_absolute() or backup.parent != root or not backup.name.startswith("portainer-uuid-")
                or not re.fullmatch(r"[0-9a-f]{64}", receipt["manifest_sha256"])):
            raise BackupError("backup_receipt_invalid")
        prepare.secure_directory(root)
        prepare.secure_directory(backup)
        manifest_bytes = read_private(backup / "sha256.json", 65536)
        if hashlib.sha256(manifest_bytes).hexdigest() != receipt["manifest_sha256"]:
            raise BackupError("backup_receipt_checksum_mismatch")
        manifest = json.loads(manifest_bytes)
        if not isinstance(manifest, dict) or set(manifest) != {"authentik.dump", "portainer.tar.gz", "service-specs.json"}:
            raise BackupError("backup_manifest_invalid")
        for name, expected in manifest.items():
            if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise BackupError("backup_manifest_invalid")
            info = (backup / name).lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size <= 0):
                raise BackupError("backup_metadata_invalid")
            if uuid_scope.checksum(backup / name) != expected:
                raise BackupError("backup_checksum_mismatch")
        specs = json.loads(read_private(backup / "service-specs.json", 16 * 1024 * 1024))
        expected_names = [settings["stack"] + "_authentik-server", settings["stack"] + "_authentik-postgresql", settings["stack"] + "_portainer"]
        actual = json.loads(uuid_scope.docker(["service", "inspect", *expected_names]).stdout)
        before = {row.get("Spec", {}).get("Name"): (row.get("ID"), row.get("Spec")) for row in specs}
        current = {row.get("Spec", {}).get("Name"): (row.get("ID"), row.get("Spec")) for row in actual}
        if set(before) != set(expected_names) or before != current:
            raise BackupError("backup_service_specs_changed")
    except (KeyError, OSError, ValueError, TypeError, json.JSONDecodeError, prepare.PrepareError, uuid_scope.ScopeError):
        raise BackupError("backup_verification_failed") from None


def deploy_preflight(profile: dict, settings: dict, directory: Path) -> None:
    """Back up current state and prove every existing OAuth account is bound."""
    make(profile, settings, directory)
    verify(profile, settings, directory)
    # This is deliberately read-only: unregistered or ambiguous owners stop
    # publication instead of being guessed, rewritten, or granted a role.
    uuid_scope.live_readonly_preflight(settings)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "verify", "deploy-preflight"))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    try:
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise BackupError("root_required")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", args.installation):
            raise BackupError("installation_invalid")
        profile = json.loads((ROOT / "deployment.json").read_text(encoding="utf-8"))
        if profile.get("installation") != args.installation:
            raise BackupError("profile_invalid")
        settings = prepare.parse_profile(profile)
        if args.node_name != settings["node"]:
            raise BackupError("wrong_installation_node")
        directory = settings["storage"] / "ai-stand-data/portainer"
        prepare.secure_directory(directory, create=True)
        if args.operation == "prepare":
            make(profile, settings, directory)
            verify(profile, settings, directory)
            print("owner_capture_backup=verified")
        elif args.operation == "verify":
            verify(profile, settings, directory)
            print("owner_capture_backup=verified")
        else:
            deploy_preflight(profile, settings, directory)
            print("portainer_deploy_preflight=ready")
        return 0
    except (BackupError, bootstrap.BootstrapError, prepare.PrepareError, uuid_scope.ScopeError) as error:
        print("owner_capture_backup=failed reason=" + str(error))
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print("owner_capture_backup=failed reason=operation_failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
