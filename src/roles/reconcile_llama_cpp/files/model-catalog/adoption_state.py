"""Validation helpers for the one-time exit from model adoption mode."""
from __future__ import annotations

import hashlib
import json
import re
import stat
from pathlib import Path

from desired import read_protected_json


HEX = re.compile(r"^[a-f0-9]{64}$")


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def profile_digest(profile) -> str:
    return hashlib.sha256(canonical(profile)).hexdigest()


def protected_snapshot(path: Path, limit: int = 1024 * 1024) -> bytes:
    """Read an installation-owned 0600 file without following its final path."""
    import os

    path = Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("protected model state path is unsafe")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_size > limit):
            raise ValueError("protected model state file must be root-owned 0600")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            body = stream.read(limit + 1)
        if len(body) > limit:
            raise ValueError("protected model state file exceeds size limit")
        return body
    finally:
        os.close(descriptor)


def validate_adoption_exit(receipt, installation: str, profile: dict) -> dict:
    fields = {"version", "installation", "profileSha256", "initialGeneration",
              "activeConfigSha256", "confirmedAt"}
    if (not isinstance(receipt, dict) or set(receipt) != fields
            or type(receipt.get("version")) is not int or receipt["version"] != 1
            or receipt.get("installation") != installation
            or not HEX.fullmatch(str(receipt.get("profileSha256", "")))
            or receipt["profileSha256"] != profile_digest(profile)
            or not HEX.fullmatch(str(receipt.get("initialGeneration", "")))
            or not HEX.fullmatch(str(receipt.get("activeConfigSha256", "")))
            or type(receipt.get("confirmedAt")) is not int or receipt["confirmedAt"] <= 0):
        raise ValueError("adoption exit receipt is invalid or belongs to another installation profile")
    return receipt


def initial_reconcile_allowed(storage_root: str, installation: str, repo: Path) -> bool:
    """Accept only a protected fresh-install marker bound to the deployed profile."""
    try:
        storage = Path(storage_root)
        if (not storage.is_absolute() or storage == Path('/') or '..' in storage.parts
                or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,100}', installation)):
            return False
        marker = read_protected_json(storage / 'ai-stand-data/models/fresh-start.json')
        profile_path = repo / "deployment.json"
        if profile_path.is_symlink() or not profile_path.is_file():
            return False
        profile = json.loads(profile_path.read_bytes())
        return (isinstance(marker, dict) and set(marker) == {'version', 'installation', 'profileSha256'}
                and type(marker.get('version')) is int and marker.get('version') == 1
                and marker.get('installation') == installation
                and marker.get('profileSha256') == profile_digest(profile)
                and profile.get('installation') == installation
                and profile.get('storage', {}).get('root') == storage_root)
    except (OSError, ValueError, TypeError, KeyError):
        return False


def ordinary_reconcile_allowed(storage_root: str, installation: str) -> bool:
    """Unlock steady-state jobs only after explicit current-attribute confirmation."""
    try:
        storage = Path(storage_root)
        if (not storage.is_absolute() or storage == Path("/") or ".." in storage.parts
                or any(part.is_symlink() for part in (storage, *storage.parents))):
            return False
        state = storage / "ai-stand-data" / "models"
        profile_path = state / "instances.json"
        active_path = state / "active.json"
        receipt_path = state / "adoption-exit.json"
        profile = read_protected_json(profile_path)
        active = read_protected_json(active_path)
        if (not isinstance(profile, dict) or set(profile) != {"version", "instances"}
                or type(profile.get("version")) is not int or profile["version"] != 1
                or not isinstance(active, dict) or set(active) != {"version", "applied", "ready"}
                or type(active.get("version")) is not int or active["version"] != 1
                or not isinstance(active.get("applied"), dict) or not isinstance(active.get("ready"), dict)):
            return False
        validate_adoption_exit(read_protected_json(receipt_path), installation, profile)
        return True
    except (OSError, ValueError, TypeError, KeyError):
        return False
