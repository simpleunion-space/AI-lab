#!/usr/bin/env python3
"""Back up Authentik and prepare only Portainer reconciler API identity."""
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_reconcile import (PrepareError, find_container,
                               parse_profile, save_or_compare, secure_directory)

ROOT = Path(__file__).resolve().parents[2]
ACCOUNT = ROOT / "components/authentik/provision_reconciler_account.py"
BACKUP = ROOT / "tools/backup_postgres.py"


def read_existing_token(path: Path) -> str:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise PrepareError("existing_token_metadata_invalid")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        current = os.fstat(stream.fileno())
        if (current.st_dev, current.st_ino, current.st_uid, current.st_gid,
                stat.S_IMODE(current.st_mode), current.st_nlink) != (info.st_dev, info.st_ino, 0, 0, 0o600, 1):
            raise PrepareError("existing_token_metadata_invalid")
        raw = stream.read(4098)
    # Older installers wrote one newline; preserve that file unchanged.
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if not 16 <= len(raw) <= 4096 or not re.fullmatch(rb"[!-~]+", raw):
        raise PrepareError("existing_token_invalid")
    return raw.decode("ascii")


def backup_database(settings: dict, profile: dict) -> Path:
    root = Path(profile.get("deployment", {}).get("backupRoot", ""))
    if not root.is_absolute() or ".." in root.parts:
        raise PrepareError("backup_root_invalid")
    secure_directory(root)
    try:
        result = subprocess.run([sys.executable, str(BACKUP), settings["stack"] + "_authentik-postgresql", str(root)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=900, check=False)
    except (OSError, subprocess.SubprocessError):
        raise PrepareError("authentik_backup_unavailable") from None
    if result.returncode:
        raise PrepareError("authentik_backup_failed")
    lines = [line.removeprefix("protected backup: ") for line in result.stdout.splitlines()
             if line.startswith("protected backup: ")]
    if len(lines) != 1:
        raise PrepareError("authentik_backup_unverified")
    directory = Path(lines[0])
    if directory.parent != root or not directory.name.startswith(settings["stack"] + "_authentik-postgresql."):
        raise PrepareError("authentik_backup_unverified")
    secure_directory(directory)
    archive = directory / "database.dump"
    info = archive.lstat()
    if not archive.is_file() or archive.is_symlink() or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o077 or info.st_size <= 0:
        raise PrepareError("authentik_backup_unverified")
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    summary = (directory / "SHA256SUMS").read_text(encoding="ascii").split()
    if len(summary) != 2 or summary[0] != digest.hexdigest() or summary[1] != str(archive):
        raise PrepareError("authentik_backup_checksum_mismatch")
    return directory


def prepare_account(settings: dict) -> str:
    secret_dir = settings["storage"] / "_secrets"
    secure_directory(secret_dir)
    path = secret_dir / "portainer-reconsiler-authentik-token"
    expected = read_existing_token(path) if path.exists() or path.is_symlink() else None
    container = find_container(settings["stack"])
    # The known token, when present, is transmitted only on stdin. The account,
    # permission and token changes roll back together on any mismatch.
    source = '''
import contextlib, io
from django.db import transaction
expected = EXPECTED
program = PROGRAM
with transaction.atomic():
    capture = io.StringIO()
    with contextlib.redirect_stdout(capture):
        exec(compile(program, "provision_reconciler_account.py", "exec"), {})
    rows = [line[len("AI_STAND_RECONCILER_TOKEN "):] for line in capture.getvalue().splitlines()
            if line.startswith("AI_STAND_RECONCILER_TOKEN ")]
    if len(rows) != 1 or (expected is not None and rows[0] != expected):
        raise RuntimeError("existing identity token conflict")
print("AI_STAND_RECONCILER_TOKEN " + rows[0])
'''.replace("EXPECTED", repr(expected)).replace("PROGRAM", repr(ACCOUNT.read_text(encoding="utf-8")))
    try:
        result = subprocess.run(["docker", "exec", "-i", "-e", "AK_SERVICE_ACCOUNT=ai-stand-portainer-reconsiler",
            "-e", "AK_SERVICE_PERMISSION_PROFILE=read-user-group", container, "ak", "shell"],
            input=source.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, check=False)
    except (OSError, subprocess.SubprocessError):
        raise PrepareError("authentik_identity_unavailable") from None
    if result.returncode:
        raise PrepareError("authentik_identity_preparation_failed")
    prefix = b"AI_STAND_RECONCILER_TOKEN "
    rows = [line[len(prefix):] for line in result.stdout.splitlines() if line.startswith(prefix)]
    if len(rows) != 1:
        raise PrepareError("authentik_identity_response_invalid")
    if expected is not None:
        if rows[0] != expected.encode("ascii"):
            raise PrepareError("authentik_identity_response_invalid")
        return "unchanged"
    return save_or_compare(path, rows[0])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", args.installation):
            raise PrepareError("installation_invalid")
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise PrepareError("root_required")
        profile = json.loads((ROOT / "deployment.json").read_text(encoding="utf-8"))
        if profile.get("installation") != args.installation:
            raise PrepareError("profile_invalid")
        settings = parse_profile(profile)
        if settings["node"] != args.node_name:
            raise PrepareError("wrong_installation_node")
        backup = backup_database(settings, profile)
        print("portainer_identity_backup=" + str(backup), flush=True)
        result = prepare_account(settings)
        print("portainer_authentik_identity=" + result)
        return 0
    except PrepareError as error:
        print("portainer_authentik_identity=failed reason=" + str(error))
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print("portainer_authentik_identity=failed reason=operation_failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
