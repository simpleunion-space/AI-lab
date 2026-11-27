"""Protected, atomically replaceable Coder reconcile token state."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any


TOKEN = re.compile(r"[A-Za-z0-9_-]{16,256}")
KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
TOKEN_NAME = re.compile(r"ai-stand-coder-reconcile-[0-9a-f]{16}")
SCHEMA_VERSION = 1


class CredentialStateError(RuntimeError):
    pass


def ensure_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        info = path.lstat()
    except OSError as exc:
        raise CredentialStateError("Coder credential directory is unavailable") from exc
    if (not stat.S_ISDIR(info.st_mode) or path.is_symlink() or info.st_uid != 0
            or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
        raise CredentialStateError("Coder credential directory must be root-owned mode 0700")


def validate(value: Any) -> dict[str, Any]:
    if (not isinstance(value, dict) or value.get("schemaVersion") != SCHEMA_VERSION
            or not isinstance(value.get("username"), str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value["username"])
            or not isinstance(value.get("tokenName"), str) or not TOKEN_NAME.fullmatch(value["tokenName"])
            or not isinstance(value.get("keyId"), str) or not KEY_ID.fullmatch(value["keyId"])
            or not isinstance(value.get("token"), str) or not TOKEN.fullmatch(value["token"])
            or type(value.get("expiresAt")) is not int or value["expiresAt"] <= 0):
        raise CredentialStateError("Coder reconcile credential state is malformed")
    previous = value.get("previousKeyId")
    if previous is not None and (not isinstance(previous, str) or not KEY_ID.fullmatch(previous)):
        raise CredentialStateError("Coder reconcile credential transition is malformed")
    return value


def load(path: Path) -> dict[str, Any]:
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 8192):
            raise CredentialStateError("Coder reconcile credential state has unsafe metadata")
        value = json.loads(path.read_text(encoding="utf-8"))
    except CredentialStateError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CredentialStateError("Coder reconcile credential state is unavailable") from exc
    return validate(value)


def save(path: Path, value: dict[str, Any], *, replace: bool = True) -> None:
    value = validate(value)
    ensure_directory(path.parent)
    payload = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=".coder-credential-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if not replace and (path.exists() or path.is_symlink()):
            raise FileExistsError("Coder reconcile credential already exists")
        if path.is_symlink():
            raise CredentialStateError("Coder reconcile credential state cannot be a symlink")
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise CredentialStateError("Coder reconcile credential state was written unsafely")
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
