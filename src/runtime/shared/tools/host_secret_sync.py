#!/usr/bin/env python3
"""Copy a small allowlisted set of protected host credentials over SSH stdin."""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys


CODER_HOST_SECRETS = frozenset({"coder-admin-password", "coder-postgres-password"})
MAX_SECRET_BYTES = 16 * 1024


def safe_failure_code(output: str) -> str:
    """Map known host-operation messages to allowlisted, non-sensitive codes."""
    text = output.casefold()
    if "host key verification failed" in text or "remote host identification has changed" in text:
        return "SSH_HOST_KEY_FAILED"
    if "permission denied" in text and "publickey" in text:
        return "SSH_AUTH_FAILED"
    if "could not resolve hostname" in text or "name or service not known" in text:
        return "SSH_DNS_FAILED"
    if "connection timed out" in text or "no route to host" in text:
        return "SSH_UNREACHABLE"
    if "connection refused" in text:
        return "SSH_REFUSED"
    if ("another ai-stand apply operation is already running" in text
            or "another ai-stand apply run is active" in text):
        return "HOST_LOCK_BUSY"
    if "openclaw identity migration target differs from legacy config" in text:
        return "OPENCLAW_IDENTITY_CONFIG_CONFLICT"
    if "a required root-only credential file is unavailable" in text:
        return "REQUIRED_CREDENTIAL_MISSING"
    if "credential is unavailable:" in text:
        return "HOST_CREDENTIAL_MISSING"
    if "credential metadata" in text or "credential files must be regular" in text:
        return "HOST_CREDENTIAL_METADATA_INVALID"
    if "credential conflicts with the existing file" in text:
        return "HOST_CREDENTIAL_CONFLICT"
    if "coder and postgresql must be running locally" in text:
        return "CODER_DEPENDENCY_NOT_READY"
    if "did not become ready" in text or "did not reach" in text:
        return "SERVICE_NOT_READY"
    if re.search(r"coder\s+(get|post|put|delete)\s+request failed\s*\(http\s+[1-5][0-9]{2}\)", text):
        return "CODER_API_HTTP_FAILURE"
    if "coder reconcile api key did not authenticate" in text:
        return "CODER_TOKEN_AUTH_FAILED"
    if "coder reconcile account lacks" in text or "required owner permission" in text:
        return "CODER_ACCOUNT_ROLE_INVALID"
    portainer_error = re.search(r"portainer_reconcile_prepare=failed reason=([a-z0-9_]+)", text)
    if portainer_error:
        return "PORTAINER_RECONCILE_PREPARE_" + portainer_error.group(1).upper()
    return "REMOTE_COMMAND_FAILED"


class HostSecretError(ValueError):
    """Safe error for protected host secret synchronization."""


def _validate_directory(path: Path, *, create: bool) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise HostSecretError("invalid protected secret directory")
    if create and not path.exists():
        parent = path.parent
        try:
            parent_info = parent.lstat()
        except OSError as exc:
            raise HostSecretError("protected storage root is unavailable") from exc
        if (stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode)
                or parent_info.st_uid != 0):
            raise HostSecretError("protected storage root has unsafe metadata")
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise HostSecretError("cannot create protected secret directory") from exc
    try:
        info = path.lstat()
    except OSError as exc:
        raise HostSecretError("protected secret directory is unavailable") from exc
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o700)):
        raise HostSecretError("protected secret directory has unsafe metadata")


def _read_protected_file(path: Path, *, expected_directory: Path) -> bytes:
    try:
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode)
                or (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode), before.st_nlink)
                != (0, 0, 0o600, 1)):
            raise HostSecretError(f"unsafe credential metadata: {path.name}")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            after = os.fstat(handle.fileno())
            if ((before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                    or not stat.S_ISREG(after.st_mode)
                    or (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode), after.st_nlink)
                    != (0, 0, 0o600, 1)):
                raise HostSecretError(f"credential changed while reading: {path.name}")
            data = handle.read(MAX_SECRET_BYTES + 1)
    except HostSecretError:
        raise
    except OSError as exc:
        raise HostSecretError(f"credential is unavailable: {path.name}") from exc
    if path.parent != expected_directory or not data or len(data) > MAX_SECRET_BYTES:
        raise HostSecretError(f"credential has invalid size or location: {path.name}")
    return data


def build_payload(secret_dir: Path, names: list[str] | tuple[str, ...]) -> dict[str, object]:
    """Read existing root-only allowlisted files and return an SSH-safe payload."""
    _validate_directory(secret_dir, create=False)
    if (not names or len(names) != len(set(names))
            or any(name not in CODER_HOST_SECRETS for name in names)):
        raise HostSecretError("invalid host credential selection")
    files: dict[str, str] = {}
    for name in sorted(names):
        value = _read_protected_file(secret_dir / name, expected_directory=secret_dir)
        files[name] = base64.b64encode(value).decode("ascii")
    return {"schemaVersion": 1, "files": files}


def install_payload(secret_dir: Path, payload: object) -> dict[str, str]:
    """Install missing files, accept byte-identical retries, and reject drift."""
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        raise HostSecretError("invalid host credential payload")
    encoded_files = payload.get("files")
    if (not isinstance(encoded_files, dict) or not encoded_files
            or any(name not in CODER_HOST_SECRETS for name in encoded_files)):
        raise HostSecretError("invalid host credential selection")
    _validate_directory(secret_dir, create=True)
    result: dict[str, str] = {}
    for name, encoded in sorted(encoded_files.items()):
        if not isinstance(encoded, str):
            raise HostSecretError(f"invalid credential encoding: {name}")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HostSecretError(f"invalid credential encoding: {name}") from exc
        if not data or len(data) > MAX_SECRET_BYTES:
            raise HostSecretError(f"credential has invalid size: {name}")
        target = secret_dir / name
        if target.exists() or target.is_symlink():
            current = _read_protected_file(target, expected_directory=secret_dir)
            if current != data:
                raise HostSecretError(f"credential conflicts with the existing file: {name}")
            result[name] = "unchanged"
            continue

        temporary = secret_dir / (".host-secret-" + secrets.token_hex(12))
        fd: int | None = None
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(fd)
            os.link(temporary, target, follow_symlinks=False)
            os.unlink(temporary)
            dir_fd = os.open(secret_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            result[name] = "installed"
        except FileExistsError:
            current = _read_protected_file(target, expected_directory=secret_dir)
            if current != data:
                raise HostSecretError(f"credential conflicts with the existing file: {name}")
            result[name] = "unchanged"
        except OSError as exc:
            raise HostSecretError(f"cannot safely install credential: {name}") from exc
        finally:
            if fd is not None:
                os.close(fd)
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    receive = subparsers.add_parser("receive")
    receive.add_argument("--storage-root", required=True, type=Path)
    send = subparsers.add_parser("send")
    send.add_argument("--storage-root", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise HostSecretError("credential receiver must run as root")
        storage = args.storage_root
        if not storage.is_absolute() or ".." in storage.parts:
            raise HostSecretError("invalid installation storage root")
        try:
            root_info = storage.lstat()
        except OSError as exc:
            raise HostSecretError("installation storage root is unavailable") from exc
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != 0:
            raise HostSecretError("installation storage root has unsafe metadata")
        if args.command == "send":
            payload = build_payload(storage / "_secrets", sorted(CODER_HOST_SECRETS))
            sys.stdout.write(json.dumps(payload, separators=(",", ":")))
            return 0
        raw = sys.stdin.buffer.read(64 * 1024 + 1)
        if not raw or len(raw) > 64 * 1024:
            raise HostSecretError("credential payload size is invalid")
        payload = json.loads(raw)
        installed = install_payload(storage / "_secrets", payload)
        for name, state in installed.items():
            print(f"{name}: {state}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"host-secret-sync: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
