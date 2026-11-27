#!/usr/bin/env python3
"""Prepare Portainer's service app password and its separate API identity.

Run as root on the installation's Authentik node after the standard reconcile
account has been provisioned. Inputs and locations are read from the profile.
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "components/authentik/provision_portainer_oauth_identity.py"
BOOTSTRAP = ROOT / "components/portainer/bootstrap_reconcile.py"
PREFIX = b"AI_STAND_PORTAINER_APP_PASSWORD "
SECRET_NAME = "portainer-reconsiler-authentik-app-password"


class PrepareError(Exception):
    pass


def secure_directory(path: Path, *, create: bool = False) -> None:
    if create:
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise PrepareError("unsafe_protected_directory")


def existing_secret(path: Path) -> bytes:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise PrepareError("unsafe_app_password_file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as handle:
        check = os.fstat(handle.fileno())
        if (check.st_dev, check.st_ino, check.st_uid, check.st_gid, stat.S_IMODE(check.st_mode), check.st_nlink) != (
                info.st_dev, info.st_ino, 0, 0, 0o600, 1):
            raise PrepareError("unsafe_app_password_file")
        value = handle.read(4097)
    if not 16 <= len(value) <= 4096 or not re.fullmatch(rb"[!-~]+", value):
        raise PrepareError("invalid_app_password_file")
    return value


def fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save_or_compare(path: Path, value: bytes) -> str:
    """Create once, or compare the existing protected secret without replacing it."""
    if not 16 <= len(value) <= 4096 or not re.fullmatch(rb"[!-~]+", value):
        raise PrepareError("invalid_app_password_response")
    if path.exists() or path.is_symlink():
        if not hmac.compare_digest(existing_secret(path), value):
            raise PrepareError("app_password_conflict")
        return "unchanged"
    candidate = path.parent / ("." + path.name + "." + secrets.token_hex(12))
    fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(candidate, path, follow_symlinks=False)
        except FileExistsError:
            if not hmac.compare_digest(existing_secret(path), value):
                raise PrepareError("app_password_conflict") from None
            return "unchanged"
    finally:
        candidate.unlink(missing_ok=True)
        fsync_directory(path.parent)
    return "created"


def parse_profile(profile: dict) -> dict:
    try:
        stack = profile["stack"]
        storage = profile["storage"]["root"]
        auth = profile["domains"]["authentik"]
        portainer = profile["domains"]["portainer"]
        node = profile["deploymentNode"]
        selected = profile["components"]
        reconciles = profile["reconciles"]
    except (KeyError, TypeError):
        raise PrepareError("profile_invalid") from None
    if (not isinstance(stack, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", stack)
            or not isinstance(storage, str) or not PurePosixPath(storage).is_absolute()
            or ".." in PurePosixPath(storage).parts or storage != str(PurePosixPath(storage))
            or not isinstance(node, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", node)
            or not isinstance(selected, list) or "authentik" not in selected or "portainer" not in selected
            or not isinstance(reconciles, list) or "portainer-reconcile" not in reconciles):
        raise PrepareError("profile_invalid")
    for host in (auth, portainer):
        if (not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host)
                or ".." in host or len(host) > 253):
            raise PrepareError("profile_invalid")
    if auth.lower() == portainer.lower():
        raise PrepareError("profile_invalid")
    return {"stack": stack, "storage": Path(storage), "auth": auth, "portainer": portainer, "node": node}


def command(args: list[str], *, payload: bytes | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise PrepareError("command_unavailable") from None


def find_container(stack: str) -> str:
    result = command(["docker", "ps", "--filter", f"label=com.docker.swarm.service.name={stack}_authentik-server",
                      "--format", "{{.ID}}"])
    if result.returncode:
        raise PrepareError("authentik_server_unavailable")
    ids = result.stdout.decode("ascii", "replace").splitlines()
    if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", ids[0]):
        raise PrepareError("authentik_server_not_unique")
    return ids[0]


def provision(container: str, domain: str, helper: Path = HELPER) -> bytes:
    result = command(["docker", "exec", "-i", "-e", "AI_STAND_PORTAINER_SERVICE_EMAIL_DOMAIN=" + domain,
                      container, "ak", "shell"], payload=helper.read_bytes())
    if result.returncode:
        raise PrepareError("authentik_identity_preparation_failed")
    matches = [line[len(PREFIX):] for line in result.stdout.splitlines() if line.startswith(PREFIX)]
    if len(matches) != 1:
        raise PrepareError("app_password_response_invalid")
    return matches[0]


def prepare(profile: dict, node: str, *, retain_issued_token: bool = False) -> str:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise PrepareError("root_required")
    settings = parse_profile(profile)
    if node != settings["node"]:
        raise PrepareError("wrong_installation_node")
    storage = settings["storage"]
    # The data roots are installation resources, and must already exist.
    for parent in (storage, storage / "ai-stand-data"):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PrepareError("unsafe_storage_directory")
    secret_dir = storage / "_secrets"
    state_dir = storage / "ai-stand-data" / "portainer-reconcile-state"
    secure_directory(secret_dir, create=True)
    secure_directory(state_dir, create=True)
    container = find_container(settings["stack"])
    value = provision(container, settings["auth"])
    password_file = secret_dir / SECRET_NAME
    save_or_compare(password_file, value)
    argv = [sys.executable, str(BOOTSTRAP),
                      "--authentik", "https://" + settings["auth"],
                      "--portainer", "https://" + settings["portainer"],
                      "--authentik-container", container, "--app-password-file", str(password_file),
                      "--admin-password-file", str(secret_dir / "portainer-admin-password"),
                      "--state-dir", str(state_dir)]
    if retain_issued_token:
        argv.append("--retain-issued-token")
    result = command(argv, timeout=600)
    output = result.stdout.decode("ascii", "replace").strip()
    if result.returncode:
        match = re.fullmatch(r"portainer_reconcile_bootstrap=failed reason=([a-z0-9_]+)", output)
        raise PrepareError("bootstrap_" + (match.group(1) if match else "failed"))
    if output not in ("portainer_reconcile_bootstrap=created", "portainer_reconcile_bootstrap=unchanged"):
        raise PrepareError("bootstrap_response_invalid")
    return output.split("=", 1)[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", args.installation):
        print("portainer_reconcile_prepare=failed reason=installation_invalid")
        return 1
    try:
        path = ROOT / "deployment.json"
        profile = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(profile, dict) or profile.get("installation") != args.installation:
            raise PrepareError("profile_invalid")
        print("portainer_reconcile_prepare=" + prepare(profile, args.node_name))
        return 0
    except PrepareError as error:
        print("portainer_reconcile_prepare=failed reason=" + str(error))
    except (OSError, ValueError, TypeError):
        print("portainer_reconcile_prepare=failed reason=operation_failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
