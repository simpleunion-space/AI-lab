#!/usr/bin/env python3
"""Guard Portainer OAuth migration and recover its prior application bindings."""
from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "components/authentik/portainer_oauth_gate.py"
HELPER = ROOT / "components/portainer/prepare_reconcile.py"
spec = importlib.util.spec_from_file_location("portainer_prepare_gate", HELPER)
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)
reconcile_spec = importlib.util.spec_from_file_location("portainer_gate_reconcile", ROOT / "reconciles/portainer/reconcile.py")
reconcile = importlib.util.module_from_spec(reconcile_spec)
reconcile_spec.loader.exec_module(reconcile)


class GateError(Exception):
    pass


def engine(container: str, mode: str, snapshot: dict | None = None) -> dict:
    argv = ["docker", "exec", "-i", "-e", "AI_STAND_PORTAINER_GATE_MODE=" + mode]
    if snapshot is not None:
        encoded = base64.b64encode(json.dumps(snapshot, separators=(",", ":")).encode()).decode()
        argv += ["-e", "AI_STAND_PORTAINER_GATE_EXPECTED=" + encoded]
    argv += [container, "ak", "shell"]
    try:
        result = subprocess.run(argv, input=SOURCE.read_bytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=90, check=False)
    except (OSError, subprocess.SubprocessError):
        raise GateError("authentik_gate_unavailable") from None
    lines = [line[len(b"AI_STAND_GATE "):] for line in result.stdout.splitlines() if line.startswith(b"AI_STAND_GATE ")]
    if result.returncode or len(lines) != 1:
        raise GateError("authentik_gate_operation_failed")
    try:
        value = json.loads(lines[0])
    except ValueError:
        raise GateError("authentik_gate_response_invalid") from None
    if not isinstance(value, dict):
        raise GateError("authentik_gate_response_invalid")
    return value


def read_journal(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 1_048_576):
            raise GateError("gate_journal_invalid")
        try:
            value = json.load(stream)
        except (ValueError, UnicodeError):
            raise GateError("gate_journal_invalid") from None
    if (not isinstance(value, dict) or set(value) != {"version", "application", "provider", "service_user", "code_ttl_seconds", "bindings"}
            or value["version"] != 1 or type(value["code_ttl_seconds"]) is not int
            or not 1 <= value["code_ttl_seconds"] <= 3600 or not isinstance(value["bindings"], list)):
        raise GateError("gate_journal_invalid")
    return value


def write_journal(path: Path, snapshot: dict) -> None:
    temporary = path.parent / ("." + path.name + "." + os.urandom(12).hex())
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(snapshot, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            raise GateError("gate_journal_exists") from None
    finally:
        temporary.unlink(missing_ok=True)
        prepare.fsync_directory(path.parent)


def run(mode: str, installation: str, node: str) -> str:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise GateError("root_required")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", installation):
        raise GateError("installation_invalid")
    profile = json.loads((ROOT / "deployment.json").read_text(encoding="utf-8"))
    if profile.get("installation") != installation:
        raise GateError("profile_invalid")
    settings = prepare.parse_profile(profile)
    if node != settings["node"]:
        raise GateError("wrong_installation_node")
    state = settings["storage"] / "ai-stand-data" / "portainer-reconcile-state"
    prepare.secure_directory(state)
    journal = state / "oauth-migration-gate.json"
    container = prepare.find_container(settings["stack"])
    if mode == "boundary":
        run("close", installation, node)
        try:
            snapshot = read_journal(journal)
            def verify():
                if engine(container, "verify", snapshot) != {"status": "closed"}:
                    raise GateError("gate_verify_failed")
            environment = {
                "AUTHENTIK_URL": "https://" + settings["auth"],
                "AUTHENTIK_API_TOKEN_FILE": str(settings["storage"] / "_secrets" / "portainer-reconsiler-authentik-token"),
                "PORTAINER_URL": "https://" + settings["portainer"],
                "PORTAINER_RECONCILE_STATE": str(state),
                "PORTAINER_IDENTITY_BINDINGS": str(settings["storage"] / "ai-stand-data" / "portainer" / "identities.json"),
            }
            verify()
            reconcile.prepare_uuid_boundary(environment, gate_check=verify)
            verify()
            # Leave the gate closed for the migration; `restore` reopens it.
            return "boundary_ready_gate_closed"
        except BaseException:
            try:
                run("restore", installation, node)
            except (GateError, prepare.PrepareError, OSError, ValueError):
                pass
            raise
    if mode == "close":
        if journal.exists() or journal.is_symlink():
            # A previous interrupted operation must first restore exactly its
            # prior state; do not silently replace or continue its journal.
            raise GateError("gate_recovery_required")
        snapshot = engine(container, "snapshot")
        write_journal(journal, snapshot)
        try:
            if engine(container, "close", snapshot) != {"status": "closed"}:
                raise GateError("gate_close_unverified")
            deadline = time.monotonic() + snapshot["code_ttl_seconds"] + 1
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                print("portainer_oauth_gate=waiting", flush=True)
                time.sleep(min(remaining, 30))
            if engine(container, "verify", snapshot) != {"status": "closed"}:
                raise GateError("gate_verify_failed")
        except BaseException:
            # If the process is killed, the root-only journal remains for the
            # explicit restore command on retry. Never hide a failed restore.
            try:
                engine(container, "restore", snapshot)
                journal.unlink()
                prepare.fsync_directory(state)
            except (GateError, OSError):
                pass
            raise
        return "closed"
    snapshot = read_journal(journal)
    if mode == "verify":
        if engine(container, "verify", snapshot) != {"status": "closed"}:
            raise GateError("gate_verify_failed")
        return "closed"
    if engine(container, "restore", snapshot) != {"status": "restored"}:
        raise GateError("gate_restore_unverified")
    journal.unlink()
    prepare.fsync_directory(state)
    return "restored"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("boundary", "close", "verify", "restore"))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    try:
        print("portainer_oauth_gate=" + run(args.operation, args.installation, args.node_name))
        return 0
    except (GateError, prepare.PrepareError) as error:
        print("portainer_oauth_gate=failed reason=" + str(error))
    except reconcile.KeySyncError:
        print("portainer_oauth_gate=failed reason=boundary_preparation_failed")
    except (OSError, ValueError, TypeError):
        print("portainer_oauth_gate=failed reason=operation_failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
