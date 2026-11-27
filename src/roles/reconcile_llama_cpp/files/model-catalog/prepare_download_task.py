#!/usr/bin/env python3
"""Prepare a profile-owned model root on its assigned Swarm node."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def prepare(request):
    fields = {"version", "nodeId", "instance", "role", "storage", "root"}
    if (not isinstance(request, dict) or set(request) != fields or request["version"] != 1
            or not re.fullmatch(r"[a-z0-9]{25}", str(request["nodeId"]))
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", str(request["instance"]))
            or request["role"] not in {"chat", "embedding"}):
        raise ValueError("invalid node preparation request")
    storage, root = Path(request["storage"]), Path(request["root"])
    if (not storage.is_absolute() or ".." in storage.parts or storage.parent == Path("/")
            or not root.is_absolute() or ".." in root.parts or not root.is_relative_to(storage / "llamacpp-data")
            or root == storage / "llamacpp-data"
            or any(part.is_symlink() for part in (storage, *storage.parents))):
        raise ValueError("unsafe node preparation path")
    node = subprocess.run(["docker", "info", "--format", "{{.Swarm.NodeID}}"], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=20, check=False)
    if node.returncode or node.stdout.decode("ascii").strip() != request["nodeId"]:
        raise ValueError("preparation job ran on the wrong node")
    # The manager mounts storage's parent read-only at a separate path and
    # only the exact model root writable. This exposes source path symlinks
    # without granting write access to neighbouring installation data.
    inspected_storage = Path("/run/host-storage-parent") / storage.name
    inspected_root = inspected_storage / root.relative_to(storage)
    if (any(part.is_symlink() for part in (inspected_root, *inspected_root.parents))
            or not inspected_root.is_dir()):
        raise ValueError("model root is absent or traverses a symlink")
    fd = os.open(inspected_storage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
            raise ValueError("installation storage is not root-controlled")
        for part in root.relative_to(storage).parts:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            info = os.fstat(child)
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
                os.close(child)
                raise ValueError("model directory is not root-controlled")
            os.close(fd); fd = child
    finally:
        os.close(fd)
    env = dict(os.environ)
    env["STORAGE_ROOT"] = str(storage)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    command = [sys.executable, "/run/configs/prepare.py", "--role", request["role"], "--root", str(root),
               "--desired-config", "/run/configs/desired.json", "--instances-profile", "/run/configs/profile.json",
               "--catalog", "/run/configs/catalog.json", "--instance", request["instance"],
               "--expected-node-id", request["nodeId"]]
    result = subprocess.run(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise ValueError("selected model preparation did not complete")
    return {"version": 1, "nodeId": request["nodeId"], "instance": request["instance"], "status": "prepared"}


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2 or Path(sys.argv[1]).stat().st_size > 16384:
            raise ValueError("invalid preparation request")
        print(json.dumps(prepare(json.loads(Path(sys.argv[1]).read_text())), sort_keys=True, separators=(",", ":")))
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print("node model preparation failed", file=sys.stderr)
        raise SystemExit(1) from None
