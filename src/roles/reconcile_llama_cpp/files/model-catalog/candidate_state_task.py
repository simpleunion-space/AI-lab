#!/usr/bin/env python3
"""Create a generation-owned empty model state on its assigned Swarm node."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def ensure_dir(parent, name, uid, gid, mode):
    created = False
    try:
        os.mkdir(name, mode, dir_fd=parent)
        created = True
    except FileExistsError:
        pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if created:
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(parent)
        info = os.fstat(fd)
        if info.st_uid != uid or info.st_gid != gid or stat.S_IMODE(info.st_mode) != mode:
            raise ValueError("candidate directory ownership differs")
        return fd
    except BaseException:
        os.close(fd)
        raise


def create(request):
    if (not isinstance(request, dict) or set(request) != {"version", "nodeId", "root", "instanceGeneration"}
            or request["version"] != 1 or not re.fullmatch(r"[a-z0-9]{25}", str(request["nodeId"]))
            or not re.fullmatch(r"[a-f0-9]{64}", str(request["instanceGeneration"]))):
        raise ValueError("invalid candidate state request")
    root = Path(request["root"])
    if (not root.is_absolute() or root == Path("/") or ".." in root.parts
            or any(component.is_symlink() for component in (root, *root.parents))):
        raise ValueError("unsafe candidate state root")
    result = subprocess.run(["docker", "info", "--format", "{{.Swarm.NodeID}}"], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode or result.stdout.decode("ascii").strip() != request["nodeId"]:
        raise ValueError("candidate state job ran on wrong node")
    descriptors = []
    try:
        descriptors.append(os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        root_info = os.fstat(descriptors[-1])
        if root_info.st_uid != 0 or stat.S_IMODE(root_info.st_mode) & 0o022:
            raise ValueError("candidate model root is not root-controlled")
        descriptors.append(ensure_dir(descriptors[-1], "generations", 0, 0, 0o755))
        descriptors.append(ensure_dir(descriptors[-1], request["instanceGeneration"], 0, 0, 0o755))
        descriptors.append(ensure_dir(descriptors[-1], "state", 10000, 20000, 0o750))
        if os.listdir(descriptors[-1]):
            raise ValueError("candidate state is not empty")
    finally:
        for fd in reversed(descriptors):
            os.close(fd)
    return {"version": 1, "nodeId": request["nodeId"], "instanceGeneration": request["instanceGeneration"],
            "stateRoot": str(root / "generations" / request["instanceGeneration"] / "state")}


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2 or Path(sys.argv[1]).stat().st_size > 16384:
            raise ValueError("invalid candidate state request")
        print(json.dumps(create(json.loads(Path(sys.argv[1]).read_text())), sort_keys=True, separators=(",", ":")))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("candidate state preparation failed", file=sys.stderr)
        raise SystemExit(1) from None
