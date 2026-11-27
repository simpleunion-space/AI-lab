#!/usr/bin/env python3
"""Create only a profiled model root without following host symlinks."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def prepare(request):
    if (not isinstance(request, dict) or set(request) != {"version", "nodeId", "storage", "root"}
            or request["version"] != 1 or not re.fullmatch(r"[a-z0-9]{25}", str(request["nodeId"]))):
        raise ValueError("invalid model root request")
    storage, root = Path(request["storage"]), Path(request["root"])
    base = storage / "llamacpp-data"
    if (not storage.is_absolute() or storage.parent == Path("/") or ".." in storage.parts
            or not root.is_absolute() or ".." in root.parts or not root.is_relative_to(base) or root == base):
        raise ValueError("model root escapes installation")
    node = subprocess.run(["docker", "info", "--format", "{{.Swarm.NodeID}}"], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=20, check=False)
    if node.returncode or node.stdout.decode("ascii").strip() != request["nodeId"]:
        raise ValueError("model root preparation is on the wrong node")
    inspected_storage = Path("/run/host-storage-parent") / storage.name
    inspected_base = inspected_storage / "llamacpp-data"
    if any(path.is_symlink() for path in (inspected_base, *inspected_base.parents)):
        raise ValueError("model storage base traverses a symlink")
    read_fd = os.open(inspected_base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    write_fd = os.open("/run/model-parent", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        left, right = os.fstat(read_fd), os.fstat(write_fd)
        if ((left.st_dev, left.st_ino) != (right.st_dev, right.st_ino) or left.st_uid != 0
                or stat.S_IMODE(left.st_mode) & 0o022):
            raise ValueError("model storage base is not the protected profile path")
        for part in root.relative_to(base).parts:
            try:
                os.mkdir(part, 0o755, dir_fd=write_fd)
                os.fsync(write_fd)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=write_fd)
            info = os.fstat(child)
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
                os.close(child)
                raise ValueError("existing model root is not root-controlled")
            os.close(write_fd); write_fd = child
    finally:
        os.close(read_fd); os.close(write_fd)
    return {"version": 1, "nodeId": request["nodeId"], "root": str(root), "status": "ready"}


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2 or Path(sys.argv[1]).stat().st_size > 16384:
            raise ValueError("invalid root preparation request")
        print(json.dumps(prepare(json.loads(Path(sys.argv[1]).read_text())), sort_keys=True, separators=(",", ":")))
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print("model root preparation failed", file=sys.stderr)
        raise SystemExit(1) from None
