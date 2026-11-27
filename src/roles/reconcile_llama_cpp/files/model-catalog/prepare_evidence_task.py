#!/usr/bin/env python3
"""Node-local immutable artifact proof for the staged model controller."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def check_file(root, artifact):
    root = Path(root)
    if not root.is_absolute() or any(part.is_symlink() for part in (root, *root.parents)):
        raise ValueError("unsafe model root")
    parts = ("models", *artifact["path"].split("/"))
    if any(part in ("", ".", "..") or "\\" in part for part in parts):
        raise ValueError("unsafe artifact path")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = None
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = next_fd
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size != artifact["size"]:
            raise ValueError("artifact size or file type differs")
        digest = hashlib.sha256()
        while chunk := os.read(fd, 4 * 1024 * 1024):
            digest.update(chunk)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or digest.hexdigest() != artifact["sha256"]):
            raise ValueError("artifact changed or checksum differs")
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def verify(request):
    fields = {"version", "generation", "instance", "nodeId", "node", "root", "artifacts"}
    if not isinstance(request, dict) or set(request) != fields or request["version"] != 1:
        raise ValueError("invalid preparation request")
    if (not re.fullmatch(r"[a-f0-9]{64}", str(request["generation"]))
            or not re.fullmatch(r"[a-z0-9]{25}", str(request["nodeId"]))
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", str(request["instance"]))
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", str(request["node"]))
            or not isinstance(request["root"], str) or not isinstance(request["artifacts"], list)
            or not request["artifacts"] or len(request["artifacts"]) > 256):
        raise ValueError("invalid preparation request values")
    node = subprocess.run(["docker", "info", "--format", "{{.Swarm.NodeID}}"], check=False,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    if node.returncode or node.stdout.decode("ascii").strip() != request["nodeId"]:
        raise ValueError("preparation proof ran on wrong node")
    hashes = set()
    for artifact in request["artifacts"]:
        if (not isinstance(artifact, dict) or set(artifact) != {"path", "size", "sha256"}
                or not isinstance(artifact["path"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", str(artifact["sha256"]))
                or type(artifact["size"]) is not int or artifact["size"] <= 0):
            raise ValueError("invalid artifact proof request")
        check_file(request["root"], artifact)
        hashes.add(artifact["sha256"])
    return {"version": 1, "generation": request["generation"], "instance": request["instance"],
            "nodeId": request["nodeId"], "node": request["node"], "artifacts": sorted(hashes)}


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ValueError("preparation request missing")
        path = Path(sys.argv[1])
        if path.stat().st_size > 1024 * 1024:
            raise ValueError("preparation request too large")
        print(json.dumps(verify(json.loads(path.read_text())), sort_keys=True, separators=(",", ":")))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("node-local artifact verification failed", file=sys.stderr)
        raise SystemExit(1) from None
