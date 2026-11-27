"""Send or receive one attested Docker image under the installation lock."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.host_maintenance import installation_lock


DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]


def inspect(ref: str) -> str:
    result = subprocess.run([*DOCKER, "image", "inspect", "--format", "{{.Id}}", ref],
                            capture_output=True, text=True, timeout=60, check=False)
    if result.returncode:
        if "No such image" in result.stderr or "No such object" in result.stderr:
            return ""
        raise ValueError("local image state could not be verified")
    value = result.stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError("invalid Docker image ID")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("send", "receive"))
    parser.add_argument("ref")
    parser.add_argument("image_id")
    args = parser.parse_args()
    if (os.geteuid() != 0 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", args.ref)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", args.image_id)):
        parser.error("root, an explicit tagged image and a full image ID are required")
    try:
        with installation_lock():
            current = inspect(args.ref)
            if args.mode == "send":
                if current != args.image_id:
                    raise ValueError("source image changed before transmission")
                subprocess.run([*DOCKER, "image", "save", args.ref], stderr=subprocess.PIPE, timeout=3600, check=True)
            else:
                if current and current != args.image_id:
                    raise ValueError("destination tag differs; select a fresh immutable image reference")
                if current == args.image_id:
                    while sys.stdin.buffer.read(1024 * 1024):
                        pass
                else:
                    subprocess.run([*DOCKER, "image", "load", "--quiet"], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, timeout=3600, check=True)
                if inspect(args.ref) != args.image_id:
                    raise ValueError("destination image ID differs after transfer")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"image artifact: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
