#!/usr/bin/env python3
"""Install the exact reviewed x86-64 Node.js bundle in a build stage."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


CHECKSUMS = {
    "24.20.0": "2f2c0da162318f0de47665410c7c8c2ed3d36c8f3105de4bbc61176c70a7cbf2",
    "24.21.0": "fd8e59d5a511510f6a298afb548f18c7d2b1be404d8b4a27d94fbe49f56cb2d6",
    "24.22.3": "4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb",
}


def install(version):
    if version not in CHECKSUMS:
        raise ValueError("Unknown Node.js version; the archive checksum must be reviewed")
    name = f"node-v{version}-linux-x64.tar.xz"
    with tempfile.TemporaryDirectory(prefix="ai-stand-node-") as temporary:
        archive = Path(temporary) / name
        subprocess.run(["curl", "--fail", "--location", "--proto", "=https", "--show-error", "--silent",
                        "--tlsv1.2", "--connect-timeout", "20", "--max-time", "300",
                        "--retry", "3", "--retry-all-errors", f"https://nodejs.org/dist/v{version}/{name}",
                        "--output", str(archive)],
                       check=True)
        with archive.open("rb") as stream:
            checksum = hashlib.file_digest(stream, "sha256").hexdigest()
        if checksum != CHECKSUMS[version]:
            raise ValueError("Node.js archive checksum mismatch")
        subprocess.run(["tar", "--extract", "--file", str(archive), "--directory", "/usr/local",
                        "--strip-components", "1"], check=True)
    subprocess.run(["node", "--version"], check=True)
    subprocess.run(["npm", "--version"], check=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Specify the reviewed Node.js version")
    try:
        install(sys.argv[1])
    except ValueError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError):
        sys.exit("Node.js installation failed")
