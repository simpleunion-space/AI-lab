#!/usr/bin/env python3
"""Validate the tenant's SSH credentials and run its isolated sshd."""
import os
from pathlib import Path
import subprocess
import sys


def main():
    for name, owner in (("ssh-host-key", (0, 0)), ("authorized-keys", (10000, 20000))):
        path = Path("/run/secrets") / name
        info = path.stat()
        if not os.access(path, os.R_OK) or (info.st_uid, info.st_gid) != owner or not info.st_size:
            raise ValueError("Invalid SSH sandbox key metadata")
    run = Path("/run/sshd")
    run.mkdir(parents=True, exist_ok=True)
    run.chmod(0o755)
    daemon = ["/usr/sbin/sshd", "-f", "/etc/ssh/sshd_config"]
    subprocess.run([*daemon, "-t"], check=True)
    os.execvp("setpriv", ["setpriv", "--no-new-privs", "/usr/bin/tini", "--", *daemon, "-D", "-e"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError):
        print("[ai-stand] SSH sandbox startup failed", file=sys.stderr)
        sys.exit(1)
