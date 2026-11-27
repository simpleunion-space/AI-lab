#!/usr/bin/env python3
"""Create and read-check one protected logical backup on its database node."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import mkdtemp


SERVICE_NAME = re.compile(
    r"[a-z0-9][a-z0-9_-]{0,47}_(?:authentik-postgresql|agentgateway-postgres|"
    r"gitea-postgresql|coder-postgresql)"
)


def docker_output(*args: str) -> bytes:
    return subprocess.run(["docker", *args], check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=30).stdout


def backup(service: str, root: Path) -> Path:
    if os.geteuid() != 0 or not SERVICE_NAME.fullmatch(service):
        raise ValueError("root and a supported PostgreSQL service are required")
    if not root.is_absolute() or root.resolve(strict=True) != root or root.is_symlink():
        raise ValueError("backup root must be a real absolute directory")
    metadata = root.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0
            or stat.S_IMODE(metadata.st_mode) != 0o700):
        raise ValueError("backup root must be root-owned with mode 0700")

    containers = docker_output("ps", "--filter", f"label=com.docker.swarm.service.name={service}",
                               "--format", "{{.ID}}").decode("ascii").splitlines()
    if len(containers) != 1 or not re.fullmatch(r"[a-f0-9]{12,64}", containers[0]):
        raise ValueError("exactly one local database container is required")
    container = containers[0]
    directory = Path(mkdtemp(prefix=f"{service}.", dir=root))
    archive = directory / "database.dump"
    try:
        # The upstream Postgres image exposes a mounted password file. Resolve
        # it in the exec process so credentials never leave that container.
        dump = '''
: "${POSTGRES_USER:?}" "${POSTGRES_DB:?}" "${POSTGRES_PASSWORD_FILE:?}"
PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"
test -n "$PGPASSWORD"
export PGPASSWORD
exec pg_dump -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom
'''
        with archive.open("xb") as stream:
            subprocess.run(["docker", "exec", container, "sh", "-ec", dump],
                           stdout=stream, stderr=subprocess.PIPE, check=True, timeout=900)
        if archive.stat().st_size == 0:
            raise ValueError("database dump is empty")
        with archive.open("rb") as stream:
            subprocess.run(["docker", "exec", "-i", container, "pg_restore", "--list"],
                           stdin=stream, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           check=True, timeout=300)
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        checksum = directory / "SHA256SUMS"
        with checksum.open("x", encoding="ascii") as stream:
            stream.write(f"{digest}  {archive}\n")
        subprocess.run(["sha256sum", "--check", "--quiet", str(checksum)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True, timeout=900)
    except (OSError, ValueError, subprocess.SubprocessError):
        # Keep partial artifacts protected for diagnostics and report no usable backup.
        print(f"incomplete backup: {directory}", file=sys.stderr)
        raise
    return directory


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service")
    parser.add_argument("backup_root", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        directory = backup(args.service, args.backup_root)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f"database backup failed: {type(error).__name__}", file=sys.stderr)
        return 1
    print(f"protected backup: {directory}")
    print("logical database backup created and read-checked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
