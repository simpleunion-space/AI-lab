#!/usr/bin/env python3
"""Resolve Coder's two Docker Secret files and exec the native server."""
import os
from pathlib import Path
import sys
from urllib.parse import quote


def read_secret(variable: str) -> str:
    value = Path(os.environ[variable]).read_text(encoding="utf-8").rstrip("\n")
    if not value or "\0" in value:
        raise ValueError(f"invalid Coder secret file for {variable}")
    return value


def main() -> int:
    try:
        postgres = quote(read_secret("CODER_PG_PASSWORD_FILE"), safe="")
        oidc = read_secret("CODER_OIDC_CLIENT_SECRET_FILE")
    except (OSError, KeyError, ValueError):
        print("required Coder secret file is invalid or unreadable", file=sys.stderr)
        return 1
    env = dict(os.environ, CODER_PG_CONNECTION_URL=f"postgresql://coder:{postgres}@coder-postgresql:5432/coder?sslmode=disable",
               CODER_OIDC_CLIENT_SECRET=oidc)
    os.execve("/opt/coder", ["/opt/coder", *sys.argv[1:]], env)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
