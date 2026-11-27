#!/usr/bin/env python3
"""Inspect script-generated ai-stand credentials without printing their values."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "reconciles" / "coder"))
from credential_state import CredentialStateError, load as load_coder_credential


NAMES = (
    "authentik-secret-key", "authentik-postgres-password", "authentik-bootstrap-token",
    "authentik-bootstrap-password", "authentik-openwebui-client-secret",
    "authentik-portainer-client-secret", "authentik-agentgateway-client-secret",
    "authentik-coder-client-secret", "authentik-gitea-client-secret",
    "readonly-mcp-authentik-api-token", "openclaw-tenant-authentik-api-token",
    "mcp-reconsiler-authentik-token", "openwebui-reconsiler-authentik-token",
    "llama-cpp-reconsiler-authentik-token", "openclaw-reconsiler-authentik-token",
    "coder-reconsiler-authentik-token", "gitea-reconsiler-authentik-token",
    "coder-reconcile-authentik-token", "coder-reconcile-api-token", "gitea-reconcile-api-token",
    "coder-admin-password", "coder-postgres-password", "portainer-admin-password",
    "openwebui-secret-key", "openclaw-gateway-token", "agentgateway-openwebui-token",
    "agentgateway-openclaw-token", "agentgateway-coder-token", "agentgateway-oidc-cookie-secret",
    "agentgateway-postgres-password", "gitea-postgres-password", "certbot-receiver-token",
)
def read_secret(path: Path) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (info.st_uid, stat.S_IMODE(info.st_mode), info.st_nlink) != (0, 0o600, 1):
        raise ValueError(f"Unsafe credential file metadata: {path.name}")
    return path.read_bytes()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--installation", required=True)
    parser.add_argument("action", choices=("list", "show"))
    parser.add_argument("name", nargs="?")
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise ValueError("credentials command must run as root")
        profile = json.loads(args.profile.read_text(encoding="utf-8"))
        if not isinstance(profile, dict) or profile.get("installation", args.installation) != args.installation:
            raise ValueError("Installation profile does not match the requested installation")
        storage_config = profile.get("storage")
        storage = storage_config.get("root") if isinstance(storage_config, dict) else None
        if not isinstance(storage, str) or not storage.startswith("/") or ".." in Path(storage).parts:
            raise ValueError("Installation profile has an invalid storage root")
        storage_path = Path(storage)
        directory = storage_path / "_secrets"
        if args.action == "list":
            if args.name is not None:
                raise ValueError("list does not accept a credential name")
            for name in NAMES:
                if name == "coder-reconcile-api-token":
                    try:
                        load_coder_credential(storage_path / "ai-stand-data" / "coder-reconcile-credentials" / "credential.json")
                    except CredentialStateError:
                        print(f"missing: {name}")
                    else:
                        print(f"available: {name}")
                    continue
                try:
                    read_secret(directory / name)
                except FileNotFoundError:
                    print(f"missing: {name}")
                else:
                    print(f"available: {name}")
            return 0
        if args.name not in NAMES:
            raise ValueError("Credential name is not in the supported script-generated allowlist")
        if args.name == "coder-reconcile-api-token":
            raise ValueError("Coder's rotating credential is not printable through this command")
        sys.stdout.buffer.write(read_secret(directory / args.name))
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"credentials: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
