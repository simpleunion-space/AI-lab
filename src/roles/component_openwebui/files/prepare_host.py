#!/usr/bin/env python3
"""Prepare Open WebUI's installation-owned Authentik model identity config."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path


def installation_values(path: Path) -> tuple[str, list[str]]:
    settings = json.loads(path.read_text(encoding="utf-8")).get("authentik", {})
    issuer = settings.get("identityIssuerPath", "")
    if not isinstance(issuer, str) or not re.fullmatch(r"/application/o/[A-Za-z0-9_-]+/?", issuer):
        raise ValueError("installation identity issuer is invalid")
    groups = settings.get("openWebUIModelGroups")
    if (not isinstance(groups, list) or not groups
            or any(not isinstance(group, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", group)
                   for group in groups) or len(groups) != len(set(groups))):
        raise ValueError("Open WebUI model group setting is invalid")
    return issuer.rstrip("/"), groups


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        print("usage: prepare_host.py DEPLOYMENT_CONFIG STORAGE_ROOT AUTHENTIK_HOST", file=sys.stderr)
        return 2
    deployment_config, storage_root, host = Path(args[0]), Path(args[1]), args[2]
    if (not deployment_config.is_absolute() or deployment_config.is_symlink() or not deployment_config.is_file()
            or not storage_root.is_absolute() or storage_root.is_symlink()
            or not re.fullmatch(r"[A-Za-z0-9.-]+", host)):
        print("openwebui prepare-host: installation paths or Authentik host are invalid", file=sys.stderr)
        return 2
    try:
        issuer_path, groups = installation_values(deployment_config)
        command = [sys.executable, str(Path(__file__).resolve().parents[2]
                   / "reconciles/openwebui/openwebui-scripts/model_access_snapshot.py"),
                   "--install-config", "--authentik-address", f"https://{host}",
                   "--canonical-issuer", f"https://{host}{issuer_path}/",
                   "--model-groups", json.dumps(groups, separators=(",", ":"))]
        result = subprocess.run(command, env={**__import__("os").environ, "STORAGE_ROOT": str(storage_root)},
                                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    except (OSError, ValueError, subprocess.SubprocessError):
        print("openwebui prepare-host: identity configuration preparation failed", file=sys.stderr)
        return 1
    if result.returncode:
        print("openwebui prepare-host: identity configuration preparation failed", file=sys.stderr)
        return result.returncode
    print("Open WebUI identity configuration prepared")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
