#!/usr/bin/env python3
"""Prepare Coder's OAuth settings and reconcile credential on its owner host."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from runtime.swarm import DeployError
from tools.host_maintenance import (MaintenanceError, docker, installation_lock, load_profile,
                                    local_service_container, service_environment, wait_service)


def configure(profile: dict, operation: str) -> None:
    stack = profile["stack"]
    values = profile["composeEnvironment"]
    coder_service = f"{stack}_coder"
    proxy_service = f"{stack}_docker-socket-proxy-coder"
    wait_service(coder_service)
    wait_service(proxy_service)
    coder = local_service_container(coder_service)
    postgres = local_service_container(f"{stack}_coder-postgresql")
    proxy = local_service_container(proxy_service)

    env = service_environment(coder_service)
    if operation != "ensure-operator-owner":
        if env.get("CODER_OAUTH2_PROVIDER_ENABLE", "").lower() not in {"true", "1"}:
            raise MaintenanceError("Coder OAuth2 provider must be active")
        if "mcp-server-http" not in env.get("CODER_EXPERIMENTS", "").replace(" ", "").split(","):
            raise MaintenanceError("Coder Remote MCP requires the mcp-server-http experiment")
    proxy_address = "docker-socket-proxy-coder:2375"
    if env.get("DOCKER_HOST") != f"tcp://{proxy_address}":
        raise MaintenanceError("Coder must use only the restricted Docker socket proxy")
    network = f"{stack}_ai-coder-docker-control"
    format_networks = "{{json .NetworkSettings.Networks}}"
    coder_networks = json.loads(docker("inspect", "--format", format_networks, coder).stdout)
    proxy_networks = json.loads(docker("inspect", "--format", format_networks, proxy).stdout)
    if network not in coder_networks or set(proxy_networks) != {network}:
        raise MaintenanceError("Coder and its restricted proxy are on unexpected networks")
    docker("exec", coder, "curl", "--fail", "--silent", "--show-error", "--max-time", "5",
           f"http://{proxy_address}/_ping")

    secrets = Path(profile["storage"]["root"]) / "_secrets"
    command = [sys.executable, str(Path(__file__).with_name("setup.py")), "--coder-container", coder,
               "--postgres-container", postgres, "--image", values["CODER_IMAGE"],
               "--lock-file", str(secrets / ".coder-remote-mcp.lock"),
               "--postgres-password-file", str(secrets / "coder-postgres-password"),
               "--admin-password-file", str(secrets / "coder-admin-password"),
               "--admin-username", values.get("CODER_ADMIN_USERNAME", "admin"),
               "--admin-email", values.get("CODER_ADMIN_EMAIL", "coder@ai-stand.local"),
               "--operation", "enable-dcr" if operation == "coder-mcp" else operation,
               "--authentik-origin", values.get("AUTHENTIK_URL") or "https://" + profile["domains"]["authentik"]]
    subprocess.run(command, check=True, timeout=900)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("coder-mcp", "prepare-reconcile-token", "ensure-operator-owner"))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    os.environ.update(PYTHONDONTWRITEBYTECODE="1", COMPOSE_DISABLE_ENV_FILE="1")
    try:
        profile = load_profile(ROOT, args.installation)
        if "coder" not in profile["components"]:
            print("Coder is disabled; Remote MCP is not configured")
            return 0
        if args.node_name not in profile["servicePlacement"]["coder"]["coder"]["nodes"]:
            raise MaintenanceError("host is not a Coder owner in inventory")
        with installation_lock(wait=120 if args.operation == "prepare-reconcile-token" else 0):
            configure(profile, args.operation)
    except (DeployError, MaintenanceError) as error:
        print(f"[coder-maintenance] {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"[coder-maintenance] failed: {type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
