#!/usr/bin/env python3
"""Maintain the Gitea OIDC source and owner-bound reconcile credential."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from runtime.swarm import DeployError
from tools.host_maintenance import MaintenanceError, docker, installation_lock, load_profile, local_service_container, wait_service

HERE = Path(__file__).resolve().parent
ACCOUNT = "ai-stand-gitea-reconsiler"
TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{40,4096}\Z")


def configure_oidc(stack: str, host: str) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", stack) or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise MaintenanceError("invalid Gitea OIDC configuration")
    postgres = local_service_container(f"{stack}_gitea-postgresql")
    gitea = local_service_container(f"{stack}_gitea")
    rows = docker("exec", postgres, "psql", "-X", "-qAt", "-F", "\t", "-U", "gitea", "-d", "gitea", "-c",
                  "SELECT id, type, COALESCE(cfg::jsonb ->> 'Provider', '') FROM login_source WHERE name = 'authentik';").stdout.decode().splitlines()
    mode = ["add-oauth"]
    if rows:
        entry = rows[0].split("\t")
        if len(rows) != 1 or len(entry) != 3 or not re.fullmatch(r"[1-9][0-9]*", entry[0]) or entry[1:] != ["6", "openidConnect"]:
            raise MaintenanceError("unexpected Gitea Authentik source")
        mode = ["update-oauth", "--id", entry[0]]
    # The upstream container has no Python. Expand its mounted Docker Secret
    # there so the host process arguments contain only the public CLI options.
    docker("exec", gitea, "sh", "-ec",
           'secret=$(cat /run/secrets/ai-stand-authentik-gitea-client-secret); exec gitea admin auth "$@" --secret "$secret"',
           "gitea-authentik", *mode, "--config", "/etc/gitea/app.ini", "--name", "authentik",
           "--provider", "openidConnect", "--key", "gitea", "--auto-discover-url",
           f"https://{host}/application/o/gitea/.well-known/openid-configuration", "--scopes", "profile",
           "--scopes", "email", "--scopes", "groups", "--group-claim-name", "groups", "--admin-group", "ai-admins",
           "--skip-local-2fa")


def configure_token(stack: str) -> None:
    wait_service(f"{stack}_authentik-server")
    authentik = local_service_container(f"{stack}_authentik-server")
    gitea = local_service_container(f"{stack}_gitea")
    source = (HERE / "store_reconcile_token.py").read_bytes()

    def shared_token(action: str, token: str = "", previous_digest: str = "") -> str:
        variables = {"GITEA_RECONCILE_TOKEN_ACTION": action, "GITEA_RECONCILE_TOKEN_EXECUTE": "1"}
        if action == "store":
            variables.update(GITEA_RECONCILE_ADMIN_TOKEN=token,
                             GITEA_RECONCILE_TOKEN_EXPECTED_SHA256=previous_digest)
        env_arguments = [argument for key in variables for argument in ("-e", key)]
        return docker("exec", "-i", *env_arguments, authentik, "ak", "shell", data=source,
                      variables=variables).stdout.decode()

    status = shared_token("probe")
    if "AI_STAND_GITEA_TOKEN_VALID" in status:
        return
    digest = re.search(r"AI_STAND_GITEA_TOKEN_INVALID:([a-f0-9]{64})", status)
    if not digest and "AI_STAND_GITEA_TOKEN_MISSING" not in status:
        raise MaintenanceError("stored Gitea credential could not be verified")
    admins = docker("exec", gitea, "gitea", "admin", "user", "list", "--admin").stdout.decode().split()
    if ACCOUNT not in admins:
        docker("exec", gitea, "gitea", "admin", "user", "create", "--username", ACCOUNT,
               "--email", ACCOUNT + "@ai-stand.local", "--random-password", "--admin",
               "--must-change-password=false")
    token = docker("exec", gitea, "gitea", "admin", "user", "generate-access-token",
                   "--username", ACCOUNT, "--token-name", "ai-stand-gitea-reconcile-" + secrets.token_hex(8),
                   "--scopes", "write:admin,read:user", "--raw").stdout.decode().strip()
    if not TOKEN.fullmatch(token) or "AI_STAND_GITEA_TOKEN_STORED" not in shared_token(
            "store", token, digest.group(1) if digest else ""):
        raise MaintenanceError("Gitea reconcile credential could not be recorded")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("configure-authentik", "prepare-reconcile-token"))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    try:
        profile = load_profile(ROOT, args.installation)
        if args.node_name not in profile["servicePlacement"].get("gitea", {}).get("gitea", {}).get("nodes", []):
            raise MaintenanceError("Gitea maintenance requires root on its selected node")
        stack = profile["stack"]
        with installation_lock(wait=120 if args.operation == "prepare-reconcile-token" else 0):
            wait_service(f"{stack}_gitea-postgresql")
            wait_service(f"{stack}_gitea")
            if args.operation == "configure-authentik":
                configure_oidc(stack, profile["domains"]["authentik"])
            else:
                configure_token(stack)
    except (DeployError, MaintenanceError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        print(f"FAIL gitea {args.operation}", file=sys.stderr)
        return 1
    print(f"PASS gitea {args.operation}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
