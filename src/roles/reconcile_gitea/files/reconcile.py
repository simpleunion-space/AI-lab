#!/usr/bin/env python3
"""Register Coder and OpenClaw public keys in their matching Gitea accounts."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "reconciles" / "_shared"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "reconciles" / "_shared"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reconciles._shared import runtime
sys.path.insert(0, str(ROOT / "reconciles" / "gitea"))
from key_sync import Api, KeySyncError, authentik_group_members, gitea_list, read_catalog, register_additively
from components.authentik.attributes import AttributeConfigurationError, resolve_block
from network_intents import NetworkIntentError, reconcile_network_owner


def installation_gitea_token(authentik: Api, profile_username: str = "ai-stand") -> str:
    """Read the shared Gitea admin credential without logging its value."""
    if profile_username != "ai-stand":
        raise KeySyncError("Authentik shared profile account is not the installation owner")
    response = authentik.request("GET", f"/api/v3/core/users/?username={profile_username}&page=1&page_size=2")
    rows = response.get("results") if isinstance(response, dict) else None
    pagination = response.get("pagination") if isinstance(response, dict) else None
    if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(pagination, dict)
            or pagination.get("count") != 1):
        raise KeySyncError("Authentik shared profile account is unavailable")
    account = rows[0]
    if (not isinstance(account, dict) or account.get("username") != profile_username
            or account.get("type") != "service_account" or account.get("is_active") is not True
            or not isinstance(account.get("attributes"), dict)):
        raise KeySyncError("Authentik shared profile account is invalid")
    try:
        token = resolve_block(account["attributes"], "gitea", "service").get("reconcile_api_token")
    except AttributeConfigurationError:
        raise KeySyncError("Authentik Gitea service settings are invalid") from None
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]{8,4096}", token):
        raise KeySyncError("Authentik Gitea reconcile credential is unavailable")
    return token


def run_once(environ: dict[str, str] | None = None) -> dict:
    env = os.environ if environ is None else environ
    root = Path(env.get("GIT_KEY_CATALOG_ROOT", "/mnt/storage/ai-stand-data/git-keys"))
    tenant_root = Path(env.get("OPENCLAW_TENANT_ROOT", "/mnt/storage/ai-stand-data/openclaw-tenants"))
    networks = reconcile_network_owner(
        "gitea", env.get("DOCKER_CLI", "docker"), env.get("GITEA_SERVICE", "ai-stand_gitea"),
        tenant_root / "network-intents" / "networks.json",
    )
    authentik = Api("Authentik", env.get("AUTHENTIK_URL", "http://authentik-server:9000"),
                    Path(env.get("AUTHENTIK_API_TOKEN_FILE", "/mnt/storage/_secrets/gitea-reconsiler-authentik-token")),
                    header="Authorization", prefix="Bearer ")
    token = installation_gitea_token(authentik, env.get("AI_STAND_PROFILE_USERNAME", "ai-stand"))
    username = env.get("GITEA_RECONCILER_USERNAME", "ai-stand-gitea-reconsiler")
    api = Api("Gitea", env.get("GITEA_URL", "http://gitea:3000"), Path("/nonexistent"),
              header="Authorization", prefix="token ", token_reader=lambda: token)
    identity = api.request("GET", "/api/v1/user")
    if (not isinstance(identity, dict) or identity.get("login") != username
            or identity.get("is_admin") is not True):
        raise KeySyncError("Gitea reconcile credential is not owned by the expected administrator")
    members = authentik_group_members(authentik, env.get("AI_STAND_USERS_GROUP", "ai-users"))
    eligible: dict[str, str] = {}
    for member in members:
        subject = str(member.get("uuid", "")).lower()
        login = member.get("username")
        if member.get("is_active") is not True:
            continue
        if (not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", subject)
                or not isinstance(login, str) or subject in eligible):
            raise KeySyncError("Authentik owner inventory is invalid")
        eligible[subject] = login
    users = gitea_list(api, "/api/v1/admin/users")
    by_subject: dict[str, dict] = {}
    for user in users:
        subject = str(user.get("login_name", "")).lower()
        login = user.get("login")
        source_id = user.get("source_id")
        if (re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", subject)
                and isinstance(login, str) and type(source_id) is int and source_id > 0
                and user.get("prohibit_login") is not True):
            if subject in by_subject:
                raise KeySyncError("Gitea has duplicate accounts for one Authentik owner")
            by_subject[subject] = user
    results = []
    for source in ("coder", "openclaw"):
        directory = root / source
        if not directory.exists():
            continue
        if directory.is_symlink() or not directory.is_dir():
            raise KeySyncError("SSH key catalog source is unsafe")
        for path in sorted(directory.glob("*.json")):
            record = read_catalog(path, expected_source=source)
            owner = record["subject"]
            if eligible.get(owner) != record["login"]:
                results.append({"subject": owner, "source": source, "status": "owner-not-eligible"})
                continue
            account = by_subject.get(owner)
            if account is None or account.get("active") is not True or account.get("login", "").casefold() != record["login"].casefold():
                results.append({"subject": owner, "source": source, "status": "waiting-for-linked-account"})
                continue
            status = register_additively(api, account["login"], owner, record["publicKey"], source)
            results.append({"subject": owner, "source": source, "status": status})
    return {"records": len(results), "results": results, "networks": networks["status"]}


def safe_error_code(error: KeySyncError) -> str:
    """Report only known categories, never API responses or credentials."""
    message = str(error)
    for system in ("Authentik", "Gitea"):
        match = re.fullmatch(rf"{system} (GET|POST|PUT|DELETE) request failed with HTTP ([1-5][0-9]{{2}})", message)
        if match:
            return f"{system.lower()}-http-{match.group(2)}"
        if message == f"{system} API is unavailable":
            return f"{system.lower()}-api-unavailable"
    categories = {
        "Authentik shared profile account is unavailable": "profile-account-unavailable",
        "Authentik shared profile account is invalid": "profile-account-invalid",
        "Authentik Gitea service settings are invalid": "gitea-settings-invalid",
        "Authentik Gitea reconcile credential is unavailable": "gitea-credential-unavailable",
        "Gitea reconcile credential is not owned by the expected administrator": "gitea-identity-invalid",
        "Authentik membership group is missing or ambiguous": "authentik-group-invalid",
        "SSH key catalog source is unsafe": "key-catalog-unsafe",
    }
    return categories.get(message, "identity-or-api-check-failed")


def main() -> int:
    interval = 300
    threading.Thread(target=runtime.heartbeat_forever, name="heartbeat", daemon=True).start()
    print(json.dumps({"service": "gitea-reconcile", "event": "first-attempt-wait",
                      "seconds": 180}, separators=(",", ":")), flush=True)
    time.sleep(180)
    while True:
        started = time.monotonic()
        try:
            result = run_once()
            print(json.dumps({"service": "gitea-reconcile", "status": "ok", **result}, separators=(",", ":")), flush=True)
        except (KeySyncError, NetworkIntentError) as error:
            print(json.dumps({"service": "gitea-reconcile", "status": "error",
                              "reason": (safe_error_code(error) if isinstance(error, KeySyncError)
                                         else str(error))}, separators=(",", ":")), flush=True)
        time.sleep(max(0, interval - (time.monotonic() - started)))


if __name__ == "__main__":
    raise SystemExit(main())
