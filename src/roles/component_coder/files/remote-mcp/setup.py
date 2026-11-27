#!/usr/bin/env python3
"""Configure Coder's built-in Remote MCP with a short-lived local helper.

The temporary helper shares only the Coder PostgreSQL network namespace.
Credentials are read from protected files and never placed in command args.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import time
import urllib.parse
from datetime import datetime
from uuid import UUID

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "reconciles" / "coder"))
from credential_state import (CredentialStateError, TOKEN, ensure_directory,
                              load as load_coder_credential, save as save_coder_credential)

PINNED_VERSION = "v2.38.0"
RECONCILE_USERNAME = "ai-stand-coder-reconsiler"
HELPER_START_SCRIPT = """
set -eu
pg_password=$(cat /run/secrets/coder-postgres-password)
export CODER_PG_CONNECTION_URL="postgresql://coder:${pg_password}@127.0.0.1:5432/coder?sslmode=disable"
unset pg_password
# A killed installer cannot leave a permanent alternate login server.
exec timeout -s TERM 300 /opt/coder server
"""
HELPER_ADMIN_SCRIPT = """
set -eu
pg_password=$(cat /run/secrets/coder-postgres-password)
export CODER_PG_CONNECTION_URL="postgresql://coder:${pg_password}@127.0.0.1:5432/coder?sslmode=disable"
export CODER_PASSWORD=$(cat /run/secrets/coder-admin-password)
unset pg_password
if /opt/coder server create-admin-user --username "$1" --email "$2" >/tmp/create-admin.log 2>&1; then
  exit 0
fi
if grep -qiE 'already exists|duplicate|unique constraint|already in use' /tmp/create-admin.log; then
  exit 0
fi
exit 1
"""


class SetupError(Exception):
    """A safe, non-secret diagnostic suitable for operator output."""


class Docker:
    def run(self, arguments: list[str], payload: bytes | None = None,
            timeout: int = 30) -> bytes:
        try:
            result = subprocess.run(
                ["docker", "--host", "unix:///var/run/docker.sock", *arguments], input=payload, capture_output=True,
                timeout=timeout, check=False, env={key: value for key, value in os.environ.items()
                    if key not in {"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"}},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SetupError("Docker operation unavailable or timed out") from exc
        if result.returncode:
            # Never print Docker stderr: a nested API/client may include secrets.
            raise SetupError("Docker operation failed; no credentials were logged")
        return result.stdout

    def inspect(self, target: str, expression: str, image: bool = False) -> str:
        args = ["image", "inspect"] if image else ["inspect"]
        return self.run([*args, "--format", expression, target]).decode().strip()


def curl_quote(value: str) -> str:
    """Quote curl's config language, not shell language."""
    if "\x00" in value:
        raise SetupError("Invalid HTTP value")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace(
        "\n", "\\n").replace("\r", "\\r") + '"'


class CoderHTTP:
    def __init__(self, docker: Docker, container: str, port: int,
                 token: str | None = None):
        self.docker, self.container, self.port, self.token = docker, container, port, token

    def request(self, method: str, path: str, body: object | None = None,
                upload_path: str | None = None) -> tuple[int, object]:
        if not path.startswith("/api/v2/") or "\n" in path or "\r" in path:
            raise SetupError("Invalid Coder API path")
        config = [
            "silent", "show-error", "max-time = 30", 'noproxy = "*"',
            'write-out = "\\n%{http_code}"',
            "url = " + curl_quote(f"http://127.0.0.1:{self.port}{path}"),
            "request = " + curl_quote(method),
        ]
        if self.token:
            config.append("header = " + curl_quote("Coder-Session-Token: " + self.token))
        if upload_path:
            config.extend([
                'header = "Content-Type: application/x-tar"',
                "data-binary = " + curl_quote("@" + upload_path),
            ])
        elif body is not None:
            config.extend([
                'header = "Content-Type: application/json"',
                "data = " + curl_quote(json.dumps(body, separators=(",", ":"))),
            ])
        raw = self.docker.run(
            ["exec", "-i", self.container, "curl", "--config", "-"],
            ("\n".join(config) + "\n").encode(), timeout=40,
        )
        if len(raw) > 2 * 1024 * 1024:
            raise SetupError("Coder API response exceeded the safe limit")
        try:
            data, status_code = raw.rsplit(b"\n", 1)
            parsed = json.loads(data) if data.strip() else {}
            return int(status_code), parsed
        except (ValueError, json.JSONDecodeError) as exc:
            raise SetupError("Coder API returned an invalid response") from exc

    def expect(self, method: str, path: str, body: object | None = None,
               upload_path: str | None = None) -> object:
        status_code, result = self.request(method, path, body, upload_path)
        if not 200 <= status_code < 300:
            raise SetupError(f"Coder {method} request failed (HTTP {status_code})")
        return result


def read_secret(path: Path) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid or metadata.st_gid \
                    or stat.S_IMODE(metadata.st_mode) != 0o600:
                raise SetupError("Credential files must be regular root:root mode 0600")
            raw = handle.read(16385)
    except OSError as exc:
        raise SetupError("A required root-only credential file is unavailable") from exc
    if not raw or len(raw) > 16384:
        raise SetupError("Credential file is empty or oversized")
    try:
        value = raw.decode().strip()
    except UnicodeDecodeError as exc:
        raise SetupError("Invalid credential encoding") from exc
    if not value or any(char in value for char in "\x00\r\n"):
        raise SetupError("Credential has an invalid format")
    return value


def helper_arguments(name: str, image_id: str, postgres_container: str,
                     pg_file: Path, password_file: Path,
                     remote_mcp: bool = False) -> list[str]:
    # Sharing the PG network namespace avoids making its Swarm overlay
    # attachable. That namespace has no Coder socket-proxy network or socket.
    arguments = [
        "run", "--detach", "--rm", "--name", name,
        "--network", "container:" + postgres_container,
        "--user", "0:0", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--pids-limit", "128",
        "--memory", "2g", "--cpus", "1",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=536870912,mode=1777",
        "--mount", f"type=bind,source={pg_file},target=/run/secrets/coder-postgres-password,readonly",
        "--mount", f"type=bind,source={password_file},target=/run/secrets/coder-admin-password,readonly",
        "--env", "HOME=/tmp/coder-helper",
        "--env", "CODER_CACHE_DIRECTORY=/tmp/coder-helper/cache",
        "--env", "GOMEMLIMIT=1GiB",
        "--env", "CODER_HTTP_ADDRESS=127.0.0.1:7081",
        "--env", "CODER_ACCESS_URL=http://127.0.0.1:7081",
        "--env", "CODER_DISABLE_PASSWORD_AUTH=false",
        "--env", "CODER_OAUTH2_GITHUB_DEFAULT_PROVIDER_ENABLE=false",
        "--env", "CODER_PROVISIONER_DAEMONS=0",
        # The temporary helper has one process and shares the PG namespace;
        # it must not expose Coder 2.38's new embedded NATS mesh listener.
        "--env", "CODER_EXPERIMENTS=mcp-server-http,no_nats_pubsub" if remote_mcp else "CODER_EXPERIMENTS=no_nats_pubsub",
        "--env", "CODER_DERP_SERVER_ENABLE=false",
        "--env", "CODER_AI_GATEWAY_ENABLED=false",
        "--env", "CODER_TELEMETRY_ENABLE=false",
        "--env", "CODER_UPDATE_CHECK=false",
        "--env", "CODER_MAX_ADMIN_TOKEN_LIFETIME=2160h",
        "--env", "CODER_SESSION_DURATION=5m",
        "--env", "CODER_DISABLE_SESSION_EXPIRY_REFRESH=true",
        "--entrypoint", "/bin/sh", image_id, "-ceu", HELPER_START_SCRIPT,
    ]
    if remote_mcp:
        entrypoint = arguments.index("--entrypoint")
        arguments[entrypoint:entrypoint] = ["--env", "CODER_OAUTH2_PROVIDER_ENABLE=true"]
    return arguments


def enable_dcr(args: argparse.Namespace, docker: Docker) -> None:
    """Enable Coder's built-in Dynamic Client Registration using a short-lived owner session."""
    if os.geteuid() != 0:
        raise SetupError("Coder DCR configuration must run as root")
    expected_image = check_runtime_image(docker, args.coder_container, args.image)
    pg_file, password_file = Path(args.postgres_password_file), Path(args.admin_password_file)
    pg_password, password = read_secret(pg_file), read_secret(password_file)
    if not re.fullmatch(r"[A-Fa-f0-9]+", pg_password):
        raise SetupError("Coder PostgreSQL credential must use the managed hex format")
    try:
        pg_networks = json.loads(docker.inspect(args.postgres_container, "{{json .NetworkSettings.Networks}}"))
    except (ValueError, TypeError) as exc:
        raise SetupError("Cannot verify Coder PostgreSQL network") from exc
    if len(pg_networks) != 1 or not next(iter(pg_networks)).endswith("ai-coder-control"):
        raise SetupError("PostgreSQL must have only the isolated ai-coder-control network")

    assigning_owner = args.operation == "ensure-operator-owner"
    name = "ai-coder-installer-" + secrets.token_hex(8)
    api, session = CoderHTTP(docker, name, 7081), None
    try:
        docker.run(helper_arguments(name, expected_image, args.postgres_container,
                                    pg_file, password_file, remote_mcp=not assigning_owner))
        deadline = time.monotonic() + 90
        while True:
            ensure_helper_running(docker, name)
            try:
                api.expect("GET", "/api/v2/buildinfo")
                break
            except SetupError:
                if time.monotonic() >= deadline:
                    raise SetupError("Isolated Coder Remote MCP helper did not become ready")
                time.sleep(1)
        if not assigning_owner:
            docker.run(["exec", name, "sh", "-ceu", HELPER_ADMIN_SCRIPT, "sh",
                        args.admin_username, args.admin_email])
        login = api.expect("POST", "/api/v2/users/login", {"email": args.admin_email, "password": password})
        session = login.get("session_token") if isinstance(login, dict) else None
        if not isinstance(session, str) or not session:
            raise SetupError("Coder configuration login did not yield a session")
        api.token = session
        roles = api.expect("GET", "/api/v2/users/me/roles").get("roles")
        if not isinstance(roles, list) or "owner" not in roles:
            raise SetupError("The protected Coder bootstrap account is not an owner")
        if assigning_owner:
            ensure_operator_owner(args, api, docker)
            return

        settings_path = "/api/v2/oauth2-provider/settings"
        settings = api.expect("GET", settings_path)
        if not isinstance(settings, dict) or type(settings.get("dynamic_client_registration_enabled")) is not bool:
            raise SetupError("Coder returned invalid Dynamic Client Registration settings")
        if settings["dynamic_client_registration_enabled"] is not True:
            api.expect("PUT", settings_path, {"dynamic_client_registration_enabled": True})
            settings = api.expect("GET", settings_path)
        if not isinstance(settings, dict) or settings.get("dynamic_client_registration_enabled") is not True:
            raise SetupError("Coder Dynamic Client Registration did not remain enabled")
        print("Coder Dynamic Client Registration is enabled and verified")
    finally:
        if session:
            with contextlib.suppress(SetupError):
                api.token = session
                api.expect("POST", "/api/v2/users/logout")
        try:
            docker.run(["rm", "--force", name])
        except SetupError:
            try:
                docker.inspect(name, "{{.Id}}")
            except SetupError:
                pass
            else:
                raise SetupError("Coder Remote MCP helper cleanup failed")


def operator_directory_token(docker: Docker, coder_container: str) -> str:
    service = docker.inspect(coder_container, '{{index .Config.Labels "com.docker.swarm.service.name"}}')
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}_coder", service):
        raise SetupError("Running Coder service identity unverified")
    tasks = docker.run(["ps", "--filter", "status=running", "--filter",
                        "label=com.docker.swarm.service.name=" + service + "-reconcile",
                        "--format", "{{.ID}}"]).decode("ascii").splitlines()
    if len(tasks) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", tasks[0]):
        raise SetupError("The Coder reconcile credential is unavailable on this node")
    token = docker.run(["exec", tasks[0], "cat", "/run/secrets/coder-reconcile-authentik-token"]).decode("ascii").strip()
    if not re.fullmatch(r"[!-~]{16,512}", token):
        raise SetupError("The Coder reconcile credential format is invalid")
    return token


def ensure_operator_owner(args: argparse.Namespace, api: CoderHTTP, docker: Docker) -> None:
    status, candidate = api.request("GET", "/api/v2/users/ai-admin")
    if status == 404:
        print("coder_operator_owner=skip reason=first_oidc_sign_in_required")
        return
    if not isinstance(candidate, dict) or status != 200 or candidate.get("username") != "ai-admin":
        raise SetupError("Coder operator identity unavailable")
    if not args.authentik_origin:
        raise SetupError("Authentik origin is required for the Coder operator")
    sys.path.insert(0, str(ROOT / "components" / "authentik"))
    from provision_test_accounts import ADMIN_GROUP, Api, ProvisionError, _group, _user

    try:
        authentik = Api(args.authentik_origin, operator_directory_token(docker, args.coder_container))
        owner = _user(authentik, "ai-admin")
        groups = {_group(authentik, name) for name in ("ai-admins", "ai-users", ADMIN_GROUP)}
        marker = (owner.get("attributes") or {}).get("ai_stand_operator_account") if owner else None
        if (not owner or owner.get("type") != "internal" or owner.get("is_active") is not True
                or owner.get("is_superuser") is not True or owner.get("email") != "ai-admin@ai-stand.local"
                or set(owner.get("groups") or []) != groups or not isinstance(marker, dict)
                or marker.get("version") != 1 or not re.fullmatch(r"[0-9a-f]{48}", marker.get("id", ""))):
            raise SetupError("Authentik operator identity unverified")
        subject = str(UUID(owner["uuid"]))
        user_id = str(UUID(candidate["id"]))
    except (ProvisionError, ValueError, TypeError, KeyError, AttributeError) as error:
        raise SetupError("Cannot verify the two operator identities") from error

    issuer = args.authentik_origin.rstrip("/") + "/application/o/coder/"
    def verify_link() -> None:
        user = api.expect("GET", "/api/v2/users/" + user_id)
        claims = api.expect("GET", f"/api/v2/debug/{user_id}/debug-link")
        if (not isinstance(user, dict) or user.get("id") != user_id or user.get("username") != "ai-admin"
                or user.get("status") != "active" or user.get("email") != owner["email"]
                or not isinstance(claims, dict)):
            raise SetupError("Coder operator identity conflict")
        signed, merged, userinfo = (claims.get(key) for key in ("id_token_claims", "merged_claims", "user_info_claims"))
        if (not all(isinstance(item, dict) and item.get("sub") == subject for item in (signed, merged, userinfo))
                or signed.get("iss") != issuer or merged.get("iss") != issuer):
            raise SetupError("Coder operator OIDC link unverified")

    verify_link()
    path = f"/api/v2/users/{user_id}/roles"
    current = api.expect("GET", path)
    roles = current.get("roles") if isinstance(current, dict) else None
    if roles is None and isinstance(current, dict) and "roles" in current:
        roles = []
    if not isinstance(roles, list) or any(not isinstance(role, str) for role in roles):
        raise SetupError("Coder operator roles unavailable")
    if "owner" in roles:
        print("coder_operator_owner=unchanged")
        return
    verify_link()
    try:
        fresh_owner = _user(authentik, "ai-admin")
    except ProvisionError as error:
        raise SetupError("Cannot recheck the Authentik operator identity") from error
    if api.expect("GET", path) != current or fresh_owner != owner:
        raise SetupError("Operator state changed before role assignment")
    api.expect("PUT", path, {"roles": [*roles, "owner"]})
    updated = api.expect("GET", path)
    if (not isinstance(updated, dict) or sorted(updated.get("roles") or []) != sorted([*roles, "owner"])
            or updated.get("organization_roles") != current.get("organization_roles")):
        raise SetupError("Coder operator role assignment unverified")
    print("coder_operator_owner=assigned")


def install_reconcile_token(args: argparse.Namespace, docker: Docker) -> None:
    """Create a regular Coder operator account and its narrowly scoped API key."""
    if os.geteuid() != 0:
        raise SetupError("Coder reconcile token setup must run as root")
    secrets_dir = Path(args.admin_password_file).parent
    credential_dir = secrets_dir.parent / "ai-stand-data" / "coder-reconcile-credentials"
    credential_path = credential_dir / "credential.json"
    try:
        ensure_directory(credential_dir)
    except CredentialStateError as exc:
        raise SetupError(str(exc)) from None
    legacy_credential = None
    if credential_path.exists() or credential_path.is_symlink():
        if credential_path.is_symlink():
            raise SetupError("Coder reconcile credential state cannot be a symbolic link")
        current = load_coder_credential(credential_path)
        if current["username"] == RECONCILE_USERNAME:
            print("Coder reconcile service-account credential is already installed")
            return
        if current["username"] != args.admin_username:
            raise SetupError("Existing Coder reconcile credential belongs to an unexpected account")
        legacy_credential = credential_dir / "credential.legacy-admin.json"
        if legacy_credential.exists() or legacy_credential.is_symlink():
            raise SetupError("A legacy Coder credential backup already exists; refusing to replace either copy")
        os.replace(credential_path, legacy_credential)
    expected_image = check_runtime_image(docker, args.coder_container, args.image)
    pg_file, password_file = Path(args.postgres_password_file), Path(args.admin_password_file)
    pg_password, password = read_secret(pg_file), read_secret(password_file)
    if not re.fullmatch(r"[A-Fa-f0-9]+", pg_password):
        raise SetupError("Coder PostgreSQL credential must use the managed hex format")
    try:
        pg_networks = json.loads(docker.inspect(args.postgres_container, "{{json .NetworkSettings.Networks}}"))
    except (ValueError, TypeError) as exc:
        raise SetupError("Cannot verify Coder PostgreSQL network") from exc
    if len(pg_networks) != 1 or not next(iter(pg_networks)).endswith("ai-coder-control"):
        raise SetupError("PostgreSQL must have only the isolated ai-coder-control network")

    # Coder token names are unique per attempt. If an earlier attempt created
    # a key but failed before writing its secret file, a retry must not collide
    # with that expired or otherwise unusable key.
    token_name = "ai-stand-coder-reconcile-" + secrets.token_hex(8)
    name = "ai-coder-reconcile-" + secrets.token_hex(8)
    api, session = CoderHTTP(docker, name, 7081), None
    try:
        docker.run(helper_arguments(name, expected_image, args.postgres_container,
                                    pg_file, password_file))
        deadline = time.monotonic() + 90
        while True:
            ensure_helper_running(docker, name)
            try:
                api.expect("GET", "/api/v2/buildinfo")
                break
            except SetupError:
                if time.monotonic() >= deadline:
                    raise SetupError("Isolated Coder reconcile-token helper did not become ready")
                time.sleep(1)
        docker.run(["exec", name, "sh", "-ceu", HELPER_ADMIN_SCRIPT, "sh",
                    args.admin_username, args.admin_email])
        login = api.expect("POST", "/api/v2/users/login", {"email": args.admin_email, "password": password})
        session = login.get("session_token") if isinstance(login, dict) else None
        if not isinstance(session, str) or not session:
            raise SetupError("Coder configuration login did not yield a session")
        api.token = session
        roles = api.expect("GET", "/api/v2/users/me/roles").get("roles")
        if not isinstance(roles, list) or "owner" not in roles:
            raise SetupError("The protected Coder bootstrap account is not an owner")

        admin_user = urllib.parse.quote(args.admin_username, safe="")
        users = api.expect("GET", "/api/v2/users?q=" + urllib.parse.quote(RECONCILE_USERNAME, safe="") + "&limit=100")
        rows = users.get("users") if isinstance(users, dict) else None
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise SetupError("Coder service-account inventory is invalid")
        matches = [row for row in rows if row.get("username") == RECONCILE_USERNAME]
        if len(matches) > 1:
            raise SetupError("Coder reconcile service account is ambiguous")
        if not matches:
            organizations = api.expect("GET", f"/api/v2/users/{admin_user}/organizations")
            if not isinstance(organizations, list) or not organizations:
                raise SetupError("Coder bootstrap owner has no organization for the reconcile service account")
            organization_ids = [item.get("id") for item in organizations if isinstance(item, dict)]
            if (len(organization_ids) != len(organizations)
                    or any(not isinstance(value, str) or not re.fullmatch(
                        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value)
                        for value in organization_ids)):
                raise SetupError("Coder organization inventory is invalid")
            status, created_user = api.request("POST", "/api/v2/users", {
                "username": RECONCILE_USERNAME,
                "name": "ai-stand Coder reconcile",
                "email": RECONCILE_USERNAME + "@ai-stand.local",
                # Coder 2.38 requires Premium for login_type=none/service accounts.
                # A regular password account avoids that feature. Its generated
                # password is deliberately not persisted; automation uses only
                # the owner-bound scoped API key created below.
                "password": secrets.token_urlsafe(48),
                "user_login_type": "password",
                "organization_ids": organization_ids,
                "roles": ["owner"],
                "service_account": False,
                "user_status": "active",
            })
            if status in {401, 403}:
                raise SetupError("Coder refused reconcile account creation; check owner permission and password login policy")
            if status not in {200, 201} or not isinstance(created_user, dict):
                raise SetupError(f"Coder service-account creation failed (HTTP {status})")
            target_user = created_user
        else:
            target_user = matches[0]
        target_id = target_user.get("id")
        if (not isinstance(target_id, str)
                or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", target_id)
                or target_user.get("username") != RECONCILE_USERNAME
                or target_user.get("is_service_account") is True
                or target_user.get("status") not in {"active", "activated"}):
            raise SetupError("Coder reconcile identity is not an active regular account")
        if target_user.get("email") != RECONCILE_USERNAME + "@ai-stand.local":
            raise SetupError("Existing Coder reconcile account has an unexpected email")
        target_path = urllib.parse.quote(target_id, safe="")
        target_roles = api.expect("GET", f"/api/v2/users/{target_path}/roles").get("roles")
        if not isinstance(target_roles, list) or "owner" not in target_roles:
            raise SetupError("Coder reconcile account lacks the required owner permission")

        target_user_path = urllib.parse.quote(RECONCILE_USERNAME, safe="")
        result = api.expect("POST", f"/api/v2/users/{target_user_path}/keys/tokens", {
            "token_name": token_name,
            # The pinned v2.38.0 API request maps Go time.Duration directly
            # to JSON, so the value is nanoseconds (not seconds).
            "lifetime": 90 * 24 * 60 * 60 * 1_000_000_000,
            # The Git SSH key is stored as personal user data: in Coder v2.38.0
            # GetGitSSHKey is guarded by policy.ActionReadPersonal. Keep the
            # separate user:read grant for the reconcile's profile lookup.
            "scopes": ["user:read", "user:read_personal", "api_key:create", "api_key:read", "api_key:delete"],
        })
        try:
            key = result.get("key") if isinstance(result, dict) else None
            if not isinstance(key, str) or not TOKEN.fullmatch(key):
                raise SetupError("Coder returned an invalid reconcile API key")
            token_name_path = urllib.parse.quote(token_name, safe="")
            metadata = api.expect("GET", f"/api/v2/users/{target_user_path}/keys/tokens/{token_name_path}")
            key_id = metadata.get("id") if isinstance(metadata, dict) else None
            expires_at = metadata.get("expires_at") if isinstance(metadata, dict) else None
            if (not isinstance(metadata, dict) or metadata.get("token_name") != token_name
                    or not isinstance(key_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", key_id)
                    or not isinstance(expires_at, str)):
                raise SetupError("Coder reconcile token metadata is incomplete")
            try:
                expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            except ValueError:
                raise SetupError("Coder reconcile token expiry is invalid") from None
            if expiry.tzinfo is None:
                raise SetupError("Coder reconcile token expiry has no timezone")
            state = {
                "schemaVersion": 1,
                "username": RECONCILE_USERNAME,
                "tokenName": token_name,
                "keyId": key_id,
                "token": key,
                "expiresAt": int(expiry.timestamp()),
            }
            candidate_api = CoderHTTP(docker, name, 7081, token=key)
            candidate_identity = candidate_api.expect("GET", f"/api/v2/users/{target_user_path}")
            candidate_roles = candidate_api.expect("GET", "/api/v2/users/me/roles").get("roles")
            if (not isinstance(candidate_identity, dict)
                    or candidate_identity.get("username") != RECONCILE_USERNAME
                    or candidate_identity.get("is_service_account") is True
                    or not isinstance(candidate_roles, list) or "owner" not in candidate_roles):
                raise SetupError("Coder reconcile API key did not authenticate as its dedicated regular account")
            save_coder_credential(credential_path, state, replace=False)
        except (SetupError, OSError, CredentialStateError):
            # The key is returned only once. Look it up by this attempt's
            # unique exact name, then revoke only that key if storage fails.
            try:
                token_name_path = urllib.parse.quote(token_name, safe="")
                metadata = api.expect("GET", f"/api/v2/users/{target_user_path}/keys/tokens/{token_name_path}")
                key_id = metadata.get("id") if isinstance(metadata, dict) else None
                if isinstance(key_id, str) and key_id:
                    api.expect("DELETE", f"/api/v2/users/{target_user_path}/keys/{urllib.parse.quote(key_id, safe='')}")
            except SetupError:
                pass
            raise
        print("Coder reconcile credential installed for its dedicated regular account; token lifetime is 90 days")
    except Exception:
        if legacy_credential is not None and not credential_path.exists():
            os.replace(legacy_credential, credential_path)
        raise
    finally:
        if session:
            with contextlib.suppress(SetupError):
                api.token = session
                api.expect("POST", "/api/v2/users/logout")
        try:
            docker.run(["rm", "--force", name])
        except SetupError:
            try:
                docker.inspect(name, "{{.Id}}")
            except SetupError:
                pass
            else:
                raise SetupError("Coder reconcile-token helper cleanup failed")


def ensure_helper_running(docker: Docker, container: str) -> None:
    """Inspect only bounded state metadata; never print Docker logs/errors."""
    try:
        state = json.loads(docker.inspect(container, "{{json .State}}"))
    except SetupError as exc:
        raise SetupError("Coder Remote MCP helper exited or was removed before readiness") from exc
    if not isinstance(state, dict):
        raise SetupError("Coder Remote MCP helper returned invalid state metadata")
    if state.get("OOMKilled") is True:
        raise SetupError("Coder Remote MCP helper was stopped by its memory limit (OOM)")
    if state.get("Running") is not True:
        exit_code = state.get("ExitCode")
        suffix = f" (exit {exit_code})" if type(exit_code) is int else ""
        raise SetupError("Coder Remote MCP helper exited before readiness" + suffix)


def check_coder_version(docker: Docker, container: str) -> None:
    """Require the exact released binary; similarly prefixed versions fail."""
    raw = docker.run(["exec", container, "/opt/coder", "version"])
    version = re.match(rb"\ACoder (v[0-9]+\.[0-9]+\.[0-9]+)(?:\+[A-Za-z0-9.-]+)?(?:\s|\Z)", raw)
    if version is None or version.group(1).decode() != PINNED_VERSION:
        raise SetupError("Coder helper contract requires the pinned version")


def check_runtime_image(docker: Docker, container: str, image: str) -> str:
    # Docker resolves either a local tag, registry digest or immutable image
    # ID. Compare the resulting actual IDs, never mutable textual references.
    expected_image = docker.inspect(image, "{{.Id}}", image=True)
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", expected_image) or \
            docker.inspect(container, "{{.Image}}") != expected_image:
        raise SetupError("Running Coder does not match the pinned helper image")
    check_coder_version(docker, container)
    return expected_image


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--coder-container', required=True)
    parser.add_argument('--postgres-container', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--postgres-password-file', required=True)
    parser.add_argument('--admin-password-file', required=True)
    parser.add_argument('--admin-email', required=True)
    parser.add_argument('--admin-username', required=True)
    parser.add_argument('--lock-file', required=True)
    parser.add_argument('--operation', choices=('enable-dcr', 'prepare-reconcile-token', 'ensure-operator-owner'),
                        default='enable-dcr')
    parser.add_argument('--authentik-origin')
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise SetupError('Coder Remote MCP setup must run as root')
        def stop_safely(signum, frame):
            raise SetupError('Coder Remote MCP setup interrupted; temporary helper cleanup requested')
        signal.signal(signal.SIGTERM, stop_safely)
        signal.signal(signal.SIGINT, stop_safely)
        import fcntl
        lock_fd = os.open(args.lock_file, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock_fd, 'r+') as lock:
            metadata = os.fstat(lock.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid or metadata.st_gid \
                    or stat.S_IMODE(metadata.st_mode) != 0o600:
                raise SetupError('Coder Remote MCP lock must be root:root mode 0600')
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            docker = Docker()
            if args.operation != 'prepare-reconcile-token':
                enable_dcr(args, docker)
            else:
                install_reconcile_token(args, docker)
        return 0
    except SetupError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, KeyError, ValueError, TypeError):
        print('Coder Remote MCP setup failed closed; no credentials were logged', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
