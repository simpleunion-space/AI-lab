#!/usr/bin/env python3
"""Publish Coder-generated public SSH keys into a public, owner-bound catalog."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import sys
from datetime import datetime, timezone
import threading
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gitea"))
sys.path.insert(0, str(ROOT / "_shared"))
sys.path.insert(0, str(ROOT))
from key_sync import Api, KeySyncError, authentik_group_members, parse_public_key, write_catalog
from credential_state import CredentialStateError, TOKEN, load as load_credential, save as save_credential
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reconciles._shared import runtime


TOKEN_LIFETIME_SECONDS = 90 * 24 * 60 * 60
TOKEN_ROTATE_BEFORE_SECONDS = 30 * 24 * 60 * 60
TOKEN_SCOPES = ["user:read", "user:read_personal", "api_key:create", "api_key:read", "api_key:delete"]


def _coder_api_path(username: str) -> str:
    return "/api/v2/users/" + urllib.parse.quote(username, safe="")


def _coder_expiry(record: dict) -> int:
    value = record.get("expires_at")
    if not isinstance(value, str):
        raise KeySyncError("Coder token metadata has no expiry")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise KeySyncError("Coder token expiry is invalid") from None
    if parsed.tzinfo is None:
        raise KeySyncError("Coder token expiry has no timezone")
    return int(parsed.timestamp())


def _managed_coder_api(api_url: str, credential_path: Path) -> Api:
    def token_reader() -> str:
        try:
            return load_credential(credential_path)["token"]
        except CredentialStateError as exc:
            raise KeySyncError(str(exc)) from None

    return Api("Coder", api_url, credential_path, header="Coder-Session-Token", token_reader=token_reader)


def ensure_coder_token_fresh(api: Api, api_url: str, credential_path: Path, *, now: int | None = None) -> bool:
    """Rotate the dedicated regular-account key before it enters its final 30 days."""
    try:
        state = load_credential(credential_path)
    except CredentialStateError as exc:
        raise KeySyncError(str(exc)) from None
    current_time = int(time.time()) if now is None else now
    username = state["username"]
    encoded_user = urllib.parse.quote(username, safe="")

    # A crash after switching to the candidate leaves the previous key ID in
    # state. Retry its revocation before considering another rotation.
    previous_key_id = state.get("previousKeyId")
    if previous_key_id:
        api.request("DELETE", f"/api/v2/users/{encoded_user}/keys/{urllib.parse.quote(previous_key_id, safe='')}")
        state.pop("previousKeyId", None)
        try:
            save_credential(credential_path, state)
        except (CredentialStateError, OSError):
            raise KeySyncError("Coder token rotation journal could not be finalized") from None

    if state["expiresAt"] - current_time > TOKEN_ROTATE_BEFORE_SECONDS:
        return False

    token_name = "ai-stand-coder-reconcile-" + secrets.token_hex(8)
    create_path = f"/api/v2/users/{encoded_user}/keys/tokens"
    candidate = None
    key_id = None
    try:
        created = api.request("POST", create_path, {
            "token_name": token_name,
            "lifetime": TOKEN_LIFETIME_SECONDS * 1_000_000_000,
            "scopes": TOKEN_SCOPES,
        })
        candidate = created.get("key") if isinstance(created, dict) else None
        if not isinstance(candidate, str) or not TOKEN.fullmatch(candidate):
            raise KeySyncError("Coder returned an invalid replacement credential")

        metadata_path = create_path + "/" + urllib.parse.quote(token_name, safe="")
        metadata = api.request("GET", metadata_path)
        candidate_id = metadata.get("id") if isinstance(metadata, dict) else None
        if (not isinstance(metadata, dict) or metadata.get("token_name") != token_name
                or not isinstance(candidate_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", candidate_id)):
            raise KeySyncError("Coder replacement token identity could not be verified")
        key_id = candidate_id

        candidate_api = Api("Coder", api_url, credential_path, header="Coder-Session-Token",
                            token_reader=lambda: candidate)
        candidate_user = candidate_api.request("GET", f"/api/v2/users/{encoded_user}")
        if (not isinstance(candidate_user, dict) or candidate_user.get("username") != username
                or candidate_user.get("is_service_account") is True):
            raise KeySyncError("Coder replacement token failed its owner-bound probe")
        expires_at = _coder_expiry(metadata)
        replacement = {
            "schemaVersion": 1,
            "username": username,
            "tokenName": token_name,
            "keyId": key_id,
            "token": candidate,
            "expiresAt": expires_at,
            "previousKeyId": state["keyId"],
        }
        save_credential(credential_path, replacement)
    except Exception as exc:
        if key_id is not None:
            try:
                api.request("DELETE", f"/api/v2/users/{encoded_user}/keys/{urllib.parse.quote(key_id, safe='')}")
            except Exception:
                raise KeySyncError("Coder replacement token failed validation and could not be revoked") from None
        if isinstance(exc, KeySyncError):
            raise
        if isinstance(exc, (CredentialStateError, OSError)):
            raise KeySyncError("Coder replacement token could not be stored") from None
        raise KeySyncError("Coder replacement token could not be verified") from None

    api.request("DELETE", f"/api/v2/users/{encoded_user}/keys/{urllib.parse.quote(state['keyId'], safe='')}")
    replacement.pop("previousKeyId", None)
    try:
        save_credential(credential_path, replacement)
    except (CredentialStateError, OSError):
        # The new token is already active. The journal retains the old key ID
        # on disk if the atomic write failed and the next pass will retry.
        raise KeySyncError("Coder token rotated; previous-key cleanup remains pending") from None
    return True


def run_once(environ: dict[str, str] | None = None) -> dict:
    env = os.environ if environ is None else environ
    if env.get("AUTHENTIK_SERVICE_ACCOUNT", "ai-stand-coder-reconsiler") != "ai-stand-coder-reconsiler":
        raise KeySyncError("Coder reconcile Authentik identity is invalid")
    authentik = Api("Authentik", env.get("AUTHENTIK_URL", "http://authentik-server:9000"),
                    Path(env.get("AUTHENTIK_API_TOKEN_FILE", "/mnt/storage/_secrets/coder-reconcile-authentik-token")),
                    header="Authorization", prefix="Bearer ")
    coder_url = env.get("CODER_URL", "http://coder:7080")
    credential_path_text = env.get("CODER_API_CREDENTIAL_FILE")
    if credential_path_text:
        credential_path = Path(credential_path_text)
        coder = _managed_coder_api(coder_url, credential_path)
        ensure_coder_token_fresh(coder, coder_url, credential_path)
    else:
        coder = Api("Coder", coder_url,
                    Path(env.get("CODER_API_TOKEN_FILE", "/mnt/storage/_secrets/coder-reconcile-api-token")),
                    header="Coder-Session-Token")
    catalog = Path(env.get("GIT_KEY_CATALOG_ROOT", "/mnt/storage/ai-stand-data/git-keys/coder"))
    group = env.get("AI_STAND_USERS_GROUP", "ai-users")
    users = authentik_group_members(authentik, group)
    written = 0
    for row in users:
        subject = str(row.get("uuid", "")).lower()
        login = row.get("username")
        email = row.get("email")
        if row.get("is_active") is not True or not isinstance(login, str) or not isinstance(email, str):
            continue
        if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", subject):
            raise KeySyncError("Authentik returned an invalid user subject")
        encoded = urllib.parse.quote(login, safe="")
        coder_user = coder.request("GET", f"/api/v2/users/{encoded}")
        if coder_user is None:
            continue
        if (not isinstance(coder_user, dict) or coder_user.get("username") != login
                or str(coder_user.get("email", "")).casefold() != email.casefold()
                or coder_user.get("status") not in {"active", "activated"}
                or not isinstance(coder_user.get("id"), str)):
            raise KeySyncError("Coder user does not match the Authentik owner identity")
        user_id = coder_user["id"]
        key_record = coder.request("GET", f"/api/v2/users/{urllib.parse.quote(user_id, safe='')}/gitsshkey")
        if not isinstance(key_record, dict) or not isinstance(key_record.get("public_key"), str) or not key_record["public_key"].strip():
            # PUT is Coder's regenerate operation, not a create-if-absent CAS.
            # An empty or failed read cannot prove that rotation is safe.
            raise KeySyncError("Coder's owner-bound Git SSH key is unavailable")
        if (not isinstance(key_record, dict) or key_record.get("user_id") != user_id
                or not isinstance(key_record.get("public_key"), str)):
            raise KeySyncError("Coder did not return an owner-bound Git SSH key")
        public_key = parse_public_key(key_record["public_key"])
        write_catalog(catalog, subject, {"version": 1, "source": "coder", "subject": subject,
                                         "login": login, "email": email, "coderUserId": user_id,
                                         "publicKey": public_key})
        written += 1
    return {"eligibleUsers": len(users), "keyRecords": written}


def main() -> int:
    interval = 300
    threading.Thread(target=runtime.heartbeat_forever, name="heartbeat", daemon=True).start()
    print(json.dumps({"service": "coder-reconcile", "event": "first-attempt-wait",
                      "seconds": 180}, separators=(",", ":")), flush=True)
    time.sleep(180)
    while True:
        started = time.monotonic()
        try:
            result = run_once()
            print(json.dumps({"service": "coder-reconcile", "status": "ok", **result}, separators=(",", ":")), flush=True)
        except KeySyncError:
            print('{"service":"coder-reconcile","status":"error","reason":"identity-or-api-check-failed"}', flush=True)
        time.sleep(max(0, interval - (time.monotonic() - started)))


if __name__ == "__main__":
    raise SystemExit(main())
