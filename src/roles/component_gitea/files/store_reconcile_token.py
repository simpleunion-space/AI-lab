"""Store the first Gitea reconcile token in the shared ai-stand attributes.

This script is streamed to ``ak shell``. It never prints the token and updates
only ``ai_stand_gitea.reconcile_api_token`` while retaining all other fields.
"""
import copy
import hashlib
import json
import os
import re
import urllib.error
import urllib.request

TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{40,4096}")
ACTION = os.environ.get("GITEA_RECONCILE_TOKEN_ACTION", "")


def read_block(attributes):
    raw = attributes.get("ai_stand_gitea")
    if raw is None:
        return {"version": 1}, False
    was_json = isinstance(raw, str)
    if was_json:
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            raise RuntimeError("ai_stand_gitea is invalid")
    if not isinstance(raw, dict) or type(raw.get("version")) is not int or raw["version"] != 1:
        raise RuntimeError("ai_stand_gitea has an unsupported version")
    return dict(raw), was_json


def update_token(attributes, token, expected_existing_sha256=None):
    """Update only the token; replacement requires a compare-and-swap hash."""
    if not isinstance(attributes, dict):
        raise RuntimeError("ai-stand attributes are invalid")
    result = copy.deepcopy(attributes)
    block, was_json = read_block(result)
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise RuntimeError("generated Gitea token is malformed")
    existing = block.get("reconcile_api_token")
    if existing not in (None, "", token):
        if (not isinstance(existing, str) or not isinstance(expected_existing_sha256, str)
                or not re.fullmatch(r"[a-f0-9]{64}", expected_existing_sha256)
                or hashlib.sha256(existing.encode("utf-8")).hexdigest() != expected_existing_sha256):
            raise RuntimeError("a different reconcile token is already stored; compare-and-swap required")
    if existing == token:
        return result, False
    block["reconcile_api_token"] = token
    result["ai_stand_gitea"] = json.dumps(
        block, ensure_ascii=False, separators=(",", ":")) if was_json else block
    return result, True


def token_is_valid(token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise RuntimeError("ai_stand_gitea reconcile token is malformed")
    request = urllib.request.Request(
        os.environ.get("GITEA_RECONCILE_PROBE_URL", "http://gitea:3000/api/v1/user"),
        headers={"Authorization": "token " + token, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            payload = json.loads(response.read())
            if (not isinstance(payload, dict)
                    or payload.get("login") != "ai-stand-gitea-reconsiler"
                    or payload.get("is_admin") is not True):
                raise RuntimeError("Stored Gitea token is not owned by the expected administrator")
    except urllib.error.HTTPError as exc:
        if exc.code not in (401, 403):
            raise RuntimeError(f"Gitea token probe returned HTTP {exc.code}") from None
        return False
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        raise RuntimeError("Stored Gitea token could not be validated against the live service") from None
    return True


def probe_token(attributes):
    block, _was_json = read_block(attributes)
    token = block.get("reconcile_api_token")
    if token in (None, ""):
        print("AI_STAND_GITEA_TOKEN_MISSING")
        return
    if not token_is_valid(token):
        print("AI_STAND_GITEA_TOKEN_INVALID:" + hashlib.sha256(token.encode("utf-8")).hexdigest())
        return
    print("AI_STAND_GITEA_TOKEN_VALID")


def main():
    from django.db import transaction
    from authentik.core.models import User

    with transaction.atomic():
        users = User.objects.select_for_update().filter(username="ai-stand")
        if users.count() != 1:
            raise RuntimeError("ai-stand shared profile account is missing or ambiguous")
        account = users.get()
        if account.type != "service_account" or not account.is_active:
            raise RuntimeError("ai-stand shared profile account has an unexpected type or state")
        attributes = dict(account.attributes or {})
        block, _was_json = read_block(attributes)
        existing = block.get("reconcile_api_token")
        if ACTION == "probe":
            probe_token(attributes)
            return
        if ACTION != "store":
            raise RuntimeError("unsupported Gitea token action")
        token = os.environ.get("GITEA_RECONCILE_ADMIN_TOKEN", "")
        expected = os.environ.get("GITEA_RECONCILE_TOKEN_EXPECTED_SHA256") or None
        if not token_is_valid(token):
            raise RuntimeError("generated Gitea token failed identity verification")
        updated, changed = update_token(attributes, token, expected_existing_sha256=expected)
        if changed:
            account.attributes = updated
            account.save(update_fields=["attributes"])
        print("AI_STAND_GITEA_TOKEN_STORED")


# ``ak shell`` executes stdin in an interactive namespace whose ``__name__`` is
# not ``__main__``. Run only when the maintenance caller explicitly opts in;
# importing this module in unit tests remains side-effect free.
if os.environ.get("GITEA_RECONCILE_TOKEN_EXECUTE") == "1":
    main()
