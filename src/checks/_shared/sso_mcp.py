"""Authenticate a test user to the existing MCP gateway route without invoking tools."""
from __future__ import annotations

import base64
from contextlib import suppress
import hashlib
import json
import re
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import UUID

from playwright.sync_api import Error


def validated_tokens(tokens, issuer, principal):
    def claims(token):
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
            raise ValueError("invalid token")
        encoded = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))

    def aud(claim):
        value = claim.get("aud")
        return "agentgateway-mcp" in value if isinstance(value, list) else value == "agentgateway-mcp"

    access, identity = (claims(tokens[name]) for name in ("access_token", "id_token"))
    now = time.time()
    if any(claim.get("iss") != issuer or not aud(claim) or type(claim.get("exp")) is not int
           or claim["exp"] <= now for claim in (access, identity)):
        raise ValueError("invalid token audience")
    subject = access.get("sub")
    if not isinstance(subject, str) or str(UUID(subject)) != subject.lower() or subject != identity.get("sub"):
        raise ValueError("token identity mismatch")
    email, expected_email = identity.get("email"), principal.get("email")
    if (identity.get("preferred_username") != principal["username"] and
            not (isinstance(email, str) and isinstance(expected_email, str)
                 and email.casefold() == expected_email.casefold())):
        raise ValueError("token identity mismatch")
    return subject.lower()


def _rpc_result(response):
    if response.status != 200:
        raise ValueError("MCP request rejected")
    if "text/event-stream" in response.headers.get("content-type", ""):
        records = [json.loads(line[5:]) for line in response.text().splitlines() if line.startswith("data:")]
        return next(record["result"] for record in records if isinstance(record.get("result"), dict))
    return response.json()["result"]


def _visible_targets(context, resource: str, bearer: str, *, allow_denial: bool) -> set[str]:
    headers = {"Authorization": "Bearer " + bearer, "Accept": "application/json, text/event-stream"}
    request = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                          "clientInfo": {"name": "ai-lab-check", "version": "1"}}}
    response = context.request.post(resource, data=request, headers=headers, max_redirects=0, timeout=20_000)
    if allow_denial and response.status == 403:
        return set()
    headers["MCP-Protocol-Version"] = _rpc_result(response)["protocolVersion"]
    if session := response.headers.get("mcp-session-id"):
        headers["Mcp-Session-Id"] = session
    ready = context.request.post(resource, data={"jsonrpc": "2.0", "method": "notifications/initialized"},
                                 headers=headers, max_redirects=0, timeout=12_000)
    if ready.status not in {200, 202, 204}:
        raise ValueError("MCP session was not initialized")
    tool_names = set()
    cursor = None
    for index in range(10):
        response = context.request.post(resource, headers=headers, max_redirects=0, timeout=20_000,
                                        data={"jsonrpc":"2.0", "id": index + 2, "method":"tools/list",
                                              "params": {"cursor": cursor} if cursor else {}})
        result = _rpc_result(response)
        tool_names.update(tool["name"].split("_", 1)[0] for tool in result["tools"])
        cursor = result.get("nextCursor")
        if not cursor:
            return tool_names
    raise ValueError("MCP did not complete tool pagination")


def probe_gateway(page, context, profile, account, principal, *, catalog=None, kind=None):
    # A protected HEAD exercises the OAuth and gateway authorization path.
    # The method is rejected before MCP session creation or backend calls.
    auth = "https://" + profile["domains"]["authentik"]
    gateway = "https://" + profile["domains"]["agentgateway"]
    callback = "https://" + profile["domains"]["openclaw"] + "/oauth/mcp/callback"
    issuer = auth + "/application/o/agentgateway-mcp/"
    prefix = profile.get("composeEnvironment", {}).get("READONLY_MCP_PATH_PREFIX", "/mcp/work")
    if not isinstance(prefix, str) or not re.fullmatch(r"/mcp/[a-z][a-z0-9-]{0,62}", prefix):
        return {"status": "FAIL", "reason": "mcp_path_invalid"}
    resource = gateway + prefix
    anonymous = context.request.head(resource, max_redirects=0, timeout=12_000)
    if anonymous.status not in {401, 403}:
        return {"status": "FAIL", "reason": "mcp_anonymous_route_not_protected"}
    verifier, state = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    code = None
    callback_error = False
    callback_denied = False
    pattern = callback + "*"

    def handler(route):
        nonlocal code, callback_error, callback_denied
        url = urlsplit(route.request.url)
        params = parse_qs(url.query, keep_blank_values=True)
        codes = params.get("code", [])
        callback_denied = (url.geturl().split("?", 1)[0] == callback and params.get("state") == [state]
                           and params.get("error") == ["access_denied"])
        if (url.geturl().split("?", 1)[0] != callback or params.get("state") != [state]
                or "error" in params or len(codes) != 1 or not codes[0]):
            callback_error = True
        else:
            code = codes[0]
        route.fulfill(status=200, content_type="text/plain", body="completed")

    page.route(pattern, handler)
    try:
        query = urlencode({"response_type": "code", "client_id": "agentgateway-mcp", "redirect_uri": callback,
                           "scope": "openid profile email groups", "code_challenge": challenge,
                           "code_challenge_method": "S256", "state": state})
        response = page.goto(auth + "/application/o/authorize/?" + query,
                             wait_until="domcontentloaded", timeout=45_000)
        if catalog is not None and account == "test-admin" and response and response.status == 403:
            return {"status": "PASS", "reason": "expected_access_denied"}
        consent = page.get_by_role("button", name=re.compile(r"^(continue|продолжить)$", re.I)).first
        clicked = False
        for _ in range(80):
            if code or callback_error:
                break
            here = urlsplit(page.url)
            if (not clicked and here.scheme == "https" and here.netloc == profile["domains"]["authentik"]
                    and here.path == "/if/flow/default-provider-authorization-explicit-consent/"
                    and consent.is_visible()):
                consent.click(timeout=5_000)
                clicked = True
            page.wait_for_timeout(250)
        if not code or callback_error:
            if catalog is not None and account == "test-admin" and callback_denied:
                return {"status": "PASS", "reason": "expected_access_denied"}
            return {"status": "FAIL", "reason": "mcp_oauth_callback_unverified"}
        response = context.request.post(
            auth + "/application/o/token/", timeout=15_000, max_redirects=0,
            form={"grant_type": "authorization_code", "client_id": "agentgateway-mcp", "code": code,
                  "redirect_uri": callback, "code_verifier": verifier},
        )
        if response.status != 200:
            return {"status": "FAIL", "reason": "mcp_oauth_token_unavailable"}
        tokens = response.json()
        subject = validated_tokens(tokens, issuer, principal)
        authorized = context.request.head(resource, max_redirects=0, timeout=12_000,
                                          headers={"Authorization": "Bearer " + tokens["access_token"]})
        if account == "test-admin":
            return ({"status": "PASS", "reason": "expected_access_denied"} if authorized.status == 403
                    else {"status": "FAIL", "reason": "mcp_denial_not_verified"})
        if catalog is not None:
            expected = catalog["users"].get(subject, {})
            approved = {name for targets in expected.values() for name in targets}
            visible = _visible_targets(context, resource, tokens["access_token"], allow_denial=not approved)
            if visible != approved:
                return {"status": "FAIL", "reason": "mcp_target_visibility_mismatch"}
            if not expected.get(kind):
                return {"status": "SKIP", "reason": "no_personal_mcp_connection_visibility_checked"}
            return {"status": "PASS", "reason": "only_authorized_mcp_targets_visible"}
        return ({"status": "PASS", "reason": "authenticated_gateway_only"} if authorized.status == 405
                else {"status": "FAIL", "reason": "mcp_gateway_authorization_failed"})
    except (Error, OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration):
        return {"status": "FAIL", "reason": "mcp_oauth_or_gateway_error"}
    finally:
        with suppress(Error):
            page.unroute(pattern, handler)
