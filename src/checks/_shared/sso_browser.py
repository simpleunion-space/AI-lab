"""Browser-side identity checks. Public results contain only fixed status codes."""
from __future__ import annotations

from contextlib import suppress
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import Error, TimeoutError, sync_playwright

from agentgateway.session import verify_agentgateway
from coder.session import verify_coder
from gitea.session import verify_gitea
from openclaw.session import verify_gateway
from openwebui.session import verify_session as verify_openwebui
from portainer.session import verify_portainer
from _shared.sso_common import result, same_origin
from _shared.sso_mcp import probe_gateway


ACCOUNTS = ("test-admin", "test-user")
WEB_COMPONENTS = {"authentik", "openwebui", "gitea", "coder", "portainer", "agentgateway", "openclaw"}
NON_WEB_COMPONENTS = {"host", "docker-swarm", "firewall", "certbot", "nginx", "llama-cpp"}
MCP_COMPONENTS = ("jira-mcp", "confluence-mcp", "imap-mcp", "webdav-mcp", "exchange-mcp")
ADMIN_ONLY = {"portainer", "agentgateway"}
USER_ONLY = {"coder", "openclaw"}
CONSENT_PATH = "/if/flow/default-provider-authorization-explicit-consent/"
CONSENT = re.compile(r"^(continue|продолжить)$", re.IGNORECASE)
DENIED = re.compile(r"access denied|permission denied|доступ запрещ[её]н|нет доступа", re.IGNORECASE)
TRANSITION = re.compile(r"^/(?:oauth/callback|outpost\.goauthentik\.io/|user/oauth2/|api/auth/login)")
def host_url(profile: dict, component: str) -> str:
    host = profile["domains"][component]
    if not isinstance(host, str) or not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host) or ".." in host:
        raise ValueError("invalid profile host")
    return "https://" + host


def get_identity(context, host: str) -> dict | None:
    response = context.request.get(host + "/api/v3/core/users/me/", timeout=12_000, max_redirects=0)
    if response.status == 200:
        record = response.json()
        if isinstance(record, dict) and isinstance(record.get("user"), dict):
            return record["user"]
    return None


def login_authentik(context, page, host: str, account: str, password: str) -> dict | None:
    path = "/if/flow/default-authentication-flow/"
    page.goto(host + path, wait_until="domcontentloaded", timeout=30_000)
    if not same_origin(page.url, host):
        return None
    identifier = page.locator("#ak-identifier-input")
    identifier.wait_for(state="visible", timeout=30_000)
    identifier.fill(account)
    identifier.press("Enter")
    fields = page.locator('input[type="password"]').filter(visible=True)
    for _ in range(120):
        if not same_origin(page.url, host):
            return None
        # Authentik renders a password-manager decoy outside the viewport.
        field = next((field for field in fields.all()
                      if (box := field.bounding_box(timeout=1_000)) and box["x"] >= 0 and box["y"] >= 0), None)
        if field is not None:
            field.fill(password)
            field.press("Enter")
            break
        page.wait_for_timeout(250)
    else:
        return None

    with suppress(TimeoutError):
        page.wait_for_url(lambda url: not urlsplit(url).path.startswith(path), timeout=15_000)
    for _ in range(100):
        page.wait_for_timeout(300)
        with suppress(Error, ValueError):
            identity = get_identity(context, host)
            if identity and identity.get("username") == account:
                return identity
    return None


def target_result(page, context, profile, component, account, principal, anonymous, identities):
    base, auth = host_url(profile, component), host_url(profile, "authentik")
    expected_deny = (component in ADMIN_ONLY and account == "test-user"
                     or component in USER_ONLY and account == "test-admin")
    denial = callback_failure = False
    gateway_callback = None

    def note(response):
        nonlocal denial, callback_failure, gateway_callback
        if not response.request.is_navigation_request():
            return
        path = urlsplit(response.url).path
        status = response.status
        if same_origin(response.url, base):
            if component == "agentgateway" and path == "/oauth/callback":
                query = parse_qs(urlsplit(response.url).query, keep_blank_values=True)
                gateway_callback = (status, bool(query.get("code", [""])[0]),
                                    bool(query.get("state", [""])[0]), "error" in query)
                callback_failure = status >= 500
            denial |= status == 403 or (component == "coder" and status == 401
                                        and path == "/api/v2/users/oidc/callback")
        elif same_origin(response.url, auth) and path.startswith("/application/o/authorize"):
            denial |= status == 403

    page.on("response", note)
    try:
        entries = {"openwebui": "/oauth/oidc/login", "gitea": "/user/oauth2/authentik",
                   "coder": "/api/v2/users/oidc/callback"}
        page.goto(base + entries.get(component, "/"), wait_until="domcontentloaded", timeout=45_000)
        if component == "portainer" and same_origin(page.url, base):
            link = page.get_by_role("link", name=re.compile("login with oauth|authentik|sign in with", re.I)).first
            link.click(timeout=15_000)
        if component == "agentgateway" and same_origin(page.url, base) and urlsplit(page.url).path == "/ui/login":
            page.get_by_role("link", name=re.compile("^sign in with sso$", re.I)).first.click(timeout=15_000)

        page.wait_for_timeout(2_500)
        if same_origin(page.url, auth) and urlsplit(page.url).path == CONSENT_PATH:
            consent = page.get_by_role("button", name=CONSENT).first
            if consent.is_visible():
                consent.click(timeout=15_000)
                for _ in range(80):
                    if (denial or callback_failure or
                            same_origin(page.url, base) and not TRANSITION.match(urlsplit(page.url).path)):
                        break
                    page.wait_for_timeout(250)

        if component == "agentgateway" and account == "test-admin":
            for _ in range(80):
                path = urlsplit(page.url).path
                target = same_origin(page.url, base) and (path == "/ui" or path.startswith("/ui/"))
                if denial or callback_failure or gateway_callback and target and path != "/ui/login":
                    break
                page.wait_for_timeout(250)
        if expected_deny:
            # Only this component's or Authentik's denial page can prove a role denial.
            if not denial and (same_origin(page.url, base) or same_origin(page.url, auth)):
                with suppress(Error):
                    denial = bool(DENIED.search(page.locator("body").inner_text(timeout=5_000)))
            return result("expected_access_denied", "PASS") if denial else result("expected_denial_not_verified")
        if callback_failure:
            return result("oauth_callback_server_error")
        if not same_origin(page.url, base):
            return result("target_session_unavailable")
        if component == "agentgateway":
            return verify_agentgateway(page, context, base, principal, gateway_callback, anonymous)
        if component == "openclaw":
            return verify_gateway(page, context, base)
        if component == "gitea":
            return verify_gitea(page, context, base, account)
        if component == "coder":
            return verify_coder(context, base, account)
        if component == "portainer":
            expected_nodes = {node["swarmName"] for node in profile["nodes"].values()}
            return verify_portainer(page, principal, account, identities, expected_nodes)
        return verify_openwebui(page, context, base, account, principal)
    finally:
        page.remove_listener("response", note)


def browser_session(chromium, request, component, account, profile_dir, executable):
    context = anonymous_browser = None
    stage = "browser_launch"
    try:
        options = {"headless": True}
        if executable:
            options["executable_path"] = executable
        context = chromium.launch_persistent_context(str(profile_dir), **options)
        page = context.pages[0] if context.pages else context.new_page()
        profile = request["profile"]
        stage = "authentik_login"
        identity = login_authentik(context, page, host_url(profile, "authentik"), account,
                                   request["passwords"][account])
        if not identity:
            return result("authentik_identity_unverified")
        if component == "authentik":
            expected = "ai-admins" if account == "test-admin" else "ai-users"
            groups = identity.get("groups")
            if not isinstance(groups, list):
                return result("group_membership_unavailable")
            names = [group.get("name") if isinstance(group, dict) else group for group in groups]
            return (result("authenticated_expected_group", "PASS") if names == [expected]
                    else result("group_membership_mismatch"))
        if component in MCP_COMPONENTS:
            kind = component.removesuffix("-mcp")
            catalog = request.get("mcpCatalog")
            if catalog is not None:
                if not catalog["instances"].get(kind):
                    return result("no_configured_endpoint", "SKIP")
                if not catalog["users"]:
                    return result("no_published_mcp_connections", "SKIP")
                stage = "mcp_gateway"
                return probe_gateway(page, context, profile, account, identity, catalog=catalog, kind=kind)
            block = (identity.get("attributes") or {}).get("ai_stand_mcp") or {}
            shared = (block.get("shared_credentials") or {}).get(kind)
            personal = any(isinstance(row, dict) and row.get("type") == kind and row.get("enabled") is not False
                           for row in block.get("connections") or ())
            if not shared and not personal:
                return result("no_personal_mcp_connection", "SKIP")
            stage = "mcp_gateway"
            return probe_gateway(page, context, profile, account, identity)
        anonymous = None
        if component == "agentgateway" and account == "test-admin":
            stage = "anonymous_browser_launch"
            anonymous_browser = chromium.launch(**options)
            anonymous = anonymous_browser.new_context()
        stage = "target_flow"
        return target_result(page, context, profile, component, account, identity, anonymous,
                             request.get("portainerIdentities"))
    except TimeoutError:
        return result(stage + "_timeout")
    except (Error, OSError, ValueError, KeyError, TypeError, AttributeError):
        return result(stage + "_error")
    finally:
        for browser in (context, anonymous_browser):
            if browser is not None:
                with suppress(Error):
                    browser.close()


def main() -> int:
    failed = False
    request = json.load(sys.stdin)
    if tuple(request["accounts"]) != ACCOUNTS:
        return 1
    tmp_root = Path(request["temporary_directory"]).resolve(strict=True)
    executable = os.environ.get("AI_STAND_BROWSER")
    installed_browsers = Path(sys.prefix) / "browsers"
    if installed_browsers.is_dir():
        os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(installed_browsers))
    active = request["profile"]["components"]
    components = [item for name in request["components"]
                  for item in (MCP_COMPONENTS if name == "mcp" else (name,))]
    with sync_playwright() as playwright:
        for component in components:
            for account in ACCOUNTS:
                if component in NON_WEB_COMPONENTS:
                    outcome = result("login_not_provided", "SKIP")
                elif component not in WEB_COMPONENTS and component not in MCP_COMPONENTS:
                    outcome = result("unknown_component")
                elif component != "authentik" and component not in active:
                    outcome = result("component_disabled", "SKIP")
                else:
                    with TemporaryDirectory(prefix="session-", dir=tmp_root) as profile_dir:
                        outcome = browser_session(playwright.chromium, request, component, account,
                                                  profile_dir, executable)
                print(json.dumps({"component": component, "account": account, **outcome}), flush=True)
                failed |= outcome["status"] == "FAIL"
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Error, OSError, ValueError, KeyError, TypeError):
        sys.exit(1)
