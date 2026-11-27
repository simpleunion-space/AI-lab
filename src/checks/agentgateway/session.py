"""Check the Agentgateway administrative OIDC session."""
from urllib.parse import urljoin, urlsplit

from _shared.sso_common import result, same_origin


def verify_agentgateway(page, context, base, principal, callback, anonymous):
    if not callback or callback[0] != 302 or not all(callback[1:3]) or callback[3]:
        return result("gateway_oauth_callback_unverified")
    path = urlsplit(page.url).path
    if not same_origin(page.url, base) or (path != "/ui" and not path.startswith("/ui/")) or path == "/ui/login":
        return result("gateway_ui_navigation_unverified")
    root = context.request.get(base + "/", timeout=15_000, max_redirects=0)
    redirect = urljoin(base, root.headers.get("location", ""))
    target = urlsplit(redirect)
    if root.status != 308 or not same_origin(redirect, base) or target.path != "/ui" or target.query or target.fragment:
        return result("gateway_root_redirect_unverified")
    ui = context.request.get(base + "/ui", timeout=15_000, max_redirects=0)
    if ui.status != 200 or "agentgateway" not in ui.text().lower():
        return result("gateway_ui_page_unverified")
    runtime = context.request.get(base + "/api/runtime", timeout=15_000, max_redirects=0)
    if runtime.status != 200:
        return result("gateway_session_unverified")
    identity = runtime.json().get("user")
    email = principal.get("email")
    if (not isinstance(identity, dict) or identity.get("canLogout") is not True
            or not isinstance(email, str) or not email or not isinstance(identity.get("email"), str)
            or identity["email"].casefold() != email.casefold()):
        return result("gateway_identity_unverified")
    denied = anonymous.request.get(base + "/api/runtime", headers={"sec-fetch-mode": "cors"},
                                   timeout=15_000, max_redirects=0)
    if denied.status not in {401, 403}:
        return result("gateway_anonymous_access_not_denied")
    return result("authenticated_target_session", "PASS")
