"""Check the Gitea identity and role in its authenticated browser session."""
from _shared.sso_common import result, same_origin


def verify_gitea(page, context, base, account):
    settings = page.goto(base + "/user/settings", wait_until="domcontentloaded", timeout=15_000)
    if settings is None or settings.status != 200 or not same_origin(page.url, base):
        return result("target_session_unavailable")
    username = page.locator('input[name="name"]').first.input_value(timeout=12_000)
    logout = page.locator('a[href*="/user/logout"],form[action*="/user/logout"]').count()
    if username != account or not logout:
        return result("target_identity_mismatch")
    admin = context.request.get(base + "/-/admin", timeout=12_000, max_redirects=0)
    return (result("authenticated_expected_role", "PASS")
            if admin.status == (200 if account == "test-admin" else 403) else result("target_role_mismatch"))
