"""Check the Coder identity and role through its session API."""
from _shared.sso_common import result


def verify_coder(context, base, account):
    response = context.request.get(base + "/api/v2/users/me", timeout=12_000, max_redirects=0)
    if response.status != 200:
        return result("target_session_unavailable")
    user = response.json()
    if user.get("username") != account:
        return result("target_identity_mismatch")
    roles = user.get("roles")
    if not isinstance(roles, list):
        return result("target_role_mismatch")
    role_names = [role if isinstance(role, str) else role.get("name") if isinstance(role, dict)
                  else None for role in roles]
    if any(not isinstance(name, str) or name.casefold() != "member" for name in role_names):
        return result("target_role_mismatch")
    return result("authenticated_expected_role", "PASS")
