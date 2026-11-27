"""Check the Portainer OAuth owner, role and Swarm visibility."""
import re

from playwright.sync_api import TimeoutError

from _shared.sso_common import result


UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.IGNORECASE)


def verify_portainer(page, principal, account, identities, expected_nodes):
    identity = page.evaluate("""async () => {
        const response = await fetch('/api/users/me', {credentials:'include'});
        return response.ok ? await response.json() : null;
    }""")
    if not isinstance(identity, dict) or not isinstance(identity.get("Username"), str) or not identities:
        return result("target_identity_mismatch")
    mode = identities.get("mode")
    if mode in ("user_uuid", "portainer_login"):
        subject = identities.get("subjects", {}).get(account, {})
        value = subject.get("uuid")
        expected = subject.get("login") if mode == "portainer_login" else value
        matches = (subject.get("pk") == principal.get("pk") and isinstance(value, str)
                   and UUID.fullmatch(value) and isinstance(expected, str)
                   and identity["Username"].casefold() == expected.casefold())
    else:
        matches = mode == "user_email" and identity["Username"] in (account, principal.get("email"))
    if not matches:
        return result("target_identity_mismatch")
    if identity.get("Role") != 1:
        return result("target_role_mismatch")
    if mode == "portainer_login":
        try:
            page.get_by_text(expected, exact=True).first.wait_for(state="visible", timeout=10_000)
        except TimeoutError:
            return result("portainer_login_not_displayed")
    swarm = page.evaluate("""async () => {
        const response = await fetch('/api/endpoints', {credentials:'include'});
        if (!response.ok) return {status: response.status, nodes: []};
        const endpoints = await response.json();
        const endpoint = Array.isArray(endpoints) && endpoints.find(item => item?.Name === 'ai-stand-swarm');
        if (!endpoint || !Number.isInteger(endpoint.Id)) return {status: 200, nodes: []};
        const nodes = await fetch('/api/endpoints/'+endpoint.Id+'/docker/nodes', {credentials:'include'});
        if (!nodes.ok) return {status: nodes.status, nodes: []};
        const rows = await nodes.json();
        return {status: nodes.status, nodes: Array.isArray(rows) ? rows.map(row => row?.Description?.Hostname) : []};
    }""")
    if swarm["status"] == 200 and expected_nodes and expected_nodes <= set(swarm["nodes"]):
        return result("authenticated_admin_with_two_node_swarm", "PASS")
    return result("swarm_nodes_unavailable" if swarm["status"] == 200 else "swarm_endpoint_unavailable")
