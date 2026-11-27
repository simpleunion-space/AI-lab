"""Attest and roll out one isolated Swarm backend per MCP endpoint."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import quote, urlencode
from urllib.request import ProxyHandler, Request, build_opener
from uuid import uuid4

from runtime.swarm import DeployError, _service_snapshot

from . import state
from .backend_inputs import NoRedirect

OWNER_LABEL = "ai-stand.mcp-owner"
INSTANCE_LABEL = "ai-stand.mcp-instance"
CREATION_LABEL = "ai-stand.mcp-creation"
BINDING_LABEL = "ai-stand.mcp-endpoint-fingerprint"
ID = re.compile(r"[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?")
ENGINE_ID = re.compile(r"[0-9a-f]{12,64}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
ACTIVE = {"assigned", "accepted", "preparing", "ready", "starting", "running"}


def alias(kind: str, instance_id: str) -> str:
    if kind not in state.KINDS or not isinstance(instance_id, str) or not ID.fullmatch(instance_id):
        raise state.OwnerStateError("invalid_mcp_instance_identity")
    return f"{kind}-readonly-mcp-{instance_id}"


def service_name(profile: dict, kind: str, instance_id: str) -> str:
    return f"{profile['stack']}_{alias(kind, instance_id)}"


def endpoint_fingerprint(instance: dict) -> str:
    return hashlib.sha256(state.encode(
        {"kind": instance["kind"], "endpoint": instance["endpoint"], "oauthTokenUrl": instance.get("oauthTokenUrl")}
    )).hexdigest()


def _environment(kind: str, instance: dict, issuer: str, jwks: str, secrets: dict) -> list[str]:
    result = {
        "ASPNETCORE_URLS": "http://+:8080",
        "MCP_INSTANCE_MODE": "multi",
        "MCP_OIDC_AUTHORITY": issuer,
        "MCP_OIDC_AUDIENCE": "agentgateway-mcp",
        "MCP_OIDC_JWKS_FILE": f"/run/secrets/{jwks}",
        "MCP_ACCOUNT_REGISTRY_KIND": kind,
        "MCP_ACCOUNT_REGISTRY_FILE": f"/run/secrets/{secrets['registrySecret']}",
        "MCP_INTERNAL_TOKEN_FILE": f"/run/secrets/{secrets['internalTokenSecret']}",
    }
    if kind == "imap":
        endpoint = instance["endpoint"]
        result.update(IMAP_HOST=endpoint["host"], IMAP_PORT=str(endpoint["port"]), IMAP_TLS_MODE=endpoint["tlsMode"])
    else:
        key = "EXCHANGE_EWS_URL" if kind == "exchange" else f"{kind.upper()}_BASE_URL"
        result[key] = instance["endpoint"]
    if "oauthTokenUrl" in instance:
        key = "WEBDAV_TOKEN_URL" if kind == "webdav" else f"{kind.upper()}_OAUTH_TOKEN_URL"
        result[key] = instance["oauthTokenUrl"]
    return [f"{key}={value}" for key, value in sorted(result.items())]


def placement(api, profile: dict, kind: str) -> tuple[str, str, list[str]]:
    info = api.request("GET", "/info")
    swarm = info.get("Swarm", {})
    node_id, host = swarm.get("NodeID"), info.get("Name")
    component = profile["servicePlacement"][f"{kind}-mcp"][f"{kind}-readonly-mcp"]
    reconcile = profile["servicePlacement"][f"{kind}-mcp-reconcile"][f"{kind}-mcp-reconcile"]
    eligible = {profile["nodes"][node]["swarmName"] for node in component["nodes"]}
    if (swarm.get("ControlAvailable") is not True or not isinstance(node_id, str)
            or not re.fullmatch(r"[a-z0-9]{25}", node_id) or host not in eligible
            or set(component["nodes"]) != set(reconcile["nodes"])):
        raise state.OwnerStateError("mcp_instance_owner_not_on_inventory_node")
    network_name = profile["networks"]["mcpBackend"]
    network = api.inspect_network(network_name)
    if network.get("Name") != network_name or network.get("Driver") != "overlay" or network.get("Scope") != "swarm":
        raise state.OwnerStateError("mcp_instance_backend_network_invalid")
    return node_id, network["Id"], sorted({*component.get("constraints", []), f"node.id == {node_id}"})


def image(api, profile: dict, kind: str) -> tuple[str, str]:
    reference = profile["composeEnvironment"][f"{kind.upper()}_READONLY_MCP_IMAGE"]
    local = profile.get("localMcpImages", {}).get(f"{kind}-mcp")
    if local is not None and local.get("reference") != reference:
        raise state.OwnerStateError("mcp_instance_image_reference_mismatch")
    inspected = api.request("GET", f"/images/{quote(reference, safe='')}/json")
    image_id = inspected.get("Id")
    if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id) or (local and image_id != local["image_id"]):
        raise state.OwnerStateError("mcp_instance_image_id_mismatch")
    return reference, image_id


def spec(profile: dict, kind: str, instance_id: str, instance: dict, issuer: str,
         manifest: dict, root: Path, image_ref: str, network: str, constraints: list[str], secret_info) -> dict:
    registry = manifest["services"][kind]["instances"][instance_id]
    jwks = manifest["oidcJwksSecret"]
    secrets = {jwks, registry["registrySecret"], registry["internalTokenSecret"]}
    mounts = []
    for user in manifest["users"]:
        for connection_id, account in user["services"].get(kind, {}).items():
            if account.get("instanceId") != instance_id:
                continue
            secrets.add(account["credentialSecret"])
            if key := account.get("tokenStateKeySecret"):
                secrets.add(key)
                relative = f"oauth-state/{kind}/{user['slug']}/{connection_id}"
                mounts.append({"Type": "bind", "Source": str(root / relative),
                               "Target": f"/var/lib/ai-stand/{relative}", "ReadOnly": False})
    refs = []
    for name in sorted(secrets):
        info = secret_info(name)
        if info is None:
            raise state.OwnerStateError("mcp_instance_secret_missing")
        refs.append({"SecretID": info["ID"], "SecretName": name,
                     "File": {"Name": name, "UID": "0", "GID": "0", "Mode": 0o444}})
    storage = profile["storage"]
    uid, gid = storage["uid"], storage["gid"]
    if any(type(value) is not int or not 1 <= value < 2**32-1 for value in (uid, gid)):
        raise state.OwnerStateError("mcp_instance_user_invalid")
    labels = {"com.docker.stack.namespace": profile["stack"], OWNER_LABEL: kind, INSTANCE_LABEL: instance_id,
              BINDING_LABEL: endpoint_fingerprint(instance)}
    return {
        "Name": service_name(profile, kind, instance_id), "Labels": labels,
        "TaskTemplate": {
            "ContainerSpec": {
                "Image": image_ref, "User": f"{uid}:{gid}", "ReadOnly": True, "CapabilityDrop": ["ALL"],
                "Privileges": {"NoNewPrivileges": True},
                "Env": _environment(kind, instance, issuer, jwks, registry),
                "Secrets": refs, "Mounts": sorted(mounts, key=lambda mount: mount["Target"]),
            },
            "Placement": {"Constraints": constraints},
            "Networks": [{"Target": network, "Aliases": [alias(kind, instance_id)]}],
            "RestartPolicy": {"Condition": "any", "Delay": 10_000_000_000},
        },
        "Mode": {"Replicated": {"Replicas": 1}},
        "EndpointSpec": {"Mode": "vip"},
        "UpdateConfig": {"Parallelism": 1, "Order": "stop-first", "FailureAction": "rollback",
                         "Monitor": 30_000_000_000},
        "RollbackConfig": {"Parallelism": 1, "Order": "stop-first"},
    }


def _matches(expected, actual) -> bool:
    """Compare managed fields while admitting Engine-added defaults."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(_matches(value, actual.get(key)) for key, value in expected.items())
    if isinstance(expected, list):
        if not expected:
            return actual is None or actual == []
        if not isinstance(actual, list) or len(actual) != len(expected):
            return False
        expected = sorted(expected, key=lambda item: json.dumps(item, sort_keys=True))
        actual = sorted(actual, key=lambda item: json.dumps(item, sort_keys=True))
        return all(_matches(wanted, present) for wanted, present in zip(expected, actual, strict=True))
    if expected is False:
        return actual is None or actual is False
    return expected == actual


def _validate_owned(current: dict, expected: dict) -> None:
    labels = current["spec"].get("Labels") or {}
    contract = expected["Labels"]
    if any(labels.get(key) != contract[key] for key in ("com.docker.stack.namespace", OWNER_LABEL, INSTANCE_LABEL, BINDING_LABEL)):
        raise state.OwnerStateError("mcp_instance_backend_ownership_conflict")
    container = current["spec"]["TaskTemplate"]["ContainerSpec"]
    if (current["spec"].get("EndpointSpec", {}).get("Ports")
            or any(container.get(key) for key in ("Configs", "Command", "Args", "CapabilityAdd"))):
        raise state.OwnerStateError("mcp_instance_backend_contains_foreign_resources")


def _tasks(api, service_id: str) -> list[dict]:
    query = urlencode({"filters": json.dumps({"service": [service_id]})})
    rows = api.request("GET", "/tasks?" + query)
    if not isinstance(rows, list) or any(row.get("ServiceID") != service_id for row in rows):
        raise state.OwnerStateError("invalid_mcp_instance_task_inventory")
    return rows


def _probe(url: str, token: str) -> bool:
    request = Request(url, headers={"Authorization": f"Bearer {token}"})
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=5) as response:
        payload = json.loads(response.read(4096))
    return isinstance(payload, dict) and payload.get("status") == "ready"


def _host_probe(pid: int, token: str) -> bool:
    if type(pid) is not int or pid <= 0:
        return False
    result = subprocess.run(
        ["nsenter", "-t", str(pid), "-n", sys.executable, "-B",
         "-m", "reconciles._shared.mcp.instance_backend", "--probe-local"],
        input=token, text=True, capture_output=True, timeout=10, check=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "PYTHONPATH": str(Path(__file__).resolve().parents[3])},
    )
    return result.returncode == 0


def wait_ready(api, service_id: str, node_id: str, service_alias: str, image_id: str,
               token: str, *, host: bool, timeout: int = 150) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = _tasks(api, service_id)
        active = [row for row in rows if row.get("DesiredState") == "running"]
        draining = any(row.get("DesiredState") != "running" and row.get("Status", {}).get("State") in ACTIVE
                       for row in rows)
        if len(active) == 1 and not draining and active[0].get("NodeID") == node_id:
            status = active[0].get("Status", {})
            container = status.get("ContainerStatus", {}).get("ContainerID")
            if status.get("State") == "running" and isinstance(container, str) and ENGINE_ID.fullmatch(container):
                try:
                    info = api.request("GET", f"/containers/{container}/json")
                    if info.get("Image") == image_id:
                        ready = (_host_probe(info["State"]["Pid"], token) if host
                                 else _probe(f"http://{service_alias}:8080/readyz", token))
                        if ready:
                            return
                except (DeployError, OSError, ValueError, KeyError, subprocess.SubprocessError):
                    pass
        time.sleep(2)
    raise state.OwnerStateError("mcp_instance_readiness_timeout")


def _journal_spec(current: dict, desired: dict) -> dict:
    # Keep the Engine's unowned defaults while fully replacing our task.
    result = copy.deepcopy(current)
    result.update(desired)
    result["Labels"] = {**(current.get("Labels") or {}), **desired["Labels"]}
    return result


def recover(api, journal: Path, profile: dict, kind: str) -> None:
    contents = state.read_private(journal)
    instance_id, before, desired = contents["instanceId"], contents["before"], contents["desired"]
    name = service_name(profile, kind, instance_id)
    if contents["version"] != 1 or desired.get("Name") != name or (before and before["spec"].get("Name") != name):
        raise state.OwnerStateError("invalid_mcp_instance_journal")
    current = _service_snapshot(api, [name]).get(name)
    if current is None:
        if before is not None:
            raise state.OwnerStateError("mcp_instance_cannot_verify_recovery")
    elif before is None:
        if not _matches(desired, current["spec"]):
            raise state.OwnerStateError("mcp_instance_cannot_verify_recovery")
        # A new service from an interrupted operation has no owners/routes.
        api.request("DELETE", f"/services/{quote(current['id'], safe='')}")
    elif current["id"] != before["id"]:
        raise state.OwnerStateError("mcp_instance_cannot_verify_recovery")
    elif before["spec"] != current["spec"]:
        if not _matches(desired, current["spec"]):
            raise state.OwnerStateError("mcp_instance_cannot_verify_recovery")
        api.update_service_spec(current["id"], current["version"], before["spec"])
    journal.unlink()
    state.sync_directory(journal.parent)


def converge(api, profile: dict, kind: str, instance_id: str, desired: dict,
             readiness, journal: Path) -> None:
    name = desired["Name"]
    previous = _service_snapshot(api, [name]).get(name)
    if previous:
        _validate_owned(previous, desired)
        if _matches(desired, previous["spec"]):
            readiness(previous["id"])
            return
        desired = _journal_spec(previous["spec"], desired)
    else:
        desired["Labels"][CREATION_LABEL] = uuid4().hex
    state.write_private(journal, {"version": 1, "instanceId": instance_id, "before": previous, "desired": desired})
    try:
        if previous is None:
            api.request("POST", "/services/create", desired)
        else:
            api.update_service_spec(previous["id"], previous["version"], desired)
        active = _service_snapshot(api, [name]).get(name)
        if (not active or (previous and active["id"] != previous["id"])
                or not _matches(desired, active["spec"])):
            raise state.OwnerStateError("mcp_instance_backend_identity_changed")
        readiness(active["id"])
    except (DeployError, OSError, ValueError, KeyError, TypeError):
        recover(api, journal, profile, kind)
        raise
    journal.unlink()
    state.sync_directory(journal.parent)


def retire(api, profile: dict, kind: str, active_ids: set[str], journal: Path) -> None:
    query = urlencode({"filters": json.dumps({"label": [f"{OWNER_LABEL}={kind}"]})})
    services = api.request("GET", "/services?" + query)
    if not isinstance(services, list):
        raise state.OwnerStateError("invalid_mcp_instance_service_inventory")
    for service in services:
        spec = service["Spec"]
        labels = spec.get("Labels") or {}
        instance_id = labels.get(INSTANCE_LABEL)
        if labels.get(OWNER_LABEL) != kind or labels.get("com.docker.stack.namespace") != profile["stack"]:
            continue
        if not isinstance(instance_id, str) or spec.get("Name") != service_name(profile, kind, instance_id):
            raise state.OwnerStateError("mcp_instance_backend_ownership_conflict")
        if instance_id in active_ids:
            continue
        desired = copy.deepcopy(spec)
        desired["Mode"]["Replicated"]["Replicas"] = 0
        converge(api, profile, kind, instance_id, desired, lambda service_id: _wait_drained(api, service_id), journal)


def _wait_drained(api, service_id: str) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if all(row.get("DesiredState") != "running" and row.get("Status", {}).get("State") not in ACTIVE
               for row in _tasks(api, service_id)):
            return
        time.sleep(2)
    raise state.OwnerStateError("mcp_instance_retirement_timeout")


if __name__ == "__main__" and sys.argv[1:] == ["--probe-local"]:
    raise SystemExit(0 if _probe("http://127.0.0.1:8080/readyz", sys.stdin.read(256)) else 1)
