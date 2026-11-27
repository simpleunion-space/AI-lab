#!/usr/bin/env python3
"""Synchronise Portainer roles only for independently verified OAuth bindings.

The registry is an installer-owned, root-only file; matching an email alone is
not enough to create a binding. Unknown Portainer users are left unchanged.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import threading
import time
import urllib.parse
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "reconciles" / "_shared"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "reconciles" / "gitea"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from components.authentik.attributes import AttributeConfigurationError, resolve_block
from key_sync import Api, KeySyncError, UUID, authentik_group_members
import login_mode
import uuid_mode
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reconciles._shared import runtime


def _valid_portainer_token(value: object) -> bool:
    # Portainer issues API keys with base64 padding; never accept whitespace
    # or control characters in an HTTP header value.
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9._~+/=-]{8,4096}", value))


def _all_users(api: Api) -> list[dict]:
    rows = []
    count = None
    for page in range(1, 51):
        result = api.request("GET", f"/api/v3/core/users/?page={page}&page_size=100")
        if not isinstance(result, dict) or not isinstance(result.get("results"), list):
            raise KeySyncError("Authentik user inventory unavailable")
        pagination = result.get("pagination")
        if not isinstance(pagination, dict) or type(pagination.get("count")) is not int:
            raise KeySyncError("Authentik user inventory incomplete")
        expected = pagination["count"]
        if expected < 0 or (count is not None and count != expected):
            raise KeySyncError("Authentik user inventory changed")
        count = expected
        batch = result["results"]
        if any(not isinstance(item, dict) for item in batch):
            raise KeySyncError("Authentik user inventory invalid")
        rows.extend(batch)
        if len(rows) == count:
            return rows
        if not batch or len(rows) > count:
            raise KeySyncError("Authentik user inventory incomplete")
    raise KeySyncError("Authentik user inventory exceeds limit")


def _email(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[^\s@]+@[^\s@]+", value) or len(value) > 254:
        raise KeySyncError("identity email invalid")
    return value.casefold()


def _subject(value: object) -> str:
    if not isinstance(value, str) or not UUID.fullmatch(value.lower()):
        raise KeySyncError("identity subject invalid")
    return value.lower()


def _inventory(users: list[dict]) -> tuple[dict[str, dict], dict[str, dict]]:
    by_subject, by_email = {}, {}
    for user in users:
        subject = _subject(user.get("uuid"))
        if subject in by_subject or type(user.get("is_active")) is not bool:
            raise KeySyncError("Authentik user identity ambiguous")
        by_subject[subject] = user
        email = user.get("email")
        if email:
            email = _email(email)
            if email in by_email:
                raise KeySyncError("Authentik email ambiguous")
            by_email[email] = user
    return by_subject, by_email


def load_bindings(path: Path) -> list[dict]:
    """Read only a root-owned, non-symlink and owner-only registry on Linux."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > 1_048_576:
                raise KeySyncError("identity registry permissions invalid")
            data = json.load(stream)
    except (OSError, ValueError, UnicodeError):
        raise KeySyncError("identity registry unavailable") from None
    if not isinstance(data, dict) or set(data) != {"version", "bindings"} or data["version"] != 1 or not isinstance(data["bindings"], list):
        raise KeySyncError("identity registry invalid")
    ids, subjects, emails = set(), set(), set()
    for binding in data["bindings"]:
        if not isinstance(binding, dict) or set(binding) != {"authentik_uuid", "portainer_id", "email"}:
            raise KeySyncError("identity binding invalid")
        subject, email, pid = _subject(binding["authentik_uuid"]), _email(binding["email"]), binding["portainer_id"]
        if type(pid) is not int or pid <= 1 or subject in subjects or pid in ids or email in emails:
            raise KeySyncError("identity binding ambiguous")
        subjects.add(subject)
        ids.add(pid)
        emails.add(email)
    return data["bindings"]


def _state_dir(path: Path) -> None:
    try:
        info = path.lstat()
    except OSError:
        raise KeySyncError("revocation journal directory unavailable") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise KeySyncError("revocation journal directory invalid")


def _pending_read(directory: Path) -> dict | None:
    _state_dir(directory)
    path = directory / "pending-session-revocation.json"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    except OSError:
        raise KeySyncError("revocation journal unavailable") from None
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > 4096:
                raise KeySyncError("revocation journal invalid")
            value = json.load(stream)
    except (OSError, ValueError, UnicodeError):
        raise KeySyncError("revocation journal invalid") from None
    if (not isinstance(value, dict) or set(value) != {"version", "portainer_id", "authentik_uuid"}
            or value["version"] != 1 or type(value["portainer_id"]) is not int or value["portainer_id"] <= 1):
        raise KeySyncError("revocation journal invalid")
    _subject(value["authentik_uuid"])
    return value


def _sync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _pending_write(directory: Path, pid: int, subject: str) -> None:
    _state_dir(directory)
    if _pending_read(directory) is not None:
        raise KeySyncError("revocation journal already exists")
    tmp = directory / (".pending-" + secrets.token_hex(12))
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"version": 1, "portainer_id": pid, "authentik_uuid": _subject(subject)}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, directory / "pending-session-revocation.json")
        _sync_dir(directory)
    except OSError:
        raise KeySyncError("revocation journal write failed") from None
    finally:
        tmp.unlink(missing_ok=True)


def _pending_clear(directory: Path) -> None:
    _state_dir(directory)
    (directory / "pending-session-revocation.json").unlink()
    _sync_dir(directory)


def _members(rows: list[dict], by_subject: dict[str, dict]) -> set[str]:
    members = set()
    for row in rows:
        subject = _subject(row.get("uuid"))
        user = by_subject.get(subject)
        if user is None or subject in members or user.get("is_active") != row.get("is_active"):
            raise KeySyncError("Authentik membership changed")
        members.add(subject)
    return members


def plan_roles(users: list[dict], group_members: list[dict], portainer_users: object,
               bindings: list[dict], service_id: int) -> tuple[list[tuple[int, int]], int]:
    """Prepare the complete change set before writing anything."""
    by_subject, _ = _inventory(users)
    members = _members(group_members, by_subject)
    if not isinstance(portainer_users, list):
        raise KeySyncError("Portainer inventory unavailable")
    portainer_by_id, names = {}, set()
    for row in portainer_users:
        if not isinstance(row, dict) or type(row.get("Id")) is not int or row["Id"] < 1 or row.get("Role") not in (1, 2):
            raise KeySyncError("Portainer inventory invalid")
        name = row.get("Username")
        if not isinstance(name, str) or not name or row["Id"] in portainer_by_id or name.casefold() in names:
            raise KeySyncError("Portainer inventory ambiguous")
        names.add(name.casefold())
        portainer_by_id[row["Id"]] = row
    if service_id not in portainer_by_id or portainer_by_id[service_id]["Role"] != 1:
        raise KeySyncError("Portainer service identity invalid")
    changes, matched = [], set()
    for binding in bindings:
        subject, pid, email = _subject(binding["authentik_uuid"]), binding["portainer_id"], _email(binding["email"])
        user, account = by_subject.get(subject), portainer_by_id.get(pid)
        # Missing or changed identities cannot be matched, even for revocation.
        if user is None or account is None or _email(user.get("email")) != email or _email(account.get("Username")) != email:
            raise KeySyncError("verified identity binding no longer matches")
        if pid in (1, service_id):
            raise KeySyncError("protected identity in registry")
        matched.add(pid)
        role = 1 if user["is_active"] and subject in members else 2
        if account["Role"] != role:
            changes.append((pid, role))
    unmanaged_admins = sum(1 for pid, row in portainer_by_id.items()
                           if row["Role"] == 1 and pid not in matched and pid not in (1, service_id))
    return changes, unmanaged_admins


def _profile(authentik: Api) -> dict:
    result = authentik.request("GET", "/api/v3/core/users/?username=ai-stand&page=1&page_size=2")
    if not isinstance(result, dict) or result.get("pagination", {}).get("count") != 1 or len(result.get("results", [])) != 1:
        raise KeySyncError("Authentik profile unavailable")
    account = result["results"][0]
    if account.get("username") != "ai-stand" or account.get("type") != "service_account" or account.get("is_active") is not True:
        raise KeySyncError("Authentik profile invalid")
    try:
        return resolve_block(account.get("attributes"), "portainer", "service")
    except (AttributeConfigurationError, TypeError):
        raise KeySyncError("Portainer settings invalid") from None


def _verify_swarm_endpoint(portainer: Api) -> dict:
    """Read-only validation of the expected Portainer Swarm endpoint."""
    try:
        profile = json.loads((ROOT / "deployment.json").read_bytes())
        inventory = [node["swarmName"] for node in profile["nodes"].values()]
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise KeySyncError("Portainer Swarm inventory is unavailable") from None
    if (not inventory or any(not isinstance(host, str) or not host for host in inventory)
            or len(set(inventory)) != len(inventory)):
        raise KeySyncError("Portainer Swarm inventory is invalid")
    name = "ai-stand-swarm"
    url = "tcp://tasks.portainer-agent:9001"
    rows = portainer.request("GET", "/api/endpoints")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise KeySyncError("Portainer endpoint inventory unavailable")
    matches = [row for row in rows if row.get("Name") == name]
    if len(matches) > 1:
        raise KeySyncError("Portainer Swarm endpoint is ambiguous")
    if not matches:
        raise KeySyncError("Portainer Swarm endpoint is missing")

    endpoint = matches[0]
    endpoint_id = endpoint.get("Id")
    tls = endpoint.get("TLSConfig")
    if (type(endpoint_id) is not int or endpoint_id < 1 or endpoint.get("Type") != 2
            or endpoint.get("URL") != url or not isinstance(tls, dict)
            or tls.get("TLS") is not True or tls.get("TLSSkipVerify") is not True
            or tls.get("TLSSkipClientVerify") not in (None, False)):
        raise KeySyncError("Portainer Swarm endpoint conflicts with expected configuration")
    if endpoint.get("Status") != 1:
        raise KeySyncError("Portainer Swarm endpoint is not ready")
    swarm = portainer.request("GET", f"/api/endpoints/{endpoint_id}/docker/swarm")
    if not isinstance(swarm, dict) or not isinstance(swarm.get("ID"), str) or not swarm["ID"]:
        raise KeySyncError("Portainer Swarm endpoint is not connected")
    nodes = portainer.request("GET", f"/api/endpoints/{endpoint_id}/docker/nodes")
    if (not isinstance(nodes, list) or len(nodes) != len(inventory)
            or any(not isinstance(node, dict) or not isinstance(node.get("Description"), dict)
                   or not isinstance(node["Description"].get("Hostname"), str) for node in nodes)
            or {node["Description"]["Hostname"] for node in nodes} != set(inventory)):
        raise KeySyncError("Portainer Swarm node inventory is incomplete")
    return {"swarm_endpoint": "ready", "swarm_nodes": len(nodes)}


def _create_swarm_endpoint(portainer: Api) -> dict:
    """Ensure the named Swarm endpoint exists without adopting or replacing others."""
    rows = portainer.request("GET", "/api/endpoints")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise KeySyncError("Portainer endpoint inventory unavailable")
    matches = [row for row in rows if row.get("Name") == "ai-stand-swarm"]
    if len(matches) > 1:
        raise KeySyncError("Portainer Swarm endpoint is ambiguous")
    if matches:
        return _verify_swarm_endpoint(portainer)
    # A fresh database must be empty. Preserve any operator-created endpoint
    # and stop for review instead of silently adding a duplicate cluster.
    if rows:
        raise KeySyncError("Portainer has unmanaged endpoints; registration stopped")
    token_reader = getattr(portainer, "token_reader", None)
    if not callable(token_reader):
        raise KeySyncError("Portainer endpoint credential unavailable")
    boundary = "----ai-stand-" + secrets.token_hex(24)
    fields = {
        "Name": "ai-stand-swarm",
        "EndpointCreationType": "2",
        "URL": "tcp://tasks.portainer-agent:9001",
        "TLS": "true",
        "TLSSkipVerify": "true",
        "TLSSkipClientVerify": "true",
    }
    body = b"".join(
        ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + key +
         "\"\r\n\r\n" + value + "\r\n").encode("ascii")
        for key, value in fields.items()
    ) + ("--" + boundary + "--\r\n").encode("ascii")
    request = urllib.request.Request(
        portainer.base + "/api/endpoints", data=body,
        headers={"Accept": "application/json", portainer.header: portainer.prefix + token_reader(),
                 "Content-Type": "multipart/form-data; boundary=" + boundary}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=portainer.timeout) as response:
            payload = response.read(1_048_577)
    except urllib.error.HTTPError as error:
        raise KeySyncError(f"Portainer endpoint registration failed with HTTP {error.code}") from None
    except (OSError, ValueError):
        raise KeySyncError("Portainer endpoint registration unavailable") from None
    if len(payload) > 1_048_576:
        raise KeySyncError("Portainer endpoint registration response is too large")
    try:
        created = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError):
        raise KeySyncError("Portainer endpoint registration response is invalid") from None
    if not isinstance(created, dict) or type(created.get("Id")) is not int or created["Id"] < 1:
        raise KeySyncError("Portainer endpoint registration was not confirmed")
    verified = _verify_swarm_endpoint(portainer)
    endpoint_rows = portainer.request("GET", "/api/endpoints")
    if (not isinstance(endpoint_rows, list) or len([row for row in endpoint_rows
            if isinstance(row, dict) and row.get("Name") == "ai-stand-swarm"
            and row.get("Id") == created["Id"]]) != 1):
        raise KeySyncError("Portainer endpoint readback did not match")
    return verified


def _put_role(portainer: Api, pid: int, role: int) -> None:
    result = portainer.request("PUT", f"/api/users/{pid}", {"Role": role})
    if not isinstance(result, dict) or result.get("Id") != pid or result.get("Role") != role:
        raise KeySyncError("Portainer role update unverified")


def _finish_revocation(authentik: Api, portainer: Api, group: str, bindings_path: Path,
                       state: Path, service_id: int, pending: dict) -> None:
    """Replay a durable revocation after interruption; never trust stale membership."""
    pid, subject = pending["portainer_id"], _subject(pending["authentik_uuid"])

    def current() -> tuple[int, bool]:
        users = _all_users(authentik)
        members = authentik_group_members(authentik, group)
        bindings = load_bindings(bindings_path)
        if len([b for b in bindings if b["portainer_id"] == pid and _subject(b["authentik_uuid"]) == subject]) != 1:
            raise KeySyncError("revocation identity changed")
        inventory = portainer.request("GET", "/api/users")
        changes, _ = plan_roles(users, members, inventory, bindings, service_id)
        targets = [row for row in inventory if row["Id"] == pid]
        if len(targets) != 1:
            raise KeySyncError("revocation target unavailable")
        # An admin restored to the group should no longer be demoted.
        by_subject, _ = _inventory(users)
        wants_admin = by_subject[subject]["is_active"] and subject in _members(members, by_subject)
        if wants_admin and (pid, 2) in changes:
            raise KeySyncError("revocation membership mismatch")
        return targets[0]["Role"], bool(wants_admin)

    role, wants_admin = current()
    if wants_admin:
        _pending_clear(state)
        return
    if role == 1:
        _put_role(portainer, pid, 2)
    # Portainer 2.45.2 compares JWT second-resolution timestamps with strict
    # '>'; a second write after a second boundary invalidates tokens minted
    # in the same second as the first write. A crash retains the pending file.
    time.sleep(1.1)
    role, wants_admin = current()
    if wants_admin:
        _pending_clear(state)
        return
    if role != 2:
        raise KeySyncError("revocation target changed")
    _put_role(portainer, pid, 2)
    _pending_clear(state)


def _uuid_snapshot(authentik: Api, portainer: Api, group: str, boundary_path: Path, service_id: int):
    provider = uuid_mode.verify_provider(authentik, portainer, authentik.base)
    boundary = uuid_mode.load_boundary(boundary_path, provider)
    users = _all_users(authentik)
    members = authentik_group_members(authentik, group)
    inventory = portainer.request("GET", "/api/users")
    changes, unmanaged = uuid_mode.plan(users, members, inventory, boundary, service_id)
    return boundary, users, members, inventory, changes, unmanaged


def _finish_uuid_revocation(authentik: Api, portainer: Api, group: str, boundary_path: Path,
                            state: Path, service_id: int, pending: dict) -> None:
    pid, owner = pending["portainer_id"], uuid_mode.subject(pending["authentik_uuid"])
    def current():
        boundary, users, members, inventory, changes, _ = _uuid_snapshot(
            authentik, portainer, group, boundary_path, service_id)
        rows = [row for row in inventory if row.get("Id") == pid and row.get("Username", "").lower() == owner]
        user = [row for row in users if uuid_mode.subject(row.get("uuid")) == owner]
        if len(rows) != 1 or len(user) != 1 or pid in (1, service_id):
            raise KeySyncError("UUID revocation identity changed")
        # The prior assignment must still be admitted by the migration boundary.
        if pid <= boundary["max_existing_id"] and not any(
                row["portainer_id"] == pid and uuid_mode.subject(row["authentik_uuid"]) == owner
                for row in boundary["verified"]):
            raise KeySyncError("UUID revocation identity unverified")
        wants = user[0]["is_active"] and any(uuid_mode.subject(row.get("uuid")) == owner for row in members)
        return rows[0]["Role"], wants
    _finish_portainer_revocation(portainer, state, pid, current)


def _finish_portainer_revocation(portainer: Api, state: Path, pid: int, current) -> None:
    role, wants = current()
    if wants:
        _pending_clear(state)
        return
    if role == 1:
        _put_role(portainer, pid, 2)
    time.sleep(1.1)
    role, wants = current()
    if wants:
        _pending_clear(state)
        return
    if role != 2:
        raise KeySyncError("UUID revocation target changed")
    _put_role(portainer, pid, 2)
    _pending_clear(state)


def _run_login(authentik: Api, portainer: Api, group: str, state: Path, me: dict) -> dict:
    service_id = me["Id"]
    service_owner = uuid_mode.subject(me.get("Username"))

    def snapshot():
        login_mode.verify_settings(authentik, portainer, authentik.base)
        settings = _profile(authentik)
        if settings.get("admins_group", "ai-admins") != group:
            raise KeySyncError("Portainer admin group changed")
        registry = login_mode.aliases(settings.get("login_aliases"))
        login_mode.verify_bindings(state, registry)
        users = _all_users(authentik)
        service = [row for row in users if row.get("username") == login_mode.SERVICE_ACCOUNT]
        if (len(service) != 1 or service[0].get("uuid") != service_owner
                or service[0].get("type") != "service_account" or service[0].get("is_active") is not True):
            raise KeySyncError("Portainer UUID service identity mismatch")
        members = authentik_group_members(authentik, group)
        rows = portainer.request("GET", "/api/users")
        missing, changes = login_mode.plan(users, members, rows, registry, service_id, service_owner)
        active_admins = {row["uuid"] for row in members if row["is_active"] is True}
        return registry, rows, missing, changes, active_admins

    def revoke(pending):
        pid, owner = pending["portainer_id"], uuid_mode.subject(pending["authentik_uuid"])

        def current():
            registry, rows, _, _, admins = snapshot()
            matches = [row for row in rows if row["Id"] == pid and row["Username"] == registry.get(owner)]
            if pid in (1, service_id) or len(matches) != 1:
                raise KeySyncError("Portainer login revocation identity changed")
            return matches[0]["Role"], owner in admins

        _finish_portainer_revocation(portainer, state, pid, current)

    pending = _pending_read(state)
    if pending:
        revoke(pending)
    registry, _, missing, changes, _ = snapshot()
    for pid, role, owner in changes:
        fresh_registry, _, _, fresh_changes, _ = snapshot()
        if fresh_registry != registry or (pid, role, owner) not in fresh_changes:
            raise KeySyncError("Portainer login or membership changed")
        if role == 2:
            _pending_write(state, pid, owner)
            revoke({"portainer_id": pid, "authentik_uuid": owner})
        else:
            _put_role(portainer, pid, role)
    for owner, name in missing:
        fresh_registry, _, fresh_missing, _, _ = snapshot()
        if fresh_registry != registry or (owner, name) not in fresh_missing:
            raise KeySyncError("Portainer login or membership changed")
        created = portainer.request("POST", "/api/users", {"Username": name, "Password": "", "Role": 1})
        if (not isinstance(created, dict) or type(created.get("Id")) is not int
                or created["Id"] <= 1 or created["Id"] == service_id
                or created.get("Username") != name or created.get("Role") != 1):
            raise KeySyncError("Portainer login creation unverified")
        fresh_registry, fresh_rows, _, _, _ = snapshot()
        if fresh_registry != registry or not any(
                row["Id"] == created["Id"] and row["Username"] == name and row["Role"] == 1
                for row in fresh_rows):
            raise KeySyncError("Portainer login creation unverified")
    return {"created": len(missing), "updated": len(changes), "unmanaged_admins": 0}


def _run_uuid(authentik: Api, portainer: Api, settings: dict, env: dict, me: dict, interval: int) -> dict:
    users = _all_users(authentik)
    service = [u for u in users if u.get("username") == env.get("PORTAINER_RECONCILER_USERNAME", "ai-stand-portainer-reconsiler")]
    if (len(service) != 1 or service[0].get("is_active") is not True or service[0].get("type") != "service_account"
            or uuid_mode.subject(service[0].get("uuid")) != uuid_mode.subject(me.get("Username"))):
        raise KeySyncError("Portainer UUID service identity mismatch")
    group = settings.get("admins_group", "ai-admins")
    state = Path(env.get("PORTAINER_RECONCILE_STATE", "/mnt/storage/ai-stand-data/portainer-reconcile-state"))
    boundary_path = state / "uuid-migration-boundary.json"
    pending = _pending_read(state)
    if pending:
        _finish_uuid_revocation(authentik, portainer, group, boundary_path, state, me["Id"], pending)
    boundary, _, _, _, changes, unmanaged = _uuid_snapshot(authentik, portainer, group, boundary_path, me["Id"])
    for pid, role, owner in changes:
        fresh_boundary, _, _, _, fresh, _ = _uuid_snapshot(authentik, portainer, group, boundary_path, me["Id"])
        if fresh_boundary != boundary or (pid, role, owner) not in fresh:
            raise KeySyncError("UUID identity or membership changed")
        if role == 2:
            _pending_write(state, pid, owner)
            _finish_uuid_revocation(authentik, portainer, group, boundary_path, state, me["Id"],
                                    {"portainer_id": pid, "authentik_uuid": owner})
        else:
            _put_role(portainer, pid, role)
    return {"updated": len(changes), "unmanaged_admins": unmanaged, "interval": interval}


def prepare_uuid_boundary(environ: dict[str, str] | None = None, *, gate_check=None) -> str:
    """Capture the pre-switch inventory; never change Portainer or Authentik."""
    if not callable(gate_check):
        raise KeySyncError("verified OAuth gate required")
    gate_check()
    env = os.environ if environ is None else environ
    authentik = Api("Authentik", env.get("AUTHENTIK_URL", ""),
                    Path(env.get("AUTHENTIK_API_TOKEN_FILE", "/run/secrets/portainer-reconcile-authentik-token")),
                    header="Authorization", prefix="Bearer ")
    profile = _profile(authentik)
    token = profile.get("reconcile_api_token")
    if not _valid_portainer_token(token):
        raise KeySyncError("Portainer credential unavailable")
    portainer = Api("Portainer", env.get("PORTAINER_URL", ""), Path("/nonexistent"),
                    header="X-API-Key", token_reader=lambda: token)
    if not authentik.base.startswith("https://") or not portainer.base.startswith("https://"):
        raise KeySyncError("HTTPS is required")
    provider_settings = uuid_mode.provider_modes(authentik, portainer, authentik.base)
    provider, _, sub_mode = provider_settings
    if sub_mode != "user_email":
        raise KeySyncError("pre-switch Authentik OAuth configuration invalid")
    me = portainer.request("GET", "/api/users/me")
    if not isinstance(me, dict) or type(me.get("Id")) is not int or me["Id"] <= 1 or me.get("Role") != 1:
        raise KeySyncError("Portainer service identity invalid")
    bindings_path = Path(env.get("PORTAINER_IDENTITY_BINDINGS", "/mnt/storage/ai-stand-data/portainer/identities.json"))
    state = Path(env.get("PORTAINER_RECONCILE_STATE", "/mnt/storage/ai-stand-data/portainer-reconcile-state"))
    _state_dir(state)
    if _pending_read(state) is not None:
        raise KeySyncError("pending revocation prevents migration boundary")
    def snapshot():
        users = _all_users(authentik)
        service = [u for u in users if u.get("username") == env.get("PORTAINER_RECONCILER_USERNAME", "ai-stand-portainer-reconsiler")]
        if (len(service) != 1 or service[0].get("is_active") is not True or service[0].get("type") != "service_account"
                or _email(service[0].get("email")) != _email(me.get("Username"))):
            raise KeySyncError("Portainer service identity mismatch")
        bindings = load_bindings(bindings_path) if bindings_path.exists() or bindings_path.is_symlink() else []
        return uuid_mode.build_boundary(portainer.request("GET", "/api/users"), bindings, users, provider, me["Id"])
    first = snapshot()
    gate_check()
    if snapshot() != first or uuid_mode.provider_modes(authentik, portainer, authentik.base) != provider_settings:
        raise KeySyncError("Portainer snapshot changed during boundary preparation")
    gate_check()
    result = uuid_mode.save_boundary(state / "uuid-migration-boundary.json", first)
    gate_check()
    return result


def run_once(environ: dict[str, str] | None = None) -> dict:
    env = os.environ if environ is None else environ
    state = Path(env.get("PORTAINER_RECONCILE_STATE", "/mnt/storage/ai-stand-data/portainer-reconcile-state"))
    with login_mode.lock(state):
        for name in ("oauth-migration-gate.json", "login-migration.json"):
            journal = state / name
            if journal.exists() or journal.is_symlink():
                raise KeySyncError("Portainer OAuth migration pending")
        return _run_once(env, state)


def _run_once(env: dict[str, str], state: Path) -> dict:
    authentik = Api("Authentik", env.get("AUTHENTIK_URL", "http://authentik-server:9000"),
                    Path(env.get("AUTHENTIK_API_TOKEN_FILE", "/run/secrets/portainer-reconcile-authentik-token")),
                    header="Authorization", prefix="Bearer ")
    settings = _profile(authentik)
    interval = 300
    token = settings.get("reconcile_api_token")
    if not _valid_portainer_token(token):
        raise KeySyncError("Portainer credential unavailable")
    url = env.get("PORTAINER_URL", "")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("", "/"):
        raise KeySyncError("Portainer URL invalid")
    portainer = Api("Portainer", url, Path("/nonexistent"), header="X-API-Key", token_reader=lambda: token)
    me = portainer.request("GET", "/api/users/me")
    if not isinstance(me, dict) or type(me.get("Id")) is not int or me["Id"] <= 1 or me.get("Role") != 1:
        raise KeySyncError("Portainer service identity invalid")
    endpoint_state = _create_swarm_endpoint(portainer)
    live_settings = portainer.request("GET", "/api/settings")
    if (not isinstance(live_settings, dict) or live_settings.get("AuthenticationMethod") != 3
            or not isinstance(live_settings.get("OAuthSettings"), dict)):
        raise KeySyncError("Portainer OAuth settings unavailable")
    identifier = live_settings["OAuthSettings"].get("UserIdentifier")
    if identifier == login_mode.CLAIM:
        return {**_run_login(authentik, portainer, settings.get("admins_group", "ai-admins"), state, me),
                **endpoint_state, "interval": interval}
    users = None
    if identifier == "sub":
        # `sub` is supplied by the configured Authentik provider. Older live
        # installations may still use the verified email subject while newer
        # ones use the immutable UUID. Select the existing account mapping from
        # the service identity itself; do not rewrite Portainer users or guess
        # from an arbitrary user's email.
        users = _all_users(authentik)
        service = [u for u in users if u.get("username") == env.get(
            "PORTAINER_RECONCILER_USERNAME", "ai-stand-portainer-reconsiler")]
        if (len(service) != 1 or service[0].get("is_active") is not True
                or service[0].get("type") != "service_account"):
            raise KeySyncError("Portainer service identity invalid")
        try:
            uuid_subject = uuid_mode.subject(me.get("Username"))
        except uuid_mode.UUIDModeError:
            uuid_subject = None
        if uuid_subject is not None:
            if uuid_subject != uuid_mode.subject(service[0].get("uuid")):
                raise KeySyncError("Portainer UUID service identity mismatch")
            result = _run_uuid(authentik, portainer, settings, env, me, interval)
            result.update(endpoint_state)
            return result
        if _email(service[0].get("email")) != _email(me.get("Username")):
            raise KeySyncError("Portainer service identity mismatch")
    elif identifier != "email":
        raise KeySyncError("Portainer OAuth identity mode unsupported")
    if users is None:
        users = _all_users(authentik)
    service = [u for u in users if u.get("username") == env.get("PORTAINER_RECONCILER_USERNAME", "ai-stand-portainer-reconsiler")]
    if (len(service) != 1 or service[0].get("is_active") is not True
            or service[0].get("type") != "service_account"
            or _email(service[0].get("email")) != _email(me.get("Username"))):
        raise KeySyncError("Portainer service identity mismatch")
    group = settings.get("admins_group", "ai-admins")
    bindings_path = Path(env.get("PORTAINER_IDENTITY_BINDINGS", "/mnt/storage/ai-stand-data/portainer/identities.json"))
    state = Path(env.get("PORTAINER_RECONCILE_STATE", "/mnt/storage/ai-stand-data/portainer-reconcile-state"))
    pending = _pending_read(state)
    if pending is not None:
        _finish_revocation(authentik, portainer, group, bindings_path, state, me["Id"], pending)
        users = _all_users(authentik)
    members = authentik_group_members(authentik, group)
    bindings = load_bindings(bindings_path)
    inventory = portainer.request("GET", "/api/users")
    changes, unmanaged = plan_roles(users, members, inventory, bindings, me["Id"])
    for pid, role in changes:
        # Abort on any membership, registry or target change during the cycle.
        fresh_users = _all_users(authentik)
        fresh_members = authentik_group_members(authentik, group)
        fresh_bindings = load_bindings(bindings_path)
        fresh_inventory = portainer.request("GET", "/api/users")
        fresh_changes, _ = plan_roles(fresh_users, fresh_members, fresh_inventory, fresh_bindings, me["Id"])
        if fresh_bindings != bindings or (pid, role) not in fresh_changes:
            raise KeySyncError("identity or membership changed during reconcile")
        if role == 2:
            match = [b for b in bindings if b["portainer_id"] == pid]
            if len(match) != 1:
                raise KeySyncError("revocation identity unavailable")
            _pending_write(state, pid, match[0]["authentik_uuid"])
            _finish_revocation(authentik, portainer, group, bindings_path, state, me["Id"],
                               {"portainer_id": pid, "authentik_uuid": match[0]["authentik_uuid"]})
        else:
            _put_role(portainer, pid, role)
    return {"updated": len(changes), "unmanaged_admins": unmanaged,
            **endpoint_state, "interval": interval}


def main() -> int:
    if sys.argv[1:]:
        print("portainer_reconcile=invalid_arguments")
        return 1
    interval = 300
    threading.Thread(target=runtime.heartbeat_forever, name="heartbeat", daemon=True).start()
    print(json.dumps({"service": "portainer-reconcile", "event": "first-attempt-wait",
                      "seconds": 180}), flush=True)
    time.sleep(180)
    while True:
        started = time.monotonic()
        try:
            result = run_once()
            result.pop("interval", None)
            print(json.dumps({"service": "portainer-reconcile", "status": "ok", **result}), flush=True)
        except BlockingIOError:
            print(json.dumps({"service": "portainer-reconcile", "status": "skipped",
                              "reason": "oauth_migration_lock_busy"}), flush=True)
        except (KeySyncError, ValueError, TypeError, OSError) as error:
            # KeySyncError messages are fixed, secret-free validation/API
            # categories. Surface those categories so checks can distinguish
            # an unavailable API from an unsafe identity binding without
            # emitting exception text, response bodies, or credentials.
            reason = "identity-or-api-check-failed"
            if isinstance(error, KeySyncError):
                message = str(error)
                if len(message) <= 120 and re.fullmatch(r"[A-Za-z0-9 _-]+", message):
                    reason = re.sub(r"\s+", "_", message).lower()
            print(json.dumps({"service": "portainer-reconcile", "status": "error", "reason": reason}), flush=True)
        time.sleep(max(0, interval - (time.monotonic() - started)))


if __name__ == "__main__":
    raise SystemExit(main())
