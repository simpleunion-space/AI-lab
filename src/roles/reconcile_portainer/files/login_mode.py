"""Portainer's provider-specific login names, bound to Authentik UUIDs."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat

import uuid_mode

CLAIM = "portainer_login"
SCOPES = "openid profile email " + CLAIM
BOOTSTRAP_NAME = "admin"
SERVICE_ACCOUNT = "ai-stand-portainer-reconsiler"
INITIAL_NAMES = ("ai-admin", "akadmin", "test-admin")
REGISTRY_FILE = "login-bindings.json"
LOGIN = re.compile(r"[a-z][a-z0-9-]{0,62}")
UUID_LOGIN = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def aliases(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or not value:
        raise uuid_mode.UUIDModeError("portainer_login_registry_invalid")
    names = set()
    expected = {}
    for key, name in value.items():
        owner = uuid_mode.subject(key)
        if (owner != key or not isinstance(name, str) or not LOGIN.fullmatch(name)
                or name in names or name in (BOOTSTRAP_NAME, SERVICE_ACCOUNT)
                or UUID_LOGIN.fullmatch(name)):
            raise uuid_mode.UUIDModeError("portainer_login_registry_conflict")
        names.add(name)
        expected[owner] = name
    return expected


@contextmanager
def lock(state: Path):
    import fcntl

    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o077:
        raise uuid_mode.UUIDModeError("portainer_state_directory_invalid")
    fd = os.open(state / ".portainer-reconcile.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise uuid_mode.UUIDModeError("portainer_lock_invalid")
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def verify_settings(authentik, portainer, auth_url: str) -> int:
    provider, identifier, sub_mode = uuid_mode.provider_modes(authentik, portainer, auth_url)
    settings = portainer.request("GET", "/api/settings")
    oauth = settings.get("OAuthSettings") if isinstance(settings, dict) else None
    if ((identifier, sub_mode) != (CLAIM, "user_uuid") or not isinstance(oauth, dict)
            or oauth.get("UserIdentifier") != CLAIM
            or oauth.get("OAuthAutoCreateUsers") is not False or oauth.get("Scopes") != SCOPES):
        raise uuid_mode.UUIDModeError("portainer_login_settings_unverified")
    return provider


def read_bindings(state: Path) -> dict[str, str] | None:
    try:
        fd = os.open(state / REGISTRY_FILE, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 262144):
            raise uuid_mode.UUIDModeError("portainer_login_bindings_unprotected")
        value = json.load(stream)
    if not isinstance(value, dict) or set(value) != {"aliases", "version"} or value["version"] != 1:
        raise uuid_mode.UUIDModeError("portainer_login_bindings_invalid")
    return aliases(value["aliases"])


def verify_bindings(state: Path, registry: dict[str, str]) -> None:
    if read_bindings(state) != registry:
        raise uuid_mode.UUIDModeError("portainer_login_bindings_changed")


def plan(users: list[dict], members: list[dict], inventory: object,
         registry: dict[str, str], service_id: int, service_owner: str):
    """Resolve only registered aliases. Return missing admins and role changes."""
    if (not isinstance(inventory, list) or service_owner in registry):
        raise uuid_mode.UUIDModeError("portainer_login_inventory_invalid")
    subjects = {}
    for user in users:
        owner = uuid_mode.subject(user.get("uuid"))
        if owner in subjects or type(user.get("is_active")) is not bool:
            raise uuid_mode.UUIDModeError("portainer_login_inventory_ambiguous")
        subjects[owner] = user["is_active"]
    group = set()
    for member in members:
        owner = uuid_mode.subject(member.get("uuid"))
        if owner in group or owner not in subjects or subjects[owner] is not member.get("is_active"):
            raise uuid_mode.UUIDModeError("group_inventory_ambiguous")
        group.add(owner)
    registered = {name: owner for owner, name in registry.items()}
    seen_ids, seen_names = set(), set()
    changes = []
    for row in inventory:
        if (not isinstance(row, dict) or type(row.get("Id")) is not int or row["Id"] < 1
                or row.get("Role") not in (1, 2) or not isinstance(row.get("Username"), str)):
            raise uuid_mode.UUIDModeError("portainer_login_inventory_invalid")
        pid, name = row["Id"], row["Username"]
        if pid in seen_ids or name.casefold() in seen_names or not name:
            raise uuid_mode.UUIDModeError("portainer_login_inventory_ambiguous")
        seen_ids.add(pid)
        seen_names.add(name.casefold())
        if pid == 1 or pid == service_id:
            protected_name = BOOTSTRAP_NAME if pid == 1 else service_owner
            if name != protected_name or row["Role"] != 1:
                raise uuid_mode.UUIDModeError("portainer_protected_identity_changed")
            continue
        owner = registered.get(name)
        if owner is None:
            # A case variant of a managed alias never becomes a second account.
            if name.casefold() in registered or name.casefold() in registry or row["Role"] == 1:
                raise uuid_mode.UUIDModeError("portainer_login_owner_unverified")
            continue
        target = 1 if subjects.get(owner) is True and owner in group else 2
        if row["Role"] != target:
            changes.append((pid, target, owner))
    if not {1, service_id} <= seen_ids:
        raise uuid_mode.UUIDModeError("portainer_protected_identity_missing")
    missing = [(owner, name) for owner, name in sorted(registry.items())
               if owner in group and subjects[owner] and name not in seen_names]
    return missing, changes
