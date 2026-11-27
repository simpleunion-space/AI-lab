#!/usr/bin/env python3
"""Provision the managed ai-stand accounts; never print credentials.

The caller must first create a readable Authentik database backup. Existing
unmanaged names are conflicts. Incomplete creations are resumed only when the
protected local state and the account's random ownership marker both match.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid


ADMIN_GROUP = "ai-stand-authentik-admins"
TEST_ACCOUNTS = {"test-admin": ("ai-admins",), "test-user": ("ai-users",)}
OPERATOR_ACCOUNTS = {"ai-admin": ("ai-admins", "ai-users", ADMIN_GROUP), "ai-user": ("ai-users",)}
ADMIN_GROUP_MARKER = {"ai_stand_managed_group": "ai-stand/authentik-admins/v1"}


class ProvisionError(Exception):
    """An intentionally non-sensitive diagnostic."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProvisionError("authentik_redirect_refused")


class Api:
    def __init__(self, origin: str, token: str):
        parsed = urllib.parse.urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ProvisionError("invalid_authentik_origin")
        self.base = origin.rstrip("/") + "/api/v3"
        self.token = token
        # Do not forward the administrative bearer through inherited proxies.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, path: str, method: str = "GET", payload: dict | None = None):
        data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        request = urllib.request.Request(self.base + path, data=data, method=method,
            headers={"Authorization": "Bearer " + self.token, "Accept": "application/json",
                     "Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=30) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise ProvisionError("authentik_response_too_large")
                if not raw:
                    return None
                return json.loads(raw)
        except ProvisionError:
            raise
        except (OSError, ValueError, urllib.error.URLError) as error:
            raise ProvisionError("authentik_request_failed") from error

    def listed(self, endpoint: str, params: dict) -> list[dict]:
        result: list[dict] = []
        for page in range(1, 101):
            query = urllib.parse.urlencode({**params, "page": page, "page_size": 100})
            body = self.request(endpoint + "?" + query)
            if not isinstance(body, dict) or not isinstance(body.get("results"), list):
                raise ProvisionError("invalid_authentik_list")
            pagination = body.get("pagination")
            if not isinstance(pagination, dict) or type(pagination.get("count")) is not int:
                raise ProvisionError("invalid_authentik_pagination")
            rows = body["results"]
            result.extend(row for row in rows if isinstance(row, dict))
            if page * 100 >= pagination["count"] or not rows:
                return result
        raise ProvisionError("authentik_pagination_limit")


def _directory(path: Path) -> None:
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o077):
        raise ProvisionError("unsafe_secrets_directory")


def _read(path: Path, limit: int = 16384) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ProvisionError("unsafe_protected_file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ProvisionError("protected_file_too_large")
        return data
    finally:
        os.close(fd)


def _create(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    _sync_dir(path.parent)


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_state(path: Path, state: dict) -> None:
    # A unique, private file and same-directory rename provide atomic updates.
    temporary = path.with_name("." + path.name + "." + secrets.token_hex(12))
    _create(temporary, (json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n").encode())
    try:
        os.replace(temporary, path)
        _sync_dir(path.parent)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _group(api: Api, name: str) -> str:
    matches = [x for x in api.listed("/core/groups/", {"name": name}) if x.get("name") == name]
    privileged = name == ADMIN_GROUP
    if len(matches) != 1 or matches[0].get("is_superuser") is not privileged:
        raise ProvisionError("required_group_missing_ambiguous_or_wrong_privileges")
    if privileged and (matches[0].get("attributes") != ADMIN_GROUP_MARKER
                       or matches[0].get("parent") or matches[0].get("parents") or matches[0].get("roles")):
        raise ProvisionError("authentik_admin_group_conflict")
    try:
        return str(uuid.UUID(str(matches[0]["pk"])))
    except (KeyError, TypeError, ValueError) as error:
        raise ProvisionError("invalid_group_identity") from error


def _user(api: Api, name: str) -> dict | None:
    matches = [x for x in api.listed("/core/users/", {"username": name}) if x.get("username") == name]
    if len(matches) > 1:
        raise ProvisionError("ambiguous_username")
    return matches[0] if matches else None


def _email(name: str) -> str:
    return name + "@ai-stand.local"


def _marker(name: str) -> str:
    return "ai_stand_test_account" if name in TEST_ACCOUNTS else "ai_stand_operator_account"


def _verify(user: dict, name: str, groups: list[str], state: dict, *, active: bool) -> int:
    marker = user.get("attributes", {}).get(_marker(name)) if isinstance(user.get("attributes"), dict) else None
    allowed_email = {_email(name)}
    if name in TEST_ACCOUNTS:
        allowed_email.add(name + "@example.invalid")
    pk = user.get("pk")
    if (type(pk) is not int or pk < 1 or user.get("username") != name
            or user.get("type") != "internal" or user.get("is_active") is not active
            or user.get("is_superuser") is not (name == "ai-admin") or user.get("email") not in allowed_email
            or not isinstance(user.get("groups"), list) or sorted(user["groups"]) != sorted(groups)
            or user.get("roles") not in ([], None)
            or marker != {"version": 1, "id": state["id"]}
            or (state.get("pk") is not None and state["pk"] != pk)):
        raise ProvisionError(name + ":existing_account_conflict")
    return pk


def account_state(state_path: Path, name: str, groups: list[str]) -> dict | None:
    # Retain the v1 on-host receipt format for existing test accounts.
    group_field = {"group": groups[0]} if name in TEST_ACCOUNTS else {"groups": groups}
    try:
        state = json.loads(_read(state_path))
    except FileNotFoundError:
        return None
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProvisionError(name + ":invalid_provision_state") from error
    if (not isinstance(state, dict) or set(state) != {"version", "name", "id", "phase", "pk", *group_field}
            or state.get("version") != 1 or state.get("name") != name
            or any(state.get(key) != value for key, value in group_field.items())
            or not isinstance(state.get("id"), str) or not re.fullmatch(r"[0-9a-f]{48}", state["id"])
            or state.get("phase") not in {"pending", "password_set", "complete"}
            or (state["pk"] is None) != (state["phase"] == "pending")
            or (state.get("pk") is not None and (type(state["pk"]) is not int or state["pk"] < 1))):
        raise ProvisionError(name + ":invalid_provision_state")
    return state


def email_available(api: Api, name: str, own_pk: int | None) -> None:
    if any(isinstance(row.get("email"), str) and row["email"].casefold() == _email(name)
           and row.get("pk") != own_pk for row in api.listed("/core/users/", {})):
        raise ProvisionError(name + ":target_email_in_use")


def check_account(api: Api, directory: Path, name: str, groups: list[str]) -> tuple[dict | None, dict | None]:
    path = directory / (name + "-account.json")
    password = directory / (name + "-password")
    existing = _user(api, name)
    state = account_state(path, name, groups)
    if state is None:
        if existing is not None or password.exists() or password.is_symlink():
            raise ProvisionError(name + ":existing_account_conflict")
    elif existing is not None:
        _verify(existing, name, groups, state, active=state["phase"] == "complete" or (
            state["phase"] == "password_set" and existing.get("is_active") is True))
        if not re.fullmatch(rb"[A-Za-z0-9_-]{32,128}", _read(password).strip()):
            raise ProvisionError(name + ":invalid_password_file")
    elif state["phase"] != "pending" or state["pk"] is not None:
        raise ProvisionError(name + ":managed_account_missing")
    email_available(api, name, existing["pk"] if existing is not None else None)
    return existing, state


def ensure(api: Api, directory: Path, name: str, groups: list[str], *, migrate_email: bool = False) -> str:
    state_path, password_path = directory / (name + "-account.json"), directory / (name + "-password")
    existing, state = check_account(api, directory, name, groups)
    if existing is not None and existing["email"] != _email(name) and not migrate_email:
        raise ProvisionError(name + ":portainer_uuid_migration_required")
    if state is None:
        group_field = {"group": groups[0]} if name in TEST_ACCOUNTS else {"groups": groups}
        state = {"version": 1, "name": name, **group_field, "id": secrets.token_hex(24),
                 "phase": "pending", "pk": None}
        _write_state(state_path, state)
    if existing is None and not password_path.exists() and not password_path.is_symlink():
        _create(password_path, secrets.token_urlsafe(36).encode("ascii") + b"\n")
    password = _read(password_path).strip()
    if not re.fullmatch(rb"[A-Za-z0-9_-]{32,128}", password):
        raise ProvisionError(name + ":invalid_password_file")
    if existing is None:
        if state["phase"] != "pending" or state["pk"] is not None:
            raise ProvisionError(name + ":managed_account_missing")
        payload = {"username": name, "name": name, "email": _email(name),
                   "type": "internal", "is_active": False, "groups": groups,
                   "attributes": {_marker(name): {"version": 1, "id": state["id"]}}}
        # On an uncertain POST result the protected pending state survives; a
        # later run can adopt only the exact marker, never an unrelated user.
        api.request("/core/users/", "POST", payload)
        existing = _user(api, name)
        if existing is None:
            raise ProvisionError(name + ":create_not_observed")
    is_active = existing.get("is_active")
    if type(is_active) is not bool:
        raise ProvisionError(name + ":existing_account_conflict")
    if state["phase"] == "pending":
        pk = _verify(existing, name, groups, state, active=False)
        # A repeated call after a lost response uses the same protected value
        # and is allowed only while the owned account is inactive.
        api.request(f"/core/users/{pk}/set_password/", "POST", {"password": password.decode("ascii")})
        state.update(pk=pk, phase="password_set")
        _write_state(state_path, state)
        existing = _user(api, name)
    if state["phase"] == "password_set":
        if existing is None:
            raise ProvisionError(name + ":managed_account_missing")
        pk = _verify(existing, name, groups, state, active=bool(existing.get("is_active")))
        if existing["is_active"] is False:
            api.request(f"/core/users/{pk}/", "PATCH", {"is_active": True})
            existing = _user(api, name)
            if existing is None:
                raise ProvisionError(name + ":activation_not_observed")
        _verify(existing, name, groups, state, active=True)
        state["phase"] = "complete"
        _write_state(state_path, state)
        result = "created"
    else:
        result = "unchanged"
    if existing is None:
        raise ProvisionError(name + ":managed_account_missing")
    pk = _verify(existing, name, groups, state, active=True)
    if existing["email"] != _email(name):
        email_available(api, name, pk)
        api.request(f"/core/users/{pk}/", "PATCH", {"email": _email(name)})
        observed = _user(api, name)
        if not observed or observed.get("email") != _email(name) or _verify(
                observed, name, groups, state, active=True) != pk:
            raise ProvisionError(name + ":email_update_unverified")
        return "email-updated"
    return result


def assert_portainer_uuid(profile_path: Path | None) -> None:
    if profile_path is None:
        raise ProvisionError("profile_required_for_email_migration")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "portainer"))
    import uuid_scope

    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    settings = uuid_scope.parse_profile(profile)
    state = settings["storage"] / "ai-stand-data/portainer-reconcile-state"
    for name in ("uuid-scope-recovery.json", "uuid-migration.json", "oauth-migration-gate.json"):
        if (state / name).exists() or (state / name).is_symlink():
            raise ProvisionError("portainer_migration_recovery_required")
    try:
        uuid_scope.live_readonly_preflight(settings, require_uuid=True)
    except (uuid_scope.ScopeError, uuid_scope.uuid_mode.UUIDModeError,
            uuid_scope.reconcile.KeySyncError, uuid_scope.bootstrap.BootstrapError) as error:
        raise ProvisionError("portainer_uuid_migration_required") from error


def admin_group(api: Api, owner: dict | None, *, create: bool) -> str | None:
    groups = api.listed("/core/groups/", {})
    matches = [row for row in groups if row.get("name") == ADMIN_GROUP]
    if not matches:
        if owner is not None:
            raise ProvisionError("authentik_admin_group_missing")
        if not create:
            return None
        api.request("/core/groups/", "POST",
                    {"name": ADMIN_GROUP, "is_superuser": True, "attributes": ADMIN_GROUP_MARKER})
        return admin_group(api, owner, create=False)
    group = _group(api, ADMIN_GROUP)
    if any(row.get("parent") == group or group in (row.get("parents") or []) for row in groups):
        raise ProvisionError("authentik_admin_group_has_children")
    if any(group in (row.get("groups") or []) and (not owner or row.get("pk") != owner.get("pk"))
           for row in api.listed("/core/users/", {})):
        raise ProvisionError("authentik_admin_group_has_unmanaged_members")
    return group


def provision(api: Api, directory: Path, profile: Path | None, *, preflight: bool) -> None:
    groups = {name: _group(api, name) for name in ("ai-admins", "ai-users")}
    admin = _user(api, "ai-admin")
    dedicated = admin_group(api, admin, create=False)
    if dedicated is not None:
        groups[ADMIN_GROUP] = dedicated
    needs_migration = False
    for name, names in {**TEST_ACCOUNTS, **OPERATOR_ACCOUNTS}.items():
        if ADMIN_GROUP in names and dedicated is None:
            # A missing dedicated group cannot belong to an existing managed account.
            if any((directory / (name + suffix)).exists() or (directory / (name + suffix)).is_symlink()
                   for suffix in ("-account.json", "-password")):
                raise ProvisionError(name + ":existing_account_conflict")
            email_available(api, name, None)
            continue
        user, _ = check_account(api, directory, name, [groups[group] for group in names])
        needs_migration |= user is not None and user["email"] != _email(name)
    if preflight:
        print("account_preflight=ready portainer_uuid_required=" + str(needs_migration).lower())
        return
    if needs_migration:
        assert_portainer_uuid(profile)
    for name, names in TEST_ACCOUNTS.items():
        print(name + " " + ensure(api, directory, name, [groups[group] for group in names],
                                  migrate_email=needs_migration), flush=True)
    if dedicated is None:
        dedicated = admin_group(api, None, create=True)
        if dedicated is None:
            raise ProvisionError("authentik_admin_group_creation_unverified")
        groups[ADMIN_GROUP] = dedicated
    for name, names in OPERATOR_ACCOUNTS.items():
        print(name + " " + ensure(api, directory, name, [groups[group] for group in names]), flush=True)
    admin_group(api, _user(api, "ai-admin"), create=False)
    if profile is not None:
        apply_profile_account(profile, api)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage-root", type=Path, required=True)
    parser.add_argument("--authentik-origin", required=True)
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0 or not args.storage_root.is_absolute() or args.storage_root.resolve(strict=True) != args.storage_root:
            raise ProvisionError("root_and_canonical_storage_required")
        directory = args.storage_root / "_secrets"
        _directory(directory)
        token = _read(directory / "authentik-bootstrap-token").decode("ascii").strip()
        if not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
            raise ProvisionError("invalid_bootstrap_token")
        api = Api(args.authentik_origin, token)
        if args.preflight:
            provision(api, directory, args.profile, preflight=True)
            return 0
        fd = os.open(directory / ".test-account-provision.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
                raise ProvisionError("unsafe_provision_lock")
            fcntl.flock(fd, fcntl.LOCK_EX)
            provision(api, directory, args.profile, preflight=False)
        finally:
            os.close(fd)
        return 0
    except (ProvisionError, OSError, ValueError, UnicodeError) as error:
        message = str(error) if isinstance(error, ProvisionError) else type(error).__name__
        print("test-account-provision: " + message, file=sys.stderr)
        return 1


def apply_profile_account(path: Path, api: Api) -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from components.authentik.profile_attributes import managed_attributes

    desired = managed_attributes(json.loads(path.read_text(encoding="utf-8")))
    if not desired:
        return
    owner = _user(api, "ai-stand")
    if not owner or owner.get("type") != "service_account" or owner.get("is_superuser") is not False:
        raise ProvisionError("profile_account_identity_unverified")
    attributes = owner.get("attributes")
    if (not isinstance(attributes, dict) or attributes.get("ai_stand_profile_account") != "ai-stand/profile-owner/v1"
            or type(owner.get("pk")) is not int or owner.get("groups") or owner.get("roles")):
        raise ProvisionError("profile_account_identity_unverified")
    merged = dict(attributes)
    for key, block in desired.items():
        previous = attributes.get(key, {"version": block["version"]})
        if not isinstance(previous, dict) or previous.get("version") != block["version"]:
            raise ProvisionError("profile_account_attribute_conflict")
        merged[key] = {**previous, **block}
    if merged == attributes:
        return
    if _user(api, "ai-stand") != owner:
        raise ProvisionError("profile_account_changed_during_update")
    api.request(f"/core/users/{owner['pk']}/", "PATCH", {"attributes": merged})
    observed = _user(api, "ai-stand")
    if not observed or observed.get("attributes") != merged:
        raise ProvisionError("profile_account_update_unverified")


if __name__ == "__main__":
    raise SystemExit(main())
