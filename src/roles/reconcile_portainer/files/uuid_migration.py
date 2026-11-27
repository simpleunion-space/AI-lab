#!/usr/bin/env python3
"""Migrate verified Portainer identities with a recoverable OAuth gate.

Run only during an approved maintenance window. Concurrent changes by a
Portainer administrator are detected where possible, but its API has no CAS.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "reconciles/portainer"))
import oauth_gate
import reconcile
import login_mode
import uuid_mode

BOOTSTRAP = ROOT / "components/portainer/bootstrap_reconcile.py"
PROVIDER = ROOT / "components/authentik/portainer_provider_mode.py"
spec = importlib.util.spec_from_file_location("portainer_migration_bootstrap", BOOTSTRAP)
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)


class MigrationError(Exception):
    pass


def protected_json(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 1_048_576):
            raise MigrationError("migration_journal_invalid")
        value = json.load(stream)
    if (not isinstance(value, dict) or set(value) not in ({"version", "provider_id", "entries"},
            {"version", "provider_id", "entries", "phase", "gate"})
            or value["version"] != 1 or type(value["provider_id"]) is not int or not isinstance(value["entries"], list)
            or ("phase" in value and (value["phase"] not in ("prepared", "commit-ready", "rollback-ready")
                                     or not isinstance(value["gate"], dict)
                                     or value["gate"].get("provider") != value["provider_id"]))):
        raise MigrationError("migration_journal_invalid")
    return value


def save_journal(path: Path, value: dict) -> None:
    tmp = path.parent / (".uuid-migration-" + os.urandom(12).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush(); os.fsync(stream.fileno())
        try:
            os.link(tmp, path, follow_symlinks=False)
        except FileExistsError:
            raise MigrationError("migration_journal_exists") from None
        oauth_gate.prepare.fsync_directory(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def transition_journal(path: Path, expected: dict, phase: str, gate: dict) -> dict:
    """Persist the final decision and the original gate before reopening it."""
    if (protected_json(path) != expected or expected.get("phase", "prepared") != "prepared"
            or phase not in ("commit-ready", "rollback-ready") or not isinstance(gate, dict)
            or gate.get("provider") != expected.get("provider_id")
            or ("gate" in expected and expected["gate"] != gate)):
        raise MigrationError("migration_journal_changed")
    value = {**expected, "phase": phase, "gate": gate}
    tmp = path.parent / (".uuid-commit-" + os.urandom(12).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush(); os.fsync(stream.fileno())
        if protected_json(path) != expected:
            raise MigrationError("migration_journal_changed")
        os.replace(tmp, path)
        oauth_gate.prepare.fsync_directory(path.parent)
    finally:
        tmp.unlink(missing_ok=True)
    return value


def provider_mode(container: str, provider_id: int, expected: str, desired: str, client_secret: str) -> None:
    source = ("AI_STAND_EXPECTED_CLIENT_SECRET = " + repr(client_secret) + "\n").encode() + PROVIDER.read_bytes()
    result = subprocess.run(["docker", "exec", "-i", "-e", "AI_STAND_PORTAINER_PROVIDER_ID=" + str(provider_id),
        "-e", "AI_STAND_PORTAINER_PROVIDER_EXPECTED=" + expected,
        "-e", "AI_STAND_PORTAINER_PROVIDER_DESIRED=" + desired, container, "ak", "shell"],
        input=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, check=False)
    rows = [row[len(b"AI_STAND_PROVIDER "):] for row in result.stdout.splitlines() if row.startswith(b"AI_STAND_PROVIDER ")]
    if result.returncode or len(rows) != 1:
        raise MigrationError("provider_update_failed")
    try:
        value = json.loads(rows[0])
    except ValueError:
        raise MigrationError("provider_update_unverified") from None
    if value != {"provider": provider_id, "sub_mode": desired}:
        raise MigrationError("provider_update_unverified")


def inventory(portainer) -> list[dict]:
    rows = portainer.request("GET", "/api/users")
    if not isinstance(rows, list):
        raise MigrationError("portainer_inventory_unavailable")
    result, ids, names = [], set(), set()
    for row in rows:
        if (not isinstance(row, dict) or type(row.get("Id")) is not int or row["Id"] < 1
                or row.get("Role") not in (1, 2) or not isinstance(row.get("Username"), str) or not row["Username"]
                or row["Id"] in ids or row["Username"].casefold() in names):
            raise MigrationError("portainer_inventory_invalid")
        ids.add(row["Id"]); names.add(row["Username"].casefold())
        result.append({"id": row["Id"], "username": row["Username"], "role": row["Role"]})
    return sorted(result, key=lambda row: row["id"])


def rename(portainer, expected: list[dict], index: int, desired: str, verify_gate) -> None:
    verify_gate()
    if inventory(portainer) != expected:
        raise MigrationError("portainer_inventory_changed")
    row = expected[index]
    response = portainer.request("PUT", f"/api/users/{row['id']}", {"Username": desired})
    updated = [dict(item) for item in expected]
    updated[index]["username"] = desired
    if (not isinstance(response, dict) or response.get("Id") != row["id"] or response.get("Username") != desired
            or response.get("Role") != row["role"] or inventory(portainer) != updated):
        raise MigrationError("portainer_rename_unverified")
    verify_gate()
    expected[:] = updated


def portainer_settings(portainer) -> tuple[dict, str]:
    result = portainer.request("GET", "/api/settings")
    if not isinstance(result, dict) or result.get("AuthenticationMethod") != 3:
        raise MigrationError("portainer_settings_invalid")
    oauth = result.get("OAuthSettings")
    if not isinstance(oauth, dict) or oauth.get("ClientID") != "portainer" or oauth.get("UserIdentifier") not in ("email", "sub"):
        raise MigrationError("portainer_settings_invalid")
    return dict(oauth), oauth["UserIdentifier"]


def switch_portainer(portainer, desired: str, client_secret: str, verify_gate) -> None:
    verify_gate()
    oauth, current = portainer_settings(portainer)
    if current == desired:
        return
    if current not in ("email", "sub") or desired not in ("email", "sub"):
        raise MigrationError("portainer_mode_invalid")
    old = {key: value for key, value in oauth.items() if key not in ("ClientSecret", "UserIdentifier")}
    oauth["ClientSecret"] = client_secret
    oauth["UserIdentifier"] = desired
    portainer.request("PUT", "/api/settings", {"AuthenticationMethod": 3, "OAuthSettings": oauth})
    after, mode = portainer_settings(portainer)
    if mode != desired or {key: value for key, value in after.items() if key not in ("ClientSecret", "UserIdentifier")} != old:
        raise MigrationError("portainer_mode_unverified")
    verify_gate()


def restore(journal: dict, *, portainer, container: str, client_secret: str, verify_gate) -> None:
    """Resolve ambiguous PUT outcomes from current values; refuse foreign changes."""
    verify_gate()
    switch_portainer(portainer, original_identifier(journal), client_secret, verify_gate)
    provider_mode(container, journal["provider_id"], "user_uuid", "user_email", client_secret)
    current = inventory(portainer)
    expected_ids = {entry["id"] for entry in journal["entries"]}
    if {entry["id"] for entry in current} != expected_ids:
        raise MigrationError("portainer_inventory_changed")
    target = {entry["id"]: entry for entry in journal["entries"]}
    for index in reversed(range(len(current))):
        row = current[index]; original = target[row["id"]]
        if row["role"] != original["role"] or row["username"] not in (original["old"], original["new"]):
            raise MigrationError("portainer_inventory_changed")
        if row["username"] != original["old"]:
            rename(portainer, current, index, original["old"], verify_gate)


def original_identifier(journal: dict) -> str:
    identifier = journal.get("original_identifier", "email")
    if identifier not in ("email", "sub"):
        raise MigrationError("migration_journal_invalid")
    return identifier


def _verify_final_inventory(journal: dict, portainer, name_field: str) -> None:
    entries = journal["entries"]
    if not entries or any(not isinstance(row, dict) or set(row) != {"id", "old", "new", "role"}
                          or type(row["id"]) is not int or row["id"] < 1
                          or not isinstance(row["old"], str) or not isinstance(row["new"], str)
                          or row["role"] not in (1, 2) for row in entries):
        raise MigrationError("migration_journal_invalid")
    expected = {row["id"]: (row[name_field], row["role"]) for row in entries}
    if len(expected) != len(entries):
        raise MigrationError("migration_journal_invalid")
    actual = {row["id"]: (row["username"], row["role"]) for row in inventory(portainer)}
    # After an already-opened gate, new users can legitimately have logged in.
    if any(actual.get(pid) != item for pid, item in expected.items()) or any(
            pid <= max(expected) and pid not in expected for pid in actual):
        raise MigrationError("final_inventory_changed")


def _finish_gate(journal: dict, *, journal_path: Path, gate_path: Path, container: str,
                 installation: str, node: str) -> None:
    snapshot = journal["gate"]
    if gate_path.exists() or gate_path.is_symlink():
        if oauth_gate.read_journal(gate_path) != snapshot:
            raise MigrationError("final_gate_changed")
        oauth_gate.run("restore", installation, node)
    elif oauth_gate.engine(container, "snapshot") != snapshot:
        # The gate journal can be missing only when restoration already
        # succeeded. Never infer that the gate is safe from its absence alone.
        raise MigrationError("final_gate_unverified")
    journal_path.unlink()
    oauth_gate.prepare.fsync_directory(journal_path.parent)


def finish_committed(journal: dict, *, journal_path: Path, gate_path: Path, authentik, portainer,
                     container: str, installation: str, node: str) -> str:
    """Finish an already decided migration without reverting an open OAuth gate."""
    if journal.get("phase") != "commit-ready":
        raise MigrationError("migration_commit_not_ready")
    provider = uuid_mode.verify_provider(authentik, portainer, authentik.base)
    if provider != journal["provider_id"]:
        raise MigrationError("committed_provider_changed")
    _verify_final_inventory(journal, portainer, "new")
    _finish_gate(journal, journal_path=journal_path, gate_path=gate_path, container=container,
                 installation=installation, node=node)
    return "committed"


def finish_rolled_back(journal: dict, *, journal_path: Path, gate_path: Path, portainer,
                       container: str, client_secret: str, installation: str, node: str) -> str:
    if journal.get("phase") != "rollback-ready":
        raise MigrationError("migration_rollback_not_ready")
    if portainer_settings(portainer)[1] != original_identifier(journal):
        raise MigrationError("rollback_provider_changed")
    provider_mode(container, journal["provider_id"], "user_email", "user_email", client_secret)
    _verify_final_inventory(journal, portainer, "old")
    _finish_gate(journal, journal_path=journal_path, gate_path=gate_path, container=container,
                 installation=installation, node=node)
    return "restored"


def run(operation: str, installation: str, node: str) -> str:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise MigrationError("root_required")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", installation):
        raise MigrationError("installation_invalid")
    profile = json.loads((ROOT / "deployment.json").read_text(encoding="utf-8"))
    if profile.get("installation") != installation:
        raise MigrationError("profile_invalid")
    settings = oauth_gate.prepare.parse_profile(profile)
    if settings["node"] != node:
        raise MigrationError("wrong_installation_node")
    storage = settings["storage"]
    state = storage / "ai-stand-data/portainer-reconcile-state"
    oauth_gate.prepare.secure_directory(state)
    journal_path = state / "uuid-migration.json"
    gate_path = state / "oauth-migration-gate.json"
    container = oauth_gate.prepare.find_container(settings["stack"])
    authentik = reconcile.Api("Authentik", "https://" + settings["auth"],
        storage / "_secrets/portainer-reconsiler-authentik-token", header="Authorization", prefix="Bearer ")
    token = reconcile._profile(authentik).get("reconcile_api_token")
    if not isinstance(token, str) or not token:
        raise MigrationError("portainer_token_unavailable")
    portainer = reconcile.Api("Portainer", "https://" + settings["portainer"], Path("/nonexistent"),
                             header="X-API-Key", token_reader=lambda: token)
    client_secret = bootstrap.protected(storage / "_secrets/authentik-portainer-client-secret")
    def verify_gate():
        if oauth_gate.run("verify", installation, node) != "closed":
            raise MigrationError("oauth_gate_unverified")
    if journal_path.exists() or journal_path.is_symlink():
        pending = protected_json(journal_path)
        if pending.get("phase") == "commit-ready":
            return finish_committed(pending, journal_path=journal_path, gate_path=gate_path,
                                    authentik=authentik, portainer=portainer, container=container,
                                    installation=installation, node=node)
        if pending.get("phase") == "rollback-ready":
            return finish_rolled_back(pending, journal_path=journal_path, gate_path=gate_path,
                                      portainer=portainer, container=container, client_secret=client_secret,
                                      installation=installation, node=node)
    if operation == "restore":
        if not journal_path.exists():
            if gate_path.exists():
                oauth_gate.run("restore", installation, node)
            return "unchanged"
        journal = protected_json(journal_path)
        gate = oauth_gate.read_journal(gate_path)
        restore(journal, portainer=portainer, container=container, client_secret=client_secret, verify_gate=verify_gate)
        journal = transition_journal(journal_path, journal, "rollback-ready", gate)
        return finish_rolled_back(journal, journal_path=journal_path, gate_path=gate_path,
                                  portainer=portainer, container=container, client_secret=client_secret,
                                  installation=installation, node=node)
    if journal_path.exists() or gate_path.exists():
        raise MigrationError("recovery_required")
    provider, current_mode, subject_mode = uuid_mode.provider_modes(authentik, portainer, authentik.base)
    if current_mode == login_mode.CLAIM:
        login_mode.verify_settings(authentik, portainer, authentik.base)
        registry = login_mode.aliases(reconcile._profile(authentik).get("login_aliases"))
        login_mode.verify_bindings(state, registry)
        return "unchanged"
    if subject_mode == "user_uuid":
        boundary = uuid_mode.load_boundary(state / "uuid-migration-boundary.json", provider)
        me = portainer.request("GET", "/api/users/me")
        owner = bootstrap.service_identity(container)
        if (not isinstance(me, dict) or type(me.get("Id")) is not int or me["Id"] <= 1
                or me.get("Role") != 1 or str(me.get("Username", "")).lower() != owner["uuid"].lower()):
            raise MigrationError("service_identity_invalid")
        rows = inventory(portainer)
        current = {row["id"]: row["username"].lower() for row in rows}
        verified = {row["portainer_id"]: uuid_mode.subject(row["authentik_uuid"]) for row in boundary["verified"]}
        for row in boundary["existing"]:
            pid = row["portainer_id"]
            expected = (row["username"].lower() if pid == 1 else owner["uuid"].lower() if pid == me["Id"] else verified.get(pid))
            if expected is None or current.get(pid) != expected:
                raise MigrationError("existing_identity_migration_unverified")
        return "unchanged"
    oauth_gate.run("boundary", installation, node)
    try:
        gate = oauth_gate.read_journal(gate_path)
        boundary = uuid_mode.load_boundary(state / "uuid-migration-boundary.json", gate["provider"])
        if boundary["provider_id"] != provider or portainer_settings(portainer)[1] != current_mode:
            raise MigrationError("legacy_provider_changed")
        provider_mode(container, provider, "user_email", "user_email", client_secret)
        me = portainer.request("GET", "/api/users/me")
        owner = bootstrap.service_identity(container)
        if (not isinstance(me, dict) or type(me.get("Id")) is not int or me["Id"] <= 1
                or me.get("Role") != 1 or str(me.get("Username", "")).casefold() != owner["email"].casefold()):
            raise MigrationError("service_identity_invalid")
        before = inventory(portainer)
        before_names = [{"portainer_id": row["id"], "username": row["username"]} for row in before]
        if before_names != boundary["existing"]:
            raise MigrationError("boundary_inventory_changed")
        verified = {row["portainer_id"]: uuid_mode.subject(row["authentik_uuid"]) for row in boundary["verified"]}
        if set(verified) != {row["id"] for row in before if row["id"] not in (1, me["Id"])}:
            raise MigrationError("owner_binding_unverified")
        verified[me["Id"]] = uuid_mode.subject(owner["uuid"])
        entries = [{"id": row["id"], "old": row["username"], "new": verified.get(row["id"], row["username"]),
                    "role": row["role"]} for row in before]
        if len({row["new"].casefold() for row in entries}) != len(entries):
            raise MigrationError("portainer_username_collision")
        journal = {"version": 1, "provider_id": provider, "entries": entries, "original_identifier": current_mode,
                   "phase": "prepared", "gate": gate}
        save_journal(journal_path, journal)
        current = [dict(row) for row in before]
        for index, entry in enumerate(entries):
            if entry["new"] != entry["old"]:
                rename(portainer, current, index, entry["new"], verify_gate)
        verify_gate()
        provider_mode(container, boundary["provider_id"], "user_email", "user_uuid", client_secret)
        verify_gate()
        switch_portainer(portainer, "sub", client_secret, verify_gate)
        uuid_mode.verify_provider(authentik, portainer, authentik.base)
        if inventory(portainer) != current:
            raise MigrationError("portainer_inventory_changed")
        journal = transition_journal(journal_path, journal, "commit-ready", gate)
        finish_committed(journal, journal_path=journal_path, gate_path=gate_path,
                         authentik=authentik, portainer=portainer, container=container,
                         installation=installation, node=node)
        return "migrated"
    except BaseException:
        try:
            if journal_path.exists():
                pending = protected_json(journal_path)
                if pending.get("phase") in ("commit-ready", "rollback-ready"):
                    raise MigrationError("finalized_migration_requires_resume")
                gate = oauth_gate.read_journal(gate_path)
                restore(pending, portainer=portainer, container=container,
                        client_secret=client_secret, verify_gate=verify_gate)
                pending = transition_journal(journal_path, pending, "rollback-ready", gate)
                finish_rolled_back(pending, journal_path=journal_path, gate_path=gate_path,
                                   portainer=portainer, container=container, client_secret=client_secret,
                                   installation=installation, node=node)
            else:
                oauth_gate.run("restore", installation, node)
        except (MigrationError, oauth_gate.GateError, reconcile.KeySyncError, OSError, ValueError, subprocess.SubprocessError):
            # Preserve both journals and the closed gate for explicit recovery.
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("migrate", "restore"))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    try:
        print("portainer_uuid_migration=" + run(args.operation, args.installation, args.node_name))
        return 0
    except (MigrationError, oauth_gate.GateError, reconcile.KeySyncError) as error:
        print("portainer_uuid_migration=failed reason=" + str(error))
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print("portainer_uuid_migration=failed reason=operation_failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
