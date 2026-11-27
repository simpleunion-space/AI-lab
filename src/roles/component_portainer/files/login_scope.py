"""Migrate existing Portainer UUID accounts to registered login names."""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import stat

import uuid_scope as scope

bootstrap = scope.bootstrap
reconcile = scope.reconcile
uuid_mode = scope.uuid_mode
login_mode = scope.login_mode
gate = scope.oauth_gate
migration = scope.uuid_migration
ScopeError = scope.ScopeError
MAPPING = scope.ROOT / "components/authentik/portainer_login_mapping.py"
FIELDS = ("UserIdentifier", "Scopes", "OAuthAutoCreateUsers")
TARGET = {"UserIdentifier": login_mode.CLAIM, "Scopes": login_mode.SCOPES, "OAuthAutoCreateUsers": False}


def mapping(container: str, provider: int, **transition) -> dict:
    arguments = {"provider": provider, **transition}
    return bootstrap.shell(container, "AI_STAND_PORTAINER_LOGIN = " + repr(arguments)
                           + "\n" + MAPPING.read_text(encoding="utf-8"))


def settings(portainer) -> tuple[dict, dict]:
    current = portainer.request("GET", "/api/settings")
    oauth = current.get("OAuthSettings") if isinstance(current, dict) else None
    if (not isinstance(oauth, dict) or current.get("AuthenticationMethod") != 3
            or oauth.get("ClientID") != "portainer" or oauth.get("UserIdentifier") not in ("sub", login_mode.CLAIM)
            or not isinstance(oauth.get("Scopes"), str) or type(oauth.get("OAuthAutoCreateUsers")) is not bool):
        raise ScopeError("portainer_login_oauth_settings_invalid")
    return oauth, {key: oauth[key] for key in FIELDS}


def switch(portainer, before: dict, after: dict, secret: str) -> None:
    oauth, current = settings(portainer)
    if current == after:
        return
    if current != before:
        raise ScopeError("portainer_login_oauth_settings_changed")
    unchanged = {key: value for key, value in oauth.items() if key not in (*FIELDS, "ClientSecret")}
    portainer.request("PUT", "/api/settings", {"AuthenticationMethod": 3,
                      "OAuthSettings": {**oauth, **after, "ClientSecret": secret}})
    observed, current = settings(portainer)
    if current != after or {key: value for key, value in observed.items()
                            if key not in (*FIELDS, "ClientSecret")} != unchanged:
        raise ScopeError("portainer_login_oauth_settings_unverified")


def read_journal(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 262144):
            raise ScopeError("portainer_login_journal_unprotected")
        value = json.load(stream)
    required = {"version", "phase", "provider_id", "gate", "entries", "before", "after", "initial_settings"}
    if (not isinstance(value, dict) or set(value) != required or value["version"] != 1
            or value["phase"] not in ("prepared", "commit-ready", "rollback-ready")
            or value["gate"].get("provider") != value["provider_id"]):
        raise ScopeError("portainer_login_journal_invalid")
    login_mode.aliases(value["after"]["aliases"])
    if value["before"]["aliases"] is not None:
        login_mode.aliases(value["before"]["aliases"])
    return value


def replace(path: Path, value: dict) -> None:
    temporary = path.with_name("." + path.name + "-" + secrets.token_hex(12))
    try:
        with scope.private_file(temporary) as stream:
            stream.write(json.dumps(value, sort_keys=True).encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        gate.prepare.fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def restore_bindings(state: Path, before: dict | None, after: dict | None) -> None:
    current = login_mode.read_bindings(state)
    if current == after:
        return
    if current != before:
        raise ScopeError("portainer_login_bindings_changed")
    path = state / login_mode.REGISTRY_FILE
    if after is None:
        path.unlink()
        gate.prepare.fsync_directory(state)
    else:
        replace(path, {"version": 1, "aliases": after})


def verify_worker(stack: str) -> None:
    name = stack + "_portainer-reconcile"
    rows = scope.docker(["ps", "--filter", "label=com.docker.swarm.service.name=" + name,
                         "--format", "{{.ID}}"]).stdout.decode().splitlines()
    if len(rows) != 1:
        raise ScopeError("publish_portainer_reconcile_first")
    row, = json.loads(scope.docker(["inspect", "--type", "container", rows[0]]).stdout)
    expected = str(scope.ROOT / "reconciles/portainer/reconcile.py")
    if (row.get("Config", {}).get("Cmd") != [expected] or not any(
            mount.get("Source") == str(scope.ROOT) and mount.get("Destination") == str(scope.ROOT)
            and mount.get("RW") is False for mount in row.get("Mounts", []))):
        raise ScopeError("publish_portainer_reconcile_first")


def desired_entries(users, members, current, service, current_aliases, registration):
    group = {row["uuid"] for row in members if row.get("is_active") is True}
    names = login_mode.INITIAL_NAMES if current_aliases is None else ((registration,) if registration else ())
    registry = dict(current_aliases or {})
    by_username = {row["Username"]: row["Id"] for row in current}
    for name in names:
        matches = [row for row in users if row.get("username") == name and row.get("is_active") is True
                   and row.get("type") in ("internal", "external")]
        if len(matches) != 1 or matches[0]["uuid"] not in group:
            raise ScopeError("portainer_login_owner_unverified")
        owner = uuid_mode.subject(matches[0]["uuid"])
        if owner in registry and registry[owner] != name:
            raise ScopeError("portainer_login_alias_already_assigned")
        if name in by_username and registry.get(owner) != name:
            raise ScopeError("portainer_login_alias_in_use")
        registry[owner] = name
    registry = login_mode.aliases(registry)
    if current_aliases is not None:
        login_mode.plan(users, members, current, current_aliases, service["Id"], service["Username"])
        entries = [{"id": row["Id"], "old": row["Username"], "new": row["Username"], "role": row["Role"]}
                   for row in current]
    else:
        expected_names = {login_mode.BOOTSTRAP_NAME, service["Username"], *registry}
        if set(by_username) != expected_names or by_username.get(login_mode.BOOTSTRAP_NAME) != 1:
            raise ScopeError("portainer_login_owner_unverified")
        entries = [{"id": row["Id"], "old": row["Username"],
                    "new": registry.get(row["Username"], row["Username"]), "role": row["Role"]} for row in current]
    return registry, sorted(entries, key=lambda row: row["id"])


def run(profile: dict, *, recover: bool = False, registration: str | None = None) -> str:
    config = scope.parse_profile(profile)
    storage, stack, node = config["storage"], config["stack"], config["node"]
    installation = profile["installation"]
    state = storage / "ai-stand-data/portainer-reconcile-state"
    journal_path = state / "login-migration.json"
    gate_path = state / "oauth-migration-gate.json"
    container = scope.find_container(stack)
    authentik = reconcile.Api("Authentik", "https://" + config["auth"],
                              storage / "_secrets/portainer-reconsiler-authentik-token", header="Authorization",
                              prefix="Bearer ")
    config_block = reconcile._profile(authentik)
    token = config_block.get("reconcile_api_token")
    if not reconcile._valid_portainer_token(token):
        raise ScopeError("portainer_service_key_invalid")
    portainer = reconcile.Api("Portainer", "https://" + config["portainer"], Path("/nonexistent"),
                              header="X-API-Key", token_reader=lambda: token)
    secret = bootstrap.protected(storage / "_secrets/authentik-portainer-client-secret")

    with login_mode.lock(state):
        service = portainer.request("GET", "/api/users/me")
        owner = bootstrap.service_identity(container)
        if (not isinstance(service, dict) or type(service.get("Id")) is not int or service["Id"] <= 1
                or service.get("Role") != 1 or service.get("Username") != uuid_mode.subject(owner.get("uuid"))):
            raise ScopeError("portainer_service_key_invalid")
        provider, _, mode = uuid_mode.provider_modes(authentik, portainer, authentik.base)
        if mode != "user_uuid":
            raise ScopeError("portainer_login_requires_uuid")

        def verify_gate():
            if gate.run("verify", installation, node) != "closed":
                raise ScopeError("portainer_oauth_gate_unverified")

        def prove(journal, final: bool):
            key = "after" if final else "before"
            expected = journal[key]
            if mapping(container, provider) != expected or settings(portainer)[1] != (
                    TARGET if final else journal["initial_settings"]):
                raise ScopeError("portainer_login_final_configuration_unverified")
            name = "new" if final else "old"
            expected_rows = [{"id": row["id"], "username": row[name], "role": row["role"]}
                             for row in journal["entries"]]
            if migration.inventory(portainer) != expected_rows:
                raise ScopeError("portainer_login_inventory_changed")
            if login_mode.read_bindings(state) != expected["aliases"]:
                raise ScopeError("portainer_login_bindings_changed")
            reconcile._verify_swarm_endpoint(portainer)

        def finish(journal, final: bool):
            prove(journal, final)
            migration._finish_gate(journal, journal_path=journal_path, gate_path=gate_path, container=container,
                                   installation=installation, node=node)
            return "committed" if final else "restored"

        def rollback(journal):
            try:
                prove(journal, False)
            except (ScopeError, migration.MigrationError, uuid_mode.UUIDModeError):
                verify_gate()
                switch(portainer, TARGET, journal["initial_settings"], secret)
                current = migration.inventory(portainer)
                entries = journal["entries"]
                if [row["id"] for row in current] != [row["id"] for row in entries]:
                    raise ScopeError("portainer_login_inventory_changed")
                for index in reversed(range(len(current))):
                    row, entry = current[index], entries[index]
                    if row["role"] != entry["role"] or row["username"] not in (entry["old"], entry["new"]):
                        raise ScopeError("portainer_login_inventory_changed")
                    if row["username"] != entry["old"]:
                        migration.rename(portainer, current, index, entry["old"], verify_gate)
                mapping(container, provider, expected=journal["after"], target=journal["before"])
                restore_bindings(state, journal["after"]["aliases"], journal["before"]["aliases"])
            recorded = {**journal, "phase": "rollback-ready"}
            replace(journal_path, recorded)
            return finish(recorded, False)

        if journal_path.exists() or journal_path.is_symlink():
            if not recover:
                raise ScopeError("portainer_login_recovery_required")
            journal = read_journal(journal_path)
            if journal["provider_id"] != provider:
                raise ScopeError("portainer_login_provider_changed")
            if journal["phase"] == "prepared":
                return rollback(journal)
            return finish(journal, journal["phase"] == "commit-ready")
        if recover:
            raise ScopeError("portainer_login_recovery_journal_missing")
        if any((state / name).exists() or (state / name).is_symlink() for name in (
                gate_path.name, "uuid-migration.json", "uuid-scope-recovery.json",
                "pending-session-revocation.json", "bootstrap-recovery.json")):
            raise ScopeError("other_portainer_operation_pending")

        verify_worker(stack)
        initial = settings(portainer)[1]
        before = mapping(container, provider)
        bound = login_mode.read_bindings(state)
        if initial == TARGET:
            if not before["attached"] or not before["present"] or before["aliases"] is None or before["aliases"] != bound:
                raise ScopeError("portainer_login_bindings_changed")
        elif (initial["UserIdentifier"] != "sub" or before != {"present": False, "attached": False, "aliases": None}
              or bound is not None or registration):
            raise ScopeError("portainer_login_requires_unmodified_uuid_mode")
        client, admin, verified_rows = scope.live_readonly_preflight(config, require_uuid=True)
        users = reconcile._all_users(authentik)
        members = reconcile.authentik_group_members(authentik, config_block.get("admins_group", "ai-admins"))
        rows = portainer.request("GET", "/api/users")
        registry, entries = desired_entries(users, members, rows, service, bound, registration)
        reconcile._verify_swarm_endpoint(portainer)
        if registry == bound:
            return "unchanged"
        if [{"id": row["id"], "username": row["old"], "role": row["role"]} for row in entries] != verified_rows:
            raise ScopeError("portainer_login_inventory_changed")
        backup = scope.backup(config, profile, client, admin)
        print("portainer_login_backup=" + str(backup), flush=True)
        snapshot = gate.engine(container, "snapshot")
        if snapshot["provider"] != provider:
            raise ScopeError("portainer_login_provider_changed")
        after = {"present": True, "attached": True, "aliases": registry}
        journal = {"version": 1, "phase": "prepared", "provider_id": provider, "gate": snapshot,
                   "entries": entries, "before": before, "after": after, "initial_settings": initial}
        gate.write_journal(journal_path, journal)
        try:
            gate.run("close", installation, node)
            if gate.read_journal(gate_path) != snapshot:
                raise ScopeError("portainer_login_gate_changed")
            verify_gate()
            current = migration.inventory(portainer)
            if current != verified_rows:
                raise ScopeError("portainer_login_inventory_changed")
            mapping(container, provider, expected=before, target=after)
            for index, entry in enumerate(entries):
                if entry["old"] != entry["new"]:
                    migration.rename(portainer, current, index, entry["new"], verify_gate)
            verify_gate()
            switch(portainer, initial, TARGET, secret)
            restore_bindings(state, before["aliases"], registry)
            prove(journal, True)
            recorded = {**journal, "phase": "commit-ready"}
            replace(journal_path, recorded)
            finish(recorded, True)
        except BaseException:
            pending = read_journal(journal_path) if journal_path.exists() else None
            if pending is not None and pending["phase"] == "prepared":
                try:
                    rollback(pending)
                except (ScopeError, gate.GateError, migration.MigrationError, bootstrap.BootstrapError,
                        reconcile.KeySyncError, ValueError, OSError):
                    # Preserve the journal and OAuth gate for an explicit recovery.
                    pass
            raise
        return "registered" if registration else "migrated"
