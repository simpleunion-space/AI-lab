#!/usr/bin/env python3
"""Preflight, back up and perform the isolated Portainer UUID migration."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "reconciles/portainer"))
import reconcile
import uuid_migration
import uuid_mode
import login_mode
import oauth_gate
from prepare_reconcile import parse_profile, prepare, PrepareError, secure_directory, save_or_compare, find_container
import bootstrap_reconcile as bootstrap


class ScopeError(Exception):
    pass


def docker(argv: list[str], *, data: bytes | None = None, stdout=None) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(["docker", *argv], input=data, stdout=stdout if stdout else subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=600, check=False)
    except (OSError, subprocess.SubprocessError):
        raise ScopeError("docker_unavailable") from None
    if result.returncode:
        raise ScopeError("docker_operation_failed")
    return result


def read_registry(settings: dict) -> list[dict]:
    path = settings["storage"] / "ai-stand-data/portainer/identities.json"
    if not path.exists() and not path.is_symlink():
        return []
    return reconcile.load_bindings(path)


def live_readonly_preflight(settings: dict, *, require_uuid: bool = False) -> tuple[bootstrap.Client, str, list[dict]]:
    """Require verified ownership of all existing non-service OAuth accounts."""
    storage = settings["storage"]
    client = bootstrap.Client("https://" + settings["auth"], "https://" + settings["portainer"])
    password = bootstrap.protected(storage / "_secrets/portainer-admin-password")
    admin = client.call(client.portainer + "/api/auth", {"Username": "admin", "Password": password}).get("jwt")
    if not isinstance(admin, str) or not admin:
        raise ScopeError("portainer_admin_unavailable")
    me = client.call(client.portainer + "/api/users/me", jwt=admin)
    if me.get("Id") != 1 or me.get("Role") != 1:
        raise ScopeError("portainer_initial_admin_unverified")
    authentik = reconcile.Api("Authentik", client.auth, storage / "_secrets/portainer-reconsiler-authentik-token",
                             header="Authorization", prefix="Bearer ")
    users = reconcile._all_users(authentik)
    by_subject, _ = reconcile._inventory(users)
    service = [row for row in users if row.get("username") == "ai-stand-portainer-reconsiler"]
    if len(service) > 1:
        raise ScopeError("service_identity_ambiguous")
    service_email = service_subject = None
    if service:
        row = service[0]
        if (row.get("type") != "service_account" or row.get("is_active") is not True
                or (row.get("attributes") or {}).get("ai_stand_reconcile_service_account") != "ai-stand-portainer-reconsiler/v1"):
            raise ScopeError("service_identity_conflict")
        if row.get("email"):
            service_email = reconcile._email(row["email"])
        service_subject = uuid_mode.subject(row.get("uuid"))
    portainer = reconcile.Api("Portainer", client.portainer, Path("/nonexistent"), header="Authorization",
                              prefix="Bearer ", token_reader=lambda: admin)
    raw = portainer.request("GET", "/api/users")
    if not isinstance(raw, list):
        raise ScopeError("portainer_inventory_unavailable")
    by_id = {}
    names = set()
    for item in raw:
        if (not isinstance(item, dict) or type(item.get("Id")) is not int or item["Id"] < 1
                or item.get("Role") not in (1, 2) or not isinstance(item.get("Username"), str)
                or not item["Username"] or item["Id"] in by_id or item["Username"].casefold() in names):
            raise ScopeError("portainer_inventory_ambiguous")
        by_id[item["Id"]] = item
        names.add(item["Username"].casefold())
    if 1 not in by_id or by_id[1]["Role"] != 1:
        raise ScopeError("portainer_initial_admin_unverified")
    normalized = sorted(({"id": pid, "username": row["Username"], "role": row["Role"]}
                         for pid, row in by_id.items()), key=lambda row: row["id"])
    provider, identifier, subject_mode = uuid_mode.provider_modes(authentik, portainer, client.auth)
    if identifier == login_mode.CLAIM:
        login_mode.verify_settings(authentik, portainer, client.auth)
        configuration = reconcile._profile(authentik)
        registry = login_mode.aliases(configuration.get("login_aliases"))
        service_ids = [pid for pid, row in by_id.items() if row["Username"] == service_subject]
        if len(service_ids) != 1:
            raise ScopeError("service_identity_conflict")
        login_mode.verify_bindings(storage / "ai-stand-data/portainer-reconcile-state", registry)
        login_mode.plan(users, [], raw, registry, service_ids[0], service_subject)
        return client, admin, normalized
    if subject_mode == "user_uuid":
        boundary = uuid_mode.load_boundary(
            storage / "ai-stand-data/portainer-reconcile-state/uuid-migration-boundary.json", provider)
        service_ids = [pid for pid, row in by_id.items() if row["Username"].lower() == service_subject]
        if len(service_ids) != 1:
            raise ScopeError("service_identity_conflict")
        uuid_mode.plan(users, [], raw, boundary, service_ids[0])
        return client, admin, normalized
    if require_uuid:
        raise ScopeError("uuid_provider_required")
    registry = read_registry(settings)
    bound = set()
    for binding in registry:
        owner = by_subject.get(reconcile._subject(binding["authentik_uuid"]))
        account = by_id.get(binding["portainer_id"])
        email = reconcile._email(binding["email"])
        if (not owner or not account or account["Id"] == 1
                or reconcile._email(owner.get("email")) != email
                or reconcile._email(account.get("Username")) != email):
            raise ScopeError("owner_binding_conflict")
        bound.add(account["Id"])
    for pid, account in by_id.items():
        if pid == 1 or pid in bound:
            continue
        if service_email and reconcile._email(account["Username"]) == service_email:
            continue
        raise ScopeError("owner_binding_unverified")
    return client, admin, normalized


def private_file(path: Path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    return os.fdopen(fd, "wb")


def checksum(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def backup(settings: dict, profile: dict, client: bootstrap.Client, admin: str) -> Path:
    root_text = profile.get("deployment", {}).get("backupRoot")
    if not isinstance(root_text, str) or not root_text.startswith("/") or ".." in Path(root_text).parts:
        raise ScopeError("backup_root_invalid")
    root = Path(root_text)
    secure_directory(root)
    path = Path(tempfile.mkdtemp(prefix="portainer-uuid-", dir=root))
    os.chmod(path, 0o700)
    stack = settings["stack"]
    names = [stack + "_authentik-server", stack + "_authentik-postgresql", stack + "_portainer"]
    result = docker(["service", "inspect", *names])
    try:
        specs = json.loads(result.stdout)
    except ValueError:
        raise ScopeError("service_specs_unavailable") from None
    if not isinstance(specs, list) or len(specs) != len(names) or {v.get("Spec", {}).get("Name") for v in specs} != set(names):
        raise ScopeError("service_specs_unavailable")
    with private_file(path / "service-specs.json") as out:
        out.write(json.dumps(specs, separators=(",", ":")).encode())
        out.flush(); os.fsync(out.fileno())
    containers = docker(["ps", "--filter", f"label=com.docker.swarm.service.name={stack}_authentik-postgresql",
                         "--format", "{{.ID}}"]).stdout.decode("ascii", "replace").splitlines()
    if len(containers) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", containers[0]):
        raise ScopeError("authentik_database_not_local")
    database = path / "authentik.dump"
    script = ('set -eu; : "${POSTGRES_USER:?}" "${POSTGRES_DB:?}" "${POSTGRES_PASSWORD_FILE:?}"; '
              'PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"; export PGPASSWORD; '
              'exec pg_dump -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom')
    with private_file(database) as out:
        docker(["exec", containers[0], "sh", "-c", script], stdout=out)
        out.flush(); os.fsync(out.fileno())
    if database.stat().st_size == 0:
        raise ScopeError("authentik_backup_empty")
    with database.open("rb") as archive:
        result = subprocess.run(["docker", "exec", "-i", containers[0], "pg_restore", "--list"],
                                stdin=archive, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                timeout=600, check=False)
    if result.returncode:
        raise ScopeError("authentik_backup_unreadable")
    request = urllib.request.Request(client.portainer + "/api/backup", data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + admin})
    portainer_backup = path / "portainer.tar.gz"
    try:
        with client.portainer_client.open(request, timeout=600) as response, private_file(portainer_backup) as out:
            shutil.copyfileobj(response, out, 1024 * 1024)
            out.flush(); os.fsync(out.fileno())
    except (OSError, urllib.error.URLError):
        raise ScopeError("portainer_backup_failed") from None
    try:
        with tarfile.open(portainer_backup, "r:gz") as archive:
            members = archive.getmembers()
            if not any(Path(item.name).name in ("portainer.db", "portainer.edb") and item.isfile() and item.size > 0 for item in members):
                raise ScopeError("portainer_backup_missing_database")
            for item in members:
                if item.isfile():
                    stream = archive.extractfile(item)
                    if stream is None:
                        raise ScopeError("portainer_backup_unreadable")
                    with stream:
                        for _ in iter(lambda: stream.read(1024 * 1024), b""):
                            pass
    except (OSError, tarfile.TarError):
        raise ScopeError("portainer_backup_unreadable") from None
    manifest = {file.name: checksum(file) for file in (database, portainer_backup, path / "service-specs.json")}
    with private_file(path / "sha256.json") as out:
        out.write(json.dumps(manifest, sort_keys=True).encode())
        out.flush(); os.fsync(out.fileno())
    if any(checksum(path / name) != digest for name, digest in manifest.items()):
        raise ScopeError("backup_checksum_mismatch")
    return path


def ensure_reconcile_identity(settings: dict) -> None:
    container = find_container(settings["stack"])
    script = ROOT / "components/authentik/provision_reconciler_account.py"
    result = docker(["exec", "-i", "-e", "AK_SERVICE_ACCOUNT=ai-stand-portainer-reconsiler",
                     "-e", "AK_SERVICE_PERMISSION_PROFILE=read-user-group", container, "ak", "shell"], data=script.read_bytes())
    marker = b"AI_STAND_RECONCILER_TOKEN "
    tokens = [row[len(marker):] for row in result.stdout.splitlines() if row.startswith(marker)]
    if len(tokens) != 1:
        raise ScopeError("authentik_identity_token_unavailable")
    directory = settings["storage"] / "_secrets"
    secure_directory(directory)
    save_or_compare(directory / "portainer-reconsiler-authentik-token", tokens[0])


def profile_snapshot(container: str) -> dict:
    script = (ROOT / "components/authentik/portainer_bootstrap_profile.py").read_text(encoding="utf-8")
    result = bootstrap.shell(container, "ACTION='snapshot'\n" + script.replace('AI_STAND_PORTAINER_PROFILE ', 'AI_STAND_VALUE '))
    if set(result) != {"present", "block"} or type(result["present"]) is not bool or not isinstance(result["block"], dict):
        raise ScopeError("profile_snapshot_invalid")
    return result


def identity_snapshot(container: str, storage: Path) -> dict:
    script = (ROOT / "components/authentik/portainer_identity_snapshot.py").read_text(encoding="utf-8")
    result = bootstrap.shell(container, script)
    if set(result) != {"user_pk", "user_uuid", "email", "tokens", "bindings"}:
        raise ScopeError("identity_snapshot_invalid")
    secret = storage / "_secrets/portainer-reconsiler-authentik-app-password"
    if secret.exists() or secret.is_symlink():
        bootstrap.protected(secret)
        result["file_sha256"] = checksum(secret)
    else:
        result["file_sha256"] = None
    return result


def validate_identity_postimage(before: dict, after: dict, auth_domain: str) -> None:
    if before.keys() != after.keys() or any(before[k] != after[k] for k in ("user_pk", "user_uuid")):
        raise ScopeError("identity_postimage_conflict")
    if before["email"]:
        if after["email"] != before["email"]:
            raise ScopeError("identity_postimage_conflict")
    elif after["email"] not in (before["email"], "ai-stand-portainer-reconsiler@" + auth_domain.lower()):
        raise ScopeError("identity_postimage_conflict")
    for key in ("tokens", "bindings"):
        if not isinstance(before[key], list) or not isinstance(after[key], list):
            raise ScopeError("identity_postimage_conflict")
        if before[key] and before[key] != after[key]:
            raise ScopeError("identity_postimage_conflict")
        if not before[key] and len(after[key]) > 1:
            raise ScopeError("identity_postimage_conflict")
    if after["tokens"]:
        token = after["tokens"][0]
        if token.get("owner") != before["user_pk"] or token.get("expiring") is not False:
            raise ScopeError("identity_postimage_conflict")
    if after["bindings"] and not before["bindings"]:
        binding = after["bindings"][0]
        if (binding.get("enabled") is not True or binding.get("negate") is not False
                or binding.get("group_id") is not None or binding.get("policy_id") is not None
                or type(binding.get("order")) is not int or not 1000 <= binding["order"] < 2000):
            raise ScopeError("identity_postimage_conflict")
    if before["file_sha256"] is not None and before["file_sha256"] != after["file_sha256"]:
        raise ScopeError("identity_postimage_conflict")
    if before["file_sha256"] is None and after["file_sha256"] is not None:
        if len(after["tokens"]) != 1 or after["file_sha256"] != after["tokens"][0].get("key_sha256"):
            raise ScopeError("identity_postimage_conflict")


def restore_identity(container: str, storage: Path, before: dict, after: dict, auth_domain: str) -> None:
    validate_identity_postimage(before, after, auth_domain)
    script = (ROOT / "components/authentik/portainer_identity_restore.py").read_text(encoding="utf-8")
    result = bootstrap.shell(container, "BEFORE=" + repr(before) + "\nAFTER=" + repr(after) + "\n" + script)
    if result.get("status") not in ("unchanged", "restored"):
        raise ScopeError("identity_restore_unverified")
    secret = storage / "_secrets/portainer-reconsiler-authentik-app-password"
    if before["file_sha256"] is None and (secret.exists() or secret.is_symlink()):
        bootstrap.protected(secret)
        if after["file_sha256"] is None or checksum(secret) != after["file_sha256"]:
            raise ScopeError("identity_file_changed")
        secret.unlink()
        oauth_gate.prepare.fsync_directory(secret.parent)
    if identity_snapshot(container, storage) != before:
        raise ScopeError("identity_restore_unverified")


def _read_issued_evidence(issued_file: Path, identity: dict) -> dict:
    if not issued_file.exists() or issued_file.is_symlink():
        raise ScopeError("issued_key_evidence_missing")
    fd = os.open(issued_file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 65536):
            raise ScopeError("issued_key_evidence_invalid")
        issued = json.load(stream)
    if (not isinstance(issued, dict) or set(issued) != {"version", "subject", "portainer_id", "token"}
            or issued["version"] != 1 or type(issued["portainer_id"]) is not int
            or issued["portainer_id"] <= 1 or not isinstance(issued["token"], str) or not issued["token"]):
        raise ScopeError("issued_key_evidence_invalid")
    if issued["subject"] != identity.get("uuid"):
        raise ScopeError("issued_key_owner_changed")
    return issued


def restore_profile(container: str, before: dict, issued_file: Path) -> None:
    """Revert only this operation's Authentik token, never concurrent edits."""
    current = profile_snapshot(container)
    if current == before:
        return
    if not issued_file.exists() or issued_file.is_symlink():
        raise ScopeError("issued_key_evidence_missing")
    issued = _read_issued_evidence(issued_file, bootstrap.service_identity(container))
    script = (ROOT / "components/authentik/portainer_bootstrap_profile.py").read_text(encoding="utf-8")
    prefix = "ACTION='restore'\nBEFORE=" + repr(before) + "\nISSUED=" + repr(issued["token"]) + "\n"
    result = bootstrap.shell(container, prefix + script.replace('AI_STAND_PORTAINER_PROFILE ', 'AI_STAND_VALUE '))
    if result.get("status") not in ("unchanged", "restored"):
        raise ScopeError("profile_restore_unverified")


def _recovery_modules():
    sys.path.insert(0, str(ROOT))
    from runtime import swarm as deploy
    import swarm_bootstrap_recovery as recovery
    return deploy, recovery


def _wait_local_service(name: str, replicas: int) -> None:
    """Require every desired/running task and its container on this manager."""
    local = docker(["info", "--format", "{{.Name}}" ]).stdout.decode().strip()
    if not local:
        raise ScopeError("local_node_unknown")
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        output = docker(["service", "ps", "--no-trunc", "--filter", "desired-state=running",
                         "--format", "{{json .}}", name]).stdout.decode().splitlines()
        tasks = [json.loads(line) for line in output]
        if any(task.get("Node") and task["Node"] != local for task in tasks):
            raise ScopeError("portainer_not_local")
        containers = docker(["ps", "--filter", "label=com.docker.swarm.service.name=" + name,
                             "--format", "{{.ID}}"]).stdout.decode().splitlines()
        if (len(tasks) == replicas and len(containers) == replicas
                and all(task.get("Node") == local and str(task.get("CurrentState", "")).startswith("Running")
                        for task in tasks)):
            return
        time.sleep(1)
    raise ScopeError("portainer_readiness_timeout")


def _prove_service_pinned(name: str) -> None:
    info = json.loads(docker(["info", "--format", "{{json .}}"] ).stdout)
    node = info.get("Name")
    node_id = (info.get("Swarm") or {}).get("NodeID")
    rows = json.loads(docker(["service", "inspect", name]).stdout)
    if not isinstance(rows, list) or len(rows) != 1 or not node or not node_id:
        raise ScopeError("portainer_placement_unverified")
    constraints = rows[0].get("Spec", {}).get("TaskTemplate", {}).get("Placement", {}).get("Constraints", [])
    permitted = {"node.hostname==" + node, "node.id==" + node_id}
    if not isinstance(constraints, list):
        raise ScopeError("portainer_placement_unverified")
    normalized = [c.replace(" ", "") for c in constraints if isinstance(c, str)]
    if any(c in permitted for c in normalized):
        return
    labels = [re.fullmatch(r"node\.labels\.([a-zA-Z0-9_.-]+)==([a-zA-Z0-9_.-]+)", c) for c in normalized]
    labels = [match for match in labels if match]
    if labels:
        node_ids = docker(["node", "ls", "--format", "{{.ID}}"] ).stdout.decode().splitlines()
        if not node_ids:
            raise ScopeError("portainer_placement_unverified")
        nodes = json.loads(docker(["node", "inspect", *node_ids]).stdout)
        if not isinstance(nodes, list) or len(nodes) != len(node_ids):
            raise ScopeError("portainer_placement_unverified")
        for match in labels:
            key, expected = match.groups()
            eligible = [item for item in nodes if item.get("Spec", {}).get("Availability") == "active"
                        and (item.get("Spec", {}).get("Labels") or {}).get(key) == expected]
            if (len(eligible) == 1 and eligible[0].get("ID") == node_id
                    and eligible[0].get("Status", {}).get("State") == "ready"):
                return
    raise ScopeError("portainer_placement_unverified")


def _read_scope_recovery(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 1_048_576):
            raise ScopeError("scope_recovery_invalid")
        record = json.load(stream)
    if (not isinstance(record, dict) or set(record) != {"version", "phase", "backup", "users", "before", "owner", "identity_before", "identity_after", "had_ledger"}
            or record["version"] != 1 or type(record["had_ledger"]) is not bool
            or record["phase"] not in ("bootstrap", "migration-complete")
            or not isinstance(record["users"], list) or not isinstance(record["before"], dict)
            or not isinstance(record["owner"], dict) or not isinstance(record["identity_before"], dict)
            or (record["identity_after"] is not None and not isinstance(record["identity_after"], dict))):
        raise ScopeError("scope_recovery_invalid")
    return record


def _cleanup_bootstrap_state(state: Path, record: dict, container: str) -> None:
    """Remove only files created by this operation after verified rollback."""
    owner = bootstrap.service_identity(container)
    if owner != record["owner"]:
        raise ScopeError("service_identity_changed")
    marker = state / "portainer-key-issuance.json"
    ledger = state / "portainer-service-identity.json"
    issued = state / "portainer-issued-key.json"
    issued_data = None
    if issued.exists() or issued.is_symlink():
        issued_data = _read_issued_evidence(issued, owner)
    if marker.exists() or marker.is_symlink():
        value = json.loads(bootstrap.protected(marker))
        if (set(value) != {"version", "subject", "portainer_id"} or value["version"] != 1
                or value["subject"] != owner["uuid"] or type(value["portainer_id"]) is not int
                or (issued_data and value["portainer_id"] != issued_data["portainer_id"])):
            raise ScopeError("bootstrap_marker_changed")
    if not record["had_ledger"] and (ledger.exists() or ledger.is_symlink()):
        identity = bootstrap.load_identity(ledger)
        if (identity.get("authentik_uuid") != owner["uuid"] or identity.get("email") != owner["email"]
                or (issued_data and identity.get("portainer_id") != issued_data["portainer_id"])):
            raise ScopeError("bootstrap_ledger_changed")
    for path in (marker, issued):
        path.unlink(missing_ok=True)
    if not record["had_ledger"]:
        ledger.unlink(missing_ok=True)
    oauth_gate.prepare.fsync_directory(state)


def _remove_issued_after_success(state: Path, container: str, portainer_origin: str) -> None:
    issued = state / "portainer-issued-key.json"
    if not issued.exists() and not issued.is_symlink():
        return
    owner = bootstrap.service_identity(container)
    evidence = _read_issued_evidence(issued, owner)
    if bootstrap.profile_token(container) != evidence["token"]:
        raise ScopeError("issued_key_profile_changed")
    client = bootstrap.Client("https://invalid.example", portainer_origin)
    me = client.call(client.portainer + "/api/users/me", key=evidence["token"])
    if me.get("Id") != evidence["portainer_id"] or me.get("Role") != 1:
        raise ScopeError("issued_key_identity_changed")
    issued.unlink()
    oauth_gate.prepare.fsync_directory(state)


def _rollback_scope(profile: dict, settings: dict, record: dict) -> None:
    """Resume a failed bootstrap only with the exact protected preimage."""
    deploy, recovery = _recovery_modules()
    state = settings["storage"] / "ai-stand-data/portainer-reconcile-state"
    container = find_container(settings["stack"])
    if bootstrap.service_identity(container) != record["owner"]:
        raise ScopeError("service_identity_changed")
    migration_journal = state / "uuid-migration.json"
    recovery_journal = state / "bootstrap-recovery.json"
    recovery_started = recovery_journal.exists() or recovery_journal.is_symlink()
    if recovery_started and (migration_journal.exists() or migration_journal.is_symlink()):
        raise ScopeError("conflicting_recovery_journals")
    if not recovery_started and (migration_journal.exists() or migration_journal.is_symlink()):
        result = uuid_migration.run("restore", profile["installation"], settings["node"])
        if result not in ("restored", "unchanged"):
            raise ScopeError("migration_restore_unverified")
    elif not recovery_started:
        # Without a migration journal, never guess whether a UUID switch took
        # effect after a crash. The dedicated reconcile token may not exist.
        issued = state / "portainer-issued-key.json"
        if issued.exists():
            evidence = _read_issued_evidence(issued, record["owner"])
            if _live_provider_mode(settings, evidence["token"]) != "user_email":
                raise ScopeError("migration_outcome_unknown")
    api = deploy.DockerEngineAPI("unix:///var/run/docker.sock")
    _prove_service_pinned(settings["stack"] + "_portainer")
    if not recovery_started:
        _wait_local_service(settings["stack"] + "_portainer", 1)
    recovery.recover(api, profile=profile, backup=Path(record["backup"]), users_before=record["users"],
        profile_restore=lambda: restore_profile(container, record["before"], state / "portainer-issued-key.json"),
        wait_stopped=lambda name: _wait_local_service(name, 0), wait_running=_wait_local_service)
    if record["identity_after"] is None:
        raise ScopeError("identity_postimage_missing")
    restore_identity(container, settings["storage"], record["identity_before"],
                     record["identity_after"], settings["auth"])
    _cleanup_bootstrap_state(state, record, container)
    (state / "bootstrap-recovery.json").unlink()
    oauth_gate.prepare.fsync_directory(state)


def _live_provider_mode(settings: dict, token: str) -> str:
    authentik = reconcile.Api("Authentik", "https://" + settings["auth"],
                              settings["storage"] / "_secrets/portainer-reconsiler-authentik-token",
                              header="Authorization", prefix="Bearer ")
    portainer = reconcile.Api("Portainer", "https://" + settings["portainer"], Path("/nonexistent"),
                              header="X-API-Key", token_reader=lambda: token)
    return uuid_mode.provider_modes(authentik, portainer, authentik.base)[2]


def _resume_scope_commit(profile: dict, settings: dict, state: Path) -> bool:
    migration_journal = state / "uuid-migration.json"
    if migration_journal.exists() or migration_journal.is_symlink():
        pending = uuid_migration.protected_json(migration_journal)
        if pending.get("phase") != "commit-ready":
            return False
        if uuid_migration.run("migrate", profile["installation"], settings["node"]) != "committed":
            raise ScopeError("migration_resume_unverified")
        return True
    container = find_container(settings["stack"])
    token = bootstrap.profile_token(container)
    if not token:
        return False
    if _live_provider_mode(settings, token) != "user_uuid":
        return False
    if uuid_migration.run("migrate", profile["installation"], settings["node"]) != "unchanged":
        raise ScopeError("migration_state_unverified")
    return True


def run(profile: dict, node: str) -> Path | None:
    settings = parse_profile(profile)
    if node != settings["node"]:
        raise ScopeError("wrong_installation_node")
    # A committed switch may have reopened OAuth before its migration journal
    # was removed. Finish that protected transaction before the email-only
    # preflight; otherwise the post-switch UUID names cannot pass it.
    state = settings["storage"] / "ai-stand-data/portainer-reconcile-state"
    scope_journal = state / "uuid-scope-recovery.json"
    if scope_journal.exists() or scope_journal.is_symlink():
        record = _read_scope_recovery(scope_journal)
        recovery_journal = state / "bootstrap-recovery.json"
        recovery_started = recovery_journal.exists() or recovery_journal.is_symlink()
        if record["phase"] == "bootstrap" and not recovery_started and _resume_scope_commit(profile, settings, state):
            record["phase"] = "migration-complete"
            _, recovery = _recovery_modules()
            recovery.save_journal(scope_journal, record)
        if record["phase"] == "migration-complete":
            if uuid_migration.run("migrate", profile["installation"], node) != "unchanged":
                raise ScopeError("migration_state_unverified")
            _remove_issued_after_success(state, find_container(settings["stack"]), "https://" + settings["portainer"])
        else:
            raise ScopeError("bootstrap_incomplete_manual_resolution")
        scope_journal.unlink()
        oauth_gate.prepare.fsync_directory(state)
        print("portainer_uuid_scope=recovered", flush=True)
        return None
    journal = state / "uuid-migration.json"
    if journal.exists() or journal.is_symlink():
        pending = uuid_migration.protected_json(journal)
        if pending.get("phase") == "commit-ready":
            result = uuid_migration.run("migrate", profile["installation"], node)
            if result != "committed":
                raise ScopeError("migration_resume_unverified")
            print("portainer_uuid_scope=" + result, flush=True)
            return None
        raise ScopeError("migration_recovery_required")
    token_file = settings["storage"] / "_secrets/portainer-reconsiler-authentik-token"
    if token_file.exists() or token_file.is_symlink():
        authentik = reconcile.Api("Authentik", "https://" + settings["auth"], token_file,
                                  header="Authorization", prefix="Bearer ")
        token = reconcile._profile(authentik).get("reconcile_api_token")
        if token:
            if _live_provider_mode(settings, token) == "user_uuid":
                result = uuid_migration.run("migrate", profile["installation"], node)
                if result != "unchanged":
                    raise ScopeError("migration_state_unverified")
                print("portainer_uuid_scope=unchanged", flush=True)
                return None
    client, admin, snapshot = live_readonly_preflight(settings)
    # The role reconciler must not race ownership migration.
    inspect = subprocess.run(["docker", "service", "inspect", settings["stack"] + "_portainer-reconcile"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30)
    if inspect.returncode == 0:
        details = json.loads(inspect.stdout)
        if (not isinstance(details, list) or len(details) != 1
                or details[0].get("Spec", {}).get("Mode", {}).get("Replicated", {}).get("Replicas") != 0):
            raise ScopeError("concurrent_portainer_reconcile")
    elif b"no such service" not in inspect.stderr.lower():
        raise ScopeError("portainer_reconcile_inspection_failed")
    backup_path = backup(settings, profile, client, admin)
    print("portainer_uuid_scope_backup=" + str(backup_path), flush=True)
    _, _, rechecked = live_readonly_preflight(settings)
    if rechecked != snapshot:
        raise ScopeError("owner_inventory_changed")
    _prove_service_pinned(settings["stack"] + "_portainer")
    _wait_local_service(settings["stack"] + "_portainer", 1)
    container = find_container(settings["stack"])
    before = profile_snapshot(container)
    identity_before = identity_snapshot(container, settings["storage"])
    owner = {"pk": identity_before["user_pk"], "uuid": identity_before["user_uuid"],
             "email": identity_before["email"]}
    for pending in (state / "portainer-key-issuance.json", state / "portainer-issued-key.json", state / "bootstrap-recovery.json"):
        if pending.exists() or pending.is_symlink():
            raise ScopeError("bootstrap_recovery_required")
    _, recovery = _recovery_modules()
    record = {"version": 1, "phase": "bootstrap", "backup": str(backup_path), "users": snapshot,
              "before": before, "owner": owner, "identity_before": identity_before, "identity_after": None,
              "had_ledger": (state / "portainer-service-identity.json").exists()}
    recovery.save_journal(scope_journal, record)
    try:
        ensure_reconcile_identity(settings)
        prepare(profile, node, retain_issued_token=True)
        record["identity_after"] = identity_snapshot(container, settings["storage"])
        validate_identity_postimage(identity_before, record["identity_after"], settings["auth"])
        recovery.save_journal(scope_journal, record)
        result = uuid_migration.run("migrate", profile["installation"], node)
    except BaseException:
        # Preserve the journal and all existing state. No reset or automatic
        # rollback is performed after an incomplete bootstrap.
        print("portainer_uuid_scope_recovery=manual_required", flush=True)
        raise
    if result not in ("migrated", "unchanged"):
        raise ScopeError("migration_result_invalid")
    record["phase"] = "migration-complete"
    recovery.save_journal(scope_journal, record)
    _remove_issued_after_success(state, container, "https://" + settings["portainer"])
    scope_journal.unlink()
    oauth_gate.prepare.fsync_directory(state)
    print("portainer_uuid_scope=" + result, flush=True)
    return backup_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", args.installation):
            raise ScopeError("installation_invalid")
        profile = json.loads((ROOT / "deployment.json").read_text(encoding="utf-8"))
        if profile.get("installation") != args.installation:
            raise ScopeError("profile_invalid")
        settings = parse_profile(profile)
        if args.node_name != settings["node"]:
            raise ScopeError("wrong_installation_node")
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise ScopeError("root_required")
        run(profile, args.node_name)
        return 0
    except (ScopeError, PrepareError, reconcile.KeySyncError, bootstrap.BootstrapError,
            uuid_migration.MigrationError, uuid_mode.UUIDModeError) as error:
        print("portainer_uuid_scope=failed reason=" + str(error))
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print("portainer_uuid_scope=failed reason=operation_failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
