"""Migrate Authentik MCP attributes and switch the per-address backends on m01."""

from __future__ import annotations

import base64
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from reconciles._shared.mcp import instance_backend, owner, state
from reconciles._shared.mcp.backend_inputs import Authentik, Settings
from reconciles._shared.mcp.connection_catalog import migrate_instance_attributes
from runtime import swarm


MCP_KEYS = ("ai_stand_mcp", "ai_stand_mcp_shared_endpoints",
            "ai_stand_mcp_shared_credentials", "ai_stand_mcp_connections")
TASK_ACTIVE = {"new", "pending", "assigned", "accepted", "preparing", "ready", "starting", "running"}


def _psql(profile: dict, statement: str) -> str:
    # A row-locked SQL transaction lets the migration compare and update just
    # the MCP fields. An Authentik PATCH replaces the entire attributes object.
    service = swarm._component_service_names(
        profile, "authentik", swarm.ROOT / "components/authentik/compose.yaml",
        swarm._compose_environment(profile, [], for_plan=True), "docker",
    )
    databases = [name for name in service if name.endswith("_authentik-postgresql")]
    if len(databases) != 1:
        raise swarm.DeployError("MCP migration requires one Authentik database service")
    listed = subprocess.check_output(
        ["docker", "ps", "-q", "--filter", f"label=com.docker.swarm.service.name={databases[0]}"],
        text=True, timeout=20,
    ).splitlines()
    if len(listed) != 1 or not re.fullmatch(r"[a-f0-9]{12,64}", listed[0]):
        raise swarm.DeployError("MCP migration must run on the Authentik database node")
    shell = (
        'export PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"; test -n "$PGPASSWORD"; '
        'exec psql -X -qAt -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1'
    )
    result = subprocess.run(["docker", "exec", "-i", listed[0], "sh", "-ec", shell],
                            input=statement, text=True, capture_output=True, timeout=75, check=False)
    if result.returncode:
        raise swarm.DeployError("Authentik MCP transaction rejected; review attributes and concurrent edits")
    return result.stdout.strip()


def _attributes() -> str:
    return "ARRAY[" + ",".join("'" + key + "'" for key in MCP_KEYS) + "]"


def _read_users(profile: dict, member_ids: set[int]) -> list[dict]:
    members = "ARRAY[" + ",".join(str(pk) for pk in sorted(member_ids)) + "]::integer[]"
    result = json.loads(_psql(profile, f"""
        SELECT coalesce(jsonb_agg(jsonb_build_object(
            'pk', u.id, 'uuid', u.uuid, 'username', u.username, 'is_active', u.is_active,
            'attributes', coalesce((SELECT jsonb_object_agg(key, value)
                        FROM jsonb_each(u.attributes) WHERE key = ANY({_attributes()})), '{{}}')
        ) ORDER BY u.id), '[]')
        FROM authentik_core_user u
        WHERE u.username = 'ai-stand'
           OR (u.is_active AND u.id = ANY({members}) AND u.attributes ?| {_attributes()});
    """))
    if not isinstance(result, list):
        raise swarm.DeployError("invalid Authentik MCP inventory")
    return result


def _write_users(profile: dict, changes: list[dict], *, rollback: bool = False) -> None:
    encoded = base64.b64encode(json.dumps(changes, ensure_ascii=False).encode()).decode("ascii")
    expected, desired = ("after", "before") if rollback else ("before", "after")
    # FOR UPDATE serializes concurrent writers, including API transactions.
    # Preserve unrelated fields even when those fields changed after the plan.
    _psql(profile, f"""
        BEGIN;
        SET LOCAL lock_timeout = '10s';
        DO $migration$
        DECLARE change jsonb; current_user_row authentik_core_user%ROWTYPE; current_mcp jsonb;
        BEGIN
            FOR change IN SELECT value FROM jsonb_array_elements(
                convert_from(decode('{encoded}', 'base64'), 'UTF8')::jsonb)
            LOOP
                SELECT * INTO STRICT current_user_row FROM authentik_core_user
                WHERE id = (change->>'pk')::int AND uuid = (change->>'uuid')::uuid FOR UPDATE;
                SELECT coalesce(jsonb_object_agg(key, value), '{{}}') INTO current_mcp
                FROM jsonb_each(current_user_row.attributes) WHERE key = ANY({_attributes()});
                IF current_mcp = change->'{desired}' AND {str(rollback).lower()} THEN
                    CONTINUE;
                END IF;
                IF current_user_row.username <> change->>'username' OR current_mcp <> change->'{expected}' THEN
                    RAISE EXCEPTION 'MCP attributes changed concurrently';
                END IF;
                UPDATE authentik_core_user
                SET attributes = (current_user_row.attributes - {_attributes()}) || (change->'{desired}')
                WHERE id = current_user_row.id;
            END LOOP;
        END $migration$;
        COMMIT;
    """)


def _changes(profile: dict) -> tuple[dict, list[dict]]:
    kinds = sorted(swarm._enabled_mcp_kinds(profile))
    if not kinds:
        raise swarm.DeployError("MCP migration requires at least one enabled type")
    secret = Path(profile["storage"]["root"]) / "_secrets" / f"{kinds[0]}-mcp-reconsiler-authentik-token"
    auth = Authentik(Settings(f"https://{profile['domains']['authentik']}", secret))
    authentik_owner = auth.service_account()
    members = {user["pk"] for user in auth.ai_users()}
    if any(type(pk) is not int or pk <= 0 for pk in members):
        raise swarm.DeployError("invalid active Authentik MCP membership")
    rows = _read_users(profile, members)
    accounts = [row for row in rows if row["username"] == "ai-stand"]
    if (len(accounts) != 1 or not accounts[0]["is_active"]
            or accounts[0]["uuid"] != authentik_owner["uuid"]):
        raise swarm.DeployError("MCP migration requires one active ai-stand account")
    account = accounts[0]
    service, users = migrate_instance_attributes(account["attributes"],
                                                 [row for row in rows if row is not account])
    after = {row["pk"]: row["attributes"] for row in users}
    after[account["pk"]] = service
    changes = [
        {"pk": row["pk"], "uuid": row["uuid"], "username": row["username"],
         "before": row["attributes"], "after": after[row["pk"]]}
        for row in rows if row["pk"] in after and row["attributes"] != after[row["pk"]]
    ]
    return service["ai_stand_mcp"]["instances"], changes


def _service_names(profile: dict, kinds: list[str], instances: dict) -> tuple[list[str], list[str], list[str]]:
    stack = profile["stack"]
    legacy = [f"{stack}_{kind}-readonly-mcp" for kind in kinds]
    reconciles = [f"{stack}_{kind}-mcp-reconcile" for kind in kinds]
    candidates = [f"{stack}_{state.renderer.backend_service_name(value['kind'], key)}"
                  for key, value in instances.items() if value["kind"] in kinds]
    return legacy, reconciles, sorted(candidates)


def _scale(api, name: str, replicas: int, snapshot: dict) -> None:
    current = swarm._service_snapshot(api, [name]).get(name)
    if not current or current["id"] != snapshot["id"]:
        raise swarm.DeployError("MCP service identity changed during cutover")
    desired = copy.deepcopy(snapshot["spec"])
    desired["Mode"]["Replicated"]["Replicas"] = replicas
    if not swarm._stage_spec_difference_paths(desired, current["spec"]):
        return
    if swarm._stage_spec_difference_paths(snapshot["spec"], current["spec"]):
        raise swarm.DeployError("MCP ServiceSpec changed during cutover")
    api.update_service_spec(current["id"], current["version"], desired)


def _quiescent(api, snapshots: dict) -> None:
    deadline = time.monotonic() + 120
    while any(task.get("Status", {}).get("State") in TASK_ACTIVE for service in snapshots.values()
              for task in owner._tasks(api, service["id"])):
        if time.monotonic() >= deadline:
            raise swarm.DeployError("MCP tasks did not stop before the cutover")
        time.sleep(2)


def _backends_ready(api, snapshots: dict) -> None:
    deadline = time.monotonic() + 180
    while not all(any(task.get("DesiredState") == "running" and task.get("Status", {}).get("State") == "running"
                      for task in owner._tasks(api, service["id"])) for service in snapshots.values()
                  if service["spec"]["Mode"]["Replicated"]["Replicas"]):
        if time.monotonic() >= deadline:
            raise swarm.DeployError("legacy MCP tasks did not return after rollback")
        time.sleep(2)


def _wait_ack(profile: dict, root: Path, kinds: list[str], since: int) -> None:
    ack = Path(profile["storage"]["root"]).joinpath(*owner.ACK_MOUNT)
    manifests = {kind: state.owner_state(root, kind) for kind in kinds}
    deadline = time.monotonic() + 430
    while not all(state.owner_acknowledged(ack, kind, manifest, since=since)
                  for kind, manifest in manifests.items()):
        if time.monotonic() >= deadline:
            raise swarm.DeployError("Agentgateway did not confirm the requested MCP routes")
        time.sleep(5)


def _publish_owner(profile: dict, kind: str, api, lease) -> None:
    name = f"{kind}-mcp-reconcile"
    args = swarm.scope_arguments(["deploy", "--installation", profile["installation"],
                                  "--scope", "reconcile", "--reconcile-name", name])
    args.inventory_publication = True
    swarm._command_deploy_locked(args, profile, [swarm._reconcile_directory(name) / "compose.yaml"], api, lease)


def _backup_file(source: Path, target: Path) -> None:
    if source.is_symlink() or not source.is_file() or source.stat().st_mode & 0o007:
        raise swarm.DeployError("MCP migration backup source is not protected")
    descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with source.open("rb") as stream, os.fdopen(descriptor, "wb") as saved:
        shutil.copyfileobj(stream, saved)


def _restore(api, profile: dict, journal: dict, directory: Path) -> None:
    before = journal["before"]
    known = journal.get("postimages", {})
    reconcilers = {}
    for name in journal["owners"]:
        current = swarm._service_snapshot(api, [name]).get(name)
        if not current or current["id"] != before[name]["id"]:
            raise swarm.DeployError("MCP owner identity changed; backup retained")
        allowed = [before[name], known.get(name, before[name])]
        for spec in tuple(allowed):
            stopped = copy.deepcopy(spec)
            stopped["spec"]["Mode"]["Replicated"]["Replicas"] = 0
            allowed.append(stopped)
        if all(swarm._stage_spec_difference_paths(spec["spec"], current["spec"]) for spec in allowed):
            raise swarm.DeployError("MCP owner spec drifted; backup retained")
        _scale(api, name, 0, current)
        reconcilers[name] = current
    _quiescent(api, reconcilers)
    legacy = {name: before[name] for name in journal["legacy"] if name in before}
    for name, old in legacy.items():
        stopped = copy.deepcopy(old)
        stopped["spec"]["Mode"]["Replicated"]["Replicas"] = 0
        swarm._restore_service_specs(api, {name: old}, {name: stopped})
    _backends_ready(api, legacy)
    _write_users(profile, journal["attributes"], rollback=True)
    root = Path(profile["storage"]["root"]) / "readonly-mcp-data"
    if journal.get("owner_backup"):
        for kind in journal["kinds"]:
            current = state.owner_dir(root, kind)
            archived = directory / "owners" / kind
            # Retain candidate artifacts for diagnosis; restore exact old state.
            if current.exists():
                retained = directory / f"retained-{kind}-{time.time_ns()}"
                current.rename(retained)
            shutil.copytree(archived, current)
            state.sync_directory(current.parent)
    if journal.get("activated"):
        _wait_ack(profile, root, journal["kinds"], int(time.time()))
    for name in journal["candidates"]:
        current = swarm._service_snapshot(api, [name]).get(name)
        if current:
            if name not in known or current["id"] != known[name]["id"]:
                raise swarm.DeployError("unconfirmed MCP candidate identity; backup retained")
            _scale(api, name, 0, current)
    candidates = swarm._service_snapshot(api, journal["candidates"])
    _quiescent(api, candidates)
    for name, candidate in candidates.items():
        if candidate["id"] != known.get(name, {}).get("id") or candidate["spec"]["Mode"]["Replicated"]["Replicas"] != 0:
            raise swarm.DeployError("MCP candidate changed during rollback; backup retained")
        api.request("DELETE", f"/services/{candidate['id']}")
    for name, old in reconcilers.items():
        stopped = copy.deepcopy(old)
        stopped["spec"]["Mode"]["Replicated"]["Replicas"] = 0
        swarm._restore_service_specs(api, {name: before[name]}, {name: stopped})


def transition(api, profile: dict, lease, journal: dict, save, directory: Path) -> None:
    kinds = sorted(swarm._enabled_mcp_kinds(profile))
    root = Path(profile["storage"]["root"]) / "readonly-mcp-data"
    if not kinds or not state.split_active(root, kinds):
        raise swarm.DeployError("the existing MCP owner split is required for migration")
    instances, changes = _changes(profile)
    legacy, reconcilers, candidates = _service_names(profile, kinds, instances)
    print("MCP catalog " + ", ".join(f"{kind}={sum(v['kind'] == kind for v in instances.values())}"
                                     for kind in kinds), flush=True)
    if not changes:
        manifests = [state.owner_state(root, kind) for kind in kinds]
        if all(manifest["version"] == 8 for manifest in manifests):
            print("MCP instance migration unchanged", flush=True)
            return
        raise swarm.DeployError("MCP attributes already converted without a confirmed cutover")
    if any(value["kind"] not in kinds for value in instances.values()):
        raise swarm.DeployError("MCP catalog has an instance for a disabled type")
    if any(profile["servicePlacement"][f"{kind}-mcp"][f"{kind}-readonly-mcp"]["nodes"]
           != [profile["deploymentNode"]] for kind in kinds):
        raise swarm.DeployError("MCP cutover requires all current backend owners on the deployment node")
    gateway = api.inspect_service(f"{profile['stack']}_agentgateway-reconcile")
    if not gateway or not any(item.get("Source") == profile["deployment"]["sourcePath"]
                              for item in gateway["Spec"]["TaskTemplate"]["ContainerSpec"].get("Mounts", [])):
        raise swarm.DeployError("publish the compatible Agentgateway reconcile before MCP cutover")
    before = swarm._service_snapshot(api, legacy + reconcilers + candidates)
    if set(reconcilers) - before.keys() or set(candidates) & before.keys():
        raise swarm.DeployError("MCP cutover service inventory conflicts with existing services")
    journal["mcpTransition"] = {
        "kinds": kinds, "legacy": legacy, "owners": reconcilers, "candidates": candidates, "before": before,
        "attributes": changes, "postimages": {}, "activated": False, "owner_backup": False,
        "gateway": swarm._service_snapshot(api, [f"{profile['stack']}_agentgateway",
                                                 f"{profile['stack']}_agentgateway-reconcile"]),
    }
    data = journal["mcpTransition"]
    save()
    try:
        _backup_file(root.parent / "agentgateway-data" / "server" / "config.yaml", directory / "gateway-config.yaml")
        for name in reconcilers:
            _scale(api, name, 0, before[name])
        _quiescent(api, {name: before[name] for name in reconcilers})
        for kind in kinds:
            source = state.owner_dir(root, kind)
            state.protected_dir(source)
            if any(path.is_symlink() for path in source.rglob("*")):
                raise swarm.DeployError("MCP owner state contains an unexpected symlink")
            shutil.copytree(source, directory / "owners" / kind)
        # Keep the protected OAuth state and keys available for recovery.
        stores = [name for name in ("oauth-state", "oauth-state-keys") if (root / name).is_dir()]
        if stores:
            archive = directory / "oauth-state.tar"
            descriptor = os.open(archive, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                subprocess.run(["tar", "-C", str(root), "-cf", "-", "--", *stores],
                               stdout=output, stderr=subprocess.PIPE, timeout=150, check=True)
            subprocess.run(["tar", "-tf", str(archive)], stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=30, check=True)
        data["owner_backup"] = True
        save()
        _write_users(profile, changes)
        for kind in kinds:
            expected = tuple(name for name in candidates if name.startswith(f"{profile['stack']}_{kind}-readonly-mcp-"))
            try:
                owner.prepare_instance_backends(profile, kind, expected_names=expected)
            finally:
                postimages = swarm._service_snapshot(api, expected)
                for name, snapshot in postimages.items():
                    labels = snapshot["spec"].get("Labels", {})
                    if (labels.get(instance_backend.OWNER_LABEL) == kind
                            and labels.get("com.docker.stack.namespace") == profile["stack"]
                            and re.fullmatch(r"[a-f0-9]{32}", labels.get(instance_backend.CREATION_LABEL, ""))):
                        data["postimages"][name] = snapshot
                save()
        data["activated"] = True
        save()
        since = int(time.time()) - 1
        for kind in kinds:
            owner.activate_instance_catalog(profile, kind, retire_legacy=False)
        _wait_ack(profile, root, kinds, since)
        for name in legacy:
            if name in before:
                _scale(api, name, 0, before[name])
        _quiescent(api, {name: before[name] for name in legacy if name in before})
        for kind, name in zip(kinds, reconcilers, strict=True):
            _publish_owner(profile, kind, api, lease)
            data["postimages"].update(swarm._service_snapshot(api, [name]))
            save()
        print("MCP instance migration complete", flush=True)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError, KeyboardInterrupt):
        _restore(api, profile, data, directory)
        data["restored"] = True
        save()
        raise


def recover(api, profile: dict, journal: dict, directory: Path) -> None:
    transaction = journal.get("mcpTransition")
    if transaction and not transaction.get("restored"):
        _restore(api, profile, transaction, directory)
