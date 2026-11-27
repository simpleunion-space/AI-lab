"""Reconcile one MCP backend from Authentik and publish its ready registry."""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
import time
import urllib.parse
import urllib.request

from components.authentik.attributes import AttributeConfigurationError, resolve_block
from runtime.swarm import (DeployError, DockerEngineAPI, _restore_service_specs, _service_snapshot,
                    _stage_spec_difference_paths, read_profile)
from reconciles._shared import runtime

from . import instance_backend, last_good, state
from .backend_inputs import (Authentik, NoRedirect, Settings, authentik_signing_keys, connection_credential_secret_name,
                             oauth_state_key_secret_name, previous_connections_allowed, registry_secret_name)
from .connection_catalog import (ConnectionError, collect_instance_connections, collect_user_connections,
                                 secret_account, validate_instances, validate_shared_endpoints)

ROOT = Path(__file__).resolve().parents[3]
SECRET_ID = re.compile(r"^[a-z0-9]{12,64}$")
OWNER_LABEL = "ai-stand.mcp-owner"
ACK_MOUNT = ("ai-stand-data", "openclaw-tenants", "network-intents")
RUNNING_STATES = {"assigned", "accepted", "preparing", "ready", "starting", "running"}


@contextmanager
def owner_lock(kind: str):
    """Serialize deploy's backend stage and the matching installed owner."""
    state.selected_kinds((kind,))
    lock_path = Path("/run/lock") / f"ai-stand-{kind}-mcp.lock"
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb") as lock:
        info = os.fstat(lock.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise state.OwnerStateError("unsafe_mcp_owner_lock")
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def engine() -> DockerEngineAPI:
    return DockerEngineAPI("unix:///var/run/docker.sock")


def _tasks(api: DockerEngineAPI, service_id: str) -> list[dict]:
    filters = urllib.parse.urlencode({"filters": json.dumps({"service": [service_id]})})
    tasks = api.request("GET", "/tasks?" + filters)
    if not isinstance(tasks, list) or not all(isinstance(task, dict) for task in tasks):
        raise state.OwnerStateError("invalid_mcp_task_inventory")
    return tasks


def _root(profile: dict) -> Path:
    return Path(profile["storage"]["root"]) / "readonly-mcp-data"


def _assert_owner_enabled(api: DockerEngineAPI, profile: dict, kind: str) -> None:
    enabled = state.selected_kinds(name.removesuffix("-mcp") for name in profile["components"]
                                  if name.endswith("-mcp"))
    if kind not in enabled or not state.split_active(_root(profile), enabled):
        raise state.OwnerStateError("mcp_owner_not_active")
    legacy = api.inspect_service(f"{profile['stack']}_mcp-reconcile")
    if legacy is not None:
        spec = legacy.get("Spec", {})
        labels = spec.get("Labels") or {}
        mode = spec.get("Mode", {}).get("Replicated", {})
        if (labels.get("com.docker.stack.namespace") != profile["stack"]
                or labels.get("ai-stand.reconcile") != "mcp-reconcile"
                or type(mode.get("Replicas")) is not int or mode["Replicas"] != 0
                or any(task.get("DesiredState") == "running" or task.get("Status", {}).get("State") in RUNNING_STATES
                       for task in _tasks(api, legacy["ID"]))):
            raise state.OwnerStateError("legacy_mcp_writer_is_active")


def _owned_secret(kind: str, name: str) -> bool:
    return (isinstance(name, str) and len(name) <= 64 and (
        re.fullmatch(rf"ai-stand-mcp-{kind}-(?:internal-v1|registry-[0-9a-f]{{31}}|jwks-[0-9a-f]{{32}}"
                     rf"|internal-[0-9a-f]{{16}}-v1|reg-[0-9a-f]{{16}}-[0-9a-f]{{19}}"
                     rf"|[0-9a-f]{{8}}-[0-9a-f]{{8}}-v[0-9]+-[0-9a-f]{{18}})", name)
        or re.fullmatch(rf"ai-stand-mcp-state-{kind}-[0-9a-f]{{8}}-[0-9a-f]{{8}}-v1", name)
    ))


def _secret_info(api: DockerEngineAPI, name: str) -> dict | None:
    query = urllib.parse.urlencode({"filters": json.dumps({"name": [name]})})
    found = api.request("GET", "/secrets?" + query)
    if not isinstance(found, list):
        raise state.OwnerStateError("invalid_mcp_secret_inventory")
    rows = [item for item in found if isinstance(item, dict) and item.get("Spec", {}).get("Name") == name]
    if not rows:
        return None
    if len(rows) != 1 or not SECRET_ID.fullmatch(str(rows[0].get("ID"))):
        raise state.OwnerStateError("invalid_mcp_secret_identity")
    return rows[0]


def _ensure_secret(api: DockerEngineAPI, kind: str, name: str, value: bytes) -> None:
    if not _owned_secret(kind, name):
        raise state.OwnerStateError("mcp_secret_ownership_conflict")
    labels = {OWNER_LABEL: kind}
    if re.fullmatch(rf"ai-stand-mcp-{kind}-internal-[0-9a-f]{{16}}-v1", name):
        labels["ai-stand.mcp-token-fingerprint"] = hashlib.sha256(value).hexdigest()
    existing = _secret_info(api, name)
    if existing is not None:
        current_labels = existing["Spec"].get("Labels") or {}
        if current_labels.get(OWNER_LABEL) not in (None, kind):
            raise state.OwnerStateError("mcp_secret_ownership_conflict")
        if len(labels) > 1 and any(current_labels.get(key) != value for key, value in labels.items()):
            raise state.OwnerStateError("mcp_instance_internal_token_state_conflict")
        # Legacy Secrets with the same content-addressed name are reused.
        return
    created = api.request("POST", "/secrets/create", {
        "Name": name, "Labels": labels, "Data": base64.b64encode(value).decode("ascii"),
    })
    if not isinstance(created, dict) or not SECRET_ID.fullmatch(str(created.get("ID"))):
        raise state.OwnerStateError("mcp_secret_creation_unverified")


def _policy_only(attributes: dict, kind: str) -> tuple[dict, dict, list[str], bool]:
    block = resolve_block(attributes, "mcp", "service")
    endpoints = block.get("shared_endpoints")
    if endpoints is None:
        endpoints = {}
    allowed = block.get("allowed_types", list(state.KINDS))
    personal = block.get("personal_connections", True)
    if (not isinstance(endpoints, dict) or set(endpoints) - set(state.KINDS)
            or not isinstance(allowed, list) or any(v not in state.KINDS for v in allowed)
            or len(allowed) != len(set(allowed)) or type(personal) is not bool):
        raise state.OwnerStateError("invalid_mcp_service_policy")
    allowed = [kind] if kind in allowed else []
    shared = validate_shared_endpoints({kind: endpoints[kind]} if kind in endpoints and allowed else {})
    scoped = {"version": 1, "allowed_types": allowed, "shared_endpoints": shared, "personal_connections": personal}
    return scoped, shared, allowed, personal


def _oauth_state(root: Path, kind: str, slug: str, connection_id: str, uid: int = 10000, gid: int = 20000) -> bytes:
    if not re.fullmatch(r"u-[a-f0-9]{23}", slug) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", connection_id):
        raise state.OwnerStateError("unsafe_mcp_oauth_state_path")
    directory = root / "oauth-state" / kind / slug / connection_id
    if any(part.is_symlink() for part in (directory, *directory.parents)):
        raise state.OwnerStateError("unsafe_mcp_oauth_state_directory")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    owner = directory.stat()
    if (owner.st_uid, owner.st_gid) != (uid, gid):
        os.chown(directory, uid, gid)
    if stat.S_IMODE(owner.st_mode) != 0o700:
        os.chmod(directory, 0o700)
    keys = root / "oauth-state-keys"
    state.protected_dir(keys, create=True)
    marker = hashlib.sha256(connection_id.encode()).hexdigest()[:8]
    path = keys / f"{kind}-{slug[2:10]}-{marker}.key"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        value = base64.b64encode(secrets.token_bytes(32))
        fd, temporary = tempfile.mkstemp(prefix=f".{kind}-oauth-key-", dir=keys)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(value + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.link(temporary, path, follow_symlinks=False)
            Path(temporary).unlink()
            state.sync_directory(keys)
        finally:
            Path(temporary).unlink(missing_ok=True)
        return value
    with os.fdopen(descriptor, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_gid != 0
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1):
            raise state.OwnerStateError("invalid_mcp_oauth_state_key")
        value = handle.read(256).strip()
    if len(base64.b64decode(value, validate=True)) != 32:
        raise state.OwnerStateError("invalid_mcp_oauth_state_key")
    return value


def _current_owner(root: Path, kind: str) -> tuple[dict | None, dict | None]:
    dest = state.prepare_owner_dir(root, kind)
    for published, snapshot_path in ((True, dest / "last-good.json"),
                                     (False, dest / "pending-last-good.json")):
        try:
            manifest = state.owner_state(root, kind, published)
        except FileNotFoundError:
            continue
        saved = last_good.read(snapshot_path)
        if saved is not None and saved["manifestPayloadSha256"] == state.manifest_payload_digest(manifest):
            return manifest, saved
        if published:
            # Crash after publication, before credential snapshot commit.
            pending = last_good.read(dest / "pending-last-good.json")
            if pending is not None and pending["manifestPayloadSha256"] == state.manifest_payload_digest(manifest):
                return manifest, pending
            raise state.OwnerStateError("mcp_last_good_not_bound")
    return None, None


def _authentik_client(profile: dict, kind: str) -> tuple[Settings, Authentik]:
    token = _root(profile).parent / "_secrets" / f"{kind}-mcp-reconsiler-authentik-token"
    settings = Settings(f"https://{profile['domains']['authentik']}", token)
    return settings, Authentik(settings)


def _instance_catalog(attributes: dict, kind: str) -> tuple[dict, dict, dict] | None:
    config = resolve_block(attributes, "mcp", "service")
    if config.get("version") != 2:
        return None
    available = validate_instances(config.get("instances"))
    allowed = config.get("allowed_types", list(state.KINDS))
    if (not isinstance(allowed, list) or not all(item in state.KINDS for item in allowed)
            or len(allowed) != len(set(allowed))):
        raise state.OwnerStateError("invalid_mcp_service_policy")
    instances = {key: value for key, value in available.items() if value["kind"] == kind and kind in allowed}
    return config, available, instances


def instance_backend_names(profile: dict, kind: str) -> tuple[str, ...] | None:
    _, authentik = _authentik_client(profile, kind)
    selected = _instance_catalog(authentik.service_account().get("attributes") or {}, kind)
    if selected is None:
        return None
    return tuple(instance_backend.service_name(profile, kind, instance_id) for instance_id in sorted(selected[2]))


def _read_owner_mapping(path: Path) -> dict:
    try:
        return state.read_private(path)
    except FileNotFoundError:
        return {}


def _instance_tokens(root: Path, kind: str, instances: dict) -> dict:
    # Keep these stable across a rollback of the active owner snapshots.
    path = root / "instance-token-keys" / f"{kind}.json"
    tokens = _read_owner_mapping(path)
    if any(not instance_backend.ID.fullmatch(key) or not isinstance(value, str)
           or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", value) for key, value in tokens.items()):
        raise state.OwnerStateError("invalid_mcp_instance_token_state")
    for instance_id in instances:
        if instance_id not in tokens:
            tokens[instance_id] = secrets.token_urlsafe(32)
    state.write_private(path, tokens)
    return {key: tokens[key] for key in instances}


def _instance_manifest(profile: dict, kind: str, authentik: Authentik, uid: str,
                       issuer: str, jwks_secret: str, pending: dict, previous: dict | None,
                       selected: tuple[dict, dict, dict]) -> tuple[dict, dict]:
    root = _root(profile)
    dest = state.owner_dir(root, kind)
    policy, available, instances = selected
    binding_path = dest / "instance-bindings.json"
    bindings = _read_owner_mapping(binding_path)
    retired = set(bindings) - set(available)
    for other in state.KINDS:
        if other != kind:
            historical = _read_owner_mapping(state.owner_dir(root, other) / "instance-bindings.json")
            if historical.keys() & instances.keys():
                raise state.OwnerStateError("mcp_instance_address_changed")
            retired.update(set(historical) - set(available))
    if any(not instance_backend.ID.fullmatch(key) or not isinstance(value, str)
           or not re.fullmatch(r"[a-f0-9]{64}", value) for key, value in bindings.items()):
        raise state.OwnerStateError("invalid_mcp_instance_binding_state")
    for instance_id, instance in instances.items():
        fingerprint = instance_backend.endpoint_fingerprint(instance)
        if bindings.get(instance_id, fingerprint) != fingerprint:
            raise state.OwnerStateError("mcp_instance_address_changed")
        bindings[instance_id] = fingerprint

    account_path = dest / "instance-account-bindings.json"
    account_bindings = _read_owner_mapping(account_path)
    if any(not re.fullmatch(r"[a-f0-9]{64}", key) or not isinstance(value, str)
           or not instance_backend.ID.fullmatch(value) for key, value in account_bindings.items()):
        raise state.OwnerStateError("invalid_mcp_instance_account_binding_state")
    old_users = {item["subject"]: item["services"].get(kind, {}) for item in (previous or {}).get("users", [])}
    accounts = {instance_id: [] for instance_id in instances}
    users, snapshot_users = [], {}
    storage = profile["storage"]
    for user in sorted(authentik.ai_users(), key=lambda item: item["uuid"].lower()):
        subject, owner_uid = user["uuid"].lower(), user.get("uid")
        if not isinstance(owner_uid, str) or not owner_uid:
            raise state.OwnerStateError("invalid_mcp_user_identity")
        slug = "u-" + hashlib.sha256(subject.encode("ascii")).hexdigest()[:23]
        try:
            entries = collect_instance_connections(user, slug, available, only_kind=kind, retired_instances=retired)[kind]
        except (ConnectionError, AttributeConfigurationError):
            entries = []
        configured, accepted = {}, []
        for connection in entries:
            instance_id, ident = connection["instanceId"], connection["connectionId"]
            if instance_id not in instances:
                continue
            account_identity = hashlib.sha256(f"{issuer}\0{subject}\0{ident}".encode("utf-8")).hexdigest()
            prior = old_users.get(subject, {}).get(ident, {})
            if (account_bindings.get(account_identity, instance_id) != instance_id
                    or prior.get("instanceId", instance_id) != instance_id):
                # The historical connection ID still carries this account's
                # OAuth-state path and cannot belong to another endpoint.
                continue
            account_bindings[account_identity] = instance_id
            credential = connection["credentialBytes"]
            fingerprint = hashlib.sha256(credential).hexdigest()[:32]
            old_version = prior.get("secretVersion", 0)
            version = old_version if prior.get("valueFingerprint") == fingerprint else old_version + 1
            credential_name = connection_credential_secret_name(kind, slug, ident, version, fingerprint)
            pending[credential_name] = credential
            record = {"instanceId": instance_id, "connectionId": ident, "displayName": connection["displayName"],
                      "targetName": prior.get("targetName", connection["targetName"]), "authMode": connection["authMode"],
                      "credentialSecret": credential_name, "secretVersion": version, "valueFingerprint": fingerprint}
            state_path = key_path = None
            if connection["authMode"] == "oauth-refresh-token":
                secret_name = oauth_state_key_secret_name(kind, slug, ident)
                pending[secret_name] = _oauth_state(root, kind, slug, ident, storage["uid"], storage["gid"])
                state_path = f"/var/lib/ai-stand/oauth-state/{kind}/{slug}/{ident}"
                key_path = f"/run/secrets/{secret_name}"
                record["tokenStateKeySecret"] = secret_name
            configured[ident] = record
            accepted.append(connection)
            accounts[instance_id].append(secret_account(
                connection, issuer, subject, f"/run/secrets/{credential_name}", state_path, key_path))
        users.append({"subject": subject, "slug": slug, "services": {kind: configured} if configured else {}})
        snapshot_users[subject] = {"uid": owner_uid, "connections": last_good.encode_connections({
            backend: accepted if backend == kind else [] for backend in state.KINDS})}

    tokens = _instance_tokens(root, kind, instances)
    backends = {}
    for instance_id, records in sorted(accounts.items()):
        registry = state.encode({"version": 1, "kind": kind, "accounts": sorted(
            records, key=lambda row: (row["issuer"], row["subject"], row["connectionId"]))})
        fingerprint = hashlib.sha256(registry).hexdigest()
        registry_name, internal_name = state.renderer.instance_secret_names(kind, instance_id, fingerprint)
        pending[registry_name] = registry
        pending[internal_name] = tokens[instance_id].encode("ascii")
        backends[instance_id] = {"registrySecret": registry_name, "internalTokenSecret": internal_name,
                                 "registryFingerprint": fingerprint, "accountCount": len(records)}
    manifest = {"version": 8, "users": users, "services": {kind: {"instances": backends}},
                "modelProviders": {"version": 3, "providers": []}, "oidcJwksSecret": jwks_secret}
    state.validate_manifest(manifest, (kind,))
    state.write_private(binding_path, bindings)
    state.write_private(account_path, account_bindings)
    snapshot = {"version": 1, "issuer": issuer, "serviceUid": uid,
                "manifestPayloadSha256": state.manifest_payload_digest(manifest),
                "mcp": {**policy, "instances": instances},
                "providers": {"keys": {}, "catalog": manifest["modelProviders"]}, "users": snapshot_users}
    return manifest, snapshot


def _prepare(profile: dict, kind: str, api: DockerEngineAPI) -> dict:
    root = _root(profile)
    dest = state.owner_dir(root, kind)
    previous, saved = _current_owner(root, kind)
    settings, authentik = _authentik_client(profile, kind)
    service = authentik.service_account()
    issuer = settings.authentik_address + "/application/o/agentgateway-mcp/"
    uid = service.get("uid")
    if not isinstance(uid, str) or not uid:
        raise state.OwnerStateError("missing_mcp_profile_identity")
    if saved and (saved["issuer"] != issuer or saved["serviceUid"] != uid):
        raise state.OwnerStateError("mcp_profile_identity_conflict")
    attributes = service.get("attributes") or {}
    raw_mcp = attributes.get("ai_stand_mcp")
    per_instance = (isinstance(raw_mcp, dict) and raw_mcp.get("version") == 2) or (saved and saved["mcp"].get("version") == 2)
    jwks = authentik_signing_keys(settings, issuer)
    jwks_fingerprint = hashlib.sha256(jwks).hexdigest()[:32]
    old_jwks = f"ai-stand-mcp-oidc-jwks-{jwks_fingerprint}"
    if previous and previous["oidcJwksSecret"] == old_jwks and _secret_info(api, old_jwks):
        jwks_secret = old_jwks
        pending = {}
    else:
        jwks_secret = f"ai-stand-mcp-{kind}-jwks-{jwks_fingerprint}"
        pending = {jwks_secret: jwks}

    if per_instance:
        selected = _instance_catalog(attributes, kind)
        if selected is None:
            raise state.OwnerStateError("mcp_instance_catalog_cannot_downgrade")
        manifest, next_snapshot = _instance_manifest(
            profile, kind, authentik, uid, issuer, jwks_secret, pending, previous, selected)
        _persist_pending(api, root, kind, dest, manifest, next_snapshot, pending)
        return manifest
    try:
        policy, shared, allowed, personal = _policy_only(attributes, kind)
    except (AttributeConfigurationError, ConnectionError, state.OwnerStateError):
        if not saved:
            raise state.OwnerStateError("invalid_mcp_policy_no_previous_snapshot") from None
        policy, shared, allowed, personal = _policy_only({"ai_stand_mcp": saved["mcp"]}, kind)
    old_users = {item["subject"]: item["services"].get(kind, {}) for item in (previous or {}).get("users", [])}
    users = []
    snapshot_users = {}
    accounts = []
    for user in sorted(authentik.ai_users(), key=lambda item: item["uuid"].lower()):
        subject = user["uuid"].lower()
        slug = "u-" + hashlib.sha256(subject.encode("ascii")).hexdigest()[:23]
        try:
            connections = collect_user_connections(user, slug, shared, only_kind=kind)
        except ConnectionError:
            prior = last_good.owner_connections(saved, issuer, subject, user.get("uid"))
            connections = previous_connections_allowed(prior or {}, shared, allowed, personal)
        entries = [item for item in connections[kind] if kind in allowed
                   and (personal or item["connectionId"] == "shared")]
        owner_uid = user.get("uid")
        if not isinstance(owner_uid, str) or not owner_uid:
            raise state.OwnerStateError("invalid_mcp_user_identity")
        snapshot_users[subject] = {"uid": owner_uid, "connections": last_good.encode_connections({
            backend: entries if backend == kind else [] for backend in state.KINDS})}
        configured = {}
        for connection in entries:
            ident = connection["connectionId"]
            credential = connection["credentialBytes"]
            fingerprint = hashlib.sha256(credential).hexdigest()[:32]
            prior = old_users.get(subject, {}).get(ident, {})
            old_version = prior.get("secretVersion", 0)
            version = old_version if prior.get("valueFingerprint") == fingerprint else old_version + 1
            credential_name = connection_credential_secret_name(kind, slug, ident, version, fingerprint)
            pending[credential_name] = credential
            record = {"connectionId": ident, "displayName": connection["displayName"],
                      "targetName": connection["targetName"], "authMode": connection["authMode"],
                      "credentialSecret": credential_name, "secretVersion": version, "valueFingerprint": fingerprint}
            state_path = key_path = None
            if connection["authMode"] == "oauth-refresh-token":
                secret_name = oauth_state_key_secret_name(kind, slug, ident)
                pending[secret_name] = _oauth_state(root, kind, slug, ident)
                state_path = f"/var/lib/ai-stand/oauth-state/{kind}/{slug}/{ident}"
                key_path = f"/run/secrets/{secret_name}"
                record["tokenStateKeySecret"] = secret_name
            configured[ident] = record
            accounts.append(secret_account(connection, issuer, subject, f"/run/secrets/{credential_name}",
                                           state_path, key_path))
        users.append({"subject": subject, "slug": slug, "services": {kind: configured} if configured else {}})

    registry = (json.dumps({"version": 1, "kind": kind, "accounts": sorted(
        accounts, key=lambda item: (item["issuer"], item["subject"], item["connectionId"]))},
        sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    fingerprint = hashlib.sha256(registry).hexdigest()
    registry_name = registry_secret_name(kind, fingerprint)
    pending[registry_name] = registry
    internal_name = f"ai-stand-mcp-{kind}-internal-v1"
    if _secret_info(api, internal_name) is None:
        pending[internal_name] = secrets.token_urlsafe(32).encode("ascii")
    manifest = {"version": 7, "users": users, "services": {kind: {
                    "registrySecret": registry_name, "internalTokenSecret": internal_name,
                    "registryFingerprint": fingerprint, "accountCount": len(accounts)}},
                "modelProviders": {"version": 3, "providers": []}, "oidcJwksSecret": jwks_secret}
    state.validate_manifest(manifest, (kind,))
    next_snapshot = {
        "version": 1, "issuer": issuer, "serviceUid": uid, "manifestPayloadSha256": state.manifest_payload_digest(manifest),
        "mcp": policy, "providers": {"keys": {}, "catalog": manifest["modelProviders"]}, "users": snapshot_users,
    }
    _persist_pending(api, root, kind, dest, manifest, next_snapshot, pending)
    return manifest


def _persist_pending(api, root, kind, dest, manifest, next_snapshot, pending) -> None:
    last_good.serialize(next_snapshot)
    for name, value in pending.items():
        _ensure_secret(api, kind, name, value)
    last_good.write(dest / "pending-last-good.json", next_snapshot)
    state.write_owner(root, kind, manifest, published=False)


def prepare(profile: dict, kind: str) -> dict:
    """Generate registry inputs without updating Swarm backends or publishing routes."""
    api = engine()
    _assert_owner_enabled(api, profile, kind)
    if (state.owner_dir(_root(profile), kind) / "backend-update.json").exists():
        raise state.OwnerStateError("mcp_backend_update_requires_recovery")
    if f"{kind}-mcp" in profile.get("localMcpImages", {}) and instance_backend_names(profile, kind) is None:
        raise state.OwnerStateError("local_mcp_image_requires_instance_catalog")
    return _prepare(profile, kind, api)


def _pending_snapshot(profile: dict, kind: str, manifest: dict) -> dict:
    dest = state.owner_dir(_root(profile), kind)
    pending = last_good.read(dest / "pending-last-good.json")
    if pending is None or pending["manifestPayloadSha256"] != state.manifest_payload_digest(manifest):
        raise state.OwnerStateError("mcp_prepared_snapshot_not_bound")
    return pending


def _apply_instance_backends(api: DockerEngineAPI, profile: dict, kind: str, manifest: dict, *,
                             host: bool, expected_names: tuple[str, ...] | None = None) -> None:
    root = _root(profile)
    dest = state.owner_dir(root, kind)
    journal = dest / "instance-update.json"
    if journal.exists() or journal.is_symlink():
        instance_backend.recover(api, journal, profile, kind)
    pending = _pending_snapshot(profile, kind, manifest)
    instances = pending["mcp"]["instances"]
    names = {instance_backend.service_name(profile, kind, instance_id) for instance_id in instances}
    if expected_names is not None and set(expected_names) != names:
        raise state.OwnerStateError("mcp_instance_catalog_changed_during_preparation")
    if not instances:
        return
    tokens = _instance_tokens(root, kind, instances)
    node_id, network, constraints = instance_backend.placement(api, profile, kind)
    ref, image_id = instance_backend.image(api, profile, kind)
    for instance_id, instance in sorted(instances.items()):
        desired = instance_backend.spec(profile, kind, instance_id, instance, pending["issuer"], manifest, root,
                                        ref, network, constraints, lambda name: _secret_info(api, name))
        target = instance_backend.alias(kind, instance_id)
        token = tokens[instance_id]
        instance_backend.converge(
            api, profile, kind, instance_id, desired,
            lambda service_id: instance_backend.wait_ready(api, service_id, node_id, target, image_id, token, host=host),
            journal,
        )


def prepare_instance_backends(profile: dict, kind: str, *, expected_names: tuple[str, ...] | None = None) -> dict:
    """Stage ready backends from the manager without changing the routed catalog."""
    api = engine()
    with owner_lock(kind):
        _assert_owner_enabled(api, profile, kind)
        if instance_backend_names(profile, kind) is None:
            raise state.OwnerStateError("mcp_instance_catalog_required")
        manifest = _prepare(profile, kind, api)
        if manifest["version"] != 8:
            raise state.OwnerStateError("mcp_instance_catalog_changed_during_preparation")
        _apply_instance_backends(api, profile, kind, manifest, host=True, expected_names=expected_names)
        return manifest


def activate_instance_catalog(profile: dict, kind: str, *, retire_legacy: bool = False) -> dict:
    """Attest the freshly staged backends before exposing them to the Gateway."""
    if retire_legacy:
        raise state.OwnerStateError("mcp_legacy_retirement_requires_cutover")
    with owner_lock(kind):
        return _run_once(profile, kind, host=True, require_instances=True)


def _secret_names(manifest: dict, kind: str) -> set[str]:
    service = manifest["services"][kind]
    result = {manifest["oidcJwksSecret"], service["registrySecret"], service["internalTokenSecret"]}
    for user in manifest["users"]:
        for record in user["services"].get(kind, {}).values():
            result.add(record["credentialSecret"])
            if "tokenStateKeySecret" in record:
                result.add(record["tokenStateKeySecret"])
    return result


def _managed_secret(kind: str, name: str) -> bool:
    return _owned_secret(kind, name) or (isinstance(name, str)
                                       and bool(re.fullmatch(r"ai-stand-mcp-oidc-jwks-[0-9a-f]{32}", name)))


def _backend_postimage(api: DockerEngineAPI, spec: dict, kind: str, manifest: dict, root: Path) -> dict:
    desired = copy.deepcopy(spec)
    container = desired["TaskTemplate"]["ContainerSpec"]
    managed = manifest["services"][kind]
    environment = {
        "MCP_ACCOUNT_REGISTRY_FILE": f"/run/secrets/{managed['registrySecret']}",
        "MCP_INTERNAL_TOKEN_FILE": f"/run/secrets/{managed['internalTokenSecret']}",
        "MCP_OIDC_JWKS_FILE": f"/run/secrets/{manifest['oidcJwksSecret']}",
    }
    old_env = container.get("Env", [])
    if not all(isinstance(item, str) and "=" in item for item in old_env):
        raise state.OwnerStateError("invalid_mcp_backend_environment")
    for key, value in environment.items():
        matching = [index for index, item in enumerate(old_env) if item.split("=", 1)[0] == key]
        if len(matching) != 1:
            raise state.OwnerStateError("invalid_mcp_backend_environment")
        old_env[matching[0]] = f"{key}={value}"

    refs = container.get("Secrets", [])
    desired_names = _secret_names(manifest, kind)
    retained = [ref for ref in refs if not _managed_secret(kind, ref.get("SecretName"))]
    if any(str(record.get("SecretName", "")).startswith("ai-stand-mcp-") for record in retained):
        raise state.OwnerStateError("mcp_backend_contains_foreign_secret")
    pinned = {}
    for name in sorted(desired_names):
        old_ref = next((item for item in refs if item.get("SecretName") == name), None)
        info = _secret_info(api, name)
        if info is None:
            raise state.OwnerStateError("mcp_backend_secret_unavailable")
        identity = {"SecretID": info["ID"], "SecretName": name,
                    "File": {"Name": name, "UID": "0", "GID": "0", "Mode": 0o444}}
        if old_ref == identity:
            pinned[name] = old_ref
        else:
            pinned[name] = identity
    current = [item.get("SecretName") for item in refs if _managed_secret(kind, item.get("SecretName"))]
    if len(current) != len(set(current)):
        raise state.OwnerStateError("duplicate_mcp_backend_secret")
    if not (set(current) == desired_names and all(ref == pinned[ref["SecretName"]]
            for ref in refs if ref.get("SecretName") in pinned)):
        container["Secrets"] = retained + list(pinned.values())

    prefix = f"/var/lib/ai-stand/oauth-state/{kind}/"
    mounts = container.get("Mounts", [])
    expected = {}
    for user in manifest["users"]:
        for key, record in user["services"].get(kind, {}).items():
            if record.get("tokenStateKeySecret"):
                target = f"{prefix}{user['slug']}/{key}"
                source = root / "oauth-state" / kind / user["slug"] / key
                expected[target] = {"Type": "bind", "Source": str(source), "Target": target}
    current_mounts = {item["Target"]: item for item in mounts if item.get("Target", "").startswith(prefix)}
    for mount in mounts:
        target = mount.get("Target", "")
        if target.startswith("/var/lib/ai-stand/oauth-state/") and not target.startswith(prefix):
            raise state.OwnerStateError("mcp_backend_contains_foreign_oauth_state")
    if (set(expected) != set(current_mounts) or any(
            item.get("Type") != "bind" or item.get("Source") != expected[key]["Source"] or item.get("ReadOnly", False)
            for key, item in current_mounts.items() if key in expected)):
        container["Mounts"] = [item for item in mounts if not item.get("Target", "").startswith(prefix)] + list(expected.values())
        if not container["Mounts"]:
            container.pop("Mounts")
    return desired


def _wait_ready(api: DockerEngineAPI, service_id: str, node_id: str, kind: str, timeout: int = 240) -> None:
    deadline = time.monotonic() + timeout
    probe_url = f"http://{kind}-readonly-mcp:8080/healthz"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    while time.monotonic() < deadline:
        tasks = _tasks(api, service_id)
        active = [task for task in tasks if task.get("DesiredState") == "running"]
        draining = any(task.get("DesiredState") != "running" and task.get("Status", {}).get("State") == "running"
                       for task in tasks)
        if (not draining and len(active) == 1 and active[0].get("NodeID") == node_id
                and active[0].get("Status", {}).get("State") == "running"):
            try:
                # The chiseled runtime images do not contain a shell.
                # Validate exact Swarm placement and process health here.
                # The independent component check tests authenticated /readyz.
                with opener.open(probe_url, timeout=5) as response:
                    health = json.loads(response.read(4096))
                if isinstance(health, dict) and health.get("status") == "ok":
                    return
            except (OSError, ValueError):
                pass
        time.sleep(2)
    raise state.OwnerStateError("mcp_backend_readiness_timeout")


def _apply_backend(api: DockerEngineAPI, profile: dict, kind: str, manifest: dict) -> None:
    root = _root(profile)
    stack = profile["stack"]
    name = f"{stack}_{kind}-readonly-mcp"
    backend = _service_snapshot(api, [name]).get(name)
    node_id = api.request("GET", "/info").get("Swarm", {}).get("NodeID")
    if not backend or not isinstance(node_id, str) or not node_id:
        raise state.OwnerStateError("mcp_backend_not_deployed")
    spec = backend["spec"]
    if (spec.get("Labels", {}).get("com.docker.stack.namespace") != stack
            or spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 1
            or f"MCP_ACCOUNT_REGISTRY_KIND={kind}" not in spec.get("TaskTemplate", {}).get("ContainerSpec", {}).get("Env", [])):
        raise state.OwnerStateError("mcp_backend_ownership_conflict")
    desired = _backend_postimage(api, spec, kind, manifest, root)
    if desired == spec:
        _wait_ready(api, backend["id"], node_id, kind)
        return
    journal = state.owner_dir(root, kind) / "backend-update.json"
    if journal.exists() or journal.is_symlink():
        raise state.OwnerStateError("mcp_backend_update_requires_recovery")
    state.write_private(journal, {"version": 1, "before": backend, "desired": desired})
    api.update_service_spec(backend["id"], backend["version"], desired)
    deployed = _service_snapshot(api, [name]).get(name)
    if not deployed or deployed["id"] != backend["id"] or _stage_spec_difference_paths(desired, deployed["spec"]):
        raise state.OwnerStateError("mcp_backend_identity_changed_during_update")
    try:
        _wait_ready(api, backend["id"], node_id, kind)
    except (DeployError, OSError, state.OwnerStateError):
        _restore_service_specs(api, {name: backend}, {name: deployed})
        _wait_ready(api, backend["id"], node_id, kind)
        raise
    finally:
        live = _service_snapshot(api, [name]).get(name)
        if live and live["id"] == backend["id"] and (live["spec"] == spec or live["spec"] == deployed["spec"]):
            journal.unlink()
            state.sync_directory(journal.parent)


def _status(profile: dict, kind: str, result: str, reason: str | None = None) -> None:
    root = _root(profile)
    try:
        manifest = state.owner_state(root, kind)
    except FileNotFoundError:
        manifest = None
    state.write_private(state.owner_dir(root, kind) / "status.json", {
        "version": 1, "kind": kind, "status": result, "reason": reason, "checkedAt": int(time.time()),
        "publishedSha256": state.manifest_payload_digest(manifest) if manifest is not None else None,
        "gatewayAcknowledged": (state.owner_acknowledged(root.parent.joinpath(*ACK_MOUNT), kind, manifest)
                                if manifest is not None else False),
    })


def _retire_previous(api: DockerEngineAPI, profile: dict, kind: str,
                     previous: dict | None, manifest: dict) -> None:
    """Retire only superseded owner Secrets after the Gateway postimage is confirmed."""
    root = _root(profile)
    path = state.owner_dir(root, kind) / "retired.json"
    try:
        retired = state.read_private(path)
    except FileNotFoundError:
        retired = {}
    if any(not _owned_secret(kind, name) or type(created) is not int or created <= 0
           for name, created in retired.items()):
        raise state.OwnerStateError("invalid_mcp_retired_secret_inventory")
    active_names = _secret_names(manifest, kind)
    for name in active_names:
        retired.pop(name, None)
    if previous is not None:
        for name in _secret_names(previous, kind) - active_names:
            if _owned_secret(kind, name) and not name.startswith(f"ai-stand-mcp-state-{kind}-"):
                retired.setdefault(name, int(time.time()))
    if retired and state.owner_acknowledged(root.parent.joinpath(*ACK_MOUNT), kind, manifest,
                                             since=max(retired.values())):
        for name in list(retired):
            live = _secret_info(api, name)
            if live is None:
                retired.pop(name)
            elif (live["Spec"].get("Labels") or {}).get(OWNER_LABEL) == kind:
                # Docker refuses to remove a Secret still used by another
                # running task; retry it without disturbing the owner state.
                try:
                    api.request("DELETE", "/secrets/" + live["ID"])
                except DeployError as error:
                    if not any(f"HTTP {status}" in str(error) for status in (400, 409)):
                        raise
                else:
                    retired.pop(name)
            else:
                # Legacy release rollback can still refer to these Secrets.
                retired.pop(name)
    if retired or path.exists():
        state.write_private(path, retired)


def _run_once(profile: dict, kind: str, *, host: bool = False, require_instances: bool = False) -> dict:
    api = engine()
    _assert_owner_enabled(api, profile, kind)
    root = _root(profile)
    dest = state.owner_dir(root, kind)
    journal = dest / "backend-update.json"
    if journal.exists() or journal.is_symlink():
        _recover_backend(api, profile, kind, journal)
    try:
        previous = state.owner_state(root, kind)
    except FileNotFoundError:
        previous = None
    manifest = _prepare(profile, kind, api)
    using_instances = manifest["version"] == 8
    if require_instances and not using_instances:
        raise state.OwnerStateError("mcp_instance_catalog_required")
    pending = _pending_snapshot(profile, kind, manifest)
    if using_instances:
        _apply_instance_backends(api, profile, kind, manifest, host=host)
    else:
        _apply_backend(api, profile, kind, manifest)
    state.write_owner(root, kind, manifest, published=True)
    last_good.write(dest / "last-good.json", pending)
    if using_instances:
        # A previous ACK cannot authorize retirement after a catalog change:
        # it identifies the exact manifest with this instance absent.
        if state.owner_acknowledged(root.parent.joinpath(*ACK_MOUNT), kind, manifest):
            instance_backend.retire(api, profile, kind, set(manifest["services"][kind]["instances"]),
                                    dest / "instance-update.json")
    else:
        _retire_previous(api, profile, kind, previous, manifest)
    _status(profile, kind, "ready")
    return manifest


def _recover_backend(api: DockerEngineAPI, profile: dict, kind: str, journal: Path) -> None:
    data = state.read_private(journal)
    name = f"{profile['stack']}_{kind}-readonly-mcp"
    before, desired = data.get("before"), data.get("desired")
    if (data.get("version") != 1 or not isinstance(before, dict) or not isinstance(desired, dict)
            or before.get("spec", {}).get("Name") != name or desired.get("Name") != name):
        raise state.OwnerStateError("invalid_mcp_backend_update_journal")
    live = _service_snapshot(api, [name]).get(name)
    if (not live or live["id"] != before.get("id") or (
            _stage_spec_difference_paths(before["spec"], live["spec"]) and _stage_spec_difference_paths(desired, live["spec"]))):
        raise state.OwnerStateError("mcp_backend_cannot_verify_recovery")
    if _stage_spec_difference_paths(before["spec"], live["spec"]):
        _restore_service_specs(api, {name: before}, {name: live})
    journal.unlink()
    state.sync_directory(journal.parent)


def main(kind: str) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--prepare", action="store_true")
    action.add_argument("--once", action="store_true")
    parser.add_argument("--installation", default=os.environ.get("AI_STAND_INSTALLATION"))
    parser.add_argument("--storage-root", type=Path)
    args = parser.parse_args()
    if not isinstance(args.installation, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,100}", args.installation):
        parser.error("invalid installation")
    profile = read_profile(ROOT / "deployment.json")
    if profile.get("installation") != args.installation:
        parser.error("release configuration does not match the selected installation")
    if args.storage_root is not None and args.storage_root != _root(profile).parent:
        parser.error("storage root does not match the installation profile")
    if args.prepare or args.once:
        with owner_lock(kind):
            try:
                if args.prepare:
                    prepare(profile, kind)
                else:
                    _run_once(profile, kind)
            except (DeployError, OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
                if isinstance(error, state.OwnerStateError) and re.fullmatch(r"[a-z0-9_]{1,100}", str(error)):
                    reason = str(error)
                else:
                    reason = "mcp_owner_operation_failed"
                if args.once:
                    try:
                        _status(profile, kind, "failed", reason)
                    except (OSError, ValueError):
                        pass
                print(f"mcp-owner {kind} {reason}", file=sys.stderr, flush=True)
                return 1
        return 0
    job = runtime.Job("reconcile", [sys.executable, sys.argv[0], "--once", "--installation", args.installation],
                      interval=runtime.RECONCILE_INTERVAL_SECONDS, timeout=900,
                      first_delay=runtime.RECONCILE_FIRST_ATTEMPT_SECONDS)
    return runtime._run_reconcile_static(dict(os.environ), {job.name: job}, [job.name])
