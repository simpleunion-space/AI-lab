"""Private MCP owner publications and Agentgateway acknowledgements."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from . import last_good

KINDS = ("jira", "confluence", "imap", "webdav", "exchange")
PAYLOAD_FIELDS = ("version", "users", "services", "modelProviders", "oidcJwksSecret")
LEGACY_TRANSACTIONS = ("gateway-oidc-journal.json", "retirement-journal.json",
                       "recovery-required.json", "update-intent.json")
MAX_STATE = 16 * 1024 * 1024
NO_MCP_JWKS = "ai-stand-mcp-oidc-jwks-" + "0" * 32

spec = importlib.util.spec_from_file_location("ai_stand_mcp_renderer", Path(__file__).with_name("render-profile.py"))
if spec is None or spec.loader is None:
    raise RuntimeError("MCP manifest validator unavailable")
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)


class OwnerStateError(ValueError):
    """Safe status for missing, invalid, or inconsistent owner state."""


def protected_dir(path: Path, *, create: bool = False) -> None:
    if not path.is_absolute() or ".." in path.parts or any(parent.is_symlink() for parent in (path, *path.parents)):
        raise OwnerStateError("unsafe_mcp_state_directory")
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise OwnerStateError("invalid_mcp_state_directory_metadata")


def read_private(path: Path) -> dict:
    protected_dir(path.parent)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > MAX_STATE):
            raise OwnerStateError("invalid_mcp_state_file_metadata")
        raw = stream.read(MAX_STATE + 1)
    try:
        record = json.loads(raw)
    except (UnicodeError, ValueError) as error:
        raise OwnerStateError("invalid_mcp_state_json") from error
    if len(raw) > MAX_STATE or not isinstance(record, dict):
        raise OwnerStateError("invalid_mcp_state_document")
    return record


def encode(value: dict) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def write_private(path: Path, value: dict) -> None:
    protected_dir(path.parent, create=True)
    try:
        if read_private(path) == value:
            return
    except FileNotFoundError:
        pass
    data = encode(value)
    if len(data) > MAX_STATE:
        raise OwnerStateError("mcp_state_too_large")
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if path.is_symlink():
            raise OwnerStateError("unsafe_mcp_state_target")
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def selected_kinds(values) -> tuple[str, ...]:
    result = tuple(values)
    if any(not isinstance(kind, str) or kind not in KINDS for kind in result) or len(set(result)) != len(result):
        raise OwnerStateError("invalid_mcp_backend_selection")
    return tuple(kind for kind in KINDS if kind in result)


def owner_dir(root: Path, kind: str) -> Path:
    selected_kinds((kind,))
    return root / "reconciler" / "owners" / kind


def prepare_owner_dir(root: Path, kind: str) -> Path:
    path = owner_dir(root, kind)
    for item in (path.parent.parent, path.parent, path):
        protected_dir(item, create=True)
    return path


def manifest_payload_digest(manifest: dict) -> str:
    try:
        payload = {key: manifest[key] for key in PAYLOAD_FIELDS}
    except KeyError as error:
        raise OwnerStateError("incomplete_mcp_owner_manifest") from error
    if "egressPolicySecret" in manifest:
        payload["egressPolicySecret"] = manifest["egressPolicySecret"]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def validate_manifest(manifest: dict, kinds) -> None:
    try:
        renderer.validate_manifest(copy.deepcopy(manifest), selected_kinds(kinds))
    except SystemExit:
        raise OwnerStateError("invalid_mcp_owner_manifest") from None


def project_manifest(manifest: dict, kind: str) -> dict:
    selected_kinds((kind,))
    service = manifest["services"][kind]
    result = {
        "version": 8 if "instances" in service else 7,
        "users": [{"subject": user["subject"], "slug": user["slug"],
                   "services": {kind: user["services"][kind]} if kind in user["services"] else {}}
                  for user in manifest["users"]],
        "services": {kind: service},
        "modelProviders": {"version": 3, "providers": []},
        "oidcJwksSecret": manifest["oidcJwksSecret"],
    }
    validate_manifest(result, (kind,))
    return result


def write_owner(root: Path, kind: str, manifest: dict, *, published: bool) -> None:
    validate_manifest(manifest, (kind,))
    filename = "published.json" if published else "prepared.json"
    write_private(prepare_owner_dir(root, kind) / filename, {
        "version": 1, "kind": kind, "sha256": manifest_payload_digest(manifest), "manifest": manifest,
    })


def owner_state(root: Path, kind: str, published: bool = True) -> dict:
    filename = "published.json" if published else "prepared.json"
    value = read_private(owner_dir(root, kind) / filename)
    manifest = value.get("manifest")
    if (set(value) != {"version", "kind", "sha256", "manifest"} or type(value["version"]) is not int
            or value["version"] != 1 or value["kind"] != kind or not isinstance(manifest, dict)):
        raise OwnerStateError("invalid_mcp_owner_state")
    validate_manifest(manifest, (kind,))
    if value["sha256"] != manifest_payload_digest(manifest):
        raise OwnerStateError("mcp_owner_manifest_digest_mismatch")
    return manifest


def catalog(root: Path, enabled_kinds, *, allow_pending: bool = False) -> dict:
    if allow_pending:
        selection = split_record(root)
        allow_pending = bool(selection and selection["source"] == "fresh" and not selection["complete"])
    users: dict[str, dict] = {}
    services = {}
    first_jwks = NO_MCP_JWKS
    for kind in selected_kinds(enabled_kinds):
        try:
            manifest = owner_state(root, kind)
        except FileNotFoundError:
            prior = owner_dir(root, kind) / "last-good.json"
            if allow_pending and not prior.exists() and not prior.is_symlink():
                continue
            raise
        if not services:
            first_jwks = manifest["oidcJwksSecret"]
        services[kind] = manifest["services"][kind]
        for user in manifest["users"]:
            target = users.setdefault(user["subject"], {"subject": user["subject"], "slug": user["slug"], "services": {}})
            target["services"].update(user["services"])
    version = 8 if any("instances" in service for service in services.values()) else 7
    result = {"version": version, "users": [users[key] for key in sorted(users)], "services": services,
              "modelProviders": {"version": 3, "providers": []}, "oidcJwksSecret": first_jwks}
    validate_manifest(result, services)
    return result


def ready_catalog(manifest: dict, ready: set[str]) -> dict:
    """Keep routes for running instance backends, including empty owner records."""
    filtered = copy.deepcopy(manifest)
    for kind, service in filtered["services"].items():
        if "instances" not in service:
            continue
        service["instances"] = {
            instance_id: entry for instance_id, entry in service["instances"].items()
            if renderer.backend_service_name(kind, instance_id) in ready
        }
        for user in filtered["users"]:
            connections = user["services"].get(kind, {})
            for connection_id, record in list(connections.items()):
                if record["instanceId"] not in service["instances"]:
                    del connections[connection_id]
            if not connections:
                user["services"].pop(kind, None)
    validate_manifest(filtered, filtered["services"])
    return filtered


def assert_legacy_quiescent(root: Path) -> None:
    registry = root / "reconciler"
    for filename in LEGACY_TRANSACTIONS:
        path = registry / filename
        if path.exists() or path.is_symlink():
            raise OwnerStateError("legacy_mcp_transaction_requires_recovery")


def seed_legacy(root: Path, enabled_kinds) -> None:
    """Import only manifest metadata and each owner's bound credentials for rollback-safe takeover."""
    kinds = selected_kinds(enabled_kinds)
    assert_legacy_quiescent(root)
    if split_active(root):
        raise OwnerStateError("mcp_split_already_active")
    registry = root / "reconciler"
    legacy_manifest = read_private(registry / "manifest.json")
    validate_manifest(legacy_manifest, KINDS)
    legacy_snapshot = last_good.read(registry / "last-good.json")
    if legacy_snapshot is None or legacy_snapshot["manifestPayloadSha256"] != manifest_payload_digest(legacy_manifest):
        raise OwnerStateError("legacy_mcp_snapshot_not_bound")
    states = {}
    for kind in kinds:
        dest = owner_dir(root, kind)
        manifest = project_manifest(legacy_manifest, kind)
        allowed = legacy_snapshot["mcp"].get("allowed_types", list(KINDS))
        shared = legacy_snapshot["mcp"].get("shared_endpoints") or {}
        snapshot = {
            "version": 1, "issuer": legacy_snapshot["issuer"], "serviceUid": legacy_snapshot["serviceUid"],
            "manifestPayloadSha256": manifest_payload_digest(manifest),
            "mcp": {"version": 1, "allowed_types": [kind] if kind in allowed else [],
                    "shared_endpoints": {kind: shared[kind]} if kind in shared else {},
                    "personal_connections": legacy_snapshot["mcp"].get("personal_connections", True)},
            "providers": {"keys": {}, "catalog": {"version": 3, "providers": []}},
            "users": {subject: {"uid": user["uid"], "connections": {
                t: user["connections"][kind] if t == kind else [] for t in KINDS}}
                      for subject, user in legacy_snapshot["users"].items()},
        }
        last_good.serialize(snapshot)
        for published in (True, False):
            try:
                current = owner_state(root, kind, published)
            except FileNotFoundError:
                continue
            if current != manifest:
                raise OwnerStateError("mcp_seed_state_conflict")
        if dest.exists():
            saved = last_good.read(dest / "last-good.json")
            if saved is not None and saved != snapshot:
                raise OwnerStateError("mcp_seed_snapshot_conflict")
        states[kind] = (manifest, snapshot)
    for kind, (manifest, snapshot) in states.items():
        dest = prepare_owner_dir(root, kind)
        if last_good.read(dest / "last-good.json") is None:
            last_good.write(dest / "last-good.json", snapshot)
        write_owner(root, kind, manifest, published=False)
        write_owner(root, kind, manifest, published=True)


def split_record(root: Path) -> dict | None:
    try:
        value = read_private(root / "reconciler" / "split.json")
    except FileNotFoundError:
        return None
    if (set(value) != {"version", "kinds", "source", "complete"} or type(value["version"]) is not int
            or value["version"] != 1 or not isinstance(value["kinds"], list)
            or value["kinds"] != list(selected_kinds(value["kinds"]))
            or type(value["complete"]) is not bool or value["source"] not in {"seeded", "fresh"}):
        raise OwnerStateError("invalid_mcp_split_marker")
    return value


def split_active(root: Path, enabled_kinds=None) -> bool:
    value = split_record(root)
    if value is None:
        return False
    if enabled_kinds is not None and value["kinds"] != list(selected_kinds(enabled_kinds)):
        raise OwnerStateError("mcp_split_profile_mismatch")
    return True


def activate_split(root: Path, enabled_kinds, *, source: str = "seeded") -> None:
    kinds = selected_kinds(enabled_kinds)
    if source not in {"seeded", "fresh"}:
        raise OwnerStateError("invalid_mcp_split_source")
    if split_active(root, kinds):
        if split_record(root)["source"] != source:
            raise OwnerStateError("mcp_split_source_mismatch")
        return
    assert_legacy_quiescent(root)
    if source == "seeded":
        catalog(root, kinds)
    else:
        legacy = root / "reconciler" / "manifest.json"
        if legacy.exists() or legacy.is_symlink():
            raise OwnerStateError("legacy_mcp_manifest_requires_seed")
    write_private(root / "reconciler" / "split.json", {
        "version": 1, "kinds": list(kinds), "source": source, "complete": False,
    })


def finalize_split(root: Path, enabled_kinds) -> None:
    if not split_active(root, enabled_kinds):
        raise OwnerStateError("mcp_split_is_not_active")
    value = split_record(root)
    if not value["complete"]:
        catalog(root, enabled_kinds)
        write_private(root / "reconciler" / "split.json", {**value, "complete": True})


def deactivate_split(root: Path) -> None:
    if split_record(root) is not None:
        path = root / "reconciler" / "split.json"
        path.unlink()
        sync_directory(path.parent)


def archive_owners(root: Path, backup_root: Path) -> Path | None:
    """Preserve failed split artifacts after the deployer has stopped the owners."""
    source = root / "reconciler" / "owners"
    try:
        protected_dir(source)
    except FileNotFoundError:
        return None
    protected_dir(backup_root)
    target = Path(tempfile.mkdtemp(prefix="mcp-owner-rollback-", dir=backup_root))
    try:
        os.rename(source, target / source.name)
        sync_directory(source.parent)
        sync_directory(target)
        sync_directory(backup_root)
    finally:
        if not any(target.iterdir()):
            target.rmdir()
    return target


def acknowledge_catalog(root: Path, enabled_kinds, manifest: dict, ack_dir: Path, *, now: int | None = None) -> None:
    """Record only owner generations known to be present in the confirmed Gateway postimage."""
    if not split_active(root):
        return
    kinds = selected_kinds(enabled_kinds)
    expected = catalog(root, kinds, allow_pending=True)
    if set(manifest.get("services", {})) != set(kinds):
        return
    # Model providers are independently owned by Gateway. Check exactly
    # the MCP fields that it read, including routes and internal Secret IDs.
    keys = {"version", "users", "services", "oidcJwksSecret"}
    if any(expected[key] != manifest.get(key) for key in keys):
        return
    for kind in kinds:
        current = owner_state(root, kind)
        projected = project_manifest(expected, kind)
        if (projected["services"] != current["services"]
                or {u["subject"]: u["services"] for u in projected["users"] if u["services"]}
                != {u["subject"]: u["services"] for u in current["users"] if u["services"]}):
            continue
        write_private(ack_dir / f"agentgateway-mcp-{kind}.ack.json", {
            "version": 1, "kind": kind, "sha256": manifest_payload_digest(current),
            "confirmedAt": int(time.time()) if now is None else now,
        })


def owner_acknowledged(ack_dir: Path, kind: str, manifest: dict, *, since: int = 0) -> bool:
    selected_kinds((kind,))
    try:
        record = read_private(ack_dir / f"agentgateway-mcp-{kind}.ack.json")
    except FileNotFoundError:
        return False
    return (set(record) == {"version", "kind", "sha256", "confirmedAt"}
            and type(record["version"]) is int and record["version"] == 1 and record["kind"] == kind
            and record["sha256"] == manifest_payload_digest(manifest) and type(record["confirmedAt"]) is int
            and since <= record["confirmedAt"] <= int(time.time()) + 30)
