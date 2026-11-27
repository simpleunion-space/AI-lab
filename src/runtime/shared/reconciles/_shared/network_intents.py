#!/usr/bin/env python3
"""Owner-side reconciliation for personal overlay networks.

OpenClaw publishes a protected, non-secret inventory. Nginx, Agentgateway and
Gitea each create/attach/detach only their own Swarm service networks.
"""
from __future__ import annotations

import json
import hashlib
import os
import re
import stat
import subprocess
import time
from pathlib import Path


TENANT_ID = re.compile(r"^[a-f0-9]{24}$")
NETWORK_NAME = re.compile(r"^ai-o[ims]-[a-f0-9]{24}$")
OWNER_PURPOSE = {
    "nginx": ("ingress", "ai-stand.openclaw-ingress"),
    "agentgateway": ("model", "ai-stand.agentgateway"),
    "gitea": ("sandbox", "ai-stand.gitea"),
}
# Network attachments are renewed by OpenClaw's full owner cycle. That cycle
# can take nearly ten minutes because it waits for Nginx's route acknowledgement.
# Keep the attachment intent valid across that cycle while bounding stale
# network reachability to the agreed 15-minute maximum.
INTENT_LEASE_SECONDS = 600
NETWORK_INTENT_LEASE_SECONDS = 900


class NetworkIntentError(RuntimeError):
    pass


def _run(docker: str, args: list[str], *, allow_failure: bool = False) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run([docker, *args], text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=60)
    except subprocess.TimeoutExpired as error:
        raise NetworkIntentError("docker-operation-timeout") from error
    except OSError as error:
        raise NetworkIntentError("docker-client-unavailable") from error
    if result.returncode and not allow_failure:
        raise NetworkIntentError("docker-operation-failed")
    return result


def _read_private_document(path: Path) -> dict:
    try:
        metadata = path.lstat()
        parent = path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or path.parent.is_symlink()
                or parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) != 0o700):
            raise NetworkIntentError("network-intent-directory-invalid")
        if (not stat.S_ISREG(metadata.st_mode) or path.is_symlink() or metadata.st_uid != 0
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_size > 1024 * 1024):
            raise NetworkIntentError("network-intent-metadata-invalid")
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise NetworkIntentError("network-intent-missing") from error
    except (OSError, json.JSONDecodeError) as error:
        raise NetworkIntentError("network-intent-invalid") from error
    if (not isinstance(value, dict) or value.get("version") != 1
            or type(value.get("generatedAt")) is not int or type(value.get("expiresAt")) is not int
            or value["expiresAt"] <= value["generatedAt"]
            or value["expiresAt"] - value["generatedAt"] > NETWORK_INTENT_LEASE_SECONDS
            or value["generatedAt"] > int(time.time()) + 30):
        raise NetworkIntentError("intent-document-schema-invalid")
    return value


def validate_network_intent(value: dict, *, now: int | None = None) -> dict:
    timestamp = int(time.time()) if now is None else now
    if (not isinstance(value, dict) or value.get("version") != 1
            or type(value.get("generatedAt")) is not int or type(value.get("expiresAt")) is not int
            or value["expiresAt"] <= value["generatedAt"]
            or value["expiresAt"] - value["generatedAt"] > NETWORK_INTENT_LEASE_SECONDS
            or value["generatedAt"] > timestamp + 30):
        raise NetworkIntentError("intent-document-schema-invalid")
    if (set(value) != {"version", "generatedAt", "expiresAt", "tenants"}
            or not isinstance(value.get("tenants"), list) or len(value["tenants"]) > 10000):
        raise NetworkIntentError("network-intent-schema-invalid")
    if timestamp >= value["expiresAt"]:
        raise NetworkIntentError("network-intent-expired")
    seen: set[str] = set()
    for row in value["tenants"]:
        if (not isinstance(row, dict) or set(row) != {"tenantId", "ingress", "model", "sandbox"}
                or not isinstance(row.get("tenantId"), str) or not TENANT_ID.fullmatch(row["tenantId"])
                or row["tenantId"] in seen
                or row.get("ingress") != f"ai-oi-{row['tenantId']}"
                or row.get("model") != f"ai-om-{row['tenantId']}"
                or row.get("sandbox") != f"ai-os-{row['tenantId']}"
                or any(not NETWORK_NAME.fullmatch(row[name]) for name in ("ingress", "model", "sandbox"))):
            raise NetworkIntentError("network-intent-entry-invalid")
        seen.add(row["tenantId"])
    return value


def validate_network_intent_bytes(raw: bytes, *, now: int | None = None) -> dict:
    if not isinstance(raw, bytes) or not raw or len(raw) > 1024 * 1024:
        raise NetworkIntentError("network-intent-size-invalid")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NetworkIntentError("network-intent-invalid") from error
    return validate_network_intent(value, now=now)


def _read_intent(path: Path, now: int) -> dict:
    return validate_network_intent(_read_private_document(path), now=now)


def _network_info(docker: str, network: str) -> dict | None:
    result = _run(docker, ["network", "inspect", network], allow_failure=True)
    if result.returncode:
        return None
    try:
        rows = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise NetworkIntentError("network-inspect-invalid") from error
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise NetworkIntentError("network-inspect-invalid")
    return rows[0]


def _owned_network(docker: str, network: str, tenant_id: str, purpose: str, owner: str,
                   *, create: bool) -> dict | None:
    expected_internal = purpose == "ingress"
    info = _network_info(docker, network)
    if info is None:
        if not create:
            return None
        args = ["network", "create", "--driver", "overlay", "--opt", "encrypted=true"]
        if expected_internal:
            args.append("--internal")
        args.extend(["--label", "ai-stand.openclaw-tenant=true", "--label",
                     f"ai-stand.openclaw-tenant-id={tenant_id}", "--label",
                     f"ai-stand.openclaw-network-purpose={purpose}", "--label",
                     f"ai-stand.network-owner={owner}", network])
        _run(docker, args)
        info = _network_info(docker, network)
    labels = info.get("Labels") or {}
    options = info.get("Options") or {}
    legacy_owned = (labels.get("ai-stand.openclaw-tenant") == "true"
                    and labels.get("ai-stand.openclaw-tenant-id") == tenant_id
                    and labels.get("ai-stand.openclaw-network-purpose") == purpose)
    declared_owner = labels.get("ai-stand.network-owner")
    owner_owned = declared_owner == owner
    if (info.get("Driver") != "overlay" or info.get("Scope") != "swarm"
            or not (legacy_owned or owner_owned)
            or (declared_owner is not None and declared_owner != owner)
            or (owner_owned and labels.get("ai-stand.openclaw-tenant-id") != tenant_id)
            or info.get("Internal") is not expected_internal or info.get("Attachable") is not False
            or info.get("EnableIPv6") is not False or not isinstance(options, dict)
            or str(options.get("encrypted", "")).lower() != "true"):
        raise NetworkIntentError("tenant-network-ownership-conflict")
    return info


def _service_networks(docker: str, service: str) -> tuple[dict, list[dict]]:
    result = _run(docker, ["service", "inspect", service], allow_failure=True)
    if result.returncode:
        raise NetworkIntentError("owned-service-unavailable")
    try:
        rows = json.loads(result.stdout)
        spec = rows[0]["Spec"]
        networks = spec["TaskTemplate"].get("Networks", [])
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as error:
        raise NetworkIntentError("owned-service-spec-invalid") from error
    if not isinstance(networks, list):
        raise NetworkIntentError("owned-service-network-list-invalid")
    return rows[0], networks


def _apply_service_networks(docker: str, service_info: dict, additions: list[tuple[str, str]],
                            removals: list[str], *, apply: bool) -> int:
    """Apply one batched, detached ServiceSpec update and verify its network list."""
    add_rows = sorted(set(additions))
    remove_rows = sorted(set(removals))
    if not add_rows and not remove_rows:
        return 0
    if not apply:
        return len(add_rows) + len(remove_rows)
    service_id = service_info.get("ID")
    service_name = (service_info.get("Spec") or {}).get("Name")
    if (not isinstance(service_id, str) or not service_id
            or not isinstance(service_name, str) or not service_name):
        raise NetworkIntentError("owned-service-spec-invalid")
    args = ["service", "update", "--detach=true"]
    for network in remove_rows:
        args.extend(["--network-rm", network])
    for network, alias in add_rows:
        args.extend(["--network-add", f"name={network},alias={alias}"])
    args.append(service_id)
    _run(docker, args)

    refreshed, attached = _service_networks(docker, service_name)
    if refreshed.get("ID") != service_id:
        raise NetworkIntentError("owned-service-identity-changed")
    by_target = {row.get("Target"): row for row in attached if isinstance(row, dict)}
    for network, alias in add_rows:
        info = _network_info(docker, network)
        target = info.get("Id") if isinstance(info, dict) else None
        row = by_target.get(target)
        if (not isinstance(target, str) or not isinstance(row, dict)
                or alias not in row.get("Aliases", [])):
            raise NetworkIntentError("owned-service-network-update-not-converged")
    for network in remove_rows:
        info = _network_info(docker, network)
        target = info.get("Id") if isinstance(info, dict) else None
        if isinstance(target, str) and target in by_target:
            raise NetworkIntentError("owned-service-network-update-not-converged")
    return len(add_rows) + len(remove_rows)


def _list_owned_networks(docker: str, purpose: str) -> list[str]:
    result = _run(docker, ["network", "ls", "--filter", "label=ai-stand.openclaw-tenant=true",
                          "--format", "{{.Name}}"])
    names = [item.strip() for item in result.stdout.splitlines() if item.strip()]
    return [name for name in names if (info := _network_info(docker, name)) is not None
            and (info.get("Labels") or {}).get("ai-stand.openclaw-network-purpose") == purpose]


def _remove_if_empty(docker: str, network: str, tenant_id: str, purpose: str, owner: str) -> bool:
    info = _owned_network(docker, network, tenant_id, purpose, owner, create=False)
    if info is None:
        return False
    if info.get("Containers"):
        return False
    _run(docker, ["network", "rm", network])
    return True


def reconcile_network_owner(owner: str, docker: str, service: str, intent_path: Path,
                            *, now: int | None = None, apply: bool = True,
                            route_confirmed_tenants: set[str] | None = None) -> dict:
    """Reconcile one component service against the latest OpenClaw inventory.

    An expired network intent is fail-closed, except for Nginx: it may retain
    only already-attached ingress networks that are independently present in
    a still-valid route map. The route map remains the access authority and
    expires on its own lease. Unreadable or missing intents never use fallback.
    The other services and user-owned data are never modified by this function.
    """
    if owner not in OWNER_PURPOSE:
        raise NetworkIntentError("unknown-network-owner")
    purpose, service_marker = OWNER_PURPOSE[owner]
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,255}", service):
        raise NetworkIntentError("owned-service-name-invalid")
    service_info, attached = _service_networks(docker, service)
    labels = service_info.get("Spec", {}).get("Labels") or {}
    if labels.get(service_marker) != "true":
        raise NetworkIntentError("owned-service-marker-mismatch")
    timestamp = int(time.time()) if now is None else now
    by_target = {row.get("Target"): row for row in attached if isinstance(row, dict)}
    aliases = {"nginx": lambda tenant_id: f"ingress-{tenant_id}",
               "agentgateway": lambda _tenant_id: "agentgateway",
               "gitea": lambda tenant_id: f"gitea-{tenant_id}"}
    intent_error = None
    route_fallback = False
    try:
        intent = _read_intent(intent_path, timestamp)
    except NetworkIntentError as error:
        if str(error) == "network-intent-missing":
            return {"status": "pending", "reason": "intent-not-yet-published", "detached": 0}
        intent_error = str(error)
        active: dict[str, str] = {}
        if (owner == "nginx" and intent_error == "network-intent-expired"
                and route_confirmed_tenants):
            # A valid route lease is independent evidence for keeping an
            # existing ingress attachment during a delayed owner cycle. Never
            # create a network or attach a new one from this fallback.
            for tenant_id in sorted(route_confirmed_tenants):
                if not TENANT_ID.fullmatch(tenant_id):
                    raise NetworkIntentError("route-confirmed-tenant-invalid")
                network = f"ai-oi-{tenant_id}"
                info = _owned_network(docker, network, tenant_id, "ingress", owner, create=False)
                target = info.get("Id") if isinstance(info, dict) else None
                current = by_target.get(target) if isinstance(target, str) else None
                if isinstance(current, dict) and aliases[owner](tenant_id) in current.get("Aliases", []):
                    active[tenant_id] = network
            route_fallback = bool(active)
    else:
        network_field = {"ingress": "ingress", "model": "model", "sandbox": "sandbox"}[purpose]
        active = {row["tenantId"]: row[network_field] for row in intent["tenants"]}

    desired_networks = set(active.values())
    additions: list[tuple[str, str]] = []
    removals: list[str] = []
    cleanup: list[tuple[str, str]] = []

    for tenant_id, network in sorted(active.items()):
        info = _owned_network(docker, network, tenant_id, purpose, owner,
                              create=apply and not route_fallback)
        if info is None:
            raise NetworkIntentError("tenant-network-unavailable")
        target = info.get("Id")
        if not isinstance(target, str) or not target:
            raise NetworkIntentError("tenant-network-id-invalid")
        current = by_target.get(target)
        alias = aliases[owner](tenant_id)
        if not isinstance(current, dict) or alias not in current.get("Aliases", []):
            if route_fallback:
                raise NetworkIntentError("route-confirmed-network-not-attached")
            if isinstance(current, dict):
                removals.append(network)
            additions.append((network, alias))

    for network in _list_owned_networks(docker, purpose):
        info = _network_info(docker, network)
        labels = (info or {}).get("Labels") or {}
        tenant_id = labels.get("ai-stand.openclaw-tenant-id", "")
        if (not TENANT_ID.fullmatch(tenant_id) or network in desired_networks):
            continue
        target = (info or {}).get("Id")
        if isinstance(target, str) and target in by_target:
            removals.append(network)
        cleanup.append((network, tenant_id))

    changed = _apply_service_networks(docker, service_info, additions, removals, apply=apply)
    removed = sum(int(_remove_if_empty(docker, network, tenant_id, purpose, owner))
                  for network, tenant_id in cleanup) if apply else 0
    if route_fallback:
        return {"status": "route-confirmed", "reason": intent_error,
                "active": len(active), "detached": len(set(removals)),
                "changed": changed, "withdrawn": len(set(removals)) + removed}
    if intent_error is not None:
        return {"status": "lease-expired", "reason": intent_error,
                "detached": len(set(removals)), "changed": changed, "withdrawn": len(set(removals)) + removed}
    return {"status": "ready", "active": len(active), "changed": changed, "withdrawn": len(set(removals)) + removed,
            "expiresAt": intent["expiresAt"]}


def _private_intent_dir(path: Path) -> Path:
    if path.name == "manifest.json":
        root = path.parent
    elif path.name == "tenant-routes.map":
        root = path.parent.parent
    else:
        root = path.parent
    directory = root / "network-intents"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or directory.is_symlink()
            or (os.geteuid() == 0 and info.st_uid != 0)):
        raise NetworkIntentError("network-intent-directory-invalid")
    os.chmod(directory, 0o700)
    return directory


def _atomic_private_write(path: Path, data: bytes) -> None:
    import tempfile
    directory = path.parent
    fd, temp_name = tempfile.mkstemp(prefix="." + path.name + ".", dir=directory)
    temp = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        if os.geteuid() == 0:
            os.fchown(fd, 0, 0)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if os.geteuid() == 0:
            os.chown(path, 0, 0)
        os.chmod(path, 0o600)
        dfd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def write_network_intent(manifest_path: Path, tenants: dict[str, dict]) -> Path:
    now = int(time.time())
    rows = []
    for tenant_id, tenant in sorted(tenants.items()):
        if not TENANT_ID.fullmatch(tenant_id):
            raise NetworkIntentError("network-intent-tenant-invalid")
        names = {"ingress": f"ai-oi-{tenant_id}", "model": f"ai-om-{tenant_id}",
                 "sandbox": f"ai-os-{tenant_id}"}
        if any(tenant.get(key + "NetworkName") != name for key, name in names.items()):
            raise NetworkIntentError("network-intent-network-name-invalid")
        rows.append({"tenantId": tenant_id, **names})
    directory = _private_intent_dir(manifest_path)
    target = directory / "networks.json"
    value = {"version": 1, "generatedAt": now,
             "expiresAt": now + NETWORK_INTENT_LEASE_SECONDS, "tenants": rows}
    _atomic_private_write(target, (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return target


def write_payload_intent(manifest_path: Path, name: str, payload: dict, *,
                         lease_seconds: int = INTENT_LEASE_SECONDS) -> Path:
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,40}", name) or not 1 <= lease_seconds <= INTENT_LEASE_SECONDS:
        raise NetworkIntentError("component-intent-parameters-invalid")
    directory = _private_intent_dir(manifest_path)
    now = int(time.time())
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(raw) > 1024 * 1024:
        raise NetworkIntentError("component-intent-too-large")
    envelope = {"version": 1, "generatedAt": now, "expiresAt": now + lease_seconds,
                "sha256": hashlib.sha256(raw).hexdigest(), "payload": payload}
    target = directory / f"{name}.json"
    _atomic_private_write(target, (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return target


def validate_payload_intent(envelope: dict, *, now: int | None = None) -> dict:
    timestamp = int(time.time()) if now is None else now
    if (set(envelope) != {"version", "generatedAt", "expiresAt", "sha256", "payload"}
            or envelope.get("version") != 1
            or type(envelope.get("generatedAt")) is not int
            or type(envelope.get("expiresAt")) is not int
            or not envelope["generatedAt"] < envelope["expiresAt"] <= envelope["generatedAt"] + INTENT_LEASE_SECONDS
            or envelope["generatedAt"] > timestamp + 30
            or not isinstance(envelope.get("payload"), dict) or timestamp >= envelope["expiresAt"]):
        raise NetworkIntentError("component-intent-invalid-or-expired")
    raw = json.dumps(envelope["payload"], sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True).encode("ascii")
    if hashlib.sha256(raw).hexdigest() != envelope.get("sha256"):
        raise NetworkIntentError("component-intent-digest-invalid")
    return envelope["payload"]


def validate_payload_intent_bytes(raw: bytes, *, now: int | None = None) -> dict:
    if not isinstance(raw, bytes) or not raw or len(raw) > 1024 * 1024:
        raise NetworkIntentError("component-intent-size-invalid")
    try:
        envelope = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NetworkIntentError("component-intent-invalid") from error
    return validate_payload_intent(envelope, now=now)


def read_payload_intent(path: Path, *, now: int | None = None) -> dict | None:
    try:
        envelope = _read_private_document(path)
    except NetworkIntentError as error:
        if str(error) == "network-intent-missing":
            return None
        raise
    return validate_payload_intent(envelope, now=now)


def cache_remote_intent(path: Path, raw: bytes, name: str, *, now: int | None = None) -> dict:
    """Validate and atomically cache one allowlisted owner intent from HTTP.

    The envelope remains the source of freshness. A failed or expired fetch
    never overwrites the last still-valid local copy.
    """
    if name == "networks":
        payload = validate_network_intent_bytes(raw, now=now)
    elif name in {"model-access", "mcp-access"}:
        payload = validate_payload_intent_bytes(raw, now=now)
    else:
        raise NetworkIntentError("remote-intent-name-invalid")
    directory = path.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or directory.is_symlink()
            or (os.geteuid() == 0 and info.st_uid != 0)):
        raise NetworkIntentError("network-intent-directory-invalid")
    os.chmod(directory, 0o700)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise NetworkIntentError("network-intent-target-invalid")
    if path.exists():
        metadata = path.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_size > 1024 * 1024):
            raise NetworkIntentError("network-intent-target-invalid")
        if path.read_bytes() == raw:
            return payload
    _atomic_private_write(path, raw)
    return payload


def write_file_payload_intent(intent_dir: Path, name: str, source: Path, payload: dict, *,
                              lease_seconds: int = INTENT_LEASE_SECONDS) -> tuple[Path, str]:
    """Publish a bounded component-owned file as an expiring intent.

    The receiver gets a root-only payload file plus a separately checksummed
    envelope. This is used for rendered Agentgateway configuration so the
    MCP reconciler can hand off bytes without writing Agentgateway storage.
    """
    if (not re.fullmatch(r"[a-z][a-z0-9-]{1,40}", name)
            or not 1 <= lease_seconds <= INTENT_LEASE_SECONDS
            or not isinstance(payload, dict)):
        raise NetworkIntentError("component-file-intent-parameters-invalid")
    try:
        metadata = source.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or source.is_symlink() or metadata.st_size > 4 * 1024 * 1024):
            raise NetworkIntentError("component-file-intent-source-invalid")
        raw = source.read_bytes()
    except OSError as error:
        raise NetworkIntentError("component-file-intent-source-unavailable") from error
    digest = hashlib.sha256(raw).hexdigest()
    intent_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = intent_dir.lstat()
    if (not stat.S_ISDIR(info.st_mode) or intent_dir.is_symlink()
            or (os.geteuid() == 0 and info.st_uid != 0)):
        raise NetworkIntentError("network-intent-directory-invalid")
    os.chmod(intent_dir, 0o700)
    payload_name = f"{name}.payload"
    _atomic_private_write(intent_dir / payload_name, raw)
    now = int(time.time())
    envelope_payload = {"file": payload_name, "fileSha256": digest, "payload": payload}
    encoded = json.dumps(envelope_payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("ascii")
    if len(encoded) > 1024 * 1024:
        raise NetworkIntentError("component-file-intent-metadata-too-large")
    envelope = {"version": 1, "generatedAt": now, "expiresAt": now + lease_seconds,
                "sha256": hashlib.sha256(encoded).hexdigest(), "payload": envelope_payload}
    target = intent_dir / f"{name}.json"
    _atomic_private_write(target, (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return target, digest


def read_file_payload_intent(path: Path, *, now: int | None = None) -> tuple[dict, bytes] | None:
    timestamp = int(time.time()) if now is None else now
    try:
        envelope = _read_private_document(path)
    except NetworkIntentError as error:
        if str(error) == "network-intent-missing":
            return None
        raise
    payload = envelope.get("payload")
    if (set(envelope) != {"version", "generatedAt", "expiresAt", "sha256", "payload"}
            or envelope.get("version") != 1 or type(envelope.get("generatedAt")) is not int
            or type(envelope.get("expiresAt")) is not int
            or not envelope["generatedAt"] < envelope["expiresAt"] <= envelope["generatedAt"] + INTENT_LEASE_SECONDS
            or timestamp >= envelope["expiresAt"] or not isinstance(payload, dict)
            or set(payload) != {"file", "fileSha256", "payload"}
            or payload.get("file") != f"{path.stem}.payload"
            or not isinstance(payload.get("fileSha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", payload["fileSha256"])
            or not isinstance(payload.get("payload"), dict)):
        raise NetworkIntentError("component-file-intent-invalid-or-expired")
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("ascii")
    if hashlib.sha256(encoded).hexdigest() != envelope.get("sha256"):
        raise NetworkIntentError("component-file-intent-envelope-digest-invalid")
    file_path = path.parent / payload["file"]
    try:
        metadata = file_path.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or file_path.is_symlink() or metadata.st_uid != 0
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_size > 4 * 1024 * 1024):
            raise NetworkIntentError("component-file-intent-file-invalid")
        raw = file_path.read_bytes()
    except OSError as error:
        raise NetworkIntentError("component-file-intent-file-unavailable") from error
    if hashlib.sha256(raw).hexdigest() != payload["fileSha256"]:
        raise NetworkIntentError("component-file-intent-digest-invalid")
    return {**payload["payload"], "generatedAt": envelope["generatedAt"],
            "expiresAt": envelope["expiresAt"], "fileSha256": payload["fileSha256"]}, raw


def write_component_ack(intent_path: Path, digest: str, status: str) -> None:
    if not re.fullmatch(r"[a-f0-9]{64}", digest) or status not in {"ready", "rejected"}:
        raise NetworkIntentError("component-ack-parameters-invalid")
    now = int(time.time())
    value = {"version": 1, "generatedAt": now, "expiresAt": now + INTENT_LEASE_SECONDS,
             "sha256": digest, "status": status}
    _atomic_private_write(intent_path.with_name(intent_path.stem + ".ack.json"),
                          (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode())


def wait_for_component_ack(intent_path: Path, digest: str, *, timeout: int = 600,
                           interval: float = 1.0) -> bool:
    if not re.fullmatch(r"[a-f0-9]{64}", digest) or timeout < 1 or interval <= 0:
        raise NetworkIntentError("component-ack-parameters-invalid")
    deadline = time.monotonic() + timeout
    ack_path = intent_path.with_name(intent_path.stem + ".ack.json")
    while time.monotonic() < deadline:
        try:
            ack = _read_private_document(ack_path)
        except NetworkIntentError as error:
            if str(error) != "network-intent-missing":
                raise
            ack = None
        if (isinstance(ack, dict) and set(ack) == {"version", "generatedAt", "expiresAt", "sha256", "status"}
                and ack.get("sha256") == digest and ack.get("status") == "ready"):
            return True
        time.sleep(interval)
    return False


def _validate_route_map(raw: bytes, now: int) -> tuple[bytes, int]:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise NetworkIntentError("route-intent-not-ascii") from error
    lines = text.splitlines()
    lease = re.compile(r"^# ai-stand-route-lease-until: ([0-9]{1,12})$")
    # Authentik's current ``uid`` values in this installation are SHA-256
    # identifiers. Accept those and the historical UUID form used by earlier
    # route maps, while still excluding arbitrary Nginx map keys.
    uid = r"(?:[0-9a-f]{64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
    gateway = re.compile(rf'^    "({uid})" "(gateway-[a-f0-9]{{24}}:18789|127\.0\.0\.1:18083)";$')
    status = re.compile(rf'^    "({uid})" (200|503);$')
    if len(lines) < 7 or (match := lease.fullmatch(lines[0])) is None:
        raise NetworkIntentError("route-intent-schema-invalid")
    lease_until = int(match.group(1))
    closed_lease = lease_until <= now
    if not closed_lease and lease_until > now + 900:
        raise NetworkIntentError("route-intent-lease-invalid")
    if (lines[1] != "map $authentik_uid $openclaw_tenant_gateway {"
            or lines[2] != '    default "127.0.0.1:18081";'):
        raise NetworkIntentError("route-intent-schema-invalid")
    try:
        gateway_end = lines.index("}", 2)
    except ValueError as error:
        raise NetworkIntentError("route-intent-schema-invalid") from error
    status_start = gateway_end + 1
    # route_map() emits one blank line between the Nginx maps. Older effective
    # maps may omit it, so accept either representation without relaxing the
    # contents or ordering of either block.
    if status_start < len(lines) and lines[status_start] == "":
        status_start += 1
    if status_start + 1 >= len(lines) or lines[status_start] != "map $authentik_uid $openclaw_tenant_status {":
        raise NetworkIntentError("route-intent-schema-invalid")
    if lines[status_start + 1] != "    default 403;":
        raise NetworkIntentError("route-intent-schema-invalid")
    try:
        status_end = lines.index("}", status_start + 2)
    except ValueError as error:
        raise NetworkIntentError("route-intent-schema-invalid") from error
    if status_end != len(lines) - 1:
        raise NetworkIntentError("route-intent-schema-invalid")
    gateway_entries = {}
    for line in lines[3:gateway_end]:
        row = gateway.fullmatch(line)
        if not row or row.group(1) in gateway_entries:
            raise NetworkIntentError("route-intent-entry-invalid")
        gateway_entries[row.group(1)] = row.group(2)
    status_entries = {}
    for line in lines[status_start + 2:status_end]:
        row = status.fullmatch(line)
        if not row or row.group(1) in status_entries:
            raise NetworkIntentError("route-intent-entry-invalid")
        status_entries[row.group(1)] = row.group(2)
    if gateway_entries.keys() != status_entries.keys():
        raise NetworkIntentError("route-intent-entry-mismatch")
    if closed_lease and (gateway_entries or status_entries):
        raise NetworkIntentError("route-intent-expired-route-not-closed")
    for user, code in status_entries.items():
        destination = gateway_entries[user]
        if ((code == "200" and not destination.startswith("gateway-"))
                or (code == "503" and destination != "127.0.0.1:18083")):
            raise NetworkIntentError("route-intent-entry-mismatch")
    return raw, lease_until


def publish_route_intent(route_map_path: Path, raw: bytes) -> Path:
    now = int(time.time())
    _, lease_until = _validate_route_map(raw, now)
    directory = _private_intent_dir(route_map_path)
    expires_at = now + INTENT_LEASE_SECONDS if lease_until <= now else min(now + INTENT_LEASE_SECONDS, lease_until)
    value = {"version": 1, "generatedAt": now, "expiresAt": expires_at,
             "sha256": hashlib.sha256(raw).hexdigest(), "routeMap": raw.decode("ascii")}
    target = directory / "routes.json"
    _atomic_private_write(target, (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return target


def route_intent_path(route_map_path: Path) -> Path:
    return _private_intent_dir(route_map_path) / "routes.json"


def materialize_route_intent(intent_path: Path, route_map_path: Path, *, now: int | None = None,
                             apply: bool = True) -> dict:
    timestamp = int(time.time()) if now is None else now
    try:
        value = _read_private_document(intent_path)
        if set(value) != {"version", "generatedAt", "expiresAt", "sha256", "routeMap"}:
            raise NetworkIntentError("route-intent-schema-invalid")
        if timestamp >= value["expiresAt"]:
            raise NetworkIntentError("route-intent-expired")
        raw = value["routeMap"].encode("ascii") if isinstance(value.get("routeMap"), str) else b""
        if hashlib.sha256(raw).hexdigest() != value.get("sha256"):
            raise NetworkIntentError("route-intent-digest-invalid")
        _validate_route_map(raw, timestamp)
        if value["expiresAt"] > timestamp + INTENT_LEASE_SECONDS:
            raise NetworkIntentError("route-intent-lease-invalid")
        status = "ready"
    except (NetworkIntentError, UnicodeEncodeError) as error:
        if str(error) == "network-intent-missing":
            return {"status": "pending", "reason": "intent-not-yet-published"}
        lease_until = timestamp
        raw = (f"# ai-stand-route-lease-until: {lease_until}\n"
               "map $authentik_uid $openclaw_tenant_gateway {\n    default \"127.0.0.1:18081\";\n}\n"
               "map $authentik_uid $openclaw_tenant_status {\n    default 403;\n}\n").encode("ascii")
        status = "expired"
        reason = str(error)
    if apply:
        route_map_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        temp = route_map_path.with_name("." + route_map_path.name + ".tmp")
        if route_map_path.is_symlink() or (route_map_path.exists() and not route_map_path.is_file()):
            raise NetworkIntentError("route-map-target-invalid")
        temp.write_bytes(raw)
        if os.geteuid() == 0:
            os.chown(temp, 0, 0)
        os.chmod(temp, 0o644)
        os.replace(temp, route_map_path)
        dfd = os.open(route_map_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                      | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    result = {"status": status, "sha256": hashlib.sha256(raw).hexdigest(),
              "expiresAt": int(re.search(rb"^# ai-stand-route-lease-until: ([0-9]+)$", raw, re.M).group(1))}
    if status == "expired":
        result["reason"] = reason
    if apply:
        ack = {"version": 1, "generatedAt": timestamp, "expiresAt": timestamp + INTENT_LEASE_SECONDS,
               "sha256": result["sha256"], "status": "ready" if status == "ready" else status}
        _atomic_private_write(intent_path.with_name("routes.ack.json"),
                              (json.dumps(ack, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return result


def active_route_owners(route_map_path: Path, *, now: int | None = None) -> dict[str, str]:
    """Return Authentik UID to tenant ID mappings in a valid effective route map."""
    timestamp = int(time.time()) if now is None else now
    try:
        info = route_map_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or route_map_path.is_symlink() or info.st_uid != 0
                or info.st_mode & 0o022 or info.st_size > 1024 * 1024):
            raise NetworkIntentError("route-map-metadata-invalid")
        raw = route_map_path.read_bytes()
        _validate_route_map(raw, timestamp)
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise NetworkIntentError("route-map-unavailable") from error
    lines = raw.decode("ascii").splitlines()
    gateway_end = lines.index("}", 2)
    gateway = re.compile(r'^    "([0-9a-f]{64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})" "gateway-([a-f0-9]{24}):18789";$')
    return {match.group(1): match.group(2) for line in lines[3:gateway_end]
            if (match := gateway.fullmatch(line)) is not None}


def active_route_tenants(route_map_path: Path, *, now: int | None = None) -> set[str]:
    """Return tenant IDs in a root-owned, currently leased effective route map."""
    return set(active_route_owners(route_map_path, now=now).values())


def wait_for_route_ack(intent_path: Path, expected_sha256: str, *, timeout: int = 360,
                       interval: float = 1.0) -> bool:
    if not re.fullmatch(r"[a-f0-9]{64}", expected_sha256) or timeout < 1 or interval <= 0:
        raise NetworkIntentError("route-ack-parameters-invalid")
    deadline = time.monotonic() + timeout
    ack_path = intent_path.with_name("routes.ack.json")
    while time.monotonic() < deadline:
        try:
            ack = _read_private_document(ack_path)
        except NetworkIntentError as error:
            if str(error) != "network-intent-missing":
                raise
            ack = None
        now = int(time.time())
        if (isinstance(ack, dict) and set(ack) == {"version", "generatedAt", "expiresAt", "sha256", "status"}
                and ack.get("version") == 1 and type(ack.get("generatedAt")) is int
                and type(ack.get("expiresAt")) is int
                and ack["generatedAt"] <= now + 30
                and now < ack["expiresAt"] <= ack["generatedAt"] + INTENT_LEASE_SECONDS
                and ack.get("sha256") == expected_sha256 and ack.get("status") == "ready"):
            return True
        time.sleep(interval)
    return False
