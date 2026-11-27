#!/usr/bin/env python3
"""Durable owner-bound chat model transition state and active bundle promotion."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from active_bundle import validate_bundle
from desired import read_protected_json
from publish_ready import atomic_private_json, model_lock


MODEL_COMMIT_LOCK = Path("/run/lock/ai-stand-local-models.lock")
OWNER_ID = re.compile(r"^[0-9a-f]{24}$")
TASK_ID = re.compile(r"^[a-z0-9]{25}$")
SERVICE_ID = re.compile(r"^[a-z0-9]{25}$")
GENERATION = re.compile(r"^[0-9a-f]{64}$")


class TransitionConflict(ValueError):
    """The durable transition no longer matches its protected inputs."""


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def transition_key(candidate: dict) -> str:
    target = candidate.get("candidate") if isinstance(candidate, dict) else None
    value = {
        "activeGeneration": candidate.get("activeGeneration"),
        "desiredGeneration": candidate.get("desiredGeneration"),
        "source": (candidate.get("source") or {}).get("instanceGeneration"),
        "target": (target or {}).get("instanceGeneration"),
        "temporaryModelId": candidate.get("temporaryModelId"),
    }
    if (not all(isinstance(value[key], str) and GENERATION.fullmatch(value[key])
                for key in ("activeGeneration", "desiredGeneration", "source", "target"))
            or not isinstance(value["temporaryModelId"], str)
            or not re.fullmatch(r"migration/chat-[0-9a-f]{24}", value["temporaryModelId"])):
        raise TransitionConflict("candidate identity is invalid")
    return hashlib.sha256(canonical(value)).hexdigest()


def require_source_snapshot_receipt(state_root: Path, candidate: dict) -> dict:
    key = transition_key(candidate)
    path = Path(state_root) / "chat-transitions" / f"{key}.source-snapshot.json"
    stored = read_protected_json(path)
    receipt = stored.get("receipt") if isinstance(stored, dict) else None
    if (not isinstance(stored, dict) or set(stored) != {"version", "receipt", "signature", "nonce"}
            or stored.get("version") != 1 or not isinstance(receipt, dict)
            or receipt.get("version") != 1 or receipt.get("key") != key
            or receipt.get("activeGeneration") != candidate.get("activeGeneration")
            or receipt.get("desiredGeneration") != candidate.get("desiredGeneration")
            or receipt.get("sourceModel") != candidate.get("source", {}).get("id")
            or receipt.get("destinationModel") != candidate.get("candidate", {}).get("id")
            or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("snapshotSha256", "")))):
        raise TransitionConflict("chat transition lacks an accepted protected source snapshot")
    return receipt


def require_source_postimage_receipt(state_root: Path, candidate: dict) -> dict:
    key = transition_key(candidate)
    root = Path(state_root) / "chat-transitions"
    source = read_protected_json(root / f"{key}.source-snapshot.json")
    stored = read_protected_json(root / f"{key}.source-postimage.json")
    receipt = stored.get("receipt") if isinstance(stored, dict) else None
    preimage = source.get("receipt") if isinstance(source, dict) else None
    if (not isinstance(stored, dict) or set(stored) != {"version", "receipt", "signature", "nonce"}
            or stored.get("version") != 1 or not isinstance(receipt, dict)
            or receipt.get("version") != 1 or receipt.get("key") != key
            or receipt.get("activeGeneration") != candidate.get("activeGeneration")
            or receipt.get("desiredGeneration") != candidate.get("desiredGeneration")
            or receipt.get("sourceModel") != candidate.get("source", {}).get("id")
            or receipt.get("destinationModel") != candidate.get("candidate", {}).get("id")
            or not isinstance(preimage, dict)
            or receipt.get("preimageSha256") != preimage.get("snapshotSha256")
            or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("postimageSha256", "")))):
        raise TransitionConflict("chat transition lacks an accepted protected postimage")
    return receipt


def _rollback_marker_path(state_root: Path, key: str) -> Path:
    return Path(state_root) / "chat-transitions" / f"{key}.rollback-marker.json"


def _validate_rollback_marker(value: object, key: str) -> dict:
    pending_fields = {"version", "key", "phase", "sourceActiveSha256", "targetActiveSha256",
                      "sourcePostimageSha256", "createdAt", "updatedAt"}
    if (not isinstance(value, dict) or set(value) not in (pending_fields, pending_fields | {"terminalReceiptSha256"})
            or value.get("version") != 1 or value.get("key") != key
            or value.get("phase") not in {"pending", "complete"}
            or not GENERATION.fullmatch(str(value.get("sourceActiveSha256", "")))
            or (value.get("targetActiveSha256") is not None
                and not GENERATION.fullmatch(str(value.get("targetActiveSha256"))))
            or not GENERATION.fullmatch(str(value.get("sourcePostimageSha256", "")))
            or type(value.get("createdAt")) is not int or type(value.get("updatedAt")) is not int
            or value["updatedAt"] < value["createdAt"]
            or (value.get("phase") == "pending" and "terminalReceiptSha256" in value)
            or (value.get("phase") == "complete"
                and not re.fullmatch(r"[a-f0-9]{64}", str(value.get("terminalReceiptSha256", ""))))):
        raise TransitionConflict("durable chat rollback marker is invalid")
    return value


def require_no_chat_rollback_marker(state_root: Path, candidate: dict) -> None:
    """Fail closed when a rollback was started or completed for this transition."""
    require_no_pending_chat_rollback(state_root)
    path = _rollback_marker_path(state_root, transition_key(candidate))
    if path.is_symlink():
        raise TransitionConflict("unsafe durable chat rollback marker")
    if path.exists():
        marker = _validate_rollback_marker(read_protected_json(path), transition_key(candidate))
        raise TransitionConflict(f"durable chat rollback marker blocks promotion ({marker['phase']})")


def require_no_pending_chat_rollback(state_root: Path) -> None:
    """Block any active bundle CAS while a chat rollback is unresolved."""
    directory = Path(state_root) / "chat-transitions"
    if directory.is_symlink():
        raise TransitionConflict("unsafe chat transition directory")
    if not directory.exists():
        return
    if not directory.is_dir():
        raise TransitionConflict("chat transition path is not a directory")
    for path in directory.glob("*.rollback-marker.json"):
        if path.is_symlink():
            raise TransitionConflict("unsafe durable chat rollback marker")
        key = path.name[:-len(".rollback-marker.json")]
        if not re.fullmatch(r"[a-f0-9]{64}", key):
            raise TransitionConflict("durable chat rollback marker name is invalid")
        marker = _validate_rollback_marker(read_protected_json(path), key)
        if marker["phase"] == "pending":
            raise TransitionConflict("an unresolved chat rollback blocks active bundle CAS")


def restore_chat_active_preimage(*, state_root: Path, candidate_path: Path,
                                 active_path: Path) -> dict:
    """CAS authoritative ai01 active.json back to the exact accepted source bundle.

    This is a manager-side primitive only. Callers must retain the owner fence
    until ai02 restore and fresh Gateway/grant/route proofs have completed.
    """
    state_root, candidate_path, active_path = Path(state_root), Path(candidate_path), Path(active_path)
    candidate = read_protected_json(candidate_path)
    key = transition_key(candidate)
    active_preimage_path = state_root / 'chat-transitions' / f'{key}.active-preimage.json'
    source = read_protected_json(active_preimage_path)
    source_hash = hashlib.sha256(canonical(source)).hexdigest()
    postimage = require_source_postimage_receipt(state_root, candidate)
    postimage_hash = hashlib.sha256(canonical(postimage)).hexdigest()
    if (source.get('ready', {}).get('generation') != candidate.get('activeGeneration')
            or _default_chat(source) != candidate.get('source', {}).get('id')):
        raise TransitionConflict('authoritative chat source bundle preimage is invalid')
    with model_lock(state_root / '.chat-transition.lock'), model_lock(MODEL_COMMIT_LOCK):
        if read_protected_json(candidate_path) != candidate:
            raise TransitionConflict('chat candidate changed before active bundle rollback')
        current = read_protected_json(active_path)
        current_hash = hashlib.sha256(canonical(current)).hexdigest()
        target_record_path = (state_root / 'chat-transitions'
                              / f'{key}.active-target-postimage.json')
        target_record = (read_protected_json(target_record_path)
                         if target_record_path.is_file() and not target_record_path.is_symlink() else None)
        target = target_record.get('bundle') if isinstance(target_record, dict) else None
        target_hash = hashlib.sha256(canonical(target)).hexdigest() if isinstance(target, dict) else None
        if target_record is not None and (target_record.get('version') != 1
                or target_record.get('key') != key or target_record.get('activeSha256') != target_hash
                or target.get('ready', {}).get('generation') != candidate.get('desiredGeneration')
                or _default_chat(target) != candidate.get('candidate', {}).get('id')):
            raise TransitionConflict('authoritative target active bundle postimage is invalid')
        if (current_hash != source_hash and (target_hash is None or current_hash != target_hash)):
            raise TransitionConflict('authoritative active bundle is neither exact source nor candidate target')
        marker_path = _rollback_marker_path(state_root, key)
        marker = {"version": 1, "key": key, "phase": "pending",
                  "sourceActiveSha256": source_hash, "targetActiveSha256": target_hash,
                  "sourcePostimageSha256": postimage_hash,
                  "createdAt": int(time.time()), "updatedAt": int(time.time())}
        if marker_path.is_symlink():
            raise TransitionConflict("unsafe durable chat rollback marker")
        if marker_path.exists():
            prior = _validate_rollback_marker(read_protected_json(marker_path), key)
            stable = ("version", "key", "sourceActiveSha256", "targetActiveSha256", "sourcePostimageSha256")
            if any(prior.get(name) != marker.get(name) for name in stable):
                raise TransitionConflict("durable chat rollback marker conflicts with active preimage")
            if prior["phase"] == "complete":
                if current_hash == source_hash:
                    return {'status': 'already-restored', 'key': key, 'activeSha256': source_hash}
                raise TransitionConflict("chat rollback is already terminal")
            marker = prior
        else:
            atomic_private_json(marker_path, marker)
        if current_hash == source_hash:
            return {'status': 'already-restored', 'key': key, 'activeSha256': source_hash}
        if read_protected_json(active_path) != current:
            raise TransitionConflict('authoritative active bundle changed before rollback CAS')
        atomic_private_json(active_path, source)
        restored = read_protected_json(active_path)
        if (restored != source or hashlib.sha256(canonical(restored)).hexdigest() != source_hash
                or hashlib.sha256(canonical(current)).hexdigest() != current_hash):
            raise TransitionConflict('authoritative active bundle rollback did not verify')
        return {'status': 'restored', 'key': key, 'activeSha256': source_hash,
                'replacedTargetSha256': current_hash}


def _default_chat(bundle: dict) -> str | None:
    rows = (((bundle.get('applied') or {}).get('inference'))
            if isinstance(bundle, dict) else None)
    defaults = [row.get('id') for row in rows or []
                if isinstance(row, dict) and row.get('default') is True
                and row.get('role', 'chat') == 'chat']
    return defaults[0] if len(defaults) == 1 and isinstance(defaults[0], str) else None


def _validate_journal(value: object, expected_key: str | None = None) -> dict:
    fields = {"version", "revision", "key", "activeGeneration", "desiredGeneration",
              "temporaryModelId", "sourceModel", "destinationModel", "tenantStack", "phase",
              "owners", "updatedAt"}
    if (not isinstance(value, dict) or set(value) != fields or type(value.get("version")) is not int
            or value["version"] != 1 or type(value.get("revision")) is not int or value["revision"] < 0
            or not isinstance(value.get("key"), str) or not re.fullmatch(r"[0-9a-f]{64}", value["key"])
            or (expected_key is not None and value["key"] != expected_key)
            or any(not isinstance(value.get(name), str) or not value[name]
                   for name in ("activeGeneration", "desiredGeneration", "temporaryModelId",
                                "sourceModel", "destinationModel", "tenantStack"))
            or value.get("phase") not in {"owners-pending", "blocked", "ready-to-promote", "promoted", "failed"}
            or type(value.get("updatedAt")) is not int or not isinstance(value.get("owners"), dict)):
        raise TransitionConflict("chat transition journal has an invalid shape")
    if (not GENERATION.fullmatch(value["activeGeneration"])
            or not GENERATION.fullmatch(value["desiredGeneration"])
            or not re.fullmatch(r"migration/chat-[0-9a-f]{24}", value["temporaryModelId"])
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", value["tenantStack"])):
        raise TransitionConflict("chat transition journal identity is invalid")
    for owner, record in value["owners"].items():
        if (not isinstance(owner, str) or not OWNER_ID.fullmatch(owner) or not isinstance(record, dict)
                or set(record) - {"state", "serviceName", "serviceId", "taskId", "sessionId", "verifiedAt", "attemptedAt", "admission"}
                or record.get("state") not in {"pending", "probing", "verified", "withdrawn"}):
            raise TransitionConflict("chat transition owner journal is invalid")
        if record["state"] in {"probing", "verified"}:
            timestamp_key = "verifiedAt" if record["state"] == "verified" else "attemptedAt"
            expected = {"state", "serviceName", "serviceId", "taskId", "sessionId", timestamp_key}
            if record["state"] == "verified" and "admission" in record:
                expected.add("admission")
            if set(record) != expected:
                raise TransitionConflict("chat transition owner proof is incomplete")
            if (not isinstance(record.get("serviceName"), str)
                    or not re.fullmatch(r"[a-z][a-z0-9_-]{0,126}", record["serviceName"])
                    or not isinstance(record.get("serviceId"), str) or not SERVICE_ID.fullmatch(record["serviceId"])
                    or not isinstance(record.get("taskId"), str) or not TASK_ID.fullmatch(record["taskId"])
                    or not isinstance(record.get("sessionId"), str)
                    or not re.fullmatch(r"ai-stand-cutover-[0-9a-f]{24}-[0-9a-f]{12}", record["sessionId"])
                    or type(record.get(timestamp_key)) is not int):
                raise TransitionConflict("chat transition owner proof is incomplete")
            if record.get("state") == "verified" and "admission" in record:
                admission = record["admission"]
                if (not isinstance(admission, dict)
                        or set(admission) != {"tenantId", "subject", "authentikUid", "groupPk", "sourceModel",
                                              "destinationModel", "permissionSha256", "generatedAt"}
                        or admission.get("tenantId") != owner
                        or not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
                                            str(admission.get("subject", "")))
                        or not re.fullmatch(r"[a-f0-9]{64}", str(admission.get("authentikUid", "")))
                        or not isinstance(admission.get("groupPk"), str) or not admission["groupPk"]
                        or len(admission["groupPk"]) > 128
                        or not isinstance(admission.get("sourceModel"), str)
                        or not isinstance(admission.get("destinationModel"), str)
                        or not re.fullmatch(r"[a-f0-9]{64}", str(admission.get("permissionSha256", "")))
                        or type(admission.get("generatedAt")) is not int):
                    raise TransitionConflict("chat owner admission proof is invalid")
    return value


def _ensure_directory(path: Path) -> None:
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise TransitionConflict("chat transition state path is unsafe")
    if not path.exists():
        path.mkdir(mode=0o700)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise TransitionConflict("chat transition directory must be root-owned 0700")


def _read(path: Path) -> dict:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        raise TransitionConflict("chat transition journal must be root-owned 0600")
    return _validate_journal(read_protected_json(path))


def ensure_journal(state_root: Path, candidate: dict, owner_ids: set[str], tenant_stack: str) -> tuple[Path, dict]:
    if (not isinstance(owner_ids, set) or not owner_ids
            or any(not isinstance(owner, str) or not OWNER_ID.fullmatch(owner) for owner in owner_ids)
            or not isinstance(tenant_stack, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", tenant_stack)):
        raise TransitionConflict("chat transition requires a non-empty verified owner inventory")
    key = transition_key(candidate)
    directory = Path(state_root) / "chat-transitions"
    _ensure_directory(directory)
    path = directory / f"{key}.json"
    active_generation = candidate["activeGeneration"]
    desired_generation = candidate["desiredGeneration"]
    source = candidate["source"]
    target = candidate["candidate"]
    with model_lock(directory.parent / ".chat-transition.lock"):
        require_no_chat_rollback_marker(Path(state_root), candidate)
        if path.exists() or path.is_symlink():
            journal = _validate_journal(read_protected_json(path), key)
            if (journal["activeGeneration"] != active_generation
                    or journal["desiredGeneration"] != desired_generation
                    or journal["temporaryModelId"] != candidate["temporaryModelId"]
                    or journal["sourceModel"] != source["id"]
                    or journal["destinationModel"] != target["id"]
                    or journal["tenantStack"] != tenant_stack):
                raise TransitionConflict("chat transition inputs differ from the durable journal")
            if journal["phase"] not in {"blocked", "failed", "promoted"}:
                for owner in owner_ids - set(journal["owners"]):
                    journal["owners"][owner] = {"state": "pending"}
                for owner in set(journal["owners"]) - owner_ids:
                    journal["owners"][owner] = {"state": "withdrawn"}
                states = {item["state"] for item in journal["owners"].values() if item["state"] != "withdrawn"}
                journal["phase"] = "ready-to-promote" if states and states == {"verified"} else "owners-pending"
                journal["updatedAt"] = int(time.time())
                journal["revision"] += 1
                atomic_private_json(path, journal)
        else:
            journal = {
                "version": 1, "revision": 0, "key": key,
                "activeGeneration": active_generation, "desiredGeneration": desired_generation,
                "temporaryModelId": candidate["temporaryModelId"], "sourceModel": source["id"],
                "destinationModel": target["id"], "tenantStack": tenant_stack,
                "phase": "owners-pending", "owners": {owner: {"state": "pending"} for owner in sorted(owner_ids)},
                "updatedAt": int(time.time()),
            }
            atomic_private_json(path, journal)
    return path, _validate_journal(journal, key)


def update_owner(path: Path, owner: str, record: dict, *, blocked: bool = False) -> dict:
    if not isinstance(owner, str) or not OWNER_ID.fullmatch(owner):
        raise TransitionConflict("invalid chat transition owner")
    with model_lock(Path(path).parent.parent / ".chat-transition.lock"):
        journal = _read(path)
        if owner not in journal["owners"]:
            raise TransitionConflict("chat transition owner is absent from the journal")
        if record.get("state") in {"probing", "verified"}:
            timestamp_key = "verifiedAt" if record["state"] == "verified" else "attemptedAt"
            names = ("state", "serviceName", "serviceId", "taskId", "sessionId", timestamp_key)
            record = {key: record[key] for key in (*names, "admission") if key in record}
        elif record.get("state") in {"pending", "withdrawn"}:
            record = {"state": record["state"]}
        else:
            raise TransitionConflict("invalid chat transition owner state")
        journal["owners"][owner] = record
        current = {item["state"] for item in journal["owners"].values() if item["state"] != "withdrawn"}
        journal["phase"] = ("blocked" if blocked else
                            "ready-to-promote" if current and current == {"verified"} else "owners-pending")
        journal["revision"] += 1
        journal["updatedAt"] = int(time.time())
        atomic_private_json(path, journal)
        return _validate_journal(journal)


def set_phase(path: Path, phase: str) -> dict:
    if phase not in {"blocked", "failed"}:
        raise TransitionConflict("unsupported chat transition phase")
    with model_lock(Path(path).parent.parent / ".chat-transition.lock"):
        journal = _read(path)
        journal["phase"] = phase
        journal["revision"] += 1
        journal["updatedAt"] = int(time.time())
        atomic_private_json(path, journal)
        return _validate_journal(journal)


def verify_owner_tasks(docker: str, journal: dict) -> None:
    """Read-only bind every owner probe to its currently running Gateway task."""
    for owner, record in journal["owners"].items():
        if record.get("state") == "withdrawn":
            continue
        if record.get("state") != "verified":
            raise TransitionConflict("not every active owner Gateway has a candidate acknowledgement")
        services = json.loads(subprocess.run(
            [docker, "service", "inspect", record["serviceName"]], check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30).stdout.decode("utf-8"))
        if not isinstance(services, list) or len(services) != 1:
            raise TransitionConflict("owner Gateway service is unavailable")
        service = services[0]
        spec = service.get("Spec") or {}
        if (service.get("ID") != record["serviceId"]
                or (spec.get("Labels") or {}).get("ai-stand.openclaw-tenant") != owner):
            raise TransitionConflict("owner Gateway identity changed after candidate proof")
        env = {}
        for pair in ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Env") or []:
            if isinstance(pair, str) and "=" in pair:
                name, value = pair.split("=", 1)
                if name in env:
                    raise TransitionConflict("owner Gateway has duplicate environment fields")
                env[name] = value
        try:
            allowed = json.loads(env.get("OPENCLAW_ALLOWED_MODELS", ""))
            providers = json.loads(env.get("OPENCLAW_PROVIDER_MODELS", ""))
        except json.JSONDecodeError as error:
            raise TransitionConflict("owner Gateway model inventory is invalid") from error
        if (env.get("OPENCLAW_CHAT_MODEL_ID") != journal["sourceModel"]
                or env.get("OPENCLAW_CHAT_TRANSITION_MODEL_ID") != journal["temporaryModelId"]
                or not isinstance(allowed, list) or journal["temporaryModelId"] not in allowed
                or not isinstance(providers, list) or journal["temporaryModelId"] not in providers):
            raise TransitionConflict("owner Gateway no longer retains the verified dual-model configuration")
        task_ids = subprocess.run(
            [docker, "service", "ps", "--no-trunc", "--quiet", "--filter", "desired-state=running",
             record["serviceId"]], check=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30).stdout.decode("ascii").split()
        if task_ids != [record["taskId"]]:
            raise TransitionConflict("owner Gateway task changed after candidate proof")
        task_rows = json.loads(subprocess.run(
            [docker, "inspect", "--type", "task", record["taskId"]], check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30).stdout.decode("utf-8"))
        if not isinstance(task_rows, list) or len(task_rows) != 1:
            raise TransitionConflict("owner Gateway task could not be re-attested")
        task = task_rows[0]
        task_status = task.get("Status") or {}
        container_id = (task_status.get("ContainerStatus") or {}).get("ContainerID")
        if (task.get("ID") != record["taskId"] or task.get("ServiceID") != record["serviceId"]
                or task.get("DesiredState") != "running" or task_status.get("State") != "running"
                or not isinstance(container_id, str) or not re.fullmatch(r"[a-f0-9]{64}", container_id)):
            raise TransitionConflict("owner Gateway task is no longer running")
        container_rows = json.loads(subprocess.run(
            [docker, "inspect", "--type", "container", container_id], check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30).stdout.decode("utf-8"))
        if not isinstance(container_rows, list) or len(container_rows) != 1:
            raise TransitionConflict("owner Gateway container could not be re-attested")
        container = container_rows[0]
        labels = (container.get("Config") or {}).get("Labels") or {}
        if (container.get("Id") != container_id or (container.get("State") or {}).get("Running") is not True
                or labels.get("com.docker.swarm.service.id") != record["serviceId"]
                or labels.get("com.docker.swarm.task.id") != record["taskId"]):
            raise TransitionConflict("owner Gateway container identity changed after candidate proof")


def promote_chat_bundle(*, state_root: Path, candidate_path: Path, active_path: Path, config_path: Path,
                        profile_path: Path, pins_path: Path, budgets_path: Path, receipt_path: Path,
                        catalog_path: Path, stack: str, docker: str) -> dict:
    """Promote only after every current owner Gateway has a matching probe receipt."""
    import subprocess
    from chat_candidate import validate_candidate
    from runtime_stage import check_desired_receipt
    from local_model_ready import canonical as model_canonical

    state_root = Path(state_root)
    cache_marker = state_root / "relay-cache.json"
    if cache_marker.exists() or cache_marker.is_symlink():
        raise TransitionConflict("read-only relayed model-state cache cannot be promoted")

    candidate = read_protected_json(candidate_path)
    active = read_protected_json(active_path)
    config = read_protected_json(config_path)
    profile = read_protected_json(profile_path)
    pins = read_protected_json(pins_path)
    budgets = read_protected_json(budgets_path)
    receipt = read_protected_json(receipt_path)
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    target_generation = candidate.get("desiredGeneration")
    journal_path = Path(state_root) / "chat-transitions" / f"{transition_key(candidate)}.json"
    now = int(time.time())
    key = transition_key(candidate)
    source_snapshot = require_source_snapshot_receipt(Path(state_root), candidate)
    source_postimage = require_source_postimage_receipt(Path(state_root), candidate)
    with model_lock(Path(state_root) / ".chat-transition.lock"), model_lock(MODEL_COMMIT_LOCK):
        if cache_marker.exists() or cache_marker.is_symlink():
            raise TransitionConflict("read-only relayed model-state cache cannot be promoted")
        candidate = read_protected_json(candidate_path)
        active = read_protected_json(active_path)
        config = read_protected_json(config_path)
        profile = read_protected_json(profile_path)
        pins = read_protected_json(pins_path)
        budgets = read_protected_json(budgets_path)
        receipt = read_protected_json(receipt_path)
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        if transition_key(candidate) != key:
            raise TransitionConflict("candidate identity changed while acquiring model locks")
        if require_source_snapshot_receipt(Path(state_root), candidate) != source_snapshot:
            raise TransitionConflict("chat source snapshot changed before bundle promotion")
        if require_source_postimage_receipt(Path(state_root), candidate) != source_postimage:
            raise TransitionConflict("chat source postimage changed before bundle promotion")
        target_generation = candidate["desiredGeneration"]
        now = int(time.time())
        journal = _validate_journal(read_protected_json(journal_path), key)
        require_no_chat_rollback_marker(Path(state_root), candidate)
        if journal["phase"] == "ready-to-promote":
            admission_now = int(time.time())
            active_owners = {owner: row for owner, row in journal["owners"].items()
                             if row.get("state") != "withdrawn"}
            if not active_owners:
                raise TransitionConflict("chat promotion has no currently admitted owners")
            for owner, row in active_owners.items():
                evidence = row.get("admission")
                if (not isinstance(evidence, dict) or evidence.get("tenantId") != owner
                        or evidence.get("sourceModel") != journal["sourceModel"]
                        or evidence.get("destinationModel") != journal["destinationModel"]
                        or type(evidence.get("generatedAt")) is not int
                        or not admission_now - 60 <= evidence["generatedAt"] <= admission_now + 10):
                    raise TransitionConflict("fresh Authentik owner/model admission proof is unavailable")
        if journal["phase"] in {"ready-to-promote", "promoted"} and \
                active.get("ready", {}).get("generation") == journal["desiredGeneration"]:
            source = candidate["source"]
            retirement_path = Path(active_path).parent / "retire" / f"chat-{journal['desiredGeneration']}.json"
            retirement = read_protected_json(retirement_path)
            expected_retirement = {
                "version": 1, "targetGeneration": journal["desiredGeneration"],
                "services": [{field: source[field] for field in
                               ("instance", "instanceGeneration", "routeService", "serviceId", "id")}],
                "phase": "awaiting-consumer-withdrawal",
            }
            if (model_canonical(active.get("applied")) != model_canonical(config)
                    or retirement != expected_retirement
                    or not journal["owners"]
                    or any(record.get("state") not in {"verified", "withdrawn"}
                           for record in journal["owners"].values())):
                raise TransitionConflict("promoted chat bundle has no matching owner and retirement records")
            if journal["phase"] == "ready-to-promote":
                journal["phase"] = "promoted"
                journal["revision"] += 1
                journal["updatedAt"] = now
                atomic_private_json(journal_path, journal)
                return {"status": "promoted", "generation": journal["desiredGeneration"],
                        "recoveredJournal": True}
            return {"status": "promoted", "generation": journal["desiredGeneration"]}
        if journal["phase"] != "ready-to-promote":
            return {"status": "pending", "reason": "owner_gateways_not_ready"}
        check_desired_receipt(receipt, config, target_generation, now)
        checked_candidate = validate_candidate(candidate, active, config, profile, catalog, pins,
                                              budgets, now, stack=stack)
        verify_owner_tasks(docker, journal)
        applied, ready = validate_bundle(active, profile, catalog, pins, budgets, now)
        if (applied["generation"] != journal["activeGeneration"]
                or target_generation != journal["desiredGeneration"]):
            raise TransitionConflict("active or desired model generation changed before promotion")
        old = [item for item in applied["inference"]
               if item.get("role") == "chat" and item.get("default") is True]
        desired = __import__("desired").plan(config, profile["instances"], catalog)
        new = [item for item in desired["inference"]
               if item.get("role") == "chat" and item.get("default") is True]
        if len(old) != 1 or len(new) != 1 or old[0]["id"] != journal["sourceModel"] \
                or new[0]["id"] != journal["destinationModel"]:
            raise TransitionConflict("chat model defaults differ from owner transition journal")
        ready_fields = {"instance", "instanceGeneration", "routeService", "id", "upstreamId", "contextWindow",
                        "maxTokens", "reasoning", "serviceId", "taskId", "imageId"}
        target_ready = {field: checked_candidate[field] for field in ready_fields}
        models = [{field: item[field] for field in ready_fields} for item in ready]
        models = [target_ready if item["instance"] == target_ready["instance"] else item for item in models]
        desired_chat = [item for item in desired["inference"]
                        if item.get("role") == "chat" and item.get("default") is True]
        if (len(desired_chat) != 1 or desired_chat[0].get("instance") != target_ready["instance"]
                or sum(item["instance"] == target_ready["instance"] for item in models) != 1):
            raise TransitionConflict("candidate readiness does not replace exactly the desired chat model")
        promoted_ready = {"version": 1, "generation": target_generation, "generatedAt": now,
                          "expiresAt": min(now + 60, candidate["expiresAt"]), "models": models}
        promoted = {"version": 1, "applied": config, "ready": promoted_ready}
        validate_bundle(promoted, profile, catalog, pins, budgets, now)
        if not receipt_path.is_file() or read_protected_json(receipt_path) != receipt:
            raise TransitionConflict("desired model receipt changed during promotion")
        current_active = read_protected_json(active_path)
        if hashlib.sha256(model_canonical(current_active["applied"])).hexdigest() != hashlib.sha256(
                model_canonical(active["applied"])).hexdigest():
            raise TransitionConflict("active model bundle changed during promotion")
        retire_root = Path(active_path).parent / "retire"
        if retire_root.is_symlink():
            raise TransitionConflict("unsafe model retirement directory")
        if not retire_root.exists():
            retire_root.mkdir(mode=0o700)
        info = retire_root.stat()
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise TransitionConflict("model retirement directory must be root-owned 0700")
        old_ready = next((item for item in ready if item["instance"] == old[0]["instance"]), None)
        if old_ready is None or target_ready["routeService"] == old_ready["routeService"]:
            raise TransitionConflict("chat candidate must have a distinct isolated runtime route")
        retirement = {"version": 1, "targetGeneration": target_generation,
                      "services": [{key: old_ready[key] for key in
                                    ("instance", "instanceGeneration", "routeService", "serviceId", "id")}],
                      "phase": "awaiting-consumer-withdrawal"}
        retirement_path = retire_root / f"chat-{target_generation}.json"
        if retirement_path.exists():
            if read_protected_json(retirement_path) != retirement:
                raise TransitionConflict("chat retirement record conflicts with existing state")
        else:
            atomic_private_json(retirement_path, retirement)
        target_preimage_path = Path(state_root) / "chat-transitions" / f"{key}.active-target-postimage.json"
        target_record = {"version": 1, "key": key,
                         "activeSha256": hashlib.sha256(canonical(promoted)).hexdigest(),
                         "bundle": promoted}
        if target_preimage_path.exists() or target_preimage_path.is_symlink():
            if read_protected_json(target_preimage_path) != target_record:
                raise TransitionConflict("authoritative target active bundle preimage conflicts")
        else:
            atomic_private_json(target_preimage_path, target_record)
        atomic_private_json(active_path, promoted)
        journal["phase"] = "promoted"
        journal["revision"] += 1
        journal["updatedAt"] = int(time.time())
        atomic_private_json(journal_path, journal)
    return {"status": "promoted", "generation": target_generation,
            "oldRoute": old_ready["routeService"], "newRoute": target_ready["routeService"]}
