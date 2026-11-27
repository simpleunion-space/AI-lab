#!/usr/bin/env python3
"""Publish and consume short-lived embedding candidates through Swarm Configs.

The Config contains only model/task identities and readiness metadata. It is
not a credential or authorization grant. The receiving controller validates
the exact source task, target task, generation, dimensions, and lease again
before using the candidate.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from local_model_ready import MAX_BYTES, MAX_LEASE_SECONDS, canonical
from publish_ready import atomic_private_json
from desired import read_protected_json
from embedding_relay import verify_received


LABEL = "ai-stand.embedding-candidate"
LABELS = {
    LABEL: "true",
    LABEL + ".source-generation": None,
    LABEL + ".target-generation": None,
    LABEL + ".expires-at": None,
}
_GENERATION = re.compile(r"[a-f0-9]{64}\Z")
_CONFIG_NAME = re.compile(r"ai-stand-embedding-candidate-[a-f0-9]{12}-[0-9]{10}-[a-f0-9]{8}\Z")
_MAX_CONFIG_BYTES = 400_000
TERMINAL_LABEL = "ai-stand.embedding-terminal"
_TERMINAL_NAME = re.compile(r"ai-stand-embedding-terminal-[a-f0-9]{24}-[a-f0-9]{8}\Z")


class CandidateConfigError(RuntimeError):
    """A temporary candidate Config is missing, stale, or inconsistent."""


def _tree_digest(root: Path) -> str:
    if root.is_symlink() or not root.is_dir():
        raise CandidateConfigError("Open WebUI Chroma proof path is not a real directory")
    entries = []
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in tuple(directories):
            path = current_path / name
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise CandidateConfigError("Open WebUI Chroma tree contains an unsupported directory")
            entries.append({"type": "directory", "path": path.relative_to(root).as_posix()})
        for name in files:
            path = current_path / name
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or before.st_nlink != 1:
                raise CandidateConfigError("Open WebUI Chroma tree contains an unsupported file")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            digest = hashlib.sha256()
            with os.fdopen(fd, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if (opened.st_dev, opened.st_ino, opened.st_size) != (before.st_dev, before.st_ino, before.st_size):
                    raise CandidateConfigError("Open WebUI Chroma tree changed during proof")
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
                if after.st_mtime_ns != opened.st_mtime_ns:
                    raise CandidateConfigError("Open WebUI Chroma file changed during proof")
            entries.append({"type": "file", "path": path.relative_to(root).as_posix(),
                            "sha256": digest.hexdigest()})
    entries.sort(key=lambda item: (item["path"], item["type"]))
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _verify_chroma_switch(transaction_id: str, proof: dict, receipt_path: Path,
                          live_path: Path, quarantine_path: Path, *,
                          allow_live_mutations: bool = False,
                          receipt_value: dict | None = None,
                          node_receipt_path: Path | None = None,
                          candidate_path_override: Path | None = None) -> dict:
    if receipt_value is not None:
        raw = (json.dumps(receipt_value, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if hashlib.sha256(raw).hexdigest() != proof.get("chromaSwitchReceiptSha256"):
            raise CandidateConfigError("Open WebUI Chroma switch metadata receipt changed")
        expected_manager_fields = {"version", "transactionId", "serviceId", "nodeId", "imageRef", "imageId",
                                   "serviceSpecSha256", "nodeServiceSpecSha256", "nodeReceiptSha256", "sourceTreeSha256",
                                   "candidateTreeSha256", "state"}
        if (set(receipt_value) != expected_manager_fields or receipt_value.get("version") != 1
                or receipt_value.get("transactionId") != transaction_id
                or receipt_value.get("state") != "candidate-live"
                or receipt_value.get("serviceId") != (proof.get("openwebui") or {}).get("serviceId")
                or receipt_value.get("nodeId") != (proof.get("openwebui") or {}).get("nodeId")
                or receipt_value.get("imageRef") != (proof.get("openwebui") or {}).get("imageRef")
                or receipt_value.get("candidateTreeSha256") != proof.get("chromaCandidateTreeSha256")
                or receipt_value.get("sourceTreeSha256") != (proof.get("openwebui") or {}).get("sourceQuarantineSha256")
                or not re.fullmatch(r"[a-f0-9]{64}", str(receipt_value.get("nodeServiceSpecSha256", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(receipt_value.get("nodeReceiptSha256", "")))
                or node_receipt_path is None):
            raise CandidateConfigError("Open WebUI Chroma node receipt binding is incomplete")
        info = node_receipt_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 16384):
            raise CandidateConfigError("Open WebUI Chroma node receipt metadata is unsafe")
        node_raw = node_receipt_path.read_bytes()
        if hashlib.sha256(node_raw).hexdigest() != receipt_value.get("nodeReceiptSha256"):
            raise CandidateConfigError("Open WebUI Chroma node receipt changed")
        try:
            node_receipt = json.loads(node_raw)
        except (ValueError, UnicodeError) as error:
            raise CandidateConfigError("Open WebUI Chroma node receipt is invalid") from error
        candidate_path = Path(node_receipt.get("candidatePath", "")) if isinstance(node_receipt, dict) else Path(".")
        node_quarantine = Path(node_receipt.get("quarantinePath", "")) if isinstance(node_receipt, dict) else Path(".")
        identity = node_receipt.get("identity") if isinstance(node_receipt, dict) else None
        expected_candidate = candidate_path_override or quarantine_path.parent / "chroma-candidate"
        if (not isinstance(node_receipt, dict) or node_receipt.get("transactionId") != transaction_id
                or node_receipt.get("state") != "candidate-live"
                or node_receipt.get("sourceTreeSha256") != receipt_value.get("sourceTreeSha256")
                or node_receipt.get("candidateTreeSha256") != receipt_value.get("candidateTreeSha256")
                or node_receipt.get("serviceId") != receipt_value.get("serviceId")
                or node_receipt.get("nodeId") != receipt_value.get("nodeId")
                or node_receipt.get("imageId") != receipt_value.get("imageId")
                or node_receipt.get("imageRef") != receipt_value.get("imageRef")
                or node_receipt.get("serviceSpecSha256") != receipt_value.get("nodeServiceSpecSha256")
                or not isinstance(identity, dict) or identity.get("transactionId") != transaction_id
                or identity.get("serviceId") != receipt_value.get("serviceId")
                or identity.get("nodeId") != receipt_value.get("nodeId")
                or identity.get("imageRef") != receipt_value.get("imageRef")
                or identity.get("imageId") != receipt_value.get("imageId")
                or identity.get("serviceSpecSha256") != receipt_value.get("nodeServiceSpecSha256")
                or not candidate_path.is_absolute() or not node_quarantine.is_absolute()
                or not str(candidate_path).endswith(f"/.ai-stand-embedding/{transaction_id}/chroma-candidate")
                or not str(node_receipt.get("sourcePath", "")).endswith("/vector_db")
                or not str(node_quarantine).endswith(f".vector-db-source-{transaction_id}")
                or expected_candidate != candidate_path_override
                or expected_candidate != (live_path.parent / ".ai-stand-embedding" /
                                          transaction_id / "chroma-candidate")
                or _tree_digest(candidate_path) != proof.get("chromaCandidateTreeSha256")
                or _tree_digest(quarantine_path) != receipt_value.get("sourceTreeSha256")
                or not live_path.is_dir() or live_path.is_symlink()
                or (not allow_live_mutations and _tree_digest(live_path) != proof.get("chromaCandidateTreeSha256"))):
            raise CandidateConfigError("Open WebUI Chroma node data differs from its exact receipt")
        return receipt_value
    info = receipt_path.lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 16384):
        raise CandidateConfigError("Open WebUI Chroma switch receipt metadata is unsafe")
    fd = os.open(receipt_path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        raw = stream.read(16385)
        after = os.fstat(stream.fileno())
    if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            or len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != proof.get("chromaSwitchReceiptSha256")):
        raise CandidateConfigError("Open WebUI Chroma switch receipt changed before active CAS")
    try:
        receipt = json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise CandidateConfigError("Open WebUI Chroma switch receipt is invalid") from error
    candidate_path = Path(receipt.get("candidatePath", "")) if isinstance(receipt, dict) else Path(".")
    live_ok = (live_path.is_dir() and not live_path.is_symlink()) if allow_live_mutations else (
        _tree_digest(live_path) == proof.get("chromaCandidateTreeSha256"))
    if (not isinstance(receipt, dict) or receipt.get("transactionId") != transaction_id
            or receipt.get("state") != "candidate-live"
            or receipt.get("candidateTreeSha256") != proof.get("chromaCandidateTreeSha256")
            or receipt.get("sourceTreeSha256") != (proof.get("openwebui") or {}).get("sourceQuarantineSha256")
            or (not allow_live_mutations and receipt.get("sourcePath") != str(live_path))
            or receipt.get("quarantinePath") != str(quarantine_path)
            or not live_ok
            or (allow_live_mutations and (not candidate_path.is_absolute()
                or candidate_path.is_symlink() or _tree_digest(candidate_path)
                   != proof.get("chromaCandidateTreeSha256")))
            or _tree_digest(quarantine_path) != receipt.get("sourceTreeSha256")):
        raise CandidateConfigError("Open WebUI candidate or retained source Chroma tree changed")
    return receipt


_MANAGER_STAGE_NAME = ".embedding-manager-stage.json"


def _manager_stage_identity(transaction_id: str, source_generation: str, target_generation: str,
                            candidate: dict, proof: dict) -> dict:
    candidate_identity = {key: candidate.get(key) for key in (
        "activeGeneration", "desiredGeneration", "source", "candidate")}
    return {
        "transactionId": transaction_id, "sourceGeneration": source_generation,
        "targetGeneration": target_generation,
        "candidateIdentitySha256": hashlib.sha256(canonical(candidate_identity)).hexdigest(),
        "consumerProofSha256": hashlib.sha256(canonical(proof)).hexdigest(),
        "chromaReceiptSha256": proof.get("chromaSwitchReceiptSha256"),
    }


def _read_manager_stage(path: Path) -> dict | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 16384):
        raise CandidateConfigError("ai01 manager-stage fence metadata is unsafe")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            raw = stream.read(16385)
        if ((opened.st_dev, opened.st_ino, opened.st_size) != (info.st_dev, info.st_ino, info.st_size)
                or len(raw) > 16384):
            raise CandidateConfigError("ai01 manager-stage fence changed during read")
        value = json.loads(raw)
    except (OSError, ValueError, TypeError, UnicodeError) as error:
        raise CandidateConfigError("ai01 manager-stage fence is unreadable") from error
    fields = {"version", "transactionId", "sourceGeneration", "targetGeneration",
              "candidateIdentitySha256", "consumerProofSha256", "chromaReceiptSha256",
              "phase", "createdAt", "expiresAt"}
    if (not isinstance(value, dict) or set(value) != fields or value.get("version") != 1
            or value.get("phase") not in ("attesting", "committed")
            or any(not _GENERATION.fullmatch(str(value.get(key, ""))) for key in
                   ("sourceGeneration", "targetGeneration", "candidateIdentitySha256",
                    "consumerProofSha256", "chromaReceiptSha256"))
            or not re.fullmatch(r"[0-9a-f]{24}", str(value.get("transactionId", "")))
            or type(value.get("createdAt")) is not int or type(value.get("expiresAt")) is not int
            or not value["createdAt"] < value["expiresAt"]
            or value["expiresAt"] - value["createdAt"] > 300):
        raise CandidateConfigError("ai01 manager-stage fence schema is invalid")
    return value


def _begin_manager_stage(active_path: Path, identity: dict, *, now: int, lease_seconds: int = 300) -> Path:
    """Persist an ai01-local, tx-bound stage fence while the model lock is held."""
    if type(now) is not int or type(lease_seconds) is not int or not 30 <= lease_seconds <= 300:
        raise CandidateConfigError("ai01 manager-stage lease is invalid")
    path = active_path.parent / _MANAGER_STAGE_NAME
    previous = _read_manager_stage(path)
    if previous is not None:
        same = all(previous.get(key) == value for key, value in identity.items())
        if not same:
            if previous.get("phase") == "committed":
                active = read_protected_json(active_path)
                if active.get("ready", {}).get("generation") != previous.get("targetGeneration"):
                    raise CandidateConfigError("ai01 manager-stage terminal receipt differs from active bundle")
            elif previous.get("expiresAt", 0) > now:
                raise CandidateConfigError("another ai01 embedding stage holds the manager fence")
            else:
                active = read_protected_json(active_path)
                generation = active.get("ready", {}).get("generation")
                if generation != previous.get("sourceGeneration"):
                    raise CandidateConfigError("expired ai01 manager-stage outcome is unknown")
        elif previous.get("phase") == "attesting" and previous.get("expiresAt", 0) > now:
            raise CandidateConfigError("matching ai01 manager-stage is already in progress")
        elif previous.get("phase") == "attesting":
            active = read_protected_json(active_path)
            generation = active.get("ready", {}).get("generation")
            if generation == previous.get("targetGeneration"):
                raise CandidateConfigError("ai01 manager-stage needs terminal proof repair after active CAS")
            if generation != previous.get("sourceGeneration"):
                raise CandidateConfigError("expired ai01 manager-stage active generation is ambiguous")
    record = {"version": 1, **identity, "phase": "attesting", "createdAt": now,
              "expiresAt": now + lease_seconds}
    atomic_private_json(path, record)
    return path


def _complete_manager_stage(path: Path, identity: dict, *, now: int) -> None:
    record = _read_manager_stage(path)
    if record is None or any(record.get(key) != value for key, value in identity.items()):
        raise CandidateConfigError("ai01 manager-stage fence changed before commit completion")
    record["phase"] = "committed"
    record["expiresAt"] = now + 300
    atomic_private_json(path, record)


def _payload(candidate: dict, ready: dict, profile: dict, *, now: int) -> bytes:
    verify_received(candidate, ready, profile, now)
    value = {"version": 1, "candidate": candidate, "ready": ready, "profile": profile}
    raw = canonical(value)
    if len(raw) > _MAX_CONFIG_BYTES:
        raise ValueError("candidate Config exceeds the bounded size")
    return raw


def _record_payload(record: object, *, now: int) -> tuple[dict, bytes]:
    if (not isinstance(record, dict) or not {"ID", "Spec"}.issubset(record)
            or set(record) - {"ID", "Version", "CreatedAt", "UpdatedAt", "Spec"}):
        raise ValueError("invalid Swarm Config object")
    spec = record.get("Spec")
    if not isinstance(spec, dict) or set(spec) - {"Name", "Labels", "Data", "Templating"}:
        raise ValueError("invalid Swarm Config specification")
    name, labels, encoded = spec.get("Name"), spec.get("Labels"), spec.get("Data")
    if (not isinstance(name, str) or not _CONFIG_NAME.fullmatch(name)
            or not isinstance(labels, dict) or not isinstance(encoded, str)
            or set(labels) != set(LABELS)):
        raise ValueError("invalid embedding candidate Config labels")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("invalid embedding candidate Config data") from error
    if not raw or len(raw) > _MAX_CONFIG_BYTES:
        raise ValueError("embedding candidate Config size is invalid")
    envelope = json.loads(raw)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "candidate", "ready", "profile"}
            or type(envelope.get("version")) is not int or envelope["version"] != 1
            or not isinstance(envelope.get("candidate"), dict)
            or not isinstance(envelope.get("ready"), dict)
            or not isinstance(envelope.get("profile"), dict)):
        raise ValueError("invalid embedding candidate Config envelope")
    candidate = envelope["candidate"]
    source = candidate.get("source")
    target = candidate.get("candidate")
    if not isinstance(source, dict) or not isinstance(target, dict):
        raise ValueError("candidate source or target identity is missing")
    source_generation, target_generation = source.get("generation"), target.get("generation")
    expires_at = candidate.get("expiresAt")
    content_id = hashlib.sha256(raw).hexdigest()[:8]
    if (not isinstance(source_generation, str) or not _GENERATION.fullmatch(source_generation)
            or not isinstance(target_generation, str) or not _GENERATION.fullmatch(target_generation)
            or type(expires_at) is not int or expires_at <= now
            or labels.get(LABEL) != "true"
            or labels.get(LABEL + ".source-generation") != source_generation
            or labels.get(LABEL + ".target-generation") != target_generation
            or labels.get(LABEL + ".expires-at") != str(expires_at)
            or name != f"ai-stand-embedding-candidate-{target_generation[:12]}-{candidate.get('generatedAt')}-{content_id}"):
        raise ValueError("embedding candidate Config identity or lease differs")
    verify_received(candidate, envelope["ready"], envelope["profile"], now)
    return envelope, raw


def select_candidate(records: list[object], *, now: int | None = None) -> tuple[dict, bytes] | None:
    """Select the newest valid unexpired candidate; reject equal-time drift."""
    now = int(time.time()) if now is None else now
    available = []
    for record in records:
        try:
            envelope, raw = _record_payload(record, now=now)
        except ValueError as error:
            # Expired records are expected during cleanup; malformed current
            # records fail closed instead of falling back to an older lease.
            spec = record.get("Spec") if isinstance(record, dict) else None
            labels = spec.get("Labels") if isinstance(spec, dict) else None
            expiry = labels.get(LABEL + ".expires-at") if isinstance(labels, dict) else None
            if isinstance(expiry, str) and expiry.isdigit() and int(expiry) <= now:
                continue
            raise CandidateConfigError("embedding candidate Config validation failed") from error
        available.append((envelope["candidate"]["generatedAt"], envelope["candidate"]["expiresAt"],
                          envelope, raw))
    if not available:
        return None
    newest_generated = max(item[0] for item in available)
    newest = [item for item in available if item[0] == newest_generated]
    payloads = {item[3] for item in newest}
    if len(payloads) != 1:
        raise CandidateConfigError("conflicting embedding candidate Configs share a lease timestamp")
    selected = max(newest, key=lambda item: item[1])
    return selected[2], selected[3]


def _docker(docker: str, args: list[str], *, input_bytes: bytes | None = None) -> bytes:
    try:
        result = subprocess.run([docker, *args], input=input_bytes, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CandidateConfigError("Docker Config operation failed") from error
    if result.returncode != 0:
        raise CandidateConfigError("Docker Config operation failed")
    return result.stdout


def _config_records(docker: str) -> list[dict]:
    raw = _docker(docker, ["config", "ls", "--filter", f"label={LABEL}=true", "--format", "{{.Name}}"])
    names = [line.strip() for line in raw.decode("utf-8").splitlines() if line.strip()]
    if len(names) > 64 or any(not _CONFIG_NAME.fullmatch(name) for name in names):
        raise CandidateConfigError("embedding candidate Config inventory is invalid")
    records = []
    for name in names:
        value = json.loads(_docker(docker, ["config", "inspect", name]))
        if not isinstance(value, list) or len(value) != 1:
            raise CandidateConfigError("embedding candidate Config inspect is ambiguous")
        records.append(value[0])
    return records


def _load_inputs(paths: tuple[Path, ...]) -> list[dict]:
    try:
        return [read_protected_json(path) for path in paths]
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        raise CandidateConfigError("protected embedding candidate inputs are unavailable") from error


def _labels(candidate: dict) -> dict[str, str]:
    source = candidate["source"]["generation"]
    target = candidate["candidate"]["generation"]
    return {
        LABEL: "true",
        LABEL + ".source-generation": source,
        LABEL + ".target-generation": target,
        LABEL + ".expires-at": str(candidate["expiresAt"]),
    }


def publish(docker: str, candidate_path: Path, active_path: Path, desired_path: Path,
            profile_path: Path, *, pins_path: Path, budgets_path: Path,
            catalog_path: Path, now: int | None = None) -> dict:
    """Publish a validated, non-secret candidate bundle as an immutable Config."""
    now = int(time.time()) if now is None else now
    paths = (candidate_path, active_path, desired_path, profile_path, pins_path, budgets_path)
    snapshots = _load_inputs(paths)
    candidate, active, desired, profile, pins, budgets = snapshots
    catalog = json.loads(catalog_path.read_bytes())
    from embedding_candidate import validate_candidate
    validate_candidate(candidate, active, desired, profile, catalog, pins, budgets, now)
    ready = active.get("ready")
    if not isinstance(ready, dict):
        raise CandidateConfigError("active readiness bundle is unavailable")
    raw = _payload(candidate, ready, profile, now=now)
    target = candidate["candidate"]["generation"]
    content_id = hashlib.sha256(raw).hexdigest()[:8]
    name = f"ai-stand-embedding-candidate-{target[:12]}-{candidate['generatedAt']}-{content_id}"
    labels = _labels(candidate)
    command = ["config", "create"]
    for key, value in sorted(labels.items()):
        command.extend(["--label", f"{key}={value}"])
    command.extend([name, "-"])
    try:
        created_id = _docker(docker, command, input_bytes=raw).decode("utf-8").strip()
        created_new = True
    except CandidateConfigError:
        # Retries are idempotent only if the deterministic name already holds
        # exactly this immutable payload and label set.
        inspect = json.loads(_docker(docker, ["config", "inspect", name]))
        if not isinstance(inspect, list) or len(inspect) != 1:
            raise
        existing, existing_raw = _record_payload(inspect[0], now=now)
        if existing_raw != raw or existing["candidate"] != candidate:
            raise CandidateConfigError("embedding candidate Config name is already bound to other data") from None
        created_id = str(inspect[0].get("ID", ""))
        created_new = False
    if not created_id or any(char.isspace() for char in created_id):
        raise CandidateConfigError("Docker Config create returned an invalid identity")
    try:
        inspect = json.loads(_docker(docker, ["config", "inspect", created_id]))
        if not isinstance(inspect, list) or len(inspect) != 1:
            raise CandidateConfigError("created embedding Config cannot be inspected")
        observed, observed_raw = _record_payload(inspect[0], now=now)
        if observed_raw != raw or observed["candidate"] != candidate:
            raise CandidateConfigError("created embedding Config differs from its inputs")
        current = _load_inputs(paths)
        if current != snapshots or json.loads(catalog_path.read_bytes()) != catalog:
            raise CandidateConfigError("embedding candidate inputs changed during publication")
        validate_candidate(current[0], current[1], current[2], current[3], catalog,
                           current[4], current[5], now)
    except BaseException:
        # Remove only the exact Config created by this call. Never clean up by
        # a broad name prefix after an incomplete publication.
        if created_new:
            try:
                _docker(docker, ["config", "rm", created_id])
            except CandidateConfigError:
                pass
        raise
    _prune_expired(docker, now=now, keep_id=created_id)
    return {"status": "published", "sourceGeneration": candidate["source"]["generation"],
            "targetGeneration": target, "expiresAt": candidate["expiresAt"]}


def _candidate_identity(snapshot: object, *, now: int) -> dict | None:
    """Return immutable source/target bindings for a structurally sound lease, including expired ones."""
    fields = {"version", "generatedAt", "expiresAt", "activeGeneration", "desiredGeneration", "source", "candidate"}
    model_fields = {"modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema",
                    "generation", "routeService", "serviceId", "taskId"}
    if (not isinstance(snapshot, dict) or set(snapshot) != fields
            or type(snapshot.get("version")) is not int or snapshot["version"] != 1
            or type(snapshot.get("generatedAt")) is not int or type(snapshot.get("expiresAt")) is not int
            or snapshot["generatedAt"] > now + 10
            or not 0 < snapshot["expiresAt"] - snapshot["generatedAt"] <= 900
            or not _GENERATION.fullmatch(str(snapshot.get("activeGeneration", "")))
            or not _GENERATION.fullmatch(str(snapshot.get("desiredGeneration", "")))
            or snapshot["activeGeneration"] == snapshot["desiredGeneration"]):
        return None
    source, target = snapshot.get("source"), snapshot.get("candidate")
    if (not isinstance(source, dict) or set(source) != model_fields
            or not isinstance(target, dict) or set(target) != model_fields | {"temporaryModelId"}):
        return None
    for row in (source, target):
        values = {key: row[key] for key in ("modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema")}
        if (not isinstance(row.get("modelId"), str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}", row["modelId"])
                or not isinstance(row.get("modelSha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", row["modelSha256"])
                or type(row.get("dimensions")) is not int or not 0 < row["dimensions"] <= 65536
                or not isinstance(row.get("runtimeImageId"), str)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", row["runtimeImageId"])
                or row.get("memorySchema") != "openclaw-lancedb-v1"
                or row.get("generation") != hashlib.sha256(canonical(values)).hexdigest()
                or not re.fullmatch(r"[a-z0-9]{25}", str(row.get("serviceId", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(row.get("taskId", "")))
                or not isinstance(row.get("routeService"), str)):
            return None
    if (target.get("temporaryModelId") != "migration/embedding-" + target["generation"][:24]
            or source["generation"] == target["generation"]):
        return None
    return {key: snapshot[key] for key in ("activeGeneration", "desiredGeneration", "source", "candidate")}


def _config_candidate(record: object, *, now: int) -> tuple[str, dict] | None:
    """Parse just enough immutable Config identity to safely remove an exact completed lease."""
    if (not isinstance(record, dict) or not {"ID", "Spec"}.issubset(record)
            or set(record) - {"ID", "Version", "CreatedAt", "UpdatedAt", "Spec"}
            or not isinstance(record.get("ID"), str)
            or not re.fullmatch(r"[a-f0-9]{25,64}", record["ID"])):
        return None
    spec = record.get("Spec")
    if (not isinstance(spec, dict) or set(spec) - {"Name", "Labels", "Data", "Templating"}):
        return None
    name, labels, encoded = spec.get("Name"), spec.get("Labels"), spec.get("Data")
    if (not isinstance(name, str) or not _CONFIG_NAME.fullmatch(name)
            or not isinstance(labels, dict) or set(labels) != set(LABELS)
            or not isinstance(encoded, str)):
        return None
    try:
        raw = base64.b64decode(encoded, validate=True)
        if not raw or len(raw) > _MAX_CONFIG_BYTES:
            return None
        envelope = json.loads(raw)
    except (ValueError, TypeError, UnicodeError):
        return None
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "candidate", "ready", "profile"}
            or type(envelope.get("version")) is not int or envelope["version"] != 1
            or not isinstance(envelope.get("ready"), dict) or not isinstance(envelope.get("profile"), dict)):
        return None
    candidate = envelope.get("candidate")
    identity = _candidate_identity(candidate, now=now)
    if identity is None:
        return None
    expires = candidate["expiresAt"]
    target_generation = identity["candidate"]["generation"]
    content_id = hashlib.sha256(raw).hexdigest()[:8]
    if (labels.get(LABEL) != "true"
            or labels.get(LABEL + ".source-generation") != identity["source"]["generation"]
            or labels.get(LABEL + ".target-generation") != target_generation
            or labels.get(LABEL + ".expires-at") != str(expires)
            or name != f"ai-stand-embedding-candidate-{target_generation[:12]}-{candidate['generatedAt']}-{content_id}"):
        return None
    return record["ID"], identity


def _terminal_config(record: object, *, now: int) -> tuple[str, dict] | None:
    """Validate an immutable Swarm Config proving one completed transition."""
    if (not isinstance(record, dict) or not {"ID", "Spec"}.issubset(record)
            or set(record) - {"ID", "Version", "CreatedAt", "UpdatedAt", "Spec"}
            or not isinstance(record.get("ID"), str)
            or not re.fullmatch(r"[a-f0-9]{25,64}", record["ID"])):
        return None
    spec = record["Spec"]
    if (not isinstance(spec, dict) or set(spec) - {"Name", "Labels", "Data", "Templating"}
            or not isinstance(spec.get("Name"), str) or not _TERMINAL_NAME.fullmatch(spec["Name"])
            or not isinstance(spec.get("Labels"), dict)
            or not isinstance(spec.get("Data"), str)):
        return None
    labels = spec["Labels"]
    expected_labels = {TERMINAL_LABEL, TERMINAL_LABEL + ".transaction-id",
                       TERMINAL_LABEL + ".source-generation", TERMINAL_LABEL + ".target-generation",
                       TERMINAL_LABEL + ".candidate-identity-sha256"}
    if set(labels) != expected_labels:
        return None
    try:
        raw = base64.b64decode(spec["Data"], validate=True)
        payload = json.loads(raw)
    except (ValueError, TypeError, UnicodeError):
        return None
    fields = {"version", "phase", "transactionId", "sourceGeneration", "targetGeneration",
              "candidateIdentity", "journalRevision", "journalSha256", "routeProofSha256", "completedAt"}
    if (not raw or len(raw) > 16384 or not isinstance(payload, dict) or set(payload) != fields
            or type(payload.get("version")) is not int or payload["version"] != 1
            or payload.get("phase") != "complete"
            or not re.fullmatch(r"[0-9a-f]{24}", str(payload.get("transactionId", "")))
            or type(payload.get("journalRevision")) is not int or payload["journalRevision"] < 1
            or type(payload.get("completedAt")) is not int or payload["completedAt"] > now + 10
            or not _GENERATION.fullmatch(str(payload.get("journalSha256", "")))
            or not _GENERATION.fullmatch(str(payload.get("routeProofSha256", "")))):
        return None
    parts = payload.get("candidateIdentity")
    if not isinstance(parts, dict) or set(parts) != {"activeGeneration", "desiredGeneration", "source", "candidate"}:
        return None
    stub = {"version": 1, "generatedAt": payload["completedAt"], "expiresAt": payload["completedAt"] + 1,
            **parts}
    identity = _candidate_identity(stub, now=payload["completedAt"])
    if (identity is None or payload.get("sourceGeneration") != identity["source"]["generation"]
            or payload.get("targetGeneration") != identity["candidate"]["generation"]
            or labels.get(TERMINAL_LABEL) != "true"
            or labels.get(TERMINAL_LABEL + ".transaction-id") != payload["transactionId"]
            or labels.get(TERMINAL_LABEL + ".source-generation") != payload["sourceGeneration"]
            or labels.get(TERMINAL_LABEL + ".target-generation") != payload["targetGeneration"]
            or labels.get(TERMINAL_LABEL + ".candidate-identity-sha256")
               != hashlib.sha256(canonical(parts)).hexdigest()
            or raw != canonical(payload)
            or spec["Name"] != "ai-stand-embedding-terminal-" + payload["transactionId"] + "-"
               + hashlib.sha256(raw).hexdigest()[:8]):
        return None
    return record["ID"], identity


def clear_promoted(docker: str, *, candidate_path: Path, active_path: Path, desired_path: Path,
                   profile_path: Path, pins_path: Path, budgets_path: Path, catalog_path: Path,
                   lock_path: Path, now: int | None = None) -> dict:
    """Remove only the exact manager candidate whose desired bundle is already active."""
    now = int(time.time()) if now is None else now
    paths = (candidate_path, active_path, desired_path, profile_path, pins_path, budgets_path)
    from publish_ready import model_lock
    from desired import instance_generation, plan

    with model_lock(lock_path):
        snapshots = _load_inputs(paths)
        candidate, active, desired_config, profile, pins, budgets = snapshots
        catalog = json.loads(catalog_path.read_bytes())
        identity = _candidate_identity(candidate, now=now)
        if identity is None:
            raise CandidateConfigError("manager embedding candidate identity is invalid")
        if (not isinstance(active, dict) or set(active) != {"version", "applied", "ready"}
                or not isinstance(active.get("ready"), dict)):
            return {"status": "not-promoted"}
        applied = plan(active["applied"], profile["instances"], catalog)
        if (applied["generation"] != identity["desiredGeneration"]
                or candidate["activeGeneration"] == applied["generation"]):
            return {"status": "not-promoted"}
        target_models = [model for model in applied["inference"] if model.get("role") == "embedding"]
        if len(target_models) != 1:
            return {"status": "not-promoted"}
        model = target_models[0]
        target = identity["candidate"]
        instance = profile["instances"].get(model["instance"])
        target_instance_generation = instance_generation(
            model, instance, pins.get("instances", {}).get(model["instance"]),
            budgets.get("instances", {}).get(model["instance"]))
        if (not isinstance(instance, dict)
                or target["modelId"] != model["artifact"] or target["modelSha256"] != model["sha256"]
                or target["runtimeImageId"] != pins.get("instances", {}).get(model["instance"])
                or target["routeService"] != instance.get("service") + "-" + target_instance_generation[:12]):
            return {"status": "not-promoted"}
        ready = active["ready"]
        ready_models = ready.get("models")
        if ready.get("generation") != applied["generation"] or not isinstance(ready_models, list):
            return {"status": "not-promoted"}
        matches = [item for item in ready_models if isinstance(item, dict)
                   and item.get("instance") == model["instance"] and item.get("role", "embedding") == "embedding"]
        if (len(matches) != 1 or matches[0].get("upstreamId") != target["modelId"]
                or matches[0].get("id") != model["id"] or matches[0].get("imageId") != target["runtimeImageId"]
                or matches[0].get("routeService") != target["routeService"]
                or matches[0].get("serviceId") != target["serviceId"]
                or matches[0].get("taskId") != target["taskId"]):
            return {"status": "not-promoted"}

        terminal_raw = _docker(docker, ["config", "ls", "--filter", f"label={TERMINAL_LABEL}=true",
                                        "--format", "{{.Name}}"])
        terminal_names = [line.strip() for line in terminal_raw.decode("utf-8").splitlines() if line.strip()]
        if len(terminal_names) > 64 or any(not _TERMINAL_NAME.fullmatch(name) for name in terminal_names):
            raise CandidateConfigError("terminal proof Config inventory is invalid")
        terminal_ids = []
        for name in terminal_names:
            records = json.loads(_docker(docker, ["config", "inspect", name]))
            if not isinstance(records, list) or len(records) != 1:
                raise CandidateConfigError("terminal proof Config inspect is ambiguous")
            parsed = _terminal_config(records[0], now=now)
            if parsed is not None and parsed[1] == identity:
                terminal_ids.append(parsed[0])
        if len(terminal_ids) != 1:
            return {"status": "not-terminal"}

        raw = _docker(docker, ["config", "ls", "--filter", f"label={LABEL}=true", "--format", "{{.Name}}"])
        names = [line.strip() for line in raw.decode("utf-8").splitlines() if line.strip()]
        if len(names) > 64 or any(not _CONFIG_NAME.fullmatch(name) for name in names):
            raise CandidateConfigError("embedding candidate Config inventory is invalid")
        remove_ids = []
        for name in names:
            records = json.loads(_docker(docker, ["config", "inspect", name]))
            if not isinstance(records, list) or len(records) != 1:
                raise CandidateConfigError("embedding candidate Config inspect is ambiguous")
            parsed = _config_candidate(records[0], now=now)
            if parsed is not None and parsed[1] == identity:
                remove_ids.append(parsed[0])
        for config_id in sorted(set(remove_ids)):
            _docker(docker, ["config", "rm", config_id])

        if _load_inputs(paths) != snapshots or json.loads(catalog_path.read_bytes()) != catalog:
            raise CandidateConfigError("promoted candidate changed during exact cleanup")
        info = candidate_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise CandidateConfigError("manager candidate file is unsafe to remove")
        candidate_path.unlink()
        _docker(docker, ["config", "rm", terminal_ids[0]])
        return {"status": "cleared", "sourceGeneration": identity["source"]["generation"],
                "targetGeneration": identity["candidate"]["generation"],
                "configsRemoved": len(set(remove_ids)), "terminalProofRemoved": True}


def _private_parent(path: Path) -> None:
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or any(part.is_symlink() for part in (path, *path.parents)):
        raise CandidateConfigError("candidate output path is unsafe")
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700)
    info = path.parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise CandidateConfigError("candidate output directory must be root-owned 0700")


def receive(docker: str, output: Path, *, now: int | None = None) -> dict:
    """Copy the latest manager-published candidate into private tenant state."""
    selected = select_candidate(_config_records(docker), now=now)
    if selected is None:
        return {"status": "unavailable"}
    envelope, _raw = selected
    _private_parent(output)
    candidate = envelope["candidate"]
    try:
        previous = read_protected_json(output)
    except FileNotFoundError:
        previous = None
    if previous is not None:
        old_generated, new_generated = previous.get("generatedAt"), candidate.get("generatedAt")
        if (type(old_generated) is not int or type(new_generated) is not int
                or old_generated > new_generated or (old_generated == new_generated and previous != candidate)):
            raise CandidateConfigError("received embedding candidate is stale or conflicting")
        if previous == candidate:
            return {"status": "unchanged", "sourceGeneration": candidate["source"]["generation"],
                    "targetGeneration": candidate["candidate"]["generation"], "expiresAt": candidate["expiresAt"]}
    atomic_private_json(output, candidate)
    return {"status": "received", "sourceGeneration": envelope["candidate"]["source"]["generation"],
            "targetGeneration": envelope["candidate"]["candidate"]["generation"],
            "expiresAt": envelope["candidate"]["expiresAt"]}


def promote_verified(docker: str, *, candidate_path: Path, active_path: Path, desired_path: Path,
                     profile_path: Path, pins_path: Path, budgets_path: Path, catalog_path: Path,
                     consumer_proof_path: Path, model_access_path: Path,
                     chroma_switch_receipt_path: Path, chroma_live_path: Path,
                     chroma_quarantine_path: Path,
                     stack: str, lock_path: Path,
                     tenant_stack: str,
                     transaction_id: str, source_generation: str, target_generation: str,
                     consumer_proof: dict | None = None,
                     allow_live_chroma_mutations: bool = False,
                     cas_permit_validator=None,
                     chroma_switch_receipt: dict | None = None,
                     chroma_node_receipt_path: Path | None = None,
                     chroma_candidate_path: Path | None = None,
                     owner_ids: tuple[str, ...], now: int | None = None) -> dict:
    """CAS-promote an embedding after durable stopped-consumer proof and re-attestation.

    The caller owns data/index cutover and route fencing. This function owns
    only the active model bundle CAS, under the same publisher lock used by
    regular model publication. It never removes the source runtime.
    """
    now = int(time.time()) if now is None else now
    if (not re.fullmatch(r"[0-9a-f]{24}", transaction_id)
            or not _GENERATION.fullmatch(source_generation)
            or not _GENERATION.fullmatch(target_generation)
            or not isinstance(owner_ids, tuple) or not owner_ids
            or tuple(sorted(set(owner_ids))) != owner_ids
            or any(not re.fullmatch(r"[0-9a-f]{24}", owner) for owner in owner_ids)
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", stack)
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", tenant_stack)):
        raise CandidateConfigError("embedding transition identity is invalid")

    paths = (candidate_path, active_path, desired_path, profile_path, pins_path, budgets_path)
    from publish_ready import model_lock, atomic_private_json, current_request
    from active_bundle import validate_bundle
    from desired import plan
    from probe_job import assert_current_task, run_probe
    from local_model_ready import validate_ready
    from embedding_candidate import validate_candidate

    def read_snapshot():
        values = _load_inputs(paths)
        catalog = json.loads(catalog_path.read_bytes())
        proof = read_protected_json(consumer_proof_path) if consumer_proof is None else consumer_proof
        if (not model_access_path.is_absolute() or ".." in model_access_path.parts
                or any(part.is_symlink() for part in (model_access_path, *model_access_path.parents))):
            raise CandidateConfigError("model-access path traverses a symlink")
        parent_info = model_access_path.parent.lstat()
        if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0
                or parent_info.st_mode & 0o022):
            raise CandidateConfigError("model-access directory is unsafe")
        access_info = model_access_path.lstat()
        if (not stat.S_ISREG(access_info.st_mode) or stat.S_ISLNK(access_info.st_mode)
                or access_info.st_uid != 0 or access_info.st_mode & 0o022
                or access_info.st_size > 1024 * 1024):
            raise CandidateConfigError("model-access snapshot is unsafe")
        fd = os.open(model_access_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            access_raw = stream.read(1024 * 1024 + 1)
            if (opened.st_ino != access_info.st_ino or opened.st_dev != access_info.st_dev
                    or len(access_raw) > 1024 * 1024):
                raise CandidateConfigError("model-access snapshot changed during read")
        permissions = json.loads(access_raw)
        if (not isinstance(permissions, dict) or permissions.get("version") != 2
                or type(permissions.get("expiresAt")) is not int or permissions["expiresAt"] <= int(time.time())
                or not isinstance(permissions.get("subjects"), dict)):
            raise CandidateConfigError("current model-access snapshot is invalid or expired")
        return values, catalog, proof, permissions, hashlib.sha256(access_raw).hexdigest()

    def validate_proof(proof: object, candidate: dict, active: dict, desired_config: dict) -> None:
        fields = {"version", "transactionId", "sourceGeneration", "targetGeneration",
                  "sourceBundleGeneration", "desiredGeneration", "ownerProofs",
                  "chromaReceiptSha256", "chromaSwitchReceiptSha256", "chromaCandidateTreeSha256",
                  "modelAccessSnapshotSha256", "chromaState",
                  "openwebui", "verifiedAt"}
        if not isinstance(proof, dict) or set(proof) != fields:
            raise CandidateConfigError("consumer proof schema differs")
        desired_plan = plan(desired_config, profile["instances"], catalog)
        if (proof.get("version") != 1 or proof.get("transactionId") != transaction_id
                or proof.get("sourceGeneration") != source_generation
                or proof.get("targetGeneration") != target_generation
                or proof.get("sourceBundleGeneration") != active["ready"].get("generation")
                or proof.get("desiredGeneration") != desired_plan.get("generation")
                or proof.get("chromaState") != "candidate-live"
                or type(proof.get("verifiedAt")) is not int or proof["verifiedAt"] > now + 5
                or not 0 <= now - proof["verifiedAt"] <= 120
                or not re.fullmatch(r"[0-9a-f]{64}", str(proof.get("chromaReceiptSha256", "")))
                or not re.fullmatch(r"[0-9a-f]{64}", str(proof.get("chromaSwitchReceiptSha256", "")))
                or not re.fullmatch(r"[0-9a-f]{64}", str(proof.get("chromaCandidateTreeSha256", "")))
                or proof.get("modelAccessSnapshotSha256") != access_sha256):
            raise CandidateConfigError("consumer proof is stale or belongs to another transition")
        source = candidate.get("source")
        target = candidate.get("candidate")
        if (not isinstance(source, dict) or source.get("generation") != source_generation
                or not isinstance(target, dict) or target.get("generation") != target_generation):
            raise CandidateConfigError("embedding source or target differs from the staged candidate")
        owner_proofs = proof.get("ownerProofs")
        if (not isinstance(owner_proofs, list)
                or [item.get("tenantId") for item in owner_proofs if isinstance(item, dict)] != list(owner_ids)):
            raise CandidateConfigError("consumer proof owner inventory differs")
        owner_fields = {"tenantId", "serviceName", "serviceId", "nodeId", "imageRef", "imageId", "dbPath", "model",
                        "dimensions", "indexTreeSha256", "serviceVersion", "serviceSpecSha256",
                        "taskSpecSha256", "containerConfigSha256", "inferenceVerified", "gatewayHealthVerified",
                        "stopped"}
        for item in owner_proofs:
            if (not isinstance(item, dict) or set(item) != owner_fields
                    or item.get("serviceName") != f"{tenant_stack}_gateway-{item.get('tenantId')}"
                    or not all(re.fullmatch(r"[a-z0-9]{25}", str(item.get(key, "")))
                               for key in ("serviceId", "nodeId"))
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}", str(item.get("imageRef", "")))
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(item.get("imageId", "")))
                    or item.get("dbPath") != "/home/ai/.openclaw/memory/lancedb-" + target_generation[:16]
                    or item.get("model") != "migration/embedding-" + target_generation[:24]
                    or item.get("dimensions") != target.get("dimensions")
                    or not re.fullmatch(r"[0-9a-f]{64}", str(item.get("indexTreeSha256", "")))
                    or type(item.get("serviceVersion")) is not int or item["serviceVersion"] < 1
                    or any(not re.fullmatch(r"[0-9a-f]{64}", str(item.get(key, "")))
                           for key in ("serviceSpecSha256", "taskSpecSha256", "containerConfigSha256"))
                    or item.get("inferenceVerified") is not True
                    or item.get("gatewayHealthVerified") is not False
                    or item.get("stopped") is not True):
                raise CandidateConfigError("owner consumer proof is incomplete")
        webui = proof.get("openwebui")
        webui_fields = {"serviceName", "serviceId", "nodeId", "imageRef", "imageId", "healthVerified", "model",
                        "sourceQuarantineSha256", "candidateTreeSha256", "serviceVersion",
                        "serviceSpecSha256", "taskSpecSha256", "containerConfigSha256", "stopped",
                        "switchReceiptSha256"}
        if (not isinstance(webui, dict) or set(webui) != webui_fields
                or webui.get("serviceName") != f"{stack}_openwebui"
                or any(not re.fullmatch(r"[a-z0-9]{25}", str(webui.get(key, "")))
                       for key in ("serviceId", "nodeId"))
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}", str(webui.get("imageRef", "")))
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(webui.get("imageId", "")))
                or webui.get("healthVerified") is not False or webui.get("stopped") is not True
                or not re.fullmatch(r"[0-9a-f]{64}", str(webui.get("switchReceiptSha256", "")))
                or webui.get("switchReceiptSha256") != proof.get("chromaSwitchReceiptSha256")
                or webui.get("model") != target.get("modelId")
                or not re.fullmatch(r"[0-9a-f]{64}", str(webui.get("sourceQuarantineSha256", "")))
                or webui.get("candidateTreeSha256") != proof.get("chromaCandidateTreeSha256")):
            raise CandidateConfigError("Open WebUI consumer proof is incomplete")
        if (type(webui.get("serviceVersion")) is not int or webui["serviceVersion"] < 1
                or any(not re.fullmatch(r"[0-9a-f]{64}", str(webui.get(key, "")))
                       for key in ("serviceSpecSha256", "taskSpecSha256", "containerConfigSha256"))):
            raise CandidateConfigError("Open WebUI live spec attestation is incomplete")

    def inspect_one(kind: str, identifier: str) -> dict:
        raw = _docker(docker, [kind, "inspect", identifier])
        try:
            rows = json.loads(raw)
        except (ValueError, UnicodeError) as error:
            raise CandidateConfigError("live consumer identity inspection is invalid") from error
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            raise CandidateConfigError("live consumer identity inspection is ambiguous")
        return rows[0]

    def env_map(values: object) -> dict[str, str]:
        if not isinstance(values, list):
            raise CandidateConfigError("live consumer environment is invalid")
        result = {}
        for value in values:
            if not isinstance(value, str) or "=" not in value:
                raise CandidateConfigError("live consumer environment is invalid")
            key, item = value.split("=", 1)
            if not key or key in result:
                raise CandidateConfigError("live consumer environment is ambiguous")
            result[key] = item
        return result

    def task_inventory_has_live_tasks(service_id: str) -> bool:
        raw = _docker(docker, ["service", "ps", "--no-trunc", "--format", "{{json .}}", service_id])
        terminal_state = re.compile(r"^(Shutdown|Complete|Failed|Rejected|Remove)\b")
        for line in raw.decode("utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except (ValueError, UnicodeError) as error:
                raise CandidateConfigError("consumer task inventory is invalid") from error
            if not isinstance(row, dict) or not terminal_state.match(str(row.get("CurrentState", ""))):
                return True
        return False

    def attest_consumer(service_name: str, service_id: str, task_id: str, node_id: str,
                        image_ref: str, image_id: str, expected_env: dict[str, str], health_command: list[str], *,
                        service_version: int, service_spec_sha256: str,
                        task_spec_sha256: str, container_config_sha256: str,
                        stopped: bool = False) -> None:
        service = inspect_one("service", service_id)
        spec = service.get("Spec") or {}
        template = spec.get("TaskTemplate") or {}
        container_spec = template.get("ContainerSpec") or {}
        service_environment_matches = all(
            env_map(container_spec.get("Env") or []).get(key) == value
            for key, value in expected_env.items())
        if (service.get("ID") != service_id or spec.get("Name") != service_name
                or ((spec.get("Mode") or {}).get("Replicated") or {}).get("Replicas") != (0 if stopped else 1)
                or container_spec.get("Image") != image_ref
                or not service_environment_matches):
            raise CandidateConfigError(f"live consumer service {service_name} differs from the protected proof")
        if ((service.get("Version") or {}).get("Index") != service_version
                or hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                   != service_spec_sha256):
            raise CandidateConfigError("live consumer ServiceSpec changed after proof")
        service_version = (service.get("Version") or {}).get("Index")
        if type(service_version) is not int or service_version < 1:
            raise CandidateConfigError("live consumer service version is unavailable")
        if stopped:
            staged_failures = []
            if hashlib.sha256(json.dumps(template, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest() != task_spec_sha256:
                staged_failures.append("task_template_hash")
            if hashlib.sha256(json.dumps(container_spec, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest() != container_config_sha256:
                staged_failures.append("container_config_hash")
            if not re.fullmatch(r".+@sha256:[a-f0-9]{64}", image_ref):
                staged_failures.append("image_ref_not_digest_pinned")
            image = inspect_one("image", image_ref)
            if image.get("Id") != image_id:
                staged_failures.append("image_config_id")
            if image_ref not in (image.get("RepoDigests") or []):
                staged_failures.append("image_manifest_binding")
            if staged_failures:
                raise CandidateConfigError(
                    "staged consumer proof failed: " + ",".join(staged_failures))
            node = inspect_one("node", node_id)
            if (node.get("ID") != node_id or (node.get("Status") or {}).get("State") != "ready"
                    or (node.get("Spec") or {}).get("Availability") != "active"):
                raise CandidateConfigError("staged consumer node is unavailable")
            if task_inventory_has_live_tasks(service_id):
                raise CandidateConfigError("staged consumer has a running task")
            latest_service = inspect_one("service", service_id)
            latest_tasks_running = task_inventory_has_live_tasks(service_id)
            if (latest_service.get("ID") != service_id
                    or (latest_service.get("Version") or {}).get("Index") != service_version
                    or (latest_service.get("Spec") or {}) != spec or latest_tasks_running):
                raise CandidateConfigError("staged consumer changed during stopped-state attestation")
            return
        task = inspect_one("task", task_id)
        task_status = task.get("Status") or {}
        task_spec = task.get("Spec") or {}
        task_container_spec = task_spec.get("ContainerSpec") or {}
        container_id = (task_status.get("ContainerStatus") or {}).get("ContainerID")
        if (task.get("ID") != task_id or task.get("ServiceID") != service_id
                or task.get("NodeID") != node_id or task.get("DesiredState") != "running"
                or task_status.get("State") != "running" or task_container_spec.get("Image") != image_ref
                or not isinstance(container_id, str) or not re.fullmatch(r"[a-f0-9]{64}", container_id)):
            raise CandidateConfigError("live consumer task identity differs from its proof")
        if any(env_map(task_container_spec.get("Env") or []).get(key) != value
               for key, value in expected_env.items()):
            raise CandidateConfigError("live consumer task environment differs from its proof")
        if hashlib.sha256(json.dumps(task_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest() \
                != task_spec_sha256:
            raise CandidateConfigError("live consumer task spec differs from its proof")
        node = inspect_one("node", node_id)
        node_status = node.get("Status") or {}
        node_spec = node.get("Spec") or {}
        if (node.get("ID") != node_id or node_status.get("State") != "ready"
                or node_spec.get("Availability") != "active"):
            raise CandidateConfigError("live consumer node is unavailable")
        container = inspect_one("container", container_id)
        labels = (container.get("Config") or {}).get("Labels") or {}
        if (container.get("Id") != container_id or container.get("Image") != image_id
                or (container.get("State") or {}).get("Running") is not True
                or labels.get("com.docker.swarm.service.id") != service_id
                or labels.get("com.docker.swarm.task.id") != task_id):
            raise CandidateConfigError("live consumer container is not running or task-bound")
        if any(env_map((container.get("Config") or {}).get("Env") or []).get(key) != value
               for key, value in expected_env.items()):
            raise CandidateConfigError("live consumer container environment differs from its proof")
        if hashlib.sha256(json.dumps(container.get("Config") or {}, sort_keys=True,
                                      separators=(",", ":")).encode()).hexdigest() != container_config_sha256:
            raise CandidateConfigError("live consumer container configuration differs from its proof")
        _docker(docker, ["exec", container_id, *health_command])
        latest_service = inspect_one("service", service_id)
        latest_task = inspect_one("task", task_id)
        latest_container = inspect_one("container", container_id)
        if (latest_service.get("ID") != service_id
                or (latest_service.get("Version") or {}).get("Index") != service_version
                or latest_task != task or latest_container.get("Id") != container_id
                or (latest_service.get("Spec") or {}) != spec
                or (latest_task.get("Spec") or {}) != task_spec
                or hashlib.sha256(json.dumps(latest_container.get("Config") or {}, sort_keys=True,
                                              separators=(",", ":")).encode()).hexdigest()
                   != container_config_sha256
                or (latest_container.get("State") or {}).get("Running") is not True
                or any(env_map((latest_container.get("Config") or {}).get("Env") or []).get(key) != value
                       for key, value in expected_env.items())):
            raise CandidateConfigError("live consumer changed during its health proof")

    with model_lock(lock_path):
        snapshots, catalog, proof, permissions, access_sha256 = read_snapshot()
        candidate, active, desired_config, profile, pins, budgets = snapshots
        try:
            target = validate_candidate(candidate, active, desired_config, profile, catalog,
                                        pins, budgets, now)
            applied, previous_ready = validate_bundle(active, profile, catalog, pins, budgets, now)
            desired = plan(desired_config, profile["instances"], catalog)
        except (ValueError, KeyError, TypeError) as error:
            raise CandidateConfigError("embedding source, desired config, pins, or budgets differ") from error
        validate_proof(proof, candidate, active, desired_config)
        stage_identity = _manager_stage_identity(
            transaction_id, source_generation, target_generation, candidate, proof)
        stage_path = _begin_manager_stage(active_path, stage_identity, now=int(time.time()))
        switch_receipt = _verify_chroma_switch(
            transaction_id, proof, chroma_switch_receipt_path, chroma_live_path, chroma_quarantine_path,
            allow_live_mutations=allow_live_chroma_mutations, receipt_value=chroma_switch_receipt,
            node_receipt_path=chroma_node_receipt_path, candidate_path_override=chroma_candidate_path)
        if (applied.get("generation") != candidate.get("activeGeneration")
                or desired.get("generation") != candidate.get("desiredGeneration")):
            raise CandidateConfigError("active or desired generation changed before embedding promotion")
        source_model_id = candidate["source"]["modelId"]
        target_model_id = candidate["candidate"]["modelId"]

        for item in proof["ownerProofs"]:
            grants = (permissions.get("subjects") or {}).get(item.get("tenantId"), {}).get("models")
            if (not isinstance(grants, list) or source_model_id not in grants or target_model_id not in grants):
                raise CandidateConfigError("current owner model permissions do not include source and target")
            attest_consumer(item["serviceName"], item["serviceId"], "", item["nodeId"],
                            item["imageRef"], item["imageId"], {
                                "OPENCLAW_LANCEDB_DB_PATH": item["dbPath"],
                                "OPENCLAW_LANCEDB_EMBEDDING_MODEL": item["model"],
                                "OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS": str(item["dimensions"]),
                            }, ["node", "-e",
                                "fetch('http://127.0.0.1:18789/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(2))"],
                            service_version=item["serviceVersion"],
                            service_spec_sha256=item["serviceSpecSha256"],
                            task_spec_sha256=item["taskSpecSha256"],
                            container_config_sha256=item["containerConfigSha256"], stopped=True)
        attest_consumer(proof["openwebui"]["serviceName"], proof["openwebui"]["serviceId"],
                        "", proof["openwebui"]["nodeId"],
                        proof["openwebui"]["imageRef"], proof["openwebui"]["imageId"], {
                            "RAG_EMBEDDING_MODEL": proof["openwebui"]["model"],
                        }, ["python3", "-c",
                            "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=5); raise SystemExit(0 if r.status == 200 else 1)"],
                        service_version=proof["openwebui"]["serviceVersion"],
                        service_spec_sha256=proof["openwebui"]["serviceSpecSha256"],
                        task_spec_sha256=proof["openwebui"]["taskSpecSha256"],
                        container_config_sha256=proof["openwebui"]["containerConfigSha256"], stopped=True)

        source = candidate["source"]
        active_plan = plan(active["applied"], profile["instances"], catalog)
        source_model = next((model for model in active_plan["inference"]
                             if model.get("role") == "embedding" and model.get("artifact") == source["modelId"]), None)
        if source_model is None:
            raise CandidateConfigError("active source embedding is absent from the applied bundle")
        source_request = current_request(source_model, profile, pins, stack, budgets)
        if (source_request.get("routeService") != source.get("routeService")
                or source_request.get("serviceId") != source.get("serviceId")
                or source_request.get("taskId") != source.get("taskId")
                or source_request.get("imageId") != source.get("runtimeImageId")):
            raise CandidateConfigError("live source model task differs from the staged source")
        source_detail = run_probe(source_request, pins["probeImageId"], timeout=60,
                                  embedding_details=True)
        if source_detail.get("dimensions") != source.get("dimensions"):
            raise CandidateConfigError("live source embedding dimensions differ")
        assert_current_task(source_request)

        requests = [current_request(model, profile, pins, stack, budgets) for model in desired["inference"]]
        target_request = next((request for request in requests
                               if request.get("role") == "embedding"
                               and request.get("upstreamId") == target.get("modelId")), None)
        if (target_request is None or target_request.get("routeService") != target.get("routeService")
                or target_request.get("serviceId") != target.get("serviceId")
                or target_request.get("taskId") != target.get("taskId")
                or target_request.get("imageId") != target.get("runtimeImageId")):
            raise CandidateConfigError("live embedding model task differs from the staged target")
        started = time.monotonic()
        attested = []
        for request in requests:
            remaining = int(60 - (time.monotonic() - started))
            if remaining < 10:
                raise CandidateConfigError("native target runtime attestation exceeded its deadline")
            if request is target_request:
                detail = run_probe(request, pins["probeImageId"], timeout=min(remaining, 60),
                                   embedding_details=True)
                if detail.get("dimensions") != target.get("dimensions"):
                    raise CandidateConfigError("native target embedding dimensions differ")
                attested.append({key: value for key, value in detail.items() if key != "dimensions"})
            else:
                attested.append(run_probe(request, pins["probeImageId"], timeout=min(remaining, 60)))
        for request in requests:
            assert_current_task(request)
        if time.monotonic() - started > 60:
            raise CandidateConfigError("native target runtime attestation exceeded its deadline")
        now = int(time.time())
        try:
            target = validate_candidate(candidate, active, desired_config, profile, catalog,
                                        pins, budgets, now)
        except (ValueError, KeyError, TypeError) as error:
            raise CandidateConfigError("embedding candidate expired during live attestation") from error
        validate_proof(proof, candidate, active, desired_config)
        ready = {"version": 1, "generation": desired["generation"], "generatedAt": now,
                 "expiresAt": min(now + MAX_LEASE_SECONDS, candidate["expiresAt"]), "models": attested}
        validate_ready(ready, profile, desired["generation"], now)
        promoted = {"version": 1, "applied": desired_config, "ready": ready}
        validate_bundle(promoted, profile, catalog, pins, budgets, now)

        current_values, current_catalog, current_proof, current_permissions, current_access_sha = read_snapshot()
        if (current_values != snapshots or current_catalog != catalog or current_proof != proof
                or current_permissions != permissions or current_access_sha != access_sha256):
            raise CandidateConfigError("embedding promotion inputs changed during live attestation")
        validate_candidate(candidate, active, desired_config, profile, catalog, pins, budgets, int(time.time()))
        validate_proof(proof, candidate, active, desired_config)
        # Re-attest the exact task/container specs and retained Chroma trees
        # immediately before the atomic bundle replace. A ServiceSpec update
        # can otherwise race the earlier health checks.
        for item in proof["ownerProofs"]:
            attest_consumer(item["serviceName"], item["serviceId"], "", item["nodeId"],
                            item["imageRef"], item["imageId"], {
                                "OPENCLAW_LANCEDB_DB_PATH": item["dbPath"],
                                "OPENCLAW_LANCEDB_EMBEDDING_MODEL": item["model"],
                                "OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS": str(item["dimensions"]),
                            }, ["node", "-e",
                                "fetch('http://127.0.0.1:18789/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(2))"],
                            service_version=item["serviceVersion"],
                            service_spec_sha256=item["serviceSpecSha256"],
                            task_spec_sha256=item["taskSpecSha256"],
                            container_config_sha256=item["containerConfigSha256"], stopped=True)
        attest_consumer(proof["openwebui"]["serviceName"], proof["openwebui"]["serviceId"],
                        "", proof["openwebui"]["nodeId"],
                        proof["openwebui"]["imageRef"], proof["openwebui"]["imageId"], {
                            "RAG_EMBEDDING_MODEL": proof["openwebui"]["model"],
                        }, ["python3", "-c",
                            "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=5); raise SystemExit(0 if r.status == 200 else 1)"],
                        service_version=proof["openwebui"]["serviceVersion"],
                        service_spec_sha256=proof["openwebui"]["serviceSpecSha256"],
                        task_spec_sha256=proof["openwebui"]["taskSpecSha256"],
                        container_config_sha256=proof["openwebui"]["containerConfigSha256"], stopped=True)
        _verify_chroma_switch(
            transaction_id, proof, chroma_switch_receipt_path, chroma_live_path, chroma_quarantine_path,
            allow_live_mutations=allow_live_chroma_mutations, receipt_value=chroma_switch_receipt,
            node_receipt_path=chroma_node_receipt_path, candidate_path_override=chroma_candidate_path)
        final_values, final_catalog, final_proof, final_permissions, final_access_sha = read_snapshot()
        if (final_values != snapshots or final_catalog != catalog or final_proof != proof
                or final_permissions != permissions or final_access_sha != access_sha256):
            raise CandidateConfigError("active CAS inputs changed during final consumer re-attestation")
        if cas_permit_validator is not None:
            cas_permit_validator()
        atomic_private_json(active_path, promoted)
        _complete_manager_stage(stage_path, stage_identity, now=int(time.time()))
        return {"status": "promoted", "sourceGeneration": source_generation,
                "targetGeneration": target_generation, "activeGeneration": desired["generation"],
                "expiresAt": ready["expiresAt"]}


def _prune_expired(docker: str, *, now: int, keep_id: str) -> None:
    """Remove only expired, unused Configs carrying this exact managed label."""
    raw = _docker(docker, ["config", "ls", "--filter", f"label={LABEL}=true", "--format", "{{.Name}}"])
    names = [line.strip() for line in raw.decode("utf-8").splitlines() if line.strip()]
    if len(names) > 64:
        raise CandidateConfigError("embedding candidate Config inventory exceeds its bound")
    for name in names:
        if not _CONFIG_NAME.fullmatch(name):
            raise CandidateConfigError("embedding candidate Config name is invalid")
        records = json.loads(_docker(docker, ["config", "inspect", name]))
        if not isinstance(records, list) or len(records) != 1:
            raise CandidateConfigError("embedding candidate Config inspect is ambiguous")
        record = records[0]
        config_id = record.get("ID") if isinstance(record, dict) else None
        if config_id == keep_id:
            continue
        spec = record.get("Spec") if isinstance(record, dict) else None
        labels = spec.get("Labels") if isinstance(spec, dict) else None
        expiry = labels.get(LABEL + ".expires-at") if isinstance(labels, dict) else None
        # Leave malformed and unexpired artifacts in place; their presence
        # makes receiver selection fail closed rather than deleting evidence.
        if (isinstance(labels, dict) and labels.get(LABEL) == "true"
                and isinstance(expiry, str) and expiry.isdigit()
                and int(expiry) <= now):
            try:
                _docker(docker, ["config", "rm", config_id])
            except CandidateConfigError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    publisher = subparsers.add_parser("publish")
    for name in ("candidate", "active", "desired", "profile", "pins", "budgets", "catalog"):
        publisher.add_argument("--" + name, type=Path, required=True)
    publisher.add_argument("--docker", default=os.environ.get("DOCKER_CLI", "docker"))
    terminal = subparsers.add_parser("clear-promoted")
    for name in ("candidate", "active", "desired", "profile", "pins", "budgets", "catalog", "lock"):
        terminal.add_argument("--" + name, type=Path, required=True)
    terminal.add_argument("--docker", default=os.environ.get("DOCKER_CLI", "docker"))
    receiver = subparsers.add_parser("receive")
    receiver.add_argument("--output", type=Path, required=True)
    receiver.add_argument("--docker", default=os.environ.get("DOCKER_CLI", "docker"))
    args = parser.parse_args(argv)
    try:
        if args.mode == "publish":
            result = publish(args.docker, args.candidate, args.active, args.desired, args.profile,
                             pins_path=args.pins, budgets_path=args.budgets, catalog_path=args.catalog)
        elif args.mode == "clear-promoted":
            result = clear_promoted(args.docker, candidate_path=args.candidate, active_path=args.active,
                                    desired_path=args.desired, profile_path=args.profile, pins_path=args.pins,
                                    budgets_path=args.budgets, catalog_path=args.catalog, lock_path=args.lock)
        else:
            result = receive(args.docker, args.output)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except (CandidateConfigError, OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        print("embedding candidate Config operation failed: " + type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
