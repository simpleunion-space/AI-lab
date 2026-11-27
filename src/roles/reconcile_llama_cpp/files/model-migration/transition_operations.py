#!/usr/bin/env python3
"""Protected coordinator operations for generation-scoped embedding transitions.

The adapter binds candidate reindex, stopped consumer staging, active-bundle
CAS, route activation, and bounded journal recovery to protected state and
live Swarm identities. Revalidation remains fail-closed unless the versioned
stopped-before-CAS contract and its exact runtime receipts are present.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import base64
import hashlib
import hmac
import http.client
import importlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
MODEL_CATALOG = ROOT / "reconciles/llama-cpp/model-catalog"
TENANT_RECONCILE = ROOT / "reconciles/openclaw/tenants"
MODEL_MIGRATION = Path(__file__).resolve().parent
OPENCLAW_MEMORY_PLUGIN_VERSION = "2026.11.10"
for _path in (str(ROOT), str(MODEL_CATALOG), str(TENANT_RECONCILE), str(MODEL_MIGRATION)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import active_bundle  # noqa: E402
import desired  # noqa: E402
import embedding_candidate  # noqa: E402
import rag_status  # noqa: E402
import reconcile as tenant_reconcile  # noqa: E402
import refresh_routes  # noqa: E402
import tenant_quiesce  # noqa: E402
import embedding_phase  # noqa: E402
import issue_embedding_credential  # noqa: E402
import embedding_coordinator as coordinator  # noqa: E402
import chroma_reindex  # noqa: E402
import chroma_node_readback_job as chroma_node  # noqa: E402
import chat_source_snapshot  # noqa: E402


MISSING_PRODUCTION_BOUNDARIES = (
    "live Swarm acceptance of stopped-consumer CAS and recovery ordering is still required",
    "live failure and crash recovery, including source restore, has not been accepted on the installation",
    "post-CAS target startup and route reopening have not been accepted against the live installation",
)

EMBEDDING_CAS_CODE_FILES = (
    "reconciles/llama-cpp/model-catalog/active_bundle.py",
    "reconciles/llama-cpp/model-catalog/adoption_state.py",
    "reconciles/llama-cpp/model-catalog/desired.py",
    "reconciles/llama-cpp/model-catalog/embedding_candidate.py",
    "reconciles/llama-cpp/model-catalog/embedding_candidate_config.py",
    "reconciles/llama-cpp/model-catalog/embedding_relay.py",
    "reconciles/llama-cpp/model-catalog/local_model_ready.py",
    "reconciles/llama-cpp/model-catalog/node_identity.py",
    "reconciles/llama-cpp/model-catalog/probe_job.py",
    "reconciles/llama-cpp/model-catalog/probe_task.py",
    "reconciles/llama-cpp/model-catalog/publish_ready.py",
    "reconciles/llama-cpp/model-catalog/selection.py",
)

class ProductionPreflightError(RuntimeError):
    """Protected inputs or current live identities did not pass preflight."""


class ProductionBoundaryUnavailable(RuntimeError):
    """A mutating production operation has no safe implementation yet."""


def _private_rag_snapshot_path(settings: dict) -> Path:
    permissions = Path(settings.get("storage", {}).get("modelAccessSnapshot", ""))
    if (not permissions.is_absolute() or ".." in permissions.parts
            or permissions.name != "permissions.json" or permissions.parent.name != "model-access"):
        raise ProductionPreflightError("RAG migration permission path is invalid")
    directory = permissions.parent / "rag-migration"
    snapshot = directory / "permissions.json"
    if any(item.is_symlink() for item in (permissions, *permissions.parents, directory)):
        raise ProductionPreflightError("RAG migration permission path traverses a symlink")
    return snapshot


def _read_rag_migration_lease(settings: dict) -> tuple[dict, bytes]:
    """Read the dedicated root:openclaw 0750/0640 lease without exposing its token."""
    path = _private_rag_snapshot_path(settings)
    parent = path.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode)
            or parent.st_uid != 0 or parent.st_gid != 20000 or stat.S_IMODE(parent.st_mode) != 0o750):
        raise ProductionPreflightError("RAG migration lease directory metadata is unsafe")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 20000 or stat.S_IMODE(info.st_mode) != 0o640
            or info.st_nlink != 1 or info.st_size > 1024 * 1024):
        raise ProductionPreflightError("RAG migration lease metadata is unsafe")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(1024 * 1024 + 1)
        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                or len(raw) > 1024 * 1024):
            raise ProductionPreflightError("RAG migration lease changed during read")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise ProductionPreflightError("RAG migration lease JSON is invalid") from error
    if not isinstance(value, dict):
        raise ProductionPreflightError("RAG migration lease schema is invalid")
    return value, raw


def _ensure_rag_snapshot_directory(path: Path) -> None:
    """Create the authorizer's dedicated lease directory under its trusted parent."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ProductionPreflightError("RAG migration lease publication requires root on the controller")
    trusted_parent = path.parent.parent
    parent_info = trusted_parent.lstat()
    if (not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode)
            or parent_info.st_uid != 0 or parent_info.st_mode & 0o022):
        raise ProductionPreflightError("RAG migration lease parent metadata is unsafe")
    created = False
    try:
        os.mkdir(path.parent, 0o750)
        created = True
    except FileExistsError:
        pass
    except FileNotFoundError as error:
        raise ProductionPreflightError("RAG migration lease parent is unavailable") from error
    if created:
        os.chown(path.parent, 0, 20000)
        os.chmod(path.parent, 0o750)
    info = path.parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 20000
            or stat.S_IMODE(info.st_mode) not in (0o550, 0o750)):
        raise ProductionPreflightError("RAG migration lease directory metadata is unsafe")


def _atomic_rag_snapshot(path: Path, value: dict) -> None:
    """Publish the authorizer's root:20000 0640 lease without leaking token."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ProductionPreflightError("RAG migration lease publication requires root on the controller")
    parent = path.parent
    try:
        parent_info = parent.lstat()
    except FileNotFoundError:
        parent.mkdir(mode=0o750)
        os.chown(parent, 0, 20000)
        os.chmod(parent, 0o750)
        parent_info = parent.lstat()
    if (not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode)
            or parent_info.st_uid != 0 or parent_info.st_gid != 20000
            or stat.S_IMODE(parent_info.st_mode) not in (0o550, 0o750)):
        raise ProductionPreflightError("RAG migration lease directory metadata is unsafe")
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    fd, temporary = tempfile.mkstemp(prefix=".permissions-", dir=parent)
    try:
        os.fchown(fd, 0, 20000)
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            existing = path.lstat()
        except FileNotFoundError:
            existing = None
        if existing is not None and (stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode)):
            raise ProductionPreflightError("RAG migration permission snapshot is unsafe")
        os.replace(temporary, path)
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _read_rag_snapshot(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 20000
                or stat.S_IMODE(info.st_mode) != 0o640 or info.st_size > 1024 * 1024):
            raise ProductionPreflightError("RAG migration permission snapshot metadata is unsafe")
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ProductionPreflightError("RAG migration permission snapshot is too large")
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ProductionPreflightError("RAG migration permission snapshot is invalid") from error
    return value


def publish_rag_migration_lease(settings: dict, token: str, *, model: str,
                                source_generation: str, target_generation: str,
                                service_id: str, task_id: str, image_id: str,
                                now: int | None = None, ttl_seconds: int = 90) -> str:
    """Create or renew the one-job RAG permission lease accepted by Agentgateway."""
    now = int(time.time()) if now is None else now
    token_digest = hashlib.sha256(token.encode("ascii", "strict")).hexdigest() \
        if isinstance(token, str) else ""
    if (not re.fullmatch(r"ai-ui-rag-migrate-[A-Za-z0-9_-]{43}", token or "")
            or not re.fullmatch(r"migration/embedding-[a-f0-9]{24}", model)
            or not re.fullmatch(r"[a-f0-9]{64}", source_generation)
            or not re.fullmatch(r"[a-f0-9]{64}", target_generation)
            or source_generation == target_generation
            or not re.fullmatch(r"[a-z0-9]{25}", service_id)
            or not re.fullmatch(r"[a-z0-9]{25}", task_id)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)
            or type(now) is not int or type(ttl_seconds) is not int or not 15 <= ttl_seconds <= 110):
        raise ProductionPreflightError("RAG migration lease binding is invalid")
    path = _private_rag_snapshot_path(settings)
    _ensure_rag_snapshot_directory(path)
    lock_path = path.with_name(path.name + ".lock")
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        lock_info = os.fstat(lock_fd)
        if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_nlink != 1
                or lock_info.st_uid != 0 or lock_info.st_gid != 0
                or stat.S_IMODE(lock_info.st_mode) != 0o600):
            raise ProductionPreflightError("RAG migration lease lock is unsafe")
        import fcntl
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        previous = None
        try:
            previous = _read_rag_snapshot(path)
        except FileNotFoundError:
            pass
        record = {"model": model, "sourceGeneration": source_generation,
                  "targetGeneration": target_generation, "serviceId": service_id,
                  "taskId": task_id, "imageId": image_id, "expiresAt": now + ttl_seconds}
        if previous is not None:
            if (not isinstance(previous, dict) or set(previous) != {"version", "generatedAt", "expiresAt", "tokens"}
                    or previous.get("version") != 1 or not isinstance(previous.get("tokens"), dict)
                    or type(previous.get("expiresAt")) is not int or previous["expiresAt"] <= now
                    or set(previous["tokens"]) != {token_digest}
                    or previous["tokens"].get(token_digest) != {
                        **record, "expiresAt": previous["tokens"].get(token_digest, {}).get("expiresAt")
                    }):
                raise ProductionPreflightError("another RAG migration lease is active or requires recovery")
        lease = {"version": 1, "generatedAt": now, "expiresAt": now + ttl_seconds,
                 "tokens": {token_digest: record}}
        _atomic_rag_snapshot(path, lease)
        return hashlib.sha256((json.dumps(lease, sort_keys=True, separators=(",", ":")) + "\n").encode()).hexdigest()
    finally:
        os.close(lock_fd)


def withdraw_rag_migration_lease(settings: dict, token: str, *, service_id: str, task_id: str) -> None:
    """Remove only an exact job-bound lease after its task has stopped."""
    path = _private_rag_snapshot_path(settings)
    digest = hashlib.sha256(token.encode("ascii", "strict")).hexdigest()
    directory_info = path.parent.lstat()
    if (not stat.S_ISDIR(directory_info.st_mode) or stat.S_ISLNK(directory_info.st_mode)
            or directory_info.st_uid != 0 or directory_info.st_gid != 20000
            or stat.S_IMODE(directory_info.st_mode) not in (0o550, 0o750)):
        raise ProductionPreflightError("RAG migration lease directory metadata is unsafe")
    value = _read_rag_snapshot(path)
    record = (value.get("tokens") or {}).get(digest) if isinstance(value, dict) else None
    if (not isinstance(record, dict) or record.get("serviceId") != service_id or record.get("taskId") != task_id
            or set(value["tokens"]) != {digest}):
        raise ProductionPreflightError("refusing to withdraw a different RAG migration lease")
    lock_path = path.with_name(path.name + ".lock")
    fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        lock_info = os.fstat(fd)
        if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != 0 or lock_info.st_gid != 0
                or lock_info.st_nlink != 1 or stat.S_IMODE(lock_info.st_mode) != 0o600):
            raise ProductionPreflightError("RAG migration lease lock metadata is unsafe")
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX)
        latest = _read_rag_snapshot(path)
        latest_record = (latest.get("tokens") or {}).get(digest) if isinstance(latest, dict) else None
        if latest_record != record or set(latest.get("tokens", {})) != {digest}:
            raise ProductionPreflightError("RAG migration lease changed before withdrawal")
        path.unlink()
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class TransitionPaths:
    settings: Path
    candidate: Path
    model_state: Path
    ready: Path
    profile: Path
    pins: Path
    budgets: Path
    catalog: Path
    storage_root: Path

    @classmethod
    def from_environment(cls, repo: Path = ROOT) -> "TransitionPaths":
        storage_raw = os.environ.get("STORAGE_ROOT", "").strip()
        settings_raw = os.environ.get("OPENCLAW_TENANT_CONFIG", "").strip()
        candidate_raw = os.environ.get("OPENCLAW_EMBEDDING_CANDIDATE_OUTPUT", "").strip()
        profile_raw = os.environ.get("OPENCLAW_MODEL_READY_PROFILE", "").strip()
        ready_raw = os.environ.get("OPENCLAW_MODEL_READY_OUTPUT", "").strip()
        if not candidate_raw and storage_raw and Path(storage_raw).is_absolute():
            candidate_raw = str(Path(storage_raw) / "ai-stand-data/openclaw-tenants/model-catalog/embedding-candidate.json")
        if not all((storage_raw, settings_raw, candidate_raw, profile_raw, ready_raw)):
            raise ProductionPreflightError("protected transition paths are incomplete")
        storage = Path(storage_raw)
        authoritative_cache = (storage / "ai-stand-data/openclaw-tenants/model-catalog"
                               / "authoritative-cache")
        profile_path = Path(profile_raw)
        if profile_path.parent.parent == authoritative_cache:
            state_info = profile_path.parent.lstat()
            marker = desired.read_protected_json(profile_path.parent / "relay-cache.json")
            state_hash = profile_path.parent.name
            if (not re.fullmatch(r"[a-f0-9]{64}", state_hash)
                    or profile_path.is_symlink() or not profile_path.is_file()
                    or state_info.st_uid != 0 or stat.S_IMODE(state_info.st_mode) != 0o700
                    or not isinstance(marker, dict)
                    or marker.get("authority") != "signed-model-ready-relay-read-only-cache"
                    or marker.get("stateHash") != state_hash):
                raise ProductionPreflightError("authoritative model-state cache is unsafe")
            model_state = profile_path.parent
        else:
            model_state = storage / "ai-stand-data/models"
        paths = cls(
            settings=Path(settings_raw), candidate=Path(candidate_raw), model_state=model_state,
            ready=Path(ready_raw), profile=profile_path, pins=model_state / "image-pins.json",
            budgets=model_state / "budgets.json",
            catalog=Path(repo) / "reconciles/llama-cpp/model-catalog/catalog.lock.json",
            storage_root=storage,
        )
        if any(not path.is_absolute() or ".." in path.parts for path in vars(paths).values()):
            raise ProductionPreflightError("transition path is not absolute and canonical")
        expected_candidate = storage / "ai-stand-data/openclaw-tenants/model-catalog/embedding-candidate.json"
        expected_ready = storage / "ai-stand-data/openclaw-tenants/model-catalog/ready.json"
        if paths.candidate != expected_candidate or paths.ready != expected_ready:
            raise ProductionPreflightError("candidate or readiness path differs from configured controller state")
        return paths


def _docker_json(docker: str, *args: str) -> Any:
    try:
        result = subprocess.run([docker, *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProductionPreflightError("live Swarm inventory is unavailable") from error
    if result.returncode:
        raise ProductionPreflightError("live Swarm inventory is unavailable")
    try:
        return json.loads(result.stdout)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ProductionPreflightError("live Swarm inventory is invalid") from error


def _docker_lines(docker: str, *args: str) -> list[dict]:
    try:
        result = subprocess.run([docker, *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProductionPreflightError("live task inventory is unavailable") from error
    if result.returncode:
        raise ProductionPreflightError("live task inventory is unavailable")
    try:
        return [json.loads(line) for line in result.stdout.decode("utf-8").splitlines() if line.strip()]
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ProductionPreflightError("live task inventory is invalid") from error


def _local_swarm_node(docker: str) -> str:
    node = _docker_json(docker, "info", "--format", "{{json .Swarm.NodeID}}")
    if not isinstance(node, str) or not re.fullmatch(r"[a-z0-9]{25}", node):
        raise ProductionPreflightError("local or consumer Swarm node identity is invalid")
    return node


def _require_local_consumer_node(docker: str, expected_node: str) -> None:
    """Fail closed before treating a node-local path or container as remote."""
    node = _local_swarm_node(docker)
    if not isinstance(expected_node, str) or not re.fullmatch(r"[a-z0-9]{25}", expected_node):
        raise ProductionPreflightError("local or consumer Swarm node identity is invalid")
    if node != expected_node:
        raise ProductionBoundaryUnavailable(
            "embedding transition requires node-local WebUI attestation on the consumer node")


def _docker_control(docker: str, *args: str) -> None:
    try:
        result = subprocess.run([docker, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProductionPreflightError("Swarm service control operation failed") from error
    if result.returncode:
        raise ProductionPreflightError("Swarm service control operation failed")


def _docker_output(docker: str, *args: str, input_bytes: bytes | None = None,
                   timeout: int = 60) -> bytes:
    try:
        result = subprocess.run([docker, *args], input=input_bytes, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProductionPreflightError("Swarm job operation failed") from error
    if result.returncode or len(result.stdout) > 256 * 1024:
        raise ProductionPreflightError("Swarm job operation failed")
    return result.stdout


def _filesystem_tree_digest(root: Path) -> str:
    """Hash relative paths and bytes for a quiesced, symlink-free data tree."""
    if root.is_symlink() or not root.is_dir():
        raise ProductionPreflightError("data tree root is not a real directory")
    entries = []
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in tuple(directories):
            path = current_path / name
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise ProductionPreflightError("data tree contains an unsupported directory entry")
            entries.append({"type": "directory", "path": path.relative_to(root).as_posix()})
        for name in files:
            path = current_path / name
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or before.st_nlink != 1:
                raise ProductionPreflightError("data tree contains an unsupported file entry")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            digest = hashlib.sha256()
            with os.fdopen(fd, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if (opened.st_dev, opened.st_ino, opened.st_size) != (before.st_dev, before.st_ino, before.st_size):
                    raise ProductionPreflightError("data tree changed during verification")
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
                if after.st_mtime_ns != opened.st_mtime_ns:
                    raise ProductionPreflightError("data tree changed during verification")
            entries.append({"type": "file", "path": path.relative_to(root).as_posix(),
                            "sha256": digest.hexdigest()})
    entries.sort(key=lambda item: (item["path"], item["type"]))
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _sha256_file(path: Path, *, root_private: bool = False) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or (root_private and (before.st_uid != 0 or before.st_mode & 0o077))):
            raise ProductionPreflightError("protected archive file metadata is unsafe")
        digest = hashlib.sha256()
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
            raise ProductionPreflightError("protected archive changed during readback")
    return digest.hexdigest()


def _single_inspect(docker: str, kind: str, identity: str) -> dict:
    values = _docker_json(docker, kind, "inspect", identity)
    if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
        raise ProductionPreflightError("live service identity is ambiguous")
    return values[0]


def _service_task(docker: str, service_id: str, task_id: str, stack: str,
                  service_name: str) -> tuple[dict, dict]:
    service = _single_inspect(docker, "service", service_id)
    spec = service.get("Spec") or {}
    labels = spec.get("Labels") or {}
    task = _single_inspect(docker, "task", task_id)
    status = task.get("Status") or {}
    if (service.get("ID") != service_id or spec.get("Name") != f"{stack}_{service_name}"
            or labels.get("com.docker.stack.namespace") != stack
            or task.get("ID") != task_id or task.get("ServiceID") != service_id
            or task.get("DesiredState") != "running" or status.get("State") != "running"):
        raise ProductionPreflightError("protected model service or task identity changed")
    return service, task


def _running_service(docker: str, stack: str, suffix: str) -> tuple[dict, dict]:
    name = f"{stack}_{suffix}"
    service = _single_inspect(docker, "service", name)
    spec = service.get("Spec") or {}
    if (spec.get("Name") != name or (spec.get("Labels") or {}).get("com.docker.stack.namespace") != stack
            or spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 1):
        raise ProductionPreflightError("consumer service is not in the expected single-replica state")
    tasks = _docker_lines(docker, "service", "ps", "--no-trunc", "--filter", "desired-state=running",
                          "--format", "{{json .}}", name)
    if not isinstance(tasks, list) or len(tasks) != 1 or not isinstance(tasks[0], dict):
        raise ProductionPreflightError("consumer task inventory is ambiguous")
    task_id = tasks[0].get("ID")
    task = _single_inspect(docker, "task", str(task_id))
    if (task.get("ServiceID") != service.get("ID") or task.get("DesiredState") != "running"
            or (task.get("Status") or {}).get("State") != "running"):
        raise ProductionPreflightError("consumer task is not ready")
    return service, task


def replace_service_environment_value(docker: str, *, service_id: str, service_name: str,
                                     stack: str, key: str, expected_value: str,
                                     desired_value: str,
                                     expected_before_spec_sha256: str | None = None,
                                     expected_raw_before_spec_sha256: str | None = None) -> dict[str, str]:
    """CAS one service environment key and attest the exact replacement.

    This requires the named service already be scaled to zero. Swarm retains
    the full ServiceSpec; the caller journals this receipt and can reverse
    the operation by swapping expected/desired values. It does not claim a
    durable declarative commit: the owning reconcile must persist the selected
    value before its next stack deploy.
    """
    if (not re.fullmatch(r"[a-z0-9]{25}", service_id)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", service_name)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", stack)
            or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", key)
            or not isinstance(expected_value, str) or not isinstance(desired_value, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9/_.:-]{0,255}", expected_value)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9/_.:-]{0,255}", desired_value)
            or (expected_before_spec_sha256 is not None and not re.fullmatch(
                r'[a-f0-9]{64}', str(expected_before_spec_sha256)))
            or (expected_raw_before_spec_sha256 is not None and not re.fullmatch(
                r'[a-f0-9]{64}', str(expected_raw_before_spec_sha256)))
            or expected_value == desired_value):
        raise ProductionPreflightError("service environment transition binding is invalid")
    before = _single_inspect(docker, "service", service_id)
    if before.get("ID") != service_id or (before.get("Spec") or {}).get("Name") != service_name:
        raise ProductionPreflightError("service identity differs before environment transition")
    # Keep an immutable snapshot: callers may provide a live object adapter
    # (Docker JSON normally returns a detached value) that mutates in place
    # when the subsequent service update is applied.
    before_spec = json.loads(json.dumps(before.get("Spec") or {}))
    if (before_spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 0
            or (before_spec.get("Labels") or {}).get("com.docker.stack.namespace") != stack):
        raise ProductionPreflightError("service is not the expected stopped stack service")
    tasks_before = _docker_lines(docker, "service", "ps", "--no-trunc", "--format", "{{json .}}", service_id)
    terminal = re.compile(r"^(Shutdown|Complete|Failed|Rejected|Remove)\b")
    if any(not terminal.match(str(row.get("CurrentState", ""))) for row in tasks_before):
        raise ProductionPreflightError("service still has a non-terminal task")
    before_container = (before_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
    environment = before_container.get("Env") or []
    if any(not isinstance(item, str) or "=" not in item for item in environment):
        raise ProductionPreflightError("service environment is malformed")
    values = [item[len(key) + 1:] for item in environment
              if isinstance(item, str) and item.startswith(key + "=")]
    if len(values) != 1:
        raise ProductionPreflightError("service environment compare-and-swap key is ambiguous")
    if values[0] == desired_value:
        current_spec_sha = hashlib.sha256(json.dumps(
            before_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        prior_sha = None
        if expected_before_spec_sha256 is not None:
            previous = json.loads(json.dumps(before_spec))
            previous['TaskTemplate']['ContainerSpec']['Env'] = [
                key + '=' + expected_value if item.startswith(key + '=') else item for item in environment]
            prior_sha = hashlib.sha256(json.dumps(
                previous, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            if prior_sha != expected_before_spec_sha256:
                raise ProductionPreflightError('already-applied service does not match its protected preimage')
        if expected_raw_before_spec_sha256 is not None:
            try:
                raw_current = chroma_node._docker_json('service', service_id)
            except (OSError, ValueError) as error:
                raise ProductionPreflightError('already-applied raw service state is unavailable') from error
            raw_spec = raw_current.get('Spec') or {}
            raw_env = ((raw_spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}).get('Env')
            if (raw_current.get('ID') != service_id or raw_current.get('Version') != before.get('Version')
                    or raw_env != environment):
                raise ProductionPreflightError('already-applied raw service identity differs')
            raw_previous = json.loads(json.dumps(raw_spec))
            raw_previous['TaskTemplate']['ContainerSpec']['Env'] = [
                key + '=' + expected_value if item.startswith(key + '=') else item for item in raw_env]
            digest = hashlib.sha256(json.dumps(raw_previous, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            if digest != expected_raw_before_spec_sha256:
                raise ProductionPreflightError('already-applied raw service does not match its protected preimage')
        return {"serviceId": service_id, "serviceName": service_name,
                "versionBefore": before.get("Version", {}).get("Index"),
                "versionAfter": before.get("Version", {}).get("Index"), "key": key,
                "valueBefore": expected_value, "valueAfter": desired_value, "alreadyApplied": True,
                "serviceSpecSha256Before": prior_sha, "serviceSpecSha256After": current_spec_sha}
    if values[0] != expected_value:
        raise ProductionPreflightError("service environment changed before compare-and-swap")
    actual_before_sha = hashlib.sha256(json.dumps(
        before_spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if expected_before_spec_sha256 is not None and actual_before_sha != expected_before_spec_sha256:
        raise ProductionPreflightError('service specification differs from its protected switch preimage')
    version = (before.get('Version') or {}).get('Index')
    if type(version) is not int or version < 1:
        raise ProductionPreflightError('service version is unavailable before environment transition')
    try:
        raw_before = chroma_node._docker_json('service', service_id)
    except (OSError, ValueError) as error:
        raise ProductionPreflightError('raw service specification is unavailable') from error
    raw_spec = raw_before.get('Spec') or {}
    raw_container = (raw_spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}
    if (raw_before.get('ID') != service_id or (raw_before.get('Version') or {}).get('Index') != version
            or raw_spec.get('Name') != service_name or raw_spec.get('Labels') != before_spec.get('Labels')
            or raw_spec.get('Mode', {}).get('Replicated', {}).get('Replicas') != 0
            or raw_container.get('Env') != environment):
        raise ProductionPreflightError('raw service identity or version changed before environment transition')
    raw_before_sha = hashlib.sha256(json.dumps(raw_spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if expected_raw_before_spec_sha256 is not None and raw_before_sha != expected_raw_before_spec_sha256:
        raise ProductionPreflightError('raw service specification differs from its protected switch preimage')
    updated_spec = json.loads(json.dumps(raw_spec))
    updated_spec['TaskTemplate']['ContainerSpec']['Env'] = [
        (key + '=' + desired_value) if item.startswith(key + '=') else item for item in environment]
    try:
        chat_source_snapshot._engine_update_spec(service_id, version, updated_spec)
    except (OSError, ValueError, TimeoutError, http.client.HTTPException) as error:
        # POST may have succeeded despite a lost response. Re-read; accept only
        # the exact intended full Spec and a new object version, never retry.
        try:
            uncertain = chroma_node._docker_json('service', service_id)
        except (OSError, ValueError):
            raise ProductionPreflightError('service update outcome is unknown') from error
        uncertain_version = (uncertain.get('Version') or {}).get('Index')
        if (uncertain.get('ID') != service_id or type(uncertain_version) is not int
                or uncertain_version <= version or uncertain.get('Spec') != updated_spec):
            raise ProductionPreflightError('service update failed or changed concurrently') from error
    try:
        raw_after = chroma_node._docker_json('service', service_id)
    except (OSError, ValueError) as error:
        raise ProductionPreflightError('updated raw service state is unavailable') from error
    new_version = (raw_after.get('Version') or {}).get('Index')
    if (raw_after.get('ID') != service_id or type(new_version) is not int or new_version <= version
            or raw_after.get('Spec') != updated_spec):
        raise ProductionPreflightError('service update result differs from the requested exact specification')
    after = _single_inspect(docker, "service", service_id)
    if (after.get("ID") != service_id or (after.get("Spec") or {}).get("Name") != service_name
            or (after.get('Version') or {}).get('Index') != new_version):
        raise ProductionPreflightError("service identity changed during environment transition")
    after_spec = after.get("Spec") or {}
    if after_spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 0:
        raise ProductionPreflightError("service became active during environment transition")
    after_container = (after_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
    after_environment = after_container.get("Env") or []
    if any(not isinstance(item, str) or "=" not in item for item in after_environment):
        raise ProductionPreflightError("updated service environment is malformed")
    after_values = [item[len(key) + 1:] for item in after_environment
                    if isinstance(item, str) and item.startswith(key + "=")]
    comparable_before = json.loads(json.dumps(before_spec))
    comparable_after = json.loads(json.dumps(after_spec))
    before_spec_sha = hashlib.sha256(json.dumps(
        before_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    after_spec_sha = hashlib.sha256(json.dumps(
        after_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    for spec in (comparable_before, comparable_after):
        spec["TaskTemplate"]["ContainerSpec"]["Env"] = sorted(
            item for item in spec["TaskTemplate"]["ContainerSpec"].get("Env", [])
            if not item.startswith(key + "="))
    tasks_after = _docker_lines(docker, "service", "ps", "--no-trunc", "--format", "{{json .}}", service_id)
    if (len(after_values) != 1 or after_values[0] != desired_value
            or comparable_after != comparable_before
            or any(not terminal.match(str(row.get("CurrentState", ""))) for row in tasks_after)):
        raise ProductionPreflightError("service update changed unrelated spec or failed task replacement")
    return {"serviceId": service_id, "serviceName": service_name,
            "versionBefore": before.get("Version", {}).get("Index"),
            "versionAfter": after.get("Version", {}).get("Index"), "key": key, "valueBefore": expected_value,
            "valueAfter": desired_value, "alreadyApplied": False,
            "serviceSpecSha256Before": before_spec_sha, "serviceSpecSha256After": after_spec_sha}


class ProductionTransitionOperations:
    """Bind transition primitives to real protected and live state.

    ``inspect_active`` and ``revalidate`` provide read-only preflight;
    quiesce, source backups, lease publication, owner live restore and the
    stopped Open WebUI ServiceSpec CAS are separate guarded primitives. The
    coordinator write gate remains held until their end-to-end lifecycle and
    rollback are integrated and tested.
    """
    stopped_before_cas_contract = "stopped-before-cas-v1"

    def __init__(self, paths: TransitionPaths, *, docker: str = "/usr/bin/docker",
                 cycle_lock_fd: int | None = None):
        self.paths = paths
        self.docker = docker
        self.cycle_lock_fd = cycle_lock_fd
        self._last_preflight: dict[str, Any] | None = None

    @classmethod
    def from_environment(cls, repo: Path = ROOT) -> "ProductionTransitionOperations":
        raw_fd = os.environ.get("OPENCLAW_CYCLE_LOCK_FD")
        lock_fd = None
        if raw_fd is not None:
            if not re.fullmatch(r"[0-9]{1,6}", raw_fd):
                raise ProductionPreflightError("inherited OpenClaw cycle lock descriptor is invalid")
            lock_fd = int(raw_fd)
            try:
                os.fstat(lock_fd)
            except OSError:
                raise ProductionPreflightError("inherited OpenClaw cycle lock descriptor is unavailable") from None
        return cls(TransitionPaths.from_environment(repo),
                   docker=os.environ.get("DOCKER_BIN", "/usr/bin/docker"), cycle_lock_fd=lock_fd)

    def journal_for(self, plan: coordinator.TransitionPlan, *, create_directory: bool = True) -> coordinator.DurableJournal:
        """Return the transaction's root-owned CAS journal under tenant state."""
        coordinator.validate_plan(plan)
        settings = tenant_reconcile.read_config(self.paths.settings)
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        directory = manifest.parent / "embedding-journals"
        if create_directory:
            tenant_reconcile.ensure_root_directory(directory, mode=0o700)
        info = directory.lstat()
        if (not directory.is_dir() or directory.is_symlink() or info.st_uid != 0
                or info.st_mode & 0o077):
            raise ProductionPreflightError("embedding journal directory is unsafe")
        return coordinator.DurableJournal(directory / f"{plan.transaction_id}.json", owner_uid=0)

    def run_or_recover(self, plan: coordinator.TransitionPlan):
        """Avoid creating durable state before the read-only preflight passes."""
        settings = tenant_reconcile.read_config(self.paths.settings)
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"],
                                                  "storage.manifest")
        journal_dir = manifest.parent / "embedding-journals"
        journal_path = journal_dir / f"{plan.transaction_id}.json"
        try:
            journal_stat = journal_path.lstat()
            if not stat.S_ISREG(journal_stat.st_mode) or stat.S_ISLNK(journal_stat.st_mode):
                raise ProductionPreflightError("embedding transaction journal path is unsafe")
            has_journal = True
        except FileNotFoundError:
            has_journal = False
        if not has_journal:
            self.recovery_quiesce_receipt = None
            snapshot = self.inspect_active(plan)
            coordinator._validate_snapshot(plan, snapshot)
            self.revalidate(plan, snapshot, "before_quiesce")
            journal = self.journal_for(plan, create_directory=True)
        else:
            journal = self.journal_for(plan, create_directory=False)
            record = journal.read()
            # `recover_unfinished()` is only one dispatcher. Callers may also
            # arrive here with a terminal journal after the route fence was
            # already removed; guard every existing-journal replay/finalizer
            # before the coordinator can perform receipt or Config cleanup.
            self._recovery_plan = plan
            self._recovery_candidate_snapshot = record.get("candidateLease")
            self.recovery_quiesce_receipt = record.get("quiesce")
            self._recovery_phase = record.get("phase")
            self._recovery_history = tuple(record.get("history", ()))
            self._recovery_capability_gate(plan, record)
        return coordinator.run_or_recover_transition(plan, self, journal)

    def journal_input_snapshot(self, plan: coordinator.TransitionPlan) -> dict:
        """Persist the nonsecret candidate lease before any transition mutation."""
        state = self._load_protected()
        candidate = state["candidate"]
        if (candidate.get("source", {}).get("generation") != plan.source_generation
                or candidate.get("candidate", {}).get("generation") != plan.target_generation):
            raise ProductionPreflightError("candidate lease differs from the durable transaction plan")
        self._transaction_candidate_snapshot = json.loads(json.dumps(candidate))
        self._last_candidate_lease_snapshot = self._transaction_candidate_snapshot
        return candidate

    def _refresh_candidate_lease(self, plan: coordinator.TransitionPlan, boundary: str) -> None:
        """Accept only a freshly relayed lease with the journal's immutable model/task binding.

        The lease timestamp may advance while one-off backup/reindex work runs;
        its transaction ID remains the original journal plan. Recovery never
        uses a refreshed target lease and is handled from the journal snapshot.
        """
        if getattr(self, "_recovery_plan", None) == plan:
            return
        baseline = getattr(self, "_transaction_candidate_snapshot", None)
        if not isinstance(baseline, dict):
            return
        try:
            current = desired.read_protected_json(self.paths.candidate)
        except (OSError, ValueError, TypeError) as error:
            raise ProductionPreflightError("transaction candidate lease is unavailable") from error
        expires_at = current.get("expiresAt")
        if type(expires_at) is not int:
            raise ProductionPreflightError("transaction candidate lease expiry is invalid")
        # Refresh only near expiry; this avoids needless Config writes and still
        # requires a new source from the relay after a long blocking phase.
        if expires_at - int(time.time()) > 30:
            if self._candidate_binding(current) != self._candidate_binding(baseline):
                raise ProductionPreflightError("transaction candidate binding changed")
            return
        receiver = importlib.import_module("embedding_candidate_config")
        original = current
        try:
            received = receiver.receive(self.docker, self.paths.candidate)
            refreshed = desired.read_protected_json(self.paths.candidate)
            if (not isinstance(received, dict) or received.get("status") not in ("received", "unchanged")
                    or self._candidate_binding(refreshed) != self._candidate_binding(baseline)
                    or refreshed.get("source", {}).get("generation") != plan.source_generation
                    or refreshed.get("candidate", {}).get("generation") != plan.target_generation
                    or type(refreshed.get("generatedAt")) is not int
                    or refreshed["generatedAt"] <= current.get("generatedAt", 0)
                    or type(refreshed.get("expiresAt")) is not int
                    or refreshed["expiresAt"] - int(time.time()) <= 60):
                raise ProductionPreflightError("refreshed candidate lease differs from the journal binding")
            # Re-read all active/desired/pin inputs under the normal validator.
            state = self._load_protected()
            if self._candidate_binding(state["candidate"]) != self._candidate_binding(baseline):
                raise ProductionPreflightError("refreshed candidate no longer matches protected model inputs")
            receipts = getattr(self, "_candidate_renewal_receipts", [])
            digest = hashlib.sha256((json.dumps(refreshed, sort_keys=True, separators=(",", ":")) + "\n")
                                    .encode()).hexdigest()
            receipts.append({"boundary": boundary, "generatedAt": refreshed["generatedAt"],
                             "expiresAt": refreshed["expiresAt"], "candidateSha256": digest})
            self._candidate_renewal_receipts = receipts
        except BaseException:
            # receive() atomically replaces the local candidate. Never leave an
            # unbound Config's payload available to subsequent same-process work.
            if self.paths.candidate.exists():
                from publish_ready import atomic_private_json
                atomic_private_json(self.paths.candidate, original)
            raise

    @staticmethod
    def _candidate_binding(candidate: dict) -> dict:
        if not isinstance(candidate, dict):
            raise ProductionPreflightError("candidate lease binding is invalid")
        return {key: value for key, value in candidate.items()
                if key not in ("generatedAt", "expiresAt")}

    def _refresh_source_model_evidence(self, plan: coordinator.TransitionPlan) -> None:
        """Refresh signed pre-CAS evidence without accepting a different transaction."""
        from urllib.parse import urlsplit, urlunsplit
        from ready_relay import fetch_chat_state, read_relay_key
        from publish_ready import atomic_private_json
        relay = os.environ.get("OPENCLAW_MODEL_READY_RELAY_URL", "").strip()
        key = os.environ.get("OPENCLAW_MODEL_READY_KEY", "").strip()
        baseline = getattr(self, "_transaction_candidate_snapshot", None)
        if not relay or not key or not isinstance(baseline, dict):
            raise ProductionBoundaryUnavailable("signed source model evidence is unavailable")
        old_paths = self.paths
        old_candidate = desired.read_protected_json(old_paths.candidate)
        old_active = desired.read_protected_json(old_paths.model_state / "active.json")
        old_desired = desired.read_protected_json(old_paths.model_state / "desired.json")
        parsed = urlsplit(relay)
        url = urlunsplit((parsed.scheme, parsed.netloc, "/v1/chat-state", "", ""))
        payload = fetch_chat_state(url, read_relay_key(Path(key)), old_paths.catalog, timeout=10)
        if (payload.get("active", {}).get("ready", {}).get("generation") != baseline.get("activeGeneration")
                or payload.get("active", {}).get("applied") != old_active.get("applied")
                or payload.get("desired") != old_desired
                or baseline.get("source", {}).get("generation") != plan.source_generation
                or baseline.get("candidate", {}).get("generation") != plan.target_generation):
            raise ProductionPreflightError("signed source model evidence changed during migration")
        spec = importlib.util.spec_from_file_location("ai_stand_tenant_cycle_refresh", TENANT_RECONCILE / "cycle.py")
        if spec is None or spec.loader is None:
            raise ProductionBoundaryUnavailable("signed source model cache writer is unavailable")
        cycle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cycle)
        state_dir, profile, _chat_candidate, ready = cycle.cache_authoritative_chat_state(
            payload, old_paths.storage_root)
        try:
            receiver = importlib.import_module("embedding_candidate_config")
            received = receiver.receive(self.docker, old_paths.candidate)
            refreshed = desired.read_protected_json(old_paths.candidate)
            if (received.get("status") not in ("received", "unchanged")
                    or self._candidate_binding(refreshed) != self._candidate_binding(baseline)):
                raise ProductionPreflightError("refreshed candidate differs from transaction binding")
            self.paths = replace(old_paths, model_state=state_dir, profile=profile,
                                 pins=state_dir / "image-pins.json", budgets=state_dir / "budgets.json",
                                 ready=ready)
            self._load_protected()
        except BaseException:
            self.paths = old_paths
            atomic_private_json(old_paths.candidate, old_candidate)
            raise

    def recover_unfinished(self):
        """Recover a durable transaction even after its candidate lease expires.

        Only an exact, nonterminal journal supplies the plan in this path. The
        journal must match the deterministic candidate transaction ID; stale
        candidate state is accepted only as historical binding during source
        recovery and is never used to start or resume a target cutover.
        """
        settings = tenant_reconcile.read_config(self.paths.settings)
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        directory = manifest.parent / "embedding-journals"
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return None
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o077):
            raise ProductionPreflightError("embedding recovery journal directory is unsafe")
        # The same private directory also holds source and terminal receipts.
        # Only canonical transaction journals have the bare 24-hex name.
        entries = sorted(path for path in directory.glob("*.json")
                         if re.fullmatch(r"[a-f0-9]{24}\.json", path.name))
        if len(entries) > 128:
            raise ProductionPreflightError("embedding recovery journal inventory exceeds its bound")
        pending = []
        fenced_terminal = []
        fence = tenant_reconcile.read_embedding_transition_fence(
            tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap"))
        for path in entries:
            if path.is_symlink() or not path.is_file() or path.name != path.stem + ".json":
                raise ProductionPreflightError("embedding recovery journal path is unsafe")
            journal = coordinator.DurableJournal(path, owner_uid=0)
            record = journal.read()
            plan = coordinator._restore_plan(record["plan"])
            if path.name != plan.transaction_id + ".json":
                raise ProductionPreflightError("embedding recovery journal identity differs")
            if record["phase"] not in coordinator._JOURNAL_TERMINAL:
                pending.append((plan, journal, record))
            elif record["phase"] in ("complete", "rolled_back"):
                lock_receipt_path = (self.paths.storage_root / "ai-stand-data" / "openclaw-tenants"
                                     / "embedding-backups" / "openwebui" / plan.transaction_id
                                     / "operation-lock-receipt.json")
                try:
                    lock_info = lock_receipt_path.lstat()
                except FileNotFoundError:
                    lock_pending = False
                else:
                    if (not stat.S_ISREG(lock_info.st_mode) or stat.S_ISLNK(lock_info.st_mode)
                            or lock_info.st_uid != 0 or lock_info.st_mode & 0o077):
                        raise ProductionPreflightError("terminal shared operation lock receipt is unsafe")
                    lock_pending = True
                if ((fence is not None and fence.get("transactionId") == plan.transaction_id)
                        or lock_pending):
                    fenced_terminal.append((plan, journal, record))
        if not pending:
            if len(fenced_terminal) > 1:
                raise ProductionPreflightError("multiple terminal journals match the active embedding fence")
            if fenced_terminal:
                plan, journal, record = fenced_terminal[0]
                self._recovery_plan = plan
                self._recovery_candidate_snapshot = record.get("candidateLease")
                self.recovery_quiesce_receipt = record.get("quiesce")
                self._recovery_phase = record.get("phase")
                self._recovery_history = tuple(record.get("history", ()))
                self._recovery_capability_gate(plan, record)
                return coordinator.run_or_recover_transition(plan, self, journal)
            if fence is not None:
                raise ProductionBoundaryUnavailable("embedding fence has no matching terminal journal")
            return None
        if len(pending) != 1:
            raise ProductionPreflightError("multiple unfinished embedding journals require manual recovery")
        plan, journal, record = pending[0]
        candidate = record.get("candidateLease")
        if (not isinstance(candidate, dict) or not isinstance(candidate.get("generatedAt"), int)
                or not isinstance(candidate.get("source"), dict)
                or not isinstance(candidate.get("candidate"), dict)
                or plan.transaction_id != hashlib.sha256(
                    ("ai-stand-embedding-transition-v1\0" + str(candidate["generatedAt"]) + "\0"
                     + plan.target_generation).encode("ascii")).hexdigest()[:24]
                or candidate.get("source", {}).get("generation") != plan.source_generation
                or candidate.get("candidate", {}).get("generation") != plan.target_generation):
            raise ProductionPreflightError("unfinished embedding journal does not bind the protected candidate")
        self._recovery_plan = plan
        self._recovery_candidate_snapshot = candidate
        self.recovery_quiesce_receipt = record.get("quiesce")
        self._recovery_phase = record.get("phase")
        self._recovery_history = tuple(record.get("history", ()))
        self._recovery_capability_gate(plan, record)
        return coordinator.run_or_recover_transition(plan, self, journal)

    def _recovery_capability_gate(self, plan: coordinator.TransitionPlan, record: dict) -> None:
        """Admit only the new stopped-before-CAS journal and its exact fence receipts.

        The coordinator decides whether history is safely pre-exposure (restore
        source) or potentially exposed (re-fence and leave both generations
        pending). This gate never permits replay of a legacy or unbound journal.
        """
        if (not isinstance(record, dict) or record.get("version") != 2
                or record.get("contract") != self.stopped_before_cas_contract
                or self.stopped_before_cas_contract != "stopped-before-cas-v1"):
            raise ProductionBoundaryUnavailable("embedding recovery requires stopped-before-cas-v1 journal")
        coordinator.validate_plan(plan)
        try:
            recorded_plan = coordinator._restore_plan(record.get("plan"))
            candidate = record.get("candidateLease")
            source_candidate = candidate.get("source") if isinstance(candidate, dict) else None
            target_candidate = candidate.get("candidate") if isinstance(candidate, dict) else None
            history = record.get("history")
            phase = record.get("phase")
            if recorded_plan != plan or phase not in coordinator._JOURNAL_NEXT:
                raise ValueError("journal plan or phase differs")
            if not isinstance(candidate, dict) or type(candidate.get("generatedAt")) is not int:
                raise ValueError("journal candidate lease is invalid")
            if (not isinstance(source_candidate, dict) or not isinstance(target_candidate, dict)
                    or source_candidate.get("generation") != plan.source_generation
                    or source_candidate.get("modelId") != plan.source_model
                    or source_candidate.get("dimensions") != plan.source_dimensions
                    or target_candidate.get("generation") != plan.target_generation
                    or target_candidate.get("modelId") != plan.target_model
                    or target_candidate.get("dimensions") != plan.target_dimensions
                    or hashlib.sha256(("ai-stand-embedding-transition-v1\0"
                                       + str(candidate["generatedAt"]) + "\0"
                                       + plan.target_generation).encode("ascii")).hexdigest()[:24]
                    != plan.transaction_id):
                raise ValueError("journal candidate binding differs")
            if (not isinstance(history, list) or not history or history[0] != "planned"
                    or any(item not in coordinator._JOURNAL_NEXT for item in history)
                    or history[-1] != phase
                    or any(next_phase not in coordinator._JOURNAL_NEXT.get(current, set())
                           for current, next_phase in zip(history, history[1:]))):
                raise ValueError("journal history is invalid")
            if phase not in ("planned", "preflight_verified"):
                snapshot = coordinator._restore_snapshot(record.get("snapshot"))
                coordinator._validate_snapshot(plan, snapshot)
            raw_quiesce = record.get("quiesce")
            if raw_quiesce is not None:
                coordinator._validate_quiesce(plan, coordinator._restore_quiesce(raw_quiesce))
            elif phase not in ("planned", "preflight_verified", "quiescing"):
                raise ValueError("journal has no durable quiesce receipt")
        except (AttributeError, KeyError, TypeError, ValueError, coordinator.JournalError) as error:
            raise ProductionPreflightError("embedding recovery journal binding is incomplete") from error

        state = self._load_protected()
        settings = state["settings"]
        if phase not in ("planned", "preflight_verified"):
            self._guard_recovery_node(record, settings, plan=plan)
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        fence = tenant_reconcile.read_embedding_transition_fence(route)
        if fence is not None and fence.get("transactionId") != plan.transaction_id:
            raise ProductionPreflightError("embedding recovery route fence belongs to another transaction")
        if phase in ("complete", "rolled_back") and fence is None:
            receipt_path = (self.paths.storage_root / "ai-stand-data/openclaw-tenants"
                            / "embedding-backups/openwebui" / plan.transaction_id
                            / "operation-lock-receipt.json")
            try:
                info = receipt_path.lstat()
            except FileNotFoundError:
                raise ProductionBoundaryUnavailable(
                    "terminal embedding journal has no pending fence or operation-lock receipt") from None
            if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1):
                raise ProductionPreflightError("terminal operation-lock receipt metadata is unsafe")
        if phase not in ("planned", "preflight_verified", "quiescing") and fence is None:
            if phase not in ("complete", "rolled_back"):
                raise ProductionPreflightError("embedding recovery has no matching route fence")

    def _guard_recovery_node(self, record: dict, settings: dict, *, plan=None) -> None:
        """Do not replay recovery against another node's identically named data paths."""
        local = _local_swarm_node(self.docker)
        stack = settings['topology']['stack']
        service = _single_inspect(self.docker, 'service', f'{stack}_openwebui')
        service_id = service.get('ID')
        if not re.fullmatch(r'[a-z0-9]{25}', str(service_id or '')):
            raise ProductionBoundaryUnavailable('embedding recovery blocked: WebUI service identity unavailable; existing fence retained')
        receipt = record.get('quiesce')
        phase = record.get('phase')
        replicas = (service.get('Spec') or {}).get('Mode', {}).get('Replicated', {}).get('Replicas')
        if (phase == 'rolled_back' and replicas == 1 and record.get('backup') is None
                and isinstance(receipt, dict) and receipt.get('openwebui_node_id') != local):
            if plan is None:
                raise ProductionBoundaryUnavailable('terminal source recovery has no transaction plan')
            manifest = tenant_reconcile.absolute_path(settings['storage']['manifest'], 'storage.manifest')
            route = tenant_reconcile.absolute_path(settings['storage']['routeMap'], 'storage.routeMap')
            protected = coordinator._restore_quiesce(self._restore_quiesce_preimage(plan, manifest, route))
            if coordinator._restore_quiesce(receipt) != protected:
                raise ProductionBoundaryUnavailable('terminal source recovery journal and preimage differ')
            identity = self._quiesce_source_identity
            spec = service.get('Spec') or {}
            spec_sha = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            if (protected.openwebui_service_id != service_id or identity.get('serviceSpecSha256') != spec_sha
                    or identity.get('nodeId') != protected.openwebui_node_id):
                raise ProductionBoundaryUnavailable('terminal source WebUI spec or node differs')
            rows = _docker_lines(self.docker, 'service', 'ps', '--no-trunc', '--filter',
                                 'desired-state=running', '--format', '{{json .}}', service_id)
            if len(rows) != 1 or not re.fullmatch(r'[a-z0-9]{25}', str(rows[0].get('ID') or '')):
                raise ProductionBoundaryUnavailable('terminal source WebUI task inventory is ambiguous')
            task = _single_inspect(self.docker, 'task', rows[0]['ID'])
            binding = {'serviceId': service_id, 'serviceName': spec.get('Name'), 'nodeId': identity['nodeId'],
                       'image': identity['image'], 'imageId': identity['imageId'], 'source': identity['dataSource']}
            self._remote_openwebui_live_identity(plan, service, task, binding, plan.source_model)
            self._openwebui_service_id = service_id
            self._openwebui_binding = {**binding, 'taskId': task['ID'],
                                       'serviceSpecSha256': spec_sha}
            return
        if (phase in ('complete', 'rolled_back') and replicas == 1 and record.get('backup') is not None
                and isinstance(receipt, dict) and receipt.get('openwebui_node_id') != local):
            if plan is None or not isinstance(receipt, dict):
                raise ProductionBoundaryUnavailable('terminal recovery blocked: journal binding unavailable; existing fence retained')
            if phase == 'complete':
                self._restore_openwebui_terminal_binding(plan)
            else:
                backup = coordinator._restore_backup(record['backup'])
                coordinator._validate_backup(plan, backup)
                self._source_terminal_attestation = True
                try:
                    self._read_durable_backup(plan, backup)
                finally:
                    self._source_terminal_attestation = False
            binding = getattr(self, '_openwebui_binding', None)
            if (not isinstance(binding, dict) or binding.get('serviceId') != service_id
                    or binding.get('nodeId') != receipt.get('openwebui_node_id')):
                raise ProductionBoundaryUnavailable('terminal recovery blocked: WebUI node differs from journal; existing fence retained')
            return
        if isinstance(receipt, dict):
            task_ids = [receipt.get('openwebui_task_id')]
            if receipt.get('openwebui_service_id') != service_id:
                raise ProductionBoundaryUnavailable('embedding recovery blocked: WebUI service differs from journal; existing fence retained')
        else:
            # A crash may precede the durable quiesce receipt. The Swarm task
            # history is the only safe node evidence in that interval.
            rows = _docker_lines(self.docker, 'service', 'ps', '--no-trunc', '--format', '{{json .}}', service_id)
            task_ids = [row.get('ID') for row in rows]
        if not task_ids or any(not re.fullmatch(r'[a-z0-9]{25}', str(task or '')) for task in task_ids):
            raise ProductionBoundaryUnavailable('embedding recovery blocked: WebUI task node is unknown; existing fence retained')
        remote_task = False
        for task_id in task_ids:
            task = _single_inspect(self.docker, 'task', task_id)
            if (task.get('ID') != task_id or task.get('ServiceID') != service_id
                    or (isinstance(receipt, dict) and receipt.get('openwebui_node_id') != task.get('NodeID'))):
                raise ProductionBoundaryUnavailable('embedding recovery blocked: cross-node or unconfirmed WebUI; existing fence retained')
            remote_task = remote_task or task.get('NodeID') != local
        if not remote_task:
            return
        if plan is None:
            raise ProductionBoundaryUnavailable('embedding recovery blocked: remote WebUI has no transaction plan; existing fence retained')
        manifest = tenant_reconcile.absolute_path(settings['storage']['manifest'], 'storage.manifest')
        route = tenant_reconcile.absolute_path(settings['storage']['routeMap'], 'storage.routeMap')
        protected = coordinator._restore_quiesce(self._restore_quiesce_preimage(plan, manifest, route))
        if isinstance(receipt, dict) and coordinator._restore_quiesce(receipt) != protected:
            raise ProductionBoundaryUnavailable('embedding recovery blocked: WebUI journal and fenced preimage differ; existing fence retained')
        identity = self._quiesce_source_identity
        if (protected.openwebui_service_id != service_id
                or protected.openwebui_task_id not in task_ids
                or identity.get('serviceId') != service_id
                or identity.get('taskId') != protected.openwebui_task_id
                or identity.get('nodeId') != protected.openwebui_node_id):
            raise ProductionBoundaryUnavailable('embedding recovery blocked: remote WebUI source identity differs; existing fence retained')
        source_task = _single_inspect(self.docker, 'task', protected.openwebui_task_id)
        if (replicas == 1 and ((receipt is None and phase == 'quiescing')
                               or (phase == 'rolled_back' and record.get('backup') is None))):
            spec = service.get('Spec') or {}
            spec_sha = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            if spec_sha != identity.get('serviceSpecSha256'):
                raise ProductionBoundaryUnavailable('embedding recovery blocked: running source spec differs; existing fence retained')
            binding = {'serviceId': service_id, 'serviceName': spec.get('Name'), 'nodeId': identity['nodeId'],
                       'image': identity['image'], 'imageId': identity['imageId'], 'source': identity['dataSource']}
            self._remote_openwebui_live_identity(plan, service, source_task, binding, plan.source_model)
        elif replicas == 0:
            self._remote_openwebui_stopped_identity(plan, service, source_task,
                                                   identity['image'], identity['imageId'])
        else:
            raise ProductionBoundaryUnavailable('embedding recovery blocked: remote WebUI phase or state is unconfirmed; existing fence retained')

    def propose_plan(self) -> coordinator.TransitionPlan:
        """Derive a read-only transaction proposal from the current lease."""
        state = self._load_protected()
        candidate = state["candidate"]
        settings = state["settings"]
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        _raw, gateways, ready_uids = refresh_routes.read_route(
            route, settings.get("routeLeaseSeconds", 120), int(time.time()))
        owners = tuple(sorted({gateways[uid][1] for uid in ready_uids if gateways[uid][1]}))
        source, target = candidate["source"], candidate["candidate"]
        return coordinator.TransitionPlan(
            transaction_id=hashlib.sha256(
                ("ai-stand-embedding-transition-v1\0" + str(candidate["generatedAt"]) + "\0"
                 + target["generation"]).encode("ascii")).hexdigest()[:24],
            source_generation=source["generation"],
            target_generation=target["generation"], source_model=source["modelId"],
            target_model=target["modelId"], source_dimensions=source["dimensions"],
            target_dimensions=target["dimensions"], owner_ids=owners)

    def _load_protected(self) -> dict[str, Any]:
        protected = desired.read_protected_json
        settings = tenant_reconcile.read_config(self.paths.settings)
        active_raw = protected(self.paths.model_state / "active.json")
        candidate = getattr(self, "_recovery_candidate_snapshot", None)
        if candidate is None:
            candidate = protected(self.paths.candidate)
        profile, pins, budgets, ready = (
            protected(path) for path in (self.paths.profile, self.paths.pins,
                                         self.paths.budgets, self.paths.ready))
        catalog_info = self.paths.catalog.lstat()
        if not self.paths.catalog.is_file() or self.paths.catalog.is_symlink() or catalog_info.st_mode & 0o022:
            raise ProductionPreflightError("model catalog file is unsafe")
        catalog = json.loads(self.paths.catalog.read_text(encoding="utf-8"))
        applied, active_ready = active_bundle.validate_bundle(active_raw, profile, catalog, pins, budgets)
        desired_config = desired.read_protected_json(self.paths.model_state / "desired.json")
        recovery_plan = getattr(self, "_recovery_plan", None)
        recovery_match = (isinstance(recovery_plan, coordinator.TransitionPlan)
                          and recovery_plan.source_generation == candidate.get("source", {}).get("generation")
                          and recovery_plan.target_generation == candidate.get("candidate", {}).get("generation"))
        if active_raw.get("ready", {}).get("generation") == candidate.get("activeGeneration"):
            target = embedding_candidate.validate_candidate(
                candidate, active_raw, desired_config, profile, catalog, pins, budgets,
                now=candidate.get("generatedAt") if recovery_match else None)
            if ready != active_raw.get("ready"):
                raise ProductionPreflightError("relayed readiness differs from active protected state")
        else:
            # After commit, the active bundle is the target authority while
            # the lease still records the original source generation.
            # `active_raw.applied` uses the user-facing desired schema. Only
            # the validated `applied` value returned by active_bundle.validate_bundle
            # contains canonical role, digest and instance fields.
            target_rows = [item for item in applied.get("inference", [])
                           if isinstance(item, dict) and item.get("role") == "embedding"]
            candidate_target = candidate.get("candidate")
            if (len(target_rows) != 1 or not isinstance(candidate_target, dict)
                    or active_raw.get("ready", {}).get("generation") != candidate.get("desiredGeneration")
                    or active_raw.get("applied") != desired_config
                    or target_rows[0].get("artifact") != candidate_target.get("modelId")
                    or target_rows[0].get("sha256") != candidate_target.get("modelSha256")
                    or pins.get("instances", {}).get(target_rows[0].get("instance"))
                       != candidate_target.get("runtimeImageId")):
                raise ProductionPreflightError("active bundle is neither the staged source nor committed target")
            target = candidate_target
            ready = active_raw["ready"]
        return {"settings": settings, "active": active_raw, "applied": applied, "activeReady": active_ready,
                "candidate": candidate, "target": target, "profile": profile, "pins": pins,
                "budgets": budgets, "ready": ready, "desired": desired_config, "catalog": catalog}

    def _refresh_authoritative_model_state_cache(self, plan: coordinator.TransitionPlan,
                                                 expected_generation: str) -> dict:
        """Read the post-CAS ai01 bundle through the existing signed read-only relay."""
        relay_raw = os.environ.get("OPENCLAW_MODEL_READY_RELAY_URL", "").strip()
        key_raw = os.environ.get("OPENCLAW_MODEL_READY_KEY", "").strip()
        if not relay_raw or not key_raw:
            raise ProductionBoundaryUnavailable("authoritative model-state relay is unavailable after CAS")
        from urllib.parse import urlsplit, urlunsplit
        parsed = urlsplit(relay_raw)
        state_url = urlunsplit((parsed.scheme, parsed.netloc, "/v1/chat-state", "", ""))
        from ready_relay import fetch_chat_state, read_relay_key
        payload = fetch_chat_state(state_url, read_relay_key(Path(key_raw)),
                                   MODEL_CATALOG / "catalog.lock.json", timeout=10)
        if payload.get("active", {}).get("ready", {}).get("generation") != expected_generation:
            raise ProductionPreflightError("ai01 relay returned a different active generation after CAS")
        spec = importlib.util.spec_from_file_location(
            "ai_stand_tenant_cycle_cache", TENANT_RECONCILE / "cycle.py")
        if spec is None or spec.loader is None:
            raise ProductionBoundaryUnavailable("protected model-state cache writer is unavailable")
        cycle_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cycle_module)
        state_dir, profile_path, _candidate_cache, ready_path = cycle_module.cache_authoritative_chat_state(
            payload, self.paths.storage_root)
        # TransitionPaths is immutable so a cache refresh replaces the
        # validated path record atomically instead of mutating its fields.
        self.paths = replace(self.paths, model_state=state_dir, profile=profile_path,
                             pins=state_dir / "image-pins.json",
                             budgets=state_dir / "budgets.json", ready=ready_path)
        state = self._load_protected()
        active = state["active"]
        target_rows = [item for item in state["applied"].get("inference", [])
                       if isinstance(item, dict) and item.get("role") == "embedding"]
        target = state.get("target")
        if (active.get("ready", {}).get("generation") != expected_generation
                or active.get("applied") != state.get("desired")
                or len(target_rows) != 1 or not isinstance(target, dict)
                or target_rows[0].get("artifact") != plan.target_model
                or target_rows[0].get("sha256") != target.get("modelSha256")
                or target.get("generation") != plan.target_generation
                or target.get("modelId") != plan.target_model
                or target.get("dimensions") != plan.target_dimensions):
            raise ProductionPreflightError("signed ai01 state cache does not attest the committed target")
        return {"version": 1, "transactionId": plan.transaction_id,
                "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                "activeGeneration": active["ready"]["generation"],
                "stateHash": payload["stateHash"], "generatedAt": payload["generatedAt"],
                "expiresAt": payload["expiresAt"]}

    def _write_embedding_source_receipt(self, plan: coordinator.TransitionPlan, state: dict,
                                        manifest: Path, route: Path, requests: dict,
                                        openwebui: dict, openwebui_task: dict) -> tuple[Path, str, str]:
        """Persist a read-only source snapshot before installing any transition fence."""
        snapshot = (getattr(self, "_transaction_candidate_snapshot", None)
                    or getattr(self, "_recovery_candidate_snapshot", None)
                    or getattr(self, "_last_candidate_lease_snapshot", None))
        if (not isinstance(snapshot, dict) or snapshot.get("source", {}).get("generation")
                != plan.source_generation or snapshot.get("candidate", {}).get("generation")
                != plan.target_generation):
            raise ProductionPreflightError("source receipt has no immutable candidate lease binding")
        verify_unmutated = getattr(self, "verify_unmutated_source", None)
        if not callable(verify_unmutated):
            raise ProductionBoundaryUnavailable("source consumer verification is unavailable before quiesce")
        verify_unmutated(plan, coordinator.ActiveSnapshot(
            plan.source_generation, plan.source_model, plan.source_dimensions, plan.owner_ids),
            require_quiesced=False)
        source_context = getattr(self, "_source_restore_context", None)
        if not isinstance(source_context, dict) or set(source_context) != set(plan.owner_ids):
            raise ProductionPreflightError("source receipt lacks owner index proofs")
        owners = {}
        for owner in plan.owner_ids:
            request = requests[owner]
            _require_local_consumer_node(self.docker, self._owner_gateway_nodes[owner])
            service = _single_inspect(self.docker, "service", request["serviceId"])
            rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--filter",
                                 "desired-state=running", "--quiet", request["serviceId"])
            if len(rows) != 1:
                raise ProductionPreflightError("source owner task inventory is ambiguous")
            task = _single_inspect(self.docker, "task", rows[0].get("ID", ""))
            status = task.get("Status") or {}
            container_id = (status.get("ContainerStatus") or {}).get("ContainerID")
            container = _single_inspect(self.docker, "container", container_id)
            source = source_context[owner]
            if (task.get("ServiceID") != service.get("ID") or task.get("DesiredState") != "running"
                    or status.get("State") != "running" or task.get("NodeID") != self._owner_gateway_nodes[owner]
                    or container.get("Id") != container_id or (container.get("State") or {}).get("Running") is not True
                    or source.get("sourceIndexTreeSha256") is None):
                raise ProductionPreflightError("source owner runtime changed during source receipt capture")
            owners[owner] = {
                "serviceId": service["ID"], "taskId": task["ID"], "nodeId": task["NodeID"],
                "containerId": container_id,
                "serviceSpecSha256": hashlib.sha256(json.dumps(
                    service.get("Spec") or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                "taskSpecSha256": hashlib.sha256(json.dumps(
                    task.get("Spec") or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                "containerConfigSha256": hashlib.sha256(json.dumps(
                    container.get("Config") or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                "sourcePath": source["sourcePath"],
                "sourceIndexTreeSha256": source["sourceIndexTreeSha256"],
            }
        manifest_raw = manifest.read_bytes()
        route_raw = route.read_bytes()
        access_path = tenant_reconcile.absolute_path(
            state["settings"]["storage"]["modelAccessSnapshot"], "storage.modelAccessSnapshot")
        access_raw = access_path.read_bytes()
        active_path = self.paths.model_state / "active.json"
        active_raw = active_path.read_bytes()
        lease_raw = (json.dumps(snapshot, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        lease_sha = hashlib.sha256(lease_raw).hexdigest()
        routes = sorted([[requests[owner]["authentikUid"], owner] for owner in plan.owner_ids])
        route_fence_raw = (json.dumps({"version": 1, "transactionId": plan.transaction_id,
                                      "routes": routes}, sort_keys=True, separators=(",", ":"))
                           + "\n").encode("ascii")
        fence_sha = hashlib.sha256(route_fence_raw).hexdigest()
        receipt = {
            "version": 1, "quiescePreimageVersion": 1,
            "transactionId": plan.transaction_id,
            "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
            "candidateLeaseSha": lease_sha, "routeFenceSha": fence_sha,
            "activeBundleSha256": hashlib.sha256(active_raw).hexdigest(),
            "manifestSha256": hashlib.sha256(manifest_raw).hexdigest(),
            "routeMapSha256": hashlib.sha256(route_raw).hexdigest(),
            "modelAccessSha256": hashlib.sha256(access_raw).hexdigest(),
            "owners": owners,
            "openwebui": {"serviceId": openwebui.get("ID"), "taskId": openwebui_task.get("ID"),
                          "nodeId": openwebui_task.get("NodeID"),
                          "image": self._openwebui_binding["image"],
                          "imageId": self._openwebui_binding["imageId"],
                          "dataSource": self._openwebui_binding["source"],
                          "serviceSpecSha256": self._openwebui_binding["serviceSpecSha256"]},
        }
        journal = self.journal_for(plan)
        receipt_path = journal.path.with_name(f"{plan.transaction_id}.source-receipt.json")
        raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        tenant_reconcile.atomic_write(receipt_path, raw, mode=0o600, parent_mode=0o700)
        return receipt_path, hashlib.sha256(raw).hexdigest(), fence_sha

    def _local_reconcile_worker_image(self, stack: str) -> str:
        """Pin temporary node workers to the image of this running reconcile."""
        own_service, own_task = _running_service(self.docker, stack, 'openclaw-reconcile')
        own_node = _local_swarm_node(self.docker)
        own_container_id = ((own_task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID')
        if (own_task.get('NodeID') != own_node
                or not re.fullmatch(r'[a-f0-9]{64}', str(own_container_id or ''))):
            raise ProductionPreflightError('local reconcile runtime identity is unavailable')
        own_container = _single_inspect(self.docker, 'container', own_container_id)
        own_labels = (own_container.get('Config') or {}).get('Labels') or {}
        worker_image = own_container.get('Image')
        if (own_container.get('Id') != own_container_id
                or (own_container.get('State') or {}).get('Running') is not True
                or own_labels.get('com.docker.swarm.service.id') != own_service.get('ID')
                or own_labels.get('com.docker.swarm.task.id') != own_task.get('ID')
                or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(worker_image or ''))):
            raise ProductionPreflightError('local reconcile image is not bound to its live task')
        return worker_image

    def _remote_openwebui_source_preflight(self, plan: coordinator.TransitionPlan, settings: dict,
                                           service: dict, task: dict) -> dict:
        """Read-only RAG and identity evidence from the WebUI's own Swarm node."""
        stack = settings['topology']['stack']
        worker_image = self._local_reconcile_worker_image(stack)
        spec = service.get('Spec') or {}
        raw_service = self._raw_swarm_snapshot('service', service)
        container = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
        mounts = [m for m in container.get('Mounts') or [] if isinstance(m, dict)
                  and m.get('Target') == '/app/backend/data']
        source = str(self.paths.storage_root / 'openwebui-data/server')
        image_ref, node = container.get('Image'), task.get('NodeID')
        if (len(mounts) != 1 or mounts[0].get('Type') != 'bind' or mounts[0].get('Source') != source
                or not chroma_node._pinned_image_reference(image_ref)
                or not re.fullmatch(r'[a-z0-9]{25}', str(node or ''))):
            raise ProductionPreflightError('remote WebUI storage, image or node binding is invalid')
        gateway_name = f"{stack}_{settings['topology']['agentgatewayService']}"
        gateway, gateway_task = _running_service(self.docker, stack, settings['topology']['agentgatewayService'])
        if gateway_task.get('NodeID') != node:
            raise ProductionBoundaryUnavailable('remote WebUI and Agentgateway require separate node attestations')
        payload = {'action': 'preflight', 'transactionId': plan.transaction_id,
                   'serviceId': service['ID'], 'serviceName': spec['Name'], 'taskId': task['ID'],
                   'nodeId': node, 'imageRef': image_ref, 'dataMountSource': source,
                   'gatewayServiceId': gateway['ID'], 'gatewayServiceName': gateway_name,
                   'sourceModel': plan.source_model}
        from withdrawal_remote_job import run as run_node_job
        result = run_node_job(
            node, worker_image,
            'reconciles/llama-cpp/model-migration/chroma_node_readback_job.py',
            ('reconciles/llama-cpp/model-catalog/rag_status.py',), payload,
            [('/var/run/docker.sock', '/var/run/docker.sock', False),
             (source, '/run/ai-stand/openwebui-data', True),
             (str(self.paths.storage_root / '_secrets/agentgateway-openwebui-token'),
              '/run/ai-stand/openwebui-token', True)], timeout=300,
            capabilities=('DAC_OVERRIDE',))
        proof = result.get('result') if isinstance(result, dict) else None
        remote = result.get('remoteJob') if isinstance(result, dict) else None
        digest = hashlib.sha256(json.dumps(raw_service.get('Spec') or {}, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if (not isinstance(proof, dict) or not isinstance(remote, dict) or remote.get('nodeId') != node
                or remote.get('imageId') != worker_image or proof.get('bindingVerified') is not True
                or proof.get('transactionId') != plan.transaction_id or proof.get('serviceId') != service['ID']
                or proof.get('taskId') != task['ID'] or proof.get('nodeId') != node
                or proof.get('serviceSpecSha256') != digest or proof.get('gatewayServiceId') != gateway['ID']
                or proof.get('gatewayTaskId') != gateway_task['ID'] or not isinstance(proof.get('rag'), dict)
                or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(proof.get('imageId') or ''))):
            raise ProductionPreflightError('remote WebUI preflight receipt differs from live identities')
        after_service = _single_inspect(self.docker, 'service', service['ID'])
        after_task = _single_inspect(self.docker, 'task', task['ID'])
        after_gateway, after_gateway_task = _running_service(
            self.docker, stack, settings['topology']['agentgatewayService'])
        if (after_service.get('Spec') != spec or self._raw_swarm_snapshot('service', after_service) != raw_service or after_task != task
                or after_gateway.get('Spec') != gateway.get('Spec') or after_gateway_task != gateway_task):
            raise ProductionPreflightError('remote WebUI or Agentgateway changed during preflight')
        return proof

    def _preflight(self, plan: coordinator.TransitionPlan) -> dict[str, Any]:
        state = self._load_protected()
        source = state["candidate"]["source"]
        target = state["candidate"]["candidate"]
        if (plan.source_generation != source["generation"] or plan.target_generation != target["generation"]
                or plan.source_model != source["modelId"] or plan.target_model != target["modelId"]
                or plan.source_dimensions != source["dimensions"] or plan.target_dimensions != target["dimensions"]):
            raise ProductionPreflightError("transition plan differs from the leased embedding candidate")

        settings = state["settings"]
        manifest_path = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        manifest = tenant_reconcile.previous_manifest(manifest_path)
        route_path = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        _raw, gateways, ready_uids = refresh_routes.read_route(
            route_path, settings.get("routeLeaseSeconds", 120), int(time.time()))
        owners = {}
        for uid in ready_uids:
            dest, tenant_id = gateways[uid]
            entry = manifest.get("tenants", {}).get(tenant_id)
            if (not tenant_id or not isinstance(entry, dict)
                    or str(entry.get("authentikUid", "")).lower() != uid.lower()
                    or dest != f"gateway-{tenant_id}:18789"):
                raise ProductionPreflightError("active route has no matching protected tenant owner")
            owners[tenant_id] = entry
        owner_ids = tuple(sorted(owners))
        if not owner_ids or owner_ids != plan.owner_ids:
            raise ProductionPreflightError("active route owner set differs from the transition plan")

        stack = settings["topology"]["stack"]
        tenant_stack = settings["topology"]["tenantStack"]
        model_services = {}
        for row in (source, target):
            service, task = _service_task(self.docker, row["serviceId"], row["taskId"], stack, row["routeService"])
            container = ((service.get("Spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}
            env = {}
            for value in container.get("Env") or []:
                if isinstance(value, str) and "=" in value:
                    key, item = value.split("=", 1)
                    env[key] = item
            task_container = ((task.get("Spec") or {}).get("ContainerSpec") or {})
            task_env = {}
            for value in task_container.get("Env") or []:
                if isinstance(value, str) and "=" in value:
                    key, item = value.split("=", 1)
                    task_env[key] = item
            if (env.get("LLAMACPP_ROLE") != "embedding" or env.get("LLAMACPP_MODEL_ID") != row["modelId"]
                    or env.get("LLAMACPP_MODEL_SHA256") != row["modelSha256"]
                    or any(task_env.get(key) != env.get(key) for key in
                           ("LLAMACPP_ROLE", "LLAMACPP_MODEL_ID", "LLAMACPP_MODEL_SHA256"))):
                raise ProductionPreflightError("embedding runtime identity differs from its protected candidate")
            model_services[row["generation"]] = {"serviceId": service["ID"], "taskId": task["ID"]}

        tenant_services = {}
        for tenant_id in owner_ids:
            name = f"{tenant_stack}_gateway-{tenant_id}"
            tenant_quiesce.inspect_service(self.docker, {
                "tenantId": tenant_id, "serviceName": name,
                "serviceId": _single_inspect(self.docker, "service", name).get("ID"),
            }, quiesced=False)
            tenant_services[tenant_id] = name

        openwebui, openwebui_task = _running_service(self.docker, stack, "openwebui")
        openwebui_spec = openwebui.get("Spec") or {}
        openwebui_container = (openwebui_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
        openwebui_task_container = (openwebui_task.get("Spec") or {}).get("ContainerSpec") or {}
        mounts = openwebui_container.get("Mounts") or []
        data_mounts = [item for item in mounts if isinstance(item, dict)
                       and item.get("Target") == "/app/backend/data"]
        image = openwebui_container.get("Image")
        node_id = openwebui_task.get("NodeID")
        container_id = ((openwebui_task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID")
        # Docker's container/image APIs and bind mounts are node-local. A
        # manager-side task ID is not proof that this daemon owns the task or
        # that an identically named directory contains the same user's data.
        # For a remote consumer, gather the evidence on its owning node.
        remote_node = _local_swarm_node(self.docker) != node_id
        if remote_node:
            self._remote_preflight = self._remote_openwebui_source_preflight(
                plan, settings, openwebui, openwebui_task)
            image_id = self._remote_preflight.get('imageId')
            openwebui_runtime_container = None
        else:
            self._remote_preflight = None
            openwebui_runtime_container = _single_inspect(self.docker, "container", container_id or "")
            image_id = openwebui_runtime_container.get("Image")
        if (len(data_mounts) != 1 or data_mounts[0].get("Type") != "bind"
                or not isinstance(data_mounts[0].get("Source"), str)
                or not Path(data_mounts[0]["Source"]).is_absolute()
                or not chroma_node._pinned_image_reference(image)
                or not isinstance(image_id, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)
                or (not remote_node and (openwebui_runtime_container.get("Id") != container_id
                    or (openwebui_runtime_container.get("State") or {}).get("Running") is not True))
                or openwebui_task_container.get("Image") != image
                or not isinstance(node_id, str) or not re.fullmatch(r"[a-z0-9]{25}", node_id)):
            raise ProductionPreflightError("Open WebUI image, task node, or bind mount is not pinned")
        openwebui_env = {}
        for item in openwebui_container.get("Env") or []:
            if not isinstance(item, str) or "=" not in item:
                raise ProductionPreflightError("Open WebUI service environment is invalid")
            key, value = item.split("=", 1)
            if key in openwebui_env:
                raise ProductionPreflightError("Open WebUI service environment has duplicate keys")
            openwebui_env[key] = value
        if (openwebui_env.get("VECTOR_DB", "chroma").lower() != "chroma"
                or openwebui_env.get("CHROMA_HTTP_HOST")
                or openwebui_env.get("DATABASE_URL") or openwebui_env.get("DATABASE_TYPE")):
            raise ProductionPreflightError("Open WebUI is not using the supported local Chroma/SQLite store")
        agentgateway_service = _single_inspect(
            self.docker, "service", f"{stack}_{settings['topology']['agentgatewayService']}")
        webui_networks = {item.get("Target") for item in (openwebui_spec.get("TaskTemplate") or {}).get("Networks", [])
                          if isinstance(item, dict) and isinstance(item.get("Target"), str)}
        agentgateway_networks = {
            item.get("Target") for item in (((agentgateway_service.get("Spec") or {}).get("TaskTemplate") or {})
                                             .get("Networks") or [])
            if isinstance(item, dict) and isinstance(item.get("Target"), str)}
        shared_model_networks = webui_networks & agentgateway_networks
        if len(shared_model_networks) != 1:
            raise ProductionPreflightError("Open WebUI and Agentgateway do not share one exact model network")
        rag_network_id = next(iter(shared_model_networks))
        rag_network = _single_inspect(self.docker, "network", rag_network_id)
        if (rag_network.get("Id") != rag_network_id or rag_network.get("Name") is None
                or (rag_network.get("Labels") or {}).get("com.docker.stack.namespace") != stack
                or rag_network.get("Driver") != "overlay" or rag_network.get("Scope") != "swarm"
                or rag_network.get("Attachable") is not False):
            raise ProductionPreflightError("Open WebUI model network is not an exact private Swarm network")
        expected_data_source = self.paths.storage_root / "openwebui-data/server"
        configured_data_source = Path(data_mounts[0]["Source"])
        if (configured_data_source.absolute() != expected_data_source.absolute()
                or (not remote_node and (configured_data_source.is_symlink()
                                         or not configured_data_source.is_dir()))):
            raise ProductionPreflightError("Open WebUI RAG database path differs from protected local storage")
        if not remote_node:
            self._verify_openwebui_embedding_binding(
                plan, stack, settings["topology"]["agentgatewayService"], source["modelId"], openwebui, openwebui_task,
                openwebui_runtime_container, agentgateway_service)
        self._openwebui_binding = {
            "serviceId": openwebui["ID"], "serviceName": openwebui_spec.get("Name"),
            "taskId": openwebui_task["ID"], "nodeId": node_id,
            "image": image, "imageId": image_id, "source": data_mounts[0]["Source"],
            "imageSourceSha256": hashlib.sha256(image.encode()).hexdigest(),
            "serviceSpecSha256": hashlib.sha256(json.dumps(
                openwebui_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "agentgatewayServiceId": agentgateway_service.get("ID"),
            "ragNetworkId": rag_network_id, "ragNetworkName": rag_network["Name"],
        }
        server_data = self.paths.storage_root / "openwebui-data/server"
        rag = (self._remote_preflight['rag'] if remote_node else
               rag_status.status(server_data / "webui.db", chroma_root=server_data / "vector_db"))
        vector = rag.get("vectorStore") if isinstance(rag, dict) else None
        sql_counts = rag.get("counts") if isinstance(rag, dict) else None
        rag_structural_preflight = bool(
            isinstance(rag, dict)
            and rag.get("reason") == "rag_vector_inventory_and_reindex_not_verified"
            and type(rag.get("detectedSqlDependencies")) is bool
            and isinstance(sql_counts, dict)
            and set(sql_counts) == {"knowledge", "knowledge_file", "file", "memory"}
            and all(type(count) is int and count >= 0 for count in sql_counts.values())
            and isinstance(vector, dict)
            and vector.get("backend") == "chroma"
            and vector.get("inventory") == "partial_read_only"
            and type(vector.get("collections")) is int and vector["collections"] >= 0
            and type(vector.get("embeddings")) is int and vector["embeddings"] >= 0
            and type(vector.get("files")) is int and vector["files"] >= 0
            and vector.get("symlinks") == 0)
        result = {
            "status": "blocked_before_mutation", "sourceGeneration": source["generation"],
            "targetGeneration": target["generation"], "ownerCount": len(owner_ids),
            "modelServicesVerified": len(model_services) == 2,
            "tenantServicesVerified": len(tenant_services) == len(owner_ids),
            "openwebuiServiceVerified": bool(openwebui.get("ID") and openwebui_task.get("ID")),
            "ragInventory": rag.get("vectorStore", {}).get("inventory", "unavailable"),
            "ragEmbeddingSwitchAllowed": rag.get("embeddingSwitchAllowed") is True,
            "ragStructuralPreflightPassed": rag_structural_preflight,
            "unsupportedBoundaries": list(MISSING_PRODUCTION_BOUNDARIES),
        }
        self._last_preflight = result
        return result

    @staticmethod
    def _strict_env(container: dict, label: str) -> dict[str, str]:
        values = {}
        rows = container.get("Env") if isinstance(container, dict) else None
        if not isinstance(rows, list):
            raise ProductionPreflightError(f"{label} environment is unavailable")
        for row in rows:
            if not isinstance(row, str) or "=" not in row:
                raise ProductionPreflightError(f"{label} environment is malformed")
            key, value = row.split("=", 1)
            if not key or key in values:
                raise ProductionPreflightError(f"{label} environment has duplicate or empty keys")
            values[key] = value
        return values

    def _read_openwebui_model_token(self) -> str:
        path = self.paths.storage_root / "_secrets/agentgateway-openwebui-token"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                raw = stream.read(513)
        except OSError as error:
            raise ProductionPreflightError("protected Agentgateway model token is unavailable") from error
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or not raw or len(raw) > 512
                or raw.endswith(b"\n") or raw.endswith(b"\r")):
            raise ProductionPreflightError("protected Agentgateway model token metadata is unsafe")
        try:
            token = raw.decode("ascii")
        except UnicodeDecodeError as error:
            raise ProductionPreflightError("protected Agentgateway model token is invalid") from error
        if not token or any(character.isspace() for character in token):
            raise ProductionPreflightError("protected Agentgateway model token is invalid")
        return token

    def _verify_openwebui_embedding_binding(self, plan: coordinator.TransitionPlan, stack: str,
                                            agentgateway_name: str, source_model: str,
                                            openwebui: dict, openwebui_task: dict,
                                            openwebui_runtime: dict, agentgateway_service: dict) -> None:
        """Attest source model, engine, endpoint, and shared token before quiesce."""
        if source_model != plan.source_model:
            raise ProductionPreflightError("Open WebUI source model differs from the transition snapshot")
        try:
            token = self._read_openwebui_model_token()
            webui_service_spec = openwebui.get("Spec") or {}
            webui_task_spec = openwebui_task.get("Spec") or {}
            webui_service_env = self._strict_env(
                ((webui_service_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}),
                "Open WebUI service")
            webui_task_env = self._strict_env(
                webui_task_spec.get("ContainerSpec") or {}, "Open WebUI task")
            webui_container_env = self._strict_env(
                (openwebui_runtime.get("Config") or {}), "Open WebUI container")
            gateway_live, gateway_task = _running_service(
                self.docker, stack, agentgateway_name)
            if (gateway_live.get("ID") != agentgateway_service.get("ID")
                    or gateway_live.get("Spec") != agentgateway_service.get("Spec")):
                raise ProductionPreflightError("Agentgateway service changed during preflight")
            gateway_service_env = self._strict_env(
                ((agentgateway_service.get("Spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {},
                "Agentgateway service")
            gateway_task_env = self._strict_env(
                (gateway_task.get("Spec") or {}).get("ContainerSpec") or {}, "Agentgateway task")
            gateway_container_id = (((gateway_task.get("Status") or {}).get("ContainerStatus") or {})
                                    .get("ContainerID"))
            gateway_container = _single_inspect(self.docker, "container", str(gateway_container_id or ""))
            gateway_container_env = self._strict_env(
                gateway_container.get("Config") or {}, "Agentgateway container")
        except ProductionPreflightError:
            raise
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ProductionPreflightError("Open WebUI/Agentgateway source binding is incomplete") from error

        expected_webui = {
            "RAG_EMBEDDING_ENGINE": "openai", "RAG_EMBEDDING_MODEL": source_model,
            "RAG_EMBEDDING_MODEL_AUTO_UPDATE": "False",
            "RAG_OPENAI_API_BASE_URL": "http://agentgateway:4000/v1", "VECTOR_DB": "chroma",
        }
        for label, environment in (("service", webui_service_env), ("task", webui_task_env),
                                   ("container", webui_container_env)):
            if any(environment.get(key) != value for key, value in expected_webui.items()):
                raise ProductionPreflightError(f"Open WebUI {label} source model/API binding differs")
            if not hmac.compare_digest(environment.get("RAG_OPENAI_API_KEY", ""), token):
                raise ProductionPreflightError(f"Open WebUI {label} API credential differs from its protected pin")
        for label, environment in (("service", gateway_service_env), ("task", gateway_task_env),
                                   ("container", gateway_container_env)):
            if not hmac.compare_digest(environment.get("AGENTGATEWAY_OPENWEBUI_TOKEN", ""), token):
                raise ProductionPreflightError(f"Agentgateway {label} model credential differs from its protected pin")

    def _owner_requests(self, plan: coordinator.TransitionPlan) -> dict[str, dict]:
        state = self._load_protected()
        settings = state["settings"]
        manifest_path = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        manifest = tenant_reconcile.previous_manifest(manifest_path)
        auth = tenant_reconcile.Authentik(settings)
        group, users = auth.group_members(settings.get("group", "ai-users"))
        durable_source_paths = {}
        aggregate_path = (self.paths.storage_root / "ai-stand-data/openclaw-tenants/embedding-backups/openwebui"
                          / plan.transaction_id / "backup-receipt.json")
        try:
            aggregate, _aggregate_raw = tenant_quiesce.private_json(aggregate_path)
        except FileNotFoundError:
            aggregate = None
        if aggregate is not None:
            if (aggregate.get("version") != 1 or aggregate.get("transactionId") != plan.transaction_id
                    or not isinstance(aggregate.get("owners"), list)):
                raise ProductionPreflightError("durable owner source inventory is invalid")
            for item in aggregate["owners"]:
                if (not isinstance(item, dict) or not isinstance(item.get("tenantId"), str)
                        or not re.fullmatch(r"[0-9a-f]{24}", item["tenantId"])
                        or not isinstance(item.get("sourcePath"), str)
                        or not re.fullmatch(r"[a-zA-Z0-9_.-]+", item["sourcePath"])
                        or item["sourcePath"] in (".", "..")):
                    raise ProductionPreflightError("durable owner source binding is invalid")
                durable_source_paths[item["tenantId"]] = item["sourcePath"]
        requests = {}
        owner_nodes = {}
        data_root = tenant_reconcile.absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot")
        transaction_dir = (data_root.parent / "ai-stand-data/openclaw-tenants/embedding-backups/openwebui"
                           / plan.transaction_id)
        if transaction_dir.exists():
            transaction_info = transaction_dir.lstat()
            if (not stat.S_ISDIR(transaction_info.st_mode) or stat.S_ISLNK(transaction_info.st_mode)
                    or transaction_info.st_uid != 0 or transaction_info.st_mode & 0o077):
                raise ProductionPreflightError("owner storage-node journal directory is unsafe")
        else:
            tenant_reconcile.ensure_root_directory(transaction_dir, mode=0o700)
        node_path = transaction_dir / "owner-storage-nodes.json"
        saved_nodes = {}
        if node_path.exists() or node_path.is_symlink():
            saved, _node_raw = tenant_quiesce.private_json(node_path)
            if (set(saved) != {"version", "transactionId", "owners"} or saved.get("version") != 1
                    or saved.get("transactionId") != plan.transaction_id
                    or not isinstance(saved.get("owners"), dict)
                    or set(saved["owners"]) != set(plan.owner_ids)):
                raise ProductionPreflightError("durable owner storage-node journal is invalid")
            saved_nodes = saved["owners"]
        for owner in plan.owner_ids:
            record = manifest.get("tenants", {}).get(owner)
            if not isinstance(record, dict):
                raise ProductionPreflightError("transition owner is absent from the protected manifest")
            subject = str(record.get("subject", "")).lower()
            uid = str(record.get("authentikUid", "")).lower()
            user = users.get(subject)
            if (not isinstance(user, dict) or user.get("is_active") is not True
                    or str(user.get("uid", "")).lower() != uid):
                raise ProductionPreflightError("transition owner is not currently admitted")
            service_name = f"{settings['topology']['tenantStack']}_gateway-{owner}"
            service = _single_inspect(self.docker, "service", service_name)
            container = (service.get("Spec", {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}
            env = {}
            for value in container.get("Env") or []:
                if not isinstance(value, str) or "=" not in value:
                    raise ProductionPreflightError("tenant Gateway environment is invalid")
                key, item = value.split("=", 1)
                if key in env:
                    raise ProductionPreflightError("tenant Gateway environment has duplicate keys")
                env[key] = item
            db_path = env.get("OPENCLAW_LANCEDB_DB_PATH", "")
            phase_path = manifest_path.parent / "embedding-phases" / f"{owner}.json"
            try:
                owner_phase, _phase_sha = embedding_phase._read(phase_path)
            except (OSError, ValueError, TypeError):
                owner_phase = None
            owner_phase_plan = (owner_phase.get("plan") if isinstance(owner_phase, dict)
                                else None)
            target_model = env.get("OPENCLAW_LANCEDB_EMBEDDING_MODEL")
            target_dimensions = env.get("OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS")
            target_index_path = "/home/ai/.openclaw/memory/lancedb-" + plan.target_generation[:16]
            source_runtime = (env.get("OPENCLAW_LANCEDB_EMBEDDING_MODEL") == plan.source_model
                              and env.get("OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS") == str(plan.source_dimensions)
                              and db_path.startswith("/home/ai/.openclaw/memory/")
                              and Path(db_path).name not in ("", ".", ".."))
            target_phase_matches = (isinstance(owner_phase, dict)
                                    and owner_phase.get("tenantId") == owner
                                    and owner_phase.get("sourceGeneration") == plan.source_generation
                                    and owner_phase.get("targetGeneration") == plan.target_generation
                                    and isinstance(owner_phase_plan, dict)
                                    and owner_phase_plan.get("dbPath") == target_index_path
                                    and owner_phase_plan.get("dimensions") == plan.target_dimensions
                                    and owner_phase_plan.get("model") == target_model)
            target_model_matches = (target_model == plan.target_model
                                    or (target_model == "migration/embedding-" + plan.target_generation[:24]
                                        and isinstance(owner_phase, dict)
                                        and owner_phase.get("phase") == "verify-target"))
            target_runtime = (target_model_matches
                              and target_dimensions == str(plan.target_dimensions)
                              and db_path == target_index_path
                              and owner in durable_source_paths and target_phase_matches)
            if not (source_runtime or target_runtime):
                raise ProductionPreflightError("tenant Gateway is neither the planned source nor attested target")
            request = {"version": 1, "issuer": settings["issuer"], "subject": subject,
                       "authentikUid": uid, "tenantId": owner, "serviceName": service_name,
                       "serviceId": service.get("ID"), "sourceGeneration": plan.source_generation,
                       "targetGeneration": plan.target_generation}
            tenant_quiesce.validate_request(request, settings, manifest, group, users)
            task_rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--filter",
                                      "desired-state=running", "--format", "{{json .}}", service["ID"])
            service_replicas = (service.get("Spec", {}).get("Mode", {}).get("Replicated", {}).get("Replicas"))
            if len(task_rows) == 1 and re.fullmatch(r"[a-z0-9]{25}", str(task_rows[0].get("ID", ""))):
                gateway_task = _single_inspect(self.docker, "task", task_rows[0]["ID"])
                gateway_node = gateway_task.get("NodeID")
                task_identity_ok = (gateway_task.get("ServiceID") == service["ID"]
                                    and gateway_task.get("ID") == task_rows[0]["ID"]
                                    and re.fullmatch(r"[a-z0-9]{25}", str(gateway_node or "")))
                task_live = (task_identity_ok and gateway_task.get("DesiredState") == "running"
                             and (gateway_task.get("Status") or {}).get("State") == "running")
                if task_live:
                    saved = saved_nodes.get(owner)
                    if saved is not None and (saved.get("serviceId") != service.get("ID")
                                              or saved.get("nodeId") != gateway_node):
                        raise ProductionPreflightError("owner Gateway moved from its durable storage node")
                else:
                    # A stopped service may still list its previous terminal task
                    # in Docker's desired-state filtered output. Accept only a
                    # terminal task bound to the durable service/node receipt.
                    task_state = (gateway_task.get("Status") or {}).get("State")
                    saved = saved_nodes.get(owner)
                    if (service_replicas != 0 or not task_identity_ok
                            or gateway_task.get("DesiredState") == "running"
                            or task_state not in {"shutdown", "complete", "failed", "rejected", "remove"}
                            or not isinstance(saved, dict) or saved.get("serviceId") != service.get("ID")
                            or saved.get("nodeId") != gateway_node):
                        raise ProductionPreflightError("owner Gateway task is not live on a unique storage node")
            else:
                saved = saved_nodes.get(owner)
                gateway_node = saved.get("nodeId") if isinstance(saved, dict) else None
                if (service.get("Spec", {}).get("Mode", {}).get("Replicated", {}).get("Replicas") != 0
                        or not isinstance(saved, dict) or saved.get("serviceId") != service.get("ID")
                        or not re.fullmatch(r"[a-z0-9]{25}", str(gateway_node or ""))):
                    raise ProductionPreflightError("stopped owner Gateway has no exact durable storage-node binding")
            _require_local_consumer_node(self.docker, gateway_node)
            owner_nodes[owner] = gateway_node
            requests[owner] = request
            self._owner_source_path_by_owner = getattr(self, "_owner_source_path_by_owner", {})
            self._owner_source_path_by_owner[owner] = (
                durable_source_paths[owner] if target_runtime else Path(db_path).name)
        self._owner_gateway_nodes = owner_nodes
        node_receipt = {"version": 1, "transactionId": plan.transaction_id,
                        "owners": {owner: {"serviceId": requests[owner]["serviceId"],
                                           "nodeId": owner_nodes[owner]} for owner in plan.owner_ids}}
        tenant_reconcile.atomic_write(
            node_path, (json.dumps(node_receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(),
            mode=0o600, parent_mode=0o700)
        return requests

    def preflight(self, plan: coordinator.TransitionPlan) -> dict[str, Any]:
        """Return sanitized real-state evidence; never prints private input data."""
        return self._preflight(plan)

    def inspect_active(self, plan: coordinator.TransitionPlan) -> coordinator.ActiveSnapshot:
        state = self._load_protected()
        candidate = state["candidate"]
        active_generation = state["active"].get("ready", {}).get("generation")
        if active_generation == candidate.get("activeGeneration"):
            selected = candidate["source"]
            expected = (plan.source_generation, plan.source_model, plan.source_dimensions)
        elif active_generation == candidate.get("desiredGeneration"):
            selected = candidate["candidate"]
            expected = (plan.target_generation, plan.target_model, plan.target_dimensions)
        else:
            raise ProductionPreflightError("active bundle generation is not bound to the transition")
        if (selected.get("generation"), selected.get("modelId"), selected.get("dimensions")) != expected:
            raise ProductionPreflightError("active embedding identity differs from transition plan")
        route_path = tenant_reconcile.absolute_path(state["settings"]["storage"]["routeMap"], "storage.routeMap")
        _raw, gateways, ready = refresh_routes.read_route(
            route_path, state["settings"].get("routeLeaseSeconds", 120), int(time.time()))
        owner_ids = tuple(sorted({gateways[uid][1] for uid in ready if gateways[uid][1]}))
        snapshot = coordinator.ActiveSnapshot(*expected, owner_ids)
        if owner_ids != plan.owner_ids:
            raise ProductionPreflightError("live owner inventory differs from transition plan")
        return snapshot

    def revalidate(self, plan: coordinator.TransitionPlan, snapshot: coordinator.ActiveSnapshot,
                   boundary: str) -> None:
        if boundary in ("before_backup", "before_reindex", "before_switch", "before_commit"):
            if (getattr(self, "_transaction_candidate_snapshot", None) is not None
                    and getattr(self, "_recovery_plan", None) != plan):
                self._refresh_source_model_evidence(plan)
            self._refresh_candidate_lease(plan, boundary)
        if boundary == "before_quiesce":
            preflight = self._preflight(plan)
            if preflight.get("ragStructuralPreflightPassed") is not True:
                raise ProductionPreflightError(
                    "Open WebUI storage is not a supported, completely inspectable local Chroma backend")
        elif boundary in ("before_backup", "before_reindex"):
            self._verify_quiesced(plan)
            if boundary == "before_reindex":
                backup = getattr(self, "_last_backup_receipt", None)
                if not isinstance(backup, coordinator.BackupReceipt):
                    raise ProductionPreflightError("reindex has no durable verified source backup")
                coordinator._validate_backup(plan, backup)
                self._read_durable_backup(plan, backup)
        elif boundary == "before_switch":
            self._verify_quiesced(plan)
            backup = getattr(self, "_last_backup_receipt", None)
            candidate = getattr(self, "_last_candidate_receipt", None)
            if (not isinstance(backup, coordinator.BackupReceipt)
                    or not isinstance(candidate, coordinator.CandidateReceipt)):
                raise ProductionPreflightError("consumer switch lacks durable candidate receipts")
            self.verify_candidates(plan, backup, candidate)
        elif boundary == "before_commit":
            candidate = getattr(self, "_last_candidate_receipt", None)
            if not isinstance(candidate, coordinator.CandidateReceipt):
                raise ProductionPreflightError("active CAS has no candidate receipt")
            self._renew_runtime_phases(plan, getattr(self, "_candidate_context", {}).get("runtimePhases", {}))
            self.verify_consumers(plan, candidate)
        elif boundary == "before_open_target_routes":
            result = getattr(self, "_active_commit_result", None)
            if (not isinstance(result, dict) or result.get("sourceGeneration") != plan.source_generation
                    or result.get("targetGeneration") != plan.target_generation):
                raise ProductionPreflightError("target routes require the exact active-bundle CAS receipt")
            candidate = getattr(self, "_last_candidate_receipt", None)
            if not isinstance(candidate, coordinator.CandidateReceipt):
                raise ProductionPreflightError("target routes have no verified candidate receipt")
            self.verify_consumers(plan, candidate)
        elif boundary == "before_open_source_routes":
            restored = getattr(self, "_source_restore_context", None)
            source_proof = getattr(self, "_last_source_verification", None)
            if (not isinstance(restored, dict) or set(restored) != set(plan.owner_ids)
                    or not isinstance(source_proof, coordinator.ConsumerVerification)
                    or source_proof.generation != plan.source_generation):
                raise ProductionPreflightError("source route activation lacks a complete restored-source proof")
            self.verify_source(plan, snapshot)
        else:
            raise ProductionPreflightError("unknown embedding transition revalidation boundary")
        self._mutation_gate(plan, boundary)

    def _mutation_gate(self, plan: coordinator.TransitionPlan, boundary: str) -> None:
        """Permit only the versioned lifecycle after its boundary proofs passed."""
        proof = getattr(self, '_remote_preflight', None)
        if proof is not None:
            binding = getattr(self, '_openwebui_binding', None)
            if (not isinstance(proof, dict) or not isinstance(binding, dict)
                    or proof.get('bindingVerified') is not True
                    or proof.get('transactionId') != plan.transaction_id
                    or any(not re.fullmatch(r'[a-z0-9]{25}', str(binding.get(key) or ''))
                           for key in ('serviceId', 'taskId', 'nodeId'))
                    or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(binding.get('imageId') or ''))
                    or not re.fullmatch(r'[a-z0-9]{25}', str(proof.get('taskId') or ''))
                    or any(proof.get(key) != binding.get(key)
                           for key in ('serviceId', 'nodeId', 'imageId'))
                    or (boundary == 'before_quiesce' and proof.get('taskId') != binding.get('taskId'))):
                raise ProductionBoundaryUnavailable(
                    'cross-node embedding mutation lacks its exact node-local preflight')
        if self.stopped_before_cas_contract != "stopped-before-cas-v1":
            raise ProductionBoundaryUnavailable("production embedding mutation requires stopped-before-cas-v1")
        if boundary not in {
                "before_quiesce", "before_backup", "before_reindex", "before_switch", "before_commit",
                "before_open_target_routes", "before_open_source_routes"}:
            raise ProductionBoundaryUnavailable("unknown production embedding mutation boundary")
        # revalidate() performs boundary-specific live receipt, route-fence,
        # stopped-ServiceSpec, and candidate proofs before reaching this gate.
        coordinator.validate_plan(plan)

    def _read_rollback_terminal_source_proof(self, plan: coordinator.TransitionPlan, journal: dict) -> dict:
        """Bind protected source preimage to the immutable terminal Config and exact journal."""
        journal_path = self.journal_for(plan, create_directory=False).path
        path = journal_path.with_name(f'{plan.transaction_id}.terminal-source-proof.json')
        try:
            proof, _raw = tenant_quiesce.private_json(path)
        except (OSError, ValueError) as error:
            raise ProductionBoundaryUnavailable('rollback terminal source proof is unavailable; existing fence retained') from error
        fields = {'version', 'transactionId', 'sourceReceiptSha256', 'authoritativeStateHash',
                  'routeMapSha256', 'journalSha256', 'terminalConfigId', 'terminalReceiptSha256'}
        if (not isinstance(proof, dict) or set(proof) != fields or proof.get('version') != 2
                or proof.get('transactionId') != plan.transaction_id
                or any(not re.fullmatch(r'[a-f0-9]{64}', str(proof.get(k) or '')) for k in (
                    'sourceReceiptSha256', 'authoritativeStateHash', 'routeMapSha256',
                    'journalSha256', 'terminalReceiptSha256'))
                or not re.fullmatch(r'[a-z0-9]{25}', str(proof.get('terminalConfigId') or ''))):
            raise ProductionPreflightError('rollback terminal source proof schema differs')
        journal_raw = journal_path.read_bytes()
        if (journal.get('phase') != 'rolled_back' or json.loads(journal_raw) != journal
                or hashlib.sha256(journal_raw).hexdigest() != proof['journalSha256']):
            raise ProductionPreflightError('rollback terminal journal differs from its source proof')
        config = _single_inspect(self.docker, 'config', proof['terminalConfigId'])
        config_spec = config.get('Spec') or {}
        rows = _docker_lines(self.docker, 'config', 'ls', '--filter',
                             'label=ai-stand.embedding-terminal=true', '--format', '{{json .}}')
        matches = []
        for row in rows:
            config_id = row.get('ID') if isinstance(row, dict) else None
            if not re.fullmatch(r'[a-z0-9]{25}', str(config_id or '')):
                raise ProductionPreflightError('rollback terminal Config inventory is ambiguous')
            item = config if config_id == proof['terminalConfigId'] else _single_inspect(self.docker, 'config', config_id)
            if item.get('ID') != config_id:
                raise ProductionPreflightError('rollback terminal Config inventory identity differs')
            if ((item.get('Spec') or {}).get('Labels') or {}).get(
                    'ai-stand.embedding-terminal.transaction-id') == plan.transaction_id:
                matches.append(config_id)
        if matches != [proof['terminalConfigId']]:
            raise ProductionPreflightError('rollback terminal Config is missing or duplicated')
        try:
            terminal_raw = base64.b64decode(config_spec.get('Data', ''), validate=True)
            payload = json.loads(terminal_raw)
        except (ValueError, TypeError, UnicodeError) as error:
            raise ProductionPreflightError('rollback terminal Config is unreadable') from error
        lease = journal.get('candidateLease') or {}
        try:
            identity = {key: lease[key] for key in ('activeGeneration', 'desiredGeneration', 'source', 'candidate')}
        except (KeyError, TypeError) as error:
            raise ProductionPreflightError('rollback terminal candidate identity is unavailable') from error
        identity_sha = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
        labels = {'ai-stand.embedding-terminal': 'true',
                  'ai-stand.embedding-terminal.transaction-id': plan.transaction_id,
                  'ai-stand.embedding-terminal.source-generation': plan.source_generation,
                  'ai-stand.embedding-terminal.target-generation': plan.target_generation,
                  'ai-stand.embedding-terminal.candidate-identity-sha256': identity_sha}
        consumer_sha = hashlib.sha256(json.dumps({
            'sourceReceiptSha256': proof['sourceReceiptSha256'],
            'authoritativeStateHash': proof['authoritativeStateHash'],
            'routeMapSha256': proof['routeMapSha256'],
        }, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
        route_sha = hashlib.sha256(json.dumps({'routeMapSha256': proof['routeMapSha256'],
            'consumerProofSha256': consumer_sha}, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
        terminal_sha = hashlib.sha256(terminal_raw).hexdigest()
        payload_fields = {'version', 'phase', 'transactionId', 'sourceGeneration', 'targetGeneration',
                          'candidateIdentity', 'journalRevision', 'journalSha256', 'routeProofSha256', 'completedAt'}
        if (not isinstance(payload, dict) or set(payload) != payload_fields
                or config.get('ID') != proof['terminalConfigId']
                or terminal_sha != proof['terminalReceiptSha256']
                or config_spec.get('Name') != f'ai-stand-embedding-terminal-{plan.transaction_id}-{terminal_sha[:8]}'
                or config_spec.get('Labels') != labels or payload.get('version') != 1
                or payload.get('phase') != 'rolled_back' or payload.get('transactionId') != plan.transaction_id
                or payload.get('sourceGeneration') != plan.source_generation
                or payload.get('targetGeneration') != plan.target_generation
                or payload.get('candidateIdentity') != identity or payload.get('journalRevision') != journal.get('revision')
                or payload.get('journalSha256') != proof['journalSha256'] or payload.get('routeProofSha256') != route_sha
                or type(payload.get('completedAt')) is not int
                or terminal_raw != (json.dumps(payload, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')):
            raise ProductionPreflightError('rollback terminal Config differs from its source proof')
        return {**proof, 'terminalPayload': payload, 'terminalRaw': terminal_raw}

    def _restore_quiesce_preimage(self, plan: coordinator.TransitionPlan,
                                  manifest: Path, route: Path) -> dict:
        """Rebuild a quiesce receipt after a crash between scale and journal receipt.

        The preimage is accepted only when the durable source receipt is hashed
        by the owner fence and its route fence is still exact. It was written
        before any route closure or service scale operation.
        """
        journal = self.journal_for(plan, create_directory=False)
        source_path = journal.path.with_name(f"{plan.transaction_id}.source-receipt.json")
        source, source_raw = tenant_quiesce.private_json(source_path)
        source_sha = hashlib.sha256(source_raw).hexdigest()
        owner_fence = tenant_reconcile.read_owner_write_fence(manifest)
        route_fence = tenant_reconcile.read_embedding_transition_fence(route)
        route_fence_path = route.with_name(route.name + ".embedding-transition-fence.json")
        if owner_fence is None:
            terminal_journal = journal.read()
            terminal = self._read_rollback_terminal_source_proof(plan, terminal_journal)
            lease_raw = (json.dumps(terminal_journal.get('candidateLease'), sort_keys=True,
                                    separators=(',', ':')) + '\n').encode('ascii')
            fence_binding = (terminal['sourceReceiptSha256'] == source_sha
                             and source.get('candidateLeaseSha') == hashlib.sha256(lease_raw).hexdigest()
                             and (route_fence is None or route_fence.get('transactionId') == plan.transaction_id))
        else:
            try:
                route_fence_sha = hashlib.sha256(route_fence_path.read_bytes()).hexdigest()
            except OSError as error:
                raise ProductionPreflightError("quiesce preimage route fence is unavailable") from error
            fence_binding = (isinstance(owner_fence, dict)
                and owner_fence.get('purpose') == 'embedding-transition'
                and owner_fence.get('transactionId') == plan.transaction_id
                and owner_fence.get('sourceGeneration') == plan.source_generation
                and owner_fence.get('targetGeneration') == plan.target_generation
                and owner_fence.get('sourceReceiptSha') == source_sha
                and owner_fence.get('routeFenceSha') == route_fence_sha
                and owner_fence.get('candidateLeaseSha') == source.get('candidateLeaseSha')
                and isinstance(route_fence, dict) and route_fence.get('transactionId') == plan.transaction_id
                and source.get('routeFenceSha') == route_fence_sha)
        if (not isinstance(source, dict) or source.get("version") != 1
                or source.get("quiescePreimageVersion") != 1
                or source.get("transactionId") != plan.transaction_id
                or source.get("sourceGeneration") != plan.source_generation
                or source.get("targetGeneration") != plan.target_generation
                or not re.fullmatch(r"[a-f0-9]{64}", str(source.get("candidateLeaseSha", "")))
                or not isinstance(source.get("owners"), dict)
                or set(source["owners"]) != set(plan.owner_ids)
                or not fence_binding):
            raise ProductionPreflightError("quiesce preimage is not bound to the active owner and route fences")
        for owner, item in source["owners"].items():
            if (not isinstance(item, dict)
                    or not re.fullmatch(r"[a-z0-9]{25}", str(item.get("serviceId", "")))
                    or not re.fullmatch(r"[a-z0-9]{25}", str(item.get("taskId", "")))
                    or not re.fullmatch(r"[a-z0-9]{25}", str(item.get("nodeId", "")))
                    or not re.fullmatch(r"[a-f0-9]{64}", str(item.get("serviceSpecSha256", "")))
                    or not re.fullmatch(r"[a-f0-9]{64}", str(item.get("taskSpecSha256", "")))
                    or not re.fullmatch(r"[a-f0-9]{64}", str(item.get("containerConfigSha256", "")))):
                raise ProductionPreflightError("quiesce preimage owner identity is incomplete")
        webui = source.get("openwebui")
        if (not isinstance(webui, dict)
                or not re.fullmatch(r"[a-z0-9]{25}", str(webui.get("serviceId", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(webui.get("taskId", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(webui.get("nodeId", "")))
                or not chroma_node._pinned_image_reference(webui.get("image"))
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(webui.get("imageId", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(webui.get("serviceSpecSha256", "")))
                or not isinstance(webui.get("dataSource"), str)
                or not Path(webui["dataSource"]).is_absolute()
                or ".." in Path(webui["dataSource"]).parts
                or any(character in webui["dataSource"] for character in (",", "\n", "\r"))):
            raise ProductionPreflightError("quiesce preimage Open WebUI identity is incomplete")
        self._quiesce_source_identity = dict(webui)
        receipt = coordinator.QuiesceReceipt(
            source_generation=plan.source_generation, owner_ids=plan.owner_ids,
            closed_route_owner_ids=plan.owner_ids, stopped_gateway_owner_ids=plan.owner_ids,
            openwebui_stopped=True, writes_stopped=True,
            openwebui_service_id=webui["serviceId"], openwebui_task_id=webui["taskId"],
            openwebui_node_id=webui["nodeId"], openwebui_image=webui["image"],
            openwebui_service_spec_sha256=webui["serviceSpecSha256"])
        return json.loads(json.dumps(coordinator.asdict(receipt)))

    def _verify_quiesced(self, plan: coordinator.TransitionPlan) -> None:
        requests = getattr(self, "_owner_requests_cache", None)
        if not isinstance(requests, dict) or set(requests) != set(plan.owner_ids):
            raise ProductionPreflightError("quiesce receipt has no complete owner request inventory")
        owner_nodes = getattr(self, '_owner_gateway_nodes', None)
        if not isinstance(owner_nodes, dict) or set(owner_nodes) != set(plan.owner_ids):
            raise ProductionPreflightError('quiesce receipt has no complete owner node inventory')
        for owner in plan.owner_ids:
            _require_local_consumer_node(self.docker, owner_nodes[owner])
        state = self._load_protected()
        settings = state["settings"]
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        owner_fence = tenant_reconcile.read_owner_write_fence(manifest)
        if (not isinstance(owner_fence, dict) or owner_fence.get("purpose") != "embedding-transition"
                or owner_fence.get("transactionId") != plan.transaction_id
                or owner_fence.get("sourceGeneration") != plan.source_generation
                or owner_fence.get("targetGeneration") != plan.target_generation):
            raise ProductionPreflightError("owner-write fence is not bound to the source route transition")
        owner_permit_nonce = owner_fence["nonce"]
        _raw, gateway, ready = refresh_routes.read_route(
            route, settings.get("routeLeaseSeconds", 120), int(time.time()))
        for owner, request in requests.items():
            marker = manifest.parent / "embedding-transitions" / f"{owner}.json"
            marker_value, _marker_raw = tenant_quiesce.private_json(marker)
            if marker_value != request or gateway.get(request["authentikUid"]) != ("127.0.0.1:18083", None):
                raise ProductionPreflightError("owner marker or ingress fence is absent")
            if request["authentikUid"] in ready:
                raise ProductionPreflightError("owner ingress is still ready after quiescence")
            tenant_quiesce.inspect_service(self.docker, request, quiesced=True)
        service = _single_inspect(self.docker, "service", f"{settings['topology']['stack']}_openwebui")
        if (service.get("Spec", {}).get("Mode", {}).get("Replicated", {}).get("Replicas") != 0
                or service.get("ID") != getattr(self, "_openwebui_service_id", service.get("ID"))):
            raise ProductionPreflightError("Open WebUI writer is not stopped")
        tasks = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--format", "{{json .}}",
                              f"{settings['topology']['stack']}_openwebui")
        live = [item for item in tasks if not re.match(r"^(Shutdown|Complete|Failed|Rejected|Remove)\b",
                                                       str(item.get("CurrentState", "")))]
        if live:
            raise ProductionPreflightError("Open WebUI still has a non-terminal task")

    def replace_openwebui_embedding_model(self, plan: coordinator.TransitionPlan,
                                          expected_model: str, desired_model: str) -> dict[str, str]:
        """CAS Open WebUI's RAG model while every writer remains stopped.

        This adapter is reversible by calling it with the prior model as the
        destination. The coordinator must still journal the receipt and the
        owning model-profile reconcile must persist the committed setting.
        """
        if {(expected_model, desired_model), (desired_model, expected_model)} != {
                (plan.source_model, plan.target_model), (plan.target_model, plan.source_model)}:
            raise ProductionPreflightError("Open WebUI model change is outside the transition plan")
        self._verify_quiesced(plan)
        state = self._load_protected()
        service_name = f"{state['settings']['topology']['stack']}_openwebui"
        service_id = getattr(self, "_openwebui_service_id", None)
        if not isinstance(service_id, str) or not re.fullmatch(r"[a-z0-9]{25}", service_id):
            raise ProductionPreflightError("Open WebUI service binding is unavailable")
        expected_preimage = None
        expected_raw_preimage = None
        if expected_model == plan.source_model and desired_model == plan.target_model:
            context = getattr(self, '_candidate_context', None)
            if not isinstance(context, dict) or not isinstance(context.get('transactionDirectory'), (str, Path)):
                raise ProductionPreflightError('Open WebUI switch preimage directory is unavailable')
            receipt, raw = tenant_quiesce.private_json(
                Path(context['transactionDirectory']) / 'openwebui-vector-switch.json')
            if (len(raw) > 16384 or receipt != context.get('chromaSwitch')
                    or receipt.get('transactionId') != plan.transaction_id
                    or receipt.get('serviceId') != service_id or receipt.get('state') != 'candidate-live'
                    or not re.fullmatch(r'[a-f0-9]{64}', str(receipt.get('serviceSpecSha256') or ''))
                    or not re.fullmatch(r'[a-f0-9]{64}', str(receipt.get('nodeServiceSpecSha256') or ''))):
                raise ProductionPreflightError('protected Open WebUI switch preimage differs')
            expected_preimage = receipt['serviceSpecSha256']
            expected_raw_preimage = receipt['nodeServiceSpecSha256']
        return replace_service_environment_value(
            self.docker, service_id=service_id, service_name=service_name,
            stack=state["settings"]["topology"]["stack"], key="RAG_EMBEDDING_MODEL",
            expected_value=expected_model, desired_value=desired_model,
            expected_before_spec_sha256=expected_preimage,
            expected_raw_before_spec_sha256=expected_raw_preimage)

    def _read_durable_backup(self, plan: coordinator.TransitionPlan,
                             backup: coordinator.BackupReceipt) -> tuple[dict, Path]:
        backup_root = self.paths.storage_root / "ai-stand-data/openclaw-tenants/embedding-backups/openwebui"
        transaction_dir = backup_root / plan.transaction_id
        receipt_path = transaction_dir / "backup-receipt.json"
        record, _raw = tenant_quiesce.private_json(receipt_path)
        chroma_receipt = record.get("chroma") if isinstance(record, dict) else None
        fields = {"version", "transactionId", "openwebui", "owners", "archiveSha256",
                  "databaseSha256", "chroma"}
        webui_binding = record.get("openwebui") if isinstance(record, dict) else None
        if (getattr(self, "_source_terminal_attestation", False)
                and getattr(self, "_openwebui_service_id", None) is None
                and isinstance(webui_binding, dict)):
            self._openwebui_service_id = webui_binding.get("sourceServiceId")
        webui_fields = {"imageRef", "imageId", "backupJobTaskId", "backupJobServiceId", "scriptSha256",
                        "sourceServiceId", "sourceTaskId", "sourceNodeId", "archiveRelativePath",
                        "dataMountSource", "sourceServiceSpecSha256", "nodeReadbackSha256"}
        if (set(record) != fields or record.get("version") != 1
                or record.get("transactionId") != plan.transaction_id):
            raise ProductionPreflightError("durable embedding backup receipt schema or transaction differs")
        if (not isinstance(webui_binding, dict) or set(webui_binding) != webui_fields
                or webui_binding.get("sourceServiceId") != getattr(self, "_openwebui_service_id", None)
                or not all(re.fullmatch(r"[a-z0-9]{25}", str(webui_binding.get(key, "")))
                           for key in ("backupJobTaskId", "backupJobServiceId", "sourceServiceId",
                                       "sourceTaskId", "sourceNodeId"))
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(webui_binding.get("imageId", "")))
                or not chroma_node._pinned_image_reference(webui_binding.get("imageRef"))
                or not re.fullmatch(r"[a-f0-9]{64}", str(webui_binding.get("scriptSha256", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(webui_binding.get("nodeReadbackSha256", "")))
                or not isinstance(webui_binding.get("dataMountSource"), str)
                or not Path(webui_binding["dataMountSource"]).is_absolute()
                or webui_binding.get("archiveRelativePath")
                   != f".ai-stand-embedding/{plan.transaction_id}/backup/{plan.transaction_id}.tar"):
            raise ProductionPreflightError("durable Open WebUI backup identity differs")
        if (record.get("archiveSha256") != backup.openwebui_archive_sha256
                or record.get("databaseSha256") != backup.webui_database_sha256
                or not isinstance(chroma_receipt, dict)
                or chroma_receipt.get("inventorySha256") != backup.chroma_inventory_sha256
                or chroma_receipt.get("collections") != backup.chroma_collections
                or chroma_receipt.get("records") != backup.chroma_records
                or not re.fullmatch(r"[a-f0-9]{64}", str(record.get("archiveSha256", "")))):
            raise ProductionPreflightError("durable Open WebUI backup hashes or inventory differ")
        if (not isinstance(record.get("owners"), list)
                or {item.get("tenantId") for item in record["owners"] if isinstance(item, dict)}
                   != set(plan.owner_ids)):
            raise ProductionPreflightError("durable owner backup inventory differs")
        archive_path = (Path(webui_binding["dataMountSource"]) /
                        Path(*webui_binding["archiveRelativePath"].split("/")))
        if getattr(self, "_source_terminal_attestation", False):
            settings = self._load_protected()["settings"]
            self._openwebui_service_id = webui_binding["sourceServiceId"]
            self._openwebui_binding = {
                "serviceId": webui_binding["sourceServiceId"],
                "serviceName": f"{settings['topology']['stack']}_openwebui",
                "taskId": webui_binding["sourceTaskId"], "nodeId": webui_binding["sourceNodeId"],
                "image": webui_binding["imageRef"], "imageId": webui_binding["imageId"],
                "source": webui_binding["dataMountSource"],
                "serviceSpecSha256": webui_binding["sourceServiceSpecSha256"],
            }
            node_proof = self._run_openwebui_node_readback(plan, {
                "action": "source-terminal-readback",
                "archiveRelativePath": webui_binding["archiveRelativePath"],
                "scratchRelativePath": f".ai-stand-embedding/{plan.transaction_id}/readback-work",
                "archiveSha256": record["archiveSha256"],
                "sourceInventorySha256": chroma_receipt["inventorySha256"],
                "sourceCollections": chroma_receipt["collections"],
                "sourceRecords": chroma_receipt["records"],
                "sourceGeneration": plan.source_generation,
                "targetGeneration": plan.target_generation,
                "sourceModel": plan.source_model,
                "sourceDimensions": plan.source_dimensions,
            })
            self._terminal_source_webui_readback = node_proof
        elif getattr(self, "_terminal_attestation", False):
            candidate_path = transaction_dir / "chroma-candidate-receipt.json"
            candidate_receipt, candidate_raw = tenant_quiesce.private_json(candidate_path)
            if (candidate_receipt.get("transactionId") != plan.transaction_id
                    or candidate_receipt.get("sourceGeneration") != plan.source_generation
                    or candidate_receipt.get("targetGeneration") != plan.target_generation
                    or len(candidate_raw) > 1024 * 1024):
                raise ProductionPreflightError("terminal Chroma candidate receipt identity differs")
            node_proof = self._run_openwebui_node_readback(plan, {
                "action": "terminal-readback", "archiveRelativePath": webui_binding["archiveRelativePath"],
                "scratchRelativePath": f".ai-stand-embedding/{plan.transaction_id}/readback-work",
                "archiveSha256": record["archiveSha256"],
                "sourceInventorySha256": chroma_receipt["inventorySha256"],
                "sourceServiceId": webui_binding["sourceServiceId"],
                "sourceTaskId": webui_binding["sourceTaskId"],
                "sourceNodeId": webui_binding["sourceNodeId"],
                "sourceImageId": webui_binding["imageId"],
                "sourceServiceSpecSha256": webui_binding["sourceServiceSpecSha256"],
                "sourceCollections": chroma_receipt["collections"],
                "sourceRecords": chroma_receipt["records"],
                "targetDimensions": plan.target_dimensions, "targetModel": plan.target_model,
                "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                "candidateInventorySha256": candidate_receipt["candidateInventorySha256"],
                "candidateTreeSha256": candidate_receipt["candidateTreeSha256"],
                "candidateReceiptRelativePath": candidate_receipt["nodeReceiptRelativePath"],
                "candidateReceiptSha256": candidate_receipt["nodeReceiptSha256"],
                "collections": candidate_receipt["collections"], "records": candidate_receipt["records"],
            })
            self._terminal_webui_readback = node_proof
        else:
            node_proof = self._run_openwebui_node_readback(plan, {
                "action": "backup", "archiveRelativePath": webui_binding["archiveRelativePath"],
                "scratchRelativePath": f".ai-stand-embedding/{plan.transaction_id}/readback-work",
                "archiveSha256": record["archiveSha256"], "databaseSha256": record["databaseSha256"],
                "chromaInventorySha256": chroma_receipt["inventorySha256"],
                "collections": chroma_receipt["collections"], "records": chroma_receipt["records"],
            })
            node_proof_sha = hashlib.sha256(
                json.dumps(node_proof, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            if node_proof_sha != webui_binding["nodeReadbackSha256"]:
                raise ProductionPreflightError("node-local Open WebUI backup readback receipt changed")
        expected_owner_hashes = dict(backup.lancedb_inventory_sha256_by_owner)
        owner_backup_root = tenant_reconcile.absolute_path(
            tenant_reconcile.read_config(self.paths.settings)["storage"]["dataRoot"],
            "storage.dataRoot").parent / "_backups" / "openclaw-embedding"
        for item in record["owners"]:
            owner = item.get("tenantId")
            receipt_path = Path(item.get("receipt", ""))
            if (not isinstance(owner, str) or owner not in expected_owner_hashes
                    or receipt_path.parent != owner_backup_root
                    or item.get("sourceIndexTreeSha256") != expected_owner_hashes[owner]):
                raise ProductionPreflightError("durable owner backup binding differs from journal")
            owner_receipt, owner_raw = tenant_quiesce.private_json(receipt_path)
            if (hashlib.sha256(owner_raw).hexdigest() != item.get("receiptSha256")
                    or owner_receipt.get("tenantId") != owner
                    or owner_receipt.get("archive") != item.get("archive")
                    or owner_receipt.get("sha256") != item.get("archiveSha256")
                    or owner_receipt.get("sourcePath") != item.get("sourcePath")
                    or owner_receipt.get("sourceIndexTreeSha256") != item.get("sourceIndexTreeSha256")):
                raise ProductionPreflightError("durable owner backup receipt changed")
        return record, archive_path

    def _restore_openwebui_vector_db(self, plan: coordinator.TransitionPlan,
                                     aggregate: dict, archive_path: Path) -> dict:
        binding = getattr(self, "_openwebui_binding", None)
        if not isinstance(binding, dict):
            raise ProductionPreflightError("Open WebUI node-local restore identity is unavailable")
        # Recovery receipts may predate this process. The protected backup
        # already binds the immutable image to the source service and node.
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", str(binding.get("imageId", ""))):
            task = _single_inspect(self.docker, "task", binding.get("taskId", ""))
            status = task.get("Status") or {}
            container_id = (status.get("ContainerStatus") or {}).get("ContainerID", "")
            if (task.get("ID") != binding.get("taskId")
                    or task.get("ServiceID") != binding.get("serviceId")
                    or task.get("NodeID") != binding.get("nodeId")
                    or task.get("DesiredState") not in ("shutdown", "complete")
                    or status.get("State") not in ("shutdown", "complete", "failed", "rejected", "remove")
                    or not re.fullmatch(r"[a-f0-9]{64}", str(container_id or ""))):
                raise ProductionPreflightError("stopped Open WebUI image identity cannot be recovered")
            if _local_swarm_node(self.docker) != binding.get("nodeId"):
                backup_binding = aggregate.get("openwebui") if isinstance(aggregate, dict) else None
                pairs = (("sourceServiceId", "serviceId"), ("sourceTaskId", "taskId"),
                         ("sourceNodeId", "nodeId"), ("imageRef", "image"),
                         ("dataMountSource", "source"))
                if (not isinstance(backup_binding, dict)
                        or any(backup_binding.get(left) != binding.get(right) for left, right in pairs)
                        or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(backup_binding.get("imageId", "")))):
                    raise ProductionPreflightError("protected Open WebUI backup image binding differs")
                # The node-local backup and restore jobs attest this exact
                # stopped container and image again before touching its bind.
                binding["imageId"] = backup_binding["imageId"]
            else:
                container = _single_inspect(self.docker, "container", container_id)
                if (container.get("Id") != container_id
                        or container.get("State", {}).get("Running") is not False
                        or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(container.get("Image", "")))):
                    raise ProductionPreflightError("stopped Open WebUI image identity cannot be recovered")
                binding["imageId"] = container["Image"]
        chroma = aggregate.get("chroma") if isinstance(aggregate, dict) else None
        if not isinstance(chroma, dict):
            raise ProductionPreflightError("Open WebUI source backup inventory is unavailable")
        archive_relative = f".ai-stand-embedding/{plan.transaction_id}/backup/{plan.transaction_id}.tar"
        scratch_relative = f".ai-stand-embedding/{plan.transaction_id}/readback-work"
        readback = self._run_openwebui_node_readback(plan, {
            "action": "backup", "archiveRelativePath": archive_relative,
            "scratchRelativePath": scratch_relative,
            "archiveSha256": aggregate["archiveSha256"],
            "databaseSha256": aggregate["databaseSha256"],
            "chromaInventorySha256": chroma["inventorySha256"],
            "collections": chroma["collections"], "records": chroma["records"],
        })
        if not re.fullmatch(r"[a-f0-9]{64}", str(readback.get("sourceTreeSha256", ""))):
            raise ProductionPreflightError("node-local source Chroma tree digest is unavailable")
        restored = self._run_openwebui_node_readback(plan, {
            "action": "restore-from-backup", "archiveRelativePath": archive_relative,
            "scratchRelativePath": scratch_relative,
            "archiveSha256": aggregate["archiveSha256"],
            "databaseSha256": aggregate["databaseSha256"],
            "chromaInventorySha256": chroma["inventorySha256"],
            "sourceTreeSha256": readback["sourceTreeSha256"],
            "collections": chroma["collections"], "records": chroma["records"],
            "exposurePossible": False,
        })
        if (restored.get("sourceTreeSha256") != readback["sourceTreeSha256"]
                or restored.get("state") != "source-restored"
                or restored.get("verified") is not True):
            raise ProductionPreflightError("node-local Open WebUI source restore was not verified")
        return {"sourceTreeSha256": restored["sourceTreeSha256"],
                "receiptSha256": restored.get("receiptSha256"), "verified": True,
                "quarantinePath": restored.get("quarantinePath"),
                "archiveSha256": aggregate["archiveSha256"],
                "databaseSha256": aggregate["databaseSha256"],
                "chromaInventorySha256": chroma["inventorySha256"],
                "collections": chroma["collections"], "records": chroma["records"]}

    def _switch_openwebui_vector_db(self, plan: coordinator.TransitionPlan,
                                    candidate: coordinator.CandidateReceipt) -> dict:
        """Publish the verified Chroma candidate with crash-recoverable same-FS renames."""
        context = getattr(self, "_candidate_context", None)
        if not isinstance(context, dict) or context.get("transactionDirectory") is None:
            raise ProductionPreflightError("Open WebUI candidate context is unavailable")
        binding = getattr(self, "_openwebui_binding", None)
        if isinstance(binding, dict) and binding.get("serviceId") == getattr(self, "_openwebui_service_id", None):
            return self._switch_openwebui_vector_db_on_owner(plan, context)
        transaction_dir = Path(context["transactionDirectory"])
        candidate_path = Path(context.get("chroma", {}).get("candidatePath", ""))
        expected_candidate = transaction_dir / "chroma-candidate"
        server_data = self.paths.storage_root / "openwebui-data/server"
        live_path = server_data / "vector_db"
        stage_path = server_data / f".vector-db-candidate-{plan.transaction_id}"
        quarantine_path = server_data / f".vector-db-source-{plan.transaction_id}"
        receipt_path = transaction_dir / "openwebui-vector-switch.json"
        for path in (transaction_dir, server_data):
            if not path.is_absolute() or path.is_symlink() or not path.is_dir():
                raise ProductionPreflightError("Open WebUI candidate switch path is unsafe")
        if (candidate_path != expected_candidate or candidate_path.is_symlink() or live_path.is_symlink()):
            raise ProductionPreflightError("Open WebUI live or candidate Chroma path differs")
        expected_digest = context.get("chroma", {}).get("treeSha256")
        if not re.fullmatch(r"[a-f0-9]{64}", str(expected_digest)):
            raise ProductionPreflightError("Open WebUI candidate digest is absent from its protected receipt")
        if candidate_path.exists():
            if (not candidate_path.is_dir() or candidate_path.stat().st_uid != 0
                    or stat.S_IMODE(candidate_path.stat().st_mode) != 0o700):
                raise ProductionPreflightError("Open WebUI candidate directory ownership differs")
            candidate_digest = _filesystem_tree_digest(candidate_path)
        else:
            candidate_digest = expected_digest
        if candidate_digest != expected_digest:
            raise ProductionPreflightError("Open WebUI candidate tree differs from its protected build receipt")
        try:
            record, _raw = tenant_quiesce.private_json(receipt_path)
        except FileNotFoundError:
            record = None
        if record is None:
            if (not live_path.is_dir() or stage_path.exists() or stage_path.is_symlink()
                    or quarantine_path.exists() or quarantine_path.is_symlink()):
                raise ProductionPreflightError("Open WebUI switch has unjournaled staging or quarantine paths")
            source_info = live_path.lstat()
            if not stat.S_ISDIR(source_info.st_mode) or source_info.st_uid != 0:
                raise ProductionPreflightError("Open WebUI source Chroma directory ownership differs")
            source_digest = _filesystem_tree_digest(live_path)
            record = {"version": 1, "transactionId": plan.transaction_id,
                      "serviceId": getattr(self, "_openwebui_service_id", None),
                      "sourcePath": str(live_path), "candidatePath": str(candidate_path),
                      "stagePath": str(stage_path), "quarantinePath": str(quarantine_path),
                      "sourceTreeSha256": source_digest, "candidateTreeSha256": candidate_digest,
                      "state": "prepared"}
            tenant_reconcile.atomic_write(
                receipt_path, (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                mode=0o600, parent_mode=0o700)
        else:
            if (set(record) != {"version", "transactionId", "serviceId", "sourcePath", "candidatePath",
                                "stagePath", "quarantinePath", "sourceTreeSha256", "candidateTreeSha256", "state"}
                    or record.get("version") != 1 or record.get("transactionId") != plan.transaction_id
                    or record.get("serviceId") != getattr(self, "_openwebui_service_id", None)
                    or record.get("sourcePath") != str(live_path)
                    or record.get("candidatePath") != str(candidate_path)
                    or record.get("stagePath") != str(stage_path)
                    or record.get("quarantinePath") != str(quarantine_path)
                    or record.get("candidateTreeSha256") != candidate_digest
                    or not re.fullmatch(r"[0-9a-f]{64}", str(record.get("sourceTreeSha256", "")))
                    or record.get("state") not in ("prepared", "source-renamed", "candidate-live")):
                raise ProductionPreflightError("Open WebUI switch receipt schema is unsupported")
        source_digest = record["sourceTreeSha256"]
        source_reference = quarantine_path if quarantine_path.is_dir() else live_path
        source_info = source_reference.lstat() if source_reference.exists() else None
        if (source_info is None or not stat.S_ISDIR(source_info.st_mode) or source_info.st_uid != 0
                or _filesystem_tree_digest(source_reference) != source_digest):
            raise ProductionPreflightError("Open WebUI source tree cannot be reconciled with its switch receipt")

        def persist(state_name: str) -> None:
            updated = {**record, "state": state_name}
            tenant_reconcile.atomic_write(
                receipt_path, (json.dumps(updated, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                mode=0o600, parent_mode=0o700)
            record.update(updated)

        if record["state"] == "candidate-live":
            if (not live_path.is_dir() or _filesystem_tree_digest(live_path) != candidate_digest
                    or not quarantine_path.is_dir()
                    or _filesystem_tree_digest(quarantine_path) != source_digest):
                raise ProductionPreflightError("Open WebUI switched tree no longer matches its durable receipt")
            return {"receiptPath": str(receipt_path), "state": record["state"],
                    "sourceTreeSha256": source_digest, "candidateTreeSha256": candidate_digest}

        if (live_path.is_dir() and quarantine_path.is_dir()
                and _filesystem_tree_digest(live_path) == candidate_digest
                and _filesystem_tree_digest(quarantine_path) == source_digest):
            persist("candidate-live")
            return {"receiptPath": str(receipt_path), "state": "candidate-live",
                    "sourceTreeSha256": source_digest, "candidateTreeSha256": candidate_digest}

        if not stage_path.exists():
            if record["state"] == "prepared":
                if not live_path.is_dir() or quarantine_path.exists():
                    raise ProductionPreflightError("Open WebUI switch staging state is ambiguous")
            elif record["state"] == "source-renamed":
                if live_path.exists() or not quarantine_path.is_dir():
                    raise ProductionPreflightError("Open WebUI switch recovery state is ambiguous")
            else:
                raise ProductionPreflightError("Open WebUI switch staging state is ambiguous")
            stage_path.mkdir(mode=0o700)
            os.chown(stage_path, source_info.st_uid, source_info.st_gid)
            try:
                for current, directories, files in os.walk(candidate_path, followlinks=False):
                    relative = Path(current).relative_to(candidate_path)
                    stage_current = stage_path / relative
                    for name in directories:
                        source = Path(current) / name
                        if source.is_symlink():
                            raise ProductionPreflightError("Open WebUI candidate contains a symlink")
                        target = stage_current / name
                        target.mkdir(mode=stat.S_IMODE(source.stat().st_mode))
                        shutil.copystat(source, target, follow_symlinks=False)
                        os.chown(target, source_info.st_uid, source_info.st_gid)
                    for name in files:
                        source = Path(current) / name
                        info = source.lstat()
                        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_nlink != 1:
                            raise ProductionPreflightError("Open WebUI candidate file type is unsupported")
                        target = stage_current / name
                        shutil.copy2(source, target, follow_symlinks=False)
                        os.chown(target, source_info.st_uid, source_info.st_gid)
                if _filesystem_tree_digest(stage_path) != candidate_digest:
                    raise ProductionPreflightError("Open WebUI candidate copy differs from the verified tree")
            except BaseException:
                raise
            if os.stat(stage_path).st_dev != os.stat(server_data).st_dev:
                raise ProductionPreflightError("Open WebUI staging directory is not on the live filesystem")
        elif _filesystem_tree_digest(stage_path) != candidate_digest:
            raise ProductionPreflightError("Open WebUI staged candidate differs from its receipt")
        if os.stat(stage_path).st_dev != os.stat(server_data).st_dev:
            raise ProductionPreflightError("Open WebUI staging directory is not on the live filesystem")

        if live_path.exists():
            if quarantine_path.exists() or quarantine_path.is_symlink():
                if _filesystem_tree_digest(quarantine_path) != source_digest:
                    raise ProductionPreflightError("Open WebUI source quarantine differs from its receipt")
            else:
                if _filesystem_tree_digest(live_path) != source_digest:
                    raise ProductionPreflightError("Open WebUI source changed before candidate switch")
                os.rename(live_path, quarantine_path)
                for directory in (server_data, transaction_dir):
                    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                persist("source-renamed")
        elif not quarantine_path.is_dir() or _filesystem_tree_digest(quarantine_path) != source_digest:
            raise ProductionPreflightError("Open WebUI source and quarantine are both unavailable")

        if not live_path.exists():
            os.rename(stage_path, live_path)
            for directory in (server_data, transaction_dir):
                fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        if _filesystem_tree_digest(live_path) != candidate_digest:
            raise ProductionPreflightError("Open WebUI live Chroma does not match the verified candidate")
        persist("candidate-live")
        return {"receiptPath": str(receipt_path), "state": "candidate-live",
                "sourceTreeSha256": source_digest, "candidateTreeSha256": candidate_digest}

    def _switch_openwebui_vector_db_on_owner(self, plan: coordinator.TransitionPlan,
                                             context: dict, *,
                                             verify_switch_spec_sha256: str | None = None,
                                             verify_switch_node_spec_sha256: str | None = None) -> dict:
        """Run the atomic Chroma rename worker on the node that owns the bind."""
        binding = self._openwebui_binding
        candidate_path = Path(context.get("chroma", {}).get("candidatePath", ""))
        expected_candidate = (Path(binding["source"]) / ".ai-stand-embedding" /
                              plan.transaction_id / "chroma-candidate")
        candidate_digest = context.get("chroma", {}).get("treeSha256")
        if (candidate_path != expected_candidate or not re.fullmatch(r"[a-f0-9]{64}", str(candidate_digest))
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(binding.get("imageId", "")))):
            raise ProductionPreflightError("node-local Open WebUI candidate identity is unavailable")
        service = _single_inspect(self.docker, "service", binding["serviceId"])
        spec = service.get("Spec") or {}
        container = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
        if (service.get("ID") != binding["serviceId"] or spec.get("Name") != binding["serviceName"]
                or (spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != 0
                or container.get("Image") != binding["image"]):
            raise ProductionPreflightError("Open WebUI must remain stopped on its exact bound service")
        current_spec_sha = hashlib.sha256(json.dumps(spec, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        raw_service = self._raw_swarm_snapshot('service', service)
        node_spec_sha = hashlib.sha256(json.dumps(raw_service.get('Spec') or {}, sort_keys=True,
                                                   separators=(',', ':')).encode()).hexdigest()
        if verify_switch_spec_sha256 is not None and not re.fullmatch(
                r'[a-f0-9]{64}', str(verify_switch_node_spec_sha256 or '')):
            raise ProductionPreflightError('node-local original switch service hash is unavailable')
        request = {
            "action": "verify" if verify_switch_spec_sha256 is not None else "switch",
            "serviceId": binding["serviceId"], "serviceName": binding["serviceName"],
            "taskId": binding["taskId"], "nodeId": binding["nodeId"],
            "imageRef": binding["image"], "imageId": binding["imageId"],
            "serviceSpecSha256": node_spec_sha, "serverSource": binding["source"],
            "candidateRelativePath": f".ai-stand-embedding/{plan.transaction_id}/chroma-candidate",
            "candidateTreeSha256": candidate_digest,
        }
        request["transactionId"] = plan.transaction_id
        if verify_switch_spec_sha256 is not None:
            request["switchServiceSpecSha256"] = verify_switch_node_spec_sha256
        worker = "reconciles/llama-cpp/model-migration/chroma_vector_switch_job.py"
        from withdrawal_remote_job import run as run_node_job
        readback = "reconciles/llama-cpp/model-migration/chroma_node_readback_job.py"
        response = run_node_job(binding["nodeId"], binding["imageId"], worker, (readback,), request, [
            ("/var/run/docker.sock", "/var/run/docker.sock", False),
            (binding["source"], "/run/ai-stand/openwebui", False),
        ], timeout=300, python_executable='/usr/local/bin/python3',
            capabilities=('DAC_OVERRIDE', 'CHOWN'))
        after_service = _single_inspect(self.docker, 'service', binding['serviceId'])
        if (after_service.get('Spec') != spec
                or self._raw_swarm_snapshot('service', after_service) != raw_service):
            raise ProductionPreflightError('Open WebUI service changed during node-local switch')
        remote = response.get("remoteJob") if isinstance(response, dict) else None
        result = response.get("result") if isinstance(response, dict) else None
        receipt = result.get("receipt") if isinstance(result, dict) else None
        receipt_sha = result.get("receiptSha256") if isinstance(result, dict) else None
        if (not isinstance(remote, dict) or not isinstance(receipt, dict)
                or response.get("version") != 1 or remote.get("nodeId") != binding["nodeId"]
                or remote.get("imageId") != binding["imageId"]
                or not re.fullmatch(r"[a-z0-9]{25}", str(remote.get("serviceId", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(remote.get("taskId", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(remote.get("containerId", "")))
                or receipt.get("transactionId") != plan.transaction_id
                or receipt.get("serviceId") != binding["serviceId"]
                or receipt.get("serviceSpecSha256") != (verify_switch_node_spec_sha256 or node_spec_sha)
                or receipt.get("candidateTreeSha256") != candidate_digest
                or receipt.get("state") != "candidate-live"
                or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("sourceTreeSha256", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(receipt_sha or ""))):
            raise ProductionPreflightError("node-local Open WebUI Chroma switch receipt is invalid")
        transaction_dir = Path(context["transactionDirectory"])
        manager_receipt = {
            "version": 1, "transactionId": plan.transaction_id,
            "serviceId": binding["serviceId"], "nodeId": binding["nodeId"],
            "imageRef": binding["image"], "imageId": binding["imageId"],
            "serviceSpecSha256": verify_switch_spec_sha256 or current_spec_sha,
            "nodeServiceSpecSha256": verify_switch_node_spec_sha256 or node_spec_sha,
            "nodeReceiptSha256": receipt_sha,
            "sourceTreeSha256": receipt["sourceTreeSha256"],
            "candidateTreeSha256": candidate_digest, "state": "candidate-live",
        }
        receipt_path = transaction_dir / "openwebui-vector-switch.json"
        tenant_reconcile.atomic_write(
            receipt_path, (json.dumps(manager_receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(),
            mode=0o600, parent_mode=0o700)
        return {"receiptPath": str(receipt_path), "state": "candidate-live",
                "sourceTreeSha256": receipt["sourceTreeSha256"],
                "candidateTreeSha256": candidate_digest, "nodeReceiptSha256": receipt_sha}

    def _wait_job_task(self, service_id: str, node_id: str, *, timeout: int = 1800,
                       heartbeat=None) -> tuple[str, dict]:
        """Wait for exactly one pinned-node one-off task to reach a terminal state."""
        if (not re.fullmatch(r"[a-z0-9]{25}", service_id or "")
                or not re.fullmatch(r"[a-z0-9]{25}", node_id or "")
                or type(timeout) is not int or not 30 <= timeout <= 3600):
            raise ProductionPreflightError("candidate job identity or deadline is invalid")
        deadline = time.monotonic() + timeout
        observed_task_id = None
        next_heartbeat = time.monotonic() + 15
        transient = {"new", "pending", "assigned", "accepted", "preparing", "ready", "starting"}
        while time.monotonic() < deadline:
            rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--format", "{{json .}}", service_id)
            if len(rows) > 1:
                raise ProductionPreflightError("candidate job has multiple task attempts")
            if rows:
                task_id = rows[0].get("ID")
                if not isinstance(task_id, str) or not re.fullmatch(r"[a-z0-9]{25}", task_id):
                    raise ProductionPreflightError("candidate task identity is invalid")
                if observed_task_id is not None and observed_task_id != task_id:
                    raise ProductionPreflightError("candidate job task changed while waiting")
                observed_task_id = task_id
                task = _single_inspect(self.docker, "task", task_id)
                if task.get("ID") != task_id or task.get("ServiceID") != service_id:
                    raise ProductionPreflightError("candidate task no longer belongs to its service")
                state = (task.get("Status") or {}).get("State")
                task_node = task.get("NodeID")
                if task_node not in (None, "", node_id):
                    raise ProductionPreflightError("candidate task escaped its pinned owner node")
                if state in ("complete", "running") and task_node != node_id:
                    raise ProductionPreflightError("candidate task node was not confirmed")
                if state == "complete":
                    return task_id, task
                if state not in transient | {"running"}:
                    raise ProductionPreflightError("candidate one-off job did not complete")
            if heartbeat is not None and time.monotonic() >= next_heartbeat:
                heartbeat()
                next_heartbeat = time.monotonic() + 15
            time.sleep(2)
        raise ProductionPreflightError("candidate one-off job timed out")

    def _wait_running_job_task(self, service_id: str, node_id: str, *, timeout: int = 120) -> tuple[str, dict]:
        """Return the exact running task needed to publish a job-scoped RAG lease."""
        if (not re.fullmatch(r"[a-z0-9]{25}", service_id or "")
                or not re.fullmatch(r"[a-z0-9]{25}", node_id or "")
                or type(timeout) is not int or not 30 <= timeout <= 3600):
            raise ProductionPreflightError("RAG candidate job identity or deadline is invalid")
        deadline = time.monotonic() + timeout
        observed_task_id = None
        transient = {"new", "pending", "assigned", "accepted", "preparing", "ready", "starting"}
        while time.monotonic() < deadline:
            rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--filter", "desired-state=running",
                                 "--format", "{{json .}}", service_id)
            if len(rows) > 1:
                raise ProductionPreflightError("RAG candidate job has ambiguous running tasks")
            if rows:
                task_id = rows[0].get("ID")
                if not isinstance(task_id, str) or not re.fullmatch(r"[a-z0-9]{25}", task_id):
                    raise ProductionPreflightError("RAG candidate task identity is invalid")
                if observed_task_id is not None and observed_task_id != task_id:
                    raise ProductionPreflightError("RAG candidate task changed while waiting")
                observed_task_id = task_id
                task = _single_inspect(self.docker, "task", task_id)
                if (task.get("ID") != task_id or task.get("ServiceID") != service_id
                        or task.get("NodeID") not in (None, "", node_id)
                        or task.get("DesiredState") != "running"):
                    raise ProductionPreflightError("RAG candidate task identity or node changed")
                state = (task.get("Status") or {}).get("State")
                if state == "running":
                    if task.get("NodeID") != node_id:
                        raise ProductionPreflightError("RAG candidate running node was not confirmed")
                    return task_id, task
                if state not in transient:
                    raise ProductionPreflightError("RAG candidate job stopped before starting")
            time.sleep(1)
        raise ProductionPreflightError("RAG candidate job did not start before its lease deadline")

    def _wait_rag_candidate(self, plan: coordinator.TransitionPlan, service_id: str, task_id: str,
                            node_id: str, token: str, image_id: str) -> dict:
        """Renew only the exact running candidate lease until its task terminates."""
        deadline = time.monotonic() + 1800
        renew_at = 0.0
        evidence_renew_at = time.monotonic() + 15
        settings = tenant_reconcile.read_config(self.paths.settings)
        model = "migration/embedding-" + plan.target_generation[:24]
        while time.monotonic() < deadline:
            task = _single_inspect(self.docker, "task", task_id)
            if (task.get("ID") != task_id or task.get("ServiceID") != service_id
                    or task.get("NodeID") != node_id):
                raise ProductionPreflightError("RAG candidate task identity changed")
            if time.monotonic() >= renew_at:
                publish_rag_migration_lease(
                    settings, token, model=model, source_generation=plan.source_generation,
                    target_generation=plan.target_generation, service_id=service_id, task_id=task_id,
                    image_id=image_id, ttl_seconds=90)
                renew_at = time.monotonic() + 35
            state = (task.get("Status") or {}).get("State")
            if state in ("complete", "failed", "rejected", "orphaned", "remove"):
                if state != "complete":
                    raise ProductionPreflightError("RAG candidate worker did not complete")
                return task
            if time.monotonic() >= evidence_renew_at:
                self._source_lease_heartbeat(plan)
                evidence_renew_at = time.monotonic() + 15
            time.sleep(2)
        raise ProductionPreflightError("RAG candidate worker exceeded its bounded lease window")

    def _run_openwebui_candidate_job(self, plan: coordinator.TransitionPlan, backup: coordinator.BackupReceipt,
                                     aggregate: dict, archive_path: Path, transaction_dir: Path) -> dict:
        """Reindex the verified Chroma archive in its exact Open WebUI image."""
        binding = getattr(self, "_openwebui_binding", None)
        if (not isinstance(binding, dict) or binding.get("serviceId") != getattr(self, "_openwebui_service_id", None)
                or not re.fullmatch(r"[a-z0-9]{25}", str(binding.get("nodeId", "")))
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}",
                                    str(binding.get("image", "")))
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(binding.get("imageId", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(binding.get("ragNetworkId", "")))
                or not isinstance(binding.get("ragNetworkName"), str)):
            raise ProductionPreflightError("Open WebUI candidate source or model network binding is unavailable")
        if (backup.openwebui_archive_sha256 != aggregate.get("archiveSha256")
                or backup.chroma_inventory_sha256 != (aggregate.get("chroma") or {}).get("inventorySha256")):
            raise ProductionPreflightError("Chroma candidate source does not match the durable backup")
        data_root = Path(binding["source"])
        archive_relative = f".ai-stand-embedding/{plan.transaction_id}/backup/{plan.transaction_id}.tar"
        expected_archive_path = data_root / Path(*archive_relative.split("/"))
        candidate_relative = f".ai-stand-embedding/{plan.transaction_id}/chroma-candidate"
        candidate_path = data_root / Path(*candidate_relative.split("/"))
        work_path = data_root / ".ai-stand-embedding" / plan.transaction_id / "chroma-candidate-work"
        if (not archive_path.is_absolute() or archive_path != expected_archive_path
                or not candidate_path.is_absolute() or not work_path.is_absolute()):
            raise ProductionPreflightError("Chroma candidate inputs are not the exact node-local paths")
        script = Path(__file__).with_name("chroma_reindex.py")
        script_bytes = script.read_bytes()
        script_sha = hashlib.sha256(script_bytes).hexdigest()
        if len(script_bytes) > 512 * 1024 or script.is_symlink():
            raise ProductionPreflightError("Open WebUI candidate worker source is unsafe")
        service_name = f"ai-stand-embed-webui-candidate-{plan.transaction_id}"
        config_name = f"ai-stand-embed-webui-{plan.transaction_id}-script"
        labels = ["--label", f"ai-stand.embedding-transaction={plan.transaction_id}",
                  "--label", "ai-stand.embedding-purpose=chroma-candidate"]
        chroma_receipt_path = transaction_dir / "chroma-candidate-receipt.json"
        # The remote owner receipt is durable before the ai02 journal copy. On
        # restart, read it back first; only an empty candidate with no receipt
        # is eligible for a fresh job.
        recovered = self._run_openwebui_node_readback(plan, {
            "action": "verify-candidate-receipt", "candidateRelativePath": candidate_relative,
            "archiveRelativePath": archive_relative, "sourceGeneration": plan.source_generation,
            "targetGeneration": plan.target_generation, "targetModel": plan.target_model,
            "dimensions": plan.target_dimensions, "archiveSha256": backup.openwebui_archive_sha256,
            "sourceInventorySha256": backup.chroma_inventory_sha256,
            "candidateInventorySha256": None, "candidateTreeSha256": None,
            "collections": backup.chroma_collections, "records": backup.chroma_records,
            "receiptSha256": None,
        })
        if recovered.get("candidateReceiptFound") is True:
            chroma_receipt = {
                "version": 1, "transactionId": plan.transaction_id,
                "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                "archiveSha256": backup.openwebui_archive_sha256,
                "sourceInventorySha256": recovered["sourceInventorySha256"],
                "candidateInventorySha256": recovered["candidateInventorySha256"],
                "candidateTreeSha256": recovered["candidateTreeSha256"],
                "collections": recovered["collections"], "records": recovered["records"],
                "dimensions": recovered["dimensions"], "authenticatedInferenceProbe": True,
                "serviceId": recovered["candidateServiceId"], "taskId": recovered["candidateTaskId"],
                "nodeId": recovered["candidateNodeId"], "imageRef": recovered["candidateImageRef"],
                "imageId": recovered["candidateImageId"], "networkId": recovered["candidateNetworkId"],
                "scriptSha256": recovered["candidateScriptSha256"],
                "nodeReceiptRelativePath": f".ai-stand-embedding/{plan.transaction_id}/candidate-receipt/receipt.json",
                "nodeReceiptSha256": recovered["receiptSha256"],
            }
            tenant_reconcile.atomic_write(
                chroma_receipt_path,
                (json.dumps(chroma_receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                mode=0o600, parent_mode=0o700)
            # A process killed immediately after durable receipt publication
            # may leave the disposable Swarm job and its migration Secret.
            # Remove only resources whose exact receipt identity and labels match.
            job_id = recovered["candidateServiceId"]
            if self._docker_exists("service", job_id):
                self._remove_exact_job("service", f"ai-stand-embed-webui-candidate-{plan.transaction_id}", job_id,
                    ["--label", f"ai-stand.embedding-transaction={plan.transaction_id}",
                     "--label", "ai-stand.embedding-purpose=chroma-candidate"])
            secret_id, secret_name = recovered["candidateSecretId"], recovered["candidateSecretName"]
            if self._docker_exists("secret", secret_id):
                secret = _single_inspect(self.docker, "secret", secret_id)
                secret_spec = secret.get("Spec") or {}
                secret_labels = secret_spec.get("Labels") or {}
                if (secret.get("ID") != secret_id or secret_spec.get("Name") != secret_name
                        or secret_labels.get("ai-stand.embedding-transaction") != plan.transaction_id
                        or secret_labels.get("ai-stand.embedding-purpose") != "chroma-candidate"):
                    raise ProductionPreflightError("recovered RAG migration Secret identity differs")
                _docker_control(self.docker, "secret", "rm", secret_id)
            if self._docker_exists("config", recovered["candidateConfigId"]):
                self._remove_exact_config(f"ai-stand-embed-webui-{plan.transaction_id}-script",
                                          recovered["candidateConfigId"],
                                          recovered["candidateScriptSha256"])
            return {"sourceInventorySha256": recovered["sourceInventorySha256"],
                    "candidateInventorySha256": recovered["candidateInventorySha256"],
                    "collections": recovered["collections"], "records": recovered["records"],
                    "dimensions": recovered["dimensions"], "authenticatedInferenceProbe": True,
                    "treeSha256": recovered["candidateTreeSha256"], "candidatePath": str(candidate_path),
                    "taskId": recovered["candidateTaskId"], "serviceId": recovered["candidateServiceId"],
                    "receiptPath": str(chroma_receipt_path),
                    "receiptSha256": hashlib.sha256(
                        (json.dumps(chroma_receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
                    ).hexdigest(), "nodeReceiptSha256": recovered["receiptSha256"],
                    "nodeReceiptRelativePath": chroma_receipt["nodeReceiptRelativePath"]}
        if recovered.get("candidateReceiptFound") is not False:
            raise ProductionPreflightError("node-local candidate recovery status is ambiguous")
        if self._docker_exists("service", service_name) or self._docker_exists("config", config_name):
            raise ProductionPreflightError("Chroma candidate job inputs already exist; journal recovery is required")
        config_id = self._create_config(config_name, labels, script_bytes)
        rag_token = "ai-ui-rag-migrate-" + secrets.token_urlsafe(32)
        rag_digest = hashlib.sha256(rag_token.encode("ascii")).hexdigest()
        secret_name = f"ai-stand-rag-{plan.transaction_id}-{rag_digest[:12]}"
        try:
            secret_output = _docker_output(
                self.docker, "secret", "create", "--label", f"ai-stand.embedding-transaction={plan.transaction_id}",
                "--label", "ai-stand.embedding-purpose=chroma-candidate", secret_name, "-",
                input_bytes=(rag_token + "\n").encode("ascii"))
            secret_id = secret_output.decode("ascii", "strict").strip()
        except (UnicodeError, ProductionPreflightError) as error:
            raise ProductionPreflightError("RAG candidate Secret creation failed") from error
        if not re.fullmatch(r"[a-z0-9]{25}", secret_id):
            raise ProductionPreflightError("RAG candidate Secret identity is invalid")
        secret = _single_inspect(self.docker, "secret", secret_id)
        secret_spec = secret.get("Spec") or {}
        if (secret.get("ID") != secret_id or secret_spec.get("Name") != secret_name
                or (secret_spec.get("Labels") or {}).get("ai-stand.embedding-transaction") != plan.transaction_id
                or (secret_spec.get("Labels") or {}).get("ai-stand.embedding-purpose") != "chroma-candidate"):
            raise ProductionPreflightError("RAG candidate Secret identity or labels differ")
        service_id = ""
        job_attested = False
        command = ["service", "create", "--name", service_name, "--detach=true", "--mode", "replicated-job",
                   "--replicas", "1", "--restart-condition", "none", "--constraint",
                   f"node.id=={binding['nodeId']}", "--no-resolve-image", "--user", "0:0", "--read-only",
                   "--cap-drop", "ALL", "--no-healthcheck", "--network", binding["ragNetworkName"],
                   "--mount", f"type=bind,source={archive_path},target=/run/ai-stand/openwebui.tar,readonly",
                   "--mount", f"type=bind,source={work_path},target=/run/ai-stand/work",
                   "--mount", f"type=bind,source={candidate_path},target=/run/ai-stand/candidate",
                   "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=67108864,tmpfs-mode=1777",
                   "--config", f"source={config_name},target=/run/configs/chroma_reindex.py,mode=0444",
                   "--secret", f"source={secret_name},target=rag-migration-token,uid=0,gid=0,mode=0400",
                   *labels, "--entrypoint", "python3", binding["image"],
                   "/run/configs/chroma_reindex.py", "candidate", "--archive-path", "/run/ai-stand/openwebui.tar",
                   "--work-directory", "/run/ai-stand/work", "--archive-sha256", backup.openwebui_archive_sha256,
                   "--candidate-path", "/run/ai-stand/candidate", "--token-file", "/run/secrets/rag-migration-token",
                   "--model", "migration/embedding-" + plan.target_generation[:24],
                   "--dimensions", str(plan.target_dimensions),
                   "--source-inventory-sha256", str(backup.chroma_inventory_sha256)]
        try:
            service_id = _docker_output(self.docker, *command).decode("ascii", "strict").strip()
            if not re.fullmatch(r"[a-z0-9]{25}", service_id):
                raise ProductionPreflightError("Chroma candidate job service identity is invalid")
            task_id, _running_task = self._wait_running_job_task(service_id, binding["nodeId"])
            self._wait_rag_candidate(plan, service_id, task_id, binding["nodeId"], rag_token,
                                     binding["imageId"])
            task = _single_inspect(self.docker, "task", task_id)
            status = task.get("Status") or {}
            container_id = (status.get("ContainerStatus") or {}).get("ContainerID", "")
            service = _single_inspect(self.docker, "service", service_id)
            if _local_swarm_node(self.docker) == binding['nodeId']:
                container = _single_inspect(self.docker, "container", container_id)
                container_image, container_exit = container.get('Image'), (container.get('State') or {}).get('ExitCode')
                verified_container_id = container.get('Id')
            else:
                container_image = self._remote_openwebui_job_identity(plan, service, task, binding['image'])
                container_exit = 0
                verified_container_id = container_id
            spec = service.get("Spec") or {}
            container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
            network_targets = {item.get("Target") for item in (spec.get("TaskTemplate") or {}).get("Networks", [])
                               if isinstance(item, dict)}
            expected_args = command[command.index(binding["image"]) + 1:]
            env = container_spec.get("Env") or []
            mounts = container_spec.get("Mounts") or []
            secrets_in_spec = container_spec.get("Secrets") or []
            configs_in_spec = container_spec.get("Configs") or []
            service_labels = spec.get("Labels") or {}
            required_mounts = {
                ("bind", str(archive_path), "/run/ai-stand/openwebui.tar", True),
                ("bind", str(work_path), "/run/ai-stand/work", False),
                ("bind", str(candidate_path), "/run/ai-stand/candidate", False),
                ("tmpfs", "", "/tmp", False),
            }
            actual_mounts = {(item.get("Type"), item.get("Source", ""), item.get("Target"),
                              bool(item.get("ReadOnly", False))) for item in mounts}
            log = _docker_output(self.docker, "service", "logs", "--raw", "--no-trunc", service_id)
            proof_prefix = b"AI_STAND_CHROMA_CANDIDATE="
            proof_lines = [line for line in log.splitlines() if line.startswith(proof_prefix)]
            if len(proof_lines) != 1:
                raise ProductionPreflightError("Chroma candidate proof output is missing or ambiguous")
            try:
                proof = json.loads(proof_lines[0][len(proof_prefix):])
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                raise ProductionPreflightError("Chroma candidate proof output is invalid") from error
            proof_fields = {"version", "sourceInventorySha256", "candidateInventorySha256", "collections",
                            "records", "dimensions", "authenticatedInferenceProbe"}
            if (set(proof) != proof_fields or proof.get("version") != 1
                    or proof.get("sourceInventorySha256") != backup.chroma_inventory_sha256
                    or proof.get("dimensions") != plan.target_dimensions
                    or proof.get("authenticatedInferenceProbe") is not True
                    or type(proof.get("collections")) is not int or type(proof.get("records")) is not int
                    or proof["collections"] != backup.chroma_collections
                    or proof["records"] != backup.chroma_records
                    or not re.fullmatch(r"[a-f0-9]{64}", str(proof.get("candidateInventorySha256", "")))):
                raise ProductionPreflightError("Chroma candidate receipt differs from its verified source")
            if (task.get("ID") != task_id or task.get("ServiceID") != service_id
                    or task.get("NodeID") != binding["nodeId"] or task.get("DesiredState") != "complete"
                    or status.get("State") != "complete" or container_image != binding["imageId"]
                    or container_exit != 0
                    or container_spec.get("Image") != binding["image"]
                    or container_spec.get("User") != "0:0" or container_spec.get("ReadOnly") is not True
                    or container_spec.get("CapabilityAdd") or set(container_spec.get("CapabilityDrop") or [])
                       not in ({"ALL"}, {"CAP_ALL"}) or env or actual_mounts != required_mounts
                    or container_spec.get("Command") != ["python3"]
                    or container_spec.get("Args") != expected_args
                    or len(mounts) != len(required_mounts) or network_targets != {binding["ragNetworkId"]}
                    or len(secrets_in_spec) != 1 or secrets_in_spec[0].get("SecretID") != secret_id
                    or (secrets_in_spec[0].get("File") or {}).get("Name") != "rag-migration-token"
                    or (secrets_in_spec[0].get("File") or {}).get("UID") != "0"
                    or (secrets_in_spec[0].get("File") or {}).get("GID") != "0"
                    or (secrets_in_spec[0].get("File") or {}).get("Mode") != 0o400
                    or len(configs_in_spec) != 1 or configs_in_spec[0].get("ConfigID") != config_id
                    or (configs_in_spec[0].get("File") or {}).get("Name") != "/run/configs/chroma_reindex.py"
                    or verified_container_id != container_id
                    or (task.get('Spec') or {}).get('ContainerSpec', {}).get('Image') != binding['image']
                    or (service.get("Version") or {}).get("Index", 0) <= 0
                    or (spec.get("Mode") or {}).get("ReplicatedJob", {}).get("TotalCompletions") != 1
                    or (spec.get("Mode") or {}).get("ReplicatedJob", {}).get("MaxConcurrent") != 1
                    or (spec.get("TaskTemplate") or {}).get("Placement", {}).get("Constraints")
                       != [f"node.id=={binding['nodeId']}"]
                    or (spec.get("TaskTemplate") or {}).get("RestartPolicy", {}).get("Condition") != "none"
                    or any(service_labels.get(key) != value for key, value in (
                        ("ai-stand.embedding-transaction", plan.transaction_id),
                        ("ai-stand.embedding-purpose", "chroma-candidate")))
                    or (spec.get("EndpointSpec") or {}).get("Ports")):
                raise ProductionPreflightError("Chroma candidate job identity or sandbox specification differs")
            config = _single_inspect(self.docker, "config", config_id)
            config_spec = config.get("Spec") or {}
            try:
                config_digest = hashlib.sha256(base64.b64decode(config_spec.get("Data", ""), validate=True)).hexdigest()
            except (ValueError, TypeError) as error:
                raise ProductionPreflightError("Chroma candidate job script config is invalid") from error
            if (config.get("ID") != config_id or config_spec.get("Name") != config_name
                    or config_digest != script_sha
                    or (config_spec.get("Labels") or {}).get("ai-stand.embedding-transaction") != plan.transaction_id
                    or (config_spec.get("Labels") or {}).get("ai-stand.embedding-purpose") != "chroma-candidate"):
                raise ProductionPreflightError("Chroma candidate job script config differs")
            raw_job = self._raw_swarm_snapshot('service', service)
            service_spec_sha = hashlib.sha256(json.dumps(
                raw_job.get('Spec') or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            settings = tenant_reconcile.read_config(self.paths.settings)
            lease, _lease_raw = _read_rag_migration_lease(settings)
            token_record = (lease.get("tokens") or {}).get(rag_digest) if isinstance(lease, dict) else None
            if (not isinstance(token_record, dict)
                    or lease.get("generatedAt", 0) > int(time.time())
                    or token_record.get("expiresAt", 0) <= int(time.time())
                    or token_record.get("serviceId") != service_id or token_record.get("taskId") != task_id
                    or token_record.get("targetGeneration") != plan.target_generation
                    or token_record.get("sourceGeneration") != plan.source_generation
                    or token_record.get("imageId") != binding["imageId"]):
                raise ProductionPreflightError("candidate inference lease is missing or expired before receipt")
            node_receipt = self._run_openwebui_node_readback(plan, {
                "action": "candidate-receipt", "candidateRelativePath": candidate_relative,
                "archiveRelativePath": archive_relative,
                "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                "targetModel": plan.target_model, "dimensions": plan.target_dimensions,
                "archiveSha256": backup.openwebui_archive_sha256,
                "sourceInventorySha256": proof["sourceInventorySha256"],
                "candidateInventorySha256": proof["candidateInventorySha256"],
                "candidateTreeSha256": None,
                "collections": proof["collections"], "records": proof["records"],
                "jobServiceId": service_id, "jobServiceName": service_name,
                "jobTaskId": task_id, "jobContainerId": container_id, "jobNodeId": binding["nodeId"],
                "jobImageRef": binding["image"], "jobImageId": binding["imageId"],
                "jobNetworkId": binding["ragNetworkId"], "jobSecretId": secret_id,
                "jobSecretName": secret_name, "jobConfigId": config_id,
                "jobScriptSha256": script_sha, "jobServiceSpecSha256": service_spec_sha,
                "tokenSha256": rag_digest, "leaseGeneratedAt": lease["generatedAt"],
                "leaseExpiresAt": token_record["expiresAt"],
            })
            after_job = _single_inspect(self.docker, 'service', service_id)
            if (after_job.get('Spec') != spec or self._raw_swarm_snapshot('service', after_job) != raw_job):
                raise ProductionPreflightError('Chroma candidate job changed during node-local attestation')
            chroma_receipt = {
                "version": 1, "transactionId": plan.transaction_id,
                "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                "archiveSha256": backup.openwebui_archive_sha256,
                "sourceInventorySha256": proof["sourceInventorySha256"],
                "candidateInventorySha256": proof["candidateInventorySha256"],
                "candidateTreeSha256": node_receipt["candidateTreeSha256"],
                "collections": proof["collections"], "records": proof["records"],
                "dimensions": proof["dimensions"], "authenticatedInferenceProbe": True,
                "serviceId": service_id, "taskId": task_id,
                "nodeId": binding["nodeId"], "imageRef": binding["image"], "imageId": binding["imageId"],
                "networkId": binding["ragNetworkId"], "scriptSha256": script_sha,
                "nodeReceiptRelativePath": node_receipt["receiptRelativePath"],
                "nodeReceiptSha256": node_receipt["receiptSha256"],
            }
            tenant_reconcile.atomic_write(
                chroma_receipt_path,
                (json.dumps(chroma_receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                mode=0o600, parent_mode=0o700)
            job_attested = True
            return {"sourceInventorySha256": proof["sourceInventorySha256"],
                    "candidateInventorySha256": proof["candidateInventorySha256"],
                    "collections": proof["collections"], "records": proof["records"],
                    "dimensions": proof["dimensions"], "targetGeneration": plan.target_generation,
                    "authenticatedInferenceProbe": True,
                    "treeSha256": chroma_receipt["candidateTreeSha256"],
                    "candidatePath": str(candidate_path), "taskId": task_id, "serviceId": service_id,
                    "configId": config_id, "secretId": secret_id, "serviceName": service_name,
                    "secretName": secret_name, "receiptPath": str(chroma_receipt_path),
                    "receiptSha256": hashlib.sha256(
                        (json.dumps(chroma_receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
                    ).hexdigest(), "nodeReceiptSha256": node_receipt["receiptSha256"],
                    "nodeReceiptRelativePath": node_receipt["receiptRelativePath"]}
        finally:
            # Preserve failed jobs, their immutable script and Secret for
            # journaled recovery. Successful jobs withdraw authorization
            # before deleting only their exact disposable Swarm resources.
            if job_attested:
                withdraw_rag_migration_lease(tenant_reconcile.read_config(self.paths.settings), rag_token,
                                             service_id=service_id, task_id=task_id)
                _docker_control(self.docker, "service", "rm", service_id)
                _docker_control(self.docker, "secret", "rm", secret_id)
                self._remove_exact_config(config_name, config_id, script_sha)

    def _verify_openwebui_candidate(self, plan: coordinator.TransitionPlan,
                                    backup: coordinator.BackupReceipt, candidate: dict,
                                    archive_path: Path, transaction_dir: Path) -> dict:
        """Independently inventory the candidate in a network-isolated image job."""
        binding = getattr(self, "_openwebui_binding", None)
        candidate_path = Path(candidate.get("candidatePath", ""))
        expected_candidate = (Path(binding["source"]) / ".ai-stand-embedding" /
                              plan.transaction_id / "chroma-candidate") if isinstance(binding, dict) else None
        if not isinstance(binding, dict) or candidate_path != expected_candidate:
            raise ProductionPreflightError("Chroma verification candidate path is not the transaction candidate")
        work_path = Path(binding["source"]) / ".ai-stand-embedding" / plan.transaction_id / "chroma-verify-work"
        script = Path(__file__).with_name("chroma_reindex.py")
        script_bytes = script.read_bytes()
        script_sha = hashlib.sha256(script_bytes).hexdigest()
        service_name = f"ai-stand-embed-webui-verify-{plan.transaction_id}"
        config_name = f"ai-stand-embed-webui-verify-{plan.transaction_id}-script"
        labels = ["--label", f"ai-stand.embedding-transaction={plan.transaction_id}",
                  "--label", "ai-stand.embedding-purpose=chroma-verify"]
        if self._docker_exists("service", service_name) or self._docker_exists("config", config_name):
            raise ProductionPreflightError("Chroma verification job already exists; journal recovery is required")
        # Swarm cannot attach a service to Docker's local-scope `none`
        # network. Use a unique internal, non-attachable overlay for this one
        # verifier, and verify its identity before both use and deletion.
        network_name = f"ai-stand-chroma-verify-{plan.transaction_id}-{secrets.token_hex(4)}"
        network_id = _docker_output(
            self.docker, "network", "create", "--driver", "overlay", "--scope", "swarm", "--internal",
            *labels, network_name).decode("ascii", "strict").strip()
        if not re.fullmatch(r"[a-z0-9]{25}", network_id):
            raise ProductionPreflightError("Chroma verifier network identity is invalid")
        self._validate_chroma_verify_network(plan, network_name, network_id)
        try:
            config_id = self._create_config(config_name, labels, script_bytes)
        except BaseException:
            self._remove_chroma_verify_network(plan, network_name, network_id)
            raise
        command = ["service", "create", "--name", service_name, "--detach=true", "--mode", "replicated-job",
                   "--replicas", "1", "--restart-condition", "none", "--constraint",
                   f"node.id=={binding['nodeId']}", "--no-resolve-image", "--user", "0:0", "--read-only",
                   "--cap-drop", "ALL", "--no-healthcheck", "--network", network_id,
                   "--mount", f"type=bind,source={archive_path},target=/run/ai-stand/openwebui.tar,readonly",
                   "--mount", f"type=bind,source={work_path},target=/run/ai-stand/work",
                   "--mount", f"type=bind,source={candidate_path},target=/run/ai-stand/candidate,readonly",
                   "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=67108864,tmpfs-mode=1777",
                   "--config", f"source={config_name},target=/run/configs/chroma_reindex.py,mode=0444",
                   *labels, "--entrypoint", "python3", binding["image"],
                   "/run/configs/chroma_reindex.py", "verify", "--archive-path", "/run/ai-stand/openwebui.tar",
                   "--work-directory", "/run/ai-stand/work", "--archive-sha256", backup.openwebui_archive_sha256,
                   "--candidate-path", "/run/ai-stand/candidate",
                   "--source-inventory-sha256", candidate["sourceInventorySha256"],
                   "--candidate-inventory-sha256", candidate["candidateInventorySha256"],
                   "--dimensions", str(plan.target_dimensions)]
        service_id = ""
        try:
            service_id = _docker_output(self.docker, *command).decode("ascii", "strict").strip()
            if not re.fullmatch(r"[a-z0-9]{25}", service_id):
                raise ProductionPreflightError("Chroma verification job service identity is invalid")
            task_id, task = self._wait_job_task(service_id, binding["nodeId"],
                                                 heartbeat=lambda: self._source_lease_heartbeat(plan))
            status = task.get("Status") or {}
            container_id = (status.get("ContainerStatus") or {}).get("ContainerID", "")
            service = _single_inspect(self.docker, "service", service_id)
            if _local_swarm_node(self.docker) == binding['nodeId']:
                container = _single_inspect(self.docker, "container", container_id)
                container_image, container_exit = container.get('Image'), (container.get('State') or {}).get('ExitCode')
                verified_container_id = container.get('Id')
            else:
                container_image = self._remote_openwebui_job_identity(plan, service, task, binding['image'])
                container_exit = 0
                verified_container_id = container_id
            spec = service.get("Spec") or {}
            container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
            expected_args = command[command.index(binding["image"]) + 1:]
            mounts = container_spec.get("Mounts") or []
            expected_mounts = {
                ("bind", str(archive_path), "/run/ai-stand/openwebui.tar", True),
                ("bind", str(work_path), "/run/ai-stand/work", False),
                ("bind", str(candidate_path), "/run/ai-stand/candidate", True),
                ("tmpfs", "", "/tmp", False),
            }
            actual_mounts = {(item.get("Type"), item.get("Source", ""), item.get("Target"),
                              bool(item.get("ReadOnly", False))) for item in mounts}
            logs = _docker_output(self.docker, "service", "logs", "--raw", "--no-trunc", service_id)
            prefix = b"AI_STAND_CHROMA_VERIFIED="
            records = [line for line in logs.splitlines() if line.startswith(prefix)]
            if len(records) != 1:
                raise ProductionPreflightError("independent Chroma verification output is missing or ambiguous")
            try:
                proof = json.loads(records[0][len(prefix):])
            except (ValueError, UnicodeError) as error:
                raise ProductionPreflightError("independent Chroma verification output is invalid") from error
            if (proof != {"version": 1, "sourceInventorySha256": candidate["sourceInventorySha256"],
                          "candidateInventorySha256": candidate["candidateInventorySha256"],
                          "collections": backup.chroma_collections, "records": backup.chroma_records,
                          "dimensions": plan.target_dimensions}
                    or task.get("ID") != task_id or task.get("ServiceID") != service_id
                    or task.get("NodeID") != binding["nodeId"] or task.get("DesiredState") != "complete"
                    or (status.get("State") != "complete")
                    or verified_container_id != container_id or container_image != binding["imageId"]
                    or (task.get('Spec') or {}).get('ContainerSpec', {}).get('Image') != binding['image']
                    or container_exit != 0
                    or container_spec.get("Image") != binding["image"]
                    or container_spec.get("User") != "0:0" or container_spec.get("ReadOnly") is not True
                    or container_spec.get("Command") != ["python3"]
                    or container_spec.get("Args") != expected_args
                    or container_spec.get("CapabilityAdd") or set(container_spec.get("CapabilityDrop") or [])
                       not in ({"ALL"}, {"CAP_ALL"}) or container_spec.get("Env")
                    or actual_mounts != expected_mounts or len(mounts) != len(expected_mounts)
                    or [item.get("Target") for item in spec.get("TaskTemplate", {}).get("Networks", [])]
                       != [network_id]
                    or (spec.get("TaskTemplate") or {}).get("Placement", {}).get("Constraints")
                       != [f"node.id=={binding['nodeId']}"]
                    or (spec.get("TaskTemplate") or {}).get("RestartPolicy", {}).get("Condition") != "none"
                    or any((spec.get("Labels") or {}).get(key) != value for key, value in (
                        ("ai-stand.embedding-transaction", plan.transaction_id),
                        ("ai-stand.embedding-purpose", "chroma-verify")))
                    or (spec.get("EndpointSpec") or {}).get("Ports")):
                raise ProductionPreflightError("independent Chroma verification differs from candidate receipt")
            config = _single_inspect(self.docker, "config", config_id)
            config_spec = config.get("Spec") or {}
            try:
                config_digest = hashlib.sha256(base64.b64decode(config_spec.get("Data", ""), validate=True)).hexdigest()
            except (ValueError, TypeError) as error:
                raise ProductionPreflightError("Chroma verifier script config is invalid") from error
            if (config.get("ID") != config_id or config_spec.get("Name") != config_name
                    or config_digest != script_sha
                    or (config_spec.get("Labels") or {}).get("ai-stand.embedding-transaction") != plan.transaction_id
                    or (config_spec.get("Labels") or {}).get("ai-stand.embedding-purpose") != "chroma-verify"):
                raise ProductionPreflightError("Chroma verifier script config differs")
            self._validate_chroma_verify_network(plan, network_name, network_id)
            return proof
        finally:
            try:
                if service_id:
                    self._remove_exact_job("service", service_name, service_id, labels)
            finally:
                try:
                    self._remove_exact_config(config_name, config_id, script_sha)
                finally:
                    self._remove_chroma_verify_network(plan, network_name, network_id)

    def _validate_chroma_verify_network(self, plan: coordinator.TransitionPlan,
                                       name: str, network_id: str) -> None:
        network = _single_inspect(self.docker, "network", network_id)
        labels = network.get("Labels") or {}
        if (network.get("Id") != network_id or network.get("Name") != name
                or network.get("Driver") != "overlay" or network.get("Scope") != "swarm"
                or network.get("Internal") is not True or network.get("Attachable") is not False
                or labels.get("ai-stand.embedding-transaction") != plan.transaction_id
                or labels.get("ai-stand.embedding-purpose") != "chroma-verify"):
            raise ProductionPreflightError("Chroma verifier network identity or isolation differs")

    def _remove_chroma_verify_network(self, plan: coordinator.TransitionPlan,
                                     name: str, network_id: str) -> None:
        # Swarm service removal is asynchronous; endpoints may take time to
        # detach. Revalidate on every retry so no foreign network is removed.
        deadline = time.monotonic() + 30
        while True:
            self._validate_chroma_verify_network(plan, name, network_id)
            try:
                _docker_control(self.docker, "network", "rm", network_id)
                return
            except ProductionPreflightError:
                if self._confirmed_resource_absent('network', name, network_id):
                    return
                if time.monotonic() >= deadline:
                    raise ProductionPreflightError("Chroma verifier network cleanup did not complete") from None
                time.sleep(2)

    def build_candidates(self, plan: coordinator.TransitionPlan,
                         backup: coordinator.BackupReceipt) -> coordinator.CandidateReceipt:
        """Build source-bound LanceDB and Chroma candidates from verified backups."""
        coordinator._validate_backup(plan, backup)
        self._verify_quiesced(plan)
        state = self._load_protected()
        aggregate, archive_path = self._read_durable_backup(plan, backup)
        if set(getattr(self, "_owner_requests_cache", {})) != set(plan.owner_ids):
            self._owner_requests_cache = self._owner_requests(plan)
        transaction_dir = (self.paths.storage_root / "ai-stand-data" / "openclaw-tenants" /
                           "embedding-backups" / "openwebui" / plan.transaction_id)
        # Owner LanceDB job receipts and aggregate metadata are stored on the
        # manager node; publish that binding before starting the first job.
        # OpenWebUI archive/candidate paths remain on its owner node and are
        # carried separately in the node-local receipt.
        self._candidate_context = {"aggregate": aggregate, "archivePath": archive_path,
                                  "transactionDirectory": transaction_dir,
                                  "backupReceipt": backup, "ownerRecords": {}}
        owner_records = {owner: self._create_owner_candidate(plan, owner, aggregate, transaction_dir, state)
                         for owner in plan.owner_ids}
        if (not isinstance(getattr(self, "_owner_gateway_nodes", None), dict)
                or set(self._owner_gateway_nodes) != set(plan.owner_ids)):
            raise ProductionPreflightError("candidate jobs lack the exact owner storage-node inventory")
        for owner in plan.owner_ids:
            owner_records[owner]["ownerNodeId"] = self._owner_gateway_nodes[owner]
        chroma = self._run_openwebui_candidate_job(plan, backup, aggregate, archive_path, transaction_dir)
        self._candidate_context = {"aggregate": aggregate, "archivePath": archive_path,
                                  "transactionDirectory": transaction_dir, "ownerRecords": owner_records,
                                  "chroma": chroma, "backupReceipt": backup}
        receipt = coordinator.CandidateReceipt(
            source_generation=plan.source_generation, target_generation=plan.target_generation,
            target_model=plan.target_model, target_dimensions=plan.target_dimensions, owner_ids=plan.owner_ids,
            lancedb_source_inventory_sha256_by_owner=tuple(sorted(
                (owner, record["receipt"]["sourceIndexTreeSha256"]) for owner, record in owner_records.items())),
            lancedb_source_metadata_sha256_by_owner=tuple(sorted(
                (owner, record["receipt"]["metadataSha256"]) for owner, record in owner_records.items())),
            lancedb_candidate_metadata_sha256_by_owner=tuple(sorted(
                (owner, record["receipt"]["metadataSha256"]) for owner, record in owner_records.items())),
            lancedb_records_by_owner=tuple(sorted(
                (owner, record["receipt"]["rows"]) for owner, record in owner_records.items())),
            chroma_source_inventory_sha256=chroma["sourceInventorySha256"],
            chroma_candidate_inventory_sha256=chroma["candidateInventorySha256"],
            chroma_collections=chroma["collections"], chroma_records=chroma["records"],
            chroma_dimensions=chroma["dimensions"],
            chroma_backup_archive_sha256=backup.openwebui_archive_sha256)
        self._last_candidate_receipt = receipt
        return receipt

    def verify_candidates(self, plan: coordinator.TransitionPlan, backup: coordinator.BackupReceipt,
                          candidate: coordinator.CandidateReceipt, *,
                          require_quiesced: bool = True) -> coordinator.CandidateVerification:
        coordinator._validate_backup(plan, backup)
        coordinator._validate_candidate(plan, backup, candidate)
        if require_quiesced:
            self._verify_quiesced(plan)
        else:
            state = self._load_protected()
            route_path = tenant_reconcile.absolute_path(
                state["settings"]["storage"]["routeMap"], "storage.routeMap")
            fence = tenant_reconcile.read_embedding_transition_fence(route_path)
            if (fence is not None and (not isinstance(fence, dict)
                    or fence.get("transactionId") != plan.transaction_id
                    or fence.get("ownerIds") != list(plan.owner_ids))):
                raise ProductionPreflightError(
                    "terminal candidate proof requires its durable global route fence")
        state = self._load_protected()
        data_root = tenant_reconcile.absolute_path(state["settings"]["storage"]["dataRoot"], "storage.dataRoot")
        aggregate, archive_path = self._read_durable_backup(plan, backup)
        # Candidate receipts are manager-local metadata; only the archive and
        # Chroma data stay on the OpenWebUI owner node. Do not derive ai02
        # receipt paths from the ai01 data bind string.
        transaction_dir = (self.paths.storage_root / "ai-stand-data" / "openclaw-tenants"
                           / "embedding-backups" / "openwebui" / plan.transaction_id)
        expected_source_metadata = dict(candidate.lancedb_source_metadata_sha256_by_owner)
        expected_candidate_metadata = dict(candidate.lancedb_candidate_metadata_sha256_by_owner)
        expected_rows = dict(candidate.lancedb_records_by_owner)
        owner_fields = {"version", "tenantId", "issuer", "subject", "gatewayServiceId",
                        "sourceGeneration", "targetGeneration", "sourcePath", "targetPath",
                        "backupSha256", "sourceIndexTreeSha256", "ownerBindingSha256",
                        "metadataSha256", "rows", "dimensions", "jobServiceId", "jobTaskId",
                        "jobImageId", "verifierServiceId", "verifierTaskId", "verifierImageId",
                        "nonce", "candidateServiceId", "candidateTaskId", "completedAt"}
        context = getattr(self, "_candidate_context", None)
        if (not isinstance(context, dict) or set(context.get("ownerRecords", {})) != set(plan.owner_ids)
                or context.get("aggregate", {}).get("transactionId") != plan.transaction_id):
            # Recover the candidate attestation after a coordinator restart.
            # Owner receipts are written by tenant_quiesce and the Chroma job
            # receipt is persisted before its disposable Swarm resources are
            # removed. No token or credential is reconstructed.
            requests = self._owner_requests(plan)
            self._owner_requests_cache = requests
            owner_records = {}
            owner_root = data_root.parent / "ai-stand-data" / "openclaw-tenants" / "embedding-receipts"
            for owner in plan.owner_ids:
                receipt_path = owner_root / f"{owner}-{plan.target_generation}.json"
                receipt, raw = tenant_quiesce.private_json(receipt_path)
                if (set(receipt) != owner_fields or receipt.get("version") != 1
                        or receipt.get("tenantId") != owner
                        or receipt.get("sourceGeneration") != plan.source_generation
                        or receipt.get("targetGeneration") != plan.target_generation
                        or len(raw) > 1024 * 1024):
                    raise ProductionPreflightError("durable owner candidate receipt schema differs")
                owner_job_dir = transaction_dir / "lancedb-jobs" / owner
                request_path = owner_job_dir / "owner-request.json"
                copy_path = owner_job_dir / "backup-copy.json"
                job_metadata_path = owner_job_dir / "job-credential.json"
                request = desired.read_protected_json(request_path)
                copy = desired.read_protected_json(copy_path)
                credential = desired.read_protected_json(job_metadata_path)
                if (request.get("tenantId") != owner or request.get("sourceGeneration") != plan.source_generation
                        or request.get("targetGeneration") != plan.target_generation
                        or copy.get("tenantId") != owner or copy.get("sourceIndexTreeSha256")
                           != receipt.get("sourceIndexTreeSha256")
                        or credential.get("tenantId") != owner
                        or credential.get("targetGeneration") != plan.target_generation):
                    raise ProductionPreflightError("durable owner candidate job inputs differ")
                candidate_task = _single_inspect(self.docker, "task", receipt.get("candidateTaskId", ""))
                node_id = candidate_task.get("NodeID")
                if (candidate_task.get("ID") != receipt.get("candidateTaskId")
                        or candidate_task.get("ServiceID") != receipt.get("candidateServiceId")
                        or not isinstance(node_id, str) or not re.fullmatch(r"[a-z0-9]{25}", node_id)):
                    raise ProductionPreflightError("durable owner candidate model task identity changed")
                owner_records[owner] = {"receipt": receipt, "receiptPath": str(receipt_path),
                                        "receiptSha256": hashlib.sha256(raw).hexdigest(),
                                        "requestPath": str(request_path), "copyPath": str(copy_path),
                                        "jobCredential": credential,
                                        "jobCredentialPath": str(job_metadata_path), "copy": copy,
                                        "nodeId": node_id,
                                        "ownerNodeId": self._owner_gateway_nodes[owner]}
            chroma_path = transaction_dir / "chroma-candidate-receipt.json"
            chroma_receipt, chroma_raw = tenant_quiesce.private_json(chroma_path)
            chroma_fields = {"version", "transactionId", "sourceGeneration", "targetGeneration",
                             "archiveSha256", "sourceInventorySha256", "candidateInventorySha256",
                             "candidateTreeSha256", "collections", "records", "dimensions", "authenticatedInferenceProbe",
                             "serviceId", "taskId", "nodeId", "imageRef", "imageId", "networkId", "scriptSha256",
                             "nodeReceiptRelativePath", "nodeReceiptSha256"}
            expected_chroma = {
                "version": 1, "transactionId": plan.transaction_id,
                "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                "archiveSha256": backup.openwebui_archive_sha256,
                "sourceInventorySha256": candidate.chroma_source_inventory_sha256,
                "candidateInventorySha256": candidate.chroma_candidate_inventory_sha256,
                "collections": candidate.chroma_collections, "records": candidate.chroma_records,
                "dimensions": candidate.chroma_dimensions, "authenticatedInferenceProbe": True,
            }
            if (set(chroma_receipt) != chroma_fields or len(chroma_raw) > 1024 * 1024
                    or any(chroma_receipt.get(key) != value for key, value in expected_chroma.items())
                    or any(not re.fullmatch(r"[a-z0-9]{25}", str(chroma_receipt.get(key, "")))
                           for key in ("serviceId", "taskId", "nodeId"))
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}",
                                        str(chroma_receipt.get("imageRef", "")))
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(chroma_receipt.get("imageId", "")))
                    or not re.fullmatch(r"[a-z0-9]{25}", str(chroma_receipt.get("networkId", "")))
                    or not re.fullmatch(r"[a-f0-9]{64}", str(chroma_receipt.get("scriptSha256", "")))
                    or chroma_receipt.get("nodeReceiptRelativePath") !=
                       f".ai-stand-embedding/{plan.transaction_id}/candidate-receipt/receipt.json"
                    or not re.fullmatch(r"[a-f0-9]{64}", str(chroma_receipt.get("nodeReceiptSha256", "")))):
                raise ProductionPreflightError("durable Chroma candidate receipt differs from the journal")
            candidate_relative = f".ai-stand-embedding/{plan.transaction_id}/chroma-candidate"
            if getattr(self, "_terminal_attestation", False):
                node_candidate = getattr(self, "_terminal_webui_readback", None)
                if (not isinstance(node_candidate, dict)
                        or node_candidate.get("sourceInventorySha256") != candidate.chroma_source_inventory_sha256
                        or node_candidate.get("archiveSha256") != backup.openwebui_archive_sha256
                        or node_candidate.get("checkedSourceRecords") != candidate.chroma_records
                        or node_candidate.get("candidateInventorySha256")
                           != candidate.chroma_candidate_inventory_sha256
                        or node_candidate.get("candidateReceiptSha256") != chroma_receipt["nodeReceiptSha256"]
                        or node_candidate.get("targetAuthorizationAllowed") is not False
                        or node_candidate.get("authenticatedInferenceProbe") is not True
                        or node_candidate.get("dimensions") not in (None, plan.target_dimensions)
                        or not re.fullmatch(r"[a-f0-9]{64}", str(node_candidate.get("liveInventorySha256", "")))):
                    raise ProductionPreflightError("running Chroma terminal readback differs from its immutable receipts")
            else:
                node_candidate = self._run_openwebui_node_readback(plan, {
                    "action": "verify-candidate-receipt", "candidateRelativePath": candidate_relative,
                    "archiveRelativePath": f".ai-stand-embedding/{plan.transaction_id}/backup/{plan.transaction_id}.tar",
                    "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                    "targetModel": plan.target_model, "dimensions": plan.target_dimensions,
                    "archiveSha256": backup.openwebui_archive_sha256,
                    "sourceInventorySha256": candidate.chroma_source_inventory_sha256,
                    "candidateInventorySha256": candidate.chroma_candidate_inventory_sha256,
                    "candidateTreeSha256": chroma_receipt["candidateTreeSha256"],
                    "collections": candidate.chroma_collections, "records": candidate.chroma_records,
                    "receiptSha256": chroma_receipt["nodeReceiptSha256"],
                })
                if (node_candidate.get("candidateTreeSha256") != chroma_receipt["candidateTreeSha256"]
                        or node_candidate.get("candidateInventorySha256")
                           != chroma_receipt["candidateInventorySha256"]
                        or node_candidate.get("receiptSha256") != chroma_receipt["nodeReceiptSha256"]
                        or node_candidate.get("targetAuthorizationAllowed") is not False):
                    raise ProductionPreflightError("node-local Chroma durable receipt or artifact changed")
            context = {
                "aggregate": aggregate, "archivePath": archive_path,
                "transactionDirectory": transaction_dir, "ownerRecords": owner_records,
                "backupReceipt": backup,
                "chroma": {**expected_chroma,
                           "treeSha256": chroma_receipt["candidateTreeSha256"],
                           "candidatePath": str(Path(self._openwebui_binding["source"]) / Path(*candidate_relative.split("/"))),
                           "receiptPath": str(chroma_path),
                           "receiptSha256": hashlib.sha256(chroma_raw).hexdigest()},
            }
            self._candidate_context = context
        for owner, record in context["ownerRecords"].items():
            receipt, raw = tenant_quiesce.private_json(Path(record["receiptPath"]), record["receiptSha256"])
            backup_hash = dict(backup.lancedb_inventory_sha256_by_owner)[owner]
            if (set(receipt) != owner_fields or receipt != record["receipt"]
                    or receipt.get("version") != 1 or receipt.get("tenantId") != owner
                    or receipt.get("sourceGeneration") != plan.source_generation
                    or receipt.get("targetGeneration") != plan.target_generation
                    or receipt.get("sourceIndexTreeSha256") != backup_hash
                    or receipt.get("metadataSha256") != expected_source_metadata.get(owner)
                    or receipt.get("metadataSha256") != expected_candidate_metadata.get(owner)
                    or receipt.get("rows") != expected_rows.get(owner)
                    or receipt.get("dimensions") != plan.target_dimensions
                    or not tenant_quiesce.source_index_matches(
                        backup_hash, tenant_quiesce.source_index_digest(
                            data_root, self._owner_requests_cache[owner], receipt["sourcePath"]))
                    or len(raw) > 1024 * 1024):
                raise ProductionPreflightError("owner candidate or source changed after reindex")
            request = self._owner_requests_cache[owner]
            target_index = receipt["targetPath"]
            index_digest = tenant_quiesce.source_index_digest(data_root, request, target_index)
            memorydb = self._run_memorydb_readonly_proof(
                plan, owner, node_id=record["ownerNodeId"], index_digest=index_digest,
                rows=None if getattr(self, "_terminal_attestation", False) else receipt["rows"])
            if (memorydb.get("indexTreeSha256") != index_digest
                    or memorydb.get("dimensions") != plan.target_dimensions
                    or (not getattr(self, "_terminal_attestation", False)
                        and memorydb.get("rowCount") != receipt["rows"])
                    or type(memorydb.get("rowCount")) is not int or memorydb["rowCount"] < 0):
                raise ProductionPreflightError("pinned MemoryDB search did not attest the exact owner candidate")
            record["targetIndexTreeSha256"] = index_digest
            record["memorydbProof"] = memorydb
        if getattr(self, "_terminal_attestation", False):
            terminal = getattr(self, "_terminal_webui_readback", None)
            chroma = {"version": 1,
                      "sourceInventorySha256": candidate.chroma_source_inventory_sha256,
                      "candidateInventorySha256": candidate.chroma_candidate_inventory_sha256,
                      "collections": candidate.chroma_collections,
                      "records": candidate.chroma_records,
                      "dimensions": plan.target_dimensions,
                      "terminalLiveInventorySha256": (terminal or {}).get("liveInventorySha256")}
            if not re.fullmatch(r"[a-f0-9]{64}", str(chroma["terminalLiveInventorySha256"] or "")):
                raise ProductionPreflightError("running Chroma target has no read-only inventory proof")
        else:
            chroma = self._verify_openwebui_candidate(
                plan, backup, context["chroma"], archive_path, transaction_dir)
        expected_chroma = {"version": 1, "sourceInventorySha256": candidate.chroma_source_inventory_sha256,
                           "candidateInventorySha256": candidate.chroma_candidate_inventory_sha256,
                           "collections": candidate.chroma_collections, "records": candidate.chroma_records,
                           "dimensions": candidate.chroma_dimensions}
        if getattr(self, "_terminal_attestation", False):
            expected_chroma["terminalLiveInventorySha256"] = getattr(
                self, "_terminal_webui_readback", {}).get("liveInventorySha256")
        if chroma != expected_chroma:
            raise ProductionPreflightError("independent Chroma verification differs from candidate receipt")
        proof = coordinator.CandidateVerification(
            source_generation=plan.source_generation, target_generation=plan.target_generation,
            target_model=plan.target_model, target_dimensions=plan.target_dimensions, owner_ids=plan.owner_ids,
            lancedb_dimensions_verified=True, lancedb_rows_and_metadata_verified=True,
            chroma_dimensions_verified=True, chroma_ids_texts_and_metadata_verified=True,
            inference_verified=all(record["receipt"]["dimensions"] == plan.target_dimensions
                                   for record in context["ownerRecords"].values())
                                and context["chroma"].get("authenticatedInferenceProbe") is True,
            candidate_isolated_from_users=True, sources_unchanged=True)
        self._last_candidate_verification = proof
        self._last_candidate_receipt = candidate
        self._last_backup_receipt = backup
        return proof

    def switch_consumers(self, plan: coordinator.TransitionPlan,
                         backup: coordinator.BackupReceipt,
                         candidate: coordinator.CandidateReceipt) -> None:
        """Stage target specs and indexes while every consumer stays stopped."""
        coordinator._validate_backup(plan, backup)
        coordinator._validate_candidate(plan, backup, candidate)
        self._verify_quiesced(plan)
        context = getattr(self, "_candidate_context", None)
        if (not isinstance(context, dict) or set(context.get("ownerRecords", {})) != set(plan.owner_ids)
                or any(not re.fullmatch(r"[a-f0-9]{64}", str(record.get("targetIndexTreeSha256", "")))
                       or not isinstance(record.get("memorydbProof"), dict)
                       for record in context["ownerRecords"].values())):
            raise ProductionPreflightError("consumer switch lacks exact owner candidate search proofs")
        transaction_dir = Path(context["transactionDirectory"])
        switch_path = transaction_dir / "consumer-switch.json"
        if switch_path.exists() or switch_path.is_symlink():
            existing, _raw = tenant_quiesce.private_json(switch_path)
            if existing.get("transactionId") != plan.transaction_id:
                raise ProductionPreflightError("consumer switch journal belongs to another transaction")
        intent = {"version": 1, "transactionId": plan.transaction_id, "state": "switching",
                  "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                  "ownerIds": list(plan.owner_ids), "chromaTreeSha256": context["chroma"]["treeSha256"]}
        tenant_reconcile.atomic_write(
            switch_path, (json.dumps(intent, sort_keys=True, separators=(",", ":")) + "\n").encode(),
            mode=0o600, parent_mode=0o700)

        # Update only the stopped Open WebUI service and same-filesystem Chroma
        # tree. Keep the old tree in its durable quarantine.
        chroma_switch_result = self._switch_openwebui_vector_db(plan, candidate)
        chroma_switch, _chroma_switch_raw = tenant_quiesce.private_json(
            Path(chroma_switch_result["receiptPath"]))
        context["chromaSwitch"] = chroma_switch
        context["openwebuiModelSwitch"] = self.replace_openwebui_embedding_model(
            plan, plan.source_model, plan.target_model)

        phases = {}
        context["runtimePhases"] = phases
        for owner in plan.owner_ids:
            self._renew_runtime_phases(plan, phases)
            phases[owner] = self._prepare_owner_target_runtime(
                plan, owner, context["aggregate"])
        self._renew_runtime_phases(plan, phases)
        # The normal tenant reconciler publishes the target Gateway ServiceSpec
        # and Secret while explicitly retaining zero replicas. The same durable
        # phase is reconciled again after active CAS to start the task.
        self._run_owner_reconcile(plan, hold_embedding_writers=True)
        switch = {**intent, "state": "candidate-staged",
                  "phaseSha256ByOwner": {owner: phase["phaseSha256"] for owner, phase in phases.items()}}
        tenant_reconcile.atomic_write(
            switch_path, (json.dumps(switch, sort_keys=True, separators=(",", ":")) + "\n").encode(),
            mode=0o600, parent_mode=0o700)
        context["runtimePhases"] = phases
        context["consumerSwitch"] = switch

    def verify_consumers(self, plan: coordinator.TransitionPlan,
                         candidate: coordinator.CandidateReceipt) -> coordinator.ConsumerVerification:
        """Verify exact staged consumer ServiceSpecs with all consumers stopped."""
        context = getattr(self, "_candidate_context", None)
        if not isinstance(context, dict) or not isinstance(context.get("backupReceipt"), coordinator.BackupReceipt):
            raise ProductionPreflightError("consumer proof has no durable source backup receipt")
        coordinator._validate_candidate(plan, context["backupReceipt"], candidate)
        phases = context.get("runtimePhases")
        if not isinstance(phases, dict) or set(phases) != set(plan.owner_ids):
            raise ProductionPreflightError("staged target phases are incomplete")
        state = self._load_protected()
        settings = state["settings"]
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        if tenant_reconcile.read_embedding_transition_fence(route) is None:
            raise ProductionPreflightError("global embedding route fence is absent before CAS")

        owner_proofs = []
        for owner in plan.owner_ids:
            record = context["ownerRecords"][owner]
            request = self._owner_requests_cache[owner]
            phase = phases[owner]
            phase_record, phase_sha = embedding_phase._read(Path(phase["phasePath"]), phase["phaseSha256"])
            credential = desired.read_protected_json(Path(phase["credentialPath"]))
            if (phase_record.get("phase") != "verify-target" or phase_sha != phase["phaseSha256"]
                    or credential.get("tenantId") != owner
                    or credential.get("targetGeneration") != plan.target_generation
                    or credential.get("secretId") != phase["phase"].get("secretId")):
                raise ProductionPreflightError("staged owner phase or credential binding changed")
            service = _single_inspect(self.docker, "service", request["serviceId"])
            spec = service.get("Spec") or {}
            template = spec.get("TaskTemplate") or {}
            container_spec = template.get("ContainerSpec") or {}
            env = {}
            for item in container_spec.get("Env") or []:
                if not isinstance(item, str) or "=" not in item:
                    raise ProductionPreflightError("staged owner environment is malformed")
                key, value = item.split("=", 1)
                if key in env:
                    raise ProductionPreflightError("staged owner environment is ambiguous")
                env[key] = value
            target_db = "/home/ai/.openclaw/memory/lancedb-" + plan.target_generation[:16]
            target_model = "migration/embedding-" + plan.target_generation[:24]
            secrets = [item for item in container_spec.get("Secrets") or [] if isinstance(item, dict)]
            credential_refs = [item for item in secrets if item.get("SecretID") == credential["secretId"]
                               and (item.get("File") or {}).get("Name") == "openclaw-embedding-token"]
            data_root = tenant_reconcile.absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot")
            expected_home = data_root / f"tenant-{owner}" / "gateway"
            home_mounts = [item for item in container_spec.get("Mounts") or [] if isinstance(item, dict)
                           and item.get("Target") == "/home/ai"]
            placement = ((template.get("Placement") or {}).get("Constraints") or [])
            rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--format", "{{json .}}",
                                 request["serviceId"])
            running_tasks = [item for item in rows if not re.match(
                r"^(Shutdown|Complete|Failed|Rejected|Remove)\b", str(item.get("CurrentState", "")))]
            image_ref = settings["gateway"]["image"]
            image_config = _single_inspect(self.docker, "image", image_ref)
            image_names = image_config.get("RepoDigests") or [] if "@" in image_ref else image_config.get("RepoTags") or []
            staged_failures = []
            if service.get("ID") != request["serviceId"]:
                staged_failures.append("service_id")
            if spec.get("Name") != request["serviceName"]:
                staged_failures.append("service_name")
            if (spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != 0:
                staged_failures.append("replicas_not_zero")
            if container_spec.get("Image") != settings["gateway"]["image"]:
                staged_failures.append("image_ref")
            if not chroma_node._pinned_image_reference(image_ref):
                staged_failures.append("image_ref_not_pinned")
            if (image_config.get("Id") != settings["gateway"]["imageId"]
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(settings["gateway"]["imageId"]))):
                staged_failures.append("image_config_id")
            if image_ref not in image_names:
                staged_failures.append("image_manifest_binding")
            if (len(home_mounts) != 1 or home_mounts[0].get("Type") != "bind"
                    or home_mounts[0].get("Source") != str(expected_home)):
                staged_failures.append("home_mount")
            if f"node.labels.{settings['nodeLabel']} == true" not in placement:
                staged_failures.append("placement_constraint")
            if "openclaw-embedding-token" not in [
                    (item.get("File") or {}).get("Name") for item in secrets]:
                staged_failures.append("embedding_secret_file")
            if env.get("OPENCLAW_LANCEDB_DB_PATH") != target_db:
                staged_failures.append("target_db_path")
            if env.get("OPENCLAW_LANCEDB_EMBEDDING_MODEL") != target_model:
                staged_failures.append("target_model")
            if env.get("OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS") != str(plan.target_dimensions):
                staged_failures.append("target_dimensions")
            if len(credential_refs) != 1:
                staged_failures.append("runtime_credential_binding")
            if running_tasks:
                staged_failures.append("running_tasks_present")
            if staged_failures:
                raise ProductionPreflightError(
                    "owner Gateway staged target proof failed: " + ",".join(staged_failures))
            marker = manifest.parent / "embedding-transitions" / f"{owner}.json"
            marker_value, _marker_raw = tenant_quiesce.private_json(marker)
            if marker_value != request:
                raise ProductionPreflightError("staged owner Gateway lacks its exact write fence")
            service_version = (service.get("Version") or {}).get("Index")
            if type(service_version) is not int or service_version < 1:
                raise ProductionPreflightError("staged owner ServiceSpec version is unavailable")
            owner_proofs.append({
                "tenantId": owner, "serviceName": request["serviceName"], "serviceId": service["ID"],
                "nodeId": record["ownerNodeId"], "imageRef": settings["gateway"]["image"],
                "imageId": settings["gateway"]["imageId"], "dbPath": target_db,
                "model": target_model, "dimensions": plan.target_dimensions,
                "indexTreeSha256": record["targetIndexTreeSha256"], "serviceVersion": service_version,
                "serviceSpecSha256": hashlib.sha256(json.dumps(spec, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest(),
                "taskSpecSha256": hashlib.sha256(json.dumps(template, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest(),
                "containerConfigSha256": hashlib.sha256(json.dumps(container_spec, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest(),
                "inferenceVerified": True, "gatewayHealthVerified": False, "stopped": True,
            })

        webui = self._verify_openwebui_staged(plan)
        switch_path = Path(context["transactionDirectory"]) / "openwebui-vector-switch.json"
        switch, switch_raw = tenant_quiesce.private_json(switch_path)
        if switch.get("state") != "candidate-live" or switch.get("transactionId") != plan.transaction_id:
            raise ProductionPreflightError("Open WebUI Chroma switch receipt is not committed")
        access_path = tenant_reconcile.absolute_path(
            settings["storage"]["modelAccessSnapshot"], "storage.modelAccessSnapshot")
        access_raw = access_path.read_bytes()
        proof = {
            "version": 1, "transactionId": plan.transaction_id,
            "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
            "sourceBundleGeneration": state["active"]["ready"]["generation"],
            "desiredGeneration": desired.plan(
                state["desired"], state["profile"]["instances"], state["catalog"])["generation"],
            "ownerProofs": owner_proofs,
            "chromaReceiptSha256": context["chroma"]["receiptSha256"],
            "chromaSwitchReceiptSha256": hashlib.sha256(switch_raw).hexdigest(),
            "chromaCandidateTreeSha256": context["chroma"]["treeSha256"],
            "modelAccessSnapshotSha256": hashlib.sha256(access_raw).hexdigest(),
            "chromaState": "candidate-live", "openwebui": webui,
            "verifiedAt": int(time.time()),
        }
        proof_path = Path(context["transactionDirectory"]) / "consumer-proof.json"
        raw = (json.dumps(proof, sort_keys=True, separators=(",", ":")) + "\n").encode()
        tenant_reconcile.atomic_write(proof_path, raw, mode=0o600, parent_mode=0o700)
        context["consumerProofSha256"] = hashlib.sha256(raw).hexdigest()
        self._last_consumer_verification = coordinator.ConsumerVerification(
            generation=plan.target_generation, model=plan.target_model,
            dimensions=plan.target_dimensions, owner_ids=plan.owner_ids,
            gateways_ready=True, openwebui_ready=True, authenticated_embedding_inference=True,
            permissions_current=True, consumer_configs_match=True)
        return self._last_consumer_verification
    def _create_owner_verifier_network(self, plan: coordinator.TransitionPlan, owner: str,
                                       *, candidate: bool) -> tuple[str, str]:
        """Create a transaction-owned isolated network for one verifier job."""
        if not re.fullmatch(r'[a-f0-9]{24}', str(owner or '')):
            raise ProductionPreflightError('owner verifier identity is invalid')
        name = f'ai-ov-{owner}' if candidate else f'ai-op-{owner}-{secrets.token_hex(4)}'
        existing = _docker_lines(self.docker, 'network', 'ls', '--no-trunc', '--format', '{{json .}}')
        if any(row.get('Name') == name for row in existing):
            raise ProductionBoundaryUnavailable('owner verifier network already exists; recovery required')
        labels = ['--label', f'ai-stand.embedding-owner={owner}',
                  '--label', f'ai-stand.embedding-transaction={plan.transaction_id}',
                  '--label', 'ai-stand.embedding-purpose=owner-verifier']
        identity = _docker_output(self.docker, 'network', 'create', '--driver', 'overlay',
                                  '--scope', 'swarm', '--internal', '--opt', 'encrypted',
                                  *labels, name).decode('ascii').strip()
        if not re.fullmatch(r'[a-z0-9]{25}', identity):
            raise ProductionPreflightError('owner verifier network identity is invalid')
        self._validate_owner_verifier_network(plan, owner, name, identity)
        return name, identity

    def _validate_owner_verifier_network(self, plan: coordinator.TransitionPlan, owner: str,
                                         name: str, identity: str) -> None:
        network = _single_inspect(self.docker, 'network', identity)
        labels = network.get('Labels') or {}
        if (network.get('Id') != identity or network.get('Name') != name
                or network.get('Driver') != 'overlay' or network.get('Scope') != 'swarm'
                or network.get('Internal') is not True or network.get('Attachable') is not False
                or (network.get('Options') or {}).get('encrypted') not in ('', 'true')
                or labels.get('ai-stand.embedding-owner') != owner
                or labels.get('ai-stand.embedding-transaction') != plan.transaction_id
                or labels.get('ai-stand.embedding-purpose') != 'owner-verifier'):
            raise ProductionPreflightError('owner verifier network identity or isolation differs')

    def _remove_owner_verifier_network(self, plan: coordinator.TransitionPlan, owner: str,
                                       name: str, identity: str) -> None:
        deadline = time.monotonic() + 30
        while True:
            self._validate_owner_verifier_network(plan, owner, name, identity)
            try:
                _docker_control(self.docker, 'network', 'rm', identity)
                return
            except ProductionPreflightError:
                if self._confirmed_resource_absent('network', name, identity):
                    return
                if time.monotonic() >= deadline:
                    raise ProductionPreflightError('owner verifier network cleanup did not complete') from None
                time.sleep(2)

    def _cleanup_owner_candidate_verifier(self, plan: coordinator.TransitionPlan, owner: str,
                                           receipt: dict, record: dict) -> None:
        """Retire the exact completed verifier once its credential was issued."""
        service_id = receipt.get('verifierServiceId')
        nonce = receipt.get('nonce')
        if (not re.fullmatch(r'[a-z0-9]{25}', str(service_id or ''))
                or not re.fullmatch(r'[a-f0-9]{64}', str(nonce or ''))):
            raise ProductionPreflightError('owner verifier cleanup receipt is invalid')
        service = _single_inspect(self.docker, 'service', service_id)
        networks = ((service.get('Spec') or {}).get('TaskTemplate') or {}).get('Networks') or []
        if len(networks) != 1 or not isinstance(networks[0], dict):
            raise ProductionPreflightError('owner verifier cleanup network is ambiguous')
        network_id = networks[0].get('Target')
        network_name = f'ai-ov-{owner}'
        if (not re.fullmatch(r'[a-z0-9]{25}', str(network_id or ''))
                or record.get('verifierNetworkId', network_id) != network_id
                or record.get('verifierNetworkName', network_name) != network_name):
            raise ProductionPreflightError('owner verifier cleanup network differs from receipt')
        self._validate_owner_verifier_network(plan, owner, network_name, network_id)
        labels = ['--label', f'ai-stand.embedding-owner={owner}',
                  '--label', f'ai-stand.embedding-generation={plan.target_generation}',
                  '--label', f'ai-stand.embedding-nonce={nonce}',
                  '--label', 'ai-stand.embedding-purpose=verifier']
        self._remove_exact_job('service', f'ai-oc-embed-verify-{owner}-{plan.target_generation[:12]}',
                               service_id, labels)
        self._remove_owner_verifier_network(plan, owner, network_name, network_id)

    def _cleanup_orphan_owner_verifier(self, plan: coordinator.TransitionPlan, owner: str) -> None:
        """Recover a transaction-owned verifier network after interrupted work."""
        name = f'ai-ov-{owner}'
        rows = _docker_lines(self.docker, 'network', 'ls', '--no-trunc', '--format', '{{json .}}')
        found = [row for row in rows if row.get('Name') == name]
        if not found:
            return
        if len(found) != 1 or not re.fullmatch(r'[a-z0-9]{25}', str(found[0].get('ID') or '')):
            raise ProductionPreflightError('owner verifier recovery network identity is ambiguous')
        network_id = found[0]['ID']
        self._validate_owner_verifier_network(plan, owner, name, network_id)
        expected_name = f'ai-oc-embed-verify-{owner}-{plan.target_generation[:12]}'
        attached = []
        for row in _docker_lines(self.docker, 'service', 'ls', '--no-trunc', '--format', '{{json .}}'):
            service_id = row.get('ID')
            if not re.fullmatch(r'[a-z0-9]{25}', str(service_id or '')):
                raise ProductionPreflightError('owner verifier recovery service inventory is invalid')
            service = _single_inspect(self.docker, 'service', service_id)
            spec = service.get('Spec') or {}
            networks = (spec.get('TaskTemplate') or {}).get('Networks') or []
            if not any(item.get('Target') == network_id for item in networks if isinstance(item, dict)):
                continue
            labels = spec.get('Labels') or {}
            nonce = labels.get('ai-stand.embedding-nonce')
            if (service.get('ID') != service_id or spec.get('Name') != expected_name
                    or labels.get('ai-stand.embedding-owner') != owner
                    or labels.get('ai-stand.embedding-generation') != plan.target_generation
                    or labels.get('ai-stand.embedding-purpose') != 'verifier'
                    or not re.fullmatch(r'[a-f0-9]{64}', str(nonce or ''))):
                raise ProductionBoundaryUnavailable('owner verifier network has a foreign service')
            attached.append((service_id, nonce))
        if len(attached) > 1:
            raise ProductionBoundaryUnavailable('owner verifier network has ambiguous services')
        if attached:
            service_id, nonce = attached[0]
            labels = ['--label', f'ai-stand.embedding-owner={owner}',
                      '--label', f'ai-stand.embedding-generation={plan.target_generation}',
                      '--label', f'ai-stand.embedding-nonce={nonce}',
                      '--label', 'ai-stand.embedding-purpose=verifier']
            self._remove_exact_job('service', expected_name, service_id, labels)
        self._remove_owner_verifier_network(plan, owner, name, network_id)

    def _cleanup_stale_owner_readonly_networks(self, plan: coordinator.TransitionPlan, owner: str) -> None:
        """Retire completed preflight-only networks, including earlier leases."""
        if self.cycle_lock_fd is None:
            raise ProductionBoundaryUnavailable('owner readonly cleanup requires the inherited cycle lock')
        cycle_fd = embedding_phase.locked_cycle(
            Path(os.environ.get('OPENCLAW_CYCLE_LOCK', '')), inherited_fd=self.cycle_lock_fd)
        try:
            self._cleanup_stale_owner_readonly_networks_locked(plan, owner)
        finally:
            os.close(cycle_fd)

    def _cleanup_stale_owner_readonly_networks_locked(self, plan: coordinator.TransitionPlan, owner: str) -> None:
        prefix = f'ai-op-{owner}-'
        for row in _docker_lines(self.docker, 'network', 'ls', '--no-trunc', '--format', '{{json .}}'):
            name, network_id = row.get('Name'), row.get('ID')
            if not isinstance(name, str) or not re.fullmatch(re.escape(prefix) + r'[a-f0-9]{8}', name):
                continue
            if not re.fullmatch(r'[a-z0-9]{25}', str(network_id or '')):
                raise ProductionPreflightError('owner readonly network identity is invalid')
            network = _single_inspect(self.docker, 'network', network_id)
            labels = network.get('Labels') or {}
            old_tx = labels.get('ai-stand.embedding-transaction')
            if (labels.get('ai-stand.embedding-owner') != owner
                    or labels.get('ai-stand.embedding-purpose') != 'owner-verifier'
                    or not re.fullmatch(r'[a-f0-9]{24}', str(old_tx or ''))):
                continue  # A similarly named foreign network is never removed.
            old_plan = replace(plan, transaction_id=old_tx)
            self._validate_owner_verifier_network(old_plan, owner, name, network_id)
            expected_name = f'ai-stand-embed-index-{old_tx[:12]}-{owner[:12]}'
            attached = []
            for service_row in _docker_lines(self.docker, 'service', 'ls', '--no-trunc', '--format', '{{json .}}'):
                service_id = service_row.get('ID')
                if not re.fullmatch(r'[a-z0-9]{25}', str(service_id or '')):
                    raise ProductionPreflightError('owner readonly service inventory is invalid')
                service = _single_inspect(self.docker, 'service', service_id)
                spec = service.get('Spec') or {}
                networks = (spec.get('TaskTemplate') or {}).get('Networks') or []
                if not any(item.get('Target') == network_id for item in networks if isinstance(item, dict)):
                    continue
                service_labels = spec.get('Labels') or {}
                if (service.get('ID') != service_id or spec.get('Name') != expected_name
                        or service_labels.get('ai-stand.embedding-owner') != owner
                        or service_labels.get('ai-stand.embedding-transaction') != old_tx
                        or service_labels.get('ai-stand.embedding-purpose') != 'memorydb-readonly'):
                    raise ProductionBoundaryUnavailable('owner readonly network has a foreign service')
                tasks = _docker_lines(self.docker, 'service', 'ps', '--no-trunc', '--format', '{{json .}}', service_id)
                if (len(tasks) != 1 or not re.fullmatch(r'[a-z0-9]{25}', str(tasks[0].get('ID') or ''))
                        or not re.match(r'^(Shutdown|Complete|Failed|Rejected|Remove)\b',
                                        str(tasks[0].get('CurrentState', '')))):
                    raise ProductionBoundaryUnavailable('owner readonly verifier is still active')
                task_id = tasks[0]['ID']
                task = _single_inspect(self.docker, 'task', task_id)
                state = (task.get('Status') or {}).get('State')
                if (task.get('ID') != task_id or task.get('ServiceID') != service_id
                        or state not in ('shutdown', 'complete', 'failed', 'rejected', 'remove')
                        or task.get('DesiredState') not in ('shutdown', 'complete', 'remove')):
                    raise ProductionBoundaryUnavailable('owner readonly verifier task is not terminal')
                version = (service.get('Version') or {}).get('Index')
                if type(version) is not int or version < 1:
                    raise ProductionBoundaryUnavailable('owner readonly verifier version is unavailable')
                attached.append((service_id, version, spec, task_id, state, task.get('DesiredState')))
            if len(attached) > 1:
                raise ProductionBoundaryUnavailable('owner readonly verifier services are ambiguous')
            if attached:
                service_id, version, spec, task_id, state, desired_state = attached[0]
                latest = _single_inspect(self.docker, 'service', service_id)
                latest_tasks = _docker_lines(self.docker, 'service', 'ps', '--no-trunc', '--format', '{{json .}}', service_id)
                latest_task = _single_inspect(self.docker, 'task', task_id)
                if (latest.get('ID') != service_id or (latest.get('Version') or {}).get('Index') != version
                        or latest.get('Spec') != spec or len(latest_tasks) != 1
                        or latest_tasks[0].get('ID') != task_id or latest_task.get('ID') != task_id
                        or latest_task.get('ServiceID') != service_id
                        or (latest_task.get('Status') or {}).get('State') != state
                        or latest_task.get('DesiredState') != desired_state):
                    raise ProductionBoundaryUnavailable('owner readonly verifier changed before cleanup')
                labels_args = ['--label', f'ai-stand.embedding-transaction={old_tx}',
                               '--label', 'ai-stand.embedding-purpose=memorydb-readonly',
                               '--label', f'ai-stand.embedding-owner={owner}']
                self._remove_exact_job('service', expected_name, service_id, labels_args)
            self._remove_owner_verifier_network(old_plan, owner, name, network_id)

    def _create_owner_candidate(self, plan: coordinator.TransitionPlan, owner: str,
                                aggregate: dict, transaction_dir: Path, state: dict) -> dict:
        """Run the approved LanceDB worker and verifier for one quiesced tenant."""
        self._refresh_source_model_evidence(plan)
        state = self._load_protected()
        self._refresh_owner_permissions(plan, state["settings"])
        request = getattr(self, "_owner_requests_cache", {}).get(owner)
        if not isinstance(request, dict):
            raise ProductionPreflightError("owner candidate has no protected quiesce request")
        owner_node = getattr(self, '_owner_gateway_nodes', {}).get(owner)
        _require_local_consumer_node(self.docker, owner_node)
        owner_rows = [item for item in aggregate.get("owners", [])
                      if isinstance(item, dict) and item.get("tenantId") == owner]
        if len(owner_rows) != 1:
            raise ProductionPreflightError("owner candidate has no unique durable backup receipt")
        owner_backup = owner_rows[0]
        receipt_path = Path(owner_backup.get("receipt", ""))
        receipt, raw = tenant_quiesce.private_json(receipt_path, owner_backup.get("receiptSha256"))
        if (receipt.get("sourceIndexTreeSha256") != owner_backup.get("sourceIndexTreeSha256")
                or receipt.get("targetGeneration") != plan.target_generation):
            raise ProductionPreflightError("owner backup receipt differs from the transition")
        data_root = tenant_reconcile.absolute_path(state["settings"]["storage"]["dataRoot"], "storage.dataRoot")
        route = tenant_reconcile.absolute_path(state["settings"]["storage"]["routeMap"], "storage.routeMap")
        manifest = tenant_reconcile.absolute_path(state["settings"]["storage"]["manifest"], "storage.manifest")
        marker = manifest.parent / "embedding-transitions" / f"{owner}.json"
        copy = tenant_quiesce.prepare_job_backup(
            self.docker, request, marker, route, state["settings"].get("routeLeaseSeconds", 120), data_root,
            receipt_path, hashlib.sha256(raw).hexdigest())
        owner_dir = transaction_dir / "lancedb-jobs" / owner
        tenant_reconcile.ensure_root_directory(owner_dir, mode=0o700)
        request_path, copy_path = owner_dir / "owner-request.json", owner_dir / "backup-copy.json"
        tenant_reconcile.atomic_write(request_path,
            (json.dumps(request, sort_keys=True, separators=(",", ":")) + "\n").encode(), mode=0o600)
        tenant_reconcile.atomic_write(copy_path,
            (json.dumps(copy, sort_keys=True, separators=(",", ":")) + "\n").encode(), mode=0o600)
        metadata_path = owner_dir / "job-credential.json"
        credential_command = [sys.executable, str(TENANT_RECONCILE / "issue_embedding_credential.py"),
            "--transaction-id", plan.transaction_id,
            "--settings", str(self.paths.settings), "--candidate", str(self.paths.candidate),
            "--ready", str(self.paths.ready), "--profile", str(self.paths.profile),
            "--probe-pins", str(self.paths.pins), "--backup-receipt", str(receipt_path),
            "--owner-request", str(request_path), "--backup-copy", str(copy_path),
            "--metadata", str(metadata_path), "--subject", request["subject"],
            "--purpose", "job", "--apply", "--docker", self.docker]
        try:
            subprocess.run(credential_command, check=True, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=600,
                           env=self._owner_permit_env(plan, state["settings"]))
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ProductionPreflightError("owner migration credential could not be issued or attested") from error
        credential = desired.read_protected_json(metadata_path)
        expected_credential_fields = {"version", "tenantId", "secretName", "secretId", "tokenSha256",
                                       "sourceGeneration", "targetGeneration", "expiresAt"}
        if (set(credential) != expected_credential_fields or credential.get("tenantId") != owner
                or credential.get("sourceGeneration") != plan.source_generation
                or credential.get("targetGeneration") != plan.target_generation
                or credential.get("expiresAt", 0) <= int(time.time())
                or not re.fullmatch(r"[a-z0-9]{25}", str(credential.get("secretId", "")))):
            raise ProductionPreflightError("owner migration credential metadata differs")
        binding = tenant_quiesce.owner_binding(self.docker, state["settings"], request, copy,
                                                state["candidate"], state["ready"], state["profile"])
        binding_secret, script_config = tenant_quiesce.create_binding_and_script(
            self.docker, state["settings"], request, binding)
        target_task = _single_inspect(self.docker, "task", state["target"]["taskId"])
        node_id = target_task.get("NodeID")
        nonce = secrets.token_hex(32)
        plugin_version = OPENCLAW_MEMORY_PLUGIN_VERSION
        worker_command = tenant_quiesce.worker_command(
            state["settings"], request, copy, node_id=node_id, token_secret=credential["secretName"],
            binding_secret=binding_secret["name"], script_config=script_config["name"],
            plugin_version=plugin_version, source_path=copy["sourcePath"],
            target_model=binding["targetRouteModel"], target_dimensions=plan.target_dimensions, nonce=nonce)
        verifier_command = tenant_quiesce.verifier_command(
            state["settings"], request, node_id=node_id, binding_secret=binding_secret["name"],
            verifier_image_id=state["settings"].get("embeddingVerifierImageId", ""),
            plugin_version=plugin_version, source_path=copy["sourcePath"], nonce=nonce)

        created_jobs = {}
        def renew_job_credential() -> None:
            # Every renewal is bound to freshly signed source/target evidence,
            # current Authentik membership and the exact existing Docker Secret.
            self._refresh_source_model_evidence(plan)
            latest_settings = tenant_reconcile.read_config(self.paths.settings)
            child_env = self._refresh_owner_permissions(plan, latest_settings)
            refresh_command = list(credential_command)
            refresh_command[refresh_command.index("--apply")] = "--refresh"
            for option, value in (("--ready", self.paths.ready), ("--profile", self.paths.profile),
                                  ("--probe-pins", self.paths.pins)):
                refresh_command[refresh_command.index(option) + 1] = str(value)
            try:
                subprocess.run(refresh_command, check=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=50, env=child_env)
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                raise ProductionPreflightError("owner migration credential renewal failed") from error
            renewed = desired.read_protected_json(metadata_path)
            if (any(renewed.get(key) != credential.get(key) for key in expected_credential_fields - {"expiresAt"})
                    or type(renewed.get("expiresAt")) is not int
                    or renewed["expiresAt"] <= int(time.time())):
                raise ProductionPreflightError("renewed owner credential binding changed")
            credential.update(renewed)

        def create_job(command: list[str], expected_name: str, *, heartbeat=None) -> tuple[str, str, dict]:
            if self._docker_exists("service", expected_name):
                raise ProductionPreflightError("candidate job already exists; inspect durable recovery state")
            service_id = _docker_output(self.docker, *command[1:]).decode("ascii", "strict").strip()
            if not re.fullmatch(r"[a-z0-9]{25}", service_id):
                raise ProductionPreflightError("candidate job service identity is invalid")
            created_jobs[expected_name] = service_id
            task_id, task = self._wait_job_task(service_id, node_id, heartbeat=heartbeat)
            return service_id, task_id, task

        worker_service, worker_task, _worker_status = create_job(
            worker_command, f"ai-oc-embed-{owner}-{plan.target_generation[:12]}", heartbeat=renew_job_credential)
        # A long worker can renew signed evidence while it runs. Use that
        # latest verified snapshot for receipt creation rather than the one
        # captured before the job started.
        state = self._load_protected()
        verifier_network_name, verifier_network_id = self._create_owner_verifier_network(
            plan, owner, candidate=True)
        verifier_name = f"ai-oc-embed-verify-{owner}-{plan.target_generation[:12]}"
        try:
            tenant_quiesce.verify_empty_verifier_network(self.docker, request)
            verifier_service, verifier_task, _verifier_status = create_job(verifier_command, verifier_name)
            owner_receipt_path = tenant_quiesce.produce_owner_receipt(
                self.docker, state["settings"], request, copy, state["candidate"], state["ready"], state["profile"],
                node_id=node_id, nonce=nonce, worker_service_id=worker_service, worker_task_id=worker_task,
                verifier_service_id=verifier_service, verifier_task_id=verifier_task,
                token_secret=credential["secretName"], binding_secret=binding_secret["name"],
                script_config=script_config["name"], plugin_version=plugin_version)
            owner_receipt, owner_receipt_raw = tenant_quiesce.private_json(owner_receipt_path)
            if (owner_receipt.get("tenantId") != owner
                    or owner_receipt.get("sourceGeneration") != plan.source_generation
                    or owner_receipt.get("targetGeneration") != plan.target_generation
                    or owner_receipt.get("sourceIndexTreeSha256") != copy["sourceIndexTreeSha256"]):
                raise ProductionPreflightError("owner candidate receipt differs from its source backup")
        except BaseException:
            # Retain the worker and its immutable inputs for rollback, but a
            # failed verifier must not leave its isolated network allocated.
            # Remove only the job actually created by this invocation.
            if verifier_name in created_jobs:
                labels = ['--label', f'ai-stand.embedding-owner={owner}',
                          '--label', f'ai-stand.embedding-generation={plan.target_generation}',
                          '--label', f'ai-stand.embedding-nonce={nonce}',
                          '--label', 'ai-stand.embedding-purpose=verifier']
                self._remove_exact_job('service', verifier_name, created_jobs[verifier_name], labels)
            self._remove_owner_verifier_network(plan, owner, verifier_network_name, verifier_network_id)
            raise
        return {"receipt": owner_receipt, "receiptPath": str(owner_receipt_path),
                "receiptSha256": hashlib.sha256(owner_receipt_raw).hexdigest(),
                "jobCredential": credential, "jobCredentialPath": str(metadata_path),
                "binding": binding, "bindingSecret": binding_secret, "scriptConfig": script_config,
                "copy": copy, "requestPath": str(request_path), "copyPath": str(copy_path),
                "nodeId": node_id, "verifierNetworkName": verifier_network_name,
                "verifierNetworkId": verifier_network_id}

    def _prepare_owner_target_runtime(self, plan: coordinator.TransitionPlan, owner: str,
                                      aggregate: dict) -> dict:
        """Issue a short-lived owner runtime Secret and publish its target phase.

        This does not start the Gateway or open its route. The caller must
        deploy the protected reconcile plan and attest the resulting owner
        task and authenticated inference before any route can be reopened.
        """
        context = getattr(self, "_candidate_context", None)
        if not isinstance(context, dict) or owner not in context.get("ownerRecords", {}):
            raise ProductionPreflightError("target runtime has no verified owner candidate receipt")
        self._refresh_source_model_evidence(plan)
        state = self._load_protected()
        settings = state["settings"]
        self._refresh_owner_permissions(plan, settings)
        record = context["ownerRecords"][owner]
        transaction_dir = Path(context["transactionDirectory"])
        owner_job_dir = transaction_dir / "lancedb-jobs" / owner
        request = self._owner_requests_cache.get(owner)
        if not isinstance(request, dict):
            raise ProductionPreflightError("target runtime has no protected owner request")
        receipt_path = Path(record["receiptPath"])
        receipt, receipt_raw = tenant_quiesce.private_json(receipt_path, record["receiptSha256"])
        if receipt != record["receipt"] or hashlib.sha256(receipt_raw).hexdigest() != record["receiptSha256"]:
            raise ProductionPreflightError("target runtime owner receipt changed")
        backup_rows = [item for item in aggregate.get("owners", [])
                       if isinstance(item, dict) and item.get("tenantId") == owner]
        if len(backup_rows) != 1:
            raise ProductionPreflightError("target runtime has no unique owner backup receipt")
        # Candidate job inputs are transaction-scoped; use the already-verified
        # input paths recorded by the builder instead of deriving from secrets.
        job_record = context.get("ownerRecords", {}).get(owner, {})
        request_path = Path(job_record.get("requestPath") or owner_job_dir / "owner-request.json")
        copy_path = Path(job_record.get("copyPath") or owner_job_dir / "backup-copy.json")
        job_metadata_path = Path(job_record.get("jobCredentialPath") or owner_job_dir / "job-credential.json")
        if (not request_path.is_absolute() or not copy_path.is_absolute()
                or not job_metadata_path.is_absolute()):
            raise ProductionPreflightError("target runtime job inputs are unavailable")
        request_on_disk = desired.read_protected_json(request_path)
        copy = desired.read_protected_json(copy_path)
        if (request_on_disk != request or (job_record.get("copy") is not None
                                           and copy != job_record.get("copy"))):
            raise ProductionPreflightError("target runtime owner job inputs changed")
        target_task = _single_inspect(self.docker, "task", state["candidate"]["candidate"]["taskId"])
        if (target_task.get("ID") != state["candidate"]["candidate"]["taskId"]
                or target_task.get("ServiceID") != state["candidate"]["candidate"]["serviceId"]
                or target_task.get("DesiredState") != "running"
                or (target_task.get("Status") or {}).get("State") != "running"):
            raise ProductionPreflightError("target runtime candidate model task is not running")
        node_id = job_record.get("nodeId", target_task.get("NodeID"))
        if (not isinstance(node_id, str) or target_task.get("NodeID") != node_id
                or not re.fullmatch(r"[a-z0-9]{25}", node_id)):
            raise ProductionPreflightError("owner runtime job node differs from the candidate model node")
        metadata_path = request_path.parent / "runtime-credential.json"
        if metadata_path.exists() or metadata_path.is_symlink():
            raise ProductionPreflightError("runtime credential metadata already exists; recovery is required")
        owner_backup_receipt = Path(backup_rows[0].get("receipt", ""))
        command = [sys.executable, str(TENANT_RECONCILE / "issue_embedding_credential.py"),
                   "--transaction-id", plan.transaction_id,
                   "--settings", str(self.paths.settings), "--candidate", str(self.paths.candidate),
                   "--ready", str(self.paths.ready), "--profile", str(self.paths.profile),
                   "--probe-pins", str(self.paths.pins), "--backup-receipt", str(owner_backup_receipt),
                   "--owner-request", str(request_path), "--backup-copy", str(copy_path),
                   "--metadata", str(metadata_path), "--subject", request["subject"],
                   "--purpose", "runtime", "--owner-receipt", str(receipt_path),
                   "--owner-receipt-sha256", record["receiptSha256"],
                   "--job-metadata", str(job_metadata_path), "--plugin-version", OPENCLAW_MEMORY_PLUGIN_VERSION,
                   "--node-id", node_id, "--apply", "--docker", self.docker]
        try:
            subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600,
                           env=self._owner_permit_env(plan, settings))
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ProductionPreflightError("owner runtime credential could not be issued") from error
        credential = desired.read_protected_json(metadata_path)
        expected_credential_fields = {"version", "tenantId", "secretName", "secretId", "tokenSha256",
                                       "sourceGeneration", "targetGeneration", "expiresAt", "model",
                                       "ownerReceiptSha256"}
        if (set(credential) != expected_credential_fields or credential.get("version") != 1
                or credential.get("tenantId") != owner
                or credential.get("sourceGeneration") != plan.source_generation
                or credential.get("targetGeneration") != plan.target_generation
                or credential.get("model") != "migration/embedding-" + plan.target_generation[:24]
                or credential.get("ownerReceiptSha256") != record["receiptSha256"]
                or type(credential.get("expiresAt")) is not int or credential["expiresAt"] <= int(time.time())
                or not re.fullmatch(r"[a-f0-9]{64}", str(credential.get("tokenSha256", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(credential.get("secretId", "")))):
            raise ProductionPreflightError("owner runtime credential metadata differs")
        secret = _single_inspect(self.docker, "secret", credential["secretId"])
        labels = (secret.get("Spec") or {}).get("Labels") or {}
        if (secret.get("ID") != credential["secretId"]
                or (secret.get("Spec") or {}).get("Name") != credential["secretName"]
                or labels != {"ai-stand.migration-owner": owner,
                              "ai-stand.migration-generation": plan.target_generation,
                              "ai-stand.migration-purpose": "runtime"}):
            raise ProductionPreflightError("owner runtime Secret identity or labels differ")
        permissions_path = tenant_reconcile.absolute_path(
            settings["storage"]["modelAccessSnapshot"], "storage.modelAccessSnapshot")
        permissions = issue_embedding_credential.load_authorizer(permissions_path)
        migration_path = permissions_path.with_name("migration-permissions.json")
        migration_info = migration_path.lstat()
        if (not stat.S_ISREG(migration_info.st_mode) or stat.S_ISLNK(migration_info.st_mode)
                or migration_info.st_uid != 0 or stat.S_IMODE(migration_info.st_mode) != 0o644
                or migration_info.st_size > 1024 * 1024):
            raise ProductionPreflightError("owner migration permission snapshot is unsafe")
        migrations = json.loads(migration_path.read_text(encoding="utf-8"))
        runtime_plan = tenant_quiesce.plan_target_runtime_phase(
            request, receipt, record["receiptSha256"], state["candidate"], credential,
            permissions, migrations, now=int(time.time()))
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        marker = manifest.parent / "embedding-transitions" / f"{owner}.json"
        phase_path = manifest.parent / "embedding-phases" / f"{owner}.json"
        previous, previous_sha = embedding_phase._read(phase_path)
        if previous is not None:
            raise ProductionPreflightError("owner has an existing embedding phase; journal recovery is required")
        lock_path = Path(os.environ.get("OPENCLAW_CYCLE_LOCK", ""))
        phase_sha = embedding_phase.prepare_target(
            lock_path, manifest, request, marker, route,
            settings.get("routeLeaseSeconds", 120), runtime_plan,
            expected_phase_sha256=previous_sha, cycle_lock_fd=self.cycle_lock_fd)
        return {"credential": credential, "credentialPath": str(metadata_path),
                "phase": runtime_plan, "phaseSha256": phase_sha, "phasePath": str(phase_path),
                "credentialCommand": command}

    def _renew_runtime_phases(self, plan: coordinator.TransitionPlan, phases: dict) -> None:
        if not phases:
            return
        now = int(time.time())
        if all(item["credential"]["expiresAt"] - now > 25 for item in phases.values()):
            return
        self._refresh_source_model_evidence(plan)
        state = self._load_protected()
        settings = state["settings"]
        env = self._refresh_owner_permissions(plan, settings)
        permissions_path = tenant_reconcile.absolute_path(
            settings["storage"]["modelAccessSnapshot"], "storage.modelAccessSnapshot")
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        changed = False
        for owner, phase in phases.items():
            previous = phase["credential"]
            if previous["expiresAt"] - int(time.time()) > 25:
                continue
            command = list(phase["credentialCommand"])
            command[command.index("--apply")] = "--refresh"
            for option, value in (("--ready", self.paths.ready), ("--profile", self.paths.profile),
                                  ("--probe-pins", self.paths.pins)):
                command[command.index(option) + 1] = str(value)
            try:
                subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=50, env=env)
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                raise ProductionPreflightError("owner runtime credential renewal failed") from error
            current = desired.read_protected_json(Path(phase["credentialPath"]))
            if (any(current.get(key) != previous.get(key) for key in previous if key != "expiresAt")
                    or set(current) != set(previous) or type(current.get("expiresAt")) is not int
                    or current["expiresAt"] < previous["expiresAt"]):
                raise ProductionPreflightError("renewed runtime credential binding changed")
            if current["expiresAt"] == previous["expiresAt"]:
                if current["expiresAt"] - int(time.time()) < 15:
                    raise ProductionPreflightError("runtime credential renewal has insufficient lifetime")
                continue
            record = self._candidate_context["ownerRecords"][owner]
            receipt, raw = tenant_quiesce.private_json(Path(record["receiptPath"]), record["receiptSha256"])
            if hashlib.sha256(raw).hexdigest() != record["receiptSha256"]:
                raise ProductionPreflightError("owner runtime renewal receipt changed")
            permissions = issue_embedding_credential.load_authorizer(permissions_path)
            migration_path = permissions_path.with_name("migration-permissions.json")
            migration_info = migration_path.lstat()
            if (not stat.S_ISREG(migration_info.st_mode) or stat.S_ISLNK(migration_info.st_mode)
                    or migration_info.st_uid != 0 or stat.S_IMODE(migration_info.st_mode) != 0o644
                    or migration_info.st_size > 1024 * 1024):
                raise ProductionPreflightError("owner migration permission snapshot is unsafe")
            migrations = json.loads(migration_path.read_text(encoding="utf-8"))
            runtime = tenant_quiesce.plan_target_runtime_phase(
                self._owner_requests_cache[owner], receipt, record["receiptSha256"], state["candidate"],
                current, permissions, migrations, now=int(time.time()))
            request = self._owner_requests_cache[owner]
            marker = manifest.parent / "embedding-transitions" / f"{owner}.json"
            digest = embedding_phase.prepare_target(
                Path(os.environ.get("OPENCLAW_CYCLE_LOCK", "")), manifest, request, marker, route,
                settings.get("routeLeaseSeconds", 120), runtime,
                expected_phase_sha256=phase["phaseSha256"], cycle_lock_fd=self.cycle_lock_fd)
            phase.update(credential=current, phase=runtime, phaseSha256=digest)
            changed = True
        context = self._candidate_context
        if changed and isinstance(context.get("consumerSwitch"), dict):
            switch_path = Path(context["transactionDirectory"]) / "consumer-switch.json"
            existing, _raw = tenant_quiesce.private_json(switch_path)
            if existing != context["consumerSwitch"] or existing.get("transactionId") != plan.transaction_id:
                raise ProductionPreflightError("consumer switch changed during runtime lease renewal")
            switch = {**existing, "phaseSha256ByOwner": {
                owner: phase["phaseSha256"] for owner, phase in phases.items()}}
            tenant_reconcile.atomic_write(switch_path,
                (json.dumps(switch, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                mode=0o600, parent_mode=0o700)
            context["consumerSwitch"] = switch

    def _prepare_owner_target_active(self, plan: coordinator.TransitionPlan, owner: str) -> dict:
        """Publish the short target-active phase without a migration Secret."""
        state = self._load_protected()
        settings = state["settings"]
        context = getattr(self, "_candidate_context", None)
        if not isinstance(context, dict) or owner not in context.get("ownerRecords", {}):
            raise ProductionPreflightError("target-active phase has no verified owner candidate")
        record = context["ownerRecords"][owner]
        receipt, receipt_raw = tenant_quiesce.private_json(Path(record["receiptPath"]), record["receiptSha256"])
        if (receipt != record["receipt"] or hashlib.sha256(receipt_raw).hexdigest() != record["receiptSha256"]):
            raise ProductionPreflightError("target-active owner receipt changed")
        request = self._owner_requests_cache.get(owner)
        if not isinstance(request, dict):
            raise ProductionPreflightError("target-active owner request is unavailable")
        target = state["target"]
        active_generation = state["active"]["ready"]["generation"]
        expires = min(int(time.time()) + 60, state["active"]["ready"]["expiresAt"])
        runtime_plan = {
            "phase": "target-active", "tenantId": owner,
            "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
            "dbPath": "/home/ai/.openclaw/memory/lancedb-" + plan.target_generation[:16],
            "model": target["modelId"], "dimensions": target["dimensions"],
            "expiresAt": expires, "activeGeneration": active_generation,
            "ownerReceiptSha256": record["receiptSha256"],
        }
        if expires <= int(time.time()):
            raise ProductionPreflightError("committed target active bundle readiness is expired")
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        marker = manifest.parent / "embedding-transitions" / f"{owner}.json"
        phase_path = manifest.parent / "embedding-phases" / f"{owner}.json"
        previous, previous_sha = embedding_phase._read(phase_path)
        if not isinstance(previous, dict) or previous.get("phase") not in ("verify-target", "target-active"):
            raise ProductionPreflightError("owner is not in the verified target migration phase")
        phase_sha = embedding_phase.prepare_target_active(
            Path(os.environ.get("OPENCLAW_CYCLE_LOCK", "")), manifest, request, marker, route,
            settings.get("routeLeaseSeconds", 120), runtime_plan,
            expected_phase_sha256=previous_sha, cycle_lock_fd=self.cycle_lock_fd)
        return {"plan": runtime_plan, "phaseSha256": phase_sha, "phasePath": str(phase_path)}

    def _owner_permit_env(self, plan: coordinator.TransitionPlan, settings: dict) -> dict:
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        fence = tenant_reconcile.read_owner_write_fence(manifest)
        if (not isinstance(fence, dict) or fence.get("purpose") != "embedding-transition"
                or fence.get("transactionId") != plan.transaction_id
                or fence.get("sourceGeneration") != plan.source_generation
                or fence.get("targetGeneration") != plan.target_generation
                or not re.fullmatch(r"[a-f0-9]{24}", str(fence.get("nonce", "")))):
            raise ProductionPreflightError("owner write permit does not match the embedding transaction")
        child_env = os.environ.copy()
        child_env["OPENCLAW_OWNER_WRITE_PERMIT_NONCE"] = fence["nonce"]
        return child_env

    def _refresh_owner_permissions(self, plan: coordinator.TransitionPlan, settings: dict) -> dict:
        import refresh_permissions
        child_env = self._owner_permit_env(plan, settings)
        if not refresh_permissions.refresh(self.paths.settings,
                permit_nonce=child_env["OPENCLAW_OWNER_WRITE_PERMIT_NONCE"],
                transaction_id=plan.transaction_id, ready_path=self.paths.ready,
                profile_path=self.paths.profile, expected_owner_ids=plan.owner_ids):
            raise ProductionPreflightError("owner permissions changed during migration renewal")
        return child_env

    def _source_lease_heartbeat(self, plan: coordinator.TransitionPlan) -> None:
        """Refresh only a live, fenced pre-CAS transaction; recovery stays read-only."""
        if (getattr(self, "_recovery_plan", None) == plan
                or getattr(self, "_active_commit_result", None) is not None):
            return
        settings = tenant_reconcile.read_config(self.paths.settings)
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        if tenant_reconcile.read_owner_write_fence(manifest) is None:
            return
        self._refresh_source_model_evidence(plan)
        self._refresh_owner_permissions(plan, settings)
        context = getattr(self, "_candidate_context", None)
        if isinstance(context, dict):
            self._renew_runtime_phases(plan, context.get("runtimePhases", {}))

    def _run_owner_reconcile(self, plan: coordinator.TransitionPlan, *, hold_embedding_writers: bool = False) -> None:
        if self.cycle_lock_fd is None:
            raise ProductionBoundaryUnavailable("tenant reconcile requires the inherited owner-cycle lock")
        if type(hold_embedding_writers) is not bool:
            raise ProductionPreflightError("embedding writer hold option is invalid")
        command = [sys.executable, str(TENANT_RECONCILE / "reconcile.py"),
                   "--config", str(self.paths.settings), "--apply", "--model-state", str(self.paths.model_state),
                   "--docker", self.docker]
        settings = tenant_reconcile.read_config(self.paths.settings)
        child_env = self._owner_permit_env(plan, settings)
        child_env["OPENCLAW_CYCLE_LOCK_FD"] = str(self.cycle_lock_fd)
        child_env["OPENCLAW_MODEL_READY_OUTPUT"] = str(self.paths.ready)
        child_env["OPENCLAW_MODEL_READY_PROFILE"] = str(self.paths.profile)
        child_env["AI_STAND_HOLD_EMBEDDING_WRITERS"] = "1" if hold_embedding_writers else "0"
        try:
            subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=900, env=child_env, pass_fds=(self.cycle_lock_fd,))
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ProductionPreflightError("owner phase reconcile failed") from error

    def _owner_active_secret(self, request: dict, *, require_running: bool = True) -> tuple[str, str, str]:
        service = _single_inspect(self.docker, "service", request["serviceId"])
        container = ((service.get("Spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}
        refs = [item for item in container.get("Secrets") or []
                if isinstance(item, dict) and (item.get("File") or {}).get("Name") == "agentgateway-token"]
        if (service.get("ID") != request["serviceId"] or len(refs) != 1
                or not re.fullmatch(r"[a-z0-9]{25}", str(refs[0].get("SecretID", "")))
                or not re.fullmatch(r"ai-oc-model-" + request["tenantId"] + r"-[0-9a-f]{16}",
                                    str(refs[0].get("SecretName", "")))):
            raise ProductionPreflightError("target-active Gateway has no unique owner model-access Secret")
        secret_id, secret_name = refs[0]["SecretID"], refs[0]["SecretName"]
        secret = _single_inspect(self.docker, "secret", secret_id)
        labels = (secret.get("Spec") or {}).get("Labels") or {}
        if (secret.get("ID") != secret_id or (secret.get("Spec") or {}).get("Name") != secret_name
                or labels.get("ai-stand.openclaw-managed") != "true"
                or labels.get("ai-stand.openclaw-secret-kind") != "model-access"
                or labels.get("ai-stand.openclaw-tenant-id") != request["tenantId"]):
            raise ProductionPreflightError("target-active Gateway model-access Secret identity differs")
        if require_running:
            rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--filter", "desired-state=running",
                                 "--format", "{{json .}}", request["serviceId"])
            if len(rows) != 1 or not re.fullmatch(r"[a-z0-9]{25}", str(rows[0].get("ID", ""))):
                raise ProductionPreflightError("target-active Gateway task inventory is ambiguous")
            task = _single_inspect(self.docker, "task", rows[0]["ID"])
            if (task.get("ServiceID") != request["serviceId"] or task.get("ID") != rows[0]["ID"]
                    or task.get("DesiredState") != "running" or (task.get("Status") or {}).get("State") != "running"
                    or not re.fullmatch(r"[a-z0-9]{25}", str(task.get("NodeID", "")))):
                raise ProductionPreflightError("target-active Gateway task identity differs")
            node_id = task["NodeID"]
        else:
            node_id = getattr(self, "_owner_gateway_nodes", {}).get(request["tenantId"])
            if not re.fullmatch(r"[a-z0-9]{25}", str(node_id or "")):
                raise ProductionPreflightError("source owner storage node is unavailable")
        return secret_id, secret_name, node_id

    def _revoke_owner_runtime_secret(self, plan: coordinator.TransitionPlan, owner: str) -> None:
        context = getattr(self, "_candidate_context", None)
        phase = context.get("runtimePhases", {}).get(owner) if isinstance(context, dict) else None
        if not isinstance(phase, dict):
            raise ProductionPreflightError("migration Secret revocation has no protected phase receipt")
        credential = desired.read_protected_json(Path(phase["credentialPath"]))
        secret_id = credential.get("secretId")
        secret_name = credential.get("secretName")
        request = self._owner_requests_cache[owner]
        service = _single_inspect(self.docker, "service", request["serviceId"])
        refs = (((service.get("Spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Secrets") or []
        if any(isinstance(item, dict) and item.get("SecretID") == secret_id for item in refs):
            raise ProductionPreflightError("migration Secret remains mounted after target-active reconcile")
        listed = _docker_lines(self.docker, "secret", "ls", "--filter", f"name={secret_name}", "--format", "{{json .}}")
        matches = [item for item in listed if item.get("Name") == secret_name]
        if not matches:
            return  # Idempotent crash recovery after a previously attested removal.
        if len(matches) != 1 or matches[0].get("ID") != secret_id:
            raise ProductionPreflightError("migration Secret inventory changed before revocation")
        secret = _single_inspect(self.docker, "secret", secret_id)
        labels = (secret.get("Spec") or {}).get("Labels") or {}
        if (secret.get("ID") != secret_id or (secret.get("Spec") or {}).get("Name") != secret_name
                or labels != {"ai-stand.migration-owner": owner,
                              "ai-stand.migration-generation": plan.target_generation,
                              "ai-stand.migration-purpose": "runtime"}):
            raise ProductionPreflightError("migration Secret identity changed before revocation")
        _docker_control(self.docker, "secret", "rm", secret_id)

    def _verify_openwebui_staged(self, plan: coordinator.TransitionPlan) -> dict:
        """Attest target WebUI config and Chroma tree while its service is stopped."""
        binding = getattr(self, "_openwebui_binding", None)
        context = getattr(self, "_candidate_context", None)
        if not isinstance(binding, dict) or not isinstance(context, dict):
            raise ProductionPreflightError("staged Open WebUI proof context is unavailable")
        settings = self._load_protected()["settings"]
        service_name = f"{settings['topology']['stack']}_openwebui"
        service = _single_inspect(self.docker, "service", binding["serviceId"])
        spec = service.get("Spec") or {}
        template = spec.get("TaskTemplate") or {}
        container_spec = template.get("ContainerSpec") or {}
        service_failures = []
        if service.get("ID") != binding["serviceId"]:
            service_failures.append("service_id")
        if spec.get("Name") != service_name:
            service_failures.append("service_name")
        if (spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != 0:
            service_failures.append("replicas_not_zero")
        if container_spec.get("Image") != binding["image"]:
            service_failures.append("image_ref")
        if service_failures:
            raise ProductionPreflightError(
                "Open WebUI stopped ServiceSpec proof failed: " + ",".join(service_failures))
        env = {}
        for value in container_spec.get("Env") or []:
            if not isinstance(value, str) or "=" not in value:
                raise ProductionPreflightError("staged Open WebUI environment is malformed")
            key, item = value.split("=", 1)
            if key in env:
                raise ProductionPreflightError("staged Open WebUI environment is ambiguous")
            env[key] = item
        mounts = [item for item in container_spec.get("Mounts") or [] if isinstance(item, dict)
                  and item.get("Target") == "/app/backend/data"]
        task_rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--format", "{{json .}}",
                                  binding["serviceId"])
        running_tasks = [item for item in task_rows if not re.match(
            r"^(Shutdown|Complete|Failed|Rejected|Remove)\b", str(item.get("CurrentState", "")))]
        staged_failures = []
        if env.get("RAG_EMBEDDING_MODEL") != plan.target_model:
            staged_failures.append("target_model")
        if len(mounts) != 1 or (mounts and mounts[0].get("Source") != binding["source"]):
            staged_failures.append("data_mount")
        if running_tasks:
            staged_failures.append("running_tasks_present")
        if staged_failures:
            raise ProductionPreflightError(
                "Open WebUI staged target proof failed: " + ",".join(staged_failures))
        switch_path = Path(context["transactionDirectory"]) / "openwebui-vector-switch.json"
        switch, switch_raw = tenant_quiesce.private_json(switch_path)
        chroma_path = self.paths.storage_root / "openwebui-data/server/vector_db"
        quarantine = Path(switch.get("quarantinePath", ""))
        switch_failures = []
        if switch.get("transactionId") != plan.transaction_id:
            switch_failures.append("transaction_id")
        if switch.get("state") != "candidate-live":
            switch_failures.append("switch_state")
        if switch.get("candidateTreeSha256") != context["chroma"].get("treeSha256"):
            switch_failures.append("candidate_receipt_hash")
        remote_bound = (binding.get("serviceId") == getattr(self, "_openwebui_service_id", None))
        if remote_bound:
            # The target model CAS legitimately changes the stopped service spec
            # after the node switch. Bind that exact change between the original
            # switch spec hash, the target-model CAS receipt, and this staged spec.
            model_switch = context.get("openwebuiModelSwitch")
            current_spec_sha = hashlib.sha256(json.dumps(
                spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            if not isinstance(model_switch, dict):
                switch_failures.append("model_switch_receipt_missing")
            else:
                if model_switch.get("serviceId") != binding["serviceId"]:
                    switch_failures.append("model_switch_service_id")
                if model_switch.get("serviceName") != service_name:
                    switch_failures.append("model_switch_service_name")
                if model_switch.get("key") != "RAG_EMBEDDING_MODEL":
                    switch_failures.append("model_switch_key")
                if model_switch.get("valueBefore") != plan.source_model:
                    switch_failures.append("model_switch_source_value")
                if model_switch.get("valueAfter") != plan.target_model:
                    switch_failures.append("model_switch_target_value")
                if model_switch.get("serviceSpecSha256Before") != switch.get("serviceSpecSha256"):
                    switch_failures.append("model_switch_before_hash")
                if model_switch.get("serviceSpecSha256After") != current_spec_sha:
                    switch_failures.append("model_switch_after_hash")
            # Bind and rehash the node-local live candidate and quarantine using
            # the receipt's original spec hash plus the current stopped spec hash.
            remote_receipt = self._switch_openwebui_vector_db_on_owner(
                plan, context, verify_switch_spec_sha256=switch.get("serviceSpecSha256"),
                verify_switch_node_spec_sha256=switch.get("nodeServiceSpecSha256"))
            if remote_receipt.get("state") != "candidate-live":
                switch_failures.append("remote_switch_state")
            if remote_receipt.get("candidateTreeSha256") != switch.get("candidateTreeSha256"):
                switch_failures.append("remote_candidate_tree_hash")
            if remote_receipt.get("sourceTreeSha256") != switch.get("sourceTreeSha256"):
                switch_failures.append("remote_source_quarantine_hash")
            if remote_receipt.get("nodeReceiptSha256") != switch.get("nodeReceiptSha256"):
                switch_failures.append("remote_node_receipt_hash")
        else:
            try:
                candidate_live_hash = _filesystem_tree_digest(chroma_path)
            except (OSError, ValueError, TypeError, ProductionPreflightError):
                candidate_live_hash = None
            if candidate_live_hash != context["chroma"].get("treeSha256"):
                switch_failures.append("candidate_live_tree_hash")
            try:
                quarantine_hash = _filesystem_tree_digest(quarantine)
            except (OSError, ValueError, TypeError, ProductionPreflightError):
                quarantine_hash = None
            if quarantine_hash != switch.get("sourceTreeSha256"):
                switch_failures.append("source_quarantine_hash")
        if len(switch_raw) > 16384:
            switch_failures.append("receipt_size")
        if switch_failures:
            raise ProductionPreflightError(
                "staged Open WebUI Chroma proof failed: " + ",".join(switch_failures))
        service_version = (service.get("Version") or {}).get("Index")
        if type(service_version) is not int or service_version < 1:
            raise ProductionPreflightError("staged Open WebUI service version is unavailable")
        return {
            "serviceName": service_name, "serviceId": service["ID"],
            "nodeId": binding["nodeId"], "imageRef": binding["image"],
            "imageId": binding["imageId"], "stopped": True, "healthVerified": False,
            "model": plan.target_model, "sourceQuarantineSha256": switch["sourceTreeSha256"],
            "candidateTreeSha256": switch["candidateTreeSha256"], "serviceVersion": service_version,
            "serviceSpecSha256": hashlib.sha256(json.dumps(spec, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest(),
            "taskSpecSha256": hashlib.sha256(json.dumps(template, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest(),
            "containerConfigSha256": hashlib.sha256(json.dumps(container_spec, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest(),
            "switchReceiptSha256": hashlib.sha256(switch_raw).hexdigest(),
        }

    def _verify_openwebui_running(self, plan: coordinator.TransitionPlan) -> dict:
        binding = getattr(self, "_openwebui_binding", None)
        context = getattr(self, "_candidate_context", None)
        if not isinstance(binding, dict) or not isinstance(context, dict):
            raise ProductionPreflightError("Open WebUI consumer proof context is unavailable")
        settings = self._load_protected()["settings"]
        service_name = f"{settings['topology']['stack']}_openwebui"
        service = _single_inspect(self.docker, "service", getattr(self, "_openwebui_service_id", ""))
        spec = service.get("Spec") or {}
        container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
        if (service.get("ID") != self._openwebui_service_id or spec.get("Name") != service_name
                or (spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != 1
                or container_spec.get("Image") != binding.get("image")):
            raise ProductionPreflightError("Open WebUI live ServiceSpec differs from its candidate binding")
        env = {}
        for value in container_spec.get("Env") or []:
            if not isinstance(value, str) or "=" not in value:
                raise ProductionPreflightError("Open WebUI live environment is malformed")
            key, item = value.split("=", 1)
            if key in env:
                raise ProductionPreflightError("Open WebUI live environment is ambiguous")
            env[key] = item
        if env.get("RAG_EMBEDDING_MODEL") != plan.target_model:
            raise ProductionPreflightError("Open WebUI is not configured for the committed target model")
        service_version = (service.get("Version") or {}).get("Index")
        if type(service_version) is not int or service_version < 1:
            raise ProductionPreflightError("Open WebUI service version is unavailable")
        mounts = container_spec.get("Mounts") or []
        data_mounts = [item for item in mounts if isinstance(item, dict)
                       and item.get("Target") == "/app/backend/data"]
        if len(data_mounts) != 1 or data_mounts[0].get("Source") != binding.get("source"):
            raise ProductionPreflightError("Open WebUI live data mount differs from its candidate binding")
        service_task, task = _running_service(self.docker, settings["topology"]["stack"], "openwebui")
        if service_task.get("ID") != service.get("ID") or task.get("NodeID") != binding.get("nodeId"):
            raise ProductionPreflightError("Open WebUI live task moved from its attested owner node")
        task_spec = task.get("Spec") or {}
        task_container_spec = task_spec.get("ContainerSpec") or {}
        if (task_container_spec.get("Image") != binding.get("image")
                or task_container_spec.get("Env") != container_spec.get("Env")):
            raise ProductionPreflightError("Open WebUI task spec differs from its live service")
        task_env = {}
        for value in task_container_spec.get("Env") or []:
            if not isinstance(value, str) or "=" not in value:
                raise ProductionPreflightError("Open WebUI task environment is malformed")
            key, item = value.split("=", 1)
            if key in task_env:
                raise ProductionPreflightError("Open WebUI task environment is ambiguous")
            task_env[key] = item
        if task_env.get("RAG_EMBEDDING_MODEL") != plan.target_model:
            raise ProductionPreflightError("Open WebUI task is not running the target RAG model")
        status = task.get("Status") or {}
        container_id = (status.get("ContainerStatus") or {}).get("ContainerID", "")
        remote_node = _local_swarm_node(self.docker) != binding.get('nodeId')
        container_config = None
        if remote_node:
            proof = self._remote_openwebui_live_identity(plan, service, task, binding, plan.target_model)
            container_config_sha = proof.get('containerConfigSha256')
            if (proof.get('healthVerified') is not True
                    or not re.fullmatch(r'[a-f0-9]{64}', str(container_config_sha or ''))):
                raise ProductionPreflightError('remote Open WebUI health or identity proof is incomplete')
        else:
            container = _single_inspect(self.docker, "container", container_id)
            labels = (container.get("Config") or {}).get("Labels") or {}
            if (container.get("Id") != container_id or container.get('Image') != binding.get('imageId')
                    or (container.get("State") or {}).get("Running") is not True
                    or labels.get("com.docker.swarm.service.id") != service.get("ID")
                    or labels.get("com.docker.swarm.task.id") != task.get("ID")):
                raise ProductionPreflightError("Open WebUI live container identity differs")
            container_config = container.get("Config") or {}
            container_env = self._strict_env(container_config, 'Open WebUI container')
            if container_env.get("RAG_EMBEDDING_MODEL") != plan.target_model:
                raise ProductionPreflightError("Open WebUI container is not running the target RAG model")
            try:
                subprocess.run([self.docker, "exec", "--user", "0:0", container_id, "python3", "-c",
                                "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=5); raise SystemExit(0 if r.status == 200 else 1)"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True)
            except (OSError, subprocess.SubprocessError) as error:
                raise ProductionPreflightError("Open WebUI live health probe failed") from error
            container_config_sha = hashlib.sha256(json.dumps(container_config, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest()
        latest_service = _single_inspect(self.docker, "service", service["ID"])
        latest_task = _single_inspect(self.docker, "task", task["ID"])
        latest_container = None if remote_node else _single_inspect(self.docker, "container", container_id)
        if (latest_service.get("ID") != service["ID"]
                or (latest_service.get("Version") or {}).get("Index") != service_version
                or (latest_service.get("Spec") or {}) != spec
                or latest_task.get("ID") != task["ID"] or latest_task.get("ServiceID") != service["ID"]
                or latest_task.get("NodeID") != binding.get("nodeId")
                or (latest_task.get("Spec") or {}) != task_spec
                or (not remote_node and (latest_container.get("Id") != container_id
                    or (latest_container.get("Config") or {}) != container_config
                    or (latest_container.get("State") or {}).get("Running") is not True))):
            raise ProductionPreflightError("Open WebUI service, task, or container changed during health proof")
        node_switch = context.get("chromaSwitch")
        if isinstance(node_switch, dict) and node_switch.get("nodeReceiptSha256"):
            switch_path = Path(context["transactionDirectory"]) / "openwebui-vector-switch.json"
            switch, switch_raw = tenant_quiesce.private_json(switch_path)
            if (len(switch_raw) > 16384 or switch != node_switch
                    or switch.get("transactionId") != plan.transaction_id
                    or switch.get("serviceId") != service.get("ID")
                    or switch.get("nodeId") != binding.get("nodeId")
                    or switch.get("imageRef") != binding.get("image")
                    or switch.get("imageId") != binding.get("imageId")
                    or switch.get("state") != "candidate-live"
                    or not re.fullmatch(r"[a-f0-9]{64}", str(switch.get("nodeReceiptSha256", "")))
                    or switch.get("candidateTreeSha256") != context["chroma"].get("treeSha256")
                    or not re.fullmatch(r"[a-f0-9]{64}", str(switch.get("sourceTreeSha256", "")))):
                raise ProductionPreflightError("node-local Open WebUI switch receipt differs from live consumer")
            return {"serviceId": service["ID"], "taskId": task["ID"], "nodeId": task["NodeID"],
                    "imageRef": binding["image"], "imageId": binding["imageId"],
                    "treeSha256": switch["candidateTreeSha256"],
                    "sourceTreeSha256": switch["sourceTreeSha256"],
                    "switchReceiptSha256": hashlib.sha256(switch_raw).hexdigest(),
                    "nodeSwitchReceiptSha256": switch["nodeReceiptSha256"],
                    "healthVerified": True, "serviceVersion": service_version,
                    "serviceSpecSha256": hashlib.sha256(json.dumps(spec, sort_keys=True,
                        separators=(",", ":")).encode()).hexdigest(),
                    "taskSpecSha256": hashlib.sha256(json.dumps(task_spec, sort_keys=True,
                        separators=(",", ":")).encode()).hexdigest(),
                    "containerConfigSha256": container_config_sha,
                    "storageProof": "node-local atomic switch receipt before service exposure",

                    "generation": plan.target_generation, "dimensions": plan.target_dimensions}
        if remote_node:
            raise ProductionBoundaryUnavailable('remote target has no verified node-local switch receipt')
        live_path = self.paths.storage_root / "openwebui-data/server/vector_db"
        if _filesystem_tree_digest(live_path) != context["chroma"].get("treeSha256"):
            raise ProductionPreflightError("Open WebUI live Chroma candidate tree changed")
        switch_path = Path(context["transactionDirectory"]) / "openwebui-vector-switch.json"
        switch, switch_raw = tenant_quiesce.private_json(switch_path)
        if (switch.get("transactionId") != plan.transaction_id or switch.get("state") != "candidate-live"
                or switch.get("candidateTreeSha256") != context["chroma"].get("treeSha256")
                or len(switch_raw) > 16384):
            raise ProductionPreflightError("Open WebUI durable Chroma switch receipt differs")
        quarantine = Path(switch.get("quarantinePath", ""))
        if _filesystem_tree_digest(quarantine) != switch.get("sourceTreeSha256"):
            raise ProductionPreflightError("Open WebUI source Chroma quarantine is unavailable")
        return {"serviceId": service["ID"], "taskId": task["ID"], "nodeId": task["NodeID"],
                "imageRef": binding["image"], "imageId": binding["imageId"],
                "treeSha256": context["chroma"]["treeSha256"],
                "sourceTreeSha256": switch["sourceTreeSha256"],
                "switchReceiptSha256": hashlib.sha256(switch_raw).hexdigest(),
                "healthVerified": True,

                "generation": plan.target_generation, "dimensions": plan.target_dimensions,
                "serviceVersion": service_version,
                "serviceSpecSha256": hashlib.sha256(json.dumps(spec, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest(),
                "taskSpecSha256": hashlib.sha256(json.dumps(task_spec, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest(),
                "containerConfigSha256": hashlib.sha256(json.dumps(container_config, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest()}

    def _run_memorydb_readonly_proof(self, plan: coordinator.TransitionPlan, owner: str,
                                    *, node_id: str, index_digest: str, rows: int | None,
                                    index_name: str | None = None,
                                    dimensions: int | None = None,
                                    persist_receipt: bool = True) -> dict:
        """Search an exact owner index through pinned MemoryDB on a read-only mount."""
        _require_local_consumer_node(self.docker, node_id)
        settings = self._load_protected()["settings"]
        image = settings.get("embeddingVerifierImageId", "")
        db_name = index_name or ("lancedb-" + plan.target_generation[:16])
        dimensions = plan.target_dimensions if dimensions is None else dimensions
        if (not re.fullmatch(r"sha256:[a-f0-9]{64}", str(image))
                or not re.fullmatch(r"[a-z0-9]{25}", node_id)
                or not re.fullmatch(r"[a-f0-9]{64}", index_digest)
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", db_name) or db_name in (".", "..")
                or type(dimensions) is not int or not 1 <= dimensions <= 65536
                or (rows is not None and (type(rows) is not int or not 0 <= rows <= 100000))):
            raise ProductionPreflightError("owner MemoryDB proof binding is invalid")
        request = self._owner_requests_cache[owner]
        data_root = tenant_reconcile.absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot")
        memory_root = data_root / f"tenant-{owner}" / "gateway/.openclaw/memory"
        actual_digest = tenant_quiesce.source_index_digest(data_root, request, db_name)
        if not tenant_quiesce.source_index_matches(index_digest, actual_digest):
            raise ProductionPreflightError("owner candidate index changed before MemoryDB search")
        absent_digests = {tenant_quiesce.ABSENT_MEMORY_INDEX_SHA256, tenant_quiesce.ABSENT_INDEX_SHA256}
        if index_digest in absent_digests:
            # There is no LanceDB instance to mount or query. This proof is
            # limited to the source side; it never authenticates an absent
            # target as a newly built empty candidate.
            if (index_name is None or dimensions != plan.source_dimensions
                    or db_name == 'lancedb-' + plan.target_generation[:16] or rows not in (None, 0)):
                raise ProductionPreflightError('absent owner index is not a verified source')
            return {'version': 1, 'transactionId': plan.transaction_id, 'tenantId': owner,
                    'indexTreeSha256': index_digest, 'pluginVersion': OPENCLAW_MEMORY_PLUGIN_VERSION,
                    'dimensions': dimensions, 'rowCount': 0, 'agentCount': 0,
                    'resultIdsSha256': hashlib.sha256(b'[]').hexdigest(),
                    'nodeId': node_id, 'sourceAbsent': True}
        service_name = f"ai-stand-embed-index-{plan.transaction_id[:12]}-{owner[:12]}"
        labels = ["--label", f"ai-stand.embedding-transaction={plan.transaction_id}",
                  "--label", "ai-stand.embedding-purpose=memorydb-readonly", "--label",
                  f"ai-stand.embedding-owner={owner}"]
        self._cleanup_stale_owner_readonly_networks(plan, owner)
        if self._docker_exists("service", service_name):
            raise ProductionPreflightError("owner MemoryDB verifier job already exists")
        network_name, network_id = self._create_owner_verifier_network(plan, owner, candidate=False)
        command = ["service", "create", "--name", service_name, "--detach=true", "--mode", "replicated-job",
                   "--replicas", "1", "--restart-condition", "none", "--constraint", f"node.id=={node_id}",
                   "--no-resolve-image", "--user", "10000:20000", "--read-only", "--cap-drop", "ALL",
                   "--no-healthcheck", "--network", network_name,
                   "--mount", f"type=bind,source={memory_root},target=/memory,readonly",
                   "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=67108864,tmpfs-mode=1777",
                   *labels, "--entrypoint", "node", image, "/opt/ai-stand-verifier/lancedb-verify.mjs",
                   "--memorydb-readonly", "/opt/ai-stand-verifier/projects", OPENCLAW_MEMORY_PLUGIN_VERSION,
                   "/memory/" + db_name, str(dimensions), "auto" if rows is None else str(rows)]
        service_id = ""
        attested = False
        try:
            service_id = _docker_output(self.docker, *command).decode("ascii", "strict").strip()
            if not re.fullmatch(r"[a-z0-9]{25}", service_id):
                raise ProductionPreflightError("owner MemoryDB verifier service ID is invalid")
            task_id, task = self._wait_job_task(service_id, node_id,
                                                 heartbeat=lambda: self._source_lease_heartbeat(plan))
            service = _single_inspect(self.docker, "service", service_id)
            spec = service.get("Spec") or {}
            task_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
            expected_args = command[command.index(image) + 1:]
            mounts = task_spec.get("Mounts") or []
            networks = (spec.get("TaskTemplate") or {}).get("Networks") or []
            log = _docker_output(self.docker, "service", "logs", "--raw", "--no-trunc", service_id)
            prefix = b"AI_STAND_MEMORYDB_READONLY="
            lines = [line[len(prefix):] for line in log.splitlines() if line.startswith(prefix)]
            if len(lines) != 1:
                raise ProductionPreflightError("owner MemoryDB read-only search receipt is missing or ambiguous")
            try:
                proof = json.loads(lines[0])
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                raise ProductionPreflightError("owner MemoryDB read-only search receipt is invalid") from error
            proof_rows = proof.get("rowCount")
            if type(proof_rows) is not int or not 0 <= proof_rows <= 100000:
                raise ProductionPreflightError("owner MemoryDB row count is invalid")
            if rows is None:
                rows = proof_rows
            expected = {"version": 1, "pluginVersion": OPENCLAW_MEMORY_PLUGIN_VERSION, "dimensions": dimensions,
                        "rowCount": rows, "agentCount": proof.get("agentCount"),
                        "resultIdsSha256": proof.get("resultIdsSha256")}
            if (proof != expected or not re.fullmatch(r"[0-9a-f]{64}", str(proof.get("resultIdsSha256", "")))
                    or type(proof.get("agentCount")) is not int
                    or (rows == 0 and proof["agentCount"] != 1)
                    or (rows > 0 and not 1 <= proof["agentCount"] <= rows)
                    or task.get("ID") != task_id or task.get("ServiceID") != service_id
                    or task.get("NodeID") != node_id or task.get("DesiredState") != "complete"
                    or (task.get("Status") or {}).get("State") != "complete"
                    or task_spec.get("Image") != image or task_spec.get("Command") != ["node"]
                    or task_spec.get("Args") != expected_args or task_spec.get("User") != "10000:20000"
                    or task_spec.get("ReadOnly") is not True or task_spec.get("Env")
                    or task_spec.get("Secrets") or task_spec.get("Configs") or task_spec.get("CapabilityAdd")
                    or set(task_spec.get("CapabilityDrop") or []) not in ({"ALL"}, {"CAP_ALL"})
                    or len(mounts) != 2 or not isinstance(mounts[0], dict) or not isinstance(mounts[1], dict)
                    or (mounts[0].get("Type"), mounts[0].get("Source"), mounts[0].get("Target"),
                        mounts[0].get("ReadOnly")) != ("bind", str(memory_root), "/memory", True)
                    or (mounts[1].get("Type"), mounts[1].get("Target")) != ("tmpfs", "/tmp")
                    or len(networks) != 1 or networks[0].get("Target") != network_id
                    or (spec.get("Labels") or {}).get("ai-stand.embedding-owner") != owner
                    or (spec.get("Labels") or {}).get("ai-stand.embedding-purpose") != "memorydb-readonly"
                    or (spec.get("EndpointSpec") or {}).get("Ports")):
                raise ProductionPreflightError("owner MemoryDB verifier task or read-only mount differs")
            container_id = ((task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID", "")
            container = _single_inspect(self.docker, "container", container_id)
            container_labels = (container.get("Config") or {}).get("Labels") or {}
            if (container.get("Id") != container_id or container.get("Image") != image
                    or (container.get("State") or {}).get("Running") is not False
                    or (container.get("State") or {}).get("ExitCode") != 0
                    or container_labels.get("com.docker.swarm.service.id") != service_id
                    or container_labels.get("com.docker.swarm.task.id") != task_id):
                raise ProductionPreflightError("owner MemoryDB verifier container identity differs")
            if tenant_quiesce.source_index_digest(data_root, request, db_name) != index_digest:
                raise ProductionPreflightError("owner index changed during MemoryDB read-only search")
            receipt = {"version": 1, "transactionId": plan.transaction_id, "tenantId": owner,
                       "indexTreeSha256": index_digest, "pluginVersion": OPENCLAW_MEMORY_PLUGIN_VERSION,
                       "dimensions": dimensions, "rowCount": rows,
                       "agentCount": proof["agentCount"], "resultIdsSha256": proof["resultIdsSha256"],
                       "serviceId": service_id, "taskId": task_id, "nodeId": node_id,
                       "imageId": image}
            if persist_receipt:
                transaction_dir = Path(self._candidate_context["transactionDirectory"])
                receipt_path = transaction_dir / f"{owner}-memorydb-readonly.json"
                raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
                tenant_reconcile.atomic_write(receipt_path, raw, mode=0o600, parent_mode=0o700)
                attested = True
                return {**receipt, "receiptPath": str(receipt_path),
                        "receiptSha256": hashlib.sha256(raw).hexdigest()}
            attested = True
            return receipt
        finally:
            try:
                if service_id:
                    self._remove_exact_job('service', service_name, service_id, labels)
            finally:
                # A failed create may leave no service ID at all. In either
                # case attempt removal only of this transaction-owned network;
                # Docker refuses removal if an uncertain task still uses it.
                self._remove_owner_verifier_network(plan, owner, network_name, network_id)

    def reopen_target_routes(self, plan: coordinator.TransitionPlan,
                             candidate: coordinator.CandidateReceipt) -> None:
        """Replace temporary owner credentials with normal target access before ingress opens."""
        if self.cycle_lock_fd is None:
            raise ProductionBoundaryUnavailable("target route activation requires the inherited owner-cycle lock")
        state = self._load_protected()
        if set(getattr(self, "_owner_requests_cache", {})) != set(plan.owner_ids):
            self._owner_requests_cache = self._owner_requests(plan)
        active_plan = desired.plan(
            state["active"].get("applied"), state["profile"]["instances"], state["catalog"])
        target_rows = [item for item in active_plan.get("inference", [])
                       if isinstance(item, dict) and item.get("role") == "embedding"]
        target_record = state.get("target")
        if (len(target_rows) != 1 or target_rows[0].get("artifact") != plan.target_model
                or not isinstance(target_record, dict)
                or target_record.get("modelId") != plan.target_model
                or target_record.get("dimensions") != plan.target_dimensions
                or target_record.get("generation") != plan.target_generation):
            raise ProductionPreflightError("target active bundle is not committed before route activation")
        for owner in plan.owner_ids:
            self._prepare_owner_target_active(plan, owner)
        self._run_owner_reconcile(plan)
        settings = state["settings"]
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        owner_fence = tenant_reconcile.read_owner_write_fence(manifest)
        if (not isinstance(owner_fence, dict) or owner_fence.get("purpose") != "embedding-transition"
                or owner_fence.get("transactionId") != plan.transaction_id
                or owner_fence.get("sourceGeneration") != plan.source_generation
                or owner_fence.get("targetGeneration") != plan.target_generation):
            raise ProductionPreflightError("owner-write fence is not bound to the target route transition")
        owner_permit_nonce = owner_fence["nonce"]
        for owner in plan.owner_ids:
            request = self._owner_requests_cache[owner]
            record = self._candidate_context["ownerRecords"][owner]
            receipt, raw = tenant_quiesce.private_json(Path(record["receiptPath"]), record["receiptSha256"])
            if (receipt != record["receipt"] or hashlib.sha256(raw).hexdigest() != record["receiptSha256"]):
                raise ProductionPreflightError("target-active owner receipt changed before readiness proof")
            runtime = {"dbPath": "/home/ai/.openclaw/memory/lancedb-" + plan.target_generation[:16],
                       "model": plan.target_model, "dimensions": plan.target_dimensions, "secretId": None}
            tenant_quiesce._verify_reopen_gateway(self.docker, settings, request, runtime)
            secret_id, secret_name, node_id = self._owner_active_secret(request)
            inference = self._run_owner_embedding_probe(
                plan, owner, model=plan.target_model, dimensions=plan.target_dimensions,
                secret_id=secret_id, secret_name=secret_name, token_sha256=None,
                phase="active-target", node_id=node_id)
            if inference.get("authenticatedInference") is not True:
                raise ProductionPreflightError("ordinary owner target inference did not verify")
            self._revoke_owner_runtime_secret(plan, owner)
            self._cleanup_owner_candidate_verifier(plan, owner, receipt, record)
        webui_name = f"{settings['topology']['stack']}_openwebui"
        webui_service = _single_inspect(self.docker, "service", self._openwebui_service_id)
        webui_spec = webui_service.get("Spec") or {}
        if ((webui_service.get("ID") != self._openwebui_service_id)
                or (webui_spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != 0):
            raise ProductionPreflightError("Open WebUI must remain stopped until the target bundle is committed")
        _docker_control(self.docker, "service", "scale", "--detach=true", f"{webui_name}=1")
        self._verify_openwebui_running(plan)
        # Route helper repeats Authentik, service, image, task, node and health
        # checks under the inherited cycle lock before clearing each marker.
        for owner in plan.owner_ids:
            request = self._owner_requests_cache[owner]
            runtime = {"dbPath": "/home/ai/.openclaw/memory/lancedb-" + plan.target_generation[:16],
                       "model": plan.target_model, "dimensions": plan.target_dimensions, "secretId": None}
            tenant_quiesce.remove_transition_marker_and_reopen_route(
                self.docker, self.paths.settings, request, runtime, cycle_lock_fd=self.cycle_lock_fd,
                transition_id=plan.transaction_id, owner_permit_nonce=owner_permit_nonce)

    def verify_target_routes(self, plan: coordinator.TransitionPlan,
                             candidate: coordinator.CandidateReceipt) -> coordinator.RouteVerification:
        state = self._load_protected()
        settings = state["settings"]
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        _raw, gateways, ready = refresh_routes.read_route(
            route, settings.get("routeLeaseSeconds", 120), int(time.time()))
        owners = self._owner_requests_cache if set(getattr(self, "_owner_requests_cache", {})) == set(plan.owner_ids) \
            else self._owner_requests(plan)
        for owner, request in owners.items():
            if gateways.get(request["authentikUid"]) != (f"gateway-{owner}:18789", owner) \
                    or request["authentikUid"] not in ready:
                raise ProductionPreflightError("target owner route is not active and ready")
            marker = manifest.parent / "embedding-transitions" / f"{owner}.json"
            if marker.exists() or marker.is_symlink():
                raise ProductionPreflightError("target owner transition marker remains after route activation")
            runtime = {"dbPath": "/home/ai/.openclaw/memory/lancedb-" + plan.target_generation[:16],
                       "model": plan.target_model, "dimensions": plan.target_dimensions, "secretId": None}
            tenant_quiesce._verify_reopen_gateway(self.docker, settings, request, runtime)
        webui = self._verify_openwebui_running(plan)
        active_plan = desired.plan(
            state["active"].get("applied"), state["profile"]["instances"], state["catalog"])
        target_rows = [item for item in active_plan.get("inference", [])
                       if isinstance(item, dict) and item.get("role") == "embedding"]
        target_record = state.get("target")
        if (len(target_rows) != 1 or target_rows[0].get("artifact") != plan.target_model
                or not isinstance(target_record, dict)
                or target_record.get("modelId") != plan.target_model
                or target_record.get("dimensions") != plan.target_dimensions
                or target_record.get("generation") != plan.target_generation):
            raise ProductionPreflightError("active bundle does not retain the target embedding")
        return coordinator.RouteVerification(
            generation=plan.target_generation, owner_ids=plan.owner_ids,
            owner_routes_match=True, openwebui_route_matches=True, no_stale_target_routes=True)

    def complete_transition_fence(self, plan: coordinator.TransitionPlan) -> None:
        """Publish durable terminal proof, then retire exact permits and fences."""
        if self.cycle_lock_fd is None:
            raise ProductionBoundaryUnavailable("terminal fence repair requires the inherited cycle lock")
        state = self._load_protected()
        route = tenant_reconcile.absolute_path(state["settings"]["storage"]["routeMap"],
                                               "storage.routeMap")
        cycle_fd = embedding_phase.locked_cycle(
            Path(os.environ.get("OPENCLAW_CYCLE_LOCK", "")), inherited_fd=self.cycle_lock_fd)
        try:
            journal = self.journal_for(plan, create_directory=False).read()
            restored_plan = coordinator._restore_plan(journal.get("plan"))
            if (journal.get("phase") not in ("complete", "rolled_back") or restored_plan != plan
                    or not isinstance(journal.get("history"), list)
                    or len(journal["history"]) < 2
                    or journal["history"][-2] != ("verifying_target_routes"
                                                   if journal["phase"] == "complete"
                                                   else "verifying_source_routes")
                    or (journal["phase"] == "complete" and journal.get("candidate") is None)
                    or (journal["phase"] == "rolled_back" and journal.get("failure") is not None)):
                raise ProductionBoundaryUnavailable("owner fence cannot clear before exact terminal route proof")
            source_state = None
            if journal["phase"] == "rolled_back":
                # Rebuild source-side receipts from the current running
                # consumers before publishing/retiring the terminal fence.
                # This mode checks readability and source dimensions while
                # preserving legitimate post-reopen user writes.
                self._verify_terminal_transition_locked(plan, journal)
                source_state = self._attest_authoritative_source_state(plan, journal)
            terminal = self._publish_embedding_terminal_receipt(
                plan, journal, route, phase=journal["phase"], source_state=source_state)
            manifest = tenant_reconcile.absolute_path(state["settings"]["storage"]["manifest"],
                                                      "storage.manifest")
            marker = tenant_reconcile.read_owner_write_fence(manifest)
            if not isinstance(marker, dict):
                # A prior attempt may have cleared this after publishing the
                # exact receipt. Only finish clearing the route fence below.
                marker = None
            if marker is not None:
                if (marker.get("purpose") != "embedding-transition"
                        or marker.get("transactionId") != plan.transaction_id
                        or marker.get("sourceGeneration") != plan.source_generation
                        or marker.get("targetGeneration") != plan.target_generation):
                    raise ProductionPreflightError("ai02 owner-write marker differs from terminal transition")
                nonce = marker["nonce"]
                with tenant_reconcile.owner_write_lock(manifest, permit_nonce=nonce):
                    latest = tenant_reconcile.read_owner_write_fence(manifest)
                    if latest != marker:
                        raise ProductionPreflightError("ai02 owner-write marker changed before terminal release")
                    if marker.get("casPermitSha") is not None:
                        permit_rows = _docker_lines(self.docker, "config", "ls", "--filter",
                            "label=ai-stand.embedding-cas-permit=true", "--format", "{{json .}}")
                        matching = []
                        for row in permit_rows:
                            if not isinstance(row, dict) or not re.fullmatch(r"[a-z0-9]{25}",
                                                                             str(row.get("ID", ""))):
                                raise ProductionPreflightError("manager CAS permit inventory is ambiguous")
                            config = _single_inspect(self.docker, "config", row["ID"])
                            labels = (config.get("Spec") or {}).get("Labels") or {}
                            if labels.get("ai-stand.embedding-cas-permit.transaction-id") == plan.transaction_id:
                                matching.append(config)
                        if len(matching) > 1:
                            raise ProductionPreflightError("multiple CAS permits exist for the terminal transaction")
                        if matching:
                            spec = matching[0].get("Spec") or {}
                            try:
                                permit_raw = base64.b64decode(spec.get("Data", ""), validate=True)
                                permit_value = json.loads(permit_raw)
                            except (ValueError, TypeError, UnicodeError) as error:
                                raise ProductionPreflightError("CAS permit is unreadable at terminal release") from error
                            if (hashlib.sha256(permit_raw).hexdigest() != marker["casPermitSha"]
                                    or permit_value.get("transactionId") != plan.transaction_id
                                    or permit_value.get("ownerFenceNonce") != nonce
                                    or permit_value.get("sourceReceiptSha256") != marker["sourceReceiptSha"]):
                                raise ProductionPreflightError("CAS permit does not match the fenced owner receipt")
                            permit_id = matching[0].get("ID")
                            _docker_control(self.docker, "config", "rm", permit_id)
                            try:
                                _single_inspect(self.docker, "config", permit_id)
                            except ProductionPreflightError:
                                pass
                            else:
                                raise ProductionBoundaryUnavailable("manager CAS permit removal is unconfirmed")
                    else:
                        permit_rows = _docker_lines(self.docker, "config", "ls", "--filter",
                            "label=ai-stand.embedding-cas-permit=true", "--format", "{{json .}}")
                        for row in permit_rows:
                            if not isinstance(row, dict) or not re.fullmatch(r"[a-z0-9]{25}",
                                                                             str(row.get("ID", ""))):
                                raise ProductionPreflightError("manager CAS permit inventory is ambiguous")
                            config = _single_inspect(self.docker, "config", row["ID"])
                            labels = (config.get("Spec") or {}).get("Labels") or {}
                            if labels.get("ai-stand.embedding-cas-permit.transaction-id") == plan.transaction_id:
                                raise ProductionBoundaryUnavailable(
                                    "unbound CAS permit exists for terminal transaction")
                    if journal["phase"] == "rolled_back":
                        current_source = self._attest_authoritative_source_state(plan, journal)
                        if current_source["stateHash"] != source_state["stateHash"]:
                            raise ProductionBoundaryUnavailable(
                                "authoritative source bundle changed during terminal rollback release")
                    tenant_reconcile.clear_embedding_owner_write_fence_locked(
                        manifest, nonce=nonce, source_receipt_sha=marker["sourceReceiptSha"],
                        cas_permit_sha=marker.get("casPermitSha"),
                        terminal_receipt_sha=terminal["sha256"],
                        expected_terminal_receipt_sha=terminal["sha256"])
            with tenant_reconcile.owner_write_lock(route):
                tenant_reconcile.clear_embedding_transition_fence(route, plan.transaction_id)
            self._release_terminal_shared_operation_lock(plan, journal)
        finally:
            os.close(cycle_fd)

    def _attest_authoritative_source_state(self, plan: coordinator.TransitionPlan,
                                           journal: dict) -> dict:
        """Require the signed ai01 read-only relay to still show the source active."""
        relay_raw = os.environ.get("OPENCLAW_MODEL_READY_RELAY_URL", "").strip()
        key_raw = os.environ.get("OPENCLAW_MODEL_READY_KEY", "").strip()
        if not relay_raw or not key_raw:
            raise ProductionBoundaryUnavailable("authoritative source-state relay is unavailable")
        from urllib.parse import urlsplit, urlunsplit
        parsed = urlsplit(relay_raw)
        state_url = urlunsplit((parsed.scheme, parsed.netloc, "/v1/chat-state", "", ""))
        from ready_relay import fetch_chat_state, read_relay_key
        payload = fetch_chat_state(state_url, read_relay_key(Path(key_raw)),
                                   MODEL_CATALOG / "catalog.lock.json", timeout=10)
        lease = journal.get("candidateLease")
        source = lease.get("source") if isinstance(lease, dict) else None
        if (not isinstance(source, dict)
                or source.get("generation") != plan.source_generation
                or not isinstance(lease.get("activeGeneration"), str)):
            raise ProductionPreflightError("rollback journal has no immutable source model binding")
        # The transition plan's sourceGeneration identifies the embedding
        # runtime. The manager's activeGeneration identifies the whole applied
        # bundle; attest them separately instead of comparing the two values.
        active = payload.get("active") if isinstance(payload, dict) else None
        active_generation = (active.get("ready", {}).get("generation")
                             if isinstance(active, dict) else None)
        if active_generation != lease.get("activeGeneration"):
            raise ProductionBoundaryUnavailable("authoritative ai01 bundle is not on the rollback source")
        if source.get("generation") != plan.source_generation:
            raise ProductionPreflightError("rollback source model generation differs from the transition plan")
        from active_bundle import validate_bundle
        catalog = json.loads((MODEL_CATALOG / "catalog.lock.json").read_bytes())
        applied, _ready_models = validate_bundle(
            active, payload["profile"], catalog, payload["pins"], payload["budgets"], int(time.time()))
        source_rows = [item for item in applied.get("inference", [])
                       if isinstance(item, dict) and item.get("role") == "embedding"]
        if (len(source_rows) != 1
                or source_rows[0].get("artifact") != source["modelId"]
                or source_rows[0].get("sha256") != source["modelSha256"]
                or source.get("generation") != plan.source_generation):
            raise ProductionBoundaryUnavailable("authoritative source embedding binding differs")
        return {"activeGeneration": active_generation, "stateHash": payload["stateHash"],
                "generatedAt": payload["generatedAt"], "expiresAt": payload["expiresAt"]}

    def _publish_embedding_terminal_receipt(self, plan: coordinator.TransitionPlan,
                                            journal: dict, route: Path, *,
                                            phase: str = "complete", source_state: dict | None = None) -> dict:
        """Create or recover the immutable manager-visible terminal receipt.

        Receipt creation is idempotent for an identical completed journal and
        refuses collisions or drift. It contains generation/hash metadata only.
        """
        lease = journal.get("candidateLease")
        if not isinstance(lease, dict):
            raise ProductionPreflightError("terminal journal has no immutable candidate lease")
        identity = {key: lease[key] for key in
                    ("activeGeneration", "desiredGeneration", "source", "candidate")}
        completed_at = int(time.time())
        candidate_config = importlib.import_module("embedding_candidate_config")
        if candidate_config._candidate_identity(lease, now=completed_at) != identity:
            raise ProductionPreflightError("terminal candidate identity is invalid")
        journal_path = self.journal_for(plan, create_directory=False).path
        journal_raw = journal_path.read_bytes()
        if json.loads(journal_raw) != journal:
            raise ProductionBoundaryUnavailable("transition journal changed during terminal receipt creation")
        route_raw = route.read_bytes()
        if phase == 'rolled_back':
            state_for_retry = self._load_protected()
            retry_manifest = tenant_reconcile.absolute_path(
                state_for_retry['settings']['storage']['manifest'], 'storage.manifest')
            if tenant_reconcile.read_owner_write_fence(retry_manifest) is None:
                stored = self._read_rollback_terminal_source_proof(plan, journal)
                source_path = journal_path.with_name(f'{plan.transaction_id}.source-receipt.json')
                _source, source_raw = tenant_quiesce.private_json(source_path)
                if hashlib.sha256(source_raw).hexdigest() != stored['sourceReceiptSha256']:
                    raise ProductionPreflightError('rollback terminal source receipt changed after fence release')
                current_fence = tenant_reconcile.read_embedding_transition_fence(route)
                if current_fence is not None and current_fence.get('transactionId') != plan.transaction_id:
                    raise ProductionBoundaryUnavailable('rollback route fence belongs to another transaction')
                return {'id': stored['terminalConfigId'], 'name':
                        f"ai-stand-embedding-terminal-{plan.transaction_id}-{stored['terminalReceiptSha256'][:8]}",
                        'sha256': stored['terminalReceiptSha256'], 'raw': stored['terminalRaw'],
                        'payload': stored['terminalPayload'], 'labels': {}}
        if phase == "complete":
            transaction_dir = Path(self._candidate_context["transactionDirectory"])
            proof_path = transaction_dir / "consumer-proof.json"
            proof_raw = proof_path.read_bytes()
            proof = json.loads(proof_raw)
            if (proof.get("transactionId") != plan.transaction_id
                    or proof.get("targetGeneration") != plan.target_generation):
                raise ProductionPreflightError("consumer proof does not match terminal transition")
            proof_sha = hashlib.sha256(proof_raw).hexdigest()
        elif phase == "rolled_back":
            if (not isinstance(source_state, dict)
                    or source_state.get("activeGeneration") != lease.get("activeGeneration")
                    or not re.fullmatch(r"[a-f0-9]{64}", str(source_state.get("stateHash", "")))):
                raise ProductionBoundaryUnavailable("source terminal receipt lacks authoritative active proof")
            state = self._load_protected()
            manifest = tenant_reconcile.absolute_path(state["settings"]["storage"]["manifest"],
                                                      "storage.manifest")
            owner_marker = tenant_reconcile.read_owner_write_fence(manifest)
            source_receipt_path = self.journal_for(plan, create_directory=False).path.with_name(
                f"{plan.transaction_id}.source-receipt.json")
            source_record, source_raw = tenant_quiesce.private_json(source_receipt_path)
            source_receipt_sha = hashlib.sha256(source_raw).hexdigest()
            if (not isinstance(owner_marker, dict)
                    or owner_marker.get("transactionId") != plan.transaction_id
                    or owner_marker.get("sourceReceiptSha") != source_receipt_sha
                    or source_record.get("transactionId") != plan.transaction_id
                    or source_record.get("sourceGeneration") != plan.source_generation):
                raise ProductionPreflightError("source terminal receipt differs from the owner fence")
            lease_seconds = state["settings"].get("routeLeaseSeconds", 120)
            _route_raw, gateways, ready = refresh_routes.read_route(route, lease_seconds, int(time.time()))
            requests = getattr(self, "_owner_requests_cache", None) or self._owner_requests(plan)
            for owner in plan.owner_ids:
                item = source_record.get("owners", {}).get(owner)
                request = requests.get(owner)
                if not isinstance(item, dict) or not isinstance(request, dict):
                    raise ProductionBoundaryUnavailable("source terminal receipt lacks an owner binding")
                route_ready = request.get("authentikUid") in ready
                route_binding = gateways.get(request.get("authentikUid"))
                if (route_binding != (f"gateway-{owner}:18789", owner) or not route_ready):
                    raise ProductionBoundaryUnavailable(
                        f"source terminal route map is not open for the owner "
                        f"(binding={'matched' if route_binding == (f'gateway-{owner}:18789', owner) else 'mismatch'}, "
                        f"ready={route_ready})")
                if (manifest.parent / "embedding-transitions" / f"{owner}.json").exists():
                    raise ProductionBoundaryUnavailable("source terminal owner marker is still installed")
            self._verify_openwebui_source_running(plan)
            proof_sha = hashlib.sha256(json.dumps({
                "sourceReceiptSha256": source_receipt_sha,
                "authoritativeStateHash": source_state["stateHash"],
                "routeMapSha256": hashlib.sha256(route_raw).hexdigest(),
            }, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
        else:
            raise ProductionPreflightError("terminal receipt phase is invalid")
        route_proof = hashlib.sha256(json.dumps({
            "routeMapSha256": hashlib.sha256(route_raw).hexdigest(),
            "consumerProofSha256": proof_sha,
        }, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
        payload = {
            "version": 1, "phase": phase, "transactionId": plan.transaction_id,
            "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
            "candidateIdentity": identity, "journalRevision": journal["revision"],
            "journalSha256": hashlib.sha256(journal_raw).hexdigest(),
            "routeProofSha256": route_proof, "completedAt": completed_at,
        }
        raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        if len(raw) > 16384:
            raise ProductionPreflightError("terminal receipt exceeds the protected Config size limit")
        payload_sha = hashlib.sha256(raw).hexdigest()
        identity_sha = hashlib.sha256(json.dumps(identity, sort_keys=True,
                                                 separators=(",", ":")).encode("ascii")).hexdigest()
        name = f"ai-stand-embedding-terminal-{plan.transaction_id}-{payload_sha[:8]}"
        labels = {
            "ai-stand.embedding-terminal": "true",
            "ai-stand.embedding-terminal.transaction-id": plan.transaction_id,
            "ai-stand.embedding-terminal.source-generation": plan.source_generation,
            "ai-stand.embedding-terminal.target-generation": plan.target_generation,
            "ai-stand.embedding-terminal.candidate-identity-sha256": identity_sha,
        }
        rows = _docker_lines(self.docker, "config", "ls", "--filter",
                            "label=ai-stand.embedding-terminal=true", "--format", "{{json .}}")
        matches = []
        for row in rows:
            if not isinstance(row, dict) or not re.fullmatch(r"[a-z0-9]{25}", str(row.get("ID", ""))):
                raise ProductionPreflightError("terminal receipt inventory is ambiguous")
            config = _single_inspect(self.docker, "config", row["ID"])
            spec = config.get("Spec") or {}
            config_labels = spec.get("Labels") or {}
            if config_labels.get("ai-stand.embedding-terminal.transaction-id") == plan.transaction_id:
                matches.append(config)
        if len(matches) > 1:
            raise ProductionPreflightError("multiple terminal receipts exist for this transaction")
        if matches:
            config = matches[0]
            spec = config.get("Spec") or {}
            try:
                stored = base64.b64decode(spec.get("Data", ""), validate=True)
                stored_payload = json.loads(stored)
            except (ValueError, TypeError) as error:
                raise ProductionPreflightError("existing terminal receipt is unreadable") from error
            mismatch_fields = [key for key, value in payload.items()
                               if key != "completedAt" and stored_payload.get(key) != value]
            if not mismatch_fields and type(stored_payload.get("completedAt")) is int:
                # A retry after terminal commit has no new completion event.
                # Reuse the durable completion time so the deterministic
                # receipt remains byte-identical across recovery.
                payload["completedAt"] = stored_payload["completedAt"]
                raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
                payload_sha = hashlib.sha256(raw).hexdigest()
                name = f"ai-stand-embedding-terminal-{plan.transaction_id}-{payload_sha[:8]}"
            if (config.get("ID") is None or spec.get("Name") != name
                    or spec.get("Labels") != labels or stored != raw):
                raise ProductionPreflightError("existing terminal receipt conflicts with the verified journal: "
                                               + ",".join(mismatch_fields or ["name-or-bytes"]))
            receipt_id = config["ID"]
        else:
            output = _docker_output(self.docker, "config", "create",
                *sum((["--label", f"{key}={value}"] for key, value in labels.items()), []),
                name, "-", input_bytes=raw)
            receipt_id = output.decode("ascii").strip()
            if not re.fullmatch(r"[a-z0-9]{25}", receipt_id):
                raise ProductionBoundaryUnavailable("Swarm did not return the terminal receipt identity")
            config = _single_inspect(self.docker, "config", receipt_id)
            spec = config.get("Spec") or {}
            try:
                stored = base64.b64decode(spec.get("Data", ""), validate=True)
            except (ValueError, TypeError) as error:
                raise ProductionPreflightError("published terminal receipt cannot be read back") from error
            if (config.get("ID") != receipt_id or spec.get("Name") != name
                    or spec.get("Labels") != labels or stored != raw):
                raise ProductionPreflightError("published terminal receipt differs from the journal")
        current_fence = tenant_reconcile.read_embedding_transition_fence(route)
        if (hashlib.sha256(journal_path.read_bytes()).hexdigest() != payload["journalSha256"]
                or (current_fence is None and not matches)
                or (current_fence is not None
                    and current_fence.get("transactionId") != plan.transaction_id)):
            raise ProductionBoundaryUnavailable("journal or route fence changed before terminal receipt publication")
        if phase == 'rolled_back':
            source_proof = {'version': 2, 'transactionId': plan.transaction_id,
                            'sourceReceiptSha256': source_receipt_sha,
                            'authoritativeStateHash': source_state['stateHash'],
                            'routeMapSha256': hashlib.sha256(route_raw).hexdigest(),
                            'journalSha256': payload['journalSha256'], 'terminalConfigId': receipt_id,
                            'terminalReceiptSha256': payload_sha}
            proof_path = journal_path.with_name(f'{plan.transaction_id}.terminal-source-proof.json')
            if proof_path.exists() or proof_path.is_symlink():
                existing, _proof_raw = tenant_quiesce.private_json(proof_path)
                if existing != source_proof:
                    raise ProductionPreflightError('durable rollback terminal source proof differs')
            else:
                tenant_reconcile.atomic_write(proof_path,
                    (json.dumps(source_proof, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii'),
                    mode=0o600, parent_mode=0o700)
        return {"id": receipt_id, "name": name, "sha256": payload_sha,
                "raw": raw, "payload": payload, "labels": labels}

    def verify_terminal_transition(self, plan: coordinator.TransitionPlan, record: dict) -> None:
        """Rebuild durable proofs and re-attest consumers before terminal fence repair."""
        if self.cycle_lock_fd is None:
            raise ProductionBoundaryUnavailable("terminal re-attestation requires the inherited cycle lock")
        cycle_fd = embedding_phase.locked_cycle(
            Path(os.environ.get("OPENCLAW_CYCLE_LOCK", "")), inherited_fd=self.cycle_lock_fd)
        try:
            self._verify_terminal_transition_locked(plan, record)
        finally:
            os.close(cycle_fd)

    def _restore_openwebui_terminal_binding(self, plan: coordinator.TransitionPlan) -> None:
        """Rebuild exact live WebUI identity after process restart from durable receipts."""
        state = self._load_protected()
        settings = state["settings"]
        transaction_dir = (self.paths.storage_root / "ai-stand-data" / "openclaw-tenants"
                           / "embedding-backups" / "openwebui" / plan.transaction_id)
        aggregate_path = transaction_dir / "backup-receipt.json"
        aggregate, _aggregate_raw = tenant_quiesce.private_json(aggregate_path)
        chroma_path = transaction_dir / "chroma-candidate-receipt.json"
        chroma_receipt, chroma_raw = tenant_quiesce.private_json(chroma_path)
        binding = aggregate.get("openwebui") if isinstance(aggregate, dict) else None
        mismatches = []
        if not isinstance(binding, dict):
            mismatches.append("openwebui")
        else:
            if aggregate.get("transactionId") != plan.transaction_id:
                mismatches.append("aggregate.transactionId")
            for receipt_key, binding_key in (("transactionId", None), ("nodeId", "sourceNodeId"),
                                             ("imageId", "imageId")):
                if receipt_key == "transactionId":
                    differs = chroma_receipt.get(receipt_key) != plan.transaction_id
                else:
                    differs = chroma_receipt.get(receipt_key) != binding.get(binding_key)
                if differs:
                    mismatches.append(f"chroma.{receipt_key}")
            if len(chroma_raw) > 1024 * 1024:
                mismatches.append("chroma.size")
        if (not isinstance(binding, dict) or aggregate.get("transactionId") != plan.transaction_id
                or chroma_receipt.get("transactionId") != plan.transaction_id
                or chroma_receipt.get("nodeId") != binding.get("sourceNodeId")
                or chroma_receipt.get("imageId") != binding.get("imageId")
                or len(chroma_raw) > 1024 * 1024):
            raise ProductionPreflightError("terminal Open WebUI and Chroma receipts do not share identity: "
                                           + ",".join(mismatches))
        service_id = binding.get("sourceServiceId")
        image_ref, image_id = chroma_receipt.get("imageRef"), binding.get("imageId")
        data_source = binding.get("dataMountSource")
        if (not re.fullmatch(r"[a-z0-9]{25}", str(service_id or ""))
                or not re.fullmatch(r"[a-z0-9]{25}", str(binding.get("sourceNodeId", "")))
                or not chroma_node._pinned_image_reference(image_ref)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(image_id or ""))
                or not isinstance(data_source, str) or not Path(data_source).is_absolute()):
            raise ProductionPreflightError("terminal WebUI receipt lacks a pinned node-local binding")
        service = _single_inspect(self.docker, "service", service_id)
        spec = service.get("Spec") or {}
        name = f"{settings['topology']['stack']}_openwebui"
        container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
        mounts = [item for item in container_spec.get("Mounts") or []
                  if isinstance(item, dict) and item.get("Target") == "/app/backend/data"]
        task_rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--filter",
                                  "desired-state=running", "--quiet", service_id)
        if (service.get("ID") != service_id or spec.get("Name") != name
                or spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 1
                or container_spec.get("Image") != image_ref or len(mounts) != 1
                or mounts[0].get("Type") != "bind" or mounts[0].get("Source") != data_source
                or len(task_rows) != 1):
            raise ProductionPreflightError("terminal Open WebUI service or data bind differs from its receipts")
        task = _single_inspect(self.docker, "task", task_rows[0].get("ID", ""))
        status = task.get("Status") or {}
        container_id = (status.get("ContainerStatus") or {}).get("ContainerID", "")
        if (task.get("ID") != task_rows[0].get("ID") or task.get("ServiceID") != service_id
                or task.get("NodeID") != binding["sourceNodeId"] or task.get("DesiredState") != "running"
                or status.get("State") != "running"):
            raise ProductionPreflightError("terminal Open WebUI task no longer runs on its bound node")
        task_container = (task.get("Spec") or {}).get("ContainerSpec") or {}
        task_env = task_container.get("Env") or []
        if task_container.get("Image") != image_ref or task_env != (container_spec.get("Env") or []):
            raise ProductionPreflightError("terminal Open WebUI task spec differs from its service")
        env = {}
        for value in task_env:
            if not isinstance(value, str) or "=" not in value:
                raise ProductionPreflightError("terminal Open WebUI task environment is malformed")
            key, item = value.split("=", 1)
            if key in env:
                raise ProductionPreflightError("terminal Open WebUI task environment is ambiguous")
            env[key] = item
        if env.get("RAG_EMBEDDING_MODEL") != plan.target_model:
            raise ProductionPreflightError("terminal Open WebUI task does not use the target RAG model")
        if _local_swarm_node(self.docker) != binding['sourceNodeId']:
            live_binding = {'serviceId': service_id, 'serviceName': name, 'nodeId': binding['sourceNodeId'],
                            'image': image_ref, 'imageId': image_id, 'source': data_source}
            proof = self._remote_openwebui_live_identity(plan, service, task, live_binding, plan.target_model)
            env_sha = hashlib.sha256(json.dumps(task_env, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            if proof.get('containerEnvSha256') != env_sha:
                raise ProductionPreflightError('terminal remote WebUI container environment differs from its task')
        else:
            container = _single_inspect(self.docker, "container", container_id)
            container_config = container.get("Config") or {}
            labels = container_config.get("Labels") or {}
            if (container.get("Id") != container_id or container.get("Image") != image_id
                    or (container.get("State") or {}).get("Running") is not True
                    or labels.get("com.docker.swarm.service.id") != service_id
                    or labels.get("com.docker.swarm.task.id") != task.get("ID")
                    or container_config.get("Env") != task_env):
                raise ProductionPreflightError("terminal Open WebUI container identity differs from its task")
            image = _single_inspect(self.docker, "image", image_ref)
            image_refs = image.get("RepoDigests") if "@" in image_ref else image.get("RepoTags")
            if (image.get("Id") != image_id or image_ref not in (image_refs or [])):
                raise ProductionPreflightError("terminal Open WebUI image reference is not bound to its config ID")
        self._openwebui_service_id = service_id
        self._openwebui_binding = {
            "serviceId": service_id, "serviceName": name, "taskId": task["ID"],
            "nodeId": task["NodeID"], "image": image_ref, "imageId": image_id,
            "source": data_source, "serviceSpecSha256": hashlib.sha256(json.dumps(
                spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "imageSourceSha256": hashlib.sha256(image_ref.encode()).hexdigest(),
        }

    def _verify_terminal_transition_locked(self, plan: coordinator.TransitionPlan, record: dict) -> None:
        if not isinstance(record, dict) or record.get("phase") not in ("complete", "rolled_back"):
            raise ProductionPreflightError("terminal embedding journal phase is invalid")
        candidate_lease = record.get("candidateLease")
        if not isinstance(candidate_lease, dict):
            raise ProductionPreflightError("terminal transition lacks its protected candidate snapshot")
        self._recovery_candidate_snapshot = candidate_lease
        state = self._load_protected()
        backup_record, candidate_record = record.get("backup"), record.get("candidate")
        if record["phase"] == "rolled_back" and backup_record is None:
            history = record.get("history")
            no_storage_switch = (isinstance(history, list) and "quiescing" in history
                and not any(item in history for item in ("backing_up", "backed_up", "building_candidates",
                    "candidates_built", "verifying_candidates", "candidates_verified",
                    "switching_consumers", "consumers_switched", "verifying_consumers",
                    "consumers_verified", "committing_active", "active_committed")))
            snapshot = coordinator._restore_snapshot(record.get("snapshot"))
            if (not no_storage_switch or snapshot != coordinator.ActiveSnapshot(
                    plan.source_generation, plan.source_model, plan.source_dimensions, plan.owner_ids)):
                raise ProductionPreflightError("early rollback history does not prove an untouched source")
            self.verify_unmutated_source(plan, snapshot, require_quiesced=False)
            self.verify_source(plan, snapshot)
            self.verify_source_routes(plan, snapshot)
            return
        if backup_record is None:
            raise ProductionPreflightError("terminal transition lacks the durable source backup receipt")
        backup = coordinator._restore_backup(backup_record)
        if record["phase"] == "complete":
            if candidate_record is None:
                raise ProductionPreflightError("completed transition lacks its candidate receipt")
            candidate = coordinator._restore_candidate(candidate_record)
            coordinator._validate_backup(plan, backup)
            coordinator._validate_candidate(plan, backup, candidate)
            self._restore_openwebui_terminal_binding(plan)
            # Consumers may already be running after durable exposure. Do not
            # demand that they stop again to repair a terminal fence; retain
            # the same immutable source/candidate checks and require the
            # transaction fence while those checks run. Any index/tree drift
            # fails closed and leaves data untouched for manual recovery.
            self._terminal_attestation = True
            try:
                self.verify_candidates(plan, backup, candidate, require_quiesced=False)
            finally:
                self._terminal_attestation = False
            context = self._candidate_context
            for owner in plan.owner_ids:
                owner_record = context["ownerRecords"][owner]
                request = self._owner_requests_cache[owner]
                runtime = {"dbPath": "/home/ai/.openclaw/memory/lancedb-" + plan.target_generation[:16],
                           "model": plan.target_model, "dimensions": plan.target_dimensions, "secretId": None}
                tenant_quiesce._verify_reopen_gateway(self.docker, state["settings"], request, runtime)
                secret_id, secret_name, node_id = self._owner_active_secret(request)
                inference = self._run_owner_embedding_probe(
                    plan, owner, model=plan.target_model, dimensions=plan.target_dimensions,
                    secret_id=secret_id, secret_name=secret_name, token_sha256=None,
                    phase="active-target", node_id=node_id)
                memorydb = self._run_memorydb_readonly_proof(
                    plan, owner, node_id=owner_record["ownerNodeId"],
                    index_digest=owner_record["targetIndexTreeSha256"],
                    rows=owner_record["receipt"]["rows"])
                if (inference.get("authenticatedInference") is not True
                        or memorydb.get("indexTreeSha256") != owner_record["targetIndexTreeSha256"]
                        or memorydb.get("dimensions") != plan.target_dimensions):
                    raise ProductionPreflightError("terminal target consumer re-attestation failed")
            self._verify_openwebui_running(plan)
            self.verify_target_routes(plan, candidate)
            return

        snapshot = coordinator._restore_snapshot(record.get("snapshot"))
        if snapshot != coordinator.ActiveSnapshot(plan.source_generation, plan.source_model,
                                                  plan.source_dimensions, plan.owner_ids):
            raise ProductionPreflightError("terminal source snapshot differs from the rollback plan")
        self._source_terminal_attestation = True
        aggregate, archive_path = self._read_durable_backup(plan, backup)
        requests = self._owner_requests(plan)
        restored = {}
        for owner in plan.owner_ids:
            item = next((row for row in aggregate["owners"] if row.get("tenantId") == owner), None)
            if not isinstance(item, dict):
                raise ProductionPreflightError("terminal source owner backup receipt is missing")
            receipt_path = Path(item["receipt"])
            receipt, raw = tenant_quiesce.private_json(receipt_path)
            if (hashlib.sha256(raw).hexdigest() != item.get("receiptSha256")
                    or receipt.get("tenantId") != owner
                    or receipt.get("sourceIndexTreeSha256") != item.get("sourceIndexTreeSha256")):
                raise ProductionPreflightError("terminal source owner receipt changed")
            request = requests[owner]
            current_digest = tenant_quiesce.source_index_digest(
                tenant_reconcile.absolute_path(state["settings"]["storage"]["dataRoot"],
                                               "storage.dataRoot"),
                request, receipt["sourcePath"])
            memorydb = self._run_memorydb_readonly_proof(
                plan, owner, node_id=self._owner_gateway_nodes[owner], index_digest=current_digest,
                rows=None, index_name=receipt["sourcePath"], dimensions=plan.source_dimensions,
                persist_receipt=False)
            if (memorydb.get("indexTreeSha256") != current_digest
                    or memorydb.get("dimensions") != plan.source_dimensions):
                raise ProductionPreflightError("terminal source owner index is not readable at source dimensions")
            secret_id, secret_name, node_id = self._owner_active_secret(request)
            inference = self._run_owner_embedding_probe(
                plan, owner, model=plan.source_model, dimensions=plan.source_dimensions,
                secret_id=secret_id, secret_name=secret_name, token_sha256=None,
                phase="active-source", node_id=node_id)
            if inference.get("authenticatedInference") is not True:
                raise ProductionPreflightError("terminal source owner inference did not verify")
            restored[owner] = {"request": request, "sourcePath": receipt["sourcePath"],
                               "dbPath": "/home/ai/.openclaw/memory/" + receipt["sourcePath"],
                               "sourceIndexTreeSha256": current_digest, "rows": None}
        chroma_receipt = aggregate["chroma"]
        source_webui = getattr(self, "_terminal_source_webui_readback", None)
        if not isinstance(source_webui, dict):
            raise ProductionPreflightError("terminal source WebUI readback is unavailable")
        self._source_restore_context = restored
        self._source_chroma_restore = {
            "verified": True, "archiveSha256": aggregate["archiveSha256"],
            "databaseSha256": aggregate["databaseSha256"],
            "chromaInventorySha256": chroma_receipt["inventorySha256"],
            "collections": chroma_receipt["collections"], "records": chroma_receipt["records"],
            "liveInventorySha256": source_webui["liveInventorySha256"],
            "sourceTreeSha256": source_webui["liveInventorySha256"],
        }
        self.verify_source_routes(plan, snapshot)

    def verify_source(self, plan: coordinator.TransitionPlan,
                      snapshot: coordinator.ActiveSnapshot) -> coordinator.ConsumerVerification:
        if snapshot != coordinator.ActiveSnapshot(plan.source_generation, plan.source_model,
                                                  plan.source_dimensions, plan.owner_ids):
            raise ProductionPreflightError("source verification snapshot differs from transition")
        restored = getattr(self, "_source_restore_context", None)
        if not isinstance(restored, dict) or set(restored) != set(plan.owner_ids):
            raise ProductionPreflightError("source verification lacks restored owner receipts")
        owner_nodes = getattr(self, '_owner_gateway_nodes', None)
        if not isinstance(owner_nodes, dict) or set(owner_nodes) != set(plan.owner_ids):
            raise ProductionPreflightError('source verification lacks complete owner node inventory')
        for owner in plan.owner_ids:
            _require_local_consumer_node(self.docker, owner_nodes[owner])
        state = self._load_protected()
        settings = state["settings"]
        for owner in plan.owner_ids:
            record = restored[owner]
            digest = tenant_quiesce.source_index_digest(
                tenant_reconcile.absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot"),
                record["request"], record["sourcePath"])
            if not tenant_quiesce.source_index_matches(record["sourceIndexTreeSha256"], digest):
                raise ProductionPreflightError("restored source owner index changed before proof")
            memorydb = self._run_memorydb_readonly_proof(
                plan, owner, node_id=self._owner_gateway_nodes[owner], index_digest=digest,
                rows=record["rows"], index_name=record["sourcePath"], dimensions=plan.source_dimensions)
            if (memorydb.get("indexTreeSha256") != digest
                    or memorydb.get("dimensions") != plan.source_dimensions):
                raise ProductionPreflightError("pinned source MemoryDB search did not verify the restored index")
            secret_id, secret_name, node_id = self._owner_active_secret(record["request"], require_running=False)
            inference = self._run_owner_embedding_probe(
                plan, owner, model=plan.source_model, dimensions=plan.source_dimensions,
                secret_id=secret_id, secret_name=secret_name, token_sha256=None,
                phase="active-source", node_id=node_id)
            if inference.get("authenticatedInference") is not True:
                raise ProductionPreflightError("owner source embedding inference did not verify")

        chroma = getattr(self, "_source_chroma_restore", None)
        if not isinstance(chroma, dict) or chroma.get("verified") is not True:
            raise ProductionPreflightError("restored source Chroma tree is not attested")
        if isinstance(chroma.get("archiveSha256"), str):
            if (not isinstance(chroma.get("databaseSha256"), str)
                    or not isinstance(chroma.get("chromaInventorySha256"), str)
                    or type(chroma.get("collections")) is not int
                    or type(chroma.get("records")) is not int):
                raise ProductionPreflightError("source Chroma restore receipt is incomplete")
            # Open WebUI's bind belongs to its pinned owner node, not this
            # reconcile node. Re-run the idempotent, node-local restore verifier
            # while all writers remain stopped; never hash a manager-local path
            # as evidence for another node's live index.
            source_readback = self._run_openwebui_node_readback(plan, {
                "action": "restore-from-backup",
                "archiveRelativePath": f".ai-stand-embedding/{plan.transaction_id}/backup/{plan.transaction_id}.tar",
                "scratchRelativePath": f".ai-stand-embedding/{plan.transaction_id}/readback-work",
                "archiveSha256": chroma["archiveSha256"],
                "databaseSha256": chroma["databaseSha256"],
                "chromaInventorySha256": chroma["chromaInventorySha256"],
                "sourceTreeSha256": chroma["sourceTreeSha256"],
                "collections": chroma["collections"], "records": chroma["records"],
                "exposurePossible": False,
            })
            if (source_readback.get("state") != "source-restored"
                    or source_readback.get("verified") is not True
                    or source_readback.get("sourceTreeSha256") != chroma["sourceTreeSha256"]):
                raise ProductionPreflightError("node-local Open WebUI source Chroma readback differs")
            chroma["receiptSha256"] = source_readback.get("receiptSha256")
        else:
            # No backup exists for a failure before mutation began. In that
            # path verify_unmutated_source recorded the live source tree and
            # owner proof; this check is intentionally read-only.
            state = self._load_protected()
            webui = _single_inspect(self.docker, "service", self._openwebui_service_id)
            webui_spec = webui.get("Spec") or {}
            webui_container = (webui_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
            rag_model = next((value.split("=", 1)[1] for value in webui_container.get("Env") or []
                              if isinstance(value, str) and value.startswith("RAG_EMBEDDING_MODEL=")), None)
            binding = self._openwebui_binding
            if _local_swarm_node(self.docker) != binding['nodeId']:
                replicas = 1 if getattr(self, '_unmutated_source_running', False) else 0
                source_digest = self._remote_openwebui_source_tree(plan, webui, binding, replicas)
            else:
                live_path = self.paths.storage_root / "openwebui-data/server/vector_db"
                source_digest = _filesystem_tree_digest(live_path)
            if rag_model != plan.source_model or source_digest != chroma.get("sourceTreeSha256"):
                raise ProductionPreflightError("stopped Open WebUI source model or Chroma tree differs")
        proof_result = coordinator.ConsumerVerification(
            generation=plan.source_generation, model=plan.source_model,
            dimensions=plan.source_dimensions, owner_ids=plan.owner_ids,
            gateways_ready=True, openwebui_ready=True, authenticated_embedding_inference=True,
            permissions_current=True, consumer_configs_match=True)
        self._last_source_verification = proof_result
        return proof_result

    def _verify_openwebui_source_running(self, plan: coordinator.TransitionPlan) -> dict:
        settings = self._load_protected()["settings"]
        service = _single_inspect(self.docker, "service", self._openwebui_service_id)
        spec = service.get("Spec") or {}
        container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
        env = {}
        for value in container_spec.get("Env") or []:
            if not isinstance(value, str) or "=" not in value:
                raise ProductionPreflightError("source Open WebUI environment is malformed")
            key, item = value.split("=", 1)
            if key in env:
                raise ProductionPreflightError("source Open WebUI environment is ambiguous")
            env[key] = item
        if (spec.get("Name") != f"{settings['topology']['stack']}_openwebui"
                or (spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != 1
                or container_spec.get("Image") != self._openwebui_binding["image"]
                or env.get("RAG_EMBEDDING_MODEL") != plan.source_model):
            raise ProductionPreflightError("Open WebUI is not configured for the restored source")
        source = self._source_chroma_restore
        live_path = self.paths.storage_root / "openwebui-data/server/vector_db"
        source_terminal = getattr(self, "_source_terminal_attestation", False)
        remote_node = _local_swarm_node(self.docker) != self._openwebui_binding["nodeId"]
        if not source_terminal:
            source_tree = (self._remote_openwebui_source_tree(plan, service, self._openwebui_binding, 1)
                           if remote_node else _filesystem_tree_digest(live_path))
            if source_tree != source["sourceTreeSha256"]:
                raise ProductionPreflightError("live Open WebUI source Chroma tree changed")
        if source_terminal:
            proof = getattr(self, "_terminal_source_webui_readback", None)
            if (not isinstance(proof, dict)
                    or proof.get("sourceGeneration") != plan.source_generation
                    or proof.get("sourceModel") != plan.source_model
                    or proof.get("dimensions") not in (None, plan.source_dimensions)
                    or proof.get("archiveSha256") != source.get("archiveSha256")
                    or proof.get("sourceInventorySha256") != source.get("chromaInventorySha256")):
                raise ProductionPreflightError("live source WebUI readback is not bound to terminal receipts")
        service_task, task = _running_service(self.docker, settings["topology"]["stack"], "openwebui")
        if (service_task.get("ID") != service.get("ID") or task.get("NodeID") != self._openwebui_binding["nodeId"]
                or (task.get("Spec") or {}).get("ContainerSpec", {}).get("Env") != container_spec.get("Env")):
            raise ProductionPreflightError("source Open WebUI task differs from its ServiceSpec")
        container_id = ((task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID", "")
        if remote_node:
            proof = self._remote_openwebui_live_identity(plan, service, task, self._openwebui_binding,
                                                         plan.source_model)
            if proof.get("healthVerified") is not True:
                raise ProductionPreflightError("remote source Open WebUI health proof is incomplete")
        else:
            container = _single_inspect(self.docker, "container", container_id)
            labels = (container.get("Config") or {}).get("Labels") or {}
            container_env = (container.get("Config") or {}).get("Env") or []
            if (container.get("Id") != container_id
                    or container.get("Image") != self._openwebui_binding["imageId"]
                    or (container.get("State") or {}).get("Running") is not True
                    or labels.get("com.docker.swarm.service.id") != service.get("ID")
                    or labels.get("com.docker.swarm.task.id") != task.get("ID")
                    or not any(value == "RAG_EMBEDDING_MODEL=" + plan.source_model for value in container_env)):
                raise ProductionPreflightError("source Open WebUI container identity or model differs")
            try:
                subprocess.run([self.docker, "exec", "--user", "0:0", container_id, "python3", "-c",
                                "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=5); raise SystemExit(0 if r.status == 200 else 1)"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True)
            except (OSError, subprocess.SubprocessError) as error:
                raise ProductionPreflightError("source Open WebUI health probe failed") from error
        return {"serviceId": service["ID"], "taskId": task["ID"], "nodeId": task["NodeID"],
                "healthVerified": True,
                "treeSha256": (self._terminal_source_webui_readback["liveInventorySha256"]
                               if source_terminal else source["sourceTreeSha256"])}

    def reopen_source_routes(self, plan: coordinator.TransitionPlan,
                             snapshot: coordinator.ActiveSnapshot) -> None:
        if self.cycle_lock_fd is None:
            raise ProductionBoundaryUnavailable("source route activation requires the inherited owner-cycle lock")
        restored = getattr(self, "_source_restore_context", None)
        if not isinstance(restored, dict) or set(restored) != set(plan.owner_ids):
            raise ProductionPreflightError("source route activation lacks verified restoration context")
        self._run_owner_reconcile(plan)
        settings = self._load_protected()["settings"]
        for owner in plan.owner_ids:
            record = restored[owner]
            request = record["request"]
            runtime = {"dbPath": record["dbPath"], "model": plan.source_model,
                       "dimensions": plan.source_dimensions, "secretId": None}
            tenant_quiesce._verify_reopen_gateway(self.docker, settings, request, runtime)
            secret_id, secret_name, node_id = self._owner_active_secret(request)
            inference = self._run_owner_embedding_probe(
                plan, owner, model=plan.source_model, dimensions=plan.source_dimensions,
                secret_id=secret_id, secret_name=secret_name, token_sha256=None,
                phase="active-source", node_id=node_id)
            if inference.get("authenticatedInference") is not True:
                raise ProductionPreflightError("running owner source inference did not verify")
        webui_name = f"{settings['topology']['stack']}_openwebui"
        _docker_control(self.docker, "service", "scale", "--detach=true", f"{webui_name}=1")
        self._verify_openwebui_source_running(plan)
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        owner_fence = tenant_reconcile.read_owner_write_fence(manifest)
        if (not isinstance(owner_fence, dict) or owner_fence.get("purpose") != "embedding-transition"
                or owner_fence.get("transactionId") != plan.transaction_id
                or owner_fence.get("sourceGeneration") != plan.source_generation
                or owner_fence.get("targetGeneration") != plan.target_generation):
            raise ProductionPreflightError("owner-write fence is not bound to the source route transition")
        owner_permit_nonce = owner_fence["nonce"]
        for owner in plan.owner_ids:
            record = restored[owner]
            tenant_quiesce.remove_transition_marker_and_reopen_route(
                self.docker, self.paths.settings, record["request"],
                {"dbPath": record["dbPath"], "model": plan.source_model,
                 "dimensions": plan.source_dimensions, "secretId": None},
                cycle_lock_fd=self.cycle_lock_fd, transition_id=plan.transaction_id,
                owner_permit_nonce=owner_permit_nonce)

    def verify_source_routes(self, plan: coordinator.TransitionPlan,
                             snapshot: coordinator.ActiveSnapshot) -> coordinator.RouteVerification:
        settings = self._load_protected()["settings"]
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        _raw, gateways, ready = refresh_routes.read_route(
            route, settings.get("routeLeaseSeconds", 120), int(time.time()))
        restored = getattr(self, "_source_restore_context", None)
        if not isinstance(restored, dict) or set(restored) != set(plan.owner_ids):
            raise ProductionPreflightError("source route verification lacks owner proofs")
        for owner in plan.owner_ids:
            request = restored[owner]["request"]
            if (gateways.get(request["authentikUid"]) != (f"gateway-{owner}:18789", owner)
                    or request["authentikUid"] not in ready
                    or (manifest.parent / "embedding-transitions" / f"{owner}.json").exists()):
                raise ProductionPreflightError("source owner route is not active and ready")
            tenant_quiesce._verify_reopen_gateway(
                self.docker, settings, request,
                {"dbPath": restored[owner]["dbPath"], "model": plan.source_model,
                 "dimensions": plan.source_dimensions, "secretId": None})
        self._verify_openwebui_source_running(plan)
        return coordinator.RouteVerification(
            generation=plan.source_generation, owner_ids=plan.owner_ids,
            owner_routes_match=True, openwebui_route_matches=True, no_stale_target_routes=True)

    def _run_owner_embedding_probe(self, plan: coordinator.TransitionPlan, owner: str, *,
                                   model: str, dimensions: int, secret_id: str, secret_name: str,
                                   token_sha256: str | None, phase: str,
                                   node_id: str | None = None) -> dict:
        """Probe Agentgateway with one owner-scoped token on a pinned job.

        This proves the token can request the exact model and dimensions. It
        does not claim that OpenClaw itself queried the owner's LanceDB index.
        """
        binding = getattr(self, "_openwebui_binding", None)
        if (not isinstance(binding, dict)
                or not re.fullmatch(r"[a-z0-9]{25}", str(binding.get("nodeId", "")))
                or (phase in ("target", "source")
                    and not re.fullmatch(r"[a-f0-9]{64}", str(token_sha256 or "")))
                or (phase in ("active-target", "active-source") and token_sha256 is not None)
                or phase not in ("target", "source", "active-target", "active-source")):
            raise ProductionPreflightError("owner inference probe lacks a pinned image or credential binding")
        probe_node_id = node_id or binding["nodeId"]
        if not re.fullmatch(r"[a-z0-9]{25}", str(probe_node_id)):
            raise ProductionPreflightError("owner inference probe node is invalid")
        state = self._load_protected()
        settings = state["settings"]
        # Probe uses only the standard library; do not depend on the much
        # larger WebUI image being installed on each owner's node.
        worker_image = self._local_reconcile_worker_image(settings['topology']['stack'])
        if probe_node_id != _local_swarm_node(self.docker):
            raise ProductionBoundaryUnavailable('remote owner inference job requires node-local attestation')
        network_name = f"ai-om-{owner}"
        network = _single_inspect(self.docker, "network", network_name)
        network_id = network.get("Id")
        labels = network.get("Labels") or {}
        if (not isinstance(network_id, str) or not re.fullmatch(r"[a-z0-9]{25}", network_id)
                or network.get("Name") != network_name or network.get("Driver") != "overlay"
                or network.get("Scope") != "swarm" or network.get("Attachable") is not False
                or network.get("Internal") is not False
                or str((network.get("Options") or {}).get("encrypted", "")).lower() != "true"
                or labels != {"ai-stand.openclaw-tenant": "true",
                              "ai-stand.openclaw-tenant-id": owner,
                              "ai-stand.openclaw-network-purpose": "model"}):
            raise ProductionPreflightError("owner model network identity differs")
        secret = _single_inspect(self.docker, "secret", secret_id)
        secret_labels = (secret.get("Spec") or {}).get("Labels") or {}
        if phase in ("active-target", "active-source"):
            secret_ok = (secret.get("ID") == secret_id
                         and (secret.get("Spec") or {}).get("Name") == secret_name
                         and secret_labels.get("ai-stand.openclaw-managed") == "true"
                         and secret_labels.get("ai-stand.openclaw-secret-kind") == "model-access"
                         and secret_labels.get("ai-stand.openclaw-tenant-id") == owner
                         and re.fullmatch(r"ai-oc-model-" + owner + r"-[0-9a-f]{16}", secret_name) is not None)
        else:
            secret_ok = (secret.get("ID") == secret_id
                         and (secret.get("Spec") or {}).get("Name") == secret_name
                         and secret_labels.get("ai-stand.migration-owner") == owner
                         and secret_labels.get("ai-stand.migration-generation") == plan.target_generation
                         and secret_labels.get("ai-stand.migration-purpose") == "runtime")
        if not secret_ok:
            raise ProductionPreflightError("owner inference probe Secret is not runtime-authorized")
        script = Path(__file__).with_name("chroma_reindex.py")
        script_bytes = script.read_bytes()
        script_sha = hashlib.sha256(script_bytes).hexdigest()
        if len(script_bytes) > 512 * 1024 or script.is_symlink():
            raise ProductionPreflightError("owner inference probe source is unsafe")
        service_name = f"ai-stand-embed-probe-{plan.transaction_id[:12]}-{owner[:12]}"
        config_name = f"ai-stand-embed-probe-{plan.transaction_id[:12]}-{owner[:12]}-script"
        labels_args = ["--label", f"ai-stand.embedding-transaction={plan.transaction_id}",
                       "--label", f"ai-stand.embedding-purpose={phase}-owner-inference-probe",
                       "--label", f"ai-stand.embedding-owner={owner}"]
        if self._docker_exists("service", service_name) or self._docker_exists("config", config_name):
            raise ProductionPreflightError("owner inference probe job already exists; inspect journal recovery")
        config_id = self._create_config(config_name, labels_args, script_bytes)
        command = ["service", "create", "--name", service_name, "--detach=true", "--mode", "replicated-job",
                   "--replicas", "1", "--restart-condition", "none", "--constraint",
                   f"node.id=={probe_node_id}", "--no-resolve-image", "--user", "0:0", "--read-only",
                   "--cap-drop", "ALL", "--no-healthcheck", "--network", network_name,
                   "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=67108864,tmpfs-mode=1777",
                   "--config", f"source={config_name},target=/run/configs/chroma_reindex.py,mode=0444",
                   "--secret", f"source={secret_name},target=embedding-token,uid=0,gid=0,mode=0400",
                   *labels_args, "--entrypoint", "/usr/bin/python3", worker_image,
                   "/run/configs/chroma_reindex.py", "probe", "--token-file", "/run/secrets/embedding-token",
                   "--model", model, "--dimensions", str(dimensions)]
        job_attested = False
        try:
            service_id = _docker_output(self.docker, *command).decode("ascii", "strict").strip()
            if not re.fullmatch(r"[a-z0-9]{25}", service_id):
                raise ProductionPreflightError("owner inference probe service identity is invalid")
            task_id, task = self._wait_job_task(service_id, probe_node_id)
            status = task.get("Status") or {}
            container_id = (status.get("ContainerStatus") or {}).get("ContainerID", "")
            container = _single_inspect(self.docker, "container", container_id)
            service = _single_inspect(self.docker, "service", service_id)
            spec = service.get("Spec") or {}
            container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
            expected_args = command[command.index(worker_image) + 1:]
            task_networks = (spec.get("TaskTemplate") or {}).get("Networks") or []
            secret_refs = container_spec.get("Secrets") or []
            config_refs = container_spec.get("Configs") or []
            log = _docker_output(self.docker, "service", "logs", "--raw", "--no-trunc", service_id)
            prefix = b"AI_STAND_EMBEDDING_PROBE="
            proofs = [line[len(prefix):] for line in log.splitlines() if line.startswith(prefix)]
            if len(proofs) != 1:
                raise ProductionPreflightError("owner embedding inference proof is missing or ambiguous")
            try:
                proof = json.loads(proofs[0])
            except (ValueError, UnicodeError) as error:
                raise ProductionPreflightError("owner embedding inference proof is invalid") from error
            expected_proof = {"version": 1, "model": model, "dimensions": dimensions,
                              "authenticatedInference": True}
            if (proof != expected_proof or task.get("ID") != task_id or task.get("ServiceID") != service_id
                    or task.get("NodeID") != probe_node_id or task.get("DesiredState") != "complete"
                    or (status.get("State") or "") != "complete"
                    or (task.get("Spec") or {}).get("ContainerSpec", {}).get("Image") != worker_image
                    or container.get("Id") != container_id or container.get("Image") != worker_image
                    or (container.get("State") or {}).get("ExitCode") != 0
                    or container_spec.get("Image") != worker_image
                    or container_spec.get("Command") != ["/usr/bin/python3"] or container_spec.get("Args") != expected_args
                    or container_spec.get("User") != "0:0" or container_spec.get("ReadOnly") is not True
                    or container_spec.get("Env") or container_spec.get("CapabilityAdd")
                    or set(container_spec.get("CapabilityDrop") or []) not in ({"ALL"}, {"CAP_ALL"})
                    or len(container_spec.get("Mounts") or []) != 1
                    or not isinstance(container_spec["Mounts"][0], dict)
                    or (container_spec["Mounts"][0].get("Type"), container_spec["Mounts"][0].get("Target"))
                       != ("tmpfs", "/tmp")
                    or len(task_networks) != 1 or task_networks[0].get("Target") != network_id
                    or len(secret_refs) != 1 or secret_refs[0].get("SecretID") != secret_id
                    or (secret_refs[0].get("File") or {}).get("Name") != "embedding-token"
                    or str((secret_refs[0].get("File") or {}).get("UID")) != "0"
                    or str((secret_refs[0].get("File") or {}).get("GID")) != "0"
                    or (secret_refs[0].get("File") or {}).get("Mode") != 0o400
                    or len(config_refs) != 1 or config_refs[0].get("ConfigID") != config_id
                    or (config_refs[0].get("File") or {}).get("Name") != "/run/configs/chroma_reindex.py"
                    or (spec.get("Mode") or {}).get("ReplicatedJob", {}).get("TotalCompletions") != 1
                    or (spec.get("Mode") or {}).get("ReplicatedJob", {}).get("MaxConcurrent") != 1
                    or (spec.get("TaskTemplate") or {}).get("Placement", {}).get("Constraints")
                       != [f"node.id=={probe_node_id}"]
                    or (spec.get("TaskTemplate") or {}).get("RestartPolicy", {}).get("Condition") != "none"
                    or any((spec.get("Labels") or {}).get(key) != value for key, value in (
                        ("ai-stand.embedding-transaction", plan.transaction_id),
                        ("ai-stand.embedding-purpose", f"{phase}-owner-inference-probe"),
                        ("ai-stand.embedding-owner", owner)))
                    or (spec.get("EndpointSpec") or {}).get("Ports")):
                raise ProductionPreflightError("owner inference job identity or sandbox differs")
            config = _single_inspect(self.docker, "config", config_id)
            config_spec = config.get("Spec") or {}
            if (config.get("ID") != config_id or config_spec.get("Name") != config_name
                    or hashlib.sha256(base64.b64decode(config_spec.get("Data", ""), validate=True)).hexdigest()
                       != script_sha
                    or any((config_spec.get("Labels") or {}).get(key) != value for key, value in (
                        ("ai-stand.embedding-transaction", plan.transaction_id),
                        ("ai-stand.embedding-purpose", f"{phase}-owner-inference-probe"),
                        ("ai-stand.embedding-owner", owner)))):
                raise ProductionPreflightError("owner inference job script config differs")
            transaction_dir = Path(context.get("transactionDirectory", "")) if isinstance(
                (context := getattr(self, "_candidate_context", None)), dict) else None
            if transaction_dir is None or not transaction_dir.is_absolute():
                raise ProductionPreflightError("owner inference job has no durable transaction directory")
            proof_record = {"version": 1, "transactionId": plan.transaction_id, "tenantId": owner,
                            "phase": phase, "model": model, "dimensions": dimensions,
                            "tokenSha256": token_sha256, "serviceId": service_id, "taskId": task_id,
                            "nodeId": probe_node_id, "imageId": worker_image,
                            "networkId": network_id, "scriptSha256": script_sha}
            proof_path = transaction_dir / f"{phase}-owner-inference-{owner}.json"
            tenant_reconcile.atomic_write(
                proof_path, (json.dumps(proof_record, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                mode=0o600, parent_mode=0o700)
            job_attested = True
            return {**proof, "tokenSha256": token_sha256, "receiptPath": str(proof_path),
                    "receiptSha256": hashlib.sha256(
                        (json.dumps(proof_record, sort_keys=True, separators=(",", ":")) + "\n").encode()
                    ).hexdigest()}
        finally:
            if job_attested:
                self._remove_exact_job("service", service_name, service_id, labels_args)
                self._remove_exact_config(config_name, config_id, script_sha)

    def verify_unmutated_source(self, plan: coordinator.TransitionPlan,
                                snapshot: coordinator.ActiveSnapshot, *,
                                require_quiesced: bool = True) -> None:
        """Prove in-place source state after a quiesce/backup failure only.

        The coordinator calls this only when the durable history contains no
        candidate build or consumer switch. It never copies or replaces user
        data; it checks current owner indexes and Open WebUI storage read-only.
        """
        if snapshot != coordinator.ActiveSnapshot(plan.source_generation, plan.source_model,
                                                  plan.source_dimensions, plan.owner_ids):
            raise ProductionPreflightError("in-place source proof snapshot differs from the transition")
        if require_quiesced:
            self._verify_quiesced(plan)
        state = self._load_protected()
        active_rows = [item for item in (state.get("active", {}).get("applied") or {}).get("inference", [])
                       if isinstance(item, dict) and item.get("artifact") == plan.source_model]
        if (len(active_rows) != 1
                or state.get("candidate", {}).get("source", {}).get("generation") != plan.source_generation):
            raise ProductionPreflightError("in-place source model bundle differs from the snapshot")
        settings = state["settings"]
        data_root = tenant_reconcile.absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot")
        requests = self._owner_requests(plan)
        self._owner_requests_cache = requests
        # Source inference is checked before quiesce and before backup has
        # installed a candidate context. The owner request inventory has
        # already created and validated this protected transaction directory.
        transaction_dir = (data_root.parent / 'ai-stand-data/openclaw-tenants/embedding-backups/openwebui'
                           / plan.transaction_id)
        info = transaction_dir.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o077):
            raise ProductionPreflightError('owner source probe transaction directory is unsafe')
        context = getattr(self, '_candidate_context', None)
        if context is None:
            self._candidate_context = {'transactionDirectory': transaction_dir}
        elif not isinstance(context, dict) or Path(context.get('transactionDirectory', '')) != transaction_dir:
            raise ProductionPreflightError('owner source probe transaction context differs')
        restored = {}
        for owner in plan.owner_ids:
            request = requests[owner]
            source_path = getattr(self, "_owner_source_path_by_owner", {}).get(owner)
            if (not isinstance(source_path, str)
                    or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", source_path)
                    or source_path in (".", "..")):
                raise ProductionPreflightError("in-place owner source index path is unavailable")
            digest = tenant_quiesce.source_index_digest(data_root, request, source_path)
            proof = self._run_memorydb_readonly_proof(
                plan, owner, node_id=self._owner_gateway_nodes[owner], index_digest=digest,
                rows=None, index_name=source_path, dimensions=plan.source_dimensions,
                persist_receipt=False)
            secret_id, secret_name, node_id = self._owner_active_secret(request, require_running=False)
            inference = self._run_owner_embedding_probe(
                plan, owner, model=plan.source_model, dimensions=plan.source_dimensions,
                secret_id=secret_id, secret_name=secret_name, token_sha256=None,
                phase="active-source", node_id=node_id)
            if (proof.get("indexTreeSha256") != digest or proof.get("dimensions") != plan.source_dimensions
                    or inference.get("authenticatedInference") is not True):
                raise ProductionPreflightError("in-place owner source index or inference proof failed")
            restored[owner] = {"request": request, "sourcePath": source_path,
                               "dbPath": "/home/ai/.openclaw/memory/" + source_path,
                               "sourceIndexTreeSha256": digest, "rows": proof["rowCount"]}
        service = _single_inspect(self.docker, "service", self._openwebui_service_id)
        container = (service.get("Spec") or {}).get("TaskTemplate", {}).get("ContainerSpec") or {}
        rag_models = [value.split("=", 1)[1] for value in container.get("Env") or []
                      if isinstance(value, str) and value.startswith("RAG_EMBEDDING_MODEL=")]
        expected_replicas = 0 if require_quiesced else 1
        if (len(rag_models) != 1 or rag_models[0] != plan.source_model
                or (service.get("Spec") or {}).get("Mode", {}).get("Replicated", {}).get("Replicas")
                   != expected_replicas):
            raise ProductionPreflightError("in-place Open WebUI source model or stopped state differs")
        binding = self._openwebui_binding
        if _local_swarm_node(self.docker) != binding['nodeId']:
            tree_digest = self._remote_openwebui_source_tree(plan, service, binding, expected_replicas)
        else:
            live_chroma = self.paths.storage_root / "openwebui-data/server/vector_db"
            if live_chroma.is_symlink() or not live_chroma.is_dir():
                raise ProductionPreflightError("in-place Open WebUI Chroma source is unavailable")
            tree_digest = _filesystem_tree_digest(live_chroma)
        self._source_restore_context = restored
        self._unmutated_source_running = not require_quiesced
        self._source_chroma_restore = {"sourceTreeSha256": tree_digest,
                                       "verified": True}

    def restore_source(self, plan: coordinator.TransitionPlan, snapshot: coordinator.ActiveSnapshot,
                       backup: coordinator.BackupReceipt | None,
                       candidate: coordinator.CandidateReceipt | None) -> None:
        """Restore source indexes and Open WebUI model while writers stay fenced."""
        if getattr(self, "_recovery_plan", None) is None:
            historical = getattr(self, "_transaction_candidate_snapshot", None)
            if not isinstance(historical, dict):
                historical = getattr(self, "_last_candidate_lease_snapshot", None)
            if isinstance(historical, dict):
                self._recovery_plan = plan
                self._recovery_candidate_snapshot = historical
        if backup is None:
            raise ProductionBoundaryUnavailable("source restore requires the durable pre-transition backup")
        if snapshot != coordinator.ActiveSnapshot(plan.source_generation, plan.source_model,
                                                  plan.source_dimensions, plan.owner_ids):
            raise ProductionPreflightError("source restore snapshot differs from the transition plan")
        self._verify_quiesced(plan)
        aggregate, archive_path = self._read_durable_backup(plan, backup)
        requests = self._owner_requests(plan)
        self._owner_requests_cache = requests
        state = self._load_protected()
        data_root = tenant_reconcile.absolute_path(state["settings"]["storage"]["dataRoot"], "storage.dataRoot")
        manifest = tenant_reconcile.absolute_path(state["settings"]["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(state["settings"]["storage"]["routeMap"], "storage.routeMap")
        receipt_items = {item["tenantId"]: item for item in aggregate["owners"]}
        restore_records = {}
        aggregate_path = (self.paths.storage_root / 'ai-stand-data/openclaw-tenants/embedding-backups/openwebui'
                          / plan.transaction_id / 'backup-receipt.json')
        aggregate_receipt, aggregate_raw = tenant_quiesce.private_json(aggregate_path)
        if aggregate_receipt != aggregate:
            raise ProductionPreflightError('protected aggregate backup receipt changed during source restore')
        aggregate_sha = hashlib.sha256(aggregate_raw).hexdigest()
        for owner in plan.owner_ids:
            self._cleanup_orphan_owner_verifier(plan, owner)
        for owner in plan.owner_ids:
            item = receipt_items[owner]
            receipt_path = Path(item["receipt"])
            _receipt, receipt_raw = tenant_quiesce.private_json(receipt_path)
            request = requests[owner]
            restored = tenant_quiesce.restore_memory_to_live(
                self.docker, request, manifest.parent / "embedding-transitions" / f"{owner}.json",
                route, state["settings"].get("routeLeaseSeconds", 120), data_root,
                receipt_path, hashlib.sha256(receipt_raw).hexdigest(), plan.transaction_id)
            if (restored.get("tenantId") != owner
                    or restored.get("sourceIndexTreeSha256") != item.get("sourceIndexTreeSha256")
                    or restored.get("transactionId") != plan.transaction_id):
                raise ProductionPreflightError("restored source index receipt differs from backup")
            source_path = _receipt.get("sourcePath")
            source_db_path = "/home/ai/.openclaw/memory/" + source_path
            source_plan = {
                "phase": "verify-source", "tenantId": owner,
                "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                "transactionId": plan.transaction_id, "dbPath": source_db_path,
                "model": plan.source_model, "dimensions": plan.source_dimensions,
                "expiresAt": int(time.time()) + 120,
                "backupReceiptSha256": aggregate_sha,
                "sourceIndexTreeSha256": restored["sourceIndexTreeSha256"],
            }
            phase_path = manifest.parent / "embedding-phases" / f"{owner}.json"
            previous, previous_sha = embedding_phase._read(phase_path)
            lock_path = Path(os.environ.get("OPENCLAW_CYCLE_LOCK", ""))
            phase_sha = embedding_phase.prepare_source(
                lock_path, manifest, request,
                manifest.parent / "embedding-transitions" / f"{owner}.json", route,
                state["settings"].get("routeLeaseSeconds", 120), source_plan,
                expected_phase_sha256=previous_sha, cycle_lock_fd=self.cycle_lock_fd)
            restore_records[owner] = {"request": request, "sourcePath": source_path,
                                      "dbPath": source_db_path, "sourceIndexTreeSha256": restored[
                                          "sourceIndexTreeSha256"], "phaseSha256": phase_sha,
                                      "backupReceiptSha256": aggregate_sha,
                                      "rows": _receipt.get("rows", 0)}
        chroma_restore = self._restore_openwebui_vector_db(plan, aggregate, archive_path)
        self.replace_openwebui_embedding_model(plan, plan.target_model, plan.source_model)
        self._source_restore_context = restore_records
        self._source_chroma_restore = chroma_restore

    def quiesce(self, plan: coordinator.TransitionPlan) -> coordinator.QuiesceReceipt:
        state = self._load_protected()
        settings = state["settings"]
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        lease = settings.get("routeLeaseSeconds", 120)
        requests = self._owner_requests(plan)
        self._owner_requests_cache = requests
        openwebui_name = f"{settings['topology']['stack']}_openwebui"
        openwebui = _single_inspect(self.docker, "service", openwebui_name)
        openwebui_spec = openwebui.get("Spec") or {}
        replicas = (openwebui_spec.get("Mode") or {}).get("Replicated", {}).get("Replicas")
        if not openwebui.get("ID") or openwebui_spec.get("Name") != openwebui_name:
            raise ProductionPreflightError("Open WebUI source service identity is unavailable")
        if replicas == 1:
            binding = getattr(self, "_openwebui_binding", None)
            if (not isinstance(binding, dict) or binding.get("serviceId") != openwebui.get("ID")
                    or binding.get("serviceName") != openwebui_name
                    or not chroma_node._pinned_image_reference(binding.get("image"))
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(binding.get('imageId', '')))):
                raise ProductionPreflightError("Open WebUI source service lacks its preflight identity")
            openwebui_task = _single_inspect(self.docker, "task", binding.get("taskId", ""))
            task_status = openwebui_task.get("Status") or {}
            task_container_id = (task_status.get("ContainerStatus") or {}).get("ContainerID")
            if (openwebui_task.get("ID") != binding.get("taskId")
                    or openwebui_task.get("ServiceID") != openwebui.get("ID")
                    or openwebui_task.get("NodeID") != binding.get("nodeId")
                    or openwebui_task.get("DesiredState") != "running"
                    or task_status.get("State") != "running"
                    or not isinstance(task_container_id, str)):
                raise ProductionPreflightError("Open WebUI source task differs from its preflight identity")
            if _local_swarm_node(self.docker) != binding['nodeId']:
                source_proof = self._remote_openwebui_source_preflight(plan, settings, openwebui, openwebui_task)
                if source_proof.get('imageId') != binding['imageId']:
                    raise ProductionPreflightError('Open WebUI remote source image changed since preflight')
            else:
                openwebui_container = _single_inspect(self.docker, "container", task_container_id)
                if (openwebui_container.get("Id") != task_container_id
                        or openwebui_container.get("Image") != binding.get("imageId")
                        or (openwebui_container.get("State") or {}).get("Running") is not True):
                    raise ProductionPreflightError("Open WebUI source container differs from its preflight image")
        elif replicas == 0:
            # Recovery may arrive after a crash once Open WebUI was stopped.
            # Accept that state only when the protected journal receipt,
            # transaction fence, exact source service spec, original task and
            # all owner markers prove the same quiesce transaction.
            raw_receipt = getattr(self, "recovery_quiesce_receipt", None)
            if not isinstance(raw_receipt, dict):
                raw_receipt = self._restore_quiesce_preimage(plan, manifest, route)
                self.recovery_quiesce_receipt = raw_receipt
            receipt = coordinator._restore_quiesce(raw_receipt)
            if (receipt.source_generation != plan.source_generation
                    or receipt.owner_ids != plan.owner_ids
                    or receipt.openwebui_service_id != openwebui.get("ID")
                    or not receipt.openwebui_task_id or not receipt.openwebui_node_id
                    or not receipt.openwebui_image or not receipt.openwebui_service_spec_sha256):
                raise ProductionPreflightError("stopped Open WebUI identity differs from the durable quiesce receipt")
            fence = tenant_reconcile.read_embedding_transition_fence(route)
            if not isinstance(fence, dict) or fence.get("transactionId") != plan.transaction_id:
                raise ProductionPreflightError("stopped Open WebUI has no matching global transition fence")
            normalized_spec = json.loads(json.dumps(openwebui_spec))
            normalized_spec.setdefault("Mode", {}).setdefault("Replicated", {})["Replicas"] = 1
            spec_digest = hashlib.sha256(json.dumps(
                normalized_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            container_spec = (openwebui_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
            if spec_digest != receipt.openwebui_service_spec_sha256:
                env = container_spec.get("Env") or []
                target_rows = [index for index, value in enumerate(env)
                               if value == "RAG_EMBEDDING_MODEL=" + plan.target_model]
                if len(target_rows) == 1:
                    normalized_env = list(env)
                    normalized_env[target_rows[0]] = "RAG_EMBEDDING_MODEL=" + plan.source_model
                    normalized_container = (normalized_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
                    normalized_container["Env"] = normalized_env
                    spec_digest = hashlib.sha256(json.dumps(
                        normalized_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            mounts = container_spec.get("Mounts") or []
            mount = [item for item in mounts if isinstance(item, dict)
                     and item.get("Target") == "/app/backend/data"]
            if (spec_digest != receipt.openwebui_service_spec_sha256
                    or container_spec.get("Image") != receipt.openwebui_image
                    or len(mount) != 1 or mount[0].get("Type") != "bind"
                    or not isinstance(mount[0].get("Source"), str)
                    or not Path(mount[0]["Source"]).is_absolute()
                    or ".." in Path(mount[0]["Source"]).parts
                    or any(character in mount[0]["Source"] for character in (",", "\n", "\r"))):
                raise ProductionPreflightError("stopped Open WebUI source ServiceSpec drifted")
            old_task = _single_inspect(self.docker, "task", receipt.openwebui_task_id)
            status = old_task.get("Status") or {}
            old_container_id = (status.get("ContainerStatus") or {}).get("ContainerID")
            if (old_task.get("ID") != receipt.openwebui_task_id
                    or old_task.get("ServiceID") != receipt.openwebui_service_id
                    or old_task.get("NodeID") != receipt.openwebui_node_id
                    or old_task.get("DesiredState") not in ("shutdown", "complete")
                    or status.get("State") not in ("shutdown", "complete", "failed", "rejected", "remove")):
                raise ProductionPreflightError("stopped Open WebUI task identity is not terminal")
            if not isinstance(old_container_id, str) or not re.fullmatch(r"[a-f0-9]{64}", old_container_id):
                raise ProductionPreflightError("stopped Open WebUI task has no exact container identity")
            if _local_swarm_node(self.docker) != receipt.openwebui_node_id:
                # The versioned receipt does not include imageId. Recover it
                # from the independently fenced, protected source preimage.
                preimage = coordinator._restore_quiesce(self._restore_quiesce_preimage(plan, manifest, route))
                if preimage != receipt:
                    raise ProductionPreflightError('quiesce journal and protected source preimage differ')
                source_identity = self._quiesce_source_identity
                image_id = source_identity['imageId']
                if source_identity.get('dataSource') != mount[0]['Source']:
                    raise ProductionPreflightError('quiesce source preimage data bind differs')
                self._remote_openwebui_stopped_identity(
                    plan, openwebui, old_task, receipt.openwebui_image, image_id)
            else:
                old_container = _single_inspect(self.docker, "container", old_container_id)
                image = _single_inspect(self.docker, "image", receipt.openwebui_image)
                image_id = old_container.get("Image")
                labels = (old_container.get("Config") or {}).get("Labels") or {}
                repo_match = (receipt.openwebui_image in (image.get("RepoDigests") or [])
                              if "@sha256:" in receipt.openwebui_image else
                              receipt.openwebui_image in (image.get("RepoTags") or []))
                if (old_container.get("Id") != old_container_id
                        or (old_container.get("State") or {}).get("Running") is not False
                        or labels.get("com.docker.swarm.service.id") != receipt.openwebui_service_id
                        or labels.get("com.docker.swarm.task.id") != receipt.openwebui_task_id
                        or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(image_id or ""))
                        or image.get("Id") != image_id or not repo_match):
                    raise ProductionPreflightError("stopped Open WebUI container or pinned image mapping changed")
            self._openwebui_binding = {
                "serviceId": receipt.openwebui_service_id, "serviceName": openwebui_name,
                "taskId": receipt.openwebui_task_id, "nodeId": receipt.openwebui_node_id,
                "image": receipt.openwebui_image, "imageId": image_id,
                "source": mount[0]["Source"],
                "serviceSpecSha256": receipt.openwebui_service_spec_sha256,
                "imageSourceSha256": hashlib.sha256(receipt.openwebui_image.encode()).hexdigest(),
            }
            openwebui_task = old_task
        else:
            raise ProductionPreflightError("Open WebUI source service is neither running nor safely quiesced")
        self._openwebui_service_id = openwebui["ID"]
        import embedding_phase
        lock_path = Path(os.environ.get("OPENCLAW_CYCLE_LOCK", ""))
        cycle_fd = embedding_phase.locked_cycle(lock_path, inherited_fd=self.cycle_lock_fd)
        try:
            existing_owner_fence = tenant_reconcile.read_owner_write_fence(manifest)
            if existing_owner_fence is not None:
                if (existing_owner_fence.get("purpose") != "embedding-transition"
                        or existing_owner_fence.get("transactionId") != plan.transaction_id
                        or existing_owner_fence.get("sourceGeneration") != plan.source_generation
                        or existing_owner_fence.get("targetGeneration") != plan.target_generation):
                    raise ProductionBoundaryUnavailable("another owner write fence is active")
                owner_nonce = existing_owner_fence["nonce"]
            else:
                owner_nonce = secrets.token_hex(12)
            with tenant_reconcile.owner_write_lock(manifest, permit_nonce=owner_nonce):
                requests = self._owner_requests(plan)
                self._owner_requests_cache = requests
                source_receipt_path = self.journal_for(plan).path.with_name(
                    f"{plan.transaction_id}.source-receipt.json")
                if existing_owner_fence is None:
                    source_receipt_path, source_receipt_sha, route_fence_sha = self._write_embedding_source_receipt(
                        plan, state, manifest, route, requests, openwebui, openwebui_task)
                else:
                    source_receipt, source_receipt_raw = tenant_quiesce.private_json(source_receipt_path)
                    source_receipt_sha = hashlib.sha256(source_receipt_raw).hexdigest()
                    lease_snapshot = (getattr(self, "_transaction_candidate_snapshot", None)
                                      or getattr(self, "_recovery_candidate_snapshot", None)
                                      or getattr(self, "_last_candidate_lease_snapshot", None))
                    lease_raw = (json.dumps(lease_snapshot, sort_keys=True, separators=(",", ":"))
                                 + "\n").encode("ascii")
                    if (source_receipt.get("transactionId") != plan.transaction_id
                            or source_receipt.get("sourceGeneration") != plan.source_generation
                            or source_receipt.get("targetGeneration") != plan.target_generation
                            or source_receipt.get("candidateLeaseSha") != hashlib.sha256(lease_raw).hexdigest()
                            or source_receipt_sha != existing_owner_fence.get("sourceReceiptSha")):
                        raise ProductionPreflightError("durable owner source receipt differs from its fence")
                    route_fence_sha = source_receipt["routeFenceSha"]
                tenant_reconcile._set_embedding_transition_fence_locked(
                    route, plan.transaction_id,
                    close_routes=tuple(sorted((requests[owner]["authentikUid"], owner)
                                              for owner in plan.owner_ids)))
                route_fence_path = route.with_name(route.name + ".embedding-transition-fence.json")
                actual_route_fence_sha = hashlib.sha256(route_fence_path.read_bytes()).hexdigest()
                if actual_route_fence_sha != route_fence_sha:
                    raise ProductionPreflightError("durable route fence differs from the source receipt")
                if existing_owner_fence is None:
                    lease_snapshot = (getattr(self, "_transaction_candidate_snapshot", None)
                                      or getattr(self, "_recovery_candidate_snapshot", None)
                                      or getattr(self, "_last_candidate_lease_snapshot", None))
                    lease_raw = (json.dumps(lease_snapshot, sort_keys=True, separators=(",", ":"))
                                 + "\n").encode("ascii")
                    owner_fence = {
                        "version": 1, "purpose": "embedding-transition", "nonce": owner_nonce,
                        "transactionId": plan.transaction_id,
                        "sourceGeneration": plan.source_generation,
                        "targetGeneration": plan.target_generation,
                        "sourceReceiptSha": source_receipt_sha,
                        "routeFenceSha": actual_route_fence_sha,
                        "candidateLeaseSha": hashlib.sha256(lease_raw).hexdigest(),
                        "casPermitSha": None, "expiresAt": int(time.time()) + 86400,
                    }
                    tenant_reconcile.set_embedding_owner_write_fence_locked(manifest, owner_fence)
                    self._embedding_owner_fence = owner_fence
                else:
                    if (existing_owner_fence.get("sourceReceiptSha") != source_receipt_sha
                            or existing_owner_fence.get("routeFenceSha") != actual_route_fence_sha):
                        raise ProductionPreflightError("embedding owner fence changed during recovery")
                    self._embedding_owner_fence = existing_owner_fence
            for owner in plan.owner_ids:
                tenant_quiesce.install_marker_and_close(route, manifest, requests[owner], lease,
                                                        transition_id=plan.transaction_id)
            _raw, gateway, ready = refresh_routes.read_route(route, lease, int(time.time()))
            for owner in plan.owner_ids:
                uid = requests[owner]["authentikUid"]
                if gateway.get(uid) != ("127.0.0.1:18083", None) or uid in ready:
                    raise ProductionPreflightError("not every owner ingress route closed")

            service_scales = [f"{requests[owner]['serviceName']}=0" for owner in plan.owner_ids]
            service_scales.append(f"{openwebui_name}=0")
            _docker_control(self.docker, "service", "scale", "--detach=true", *service_scales)
            for owner in plan.owner_ids:
                tenant_quiesce.inspect_service(self.docker, requests[owner], quiesced=True)
            self._verify_quiesced(plan)
        finally:
            os.close(cycle_fd)
        binding = self._openwebui_binding
        receipt = coordinator.QuiesceReceipt(
            source_generation=plan.source_generation, owner_ids=plan.owner_ids,
            closed_route_owner_ids=plan.owner_ids, stopped_gateway_owner_ids=plan.owner_ids,
            openwebui_stopped=True, writes_stopped=True,
            openwebui_service_id=binding["serviceId"], openwebui_task_id=binding["taskId"],
            openwebui_node_id=binding["nodeId"], openwebui_image=binding["image"],
            openwebui_service_spec_sha256=binding["serviceSpecSha256"])
        # Persist through JSON normalization because _restore_quiesce expects
        # the journal wire format (arrays), while dataclasses.asdict preserves
        # tuple inventories in this in-memory retry path.
        self.recovery_quiesce_receipt = json.loads(json.dumps(coordinator.asdict(receipt)))
        # Establish the durable artifact layout directly on the Open WebUI
        # owner. This creates only the private transaction directories; no
        # database or vector data is copied to this manager node.
        self._run_openwebui_node_readback(plan, {"action": "prepare"})
        return receipt

    @staticmethod
    def _raw_swarm_snapshot(kind: str, cli: dict) -> dict:
        """Bind CLI identity/version to the same raw Engine representation used on the owner."""
        try:
            raw = chroma_node._docker_json(kind, cli['ID'])
        except (OSError, ValueError, KeyError) as error:
            raise ProductionPreflightError('raw Swarm identity is unavailable') from error
        version = (cli.get('Version') or {}).get('Index')
        if (raw.get('ID') != cli.get('ID') or type(version) is not int
                or (raw.get('Version') or {}).get('Index') != version):
            raise ProductionPreflightError('raw Swarm identity or version differs from CLI')
        return raw

    def _remote_openwebui_source_tree(self, plan: coordinator.TransitionPlan,
                                     service: dict, binding: dict, replicas: int) -> str:
        """Read the source tree on its owner, never from an identically named local path."""
        spec = service.get('Spec') or {}
        raw = self._raw_swarm_snapshot('service', service)
        spec_sha = hashlib.sha256(json.dumps(raw.get('Spec') or {}, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        settings = self._load_protected()['settings']
        worker_image = self._local_reconcile_worker_image(settings['topology']['stack'])
        payload = {'action': 'source-tree-identity', 'transactionId': plan.transaction_id,
                   'serviceId': binding['serviceId'], 'serviceName': binding['serviceName'],
                   'nodeId': binding['nodeId'], 'imageRef': binding['image'],
                   'dataMountSource': binding['source'], 'serviceSpecSha256': spec_sha,
                   'expectedReplicas': replicas}
        from withdrawal_remote_job import run as run_node_job
        result = run_node_job(binding['nodeId'], worker_image,
            'reconciles/llama-cpp/model-migration/chroma_node_readback_job.py',
            ('reconciles/llama-cpp/model-migration/chroma_reindex.py',), payload,
            [('/var/run/docker.sock', '/var/run/docker.sock', False),
             (binding['source'], '/run/ai-stand/openwebui-data', True)], timeout=300,
            capabilities=('DAC_OVERRIDE',))
        proof = result.get('result') if isinstance(result, dict) else None
        remote = result.get('remoteJob') if isinstance(result, dict) else None
        if (not isinstance(proof, dict) or not isinstance(remote, dict)
                or remote.get('nodeId') != binding['nodeId'] or remote.get('imageId') != worker_image
                or proof.get('verified') is not True
                or any(proof.get(k) != payload[k] for k in
                       ('transactionId', 'serviceId', 'nodeId', 'serviceSpecSha256'))
                or not re.fullmatch(r'[a-f0-9]{64}', str(proof.get('sourceTreeSha256') or ''))):
            raise ProductionPreflightError('remote WebUI source tree receipt differs')
        after = _single_inspect(self.docker, 'service', service['ID'])
        if after.get('Spec') != spec or self._raw_swarm_snapshot('service', after) != raw:
            raise ProductionPreflightError('WebUI service changed during source tree readback')
        return proof['sourceTreeSha256']

    def _remote_openwebui_stopped_identity(self, plan: coordinator.TransitionPlan,
                                           service: dict, task: dict, image_ref: str, image_id: str) -> None:
        """Revalidate the fenced source's stopped container on its storage owner."""
        settings = self._load_protected()['settings']
        worker_image = self._local_reconcile_worker_image(settings['topology']['stack'])
        raw_service = self._raw_swarm_snapshot('service', service)
        raw_task = self._raw_swarm_snapshot('task', task)
        spec_sha = hashlib.sha256(json.dumps(raw_service.get('Spec') or {}, sort_keys=True,
                                             separators=(',', ':')).encode()).hexdigest()
        node = task.get('NodeID')
        payload = {'action': 'stopped-consumer-identity', 'transactionId': plan.transaction_id,
                   'serviceId': service['ID'], 'taskId': task['ID'], 'nodeId': node,
                   'containerId': ((task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID'),
                   'imageRef': image_ref, 'imageId': image_id, 'serviceSpecSha256': spec_sha}
        from withdrawal_remote_job import run as run_node_job
        result = run_node_job(node, worker_image,
            'reconciles/llama-cpp/model-migration/chroma_node_readback_job.py',
            ('reconciles/llama-cpp/model-migration/chroma_reindex.py',), payload,
            [('/var/run/docker.sock', '/var/run/docker.sock', False)], timeout=300)
        proof = result.get('result') if isinstance(result, dict) else None
        remote = result.get('remoteJob') if isinstance(result, dict) else None
        if (not isinstance(proof, dict) or not isinstance(remote, dict)
                or remote.get('nodeId') != node or remote.get('imageId') != worker_image
                or proof.get('verified') is not True
                or any(proof.get(key) != payload[key] for key in
                       ('transactionId', 'serviceId', 'taskId', 'nodeId', 'containerId', 'imageId',
                        'serviceSpecSha256'))):
            raise ProductionPreflightError('remote stopped WebUI receipt differs')
        after_service = _single_inspect(self.docker, 'service', service['ID'])
        after_task = _single_inspect(self.docker, 'task', task['ID'])
        if (after_service.get('Spec') != service.get('Spec') or after_task != task
                or self._raw_swarm_snapshot('service', after_service) != raw_service
                or self._raw_swarm_snapshot('task', after_task) != raw_task):
            raise ProductionPreflightError('stopped WebUI changed during node-local attestation')

    def _remote_openwebui_live_identity(self, plan: coordinator.TransitionPlan,
                                        service: dict, task: dict, binding: dict,
                                        expected_model: str) -> dict:
        """Attest a live consumer container where its node-local Docker API exists."""
        settings = self._load_protected()['settings']
        worker_image = self._local_reconcile_worker_image(settings['topology']['stack'])
        spec = service.get('Spec') or {}
        task_spec = task.get('Spec') or {}
        raw_service = self._raw_swarm_snapshot('service', service)
        raw_task = self._raw_swarm_snapshot('task', task)
        digest = lambda value: hashlib.sha256(json.dumps(
            value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        payload = {'action': 'live-consumer-identity', 'transactionId': plan.transaction_id,
                   'serviceId': service.get('ID'), 'serviceName': binding.get('serviceName'),
                   'taskId': task.get('ID'), 'nodeId': binding.get('nodeId'), 'imageRef': binding.get('image'),
                   'imageId': binding.get('imageId'), 'dataMountSource': binding.get('source'),
                   'expectedModel': expected_model, 'serviceSpecSha256': digest(raw_service.get('Spec') or {}),
                   'taskSpecSha256': digest(raw_task.get('Spec') or {})}
        from withdrawal_remote_job import run as run_node_job
        result = run_node_job(
            binding['nodeId'], worker_image,
            'reconciles/llama-cpp/model-migration/chroma_node_readback_job.py',
            ('reconciles/llama-cpp/model-migration/chroma_reindex.py',), payload,
            [('/var/run/docker.sock', '/var/run/docker.sock', False)], timeout=300)
        proof = result.get('result') if isinstance(result, dict) else None
        remote = result.get('remoteJob') if isinstance(result, dict) else None
        if (not isinstance(proof, dict) or not isinstance(remote, dict)
                or remote.get('nodeId') != binding['nodeId'] or remote.get('imageId') != worker_image
                or proof.get('verified') is not True or proof.get('healthVerified') is not True
                or any(proof.get(k) != payload[k] for k in
                       ('transactionId', 'serviceId', 'taskId', 'nodeId', 'imageId',
                        'serviceSpecSha256', 'taskSpecSha256'))
                or proof.get('containerId') != ((task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID')
                or not re.fullmatch(r'[a-f0-9]{64}', str(proof.get('containerConfigSha256') or ''))):
            raise ProductionPreflightError('remote WebUI live identity receipt differs')
        after_service = _single_inspect(self.docker, 'service', service['ID'])
        after_task = _single_inspect(self.docker, 'task', task['ID'])
        if (after_service.get('Spec') != spec or after_task != task
                or self._raw_swarm_snapshot('service', after_service) != raw_service
                or self._raw_swarm_snapshot('task', after_task) != raw_task):
            raise ProductionPreflightError('WebUI task changed during node-local attestation')
        return proof

    def _run_openwebui_node_readback(self, plan: coordinator.TransitionPlan, payload: dict) -> dict:
        """Run a bounded artifact worker against the exact Open WebUI node bind.

        Only hashes and bounded identity metadata return to this node. Archive,
        candidate, scratch, restore staging, and receipts remain node-local.
        """
        binding = getattr(self, "_openwebui_binding", None)
        if not isinstance(binding, dict) or not isinstance(payload, dict):
            raise ProductionPreflightError("Open WebUI node-local artifact binding is unavailable")
        action = payload.get("action")
        if action not in {"prepare", "backup", "candidate", "candidate-receipt",
                          "verify-candidate-receipt", "restore-from-backup", "terminal-readback",
                          "source-terminal-readback"}:
            raise ProductionPreflightError("Open WebUI node-local readback action is unsupported")
        if action in {"terminal-readback", "source-terminal-readback"}:
            settings = self._load_protected()["settings"]
            service = _single_inspect(self.docker, "service", binding["serviceId"])
            spec = service.get("Spec") or {}
            task_rows = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--filter",
                                      "desired-state=running", "--quiet", binding["serviceId"])
            if len(task_rows) != 1:
                raise ProductionPreflightError("terminal WebUI task inventory is ambiguous")
            task = _single_inspect(self.docker, "task", task_rows[0]["ID"])
            status = task.get("Status") or {}
            container_id = (status.get("ContainerStatus") or {}).get("ContainerID", "")
            container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
            task_spec = task.get("Spec") or {}
            task_container_spec = task_spec.get("ContainerSpec") or {}
            remote_node = _local_swarm_node(self.docker) != binding['nodeId']
            container_state = None if remote_node else _single_inspect(self.docker, "container", container_id)
            config = (container_state.get("Config") or {}) if container_state else None
            envs = []
            for items in (container_spec.get("Env") or [], task_container_spec.get("Env") or []):
                parsed = {}
                for item in items:
                    if not isinstance(item, str) or "=" not in item:
                        raise ProductionPreflightError("terminal WebUI environment is invalid")
                    key, value = item.split("=", 1)
                    if key in parsed:
                        raise ProductionPreflightError("terminal WebUI environment is ambiguous")
                    parsed[key] = value
                envs.append(parsed)
            if (service.get("ID") != binding["serviceId"]
                    or spec.get("Name") != binding["serviceName"]
                    or spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 1
                    or container_spec.get("Image") != binding["image"]
                    or task.get("ID") != task_rows[0]["ID"] or task.get("ServiceID") != binding["serviceId"]
                    or task.get("NodeID") != binding["nodeId"] or task.get("DesiredState") != "running"
                    or status.get("State") != "running" or task_container_spec.get("Image") != binding["image"]
                    or any(env.get("RAG_EMBEDDING_MODEL") != payload.get(
                        "targetModel", payload.get("sourceModel")) for env in envs)):
                raise ProductionPreflightError("terminal readback is not bound to the live WebUI consumer")
            if remote_node:
                live_proof = self._remote_openwebui_live_identity(
                    plan, service, task, binding, payload.get("targetModel", payload.get("sourceModel")))
                config_sha = live_proof['containerConfigSha256']
            else:
                if (container_state.get("Id") != container_id
                        or container_state.get("Image") != binding["imageId"]
                        or (container_state.get("State") or {}).get("Running") is not True):
                    raise ProductionPreflightError("terminal readback is not bound to the local WebUI container")
                values = self._strict_env(config, 'terminal WebUI container')
                if values.get('RAG_EMBEDDING_MODEL') != payload.get('targetModel', payload.get('sourceModel')):
                    raise ProductionPreflightError('terminal WebUI container model differs')
                raw_container = chroma_node._docker_json('container', container_id)
                if (raw_container.get('Id') != container_id or raw_container.get('Image') != binding['imageId']
                        or (raw_container.get('State') or {}).get('Running') is not True):
                    raise ProductionPreflightError('raw WebUI container identity differs')
                config_sha = hashlib.sha256(json.dumps(
                    raw_container.get('Config') or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            data_mounts = [item for item in container_spec.get("Mounts", [])
                           if isinstance(item, dict) and item.get("Target") == "/app/backend/data"]
            if len(data_mounts) != 1 or data_mounts[0].get("Source") != binding["source"]:
                raise ProductionPreflightError("terminal WebUI data mount changed")
            binding = {**binding, "taskId": task["ID"],
                       "serviceVersion": (service.get("Version") or {}).get("Index"),
                       "serviceSpecSha256": hashlib.sha256(json.dumps(
                           spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                       "taskSpecSha256": hashlib.sha256(json.dumps(
                           self._raw_swarm_snapshot('task', task).get('Spec') or {},
                           sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                       "containerConfigSha256": config_sha}
        service_id, task_id, node_id = (binding.get(key) for key in ("serviceId", "taskId", "nodeId"))
        image_ref, image_id, data_source = (binding.get(key) for key in ("image", "imageId", "source"))
        if (not re.fullmatch(r"[a-z0-9]{25}", str(service_id or ""))
                or not re.fullmatch(r"[a-z0-9]{25}", str(task_id or ""))
                or not re.fullmatch(r"[a-z0-9]{25}", str(node_id or ""))
                or not isinstance(image_ref, str) or not isinstance(image_id, str)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)
                or not isinstance(data_source, str) or not Path(data_source).is_absolute()
                or ".." in Path(data_source).parts
                or any(character in data_source for character in (",", "\n", "\r"))):
            raise ProductionPreflightError("Open WebUI node-local artifact source identity is invalid")
        service = _single_inspect(self.docker, "service", service_id)
        spec = service.get("Spec") or {}
        container = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
        data_mounts = [item for item in container.get("Mounts") or [] if isinstance(item, dict)
                       and item.get("Target") == "/app/backend/data"]
        expected_replicas = 1 if action in {"terminal-readback", "source-terminal-readback"} else 0
        if (service.get("ID") != service_id or spec.get("Name") != binding.get("serviceName")
                or (spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != expected_replicas
                or container.get("Image") != image_ref or len(data_mounts) != 1
                or data_mounts[0].get("Type") != "bind" or data_mounts[0].get("Source") != data_source):
            raise ProductionPreflightError("Open WebUI service no longer matches its node-local binding")
        raw_service = self._raw_swarm_snapshot('service', service)
        service_spec_sha = hashlib.sha256(json.dumps(
            raw_service.get('Spec') or {}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        request = {**payload, "transactionId": plan.transaction_id,
                   "serviceId": service_id, "serviceName": binding["serviceName"],
                   "taskId": task_id, "nodeId": node_id,
                   "imageRef": image_ref, "imageId": image_id,
                   "serviceSpecSha256": service_spec_sha, "dataMountSource": data_source,
                   **({key: binding[key] for key in ("serviceVersion", "taskSpecSha256",
                       "containerConfigSha256")} if action in {"terminal-readback",
                                                                 "source-terminal-readback"} else {})}
        data_target = "/run/ai-stand/openwebui-data"
        if action == "prepare":
            mounts_to_job = [(data_source, data_target, False)]
        elif action in ("backup", "terminal-readback", "source-terminal-readback"):
            scratch_source = str(Path(data_source) / ".ai-stand-embedding" /
                                 plan.transaction_id / "readback-work")
            mounts_to_job = [(data_source, data_target, True),
                             (scratch_source, "/run/ai-stand/readback-work", False)]
        elif action == "candidate-receipt":
            receipt_source = str(Path(data_source) / ".ai-stand-embedding" /
                                 plan.transaction_id / "candidate-receipt")
            receipt_target = (data_target + "/.ai-stand-embedding/" + plan.transaction_id
                              + "/candidate-receipt")
            # The data tree is read-only; only the pre-created receipt directory
            # is writable, so the privileged one-off worker cannot mutate the
            # live Open WebUI database or candidate index.
            mounts_to_job = [(data_source, data_target, True),
                             (receipt_source, receipt_target, False)]
        elif action == "verify-candidate-receipt":
            mounts_to_job = [(data_source, data_target, True)]
        elif action == "restore-from-backup":
            scratch_source = str(Path(data_source) / ".ai-stand-embedding" /
                                 plan.transaction_id / "readback-work")
            mounts_to_job = [(data_source, data_target, False),
                             (scratch_source, "/run/ai-stand/readback-work", False)]
        else:
            mounts_to_job = [(data_source, data_target, True)]
        from withdrawal_remote_job import run as run_node_job
        worker = "reconciles/llama-cpp/model-migration/chroma_node_readback_job.py"
        reindex = "reconciles/llama-cpp/model-migration/chroma_reindex.py"
        result = run_node_job(
            node_id, image_id, worker, (reindex,), request,
            [("/var/run/docker.sock", "/var/run/docker.sock", False), *mounts_to_job],
            timeout=300, python_executable='/usr/local/bin/python3',
            capabilities=(('DAC_OVERRIDE', 'CHOWN') if action == 'restore-from-backup'
                          else ('DAC_OVERRIDE',)))
        after_service = _single_inspect(self.docker, 'service', service_id)
        if (after_service.get('Spec') != spec
                or self._raw_swarm_snapshot('service', after_service) != raw_service):
            raise ProductionPreflightError('WebUI service changed during node-local readback')
        remote_job = result.get("remoteJob") if isinstance(result, dict) else None
        proof = result.get("result") if isinstance(result, dict) else None
        binding_mismatches = []
        if isinstance(result, dict) and isinstance(remote_job, dict) and isinstance(proof, dict):
            for key, expected in (("remote.nodeId", node_id), ("remote.imageId", image_id)):
                observed = remote_job.get(key.removeprefix("remote."))
                if observed != expected:
                    binding_mismatches.append(key)
            for key, expected in (("transactionId", plan.transaction_id), ("serviceId", service_id),
                                  ("taskId", task_id), ("nodeId", node_id), ("imageId", image_id),
                                  ("serviceSpecSha256", service_spec_sha)):
                if proof.get(key) != expected:
                    binding_mismatches.append("proof." + key)
        if (not isinstance(result, dict) or result.get("version") != 1
                or not isinstance(remote_job, dict) or not isinstance(proof, dict)
                or remote_job.get("nodeId") != node_id or remote_job.get("imageId") != image_id
                or not re.fullmatch(r"[a-z0-9]{25}", str(remote_job.get("serviceId", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(remote_job.get("taskId", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(remote_job.get("containerId", "")))
                or proof.get("transactionId") != plan.transaction_id
                or proof.get("serviceId") != service_id or proof.get("taskId") != task_id
                or proof.get("nodeId") != node_id or proof.get("imageId") != image_id
                or proof.get("serviceSpecSha256") != service_spec_sha
                or (action == "terminal-readback" and (proof.get("taskId") != task_id
                    or proof.get("checkedSourceRecords") != payload.get("sourceRecords")
                    or proof.get("dimensions") != payload.get("targetDimensions")
                    or proof.get("archiveSha256") != payload.get("archiveSha256")
                    or proof.get("sourceInventorySha256") != payload.get("sourceInventorySha256")
                    or proof.get("candidateInventorySha256") != payload.get("candidateInventorySha256")
                    or proof.get("candidateTreeSha256") != payload.get("candidateTreeSha256")
                    or proof.get("candidateReceiptSha256") != payload.get("candidateReceiptSha256")
                    or proof.get("authenticatedInferenceProbe") is not True
                    or proof.get("targetAuthorizationAllowed") is not False))
                or (action == "source-terminal-readback" and (
                    proof.get("action") != action
                    or proof.get("archiveSha256") != payload.get("archiveSha256")
                    or proof.get("sourceInventorySha256") != payload.get("sourceInventorySha256")
                    or proof.get("sourceCollections") != payload.get("sourceCollections")
                    or proof.get("sourceRecords") != payload.get("sourceRecords")
                    or proof.get("sourceGeneration") != payload.get("sourceGeneration")
                    or proof.get("sourceModel") != payload.get("sourceModel")
                    or proof.get("dimensions") not in (None, payload.get("sourceDimensions"))))):
            raise ProductionPreflightError("Open WebUI node-local readback proof is not identity-bound: "
                                           + ",".join(binding_mismatches or [
                                               f"response-v{result.get('version') if isinstance(result, dict) else 'invalid'}",
                                               f"remote={isinstance(remote_job, dict)}",
                                               f"proof={isinstance(proof, dict)}",
                                               f"remote-ids={bool(isinstance(remote_job, dict) and re.fullmatch(r'[a-z0-9]{25}', str(remote_job.get('serviceId', ''))) and re.fullmatch(r'[a-z0-9]{25}', str(remote_job.get('taskId', ''))) and re.fullmatch(r'[a-f0-9]{64}', str(remote_job.get('containerId', ''))))}"]))
        return proof

    def _run_openwebui_backup_job(self, plan: coordinator.TransitionPlan,
                                  backup_directory: Path) -> dict:
        """Archive Open WebUI data in its exact pinned image on its exact node."""
        binding = getattr(self, "_openwebui_binding", None)
        if not isinstance(binding, dict):
            raise ProductionPreflightError("Open WebUI source binding is unavailable")
        source = Path(binding.get("source", ""))
        node_id = binding.get("nodeId", "")
        image = binding.get("image", "")
        if (not source.is_absolute() or ".." in source.parts
                or not re.fullmatch(r"[a-z0-9]{25}", node_id)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}", image)
                or not backup_directory.is_absolute() or ".." in backup_directory.parts
                or not backup_directory.is_relative_to(source)
                or any(character in str(value) for value in (source, backup_directory)
                       for character in (",", "\n", "\r"))):
            raise ProductionPreflightError("Open WebUI backup mount identity is unsafe")
        expected_service = f"ai-stand-embedding-webui-backup-{plan.transaction_id}"
        config_name = expected_service + "-script"
        labels = ["--label", f"ai-stand.embedding-transaction={plan.transaction_id}",
                  "--label", "ai-stand.embedding-purpose=openwebui-backup"]
        script = Path(__file__).with_name("chroma_reindex.py")
        script_bytes = script.read_bytes()
        script_sha = hashlib.sha256(script_bytes).hexdigest()
        if len(script_bytes) > 512 * 1024 or script.is_symlink():
            raise ProductionPreflightError("Open WebUI backup worker source is unsafe")
        if self._docker_exists("config", config_name):
            raise ProductionPreflightError("Open WebUI backup config already exists; recovery is required")
        created_config_id = ""
        created_service_id = ""
        backup_attested = False
        try:
            created_config_id = self._create_config(config_name, labels, script_bytes)
            command = ["service", "create", "--name", expected_service, "--detach=true",
                       "--mode", "replicated-job", "--replicas", "1", "--restart-condition", "none",
                       "--constraint", f"node.id=={node_id}", "--no-resolve-image", "--user", "0:0",
                       "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_READ_SEARCH",
                       "--no-healthcheck",
                       "--mount", f"type=bind,source={source},target=/source,readonly",
                       "--mount", f"type=bind,source={backup_directory},target=/backup",
                       "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=67108864,tmpfs-mode=1777",
                       "--config", f"source={config_name},target=/run/configs/chroma_reindex.py,mode=0444",
                       *labels, "--entrypoint", "python3", image,
                       "/run/configs/chroma_reindex.py", "backup", "--source-root", "/source",
                       "--backup-directory", "/backup", "--transaction-id", plan.transaction_id]
            created_service_id = _docker_output(self.docker, *command).decode("ascii", "strict").strip()
            if not re.fullmatch(r"[a-z0-9]{25}", created_service_id):
                raise ProductionPreflightError("Open WebUI backup job identity is invalid")
            receipt = self._wait_openwebui_backup(plan, expected_service, created_service_id,
                                                  created_config_id, config_name, labels, script_sha,
                                                  image, node_id, source, backup_directory)
            backup_attested = True
            return receipt
        finally:
            # Preserve failed or ambiguous jobs and their immutable inputs for
            # journaled recovery. Cleanup is safe only after the completed task,
            # pinned spec, exit status and archive readback were all attested.
            if backup_attested:
                if created_service_id:
                    self._remove_exact_job("service", expected_service, created_service_id, labels)
                if created_config_id:
                    self._remove_exact_config(config_name, created_config_id, script_sha)

    def _docker_exists(self, kind: str, name: str) -> bool:
        if kind not in ("config", "service", "secret"):
            raise ProductionPreflightError("unsupported Swarm resource lookup")
        # Recovered durable receipts carry full IDs; a name-only filter does
        # not find them. Inspect full IDs as well as exact names and never
        # treat Docker's prefix matches as identity proof.
        rows = _docker_lines(self.docker, kind, "ls", "--no-trunc", "--format", "{{json .}}")
        matches = [row for row in rows if row.get("Name") == name or row.get("ID") == name]
        if len(matches) > 1:
            raise ProductionPreflightError("Swarm resource inventory is ambiguous")
        return bool(matches)

    def _create_config(self, name: str, labels: list[str], payload: bytes) -> str:
        output = _docker_output(self.docker, "config", "create", *labels, name, "-", input_bytes=payload)
        identifier = output.decode("ascii", "strict").strip()
        if not re.fullmatch(r"[a-z0-9]{25}", identifier):
            raise ProductionPreflightError("Open WebUI backup config identity is invalid")
        return identifier

    def _remote_openwebui_job_identity(self, plan: coordinator.TransitionPlan,
                                       service: dict, task: dict, image_ref: str) -> str:
        """Verify a completed WebUI job container on its own storage node."""
        binding = getattr(self, '_openwebui_binding', None)
        if not isinstance(binding, dict):
            raise ProductionPreflightError('Open WebUI backup has no node-local image binding')
        settings = self._load_protected()['settings']
        stack = settings['topology']['stack']
        worker_image = self._local_reconcile_worker_image(stack)
        status = task.get('Status') or {}
        container_id = (status.get('ContainerStatus') or {}).get('ContainerID')
        spec = service.get('Spec') or {}
        raw_service = self._raw_swarm_snapshot('service', service)
        spec_sha = hashlib.sha256(json.dumps(raw_service.get('Spec') or {}, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        payload = {'action': 'completed-job-identity', 'transactionId': plan.transaction_id,
                   'serviceId': service.get('ID'), 'taskId': task.get('ID'), 'nodeId': binding.get('nodeId'),
                   'containerId': container_id, 'imageRef': image_ref, 'imageId': binding.get('imageId'),
                   'serviceSpecSha256': spec_sha}
        from withdrawal_remote_job import run as run_node_job
        result = run_node_job(
            binding['nodeId'], worker_image,
            'reconciles/llama-cpp/model-migration/chroma_node_readback_job.py',
            ('reconciles/llama-cpp/model-migration/chroma_reindex.py',), payload,
            [('/var/run/docker.sock', '/var/run/docker.sock', False)], timeout=300)
        proof = result.get('result') if isinstance(result, dict) else None
        remote = result.get('remoteJob') if isinstance(result, dict) else None
        if (not isinstance(proof, dict) or not isinstance(remote, dict)
                or remote.get('nodeId') != binding['nodeId'] or remote.get('imageId') != worker_image
                or proof.get('verified') is not True
                or any(proof.get(k) != payload[k] for k in
                       ('transactionId', 'serviceId', 'taskId', 'nodeId', 'containerId',
                        'imageId', 'serviceSpecSha256'))):
            raise ProductionPreflightError('remote WebUI backup identity receipt differs')
        after_service = _single_inspect(self.docker, 'service', service['ID'])
        if (after_service.get('Spec') != spec or self._raw_swarm_snapshot('service', after_service) != raw_service
                or _single_inspect(self.docker, 'task', task['ID']) != task):
            raise ProductionPreflightError('WebUI backup job changed during node-local attestation')
        return binding['imageId']

    def _wait_openwebui_backup(self, plan, service_name, service_id, config_id, config_name, labels,
                               script_sha, image, node_id, source, backup_directory, timeout=86400) -> dict:
        deadline = time.monotonic() + timeout
        task_id = None
        while time.monotonic() < deadline:
            tasks = _docker_lines(self.docker, "service", "ps", "--no-trunc", "--format", "{{json .}}",
                                  service_name)
            if len(tasks) != 1 or not isinstance(tasks[0], dict):
                raise ProductionPreflightError("Open WebUI backup task inventory is ambiguous")
            current = str(tasks[0].get("CurrentState", ""))
            task_id = str(tasks[0].get("ID", ""))
            if current.startswith("Complete"):
                break
            if current.startswith(("Failed", "Rejected", "Shutdown", "Remove")):
                raise ProductionPreflightError("Open WebUI backup job did not complete")
            time.sleep(1)
        else:
            raise ProductionPreflightError("Open WebUI backup job timed out")
        if not re.fullmatch(r"[a-z0-9]{25}", task_id):
            raise ProductionPreflightError("Open WebUI backup task identity is invalid")
        service = _single_inspect(self.docker, "service", service_id)
        spec = service.get("Spec") or {}
        template = spec.get("TaskTemplate") or {}
        container = template.get("ContainerSpec") or {}
        expected_mounts = {
            ("bind", str(source), "/source", True),
            ("bind", str(backup_directory), "/backup", False),
            ("tmpfs", "", "/tmp", False),
        }
        mounts = container.get("Mounts") or []
        actual_mounts = {(item.get("Type"), item.get("Source", ""), item.get("Target"),
                          bool(item.get("ReadOnly", False))) for item in mounts if isinstance(item, dict)}
        config_mounts = container.get("Configs") or []
        mode = spec.get("Mode", {}).get("ReplicatedJob", {})
        if (service.get("ID") != service_id or spec.get("Name") != service_name
                or any((spec.get("Labels") or {}).get(key) != value for key, value in
                       (("ai-stand.embedding-transaction", plan.transaction_id),
                        ("ai-stand.embedding-purpose", "openwebui-backup")))
                or mode.get("TotalCompletions") != 1 or mode.get("MaxConcurrent") != 1
                or container.get("Image") != image or container.get("User") != "0:0"
                or container.get("ReadOnly") is not True or set(container.get("CapabilityDrop") or []) not in
                       ({"ALL"}, {"CAP_ALL"})
                or template.get("Placement", {}).get("Constraints") != [f"node.id=={node_id}"]
                or template.get("RestartPolicy", {}).get("Condition") != "none"
                or actual_mounts != expected_mounts or len(mounts) != 3
                or container.get("CapabilityAdd") != ["DAC_READ_SEARCH"]
                or len(config_mounts) != 1 or config_mounts[0].get("ConfigID") != config_id
                or (config_mounts[0].get("File") or {}).get("Name") != "/run/configs/chroma_reindex.py"
                or service.get("Endpoint", {}).get("Spec", {}).get("Ports")):
            raise ProductionPreflightError("Open WebUI backup job specification differs")
        task = _single_inspect(self.docker, "task", task_id)
        status = task.get("Status") or {}
        if (task.get("ID") != task_id or task.get("ServiceID") != service_id or task.get("NodeID") != node_id
                or task.get("DesiredState") != "complete" or status.get("State") != "complete"
                or (task.get("Spec") or {}).get("ContainerSpec", {}).get("Image") != image):
            raise ProductionPreflightError("Open WebUI backup task proof differs")
        container_id = status.get("ContainerStatus", {}).get("ContainerID", "")
        if _local_swarm_node(self.docker) == node_id:
            inspected = _single_inspect(self.docker, "container", container_id)
            image_id = inspected.get("Image")
            if (inspected.get("Id") != container_id or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(image_id))
                    or inspected.get("State", {}).get("ExitCode") != 0):
                raise ProductionPreflightError("Open WebUI backup container image proof differs")
        else:
            image_id = self._remote_openwebui_job_identity(plan, service, task, image)
        config = _single_inspect(self.docker, "config", config_id)
        config_spec = config.get("Spec") or {}
        if config_spec.get("Name") != config_name or hashlib.sha256(
                base64.b64decode(config_spec.get("Data", ""), validate=True)).hexdigest() != script_sha:
            raise ProductionPreflightError("Open WebUI backup worker code differs")
        output = _docker_output(self.docker, "service", "logs", "--raw", "--no-trunc", service_id,
                                timeout=60)
        prefix = b"AI_STAND_OPENWEBUI_BACKUP="
        lines = [line[len(prefix):] for line in output.splitlines() if line.startswith(prefix)]
        if len(lines) != 1:
            raise ProductionPreflightError("Open WebUI backup receipt is missing or ambiguous")
        try:
            receipt = json.loads(lines[0])
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ProductionPreflightError("Open WebUI backup receipt is invalid") from error
        if (not isinstance(receipt, dict) or set(receipt) != {"version", "archiveSha256", "databaseSha256", "chroma"}
                or receipt.get("version") != 1 or not isinstance(receipt.get("chroma"), dict)
                or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("archiveSha256", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("databaseSha256", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(receipt["chroma"].get("inventorySha256", "")))
                or type(receipt["chroma"].get("collections")) is not int
                or type(receipt["chroma"].get("records")) is not int):
            raise ProductionPreflightError("Open WebUI backup receipt fields are incomplete")
        archive_relative = f".ai-stand-embedding/{plan.transaction_id}/backup/{plan.transaction_id}.tar"
        readback = self._run_openwebui_node_readback(plan, {
            "action": "backup", "archiveRelativePath": archive_relative,
            "scratchRelativePath": f".ai-stand-embedding/{plan.transaction_id}/readback-work",
            "archiveSha256": receipt["archiveSha256"],
            "databaseSha256": receipt["databaseSha256"],
            "chromaInventorySha256": receipt["chroma"]["inventorySha256"],
            "collections": receipt["chroma"]["collections"],
            "records": receipt["chroma"]["records"],
        })
        receipt["imageId"] = image_id
        receipt["backupJobTaskId"] = task_id
        receipt["backupJobServiceId"] = service_id
        receipt["scriptSha256"] = script_sha
        receipt["archiveRelativePath"] = archive_relative
        receipt["dataMountSource"] = str(source)
        receipt["nodeReadbackSha256"] = hashlib.sha256(
            json.dumps(readback, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return receipt

    def _remove_exact_job(self, kind: str, name: str, identity: str, labels: list[str]) -> None:
        service = _single_inspect(self.docker, kind, identity)
        spec_labels = ((service.get("Spec") or {}).get("Labels") or {})
        required = {}
        for index in range(0, len(labels), 2):
            if labels[index] != "--label" or "=" not in labels[index + 1]:
                raise ProductionPreflightError("backup job cleanup labels are invalid")
            key, value = labels[index + 1].split("=", 1)
            required[key] = value
        if (service.get("ID") != identity or (service.get("Spec") or {}).get("Name") != name
                or any(spec_labels.get(key) != value for key, value in required.items())):
            raise ProductionPreflightError("refusing to remove a different backup job")
        try:
            _docker_control(self.docker, "service", "rm", identity)
        except ProductionPreflightError:
            if not self._confirmed_resource_absent('service', name, identity):
                raise

    def _confirmed_resource_absent(self, kind: str, name: str, identity: str) -> bool:
        """Resolve a lost delete response without accepting a name replacement."""
        if kind not in ('network', 'service', 'config'):
            raise ProductionPreflightError('unsupported Swarm cleanup lookup')
        rows = _docker_lines(self.docker, kind, 'ls', '--no-trunc', '--format', '{{json .}}')
        same_id = [row for row in rows if row.get('ID') == identity]
        same_name = [row for row in rows if row.get('Name') == name]
        if not same_id:
            if same_name:
                raise ProductionBoundaryUnavailable('cleanup name was replaced by another resource')
            return True
        if len(same_id) != 1 or len(same_name) != 1 or same_id[0] != same_name[0]:
            raise ProductionBoundaryUnavailable('cleanup resource inventory is ambiguous')
        return False

    def _remove_exact_config(self, name: str, identity: str, script_sha: str) -> None:
        config = _single_inspect(self.docker, "config", identity)
        spec = config.get("Spec") or {}
        if (config.get("ID") != identity or spec.get("Name") != name
                or hashlib.sha256(__import__("base64").b64decode(spec.get("Data", ""), validate=True)).hexdigest() != script_sha):
            raise ProductionPreflightError("refusing to remove a different backup config")
        try:
            _docker_control(self.docker, "config", "rm", identity)
        except ProductionPreflightError:
            if not self._confirmed_resource_absent('config', name, identity):
                raise

    def backup(self, plan: coordinator.TransitionPlan, quiesce: coordinator.QuiesceReceipt) -> coordinator.BackupReceipt:
        coordinator._validate_quiesce(plan, quiesce)
        self._verify_quiesced(plan)
        requests = self._owner_requests_cache
        state = self._load_protected()
        settings = state["settings"]
        data_root = tenant_reconcile.absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot")
        if data_root.parent != self.paths.storage_root:
            raise ProductionPreflightError("tenant and model storage roots differ")
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        lease = settings.get("routeLeaseSeconds", 120)
        owner_hashes = []
        owner_backups = []
        for owner in plan.owner_ids:
            request = requests[owner]
            marker = manifest.parent / "embedding-transitions" / f"{owner}.json"
            source_path = self._owner_source_path_by_owner[owner]
            receipt = tenant_quiesce.backup_memory(self.docker, request, marker, route, lease,
                                                   data_root, source_path)
            receipt_path = data_root.parent / "_backups" / "openclaw-embedding" / (receipt["archive"] + ".json")
            saved, raw = tenant_quiesce.private_json(receipt_path)
            if saved != receipt or not raw.endswith(b"\n"):
                raise ProductionPreflightError("owner backup receipt readback differs")
            owner_hashes.append((owner, receipt["sourceIndexTreeSha256"]))
            owner_backups.append({"tenantId": owner, "archive": receipt["archive"],
                                  "archiveSha256": receipt["sha256"],
                                  "receipt": str(receipt_path),
                                  "receiptSha256": hashlib.sha256(raw).hexdigest(),
                                  "sourcePath": receipt["sourcePath"],
                                  "sourceIndexTreeSha256": receipt["sourceIndexTreeSha256"]})

        backup_root = self.paths.storage_root / "ai-stand-data/openclaw-tenants/embedding-backups/openwebui"
        tenant_reconcile.ensure_root_directory(backup_root, mode=0o700)
        info = backup_root.lstat()
        if (info.st_uid != 0 or info.st_mode & 0o077 or not backup_root.is_dir() or backup_root.is_symlink()):
            raise ProductionPreflightError("Open WebUI backup root is unsafe")
        transaction_dir = backup_root / plan.transaction_id
        tenant_reconcile.ensure_root_directory(transaction_dir, mode=0o700)
        transaction_info = transaction_dir.lstat()
        if (transaction_info.st_uid != 0 or transaction_info.st_mode & 0o077
                or not transaction_dir.is_dir() or transaction_dir.is_symlink()):
            raise ProductionPreflightError("Open WebUI transaction backup directory is unsafe")
        webui_data_root = Path(self._openwebui_binding["source"])
        node_backup_directory = webui_data_root / ".ai-stand-embedding" / plan.transaction_id / "backup"
        webui = self._run_openwebui_backup_job(plan, node_backup_directory)
        if (self._openwebui_binding.get("taskId") is None
                or self._openwebui_binding.get("serviceId") != self._openwebui_service_id):
            raise ProductionPreflightError("Open WebUI source service/task identity was lost")
        payload = {key: webui[key] for key in
                   ("imageId", "backupJobTaskId", "backupJobServiceId", "scriptSha256",
                    "archiveRelativePath", "dataMountSource", "nodeReadbackSha256")}
        payload["imageRef"] = self._openwebui_binding["image"]
        payload.update({"sourceServiceId": self._openwebui_binding["serviceId"],
                        "sourceTaskId": self._openwebui_binding["taskId"],
                        "sourceNodeId": self._openwebui_binding["nodeId"],
                        "sourceServiceSpecSha256": self._openwebui_binding["serviceSpecSha256"]})
        receipt_file = transaction_dir / "backup-receipt.json"
        tenant_reconcile.atomic_write(receipt_file,
                                      (json.dumps({"version": 1, "transactionId": plan.transaction_id,
                                                   "openwebui": payload,
                                                   "owners": owner_backups,
                                                   "archiveSha256": webui["archiveSha256"],
                                                   "databaseSha256": webui["databaseSha256"],
                                                   "chroma": webui["chroma"]}, sort_keys=True,
                                                  separators=(",", ":")) + "\n").encode(),
                                      mode=0o600, parent_mode=0o700)
        receipt = coordinator.BackupReceipt(
            source_generation=plan.source_generation, owner_ids=plan.owner_ids,
            openwebui_archive_sha256=webui["archiveSha256"], webui_database_sha256=webui["databaseSha256"],
            chroma_inventory_sha256=webui["chroma"]["inventorySha256"],
            chroma_collections=webui["chroma"]["collections"], chroma_records=webui["chroma"]["records"],
            lancedb_inventory_sha256_by_owner=tuple(sorted(owner_hashes)))
        self._last_backup_receipt = receipt
        return receipt

    @staticmethod
    def _manager_environment(container_spec: dict) -> dict[str, str]:
        result = {}
        for item in container_spec.get("Env") or []:
            if not isinstance(item, str) or "=" not in item:
                raise ProductionPreflightError("ai01 model manager environment is malformed")
            key, value = item.split("=", 1)
            if not key or key in result:
                raise ProductionPreflightError("ai01 model manager environment is ambiguous")
            result[key] = value
        return result

    def _manager_cas_binding(self, settings: dict, openwebui_node: str) -> dict:
        """Resolve the authoritative ai01 manager from its live ServiceSpec/task."""
        stack = settings["topology"]["stack"]
        service_name = f"{stack}_llama-cpp-reconcile"
        service = _single_inspect(self.docker, "service", service_name)
        spec = service.get("Spec") or {}
        template = spec.get("TaskTemplate") or {}
        container_spec = template.get("ContainerSpec") or {}
        labels = spec.get("Labels") or {}
        mode = spec.get("Mode") or {}
        if (service.get("ID") is None or spec.get("Name") != service_name
                or labels.get("ai-stand.reconcile") != "llama-cpp-reconcile"
                or (mode.get("Replicated") or {}).get("Replicas") != 1):
            raise ProductionBoundaryUnavailable("authoritative model manager ServiceSpec is unavailable")
        environment = self._manager_environment(container_spec)
        repo_target = environment.get("AI_STAND_REPO")
        storage_root = environment.get("STORAGE_ROOT")
        if (not isinstance(repo_target, str) or not Path(repo_target).is_absolute()
                or not isinstance(storage_root, str) or not Path(storage_root).is_absolute()
                or Path(storage_root) != self.paths.storage_root):
            raise ProductionBoundaryUnavailable("ai01 model manager protected roots are not bound")
        mounts = [item for item in container_spec.get("Mounts") or []
                  if isinstance(item, dict) and item.get("Type") == "bind"]
        data_target = str(Path(storage_root) / "ai-stand-data")
        data_rows = [item for item in mounts if item.get("Target") == data_target
                     and item.get("ReadOnly", False) is False]
        repo_rows = [item for item in mounts if item.get("Target") == repo_target
                     and item.get("ReadOnly") is True]
        if (len(data_rows) != 1 or len(repo_rows) != 1
                or not isinstance(data_rows[0].get("Source"), str)
                or not isinstance(repo_rows[0].get("Source"), str)
                or not Path(data_rows[0]["Source"]).is_absolute()
                or not Path(repo_rows[0]["Source"]).is_absolute()):
            raise ProductionBoundaryUnavailable("ai01 authoritative data or repo bind is ambiguous")
        task_ids = _docker_output(self.docker, "service", "ps", "--no-trunc", "--filter",
                                  "desired-state=running", "--quiet", service["ID"]).decode("ascii").split()
        if len(task_ids) != 1 or not re.fullmatch(r"[a-z0-9]{25}", task_ids[0]):
            raise ProductionBoundaryUnavailable("ai01 model manager task is ambiguous")
        task = _single_inspect(self.docker, "task", task_ids[0])
        status = task.get("Status") or {}
        container_id = (status.get("ContainerStatus") or {}).get("ContainerID")
        if (task.get("ID") != task_ids[0] or task.get("ServiceID") != service["ID"]
                or task.get("DesiredState") != "running" or status.get("State") != "running"
                or not re.fullmatch(r"[a-z0-9]{25}", str(task.get("NodeID", "")))
                or task.get("NodeID") != openwebui_node
                or not re.fullmatch(r"[a-f0-9]{64}", str(container_id or ""))):
            raise ProductionBoundaryUnavailable("ai01 model manager task is not colocated with Open WebUI")
        image_ref = container_spec.get("Image")
        if _local_swarm_node(self.docker) == openwebui_node:
            container = _single_inspect(self.docker, "container", container_id)
            image = _single_inspect(self.docker, "image", image_ref)
            image_id = image.get("Id")
            if (container.get("Id") != container_id or container.get("Image") != image_id
                    or (container.get("State") or {}).get("Running") is not True
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(image_id or ""))):
                raise ProductionBoundaryUnavailable("ai01 manager image reference is not mapped to the live task")
        else:
            # The local Docker socket cannot inspect another node's containers
            # or image store. Run a pinned, read-only proof on the manager node
            # and independently recheck the service and task in Swarm.
            own_service, own_task = _running_service(self.docker, stack, 'openclaw-reconcile')
            own_node = _local_swarm_node(self.docker)
            own_container_id = ((own_task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID')
            if (own_task.get('NodeID') != own_node
                    or not re.fullmatch(r'[a-f0-9]{64}', str(own_container_id or ''))):
                raise ProductionBoundaryUnavailable('local reconcile task identity is unavailable')
            own_container = _single_inspect(self.docker, 'container', own_container_id)
            labels = (own_container.get('Config') or {}).get('Labels') or {}
            worker_image = own_container.get('Image')
            if (own_container.get('Id') != own_container_id
                    or (own_container.get('State') or {}).get('Running') is not True
                    or labels.get('com.docker.swarm.service.id') != own_service.get('ID')
                    or labels.get('com.docker.swarm.task.id') != own_task.get('ID')
                    or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(worker_image or ''))):
                raise ProductionBoundaryUnavailable('local reconcile image is not bound to its live task')
            source = 'reconciles/llama-cpp/model-catalog/manager_node_inspect_job.py'
            dependency = 'reconciles/llama-cpp/model-catalog/node_identity.py'
            digest = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            request = {'serviceId': service['ID'], 'serviceName': service_name, 'taskId': task_ids[0],
                       'nodeId': openwebui_node, 'containerId': container_id, 'imageRef': image_ref,
                       'serviceSpecSha256': digest}
            from withdrawal_remote_job import run as run_node_job
            try:
                response = run_node_job(openwebui_node, worker_image, source, (dependency,), request,
                                        [('/var/run/docker.sock', '/var/run/docker.sock', False)], timeout=300)
            except (OSError, ValueError, TimeoutError, subprocess.SubprocessError) as error:
                raise ProductionBoundaryUnavailable('node-local manager identity proof failed') from error
            proof = response.get('result') if isinstance(response, dict) else None
            remote = response.get('remoteJob') if isinstance(response, dict) else None
            if (not isinstance(proof, dict) or not isinstance(remote, dict)
                    or remote.get('nodeId') != openwebui_node or remote.get('imageId') != worker_image
                    or any(proof.get(key) != value for key, value in request.items())
                    or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(proof.get('imageId') or ''))):
                raise ProductionBoundaryUnavailable('node-local manager identity receipt differs')
            after_service = _single_inspect(self.docker, 'service', service['ID'])
            after_task = _single_inspect(self.docker, 'task', task_ids[0])
            if (after_service.get('ID') != service['ID'] or after_service.get('Spec') != spec
                    or after_task.get('ID') != task_ids[0] or after_task.get('ServiceID') != service['ID']
                    or after_task.get('NodeID') != openwebui_node
                    or after_task.get('DesiredState') != 'running'
                    or (after_task.get('Status') or {}).get('State') != 'running'
                    or ((after_task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID') != container_id):
                raise ProductionBoundaryUnavailable('manager service or task changed during node proof')
            image_id = proof['imageId']
        return {
            "serviceId": service["ID"], "serviceName": service_name,
            "serviceSpecSha256": hashlib.sha256(json.dumps(
                spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "taskId": task_ids[0], "nodeId": task["NodeID"],
            "imageRef": image_ref, "imageId": image_id,
            "dataSource": data_rows[0]["Source"], "dataTarget": data_target,
            "repoSource": repo_rows[0]["Source"], "repoTarget": repo_target,
        }

    def _embedding_transition_fence_snapshot(self, plan: coordinator.TransitionPlan,
                                             settings: dict, *, expected_sha256: str | None = None,
                                             permit_nonce: str | None = None) -> tuple[Path, bytes, str]:
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        fence_path = route.with_name(route.name + ".embedding-transition-fence.json")
        with tenant_reconcile.owner_write_lock(route, permit_nonce=permit_nonce):
            value = tenant_reconcile.read_embedding_transition_fence(route)
            if not isinstance(value, dict) or value.get("transactionId") != plan.transaction_id:
                raise ProductionBoundaryUnavailable("ai02 owner route fence is absent or belongs to another transition")
            expected_routes = tuple(sorted((self._owner_requests_cache[owner]["authentikUid"], owner)
                                           for owner in plan.owner_ids))
            actual_routes = tuple(sorted(tuple(item) for item in value.get("routes", [])))
            if actual_routes != expected_routes:
                raise ProductionPreflightError("ai02 owner route fence inventory differs from the transition")
            raw = fence_path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if expected_sha256 is not None and digest != expected_sha256:
                raise ProductionPreflightError("ai02 owner route fence changed during manager CAS")
            return fence_path, raw, digest

    def _create_embedding_cas_permit(self, plan: coordinator.TransitionPlan, proof: dict,
                                     switch_receipt: dict, settings: dict) -> dict:
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        proof_sha = hashlib.sha256((json.dumps(proof, sort_keys=True, separators=(",", ":")) + "\n").encode()).hexdigest()
        switch_sha = hashlib.sha256((json.dumps(switch_receipt, sort_keys=True,
                                                separators=(",", ":")) + "\n").encode()).hexdigest()
        initial_marker = tenant_reconcile.read_owner_write_fence(manifest)
        if (not isinstance(initial_marker, dict) or initial_marker.get("purpose") != "embedding-transition"
                or initial_marker.get("transactionId") != plan.transaction_id
                or initial_marker.get("sourceGeneration") != plan.source_generation
                or initial_marker.get("targetGeneration") != plan.target_generation
                or initial_marker.get("casPermitSha") is not None):
            raise ProductionPreflightError("ai02 whole-owner fence is absent or already bound to a CAS permit")
        nonce = initial_marker["nonce"]
        with tenant_reconcile.owner_write_lock(manifest, permit_nonce=nonce):
            marker = tenant_reconcile.read_owner_write_fence(manifest)
            if marker != initial_marker:
                raise ProductionPreflightError("ai02 owner marker changed before CAS permit publication")
            marker_sha = hashlib.sha256(json.dumps(
                marker, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
            fence_path, fence_raw, fence_sha = self._embedding_transition_fence_snapshot(
                plan, settings, permit_nonce=nonce)
            now = int(time.time())
            permit_data = {
                "version": 1, "transactionId": plan.transaction_id,
                "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
                "consumerProofSha256": proof_sha, "chromaSwitchReceiptSha256": switch_sha,
                "transitionFenceSha256": fence_sha,
                "ownerFenceNonce": nonce, "ownerFenceSha256": marker_sha,
                "sourceReceiptSha256": marker["sourceReceiptSha"],
                "issuedAt": now, "expiresAt": now + 300,
            }
            raw = (json.dumps(permit_data, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            payload_sha = hashlib.sha256(raw).hexdigest()
            name = f"ai-stand-embedding-cas-{plan.transaction_id}-{payload_sha[:8]}"
            labels = {
                "ai-stand.embedding-cas-permit": "true",
                "ai-stand.embedding-cas-permit.transaction-id": plan.transaction_id,
                "ai-stand.embedding-cas-permit.payload-sha256": payload_sha,
            }
            output = _docker_output(self.docker, "config", "create", *sum(( ["--label", f"{key}={value}"]
                                for key, value in labels.items()), []), name, "-", input_bytes=raw)
            config_id = output.decode("ascii").strip()
            if not re.fullmatch(r"[a-z0-9]{25}", config_id):
                raise ProductionBoundaryUnavailable("ai02 could not create the exact manager CAS permit")
            permit = {**permit_data, "name": name, "configId": config_id, "payloadSha256": payload_sha}
            config = _single_inspect(self.docker, "config", config_id)
            config_spec = config.get("Spec") or {}
            try:
                actual = base64.b64decode(config_spec.get("Data", ""), validate=True)
            except (ValueError, TypeError) as error:
                raise ProductionPreflightError("manager CAS permit Config data is unreadable") from error
            if (config.get("ID") != config_id or config_spec.get("Name") != name
                    or config_spec.get("Labels") != labels or actual != raw
                    or hashlib.sha256(actual).hexdigest() != payload_sha):
                raise ProductionPreflightError("manager CAS permit Config identity differs")
            if (fence_path.read_bytes() != fence_raw
                    or tenant_reconcile.read_embedding_transition_fence(route) != json.loads(fence_raw)):
                raise ProductionPreflightError("ai02 owner route fence changed before CAS permit publication")
            updated = tenant_reconcile.bind_embedding_cas_permit_locked(
                manifest, nonce=nonce, expected_marker_sha=marker_sha,
                cas_permit_sha=payload_sha, expires_at=permit_data["expiresAt"])
            if (updated.get("sourceReceiptSha") != permit_data["sourceReceiptSha256"]
                    or updated.get("routeFenceSha") != fence_sha
                    or updated.get("candidateLeaseSha") != marker.get("candidateLeaseSha")):
                raise ProductionPreflightError("bound owner marker differs from the published CAS permit")
            self._embedding_owner_marker_bound_sha256 = hashlib.sha256(json.dumps(
                updated, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
            return permit

    def _remove_embedding_cas_permit(self, permit: dict, plan: coordinator.TransitionPlan,
                                     settings: dict, expected_fence_sha256: str) -> None:
        route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
        with tenant_reconcile.owner_write_lock(manifest, permit_nonce=permit["ownerFenceNonce"]):
            marker = tenant_reconcile.read_owner_write_fence(manifest)
            if (not isinstance(marker, dict) or marker.get("casPermitSha") != permit.get("payloadSha256")
                    or marker.get("sourceReceiptSha") != permit.get("sourceReceiptSha256")):
                raise ProductionPreflightError("ai02 owner marker no longer binds the live CAS permit")
            marker_sha = hashlib.sha256(json.dumps(
                marker, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
            if marker_sha != getattr(self, "_embedding_owner_marker_bound_sha256", None):
                raise ProductionPreflightError("ai02 owner marker changed after CAS permit binding")
            self._embedding_transition_fence_snapshot(
                plan, settings, expected_sha256=expected_fence_sha256,
                permit_nonce=permit["ownerFenceNonce"])
            config = _single_inspect(self.docker, "config", permit["configId"])
            spec = config.get("Spec") or {}
            permit_data = {key: permit[key] for key in (
                "version", "transactionId", "sourceGeneration", "targetGeneration",
                "consumerProofSha256", "chromaSwitchReceiptSha256", "transitionFenceSha256",
                "ownerFenceNonce", "ownerFenceSha256", "sourceReceiptSha256",
                "issuedAt", "expiresAt")}
            expected_raw = (json.dumps(permit_data, sort_keys=True, separators=(",", ":")) + "\n").encode()
            try:
                actual_raw = base64.b64decode(spec.get("Data", ""), validate=True)
            except (ValueError, TypeError) as error:
                raise ProductionPreflightError("manager CAS permit became unreadable before retirement") from error
            expected_labels = {
                "ai-stand.embedding-cas-permit": "true",
                "ai-stand.embedding-cas-permit.transaction-id": plan.transaction_id,
                "ai-stand.embedding-cas-permit.payload-sha256": permit["payloadSha256"],
            }
            if (config.get("ID") != permit["configId"] or spec.get("Name") != permit["name"]
                    or spec.get("Labels") != expected_labels or actual_raw != expected_raw
                    or hashlib.sha256(actual_raw).hexdigest() != permit["payloadSha256"]):
                raise ProductionPreflightError("manager CAS permit changed before retirement")
            # Retain the immutable permit until a signed terminal receipt can
            # release the owner marker. Removing it here would destroy the
            # only manager-side evidence bound to that marker nonce.

    def _run_authoritative_embedding_cas(self, plan: coordinator.TransitionPlan,
                                         proof: dict, switch_receipt: dict,
                                         switch_receipt_sha256: str, settings: dict) -> dict:
        binding = getattr(self, "_openwebui_binding", None)
        if not isinstance(binding, dict):
            raise ProductionBoundaryUnavailable("Open WebUI node identity is required for ai01 CAS")
        manager = self._manager_cas_binding(settings, binding.get("nodeId", ""))
        access_path = tenant_reconcile.absolute_path(
            settings["storage"]["modelAccessSnapshot"], "storage.modelAccessSnapshot")
        data_root = self.paths.storage_root / "ai-stand-data"
        try:
            access_relative = access_path.relative_to(data_root)
        except ValueError as error:
            raise ProductionBoundaryUnavailable(
                "model-access snapshot is outside the authoritative ai01 data bind") from error
        if (not access_relative.parts or ".." in access_relative.parts
                or not re.fullmatch(r"[a-f0-9]{64}", switch_receipt_sha256)):
            raise ProductionPreflightError("authoritative CAS receipt path is invalid")
        code_hashes = {}
        for relative in EMBEDDING_CAS_CODE_FILES:
            path = ROOT / relative
            if (not path.is_file() or path.is_symlink() or path.stat().st_size > 400 * 1024):
                raise ProductionPreflightError("ai01 CAS code inventory is unsafe")
            code_hashes[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
        if (proof.get("chromaSwitchReceiptSha256") != switch_receipt_sha256
                or proof.get("transactionId") != plan.transaction_id):
            raise ProductionPreflightError("consumer proof and Chroma receipt are not bound together")
        permit = self._create_embedding_cas_permit(plan, proof, switch_receipt, settings)
        fence_sha = permit["transitionFenceSha256"]
        catalog_path = MODEL_CATALOG / "catalog.lock.json"
        job_nonce = secrets.token_hex(12)
        request = {
            "transactionId": plan.transaction_id,
            "sourceGeneration": plan.source_generation, "targetGeneration": plan.target_generation,
            "consumerProof": proof,
            "consumerProofSha256": hashlib.sha256((
                json.dumps(proof, sort_keys=True, separators=(",", ":")) + "\n").encode()).hexdigest(),
            "chromaSwitchReceipt": switch_receipt,
            "chromaSwitchReceiptSha256": switch_receipt_sha256,
            "transitionFenceSha256": fence_sha, "permit": permit,
            "managerServiceId": manager["serviceId"], "managerTaskId": manager["taskId"],
            "managerNodeId": manager["nodeId"], "managerImageRef": manager["imageRef"],
            "managerImageId": manager["imageId"], "managerSpecSha256": manager["serviceSpecSha256"],
            "managerDataSource": manager["dataSource"], "managerDataTarget": manager["dataTarget"],
            "managerRepoSource": manager["repoSource"], "managerRepoTarget": manager["repoTarget"],
            "webuiDataSource": binding["source"], "codeHashes": code_hashes,
            "catalogSha256": hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
            "modelAccessRelativePath": access_relative.as_posix(),
            "stack": settings["topology"]["stack"], "tenantStack": settings["topology"]["tenantStack"],
        }
        worker = "reconciles/llama-cpp/model-catalog/embedding_cas_task.py"
        from withdrawal_remote_job import run as run_node_job
        mounts = [
            ("/var/run/docker.sock", "/var/run/docker.sock", False),
            (manager["dataSource"], "/run/ai-stand/data", False),
            (manager["repoSource"], "/run/ai-stand/repo", True),
            (binding["source"], "/run/ai-stand/openwebui", True),
            ("/run/lock", "/run/lock", False),
        ]
        response = run_node_job(manager["nodeId"], manager["imageId"], worker,
                                EMBEDDING_CAS_CODE_FILES, request, mounts, timeout=240,
                                capabilities=('DAC_READ_SEARCH',), nonce=job_nonce)
        remote = response.get("remoteJob") if isinstance(response, dict) else None
        result = response
        if (not isinstance(result, dict) or set(result) != {
                "version", "nonce", "status", "sourceGeneration", "targetGeneration",
                "activeGeneration", "expiresAt", "operationLock", "remoteJob"}
                or result.get("version") != 1 or result.get("nonce") != job_nonce
                or result.get("status") != "promoted"
                or result.get("sourceGeneration") != plan.source_generation
                or result.get("targetGeneration") != plan.target_generation
                or result.get("activeGeneration") != proof.get("desiredGeneration")
                or type(result.get("expiresAt")) is not int
                or result.get("expiresAt") <= int(time.time())
                or not isinstance(remote, dict) or result.get("remoteJob") != remote
                or remote.get("nodeId") != manager["nodeId"]
                or remote.get("imageId") != manager["imageId"]
                or not isinstance(result.get("operationLock"), dict)
                or set(result["operationLock"]) != {"configId", "nonce"}
                or not re.fullmatch(r"[a-z0-9]{25}", str(result["operationLock"].get("configId", "")))
                or not re.fullmatch(r"[a-f0-9]{32}", str(result["operationLock"].get("nonce", "")))):
            raise ProductionBoundaryUnavailable("ai01 authoritative embedding CAS receipt is invalid")
        self._verify_shared_operation_lock(result["operationLock"], require_present=True)
        self._remove_embedding_cas_permit(permit, plan, settings, fence_sha)
        return {"status": "promoted", "sourceGeneration": result["sourceGeneration"],
                "targetGeneration": result["targetGeneration"],
                "activeGeneration": result["activeGeneration"], "expiresAt": result["expiresAt"],
                "operationLock": result["operationLock"],
                "managerNodeId": manager["nodeId"], "managerServiceId": manager["serviceId"],
                "managerTaskId": manager["taskId"], "managerImageId": manager["imageId"],
                "remoteJob": remote}

    def _verify_shared_operation_lock(self, receipt: dict, *, require_present: bool) -> None:
        """Validate the exact cross-reconciler Config lock; never reclaim an unknown lock."""
        name = "ai-stand-operation-lock-v1"
        config_id, nonce = receipt.get("configId"), receipt.get("nonce")
        if (set(receipt) != {"configId", "nonce"}
                or not re.fullmatch(r"[a-z0-9]{25}", str(config_id or ""))
                or not re.fullmatch(r"[a-f0-9]{32}", str(nonce or ""))):
            raise ProductionPreflightError("shared operation lock receipt is malformed")
        rows = _docker_lines(self.docker, "config", "ls", "--filter", f"name={name}",
                             "--format", "{{json .}}")
        if not rows:
            if require_present:
                raise ProductionBoundaryUnavailable("shared operation lock disappeared before terminal proof")
            return
        if len(rows) != 1 or rows[0].get("ID") != config_id:
            raise ProductionBoundaryUnavailable("shared operation lock identity is ambiguous or changed")
        config = _single_inspect(self.docker, "config", config_id)
        spec = config.get("Spec") or {}
        labels = {"ai-stand.operation-lock": "true",
                  "ai-stand.operation-lock.owner": "embedding-transition",
                  "ai-stand.operation-lock.nonce": nonce}
        expected = json.dumps({"nonce": nonce, "owner": "embedding-transition", "version": 1},
                              sort_keys=True, separators=(",", ":")).encode("ascii")
        try:
            data = base64.b64decode(spec.get("Data", ""), validate=True)
        except (ValueError, TypeError) as error:
            raise ProductionPreflightError("shared operation lock payload is invalid") from error
        if (config.get("ID") != config_id or spec.get("Name") != name
                or spec.get("Labels") != labels or data != expected):
            raise ProductionBoundaryUnavailable("shared operation lock owner or canonical payload differs")

    def _release_terminal_shared_operation_lock(self, plan: coordinator.TransitionPlan,
                                               journal: dict) -> None:
        """Release ai01 exclusion only after the durable terminal route proof exists."""
        transaction_dir = (self.paths.storage_root / "ai-stand-data" / "openclaw-tenants"
                           / "embedding-backups" / "openwebui" / plan.transaction_id)
        receipt_path = transaction_dir / "operation-lock-receipt.json"
        released_path = transaction_dir / "operation-lock-released.json"
        try:
            receipt, raw = tenant_quiesce.private_json(receipt_path)
        except FileNotFoundError as error:
            try:
                released, released_raw = tenant_quiesce.private_json(released_path)
            except FileNotFoundError:
                history = journal.get("history")
                no_cas_attempt = (journal.get("phase") == "rolled_back"
                    and isinstance(history, list)
                    and not any(item in history for item in ("committing_active", "active_committed")))
                if no_cas_attempt:
                    return
                raise ProductionBoundaryUnavailable(
                    "terminal transition has no shared operation lock release receipt") from error
            self._validate_terminal_operation_lock_receipt(plan, released, released_raw)
            return
        except (OSError, ValueError, TypeError) as error:
            raise ProductionBoundaryUnavailable("terminal shared operation lock receipt is unavailable") from error
        self._validate_terminal_operation_lock_receipt(plan, receipt, raw)
        lock = {"configId": receipt["configId"], "nonce": receipt["nonce"]}
        already_absent = False
        try:
            self._verify_shared_operation_lock(lock, require_present=True)
        except ProductionBoundaryUnavailable:
            id_rows = _docker_lines(self.docker, "config", "ls", "--filter",
                                    f"id={receipt['configId']}", "--format", "{{json .}}")
            if id_rows:
                raise
            # A new deploy lock may have acquired the fixed name immediately
            # after our exact ID disappeared. Validate it but never remove it.
            name_rows = _docker_lines(self.docker, "config", "ls", "--filter",
                                      "name=ai-stand-operation-lock-v1", "--format", "{{json .}}")
            if name_rows:
                if len(name_rows) != 1 or not re.fullmatch(r"[a-z0-9]{25}", str(name_rows[0].get("ID", ""))):
                    raise ProductionBoundaryUnavailable("replacement operation lock inventory is ambiguous")
                replacement = _single_inspect(self.docker, "config", name_rows[0]["ID"])
                replacement_spec = replacement.get("Spec") or {}
                labels = replacement_spec.get("Labels") or {}
                owner, nonce = (labels.get("ai-stand.operation-lock.owner"),
                                labels.get("ai-stand.operation-lock.nonce"))
                try:
                    replacement_raw = base64.b64decode(replacement_spec.get("Data", ""), validate=True)
                except (ValueError, TypeError) as error:
                    raise ProductionPreflightError("replacement shared lock payload is invalid") from error
                payload = {"nonce": nonce, "owner": owner, "version": 1}
                if (replacement.get("ID") != name_rows[0]["ID"]
                        or replacement_spec.get("Name") != "ai-stand-operation-lock-v1"
                        or owner != "deploy" or labels != {
                            "ai-stand.operation-lock": "true",
                            "ai-stand.operation-lock.owner": "deploy",
                            "ai-stand.operation-lock.nonce": nonce}
                        or not re.fullmatch(r"[a-f0-9]{32}", str(nonce or ""))
                        or replacement_raw != json.dumps(payload, sort_keys=True,
                            separators=(",", ":")).encode("ascii")):
                    raise ProductionBoundaryUnavailable("replacement operation lock is not an exact deploy lock")
            already_absent = True
        if not already_absent:
            _docker_control(self.docker, "config", "rm", receipt["configId"])
            id_rows = _docker_lines(self.docker, "config", "ls", "--filter",
                                    f"id={receipt['configId']}", "--format", "{{json .}}")
            if id_rows:
                raise ProductionBoundaryUnavailable("terminal shared operation lock removal is unconfirmed")
        os.replace(receipt_path, released_path)
        directory_fd = os.open(transaction_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    @staticmethod
    def _validate_terminal_operation_lock_receipt(plan: coordinator.TransitionPlan,
                                                  receipt: Any, raw: bytes) -> None:
        allowed = {"version", "transactionId", "sourceGeneration", "targetGeneration", "configId", "nonce"}
        if (not isinstance(receipt, dict) or set(receipt) != allowed or receipt.get("version") != 1
                or receipt.get("transactionId") != plan.transaction_id
                or receipt.get("sourceGeneration") != plan.source_generation
                or receipt.get("targetGeneration") != plan.target_generation
                or not re.fullmatch(r"[a-z0-9]{25}", str(receipt.get("configId", "")))
                or not re.fullmatch(r"[a-f0-9]{32}", str(receipt.get("nonce", "")))
                or len(raw) > 4096):
            raise ProductionPreflightError("terminal shared operation lock receipt does not match the journal")

    def commit_active(self, plan: coordinator.TransitionPlan,
                      candidate: coordinator.CandidateReceipt) -> None:
        """CAS the active model bundle only from a durable consumer proof.

        The candidate publisher re-attests the exact live model task under the
        model publisher lock. Consumer routes remain fenced until the later
        route proof/reopen phases complete.
        """
        context = getattr(self, "_candidate_context", None)
        if not isinstance(context, dict) or context.get("transactionDirectory") is None:
            raise ProductionBoundaryUnavailable("verified consumer context is unavailable for active CAS")
        transaction_dir = Path(context["transactionDirectory"])
        proof_path = transaction_dir / "consumer-proof.json"
        proof, proof_raw = tenant_quiesce.private_json(proof_path)
        if len(proof_raw) > 1024 * 1024:
            raise ProductionPreflightError("consumer proof exceeds its protected size bound")
        switch_path = transaction_dir / "openwebui-vector-switch.json"
        switch_receipt, switch_raw = tenant_quiesce.private_json(switch_path)
        if (len(switch_raw) > 16384
                or hashlib.sha256(switch_raw).hexdigest() != proof.get("chromaSwitchReceiptSha256")):
            raise ProductionPreflightError("Open WebUI node switch receipt differs from consumer proof")
        state = self._load_protected()
        settings = state["settings"]
        if self.cycle_lock_fd is None:
            raise ProductionBoundaryUnavailable("active embedding CAS requires the inherited OpenClaw cycle lock")
        try:
            cycle_lock_path = Path(os.environ.get("OPENCLAW_CYCLE_LOCK", ""))
            cycle_fd = embedding_phase.locked_cycle(
                cycle_lock_path, inherited_fd=self.cycle_lock_fd)
            try:
                # Lock order: ai02 cycle lock -> ai02 owner-write lock while
                # publishing the short permit -> ai01 model lock in the pinned
                # worker. The durable ai02 route fence remains until terminal
                # proof and is rechecked after the worker returns.
                result = self._run_authoritative_embedding_cas(
                    plan, proof, switch_receipt, hashlib.sha256(switch_raw).hexdigest(), settings)
                lock_receipt = {
                    "version": 1, "transactionId": plan.transaction_id,
                    "sourceGeneration": plan.source_generation,
                    "targetGeneration": plan.target_generation,
                    "configId": result["operationLock"]["configId"],
                    "nonce": result["operationLock"]["nonce"],
                }
                tenant_reconcile.atomic_write(
                    transaction_dir / "operation-lock-receipt.json",
                    (json.dumps(lock_receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                    mode=0o600, parent_mode=0o700)
                state_receipt = self._refresh_authoritative_model_state_cache(
                    plan, result.get("activeGeneration", ""))
                transaction_dir = Path(context["transactionDirectory"])
                receipt_path = transaction_dir / "manager-state-receipt.json"
                tenant_reconcile.atomic_write(
                    receipt_path,
                    (json.dumps(state_receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                    mode=0o600, parent_mode=0o700)
                result["stateCacheReceiptSha256"] = hashlib.sha256(
                    receipt_path.read_bytes()).hexdigest()
            finally:
                os.close(cycle_fd)
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise ProductionPreflightError("active embedding bundle CAS rejected its consumer proof") from error
        if (result.get("status") != "promoted"
                or result.get("sourceGeneration") != plan.source_generation
                or result.get("targetGeneration") != plan.target_generation):
            raise ProductionPreflightError("active embedding bundle CAS returned a mismatched receipt")
        self._active_commit_result = result

    # Expose the implemented staged consumer operations. The independent
    # mutation/recovery gates below still decide whether production may enter
    # this lifecycle; callers cannot bypass the coordinator's revalidation.
    _switch_consumers_implementation = switch_consumers
    _verify_consumers_implementation = verify_consumers


def main() -> int:
    """Production caller used only while the OpenClaw cycle lock is inherited."""
    try:
        operations = ProductionTransitionOperations.from_environment()
        result = operations.recover_unfinished()
        if result is None:
            plan = operations.propose_plan()
            result = operations.run_or_recover(plan)
        else:
            plan = getattr(operations, "_recovery_plan")
        if isinstance(result, coordinator.TransitionResult):
            state = "complete"
            status = 0
        elif isinstance(result, coordinator.TransitionRecoveryResult):
            state = result.state
            status = 0 if state == "complete" else 1
        else:
            state = "invalid_result"
            status = 1
        print(json.dumps({"status": state, "transactionId": plan.transaction_id},
                         sort_keys=True, separators=(",", ":")))
        return status
    except (ProductionBoundaryUnavailable, ProductionPreflightError, coordinator.TransitionRejected,
            coordinator.RollbackIncomplete, OSError, ValueError, KeyError, TypeError) as error:
        # The exception text can contain paths and external state. Emit only a
        # stable category; never include inputs, tokens, or raw subprocess output.
        print("embedding transition stopped: " + type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

