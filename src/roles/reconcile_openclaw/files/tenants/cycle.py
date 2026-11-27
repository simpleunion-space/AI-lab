#!/usr/bin/env python3
"""Reconcile external model providers, Telegram, and tenant OpenClaw once per minute."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse

try:
    import fcntl
except ModuleNotFoundError:  # Importable by local tooling; the service itself requires POSIX flock.
    fcntl = None


def run(argv: list[str], *, cycle_lock_fd: int | None = None,
        capture_json_status: bool = False,
        env_overrides: dict[str, str] | None = None) -> int | tuple[int, str | None]:
    run_options = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "check": False}
    child_env = os.environ.copy()
    if env_overrides:
        child_env.update(env_overrides)
    if env_overrides:
        run_options["env"] = child_env
    if cycle_lock_fd is not None:
        if fcntl is None or type(cycle_lock_fd) is not int or cycle_lock_fd < 0:
            raise ValueError("invalid inherited cycle lock descriptor")
        child_env["OPENCLAW_CYCLE_LOCK_FD"] = str(cycle_lock_fd)
        run_options.update(env=child_env, pass_fds=(cycle_lock_fd,))
    result = subprocess.run(argv, **run_options)
    # Child reconcilers emit only redacted diagnostics; preserve their useful
    # output without ever printing a credential value from this wrapper.
    if capture_json_status:
        status = None
        try:
            payload = json.loads(result.stdout or b"{}")
            value = payload.get("status") if isinstance(payload, dict) else None
            if value in {"received", "unchanged", "unavailable"}:
                status = value
        except (ValueError, UnicodeError):
            pass
        print("[openclaw-cycle] embedding candidate receive status: " + (status or "invalid"), flush=True)
        return result.returncode, status
    if result.stdout:
        sys.stdout.buffer.write(result.stdout)
        sys.stdout.buffer.flush()
    return result.returncode


def chat_default_changed(active: dict, desired: dict) -> bool:
    """Keep candidate relay optional when the desired chat model is unchanged."""
    def default(value):
        source = value.get("applied") if isinstance(value, dict) and "applied" in value else value
        rows = source.get("inference") if isinstance(source, dict) else None
        if not isinstance(rows, list):
            raise ValueError("invalid inference inventory")
        found = [row.get("id") for row in rows if isinstance(row, dict)
                 and row.get("role") == "chat" and row.get("default") is True]
        if len(found) != 1 or not isinstance(found[0], str) or not found[0]:
            raise ValueError("ambiguous default chat")
        return found[0]
    return default(active) != default(desired)


def publish_chat_transition_to_authority(candidate_url: str, key_path: Path,
                                         candidate_path: Path, model_state: Path) -> dict:
    """Publish only the protected owner journal; active model state stays authoritative on ai01."""
    model_catalog = Path(__file__).resolve().parents[2] / "llama-cpp/model-catalog"
    if str(model_catalog) not in sys.path:
        sys.path.insert(0, str(model_catalog))
    from chat_transition import transition_key
    from desired import read_protected_json
    from ready_relay import publish_chat_transition, read_relay_key

    candidate = read_protected_json(candidate_path)
    journal_path = model_state / "chat-transitions" / f"{transition_key(candidate)}.json"
    journal = read_protected_json(journal_path)
    parsed = urllib.parse.urlsplit(candidate_url)
    receipt_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc,
                                           "/v1/chat-transition", "", ""))
    return publish_chat_transition(receipt_url, read_relay_key(key_path), journal)


def cache_authoritative_chat_state(payload: dict, storage_root: Path) -> tuple[Path, Path, Path | None, Path]:
    """Materialize a signed, expiring read-only projection; never commit it as model authority."""
    if not storage_root.is_absolute():
        raise ValueError("chat state cache path must be absolute")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                           / "llama-cpp/model-catalog"))
    from publish_ready import atomic_private_json

    cache_root = storage_root / "ai-stand-data/openclaw-tenants/model-catalog/authoritative-cache"
    if any(part.is_symlink() for part in (cache_root, *cache_root.parents)):
        raise ValueError("chat state cache path contains a symlink")
    cache_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for path in (cache_root,):
        info = path.stat()
        if info.st_uid != 0 or (info.st_mode & 0o777) != 0o700:
            raise ValueError("chat state cache directory must be root-owned 0700")
    state_dir = cache_root / payload["stateHash"]
    state_dir.mkdir(mode=0o700, exist_ok=True)
    info = state_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or (info.st_mode & 0o777) != 0o700:
        raise ValueError("chat state cache snapshot directory is unsafe")
    values = {"active.json": payload["active"], "desired.json": payload["desired"],
              "instances.json": payload["profile"], "image-pins.json": payload["pins"],
              "budgets.json": payload["budgets"], "desired-receipt.json": payload["desiredReceipt"]}
    for name, value in values.items():
        target = state_dir / name
        if target.is_symlink():
            raise ValueError("chat state cache file is a symlink")
        atomic_private_json(target, value)
    marker = {"version": 1, "authority": "signed-model-ready-relay-read-only-cache",
              "stateHash": payload["stateHash"], "generatedAt": payload["generatedAt"],
              "expiresAt": payload["expiresAt"]}
    atomic_private_json(state_dir / "relay-cache.json", marker)
    candidate_path = state_dir / "chat-candidate.json" if payload["candidate"] is not None else None
    if candidate_path is not None:
        atomic_private_json(candidate_path, payload["candidate"])
    ready_path = state_dir / "ready.json"
    atomic_private_json(ready_path, payload["active"]["ready"])
    return state_dir, state_dir / "instances.json", candidate_path, ready_path


def unfinished_embedding_journal(directory: Path, storage_root: Path | None = None) -> bool:
    """Find unfinished transitions and terminal journals with lock release pending."""
    if not directory.exists() and not directory.is_symlink():
        return False
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("embedding journal directory is unsafe")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                           / "llama-cpp/model-migration"))
    import embedding_coordinator
    entries = sorted(path for path in directory.glob("*.json")
                     if re.fullmatch(r"[a-f0-9]{24}\.json", path.name))
    if len(entries) > 128:
        raise ValueError("embedding journal inventory exceeds its bound")
    pending = False
    for path in entries:
        if path.is_symlink() or not path.is_file():
            raise ValueError("embedding journal path is unsafe")
        try:
            record = embedding_coordinator.DurableJournal(path, owner_uid=0).read()
        except embedding_coordinator.JournalError as error:
            raise ValueError("protected embedding journal is corrupt") from error
        if record["phase"] not in embedding_coordinator._JOURNAL_TERMINAL:
            pending = True
            continue
        if storage_root is not None:
            receipt = (storage_root / "ai-stand-data" / "openclaw-tenants"
                       / "embedding-backups" / "openwebui" / path.stem
                       / "operation-lock-receipt.json")
            try:
                receipt_info = receipt.lstat()
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(receipt_info.st_mode) or stat.S_ISLNK(receipt_info.st_mode)
                    or receipt_info.st_uid != 0 or receipt_info.st_mode & 0o077):
                raise ValueError("terminal shared operation lock receipt is unsafe")
            pending = True
    return pending


def close_chat_candidate_routes(config: Path, storage_root: Path, candidate_path: Path,
                                fence: dict) -> None:
    """Close only owners captured by the fenced chat preimage, preserving peers."""
    tenants_dir = Path(__file__).resolve().parent
    model_catalog = Path(__file__).resolve().parents[2] / "llama-cpp/model-catalog"
    for value in (tenants_dir, model_catalog):
        if str(value) not in sys.path:
            sys.path.insert(0, str(value))
    from desired import read_protected_json
    from chat_transition import transition_key
    import reconcile
    import refresh_routes

    settings = read_protected_json(config)
    manifest_path = reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
    route_path = reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
    candidate = read_protected_json(candidate_path)
    key_id = transition_key(candidate)
    if (fence.get("purpose") != "chat-candidate-transition"
            or fence.get("transitionKey") != key_id
            or candidate.get("activeGeneration") != fence.get("sourceGeneration")
            or candidate.get("desiredGeneration") != fence.get("targetGeneration")):
        raise ValueError("chat route closure candidate differs from the owner fence")
    source_path = (storage_root / "ai-stand-data/openclaw-tenants/model-catalog"
                   / "chat-source-snapshots" / f"{key_id}.json")
    source = read_protected_json(source_path)
    source_sha = hashlib.sha256(json.dumps(source, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=True).encode("ascii")).hexdigest()
    if (source.get("key") != key_id or source_sha != fence.get("sourceSnapshotSha256")
            or source.get("nodeId") != fence.get("nodeId")):
        raise ValueError("chat route closure source snapshot differs from the owner fence")
    tenant_stack = settings["topology"]["tenantStack"]
    affected = set()
    for row in source.get("services", []):
        name = row.get("name") if isinstance(row, dict) else None
        match = re.fullmatch(re.escape(tenant_stack) + r"_gateway-([0-9a-f]{24})", str(name))
        if match:
            affected.add(match.group(1))
    if not affected:
        raise ValueError("chat route closure has no source owner inventory")
    manifest = read_protected_json(manifest_path)
    owners = manifest.get("tenants") if isinstance(manifest, dict) else None
    if (not isinstance(owners, dict) or not affected <= set(owners)
            or any(not isinstance(owners[item], dict) for item in affected)):
        raise ValueError("chat route closure owner inventory differs from the protected manifest")
    lease = int(settings.get("routeLeaseSeconds", 900))
    raw, gateways, _ready = refresh_routes.read_route(route_path, lease, int(time.time()))
    uid_to_tenant = {}
    for tenant_id, tenant in owners.items():
        uid = str(tenant.get("authentikUid", "")).lower()
        if not re.fullmatch(r"[a-f0-9]{64}", uid) or uid in uid_to_tenant:
            raise ValueError("chat route closure owner UID inventory is invalid")
        uid_to_tenant[uid] = tenant_id
    targeted = {uid for uid, tenant_id in uid_to_tenant.items() if tenant_id in affected}
    lines = raw.decode("utf-8").splitlines()
    separator = lines.index("")
    for uid in targeted:
        expected = (f"gateway-{uid_to_tenant[uid]}:18789", uid_to_tenant[uid])
        if uid in gateways and gateways[uid] not in {expected, ("127.0.0.1:18083", None)}:
            raise ValueError("chat route closure found an unexpected owner destination")
        gateway_line = f'    "{uid}" "127.0.0.1:18083";'
        status_line = f'    "{uid}" 503;'
        for index in range(3, separator - 1):
            if lines[index].startswith(f'    "{uid}" '):
                lines[index] = gateway_line
                break
        for index in range(separator + 3, len(lines) - 1):
            if lines[index].startswith(f'    "{uid}" '):
                lines[index] = status_line
                break
    closed = ("\n".join(lines) + "\n").encode("utf-8")
    with reconcile.owner_write_lock(manifest_path, permit_nonce=fence.get("nonce")):
        reconcile._write_route_map_locked(route_path, closed)
        latest = route_path.read_bytes()
        if latest != closed:
            raise ValueError("chat route closure did not persist exactly")
    source_route_hash = source.get("files", {}).get(str(route_path), {}).get("sha256")
    postimage_path = source_path.with_name(f"{key_id}.postimage.json")
    postimage = read_protected_json(postimage_path)
    post_route_hash = postimage.get("fileHashes", {}).get(str(route_path))
    if (not isinstance(source_route_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", source_route_hash)
            or not isinstance(post_route_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", post_route_hash)):
        raise ValueError("chat route closure lacks exact source and postimage route hashes")
    service_rows = []
    for prior in source.get("services", []):
        rows = reconcile.docker_json("docker", ["service", "inspect", prior["serviceId"]])
        if not isinstance(rows, list) or len(rows) != 1 or rows[0].get("ID") != prior["serviceId"]:
            raise ValueError("chat route closure cannot attest the current source service")
        service = rows[0]
        spec = service.get("Spec")
        version = (service.get("Version") or {}).get("Index")
        task_ids = subprocess.run(["docker", "service", "ps", "--no-trunc", "--quiet",
                                  prior["serviceId"]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 timeout=40, check=True).stdout.decode("ascii").split()
        if (not isinstance(spec, dict) or type(version) is not int or version <= 0
                or len(task_ids) != 1):
            raise ValueError("chat route closure service attestation is incomplete")
        tasks = reconcile.docker_json("docker", ["inspect", "--type", "task", task_ids[0]])
        task = tasks[0] if isinstance(tasks, list) and len(tasks) == 1 else None
        if (not isinstance(task, dict) or task.get("ID") != task_ids[0]
                or task.get("ServiceID") != prior["serviceId"] or task.get("NodeID") != source["nodeId"]
                or task.get("DesiredState") != "running"
                or (task.get("Status") or {}).get("State") != "running"):
            raise ValueError("chat route closure task is not the captured running owner task")
        service_rows.append({"serviceId": prior["serviceId"], "name": prior["name"],
                             "version": version, "specSha256": hashlib.sha256(
                                 json.dumps(spec, sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=True).encode("ascii")).hexdigest(),
                             "taskId": task_ids[0], "nodeId": source["nodeId"]})
    import chat_source_snapshot
    intermediate_files = {}
    for raw_path in sorted(source.get("files", {})):
        try:
            current_bytes = chat_source_snapshot.protected_bytes(Path(raw_path))
        except FileNotFoundError:
            intermediate_files[raw_path] = None
        else:
            intermediate_files[raw_path] = hashlib.sha256(current_bytes).hexdigest()
    return {"version": 1, "key": key_id, "nonce": fence.get("nonce"),
            "nodeId": source["nodeId"], "routePath": str(route_path),
            "sourceSnapshotSha256": source_sha,
            "sourceRouteMapSha256": source_route_hash,
            "postimageSha256": postimage.get("postimageSha256"),
            "postRouteMapSha256": post_route_hash,
            "closedRouteMapSha256": hashlib.sha256(closed).hexdigest(),
            "ownerIds": sorted(affected), "services": service_rows,
            "intermediateFileHashes": intermediate_files,
            "generatedAt": int(time.time())}


def clear_terminal_chat_rollback(state_payload: dict, candidate_path: Path,
                                 manifest_path: Path, storage_root: Path) -> bool:
    """Validate manager rollback proof, clear its exact fence, retain candidate/runtime."""
    terminal = state_payload.get("rollbackTerminal") if isinstance(state_payload, dict) else None
    if terminal is None:
        return False
    candidate_path = Path(candidate_path)
    if not candidate_path.is_absolute() or candidate_path.is_symlink():
        raise ValueError("terminal rollback candidate path is unsafe")
    model_catalog = Path(__file__).resolve().parents[2] / "llama-cpp/model-catalog"
    if str(model_catalog) not in sys.path:
        sys.path.insert(0, str(model_catalog))
    from desired import read_protected_json
    from chat_transition import transition_key
    import reconcile

    candidate = read_protected_json(candidate_path)
    key_id = transition_key(candidate)
    candidate_sha = hashlib.sha256(json.dumps(
        candidate, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
    active = state_payload.get("active") if isinstance(state_payload, dict) else None
    if (not isinstance(terminal, dict) or terminal.get("phase") != "rolled-back"
            or terminal.get("key") != key_id
            or terminal.get("candidateLeaseSha256") != candidate_sha
            or terminal.get("sourceGeneration") != candidate.get("activeGeneration")
            or terminal.get("targetGeneration") != candidate.get("desiredGeneration")
            or terminal.get("sourceModel") != candidate.get("source", {}).get("id")
            or terminal.get("targetModel") != candidate.get("candidate", {}).get("id")
            or not isinstance(active, dict)
            or active.get("ready", {}).get("generation") != terminal.get("sourceGeneration")
            or hashlib.sha256(json.dumps(active, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=True).encode("ascii")).hexdigest()
               != terminal.get("activeSha256")):
        raise ValueError("manager terminal rollback receipt is foreign to the local candidate or source")
    snapshots = (Path(storage_root) / "ai-stand-data/openclaw-tenants/model-catalog/chat-source-snapshots")
    local_receipt_path = snapshots / f"{key_id}.rollback-receipt.json"
    if local_receipt_path.exists() or local_receipt_path.is_symlink():
        if local_receipt_path.is_symlink():
            raise ValueError("local chat rollback receipt is unsafe")
        local = read_protected_json(local_receipt_path)
        permit = local.get("restorePermit") if isinstance(local, dict) else None
        manager = local.get("managerReceipt") if isinstance(local, dict) else None
        if (not isinstance(permit, dict) or not isinstance(manager, dict)
                or permit.get("nonce") != terminal.get("restoreNonce")
                or permit.get("managerReceiptSha256") != terminal.get("managerReceiptSha256")
                or hashlib.sha256(json.dumps(permit, sort_keys=True, separators=(",", ":"),
                                             ensure_ascii=True).encode("ascii")).hexdigest()
                   != terminal.get("restorePermitSha256")
                or manager.get("terminalReceiptSha256") != terminal.get("rollbackTerminalRecordSha256")):
            raise ValueError("local rollback receipt differs from the manager terminal proof")
    current = reconcile.read_owner_write_fence(Path(manifest_path))
    if current is not None:
        if (current.get("transitionKey") != key_id
                or current.get("sourceGeneration") != terminal.get("sourceGeneration")
                or current.get("targetGeneration") != terminal.get("targetGeneration")
                or current.get("nonce") != terminal.get("restoreNonce")):
            raise ValueError("owner fence differs from manager terminal rollback receipt")
        with reconcile.owner_write_lock(Path(manifest_path), permit_nonce=terminal["restoreNonce"]):
            latest = reconcile.read_owner_write_fence(Path(manifest_path))
            if latest != current:
                raise ValueError("owner fence changed while consuming rollback receipt")
            if current.get("purpose") == "chat-source-restore":
                if current.get("managerReceiptSha256") != terminal.get("managerReceiptSha256"):
                    raise ValueError("chat source restore fence differs from terminal rollback receipt")
                reconcile.clear_chat_source_fence_locked(
                    Path(manifest_path), nonce=terminal["restoreNonce"],
                    manager_receipt_sha256=terminal["managerReceiptSha256"],
                    terminal_receipt_sha256=terminal["receiptSha256"],
                    expected_terminal_receipt_sha256=terminal["receiptSha256"])
            elif current.get("purpose") == "chat-candidate-transition":
                reconcile.clear_chat_candidate_fence_locked(
                    Path(manifest_path), nonce=terminal["restoreNonce"], transition_key=key_id,
                    terminal_receipt_sha256=terminal["receiptSha256"],
                    expected_terminal_receipt_sha256=terminal["receiptSha256"])
            else:
                raise ValueError("unrelated owner fence blocks terminal rollback recovery")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--lock-file", type=Path, required=True)
    args = parser.parse_args()
    if not args.config.is_absolute() or not args.repo.is_absolute() or not args.lock_file.is_absolute():
        parser.error("config, repo and lock paths must be absolute")
    if fcntl is None:
        print("[openclaw-cycle] POSIX flock is unavailable; refusing to run without a process lock", flush=True)
        return 1
    args.lock_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(args.lock_file, flags, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[openclaw-cycle] skipped: another cycle holds the lock", flush=True)
            return 0
        relay = 0
        model_state_relay_failed = False
        relay_url = os.environ.get("OPENCLAW_MODEL_READY_RELAY_URL", "").strip()
        candidate_url = os.environ.get("OPENCLAW_CHAT_CANDIDATE_URL", "").strip()
        candidate_out = os.environ.get("OPENCLAW_CHAT_CANDIDATE_OUTPUT", "").strip()
        relay_profile = os.environ.get("OPENCLAW_MODEL_READY_PROFILE", "").strip()
        relay_out = os.environ.get("OPENCLAW_MODEL_READY_OUTPUT", "").strip()
        relay_key = os.environ.get("OPENCLAW_MODEL_READY_KEY", "").strip()
        storage_root = os.environ.get("STORAGE_ROOT", "").strip()
        model_state = Path(storage_root) / "ai-stand-data" / "models" if storage_root else None
        active_path = model_state / "active.json" if model_state is not None else None
        model_state_available = (model_state is not None and model_state.is_absolute()
                                 and active_path is not None and active_path.is_file())
        state_payload = None
        candidate_available = False
        chat_source_snapshot_path = None
        chat_source_postimage = None
        chat_source_postimage_accepted = False
        chat_candidate_path = None
        chat_settings = None
        chat_restore_recovery = False
        chat_candidate_recovery = False
        chat_pending_fence = None
        tenant_env_overrides = {}
        if relay_url:
            values = (relay_profile, relay_out, relay_key)
            if (not storage_root or not Path(storage_root).is_absolute()
                    or not all(value and Path(value).is_absolute() for value in values)):
                print("[openclaw-cycle] authoritative model-state relay configuration is incomplete", flush=True)
                relay = 1
                model_state_relay_failed = True
                model_state_available = False
            else:
                try:
                    model_catalog = args.repo / "reconciles/llama-cpp/model-catalog"
                    if str(model_catalog) not in sys.path:
                        sys.path.insert(0, str(model_catalog))
                    from ready_relay import fetch_chat_state, read_relay_key
                    relay_parts = urllib.parse.urlsplit(relay_url)
                    if (relay_parts.path != "/v1/local-models" or relay_parts.query or relay_parts.fragment
                            or relay_parts.username or relay_parts.password):
                        raise ValueError("invalid configured model-ready relay URL")
                    if candidate_url:
                        candidate_parts = urllib.parse.urlsplit(candidate_url)
                        if (candidate_parts.scheme != relay_parts.scheme
                                or candidate_parts.hostname != relay_parts.hostname
                                or candidate_parts.port != relay_parts.port
                                or candidate_parts.path != "/v1/chat-candidate"
                                or candidate_parts.query or candidate_parts.fragment
                                or candidate_parts.username or candidate_parts.password):
                            raise ValueError("chat candidate and model-state relays do not share one endpoint")
                    state_url = urllib.parse.urlunsplit(
                        (relay_parts.scheme, relay_parts.netloc, "/v1/chat-state", "", ""))
                    state_payload = fetch_chat_state(
                        state_url, read_relay_key(Path(relay_key)), model_catalog / "catalog.lock.json")
                    model_state, profile_cache, candidate_cache, ready_cache = cache_authoritative_chat_state(
                        state_payload, Path(storage_root))
                    active_path = model_state / "active.json"
                    model_state_available = True
                    candidate_available = state_payload["candidate"] is not None
                    tenant_env_overrides = {"OPENCLAW_MODEL_READY_PROFILE": str(profile_cache),
                                            "OPENCLAW_MODEL_READY_OUTPUT": str(ready_cache)}
                    if candidate_cache is not None:
                        tenant_env_overrides["OPENCLAW_CHAT_CANDIDATE_OUTPUT"] = str(candidate_cache)
                except (ImportError, OSError, ValueError, TypeError, KeyError, urllib.error.URLError):
                    print("[openclaw-cycle] authoritative model-state relay unavailable", flush=True)
                    relay = 1
                    model_state_relay_failed = True
                    model_state_available = False
        elif candidate_url:
            # A chat candidate without the authoritative read-only state relay
            # cannot safely resolve active/default inputs on this node.
            print("[openclaw-cycle] chat candidate requires authoritative model-state relay", flush=True)
            relay = 1
            model_state_relay_failed = True
            model_state_available = False
        embedding_candidate_output = os.environ.get("OPENCLAW_EMBEDDING_CANDIDATE_OUTPUT", "").strip()
        embedding_recovery_failed = False
        embedding_transition_pending = False
        candidate_fresh = False
        if embedding_candidate_output:
            if not Path(embedding_candidate_output).is_absolute():
                print("[openclaw-cycle] embedding candidate output path is invalid", flush=True)
                relay = 1
            else:
                candidate_status, candidate_receive_state = run([
                    sys.executable,
                    str(args.repo / "reconciles/llama-cpp/model-catalog" / "embedding_candidate_config.py"),
                    "receive", "--output", embedding_candidate_output,
                ], capture_json_status=True)
                candidate_fresh = candidate_receive_state in {"received", "unchanged"}
                if candidate_status:
                    print("[openclaw-cycle] embedding candidate Config unavailable or invalid", flush=True)
                    relay = 1
        # Journal recovery is independent of candidate receipt success and
        # candidate expiry. An interrupted transaction can only recover from
        # its protected journal snapshot, never from a refreshed target lease.
        try:
            repo_root = Path(__file__).resolve().parents[3]
            sys.path.insert(0, str(repo_root / "reconciles/llama-cpp/model-catalog"))
            from desired import read_protected_json
            candidate_path = (Path(embedding_candidate_output) if embedding_candidate_output
                              and Path(embedding_candidate_output).is_absolute() else
                              Path(storage_root) / "ai-stand-data/openclaw-tenants/model-catalog"
                              / "embedding-candidate.json" if storage_root and Path(storage_root).is_absolute() else None)
            try:
                candidate_record = read_protected_json(candidate_path) if candidate_path else None
            except FileNotFoundError:
                candidate_record = None
            expiry = candidate_record.get("expiresAt") if isinstance(candidate_record, dict) else None
            settings_module = repo_root / "reconciles/openclaw/tenants"
            sys.path.insert(0, str(settings_module))
            from reconcile import absolute_path, read_settings_document
            tenant_settings = read_settings_document(args.config)
            manifest_raw = (tenant_settings.get("storage") or {}).get("manifest")
            manifest = absolute_path(manifest_raw, "storage.manifest")
            journal_pending = unfinished_embedding_journal(
                manifest.parent / "embedding-journals", Path(storage_root))
            route_raw = (tenant_settings.get("storage") or {}).get("routeMap")
            route_path = absolute_path(route_raw, "storage.routeMap") if route_raw else None
            if route_path is not None:
                from reconcile import read_embedding_transition_fence
                fence_pending = read_embedding_transition_fence(route_path) is not None
            else:
                fence_pending = False
            if ((candidate_fresh and type(expiry) is int and expiry > int(time.time()))
                    or journal_pending or fence_pending):
                # The long transition/recovery has its own supervisor budget
                # in this same service. Keep the shared cycle lock until we
                # return; its worker can then acquire the lock and run the
                # durable coordinator. Do not race it with ordinary applies.
                embedding_transition_pending = True
        except Exception:
            print("[openclaw-cycle] protected embedding candidate or recovery journal cannot be read", flush=True)
            # A corrupt journal cannot authorize data restore, but the protected
            # global fence has its own owner inventory. Close every recorded
            # route independently before returning to the scheduler.
            try:
                tenant_dir = Path(__file__).resolve().parent
                if str(tenant_dir) not in sys.path:
                    sys.path.insert(0, str(tenant_dir))
                from reconcile import absolute_path, close_fenced_embedding_routes, read_settings_document
                protected_settings = read_settings_document(args.config)
                route_path = absolute_path(protected_settings["storage"]["routeMap"], "storage.routeMap")
                close_fenced_embedding_routes(route_path)
            except Exception:
                # Keep the cycle fail-closed. The durable fence remains for
                # operator recovery if its owner inventory cannot be trusted.
                pass
            relay = 1
            embedding_recovery_failed = True
        if embedding_recovery_failed:
            # A failed or corrupt transition journal can coexist with a
            # partially reopened owner. Do not let ordinary reconcile mutate
            # stacks or routes while recovery evidence is unavailable.
            return 1
        if embedding_transition_pending:
            print("[openclaw-cycle] embedding transition delegated; ordinary mutations deferred", flush=True)
            return 0
        if model_state_relay_failed:
            # A stale local bundle or profile on ai02 is not a substitute for
            # current authoritative state from ai01. Do not apply tenant specs.
            return 1
        try:
            tenants_dir = Path(__file__).resolve().parent
            if str(tenants_dir) not in sys.path:
                sys.path.insert(0, str(tenants_dir))
            from reconcile import absolute_path, read_owner_write_fence, read_settings_document
            protected_settings = read_settings_document(args.config)
            manifest_path = absolute_path(protected_settings["storage"]["manifest"], "storage.manifest")
            owner_fence = read_owner_write_fence(manifest_path)
            if (isinstance(owner_fence, dict)
                    and owner_fence.get("purpose") == "chat-source-restore"):
                chat_restore_recovery = True
                chat_pending_fence = owner_fence
            elif (isinstance(owner_fence, dict)
                  and owner_fence.get("purpose") == "chat-candidate-transition"):
                chat_candidate_recovery = True
                chat_pending_fence = owner_fence
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            print("[openclaw-cycle] owner write fence cannot be verified", flush=True)
            return 1
        if isinstance(state_payload, dict) and isinstance(state_payload.get("rollbackTerminal"), dict):
            try:
                if not clear_terminal_chat_rollback(
                        state_payload, Path(candidate_out), manifest_path, Path(storage_root)):
                    raise ValueError("manager rollback terminal receipt was not consumed")
                chat_restore_recovery = False
                chat_candidate_recovery = False
                chat_pending_fence = None
                print("[openclaw-cycle] verified terminal chat rollback; reconciling source state", flush=True)
            except (ImportError, OSError, ValueError, KeyError, TypeError, RuntimeError):
                print("[openclaw-cycle] terminal chat rollback receipt is invalid or stale", flush=True)
                return 1
        if (chat_candidate_recovery and not candidate_available and isinstance(state_payload, dict)
                and isinstance(state_payload.get("terminal"), dict)):
            try:
                candidate_path = Path(candidate_out)
                if not candidate_path.is_absolute() or candidate_path.is_symlink():
                    raise ValueError("saved chat candidate path is unsafe")
                from desired import read_protected_json
                from chat_transition import transition_key
                from reconcile import clear_chat_candidate_fence_locked, owner_write_lock
                saved_candidate = read_protected_json(candidate_path)
                terminal = state_payload["terminal"]
                candidate_sha = hashlib.sha256(json.dumps(
                    saved_candidate, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
                key_id = transition_key(saved_candidate)
                if (candidate_sha != chat_pending_fence.get("candidateLeaseSha256")
                        or key_id != chat_pending_fence.get("transitionKey")
                        or saved_candidate.get("activeGeneration") != chat_pending_fence.get("sourceGeneration")
                        or saved_candidate.get("desiredGeneration") != chat_pending_fence.get("targetGeneration")
                        or terminal.get("key") != key_id
                        or terminal.get("sourceGeneration") != chat_pending_fence.get("sourceGeneration")
                        or terminal.get("targetGeneration") != chat_pending_fence.get("targetGeneration")
                        or state_payload.get("active", {}).get("ready", {}).get("generation")
                           != chat_pending_fence.get("targetGeneration")):
                    raise ValueError("manager terminal promotion receipt differs from the durable owner fence")
                # A manager bundle CAS is not enough to release owner writers:
                # confirm the actual post-promotion Gateway defaults and routes.
                owner_manifest = read_protected_json(manifest_path)
                tenants = owner_manifest.get("tenants") if isinstance(owner_manifest, dict) else None
                active_config = state_payload.get("active", {}).get("applied", {})
                defaults = [row.get("id") for row in active_config.get("inference", [])
                            if isinstance(row, dict) and row.get("role", "chat") == "chat"
                            and row.get("default") is True]
                generation = chat_pending_fence["targetGeneration"]
                if not isinstance(tenants, dict) or not tenants or len(defaults) != 1:
                    raise ValueError("promoted owner inventory or chat default is unavailable")
                # The authoritative active bundle now resolves tenants to the
                # promoted model. Apply only the ordinary tenant reconcile with
                # the exact durable nonce; integrations and all other writers
                # stay outside this narrow completion step.
                reconcile_command = [
                    sys.executable,
                    str(args.repo / "reconciles/openclaw/tenants/reconcile.py"),
                    "--config", str(args.config), "--apply", "--model-state", str(model_state)]
                if run(reconcile_command, cycle_lock_fd=lock.fileno(),
                       env_overrides={"OPENCLAW_OWNER_WRITE_PERMIT_NONCE": chat_pending_fence["nonce"]}):
                    raise ValueError("promoted tenant reconciliation did not complete")
                from reconcile import probe_owner_gateway_default, absolute_path
                route_path = absolute_path(protected_settings["storage"]["routeMap"], "storage.routeMap")
                sys.path.insert(0, str(Path(__file__).resolve().parent))
                import refresh_routes
                _route_raw, route_gateways, route_ready = refresh_routes.read_route(
                    route_path, protected_settings.get("routeLeaseSeconds", 900), int(time.time()))
                for tenant_id, tenant in sorted(tenants.items()):
                    uid = str(tenant.get("authentikUid", "")).lower()
                    service_key = tenant.get("serviceKey")
                    expected_route = (f"gateway-{tenant_id}:18789", tenant_id)
                    if (not re.fullmatch(r"[a-f0-9]{24}", str(tenant_id))
                            or not re.fullmatch(r"[a-f0-9]{64}", uid)
                            or not isinstance(service_key, str)
                            or route_gateways.get(uid) != expected_route or uid not in route_ready):
                        raise ValueError("promoted owner route does not match its identity")
                    session_id = f"ai-stand-rollback-{tenant_id}-{generation[:12]}"
                    expected_text = f"ai-stand-rollback-{generation[:12]}-ok"
                    probe_owner_gateway_default(
                        "docker", f"{protected_settings['topology']['tenantStack']}_{service_key}",
                        tenant_id, defaults[0], session_id, expected_text, generation)
                # Authentik group membership is mutable outside the local
                # owner lock. Re-read it after the Gateway turns, immediately
                # before requesting final manager confirmation and clearing.
                from reconcile import (Authentik, read_config, resolved_model_policy,
                                       model_policy_memberships, effective_models, identity_hash,
                                       read_model_catalog)
                fresh_settings = read_config(args.config)
                authentik = Authentik(fresh_settings)
                latest_group, latest_users = authentik.group_members(fresh_settings.get("group", "ai-users"))
                latest_attrs = authentik.service_account_attributes("ai-stand")
                latest_manifest = read_protected_json(manifest_path)
                # The target Compose reconcile legitimately refreshes its
                # service fingerprint. Keep every owner identity, selected
                # model/grant, route policy and unrelated manifest field exact.
                def stable_owner_manifest(value):
                    if not isinstance(value, dict) or not isinstance(value.get("tenants"), dict):
                        raise ValueError("owner manifest is incomplete")
                    rows = {}
                    for tenant_id, tenant in value["tenants"].items():
                        if not isinstance(tenant, dict):
                            raise ValueError("owner manifest tenant is incomplete")
                        rows[tenant_id] = {key: item for key, item in tenant.items()
                                           if key != "serviceFingerprint"}
                    return {key: item for key, item in value.items() if key != "tenants"} | {"tenants": rows}
                if stable_owner_manifest(latest_manifest) != stable_owner_manifest(owner_manifest):
                    raise ValueError("owner identity, owner set, grants, or unrelated manifest fields changed")
                effective_settings = dict(fresh_settings)
                effective_settings["gateway"] = dict(fresh_settings["gateway"], chatModelId=defaults[0])
                provider_models = read_model_catalog(effective_settings)
                current_policy, _restricted = resolved_model_policy(
                    latest_attrs, effective_settings, provider_models, latest_manifest, latest_group)
                if current_policy is None:
                    raise ValueError("current Authentik model policy is unavailable")
                current_memberships = model_policy_memberships(authentik, current_policy, latest_users)
                for tenant_id, tenant in tenants.items():
                    subject = str(tenant.get("subject", "")).lower()
                    uid = str(tenant.get("authentikUid", "")).lower()
                    user = latest_users.get(subject)
                    if (identity_hash(effective_settings["issuer"], subject) != tenant_id
                            or not isinstance(user, dict) or user.get("is_active") is not True
                            or str(user.get("uid", "")).lower() != uid
                            or defaults[0] not in effective_models(
                                current_policy, subject, True, current_memberships.get(subject, []))):
                        raise ValueError("current Authentik owner or target-model permission changed")
                if relay_url:
                    from ready_relay import fetch_chat_state, read_relay_key
                    relay_parts = urllib.parse.urlsplit(relay_url)
                    fresh_state = fetch_chat_state(
                        urllib.parse.urlunsplit((relay_parts.scheme, relay_parts.netloc,
                                                 "/v1/chat-state", "", "")),
                        read_relay_key(Path(relay_key)),
                        args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json")
                    fresh_terminal = fresh_state.get("terminal")
                    stable_terminal = ("key", "sourceGeneration", "targetGeneration", "activeSha256",
                                       "journalSha256", "retirementSha256")
                    if (not isinstance(fresh_terminal, dict)
                            or any(fresh_terminal.get(name) != terminal.get(name) for name in stable_terminal)
                            or fresh_state.get("candidate") is not None
                            or fresh_state.get("active", {}).get("ready", {}).get("generation") != generation):
                        raise ValueError("manager terminal proof changed during Gateway verification")
                    terminal = fresh_terminal
                with owner_write_lock(manifest_path, permit_nonce=chat_pending_fence["nonce"]):
                    clear_chat_candidate_fence_locked(
                        manifest_path, nonce=chat_pending_fence["nonce"], transition_key=key_id,
                        terminal_receipt_sha256=terminal["receiptSha256"],
                        expected_terminal_receipt_sha256=terminal["receiptSha256"])
                print("[openclaw-cycle] manager confirmed chat promotion; owner fence released", flush=True)
                chat_candidate_recovery = False
                chat_pending_fence = None
            except (ImportError, OSError, ValueError, KeyError, TypeError, RuntimeError):
                try:
                    closure = close_chat_candidate_routes(args.config, Path(storage_root), Path(candidate_out),
                                                          chat_pending_fence)
                    if relay_url and relay_key:
                        from ready_relay import publish_chat_source_route_closed, read_relay_key
                        relay_parts = urllib.parse.urlsplit(relay_url)
                        close_url = urllib.parse.urlunsplit(
                            (relay_parts.scheme, relay_parts.netloc, "/v1/chat-source-route-closed", "", ""))
                        publish_chat_source_route_closed(close_url, read_relay_key(Path(relay_key)), closure)
                except (ImportError, OSError, ValueError, KeyError, TypeError, RuntimeError):
                    print("[openclaw-cycle] affected owner routes could not be closed", flush=True)
                print("[openclaw-cycle] promoted chat terminal receipt could not release owner fence", flush=True)
                return 1
        if candidate_available and model_state is not None:
            try:
                model_catalog = args.repo / "reconciles/llama-cpp/model-catalog"
                if str(model_catalog) not in sys.path:
                    sys.path.insert(0, str(model_catalog))
                from chat_source_snapshot import capture as capture_chat_source_snapshot
                from desired import read_protected_json
                from reconcile import read_settings_document
                from publish_ready import atomic_private_json
                from ready_relay import publish_chat_source_snapshot, read_relay_key
                candidate_path = Path(tenant_env_overrides.get("OPENCLAW_CHAT_CANDIDATE_OUTPUT", candidate_out))
                settings = read_settings_document(args.config)
                chat_settings = settings
                chat_candidate_path = candidate_path
                candidate = read_protected_json(candidate_path)
                active_bundle = read_protected_json(model_state / "active.json")
                source_receipt = capture_chat_source_snapshot(
                    candidate, active_bundle, settings, storage_root=Path(storage_root))
                relay_parts = urllib.parse.urlsplit(relay_url)
                source_url = urllib.parse.urlunsplit(
                    (relay_parts.scheme, relay_parts.netloc, "/v1/chat-source-snapshot", "", ""))
                acceptance = publish_chat_source_snapshot(source_url, read_relay_key(Path(relay_key)),
                                                          source_receipt)
                snapshot_root = (Path(storage_root) / "ai-stand-data/openclaw-tenants/model-catalog"
                                 / "chat-source-snapshots")
                chat_source_snapshot_path = snapshot_root / f"{source_receipt['key']}.json"
                local_receipt = snapshot_root / f"{source_receipt['key']}.receipt.json"
                atomic_private_json(local_receipt, {"version": 1, "receipt": source_receipt,
                                                     "acceptance": acceptance})
                if acceptance.get("status") not in {"accepted", "unchanged"}:
                    raise ValueError("authoritative source snapshot was not accepted")
                candidate = read_protected_json(candidate_path)
                candidate_sha = hashlib.sha256(json.dumps(
                    candidate, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
                source_receipt_sha = hashlib.sha256(json.dumps(
                    source_receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
                if chat_candidate_recovery:
                    if (chat_pending_fence.get("transitionKey") != source_receipt["key"]
                            or chat_pending_fence.get("sourceSnapshotSha256") != source_receipt["snapshotSha256"]
                            or chat_pending_fence.get("sourceReceiptSha256") != source_receipt_sha
                            or chat_pending_fence.get("candidateLeaseSha256") != candidate_sha
                            or chat_pending_fence.get("sourceGeneration") != candidate.get("activeGeneration")
                            or chat_pending_fence.get("targetGeneration") != candidate.get("desiredGeneration")
                            or chat_pending_fence.get("nodeId") != source_receipt["nodeId"]):
                        raise ValueError("durable chat candidate fence differs from the current accepted source")
                elif not chat_restore_recovery:
                    from chat_transition import ensure_journal
                    source_manifest = read_protected_json(settings["storage"]["manifest"])
                    source_owners = set((source_manifest.get("tenants") or {}).keys())
                    ensure_journal(model_state, candidate, source_owners,
                                   settings["topology"]["tenantStack"])
                    nonce = secrets.token_hex(12)
                    candidate_fence = {"version": 1, "purpose": "chat-candidate-transition",
                                       "nonce": nonce, "transitionKey": source_receipt["key"],
                                       "sourceSnapshotSha256": source_receipt["snapshotSha256"],
                                       "sourceReceiptSha256": source_receipt_sha,
                                       "candidateLeaseSha256": candidate_sha,
                                       "sourceGeneration": candidate["activeGeneration"],
                                       "targetGeneration": candidate["desiredGeneration"],
                                       "nodeId": source_receipt["nodeId"],
                                       "expiresAt": candidate["expiresAt"]}
                    from reconcile import owner_write_lock, set_chat_candidate_fence_locked
                    with owner_write_lock(manifest_path):
                        set_chat_candidate_fence_locked(manifest_path, candidate_fence)
                    chat_pending_fence = candidate_fence
                    tenant_env_overrides["OPENCLAW_OWNER_WRITE_PERMIT_NONCE"] = nonce
            except (ImportError, OSError, ValueError, KeyError, TypeError, urllib.error.URLError,
                    subprocess.SubprocessError):
                print("[openclaw-cycle] pre-mutation chat source snapshot unavailable", flush=True)
                return 1
        if chat_restore_recovery or chat_candidate_recovery:
            # Recovery must not run integrations or the ordinary reconcile:
            # either could mutate the very source state the durable fence protects.
            integration = tenant = 0
        else:
            integration = run([
                sys.executable, str(args.repo / "reconciles/openclaw/tenants" / "integrations.py"),
                "--config", str(args.config), "--apply",
            ], cycle_lock_fd=lock.fileno(), env_overrides=tenant_env_overrides)
            tenant_command = [
                sys.executable, str(args.repo / "reconciles/openclaw/tenants" / "reconcile.py"),
                "--config", str(args.config), "--apply",
            ]
            if model_state_available:
                tenant_command.extend(["--model-state", str(model_state)])
            if candidate_available:
                tenant_command.extend(["--chat-candidate", tenant_env_overrides.get(
                    "OPENCLAW_CHAT_CANDIDATE_OUTPUT", candidate_out)])
                if chat_source_snapshot_path is None:
                    print("[openclaw-cycle] chat source snapshot path was not established", flush=True)
                    return 1
                tenant_command.extend(["--chat-source-snapshot", str(chat_source_snapshot_path)])
            tenant = run(tenant_command, cycle_lock_fd=lock.fileno(),
                         env_overrides=tenant_env_overrides)
        chat_transition_relay = 0
        if candidate_available and model_state is not None and chat_restore_recovery:
            try:
                from desired import read_protected_json
                from publish_ready import atomic_private_json
                from ready_relay import publish_chat_source_postimage, read_relay_key
                key_id = chat_pending_fence["transitionKey"]
                receipt_path = chat_source_snapshot_path.with_name(f"{key_id}.postimage-receipt.json")
                stored_receipt = read_protected_json(receipt_path) if receipt_path.is_file() else None
                receipt = stored_receipt.get("receipt") if isinstance(stored_receipt, dict) else None
                if not isinstance(receipt, dict):
                    candidate = read_protected_json(chat_candidate_path)
                    post_path = chat_source_snapshot_path.with_name(f"{key_id}.postimage.json")
                    post = read_protected_json(post_path)
                    source = read_protected_json(chat_source_snapshot_path)
                    unsigned = {name: value for name, value in post.items() if name != "postimageSha256"}
                    if (post.get("key") != key_id or post.get("nodeId") != chat_pending_fence.get("nodeId")
                            or post.get("preimageSha256") != hashlib.sha256(
                                json.dumps(source, sort_keys=True, separators=(",", ":"),
                                           ensure_ascii=True).encode("ascii")).hexdigest()
                            or post.get("postimageSha256") != hashlib.sha256(
                                json.dumps(unsigned, sort_keys=True, separators=(",", ":"),
                                           ensure_ascii=True).encode("ascii")).hexdigest()
                            or post.get("candidate") != {
                                "activeGeneration": candidate.get("activeGeneration"),
                                "desiredGeneration": candidate.get("desiredGeneration"),
                                "sourceModel": candidate.get("source", {}).get("id"),
                                "destinationModel": candidate.get("candidate", {}).get("id")}):
                        raise ValueError("protected chat postimage cannot be reconstructed")
                    receipt = {"version": 1, "key": key_id,
                               **post["candidate"], "nodeId": post["nodeId"],
                               "preimageSha256": post["preimageSha256"],
                               "postimageSha256": post["postimageSha256"],
                               "generatedAt": post["generatedAt"],
                               "fileHashes": post["fileHashes"], "services": post["services"]}
                    relay_parts = urllib.parse.urlsplit(relay_url)
                    postimage_url = urllib.parse.urlunsplit(
                        (relay_parts.scheme, relay_parts.netloc, "/v1/chat-source-postimage", "", ""))
                    acceptance = publish_chat_source_postimage(
                        postimage_url, read_relay_key(Path(relay_key)), receipt)
                    atomic_private_json(receipt_path,
                                        {"version": 1, "receipt": receipt, "acceptance": acceptance})
                    stored_receipt = {"receipt": receipt, "acceptance": acceptance}
                if (receipt.get("key") != key_id or not isinstance(stored_receipt.get("acceptance"), dict)
                        or stored_receipt["acceptance"].get("status") not in {"accepted", "unchanged"}):
                    raise ValueError("durable accepted chat postimage receipt is unavailable")
                chat_source_postimage = receipt
                chat_source_postimage_accepted = True
            except (OSError, ValueError, KeyError, TypeError):
                print("[openclaw-cycle] durable chat rollback postimage receipt is unavailable", flush=True)
                return 1
        elif candidate_available and model_state is not None:
            try:
                candidate_path = Path(tenant_env_overrides.get("OPENCLAW_CHAT_CANDIDATE_OUTPUT", candidate_out))
                model_catalog = args.repo / "reconciles/llama-cpp/model-catalog"
                if str(model_catalog) not in sys.path:
                    sys.path.insert(0, str(model_catalog))
                from chat_source_snapshot import capture_postimage
                from desired import read_protected_json
                from publish_ready import atomic_private_json
                from ready_relay import publish_chat_source_postimage, read_relay_key
                candidate = read_protected_json(candidate_path)
                source_postimage = capture_postimage(chat_source_snapshot_path, candidate)
                relay_parts = urllib.parse.urlsplit(relay_url)
                postimage_url = urllib.parse.urlunsplit(
                    (relay_parts.scheme, relay_parts.netloc, "/v1/chat-source-postimage", "", ""))
                acceptance = publish_chat_source_postimage(postimage_url, read_relay_key(Path(relay_key)),
                                                           source_postimage)
                chat_source_postimage = source_postimage
                chat_source_postimage_accepted = acceptance.get("status") in {"accepted", "unchanged"}
                atomic_private_json(chat_source_snapshot_path.with_name(
                    f"{source_postimage['key']}.postimage-receipt.json"),
                    {"version": 1, "receipt": source_postimage, "acceptance": acceptance})
            except (ImportError, OSError, ValueError, KeyError, TypeError, urllib.error.URLError,
                    subprocess.SubprocessError):
                print("[openclaw-cycle] post-reconcile chat source state is not attested", flush=True)
                chat_transition_relay = 1
        if candidate_available and model_state is not None and not chat_transition_relay:
            try:
                candidate_path = Path(tenant_env_overrides.get("OPENCLAW_CHAT_CANDIDATE_OUTPUT", candidate_out))
                publish_chat_transition_to_authority(relay_url, Path(relay_key),
                                                     candidate_path, model_state)
            except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError):
                # Without an acknowledged manager-side journal, promotion stays
                # pending; never make a local OpenClaw receipt authoritative.
                print("[openclaw-cycle] chat transition receipt relay unavailable", flush=True)
                chat_transition_relay = 1
        if (candidate_available and chat_source_postimage_accepted and chat_settings is not None
                and chat_candidate_path is not None
                and (chat_restore_recovery or chat_candidate_recovery or tenant or chat_transition_relay)):
            try:
                model_catalog = args.repo / "reconciles/llama-cpp/model-catalog"
                if str(model_catalog) not in sys.path:
                    sys.path.insert(0, str(model_catalog))
                from chat_source_restore_job import run_source_restore
                from ready_relay import (publish_chat_source_restore_result,
                                         read_relay_key, request_chat_source_restore_permit)
                from reconcile import absolute_path, read_owner_write_fence
                manifest_path = absolute_path(chat_settings["storage"]["manifest"], "storage.manifest")
                pending_fence = read_owner_write_fence(manifest_path)
                restore_nonce = (pending_fence.get("nonce") if isinstance(pending_fence, dict)
                                 and pending_fence.get("purpose") in {
                                     "chat-source-restore", "chat-candidate-transition"} else None)
                if pending_fence is not None and restore_nonce is None:
                    raise ValueError("another owner write fence is already pending")
                relay_parts = urllib.parse.urlsplit(relay_url)
                permit_url = urllib.parse.urlunsplit(
                    (relay_parts.scheme, relay_parts.netloc, "/v1/chat-source-restore-permit", "", ""))
                key = read_relay_key(Path(relay_key))
                permit = request_chat_source_restore_permit(
                    permit_url, key, chat_source_postimage, restore_nonce=restore_nonce)
                restore_result = run_source_restore(
                    node_id=chat_source_postimage["nodeId"],
                    reconcile_service=chat_settings["topology"]["openclawReconcileService"],
                    snapshot_path=chat_source_snapshot_path,
                    postimage_path=chat_source_snapshot_path.with_name(
                        f"{chat_source_postimage['key']}.postimage.json"),
                    candidate_path=chat_candidate_path, manifest_path=manifest_path,
                    route_map_path=absolute_path(chat_settings["storage"]["routeMap"], "storage.routeMap"),
                    storage_root=Path(storage_root), relay_key_path=Path(relay_key),
                    settings_path=args.config, permit=permit)
                result_url = urllib.parse.urlunsplit(
                    (relay_parts.scheme, relay_parts.netloc, "/v1/chat-source-restore-result", "", ""))
                restore_receipt = publish_chat_source_restore_result(
                    result_url, key, chat_source_postimage, restore_result)
                atomic_private_json(chat_source_snapshot_path.with_name(
                    f"{chat_source_postimage['key']}.rollback-receipt.json"),
                    {"version": 1, "restorePermit": permit, "nodeReceipt": restore_result,
                     "managerReceipt": restore_receipt})
                if restore_receipt.get("status") != "complete":
                    raise ValueError("manager has not issued a terminal source-restore receipt")
                terminal_sha = restore_receipt.get("terminalReceiptSha256")
                if not isinstance(terminal_sha, str):
                    raise ValueError("manager terminal source-restore receipt is incomplete")
                from reconcile import clear_chat_source_fence_locked, owner_write_lock
                terminal_fence = read_owner_write_fence(manifest_path)
                if (not isinstance(terminal_fence, dict)
                        or terminal_fence.get("purpose") != "chat-source-restore"
                        or terminal_fence.get("nonce") != permit.get("nonce")
                        or terminal_fence.get("managerReceiptSha256") != permit.get("managerReceiptSha256")):
                    raise ValueError("durable chat restore fence does not match its manager permit")
                with owner_write_lock(manifest_path, permit_nonce=permit["nonce"]):
                    clear_chat_source_fence_locked(
                        manifest_path, nonce=permit["nonce"],
                        manager_receipt_sha256=permit["managerReceiptSha256"],
                        terminal_receipt_sha256=terminal_sha,
                        expected_terminal_receipt_sha256=terminal_sha)
                print("[openclaw-cycle] source rollback and Gateway default proof completed", flush=True)
                return 1
            except (ImportError, OSError, ValueError, KeyError, TypeError, urllib.error.URLError,
                    subprocess.SubprocessError):
                print("[openclaw-cycle] chat source rollback remains fenced and unverified", flush=True)
                return 1
        if relay or integration or tenant or chat_transition_relay:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
