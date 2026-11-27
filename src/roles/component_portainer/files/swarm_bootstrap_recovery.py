#!/usr/bin/env python3
"""Narrow, journalled Portainer Swarm restore for a failed bootstrap.

This is not wired into deployment until interrupted-operation recovery has
been exercised on an isolated Swarm. Old data are renamed and retained.
"""
from __future__ import annotations

import copy
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import stat
import subprocess
import time
import urllib.error
import urllib.request

import bootstrap_reconcile as bootstrap
import uuid_scope
import prepare_reconcile as prepare


class RecoveryError(Exception):
    pass


def save_journal(path: Path, value: dict) -> None:
    temporary = path.parent / (".bootstrap-recovery-" + secrets.token_hex(12))
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        prepare.fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def snapshot(api, name: str) -> dict:
    # The backup is produced by `docker service inspect`. Docker CLI may add
    # decoded defaults that are absent from a direct Engine response even
    # using the same API version; compare and restore the same representation.
    result = subprocess.run(['docker', 'service', 'inspect', name], capture_output=True, timeout=30, check=False)
    if result.returncode:
        raise RecoveryError('service_inspection_failed')
    try:
        rows = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        raise RecoveryError('service_inspection_failed') from None
    current = rows[0] if isinstance(rows, list) and len(rows) == 1 else None
    if (not isinstance(current, dict) or not isinstance(current.get("ID"), str)
            or type((current.get("Version") or {}).get("Index")) is not int
            or not isinstance(current.get("Spec"), dict) or current["Spec"].get("Name") != name):
        raise RecoveryError("service_inspection_failed")
    engine = api.inspect_service(name)
    if (not isinstance(engine, dict) or engine.get('ID') != current['ID']
            or engine.get('Version') != current.get('Version')):
        raise RecoveryError('docker_endpoint_mismatch')
    return {"id": current["ID"], "version": current["Version"]["Index"], "spec": current["Spec"]}


def update(api, name: str, service_id: str, expected: dict, desired: dict) -> None:
    current = snapshot(api, name)
    if current["id"] != service_id or current["spec"] != expected:
        raise RecoveryError("service_spec_changed")
    if expected != desired:
        api.update_service_spec(service_id, current["version"], desired)
    after = snapshot(api, name)
    if after["id"] != service_id or after["spec"] != desired:
        raise RecoveryError("service_update_unverified")


def check_spec(spec: dict, expected_data: Path) -> None:
    mode = spec.get("Mode", {}).get("Replicated", {})
    container = spec.get("TaskTemplate", {}).get("ContainerSpec", {})
    mounts = container.get("Mounts", [])
    ports = spec.get("EndpointSpec", {}).get("Ports", [])
    if (mode.get("Replicas") != 1 or not isinstance(mounts, list)
            or sum(1 for m in mounts if m.get("Target") == "/data" and m.get("Type") == "bind"
                   and m.get("Source") == str(expected_data)) != 1
            or "--no-setup-token" not in (container.get("Args") or [])
            or not any(p.get("TargetPort") == 9443 and p.get("PublishedPort") == 9443
                       and p.get("PublishMode") == "host" for p in ports)):
        raise RecoveryError("unsupported_service_spec")


def restore_archive(path: Path) -> None:
    """POST the unencrypted native archive only to Portainer's host loopback."""
    boundary = "ai-stand-" + secrets.token_hex(16)
    start = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="backup.tar.gz"\r\n'
             f'Content-Type: application/gzip\r\n\r\n').encode()
    end = f"\r\n--{boundary}--\r\n".encode()
    connection = http.client.HTTPSConnection("127.0.0.1", 9443, timeout=120,
                                            context=ssl._create_unverified_context())
    try:
        connection.putrequest("POST", "/api/restore")
        connection.putheader("Content-Type", "multipart/form-data; boundary=" + boundary)
        connection.putheader("Content-Length", str(len(start) + path.stat().st_size + len(end)))
        connection.endheaders()
        connection.send(start)
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                connection.send(block)
        connection.send(end)
        response = connection.getresponse()
        response.read(65536)
        if response.status != 200:
            raise RecoveryError("native_restore_failed")
    except (OSError, http.client.HTTPException):
        raise RecoveryError("native_restore_outcome_unknown") from None
    finally:
        connection.close()


def check_loopback(url: str) -> int:
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    try:
        with opener.open("https://127.0.0.1:9443" + url, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except OSError:
        raise RecoveryError("portainer_loopback_unavailable") from None


def load_journal(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 1_048_576):
            raise RecoveryError("recovery_journal_invalid")
        value = json.load(stream)
    if not isinstance(value, dict) or value.get("version") != 2:
        raise RecoveryError("recovery_journal_invalid")
    return value


def recover(api, *, profile: dict, backup: Path, users_before: list[dict], profile_restore,
            wait_stopped, wait_running) -> Path:
    """Restore exact data on the same node, retaining the post-failure data-dir.

    The caller must hold the deployment lock, prove node placement, and provide
    a target-limited Authentik profile_restore callback with a verified token.
    """
    storage = Path(profile["storage"]["root"])
    state = storage / "ai-stand-data/portainer-reconcile-state"
    prepare.secure_directory(state)
    backup_root = Path(profile["deployment"]["backupRoot"])
    prepare.secure_directory(backup_root)
    if backup.parent != backup_root or not backup.name.startswith("portainer-uuid-"):
        raise RecoveryError("backup_location_invalid")
    prepare.secure_directory(backup)
    manifest = json.loads((backup / "sha256.json").read_text(encoding="utf-8"))
    for name in ("portainer.tar.gz", "service-specs.json"):
        if not isinstance(manifest.get(name), str) or uuid_scope.checksum(backup / name) != manifest[name]:
            raise RecoveryError("backup_checksum_mismatch")
    records = json.loads((backup / "service-specs.json").read_text(encoding="utf-8"))
    name = profile["stack"] + "_portainer"
    matches = [row for row in records if row.get("Spec", {}).get("Name") == name]
    if len(matches) != 1 or not isinstance(matches[0].get("ID"), str):
        raise RecoveryError("saved_service_spec_invalid")
    original = matches[0]["Spec"]
    service_id = matches[0]["ID"]
    source = storage / "portainer-data/server"
    if not storage.is_absolute() or source.is_symlink() or source.parent.is_symlink():
        raise RecoveryError("portainer_data_path_invalid")
    check_spec(original, source)
    journal = state / "bootstrap-recovery.json"
    stopped = copy.deepcopy(original)
    stopped["Mode"]["Replicated"]["Replicas"] = 0
    if journal.exists() or journal.is_symlink():
        record = load_journal(journal)
        aside = Path(record.get("retained", ""))
        if (set(record) != {"version", "phase", "service", "service_id", "source", "retained", "backup", "users"}
                or record["service"] != name or record["service_id"] != service_id
                or record["source"] != str(source) or record["backup"] != str(backup)
                or record["users"] != users_before or aside.parent != source.parent
                or not __import__('re').fullmatch(r"server-bootstrap-failed-[0-9a-f]{24}", aside.name)
                or aside.is_symlink()):
            raise RecoveryError("recovery_journal_invalid")
    else:
        before = snapshot(api, name)
        if before["id"] != service_id or before["spec"] != original or not source.is_dir():
            raise RecoveryError("service_spec_changed")
        aside = source.parent / ("server-bootstrap-failed-" + secrets.token_hex(12))
        if aside.exists() or aside.is_symlink():
            raise RecoveryError("recovery_already_pending")
        record = {"version": 2, "phase": "start", "service": name, "service_id": service_id,
                  "source": str(source), "retained": str(aside), "backup": str(backup), "users": users_before}
        save_journal(journal, record)
    def phase(value: str):
        record["phase"] = value
        save_journal(journal, record)
    def ensure_spec(desired: dict):
        current = snapshot(api, name)
        if current["id"] != service_id or current["spec"] not in (original, stopped):
            raise RecoveryError("service_spec_changed")
        update(api, name, service_id, current["spec"], desired)
    if record["phase"] == "start":
        phase("stop-requested")
    if record["phase"] == "stop-requested":
        if not source.is_dir() or aside.exists():
            raise RecoveryError("recovery_data_changed")
        ensure_spec(stopped)
        wait_stopped(name)
        phase("rename-requested")
    if record["phase"] == "rename-requested":
        ensure_spec(stopped)
        wait_stopped(name)
        if source.is_dir() and not aside.exists():
            os.rename(source, aside)
            prepare.fsync_directory(source.parent)
        elif source.exists() or not aside.is_dir():
            raise RecoveryError("recovery_data_changed")
        phase("empty-directory-requested")
    if record["phase"] == "empty-directory-requested":
        ensure_spec(stopped)
        wait_stopped(name)
        if not aside.is_dir():
            raise RecoveryError("recovery_data_changed")
        info = aside.stat()
        if not source.exists():
            os.mkdir(source, stat.S_IMODE(info.st_mode))
        if not source.is_dir() or any(source.iterdir()):
            raise RecoveryError("recovery_data_changed")
        os.chown(source, info.st_uid, info.st_gid)
        prepare.fsync_directory(source.parent)
        phase("empty-start-requested")
    if record["phase"] == "empty-start-requested":
        if not source.is_dir() or not aside.is_dir():
            raise RecoveryError("recovery_data_changed")
        ensure_spec(original)
        wait_running(name, 1)
        if check_loopback("/api/users/admin/check") != 404:
            raise RecoveryError("fresh_portainer_not_empty")
        phase("native-restore-requested")
        restore_archive(backup / "portainer.tar.gz")
        phase("restart-stop-requested")
    elif record["phase"] == "native-restore-requested":
        # An interrupted POST may have applied. It must never be repeated or
        # interpreted as success without an independent verified postimage.
        raise RecoveryError("native_restore_outcome_unknown")
    if record["phase"] == "restart-stop-requested":
        ensure_spec(stopped)
        wait_stopped(name)
        phase("restart-start-requested")
    if record["phase"] == "restart-start-requested":
        ensure_spec(original)
        wait_running(name, 1)
        phase("verify-restored")
    if record["phase"] not in ("verify-restored", "profile-restore-requested", "complete"):
        raise RecoveryError("recovery_journal_invalid")
    if not source.is_dir() or not aside.is_dir() or source.is_symlink() or aside.is_symlink():
        raise RecoveryError("recovery_data_changed")
    current = snapshot(api, name)
    if current["id"] != service_id or current["spec"] != original:
        raise RecoveryError("service_spec_changed")
    wait_running(name, 1)
    if check_loopback("/api/status") != 200:
        raise RecoveryError("restored_portainer_unavailable")
    client = bootstrap.Client("https://" + profile["domains"]["authentik"], "https://" + profile["domains"]["portainer"])
    admin = client.call(client.portainer + "/api/auth", {"Username": "admin",
        "Password": bootstrap.protected(storage / "_secrets/portainer-admin-password")}).get("jwt")
    if not isinstance(admin, str) or not admin:
        raise RecoveryError("restored_admin_login_failed")
    import reconcile
    portainer = reconcile.Api("Portainer", client.portainer, Path("/nonexistent"), header="Authorization",
                              prefix="Bearer ", token_reader=lambda: admin)
    rows = portainer.request("GET", "/api/users")
    if not isinstance(rows, list):
        raise RecoveryError("restored_users_unavailable")
    users = sorted(({"id": row.get("Id"), "username": row.get("Username"), "role": row.get("Role")}
                    for row in rows), key=lambda row: row["id"])
    if users != users_before:
        raise RecoveryError("restored_users_mismatch")
    if record["phase"] != "complete":
        phase("profile-restore-requested")
        profile_restore()  # Must compare the current token and be idempotent.
    if snapshot(api, name)["spec"] != original:
        raise RecoveryError("restored_service_spec_mismatch")
    phase("complete")
    return aside
