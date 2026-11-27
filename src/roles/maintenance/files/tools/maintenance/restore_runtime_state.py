#!/usr/bin/env python3
"""Restore a clean-runtime-state transaction before final acceptance.

The reset helper deliberately retains Swarm services, Docker volumes, Secrets,
networks, and stopped workspace containers. This tool restores the archived
filesystem/volume state and exact original ServiceSpecs while those resource
identities are still available.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path, PurePosixPath
from typing import Any


class RestoreError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise RestoreError(message)


def run(command: list[str], *, check: bool = True) -> str:
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and result.returncode:
        detail = result.stderr.strip().splitlines()
        fail(f"command failed ({result.returncode}): {' '.join(command[:3])}: {detail[-1] if detail else 'no detail'}")
    return result.stdout.strip()


def docker(*args: str, check: bool = True) -> str:
    return run(["docker", *args], check=check)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read protected restore metadata {path.name}: {exc}")
    if not isinstance(value, dict):
        fail(f"restore metadata is not an object: {path.name}")
    return value


def remove_tree(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink()


def volume_mountpoint(name: str) -> Path:
    try:
        value = json.loads(docker("volume", "inspect", name))
    except json.JSONDecodeError as exc:
        fail(f"invalid Docker volume metadata for {name}: {exc}")
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        fail(f"Docker volume is unavailable for rollback: {name}")
    mountpoint = value[0].get("Mountpoint")
    if not isinstance(mountpoint, str) or not Path(mountpoint).is_absolute():
        fail(f"Docker volume has no local mountpoint: {name}")
    return Path(mountpoint)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("localhost")
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)


def docker_api_version(connection: UnixHTTPConnection) -> str:
    connection.request("GET", "/version")
    response = connection.getresponse()
    body = response.read()
    if response.status != 200:
        fail("cannot read Docker Engine API version for exact ServiceSpec restore")
    try:
        version = json.loads(body).get("ApiVersion")
    except (json.JSONDecodeError, AttributeError) as exc:
        fail(f"invalid Docker Engine version response: {exc}")
    if not isinstance(version, str) or not version.replace(".", "").isdigit():
        fail("Docker Engine returned an invalid API version")
    return version


def update_service_spec(connection: UnixHTTPConnection, api: str, original: dict[str, Any]) -> None:
    service_id = original.get("ID")
    spec = original.get("Spec")
    name = (spec or {}).get("Name")
    if not isinstance(service_id, str) or not isinstance(name, str) or not isinstance(spec, dict):
        fail("service-spec backup is malformed")
    body = json.dumps(spec, separators=(",", ":")).encode("utf-8")
    inspect = subprocess.run(["docker", "service", "inspect", name], text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if inspect.returncode and ("no such service" in inspect.stderr.lower() or "not found" in inspect.stderr.lower()):
        path = f"/v{api}/services/create"
        connection.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        payload = response.read()
        if response.status != 201:
            detail = payload.decode("utf-8", errors="replace")[:300]
            fail(f"exact ServiceSpec recreation was rejected for {name} (HTTP {response.status}): {detail}")
        try:
            created = json.loads(payload)
        except json.JSONDecodeError as exc:
            fail(f"Docker returned an invalid ServiceCreate receipt for {name}: {exc}")
        if not isinstance(created, dict) or not isinstance(created.get("ID"), str):
            fail(f"Docker did not confirm the recreated service identity: {name}")
        return
    if inspect.returncode:
        fail(f"cannot inspect current Swarm service {name}")
    try:
        current_rows = json.loads(inspect.stdout)
        current = current_rows[0]
    except (json.JSONDecodeError, IndexError, KeyError) as exc:
        fail(f"cannot inspect retained Swarm service {name}: {exc}")
    version = current.get("Version", {}).get("Index")
    if not isinstance(version, int):
        fail(f"current Swarm service version is unavailable: {name}")
    path = f"/v{api}/services/{current['ID']}/update?version={version}"
    connection.request("POST", path, body=body, headers={"Content-Type": "application/json"})
    response = connection.getresponse()
    payload = response.read()
    if response.status != 200:
        detail = payload.decode("utf-8", errors="replace")[:300]
        fail(f"exact ServiceSpec restore was rejected for {name} (HTTP {response.status}): {detail}")


def wait_service(name: str, spec: dict[str, Any], timeout: int = 600) -> None:
    mode = spec.get("Mode") or {}
    replicas = (mode.get("Replicated") or {}).get("Replicas")
    if type(replicas) is not int:
        # The restore order still applies to global services; their expected
        # task count depends on live node eligibility, so wait for at least
        # one running desired task and a completed update.
        replicas = None
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = docker("service", "ps", "--filter", "desired-state=running", "--format", "{{.CurrentState}}", name, check=False)
        states = current.splitlines()
        running = sum(state.startswith("Running") for state in states)
        if replicas == 0 and running == 0:
            return
        if replicas is not None and replicas > 0 and running == replicas:
            return
        if replicas is None and running > 0:
            status = docker("service", "inspect", "--format", "{{if .UpdateStatus}}{{.UpdateStatus.State}}{{end}}", name, check=False)
            if status in ("", "completed"):
                return
        time.sleep(2)
    fail(f"restored Swarm service did not reach its original target: {name}")


def safe_member_path(name: str) -> PurePosixPath:
    relative = PurePosixPath(name)
    if relative.is_absolute() or not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        fail("backup archive contains an unsafe path")
    return relative


def target_for_member(name: str, storage: Path, volumes: dict[str, Path]) -> Path:
    relative = safe_member_path(name)
    if relative.parts[0] == "storage":
        return storage.joinpath(*relative.parts[1:])
    if relative.parts[0] == "docker-volumes" and len(relative.parts) >= 2:
        mountpoint = volumes.get(relative.parts[1])
        if mountpoint is None:
            fail("backup archive references an unregistered Docker volume")
        return mountpoint.joinpath(*relative.parts[2:])
    fail("backup archive contains an unexpected top-level path")


def apply_member(member: tarfile.TarInfo, source: tarfile.TarFile, target: Path) -> None:
    if not (member.isdir() or member.isfile() or member.issym()):
        fail("backup archive contains an unsupported special file")
    target.parent.mkdir(parents=True, exist_ok=True)
    if member.isdir():
        target.mkdir(parents=True, exist_ok=True)
    elif member.issym():
        if target.exists() or target.is_symlink():
            remove_tree(target)
        os.symlink(member.linkname, target)
    else:
        stream = source.extractfile(member)
        if stream is None:
            fail("backup archive file could not be read")
        if target.exists() or target.is_symlink():
            remove_tree(target)
        with stream, target.open("wb") as output:
            shutil.copyfileobj(stream, output, length=1024 * 1024)
    if not member.issym():
        os.chown(target, member.uid, member.gid)
        os.chmod(target, member.mode)
    elif hasattr(os, "lchown"):
        os.lchown(target, member.uid, member.gid)


def reset_targets(plan: dict[str, Any], storage: Path, volumes: dict[str, Path]) -> None:
    path_records = sorted(plan.get("pathsToReset", []), key=lambda item: (len(Path(item["path"]).parts), item["path"]))
    roots: list[Path] = []
    for record in path_records:
        relative = Path(record.get("path", ""))
        if relative.is_absolute() or not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
            fail("reset plan contains an unsafe storage path")
        path = storage / relative
        if not any(path == root or root in path.parents for root in roots):
            roots.append(path)
    for path in roots:
        remove_tree(path)
    for filename in plan.get("rootSecretsToReset", []):
        if not isinstance(filename, str) or Path(filename).name != filename:
            fail("reset plan contains an unsafe secret filename")
        path = storage / "_secrets" / filename
        if path.exists() or path.is_symlink():
            remove_tree(path)
    for mountpoint in volumes.values():
        if mountpoint.is_symlink() or not mountpoint.is_dir():
            fail("Docker volume mountpoint is missing or unsafe during rollback")
        for child in list(mountpoint.iterdir()):
            remove_tree(child)


def restore(args: argparse.Namespace) -> None:
    if os.geteuid() != 0:
        fail("restore must run as root")
    backup_dir = Path(args.backup_dir).resolve(strict=True)
    info = backup_dir.stat()
    if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) not in (0o700, 0o750):
        fail("backup directory must be owned by root with mode 0700 or 0750")
    plan = read_json(backup_dir / "plan.json")
    transaction = read_json(backup_dir / "transaction.json")
    if plan.get("planHash") != transaction.get("planHash"):
        fail("backup plan hash does not match its transaction journal")
    storage = Path(plan.get("storageRoot", ""))
    if not storage.is_absolute() or storage.is_symlink():
        fail("backup plan has an unsafe storage root")
    archive = backup_dir / "state.tar"
    checksum = backup_dir / "state.tar.sha256"
    archive_verified = False
    if archive.is_file() and checksum.is_file():
        checksum_fields = checksum.read_text(encoding="ascii").split()
        if len(checksum_fields) != 2 or checksum_fields[1] != "state.tar" or len(checksum_fields[0]) != 64:
            fail("state archive checksum record is malformed")
        if sha256(archive) != checksum_fields[0]:
            fail("state archive checksum verification failed")
        archive_verified = True
    elif transaction.get("status") not in {"prepared", "services-quiesced"}:
        fail("reset advanced beyond quiesce without a verified archive")
    manifest = backup_dir / "service-specs.sha256"
    manifest_rows = manifest.read_text(encoding="ascii").splitlines()
    specs: list[dict[str, Any]] = []
    for line in manifest_rows:
        digest, filename = line.split("  ", 1)
        path = backup_dir / "service-specs" / filename
        if sha256(path) != digest:
            fail("protected ServiceSpec checksum verification failed")
        specs.append(read_json(path))
    names = {((item.get("Spec") or {}).get("Name")) for item in specs}
    for name in sorted(names):
        rows = docker("service", "ps", name, "--filter", "desired-state=running", "--format", "{{.CurrentState}}", check=False).splitlines()
        if any(row.startswith("Running") for row in rows):
            fail(f"stop replacement service before restoring original data: {name}")
    volumes: dict[str, Path] = {}
    for record in plan.get("volumesToReset", []):
        name = record.get("name")
        if not isinstance(name, str):
            fail("reset plan contains an invalid Docker volume name")
        volumes[name] = volume_mountpoint(name)
    if archive_verified:
        reset_targets(plan, storage, volumes)
        with tarfile.open(archive, "r:") as source:
            members = source.getmembers()
            for member in members:
                safe_member_path(member.name.rstrip("/"))
                if member.isfile() and (member.size < 0 or member.size > (1 << 50)):
                    fail("backup archive contains an invalid file size")
            ordered = sorted(members, key=lambda item: (0 if item.isdir() else 2 if item.issym() else 1,
                                                        item.name.count("/"), item.name))
            for member in ordered:
                target = target_for_member(member.name.rstrip("/"), storage, volumes)
                if target != storage and storage not in target.parents and not any(v == target or v in target.parents for v in volumes.values()):
                    fail("backup archive target escapes its authorized roots")
                apply_member(member, source, target)

    connection = UnixHTTPConnection("/var/run/docker.sock")
    api = docker_api_version(connection)
    stop_order = {item.get("name"): item.get("stopOrder", 50) for item in plan.get("servicesToReset", [])}
    stop_order.update({item.get("name"): item.get("stopOrder", 50) for item in plan.get("servicesToQuiesce", [])})
    for original in sorted(specs, key=lambda item: -int(stop_order.get((item.get("Spec") or {}).get("Name"), 50))):
        update_service_spec(connection, api, original)
        wait_service(original["Spec"]["Name"], original["Spec"])
    connection.close()
    stopped_containers = plan.get("containersToStop", []) + plan.get("containersToQuiesce", [])
    seen_containers: set[str] = set()
    for record in stopped_containers:
        identifier = record.get("id")
        if not identifier or identifier in seen_containers or record.get("initialState") != "running":
            continue
        seen_containers.add(identifier)
        current = json.loads(docker("container", "inspect", identifier, check=False) or "[]")
        if current and current[0].get("State", {}).get("Status") == "exited":
            docker("container", "start", identifier, check=False)
    print(json.dumps({"status": "restore-applied", "backupDirectory": str(backup_dir),
                      "servicesRestored": len(specs), "volumesRestored": len(volumes) if archive_verified else 0,
                      "dataRestored": archive_verified}, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Restore a guarded ai-stand runtime reset")
    parser.add_argument("--backup-dir", required=True)
    parser.add_argument("--apply", action="store_true", required=True,
                        help="required explicit acknowledgement; restores data and ServiceSpecs")
    args = parser.parse_args(argv)
    restore(args)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RestoreError as exc:
        print(f"[ai-stand-restore] ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
    except OSError as exc:
        print(f"[ai-stand-restore] ERROR: filesystem or process operation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
