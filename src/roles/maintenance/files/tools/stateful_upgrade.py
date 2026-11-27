#!/usr/bin/env python3
"""Upgrade one stateful component with a cold data snapshot and guarded rollback."""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))

from runtime import swarm as deploy
from tools.backup_postgres import backup as backup_postgres


DOCKER_SOCKET = "unix:///var/run/docker.sock"
STOPPED_STATES = {"complete", "shutdown", "failed", "rejected", "remove", "orphaned"}

# Order matters: stop API/worker writers before their local storage services.
WRITERS = {
    "authentik": {
        "authentik-worker": {"authentik-data/server/data": "/data", "authentik-data/server/templates": "/templates"},
        "authentik-server": {"authentik-data/server/data": "/data", "authentik-data/server/templates": "/templates"},
        "authentik-redis": {"authentik-data/redis": "/data"},
        "authentik-postgresql": {"authentik-data/postgresql": "/var/lib/postgresql"},
    },
    "portainer": {"portainer": {"portainer-data/server": "/data"}},
    "openwebui": {"openwebui": {"openwebui-data/server": "/app/backend/data"}},
    "gitea": {
        "gitea": {"gitea-data/gitea/data": "/var/lib/gitea", "gitea-data/gitea/config": "/etc/gitea",
                  "gitea-data/gitea/backups": "/backup"},
        "gitea-postgresql": {"gitea-data/gitea/postgres": "/var/lib/postgresql"},
    },
    "coder": {
        "coder": {"coder-data/server": "/home/coder"},
        "coder-postgresql": {"coder-data/postgres": "/var/lib/postgresql"},
    },
}
SUPPORTING_SERVICES = {"portainer": ["portainer-agent"], "coder": ["docker-socket-proxy-coder"]}


def _safe_directory(path: Path) -> os.stat_result:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise deploy.DeployError(f"unsafe stateful upgrade directory: {path}")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise deploy.DeployError(f"stateful upgrade path is not a directory: {path}")
    return info


def _sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _tar(args: list[str], log: Path) -> None:
    env = dict(os.environ)
    env.pop("TAR_OPTIONS", None)
    with log.open("ab") as output:
        result = subprocess.run(["tar", *args], env=env, stdout=output, stderr=subprocess.STDOUT,
                                timeout=1800, check=False)
    if result.returncode:
        raise deploy.DeployError("cold archive command failed; see the protected backup log")


def _archive(storage: Path, paths: list[str], directory: Path) -> str:
    archive = directory / "state.tar"
    log = directory / "archive.log"
    options = ["--file", str(archive), "--directory", str(storage), "--numeric-owner", "--acls", "--xattrs"]
    _tar(["--create", *options, "--sparse", "--one-file-system", "--", *paths], log)
    with archive.open("rb") as source:
        os.fsync(source.fileno())
    _tar(["--compare", *options, "--", *paths], log)
    digest = _read_hash(archive)
    deploy._write_private_json(directory / "archive.json", {"sha256": digest, "storagePaths": paths})
    return digest


def _restore_data(storage: Path, paths: list[str], directory: Path, digest: str) -> None:
    archive = directory / "state.tar"
    if _read_hash(archive) != digest:
        raise deploy.DeployError("cold archive SHA-256 changed before restoration")
    restored, failed = directory / "restore-staging", directory / "failed-live-data"
    restored.mkdir(mode=0o700)
    failed.mkdir(mode=0o700)
    options = ["--file", str(archive), "--directory", str(restored), "--numeric-owner", "--acls", "--xattrs"]
    _tar(["--extract", *options, "--same-owner", "--same-permissions", "--", *paths], directory / "archive.log")
    _tar(["--compare", *options, "--", *paths], directory / "archive.log")
    for relative in paths:
        live, replacement, retained = storage / relative, restored / relative, failed / relative
        _safe_directory(live)
        _safe_directory(replacement)
        retained.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    for relative in paths:
        live, replacement, retained = storage / relative, restored / relative, failed / relative
        live.rename(retained)
        try:
            replacement.rename(live)
        except OSError:
            retained.rename(live)
            raise
        _sync_directory(live.parent)
        _sync_directory(retained.parent)
    print(f"stateful upgrade: retained migrated data at {failed}", flush=True)


def _require_writer_paths(storage: Path, component: str, specs: dict, directory: Path) -> list[str]:
    expected = WRITERS[component]
    relatives = sorted({relative for mounts in expected.values() for relative in mounts})
    filesystem = _safe_directory(directory).st_dev
    for relative in relatives:
        target = storage / relative
        if _safe_directory(target).st_dev != filesystem or target.is_mount():
            raise deploy.DeployError(f"cold backup and live directory must share a filesystem: {relative}")
    for local_name, mounts in expected.items():
        live = specs[local_name]["TaskTemplate"]["ContainerSpec"].get("Mounts") or []
        actual = {item["Source"]: item["Target"] for item in live
                  if item.get("Type") == "bind" and not item.get("ReadOnly")}
        expected_mounts = {str(storage / relative): target for relative, target in mounts.items()}
        if actual != expected_mounts or any(item.get("Type") not in {"bind", "tmpfs"} for item in live):
            raise deploy.DeployError(f"stateful upgrade bind inventory differs: {local_name}")
    return relatives


def _require_target_mounts(storage: Path, component: str, rendered: dict) -> None:
    for service, expected in WRITERS[component].items():
        mounts = rendered[service].get("volumes") or []
        actual = {item["source"]: item["target"] for item in mounts
                  if item.get("type") == "bind" and not item.get("read_only")}
        if (actual != {str(storage / relative): target for relative, target in expected.items()}
                or any(item.get("type") not in {"bind", "tmpfs"} for item in mounts)):
            raise deploy.DeployError(f"target stateful upgrade bind inventory differs: {service}")


def _assert_unmounted(api: deploy.DockerEngineAPI, storage: Path, paths: list[str],
                      allowed_services: frozenset[str] = frozenset()) -> None:
    targets = [storage / value for value in paths]
    # tar --one-file-system would silently omit mounted filesystems. A bind
    # can share a device number, so use mountinfo rather than just st_dev.
    for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
        mountpoint = Path(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), line.split()[4]))
        if any(mountpoint.is_relative_to(path) for path in targets):
            raise deploy.DeployError("a selected stateful bind contains a nested filesystem mount")
    for container in api.request("GET", "/containers/json"):
        if container.get("Labels", {}).get("com.docker.swarm.service.name") in allowed_services:
            continue
        for mount in container.get("Mounts") or []:
            if mount.get("Type") != "bind" or not mount.get("RW"):
                continue
            source = Path(mount.get("Source", "")).resolve()
            if any(source.is_relative_to(path) or path.is_relative_to(source) for path in targets):
                raise deploy.DeployError("a live local container still writes to a selected stateful bind")


def _assert_local_tasks(api: deploy.DockerEngineAPI, snapshot: dict, node_id: str) -> None:
    filters = quote(json.dumps({"service": [snapshot["id"]]}), safe="")
    tasks = api.request("GET", f"/tasks?filters={filters}")
    active = [row for row in tasks if row.get("Status", {}).get("State") not in STOPPED_STATES]
    if len(active) != 1 or active[0].get("NodeID") != node_id or active[0]["Status"]["State"] != "running":
        raise deploy.DeployError(f"one running task on the owned node is required: {snapshot['spec']['Name']}")


def _read_known(api: deploy.DockerEngineAPI, name: str, expected: dict) -> dict:
    current = deploy._service_snapshot(api, [name]).get(name)
    if (current is None or current["id"] != expected["id"]
            or deploy._stage_spec_difference_paths(expected["spec"], current["spec"])):
        raise deploy.DeployError(f"ServiceSpec changed outside this upgrade: {name}")
    return current


def _stop(api: deploy.DockerEngineAPI, name: str, expected: dict, stopped: dict) -> None:
    current = _read_known(api, name, expected)
    spec = deepcopy(current["spec"])
    replicas = spec.get("Mode", {}).get("Replicated", {}).get("Replicas")
    if type(replicas) is not int or not 0 <= replicas <= 1:
        raise deploy.DeployError(f"unexpected stateful writer mode: {name}")
    spec["Mode"]["Replicated"]["Replicas"] = 0
    # Record intent before CAS to cover a lost update response.
    stopped[name] = dict(current, spec=spec)
    if replicas:
        api.update_service_spec(current["id"], current["version"], spec)
    filters = quote(json.dumps({"service": [current["id"]]}), safe="")
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        tasks = api.request("GET", f"/tasks?filters={filters}")
        if isinstance(tasks, list) and all(row.get("Status", {}).get("State") in STOPPED_STATES for row in tasks):
            _read_known(api, name, stopped[name])
            return
        time.sleep(2)
    raise deploy.DeployError(f"stateful writer did not stop: {name}")


def _verify_component(profile: dict, component: str, local_node: str) -> None:
    owner = profile["deploymentNode"]
    if owner == local_node:
        deploy._run_installation_check(profile, "--component", component)
        return
    node = profile["nodes"][local_node]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", AI_STAND_CHECK_LOCAL_HOST=node["hostname"])
    env.pop("AI_STAND_SSO_READ_SECRETS_LOCAL", None)
    result = subprocess.run([sys.executable, str(ROOT / "checks/run.py"), "--installation", INSTALLATION,
                             "--component", component], cwd=ROOT, env=env, capture_output=True,
                            text=True, timeout=650, check=False)
    lines = [line for line in result.stdout.splitlines() if line.startswith(("PASS ", "FAIL ", "SKIP "))]
    print("\n".join(lines), flush=True)
    if result.returncode or not lines or any(line.startswith("FAIL ") for line in lines):
        raise deploy.DeployError(f"installation check failed for {component}")


def _cold_upgrade(args: argparse.Namespace, profile: dict, api: deploy.DockerEngineAPI,
                  lease, path: Path, local_node: str, component: str, names: list[str],
                  owner: str | None, before: dict, images: dict[str, str], paths: list[str]) -> None:
    stack = profile["stack"]
    writers = [f"{stack}_{name}" for name in WRITERS[component]]
    backup_root = Path(profile["deployment"]["backupRoot"])
    deploy._ensure_private_directory(backup_root)
    directory = Path(tempfile.mkdtemp(prefix=f"stateful-{component}-", dir=backup_root))
    storage = Path(profile["storage"]["root"])
    deploy._write_private_json(directory / "service-specs.json", {"version": 1, "services": before})
    deploy._write_private_json(directory / "upgrade.json", {"installation": INSTALLATION, "component": component,
                                                           "node": local_node, "targetImages": images})
    print(f"stateful upgrade: protected backup at {directory}", flush=True)

    stopped: dict = {}
    postimage: dict | None = None
    digest = ""
    deploy_started = False
    try:
        if owner is not None:
            _stop(api, owner, before[owner], stopped)
        for name in writers:
            if name.endswith("-postgresql"):
                print(f"stateful upgrade: PostgreSQL archive verified at {backup_postgres(name, directory)}", flush=True)
            _stop(api, name, before[name], stopped)
        _assert_unmounted(api, storage, paths)
        for local_name, mounts in WRITERS[component].items():
            if local_name.endswith("-postgresql"):
                db_mount = storage / next(iter(mounts))
                pg_data = list(db_mount.glob("*/docker/PG_VERSION"))
                if (len(pg_data) != 1 or pg_data[0].read_text(encoding="ascii").strip() != "18"
                        or any((pg_data[0].parent / "pg_tblspc").iterdir())):
                    raise deploy.DeployError("PostgreSQL cold snapshot requires the local version 18 data directory")
        digest = _archive(storage, paths, directory)
        print(f"stateful upgrade: cold archive verified, SHA-256 {digest}", flush=True)
        for name in names:
            _read_known(api, name, stopped.get(name, before[name]))
        deploy._write_private_json(directory / "deploy-started.json",
                                   {"services": stopped, "operationLock": lease.metadata()})
        deploy_started = True
        deploy._command_deploy_locked(args, profile, [path], api, lease)
        postimage = deploy._service_snapshot(api, names)
        for name in names:
            current = postimage.get(name)
            if (current is None or current["id"] != before[name]["id"] or
                    deploy._canonical_image_reference(current["spec"]["TaskTemplate"]["ContainerSpec"]["Image"])
                    != deploy._canonical_image_reference(images[name])):
                raise deploy.DeployError(f"stateful component has an unverified target image: {name}")
        deploy._write_private_json(directory / "deploy-applied.json", {"services": postimage})
        if owner is not None:
            # Component checks (including Portainer endpoint inspection) may use its owner.
            _read_known(api, owner, stopped[owner])
            deploy._restore_service_specs(api, {owner: before[owner]}, {owner: stopped[owner]})
            deploy._wait_service_running(owner, 1, ["docker"], os.environ.copy())
        _verify_component(profile, component, local_node)
        deploy._write_private_json(directory / "finished.json", {"result": "applied-and-checked"})
    except (Exception, KeyboardInterrupt) as error:
        was_pending = lease.keep_pending
        lease.preserve_pending()
        try:
            if was_pending:
                raise deploy.DeployError("deployment attribution is pending")
            if deploy_started:
                expected = postimage or {name: stopped.get(name, before[name]) for name in names}
                current = {name: _read_known(api, name, expected[name]) for name in names}
                if owner is not None:
                    owner_now = deploy._service_snapshot(api, [owner]).get(owner)
                    if owner_now is None or owner_now["id"] != before[owner]["id"]:
                        raise deploy.DeployError("stateful reconcile identity changed during upgrade")
                    if not deploy._stage_spec_difference_paths(before[owner]["spec"], owner_now["spec"]):
                        _stop(api, owner, before[owner], stopped)
                    else:
                        _read_known(api, owner, stopped[owner])
                for name in writers:
                    _stop(api, name, current[name], stopped)
                _assert_unmounted(api, storage, paths)
                _restore_data(storage, paths, directory, digest)
                expected_restore = {name: stopped[name] if name in stopped else current[name] for name in names}
            else:
                wanted = list(stopped)
                current = deploy._service_snapshot(api, wanted)
                expected_restore = {name: stopped[name] for name in current}
            if owner is not None and owner in stopped:
                expected_restore[owner] = stopped[owner]
            # Restore infrastructure/storage before clients, and the reconciler last.
            order = [*([owner] if owner else []), *writers, *(name for name in names if name not in writers)]
            deploy._restore_service_specs(api, {name: before[name] for name in order}, expected_restore)
            for name in reversed(order):
                replicas = (before[name]["spec"].get("Mode", {}).get("Replicated") or {}).get("Replicas")
                if name in expected_restore and type(replicas) is int and replicas:
                    deploy._wait_service_running(name, replicas, ["docker"], os.environ.copy(), timeout=240)
                if name in expected_restore and "Global" in before[name]["spec"]["Mode"]:
                    expected_nodes = deploy._global_service_target_nodes(api, profile, before[name]["spec"])
                    deploy._wait_global_service_nodes(api, before[name]["id"], expected_nodes, stopped=False, timeout=240)
            deploy._write_private_json(directory / "finished.json", {"result": "rolled-back"})
            lease.keep_pending = False
        except (Exception, KeyboardInterrupt) as recovery_error:
            try:
                deploy._write_private_json(directory / "failure.json", {
                    "operationLock": lease.metadata(), "deploymentError": str(error),
                    "recoveryError": str(recovery_error),
                })
            except (OSError, deploy.DeployError):
                pass  # Keep the original recovery error and backup path observable.
            raise deploy.DeployError(f"stateful upgrade rollback incomplete; inspect protected backup {directory}") from recovery_error
        raise deploy.DeployError(f"stateful upgrade failed and was rolled back; backup {directory}") from error


def _preflight(api: deploy.DockerEngineAPI, profile: dict, component: str, node_id: str,
               owner: str | None, names: list[str], images: dict[str, str]) -> tuple[dict, list[str]]:
    stack = profile["stack"]
    inventory = [*names, *([owner] if owner else [])]
    before = deploy._service_snapshot(api, inventory)
    if before.keys() != set(inventory) or any(item["spec"].get("Labels", {}).get("com.docker.stack.namespace") != stack
                                              for item in before.values()):
        raise deploy.DeployError("stateful upgrade requires all existing services owned by the selected stack")
    browser = os.environ.get("AI_STAND_SSO_BROWSER_IMAGE", "")
    if not browser or deploy._run(["docker", "image", "inspect", "--format", "{{.Id}}", browser],
                                  os.environ.copy(), check=False).returncode:
        raise deploy.DeployError("stateful upgrade requires the profile's local SSO browser image")
    for name, image in images.items():
        previous_image = before[name]["spec"]["TaskTemplate"]["ContainerSpec"]["Image"]
        result = deploy._run(["docker", "image", "inspect", "--format", "{{.Id}}", previous_image, image],
                             os.environ.copy(), check=False)
        image_ids = result.stdout.splitlines()
        if result.returncode or len(image_ids) != 2 or any(not re.fullmatch(r"sha256:[a-f0-9]{64}", value) for value in image_ids):
            raise deploy.DeployError(f"stateful upgrade images are not both available: {name}")
    if component == "portainer":
        agent = before[f"{stack}_portainer-agent"]
        expected_nodes = deploy._global_service_target_nodes(api, profile, agent["spec"])
        if not expected_nodes or deploy._global_service_running_nodes(api, agent["id"]) != expected_nodes:
            raise deploy.DeployError("Portainer Agents must be running on their inventory nodes before upgrade")
    if owner is not None and before[owner]["spec"].get("Labels", {}).get("ai-stand.reconcile") != f"{component}-reconcile":
        raise deploy.DeployError("stateful reconciliation writer ownership is unverified")
    writers = frozenset(f"{stack}_{name}" for name in WRITERS[component])
    for name in writers | ({owner} if owner else set()):
        _assert_local_tasks(api, before[name], node_id)
    backup_root = Path(profile["deployment"]["backupRoot"])
    info = _safe_directory(backup_root)
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise deploy.DeployError("stateful backup root must be owned by root with mode 0700")
    storage = Path(profile["storage"]["root"])
    paths = _require_writer_paths(storage, component, {name: before[f"{stack}_{name}"]["spec"]
                                                       for name in WRITERS[component]}, backup_root)
    _assert_unmounted(api, storage, paths, writers)
    return before, paths


def run(installation: str, component: str, *, preflight: bool = False) -> None:
    if os.geteuid() != 0 or os.environ.get("DOCKER_HOST") != DOCKER_SOCKET or os.environ.get("DOCKER_CONTEXT"):
        raise deploy.DeployError("stateful upgrade requires root, the local Docker socket and no Docker context override")
    args = deploy.parse_args(["deploy", "--installation", installation, "--scope", "component",
                              "--component-name", component])
    profile, files, services = deploy.build_plan(args.profile)
    path = deploy.COMPONENTS_DIR / component / "compose.yaml"
    selected = [*WRITERS[component], *SUPPORTING_SERVICES.get(component, [])]
    if (profile["installation"] != installation or component not in profile["components"]
            or path not in files or set(services[path]) != set(selected)
            or Path(profile["deployment"]["sourcePath"]).resolve(strict=True) != ROOT):
        raise deploy.DeployError("stateful upgrade requires the immutable release and its complete component")
    deploy._verify_runtime_source(profile)
    if browser := profile.get("composeEnvironment", {}).get("AI_STAND_SSO_BROWSER_IMAGE"):
        os.environ["AI_STAND_SSO_BROWSER_IMAGE"] = browser
    services_placement = profile["servicePlacement"][component]
    writer_hosts = {name for writer in WRITERS[component] for name in services_placement[writer]["nodes"]}
    if len(writer_hosts) != 1:
        raise deploy.DeployError("stateful upgrade requires the selected writers to share one data owner")
    local_node = next(iter(writer_hosts))
    node = profile["nodes"][local_node]
    expected_host = node["swarmName"].casefold()
    if socket.gethostname().casefold() not in {expected_host, expected_host.split(".", 1)[0]}:
        raise deploy.DeployError(f"run the cold upgrade on {local_node}, which owns the selected state")
    api = deploy._docker_engine_api(args)
    swarm = api.request("GET", "/info").get("Swarm") or {}
    node_id = swarm.get("NodeID")
    if swarm.get("ControlAvailable") is not True or not isinstance(node_id, str) or not node_id:
        raise deploy.DeployError("stateful upgrade requires the local active Swarm manager")
    actual_node = api.request("GET", f"/nodes/{quote(node_id, safe='')}")
    if actual_node["Description"]["Hostname"].casefold() != expected_host:
        raise deploy.DeployError("local Docker manager does not match the inventory writer")

    env = deploy._compose_environment(profile, files, for_plan=True)
    rendered = deploy._run(["docker", "compose", "-f", str(path), "config", "--format", "json"], env)
    target_services = json.loads(rendered.stdout)["services"]
    _require_target_mounts(Path(profile["storage"]["root"]), component, target_services)
    stack = profile["stack"]
    images = {f"{stack}_{name}": value["image"] for name, value in target_services.items()}
    names = [f"{stack}_{name}" for name in selected]
    reconcile = f"{component}-reconcile"
    owner = f"{stack}_{reconcile}" if reconcile in profile["reconciles"] else None
    if preflight:
        _, paths = _preflight(api, profile, component, node_id, owner, names, images)
        print(f"stateful upgrade: read-only preflight passed on {local_node} for {component} ({len(paths)} paths)", flush=True)
        return
    with deploy._operation_lock(api, "deploy") as lease:
        before, paths = _preflight(api, profile, component, node_id, owner, names, images)
        if all(deploy._canonical_image_reference(before[name]["spec"]["TaskTemplate"]["ContainerSpec"]["Image"])
               == deploy._canonical_image_reference(images[name]) for name in names):
            deploy._command_deploy_locked(args, profile, [path], api, lease)
            _verify_component(profile, component, local_node)
            return
        _cold_upgrade(args, profile, api, lease, path, local_node, component, names, owner, before, images, paths)


def _interrupt(_signum, _frame) -> None:
    raise InterruptedError("interrupted stateful upgrade")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--component", choices=sorted(WRITERS), required=True)
    parser.add_argument("--preflight", action="store_true", help="verify mounts, ownership and images without changes")
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, _interrupt)
    signal.signal(signal.SIGHUP, _interrupt)
    try:
        run(args.installation, args.component, preflight=args.preflight)
    except deploy.DeployError as error:
        print(f"stateful upgrade: {error}", file=sys.stderr)
        return 1
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"stateful upgrade failed: {type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
