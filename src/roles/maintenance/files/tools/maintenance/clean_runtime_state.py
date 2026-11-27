#!/usr/bin/env python3
"""Plan and perform an explicit, installation-scoped ai-stand state reset.

The executable logic is shared by the module. Ownership is declared by the
installation registry; this command never fans out over SSH and never guesses
that an unregistered path or Docker resource belongs to a component.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ResetError(RuntimeError):
    pass


AUTHENTIK_COMPONENT = "authentik"


def reset_scope(components: list[str], registry: dict[str, Any]) -> str | None:
    """Recognize complete ownership scopes while keeping Authentik out of reset."""
    all_components = set(registry.get("components", {}))
    selected = set(components)
    deferred = set(registry.get("deferredComponentsUntilValidation", []))
    if selected == all_components:
        return "all"
    if (AUTHENTIK_COMPONENT in all_components
            and selected == all_components - {AUTHENTIK_COMPONENT} - deferred):
        return "all-except-authentik"
    return None


def select_components(raw: list[str], registry: dict[str, Any]) -> tuple[list[str], str | None]:
    all_components = set(registry["components"])
    if raw == ["all"]:
        selected = sorted(all_components)
    elif raw == ["all-except-authentik"]:
        if AUTHENTIK_COMPONENT not in all_components:
            fail("the ownership registry has no Authentik component to preserve")
        deferred = set(registry.get("deferredComponentsUntilValidation", []))
        if not deferred <= all_components or AUTHENTIK_COMPONENT in deferred:
            fail("deferred component policy is invalid")
        selected = sorted(all_components - {AUTHENTIK_COMPONENT} - deferred)
    else:
        if not raw or "all" in raw or "all-except-authentik" in raw:
            fail("use --components all, all-except-authentik, or an explicit comma-separated list")
        if len(set(raw)) != len(raw):
            fail("component list contains duplicates")
        unknown = sorted(set(raw) - all_components)
        if unknown:
            fail(f"unknown component(s): {', '.join(unknown)}")
        selected = sorted(raw)
    return selected, reset_scope(selected, registry)


def remove_after_backup_for_node(registry: dict[str, Any], components: list[str], node_slot: str,
                                 scoped_service_names: set[str], current_service_names: set[str]) -> set[str]:
    """Select only registered model services owned by this node slot.

    The shared installation registry names both llama runtimes, but each node
    reset only contains the service specs local to its slot. An already absent
    runtime needs no removal; a present service in the selected slot must be
    in the reset scope before it can be removed.
    """
    remove_names: set[str] = set()
    for component_name in components:
        component = registry["components"][component_name]
        service_slots = {
            item["name"]: item.get("nodeSlot")
            for item in component.get("services", [])
        }
        for name in component.get("removeServicesAfterBackup", []):
            declared_slot = service_slots.get(name)
            if declared_slot != node_slot or name not in current_service_names:
                continue
            if name not in scoped_service_names:
                fail(f"registered remove-after-backup service is not in the reset scope: {name}")
            remove_names.add(name)
    return remove_names


def fail(message: str) -> None:
    raise ResetError(message)


def run(command: list[str], *, check: bool = True) -> str:
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and result.returncode:
        detail = result.stderr.strip().splitlines()
        fail(f"command failed ({result.returncode}): {' '.join(command[:3])}: {detail[-1] if detail else 'no detail'}")
    return result.stdout.strip()


def docker(*args: str, check: bool = True) -> str:
    return run(["docker", *args], check=check)


def canonical_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(payload).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def available_bytes(path: Path) -> int:
    candidate = path
    while not candidate.exists():
        parent = candidate.parent
        if parent == candidate:
            fail(f"cannot find an existing parent for backup path: {path}")
        candidate = parent
    if candidate.is_symlink():
        fail(f"backup path resolves through a symlink: {candidate}")
    return shutil.disk_usage(candidate).free


def docker_json(kind: str, identifier: str) -> dict[str, Any]:
    raw = docker(kind, "inspect", identifier)
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        fail(f"Docker returned invalid {kind} metadata for {identifier}: {exc}")
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        fail(f"Docker returned an unexpected {kind} inspection for {identifier}")
    return value[0]


def metadata_tree(path: Path, storage_device: int) -> tuple[list[dict[str, Any]], int]:
    """Inventory a tree without following links or crossing mount points.

    Symlinks are recorded as link metadata only. Unix sockets are recorded as
    volatile endpoints; they cannot be restored from an archive and are
    intentionally omitted from its payload.
    """
    if not path.exists() and not path.is_symlink():
        return [], 0
    root_stat = path.lstat()
    if stat.S_ISLNK(root_stat.st_mode) or not (stat.S_ISDIR(root_stat.st_mode) or stat.S_ISREG(root_stat.st_mode)):
        fail(f"state path is a symlink or unsupported special file: {path}")
    entries: list[dict[str, Any]] = []
    total = 0

    def visit(item: Path, relative: str) -> None:
        nonlocal total
        info = item.lstat()
        if info.st_dev != storage_device:
            fail(f"state tree crosses a filesystem boundary: {item}")
        if stat.S_ISLNK(info.st_mode):
            entries.append({
                "path": relative,
                "type": "symlink",
                "target": os.readlink(item),
                "mode": stat.S_IMODE(info.st_mode),
                "uid": info.st_uid,
                "gid": info.st_gid,
                "size": 0,
                "mtimeNs": info.st_mtime_ns,
            })
            return
        if stat.S_ISSOCK(info.st_mode):
            entries.append({
                "path": relative,
                "type": "socket",
                "mode": stat.S_IMODE(info.st_mode),
                "uid": info.st_uid,
                "gid": info.st_gid,
                "size": 0,
                "mtimeNs": info.st_mtime_ns,
            })
            return
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            fail(f"state tree contains an unsupported special file: {item}")
        entries.append({
            "path": relative,
            "type": "directory" if stat.S_ISDIR(info.st_mode) else "file",
            "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid,
            "gid": info.st_gid,
            "size": info.st_size if stat.S_ISREG(info.st_mode) else 0,
            "mtimeNs": info.st_mtime_ns,
        })
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
            return
        for child in sorted(item.iterdir(), key=lambda value: value.name):
            child_rel = f"{relative}/{child.name}" if relative else child.name
            visit(child, child_rel)

    visit(path, "")
    return entries, total


def safe_storage_path(storage: Path, relative: str, storage_device: int | None = None) -> Path:
    rel = Path(relative)
    if rel.is_absolute() or not rel.parts or any(part in ("", ".", "..") for part in rel.parts):
        fail(f"registry path is not a safe storage-relative path: {relative!r}")
    candidate = storage.joinpath(rel)
    current = storage
    for part in rel.parts:
        current = current / part
        if current.exists() or current.is_symlink():
            if current.is_symlink():
                fail(f"registered path crosses a symlink: {current}")
            if storage_device is not None and current.stat().st_dev != storage_device:
                fail(f"registered path crosses a filesystem boundary: {current}")
    try:
        candidate.relative_to(storage)
    except ValueError:
        fail(f"registered path escapes storage root: {relative}")
    return candidate


def labels_for(resource: dict[str, Any], kind: str) -> dict[str, str]:
    if kind == "service":
        return resource.get("Spec", {}).get("Labels") or {}
    if kind == "container":
        return resource.get("Config", {}).get("Labels") or {}
    if kind == "volume":
        return resource.get("Labels") or {}
    if kind == "network":
        return resource.get("Labels") or {}
    if kind == "secret":
        return resource.get("Spec", {}).get("Labels") or {}
    return {}


def list_ids(kind: str) -> list[str]:
    if kind == "container":
        result = docker("container", "ls", "--all", "-q")
    else:
        result = docker(kind, "ls", "-q")
    return [line for line in result.splitlines() if line]


def selector_matches(name: str, labels: dict[str, str], selector: dict[str, Any]) -> bool:
    name_pattern = selector.get("nameRegex")
    if name_pattern and not re.fullmatch(name_pattern, name):
        return False
    for key, expected in (selector.get("labels") or {}).items():
        actual = labels.get(key)
        if actual is None or re.fullmatch(expected, actual) is None:
            return False
    if selector.get("label"):
        actual = labels.get(selector["label"])
        if actual is None or re.fullmatch(selector.get("valueRegex", ".*"), actual) is None:
            return False
    return True


def is_swarm_internal_attachment(container_id: str, attachment: dict[str, Any]) -> bool:
    """Recognize Docker's synthetic VIP and ingress sandbox network entries."""
    name = attachment.get("Name", "")
    if container_id == "ingress-sbox" and name in {"gateway_ingress-sbox", "ingress-endpoint"}:
        return True
    return (re.fullmatch(r"lb-[A-Za-z0-9_.-]{1,128}", container_id) is not None
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}-endpoint", name) is not None)


def resource_inventory(kind: str, selectors: list[dict[str, Any]], node_slot: str) -> list[dict[str, Any]]:
    matches: dict[str, dict[str, Any]] = {}
    for selector in selectors:
        if selector.get("nodeSlot") and selector["nodeSlot"] != node_slot:
            continue
        namespace = selector.get("namespace")
        for identifier in list_ids(kind):
            resource = docker_json(kind, identifier)
            if kind == "service":
                name = resource.get("Spec", {}).get("Name", "")
                labels = labels_for(resource, kind)
            elif kind == "container":
                name = resource.get("Name", "").lstrip("/")
                labels = labels_for(resource, kind)
            elif kind == "volume":
                name = resource.get("Name", "")
                labels = labels_for(resource, kind)
            elif kind == "network":
                name = resource.get("Name", "")
                labels = labels_for(resource, kind)
            else:
                name = resource.get("Spec", {}).get("Name", "")
                labels = labels_for(resource, kind)
            if namespace and labels.get("com.docker.stack.namespace") != namespace:
                continue
            if selector_matches(name, labels, selector):
                matches[name if kind != "container" else identifier] = resource
    return [matches[key] for key in sorted(matches)]


def service_inventory(registry: dict[str, Any], components: list[str], node_slot: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    all_names = set(docker("service", "ls", "--format", "{{.Name}}").splitlines())
    selected: dict[str, dict[str, Any]] = {}
    quiesce: dict[str, dict[str, Any]] = {}
    stop_order: dict[str, int] = {}
    for component_name in components:
        component = registry["components"][component_name]
        for collection, destination in ((component.get("services", []), selected), (component.get("quiesceServices", []), quiesce)):
            for item in collection:
                slot = item.get("nodeSlot")
                if slot and slot != node_slot:
                    continue
                name = item["name"]
                if name not in all_names:
                    continue
                obj = docker_json("service", name)
                labels = labels_for(obj, "service")
                expected_ns = item.get("namespace")
                if expected_ns and labels.get("com.docker.stack.namespace") != expected_ns:
                    fail(f"registered service name exists with a different stack namespace: {name}")
                destination[name] = obj
                stop_order[name] = int(item.get("stopOrder", 50))
        for selector in component.get("serviceSelectors", []):
            if selector.get("nodeSlot") and selector["nodeSlot"] != node_slot:
                continue
            for obj in resource_inventory("service", [selector], node_slot):
                name = obj.get("Spec", {}).get("Name", "")
                if name in quiesce:
                    fail(f"service is registered as both reset and quiesce target: {name}")
                selected[name] = obj
                stop_order[name] = int(selector.get("stopOrder", 50))
    if reset_scope(components, registry) == "all-except-authentik":
        for item in registry.get("scopeQuiesceServices", []):
            slot = item.get("nodeSlot")
            if slot and slot != node_slot:
                continue
            name = item["name"]
            if name not in all_names:
                continue
            obj = docker_json("service", name)
            if item.get("namespace") and labels_for(obj, "service").get("com.docker.stack.namespace") != item["namespace"]:
                fail(f"registered scope-quiesce service has a different stack namespace: {name}")
            if name in selected:
                fail(f"service is registered as both reset and scope-quiesce target: {name}")
            quiesce[name] = obj
            stop_order[name] = int(item.get("stopOrder", 50))
    overlap = set(selected) & set(quiesce)
    for name in overlap:
        quiesce.pop(name, None)
    return [selected[k] for k in sorted(selected)], [quiesce[k] for k in sorted(quiesce)], stop_order


def registered_service_names(registry: dict[str, Any], components: list[str], scope: str | None,
                             observed_names: set[str] | None = None) -> set[str]:
    """Return cluster-wide ownership names, including services on other nodes."""
    names: set[str] = set(observed_names or ())
    for component_name in components:
        component = registry.get("components", {}).get(component_name, {})
        for collection in ("services", "quiesceServices"):
            names.update(item["name"] for item in component.get(collection, []) if isinstance(item.get("name"), str))
    if scope in {"all", "all-except-authentik"}:
        names.update(item["name"] for item in registry.get("scopeQuiesceServices", [])
                     if isinstance(item.get("name"), str))
        if scope == "all-except-authentik":
            names.update(item["name"] for item in registry.get("components", {}).get(AUTHENTIK_COMPONENT, {}).get("services", [])
                         if isinstance(item.get("name"), str))
            for component_name in registry.get("deferredComponentsUntilValidation", []):
                names.update(item["name"] for item in registry.get("components", {}).get(component_name, {}).get("services", [])
                             if isinstance(item.get("name"), str))
    return names


def volume_mountpoint(volume: dict[str, Any], docker_root: Path) -> Path:
    name = volume.get("Name", "")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) is None:
        fail(f"unsafe Docker volume name: {name!r}")
    if volume.get("Driver") != "local":
        fail(f"refusing non-local Docker volume: {name}")
    mountpoint = Path(volume.get("Mountpoint", ""))
    expected = docker_root / "volumes" / name / "_data"
    try:
        actual_resolved = mountpoint.resolve(strict=True)
        expected_resolved = expected.resolve(strict=True)
    except OSError as exc:
        fail(f"cannot resolve Docker volume mountpoint for {name}: {exc}")
    if actual_resolved != expected_resolved:
        fail(f"Docker volume mountpoint is outside its expected local location: {name}")
    if mountpoint.is_symlink():
        fail(f"Docker volume mountpoint is a symlink: {name}")
    return mountpoint


def validate_coder_resource_coverage(
    components: list[str],
    reset_containers: list[dict[str, Any]],
    quiesce_containers: list[dict[str, Any]],
    selected_volumes: list[dict[str, Any]],
    selected_networks: list[dict[str, Any]],
) -> None:
    """Fail closed if a Coder-owned Docker resource evades its selectors."""
    selected = set(components)
    if "coder" not in selected:
        return
    selected_container_ids = {
        item.get("Id") for item in reset_containers + quiesce_containers if item.get("Id")
    }
    for identifier in list_ids("container"):
        resource = docker_json("container", identifier)
        name = resource.get("Name", "").lstrip("/")
        labels = labels_for(resource, "container")
        if labels.get("com.coder.workspace.id") or name.startswith("coder-"):
            if identifier not in selected_container_ids:
                fail(f"Coder-like container is outside the registered workspace selectors: {name or identifier[:12]}")

    if "coder" not in selected:
        return

    selected_volume_names = {item.get("Name") for item in selected_volumes}
    for identifier in list_ids("volume"):
        resource = docker_json("volume", identifier)
        name = resource.get("Name", "")
        labels = labels_for(resource, "volume")
        if labels.get("com.coder.workspace.id") or name.startswith("coder-"):
            if name not in selected_volume_names:
                fail(f"Coder-like volume is outside the registered workspace selectors: {name}")

    selected_network_names = {item.get("Name") for item in selected_networks}
    for identifier in list_ids("network"):
        resource = docker_json("network", identifier)
        name = resource.get("Name", "")
        labels = labels_for(resource, "network")
        if labels.get("com.coder.workspace.id") or name.startswith("coder-"):
            if name not in selected_network_names:
                fail(f"Coder-like network is outside the registered workspace selectors: {name}")


def validate_external_bind_mount(
    mount: dict[str, Any],
    policy: dict[str, Any],
    registry: dict[str, Any],
    storage: Path,
    storage_device: int,
    node_slot: str,
    selected_components: list[str],
) -> dict[str, Any]:
    """Validate a read-only bind owned by another registered component."""
    if mount.get("Destination") != policy.get("destination") or mount.get("RW") is not False:
        fail("Coder workspace bind mount does not match its registered read-only projection")
    owner = policy.get("ownerComponent")
    source_root_relative = policy.get("sourceRoot")
    if owner not in registry["components"] or not isinstance(source_root_relative, str):
        fail("invalid external bind ownership policy in component registry")
    owner_paths = [
        Path(item["path"])
        for item in registry["components"][owner].get("paths", [])
        if item.get("nodeSlot") == node_slot
    ]
    source_root_rel = Path(source_root_relative)
    if not any(source_root_rel == root or root in source_root_rel.parents for root in owner_paths):
        fail("external bind source root is not covered by its declared owner component")
    source_root = safe_storage_path(storage, source_root_relative, storage_device)
    if not source_root.exists() or not source_root.is_dir():
        fail("registered external bind source root is missing or is not a directory")
    source_value = mount.get("Source")
    if not isinstance(source_value, str) or not Path(source_value).is_absolute():
        fail("external bind source is not an absolute path")
    source = Path(source_value)
    try:
        source_relative = source.relative_to(storage)
    except ValueError:
        fail("external bind source is outside this installation's storage root")
    safe_source = safe_storage_path(storage, source_relative.as_posix(), storage_device)
    try:
        safe_source.resolve(strict=True).relative_to(source_root.resolve(strict=True))
    except (OSError, ValueError):
        fail("external bind source is outside its registered owner path")
    if not safe_source.is_dir():
        fail("external bind source is not a directory")
    metadata_tree(safe_source, storage_device)
    return {
        "ownerComponent": owner,
        "source": str(safe_source),
        "destination": mount.get("Destination"),
        "readOnly": True,
        "ownerAlsoSelected": owner in selected_components,
    }


def get_plan(args: argparse.Namespace, registry: dict[str, Any], components: list[str]) -> tuple[dict[str, Any], dict[str, Any]]:
    scope = reset_scope(components, registry)
    storage_input = Path(args.storage_root)
    if storage_input.is_symlink():
        fail("storage root must not be a symlink")
    storage = storage_input.resolve(strict=True)
    storage_stat = storage.stat()
    if not storage.is_dir() or storage.is_symlink():
        fail("storage root must be a real directory, not a symlink")
    backup_input = Path(args.backup_root)
    if not backup_input.is_absolute() or ".." in backup_input.parts:
        fail("backup root must be an absolute path without parent traversal")
    backup_abs = Path(os.path.abspath(backup_input))
    try:
        backup_relative = backup_abs.relative_to(storage)
    except ValueError:
        fail("backup root must be inside this installation's storage root")
    cursor = storage
    for part in backup_relative.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            fail("backup root path must not cross a symlink")
    selected_storage_paths = [
        storage / item["path"]
        for name in components
        for item in registry["components"][name].get("paths", [])
        if item.get("nodeSlot") == args.node_slot
    ]
    for source in selected_storage_paths:
        if backup_abs == source or source in backup_abs.parents:
            fail(f"backup root must not be inside a selected reset path: {source}")
    docker_root = Path(docker("info", "--format", "{{.DockerRootDir}}")).resolve(strict=True)

    swarm = json.loads(docker("info", "--format", "{{json .Swarm}}"))
    if swarm.get("LocalNodeState") != "active" or swarm.get("ControlAvailable") is not True:
        fail("clean-runtime-state must run locally on an active Swarm manager")
    node_id = swarm.get("NodeID")
    if not node_id:
        fail("Docker did not report a local Swarm node ID")
    local_hostname = run(["hostname", "-s"])
    docker_local_name = docker("info", "--format", "{{.Name}}")
    node = json.loads(docker("node", "inspect", node_id))[0]
    swarm_node_name = node.get("Description", {}).get("Hostname")
    node_labels = node.get("Spec", {}).get("Labels") or {}
    if (local_hostname != args.node_name
            or swarm_node_name != docker_local_name
            or node_labels.get("ai-stand.node") != args.node_name):
        fail("local host short name, Docker Swarm node name, or ai-stand.node label does not match --node-name")
    if registry.get("nodeSlots", {}).get(args.node_slot) != args.node_name:
        fail("--node-name is not mapped to --node-slot by this installation's ownership registry")

    reset_services, quiesce_services, service_stop_order = service_inventory(registry, components, args.node_slot)
    reset_service_names = {item["Spec"]["Name"] for item in reset_services}
    quiesce_names = {item["Spec"]["Name"] for item in quiesce_services}
    registered_names = registered_service_names(registry, components, scope,
                                                reset_service_names | quiesce_names)
    selector_components = set(components)
    if scope == "all-except-authentik":
        selector_components.add(AUTHENTIK_COMPONENT)
        selector_components.update(registry.get("deferredComponentsUntilValidation", []))
    service_selectors = [selector
                         for name in selector_components
                         for selector in registry.get("components", {}).get(name, {}).get("serviceSelectors", [])]
    if service_selectors:
        for slot in registry.get("nodeSlots", {}):
            registered_names.update(
                item.get("Spec", {}).get("Name", "")
                for item in resource_inventory("service", service_selectors, slot)
                if item.get("Spec", {}).get("Name")
            )
    protected_auth_names = {
        item["name"]
        for item in registry.get("components", {}).get(AUTHENTIK_COMPONENT, {}).get("services", [])
    }
    deferred_service_records = [
        service
        for component_name in registry.get("deferredComponentsUntilValidation", [])
        for service in registry.get("components", {}).get(component_name, {}).get("services", [])
    ]
    protected_deferred_names = {item["name"] for item in deferred_service_records}
    protected_service_names = protected_auth_names | protected_deferred_names
    protected_auth_services: list[dict[str, Any]] = []
    protected_deferred_services: list[dict[str, Any]] = []
    protected_auth_volumes: set[str] = set()
    protected_auth_secrets: set[str] = set()
    if scope == "all-except-authentik":
        missing_auth_services = sorted(protected_auth_names - set(docker("service", "ls", "--format", "{{.Name}}").splitlines()))
        if missing_auth_services:
            fail("cannot preserve Authentik because one or more registered services are missing")
        for service_name in sorted(protected_auth_names):
            service = docker_json("service", service_name)
            if labels_for(service, "service").get("com.docker.stack.namespace") not in set(registry.get("stackNamespaces", [])):
                fail("an Authentik service is no longer in its registered stack namespace")
            replicated = (service.get("Spec", {}).get("Mode") or {}).get("Replicated")
            if not isinstance(replicated, dict) or type(replicated.get("Replicas")) is not int or replicated["Replicas"] < 1:
                fail("cannot preserve Authentik because a registered service is not replicated")
            running = docker("service", "ps", "--filter", "desired-state=running", "--format", "{{.CurrentState}}", service_name).splitlines()
            if sum(1 for state in running if state.startswith("Running")) < replicated["Replicas"]:
                fail("cannot preserve Authentik because a registered service is not ready")
            protected_auth_services.append(service)
            task = service.get("Spec", {}).get("TaskTemplate", {})
            container_spec = task.get("ContainerSpec") or {}
            protected_auth_volumes.update(
                mount["Name"] for mount in container_spec.get("Mounts", [])
                if mount.get("Type") == "volume" and isinstance(mount.get("Name"), str)
            )
            protected_auth_volumes.update(
                mount["Source"] for mount in container_spec.get("Mounts", [])
                if mount.get("Type") == "volume" and isinstance(mount.get("Source"), str)
            )
            protected_auth_secrets.update(
                item["SecretName"] for item in container_spec.get("Secrets", [])
                if isinstance(item.get("SecretName"), str)
            )
        for item in deferred_service_records:
            if item["name"] not in docker("service", "ls", "--format", "{{.Name}}").splitlines():
                continue
            service = docker_json("service", item["name"])
            if labels_for(service, "service").get("com.docker.stack.namespace") != item.get("namespace"):
                fail("a deferred service is no longer in its registered stack namespace")
            protected_deferred_services.append(service)
    if scope in {"all", "all-except-authentik"}:
        stack_namespaces = set(registry.get("stackNamespaces", []))
        for service_name in docker("service", "ls", "--format", "{{.Name}}").splitlines():
            if not service_name:
                continue
            service = docker_json("service", service_name)
            namespace = labels_for(service, "service").get("com.docker.stack.namespace")
            if namespace in stack_namespaces and service_name not in registered_names:
                if scope == "all-except-authentik" and service_name in protected_service_names:
                    continue
                fail(f"--components all found a stack service outside the ownership registry: {service_name}")

    path_records: list[dict[str, Any]] = []
    path_sources: list[tuple[str, Path, dict[str, Any]]] = []
    total_bytes = 0
    for component_name in components:
        component = registry["components"][component_name]
        for item in component.get("paths", []):
            if item.get("nodeSlot") != args.node_slot:
                continue
            relative = item["path"]
            path = safe_storage_path(storage, relative, storage_stat.st_dev)
            entries, size = metadata_tree(path, storage_stat.st_dev)
            total_bytes += size
            path_records.append({"component": component_name, "path": relative, "exists": bool(entries), "bytes": size,
                                 "entryCount": len(entries),
                                 "volatileSocketPaths": [entry["path"] for entry in entries if entry["type"] == "socket"],
                                 "treeHash": canonical_hash(entries), "reset": item})
            path_sources.append((component_name, path, item))

    secrets_seen: dict[str, str] = {}
    secret_records: list[dict[str, Any]] = []
    secrets_dir = safe_storage_path(storage, "_secrets", storage_stat.st_dev)
    if secrets_dir.exists() and not secrets_dir.is_dir():
        fail("the installation _secrets path is not a directory")
    if scope in {"all", "all-except-authentik"} and secrets_dir.exists():
        declared_secret_files = {
            secret
            for component in registry["components"].values()
            for secret in component.get("secretFilesToReset", [])
        }
        declared_secret_files.update(registry.get("hostSecrets", {}).keys())
        declared_secret_files.update(registry.get("retainedHostFiles", []))
        actual_secret_files: set[str] = set()
        for path in secrets_dir.iterdir():
            if path.is_symlink() or not path.is_file():
                fail(f"_secrets contains an unregistered directory, symlink or special file: {path.name}")
            actual_secret_files.add(path.name)
        unregistered = sorted(actual_secret_files - declared_secret_files)
        if unregistered:
            fail(f"--components all found unregistered host secret file(s): {', '.join(unregistered)}")
    for component_name in components:
        component = registry["components"][component_name]
        for secret_name in component.get("secretFilesToReset", []):
            if secret_name in secrets_seen and secrets_seen[secret_name] != component_name:
                fail(f"root secret file has multiple component owners: {secret_name}")
            secrets_seen[secret_name] = component_name
    for secret_name in sorted(secrets_seen):
        if Path(secret_name).name != secret_name or secret_name in (".", ".."):
            fail(f"unsafe root secret filename in registry: {secret_name}")
        path = secrets_dir / secret_name
        if path.exists() and not path.is_file():
            fail(f"registered host secret is not a regular file: {secret_name}")
        if path.exists():
            info = path.stat()
            if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
                fail(f"registered host secret is not root-only: {secret_name}")
        entries, size = metadata_tree(path, storage_stat.st_dev)
        secret_records.append({"component": secrets_seen[secret_name], "name": secret_name,
                              "exists": bool(entries), "bytes": size, "entryCount": len(entries),
                              "treeHash": canonical_hash(entries)})
        total_bytes += size

    container_selectors: list[dict[str, Any]] = []
    volume_selectors: list[dict[str, Any]] = []
    network_selectors: list[dict[str, Any]] = []
    docker_secret_selectors: list[dict[str, Any]] = []
    exact_secret_names: set[str] = set()
    for component_name in components:
        component = registry["components"][component_name]
        container_selectors.extend(component.get("containerSelectors", []))
        volume_selectors.extend(component.get("volumeSelectors", []))
        network_selectors.extend(component.get("networkSelectors", []))
        docker_secret_selectors.extend(component.get("dockerSecretSelectors", []))
        exact_secret_names.update(component.get("dockerSecretsToRemove", []))
        for filename in component.get("secretFilesToReset", []):
            mapped = registry.get("hostSecrets", {}).get(filename, {}).get("dockerSecret")
            if mapped:
                exact_secret_names.add(mapped)

    containers = resource_inventory("container", container_selectors, args.node_slot)
    container_ids = {item.get("Id") for item in containers}
    quiesce_container_selectors = [
        selector
        for component_name in components
        for selector in registry["components"][component_name].get("quiesceContainerSelectors", [])
    ]
    quiesce_containers_all = resource_inventory("container", quiesce_container_selectors, args.node_slot)
    quiesce_containers = [item for item in quiesce_containers_all if item.get("Id") not in container_ids]
    volumes = resource_inventory("volume", volume_selectors, args.node_slot)
    volume_names = {item.get("Name") for item in volumes}
    if scope in {"all", "all-except-authentik"}:
        stack_namespaces = set(registry.get("stackNamespaces", []))
        for identifier in list_ids("volume"):
            volume = docker_json("volume", identifier)
            name = volume.get("Name", "")
            namespace = labels_for(volume, "volume").get("com.docker.stack.namespace")
            if ((name.startswith(("ai-stand-", "ai-stand_", "coder-")) or namespace in stack_namespaces)
                    and name not in volume_names
                    and not (scope == "all-except-authentik" and name in protected_auth_volumes)):
                fail(f"--components all found a volume outside the ownership registry: {name}")
    allowed_bind_policies = [
        policy
        for component_name in components
        for policy in registry["components"][component_name].get("externalBindMounts", [])
    ]
    external_bind_mounts = []
    for container in containers:
        for mount in container.get("Mounts", []):
            if mount.get("Type") == "bind":
                policy = next((item for item in allowed_bind_policies
                               if item.get("destination") == mount.get("Destination")), None)
                if policy is None:
                    fail(f"selected container has an unregistered bind mount; add an explicit owner policy before reset: {container.get('Id','')[:12]}")
                record = validate_external_bind_mount(mount, policy, registry, storage, storage_stat.st_dev,
                                                      args.node_slot, components)
                record["containerId"] = container.get("Id")
                external_bind_mounts.append(record)
            if mount.get("Type") == "volume" and mount.get("Name") not in volume_names:
                fail(f"Coder workspace container refers to a volume not selected by the ownership registry: {mount.get('Name')}")
            if mount.get("Type") not in ("bind", "volume", "tmpfs"):
                fail(f"selected container has an unsupported mount type: {mount.get('Type')}")

    volume_records = []
    for volume in volumes:
        mountpoint = volume_mountpoint(volume, docker_root)
        attached = docker("container", "ls", "--all", "--filter", f"volume={volume['Name']}", "--format", "{{.ID}}").splitlines()
        unexpected = sorted(set(attached) - container_ids)
        if unexpected:
            fail(f"selected Coder volume is attached to a container outside the selected workspace set: {volume['Name']}")
        entries, size = metadata_tree(mountpoint, mountpoint.stat().st_dev)
        total_bytes += size
        volume_records.append({"name": volume["Name"], "driver": volume.get("Driver"),
                               "labels": volume.get("Labels") or {}, "mountpoint": str(mountpoint),
                               "bytes": size, "entryCount": len(entries),
                               "volatileSocketPaths": [entry["path"] for entry in entries if entry["type"] == "socket"],
                               "treeHash": canonical_hash(entries),
                               "inspectHash": canonical_hash(volume)})

    network_inventory: dict[str, dict[str, Any]] = {}
    for service in reset_services + quiesce_services:
        for attachment in service.get("Spec", {}).get("TaskTemplate", {}).get("Networks") or []:
            target = attachment.get("Target")
            if target:
                network = docker_json("network", target)
                network_inventory[network.get("Name", "")] = network
    for network in resource_inventory("network", network_selectors, args.node_slot):
        network_inventory[network.get("Name", "")] = network
    if scope in {"all", "all-except-authentik"}:
        stack_namespaces = set(registry.get("stackNamespaces", []))
        for identifier in list_ids("network"):
            network = docker_json("network", identifier)
            if (labels_for(network, "network").get("com.docker.stack.namespace") in stack_namespaces):
                network_inventory[network.get("Name", "")] = network
    networks = [network_inventory[name] for name in sorted(network_inventory) if name]
    validate_coder_resource_coverage(components, containers, quiesce_containers, volumes, networks)
    network_records = []
    network_retained_records = []
    for network in networks:
        name = network.get("Name", "")
        attached = network.get("Containers") or {}
        external_services = set()
        external_unmanaged_count = 0
        for container_id in attached:
            if is_swarm_internal_attachment(container_id, attached[container_id]):
                continue
            if container_id in container_ids:
                continue
            try:
                attached_obj = docker_json("container", container_id)
            except ResetError:
                external_unmanaged_count += 1
                continue
            service_name = labels_for(attached_obj, "container").get("com.docker.swarm.service.name")
            if service_name in registered_names:
                continue
            if service_name:
                external_services.add(service_name)
            else:
                external_unmanaged_count += 1
        if external_services or external_unmanaged_count:
            # A network can be attached to both selected and unselected
            # components (for example, the shared Nginx ingress network).
            # It is not part of this reset's removal set; retain it and make
            # that decision explicit in the plan. Do not fingerprint ephemeral
            # task/container IDs here: a restart of an unselected consumer
            # must not invalidate a plan that cannot remove this network.
            network_retained_records.append({
                "name": name,
                "labels": network.get("Labels") or {},
                "externalAttachmentServices": sorted(external_services),
                "externalUnmanagedContainerCount": external_unmanaged_count,
            })
        else:
            network_records.append({"name": name, "labels": network.get("Labels") or {},
                                    "externalAttachments": [], "inspectHash": canonical_hash(network)})
        if scope == "all" and (external_services or external_unmanaged_count):
            consumers = sorted(external_services)
            if external_unmanaged_count:
                consumers.append(f"{external_unmanaged_count} unmanaged container(s)")
            fail(f"--components all found an unregistered attachment on Docker network {name}: {', '.join(consumers)}")
        if scope == "all-except-authentik" and (
                external_unmanaged_count or not external_services <= protected_service_names):
            consumers = sorted(external_services - protected_service_names)
            if external_unmanaged_count:
                consumers.append(f"{external_unmanaged_count} unmanaged container(s)")
            fail("all-except-authentik found an unregistered network consumer: " + ", ".join(consumers))
    if scope in {"all", "all-except-authentik"}:
        selected_network_names = {item.get("Name") for item in networks}
        stack_namespaces = set(registry.get("stackNamespaces", []))
        for identifier in list_ids("network"):
            network = docker_json("network", identifier)
            if (labels_for(network, "network").get("com.docker.stack.namespace") in stack_namespaces
                    and network.get("Name") not in selected_network_names):
                fail(f"--components all found a stack network outside the registered network inventory: {network.get('Name')}")

    secrets: dict[str, dict[str, Any]] = {}
    preserved_secret_files = {
        secret
        for component_name in components
        for secret in registry["components"][component_name].get("preserveSecretFiles", [])
    }
    if not preserved_secret_files <= set(secrets_seen):
        fail("preserveSecretFiles entries must also be listed under secretFilesToReset for backup")
    host_secret_map = registry.get("hostSecrets", {})
    preserved_docker_secret_names = {
        record.get("dockerSecret")
        for filename, record in host_secret_map.items()
        if filename in preserved_secret_files and isinstance(record.get("dockerSecret"), str)
    }
    if exact_secret_names or docker_secret_selectors:
        for identifier in list_ids("secret"):
            secret = docker_json("secret", identifier)
            name = secret.get("Spec", {}).get("Name", "")
            if name in exact_secret_names or any(selector_matches(name, labels_for(secret, "secret"), selector)
                                                for selector in docker_secret_selectors):
                secrets[name] = secret
    secret_records_docker = []
    for name, secret in sorted(secrets.items()):
        consumers = []
        for service_name in docker("service", "ls", "--format", "{{.Name}}").splitlines():
            if not service_name:
                continue
            service = docker_json("service", service_name)
            refs = service.get("Spec", {}).get("TaskTemplate", {}).get("ContainerSpec", {}).get("Secrets") or []
            if any(ref.get("SecretName") == name for ref in refs):
                consumers.append(service_name)
        outside = sorted(set(consumers) - reset_service_names)
        secret_records_docker.append({"name": name, "id": secret.get("ID"), "labels": labels_for(secret, "secret"),
                                      "consumerServices": sorted(consumers),
                                      "retainedForUnselectedConsumers": outside,
                                      "retainedByResetPolicy": name in preserved_docker_secret_names,
                                      "inspectHash": canonical_hash(secret)})
    if scope in {"all", "all-except-authentik"}:
        selected_secret_names = set(secrets)
        deferred_secret_names = {
            reference.get("SecretName")
            for service in protected_deferred_services
            for reference in ((service.get("Spec", {}).get("TaskTemplate", {}).get("ContainerSpec") or {}).get("Secrets") or [])
            if isinstance(reference.get("SecretName"), str)
        }
        stack_namespaces = set(registry.get("stackNamespaces", []))
        for identifier in list_ids("secret"):
            secret = docker_json("secret", identifier)
            name = secret.get("Spec", {}).get("Name", "")
            namespace = labels_for(secret, "secret").get("com.docker.stack.namespace")
            if ((name.startswith("ai-stand-") or namespace in stack_namespaces)
                    and name not in selected_secret_names
                    and not (scope == "all-except-authentik" and
                             (name in protected_auth_secrets or name in deferred_secret_names))):
                fail(f"--components all found a secret outside the ownership registry: {name}")

    service_records = []
    for service in reset_services:
        name = service["Spec"]["Name"]
        service_records.append({"name": name, "namespace": labels_for(service, "service").get("com.docker.stack.namespace"),
                                "desired": service.get("Spec", {}).get("Mode"),
                                "stopOrder": service_stop_order.get(name, 50),
                                "labels": labels_for(service, "service"),
                                "inspectHash": canonical_hash(service),
                                "component": next((c for c in components if any(i.get("name") == name for i in registry["components"][c].get("services", []))), "selector")})
    quiesce_records = [{"name": item["Spec"]["Name"],
                        "stopOrder": service_stop_order.get(item["Spec"]["Name"], 50),
                        "inspectHash": canonical_hash(item)} for item in quiesce_services]

    # Refuse destructive partial resets if an exact host credential would
    # continue to be consumed by a component outside the explicit selection.
    selected_host_secrets = {s["name"] for s in secret_records if s["exists"]}
    retained_host_secrets = []
    host_secret_retention_reasons: dict[str, dict[str, Any]] = {}
    docker_secret_by_name = {item["name"]: item for item in secret_records_docker}
    for filename in selected_host_secrets:
        if filename in preserved_secret_files:
            retained_host_secrets.append(filename)
            host_secret_retention_reasons[filename] = {"resetPolicy": "preserveSecretFiles"}
            continue
        host_record = host_secret_map.get(filename, {})
        declared_consumers = set(host_record.get("consumers", []))
        unselected_consumers = sorted(declared_consumers - set(components))
        docker_name = host_record.get("dockerSecret")
        if docker_name:
            record = docker_secret_by_name.get(docker_name)
            docker_unselected_consumers = record["retainedForUnselectedConsumers"] if record else []
        else:
            docker_unselected_consumers = []
        if unselected_consumers or docker_unselected_consumers:
            retained_host_secrets.append(filename)
            host_secret_retention_reasons[filename] = {
                "components": unselected_consumers,
                "services": docker_unselected_consumers,
            }

    plan_core = {
        "schemaVersion": 1,
        "installation": args.installation,
        "scope": scope or "explicit-selection",
        "nodeName": args.node_name,
        "nodeSlot": args.node_slot,
        "components": components,
        "deferredComponentsUntilValidation": sorted(registry.get("deferredComponentsUntilValidation", []))
            if scope == "all-except-authentik" else [],
        "servicesPreservedByScope": [
            {
                "name": service.get("Spec", {}).get("Name", ""),
                "namespace": labels_for(service, "service").get("com.docker.stack.namespace"),
                "inspectHash": canonical_hash(service),
                "dockerSecrets": sorted({
                    reference.get("SecretName")
                    for reference in ((service.get("Spec", {}).get("TaskTemplate", {}).get("ContainerSpec") or {}).get("Secrets") or [])
                    if isinstance(reference.get("SecretName"), str)
                }),
            }
            for service in protected_auth_services + protected_deferred_services
        ],
        "componentRecovery": {
            name: {
                "dependencies": registry["components"][name].get("dependencies", []),
                "reprepareStages": registry["components"][name].get("reprepareStages", []),
                "reprepareNotes": registry["components"][name].get("reprepareNotes", []),
            }
            for name in components
        },
        "cleanerSha256": file_sha256(Path(__file__)),
        "registrySha256": file_sha256(Path(args.registry)),
        "storageRoot": str(storage),
        "servicesToReset": service_records,
        "servicesToQuiesce": quiesce_records,
        "pathsToReset": path_records,
        "volatileSocketEntries": [
            {"component": record["component"], "storagePath": record["path"], "path": relative}
            for record in path_records for relative in record["volatileSocketPaths"]
        ] + [
            {"volume": record["name"], "mountpoint": record["mountpoint"], "path": relative}
            for record in volume_records for relative in record["volatileSocketPaths"]
        ],
        "rootSecretsToReset": secret_records,
        "rootSecretsRetainedByResetPolicy": sorted(preserved_secret_files & selected_host_secrets),
        "rootFilesRetainedByResetPolicy": sorted(
            name for name in registry.get("retainedHostFiles", []) if (secrets_dir / name).exists()
        ),
        "containersToStop": [{"id": c.get("Id"), "name": c.get("Name"),
                                  "labels": labels_for(c, "container"),
                                  "initialState": (c.get("State") or {}).get("Status"),
                                  "inspectHash": canonical_hash(c),
                                  "mounts": [{"type": m.get("Type"), "name": m.get("Name"),
                                              "source": m.get("Source"), "destination": m.get("Destination")}
                                             for m in c.get("Mounts", [])]}
                                 for c in containers],
        "containersToQuiesce": [{"id": c.get("Id"), "name": c.get("Name"),
                                   "labels": labels_for(c, "container"),
                                   "initialState": (c.get("State") or {}).get("Status"),
                                   "inspectHash": canonical_hash(c),
                                   "mounts": [{"type": m.get("Type"), "name": m.get("Name"),
                                               "source": m.get("Source"), "destination": m.get("Destination")}
                                              for m in c.get("Mounts", [])]}
                                  for c in quiesce_containers],
        "externalBindMountsRetained": external_bind_mounts,
        "volumesToReset": volume_records,
        "networksRetainedUntilAcceptance": network_records,
        "networksRetainedForUnselectedConsumers": network_retained_records,
        "dockerSecretsRetainedUntilAcceptance": secret_records_docker,
        "dockerSecretsRetainedByDeferredServices": sorted({
            reference.get("SecretName")
            for service in protected_deferred_services
            for reference in ((service.get("Spec", {}).get("TaskTemplate", {}).get("ContainerSpec") or {}).get("Secrets") or [])
            if isinstance(reference.get("SecretName"), str)
        }),
        "rootSecretsRetainedForUnselectedConsumers": sorted(retained_host_secrets),
        "rootSecretRetentionReasons": host_secret_retention_reasons,
        "estimatedArchiveBytes": total_bytes,
        "availableBytes": available_bytes(backup_abs),
    }
    # The plan hash binds the destructive scope and immutable resource
    # inventory, not the bytes of live databases/workspaces. Those files may
    # change while selected services are still running between --plan and
    # --apply. Apply stops the selected services first, archives the current
    # tree, and verifies the archive against a fresh post-stop inventory
    # before deleting anything. Keep the full byte/tree inventory visible in
    # the plan for review, but exclude its volatile content metadata from CAS.
    hash_plan = dict(plan_core)
    hash_plan.pop("availableBytes", None)
    hash_plan.pop("estimatedArchiveBytes", None)
    hash_plan.pop("volatileSocketEntries", None)
    hash_plan["pathsToReset"] = [
        {key: value for key, value in record.items()
         if key not in {"bytes", "entryCount", "treeHash", "volatileSocketPaths"}}
        for record in path_records
    ]
    hash_plan["volumesToReset"] = [
        {key: value for key, value in record.items()
         if key not in {"bytes", "entryCount", "treeHash", "volatileSocketPaths"}}
        for record in volume_records
    ]
    plan_hash = canonical_hash(hash_plan)
    public_plan = dict(plan_core)
    public_plan["planHash"] = plan_hash
    # The non-serializable live object inventory is only used after CAS passes.
    removable_network_names = {item["name"] for item in network_records}
    removable_networks = [network for network in networks if network.get("Name") in removable_network_names]
    runtime = {"storage": storage, "dockerRoot": docker_root, "resetServices": reset_services,
               "quiesceServices": quiesce_services, "quiesceContainers": quiesce_containers,
               "pathSources": path_sources,
               "containers": containers, "volumes": volumes, "networks": removable_networks,
               "dockerSecrets": secrets, "hostSecretMap": host_secret_map,
               "rootSecretsToReset": selected_host_secrets,
               "preservedDockerSecrets": preserved_docker_secret_names,
               "retainedHostSecrets": set(retained_host_secrets), "resetServiceNames": reset_service_names,
               "quiesceNames": quiesce_names, "serviceStopOrder": service_stop_order}
    return public_plan, runtime


def ensure_root_backup_root(root: Path) -> None:
    if root.exists() or root.is_symlink():
        if root.is_symlink() or not root.is_dir():
            fail("backup root must be a real directory")
        info = root.stat()
        if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) not in (0o700, 0o750):
            fail("backup root must be owned by root with mode 0700 or 0750")
    else:
        root.mkdir(parents=True, mode=0o700)
        os.chown(root, 0, 0)
        os.chmod(root, 0o700)


def write_json(path: Path, value: Any, mode: int = 0o600) -> None:
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chown(temporary, 0, 0)
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def remove_service(name: str, wait_seconds: int = 300) -> None:
    docker("service", "rm", name)
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        names = set(docker("service", "ls", "--format", "{{.Name}}").splitlines())
        containers = docker("container", "ls", "--all", "--filter",
                            f"label=com.docker.swarm.service.name={name}", "--format", "{{.ID}}")
        if name not in names and not containers:
            return
        time.sleep(2)
    fail(f"Swarm service or its task containers remain after removal: {name}")


def stop_quiesce_service(service: dict[str, Any]) -> None:
    spec = service.get("Spec", {})
    name = spec.get("Name", "")
    mode = spec.get("Mode", {})
    if "Replicated" in mode:
        replicas = mode["Replicated"].get("Replicas", 0)
        if replicas:
            # The cleaner polls task state below. Do not make the CLI wait for
            # convergence as well; some Swarm managers can leave scale attached
            # after the desired replica count is already reached.
            docker("service", "scale", "--detach", f"{name}=0")
    elif "Global" in mode:
        marker = "node.hostname==__ai_stand_reset_disabled__"
        constraints = spec.get("TaskTemplate", {}).get("Placement", {}).get("Constraints", [])
        if marker not in constraints:
            docker("service", "update", "--detach", "--constraint-add", marker, name)
    else:
        fail(f"cannot safely quiesce unsupported Swarm service mode: {name}")
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        # Do not filter by desired-state: after scaling to zero, a task can
        # still be shutting down while its desired state is already Shutdown.
        # Wait for every task's actual CurrentState before archiving writable
        # mounts.
        rows = docker("service", "ps", name, "--format", "{{.CurrentState}}").splitlines()
        active_states = ("New", "Allocated", "Pending", "Assigned", "Accepted", "Preparing",
                         "Ready", "Starting", "Running", "Paused", "Restarting")
        if not any(row.startswith(active_states) for row in rows):
            return
        time.sleep(2)
    fail(f"quiesce service did not stop: {name}")


def add_tree(tar: tarfile.TarFile, source: Path, archive_name: str) -> None:
    if source.exists():
        metadata_tree(source, source.stat().st_dev)

        def add_entry(item: Path, member_name: str) -> None:
            info = item.lstat()
            if stat.S_ISSOCK(info.st_mode):
                return
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                fail(f"state tree changed to an unsupported special file during archive: {item}")
            tar.add(item, arcname=member_name, recursive=False)
            if stat.S_ISDIR(info.st_mode):
                for child in sorted(item.iterdir(), key=lambda value: value.name):
                    child_name = f"{member_name}/{child.name}"
                    add_entry(child, child_name)

        add_entry(source, archive_name)


def delete_tree(path: Path, storage_device: int) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink():
        fail(f"refusing to remove symlink after backup: {path}")
    metadata_tree(path, storage_device)
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink()


def clear_tree_contents(path: Path, storage_device: int) -> None:
    """Clear an archived volume in place while retaining its Docker mountpoint."""
    if not path.exists() or path.is_symlink() or not path.is_dir():
        fail(f"Docker volume mountpoint is missing or unsafe: {path}")
    metadata_tree(path, storage_device)
    for child in list(path.iterdir()):
        delete_tree(child, storage_device)


def recreate_path(storage: Path, relative: str, config: dict[str, Any]) -> None:
    path = safe_storage_path(storage, relative, storage.stat().st_dev)
    path.mkdir(parents=True, exist_ok=True)
    uid = int(config.get("uid", 0))
    gid = int(config.get("gid", 0))
    mode = int(str(config.get("mode", "0700")), 8)
    os.chown(path, uid, gid)
    os.chmod(path, mode)
    for child in config.get("create", []):
        child_rel = Path(child)
        if child_rel.is_absolute() or not child_rel.parts or any(part in ("", ".", "..") for part in child_rel.parts):
            fail(f"unsafe child directory in registry: {child}")
        child_path = safe_storage_path(storage, (Path(relative) / child_rel).as_posix(), storage.stat().st_dev)
        child_path.mkdir(parents=True, exist_ok=True)
        os.chown(child_path, uid, gid)
        os.chmod(child_path, mode)
    marker = config.get("marker")
    if marker:
        marker_rel = marker.get("path", "")
        marker_path = safe_storage_path(storage, marker_rel, storage.stat().st_dev)
        try:
            marker_path.relative_to(path)
        except ValueError:
            fail("registered owner marker is outside its component storage path")
        marker_path.parent.mkdir(parents=True, exist_ok=True)
        marker_path.write_text(marker.get("content", ""), encoding="ascii")
        os.chown(marker_path, int(marker.get("uid", uid)), int(marker.get("gid", gid)))
        os.chmod(marker_path, int(str(marker.get("mode", "0600")), 8))


def remove_secret(name: str) -> None:
    # Every name reaching this function came from the fresh, immutable plan.
    # An inspect failure is drift or a Docker failure, not evidence that the
    # secret was harmlessly absent.
    docker_json("secret", name)
    for service_name in docker("service", "ls", "--format", "{{.Name}}").splitlines():
        service = docker_json("service", service_name)
        refs = service.get("Spec", {}).get("TaskTemplate", {}).get("ContainerSpec", {}).get("Secrets") or []
        if any(ref.get("SecretName") == name for ref in refs):
            fail(f"Docker secret is still used by a service outside the selected reset: {name} ({service_name})")
    docker("secret", "rm", name)


def apply_reset(args: argparse.Namespace, registry: dict[str, Any], components: list[str], expected_hash: str) -> None:
    if os.geteuid() != 0:
        fail("--apply must run as root")
    plan, runtime = get_plan(args, registry, components)
    if plan["planHash"] != expected_hash:
        fail(f"plan hash changed; expected {expected_hash}, current plan is {plan['planHash']}; no changes made")
    backup_root = Path(args.backup_root)
    ensure_root_backup_root(backup_root)
    estimated = plan["estimatedArchiveBytes"]
    if shutil.disk_usage(backup_root).free < estimated + max(1024 * 1024 * 1024, estimated // 20):
        fail("insufficient free space for the protected state archive and safety margin")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = backup_root / f"ai-stand-clean-runtime-state-{args.node_name}-{stamp}-{os.getpid()}"
    backup_dir.mkdir(mode=0o700)
    os.chown(backup_dir, 0, 0)
    os.chmod(backup_dir, 0o700)
    write_json(backup_dir / "plan.json", plan)
    write_json(backup_dir / "transaction.json", {
        "schemaVersion": 1,
        "status": "prepared",
        "installation": args.installation,
        "nodeName": args.node_name,
        "nodeSlot": args.node_slot,
        "planHash": expected_hash,
        "startedAt": datetime.now(timezone.utc).isoformat(),
    })

    service_specs_dir = backup_dir / "service-specs"
    service_specs_dir.mkdir(mode=0o700)
    for service in runtime["resetServices"] + runtime["quiesceServices"]:
        name = service["Spec"]["Name"]
        write_json(service_specs_dir / f"{name}.json", service)
    service_manifest = backup_dir / "service-specs.sha256"
    with service_manifest.open("w", encoding="ascii") as stream:
        for path in sorted(service_specs_dir.glob("*.json")):
            stream.write(f"{file_sha256(path)}  {path.name}\n")
    os.chown(service_manifest, 0, 0)
    os.chmod(service_manifest, 0o600)
    for line in service_manifest.read_text(encoding="ascii").splitlines():
        expected, filename = line.split("  ", 1)
        if file_sha256(service_specs_dir / filename) != expected:
            fail("protected service-spec backup failed its checksum")
    for service in runtime["resetServices"] + runtime["quiesceServices"]:
        name = service["Spec"]["Name"]
        current = docker_json("service", name)
        if canonical_hash(current) != canonical_hash(service):
            fail(f"service spec changed after plan; no service or state was reset: {name}")

    resource_meta = {
        "containers": [{"id": c.get("Id"), "name": c.get("Name"), "labels": labels_for(c, "container"),
                        "mounts": [{"Type": m.get("Type"), "Name": m.get("Name"), "Source": m.get("Source"),
                                    "Destination": m.get("Destination")} for m in c.get("Mounts", [])]}
                       for c in runtime["containers"]],
        "volumes": [{"name": v.get("Name"), "driver": v.get("Driver"), "labels": v.get("Labels") or {},
                     "mountpoint": v.get("Mountpoint")} for v in runtime["volumes"]],
        "networks": [{"name": n.get("Name"), "labels": n.get("Labels") or {}} for n in runtime["networks"]],
        "dockerSecrets": [{"name": s.get("Spec", {}).get("Name"), "id": s.get("ID"),
                           "labels": labels_for(s, "secret")} for s in runtime["dockerSecrets"].values()],
    }
    write_json(backup_dir / "docker-resources.json", resource_meta)

    # Re-read all selected resources immediately before stopping anything.
    # The backup directory itself is outside the selected reset trees and its
    # changing free-space value is intentionally absent from the plan hash.
    fresh_plan, fresh_runtime = get_plan(args, registry, components)
    if fresh_plan["planHash"] != expected_hash:
        fail("selected resources changed after planning; no service or state was reset")
    runtime = fresh_runtime

    # Make the component services quiescent before archiving any writable state.
    # Keep Swarm service, volume, secret, and network identities so a saved
    # full ServiceSpec can be restored without reconstructing dependencies.
    for service in runtime["quiesceServices"]:
        stop_quiesce_service(service)
    for container in runtime["quiesceContainers"]:
        identifier = container.get("Id")
        if not identifier:
            fail("selected quiesce container has no immutable ID")
        docker("container", "stop", "--time", "30", identifier, check=False)
        refreshed = docker_json("container", identifier)
        status = refreshed.get("State", {}).get("Status")
        if status in ("running", "restarting", "paused"):
            fail(f"dependent container did not stop before state reset: {refreshed.get('Name', identifier)}")
    for service in sorted(runtime["resetServices"],
                          key=lambda item: (runtime["serviceStopOrder"].get(item["Spec"]["Name"], 50), item["Spec"]["Name"])):
        stop_quiesce_service(service)

    write_json(backup_dir / "transaction.json", {
        "schemaVersion": 1,
        "status": "services-quiesced",
        "installation": args.installation,
        "nodeName": args.node_name,
        "nodeSlot": args.node_slot,
        "planHash": expected_hash,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    })

    # Stop and remove only the exact, owner-labelled standalone workspace containers.
    for container in runtime["containers"]:
        identifier = container.get("Id")
        if not identifier:
            fail("selected container has no immutable ID")
        docker("container", "stop", "--time", "30", identifier, check=False)
        # Retain the stopped container object for rollback. It is removed only
        # after the replacement deployment passes acceptance.

    # No selected volume may be attached to a running container while it is
    # archived or cleared. Stopped workspace containers remain for rollback.
    for volume in runtime["volumes"]:
        users = docker("container", "ls", "--filter", "status=running", "--filter", f"volume={volume['Name']}", "--format", "{{.ID}}").splitlines()
        if users:
            fail(f"selected Docker volume is still mounted by a running container: {volume['Name']}")

    storage: Path = runtime["storage"]
    secrets_dir = storage / "_secrets"
    archive = backup_dir / "state.tar"
    # Nested registered paths can have different owners (for example an
    # OpenClaw SSH projection inside the SSH-delivery tree). Archive the
    # shallowest selected root once, then recreate paths shallow-to-deep.
    ordered_paths = sorted(runtime["pathSources"], key=lambda item: (len(item[1].parts), str(item[1])))
    archive_paths: list[tuple[Path, str]] = []
    for _component_name, source, _config in ordered_paths:
        if any(source == parent or parent in source.parents for parent, _ in archive_paths):
            continue
        archive_paths.append((source, f"storage/{source.relative_to(storage).as_posix()}"))

    archive_expectations: list[tuple[str, list[dict[str, Any]], int]] = []
    for source, archive_name in archive_paths:
        if source.exists():
            entries, size = metadata_tree(source, source.stat().st_dev)
            archive_expectations.append((archive_name, [entry for entry in entries if entry["type"] != "socket"], size))
    for filename in sorted(runtime["rootSecretsToReset"]):
        source = secrets_dir / filename
        if source.exists():
            entries, size = metadata_tree(source, storage.stat().st_dev)
            archive_expectations.append((f"storage/_secrets/{filename}", [entry for entry in entries if entry["type"] != "socket"], size))
    for volume in runtime["volumes"]:
        path = volume_mountpoint(volume, runtime["dockerRoot"])
        entries, size = metadata_tree(path, path.stat().st_dev)
        archive_expectations.append((f"docker-volumes/{volume['Name']}", [entry for entry in entries if entry["type"] != "socket"], size))

    with tarfile.open(archive, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for source, archive_name in archive_paths:
            add_tree(tar, source, archive_name)
        for filename in sorted(runtime["rootSecretsToReset"]):
            source = secrets_dir / filename
            add_tree(tar, source, f"storage/_secrets/{filename}")
        for volume in runtime["volumes"]:
            path = volume_mountpoint(volume, runtime["dockerRoot"])
            add_tree(tar, path, f"docker-volumes/{volume['Name']}")
    os.chown(archive, 0, 0)
    os.chmod(archive, 0o600)
    with tarfile.open(archive, "r:") as check:
        members = check.getmembers()
        expected_by_name: dict[str, dict[str, Any]] = {}
        for prefix, expected_entries, _expected_bytes in archive_expectations:
            for entry in expected_entries:
                member_name = prefix if entry["path"] == "" else f"{prefix}/{entry['path']}"
                if member_name in expected_by_name:
                    fail("state archive expectations contain duplicate member paths")
                expected_by_name[member_name] = entry
        actual_by_name: dict[str, tarfile.TarInfo] = {}
        for member in members:
            member_name = member.name.rstrip("/")
            member_path = Path(member_name)
            if member_path.is_absolute() or ".." in member_path.parts:
                fail("state archive contains an unsafe member path")
            if not (member.isdir() or member.isfile() or member.issym()):
                fail("state archive contains a link or special file")
            if member_name not in expected_by_name or member_name in actual_by_name:
                fail("state archive contains an unexpected or duplicate member")
            actual_by_name[member_name] = member
            if member.isfile():
                stream = check.extractfile(member)
                if stream is None:
                    fail("state archive member could not be read back")
                with stream:
                    for _chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        pass
        if set(actual_by_name) != set(expected_by_name):
            fail("state archive is missing expected members")
        for member_name, member in actual_by_name.items():
            expected_entry = expected_by_name[member_name]
            expected_type = expected_entry["type"]
            matches_type = ((expected_type == "directory" and member.isdir())
                            or (expected_type == "file" and member.isfile())
                            or (expected_type == "symlink" and member.issym()))
            if not matches_type:
                fail(f"state archive member type does not match its inventory: {member_name}")
            if (member.mode != expected_entry["mode"] or member.uid != expected_entry["uid"]
                    or member.gid != expected_entry["gid"]):
                fail(f"state archive member ownership or mode does not match its inventory: {member_name}")
            if member.isfile() and member.size != expected_entry["size"]:
                fail(f"state archive member size does not match its inventory: {member_name}")
            if member.issym() and member.linkname != expected_entry["target"]:
                fail(f"state archive symlink target does not match its inventory: {member_name}")
        for prefix, expected_entries, expected_bytes in archive_expectations:
            prefix_entries = [
                member for name, member in actual_by_name.items()
                if name == prefix or name.startswith(prefix + "/")
            ]
            if (len(prefix_entries) != len(expected_entries)
                    or sum(item.size for item in prefix_entries if item.isfile()) != expected_bytes):
                fail(f"state archive is incomplete for {prefix}")
    archive_sha = file_sha256(archive)
    checksum_file = backup_dir / "state.tar.sha256"
    checksum_file.write_text(f"{archive_sha}  state.tar\n", encoding="ascii")
    os.chown(checksum_file, 0, 0)
    os.chmod(checksum_file, 0o600)
    if file_sha256(archive) != archive_sha:
        fail("state archive checksum verification failed")

    write_json(backup_dir / "transaction.json", {
        "schemaVersion": 1,
        "status": "archive-verified",
        "installation": args.installation,
        "nodeName": args.node_name,
        "nodeSlot": args.node_slot,
        "planHash": expected_hash,
        "archive": str(archive),
        "archiveSha256": archive_sha,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    })

    # Model first-launch is create-only. Once the complete model state and
    # exact old ServiceSpecs are verified in the backup, remove only the
    # explicitly registered base model Service objects. The restore utility
    # can recreate them from the saved specs if the rollout is rolled back.
    scoped_service_names = {item["Spec"]["Name"] for item in runtime["resetServices"]}
    current_service_names = set(docker("service", "ls", "--format", "{{.Name}}").splitlines())
    remove_after_backup = remove_after_backup_for_node(
        registry, components, args.node_slot, scoped_service_names, current_service_names
    )
    for name in sorted(remove_after_backup):
        remove_service(name)
    if remove_after_backup:
        write_json(backup_dir / "transaction.json", {
            "schemaVersion": 1,
            "status": "model-service-objects-removed",
            "installation": args.installation,
            "nodeName": args.node_name,
            "nodeSlot": args.node_slot,
            "planHash": expected_hash,
            "archive": str(archive),
            "archiveSha256": archive_sha,
            "removedServices": sorted(remove_after_backup),
            "updatedAt": datetime.now(timezone.utc).isoformat(),
        })

    # Only after the verified archive exists do we clear registered paths and
    # volume contents. Keep Docker objects and service dependencies until the
    # replacement deployment is accepted; this preserves a direct rollback
    # path and avoids losing Swarm-only secret payloads.
    for component_name, source, config in ordered_paths:
        if source.exists():
            delete_tree(source, storage.stat().st_dev)
        recreate_path(storage, config["path"], config)
    for volume in runtime["volumes"]:
        path = volume_mountpoint(volume, runtime["dockerRoot"])
        clear_tree_contents(path, path.stat().st_dev)
    for filename in sorted(runtime["rootSecretsToReset"] - runtime["retainedHostSecrets"]):
        path = secrets_dir / filename
        if path.exists():
            if path.is_symlink() or not path.is_file():
                fail(f"registered host secret is not a regular file: {filename}")
            path.unlink()

    receipt = {
        "schemaVersion": 1,
        "status": "complete",
        "installation": args.installation,
        "nodeName": args.node_name,
        "nodeSlot": args.node_slot,
        "components": components,
        "planHash": expected_hash,
        "completedAt": datetime.now(timezone.utc).isoformat(),
        "archive": str(archive),
        "archiveSha256": archive_sha,
        "serviceSpecManifestSha256": file_sha256(service_manifest),
        "note": ("Symlinks are archived as link metadata without following them; volatile Unix socket endpoints "
                 "are listed in the plan but omitted from the archive. Swarm services, volumes, secrets, networks, "
                 "and stopped workspace containers remain available for rollback until final acceptance."),
    }
    write_json(backup_dir / "receipt.json", receipt)
    write_json(backup_dir / "transaction.json", {
        "schemaVersion": 1,
        "status": "state-cleared",
        "installation": args.installation,
        "nodeName": args.node_name,
        "nodeSlot": args.node_slot,
        "planHash": expected_hash,
        "archive": str(archive),
        "archiveSha256": archive_sha,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    })
    print(json.dumps({"status": "complete", "backupDirectory": str(backup_dir),
                      "archiveSha256": archive_sha, "components": components,
                      "resourcesRetainedForRollback": {
                          "services": len(runtime["resetServices"] + runtime["quiesceServices"]),
                          "volumes": len(runtime["volumes"]),
                          "dockerSecrets": len(runtime["dockerSecrets"]),
                          "networks": len(runtime["networks"]),
                          "stoppedContainers": len(runtime["containers"]),
                      }}, sort_keys=True))


def load_registry(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read component ownership registry: {exc}")
    if value.get("version") != 1 or not isinstance(value.get("components"), dict) or not value["components"]:
        fail("unsupported or empty component ownership registry")
    if not isinstance(value.get("installation"), str) or re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", value["installation"]) is None:
        fail("component ownership registry must declare a valid installation ID")
    if not isinstance(value.get("nodeSlots"), dict) or not value["nodeSlots"]:
        fail("component ownership registry must declare nodeSlots")
    stack_namespaces = value.get("stackNamespaces")
    if (not isinstance(stack_namespaces, list) or not stack_namespaces
            or any(not isinstance(namespace, str) or re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", namespace) is None
                   for namespace in stack_namespaces)
            or len(set(stack_namespaces)) != len(stack_namespaces)):
        fail("component ownership registry must declare unique stackNamespaces")
    for slot, node_name in value["nodeSlots"].items():
        if re.fullmatch(r"[A-Z][A-Z0-9_]{0,31}", slot) is None or not isinstance(node_name, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", node_name) is None:
            fail("invalid node slot mapping in component ownership registry")
    for secret_name, secret in value.get("hostSecrets", {}).items():
        if Path(secret_name).name != secret_name or secret_name in (".", "..") or not isinstance(secret, dict):
            fail("invalid host secret mapping in component ownership registry")
        for consumer in secret.get("consumers", []):
            if consumer not in value["components"]:
                fail(f"unknown component consumer for host secret {secret_name}")
    retained_host_files = value.get("retainedHostFiles", [])
    if (not isinstance(retained_host_files, list)
            or any(not isinstance(name, str) or Path(name).name != name or name in (".", "..")
                   for name in retained_host_files)
            or len(set(retained_host_files)) != len(retained_host_files)):
        fail("retainedHostFiles must contain unique safe filenames")
    if set(retained_host_files) & set(value.get("hostSecrets", {})):
        fail("retainedHostFiles cannot overlap hostSecrets")
    deferred = value.get("deferredComponentsUntilValidation", [])
    if (not isinstance(deferred, list) or len(set(deferred)) != len(deferred)
            or any(not isinstance(name, str) or name not in value["components"] or name == AUTHENTIK_COMPONENT
                   for name in deferred)):
        fail("deferredComponentsUntilValidation is invalid")
    scope_quiesce = value.get("scopeQuiesceServices", [])
    if not isinstance(scope_quiesce, list):
        fail("scopeQuiesceServices must be a list")
    scope_quiesce_names: set[str] = set()
    for entry in scope_quiesce:
        if (not isinstance(entry, dict)
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", entry.get("name", ""))
                or entry.get("nodeSlot") not in value["nodeSlots"]
                or ("namespace" in entry and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", entry["namespace"]))
                or type(entry.get("stopOrder", 50)) is not int):
            fail("invalid record in scopeQuiesceServices")
        if entry["name"] in scope_quiesce_names:
            fail("scopeQuiesceServices contains duplicate service names")
        scope_quiesce_names.add(entry["name"])
    for name, component in value["components"].items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name) or not isinstance(component, dict):
            fail("invalid component name or record in ownership registry")
        for entry in component.get("services", []) + component.get("quiesceServices", []):
            if not isinstance(entry, dict) or not re.fullmatch(r"[A-Za-z0-9_.-]+", entry.get("name", "")):
                fail(f"invalid service record in component {name}")
            if entry.get("nodeSlot") is not None and entry.get("nodeSlot") not in value.get("nodeSlots", {}):
                fail(f"unknown node slot in component {name}")
        for entry in component.get("paths", []):
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                fail(f"invalid path record in component {name}")
            relative = Path(entry["path"])
            if relative.is_absolute() or not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
                fail(f"unsafe storage path in component {name}")
            if entry.get("nodeSlot") not in value["nodeSlots"]:
                fail(f"unknown node slot in path record for component {name}")
            for child in entry.get("create", []):
                child_path = Path(child)
                if child_path.is_absolute() or not child_path.parts or any(part in ("", ".", "..") for part in child_path.parts):
                    fail(f"unsafe child directory in component {name}")
            marker = entry.get("marker")
            if marker:
                marker_path = Path(marker.get("path", ""))
                if marker_path.is_absolute() or not marker_path.parts or any(part in ("", ".", "..") for part in marker_path.parts):
                    fail(f"unsafe marker path in component {name}")
                try:
                    marker_path.relative_to(relative)
                except ValueError:
                    fail(f"marker path is outside its owned storage path in component {name}")
        for selector_key in ("containerSelectors", "quiesceContainerSelectors", "volumeSelectors", "networkSelectors", "dockerSecretSelectors", "serviceSelectors"):
            for selector in component.get(selector_key, []):
                if not isinstance(selector, dict):
                    fail(f"invalid selector in {selector_key} for component {name}")
                if selector.get("nodeSlot") is not None and selector["nodeSlot"] not in value["nodeSlots"]:
                    fail(f"unknown node slot in {selector_key} for component {name}")
                for pattern_key in ("nameRegex", "valueRegex"):
                    if pattern_key in selector:
                        try:
                            re.compile(selector[pattern_key])
                        except (TypeError, re.error):
                            fail(f"invalid {pattern_key} in {selector_key} for component {name}")
                labels = selector.get("labels", {})
                if not isinstance(labels, dict):
                    fail(f"invalid labels selector in {selector_key} for component {name}")
                for label_name, pattern in labels.items():
                    if not isinstance(label_name, str):
                        fail(f"invalid label name in {selector_key} for component {name}")
                    try:
                        re.compile(pattern)
                    except (TypeError, re.error):
                        fail(f"invalid label pattern in {selector_key} for component {name}")
        for policy in component.get("externalBindMounts", []):
            owner = policy.get("ownerComponent")
            source_root = policy.get("sourceRoot")
            if owner not in value["components"] or not isinstance(source_root, str):
                fail(f"invalid external bind mount owner policy in component {name}")
            relative = Path(source_root)
            if relative.is_absolute() or not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
                fail(f"unsafe external bind source root in component {name}")
            if not isinstance(policy.get("destination"), str) or not policy["destination"].startswith("/"):
                fail(f"invalid external bind destination in component {name}")
        dependencies = component.get("dependencies", [])
        if not isinstance(dependencies, list) or any(dependency not in value["components"] or dependency == name for dependency in dependencies):
            fail(f"invalid component dependencies in ownership registry: {name}")
        remove_after_backup = component.get("removeServicesAfterBackup", [])
        declared_services = {entry.get("name") for entry in component.get("services", [])}
        if (not isinstance(remove_after_backup, list)
                or len(set(remove_after_backup)) != len(remove_after_backup)
                or any(not isinstance(service, str) or service not in declared_services
                       for service in remove_after_backup)):
            fail(f"invalid removeServicesAfterBackup in ownership registry: {name}")
        reprepare = component.get("reprepareStages", [])
        if not isinstance(reprepare, list) or any(not isinstance(stage, str) or not stage for stage in reprepare):
            fail(f"invalid re-preparation stages in ownership registry: {name}")
        notes = component.get("reprepareNotes", [])
        if not isinstance(notes, list) or any(not isinstance(note, str) or not note for note in notes):
            fail(f"invalid re-preparation notes in ownership registry: {name}")
    # A storage path and a host secret filename must have one component owner.
    path_owners: dict[str, str] = {}
    secret_owners: dict[str, str] = {}
    for name, component in value["components"].items():
        for entry in component.get("paths", []):
            key = f"{entry.get('nodeSlot')}:{entry['path']}"
            if key in path_owners:
                fail(f"duplicate path ownership for {key}: {path_owners[key]} and {name}")
            path_owners[key] = name
        for secret in component.get("secretFilesToReset", []):
            if secret in secret_owners:
                fail(f"duplicate root secret ownership for {secret}: {secret_owners[secret]} and {name}")
            secret_owners[secret] = name
    return value


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Explicit, guarded ai-stand component state reset")
    parser.add_argument("--registry", required=True)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    parser.add_argument("--node-slot", required=True)
    parser.add_argument("--storage-root", required=True)
    parser.add_argument("--backup-root", required=True)
    parser.add_argument("--components", required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--plan", action="store_true")
    action.add_argument("--apply", action="store_true")
    parser.add_argument("--plan-hash")
    args = parser.parse_args(argv)
    if re.fullmatch(r"[A-Z][A-Z0-9_]{0,31}", args.node_slot) is None:
        parser.error("--node-slot has an invalid identifier")
    if args.apply and not args.plan_hash:
        parser.error("--apply requires --plan-hash from a fresh --plan")
    if args.plan and args.plan_hash:
        parser.error("--plan does not accept --plan-hash")
    if args.plan_hash and re.fullmatch(r"[0-9a-f]{64}", args.plan_hash) is None:
        parser.error("--plan-hash must be a lowercase SHA-256 value")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    if os.geteuid() != 0:
        fail("clean-runtime-state must run as root so ownership and Docker state are authoritative")
    registry = load_registry(Path(args.registry))
    if args.installation != registry["installation"]:
        fail("--installation does not match the ownership registry")
    if args.node_slot not in registry.get("nodeSlots", {}):
        fail("--node-slot is not declared by the installation ownership registry")
    raw_components = args.components.split(",")
    if any(not item.strip() for item in raw_components):
        fail("component selection contains an empty item")
    requested = [item.strip() for item in raw_components]
    components, _scope = select_components(requested, registry)

    backup_root = Path(args.backup_root)
    plan, _runtime = get_plan(args, registry, components)
    if args.plan:
        print(json.dumps(plan, sort_keys=True, indent=2))
        return 0
    apply_reset(args, registry, components, args.plan_hash)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ResetError as exc:
        print(f"[ai-stand-clean] ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
    except OSError as exc:
        print(f"[ai-stand-clean] ERROR: filesystem or process operation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
