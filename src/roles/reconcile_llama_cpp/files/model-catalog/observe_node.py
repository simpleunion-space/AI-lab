#!/usr/bin/env python3
"""Observe node-local capacity for a protected manager-generated request.

The manager must independently bind the request's active model fingerprints to
its applied generation and hold its lifecycle lock while validating the result.
An unbounded model container or incomplete observation is pending, never zero.
Only memory counters and container identities are output; no environments are
returned. This program does not create or update Docker resources.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

from desired import read_protected_json

NAME = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
SHA = re.compile(r"^[a-f0-9]{64}$")
IMAGE = re.compile(r"^sha256:[a-f0-9]{64}$")
CONTAINER = re.compile(r"^[a-f0-9]{64}$")


class Pending(ValueError):
    """No reliable upper bound is available for this observation."""


def request_valid(request):
    fields = {"version", "node", "stack", "accelerator", "device", "instances"}
    if (not isinstance(request, dict) or not fields <= set(request) or set(request) - fields - {"pci", "runtimeImages"}
            or type(request.get("version")) is not int or request["version"] != 1
            or not isinstance(request.get("node"), str) or not NAME.fullmatch(request["node"])
            or not isinstance(request.get("stack"), str) or not NAME.fullmatch(request["stack"])
            or request.get("accelerator") not in {"cpu", "amd", "nvidia"}
            or not isinstance(request.get("instances"), dict) or not request["instances"]
            or len(request["instances"]) > 64):
        raise ValueError("invalid protected node observation request")
    device = request["device"]
    pci = request.get("pci")
    if ((request["accelerator"] == "cpu" and device is not None)
            or (request["accelerator"] == "amd" and (not isinstance(device, str) or not re.fullmatch(r"card[0-9]{1,3}", device)))
            or (request["accelerator"] == "nvidia" and (not isinstance(device, str) or not re.fullmatch(r"GPU-[0-9a-fA-F-]{16,80}", device)))):
        raise ValueError("invalid protected accelerator selection")
    if (pci is not None and (request["accelerator"] != "amd" or not isinstance(pci, str)
                             or not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", pci))):
        raise ValueError("invalid protected GPU PCI identity")
    names = set()
    active_containers = set()
    for name, item in request["instances"].items():
        if (not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(item, dict)
                or set(item) != {"baseService", "active"} or not isinstance(item.get("baseService"), str)
                or not NAME.fullmatch(item["baseService"]) or item["baseService"] in names):
            raise ValueError("invalid protected model instance")
        names.add(item["baseService"])
        active = item["active"]
        if active is not None:
            if (not isinstance(active, dict) or set(active) != {"service", "containerId", "imageId", "configFingerprint"}
                    or not isinstance(active.get("service"), str)
                    or not (active["service"] == item["baseService"] or re.fullmatch(re.escape(item["baseService"]) + r"-[a-f0-9]{12}", active["service"]))
                    or not isinstance(active.get("containerId"), str) or not CONTAINER.fullmatch(active["containerId"])
                    or not isinstance(active.get("imageId"), str) or not IMAGE.fullmatch(active["imageId"])
                    or not isinstance(active.get("configFingerprint"), str) or not SHA.fullmatch(active["configFingerprint"])):
                raise ValueError("invalid protected active model identity")
            if active["containerId"] in active_containers:
                raise ValueError("one model container cannot own two instances")
            active_containers.add(active["containerId"])
    if any(other != base and re.fullmatch(re.escape(base) + r"-[a-f0-9]{12}", other)
           for base in names for other in names):
        raise ValueError("model service names overlap candidate names")
    runtime_images = request.get("runtimeImages", {})
    if (not isinstance(runtime_images, dict) or len(runtime_images) > 64
            or not set(runtime_images).issubset(request["instances"])):
        raise ValueError("invalid runtime image observation inventory")
    for instance, item in runtime_images.items():
        if (not isinstance(item, dict) or set(item) != {"reference", "imageId"}
                or not isinstance(item.get("reference"), str)
                or not re.fullmatch(r"[^@]+@sha256:[a-f0-9]{64}", item["reference"])
                or not isinstance(item.get("imageId"), str) or not IMAGE.fullmatch(item["imageId"])):
            raise ValueError("invalid immutable runtime image observation")
    return request


def command(args):
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise Pending("node observation dependency unavailable") from error
    if len(result.stdout) > 16 * 1024 * 1024:
        raise Pending("node observation dependency returned too much data")
    return result.stdout


def managed_containers(request):
    raw = command(["docker", "ps", "-a", "--no-trunc", "--filter", "label=com.docker.swarm.service.name", "--format", "{{.ID}}"])
    try:
        ids = raw.decode("ascii").split()
    except UnicodeError as error:
        raise Pending("invalid local container inventory") from error
    if len(ids) > 10000 or len(set(ids)) != len(ids) or any(not CONTAINER.fullmatch(item) for item in ids):
        raise Pending("invalid local container inventory")
    bases = {item["baseService"] for item in request["instances"].values()}
    result = {}
    prefix = request["stack"] + "_"
    for identifier in ids:
        try:
            value = json.loads(command(["docker", "inspect", "--type", "container", identifier]))
        except (ValueError, UnicodeError) as error:
            raise Pending("invalid local container metadata") from error
        if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
            raise Pending("invalid local container metadata")
        info = value[0]
        labels = (info.get("Config") or {}).get("Labels") or {}
        service = labels.get("com.docker.swarm.service.name") if isinstance(labels, dict) else None
        if not isinstance(service, str) or not service.startswith(prefix):
            continue
        short = service[len(prefix):]
        if not any(short == base or re.fullmatch(re.escape(base) + r"-[a-f0-9]{12}", short) for base in bases):
            continue
        state = (info.get("State") or {}).get("Status")
        if state in {"exited", "dead", "removing"}:
            continue
        if state not in {"created", "running", "restarting", "paused"}:
            raise Pending("unknown managed model container state")
        memory = (info.get("HostConfig") or {}).get("Memory")
        image = info.get("Image")
        # Docker reports zero for an unlimited container. An installation may
        # deliberately run without a memory budget; retain that exact value.
        if type(memory) is not int or memory < 0 or not isinstance(image, str) or not IMAGE.fullmatch(image):
            raise Pending("managed model memory or image metadata is invalid")
        result[identifier] = {"service": short, "imageId": image, "memoryLimitBytes": memory, "state": state}
    return result


def host_available():
    try:
        values = Path("/proc/meminfo").read_text(encoding="ascii").splitlines()
        matches = [re.fullmatch(r"MemAvailable:\s+([0-9]+)\s+kB", line) for line in values if line.startswith("MemAvailable:")]
        if len(matches) != 1 or matches[0] is None:
            raise ValueError
        value = int(matches[0].group(1)) * 1024
        if value <= 0:
            raise ValueError
        return value
    except (OSError, ValueError) as error:
        raise Pending("host available memory is unavailable") from error


def accelerator_available(kind, device, host_memory, pci=None):
    if kind == "cpu":
        return None
    try:
        if kind == "amd":
            root = Path("/sys/class/drm") / device / "device"
            if pci is not None and root.resolve(strict=True).name != pci:
                raise ValueError
            if (root / "vendor").read_text(encoding="ascii").strip() != "0x1002":
                raise ValueError
            total = int((root / "mem_info_vram_total").read_text(encoding="ascii").strip())
            used = int((root / "mem_info_vram_used").read_text(encoding="ascii").strip())
            if total <= 0 or not 0 <= used <= total:
                raise ValueError
            free = total - used
        else:
            raw = command(["/usr/bin/nvidia-smi", "--id=" + device, "--query-gpu=memory.free",
                           "--format=csv,noheader,nounits"]).decode("ascii").strip()
            if not re.fullmatch(r"[0-9]+", raw):
                raise ValueError
            free = int(raw) * 1024 * 1024
        # UMA VRAM totals are not additional RAM. Even for discrete GPUs the
        # host must also have capacity; budgets/reserves are applied later.
        return min(host_memory, free)
    except (OSError, UnicodeError, ValueError) as error:
        raise Pending("accelerator available memory is unavailable") from error


def attest_accelerator_exposure(kind, device, pci=None, *, sysfs_root=Path("/sys/class/drm"),
                                host_device_root=Path("/host-dev"), runtime_device_root=Path("/dev"),
                                stat_device=None, run_command=command):
    """Require a supported default runtime and a single GPU of the selected vendor."""
    raw_runtime = run_command(["docker", "info", "--format", "{{.DefaultRuntime}}"])
    try:
        runtime = raw_runtime.decode("ascii").strip()
    except (AttributeError, UnicodeError) as error:
        raise Pending("node default container runtime is unavailable") from error
    if runtime not in {"runc", "amd", "nvidia"}:
        raise Pending("node default container runtime is unsupported")
    if kind == "cpu":
        return runtime, []
    if kind == "amd":
        if runtime != "amd":
            raise Pending("AMD accelerator requires the attested AMD default runtime")
        matches = []
        try:
            for card in Path(sysfs_root).glob("card[0-9]*"):
                if not re.fullmatch(r"card[0-9]{1,3}", card.name):
                    continue
                device_path = card / "device"
                if (device_path / "vendor").read_text(encoding="ascii").strip() != "0x1002":
                    continue
                matches.append((card.name, device_path.resolve(strict=True).name))
        except (OSError, UnicodeError) as error:
            raise Pending("AMD device inventory is unavailable") from error
        if matches != [(device, pci)]:
            raise Pending("AMD runtime exposes more devices than the node budget observes")
        card_device = (Path(sysfs_root) / device / "device").resolve(strict=True)
        render_nodes = [entry.name for entry in Path(sysfs_root).glob("renderD*")
                        if (entry / "device").resolve(strict=True) == card_device]
        if len(render_nodes) != 1:
            raise Pending("AMD selected render node is ambiguous")
        stat_device = stat_device or (lambda path: path.stat())
        host_paths = [Path(host_device_root) / "kfd", Path(host_device_root) / "dri" / render_nodes[0]]
        runtime_paths = [Path(runtime_device_root) / "kfd",
                         Path(runtime_device_root) / "dri" / render_nodes[0]]
        try:
            for host_path, runtime_path in zip(host_paths, runtime_paths):
                host_info, runtime_info = stat_device(host_path), stat_device(runtime_path)
                if (not stat.S_ISCHR(host_info.st_mode) or not stat.S_ISCHR(runtime_info.st_mode)
                        or host_info.st_rdev != runtime_info.st_rdev):
                    raise ValueError
        except (OSError, ValueError, AttributeError) as error:
            raise Pending("AMD default runtime did not inject the selected GPU devices") from error
        return runtime, [device]
    if kind == "nvidia":
        if runtime != "nvidia":
            raise Pending("NVIDIA accelerator requires the attested NVIDIA default runtime")
        raw = run_command(["/usr/bin/nvidia-smi", "--query-gpu=uuid,mig.mode.current",
                           "--format=csv,noheader"])
        try:
            rows = [tuple(item.strip() for item in line.split(",")) for line in raw.decode("ascii").splitlines()
                    if line.strip()]
        except (AttributeError, UnicodeError) as error:
            raise Pending("NVIDIA device inventory is unavailable") from error
        if (len(rows) != 1 or len(rows[0]) != 2
                or not re.fullmatch(r"GPU-[0-9a-fA-F-]{16,80}", rows[0][0])
                or rows[0][0] != device or rows[0][1].lower() not in {"disabled", "n/a"}):
            raise Pending("NVIDIA runtime exposes multiple or partitioned devices beyond the node budget")
        return runtime, [rows[0][0]]
    raise Pending("accelerator runtime policy is unsupported")


def amd_supplemental_groups(device, pci, *, sysfs_root=Path("/sys/class/drm"),
                            host_device_root=Path("/host-dev"), stat_device=None):
    """Read device inode GIDs for the selected AMD card from node-bound mounts."""
    try:
        card = Path(sysfs_root) / device
        card_device = (card / "device").resolve(strict=True)
        if card_device.name != pci:
            raise ValueError
        render_nodes = []
        for entry in Path(sysfs_root).glob("renderD*"):
            try:
                if (entry / "device").resolve(strict=True) == card_device:
                    render_nodes.append(entry.name)
            except OSError:
                continue
        if len(render_nodes) != 1:
            raise ValueError
        paths = [Path(host_device_root) / "kfd", Path(host_device_root) / "dri" / render_nodes[0]]
        stat_device = stat_device or (lambda path: path.stat())
        gids = []
        for path in paths:
            metadata = stat_device(path)
            if not stat.S_ISCHR(metadata.st_mode) or type(metadata.st_gid) is not int or metadata.st_gid < 0:
                raise ValueError
            if metadata.st_gid not in gids:
                gids.append(metadata.st_gid)
        if not gids:
            raise ValueError
        return sorted(gids)
    except (OSError, ValueError) as error:
        raise Pending("AMD device supplementary groups are unavailable") from error


def observe(request, hostname=None):
    request_valid(request)
    name = (hostname or socket.gethostname()).split(".", 1)[0]
    if name != request["node"]:
        raise ValueError("observation ran on the wrong node")
    before = managed_containers(request)
    available = host_available()
    runtime, gpu_devices = attest_accelerator_exposure(
        request["accelerator"], request["device"], request.get("pci"))
    gpu = accelerator_available(request["accelerator"], request["device"], available, request.get("pci"))
    after = managed_containers(request)
    if before != after:
        raise Pending("managed model containers changed during observation")
    active = {}
    for instance, item in request["instances"].items():
        expected = item["active"]
        if expected is None:
            continue
        container = after.get(expected["containerId"])
        if (not container or container["state"] != "running" or container["service"] != expected["service"]
                or container["imageId"] != expected["imageId"]):
            raise Pending("active model identity changed during observation")
        active[instance] = {"node": name, "memoryLimitBytes": container["memoryLimitBytes"],
                            "configFingerprint": expected["configFingerprint"]}
    result = {"version": 1, "nodes": {name: {"observedAt": int(time.time()), "availableBytes": available,
            "activeModelBytes": sum(item["memoryLimitBytes"] for item in after.values()),
            "accelerator": request["accelerator"], "gpuAvailableBytes": gpu}}, "active": active}
    result["deviceRuntime"] = {name: {"defaultRuntime": runtime, "devices": gpu_devices}}
    if request["accelerator"] == "amd":
        result["deviceGroups"] = {name: amd_supplemental_groups(request["device"], request["pci"])}
    else:
        result["deviceGroups"] = {name: []}
    runtime_images = request.get("runtimeImages", {})
    if runtime_images:
        identities = {}
        for instance, expected in runtime_images.items():
            rows = json.loads(command(["docker", "image", "inspect", expected["reference"]]))
            if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
                    or rows[0].get("Id") != expected["imageId"]
                    or expected["reference"] not in (rows[0].get("RepoDigests") or [])):
                raise Pending("node runtime image does not match the immutable RepoDigest pin")
            identities[instance] = expected["imageId"]
        result["runtimeImageIds"] = identities
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--output", type=Path)
    target.add_argument("--stdout", action="store_true")
    parser.add_argument("--expected-node-id")
    args = parser.parse_args()
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("node observation requires root")
    request = read_protected_json(args.request)
    hostname = None
    if args.expected_node_id is not None:
        if not re.fullmatch(r"[a-z0-9]{25}", args.expected_node_id):
            raise ValueError("invalid expected observation node ID")
        actual = command(["docker", "info", "--format", "{{.Swarm.NodeID}}"]).decode("ascii").strip()
        if actual != args.expected_node_id:
            raise ValueError("observation job ran on an unexpected Swarm node")
        hostname = request.get("node")
    result = observe(request, hostname=hostname)
    if args.stdout:
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    else:
        from publish_ready import atomic_private_json
        atomic_private_json(args.output, result)
        print(json.dumps({"status": "observed", "node": next(iter(result["nodes"]))}, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError):
        print("node observation unavailable or pending", file=sys.stderr)
        sys.exit(1)
