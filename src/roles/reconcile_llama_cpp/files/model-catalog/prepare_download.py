#!/usr/bin/env python3
"""Run selected, pinned model downloads on their installation-owned node."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import time

from desired import plan, read_protected_json
from prepare_evidence import node_id
from provision_model_root import provision
from probe_job import docker, inspect_one, recover_owned, remove_owned, resource_id
from publish_ready import model_lock


def verify_job(job_id, job_name, nonce, request, image, names, ids, bodies, task=None):
    service = inspect_one("service", job_id)
    spec = service.get("Spec") or {}
    labels = spec.get("Labels") or {}
    template = spec.get("TaskTemplate") or {}
    container = template.get("ContainerSpec") or {}
    mode = spec.get("Mode", {}).get("ReplicatedJob", {})
    if (service.get("ID") != job_id or spec.get("Name") != job_name
            or labels.get("ai-stand.model-probe-run") != nonce or mode.get("MaxConcurrent") != 1
            or mode.get("TotalCompletions") != 1 or container.get("Image") != image
            or container.get("User") != "0:0" or container.get("ReadOnly") is not True
            or container.get("Command") != ["/usr/bin/python3"]
            or container.get("Args") != ["/run/configs/task.py", "/run/configs/request.json"]
            or container.get("Secrets") or (spec.get("EndpointSpec") or {}).get("Ports")
            or (template.get("Placement") or {}).get("Constraints") != ["node.id==" + request["nodeId"]]):
        raise ValueError("model download job specification differs")
    networks = template.get("Networks") or spec.get("Networks") or []
    if len(networks) != 1 or not isinstance(networks[0].get("Target"), str) or networks[0].get("Aliases"):
        raise ValueError("model download job network differs")
    host_network = inspect_one("network", networks[0]["Target"])
    if (host_network.get("Name") != "host" or host_network.get("Driver") != "host"
            or host_network.get("Scope") != "swarm"):
        raise ValueError("model download job network is not the Swarm host network")
    parent = str(Path(request["storage"]).parent)
    expected_mounts = {("bind", "/var/run/docker.sock", "/var/run/docker.sock", True),
                       ("bind", parent, "/run/host-storage-parent", True),
                       ("bind", request["root"], request["root"], False), ("tmpfs", "", "/tmp", False)}
    mounts = container.get("Mounts") or []
    actual_mounts = {(item.get("Type"), item.get("Source", ""), item.get("Target"), bool(item.get("ReadOnly", False)))
                     for item in mounts}
    if len(mounts) != len(expected_mounts) or actual_mounts != expected_mounts:
        raise ValueError("model download job mounts differ")
    configs = container.get("Configs") or []
    expected_ids = set(ids.values())
    if len(configs) != len(expected_ids) or {item.get("ConfigID") for item in configs} != expected_ids:
        raise ValueError("model download job configs differ")
    for item in configs:
        key = next(key for key, identifier in ids.items() if identifier == item["ConfigID"])
        target = item.get("File") or {}
        if (item.get("ConfigName") != names[key] or target.get("Name") != "/run/configs/" + key
                or target.get("Mode") != (0o600 if key in {"desired.json", "profile.json"} else 0o444)):
            raise ValueError("model download config binding differs")
        info = inspect_one("config", ids[key])
        try:
            data = base64.b64decode(info["Spec"]["Data"], validate=True)
        except (KeyError, ValueError, TypeError) as error:
            raise ValueError("model download config data is invalid") from error
        if (info.get("ID") != ids[key] or info["Spec"].get("Name") != names[key]
                or hashlib.sha256(data).digest() != hashlib.sha256(bodies[key]).digest()):
            raise ValueError("model download config content differs")
    if task is not None:
        task_container = ((task.get("Spec") or {}).get("ContainerSpec") or {})
        for key in ("Image", "User", "ReadOnly", "Command", "Args", "Mounts", "Configs"):
            if task_container.get(key) != container.get(key):
                raise ValueError("model download task differs from service specification")
    # Swarm increments service Version for job progress even when the spec is
    # unchanged. Bind the full immutable spec itself, not that counter.
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def run_job(request, config, profile, catalog, image, timeout):
    nonce = secrets.token_hex(12)
    root = Path(__file__).parent
    bodies = {"task.py": (root / "prepare_download_task.py").read_bytes(),
              "prepare.py": (root / "prepare.py").read_bytes(),
              "desired.py": (root / "desired.py").read_bytes(),
              "selection.py": (root / "selection.py").read_bytes(),
              "catalog.json": json.dumps(catalog, sort_keys=True, separators=(",", ":")).encode(),
              "desired.json": json.dumps(config, sort_keys=True, separators=(",", ":")).encode(),
              "profile.json": json.dumps(profile, sort_keys=True, separators=(",", ":")).encode(),
              "request.json": json.dumps(request, sort_keys=True, separators=(",", ":")).encode()}
    names = {key: "ai-model-download-" + key.replace(".", "-") + "-" + nonce for key in bodies}
    ids, attempted = {}, set()
    job_id, job_attempted = None, False
    job_name = "ai-stand-model-download-" + nonce
    try:
        for key, body in bodies.items():
            attempted.add(key)
            ids[key] = resource_id(docker(["config", "create", "--label", "ai-stand.model-probe-run=" + nonce,
                                            names[key], "-"], input_data=body).stdout)
        parent = str(Path(request["storage"]).parent)
        command = ["service", "create", "--name", job_name, "--label", "ai-stand.model-probe-run=" + nonce,
                   "--mode", "replicated-job", "--detach=true", "--replicas", "1", "--restart-condition", "none",
                   "--user", "0:0", "--read-only", "--constraint", "node.id==" + request["nodeId"],
                   "--no-resolve-image", "--network", "host",
                   "--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock,readonly",
                   "--mount", f"type=bind,source={parent},target=/run/host-storage-parent,readonly",
                   "--mount", f"type=bind,source={request['root']},target={request['root']}",
                   "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=67108864,tmpfs-mode=1777"]
        for key in bodies:
            mode = "0600" if key in {"desired.json", "profile.json"} else "0444"
            command.extend(["--config", f"source={names[key]},target=/run/configs/{key},mode={mode}"])
        command.extend(["--entrypoint", "/usr/bin/python3", image, "/run/configs/task.py", "/run/configs/request.json"])
        job_attempted = True
        job_id = resource_id(docker(command, timeout=60).stdout)
        version = verify_job(job_id, job_name, nonce, request, image, names, ids, bodies)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ids_task = docker(["service", "ps", "--no-trunc", "--quiet", job_id]).stdout.decode().split()
            if len(ids_task) > 1:
                raise ValueError("model preparation job has multiple tasks")
            if ids_task:
                task = inspect_one("task", ids_task[0])
                assigned = task.get("NodeID")
                if task.get("ServiceID") != job_id or (assigned and assigned != request["nodeId"]):
                    raise ValueError("model preparation job task identity changed")
                state = (task.get("Status") or {}).get("State")
                if state == "complete":
                    if assigned != request["nodeId"]:
                        raise ValueError("completed preparation job has wrong node")
                    if verify_job(job_id, job_name, nonce, request, image, names, ids, bodies, task) != version:
                        raise ValueError("model download job changed during preparation")
                    break
                if state in {"failed", "rejected", "orphaned", "shutdown"}:
                    raise ValueError("node-local model preparation failed")
            time.sleep(5)
        else:
            raise ValueError("node-local model preparation timed out")
        output = json.loads(docker(["service", "logs", "--raw", job_id]).stdout)
        if output != {"version": 1, "nodeId": request["nodeId"], "instance": request["instance"], "status": "prepared"}:
            raise ValueError("model preparation job output differs")
        return ids_task[0]
    finally:
        if job_attempted and not job_id:
            job_id = recover_owned("service", job_name, nonce)
        if job_id:
            remove_owned("service", job_id, nonce, job_name)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if docker(["service", "inspect", job_id], allow_failure=True).returncode:
                    break
                time.sleep(1)
            else:
                raise ValueError("model preparation job could not be removed")
        for key in reversed(list(bodies)):
            if key in attempted and key not in ids:
                ids[key] = recover_owned("config", names[key], nonce)
            if key in ids:
                remove_owned("config", ids[key], nonce, names[key])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "profile", "pins", "storage"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--instance", required=True)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--timeout", type=int, default=21600)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--plan", action="store_true")
    actions.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        if (not args.storage.is_absolute() or ".." in args.storage.parts or args.storage.parent == Path("/")
                or any(char in str(args.storage.parent) for char in (",", "\n", "\r"))
                or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", args.instance)
                or not 30 <= args.timeout <= 86400):
            raise ValueError("invalid model preparation parameters")
        config, profile, pins = (read_protected_json(path) for path in (args.config, args.profile, args.pins))
        catalog = json.loads(args.catalog.read_bytes())
        desired = plan(config, profile["instances"], catalog)
        policy = profile["instances"].get(args.instance)
        selected = [row for row in desired["downloads"] if row["instance"] == args.instance]
        if not isinstance(policy, dict) or not selected:
            raise ValueError("instance has no selected artifacts")
        root = Path(policy["dataRoot"])
        if (not root.is_absolute() or ".." in root.parts or not root.is_relative_to(args.storage / "llamacpp-data")
                or any(char in str(root) for char in (",", "\n", "\r"))):
            raise ValueError("model root is outside installation storage")
        image = pins.get("probeImageId")
        if not isinstance(image, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
            raise ValueError("protected preparation image pin is absent")
        node = node_id(policy["node"])
        request = {"version": 1, "nodeId": node, "instance": args.instance, "role": policy["role"],
                   "storage": str(args.storage), "root": str(root)}
        if args.apply:
            with model_lock(Path("/run/lock") / ("ai-stand-model-download-" + args.instance + ".lock")):
                if (config, profile, pins) != tuple(read_protected_json(path) for path in (args.config, args.profile, args.pins)):
                    raise ValueError("model preparation inputs changed")
                provision({"version": 1, "nodeId": node, "storage": str(args.storage), "root": str(root)}, image)
                if node_id(policy["node"]) != node:
                    raise ValueError("model node changed during root provisioning")
                run_job(request, config, profile, catalog, image, args.timeout)
                if ((config, profile, pins) != tuple(read_protected_json(path) for path in (args.config, args.profile, args.pins))
                        or catalog != json.loads(args.catalog.read_bytes()) or node_id(policy["node"]) != node):
                    raise ValueError("model preparation inputs changed while job ran")
        print(json.dumps({"status": "prepared" if args.apply else "planned", "instance": args.instance,
                          "generation": desired["generation"], "artifacts": len(selected)}))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise SystemExit("model download pending: " + type(error).__name__) from None


if __name__ == "__main__":
    main()
