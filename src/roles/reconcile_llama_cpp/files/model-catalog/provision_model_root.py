#!/usr/bin/env python3
"""Run a bounded node-pinned model-root provisioning job."""
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import time

from probe_job import docker, inspect_one, recover_owned, remove_owned, resource_id


def provision(request, image, timeout=120):
    storage, root = Path(request["storage"]), Path(request["root"])
    if (not storage.is_absolute() or storage.parent == Path("/") or ".." in storage.parts
            or not root.is_absolute() or ".." in root.parts or not root.is_relative_to(storage / "llamacpp-data")
            or root == storage / "llamacpp-data" or any(c in str(storage.parent) for c in (",", "\n", "\r"))
            or not re.fullmatch(r"[a-z0-9]{25}", str(request.get("nodeId", "")))
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", image)):
        raise ValueError("invalid root provisioning request")
    nonce = secrets.token_hex(12)
    names = ["ai-model-root-code-" + nonce, "ai-model-root-request-" + nonce, "ai-stand-model-root-" + nonce]
    bodies = [Path(__file__).with_name("provision_model_root_task.py").read_bytes(),
              json.dumps(request, sort_keys=True, separators=(",", ":")).encode()]
    ids, attempted = [None, None, None], [False, False, False]

    def verify(task=None):
        service = inspect_one("service", ids[2]); spec = service.get("Spec") or {}
        template = spec.get("TaskTemplate") or {}; container = template.get("ContainerSpec") or {}
        mode = spec.get("Mode", {}).get("ReplicatedJob", {})
        if (service.get("ID") != ids[2] or spec.get("Name") != names[2]
                or (spec.get("Labels") or {}).get("ai-stand.model-probe-run") != nonce
                or mode.get("MaxConcurrent") != 1 or mode.get("TotalCompletions") != 1
                or container.get("Image") != image or container.get("User") != "0:0" or container.get("ReadOnly") is not True
                or container.get("Command") != ["/usr/bin/python3"]
                or container.get("Args") != ["/run/configs/task.py", "/run/configs/request.json"]
                or container.get("Secrets") or (spec.get("EndpointSpec") or {}).get("Ports")
                or (template.get("Placement") or {}).get("Constraints") != ["node.id==" + request["nodeId"]]
                or template.get("Networks") or spec.get("Networks")):
            raise ValueError("model root job specification differs")
        mounts = container.get("Mounts") or []
        expected = {("bind", "/var/run/docker.sock", "/var/run/docker.sock", True),
                    ("bind", str(storage.parent), "/run/host-storage-parent", True),
                    ("bind", str(storage / "llamacpp-data"), "/run/model-parent", False)}
        actual = {(m.get("Type"), m.get("Source", ""), m.get("Target"), bool(m.get("ReadOnly", False))) for m in mounts}
        if len(mounts) != len(expected) or actual != expected:
            raise ValueError("model root job mounts differ")
        configs = container.get("Configs") or []
        if len(configs) != 2 or {c.get("ConfigID") for c in configs} != set(ids[:2]):
            raise ValueError("model root job configs differ")
        for index in (0, 1):
            config = inspect_one("config", ids[index])
            data = base64.b64decode(config["Spec"]["Data"], validate=True)
            entry = next(item for item in configs if item.get("ConfigID") == ids[index]); file = entry.get("File") or {}
            if (config.get("ID") != ids[index] or config["Spec"].get("Name") != names[index]
                    or hashlib.sha256(data).digest() != hashlib.sha256(bodies[index]).digest()
                    or entry.get("ConfigName") != names[index]
                    or file.get("Name") != ("/run/configs/task.py" if index == 0 else "/run/configs/request.json")
                    or file.get("Mode") != 0o444):
                raise ValueError("model root job config content differs")
        if task is not None:
            actual = ((task.get("Spec") or {}).get("ContainerSpec") or {})
            if any(actual.get(key) != container.get(key) for key in ("Image", "User", "ReadOnly", "Command", "Args", "Mounts", "Configs")):
                raise ValueError("model root task differs from its service")
        return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    try:
        for index in (0, 1):
            attempted[index] = True
            ids[index] = resource_id(docker(["config", "create", "--label", "ai-stand.model-probe-run=" + nonce,
                                              names[index], "-"], input_data=bodies[index]).stdout)
        command = ["service", "create", "--name", names[2], "--label", "ai-stand.model-probe-run=" + nonce,
                   "--mode", "replicated-job", "--detach=true", "--replicas", "1", "--restart-condition", "none",
                   "--user", "0:0", "--read-only", "--constraint", "node.id==" + request["nodeId"], "--no-resolve-image",
                   "--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock,readonly",
                   "--mount", f"type=bind,source={storage.parent},target=/run/host-storage-parent,readonly",
                   "--mount", f"type=bind,source={storage / 'llamacpp-data'},target=/run/model-parent",
                   "--config", f"source={names[0]},target=/run/configs/task.py,mode=0444",
                   "--config", f"source={names[1]},target=/run/configs/request.json,mode=0444",
                   "--entrypoint", "/usr/bin/python3", image, "/run/configs/task.py", "/run/configs/request.json"]
        attempted[2] = True
        ids[2] = resource_id(docker(command, timeout=60).stdout)
        version = verify(); deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tasks = docker(["service", "ps", "--no-trunc", "--quiet", ids[2]]).stdout.decode().split()
            if len(tasks) > 1:
                raise ValueError("model root job has multiple tasks")
            if tasks:
                task = inspect_one("task", tasks[0]); assigned = task.get("NodeID")
                if task.get("ServiceID") != ids[2] or (assigned and assigned != request["nodeId"]):
                    raise ValueError("model root job task identity differs")
                state = (task.get("Status") or {}).get("State")
                if state == "complete":
                    if assigned != request["nodeId"] or verify(task) != version:
                        raise ValueError("model root job changed during provisioning")
                    break
                if state in {"failed", "rejected", "orphaned", "shutdown"}:
                    raise ValueError("model root provisioning is pending")
            time.sleep(1)
        else:
            raise ValueError("model root provisioning timed out")
        expected = {"version": 1, "nodeId": request["nodeId"], "root": request["root"], "status": "ready"}
        if json.loads(docker(["service", "logs", "--raw", ids[2]]).stdout) != expected:
            raise ValueError("model root provisioning result differs")
    finally:
        for index, kind in ((2, "service"), (1, "config"), (0, "config")):
            if attempted[index] and not ids[index]:
                ids[index] = recover_owned(kind, names[index], nonce)
            if ids[index]:
                remove_owned(kind, ids[index], nonce, names[index])
                if kind == "service":
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        if docker(["service", "inspect", ids[index]], allow_failure=True).returncode:
                            break
                        time.sleep(1)
                    else:
                        raise ValueError("model root job could not be removed")
