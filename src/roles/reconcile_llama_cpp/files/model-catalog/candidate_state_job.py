#!/usr/bin/env python3
"""Run one node-pinned candidate-state creation job; no model is activated."""
import json
from pathlib import Path
import re
import secrets
import time

from probe_job import docker, inspect_one, recover_owned, remove_owned, resource_id


def provision(request, storage, image, *, timeout=120):
    root, storage = Path(request["root"]), Path(storage)
    if (not root.is_absolute() or ".." in root.parts or not storage.is_absolute()
            or ".." in storage.parts or storage.parent == Path("/")
            or not root.is_relative_to(storage) or root == storage
            or any(c in str(storage.parent) for c in (",", "\r", "\n"))
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", image)
            or not re.fullmatch(r"[a-z0-9]{25}", str(request.get("nodeId", "")))
            or not re.fullmatch(r"[a-f0-9]{64}", str(request.get("instanceGeneration", "")))
            or type(timeout) is not int or not 30 <= timeout <= 600):
        raise ValueError("invalid candidate state job request")
    nonce = secrets.token_hex(12)
    names = ["ai-model-state-code-" + nonce, "ai-model-state-request-" + nonce, "ai-stand-model-state-" + nonce]
    ids, attempted = [None, None, None], [False, False, False]
    try:
        bodies = (Path(__file__).with_name("candidate_state_task.py").read_bytes(),
                  json.dumps(request, sort_keys=True, separators=(",", ":")).encode())
        for index, body in enumerate(bodies):
            attempted[index] = True
            ids[index] = resource_id(docker(["config", "create", "--label", "ai-stand.model-probe-run=" + nonce,
                                             names[index], "-"], input_data=body).stdout)
        parent = str(storage.parent)
        command = ["service", "create", "--name", names[2], "--label", "ai-stand.model-probe-run=" + nonce,
                   "--mode", "replicated-job", "--detach=true", "--replicas", "1", "--restart-condition", "none",
                   "--user", "0:0", "--constraint", "node.id==" + request["nodeId"], "--no-resolve-image",
                   "--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock,readonly",
                   "--mount", f"type=bind,source={parent},target={parent}",
                   "--config", f"source={names[0]},target=/run/configs/task.py,mode=0444",
                   "--config", f"source={names[1]},target=/run/configs/request.json,mode=0444",
                   "--entrypoint", "/usr/bin/python3", image, "/run/configs/task.py", "/run/configs/request.json"]
        attempted[2] = True
        ids[2] = resource_id(docker(command, timeout=60).stdout)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tasks = docker(["service", "ps", "--no-trunc", "--quiet", ids[2]]).stdout.decode().split()
            if len(tasks) > 1:
                raise ValueError("candidate state job has multiple tasks")
            if tasks:
                task = inspect_one("task", tasks[0])
                assigned = task.get("NodeID")
                if task.get("ServiceID") != ids[2] or (assigned and assigned != request["nodeId"]):
                    raise ValueError("candidate state job identity changed")
                state = (task.get("Status") or {}).get("State")
                if state == "complete":
                    if assigned != request["nodeId"]:
                        raise ValueError("candidate state job has wrong node")
                    break
                if state in {"failed", "rejected", "orphaned", "shutdown"}:
                    raise ValueError("candidate state job failed")
            time.sleep(2)
        else:
            raise ValueError("candidate state job timed out")
        output = json.loads(docker(["service", "logs", "--raw", ids[2]]).stdout)
        expected = {"version": 1, "nodeId": request["nodeId"],
                    "instanceGeneration": request["instanceGeneration"],
                    "stateRoot": str(root / "generations" / request["instanceGeneration"] / "state")}
        if output != expected:
            raise ValueError("candidate state proof differs from request")
        return output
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
                        raise ValueError("candidate state job could not be removed")
