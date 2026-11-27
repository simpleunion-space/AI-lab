#!/usr/bin/env python3
"""Produce protected node-bound artifact evidence without downloading models."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from desired import plan, read_protected_json
from node_identity import node_matches_profile, select_profile_node
from probe_job import docker, inspect_one, recover_owned, remove_owned, resource_id
from publish_ready import atomic_private_json, model_lock


def has_read_search_only(container):
    capabilities = container.get('CapabilityAdd') or []
    return (isinstance(capabilities, list) and len(capabilities) == 1
            and isinstance(capabilities[0], str)
            and capabilities[0].upper().removeprefix('CAP_') == 'DAC_READ_SEARCH')


def verify_job(job_id, names, ids, nonce, request, storage_parent, image, bodies, task=None):
    service = inspect_one('service', job_id)
    spec = service.get('Spec') or {}
    template = spec.get('TaskTemplate') or {}
    container = template.get('ContainerSpec') or {}
    mode = spec.get('Mode', {}).get('ReplicatedJob', {})
    if (service.get('ID') != job_id or spec.get('Name') != names[2]
            or (spec.get('Labels') or {}).get('ai-stand.model-probe-run') != nonce
            or mode.get('MaxConcurrent') != 1 or mode.get('TotalCompletions') != 1
            or container.get('Image') != image or container.get('User') != '0:0'
            or container.get('ReadOnly') is not True or container.get('CapabilityDrop') != ['ALL']
            or not has_read_search_only(container) or container.get('Secrets')
            or container.get('Command') != ['/usr/bin/python3']
            or container.get('Args') != ['/run/configs/task.py', '/run/configs/request.json']
            or (template.get('Placement') or {}).get('Constraints') != ['node.id==' + request['nodeId']]
            or (spec.get('EndpointSpec') or {}).get('Ports')):
        raise ValueError('node evidence job specification differs')
    mounts = container.get('Mounts') or []
    expected = {('bind', '/var/run/docker.sock', '/var/run/docker.sock', True),
                ('bind', storage_parent, storage_parent, True), ('tmpfs', '', '/tmp', False)}
    actual = {(item.get('Type'), item.get('Source', ''), item.get('Target'), bool(item.get('ReadOnly', False)))
              for item in mounts}
    if len(mounts) != len(expected) or actual != expected:
        raise ValueError('node evidence job mounts differ')
    configs = container.get('Configs') or []
    if len(configs) != 2 or {item.get('ConfigID') for item in configs} != set(ids[:2]):
        raise ValueError('node evidence job configuration differs')
    for item in configs:
        index = ids.index(item['ConfigID'])
        target = (item.get('File') or {})
        if (item.get('ConfigName') != names[index] or target.get('Mode') != 0o444
                or target.get('Name') != ('/run/configs/task.py' if index == 0 else '/run/configs/request.json')):
            raise ValueError('node evidence job config binding differs')
        info = inspect_one('config', ids[index])
        data = base64.b64decode(info['Spec']['Data'], validate=True)
        if (info.get('ID') != ids[index] or info['Spec'].get('Name') != names[index]
                or hashlib.sha256(data).digest() != hashlib.sha256(bodies[index]).digest()):
            raise ValueError('node evidence job config content differs')
    if task is not None:
        actual_container = ((task.get('Spec') or {}).get('ContainerSpec') or {})
        for field in ('Image', 'User', 'ReadOnly', 'CapabilityDrop', 'CapabilityAdd',
                      'Command', 'Args', 'Mounts', 'Configs'):
            if actual_container.get(field) != container.get(field):
                raise ValueError('node evidence task differs from service')
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def node_id(hostname):
    ids = docker(["node", "ls", "--quiet"]).stdout.decode().split()
    nodes = [inspect_one("node", identifier) for identifier in ids]
    return select_profile_node(nodes, hostname)["ID"]


def run_job(request, storage, image, timeout):
    # Mount the parent so the node-side O_NOFOLLOW walk can also inspect the
    # storage root itself; mounting storage directly would hide a host symlink.
    storage_parent = str(Path(storage).parent)
    nonce = secrets.token_hex(12)
    names = ["ai-model-prep-code-" + nonce, "ai-model-prep-request-" + nonce,
             "ai-stand-model-prep-" + nonce]
    ids = [None, None, None]
    attempted = [False, False, False]
    bodies = (Path(__file__).with_name('prepare_evidence_task.py').read_bytes(),
              json.dumps(request, sort_keys=True, separators=(',', ':')).encode())
    try:
        for index, body in enumerate(bodies):
            attempted[index] = True
            ids[index] = resource_id(docker(["config", "create", "--label", "ai-stand.model-probe-run=" + nonce,
                                             names[index], "-"], input_data=body).stdout)
        command = ["service", "create", "--name", names[2], "--label", "ai-stand.model-probe-run=" + nonce,
                   "--mode", "replicated-job", "--detach=true", "--replicas", "1", "--restart-condition", "none",
                   "--user", "0:0", "--read-only", "--cap-drop", "ALL", "--constraint", "node.id==" + request["nodeId"], "--no-resolve-image",
                   "--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock,readonly",
                   "--mount", f"type=bind,source={storage_parent},target={storage_parent},readonly",
                   "--mount", "type=tmpfs,destination=/tmp,tmpfs-size=16777216,tmpfs-mode=1777",
                   # Model directories belong to the storage service account;
                   # this read-only job needs DAC read/traverse, not write access.
                   "--cap-add", "DAC_READ_SEARCH",
                   "--config", f"source={names[0]},target=/run/configs/task.py,mode=0444",
                   "--config", f"source={names[1]},target=/run/configs/request.json,mode=0444",
                   "--entrypoint", "/usr/bin/python3", image, "/run/configs/task.py", "/run/configs/request.json"]
        attempted[2] = True
        ids[2] = resource_id(docker(command, timeout=60).stdout)
        spec_sha = verify_job(ids[2], names, ids, nonce, request, storage_parent, image, bodies)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tasks = docker(["service", "ps", "--no-trunc", "--quiet", ids[2]]).stdout.decode().split()
            if len(tasks) > 1:
                raise ValueError("preparation job has multiple tasks")
            if tasks:
                task = inspect_one("task", tasks[0])
                assigned = task.get("NodeID")
                if task.get("ServiceID") != ids[2] or (assigned and assigned != request["nodeId"]):
                    raise ValueError("preparation job identity changed")
                state = (task.get("Status") or {}).get("State")
                if state == "complete":
                    if assigned != request["nodeId"]:
                        raise ValueError("completed preparation job has wrong node")
                    break
                if state in {"failed", "rejected", "orphaned", "shutdown"}:
                    raise ValueError("node-local artifact verification failed")
            time.sleep(2)
        else:
            raise ValueError("preparation job timed out")
        output = json.loads(docker(["service", "logs", "--raw", ids[2]]).stdout)
        expected = {key: request[key] for key in ("version", "generation", "instance", "nodeId", "node")}
        expected["artifacts"] = sorted({artifact["sha256"] for artifact in request["artifacts"]})
        if output != expected or node_id(request["node"]) != request["nodeId"]:
            raise ValueError("preparation proof differs from request")
        if verify_job(ids[2], names, ids, nonce, request, storage_parent, image, bodies, task) != spec_sha:
            raise ValueError("node evidence job changed during verification")
        return tasks[0], output["artifacts"]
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
                        raise ValueError("preparation job could not be removed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("config", "profile", "pins", "output", "storage"):
        parser.add_argument("--" + item, type=Path, required=True)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args()
    try:
        if (not args.storage.is_absolute() or args.storage.parent == Path("/") or ".." in args.storage.parts
                or "," in str(args.storage) or "\n" in str(args.storage) or "\r" in str(args.storage)
                or not 30 <= args.timeout <= 21600):
            raise ValueError("invalid storage or timeout")
        inputs = [read_protected_json(path) for path in (args.config, args.profile, args.pins)]
        config, profile, pins = inputs
        catalog = json.loads(args.catalog.read_bytes())
        desired = plan(config, profile["instances"], catalog)
        started = int(time.time())
        image = pins.get("probeImageId")
        if not isinstance(image, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
            raise ValueError("invalid pinned preparation image")
        instances = {}
        for instance in sorted({row["instance"] for row in desired["downloads"]}):
            policy = profile["instances"][instance]
            root = Path(policy["dataRoot"])
            if (not root.is_absolute() or ".." in root.parts
                    or not root.is_relative_to(args.storage) or root == args.storage):
                raise ValueError("model root is outside installation storage")
            artifacts = []
            for row in desired["downloads"]:
                if row["instance"] == instance:
                    artifacts.extend([row["artifact"], *row["auxiliaryArtifacts"]])
            entries = [{key: item[key] for key in ("path", "size", "sha256")} for item in artifacts]
            request = {"version": 1, "generation": desired["generation"], "instance": instance,
                       "nodeId": node_id(policy["node"]), "node": policy["node"], "root": str(root),
                       "artifacts": entries}
            task, hashes = run_job(request, str(args.storage), image, args.timeout)
            instances[instance] = {"node": policy["node"], "taskId": task, "artifacts": hashes}
        with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
            if int(time.time()) >= started + 3600:
                raise ValueError("preparation verification exceeded its validity period")
            if inputs != [read_protected_json(path) for path in (args.config, args.profile, args.pins)]:
                raise ValueError("preparation inputs changed during verification")
            if catalog != json.loads(args.catalog.read_bytes()):
                raise ValueError("catalog changed during verification")
            atomic_private_json(args.output, {"version": 1, "generation": desired["generation"],
                                              "generatedAt": started, "expiresAt": started + 3600,
                                              "instances": instances})
        print(json.dumps({"status": "prepared", "generation": desired["generation"], "instances": len(instances)}))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("preparation evidence failed: " + str(error), file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
