#!/usr/bin/env python3
"""Bind node-local capacity observations to the currently attested models."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import time

from active_bundle import validate_bundle
from desired import read_protected_json
from prepare_evidence import node_id
from probe_job import assert_current_task, docker, inspect_one, recover_owned, remove_owned, resource_id
from publish_ready import atomic_private_json, current_request, model_lock
from selection import canonical_hash


def observation_environment(accelerator, device=None):
    if accelerator == "amd":
        return ["AMD_VISIBLE_DEVICES=all"]
    if accelerator == "nvidia" and isinstance(device, str) and re.fullmatch(r"GPU-[0-9a-fA-F-]{16,80}", device):
        return ["NVIDIA_VISIBLE_DEVICES=" + device, "NVIDIA_DRIVER_CAPABILITIES=compute,utility"]
    if accelerator == "cpu":
        return []
    raise ValueError("invalid observation accelerator environment")


def verify_job(job_id, job_name, nonce, expected_node, image, names, ids, bodies, task=None, accelerator="cpu", device=None):
    service = inspect_one("service", job_id); spec = service.get("Spec") or {}
    template = spec.get("TaskTemplate") or {}; container = template.get("ContainerSpec") or {}
    mode = spec.get("Mode", {}).get("Replicated", {})
    if (service.get("ID") != job_id or spec.get("Name") != job_name
            or (spec.get("Labels") or {}).get("ai-stand.model-probe-run") != nonce
            or mode.get("Replicas") != 1 or (template.get("RestartPolicy") or {}).get("Condition") != "none"
            or container.get("Image") != image or container.get("User") != "0:0" or container.get("ReadOnly") is not True
            or container.get("Command") != ["/usr/bin/python3"]
            or (container.get("Env") or []) != observation_environment(accelerator, device)
            or container.get("Args") != ["/run/configs/observe_node.py", "--request", "/run/configs/request.json",
                                          "--stdout", "--expected-node-id", expected_node]
            or container.get("Secrets") or (spec.get("EndpointSpec") or {}).get("Ports")
            or (template.get("Placement") or {}).get("Constraints") != ["node.id==" + expected_node]
            or template.get("Networks") or spec.get("Networks")):
        raise ValueError("node observation job specification differs")
    wanted_mounts = [{"Type": "bind", "Source": "/var/run/docker.sock", "Target": "/var/run/docker.sock", "ReadOnly": True}]
    if accelerator == "amd":
        wanted_mounts.extend([
            {"Type": "bind", "Source": "/dev/kfd", "Target": "/host-dev/kfd", "ReadOnly": True},
            {"Type": "bind", "Source": "/dev/dri", "Target": "/host-dev/dri", "ReadOnly": True},
        ])
    mounts = container.get("Mounts") or []
    if sorted(mounts, key=lambda item: item.get("Target", "")) != sorted(wanted_mounts, key=lambda item: item["Target"]):
        raise ValueError("node observation job mounts differ")
    configs = container.get("Configs") or []
    if len(configs) != len(ids) or {item.get("ConfigID") for item in configs} != set(ids.values()):
        raise ValueError("node observation configs differ")
    for item in configs:
        key = next(key for key, identifier in ids.items() if identifier == item["ConfigID"])
        target = item.get("File") or {}
        if (item.get("ConfigName") != names[key] or target.get("Name") != "/run/configs/" + key
                or target.get("Mode") != (0o600 if key == "request.json" else 0o444)):
            raise ValueError("node observation config binding differs")
        value = inspect_one("config", ids[key])
        try:
            data = base64.b64decode(value["Spec"]["Data"], validate=True)
        except (KeyError, ValueError, TypeError) as error:
            raise ValueError("node observation config data is invalid") from error
        if (value.get("ID") != ids[key] or value["Spec"].get("Name") != names[key]
                or hashlib.sha256(data).digest() != hashlib.sha256(bodies[key]).digest()):
            raise ValueError("node observation config content differs")
    if task is not None:
        actual = ((task.get("Spec") or {}).get("ContainerSpec") or {})
        if any(actual.get(key) != container.get(key) for key in ("Image", "User", "ReadOnly", "Command", "Args", "Env", "Mounts", "Configs")):
            raise ValueError("node observation task differs from its service")
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def node_request(node, device, profile, models, ready, pins, budgets, stack, runtime_images=None):
    if (not isinstance(device, dict) or set(device) != {"accelerator", "device", "pci"}
            or device["accelerator"] not in {"cpu", "amd", "nvidia"}):
        raise ValueError("node accelerator profile is unavailable")
    if ((device["accelerator"] == "amd" and (not isinstance(device["pci"], str)
            or not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", device["pci"])))
            or (device["accelerator"] != "amd" and device["pci"] is not None)):
        raise ValueError("node accelerator PCI profile is invalid")
    requests, instances = [], {}
    bindings = {item["instance"]: item for item in ready}
    for name, policy in profile["instances"].items():
        if policy.get("node") != node:
            continue
        model = next((item for item in models if item["instance"] == name), None)
        actual = None
        if model is not None:
            request = current_request(model, profile, pins, stack, budgets)
            binding = bindings.get(name)
            if not binding or any(request[key] != binding[key] for key in
                                  ("serviceId", "taskId", "imageId", "routeService", "instanceGeneration")):
                raise ValueError("active model task differs from protected ready inventory")
            requests.append(request)
            actual = {"service": request["routeService"], "containerId": request["containerId"],
                      "imageId": request["imageId"], "configFingerprint": canonical_hash(model)}
        instances[name] = {"baseService": policy["service"], "active": actual}
    if not instances:
        raise ValueError("node has no profiled model instances")
    request = {"version": 1, "node": node, "stack": stack, "accelerator": device["accelerator"],
               "device": device["device"], "pci": device["pci"], "instances": instances}
    if runtime_images:
        selected = {name: runtime_images[name] for name, policy in profile["instances"].items()
                    if policy.get("node") == node and name in runtime_images}
        request["runtimeImages"] = selected
    return request, requests


def observe_initial(profile, pins, budgets, devices, catalog, stack, output_path, runtime_images=None,
                    device_groups_path=None):
    """Collect current capacity with no claimed active models for first launch."""
    if (not isinstance(profile, dict) or not isinstance(profile.get("instances"), dict)
            or not isinstance(devices, dict) or set(devices) != {"version", "nodes"}
            or devices.get("version") != 1 or not isinstance(devices.get("nodes"), dict)):
        raise ValueError("invalid initial observation profile")
    snapshot = {"version": 1, "nodes": {}, "active": {}}
    device_groups = {"version": 1, "nodes": {}}
    for node in sorted({item.get("node") for item in profile["instances"].values()}):
        request, bound = node_request(node, devices["nodes"].get(node), profile, [], [], pins, budgets, stack,
                                      runtime_images=runtime_images)
        if bound:
            raise ValueError("initial capacity observation must not claim an active model")
        expected_node = node_id(node)
        result = run_job(request, expected_node, pins["probeImageId"])
        expected_keys = {"version", "nodes", "active"}
        if request.get("runtimeImages"):
            expected_keys.add("runtimeImageIds")
        expected_keys.add("deviceRuntime")
        if (not isinstance(result, dict) or set(result) != expected_keys | {"deviceGroups"}
                or result.get("version") != 1 or set(result.get("nodes", {})) != {node}
                or result.get("active") != {} or set(result.get("deviceGroups", {})) != {node}
                or set(result.get("deviceRuntime", {})) != {node}):
            raise ValueError("initial capacity observation is incomplete")
        if request.get("runtimeImages") and result.get("runtimeImageIds") != {
                name: item["imageId"] for name, item in request["runtimeImages"].items()}:
            raise ValueError("initial runtime image IDs differ on their target node")
        counters = result["nodes"][node]
        if (not isinstance(counters, dict)
                or set(counters) != {"observedAt", "availableBytes", "activeModelBytes", "accelerator", "gpuAvailableBytes"}
                or type(counters.get("observedAt")) is not int
                or type(counters.get("availableBytes")) is not int or counters["availableBytes"] <= 0
                or type(counters.get("activeModelBytes")) is not int or counters["activeModelBytes"] < 0
                or counters.get("accelerator") != request["accelerator"]):
            raise ValueError("initial node capacity observation is invalid")
        if (request["accelerator"] == "cpu" and counters.get("gpuAvailableBytes") is not None
                or request["accelerator"] != "cpu"
                and (type(counters.get("gpuAvailableBytes")) is not int or counters["gpuAvailableBytes"] < 0)):
            raise ValueError("initial GPU capacity observation is invalid")
        groups = result["deviceGroups"][node]
        if (not isinstance(groups, list) or any(type(item) is not int or item < 0 for item in groups)
                or groups != sorted(set(groups))
                or (request["accelerator"] == "amd" and not groups)
                or (request["accelerator"] != "amd" and groups)):
            raise ValueError("initial node device group observation is invalid")
        runtime_proof = result["deviceRuntime"][node]
        expected_runtime = {"amd": "amd", "nvidia": "nvidia"}.get(request["accelerator"])
        expected_devices = [] if request["accelerator"] == "cpu" else [request["device"]]
        if (not isinstance(runtime_proof, dict) or set(runtime_proof) != {"defaultRuntime", "devices"}
                or runtime_proof.get("defaultRuntime") not in {"runc", "amd", "nvidia"}
                or (expected_runtime is not None and runtime_proof.get("defaultRuntime") != expected_runtime)
                or runtime_proof.get("devices") != expected_devices):
            raise ValueError("initial accelerator exposure or default runtime proof is invalid")
        device_groups["nodes"][node] = {"gids": groups, "observedAt": counters["observedAt"],
                                         "nodeId": expected_node, "accelerator": request["accelerator"],
                                         "device": request["device"], "pci": request["pci"],
                                         "defaultRuntime": runtime_proof["defaultRuntime"],
                                         "gpuDevices": runtime_proof["devices"]}
        snapshot["nodes"][node] = counters
    with model_lock(Path("/run/lock/ai-stand-local-models.lock"), wait_seconds=20):
        if Path(output_path).exists():
            previous = read_protected_json(output_path)
            if previous.get("nodes") == snapshot["nodes"] and previous.get("active") == {}:
                if device_groups_path is not None:
                    atomic_private_json(device_groups_path, device_groups)
                return previous
        atomic_private_json(output_path, snapshot)
        if device_groups_path is not None:
            atomic_private_json(device_groups_path, device_groups)
    return snapshot


def run_job(request, expected_node, image):
    nonce = secrets.token_hex(12)
    root = Path(__file__).parent
    bodies = {"observe_node.py": (root / "observe_node.py").read_bytes(),
              "desired.py": (root / "desired.py").read_bytes(),
              "selection.py": (root / "selection.py").read_bytes(),
              "request.json": json.dumps(request, sort_keys=True, separators=(",", ":")).encode()}
    names = {key: "ai-model-observe-" + key.replace(".", "-") + "-" + nonce for key in bodies}
    ids, attempted = {}, set()
    job_name, job_id, job_attempted = "ai-stand-model-observe-" + nonce, None, False
    try:
        for key, body in bodies.items():
            attempted.add(key)
            ids[key] = resource_id(docker(["config", "create", "--label", "ai-stand.model-probe-run=" + nonce,
                                            names[key], "-"], input_data=body).stdout)
        command = ["service", "create", "--name", job_name, "--label", "ai-stand.model-probe-run=" + nonce,
                   "--mode", "replicated", "--detach=true", "--replicas", "1", "--restart-condition", "none",
                   "--user", "0:0", "--read-only", "--constraint", "node.id==" + expected_node, "--no-resolve-image",
                   "--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock,readonly"]
        for variable in observation_environment(request["accelerator"], request.get("device")):
            command.extend(["--env", variable])
        if request["accelerator"] == "amd":
            command.extend(["--mount", "type=bind,source=/dev/kfd,target=/host-dev/kfd,readonly",
                            "--mount", "type=bind,source=/dev/dri,target=/host-dev/dri,readonly"])
        for key in bodies:
            mode = "0600" if key == "request.json" else "0444"
            command.extend(["--config", f"source={names[key]},target=/run/configs/{key},mode={mode}"])
        command.extend(["--entrypoint", "/usr/bin/python3", image, "/run/configs/observe_node.py",
                        "--request", "/run/configs/request.json", "--stdout", "--expected-node-id", expected_node])
        job_attempted = True
        job_id = resource_id(docker(command, timeout=60).stdout)
        version = verify_job(job_id, job_name, nonce, expected_node, image, names, ids, bodies,
                             accelerator=request["accelerator"], device=request.get("device"))
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            tasks = docker(["service", "ps", "--no-trunc", "--quiet", job_id]).stdout.decode().split()
            if len(tasks) > 1:
                raise ValueError("node observation job has multiple tasks")
            if tasks:
                task = inspect_one("task", tasks[0]); assigned = task.get("NodeID")
                if task.get("ServiceID") != job_id or (assigned and assigned != expected_node):
                    raise ValueError("node observation task identity changed")
                state = (task.get("Status") or {}).get("State")
                if state == "complete":
                    if assigned != expected_node:
                        raise ValueError("node observation task was not pinned")
                    if verify_job(job_id, job_name, nonce, expected_node, image, names, ids, bodies, task,
                                  request["accelerator"], request.get("device")) != version:
                        raise ValueError("node observation service changed")
                    break
                if state in {"failed", "rejected", "orphaned", "shutdown"}:
                    raise ValueError("node observation is pending")
            time.sleep(1)
        else:
            raise ValueError("node observation timed out")
        return json.loads(docker(["service", "logs", "--raw", job_id]).stdout)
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
                raise ValueError("node observation job could not be removed")
        for key in reversed(list(bodies)):
            if key in attempted and key not in ids:
                ids[key] = recover_owned("config", names[key], nonce)
            if key in ids:
                remove_owned("config", ids[key], nonce, names[key])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--active", type=Path)
    for name in ("profile", "pins", "budgets", "devices", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--device-groups", type=Path,
                        help="protected output for node-bound first-launch device group attestations")
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--stack", default="ai-stand")
    parser.add_argument("--initial", action="store_true",
                        help="observe node capacity without an active model bundle")
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", args.stack):
            raise ValueError("invalid model stack")
        with model_lock(Path("/run/lock/ai-stand-local-models.lock"), wait_seconds=20):
            # Standalone invocations also invalidate prior evidence before
            # any node calls; a failed probe cannot leave reusable counters.
            atomic_private_json(args.output, {"version": 1, "nodes": {}, "active": {}})
        paths = (args.profile, args.pins, args.budgets, args.devices)
        if args.initial:
            if args.device_groups is None:
                raise ValueError("initial observation requires a protected device group output")
            if args.active is not None and args.active.exists():
                raise ValueError("initial observation is forbidden after an active bundle appears")
            with model_lock(Path("/run/lock/ai-stand-local-models.lock"), wait_seconds=20):
                atomic_private_json(args.device_groups, {"version": 1, "nodes": {}})
            profile, pins, budgets, devices = (read_protected_json(path) for path in paths)
            catalog = json.loads(args.catalog.read_bytes())
            observe_initial(profile, pins, budgets, devices, catalog, args.stack, args.output,
                            device_groups_path=args.device_groups)
            print(json.dumps({"status": "observed", "initial": True}, sort_keys=True))
            return
        if args.active is None:
            raise ValueError("active bundle is required for a regular node observation")
        paths = (args.active, *paths)
        active, profile, pins, budgets, devices = (read_protected_json(path) for path in paths)
        if (not isinstance(devices, dict) or set(devices) != {"version", "nodes"} or devices["version"] != 1
                or not isinstance(devices["nodes"], dict)):
            raise ValueError("trusted accelerator profile missing")
        catalog = json.loads(args.catalog.read_bytes())
        applied, ready = validate_bundle(active, profile, catalog, pins, budgets)
        snapshot = {"version": 1, "nodes": {}, "active": {}}
        requests = []
        for node in sorted({item["node"] for item in profile["instances"].values()}):
            request, bound = node_request(node, devices["nodes"].get(node), profile, applied["inference"],
                                          ready, pins, budgets, args.stack)
            expected_node = node_id(node)
            if any(item["nodeId"] != expected_node for item in bound):
                raise ValueError("profile node ID differs from active model tasks")
            output = run_job(request, expected_node, pins["probeImageId"])
            if (not isinstance(output, dict) or set(output) != {"version", "nodes", "active", "deviceGroups", "deviceRuntime"}
                    or output["version"] != 1 or set(output["nodes"]) != {node}
                    or set(output["deviceGroups"]) != {node}
                    or set(output["deviceRuntime"]) != {node}
                    or set(output["active"]) != {key for key, value in request["instances"].items() if value["active"] is not None}):
                raise ValueError("node observation does not cover requested inventory")
            observed_groups = output["deviceGroups"][node]
            if (not isinstance(observed_groups, list) or any(type(item) is not int or item < 0 for item in observed_groups)
                    or observed_groups != sorted(set(observed_groups))
                    or (request["accelerator"] == "amd" and not observed_groups)
                    or (request["accelerator"] != "amd" and observed_groups)):
                raise ValueError("node device group observation is invalid")
            runtime_proof = output["deviceRuntime"][node]
            expected_runtime = {"amd": "amd", "nvidia": "nvidia"}.get(request["accelerator"])
            expected_devices = [] if request["accelerator"] == "cpu" else [request["device"]]
            if (not isinstance(runtime_proof, dict) or set(runtime_proof) != {"defaultRuntime", "devices"}
                    or runtime_proof.get("defaultRuntime") not in {"runc", "amd", "nvidia"}
                    or (expected_runtime is not None and runtime_proof.get("defaultRuntime") != expected_runtime)
                    or runtime_proof.get("devices") != expected_devices):
                raise ValueError("node accelerator exposure or default runtime proof is invalid")
            counters = output["nodes"][node]
            if (not isinstance(counters, dict)
                    or set(counters) != {"observedAt", "availableBytes", "activeModelBytes", "accelerator", "gpuAvailableBytes"}
                    or type(counters["observedAt"]) is not int or type(counters["availableBytes"]) is not int
                    or counters["availableBytes"] <= 0 or type(counters["activeModelBytes"]) is not int
                    or counters["activeModelBytes"] < 0 or counters["accelerator"] != request["accelerator"]
                    or (request["accelerator"] == "cpu" and counters["gpuAvailableBytes"] is not None)
                    or (request["accelerator"] != "cpu" and
                        (type(counters["gpuAvailableBytes"]) is not int or counters["gpuAvailableBytes"] < 0))):
                raise ValueError("node observation counters are invalid")
            for name, value in output["active"].items():
                expected = request["instances"][name]["active"]
                if (not isinstance(value, dict) or set(value) != {"node", "memoryLimitBytes", "configFingerprint"}
                        or value["node"] != node or value["configFingerprint"] != expected["configFingerprint"]
                        or type(value["memoryLimitBytes"]) is not int or value["memoryLimitBytes"] < 0
                        or (value["memoryLimitBytes"] == 0 and (budgets.get("nodes") or budgets.get("instances")))):
                    raise ValueError("node observation active model binding differs")
            snapshot["nodes"].update(output["nodes"]); snapshot["active"].update(output["active"])
            requests.extend(bound)
        with model_lock(Path("/run/lock/ai-stand-local-models.lock"), wait_seconds=20):
            latest, latest_profile, latest_pins, latest_budgets, latest_devices = (read_protected_json(path) for path in paths)
            if (latest_profile, latest_pins, latest_budgets, latest_devices) != (profile, pins, budgets, devices):
                raise ValueError("model observation inputs changed")
            if latest.get("applied") != active.get("applied") or json.loads(args.catalog.read_bytes()) != catalog:
                raise ValueError("applied model configuration changed")
            _, latest_ready = validate_bundle(latest, profile, catalog, pins, budgets)
            live = {(row["serviceId"], row["taskId"], row["imageId"]) for row in latest_ready}
            if live != {(row["serviceId"], row["taskId"], row["imageId"]) for row in requests}:
                raise ValueError("model task bindings changed during observation")
            for request in requests:
                assert_current_task(request)
            if any(not 0 <= int(time.time()) - row["observedAt"] <= 45 for row in snapshot["nodes"].values()):
                raise ValueError("node observation expired before publication")
            atomic_private_json(args.output, snapshot)
        print(json.dumps({"status": "observed", "nodes": len(snapshot["nodes"])}))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise SystemExit("model observation pending: " + type(error).__name__) from None


if __name__ == "__main__":
    main()
