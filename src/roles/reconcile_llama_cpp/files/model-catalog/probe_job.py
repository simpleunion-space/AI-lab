#!/usr/bin/env python3
"""Run an exact node-local model attestation in a bounded Swarm job.

The one-shot job is trusted host-equivalent automation. It never joins an
application network and only mounts the node's Docker socket and two
non-secret, immutable Swarm configs. It may not be used as a sandbox.
"""
from __future__ import annotations

import argparse
import base64
import json
import math
from pathlib import Path
import re
import secrets
import struct
import subprocess
import time

from desired import read_protected_json
from probe_task import EMBEDDING_SAMPLES, validate_request

SWARM_ID = re.compile(r"^[a-z0-9]{25}$")
IMAGE_ID = re.compile(r"^sha256:[a-f0-9]{64}$")


def docker(args, *, input_data=None, timeout=30, allow_failure=False, capture_stderr=False):
    result = subprocess.run(["docker", *args], input=input_data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE if capture_stderr else subprocess.DEVNULL,
                            timeout=timeout, check=False)
    if result.returncode and not allow_failure:
        raise ValueError("Docker model probe operation failed")
    if len(result.stdout) > 1024 * 1024:
        raise ValueError("Docker model probe output exceeds limit")
    return result


def inspect_one(kind, identifier):
    result = docker(["inspect", "--type", kind, identifier])
    try:
        items = json.loads(result.stdout)
    except (ValueError, UnicodeError) as error:
        raise ValueError("invalid Docker inspection") from error
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise ValueError("ambiguous Docker inspection")
    return items[0]


def assert_current_task(request):
    task = inspect_one("task", request["taskId"])
    state = task.get("Status") or {}
    if (task.get("ID") != request["taskId"] or task.get("ServiceID") != request["serviceId"]
            or task.get("NodeID") != request["nodeId"] or task.get("DesiredState") != "running"
            or state.get("State") != "running"
            or (state.get("ContainerStatus") or {}).get("ContainerID") != request["containerId"]):
        raise ValueError("native model task changed or is not running")
    return task


def resource_id(raw):
    try:
        value = raw.decode("ascii").strip()
    except UnicodeError as error:
        raise ValueError("Docker returned invalid resource ID") from error
    if not SWARM_ID.fullmatch(value):
        raise ValueError("Docker returned invalid resource ID")
    return value


def remove_owned(kind, identifier, nonce, expected_name):
    if not identifier:
        return
    result = docker([kind, "inspect", identifier], allow_failure=True)
    if result.returncode:
        if docker(["version", "--format", "{{.Server.Version}}"], allow_failure=True).returncode:
            raise ValueError("cannot confirm probe cleanup while Docker is unavailable")
        return
    try:
        items = json.loads(result.stdout)
        item = items[0]
        labels = item["Spec"]["Labels"]
        if (item.get("ID") != identifier or item["Spec"].get("Name") != expected_name
                or labels.get("ai-stand.model-probe-run") != nonce):
            raise ValueError("refusing to remove a resource without the exact probe label")
    except (ValueError, KeyError, IndexError, TypeError) as error:
        raise ValueError("cannot verify ownership of probe resource") from error
    docker([kind, "rm", identifier])


def recover_owned(kind, name, nonce, wait_seconds=10):
    """Recover an ID if create succeeded but its CLI response was lost."""
    deadline = time.monotonic() + wait_seconds
    while True:
        result = docker([kind, "inspect", name], allow_failure=True)
        if result.returncode == 0:
            try:
                items = json.loads(result.stdout)
                if not isinstance(items, list) or len(items) != 1:
                    raise ValueError("ambiguous interrupted probe resource")
                item = items[0]
                identifier = item["ID"]
                spec = item["Spec"]
                if (not isinstance(identifier, str) or not SWARM_ID.fullmatch(identifier)
                        or spec.get("Name") != name
                        or (spec.get("Labels") or {}).get("ai-stand.model-probe-run") != nonce):
                    raise ValueError("cannot safely identify an interrupted probe resource")
                return identifier
            except (UnicodeError, json.JSONDecodeError, KeyError, TypeError) as error:
                raise ValueError("cannot inspect interrupted probe resource") from error
        if time.monotonic() >= deadline:
            if docker(["version", "--format", "{{.Server.Version}}"], allow_failure=True).returncode:
                raise ValueError("cannot confirm cleanup while Docker is unavailable")
            return None
        time.sleep(1)


def _read_vectors(lines, dimensions):
    byte_count = dimensions * 4
    chunks = (byte_count + 4095) // 4096
    if len(lines) != len(EMBEDDING_SAMPLES) * chunks:
        raise ValueError("synthetic vector probe produced an invalid log")
    vectors = []
    for offset in range(0, len(lines), chunks):
        raw = b"".join(base64.b64decode(line, validate=True) for line in lines[offset:offset + chunks])
        if len(raw) != byte_count:
            raise ValueError("synthetic vector payload differs from the attested dimensions")
        vector = struct.unpack(f"!{dimensions}f", raw)
        if any(not math.isfinite(value) for value in vector) or abs(math.hypot(*vector) - 1) >= 1e-4:
            raise ValueError("synthetic vector payload is invalid")
        vectors.append(vector)
    return vectors


def run_probe(request, probe_image_id, *, timeout=180, interval=2, embedding_details=False, embedding_vectors=False):
    request = validate_request(request)
    if not isinstance(probe_image_id, str) or not IMAGE_ID.fullmatch(probe_image_id):
        raise ValueError("probe image must be an immutable image ID")
    if type(timeout) is not int or not 10 <= timeout <= 600 or not 0 < interval <= 10:
        raise ValueError("invalid probe timeout")
    if (embedding_details or embedding_vectors) and request["role"] != "embedding":
        raise ValueError("embedding details require an embedding task")
    assert_current_task(request)
    nonce = secrets.token_hex(12)
    script_id = request_id = job_id = None
    script_name, request_name, job_name = (f"ai-model-probe-code-{nonce}",
                                            f"ai-model-probe-request-{nonce}",
                                            f"ai-stand-model-probe-{nonce}")
    script_attempted = request_attempted = job_attempted = False
    try:
        script = Path(__file__).with_name("probe_task.py").read_bytes()
        script_attempted = True
        script_id = resource_id(docker(["config", "create", "--label", f"ai-stand.model-probe-run={nonce}",
                                        script_name, "-"], input_data=script).stdout)
        body = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        request_attempted = True
        request_id = resource_id(docker(["config", "create", "--label", f"ai-stand.model-probe-run={nonce}",
                                         request_name, "-"], input_data=body).stdout)
        # A single slot with no restart avoids duplicate ReplicatedJob tasks
        # observed during the m01 Swarm manager upgrade.
        command = ["service", "create", "--name", job_name,
                   "--label", f"ai-stand.model-probe-run={nonce}", "--mode", "replicated",
                   "--detach=true", "--replicas", "1", "--restart-condition", "none", "--user", "0:0",
                   "--constraint", f"node.id=={request['nodeId']}", "--no-resolve-image",
                   "--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock,readonly",
                   # Docker's service-create CLI resolves config *names*, not
                   # config IDs, before submitting the Swarm spec. Names are
                   # unique per run and cleanup still validates exact IDs.
                   "--config", f"source={script_name},target=/run/configs/model-probe.py,mode=0444",
                   "--config", f"source={request_name},target=/run/configs/request.json,mode=0444",
                   "--entrypoint", "/usr/bin/python3", probe_image_id,
                   "/run/configs/model-probe.py", "--request", "/run/configs/request.json"]
        if embedding_vectors:
            command.append("--embedding-vectors")
        elif embedding_details:
            command.append("--embedding-details")
        job_attempted = True
        job_id = resource_id(docker(command, timeout=60).stdout)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            output = docker(["service", "ps", "--no-trunc", "--quiet", job_id]).stdout.decode("ascii").split()
            if len(output) > 1:
                raise ValueError("model probe job produced multiple tasks")
            if output:
                task_id = output[0]
                if not SWARM_ID.fullmatch(task_id):
                    raise ValueError("invalid model probe task ID")
                task = inspect_one("task", task_id)
                node_id = task.get("NodeID")
                if task.get("ServiceID") != job_id or (node_id and node_id != request["nodeId"]):
                    raise ValueError("model probe job ran on the wrong node")
                state = (task.get("Status") or {}).get("State")
                if state == "complete":
                    if node_id != request["nodeId"]:
                        raise ValueError("completed model probe has no verified node")
                    break
                if state in {"failed", "rejected", "orphaned", "shutdown"}:
                    # Only report fixed diagnostics produced by our probe;
                    # do not copy arbitrary container logs to controller logs.
                    safe_messages = (
                        "probe is running on the wrong Swarm node",
                        "running task or image differs from request",
                        "running model container security settings differ",
                        "candidate task lacks no-new-privileges",
                        "running task model configuration differs from request",
                        "running task mounts differ from installation profile",
                        "native model inference/GPU readiness proof failed",
                        "container changed during native readiness probe",
                        "node-local model image does not match the upgrade pin",
                        "embedding native readiness marker unavailable",
                        "embedding native dimensions proof differs",
                        "synthetic embedding inference failed",
                        "runtime upgrade fence was not applied",
                    )
                    output = docker(["service", "logs", "--raw", job_id], allow_failure=True, capture_stderr=True)
                    logs = output.stdout + output.stderr
                    diagnostic = next((item for item in safe_messages if item.encode() in logs), None)
                    raise ValueError("model probe job did not succeed" + (f": {diagnostic}" if diagnostic else ""))
            time.sleep(interval)
        else:
            raise ValueError("model probe job timed out")
        logs = docker(["service", "logs", "--raw", job_id]).stdout.splitlines()
        try:
            output = json.loads(logs[0]) if embedding_vectors else json.loads(b"\n".join(logs))
        except (IndexError, ValueError, UnicodeError) as error:
            raise ValueError("model probe job produced invalid output") from error
        if (not isinstance(output, dict) or set(output) != {"version", "model"} or output["version"] != 1
                or not isinstance(output["model"], dict)):
            raise ValueError("model probe job output has invalid schema")
        expected = {key: request[key] for key in ("instance", "instanceGeneration", "routeService", "id", "upstreamId", "contextWindow", "maxTokens",
                                                   "serviceId", "taskId", "imageId")}
        expected["reasoning"] = False
        if embedding_details or embedding_vectors:
            dimensions = output["model"].get("dimensions")
            if type(dimensions) is not int or not 0 < dimensions <= 65536:
                raise ValueError("invalid native embedding dimensions")
            expected["dimensions"] = dimensions
        if "upgradeImage" in request:
            upgraded = output["model"].get("upgradeImageId")
            if not isinstance(upgraded, str) or not IMAGE_ID.fullmatch(upgraded):
                raise ValueError("upgrade image is not pinned by the native node")
            expected["upgradeImageId"] = upgraded
        if "upgradeFence" in request:
            if type(output["model"].get("upgradeFenced")) is not bool:
                raise ValueError("upgrade fence confirmation is invalid")
            expected["upgradeFenced"] = request["upgradeFence"]["closed"]
        if output["model"] != expected:
            raise ValueError("model probe job output differs from requested native task")
        assert_current_task(request)
        if embedding_vectors:
            output["model"]["vectors"] = _read_vectors(logs[1:], dimensions)
        return output["model"]
    finally:
        if job_attempted and not job_id:
            job_id = recover_owned("service", job_name, nonce)
        if request_attempted and not request_id:
            request_id = recover_owned("config", request_name, nonce)
        if script_attempted and not script_id:
            script_id = recover_owned("config", script_name, nonce)
        if job_id:
            remove_owned("service", job_id, nonce, job_name)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if docker(["service", "inspect", job_id], allow_failure=True).returncode:
                    break
                time.sleep(1)
            else:
                raise ValueError("model probe service could not be removed")
        remove_owned("config", request_id, nonce, request_name)
        remove_owned("config", script_id, nonce, script_name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--probe-image-id", required=True)
    args = parser.parse_args()
    try:
        value = run_probe(read_protected_json(args.request), args.probe_image_id)
        print(json.dumps(value, sort_keys=True, separators=(",", ":")))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f"model probe failed: {type(error).__name__}: {error}") from None


if __name__ == "__main__":
    main()
