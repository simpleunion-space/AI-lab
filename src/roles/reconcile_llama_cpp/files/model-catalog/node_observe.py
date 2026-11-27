#!/usr/bin/env python3
"""Read-only node-local verification for a colocated llama.cpp reconcile."""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


class ObservationError(Exception):
    def __init__(self, reason: str):
        self.reason = reason


def docker(args: list[str], timeout: int = 20) -> str:
    try:
        result = subprocess.run(["docker", *args], capture_output=True, text=True,
                                timeout=timeout, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise ObservationError("docker_unavailable") from error
    return result.stdout


def inspect_one(args: list[str]) -> dict:
    try:
        value = json.loads(docker(args))
    except (ValueError, TypeError) as error:
        raise ObservationError("docker_response_invalid") from error
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise ObservationError("docker_object_missing_or_ambiguous")
    return value[0]


def read_profile(repo: Path, installation: str, node: str) -> tuple[dict, dict]:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", installation):
        raise ObservationError("installation_name_invalid")
    path = repo / "deployment.json"
    if path.is_symlink() or not path.is_file():
        raise ObservationError("installation_profile_missing")
    try:
        profile = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ObservationError("installation_profile_invalid") from error
    if not isinstance(profile, dict) or profile.get("installation") != installation:
        raise ObservationError("installation_profile_invalid")
    nodes = profile.get("nodes") if isinstance(profile, dict) else None
    node_value = nodes.get(node) if isinstance(nodes, dict) else None
    instances = (profile.get("inference") or {}).get("instances") if isinstance(profile, dict) else None
    if not isinstance(node_value, dict) or not isinstance(instances, dict):
        raise ObservationError("installation_node_or_model_profile_missing")
    local = {name: value for name, value in instances.items()
             if isinstance(value, dict) and value.get("node") == node}
    if not local:
        raise ObservationError("no_local_model_instances")
    return profile, local


def node_id_for(hostname: str) -> str:
    rows = docker(["node", "ls", "--format", "{{.ID}} {{.Hostname}}"])
    matches = [line.split(" ", 1)[0] for line in rows.splitlines()
               if len(line.split(" ", 1)) == 2 and line.split(" ", 1)[1] == hostname]
    if len(matches) != 1 or not re.fullmatch(r"[a-zA-Z0-9]+", matches[0]):
        raise ObservationError("expected_swarm_node_missing_or_ambiguous")
    return matches[0]


def validate_artifact(container: dict, environment: dict[str, str], variable: str) -> None:
    raw = environment.get(variable, "").strip()
    if not raw:
        if variable == "LLAMACPP_PROJECTOR_PATH":
            return
        raise ObservationError("runtime_model_path_missing")
    if raw.startswith("/"):
        if not raw.startswith("/models/"):
            raise ObservationError("runtime_model_path_outside_models")
        relative = raw[len("/models/"):]
    else:
        relative = raw
    if (not relative or relative.startswith("/") or "\\" in relative
            or any(part in {"", ".", ".."} for part in relative.split("/"))
            or PurePosixPath(relative).suffix.lower() != ".gguf"):
        raise ObservationError("runtime_model_path_outside_models")
    parts = PurePosixPath(relative).parts
    mounts = (container.get("Spec") or {}).get("TaskTemplate", {}).get("ContainerSpec", {}).get("Mounts", [])
    roots = [Path(item["Source"]) for item in mounts
             if isinstance(item, dict) and item.get("Target") == "/models"
             and item.get("Type") == "bind" and isinstance(item.get("Source"), str)]
    if len(roots) != 1:
        raise ObservationError("runtime_model_mount_missing_or_ambiguous")
    root = roots[0]
    candidate = root.joinpath(*parts)
    try:
        current = root
        for part in parts:
            current = current / part
            if current.is_symlink():
                raise ObservationError("runtime_model_artifact_symlink")
        resolved_root = root.resolve(strict=True)
        resolved = candidate.resolve(strict=True)
        if (root.is_symlink() or resolved_root not in resolved.parents
                or not resolved.is_file() or resolved.stat().st_size <= 0):
            raise ObservationError("runtime_model_artifact_missing")
    except OSError as error:
        raise ObservationError("runtime_model_artifact_missing") from error


def observe_instance(profile: dict, node_name: str, node_id: str, name: str, policy: dict) -> dict:
    stack = profile.get("stack", "ai-stand")
    service_name = f"{stack}_{policy.get('service', '')}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", service_name):
        raise ObservationError("runtime_service_name_invalid")
    service = inspect_one(["service", "inspect", service_name])
    spec = service.get("Spec") or {}
    mode = spec.get("Mode") or {}
    if (mode.get("Replicated") or {}).get("Replicas") != 1:
        raise ObservationError("runtime_replica_count_unexpected")
    ids = docker(["service", "ps", "--no-trunc", "--filter", "desired-state=running",
                  "--format", "{{.ID}}", service_name]).split()
    if len(ids) != 1:
        raise ObservationError("runtime_task_missing_or_ambiguous")
    task = inspect_one(["inspect", "--type", "task", ids[0]])
    status = task.get("Status") or {}
    container_id = (status.get("ContainerStatus") or {}).get("ContainerID", "")
    if (task.get("ServiceID") != service.get("ID") or task.get("NodeID") != node_id
            or task.get("DesiredState") != "running" or status.get("State") != "running"
            or not re.fullmatch(r"[a-f0-9]{64}", container_id)):
        raise ObservationError("runtime_task_not_running_on_local_node")
    container = inspect_one(["inspect", "--type", "container", container_id])
    container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
    image_ref = container_spec.get("Image", "")
    image = inspect_one(["image", "inspect", image_ref]) if image_ref else {}
    labels = ((container.get("Config") or {}).get("Labels") or {})
    if (container.get("Id") != container_id or (container.get("State") or {}).get("Running") is not True
            or container.get("Image") != image.get("Id")
            or labels.get("com.docker.swarm.service.id") != service.get("ID")
            or labels.get("com.docker.swarm.task.id") != task.get("ID")):
        raise ObservationError("runtime_container_identity_changed")
    environment = {item.partition("=")[0]: item.partition("=")[2]
                   for item in container_spec.get("Env", []) if isinstance(item, str)}
    if environment.get("LLAMACPP_ROLE") != policy.get("role"):
        raise ObservationError("runtime_role_mismatch")
    model_id = environment.get("LLAMACPP_MODEL_ID", "")
    if not model_id or not environment.get("LLAMACPP_MODEL_SHA256"):
        raise ObservationError("runtime_model_identity_missing")
    validate_artifact(service, environment, "LLAMACPP_MODEL_PATH")
    validate_artifact(service, environment, "LLAMACPP_PROJECTOR_PATH")
    try:
        subprocess.run(["docker", "exec", container_id,
                        "/usr/local/bin/llamacpp-healthcheck.sh", "--ready"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=30, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise ObservationError("runtime_readiness_failed") from error
    probe = ("import json,os,urllib.request; "
             "value=json.load(urllib.request.urlopen('http://127.0.0.1:1234/v1/models',timeout=5)); "
             "rows=value.get('data',[]); "
             "assert len(rows)==1 and rows[0].get('id')==os.environ['LLAMACPP_MODEL_ID']")
    try:
        subprocess.run(["docker", "exec", container_id, "python3", "-c", probe],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=15, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise ObservationError("runtime_model_api_mismatch") from error
    return {"instance": name, "service": service_name, "role": policy["role"],
            "task": "running", "readiness": "ready", "model_api": "ready",
            "artifact": "present"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node", required=True)
    args = parser.parse_args()
    try:
        profile, local = read_profile(args.repo, args.installation, args.node)
        node_value = profile["nodes"][args.node]
        hostname = node_value.get("swarmName", node_value.get("hostname"))
        if not isinstance(hostname, str) or not hostname:
            raise ObservationError("profile_node_identity_missing")
        try:
            current = json.loads(docker(["info", "--format", "{{json .Swarm}}"]).strip())
        except ValueError as error:
            raise ObservationError("local_swarm_identity_missing") from error
        if not isinstance(current, dict):
            raise ObservationError("local_swarm_identity_missing")
        expected_node_id = node_id_for(hostname)
        if current.get("NodeID") != expected_node_id:
            raise ObservationError("reconcile_not_running_on_profile_node")
        results = [observe_instance(profile, args.node, expected_node_id, name, policy)
                   for name, policy in sorted(local.items())]
        print(json.dumps({"job": "local-model-observe", "status": "observed",
                          "node": args.node, "instances": results}, sort_keys=True,
                         separators=(",", ":")))
        return 0
    except ObservationError as error:
        print(json.dumps({"job": "local-model-observe", "status": "pending",
                          "reason": error.reason}, sort_keys=True, separators=(",", ":")))
        return 1
    except (KeyError, OSError, TypeError, ValueError):
        print(json.dumps({"job": "local-model-observe", "status": "pending",
                          "reason": "node_runtime_observation_failed"}, sort_keys=True, separators=(",", ":")))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
