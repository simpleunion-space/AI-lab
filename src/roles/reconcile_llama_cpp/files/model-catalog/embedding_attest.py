#!/usr/bin/env python3
"""Independently re-probe exact relayed embedding tasks on their own nodes."""
import re
from pathlib import Path

from probe_job import assert_current_task, docker, inspect_one, run_probe
from node_identity import node_matches_profile


def env_map(items):
    result = {}
    for item in items or []:
        if not isinstance(item, str) or "=" not in item:
            raise ValueError("invalid model environment")
        key, value = item.split("=", 1)
        if key in result:
            raise ValueError("duplicate model environment")
        result[key] = value
    return result


def request_for(row, active_ready, profile, stack):
    source = [item for item in active_ready["models"] if item["role"] == "embedding"]
    if len(source) != 1:
        raise ValueError("active embedding instance is ambiguous")
    instance = source[0]["instance"]
    policy = profile["instances"][instance]
    service = inspect_one("service", row["serviceId"])
    spec = service.get("Spec") or {}
    if service.get("ID") != row["serviceId"] or spec.get("Name") != f"{stack}_{row['routeService']}":
        raise ValueError("embedding service binding changed")
    task = inspect_one("task", row["taskId"])
    status = task.get("Status") or {}
    if (task.get("ID") != row["taskId"] or task.get("ServiceID") != row["serviceId"]
            or task.get("DesiredState") != "running" or status.get("State") != "running"):
        raise ValueError("embedding task is no longer running")
    node = inspect_one("node", task["NodeID"])
    if not node_matches_profile(node, policy["node"]):
        raise ValueError("embedding task moved to an unapproved node")
    service_container = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
    task_container = (task.get("Spec") or {}).get("ContainerSpec") or {}
    service_env, task_env = env_map(service_container.get("Env")), env_map(task_container.get("Env"))
    keys = ("LLAMACPP_ROLE", "LLAMACPP_MODEL_ID", "LLAMACPP_MODEL_PATH", "LLAMACPP_MODEL_SHA256",
            "LLAMACPP_REQUIRED_QUANT", "LLAMACPP_CONTEXT_LENGTH", "LLAMACPP_PARALLEL", "LLAMACPP_BATCH_SIZE")
    if (any(service_env.get(key) != task_env.get(key) for key in keys)
            or service_env.get("LLAMACPP_ROLE") != "embedding" or service_env.get("LLAMACPP_MODEL_ID") != row["modelId"]
            or service_env.get("LLAMACPP_MODEL_SHA256") != row["modelSha256"]):
        raise ValueError("embedding service environment differs from binding")
    labels = spec.get("Labels") or {}
    managed = labels.get("ai-stand.model-managed") == "true"
    if managed:
        generation = labels.get("ai-stand.model-instance-generation", "")
        if (labels.get("ai-stand.model-instance") != instance or not re.fullmatch(r"[a-f0-9]{64}", generation)
                or row["routeService"] != policy["service"] + "-" + generation[:12]):
            raise ValueError("managed embedding generation differs")
    else:
        generation = source[0]["instanceGeneration"]
        if row["serviceId"] != source[0]["serviceId"] or labels.get("com.docker.stack.namespace") != stack:
            raise ValueError("baseline embedding is not the active stack service")
    request = {"version": 1, "instance": instance, "instanceGeneration": generation,
               "routeService": row["routeService"], "serviceId": row["serviceId"], "taskId": row["taskId"],
               "nodeId": task["NodeID"], "containerId": (status.get("ContainerStatus") or {}).get("ContainerID"),
               "imageId": row["runtimeImageId"], "id": row["modelId"], "upstreamId": row["modelId"],
               "modelPath": service_env["LLAMACPP_MODEL_PATH"], "modelSha256": row["modelSha256"],
               "quantization": service_env["LLAMACPP_REQUIRED_QUANT"], "role": "embedding",
               "contextWindow": int(service_env["LLAMACPP_CONTEXT_LENGTH"]), "maxTokens": 1,
               "parallel": int(service_env["LLAMACPP_PARALLEL"]), "batchSize": int(service_env["LLAMACPP_BATCH_SIZE"]),
               "requireNoNewPrivileges": managed, "dataRoot": policy["dataRoot"]}
    mounts = service_container.get("Mounts") or []
    states = [item.get("Source") for item in mounts if item.get("Target") == "/state"]
    isolated = str(Path(policy["dataRoot"]) / "generations" / generation / "state")
    if managed and states == [isolated]:
        request["stateRoot"] = isolated
    assert_current_task(request)
    return request


def reconcile_probe_image(settings):
    name = settings["topology"].get("openclawReconcileService")
    if name is None:
        # Older tenant configs colocated both services in one stack.
        suffix = "_openclaw-model-access-authorizer"
        authorizer = settings["topology"]["modelAccessAuthorizerService"]
        if not isinstance(authorizer, str) or not authorizer.endswith(suffix):
            raise ValueError("model access authorizer stack identity is invalid")
        name = authorizer[:-len(suffix)] + "_openclaw-reconcile"
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}_openclaw-reconcile", name):
        raise ValueError("OpenClaw reconcile service identity is invalid")
    service = inspect_one("service", name)
    spec = service.get("Spec") or {}
    expected_stack = name.rsplit("_", 1)[0]
    if (spec.get("Name") != name or (spec.get("Labels") or {}).get("com.docker.stack.namespace") != expected_stack):
        raise ValueError("OpenClaw reconcile service identity differs")
    ids = docker(["service", "ps", "--no-trunc", "--quiet", "--filter", "desired-state=running", service["ID"]]).stdout.decode().split()
    if len(ids) != 1:
        raise ValueError("OpenClaw reconcile task is ambiguous")
    task = inspect_one("task", ids[0])
    local_node = docker(["info", "--format", "{{.Swarm.NodeID}}"]).stdout.decode().strip()
    container_id = ((task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID")
    if (task.get("ServiceID") != service["ID"] or task.get("NodeID") != local_node
            or task.get("DesiredState") != "running" or (task.get("Status") or {}).get("State") != "running"):
        raise ValueError("OpenClaw reconcile task is not running on the issuer node")
    container = inspect_one("container", container_id)
    labels = (container.get("Config") or {}).get("Labels") or {}
    image = container.get("Image")
    if (not isinstance(image, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image)
            or (container.get("State") or {}).get("Running") is not True
            or labels.get("com.docker.swarm.service.id") != service["ID"]
            or labels.get("com.docker.swarm.task.id") != task["ID"]):
        raise ValueError("OpenClaw reconcile probe image is not bound to its task")
    return image


def attest(settings, candidate, ready, profile, expected_probe_image):
    from local_model_ready import validate_ready
    enriched = validate_ready(ready, profile)
    stack = settings["topology"]["stack"]
    image = reconcile_probe_image(settings)
    if image != expected_probe_image:
        raise ValueError("live OpenClaw reconcile image differs from the protected probe pin")
    requests = [request_for(row, {"models": enriched}, profile, stack)
                for row in (candidate["source"], candidate["candidate"])]
    for row, request in zip((candidate["source"], candidate["candidate"]), requests):
        detail = run_probe(request, image, timeout=60, embedding_details=True)
        if detail.get("dimensions") != row["dimensions"]:
            raise ValueError("native embedding dimensions differ")
    for request in requests:
        assert_current_task(request)
    return requests
