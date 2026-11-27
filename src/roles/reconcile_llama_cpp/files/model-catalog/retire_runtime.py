#!/usr/bin/env python3
"""Retire owned secondary model services only after fresh consumer withdrawal proofs.

Apply performs the native owner, authorization and Open WebUI checks under the
model lifecycle locks and constructs its short-lived acknowledgement from those
results. Desired attributes and elapsed time alone never authorize deletion.
"""
from __future__ import annotations

import argparse
import copy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import secrets
import sys
import subprocess
import time

from active_bundle import validate_bundle
from desired import read_protected_json
from probe_job import docker, inspect_one
from publish_ready import atomic_private_json, model_lock
from withdrawal_http import valid_model

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

ID = re.compile(r"^[a-z0-9]{25}$")
SHA = re.compile(r"^[a-f0-9]{64}$")
CHECKS = {"agentgateway_routes", "openwebui_grants", "openclaw_model_selection", "model_authorization"}
TERMINAL = {"complete", "shutdown", "failed", "rejected", "orphaned", "remove"}


def config_hash(path):
    path = Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("unsafe Agentgateway configuration path")
    with path.open("rb") as stream:
        content = stream.read(2 * 1024 * 1024 + 1)
    if len(content) > 2 * 1024 * 1024:
        raise ValueError("Agentgateway configuration is too large")
    return hashlib.sha256(content).hexdigest(), content


def running_tasks(service):
    result = docker(["service", "ps", "--no-trunc", "--quiet", service["ID"]])
    running = []
    for task_id in result.stdout.decode("ascii").split():
        if not ID.fullmatch(task_id):
            raise ValueError("invalid consumer task ID")
        task = inspect_one("task", task_id)
        status = (task.get("Status") or {}).get("State")
        desired = task.get("DesiredState")
        if desired == "running" and status == "running":
            running.append(task_id)
        elif status not in TERMINAL:
            raise ValueError("old or incomplete consumer worker still exists")
    return sorted(running)


def verify_consumers(ack, stack, config_path, now, control_stack=None, reconcile_stack=None):
    required_fields = {"version", "targetGeneration", "generatedAt", "expiresAt", "drainUntil",
                       "gatewayConfigSha256", "routeReceiptSha256", "tenantProofSha256", "checks", "consumers"}
    if (not isinstance(ack, dict) or set(ack) != required_fields
            or type(ack.get("version")) is not int or ack["version"] != 1
            or type(ack.get("generatedAt")) is not int or type(ack.get("expiresAt")) is not int
            or type(ack.get("drainUntil")) is not int or ack["generatedAt"] > now + 10
            or not 0 < ack["expiresAt"] - ack["generatedAt"] <= 180 or ack["expiresAt"] <= now
            or ack["drainUntil"] > now or not isinstance(ack.get("checks"), dict)
            or not re.fullmatch(r"[a-f0-9]{64}", str(ack.get("routeReceiptSha256", "")))
            or not re.fullmatch(r"[a-f0-9]{64}", str(ack.get("tenantProofSha256", "")))
            or set(ack["checks"]) != CHECKS or any(value is not True for value in ack["checks"].values())
            or not isinstance(ack.get("consumers"), dict)):
        raise ValueError("consumer withdrawal acknowledgement is absent, incomplete or expired")
    digest, content = config_hash(config_path)
    if digest != ack.get("gatewayConfigSha256"):
        raise ValueError("Agentgateway configuration differs from the acknowledged configuration")
    control_stack = control_stack or stack
    reconcile_stack = reconcile_stack or control_stack
    if (not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", control_stack)
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", reconcile_stack)):
        raise ValueError("invalid reconcile or authorizer stack name")
    names = {f"{stack}_agentgateway", f"{stack}_openwebui",
             f"{control_stack}_openclaw-model-access-authorizer",
             f"{reconcile_stack}_openclaw-reconcile"}
    listed = docker(["service", "ls", "--filter", "label=ai-stand.openclaw-tenant", "--format", "{{.Name}}"])
    names.update(line for line in listed.stdout.decode("ascii").splitlines() if line)
    if not names.issubset(ack["consumers"]) or set(ack["consumers"]) != names:
        raise ValueError("consumer acknowledgement does not cover the exact live service set")
    for name in sorted(names):
        expected = ack["consumers"][name]
        if not isinstance(expected, dict) or set(expected) != {"serviceId", "version", "taskIds"}:
            raise ValueError("invalid consumer service acknowledgement")
        service = inspect_one("service", name)
        update = (service.get("UpdateStatus") or {}).get("State", "")
        if (service.get("ID") != expected["serviceId"]
                or (service.get("Version") or {}).get("Index") != expected["version"]
                or update not in {"", "completed"}
                or not isinstance(expected["taskIds"], list)
                or not expected["taskIds"] or running_tasks(service) != sorted(expected["taskIds"])):
            raise ValueError("consumer task generation changed or old workers remain")
    return content


def _consumer_inventory(stack, control_stack, reconcile_stack):
    names = {f"{stack}_agentgateway", f"{stack}_openwebui",
             f"{control_stack}_openclaw-model-access-authorizer",
             f"{reconcile_stack}_openclaw-reconcile"}
    listed = docker(["service", "ls", "--filter", "label=ai-stand.openclaw-tenant", "--format", "{{.Name}}"])
    names.update(line for line in listed.stdout.decode("ascii").splitlines() if line)
    result = {}
    for name in sorted(names):
        service = inspect_one("service", name)
        task_ids = running_tasks(service)
        if not task_ids:
            raise ValueError("consumer has no running task")
        result[name] = {"serviceId": service["ID"], "version": (service.get("Version") or {}).get("Index"),
                        "taskIds": task_ids}
    return result


def confirm_service_missing(service_id):
    """Return true only for an explicit not-found response while Docker is reachable."""
    if not ID.fullmatch(str(service_id)):
        raise ValueError("invalid service ID while confirming removal")
    result = docker(["service", "inspect", service_id], allow_failure=True, capture_stderr=True)
    if result.returncode == 0:
        return False
    if docker(["version", "--format", "{{.Server.Version}}"], allow_failure=True).returncode:
        raise ValueError("cannot prove service removal while Docker is unavailable")
    detail = (result.stderr or b"").decode("utf-8", "replace").strip().lower()
    exact = service_id.lower()
    known_not_found = (exact in detail and any(phrase in detail for phrase in
                                               ("no such service", "service not found", "no such object")))
    if not known_not_found:
        raise ValueError("Docker service inspect failed without an exact not-found response")
    return True


def confirm_runtime_stopped(service_id, prior_spec, prior_version, *, stack, instance, instance_generation):
    """Resolve an unknown CAS-stop result without accepting deletion or drift."""
    if (not ID.fullmatch(str(service_id)) or not isinstance(prior_spec, dict)
            or type(prior_version) is not int or prior_version <= 0
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", stack)
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", instance)
            or not SHA.fullmatch(str(instance_generation))):
        raise ValueError("invalid stopped-runtime recovery binding")
    expected = copy.deepcopy(prior_spec)
    prior_replicas = ((prior_spec.get("Mode") or {}).get("Replicated") or {}).get("Replicas")
    if prior_replicas not in {0, 1}:
        raise ValueError("stopped-runtime preimage is not an exact one-replica service")
    if prior_replicas == 1:
        expected["Mode"] = {"Replicated": {"Replicas": 0}}
    if not isinstance(prior_spec.get("Name"), str) or not prior_spec["Name"].startswith(stack + "_"):
        raise ValueError("stopped-runtime service is outside the trusted stack")
    service = inspect_one("service", service_id)
    labels = ((service.get("Spec") or {}).get("Labels") or {})
    version = (service.get("Version") or {}).get("Index")
    if (service.get("ID") != service_id or (service.get("Spec") or {}).get("Name") != prior_spec.get("Name")):
        raise ValueError("stopped-runtime service identity changed")
    if (service.get("Spec") != expected or type(version) is not int
            or version < prior_version or (prior_replicas == 1 and version == prior_version)
            or labels.get("ai-stand.model-managed") != "true"
            or labels.get("ai-stand.model-instance") != instance
            or labels.get("ai-stand.model-instance-generation") != instance_generation
            or (service.get("UpdateStatus") or {}).get("State", "") not in {"", "completed"}
            or running_tasks(service)):
        return False
    return True


def stop_runtime_with_owner_permit(*, stack, image_id, manifest, permissions, active_model, withdrawn,
                                   ack, service, prior_spec, tenant_stack, control_stack, reconcile_stack,
                                   timeout=120, nonce=None, candidate_binding=None):
    """Run version-CAS stop under ai02 owner lock; resolve timeout only by exact post-image."""
    from withdrawal_owner_fence_job import run_remote_owner_fence
    nonce = secrets.token_hex(12) if nonce is None else nonce
    manager_receipt_sha256 = hashlib.sha256(json.dumps(
        ack, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    try:
        result = run_remote_owner_fence(
            stack, image_id, manifest, permissions, active_model, withdrawn, ack,
            tenant_stack=tenant_stack, control_stack=control_stack, reconcile_stack=reconcile_stack,
            timeout=timeout, service=service, operation='stop', nonce=nonce,
            candidate_binding=candidate_binding)
    except (TimeoutError, ConnectionError, OSError):
        if confirm_runtime_stopped(service['serviceId'], prior_spec, service['version'],
                                   stack=stack, instance=service['instance'],
                                   instance_generation=service['instanceGeneration']):
            return {'status': 'stopped', 'serviceId': service['serviceId'],
                    'version': service['version'] + 1, 'resolvedAfterUnknownOutcome': True,
                    'fenceNonce': nonce, 'fenceManagerReceiptSha256': manager_receipt_sha256}
        raise ValueError('remote stop result is unknown and exact zero-replica state is not confirmed') from None
    already_stopped = result.get('alreadyStopped') is True
    if (result.get('stoppedServiceId') != service['serviceId']
            or type(result.get('stoppedVersion')) is not int
            or (already_stopped and result['stoppedVersion'] != service['version'])
            or (not already_stopped and result['stoppedVersion'] <= service['version'])):
        raise ValueError('remote stop result is not bound to the exact service version')
    if not confirm_runtime_stopped(service['serviceId'], prior_spec, service['version'],
                                   stack=stack, instance=service['instance'],
                                   instance_generation=service['instanceGeneration']):
        raise ValueError('remote stop post-image is not independently confirmed by the manager')
    return {'status': 'stopped', 'serviceId': service['serviceId'],
            'version': result['stoppedVersion'], 'resolvedAfterUnknownOutcome': False,
            'fenceNonce': result['nonce'], 'fenceManagerReceiptSha256': result['managerReceiptSha256']}


def confirm_runtime_restored(service_id, prior_spec, stopped_version, *, stack, instance, instance_generation):
    expected = copy.deepcopy(prior_spec)
    if ((expected.get("Mode") or {}).get("Replicated") or {}).get("Replicas") != 1:
        raise ValueError("runtime rollback preimage is not a one-replica service")
    service = inspect_one("service", service_id)
    spec = service.get("Spec") or {}
    labels = spec.get("Labels") or {}
    version = (service.get("Version") or {}).get("Index")
    if (service.get("ID") != service_id or spec != expected or type(version) is not int
            or version <= stopped_version
            or labels.get("ai-stand.model-managed") != "true"
            or labels.get("ai-stand.model-instance") != instance
            or labels.get("ai-stand.model-instance-generation") != instance_generation
            or (service.get("UpdateStatus") or {}).get("State", "") not in {"", "completed"}
            or not running_tasks(service)):
        return False
    return True


def restore_runtime_with_owner_permit(*, stack, image_id, manifest, permissions, active_model, withdrawn,
                                      ack, service, prior_spec, stopped_version, tenant_stack, control_stack,
                                      reconcile_stack, nonce, timeout=120, candidate_binding=None):
    from withdrawal_owner_fence_job import run_remote_owner_fence
    try:
        result = run_remote_owner_fence(
            stack, image_id, manifest, permissions, active_model, withdrawn, ack,
            tenant_stack=tenant_stack, control_stack=control_stack, reconcile_stack=reconcile_stack,
            timeout=timeout, service=service, operation="restore", nonce=nonce,
            candidate_binding=candidate_binding)
    except (TimeoutError, ConnectionError, OSError, ValueError):
        if confirm_runtime_restored(service["serviceId"], prior_spec,
                                    stopped_version, stack=stack, instance=service["instance"],
                                    instance_generation=service["instanceGeneration"]):
            return {"status": "restored", "serviceId": service["serviceId"],
                    "version": stopped_version + 1, "resolvedAfterUnknownOutcome": True}
        raise ValueError("runtime rollback result is unknown; durable owner fence remains pending") from None
    if (result.get("restoredServiceId") != service["serviceId"]
            or type(result.get("restoredVersion")) is not int
            or result["restoredVersion"] <= stopped_version
            or result.get("restoredSpecSha256") != service["specSha256"]):
        raise ValueError("owner-fenced runtime rollback receipt is not exact")
    if not confirm_runtime_restored(service["serviceId"], prior_spec, stopped_version,
                                    stack=stack, instance=service["instance"],
                                    instance_generation=service["instanceGeneration"]):
        raise ValueError("manager did not independently confirm the exact restored runtime")
    return {"status": "restored", "serviceId": service["serviceId"],
            "version": result["restoredVersion"], "resolvedAfterUnknownOutcome": False}


def stop_and_reconfirm_route(*, stop_args, record, receipt_path, stack, gateway_config,
                             expected_route_receipt_sha256, pins, after_stop=None,
                             on_route_failure=None):
    """Stop under the ai02 owner permit, then require the same ai01 route proof."""
    stopped = stop_runtime_with_owner_permit(**stop_args)
    if stopped.get('status') != 'stopped' or not isinstance(stopped.get('serviceId'), str):
        raise ValueError('owner-fenced runtime stop did not confirm the exact service')
    if after_stop is not None:
        after_stop(stopped)
    require_cross_node_fence({'tenantInputsFenced': True})
    try:
        route_receipt = verify_route_withdrawal(
            record, receipt_path, stack, gateway_config,
            snapshot=remote_route_snapshot(stack, pins.get('probeImageId'), record, gateway_config, timeout=90))
        route_hash = hashlib.sha256(json.dumps(route_receipt, sort_keys=True,
                                               separators=(',', ':')).encode()).hexdigest()
        if route_hash != expected_route_receipt_sha256:
            raise ValueError('route receipt changed after the CAS stop')
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        if on_route_failure is not None:
            on_route_failure(stopped)
        raise
    return stopped


def _withdrawal_proofs(*, stack, control_stack, reconcile_stack, tenant_stack, manifest_path, permissions_path,
                       pins, token_source, gateway_config, active_model, withdrawn):
    """Collect node-bound authorization, owner and Open WebUI proofs."""
    from withdrawal_remote_owner_job import run_remote_owners
    from withdrawal_remote_ui_job import run_remote_ui

    owners = run_remote_owners(
        stack, pins.get("probeImageId"), str(manifest_path), str(permissions_path),
        active_model, withdrawn, role="chat", tenant_stack=tenant_stack, control_stack=control_stack,
        reconcile_stack=reconcile_stack, timeout=90)
    ui = run_remote_ui(
        stack, pins.get("probeImageId"), token_source, gateway_config,
        active_model, withdrawn, timeout=40)
    authorization = owners.get("authorization") if isinstance(owners, dict) else None
    if (not isinstance(authorization, dict) or owners.get("role") != "chat"
            or ui.get("service") != "openwebui" or ui.get("role") != "chat"):
        raise ValueError("node-bound tenant or Open WebUI proof is incomplete")
    owner_payload = {"authorization": authorization, "owners": owners.get("owners"),
                     "binding": owners.get("binding")}
    owner_digest = hashlib.sha256(json.dumps(
        owner_payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    digest, _ = config_hash(gateway_config)
    if ui.get("configSha256") != digest:
        raise ValueError("Open WebUI proof used a stale effective Gateway configuration")
    return {"authorization": authorization, "owners": owners, "openwebui": ui,
            "tenantProofSha256": owner_digest,
            # No shared write fence exists across ai01/ai02 yet.
            "tenantInputsFenced": False}


def _route_snapshot(record, stack, gateway_config):
    if (not isinstance(record, dict) or not isinstance(record.get("targetGeneration"), str)
            or not isinstance(record.get("services"), list) or not record["services"]):
        raise ValueError("invalid chat route-withdrawal record")
    digest, content = config_hash(gateway_config)
    withdrawn = []
    for item in record["services"]:
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                or not valid_model(item["id"]) or not isinstance(item.get("routeService"), str)):
            raise ValueError("invalid retired chat route identity")
        service_name = f"{stack}_{item['routeService']}"
        if (item["id"].encode("utf-8") in content
                or f"http://{item['routeService']}:1234/".encode() in content
                or f"http://{service_name}:1234/".encode() in content):
            raise ValueError("Agentgateway configuration still contains the retired model route")
        withdrawn.append(item["id"])
    if len(set(withdrawn)) != len(withdrawn):
        raise ValueError("duplicate retired chat model IDs")
    service = inspect_one("service", f"{stack}_agentgateway")
    update = (service.get("UpdateStatus") or {}).get("State", "")
    task_ids = running_tasks(service)
    service_id = service.get("ID")
    version = (service.get("Version") or {}).get("Index")
    if (not ID.fullmatch(str(service_id)) or type(version) is not int
            or update not in {"", "completed"} or len(task_ids) != 1):
        raise ValueError("Agentgateway route-withdrawal service is not stable")
    task = inspect_one("task", task_ids[0])
    status = task.get("Status") or {}
    # A bind path is node local. Prove that this process is inspecting the
    # Gateway task on the same node whose host path we hash; matching path
    # strings across nodes are not evidence that they refer to the same file.
    local_node_id = docker(["info", "--format", "{{.Swarm.NodeID}}"]).stdout.decode("ascii").strip()
    if not ID.fullmatch(local_node_id):
        raise ValueError("local Swarm node identity is unavailable for route proof")
    if (task.get("ID") != task_ids[0] or task.get("ServiceID") != service_id
            or task.get("NodeID") != local_node_id
            or task.get("DesiredState") != "running" or status.get("State") != "running"):
        raise ValueError("Agentgateway route-withdrawal task is not current on the local config node")
    mounts = (((service.get("Spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Mounts") or []
    bound = [item for item in mounts if isinstance(item, dict)
             and item.get("Type") == "bind" and item.get("Target") == "/config/config.yaml"]
    if (len(bound) != 1 or bound[0].get("Source") != str(Path(gateway_config))
            or bound[0].get("ReadOnly") is not True):
        raise ValueError("Agentgateway effective config bind is not bound to the local route proof path")
    try:
        started_at = datetime.fromisoformat(status["Timestamp"].replace("Z", "+00:00")).timestamp()
        started = int(started_at)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Agentgateway current task start time is invalid") from error
    if Path(gateway_config).stat().st_mtime > started_at:
        raise ValueError("Agentgateway task predates the withdrawn route configuration")
    container_id = (status.get("ContainerStatus") or {}).get("ContainerID")
    if not isinstance(container_id, str) or not re.fullmatch(r"[a-f0-9]{64}", container_id):
        raise ValueError("Agentgateway current task container is unavailable")
    container = inspect_one("container", container_id)
    labels = (container.get("Config") or {}).get("Labels") or {}
    if (container.get("Id") != container_id or (container.get("State") or {}).get("Running") is not True
            or labels.get("com.docker.swarm.service.id") != service_id
            or labels.get("com.docker.swarm.task.id") != task_ids[0]):
        raise ValueError("Agentgateway current task container identity changed")
    return {"version": 1, "targetGeneration": record["targetGeneration"],
            "withdrawnModels": sorted(withdrawn), "gatewayConfigSha256": digest,
            "serviceId": service_id, "serviceVersion": version, "taskId": task_ids[0],
            "containerId": container_id, "gatewayNodeId": local_node_id, "taskStartedAt": started}


def record_route_withdrawal(record, receipt_path, stack, gateway_config, now=None, seconds=30, snapshot=None):
    """Persist the first time this exact route-free config ran in a stable Gateway task."""
    now = int(time.time()) if now is None else now
    if type(now) is not int or type(seconds) is not int or not 1 <= seconds <= 300:
        raise ValueError("invalid route withdrawal timing")
    path = Path(receipt_path)
    snapshot = snapshot if snapshot is not None else _route_snapshot(record, stack, gateway_config)
    if (not isinstance(snapshot, dict) or snapshot.get("targetGeneration") != record.get("targetGeneration")
            or snapshot.get("gatewayNodeId") is None):
        raise ValueError("route withdrawal snapshot is not bound to an observed Gateway node")
    if path.exists() or path.is_symlink():
        prior = read_protected_json(path)
        expected_fields = set(snapshot) | {"generatedAt", "drainUntil"}
        if not isinstance(prior, dict) or set(prior) != expected_fields:
            raise ValueError("route withdrawal receipt has an invalid shape")
        if all(prior.get(key) == value for key, value in snapshot.items()):
            if (type(prior.get("generatedAt")) is not int or type(prior.get("drainUntil")) is not int
                    or prior["generatedAt"] > now + 10
                    or prior["drainUntil"] != max(prior["generatedAt"], prior["taskStartedAt"]) + seconds):
                raise ValueError("route withdrawal receipt has invalid drain timestamps")
            return prior
    receipt = {**snapshot, "generatedAt": now,
               "drainUntil": max(now, snapshot["taskStartedAt"]) + seconds}
    atomic_private_json(path, receipt)
    return receipt


def verify_route_withdrawal(record, receipt_path, stack, gateway_config, now=None, seconds=30, snapshot=None):
    now = int(time.time()) if now is None else now
    receipt = read_protected_json(receipt_path)
    current = snapshot if snapshot is not None else _route_snapshot(record, stack, gateway_config)
    if (not isinstance(current, dict) or current.get("targetGeneration") != record.get("targetGeneration")
            or current.get("gatewayNodeId") is None):
        raise ValueError("route withdrawal snapshot is not bound to an observed Gateway node")
    expected_fields = set(current) | {"generatedAt", "drainUntil"}
    if (not isinstance(receipt, dict) or set(receipt) != expected_fields
            or any(receipt.get(key) != value for key, value in current.items())
            or type(receipt.get("generatedAt")) is not int or type(receipt.get("drainUntil")) is not int
            or receipt["generatedAt"] > now + 10
            or receipt["drainUntil"] != max(receipt["generatedAt"], receipt["taskStartedAt"]) + seconds
            or receipt["drainUntil"] > now):
        raise ValueError("route withdrawal receipt is stale or its drain interval has not elapsed")
    return receipt


def persist_withdrawal_ack(path, ack):
    """CAS the manager-owned receipt to one exact retirement and route generation."""
    path = Path(path)
    if path.exists() or path.is_symlink():
        prior = read_protected_json(path)
        identity = ("version", "targetGeneration", "routeReceiptSha256", "gatewayConfigSha256")
        if (not isinstance(prior, dict) or any(prior.get(key) != ack.get(key) for key in identity)):
            raise ValueError("existing manager withdrawal receipt belongs to another route or generation")
    atomic_private_json(path, ack)
    return ack


def require_cross_node_fence(proofs):
    if not isinstance(proofs, dict) or proofs.get("tenantInputsFenced") is not True:
        raise ValueError("cross-node tenant input CAS fence is unavailable; runtime removal remains pending")


def verify_candidate_desired_binding(record, desired_path, profile, catalog):
    binding = record.get("candidateBinding") if isinstance(record, dict) else None
    if not isinstance(binding, dict):
        if "candidateServiceSpecSha256" in (record or {}):
            raise ValueError("failed candidate stop lacks its desired-generation binding")
        return None
    from desired import plan, read_protected_json
    desired_path = Path(desired_path)
    if desired_path.is_symlink() or not desired_path.is_file():
        raise ValueError("current desired state is unavailable before candidate stop")
    desired = read_protected_json(desired_path)
    desired_sha = hashlib.sha256(json.dumps(desired, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    generation = plan(desired, profile["instances"], catalog)["generation"]
    if (binding.get("failedGeneration") == generation
            or binding.get("newDesiredGeneration") != generation
            or binding.get("desiredSha256") != desired_sha):
        raise ValueError("desired generation drifted before failed candidate stop")
    return binding


def remote_route_snapshot(stack, image_id, record, gateway_config, timeout=90):
    local_node_id = docker(["info", "--format", "{{.Swarm.NodeID}}"]
                           ).stdout.decode("ascii").strip()
    from withdrawal_remote_route_job import run_remote_route_snapshot
    return run_remote_route_snapshot(stack, image_id, local_node_id, record, gateway_config, timeout=timeout)


def retire(record, ack, bundle, profile, catalog, pins, budgets, stack, gateway_config, *, apply=False,
           control_stack=None, reconcile_stack=None, mutable_proofs=None):
    now = int(time.time())
    applied, ready = validate_bundle(bundle, profile, catalog, pins, budgets, now)
    base_record_fields = {"version", "targetGeneration", "services", "phase"}
    candidate_record = isinstance(record, dict) and set(record) == base_record_fields | {
        "candidateServiceSpecSha256", "candidateBinding"}
    if (not isinstance(record, dict) or (set(record) != base_record_fields and not candidate_record)
            or type(record.get("version")) is not int or record["version"] != 1
            or record.get("phase") != "awaiting-consumer-withdrawal"
            or record.get("targetGeneration") != applied["generation"]
            or not isinstance(record.get("services"), list)):
        raise ValueError("model retirement record is not for the active generation")
    if candidate_record and not SHA.fullmatch(str(record.get("candidateServiceSpecSha256", ""))):
        raise ValueError("failed candidate retirement lacks its exact service spec binding")
    candidate_binding = record.get("candidateBinding") if candidate_record else None
    if candidate_record and (not isinstance(candidate_binding, dict)
            or set(candidate_binding) != {"failedGeneration", "newDesiredGeneration", "desiredSha256"}
            or any(not SHA.fullmatch(str(candidate_binding.get(key, ""))) for key in candidate_binding)):
        raise ValueError("failed candidate retirement lacks its exact desired-generation binding")
    if not isinstance(ack, dict) or ack.get("targetGeneration") != applied["generation"]:
        raise ValueError("consumer acknowledgement is for a different generation")
    content = verify_consumers(ack, stack, gateway_config, now, control_stack, reconcile_stack)
    active_chat = [item["id"] for item in applied["inference"]
                   if item.get("role") == "chat" and item.get("default") is True]
    if len(active_chat) != 1:
        raise ValueError("active chat default is ambiguous during retirement")
    active_routes = {item["routeService"] for item in ready}
    removable = []
    for item in record["services"]:
        if not isinstance(item, dict) or set(item) != {"instance", "instanceGeneration", "routeService", "serviceId", "id"}:
            raise ValueError("invalid retired model record")
        policy = profile["instances"].get(item["instance"])
        if (not isinstance(policy, dict) or not isinstance(item["instanceGeneration"], str)
                or not SHA.fullmatch(item["instanceGeneration"])
                or item["routeService"] != f"{policy['service']}-{item['instanceGeneration'][:12]}"
                or item["routeService"] in active_routes or not ID.fullmatch(str(item.get("serviceId", "")))):
            raise ValueError("retirement target is active, baseline or outside the trusted profile")
        service_name = f"{stack}_{item['routeService']}"
        if (item["id"].encode("utf-8") in content
                or f"http://{item['routeService']}:1234/".encode() in content
                or f"http://{service_name}:1234/".encode() in content):
            raise ValueError("retired model remains in Agentgateway configuration")
        if confirm_service_missing(item["serviceId"]):
            continue
        service = inspect_one("service", item["serviceId"])
        spec = service.get("Spec") or {}
        labels = spec.get("Labels") or {}
        if (service.get("ID") != item["serviceId"] or spec.get("Name") != service_name
                or labels.get("ai-stand.model-managed") != "true"
                or labels.get("ai-stand.model-instance") != item["instance"]
                or labels.get("ai-stand.model-instance-generation") != item["instanceGeneration"]):
            raise ValueError("refusing to retire a foreign model service")
        if (candidate_record and hashlib.sha256(json.dumps(
                spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                != record["candidateServiceSpecSha256"]):
            raise ValueError("failed candidate service spec changed before retirement")
        removable.append(item["serviceId"])
    if apply:
        owner_proofs = mutable_proofs.get("owners") if isinstance(mutable_proofs, dict) else None
        ui_proof = mutable_proofs.get("openwebui") if isinstance(mutable_proofs, dict) else None
        authorization = mutable_proofs.get("authorization") if isinstance(mutable_proofs, dict) else None
        owners = owner_proofs.get("owners") if isinstance(owner_proofs, dict) else None
        if (not isinstance(mutable_proofs, dict)
                or set(mutable_proofs) != {"authorization", "owners", "openwebui", "tenantProofSha256",
                                           "tenantInputsFenced", "routeReceiptSha256"}
                or not isinstance(owner_proofs, dict) or owner_proofs.get("role") != "chat"
                or not isinstance(owners, list)
                or any(not isinstance(owner, dict) or owner.get("role") != "chat"
                       or owner.get("checks") != {"catalog": True, "metadata": True, "completion": True}
                   or owner.get("defaultTurn") != {"ok": True, "model": active_chat[0],
                                                   "provider": "agentgateway"}
                       for owner in owners)
                or not isinstance(ui_proof, dict) or ui_proof.get("role") != "chat"
                or ui_proof.get("service") != "openwebui"
                or ui_proof.get("checks") != {"catalog": True, "completion": True}
                or ui_proof.get("configSha256") != hashlib.sha256(content).hexdigest()
                or not isinstance(authorization, dict)
                or not isinstance(authorization.get("policySha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", authorization["policySha256"])
                or authorization.get("owners") != len(owners)
                or not re.fullmatch(r"[a-f0-9]{64}", str(mutable_proofs.get("tenantProofSha256", "")))
                or mutable_proofs.get("tenantProofSha256") != ack.get("tenantProofSha256")
                or mutable_proofs.get("routeReceiptSha256") != ack.get("routeReceiptSha256")):
            raise ValueError("fresh native consumer re-attestation is required for runtime retirement")
    return {"version": 1, "generation": applied["generation"],
            "services": removable, "action": "stopped" if apply else "plan"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("record", "ack", "active", "profile", "pins"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--budgets", type=Path)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--gateway-config", type=Path, required=True)
    parser.add_argument("--stack", default="ai-stand")
    parser.add_argument("--control-stack")
    parser.add_argument("--reconcile-stack")
    parser.add_argument("--tenant-stack")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--permissions", type=Path)
    parser.add_argument("--token-source", type=Path)
    parser.add_argument("--withdrawal-receipt", type=Path)
    parser.add_argument("--stage-lock", type=Path, default=Path("/run/lock/ai-stand-model-stage.lock"))
    parser.add_argument("--commit-lock", type=Path, default=Path("/run/lock/ai-stand-local-models.lock"))
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--plan", action="store_true")
    actions.add_argument("--apply", action="store_true")
    actions.add_argument("--record-route-withdrawal", action="store_true")
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", args.stack):
            raise ValueError("invalid stack name")
        record, bundle, profile, pins = (read_protected_json(getattr(args, name)) for name in
                                         ("record", "active", "profile", "pins"))
        ack = read_protected_json(args.ack) if args.plan and args.ack.is_file() else None
        budgets = read_protected_json(args.budgets) if args.budgets else None
        catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
        if args.record_route_withdrawal:
            if args.withdrawal_receipt is None:
                raise ValueError("route withdrawal receipt path is required")
            with model_lock(args.commit_lock):
                route_snapshot = remote_route_snapshot(
                    args.stack, pins.get("probeImageId"), record, args.gateway_config, timeout=90)
                receipt = record_route_withdrawal(
                    record, args.withdrawal_receipt, args.stack, args.gateway_config,
                    snapshot=route_snapshot)
            print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
            return
        if args.plan:
            result = retire(record, ack, bundle, profile, catalog, pins, budgets, args.stack, args.gateway_config,
                            control_stack=args.control_stack, reconcile_stack=args.reconcile_stack)
        else:
            with model_lock(args.stage_lock), model_lock(args.commit_lock):
                # Re-read all protected inputs only after acquiring both locks.
                record, bundle, profile, pins = (read_protected_json(getattr(args, name)) for name in
                                                 ("record", "active", "profile", "pins"))
                budgets = read_protected_json(args.budgets) if args.budgets else None
                if not all((args.manifest, args.permissions, args.token_source, args.withdrawal_receipt)):
                    raise ValueError("mutable consumer proof inputs are required for apply")
                if record.get("phase") == "runtime-restored-pending-route-proof":
                    owner_fence = record.get("ownerFence")
                    required_fence = {"nonce", "managerReceiptSha256", "service", "activeModel",
                                      "withdrawn", "ack", "stoppedVersion", "restoredVersion", "candidateBinding"}
                    if (not isinstance(owner_fence, dict) or set(owner_fence) != required_fence
                            or not re.fullmatch(r"[a-f0-9]{24}", str(owner_fence.get("nonce", "")))
                            or not SHA.fullmatch(str(owner_fence.get("managerReceiptSha256", "")))
                            or not isinstance(owner_fence.get("service"), dict)
                            or not isinstance(owner_fence.get("ack"), dict)
                            or type(owner_fence.get("stoppedVersion")) is not int
                            or type(owner_fence.get("restoredVersion")) is not int):
                        raise ValueError("restored runtime recovery fence is incomplete")
                    candidate_binding = verify_candidate_desired_binding(record, args.desired, profile, catalog)
                    applied, _ = validate_bundle(bundle, profile, catalog, pins, budgets, int(time.time()))
                    if applied.get("generation") != record.get("targetGeneration"):
                        raise ValueError("active source generation changed during restored-runtime recovery")
                    service = inspect_one("service", owner_fence["service"]["serviceId"])
                    spec = service.get("Spec") or {}
                    version = (service.get("Version") or {}).get("Index")
                    if (service.get("ID") != owner_fence["service"]["serviceId"]
                            or type(version) is not int or version != owner_fence["restoredVersion"]
                            or hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                               != record.get("candidateServiceSpecSha256")
                            or ((spec.get("Mode") or {}).get("Replicated") or {}).get("Replicas") != 1):
                        raise ValueError("restored failed-candidate service is not the exact expected preimage")
                    receipt = verify_route_withdrawal(
                        record, args.withdrawal_receipt, args.stack, args.gateway_config,
                        snapshot=remote_route_snapshot(args.stack, pins.get("probeImageId"), record,
                                                       args.gateway_config, timeout=90))
                    route_hash = hashlib.sha256(json.dumps(
                        receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                    old_ack = owner_fence["ack"]
                    if route_hash != old_ack.get("routeReceiptSha256"):
                        raise ValueError("restored runtime route state differs from the fenced withdrawal proof")
                    withdrawn = owner_fence["withdrawn"]
                    proofs = _withdrawal_proofs(
                        stack=args.stack, control_stack=args.control_stack or args.stack,
                        reconcile_stack=args.reconcile_stack or args.stack,
                        tenant_stack=args.tenant_stack or args.stack + "-openclaw",
                        manifest_path=args.manifest, permissions_path=args.permissions, pins=pins,
                        token_source=str(args.token_source), gateway_config=args.gateway_config,
                        active_model=owner_fence["activeModel"], withdrawn=withdrawn)
                    now = int(time.time())
                    current_gateway_sha = config_hash(args.gateway_config)[0]
                    if current_gateway_sha != receipt.get("gatewayConfigSha256"):
                        raise ValueError("Gateway config changed during restored-runtime recovery")
                    release_ack = {"version": 1, "targetGeneration": applied["generation"],
                        "generatedAt": now, "expiresAt": now + 120, "drainUntil": receipt["drainUntil"],
                        "gatewayConfigSha256": current_gateway_sha, "routeReceiptSha256": route_hash,
                        "tenantProofSha256": proofs["tenantProofSha256"],
                        "checks": {name: True for name in CHECKS},
                        "consumers": _consumer_inventory(args.stack,
                            args.control_stack or args.stack, args.reconcile_stack or args.stack)}
                    current_service_binding = {
                        "serviceId": service["ID"], "instance": owner_fence["service"]["instance"],
                        "instanceGeneration": owner_fence["service"]["instanceGeneration"],
                        "routeService": owner_fence["service"]["routeService"], "version": version,
                        "specSha256": record["candidateServiceSpecSha256"],
                    }
                    terminal_hash = hashlib.sha256(json.dumps(
                        record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                    from withdrawal_owner_fence_job import run_remote_owner_fence
                    run_remote_owner_fence(
                        args.stack, pins.get("probeImageId"), args.manifest, args.permissions,
                        owner_fence["activeModel"], withdrawn, release_ack,
                        tenant_stack=args.tenant_stack or args.stack + "-openclaw",
                        control_stack=args.control_stack or args.stack,
                        reconcile_stack=args.reconcile_stack or args.stack,
                        timeout=120, service=current_service_binding, operation="release-restored",
                        nonce=owner_fence["nonce"],
                        fence_manager_receipt_sha256=owner_fence["managerReceiptSha256"],
                        terminal_record_sha256=terminal_hash, candidate_binding=candidate_binding,
                        fence_prior_version=owner_fence["service"]["version"])
                    resumed = {key: value for key, value in record.items() if key != "ownerFence"}
                    resumed["phase"] = "awaiting-consumer-withdrawal"
                    atomic_private_json(args.record, resumed)
                    print(json.dumps({"version": 1, "generation": record["targetGeneration"],
                                      "services": [service["ID"]], "action": "restored-fence-released"},
                                     sort_keys=True, separators=(",", ":")))
                    return
                if record.get("phase") in {"runtime-stopped-pending-route-proof", "retired"}:
                    owner_fence = record.get("ownerFence")
                    required_fence = {"nonce", "managerReceiptSha256", "service", "activeModel",
                                      "withdrawn", "ack", "stoppedVersion", "candidateBinding"}
                    if (not isinstance(owner_fence, dict) or set(owner_fence) != required_fence
                            or not re.fullmatch(r"[a-f0-9]{24}", str(owner_fence.get("nonce", "")))
                            or not SHA.fullmatch(str(owner_fence.get("managerReceiptSha256", "")))
                            or not isinstance(owner_fence.get("service"), dict)
                            or not isinstance(owner_fence.get("ack"), dict)
                            or type(owner_fence.get("stoppedVersion")) is not int):
                        raise ValueError("pending owner fence recovery record is incomplete")
                    prior_ack = owner_fence["ack"]
                    route_receipt = verify_route_withdrawal(
                        record, args.withdrawal_receipt, args.stack, args.gateway_config,
                        snapshot=remote_route_snapshot(args.stack, pins.get("probeImageId"), record,
                                                       args.gateway_config, timeout=90))
                    if hashlib.sha256(json.dumps(route_receipt, sort_keys=True,
                                                 separators=(",", ":")).encode()).hexdigest() != prior_ack.get("routeReceiptSha256"):
                        raise ValueError("pending stopped runtime still lacks the acknowledged route proof")
                    applied, _ = validate_bundle(bundle, profile, catalog, pins, budgets, int(time.time()))
                    if applied.get("generation") != record.get("targetGeneration"):
                        raise ValueError("active model generation changed during stopped-runtime recovery")
                    refreshed_proofs = _withdrawal_proofs(
                        stack=args.stack, control_stack=args.control_stack or args.stack,
                        reconcile_stack=args.reconcile_stack or args.stack,
                        tenant_stack=args.tenant_stack or args.stack + "-openclaw",
                        manifest_path=args.manifest, permissions_path=args.permissions, pins=pins,
                        token_source=str(args.token_source), gateway_config=args.gateway_config,
                        active_model=owner_fence["activeModel"], withdrawn=owner_fence["withdrawn"])
                    gateway_sha = config_hash(args.gateway_config)[0]
                    if gateway_sha != route_receipt.get("gatewayConfigSha256"):
                        raise ValueError("Gateway configuration changed during stopped-runtime recovery")
                    terminal_record = record
                    if record["phase"] != "retired":
                        terminal_record = {**record, "phase": "retired"}
                        atomic_private_json(args.record, terminal_record)
                    terminal_hash = hashlib.sha256(json.dumps(
                        terminal_record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                    release_now = int(time.time())
                    release_ack = {**prior_ack, "generatedAt": release_now,
                                   "expiresAt": release_now + 120,
                                   "gatewayConfigSha256": gateway_sha,
                                   "tenantProofSha256": refreshed_proofs["tenantProofSha256"],
                                   "consumers": _consumer_inventory(
                                       args.stack, args.control_stack or args.stack,
                                       args.reconcile_stack or args.stack)}
                    from withdrawal_owner_fence_job import run_remote_owner_fence
                    run_remote_owner_fence(
                        args.stack, pins.get("probeImageId"), args.manifest, args.permissions,
                        owner_fence["activeModel"], owner_fence["withdrawn"], release_ack,
                        tenant_stack=args.tenant_stack or args.stack + "-openclaw",
                        control_stack=args.control_stack or args.stack,
                        reconcile_stack=args.reconcile_stack or args.stack,
                        timeout=120, service=owner_fence["service"], operation="release",
                        nonce=owner_fence["nonce"],
                        fence_manager_receipt_sha256=owner_fence["managerReceiptSha256"],
                        terminal_record_sha256=terminal_hash,
                        candidate_binding=owner_fence["candidateBinding"])
                    completed_record = {key: value for key, value in terminal_record.items() if key != "ownerFence"}
                    atomic_private_json(args.record, completed_record)
                    print(json.dumps({"version": 1, "generation": record["targetGeneration"],
                                      "services": [owner_fence["service"]["serviceId"]],
                                      "action": "fence-released"}, sort_keys=True, separators=(",", ":")))
                    return
                route_receipt = verify_route_withdrawal(
                    record, args.withdrawal_receipt, args.stack, args.gateway_config,
                    snapshot=remote_route_snapshot(args.stack, pins.get("probeImageId"), record,
                                                   args.gateway_config, timeout=90))
                applied, _ = validate_bundle(bundle, profile, catalog, pins, budgets, int(time.time()))
                candidate_binding = verify_candidate_desired_binding(record, args.desired, profile, catalog)
                chat = [item["id"] for item in applied["inference"]
                        if item.get("role") == "chat" and item.get("default") is True]
                withdrawn = [item["id"] for item in record.get("services", [])
                             if isinstance(item, dict) and valid_model(item.get("id"))]
                if (len(chat) != 1 or len(withdrawn) != 1
                        or len(withdrawn) != len(record.get("services", [])) or chat[0] in withdrawn):
                    raise ValueError("retirement chat model inventory is ambiguous")
                proofs = _withdrawal_proofs(
                    stack=args.stack, control_stack=args.control_stack or args.stack,
                    reconcile_stack=args.reconcile_stack or args.stack,
                    tenant_stack=args.tenant_stack or args.stack + "-openclaw",
                    manifest_path=args.manifest, permissions_path=args.permissions, pins=pins,
                    token_source=str(args.token_source), gateway_config=args.gateway_config,
                    active_model=chat[0], withdrawn=withdrawn)
                now = int(time.time())
                route_receipt = verify_route_withdrawal(
                    record, args.withdrawal_receipt, args.stack, args.gateway_config, now=now,
                    snapshot=remote_route_snapshot(args.stack, pins.get("probeImageId"), record,
                                                   args.gateway_config, timeout=90))
                route_receipt_hash = hashlib.sha256(json.dumps(
                    route_receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                ack = {"version": 1, "targetGeneration": applied["generation"],
                       "generatedAt": now, "expiresAt": now + 180,
                       "drainUntil": route_receipt["drainUntil"],
                       "gatewayConfigSha256": config_hash(args.gateway_config)[0],
                       "routeReceiptSha256": route_receipt_hash,
                       "tenantProofSha256": proofs["tenantProofSha256"],
                       "checks": {name: True for name in CHECKS},
                       "consumers": _consumer_inventory(
                           args.stack, args.control_stack or args.stack,
                           args.reconcile_stack or args.stack)}
                persist_withdrawal_ack(args.ack, ack)
                from withdrawal_authorizer import check as check_authorization
                current_authorization = check_authorization(
                    read_protected_json(args.manifest), args.permissions, withdrawn)
                if (current_authorization["policySha256"] != proofs["authorization"]["policySha256"]
                        or current_authorization["owners"] != proofs["authorization"]["owners"]):
                    raise ValueError("owner authorization changed after consumer proof")
                result = retire(record, ack, bundle, profile, catalog, pins, budgets, args.stack,
                                args.gateway_config, apply=True, control_stack=args.control_stack,
                                reconcile_stack=args.reconcile_stack,
                                mutable_proofs={**proofs, "routeReceiptSha256": route_receipt_hash})
                for service_id in result["services"]:
                    route_receipt = verify_route_withdrawal(
                        record, args.withdrawal_receipt, args.stack, args.gateway_config,
                        snapshot=remote_route_snapshot(args.stack, pins.get("probeImageId"), record,
                                                       args.gateway_config, timeout=90))
                    if hashlib.sha256(json.dumps(route_receipt, sort_keys=True,
                                                 separators=(",", ":")).encode()).hexdigest() != route_receipt_hash:
                        raise ValueError("route configuration or Gateway task changed before runtime removal")
                    latest_proofs = _withdrawal_proofs(
                        stack=args.stack, control_stack=args.control_stack or args.stack,
                        reconcile_stack=args.reconcile_stack or args.stack,
                        tenant_stack=args.tenant_stack or args.stack + "-openclaw",
                        manifest_path=args.manifest, permissions_path=args.permissions, pins=pins,
                        token_source=str(args.token_source), gateway_config=args.gateway_config,
                        active_model=chat[0], withdrawn=withdrawn)
                    if (latest_proofs.get("tenantProofSha256") != proofs.get("tenantProofSha256")
                            or latest_proofs.get("openwebui") != proofs.get("openwebui")):
                        raise ValueError("cross-node tenant or Open WebUI proof changed before retirement")
                    target = next(item for item in record["services"] if item["serviceId"] == service_id)
                    service = inspect_one("service", service_id)
                    service_spec = service.get("Spec") or {}
                    service_version = (service.get("Version") or {}).get("Index")
                    if service.get("ID") != service_id or type(service_version) is not int:
                        raise ValueError("retirement service identity or version is unavailable")
                    if ("candidateServiceSpecSha256" in record and hashlib.sha256(json.dumps(
                            service_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                            != record["candidateServiceSpecSha256"]):
                        raise ValueError("failed candidate service spec changed immediately before owner CAS stop")
                    # This is the final desired read before the owner-node CAS. The local model lock
                    # acquired above is also held by sync_desired, so it cannot drift through stop.
                    candidate_binding = verify_candidate_desired_binding(record, args.desired, profile, catalog)
                    stop_binding = {
                        "serviceId": service_id, "instance": target["instance"],
                        "instanceGeneration": target["instanceGeneration"],
                        "routeService": target["routeService"], "version": service_version,
                        "specSha256": hashlib.sha256(json.dumps(
                            service_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                    }
                    fence_nonce = secrets.token_hex(12)
                    owner_fence = {"nonce": fence_nonce,
                                   "managerReceiptSha256": hashlib.sha256(json.dumps(
                                       ack, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                                   "service": stop_binding, "activeModel": chat[0],
                                   "withdrawn": withdrawn, "ack": ack, "stoppedVersion": 0}
                    owner_fence["candidateBinding"] = candidate_binding
                    atomic_private_json(args.record, {**record,
                                                       "phase": "runtime-stopped-pending-route-proof",
                                                       "ownerFence": owner_fence})

                    def persist_stopped_pending(stopped):
                        owner_fence["stoppedVersion"] = stopped["version"]
                        pending = {**record, "phase": "runtime-stopped-pending-route-proof",
                                   "ownerFence": owner_fence}
                        atomic_private_json(args.record, pending)

                    def restore_after_route_failure(stopped):
                        restored = restore_runtime_with_owner_permit(
                            stack=args.stack, image_id=pins.get("probeImageId"),
                            manifest=args.manifest, permissions=args.permissions,
                            active_model=chat[0], withdrawn=withdrawn, ack=ack,
                            service=stop_binding, prior_spec=service_spec,
                            stopped_version=stopped["version"],
                            tenant_stack=args.tenant_stack or args.stack + "-openclaw",
                            control_stack=args.control_stack or args.stack,
                            reconcile_stack=args.reconcile_stack or args.stack,
                            nonce=fence_nonce, timeout=120, candidate_binding=candidate_binding)
                        owner_fence["restoredVersion"] = restored["version"]
                        atomic_private_json(args.record, {**record,
                            "phase": "runtime-restored-pending-route-proof",
                            "ownerFence": owner_fence})

                    stop_and_reconfirm_route(
                        stop_args={"stack": args.stack, "image_id": pins.get("probeImageId"),
                                   "manifest": args.manifest, "permissions": args.permissions,
                                   "active_model": chat[0], "withdrawn": withdrawn, "ack": ack,
                                   "service": stop_binding, "prior_spec": service_spec,
                                   "tenant_stack": args.tenant_stack or args.stack + "-openclaw",
                                   "control_stack": args.control_stack or args.stack,
                                   "reconcile_stack": args.reconcile_stack or args.stack, "timeout": 120,
                                   "nonce": fence_nonce, "candidate_binding": candidate_binding},
                        record=record, receipt_path=args.withdrawal_receipt, stack=args.stack,
                        gateway_config=args.gateway_config,
                        expected_route_receipt_sha256=route_receipt_hash, pins=pins,
                        after_stop=persist_stopped_pending,
                        on_route_failure=restore_after_route_failure)
                    terminal_record = {**record, "phase": "retired", "ownerFence": owner_fence}
                    atomic_private_json(args.record, terminal_record)
                    release_ack = {**ack, "generatedAt": int(time.time()), "expiresAt": int(time.time()) + 120}
                    release_digest = hashlib.sha256(json.dumps(
                        terminal_record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                    from withdrawal_owner_fence_job import run_remote_owner_fence
                    run_remote_owner_fence(
                        args.stack, pins.get("probeImageId"), args.manifest, args.permissions,
                        chat[0], withdrawn, release_ack,
                        tenant_stack=args.tenant_stack or args.stack + "-openclaw",
                        control_stack=args.control_stack or args.stack,
                        reconcile_stack=args.reconcile_stack or args.stack,
                        timeout=120, service=stop_binding, operation="release",
                        nonce=owner_fence["nonce"],
                        fence_manager_receipt_sha256=owner_fence["managerReceiptSha256"],
                        terminal_record_sha256=release_digest)
                    atomic_private_json(args.record, {**record, "phase": "retired"})
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"model retirement pending: {type(error).__name__}: {error}") from None


if __name__ == "__main__":
    main()
