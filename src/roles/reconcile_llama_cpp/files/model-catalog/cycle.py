#!/usr/bin/env python3
"""Separate staging, readiness refresh and lease withdrawal controller jobs.

The staging job cannot run until verified node observations and preparation
receipts exist. This module does not manufacture those prerequisite receipts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from probe_job import inspect_one
from retire_runtime import running_tasks
from desired import NO_MEMORY_BUDGET, plan, read_protected_json
from runtime_stage import Pending, check_desired_receipt
from publish_ready import atomic_private_json


CHAT_RETIREMENT_RESUMABLE_PHASES = frozenset({"awaiting-consumer-withdrawal",
    "runtime-stopped-pending-route-proof", "runtime-restored-pending-route-proof", "retired"})


def chat_retirement_action(record):
    if not isinstance(record, dict) or record.get("phase") not in CHAT_RETIREMENT_RESUMABLE_PHASES:
        return "pending"
    if record.get("phase") == "retired" and "ownerFence" not in record:
        return "finalize"
    return "resume"


def run(command, timeout):
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def run_until(command, timeout, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return False
    return run(command, min(timeout, remaining))


def read_fresh_plan(desired, receipt, instance_profile, catalog_path):
    """Wait for the parallel Authentik sync to publish matching, usable inputs."""
    profile = read_protected_json(instance_profile)
    catalog = json.loads(catalog_path.read_bytes())
    deadline = time.monotonic() + 125
    while True:
        config = read_protected_json(desired)
        planned = plan(config, profile["instances"], catalog)
        proof = read_protected_json(receipt)
        now = int(time.time())
        try:
            check_desired_receipt(proof, config, planned["generation"], now)
            if proof["expiresAt"] - now >= 30:
                return config, profile, catalog, planned
        except Pending:
            # The producer writes desired and its receipt separately. Retry
            # only the pair, with the normal freshness and generation checks.
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Pending("fresh Authentik model configuration receipt is unavailable")
        time.sleep(min(1, remaining))


def chat_default_changed(active, desired, profile=None, catalog=None):
    """Identify a single default replacement; the stage validates all inputs."""
    def default(value):
        rows = value.get('inference') if isinstance(value, dict) else None
        if (rows is None and isinstance(value, dict) and isinstance(value.get('applied'), dict)
                and isinstance(profile, dict) and isinstance(profile.get('instances'), dict)
                and isinstance(catalog, dict)):
            rows = plan(value['applied'], profile['instances'], catalog).get('inference')
        elif (isinstance(rows, list) and rows and any('role' not in row for row in rows if isinstance(row, dict))
              and isinstance(profile, dict) and isinstance(profile.get('instances'), dict)
              and isinstance(catalog, dict)):
            rows = plan(value, profile['instances'], catalog).get('inference')
        if not isinstance(rows, list):
            raise ValueError('invalid inference inventory')
        found = [row.get('id') for row in rows if isinstance(row, dict)
                 and row.get('role') == 'chat' and row.get('default') is True]
        if len(found) != 1 or not isinstance(found[0], str) or not found[0]:
            raise ValueError('ambiguous default chat')
        return found[0]
    return default(active.get('applied') if isinstance(active, dict) else None) != default(desired)


def embedding_default_changed(active, desired, profile=None, catalog=None):
    """Compare canonical default embeddings, including artifact and runtime settings."""
    def default(value):
        rows = value.get('inference') if isinstance(value, dict) else None
        if (isinstance(rows, list) and rows and any('role' not in row for row in rows if isinstance(row, dict))
                and isinstance(profile, dict) and isinstance(profile.get('instances'), dict)
                and isinstance(catalog, dict)):
            rows = plan(value, profile['instances'], catalog).get('inference')
        if not isinstance(rows, list):
            raise ValueError('invalid inference inventory')
        found = [row for row in rows if isinstance(row, dict)
                 and row.get('role') == 'embedding' and row.get('default') is True]
        if len(found) != 1 or not isinstance(found[0].get('id'), str) or not found[0]['id']:
            raise ValueError('ambiguous default embedding')
        return found[0]
    return default(active.get('applied') if isinstance(active, dict) else None) != default(desired)


def reusable_chat_candidate(candidate_path, active_path, config_path, profile_path, pins_path,
                            budgets_path, receipt_path, catalog_path):
    """Reuse only an unexpired candidate bound to the latest protected state.

    An existing invalid candidate is never deleted or replaced automatically:
    its runtime may still be referenced by a consumer and needs recovery.
    """
    from chat_candidate import validate_candidate
    from publish_ready import model_lock
    import time
    with model_lock(Path('/run/lock/ai-stand-local-models.lock')):
        candidate = read_protected_json(candidate_path)
        from chat_transition import require_no_chat_rollback_marker
        require_no_chat_rollback_marker(Path(active_path).parent, candidate)
        active = read_protected_json(active_path)
        config = read_protected_json(config_path)
        profile = read_protected_json(profile_path)
        pins = read_protected_json(pins_path)
        budgets = read_protected_json(budgets_path)
        catalog = json.loads(catalog_path.read_bytes())
        planned = plan(config, profile['instances'], catalog)
        now = int(time.time())
        check_desired_receipt(read_protected_json(receipt_path), config, planned['generation'], now)
        validate_candidate(candidate, active, config, profile, catalog, pins, budgets, now, stack='ai-stand')


def prepare_failed_chat_candidate_retirement(repo, state, active_path, desired_path, profile_path,
                                            pins_path, budgets_path, storage, tenant_settings):
    """Create a retirement record only for a terminally rolled-back old candidate."""
    from chat_candidate_retirement import prepare_failed_candidate, candidate_digest
    from desired import plan
    from probe_job import inspect_one

    candidate_path = state / "chat-candidate.json"
    if not candidate_path.is_file() or candidate_path.is_symlink():
        return None
    candidate = read_protected_json(candidate_path)
    active = read_protected_json(active_path)
    desired = read_protected_json(desired_path)
    profile = read_protected_json(profile_path)
    pins = read_protected_json(pins_path)
    budgets = read_protected_json(budgets_path)
    catalog_path = repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
    catalog = json.loads(catalog_path.read_bytes())
    planned = plan(desired, profile["instances"], catalog)
    key_path = Path(os.environ.get("RECONCILE_MODEL_READY_KEY_FILE", storage /
                                  "ai-stand-data/models/model-ready-relay.key"))
    if key_path.is_symlink() or not key_path.is_file():
        raise ValueError("chat rollback signing key is unavailable")
    key = key_path.read_bytes()
    if not 32 <= len(key) <= 4096:
        raise ValueError("chat rollback signing key has an invalid size")
    prepared = prepare_failed_candidate(state_root=state, candidate=candidate, active=active,
                                        desired=desired, desired_generation=planned["generation"],
                                        rollback_key=key)
    if prepared is None:
        return None
    audit, record, audit_path, record_path = prepared
    if audit.get("phase") == "complete":
        return {"audit": audit, "record": record, "auditPath": audit_path,
                "recordPath": record_path, "completed": True}
    if audit.get("candidateSha256") != candidate_digest(candidate):
        raise ValueError("failed chat candidate changed during retirement preparation")
    candidate_runtime = candidate.get("candidate")
    if not isinstance(candidate_runtime, dict):
        raise ValueError("failed chat candidate runtime identity is unavailable")
    if "servicePreimage" not in audit:
        service = inspect_one("service", candidate_runtime.get("serviceId"))
        spec = service.get("Spec") or {}
        labels = spec.get("Labels") or {}
        version = (service.get("Version") or {}).get("Index")
        replicas = ((spec.get("Mode") or {}).get("Replicated") or {}).get("Replicas")
        if (service.get("ID") != candidate_runtime.get("serviceId")
                or spec.get("Name") != "ai-stand_" + candidate_runtime.get("routeService", "")
                or labels.get("ai-stand.model-managed") != "true"
                or labels.get("ai-stand.model-instance") != candidate_runtime.get("instance")
                or labels.get("ai-stand.model-instance-generation") != candidate_runtime.get("instanceGeneration")
                or type(version) is not int or replicas != 1
                or running_tasks(service) != [candidate_runtime.get("taskId")]):
            raise ValueError("failed candidate runtime does not match its exact live service and task")
        from probe_job import inspect_one as inspect_model_object
        task = inspect_model_object("task", candidate_runtime["taskId"])
        task_status = task.get("Status") or {}
        container_id = (task_status.get("ContainerStatus") or {}).get("ContainerID")
        if (task.get("ID") != candidate_runtime["taskId"] or task.get("ServiceID") != service["ID"]
                or task.get("DesiredState") != "running" or task_status.get("State") != "running"
                or not isinstance(container_id, str) or not re.fullmatch(r"[a-f0-9]{64}", container_id)):
            raise ValueError("failed candidate task identity is not current")
        container = inspect_model_object("container", container_id)
        container_labels = (container.get("Config") or {}).get("Labels") or {}
        if (container.get("Id") != container_id or container.get("Image") != candidate_runtime.get("imageId")
                or (container.get("State") or {}).get("Running") is not True
                or container_labels.get("com.docker.swarm.service.id") != service["ID"]
                or container_labels.get("com.docker.swarm.task.id") != candidate_runtime["taskId"]):
            raise ValueError("failed candidate runtime image or container identity changed")
        audit["servicePreimage"] = {"serviceId": service["ID"], "version": version, "spec": spec}
        from publish_ready import atomic_private_json
        atomic_private_json(audit_path, audit)
    elif (not isinstance(audit["servicePreimage"], dict)
          or audit["servicePreimage"].get("serviceId") != candidate_runtime.get("serviceId")
          or not isinstance(audit["servicePreimage"].get("spec"), dict)):
        raise ValueError("failed candidate service preimage is invalid")
    record = {**record, "candidateServiceSpecSha256": hashlib.sha256(
        json.dumps(audit["servicePreimage"]["spec"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
    if record_path.exists():
        current_record = read_protected_json(record_path)
        if current_record.get("candidateServiceSpecSha256") != record["candidateServiceSpecSha256"]:
            raise ValueError("candidate service spec differs from its durable retirement binding")
    else:
        from publish_ready import atomic_private_json
        atomic_private_json(record_path, record)
    return {"audit": audit, "record": record, "auditPath": audit_path,
            "recordPath": record_path, "completed": False}


def finalize_failed_chat_candidate_retirement(prepared, state, desired_path, desired_generation):
    from chat_candidate_retirement import finalize_failed_candidate
    from publish_ready import model_lock
    from retire_runtime import confirm_runtime_stopped

    audit = prepared["audit"]
    candidate = audit["candidate"]["candidate"]
    preimage = audit.get("servicePreimage")
    if not isinstance(preimage, dict):
        raise ValueError("failed candidate runtime preimage is unavailable")
    with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
        return finalize_failed_candidate(
            state_root=state, candidate_path=state / "chat-candidate.json",
            audit_path=prepared["auditPath"], retirement_record_path=prepared["recordPath"],
            desired_path=desired_path, expected_desired_generation=desired_generation,
            verify_stopped=lambda runtime, record: confirm_runtime_stopped(
                runtime["serviceId"], preimage["spec"], preimage["version"], stack="ai-stand",
                instance=runtime["instance"], instance_generation=runtime["instanceGeneration"]))


def reusable_embedding_candidate(candidate_path, active_path, config_path, profile_path, pins_path,
                                 budgets_path, receipt_path, catalog_path):
    """Reuse only a candidate bound to the latest protected configuration."""
    from embedding_candidate import validate_candidate
    from publish_ready import model_lock
    import time
    with model_lock(Path('/run/lock/ai-stand-local-models.lock')):
        candidate = read_protected_json(candidate_path)
        active = read_protected_json(active_path)
        config = read_protected_json(config_path)
        profile = read_protected_json(profile_path)
        pins = read_protected_json(pins_path)
        budgets = read_protected_json(budgets_path)
        catalog = json.loads(catalog_path.read_bytes())
        planned = plan(config, profile['instances'], catalog)
        check_desired_receipt(read_protected_json(receipt_path), config, planned['generation'], int(time.time()))
        validate_candidate(candidate, active, config, profile, catalog, pins, budgets, int(time.time()), stack='ai-stand')


def publish_embedding_candidate(repo, state, *, timeout=60):
    """Publish only a currently validated candidate as a temporary Swarm Config."""
    command = [sys.executable, str(repo / 'reconciles/llama-cpp/model-catalog/embedding_candidate_config.py'),
               'publish', '--candidate', str(state / 'embedding-candidate.json'),
               '--active', str(state / 'active.json'), '--desired', str(state / 'desired.json'),
               '--profile', str(state / 'instances.json'), '--pins', str(state / 'image-pins.json'),
               '--budgets', str(state / 'budgets.json'),
               '--catalog', str(repo / 'reconciles/llama-cpp/model-catalog/catalog.lock.json')]
    return run(command, timeout)


def clear_promoted_embedding_candidate(repo, state, *, timeout=30):
    """Delegate exact terminal cleanup to the model-lock owning publisher."""
    candidate = state / "embedding-candidate.json"
    if not candidate.exists():
        return "absent"
    command = [sys.executable,
               str(repo / "reconciles/llama-cpp/model-catalog/embedding_candidate_config.py"),
               "clear-promoted", "--candidate", str(candidate), "--active", str(state / "active.json"),
               "--desired", str(state / "desired.json"), "--profile", str(state / "instances.json"),
               "--pins", str(state / "image-pins.json"), "--budgets", str(state / "budgets.json"),
               "--catalog", str(repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"),
               "--lock", "/run/lock/ai-stand-local-models.lock"]
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "error"
    if result.returncode != 0:
        return "error"
    try:
        status = json.loads(result.stdout).get("status")
    except (ValueError, AttributeError, TypeError):
        return "error"
    if status == "cleared" and not candidate.exists():
        return "cleared"
    if status in {"not-promoted", "not-terminal"}:
        return status
    return "error"


def embedding_candidate_renewal_due(candidate, *, now=None, renew_before=60):
    """Classify a lease for renewal without treating malformed state as stale."""
    now = int(time.time()) if now is None else now
    fields = {"version", "generatedAt", "expiresAt", "activeGeneration", "desiredGeneration", "source", "candidate"}
    if (not isinstance(candidate, dict) or set(candidate) != fields
            or type(candidate.get("version")) is not int or candidate["version"] != 1
            or type(candidate.get("generatedAt")) is not int
            or type(candidate.get("expiresAt")) is not int
            or candidate["generatedAt"] > now + 10
            or not 0 < candidate["expiresAt"] - candidate["generatedAt"] <= 120
            or type(renew_before) is not int or not 0 <= renew_before <= 120):
        raise ValueError("invalid embedding candidate lease envelope")
    return candidate["expiresAt"] <= now + renew_before


def renew_embedding_candidate(repo, state, *, timeout=180):
    """Re-attest source and target, refresh readiness, CAS the lease, then publish it."""
    deadline = time.monotonic() + timeout
    active, desired = state / "active.json", state / "desired.json"
    profile, pins, budgets = state / "instances.json", state / "image-pins.json", state / "budgets.json"
    candidate = state / "embedding-candidate.json"
    receipt = state / "desired-receipt.json"
    catalog = repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
    refresh_ready = [sys.executable, str(repo / "reconciles/llama-cpp/model-catalog/publish_ready.py"),
                     "--apply", "--profile", str(profile), "--pins", str(pins), "--bundle", str(active),
                     "--budgets", str(budgets)]
    if not run_until(refresh_ready, 180, deadline):
        return False
    refresh = [sys.executable, str(repo / "reconciles/llama-cpp/model-catalog/refresh_embedding_candidate.py"),
               "--candidate", str(candidate), "--active", str(active), "--config", str(desired),
               "--profile", str(profile), "--pins", str(pins), "--budgets", str(budgets),
               "--receipt", str(receipt), "--catalog", str(catalog)]
    if not run_until(refresh, 120, deadline):
        return False
    remaining = max(0, int(deadline - time.monotonic()))
    return remaining > 0 and publish_embedding_candidate(repo, state, timeout=remaining)


def tenant_control_config(storage):
    """Resolve only a protected tenant controller config bound to this storage root."""
    configured = os.environ.get("OPENCLAW_TENANT_CONFIG", "").strip()
    candidates = [Path(configured)] if configured else sorted(
        (Path(storage) / "ai-stand-data/openclaw-tenants").glob("controller*.json"))
    expected_manifest = Path(storage) / "ai-stand-data/openclaw-tenants/manifest.json"
    matches = []
    for path in candidates:
        if not path.is_absolute():
            continue
        try:
            value = read_protected_json(path)
        except (OSError, ValueError):
            continue
        if (value.get("storage", {}).get("manifest") == str(expected_manifest)
                and isinstance(value.get("storage", {}).get("modelAccessSnapshot"), str)
                and value.get("topology", {}).get("stack")
                and value.get("topology", {}).get("tenantStack")
                and value.get("topology", {}).get("modelAccessAuthorizerService")):
            matches.append((path, json.dumps(value, sort_keys=True, separators=(",", ":"))))
    if not matches:
        raise ValueError("tenant control config is unavailable")
    unique = {value for _path, value in matches}
    if len(unique) != 1:
        raise ValueError("tenant control config candidates are ambiguous")
    return matches[0][0], json.loads(matches[0][1])


def record_chat_route_withdrawal(repo, record, active, profile, pins, receipt_path,
                                 gateway_config, stack, timeout=15):
    """Record the route-free Gateway generation in a lock-owning bounded child."""
    command = [sys.executable,
               str(repo / "reconciles/llama-cpp/model-catalog/retire_runtime.py"),
               "--record", str(record), "--ack", str(record.with_suffix(".ack.json")),
               "--active", str(active), "--profile", str(profile), "--pins", str(pins),
               "--catalog", str(repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"),
               "--gateway-config", str(gateway_config), "--withdrawal-receipt", str(receipt_path),
               "--stack", stack, "--record-route-withdrawal"]
    if not run(command, timeout):
        raise ValueError("route withdrawal receipt could not be refreshed")
    return read_protected_json(receipt_path)


def pinned_reconcile_probe_image(stack, deploy_profile, inspect_one, docker, verify_probe_image):
    """Resolve the configured tag to the running container's immutable image ID."""
    probe_service = inspect_one("service", stack + "_llama-cpp-reconcile")
    probe_reference = ((probe_service.get("Spec") or {}).get("TaskTemplate", {})
                       .get("ContainerSpec", {}).get("Image"))
    expected_probe = (deploy_profile.get("reconcileImages") or {}).get("llama-cpp-reconcile")
    if (not isinstance(expected_probe, str) or not isinstance(probe_reference, str)
            or not (probe_reference == expected_probe or re.fullmatch(
                re.escape(expected_probe) + r"@sha256:[a-f0-9]{64}", probe_reference))):
        raise ValueError("model reconcile image differs from the installation profile")
    probe_images = json.loads(docker(["image", "inspect", probe_reference]).stdout)
    if (not isinstance(probe_images, list) or len(probe_images) != 1
            or not isinstance(probe_images[0], dict)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(probe_images[0].get("Id", "")))):
        raise ValueError("model reconcile image cannot be pinned locally")
    expected_probe_id = probe_images[0]["Id"]
    probe_task = verify_probe_image(stack, expected_probe_id)
    probe_image_id = inspect_one("container", probe_task["containerId"]).get("Image")
    if probe_image_id != expected_probe_id:
        raise ValueError("model reconcile image changed during verification")
    return probe_image_id


def initialize_first_model_state(repo, installation, storage, state, stack):
    """Create only absent model inputs after validating budget and immutable image pins."""
    from bootstrap import profile_data, verify_probe_image
    from first_launch import attest_runtime_image, validate_budget_schema
    from probe_job import docker, inspect_one
    from publish_ready import model_lock

    policy_path = repo / "deployment.json"
    catalog_path = repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
    if not policy_path.is_file() or policy_path.is_symlink():
        raise ValueError("installation Compose profile is unavailable")
    deploy_profile = json.loads(policy_path.read_bytes())
    profile_value, budgets_value, devices_value = profile_data(installation)
    validate_budget_schema(deploy_profile, budgets_value)
    if (deploy_profile.get("installation") != installation or deploy_profile.get("stack") != stack
            or deploy_profile.get("storage", {}).get("root") != str(storage)):
        raise ValueError("installation policy differs from the requested first launch")
    inventory = deploy_profile.get("inference", {}).get("instances", {})
    if not isinstance(inventory, dict) or set(inventory) != set(profile_value.get("instances", {})):
        raise ValueError("installation instance policy differs between Compose and runtime profile")
    accelerator = deploy_profile.get("inference", {}).get("accelerator")
    node_devices = devices_value.get("nodes") if isinstance(devices_value, dict) else None
    required_nodes = {item.get("node") for item in profile_value["instances"].values()
                      if isinstance(item, dict)}
    if (accelerator not in {"amd", "nvidia", "cpu"} or not isinstance(node_devices, dict)
            or set(node_devices) != required_nodes):
        raise ValueError("protected per-node accelerator policy is incomplete")
    for name, item in inventory.items():
        runtime = profile_value["instances"][name]
        node_policy = node_devices.get(runtime.get("node"))
        if (not isinstance(node_policy, dict) or set(node_policy) != {"accelerator", "device", "pci"}
                or node_policy.get("accelerator") != accelerator):
            raise ValueError("installation accelerator differs from protected node policy")
        relative = Path(runtime["dataRoot"]).relative_to(storage).as_posix()
        if (item.get("node") != runtime.get("node") or item.get("role") != runtime.get("role")
                or item.get("service") != runtime.get("service") or item.get("data") != relative):
            raise ValueError("Compose instance placement or data root differs from runtime profile")
    catalog = json.loads(catalog_path.read_bytes())
    runtime = catalog.get("runtime") if isinstance(catalog, dict) else None
    if not isinstance(runtime, dict) or not isinstance(runtime.get("commit"), str):
        raise ValueError("pinned runtime provenance is unavailable")
    compose_env = deploy_profile.get("composeEnvironment")
    if not isinstance(compose_env, dict):
        raise ValueError("installation runtime image references are unavailable")
    image_values = {}
    for name, item in profile_value["instances"].items():
        service = item["service"]
        match = re.fullmatch(r"llamacpp([0-9]{2})", service)
        if not match:
            same_role = [value["service"] for value in profile_value["instances"].values()
                         if value.get("role") == item["role"] and value.get("node") == item["node"]
                         and re.fullmatch(r"llamacpp[0-9]{2}", value.get("service", ""))]
            if len(set(same_role)) != 1:
                raise ValueError("no unique Compose runtime image template for profiled instance")
            match = re.fullmatch(r"llamacpp([0-9]{2})", same_role[0])
        reference = compose_env.get("LLAMACPP" + match.group(1) + "_RUNTIME_IMAGE")
        expected_gfx = compose_env.get(item["node"].upper().replace("-", "_") + "_ROCM_GFX_VERSION")
        if not isinstance(reference, str) or not reference:
            raise ValueError("installation runtime image reference is missing")
        def inspect_image(value):
            result = docker(["image", "inspect", value])
            rows = json.loads(result.stdout)
            if not isinstance(rows, list) or len(rows) != 1:
                raise ValueError("runtime image inspection is ambiguous")
            return rows[0]
        image = attest_runtime_image(reference, inspect_image, runtime["commit"], accelerator, expected_gfx)
        image_values[name] = image
    probe_image_id = pinned_reconcile_probe_image(stack, deploy_profile, inspect_one, docker, verify_probe_image)
    pins_value = {"version": 1, "probeImageId": probe_image_id,
                  "instances": {name: value["imageId"] for name, value in image_values.items()}}
    intent_path = state / "initial-launch.json"
    if not intent_path.exists():
        from observe_manager import observe_initial
        observe_initial(profile_value, pins_value, budgets_value, devices_value, catalog, stack,
                        state / "observations.json", runtime_images=image_values,
                        device_groups_path=state / "device-groups.json")
    values = {"instances.json": profile_value, "budgets.json": budgets_value,
              "devices.json": devices_value, "image-pins.json": pins_value}
    with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
        if not state.is_dir() or state.is_symlink():
            raise ValueError("protected model state directory is unavailable")
        for filename, value in values.items():
            path = state / filename
            if path.exists():
                if read_protected_json(path) != value:
                    raise ValueError("existing initial model state differs from the verified installation")
            else:
                atomic_private_json(path, value)
        if (active := state / "active.json").exists():
            raise ValueError("first-launch bootstrap is only valid without an active bundle")
    return {"profile": profile_value, "budgets": budgets_value, "devices": devices_value,
            "pins": pins_value, "images": image_values, "deployProfile": deploy_profile}


def run_initial_model_launch(repo, storage, state, active, desired_path, receipt_path, initial_state):
    """Create and attest the first selected Compose services without a prior runtime template."""
    from first_launch import (build_compose, create_initial_service, engine_service_by_name, render_compose,
                              service_spec_from_compose, validate_initial_budget, verify_initial_service)
    from probe_job import docker, inspect_one
    from publish_ready import model_lock
    from runtime_stage import check_desired_receipt
    import hashlib
    import secrets

    profile_path, pins_path = state / "instances.json", state / "image-pins.json"
    devices_path = state / "devices.json"
    budgets_path, observations_path = state / "budgets.json", state / "observations.json"
    device_groups_path = state / "device-groups.json"
    prepared_path = state / "prepared.json"
    intent_path = state / "initial-launch.json"
    catalog_path = Path(repo) / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
    if active.exists():
        raise ValueError("initial launch is forbidden when an active bundle exists")
    existing_intent = read_protected_json(intent_path) if intent_path.exists() else None
    if existing_intent is not None:
        # A prior create may have succeeded before tasks became ready. Refresh
        # the short-lived node evidence before validating it on resumption.
        from observe_manager import observe_initial
        observe_initial(initial_state["profile"], initial_state["pins"], initial_state["budgets"],
                        initial_state["devices"], json.loads(catalog_path.read_bytes()),
                        "ai-stand", observations_path, runtime_images=initial_state["images"],
                        device_groups_path=device_groups_path)
    required = (desired_path, receipt_path, profile_path, pins_path, budgets_path,
                observations_path, prepared_path, device_groups_path, devices_path)
    if not all(path.is_file() for path in required):
        raise ValueError("first-launch protected inputs are incomplete")
    config, receipt, profile, pins, budgets, observations, prepared, device_groups, current_devices = (
        read_protected_json(path) for path in required)
    if current_devices != initial_state["devices"]:
        raise ValueError("first-launch node device policy changed after observation")
    catalog = json.loads(catalog_path.read_bytes())
    planned = plan(config, profile["instances"], catalog)
    now = int(time.time())
    check_desired_receipt(receipt, config, planned["generation"], now)
    if (type(prepared.get("generatedAt")) is not int or type(prepared.get("expiresAt")) is not int
            or not prepared["generatedAt"] <= now < prepared["expiresAt"]):
        raise ValueError("first-launch node artifact proof expired")
    if prepared.get("version") != 1 or prepared.get("generation") != planned["generation"]:
        raise ValueError("first-launch node artifact proof is for another generation")
    from prepare_evidence import node_id
    expected_group_nodes = {item["node"] for item in profile["instances"].values()}
    if not isinstance(device_groups, dict) or set(device_groups) != {"version", "nodes"} \
            or device_groups.get("version") != 1 or not isinstance(device_groups.get("nodes"), dict) \
            or set(device_groups["nodes"]) != expected_group_nodes:
        raise ValueError("first-launch node device group attestations are incomplete")
    for node, proof in device_groups["nodes"].items():
        policy = current_devices["nodes"].get(node) if isinstance(current_devices.get("nodes"), dict) else None
        if (not isinstance(policy, dict) or not isinstance(proof, dict)
                or set(proof) != {"gids", "observedAt", "nodeId", "accelerator", "device", "pci",
                                  "defaultRuntime", "gpuDevices"}
                or type(proof.get("observedAt")) is not int
                or not 0 <= now - proof["observedAt"] <= 45
                or proof.get("nodeId") != node_id(node)
                or proof.get("accelerator") != policy.get("accelerator")
                or proof.get("device") != policy.get("device") or proof.get("pci") != policy.get("pci")
                or proof.get("defaultRuntime") not in {"runc", "amd", "nvidia"}
                or (policy.get("accelerator") in {"amd", "nvidia"}
                    and proof.get("defaultRuntime") != policy.get("accelerator"))
                or proof.get("gpuDevices") != ([] if policy.get("accelerator") == "cpu" else [policy.get("device")])
                or not isinstance(proof.get("gids"), list)
                or any(type(value) is not int or value < 0 for value in proof["gids"])
                or proof["gids"] != sorted(set(proof["gids"]))
                or (policy.get("accelerator") == "amd" and not proof["gids"])
                or (policy.get("accelerator") != "amd" and proof["gids"])):
            raise ValueError("first-launch node device group attestation is stale or mismatched")
    for entry in planned["downloads"]:
        evidence = prepared.get("instances", {}).get(entry["instance"])
        artifact_hashes = sorted([entry["artifact"]["sha256"],
                                  *[item["sha256"] for item in entry["auxiliaryArtifacts"]]])
        if (not isinstance(evidence, dict) or set(evidence) != {"node", "taskId", "artifacts"}
                or evidence.get("node") != profile["instances"][entry["instance"]]["node"]
                or evidence.get("artifacts") != artifact_hashes):
            raise ValueError("first-launch artifacts are not verified on the selected node")
    if existing_intent is None:
        nonce = secrets.token_hex(12)
    else:
        if (not isinstance(existing_intent, dict) or set(existing_intent) !=
                {"version", "nonce", "targetGeneration", "planSha256", "composeSha256", "services", "phase"}
                or existing_intent.get("version") != 1 or existing_intent.get("targetGeneration") != planned["generation"]
                or existing_intent.get("phase") not in {"deploying", "published"}):
            raise ValueError("initial launch intent is invalid or belongs to another generation")
        nonce = existing_intent["nonce"]
        if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{24}", nonce):
            raise ValueError("initial launch nonce is invalid")
    validate_initial_budget(initial_state["deployProfile"], budgets, planned, observations, now)
    rendered = render_compose(repo, initial_state["deployProfile"], planned, profile,
                              docker_bin=os.environ.get("DOCKER_BIN", "docker"))
    selected_images = {row["instance"]: initial_state["images"][row["instance"]]
                       for row in planned["inference"]}
    document, compose_hash = build_compose(rendered, planned, profile, budgets,
                                          selected_images, "ai-stand", nonce, device_groups)
    service_names = sorted(document["services"])
    network_name = "ai-stand_ai-models-backend"
    network_result = docker(["network", "inspect", network_name])
    networks = json.loads(network_result.stdout)
    if (not isinstance(networks, list) or len(networks) != 1
            or networks[0].get("Name") != network_name or networks[0].get("Driver") != "overlay"
            or networks[0].get("Attachable") is not False
            or (networks[0].get("Options") or {}).get("encrypted") != "true"):
        raise ValueError("installed encrypted model network is absent or differs")
    service_specs = {}
    for name, service in document["services"].items():
        instances = [value for value in profile["instances"].values() if value.get("service") == name]
        if len(instances) != 1:
            raise ValueError("first-launch service does not map to one profiled instance")
        node_policy = initial_state["devices"]["nodes"].get(instances[0].get("node"))
        group_proof = device_groups["nodes"].get(instances[0].get("node"))
        service_specs[name] = service_spec_from_compose(
            name, service, "ai-stand", networks[0], node_policy,
            group_proof.get("gids") if isinstance(group_proof, dict) else None,
            group_proof.get("nodeId") if isinstance(group_proof, dict) else None)
    receipt_binding = {key: receipt.get(key) for key in ("generation", "configSha256")}
    plan_binding = {"generation": planned["generation"], "composeSha256": compose_hash,
                    "profile": profile, "pins": pins, "budgets": budgets,
                    "devices": initial_state["devices"],
                    "deviceGroups": device_groups,
                    "prepared": prepared, "desired": config, "receipt": receipt_binding,
                    "images": initial_state["images"], "services": service_names,
                    "serviceSpecs": service_specs,
                    "network": {key: networks[0].get(key) for key in ("Id", "Name", "Driver", "Attachable", "Options")}}
    plan_hash = hashlib.sha256(json.dumps(plan_binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    expected_intent = {"version": 1, "nonce": nonce, "targetGeneration": planned["generation"],
                       "planSha256": plan_hash, "composeSha256": compose_hash,
                       "services": service_names, "phase": "deploying"}
    rebind_intent = existing_intent is not None and {**existing_intent, "phase": "deploying"} != expected_intent
    if rebind_intent and any(existing_intent.get(key) != expected_intent[key]
                             for key in ("version", "nonce", "targetGeneration", "composeSha256", "services")):
        raise ValueError("first-launch inputs changed after service creation began")
    names = {"ai-stand_" + name for name in service_names}
    listing = docker(["service", "ls", "--format", "{{.Name}}"])
    live_names = set(listing.stdout.decode("utf-8").splitlines())
    present = names & live_names
    if rebind_intent and present != names:
        raise ValueError("first-launch recovery requires all originally created services")
    if existing_intent is None and present:
        raise ValueError("unowned base model service exists; refusing to change it")
    for name in sorted(present):
        service_name = name.removeprefix("ai-stand_")
        verify_initial_service(inspect_one("service", name), service_name,
                               service_specs[service_name], "ai-stand", nonce)
    with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
        latest_values = [read_protected_json(path) for path in required]
        if latest_values != [config, receipt, profile, pins, budgets, observations, prepared,
                             device_groups, current_devices]:
            raise ValueError("first-launch protected evidence changed before ServiceCreate")
        check_desired_receipt(read_protected_json(receipt_path), config, planned["generation"], int(time.time()))
        validate_initial_budget(initial_state["deployProfile"], budgets, planned,
                                observations, int(time.time()))
        if any(int(time.time()) - row["observedAt"] > 45 for row in device_groups["nodes"].values()):
            raise ValueError("first-launch node device group attestation expired before ServiceCreate")
        if json.loads(catalog_path.read_bytes()) != catalog or active.exists():
            raise ValueError("first-launch policy changed before ServiceCreate")
        if existing_intent is None:
            if active.exists() or read_protected_json(desired_path) != config:
                raise ValueError("first-launch inputs changed before create-only intent")
            if set(docker(["service", "ls", "--format", "{{.Name}}"]).stdout.decode("utf-8").splitlines()) & names:
                raise ValueError("base model service appeared before first-launch intent")
            atomic_private_json(intent_path, expected_intent)
        elif rebind_intent:
            # Renew only volatile evidence after every existing service has
            # been matched to the same nonce and exact freshly rendered spec.
            if read_protected_json(intent_path) != existing_intent:
                raise ValueError("first-launch intent changed during recovery")
            for service_name in service_names:
                verify_initial_service(inspect_one("service", "ai-stand_" + service_name),
                                       service_name, service_specs[service_name], "ai-stand", nonce)
            atomic_private_json(intent_path, expected_intent)
        from runtime_stage import create_service as engine_create_service
        for service_name in service_names:
            name = "ai-stand_" + service_name
            spec = service_specs[service_name]
            current = engine_service_by_name(name)
            if current is None:
                current = create_initial_service(spec, create=engine_create_service,
                                                 inspect=engine_service_by_name)
            verify_initial_service(current, service_name, spec, "ai-stand", nonce)
    for service_name in service_names:
        from first_launch import engine_service_by_name
        service = engine_service_by_name("ai-stand_" + service_name)
        verify_initial_service(service, service_name, service_specs[service_name], "ai-stand", nonce)
        tasks = service.get("UpdateStatus") or {}
        if tasks.get("State") not in {None, "", "completed"}:
            raise ValueError("first model service update is not stable")
    from publish_ready import publish
    with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
        if active.exists() or read_protected_json(desired_path) != config:
            raise ValueError("first-launch inputs changed before readiness publication")
        check_desired_receipt(read_protected_json(receipt_path), config, planned["generation"], int(time.time()))
        if json.loads(catalog_path.read_bytes()) != catalog:
            raise ValueError("pinned artifact catalog changed during first launch")
        result = publish(config, profile, catalog, pins, "ai-stand", None,
                         budgets=budgets, bundle_path=active, apply=True)
        atomic_private_json(intent_path, {**expected_intent, "phase": "published"})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("sync", "prepare", "observe", "stage", "refresh", "refresh-chat",
                                          "promote-chat"))
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--storage", type=Path, required=True)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node", required=True)
    args = parser.parse_args()
    if (not args.repo.is_absolute() or not args.storage.is_absolute()
            or ".." in args.repo.parts or ".." in args.storage.parts
            or not args.installation.replace("-", "").replace("_", "").isalnum()
            or not args.node.replace("-", "").isalnum()):
        parser.error("invalid installation paths or identity")
    state = args.storage / "ai-stand-data/models"
    active = state / "active.json"
    profile, pins, budgets = state / "instances.json", state / "image-pins.json", state / "budgets.json"
    desired, receipt = state / "desired.json", state / "desired-receipt.json"
    # budgets.json is an internal compatibility snapshot only. It carries no
    # deployment limits and is regenerated from an empty policy if absent.
    if state.is_dir() and not budgets.exists():
        from publish_ready import model_lock
        with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
            if not budgets.exists():
                atomic_private_json(budgets, NO_MEMORY_BUDGET)
    if args.mode == "sync":
        settings = state / "authentik-reader.json"
        identity = state / "authentik-identity.json"
        if settings.exists() and not identity.exists():
            command = [sys.executable, str(args.repo / "reconciles/llama-cpp/model-catalog/bootstrap_identity.py"),
                       "--settings", str(settings), "--output", str(identity), "--write"]
            if not run(command, 120):
                print(json.dumps({"job": args.mode, "status": "pending", "reason": "identity_bootstrap_failed"}))
                return 1
        if not all(path.exists() for path in (settings, identity, profile)):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "bootstrap_inputs_unavailable"}))
            return 0
        command = [sys.executable, str(args.repo / "reconciles/llama-cpp/model-catalog/sync_desired.py"), "--settings", str(settings),
                   "--identity", str(identity), "--profile", str(profile), "--output", str(desired), "--receipt", str(receipt)]
        success = run(command, 120)
        print(json.dumps({"job": args.mode, "status": "refreshed" if success else "pending"}))
        return 0 if success else 1
    initial_state = None
    if not active.exists() and args.mode in {"prepare", "observe", "stage"}:
        try:
            initial_state = initialize_first_model_state(
                args.repo, args.installation, args.storage, state, "ai-stand")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            print(json.dumps({"job": args.mode, "status": "pending",
                              "reason": "initial_model_budget_image_or_profile_unverified"}))
            return 1
    if not active.exists() and args.mode not in {"prepare", "observe", "stage"}:
        print(json.dumps({"job": args.mode, "status": "pending", "reason": "active_bundle_unavailable"}))
        return 0
    if args.mode == "refresh-chat":
        candidate = state / "chat-candidate.json"
        required = (candidate, active, desired, profile, pins, budgets)
        if not all(path.exists() for path in required):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "candidate_inputs_unavailable"}))
            return 0
        try:
            from chat_candidate import refresh_candidate, validate_candidate
            from publish_ready import model_lock
            values = [read_protected_json(path) for path in required]
            previous, active_value, config, profile_value, pins_value, budgets_value = values
            from chat_transition import require_no_chat_rollback_marker
            require_no_chat_rollback_marker(state, previous)
            catalog_path = args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
            catalog = json.loads(catalog_path.read_bytes())
            refreshed = refresh_candidate(previous, active_value, config, profile_value, catalog,
                                           pins_value, budgets_value, "ai-stand")
            with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
                # Readiness refresh may legitimately renew only the active
                # lease while probes run. Its applied configuration and
                # source task must still match the candidate at commit.
                current = [read_protected_json(path) for path in required]
                if (current[0] != previous or current[2:] != values[2:]
                        or current[1].get("applied") != active_value.get("applied")
                        or json.loads(catalog_path.read_bytes()) != catalog):
                    raise ValueError("chat candidate inputs changed")
                validate_candidate(previous, current[1], config, profile_value, catalog,
                                   pins_value, budgets_value, stack="ai-stand")
                validate_candidate(refreshed, current[1], config, profile_value, catalog,
                                   pins_value, budgets_value, stack="ai-stand")
                if previous["expiresAt"] <= int(time.time()):
                    raise ValueError("chat candidate expired during refresh")
                atomic_private_json(candidate, refreshed)
            print(json.dumps({"job": args.mode, "status": "refreshed"}))
            return 0
        except (OSError, ValueError, KeyError, TypeError):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "candidate_refresh_failed"}))
            return 1
    if args.mode == "promote-chat":
        candidate = state / "chat-candidate.json"
        required = (candidate, active, desired, receipt, profile, pins, budgets)
        if not all(path.is_file() for path in required):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "candidate_inputs_unavailable"}))
            return 0
        try:
            from chat_transition import promote_chat_bundle
            result = promote_chat_bundle(
                state_root=state, candidate_path=candidate, active_path=active,
                config_path=desired, profile_path=profile, pins_path=pins, budgets_path=budgets,
                receipt_path=receipt,
                catalog_path=args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json",
                stack="ai-stand", docker=os.environ.get("DOCKER_BIN", "docker"))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "promotion_preflight_or_commit_failed"}))
            return 1
        print(json.dumps({"job": args.mode, **result}, sort_keys=True))
        return 0
    if args.mode == "prepare":
        required = [desired, receipt, profile, pins]
        if initial_state is not None:
            required.extend([budgets, state / "observations.json"])
        if not all(path.exists() for path in required):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "preparation_inputs_unavailable"}))
            return 0
        try:
            config, instance_profile, catalog, planned = read_fresh_plan(
                desired, receipt, profile, args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json")
            if active.exists():
                from active_bundle import validate_bundle
                active_value = read_protected_json(active)
                if isinstance(active_value, dict) and active_value.get('applied') == config:
                    active_budgets = read_protected_json(budgets) if budgets.exists() else None
                    validate_bundle(active_value, instance_profile, catalog, read_protected_json(pins), active_budgets)
                    print(json.dumps({"job": args.mode, "status": "unchanged"}))
                    return 0
            if initial_state is not None:
                from first_launch import validate_initial_budget
                validate_initial_budget(initial_state["deployProfile"], read_protected_json(budgets),
                                        planned, read_protected_json(state / "observations.json"), int(time.time()))
        except (OSError, ValueError, KeyError, Pending):
            print(json.dumps({"job": args.mode, "status": "pending",
                              "reason": "desired_configuration_or_initial_capacity_unverified"}))
            return 1
        for instance in sorted({row["instance"] for row in planned["downloads"]}):
            command = [sys.executable, str(args.repo / "reconciles/llama-cpp/model-catalog/prepare_download.py"), "--apply",
                       "--config", str(desired), "--profile", str(profile), "--pins", str(pins),
                       "--storage", str(args.storage), "--instance", instance]
            if not run(command, 86400):
                print(json.dumps({"job": args.mode, "status": "pending", "reason": "node_preparation_failed"}))
                return 1
        try:
            check_desired_receipt(read_protected_json(receipt), config, planned["generation"], int(time.time()))
        except (OSError, ValueError, KeyError, Pending):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "desired_receipt_expired"}))
            return 1
        command = [sys.executable, str(args.repo / "reconciles/llama-cpp/model-catalog/prepare_evidence.py"), "--config", str(desired),
                   "--profile", str(profile), "--pins", str(pins), "--storage", str(args.storage),
                   "--output", str(state / "prepared.json")]
        success = run(command, 21600)
        print(json.dumps({"job": args.mode, "status": "prepared" if success else "pending"}))
        return 0 if success else 1
    if args.mode == "observe":
        # Invalidate any previous counters before attempting a new reading.
        # A failed/unavailable node must never leave an old successful
        # observation reusable until its nominal timeout.
        try:
            atomic_private_json(state / "observations.json", {"version": 1, "nodes": {}, "active": {}})
        except (OSError, ValueError):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "cannot_invalidate_observation"}))
            return 1
        devices = state / "devices.json"
        if not all(path.exists() for path in (profile, pins, budgets, devices)):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "node_profile_unavailable"}))
            return 0
        command = [sys.executable, str(args.repo / "reconciles/llama-cpp/model-catalog/observe_manager.py"),
                   "--profile", str(profile), "--pins", str(pins), "--budgets", str(budgets),
                   "--devices", str(devices), "--output", str(state / "observations.json")]
        if active.exists():
            command.extend(["--active", str(active)])
        else:
            command.extend(["--initial", "--device-groups", str(state / "device-groups.json")])
        success = run(command, 180)
        print(json.dumps({"job": args.mode, "status": "observed" if success else "pending"}))
        return 0 if success else 1
    if args.mode == "refresh":
        embedding_candidate = state / "embedding-candidate.json"
        terminal_state = clear_promoted_embedding_candidate(args.repo, state)
        if terminal_state == "error":
            success = False
        elif terminal_state in {"cleared", "not-terminal", "absent"}:
            command = [sys.executable, str(args.repo / "reconciles/llama-cpp/model-catalog/publish_ready.py"), "--apply",
                       "--profile", str(profile), "--pins", str(pins), "--bundle", str(active)]
            if budgets.exists():
                command.extend(["--budgets", str(budgets)])
            success = run(command, 180)
        elif terminal_state == "not-promoted":
            success = renew_embedding_candidate(args.repo, state)
        else:
            success = False
        print(json.dumps({"job": args.mode, "status": "refreshed" if success else "pending",
                          **({"candidateState": terminal_state} if terminal_state == "not-terminal" else {}),
                          **({} if success else {"reason": "native_attestation_failed"})}))
        return 0 if success else 1
    if args.mode == "stage":
        if active.exists() and (state / "fresh-start.json").exists() and not (state / "adoption-exit.json").exists():
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "initial_launch_confirmation_pending"}))
            return 0
        required = {"config": desired, "desired-receipt": receipt, "profile": profile, "pins": pins,
                    "budgets": budgets, "observations": state / "observations.json",
                    "prepared": state / "prepared.json"}
        if initial_state is None:
            required["active"] = active
        if not all(path.exists() for path in required.values()):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "prerequisites_unavailable"}))
            return 0
        if initial_state is not None:
            try:
                result = run_initial_model_launch(
                    args.repo, args.storage, state, active, desired, receipt, initial_state)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                print(json.dumps({"job": args.mode, "status": "pending",
                                  "reason": "initial_model_create_or_attestation_failed"}))
                return 1
            print(json.dumps({"job": args.mode, **result}, sort_keys=True))
            return 0
        command = [sys.executable, str(args.repo / "reconciles/llama-cpp/model-catalog/runtime_stage.py"), "--apply",
                   "--storage", str(args.storage)]
        try:
            catalog_path = args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
            config_value, instance_profile, catalog, planned = read_fresh_plan(desired, receipt, profile, catalog_path)
            from chat_candidate_retirement import failed_generation_blocked
            if failed_generation_blocked(state, planned["generation"]):
                print(json.dumps({"job": args.mode, "status": "pending",
                                  "reason": "failed_chat_generation_requires_new_desired_generation"}))
                return 1
            active_value = read_protected_json(active)
            embedding_changed = (os.environ.get("AI_STAND_EMBEDDING_CANDIDATE_STAGE", "0") == "1"
                                 and embedding_default_changed(active_value, planned, instance_profile, catalog))
            chat_changed = ((os.environ.get("AI_STAND_CHAT_CANDIDATE_STAGE", "0") == "1" or embedding_changed)
                            and chat_default_changed(active_value, planned, instance_profile, catalog))
            if chat_changed and embedding_changed:
                print(json.dumps({"job": args.mode, "status": "pending", "reason": "multiple_model_candidates_require_separate_cycles"}))
                return 1
            if embedding_changed:
                from embedding_candidate import require_supported_embedding_transition
                try:
                    current = plan(active_value['applied'], instance_profile['instances'], catalog)
                    require_supported_embedding_transition(current, planned, active_value['applied'], config_value, instance_profile)
                except ValueError:
                    print(json.dumps({"job": args.mode, "status": "pending", "reason": "embedding_transition_unsupported"}))
                    return 1
            embedding_candidate_requested = embedding_changed
        except (OSError, ValueError, KeyError, TypeError, Pending, subprocess.SubprocessError):
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "desired_configuration_unverified"}))
            return 1
        if os.environ.get("AI_STAND_CHAT_CANDIDATE_STAGE", "0") == "1":
            try:
                config = read_protected_json(desired)
                instance_profile = read_protected_json(profile)
                catalog = json.loads((args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json").read_bytes())
                planned = plan(config, instance_profile['instances'], catalog)
                if chat_default_changed(read_protected_json(active), planned, instance_profile, catalog):
                    candidate_path = state / "chat-candidate.json"
                    if candidate_path.exists():
                        reusable_chat_candidate(candidate_path, active, desired, profile, pins, budgets,
                                                receipt, args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json")
                        print(json.dumps({"job": args.mode, "status": "candidate_ready"}))
                        return 0
                    command.extend(["--chat-candidate-output", str(candidate_path)])
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                print(json.dumps({"job": args.mode, "status": "pending", "reason": "chat_default_unverified"}))
                return 1
        if embedding_candidate_requested:
            candidate_path = state / "embedding-candidate.json"
            try:
                if candidate_path.exists():
                    terminal_state = clear_promoted_embedding_candidate(args.repo, state)
                    if terminal_state == "cleared":
                        print(json.dumps({"job": args.mode, "status": "candidate_committed_cleaned"}))
                        return 0
                    if terminal_state == "not-terminal":
                        print(json.dumps({"job": args.mode, "status": "candidate_committed_waiting_terminal"}))
                        return 0
                    if terminal_state == "error":
                        raise ValueError("candidate_terminal_state_unavailable")
                    existing = read_protected_json(candidate_path)
                    if embedding_candidate_renewal_due(existing):
                        if not renew_embedding_candidate(args.repo, state):
                            raise ValueError("candidate_lease_renewal_failed")
                    else:
                        reusable_embedding_candidate(candidate_path, active, desired, profile, pins, budgets,
                                                    receipt, args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json")
                        if not publish_embedding_candidate(args.repo, state):
                            raise ValueError("candidate_config_publish_failed")
                    print(json.dumps({"job": args.mode, "status": "candidate_ready"}))
                    return 0
                command.extend(["--embedding-candidate-output", str(candidate_path)])
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                print(json.dumps({"job": args.mode, "status": "pending", "reason": "embedding_candidate_unverified"}))
                return 1
        for key, path in required.items():
            command.extend([f"--{key}", str(path)])
        success = run(command, 3600)
        if success and embedding_candidate_requested:
            success = publish_embedding_candidate(args.repo, state)
        print(json.dumps({"job": args.mode, "status": "finished" if success else "pending",
                          **({} if success else {"reason": "candidate_not_committed"})}))
        return 0 if success else 1
    # Agentgateway owns its routing configuration and observes model state on
    # its own five-minute cycle. This watcher reads that component's published
    # configuration and waits for a withdrawal proof; it never triggers MCP or
    # Agentgateway reconciliation itself.
    deadline = time.monotonic() + 285
    pending = []
    try:
        _tenant_config_path, tenant_settings = tenant_control_config(args.storage)
    except (OSError, ValueError, KeyError, TypeError):
        tenant_settings = None
    failed_candidate_retirement = None
    if tenant_settings is not None:
        try:
            failed_candidate_retirement = prepare_failed_chat_candidate_retirement(
                args.repo, state, active, desired, profile, pins, budgets, args.storage, tenant_settings)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            pending.append("failed-chat-candidate")
    retirements = (sorted(path for path in (state / "retire").glob("chat-*.json")
                          if not path.name.endswith(".ack.json"))
                   if (state / "retire").is_dir() else [])
    if (failed_candidate_retirement is not None
            and failed_candidate_retirement["recordPath"] not in retirements):
        retirements.append(failed_candidate_retirement["recordPath"])
        retirements.sort()
    if retirements:
        if tenant_settings is None:
            print(json.dumps({"job": args.mode, "status": "pending", "reason": "tenant_withdrawal_inputs_unavailable"}))
            return 1
        for record in retirements:
            try:
                value = read_protected_json(record)
            except (OSError, ValueError):
                pending.append(record.name)
                continue
            retirement_action = chat_retirement_action(value)
            if retirement_action == "pending":
                pending.append(record.name)
                continue
            if retirement_action == "finalize":
                continue
            receipt_path = record.with_suffix(".route-withdrawal.json")
            try:
                route_receipt = record_chat_route_withdrawal(
                    args.repo, record, active, profile, pins, receipt_path,
                    args.storage / "agentgateway-data/server/config.yaml",
                    tenant_settings["topology"]["stack"],
                    timeout=min(15, max(0.01, deadline - time.monotonic())))
                if route_receipt["drainUntil"] > int(time.time()):
                    pending.append(record.name)
                    continue
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                pending.append(record.name)
                continue
            storage = args.storage
            authorizer_service = tenant_settings["topology"]["modelAccessAuthorizerService"]
            authorizer_suffix = "_openclaw-model-access-authorizer"
            if not isinstance(authorizer_service, str) or not authorizer_service.endswith(authorizer_suffix):
                pending.append(record.name)
                continue
            control_stack = authorizer_service[:-len(authorizer_suffix)]
            reconcile_service = tenant_settings["topology"].get(
                "openclawReconcileService", tenant_settings["topology"]["stack"] + "_openclaw-reconcile")
            reconcile_suffix = "_openclaw-reconcile"
            if not isinstance(reconcile_service, str) or not reconcile_service.endswith(reconcile_suffix):
                pending.append(record.name)
                continue
            reconcile_stack = reconcile_service[:-len(reconcile_suffix)]
            command = [sys.executable,
                       str(args.repo / "reconciles/llama-cpp/model-catalog/retire_runtime.py"),
                       "--record", str(record), "--ack", str(record.with_suffix(".ack.json")),
                       "--active", str(active), "--profile", str(profile), "--pins", str(pins),
                       "--budgets", str(budgets),
                       "--catalog", str(args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"),
                       "--gateway-config", str(storage / "agentgateway-data/server/config.yaml"),
                       "--manifest", str(tenant_settings["storage"]["manifest"]),
                       "--permissions", str(tenant_settings["storage"]["modelAccessSnapshot"]),
                       "--token-source", str(storage / "_secrets/agentgateway-openwebui-token"),
                       "--withdrawal-receipt", str(receipt_path),
                       "--desired", str(desired),
                       "--stack", tenant_settings["topology"]["stack"],
                       "--control-stack", control_stack,
                       "--reconcile-stack", reconcile_stack,
                       "--tenant-stack", tenant_settings["topology"]["tenantStack"], "--apply"]
            if not run_until(command, 230, deadline):
                pending.append(record.name)
    if failed_candidate_retirement is not None and "failed-chat-candidate" not in pending:
        try:
            if (not failed_candidate_retirement.get("completed")
                    or (state / "chat-candidate.json").exists()):
                candidate_record = read_protected_json(failed_candidate_retirement["recordPath"])
                if candidate_record.get("phase") == "retired":
                    current_desired = read_protected_json(desired)
                    current_profile = read_protected_json(profile)
                    current_catalog = json.loads((args.repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json").read_bytes())
                    generation = plan(current_desired, current_profile["instances"], current_catalog)["generation"]
                    finalize_failed_chat_candidate_retirement(
                        failed_candidate_retirement, state, desired, generation)
                else:
                    pending.append("failed-chat-candidate")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            pending.append("failed-chat-candidate")
    if pending:
        print(json.dumps({"job": args.mode, "status": "pending", "reason": "consumer_withdrawal_not_proven",
                          "records": pending}, sort_keys=True))
        return 1
    print(json.dumps({"job": args.mode, "status": "reconciled",
                      "retirements": len(retirements)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
