#!/usr/bin/env python3
"""Stage isolated model candidates and commit one atomic verified bundle.

This is deliberately not connected to periodic production reconcile.  It
requires protected applied state, node observations and preparation receipts;
it never replaces or deletes a previous runtime as part of candidate rollout.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import time

from active_bundle import validate_bundle
from desired import NO_MEMORY_BUDGET, admission_plan, instance_generation, plan, read_protected_json
from probe_job import assert_current_task, docker, inspect_one, run_probe
from publish_ready import atomic_private_json, current_request, model_lock
from node_identity import model_placement_constraint

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from local_model_ready import MAX_LEASE_SECONDS, canonical


class Pending(RuntimeError):
    """A prerequisite is absent; no model service has been changed."""


def check_desired_receipt(receipt, config, desired_generation, now):
    fields = {"version", "generation", "configSha256", "generatedAt", "expiresAt"}
    if (not isinstance(receipt, dict) or set(receipt) != fields or type(receipt["version"]) is not int
            or receipt["version"] != 1 or receipt["generation"] != desired_generation
            or receipt["configSha256"] != hashlib.sha256(canonical(config)).hexdigest()
            or type(receipt["generatedAt"]) is not int or type(receipt["expiresAt"]) is not int
            or receipt["generatedAt"] > now + 10 or receipt["expiresAt"] <= now
            or not 0 < receipt["expiresAt"] - receipt["generatedAt"] <= 300):
        raise Pending("fresh Authentik model configuration receipt is unavailable")


def live_observation_compatible(current, initial, now):
    if (not isinstance(current, dict) or set(current) != {"version", "nodes", "active"}
            or current.get("version") != 1 or not isinstance(current.get("nodes"), dict)
            or not isinstance(current.get("active"), dict) or current["active"] != initial.get("active")
            or set(current["nodes"]) != set(initial.get("nodes", {})) or not current["nodes"]):
        return False
    for value in current["nodes"].values():
        if (not isinstance(value, dict) or type(value.get("observedAt")) is not int
                or not 0 <= now - value["observedAt"] <= 60
                or type(value.get("activeModelBytes")) is not int or value["activeModelBytes"] < 0
                or type(value.get("availableBytes")) is not int or value["availableBytes"] <= 0):
            return False
    return True


class DockerConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/var/run/docker.sock")


def create_service(spec, *, connection_factory=None):
    """Atomically create one Swarm service; Docker rejects name collisions."""
    connection = (connection_factory or (lambda: DockerConnection("localhost", timeout=30)))()
    try:
        connection.request("GET", "/version")
        version_response = connection.getresponse()
        version_body = version_response.read(65537)
        if version_response.status != 200 or len(version_body) > 65536:
            raise ValueError("cannot determine Docker API version")
        api_version = json.loads(version_body).get("ApiVersion")
        if not isinstance(api_version, str) or not re.fullmatch(r"1\.[4-9][0-9]", api_version):
            raise ValueError("Docker API version is unsupported")
        body = canonical(spec)
        connection.request("POST", f"/v{api_version}/services/create", body=body,
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        payload = response.read(1024 * 1024 + 1)
        if response.status != 201 or len(payload) > 1024 * 1024:
            raise ValueError("candidate service creation failed")
        result = json.loads(payload)
        identifier = result.get("ID")
        if not isinstance(identifier, str) or not re.fullmatch(r"[a-z0-9]{25}", identifier):
            raise ValueError("candidate service returned an invalid ID")
        return identifier
    finally:
        connection.close()


def candidate_spec(model, policy, template, network_id, image_id, memory_limit,
                   instance_gen, generation, artifact, auxiliary, stack, nonce, state_root=None):
    """Clone only a trusted same-node model template; reject broader access."""
    spec = copy.deepcopy(template.get("Spec"))
    if not isinstance(spec, dict):
        raise ValueError("model template service is absent")
    task = spec.get("TaskTemplate") or {}
    container = task.get("ContainerSpec") or {}
    privileges = container.get("Privileges") or {}
    if (container.get("User") != "10000:20000" or container.get("ReadOnly") is not True
            or container.get("Secrets") or container.get("Configs")
            or container.get("Command") or container.get("Args") or container.get("CapabilityAdd")
            or set(container.get("CapabilityDrop") or []) not in ({"ALL"}, {"CAP_ALL"})
            or not isinstance(privileges, dict)
            or set(privileges) - {"CredentialSpec", "SELinuxContext", "NoNewPrivileges"}
            or privileges.get("CredentialSpec") is not None or privileges.get("SELinuxContext") is not None
            or type(privileges.get("NoNewPrivileges")) is not bool
            or (spec.get("EndpointSpec") or {}).get("Ports")):
        raise ValueError("model template has unexpected privileges or published ports")
    # Swarm stack deploy ignores security_opt on some releases. Preserve the
    # verified existing task, but explicitly tighten the *new* candidate via
    # the native API; candidate inspection/readiness must still pass.
    privileges["NoNewPrivileges"] = True
    container["Privileges"] = privileges
    networks = task.get("Networks") or spec.get("Networks") or []
    if len(networks) != 1 or networks[0].get("Target") != network_id:
        raise ValueError("model template uses an unexpected network")
    allowed_env = {"HOME", "IM_GID", "IM_TZ", "IM_UID", "TZ", "AI_SUPPLEMENTAL_GIDS",
                   "AMD_VISIBLE_DEVICES", "NVIDIA_VISIBLE_DEVICES", "NVIDIA_DRIVER_CAPABILITIES",
                   "LLAMACPP_ROLE", "LLAMACPP_MODEL_ID", "LLAMACPP_MODEL_PATH", "LLAMACPP_MODEL_SHA256",
                   "LLAMACPP_PROJECTOR_PATH", "LLAMACPP_PROJECTOR_SHA256", "LLAMACPP_REQUIRE_PROJECTOR",
                   "LLAMACPP_MODEL_CATALOG_FINGERPRINT", "LLAMACPP_CONTEXT_LENGTH", "LLAMACPP_REQUIRED_QUANT",
                   "LLAMACPP_PARALLEL", "LLAMACPP_BATCH_SIZE", "LLAMACPP_UBATCH_SIZE", "LLAMACPP_FLASH_ATTN",
                   "LLAMACPP_CACHE_TYPE_K", "LLAMACPP_CACHE_TYPE_V", "LLAMACPP_ACCELERATOR", "LLAMACPP_GPU_LAYERS",
                   "LLAMACPP_REQUIRE_GPU", "LLAMACPP_GFX", "LLAMACPP_MODELS_DIR", "LLAMACPP_STATE_DIR",
                   "LLAMACPP_PORT", "LLAMACPP_POOLING", "LLAMACPP_EMBEDDING_DIMENSIONS",
                   "LLAMACPP_LOAD_WAIT_SECONDS", "LLAMACPP_REQUEST_TIMEOUT"}
    environment = {}
    for entry in container.get("Env") or []:
        if not isinstance(entry, str) or "=" not in entry:
            raise ValueError("model template environment is malformed")
        key, value = entry.split("=", 1)
        if key in environment or key not in allowed_env:
            raise ValueError("model template environment contains unknown or duplicate fields")
        environment[key] = value
    if environment.get("LLAMACPP_ROLE") != model["role"]:
        raise ValueError("model template role is inconsistent")
    expected_model_root = str(Path(policy["dataRoot"]) / "models")
    expected_state_root = str(Path(policy["dataRoot"]) / "state")
    if state_root is not None:
        expected = str(Path(policy["dataRoot"]) / "generations" / instance_gen / "state")
        if state_root != expected:
            raise ValueError("candidate state root differs from instance generation")
        expected_state_root = state_root
    seen = set()
    for mount in container.get("Mounts") or []:
        target = mount.get("Target")
        if target in {"/models", "/state"}:
            if mount.get("Type") != "bind" or target in seen:
                raise ValueError("model template has invalid data mounts")
            mount["Source"] = expected_model_root if target == "/models" else expected_state_root
            mount["ReadOnly"] = target == "/models"
            seen.add(target)
        elif target != "/tmp" or mount.get("Type") != "tmpfs":
            raise ValueError("model template has an unexpected mount")
    if seen != {"/models", "/state"}:
        raise ValueError("model template lacks expected data mounts")
    updates = {
        "LLAMACPP_ROLE": model["role"], "LLAMACPP_MODEL_ID": model["artifact"],
        "LLAMACPP_MODEL_PATH": artifact["path"], "LLAMACPP_MODEL_SHA256": artifact["sha256"],
        "LLAMACPP_REQUIRED_QUANT": model["quantization"], "LLAMACPP_CONTEXT_LENGTH": str(model["context"]),
        "LLAMACPP_PARALLEL": str(model.get("parallel", 1)), "LLAMACPP_BATCH_SIZE": str(model.get("batch_size", 512)),
        "LLAMACPP_MODEL_CATALOG_FINGERPRINT": generation,
        "LLAMACPP_PROJECTOR_PATH": auxiliary.get("path", "") if auxiliary else "",
        "LLAMACPP_PROJECTOR_SHA256": auxiliary.get("sha256", "") if auxiliary else "",
    }
    if model["role"] == "embedding":
        dimensions = {"qwen3-embedding-0.6b": 1024, "qwen3-embedding-4b": 2560, "qwen3-embedding-8b": 4096}
        if model["artifact"] not in dimensions:
            raise Pending("embedding dimensions require a verified model contract")
        updates["LLAMACPP_EMBEDDING_DIMENSIONS"] = str(dimensions[model["artifact"]])
    environment.update(updates)
    container["Env"] = [f"{key}={environment[key]}" for key in sorted(environment)]
    container["Image"] = image_id
    task["ContainerSpec"] = container
    task.setdefault("Placement", {})["Constraints"] = [model_placement_constraint(policy)]
    resources = task.setdefault("Resources", {})
    reservations = resources.get("Reservations") or {}
    if reservations.get("MemoryBytes", 0) > memory_limit:
        raise ValueError("candidate memory limit is below template reservation")
    resources.setdefault("Limits", {})["MemoryBytes"] = memory_limit
    alias = f"{policy['service']}-{instance_gen[:12]}"
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", alias):
        raise ValueError("candidate network alias is invalid")
    task["Networks"] = [{"Target": network_id, "Aliases": [alias]}]
    spec.pop("Networks", None)
    spec["TaskTemplate"] = task
    spec["Name"] = f"{stack}_{alias}"
    spec["Labels"] = {"ai-stand.model-managed": "true", "ai-stand.model-instance": model["instance"],
                      "ai-stand.model-instance-generation": instance_gen, "ai-stand.model-stage-run": nonce}
    spec["Mode"] = {"Replicated": {"Replicas": 1}}
    return spec


def service_by_name(name):
    result = docker(["service", "inspect", name], allow_failure=True)
    if result.returncode:
        if docker(["version", "--format", "{{.Server.Version}}"], allow_failure=True).returncode:
            raise ValueError("cannot inspect candidate while Docker is unavailable")
        return None
    try:
        values = json.loads(result.stdout)
    except (ValueError, UnicodeError) as error:
        raise ValueError("invalid service inspection") from error
    if not isinstance(values, list) or len(values) != 1 or values[0].get("Spec", {}).get("Name") != name:
        raise ValueError("ambiguous service inspection")
    return values[0]


def verify_candidate_spec(identifier, expected):
    """Confirm the daemon kept the privileged boundary and exact model spec."""
    service = inspect_one("service", identifier)
    actual = service.get("Spec") or {}
    if (service.get("ID") != identifier or actual.get("Name") != expected["Name"]
            or actual.get("Labels") != expected["Labels"]
            or (actual.get("EndpointSpec") or {}).get("Ports")):
        raise ValueError("candidate service identity or endpoint changed")
    task, wanted = actual.get("TaskTemplate") or {}, expected["TaskTemplate"]
    container, target = task.get("ContainerSpec") or {}, wanted["ContainerSpec"]
    for key in ("User", "ReadOnly", "Image"):
        if container.get(key) != target.get(key):
            raise ValueError("candidate service privilege or image changed")
    if (container.get("Secrets") or container.get("Configs") or container.get("Command") or container.get("Args")
            or container.get("CapabilityAdd")
            or set(container.get("CapabilityDrop") or []) not in ({"ALL"}, {"CAP_ALL"})
            or (container.get("Privileges") or {}).get("NoNewPrivileges") is not True
            or sorted(container.get("Env") or []) != sorted(target.get("Env") or [])):
        raise ValueError("candidate service security or environment changed")
    def mount_contract(items):
        return sorted((item.get("Target"), item.get("Type"), item.get("Source", ""),
                       bool(item.get("ReadOnly", False))) for item in items)
    if (mount_contract(container.get("Mounts") or []) != mount_contract(target.get("Mounts") or [])
            or (task.get("Placement") or {}).get("Constraints") != wanted["Placement"]["Constraints"]
            or ((task.get("Resources") or {}).get("Limits") or {}).get("MemoryBytes")
                != wanted["Resources"]["Limits"]["MemoryBytes"]):
        raise ValueError("candidate service mounts, placement or memory limit changed")
    networks = task.get("Networks") or actual.get("Networks") or []
    required = wanted["Networks"]
    if (len(networks) != 1 or networks[0].get("Target") != required[0]["Target"]
            or set(networks[0].get("Aliases") or []) != set(required[0]["Aliases"])):
        raise ValueError("candidate service network or alias changed")


def delete_candidate(record, nonce):
    name = record["name"]
    service = service_by_name(name)
    if service is None:
        return
    labels = service.get("Spec", {}).get("Labels") or {}
    if (labels.get("ai-stand.model-managed") != "true" or labels.get("ai-stand.model-stage-run") != nonce
            or labels.get("ai-stand.model-instance") != record["instance"]
            or labels.get("ai-stand.model-instance-generation") != record["generation"]
            or not re.fullmatch(r"[a-z0-9]{25}", str(service.get("ID", "")))
            or (record["id"] is not None and service["ID"] != record["id"])
            or service.get("Spec", {}).get("Name") != name):
        raise ValueError("refusing to remove a foreign candidate")
    docker(["service", "rm", service["ID"]])


def assert_no_candidate_failure(records):
    for record in records:
        service = service_by_name(record["name"])
        if service is None:
            raise ValueError("created candidate service disappeared")
        result = docker(["service", "ps", "--no-trunc", "--quiet", service["ID"]])
        for task_id in result.stdout.decode("ascii").split():
            if not re.fullmatch(r"[a-z0-9]{25}", task_id):
                raise ValueError("candidate has an invalid task ID")
            task = inspect_one("task", task_id)
            if (task.get("Status") or {}).get("State") in {"failed", "rejected", "orphaned"}:
                raise ValueError("candidate task failed or was rejected")


def candidate_may_be_published(active_path, config, embedding_transition, embedding_candidate_output,
                               chat_candidate_output=None):
    """Keep candidates whenever either publication may have reached disk.

    A directory fsync can fail *after* an atomic replace. Embedding staging
    publishes a separate lease and intentionally leaves the active bundle
    unchanged, so checking the bundle alone cannot establish whether its
    candidate has already become visible to a consumer.
    """
    try:
        current = read_protected_json(active_path)
        if current.get("applied") == config:
            return True
    except (OSError, ValueError, json.JSONDecodeError, AttributeError):
        return True
    if embedding_transition or chat_candidate_output is not None:
        candidate_output = embedding_candidate_output if embedding_transition else chat_candidate_output
        if candidate_output is None:
            return True
        try:
            Path(candidate_output).lstat()
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return True
    return False


def stage(config, profile, catalog, pins, budgets, observations, prepared, active, stack, active_path,
          *, apply=False, commit_lock=Path("/run/lock/ai-stand-local-models.lock"),
          recheck_inputs=None, load_timeout=1200, storage=None, embedding_candidate_output=None,
          memory_schema="openclaw-lancedb-v1", chat_candidate_output=None, unchanged_only=False):
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", stack):
        raise ValueError("invalid stack name")
    current, _ = validate_bundle(active, profile, catalog, pins, budgets)
    desired = plan(config, profile["instances"], catalog)
    # A release probe is allowed to invoke the normal apply path only when
    # its complete normalized plan is identical. This gate precedes every
    # candidate, runtime and index mutation in this function.
    if unchanged_only and (not apply or current != desired
                           or chat_candidate_output is not None or embedding_candidate_output is not None):
        raise Pending("release probe requires an unchanged complete model plan")
    old_chat_default = next((item["id"] for item in current["inference"]
                             if item["role"] == "chat" and item.get("default") is True), None)
    new_chat_default = next((item["id"] for item in desired["inference"]
                             if item["role"] == "chat" and item.get("default") is True), None)
    chat_transition = old_chat_default != new_chat_default
    if chat_transition and chat_candidate_output is None:
        # The existing per-tenant controller still pins gateway.chatModelId.
        # Publishing routes first would remove its live default; the guarded
        # owner/config transition must be integrated before accepting it.
        raise Pending("default chat change requires a verified OpenClaw gateway pin transition")
    if chat_transition:
        if embedding_candidate_output is not None:
            raise Pending("chat and embedding candidates must be prepared separately")
        if storage is None:
            raise Pending("chat candidate requires isolated generation-specific runtime state")
        if chat_candidate_output.exists():
            raise Pending("existing chat candidate requires explicit verified recovery")
        from chat_candidate import _transition
        _transition(active, config, profile, catalog, pins, budgets, int(time.time()))
    elif chat_candidate_output is not None:
        raise Pending("chat candidate requires a default chat replacement")
    # A periodic reconcile commonly runs after the node-local artifact receipt
    # has expired. If the complete normalized active and desired bundles are
    # identical, there is nothing to prepare or start. Return before the
    # preparation-proof gate; changed plans still require a fresh proof below.
    if (apply and not unchanged_only and current == desired
            and chat_candidate_output is None and embedding_candidate_output is None):
        return {"version": 1, "generation": desired["generation"], "action": "unchanged"}
    if not unchanged_only:
        # Preparation receipts gate starting or changing a runtime. The
        # unchanged-only path starts no candidate and changes no model; its
        # caller separately proves exact active/desired state and probes each
        # running model before and after the reconcile-source transition.
        if (not isinstance(prepared, dict) or set(prepared) != {"version", "generation", "generatedAt", "expiresAt", "instances"}
                or prepared.get("version") != 1 or prepared.get("generation") != desired["generation"]
                or type(prepared.get("generatedAt")) is not int or type(prepared.get("expiresAt")) is not int
                or not prepared["generatedAt"] <= int(time.time()) < prepared["expiresAt"]
                or prepared["expiresAt"] - prepared["generatedAt"] > 3600
                or not isinstance(prepared.get("instances"), dict)):
            raise Pending("protected node-local preparation proof is unavailable")
        required_by_instance = {}
        for entry in desired["downloads"]:
            required_by_instance.setdefault(entry["instance"], set()).update(
                [entry["artifact"]["sha256"], *[item["sha256"] for item in entry["auxiliaryArtifacts"]]])
        for instance, checksums in required_by_instance.items():
            evidence = prepared["instances"].get(instance)
            if (not isinstance(evidence, dict) or set(evidence) != {"node", "taskId", "artifacts"}
                    or evidence.get("node") != profile["instances"][instance]["node"]
                    or not re.fullmatch(r"[a-z0-9]{25}", str(evidence.get("taskId", "")))
                    or evidence.get("artifacts") != sorted(checksums)):
                raise Pending(f"instance {instance} lacks exact node-local artifact verification")
    # Existing tenant index migration is a separate mandatory gate. No global
    # embedding switch is attempted here without owner-bound receipts.
    previous_embedding = {item["instance"]: item for item in current["inference"] if item["role"] == "embedding"}
    next_embedding = {item["instance"]: item for item in desired["inference"] if item["role"] == "embedding"}
    # Adding/removing an unused embedding instance does not switch memory.
    # Only a change to the default embedding requires tenant index migration.
    previous_default = next((item for item in previous_embedding.values() if item.get("default") is True), None)
    next_default = next((item for item in next_embedding.values() if item.get("default") is True), None)
    embedding_transition = previous_default != next_default
    if embedding_transition:
        from embedding_candidate import require_supported_embedding_transition
        try:
            require_supported_embedding_transition(current, desired, active['applied'], config, profile)
        except ValueError as error:
            raise Pending(str(error)) from None
        if embedding_candidate_output is None:
            raise Pending("owner-bound embedding index migration is not yet verified")
        if (memory_schema != "openclaw-lancedb-v1" or len(previous_embedding) != 1 or len(next_embedding) != 1
                or set(previous_embedding) != set(next_embedding)
                or [x for x in current["inference"] if x["role"] == "chat"]
                   != [x for x in desired["inference"] if x["role"] == "chat"]):
            raise Pending("candidate snapshot requires one isolated embedding replacement and unchanged chat")
        if embedding_candidate_output.exists():
            raise Pending("existing embedding candidate requires explicit verified recovery")
    previous = {entry["instance"]: entry for entry in current["inference"]}
    states = admission_plan(desired, budgets, observations, int(time.time()))
    changes = []
    for model in desired["inference"]:
        instance = model["instance"]
        policy = profile["instances"][instance]
        image = pins["instances"].get(instance)
        limit = budgets["instances"].get(instance)
        generation = instance_generation(model, policy, image, limit)
        old = previous.get(instance)
        old_generation = instance_generation(old, policy, image, limit) if old is not None else None
        if generation == old_generation:
            continue
        if old is not None and storage is None:
            raise Pending("same-instance update requires isolated generation-specific runtime state")
        if states.get(instance) != "candidate_admissible":
            raise Pending(f"instance {instance} is {states.get(instance, 'pending')}")
        entries = [item for item in desired["downloads"] if item["instance"] == instance
                   and item["artifact"]["model"] == model["artifact"]
                   and item["artifact"]["quantization"] == model["quantization"]]
        if len(entries) != 1:
            raise ValueError("candidate artifact binding is ambiguous")
        changes.append((model, policy, image, limit, generation, entries[0]))
    if not apply:
        return {"version": 1, "generation": desired["generation"], "action": "plan",
                "candidates": [item[0]["instance"] for item in changes]}
    if not changes and desired["generation"] == current["generation"]:
        return {"version": 1, "generation": desired["generation"], "action": "unchanged"}
    if recheck_inputs is None:
        raise ValueError("candidate activation requires protected input recheck")
    if type(load_timeout) is not int or not 30 <= load_timeout <= 3600:
        raise ValueError("invalid candidate readiness timeout")

    # Existing network and templates are verified before any creation. Only
    # same-node, same-role templates may supply GPU/device/runtime settings.
    network = inspect_one("network", f"{stack}_ai-models-backend") if changes else None
    network_id = (network.get("ID") or network.get("Id")) if network else None
    if changes and (network.get("Scope") != "swarm" or not network_id):
        raise ValueError("model backend is not the approved Swarm network")
    nonce = secrets.token_hex(12)
    created = []
    committed = False
    previous_hash = hashlib.sha256(canonical(active["applied"])).hexdigest()
    try:
        for model, policy, image, limit, generation, selected in changes:
            candidates = [(name, value) for name, value in profile["instances"].items()
                          if value.get("node") == policy["node"] and value.get("role") == model["role"]
                          and name in previous]
            active_ready = {item["instance"]: item for item in active["ready"]["models"]}
            template = None
            for source_name, source in candidates:
                binding = active_ready.get(source_name)
                if not binding:
                    continue
                source_request = current_request(previous[source_name], profile, pins, stack, budgets)
                if any(source_request.get(key) != binding.get(key) for key in
                       ("serviceId", "taskId", "imageId", "routeService", "instanceGeneration")):
                    raise ValueError("model template differs from protected active receipt")
                if run_probe(source_request, pins["probeImageId"], timeout=60) != binding:
                    raise ValueError("model template native proof differs from active receipt")
                candidate_template = inspect_one("service", binding["serviceId"])
                if (candidate_template.get("ID") != binding["serviceId"]
                        or candidate_template.get("Spec", {}).get("Name") != f"{stack}_{binding['routeService']}"):
                    raise ValueError("model template service ID or name changed")
                template = candidate_template
                break
            if template is None:
                raise Pending(f"no same-node {model['role']} runtime template")
            isolated_state = None
            if model["instance"] in previous:
                from candidate_state_job import provision
                state_request = {"version": 1, "nodeId": source_request["nodeId"],
                                 "root": policy["dataRoot"], "instanceGeneration": generation}
                isolated_state = provision(state_request, storage, pins["probeImageId"])["stateRoot"]
                # A changed active task may not be used as template after the
                # node-local state job returns.
                assert_current_task(source_request)
            spec = candidate_spec(model, policy, template, network_id, image, limit, generation,
                                  desired["generation"], selected["artifact"],
                                  selected["auxiliaryArtifacts"][0] if selected["auxiliaryArtifacts"] else None,
                                  stack, nonce, isolated_state)
            if service_by_name(spec["Name"]) is not None:
                raise Pending("candidate service already exists; resolve ownership before retry")
            # Register the name before create: a lost response must not leave
            # an untracked resource. Cleanup verifies our exact nonce label.
            record = {"name": spec["Name"], "id": None, "instance": model["instance"], "generation": generation}
            created.append(record)
            record["id"] = create_service(spec)
            verify_candidate_spec(record["id"], spec)
        # Keep the short lease on the old bundle refreshing while candidates
        # load: this loop holds only the independent stage lock, not the
        # publisher/commit lock. No desired state is published as ready.
        deadline = time.monotonic() + load_timeout
        transient = ("does not have exactly one desired running task", "not running",
                     "model task has no valid node ID", "model probe job did not succeed",
                     "node-local Docker inspection failed")
        while True:
            try:
                started = time.monotonic()
                requests = [current_request(model, profile, pins, stack, budgets) for model in desired["inference"]]
                attested = []
                for request in requests:
                    remaining = int(60 - (time.monotonic() - started))
                    if remaining < 10:
                        raise ValueError("native readiness attestation exceeded its bounded window")
                    detail = embedding_transition and request["role"] == "embedding"
                    attested.append(run_probe(request, pins["probeImageId"], timeout=min(remaining, 60),
                                              embedding_details=True) if detail else
                                    run_probe(request, pins["probeImageId"], timeout=min(remaining, 60)))
                source_request = None
                source_detail = None
                if embedding_transition:
                    source_model = next(iter(previous_embedding.values()))
                    source_request = current_request(source_model, profile, pins, stack, budgets)
                    remaining = int(60 - (time.monotonic() - started))
                    if remaining < 10:
                        raise ValueError("native readiness attestation exceeded its bounded window")
                    source_detail = run_probe(source_request, pins["probeImageId"], timeout=min(remaining, 60),
                                              embedding_details=True)
                elif chat_transition:
                    source_model = next(item for item in current["inference"]
                                        if item["role"] == "chat" and item.get("default") is True)
                    source_request = current_request(source_model, profile, pins, stack, budgets)
                    remaining = int(60 - (time.monotonic() - started))
                    if remaining < 10:
                        raise ValueError("native readiness attestation exceeded its bounded window")
                    source_detail = run_probe(source_request, pins["probeImageId"], timeout=min(remaining, 60))
                for request in requests:
                    assert_current_task(request)
                if time.monotonic() - started > 60:
                    raise ValueError("native readiness attestation exceeded its bounded window")
                break
            except ValueError as error:
                if time.monotonic() >= deadline or not any(text in str(error) for text in transient):
                    raise
                assert_no_candidate_failure(created)
                time.sleep(10)
        # CAS compares applied state (not a frequently renewed lease), then
        # validates the current lease and writes applied+ready as one file.
        with model_lock(commit_lock):
            from chat_transition import require_no_pending_chat_rollback
            require_no_pending_chat_rollback(Path(active_path).parent)
            if int(time.time()) >= prepared["expiresAt"]:
                raise ValueError("node-local preparation proof expired during staging")
            on_disk = read_protected_json(active_path)
            validate_bundle(on_disk, profile, catalog, pins, budgets)
            if hashlib.sha256(canonical(on_disk["applied"])).hexdigest() != previous_hash:
                raise ValueError("active model configuration changed during staging")
            if not recheck_inputs():
                raise ValueError("desired model inputs changed during staging")
            for request in requests:
                assert_current_task(request)
            now = int(time.time())
            if chat_transition:
                from chat_candidate import validate_candidate
                assert_current_task(source_request)
                target = next(item for item in attested if item["id"] == new_chat_default)
                expiry = min(now + 60, on_disk["ready"]["expiresAt"])
                if expiry <= now:
                    raise ValueError("source readiness expired before chat candidate publication")
                snapshot = {"version": 1, "generatedAt": now, "expiresAt": expiry,
                            "activeGeneration": current["generation"], "desiredGeneration": desired["generation"],
                            "temporaryModelId": "migration/chat-" + target["instanceGeneration"][:24],
                            "source": source_detail, "candidate": target}
                from chat_transition import require_no_chat_rollback_marker
                require_no_chat_rollback_marker(Path(active_path).parent, snapshot)
                validate_candidate(snapshot, on_disk, config, profile, catalog, pins, budgets, now, stack=stack)
                atomic_private_json(chat_candidate_output, snapshot)
                committed = True
                return {"version": 1, "generation": desired["generation"], "action": "chat-candidate-prepared",
                        "expiresAt": expiry}
            if embedding_transition:
                assert_current_task(source_request)
                target_request = next(request for request in requests if request["role"] == "embedding")
                target_detail = next(item for item in attested if item["instance"] == target_request["instance"])
                def binding(request, detail):
                    value = {"modelId": request["upstreamId"], "modelSha256": request["modelSha256"],
                             "dimensions": detail["dimensions"], "runtimeImageId": request["imageId"],
                             "memorySchema": memory_schema}
                    return {**value, "generation": hashlib.sha256(canonical(value)).hexdigest(),
                            "routeService": request["routeService"], "serviceId": request["serviceId"],
                            "taskId": request["taskId"]}
                source_binding, target_binding = binding(source_request, source_detail), binding(target_request, target_detail)
                if source_binding["generation"] == target_binding["generation"]:
                    raise ValueError("embedding candidate has the active index generation")
                target_binding["temporaryModelId"] = "migration/embedding-" + target_binding["generation"][:24]
                candidate_expiry = min(now + 900, on_disk["ready"]["expiresAt"])
                if candidate_expiry <= now:
                    raise ValueError("source readiness expired before candidate publication")
                snapshot = {"version": 1, "generatedAt": now, "expiresAt": candidate_expiry,
                            "activeGeneration": current["generation"], "desiredGeneration": desired["generation"],
                            "source": source_binding, "candidate": target_binding}
                atomic_private_json(embedding_candidate_output, snapshot)
                committed = True  # candidate has an explicit protected lease, active remains unchanged
                return {"version": 1, "generation": desired["generation"], "action": "candidate-prepared",
                        "expiresAt": snapshot["expiresAt"]}
        ready = {"version": 1, "generation": desired["generation"], "generatedAt": now,
                 "expiresAt": now + MAX_LEASE_SECONDS, "models": attested}
        bundle = {"version": 1, "applied": config, "ready": ready}
        validate_bundle(bundle, profile, catalog, pins, budgets, now)
        new_routes = {item["instance"]: item["routeService"] for item in attested}
        retired = []
        for old in on_disk["ready"]["models"]:
            instance = old["instance"]
            if (new_routes.get(instance) != old["routeService"]
                    and old["routeService"] != profile["instances"][instance]["service"]):
                retired.append({key: old[key] for key in
                                ("instance", "instanceGeneration", "routeService", "serviceId", "id")})
        if retired:
            retire_dir = Path(active_path).parent / "retire"
            if retire_dir.is_symlink():
                raise ValueError("unsafe model retirement directory")
            if not retire_dir.exists():
                retire_dir.mkdir(mode=0o700)
            info = retire_dir.stat()
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError("model retirement directory must be root-owned 0700")
            record = {"version": 1, "targetGeneration": desired["generation"],
                      "services": sorted(retired, key=lambda item: item["instance"]),
                      "phase": "awaiting-consumer-withdrawal"}
            retire_path = retire_dir / f"{desired['generation']}.json"
            if retire_path.exists():
                if read_protected_json(retire_path) != record:
                    raise ValueError("conflicting model retirement record")
            else:
                atomic_private_json(retire_path, record)
        atomic_private_json(active_path, bundle)
        committed = True
        return {"version": 1, "generation": desired["generation"], "action": "published",
                "count": len(attested), "expiresAt": ready["expiresAt"]}
    finally:
        if not committed:
            if not candidate_may_be_published(active_path, config, embedding_transition,
                                              embedding_candidate_output, chat_candidate_output):
                for record in reversed(created):
                    delete_candidate(record, nonce)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "profile", "pins", "observations", "prepared", "active"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument('--budgets', type=Path, help='optional legacy model resource limits')
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--storage", type=Path, help="installation storage root for isolated replacement state")
    parser.add_argument("--embedding-candidate-output", type=Path, help="stage candidate without changing default")
    parser.add_argument("--chat-candidate-output", type=Path, help="stage chat candidate without changing default")
    parser.add_argument("--desired-receipt", type=Path, help="fresh protected Authentik model read receipt")
    parser.add_argument("--stack", default="ai-stand")
    parser.add_argument("--lock", type=Path, default=Path("/run/lock/ai-stand-model-stage.lock"))
    parser.add_argument("--commit-lock", type=Path, default=Path("/run/lock/ai-stand-local-models.lock"))
    parser.add_argument("--unchanged-only", action="store_true", help="fenced apply probe; reject any model change")
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--plan", action="store_true")
    actions.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        if args.unchanged_only and (not args.apply or args.chat_candidate_output is not None
                                    or args.embedding_candidate_output is not None):
            raise Pending("unchanged-only requires apply without candidate outputs")
        def inputs():
            return (read_protected_json(args.config), read_protected_json(args.profile),
                    read_protected_json(args.pins),
                    read_protected_json(args.budgets) if args.budgets else copy.deepcopy(NO_MEMORY_BUDGET),
                    read_protected_json(args.observations), read_protected_json(args.prepared),
                    read_protected_json(args.active))
        config, profile, pins, budgets, observations, prepared, active = inputs()
        catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
        if args.apply:
            if not args.desired_receipt:
                raise Pending("fresh Authentik model configuration receipt is required")
            check_desired_receipt(read_protected_json(args.desired_receipt), config,
                                  plan(config, profile["instances"], catalog)["generation"], int(time.time()))
        if args.plan:
            result = stage(config, profile, catalog, pins, budgets, observations, prepared, active, args.stack, args.active,
                           storage=args.storage, embedding_candidate_output=args.embedding_candidate_output,
                           chat_candidate_output=args.chat_candidate_output)
        elif args.unchanged_only:
            # Snapshot all authoritative inputs only after both native locks
            # are held. The called apply path has an independent full-plan
            # gate and therefore cannot create or retire any runtime.
            with model_lock(args.lock), model_lock(args.commit_lock):
                config, profile, pins, budgets, observations, prepared, active = inputs()
                catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
                check_desired_receipt(read_protected_json(args.desired_receipt), config,
                                      plan(config, profile["instances"], catalog)["generation"], int(time.time()))
                result = stage(config, profile, catalog, pins, budgets, observations, prepared, active,
                               args.stack, args.active, apply=True, storage=args.storage, unchanged_only=True)
                if result.get("action") != "unchanged":
                    raise ValueError("unchanged-only returned an unexpected action")
        else:
            with model_lock(args.lock):
                result = stage(config, profile, catalog, pins, budgets, observations, prepared, active,
                               args.stack, args.active, apply=True, commit_lock=args.commit_lock,
                               storage=args.storage,
                               embedding_candidate_output=args.embedding_candidate_output,
                               chat_candidate_output=args.chat_candidate_output,
                               recheck_inputs=lambda: all(read_protected_json(getattr(args, name)) == value
                                   for name, value in (("config", config), ("profile", profile),
                                                       ("pins", pins))) and
                                   (not args.budgets or read_protected_json(args.budgets) == budgets) and
                                   live_observation_compatible(read_protected_json(args.observations), observations,
                                                               int(time.time())) and
                                   not check_desired_receipt(read_protected_json(args.desired_receipt), config,
                                       plan(config, profile["instances"], catalog)["generation"], int(time.time())))
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    except Pending as error:
        print(json.dumps({"status": "pending", "reason": str(error)}, separators=(",", ":")))
        raise SystemExit(2) from None
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"model staging failed: {type(error).__name__}: {error}") from None


if __name__ == "__main__":
    main()
