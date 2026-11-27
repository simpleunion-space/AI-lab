#!/usr/bin/env python3
"""Build a create-only first model deployment from verified Compose inputs."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import urllib.parse

IMAGE_ID = re.compile(r"^sha256:[a-f0-9]{64}$")
REPO_DIGEST = re.compile(r"^([A-Za-z0-9._:/-]+)@sha256:([a-f0-9]{64})$")
NONCE = re.compile(r"^[a-f0-9]{24}$")
NO_MEMORY_BUDGET = {"version": 1, "nodes": {}, "instances": {}}


def validate_budget_schema(profile, budgets):
    """Accept the profile's node/GPU policy without requiring a memory budget."""
    inference = profile.get("inference") if isinstance(profile, dict) else None
    if (not isinstance(inference, dict) or not isinstance(inference.get("instances"), dict)
            or "budgetsMiB" in inference):
        raise ValueError("installation inference profile must declare instances without memory budgets")
    if budgets is None:
        return NO_MEMORY_BUDGET
    if (not isinstance(budgets, dict) or set(budgets) != {"version", "nodes", "instances"}
            or type(budgets.get("version")) is not int or budgets["version"] != 1
            or not isinstance(budgets.get("nodes"), dict)
            or not isinstance(budgets.get("instances"), dict)):
        raise ValueError("first-launch model state is invalid")
    if budgets["nodes"] or budgets["instances"]:
        raise ValueError("memory limits are no longer configured for model runtime")
    return NO_MEMORY_BUDGET


def validate_initial_budget(profile, budgets, desired, observations, now):
    """Validate instance placement and fresh node/GPU evidence before first deploy."""
    budgets = validate_budget_schema(profile, budgets)
    inference = profile["inference"]
    policies = desired.get("inference") if isinstance(desired, dict) else None
    if not isinstance(policies, list) or not policies:
        raise ValueError("first-launch desired model inventory is empty")
    if any(not isinstance(item, dict) for item in policies):
        raise ValueError("first-launch model node inventory is invalid")
    nodes = {item.get("node") for item in policies}
    instances = [item.get("instance") for item in policies]
    if (None in nodes or len(instances) != len(set(instances))
            or any(not isinstance(name, str) or not name for name in instances)):
        raise ValueError("first-launch model node inventory is invalid")
    for item in policies:
        instance = item.get("instance")
        node = item["node"]
        if (not isinstance(instance, str) or instance not in inference["instances"]
                or inference["instances"][instance].get("node") != node):
            raise ValueError("first-launch model instance differs from installation placement")
    from desired import admission_plan
    states = admission_plan(desired, budgets, observations, now)
    if set(states) != {item["instance"] for item in policies} or any(
            state not in {"candidate_admissible", "unchanged"} for state in states.values()):
        raise ValueError("first-launch node/GPU readiness is pending")
    return states


def exact_repo_digest(reference, image_inspect):
    """Bind a mutable profile ref to its unique immutable RepoDigest and image ID."""
    if not isinstance(reference, str) or not reference or "@" in reference:
        raise ValueError("runtime image reference is invalid")
    value = image_inspect(reference)
    if (not isinstance(value, dict) or not IMAGE_ID.fullmatch(str(value.get("Id", "")))
            or not isinstance(value.get("RepoDigests"), list)):
        raise ValueError("runtime image identity is unavailable")
    final_component = reference.rsplit("/", 1)[-1]
    repository = reference[:-len(final_component)] + final_component.split(":", 1)[0]
    matches = sorted({item for item in value["RepoDigests"]
                      if isinstance(item, str) and REPO_DIGEST.fullmatch(item)
                      and REPO_DIGEST.fullmatch(item).group(1) == repository})
    if len(matches) != 1:
        raise ValueError("runtime image lacks one exact immutable RepoDigest")
    return {"reference": matches[0], "imageId": value["Id"]}


def attest_runtime_image(reference, image_inspect, runtime_commit, accelerator, expected_gfx=None):
    """Pin digest, image ID, and build labels from one immutable inspect snapshot."""
    raw = image_inspect(reference)
    image = exact_repo_digest(reference, lambda _reference: raw)
    labels = (raw.get("Config") or {}).get("Labels") or {}
    if labels.get("org.opencontainers.image.revision") != runtime_commit:
        raise ValueError("runtime image source revision differs from the locked build")
    if accelerator == "amd" and (not isinstance(expected_gfx, str)
            or labels.get("org.ai-stand.rocm.gfx") != expected_gfx):
        raise ValueError("runtime image GFX build differs from the selected node")
    return image


def compose_environment(deploy_profile, desired, profile):
    """Create Compose interpolation from the installed policy and Authentik snapshot."""
    if (not isinstance(deploy_profile, dict) or not isinstance(desired, dict)
            or not isinstance(profile, dict) or not isinstance(deploy_profile.get("composeEnvironment"), dict)):
        raise ValueError("first-launch Compose profile is invalid")
    env = {key: str(value) for key, value in deploy_profile["composeEnvironment"].items()
           if isinstance(key, str) and isinstance(value, (str, int, bool))}
    env.update({"COMPOSE_DISABLE_ENV_FILE": "1", "STACK_NAME": str(deploy_profile["stack"]),
                "STORAGE_ROOT": str(deploy_profile["storage"]["root"]),
                "IM_TZ": str(deploy_profile.get("timezone", "UTC")),
                "IM_UID": str(deploy_profile["storage"].get("uid", 10000)),
                "IM_GID": str(deploy_profile["storage"].get("gid", 20000))})
    accelerator = deploy_profile["inference"]["accelerator"]
    if accelerator == "amd":
        env.update({"LLAMACPP_ACCELERATOR": "amd", "LLAMACPP_GPU_LAYERS": "all",
                    "LLAMACPP_REQUIRE_GPU": "1", "LLAMACPP_SUPPLEMENTAL_GIDS": "",
                    "AMD_VISIBLE_DEVICES": "all", "NVIDIA_VISIBLE_DEVICES": "void"})
    elif accelerator == "nvidia":
        env.update({"LLAMACPP_ACCELERATOR": "nvidia", "LLAMACPP_GPU_LAYERS": "all",
                    "LLAMACPP_REQUIRE_GPU": "1", "LLAMACPP_SUPPLEMENTAL_GIDS": "",
                    "AMD_VISIBLE_DEVICES": "", "NVIDIA_VISIBLE_DEVICES": "all",
                    "NVIDIA_DRIVER_CAPABILITIES": "compute,utility"})
    elif accelerator == "cpu":
        env.update({"LLAMACPP_ACCELERATOR": "cpu", "LLAMACPP_GPU_LAYERS": "0",
                    "LLAMACPP_REQUIRE_GPU": "0", "LLAMACPP_SUPPLEMENTAL_GIDS": "",
                    "AMD_VISIBLE_DEVICES": "", "NVIDIA_VISIBLE_DEVICES": "void"})
    else:
        raise ValueError("first-launch accelerator policy is invalid")
    rows = desired.get("inference")
    if not isinstance(rows, list):
        raise ValueError("first-launch desired model inventory is invalid")
    for role in ("chat", "embedding"):
        selected = [row for row in rows if isinstance(row, dict) and row.get("role") == role]
        if not selected:
            continue
        model = selected[0]
        downloads = [item for item in desired.get("downloads", []) if isinstance(item, dict)
                     and item.get("instance") == model.get("instance")
                     and (item.get("artifact") or {}).get("model") == model.get("artifact")]
        if len(downloads) != 1:
            raise ValueError("first-launch Compose artifact selection is ambiguous")
        artifact = downloads[0]["artifact"]
        auxiliary = next((item for item in downloads[0].get("auxiliaryArtifacts", [])
                          if item.get("kind") == "projector"), None)
        prefix = "LLAMACPP_" + role.upper() + "_"
        env.update({prefix + "MODEL_ID": model["artifact"], prefix + "MODEL_PATH": model["path"],
                    prefix + "MODEL_SHA256": model["sha256"], prefix + "QUANTIZATION": model["quantization"],
                    prefix + "CONTEXT_LENGTH": str(model["context"]),
                    prefix + "PROJECTOR_PATH": auxiliary["path"] if auxiliary else "",
                    prefix + "PROJECTOR_SHA256": auxiliary["sha256"] if auxiliary else "",
                    prefix + "DIMENSIONS": str({"qwen3-embedding-0.6b": 1024,
                                                "qwen3-embedding-4b": 2560,
                                                "qwen3-embedding-8b": 4096}.get(model["artifact"], 0))})
    env["LLAMACPP_MODEL_CATALOG_FINGERPRINT"] = desired.get("generation", "")
    return env


def render_compose(repo, deploy_profile, desired, profile, docker_bin="docker", *, runner=subprocess.run):
    """Normalize the canonical Compose file using only installed/desired inputs."""
    compose_path = Path(repo) / "components/llama-cpp/compose.yaml"
    if not compose_path.is_file() or compose_path.is_symlink():
        raise ValueError("canonical llama-cpp Compose file is unavailable")
    env = {key: value for key, value in os.environ.items()
           if key in {"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"}}
    env["PATH"] = os.environ.get("PATH", os.defpath)
    env.update(compose_environment(deploy_profile, desired, profile))
    result = runner([docker_bin, "compose", "--project-name", deploy_profile["stack"],
                     "--file", str(compose_path), "config", "--format", "json"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=30, check=False)
    if result.returncode or len(result.stdout) > 2 * 1024 * 1024:
        raise ValueError("canonical model Compose configuration could not be rendered")
    try:
        value = json.loads(result.stdout)
    except (ValueError, UnicodeError) as error:
        raise ValueError("canonical model Compose output is invalid") from error
    if not isinstance(value, dict):
        raise ValueError("canonical model Compose output is invalid")
    return value


def build_compose(compose, desired, profile, budgets, image_pins, stack, nonce, device_groups):
    """Return a minimal Compose document; no unrelated service can be updated."""
    if (not isinstance(compose, dict) or not isinstance(compose.get("services"), dict)
            or not isinstance(compose.get("networks"), dict)
            or not isinstance(desired, dict) or not isinstance(profile, dict)
            or not isinstance(budgets, dict) or not isinstance(image_pins, dict)
            or not isinstance(device_groups, dict) or set(device_groups) != {"version", "nodes"}
            or device_groups.get("version") != 1 or not isinstance(device_groups.get("nodes"), dict)
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", str(stack))
            or not isinstance(nonce, str) or not NONCE.fullmatch(nonce)):
        raise ValueError("invalid first-launch Compose inputs")
    instances = profile.get("instances")
    inference = desired.get("inference")
    if not isinstance(instances, dict) or not isinstance(inference, list) or not inference:
        raise ValueError("first-launch model inventory is invalid")
    if set(device_groups["nodes"]) != {item.get("node") for item in instances.values() if isinstance(item, dict)}:
        raise ValueError("first-launch node supplementary group inventory differs from the profile")
    if set(image_pins) != {item.get("instance") for item in inference if isinstance(item, dict)}:
        raise ValueError("first-launch image pins do not cover the exact model inventory")
    services = {}
    for model in inference:
        if not isinstance(model, dict) or model.get("role") not in {"chat", "embedding"}:
            raise ValueError("invalid first-launch inference model")
        instance = model.get("instance")
        policy = instances.get(instance)
        node = policy.get("node") if isinstance(policy, dict) else None
        proof = device_groups["nodes"].get(node)
        if (not isinstance(proof, dict) or set(proof) != {"gids", "observedAt", "nodeId", "accelerator", "device", "pci",
                                                          "defaultRuntime", "gpuDevices"}):
            raise ValueError("first-launch node supplementary group proof is unavailable")
        groups = proof["gids"]
        if (not isinstance(groups, list) or groups != sorted(set(groups))
                or any(type(value) is not int or value < 0 for value in groups)):
            raise ValueError("first-launch node supplementary groups are unavailable")
        expected_runtime = {"amd": "amd", "nvidia": "nvidia"}.get(proof.get("accelerator"))
        expected_devices = [] if proof.get("accelerator") == "cpu" else [proof.get("device")]
        if (proof.get("defaultRuntime") not in {"runc", "amd", "nvidia"}
                or (expected_runtime is not None and proof.get("defaultRuntime") != expected_runtime)
                or proof.get("gpuDevices") != expected_devices):
            raise ValueError("first-launch accelerator inventory or default runtime is unverified")
        image = image_pins.get(instance)
        if (not isinstance(policy, dict) or policy.get("role") != model["role"]
                or not isinstance(policy.get("service"), str)
                or not isinstance(policy.get("dataRoot"), str)
                or not isinstance(image, dict) or set(image) != {"reference", "imageId"}
                or not REPO_DIGEST.fullmatch(str(image.get("reference", "")))
                or not IMAGE_ID.fullmatch(str(image.get("imageId", "")))):
            raise ValueError("first-launch instance, mount or immutable image binding is invalid")
        name = policy["service"]
        if name in services:
            raise ValueError("first-launch service names overlap")
        template_name = "llamacpp01" if model["role"] == "chat" else "llamacpp02"
        template = compose["services"].get(template_name)
        if not isinstance(template, dict):
            raise ValueError("verified model Compose template is unavailable")
        service = copy.deepcopy(template)
        if (service.get("user") != "10000:20000" or service.get("read_only") is not True
                or service.get("cap_add") not in (None, [], ())
                or set(service.get("cap_drop") or []) != {"ALL"}
                or service.get("ports") or service.get("secrets") or service.get("configs")):
            raise ValueError("model Compose template is outside the approved privilege boundary")
        service["image"] = image["reference"]
        env = service.get("environment")
        if not isinstance(env, dict):
            raise ValueError("normalized Compose model environment is invalid")
        role = model["role"]
        accelerator = env.get("LLAMACPP_ACCELERATOR")
        if (accelerator == "amd" and not groups or accelerator != "amd" and groups
                or accelerator not in {"amd", "nvidia", "cpu"}):
            raise ValueError("first-launch node supplementary groups do not match accelerator policy")
        env["AI_SUPPLEMENTAL_GIDS"] = ":".join(str(value) for value in groups)
        artifact = model["artifact"]
        required_env = {"LLAMACPP_ROLE": role, "LLAMACPP_MODEL_ID": artifact,
                        "LLAMACPP_MODEL_PATH": model["path"], "LLAMACPP_MODEL_SHA256": model["sha256"],
                        "LLAMACPP_REQUIRED_QUANT": model["quantization"],
                        "LLAMACPP_CONTEXT_LENGTH": str(model["context"]),
                        "LLAMACPP_MODEL_CATALOG_FINGERPRINT": desired["generation"]}
        auxiliary = next((item for item in next((entry for entry in desired.get("downloads", [])
                                                  if entry.get("instance") == instance
                                                  and entry.get("artifact", {}).get("model") == artifact), {})
                          .get("auxiliaryArtifacts", []) if item.get("kind") == "projector"), None)
        required_env["LLAMACPP_PROJECTOR_PATH"] = auxiliary["path"] if auxiliary else ""
        required_env["LLAMACPP_PROJECTOR_SHA256"] = auxiliary["sha256"] if auxiliary else ""
        if role == "embedding":
            dimensions = {"qwen3-embedding-0.6b": 1024, "qwen3-embedding-4b": 2560,
                          "qwen3-embedding-8b": 4096}
            if artifact not in dimensions:
                raise ValueError("first-launch embedding dimensions lack a verified contract")
            required_env["LLAMACPP_EMBEDDING_DIMENSIONS"] = str(dimensions[artifact])
        env.update(required_env)
        mounts = service.get("volumes")
        if not isinstance(mounts, list):
            raise ValueError("normalized Compose model mounts are invalid")
        seen = set()
        for mount in mounts:
            if not isinstance(mount, dict):
                raise ValueError("normalized Compose mount is invalid")
            target = mount.get("target")
            if target in {"/models", "/state"}:
                if mount.get("type") != "bind" or target in seen:
                    raise ValueError("Compose model bind mounts are invalid")
                mount["source"] = str(Path(policy["dataRoot"]) /
                                      ("models" if target == "/models" else "state"))
                if target == "/models":
                    mount["read_only"] = True
                seen.add(target)
            elif target != "/tmp" or mount.get("type") != "tmpfs":
                raise ValueError("Compose model template has an unexpected mount")
        if seen != {"/models", "/state"}:
            raise ValueError("Compose model template lacks exact model mounts")
        networks = service.get("networks")
        if not isinstance(networks, dict) or set(networks) != {"ai-models-backend"}:
            raise ValueError("Compose model template uses unexpected networks")
        networks["ai-models-backend"]["aliases"] = [name]
        deploy = service.get("deploy")
        if not isinstance(deploy, dict) or deploy.get("mode") != "replicated" or deploy.get("replicas") != 1:
            raise ValueError("Compose model service is not a single replica")
        node_id = proof.get("nodeId")
        if not isinstance(node_id, str) or not re.fullmatch(r"[a-z0-9]{25}", node_id):
            raise ValueError("first-launch observed node identity is invalid")
        deploy["placement"] = {"constraints": [f"node.id == {node_id}"]}
        resources = deploy.get("resources")
        if isinstance(resources, dict):
            limits = resources.get("limits")
            if isinstance(limits, dict):
                limits.pop("memory", None)
                if not limits:
                    resources.pop("limits", None)
            if not resources:
                deploy.pop("resources", None)
        instance_limit = None
        labels = deploy.setdefault("labels", {})
        if not isinstance(labels, dict):
            raise ValueError("Compose service labels are invalid")
        from desired import instance_generation
        generation = instance_generation(model, policy, image["imageId"], instance_limit)
        labels.update({"ai-stand.model-managed": "true", "ai-stand.model-instance": instance,
                       "ai-stand.model-instance-generation": generation,
                       "ai-stand.bootstrap-run": nonce})
        services[name] = service
    backend = compose["networks"].get("ai-models-backend")
    if (not isinstance(backend, dict) or backend.get("driver") != "overlay"
            or backend.get("attachable", False) is not False
            or (backend.get("driver_opts") or {}).get("encrypted") != "true"):
        raise ValueError("approved encrypted model backend Compose network is unavailable")
    result = copy.deepcopy(compose)
    result["services"] = services
    result["networks"] = {"ai-models-backend": backend}
    result["name"] = stack
    body = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    return result, hashlib.sha256(body).hexdigest()


def _duration_ns(value):
    if type(value) is int:
        return value
    if not isinstance(value, str):
        raise ValueError("Compose duration is invalid")
    matches = list(re.finditer(r"([0-9]+(?:\.[0-9]+)?)(ns|us|ms|s|m|h)", value))
    if not matches or "".join(match.group(0) for match in matches) != value:
        raise ValueError("Compose duration is invalid")
    scale = {"ns": 1, "us": 1_000, "ms": 1_000_000, "s": 1_000_000_000,
             "m": 60_000_000_000, "h": 3_600_000_000_000}
    return sum(int(float(match.group(1)) * scale[match.group(2)]) for match in matches)


def service_spec_from_compose(name, service, stack, network, node_policy, observed_groups, observed_node_id):
    """Translate the approved minimal Compose service to a native ServiceSpec."""
    allowed = {"image", "user", "cap_add", "cap_drop", "security_opt", "read_only",
               "environment", "volumes", "networks", "stop_grace_period", "healthcheck", "deploy",
               "entrypoint", "command"}
    required = allowed - {"cap_add", "entrypoint", "command"}
    if (not isinstance(service, dict) or not required <= set(service) <= allowed
            or not re.fullmatch(r"llamacpp[0-9]{2}", name)
            or not isinstance(network, dict) or not isinstance(network.get("Id"), str)
            or not re.fullmatch(r"(?:[a-z0-9]{25}|[a-f0-9]{64})", network["Id"])
            or not isinstance(observed_node_id, str) or not re.fullmatch(r"[a-z0-9]{25}", observed_node_id)
            or not isinstance(node_policy, dict) or set(node_policy) != {"accelerator", "device", "pci"}
            or not isinstance(observed_groups, list) or observed_groups != sorted(set(observed_groups))
            or any(type(value) is not int or value < 0 for value in observed_groups)):
        raise ValueError("Compose service or encrypted network identity is incomplete")
    if service.get("entrypoint") is not None or service.get("command") is not None:
        raise ValueError("Compose service command override is not permitted")
    image = service.get("image")
    if not isinstance(image, str) or not REPO_DIGEST.fullmatch(image):
        raise ValueError("first model service image is not immutable")
    if (service.get("user") != "10000:20000" or service.get("read_only") is not True
            or service.get("cap_add") not in (None, []) or set(service.get("cap_drop") or []) != {"ALL"}
            or service.get("security_opt") != ["no-new-privileges:true"]):
        raise ValueError("Compose security boundary cannot be represented exactly")
    environment = service.get("environment")
    if (not isinstance(environment, dict) or not environment
            or any(not isinstance(key, str) or not key or not isinstance(value, str)
                   for key, value in environment.items())):
        raise ValueError("Compose service environment is invalid")
    accelerator = environment.get("LLAMACPP_ACCELERATOR")
    configured_groups = environment.get("AI_SUPPLEMENTAL_GIDS")
    device, pci = node_policy.get("device"), node_policy.get("pci")
    if (accelerator != node_policy.get("accelerator") or accelerator not in {"amd", "nvidia", "cpu"}
            or (accelerator == "cpu" and (device is not None or pci is not None))
            or (accelerator == "amd" and (not isinstance(device, str)
                or not re.fullmatch(r"card[0-9]{1,3}", device)
                or not isinstance(pci, str) or not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", pci)))
            or (accelerator == "nvidia" and (not isinstance(device, str)
                or not re.fullmatch(r"GPU-[0-9a-fA-F-]{16,80}", device) or pci is not None))):
        raise ValueError("Compose accelerator differs from protected node policy")
    groups = [str(value) for value in observed_groups]
    if (configured_groups != ":".join(groups) or (accelerator == "amd" and not groups)
            or (accelerator != "amd" and groups)):
        raise ValueError("supplementary device groups differ from node-bound observation")
    mounts = []
    for mount in service.get("volumes", []):
        if not isinstance(mount, dict) or not isinstance(mount.get("target"), str):
            raise ValueError("Compose mount is invalid")
        target, kind = mount["target"], mount.get("type")
        if kind == "bind":
            source = mount.get("source")
            if not isinstance(source, str) or not source.startswith("/"):
                raise ValueError("Compose bind mount source is invalid")
            api_mount = {"Type": "bind", "Source": source, "Target": target}
            if mount.get("read_only") is True:
                api_mount["ReadOnly"] = True
            mounts.append(api_mount)
        elif kind == "tmpfs" and target == "/tmp":
            options = mount.get("tmpfs") or {}
            size = options.get("size")
            if (set(options) - {"size", "mode"} or type(size) not in (int, str)
                    or not str(size).isdigit() or int(size) <= 0 or type(options.get("mode")) is not int):
                raise ValueError("Compose tmpfs options are invalid")
            mounts.append({"Type": "tmpfs", "Target": target, "TmpfsOptions": {
                "SizeBytes": int(size), "Mode": options["mode"]}})
        else:
            raise ValueError("Compose service has an unsupported mount")
    if len(mounts) != 3 or {item["Target"] for item in mounts} != {"/tmp", "/models", "/state"}:
        raise ValueError("Compose service mount inventory is incomplete")
    attachments = service.get("networks")
    if (not isinstance(attachments, dict) or set(attachments) != {"ai-models-backend"}
            or not isinstance(attachments["ai-models-backend"], dict)):
        raise ValueError("Compose service network attachment is invalid")
    aliases = attachments["ai-models-backend"].get("aliases")
    if aliases != [name]:
        raise ValueError("Compose service network aliases are invalid")
    deploy = service.get("deploy")
    if (not isinstance(deploy, dict) or deploy.get("mode") != "replicated" or deploy.get("replicas") != 1
            or deploy.get("placement", {}).get("constraints") != [f"node.id == {observed_node_id}"]
            or deploy.get("resources") not in (None, {})):
        raise ValueError("Compose deployment policy is incomplete")
    health = service.get("healthcheck")
    if (not isinstance(health, dict) or health.get("test", [None])[0] != "CMD"
            or not isinstance(health.get("test"), list)):
        raise ValueError("Compose runtime healthcheck is unavailable")
    health_spec = {"Test": health["test"]}
    for key, field in (("interval", "Interval"), ("timeout", "Timeout"), ("start_period", "StartPeriod")):
        if key in health:
            health_spec[field] = _duration_ns(health[key])
    if "retries" in health:
        health_spec["Retries"] = health["retries"]
    restart = deploy.get("restart_policy", {})
    if not isinstance(restart, dict) or restart.get("condition") != "any":
        raise ValueError("Compose restart policy is unavailable")
    service_labels = deploy.get("labels")
    if not isinstance(service_labels, dict) or not service_labels:
        raise ValueError("Compose bootstrap ownership labels are unavailable")
    api_mounts = sorted(mounts, key=lambda item: item["Target"])
    service_spec = {
        "Name": stack + "_" + name,
        "Labels": {**service_labels, "com.docker.stack.namespace": stack},
        "TaskTemplate": {
            "ContainerSpec": {
                "Image": image, "User": service["user"], "ReadOnly": True,
                "CapabilityDrop": ["ALL"],
                "Privileges": {"CredentialSpec": None, "SELinuxContext": None, "NoNewPrivileges": True},
                "DNSConfig": {}, "Isolation": "default",
                "Env": sorted(f"{key}={value}" for key, value in environment.items()),
                "Mounts": api_mounts, "Healthcheck": health_spec,
                "StopGracePeriod": _duration_ns(service.get("stop_grace_period", "1m")),
            },
            "RestartPolicy": {"Condition": restart["condition"],
                               "MaxAttempts": 0,
                               **({"Delay": _duration_ns(restart["delay"])} if "delay" in restart else {})},
            "Placement": {"Constraints": deploy["placement"]["constraints"]},
            "Networks": [{"Target": network["Id"], "Aliases": sorted(set(aliases) | {name})}],
            "ForceUpdate": 0, "Runtime": "container",
        },
        "Mode": {"Replicated": {"Replicas": 1}},
    }
    if groups:
        service_spec["TaskTemplate"]["ContainerSpec"]["Groups"] = groups
    for key, target in (("update_config", "UpdateConfig"), ("rollback_config", "RollbackConfig")):
        config = deploy.get(key)
        if config is not None:
            if not isinstance(config, dict):
                raise ValueError("Compose update policy is invalid")
            converted = {}
            for src, dst in (("parallelism", "Parallelism"), ("failure_action", "FailureAction"),
                             ("order", "Order")):
                if src in config:
                    converted[dst] = config[src]
            for src, dst in (("delay", "Delay"), ("monitor", "Monitor")):
                if src in config:
                    converted[dst] = _duration_ns(config[src])
            converted["MaxFailureRatio"] = 0
            if target == "RollbackConfig":
                converted.setdefault("FailureAction", "pause")
            service_spec[target] = converted
    return service_spec


def engine_service_by_name(name, *, connection_factory=None):
    """Inspect one service by exact Engine API name; only HTTP 404 means absent."""
    if connection_factory is None:
        from runtime_stage import DockerConnection
        connection_factory = lambda: DockerConnection("localhost", timeout=30)
    connection = connection_factory()
    try:
        connection.request("GET", "/version")
        version_response = connection.getresponse()
        payload = version_response.read(65537)
        if version_response.status != 200 or len(payload) > 65536:
            raise ValueError("Docker API is unavailable")
        api_version = json.loads(payload).get("ApiVersion")
        if not isinstance(api_version, str) or not re.fullmatch(r"1\.[4-9][0-9]", api_version):
            raise ValueError("Docker API version is unsupported")
        path = f"/v{api_version}/services/{urllib.parse.quote(name, safe='')}"
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read(1024 * 1024 + 1)
        if response.status == 404:
            return None
        if response.status != 200 or len(body) > 1024 * 1024:
            raise ValueError("Docker service inspection failed")
        value = json.loads(body)
        if not isinstance(value, dict) or (value.get("Spec") or {}).get("Name") != name:
            raise ValueError("Docker service inspection identity differs")
        return value
    finally:
        connection.close()


def create_initial_service(spec, *, create, inspect):
    """Use atomic Engine ServiceCreate and recover only an exact prior create."""
    identifier = None
    try:
        identifier = create(spec)
    except (OSError, ValueError, subprocess.SubprocessError):
        # ServiceCreate is create-only. A lost response may be recovered only
        # when inspection returns the exact spec and bootstrap nonce.
        pass
    service = inspect(spec["Name"])
    if service is None:
        raise ValueError("atomic Docker ServiceCreate did not produce a verifiable service")
    if (not re.fullmatch(r"[a-z0-9]{25}", str(service.get("ID", "")))
            or identifier is not None and service.get("ID") != identifier):
        raise ValueError("ServiceCreate returned a different service identity")
    labels = spec.get("Labels") or {}
    stack = labels.get("com.docker.stack.namespace")
    nonce = labels.get("ai-stand.bootstrap-run")
    name = spec["Name"].removeprefix(stack + "_") if isinstance(stack, str) else ""
    verify_initial_service(service, name, spec, stack, nonce)
    return service


def verify_initial_service(service, expected_name, expected, stack, nonce):
    """Verify a native ServiceCreate result before trusting its readiness probe."""
    if (not isinstance(service, dict) or not isinstance(expected, dict)
            or not re.fullmatch(r"[a-z0-9]{25}", str(service.get("ID", "")))
            or service.get("Spec", {}).get("Name") != stack + "_" + expected_name):
        raise ValueError("first model service identity differs")
    spec = copy.deepcopy(service["Spec"])
    expected = copy.deepcopy(expected)
    # Docker may materialize an omitted resource policy as an empty object
    # after task scheduling. No non-empty limit or reservation is ignored.
    for candidate in (spec, expected):
        task = candidate.get("TaskTemplate")
        if isinstance(task, dict) and task.get("Resources") == {}:
            task.pop("Resources")
    wanted_labels = expected.get("Labels") or {}
    if (wanted_labels.get("com.docker.stack.namespace") != stack
            or wanted_labels.get("ai-stand.bootstrap-run") != nonce
            or spec != expected):
        raise ValueError("first model service ownership or exact ServiceSpec differs")


