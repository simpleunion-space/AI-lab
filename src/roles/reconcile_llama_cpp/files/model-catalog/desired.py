#!/usr/bin/env python3
"""Validate the requested local model inventory against an installation profile.

This module is deliberately read-only. Its output describes desired artifacts
and inference instances; it does not assert that an image, GPU, or index is
ready and must not be used as an activation receipt.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

from selection import canonical_hash, one_artifact


IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
RUNTIME_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,159}$")
# Readiness attestations and the node observer use the same 48-character
# ceiling; accepting a longer profile here makes it impossible to activate.
INSTANCE = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.gguf$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
REVISION = re.compile(r"^[a-f0-9]{40}$")
NO_MEMORY_BUDGET = {"version": 1, "nodes": {}, "instances": {}}


def instance_generation(model, policy, image_id, memory_limit):
    """Bind a runtime candidate to its own configuration, not other models."""
    if (not isinstance(model, dict) or not isinstance(policy, dict)
            or not isinstance(image_id, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)
            or (memory_limit is not None and (type(memory_limit) is not int or memory_limit <= 0))):
        raise ValueError("invalid instance generation inputs")
    return canonical_hash({"model": model, "profile": policy, "imageId": image_id,
                           "memoryLimitBytes": memory_limit})


def read_protected_json(path):
    """Read an installation-owned snapshot; never follow a replaced leaf."""
    path = Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("protected model configuration has an unsafe path")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("model configuration must be root-owned 0600")
        if info.st_size > 1024 * 1024:
            raise ValueError("model configuration exceeds one MiB")
        return json.load(stream)


def _object(value, name, fields, required=()):
    if not isinstance(value, dict) or set(value) - set(fields) or set(required) - set(value):
        raise ValueError(f"invalid {name} fields")
    return value


def _identifier(value, name):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value) or ".." in value or "//" in value:
        raise ValueError(f"invalid {name}")
    return value


def _runtime_identifier(value, name):
    # Artifact IDs become LLAMACPP_MODEL_ID. Reject identifiers the pinned
    # runtime cannot launch, while allowing broader public API model IDs.
    if (not isinstance(value, str) or not RUNTIME_IDENTIFIER.fullmatch(value)
            or ".." in value or "//" in value):
        raise ValueError(f"invalid {name} for llama.cpp runtime")
    return value


def _integer(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"invalid {name}")
    return value


def _custom_artifact(entry, role):
    source = _object(entry["source"], "artifact source", {"repo", "revision", "file", "sha256", "size"},
                     {"repo", "revision", "file", "sha256", "size"})
    repo, revision, filename = source["repo"], source["revision"], source["file"]
    if (not isinstance(repo, str) or not REPOSITORY.fullmatch(repo)
            or not isinstance(revision, str) or not REVISION.fullmatch(revision)
            or not isinstance(filename, str) or not FILENAME.fullmatch(filename)
            or not isinstance(source["sha256"], str) or not SHA256.fullmatch(source["sha256"])):
        raise ValueError("custom artifact must have immutable Hugging Face source and checksum")
    _integer(source["size"], "artifact size", 1, 10 * 1024**4)
    url = f"https://huggingface.co/{repo}/resolve/{revision}/{filename}"
    if urlsplit(url).hostname != "huggingface.co":
        raise ValueError("invalid artifact host")
    return {"model": entry["model"], "role": role, "quantization": entry["quantization"],
            "path": f"{repo}/{filename}", "sha256": source["sha256"], "size": source["size"],
            "source": {"type": "huggingface", "repo": repo, "revision": revision,
                       "file": filename, "url": url}}


def plan(config, instances, catalog):
    """Return canonical desired state; instance placement is installation-owned."""
    _object(config, "ai_stand_llama_cpp", {"version", "download", "inference", "reconcile_seconds"},
            {"version", "download", "inference"})
    if type(config["version"]) is not int or config["version"] != 1:
        raise ValueError("unsupported ai_stand_llama_cpp version")
    if "reconcile_seconds" in config:
        _integer(config["reconcile_seconds"], "reconcile interval", 60, 3600)
    if not isinstance(instances, dict) or not instances or len(instances) > 64:
        raise ValueError("installation instance profile is missing or invalid")
    for name, instance in instances.items():
        if not isinstance(name, str) or not INSTANCE.fullmatch(name) or not isinstance(instance, dict):
            raise ValueError("invalid installation instance")
        if instance.get("role") not in {"chat", "embedding"} or not INSTANCE.fullmatch(str(instance.get("node", ""))):
            raise ValueError("instance role or node is invalid")
    if not isinstance(catalog, dict) or catalog.get("version") != 1 or not isinstance(catalog.get("artifacts"), list):
        raise ValueError("invalid pinned catalog")
    downloads, inference = config["download"], config["inference"]
    if not isinstance(downloads, list) or not isinstance(inference, list) or len(downloads) > 256 or len(inference) > 64:
        raise ValueError("download or inference must be bounded arrays")

    selected = {}
    for entry in downloads:
        _object(entry, "download", {"model", "quantization", "instance", "source"},
                {"model", "quantization", "instance"})
        model = _runtime_identifier(entry["model"], "model ID")
        instance = entry["instance"]
        if not isinstance(instance, str) or instance not in instances:
            raise ValueError("download references an undeclared instance")
        quantization = entry["quantization"]
        if not isinstance(quantization, str) or quantization not in {"Q4_K_M", "Q8_0", "F16", "BF16"}:
            raise ValueError("unsupported model quantization")
        role = instances[instance]["role"]
        key = (instance, model, quantization)
        if key in selected:
            raise ValueError("duplicate download")
        matches = [item for item in catalog["artifacts"] if item.get("role") == role
                   and item.get("model") == model and item.get("quantization") == quantization]
        if "source" in entry:
            if matches:
                raise ValueError("custom source cannot replace a pinned artifact")
            artifact = _custom_artifact(entry, role)
        else:
            if len(matches) != 1:
                raise ValueError("missing or ambiguous pinned model artifact")
            one_artifact(catalog, role, model, quantization)
            artifact = matches[0]
        auxiliaries = [item for item in catalog.get("auxiliaryArtifacts", [])
                       if item.get("role") == role and item.get("model") == model]
        if len(auxiliaries) > 1:
            raise ValueError("ambiguous auxiliary artifact")
        if auxiliaries and auxiliaries[0].get("kind") != "projector":
            raise ValueError("unsupported auxiliary artifact")
        if auxiliaries:
            one_artifact(catalog, role, model, kind="projector")
        selected[key] = {"instance": instance, "node": instances[instance]["node"],
                         "role": role, "artifact": artifact, "auxiliaryArtifacts": auxiliaries}

    active = []
    seen_ids, seen_instances = set(), set()
    defaults = {"chat": 0, "embedding": 0}
    for entry in inference:
        _object(entry, "inference", {"id", "artifact", "instance", "quantization", "context", "parallel", "batch_size", "default"},
                {"id", "artifact", "instance", "quantization", "context"})
        public_id = _identifier(entry["id"], "inference ID")
        model = _runtime_identifier(entry["artifact"], "artifact ID")
        instance = entry["instance"]
        # Preserve an already published API ID during migration.  The
        # consumer display name is responsible for adding the local/ label.
        if not isinstance(instance, str) or instance not in instances:
            raise ValueError("inference references an undeclared instance")
        key = (instance, model, entry["quantization"])
        if key not in selected:
            raise ValueError("inference artifact is not selected for download on its instance")
        if public_id in seen_ids or instance in seen_instances:
            raise ValueError("inference ID or instance is repeated")
        seen_ids.add(public_id)
        seen_instances.add(instance)
        role = instances[instance]["role"]
        _integer(entry["context"], "context", 1024, 1_048_576)
        if "parallel" in entry:
            _integer(entry["parallel"], "parallel", 1, 1)
        if "batch_size" in entry:
            _integer(entry["batch_size"], "batch size", 512, entry["context"])
        if "default" in entry and type(entry["default"]) is not bool:
            raise ValueError("default must be boolean")
        defaults[role] += int(entry.get("default", False))
        active.append({**entry, "role": role, "node": instances[instance]["node"],
                       "path": selected[key]["artifact"]["path"], "sha256": selected[key]["artifact"]["sha256"]})
    for role in defaults:
        if defaults[role] > 1 or (any(item["role"] == role for item in active) and defaults[role] != 1):
            raise ValueError(f"exactly one active {role} model must be default")
    result = {"version": 1, "downloads": [selected[key] for key in sorted(selected)],
              "inference": sorted(active, key=lambda item: item["id"]),
              "reconcileSeconds": config.get("reconcile_seconds", 300)}
    result["generation"] = canonical_hash(result)
    return result


def downloads_for_instance(config, profile, catalog, instance, root, node, role):
    """Select only artifacts owned by the exact installation instance."""
    if (not isinstance(profile, dict) or set(profile) != {"version", "instances"}
            or type(profile.get("version")) is not int or profile["version"] != 1
            or not isinstance(profile.get("instances"), dict)):
        raise ValueError("invalid installation model instance profile")
    instances = profile["instances"]
    item = instances.get(instance)
    if not isinstance(item, dict) or item.get("node") != node or item.get("role") != role:
        raise ValueError("instance node or role differs from installation profile")
    expected_root = item.get("dataRoot")
    if (not isinstance(expected_root, str) or not expected_root.startswith("/")
            or Path(expected_root) != Path(root) or ".." in Path(expected_root).parts):
        raise ValueError("model root differs from installation profile")
    desired = plan(config, instances, catalog)
    artifacts = {}
    for download in desired["downloads"]:
        if download["instance"] != instance:
            continue
        for artifact in [download["artifact"], *download["auxiliaryArtifacts"]]:
            path = artifact["path"]
            if path in artifacts and artifacts[path] != artifact:
                raise ValueError("artifact path has conflicting provenance")
            artifacts[path] = artifact
    return desired["generation"], [artifacts[path] for path in sorted(artifacts)]


def admission_plan(desired, budgets, observations, now):
    """Check model-node readiness without performing changes.

    Observations must be obtained by a trusted node-pinned probe, not from
    Authentik or a user. Legacy explicit memory limits remain readable, but a
    deployment without them is admitted from fresh node/GPU evidence and the
    runtime readiness checks; it is not blocked on budgets.json.
    """
    budgets = NO_MEMORY_BUDGET if budgets is None else budgets
    if (not isinstance(desired, dict) or not isinstance(desired.get("inference"), list)
            or not isinstance(budgets, dict) or set(budgets) != {"version", "nodes", "instances"}
            or type(budgets.get("version")) is not int or budgets["version"] != 1
            or not isinstance(budgets.get("nodes"), dict)
            or not isinstance(budgets.get("instances"), dict)):
        raise ValueError("invalid model admission inputs")
    if (not isinstance(observations, dict) or set(observations) != {"version", "nodes", "active"}
            or type(observations.get("version")) is not int or observations["version"] != 1
            or not isinstance(observations.get("nodes"), dict)
            or not isinstance(observations.get("active"), dict) or type(now) is not int):
        raise ValueError("invalid model admission observations")
    admitted = {}
    allocated = {}
    additional = {}
    has_memory_policy = bool(budgets["nodes"] or budgets["instances"])
    # Existing matching instances stay untouched. Process new defaults before
    # optional models, and account for old and candidate generations together.
    entries = sorted(desired["inference"], key=lambda item: (not item.get("default", False), item["id"]))
    for model in entries:
        instance, node = model["instance"], model["node"]
        instance_limit = budgets["instances"].get(instance)
        node_budget = budgets["nodes"].get(node)
        active = observations["active"].get(instance)
        fingerprint = canonical_hash(model)
        if (isinstance(active, dict) and active.get("node") == node
                and active.get("configFingerprint") == fingerprint
                and (not has_memory_policy or (type(instance_limit) is int
                     and active.get("memoryLimitBytes") == instance_limit))):
            admitted[instance] = "unchanged"
            continue
        if has_memory_policy and (type(instance_limit) is not int or instance_limit <= 0 or not isinstance(node_budget, dict)
                or set(node_budget) != {"limitBytes", "hostReserveBytes", "gpuReserveBytes"}
                or type(node_budget.get("limitBytes")) is not int or node_budget["limitBytes"] <= 0
                or type(node_budget.get("hostReserveBytes")) is not int or node_budget["hostReserveBytes"] < 0
                or type(node_budget.get("gpuReserveBytes")) is not int or node_budget["gpuReserveBytes"] < 0):
            admitted[instance] = "pending_missing_budget"
            continue
        observation = observations["nodes"].get(node)
        if (not isinstance(observation, dict)
                or set(observation) != {"observedAt", "availableBytes", "activeModelBytes", "accelerator", "gpuAvailableBytes"}
                or type(observation.get("observedAt")) is not int
                or not 0 <= now - observation["observedAt"] <= 60
                or type(observation.get("availableBytes")) is not int or observation["availableBytes"] < 0
                or type(observation.get("activeModelBytes")) is not int or observation["activeModelBytes"] < 0
                or observation.get("accelerator") not in {"cpu", "amd", "nvidia"}
                or (observation.get("accelerator") != "cpu"
                    and (type(observation.get("gpuAvailableBytes")) is not int or observation["gpuAvailableBytes"] < 0))
                or (observation.get("accelerator") == "cpu" and observation.get("gpuAvailableBytes") is not None)):
            admitted[instance] = "pending_missing_or_stale_node_observation"
            continue
        if node not in allocated:
            allocated[node] = observation["activeModelBytes"]
            additional[node] = 0
        if not has_memory_policy:
            admitted[instance] = "candidate_admissible"
            continue
        if (allocated[node] + instance_limit > node_budget["limitBytes"]
                or observation["availableBytes"] - additional[node] - instance_limit < node_budget["hostReserveBytes"]
                or (observation["accelerator"] != "cpu"
                    and observation["gpuAvailableBytes"] - additional[node] - instance_limit < node_budget["gpuReserveBytes"])):
            admitted[instance] = "pending_insufficient_capacity"
            continue
        allocated[node] += instance_limit
        additional[node] += instance_limit
        admitted[instance] = "candidate_admissible"
    return admitted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--instances", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    args = parser.parse_args()
    value = plan(json.loads(args.config.read_text(encoding="utf-8")),
                 json.loads(args.instances.read_text(encoding="utf-8")),
                 json.loads(args.catalog.read_text(encoding="utf-8")))
    print(json.dumps(value, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
