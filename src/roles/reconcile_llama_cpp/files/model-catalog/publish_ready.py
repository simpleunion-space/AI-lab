#!/usr/bin/env python3
"""Publish a short lease only after native Swarm task attestation.

Inputs are protected, installation-owned applied configuration and image pins.
This command does not start or update model services. A future model lifecycle
reconciler must stage and verify those services before calling this publisher.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

from desired import instance_generation, plan, read_protected_json
from active_bundle import validate_bundle
from adoption_state import protected_snapshot
from probe_job import assert_current_task, docker, inspect_one, run_probe
from node_identity import node_matches_profile

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from local_model_ready import MAX_LEASE_SECONDS, canonical, validate_ready

ID = re.compile(r"^[a-z0-9]{25}$")
IMAGE = re.compile(r"^sha256:[a-f0-9]{64}$")
STACK = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")


@contextmanager
def model_lock(path, *, wait_seconds=0):
    path = Path(path)
    if type(wait_seconds) not in (int, float) or not 0 <= wait_seconds <= 60:
        raise ValueError("invalid model lock wait")
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("unsafe model lifecycle lock")
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "r+") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("model lifecycle lock must be root-owned 0600")
        deadline = time.monotonic() + wait_seconds
        while True:
            try:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise
                time.sleep(min(0.25, remaining))
        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def current_request(model, profile, pins, stack, budgets):
    instance = model["instance"]
    policy = profile["instances"][instance]
    image_id = pins["instances"].get(instance)
    if not isinstance(image_id, str) or not IMAGE.fullmatch(image_id):
        raise ValueError("model image ID is not pinned for its instance")
    instance_gen = instance_generation(model, policy, image_id, budgets.get("instances", {}).get(instance))
    candidate = f"{policy['service']}-{instance_gen[:12]}"
    candidate_name = f"{stack}_{candidate}"
    candidate_exists = docker(["service", "inspect", candidate_name], allow_failure=True).returncode == 0
    route_service = candidate if candidate_exists else policy["service"]
    service_name = f"{stack}_{route_service}"
    service = inspect_one("service", service_name)
    service_id = service.get("ID")
    if (not isinstance(service_id, str) or not ID.fullmatch(service_id)
            or (service.get("Spec") or {}).get("Name") != service_name
            or ((service.get("Spec") or {}).get("Mode") or {}).get("Replicated", {}).get("Replicas") != 1):
        raise ValueError("model service is absent, ambiguous or not a single replica")
    labels = (service.get("Spec") or {}).get("Labels") or {}
    if candidate_exists:
        if (labels.get("ai-stand.model-managed") != "true"
                or labels.get("ai-stand.model-instance") != instance
                or labels.get("ai-stand.model-instance-generation") != instance_gen):
            raise ValueError("candidate model service ownership or generation differs")
    elif labels.get("com.docker.stack.namespace") != stack:
        raise ValueError("baseline model service is not owned by the expected stack")
    task_ids = docker(["service", "ps", "--no-trunc", "--quiet", "--filter", "desired-state=running",
                       service_id]).stdout.decode("ascii").split()
    if len(task_ids) != 1 or not ID.fullmatch(task_ids[0]):
        raise ValueError("model service does not have exactly one desired running task")
    task = inspect_one("task", task_ids[0])
    node_id = task.get("NodeID")
    if not isinstance(node_id, str) or not ID.fullmatch(node_id):
        raise ValueError("model task has no valid node ID")
    node = inspect_one("node", node_id)
    if not node_matches_profile(node, policy["node"]):
        raise ValueError("model task is on a node outside its installation profile")
    container_id = ((task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID")
    context = model["context"]
    request = {
        "version": 1, "instance": instance, "instanceGeneration": instance_gen,
        "routeService": route_service, "serviceId": service_id, "taskId": task_ids[0],
        "nodeId": node_id, "containerId": container_id, "imageId": image_id,
        "id": model["id"], "upstreamId": model["artifact"], "modelPath": model["path"],
        "modelSha256": model["sha256"], "quantization": model["quantization"],
        "role": model["role"], "contextWindow": context,
        "maxTokens": 1 if model["role"] == "embedding" else min(32768, max(1, context // 4)),
        "parallel": model.get("parallel", 1), "batchSize": model.get("batch_size", 512),
        "requireNoNewPrivileges": candidate_exists,
        "dataRoot": policy["dataRoot"],
    }
    mounts = ((((service.get("Spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Mounts") or [])
    states = [mount.get("Source") for mount in mounts if mount.get("Target") == "/state"]
    isolated = str(Path(policy["dataRoot"]) / "generations" / instance_gen / "state")
    if candidate_exists and states == [isolated]:
        request["stateRoot"] = isolated
    assert_current_task(request)
    return request


def atomic_private_json(path, value, *, expected_bytes=None):
    path = Path(path)
    directory = path.parent
    if (not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents))
            or not directory.is_dir()):
        raise ValueError("readiness target directory is missing or unsafe")
    info = directory.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("readiness target directory must be root-owned 0700")
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("existing readiness target must be root-owned 0600")
    descriptor, temporary = tempfile.mkstemp(prefix=".ready-", dir=directory)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(canonical(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        if expected_bytes is not None and protected_snapshot(path) != expected_bytes:
            raise ValueError("protected readiness target changed before publication")
        os.replace(temporary, path)
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def publish(config, profile, catalog, pins, stack, ready_path, *, budgets=None, bundle_path=None,
            apply=False, verify=False, adoption_refresh=False, expected_bundle_bytes=None,
            expected_inputs=None, expected_catalog_path=None, expected_catalog_bytes=None):
    if apply and verify:
        raise ValueError("cannot publish and verify simultaneously")
    if adoption_refresh and (not apply or verify or not bundle_path or expected_bundle_bytes is None
                             or Path(bundle_path).name != "active.json"):
        raise ValueError("adoption refresh requires an existing active bundle and apply mode")
    if (not isinstance(profile, dict) or set(profile) != {"version", "instances"}
            or type(profile.get("version")) is not int or profile["version"] != 1):
        raise ValueError("invalid installation instance profile")
    if (not isinstance(pins, dict) or set(pins) != {"version", "probeImageId", "instances"}
            or type(pins.get("version")) is not int or pins["version"] != 1
            or not isinstance(pins.get("probeImageId"), str) or not IMAGE.fullmatch(pins["probeImageId"])
            or not isinstance(pins.get("instances"), dict) or not isinstance(stack, str) or not STACK.fullmatch(stack)):
        raise ValueError("invalid protected model image pins or stack name")
    desired = plan(config, profile["instances"], catalog)
    if budgets is None:
        budgets = {"instances": {}}
    if not isinstance(budgets, dict) or not isinstance(budgets.get("instances"), dict):
        raise ValueError("invalid protected model budgets")
    previous_models = None
    original_expiry = None
    if adoption_refresh:
        try:
            original_bundle = json.loads(expected_bundle_bytes)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise ValueError("active model bundle is invalid") from error
        initial_now = int(time.time())
        validate_bundle(original_bundle, profile, catalog, pins, budgets, initial_now)
        if original_bundle["applied"] != config:
            raise ValueError("active model bundle changed before adoption refresh")
        previous_models = sorted(original_bundle["ready"]["models"], key=lambda item: item["instance"])
        original_expiry = original_bundle["ready"]["expiresAt"]
    requests = [current_request(model, profile, pins, stack, budgets) for model in desired["inference"]]
    if not requests:
        raise ValueError("no applied model can be published as ready")
    if not apply and not verify:
        return {"version": 1, "generation": desired["generation"],
                "instances": [item["instance"] for item in requests], "action": "probe-only"}
    started = time.monotonic()
    attested = []
    for request in requests:
        remaining = int(60 - (time.monotonic() - started))
        if remaining < 10:
            raise ValueError("native readiness attestation exceeded its bounded window")
        attested.append(run_probe(request, pins["probeImageId"], timeout=min(remaining, 120)))
    for request in requests:
        assert_current_task(request)
    if time.monotonic() - started > 60:
        raise ValueError("native readiness attestation exceeded its bounded window")
    now = int(time.time())
    ready = {"version": 1, "generation": desired["generation"], "generatedAt": now,
             "expiresAt": now + MAX_LEASE_SECONDS, "models": attested}
    validate_ready(ready, profile, desired["generation"], now)
    if adoption_refresh:
        commit_now = int(time.time())
        if original_expiry <= commit_now:
            raise ValueError("adopted readiness lease expired during native attestation")
        if sorted(attested, key=lambda item: item["instance"]) != previous_models:
            raise ValueError("adopted model task or immutable identity changed")
        if protected_snapshot(bundle_path) != expected_bundle_bytes:
            raise ValueError("active model bundle changed during adoption refresh")
        current_bundle = json.loads(expected_bundle_bytes)
        validate_bundle(current_bundle, profile, catalog, pins, budgets, commit_now)
        if expected_inputs:
            for path, expected in expected_inputs.items():
                if protected_snapshot(path) != expected:
                    raise ValueError("protected adoption inputs changed during native attestation")
        if (expected_catalog_bytes is not None and expected_catalog_path is not None
                and Path(expected_catalog_path).read_bytes() != expected_catalog_bytes):
            raise ValueError("pinned model catalog changed during native attestation")
    if verify:
        if bundle_path:
            bundle = read_protected_json(bundle_path)
            validate_bundle(bundle, profile, catalog, pins, budgets, now)
            if bundle["applied"] != config:
                raise ValueError("active bundle differs from the requested applied configuration")
            current = bundle["ready"]
        else:
            current = read_protected_json(ready_path)
            validate_ready(current, profile, desired["generation"], now)
        if sorted(current["models"], key=lambda item: item["instance"]) != sorted(attested, key=lambda item: item["instance"]):
            raise ValueError("ready inventory differs from currently attested native tasks")
        return {"version": 1, "generation": desired["generation"], "count": len(attested),
                "expiresAt": current["expiresAt"], "action": "verified"}
    if bundle_path:
        bundle = {"version": 1, "applied": config, "ready": ready}
        validate_bundle(bundle, profile, catalog, pins, budgets, now)
        atomic_private_json(bundle_path, bundle,
                            expected_bytes=expected_bundle_bytes if adoption_refresh else None)
    else:
        atomic_private_json(ready_path, ready)
    return {"version": 1, "generation": desired["generation"], "count": len(attested),
            "expiresAt": ready["expiresAt"], "action": "published"}


def verify_desired_generation(applied_config, desired_config, profile, catalog):
    """Require protected desired settings to describe the currently applied bundle."""
    if not isinstance(profile, dict) or not isinstance(profile.get("instances"), dict):
        raise ValueError("installation model profile is invalid")
    applied = plan(applied_config, profile["instances"], catalog)
    desired = plan(desired_config, profile["instances"], catalog)
    if applied["generation"] != desired["generation"]:
        raise ValueError("active model bundle differs from protected desired generation")
    return desired["generation"]


def run_action(args):
    """Read the applied generation under the same lock as its publication.

    A refresh which reads the old bundle before waiting for a concurrent
    stage must not republish that old generation after the stage commits.
    """
    def execute():
        adoption_refresh = bool(getattr(args, "adoption_refresh", False))
        if adoption_refresh and (args.plan or not args.apply or args.verify):
            raise ValueError("adoption refresh cannot run in plan or verify mode")
        expected_bundle_bytes = None
        expected_inputs = None
        expected_catalog_path = None
        expected_catalog_bytes = None
        if adoption_refresh:
            if not args.apply or args.verify or not args.bundle or args.config:
                raise ValueError("adoption refresh only accepts an active bundle in apply mode")
            expected_bundle_bytes = protected_snapshot(args.bundle)
            try:
                config = json.loads(expected_bundle_bytes).get("applied")
            except (UnicodeError, json.JSONDecodeError) as error:
                raise ValueError("active bundle is invalid") from error
            if not isinstance(config, dict):
                raise ValueError("active bundle has no applied configuration")
            expected_inputs = {}
            for path in (args.profile, args.pins, args.budgets):
                if path is not None:
                    expected_inputs[path] = protected_snapshot(path)
            profile = json.loads(expected_inputs[args.profile])
            pins = json.loads(expected_inputs[args.pins])
            budgets = json.loads(expected_inputs[args.budgets]) if args.budgets else None
            expected_catalog_bytes = args.catalog.read_bytes()
            expected_catalog_path = args.catalog
            catalog = json.loads(expected_catalog_bytes)
        elif args.config:
            config = read_protected_json(args.config)
        elif args.bundle and (args.verify or args.apply):
            config = read_protected_json(args.bundle).get("applied")
            if not isinstance(config, dict):
                raise ValueError("active bundle has no applied configuration")
        else:
            raise ValueError("protected applied model configuration is required")
        if not adoption_refresh:
            profile, pins = read_protected_json(args.profile), read_protected_json(args.pins)
            catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
            budgets = read_protected_json(args.budgets) if args.budgets else None
        if getattr(args, "desired", None):
            desired_config = read_protected_json(args.desired)
            verify_desired_generation(config, desired_config, profile, catalog)
        return publish(config, profile, catalog, pins, args.stack, args.ready,
                       budgets=budgets, bundle_path=args.bundle, apply=args.apply, verify=args.verify,
                       adoption_refresh=adoption_refresh, expected_bundle_bytes=expected_bundle_bytes,
                       expected_inputs=expected_inputs, expected_catalog_path=expected_catalog_path,
                       expected_catalog_bytes=expected_catalog_bytes)

    if args.plan:
        return execute()
    # A read-only deployment verification can coincide with the short model
    # reconciliation jobs. Wait for their lock instead of failing immediately.
    with model_lock(args.lock, wait_seconds=45 if args.verify else 0):
        return execute()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="protected applied model config, never raw desired state")
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--budgets", type=Path)
    parser.add_argument("--desired", type=Path,
                        help="protected desired configuration that must match the active bundle")
    parser.add_argument("--stack", default="ai-stand")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--ready", type=Path, help="legacy standalone readiness output")
    target.add_argument("--bundle", type=Path, help="atomic applied + readiness bundle")
    parser.add_argument("--lock", type=Path, default=Path("/run/lock/ai-stand-local-models.lock"))
    parser.add_argument("--adoption-refresh", action="store_true",
                        help="renew only a fresh, exactly matching adopted active bundle")
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--plan", action="store_true")
    actions.add_argument("--apply", action="store_true")
    actions.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    try:
        if args.adoption_refresh and (not args.apply or not args.bundle or args.config):
            raise ValueError("--adoption-refresh requires --apply and --bundle, without --config")
        result = run_action(args)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(f"local model readiness publication failed: {type(error).__name__}: {error}") from None


if __name__ == "__main__":
    main()
