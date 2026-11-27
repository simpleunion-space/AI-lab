#!/usr/bin/env python3
"""Idempotently bind model profile to attested live baseline, without service updates."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools/authentik"))
from desired import NO_MEMORY_BUDGET, read_protected_json
from generate_authentik_service_seed import current_task, model_block, model_records
from probe_job import docker, inspect_one
from publish_ready import model_lock, publish
from protected_state import ensure_model_state_directory
from seed_node_evidence import protected_bytes, receipt_fields, write_new


def _installation(installation):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,100}", installation):
        raise ValueError("invalid installation name")
    path = ROOT / "deployment.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError("installation profile is missing")
    profile = json.loads(path.read_text(encoding="utf-8"))
    if profile.get("installation") != installation:
        raise ValueError("installation profile mismatch")
    return profile


def profile_storage_root(installation):
    root = Path(_installation(installation)["storage"]["root"])
    if not root.is_absolute() or ".." in root.parts or root == Path("/"):
        raise ValueError("installation storage root is invalid")
    return root


def profile_data(installation):
    inference = _installation(installation)["inference"]
    root = profile_storage_root(installation)
    instances = {}
    for name, spec in inference["instances"].items():
        data = Path(spec["data"])
        if data.is_absolute() or ".." in data.parts:
            raise ValueError("invalid model instance data path")
        instances[name] = dict(role=spec["role"], node=spec["node"], service=spec["service"], dataRoot=str(root / data))
    return {"version": 1, "instances": instances}, NO_MEMORY_BUDGET, {"version": 1, "nodes": inference["nodeDevices"]}


def write_absent(path, value):
    if path.exists():
        if read_protected_json(path) != value:
            raise ValueError("existing model bootstrap state differs from the verified profile")
        return
    write_new(path, value)


def verify_probe_image(stack, image):
    service_name = stack + "_llama-cpp-reconcile"
    service = inspect_one("service", service_name)
    spec = service.get("Spec") or {}
    if (spec.get("Name") != service_name
            or (spec.get("Labels") or {}).get("com.docker.stack.namespace") != stack
            or (spec.get("Labels") or {}).get("ai-stand.reconcile") != "llama-cpp-reconcile"):
        raise ValueError("llama-cpp reconcile service is not owned by the expected stack")
    task = current_task(service)
    local_node = docker(["info", "--format", "{{.Swarm.NodeID}}"]).stdout.decode("ascii").strip()
    if task["nodeId"] != local_node:
        raise ValueError("bootstrap must inspect llama-cpp-reconcile on its own node")
    container = inspect_one("container", task["containerId"])
    labels = (container.get("Config") or {}).get("Labels") or {}
    if (container.get("Image") != image or (container.get("State") or {}).get("Running") is not True
            or labels.get("com.docker.swarm.service.id") != task["serviceId"]
            or labels.get("com.docker.swarm.task.id") != task["taskId"]):
        raise ValueError("probe image is not the active llama-cpp-reconcile image")
    return task


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--evidence", action="append", type=Path, required=True)
    parser.add_argument("--state-directory", type=Path, required=True)
    parser.add_argument("--probe-image-id", required=True)
    parser.add_argument("--stack", default="ai-stand")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", args.probe_image_id):
            raise ValueError("probe image requires immutable ID")
        if inspect_one("image", args.probe_image_id).get("Id") != args.probe_image_id:
            raise ValueError("probe image differs from pinned image")
        reconcile_task = verify_probe_image(args.stack, args.probe_image_id)
        profile, budgets, devices = profile_data(args.installation)
        storage_root = profile_storage_root(args.installation)
        if args.state_directory != storage_root / "ai-stand-data" / "models":
            raise ValueError("model state directory differs from the installation storage root")
        catalog = json.loads((ROOT / "reconciles/llama-cpp/model-catalog/catalog.lock.json").read_bytes())
        receipt_body = protected_bytes(args.receipt)
        receipt = receipt_fields(receipt_body)
        records = model_records(args.evidence, profile, receipt, hashlib.sha256(receipt_body).hexdigest(),
                                args.stack, catalog)
        config = model_block(records, profile, catalog)
        pins = {"version": 1, "probeImageId": args.probe_image_id, "instances": {}}
        for name, policy in profile["instances"].items():
            matching = [r["imageId"] for r in records
                        if profile["instances"][r["instance"]]["node"] == policy["node"] and r["role"] == policy["role"]]
            if len(set(matching)) != 1:
                raise ValueError("instance has no uniquely attested same-node runtime image")
            pins["instances"][name] = matching[0]
        directory = args.state_directory
        if not directory.is_absolute() or any(p.is_symlink() for p in (directory, *directory.parents)):
            raise ValueError("model state directory must be absolute and contain no symlinks")
        if directory.exists() and not directory.is_dir():
            raise ValueError("model state path is not a directory")
        if args.apply:
            with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
                if profile_data(args.installation) != (profile, budgets, devices) or protected_bytes(args.receipt) != receipt_body:
                    raise ValueError("installation profile or active receipt changed")
                if profile_storage_root(args.installation) != storage_root:
                    raise ValueError("installation storage root changed during model bootstrap")
                if verify_probe_image(args.stack, args.probe_image_id) != reconcile_task:
                    raise ValueError("llama-cpp-reconcile task changed during model bootstrap")
                model_records(args.evidence, profile, receipt, hashlib.sha256(receipt_body).hexdigest(), args.stack, catalog)
                if ensure_model_state_directory(storage_root) != directory:
                    raise ValueError("model state directory differs from the protected storage layout")
                files = (("instances.json", profile), ("budgets.json", budgets), ("devices.json", devices), ("image-pins.json", pins))
                # Detect every existing conflict before creating any new file.
                for name, value in files:
                    if (directory / name).exists() and read_protected_json(directory / name) != value:
                        raise ValueError("existing model bootstrap state differs from the verified profile")
                for name, value in files:
                    write_absent(directory / name, value)
                bundle = directory / "active.json"
                if bundle.exists():
                    if read_protected_json(bundle).get("applied") != config:
                        raise ValueError("existing active model configuration differs from attested baseline")
                    # Refresh validates and re-probes the existing bundle.
                    publish(config, profile, catalog, pins, args.stack, None, budgets=budgets,
                            bundle_path=bundle, apply=True)
                else:
                    publish(config, profile, catalog, pins, args.stack, None, budgets=budgets,
                            bundle_path=bundle, apply=True)
        print(json.dumps({"status": "bootstrapped" if args.apply else "planned", "models": len(records)}))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("model bootstrap failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
