#!/usr/bin/env python3
"""Refresh a staged embedding lease only after both live runtimes are proved."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

from active_bundle import validate_bundle
from desired import plan, read_protected_json
from probe_job import assert_current_task, run_probe
from publish_ready import atomic_private_json, current_request, model_lock

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from local_model_ready import canonical


def binding(request, detail):
    value = {"modelId": request["upstreamId"], "modelSha256": request["modelSha256"],
             "dimensions": detail["dimensions"], "runtimeImageId": request["imageId"],
             "memorySchema": "openclaw-lancedb-v1"}
    return {**value, "generation": hashlib.sha256(canonical(value)).hexdigest(),
            "routeService": request["routeService"], "serviceId": request["serviceId"],
            "taskId": request["taskId"]}


def refresh(snapshot, active, config, profile, catalog, pins, budgets, stack, receipt=None):
    fields = {"version", "generatedAt", "expiresAt", "activeGeneration", "desiredGeneration", "source", "candidate"}
    if not isinstance(snapshot, dict) or set(snapshot) != fields or snapshot["version"] != 1:
        raise ValueError("invalid protected embedding candidate")
    applied, _ = validate_bundle(active, profile, catalog, pins, budgets)
    desired = plan(config, profile["instances"], catalog)
    if receipt is not None:
        from runtime_stage import check_desired_receipt
        check_desired_receipt(receipt, config, desired["generation"], int(time.time()))
    from embedding_candidate import validate_candidate
    validate_candidate(snapshot, active, config, profile, catalog, pins, budgets,
                       int(time.time()), allow_expired=True)
    if (snapshot["activeGeneration"] != applied["generation"]
            or snapshot["desiredGeneration"] != desired["generation"]):
        raise ValueError("embedding candidate is bound to another configuration")
    sources = [item for item in applied["inference"] if item["role"] == "embedding"]
    targets = [item for item in desired["inference"] if item["role"] == "embedding"]
    if (len(sources) != 1 or len(targets) != 1 or sources[0]["instance"] != targets[0]["instance"]
            or sources[0] == targets[0]):
        raise ValueError("embedding transition is not a single replacement")
    start = time.monotonic()
    requests = [current_request(model, profile, pins, stack, budgets) for model in (sources[0], targets[0])]
    details = []
    for request in requests:
        remaining = int(60 - (time.monotonic() - start))
        if remaining < 10:
            raise ValueError("embedding attestation exceeded its window")
        details.append(run_probe(request, pins["probeImageId"], timeout=remaining, embedding_details=True))
    source, candidate = (binding(request, detail) for request, detail in zip(requests, details))
    candidate["temporaryModelId"] = "migration/embedding-" + candidate["generation"][:24]
    if source != snapshot["source"] or candidate != snapshot["candidate"] or source["generation"] == candidate["generation"]:
        raise ValueError("embedding runtime or native dimension binding changed")
    for request in requests:
        assert_current_task(request)
    if time.monotonic() - start > 60:
        raise ValueError("embedding attestation exceeded its window")
    now = int(time.time())
    expiry = min(now + 900, active["ready"]["expiresAt"])
    if expiry <= now:
        raise ValueError("source readiness expired before candidate refresh")
    return {**snapshot, "generatedAt": now, "expiresAt": expiry}, requests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "active", "config", "profile", "pins", "budgets", "receipt"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--stack", default="ai-stand")
    args = parser.parse_args()
    try:
        names = ("candidate", "active", "config", "profile", "pins", "budgets", "receipt")
        values = [read_protected_json(getattr(args, name)) for name in names]
        catalog = json.loads(args.catalog.read_bytes())
        snapshot, active, config, profile, pins, budgets, receipt = values
        candidate, requests = refresh(snapshot, active, config, profile, catalog, pins, budgets, args.stack, receipt)
        with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
            if [read_protected_json(getattr(args, name)) for name in names] != values:
                raise ValueError("embedding inputs changed during live proof")
            if json.loads(args.catalog.read_bytes()) != catalog:
                raise ValueError("model catalog changed during live proof")
            for request in requests:
                assert_current_task(request)
            atomic_private_json(args.candidate, candidate)
        print(json.dumps({"status": "refreshed", "expiresAt": candidate["expiresAt"]}))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("embedding candidate refresh failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
