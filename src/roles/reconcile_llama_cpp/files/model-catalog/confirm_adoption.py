#!/usr/bin/env python3
"""Write the one-time receipt that permits steady-state model reconciliation."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
CATALOG_DIR = ROOT / "reconciles/llama-cpp/model-catalog"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(CATALOG_DIR))
from adoption_state import canonical, profile_digest, validate_adoption_exit, protected_snapshot
from bootstrap import profile_storage_root
from desired import read_protected_json
from publish_ready import model_lock, publish
from seed_node_evidence import write_new
from sync_desired import desired_from_account
from active_bundle import validate_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--storage", required=True, type=Path)
    parser.add_argument("--stack", default="ai-stand")
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,100}", args.installation):
            raise ValueError("invalid installation name")
        if profile_storage_root(args.installation) != args.storage:
            raise ValueError("storage root differs from installation profile")
        state = args.storage / "ai-stand-data/models"
        settings_path = state / "authentik-reader.json"
        identity_path = state / "authentik-identity.json"
        profile_path, pins_path = state / "instances.json", state / "image-pins.json"
        budgets_path, active_path = state / "budgets.json", state / "active.json"
        exit_path = state / "adoption-exit.json"
        paths = (settings_path, identity_path, profile_path, pins_path, budgets_path, active_path)
        catalog_path = CATALOG_DIR / "catalog.lock.json"
        with model_lock(Path("/run/lock/ai-stand-local-models.lock")):
            profile = read_protected_json(profile_path)
            if exit_path.exists():
                validate_adoption_exit(read_protected_json(exit_path), args.installation, profile)
                print(json.dumps({"status": "already-confirmed"}, sort_keys=True))
                return 0

            snapshots = {path: protected_snapshot(path) for path in paths}
            values = {path: json.loads(body) for path, body in snapshots.items()}
            profile = values[profile_path]
            identity = values[identity_path]
            if (not isinstance(identity, dict) or set(identity) != {"version", "serviceUserPk"}
                    or identity.get("version") != 1 or type(identity.get("serviceUserPk")) is not int
                    or identity["serviceUserPk"] <= 0):
                raise ValueError("invalid protected service account identity")
            pins, budgets = values[pins_path], values[budgets_path]
            active = values[active_path]
            catalog_bytes = catalog_path.read_bytes()
            catalog = json.loads(catalog_bytes)
            now = int(time.time())
            applied, _ = validate_bundle(active, profile, catalog, pins, budgets, now)

            from sync_desired import Authentik, Settings
            client = Authentik(Settings.from_path(settings_path))
            config, generation = desired_from_account(client, identity["serviceUserPk"], profile, catalog)
            if config != active["applied"] or generation != applied["generation"]:
                raise ValueError("current service attributes differ from the adopted model bundle")
            fresh_marker = state / "fresh-start.json"
            if fresh_marker.exists():
                intent = read_protected_json(state / "initial-launch.json")
                if (not isinstance(intent, dict) or intent.get("version") != 1
                        or intent.get("phase") not in {"deploying", "published"}
                        or intent.get("targetGeneration") != generation):
                    raise ValueError("first-launch intent differs from the active generation")

            # This uses the same model lifecycle lock and probes the exact
            # ready service/task/container inventory without updating runtime.
            publish(config, profile, catalog, pins, args.stack, None, budgets=budgets,
                    bundle_path=active_path, verify=True)

            if any(protected_snapshot(path) != body for path, body in snapshots.items()):
                raise ValueError("protected adoption inputs changed during verification")
            if catalog_path.read_bytes() != catalog_bytes:
                raise ValueError("pinned model catalog changed during verification")
            if desired_from_account(client, identity["serviceUserPk"], profile, catalog) != (config, generation):
                raise ValueError("current service attributes changed during verification")

            receipt = {"version": 1, "installation": args.installation,
                       "profileSha256": profile_digest(profile), "initialGeneration": generation,
                       "activeConfigSha256": hashlib.sha256(canonical(config)).hexdigest(),
                       "confirmedAt": int(time.time())}
            write_new(exit_path, receipt)
        print(json.dumps({"status": "confirmed", "generation": generation}, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("model adoption confirmation failed: " + type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
