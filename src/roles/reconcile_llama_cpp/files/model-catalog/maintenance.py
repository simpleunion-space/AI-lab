#!/usr/bin/env python3
"""Inspect protected model state in the assembled Swarm release."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

DIRECTORY = Path(__file__).resolve().parent
ROOT = DIRECTORY.parents[2]
sys.path.insert(0, str(ROOT))
from runtime.swarm import DeployError, read_profile
from desired import read_protected_json
from operations import rag_status, run_status
from publish_ready import verify_desired_generation

CROSS_COMPONENT_OPERATIONS = frozenset({"apply", "consumers-apply", "consumers-ready", "openwebui-model-catalog"})
COMMANDS = sorted(CROSS_COMPONENT_OPERATIONS | {
    "status", "rag-status", "verify", "verify-deploy", "backend-apply", "prepare-backend-state",
})


def verify(profile: dict, *, strict: bool) -> int:
    state = Path(profile["storage"]["root"]) / "ai-stand-data/models"
    active = state / "active.json"
    desired = state / "desired.json"
    instances = state / "instances.json"
    command = [sys.executable, str(DIRECTORY / "publish_ready.py"), "--verify", "--profile", str(instances),
               "--pins", str(state / "image-pins.json"), "--stack", profile["stack"]]
    budgets = state / "budgets.json"
    if budgets.exists() or budgets.is_symlink():
        command.extend(["--budgets", str(budgets)])
    if active.exists() or active.is_symlink():
        command.extend(["--bundle", str(active)])
    else:
        config = state / "applied.json"
        command.extend(["--config", str(config), "--ready", str(state / "ready.json")])
    if strict:
        # The readiness verifier compares the current generation under its
        # model lock before proving the actual Swarm tasks.
        command.extend(["--desired", str(desired)])
    elif desired.exists() or desired.is_symlink():
        try:
            applied = (read_protected_json(active)["applied"] if active.exists() or active.is_symlink()
                       else read_protected_json(state / "applied.json"))
            catalog = json.loads((DIRECTORY / "catalog.lock.json").read_bytes())
            verify_desired_generation(applied, read_protected_json(desired), read_protected_json(instances), catalog)
            print("Desired model configuration matches the active bundle", flush=True)
        except (OSError, ValueError, KeyError, TypeError):
            print("Desired model configuration is pending or unavailable", flush=True)
    return subprocess.run(command, check=False).returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=COMMANDS)
    parser.add_argument('--installation', default=os.environ.get('INSTALLATION') or os.environ.get('INSTALLATION_NAME'))
    args = parser.parse_args(argv)
    if not args.installation or not re.fullmatch(r'[A-Za-z0-9_-]+', args.installation):
        parser.error('--installation must be a valid installation name')
    if args.command in CROSS_COMPONENT_OPERATIONS:
        print("model maintenance: this legacy operation changes consumer components; use their owner reconcile services",
              file=sys.stderr)
        return 2
    if args.command == "prepare-backend-state" or (args.command == "backend-apply" and any(
            key.startswith("MODEL_MIGRATION_") for key in os.environ)):
        print("model maintenance: legacy migration callbacks require the owner handoff workflow", file=sys.stderr)
        return 2
    try:
        profile = read_profile(ROOT / "deployment.json")
        if profile.get("installation") != args.installation:
            parser.error("release configuration does not match the selected installation")
        if args.command == "status":
            return run_status(profile["stack"])
        if args.command == "rag-status":
            return rag_status(profile["stack"])
        if args.command == "backend-apply":
            print(f"Use make ansible-apply INSTALLATION={args.installation} "
                  "SCOPE=component NAME=llama-cpp RELEASE_ROOT=… on the Ansible controller", file=sys.stderr)
            return 2
        return verify(profile, strict=args.command == "verify-deploy" or
                      os.environ.get("MODEL_PROFILE_VERIFY_REQUIRE_CURRENT") == "1")
    except (DeployError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"model maintenance failed: {type(error).__name__}", file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
