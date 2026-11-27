#!/usr/bin/env python3
"""Read Authentik's model block and retain only a validated protected snapshot."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from components.authentik.attributes import resolve_block
from desired import plan, read_protected_json
from publish_ready import atomic_private_json, model_lock
from local_model_ready import canonical
from reconciles._shared.mcp.backend_inputs import Authentik, Settings


def desired_from_account(authentik, expected_pk, profile, catalog):
    account = authentik.service_account()
    if type(account.get("pk")) is not int or account["pk"] != expected_pk:
        raise ValueError("Authentik service account identity changed")
    attributes = account.get("attributes")
    if not isinstance(attributes, dict) or "ai_stand_llama_cpp" not in attributes:
        raise ValueError("model configuration attribute is absent")
    config = resolve_block(attributes, "llama_cpp", "service")
    desired = plan(config, profile["instances"], catalog)
    return config, desired["generation"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "identity", "profile", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--receipt", type=Path, help="protected short-lived Authentik read receipt")
    args = parser.parse_args()
    try:
        # Also enforce the stronger no-symlink, root 0600 reader before the
        # existing Authentik helper consumes installation configuration.
        read_protected_json(args.settings)
        identity = read_protected_json(args.identity)
        if (not isinstance(identity, dict) or set(identity) != {"version", "serviceUserPk"}
                or identity["version"] != 1 or type(identity["serviceUserPk"]) is not int
                or identity["serviceUserPk"] <= 0):
            raise ValueError("invalid pinned service account identity")
        profile = read_protected_json(args.profile)
        catalog = json.loads(args.catalog.read_bytes())
        client = Authentik(Settings.from_path(args.settings))
        config, generation = desired_from_account(client, identity["serviceUserPk"], profile, catalog)
        # Readiness probes hold the same lock while checking live tasks. A
        # bounded wait avoids losing every scheduled Authentik refresh to a
        # momentary concurrent probe, without writing outside the lock.
        with model_lock(Path("/run/lock/ai-stand-local-models.lock"), wait_seconds=45):
            if profile != read_protected_json(args.profile) or identity != read_protected_json(args.identity):
                raise ValueError("model profile or identity changed")
            if catalog != json.loads(args.catalog.read_bytes()):
                raise ValueError("model catalog changed")
            if (config, generation) != desired_from_account(client, identity["serviceUserPk"], profile, catalog):
                raise ValueError("Authentik model configuration changed during snapshot")
            atomic_private_json(args.output, config)
            if args.receipt:
                now = int(time.time())
                atomic_private_json(args.receipt, {"version": 1, "generation": generation,
                                                   "configSha256": hashlib.sha256(canonical(config)).hexdigest(),
                                                   "generatedAt": now, "expiresAt": now + 300})
        print(json.dumps({"status": "desired-snapshot-written", "generation": generation}))
    except Exception as error:
        # Remote HTTP responses and attributes may contain secrets: never log
        # exception text from an Authentik client or the attribute values.
        print("desired snapshot failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
