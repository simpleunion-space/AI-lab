#!/usr/bin/env python3
"""Pin the unique Authentik installation service account without overwriting drift."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from local_model_ready import read_protected_json
from reconciles._shared.mcp.backend_inputs import Authentik, Settings
from seed_node_evidence import write_new


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--plan", action="store_true")
    actions.add_argument("--write", action="store_true")
    args = parser.parse_args()
    try:
        settings_value = read_protected_json(args.settings)
        client = Authentik(Settings.from_path(args.settings))
        account = client.service_account()
        pk = account.get("pk")
        if type(pk) is not int or pk <= 0:
            raise ValueError("service account primary key is invalid")
        value = {"version": 1, "serviceUserPk": pk}
        if args.output.exists() and read_protected_json(args.output) != value:
            raise ValueError("existing service identity differs from Authentik")
        if args.write and not args.output.exists():
            if read_protected_json(args.settings) != settings_value or client.service_account().get("pk") != pk:
                raise ValueError("service identity changed during bootstrap")
            # O_EXCL: never replace a concurrently created identity file.
            write_new(args.output, value)
        print(json.dumps({"status": "written" if args.write else "planned", "identityPinned": True}))
    except Exception as error:
        print("model identity bootstrap failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
