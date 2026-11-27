#!/usr/bin/env python3
"""Read-only model maintenance operations shared by the model reconciler."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


def run_status(stack: str) -> int:
    return subprocess.run(["docker", "stack", "services", stack, "--format",
                           "table {{.Name}}\t{{.Replicas}}\t{{.Image}}"], check=False).returncode


def rag_status(stack: str) -> int:
    unavailable = {"status": "pending", "embeddingSwitchAllowed": False,
                   "reason": "openwebui_sql_inventory_unavailable", "counts": None,
                   "detectedSqlDependencies": None}
    try:
        result = subprocess.run(["docker", "ps", "--filter",
                                 f"label=com.docker.swarm.service.name={stack}_openwebui",
                                 "--format", "{{.ID}}"], capture_output=True, text=True, check=True)
        container = next(iter(result.stdout.splitlines()), "").strip()
        if not container:
            unavailable["reason"] = "openwebui_task_not_local"
        elif not re.fullmatch(r"[a-fA-F0-9]{12,64}", container):
            raise ValueError("invalid container id")
        else:
            script = Path(__file__).with_name("rag_status.py").read_bytes()
            result = subprocess.run(["docker", "exec", "-i", container, "python", "-B", "-"],
                                    input=script, capture_output=True, check=False)
            if result.returncode == 0:
                sys.stdout.buffer.write(result.stdout)
                return 0
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    print(json.dumps(unavailable, separators=(",", ":")))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("status", "rag-status"))
    parser.add_argument("--stack", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", args.stack):
        parser.error("invalid stack name")
    try:
        return run_status(args.stack) if args.command == "status" else rag_status(args.stack)
    except OSError:
        print("model maintenance: docker is unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
