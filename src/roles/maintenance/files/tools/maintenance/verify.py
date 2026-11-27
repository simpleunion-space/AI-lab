#!/usr/bin/env python3
"""Read-only Swarm and Agentgateway verification for an installation profile."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import urllib.request


def run(command: list[str]) -> str:
    try:
        return subprocess.run(command, check=True, text=True, capture_output=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"command failed: {command[0]}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args(argv)
    try:
        profile = json.loads(args.profile.read_text(encoding="utf-8"))
        if not isinstance(profile, dict) or profile.get("installation", args.installation) != args.installation:
            raise ValueError("Installation profile does not match the requested installation")
        if args.node_name not in profile["nodes"]:
            raise ValueError("Node is not declared in the installation profile")
        expected_tz = profile.get("timezone", "UTC")
        release = {}
        for row in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            key, separator, value = row.partition("=")
            if separator:
                release[key] = value.strip().strip('"')
        architecture = run(["dpkg", "--print-architecture"]).strip()
        if release.get("ID") != "ubuntu" or release.get("VERSION_ID") not in {"24.04", "26.04"} or architecture != "amd64":
            raise ValueError("Verification requires Ubuntu 24.04 or 26.04 on linux/amd64")
        try:
            actual_tz = run(["timedatectl", "show", "--property=Timezone", "--value"]).strip()
        except RuntimeError:
            actual_tz = ""
        if actual_tz and actual_tz != expected_tz:
            raise ValueError(f"Host time zone is {actual_tz}; profile requires {expected_tz}")

        stack = profile["stack"]
        lines = run(["docker", "service", "ls", "--format", "{{.Name}} {{.Replicas}}"])
        found = 0
        failed = []
        for line in lines.splitlines():
            service, _, replicas = line.partition(" ")
            if not (service.startswith(stack + "_") or service.startswith(stack + "-")):
                continue
            found += 1
            if "/" not in replicas or replicas.split("/", 1)[0] != replicas.split("/", 1)[1]:
                failed.append((service, replicas))
        if not found:
            raise ValueError("No installation Swarm services were found")
        if failed:
            raise ValueError("Services are not converged: " + ", ".join(f"{name} ({state})" for name, state in failed))

        gateway = profile["servicePlacement"].get("agentgateway", {}).get("agentgateway", {})
        if args.node_name in gateway.get("nodes", []):
            with urllib.request.urlopen("http://127.0.0.1:19001/application/o/ai-stand-llm/jwks/", timeout=20) as response:
                jwks = json.loads(response.read())
            keys = jwks.get("keys") if isinstance(jwks, dict) else None
            if (not isinstance(keys, list) or not keys
                    or any(not isinstance(key, dict) or not isinstance(key.get("kty"), str)
                           or not isinstance(key.get("kid"), str) for key in keys)):
                raise ValueError("Authentik returned invalid ai-stand-llm signing keys")
            desired = json.dumps({"keys": sorted(keys, key=lambda item: item["kid"])}, sort_keys=True, separators=(",", ":"))
            service = f"{stack}_agentgateway"
            raw = run(["docker", "service", "inspect", service, "--format", "{{json .Spec.TaskTemplate.ContainerSpec.Env}}"])
            env = json.loads(raw)
            if not isinstance(env, list):
                raise ValueError("Agentgateway environment could not be inspected")
            live = next((value.partition("=")[2] for value in env if value.startswith("LLM_AUTHENTIK_JWKS=")), "")
            if live != desired:
                raise ValueError("Agentgateway LLM_AUTHENTIK_JWKS differs from Authentik")
        print(f"Read-only deployment verification passed for {args.node_name}")
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"ai-stand verify: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
