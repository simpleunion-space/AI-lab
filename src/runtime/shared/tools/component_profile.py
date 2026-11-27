#!/usr/bin/env python3
"""Validate an installation's selected component names and dependencies.

The inventory selects enabled components. Maintenance commands use this helper
to check dependency names independently of publication.
"""
from __future__ import annotations

import argparse
import sys


DEPENDENCIES = {
    "authentik": (),
    "nginx": (),
    "certbot": ("nginx",),
    "agentgateway": ("authentik", "nginx"),
    "llama-cpp": (),
    "openwebui": ("authentik", "nginx", "agentgateway"),
    "openclaw": ("authentik", "nginx", "agentgateway", "gitea"),
    "coder": ("authentik", "nginx", "gitea"),
    "gitea": ("authentik", "nginx"),
    "portainer": ("authentik", "nginx"),
    "jira-mcp": ("authentik", "agentgateway"),
    "confluence-mcp": ("authentik", "agentgateway"),
    "imap-mcp": ("authentik", "agentgateway"),
    "webdav-mcp": ("authentik", "agentgateway"),
    "exchange-mcp": ("authentik", "agentgateway"),
}


def validate(components: list[str]) -> frozenset[str]:
    if not components:
        raise ValueError("the installation must explicitly list its components")
    selected = frozenset(components)
    if len(selected) != len(components):
        raise ValueError("the installation repeats a component")
    unknown = selected - DEPENDENCIES.keys()
    if unknown:
        raise ValueError("unknown components: " + ", ".join(sorted(unknown)))
    for component in sorted(selected):
        missing = set(DEPENDENCIES[component]) - selected
        if missing:
            raise ValueError(f"{component} requires: " + ", ".join(sorted(missing)))
    return selected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("components", nargs="+")
    args = parser.parse_args(argv)
    try:
        selected = validate(args.components)
    except ValueError as error:
        print(f"component profile: {error}", file=sys.stderr)
        return 1
    print(", ".join(sorted(selected)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
