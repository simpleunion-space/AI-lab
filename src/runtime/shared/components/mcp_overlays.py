#!/usr/bin/env python3
"""Render only user-owned MCP secret and OAuth-state attachments.

The component Compose files hold the service specifications. This program
receives the same validated version-6 manifest as the existing reconciler and
prints a *single-component* Compose overlay to stdout; it never writes a file
or reveals a secret value. Static registry/internal/JWKS secrets are supplied
through the component Compose environment.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from reconciles._shared.mcp.state import renderer


def overlay(manifest: dict, kind: str, state_root: str, bootstrap_nonce: str | None = None) -> str:
    if kind not in renderer.KINDS:
        raise ValueError("unsupported MCP component")
    if bootstrap_nonce is not None and not re.fullmatch(r"[a-f0-9]{64}", bootstrap_nonce):
        raise ValueError("invalid MCP bootstrap transaction nonce")
    root = PurePosixPath(state_root)
    if (not root.is_absolute() or ".." in root.parts
            or any(ord(character) < 32 or ord(character) == 127 for character in state_root)):
        raise ValueError("MCP OAuth state root must be a safe absolute path")
    credentials: set[str] = set()
    mounts: dict[str, str] = {}
    for user in manifest["users"]:
        for connection in user["services"].get(kind, {}).values():
            credentials.add(connection["credentialSecret"])
            token_secret = connection.get("tokenStateKeySecret")
            if token_secret:
                credentials.add(token_secret)
                relative = f"oauth-state/{kind}/{user['slug']}/{connection['connectionId']}"
                source = state_root.rstrip("/") + "/" + relative
                target = "/var/lib/ai-stand/" + relative
                if target in mounts and mounts[target] != source:
                    raise ValueError("conflicting OAuth state mount")
                mounts[target] = source
    if not credentials and not mounts and bootstrap_nonce is None:
        return "services: {}\n"
    aliases = {secret: "mcp-credential-" + hashlib.sha256(secret.encode("ascii")).hexdigest()[:24]
               for secret in credentials}
    if len(set(aliases.values())) != len(aliases):
        raise ValueError("credential secret alias collision")
    lines = ["# Generated per-component MCP attachments; no credential values.", "services:",
             f"  {kind}-readonly-mcp:"]
    if bootstrap_nonce is not None:
        lines.extend(["    deploy:", "      labels:",
                      f'        ai-stand.mcp-bootstrap-nonce: "{bootstrap_nonce}"'])
    if credentials:
        lines.append("    secrets:")
        for secret in sorted(credentials):
            lines.extend([f"      - source: {aliases[secret]}", f"        target: {secret}", "        mode: 0444"])
    if mounts:
        lines.append("    volumes:")
        for target, source in sorted(mounts.items()):
            lines.extend(["      - type: bind", f"        source: {renderer.quoted(source)}",
                          f"        target: {renderer.quoted(target)}"])
    if credentials:
        lines.append("secrets:")
        for secret in sorted(credentials):
            lines.extend([f"  {aliases[secret]}:", "    external: true", f"    name: {secret}"])
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--kind", required=True, choices=renderer.KINDS)
    parser.add_argument("--state-root", required=True)
    parser.add_argument("--bootstrap-nonce")
    args = parser.parse_args()
    manifest = renderer.load_manifest(args.manifest, (args.kind,), allow_legacy_inventory=True)
    print(overlay(manifest, args.kind, args.state_root,
                  args.bootstrap_nonce), end="")


if __name__ == "__main__":
    main()
