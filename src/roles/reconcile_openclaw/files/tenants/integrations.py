#!/usr/bin/env python3
"""Copy Agentgateway's public provider catalog into OpenClaw-owned state."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from reconcile import (ReconcileError, absolute_path, atomic_write, owner_write_lock,
                       read_config, read_model_catalog_details)


def validate_public_catalog(raw: bytes, settings: dict) -> bytes:
    if not raw or len(raw) > 65536:
        raise ReconcileError("Agentgateway provider catalog has an invalid size")
    try:
        raw.decode("ascii")
    except UnicodeError as error:
        raise ReconcileError("Agentgateway provider catalog encoding is invalid") from error
    with tempfile.TemporaryDirectory(prefix="openclaw-provider-catalog-") as directory:
        candidate = Path(directory) / "catalog.json"
        candidate.write_bytes(raw)
        os.chmod(candidate, 0o600)
        candidate_settings = copy.deepcopy(settings)
        candidate_settings["storage"]["openrouterModelsFile"] = str(candidate)
        read_model_catalog_details(candidate_settings)
    return raw


def read_provider_catalog_relay(settings: dict, *, now: int | None = None) -> bytes | None:
    """Read the owner-published catalog through the encrypted Swarm overlay."""
    url = os.environ.get(
        "OPENCLAW_PROVIDER_CATALOG_URL",
        "http://agentgateway-provider-catalog:8089/v1/agentgateway/model-catalog",
    )
    try:
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != "http" or parsed.hostname != "agentgateway-provider-catalog"
                or parsed.port != 8089 or parsed.username or parsed.password
                or parsed.path != "/v1/agentgateway/model-catalog" or parsed.query or parsed.fragment):
            raise ReconcileError("Agentgateway provider catalog relay URL is invalid")
    except ValueError as error:
        raise ReconcileError("Agentgateway provider catalog relay URL is invalid") from error
    request = urllib.request.Request(url, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status != 200 or response.geturl() != url:
                raise ReconcileError("Agentgateway provider catalog relay rejected the request")
            payload = response.read(131073)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
        return None
    if len(payload) > 131072:
        raise ReconcileError("Agentgateway provider catalog relay response is too large")
    try:
        envelope = json.loads(payload)
        if (not isinstance(envelope, dict)
                or set(envelope) != {"version", "generatedAt", "expiresAt", "sha256", "catalog"}
                or type(envelope.get("version")) is not int or envelope["version"] != 1
                or type(envelope.get("generatedAt")) is not int
                or type(envelope.get("expiresAt")) is not int
                or not isinstance(envelope.get("sha256"), str)
                or not isinstance(envelope.get("catalog"), str)):
            raise ValueError("relay envelope schema")
        timestamp = int(time.time()) if now is None else now
        if (envelope["generatedAt"] > timestamp + 30
                or not timestamp < envelope["expiresAt"] <= envelope["generatedAt"] + 600):
            return None
        raw = envelope["catalog"].encode("ascii")
        if (not raw or len(raw) > 65536
                or hashlib.sha256(raw).hexdigest() != envelope["sha256"]):
            raise ValueError("relay digest")
        return validate_public_catalog(raw, settings)
    except ReconcileError:
        raise
    except (ValueError, TypeError, UnicodeError, json.JSONDecodeError) as error:
        raise ReconcileError("Agentgateway provider catalog relay response is invalid") from error


def reconcile(settings: dict, *, apply: bool) -> dict:
    destination = absolute_path(settings["storage"]["openrouterModelsFile"],
                                "storage.openrouterModelsFile")
    raw = read_provider_catalog_relay(settings)
    if raw is None:
        return {"status": "waiting-for-agentgateway"}
    try:
        previous = destination.read_bytes()
    except FileNotFoundError:
        previous = None
    except OSError as error:
        raise ReconcileError("OpenClaw provider catalog is unavailable") from error
    changed = previous != raw
    if apply and changed:
        atomic_write(destination, raw, mode=0o600, parent_mode=0o700)
    return {"status": ("updated" if changed else "unchanged") if apply
            else ("would-update" if changed else "unchanged")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        settings = read_config(args.config)
        if args.apply:
            manifest = absolute_path(settings["storage"]["manifest"], "storage.manifest")
            nonce = os.environ.get("OPENCLAW_OWNER_WRITE_PERMIT_NONCE") or None
            with owner_write_lock(manifest, permit_nonce=nonce):
                result = reconcile(settings, apply=True)
        else:
            result = reconcile(settings, apply=False)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")), flush=True)
        return 0
    except (OSError, ValueError, TypeError, ReconcileError):
        print('{"status":"error","reason":"agentgateway-catalog-unavailable-or-invalid"}',
              file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
