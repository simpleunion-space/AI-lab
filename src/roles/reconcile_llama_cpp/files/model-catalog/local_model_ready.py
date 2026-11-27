#!/usr/bin/env python3
"""Validate and authenticate short-lived local inference readiness inventories.

Publishers must attest each task, image and native inference before signing.
An Authentik desired configuration is never itself a readiness inventory.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import time


INSTANCE = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
SERVICE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
SWARM_ID = re.compile(r"^[a-z0-9]{25}$")
IMAGE_ID = re.compile(r"^sha256:[a-f0-9]{64}$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
MAX_BYTES = 1024 * 1024
# The reconcile refreshes every 300 seconds and native attestation is bounded
# to 60 seconds. Keep one minute of dispatch margin while failing closed well
# before the plan's 15-minute maximum for stale access.
MAX_LEASE_SECONDS = 420


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def read_protected_json(path: Path) -> dict:
    path = Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("unsafe protected local model path")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_BYTES):
            raise ValueError("local model state must be root-owned 0600 and at most one MiB")
        return json.load(stream)


def validate_ready(ready: object, profile: object, expected_generation: str | None = None,
                   now: int | None = None) -> list[dict]:
    """Return enriched records only if the complete inventory has a valid lease."""
    now = int(time.time()) if now is None else now
    if (not isinstance(ready, dict) or set(ready) != {"version", "generation", "generatedAt", "expiresAt", "models"}
            or type(ready.get("version")) is not int or ready["version"] != 1
            or not isinstance(ready.get("generation"), str) or not SHA256.fullmatch(ready["generation"])
            or (expected_generation is not None and ready["generation"] != expected_generation)
            or type(ready.get("generatedAt")) is not int or type(ready.get("expiresAt")) is not int
            or ready["generatedAt"] <= 0 or ready["generatedAt"] > now + 10
            or not 0 < ready["expiresAt"] - ready["generatedAt"] <= MAX_LEASE_SECONDS
            or ready["expiresAt"] <= now or not isinstance(ready.get("models"), list)
            or not 1 <= len(ready["models"]) <= 64):
        raise ValueError("invalid or expired local model readiness inventory")
    if (not isinstance(profile, dict) or set(profile) != {"version", "instances"}
            or type(profile.get("version")) is not int or profile["version"] != 1
            or not isinstance(profile.get("instances"), dict)):
        raise ValueError("invalid installation model profile")
    seen_instances, seen_ids, seen_services, result = set(), set(), set(), []
    fields = {"instance", "instanceGeneration", "routeService", "id", "upstreamId", "contextWindow", "maxTokens", "reasoning",
              "serviceId", "taskId", "imageId"}
    for model in ready["models"]:
        if not isinstance(model, dict) or set(model) != fields:
            raise ValueError("invalid local model readiness entry")
        instance = model["instance"]
        if not isinstance(instance, str) or not INSTANCE.fullmatch(instance) or instance in seen_instances:
            raise ValueError("local model instance is invalid or repeated")
        policy = profile["instances"].get(instance)
        if (not isinstance(policy, dict) or set(policy) - {"role", "service", "node", "dataRoot"}
                or policy.get("role") not in {"chat", "embedding"}
                or not isinstance(policy.get("service"), str) or not SERVICE.fullmatch(policy["service"])):
            raise ValueError("local model instance is not in the trusted profile")
        route_service = model["routeService"]
        instance_generation = model["instanceGeneration"]
        if (not isinstance(instance_generation, str) or not SHA256.fullmatch(instance_generation)
                or not isinstance(route_service, str) or not SERVICE.fullmatch(route_service)
                or route_service not in {policy["service"], f"{policy['service']}-{instance_generation[:12]}"}):
            raise ValueError("local model route service differs from trusted instance profile")
        if route_service in seen_services:
            raise ValueError("local model service is repeated")
        for value in (model["id"], model["upstreamId"]):
            if (not isinstance(value, str) or not MODEL.fullmatch(value)
                    or ".." in value or "//" in value or "*" in value):
                raise ValueError("invalid local model ID")
        if model["id"] in seen_ids:
            raise ValueError("duplicate local model ID")
        if (type(model["contextWindow"]) is not int or not 0 < model["contextWindow"] <= 10_000_000
                or type(model["maxTokens"]) is not int or not 0 < model["maxTokens"] <= model["contextWindow"]
                or type(model["reasoning"]) is not bool
                or (policy["role"] == "embedding" and model["reasoning"])
                or not isinstance(model["serviceId"], str) or not SWARM_ID.fullmatch(model["serviceId"])
                or not isinstance(model["taskId"], str) or not SWARM_ID.fullmatch(model["taskId"])
                or not isinstance(model["imageId"], str) or not IMAGE_ID.fullmatch(model["imageId"])):
            raise ValueError("invalid local model metadata or native task binding")
        seen_instances.add(instance)
        seen_ids.add(model["id"])
        seen_services.add(route_service)
        result.append({**model, "role": policy["role"], "service": route_service})
    return result


def sign_ready(ready: dict, key: bytes) -> dict:
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("local model relay key is unavailable or too short")
    return {"version": 1, "payload": ready, "signature": hmac.new(key, canonical(ready), hashlib.sha256).hexdigest()}


def verify_signed_ready(envelope: object, key: bytes, profile: object, *,
                        expected_generation: str | None = None, now: int | None = None,
                        minimum_generated_at: int = 0) -> tuple[dict, list[dict]]:
    if (not isinstance(key, bytes) or len(key) < 32 or not isinstance(envelope, dict)
            or set(envelope) != {"version", "payload", "signature"}
            or type(envelope.get("version")) is not int or envelope["version"] != 1
            or not isinstance(envelope.get("signature"), str) or not SHA256.fullmatch(envelope["signature"])):
        raise ValueError("invalid signed local model inventory")
    expected = hmac.new(key, canonical(envelope["payload"]), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, envelope["signature"]):
        raise ValueError("local model inventory signature mismatch")
    ready = envelope["payload"]
    models = validate_ready(ready, profile, expected_generation, now)
    if type(minimum_generated_at) is not int or ready["generatedAt"] < minimum_generated_at:
        raise ValueError("local model inventory replay")
    return ready, models


def request_mac(key: bytes, nonce: str) -> str:
    if not isinstance(key, bytes) or len(key) < 32 or not isinstance(nonce, str) or not SHA256.fullmatch(nonce):
        raise ValueError("invalid local model relay key or nonce")
    return hmac.new(key, b"ai-stand-ready-request\0" + nonce.encode("ascii"), hashlib.sha256).hexdigest()


def sign_ready_response(ready: dict, key: bytes, nonce: str) -> dict:
    request_mac(key, nonce)  # validate both parameters
    signed = b"ai-stand-ready-response\0" + nonce.encode("ascii") + b"\0" + canonical(ready)
    return {"version": 1, "nonce": nonce, "payload": ready,
            "signature": hmac.new(key, signed, hashlib.sha256).hexdigest()}


def verify_ready_response(envelope: object, key: bytes, nonce: str, profile: object, *,
                          expected_generation: str | None = None, now: int | None = None,
                          minimum_generated_at: int = 0) -> tuple[dict, list[dict]]:
    request_mac(key, nonce)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or type(envelope.get("version")) is not int or envelope["version"] != 1
            or not isinstance(envelope.get("nonce"), str) or not hmac.compare_digest(envelope["nonce"], nonce)
            or not isinstance(envelope.get("signature"), str) or not SHA256.fullmatch(envelope["signature"])):
        raise ValueError("invalid local model relay response")
    signed = b"ai-stand-ready-response\0" + nonce.encode("ascii") + b"\0" + canonical(envelope["payload"])
    if not hmac.compare_digest(hmac.new(key, signed, hashlib.sha256).hexdigest(), envelope["signature"]):
        raise ValueError("local model relay response signature mismatch")
    ready = envelope["payload"]
    models = validate_ready(ready, profile, expected_generation, now)
    if type(minimum_generated_at) is not int or ready["generatedAt"] < minimum_generated_at:
        raise ValueError("local model relay response replay")
    return ready, models
