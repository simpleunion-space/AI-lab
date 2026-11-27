#!/usr/bin/env python3
"""Authenticated private relay for verified local model readiness metadata.

The publisher serves a root-owned readiness inventory produced elsewhere.
It never turns desired model attributes into evidence of a running model.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from local_model_ready import (MAX_BYTES, canonical, read_protected_json, request_mac,
                               sign_ready_response, validate_ready, verify_ready_response)
from active_bundle import validate_bundle
from publish_ready import atomic_private_json


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_relay_key(path: Path) -> bytes:
    path = Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("unsafe relay key path")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600) or info.st_size > 4096):
            raise ValueError("relay key must be a private root-owned file")
        key = stream.read(4097).strip()
    if len(key) < 32:
        raise ValueError("relay key is too short")
    return key


def chat_response(snapshot: dict, key: bytes, nonce: str) -> dict:
    """Authenticate candidate metadata independently of the ready endpoint."""
    request_mac(key, nonce)
    signed = b"ai-stand-chat-candidate-response\0" + nonce.encode("ascii") + b"\0" + canonical(snapshot)
    return {"version": 1, "nonce": nonce, "payload": snapshot,
            "signature": hmac.new(key, signed, hashlib.sha256).hexdigest()}


def chat_transition_signature(journal: dict, key: bytes, nonce: str) -> str:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-transition-request\0" + nonce.encode("ascii") + b"\0" + canonical(journal)
    return hmac.new(key, signed, hashlib.sha256).hexdigest()


def chat_transition_receipt(payload: dict, key: bytes, nonce: str) -> dict:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-transition-receipt\0" + nonce.encode("ascii") + b"\0" + canonical(payload)
    return {"version": 1, "nonce": nonce, "payload": payload,
            "signature": hmac.new(key, signed, hashlib.sha256).hexdigest()}


def chat_source_snapshot_signature(receipt: dict, key: bytes, nonce: str) -> str:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-source-snapshot-request\0" + nonce.encode("ascii") + b"\0" + canonical(receipt)
    return hmac.new(key, signed, hashlib.sha256).hexdigest()


def chat_source_snapshot_response(payload: dict, key: bytes, nonce: str) -> dict:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-source-snapshot-response\0" + nonce.encode("ascii") + b"\0" + canonical(payload)
    return {"version": 1, "nonce": nonce, "payload": payload,
            "signature": hmac.new(key, signed, hashlib.sha256).hexdigest()}


def chat_source_postimage_signature(receipt: dict, key: bytes, nonce: str) -> str:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-source-postimage-request\0" + nonce.encode("ascii") + b"\0" + canonical(receipt)
    return hmac.new(key, signed, hashlib.sha256).hexdigest()


def chat_source_postimage_response(payload: dict, key: bytes, nonce: str) -> dict:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-source-postimage-response\0" + nonce.encode("ascii") + b"\0" + canonical(payload)
    return {"version": 1, "nonce": nonce, "payload": payload,
            "signature": hmac.new(key, signed, hashlib.sha256).hexdigest()}


def chat_source_route_closed_signature(receipt: dict, key: bytes, nonce: str) -> str:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-source-route-closed-request\\0" + nonce.encode("ascii") + b"\\0" + canonical(receipt)
    return hmac.new(key, signed, hashlib.sha256).hexdigest()


def accept_chat_source_route_closed(receipt: dict, *, key: bytes, nonce: str, signature: str,
                                    candidate_path: Path) -> dict:
    from chat_transition import require_source_postimage_receipt, transition_key
    candidate = read_protected_json(candidate_path)
    key_id = transition_key(candidate)
    accepted_post = require_source_postimage_receipt(Path(candidate_path).parent, candidate)
    transition_dir = Path(candidate_path).parent / "chat-transitions"
    source_record = read_protected_json(transition_dir / f"{key_id}.source-snapshot.json")
    source = source_record.get("receipt") if isinstance(source_record, dict) else None
    required = {"version", "key", "nonce", "nodeId", "routePath", "sourceSnapshotSha256",
                "sourceRouteMapSha256", "postimageSha256", "postRouteMapSha256",
                "closedRouteMapSha256", "ownerIds", "services", "intermediateFileHashes", "generatedAt"}
    owner_ids = receipt.get("ownerIds") if isinstance(receipt, dict) else None
    if (not isinstance(receipt, dict) or set(receipt) != required or receipt.get("version") != 1
            or receipt.get("key") != key_id
            or not re.fullmatch(r"[a-f0-9]{24}", str(receipt.get("nonce", "")))
            or receipt.get("nodeId") != accepted_post.get("nodeId")
            or receipt.get("sourceSnapshotSha256") != source.get("snapshotSha256")
            or receipt.get("postimageSha256") != accepted_post.get("postimageSha256")
            or not isinstance(receipt.get("routePath"), str) or not receipt["routePath"].startswith("/")
            or ".." in Path(receipt["routePath"]).parts
            or receipt.get("sourceRouteMapSha256") != source.get("fileHashes", {}).get(receipt["routePath"])
            or receipt.get("postRouteMapSha256") != accepted_post.get("fileHashes", {}).get(receipt["routePath"])
            or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("closedRouteMapSha256", "")))
            or type(receipt.get("generatedAt")) is not int or receipt["generatedAt"] > int(time.time()) + 10
            or not isinstance(owner_ids, list) or not owner_ids or owner_ids != sorted(set(owner_ids))
            or any(not re.fullmatch(r"[a-f0-9]{24}", str(item)) for item in owner_ids)
            or not hmac.compare_digest(chat_source_route_closed_signature(receipt, key, nonce), signature)):
        raise ValueError("chat closed-route receipt is not bound to the accepted source and postimage")
    owner_names = {row.get("name", "").rsplit("_gateway-", 1)[-1]
                   for row in source.get("services", []) if isinstance(row, dict)
                   and "_gateway-" in row.get("name", "")}
    if set(owner_ids) != owner_names:
        raise ValueError("chat closed-route owner inventory differs from the source services")
    source_services = {row.get("serviceId"): row for row in source.get("services", [])
                       if isinstance(row, dict)}
    observed_services = receipt.get("services")
    if (not isinstance(observed_services, list) or len(observed_services) != len(source_services)
            or not source_services):
        raise ValueError("chat closed-route service inventory is incomplete")
    seen_services = set()
    for row in observed_services:
        prior = source_services.get(row.get("serviceId")) if isinstance(row, dict) else None
        if (not isinstance(row, dict)
                or set(row) != {"serviceId", "name", "version", "specSha256", "taskId", "nodeId"}
                or not isinstance(prior, dict) or row.get("name") != prior.get("name")
                or row.get("nodeId") != receipt.get("nodeId")
                or not re.fullmatch(r"[a-z0-9]{25}", str(row.get("taskId", "")))
                or type(row.get("version")) is not int or row["version"] <= 0
                or not re.fullmatch(r"[a-f0-9]{64}", str(row.get("specSha256", "")))
                or row.get("serviceId") in seen_services):
            raise ValueError("chat closed-route service attestation is invalid")
        seen_services.add(row["serviceId"])
    if seen_services != set(source_services):
        raise ValueError("chat closed-route services differ from the accepted source inventory")
    intermediate_files = receipt.get("intermediateFileHashes")
    source_files = source.get("fileHashes")
    if (not isinstance(intermediate_files, dict) or set(intermediate_files) != set(source_files)
            or any(not isinstance(path, str) or (value is not None and
                not re.fullmatch(r"[a-f0-9]{64}", str(value))) for path, value in intermediate_files.items())
            or intermediate_files.get(receipt["routePath"]) != receipt.get("closedRouteMapSha256")):
        raise ValueError("chat closed-route file inventory differs from the accepted source snapshot")
    stored = {"version": 1, "receipt": receipt, "signature": signature, "nonce": nonce}
    path = transition_dir / f"{key_id}.route-closed.json"
    from publish_ready import model_lock
    with model_lock(Path(candidate_path).parent / ".chat-transition.lock"):
        if (read_protected_json(candidate_path) != candidate
                or require_source_postimage_receipt(Path(candidate_path).parent, candidate) != accepted_post):
            raise ValueError("chat source changed during closed-route receipt")
        if path.exists() or path.is_symlink():
            old = read_protected_json(path)
            old_receipt = old.get("receipt") if isinstance(old, dict) else None
            stable = ("version", "key", "nonce", "nodeId", "routePath", "sourceSnapshotSha256",
                      "sourceRouteMapSha256", "postimageSha256", "postRouteMapSha256",
                      "closedRouteMapSha256", "ownerIds", "services", "intermediateFileHashes")
            if (not isinstance(old_receipt, dict)
                    or any(old_receipt.get(name) != receipt.get(name) for name in stable)):
                raise ValueError("chat closed-route receipt conflicts with the earlier receipt")
            return {"status": "unchanged", "key": key_id,
                    "receiptSha256": hashlib.sha256(canonical(old_receipt)).hexdigest()}
        atomic_private_json(path, stored)
    return {"status": "accepted", "key": key_id,
            "receiptSha256": hashlib.sha256(canonical(receipt)).hexdigest()}


def chat_source_restore_request_signature(receipt: dict, restore_nonce: str, key: bytes, nonce: str) -> str:
    request_mac(key, nonce)
    signed = (b"ai-stand-chat-source-restore-request\0" + nonce.encode("ascii") + b"\0"
              + canonical({"receipt": receipt, "restoreNonce": restore_nonce}))
    return hmac.new(key, signed, hashlib.sha256).hexdigest()


def chat_source_restore_permit_signature(permit: dict, key: bytes) -> str:
    unsigned = {name: value for name, value in permit.items() if name != "signature"}
    signed = b"ai-stand-chat-source-restore-permit\0" + canonical(unsigned)
    return hmac.new(key, signed, hashlib.sha256).hexdigest()


def chat_source_restore_response(permit: dict, key: bytes, nonce: str) -> dict:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-source-restore-response\0" + nonce.encode("ascii") + b"\0" + canonical(permit)
    return {"version": 1, "nonce": nonce, "payload": permit,
            "signature": hmac.new(key, signed, hashlib.sha256).hexdigest()}


def chat_source_restore_result_signature(receipt: dict, result: dict, key: bytes, nonce: str) -> str:
    request_mac(key, nonce)
    signed = (b"ai-stand-chat-source-restore-result\0" + nonce.encode("ascii") + b"\0"
              + canonical({"receipt": receipt, "result": result}))
    return hmac.new(key, signed, hashlib.sha256).hexdigest()


def chat_source_restore_result_response(payload: dict, key: bytes, nonce: str) -> dict:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-source-restore-result-response\0" + nonce.encode("ascii") + b"\0" + canonical(payload)
    return {"version": 1, "nonce": nonce, "payload": payload,
            "signature": hmac.new(key, signed, hashlib.sha256).hexdigest()}


def issue_chat_source_restore_permit(receipt: dict, *, restore_nonce: str | None, key: bytes,
                                     candidate_path: Path, active_path: Path) -> dict:
    from chat_transition import require_source_postimage_receipt, transition_key

    candidate = read_protected_json(candidate_path)
    transition = transition_key(candidate)
    accepted = require_source_postimage_receipt(Path(candidate_path).parent, candidate)
    if (receipt != accepted or receipt.get("key") != transition
            or (restore_nonce is not None and not re.fullmatch(r"[a-f0-9]{24}", str(restore_nonce)))):
        raise ValueError("chat source restore request differs from the accepted postimage")
    target_path = Path(candidate_path).parent / "chat-transitions" / f"{transition}.active-target-postimage.json"
    source_path = Path(candidate_path).parent / "chat-transitions" / f"{transition}.active-preimage.json"
    source = read_protected_json(source_path)
    source_hash = hashlib.sha256(canonical(source)).hexdigest()
    # Restore the authoritative model bundle before ai02 reopens source routes.
    # The node task keeps those routes closed until its no-model Gateway proof.
    from chat_transition import restore_chat_active_preimage
    restore_chat_active_preimage(state_root=Path(candidate_path).parent,
                                 candidate_path=candidate_path, active_path=active_path)
    active = read_protected_json(active_path)
    active_hash = hashlib.sha256(canonical(active)).hexdigest()
    if active_hash != source_hash:
        raise ValueError("authoritative active bundle did not return to the exact source preimage")
    manager_sha = hashlib.sha256(canonical({"key": transition, "postimage": receipt,
                                            "sourceActiveSha256": source_hash,
                                            "currentActiveSha256": active_hash})).hexdigest()
    closed_path = Path(candidate_path).parent / "chat-transitions" / f"{transition}.route-closed.json"
    closed = read_protected_json(closed_path) if closed_path.is_file() and not closed_path.is_symlink() else None
    closed_receipt = closed.get("receipt") if isinstance(closed, dict) else None
    if closed_receipt is not None and (closed_receipt.get("key") != transition
            or closed_receipt.get("postimageSha256") != receipt.get("postimageSha256")
            or closed_receipt.get("nodeId") != receipt.get("nodeId")):
        raise ValueError("closed-route receipt differs from the accepted source postimage")
    closed_receipt_sha = hashlib.sha256(canonical(closed_receipt)).hexdigest() if closed_receipt else None
    closed_route_sha = closed_receipt.get("closedRouteMapSha256") if closed_receipt else None
    intermediate_services = closed_receipt.get("services") if closed_receipt else []
    intermediate_files = closed_receipt.get("intermediateFileHashes") if closed_receipt else {}
    generated = int(time.time())
    permit_path = Path(candidate_path).parent / "chat-transitions" / f"{transition}.restore-permit.json"
    if restore_nonce is None and (permit_path.exists() or permit_path.is_symlink()):
        old = read_protected_json(permit_path)
        if (old.get("transitionKey") != transition
                or old.get("preimageSha256") != receipt["preimageSha256"]
                or old.get("postimageSha256") != receipt["postimageSha256"]
                or old.get("routeCloseReceiptSha256") != closed_receipt_sha
                or old.get("closedRouteMapSha256") != closed_route_sha
                or old.get("intermediateServices") != intermediate_services
                or old.get("intermediateFileHashes") != intermediate_files
                or old.get("nodeId") != receipt["nodeId"]):
            raise ValueError("a different chat restore permit is already pending")
        if old.get("expiresAt", 0) > generated:
            return old
    if restore_nonce is None:
        restore_nonce = secrets.token_hex(12)
    permit = {"version": 1, "operation": "restore", "nonce": restore_nonce,
              "transitionKey": transition, "nodeId": receipt["nodeId"],
              "preimageSha256": receipt["preimageSha256"],
              "postimageSha256": receipt["postimageSha256"], "managerReceiptSha256": manager_sha,
              "routeCloseReceiptSha256": closed_receipt_sha,
              "closedRouteMapSha256": closed_route_sha,
              "intermediateServices": intermediate_services,
              "intermediateFileHashes": intermediate_files,
              "generatedAt": generated, "expiresAt": generated + 900}
    permit["signature"] = chat_source_restore_permit_signature(permit, key)
    from publish_ready import atomic_private_json, model_lock
    with model_lock(Path(candidate_path).parent / ".chat-transition.lock"):
        if permit_path.exists() or permit_path.is_symlink():
            old = read_protected_json(permit_path)
            if (old.get("nonce") != restore_nonce or old.get("transitionKey") != transition
                    or old.get("preimageSha256") != receipt["preimageSha256"]
                    or old.get("postimageSha256") != receipt["postimageSha256"]
                    or old.get("routeCloseReceiptSha256") != closed_receipt_sha
                    or old.get("closedRouteMapSha256") != closed_route_sha
                    or old.get("intermediateServices") != intermediate_services
                    or old.get("intermediateFileHashes") != intermediate_files):
                raise ValueError("a different chat restore permit is already pending")
            if old.get("expiresAt", 0) > int(time.time()):
                return old
        atomic_private_json(permit_path, permit)
    return permit


def accept_chat_source_restore_result(receipt: dict, result: dict, *, key: bytes,
                                      candidate_path: Path, active_path: Path):
    from chat_transition import (require_source_postimage_receipt, restore_chat_active_preimage,
                                 transition_key, _rollback_marker_path, _validate_rollback_marker,
                                 _validate_journal)
    from publish_ready import atomic_private_json, model_lock

    candidate = read_protected_json(candidate_path)
    key_id = transition_key(candidate)
    accepted_postimage = require_source_postimage_receipt(Path(candidate_path).parent, candidate)
    if receipt != accepted_postimage:
        raise ValueError("chat source restore result does not match the accepted postimage")
    transition_dir = Path(candidate_path).parent / "chat-transitions"
    source_record = read_protected_json(transition_dir / f"{key_id}.source-snapshot.json")
    source_receipt = source_record.get("receipt") if isinstance(source_record, dict) else None
    journal = read_protected_json(transition_dir / f"{key_id}.json")
    from chat_transition import _validate_journal
    journal = _validate_journal(journal, key_id)
    if (not isinstance(source_receipt, dict)
            or set(result.get("fileHashes", {})) != set(source_receipt.get("fileHashes", {}))
            or result.get("fileHashes") != source_receipt.get("fileHashes")):
        raise ValueError("chat source restore files do not match the accepted source preimage")
    source_services = {row["serviceId"]: row for row in source_receipt.get("services", [])
                       if isinstance(row, dict) and isinstance(row.get("serviceId"), str)}
    restored_services = result.get("services")
    if (not isinstance(restored_services, list) or len(restored_services) != len(source_services)
            or not source_services):
        raise ValueError("chat source restore service inventory is incomplete")
    restored_by_id = {}
    for row in restored_services:
        if (not isinstance(row, dict) or set(row) != {"serviceId", "version", "specSha256", "taskId", "nodeId"}
                or not re.fullmatch(r"[a-z0-9]{25}", str(row.get("serviceId", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(row.get("taskId", "")))
                or type(row.get("version")) is not int or row["version"] <= 0
                or not re.fullmatch(r"[a-f0-9]{64}", str(row.get("specSha256", "")))
                or row.get("nodeId") != receipt.get("nodeId") or row["serviceId"] in restored_by_id):
            raise ValueError("chat source restore service receipt is invalid")
        restored_by_id[row["serviceId"]] = row
    if set(restored_by_id) != set(source_services):
        raise ValueError("chat source restore service IDs differ from the source preimage")
    for service_id, source in source_services.items():
        restored = restored_by_id[service_id]
        if restored["specSha256"] != source.get("specSha256") or restored["nodeId"] != source.get("nodeId"):
            raise ValueError("chat source restore service Spec differs from the source preimage")
    owners = {owner for owner, row in journal["owners"].items() if row.get("state") != "withdrawn"}
    probes = result.get("sourceDefaultProbes")
    if not owners or not isinstance(probes, list) or len(probes) != len(owners):
        raise ValueError("chat source default Gateway proof inventory is incomplete")
    source_model = candidate.get("source", {}).get("id")
    source_generation = candidate.get("activeGeneration")
    service_by_name = {row.get("name"): row for row in source_services.values()}
    seen_owners = set()
    for proof in probes:
        owner = proof.get("tenantId") if isinstance(proof, dict) else None
        service_name = f"{journal['tenantStack']}_gateway-{owner}"
        source_service = service_by_name.get(service_name)
        restored = restored_by_id.get(source_service.get("serviceId")) if source_service else None
        if (owner not in owners or owner in seen_owners or not isinstance(proof, dict)
                or proof.get("serviceName") != service_name or not isinstance(source_service, dict)
                or proof.get("serviceId") != source_service.get("serviceId")
                or not isinstance(restored, dict) or proof.get("taskId") != restored.get("taskId")
                or proof.get("sourceModel") != source_model
                or proof.get("sourceGeneration") != source_generation
                or proof.get("nodeId") != receipt.get("nodeId")
                or proof.get("sessionId") != f"ai-stand-rollback-{owner}-{source_generation[:12]}"
                or not re.fullmatch(r"[a-f0-9]{64}", str(proof.get("responseSha256", "")))
                or not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
                                    str(proof.get("subject", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(proof.get("authentikUid", "")))
                or not isinstance(proof.get("groupPk"), str) or not proof["groupPk"]
                or len(proof["groupPk"]) > 128
                or not re.fullmatch(r"[a-f0-9]{64}", str(proof.get("sourcePermissionSha256", "")))
                or type(proof.get("admissionVerifiedAt")) is not int
                or type(proof.get("verifiedAt")) is not int or proof["verifiedAt"] < 0
                or proof["admissionVerifiedAt"] > proof.get("verifiedAt", 0)
                or proof.get("verifiedAt", 0) - proof["admissionVerifiedAt"] > 90
                or proof["verifiedAt"] > int(time.time()) + 10):
            raise ValueError("chat source-default Gateway proof is not bound to its owner task")
        seen_owners.add(owner)
    if seen_owners != owners:
        raise ValueError("chat source-default Gateway proof owners differ from the transition journal")
    permit_path = Path(candidate_path).parent / "chat-transitions" / f"{key_id}.restore-permit.json"
    permit = read_protected_json(permit_path)
    remote = result.get("remoteJob") if isinstance(result, dict) else None
    if (not isinstance(result, dict) or result.get("version") != 1
            or result.get("key") != key_id or result.get("nonce") != permit.get("nonce")
            or result.get("managerReceiptSha256") != permit.get("managerReceiptSha256")
            or result.get("preimageSha256") != receipt.get("preimageSha256")
            or result.get("postimageSha256") != receipt.get("postimageSha256")
            or result.get("nodeId") != receipt.get("nodeId")
            or result.get("permitGeneratedAt") != permit.get("generatedAt")
            or result.get("permitExpiresAt") != permit.get("expiresAt")
            or result.get("routeCloseReceiptSha256") != permit.get("routeCloseReceiptSha256")
            or result.get("closedRouteMapSha256") != permit.get("closedRouteMapSha256")
            or result.get("intermediateServices") != permit.get("intermediateServices")
            or result.get("intermediateFileHashes") != permit.get("intermediateFileHashes")
            or type(result.get("restoredAt")) is not int
            or not permit.get("generatedAt", 0) <= result["restoredAt"] <= permit.get("expiresAt", 0)
            or not isinstance(remote, dict)
            or not re.fullmatch(r"[a-z0-9]{25}", str(remote.get("serviceId", "")))
            or not re.fullmatch(r"[a-z0-9]{25}", str(remote.get("taskId", "")))
            or remote.get("nodeId") != receipt.get("nodeId")
            or not re.fullmatch(r"[a-f0-9]{64}", str(remote.get("containerId", "")))
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(remote.get("imageId", "")))):
        raise ValueError("node-pinned chat source restore result is incomplete or unbound")
    restored_active = restore_chat_active_preimage(
        state_root=Path(candidate_path).parent, candidate_path=candidate_path, active_path=active_path)
    record = {"version": 1, "key": key_id, "phase": "complete",
              "sourceSnapshotSha256": (read_protected_json(Path(candidate_path).parent / "chat-transitions"
                                      / f"{key_id}.source-snapshot.json")["receipt"]["snapshotSha256"]),
              "postimageSha256": receipt["postimageSha256"],
              "restorePermitSha256": hashlib.sha256(canonical(permit)).hexdigest(),
              "nodeJob": remote, "restoredActiveSha256": restored_active["activeSha256"],
              "restoredFileHashesSha256": hashlib.sha256(canonical(result["fileHashes"])).hexdigest(),
              "restoredServicesSha256": hashlib.sha256(canonical(restored_services)).hexdigest(),
              "sourceDefaultProbesSha256": hashlib.sha256(canonical(probes)).hexdigest(),
              "updatedAt": int(time.time())}
    record["terminalReceiptSha256"] = hashlib.sha256(canonical(record)).hexdigest()
    path = Path(candidate_path).parent / "chat-transitions" / f"{key_id}.rollback-pending.json"
    with model_lock(Path(candidate_path).parent / ".chat-transition.lock"):
        latest = read_protected_json(candidate_path)
        if transition_key(latest) != key_id:
            raise ValueError("chat candidate changed before rollback receipt")
        marker_path = _rollback_marker_path(Path(candidate_path).parent, key_id)
        if marker_path.is_symlink() or not marker_path.is_file():
            raise ValueError("durable chat rollback marker is missing")
        marker = _validate_rollback_marker(read_protected_json(marker_path), key_id)
        source_active_sha = hashlib.sha256(canonical(read_protected_json(active_path))).hexdigest()
        if (marker.get("sourcePostimageSha256") != hashlib.sha256(canonical(receipt)).hexdigest()
                or marker.get("sourceActiveSha256") != restored_active["activeSha256"]
                or source_active_sha != restored_active["activeSha256"]):
            raise ValueError("durable chat rollback marker differs from verified source active bundle")
        if path.exists() or path.is_symlink():
            previous = read_protected_json(path)
            if (previous.get("version") != 1 or previous.get("key") != key_id
                    or previous.get("sourceSnapshotSha256") != record["sourceSnapshotSha256"]
                    or previous.get("postimageSha256") != record["postimageSha256"]
                    or previous.get("restoredActiveSha256") != record["restoredActiveSha256"]):
                raise ValueError("chat rollback pending receipt conflicts with the current source")
            if previous.get("phase") == "complete":
                stable = ("version", "key", "sourceSnapshotSha256", "postimageSha256",
                          "restoredActiveSha256")
                if any(previous.get(name) != record.get(name) for name in stable):
                    raise ValueError("completed chat rollback receipt changed on retry")
                # A retry performs a fresh owner turn; task and proof timestamps
                # may legitimately change while the source identity stays exact.
                atomic_private_json(path, record)
        else:
            atomic_private_json(path, record)
        journal_path = Path(candidate_path).parent / "chat-transitions" / f"{key_id}.json"
        journal = _validate_journal(read_protected_json(journal_path), key_id)
        if journal["phase"] != "failed":
            journal["phase"] = "failed"
            journal["revision"] += 1
            journal["updatedAt"] = int(time.time())
            atomic_private_json(journal_path, journal)
        if marker["phase"] != "complete" or marker.get("terminalReceiptSha256") != record["terminalReceiptSha256"]:
            marker = {**marker, "phase": "complete",
                      "terminalReceiptSha256": record["terminalReceiptSha256"],
                      "updatedAt": int(time.time())}
            atomic_private_json(marker_path, marker)
    return {"status": "complete", "key": key_id, "phase": record["phase"],
            "activeSha256": restored_active["activeSha256"],
            "terminalReceiptSha256": record["terminalReceiptSha256"]}


def accept_chat_source_snapshot(receipt: dict, *, key: bytes, nonce: str, signature: str,
                                candidate_path: Path, active_path: Path):
    from chat_transition import transition_key

    candidate = read_protected_json(candidate_path)
    active = read_protected_json(active_path)
    key_id = transition_key(candidate)
    required = {"version", "key", "activeGeneration", "desiredGeneration", "sourceModel",
                "destinationModel", "nodeId", "snapshotSha256", "generatedAt", "fileHashes", "services"}
    now = int(time.time())
    if (not isinstance(receipt, dict) or set(receipt) != required or receipt.get("version") != 1
            or receipt.get("key") != key_id
            or receipt.get("activeGeneration") != candidate.get("activeGeneration")
            or receipt.get("activeGeneration") != active.get("ready", {}).get("generation")
            or receipt.get("desiredGeneration") != candidate.get("desiredGeneration")
            or receipt.get("sourceModel") != candidate.get("source", {}).get("id")
            or receipt.get("destinationModel") != candidate.get("candidate", {}).get("id")
            or not re.fullmatch(r"[a-z0-9]{25}", str(receipt.get("nodeId", "")))
            or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("snapshotSha256", "")))
            or type(receipt.get("generatedAt")) is not int or receipt["generatedAt"] > now + 10
            or not isinstance(receipt.get("fileHashes"), dict) or not receipt["fileHashes"]
            or len(receipt["fileHashes"]) > 256 or not isinstance(receipt.get("services"), list)
            or len(receipt["services"]) > 256
            or not hmac.compare_digest(chat_source_snapshot_signature(receipt, key, nonce), signature)):
        raise ValueError("chat source snapshot receipt is invalid or not bound to the authoritative candidate")
    for path, digest in receipt["fileHashes"].items():
        if (not isinstance(path, str) or not path.startswith("/") or ".." in Path(path).parts
                or (digest is not None and not re.fullmatch(r"[a-f0-9]{64}", str(digest)) )):
            raise ValueError("chat source snapshot file inventory is invalid")
    service_ids = set()
    for service in receipt["services"]:
        if (not isinstance(service, dict) or set(service) != {"serviceId", "name", "version", "specSha256",
                                                              "taskId", "nodeId"}
                or not re.fullmatch(r"[a-z0-9]{25}", str(service.get("serviceId", "")))
                or not re.fullmatch(r"[a-z0-9]{25}", str(service.get("taskId", "")))
                or service.get("nodeId") != receipt["nodeId"]
                or not re.fullmatch(r"[a-f0-9]{64}", str(service.get("specSha256", "")))
                or type(service.get("version")) is not int or service["version"] <= 0
                or not isinstance(service.get("name"), str) or service["serviceId"] in service_ids):
            raise ValueError("chat source snapshot service inventory is invalid")
        service_ids.add(service["serviceId"])
    snapshot_dir = Path(candidate_path).parent / "chat-transitions"
    if snapshot_dir.is_symlink():
        raise ValueError("unsafe authoritative chat snapshot directory")
    if not snapshot_dir.exists():
        snapshot_dir.mkdir(mode=0o700)
    info = snapshot_dir.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("authoritative chat snapshot directory must be root-owned 0700")
    path = snapshot_dir / f"{key_id}.source-snapshot.json"
    active_preimage_path = snapshot_dir / f"{key_id}.active-preimage.json"
    stored = {"version": 1, "receipt": receipt, "signature": signature, "nonce": nonce}
    from publish_ready import model_lock
    with model_lock(Path(candidate_path).parent / ".chat-transition.lock"):
        if (read_protected_json(candidate_path) != candidate or read_protected_json(active_path) != active):
            raise ValueError("authoritative chat source changed during snapshot receipt")
        if active_preimage_path.exists() or active_preimage_path.is_symlink():
            if read_protected_json(active_preimage_path) != active:
                raise ValueError("authoritative active bundle preimage conflicts with the candidate source")
        else:
            atomic_private_json(active_preimage_path, active)
        if path.exists() or path.is_symlink():
            old = read_protected_json(path)
            if old.get("receipt") != receipt:
                raise ValueError("authoritative chat source snapshot conflicts with the earlier preimage")
            return {"status": "unchanged", "key": key_id, "snapshotSha256": receipt["snapshotSha256"]}
        atomic_private_json(path, stored)
    return {"status": "accepted", "key": key_id, "snapshotSha256": receipt["snapshotSha256"]}


def accept_chat_source_postimage(receipt: dict, *, key: bytes, nonce: str, signature: str,
                                 candidate_path: Path, active_path: Path):
    from chat_transition import transition_key

    candidate = read_protected_json(candidate_path)
    active = read_protected_json(active_path)
    key_id = transition_key(candidate)
    required = {"version", "key", "activeGeneration", "desiredGeneration", "sourceModel",
                "destinationModel", "nodeId", "preimageSha256", "postimageSha256",
                "generatedAt", "fileHashes", "services"}
    source_path = Path(candidate_path).parent / "chat-transitions" / f"{key_id}.source-snapshot.json"
    source_record = read_protected_json(source_path)
    source = source_record.get("receipt") if isinstance(source_record, dict) else None
    now = int(time.time())
    if (not isinstance(receipt, dict) or set(receipt) != required or receipt.get("version") != 1
            or receipt.get("key") != key_id
            or receipt.get("activeGeneration") != candidate.get("activeGeneration")
            or receipt.get("activeGeneration") != active.get("ready", {}).get("generation")
            or receipt.get("desiredGeneration") != candidate.get("desiredGeneration")
            or receipt.get("sourceModel") != candidate.get("source", {}).get("id")
            or receipt.get("destinationModel") != candidate.get("candidate", {}).get("id")
            or not re.fullmatch(r"[a-z0-9]{25}", str(receipt.get("nodeId", "")))
            or not isinstance(source, dict) or receipt.get("preimageSha256") != source.get("snapshotSha256")
            or receipt.get("nodeId") != source.get("nodeId")
            or not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("postimageSha256", "")))
            or type(receipt.get("generatedAt")) is not int or receipt["generatedAt"] > now + 10
            or not isinstance(receipt.get("fileHashes"), dict)
            or not isinstance(receipt.get("services"), list)
            or not hmac.compare_digest(chat_source_postimage_signature(receipt, key, nonce), signature)):
        raise ValueError("chat source postimage receipt is invalid or not bound to its accepted preimage")
    for path, digest in receipt["fileHashes"].items():
        if (not isinstance(path, str) or not path.startswith("/") or ".." in Path(path).parts
                or (digest is not None and not re.fullmatch(r"[a-f0-9]{64}", str(digest)))):
            raise ValueError("chat source postimage file inventory is invalid")
    if (set(receipt["fileHashes"]) != set(source.get("fileHashes", {}))
            or len(receipt["services"]) != len(source.get("services", []))):
        raise ValueError("chat source postimage inventory differs from its preimage")
    source_services = {item["serviceId"]: item for item in source["services"]}
    seen = set()
    for service in receipt["services"]:
        if (not isinstance(service, dict) or set(service) != {"serviceId", "name", "version", "specSha256",
                                                              "taskId", "nodeId"}
                or service.get("serviceId") not in source_services
                or service.get("name") != source_services[service["serviceId"]].get("name")
                or service.get("nodeId") != receipt["nodeId"]
                or not re.fullmatch(r"[a-z0-9]{25}", str(service.get("taskId", "")))
                or not re.fullmatch(r"[a-f0-9]{64}", str(service.get("specSha256", "")))
                or type(service.get("version")) is not int or service["version"] <= 0
                or service["serviceId"] in seen):
            raise ValueError("chat source postimage service inventory is invalid")
        seen.add(service["serviceId"])
    transition_dir = Path(candidate_path).parent / "chat-transitions"
    path = transition_dir / f"{key_id}.source-postimage.json"
    stored = {"version": 1, "receipt": receipt, "signature": signature, "nonce": nonce}
    from publish_ready import model_lock
    with model_lock(transition_dir.parent / ".chat-transition.lock"):
        if (read_protected_json(candidate_path) != candidate or read_protected_json(active_path) != active):
            raise ValueError("authoritative chat source changed during postimage receipt")
        source_now = read_protected_json(source_path)
        if source_now != source_record:
            raise ValueError("accepted chat source preimage changed during postimage receipt")
        if path.exists() or path.is_symlink():
            old = read_protected_json(path)
            if old.get("receipt") != receipt:
                raise ValueError("chat source postimage conflicts with the earlier receipt")
            return {"status": "unchanged", "key": key_id, "postimageSha256": receipt["postimageSha256"]}
        atomic_private_json(path, stored)
    return {"status": "accepted", "key": key_id, "postimageSha256": receipt["postimageSha256"]}


def _chat_state_identity(payload: dict) -> dict:
    active = payload["active"]
    ready = active["ready"]
    return {"activeApplied": active["applied"], "activeGeneration": ready["generation"],
            "activeModels": ready["models"], "desired": payload["desired"],
            "profile": payload["profile"], "pins": payload["pins"],
            "budgets": payload["budgets"],
            "terminal": payload.get("terminal"),
            "rollbackTerminal": payload.get("rollbackTerminal"),
            "desiredReceipt": {"generation": payload["desiredReceipt"]["generation"],
                               "configSha256": payload["desiredReceipt"]["configSha256"]},
            "catalogSha256": payload["catalogSha256"]}


def _candidate_is_committed(candidate: dict, active: dict, desired: dict, profile: dict,
                            catalog: dict, state_root: Path) -> bool:
    """Treat a stale candidate as terminal only after bundle CAS and journal proof agree."""
    from chat_transition import _validate_journal, transition_key
    from desired import plan as model_plan

    key = transition_key(candidate)
    target_generation = candidate["desiredGeneration"]
    planned = model_plan(desired, profile["instances"], catalog)
    journal_path = Path(state_root) / "chat-transitions" / f"{key}.json"
    retirement_path = Path(state_root) / "retire" / f"chat-{target_generation}.json"
    if not journal_path.is_file() or not retirement_path.is_file():
        return False
    journal = _validate_journal(read_protected_json(journal_path), key)
    retirement = read_protected_json(retirement_path)
    source = candidate["source"]
    expected_retirement = {"version": 1, "targetGeneration": target_generation,
                           "services": [{name: source[name] for name in
                                         ("instance", "instanceGeneration", "routeService", "serviceId", "id")}],
                           "phase": retirement.get("phase") if isinstance(retirement, dict) else None}
    retired_ack_ok = False
    if expected_retirement["phase"] == "retired":
        ack_path = Path(state_root) / "retire" / f"chat-{target_generation}.ack.json"
        if ack_path.is_file() and not ack_path.is_symlink():
            ack = read_protected_json(ack_path)
            retired_ack_ok = (
                isinstance(ack, dict)
                and set(ack) == {"version", "targetGeneration", "generatedAt", "expiresAt", "drainUntil",
                                 "gatewayConfigSha256", "routeReceiptSha256", "checks", "consumers"}
                and ack.get("targetGeneration") == target_generation
                and isinstance(ack.get("checks"), dict)
                and set(ack["checks"]) == {"agentgateway_routes", "openwebui_grants",
                                            "openclaw_model_selection", "model_authorization"}
                and all(value is True for value in ack["checks"].values())
                and re.fullmatch(r"[a-f0-9]{64}", str(ack.get("routeReceiptSha256", ""))) is not None
                and isinstance(ack.get("consumers"), dict))
    return (active.get("ready", {}).get("generation") == target_generation
            and planned["generation"] == target_generation
            and canonical(active.get("applied")) == canonical(desired)
            and journal["phase"] == "promoted"
            and journal["activeGeneration"] == candidate["activeGeneration"]
            and journal["desiredGeneration"] == target_generation
            and journal["sourceModel"] == source["id"]
            and journal["destinationModel"] == candidate["candidate"]["id"]
            and journal["temporaryModelId"] == candidate["temporaryModelId"]
            and bool(journal["owners"])
            and all(owner.get("state") in {"verified", "withdrawn"}
                    for owner in journal["owners"].values())
            and retirement == expected_retirement
            and expected_retirement["phase"] in {"awaiting-consumer-withdrawal", "retired"}
            and (expected_retirement["phase"] != "retired" or retired_ack_ok))


def chat_terminal_receipt(candidate: dict, active: dict, state_root: Path, *, now: int) -> dict:
    """Return short-lived manager proof that the exact candidate was committed."""
    from chat_transition import _validate_journal, transition_key
    key = transition_key(candidate)
    root = Path(state_root) / "chat-transitions"
    journal = _validate_journal(read_protected_json(root / f"{key}.json"), key)
    retirement = read_protected_json(Path(state_root) / "retire"
                                     / f"chat-{candidate['desiredGeneration']}.json")
    value = {"version": 1, "key": key, "sourceGeneration": candidate["activeGeneration"],
             "targetGeneration": candidate["desiredGeneration"],
             "activeSha256": hashlib.sha256(canonical(active)).hexdigest(),
             "journalSha256": hashlib.sha256(canonical(journal)).hexdigest(),
             "retirementSha256": hashlib.sha256(canonical(retirement)).hexdigest(),
             "generatedAt": now, "expiresAt": now + 20}
    value["receiptSha256"] = hashlib.sha256(canonical(value)).hexdigest()
    return value


def chat_rollback_terminal_receipt(candidate: dict, active: dict, state_root: Path, *, key: bytes,
                                   now: int) -> dict:
    """Build HMAC proof that exact source rollback finished and active still matches it."""
    from chat_transition import (_rollback_marker_path, _validate_journal,
                                 _validate_rollback_marker, require_source_postimage_receipt,
                                 transition_key)

    state_root = Path(state_root)
    key_id = transition_key(candidate)
    transition_dir = state_root / "chat-transitions"
    marker_path = _rollback_marker_path(state_root, key_id)
    rollback_path = transition_dir / f"{key_id}.rollback-pending.json"
    permit_path = transition_dir / f"{key_id}.restore-permit.json"
    journal_path = transition_dir / f"{key_id}.json"
    if any(path.is_symlink() or not path.is_file() for path in
           (marker_path, rollback_path, permit_path, journal_path)):
        raise ValueError("chat source rollback terminal evidence is incomplete")
    marker = _validate_rollback_marker(read_protected_json(marker_path), key_id)
    rollback = read_protected_json(rollback_path)
    permit = read_protected_json(permit_path)
    journal = _validate_journal(read_protected_json(journal_path), key_id)
    source_postimage = require_source_postimage_receipt(state_root, candidate)
    active_hash = hashlib.sha256(canonical(active)).hexdigest()
    rollback_hash = hashlib.sha256(canonical(rollback)).hexdigest()
    marker_hash = hashlib.sha256(canonical(marker)).hexdigest()
    journal_hash = hashlib.sha256(canonical(journal)).hexdigest()
    permit_hash = hashlib.sha256(canonical(permit)).hexdigest()
    if (marker.get("phase") != "complete" or journal.get("phase") != "failed"
            or rollback.get("version") != 1 or rollback.get("key") != key_id
            or rollback.get("phase") != "complete"
            or rollback.get("terminalReceiptSha256") != marker.get("terminalReceiptSha256")
            or rollback.get("restorePermitSha256") != permit_hash
            or permit.get("transitionKey") != key_id or permit.get("operation") != "restore"
            or not re.fullmatch(r"[a-f0-9]{24}", str(permit.get("nonce", "")))
            or not re.fullmatch(r"[a-f0-9]{64}", str(permit.get("managerReceiptSha256", "")))
            or marker.get("sourcePostimageSha256") != hashlib.sha256(canonical(source_postimage)).hexdigest()
            or marker.get("sourceActiveSha256") != active_hash
            or rollback.get("restoredActiveSha256") != active_hash
            or candidate.get("activeGeneration") != active.get("ready", {}).get("generation")
            or candidate.get("source", {}).get("id") != _active_chat_default(active)
            or journal.get("activeGeneration") != candidate.get("activeGeneration")
            or journal.get("desiredGeneration") != candidate.get("desiredGeneration")
            or journal.get("sourceModel") != candidate.get("source", {}).get("id")
            or journal.get("destinationModel") != candidate.get("candidate", {}).get("id")):
        raise ValueError("chat source rollback terminal evidence does not match the active source")
    value = {"version": 1, "phase": "rolled-back", "key": key_id,
             "sourceGeneration": candidate["activeGeneration"],
             "targetGeneration": candidate["desiredGeneration"],
             "sourceModel": candidate["source"]["id"],
             "targetModel": candidate["candidate"]["id"],
             "candidateLeaseSha256": hashlib.sha256(canonical(candidate)).hexdigest(),
             "activeSha256": active_hash, "rollbackMarkerSha256": marker_hash,
             "rollbackRecordSha256": rollback_hash, "journalSha256": journal_hash,
             "restorePermitSha256": permit_hash, "restoreNonce": permit["nonce"],
             "managerReceiptSha256": permit["managerReceiptSha256"],
             "rollbackTerminalRecordSha256": rollback["terminalReceiptSha256"],
             "generatedAt": now, "expiresAt": now + 20}
    value["receiptSha256"] = hashlib.sha256(canonical(value)).hexdigest()
    value["signature"] = chat_rollback_terminal_signature(value, key)
    return value


def _active_chat_default(active: dict) -> str | None:
    defaults = [row.get("id") for row in ((active.get("applied") or {}).get("inference") or [])
                if isinstance(row, dict) and row.get("role", "chat") == "chat" and row.get("default") is True]
    return defaults[0] if len(defaults) == 1 and isinstance(defaults[0], str) else None


def chat_rollback_terminal_signature(receipt: dict, key: bytes) -> str:
    unsigned = {name: value for name, value in receipt.items() if name != "signature"}
    return hmac.new(key, b"ai-stand-chat-rollback-terminal\0" + canonical(unsigned),
                    hashlib.sha256).hexdigest()


def chat_state_response(payload: dict, key: bytes, nonce: str) -> dict:
    request_mac(key, nonce)
    signed = b"ai-stand-chat-state-response\0" + nonce.encode("ascii") + b"\0" + canonical(payload)
    return {"version": 1, "nonce": nonce, "payload": payload,
            "signature": hmac.new(key, signed, hashlib.sha256).hexdigest()}


def verify_chat_state_response(envelope, key: bytes, nonce: str, catalog_path: Path,
                               now=None) -> dict:
    """Verify a short read-only model-state cache without granting it write authority."""
    from active_bundle import validate_bundle
    from desired import plan as model_plan
    from runtime_stage import check_desired_receipt

    now = int(time.time()) if now is None else now
    request_mac(key, nonce)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or type(envelope.get("version")) is not int or envelope["version"] != 1
            or envelope.get("nonce") != nonce or not isinstance(envelope.get("payload"), dict)
            or not isinstance(envelope.get("signature"), str)
            or not hmac.compare_digest(chat_state_response(envelope["payload"], key, nonce)["signature"],
                                       envelope["signature"])):
        raise ValueError("invalid signed chat model-state response")
    payload = envelope["payload"]
    fields = {"version", "generatedAt", "expiresAt", "stateHash", "catalogSha256", "active",
              "desired", "profile", "pins", "budgets", "desiredReceipt", "candidate", "terminal",
              "rollbackTerminal"}
    if (set(payload) != fields or type(payload.get("version")) is not int or payload["version"] != 1
            or type(payload.get("generatedAt")) is not int or type(payload.get("expiresAt")) is not int
            or payload["generatedAt"] > now + 10 or not 0 < payload["expiresAt"] - payload["generatedAt"] <= 45
            or payload["expiresAt"] <= now
            or not re.fullmatch(r"[a-f0-9]{64}", str(payload.get("stateHash", "")))
            or not re.fullmatch(r"[a-f0-9]{64}", str(payload.get("catalogSha256", "")))):
        raise ValueError("chat model-state snapshot is invalid or expired")
    catalog = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
    catalog_digest = hashlib.sha256(canonical(catalog)).hexdigest()
    if catalog_digest != payload["catalogSha256"]:
        raise ValueError("chat model-state snapshot uses a different catalog")
    if hashlib.sha256(canonical(_chat_state_identity(payload))).hexdigest() != payload["stateHash"]:
        raise ValueError("chat model-state identity hash is invalid")
    applied, ready_models = validate_bundle(payload["active"], payload["profile"], catalog,
                                            payload["pins"], payload["budgets"], now)
    desired_plan = model_plan(payload["desired"], payload["profile"]["instances"], catalog)
    check_desired_receipt(payload["desiredReceipt"], payload["desired"], desired_plan["generation"], now)
    if payload["expiresAt"] > min(payload["active"]["ready"]["expiresAt"],
                                   payload["desiredReceipt"]["expiresAt"]):
        raise ValueError("chat model-state lease outlives its source evidence")
    terminal = payload["terminal"]
    if terminal is not None:
        receipt_fields = {"version", "key", "sourceGeneration", "targetGeneration", "activeSha256",
                          "journalSha256", "retirementSha256", "generatedAt", "expiresAt", "receiptSha256"}
        unsigned = {name: value for name, value in terminal.items() if name != "receiptSha256"} \
            if isinstance(terminal, dict) else {}
        if (payload["candidate"] is not None or not isinstance(terminal, dict)
                or set(terminal) != receipt_fields or terminal.get("version") != 1
                or not re.fullmatch(r"[a-f0-9]{64}", str(terminal.get("key", "")))
                or terminal.get("targetGeneration") != payload["active"]["ready"].get("generation")
                or terminal.get("targetGeneration") != payload["desiredReceipt"].get("generation")
                or terminal.get("activeSha256") != hashlib.sha256(canonical(payload["active"])).hexdigest()
                or any(not re.fullmatch(r"[a-f0-9]{64}", str(terminal.get(name, "")))
                       for name in ("sourceGeneration", "activeSha256", "journalSha256",
                                    "retirementSha256", "receiptSha256"))
                or type(terminal.get("generatedAt")) is not int or type(terminal.get("expiresAt")) is not int
                or not now - 10 <= terminal["generatedAt"] <= now + 10
                or not terminal["generatedAt"] < terminal["expiresAt"] <= terminal["generatedAt"] + 20
                or terminal["expiresAt"] <= now
                or terminal["receiptSha256"] != hashlib.sha256(canonical(unsigned)).hexdigest()):
            raise ValueError("chat terminal promotion receipt is invalid or expired")
    rollback_terminal = payload["rollbackTerminal"]
    if rollback_terminal is not None:
        rollback_fields = {"version", "phase", "key", "sourceGeneration", "targetGeneration", "sourceModel",
                           "targetModel", "candidateLeaseSha256", "activeSha256", "rollbackMarkerSha256",
                           "rollbackRecordSha256", "journalSha256", "restorePermitSha256", "restoreNonce",
                           "managerReceiptSha256", "rollbackTerminalRecordSha256", "generatedAt", "expiresAt",
                           "receiptSha256", "signature"}
        unsigned = {name: value for name, value in rollback_terminal.items()
                    if name not in {"receiptSha256", "signature"}} \
            if isinstance(rollback_terminal, dict) else {}
        from withdrawal_http import valid_model as valid_withdrawal_model
        if (terminal is not None or payload["candidate"] is not None
                or not isinstance(rollback_terminal, dict) or set(rollback_terminal) != rollback_fields
                or rollback_terminal.get("version") != 1 or rollback_terminal.get("phase") != "rolled-back"
                or not re.fullmatch(r"[a-f0-9]{64}", str(rollback_terminal.get("key", "")))
                or rollback_terminal.get("sourceGeneration") != payload["active"]["ready"].get("generation")
                or not re.fullmatch(r"[a-f0-9]{64}", str(rollback_terminal.get("targetGeneration", "")))
                or rollback_terminal.get("targetGeneration") == rollback_terminal.get("sourceGeneration")
                or rollback_terminal.get("sourceModel") != _active_chat_default(payload["active"])
                or not valid_withdrawal_model(rollback_terminal.get("targetModel"))
                or rollback_terminal.get("activeSha256") != hashlib.sha256(canonical(payload["active"])).hexdigest()
                or any(not re.fullmatch(r"[a-f0-9]{64}", str(rollback_terminal.get(name, "")))
                       for name in ("candidateLeaseSha256", "activeSha256", "rollbackMarkerSha256",
                                    "rollbackRecordSha256", "journalSha256", "restorePermitSha256",
                                    "managerReceiptSha256", "rollbackTerminalRecordSha256"))
                or not re.fullmatch(r"[a-f0-9]{24}", str(rollback_terminal.get("restoreNonce", "")))
                or type(rollback_terminal.get("generatedAt")) is not int
                or type(rollback_terminal.get("expiresAt")) is not int
                or not now - 10 <= rollback_terminal["generatedAt"] <= now + 10
                or not rollback_terminal["generatedAt"] < rollback_terminal["expiresAt"]
                   <= rollback_terminal["generatedAt"] + 20
                or rollback_terminal["expiresAt"] <= now
                or rollback_terminal.get("receiptSha256") != hashlib.sha256(canonical(unsigned)).hexdigest()
                or not isinstance(rollback_terminal.get("signature"), str)
                or not hmac.compare_digest(chat_rollback_terminal_signature(rollback_terminal, key),
                                           rollback_terminal["signature"])):
            raise ValueError("chat terminal rollback receipt is invalid or expired")
    if payload["candidate"] is not None:
        from chat_candidate import validate_candidate
        candidate = payload["candidate"]
        validate_candidate(candidate, payload["active"], payload["desired"], payload["profile"],
                           catalog, payload["pins"], payload["budgets"], now)
        if payload["expiresAt"] > candidate["expiresAt"]:
            raise ValueError("chat model-state lease outlives its candidate lease")
    if len([item for item in applied["inference"] if item.get("role") == "chat"
            and item.get("default") is True]) != 1:
        raise ValueError("chat model-state snapshot has no unique active default")
    if not isinstance(ready_models, list):
        raise ValueError("chat model-state readiness inventory is invalid")
    return payload


def accept_chat_transition_journal(journal: dict, *, key: bytes, nonce: str, signature: str,
                                   candidate_path: Path, active_path: Path, desired_path: Path,
                                   profile_path: Path, pins_path: Path, budgets_path: Path,
                                   catalog_path: Path, docker: str = "docker") -> dict:
    """CAS one trusted OpenClaw journal onto the authoritative model node."""
    from chat_transition import (_validate_journal, require_no_chat_rollback_marker,
                                 require_source_postimage_receipt, require_source_snapshot_receipt,
                                 transition_key)
    from publish_ready import model_lock

    if (not isinstance(journal, dict) or not isinstance(signature, str)
            or not hmac.compare_digest(chat_transition_signature(journal, key, nonce), signature)):
        raise ValueError("invalid chat transition journal signature")
    candidate = read_protected_json(candidate_path)
    active = read_protected_json(active_path)
    desired = read_protected_json(desired_path)
    profile = read_protected_json(profile_path)
    pins = read_protected_json(pins_path)
    budgets = read_protected_json(budgets_path)
    catalog = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
    from chat_candidate import validate_candidate
    validate_candidate(candidate, active, desired, profile, catalog, pins, budgets)
    key_for_candidate = transition_key(candidate)
    checked = _validate_journal(journal, key_for_candidate)
    if (checked["activeGeneration"] != candidate["activeGeneration"]
            or checked["desiredGeneration"] != candidate["desiredGeneration"]
            or checked["temporaryModelId"] != candidate["temporaryModelId"]
            or checked["sourceModel"] != candidate["source"]["id"]
            or checked["destinationModel"] != candidate["candidate"]["id"]
            or checked["phase"] not in {"owners-pending", "blocked", "ready-to-promote", "failed"}
            or checked["updatedAt"] > int(time.time()) + 10):
        raise ValueError("chat transition journal differs from the authoritative candidate")
    transition_dir = Path(candidate_path).parent / "chat-transitions"
    if transition_dir.is_symlink():
        raise ValueError("unsafe authoritative chat transition directory")
    if not transition_dir.exists():
        transition_dir.mkdir(mode=0o700)
    info = transition_dir.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("authoritative chat transition directory must be root-owned 0700")
    journal_path = transition_dir / f"{key_for_candidate}.json"
    with model_lock(transition_dir.parent / ".chat-transition.lock"):
        latest = (read_protected_json(candidate_path), read_protected_json(active_path),
                  read_protected_json(desired_path), read_protected_json(profile_path),
                  read_protected_json(pins_path), read_protected_json(budgets_path),
                  json.loads(Path(catalog_path).read_text(encoding="utf-8")))
        if latest != (candidate, active, desired, profile, pins, budgets, catalog):
            raise ValueError("authoritative chat candidate inputs changed during receipt transfer")
        require_no_chat_rollback_marker(transition_dir.parent, latest[0])
        validate_candidate(latest[0], latest[1], latest[2], latest[3], latest[6], latest[4], latest[5])
        # The owner journal is not accepted until ai02's protected preimage
        # receipt was accepted under the same authoritative candidate.
        require_source_snapshot_receipt(transition_dir.parent, latest[0])
        require_source_postimage_receipt(transition_dir.parent, latest[0])
        if journal_path.exists() or journal_path.is_symlink():
            prior = _validate_journal(read_protected_json(journal_path), key_for_candidate)
            if checked["revision"] < prior["revision"]:
                raise ValueError("stale chat transition journal replay")
            if checked["revision"] == prior["revision"]:
                if checked != prior:
                    raise ValueError("conflicting chat transition journal revision")
                return {"status": "unchanged", "key": key_for_candidate,
                        "revision": checked["revision"]}
            if prior["phase"] in {"blocked", "failed", "promoted"}:
                raise ValueError("terminal chat transition journal cannot be reopened")
        if checked["phase"] == "ready-to-promote":
            from chat_transition import verify_owner_tasks
            verify_owner_tasks(docker, checked)
        atomic_private_json(journal_path, checked)
    return {"status": "accepted", "key": key_for_candidate, "revision": checked["revision"]}


def verify_chat_response(envelope, key: bytes, nonce: str, ready: dict, profile: dict, now=None):
    """Check the signed candidate against a separately verified active lease.

    This verifies metadata only; it grants no permissions and performs no
    activation. The sending controller must attest the exact running tasks.
    """
    now = int(time.time()) if now is None else now
    request_mac(key, nonce)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or type(envelope.get("version")) is not int or envelope["version"] != 1
            or envelope.get("nonce") != nonce or not isinstance(envelope.get("signature"), str)
            or not hmac.compare_digest(chat_response(envelope["payload"], key, nonce)["signature"], envelope["signature"])):
        raise ValueError("invalid signed chat candidate response")
    snapshot = envelope["payload"]
    fields = {"version", "generatedAt", "expiresAt", "activeGeneration", "desiredGeneration",
              "temporaryModelId", "source", "candidate"}
    if (not isinstance(snapshot, dict) or set(snapshot) != fields
            or type(snapshot.get("version")) is not int or snapshot["version"] != 1
            or type(snapshot.get("generatedAt")) is not int or type(snapshot.get("expiresAt")) is not int
            or snapshot["generatedAt"] > now + 10 or snapshot["expiresAt"] <= now
            or not 0 < snapshot["expiresAt"] - snapshot["generatedAt"] <= 60
            or not isinstance(snapshot.get("desiredGeneration"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", snapshot["desiredGeneration"])):
        raise ValueError("invalid or expired chat candidate lease")
    active = validate_ready(ready, profile, now=now)
    if (snapshot["activeGeneration"] != ready["generation"]
            or snapshot["expiresAt"] > ready["expiresAt"]):
        raise ValueError("chat candidate is not bound to the current readiness lease")
    source, candidate = snapshot["source"], snapshot["candidate"]
    matches = [model for model in active if model["role"] == "chat"
               and {k: v for k, v in model.items() if k not in {"role", "service"}} == source]
    if len(matches) != 1 or not isinstance(candidate, dict):
        raise ValueError("chat candidate source is not the active task")
    temporary = {"version": 1, "generation": snapshot["desiredGeneration"],
                 "generatedAt": snapshot["generatedAt"], "expiresAt": snapshot["expiresAt"],
                 "models": [candidate]}
    target = validate_ready(temporary, profile, now=now)[0]
    if (target["role"] != "chat" or target["instance"] != matches[0]["instance"]
            or target["routeService"] != profile["instances"][target["instance"]]["service"] + "-" + target["instanceGeneration"][:12]
            or target["id"] == matches[0]["id"] or target["serviceId"] == matches[0]["serviceId"]
            or target["taskId"] == matches[0]["taskId"]
            or snapshot["temporaryModelId"] != "migration/chat-" + target["instanceGeneration"][:24]):
        raise ValueError("chat candidate differs from the protected profile")
    return snapshot


def make_server(host: str, port: int, ready_path: Path, profile_path: Path, key: bytes,
                pins_path: Path | None = None, catalog_path: Path | None = None,
                budgets_path: Path | None = None, chat_candidate_path: Path | None = None,
                desired_path: Path | None = None) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "ai-stand-local-model-ready"

        def log_message(self, _format, *args):
            return

        def do_GET(self):
            if self.path not in {"/v1/local-models", "/v1/chat-candidate", "/v1/chat-state"}:
                self.send_error(404)
                return
            nonce = self.headers.get("X-AI-Stand-Nonce", "")
            supplied = self.headers.get("X-AI-Stand-MAC", "")
            try:
                expected = request_mac(key, nonce)
                if not hmac.compare_digest(expected, supplied):
                    self.send_error(403)
                    return
                source = read_protected_json(ready_path)
                profile = read_protected_json(profile_path)
                if pins_path is not None:
                    if catalog_path is None:
                        raise ValueError("active bundle catalog is missing")
                    pins = read_protected_json(pins_path)
                    budgets = read_protected_json(budgets_path) if budgets_path else None
                    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
                    validate_bundle(source, profile, catalog, pins, budgets)
                    ready = source["ready"]
                else:
                    ready = source
                validate_ready(ready, profile)
                if self.path == "/v1/chat-candidate":
                    if (chat_candidate_path is None or desired_path is None or pins_path is None
                            or catalog_path is None or budgets_path is None):
                        raise ValueError("chat candidate relay inputs are missing")
                    from chat_candidate import validate_candidate
                    snapshot = read_protected_json(chat_candidate_path)
                    desired = read_protected_json(desired_path)
                    validate_candidate(snapshot, source, desired, profile, catalog, pins, budgets)
                    body = canonical(chat_response(snapshot, key, nonce))
                elif self.path == "/v1/chat-state":
                    if (pins_path is None or catalog_path is None or budgets_path is None
                            or desired_path is None):
                        raise ValueError("authoritative chat state relay inputs are missing")
                    from desired import plan as model_plan
                    from runtime_stage import check_desired_receipt
                    _, ready_models = validate_bundle(source, profile, catalog, pins, budgets)
                    desired = read_protected_json(desired_path)
                    desired_plan = model_plan(desired, profile["instances"], catalog)
                    receipt = read_protected_json(desired_path.with_name("desired-receipt.json"))
                    check_desired_receipt(receipt, desired, desired_plan["generation"], int(time.time()))
                    candidate = None
                    terminal = None
                    rollback_terminal = None
                    if chat_candidate_path is not None and chat_candidate_path.exists():
                        from chat_candidate import validate_candidate
                        from chat_transition import (_rollback_marker_path, _validate_rollback_marker,
                                                     transition_key)
                        candidate = read_protected_json(chat_candidate_path)
                        state_root = Path(chat_candidate_path).parent
                        marker_path = _rollback_marker_path(state_root, transition_key(candidate))
                        if marker_path.is_symlink():
                            raise ValueError("unsafe chat rollback marker")
                        if marker_path.is_file():
                            marker = _validate_rollback_marker(read_protected_json(marker_path),
                                                               transition_key(candidate))
                            if marker["phase"] == "complete":
                                rollback_candidate = read_protected_json(chat_candidate_path)
                                rollback_terminal = chat_rollback_terminal_receipt(
                                    rollback_candidate, source, state_root, key=key, now=int(time.time()))
                                candidate = None
                            else:
                                # An interrupted rollback still needs the exact
                                # candidate lease so the owner node can resume
                                # its protected restore job. Its marker blocks
                                # every promotion path meanwhile.
                                validate_candidate(candidate, source, desired, profile, catalog, pins, budgets)
                        else:
                            try:
                                validate_candidate(candidate, source, desired, profile, catalog, pins, budgets)
                            except ValueError:
                                if not _candidate_is_committed(candidate, source, desired, profile, catalog,
                                                               state_root):
                                    raise
                                terminal = chat_terminal_receipt(candidate, source, state_root, now=int(time.time()))
                                candidate = None
                    now = int(time.time())
                    lease_until = min(now + 45, source["ready"]["expiresAt"], receipt["expiresAt"])
                    if candidate is not None:
                        lease_until = min(lease_until, candidate["expiresAt"])
                    if lease_until <= now:
                        raise ValueError("authoritative chat state has no fresh lease")
                    payload = {"version": 1, "generatedAt": now, "expiresAt": lease_until,
                               "catalogSha256": hashlib.sha256(canonical(catalog)).hexdigest(),
                               "active": source, "desired": desired, "profile": profile,
                               "pins": pins, "budgets": budgets, "desiredReceipt": receipt,
                               "candidate": candidate, "terminal": terminal,
                               "rollbackTerminal": rollback_terminal}
                    payload["stateHash"] = hashlib.sha256(canonical(_chat_state_identity(payload))).hexdigest()
                    body = canonical(chat_state_response(payload, key, nonce))
                else:
                    body = canonical(sign_ready_response(ready, key, nonce))
                if len(body) > MAX_BYTES:
                    raise ValueError("readiness inventory exceeds limit")
            except (OSError, ValueError, json.JSONDecodeError):
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path == "/v1/chat-source-route-closed" and chat_candidate_path is not None:
                nonce = self.headers.get("X-AI-Stand-Nonce", "")
                supplied = self.headers.get("X-AI-Stand-MAC", "")
                try:
                    if not hmac.compare_digest(request_mac(key, nonce), supplied):
                        self.send_error(403)
                        return
                    raw_length = self.headers.get("Content-Length", "")
                    if not raw_length.isascii() or not raw_length.isdecimal() or int(raw_length) > MAX_BYTES:
                        raise ValueError("closed-route receipt size is invalid")
                    envelope = json.loads(self.rfile.read(int(raw_length)))
                    if (not isinstance(envelope, dict) or set(envelope) !=
                            {"version", "receipt", "signature"} or envelope.get("version") != 1
                            or not hmac.compare_digest(chat_source_route_closed_signature(
                                envelope["receipt"], key, nonce), str(envelope.get("signature", "")))):
                        raise ValueError("closed-route receipt request is invalid")
                    accepted = accept_chat_source_route_closed(
                        envelope["receipt"], key=key, nonce=nonce, signature=envelope["signature"],
                        candidate_path=chat_candidate_path)
                    body = canonical({"version": 1, "nonce": nonce, "payload": accepted,
                                      "signature": hmac.new(key, b"ai-stand-chat-source-route-closed-response\\0"
                                          + nonce.encode("ascii") + b"\\0" + canonical(accepted),
                                          hashlib.sha256).hexdigest()})
                except (OSError, ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError):
                    self.send_error(503)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/v1/chat-source-restore-result" and chat_candidate_path is not None:
                nonce = self.headers.get("X-AI-Stand-Nonce", "")
                supplied = self.headers.get("X-AI-Stand-MAC", "")
                try:
                    if not hmac.compare_digest(request_mac(key, nonce), supplied):
                        self.send_error(403)
                        return
                    raw_length = self.headers.get("Content-Length", "")
                    if not raw_length.isascii() or not raw_length.isdecimal() or int(raw_length) > MAX_BYTES:
                        raise ValueError("chat source restore result size is invalid")
                    envelope = json.loads(self.rfile.read(int(raw_length)))
                    if (not isinstance(envelope, dict) or set(envelope) !=
                            {"version", "receipt", "result", "signature"}
                            or envelope.get("version") != 1
                            or not hmac.compare_digest(chat_source_restore_result_signature(
                                envelope["receipt"], envelope["result"], key, nonce),
                                str(envelope.get("signature", "")))):
                        raise ValueError("chat source restore result request is invalid")
                    receipt = accept_chat_source_restore_result(
                        envelope["receipt"], envelope["result"], key=key,
                        candidate_path=chat_candidate_path, active_path=ready_path)
                    body = canonical(chat_source_restore_result_response(receipt, key, nonce))
                    if len(body) > MAX_BYTES:
                        raise ValueError("chat source restore result response exceeds limit")
                except (OSError, ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError,
                        subprocess.SubprocessError):
                    self.send_error(503)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/v1/chat-source-restore-permit" and chat_candidate_path is not None:
                nonce = self.headers.get("X-AI-Stand-Nonce", "")
                supplied = self.headers.get("X-AI-Stand-MAC", "")
                try:
                    if not hmac.compare_digest(request_mac(key, nonce), supplied):
                        self.send_error(403)
                        return
                    raw_length = self.headers.get("Content-Length", "")
                    if not raw_length.isascii() or not raw_length.isdecimal() or int(raw_length) > MAX_BYTES:
                        raise ValueError("chat source restore request size is invalid")
                    envelope = json.loads(self.rfile.read(int(raw_length)))
                    if (not isinstance(envelope, dict) or set(envelope) !=
                            {"version", "receipt", "restoreNonce", "signature"}
                            or envelope.get("version") != 1
                            or not hmac.compare_digest(chat_source_restore_request_signature(
                                envelope["receipt"], envelope["restoreNonce"], key, nonce),
                                str(envelope.get("signature", "")))):
                        raise ValueError("chat source restore request shape or signature is invalid")
                    permit = issue_chat_source_restore_permit(
                        envelope["receipt"], restore_nonce=envelope["restoreNonce"], key=key,
                        candidate_path=chat_candidate_path, active_path=ready_path)
                    body = canonical(chat_source_restore_response(permit, key, nonce))
                    if len(body) > MAX_BYTES:
                        raise ValueError("chat source restore permit exceeds limit")
                except (OSError, ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError,
                        subprocess.SubprocessError):
                    self.send_error(503)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/v1/chat-source-postimage" and chat_candidate_path is not None:
                nonce = self.headers.get("X-AI-Stand-Nonce", "")
                supplied = self.headers.get("X-AI-Stand-MAC", "")
                try:
                    if not hmac.compare_digest(request_mac(key, nonce), supplied):
                        self.send_error(403)
                        return
                    raw_length = self.headers.get("Content-Length", "")
                    if not raw_length.isascii() or not raw_length.isdecimal() or int(raw_length) > MAX_BYTES:
                        raise ValueError("chat source postimage request size is invalid")
                    envelope = json.loads(self.rfile.read(int(raw_length)))
                    if (not isinstance(envelope, dict) or set(envelope) != {"version", "receipt", "signature"}
                            or envelope.get("version") != 1):
                        raise ValueError("chat source postimage request shape is invalid")
                    receipt = accept_chat_source_postimage(
                        envelope["receipt"], key=key, nonce=nonce, signature=envelope["signature"],
                        candidate_path=chat_candidate_path, active_path=ready_path)
                    body = canonical(chat_source_postimage_response(receipt, key, nonce))
                    if len(body) > MAX_BYTES:
                        raise ValueError("chat source postimage response exceeds limit")
                except (OSError, ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError,
                        subprocess.SubprocessError):
                    self.send_error(503)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/v1/chat-source-snapshot" and chat_candidate_path is not None:
                nonce = self.headers.get("X-AI-Stand-Nonce", "")
                supplied = self.headers.get("X-AI-Stand-MAC", "")
                try:
                    if not hmac.compare_digest(request_mac(key, nonce), supplied):
                        self.send_error(403)
                        return
                    raw_length = self.headers.get("Content-Length", "")
                    if not raw_length.isascii() or not raw_length.isdecimal() or int(raw_length) > MAX_BYTES:
                        raise ValueError("chat source snapshot request size is invalid")
                    envelope = json.loads(self.rfile.read(int(raw_length)))
                    if (not isinstance(envelope, dict) or set(envelope) != {"version", "receipt", "signature"}
                            or envelope.get("version") != 1):
                        raise ValueError("chat source snapshot request shape is invalid")
                    receipt = accept_chat_source_snapshot(
                        envelope["receipt"], key=key, nonce=nonce, signature=envelope["signature"],
                        candidate_path=chat_candidate_path, active_path=ready_path)
                    body = canonical(chat_source_snapshot_response(receipt, key, nonce))
                    if len(body) > MAX_BYTES:
                        raise ValueError("chat source snapshot response exceeds limit")
                except (OSError, ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError,
                        subprocess.SubprocessError):
                    self.send_error(503)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if (self.path != "/v1/chat-transition" or chat_candidate_path is None
                    or desired_path is None or pins_path is None or catalog_path is None
                    or budgets_path is None):
                self.send_error(404)
                return
            nonce = self.headers.get("X-AI-Stand-Nonce", "")
            supplied = self.headers.get("X-AI-Stand-MAC", "")
            try:
                if not hmac.compare_digest(request_mac(key, nonce), supplied):
                    self.send_error(403)
                    return
                raw_length = self.headers.get("Content-Length", "")
                if not raw_length.isascii() or not raw_length.isdecimal() or int(raw_length) > MAX_BYTES:
                    raise ValueError("chat transition request size is invalid")
                envelope = json.loads(self.rfile.read(int(raw_length)))
                if (not isinstance(envelope, dict) or set(envelope) != {"version", "journal", "signature"}
                        or type(envelope.get("version")) is not int or envelope["version"] != 1):
                    raise ValueError("chat transition request shape is invalid")
                receipt = accept_chat_transition_journal(
                    envelope["journal"], key=key, nonce=nonce, signature=envelope["signature"],
                    candidate_path=chat_candidate_path, active_path=ready_path,
                    desired_path=desired_path, profile_path=profile_path, pins_path=pins_path,
                    budgets_path=budgets_path, catalog_path=catalog_path)
                body = canonical(chat_transition_receipt(receipt, key, nonce))
                if len(body) > MAX_BYTES:
                    raise ValueError("chat transition receipt exceeds limit")
            except (OSError, ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError,
                    subprocess.SubprocessError):
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def fetch_ready(url: str, key: bytes, profile: dict, expected_generation: str | None = None,
                minimum_generated_at: int = 0, timeout: int = 5) -> tuple[dict, list[dict]]:
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid local model relay URL") from error
    if (parsed.scheme != "http" or not parsed.hostname
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or port is None or not 1024 <= port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/local-models" or parsed.query or parsed.fragment):
        raise ValueError("invalid local model relay URL")
    nonce = secrets.token_hex(32)
    request = urllib.request.Request(url, headers={"X-AI-Stand-Nonce": nonce,
                                                   "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(body) > MAX_BYTES:
                raise ValueError("invalid local model relay response")
    except (OSError, urllib.error.URLError) as error:
        raise ValueError("local model relay unavailable") from error
    try:
        envelope = json.loads(body)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("invalid local model relay response") from error
    return verify_ready_response(envelope, key, nonce, profile,
                                 expected_generation=expected_generation,
                                 minimum_generated_at=minimum_generated_at)


def fetch_chat_candidate(url: str, key: bytes, ready: dict, profile: dict, *, timeout: int = 5) -> dict:
    """Fetch a candidate from the existing controller; never activate it."""
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid chat candidate relay URL") from error
    if (parsed.scheme != "http" or not parsed.hostname
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or port is None or not 1024 <= port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/chat-candidate" or parsed.query or parsed.fragment):
        raise ValueError("invalid chat candidate relay URL")
    nonce = secrets.token_hex(32)
    request = urllib.request.Request(url, headers={"X-AI-Stand-Nonce": nonce,
                                                   "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(body) > MAX_BYTES:
                raise ValueError("invalid chat candidate relay response")
        envelope = json.loads(body)
    except urllib.error.HTTPError as error:
        # HTTPError is also a response stream. Close rejected relay responses
        # explicitly so a normal fail-closed 403 does not leak its socket.
        error.close()
        raise ValueError("chat candidate relay unavailable or invalid") from error
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("chat candidate relay unavailable or invalid") from error
    return verify_chat_response(envelope, key, nonce, ready, profile)


def fetch_chat_state(url: str, key: bytes, catalog_path: Path, *, timeout: int = 5) -> dict:
    """Fetch a signed, short-lived, read-only cache of authoritative model metadata."""
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid chat model-state relay URL") from error
    if (parsed.scheme != "http" or not parsed.hostname
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or port is None or not 1024 <= port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/chat-state" or parsed.query or parsed.fragment
            or type(timeout) is not int or not 1 <= timeout <= 30):
        raise ValueError("invalid chat model-state relay URL")
    nonce = secrets.token_hex(32)
    request = urllib.request.Request(url, headers={"X-AI-Stand-Nonce": nonce,
                                                   "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(body) > MAX_BYTES:
                raise ValueError("invalid chat model-state relay response")
        envelope = json.loads(body)
    except urllib.error.HTTPError as error:
        error.close()
        raise ValueError("chat model-state relay unavailable or invalid") from error
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("chat model-state relay unavailable or invalid") from error
    return verify_chat_state_response(envelope, key, nonce, catalog_path)


def publish_chat_source_snapshot(url: str, key: bytes, receipt: dict, *, timeout: int = 5) -> dict:
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid chat source snapshot relay URL") from error
    if (parsed.scheme != "http" or not parsed.hostname
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or port is None or not 1024 <= port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/chat-source-snapshot" or parsed.query or parsed.fragment
            or type(timeout) is not int or not 1 <= timeout <= 30):
        raise ValueError("invalid chat source snapshot relay URL")
    nonce = secrets.token_hex(32)
    body = canonical({"version": 1, "receipt": receipt,
                      "signature": chat_source_snapshot_signature(receipt, key, nonce)})
    if len(body) > MAX_BYTES:
        raise ValueError("chat source snapshot receipt exceeds limit")
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "Content-Length": str(len(body)),
        "X-AI-Stand-Nonce": nonce, "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(raw) > MAX_BYTES:
                raise ValueError("invalid chat source snapshot relay response")
        envelope = json.loads(raw)
    except urllib.error.HTTPError as error:
        error.close()
        raise ValueError("chat source snapshot relay rejected the preimage") from error
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("chat source snapshot relay unavailable or invalid") from error
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or envelope.get("version") != 1 or envelope.get("nonce") != nonce
            or not hmac.compare_digest(chat_source_snapshot_response(envelope.get("payload"), key, nonce)["signature"],
                                       str(envelope.get("signature", "")))
            or envelope["payload"].get("snapshotSha256") != receipt.get("snapshotSha256")
            or envelope["payload"].get("key") != receipt.get("key")):
        raise ValueError("chat source snapshot relay receipt does not match the preimage")
    return envelope["payload"]


def publish_chat_source_postimage(url: str, key: bytes, receipt: dict, *, timeout: int = 5) -> dict:
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid chat source postimage relay URL") from error
    if (parsed.scheme != "http" or not parsed.hostname
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or port is None or not 1024 <= port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/chat-source-postimage" or parsed.query or parsed.fragment
            or type(timeout) is not int or not 1 <= timeout <= 30):
        raise ValueError("invalid chat source postimage relay URL")
    nonce = secrets.token_hex(32)
    body = canonical({"version": 1, "receipt": receipt,
                      "signature": chat_source_postimage_signature(receipt, key, nonce)})
    if len(body) > MAX_BYTES:
        raise ValueError("chat source postimage receipt exceeds limit")
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "Content-Length": str(len(body)),
        "X-AI-Stand-Nonce": nonce, "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(raw) > MAX_BYTES:
                raise ValueError("invalid chat source postimage relay response")
        envelope = json.loads(raw)
    except urllib.error.HTTPError as error:
        error.close()
        raise ValueError("chat source postimage relay rejected the receipt") from error
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("chat source postimage relay unavailable or invalid") from error
    expected = chat_source_postimage_response(envelope.get("payload") if isinstance(envelope, dict) else {}, key, nonce)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or envelope.get("version") != 1 or envelope.get("nonce") != nonce
            or not hmac.compare_digest(expected["signature"], str(envelope.get("signature", "")))
            or not isinstance(envelope.get("payload"), dict)
            or envelope["payload"].get("status") not in {"accepted", "unchanged"}
            or envelope["payload"].get("postimageSha256") != receipt.get("postimageSha256")
            or envelope["payload"].get("key") != receipt.get("key")):
        raise ValueError("chat source postimage relay receipt does not match the attested state")
    return envelope["payload"]


def publish_chat_source_route_closed(url: str, key: bytes, receipt: dict, *, timeout: int = 5) -> dict:
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "http" or not parsed.hostname or parsed.port is None
            or not 1024 <= parsed.port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/chat-source-route-closed" or parsed.query or parsed.fragment
            or type(timeout) is not int or not 1 <= timeout <= 30):
        raise ValueError("invalid chat closed-route relay URL")
    nonce = secrets.token_hex(32)
    receipt_signature = chat_source_route_closed_signature(receipt, key, nonce)
    body = canonical({"version": 1, "receipt": receipt, "signature": receipt_signature})
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "Content-Length": str(len(body)),
        "X-AI-Stand-Nonce": nonce, "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(raw) > MAX_BYTES:
                raise ValueError("invalid closed-route relay response")
        envelope = json.loads(raw)
    except urllib.error.HTTPError as error:
        error.close()
        raise ValueError("chat closed-route relay rejected the receipt") from error
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("chat closed-route relay unavailable") from error
    payload = envelope.get("payload") if isinstance(envelope, dict) else None
    expected = hmac.new(key, b"ai-stand-chat-source-route-closed-response\\0" + nonce.encode("ascii")
                        + b"\\0" + canonical(payload), hashlib.sha256).hexdigest()
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or envelope.get("version") != 1 or envelope.get("nonce") != nonce
            or not hmac.compare_digest(expected, str(envelope.get("signature", "")))
            or payload.get("key") != receipt.get("key")
            or payload.get("status") not in {"accepted", "unchanged"}
            or not re.fullmatch(r"[a-f0-9]{64}", str(payload.get("receiptSha256", "")))):
        raise ValueError("chat closed-route response differs from the submitted receipt")
    return payload


def request_chat_source_restore_permit(url: str, key: bytes, receipt: dict, *,
                                      restore_nonce: str | None = None, timeout: int = 5) -> dict:
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid chat source restore relay URL") from error
    if (parsed.scheme != "http" or not parsed.hostname
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or port is None or not 1024 <= port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/chat-source-restore-permit" or parsed.query or parsed.fragment
            or type(timeout) is not int or not 1 <= timeout <= 30):
        raise ValueError("invalid chat source restore relay URL")
    if restore_nonce is not None and not re.fullmatch(r"[a-f0-9]{24}", str(restore_nonce)):
        raise ValueError("invalid chat source restore nonce")
    nonce = secrets.token_hex(32)
    body = canonical({"version": 1, "receipt": receipt, "restoreNonce": restore_nonce,
                      "signature": chat_source_restore_request_signature(receipt, restore_nonce, key, nonce)})
    if len(body) > MAX_BYTES:
        raise ValueError("chat source restore request exceeds limit")
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "Content-Length": str(len(body)),
        "X-AI-Stand-Nonce": nonce, "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(raw) > MAX_BYTES:
                raise ValueError("invalid chat source restore permit response")
        envelope = json.loads(raw)
    except urllib.error.HTTPError as error:
        error.close()
        raise ValueError("chat source restore relay rejected the permit request") from error
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("chat source restore relay unavailable or invalid") from error
    expected = chat_source_restore_response(envelope.get("payload") if isinstance(envelope, dict) else {}, key, nonce)
    permit = envelope.get("payload") if isinstance(envelope, dict) else None
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or envelope.get("version") != 1 or envelope.get("nonce") != nonce
            or not hmac.compare_digest(expected["signature"], str(envelope.get("signature", "")))
            or not isinstance(permit, dict)
            or (restore_nonce is not None and permit.get("nonce") != restore_nonce)
            or permit.get("transitionKey") != receipt.get("key")
            or permit.get("preimageSha256") != receipt.get("preimageSha256")
            or permit.get("postimageSha256") != receipt.get("postimageSha256")
            or ((permit.get("routeCloseReceiptSha256") is None) !=
                (permit.get("closedRouteMapSha256") is None))
            or (permit.get("routeCloseReceiptSha256") is not None and
                not re.fullmatch(r"[a-f0-9]{64}", str(permit.get("routeCloseReceiptSha256"))))
            or (permit.get("closedRouteMapSha256") is not None and
                not re.fullmatch(r"[a-f0-9]{64}", str(permit.get("closedRouteMapSha256"))))
            or not hmac.compare_digest(chat_source_restore_permit_signature(permit, key),
                                       str(permit.get("signature", "")))):
        raise ValueError("chat source restore permit is not bound to the accepted receipt")
    return permit


def publish_chat_source_restore_result(url: str, key: bytes, receipt: dict, result: dict, *, timeout: int = 5) -> dict:
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid chat source restore result relay URL") from error
    if (parsed.scheme != "http" or not parsed.hostname
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or port is None or not 1024 <= port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/chat-source-restore-result" or parsed.query or parsed.fragment
            or type(timeout) is not int or not 1 <= timeout <= 30):
        raise ValueError("invalid chat source restore result relay URL")
    nonce = secrets.token_hex(32)
    body = canonical({"version": 1, "receipt": receipt, "result": result,
                      "signature": chat_source_restore_result_signature(receipt, result, key, nonce)})
    if len(body) > MAX_BYTES:
        raise ValueError("chat source restore result exceeds limit")
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "Content-Length": str(len(body)),
        "X-AI-Stand-Nonce": nonce, "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(raw) > MAX_BYTES:
                raise ValueError("invalid chat source restore result receipt")
        envelope = json.loads(raw)
    except urllib.error.HTTPError as error:
        error.close()
        raise ValueError("chat source restore result relay rejected the receipt") from error
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("chat source restore result relay unavailable or invalid") from error
    expected = chat_source_restore_result_response(
        envelope.get("payload") if isinstance(envelope, dict) else {}, key, nonce)
    payload = envelope.get("payload") if isinstance(envelope, dict) else None
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or envelope.get("version") != 1 or envelope.get("nonce") != nonce
            or not hmac.compare_digest(expected["signature"], str(envelope.get("signature", "")))
            or not isinstance(payload, dict) or payload.get("status") != "complete"
            or payload.get("key") != receipt.get("key")
            or payload.get("phase") != "complete"
            or not re.fullmatch(r"[a-f0-9]{64}", str(payload.get("terminalReceiptSha256", "")))):
        raise ValueError("chat source restore result receipt does not match the request")
    return payload


def publish_chat_transition(url: str, key: bytes, journal: dict, *, timeout: int = 5) -> dict:
    """Send the OpenClaw owner journal to its authoritative model-state relay."""
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid chat transition relay URL") from error
    if (parsed.scheme != "http" or not parsed.hostname
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or port is None or not 1024 <= port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/chat-transition" or parsed.query or parsed.fragment
            or type(timeout) is not int or not 1 <= timeout <= 30):
        raise ValueError("invalid chat transition relay URL")
    nonce = secrets.token_hex(32)
    envelope = {"version": 1, "journal": journal,
                "signature": chat_transition_signature(journal, key, nonce)}
    body = canonical(envelope)
    if len(body) > MAX_BYTES:
        raise ValueError("chat transition journal exceeds limit")
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "Content-Length": str(len(body)),
        "X-AI-Stand-Nonce": nonce, "X-AI-Stand-MAC": request_mac(key, nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(raw) > MAX_BYTES:
                raise ValueError("invalid chat transition relay receipt")
        envelope = json.loads(raw)
    except urllib.error.HTTPError as error:
        error.close()
        raise ValueError("chat transition relay unavailable or rejected the journal") from error
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("chat transition relay unavailable or invalid") from error
    expected = chat_transition_receipt(envelope.get("payload") if isinstance(envelope, dict) else {}, key, nonce)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or envelope.get("version") != 1 or envelope.get("nonce") != nonce
            or not hmac.compare_digest(expected["signature"], str(envelope.get("signature", "")))
            or not isinstance(envelope.get("payload"), dict)
            or envelope["payload"].get("status") not in {"accepted", "unchanged"}
            or envelope["payload"].get("revision") != journal.get("revision")):
        raise ValueError("chat transition relay receipt does not match the journal")
    return envelope["payload"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "fetch"))
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--ready", type=Path)
    parser.add_argument("--pins", type=Path)
    parser.add_argument("--budgets", type=Path)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8092)
    parser.add_argument("--url")
    parser.add_argument("--out", type=Path, help="write verified metadata atomically to a protected node-local file")
    parser.add_argument("--expected-generation")
    parser.add_argument("--minimum-generated-at", type=int, default=0)
    args = parser.parse_args()
    key = read_relay_key(args.key)
    if args.mode == "serve":
        if args.ready is None or args.url or args.out or not 1024 <= args.port <= 65535:
            parser.error("serve requires a ready file and a nonprivileged port")
        if bool(args.pins) != bool(args.catalog) or (args.budgets and not args.pins):
            parser.error("bundle serving requires both image pins and catalog")
        server = make_server(args.bind, args.port, args.ready, args.profile, key,
                             args.pins, args.catalog, args.budgets)
        server.serve_forever()
    else:
        if not args.url or args.ready:
            parser.error("fetch requires a URL")
        previous = None
        if args.out and args.out.exists():
            previous = read_protected_json(args.out)
            if not isinstance(previous, dict) or type(previous.get("generatedAt")) is not int:
                raise ValueError("invalid previous local model snapshot")
        floor = max(args.minimum_generated_at, previous["generatedAt"] if previous else 0)
        payload, _ = fetch_ready(args.url, key, read_protected_json(args.profile),
                                 args.expected_generation, floor)
        if previous and payload["generatedAt"] == previous["generatedAt"] and payload != previous:
            raise ValueError("conflicting local model snapshot at the same timestamp")
        if args.out:
            atomic_private_json(args.out, payload)
            print(json.dumps({"status": "received", "generation": payload["generation"],
                              "expiresAt": payload["expiresAt"]}, separators=(",", ":")))
        else:
            print(json.dumps(payload, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
