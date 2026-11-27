"""Protected bookkeeping for retiring a failed, owner-scoped chat candidate.

The actual withdrawal and stop are performed by ``retire_runtime``.  This
module binds that existing proof path to a failed candidate and a later
desired generation, then archives the candidate only after the retirement
record says the owner fence was released and the exact service is stopped.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import time

from desired import read_protected_json
from publish_ready import atomic_private_json


SHA = re.compile(r"^[a-f0-9]{64}$")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def candidate_digest(candidate):
    return hashlib.sha256(canonical(candidate)).hexdigest()


def desired_digest(desired):
    return hashlib.sha256(canonical(desired)).hexdigest()


def retirement_paths(state_root: Path, key: str):
    if not SHA.fullmatch(str(key)):
        raise ValueError("invalid failed chat transaction key")
    root = Path(state_root) / "failed-chat-candidates"
    if root.is_symlink():
        raise ValueError("unsafe failed chat candidate audit directory")
    root.mkdir(mode=0o700, exist_ok=True)
    info = root.stat()
    if info.st_uid != 0 or (info.st_mode & 0o777) != 0o700:
        raise ValueError("failed chat candidate audit directory must be root-owned 0700")
    retire_root = Path(state_root) / "retire"
    if retire_root.is_symlink():
        raise ValueError("unsafe model retirement directory")
    retire_root.mkdir(mode=0o700, exist_ok=True)
    retire_info = retire_root.stat()
    if retire_info.st_uid != 0 or (retire_info.st_mode & 0o777) != 0o700:
        raise ValueError("model retirement directory must be root-owned 0700")
    return root / f"{key}.json", retire_root / f"chat-failed-{key}.json"


def prepare_failed_candidate(*, state_root: Path, candidate: dict, active: dict, desired: dict,
                             desired_generation: str, rollback_key: bytes, now: int | None = None):
    """Bind failed terminal evidence to a genuinely newer desired generation.

    A same-generation retry remains rejected. This returns a retirement record
    only after the local manager can reconstruct the exact HMAC rollback
    terminal proof from the protected transition journal.
    """
    from ready_relay import chat_rollback_terminal_receipt
    from chat_transition import transition_key

    now = int(time.time()) if now is None else now
    key = transition_key(candidate)
    source_generation = active.get("ready", {}).get("generation") if isinstance(active, dict) else None
    if (not isinstance(desired_generation, str) or not SHA.fullmatch(desired_generation)
            or not isinstance(source_generation, str) or not SHA.fullmatch(source_generation)
            or candidate.get("activeGeneration") != source_generation
            or candidate.get("desiredGeneration") == desired_generation
            or candidate.get("source", {}).get("id") != _active_chat_default(active)):
        return None
    terminal = chat_rollback_terminal_receipt(candidate, active, Path(state_root), key=rollback_key, now=now)
    candidate_hash = candidate_digest(candidate)
    audit_path, record_path = retirement_paths(Path(state_root), key)
    desired_sha = desired_digest(desired)
    record = {"version": 1, "targetGeneration": source_generation,
              "services": [{"instance": candidate["candidate"]["instance"],
                            "instanceGeneration": candidate["candidate"]["instanceGeneration"],
                            "routeService": candidate["candidate"]["routeService"],
                            "serviceId": candidate["candidate"]["serviceId"],
                            "id": candidate["temporaryModelId"]}],
              "phase": "awaiting-consumer-withdrawal",
              "candidateBinding": {"failedGeneration": candidate["desiredGeneration"],
                                   "newDesiredGeneration": desired_generation,
                                   "desiredSha256": desired_sha}}
    audit = {"version": 1, "key": key, "candidateSha256": candidate_hash,
             "failedGeneration": candidate["desiredGeneration"], "sourceGeneration": source_generation,
             "newDesiredGeneration": desired_generation, "desiredSha256": desired_sha,
             "candidate": candidate,
             "rollbackTerminal": terminal, "phase": "withdrawal-pending"}
    if audit_path.exists() or audit_path.is_symlink():
        prior = read_protected_json(audit_path)
        prior_terminal = prior.get("rollbackTerminal") if isinstance(prior, dict) else None
        terminal_binding = {name: value for name, value in terminal.items()
                            if name not in {"generatedAt", "expiresAt", "receiptSha256", "signature"}}
        prior_binding = ({name: value for name, value in prior_terminal.items()
                          if name not in {"generatedAt", "expiresAt", "receiptSha256", "signature"}}
                         if isinstance(prior_terminal, dict) else None)
        if (not isinstance(prior, dict) or prior.get("key") != key
                or prior.get("candidateSha256") != candidate_hash
                or prior.get("failedGeneration") != candidate["desiredGeneration"]
                or prior.get("sourceGeneration") != source_generation
                or prior.get("candidate") != candidate
                or not isinstance(prior.get("rollbackTerminal"), dict)
                or prior["rollbackTerminal"].get("phase") != "rolled-back"
                or prior["rollbackTerminal"].get("key") != key
                or prior["rollbackTerminal"].get("candidateLeaseSha256") != candidate_hash
                or prior["rollbackTerminal"].get("sourceGeneration") != source_generation
                or prior["rollbackTerminal"].get("targetGeneration") != candidate["desiredGeneration"]
                or prior_binding != terminal_binding):
            raise ValueError("failed chat candidate audit belongs to another transaction")
        if (prior.get("newDesiredGeneration") != desired_generation
                or prior.get("desiredSha256") != desired_sha):
            prior_record = read_protected_json(record_path) if record_path.exists() else None
            if (prior.get("phase") != "withdrawal-pending"
                    or (isinstance(prior_record, dict)
                        and prior_record.get("phase") != "awaiting-consumer-withdrawal")):
                raise ValueError("desired changed after failed candidate retirement began")
            prior.update({"newDesiredGeneration": desired_generation, "desiredSha256": desired_sha})
            audit = prior
            atomic_private_json(audit_path, audit)
        audit = prior
        if prior_terminal != terminal:
            audit["rollbackTerminal"] = terminal
            atomic_private_json(audit_path, audit)
        if audit.get("phase") == "complete":
            return audit, record, audit_path, record_path
    else:
        atomic_private_json(audit_path, audit)
    if record_path.exists() or record_path.is_symlink():
        prior_record = read_protected_json(record_path)
        if (isinstance(prior_record, dict)
                and prior_record.get("phase") == "awaiting-consumer-withdrawal"
                and prior_record.get("candidateBinding") != record["candidateBinding"]):
            prior_record = {**prior_record, **record,
                            "candidateServiceSpecSha256": prior_record.get("candidateServiceSpecSha256")}
            atomic_private_json(record_path, prior_record)
            for suffix in (".ack.json", ".route-withdrawal.json"):
                receipt = record_path.with_suffix(suffix)
                if receipt.exists() and not receipt.is_symlink():
                    receipt.unlink()
            record = prior_record
        expected_core = {"version": record["version"], "targetGeneration": record["targetGeneration"],
                         "services": record["services"], "candidateBinding": record["candidateBinding"]}
        if (not isinstance(prior_record, dict)
                or {key: prior_record.get(key) for key in expected_core} != expected_core
                or prior_record.get("phase") not in {"awaiting-consumer-withdrawal", "runtime-stopped-pending-route-proof",
                                                       "runtime-restored-pending-route-proof", "retired"}
                or not SHA.fullmatch(str(prior_record.get("candidateServiceSpecSha256", "")))):
            raise ValueError("failed chat candidate retirement record conflicts")
        record = prior_record
    return audit, record, audit_path, record_path


def _active_chat_default(active):
    rows = active.get("applied", {}).get("inference") if isinstance(active, dict) else None
    defaults = [item.get("id") for item in rows or [] if isinstance(item, dict)
                and item.get("role", "chat") == "chat" and item.get("default") is True]
    if len(defaults) != 1 or not isinstance(defaults[0], str):
        raise ValueError("active source chat default is ambiguous")
    return defaults[0]


def finalize_failed_candidate(*, state_root: Path, candidate_path: Path, audit_path: Path,
                              retirement_record_path: Path, desired_path: Path,
                              expected_desired_generation: str, verify_stopped):
    """Archive and unlink only after terminal owner-fenced retirement proof."""
    candidate_path, audit_path = Path(candidate_path), Path(audit_path)
    retirement_record_path, desired_path = Path(retirement_record_path), Path(desired_path)
    audit = read_protected_json(audit_path)
    record = read_protected_json(retirement_record_path)
    candidate = audit.get("candidate") if isinstance(audit, dict) else None
    if (not isinstance(candidate, dict) or audit.get("phase") not in {"withdrawal-pending", "complete"}
            or audit.get("failedGeneration") == expected_desired_generation
            or audit.get("newDesiredGeneration") != expected_desired_generation
            or audit.get("candidateSha256") != candidate_digest(candidate)
            or record.get("version") != 1 or record.get("phase") != "retired"
            or "ownerFence" in record
            or record.get("targetGeneration") != audit.get("sourceGeneration")
            or not SHA.fullmatch(str(record.get("candidateServiceSpecSha256", "")))
            or record.get("candidateBinding") != {"failedGeneration": audit.get("failedGeneration"),
                                                    "newDesiredGeneration": audit.get("newDesiredGeneration"),
                                                    "desiredSha256": audit.get("desiredSha256")}
            or record.get("services") != [{"instance": candidate["candidate"]["instance"],
                                             "instanceGeneration": candidate["candidate"]["instanceGeneration"],
                                             "routeService": candidate["candidate"]["routeService"],
                                             "serviceId": candidate["candidate"]["serviceId"],
                                             "id": candidate["temporaryModelId"]}]):
        raise ValueError("failed chat candidate retirement is not terminal and exact")
    preimage = audit.get("servicePreimage")
    rollback_terminal = audit.get("rollbackTerminal")
    if (not isinstance(preimage, dict) or not isinstance(preimage.get("spec"), dict)
            or record.get("candidateServiceSpecSha256") != hashlib.sha256(canonical(preimage["spec"])).hexdigest()
            or not isinstance(rollback_terminal, dict)
            or rollback_terminal.get("phase") != "rolled-back"
            or rollback_terminal.get("key") != audit.get("key")
            or rollback_terminal.get("candidateLeaseSha256") != audit.get("candidateSha256")
            or rollback_terminal.get("sourceGeneration") != audit.get("sourceGeneration")
            or rollback_terminal.get("targetGeneration") != audit.get("failedGeneration")):
        raise ValueError("failed candidate audit does not bind its exact runtime preimage and rollback receipt")
    active_path = Path(state_root) / "active.json"
    if active_path.is_symlink() or not active_path.is_file():
        raise ValueError("source active bundle is unavailable during failed candidate cleanup")
    active = read_protected_json(active_path)
    if (active.get("ready", {}).get("generation") != audit.get("sourceGeneration")
            or hashlib.sha256(canonical(active)).hexdigest() != rollback_terminal.get("activeSha256")):
        raise ValueError("source active bundle changed after failed candidate rollback")
    if desired_path.is_symlink() or not desired_path.is_file():
        raise ValueError("current desired state is unavailable during candidate cleanup")
    desired = read_protected_json(desired_path)
    from desired import plan
    catalog_path = Path(__file__).with_name("catalog.lock.json")
    catalog = json.loads(catalog_path.read_bytes())
    if (plan(desired, read_protected_json(Path(state_root) / "instances.json")["instances"], catalog)["generation"] != expected_desired_generation
            or desired_digest(desired) != audit.get("desiredSha256")):
        raise ValueError("desired generation changed before failed candidate cleanup")
    if not verify_stopped(candidate["candidate"], record):
        raise ValueError("failed candidate runtime is not independently confirmed stopped")
    receipt_path = retirement_record_path.with_suffix(".route-withdrawal.json")
    ack_path = retirement_record_path.with_suffix(".ack.json")
    route_receipt = read_protected_json(receipt_path)
    ack = read_protected_json(ack_path)
    route_hash = hashlib.sha256(canonical(route_receipt)).hexdigest()
    if (ack.get("targetGeneration") != audit.get("sourceGeneration")
            or ack.get("routeReceiptSha256") != route_hash
            or ack.get("checks") != {"agentgateway_routes": True, "openwebui_grants": True,
                                      "openclaw_model_selection": True, "model_authorization": True}
            or route_receipt.get("withdrawnModels") != [candidate["temporaryModelId"]]):
        raise ValueError("failed candidate lacks matching protected consumer and route withdrawal receipts")
    current_candidate = read_protected_json(candidate_path) if candidate_path.exists() else None
    if current_candidate is not None and candidate_digest(current_candidate) != audit["candidateSha256"]:
        raise ValueError("candidate changed before archival")
    if current_candidate is None and audit.get("phase") != "complete":
        raise ValueError("candidate disappeared before protected retirement completion")
    audit["phase"] = "complete"
    audit["retirementRecordSha256"] = hashlib.sha256(canonical(record)).hexdigest()
    audit["completedAt"] = int(time.time())
    atomic_private_json(audit_path, audit)
    if candidate_path.exists():
        candidate_path.unlink()
        directory_fd = os.open(candidate_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    return audit


def failed_generation_blocked(state_root: Path, generation: str) -> bool:
    """Do not automatically re-run an already failed exact desired generation."""
    if not SHA.fullmatch(str(generation)):
        raise ValueError("invalid desired model generation")
    root = Path(state_root) / "failed-chat-candidates"
    if root.is_symlink():
        raise ValueError("unsafe failed chat candidate audit directory")
    if not root.exists():
        return False
    for path in sorted(root.glob("*.json")):
        audit = read_protected_json(path)
        if (isinstance(audit, dict) and audit.get("version") == 1
                and audit.get("failedGeneration") == generation):
            return True
    return False
