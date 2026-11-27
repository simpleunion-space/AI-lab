#!/usr/bin/env python3
"""Issue one short-lived, owner-bound embedding-migration Docker Secret.

This command does not start a migration or publish a route. Its metadata
contains only a fingerprint, Docker Secret identity and model generations.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / "reconciles/llama-cpp/model-catalog"), str(ROOT / "reconciles/openclaw/tenants"), str(ROOT / "reconciles/llama-cpp/model-migration")]
import reconcile as tenant
import tenant_quiesce as quiesce
import embedding_attest
from migration_grants import active_records
from embedding_relay import verify_received
from local_model_ready import read_protected_json
from publish_ready import atomic_private_json


def load_authorizer(path):
    spec = importlib.util.spec_from_file_location("migration_authorizer", ROOT / "components/agentgateway/model-access-authorizer/server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.SNAPSHOT = path
    return module.Authorizer._read_permissions()


def checked_inputs(settings, manifest, candidate, ready, profile, receipt, subject, permissions, authentik):
    verify_received(candidate, ready, profile)
    if not isinstance(subject, str) or not tenant.SUBJECT.fullmatch(subject):
        raise ValueError("invalid owner subject")
    subject = subject.lower()
    owner = tenant.identity_hash(settings["issuer"], subject)
    group, users = authentik.group_members(settings.get("group", "ai-users"))
    user = users.get(subject)
    record = manifest.get("tenants", {}).get(owner)
    if (manifest.get("issuer") != settings["issuer"] or str(manifest.get("aiUsersGroupPk")) != group
            or not isinstance(user, dict) or not isinstance(record, dict)
            or str(record.get("subject", "")).lower() != subject
            or str(record.get("authentikUid", "")).lower() != str(user.get("uid", "")).lower()
            or permissions.get("version") != 2 or permissions.get("issuer") != settings["issuer"]
            or owner not in permissions.get("subjects", {})):
        raise ValueError("owner is no longer admitted")
    required = {"version", "tenantId", "serviceId", "sourceGeneration", "targetGeneration", "markerSha256",
                "archive", "sha256", "files", "sourcePath", "sourceIndexTreeSha256"}
    if (not isinstance(receipt, dict) or set(receipt) != required or receipt["version"] != 1
            or receipt["tenantId"] != owner or receipt["sourceGeneration"] != candidate["source"]["generation"]
            or receipt["targetGeneration"] != candidate["candidate"]["generation"]
            or any(not isinstance(receipt[key], str) or not re.fullmatch(r"[a-f0-9]{64}", receipt[key])
                   for key in ("sha256", "sourceIndexTreeSha256", "markerSha256"))):
        raise ValueError("owner backup receipt differs from the embedding transition")
    return owner, group


def check_transition_permit(manifest_path, settings, request, receipt, transaction_id, nonce):
    """Bind owner credential issuance to the fenced generation and owner route.

    The caller holds the same owner-write lock as the transition. No bearer is
    created or refreshed unless both fences and the exact owner marker match.
    """
    if (not isinstance(transaction_id, str) or not re.fullmatch(r'[a-f0-9]{24}', transaction_id)
            or not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{24}', nonce)):
        raise ValueError('embedding transition permit is invalid')
    tenant.check_owner_write_fence_locked(manifest_path, permit_nonce=nonce)
    fence = tenant.read_owner_write_fence(manifest_path)
    if (not isinstance(fence, dict) or fence.get('purpose') != 'embedding-transition'
            or fence.get('nonce') != nonce or fence.get('transactionId') != transaction_id
            or fence.get('sourceGeneration') != request.get('sourceGeneration')
            or fence.get('targetGeneration') != request.get('targetGeneration')
            or type(fence.get('expiresAt')) is not int or fence['expiresAt'] <= int(time.time())):
        raise ValueError('embedding owner fence differs from credential request')
    route = tenant.absolute_path(settings['storage']['routeMap'], 'storage.routeMap')
    route_fence = tenant.read_embedding_transition_fence(route)
    route_path = route.with_name(route.name + '.embedding-transition-fence.json')
    route_raw = route_path.read_bytes()
    if (not isinstance(route_fence, dict) or route_fence.get('transactionId') != transaction_id
            or [request.get('authentikUid'), request.get('tenantId')] not in route_fence.get('routes', [])
            or hashlib.sha256(route_raw).hexdigest() != fence.get('routeFenceSha')):
        raise ValueError('embedding route fence differs from credential request')
    owner = request.get('tenantId')
    if not isinstance(owner, str) or not re.fullmatch(r'[a-f0-9]{24}', owner):
        raise ValueError('embedding owner is invalid')
    marker = manifest_path.parent / 'embedding-transitions' / (owner + '.json')
    marker_value, marker_raw = quiesce.private_json(marker)
    if marker_value != request or hashlib.sha256(marker_raw).hexdigest() != receipt.get('markerSha256'):
        raise ValueError('embedding owner marker differs from credential request')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "candidate", "ready", "profile", "probe-pins", "backup-receipt", "owner-request", "backup-copy", "metadata"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--purpose", choices=("job", "runtime"), default="job")
    parser.add_argument("--owner-receipt", type=Path)
    parser.add_argument("--owner-receipt-sha256")
    parser.add_argument("--job-metadata", type=Path)
    parser.add_argument("--plugin-version")
    parser.add_argument("--node-id")
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--transaction-id")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--apply", action="store_true")
    actions.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    try:
        settings = tenant.read_config(args.settings)
        candidate, ready, profile, receipt = (read_protected_json(path) for path in
                                              (args.candidate, args.ready, args.profile, args.backup_receipt))
        request, copy = (read_protected_json(path) for path in (args.owner_request, args.backup_copy))
        probe_pins = read_protected_json(args.probe_pins)
        if (not isinstance(probe_pins, dict)
                or set(probe_pins) not in ({"version", "probeImageId"}, {"version", "probeImageId", "instances"})
                or type(probe_pins["version"]) is not int or probe_pins["version"] != 1
                or not isinstance(probe_pins["probeImageId"], str)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", probe_pins["probeImageId"])
                or ("instances" in probe_pins and not isinstance(probe_pins["instances"], dict))):
            raise ValueError("protected probe image pin is invalid")
        manifest_path = Path(settings["storage"]["manifest"])
        permissions_path = Path(settings["storage"]["modelAccessSnapshot"])
        migration_path = permissions_path.with_name("migration-permissions.json")
        manifest = tenant.previous_manifest(manifest_path)
        authentik = tenant.Authentik(settings)
        permissions = load_authorizer(permissions_path)
        owner, group = checked_inputs(settings, manifest, candidate, ready, profile, receipt,
                                      args.subject, permissions, authentik)
        fresh_group, users = authentik.group_members(settings.get("group", "ai-users"))
        if fresh_group != group:
            raise ValueError("admission group changed")
        quiesce.validate_request(request, settings, manifest, fresh_group, users)
        binding = quiesce.owner_binding(args.docker, settings, request, copy, candidate, ready, profile)
        if (request["tenantId"] != owner or request["subject"] != args.subject.lower()
                or binding["sourceBackupSha256"] != receipt["sha256"]
                or binding["sourceIndexTreeSha256"] != receipt["sourceIndexTreeSha256"]
                or binding["sourcePath"] != receipt["sourcePath"]):
            raise ValueError("verified owner backup copy differs from receipt")
        owner_receipt = None
        if args.purpose == "runtime":
            if (not args.owner_receipt or not args.job_metadata or not isinstance(args.owner_receipt_sha256, str)
                    or not re.fullmatch(r"[a-f0-9]{64}", args.owner_receipt_sha256)
                    or not isinstance(args.plugin_version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.plugin_version)
                    or not isinstance(args.node_id, str) or not re.fullmatch(r"[a-z0-9]{25}", args.node_id)):
                raise ValueError("runtime migration receipt inputs are missing")
            expected_receipt = (Path(settings["storage"]["dataRoot"]).parent / "ai-stand-data/openclaw-tenants/embedding-receipts"
                                / f"{owner}-{candidate['candidate']['generation']}.json")
            if args.owner_receipt != expected_receipt or not expected_receipt.exists():
                raise ValueError("runtime owner receipt is not in its protected location")
            owner_receipt, _receipt_bytes = quiesce.private_json(args.owner_receipt, args.owner_receipt_sha256)
            job = read_protected_json(args.job_metadata)
            if (not isinstance(job, dict) or job.get("tenantId") != owner
                    or job.get("targetGeneration") != candidate["candidate"]["generation"]
                    or not isinstance(job.get("secretName"), str)
                    or not re.fullmatch(rf"ai-oc-migrate-{owner}-[a-f0-9]{{16}}", job["secretName"])
                    or not isinstance(owner_receipt.get("ownerBindingSha256"), str)
                    or not re.fullmatch(r"[a-f0-9]{64}", owner_receipt["ownerBindingSha256"])):
                raise ValueError("runtime owner receipt or worker metadata differs")
            script_sha = settings.get("embeddingWorkerScriptSha256")
            if not isinstance(script_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", script_sha):
                raise ValueError("approved embedding worker script pin is absent")
            produced = quiesce.produce_owner_receipt(
                args.docker, settings, request, copy, candidate, ready, profile, node_id=args.node_id,
                nonce=owner_receipt["nonce"], worker_service_id=owner_receipt["jobServiceId"],
                worker_task_id=owner_receipt["jobTaskId"], verifier_service_id=owner_receipt["verifierServiceId"],
                verifier_task_id=owner_receipt["verifierTaskId"], token_secret=job["secretName"],
                binding_secret=f"ai-oc-embed-binding-{owner}-{owner_receipt['ownerBindingSha256'][:16]}",
                script_config=f"ai-oc-embed-script-{script_sha[:16]}", plugin_version=args.plugin_version)
            if produced != args.owner_receipt or quiesce.private_json(produced, args.owner_receipt_sha256)[0] != owner_receipt:
                raise ValueError("owner receipt changed during independent job verification")
        # A relayed file and manager task IDs alone do not attest the image on
        # another host. Re-probe both exact tasks using node-pinned jobs and
        # bind the native dimensions to the protected candidate snapshot.
        proven_tasks = embedding_attest.attest(settings, candidate, ready, profile, probe_pins["probeImageId"]) if (args.apply or args.refresh) else []
        if not args.apply and not args.refresh:
            print(json.dumps({"status": "planned", "owner": owner, "candidate": candidate["candidate"]["generation"]}))
            return
        permit_nonce = os.environ.get('OPENCLAW_OWNER_WRITE_PERMIT_NONCE', '')
        if (not isinstance(args.transaction_id, str) or not re.fullmatch(r'[a-f0-9]{24}', args.transaction_id)
                or not re.fullmatch(r'[a-f0-9]{24}', permit_nonce)):
            raise ValueError('embedding transition permit is required')
        if args.apply and args.metadata.exists():
            raise ValueError("existing migration credential requires verified recovery")
        old_metadata = read_protected_json(args.metadata) if args.refresh else None
        lock_path = tenant.owner_write_lock_path(manifest_path)
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "r+b") as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                raise ValueError("unsafe permissions lock")
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            check_transition_permit(manifest_path, settings, request, receipt, args.transaction_id, permit_nonce)
            if args.apply and args.metadata.exists():
                raise ValueError("migration credential metadata appeared during issuance")
            if (tenant.previous_manifest(manifest_path) != manifest
                    or [read_protected_json(path) for path in (args.candidate, args.ready, args.profile, args.backup_receipt)]
                       != [candidate, ready, profile, receipt]
                    or [read_protected_json(path) for path in (args.owner_request, args.backup_copy)] != [request, copy]
                    or read_protected_json(args.probe_pins) != probe_pins):
                raise ValueError("migration inputs changed")
            if owner_receipt is not None and (quiesce.private_json(args.owner_receipt, args.owner_receipt_sha256)[0] != owner_receipt
                                              or read_protected_json(args.job_metadata) != job):
                raise ValueError("verified runtime receipt or worker credential changed")
            permissions = load_authorizer(permissions_path)
            owner2, group2 = checked_inputs(settings, manifest, candidate, ready, profile, receipt,
                                             args.subject, permissions, authentik)
            if (owner2, group2) != (owner, group):
                raise ValueError("owner identity changed")
            # The complete archive hash was verified before taking this lock;
            # keep the short permissions lock bounded while still checking
            # that the exact owner Gateway remains fully quiesced.
            quiesce.inspect_service(args.docker, request, quiesced=True)
            for task in proven_tasks:
                embedding_attest.assert_current_task(task)
            now = int(time.time())
            old = None
            if migration_path.exists():
                info = migration_path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError("unsafe previous migration grant")
                old = json.loads(migration_path.read_text())
            target_model = candidate["candidate"]["temporaryModelId"]
            records = active_records(old, settings["issuer"], permissions["subjects"], target_model, now)
            expires = min(now + 120, candidate["expiresAt"], ready["expiresAt"], permissions["expiresAt"])
            if expires - now < 15:
                raise ValueError("migration lease is too short")
            if args.refresh:
                if read_protected_json(args.metadata) != old_metadata:
                    raise ValueError("migration credential metadata changed")
                expected_fields = {"version", "tenantId", "secretName", "secretId", "tokenSha256",
                                   "sourceGeneration", "targetGeneration", "expiresAt"}
                if args.purpose == "runtime":
                    expected_fields |= {"model", "ownerReceiptSha256"}
                if (not isinstance(old_metadata, dict) or set(old_metadata) != expected_fields
                        or old_metadata.get("version") != 1 or old_metadata.get("tenantId") != owner
                        or old_metadata.get("sourceGeneration") != candidate["source"]["generation"]
                        or old_metadata.get("targetGeneration") != candidate["candidate"]["generation"]
                        or type(old_metadata.get("expiresAt")) is not int or old_metadata["expiresAt"] <= now):
                    raise ValueError("expired or incompatible migration credential cannot be renewed")
                digest, name, secret_id = old_metadata["tokenSha256"], old_metadata["secretName"], old_metadata["secretId"]
                secret_prefix = "ai-oc-embed-runtime" if args.purpose == "runtime" else "ai-oc-migrate"
                if (not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                        or name != f"{secret_prefix}-{owner}-{digest[:16]}"
                        or not isinstance(secret_id, str) or not re.fullmatch(r"[a-z0-9]{25}", secret_id)
                        or (args.purpose == "runtime" and (old_metadata["model"] != target_model
                            or old_metadata["ownerReceiptSha256"] != args.owner_receipt_sha256))
                        or records.get(digest) != {"tenant": owner, "model": target_model,
                                                   "expiresAt": old_metadata["expiresAt"]}):
                    raise ValueError("migration grant differs from protected metadata")
                proc = subprocess.run([args.docker, "secret", "inspect", secret_id], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, timeout=30, check=False)
                secret = json.loads(proc.stdout) if proc.returncode == 0 else []
                expected_labels = {"ai-stand.migration-owner": owner,
                                   "ai-stand.migration-generation": candidate["candidate"]["generation"]}
                if args.purpose == "runtime":
                    expected_labels["ai-stand.migration-purpose"] = "runtime"
                if (not isinstance(secret, list) or len(secret) != 1 or secret[0].get("ID") != secret_id
                        or (secret[0].get("Spec") or {}).get("Name") != name
                        or (secret[0].get("Spec") or {}).get("Labels") != expected_labels):
                    raise ValueError("migration Docker Secret differs from protected metadata")
            else:
                token = "ai-oc-migrate-" + secrets.token_urlsafe(32)
                digest = hashlib.sha256(token.encode("ascii")).hexdigest()
                secret_prefix = "ai-oc-embed-runtime" if args.purpose == "runtime" else "ai-oc-migrate"
                name = f"{secret_prefix}-{owner}-{digest[:16]}"
                command = [args.docker, "secret", "create", "--label", f"ai-stand.migration-owner={owner}",
                           "--label", f"ai-stand.migration-generation={candidate['candidate']['generation']}"]
                if args.purpose == "runtime":
                    command.extend(["--label", "ai-stand.migration-purpose=runtime"])
                proc = subprocess.run([*command, name, "-"], input=(token + "\n").encode(), stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, timeout=30, check=False)
                secret_id = proc.stdout.decode("ascii").strip() if proc.returncode == 0 else ""
                if not re.fullmatch(r"[a-z0-9]{25}", secret_id):
                    raise ValueError("migration Docker Secret creation failed")
            metadata = {"version": 1, "tenantId": owner, "secretName": name, "secretId": secret_id,
                        "tokenSha256": digest, "sourceGeneration": candidate["source"]["generation"],
                        "targetGeneration": candidate["candidate"]["generation"], "expiresAt": expires}
            if args.purpose == "runtime":
                metadata.update({"model": target_model, "ownerReceiptSha256": args.owner_receipt_sha256})
            records[digest] = {"tenant": owner, "model": target_model, "expiresAt": expires}
            grant = {"version": 2, "generatedAt": now, "expiresAt": expires, "issuer": settings["issuer"],
                     "tokens": records}
            # Publish a protected recovery record before the first grant.
            # On refresh the existing record remains valid until both writes
            # finish; a mismatch after interruption fails closed.
            if not args.refresh:
                atomic_private_json(args.metadata, metadata)
            tenant.atomic_write(migration_path, (json.dumps(grant, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                                mode=0o644, parent_mode=0o755)
            if args.refresh:
                atomic_private_json(args.metadata, metadata)
        print(json.dumps({"status": "refreshed" if args.refresh else "issued", "owner": owner,
                          "secretName": name, "expiresAt": expires}))
    except Exception as error:
        # No token values or remote response bodies in logs.
        print("embedding credential failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
