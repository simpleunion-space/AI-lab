#!/usr/bin/env python3
"""Revoke one owned migration grant before removing its detached Secret."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / "reconciles/llama-cpp/model-catalog"),
                str(ROOT / "reconciles/openclaw/tenants")]
import reconcile as tenant
from local_model_ready import read_protected_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        settings = tenant.read_config(args.settings)
        metadata = read_protected_json(args.metadata)
        fields = {"version", "tenantId", "secretName", "secretId", "tokenSha256", "sourceGeneration", "targetGeneration", "expiresAt"}
        runtime = set(metadata) == fields | {"model", "ownerReceiptSha256"}
        prefix = "ai-oc-embed-runtime" if runtime else "ai-oc-migrate"
        if (set(metadata) not in (fields, fields | {"model", "ownerReceiptSha256"}) or metadata["version"] != 1
                or not re.fullmatch(r"[a-f0-9]{24}", str(metadata["tenantId"]))
                or not re.fullmatch(r"[a-z0-9]{25}", str(metadata["secretId"]))
                or not re.fullmatch(r"[a-f0-9]{64}", str(metadata["tokenSha256"]))
                or not re.fullmatch(r"[a-f0-9]{64}", str(metadata["targetGeneration"]))
                or metadata["secretName"] != f"{prefix}-{metadata['tenantId']}-{metadata['tokenSha256'][:16]}"
                or (runtime and (metadata["model"] != "migration/embedding-" + metadata["targetGeneration"][:24]
                    or not re.fullmatch(r"[a-f0-9]{64}", str(metadata["ownerReceiptSha256"]))))):
            raise ValueError("invalid migration credential metadata")
        permissions_path = Path(settings["storage"]["modelAccessSnapshot"])
        manifest_path = Path(settings["storage"]["manifest"])
        migration_path = permissions_path.with_name("migration-permissions.json")
        proc = subprocess.run([args.docker, "secret", "inspect", metadata["secretId"]], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=30, check=False)
        if proc.returncode:
            version = subprocess.run([args.docker, "version", "--format", "{{.Server.Version}}"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False)
            if version.returncode:
                raise ValueError("cannot verify migration secret while Docker is unavailable")
            secret_exists = False
        else:
            secret = json.loads(proc.stdout)
            expected_labels = {"ai-stand.migration-owner": metadata["tenantId"],
                               "ai-stand.migration-generation": metadata["targetGeneration"]}
            if runtime:
                expected_labels["ai-stand.migration-purpose"] = "runtime"
            if (not isinstance(secret, list) or len(secret) != 1 or secret[0].get("ID") != metadata["secretId"]
                    or (secret[0].get("Spec") or {}).get("Name") != metadata["secretName"]
                    or (secret[0].get("Spec") or {}).get("Labels") != expected_labels):
                raise ValueError("refusing to revoke a foreign secret")
            secret_exists = True
        if not args.apply:
            print(json.dumps({"status": "planned", "secretPresent": secret_exists}))
            return
        descriptor = os.open(tenant.owner_write_lock_path(manifest_path),
                             os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "r+b") as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                raise ValueError("unsafe permissions lock")
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            tenant.check_owner_write_fence_locked(manifest_path)
            if read_protected_json(args.metadata) != metadata:
                raise ValueError("credential metadata changed")
            if migration_path.exists():
                info = migration_path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError("unsafe migration grant")
                value = json.loads(migration_path.read_text())
                tokens = value.get("tokens")
                if not isinstance(tokens, dict):
                    raise ValueError("invalid migration grant")
                current = tokens.get(metadata["tokenSha256"])
                if current is not None:
                    expected_model = "migration/embedding-" + metadata["targetGeneration"][:24]
                    if (not isinstance(current, dict) or current.get("tenant") != metadata["tenantId"]
                            or current.get("model") != expected_model
                            or set(current) not in ({"tenant", "model"}, {"tenant", "model", "expiresAt"})):
                        raise ValueError("migration grant belongs to another owner or model")
                    del tokens[metadata["tokenSha256"]]
                    tenant.atomic_write(migration_path, (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(),
                                        mode=0o644, parent_mode=0o755)
            if secret_exists:
                # Swarm itself refuses to remove a secret still referenced by
                # any service. Never force-remove that service or its data.
                removed = subprocess.run([args.docker, "secret", "rm", metadata["secretId"]],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
                if removed.returncode:
                    raise ValueError("migration grant revoked but secret remains attached")
        print(json.dumps({"status": "revoked", "secretRemoved": secret_exists}))
    except Exception as error:
        print("embedding credential revocation failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
