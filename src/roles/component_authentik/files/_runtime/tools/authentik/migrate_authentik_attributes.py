#!/usr/bin/env python3
"""Plan or apply explicitly selected Authentik component-attribute migrations.

Authentik PATCH replaces the entire attributes object. It has no verified CAS
in this integration; the caller MUST stop every UI/API writer externally for
the complete apply. A passed, exclusively held flock and explicit attestation
are required, but neither can itself stop uncooperative or remote writers.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import ssl
import stat
import sys
import uuid
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

try:
    import fcntl
except ImportError:  # allows read-only unit tests on non-POSIX systems
    fcntl = None

from components.authentik.attributes import AttributeConfigurationError, json_equal, migrate_attributes, resolve_block


class MigrationError(ValueError):
    """Safe-to-print error; never include response bodies or attribute values."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise MigrationError("Authentik API redirect refused")


def protected_file(path: Path, limit: int) -> bytes:
    if not path.is_absolute():
        raise MigrationError("Protected file path must be absolute")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise MigrationError("Protected file must be root-owned and inaccessible to group/other")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise MigrationError("Protected file exceeds size limit")
        return data
    finally:
        os.close(fd)


def load_config(path: Path) -> tuple[str, str, str]:
    try:
        config = json.loads(protected_file(path, 1024 * 1024))
        auth = config["authentik"]
        address = auth["address"]
        token_path = Path(auth["apiTokenFile"])
        service_account = auth.get("serviceAccount", "ai-stand")
        parsed = urlsplit(address)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment or parsed.path not in ("", "/")):
            raise MigrationError("Authentik address must be an HTTPS origin")
        if not isinstance(service_account, str) or not service_account:
            raise MigrationError("Authentik service account is invalid")
        token = protected_file(token_path, 16384).decode("utf-8").strip()
        if not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
            raise MigrationError("Authentik API token is invalid")
        return address.rstrip("/"), token, service_account
    except (KeyError, TypeError, UnicodeError, json.JSONDecodeError) as error:
        raise MigrationError("Protected Authentik configuration is invalid") from error


class Authentik:
    def __init__(self, address: str, token: str):
        self.base = address + "/api/v3"
        self.token = token
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))

    def request(self, path: str, method: str = "GET", payload: dict | None = None) -> dict:
        data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = Request(self.base + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "Accept": "application/json",
            "Content-Type": "application/json",
        })
        try:
            with self.opener.open(request, timeout=20) as response:
                body = response.read(4 * 1024 * 1024 + 1)
            if len(body) > 4 * 1024 * 1024:
                raise MigrationError("Authentik API response exceeds size limit")
            value = json.loads(body)
        except MigrationError:
            raise
        except Exception as error:
            raise MigrationError("Authentik API request failed") from error
        if not isinstance(value, dict):
            raise MigrationError("Authentik API response is invalid")
        return value

    def find_user(self, name: str, scope: str, service_account: str) -> dict:
        records = []
        for page in range(1, 1001):
            query = urlencode({"username": name, "page": page, "page_size": 100})
            value = self.request("/core/users/?" + query)
            rows = value.get("results")
            if not isinstance(rows, list):
                raise MigrationError("Authentik user list is invalid")
            records.extend(row for row in rows if isinstance(row, dict) and row.get("username") == name)
            pagination = value.get("pagination", {})
            if not isinstance(pagination, dict) or not isinstance(pagination.get("count"), int):
                raise MigrationError("Authentik user pagination is invalid")
            if page * 100 >= pagination["count"] or not rows:
                break
        else:
            raise MigrationError("Authentik user pagination limit exceeded")
        if len(records) != 1:
            raise MigrationError(f"Account {name} is missing or ambiguous")
        user = records[0]
        if (scope not in {"service", "service-key", "user"}
                or type(user.get("is_active")) is not bool or not isinstance(user.get("type"), str)
                or (scope in {"service", "service-key"}) != (user.get("type") == "service_account")
                or (scope == "service" and name != service_account)
                or (scope == "service" and user.get("is_active") is not True)
                or (scope == "service-key" and name == service_account)):
            raise MigrationError(f"Account {name} has an unexpected identity or type")
        if not isinstance(user.get("pk"), int) or isinstance(user.get("pk"), bool) or user["pk"] < 1:
            raise MigrationError(f"Account {name} has an invalid primary key")
        try:
            uuid.UUID(str(user.get("uuid")))
        except (ValueError, TypeError, AttributeError) as error:
            raise MigrationError(f"Account {name} has an invalid immutable subject") from error
        return user

    def current(self, pk: int) -> dict:
        return self.request(f"/core/users/{pk}/")

    def patch(self, pk: int, attributes: dict) -> None:
        self.request(f"/core/users/{pk}/", method="PATCH", payload={"attributes": attributes})


def load_seed_evidence(evidence: dict, evidence_root: Path | None = None) -> dict[str, bytes]:
    """Read and hash-check seed evidence, optionally from a protected staging mount."""
    if not isinstance(evidence, dict) or set(evidence) != {"modelReceipt", "aclSnapshot", "serviceInventory"}:
        raise MigrationError("Service seed protected evidence is incomplete")
    if evidence_root is not None:
        root = Path(evidence_root)
        if (not root.is_absolute() or any(parent.is_symlink() for parent in (root, *root.parents))):
            raise MigrationError("Service seed evidence staging path is unsafe")
        info = root.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise MigrationError("Service seed evidence staging directory must be root-owned 0700")
    contents: dict[str, bytes] = {}
    for name, reference in evidence.items():
        if (not isinstance(reference, dict) or set(reference) != {"path", "sha256"}
                or not isinstance(reference.get("path"), str) or not isinstance(reference.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", reference["sha256"])):
            raise MigrationError("Service seed protected evidence reference is invalid")
        source = Path(reference["path"]) if evidence_root is None else Path(evidence_root) / name
        contents[name] = protected_file(source, 8 * 1024 * 1024)
        if not hmac.compare_digest(hashlib.sha256(contents[name]).hexdigest(), reference["sha256"]):
            raise MigrationError("Service seed protected evidence hash mismatch")
    return contents


def load_service_seed(path: Path, evidence_root: Path | None = None) -> dict:
    """Bind a root-only candidate seed to exact protected source files.

    This checks hashes and model receipt generation, not the truth of a live
    service inventory. A separately verified producer must compare its source
    against the actual services and ACL state before this seed is used.
    """
    try:
        seed = json.loads(protected_file(path, 2 * 1024 * 1024))
    except (ValueError, TypeError) as error:
        raise MigrationError("Service seed is invalid") from error
    if (not isinstance(seed, dict) or set(seed) != {"version", "generation", "evidence", "blocks"}
            or type(seed.get("version")) is not int or seed["version"] != 1
            or not isinstance(seed.get("generation"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", seed["generation"])):
        raise MigrationError("Service seed version or generation is invalid")
    evidence = seed.get("evidence")
    contents = load_seed_evidence(evidence, evidence_root)
    try:
        lines = contents["modelReceipt"].decode("ascii").splitlines()
        fields = [line.split("=", 1) for line in lines if "=" in line]
        receipt = dict(fields)
        acl, inventory = json.loads(contents["aclSnapshot"]), json.loads(contents["serviceInventory"])
    except (UnicodeError, ValueError) as error:
        raise MigrationError("Service seed protected evidence is invalid") from error
    if (len(lines) != 6 or len(fields) != 6 or len(receipt) != 6
            or set(receipt) != {"MODEL_FINGERPRINT", "CHAT_CONTEXT_LENGTH", "EMBEDDING_CONTEXT_LENGTH",
                               "CHAT_IMAGE_ID", "EMBEDDING_IMAGE_ID", "OPENCLAW_MAX_TOKENS"}
            or receipt["MODEL_FINGERPRINT"] != seed["generation"]
            or any(not re.fullmatch(r"[1-9][0-9]*", receipt[key]) for key in (
                "CHAT_CONTEXT_LENGTH", "EMBEDDING_CONTEXT_LENGTH", "OPENCLAW_MAX_TOKENS"))
            or any(not re.fullmatch(r"sha256:[a-f0-9]{64}", receipt[key]) for key in (
                "CHAT_IMAGE_ID", "EMBEDDING_IMAGE_ID"))
            or int(receipt["OPENCLAW_MAX_TOKENS"]) * 2 >= int(receipt["CHAT_CONTEXT_LENGTH"])
            or not isinstance(acl, dict) or type(acl.get("schemaVersion")) is not int
            or acl["schemaVersion"] not in {1, 2, 3, 4}
            or not isinstance(inventory, dict) or inventory.get("modelGeneration") != seed["generation"]):
        raise MigrationError("Service seed generation or evidence does not match")
    blocks = seed.get("blocks")
    if (not isinstance(blocks, dict)
            or set(blocks) != {"ai_stand_llama_cpp", "ai_stand_openwebui", "ai_stand_openclaw"}
            or any(not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1
                   for value in blocks.values())):
        raise MigrationError("Service seed component blocks are incomplete")
    llama, webui, openclaw = (blocks["ai_stand_llama_cpp"], blocks["ai_stand_openwebui"],
                               blocks["ai_stand_openclaw"])
    if (not isinstance(llama.get("download"), list) or not llama["download"]
            or not isinstance(llama.get("inference"), list) or not llama["inference"]
            or not isinstance(webui.get("model_grants"), dict) or not webui["model_grants"]
            or not {"agent_catalog", "default_agent", "default_model", "memory", "integrations"} <= set(openclaw)):
        raise MigrationError("Service seed cannot contain empty or incomplete component settings")
    for component in ("llama_cpp", "openwebui", "openclaw"):
        resolve_block(blocks, component, "service")
    return seed


def merge_seed(target: dict, source: dict, label: str) -> None:
    """Add missing leaves only; never replace an existing differing value."""
    for key, value in source.items():
        if key not in target:
            target[key] = value
        elif isinstance(value, dict) and isinstance(target[key], dict):
            merge_seed(target[key], value, label)
        elif not json_equal(target[key], value):
            raise MigrationError(f"Service seed conflicts with existing {label} configuration")


def records_for(api: Authentik, accounts: list[tuple[str, str]], service_account: str,
                service_seed: dict | None = None) -> list[dict]:
    result = []
    for name, scope in sorted(accounts):
        user = api.find_user(name, scope, service_account)
        attributes = user.get("attributes")
        if not isinstance(attributes, dict):
            raise MigrationError(f"Account {name} attributes are invalid")
        # Other service accounts can own Gitea SSH keys. Migrate only their
        # SSH block: installation-wide policy belongs exclusively to ai-stand.
        desired = (migrate_attributes(attributes, "service", components=frozenset({"gitea"}))
                   if scope == "service-key" else migrate_attributes(attributes, scope))
        if scope == "service-key":
            # Key delivery and Gitea sync deliberately use the same narrow
            # user-shaped SSH block for service and human key owners.
            resolve_block(desired, "gitea", "user")
        if scope == "service" and service_seed is not None:
            for block_name, block in service_seed["blocks"].items():
                if block_name not in desired:
                    desired[block_name] = block
                elif not isinstance(desired[block_name], dict):
                    raise MigrationError(f"Service seed conflicts with existing {block_name} configuration")
                else:
                    merge_seed(desired[block_name], block, block_name)
            for component in ("llama_cpp", "openwebui", "openclaw"):
                resolve_block(desired, component, "service")
        result.append({"username": name, "scope": scope, "pk": user["pk"], "uuid": str(user["uuid"]),
                       "accountType": user["type"], "isActive": user["is_active"],
                       "attributes": attributes, "desired": desired})
    return result


def plan_digest(records: list[dict], token: str, service_seed: dict | None = None) -> str:
    encoded = json.dumps({"records": records, "serviceSeed": service_seed}, sort_keys=True,
                         ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(token.encode("utf-8"), b"ai-stand-attributes-v1\0" + encoded, hashlib.sha256).hexdigest()


def verify_lock(fd: int | None, confirmed: bool) -> None:
    if not confirmed or fd is None or fd < 3 or fcntl is None or not Path("/proc/self/fd").is_dir():
        raise MigrationError("Apply requires a held external writers lock and explicit quiescence confirmation")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise MigrationError("Writers lock must be a root-owned regular file with mode 0600")
        probe = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)
        try:
            try:
                fcntl.flock(probe, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                fcntl.flock(probe, fcntl.LOCK_UN)
                raise MigrationError("Writers lock is not held exclusively")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)
    except (OSError, ValueError) as error:
        raise MigrationError("Cannot verify externally held writers lock") from error


def backup(records: list[dict], root: Path) -> Path:
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise MigrationError("Backup root must be an existing absolute path without symlinks")
    info = root.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
        raise MigrationError("Backup root must be root-owned and inaccessible to group/other")
    directory = root / ("authentik-attribute-migration-" + uuid.uuid4().hex)
    directory.mkdir(mode=0o700)
    os.chmod(directory, 0o700)
    path = directory / "attributes.json"
    content = json.dumps([{key: record[key] for key in ("username", "scope", "pk", "uuid", "accountType", "isActive", "attributes")}
                          for record in records], sort_keys=True, ensure_ascii=False).encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    if protected_file(path, 16 * 1024 * 1024) != content:
        raise MigrationError("Protected backup verification failed")
    digest = hashlib.sha256(content).hexdigest()
    digest_path = directory / "attributes.sha256"
    digest_fd = os.open(digest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(digest_fd, "w", encoding="ascii") as stream:
        stream.write(digest + "  attributes.json\n")
        stream.flush()
        os.fsync(stream.fileno())
    dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(root_fd)
    finally:
        os.close(root_fd)
    return path


def unchanged(record: dict, current: dict) -> bool:
    return (current.get("pk") == record["pk"] and str(current.get("uuid")) == record["uuid"]
            and current.get("username") == record["username"] and current.get("is_active") is record["isActive"]
            and current.get("type") == record["accountType"]
            and json_equal(current.get("attributes"), record["attributes"]))


def migrate(api: Authentik, records: list[dict], root: Path, lock_fd: int, confirmed: bool,
            check_inputs=None) -> Path:
    verify_lock(lock_fd, confirmed)
    if check_inputs is not None:
        check_inputs()
    path = backup(records, root)
    # The backup path remains available to the operator even if a later
    # account fails; multi-user Authentik PATCH is not a transaction.
    print(json.dumps({"state": "backup_verified", "backup": str(path)}, sort_keys=True), flush=True)
    for record in records:
        if not unchanged(record, api.current(record["pk"])):
            raise MigrationError(f"Account {record['username']} changed since the plan")
    for record in records:
        if json_equal(record["attributes"], record["desired"]):
            continue
        verify_lock(lock_fd, confirmed)
        if check_inputs is not None:
            check_inputs()
        if not unchanged(record, api.current(record["pk"])):
            raise MigrationError(f"Account {record['username']} changed before patch")
        api.patch(record["pk"], record["desired"])
        current = api.current(record["pk"])
        if (current.get("pk") != record["pk"] or str(current.get("uuid")) != record["uuid"]
                or current.get("username") != record["username"]
                or current.get("is_active") is not record["isActive"]
                or current.get("type") != record["accountType"]
                or not json_equal(current.get("attributes"), record["desired"])):
            raise MigrationError(f"Account {record['username']} post-patch verification failed")
    verify_lock(lock_fd, confirmed)
    if check_inputs is not None:
        check_inputs()
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True,
                        help="Existing root-only readonly-MCP reconciler.json")
    parser.add_argument("--account", action="append", required=True, metavar="USERNAME=service|service-key|user")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--plan", action="store_true")
    action.add_argument("--apply", action="store_true")
    parser.add_argument("--plan-hash")
    parser.add_argument("--backup-root", type=Path)
    parser.add_argument("--service-seed", type=Path,
                        help="Root-only seed tied to protected model receipt, ACL snapshot and service inventory")
    parser.add_argument("--writers-lock-fd", type=int)
    parser.add_argument("--confirm-external-writers-quiesced", action="store_true")
    args = parser.parse_args()
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise MigrationError("Run as root to access protected configuration")
    accounts = []
    for raw in args.account:
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,150}=(service|service-key|user)", raw):
            raise MigrationError("Each account must be an explicit USERNAME=service|service-key|user")
        name, scope = raw.rsplit("=", 1)
        if any(existing == name for existing, _ in accounts):
            raise MigrationError("Duplicate account selection")
        accounts.append((name, scope))
    if args.plan and (args.plan_hash or args.backup_root or args.writers_lock_fd is not None
                      or args.confirm_external_writers_quiesced):
        raise MigrationError("Apply-only options cannot be used with --plan")
    if args.apply:
        if not args.plan_hash or not re.fullmatch(r"[a-f0-9]{64}", args.plan_hash) or not args.backup_root:
            raise MigrationError("Apply requires --plan-hash and --backup-root")
        verify_lock(args.writers_lock_fd, args.confirm_external_writers_quiesced)
        if any(scope == "service" for _, scope in accounts) and args.service_seed is None:
            raise MigrationError("Service account apply requires a protected service seed")
    if args.service_seed is not None and not any(scope == "service" for _, scope in accounts):
        raise MigrationError("Service seed requires an explicitly selected service account")
    address, token, service_account = load_config(args.config)
    api = Authentik(address, token)
    seed = load_service_seed(args.service_seed) if args.service_seed is not None else None
    records = records_for(api, accounts, service_account, seed)
    digest = plan_digest(records, token, seed)
    if args.plan:
        print(json.dumps({"planHash": digest, "seedBound": seed is not None,
            "liveInventoryVerifiedByCli": False, "accounts": [
            {"username": record["username"], "uuid": record["uuid"], "scope": record["scope"],
             "changed": not json_equal(record["attributes"], record["desired"])} for record in records]}, sort_keys=True))
        return 0
    if not hmac.compare_digest(args.plan_hash, digest):
        raise MigrationError("Account state changed since plan; generate a fresh plan")
    def check_seed_unchanged() -> None:
        if args.service_seed is not None and load_service_seed(args.service_seed) != seed:
            raise MigrationError("Service seed changed during migration")
    path = migrate(api, records, args.backup_root, args.writers_lock_fd,
                   args.confirm_external_writers_quiesced, check_seed_unchanged)
    # This command migrates explicit legacy attributes only; it does not
    # reconstruct installation settings from active receipts or snapshots.
    print(json.dumps({"state": "legacy_attributes_migrated", "backup": str(path),
                      "accounts": len(records)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (MigrationError, AttributeConfigurationError, OSError):
        # Do not expose API responses, token paths, or credential-bearing values.
        error = sys.exc_info()[1]
        if isinstance(error, (MigrationError, AttributeConfigurationError)):
            print(f"attribute migration: {error}", file=sys.stderr)
        else:
            print("attribute migration: protected file or system operation failed", file=sys.stderr)
        sys.exit(1)
