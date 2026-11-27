"""Host-owned Open WebUI ACL snapshot builder and five-minute reconciler.

Uses an independent identity config and the existing limited Authentik token. No credential
or upstream response is printed. The regular invocation plans; --apply writes.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import socket
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

# This host-side reconciler runs from reconciles/openwebui/openwebui-scripts; the shared attribute
# resolver is mounted read-only at the module root by openwebui-reconcile.
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reconciles/llama-cpp/model-catalog"))
from components.authentik.attributes import AttributeConfigurationError, resolve_block
from components.agentgateway.model_policy import ModelPolicyError, model_grant_policy as parse_model_grant_policy
from local_model_ready import read_protected_json as read_local_model_json
from active_bundle import read_bundle
from service_env_lock import service_environment_lock

from model_access import (MAX_IDENTITIES, MAX_INPUT_BYTES, MAX_MODEL_GROUPS, PUBLIC_ERRORS,
                          ReconcileError, Snapshot, group_name, need, opaque_id, subject)


# The installation's storage root (component maintenance and openwebui-reconcile export it); no child path is installation-specific here.
STORAGE_ROOT = os.environ.get("STORAGE_ROOT", "")
if not STORAGE_ROOT.startswith("/") or STORAGE_ROOT.endswith("/") or ".." in STORAGE_ROOT:
    raise SystemExit("STORAGE_ROOT must be the installation's absolute storage root")
DEFAULT_CONFIG = Path(STORAGE_ROOT) / "ai-stand-data/identity/openwebui-model-access.json"
DEFAULT_LAST = DEFAULT_CONFIG.parent / "openwebui-model-access.snapshot.json"
DEFAULT_PROVIDER_CATALOG = Path(STORAGE_ROOT) / "ai-stand-data/agentgateway/model-catalog.json"
LEGACY_PROVIDER_CATALOGS = {
    str(Path(STORAGE_ROOT) / "readonly-mcp-data/reconciler/manifest.json"),
}
DEFAULT_LOCAL_READY = Path(STORAGE_ROOT) / "ai-stand-data/models/active.json"
DEFAULT_LOCAL_INSTANCES = Path(STORAGE_ROOT) / "ai-stand-data/models/instances.json"
DEFAULT_LOCAL_PINS = Path(STORAGE_ROOT) / "ai-stand-data/models/image-pins.json"
DEFAULT_LOCAL_BUDGETS = Path(STORAGE_ROOT) / "ai-stand-data/models/budgets.json"
DEFAULT_LOCAL_CATALOG = Path(__file__).resolve().parents[3] / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
TOKEN_FILE = f"{STORAGE_ROOT}/_secrets/openwebui-reconsiler-authentik-token"
OPENWEBUI_LEGACY_TOKEN_FILES = {
    f"{STORAGE_ROOT}/_secrets/readonly-mcp-authentik-api-token",
    f"{STORAGE_ROOT}/_secrets/openwebui-reconsiler-authentik-token",
}
OPENWEBUI_LEGACY_ACCOUNTS = {
    "ai-stand", "ai-stand-openwebui-tenant-reader", "ai-stand-openwebui-reconsiler",
}
CONTAINER_HELPER = "/tmp/ai-stand-model-access.py"


def canonical_issuer(address: str, issuer: str) -> str:
    """Check the installation's stable subject namespace, not the UI OIDC issuer."""
    try:
        base, parsed = urllib.parse.urlsplit(address), urllib.parse.urlsplit(issuer)
        valid = (base.scheme == parsed.scheme == "https" and base.netloc == parsed.netloc
                 and bool(parsed.hostname) and not parsed.username and not parsed.password
                 and not parsed.query and not parsed.fragment
                 and bool(re.fullmatch(r"/application/o/[a-z0-9-]+/", parsed.path)))
    except (ValueError, TypeError):
        valid = False
    need(valid, "invalid_canonical_issuer")
    return issuer


def identity_configuration(address: str, configured_groups: str, identity_issuer: str | None = None) -> dict:
    try:
        parsed = urllib.parse.urlsplit(address)
        valid = (parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username
                 and not parsed.password and not parsed.query and not parsed.fragment
                 and parsed.path in {"", "/"} and not any(c.isspace() for c in address))
    except (ValueError, TypeError):
        valid = False
    need(valid, "invalid_authentik_address")
    try:
        model_groups = json.loads(configured_groups)
    except (json.JSONDecodeError, TypeError):
        raise ReconcileError("invalid_model_groups") from None
    need(isinstance(model_groups, list) and len(model_groups) <= MAX_MODEL_GROUPS,
         "invalid_model_groups")
    model_groups = [group_name(item) for item in model_groups]
    need(len(set(model_groups)) == len(model_groups), "duplicate_model_group")
    result = {"version": 1, "authentik": {"address": address.rstrip("/"),
        "apiTokenFile": TOKEN_FILE, "serviceAccount": "ai-stand-openwebui-reconsiler",
        "profileAccount": "ai-stand",
        "modelGroups": model_groups,
        "providerCatalogFile": str(DEFAULT_PROVIDER_CATALOG)}}
    if identity_issuer is not None:
        result["authentik"]["canonicalIssuer"] = canonical_issuer(address, identity_issuer)
    return result


def private_read(path: Path, maximum: int = MAX_INPUT_BYTES) -> bytes:
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink() and info.st_uid == 0
         and not info.st_mode & 0o077 and info.st_size <= maximum, "unprotected_control_file")
    parent = path.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and not path.parent.is_symlink()
         and parent.st_uid == 0 and not parent.st_mode & 0o022, "unprotected_control_parent")
    with path.open("rb") as handle:
        raw = handle.read(maximum + 1)
    need(len(raw) <= maximum, "control_file_too_large")
    return raw


def private_json(path: Path) -> dict:
    value = json.loads(private_read(path))
    need(isinstance(value, dict), "invalid_control_file")
    return value


def public_json(path: Path, maximum: int = 65536) -> dict:
    """Read a root-owned, world-readable public catalog without accepting links."""
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink() and info.st_uid == 0
         and stat.S_IMODE(info.st_mode) == 0o644 and info.st_size <= maximum,
         "invalid_public_catalog_metadata")
    parent = path.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and not path.parent.is_symlink()
         and parent.st_uid == 0 and stat.S_IMODE(parent.st_mode) == 0o755,
         "invalid_public_catalog_parent")
    value = json.loads(path.read_text(encoding="utf-8"))
    need(isinstance(value, dict), "invalid_public_catalog")
    return value


def available_provider_models(path: Path) -> list[str]:
    """Read exact public model IDs from Agentgateway's public provider catalog."""
    try:
        manifest = (private_json(path) if str(path) in LEGACY_PROVIDER_CATALOGS
                    else public_json(path))
    except FileNotFoundError:
        return []
    if manifest.get("version") == 5:
        legacy = manifest.get("openrouter")
        models = legacy.get("models") if isinstance(legacy, dict) else None
        secret = legacy.get("secretName") if isinstance(legacy, dict) else None
        need(isinstance(legacy, dict) and set(legacy) == {"version", "models", "secretName"}
             and legacy.get("version") == 1 and isinstance(models, list) and len(models) <= 128
             and all(isinstance(item, str) and re.fullmatch(
                 r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}", item) and "*" not in item and ".." not in item
                 for item in models)
             and len(set(models)) == len(models)
             and (secret is None or (isinstance(secret, str) and re.fullmatch(
                 r"ai-stand-openrouter-key-[0-9a-f]{24}", secret)))
             and bool(models) == bool(secret), "invalid_provider_catalog")
        return sorted(f"openrouter/{model}" for model in models)
    catalog = manifest.get("modelProviders") if manifest.get("version") in (6, 7) else manifest
    need((manifest.get("version") in (6, 7) or manifest.get("version") in (2, 3))
         and isinstance(catalog, dict)
         and set(catalog) == {"version", "providers"} and catalog.get("version") in {2, 3}
         and isinstance(catalog.get("providers"), list) and len(catalog["providers"]) <= 15,
         "invalid_provider_catalog")
    output: list[str] = []
    providers = set()
    secret_pattern = re.compile(r"^ai-stand-llm-[a-z][a-z0-9-]{0,23}-[0-9a-f]{24}$")
    for provider in catalog["providers"]:
        need(isinstance(provider, dict)
             and set(provider) == {"id", "type", "baseUrl", "secretName", "models"},
             "invalid_provider_catalog")
        provider_id = provider.get("id")
        models = provider.get("models")
        base_url = provider.get("baseUrl")
        secret = provider.get("secretName")
        try:
            parsed = urllib.parse.urlsplit(base_url) if isinstance(base_url, str) else None
            valid_base_url = (parsed is not None and parsed.scheme == "https" and bool(parsed.hostname)
                              and not parsed.username and not parsed.password and not parsed.query
                              and not parsed.fragment and not any(c.isspace() for c in base_url))
            _ = parsed.port if parsed is not None else None
        except ValueError:
            valid_base_url = False
        need(isinstance(provider_id, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,23}", provider_id)
             and provider_id != "local" and provider_id not in providers
             and provider.get("type") == "openai-compatible"
             and set(provider) == {"id", "type", "baseUrl", "secretName", "models"}
             and valid_base_url
             and isinstance(secret, str) and secret_pattern.fullmatch(secret)
             and isinstance(models, list), "invalid_provider_catalog")
        need(provider_id != "routerai" or base_url == "https://routerai.ru/api/v1",
             "invalid_provider_catalog")
        providers.add(provider_id)
        for model in models:
            metadata_required = {"contextWindow", "reasoning", "providerOnly"}
            metadata_keys = set(model) - {"id", "model"} if isinstance(model, dict) else set()
            need(isinstance(model, dict)
                 and (set(model) == {"id", "model"}
                      or metadata_keys in (metadata_required, metadata_required | {"maxTokens"}))
                 and (catalog["version"] == 3 or set(model) == {"id", "model"}),
                 "invalid_provider_catalog")
            public_id, upstream = model.get("id"), model.get("model")
            need(isinstance(upstream, str)
                 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}", upstream)
                 and "*" not in upstream and ".." not in upstream
                 and public_id == f"{provider_id}/{upstream}", "invalid_provider_catalog")
            if set(model) != {"id", "model"}:
                context_window = model.get("contextWindow")
                max_tokens = model.get("maxTokens")
                tags = model.get("providerOnly")
                need(type(context_window) is int and 0 < context_window <= 10_000_000
                     and ("maxTokens" not in model or (type(max_tokens) is int
                          and 0 < max_tokens <= context_window))
                     and type(model.get("reasoning")) is bool and isinstance(tags, list) and bool(tags)
                     and all(isinstance(tag, str) and re.fullmatch(
                         r"[a-z0-9][a-z0-9._-]{0,30}(?:/[a-z0-9][a-z0-9._-]{0,30}){0,3}", tag)
                             for tag in tags)
                     and len(tags) == len(set(tags)), "invalid_provider_catalog")
            elif provider_id == "routerai":
                need(False, "invalid_provider_catalog")
            output.append(public_id)
    need(len(output) <= 128 and len(set(output)) == len(output), "invalid_provider_catalog")
    return sorted(output)


def available_local_models(roles: set[str], ready_path: Path = DEFAULT_LOCAL_READY,
                           instances_path: Path = DEFAULT_LOCAL_INSTANCES,
                           now: int | None = None, command=None,
                           pins_path: Path = DEFAULT_LOCAL_PINS,
                           budgets_path: Path = DEFAULT_LOCAL_BUDGETS,
                           catalog_path: Path = DEFAULT_LOCAL_CATALOG) -> list[str]:
    """Return local model IDs only when the attested Swarm tasks still match."""
    need(bool(roles) and roles <= {"chat", "embedding"}, "invalid_local_model_inventory")
    try:
        ready_path.lstat()
    except FileNotFoundError:
        return []
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        raise ReconcileError("invalid_local_model_inventory") from None
    try:
        profile = read_local_model_json(instances_path)
        pins = read_local_model_json(pins_path)
        try:
            budgets = read_local_model_json(budgets_path)
        except FileNotFoundError:
            budgets = None
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        _, _, entries = read_bundle(ready_path, profile, catalog, pins, budgets, now=now)
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        raise ReconcileError("invalid_local_model_inventory") from None
    command = command or docker
    found = []
    for row in entries:
        if row["role"] not in roles:
            continue
        try:
            tasks = json.loads(command("inspect", "--type", "task", row["taskId"]))
            services = json.loads(command("service", "inspect", row["serviceId"]))
            valid = (isinstance(tasks, list) and len(tasks) == 1 and isinstance(tasks[0], dict)
                     and tasks[0].get("ID") == row["taskId"]
                     and tasks[0].get("ServiceID") == row["serviceId"]
                     and tasks[0].get("DesiredState") == "running"
                     and isinstance(tasks[0].get("Status"), dict)
                     and tasks[0]["Status"].get("State") == "running"
                     and isinstance(services, list) and len(services) == 1
                     and isinstance(services[0], dict) and services[0].get("ID") == row["serviceId"]
                     and isinstance(services[0].get("Spec"), dict)
                     and services[0]["Spec"].get("Name") == "ai-stand_" + row["routeService"])
        except (ValueError, TypeError, KeyError, ReconcileError):
            valid = False
        if valid:
            found.append(row["id"])
    need(len(found) == len(set(found)), "invalid_local_model_inventory")
    return sorted(found)


def available_local_chat_models(qwen_id: str, ready_path: Path = DEFAULT_LOCAL_READY,
                                instances_path: Path = DEFAULT_LOCAL_INSTANCES,
                                now: int | None = None, command=None,
                                pins_path: Path = DEFAULT_LOCAL_PINS,
                                budgets_path: Path = DEFAULT_LOCAL_BUDGETS,
                                catalog_path: Path = DEFAULT_LOCAL_CATALOG) -> list[str]:
    """Use an attested lease and recheck each chat Swarm task before granting access."""
    try:
        ready_path.lstat()
    except FileNotFoundError:
        return [qwen_id]  # Existing single-model installations.
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        raise ReconcileError("invalid_local_model_inventory") from None
    found = available_local_models({"chat"}, ready_path, instances_path, now, command,
                                   pins_path, budgets_path, catalog_path)
    need(qwen_id in found, "invalid_local_model_inventory")
    return found


def available_local_embedding_models(command=None) -> list[str]:
    """Return active embedding IDs without changing the runtime or its indexes."""
    return available_local_models({"embedding"}, command=command)


def atomic_snapshot(path: Path, value: dict) -> None:
    parent = path.parent.lstat()
    need(parent.st_uid == 0 and not parent.st_mode & 0o077
         and not path.parent.is_symlink(), "unprotected_snapshot_parent")
    descriptor, pending = tempfile.mkstemp(prefix=".openwebui-acl.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(pending, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(pending):
            os.unlink(pending)


def install_identity_configuration(path: Path, desired: dict, backup_root: Path) -> str:
    """Create once or make the narrow, backed-up reader-token migration."""
    try:
        original = private_read(path)
    except FileNotFoundError:
        atomic_snapshot(path, desired)
        return "created"
    try:
        current = json.loads(original)
    except (ValueError, UnicodeError):
        raise ReconcileError("unexpected_identity_reader_contract") from None
    need(isinstance(current, dict), "unexpected_identity_reader_contract")
    if current == desired:
        return "unchanged"
    expected = json.loads(json.dumps(desired))
    expected_auth = expected.get("authentik")
    need(isinstance(expected_auth, dict) and "canonicalIssuer" in expected_auth,
         "unexpected_identity_reader_contract")
    expected_auth.pop("canonicalIssuer")
    legacy = json.loads(json.dumps(expected))
    legacy_auth = legacy["authentik"]
    legacy_auth["apiTokenFile"] = f"{STORAGE_ROOT}/_secrets/readonly-mcp-authentik-api-token"
    legacy_auth.pop("serviceAccount", None)
    legacy_with_issuer = json.loads(json.dumps(desired))
    legacy_with_issuer_auth = legacy_with_issuer["authentik"]
    legacy_with_issuer_auth["apiTokenFile"] = f"{STORAGE_ROOT}/_secrets/readonly-mcp-authentik-api-token"
    legacy_with_issuer_auth.pop("serviceAccount", None)
    # The MCP manifest used to be the provider catalog. Accept that one known
    # source as a narrow migration input while keeping every other setting,
    # including the model-group policy, constrained to the installation-owned
    # configuration.
    accepted = []
    for base in (desired, expected, legacy, legacy_with_issuer):
        for provider_catalog in {str(DEFAULT_PROVIDER_CATALOG), *LEGACY_PROVIDER_CATALOGS}:
            candidate = json.loads(json.dumps(base))
            candidate["authentik"]["providerCatalogFile"] = provider_catalog
            accepted.append(candidate)
    need(any(current == candidate for candidate in accepted), "unexpected_identity_reader_contract")

    info = backup_root.lstat()
    need(stat.S_ISDIR(info.st_mode) and not backup_root.is_symlink() and info.st_uid == 0
         and not info.st_mode & 0o022, "unprotected_control_parent")
    directory = backup_root / "openwebui-identity-config"
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = directory.lstat()
    need(stat.S_ISDIR(info.st_mode) and not directory.is_symlink() and info.st_uid == 0
         and not info.st_mode & 0o077, "unprotected_control_parent")
    digest = hashlib.sha256(original).hexdigest()
    backup = directory / f"openwebui-model-access-{digest}.json"
    try:
        descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        need(private_read(backup) == original, "unexpected_identity_reader_contract")
    else:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(original)
            handle.flush()
            os.fsync(handle.fileno())
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    need(hashlib.sha256(private_read(backup)).hexdigest() == digest
         and hashlib.sha256(private_read(path)).hexdigest() == digest,
         "unexpected_identity_reader_contract")
    if current != desired:
        atomic_snapshot(path, desired)
        return "migrated-identity-config"
    atomic_snapshot(path, desired)
    need(private_json(path) == desired, "unexpected_identity_reader_contract")
    return "migrated"


def migrate_service_account_configuration(path: Path, backup_root: Path) -> str:
    """Change only the Authentik reader identity, retaining all model policy settings."""
    original = private_read(path)
    try:
        current = json.loads(original)
    except (ValueError, UnicodeError):
        raise ReconcileError("unexpected_identity_reader_contract") from None
    need(isinstance(current, dict) and current.get("version") == 1,
         "unexpected_identity_reader_contract")
    auth = current.get("authentik")
    need(isinstance(auth, dict), "unexpected_identity_reader_contract")

    address = auth.get("address")
    try:
        parsed = urllib.parse.urlsplit(address) if isinstance(address, str) else None
        valid_address = (parsed is not None and parsed.scheme == "https" and bool(parsed.hostname)
                         and not parsed.username and not parsed.password and not parsed.query
                         and not parsed.fragment and parsed.path in {"", "/"}
                         and not any(char.isspace() for char in address))
    except (ValueError, TypeError):
        valid_address = False
    need(valid_address, "unexpected_identity_reader_contract")
    need(auth.get("providerCatalogFile") in ({str(DEFAULT_PROVIDER_CATALOG)} | LEGACY_PROVIDER_CATALOGS),
         "unexpected_identity_reader_contract")
    model_group_allowlist(auth)
    issuer = auth.get("canonicalIssuer")
    if issuer is not None:
        canonical_issuer(address, issuer)

    reader = auth.get("serviceAccount")
    profile = auth.get("profileAccount")
    token_file = auth.get("apiTokenFile")
    need((reader is None or (isinstance(reader, str) and reader in OPENWEBUI_LEGACY_ACCOUNTS))
         and (profile is None or profile == "ai-stand")
         and isinstance(token_file, str)
         and token_file in OPENWEBUI_LEGACY_TOKEN_FILES | {TOKEN_FILE},
         "unexpected_identity_reader_contract")

    desired = json.loads(json.dumps(current))
    desired_auth = desired["authentik"]
    desired_auth["serviceAccount"] = "ai-stand-openwebui-reconsiler"
    desired_auth["profileAccount"] = "ai-stand"
    desired_auth["apiTokenFile"] = TOKEN_FILE
    desired_auth["providerCatalogFile"] = str(DEFAULT_PROVIDER_CATALOG)
    if desired == current:
        return "unchanged"

    backup_info = backup_root.lstat()
    need(stat.S_ISDIR(backup_info.st_mode) and not backup_root.is_symlink()
         and backup_info.st_uid == 0 and not backup_info.st_mode & 0o022,
         "unprotected_control_parent")
    backup_dir = backup_root / "openwebui-identity-config"
    try:
        backup_dir.mkdir(mode=0o700)
    except FileExistsError:
        pass
    directory_info = backup_dir.lstat()
    need(stat.S_ISDIR(directory_info.st_mode) and not backup_dir.is_symlink()
         and directory_info.st_uid == 0 and not directory_info.st_mode & 0o077,
         "unprotected_control_parent")
    digest = hashlib.sha256(original).hexdigest()
    backup = backup_dir / f"openwebui-model-access-{digest}.json"
    try:
        descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        need(private_read(backup) == original, "unexpected_identity_reader_contract")
    else:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(original)
            handle.flush()
            os.fsync(handle.fileno())
        directory_fd = os.open(backup_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    need(hashlib.sha256(private_read(backup)).hexdigest() == digest,
         "unexpected_identity_reader_contract")
    need(hashlib.sha256(private_read(path)).hexdigest() == digest,
         "unexpected_identity_reader_contract")
    atomic_snapshot(path, desired)
    need(private_json(path) == desired, "unexpected_identity_reader_contract")
    return "migrated"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ReconcileError("identity_request_redirected")


class Authentik:
    def __init__(self, address: str, token: str):
        parsed = urllib.parse.urlsplit(address)
        need(parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username
             and not parsed.password and not parsed.query and not parsed.fragment,
             "invalid_authentik_address")
        self.address = address.rstrip("/")
        self.token = token
        self.opener = urllib.request.build_opener(NoRedirect())

    def request(self, url: str, authenticated: bool = True) -> dict:
        headers = {"Accept": "application/json"}
        if authenticated:
            need(url.startswith(self.address + "/api/v3/"), "foreign_identity_request")
            headers["Authorization"] = "Bearer " + self.token
        request = urllib.request.Request(url, headers=headers)
        try:
            with self.opener.open(request, timeout=20) as response:
                need(response.status == 200, "identity_request_failed")
                raw = response.read(MAX_INPUT_BYTES + 1)
            need(len(raw) <= MAX_INPUT_BYTES, "identity_response_too_large")
            value = json.loads(raw)
            need(isinstance(value, dict), "invalid_identity_response")
            return value
        except ReconcileError:
            raise
        except Exception:
            raise ReconcileError("identity_request_failed") from None

    def listed(self, path: str) -> list[dict]:
        records = []
        total = None
        for page in range(1, 102):
            separator = "&" if "?" in path else "?"
            response = self.request(self.address + "/api/v3" + path + separator
                                    + f"page={page}&page_size=100")
            batch = response.get("results")
            pagination = response.get("pagination")
            need(isinstance(batch, list) and all(isinstance(item, dict) for item in batch)
                 and isinstance(pagination, dict), "invalid_identity_pagination")
            count = pagination.get("count")
            need(type(count) is int and 0 <= count <= 10000
                 and (total is None or count == total), "unstable_identity_inventory")
            total = count
            records.extend(batch)
            need(len(records) <= total, "invalid_identity_pagination")
            if len(records) == total:
                return records
            need(bool(batch), "incomplete_identity_inventory")
        raise ReconcileError("identity_inventory_too_large")

    def service_account_attributes(self) -> dict:
        matches = [item for item in self.listed("/core/users/?username=ai-stand")
                   if item.get("username") == "ai-stand" and item.get("type") == "service_account"
                   and item.get("is_active") is True]
        need(len(matches) == 1 and isinstance(matches[0].get("attributes"), dict),
             "service_account_unavailable")
        return matches[0]["attributes"]

    def inventory(self, model_groups: list[str]) -> tuple[dict, list[dict]]:
        need(isinstance(model_groups, list) and len(model_groups) <= MAX_MODEL_GROUPS,
             "invalid_model_groups")
        names = [group_name(item) for item in model_groups]
        need(len(set(names)) == len(names), "duplicate_model_group")
        required = set(names) | {"ai-admins"}
        named = {}
        for group in self.listed("/core/groups/"):
            if group.get("name") in required:
                name = group["name"]
                need(name not in named and type(group.get("pk")) in {str, int},
                     "ambiguous_identity_group")
                named[name] = str(group["pk"])
        need(set(named) == required, "missing_identity_group")
        # A distinct name must identify a distinct Authentik group. Treat an
        # inconsistent response as an incomplete inventory, not as admission
        # to every name that happens to resolve to the same group ID.
        need(len(set(named.values())) == len(named), "ambiguous_identity_group")
        inventory = {}
        for name in sorted(required):
            members = self.listed("/core/users/?groups_by_pk=" + urllib.parse.quote(named[name]))
            seen_in_group: set[str] = set()
            for user in members:
                current = subject(user.get("uuid"))
                active = user.get("is_active")
                memberships = user.get("groups")
                # A stale, duplicated or inconsistent paginated response
                # must not grant access based solely on the query filter.
                # Authentik user records expose group primary keys as a list.
                need(type(active) is bool and isinstance(memberships, list)
                     and all(type(group_id) in {str, int} for group_id in memberships)
                     and named[name] in {str(group_id) for group_id in memberships}
                     and current not in seen_in_group, "invalid_identity_inventory")
                seen_in_group.add(current)
                observed_groups = frozenset(str(group_id) for group_id in memberships)
                existing = inventory.get(current)
                if existing is None:
                    attributes = user.get("attributes")
                    need(isinstance(attributes, dict), "invalid_identity_inventory")
                    try:
                        allowed = resolve_block(attributes, "openclaw", "user").get("models", ["local-qwen"])
                    except AttributeConfigurationError:
                        # Invalid or conflicting user settings never create a
                        # grant and must not expose the attribute values.
                        allowed = None
                    if isinstance(allowed, str):
                        try:
                            allowed = json.loads(allowed)
                        except json.JSONDecodeError:
                            allowed = None
                    if (not isinstance(allowed, list) or not 1 <= len(allowed) <= 129
                            or any(not isinstance(value, str) for value in allowed)
                            or len(set(allowed)) != len(allowed)):
                        allowed = None
                    existing = {"uuid": current, "is_active": active, "memberships": set(),
                                "observedGroups": observed_groups, "allowedModels": allowed}
                    inventory[current] = existing
                else:
                    need(existing["is_active"] == active and existing["observedGroups"] == observed_groups,
                         "unstable_identity_inventory")
                    attributes = user.get("attributes")
                    need(isinstance(attributes, dict), "invalid_identity_inventory")
                    try:
                        allowed = resolve_block(attributes, "openclaw", "user").get("models", ["local-qwen"])
                    except AttributeConfigurationError:
                        allowed = None
                    if isinstance(allowed, str):
                        try:
                            allowed = json.loads(allowed)
                        except json.JSONDecodeError:
                            allowed = None
                    if (not isinstance(allowed, list) or not 1 <= len(allowed) <= 129
                            or any(not isinstance(value, str) for value in allowed)
                            or len(set(allowed)) != len(allowed)):
                        allowed = None
                    need(existing["allowedModels"] == allowed, "unstable_identity_attributes")
                existing["memberships"].add(name)
        users = [{"uuid": item["uuid"], "is_active": item["is_active"],
                  "memberships": sorted(item["memberships"]),
                  "allowedModels": item["allowedModels"]}
                 for item in inventory.values()]
        need(len(users) <= MAX_IDENTITIES, "identity_inventory_too_large")
        return named, users


def docker(*arguments: str, payload: dict | None = None) -> str:
    result = subprocess.run(["docker", *arguments], input=None if payload is None else json.dumps(payload),
        capture_output=True, text=True, check=False, timeout=90)
    if result.returncode != 0:
        # Forward only this helper's fixed public error vocabulary. Vendor
        # responses, stderr, command lines and credentials never become errors.
        if arguments[:1] == ("exec",) and CONTAINER_HELPER in arguments:
            try:
                failure = json.loads(result.stdout)
            except (ValueError, TypeError):
                failure = None
            if (isinstance(failure, dict) and failure.get("schemaVersion") == 1
                    and isinstance(failure.get("error"), str) and failure["error"] in PUBLIC_ERRORS):
                raise ReconcileError(failure["error"])
        raise ReconcileError("docker_operation_failed")
    return result.stdout


def active_default_chat_model() -> str:
    """Use the verified active bundle when a fresh install has no legacy env default."""
    try:
        profile = read_local_model_json(DEFAULT_LOCAL_INSTANCES)
        pins = read_local_model_json(DEFAULT_LOCAL_PINS)
        try:
            budgets = read_local_model_json(DEFAULT_LOCAL_BUDGETS)
        except FileNotFoundError:
            budgets = None
        catalog = json.loads(DEFAULT_LOCAL_CATALOG.read_text(encoding="utf-8"))
        _, applied, _ = read_bundle(DEFAULT_LOCAL_READY, profile, catalog, pins, budgets)
        models = [entry["id"] for entry in applied["inference"]
                  if entry.get("role") == "chat" and entry.get("default") is True]
        if len(models) != 1:
            raise ValueError("invalid active default")
        return models[0]
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        raise ReconcileError("ambiguous_default_model") from None


def service_context(service: str, command=docker) -> tuple[str, str, str, dict[str, str]]:
    inspected = json.loads(command("service", "inspect", service))
    need(isinstance(inspected, list) and len(inspected) == 1, "invalid_openwebui_service")
    entries = inspected[0]["Spec"]["TaskTemplate"]["ContainerSpec"].get("Env", [])
    env = {}
    for item in entries:
        key, value = item.split("=", 1)
        need(key not in env, "duplicate_service_environment")
        env[key] = value
    discovery = env.get("OPENID_PROVIDER_URL", "")
    suffix = ".well-known/openid-configuration"
    need(discovery.startswith("https://") and discovery.endswith("/" + suffix), "invalid_oidc_provider")
    issuer = discovery[:-len(suffix)]
    qwen_id = env.get("DEFAULT_MODELS", "") or active_default_chat_model()
    need(opaque_id(qwen_id) and ";" not in qwen_id and "," not in qwen_id,
         "ambiguous_default_model")
    containers = command("ps", "--filter", "label=com.docker.swarm.service.name=" + service,
                         "--filter", "status=running", "--format", "{{.ID}}").splitlines()
    need(len(containers) == 1 and bool(containers[0]), "ambiguous_openwebui_container")
    return containers[0], issuer, qwen_id, env


def default_model_id(block: dict, local_model_ids: list[str], fallback: str) -> str | None:
    """Resolve the canonical Authentik display name to one active backend ID."""
    display = block.get("default_model", local_display_name(fallback))
    if not isinstance(display, str) or not display.startswith("local/"):
        return None
    matches = [model_id for model_id in local_model_ids if local_display_name(model_id) == display]
    return matches[0] if len(matches) == 1 else None


def openwebui_service_environment(service: str, command=docker) -> dict[str, str]:
    raw = command("service", "inspect", service)
    inspected = json.loads(raw)
    need(isinstance(inspected, list) and len(inspected) == 1
         and isinstance(inspected[0].get("Spec"), dict), "invalid_openwebui_service")
    entries = inspected[0]["Spec"]["TaskTemplate"]["ContainerSpec"].get("Env", [])
    env = {}
    for item in entries:
        key, value = item.split("=", 1)
        need(key not in env, "duplicate_service_environment")
        env[key] = value
    return env


def desired_openai_configs(env: dict[str, str], model_ids: list[str]) -> str:
    try:
        value = json.loads(env.get("OPENAI_API_CONFIGS") or "{}")
    except (ValueError, TypeError):
        raise ReconcileError("invalid_openwebui_provider_configuration") from None
    need(isinstance(value, dict), "invalid_openwebui_provider_configuration")
    connection = value.get("0")
    if connection is None:
        connection = {"enable": True}
    need(isinstance(connection, dict), "invalid_openwebui_provider_configuration")
    connection["model_ids"] = sorted(set(model_ids))
    value["0"] = connection
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def openwebui_endpoint_ready() -> bool:
    try:
        with urllib.request.urlopen("http://openwebui:8080/", timeout=5) as response:
            return response.status == 200
    except Exception:
        return False


class DockerSocketConnection(http.client.HTTPConnection):
    """Use the local Docker API without placing service environment values in argv."""
    def __init__(self, path: str = "/var/run/docker.sock"):
        super().__init__("localhost", timeout=20)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def update_openwebui_service_environment(service: str, desired: dict[str, str], command=docker) -> None:
    inspected = json.loads(command("service", "inspect", service))
    need(isinstance(inspected, list) and len(inspected) == 1
         and isinstance(inspected[0].get("Spec"), dict), "invalid_openwebui_service")
    record = inspected[0]
    service_id = record.get("ID")
    version = (record.get("Version") or {}).get("Index")
    spec = record["Spec"]
    container = ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {})
    entries = container.get("Env", [])
    # Swarm service IDs use the lowercase alphanumeric alphabet (unlike
    # container IDs, which are hexadecimal). Keep the API path constrained
    # without rejecting valid service IDs containing g-z.
    need(isinstance(service_id, str) and re.fullmatch(r"[a-z0-9]{25}", service_id)
         and type(version) is int and isinstance(entries, list), "invalid_openwebui_service")
    current = {}
    for item in entries:
        need(isinstance(item, str) and "=" in item, "invalid_openwebui_service_environment")
        key, value = item.split("=", 1)
        need(key not in current, "duplicate_service_environment")
        current[key] = value
    for key, value in desired.items():
        need(isinstance(key, str) and isinstance(value, str), "invalid_openwebui_service_environment")
        current[key] = value
    container["Env"] = [f"{key}={value}" for key, value in current.items()]
    payload = json.dumps(spec, separators=(",", ":")).encode("utf-8")
    path = f"/v1.43/services/{service_id}/update?version={version}"
    connection = DockerSocketConnection()
    try:
        connection.request("POST", path, body=payload,
                           headers={"Content-Type": "application/json", "Content-Length": str(len(payload))})
        response = connection.getresponse()
        response.read(4096)
        if response.status != 200:
            # Keep the Docker API response body private; the numeric status is
            # enough to distinguish a stale ServiceSpec from a rejected update.
            raise ReconcileError(f"openwebui_service_update_http_{response.status}")
    except ReconcileError:
        raise
    except Exception:
        raise ReconcileError("openwebui_service_update_failed") from None
    finally:
        connection.close()


def apply_openwebui_model_settings(service: str, default_id: str, model_ids: list[str],
                                   command=docker) -> str:
    """Set the shared new-chat default and visible model IDs without logging env values."""
    with service_environment_lock():
        env = openwebui_service_environment(service, command)
        provider_config = desired_openai_configs(env, model_ids)
        if (env.get("DEFAULT_MODELS") == default_id
                and env.get("OPENAI_API_CONFIGS") == provider_config):
            return "unchanged"
        update_openwebui_service_environment(service,
            {"DEFAULT_MODELS": default_id, "OPENAI_API_CONFIGS": provider_config}, command)
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            current = openwebui_service_environment(service, command)
            update_raw = command("service", "inspect", "--format",
                                 "{{if .UpdateStatus}}{{json .UpdateStatus}}{{end}}", service)
            update = json.loads(update_raw) if update_raw else {}
            need(not isinstance(update, dict) or update.get("State") not in {
                "paused", "rollback_started", "rollback_paused", "rollback_completed", "rollback_failed"
            }, "openwebui_service_update_failed")
            task_ids = command("service", "ps", "--filter", "desired-state=running",
                               "--format", "{{.ID}}", service).splitlines()
            task_rows = json.loads(command("inspect", "--type", "task", *task_ids)) if task_ids else []
            running = [task for task in task_rows
                       if task.get("DesiredState") == "running"
                       and (task.get("Status") or {}).get("State") == "running"]
            expected = {"DEFAULT_MODELS": default_id, "OPENAI_API_CONFIGS": provider_config}
            task_matches = False
            if len(running) == 1:
                task_env = {}
                for item in (((running[0].get("Spec") or {}).get("ContainerSpec") or {}).get("Env") or []):
                    if isinstance(item, str) and "=" in item:
                        key, value = item.split("=", 1)
                        task_env[key] = value
                task_matches = all(task_env.get(key) == value for key, value in expected.items())
            if (current.get("DEFAULT_MODELS") == default_id
                    and current.get("OPENAI_API_CONFIGS") == provider_config
                    and task_matches
                    and openwebui_endpoint_ready()
                    ):
                # Swarm may keep UpdateStatus="updating" for the service's
                # full monitor window (30 minutes) after the new healthy task
                # is already running. The exact live Spec and task Env above
                # prove convergence without waiting for that bookkeeping timer.
                return "updated"
            time.sleep(2)
    raise ReconcileError("openwebui_service_readiness_timeout")


def model_group_allowlist(auth: dict) -> list[str]:
    configured = auth.get("modelGroups")
    if configured is None:
        # Accept the protected v1 installation config during its normal
        # migration; newly generated configuration uses modelGroups.
        legacy = auth.get("aiUsersGroup", "ai-users")
        configured = [legacy]
    need(isinstance(configured, list) and len(configured) <= MAX_MODEL_GROUPS,
         "invalid_model_groups")
    names = [group_name(item) for item in configured]
    need(len(set(names)) == len(names), "duplicate_model_group")
    return names


def read_previous_state(path: Path, issuer: str, qwen_id: str
                        ) -> tuple[set[str], set[str], str | None, set[str], dict[str, set[str]], dict[str, set[str]]]:
    """Read model/grant ownership from the last protected snapshot."""
    try:
        previous = private_json(path)
    except FileNotFoundError:
        return set(), set(), None, set(), {}, {}
    if previous.get("schemaVersion") in {2, 3, 4}:
        parsed = Snapshot.parse(previous, issuer + ".well-known/openid-configuration")
        need(parsed.qwen_id == qwen_id, "previous_snapshot_model_conflict")
        history = {model_id: set(subjects) for model_id, subjects in parsed.grant_history}
        previous_ids = set(history) | {item.id for item in parsed.managed_models}
        group_history = {model_id: set(names) for model_id, names in parsed.group_grant_history}
        return ({group.name for group in parsed.groups}, set(parsed.legacy_direct), parsed.owner,
                previous_ids, history, group_history)
    legacy_keys = {"schemaVersion", "issuer", "qwenModelId", "qwenModelName",
                   "admittedIdentities", "modelOwnerIdentity"}
    need(set(previous) == legacy_keys and type(previous.get("schemaVersion")) is int
         and previous.get("schemaVersion") == 1 and previous.get("issuer") == issuer
         and previous.get("qwenModelId") == qwen_id, "invalid_previous_snapshot")
    need(isinstance(previous.get("qwenModelName"), str), "invalid_previous_snapshot")
    owner = previous.get("modelOwnerIdentity")
    need(isinstance(owner, dict) and set(owner) == {"issuer", "subject"}
         and owner.get("issuer") == issuer, "invalid_previous_snapshot")
    subject(owner.get("subject"))
    admitted = previous.get("admittedIdentities")
    need(isinstance(admitted, list) and len(admitted) <= MAX_IDENTITIES,
         "invalid_previous_snapshot")
    legacy = set()
    for item in admitted:
        need(isinstance(item, dict) and set(item) == {"issuer", "subject"}
             and item.get("issuer") == issuer, "invalid_previous_snapshot")
        current = subject(item.get("subject"))
        need(current not in legacy, "invalid_previous_snapshot")
        legacy.add(current)
    return set(), legacy, subject(owner["subject"]), {qwen_id}, {qwen_id: set(legacy)}, {}


def _user_model_allowlist(value: Any, available: set[str], qwen_id: str = "") -> set[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 129:
        return set()
    local_aliases = {"local-qwen", qwen_id, f"local/{qwen_id}"} if qwen_id else {"local-qwen"}
    if (any(not isinstance(item, str) for item in value) or len(set(value)) != len(value)
            or any(item not in local_aliases and item not in available for item in value)):
        return set()
    return {item for item in value if item not in local_aliases}


def model_grant_policy(attributes: dict, issuer: str, qwen_id: str,
                       provider_model_ids: list[str], local_model_ids: list[str] | None = None) -> dict | None:
    """Validate administrator-owned grants; user attributes never add rights."""
    local_ids = set(local_model_ids or [qwen_id])
    need(qwen_id in local_ids and not local_ids.intersection(provider_model_ids),
         "invalid_local_model_inventory")
    aliases = {"local-qwen": qwen_id}
    for model_id in local_ids:
        alias = model_id if model_id.startswith("local/") else f"local/{model_id}"
        need(alias not in local_ids or alias == model_id, "invalid_local_model_inventory")
        need(alias not in aliases or aliases[alias] == model_id, "invalid_local_model_inventory")
        aliases[alias] = model_id
    try:
        return parse_model_grant_policy(attributes, issuer, aliases,
            set(provider_model_ids) | local_ids, max_groups=MAX_MODEL_GROUPS,
            max_users=MAX_IDENTITIES)
    except ModelPolicyError:
        raise ReconcileError("invalid_model_grant_policy") from None


def local_display_name(model_id: str) -> str:
    return model_id if model_id.startswith("local/") else f"local/{model_id}"


def empty_installation_awaits_admin(native: dict, issuer: str, previous_snapshot: Path) -> bool:
    """A freshly reset database has no owner until its first SSO administrator signs in."""
    return (native.get("schemaVersion") == 1 and native.get("issuer") == issuer
            and type(native.get("userCount")) is int and native["userCount"] == 0
            and type(native.get("modelCount")) is int and native["modelCount"] == 0
            and native.get("adminSubjects") == [] and native.get("managedOwnerSubjects") == []
            and not previous_snapshot.exists())


def build_snapshot(issuer: str, qwen_id: str, native: dict, groups: dict, users: list,
                   model_groups: list[str], previous_group_names: set[str],
                   legacy_direct: set[str], provider_model_ids: list[str],
                   previous_model_ids: set[str], previous_grant_history: dict[str, set[str]],
                   grant_policy: dict | None = None,
                   previous_group_grant_history: dict[str, set[str]] | None = None,
                   local_model_ids: list[str] | None = None) -> dict:
    need(native.get("schemaVersion") == 1 and native.get("issuer") == issuer, "native_inventory_binding_conflict")
    need(set(groups) == set(model_groups) | {"ai-admins"}, "incomplete_identity_group_inventory")
    admitted, admins = set(), set()
    members_by_group = {name: set() for name in model_groups}
    models_by_subject: dict[str, set[str]] = {}
    seen = set()
    local_ids = set(local_model_ids or [qwen_id])
    need(qwen_id in local_ids and not local_ids.intersection(provider_model_ids),
         "invalid_local_model_inventory")
    available_models = set(provider_model_ids) | (local_ids - {qwen_id})
    for user in users:
        current = subject(user.get("uuid"))
        need(current not in seen, "duplicate_identity_inventory")
        seen.add(current)
        membership = user.get("memberships")
        need(isinstance(membership, list) and all(isinstance(item, str) for item in membership),
             "incomplete_identity_membership")
        membership = set(membership)
        if user.get("is_active") is not True:
            continue
        # Group and direct grants are restricted to active ai-users members.
        if grant_policy is not None and "ai-users" not in membership:
            if "ai-admins" in membership:
                admins.add(current)
            continue
        for name in model_groups:
            if name in membership:
                members_by_group[name].add(current)
                admitted.add(current)
        if "ai-admins" in membership:
            admins.add(current)
        if current in admitted:
            if grant_policy is not None:
                allowed = grant_policy["users"].get(current, set())
            else:
                # Migration fallback: keep only previously granted provider
                # reads while their owners still request them. A user cannot
                # mint a new grant by editing their OpenClaw attributes.
                selected = _user_model_allowlist(user.get("allowedModels"), available_models, qwen_id)
                allowed = {model_id for model_id in selected
                           if current in previous_grant_history.get(model_id, set())}
            for model_id in allowed:
                models_by_subject.setdefault(model_id, set()).add(current)
    native_admins = native.get("adminSubjects")
    owners = native.get("managedOwnerSubjects")
    need(isinstance(native_admins, list) and isinstance(owners, list), "invalid_native_inventory")
    eligible_owners = admins & {subject(s) for s in native_admins}
    existing_owners = {subject(s) for s in owners}
    need(len(existing_owners) <= 1, "ambiguous_managed_model_owner")
    candidates = existing_owners if existing_owners else eligible_owners
    need(len(candidates) == 1 and candidates <= eligible_owners, "native_model_owner_unavailable")
    selected_owner = next(iter(candidates))
    identity = lambda s: {"issuer": issuer, "subject": s}
    managed_names = previous_group_names | set(model_groups)
    model_group_state = []
    for name in sorted(managed_names):
        enabled = name in members_by_group
        subjects = sorted(members_by_group[name]) if enabled else []
        model_group_state.append({"name": name, "enabled": enabled,
                                  "identities": [identity(s) for s in subjects]})
    current_ids = {qwen_id} | available_models
    qwen_name = local_display_name(qwen_id)
    def groups_for(model_id):
        if grant_policy is None:
            return sorted(managed_names) if model_id == qwen_id else []
        return sorted(name for name, models in grant_policy["groups"].items() if model_id in models)

    managed_models = [{"id": qwen_id, "name": qwen_name,
                       "groups": groups_for(qwen_id),
                       "subjects": [identity(s) for s in sorted(models_by_subject.get(qwen_id, set()))]}]
    managed_models.extend({"id": model_id,
                           "name": local_display_name(model_id) if model_id in local_ids else model_id,
                           "groups": groups_for(model_id),
                           "subjects": [identity(s) for s in sorted(models_by_subject.get(model_id, set()))]}
                          for model_id in sorted(available_models))
    group_history = previous_group_grant_history or {}
    history_ids = current_ids | previous_model_ids | set(previous_grant_history) | set(group_history)
    grant_history = []
    for model_id in sorted(history_ids):
        subjects = set(previous_grant_history.get(model_id, set()))
        if model_id == qwen_id:
            subjects.update(legacy_direct)
        if model_id in current_ids:
            subjects.update(models_by_subject.get(model_id, set()))
        grant_history.append({"modelId": model_id, "subjects": [identity(s) for s in sorted(subjects)]})
    result = {"schemaVersion": 4, "issuer": issuer, "qwenModelId": qwen_id, "qwenModelName": qwen_name,
              "modelOwnerIdentity": identity(selected_owner),
              "admittedIdentities": [identity(s) for s in sorted(admitted)],
              "modelGroups": model_group_state,
              "legacyDirectGrantIdentities": [identity(s) for s in sorted(legacy_direct)],
              "managedModels": managed_models,
              "grantHistory": grant_history,
              "groupGrantHistory": [{"modelId": model_id, "groups": sorted(names)}
                                    for model_id, names in sorted(group_history.items())]}
    Snapshot.parse(result, issuer + ".well-known/openid-configuration")
    return result


def completed_snapshot(value: dict) -> dict:
    """Forget temporary revocation history once a transaction has succeeded."""
    result = dict(value)
    result["legacyDirectGrantIdentities"] = []
    result["grantHistory"] = [{
        "modelId": model["id"],
        "subjects": list(model["subjects"]),
    } for model in result["managedModels"]]
    enabled_groups = {group["name"] for group in result["modelGroups"] if group["enabled"]}
    result["groupGrantHistory"] = [{"modelId": model["id"],
        "groups": sorted(set(model["groups"]) & enabled_groups)} for model in result["managedModels"]]
    return result


def completed_restricted_snapshot(value: dict) -> dict:
    """Keep only previously owned group pairs; restriction creates no grants."""
    result = completed_snapshot(value)
    permitted = {item["modelId"]: set(item["groups"]) for item in result["groupGrantHistory"]}
    result["groupGrantHistory"] = [
        {"modelId": item["modelId"], "groups": sorted(set(item["groups"]) & permitted.get(item["modelId"], set()))}
        for item in value["groupGrantHistory"] if item["modelId"] in permitted
    ]
    return result


def restrict_previous_snapshot(previous: dict, issuer: str, qwen_id: str, users: list[dict],
                               available_models: set[str]) -> dict:
    """Keep prior rights only for still-admitted users, never granting new ones."""
    parsed = Snapshot.parse(previous, issuer + ".well-known/openid-configuration")
    need(parsed.qwen_id == qwen_id, "previous_snapshot_model_conflict")
    fresh = {}
    admins = set()
    for user in users:
        current = subject(user.get("uuid"))
        need(current not in fresh and type(user.get("is_active")) is bool,
             "invalid_identity_inventory")
        memberships = user.get("memberships")
        need(isinstance(memberships, list) and all(isinstance(name, str) for name in memberships),
             "incomplete_identity_membership")
        if user["is_active"] and "ai-users" in memberships:
            fresh[current] = set(memberships)
        else:
            fresh[current] = set()
        if user["is_active"] and "ai-admins" in memberships:
            admins.add(current)
    need(parsed.owner in admins, "native_model_owner_unavailable")
    identity = lambda value: {"issuer": issuer, "subject": value}
    model_groups = []
    admitted = set()
    for group in parsed.groups:
        members = {current for current in group.subjects
                   if group.name in fresh.get(current, set())} if group.enabled else set()
        admitted.update(members)
        model_groups.append({"name": group.name, "enabled": group.enabled,
                             "identities": [identity(s) for s in sorted(members)]})
    # A legacy or interrupted snapshot does not prove whether a direct read
    # originated from an individual rule or a group-derived decision.
    # During invalid policy, revoke ambiguous direct grants instead of keeping
    # one after the user lost the group that may have justified it.
    models = [{"id": model.id, "name": model.name, "groups": list(model.groups),
               "subjects": []}
              for model in parsed.managed_models if model.id in available_models]
    need(any(item["id"] == qwen_id for item in models), "invalid_managed_models")
    return {"schemaVersion": 4, "issuer": issuer, "qwenModelId": qwen_id,
            "qwenModelName": parsed.qwen_name, "modelOwnerIdentity": identity(parsed.owner),
            "admittedIdentities": [identity(s) for s in sorted(admitted)], "modelGroups": model_groups,
            "legacyDirectGrantIdentities": [identity(s) for s in sorted(parsed.legacy_direct)],
            "managedModels": models,
            "grantHistory": [{"modelId": model_id, "subjects": [identity(s) for s in sorted(subjects)]}
                             for model_id, subjects in parsed.grant_history],
            "groupGrantHistory": [{"modelId": model_id, "groups": sorted(names)}
                                  for model_id, names in parsed.group_grant_history]}


def invoke(container: str, snapshot: dict, apply: bool, command=docker, restrict_only: bool = False) -> dict:
    args = ["exec", "-i", container, "python", CONTAINER_HELPER]
    if restrict_only:
        args.append("--restrict-only" if apply else "--plan-restrict-only")
    elif apply:
        args.append("--apply")
    value = json.loads(command(*args, payload=snapshot))
    need(isinstance(value, dict) and "error" not in value and value.get("schemaVersion") == 1,
         "native_helper_failed")
    if restrict_only:
        need(value.get("readGrantsAdded") == 0 and value.get("modelsCreated") == 0
             and value.get("modelsUpdated") == 0 and value.get("groupsCreated") == 0
             and value.get("groupMembersAdded") == 0, "native_helper_failed")
    return value


def revoke(container: str, scope: dict, command=docker) -> dict:
    value = json.loads(command("exec", "-i", container, "python", CONTAINER_HELPER, "--revoke-only",
        payload=scope))
    need(isinstance(value, dict) and value.get("schemaVersion") == 1 and value.get("mode") == "revoke"
         and value.get("modelsCreated") == 0 and value.get("modelsUpdated") == 0
         and value.get("readGrantsAdded") == 0 and type(value.get("readGrantsRemoved")) is int
         and type(value.get("readGrantsRemaining")) is int,
         "native_revocation_failed")
    return value


def revocation_scope(issuer: str, qwen_id: str, group_names: set[str],
                    legacy_direct: set[str], owner: str | None,
                    model_ids: set[str], grant_history: dict[str, set[str]],
                    group_grant_history: dict[str, set[str]] | None = None) -> dict:
    owner = owner or "00000000-0000-0000-0000-000000000000"
    identity = lambda value: {"issuer": issuer, "subject": value}
    group_grant_history = group_grant_history or {}
    all_model_ids = set(model_ids) | set(grant_history) | set(group_grant_history) | {qwen_id}
    qwen_name = local_display_name(qwen_id)
    managed_models = [{"id": qwen_id, "name": qwen_name, "groups": sorted(group_names), "subjects": []}]
    managed_models.extend({"id": model_id, "name": model_id, "groups": [], "subjects": []}
                          for model_id in sorted(all_model_ids - {qwen_id}))
    history = {model_id: set(grant_history.get(model_id, set())) for model_id in all_model_ids}
    history.setdefault(qwen_id, set()).update(legacy_direct)
    return {"schemaVersion": 4, "issuer": issuer, "qwenModelId": qwen_id,
            "qwenModelName": qwen_name, "modelOwnerIdentity": identity(owner),
            "admittedIdentities": [],
            "modelGroups": [{"name": name, "enabled": False, "identities": []}
                            for name in sorted(group_names)],
            "legacyDirectGrantIdentities": [identity(s) for s in sorted(legacy_direct)],
            "managedModels": managed_models,
            "grantHistory": [{"modelId": model_id, "subjects": [identity(s) for s in sorted(values)]}
                             for model_id, values in sorted(history.items())],
            "groupGrantHistory": [{"modelId": model_id, "groups": sorted(names)}
                                  for model_id, names in sorted(group_grant_history.items())]}


def reconcile(args, command=docker) -> tuple[dict, int]:
    container, issuer, active_qwen_id, _service_env = service_context(args.service, command)
    command("cp", str(args.helper), container + ":" + CONTAINER_HELPER)
    qwen_id = active_qwen_id
    value = None
    previous_group_names: set[str] = set()
    legacy_direct: set[str] = set()
    previous_owner = None
    previous_model_ids: set[str] = set()
    previous_grant_history: dict[str, set[str]] = {}
    previous_group_grant_history: dict[str, set[str]] = {}
    try:
        config = private_json(args.config)
        auth = config.get("authentik", {})
        need(config.get("version") == 1 and isinstance(auth, dict)
             and auth.get("apiTokenFile") == TOKEN_FILE
             and auth.get("serviceAccount") == "ai-stand-openwebui-reconsiler"
             and auth.get("profileAccount", "ai-stand") == "ai-stand"
             and auth.get("providerCatalogFile") == str(DEFAULT_PROVIDER_CATALOG),
             "unexpected_identity_reader_contract")
        model_groups = model_group_allowlist(auth)
        provider_model_ids = available_provider_models(Path(auth["providerCatalogFile"]))
        readiness_error = None
        try:
            local_model_ids = available_local_chat_models(qwen_id, command=command)
        except ReconcileError as error:
            if str(error) != "invalid_local_model_inventory":
                raise
            # Keep the legacy primary as an existing-rights-only baseline.
            # Secondary models are withdrawn until a fresh ready lease exists.
            local_model_ids = [qwen_id]
            readiness_error = str(error)
        token = private_read(Path(auth["apiTokenFile"]), 32768).decode().strip()
        need(bool(token) and not any(c.isspace() for c in token), "invalid_identity_reader_credential")
        client = Authentik(auth.get("address", ""), token)
        provider = issuer + ".well-known/openid-configuration"
        need(urllib.parse.urlsplit(issuer).netloc == urllib.parse.urlsplit(client.address).netloc,
             "identity_origin_conflict")
        need(client.request(provider, authenticated=False).get("issuer") == issuer, "discovery_issuer_conflict")
        installation_attributes = client.service_account_attributes()
        try:
            openwebui_attributes = resolve_block(installation_attributes, "openwebui", "service")
        except AttributeConfigurationError:
            return {"schemaVersion": 1, "error": "invalid_openwebui_attributes",
                    "modelSettingsUpdated": False}, 2
        desired_qwen_id = default_model_id(openwebui_attributes, local_model_ids, active_qwen_id)
        if desired_qwen_id is None:
            return {"schemaVersion": 1, "error": "default_model_unavailable",
                    "modelSettingsUpdated": False}, 2
        qwen_id = desired_qwen_id
        if qwen_id not in local_model_ids:
            return {"schemaVersion": 1, "error": "default_model_unavailable",
                    "modelSettingsUpdated": False}, 2
        if not readiness_error:
            try:
                embedding_model_ids = available_local_embedding_models(command=command)
            except ReconcileError:
                return {"schemaVersion": 1, "error": "embedding_model_inventory_unavailable",
                        "modelSettingsUpdated": False}, 2
            if "qwen3-embedding-8b" not in embedding_model_ids:
                return {"schemaVersion": 1, "error": "configured_embedding_model_unavailable",
                        "modelSettingsUpdated": False}, 2
        else:
            embedding_model_ids = []
        (previous_group_names, legacy_direct, previous_owner, previous_model_ids,
         previous_grant_history, previous_group_grant_history) = read_previous_state(
            args.last_snapshot, issuer, qwen_id)
        native = json.loads(command("exec", container, "python", CONTAINER_HELPER, "--identity-inventory",
            "--issuer", issuer, "--qwen-model-id", qwen_id))
        if readiness_error:
            previous = private_json(args.last_snapshot)
            old_groups = sorted(previous_group_names | {"ai-users"})
            need(len(old_groups) <= MAX_MODEL_GROUPS, "invalid_model_groups")
            _, fresh_users = client.inventory(old_groups)
            value = restrict_previous_snapshot(previous, issuer, qwen_id, fresh_users,
                                               set(provider_model_ids) | {qwen_id})
            output = invoke(container, value, False, command, restrict_only=True)
            if args.apply:
                atomic_snapshot(args.last_snapshot, value)
                output = invoke(container, value, True, command, restrict_only=True)
                atomic_snapshot(args.last_snapshot, completed_restricted_snapshot(value))
            return {**output, "error": readiness_error, "previousPolicyRestricted": True}, 2
        identity_issuer = auth.get("canonicalIssuer")
        try:
            if identity_issuer is not None:
                identity_issuer = canonical_issuer(client.address, identity_issuer)
                grant_policy = model_grant_policy(installation_attributes, identity_issuer, qwen_id,
                                                  provider_model_ids, local_model_ids)
            else:
                # Old identity configs remain usable only during migration.
                try:
                    pending = resolve_block(installation_attributes, "openwebui", "service")
                except AttributeConfigurationError:
                    raise ReconcileError("invalid_model_grant_policy") from None
                need("model_grants" not in pending, "invalid_canonical_issuer")
                grant_policy = None
        except ReconcileError as policy_error:
            if str(policy_error) not in {"invalid_model_grant_policy", "invalid_canonical_issuer",
                                         "invalid_model_group", "invalid_subject"}:
                raise
            # With a complete fresh inventory, malformed new policy may only
            # narrow the last successful snapshot. In particular, users who
            # were disabled or removed from ai-users lose their managed reads.
            previous = private_json(args.last_snapshot)
            old_groups = sorted(previous_group_names | {"ai-users"})
            need(len(old_groups) <= MAX_MODEL_GROUPS, "invalid_model_groups")
            _, fresh_users = client.inventory(old_groups)
            value = restrict_previous_snapshot(previous, issuer, qwen_id, fresh_users,
                                               set(provider_model_ids) | set(local_model_ids))
            output = invoke(container, value, False, command, restrict_only=True)
            if args.apply:
                atomic_snapshot(args.last_snapshot, value)
                output = invoke(container, value, True, command, restrict_only=True)
                atomic_snapshot(args.last_snapshot, completed_restricted_snapshot(value))
            return {**output, "error": str(policy_error), "previousPolicyRestricted": True}, 2
        if grant_policy is not None:
            model_groups = sorted(set(grant_policy["groups"]) | {"ai-users"})
            need(len(model_groups) <= MAX_MODEL_GROUPS, "invalid_model_grant_policy")
        inventory_groups = sorted(set(model_groups) | previous_group_names)
        need(len(inventory_groups) <= MAX_MODEL_GROUPS, "invalid_model_groups")
        groups, users = client.inventory(inventory_groups)
        selected_groups = {name: groups[name] for name in set(model_groups) | {"ai-admins"}}
        if empty_installation_awaits_admin(native, issuer, args.last_snapshot):
            return {"schemaVersion": 1, "status": "pending", "reason": "awaiting_first_admin_sso"}, 0
        value = build_snapshot(issuer, qwen_id, native, selected_groups, users, model_groups,
                               previous_group_names, legacy_direct, provider_model_ids,
                               previous_model_ids, previous_grant_history, grant_policy,
                               previous_group_grant_history, local_model_ids)
        try:
            output = invoke(container, value, False, command)
        except ReconcileError as error:
            if str(error) not in {"ambiguous_model_group_grant", "ambiguous_model_user_grant"}:
                raise
            # Do not adopt a third-party grant; continue with only narrowing
            # the last known policy and keep the conflicting grant untouched.
            previous = private_json(args.last_snapshot)
            value = restrict_previous_snapshot(previous, issuer, qwen_id, users,
                                               set(provider_model_ids) | set(local_model_ids))
            output = invoke(container, value, False, command, restrict_only=True)
            if args.apply:
                atomic_snapshot(args.last_snapshot, value)
                output = invoke(container, value, True, command, restrict_only=True)
                atomic_snapshot(args.last_snapshot, completed_restricted_snapshot(value))
            return {**output, "error": str(error), "previousPolicyRestricted": True}, 2
        if args.apply:
            # A protected validated recovery file must exist before any access
            # gain is committed, including the first successful application.
            atomic_snapshot(args.last_snapshot, value)
            output = invoke(container, value, True, command)
            atomic_snapshot(args.last_snapshot, completed_snapshot(value))
            if not readiness_error:
                # Open WebUI's model_ids are the chat picker catalog. Keep
                # embedding routes available to RAG through its dedicated
                # RAG_EMBEDDING_MODEL setting, but do not expose them as chat
                # models or grant them through the chat catalog.
                model_ids = sorted(set(provider_model_ids) | set(local_model_ids))
                try:
                    settings_status = apply_openwebui_model_settings(
                        args.service, qwen_id, model_ids, command)
                except ReconcileError as error:
                    # A service-setting failure must not revoke the successfully
                    # reconciled model grants or rewrite the validated snapshot.
                    safe_error = (str(error) if re.fullmatch(r"[a-z][a-z0-9_-]{0,100}", str(error))
                                  else "openwebui_service_update_failed")
                    return {**output, "error": "openwebui_model_settings_update_failed",
                            "modelSettingsError": safe_error,
                            "modelSettingsUpdated": False}, 2
                except Exception:
                    return {**output, "error": "openwebui_model_settings_update_failed",
                            "modelSettingsError": "openwebui_service_update_failed",
                            "modelSettingsUpdated": False}, 2
                output = {**output, "modelSettings": settings_status,
                          "modelSettingsUpdated": settings_status == "updated"}
        return output, 0
    except Exception as error:
        code = str(error) if isinstance(error, ReconcileError) else "identity_inventory_unavailable"
        if args.apply:
            scope = value if value is not None else revocation_scope(
                issuer, qwen_id, previous_group_names, legacy_direct, previous_owner,
                previous_model_ids, previous_grant_history, previous_group_grant_history)
            try:
                output = revoke(container, scope, command)
                return {"schemaVersion": 1, "error": code,
                        "managedReadAccessRevoked": True,
                        "readAccessRevoked": output["readGrantsRemaining"] == 0,
                        "readGrantsRemoved": output["readGrantsRemoved"],
                        "readGrantsRemaining": output["readGrantsRemaining"]}, 2
            except Exception:
                return {"schemaVersion": 1, "error": code, "managedReadAccessRevoked": False,
                        "readAccessRevoked": False, "readGrantsRemoved": 0,
                        "readGrantsRemaining": -1}, 2
        raise ReconcileError(code) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--install-config", action="store_true", help="write the independent root identity configuration")
    mode.add_argument("--migrate-service-account", action="store_true",
                      help="replace only the protected Authentik reader identity")
    parser.add_argument("--authentik-address", help="known installation HTTPS origin, config installation only")
    parser.add_argument("--canonical-issuer", help="installation canonical identity issuer, config installation only")
    parser.add_argument("--backup-root", type=Path,
                        help="protected backup root for the identity migration")
    parser.add_argument("--model-groups", default='["ai-users"]',
                        help="JSON installation allowlist of Authentik groups receiving Local Qwen read access")
    parser.add_argument("--service", default="ai-stand_openwebui")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--last-snapshot", type=Path, default=DEFAULT_LAST)
    parser.add_argument("--helper", type=Path, default=Path(__file__).with_name("model_access.py"))
    parser.add_argument("--lock-file", type=Path, default=Path("/run/lock/ai-stand-openwebui-model-access.lock"))
    args = parser.parse_args(argv)
    try:
        need(os.geteuid() == 0 and args.service.endswith("_openwebui"), "root_control_plane_required")
        if args.install_config:
            need(args.config == DEFAULT_CONFIG, "unexpected_identity_config_path")
            desired = identity_configuration(args.authentik_address, args.model_groups, args.canonical_issuer)
        elif args.migrate_service_account:
            need(args.config == DEFAULT_CONFIG and args.authentik_address is None
                 and args.canonical_issuer is None and args.backup_root is not None
                 and args.backup_root.is_absolute() and ".." not in args.backup_root.parts,
                 "invalid_arguments")
        else:
            need(args.authentik_address is None and args.canonical_issuer is None
                 and args.backup_root is None, "invalid_arguments")
        import fcntl
        descriptor = os.open(args.lock_file, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "r+") as lock:
            info = os.fstat(lock.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
                 "unprotected_reconcile_lock")
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args.install_config:
                state = install_identity_configuration(DEFAULT_CONFIG, desired, Path(STORAGE_ROOT) / "_backups")
                print(json.dumps({"schemaVersion": 1, "identityConfigInstalled": True, "state": state},
                                 separators=(",", ":")))
                return 0
            if args.migrate_service_account:
                state = migrate_service_account_configuration(args.config, args.backup_root)
                print(json.dumps({"schemaVersion": 1, "identity": "ai-stand-openwebui-reconsiler",
                                  "state": state}, separators=(",", ":")))
                return 0
            output, code = reconcile(args)
        print(json.dumps(output, separators=(",", ":")))
        return code
    except ReconcileError as error:
        print(json.dumps({"schemaVersion": 1, "error": str(error)}, separators=(",", ":")))
        return 2
    except Exception:
        print('{"schemaVersion":1,"error":"snapshot_reconcile_failed"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
