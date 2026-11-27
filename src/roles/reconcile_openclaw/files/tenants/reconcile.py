#!/usr/bin/env python3
"""Reconcile personal OpenClaw Gateways from Authentik's ai-users group.

The protected installation file contains topology and secret-file paths, not
user credentials. Telegram bot tokens are read from Authentik, validated with
getMe, and passed directly to Docker Secret stdin; neither plans, manifests,
compose files nor logs contain token values.
"""
from __future__ import annotations

import argparse
import base64
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reconciles" / "_shared"))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reconciles/llama-cpp/model-catalog"))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reconciles/llama-cpp/model-migration"))
from components.authentik.attributes import AttributeConfigurationError, resolve_block
from components.agentgateway.model_policy import ModelPolicyError, effective_models, model_grant_policy
from local_model_ready import read_protected_json as read_local_ready_json, validate_ready


SUBJECT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
AUTHENTIK_UID = re.compile(r"^[0-9a-f]{64}$", re.I)
SUBJECT_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
LOGIN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
TOKEN = re.compile(r"^[0-9]{6,12}:[A-Za-z0-9_-]{30,64}$")
TELEGRAM_ID = re.compile(r"^[1-9][0-9]{4,14}$")
GROUP_ID = re.compile(r"^-[1-9][0-9]{4,19}$")
TOPIC_ID = re.compile(r"^(?:[1-9][0-9]{0,9}|\*)$")
AGENT_ID = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
MANAGED_AGENTS = {"main", "codex", "claude", "kimi"}
MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
NETWORK = re.compile(r"^[a-z][a-z0-9_-]{2,62}$")
SERVICE = re.compile(r"^[a-z][a-z0-9_-]{2,62}$")
MAX_RESPONSE = 8 * 1024 * 1024


class ReconcileError(RuntimeError):
    pass


def fail(message: str) -> ReconcileError:
    return ReconcileError(message)


def obj(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise fail(f"{label} must be an object")
    return value


def text(value: Any, label: str, maximum: int = 2048) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
        raise fail(f"{label} must be a non-empty string of at most {maximum} characters")
    return value.strip()


def absolute_path(value: Any, label: str) -> Path:
    path = Path(text(value, label))
    if not path.is_absolute() or ".." in path.parts:
        raise fail(f"{label} must be an absolute path without traversal")
    return path


def read_token_file(path: Path) -> str:
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise fail("Authentik API token file must be a regular root-owned 0600 file")
        value = path.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise fail("cannot read Authentik API token file") from error
    if not value or len(value) > 8192:
        raise fail("Authentik API token file is empty or too large")
    return value


def read_settings_document(path: Path) -> dict[str, Any]:
    """Read either a root-owned Docker Secret (0400) or protected file (0600)."""
    try:
        if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
            raise fail("OpenClaw tenant config path is unsafe")
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            metadata = os.fstat(stream.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
                    or stat.S_IMODE(metadata.st_mode) not in (0o400, 0o600) or metadata.st_size > 1024 * 1024):
                raise fail("OpenClaw tenant config must be a protected root-owned file")
            return obj(json.load(stream), "configuration")
    except ReconcileError:
        raise
    except (OSError, json.JSONDecodeError) as error:
        raise fail("cannot read OpenClaw tenant configuration") from error


def read_config(path: Path) -> dict[str, Any]:
    root = read_settings_document(path)
    if root.get("version") != 2:
        raise fail("OpenClaw tenant configuration version must be 2")
    auth = obj(root.get("authentik"), "authentik")
    if auth.get("serviceAccount") != "ai-stand-openclaw-reconsiler":
        raise fail("authentik.serviceAccount must name the OpenClaw reconcile account")
    if auth.get("profileAccount", "ai-stand") != "ai-stand":
        raise fail("authentik.profileAccount must name the shared ai-stand profile")
    address = text(auth.get("address"), "authentik.address", 2048).rstrip("/")
    parsed = urllib.parse.urlparse(address)
    if (parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise fail("authentik.address must be an HTTPS origin")
    issuer = text(root.get("issuer"), "issuer", 512)
    issuer_url = urllib.parse.urlparse(issuer)
    if issuer_url.scheme != "https" or not issuer_url.netloc or not issuer_url.path.startswith("/application/o/"):
        raise fail("issuer must be the installation's HTTPS Authentik OIDC issuer")
    if issuer_url.netloc.lower() != parsed.netloc.lower():
        raise fail("issuer host must match authentik.address")
    public_origin = text(root.get("publicOrigin"), "publicOrigin", 2048)
    public = urllib.parse.urlparse(public_origin)
    if (public.scheme != "https" or not public.netloc or public.username or public.password
            or public.path not in ("", "/") or public.query or public.fragment):
        raise fail("publicOrigin must be an HTTPS origin")
    if public_origin.rstrip("/") != f"https://{public.netloc}":
        raise fail("publicOrigin must not contain credentials, path, query or fragment")
    group = text(root.get("group", "ai-users"), "group", 128)
    admin_group = text(root.get("adminGroup", "ai-admins"), "adminGroup", 128)
    topology = obj(root.get("topology"), "topology")
    for key in ("stack", "tenantStack", "agentgatewayService", "modelAccessAuthorizerService", "giteaService",
                "openclawServicePrefix", "legacyOpenClawService"):
        value = text(topology.get(key), f"topology.{key}", 128)
        if key in ("stack", "tenantStack") and not NETWORK.fullmatch(value):
            raise fail(f"topology.{key} is invalid")
        if key in ("agentgatewayService", "modelAccessAuthorizerService", "giteaService", "openclawServicePrefix",
                   "legacyOpenClawService") and not SERVICE.fullmatch(value):
            raise fail(f"topology.{key} is invalid")
    reconcile_service = topology.get("openclawReconcileService")
    if reconcile_service is not None and (
            not isinstance(reconcile_service, str) or not SERVICE.fullmatch(reconcile_service)
            or not reconcile_service.endswith("_openclaw-reconcile")):
        raise fail("topology.openclawReconcileService is invalid")
    if topology["stack"] == topology["tenantStack"]:
        raise fail("topology.tenantStack must differ from the shared ai-stand stack")
    nginx_services = topology.get("nginxServices")
    if not isinstance(nginx_services, list) or len(nginx_services) != 1:
        raise fail("topology.nginxServices must name the single local Swarm ingress service")
    if any(not isinstance(item, str) or not SERVICE.fullmatch(item) for item in nginx_services) \
            or len(set(nginx_services)) != len(nginx_services):
        raise fail("topology.nginxServices contains an invalid or duplicate service name")
    storage = obj(root.get("storage"), "storage")
    for key in ("dataRoot", "gitKeyCatalogRoot", "giteaKnownHostsFile", "sandboxSshRoot", "modelAccessKeysRoot",
                "modelAccessSnapshot", "openrouterModelsFile", "composeFile", "routeMap", "manifest"):
        absolute_path(storage.get(key), f"storage.{key}")
    gateway = obj(root.get("gateway"), "gateway")
    if not text(gateway.get("image"), "gateway.image", 256):
        raise fail("gateway.image is required")
    if not text(gateway.get("sandboxImage"), "gateway.sandboxImage", 256):
        raise fail("gateway.sandboxImage is required")
    image_id = text(gateway.get("imageId"), "gateway.imageId", 80)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise fail("gateway.imageId must be an immutable SHA-256 image ID")
    sandbox_image_id = text(gateway.get("sandboxImageId"), "gateway.sandboxImageId", 80)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", sandbox_image_id):
        raise fail("gateway.sandboxImageId must be an immutable SHA-256 image ID")
    for key in ("chatModelId", "chatModelSource", "embeddingModelId", "telegramSecretPrefix", "modelAccessAuthorizerImage"):
        text(gateway.get(key), f"gateway.{key}", 256)
    gitea_host = text(gateway.get("giteaHost"), "gateway.giteaHost", 253).lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", gitea_host):
        raise fail("gateway.giteaHost must be a DNS hostname")
    gitea_port = gateway.get("giteaSshPort")
    if isinstance(gitea_port, bool) or not isinstance(gitea_port, int) or not 1 <= gitea_port <= 65535:
        raise fail("gateway.giteaSshPort is invalid")
    coder_mcp_enabled = gateway.get("coderMcpEnabled", False)
    if not isinstance(coder_mcp_enabled, bool):
        raise fail("gateway.coderMcpEnabled must be boolean")
    if coder_mcp_enabled:
        coder_url = urllib.parse.urlparse(text(gateway.get("coderMcpUrl"), "gateway.coderMcpUrl", 2048))
        if (coder_url.scheme != "https" or not coder_url.netloc or coder_url.username or coder_url.password
                or coder_url.path != "/api/experimental/mcp/http" or coder_url.query or coder_url.fragment):
            raise fail("gateway.coderMcpUrl must be the exact HTTPS Coder MCP endpoint")
    agentgateway_url = urllib.parse.urlparse(text(gateway.get("agentgatewayBaseUrl", "http://agentgateway:4000/v1"),
                                                   "gateway.agentgatewayBaseUrl", 512))
    if (agentgateway_url.scheme != "http" or agentgateway_url.hostname != "agentgateway"
            or agentgateway_url.port != 4000 or agentgateway_url.path != "/v1"
            or agentgateway_url.username or agentgateway_url.password or agentgateway_url.query or agentgateway_url.fragment):
        raise fail("gateway.agentgatewayBaseUrl must target the internal Agentgateway service")
    dimensions = gateway.get("embeddingDimensions")
    if isinstance(dimensions, bool) or not isinstance(dimensions, int) or not 1 <= dimensions <= 32768:
        raise fail("gateway.embeddingDimensions is invalid")
    lancedb_path = text(gateway.get("lancedbDbPath", "/home/ai/.openclaw/memory/lancedb"),
                        "gateway.lancedbDbPath", 512)
    if not lancedb_path.startswith("/home/ai/.openclaw/") or ".." in Path(lancedb_path).parts:
        raise fail("gateway.lancedbDbPath must remain inside this tenant's OpenClaw home")
    context = gateway.get("chatContextLength")
    if isinstance(context, bool) or not isinstance(context, int) or not 1024 <= context <= 1048576:
        raise fail("gateway.chatContextLength is invalid")
    max_tokens = gateway.get("maxTokens")
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or not 1 <= max_tokens < context / 2:
        raise fail("gateway.maxTokens must be positive and no greater than half the context")
    if root.get("networkTrustedProxy") != "tenant-network-only":
        raise fail("networkTrustedProxy must be tenant-network-only")
    normalize_route_lease(root)
    if not isinstance(root.get("nodeLabel"), str) or not re.fullmatch(r"[a-z][a-z0-9.-]{2,63}", root["nodeLabel"]):
        raise fail("nodeLabel must be a valid Swarm node label key")
    # Deployment prepares the local immutable verifier separately from the
    # tenant Docker Secret, preserving all existing personal configuration.
    from verifier_pin import read_active
    storage_root = Path(storage["dataRoot"]).parent
    try:
        verifier = read_active(storage_root, gateway.get("imageId", ""))
    except (OSError, ValueError, TypeError) as error:
        raise fail("embedding verifier pin is invalid") from error
    if verifier is not None:
        if (root.get("embeddingVerifierImageId", verifier["verifierImageId"]) != verifier["verifierImageId"]
                or root.get("embeddingWorkerScriptSha256", verifier["sourceSha256"]["worker"])
                   != verifier["sourceSha256"]["worker"]):
            raise fail("embedding verifier pin conflicts with tenant configuration")
        root["embeddingVerifierImageId"] = verifier["verifierImageId"]
        root["embeddingWorkerScriptSha256"] = verifier["sourceSha256"]["worker"]
    return root


def normalize_route_lease(root: dict[str, Any]) -> int:
    """Normalize legacy configs to the network-intent relay's 600s ceiling."""
    lease_seconds = root.get("routeLeaseSeconds", 600)
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 30 <= lease_seconds <= 900:
        raise fail("routeLeaseSeconds must be between 30 and 900 seconds")
    root["routeLeaseSeconds"] = 600
    return 600


def json_request(url: str, token: str, *, payload: dict[str, Any] | None = None,
                 context: ssl.SSLContext | None = None) -> dict[str, Any]:
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    body = None
    method = "GET"
    if payload is not None:
        body = json.dumps(payload, separators=(",", ":")).encode()
        headers["Content-Type"] = "application/json"
        method = "POST"
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20, context=context) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except (OSError, urllib.error.URLError) as error:
        raise fail("Authentik or Telegram request failed") from error
    if len(raw) > MAX_RESPONSE:
        raise fail("Authentik response is too large")
    try:
        result = json.loads(raw)
    except json.JSONDecodeError as error:
        raise fail("Authentik returned invalid JSON") from error
    return obj(result, "API response")


def owner_candidate_route_visible(base_url: str, token: str, model_id: str) -> bool:
    """Read the owner's model catalog before a Gateway probe creates a session."""
    if (not isinstance(model_id, str) or not re.fullmatch(r"migration/chat-[0-9a-f]{24}", model_id)
            or not isinstance(token, str) or not token):
        return False
    request = urllib.request.Request(
        base_url.rstrip("/") + "/models",
        headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            raw = response.read(256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            return False
        body = obj(json.loads(raw), "Agentgateway model catalog")
    except (OSError, urllib.error.URLError, UnicodeError, json.JSONDecodeError, ReconcileError):
        return False
    models = body.get("data")
    return (isinstance(models, list) and any(isinstance(row, dict) and row.get("id") == model_id
                                             for row in models))


def add_chat_candidate_to_tenant(tenant: dict[str, Any], plan: dict[str, Any],
                                 candidate: dict[str, Any]) -> None:
    """Make the temporary route selectable in one owner Gateway, without changing its default."""
    model = candidate.get("candidate") if isinstance(candidate, dict) else None
    temporary_id = candidate.get("temporaryModelId") if isinstance(candidate, dict) else None
    if (not isinstance(model, dict) or not isinstance(temporary_id, str)
            or plan.get("tenant") is None or plan.get("targetModel") != temporary_id
            or model.get("id") != plan.get("destinationModel")
            or model.get("reasoning") is not False):
        raise fail("owner chat candidate plan does not match its verified runtime")
    tenant["chatTransitionModelId"] = temporary_id
    # Use the exact owner-scoped set produced by the fresh grant planner. The
    # persisted `allowedModels` field contains selection keys (for example
    # `local-qwen`), not necessarily runtime model IDs, and omits the source
    # model needed during the dual-route window.
    gateway_models = plan.get("gatewayModels")
    if (not isinstance(gateway_models, list) or temporary_id not in gateway_models
            or plan.get("sourceModel") not in gateway_models):
        raise fail("owner chat candidate grant set is incomplete")
    tenant["openclawAllowedModels"] = sorted(set(gateway_models))
    tenant["openclawProviderModels"] = sorted(set(gateway_models))
    metadata = [dict(row) for row in tenant["providerModelMetadata"]]
    metadata.append({"id": temporary_id, "contextWindow": model["contextWindow"],
                     "maxTokens": model["maxTokens"], "reasoning": False})
    tenant["openclawProviderModelMetadata"] = metadata


def remove_chat_candidate_from_tenant(tenant: dict[str, Any]) -> None:
    for key in ("chatTransitionModelId", "openclawAllowedModels", "openclawProviderModels",
                "openclawProviderModelMetadata"):
        tenant.pop(key, None)


class Authentik:
    def __init__(self, settings: dict[str, Any]):
        self.settings = settings
        auth = settings["authentik"]
        self.address = auth["address"].rstrip("/")
        self.token = read_token_file(absolute_path(auth.get("apiTokenFile"), "authentik.apiTokenFile"))
        self.context = ssl.create_default_context()

    def api(self, path: str) -> dict[str, Any]:
        return json_request(f"{self.address}/api/v3{path}", self.token, context=self.context)

    def list(self, path: str) -> list[dict[str, Any]]:
        page = 1
        output: list[dict[str, Any]] = []
        total: int | None = None
        while page <= 1000:
            separator = "&" if "?" in path else "?"
            response = self.api(f"{path}{separator}page={page}&page_size=100")
            results = response.get("results")
            if not isinstance(results, list):
                raise fail("Authentik list response is invalid")
            output.extend(obj(item, "Authentik user") for item in results)
            pagination = obj(response.get("pagination", {}), "Authentik pagination")
            count = pagination.get("count")
            if type(count) is not int or count < 0 or count > 100000 or (total is not None and count != total):
                raise fail("Authentik pagination count is invalid")
            total = count
            if len(output) > count:
                raise fail("Authentik pagination exceeds its declared count")
            if len(output) == count:
                return output
            if not results:
                raise fail("Authentik identity inventory is incomplete")
            page += 1
        raise fail("Authentik pagination exceeded limit")

    def service_account_attributes(self, username: str) -> dict[str, Any]:
        matches = [user for user in self.list(f"/core/users/?username={urllib.parse.quote(username)}")
                   if user.get("username") == username and user.get("type") == "service_account"
                   and user.get("is_active") is True]
        if len(matches) != 1:
            raise fail(f"Authentik must contain exactly one active {username} service account")
        attributes = matches[0].get("attributes")
        if not isinstance(attributes, dict):
            raise fail(f"Authentik {username} service account attributes are unavailable")
        return attributes

    def group_members(self, name: str) -> tuple[str, dict[str, dict[str, Any]]]:
        matches = self.list(f"/core/groups/?name={urllib.parse.quote(name)}")
        exact = [item for item in matches if item.get("name") == name and item.get("pk") is not None]
        if len(exact) != 1:
            raise fail("Authentik admission group is missing or ambiguous")
        group = exact[0]
        group_pk = str(group["pk"])
        users = self.list(f"/core/users/?groups_by_pk={urllib.parse.quote(group_pk)}")
        eligible: dict[str, dict[str, Any]] = {}
        seen_uids: set[str] = set()
        for user in users:
            subject = user.get("uuid")
            authentik_uid = user.get("uid")
            # Authentik's groups_by_pk filter is the membership authority;
            # some installations omit related group IDs from user rows.
            if user.get("is_active") is not True:
                continue
            if not isinstance(subject, str) or not SUBJECT.fullmatch(subject):
                raise fail("An active ai-users member has an invalid immutable subject")
            if subject.lower() in eligible:
                raise fail("Authentik returned a duplicate immutable subject")
            if not isinstance(authentik_uid, str) or not AUTHENTIK_UID.fullmatch(authentik_uid):
                raise fail("An active ai-users member has an invalid Authentik UID for ingress routing")
            if authentik_uid.lower() in seen_uids:
                raise fail("Authentik returned a duplicate stable UID for ai-users members")
            seen_uids.add(authentik_uid.lower())
            if not isinstance(user.get("username"), str) or not LOGIN.fullmatch(user["username"]):
                raise fail("An active ai-users member has an invalid username for the SSH projection")
            eligible[subject.lower()] = user
        return group_pk, eligible


def parse_agent_catalog(value: Any) -> list[str]:
    if value is None or value == "":
        return ["main"]
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as error:
            raise fail("ai_stand_agent_catalog must be a JSON array") from error
    if (not isinstance(value, list) or not value or len(value) > len(MANAGED_AGENTS)
            or any(not isinstance(item, str) or item not in MANAGED_AGENTS for item in value)
            or len(set(value)) != len(value) or "main" not in value):
        raise fail("ai_stand_agent_catalog must contain unique supported agents and required main")
    return ["main", *sorted(set(value) - {"main"})]


def component_block(attributes: dict[str, Any], component: str, scope: str) -> dict[str, Any]:
    try:
        return resolve_block(attributes, component, scope)
    except AttributeConfigurationError as error:
        raise fail(str(error)) from error


def installation_agent_catalog(attributes: dict[str, Any]) -> list[str]:
    return parse_agent_catalog(component_block(attributes, "openclaw", "service").get("agent_catalog"))


def apply_openclaw_policy(settings: dict[str, Any], attributes: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bool]]:
    """Apply only installation-supported settings; never invent a new backend."""
    block = component_block(attributes, "openclaw", "service")
    allowed = {"version", "agent_catalog", "default_agent", "default_model", "memory",
               "integrations", "provider_timeout_seconds", "reconcile_seconds"}
    if set(block) - allowed or block.get("default_agent", "main") != "main":
        raise fail("invalid OpenClaw installation policy")
    result = copy.deepcopy(settings)
    gateway = result["gateway"]
    default = block.get("default_model")
    if default is not None and default not in {"local", "local-qwen", f"local/{gateway['chatModelId']}"}:
        raise fail("OpenClaw default model is not the active local chat model")
    memory = block.get("memory", {})
    if not isinstance(memory, dict) or set(memory) - {"enabled", "embedding_model"}:
        raise fail("invalid OpenClaw memory policy")
    if "enabled" in memory:
        if type(memory["enabled"]) is not bool:
            raise fail("invalid OpenClaw memory policy")
        gateway["lancedbEnabled"] = memory["enabled"]
    embedding = memory.get("embedding_model")
    if embedding is not None and embedding not in {gateway["embeddingModelId"], f"local/{gateway['embeddingModelId']}"}:
        raise fail("OpenClaw embedding model requires a verified memory migration")
    timeout = block.get("provider_timeout_seconds")
    if timeout is not None:
        if type(timeout) is not int or not 30 <= timeout <= 604800:
            raise fail("invalid OpenClaw provider timeout")
        gateway["providerTimeoutSeconds"] = timeout
    integrations = block.get("integrations", {})
    if (not isinstance(integrations, dict)
            or set(integrations) - {"telegram", "readonly_mcp", "coder_mcp", "gitea_ssh"}
            or any(type(value) is not bool for value in integrations.values())):
        raise fail("invalid OpenClaw integration policy")
    for key, target in (("readonly_mcp", "readonlyMcpEnabled"), ("coder_mcp", "coderMcpEnabled")):
        if key in integrations:
            # Component selection defines what is provisioned. The shared
            # ai-stand attribute can narrow that availability, never widen it.
            gateway[target] = gateway.get(target, False) and integrations[key]
    if not gateway.get("readonlyMcpEnabled", False):
        gateway["webdavMcpEnabled"] = False
    return result, {"telegram": integrations.get("telegram", True),
                    "gitea_ssh": integrations.get("gitea_ssh", True)}


def resolved_openclaw_settings(settings: dict[str, Any], attributes: dict[str, Any],
                               old_manifest: dict[str, Any], group_pk: str):
    """Use a protected previously applied block only after fresh identity inventory."""
    try:
        block = component_block(attributes, "openclaw", "service")
        result, features = apply_openclaw_policy(settings, attributes)
        catalog = installation_agent_catalog(attributes)
        return result, features, catalog, block, False
    except ReconcileError:
        block = old_manifest.get("lastOpenclawBlock")
        if (old_manifest.get("issuer") != settings["issuer"]
                or str(old_manifest.get("aiUsersGroupPk")) != str(group_pk)
                or not isinstance(block, dict)):
            raise fail("invalid OpenClaw policy and no trusted previous block")
        prior_attributes = {"ai_stand_openclaw": block}
        result, features = apply_openclaw_policy(settings, prior_attributes)
        catalog = installation_agent_catalog(prior_attributes)
        return result, features, catalog, block, True


def model_policy_memberships(authentik: Authentik, policy: dict | None,
                             users: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    """Resolve configured group memberships from a fresh complete inventory."""
    memberships = {subject: ["ai-users"] for subject in users}
    if policy is None:
        return memberships
    for name in sorted(set(policy["groups"]) - {"ai-users"}):
        groups = [item for item in authentik.list(f"/core/groups/?name={urllib.parse.quote(name)}")
                  if item.get("name") == name and item.get("pk") is not None]
        if len(groups) != 1:
            raise fail("model access group is missing or ambiguous")
        group_pk = str(groups[0]["pk"])
        seen: set[str] = set()
        for member in authentik.list(f"/core/users/?groups_by_pk={urllib.parse.quote(group_pk)}"):
            subject = str(member.get("uuid", "")).lower()
            if subject in seen:
                raise fail("model access group has duplicate identities")
            seen.add(subject)
            if subject in users:
                if member.get("is_active") is not True or member.get("uid") != users[subject].get("uid"):
                    raise fail("model access identity inventory is inconsistent")
                memberships[subject].append(name)
    return memberships


def user_agents(user: dict[str, Any], catalog: list[str]) -> tuple[list[str], str]:
    attributes = user.get("attributes") if isinstance(user.get("attributes"), dict) else {}
    try:
        block = component_block(attributes, "openclaw", "user")
    except ReconcileError:
        return ["main"], "invalid-main-only"
    raw = block.get("agents", ["main"])
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return ["main"], "invalid-main-only"
    if (not isinstance(raw, list) or not raw or len(raw) > len(MANAGED_AGENTS)
            or any(not isinstance(item, str) or item not in MANAGED_AGENTS for item in raw)
            or len(set(raw)) != len(raw) or "main" not in raw or not set(raw) <= set(catalog)):
        return ["main"], "invalid-main-only"
    default_agent = block.get("default_agent", "main")
    if default_agent != "main":
        return ["main"], "invalid-main-only"
    return ["main", *[agent for agent in catalog if agent != "main" and agent in raw]], "configured"


PROVIDER_MODEL_ID = re.compile(r"^[a-z][a-z0-9-]{0,23}/[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")


def ready_secondary_models(default_id: str, *, ready_path: Path | None = None,
                           profile_path: Path | None = None) -> tuple[list[str], dict[str, dict[str, Any]], int | None]:
    """Expose local secondary chat models only while the relayed lease is valid.

    The receiver verifies the authenticated publisher and writes this
    root-owned snapshot; absent/expired/invalid evidence cannot add grants.
    The existing primary remains on its independently managed legacy path.
    """
    if (ready_path is None) != (profile_path is None):
        raise fail("ready and profile paths must be supplied together")
    path = str(ready_path) if ready_path is not None else os.environ.get("OPENCLAW_MODEL_READY_OUTPUT", "").strip()
    profile_value = str(profile_path) if profile_path is not None else os.environ.get("OPENCLAW_MODEL_READY_PROFILE", "").strip()
    if not path or not profile_value:
        return [], {}, None
    try:
        ready = read_local_ready_json(Path(path))
        profile = read_local_ready_json(Path(profile_value))
        records = validate_ready(ready, profile)
        models: list[str] = []
        metadata: dict[str, dict[str, Any]] = {}
        for record in records:
            if record["role"] != "chat" or record["id"] == default_id:
                continue
            identifier = record["id"]
            # Preserve the distinct local namespace used by OpenClaw metadata
            # and avoid confusing a remote provider with a local runtime.
            if not identifier.startswith("local/") or not PROVIDER_MODEL_ID.fullmatch(identifier):
                raise ValueError("secondary local model requires a local/ ID")
            if identifier in metadata:
                raise ValueError("duplicate secondary local model")
            models.append(identifier)
            metadata[identifier] = {"contextWindow": record["contextWindow"],
                                    "maxTokens": record["maxTokens"], "reasoning": record["reasoning"]}
        return sorted(models), metadata, ready["expiresAt"] if models else None
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        return [], {}, None


def user_models(user: dict[str, Any], provider_models: list[str], local_model_id: str = "") -> tuple[list[str], list[str], str]:
    attributes = user.get("attributes") if isinstance(user.get("attributes"), dict) else {}
    try:
        raw = component_block(attributes, "openclaw", "user").get("models", ["local-qwen"])
    except ReconcileError:
        return ["local-qwen"], [], "invalid-local-only"
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return ["local-qwen"], [], "invalid-local-only"
    if not isinstance(raw, list) or not raw or len(raw) > 129 or any(not isinstance(item, str) for item in raw):
        return ["local-qwen"], [], "invalid-local-only"
    refs: list[str] = []
    selected_providers: list[str] = []
    valid = True
    for item in raw:
        if item == "local-qwen" or (local_model_id and item == f"local/{local_model_id}"):
            refs.append("local-qwen")
        elif PROVIDER_MODEL_ID.fullmatch(item):
            model = item.split("/", 1)[1]
            if (not MODEL_ID.fullmatch(model) or "*" in model or ".." in model or item not in provider_models):
                valid = False
                break
            selected_providers.append(item)
            refs.append(item)
        else:
            valid = False
            break
    if not valid or len(set(raw)) != len(raw) or len(set(refs)) != len(refs):
        return ["local-qwen"], [], "invalid-local-only"
    if "local-qwen" not in refs:
        refs.insert(0, "local-qwen")
    return refs, sorted(selected_providers), "configured"


def model_policy_context(authentik: Authentik, attributes: dict[str, Any], settings: dict[str, Any],
                         users: dict[str, dict[str, Any]], provider_models: list[str]) -> tuple[dict | None, dict[str, list[str]]]:
    local_id = settings["gateway"]["chatModelId"]
    try:
        policy = model_grant_policy(attributes, settings["issuer"],
                                    {"local-qwen": local_id, f"local/{local_id}": local_id},
                                    set(provider_models) | {local_id})
    except ModelPolicyError as error:
        raise fail(str(error)) from error
    return policy, model_policy_memberships(authentik, policy, users)


def resolved_model_policy(attributes: dict[str, Any], settings: dict[str, Any], provider_models: list[str],
                          old_manifest: dict[str, Any], group_pk: str) -> tuple[dict | None, bool]:
    issuer = settings["issuer"]
    local_id = settings["gateway"]["chatModelId"]
    try:
        policy = model_grant_policy(attributes, issuer,
                                    {"local-qwen": local_id, f"local/{local_id}": local_id},
                                    set(provider_models) | {local_id})
        return policy, False
    except ModelPolicyError:
        snapshot = old_manifest.get("lastModelGroupPolicy")
        if (old_manifest.get("issuer") != issuer
                or str(old_manifest.get("aiUsersGroupPk")) != str(group_pk)
                or not isinstance(snapshot, dict) or set(snapshot) != {"groups"}
                or not isinstance(snapshot["groups"], dict) or len(snapshot["groups"]) > 128):
            raise fail("invalid model policy and no trusted previous group policy")
        groups = {}
        for name, values in snapshot["groups"].items():
            if (not isinstance(name, str) or not name or len(name) > 256
                    or not isinstance(values, list) or len(values) > 256
                    or any(not isinstance(v, str) or not MODEL_ID.fullmatch(v) for v in values)):
                raise fail("invalid protected previous model policy")
            groups[name] = set(values) & (set(provider_models) | {local_id})
        return {"groups": groups, "users": {}}, True


def tenant_has_default_model(policy: dict | None, user: dict[str, Any], memberships: list[str], local_id: str) -> bool:
    if policy is None:
        return True  # Legacy migration mode; selection is constrained by prior tenant state.
    return local_id in effective_models(policy, str(user["uuid"]).lower(), user.get("is_active") is True, memberships)


def permitted_user_models(user: dict[str, Any], provider_models: list[str], settings: dict[str, Any],
                          policy: dict | None, memberships: list[str], old_manifest: dict[str, Any],
                          group_pk: str, restrict_to_previous: bool = False) -> tuple[list[str], list[str], str]:
    """Intersect a tenant's selection with administrator-owned or frozen grants."""
    local_id = settings["gateway"]["chatModelId"]
    _selected, providers, state = user_models(user, provider_models, local_id)
    subject = str(user["uuid"]).lower()
    previous = old_manifest.get("tenants", {}).get(identity_hash(settings["issuer"], subject), {})
    trusted_previous = (old_manifest.get("issuer") == settings["issuer"]
                        and str(old_manifest.get("aiUsersGroupPk")) == str(group_pk)
                        and isinstance(previous, dict) and isinstance(previous.get("subject"), str)
                        and isinstance(previous.get("authentikUid"), str)
                        and previous["subject"].lower() == subject
                        and previous["authentikUid"].lower() == str(user.get("uid", "")).lower())
    baseline = previous.get("allowedModels", []) if trusted_previous else []
    if not isinstance(baseline, list) or any(not isinstance(value, str) for value in baseline):
        raise fail("previous tenant model grants are invalid")
    try:
        permitted = effective_models(policy, subject, user.get("is_active") is True, memberships,
                                     previous_grants=set(baseline), selected=set(providers))
    except ModelPolicyError as error:
        raise fail(str(error)) from error
    if restrict_to_previous:
        permitted &= set(baseline) | ({local_id} if "local-qwen" in baseline else set())
    if policy is not None and local_id not in permitted:
        raise fail("model access policy must grant the tenant its default local model")
    selected_providers = sorted(set(providers) & permitted)
    if len(selected_providers) != len(providers):
        state = "restricted"
    return ["local-qwen", *selected_providers], selected_providers, state


def model_access_grants(settings: dict[str, Any], policy: dict | None, user: dict[str, Any],
                        memberships: list[str], selected_provider_models: list[str],
                        restrict_to_previous: bool = False) -> tuple[list[str], list[str]]:
    """Build distinct Gateway selection and direct JWT grants from fresh inventory."""
    local_model = settings["gateway"]["chatModelId"]
    embedding_model = settings["gateway"]["embeddingModelId"]
    if policy is None:
        # The selection was already intersected with the protected previous
        # owner-bound tenant manifest during the transition.
        jwt_models = {local_model, *selected_provider_models}
    else:
        try:
            jwt_models = effective_models(policy, str(user["uuid"]).lower(),
                                          user.get("is_active") is True, memberships)
        except ModelPolicyError as error:
            raise fail(str(error)) from error
    if restrict_to_previous:
        # A previously unselected model must not become reachable by JWT merely
        # because a group once granted it: restrict to the previous selection.
        jwt_models &= {local_model, *selected_provider_models}
    jwt_models.add(embedding_model)
    gateway_models = {local_model, embedding_model, *selected_provider_models}
    if not gateway_models <= jwt_models:
        raise fail("tenant model selection exceeds its administrator grants")
    for values in (jwt_models, gateway_models):
        if (len(values) > 130 or any(not isinstance(item, str) or not MODEL_ID.fullmatch(item)
                                     or ".." in item or "//" in item for item in values)
                or len(",".join(sorted(values)).encode("ascii")) > 8192):
            raise fail("model-access grants exceed the supported safe header format")
    return sorted(gateway_models), sorted(jwt_models)


def plan_owner_chat_transition(settings: dict[str, Any], policy: dict | None, user: dict[str, Any],
                               memberships: list[str], previous_manifest: dict[str, Any], group_pk: str,
                               candidate: dict[str, Any], now: int) -> dict[str, Any]:
    """Plan owner-bound dual grants without writing permissions or Gateway state.

    Caller must first verify the signed candidate against the active readiness
    lease and current exact tasks; this pure plan does not itself attest them.
    A coordinator must keep revalidating those inputs and serialize changes
    before using the plan. Legacy/fallback policy is insufficient to expand
    access to a new default model.
    """
    issuer = settings['issuer']
    subject = str(user.get('uuid', '')).lower()
    uid = str(user.get('uid', '')).lower()
    owner = identity_hash(issuer, subject)
    prior = previous_manifest.get('tenants', {}).get(owner)
    if (policy is None or previous_manifest.get('issuer') != issuer
            or str(previous_manifest.get('aiUsersGroupPk')) != str(group_pk)
            or not isinstance(prior, dict) or str(prior.get('subject', '')).lower() != subject
            or str(prior.get('authentikUid', '')).lower() != uid
            or not AUTHENTIK_UID.fullmatch(uid) or prior.get('ready') is not True):
        raise fail('chat transition owner or fresh policy is unavailable')
    source = candidate.get('source') if isinstance(candidate, dict) else None
    target = candidate.get('candidate') if isinstance(candidate, dict) else None
    if (not isinstance(source, dict) or not isinstance(target, dict)
            or type(now) is not int or type(candidate.get('expiresAt')) is not int
            or candidate['expiresAt'] <= now
            or source.get('id') != settings['gateway']['chatModelId']):
        raise fail('chat transition candidate is unavailable or expired')
    old_id, new_id = source['id'], target.get('id')
    generation = target.get('instanceGeneration')
    temporary_id = candidate.get('temporaryModelId')
    if (not isinstance(new_id, str) or not MODEL_ID.fullmatch(new_id)
            or '..' in new_id or '//' in new_id or old_id == new_id
            or not isinstance(generation, str) or not re.fullmatch(r'[0-9a-f]{64}', generation)
            or temporary_id != 'migration/chat-' + generation[:24]):
        raise fail('chat transition model identity is invalid')
    try:
        grants = effective_models(policy, subject, user.get('is_active') is True, memberships)
    except ModelPolicyError as error:
        raise fail(str(error)) from error
    if not {old_id, new_id} <= grants:
        raise fail('chat transition requires fresh grants for both models')
    selected = prior.get('allowedModels')
    if (not isinstance(selected, list) or 'local-qwen' not in selected
            or any(not isinstance(model, str) for model in selected)):
        raise fail('chat transition previous owner selection is invalid')
    # Do not introduce unrelated newly granted provider models into this
    # transition; owner selection still narrows the administrator policy.
    providers = {model for model in selected if model != 'local-qwen'} & grants
    embedding_id = settings['gateway']['embeddingModelId']
    # While the active bundle still names ``old_id``, Agentgateway only has a
    # temporary route for the candidate. The desired public model ID does not
    # exist until bundle promotion, so a transitioning Gateway must pin the
    # owner-scoped temporary ID and keep both that ID and the old route grant.
    models = {old_id, temporary_id, embedding_id, *providers}
    if (len(models) > 130 or any(not isinstance(model, str) or not MODEL_ID.fullmatch(model)
                                 or '..' in model or '//' in model for model in models)
            or len(','.join(sorted(models)).encode('ascii')) > 8192):
        raise fail('chat transition model grants are invalid')
    return {'tenant': owner, 'sourceModel': old_id, 'targetModel': temporary_id,
            'destinationModel': new_id,
            'gatewayModels': sorted(models), 'expiresAt': candidate['expiresAt']}


def chat_owner_admission_evidence(owner: str, issuer: str, tenant: dict[str, Any], user: dict[str, Any],
                                  memberships: list[str], policy: dict, plan: dict,
                                  group_pk: str, now: int) -> dict[str, Any]:
    """Bind a short-lived fresh Authentik model admission observation to a chat owner."""
    subject = str(user.get('uuid', '')).lower()
    uid = str(user.get('uid', '')).lower()
    if (not isinstance(policy, dict) or user.get('is_active') is not True
            or tenant.get('subject') != subject or str(tenant.get('authentikUid', '')).lower() != uid
            or not SUBJECT_UUID.fullmatch(subject) or owner != identity_hash(issuer, subject)):
        raise fail('chat owner admission identity is unavailable')
    try:
        granted = sorted(effective_models(policy, subject, True, memberships))
    except ModelPolicyError as error:
        raise fail(str(error)) from error
    source, destination = plan.get('sourceModel'), plan.get('destinationModel')
    if (source not in granted or destination not in granted or not AUTHENTIK_UID.fullmatch(uid)
            or type(now) is not int):
        raise fail('fresh Authentik policy no longer grants both chat models')
    digest = hashlib.sha256(json.dumps(granted, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
    return {'tenantId': owner, 'subject': subject, 'authentikUid': uid,
            'groupPk': str(group_pk), 'sourceModel': source, 'destinationModel': destination,
            'permissionSha256': digest, 'generatedAt': now}


def resolve_active_chat_model(settings: dict[str, Any], model_state: Path) -> tuple[dict[str, Any], dict, dict]:
    """Use the protected active bundle as the sole installed chat model source."""
    from active_bundle import validate_bundle
    from desired import read_protected_json as read_model_json

    profile = read_model_json(model_state / "instances.json")
    pins = read_model_json(model_state / "image-pins.json")
    budgets_path = model_state / "budgets.json"
    budgets = read_model_json(budgets_path) if budgets_path.exists() else None
    bundle = read_model_json(model_state / "active.json")
    catalog_path = Path(__file__).resolve().parents[2] / "llama-cpp/model-catalog/catalog.lock.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    applied, ready = validate_bundle(bundle, profile, catalog, pins, budgets)
    chat = [item for item in applied["inference"] if item.get("role") == "chat" and item.get("default") is True]
    if len(chat) != 1:
        raise fail("active local model bundle has no unique default chat model")
    model = chat[0]
    gateway = dict(settings["gateway"])
    gateway.update({
        "chatModelId": model["id"],
        "chatModelSource": f"{model['artifact']}@{model['quantization']}",
        "chatContextLength": model["context"],
        "maxTokens": min(32768, max(1, model["context"] // 4)),
    })
    resolved = dict(settings)
    resolved["gateway"] = gateway
    return resolved, bundle, {"profile": profile, "pins": pins, "budgets": budgets,
                              "catalog": catalog, "ready": ready, "applied": applied}


def load_chat_candidate(path: Path, model_state: Path, bundle: dict, model_inputs: dict) -> dict:
    """Re-validate the short candidate lease against fresh protected model state."""
    from chat_candidate import validate_candidate
    from desired import plan as model_plan, read_protected_json as read_model_json
    from runtime_stage import check_desired_receipt

    candidate = read_model_json(path)
    desired = read_model_json(model_state / "desired.json")
    receipt = read_model_json(model_state / "desired-receipt.json")
    profile, pins, budgets, catalog = (model_inputs[key] for key in ("profile", "pins", "budgets", "catalog"))
    now = int(time.time())
    planned = model_plan(desired, profile["instances"], catalog)
    check_desired_receipt(receipt, desired, planned["generation"], now)
    validate_candidate(candidate, bundle, desired, profile, catalog, pins, budgets, now, stack="ai-stand")
    return candidate


def parse_groups(value: Any, enabled_agents: list[str]) -> dict[str, Any]:
    if value is None or value == "":
        return {}
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as error:
            raise fail("Telegram groups attribute is invalid JSON") from error
    groups = obj(value, "Telegram groups")
    if len(groups) > 1:
        raise fail("each personal Telegram bot may use only one owner group")
    result: dict[str, Any] = {}
    allowed_agents = set(enabled_agents)
    for group_id, entry in groups.items():
        if not isinstance(group_id, str) or not GROUP_ID.fullmatch(group_id):
            raise fail("Telegram group ID is invalid")
        entry = obj(entry, "Telegram group entry")
        if set(entry) - {"requireMention", "require_mention", "topics"}:
            raise fail("Telegram group has an unsupported setting")
        if "requireMention" in entry and "require_mention" in entry:
            raise fail("Telegram group has conflicting mention settings")
        require_mention = entry.get("requireMention", entry.get("require_mention", True))
        topics = obj(entry.get("topics", {}), "Telegram topics")
        if not isinstance(require_mention, bool) or len(topics) > len(enabled_agents):
            raise fail("Telegram group settings are invalid")
        cleaned: dict[str, str] = {}
        # Authentik's documented shape is agent id -> forum topic id. Keep
        # accepting the older OpenClaw shape topic id -> agent id to avoid a
        # needless interruption if an installation already uses it.
        agent_to_topic = all(isinstance(key, str) and key in MANAGED_AGENTS for key in topics)
        for key, value in topics.items():
            if agent_to_topic:
                agent, topic = key, value
            else:
                topic, agent = key, value
            if not isinstance(topic, str) or topic == "*" or not TOPIC_ID.fullmatch(topic) or not isinstance(agent, str) \
                    or not AGENT_ID.fullmatch(agent) or agent not in MANAGED_AGENTS:
                raise fail("Telegram topic target is not enabled for this Gateway")
            if agent not in allowed_agents:
                raise fail("Telegram group contains a topic for an agent that is not enabled")
            if topic in cleaned:
                raise fail("Telegram group maps multiple agents to the same topic")
            if agent in cleaned.values():
                raise fail("Telegram group must assign exactly one topic to each enabled agent")
            cleaned[topic] = agent
        if groups and set(cleaned.values()) != allowed_agents:
            raise fail("Telegram forum group must have exactly one topic for every enabled agent")
        item: dict[str, Any] = {"requireMention": require_mention}
        if cleaned:
            item["topics"] = dict(sorted(cleaned.items()))
        result[group_id] = item
    return dict(sorted(result.items()))


def previous_telegram_matches_agents(value: Any, enabled_agents: list[str]) -> bool:
    """Do not restore stale topic routes when an invalid update changes agent selection."""
    if not isinstance(value, dict) or value.get("enabled") is not True:
        return False
    groups = value.get("groups")
    if not isinstance(groups, dict) or len(groups) != 1:
        return False
    entry = next(iter(groups.values()))
    topics = entry.get("topics") if isinstance(entry, dict) else None
    if not isinstance(topics, dict):
        return False
    agents = list(topics.values())
    return (len(agents) == len(enabled_agents) and len(set(agents)) == len(agents)
            and set(agents) == set(enabled_agents))


def telegram_get_me(token: str) -> tuple[str, str]:
    # Never include the URL, exception string, or response body in an error:
    # Telegram's token is part of the path by API design.
    url = f"https://api.telegram.org/bot{token}/getMe"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/json"}), timeout=15) as response:
            raw = response.read(64 * 1024 + 1)
    except (OSError, urllib.error.URLError) as error:
        raise fail("Telegram getMe validation failed") from error
    if len(raw) > 64 * 1024:
        raise fail("Telegram getMe response is too large")
    try:
        body = obj(json.loads(raw), "Telegram response")
        result = obj(body.get("result"), "Telegram bot identity")
    except (json.JSONDecodeError, ReconcileError) as error:
        raise fail("Telegram getMe returned an invalid response") from error
    if body.get("ok") is not True or isinstance(result.get("id"), bool) or not isinstance(result.get("id"), int) \
            or result["id"] <= 0 or not isinstance(result.get("username"), str):
        raise fail("Telegram getMe did not confirm a bot identity")
    return str(result["id"]), result["username"]


def previous_manifest(path: Path) -> dict[str, Any]:
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise fail("previous tenant manifest must be a regular root-owned 0600 file")
        value = obj(json.loads(path.read_text(encoding="utf-8")), "tenant manifest")
    except ReconcileError:
        raise
    except FileNotFoundError:
        return {"version": 2, "tenants": {}}
    except (OSError, json.JSONDecodeError) as error:
        raise fail("cannot read previous tenant manifest") from error
    if value.get("version") not in (1, 2, 3) or not isinstance(value.get("tenants"), dict):
        raise fail("previous tenant manifest has an unsupported schema")
    if value.get("version") == 1 and value["tenants"]:
        raise fail("existing tenant manifest v1 requires an explicit migration before reconcile")
    return value


def identity_hash(issuer: str, subject: str) -> str:
    return hashlib.sha256(f"{issuer}\0{subject.lower()}".encode()).hexdigest()[:24]


def embedding_transition_state(manifest_path: Path, issuer: str, subject: str, uid: str,
                               tenant_id: str, service_name: str) -> str:
    """A marker quiesces only its owner; actual task shutdown is checked separately."""
    directory = manifest_path.parent / "embedding-transitions"
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return "none"
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise fail("embedding transition directory is not root-owned and private")
    marker = directory / f"{tenant_id}.json"
    try:
        fd = os.open(marker, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return "none"
    except OSError:
        return "invalid"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > 16384:
            return "invalid"
        with os.fdopen(fd, "rb", closefd=False) as stream:
            value = json.load(stream)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        return "invalid"
    finally:
        os.close(fd)
    fields = {"version", "issuer", "subject", "authentikUid", "tenantId", "serviceName", "serviceId",
              "sourceGeneration", "targetGeneration"}
    if (not isinstance(value, dict) or set(value) != fields or value.get("version") != 1
            or value.get("issuer") != issuer or value.get("subject") != subject.lower()
            or value.get("authentikUid") != uid.lower() or value.get("tenantId") != tenant_id
            or value.get("serviceName") != service_name
            or not isinstance(value.get("serviceId"), str) or not re.fullmatch(r"[a-z0-9]{25}", value["serviceId"])
            or any(not isinstance(value.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", value[key])
                   for key in ("sourceGeneration", "targetGeneration"))
            or value["sourceGeneration"] == value["targetGeneration"]):
        return "invalid"
    return "quiesce-requested"


def _read_embedding_private(path: Path) -> tuple[dict[str, Any], bytes]:
    """Read a root-owned, private transition record without following its leaf."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
                    or info.st_size > 1024 * 1024):
                raise fail("embedding transition evidence is not a private root-owned file")
            raw = stream.read()
        value = obj(json.loads(raw), "embedding transition evidence")
        return value, raw
    except ReconcileError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        raise fail("cannot read protected embedding transition evidence") from error


def _source_matches_applied_embedding(source: dict[str, Any], model_inputs: dict[str, Any]) -> bool:
    applied = model_inputs.get("applied") if isinstance(model_inputs, dict) else None
    inference = applied.get("inference") if isinstance(applied, dict) else None
    pins = model_inputs.get("pins") if isinstance(model_inputs, dict) else None
    instances = pins.get("instances") if isinstance(pins, dict) else None
    if not isinstance(inference, list) or not isinstance(instances, dict):
        return False
    embeddings = [item for item in inference
                  if isinstance(item, dict) and item.get("role") == "embedding"]
    return (len(embeddings) == 1
            and embeddings[0].get("artifact") == source.get("modelId")
            and embeddings[0].get("sha256") == source.get("modelSha256")
            and embeddings[0].get("dimensions") == source.get("dimensions")
            and instances.get(embeddings[0].get("instance")) == source.get("runtimeImageId"))


def load_embedding_verification_plans(docker: str, settings: dict[str, Any], manifest_path: Path,
                                      tenants: dict[str, dict[str, Any]], model_state: Path | None,
                                      active_bundle: dict[str, Any] | None,
                                      model_inputs: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Load only owner-bound, journaled runtime plans; no plan ever opens ingress."""
    transitioning = {tenant_id: tenant for tenant_id, tenant in tenants.items()
                     if tenant.get("embeddingTransition") == "quiesce-requested"}
    if not transitioning:
        return {}
    directory = manifest_path.parent / "embedding-phases"
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return {}
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
            or directory.is_symlink()):
        raise fail("embedding phase directory is unsafe")
    plans: dict[str, dict[str, Any]] = {}
    for tenant_id, tenant in transitioning.items():
        phase_path = directory / f"{tenant_id}.json"
        try:
            phase_path.lstat()
        except FileNotFoundError:
            continue
        try:
            phase, _phase_raw = _read_embedding_private(phase_path)
        except ReconcileError:
            raise
        marker_path = manifest_path.parent / "embedding-transitions" / f"{tenant_id}.json"
        marker, marker_raw = _read_embedding_private(marker_path)
        marker_sha = hashlib.sha256(marker_raw).hexdigest()
        service_name = f"{settings['topology']['tenantStack']}_{tenant['serviceKey']}"
        import tenant_quiesce as embedding_quiesce
        live_request = {"tenantId": tenant_id, "serviceName": service_name,
                        "serviceId": marker.get("serviceId")}
        route_path = absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        _route_raw, route_gateways, route_ready = embedding_quiesce.routes.read_route(
            route_path, settings.get("routeLeaseSeconds", 900), int(time.time()))
        if (route_gateways.get(str(tenant.get("authentikUid", "")).lower()) != ("127.0.0.1:18083", None)
                or str(tenant.get("authentikUid", "")).lower() in route_ready):
            raise fail("owner ingress route is not closed for embedding runtime verification")
        embedding_quiesce.inspect_service(docker, live_request, quiesced=None)
        phase_fields = {"version", "phase", "markerSha256", "issuer", "subject", "authentikUid",
                        "tenantId", "serviceId", "sourceGeneration", "targetGeneration", "plan"}
        marker_fields = {"version", "issuer", "subject", "authentikUid", "tenantId", "serviceName", "serviceId",
                         "sourceGeneration", "targetGeneration"}
        if (set(marker) != marker_fields or marker.get("version") != 1
                or set(phase) != phase_fields or phase.get("version") != 1
                or phase.get("phase") not in ("verify-target", "target-active", "verify-source")
                or phase.get("markerSha256") != marker_sha or phase.get("issuer") != settings["issuer"]
                or phase.get("tenantId") != tenant_id
                or str(phase.get("subject", "")).lower() != str(tenant.get("subject", "")).lower()
                or str(phase.get("authentikUid", "")).lower() != str(tenant.get("authentikUid", "")).lower()
                or phase.get("serviceId") != marker.get("serviceId")
                or phase.get("sourceGeneration") != marker.get("sourceGeneration")
                or phase.get("targetGeneration") != marker.get("targetGeneration")
                or marker.get("tenantId") != tenant_id or marker.get("serviceName") != service_name
                or marker.get("issuer") != settings["issuer"]
                or not re.fullmatch(r"[a-z0-9]{25}", str(marker.get("serviceId", "")))
                or str(marker.get("subject", "")).lower() != str(tenant.get("subject", "")).lower()
                or str(marker.get("authentikUid", "")).lower() != str(tenant.get("authentikUid", "")).lower()
                or not re.fullmatch(r"[0-9a-f]{64}", str(phase.get("sourceGeneration", "")))
                or not re.fullmatch(r"[0-9a-f]{64}", str(phase.get("targetGeneration", "")))):
            raise fail("owner embedding phase does not match its live transition marker")
        plan = phase.get("plan")
        if (not isinstance(plan, dict) or plan.get("tenantId") != tenant_id
                or plan.get("phase") != phase.get("phase")):
            raise fail("owner embedding runtime plan is invalid")
        if model_state is None or active_bundle is None or model_inputs is None:
            raise fail("embedding runtime plan requires verified active model state")
        if (plan.get("sourceGeneration") != phase["sourceGeneration"]
                or plan.get("targetGeneration") != phase["targetGeneration"]
                or type(plan.get("expiresAt")) is not int or plan["expiresAt"] <= int(time.time())):
            raise fail("owner embedding runtime plan is stale or expired")
        if phase["phase"] == "verify-target":
            expected = {"phase", "tenantId", "sourceGeneration", "targetGeneration", "dbPath", "model",
                        "dimensions", "secretName", "secretId", "expiresAt", "ownerReceiptSha256"}
            if set(plan) != expected:
                raise fail("target embedding runtime plan has an unsupported schema")
            from embedding_candidate import validate_candidate as validate_embedding_candidate
            from desired import read_protected_json as read_model_json
            candidate_path = (absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot").parent
                              / "ai-stand-data/openclaw-tenants/model-catalog/embedding-candidate.json")
            candidate = read_model_json(candidate_path)
            desired = read_model_json(model_state / "desired.json")
            catalog_path = Path(__file__).resolve().parents[2] / "llama-cpp/model-catalog/catalog.lock.json"
            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            candidate_target = validate_embedding_candidate(
                candidate, active_bundle, desired, model_inputs["profile"], catalog,
                model_inputs["pins"], model_inputs["budgets"], int(time.time()))
            if (candidate["source"].get("generation") != phase["sourceGeneration"]
                    or candidate_target["generation"] != phase["targetGeneration"]
                    or plan.get("dbPath") != "/home/ai/.openclaw/memory/lancedb-" + phase["targetGeneration"][:16]
                    or plan.get("model") != candidate_target["temporaryModelId"]
                    or plan.get("dimensions") != candidate_target["dimensions"]
                    or not re.fullmatch(rf"ai-oc-embed-runtime-{tenant_id}-[0-9a-f]{{16}}", str(plan.get("secretName", "")))
                    or not re.fullmatch(r"[a-z0-9]{25}", str(plan.get("secretId", "")))
                    or not re.fullmatch(r"[0-9a-f]{64}", str(plan.get("ownerReceiptSha256", "")))):
                raise fail("target runtime plan differs from the current protected embedding candidate")
            receipt_path = (manifest_path.parent / "embedding-receipts"
                            / f"{tenant_id}-{phase['targetGeneration']}.json")
            receipt, receipt_raw = _read_embedding_private(receipt_path)
            receipt_fields = {"version", "tenantId", "issuer", "subject", "gatewayServiceId", "sourceGeneration",
                              "targetGeneration", "sourcePath", "targetPath", "backupSha256", "sourceIndexTreeSha256",
                              "ownerBindingSha256", "metadataSha256", "rows", "dimensions", "jobServiceId", "jobTaskId",
                              "jobImageId", "verifierServiceId", "verifierTaskId", "verifierImageId", "nonce",
                              "candidateServiceId", "candidateTaskId", "completedAt"}
            if (set(receipt) != receipt_fields or receipt.get("version") != 1
                    or hashlib.sha256(receipt_raw).hexdigest() != plan["ownerReceiptSha256"]
                    or receipt.get("tenantId") != tenant_id or receipt.get("issuer") != settings["issuer"]
                    or str(receipt.get("subject", "")).lower() != str(tenant["subject"]).lower()
                    or receipt.get("gatewayServiceId") != phase["serviceId"]
                    or receipt.get("sourceGeneration") != phase["sourceGeneration"]
                    or receipt.get("targetGeneration") != phase["targetGeneration"]
                    or receipt.get("candidateServiceId") != candidate_target.get("serviceId")
                    or receipt.get("candidateTaskId") != candidate_target.get("taskId")
                    or receipt.get("dimensions") != plan["dimensions"]):
                raise fail("target runtime plan is not bound to the protected owner receipt")
            secret = docker_json(docker, ["secret", "inspect", plan["secretId"]])
            labels = (secret[0].get("Spec") or {}).get("Labels") or {} if isinstance(secret, list) and len(secret) == 1 else {}
            if (not isinstance(secret, list) or len(secret) != 1 or secret[0].get("ID") != plan["secretId"]
                    or (secret[0].get("Spec") or {}).get("Name") != plan["secretName"]
                    or labels != {"ai-stand.migration-owner": tenant_id,
                                  "ai-stand.migration-generation": phase["targetGeneration"],
                                  "ai-stand.migration-purpose": "runtime"}):
                raise fail("target runtime Secret identity or labels differ")
        elif phase["phase"] == "target-active":
            expected = {"phase", "tenantId", "sourceGeneration", "targetGeneration", "dbPath", "model",
                        "dimensions", "expiresAt", "activeGeneration", "ownerReceiptSha256"}
            if set(plan) != expected:
                raise fail("target-active embedding runtime plan has an unsupported schema")
            from desired import read_protected_json as read_model_json
            from local_model_ready import canonical as model_canonical
            candidate_path = (absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot").parent
                              / "ai-stand-data/openclaw-tenants/model-catalog/embedding-candidate.json")
            candidate = read_model_json(candidate_path)
            target = candidate.get("candidate") if isinstance(candidate, dict) else None
            target_fields = {"modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema",
                             "generation", "routeService", "serviceId", "taskId", "temporaryModelId"}
            target_identity = ({key: target[key] for key in
                                ("modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema")}
                               if isinstance(target, dict) and set(target) == target_fields else None)
            if (not isinstance(target, dict) or set(target) != target_fields
                    or not isinstance(target_identity, dict)
                    or hashlib.sha256(model_canonical(target_identity)).hexdigest() != target.get("generation")
                    or target.get("generation") != phase["targetGeneration"]
                    or not _source_matches_applied_embedding(target, model_inputs)
                    or plan.get("activeGeneration") != model_inputs["applied"].get("generation")
                    or plan.get("activeGeneration") != active_bundle.get("ready", {}).get("generation")
                    or plan.get("expiresAt") > min(int(time.time()) + 120,
                                                     active_bundle.get("ready", {}).get("expiresAt", 0))
                    or plan.get("dbPath") != "/home/ai/.openclaw/memory/lancedb-" + phase["targetGeneration"][:16]
                    or plan.get("model") != target.get("modelId")
                    or plan.get("dimensions") != target.get("dimensions")
                    or not re.fullmatch(r"[0-9a-f]{64}", str(plan.get("ownerReceiptSha256", "")))):
                raise fail("target-active plan differs from the committed target embedding")
            receipt_path = (manifest_path.parent / "embedding-receipts"
                            / f"{tenant_id}-{phase['targetGeneration']}.json")
            receipt, receipt_raw = _read_embedding_private(receipt_path)
            if (receipt.get("tenantId") != tenant_id or receipt.get("gatewayServiceId") != phase["serviceId"]
                    or receipt.get("sourceGeneration") != phase["sourceGeneration"]
                    or receipt.get("targetGeneration") != phase["targetGeneration"]
                    or receipt.get("dimensions") != plan["dimensions"]
                    or hashlib.sha256(receipt_raw).hexdigest() != plan["ownerReceiptSha256"]):
                raise fail("target-active plan is not bound to its verified owner receipt")
        else:
            expected = {"phase", "tenantId", "sourceGeneration", "targetGeneration", "transactionId", "dbPath",
                        "model", "dimensions", "expiresAt", "backupReceiptSha256", "sourceIndexTreeSha256"}
            if set(plan) != expected or not re.fullmatch(r"[0-9a-f]{24}", str(plan.get("transactionId", ""))):
                raise fail("source embedding runtime plan has an unsupported schema")
            from desired import read_protected_json as read_model_json
            from local_model_ready import canonical as model_canonical
            candidate_path = (absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot").parent
                              / "ai-stand-data/openclaw-tenants/model-catalog/embedding-candidate.json")
            candidate = read_model_json(candidate_path)
            source = candidate.get("source") if isinstance(candidate, dict) else None
            source_fields = {"modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema",
                             "generation", "routeService", "serviceId", "taskId"}
            source_identity = ({key: source[key] for key in
                               ("modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema")}
                               if isinstance(source, dict) and set(source) == source_fields else None)
            if (not isinstance(source, dict) or set(source) != source_fields
                    or source.get("generation") != phase["sourceGeneration"]
                    or not isinstance(source_identity, dict)
                    or hashlib.sha256(model_canonical(source_identity)).hexdigest() != source.get("generation")
                    or not re.fullmatch(r"[0-9a-f]{64}", str(source.get("modelSha256", "")))
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(source.get("runtimeImageId", "")))
                    or source.get("memorySchema") != "openclaw-lancedb-v1"
                    or type(source.get("dimensions")) is not int or not 1 <= source["dimensions"] <= 65536
                    or not re.fullmatch(r"[a-z0-9]{25}", str(source.get("serviceId", "")))
                    or not re.fullmatch(r"[a-z0-9]{25}", str(source.get("taskId", "")))
                    or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", str(source.get("routeService", "")))
                    or not _source_matches_applied_embedding(source, model_inputs)
                    or plan.get("model") != source.get("modelId")
                    or plan.get("dimensions") != source.get("dimensions")
                    or not isinstance(plan.get("sourceIndexTreeSha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", plan["sourceIndexTreeSha256"])
                    or not isinstance(plan.get("backupReceiptSha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", plan["backupReceiptSha256"])):
                raise fail("source runtime plan differs from the verified source model")
            if (not re.fullmatch(r"/home/ai/\.openclaw/memory/[A-Za-z0-9_.-]+", str(plan.get("dbPath", "")))
                    or plan["dbPath"].endswith(("/.", "/.."))):
                raise fail("source runtime database path is invalid")
            transaction_dir = (absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot").parent
                               / "ai-stand-data/openclaw-tenants/embedding-backups/openwebui"
                               / plan["transactionId"])
            aggregate, aggregate_raw = _read_embedding_private(transaction_dir / "backup-receipt.json")
            if (set(aggregate) != {"version", "transactionId", "openwebui", "owners", "archiveSha256",
                                  "databaseSha256", "chroma"} or aggregate.get("version") != 1
                    or not isinstance(aggregate.get("owners"), list)):
                raise fail("source aggregate backup receipt has an unsupported schema")
            owner_backup = [item for item in aggregate.get("owners", [])
                            if isinstance(item, dict) and item.get("tenantId") == tenant_id]
            if (len(owner_backup) != 1
                    or set(owner_backup[0]) != {"tenantId", "archive", "archiveSha256", "receipt", "receiptSha256",
                                                "sourcePath", "sourceIndexTreeSha256"}
                    or aggregate.get("transactionId") != plan["transactionId"]
                    or hashlib.sha256(aggregate_raw).hexdigest() != plan["backupReceiptSha256"]
                    or owner_backup[0].get("sourceIndexTreeSha256") != plan["sourceIndexTreeSha256"]
                    or owner_backup[0].get("sourcePath") != plan["dbPath"].rsplit("/", 1)[-1]):
                raise fail("source runtime plan is not bound to its durable backup")
            owner_receipt_path = Path(owner_backup[0].get("receipt", ""))
            expected_receipt_root = (absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot").parent
                                     / "_backups/openclaw-embedding")
            if owner_receipt_path.parent != expected_receipt_root:
                raise fail("source owner backup receipt path is outside the protected backup root")
            owner_receipt, owner_receipt_raw = _read_embedding_private(owner_receipt_path)
            if (set(owner_receipt) != {"version", "tenantId", "serviceId", "sourceGeneration", "targetGeneration",
                                      "markerSha256", "archive", "sha256", "files", "sourcePath",
                                      "sourceIndexTreeSha256"}
                    or owner_receipt.get("version") != 1
                    or hashlib.sha256(owner_receipt_raw).hexdigest() != owner_backup[0].get("receiptSha256")
                    or owner_receipt.get("tenantId") != tenant_id
                    or owner_receipt.get("serviceId") != phase["serviceId"]
                    or owner_receipt.get("sourceGeneration") != phase["sourceGeneration"]
                    or owner_receipt.get("targetGeneration") != phase["targetGeneration"]
                    or owner_receipt.get("sourcePath") != owner_backup[0].get("sourcePath")
                    or owner_receipt.get("sourceIndexTreeSha256") != plan["sourceIndexTreeSha256"]):
                raise fail("source owner receipt differs from the durable aggregate backup")
        plans[tenant_id] = plan
    return plans


def user_telegram(user: dict[str, Any], enabled_agents: list[str], previous: dict[str, Any]) -> dict[str, Any]:
    attrs = user.get("attributes") if isinstance(user.get("attributes"), dict) else {}
    try:
        nested = component_block(attrs, "openclaw", "user").get("telegram")
    except ReconcileError:
        old = previous.get("telegram") if isinstance(previous.get("telegram"), dict) else {}
        return {"enabled": False, "state": "invalid-preserved", "previous": old}
    if nested is not None:
        if not isinstance(nested, dict):
            return {"enabled": False, "state": "invalid-preserved",
                    "previous": previous.get("telegram", {}) if isinstance(previous.get("telegram"), dict) else {}}
        raw_token = nested.get("bot_token")
        sender = nested.get("user_id")
        raw_groups = nested.get("groups")
    else:
        raw_token = sender = raw_groups = None
    if raw_token is None or raw_token == "":
        return {"enabled": False, "state": "not-configured"}
    old = previous.get("telegram") if isinstance(previous.get("telegram"), dict) else {}
    if not isinstance(raw_token, str) or not TOKEN.fullmatch(raw_token.strip()):
        return {"enabled": False, "state": "invalid-preserved", "previous": old}
    sender_id = str(sender).strip() if isinstance(sender, (str, int)) and not isinstance(sender, bool) else ""
    try:
        groups = parse_groups(raw_groups, enabled_agents)
    except ReconcileError:
        return {"enabled": False, "state": "invalid-preserved", "previous": old}
    if not TELEGRAM_ID.fullmatch(sender_id) or not groups:
        return {"enabled": False, "state": "incomplete"}
    fingerprint = hashlib.sha256(raw_token.strip().encode()).hexdigest()
    if old.get("tokenFingerprint") == fingerprint and old.get("botId") and old.get("secretName"):
        bot_id, bot_username = str(old["botId"]), str(old.get("botUsername", ""))
    else:
        try:
            bot_id, bot_username = telegram_get_me(raw_token.strip())
        except ReconcileError:
            return {"enabled": False, "state": "invalid-preserved", "previous": old}
    return {
        "enabled": True,
        "state": "active",
        "tokenValue": raw_token.strip(),
        "tokenFingerprint": fingerprint,
        "botId": bot_id,
        "botUsername": bot_username,
        "senderId": sender_id,
        "groups": groups,
    }


def atomic_write(path: Path, data: bytes, mode: int = 0o600, parent_mode: int = 0o700) -> None:
    ensure_root_directory(path.parent, mode=parent_mode)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        os.chmod(path, mode)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(path, 0, 0)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _embedding_transition_fence(path: Path) -> Path:
    return path.with_name(path.name + ".embedding-transition-fence.json")


def owner_write_lock_path(manifest_path: Path) -> Path:
    """Common cross-file lock shared by tenant manifest, route and grant writers."""
    path = Path(manifest_path)
    root = next((parent for parent in (path, *path.parents) if parent.name == "openclaw-tenants"), None)
    return (root / ".owner-write.lock") if root is not None else path.with_name(path.name + ".owner-write.lock")


def owner_write_fence_path(manifest_path: Path) -> Path:
    return owner_write_lock_path(manifest_path).with_name(".owner-write-fence.json")


_OWNER_LOCK_LOCAL = threading.local()


def read_owner_write_fence(manifest_path: Path) -> dict[str, Any] | None:
    fence = owner_write_fence_path(Path(manifest_path))
    try:
        info = fence.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise fail("owner write fence is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or (os.geteuid() == 0 and info.st_uid != 0)
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 4096):
        raise fail("owner write fence is unsafe")
    try:
        value = json.loads(fence.read_bytes())
    except (OSError, ValueError, UnicodeError) as error:
        raise fail("owner write fence is corrupt") from error
    if isinstance(value, dict) and value.get("purpose") == "chat-source-restore":
        fields = {"version", "purpose", "nonce", "managerReceiptSha256", "transitionKey",
                  "preimageSha256", "postimageSha256", "nodeId", "expiresAt"}
        if (set(value) != fields or value.get("version") != 1
                or not isinstance(value.get("nonce"), str) or not re.fullmatch(r"[a-f0-9]{24}", value["nonce"])
                or any(not isinstance(value.get(key), str) or not re.fullmatch(r"[a-f0-9]{64}", value[key])
                       for key in ("managerReceiptSha256", "transitionKey", "preimageSha256", "postimageSha256"))
                or not isinstance(value.get("nodeId"), str) or not re.fullmatch(r"[a-z0-9]{25}", value["nodeId"])
                or type(value.get("expiresAt")) is not int or value["expiresAt"] <= 0):
            raise fail("owner write fence is corrupt")
        return value
    if isinstance(value, dict) and value.get("purpose") == "chat-candidate-transition":
        fields = {"version", "purpose", "nonce", "transitionKey", "sourceSnapshotSha256",
                  "sourceReceiptSha256", "candidateLeaseSha256", "sourceGeneration",
                  "targetGeneration", "nodeId", "expiresAt"}
        if (set(value) != fields or value.get("version") != 1
                or not isinstance(value.get("nonce"), str)
                or not re.fullmatch(r"[a-f0-9]{24}", value["nonce"])
                or any(not isinstance(value.get(name), str)
                       or not re.fullmatch(r"[a-f0-9]{64}", value[name])
                       for name in ("transitionKey", "sourceSnapshotSha256", "sourceReceiptSha256",
                                    "candidateLeaseSha256", "sourceGeneration", "targetGeneration"))
                or not isinstance(value.get("nodeId"), str)
                or not re.fullmatch(r"[a-z0-9]{25}", value["nodeId"])
                or type(value.get("expiresAt")) is not int or value["expiresAt"] <= 0):
            raise fail("owner write fence is corrupt")
        return value
    if isinstance(value, dict) and value.get("purpose") == "embedding-transition":
        fields = {"version", "purpose", "nonce", "transactionId", "sourceGeneration", "targetGeneration",
                  "sourceReceiptSha", "routeFenceSha", "candidateLeaseSha", "casPermitSha", "expiresAt"}
        if (set(value) != fields or value.get("version") != 1
                or not isinstance(value.get("nonce"), str) or not re.fullmatch(r"[a-f0-9]{24}", value["nonce"])
                or any(not isinstance(value.get(key), str) or not re.fullmatch(r"[a-f0-9]{24}", value[key])
                       for key in ("transactionId",))
                or any(not isinstance(value.get(key), str) or not re.fullmatch(r"[a-f0-9]{64}", value[key])
                       for key in ("sourceGeneration", "targetGeneration", "sourceReceiptSha",
                                   "routeFenceSha", "candidateLeaseSha"))
                or (value.get("casPermitSha") is not None
                    and not re.fullmatch(r"[a-f0-9]{64}", str(value.get("casPermitSha"))))
                or type(value.get("expiresAt")) is not int or value["expiresAt"] <= 0):
            raise fail("owner write fence is corrupt")
        return value
    fields = {"version", "nonce", "managerReceiptSha256", "serviceId", "instance",
              "instanceGeneration", "priorVersion", "priorSpecSha256", "targetGeneration",
              "routeReceiptSha256", "expiresAt"}
    allowed_marker_fields = {frozenset(fields), frozenset(fields | {"candidateBindingSha256"}),
                             frozenset(fields | {"routeService"}),
                             frozenset(fields | {"candidateBindingSha256", "routeService"})}
    if (not isinstance(value, dict) or frozenset(value) not in allowed_marker_fields or value.get("version") != 1
            or not isinstance(value.get("nonce"), str) or not re.fullmatch(r"[a-f0-9]{24}", value["nonce"])
            or any(not isinstance(value.get(key), str) or not re.fullmatch(r"[a-f0-9]{64}", value[key])
                   for key in ("managerReceiptSha256", "instanceGeneration", "priorSpecSha256",
                               "targetGeneration", "routeReceiptSha256"))
            or ("candidateBindingSha256" in value
                and not re.fullmatch(r"[a-f0-9]{64}", str(value.get("candidateBindingSha256", ""))))
            or ("routeService" in value
                and not re.fullmatch(r"[a-z][a-z0-9-]{0,127}", str(value.get("routeService", ""))))
            or not isinstance(value.get("serviceId"), str) or not re.fullmatch(r"[a-z0-9]{25}", value["serviceId"])
            or not isinstance(value.get("instance"), str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value["instance"])
            or type(value.get("priorVersion")) is not int or value["priorVersion"] <= 0
            or type(value.get("expiresAt")) is not int or value["expiresAt"] <= 0):
        raise fail("owner write fence is corrupt")
    return value


def set_owner_write_fence_locked(manifest_path: Path, value: dict[str, Any]) -> None:
    """Persist a manager-bound fence while the caller holds owner_write_lock."""
    current = read_owner_write_fence(manifest_path)
    if current is not None:
        if current != value:
            raise fail("another owner write fence is pending")
        return
    fence = owner_write_fence_path(Path(manifest_path))
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    atomic_write(fence, payload, mode=0o600, parent_mode=0o700)
    if read_owner_write_fence(manifest_path) != value:
        raise fail("embedding owner fence did not persist exactly")


def set_chat_source_fence_locked(manifest_path: Path, value: dict[str, Any]) -> None:
    if not isinstance(value, dict) or value.get("purpose") != "chat-source-restore":
        raise fail("chat source fence purpose is invalid")
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    if lock_key not in (getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}):
        raise fail("chat source fence requires the owner write lock")
    # Reuse the strict durable marker reader as the schema validator.
    fence = owner_write_fence_path(Path(manifest_path))
    if fence.exists() or fence.is_symlink():
        if read_owner_write_fence(manifest_path) != value:
            raise fail("another owner write fence is pending")
        return
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    atomic_write(fence, payload, mode=0o600, parent_mode=0o700)
    if read_owner_write_fence(manifest_path) != value:
        raise fail("chat source fence did not persist exactly")


def set_chat_candidate_fence_locked(manifest_path: Path, value: dict[str, Any]) -> None:
    """Fence all owner writers before the exact candidate reconcile starts."""
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    if lock_key not in (getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}):
        raise fail("chat candidate fence requires the owner write lock")
    if not isinstance(value, dict) or value.get("purpose") != "chat-candidate-transition":
        raise fail("chat candidate fence purpose is invalid")
    current = read_owner_write_fence(manifest_path)
    if current is not None:
        if current != value:
            raise fail("another owner write fence is pending")
        return
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    atomic_write(owner_write_fence_path(Path(manifest_path)), payload, mode=0o600, parent_mode=0o700)
    if read_owner_write_fence(manifest_path) != value:
        raise fail("chat candidate fence did not persist exactly")


def bind_chat_source_fence_permit_locked(manifest_path: Path, value: dict[str, Any]) -> None:
    """Refresh an expired permit without changing the fenced source transition."""
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    if lock_key not in (getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}):
        raise fail("chat source permit binding requires the owner write lock")
    current = read_owner_write_fence(manifest_path)
    if current is None:
        set_chat_source_fence_locked(manifest_path, value)
        return
    if current.get("purpose") == "chat-candidate-transition":
        if (current.get("nonce") != value.get("nonce")
                or current.get("transitionKey") != value.get("transitionKey")
                or current.get("sourceSnapshotSha256") != value.get("preimageSha256")
                or current.get("nodeId") != value.get("nodeId")):
            raise fail("chat restore permit differs from the pre-mutation candidate fence")
        payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        atomic_write(owner_write_fence_path(Path(manifest_path)), payload, mode=0o600, parent_mode=0o700)
        if read_owner_write_fence(manifest_path) != value:
            raise fail("chat restore permit did not replace the candidate fence exactly")
        return
    identity = ("version", "purpose", "nonce", "transitionKey", "preimageSha256", "postimageSha256", "nodeId")
    if (not isinstance(value, dict) or value.get("purpose") != "chat-source-restore"
            or any(current.get(name) != value.get(name) for name in identity)
            or type(value.get("expiresAt")) is not int or value["expiresAt"] <= int(time.time())
            or value["expiresAt"] < current.get("expiresAt", 0)
            or not re.fullmatch(r"[a-f0-9]{64}", str(value.get("managerReceiptSha256", "")))):
        raise fail("renewed chat source permit changes the fenced transition")
    if current == value:
        return
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    atomic_write(owner_write_fence_path(Path(manifest_path)), payload, mode=0o600, parent_mode=0o700)
    if read_owner_write_fence(manifest_path) != value:
        raise fail("renewed chat source permit did not persist exactly")


def clear_chat_source_fence_locked(manifest_path: Path, *, nonce: str,
                                   manager_receipt_sha256: str,
                                   terminal_receipt_sha256: str,
                                   expected_terminal_receipt_sha256: str) -> None:
    """Release only after caller verified the signed manager terminal receipt."""
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    if lock_key not in (getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}):
        raise fail("chat source fence release requires the owner write lock")
    current = read_owner_write_fence(manifest_path)
    if (not isinstance(current, dict) or current.get("purpose") != "chat-source-restore"
            or current.get("nonce") != nonce
            or current.get("managerReceiptSha256") != manager_receipt_sha256
            or not re.fullmatch(r"[a-f0-9]{64}", terminal_receipt_sha256)
            or terminal_receipt_sha256 != expected_terminal_receipt_sha256):
        raise fail("chat source terminal receipt does not authorize owner fence release")
    fence = owner_write_fence_path(Path(manifest_path))
    fence.unlink()
    directory = os.open(fence.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def require_chat_candidate_write_permit(manifest_path: Path, *, nonce: str,
                                        transition_key: str | None = None,
                                        source_snapshot_sha256: str | None = None,
                                        candidate_lease_sha256: str | None = None) -> dict[str, Any]:
    marker = read_owner_write_fence(Path(manifest_path))
    if (not isinstance(marker, dict) or marker.get("purpose") != "chat-candidate-transition"
            or marker.get("nonce") != nonce
            or (transition_key is not None and marker.get("transitionKey") != transition_key)
            or (source_snapshot_sha256 is not None
                and marker.get("sourceSnapshotSha256") != source_snapshot_sha256)
            or (candidate_lease_sha256 is not None
                and marker.get("candidateLeaseSha256") != candidate_lease_sha256)):
        raise fail("chat candidate write permit does not match its durable owner fence")
    return marker


def set_embedding_owner_write_fence_locked(manifest_path: Path, value: dict[str, Any]) -> None:
    """Install the whole-owner fence before an embedding transition mutates tenants."""
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    if lock_key not in (getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}):
        raise fail("embedding owner fence requires the owner write lock")
    if not isinstance(value, dict) or value.get("purpose") != "embedding-transition" or value.get("casPermitSha") is not None:
        raise fail("initial embedding owner fence must precede its CAS permit")
    fence = owner_write_fence_path(Path(manifest_path))
    if fence.exists() or fence.is_symlink():
        if read_owner_write_fence(manifest_path) != value:
            raise fail("another owner write fence is pending")
        return
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    atomic_write(fence, payload, mode=0o600, parent_mode=0o700)
    if read_owner_write_fence(manifest_path) != value:
        raise fail("embedding owner fence did not persist exactly")


def clear_chat_candidate_fence_locked(manifest_path: Path, *, nonce: str,
                                      transition_key: str, terminal_receipt_sha256: str,
                                      expected_terminal_receipt_sha256: str) -> None:
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    if lock_key not in (getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}):
        raise fail("chat candidate fence release requires the owner write lock")
    current = read_owner_write_fence(Path(manifest_path))
    if (not isinstance(current, dict) or current.get("purpose") != "chat-candidate-transition"
            or current.get("nonce") != nonce or current.get("transitionKey") != transition_key
            or not re.fullmatch(r"[a-f0-9]{64}", terminal_receipt_sha256)
            or terminal_receipt_sha256 != expected_terminal_receipt_sha256):
        raise fail("chat candidate terminal receipt does not authorize owner fence release")
    path = owner_write_fence_path(Path(manifest_path))
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    if json.loads(raw) != current:
        raise fail("chat candidate owner fence changed before release")
    os.unlink(path)
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def bind_embedding_cas_permit_locked(manifest_path: Path, *, nonce: str,
                                     expected_marker_sha: str, cas_permit_sha: str,
                                     expires_at: int) -> dict[str, Any]:
    """Bind the post-proof CAS permit to the pre-mutation owner fence."""
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    if lock_key not in (getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}):
        raise fail("embedding CAS permit binding requires the owner write lock")
    current = read_owner_write_fence(manifest_path)
    if (not isinstance(current, dict) or current.get("purpose") != "embedding-transition"
            or current.get("nonce") != nonce or current.get("casPermitSha") is not None
            or not re.fullmatch(r"[a-f0-9]{64}", expected_marker_sha)
            or hashlib.sha256(json.dumps(current, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
               != expected_marker_sha
            or not re.fullmatch(r"[a-f0-9]{64}", cas_permit_sha)
            or type(expires_at) is not int or expires_at <= int(time.time())):
        raise fail("embedding CAS permit does not bind the exact pre-mutation marker")
    updated = dict(current)
    updated["casPermitSha"] = cas_permit_sha
    updated["expiresAt"] = expires_at
    payload = json.dumps(updated, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    atomic_write(owner_write_fence_path(Path(manifest_path)), payload, mode=0o600, parent_mode=0o700)
    if read_owner_write_fence(manifest_path) != updated:
        raise fail("embedding CAS permit binding did not persist exactly")
    return updated


def clear_embedding_owner_write_fence_locked(manifest_path: Path, *, nonce: str,
                                             source_receipt_sha: str, cas_permit_sha: str,
                                             terminal_receipt_sha: str,
                                             expected_terminal_receipt_sha: str) -> None:
    """Clear only after caller verified the terminal manager receipt signature."""
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    if lock_key not in (getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}):
        raise fail("embedding owner fence release requires the owner write lock")
    current = read_owner_write_fence(manifest_path)
    if (not isinstance(current, dict) or current.get("purpose") != "embedding-transition"
            or current.get("nonce") != nonce or current.get("sourceReceiptSha") != source_receipt_sha
            or current.get("casPermitSha") != cas_permit_sha
            or not re.fullmatch(r"[a-f0-9]{64}", terminal_receipt_sha)
            or terminal_receipt_sha != expected_terminal_receipt_sha):
        raise fail("embedding terminal receipt does not authorize owner fence release")
    fence = owner_write_fence_path(Path(manifest_path))
    fence.unlink()
    directory = os.open(fence.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def clear_owner_write_fence_locked(manifest_path: Path, *, nonce: str,
                                   manager_receipt_sha256: str) -> None:
    fence = owner_write_fence_path(Path(manifest_path))
    current = read_owner_write_fence(manifest_path)
    if current is None:
        return
    if (current.get("nonce") != nonce
            or current.get("managerReceiptSha256") != manager_receipt_sha256):
        raise fail("owner write fence release identity differs")
    fence.unlink()
    directory_fd = os.open(fence.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def owner_write_terminal_receipt_path(manifest_path: Path, nonce: str) -> Path:
    if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{24}", nonce):
        raise fail("owner terminal receipt nonce is invalid")
    root = owner_write_lock_path(Path(manifest_path)).parent / "owner-write-terminals"
    if root.is_symlink():
        raise fail("owner terminal receipt directory is unsafe")
    root.mkdir(mode=0o700, exist_ok=True)
    info = root.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise fail("owner terminal receipt directory must be root-owned 0700")
    return root / f"{nonce}.json"


def read_owner_write_terminal_receipt(manifest_path: Path, nonce: str) -> dict[str, Any] | None:
    path = owner_write_terminal_receipt_path(manifest_path, nonce)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise fail("owner terminal receipt is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 8192):
        raise fail("owner terminal receipt is unsafe")
    try:
        value = json.loads(path.read_bytes())
    except (OSError, ValueError, UnicodeError) as error:
        raise fail("owner terminal receipt is corrupt") from error
    fields = {"version", "nonce", "operation", "phase", "managerReceiptSha256", "terminalRecordSha256",
              "fencePriorVersion",
              "targetGeneration", "routeReceiptSha256", "service", "candidateBindingSha256",
              "authorizationPolicySha256", "ownerSetSha256", "tenantProofSha256", "generatedAt"}
    service_fields = {"serviceId", "instance", "instanceGeneration", "routeService", "version", "specSha256"}
    if (not isinstance(value, dict) or set(value) != fields or value.get("version") != 1
            or value.get("nonce") != nonce or value.get("operation") not in {"release", "release-restored"}
            or value.get("phase") != ("retired" if value.get("operation") == "release" else "restored")
            or any(not isinstance(value.get(key), str) or not re.fullmatch(r"[a-f0-9]{64}", value[key])
                   for key in ("managerReceiptSha256", "terminalRecordSha256", "targetGeneration",
                               "routeReceiptSha256", "authorizationPolicySha256", "ownerSetSha256",
                               "tenantProofSha256"))
            or type(value.get("fencePriorVersion")) is not int or value["fencePriorVersion"] <= 0
            or (value.get("candidateBindingSha256") is not None
                and not re.fullmatch(r"[a-f0-9]{64}", str(value["candidateBindingSha256"])))
            or not isinstance(value.get("service"), dict) or set(value["service"]) != service_fields
            or type(value["service"].get("version")) is not int or value["service"]["version"] <= 0
            or not re.fullmatch(r"[a-z0-9]{25}", str(value["service"].get("serviceId", "")))
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", str(value["service"].get("instance", "")))
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,127}", str(value["service"].get("routeService", "")))
            or any(not isinstance(value["service"].get(key), str)
                   or not re.fullmatch(r"[a-f0-9]{64}", value["service"][key])
                   for key in ("instanceGeneration", "specSha256"))
            or type(value.get("generatedAt")) is not int or value["generatedAt"] <= 0):
        raise fail("owner terminal receipt is corrupt")
    return value


def write_owner_write_terminal_receipt_locked(manifest_path: Path, value: dict[str, Any]) -> dict[str, Any]:
    lock_key = str(owner_write_lock_path(Path(manifest_path)).resolve(strict=False))
    held = getattr(_OWNER_LOCK_LOCAL, "held", {}) or {}
    if lock_key not in held or held[lock_key] != value.get("nonce"):
        raise fail("owner terminal receipt requires the exact held permit lock")
    path = owner_write_terminal_receipt_path(manifest_path, value.get("nonce"))
    prior = read_owner_write_terminal_receipt(manifest_path, value["nonce"])
    if prior is not None:
        identity = {key: item for key, item in value.items() if key != "generatedAt"}
        prior_identity = {key: item for key, item in prior.items() if key != "generatedAt"}
        if prior_identity != identity:
            raise fail("owner terminal receipt nonce is already bound to another operation")
        return prior
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    atomic_write(path, payload, mode=0o600, parent_mode=0o700)
    persisted = read_owner_write_terminal_receipt(manifest_path, value["nonce"])
    if persisted != value:
        raise fail("owner terminal receipt did not persist exactly")
    return persisted


def check_owner_write_fence_locked(manifest_path: Path, *, permit_nonce: str | None = None) -> dict[str, Any] | None:
    current = read_owner_write_fence(Path(manifest_path))
    if current is not None and current.get("nonce") != permit_nonce:
        raise fail("owner write fence is pending manager completion")
    return current


@contextmanager
def owner_write_lock(manifest_path: Path, *, nonblocking: bool = False, permit_nonce: str | None = None):
    path = owner_write_lock_path(Path(manifest_path))
    key = str(path.resolve(strict=False))
    held = getattr(_OWNER_LOCK_LOCAL, "held", None)
    if held is None:
        held = {}
        _OWNER_LOCK_LOCAL.held = held
    if key in held:
        # A helper called under an already-held, exact permit lock inherits
        # that permit when it does not accept a nonce parameter itself. An
        # explicitly different nonce remains an error.
        inherited_nonce = held[key]
        if permit_nonce is not None and inherited_nonce != permit_nonce:
            raise fail("nested owner write lock permit differs")
        check_owner_write_fence_locked(Path(manifest_path), permit_nonce=inherited_nonce)
        yield None
        return
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or (os.geteuid() == 0 and info.st_uid != 0)
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise fail("owner write lock is unsafe")
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
        try:
            fcntl.flock(descriptor, flags)
        except BlockingIOError:
            raise fail("owner write fence is held") from None
        check_owner_write_fence_locked(Path(manifest_path), permit_nonce=permit_nonce)
        held[key] = permit_nonce
        with os.fdopen(descriptor, "r+b", closefd=False) as lock:
            yield lock
    finally:
        held.pop(key, None)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def check_embedding_transition_fence(path: Path, *, transaction_id: str | None = None) -> bool:
    """Reject route writes during a protected whole-embedding cutover.

    The caller must hold the route-map lock. A transaction ID only permits the
    migration's own exact route update; ordinary reconcile/scheduler writers
    have no permit and remain fenced.
    """
    fence = _embedding_transition_fence(path)
    try:
        info = fence.lstat()
    except FileNotFoundError:
        return False
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or (os.geteuid() == 0 and info.st_uid != 0)
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096):
        raise fail("embedding transition fence is unsafe")
    try:
        value = json.loads(fence.read_bytes())
    except (OSError, ValueError, UnicodeError) as error:
        raise fail("embedding transition fence is invalid") from error
    if (not isinstance(value, dict) or set(value) != {"version", "transactionId", "routes"}
            or value.get("version") != 1
            or not isinstance(value.get("transactionId"), str)
            or not re.fullmatch(r"[0-9a-f]{24}", value["transactionId"])
            or not isinstance(value.get("routes"), list) or len(value["routes"]) > 256
            or any(not isinstance(row, list) or len(row) != 2
                   or not isinstance(row[0], str) or not AUTHENTIK_UID.fullmatch(row[0])
                   or not isinstance(row[1], str) or not re.fullmatch(r"[a-f0-9]{24}", row[1])
                   for row in value["routes"])
            or len({tuple(row) for row in value["routes"]}) != len(value["routes"])):
        raise fail("embedding transition fence is invalid")
    if transaction_id != value["transactionId"]:
        raise fail("route map is fenced by an unfinished embedding transition")
    return True


def read_embedding_transition_fence(path: Path) -> dict[str, Any] | None:
    fence = _embedding_transition_fence(path)
    try:
        info = fence.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise fail("embedding transition fence is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or (os.geteuid() == 0 and info.st_uid != 0)
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096):
        raise fail("embedding transition fence is unsafe")
    try:
        value = json.loads(fence.read_bytes())
    except (OSError, ValueError, UnicodeError) as error:
        raise fail("embedding transition fence is invalid") from error
    if not isinstance(value, dict) or not isinstance(value.get("transactionId"), str):
        raise fail("embedding transition fence is invalid")
    check_embedding_transition_fence(path, transaction_id=value["transactionId"])
    return value


def _set_embedding_transition_fence_locked(path: Path, transaction_id: str, *,
                                          close_routes: tuple[tuple[str, str], ...] = ()) -> None:
    if not re.fullmatch(r"[0-9a-f]{24}", transaction_id):
        raise fail("embedding transition fence identity is invalid")
    if (len(close_routes) > 256
            or any(not AUTHENTIK_UID.fullmatch(uid)
                   or not re.fullmatch(r"[a-f0-9]{24}", tenant_id)
                   for uid, tenant_id in close_routes)
            or len(set(close_routes)) != len(close_routes)):
        raise fail("embedding transition fence owner inventory is invalid")
    ensure_root_directory(path.parent, mode=0o755)
    lock_path = path.with_name(path.name + ".lock")
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "r+b", closefd=True) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        fence = _embedding_transition_fence(path)
        existing = False
        try:
            if check_embedding_transition_fence(path, transaction_id=transaction_id):
                existing = True
        except ReconcileError:
            try:
                fence.lstat()
            except FileNotFoundError:
                pass
            else:
                raise
            existing = False
        route_rows = [list(row) for row in close_routes]
        if not existing:
            atomic_write(fence, (json.dumps({"version": 1, "transactionId": transaction_id,
                                             "routes": route_rows},
                                            sort_keys=True, separators=(",", ":")) + "\n").encode(),
                         mode=0o600, parent_mode=0o755)
        elif close_routes:
            current = json.loads(fence.read_bytes())
            if current.get("routes") != route_rows:
                raise fail("embedding transition fence owner inventory changed")
        if close_routes:
            raw = path.read_bytes()
            updated = raw
            for uid, tenant_id in close_routes:
                if not AUTHENTIK_UID.fullmatch(uid) or not re.fullmatch(r"[a-f0-9]{24}", tenant_id):
                    raise fail("embedding transition route identity is invalid")
                open_gateway = f'    "{uid}" "gateway-{tenant_id}:18789";'.encode()
                closed_gateway = f'    "{uid}" "127.0.0.1:18083";'.encode()
                open_status = f'    "{uid}" 200;'.encode()
                closed_status = f'    "{uid}" 503;'.encode()
                if updated.count(open_gateway) == 1 and updated.count(open_status) == 1:
                    updated = updated.replace(open_gateway, closed_gateway).replace(open_status, closed_status)
                elif updated.count(closed_gateway) != 1 or updated.count(closed_status) != 1:
                    raise fail("owner route cannot be safely fenced")
            if updated != raw:
                atomic_write(path, updated, mode=0o644, parent_mode=0o755)


def set_embedding_transition_fence(path: Path, transaction_id: str, *,
                                  close_routes: tuple[tuple[str, str], ...] = ()) -> None:
    with owner_write_lock(path):
        _set_embedding_transition_fence_locked(path, transaction_id, close_routes=close_routes)


def _close_fenced_embedding_routes_locked(path: Path) -> bool:
    """Idempotently close each owner route in a valid protected fence."""
    lock_path = path.with_name(path.name + ".lock")
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "r+b", closefd=True) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        fence = _embedding_transition_fence(path)
        info = fence.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or (os.geteuid() == 0 and info.st_uid != 0)
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise fail("embedding transition fence is unsafe")
        value = json.loads(fence.read_bytes())
        check_embedding_transition_fence(path, transaction_id=value.get("transactionId"))
        raw = path.read_bytes()
        updated = raw
        for uid, tenant_id in value["routes"]:
            open_gateway = f'    "{uid}" "gateway-{tenant_id}:18789";'.encode()
            closed_gateway = f'    "{uid}" "127.0.0.1:18083";'.encode()
            open_status = f'    "{uid}" 200;'.encode()
            closed_status = f'    "{uid}" 503;'.encode()
            if updated.count(open_gateway) == 1 and updated.count(open_status) == 1:
                updated = updated.replace(open_gateway, closed_gateway).replace(open_status, closed_status)
            elif updated.count(closed_gateway) != 1 or updated.count(closed_status) != 1:
                raise fail("fenced owner route cannot be safely closed")
        if updated != raw:
            atomic_write(path, updated, mode=0o644, parent_mode=0o755)
        return bool(value["routes"])


def close_fenced_embedding_routes(path: Path) -> bool:
    with owner_write_lock(path):
        return _close_fenced_embedding_routes_locked(path)


def _clear_embedding_transition_fence_locked(path: Path, transaction_id: str) -> None:
    lock_path = path.with_name(path.name + ".lock")
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "r+b", closefd=True) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        fence = _embedding_transition_fence(path)
        try:
            if not check_embedding_transition_fence(path, transaction_id=transaction_id):
                return
        except FileNotFoundError:
            return
        fence.unlink()
        directory = os.open(fence.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def clear_embedding_transition_fence(path: Path, transaction_id: str) -> None:
    with owner_write_lock(path):
        _clear_embedding_transition_fence_locked(path, transaction_id)


def _write_route_map_locked(path: Path, data: bytes) -> None:
    # Kept for the transition code's owner-lock protocol. OpenClaw publishes
    # intent only; nginx-reconcile materializes the effective route map.
    check_embedding_transition_fence(path)
    try:
        from network_intents import (NetworkIntentError, publish_route_intent,
                                     wait_for_route_ack)
    except ImportError as error:
        raise fail("Nginx route intent support is unavailable") from error
    try:
        intent_path = publish_route_intent(path, data)
        if not wait_for_route_ack(intent_path, hashlib.sha256(data).hexdigest(), timeout=360):
            raise NetworkIntentError("nginx-route-ack-timeout")
        if path.read_bytes() != data:
            raise NetworkIntentError("nginx-route-ack-content-mismatch")
    except (OSError, ValueError, NetworkIntentError) as error:
        raise fail("could not publish the Nginx route intent") from error


def write_route_map(path: Path, data: bytes) -> None:
    with owner_write_lock(path):
        check_embedding_transition_fence(path)
        _write_route_map_locked(path, data)


def write_network_intents(manifest_path: Path, tenants: dict[str, dict[str, Any]]) -> None:
    """Publish only the desired personal overlay names for their component owners."""
    try:
        from network_intents import write_network_intent
        write_network_intent(manifest_path, tenants)
    except (ImportError, OSError, ValueError) as error:
        raise fail("could not publish the owner network intent") from error


def ensure_root_directory(path: Path, mode: int = 0o700) -> None:
    """Create missing control directories without traversing a symlink."""
    missing: list[Path] = []
    cursor = path
    while True:
        try:
            entry = cursor.lstat()
        except FileNotFoundError:
            missing.append(cursor)
            if cursor.parent == cursor:
                raise fail("cannot find an existing filesystem root for managed storage")
            cursor = cursor.parent
            continue
        if not stat.S_ISDIR(entry.st_mode) or stat.S_ISLNK(entry.st_mode):
            raise fail("managed storage path contains a non-directory or symlink")
        if os.geteuid() == 0 and entry.st_uid != 0:
            raise fail("managed storage parent is not root-owned")
        break
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=mode)
        except FileExistsError:
            pass
        entry = directory.lstat()
        if not stat.S_ISDIR(entry.st_mode) or stat.S_ISLNK(entry.st_mode):
            raise fail("managed storage path changed while creating it")
        if os.geteuid() == 0:
            os.chown(directory, 0, 0)
        os.chmod(directory, mode)


def ensure_tenant_directory(path: Path, uid: int = 10000, gid: int = 20000) -> None:
    """Initialize absent tenant storage, and never silently repair existing data."""
    missing: list[Path] = []
    cursor = path.parent
    while True:
        try:
            entry = cursor.lstat()
        except FileNotFoundError:
            missing.append(cursor)
            if cursor.parent == cursor:
                raise fail("cannot find an existing filesystem root for tenant storage")
            cursor = cursor.parent
            continue
        if not stat.S_ISDIR(entry.st_mode) or stat.S_ISLNK(entry.st_mode):
            raise fail("tenant storage path contains a non-directory or symlink")
        if entry.st_mode & 0o002:
            raise fail("tenant storage parent is world-writable")
        if os.geteuid() == 0 and entry.st_uid not in (0, uid):
            raise fail("tenant storage parent has unexpected ownership")
        break
    for directory in reversed(missing):
        directory.mkdir(mode=0o750)
        if os.geteuid() == 0:
            os.chown(directory, uid, gid)
        os.chmod(directory, 0o750)
    try:
        entry = path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=0o700)
        if os.geteuid() == 0:
            os.chown(path, uid, gid)
        os.chmod(path, 0o700)
        return
    if not stat.S_ISDIR(entry.st_mode) or stat.S_ISLNK(entry.st_mode):
        raise fail("tenant storage path is not a real directory")
    if os.geteuid() == 0 and (entry.st_uid != uid or entry.st_gid != gid):
        raise fail("existing tenant storage has unexpected ownership; refusing to change it")
    if entry.st_mode & 0o077:
        raise fail("existing tenant storage is accessible to group or other users")


def ensure_private_control_directory(path: Path) -> None:
    ensure_root_directory(path, mode=0o700)
    try:
        info = path.lstat()
    except OSError as error:
        raise fail("sandbox SSH control directory is unavailable") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or (os.geteuid() == 0 and info.st_uid != 0)
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise fail("sandbox SSH control directory must be root-owned mode 0700")


def ssh_public_key(private_path: Path, public_path: Path, comment: str) -> str:
    try:
        info = private_path.lstat()
    except FileNotFoundError:
        if public_path.exists() or public_path.is_symlink():
            raise fail("sandbox SSH public key exists without its private key")
        temporary_dir = Path(tempfile.mkdtemp(prefix=".ssh-key-", dir=private_path.parent))
        try:
            temporary_key = temporary_dir / "key"
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                            "-C", comment, "-f", str(temporary_key)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
            os.chmod(temporary_key, 0o600)
            os.chmod(temporary_key.with_suffix(".pub"), 0o644)
            os.chown(temporary_key, 0, 0)
            os.chown(temporary_key.with_suffix(".pub"), 0, 0)
            os.replace(temporary_key, private_path)
            os.replace(temporary_key.with_suffix(".pub"), public_path)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise fail("could not provision per-tenant SSH sandbox identity") from error
        finally:
            shutil.rmtree(temporary_dir, ignore_errors=True)
        info = private_path.lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_nlink != 1
            or (os.geteuid() == 0 and info.st_uid != 0) or stat.S_IMODE(info.st_mode) != 0o600):
        raise fail("sandbox SSH private key has unsafe ownership or permissions")
    try:
        derived = subprocess.run(["/usr/bin/ssh-keygen", "-y", "-P", "", "-f", str(private_path)],
                                 check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        public_fields = derived.stdout.decode("ascii").strip().split()
        # `ssh-keygen -y` includes the private key's comment after the key blob.
        # Compare only the algorithm and encoded key, as the comment is not part
        # of the identity and may be present on freshly generated keys.
        if len(public_fields) < 2 or public_fields[0] != "ssh-ed25519":
            raise fail("sandbox SSH identity is not an Ed25519 key")
        public = public_fields[:2]
        if public_path.exists() or public_path.is_symlink():
            metadata = public_path.lstat()
            if (not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
                    or (os.geteuid() == 0 and metadata.st_uid != 0)
                    or stat.S_IMODE(metadata.st_mode) != 0o644):
                raise fail("sandbox SSH public key has unsafe ownership or permissions")
            recorded = public_path.read_text(encoding="ascii").strip().split()
            if recorded[:2] != public:
                raise fail("sandbox SSH public key differs from its private key")
        else:
            atomic_write(public_path, f"{public[0]} {public[1]} {comment}\n".encode("ascii"),
                         mode=0o644, parent_mode=0o700)
        return f"{public[0]} {public[1]} {comment}"
    except ReconcileError:
        raise
    except (OSError, UnicodeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise fail("could not validate per-tenant SSH sandbox identity") from error


def prepare_sandbox_ssh_material(settings: dict[str, Any], tenant_id: str, tenant: dict[str, Any]) -> dict[str, str]:
    root = absolute_path(settings["storage"]["sandboxSshRoot"], "storage.sandboxSshRoot") / f"tenant-{tenant_id}"
    ensure_private_control_directory(root)
    client_public = ssh_public_key(root / "gateway_ed25519", root / "gateway_ed25519.pub",
                                  f"ai-stand-sandbox-client-{tenant_id}")
    host_public = ssh_public_key(root / "host_ed25519", root / "host_ed25519.pub",
                                 f"ai-stand-sandbox-host-{tenant_id}")
    client_fields = client_public.split()
    host_fields = host_public.split()
    if client_fields[0] != "ssh-ed25519" or host_fields[0] != "ssh-ed25519":
        raise fail("sandbox SSH key format is invalid")
    alias = f"sandbox-{tenant_id}"
    authorized = f"restrict,agent-forwarding,pty {client_fields[0]} {client_fields[1]} ai-stand-sandbox-{tenant_id}\n"
    known_hosts = f"{alias} {host_fields[0]} {host_fields[1]} ai-stand-sandbox-{tenant_id}\n"
    gateway_config = (
        f"Host {alias}\n"
        f"  HostName {alias}\n"
        "  User sandbox\n  Port 22\n"
        "  IdentityFile /run/secrets/openclaw-sandbox-ssh-key\n"
        "  IdentitiesOnly yes\n  ForwardAgent yes\n"
        "  StrictHostKeyChecking yes\n  UpdateHostKeys no\n"
        "  UserKnownHostsFile /run/ai-stand/sandbox_known_hosts\n"
        "  GlobalKnownHostsFile /dev/null\n  CheckHostIP no\n  BatchMode yes\n"
    )
    gitea_host = settings["gateway"]["giteaHost"]
    gitea_port = settings["gateway"]["giteaSshPort"]
    sandbox_gitea_config = (
        "Host *\n  BatchMode yes\n  IdentitiesOnly no\n"
        "  StrictHostKeyChecking yes\n"
        "  UserKnownHostsFile /home/sandbox/.ssh/known_hosts\n"
        "  GlobalKnownHostsFile /dev/null\n  CheckHostIP no\n\n"
        f"Host {gitea_host}\n  HostName gitea-{tenant_id}\n"
        f"  Port {gitea_port}\n  User git\n"
        f"  HostKeyAlias [{gitea_host}]:{gitea_port}\n"
    )
    atomic_write(root / "gateway_known_hosts", known_hosts.encode("ascii"), mode=0o644)
    atomic_write(root / "gateway_ssh_config", gateway_config.encode("ascii"), mode=0o644)
    atomic_write(root / "gitea_ssh_config", sandbox_gitea_config.encode("ascii"), mode=0o644)
    client_key = (root / "gateway_ed25519").read_text(encoding="ascii")
    host_key = (root / "host_ed25519").read_text(encoding="ascii")
    fingerprint = lambda value: hashlib.sha256(value.encode("ascii")).hexdigest()[:16]
    return {
        "clientKey": client_key,
        "hostKey": host_key,
        "clientPublicKey": client_public,
        "authorizedKeys": authorized,
        "clientSecret": f"ai-oc-sb-client-{tenant_id}-{fingerprint(client_key)}",
        "hostSecret": f"ai-oc-sb-host-{tenant_id}-{fingerprint(host_key)}",
        "authorizedSecret": f"ai-oc-sb-auth-{tenant_id}-{fingerprint(authorized)}",
        "knownHostsFile": str(root / "gateway_known_hosts"),
        "gatewayConfigFile": str(root / "gateway_ssh_config"),
        "giteaConfigFile": str(root / "gitea_ssh_config"),
        "sandboxWorkspaces": str(absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot")
                                  / f"tenant-{tenant_id}" / "sandboxes" / "ssh"),
        "sandboxAlias": alias,
    }


def model_access_token(settings: dict[str, Any], tenant_id: str,
                       previous_fingerprint: str | None) -> tuple[str, str]:
    root = absolute_path(settings["storage"]["modelAccessKeysRoot"], "storage.modelAccessKeysRoot")
    ensure_private_control_directory(root)
    path = root / f"{tenant_id}.token"
    if previous_fingerprint == "":
        previous_fingerprint = None
    if previous_fingerprint is not None and not re.fullmatch(r"[0-9a-f]{16}", previous_fingerprint):
        raise fail("previous tenant model-access fingerprint is invalid")
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        metadata = None
    if metadata is not None and (not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
                                or metadata.st_nlink != 1 or metadata.st_uid != 0
                                or stat.S_IMODE(metadata.st_mode) != 0o600):
        raise fail("tenant model-access key must be a root-owned 0600 regular file")
    if metadata is not None:
        token = path.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"ai-oc-model-[A-Za-z0-9_-]{43}", token):
            raise fail("tenant model-access key has an invalid format")
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        if previous_fingerprint == digest[:16]:
            return token, digest
        if previous_fingerprint is not None:
            raise fail("tenant model-access key differs from the last reconciled fingerprint")
        # A protected key with no matching manifest record is orphaned state.
        # Rotate it so a removed/re-added identity can never revive an old
        # copied bearer, including after the prior manifest was lost.
    token = "ai-oc-model-" + secrets.token_urlsafe(32)
    atomic_write(path, (token + "\n").encode("ascii"), mode=0o600, parent_mode=0o700)
    metadata = path.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode) or metadata.st_nlink != 1
            or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600):
        raise fail("tenant model-access key must be a root-owned 0600 regular file")
    token = path.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"ai-oc-model-[A-Za-z0-9_-]{43}", token):
        raise fail("tenant model-access key has an invalid format")
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    return token, digest


def revoke_model_access_tokens(settings: dict[str, Any], tenant_ids: set[str]) -> None:
    """Delete credentials for identities removed from the freshly read group.

    The short-lived authorizer snapshot is replaced first. Removing the
    protected token file then ensures a later re-addition cannot revive an
    old copied bearer.
    """
    if not tenant_ids:
        return
    root = absolute_path(settings["storage"]["modelAccessKeysRoot"], "storage.modelAccessKeysRoot")
    ensure_private_control_directory(root)
    for tenant_id in tenant_ids:
        if not re.fullmatch(r"[0-9a-f]{24}", tenant_id):
            raise fail("removed tenant has an invalid model-access identity")
        path = root / f"{tenant_id}.token"
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_nlink != 1
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600):
            raise fail("removed tenant model-access key has unsafe metadata")
        path.unlink()


def write_model_access_snapshot(settings: dict[str, Any], permissions: dict[str, dict[str, Any]],
                                subjects: dict[str, dict[str, Any]],
                                local_ready_expires_at: int | None = None) -> None:
    path = absolute_path(settings["storage"]["modelAccessSnapshot"], "storage.modelAccessSnapshot")
    now = int(time.time())
    expires = min(now + 900, local_ready_expires_at) if local_ready_expires_at is not None else now + 900
    if expires <= now:
        raise fail("local model readiness expired before permission publication")
    snapshot = {
        "version": 2,
        "generatedAt": now,
        "expiresAt": expires,
        "issuer": settings["issuer"],
        "jwtIssuer": settings["authentik"]["address"].rstrip("/") + "/application/o/ai-stand-llm/",
        "tokens": dict(sorted(permissions.items())),
        "subjects": dict(sorted(subjects.items())),
    }
    snapshot["generatedAt"] = now
    snapshot["expiresAt"] = expires
    try:
        from network_intents import write_payload_intent
        manifest = absolute_path(settings["storage"]["manifest"], "storage.manifest")
        write_payload_intent(manifest, "model-access", snapshot)
    except (ImportError, OSError, ValueError) as error:
        raise fail("could not publish the Agentgateway model-access intent") from error


def yaml_scalar(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def prepare_openclaw_gitea_key(home: Path, catalog_root: Path, tenant_id: str,
                                subject: str, username: str, apply: bool) -> dict[str, str] | None:
    """Keep a generated Git identity inside exactly one owner's Gateway home."""
    if not LOGIN.fullmatch(username) or not SUBJECT.fullmatch(subject.lower()):
        raise fail("OpenClaw Git identity owner is invalid")
    directory = home / ".ssh"
    if apply:
        ensure_tenant_directory(directory)
    try:
        directory_info = directory.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISDIR(directory_info.st_mode) or stat.S_ISLNK(directory_info.st_mode)
            or directory_info.st_uid != 10000 or directory_info.st_gid != 20000
            or stat.S_IMODE(directory_info.st_mode) != 0o700):
        raise fail("OpenClaw owner SSH directory has unsafe ownership or permissions")

    private_path, public_path = directory / "id_ed25519", directory / "id_ed25519.pub"
    if not private_path.exists() and not private_path.is_symlink():
        if public_path.exists() or public_path.is_symlink():
            raise fail("OpenClaw Git public key exists without its private key")
        if not apply:
            return None
        temporary_dir = Path(tempfile.mkdtemp(prefix=".gitea-key-", dir=directory))
        try:
            temporary_key = temporary_dir / "id_ed25519"
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                            "-C", f"ai-stand-openclaw-{tenant_id}", "-f", str(temporary_key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
            os.chown(temporary_key, 10000, 20000)
            os.chmod(temporary_key, 0o600)
            os.chown(temporary_key.with_suffix(".pub"), 10000, 20000)
            os.chmod(temporary_key.with_suffix(".pub"), 0o644)
            os.replace(temporary_key, private_path)
            os.replace(temporary_key.with_suffix(".pub"), public_path)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise fail("could not create the OpenClaw owner's Git SSH key") from error
        finally:
            shutil.rmtree(temporary_dir, ignore_errors=True)

    try:
        private_info = private_path.lstat()
        public_info = public_path.lstat()
        if (not stat.S_ISREG(private_info.st_mode) or stat.S_ISLNK(private_info.st_mode)
                or private_info.st_nlink != 1 or private_info.st_uid != 10000 or private_info.st_gid != 20000
                or stat.S_IMODE(private_info.st_mode) != 0o600
                or not stat.S_ISREG(public_info.st_mode) or stat.S_ISLNK(public_info.st_mode)
                or public_info.st_nlink != 1 or public_info.st_uid != 10000 or public_info.st_gid != 20000
                or stat.S_IMODE(public_info.st_mode) != 0o644):
            raise fail("OpenClaw owner's Git SSH key has unsafe ownership or permissions")
        derived = subprocess.run(["/usr/bin/ssh-keygen", "-y", "-P", "", "-f", str(private_path)],
                                 check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        fields = derived.stdout.decode("ascii").strip().split()
        stored = public_path.read_text(encoding="ascii").strip().split()
    except (OSError, UnicodeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise fail("OpenClaw owner's Git SSH identity could not be verified") from error
    if len(fields) < 2 or fields[0] != "ssh-ed25519" or len(stored) < 2 or stored[:2] != fields[:2]:
        raise fail("OpenClaw owner's Git public key differs from its private key")
    public_key = f"{fields[0]} {fields[1]}"
    if apply:
        catalog = catalog_root / "openclaw" / f"{subject.lower()}.json"
        record = {"version": 1, "source": "openclaw", "subject": subject.lower(),
                  "login": username, "publicKey": public_key}
        atomic_write(catalog, (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"),
                     mode=0o644, parent_mode=0o700)
    key_blob = base64.b64decode(fields[1], validate=True)
    return {"publicKey": public_key, "fingerprint": hashlib.sha256(key_blob).hexdigest()[:16]}


def validate_gitea_known_hosts(settings: dict[str, Any]) -> Path:
    path = absolute_path(settings["storage"].get("giteaKnownHostsFile"), "storage.giteaKnownHostsFile")
    try:
        info = path.lstat()
        content = path.read_bytes()
    except OSError as error:
        raise fail("the pinned Gitea known_hosts file is unavailable") from error
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o644 or len(content) > 1024):
        raise fail("the Gitea known_hosts file must be root-owned mode 0644 and contain only public data")
    host = settings["gateway"]["giteaHost"]
    port = settings["gateway"]["giteaSshPort"]
    host_field = host if port == 22 else f"[{host}]:{port}"
    expected_prefix = f"{host_field} ssh-ed25519 "
    try:
        line = content.decode("ascii")
    except UnicodeError as error:
        raise fail("the Gitea known_hosts file is not ASCII") from error
    if not line.endswith(" ai-stand-gitea\n") or line.count("\n") != 1 or not line.startswith(expected_prefix):
        raise fail("the Gitea known_hosts file does not pin the configured host and port")
    encoded = line[len(expected_prefix):-len(" ai-stand-gitea\n")]
    try:
        blob = base64.b64decode(encoded, validate=True)
    except ValueError as error:
        raise fail("the Gitea known_hosts Ed25519 key is malformed") from error
    if (not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", encoded)
            or len(blob) != 4 + len(b"ssh-ed25519") + 4 + 32
            or blob[:4] != len(b"ssh-ed25519").to_bytes(4, "big")
            or blob[4:4 + len(b"ssh-ed25519")] != b"ssh-ed25519"
            or blob[4 + len(b"ssh-ed25519"):8 + len(b"ssh-ed25519")] != (32).to_bytes(4, "big")):
        raise fail("the Gitea known_hosts pin is not a valid Ed25519 host key")
    return path


def read_model_catalog_details(settings: dict[str, Any]) -> tuple[list[str], dict[str, dict[str, Any]]]:
    path = absolute_path(settings["storage"]["openrouterModelsFile"], "storage.openrouterModelsFile")
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode) or metadata.st_uid != 0 \
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_size > 65536:
            raise fail("model provider catalog has unsafe metadata")
        catalog = obj(json.loads(path.read_text(encoding="utf-8")), "model provider catalog")
    except FileNotFoundError:
        return [], {}
    except ReconcileError:
        raise
    except (OSError, json.JSONDecodeError) as error:
        raise fail("model provider catalog cannot be read") from error
    version = catalog.get("version")
    if version == 1:
        # Upgrade the last published OpenRouter-only file without translating
        # or guessing provider model names.
        models = catalog.get("models")
        if (not isinstance(models, list) or len(models) > 128
                or any(not isinstance(model, str) or not MODEL_ID.fullmatch(model)
                       or "*" in model or ".." in model for model in models)
                or len(set(models)) != len(models)):
            raise fail("legacy model provider catalog has invalid IDs")
        return sorted(f"openrouter/{model}" for model in models), {}
    providers = catalog.get("providers")
    if version not in {2, 3} or not isinstance(providers, list) or len(providers) > 15:
        raise fail("model provider catalog has an invalid schema")
    models: list[str] = []
    metadata_by_model: dict[str, dict[str, Any]] = {}
    provider_ids: set[str] = set()
    metadata_required = {"contextWindow", "reasoning", "providerOnly"}
    metadata_optional = {"maxTokens"}
    provider_tag = re.compile(r"^[a-z0-9][a-z0-9._-]{0,30}(?:/[a-z0-9][a-z0-9._-]{0,30}){0,3}$")
    for provider in providers:
        provider = obj(provider, "model provider")
        provider_id = provider.get("id")
        entries = provider.get("models")
        base_url = provider.get("baseUrl")
        secret = provider.get("secretName")
        try:
            parsed_url = urllib.parse.urlsplit(base_url) if isinstance(base_url, str) else None
            valid_base_url = (parsed_url is not None and parsed_url.scheme == "https"
                              and bool(parsed_url.hostname) and not parsed_url.username
                              and not parsed_url.password and not parsed_url.query
                              and not parsed_url.fragment and not any(c.isspace() for c in base_url))
            _ = parsed_url.port if parsed_url is not None else None
        except ValueError:
            valid_base_url = False
        if (set(provider) != {"id", "type", "baseUrl", "secretName", "models"}
                or not isinstance(provider_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,23}", provider_id)
                or provider_id == "local" or provider_id in provider_ids
                or provider.get("type") != "openai-compatible" or not valid_base_url
                or not isinstance(secret, str)
                or not re.fullmatch(rf"ai-stand-llm-{re.escape(provider_id)}-[0-9a-f]{{24}}", secret)
                or not isinstance(entries, list)):
            raise fail("model provider catalog contains an invalid provider")
        if provider_id == "routerai" and base_url != "https://routerai.ru/api/v1":
            raise fail("RouterAI model provider base URL is not the pinned endpoint")
        provider_ids.add(provider_id)
        for entry in entries:
            entry = obj(entry, "provider model")
            model_id, upstream = entry.get("id"), entry.get("model")
            keys = set(entry)
            metadata_keys = keys - {"id", "model"}
            if (keys not in ({"id", "model"}, {"id", "model"} | metadata_required,
                             {"id", "model"} | metadata_required | metadata_optional)
                    or (version == 2 and keys != {"id", "model"})
                    or not isinstance(upstream, str) or not MODEL_ID.fullmatch(upstream)
                    or "*" in upstream or ".." in upstream
                    or model_id != f"{provider_id}/{upstream}" or not PROVIDER_MODEL_ID.fullmatch(model_id)):
                raise fail("model provider catalog contains an invalid exact model ID")
            if keys != {"id", "model"}:
                context_window = entry.get("contextWindow")
                max_tokens = entry.get("maxTokens")
                reasoning = entry.get("reasoning")
                provider_only = entry.get("providerOnly")
                if (metadata_keys - metadata_required - metadata_optional
                        or any(type(value) is not int or value <= 0 or value > 10_000_000
                               for value in (context_window,))
                        or ("maxTokens" in entry and (type(max_tokens) is not int
                            or max_tokens <= 0 or max_tokens > context_window))
                        or type(reasoning) is not bool or not isinstance(provider_only, list)
                        or not provider_only or len(provider_only) > 128
                        or any(not isinstance(tag, str) or not provider_tag.fullmatch(tag)
                               for tag in provider_only)
                        or len(set(provider_only)) != len(provider_only)
                        or (reasoning is True and not provider_only)):
                    raise fail("model provider catalog contains invalid endpoint metadata")
                metadata_by_model[model_id] = {
                    key: entry[key] for key in sorted(metadata_required | metadata_optional) if key in entry
                }
            elif provider_id == "routerai" and base_url == "https://routerai.ru/api/v1":
                raise fail("RouterAI model catalog is missing verified endpoint metadata")
            models.append(model_id)
    if len(models) > 128 or len(set(models)) != len(models):
        raise fail("model provider catalog contains too many or duplicate model IDs")
    return sorted(models), metadata_by_model


def read_model_catalog(settings: dict[str, Any]) -> list[str]:
    return read_model_catalog_details(settings)[0]


def compose_document(settings: dict[str, Any], tenants: dict[str, dict[str, Any]], secrets: dict[str, str], *,
                     verification_plans: dict[str, dict[str, Any]] | None = None,
                     hold_embedding_writers: bool = False) -> str:
    # Plans are loaded by load_embedding_verification_plans under the cycle
    # lock. Even an admitted verification Gateway remains unrouted while the
    # tenant transition marker is present.
    verification_plans = verification_plans or {}
    if type(hold_embedding_writers) is not bool:
        raise fail('embedding writer hold flag is invalid')
    if set(verification_plans) - set(tenants):
        raise fail('verification plan refers to an unknown tenant')
    topology, gateway, storage = settings["topology"], settings["gateway"], settings["storage"]
    data_root = absolute_path(storage["dataRoot"], "storage.dataRoot")
    lines = ["version: \"3.9\"", "services:"]
    for tenant_id, tenant in sorted(tenants.items()):
        verification = verification_plans.get(tenant_id)
        if verification is not None:
            if (not isinstance(verification, dict)
                    or verification.get('phase') not in ('verify-target', 'target-active', 'verify-source')
                    or tenant.get('embeddingTransition') != 'quiesce-requested'
                    or verification.get('tenantId') != tenant_id
                    or not re.fullmatch(r'[0-9a-f]{64}', str(verification.get('sourceGeneration', '')))
                    or not re.fullmatch(r'[0-9a-f]{64}', str(verification.get('targetGeneration', '')))
                    or type(verification.get('dimensions')) is not int or not 1 <= verification['dimensions'] <= 65536
                    or type(verification.get('expiresAt')) is not int or verification['expiresAt'] <= int(time.time())
                    or not isinstance(verification.get('model'), str) or not MODEL_ID.fullmatch(verification['model'])
                    or not re.fullmatch(r'/home/ai/\.openclaw/memory/[A-Za-z0-9_.-]+',
                                        str(verification.get('dbPath', '')))
                    or verification['dbPath'].endswith(('/.', '/..'))):
                raise fail('owner embedding verification plan is invalid or expired')
            if verification['phase'] == 'verify-target':
                generation = verification['targetGeneration']
                if (verification.get('dbPath') != '/home/ai/.openclaw/memory/lancedb-' + generation[:16]
                        or verification.get('model') != 'migration/embedding-' + generation[:24]
                        or not re.fullmatch(rf'ai-oc-embed-runtime-{tenant_id}-[0-9a-f]{{16}}',
                                            str(verification.get('secretName', '')))
                        or not re.fullmatch(r'[a-z0-9]{25}', str(verification.get('secretId', '')))):
                    raise fail('target owner embedding verification plan is invalid')
            elif verification['phase'] == 'target-active':
                if (verification.get('dbPath') != '/home/ai/.openclaw/memory/lancedb-'
                        + verification['targetGeneration'][:16]
                        or verification.get('model', '').startswith('migration/')
                        or not re.fullmatch(r'[0-9a-f]{64}', str(verification.get('activeGeneration', '')))
                        or not re.fullmatch(r'[0-9a-f]{64}', str(verification.get('ownerReceiptSha256', '')))):
                    raise fail('target-active owner embedding plan is invalid')
            elif ('secretName' in verification or 'secretId' in verification
                  or verification.get('dbPath') == '/home/ai/.openclaw/memory/lancedb-'
                  + verification['targetGeneration'][:16]):
                raise fail('source verification plan contains target-only settings')
        service = tenant["serviceKey"]
        root = data_root / f"tenant-{tenant_id}"
        home = root / "gateway"
        sandboxes = root / "sandboxes"
        ssh_mount = home / ".ssh"
        ssh = tenant.get("sandboxSsh")
        if not isinstance(ssh, dict):
            raise fail("tenant SSH sandbox material has not been prepared")
        sandbox_service = tenant["sandboxServiceKey"]
        env = {
            "IM_TZ": settings.get("timezone", "UTC"),
            "IM_UID": "10000",
            "IM_GID": "20000",
            "OPENCLAW_PROFILE": tenant["profile"],
            "OPENCLAW_TENANT_ID": tenant_id,
            "OPENCLAW_TENANT_SUBJECT": tenant["subject"],
            "OPENCLAW_TENANT_AUTHENTIK_UID": tenant["authentikUid"],
            "OPENCLAW_SANDBOX_MODE": "all",
            "OPENCLAW_SANDBOX_BACKEND": "ssh",
            "OPENCLAW_SANDBOX_TARGET": f"sandbox@{ssh['sandboxAlias']}",
            "OPENCLAW_SANDBOX_SSH_COMMAND": "/usr/local/bin/openclaw-sandbox-ssh",
            "OPENCLAW_SANDBOX_WORKSPACE_ROOT": "/home/sandbox/workspaces",
            "OPENCLAW_SANDBOX_SSH_KEY_FILE": "/run/secrets/openclaw-sandbox-ssh-key",
            "OPENCLAW_SANDBOX_KNOWN_HOSTS_FILE": "/run/ai-stand/sandbox_known_hosts",
            "OPENCLAW_GATEWAY_PORT": "18789",
            "OPENCLAW_HOME": "/home/ai",
            "OPENCLAW_STATE_DIR": "/home/ai/.openclaw",
            "OPENCLAW_CONFIG_PATH": "/home/ai/.openclaw/openclaw.json",
            "OPENCLAW_WORKSPACE_DIR": "/home/ai/.openclaw/workspace",
            "OPENCLAW_PUBLIC_ORIGIN": settings["publicOrigin"],
            "OPENCLAW_AUTHENTIK_TRUSTED_PROXY_ENABLED": "1",
            "OPENCLAW_TRUSTED_PROXY_ALLOW_USERS": tenant["authentikUid"],
            "OPENCLAW_TRUSTED_PROXIES": tenant["trustedProxyCidr"],
            "OPENCLAW_TRUSTED_PROXY_ALLOW_LOOPBACK": "0",
            "OPENCLAW_TELEGRAM_MANAGED": "1",
            "OPENCLAW_TELEGRAM_USER_ID": tenant.get("telegram", {}).get("senderId", ""),
            "OPENCLAW_TELEGRAM_GROUPS": json.dumps(tenant.get("telegram", {}).get("groups", {}), separators=(",", ":")),
            "OPENCLAW_TELEGRAM_ALLOW_FROM": "",
            "OPENCLAW_TELEGRAM_OWNER_IDS": "",
            "OPENCLAW_TELEGRAM_TOKEN_FILE": "/run/secrets/telegram-bot-token",
            "OPENCLAW_AGENTGATEWAY_BASE_URL": gateway.get("agentgatewayBaseUrl", "http://agentgateway:4000/v1"),
            "AGENTGATEWAY_TOKEN_FILE": "/run/secrets/agentgateway-token",
            "OPENCLAW_CHAT_MODEL_ID": tenant.get("chatModelId", gateway["chatModelId"]),
            "OPENCLAW_CHAT_TRANSITION_MODEL_ID": tenant.get("chatTransitionModelId", ""),
            "OPENCLAW_ENABLED_AGENTS": json.dumps(tenant["enabledAgents"], separators=(",", ":")),
            "OPENCLAW_ALLOWED_MODELS": json.dumps(tenant.get("openclawAllowedModels", tenant["allowedModels"]), separators=(",", ":")),
            "OPENCLAW_PROVIDER_MODELS": json.dumps(tenant.get("openclawProviderModels", tenant["providerModels"]), separators=(",", ":")),
            "OPENCLAW_PROVIDER_MODEL_METADATA": json.dumps(
                tenant.get("openclawProviderModelMetadata", tenant["providerModelMetadata"]), separators=(",", ":")
            ),
            "OPENCLAW_CHAT_MODEL_SOURCE": tenant.get("chatModelSource", gateway["chatModelSource"]),
            "OPENCLAW_CHAT_CONTEXT_LENGTH": str(tenant.get("chatContextLength", gateway["chatContextLength"])),
            "OPENCLAW_MAX_TOKENS": str(tenant.get("maxTokens", gateway["maxTokens"])),
            "OPENCLAW_PROVIDER_TIMEOUT_SECONDS": str(gateway.get("providerTimeoutSeconds", 86400)),
            "OPENCLAW_LANCEDB_ENABLED": "1" if gateway.get("lancedbEnabled", True) else "0",
            "OPENCLAW_LANCEDB_DB_PATH": gateway.get(
                "lancedbDbPath", "/home/ai/.openclaw/memory/lancedb"
            ),
            "OPENCLAW_LANCEDB_EMBEDDING_MODEL": gateway["embeddingModelId"],
            "OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS": str(gateway.get("embeddingDimensions", 4096)),
            "OPENCLAW_ACPX_PLUGIN_VERSION": "2026.11.10",
            "OPENCLAW_LANCEDB_PLUGIN_VERSION": "2026.11.10",
            "OPENCLAW_READONLY_MCP_ENABLED": "1" if gateway.get("readonlyMcpEnabled", False) else "0",
            "OPENCLAW_READONLY_MCP_WEBDAV_ENABLED": "1" if gateway.get("webdavMcpEnabled", False) else "0",
            "OPENCLAW_READONLY_MCP_BASE_URL": gateway.get("readonlyMcpBaseUrl", "https://agentgateway.local"),
            "OPENCLAW_READONLY_MCP_PATH_PREFIX": gateway.get("readonlyMcpPathPrefix", "/mcp/work"),
            "OPENCLAW_CODER_MCP_ENABLED": "1" if gateway.get("coderMcpEnabled", False) else "0",
            "OPENCLAW_CODER_MCP_URL": gateway.get("coderMcpUrl", ""),
        }
        if verification is not None:
            env.update({"OPENCLAW_LANCEDB_DB_PATH": verification["dbPath"],
                        "OPENCLAW_LANCEDB_EMBEDDING_MODEL": verification["model"],
                        "OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS": str(verification["dimensions"])})
            if verification["phase"] == "verify-target":
                env["OPENCLAW_EMBEDDING_TOKEN_FILE"] = "/run/secrets/openclaw-embedding-token"
        lines.extend([
            f"  {service}:",
            f"    image: {yaml_scalar(gateway['image'])}",
            "    labels:",
            f"      ai-stand.openclaw-tenant: {yaml_scalar(tenant_id)}",
            # The image entrypoint already runs a tenant-owned Tini after
            # dropping privileges. A second Swarm init wraps the root
            # bootstrap and cannot signal its unprivileged child after
            # CAP_KILL is dropped; keep the image's Tini as PID 1.
            "    init: false",
            "    environment:",
        ])
        for key, value in env.items():
            lines.append(f"      {key}: {yaml_scalar(value)}")
        lines.extend([
            "    secrets:",
            f"      - source: {tenant['modelAccessSecret']}",
            "        target: agentgateway-token",
            "        mode: 0444",
            f"      - source: {ssh['clientSecret']}",
            "        target: openclaw-sandbox-ssh-key",
            "        uid: \"10000\"",
            "        gid: \"20000\"",
            "        mode: 0400",
        ])
        if verification is not None and verification['phase'] == 'verify-target':
            lines.extend([
                f"      - source: {verification['secretName']}",
                "        target: openclaw-embedding-token",
                "        uid: \"10000\"",
                "        gid: \"20000\"",
                "        mode: 0400",
            ])
        telegram = tenant.get("telegram", {})
        secret_name = telegram.get("secretName") if telegram.get("enabled") else None
        if secret_name:
            lines.extend([
                f"      - source: {secret_name}",
                "        target: telegram-bot-token",
                "        mode: 0444",
            ])
        lines.extend([
            "    volumes:",
            "      - type: bind",
            f"        source: {yaml_scalar(str(home))}",
            "        target: /home/ai",
            "      - type: bind",
            f"        source: {yaml_scalar(str(absolute_path(storage['giteaKnownHostsFile'], 'storage.giteaKnownHostsFile')))}",
            "        target: /run/ai-stand/gitea_known_hosts",
            "        read_only: true",
            "      - type: bind",
            f"        source: {yaml_scalar(ssh['knownHostsFile'])}",
            "        target: /run/ai-stand/sandbox_known_hosts",
            "        read_only: true",
            "      - type: bind",
            f"        source: {yaml_scalar(ssh['gatewayConfigFile'])}",
            "        target: /run/ai-stand/sandbox_ssh_config",
            "        read_only: true",
            "      - type: bind",
            f"        source: {yaml_scalar(str(sandboxes))}",
            "        target: /home/ai/.openclaw/sandboxes",
        ])
        if tenant.get("sshKeyAvailable"):
            lines.extend([
                "      - type: bind",
                f"        source: {yaml_scalar(str(ssh_mount))}",
                "        target: /run/ai-stand/ssh",
                "        read_only: true",
            ])
        lines.extend([
            "    networks:",
            f"      {tenant['ingressNetworkName']}:",
            f"        aliases: [gateway-{tenant_id}]",
            f"      {tenant['modelNetworkName']}: {{}}",
            f"      {tenant['sandboxNetworkName']}: {{}}",
            "    cap_drop: [ALL]",
            "    cap_add: [CHOWN, DAC_OVERRIDE, SETGID, SETUID, FOWNER]",
            "    security_opt: [no-new-privileges:true]",
            "    stop_grace_period: 6m",
            "    healthcheck:",
            "      test: [CMD, curl, --fail, --silent, --show-error, http://127.0.0.1:18789/healthz]",
            "      interval: 30s",
            "      timeout: 10s",
            "      retries: 5",
            "      start_period: 15m",
            "    deploy:",
            "      mode: replicated",
            f"      replicas: {0 if (hold_embedding_writers and tenant.get('embeddingTransition', 'none') != 'none') or (tenant.get('embeddingTransition', 'none') != 'none' and verification is None) else 1}",
            "      labels:",
            f"        ai-stand.openclaw-tenant: {yaml_scalar(tenant_id)}",
            "      placement:",
            f"        constraints: [node.labels.{settings['nodeLabel']} == true]",
            "      restart_policy: {condition: any, delay: 10s}",
            "      update_config: {parallelism: 1, delay: 10s, failure_action: continue, monitor: 3h5m, order: stop-first}",
            "      rollback_config: {parallelism: 1, delay: 10s, monitor: 3h5m, order: stop-first}",
        ])
        sandbox_networks = [
            f"      {tenant['sandboxNetworkName']}:",
            f"        aliases: [{ssh['sandboxAlias']}]",
        ]
        lines.extend([
            f"  {sandbox_service}:",
            f"    image: {yaml_scalar(gateway['sandboxImage'])}",
            "    user: \"0:0\"",
            "    read_only: true",
            "    init: false",
            "    labels:",
            f"      ai-stand.openclaw-sandbox: {yaml_scalar(tenant_id)}",
            "    secrets:",
            f"      - source: {ssh['hostSecret']}",
            "        target: ssh-host-key",
            "        uid: \"0\"",
            "        gid: \"0\"",
            "        mode: 0400",
            f"      - source: {ssh['authorizedSecret']}",
            "        target: authorized-keys",
            "        uid: \"10000\"",
            "        gid: \"20000\"",
            "        mode: 0444",
            "    volumes:",
            "      - type: bind",
            f"        source: {yaml_scalar(ssh['sandboxWorkspaces'])}",
            "        target: /home/sandbox/workspaces",
            "      - type: bind",
            f"        source: {yaml_scalar(str(absolute_path(storage['giteaKnownHostsFile'], 'storage.giteaKnownHostsFile')))}",
            "        target: /home/sandbox/.ssh/known_hosts",
            "        read_only: true",
            "      - type: bind",
            f"        source: {yaml_scalar(ssh['giteaConfigFile'])}",
            "        target: /home/sandbox/.ssh/config",
            "        read_only: true",
            "      - type: tmpfs",
            "        target: /home/sandbox/.ssh/agent",
            "        tmpfs: {size: 1048576, mode: 0o1777}",
        ])
        for agent_id in tenant["enabledAgents"]:
            if agent_id not in {"codex", "claude", "kimi"}:
                continue
            lines.extend([
                "      - type: bind",
                f"        source: {yaml_scalar(tenant['nativeHomes'][agent_id])}",
                f"        target: {yaml_scalar('/home/sandbox/' + { 'codex': '.codex', 'claude': '.claude', 'kimi': '.kimi-code' }[agent_id])}",
            ])
        lines.extend([
            "      - type: tmpfs",
            "        target: /run",
            "        tmpfs: {size: 16777216, mode: 0o755}",
            "      - type: tmpfs",
            "        target: /tmp",
            "        tmpfs: {size: 67108864, mode: 0o1777}",
            "    networks:",
            *sandbox_networks,
            "    cap_drop: [ALL]",
            "    cap_add: [NET_BIND_SERVICE, SETGID, SETUID, SYS_CHROOT]",
            "    security_opt: [no-new-privileges:true]",
            "    stop_grace_period: 30s",
            "    healthcheck:",
            "      test: [CMD, pgrep, -x, sshd]",
            "      interval: 15s",
            "      timeout: 5s",
            "      retries: 3",
            "      start_period: 10s",
            "    deploy:",
            "      mode: replicated",
            "      replicas: 1",
            # The shared sandbox UID makes RLIMIT_NPROC apply across the host.
            "      resources:",
            "        limits:",
            "          pids: 256",
            "      labels:",
            f"        ai-stand.openclaw-sandbox: {yaml_scalar(tenant_id)}",
            "      placement:",
            f"        constraints: [node.labels.{settings['nodeLabel']} == true]",
            "      restart_policy: {condition: any, delay: 10s}",
            "      update_config: {parallelism: 1, delay: 10s, failure_action: continue, monitor: 1m, order: stop-first}",
            "      rollback_config: {parallelism: 1, delay: 10s, monitor: 1m, order: stop-first}",
        ])
    lines.append("networks:")
    networks = {
        name
        for tenant in tenants.values()
        for name in (tenant["ingressNetworkName"], tenant["modelNetworkName"], tenant["sandboxNetworkName"])
    }
    for network in sorted(networks):
        lines.extend([f"  {network}:", f"    name: {network}", "    external: true"])
    lines.append("secrets:")
    external_secrets = set(secrets.values())
    external_secrets.update(tenant["modelAccessSecret"] for tenant in tenants.values())
    external_secrets.update(plan['secretName'] for plan in verification_plans.values()
                            if plan.get('phase') == 'verify-target')
    external_secrets.update(
        secret_name
        for tenant in tenants.values()
        for secret_name in (
            tenant["sandboxSsh"]["clientSecret"],
            tenant["sandboxSsh"]["hostSecret"],
            tenant["sandboxSsh"]["authorizedSecret"],
        )
    )
    external_secrets.update(
        tenant["telegram"]["secretName"] for tenant in tenants.values()
        if tenant.get("telegram", {}).get("enabled") and tenant.get("telegram", {}).get("secretName")
    )
    for name in sorted(external_secrets):
        lines.extend([f"  {name}:", "    external: true"])
    return "\n".join(lines) + "\n"


def docker_json(docker: str, args: list[str], allow_text: bool = False) -> Any:
    try:
        result = subprocess.run([docker, *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise fail("Docker control operation failed") from error
    output = result.stdout.decode("utf-8", "replace")
    if allow_text:
        return output
    try:
        return json.loads(output)
    except json.JSONDecodeError as error:
        raise fail("Docker returned invalid JSON") from error


def docker_exists(docker: str, kind: str, name: str) -> bool:
    try:
        result = subprocess.run([docker, kind, "inspect", name], check=False, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=30)
        if result.returncode == 0:
            return True
        message = result.stderr.decode("utf-8", "replace").lower()
        if "no such" in message or "not found" in message:
            return False
        raise fail("Docker inventory query failed")
    except (OSError, subprocess.TimeoutExpired) as error:
        raise fail("Docker inventory is unavailable") from error


def network_subnet(info: dict[str, Any]) -> str:
    ipam = info.get("IPAM")
    if not isinstance(ipam, dict):
        raise fail("tenant network IPAM inventory is missing")
    configs = ipam.get("Config", [])
    if not isinstance(configs, list):
        raise fail("tenant network IPAM inventory is invalid")
    subnets: list[str] = []
    for item in configs:
        if not isinstance(item, dict) or not isinstance(item.get("Subnet"), str):
            continue
        try:
            subnet = ipaddress.ip_network(item["Subnet"], strict=True)
        except ValueError:
            continue
        if subnet.version == 4:
            subnets.append(str(subnet))
    if len(set(subnets)) != 1:
        raise fail("tenant network must have exactly one IPv4 subnet")
    return subnets[0]


def ensure_network(docker: str, name: str, tenant_id: str, purpose: str, apply: bool) -> None:
    if purpose not in {"ingress", "model", "sandbox"}:
        raise fail("unsupported tenant network purpose")
    # The owner sandbox uses a private overlay with direct outbound access.
    # There is no shared egress proxy or second tenant network.
    expected_internal = purpose == "ingress"
    if docker_exists(docker, "network", name):
        info = docker_json(docker, ["network", "inspect", name])[0]
        if info.get("Driver") != "overlay" or info.get("Scope") != "swarm":
            raise fail(f"Tenant network has unexpected type: {name}")
        options = info.get("Options") or {}
        labels = info.get("Labels") or {}
        if (labels.get("ai-stand.openclaw-tenant") != "true"
                or labels.get("ai-stand.openclaw-tenant-id") != tenant_id
                or labels.get("ai-stand.openclaw-network-purpose") != purpose
                or info.get("Internal") is not expected_internal
                or info.get("Attachable") is not False
                or info.get("EnableIPv6") is not False
                or not isinstance(options, dict)
                or str(options.get("encrypted", "")).lower() != "true"):
            raise fail(f"Tenant network is owned by another component: {name}")
        network_subnet(info)
        return
    if not apply:
        return
    raise fail(f"personal network is not ready; its owner reconciler must create it: {name}")


def require_managed_service(docker: str, service: str, marker: str) -> None:
    if not docker_exists(docker, "service", service):
        raise fail(f"required shared service is missing: {service}")
    spec = docker_json(docker, ["service", "inspect", service])[0]
    labels = spec.get("Spec", {}).get("Labels") or {}
    if labels.get(marker) != "true":
        raise fail(f"required shared service is not marked as an ai-stand-owned tenant endpoint: {service}")


def create_secret(docker: str, name: str, value: str, tenant_id: str, kind: str, apply: bool) -> None:
    if not re.fullmatch(r"ai-[a-z0-9-]{1,52}-[0-9a-f]{24}-[0-9a-f]{16}", name):
        raise fail("managed tenant Secret name is invalid")
    if not re.fullmatch(r"[0-9a-f]{24}", tenant_id) or not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", kind):
        raise fail("managed tenant Secret metadata is invalid")
    fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    if not name.endswith(f"-{tenant_id}-{fingerprint}"):
        raise fail("managed tenant Secret name does not match its content fingerprint")
    if docker_exists(docker, "secret", name):
        info = docker_json(docker, ["secret", "inspect", name])[0]
        labels = info.get("Spec", {}).get("Labels") or {}
        managed = (labels.get("ai-stand.openclaw-managed") == "true"
                   and labels.get("ai-stand.openclaw-secret-kind") == kind
                   and labels.get("ai-stand.openclaw-tenant-id") == tenant_id
                   and labels.get("ai-stand.openclaw-secret-fingerprint") == fingerprint)
        legacy_telegram = (kind == "telegram" and labels.get("ai-stand.openclaw-telegram") == "true"
                           and labels.get("ai-stand.openclaw-tenant-id") == tenant_id
                           and labels.get("ai-stand.openclaw-token-fingerprint") == fingerprint)
        if not (managed or legacy_telegram):
            raise fail("tenant Secret name is occupied by an unmanaged Docker Secret")
        return
    if not apply:
        return
    try:
        subprocess.run([docker, "secret", "create", "--label", "ai-stand.openclaw-managed=true",
                        "--label", f"ai-stand.openclaw-secret-kind={kind}",
                        "--label", f"ai-stand.openclaw-tenant-id={tenant_id}",
                        "--label", f"ai-stand.openclaw-secret-fingerprint={fingerprint}",
                        name, "-"], input=value.encode("ascii"),
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise fail("could not create a managed tenant Docker Secret") from error


def active_service(docker: str, service: str) -> bool:
    try:
        rows = docker_json(docker, ["service", "ps", "--no-trunc", "--filter", "desired-state=running",
                                    "--format", "{{.CurrentState}}", service], allow_text=True)
    except ReconcileError:
        return False
    return any(line.strip().startswith("Running") for line in str(rows).splitlines())


def single_replica_ready(docker: str, service: str) -> bool:
    """A tenant route is ready only for one desired and one running task."""
    try:
        info = docker_json(docker, ["service", "inspect", service])[0]
        replicated = info.get("Spec", {}).get("Mode", {}).get("Replicated")
        if not isinstance(replicated, dict) or replicated.get("Replicas") != 1:
            return False
        rows = docker_json(docker, ["service", "ps", "--no-trunc", "--filter", "desired-state=running",
                                    "--format", "{{.CurrentState}}", service], allow_text=True)
    except (ReconcileError, IndexError, AttributeError):
        return False
    states = [line.strip() for line in str(rows).splitlines() if line.strip()]
    return len(states) == 1 and states[0].startswith("Running")


def owner_gateway_task(docker: str, service_name: str, tenant_id: str,
                       transition_model: str | None = None,
                       source_model: str | None = None, *,
                       expected_chat_model: str | None = None,
                       expected_transition_model: str | None = None) -> dict[str, str]:
    """Return a running owner Gateway task only when its Swarm identity matches."""
    rows = docker_json(docker, ["service", "inspect", service_name])
    if not isinstance(rows, list) or len(rows) != 1:
        raise fail("owner Gateway inventory is unavailable")
    service = rows[0]
    spec = service.get("Spec") or {}
    labels = spec.get("Labels") or {}
    service_id = service.get("ID")
    if (spec.get("Name") != service_name or labels.get("ai-stand.openclaw-tenant") != tenant_id
            or not isinstance(service_id, str) or not re.fullmatch(r"[a-z0-9]{25}", service_id)
            or (spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != 1):
        raise fail("owner Gateway service identity is not uniquely managed")
    expected_task_environment = None
    if transition_model is not None or expected_chat_model is not None or expected_transition_model is not None:
        container_spec = ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {})
        env = {}
        for pair in container_spec.get("Env") or []:
            if isinstance(pair, str) and "=" in pair:
                key, value = pair.split("=", 1)
                if key in env:
                    raise fail("owner Gateway service has duplicate environment fields")
                env[key] = value
        try:
            allowed = json.loads(env.get("OPENCLAW_ALLOWED_MODELS", ""))
            providers = json.loads(env.get("OPENCLAW_PROVIDER_MODELS", ""))
        except json.JSONDecodeError as error:
            raise fail("owner Gateway transition model inventory is invalid") from error
        expected_chat = expected_chat_model if expected_chat_model is not None else source_model
        expected_transition = (expected_transition_model if expected_transition_model is not None
                               else transition_model or "")
        if (not isinstance(expected_chat, str) or not expected_chat
                or env.get("OPENCLAW_CHAT_MODEL_ID") != expected_chat
                or env.get("OPENCLAW_CHAT_TRANSITION_MODEL_ID", "") != expected_transition):
            raise fail("owner Gateway chat default differs from its expected model")
        if transition_model is not None and (
                not isinstance(allowed, list) or transition_model not in allowed
                or expected_chat not in allowed
                or not isinstance(providers, list) or transition_model not in providers
                or expected_chat not in providers):
            raise fail("owner Gateway is not configured for the candidate model")
        expected_task_environment = {key: env.get(key) for key in (
            "OPENCLAW_CHAT_MODEL_ID", "OPENCLAW_CHAT_TRANSITION_MODEL_ID",
            "OPENCLAW_ALLOWED_MODELS", "OPENCLAW_PROVIDER_MODELS")}
    task_ids = docker_json(docker, ["service", "ps", "--no-trunc", "--quiet", "--filter",
                                    "desired-state=running", service_id], allow_text=True).split()
    if len(task_ids) != 1 or not re.fullmatch(r"[a-z0-9]{25}", task_ids[0]):
        raise fail("owner Gateway does not have exactly one desired running task")
    task_rows = docker_json(docker, ["inspect", "--type", "task", task_ids[0]])
    if not isinstance(task_rows, list) or len(task_rows) != 1:
        raise fail("owner Gateway task cannot be inspected")
    task = task_rows[0]
    if expected_task_environment is not None:
        task_spec = (task.get("Spec") or {}).get("ContainerSpec") or {}
        task_env = {}
        for pair in task_spec.get("Env") or []:
            if isinstance(pair, str) and "=" in pair:
                key, value = pair.split("=", 1)
                if key in expected_task_environment:
                    if key in task_env:
                        raise fail("owner Gateway task has duplicate chat model fields")
                    task_env[key] = value
        if task_env != expected_task_environment:
            raise fail("owner Gateway running task chat default differs from its service")
    state = (task.get("Status") or {}).get("State")
    container_id = ((task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID")
    if (task.get("ID") != task_ids[0] or task.get("ServiceID") != service_id
            or task.get("DesiredState") != "running" or state != "running"
            or not isinstance(container_id, str) or not re.fullmatch(r"[a-f0-9]{64}", container_id)):
        raise fail("owner Gateway task is not running with its expected service")
    container_rows = docker_json(docker, ["inspect", "--type", "container", container_id])
    if not isinstance(container_rows, list) or len(container_rows) != 1:
        raise fail("owner Gateway container cannot be inspected")
    container = container_rows[0]
    container_labels = (container.get("Config") or {}).get("Labels") or {}
    if (container.get("Id") != container_id or (container.get("State") or {}).get("Running") is not True
            or container_labels.get("com.docker.swarm.service.id") != service_id
            or container_labels.get("com.docker.swarm.task.id") != task_ids[0]):
        raise fail("owner Gateway container identity differs from its running task")
    return {"serviceName": service_name, "serviceId": service_id, "taskId": task_ids[0],
            "containerId": container_id}


def probe_owner_gateway(docker: str, service_name: str, tenant_id: str, source_model: str,
                        transition_model: str, session_id: str, expected_text: str,
                        candidate_generation: str) -> dict[str, str]:
    """Run one no-delivery Gateway turn and bind it to the owner and candidate task."""
    if (not re.fullmatch(r"[0-9a-f]{24}", tenant_id)
            or not re.fullmatch(r"migration/chat-[0-9a-f]{24}", transition_model)
            or not re.fullmatch(r"ai-stand-cutover-[0-9a-f]{24}-[0-9a-f]{12}", session_id)
            or not re.fullmatch(r"[0-9a-f]{64}", candidate_generation)
            or session_id != f"ai-stand-cutover-{tenant_id}-{candidate_generation[:12]}"
            or expected_text != f"ai-stand-candidate-{candidate_generation[:12]}-ok"):
        raise fail("owner Gateway probe binding is invalid")
    before = owner_gateway_task(docker, service_name, tenant_id, transition_model, source_model)
    command = [docker, "exec", before["containerId"], "openclaw", "agent", "--agent", "main",
               "--session-id", session_id, "--model", f"agentgateway/{transition_model}",
               "--message", f"Infrastructure connectivity check. Reply with exactly: {expected_text}",
               "--timeout", "45", "--json"]
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=55, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise fail("owner Gateway candidate probe result is unknown") from error
    if result.returncode != 0 or len(result.stdout) > 1024 * 1024:
        raise fail("owner Gateway candidate probe did not complete")
    try:
        response = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise fail("owner Gateway candidate probe returned invalid JSON") from error
    if not isinstance(response, dict):
        raise fail("owner Gateway candidate probe returned an invalid envelope")
    final = response.get("final")
    if not isinstance(final, str):
        payloads = response.get("payloads")
        final = payloads[0].get("text") if isinstance(payloads, list) and payloads \
            and isinstance(payloads[0], dict) else None
    if (response.get("ok") is not True or response.get("status") != "ok"
            or response.get("model") not in {transition_model, f"agentgateway/{transition_model}"}
            or response.get("provider") != "agentgateway"
            or not isinstance(final, str) or final.strip() != expected_text):
        raise fail("owner Gateway did not complete the exact candidate model probe")
    after = owner_gateway_task(docker, service_name, tenant_id, transition_model, source_model)
    if any(before[key] != after[key] for key in ("serviceId", "taskId", "containerId")):
        raise fail("owner Gateway task changed during the candidate probe")
    return {key: before[key] for key in ("serviceName", "serviceId", "taskId")}


def probe_owner_gateway_default(docker: str, service_name: str, tenant_id: str, source_model: str,
                                session_id: str, expected_text: str, source_generation: str) -> dict[str, str]:
    """Verify the restored source through the Gateway's actual configured default.

    This intentionally omits ``--model``: a successful explicit-model request
    would not prove that the owner's restored default is the source model.
    """
    if (not re.fullmatch(r"[0-9a-f]{24}", tenant_id)
            or not isinstance(source_model, str) or not source_model
            or not re.fullmatch(r"ai-stand-rollback-[0-9a-f]{24}-[0-9a-f]{12}", session_id)
            or session_id != f"ai-stand-rollback-{tenant_id}-{source_generation[:12]}"
            or not re.fullmatch(r"[0-9a-f]{64}", source_generation)
            or expected_text != f"ai-stand-rollback-{source_generation[:12]}-ok"):
        raise fail("owner Gateway source-default probe binding is invalid")
    before = owner_gateway_task(docker, service_name, tenant_id,
                                expected_chat_model=source_model, expected_transition_model="")
    command = [docker, "exec", before["containerId"], "openclaw", "agent", "--agent", "main",
               "--session-id", session_id,
               "--message", f"Infrastructure connectivity check. Reply with exactly: {expected_text}",
               "--timeout", "45", "--json"]
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=55, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise fail("owner Gateway source-default probe result is unknown") from error
    if result.returncode != 0 or len(result.stdout) > 1024 * 1024:
        raise fail("owner Gateway source-default probe did not complete")
    try:
        response = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise fail("owner Gateway source-default probe returned invalid JSON") from error
    final = response.get("final") if isinstance(response, dict) else None
    if not isinstance(final, str) and isinstance(response, dict):
        payloads = response.get("payloads")
        final = payloads[0].get("text") if isinstance(payloads, list) and payloads \
            and isinstance(payloads[0], dict) else None
    if (not isinstance(response, dict) or response.get("ok") is not True or response.get("status") != "ok"
            or response.get("model") not in {source_model, f"agentgateway/{source_model}"}
            or response.get("provider") != "agentgateway"
            or not isinstance(final, str) or final.strip() != expected_text):
        raise fail("owner Gateway did not complete the restored source-default probe")
    after = owner_gateway_task(docker, service_name, tenant_id,
                              expected_chat_model=source_model, expected_transition_model="")
    if any(before[key] != after[key] for key in ("serviceId", "taskId", "containerId")):
        raise fail("owner Gateway task changed during the source-default probe")
    return {"serviceName": before["serviceName"], "serviceId": before["serviceId"],
            "taskId": before["taskId"], "sessionId": session_id,
            "sourceModel": source_model, "sourceGeneration": source_generation,
            "responseSha256": hashlib.sha256(result.stdout).hexdigest(),
            "verifiedAt": int(time.time())}


def route_map(tenants: dict[str, dict[str, Any]], ready: set[str], lease_until: int) -> bytes:
    gateway = [f"# ai-stand-route-lease-until: {lease_until}",
               "map $authentik_uid $openclaw_tenant_gateway {", '    default "127.0.0.1:18081";']
    status = ["map $authentik_uid $openclaw_tenant_status {", "    default 403;"]
    for tenant_id, tenant in sorted(tenants.items()):
        authentik_uid = tenant["authentikUid"]
        destination = f"gateway-{tenant_id}:18789" if tenant_id in ready else "127.0.0.1:18083"
        gateway.append(f'    "{authentik_uid}" "{destination}";')
        status.append(f'    "{authentik_uid}" {200 if tenant_id in ready else 503};')
    gateway.append("}")
    status.append("}")
    return ("\n".join(gateway + [""] + status) + "\n").encode()


def service_is_managed_tenant(docker: str, service: str, tenant_id: str) -> bool:
    if not docker_exists(docker, "service", service):
        return False
    spec = docker_json(docker, ["service", "inspect", service])[0]
    labels = spec.get("Spec", {}).get("Labels") or {}
    return labels.get("ai-stand.openclaw-tenant") == tenant_id


def tenant_fingerprint(tenant: dict[str, Any], settings: dict[str, Any]) -> str:
    gateway = settings["gateway"]
    value = {
        "tenant": {key: tenant[key] for key in (
            "subject", "authentikUid", "username", "profile", "enabledAgents", "agentSelectionState",
            "allowedModels", "providerModels", "providerModelMetadata", "modelSelectionState",
            "ingressNetworkName", "modelNetworkName",
            "sandboxNetworkName", "sandboxServiceKey", "trustedProxyCidr", "sshKeyAvailable",
            "sshKeyFingerprint", "modelAccessKeyFingerprint", "telegram"
        )},
        "chatTransition": {key: tenant[key] for key in (
            "chatModelId", "chatTransitionModelId", "chatModelSource", "chatContextLength", "maxTokens",
            "openclawAllowedModels", "openclawProviderModels", "openclawProviderModelMetadata",
        ) if key in tenant},
        "gateway": {key: gateway.get(key) for key in (
            "image", "imageId", "sandboxImage", "sandboxImageId", "modelAccessAuthorizerImage", "chatModelId", "chatModelSource", "chatContextLength", "maxTokens",
            "embeddingModelId", "embeddingDimensions", "lancedbEnabled", "readonlyMcpEnabled",
            "webdavMcpEnabled", "readonlyMcpBaseUrl", "readonlyMcpPathPrefix",
            "coderMcpEnabled", "coderMcpUrl", "providerTimeoutSeconds",
        )},
        "publicOrigin": settings["publicOrigin"],
    }
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def remove_unassigned_service(docker: str, service: str, tenant_id: str) -> None:
    if not docker_exists(docker, "service", service):
        return
    if not service_is_managed_tenant(docker, service, tenant_id):
        raise fail("stale Gateway service does not carry its expected owner label")
    try:
        subprocess.run([docker, "service", "rm", service], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, timeout=120)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise fail("could not withdraw an ineligible tenant Gateway") from error


def remove_unassigned_sandbox(docker: str, service: str, tenant_id: str) -> None:
    if not docker_exists(docker, "service", service):
        return
    info = docker_json(docker, ["service", "inspect", service])[0]
    labels = info.get("Spec", {}).get("Labels") or {}
    if labels.get("ai-stand.openclaw-sandbox") != tenant_id:
        raise fail("stale SSH sandbox does not carry its expected owner label")
    try:
        subprocess.run([docker, "service", "rm", service], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, timeout=120)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise fail("could not withdraw an ineligible tenant SSH sandbox") from error


def secret_is_used(docker: str, secret_id: str) -> bool:
    services = docker_json(docker, ["service", "ls", "--format", "{{.Name}}"], allow_text=True)
    for service in str(services).splitlines():
        service = service.strip()
        if not service:
            continue
        spec = docker_json(docker, ["service", "inspect", service])[0]
        refs = spec.get("Spec", {}).get("TaskTemplate", {}).get("ContainerSpec", {}).get("Secrets", [])
        if any(isinstance(item, dict) and secret_id in (item.get("SecretID"), item.get("SecretName")) for item in refs):
            return True
    return False


def cleanup_old_secrets(docker: str, wanted: set[str]) -> None:
    names = docker_json(docker, ["secret", "ls", "--format", "{{.Name}}"], allow_text=True)
    for name in str(names).splitlines():
        name = name.strip()
        if name in wanted or not name.startswith(("ai-stand-openclaw-telegram-", "ai-oc-model-", "ai-oc-sb-client-",
                                                  "ai-oc-sb-host-", "ai-oc-sb-auth-")):
            continue
        info = docker_json(docker, ["secret", "inspect", name])[0]
        labels = info.get("Spec", {}).get("Labels") or {}
        managed = labels.get("ai-stand.openclaw-managed") == "true"
        legacy_telegram = labels.get("ai-stand.openclaw-telegram") == "true"
        if not (managed or legacy_telegram):
            continue
        secret_id = info.get("ID")
        if isinstance(secret_id, str) and secret_is_used(docker, secret_id):
            continue
        try:
            subprocess.run([docker, "secret", "rm", name], check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=30)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            # A still-attached secret remains protected; the next reconcile will retry.
            continue


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--model-state", type=Path,
                        help="protected llama.cpp model state; active bundle is the chat model source")
    parser.add_argument("--chat-candidate", type=Path,
                        help="fresh owner-bound chat candidate lease received from llama-cpp-reconcile")
    parser.add_argument("--chat-source-snapshot", type=Path,
                        help="protected ai02 preimage captured before candidate tenant reconciliation")
    parser.add_argument("--plan", action="store_true", help="read Authentik and print a secret-free plan")
    parser.add_argument("--apply", action="store_true", help="reconcile Swarm services and generated route map")
    parser.add_argument("--docker", default=shutil.which("docker") or "/usr/bin/docker")
    args = parser.parse_args()
    if args.plan == args.apply:
        parser.error("choose exactly one of --plan or --apply")
    if ((args.model_state is not None and not args.model_state.is_absolute())
            or (args.chat_candidate is not None and not args.chat_candidate.is_absolute())
            or (args.chat_source_snapshot is not None and not args.chat_source_snapshot.is_absolute())
            or ((args.chat_candidate is None) != (args.chat_source_snapshot is None))
            or (args.chat_candidate is not None and args.model_state is None)):
        parser.error("model state and candidate/snapshot paths must be absolute; candidate and snapshot are paired")
    owner_guard = None
    locked_manifest = None
    owner_permit_nonce = os.environ.get("OPENCLAW_OWNER_WRITE_PERMIT_NONCE") or None
    if owner_permit_nonce is not None and not re.fullmatch(r"[a-f0-9]{24}", owner_permit_nonce):
        parser.error("owner write permit nonce is invalid")
    try:
        if args.apply:
            initial_settings = read_config(args.config)
            locked_manifest = absolute_path(initial_settings["storage"]["manifest"], "storage.manifest")
            ensure_root_directory(locked_manifest.parent, mode=0o700)
            guard = owner_write_lock(locked_manifest, permit_nonce=owner_permit_nonce)
            guard.__enter__()
            owner_guard = guard
        settings = read_config(args.config)
        if (args.apply and absolute_path(settings["storage"]["manifest"], "storage.manifest")
                != locked_manifest):
            raise fail("tenant manifest path changed while acquiring the owner write fence")
        validate_gitea_known_hosts(settings)
        authentik = Authentik(settings)
        ai_group_pk, users = authentik.group_members(settings.get("group", "ai-users"))
        installation_attributes = authentik.service_account_attributes("ai-stand")
        old_manifest = previous_manifest(absolute_path(settings["storage"]["manifest"], "storage.manifest"))
        active_model_bundle = None
        model_inputs = None
        chat_candidate = None
        if args.model_state is not None:
            try:
                settings, active_model_bundle, model_inputs = resolve_active_chat_model(settings, args.model_state)
                if args.chat_candidate is not None:
                    chat_candidate = load_chat_candidate(args.chat_candidate, args.model_state,
                                                         active_model_bundle, model_inputs)
                    model_catalog = Path(__file__).resolve().parents[3] / "reconciles" / "llama-cpp" / "model-catalog"
                    if str(model_catalog) not in sys.path:
                        sys.path.insert(0, str(model_catalog))
                    from chat_source_snapshot import verify_current_preimage
                    from chat_transition import transition_key
                    if owner_permit_nonce is None:
                        raise fail("chat candidate reconcile requires the pre-mutation owner permit")
                    from desired import read_protected_json as read_model_json
                    source_snapshot = read_model_json(args.chat_source_snapshot)
                    candidate_lease = read_model_json(args.chat_candidate)
                    require_chat_candidate_write_permit(
                        locked_manifest, nonce=owner_permit_nonce,
                        transition_key=transition_key(chat_candidate),
                        source_snapshot_sha256=hashlib.sha256(json.dumps(
                            source_snapshot, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True).encode("ascii")).hexdigest(),
                        candidate_lease_sha256=hashlib.sha256(json.dumps(
                            candidate_lease, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True).encode("ascii")).hexdigest())
                    verify_current_preimage(args.chat_source_snapshot, chat_candidate, docker_cli=args.docker)
            except (OSError, ValueError, KeyError, TypeError) as error:
                raise fail("protected active model or chat candidate is not verified") from error
        # The bootstrap profile can retain an older model ID. Validate the
        # installation policy against the authoritative active runtime instead.
        settings, openclaw_features, agent_catalog, last_openclaw_block, settings_restricted = resolved_openclaw_settings(
            settings, installation_attributes, old_manifest, ai_group_pk)
        provider_models, provider_model_metadata = read_model_catalog_details(settings)
        local_models, local_metadata, local_ready_expires_at = ready_secondary_models(settings["gateway"]["chatModelId"])
        if chat_candidate is not None:
            candidate_model = chat_candidate["candidate"]
            candidate_id = candidate_model["id"]
            if candidate_id in provider_models:
                raise fail("chat candidate model ID conflicts with another provider")
            if candidate_id not in local_models:
                local_models = sorted([*local_models, candidate_id])
            local_metadata[candidate_id] = {
                "contextWindow": candidate_model["contextWindow"],
                "maxTokens": candidate_model["maxTokens"],
                "reasoning": candidate_model["reasoning"],
            }
        if set(local_models) & set(provider_models):
            raise fail("ready local model ID conflicts with the external catalog")
        provider_models = sorted([*provider_models, *local_models])
        provider_model_metadata.update(local_metadata)
        issuer = settings["issuer"]
        local_id = settings["gateway"]["chatModelId"]
        model_policy, policy_restricted = resolved_model_policy(installation_attributes, settings, provider_models, old_manifest, ai_group_pk)
        memberships = model_policy_memberships(authentik, model_policy, users)
        git_key_catalog_root = absolute_path(settings["storage"]["gitKeyCatalogRoot"], "storage.gitKeyCatalogRoot")
        data_root = absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot")
        topology = settings["topology"]
        tenants: dict[str, dict[str, Any]] = {}
        secret_values: dict[str, str] = {}
        secret_kinds: dict[str, tuple[str, str]] = {}
        secret_names: dict[str, str] = {}
        tenant_model_tokens: dict[str, str] = {}
        model_access_permissions: dict[str, dict[str, Any]] = {}
        model_access_subjects: dict[str, dict[str, Any]] = {}
        tenant_users: dict[str, dict[str, Any]] = {}
        tenant_memberships: dict[str, list[str]] = {}
        for subject_key, user in sorted(users.items()):
            subject = str(user["uuid"])
            tenant_id = identity_hash(issuer, subject)
            old = old_manifest["tenants"].get(tenant_id, {})
            # Loss of the default model closes this owner's runtime only;
            # other tenants must continue receiving fresh route leases.
            if not tenant_has_default_model(model_policy, user, memberships[subject_key], local_id):
                continue
            if policy_restricted or settings_restricted:
                # Do not admit newly appearing tenants, nor retain a tenant if
                # its previous owner binding or current default grant is lost.
                old_models = old.get("allowedModels", []) if isinstance(old, dict) else []
                previous_matches = (isinstance(old, dict) and old_manifest.get("issuer") == issuer
                    and str(old_manifest.get("aiUsersGroupPk")) == str(ai_group_pk)
                    and isinstance(old.get("subject"), str) and old["subject"].lower() == subject.lower()
                    and isinstance(old.get("authentikUid"), str)
                    and old["authentikUid"].lower() == str(user.get("uid", "")).lower()
                    and isinstance(old_models, list) and "local-qwen" in old_models)
                if not previous_matches:
                    continue
            # Every user starts with Main + installation-local Qwen. Optional
            # CLI agents and external models are controlled by that user's
            # Authentik attributes and the installation service catalog.
            profile = "local"
            enabled_agents, agent_state = user_agents(user, agent_catalog)
            if settings_restricted:
                prior_agents = old.get("enabledAgents", [])
                if not isinstance(prior_agents, list) or "main" not in prior_agents:
                    continue
                enabled_agents = [agent for agent in enabled_agents if agent in prior_agents]
                agent_state = "restricted"
            allowed_models, selected_provider_models, model_state = permitted_user_models(
                user, provider_models, settings, model_policy, memberships[subject_key], old_manifest, ai_group_pk,
                restrict_to_previous=policy_restricted or settings_restricted,
            )
            gateway_models, jwt_models = model_access_grants(
                settings, model_policy, user, memberships[subject_key], selected_provider_models,
                restrict_to_previous=policy_restricted or settings_restricted)
            model_access_subjects[tenant_id] = {"models": jwt_models}
            if settings_restricted:
                # A broken installation block may revoke an existing channel,
                # but cannot enable a bot or substitute its credentials.
                prior = old.get("telegram", {})
                if not isinstance(prior, dict):
                    prior = {}
                try:
                    requested = component_block(user.get("attributes") or {}, "openclaw", "user").get("telegram")
                except ReconcileError:
                    requested = None
                token = requested.get("bot_token") if isinstance(requested, dict) else None
                old_fp = prior.get("tokenFingerprint")
                fingerprint = hashlib.sha256(token.strip().encode()).hexdigest() if isinstance(token, str) and token.strip() else ""
                current = (user_telegram(user, enabled_agents, old) if fingerprint and fingerprint == old_fp
                           else {"enabled": False})
                telegram = ({**prior, "enabled": True, "state": "policy-restricted"}
                            if openclaw_features["telegram"] and prior.get("enabled") is True
                            and current.get("enabled") is True and current.get("senderId") == prior.get("senderId")
                            and current.get("groups") == prior.get("groups")
                            and previous_telegram_matches_agents(prior, enabled_agents)
                            else {"enabled": False, "state": "policy-restricted"})
            else:
                telegram = (user_telegram(user, enabled_agents, old) if openclaw_features["telegram"]
                            else {"enabled": False, "state": "disabled-by-installation"})
            if telegram.get("state") == "invalid-preserved":
                previous_telegram = telegram.get("previous", {})
                if (previous_telegram.get("secretName")
                        and previous_telegram_matches_agents(previous_telegram, enabled_agents)):
                    telegram = {**previous_telegram, "enabled": True, "state": "invalid-preserved"}
                else:
                    telegram = {"enabled": False, "state": "invalid-agent-topic-map"}
            if telegram.get("enabled") and telegram.get("tokenValue"):
                digest = telegram["tokenFingerprint"][:16]
                prefix = settings["gateway"]["telegramSecretPrefix"]
                if not re.fullmatch(r"ai-stand-openclaw-telegram", prefix):
                    raise fail("gateway.telegramSecretPrefix must use the managed OpenClaw prefix")
                secret_name = f"{prefix}-{tenant_id}-{digest}"
                secret_values[secret_name] = telegram.pop("tokenValue")
                secret_kinds[secret_name] = (tenant_id, "telegram")
                telegram["secretName"] = secret_name
            elif telegram.get("enabled") and telegram.get("secretName"):
                secret_name = telegram["secretName"]
                if not re.fullmatch(rf"{re.escape(settings['gateway']['telegramSecretPrefix'])}-{tenant_id}-[0-9a-f]{{16}}", secret_name):
                    raise fail("previous Telegram Secret name is invalid")
                if not docker_exists(args.docker, "secret", secret_name):
                    telegram = {"enabled": False, "state": "secret-missing"}
            elif telegram.get("state") == "invalid-preserved":
                telegram = {"enabled": False, "state": "invalid"}
            if telegram.get("enabled") and telegram.get("secretName"):
                secret_names[tenant_id] = telegram["secretName"]
            username = str(user["username"])
            ingress_network_name = f"ai-oi-{tenant_id}"
            model_network_name = f"ai-om-{tenant_id}"
            sandbox_network_name = f"ai-os-{tenant_id}"
            service_key = f"gateway-{tenant_id}"
            sandbox_service_key = f"sandbox-{tenant_id}"
            git_identity = (prepare_openclaw_gitea_key(data_root / f"tenant-{tenant_id}" / "gateway",
                                                       git_key_catalog_root, tenant_id, subject, username, False)
                            if openclaw_features["gitea_ssh"] else None)
            ssh_available = git_identity is not None
            tenant = {
                "subject": subject,
                "authentikUid": str(user["uid"]).lower(),
                "username": username,
                "profile": profile,
                "enabledAgents": enabled_agents,
                "agentSelectionState": agent_state,
                "allowedModels": allowed_models,
                "providerModels": selected_provider_models,
                "modelAccessModels": gateway_models,
                "providerModelMetadata": [
                    {"id": model_id, **provider_model_metadata[model_id]}
                    for model_id in selected_provider_models if model_id in provider_model_metadata
                ],
                "modelSelectionState": model_state,
                "ingressNetworkName": ingress_network_name,
                "modelNetworkName": model_network_name,
                "sandboxNetworkName": sandbox_network_name,
                "serviceKey": service_key,
                "embeddingTransition": embedding_transition_state(
                    absolute_path(settings["storage"]["manifest"], "storage.manifest"), issuer, subject,
                    str(user["uid"]), tenant_id, f"{topology['tenantStack']}_{service_key}"),
                "sandboxServiceKey": sandbox_service_key,
                "trustedProxyCidr": "",
                "sshKeyAvailable": ssh_available,
                "sshKeyFingerprint": git_identity["fingerprint"] if ssh_available else "",
                "modelAccessKeyFingerprint": "",
                "telegram": {key: value for key, value in telegram.items() if key != "tokenValue"},
            }
            tenants[tenant_id] = tenant
            tenant_users[tenant_id] = user
            tenant_memberships[tenant_id] = memberships[subject_key]
            if telegram.get("enabled") and telegram.get("secretName"):
                secret_names[tenant_id] = telegram["secretName"]

        chat_transition_plans: dict[str, dict[str, Any]] = {}
        chat_transition_status = "not-requested"
        if chat_candidate is not None:
            chat_transition_status = "pending-owner-grants-or-current-gateways"
            if tenants and model_policy is not None and not policy_restricted and not settings_restricted:
                try:
                    for tenant_id, tenant in tenants.items():
                        user = tenant_users[tenant_id]
                        chat_transition_plans[tenant_id] = plan_owner_chat_transition(
                            settings, model_policy, user, tenant_memberships[tenant_id], old_manifest,
                            ai_group_pk, chat_candidate, int(time.time()))
                except (ReconcileError, KeyError, TypeError):
                    chat_transition_plans.clear()
                else:
                    chat_transition_status = "ready-for-owner-rollout"
            elif not tenants:
                chat_transition_status = "pending-no-active-owners"

        # This installation is recreated cleanly before publication. There is
        # no automatic legacy state migration, and the old shared Gateway must
        # not run beside a personal Gateway.
        if args.apply and active_service(args.docker, topology["legacyOpenClawService"]):
            raise fail("legacy shared OpenClaw Gateway must be stopped before personal tenant admission")

        if args.plan:
            # Validate existing matching names without creating any Docker
            # resource. Networks that do not yet exist are described as work.
            for tenant_id, tenant in tenants.items():
                ensure_network(args.docker, tenant["ingressNetworkName"], tenant_id, "ingress", False)
                ensure_network(args.docker, tenant["modelNetworkName"], tenant_id, "model", False)
                ensure_network(args.docker, tenant["sandboxNetworkName"], tenant_id, "sandbox", False)
            print(json.dumps({
                "eligibleUsers": len(tenants),
                "profiles": {"local": len(tenants)},
                "enabledOptionalAgents": sum(sum(agent != "main" for agent in item["enabledAgents"])
                                              for item in tenants.values()),
                "modelSelections": sum(len(item["allowedModels"]) for item in tenants.values()),
                "telegramEnabled": sum(bool(item["telegram"].get("enabled")) for item in tenants.values()),
                "legacyStateMigration": False,
                "tenantStack": topology["tenantStack"],
                "gatewayPortsPublished": False,
                "sandboxServices": len(tenants),
                "sandboxBackend": "ssh",
                "chatTransition": chat_transition_status,
                "actions": ["validate owner storage", "create encrypted tenant networks", "deploy owner Gateways",
                            "deploy owner SSH sandboxes", "publish expiring verified-identity routes"],
            }, sort_keys=True))
            return 0

        transition_journal_path = None
        transition_journal = None
        transition_pending_owner = None
        transition_probe_owner = None
        transition_original_access: dict[str, list[str]] = {}
        transition_candidate_active = False
        if chat_candidate is not None and chat_transition_plans:
            try:
                from chat_transition import ensure_journal, update_owner
                transition_journal_path, transition_journal = ensure_journal(
                    args.model_state, chat_candidate, set(tenants), topology["tenantStack"])
                if transition_journal["phase"] not in {"blocked", "failed", "promoted"}:
                    temporary_id = chat_candidate["temporaryModelId"]
                    for owner, record in list(transition_journal["owners"].items()):
                        if record.get("state") not in {"verified", "probing"} or owner not in tenants:
                            continue
                        service = f"{topology['tenantStack']}_{tenants[owner]['serviceKey']}"
                        try:
                            current = owner_gateway_task(args.docker, service, owner, temporary_id,
                                                        chat_candidate["source"]["id"])
                            if (current["serviceId"] != record["serviceId"]
                                    or current["taskId"] != record["taskId"]):
                                transition_journal = update_owner(transition_journal_path, owner,
                                                                  {"state": "pending"})
                            elif record.get("state") == "verified":
                                tenant, user = tenants[owner], tenant_users[owner]
                                evidence = chat_owner_admission_evidence(
                                    owner, settings["issuer"], tenant, user, tenant_memberships[owner],
                                    model_policy, chat_transition_plans[owner], ai_group_pk, int(time.time()))
                                transition_journal = update_owner(transition_journal_path, owner, {
                                    "state": "verified", "serviceName": record["serviceName"],
                                    "serviceId": record["serviceId"], "taskId": record["taskId"],
                                    "sessionId": record["sessionId"], "verifiedAt": record["verifiedAt"],
                                    "admission": evidence,
                                })
                        except ReconcileError:
                            transition_journal = update_owner(transition_journal_path, owner,
                                                              {"state": "pending"})
                    from desired import read_protected_json as read_model_json
                    transition_journal = read_model_json(transition_journal_path)
                    transition_candidate_active = True
                    pending = sorted(owner for owner, record in transition_journal["owners"].items()
                                     if record.get("state") in {"pending", "probing"} and owner in tenants)
                    verified = sorted(owner for owner, record in transition_journal["owners"].items()
                                      if record.get("state") == "verified" and owner in tenants)
                    for owner in verified:
                        add_chat_candidate_to_tenant(tenants[owner], chat_transition_plans[owner], chat_candidate)
                    if transition_journal["phase"] == "ready-to-promote":
                        chat_transition_status = "ready-to-promote"
                    elif pending:
                        transition_pending_owner = pending[0]
                        tenant = tenants[transition_pending_owner]
                        plan = chat_transition_plans[transition_pending_owner]
                        transition_original_access[transition_pending_owner] = list(tenant["modelAccessModels"])
                        tenant["modelAccessModels"] = plan["gatewayModels"]
                        subject_grants = model_access_subjects[transition_pending_owner]["models"]
                        model_access_subjects[transition_pending_owner]["models"] = sorted(
                            set(subject_grants) | {chat_candidate["temporaryModelId"]})
                        chat_transition_status = "owner-candidate-route-pending"
                    else:
                        chat_transition_status = "pending-owner-inventory-refresh"
            except (OSError, ValueError, KeyError, TypeError, ReconcileError):
                transition_journal_path = None
                transition_journal = None
                transition_pending_owner = None
                transition_candidate_active = False
                chat_transition_plans.clear()
                chat_transition_status = "journal-or-owner-preflight-pending"

        # Check every external dependency and immutable image before creating a
        # network, directory or Secret. Nginx is an explicitly managed Swarm
        # service; a host process must never be treated as this endpoint.
        if not docker_exists(args.docker, "service", topology["agentgatewayService"]):
            raise fail("Agentgateway Swarm service is missing")
        require_managed_service(args.docker, topology["giteaService"], "ai-stand.gitea")
        for nginx_service in topology["nginxServices"]:
            require_managed_service(args.docker, nginx_service, "ai-stand.openclaw-ingress")
        image = docker_json(args.docker, ["image", "inspect", settings["gateway"]["image"]])[0]
        if image.get("Id") != settings["gateway"]["imageId"]:
            raise fail("OpenClaw candidate image ID differs from the protected installation pin")
        sandbox_image = docker_json(args.docker, ["image", "inspect", settings["gateway"]["sandboxImage"]])[0]
        if sandbox_image.get("Id") != settings["gateway"]["sandboxImageId"]:
            raise fail("OpenClaw SSH sandbox image ID differs from the protected installation pin")
        # Validate all pre-existing network names first. An unlabelled or
        # differently owned network blocks the whole reconciliation.
        for tenant_id, tenant in tenants.items():
            ensure_network(args.docker, tenant["ingressNetworkName"], tenant_id, "ingress", False)
            ensure_network(args.docker, tenant["modelNetworkName"], tenant_id, "model", False)
            ensure_network(args.docker, tenant["sandboxNetworkName"], tenant_id, "sandbox", False)

        compose_path = absolute_path(settings["storage"]["composeFile"], "storage.composeFile")
        manifest_path = absolute_path(settings["storage"]["manifest"], "storage.manifest")
        route_path = absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
        data_root = absolute_path(settings["storage"]["dataRoot"], "storage.dataRoot")
        for tenant_id, tenant in tenants.items():
            root = data_root / f"tenant-{tenant_id}"
            ensure_tenant_directory(root)
            ensure_tenant_directory(root / "gateway")
            if openclaw_features["gitea_ssh"]:
                git_identity = prepare_openclaw_gitea_key(
                    root / "gateway", git_key_catalog_root, tenant_id,
                    tenant["subject"], tenant["username"], True,
                )
                if git_identity is None:
                    raise fail("OpenClaw owner Git SSH identity was not created")
                tenant["sshKeyAvailable"] = True
                tenant["sshKeyFingerprint"] = git_identity["fingerprint"]
            sandbox_root = root / "sandboxes"
            ensure_tenant_directory(sandbox_root)
            for agent in ("main", "codex", "claude", "kimi", "ssh"):
                ensure_tenant_directory(sandbox_root / agent)
            for agent_id in tenant["enabledAgents"]:
                ensure_tenant_directory(sandbox_root / "ssh" / agent_id)
            native_home_root = root / "native-homes"
            ensure_tenant_directory(native_home_root)
            native_homes: dict[str, str] = {}
            for agent_id in ("codex", "claude", "kimi"):
                if agent_id in tenant["enabledAgents"]:
                    native_path = native_home_root / agent_id
                    ensure_tenant_directory(native_path)
                    native_homes[agent_id] = str(native_path)
            tenant["nativeHomes"] = native_homes
            ssh_material = prepare_sandbox_ssh_material(settings, tenant_id, tenant)
            tenant["sandboxSsh"] = ssh_material
            prior_model_fingerprint = old_manifest["tenants"].get(tenant_id, {}).get("modelAccessKeyFingerprint")
            model_token, model_digest = model_access_token(settings, tenant_id, prior_model_fingerprint)
            tenant_model_tokens[tenant_id] = model_token
            model_secret = f"ai-oc-model-{tenant_id}-{model_digest[:16]}"
            tenant["modelAccessSecret"] = model_secret
            tenant["modelAccessKeyFingerprint"] = model_digest[:16]
            secret_values[model_secret] = model_token
            secret_kinds[model_secret] = (tenant_id, "model-access")
            model_access_permissions[model_digest] = {"tenant": tenant_id, "models": tenant["modelAccessModels"]}
            for name, value, kind in (
                (ssh_material["clientSecret"], ssh_material["clientKey"], "client"),
                (ssh_material["hostSecret"], ssh_material["hostKey"], "host"),
                (ssh_material["authorizedSecret"], ssh_material["authorizedKeys"], "authorized"),
            ):
                secret_values[name] = value
                secret_kinds[name] = (tenant_id, kind)
        # OpenClaw publishes desired networks; each owning reconciler creates
        # and attaches only its own Swarm service.
        write_network_intents(absolute_path(settings["storage"]["manifest"], "storage.manifest"), tenants)
        for tenant_id, tenant in tenants.items():
            ensure_network(args.docker, tenant["ingressNetworkName"], tenant_id, "ingress", True)
            ensure_network(args.docker, tenant["modelNetworkName"], tenant_id, "model", True)
            ensure_network(args.docker, tenant["sandboxNetworkName"], tenant_id, "sandbox", True)

        # Renew after a fresh Authentik inventory. A failed owner cycle leaves
        # the lease to expire within the agreed 15-minute revocation window.
        write_model_access_snapshot(settings, model_access_permissions, model_access_subjects, local_ready_expires_at)
        revoke_model_access_tokens(settings, set(old_manifest["tenants"]) - set(tenants))

        if transition_candidate_active and transition_pending_owner is not None:
            token = tenant_model_tokens.get(transition_pending_owner, "")
            if owner_candidate_route_visible(settings["gateway"]["agentgatewayBaseUrl"], token,
                                             chat_candidate["temporaryModelId"]):
                add_chat_candidate_to_tenant(
                    tenants[transition_pending_owner], chat_transition_plans[transition_pending_owner],
                    chat_candidate)
                transition_probe_owner = transition_pending_owner
                chat_transition_status = "owner-gateway-probe-pending"
            else:
                chat_transition_status = "owner-candidate-route-pending"

        # Trust the ingress subnet only: it contains the single managed Nginx
        # service and this Gateway, while Agentgateway is on another network.
        for tenant in tenants.values():
            network = docker_json(args.docker, ["network", "inspect", tenant["ingressNetworkName"]])[0]
            tenant["trustedProxyCidr"] = network_subnet(network)

        fingerprints = {tenant_id: tenant_fingerprint(tenant, settings) for tenant_id, tenant in tenants.items()}
        previous = old_manifest["tenants"]
        initial_ready = {
            tenant_id for tenant_id, tenant in tenants.items()
            if previous.get(tenant_id, {}).get("serviceFingerprint") == fingerprints[tenant_id]
            and tenant.get("embeddingTransition", "none") == "none"
            and previous.get(tenant_id, {}).get("ready") is True
            and single_replica_ready(args.docker, f"{topology['tenantStack']}_{tenant['serviceKey']}")
            and single_replica_ready(args.docker, f"{topology['tenantStack']}_{tenant['sandboxServiceKey']}")
        }
        # Withdraw removed subjects before changing any services; a denied
        # identity is never sent to a default or another tenant's Gateway.
        lease_until = int(time.time()) + settings.get("routeLeaseSeconds", 900)
        write_route_map(route_path, route_map(tenants, initial_ready, lease_until))
        verification_plans = load_embedding_verification_plans(
            args.docker, settings, absolute_path(settings["storage"]["manifest"], "storage.manifest"),
            tenants, args.model_state, active_model_bundle, model_inputs)
        hold_embedding_writers = os.environ.get("AI_STAND_HOLD_EMBEDDING_WRITERS", "0")
        if hold_embedding_writers not in {"0", "1"}:
            raise fail("embedding writer hold flag is invalid")
        compose = compose_document(
            settings, tenants, secret_names, verification_plans=verification_plans,
            hold_embedding_writers=hold_embedding_writers == "1")
        atomic_write(compose_path, compose.encode(), mode=0o600, parent_mode=0o700)
        for secret_name, secret_value in secret_values.items():
            tenant_id, secret_kind = secret_kinds[secret_name]
            create_secret(args.docker, secret_name, secret_value, tenant_id, secret_kind, True)
        try:
            subprocess.run([args.docker, "stack", "deploy", "--resolve-image", "never",
                            "--compose-file", str(compose_path), topology["tenantStack"]],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise fail("OpenClaw tenant stack deployment failed") from error

        # Withdraw exact services belonging to identities no longer in
        # ai-users. Their host directories and previous backups are untouched.
        for tenant_id, old in previous.items():
            if tenant_id in tenants:
                continue
            if not re.fullmatch(r"[0-9a-f]{24}", tenant_id):
                raise fail("previous manifest contains an invalid tenant identifier")
            remove_unassigned_service(args.docker,
                                      f"{topology['tenantStack']}_{topology['openclawServicePrefix']}{tenant_id}", tenant_id)
            remove_unassigned_sandbox(args.docker,
                                      f"{topology['tenantStack']}_sandbox-{tenant_id}", tenant_id)

        # Mark only services with a running task as ready. A new service or a
        # failed deployment remains an explicit 503 instead of falling back.
        ready: set[str] = set(initial_ready)
        # Keep the existing route lease fresh while another owner remains
        # unavailable, including a deliberately quiesced embedding tenant.
        deadline = time.monotonic() + min(int(settings.get("startupWaitSeconds", 180)),
                                          max(1, int(settings.get("routeLeaseSeconds", 900)) // 3))
        expected_ready = {tenant_id for tenant_id, tenant in tenants.items()
                          if tenant.get("embeddingTransition", "none") == "none"}
        while time.monotonic() < deadline:
            ready = {
                tenant_id for tenant_id, tenant in tenants.items()
                if tenant.get("embeddingTransition", "none") == "none"
                and single_replica_ready(args.docker, f"{topology['tenantStack']}_{tenant['serviceKey']}")
                and single_replica_ready(args.docker, f"{topology['tenantStack']}_{tenant['sandboxServiceKey']}")
            }
            if ready == expected_ready:
                break
            time.sleep(5)
        # A ready Swarm task is not enough after a chat-model cutover. Bind
        # each published tenant route to the current Gateway task and confirm
        # the model default and temporary transition field in that task's
        # service specification. A mismatch keeps that owner's route closed.
        for tenant_id in tuple(ready):
            tenant = tenants[tenant_id]
            service_name = f"{topology['tenantStack']}_{tenant['serviceKey']}"
            try:
                owner_gateway_task(
                    args.docker, service_name, tenant_id,
                    expected_chat_model=tenant.get("chatModelId", settings["gateway"]["chatModelId"]),
                    expected_transition_model=tenant.get("chatTransitionModelId", ""))
            except (OSError, ValueError, KeyError, TypeError, ReconcileError, subprocess.SubprocessError):
                ready.discard(tenant_id)
        lease_until = int(time.time()) + settings.get("routeLeaseSeconds", 900)
        write_route_map(route_path, route_map(tenants, ready, lease_until))

        if transition_probe_owner is not None and transition_probe_owner in ready:
            from chat_transition import set_phase, update_owner
            owner = transition_probe_owner
            generation = chat_candidate["candidate"]["instanceGeneration"]
            session_id = f"ai-stand-cutover-{owner}-{generation[:12]}"
            expected_text = f"ai-stand-candidate-{generation[:12]}-ok"
            try:
                fresh_candidate = load_chat_candidate(args.chat_candidate, args.model_state,
                                                      active_model_bundle, model_inputs)
            except (OSError, ValueError, KeyError, TypeError):
                fresh_candidate = None
            if (fresh_candidate is None
                    or fresh_candidate["temporaryModelId"] != chat_candidate["temporaryModelId"]
                    or fresh_candidate["candidate"].get("instanceGeneration") != generation
                    or fresh_candidate["expiresAt"] <= int(time.time()) + 55):
                chat_transition_status = "owner-probe-pending-fresh-candidate"
            else:
                service_name = f"{topology['tenantStack']}_{tenants[owner]['serviceKey']}"
                try:
                    owner_task = owner_gateway_task(args.docker, service_name, owner,
                                                    fresh_candidate["temporaryModelId"],
                                                    fresh_candidate["source"]["id"])
                    current = transition_journal["owners"].get(owner, {})
                    if (current.get("state") == "probing"
                            and (current.get("serviceId") != owner_task["serviceId"]
                                 or current.get("taskId") != owner_task["taskId"]
                                 or current.get("sessionId") != session_id)):
                        current = {"state": "pending"}
                    update_owner(transition_journal_path, owner, {
                        "state": "probing", "serviceName": service_name,
                        "serviceId": owner_task["serviceId"], "taskId": owner_task["taskId"],
                        "sessionId": session_id, "attemptedAt": int(time.time()),
                    })
                    proof = probe_owner_gateway(args.docker, service_name, owner,
                                                fresh_candidate["source"]["id"],
                                                fresh_candidate["temporaryModelId"], session_id,
                                                expected_text, generation)
                    latest = load_chat_candidate(args.chat_candidate, args.model_state,
                                                 active_model_bundle, model_inputs)
                    if (latest["activeGeneration"] != transition_journal["activeGeneration"]
                            or latest["desiredGeneration"] != transition_journal["desiredGeneration"]
                            or latest["candidate"].get("serviceId") != fresh_candidate["candidate"].get("serviceId")
                            or latest["candidate"].get("taskId") != fresh_candidate["candidate"].get("taskId")
                            or latest["expiresAt"] <= int(time.time())):
                        raise fail("chat candidate generations or task changed during the owner probe")
                    transition_journal = update_owner(transition_journal_path, owner, {
                        "state": "verified", **proof, "sessionId": session_id,
                        "verifiedAt": int(time.time()),
                        "admission": chat_owner_admission_evidence(
                            owner, settings["issuer"], tenants[owner], tenant_users[owner],
                            tenant_memberships[owner], model_policy, chat_transition_plans[owner],
                            ai_group_pk, int(time.time())),
                    })
                    chat_transition_status = transition_journal["phase"]
                except (OSError, ValueError, KeyError, TypeError, ReconcileError, subprocess.SubprocessError):
                    set_phase(transition_journal_path, "blocked")
                    model_id = chat_candidate["temporaryModelId"]
                    for grants in model_access_permissions.values():
                        if grants.get("tenant") == owner:
                            grants["models"] = [item for item in grants["models"] if item != model_id]
                    subject = model_access_subjects.get(owner, {})
                    subject["models"] = [item for item in subject.get("models", []) if item != model_id]
                    write_model_access_snapshot(settings, model_access_permissions, model_access_subjects,
                                                local_ready_expires_at)
                    remove_chat_candidate_from_tenant(tenants[owner])
                    tenants[owner]["modelAccessModels"] = transition_original_access.get(
                        owner, tenants[owner]["modelAccessModels"])
                    rollback_ready = set(ready)
                    rollback_ready.discard(owner)
                    write_route_map(route_path, route_map(tenants, rollback_ready,
                                                          int(time.time()) + settings.get("routeLeaseSeconds", 900)))
                    try:
                        compose = compose_document(settings, tenants, secret_names)
                        atomic_write(compose_path, compose.encode(), mode=0o600, parent_mode=0o700)
                        subprocess.run([args.docker, "stack", "deploy", "--resolve-image", "never",
                                        "--compose-file", str(compose_path), topology["tenantStack"]],
                                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
                        if not single_replica_ready(args.docker, service_name):
                            raise fail("owner Gateway did not become ready after chat candidate rollback")
                        owner_spec = docker_json(args.docker, ["service", "inspect", service_name])[0]
                        owner_env = {}
                        for pair in (((owner_spec.get("Spec") or {}).get("TaskTemplate") or {})
                                     .get("ContainerSpec") or {}).get("Env") or []:
                            if isinstance(pair, str) and "=" in pair:
                                name, value = pair.split("=", 1)
                                owner_env[name] = value
                        if (owner_env.get("OPENCLAW_CHAT_MODEL_ID") != settings["gateway"]["chatModelId"]
                                or owner_env.get("OPENCLAW_CHAT_TRANSITION_MODEL_ID", "")):
                            raise fail("owner Gateway retained the candidate after rollback")
                        rollback_ready.add(owner)
                        write_route_map(route_path, route_map(tenants, rollback_ready,
                                                              int(time.time()) + settings.get("routeLeaseSeconds", 900)))
                    except (OSError, subprocess.SubprocessError, ReconcileError, KeyError, TypeError):
                        # Keep the owner route closed if restoration cannot be
                        # confirmed. Persistent data and both model runtimes stay intact.
                        pass
                    raise fail("owner chat candidate probe failed; previous model restored and transition blocked")

        # Remove obsolete Telegram Secrets only after no Swarm service spec
        # references them. A failed cleanup is safe and retried next pass.
        wanted_secrets = set(secret_names.values())
        wanted_secrets.update(plan["secretName"] for plan in verification_plans.values()
                              if plan.get("phase") == "verify-target")
        for tenant in tenants.values():
            sandbox_ssh = tenant["sandboxSsh"]
            wanted_secrets.update((sandbox_ssh["clientSecret"], sandbox_ssh["hostSecret"],
                                   sandbox_ssh["authorizedSecret"], tenant["modelAccessSecret"]))
            if tenant.get("telegram", {}).get("enabled") and tenant.get("telegram", {}).get("secretName"):
                wanted_secrets.add(tenant["telegram"]["secretName"])
        cleanup_old_secrets(args.docker, wanted_secrets)
        # A partial or quiesced deployment is not proof that new installation
        # policy became operational. Retain only the previously applied block.
        all_ready = ready == set(tenants)
        previous_same_installation = (old_manifest.get("issuer") == issuer
                                      and str(old_manifest.get("aiUsersGroupPk")) == str(ai_group_pk))
        applied_openclaw_block = (last_openclaw_block if all_ready and not settings_restricted
                                  else old_manifest.get("lastOpenclawBlock") if previous_same_installation else None)
        applied_group_policy = ({"groups": {name: sorted(values) for name, values in model_policy["groups"].items()}}
                                if all_ready and not policy_restricted and model_policy is not None
                                else old_manifest.get("lastModelGroupPolicy") if previous_same_installation else None)
        saved = {
            "version": 3,
            "issuer": issuer,
            "aiUsersGroupPk": ai_group_pk,
            "lastOpenclawBlock": applied_openclaw_block,
            "lastModelGroupPolicy": applied_group_policy,
            "tenants": {
                tenant_id: {
                    "subject": tenant["subject"],
                    "authentikUid": tenant["authentikUid"],
                    "username": tenant["username"],
                    "profile": tenant["profile"],
                    "enabledAgents": tenant["enabledAgents"],
                    "agentSelectionState": tenant["agentSelectionState"],
                    "allowedModels": tenant["allowedModels"],
                    "modelSelectionState": tenant["modelSelectionState"],
                    "sshKeyAvailable": tenant["sshKeyAvailable"],
                    "ingressNetworkName": tenant["ingressNetworkName"],
                    "modelNetworkName": tenant["modelNetworkName"],
                    "sandboxNetworkName": tenant["sandboxNetworkName"],
                    "serviceKey": tenant["serviceKey"],
                    "embeddingTransition": tenant.get("embeddingTransition", "none"),
                    "sandboxServiceKey": tenant["sandboxServiceKey"],
                    "sshKeyFingerprint": tenant["sshKeyFingerprint"],
                    "modelAccessKeyFingerprint": tenant["modelAccessKeyFingerprint"],
                    "serviceFingerprint": fingerprints[tenant_id],
                    "ready": tenant_id in ready,
                    "telegram": tenant["telegram"],
                }
                for tenant_id, tenant in sorted(tenants.items())
            },
        }
        with owner_write_lock(manifest_path):
            atomic_write(manifest_path, json.dumps(saved, sort_keys=True, indent=2).encode())
        print(json.dumps({"eligibleUsers": len(tenants), "ready": len(ready),
                          "telegramEnabled": sum(bool(item["telegram"].get("enabled")) for item in tenants.values()),
                          "chatTransition": chat_transition_status}, sort_keys=True))
        return 0 if len(ready) == len(tenants) else 1
    except ReconcileError as error:
        print(f"openclaw-tenant-reconcile: {error}", file=sys.stderr)
        return 1
    finally:
        if owner_guard is not None:
            owner_guard.__exit__(None, None, None)


if __name__ == "__main__":
    raise SystemExit(main())
