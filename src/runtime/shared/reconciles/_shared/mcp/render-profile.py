#!/usr/bin/env python3
"""Render Gateway routes from legacy and per-instance MCP owner publications."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reconciles/llama-cpp/model-catalog"))
from local_model_ready import read_protected_json as read_local_model_json, validate_ready

KINDS = ("jira", "confluence", "imap", "webdav", "exchange")
SUBJECT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
SLUG = re.compile(r"^u-[a-f0-9]{23}$")
CONNECTION_ID = re.compile(r"^(?:shared|[a-z][a-z0-9-]{0,31})$")
INSTANCE_ID = re.compile(r"[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?")
TARGET_NAME = re.compile(r"^[a-z][a-z0-9.-]{0,95}$")
SECRET = re.compile(r"^ai-stand-mcp-[a-z0-9-]{3,100}$")
MODEL_PROVIDER_SECRET = re.compile(r"^ai-stand-llm-[a-z][a-z0-9-]{0,23}-[0-9a-f]{24}$")
PROVIDER_ID = re.compile(r"^[a-z][a-z0-9-]{0,23}$")
IMAGE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9./_:@-]{0,255}$")
PATH_PREFIX = re.compile(r"^/mcp/[a-z][a-z0-9-]{0,62}$")
PROVIDER_TAG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,30}(?:/[a-z0-9][a-z0-9._-]{0,30}){0,3}$")
MODEL_METADATA = {"contextWindow", "reasoning", "providerOnly"}
MODEL_METADATA_OPTIONAL = {"maxTokens"}
ROUTERAI_BASE_URL = "https://routerai.ru/api/v1"


def fail(message: str) -> None:
    raise SystemExit(f"readonly-mcp manifest error: {message}")


def quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def model_authorization_lines(model_id: str) -> list[str]:
    # Literal model ID is essential: during /v1/models each candidate is
    # evaluated without a model-name CEL variable. JSON quoting produces a
    # valid CEL string literal and a valid YAML scalar for the expression.
    expression = ('(has(apiKey.name) && apiKey.name == "openwebui") || '
                  '(has(extauthz.models) && ' + quoted(model_id) + ' in extauthz.models.split(","))')
    return ["      authorization:", "        rules:", f"          - allow: {quoted(expression)}"]


def require_secret(value: object, field: str) -> str:
    if not isinstance(value, str) or not SECRET.fullmatch(value):
        fail(f"{field} is not a valid MCP Secret name")
    return value


def validate_image(value: object, field: str) -> str:
    if not isinstance(value, str) or not IMAGE.fullmatch(value):
        fail(f"{field} is not a valid pinned image reference")
    return value


def backend_service_name(kind: str, instance_id: str | None = None) -> str:
    if kind not in KINDS or (instance_id is not None
                             and (not isinstance(instance_id, str) or not INSTANCE_ID.fullmatch(instance_id))):
        raise ValueError("invalid MCP backend identity")
    base = f"{kind}-readonly-mcp"
    return base if instance_id is None else f"{base}-{instance_id}"


def instance_secret_names(kind: str, instance_id: str, fingerprint: str) -> tuple[str, str]:
    backend_service_name(kind, instance_id)
    if not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
        raise ValueError("invalid MCP registry fingerprint")
    tag = hashlib.sha256(instance_id.encode("ascii")).hexdigest()[:16]
    return (f"ai-stand-mcp-{kind}-reg-{tag}-{fingerprint[:19]}",
            f"ai-stand-mcp-{kind}-internal-{tag}-v1")


def service_instances(service: dict) -> dict:
    """Treat the fixed backend from an older release as one unnamed instance."""
    return service["instances"] if "instances" in service else {None: service}


def route_targets(manifest: dict, enabled_kinds) -> list[tuple[str, str, str, str]]:
    services = manifest["services"]
    connections = []
    for kind in enabled_kinds:
        instances = service_instances(services[kind])
        for user in manifest["users"]:
            for connection_id, record in user["services"].get(kind, {}).items():
                instance_id = record.get("instanceId")
                service = backend_service_name(kind, instance_id)
                connections.append((user["subject"], record["targetName"],
                                    f"http://{service}:8080/mcp/{connection_id}",
                                    instances[instance_id]["internalTokenSecret"]))
    return connections


def mcp_route_enabled(manifest: dict, enabled_kinds) -> bool:
    kinds = tuple(enabled_kinds)
    if any("instances" in manifest["services"][kind] for kind in kinds):
        return any(user["services"].get(kind) for user in manifest["users"] for kind in kinds)
    return bool(kinds)


def load_manifest(path: Path, enabled_kinds: tuple[str, ...] | None = None,
                  *, allow_legacy_inventory: bool = False) -> dict:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read manifest: {exc}")
    if (allow_legacy_inventory and isinstance(raw, dict) and isinstance(raw.get("services"), dict)
            and set(raw["services"]) == set(KINDS)):
        return validate_manifest(raw)
    return validate_manifest(raw, enabled_kinds)


def validate_manifest(raw: dict, enabled_kinds: tuple[str, ...] | None = None) -> dict:
    if not isinstance(raw, dict) or type(raw.get("version")) is not int or raw["version"] not in {6, 7, 8}:
        fail("top-level object must have manifest version 6, 7 or 8")
    if not isinstance(raw.get("users"), list) or not isinstance(raw.get("services"), dict):
        fail("manifest users or services have an invalid shape")
    kinds = KINDS if enabled_kinds is None else enabled_kinds
    if set(kinds) - set(KINDS) or len(kinds) != len(set(kinds)) or set(raw["services"]) != set(kinds):
        fail("manifest backend selection is invalid")
    require_secret(raw.get("oidcJwksSecret"), "oidcJwksSecret")

    model_providers = raw.get("modelProviders")
    if (not isinstance(model_providers, dict) or set(model_providers) != {"version", "providers"}
            or type(model_providers.get("version")) is not int or model_providers["version"] not in {2, 3}
            or not isinstance(model_providers.get("providers"), list)
            or len(model_providers["providers"]) > 15):
        fail("manifest model provider catalog has an invalid schema")
    provider_ids: set[str] = set()
    model_ids: set[str] = set()
    for provider in model_providers["providers"]:
        if (not isinstance(provider, dict)
                or set(provider) != {"id", "type", "baseUrl", "secretName", "models"}):
            fail("manifest model provider entry has an invalid shape")
        provider_id = provider.get("id")
        base_url = provider.get("baseUrl")
        secret_name = provider.get("secretName")
        models = provider.get("models")
        try:
            parsed = urlparse(base_url) if isinstance(base_url, str) else None
            valid_url = (parsed is not None and parsed.scheme == "https" and bool(parsed.hostname)
                         and not parsed.username and not parsed.password and not parsed.query
                         and not parsed.fragment)
            _ = parsed.port if parsed is not None else None
        except ValueError:
            valid_url = False
        if (not isinstance(provider_id, str) or not PROVIDER_ID.fullmatch(provider_id)
                or provider_id == "local" or provider_id in provider_ids
                or provider.get("type") != "openai-compatible" or not valid_url
                or not isinstance(secret_name, str) or not MODEL_PROVIDER_SECRET.fullmatch(secret_name)
                or not isinstance(models, list) or not models):
            fail("manifest model provider entry is invalid")
        if provider_id == "routerai" and base_url != ROUTERAI_BASE_URL:
            fail("RouterAI model provider base URL is not the pinned endpoint")
        provider_ids.add(provider_id)
        for model in models:
            metadata_keys = set(model) - {"id", "model"} if isinstance(model, dict) else set()
            if (not isinstance(model, dict)
                    or (set(model) != {"id", "model"}
                        and metadata_keys not in (MODEL_METADATA, MODEL_METADATA | MODEL_METADATA_OPTIONAL))
                    or (model_providers["version"] == 2 and set(model) != {"id", "model"})):
                fail("manifest provider model entry has an invalid shape")
            public_id, upstream_id = model.get("id"), model.get("model")
            if (not isinstance(public_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}", public_id)
                    or "*" in public_id or ".." in public_id
                    or not isinstance(upstream_id, str)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}", upstream_id)
                    or "*" in upstream_id or ".." in upstream_id
                    or public_id != f"{provider_id}/{upstream_id}" or public_id in model_ids):
                fail("manifest provider model ID is invalid or duplicated")
            if set(model) != {"id", "model"}:
                context_window = model.get("contextWindow")
                max_tokens = model.get("maxTokens")
                tags = model.get("providerOnly")
                if (type(context_window) is not int or context_window <= 0 or context_window > 10_000_000
                        or ("maxTokens" in model and (type(max_tokens) is not int
                            or max_tokens <= 0 or max_tokens > context_window))
                        or type(model.get("reasoning")) is not bool or not isinstance(tags, list)
                        or not tags or len(tags) > 128
                        or any(not isinstance(tag, str) or not PROVIDER_TAG.fullmatch(tag) for tag in tags)
                        or len(set(tags)) != len(tags)):
                    fail("manifest provider endpoint metadata is invalid")
            elif provider_id == "routerai":
                fail("RouterAI model is missing verified endpoint metadata")
            model_ids.add(public_id)
    if len(model_ids) > 128:
        fail("manifest provider model catalog exceeds the supported size")

    services: dict[str, dict] = {}
    counts: dict[tuple[str, str | None], int] = {}
    seen_instances: set[str] = set()
    seen_token_names: set[str] = set()
    for kind in kinds:
        service = raw["services"].get(kind)
        if not isinstance(service, dict):
            fail(f"services.{kind} is missing")
        per_instance = "instances" in service
        if per_instance and (raw["version"] != 8 or set(service) != {"instances"}
                             or not isinstance(service["instances"], dict)):
            fail(f"services.{kind}.instances has an invalid shape")
        instances = {}
        for instance_id, record in service_instances(service).items():
            if per_instance:
                if (not isinstance(instance_id, str) or not INSTANCE_ID.fullmatch(instance_id)
                        or instance_id in seen_instances):
                    fail("MCP instance IDs must be safe and globally unique")
                seen_instances.add(instance_id)
            if (not isinstance(record, dict) or per_instance and set(record) != {
                    "registrySecret", "internalTokenSecret", "registryFingerprint", "accountCount"}):
                fail(f"services.{kind} registry has an invalid shape")
            fingerprint = record.get("registryFingerprint")
            if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
                fail(f"services.{kind}.registryFingerprint must be a SHA-256 digest")
            if per_instance:
                registry_secret, internal_secret = instance_secret_names(kind, instance_id, fingerprint)
            else:
                registry_secret = f"ai-stand-mcp-{kind}-registry-{fingerprint[:31]}"
                internal_secret = f"ai-stand-mcp-{kind}-internal-v1"
            if (record.get("registrySecret") != registry_secret
                    or record.get("internalTokenSecret") != internal_secret or internal_secret in seen_token_names):
                fail(f"services.{kind} registry and token Secrets do not match the backend identity")
            seen_token_names.add(internal_secret)
            count = record.get("accountCount")
            if type(count) is not int or count < 0:
                fail(f"services.{kind}.accountCount must be a non-negative integer")
            instances[instance_id] = {"registrySecret": registry_secret, "internalTokenSecret": internal_secret,
                                      "accountCount": count}
            if per_instance:
                instances[instance_id]["registryFingerprint"] = fingerprint
            counts[kind, instance_id] = 0
        services[kind] = {"instances": instances} if per_instance else instances[None]

    users: list[dict] = []
    seen_subjects: set[str] = set()
    seen_targets: set[str] = set()
    for index, entry in enumerate(raw["users"]):
        if not isinstance(entry, dict):
            fail(f"users[{index}] must be an object")
        subject = entry.get("subject")
        slug = entry.get("slug")
        if not isinstance(subject, str) or not SUBJECT.fullmatch(subject):
            fail(f"users[{index}].subject must be an immutable Authentik UUID")
        subject = subject.lower()
        expected_slug = "u-" + hashlib.sha256(subject.encode("ascii")).hexdigest()[:23]
        if slug != expected_slug or not isinstance(slug, str) or not SLUG.fullmatch(slug):
            fail(f"users[{index}].slug does not match the immutable subject")
        if subject in seen_subjects:
            fail("manifest contains duplicate subjects")
        seen_subjects.add(subject)
        raw_services = entry.get("services", {})
        if not isinstance(raw_services, dict) or set(raw_services) - services.keys():
            fail(f"users[{index}].services has an invalid shape")
        seen_user_instances: set[str] = set()
        user_services: dict[str, dict] = {}
        for kind, connections in raw_services.items():
            if not isinstance(connections, dict):
                fail(f"users[{index}].services.{kind} must map connection IDs to records")
            for connection_id, record in connections.items():
                if not isinstance(connection_id, str) or not CONNECTION_ID.fullmatch(connection_id):
                    fail(f"users[{index}].services.{kind} has an invalid connection ID")
                if not isinstance(record, dict):
                    fail(f"users[{index}].services.{kind}.{connection_id} must be an object")
                if record.get("connectionId") != connection_id:
                    fail(f"users[{index}].services.{kind}.{connection_id} has a mismatched connection ID")
                instance_id = record.get("instanceId")
                if "instances" in services[kind]:
                    if (not isinstance(instance_id, str) or (kind, instance_id) not in counts
                            or instance_id in seen_user_instances):
                        fail(f"users[{index}].services.{kind} references an invalid or repeated MCP instance")
                    seen_user_instances.add(instance_id)
                elif "instanceId" in record:
                    fail(f"users[{index}].services.{kind} references an instance on a legacy backend")
                target = record.get("targetName")
                if not isinstance(target, str) or not TARGET_NAME.fullmatch(target) or target in seen_targets:
                    fail("MCP target names must be safe and globally unique")
                seen_targets.add(target)
                auth_mode = record.get("authMode")
                allowed_modes = {
                    "jira": {"basic", "pat", "oauth-client-credentials", "oauth-refresh-token"},
                    "confluence": {"basic", "pat", "oauth-client-credentials", "oauth-refresh-token"},
                    "imap": {"basic", "oauth-client-credentials", "oauth-refresh-token"},
                    "webdav": {"basic", "bearer", "oauth-refresh-token"},
                    "exchange": {"basic", "ntlm"},
                }[kind]
                if not isinstance(auth_mode, str) or auth_mode not in allowed_modes:
                    fail(f"users[{index}].services.{kind}.{connection_id}.authMode is invalid")
                version = record.get("secretVersion")
                fingerprint = record.get("valueFingerprint")
                if isinstance(version, bool) or not isinstance(version, int) or version < 1:
                    fail(f"users[{index}].services.{kind}.{connection_id}.secretVersion is invalid")
                if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{32}", fingerprint):
                    fail(f"users[{index}].services.{kind}.{connection_id}.valueFingerprint is invalid")
                owner_tag = slug[2:10]
                connection_tag = hashlib.sha256(connection_id.encode("utf-8")).hexdigest()[:8]
                expected_credential = f"ai-stand-mcp-{kind}-{owner_tag}-{connection_tag}-v{version}-{fingerprint[:18]}"
                if record.get("credentialSecret") != expected_credential:
                    fail(f"users[{index}].services.{kind}.{connection_id}.credentialSecret is invalid")
                record["credentialSecret"] = require_secret(expected_credential, "credentialSecret")
                if auth_mode == "oauth-refresh-token":
                    expected_key = f"ai-stand-mcp-state-{kind}-{owner_tag}-{connection_tag}-v1"
                    if record.get("tokenStateKeySecret") != expected_key:
                        fail(f"users[{index}].services.{kind}.{connection_id}.tokenStateKeySecret is invalid")
                    record["tokenStateKeySecret"] = require_secret(expected_key, "tokenStateKeySecret")
                counts[kind, instance_id] += 1
            user_services[kind] = connections
        users.append({"subject": subject, "slug": slug, "services": user_services})

    for (kind, instance_id), count in counts.items():
        if service_instances(services[kind])[instance_id]["accountCount"] != count:
            fail(f"services.{kind}.accountCount does not match the connection inventory")
    return {
        "users": users,
        "services": services,
        "oidcJwksSecret": raw["oidcJwksSecret"],
        "modelProviders": model_providers,
    }


def render_compose(manifest: dict, images: dict[str, str], issuer: str, audience: str, state_root: str,
                   enabled_kinds: tuple[str, ...] = KINDS) -> str:
    if any("instances" in manifest["services"][kind] for kind in enabled_kinds):
        fail("per-instance backends are rendered by their owner")
    declared: set[str] = {manifest["oidcJwksSecret"]}
    lines = ["# Generated by ai-stand read-only MCP reconciler. DO NOT EDIT.", "services:"]
    state_mounts: dict[str, str] = {}
    for kind in enabled_kinds:
        service = manifest["services"][kind]
        name = f"{kind}-readonly-mcp"
        registry_secret = service["registrySecret"]
        internal_secret = service["internalTokenSecret"]
        declared.update((registry_secret, internal_secret))
        for user in manifest["users"]:
            for connection in user["services"].get(kind, {}).values():
                declared.add(connection["credentialSecret"])
                if connection.get("tokenStateKeySecret"):
                    declared.add(connection["tokenStateKeySecret"])
                    host_path = f"{state_root.rstrip('/')}/oauth-state/{kind}/{user['slug']}/{connection['connectionId']}"
                    container_path = f"/var/lib/ai-stand/oauth-state/{kind}/{user['slug']}/{connection['connectionId']}"
                    state_mounts[container_path] = host_path
        lines.extend([
            f"  {name}:",
            f"    image: {images[kind]}",
            '    user: "10000:20000"',
            "    read_only: true",
            "    cap_drop: [ALL]",
            "    security_opt: [no-new-privileges:true]",
            "    environment:",
            "      ASPNETCORE_URLS: http://+:8080",
            '      MCP_INSTANCE_MODE: "multi"',
            f"      MCP_OIDC_AUTHORITY: {quoted(issuer)}",
            f"      MCP_OIDC_AUDIENCE: {quoted(audience)}",
            f"      MCP_OIDC_JWKS_FILE: /run/secrets/{manifest['oidcJwksSecret']}",
            f"      MCP_ACCOUNT_REGISTRY_KIND: {quoted(kind)}",
            f"      MCP_ACCOUNT_REGISTRY_FILE: /run/secrets/{registry_secret}",
            f"      MCP_INTERNAL_TOKEN_FILE: /run/secrets/{internal_secret}",
        ])
        if kind == "webdav":
            lines.extend([
                '      WEBDAV_REQUEST_TIMEOUT_SECONDS: "60"',
                '      WEBDAV_MAX_RESULTS: "100"',
                '      WEBDAV_MAX_RESPONSE_BYTES: "5242880"',
                '      WEBDAV_MAX_RESOURCE_BYTES: "1048576"',
                '      WEBDAV_DEFAULT_PAGE_SIZE: "25"',
                '      WEBDAV_MAX_PAGE_SIZE: "100"',
            ])
        if kind == "exchange":
            lines.extend([
                '      EXCHANGE_REQUEST_TIMEOUT_SECONDS: "45"',
                '      EXCHANGE_MAX_MCP_REQUEST_BYTES: "1048576"',
                '      EXCHANGE_MAX_RESPONSE_BYTES: "2097152"',
                '      EXCHANGE_MAX_RESULTS: "50"',
                '      EXCHANGE_MAX_AVAILABILITY_DAYS: "31"',
            ])
        lines.append("    secrets:")
        for secret in sorted({registry_secret, internal_secret, manifest["oidcJwksSecret"], *[
            c["credentialSecret"] for u in manifest["users"] for c in u["services"].get(kind, {}).values()
        ], *[
            c["tokenStateKeySecret"] for u in manifest["users"] for c in u["services"].get(kind, {}).values()
            if c.get("tokenStateKeySecret")
        ]}):
            lines.extend([f"      - source: {secret}", f"        target: {secret}", "        mode: 0444"])
        relevant_mounts = [(target, source) for target, source in state_mounts.items()
                           if f"/oauth-state/{kind}/" in target]
        if relevant_mounts:
            lines.append("    volumes:")
            for target, source in sorted(relevant_mounts):
                lines.extend([
                    "      - type: bind",
                    f"        source: {quoted(source)}",
                    f"        target: {quoted(target)}",
                ])
        lines.extend([
            "    networks:",
            "      ai-mcp-backend:",
            f"        aliases: [{name}]",
            "    deploy:",
            "      mode: replicated",
            "      replicas: 1",
            "      placement:",
            "        constraints:",
            "          - node.labels.ai-stand.agentgateway == true",
            "      restart_policy:",
            "        condition: any",
            "        delay: 10s",
            "      update_config:",
            "        parallelism: 1",
            "        order: stop-first",
        ])

    lines.append("secrets:")
    for secret in sorted(declared):
        lines.extend([f"  {secret}:", "    external: true"])
    lines.extend([
        "networks:",
        "  ai-mcp-backend:",
        "    external: true",
        "    name: ai-stand_ai-mcp-backend",
    ])
    return "\n".join(lines) + "\n"


def render_local_models(base: str, ready: dict, profile: dict, expected_generation: str,
                        external_ids: set[str], now: int | None = None,
                        embedding_candidate: dict | None = None,
                        chat_preview: dict | None = None) -> str:
    """Render only an MCP-reconcile-produced ready inventory bound to the profile.

    The caller must first verify the native service, task and inference
    readiness; a desired-state plan alone is never a readiness inventory.
    """
    try:
        entries = validate_ready(ready, profile, expected_generation, now)
    except ValueError as error:
        fail(str(error))
    ids = set(external_ids)
    providers, models = [], []
    provider_ids: set[str] = set()
    for entry in entries:
        instance, public_id, upstream_id = entry["instance"], entry["id"], entry["upstreamId"]
        if public_id in ids:
            fail("duplicate local or external model ID")
        ids.add(public_id)
        provider = f"local-{instance}"
        provider_ids.add(provider)
        service = entry["service"]
        providers.extend([
            f"    - name: {quoted(provider)}",
            "      provider:", "        custom:", "          formats:",
            f"            - type: {'completions' if entry['role'] == 'chat' else 'embeddings'}",
            "      params:",
            f"        baseUrl: {quoted(f'http://{service}:1234/v1')}",
            f"        model: {quoted(upstream_id)}",
            "        apiKey: local",
        ])
        models.extend([f"    - name: {quoted(public_id)}", "      provider:",
                       f"        reference: {quoted(provider)}", *model_authorization_lines(public_id)])
        if entry["role"] == "embedding" and public_id == "qwen3-embedding-8b":
            # Keep the runtime's current ID as a compatibility route, while
            # publishing the stable display ID used by Open WebUI. The
            # provider already pins the exact upstream model, so the alias
            # reuses it without changing the embedding runtime or indexes.
            alias = "local/qwen/qwen3-embedding-8b"
            if alias in ids:
                fail("canonical embedding alias conflicts with another model ID")
            ids.add(alias)
            models.extend([f"    - name: {quoted(alias)}", "      provider:",
                           f"        reference: {quoted(provider)}", *model_authorization_lines(alias)])
    if embedding_candidate is not None:
        identifier = embedding_candidate["temporaryModelId"]
        if identifier in ids:
            fail("embedding candidate ID conflicts with an existing model")
        # Access remains denied unless the authorizer separately grants this
        # exact temporary ID to a migration owner. No grants are made here.
        provider = "local-embedding-candidate"
        providers.extend([f"    - name: {quoted(provider)}", "      provider:", "        custom:", "          formats:",
                          "            - type: embeddings", "      params:",
                          f"        baseUrl: {quoted('http://' + embedding_candidate['routeService'] + ':1234/v1')}",
                          f"        model: {quoted(embedding_candidate['modelId'])}", "        apiKey: local"])
        # Unlike normal chat routes, migration has no Open WebUI service-key
        # exception. Only an owner explicitly granted this temporary ID by
        # the personal model authorizer can use it.
        expression = 'has(extauthz.models) && ' + quoted(identifier) + ' in extauthz.models.split(",")'
        models.extend([f"    - name: {quoted(identifier)}", "      provider:",
                       f"        reference: {quoted(provider)}", "      authorization:", "        rules:",
                       f"          - allow: {quoted(expression)}"])
    if chat_preview is not None:
        if isinstance(chat_preview, dict) and set(chat_preview) == {'providerYaml', 'modelYaml'}:
            if (not all(isinstance(chat_preview[key], str) for key in chat_preview)
                    or not re.fullmatch(r'    - name: "migration/chat-[0-9a-f]{24}"\n'
                                        r'      provider:\n        reference: "local-chat-candidate-[0-9a-f]{12}"\n'
                                        r'      authorization:\n        rules:\n          - allow: "false"',
                                        chat_preview['modelYaml'])):
                fail('invalid denied chat candidate preview')
            providers.append(chat_preview['providerYaml'])
            models.append(chat_preview['modelYaml'])
        else:
            owner_route = render_owner_scoped_chat_candidate(chat_preview, profile, ids, provider_ids)
            providers.append(owner_route['providerYaml'])
            models.append(owner_route['modelYaml'])
    for section, lines in (("PROVIDERS", providers), ("ROUTES", models)):
        start = f"    # LOCAL_MODEL_{section}_BEGIN"
        end = f"    # LOCAL_MODEL_{section}_END"
        if base.count(start) != 1 or base.count(end) != 1:
            fail("local model route markers are absent or duplicated")
        before, after = base.split(start, 1)
        _, tail = after.split(end, 1)
        base = before + "\n".join(lines) + tail
    return base


def render_owner_scoped_chat_candidate(preview: dict, profile: dict, model_ids: set[str],
                                       provider_ids: set[str]) -> dict[str, str]:
    """Render a candidate route whose only grant comes from per-request extAuthZ.

    Production may publish the route before an owner is granted it: the
    Agentgateway rule requires the current owner's ``extauthz.models`` to
    contain this exact temporary ID. This renderer never changes that
    snapshot or issues a grant. ``ownerTenantId`` is accepted only for older
    verified previews and is not used as authorization input.
    """
    fields = {'candidate'}
    legacy_fields = {'ownerTenantId', 'candidate'}
    candidate_fields = {'instance', 'instanceGeneration', 'routeService', 'id', 'upstreamId',
                        'contextWindow', 'maxTokens', 'reasoning', 'serviceId', 'taskId', 'imageId'}
    if (not isinstance(preview, dict) or set(preview) not in (fields, legacy_fields)
            or ('ownerTenantId' in preview and (not isinstance(preview.get('ownerTenantId'), str)
                                                 or not re.fullmatch(r'[0-9a-f]{24}', preview['ownerTenantId'])))
            or not isinstance(preview.get('candidate'), dict)
            or set(preview['candidate']) != candidate_fields):
        fail('invalid owner-scoped chat candidate preview')
    candidate = preview['candidate']
    generation = candidate.get('instanceGeneration')
    instance = candidate.get('instance')
    instances = profile.get('instances') if isinstance(profile, dict) else None
    policy = instances.get(instance) if isinstance(instances, dict) else None
    if (not isinstance(generation, str) or not re.fullmatch(r'[0-9a-f]{64}', generation)
            or not isinstance(instance, str) or not isinstance(policy, dict)
            or not isinstance(policy.get('service'), str)
            or not re.fullmatch(r'[a-z][a-z0-9-]{0,62}', policy['service'])
            or candidate.get('routeService') != policy['service'] + '-' + generation[:12]
            or candidate.get('id') is None
            or not isinstance(candidate.get('id'), str)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}', candidate['id'])
            or '..' in candidate['id'] or '//' in candidate['id']
            or not isinstance(candidate.get('upstreamId'), str)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}', candidate['upstreamId'])
            or '..' in candidate['upstreamId'] or '//' in candidate['upstreamId']
            or type(candidate.get('contextWindow')) is not int or candidate['contextWindow'] <= 0
            or type(candidate.get('maxTokens')) is not int or candidate['maxTokens'] <= 0
            or type(candidate.get('reasoning')) is not bool
            or not isinstance(candidate.get('serviceId'), str)
            or not re.fullmatch(r'[a-z0-9]{25}', candidate['serviceId'])
            or not isinstance(candidate.get('taskId'), str)
            or not re.fullmatch(r'[a-z0-9]{25}', candidate['taskId'])
            or not isinstance(candidate.get('imageId'), str)
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', candidate['imageId'])):
        fail('owner-scoped chat candidate does not match the trusted profile')
    identifier = 'migration/chat-' + generation[:24]
    provider = 'local-chat-candidate-' + generation[:12]
    if identifier in model_ids or provider in provider_ids | {'local-chat', 'local-embeddings'}:
        fail('owner-scoped chat candidate conflicts with an existing model route')
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'reconciles/llama-cpp/model-catalog'))
    from chat_candidate import owner_scoped_model_expression
    expression = owner_scoped_model_expression(identifier)
    provider_yaml = '\n'.join([f'    - name: {quoted(provider)}', '      provider:', '        custom:',
                                '          formats:', '            - type: completions', '      params:',
                                f'        baseUrl: {quoted("http://" + candidate["routeService"] + ":1234/v1")}',
                                f'        model: {quoted(candidate["upstreamId"])}', '        apiKey: local'])
    model_yaml = '\n'.join([f'    - name: {quoted(identifier)}', '      provider:',
                             f'        reference: {quoted(provider)}', '      authorization:', '        rules:',
                             f'          - allow: {quoted(expression)}'])
    return {'providerYaml': provider_yaml, 'modelYaml': model_yaml}


def read_protected_json(path: Path) -> dict:
    try:
        return read_local_model_json(path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        fail(f"cannot read protected local model inventory/profile: {type(exc).__name__}")


def render_agentgateway(base: str, manifest: dict, gateway_url: str, issuer: str, client_id: str,
                        openwebui_url: str, mcp_path_prefix: str, local_ready: dict | None = None,
                        local_profile: dict | None = None, local_generation: str = "",
                        withdraw_local: bool = False, embedding_candidate: dict | None = None,
                        enabled_kinds: tuple[str, ...] = KINDS, chat_preview: dict | None = None) -> str:
    if withdraw_local and local_ready is not None:
        fail("cannot render and withdraw local model routes together")
    if local_ready is not None:
        external_ids = {model["id"] for provider in manifest["modelProviders"]["providers"]
                        for model in provider["models"]}
        base = render_local_models(base, local_ready, local_profile, local_generation, external_ids,
                                   embedding_candidate=embedding_candidate, chat_preview=chat_preview)
    elif embedding_candidate is not None or chat_preview is not None:
        fail("model candidate requires active local model readiness")
    elif withdraw_local:
        start, end = "    # LOCAL_MODEL_ROUTES_BEGIN", "    # LOCAL_MODEL_ROUTES_END"
        if base.count(start) != 1 or base.count(end) != 1:
            fail("local model route markers are absent or duplicated")
        before, after = base.split(start, 1)
        _, tail = after.split(end, 1)
        base = before + "    # Local model routes withdrawn: readiness lease is unavailable" + tail
    marker = "# READONLY_MCP_ROUTES_RENDER"
    if base.count(marker) != 1:
        fail("Agentgateway base config must contain exactly one readonly MCP marker")
    connections = route_targets(manifest, enabled_kinds)
    targets: list[str] = []
    rules = ["          - require: \"'ai-users' in jwt.groups\""]
    for subject, target_name, host, token_secret in sorted(connections):
        subject_rule = f'jwt.sub == "{subject}"'
        target_rule = "mcp.tool.target == " + quoted(target_name)
        rules.append("          - allow: " + quoted(subject_rule + " && " + target_rule))
        targets.extend([
            f"          - name: {target_name}",
            f"            condition: {quoted(subject_rule)}",
            "            mcp:",
            f"              host: {host}",
            "            policies:",
            "              backendAuth:",
            "                passthrough:",
            "                  location:",
            "                    header:",
            "                      name: X-MCP-Identity-Token",
            "                credentials:",
            "                  - location:",
            "                      header:",
            "                        name: authorization",
            '                        prefix: "Bearer "',
            "                    key:",
            f"                      file: /run/secrets/{token_secret}",
        ])
    # Agentgateway requires two configured targets before it accepts any
    # condition. These never connect but keep a zero/one-account install
    # valid without introducing a default backend.
    targets.extend([
        "          - name: disabled-sink-a",
        '            condition: "false"',
        "            mcp:",
        "              host: http://127.0.0.1:1/mcp/disabled",
        "          - name: disabled-sink-b",
        '            condition: "false"',
        "            mcp:",
        "              host: http://127.0.0.1:1/mcp/disabled",
    ])
    if not connections:
        rules.append('          - allow: "false"')
    mcp_lines = [
        "  - name: readonly-mcp",
        "    gateways: [default]",
        "    matches:",
        "      - path:",
        f"          pathPrefix: {mcp_path_prefix}",
        "      - path:",
        f"          pathPrefix: /.well-known/oauth-protected-resource{mcp_path_prefix}",
        "      - path:",
        f"          pathPrefix: /.well-known/oauth-authorization-server{mcp_path_prefix}",
        "    policies:",
        "      cors:",
        f"        allowOrigins: [{openwebui_url}]",
        "        allowHeaders: [authorization, content-type, mcp-protocol-version, mcp-session-id]",
        "        exposeHeaders: [Mcp-Session-Id]",
        # Discovery has no user JWT and must remain accessible to OAuth
        # clients. Authenticated MCP calls additionally require fresh
        # membership from the tenant publisher; do not forward request
        # headers, bearer tokens or tool arguments to the authorizer.
        "      extAuthz:",
        "        conditional:",
        "          - condition: 'has(jwt.sub)'",
        "            host: openclaw-model-access-authorizer:8080",
        "            protocol:",
        "              http:",
        "                path: '\"/authorize-mcp\"'",
        "                addRequestHeaders:",
        "                  x-ai-stand-verified-subject: 'has(jwt.sub) ? jwt.sub : \"\"'",
        "                  x-ai-stand-verified-issuer: 'has(jwt.iss) ? jwt.iss : \"\"'",
        "            failureMode: deny",
        "            includeRequestHeaders: [x-ai-stand-extauthz-unused]",
        "      mcpAuthentication:",
        "        mode: strict",
        f"        issuer: {issuer}",
        f"        audiences: [{client_id}]",
        "        provider:",
        "          authentik: {}",
        f"        clientId: {client_id}",
        "        resourceMetadata:",
        f"          resource: {gateway_url}{mcp_path_prefix}",
        "          scopesSupported: [openid, profile, email, groups]",
        "          bearerMethodsSupported: [header]",
        "      mcpAuthorization:",
        "        rules:",
        *rules,
        "    backends:",
        "      - mcp:",
        "          prefixMode: always",
        "          targets:",
        *targets,
    ]
    # External LLM providers share this validated manifest but do not require
    # any MCP endpoint. With every backend disabled omit the entire public
    # MCP route, while still rendering provider policies below.
    rendered = base.replace(marker, "routes:\n" + "\n".join(mcp_lines)
                            if mcp_route_enabled(manifest, enabled_kinds) else "")
    model_marker = "    # MODEL_PROVIDERS_RENDER"
    if rendered.count(model_marker) != 1:
        fail("Agentgateway base config must contain exactly one model provider marker")
    model_lines: list[str] = []
    for provider in manifest["modelProviders"]["providers"]:
        provider_id = provider["id"]
        api_key_path = f"/run/secrets/model-provider-{provider_id}-api-key"
        for model in provider["models"]:
            model_lines.extend([
                f"    - name: {quoted(model['id'])}",
                "      provider:",
                "        custom:",
                "          formats:",
                "            - type: completions",
                "      params:",
                f"        baseUrl: {quoted(provider['baseUrl'])}",
                f"        model: {quoted(model['model'])}",
                "        apiKey:",
                f"          file: {api_key_path}",
                *model_authorization_lines(model["id"]),
            ])
            provider_only = model.get("providerOnly")
            if provider_only:
                model_lines.extend([
                    "      overrides:",
                    "        provider:",
                    f"          only: [{', '.join(quoted(tag) for tag in provider_only)}]",
                ])
    rendered = rendered.replace(model_marker, "\n".join(model_lines) if model_lines else "")
    if withdraw_local and not model_lines:
        if rendered.count("  models:\n") != 1:
            fail("cannot withdraw local models from the model list")
        rendered = rendered.replace("  models:\n", "  models: []\n", 1)
    return rendered


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--base-agentgateway-config", type=Path, required=True)
    parser.add_argument("--agentgateway-config-out", type=Path, required=True)
    # The current deployer uses component Compose files and per-component
    # attachments. Keep this optional output only for equivalence checks and
    # external consumers migrating from the old combined renderer.
    parser.add_argument("--compose-out", type=Path)
    parser.add_argument("--agentgateway-url", required=True)
    parser.add_argument("--openwebui-url", required=True)
    parser.add_argument("--mcp-issuer", required=True)
    parser.add_argument("--mcp-client-id", default="agentgateway-mcp")
    parser.add_argument("--mcp-path-prefix", default="/mcp/work")
    parser.add_argument("--local-models-manifest", type=Path)
    parser.add_argument("--local-model-bundle", type=Path)
    parser.add_argument("--local-model-pins", type=Path)
    parser.add_argument("--local-model-budgets", type=Path)
    parser.add_argument("--embedding-candidate", type=Path)
    parser.add_argument("--embedding-desired", type=Path)
    parser.add_argument("--chat-candidate", type=Path)
    parser.add_argument("--chat-desired", type=Path)
    parser.add_argument("--local-model-catalog", type=Path,
                        default=Path(__file__).resolve().parents[3] / "reconciles/llama-cpp/model-catalog/catalog.lock.json")
    parser.add_argument("--local-instances-profile", type=Path)
    parser.add_argument("--local-model-generation")
    parser.add_argument("--withdraw-local-models", action="store_true")
    parser.add_argument("--jira-image", required=True)
    parser.add_argument("--confluence-image", required=True)
    parser.add_argument("--imap-image", required=True)
    parser.add_argument("--webdav-image", required=True)
    parser.add_argument("--exchange-image", required=True)
    parser.add_argument("--state-root", required=True)
    parser.add_argument("--enabled-kind", choices=KINDS, action="append",
                        help="MCP backend enabled by the installation profile; repeat for each backend")
    parser.add_argument("--disable-all-mcp", action="store_true",
                        help="withdraw all MCP routes but retain external model providers")
    args = parser.parse_args()

    if args.disable_all_mcp and args.enabled_kind:
        fail("disable-all-mcp and enabled-kind cannot be combined")
    if args.disable_all_mcp and args.compose_out is not None:
        fail("disable-all-mcp cannot render a legacy MCP Compose file")
    if args.enabled_kind is not None and len(set(args.enabled_kind)) != len(args.enabled_kind):
        fail("enabled MCP kinds must not be repeated")
    enabled_kinds = () if args.disable_all_mcp else tuple(args.enabled_kind) if args.enabled_kind is not None else KINDS

    # Immutable pre-transition releases used an inventory of all backends
    # even when only a subset was selected for routing.
    manifest = load_manifest(args.manifest, enabled_kinds, allow_legacy_inventory=True)
    images = {
        "jira": validate_image(args.jira_image, "Jira image"),
        "confluence": validate_image(args.confluence_image, "Confluence image"),
        "imap": validate_image(args.imap_image, "IMAP image"),
        "webdav": validate_image(args.webdav_image, "WebDAV image"),
        "exchange": validate_image(args.exchange_image, "Exchange image"),
    }
    gateway_url = args.agentgateway_url.rstrip("/")
    issuer = args.mcp_issuer.rstrip("/") + "/"
    for value, field in ((gateway_url, "agentgateway URL"), (args.openwebui_url, "Open WebUI URL"), (issuer, "MCP issuer")):
        parsed = urlparse(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            fail(f"{field} must be an absolute HTTPS URL without credentials or fragment")
    if not PATH_PREFIX.fullmatch(args.mcp_path_prefix):
        fail("MCP path prefix must match /mcp/<lowercase-slug>")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", args.mcp_client_id):
        fail("MCP client ID is invalid")
    state_root = Path(args.state_root)
    if not state_root.is_absolute() or ".." in state_root.parts:
        fail("state root must be an absolute installation path")
    base = args.base_agentgateway_config.read_text(encoding="utf-8")
    args.agentgateway_config_out.parent.mkdir(parents=True, exist_ok=True)
    if args.compose_out is not None:
        args.compose_out.parent.mkdir(parents=True, exist_ok=True)
    local_args = (args.local_models_manifest, args.local_instances_profile, args.local_model_generation)
    bundle_args = (args.local_model_bundle, args.local_instances_profile, args.local_model_pins)
    if args.local_model_bundle:
        if not all(bundle_args) or args.local_models_manifest or args.local_model_generation:
            fail("local model bundle requires a trusted profile and image pins")
    elif args.local_model_pins or args.local_model_budgets:
        fail("local model pins and budgets require an active bundle")
    elif any(local_args) and not all(local_args):
        fail("local model readiness, instance profile and generation must be supplied together")
    if args.withdraw_local_models and (any(local_args) or any(bundle_args) or args.local_model_budgets):
        fail("local model withdrawal cannot include a readiness inventory")
    if bool(args.embedding_candidate) != bool(args.embedding_desired) or (
            args.embedding_candidate and (not args.local_model_bundle or not args.local_model_budgets)):
        fail("embedding candidate requires desired config, active bundle and protected budgets")
    if bool(args.chat_candidate) != bool(args.chat_desired) or (
            args.chat_candidate and (not args.local_model_bundle or not args.local_model_budgets)):
        fail("chat candidate requires desired config, active bundle and protected budgets")
    local_ready = local_profile = None
    embedding_candidate = None
    chat_preview = None
    local_generation = args.local_model_generation or ""
    if args.local_model_bundle:
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "reconciles/llama-cpp/model-catalog"))
        from active_bundle import validate_bundle
        bundle = read_protected_json(args.local_model_bundle)
        local_profile = read_protected_json(args.local_instances_profile)
        pins = read_protected_json(args.local_model_pins)
        budgets = read_protected_json(args.local_model_budgets) if args.local_model_budgets else None
        try:
            catalog = json.loads(args.local_model_catalog.read_text(encoding="utf-8"))
            applied, _ = validate_bundle(bundle, local_profile, catalog, pins, budgets)
            if args.embedding_candidate:
                from embedding_candidate import validate_candidate
                embedding_candidate = validate_candidate(read_protected_json(args.embedding_candidate), bundle,
                                                         read_protected_json(args.embedding_desired),
                                                         local_profile, catalog, pins, budgets)
            if args.chat_candidate:
                from chat_candidate import validate_candidate
                candidate = validate_candidate(read_protected_json(args.chat_candidate), bundle,
                                               read_protected_json(args.chat_desired), local_profile,
                                               catalog, pins, budgets)
                chat_preview = {'candidate': candidate}
        except (OSError, ValueError, KeyError) as error:
            fail(f"invalid active local model bundle: {type(error).__name__}")
        local_ready, local_generation = bundle["ready"], applied["generation"]
    elif all(local_args):
        local_ready = read_protected_json(args.local_models_manifest)
        local_profile = read_protected_json(args.local_instances_profile)
    args.agentgateway_config_out.write_text(render_agentgateway(
        base, manifest, gateway_url, issuer, args.mcp_client_id,
        args.openwebui_url.rstrip("/"), args.mcp_path_prefix, local_ready, local_profile,
        local_generation, args.withdraw_local_models, embedding_candidate, enabled_kinds, chat_preview,
    ), encoding="utf-8")
    if args.compose_out is not None:
        args.compose_out.write_text(render_compose(
            manifest, images, issuer, args.mcp_client_id, str(state_root), enabled_kinds,
        ), encoding="utf-8")


if __name__ == "__main__":
    main()
