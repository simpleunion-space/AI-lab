"""Validate the installation-owned OpenAI-compatible provider/model catalog.

Secret values are returned only to callers that must create Docker Secrets;
catalog data contains provider/model IDs, HTTPS endpoints, and Secret names only.
"""
from __future__ import annotations

import hashlib
import json
import re
import ssl
from typing import Any
from components.authentik.attributes import AttributeConfigurationError, resolve_block
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener


MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
PROVIDER_ID = re.compile(r"^[a-z][a-z0-9-]{0,23}$")
SECRET_NAME = re.compile(r"^ai-stand-llm-[a-z][a-z0-9-]{0,23}-[0-9a-f]{24}$")
LEGACY_OPENROUTER_SECRET = re.compile(r"^ai-stand-openrouter-key-[0-9a-f]{24}$")
MAX_MODELS = 128
MAX_PROVIDERS = 16
MAX_MODELS_RESPONSE = 1024 * 1024
ROUTERAI_BASE_URL = "https://routerai.ru/api/v1"
ROUTERAI_TAG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,30}(?:/[a-z0-9][a-z0-9._-]{0,30}){0,3}$")


class ModelCatalogConfigurationError(ValueError):
    pass


# Existing callers and wrappers keep their old exception symbol.
OpenRouterConfigurationError = ModelCatalogConfigurationError


def _array(value: Any, label: str) -> list[Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as error:
            raise ModelCatalogConfigurationError(f"{label} must be a JSON array") from error
    if not isinstance(value, list):
        raise ModelCatalogConfigurationError(f"{label} must be a JSON array")
    return list(value)


def _provider_key(provider_id: str, raw: Any) -> str:
    if not isinstance(raw, str):
        raise ModelCatalogConfigurationError(f"{provider_id} API key is invalid")
    key = raw.strip()
    if len(key) < 20 or len(key) > 512 or any(ord(char) < 33 or ord(char) > 126 for char in key):
        raise ModelCatalogConfigurationError(f"{provider_id} API key is invalid")
    return key


def _https_base_url(value: Any, provider_id: str) -> str:
    if not isinstance(value, str) or value != value.strip() or not value:
        raise ModelCatalogConfigurationError(f"{provider_id} base_url must be an HTTPS URL")
    try:
        parsed = urlsplit(value)
        valid = (parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username
                 and not parsed.password and not parsed.query and not parsed.fragment
                 and not any(char.isspace() for char in value))
        # Reject malformed ports and IPv6 authority syntax while keeping the
        # exact configured path (for example /api/v1).
        _ = parsed.port
    except ValueError:
        valid = False
    if not valid:
        raise ModelCatalogConfigurationError(f"{provider_id} base_url must be an HTTPS URL without credentials or query")
    return value.rstrip("/")


def _safe_model(value: Any, label: str) -> str:
    if not isinstance(value, str) or not MODEL_ID.fullmatch(value) or "*" in value or ".." in value:
        raise ModelCatalogConfigurationError(f"{label} contains an invalid or wildcard model ID")
    return value


def parse_models(value: Any) -> list[str]:
    """Compatibility helper for the legacy OpenRouter model list."""
    models = _array(value, "OpenRouter model attribute")
    if not 1 <= len(models) <= MAX_MODELS:
        raise ModelCatalogConfigurationError("OpenRouter model list must contain 1 to 128 exact model IDs")
    result = [_safe_model(item, "OpenRouter model list") for item in models]
    if len(set(result)) != len(result):
        raise ModelCatalogConfigurationError("OpenRouter model list contains duplicates")
    return sorted(result)


def _catalog_from_attributes(attributes: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
    providers = _array(attributes.get("ai_stand_model_providers"), "ai_stand_model_providers")
    models = _array(attributes.get("ai_stand_model_catalog"), "ai_stand_model_catalog")
    # Older Authentik seeds used this exact placeholder to mark the
    # installation-owned local default. It is not a public model route: the
    # active chat and embedding IDs are rendered from attested runtime state.
    # Normalize only this exact legacy record; malformed or ambiguous local
    # model mappings continue to fail validation below.
    legacy_local_defaults = (
        {"id": "local", "provider": "local", "model": "local"},
        {"id": "local", "provider": "local", "model": "local", "default": True},
    )
    models = [({"id": "local-qwen", "provider": "local", "model": "local-qwen", "default": True}
               if item in legacy_local_defaults else item) for item in models]
    # Local Qwen is owned by the installation profile, not the service
    # account. Keep accepting older explicit declarations, but do not require
    # the administrator to duplicate the installation's default model in
    # Authentik attributes when configuring only external providers.
    if not any(isinstance(item, dict) and item.get("id") == "local" for item in providers):
        providers.append({"id": "local", "type": "installation-local"})
    if not any(isinstance(item, dict) and item.get("provider") == "local" for item in models):
        models.append({"id": "local-qwen", "provider": "local", "model": "local-qwen", "default": True})
    if not 1 <= len(providers) <= MAX_PROVIDERS or not 1 <= len(models) <= MAX_MODELS + 1:
        raise ModelCatalogConfigurationError("Provider/model catalog is empty or exceeds the supported size")

    by_id: dict[str, dict[str, Any]] = {}
    keys: dict[str, str] = {}
    for raw in providers:
        if not isinstance(raw, dict) or set(raw) - {"id", "type", "base_url", "api_key"}:
            raise ModelCatalogConfigurationError("Model provider entry has an unsupported shape")
        provider_id, provider_type = raw.get("id"), raw.get("type")
        if not isinstance(provider_id, str) or not PROVIDER_ID.fullmatch(provider_id):
            raise ModelCatalogConfigurationError("Model provider ID is invalid")
        if provider_id in by_id:
            raise ModelCatalogConfigurationError("Model provider IDs must be unique")
        if provider_id == "local":
            if provider_type != "installation-local" or set(raw) != {"id", "type"}:
                raise ModelCatalogConfigurationError("The local provider is supplied by the installation profile")
        else:
            if provider_type != "openai-compatible" or set(raw) != {"id", "type", "base_url", "api_key"}:
                raise ModelCatalogConfigurationError("External providers must be OpenAI-compatible and provide base_url and api_key")
            _https_base_url(raw.get("base_url"), provider_id)
            keys[provider_id] = _provider_key(provider_id, raw.get("api_key"))
        by_id[provider_id] = raw

    if "local" not in by_id:
        raise ModelCatalogConfigurationError("Provider catalog must include the installation-local provider")

    model_entries: dict[str, list[dict[str, str]]] = {provider_id: [] for provider_id in by_id}
    seen: set[str] = set()
    local_defaults = 0
    for raw in models:
        if not isinstance(raw, dict) or set(raw) - {"id", "provider", "model", "default"}:
            raise ModelCatalogConfigurationError("Model catalog entry has an unsupported shape")
        model_id, provider_id, model = raw.get("id"), raw.get("provider"), raw.get("model")
        if (not isinstance(model_id, str) or not MODEL_ID.fullmatch(model_id) or "*" in model_id or ".." in model_id
                or not isinstance(provider_id, str) or provider_id not in by_id
                or model_id in seen):
            raise ModelCatalogConfigurationError("Model catalog contains an invalid or duplicate entry")
        model = _safe_model(model, "Model catalog")
        seen.add(model_id)
        if provider_id == "local":
            if model_id != "local-qwen" and model_id != f"local/{model}":
                raise ModelCatalogConfigurationError("Local model ID must use its exact local/model prefix")
            if "default" in raw and type(raw["default"]) is not bool:
                raise ModelCatalogConfigurationError("Local model default flag must be a boolean")
            if raw.get("default", model_id == "local-qwen"):
                local_defaults += 1
            continue
        if "default" in raw and type(raw["default"]) is not bool:
            raise ModelCatalogConfigurationError("External model default flag must be a boolean")
        # The installation profile owns the sole Main default (local-qwen).
        # An external catalog flag is accepted as metadata but is never
        # propagated into the provider catalog or used to select a default.
        if model_id != f"{provider_id}/{model}":
            prefix = f"{provider_id}/"
            if model_id == model:
                reason = "public model ID is missing its provider prefix"
            elif model_id.startswith(prefix):
                reason = "public model ID suffix does not match its upstream model ID"
            else:
                reason = "public model ID does not use its declared provider prefix"
            raise ModelCatalogConfigurationError(f"External model mapping for provider {provider_id}: {reason}")
        model_entries[provider_id].append({"id": model_id, "model": model})

    if local_defaults != 1:
        raise ModelCatalogConfigurationError("Model catalog must contain exactly one local chat default")
    for provider_id in by_id:
        if provider_id == "local":
            continue
        if not model_entries[provider_id]:
            raise ModelCatalogConfigurationError(f"{provider_id} requires at least one exact model catalog entry")

    public_providers = []
    for provider_id, raw in sorted(by_id.items()):
        if provider_id == "local":
            continue
        key = keys[provider_id]
        secret = f"ai-stand-llm-{provider_id}-{hashlib.sha256(key.encode()).hexdigest()[:24]}"
        if len(secret) > 64 or not SECRET_NAME.fullmatch(secret):
            raise ModelCatalogConfigurationError("Model provider Secret name is invalid")
        public_providers.append({
            "id": provider_id,
            "type": "openai-compatible",
            "baseUrl": _https_base_url(raw["base_url"], provider_id),
            "secretName": secret,
            "models": sorted(model_entries[provider_id], key=lambda item: item["id"]),
        })
    catalog = {"version": 3, "providers": public_providers}
    return keys, catalog


def _legacy_openrouter(attributes: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
    raw_key = attributes.get("ai_stand_openrouter_api_key")
    raw_models = attributes.get("ai_stand_openrouter_models")
    if raw_key is None and raw_models is None:
        return {}, {"version": 2, "providers": []}
    if not isinstance(raw_key, str) or not raw_key.strip() or raw_models is None:
        raise ModelCatalogConfigurationError("Legacy OpenRouter key and model attributes must be configured together")
    key = _provider_key("openrouter", raw_key)
    models = parse_models(raw_models)
    secret = f"ai-stand-llm-openrouter-{hashlib.sha256(key.encode()).hexdigest()[:24]}"
    provider = {"id": "openrouter", "type": "openai-compatible",
                "baseUrl": "https://openrouter.ai/api/v1", "secretName": secret,
                "models": [{"id": f"openrouter/{model}", "model": model} for model in models]}
    return {"openrouter": key}, {"version": 3, "providers": [provider]}


def configuration(attributes: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
    """Return external provider keys in memory and a secret-free v3 catalog."""
    if not isinstance(attributes, dict):
        raise ModelCatalogConfigurationError("ai-stand model attributes must be an object")
    if "ai_stand_agentgateway" in attributes:
        try:
            block = resolve_block(attributes, "agentgateway", "service")
        except AttributeConfigurationError as error:
            raise ModelCatalogConfigurationError(str(error)) from error
        if "providers" not in block and "models" not in block:
            return {}, {"version": 3, "providers": []}
        if "providers" not in block or "models" not in block:
            raise ModelCatalogConfigurationError("Provider and model catalog attributes must be configured together")
        return _catalog_from_attributes({"ai_stand_model_providers": block["providers"],
                                         "ai_stand_model_catalog": block["models"]})
    new_keys = {"ai_stand_model_providers", "ai_stand_model_catalog"}
    legacy_keys = {"ai_stand_openrouter_api_key", "ai_stand_openrouter_models"}
    has_new = any(key in attributes for key in new_keys)
    has_legacy = any(key in attributes for key in legacy_keys)
    if has_new and has_legacy:
        raise ModelCatalogConfigurationError("Use either the provider/model catalog or legacy OpenRouter attributes, not both")
    if not has_new and not has_legacy:
        return {}, {"version": 3, "providers": []}
    if has_legacy:
        return _legacy_openrouter(attributes)
    if not all(key in attributes for key in new_keys):
        raise ModelCatalogConfigurationError("Provider and model catalog attributes must be configured together")
    return _catalog_from_attributes(attributes)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ModelCatalogConfigurationError("Provider model-list request redirected")


def validate_upstream_models(keys: dict[str, str], catalog: dict[str, Any]) -> None:
    """Confirm every configured external model is an exact upstream /models ID.

    Network errors and HTTP bodies are intentionally discarded so keys and
    provider diagnostics cannot leak to the timer journal.
    """
    if (not isinstance(keys, dict) or not isinstance(catalog, dict)
            or catalog.get("version") not in {2, 3}):
        raise ModelCatalogConfigurationError("Model provider catalog has an invalid schema")
    opener = build_opener(_NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
    for provider in catalog.get("providers", []):
        provider_id = provider.get("id") if isinstance(provider, dict) else None
        secret = provider.get("secretName") if isinstance(provider, dict) else None
        key = keys.get(provider_id) if isinstance(provider_id, str) else None
        base_url = provider.get("baseUrl") if isinstance(provider, dict) else None
        models = provider.get("models") if isinstance(provider, dict) else None
        if (not isinstance(provider_id, str) or not isinstance(key, str)
                or not isinstance(base_url, str) or not isinstance(models, list)
                or not isinstance(secret, str) or not SECRET_NAME.fullmatch(secret)):
            raise ModelCatalogConfigurationError("Model provider catalog is incomplete")
        parsed = urlsplit(base_url)
        if parsed.hostname == "routerai.ru" and base_url != ROUTERAI_BASE_URL:
            raise ModelCatalogConfigurationError("RouterAI must use the pinned API base URL")
        endpoint = urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/") + "/models", "", ""))
        request = Request(endpoint, headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})
        try:
            with opener.open(request, timeout=20) as response:
                if response.status != 200:
                    raise ModelCatalogConfigurationError(f"{provider_id} model-list request failed")
                raw = response.read(MAX_MODELS_RESPONSE + 1)
            if len(raw) > MAX_MODELS_RESPONSE:
                raise ModelCatalogConfigurationError(f"{provider_id} model-list response is too large")
            document = json.loads(raw)
            data = document.get("data") if isinstance(document, dict) else None
            if not isinstance(data, list) or len(data) > 10000:
                raise ModelCatalogConfigurationError(f"{provider_id} model-list response has an invalid shape")
            upstream_ids = {item.get("id") for item in data
                            if isinstance(item, dict) and isinstance(item.get("id"), str)}
            for model in models:
                if not isinstance(model, dict) or model.get("model") not in upstream_ids:
                    raise ModelCatalogConfigurationError(f"{provider_id} configured model is not present in its exact upstream model list")
            if base_url == ROUTERAI_BASE_URL:
                if provider_id != "routerai":
                    raise ModelCatalogConfigurationError("RouterAI must use the provider ID routerai")
                for model in models:
                    model.update(_routerai_model_metadata(opener, model["model"]))
            elif provider_id == "routerai":
                raise ModelCatalogConfigurationError("routerai must use the pinned RouterAI API base URL")
        except ModelCatalogConfigurationError:
            raise
        except (OSError, HTTPError, URLError, TimeoutError, ValueError, json.JSONDecodeError):
            raise ModelCatalogConfigurationError(f"{provider_id} model-list request failed") from None
    catalog["version"] = 3


def _positive_endpoint_integer(value: Any) -> bool:
    return type(value) is int and 0 < value <= 10_000_000


def _routerai_model_metadata(opener, model_id: str) -> dict[str, Any]:
    """Resolve exact endpoint limits and pin routing to endpoints with those limits.

    RouterAI's endpoint list is public and contains no user credentials. We
    require a published context limit and keep only provider tags whose active
    endpoint set can honor the chosen maximum. Prompt limits are not inferred;
    completion limits are preserved only when every selected fallback publishes one.
    """
    parts = model_id.split("/")
    if len(parts) != 2 or any(not part for part in parts):
        raise ModelCatalogConfigurationError("RouterAI model ID must contain one author/model path")
    url = f"{ROUTERAI_BASE_URL}/models/{quote(parts[0], safe='')}/{quote(parts[1], safe='')}/endpoints"
    request = Request(url, headers={"Accept": "application/json"})
    try:
        with opener.open(request, timeout=20) as response:
            if response.status != 200:
                raise ModelCatalogConfigurationError("RouterAI endpoint metadata request failed")
            raw = response.read(MAX_MODELS_RESPONSE + 1)
        if len(raw) > MAX_MODELS_RESPONSE:
            raise ModelCatalogConfigurationError("RouterAI endpoint metadata response is too large")
        document = json.loads(raw)
    except ModelCatalogConfigurationError:
        raise
    except (OSError, HTTPError, URLError, TimeoutError, ValueError, json.JSONDecodeError):
        raise ModelCatalogConfigurationError("RouterAI endpoint metadata request failed") from None

    data = document.get("data") if isinstance(document, dict) else None
    endpoints = data.get("endpoints") if isinstance(data, dict) and data.get("id") == model_id else None
    if not isinstance(endpoints, list) or not 1 <= len(endpoints) <= 512:
        raise ModelCatalogConfigurationError("RouterAI endpoint metadata has an invalid shape")

    # Aggregate by provider tag, because `provider.only` routes to a tag, not
    # an individual endpoint row. Use conservative published bounds across
    # every active endpoint sharing that tag so fallback remains bounded.
    by_tag: dict[str, dict[str, Any]] = {}
    unusable_tags: set[str] = set()
    for item in endpoints:
        if not isinstance(item, dict):
            raise ModelCatalogConfigurationError("RouterAI endpoint metadata has an invalid endpoint")
        status = item.get("status")
        if type(status) is not int:
            tag = item.get("tag")
            if isinstance(tag, str) and ROUTERAI_TAG.fullmatch(tag):
                unusable_tags.add(tag)
            continue
        tag = item.get("tag")
        if not isinstance(tag, str) or not ROUTERAI_TAG.fullmatch(tag):
            if status == 0:
                raise ModelCatalogConfigurationError("RouterAI active endpoint has no valid provider tag")
            continue
        if status != 0:
            # `provider.only` selects provider tags, not endpoint rows. Exclude
            # a tag if RouterAI exposes a non-healthy endpoint under the same
            # tag, since that route could still be selected as an internal
            # fallback.
            unusable_tags.add(tag)
            continue
        context = item.get("context_length")
        completion = item.get("max_completion_tokens")
        supported = item.get("supported_parameters")
        if (not _positive_endpoint_integer(context)
                or (completion is not None and not _positive_endpoint_integer(completion))
                or not isinstance(supported, list)
                or len(supported) > 256
                or any(not isinstance(value, str) for value in supported)):
            unusable_tags.add(tag)
            continue
        endpoint_reasoning = "reasoning_effort" in supported
        current = by_tag.get(tag)
        if current is None:
            by_tag[tag] = {"context": context, "completion": completion,
                           "reasoning": endpoint_reasoning}
        else:
            current["context"] = min(current["context"], context)
            if current["completion"] is None or completion is None:
                current["completion"] = None
            else:
                current["completion"] = min(current["completion"], completion)
            current["reasoning"] = current["reasoning"] and endpoint_reasoning

    for tag in unusable_tags:
        by_tag.pop(tag, None)

    if not by_tag:
        raise ModelCatalogConfigurationError("RouterAI does not publish usable endpoint context metadata")
    reasoning_tags = [tag for tag, value in by_tag.items() if value["reasoning"]]
    # When RouterAI has eligible endpoints advertising reasoning_effort, pin
    # this model to that subset so OpenClaw can safely default it to medium.
    # Models with no such endpoint remain usable without a fabricated
    # reasoning capability.
    reasoning = bool(reasoning_tags)
    candidates = ({tag: value for tag, value in by_tag.items() if value["reasoning"]}
                  if reasoning else by_tag)
    best_context = max(value["context"] for value in candidates.values())
    candidates = {tag: value for tag, value in candidates.items() if value["context"] == best_context}
    selected = candidates
    completion_limits = [value["completion"] for value in selected.values()]
    # RouterAI does not publish max_prompt_tokens consistently. Do not infer
    # a prompt cap from context_length. Preserve maxTokens only when every
    # selected fallback tag publishes a completion limit.
    metadata = {
        "contextWindow": best_context,
        "reasoning": reasoning,
        "providerOnly": sorted(selected),
    }
    if all(value is not None for value in completion_limits):
        metadata["maxTokens"] = min(completion_limits)
    return metadata
