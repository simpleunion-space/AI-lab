"""Versioned Authentik component attributes and legacy migration.

All operations are pure and keep credentials in memory. Callers must control
access to the returned data and must not log it. This module does not write to
Authentik: its user PATCH replaces the complete attributes object and requires
an externally serialized read/backup/write operation.
"""
from __future__ import annotations

import copy
import json
from typing import Any


class AttributeConfigurationError(ValueError):
    """A safe-to-log error that never includes attribute values."""


_MISSING = object()
_MAX_JSON_BYTES = 1_048_576
_COMPONENTS = frozenset({"llama_cpp", "agentgateway", "openwebui", "openclaw", "mcp", "gitea", "coder", "portainer"})
_FIELDS = {
    "service": {
        "llama_cpp": {"version", "download", "inference", "reconcile_seconds"},
        "agentgateway": {"version", "providers", "models"},
        "openwebui": {"version", "default_model", "model_grants", "reconcile_seconds"},
        "openclaw": {"version", "agent_catalog", "default_agent", "default_model", "memory",
                     "integrations", "provider_timeout_seconds", "reconcile_seconds"},
        "mcp": {"version", "allowed_types", "personal_connections", "reconcile_seconds", "shared_endpoints", "status"},
        "gitea": {"version", "ssh_sync_seconds", "ssh", "reconcile_api_token"},
        "coder": {"version", "ssh_delivery_seconds"},
        "portainer": {"version", "reconcile_api_token", "reconcile_seconds", "admins_group", "login_aliases"},
    },
    "user": {
        "llama_cpp": {"version"}, "agentgateway": {"version"}, "openwebui": {"version"},
        "openclaw": {"version", "agents", "default_agent", "models", "telegram"},
        "mcp": {"version", "shared_credentials", "connections", "status"},
        "gitea": {"version", "ssh"}, "coder": {"version"}, "portainer": {"version"},
    },
}
_MCP_INSTANCE_FIELDS = {
    "service": {"version", "instances", "allowed_types", "personal_connections", "reconcile_seconds", "status"},
    "user": {"version", "connections", "status"},
}
_STRUCTURED = frozenset({
    "ai_stand_agent_catalog", "ai_stand_agents", "ai_stand_allowed_models",
    "ai_stand_model_providers", "ai_stand_model_catalog", "ai_stand_openrouter_models",
    "ai_stand_telegram", "ai_stand_telegram_groups", "ai_stand_mcp_shared_endpoints",
    "ai_stand_mcp_shared_credentials", "ai_stand_mcp_connections",
})


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise AttributeConfigurationError("Duplicate JSON attribute key")
        result[key] = value
    return result


def _invalid_json_constant(_value: str) -> None:
    raise AttributeConfigurationError("Non-finite JSON attribute value")


def _load_json(value: str) -> Any:
    return json.loads(value, object_pairs_hook=_json_object, parse_constant=_invalid_json_constant)


def json_equal(left: Any, right: Any) -> bool:
    """Compare JSON without treating booleans and numeric values as equal."""
    try:
        options = {"sort_keys": True, "ensure_ascii": False, "allow_nan": False,
                   "separators": (",", ":")}
        return json.dumps(left, **options) == json.dumps(right, **options)
    except (TypeError, ValueError) as error:
        raise AttributeConfigurationError("Attributes must contain valid JSON values") from error


def _structured(value: Any, key: str) -> Any:
    if key in _STRUCTURED and isinstance(value, str) and value.strip():
        if len(value.encode("utf-8")) > _MAX_JSON_BYTES:
            raise AttributeConfigurationError(f"{key} exceeds the attribute size limit")
        try:
            return _load_json(value)
        except (ValueError, TypeError) as error:
            raise AttributeConfigurationError(f"{key} must contain valid JSON") from error
    return copy.deepcopy(value)


def _merge(target: dict[str, Any], path: tuple[str, ...], value: Any, label: str) -> None:
    cursor = target
    for part in path[:-1]:
        item = cursor.setdefault(part, {})
        if not isinstance(item, dict):
            raise AttributeConfigurationError(f"{label} has an invalid nested object")
        cursor = item
    if path[-1] in cursor and not json_equal(cursor[path[-1]], value):
        raise AttributeConfigurationError(f"Conflicting attribute values for {label}")
    cursor[path[-1]] = copy.deepcopy(value)


def is_legacy_mcp_status(value: Any) -> bool:
    """Recognize the exact old reconciler-owned status, never a user config."""
    return (isinstance(value, dict)
            and set(value) == {"credentialSource", "checkedAt", "services"}
            and value.get("credentialSource") == "authentik-attributes"
            and isinstance(value.get("checkedAt"), str)
            and isinstance(value.get("services"), dict))


def _legacy(attributes: dict[str, Any], component: str, scope: str) -> tuple[dict[str, Any], set[str]]:
    result: dict[str, Any] = {}
    consumed: set[str] = set()

    def add(key: str, *path: str) -> None:
        if key not in attributes:
            return
        value = _structured(attributes[key], key)
        # Existing optional structured fields treat an empty value as absent.
        if value is None or (key in _STRUCTURED and value == ""):
            consumed.add(key)
            return
        _merge(result, path, value, f"ai_stand_{component}.{'.'.join(path)}")
        consumed.add(key)

    if component == "openclaw":
        if scope == "service":
            add("ai_stand_agent_catalog", "agent_catalog")
        else:
            add("ai_stand_agents", "agents")
            add("ai_stand_default_agent", "default_agent")
            add("ai_stand_allowed_models", "models")
            nested = attributes.get("ai_stand_telegram", _MISSING)
            if nested is not _MISSING:
                nested = _structured(nested, "ai_stand_telegram")
                if not isinstance(nested, dict) or set(nested) - {"bot_token", "sender_id", "user_id", "groups"}:
                    raise AttributeConfigurationError("ai_stand_telegram has an invalid shape")
                if any(attributes.get(key) not in (None, "") for key in (
                        "ai_stand_telegram_bot_token", "ai_stand_telegram_user_id", "ai_stand_telegram_groups")):
                    # The existing runtime rejects this combination even when
                    # values look equivalent. Do not silently enable Telegram.
                    raise AttributeConfigurationError("Conflicting legacy Telegram attributes")
                for old, new in (("bot_token", "bot_token"), ("sender_id", "user_id"),
                                 ("user_id", "user_id"), ("groups", "groups")):
                    if old in nested:
                        _merge(result, ("telegram", new), _structured(nested[old],
                               "ai_stand_telegram_groups" if old == "groups" else old),
                               f"ai_stand_openclaw.telegram.{new}")
                consumed.add("ai_stand_telegram")
            if nested is _MISSING:
                add("ai_stand_telegram_bot_token", "telegram", "bot_token")
                add("ai_stand_telegram_user_id", "telegram", "user_id")
                add("ai_stand_telegram_groups", "telegram", "groups")
            else:
                consumed.update(key for key in (
                    "ai_stand_telegram_bot_token", "ai_stand_telegram_user_id", "ai_stand_telegram_groups"
                ) if key in attributes)
    elif component == "agentgateway" and scope == "service":
        add("ai_stand_model_providers", "providers")
        add("ai_stand_model_catalog", "models")
        legacy_key = attributes.get("ai_stand_openrouter_api_key", _MISSING)
        legacy_models = attributes.get("ai_stand_openrouter_models", _MISSING)
        if legacy_key is not _MISSING or legacy_models is not _MISSING:
            if legacy_key is _MISSING or legacy_models is _MISSING:
                raise AttributeConfigurationError("Legacy OpenRouter configuration is incomplete")
            if "providers" in result or "models" in result:
                raise AttributeConfigurationError("Conflicting legacy provider configurations")
            models = _structured(legacy_models, "ai_stand_openrouter_models")
            if not isinstance(models, list) or not models or any(not isinstance(m, str) or not m for m in models):
                raise AttributeConfigurationError("Legacy OpenRouter model list is invalid")
            result["providers"] = [{"id": "openrouter", "type": "openai-compatible",
                                    "base_url": "https://openrouter.ai/api/v1", "api_key": legacy_key}]
            result["models"] = [{"id": f"openrouter/{model}", "provider": "openrouter", "model": model}
                                for model in sorted(models)]
            consumed.update({"ai_stand_openrouter_api_key", "ai_stand_openrouter_models"})
    elif component == "mcp":
        if scope == "service":
            add("ai_stand_mcp_shared_endpoints", "shared_endpoints")
        else:
            add("ai_stand_mcp_shared_credentials", "shared_credentials")
            add("ai_stand_mcp_connections", "connections")
        if is_legacy_mcp_status(attributes.get("ai_stand_mcp")):
            result["status"] = copy.deepcopy(attributes["ai_stand_mcp"])
    elif component == "gitea":
        add("ai_stand_git_ssh_public_key", "ssh", "public_key")
        add("ai_stand_git_ssh_private_key", "ssh", "private_key")
        add("ai_stand_git_ssh_passphrase", "ssh", "passphrase")
    return result, consumed


def _contains_equal(block: dict[str, Any], legacy: dict[str, Any], component: str) -> None:
    for key, value in legacy.items():
        current = block.get(key, _MISSING)
        if isinstance(value, dict) and isinstance(current, dict):
            _contains_equal(current, value, component)
        elif current is _MISSING or not json_equal(current, value):
            raise AttributeConfigurationError(f"Conflicting legacy and component attributes for ai_stand_{component}")


def resolve_block(attributes: dict[str, Any], component: str, scope: str) -> dict[str, Any]:
    """Read a canonical block, rejecting ambiguity and never logging values.

    ``scope`` is ``service`` for the installation account, otherwise ``user``.
    The result must be validated by the component before it is applied.
    """
    if not isinstance(attributes, dict) or component not in _COMPONENTS or scope not in {"service", "user"}:
        raise AttributeConfigurationError("Invalid component attributes request")
    key = f"ai_stand_{component}"
    raw = attributes.get(key, _MISSING)
    if raw is not _MISSING and isinstance(raw, str):
        if len(raw.encode("utf-8")) > _MAX_JSON_BYTES:
            raise AttributeConfigurationError(f"{key} exceeds the attribute size limit")
        try:
            raw = _load_json(raw)
        except ValueError as error:
            raise AttributeConfigurationError(f"{key} must contain a JSON object") from error
    legacy, _ = _legacy(attributes, component, scope)
    if raw is _MISSING or (component == "mcp" and is_legacy_mcp_status(raw)):
        return {"version": 1, **legacy}
    if component == "mcp" and isinstance(raw, dict) and type(raw.get("version")) is int and raw["version"] == 2:
        if (set(raw) - _MCP_INSTANCE_FIELDS[scope] or legacy.keys() - {"status"}
                or (scope == "service" and not isinstance(raw.get("instances"), dict))
                or (scope == "user" and not isinstance(raw.get("connections", []), list))):
            raise AttributeConfigurationError("ai_stand_mcp has invalid or mixed version 2 fields")
        _contains_equal(raw, legacy, component)
        return copy.deepcopy(raw)
    if (not isinstance(raw, dict) or type(raw.get("version")) is not int or raw["version"] != 1
            or set(raw) - _FIELDS[scope][component]):
        raise AttributeConfigurationError(f"{key} must be a version 1 object")
    _contains_equal(raw, legacy, component)
    return copy.deepcopy(raw)


def migrate_attributes(attributes: dict[str, Any], scope: str, *,
                       components: frozenset[str] | None = None) -> dict[str, Any]:
    """Return a migrated copy, retaining unrelated fields and removing mapped keys.

    Existing component blocks are never augmented or overwritten: all mapped
    legacy values must already match them. Callers must save a protected backup
    and serialize the complete Authentik read/patch operation.
    """
    if not isinstance(attributes, dict) or scope not in {"service", "user"}:
        raise AttributeConfigurationError("Invalid migration request")
    if components is not None and (not isinstance(components, frozenset)
                                   or not components or not components <= _COMPONENTS):
        raise AttributeConfigurationError("Invalid component migration selection")
    output = copy.deepcopy(attributes)
    for component in sorted(_COMPONENTS if components is None else components):
        legacy, consumed = _legacy(attributes, component, scope)
        if not legacy and not consumed:
            # Still validate an existing block rather than accepting invalid input.
            if f"ai_stand_{component}" in attributes:
                resolve_block(attributes, component, scope)
            continue
        key = f"ai_stand_{component}"
        raw = attributes.get(key, _MISSING)
        if raw is not _MISSING and not (component == "mcp" and is_legacy_mcp_status(raw)):
            resolve_block(attributes, component, scope)
        elif legacy:
            output[key] = {"version": 1, **legacy}
        for name in consumed:
            output.pop(name, None)
    return output
