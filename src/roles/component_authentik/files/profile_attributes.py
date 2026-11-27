"""Validate the installation's managed Authentik attributes."""
from __future__ import annotations

from typing import Any

from components.authentik.attributes import AttributeConfigurationError, resolve_block


# Credential-bearing structures are provisioned on the installation. The
# profile can manage the explicitly supported non-secret fields below.
FIELDS = {
    "openwebui": {"default_model": str, "reconcile_seconds": int},
    "openclaw": {"default_agent": str, "default_model": str, "reconcile_seconds": int,
                 "provider_timeout_seconds": int},
    "llama_cpp": {"reconcile_seconds": int},
    "mcp": {"allowed_types": list, "personal_connections": bool, "reconcile_seconds": int},
    "gitea": {"ssh_sync_seconds": int},
    "coder": {"ssh_delivery_seconds": int},
    "portainer": {"reconcile_seconds": int},
}


def managed_attributes(profile: dict) -> dict[str, dict]:
    settings = profile.get("authentik", {})
    if not isinstance(settings, dict):
        raise AttributeConfigurationError("invalid Authentik profile settings")
    attributes = settings.get("profileAccountAttributes", {})
    if not isinstance(attributes, dict):
        raise AttributeConfigurationError("invalid profile account attributes")
    for key, value in attributes.items():
        component = key.removeprefix("ai_stand_")
        fields = FIELDS.get(component, {}) if key == "ai_stand_" + component else {}
        if not fields or not isinstance(value, dict) or type(value.get("version")) is not int:
            raise AttributeConfigurationError("unsupported profile account attribute block")
        version = value["version"]
        if component == "mcp" and version == 2:
            from reconciles._shared.mcp.connection_catalog import ConnectionError, validate_instances

            try:
                validate_instances(value.get("instances"))
            except ConnectionError as error:
                raise AttributeConfigurationError("invalid profile MCP instance catalog") from error
            fields = {**fields, "instances": dict}
        elif version != 1:
            raise AttributeConfigurationError("unsupported profile account attribute block")
        for field, entry in value.items():
            if field == "version":
                continue
            expected = fields.get(field)
            valid = type(entry) is expected
            if valid and expected is str:
                valid = bool(entry) and len(entry) <= 256 and all(32 < ord(char) < 127 for char in entry)
            elif valid and expected is int:
                valid = 1 <= entry <= 86400
            elif valid and expected is list:
                valid = all(isinstance(item, str) and item in {"jira", "confluence", "imap", "webdav", "exchange"}
                            for item in entry) and len(entry) == len(set(entry))
            if not valid:
                raise AttributeConfigurationError("unsupported or invalid managed attribute value")
        resolve_block({key: value}, component, "service")
    return attributes
