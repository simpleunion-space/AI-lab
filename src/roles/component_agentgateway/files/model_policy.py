"""Administrator-owned model grants shared by Open WebUI and OpenClaw.

Input is a fresh, validated Authentik service-account block and a model
inventory obtained from the protected active catalog. This module is pure:
it never reads credentials, snapshots, environment variables or the network.
"""
from __future__ import annotations

import uuid
from typing import Any

from components.authentik.attributes import AttributeConfigurationError, resolve_block


class ModelPolicyError(ValueError):
    """A value-free error safe to include in diagnostics."""


def _need(condition: bool) -> None:
    if not condition:
        raise ModelPolicyError("invalid_model_grant_policy")


def _subject(value: Any) -> str:
    _need(isinstance(value, str))
    try:
        parsed = str(uuid.UUID(value))
    except (ValueError, AttributeError):
        raise ModelPolicyError("invalid_model_grant_policy") from None
    _need(parsed == value)
    return parsed


def _name(value: Any) -> str:
    _need(isinstance(value, str) and 0 < len(value) <= 256 and value.strip() == value
          and not any(ord(c) < 32 for c in value))
    return value


def model_grant_policy(attributes: dict, issuer: str, model_aliases: dict[str, str],
                       available_models: set[str], *, max_groups: int = 128,
                       max_users: int = 10000) -> dict | None:
    """Return {groups: name->set[wire_id], users: UUID->set[wire_id]}.

    The caller must construct ``model_aliases`` and ``available_models`` from
    the fresh protected catalog, not user attributes. A missing policy returns
    None so the caller can use a protected migration snapshot. Foreign issuer,
    unknown models and ambiguous duplicate aliases reject the whole policy.
    """
    _need(isinstance(issuer, str) and bool(issuer) and isinstance(model_aliases, dict)
          and isinstance(available_models, set)
          and all(isinstance(k, str) and isinstance(v, str) and v in available_models
                  for k, v in model_aliases.items()))
    try:
        block = resolve_block(attributes, "openwebui", "service")
    except AttributeConfigurationError:
        raise ModelPolicyError("invalid_model_grant_policy") from None
    if "model_grants" not in block:
        return None
    grants = block["model_grants"]
    _need(isinstance(grants, dict) and not set(grants) - {"groups", "users"})
    groups, users = grants.get("groups", {}), grants.get("users", [])
    _need(isinstance(groups, dict) and len(groups) <= max_groups
          and isinstance(users, list) and len(users) <= max_users)

    def model_ids(value: Any) -> set[str]:
        _need(isinstance(value, list) and len(value) <= 129)
        result: set[str] = set()
        for item in value:
            _need(isinstance(item, str))
            model_id = model_aliases.get(item, item)
            _need(model_id in available_models and model_id not in result)
            result.add(model_id)
        return result

    group_grants = {}
    for name, value in groups.items():
        _name(name)
        _need(isinstance(value, dict) and set(value) == {"read"})
        group_grants[name] = model_ids(value["read"])
    user_grants = {}
    for value in users:
        _need(isinstance(value, dict) and set(value) == {"issuer", "sub", "read"}
              and value["issuer"] == issuer)
        current = _subject(value["sub"])
        _need(current not in user_grants)
        user_grants[current] = model_ids(value["read"])
    return {"groups": group_grants, "users": user_grants}


def effective_models(policy: dict | None, user_sub: str, is_active: bool,
                     memberships: list[str], *, previous_grants: set[str] | None = None,
                     selected: set[str] | None = None) -> set[str]:
    """Compute permitted models from a complete fresh identity inventory.

    For the pre-policy transition, caller supplies rights from the protected
    prior snapshot; the user's current selection can narrow, never expand it.
    ``None`` denotes an unavailable snapshot/selection and fails closed.
    """
    _subject(user_sub)
    _need(type(is_active) is bool and isinstance(memberships, list)
          and all(isinstance(name, str) for name in memberships))
    if not is_active or "ai-users" not in memberships:
        return set()
    if policy is None:
        _need(isinstance(previous_grants, set) and isinstance(selected, set))
        return previous_grants & selected
    _need(isinstance(policy, dict) and set(policy) == {"groups", "users"}
          and isinstance(policy["groups"], dict) and isinstance(policy["users"], dict))
    result = set(policy["users"].get(user_sub, set()))
    for name in memberships:
        result.update(policy["groups"].get(name, set()))
    return result
