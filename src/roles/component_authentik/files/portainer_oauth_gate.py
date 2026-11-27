"""Read/change only Portainer application bindings, executed via `ak shell`."""
import base64
import json
import math
import os

from django.db import transaction
from authentik.core.models import Application, User
from authentik.policies.models import PolicyBinding
from authentik.providers.oauth2.models import OAuth2Provider
from authentik.lib.utils.time import timedelta_from_string

mode = os.environ.get("AI_STAND_PORTAINER_GATE_MODE", "")
if mode not in ("snapshot", "close", "verify", "restore"):
    raise RuntimeError("invalid gate operation")

with transaction.atomic():
    app = Application.objects.select_for_update().get(slug="portainer")
    provider = OAuth2Provider.objects.select_for_update().get(name="ai-stand-portainer-oidc")
    service = User.objects.get(username="ai-stand-portainer-reconsiler")
    if (app.provider_id != provider.pk or app.policy_engine_mode != "any" or provider.client_id != "portainer"
            or service.type != "service_account" or not service.is_active):
        raise RuntimeError("gate target invalid")
    try:
        ttl = math.ceil(timedelta_from_string(provider.access_code_validity).total_seconds())
    except (ValueError, OverflowError, TypeError):
        raise RuntimeError("provider code TTL invalid") from None
    if not 1 <= ttl <= 3600:
        raise RuntimeError("provider code TTL unsupported")
    rows = list(PolicyBinding.objects.select_for_update().filter(target=app).order_by("pk"))
    def describe(binding):
        return {"id": str(binding.pk), "user": binding.user_id,
                "group": str(binding.group_id) if binding.group_id is not None else None,
                "policy": str(binding.policy_id) if binding.policy_id is not None else None,
                "order": binding.order, "enabled": binding.enabled, "negate": binding.negate,
                "timeout": binding.timeout, "failure_result": binding.failure_result}
    current = {"version": 1, "application": str(app.pk), "provider": provider.pk,
               "service_user": service.pk, "code_ttl_seconds": ttl, "bindings": [describe(row) for row in rows]}
    service_bindings = [row for row in current["bindings"] if row["user"] == service.pk and row["group"] is None
                        and row["policy"] is None and row["enabled"] and not row["negate"]]
    if len(service_bindings) != 1:
        raise RuntimeError("service gate binding unavailable")
    service_id = service_bindings[0]["id"]
    if mode == "snapshot":
        result = current
    else:
        expected = json.loads(base64.b64decode(os.environ["AI_STAND_PORTAINER_GATE_EXPECTED"], validate=True))
        if not isinstance(expected, dict) or set(expected) != set(current):
            raise RuntimeError("gate journal invalid")
        closed = dict(expected)
        closed["bindings"] = [{**row, "enabled": row["id"] == service_id} for row in expected["bindings"]]
        if mode == "close":
            if current != expected and current != closed:
                raise RuntimeError("gate bindings changed before close")
            if current == expected:
                for row in rows:
                    if str(row.pk) != service_id and row.enabled:
                        row.enabled = False
                        row.save(update_fields=["enabled"])
            result = {"status": "closed"}
        elif mode == "verify":
            if current != closed:
                raise RuntimeError("gate bindings changed")
            result = {"status": "closed"}
        else:
            if current not in (closed, expected):
                raise RuntimeError("gate bindings changed before restoration")
            if current == closed:
                originals = {row["id"]: row["enabled"] for row in expected["bindings"]}
                for row in rows:
                    desired = originals[str(row.pk)]
                    if row.enabled != desired:
                        row.enabled = desired
                        row.save(update_fields=["enabled"])
            result = {"status": "restored"}
print("AI_STAND_GATE " + json.dumps(result, separators=(",", ":")))
