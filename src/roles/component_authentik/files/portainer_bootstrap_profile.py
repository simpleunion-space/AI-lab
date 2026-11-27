"""Snapshot or conditionally undo the Portainer token in Authentik `ak shell`.

The caller supplies ACTION, BEFORE and ISSUED through stdin, never argv. The
snapshot contains secret material and must only be saved in a root-only journal.
"""
import json
from django.db import transaction
from authentik.core.models import User

if ACTION not in ("snapshot", "restore"):
    raise RuntimeError("unsupported profile operation")

with transaction.atomic():
    owner = User.objects.select_for_update().get(username="ai-stand")
    attrs = dict(owner.attributes or {})
    if "ai_stand_portainer" in attrs and not isinstance(attrs["ai_stand_portainer"], dict):
        raise RuntimeError("portainer block invalid")
    if ACTION == "snapshot":
        result = {"present": "ai_stand_portainer" in attrs,
                  "block": dict(attrs.get("ai_stand_portainer") or {})}
    else:
        if (not isinstance(BEFORE, dict) or set(BEFORE) != {"present", "block"}
                or type(BEFORE["present"]) is not bool or not isinstance(BEFORE["block"], dict)
                or not isinstance(ISSUED, str) or not ISSUED):
            raise RuntimeError("recovery input invalid")
        old_block = BEFORE["block"]
        if BEFORE["present"] and "ai_stand_portainer" not in attrs:
            raise RuntimeError("profile block disappeared")
        block = dict(attrs.get("ai_stand_portainer") or {})
        if "version" in old_block and block.get("version") != old_block["version"]:
            raise RuntimeError("profile version changed")
        old_token = old_block.get("reconcile_api_token")
        current = block.get("reconcile_api_token")
        if current == old_token:
            result = {"status": "unchanged"}
        else:
            if current != ISSUED or old_token not in (None, ""):
                raise RuntimeError("profile token changed concurrently")
            if "reconcile_api_token" in old_block:
                block["reconcile_api_token"] = old_token
            else:
                block.pop("reconcile_api_token", None)
            if not BEFORE["present"] and block == {"version": 1}:
                attrs.pop("ai_stand_portainer", None)
            else:
                attrs["ai_stand_portainer"] = block
            owner.attributes = attrs
            owner.save(update_fields=["attributes"])
            result = {"status": "restored"}
print("AI_STAND_PORTAINER_PROFILE " + json.dumps(result, separators=(",", ":")))
