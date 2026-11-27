"""Compare-and-restore only the Portainer service OAuth identity preimage."""
import hashlib
import json
from django.db import transaction
from authentik.core.models import Application, Token, TokenIntents, User
from authentik.policies.models import PolicyBinding

with transaction.atomic():
    user = User.objects.select_for_update().get(username="ai-stand-portainer-reconsiler")
    app = Application.objects.select_for_update().get(slug="portainer")
    tokens = list(Token.objects.select_for_update().filter(identifier="ai-stand-portainer-reconsiler-portainer-app-password"))
    bindings = list(PolicyBinding.objects.select_for_update().filter(target=app, user=user).order_by("order"))
    actual = {
        "user_pk": user.pk, "user_uuid": str(user.uuid), "email": user.email,
        "tokens": [{"pk": str(t.pk), "owner": t.user_id, "intent": t.intent, "expiring": t.expiring,
                    "key_sha256": hashlib.sha256(t.key.encode()).hexdigest()} for t in tokens],
        "bindings": [{"pk": str(b.pk), "order": b.order, "enabled": b.enabled, "negate": b.negate,
                      "group_id": str(b.group_id) if b.group_id is not None else None,
                      "policy_id": str(b.policy_id) if b.policy_id is not None else None} for b in bindings],
    }
    before = {k: v for k, v in BEFORE.items() if k != "file_sha256"}
    after = {k: v for k, v in AFTER.items() if k != "file_sha256"}
    if actual == before:
        outcome = "unchanged"
    elif actual != after:
        raise RuntimeError("identity_changed_concurrently")
    else:
        if before["tokens"] != after["tokens"]:
            if (before["tokens"] or len(tokens) != 1 or tokens[0].user_id != user.pk
                    or tokens[0].intent != TokenIntents.INTENT_APP_PASSWORD or tokens[0].expiring):
                raise RuntimeError("token_ownership_unverified")
            tokens[0].delete()
        if before["bindings"] != after["bindings"]:
            if before["bindings"] or len(bindings) != 1:
                raise RuntimeError("binding_ownership_unverified")
            bindings[0].delete()
        if before["email"] != after["email"]:
            if before["email"]:
                raise RuntimeError("email_ownership_unverified")
            user.email = before["email"]
            user.save(update_fields=["email"])
        outcome = "restored"
print("AI_STAND_VALUE " + json.dumps({"status": outcome}, separators=(",", ":")))
