"""Read only the Portainer OAuth identity ownership facts, never the key."""
import hashlib
import json
from authentik.core.models import Application, Token, User
from authentik.policies.models import PolicyBinding

user = User.objects.get(username="ai-stand-portainer-reconsiler")
app = Application.objects.get(slug="portainer")
tokens = Token.objects.filter(identifier="ai-stand-portainer-reconsiler-portainer-app-password")
bindings = PolicyBinding.objects.filter(target=app, user=user).order_by("order")
result = {
    "user_pk": user.pk,
    "user_uuid": str(user.uuid),
    "email": user.email,
    "tokens": [{"pk": str(t.pk), "owner": t.user_id, "intent": t.intent, "expiring": t.expiring,
                "key_sha256": hashlib.sha256(t.key.encode()).hexdigest()} for t in tokens],
    "bindings": [{"pk": str(b.pk), "order": b.order, "enabled": b.enabled, "negate": b.negate,
                  "group_id": str(b.group_id) if b.group_id is not None else None,
                  "policy_id": str(b.policy_id) if b.policy_id is not None else None} for b in bindings],
}
print("AI_STAND_VALUE " + json.dumps(result, separators=(",", ":")))
