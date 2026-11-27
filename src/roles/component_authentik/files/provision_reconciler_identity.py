"""Provision an Authentik identity-only reconcile account through ``ak shell``."""
import os

from authentik.core.models import Token, User


ACCOUNTS = {
    "ai-stand-certbot-reconsiler",
    "ai-stand-nginx-reconsiler",
}
username = os.environ.get("AK_SERVICE_ACCOUNT", "")
if username not in ACCOUNTS:
    raise RuntimeError("unsupported Authentik identity-only account request")

marker_key = "ai_stand_reconcile_service_account"
marker_value = username + "/v1"
user, _ = User.objects.get_or_create(
    username=username,
    defaults={
        "name": username,
        "type": "service_account",
        "is_active": True,
        "attributes": {marker_key: marker_value},
    },
)
if (user.type != "service_account" or not user.is_active or user.is_staff or user.is_superuser
        or user.roles.exists()):
    raise RuntimeError("Authentik identity-only account has unexpected privileges")
attributes = dict(user.attributes or {})
if attributes.get(marker_key) not in (None, marker_value):
    raise RuntimeError("Authentik identity-only account marker conflicts")
if Token.objects.filter(user=user).exists():
    raise RuntimeError("Authentik identity-only account unexpectedly has a token")
if attributes.get(marker_key) is None:
    attributes[marker_key] = marker_value
    user.attributes = attributes
    user.save(update_fields=["attributes"])

print("AI_STAND_RECONCILER_IDENTITY_READY " + username)
