"""Run inside Authentik's Django shell to ensure the shared profile owner."""
from authentik.core.models import User
from django.db import transaction


with transaction.atomic():
    marker_key = "ai_stand_profile_account"
    marker_value = "ai-stand/profile-owner/v1"
    user, _ = User.objects.get_or_create(
        username="ai-stand",
        defaults={"name": "ai-stand installation profile", "type": "service_account", "is_active": True,
                  "attributes": {marker_key: marker_value}},
    )
    if (user.type != "service_account" or not user.is_active or user.is_staff or user.is_superuser
            or user.roles.exists()):
        raise RuntimeError("ai-stand profile owner has unexpected type or privileges")
    attributes = dict(user.attributes or {})
    if attributes.get(marker_key) not in (None, marker_value):
        raise RuntimeError("ai-stand profile owner has an unexpected marker")
    if marker_key not in attributes:
        attributes[marker_key] = marker_value
        user.attributes = attributes
        user.save(update_fields=["attributes"])
print("AI_STAND_PROFILE_ACCOUNT_READY")
