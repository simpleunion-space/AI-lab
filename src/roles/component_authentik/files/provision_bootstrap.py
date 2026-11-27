"""Run inside Authentik's Django shell to verify the native bootstrap identity."""
import os

from authentik.core.models import Token, TokenIntents, User
from django.db import transaction


with transaction.atomic():
    user = User.objects.select_for_update().get(username=os.environ["AK_EXPECTED_USERNAME"])
    if not user.is_active or not user.is_superuser:
        raise RuntimeError("Authentik bootstrap identity has unexpected privileges")
    password = os.environ["AK_EXPECTED_PASSWORD"]
    if not user.check_password(password):
        user.set_password(password)
        user.save(update_fields=["password"])
    token, _ = Token.objects.get_or_create(
        identifier="ai-stand-bootstrap-token",
        defaults={"user": user, "intent": TokenIntents.INTENT_API, "expiring": False},
    )
    if token.user_id != user.pk or token.intent != TokenIntents.INTENT_API or token.expiring:
        raise RuntimeError("Authentik bootstrap token has unexpected metadata")
print("AK_BOOTSTRAP_TOKEN " + token.key)
