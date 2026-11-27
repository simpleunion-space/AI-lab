"""Prepare the Portainer reconciler's Authentik OAuth identity in `ak shell`.

The caller must pipe stdout directly into a protected secret file. No initial
administrator credential or Portainer API key is emitted by this helper.
"""
import os
import re

from django.db import transaction
from authentik.core.models import Application, Token, TokenIntents, User
from authentik.policies.models import PolicyBinding


USERNAME = "ai-stand-portainer-reconsiler"
MARKER = USERNAME + "/v1"
domain = os.environ.get("AI_STAND_PORTAINER_SERVICE_EMAIL_DOMAIN", "")
if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?", domain) or ".." in domain:
    raise RuntimeError("invalid_service_email_domain")
email = USERNAME + "@" + domain.lower()

with transaction.atomic():
    user = User.objects.select_for_update().get(username=USERNAME)
    if (user.type != "service_account" or not user.is_active or user.is_staff or user.is_superuser
            or (user.attributes or {}).get("ai_stand_reconcile_service_account") != MARKER):
        raise RuntimeError("unexpected_service_identity")
    if user.email and user.email.lower() != email:
        raise RuntimeError("service_email_conflict")
    if User.objects.exclude(pk=user.pk).filter(email__iexact=email).exists():
        raise RuntimeError("service_email_not_unique")
    if not user.email:
        user.email = email
        user.save(update_fields=["email"])

    application = Application.objects.select_for_update().get(slug="portainer")
    if application.policy_engine_mode != "any":
        raise RuntimeError("unsupported_application_binding_mode")
    bindings = PolicyBinding.objects.filter(target=application, user=user)
    if bindings.count() > 1:
        raise RuntimeError("ambiguous_application_binding")
    binding = bindings.first()
    if binding:
        if (not binding.enabled or binding.negate or binding.group_id is not None
                or binding.policy_id is not None):
            raise RuntimeError("unexpected_application_binding")
    else:
        used = set(PolicyBinding.objects.filter(target=application).values_list("order", flat=True))
        order = next((value for value in range(1000, 2000) if value not in used), None)
        if order is None:
            raise RuntimeError("application_binding_order_exhausted")
        PolicyBinding.objects.create(target=application, user=user, enabled=True, negate=False,
                                     order=order, timeout=30, failure_result=False)

    token, _ = Token.objects.get_or_create(
        identifier=USERNAME + "-portainer-app-password",
        defaults={"user": user, "intent": TokenIntents.INTENT_APP_PASSWORD, "expiring": False},
    )
    if token.user_id != user.pk or token.intent != TokenIntents.INTENT_APP_PASSWORD or token.expiring:
        raise RuntimeError("unexpected_app_password")

print("AI_STAND_PORTAINER_APP_PASSWORD " + token.key)
