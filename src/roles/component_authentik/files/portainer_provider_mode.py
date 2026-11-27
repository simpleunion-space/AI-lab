"""Compare-and-update the single Portainer OAuth subject mode via `ak shell`."""
import json
import os
from django.db import transaction
from authentik.core.models import Application
from authentik.providers.oauth2.models import OAuth2Provider

expected = os.environ.get("AI_STAND_PORTAINER_PROVIDER_EXPECTED", "")
desired = os.environ.get("AI_STAND_PORTAINER_PROVIDER_DESIRED", "")
provider_id = os.environ.get("AI_STAND_PORTAINER_PROVIDER_ID", "")
if (expected not in ("user_email", "user_uuid") or desired not in ("user_email", "user_uuid")
        or not provider_id.isdecimal() or int(provider_id) <= 0):
    raise RuntimeError("invalid provider mode")
with transaction.atomic():
    app = Application.objects.select_for_update().get(slug="portainer")
    provider = OAuth2Provider.objects.select_for_update().get(name="ai-stand-portainer-oidc")
    if (app.provider_id != provider.pk or provider.pk != int(provider_id) or provider.client_id != "portainer"
            or not isinstance(globals().get("AI_STAND_EXPECTED_CLIENT_SECRET"), str)
            or provider.client_secret != AI_STAND_EXPECTED_CLIENT_SECRET):
        raise RuntimeError("provider identity mismatch")
    if provider.sub_mode not in (expected, desired):
        raise RuntimeError("provider mode conflict")
    if provider.sub_mode != desired:
        provider.sub_mode = desired
        provider.save(update_fields=["sub_mode"])
    print("AI_STAND_PROVIDER " + json.dumps({"provider": provider.pk, "sub_mode": provider.sub_mode}))
