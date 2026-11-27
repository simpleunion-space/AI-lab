"""Provision one least-privilege Authentik account from `ak shell` stdin.

This source is streamed to the Authentik server by the maintenance command. The bearer is
written to stdout only for the caller's protected-file pipeline.
"""
import os

from authentik.core.models import Token, TokenIntents, User
from authentik.rbac.models import Permission, Role
from authentik.providers.oauth2.models import OAuth2Provider


ACCOUNT_PERMISSIONS = {
    "read-user": (("user", "view_user"),),
    "read-user-group": (("user", "view_user"), ("group", "view_group")),
}

username = os.environ.get("AK_SERVICE_ACCOUNT", "")
permission_profile = os.environ.get("AK_SERVICE_PERMISSION_PROFILE", "")
permissions = ACCOUNT_PERMISSIONS.get(permission_profile)
if (not username.startswith("ai-stand-") or not username.endswith("-reconsiler")
        or permissions is None):
    raise RuntimeError("unsupported Authentik reconcile account request")

marker_key = "ai_stand_reconcile_service_account"
marker_value = username + "/v1"
user, created = User.objects.get_or_create(
    username=username,
    defaults={
        "name": username,
        "type": "service_account",
        "is_active": True,
        "attributes": {marker_key: marker_value},
    },
)
if (user.type != "service_account" or not user.is_active or user.is_staff or user.is_superuser):
    raise RuntimeError("Authentik reconcile account has unexpected type or privileges")
attributes = dict(user.attributes or {})
if attributes.get(marker_key) not in (None, marker_value):
    raise RuntimeError("Authentik reconcile account marker conflicts")
if attributes.get(marker_key) is None:
    attributes[marker_key] = marker_value
    user.attributes = attributes
    user.save(update_fields=["attributes"])

role, _ = Role.objects.get_or_create(name=username, defaults={"managed": marker_value})
if role.managed != marker_value:
    raise RuntimeError("Authentik reconcile role is not managed by ai-stand")
required = [
    Permission.objects.get(
        content_type__app_label="authentik_core",
        content_type__model=model,
        codename=codename,
    )
    for model, codename in permissions
]
allowed_ids = {item.pk for item in required}
existing_ids = set(role.rolemodelpermission_set.values_list("permission_id", flat=True))
provider = None
provider_permission = None
allowed_objects = set()
if username == "ai-stand-portainer-reconsiler":
    providers = list(OAuth2Provider.objects.filter(name="ai-stand-portainer-oidc")[:2])
    if len(providers) > 1:
        raise RuntimeError("Portainer OAuth provider is ambiguous")
    if providers:
        provider = providers[0]
        provider_permission = Permission.objects.get(
            content_type__app_label="authentik_providers_oauth2", content_type__model="oauth2provider",
            codename="view_oauth2provider")
        allowed_objects.add((provider_permission.pk, str(provider.pk)))
existing_objects = set(role.roleobjectpermission_set.values_list("permission_id", "object_pk"))
if existing_ids - allowed_ids or existing_objects - allowed_objects or role.initialpermissions_set.exists():
    raise RuntimeError("Authentik reconcile role has permissions outside its approved scope")
if user.roles.exclude(pk=role.pk).exists():
    raise RuntimeError("Authentik reconcile account has an unexpected additional role")
if existing_ids != allowed_ids:
    role.assign_perms(required)
actual_ids = set(role.rolemodelpermission_set.values_list("permission_id", flat=True))
if provider is not None and not existing_objects:
    role.assign_perms(provider_permission, provider)
actual_objects = set(role.roleobjectpermission_set.values_list("permission_id", "object_pk"))
if actual_ids != allowed_ids or actual_objects != allowed_objects:
    raise RuntimeError("Authentik reconcile role does not match its approved permissions")
user.roles.add(role)

token, _ = Token.objects.get_or_create(
    identifier=username,
    defaults={"user": user, "intent": TokenIntents.INTENT_API, "expiring": False},
)
if token.user_id != user.pk or token.intent != TokenIntents.INTENT_API:
    raise RuntimeError("Authentik reconcile token has an unexpected owner or intent")
if token.expiring:
    token.expiring = False
    token.expires = None
    token.save(update_fields=["expiring", "expires"])

print("AI_STAND_RECONCILER_TOKEN " + token.key)
