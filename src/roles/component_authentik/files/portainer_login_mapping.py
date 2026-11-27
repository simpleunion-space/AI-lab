"""Capture or update the dedicated Portainer OAuth scope inside `ak shell`."""
import json

from django.db import transaction

from authentik.core.models import Application, User
from authentik.providers.oauth2.models import OAuth2Provider, ScopeMapping


NAME = "ai-stand Portainer login"
MANAGED = "ai-stand/portainer-login"
CLAIM = "portainer_login"
EXPRESSION = """profile = ak_user_by(username="ai-stand")
if profile is None or not profile.is_active or not request.user.is_active:
    return {}
owner = str(request.user.uuid)
service = ak_user_by(username="ai-stand-portainer-reconsiler")
if service is not None and service.is_active and service.type == "service_account" and owner == str(service.uuid):
    return {"portainer_login": owner}
settings = profile.attributes.get("ai_stand_portainer", {})
aliases = settings.get("login_aliases", {})
if aliases != expected_aliases:
    return {}
if not ak_is_group_member(request.user, name=settings.get("admins_group", "ai-admins")):
    return {}
name = aliases.get(owner)
return {"portainer_login": name} if name else {}
"""


def expression(aliases):
    return "expected_aliases = " + repr(dict(sorted(aliases.items()))) + "\n" + EXPRESSION


def snapshot(profile, provider, mapping):
    block = profile.attributes.get("ai_stand_portainer")
    if not isinstance(block, dict) or block.get("version") != 1:
        raise ValueError("portainer_profile_unverified")
    aliases = block.get("login_aliases")
    if mapping is not None and (mapping.name != NAME or mapping.managed != MANAGED
                                or mapping.scope_name != CLAIM or not isinstance(aliases, dict)
                                or mapping.expression != expression(aliases)):
        raise ValueError("portainer_mapping_conflict")
    other = ScopeMapping.objects.filter(scope_name=CLAIM, pk__in=provider.property_mappings.values("pk"))
    if other.exclude(pk=mapping.pk if mapping else None).exists():
        raise ValueError("portainer_scope_conflict")
    return {
        "present": mapping is not None,
        "attached": mapping is not None and provider.property_mappings.filter(pk=mapping.pk).exists(),
        "aliases": aliases,
    }


def run(operation):
    with transaction.atomic():
        app = Application.objects.select_for_update().get(slug="portainer")
        provider = OAuth2Provider.objects.select_for_update().get(name="ai-stand-portainer-oidc")
        owner = User.objects.select_for_update().get(username="ai-stand")
        if (app.provider_id != provider.pk or provider.pk != operation["provider"]
                or provider.client_id != "portainer" or provider.sub_mode != "user_uuid"
                or owner.type != "service_account" or not owner.is_active):
            raise ValueError("portainer_provider_unverified")
        mappings = list(ScopeMapping.objects.select_for_update().filter(name=NAME)[:2])
        if len(mappings) > 1:
            raise ValueError("portainer_mapping_conflict")
        mapping = mappings[0] if mappings else None
        current = snapshot(owner, provider, mapping)
        if "expected" not in operation or current == operation["target"]:
            return current
        if current != operation["expected"]:
            raise ValueError("portainer_mapping_changed")
        target = operation["target"]
        if target["present"] and mapping is None:
            mapping = ScopeMapping.objects.create(
                name=NAME, managed=MANAGED, scope_name=CLAIM,
                description="Registered Portainer login names", expression=expression(target["aliases"]),
            )
        if mapping is not None:
            if target["attached"]:
                desired_expression = expression(target["aliases"])
                if mapping.expression != desired_expression:
                    mapping.expression = desired_expression
                    mapping.save(update_fields=["expression"])
                provider.property_mappings.add(mapping)
            else:
                provider.property_mappings.remove(mapping)
                if not target["present"]:
                    if OAuth2Provider.objects.filter(property_mappings=mapping).exists():
                        raise ValueError("portainer_mapping_in_use")
                    mapping.delete()
                    mapping = None
        attrs = dict(owner.attributes)
        block = dict(attrs["ai_stand_portainer"])
        if target["aliases"] is None:
            block.pop("login_aliases", None)
        else:
            block["login_aliases"] = target["aliases"]
        attrs["ai_stand_portainer"] = block
        owner.attributes = attrs
        owner.save(update_fields=["attributes"])
        result = snapshot(owner, provider, mapping)
        if result != target:
            raise ValueError("portainer_mapping_unverified")
        if target["attached"]:
            service = User.objects.get(username="ai-stand-portainer-reconsiler")
            if mapping.evaluate(service, None) != {CLAIM: str(service.uuid)}:
                raise ValueError("portainer_service_claim_unverified")
            group = block.get("admins_group", "ai-admins")
            for user in User.objects.filter(uuid__in=target["aliases"]):
                name = target["aliases"][str(user.uuid)]
                expected = {CLAIM: name} if user.is_active and user.all_groups().filter(name=group).exists() else {}
                if mapping.evaluate(user, None) != expected:
                    raise ValueError("portainer_user_claim_unverified")
        return result


print("AI_STAND_VALUE " + json.dumps(run(AI_STAND_PORTAINER_LOGIN), separators=(",", ":")))
