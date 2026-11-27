"""Read-only native Open WebUI ACL attestation for a service seed.

The protected v4 snapshot expresses managed grants; this helper checks that
its managed plan is already converged in the native ORM before those grants
may be used as migration input. It never prints OAuth profiles or secrets.
"""
from __future__ import annotations

import asyncio
import re
from urllib.parse import urlsplit

from model_access import NativeStore, Snapshot, plan


def parse_snapshot(raw):
    if not isinstance(raw, dict) or raw.get('schemaVersion') != 4:
        raise ValueError('a version 4 managed ACL snapshot is required')
    issuer = raw.get('issuer')
    if not isinstance(issuer, str):
        raise ValueError('ACL snapshot issuer is missing')
    return Snapshot.parse(raw, issuer.rstrip('/') + '/.well-known/openid-configuration')


def grants_from_snapshot(snapshot, canonical_issuer):
    """Map stable Authentik subject UUIDs into a separately validated issuer."""
    parsed, oidc = urlsplit(canonical_issuer), urlsplit(snapshot.issuer)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.netloc != oidc.netloc
            or not re.fullmatch(r'/application/o/[a-z0-9-]+/', parsed.path)
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ValueError('canonical issuer does not belong to the Authentik installation')
    enabled = {group.name for group in snapshot.groups if group.enabled}
    groups, users = {}, {}
    for model in snapshot.managed_models:
        for name in model.groups:
            if name in enabled:
                groups.setdefault(name, {'read': []})['read'].append(model.id)
        for sub in model.subjects:
            users.setdefault(sub, set()).add(model.id)
    return {'groups': {name: {'read': sorted(group['read'])} for name, group in sorted(groups.items())},
            'users': [{'issuer': canonical_issuer, 'sub': sub, 'read': sorted(ids)}
                      for sub, ids in sorted(users.items())]}


def assert_native(snapshot, state):
    users, models, grants, groups, members = state
    result = plan(snapshot, users, models, grants, groups, members)
    if result.summary()['changed']:
        raise ValueError('native managed model ACL differs from protected snapshot')
    # Unregistered subjects are retained in the protected desired ACL, but
    # cannot be truthfully reported as a checked native grant.
    bound = {user.oauth['oidc'].get('sub') for user in users
             if user.role in {'user', 'admin'} and isinstance(user.oauth, dict)
             and isinstance(user.oauth.get('oidc'), dict)}
    desired = {subject for model in snapshot.managed_models for subject in model.subjects}
    if desired - bound:
        raise ValueError('a desired direct model grant has no registered native user')
    return {'verified': True, 'models': len(snapshot.managed_models),
            'directSubjects': len(desired), 'managedGroups': len(snapshot.groups)}


async def audit_native(snapshot):
    store = NativeStore()
    async with store.session_factory() as db:
        async with db.begin():
            state = await store.read(db, snapshot)
            result = assert_native(snapshot, state)
            await db.rollback()
            return result
