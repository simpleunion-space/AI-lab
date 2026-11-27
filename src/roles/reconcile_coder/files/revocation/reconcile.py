#!/usr/bin/env python3
"""Revoke-only Coder lifecycle core; adapters and deployment are intentionally gated.

The caller must obtain a fresh, complete Authentik inventory and hold a proven
exclusive fence against all Coder role/status writers throughout this operation.
Coder 2.38.0 has no role-update CAS and suspended users can be issued new keys.
This module never activates a user and cannot make old credentials safe by itself.
"""
from __future__ import annotations

import re
import uuid


class RevokeError(RuntimeError):
    pass


def canonical_uuid(value):
    try:
        normalized = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise RevokeError('invalid immutable identifier') from exc
    if value != normalized:
        raise RevokeError('non-canonical immutable identifier')
    return normalized


def revoke_user(api, key_reader, journal, *, issuer, subject, user_id,
                technical_owner_id, fresh_subjects, writer_fence):
    """Revoke one previously bound user; journal.write must be durable and atomic.

    api methods: me(), user(id), identity(id), roles(id), put_roles(id,roles),
    suspend(id), delete_key(id,key_id), workspaces(id), stop_workspace(id).
    identity returns verified (issuer,sub)
    from the pinned Coder OIDC link; raw claims/credentials must not be logged.
    key_reader.ids_and_types(id) is a read-only DB query of ID/login_type only.
    journal.bound_identity(id) returns the previously verified (issuer,sub), and
    journal.record(id) returns the previous durable checkpoint or None.
    writer_fence() must prove a real distributed fence, not a local flag/flock.
    """
    uid = canonical_uuid(user_id)
    owner_id = canonical_uuid(technical_owner_id)
    sub = canonical_uuid(subject)
    if (not isinstance(issuer, str) or not issuer.startswith('https://')
            or not issuer.endswith('/') or uid == owner_id):
        raise RevokeError('invalid issuer or protected technical owner')
    if not isinstance(fresh_subjects, frozenset) or sub in fresh_subjects:
        raise RevokeError('fresh inventory does not authorize revocation')

    def require_writer_fence():
        if writer_fence() is not True:
            raise RevokeError('exclusive Coder writer fence is not proven')

    require_writer_fence()
    actor = api.me()
    if actor.get('id') != owner_id or actor.get('status') != 'active':
        raise RevokeError('technical owner mismatch or inactive')
    if 'owner' not in api.roles(owner_id):
        raise RevokeError('technical account lacks owner role')
    if journal.bound_identity(uid) != (issuer, sub) or api.identity(uid) != (issuer, sub):
        raise RevokeError('Coder identity binding changed')
    target = api.user(uid)
    if target.get('id') != uid or target.get('login_type') != 'oidc':
        raise RevokeError('target is not the bound OIDC account')
    roles = api.roles(uid)
    if not isinstance(roles, list) or len(set(roles)) != len(roles) or any(not isinstance(r, str) for r in roles):
        raise RevokeError('invalid role list')
    if target.get('status') not in ('active', 'suspended', 'dormant'):
        raise RevokeError('unexpected target status')
    previous = journal.record(uid)
    if previous is not None:
        if (not isinstance(previous, dict) or previous.get('issuer') != issuer
                or previous.get('subject') != sub
                or previous.get('state') not in ('revoking', 'suspended')
                or not isinstance(previous.get('original_roles'), list)):
            raise RevokeError('invalid previous revocation checkpoint')
        original_roles = previous['original_roles']
    else:
        original_roles = roles
    require_writer_fence()
    journal.write(uid, {'version': 1, 'issuer': issuer, 'subject': sub,
                        'state': 'revoking', 'original_roles': original_roles})
    if 'owner' in roles:
        require_writer_fence()
        if api.roles(uid) != roles:
            raise RevokeError('roles changed before owner removal')
        wanted = [role for role in roles if role != 'owner']
        require_writer_fence()
        api.put_roles(uid, wanted)
        require_writer_fence()
        if api.roles(uid) != wanted:
            raise RevokeError('role update did not retain other roles')
    if api.user(uid).get('status') != 'suspended':
        require_writer_fence()
        api.suspend(uid)
        require_writer_fence()
    if api.user(uid).get('status') != 'suspended':
        raise RevokeError('Coder suspension failed')
    def read_key_inventory():
        rows = key_reader.ids_and_types(uid)
        if not isinstance(rows, list) or len(rows) > 10000:
            raise RevokeError('invalid key inventory')
        seen = set()
        for row in rows:
            if (not isinstance(row, (tuple, list)) or len(row) != 2
                    or not isinstance(row[0], str)
                    or not re.fullmatch(r'[A-Za-z0-9]{1,64}', row[0])
                    or not isinstance(row[1], str) or row[0] in seen):
                raise RevokeError('invalid session key inventory')
            seen.add(row[0])
        return rows

    rows = read_key_inventory()
    for row in rows:
        require_writer_fence()
        api.delete_key(uid, row[0])
        require_writer_fence()
    if api.user(uid).get('status') != 'suspended':
        raise RevokeError('target status changed during key revocation')
    workspaces = api.workspaces(uid)
    if not isinstance(workspaces, list) or len(workspaces) > 10000:
        raise RevokeError('invalid workspace inventory')
    pending_workspaces = 0
    for workspace in workspaces:
        if not isinstance(workspace, dict) or workspace.get('owner_id') != uid:
            raise RevokeError('workspace owner changed')
        workspace_id = canonical_uuid(workspace.get('id'))
        build = workspace.get('latest_build')
        if not isinstance(build, dict):
            raise RevokeError('workspace has no valid latest build')
        status = build.get('status')
        if status == 'stopped':
            continue
        if status in ('running', 'failed', 'canceled'):
            require_writer_fence()
            api.stop_workspace(workspace_id)
            require_writer_fence()
        elif status not in ('pending', 'starting', 'stopping', 'canceling'):
            raise RevokeError('unexpected workspace state')
    # Mutations are asynchronous. Do not mark the user revoked until a fresh
    # inventory confirms that every workspace is stopped and the key inventory
    # is empty; an in-progress fence or API call must remain retryable.
    require_writer_fence()
    remaining = read_key_inventory()
    pending_ids = set()
    for workspace in api.workspaces(uid):
        if not isinstance(workspace, dict) or workspace.get('owner_id') != uid:
            raise RevokeError('workspace owner changed during revocation')
        workspace_id = canonical_uuid(workspace.get('id'))
        build = workspace.get('latest_build')
        if not isinstance(build, dict):
            raise RevokeError('workspace has no valid latest build')
        status = build.get('status')
        if status != 'stopped':
            if status not in ('running', 'failed', 'canceled', 'pending', 'starting', 'stopping', 'canceling'):
                raise RevokeError('unexpected workspace state after stop request')
            pending_ids.add(workspace_id)
    pending_workspaces = len(pending_ids)
    complete = len(remaining) == 0 and pending_workspaces == 0
    require_writer_fence()
    journal.write(uid, {'version': 1, 'issuer': issuer, 'subject': sub,
                        'state': 'suspended' if complete else 'revoking', 'original_roles': original_roles,
                        'remaining_keys': len(remaining),
                        'pending_workspaces': pending_workspaces})
    return {'suspended': complete, 'remaining_keys': len(remaining),
            'pending_workspaces': pending_workspaces}
