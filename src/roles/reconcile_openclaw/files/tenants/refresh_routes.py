#!/usr/bin/env python3
"""Refresh only existing tenant routes after a fresh Authentik/Swarm inventory.

This never creates a route or promotes a 503 to 200. The previous route is
compare-and-swapped under the reconcile route lock; an expired lease is never
revived. Intended for a separate short scheduler job during long deploys.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

import reconcile as r
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_shared"))
import network_intents


def read_route(path: Path, lease: int, now: int) -> tuple[bytes, dict[str, dict], set[str]]:
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise r.fail('unsafe route directory')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 65536:
            raise r.fail('unsafe route map')
        data = stream.read(65537)
    try:
        lines = data.decode('utf-8').splitlines()
        match = re.fullmatch(r'# ai-stand-route-lease-until: ([0-9]{1,12})', lines[0])
        if not match or not now < int(match.group(1)) <= now + lease + 30:
            raise ValueError('route lease is expired or invalid')
        separator = lines.index('')
        if lines[1:3] != ['map $authentik_uid $openclaw_tenant_gateway {', '    default "127.0.0.1:18081";']:
            raise ValueError('bad gateway map')
        if lines[separator+1:separator+3] != ['map $authentik_uid $openclaw_tenant_status {', '    default 403;']:
            raise ValueError('bad status map')
        gateways = {}
        for line in lines[3:separator-1]:
            entry = re.fullmatch(r'    "([^"\\\r\n]+)" "(gateway-([0-9a-f]{24}):18789|127\.0\.0\.1:18083)";', line)
            if not entry or entry.group(1) in gateways:
                raise ValueError('bad gateway')
            gateways[entry.group(1)] = (entry.group(2), entry.group(3))
        if lines[separator-1] != '}' or lines[-1] != '}':
            raise ValueError('bad terminator')
        statuses = {}
        for line in lines[separator+3:-1]:
            entry = re.fullmatch(r'    "([^"\\\r\n]+)" (200|503);', line)
            if not entry or entry.group(1) in statuses:
                raise ValueError('bad status')
            statuses[entry.group(1)] = int(entry.group(2))
        if set(statuses) != set(gateways):
            raise ValueError('map identity mismatch')
        ready_uids = set()
        for uid, (dest, tid) in gateways.items():
            if (statuses[uid] == 200) != bool(tid):
                raise ValueError('route and status mismatch')
            if tid:
                ready_uids.add(uid)
        return data, gateways, ready_uids
    except (IndexError, ValueError, UnicodeError) as error:
        raise r.fail('invalid or expired route map') from error


def cas_route(path: Path, expected: bytes, new: bytes, guard=None, *, lease=None,
              transition_id: str | None = None,
              owner_permit_nonce: str | None = None) -> bool:
    lock_path = path.with_name(path.name + '.lock')
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+b') as lock:
        metadata = os.fstat(lock.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise r.fail('unsafe route lock')
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if path.read_bytes() != expected:
            return False
        r.check_embedding_transition_fence(path, transaction_id=transition_id)
        if owner_permit_nonce is not None and not re.fullmatch(r"[a-f0-9]{24}", owner_permit_nonce):
            raise r.fail('owner write permit nonce is invalid')
        if lease is not None:
            # Lock acquisition itself can take arbitrarily long. Do not
            # resurrect a lease that expired while another writer held it.
            read_route(path, lease, int(time.time()))
        if guard is not None and not guard():
            return False
        try:
            network_intents.publish_route_intent(path, new)
        except (OSError, ValueError, network_intents.NetworkIntentError) as error:
            raise r.fail('could not publish route intent') from error
        return True


def refresh(config: Path, docker: str, *, transition_id: str | None = None,
            owner_permit_nonce: str | None = None) -> bool:
    settings = r.read_config(config)
    route = r.absolute_path(settings['storage']['routeMap'], 'storage.routeMap')
    manifest_path = r.absolute_path(settings['storage']['manifest'], 'storage.manifest')
    lease = settings.get('routeLeaseSeconds', 900)
    started = int(time.time())
    expected, old_routes, old_ready = read_route(route, lease, started)
    auth = r.Authentik(settings)
    group_pk, users = auth.group_members(settings.get('group', 'ai-users'))
    attrs = auth.service_account_attributes('ai-stand')
    previous = r.previous_manifest(manifest_path)
    if previous.get('issuer') != settings['issuer'] or str(previous.get('aiUsersGroupPk')) != str(group_pk):
        raise r.fail('route refresh identity inventory does not match the protected manifest')
    settings, _features, _catalog, _block, _restricted_settings = r.resolved_openclaw_settings(
        settings, attrs, previous, group_pk)
    provider_models = r.read_model_catalog(settings)
    local_models, _local_metadata, _local_expires = r.ready_secondary_models(settings['gateway']['chatModelId'])
    if set(local_models) & set(provider_models):
        raise r.fail('ready local model ID conflicts with the external catalog')
    provider_models = sorted([*provider_models, *local_models])
    policy, _restricted = r.resolved_model_policy(attrs, settings, provider_models, previous, group_pk)
    memberships = r.model_policy_memberships(auth, policy, users)
    mapped = {}
    for subject_key, user in users.items():
        subject, uid = str(user['uuid']).lower(), str(user['uid']).lower()
        if uid in mapped:
            raise r.fail('duplicate identity UID')
        mapped[uid] = (subject_key, subject, user)
    tenants, ready, bindings = {}, set(), {}
    for uid, (dest, tid_in_route) in old_routes.items():
        owner = mapped.get(uid)
        if owner is None:
            continue
        subject_key, subject, user = owner
        tid = r.identity_hash(settings['issuer'], subject)
        old = previous['tenants'].get(tid, {})
        if (not isinstance(old, dict) or old.get('subject', '').lower() != subject
                or old.get('authentikUid', '').lower() != uid):
            continue
        tenants[tid] = {'authentikUid': uid}
        if (uid not in old_ready or tid_in_route != tid
                or not r.tenant_has_default_model(policy, user, memberships[subject_key], settings['gateway']['chatModelId'])):
            continue
        service = f"{settings['topology']['tenantStack']}_gateway-{tid}"
        sandbox = f"{settings['topology']['tenantStack']}_sandbox-{tid}"
        if r.embedding_transition_state(manifest_path, settings['issuer'], subject, uid, tid, service) != 'none':
            continue
        if (r.service_is_managed_tenant(docker, service, tid)
                and r.single_replica_ready(docker, service) and r.single_replica_ready(docker, sandbox)):
            ready.add(tid)
            bindings[tid] = (subject, uid, service)
    # Do not turn a long or interrupted inventory into a fresh lease.
    now = int(time.time())
    if now >= started + min(lease // 2, 30):
        raise r.fail('route refresh inventory timed out')
    read_route(route, lease, now)  # Reject expiry, even if current bytes changed.
    def no_new_marker() -> bool:
        try:
            return (r.previous_manifest(manifest_path) == previous
                    and all(r.embedding_transition_state(manifest_path, settings['issuer'], subject, uid, tid, service) == 'none'
                            for tid, (subject, uid, service) in bindings.items()))
        except (OSError, ValueError, r.ReconcileError):
            return False
    with r.owner_write_lock(manifest_path, permit_nonce=owner_permit_nonce):
        route_bytes = r.route_map(tenants, ready, now + lease)
        changed = cas_route(route, expected, route_bytes, no_new_marker,
                            lease=lease, transition_id=transition_id,
                            owner_permit_nonce=owner_permit_nonce)
    if not changed:
        return False
    intent = network_intents.route_intent_path(route)
    if not network_intents.wait_for_route_ack(intent, hashlib.sha256(route_bytes).hexdigest(), timeout=360):
        raise r.fail('Nginx did not acknowledge the refreshed route intent')
    if route.read_bytes() != route_bytes:
        raise r.fail('Nginx applied a different route intent than OpenClaw published')
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--docker', default='/usr/bin/docker')
    parser.add_argument('--transition-id')
    parser.add_argument('--owner-permit-nonce')
    args = parser.parse_args()
    try:
        changed = refresh(args.config, args.docker, transition_id=args.transition_id,
                          owner_permit_nonce=args.owner_permit_nonce)
        print(json.dumps({'routeRefresh': 'updated' if changed else 'concurrent-update'}, sort_keys=True))
        return 0
    except (r.ReconcileError, OSError, ValueError, KeyError, TypeError):
        print('openclaw route refresh: unavailable or invalid inventory; no lease extended', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
