#!/usr/bin/env python3
"""Node-pinned worker for exact chat source preimage restoration."""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

ROOT = Path('/run/proof-code')
sys.path[:0] = [str(ROOT), str(ROOT / 'reconciles/llama-cpp/model-catalog'),
                str(ROOT / 'reconciles/openclaw/tenants')]
import chat_source_snapshot


def read_private_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size > 2 * 1024 * 1024):
            raise ValueError('restore request is not a private Config')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            return json.loads(stream.read(2 * 1024 * 1024 + 1))
    finally:
        os.close(fd)


def read_key(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600) or info.st_size > 4096):
            raise ValueError('restore permit key is not protected')
        key = os.read(fd, 4097).strip()
    finally:
        os.close(fd)
    if len(key) < 32:
        raise ValueError('restore permit key is invalid')
    return key


def owner_root(manifest):
    for parent in (Path(manifest), *Path(manifest).parents):
        if parent.name == 'openclaw-tenants':
            return parent
    raise ValueError('restore manifest has no owner state root')


def verify_permit(permit, request, key, now=None):
    now = int(time.time()) if now is None else now
    fields = {'version', 'operation', 'nonce', 'transitionKey', 'nodeId', 'preimageSha256',
              'postimageSha256', 'managerReceiptSha256', 'routeCloseReceiptSha256',
              'closedRouteMapSha256', 'intermediateServices', 'intermediateFileHashes',
              'generatedAt', 'expiresAt', 'signature'}
    unsigned = {name: permit[name] for name in fields - {'signature'}} if isinstance(permit, dict) else {}
    signed = b'ai-stand-chat-source-restore-permit\0' + chat_source_snapshot.canonical(unsigned)
    expected = hmac.new(key, signed, hashlib.sha256).hexdigest()
    if (not isinstance(permit, dict) or set(permit) != fields or permit.get('version') != 1
            or permit.get('operation') != 'restore' or permit.get('nonce') != request.get('nonce')
            or permit.get('transitionKey') != request.get('transitionKey')
            or permit.get('nodeId') != request.get('nodeId')
            or permit.get('preimageSha256') != request.get('preimageSha256')
            or permit.get('postimageSha256') != request.get('postimageSha256')
            or not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('managerReceiptSha256', '')))
            or (permit.get('routeCloseReceiptSha256') is not None and
                not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('routeCloseReceiptSha256'))))
            or (permit.get('closedRouteMapSha256') is not None and
                not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('closedRouteMapSha256'))))
            or ((permit.get('routeCloseReceiptSha256') is None) !=
                (permit.get('closedRouteMapSha256') is None))
            or not isinstance(permit.get('intermediateServices'), list)
            or len(permit['intermediateServices']) > 256
            or not isinstance(permit.get('intermediateFileHashes'), dict)
            or len(permit['intermediateFileHashes']) > 256
            or (permit.get('routeCloseReceiptSha256') is None and permit['intermediateServices'])
            or (permit.get('routeCloseReceiptSha256') is None and permit['intermediateFileHashes'])
            or (permit.get('closedRouteMapSha256') is not None and
                permit['intermediateFileHashes'].get(request.get('routeMapPath')) !=
                permit.get('closedRouteMapSha256'))
            or len({row.get('serviceId') for row in permit['intermediateServices']
                    if isinstance(row, dict)}) != len(permit['intermediateServices'])
            or any(not isinstance(row, dict) or set(row) !=
                   {'serviceId', 'name', 'version', 'specSha256', 'taskId', 'nodeId'}
                   or not re.fullmatch(r'[a-z0-9]{25}', str(row.get('serviceId', '')))
                   or not re.fullmatch(r'[a-z0-9]{25}', str(row.get('taskId', '')))
                   or row.get('nodeId') != request.get('nodeId')
                   or type(row.get('version')) is not int or row['version'] <= 0
                   or not re.fullmatch(r'[a-f0-9]{64}', str(row.get('specSha256', '')))
                   for row in permit['intermediateServices'])
            or any(not isinstance(path, str) or not Path(path).is_absolute()
                   or (digest is not None and not re.fullmatch(r'[a-f0-9]{64}', str(digest)))
                   for path, digest in permit['intermediateFileHashes'].items())
            or type(permit.get('generatedAt')) is not int
            or type(permit.get('expiresAt')) is not int
            or not permit['generatedAt'] <= now < permit['expiresAt'] <= permit['generatedAt'] + 900
            or not hmac.compare_digest(expected, str(permit.get('signature', '')))):
        raise ValueError('manager source restore permit is invalid or expired')


def verify_source_hashes(value):
    if not isinstance(value, dict) or not value or len(value) > 16:
        raise ValueError('chat source restore code inventory is invalid')
    for relative, expected in value.items():
        if (not isinstance(relative, str) or '..' in Path(relative).parts
                or not re.fullmatch(r'[A-Za-z0-9._/-]+\.py', relative)
                or not re.fullmatch(r'[a-f0-9]{64}', str(expected))):
            raise ValueError('chat source restore code hash is invalid')
        path = ROOT / relative
        if any(part.is_symlink() for part in (path, *path.parents)):
            raise ValueError('chat source restore code path is unsafe')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o400:
                raise ValueError('chat source restore code is not immutable')
            digest = hashlib.sha256(os.read(fd, 400 * 1024 + 1)).hexdigest()
        finally:
            os.close(fd)
        if digest != expected:
            raise ValueError('chat source restore code changed')


def main():
    request = read_private_json('/run/configs/remote-proof-request.json')
    required = {'version', 'nonce', 'transitionKey', 'nodeId', 'snapshotPath', 'postimagePath',
                'manifestPath', 'routeMapPath', 'settingsPath', 'relayKeyPath', 'candidate', 'preimageSha256', 'postimageSha256',
                'managerPermit', 'sourceHashes'}
    if (not isinstance(request, dict) or set(request) != required or request.get('version') != 1
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('nonce', '')))
            or not re.fullmatch(r'[a-f0-9]{64}', str(request.get('transitionKey', '')))
            or not re.fullmatch(r'[a-z0-9]{25}', str(request.get('nodeId', '')))):
        raise ValueError('chat source restore request is invalid')
    key = read_key(request['relayKeyPath'])
    verify_permit(request['managerPermit'], request, key)
    verify_source_hashes(request['sourceHashes'])
    node = chat_source_snapshot.docker('docker', ['info', '--format', '{{.Swarm.NodeID}}']).decode('ascii').strip()
    if node != request['nodeId']:
        raise ValueError('chat source restore task ran on the wrong node')
    manifest = Path(request['manifestPath'])
    root = owner_root(manifest)
    lock_path = root / '.owner-write.lock'
    fence_path = root / '.owner-write-fence.json'
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(lock_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError('owner write lock is unsafe')
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        fence_info = fence_path.lstat()
        if (not stat.S_ISREG(fence_info.st_mode) or fence_info.st_uid != 0
                or stat.S_IMODE(fence_info.st_mode) != 0o600 or fence_info.st_nlink != 1):
            raise ValueError('pending owner fence is unsafe')
        fence = json.loads(fence_path.read_bytes())
        permit = request['managerPermit']
        expected_fence = {'version': 1, 'purpose': 'chat-source-restore',
                          'nonce': permit['nonce'], 'managerReceiptSha256': permit['managerReceiptSha256'],
                          'transitionKey': permit['transitionKey'], 'preimageSha256': permit['preimageSha256'],
                          'postimageSha256': permit['postimageSha256'], 'nodeId': permit['nodeId'],
                          'expiresAt': permit['expiresAt']}
        if fence != expected_fence:
            raise ValueError('durable owner fence does not match the manager permit')
        route_map = Path(request['routeMapPath'])
        if not route_map.is_absolute() or route_map.is_symlink():
            raise ValueError('restored source route map path is unsafe')
        def source_default_proofs():
            from desired import read_protected_json
            import reconcile
            settings = reconcile.read_config(Path(request['settingsPath']))
            manifest_value = read_protected_json(manifest)
            tenants = manifest_value.get('tenants') if isinstance(manifest_value, dict) else None
            source_model = request['candidate'].get('source', {}).get('id')
            source_generation = request['candidate'].get('activeGeneration')
            if (not isinstance(tenants, dict) or not tenants
                    or not isinstance(source_model, str)
                    or not re.fullmatch(r'[a-f0-9]{64}', str(source_generation))):
                raise ValueError('restored source owner inventory is unavailable')
            authentik = reconcile.Authentik(settings)
            group_pk, users = authentik.group_members(settings.get('group', 'ai-users'))
            attrs = authentik.service_account_attributes('ai-stand')
            resolved, _features, _catalog, _block, _restricted = reconcile.resolved_openclaw_settings(
                settings, attrs, manifest_value, group_pk)
            provider_models = reconcile.read_model_catalog(resolved)
            policy, _restricted_policy = reconcile.resolved_model_policy(
                attrs, resolved, provider_models, manifest_value, group_pk)
            if policy is None:
                raise ValueError('current Authentik model permission policy is unavailable')
            memberships = reconcile.model_policy_memberships(authentik, policy, users)
            if not any(user.get('is_active') is True for user in users.values()):
                raise ValueError('current Authentik admission inventory is empty')
            probes = []
            for tenant_id, tenant in sorted(tenants.items()):
                if (not re.fullmatch(r'[a-f0-9]{24}', str(tenant_id)) or not isinstance(tenant, dict)
                        or tenant.get('chatModelId', source_model) != source_model
                        or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', str(tenant.get('serviceKey', '')))):
                    raise ValueError('restored owner does not have the exact source default')
                subject = str(tenant.get('subject', '')).lower()
                user = users.get(subject)
                uid = str(tenant.get('authentikUid', '')).lower()
                effective = (reconcile.effective_models(policy, subject,
                             isinstance(user, dict) and user.get('is_active') is True,
                             memberships.get(subject, [])) if isinstance(user, dict) else set())
                aliases = {source_model}
                if source_model.startswith('local/'):
                    aliases.add(source_model.removeprefix('local/'))
                if (not isinstance(user, dict) or user.get('is_active') is not True
                        or str(user.get('uid', '')).lower() != uid
                        or str(user.get('uuid', '')).lower() != subject
                        or tenant_id != reconcile.identity_hash(resolved['issuer'], subject)
                        or not aliases.intersection(effective)):
                    raise ValueError('current Authentik owner or source-model permission changed')
                session_id = f"ai-stand-rollback-{tenant_id}-{source_generation[:12]}"
                expected_text = f"ai-stand-rollback-{source_generation[:12]}-ok"
                proof = reconcile.probe_owner_gateway_default(
                    'docker', f"{snapshot['tenantStack']}_{tenant['serviceKey']}",
                    tenant_id, source_model, session_id, expected_text, source_generation)
                probes.append({'tenantId': tenant_id, **proof, 'nodeId': request['nodeId'],
                               'subject': subject, 'authentikUid': uid, 'groupPk': str(group_pk),
                               'sourcePermissionSha256': hashlib.sha256(
                                   json.dumps(sorted(effective), separators=(',', ':')).encode()).hexdigest(),
                               'admissionVerifiedAt': int(time.time())})
            return probes
        result = chat_source_snapshot.restore_preimage(
            Path(request['snapshotPath']), Path(request['postimagePath']), request['candidate'],
            deferred_paths=(route_map,), before_deferred=source_default_proofs,
            intermediate_file_hashes=permit['intermediateFileHashes'],
            intermediate_services={row['serviceId']: {
                'version': row['version'], 'specSha256': row['specSha256']}
                for row in permit['intermediateServices']})
        if (result.get('key') != request['transitionKey']
                or result.get('preimageSha256') != request['preimageSha256']
                or result.get('postimageSha256') != request['postimageSha256']
                or result.get('nodeId') != request['nodeId']):
            raise ValueError('chat source restore result differs from its permit')
        result['sourceDefaultProbes'] = result.pop('deferredProof')
        result.update({'version': 1, 'nonce': request['nonce'],
                       'managerReceiptSha256': permit['managerReceiptSha256'],
                       'permitGeneratedAt': permit['generatedAt'],
                       'permitExpiresAt': permit['expiresAt'],
                       'routeCloseReceiptSha256': permit.get('routeCloseReceiptSha256'),
                       'closedRouteMapSha256': permit.get('closedRouteMapSha256'),
                       'intermediateServices': permit.get('intermediateServices'),
                       'intermediateFileHashes': permit.get('intermediateFileHashes')})
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('chat source restore failed or has an unknown outcome', file=sys.stderr)
        sys.exit(1)
