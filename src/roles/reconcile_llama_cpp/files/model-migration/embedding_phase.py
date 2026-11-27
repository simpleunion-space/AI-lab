#!/usr/bin/env python3
"""Private CAS phase records. No gateway, ingress, secret or index changes.

This is intentionally not wired to a scheduler or CLI. A phase record alone
is not proof of admission, model readiness, bearer health or permission to
start/reopen a tenant. The coordinator must establish those independently.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

import tenant_quiesce as q


def locked_cycle(path: Path, *, inherited_fd: int | None = None):
    """Use the existing controller's *same* node-local lock inode.

    A coordinator running inside the lock-owning controller passes its open
    descriptor. Reopening and flocking the same path would self-deadlock.
    The descriptor is never transported to another node or process.
    """
    if (not path.is_absolute() or '..' in path.parts
            or os.environ.get('OPENCLAW_CYCLE_LOCK') != str(path)):
        raise q.QuiesceError('cycle lock path is invalid')
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        records = [opened, current]
        if inherited_fd is not None:
            inherited = os.fstat(inherited_fd)
            if ((inherited.st_dev, inherited.st_ino) != (opened.st_dev, opened.st_ino)
                    or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)):
                raise q.QuiesceError('inherited cycle lock descriptor refers to another inode')
            records.append(inherited)
        if any(not stat.S_ISREG(item.st_mode) or item.st_uid != 0 or item.st_gid != 0
               or item.st_nlink != 1 or stat.S_IMODE(item.st_mode) != 0o600 for item in records):
            raise q.QuiesceError('cycle lock has unsafe ownership or permissions')
        if inherited_fd is not None:
            fcntl.flock(inherited_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                shared_fd = os.dup(inherited_fd)
                os.close(fd)
                return shared_fd
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
                raise q.QuiesceError('inherited descriptor does not hold the cycle lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = path.lstat()
        if (not stat.S_ISREG(current.st_mode)
                or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
                or current.st_uid != 0 or current.st_gid != 0 or current.st_nlink != 1
                or stat.S_IMODE(current.st_mode) != 0o600):
            raise q.QuiesceError('cycle lock was replaced')
        return fd
    except BaseException:
        os.close(fd)
        raise


def closed_owner(request: dict, marker: Path, route: Path, lease: int) -> str:
    current, raw = q.private_json(marker)
    if current != request:
        raise q.QuiesceError('owner transition marker changed')
    _raw, gateway, ready = q.routes.read_route(route, lease, int(time.time()))
    uid = request.get('authentikUid')
    entry = gateway.get(uid)
    if entry != ('127.0.0.1:18083', None) or uid in ready:
        raise q.QuiesceError('owner ingress is not closed')
    return hashlib.sha256(raw).hexdigest()


def _path(manifest: Path, request: dict) -> Path:
    tid = request.get('tenantId')
    if not isinstance(tid, str) or not re.fullmatch(r'[0-9a-f]{24}', tid):
        raise q.QuiesceError('invalid owner identity')
    directory = manifest.parent / 'embedding-phases'
    q.r.ensure_root_directory(directory, mode=0o700)
    return directory / (tid + '.json')


def _read(path: Path, expected_sha256: str | None = None) -> tuple[dict | None, str | None]:
    try:
        value, raw = q.private_json(path)
    except FileNotFoundError:
        if expected_sha256 is not None:
            raise q.QuiesceError('owner phase disappeared before its expected read')
        return None, None
    current = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and current != expected_sha256:
        raise q.QuiesceError('owner phase changed before its expected read')
    return value, current


def _write(path: Path, value: dict) -> str:
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
    q.r.atomic_write(path, raw, mode=0o600, parent_mode=0o700)
    return hashlib.sha256(raw).hexdigest()


def prepare_target(lock: Path, manifest: Path, request: dict, marker: Path, route: Path,
                   lease: int, plan: dict, *, expected_phase_sha256: str | None,
                   cycle_lock_fd: int | None = None) -> str:
    """Record a target plan while owner remains stopped and ingress is 503.

    `plan` must come from plan_target_runtime_phase after its documented
    independent attestations. This function itself cannot start a service.
    """
    lock_fd = locked_cycle(lock, inherited_fd=cycle_lock_fd)
    try:
        if marker != manifest.parent / 'embedding-transitions' / (str(request.get('tenantId')) + '.json'):
            raise q.QuiesceError('owner marker path differs')
        marker_sha = closed_owner(request, marker, route, lease)
        phase_path = _path(manifest, request)
        previous, current_sha = _read(phase_path)
        if current_sha != expected_phase_sha256:
            raise q.QuiesceError('owner phase changed')
        tid, target = request.get('tenantId'), request.get('targetGeneration')
        if (not isinstance(plan, dict) or plan.get('phase') != 'verify-target'
                or plan.get('tenantId') != tid or plan.get('sourceGeneration') != request.get('sourceGeneration')
                or plan.get('targetGeneration') != target
                or plan.get('dbPath') != '/home/ai/.openclaw/memory/lancedb-' + str(target)[:16]
                or plan.get('model') != 'migration/embedding-' + str(target)[:24]
                or type(plan.get('expiresAt')) is not int or plan['expiresAt'] <= int(time.time())
                or not re.fullmatch(r'[0-9a-f]{64}', str(plan.get('ownerReceiptSha256', '')))
                or not re.fullmatch(r'[a-z0-9]{25}', str(plan.get('secretId', '')))
                or not re.fullmatch(rf'ai-oc-embed-runtime-{tid}-[0-9a-f]{{16}}', str(plan.get('secretName', '')))):
            raise q.QuiesceError('target plan is invalid or expired')
        record = {'version': 1, 'phase': 'verify-target', 'markerSha256': marker_sha,
                  'issuer': request['issuer'], 'subject': request['subject'], 'authentikUid': request['authentikUid'],
                  'tenantId': tid, 'serviceId': request['serviceId'], 'sourceGeneration': request['sourceGeneration'],
                  'targetGeneration': target, 'plan': plan}
        if previous is not None and previous != record:
            # A renewal may extend only the lease of the same owner, Secret,
            # model and durable receipt. Never revive an expired phase or
            # change its binding under the guise of renewal.
            old_plan = previous.get('plan') if isinstance(previous, dict) else None
            if (not isinstance(old_plan, dict) or type(old_plan.get('expiresAt')) is not int
                    or old_plan['expiresAt'] <= int(time.time())
                    or plan['expiresAt'] <= old_plan['expiresAt']
                    or {k: v for k, v in old_plan.items() if k != 'expiresAt'}
                       != {k: v for k, v in plan.items() if k != 'expiresAt'}
                    or {k: v for k, v in previous.items() if k != 'plan'}
                       != {k: v for k, v in record.items() if k != 'plan'}):
                raise q.QuiesceError('existing owner phase requires recovery')
            return _write(phase_path, record)
        return current_sha if previous == record else _write(phase_path, record)
    finally:
        os.close(lock_fd)


def request_rollback(lock: Path, manifest: Path, request: dict, marker: Path, route: Path,
                     lease: int, *, expected_phase_sha256: str,
                     cycle_lock_fd: int | None = None) -> str:
    """Request source recovery without deleting or replacing either index."""
    lock_fd = locked_cycle(lock, inherited_fd=cycle_lock_fd)
    try:
        if marker != manifest.parent / 'embedding-transitions' / (str(request.get('tenantId')) + '.json'):
            raise q.QuiesceError('owner marker path differs')
        marker_sha = closed_owner(request, marker, route, lease)
        phase_path = _path(manifest, request)
        previous, current_sha = _read(phase_path)
        if (not isinstance(previous, dict) or current_sha != expected_phase_sha256
                or previous.get('markerSha256') != marker_sha or previous.get('tenantId') != request.get('tenantId')
                or previous.get('serviceId') != request.get('serviceId')
                or previous.get('sourceGeneration') != request.get('sourceGeneration')
                or previous.get('targetGeneration') != request.get('targetGeneration')
                or previous.get('phase') not in ('verify-target', 'rollback-source')):
            raise q.QuiesceError('owner phase differs from the rollback request')
        if previous['phase'] == 'rollback-source':
            return current_sha
        updated = {**previous, 'phase': 'rollback-source'}
        return _write(phase_path, updated)
    finally:
        os.close(lock_fd)


def prepare_target_active(lock: Path, manifest: Path, request: dict, marker: Path, route: Path,
                          lease: int, plan: dict, *, expected_phase_sha256: str,
                          cycle_lock_fd: int | None = None) -> str:
    """Move a verified owner from its short migration token to normal target access.

    The ingress stays closed. The caller must have already committed the
    target active bundle and verified that the owner has the ordinary target
    model grant. This phase carries no migration Secret.
    """
    lock_fd = locked_cycle(lock, inherited_fd=cycle_lock_fd)
    try:
        if marker != manifest.parent / 'embedding-transitions' / (str(request.get('tenantId')) + '.json'):
            raise q.QuiesceError('owner marker path differs')
        marker_sha = closed_owner(request, marker, route, lease)
        phase_path = _path(manifest, request)
        previous, current_sha = _read(phase_path)
        if (current_sha != expected_phase_sha256 or not isinstance(previous, dict)
                or previous.get('phase') not in ('verify-target', 'target-active')
                or previous.get('markerSha256') != marker_sha
                or previous.get('tenantId') != request.get('tenantId')
                or previous.get('serviceId') != request.get('serviceId')
                or previous.get('sourceGeneration') != request.get('sourceGeneration')
                or previous.get('targetGeneration') != request.get('targetGeneration')):
            raise q.QuiesceError('owner phase differs from the target-active transition')
        fields = {'phase', 'tenantId', 'sourceGeneration', 'targetGeneration', 'dbPath', 'model',
                  'dimensions', 'expiresAt', 'activeGeneration', 'ownerReceiptSha256'}
        tid, target = request.get('tenantId'), request.get('targetGeneration')
        previous_plan = previous.get('plan') if isinstance(previous.get('plan'), dict) else {}
        if (not isinstance(plan, dict) or set(plan) != fields or plan.get('phase') != 'target-active'
                or plan.get('tenantId') != tid or plan.get('sourceGeneration') != request.get('sourceGeneration')
                or plan.get('targetGeneration') != target
                or plan.get('dbPath') != '/home/ai/.openclaw/memory/lancedb-' + str(target)[:16]
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}', str(plan.get('model', '')))
                or plan.get('model', '').startswith('migration/')
                or type(plan.get('dimensions')) is not int or not 1 <= plan['dimensions'] <= 65536
                or type(plan.get('expiresAt')) is not int
                or not int(time.time()) < plan['expiresAt'] <= int(time.time()) + 120
                or not re.fullmatch(r'[0-9a-f]{64}', str(plan.get('activeGeneration', '')))
                or not re.fullmatch(r'[0-9a-f]{64}', str(plan.get('ownerReceiptSha256', '')))
                or (previous.get('phase') == 'verify-target'
                    and (previous_plan.get('ownerReceiptSha256') != plan.get('ownerReceiptSha256')
                         or previous_plan.get('dimensions') != plan.get('dimensions')
                         or previous_plan.get('dbPath') != plan.get('dbPath')))):
            raise q.QuiesceError('target-active owner runtime plan is invalid or expired')
        if previous.get('phase') == 'target-active' and previous.get('plan') == plan:
            return current_sha
        record = {'version': 1, 'phase': 'target-active', 'markerSha256': marker_sha,
                  'issuer': request['issuer'], 'subject': request['subject'],
                  'authentikUid': request['authentikUid'], 'tenantId': tid,
                  'serviceId': request['serviceId'], 'sourceGeneration': request['sourceGeneration'],
                  'targetGeneration': target, 'plan': plan}
        return _write(phase_path, record)
    finally:
        os.close(lock_fd)


def prepare_source(lock: Path, manifest: Path, request: dict, marker: Path, route: Path,
                   lease: int, plan: dict, *, expected_phase_sha256: str,
                   cycle_lock_fd: int | None = None) -> str:
    """Publish an owner-bound source runtime plan after rollback verification.

    The plan can start only the restored source Gateway. It carries no model
    access Secret because the source model is already in the owner's grants.
    The route remains closed until a separate live consumer proof succeeds.
    """
    lock_fd = locked_cycle(lock, inherited_fd=cycle_lock_fd)
    try:
        if marker != manifest.parent / 'embedding-transitions' / (str(request.get('tenantId')) + '.json'):
            raise q.QuiesceError('owner marker path differs')
        marker_sha = closed_owner(request, marker, route, lease)
        phase_path = _path(manifest, request)
        previous, current_sha = _read(phase_path)
        if (current_sha != expected_phase_sha256
                or (previous is not None and (not isinstance(previous, dict)
                    or previous.get('tenantId') != request.get('tenantId')
                    or previous.get('serviceId') != request.get('serviceId')
                    or previous.get('sourceGeneration') != request.get('sourceGeneration')
                    or previous.get('targetGeneration') != request.get('targetGeneration')
                    or previous.get('markerSha256') != marker_sha
                    or previous.get('phase') not in ('verify-target', 'rollback-source', 'verify-source')))):
            raise q.QuiesceError('owner phase differs from the source restoration request')
        tid = request.get('tenantId')
        fields = {'phase', 'tenantId', 'sourceGeneration', 'targetGeneration', 'transactionId', 'dbPath', 'model',
                  'dimensions', 'expiresAt', 'backupReceiptSha256', 'sourceIndexTreeSha256'}
        if (not isinstance(plan, dict) or set(plan) != fields or plan.get('phase') != 'verify-source'
                or plan.get('tenantId') != tid or plan.get('sourceGeneration') != request.get('sourceGeneration')
                or plan.get('targetGeneration') != request.get('targetGeneration')
                or not re.fullmatch(r'[0-9a-f]{24}', str(plan.get('transactionId', '')))
                or not re.fullmatch(r'/home/ai/\.openclaw/memory/[A-Za-z0-9_.-]+', str(plan.get('dbPath', '')))
                or plan.get('dbPath', '').endswith(('/.', '/..'))
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}', str(plan.get('model', '')))
                or plan.get('model', '').startswith('migration/')
                or type(plan.get('dimensions')) is not int or not 1 <= plan['dimensions'] <= 65536
                or type(plan.get('expiresAt')) is not int or plan['expiresAt'] <= int(time.time())
                or not re.fullmatch(r'[0-9a-f]{64}', str(plan.get('backupReceiptSha256', '')))
                or not re.fullmatch(r'[0-9a-f]{64}', str(plan.get('sourceIndexTreeSha256', '')))):
            raise q.QuiesceError('source runtime plan is invalid or expired')
        record = {'version': 1, 'phase': 'verify-source', 'markerSha256': marker_sha,
                  'issuer': request['issuer'], 'subject': request['subject'],
                  'authentikUid': request['authentikUid'], 'tenantId': tid,
                  'serviceId': request['serviceId'], 'sourceGeneration': request['sourceGeneration'],
                  'targetGeneration': request['targetGeneration'], 'plan': plan}
        if previous is not None and previous.get('phase') == 'verify-source' and previous != record:
            raise q.QuiesceError('existing source phase requires recovery')
        return current_sha if previous == record else _write(phase_path, record)
    finally:
        os.close(lock_fd)
