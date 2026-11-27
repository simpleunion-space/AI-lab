#!/usr/bin/env python3
"""Disabled-by-default owner-bound embedding quiesce and backup primitives.

Only root may call these helpers. There is deliberately no production --apply:
source/candidate attestations and the controller's recovery integration are
not available yet. Never expose these helpers to a user-controlled request.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import selectors
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'reconciles/openclaw/tenants'))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'reconciles/llama-cpp/model-catalog'))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'reconciles/_shared'))
import reconcile as r
import refresh_routes as routes
import embedding_relay
from network_intents import publish_route_intent, wait_for_route_ack


class QuiesceError(RuntimeError):
    pass


# Distinguished from the SHA-256 of an existing empty index (`[]`). These
# domain-separated receipts preserve whether the owner had a memory directory
# at all, without changing legacy receipt schemas.
ABSENT_MEMORY_INDEX_SHA256 = hashlib.sha256(b'ai-stand:owner-memory-absent:v1').hexdigest()
ABSENT_INDEX_SHA256 = hashlib.sha256(b'ai-stand:owner-index-absent:v1').hexdigest()


def source_index_matches(expected: str, actual: str) -> bool:
    """An absent memory root may be provisioned to host the new candidate."""
    return (expected == actual or
            (expected == ABSENT_MEMORY_INDEX_SHA256 and actual == ABSENT_INDEX_SHA256))


def private_json(path: Path, expected_sha256: str | None = None) -> tuple[dict, bytes]:
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o077:
        raise QuiesceError('request parent must be root-owned and private')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > 16384:
            raise QuiesceError('request must be a private root-owned regular file')
        raw = stream.read(16385)
    if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise QuiesceError('request changed after approval')
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise QuiesceError('invalid request')
    return value, raw


def validate_request(request: dict, settings: dict, manifest: dict, group_pk: str, users: dict) -> dict:
    fields = {'version','issuer','subject','authentikUid','tenantId','serviceName','serviceId',
              'sourceGeneration','targetGeneration'}
    if set(request) != fields or type(request.get('version')) is not int or request['version'] != 1:
        raise QuiesceError('invalid request fields')
    issuer, subject, uid, tid = (request.get(k) for k in ('issuer','subject','authentikUid','tenantId'))
    if (issuer != settings['issuer'] or not isinstance(subject,str) or not r.SUBJECT.fullmatch(subject)
            or subject != subject.lower() or not isinstance(uid,str) or not r.AUTHENTIK_UID.fullmatch(uid)
            or uid != uid.lower() or tid != r.identity_hash(issuer,subject)):
        raise QuiesceError('request identity mismatch')
    user = users.get(subject)
    previous = manifest.get('tenants',{}).get(tid,{})
    if (manifest.get('issuer') != issuer or str(manifest.get('aiUsersGroupPk')) != str(group_pk)
            or not isinstance(user,dict) or user.get('is_active') is not True
            or str(user.get('uid','')).lower() != uid or not isinstance(previous,dict)
            or previous.get('subject','').lower() != subject or previous.get('authentikUid','').lower() != uid):
        raise QuiesceError('owner does not match fresh inventory and protected manifest')
    service = f"{settings['topology']['tenantStack']}_gateway-{tid}"
    if (request.get('serviceName') != service or not isinstance(request.get('serviceId'),str)
            or not re.fullmatch(r'[a-z0-9]{25}',request['serviceId'])
            or any(not isinstance(request.get(k),str) or not re.fullmatch(r'[0-9a-f]{64}',request[k])
                   for k in ('sourceGeneration','targetGeneration'))
            or request['sourceGeneration'] == request['targetGeneration']):
        raise QuiesceError('invalid service or generation binding')
    return request


def inspect_service(docker: str, request: dict, *, quiesced: bool | None) -> None:
    values = r.docker_json(docker,['service','inspect',request['serviceName']])
    if not isinstance(values,list) or len(values) != 1:
        raise QuiesceError('unexpected service inventory')
    service = values[0]; spec = service.get('Spec',{})
    if service.get('ID') != request['serviceId'] or spec.get('Labels',{}).get('ai-stand.openclaw-tenant') != request['tenantId']:
        raise QuiesceError('service identity changed')
    replicas = spec.get('Mode',{}).get('Replicated',{}).get('Replicas')
    if quiesced is False:
        if replicas != 1:
            raise QuiesceError('service is not in its expected running state')
        return
    if quiesced is True and replicas != 0:
        raise QuiesceError('gateway service has not reached zero replicas')
    if quiesced is None and replicas not in (0, 1):
        raise QuiesceError('gateway service is neither stopped nor a single replica')
    if replicas == 1:
        lines = r.docker_json(docker,['service','ps','--no-trunc','--filter','desired-state=running',
                                     '--format','{{json .}}',request['serviceName']],allow_text=True)
        tasks = [json.loads(line) for line in str(lines).splitlines() if line.strip()]
        if (len(tasks) != 1 or not re.fullmatch(r'[a-z0-9]{25}', str(tasks[0].get('ID', '')))
                or not re.match(r'^Running\b', str(tasks[0].get('CurrentState', '')))):
            raise QuiesceError('gateway service does not have one stable running task')
        return
    lines = r.docker_json(docker,['service','ps','--no-trunc','--format','{{json .}}',request['serviceName']],allow_text=True)
    for line in str(lines).splitlines():
        task = json.loads(line)
        state = task.get('CurrentState','')
        if not isinstance(state,str) or not re.match(r'^(Shutdown|Complete|Failed|Rejected|Remove)\b',state):
            raise QuiesceError('gateway still has a non-terminal task')


def install_marker_and_close(route: Path, manifest_path: Path, request: dict, lease: int,
                             *, transition_id: str | None = None) -> None:
    """Create marker and withdraw its existing route under the reconcile lock."""
    marker_dir = manifest_path.parent / 'embedding-transitions'
    r.ensure_root_directory(marker_dir, mode=0o700)
    info = marker_dir.lstat()
    if info.st_uid != 0 or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise QuiesceError('unsafe marker directory')
    marker = marker_dir / (request['tenantId']+'.json')
    lock_path = route.with_name(route.name+'.lock')
    fd = os.open(lock_path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'r+b') as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise QuiesceError('unsafe route lock')
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
        r.check_embedding_transition_fence(route, transaction_id=transition_id)
        current, gateway, ready = routes.read_route(route,lease,int(time.time()))
        uid, tid = request['authentikUid'],request['tenantId']
        if uid not in gateway or (gateway[uid][1] is not None and gateway[uid][1] != tid):
            raise QuiesceError('route does not match owner')
        encoded=(json.dumps(request,sort_keys=True,separators=(',',':'))+'\n').encode()
        try:
            out = os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        except FileExistsError:
            existing,_raw = private_json(marker)
            if existing != request:
                raise QuiesceError('existing marker differs')
        else:
            with os.fdopen(out,'wb') as stream:
                stream.write(encoded);stream.flush();os.fsync(stream.fileno())
            parentfd=os.open(marker_dir,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(parentfd)
            finally:os.close(parentfd)
        if uid in ready:
            old_gateway=f'    "{uid}" "gateway-{tid}:18789";'.encode()
            new_gateway=f'    "{uid}" "127.0.0.1:18083";'.encode()
            old_status=f'    "{uid}" 200;'.encode();new_status=f'    "{uid}" 503;'.encode()
            if current.count(old_gateway)!=1 or current.count(old_status)!=1:
                raise QuiesceError('route changed while closing owner')
            closed=current.replace(old_gateway,new_gateway).replace(old_status,new_status)
            intent = publish_route_intent(route, closed)
            digest = hashlib.sha256(closed).hexdigest()
            if not wait_for_route_ack(intent, digest, timeout=360):
                raise QuiesceError('Nginx did not acknowledge owner route closure before the bounded wait expired')


def _verify_reopen_gateway(docker: str, settings: dict, request: dict, runtime: dict) -> None:
    """Require an exact ready service config before removing the route fence."""
    gateway = settings.get('gateway') if isinstance(settings, dict) else None
    expected_image = gateway.get('image') if isinstance(gateway, dict) else None
    expected_image_id = gateway.get('imageId') if isinstance(gateway, dict) else None
    node_label = settings.get('nodeLabel') if isinstance(settings, dict) else None
    if (not isinstance(runtime, dict)
            or set(runtime) != {'dbPath', 'model', 'dimensions', 'secretId'}
            or not isinstance(runtime.get('dbPath'), str)
            or not runtime['dbPath'].startswith('/home/ai/.openclaw/memory/')
            or not isinstance(runtime.get('model'), str)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}', runtime['model'])
            or type(runtime.get('dimensions')) is not int or not 1 <= runtime['dimensions'] <= 65536
            or (runtime['model'].startswith('migration/embedding-')
                and not re.fullmatch(r'[a-z0-9]{25}', str(runtime.get('secretId', ''))))
            or (not runtime['model'].startswith('migration/embedding-') and runtime.get('secretId') is not None)
            or not isinstance(expected_image, str) or not re.fullmatch(r'[^\s@]+@sha256:[0-9a-f]{64}', expected_image)
            or not isinstance(expected_image_id, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', expected_image_id)
            or not isinstance(node_label, str) or not re.fullmatch(r'[a-z][a-z0-9.-]{2,63}', node_label)):
        raise QuiesceError('owner runtime config for route reopen is invalid')
    service_values = r.docker_json(docker, ['service', 'inspect', request['serviceName']])
    if not isinstance(service_values, list) or len(service_values) != 1:
        raise QuiesceError('owner Gateway service is unavailable')
    service = service_values[0]
    spec = service.get('Spec', {})
    container = (spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}
    labels = spec.get('Labels') or {}
    env = {}
    for value in container.get('Env') or []:
        if not isinstance(value, str) or '=' not in value:
            raise QuiesceError('owner Gateway environment is invalid')
        key, item = value.split('=', 1)
        if key in env:
            raise QuiesceError('owner Gateway environment has duplicate keys')
        env[key] = item
    if (service.get('ID') != request['serviceId']
            or spec.get('Name') != request['serviceName']
            or labels.get('ai-stand.openclaw-tenant') != request['tenantId']
            or spec.get('Mode', {}).get('Replicated', {}).get('Replicas') != 1
            or container.get('Image') != expected_image
            or env.get('OPENCLAW_LANCEDB_DB_PATH') != runtime['dbPath']
            or env.get('OPENCLAW_LANCEDB_EMBEDDING_MODEL') != runtime['model']
            or env.get('OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS') != str(runtime['dimensions'])):
        raise QuiesceError('owner Gateway is not configured for the requested embedding generation')
    secrets = container.get('Secrets') or []
    if runtime['secretId'] is not None:
        matches = [item for item in secrets if isinstance(item, dict)
                   and item.get('SecretID') == runtime['secretId']
                   and item.get('File', {}).get('Name') == 'openclaw-embedding-token']
        if len(matches) != 1:
            raise QuiesceError('target embedding credential is not mounted in the owner Gateway')
    elif any(isinstance(item, dict) and item.get('File', {}).get('Name') == 'openclaw-embedding-token'
             for item in secrets):
        raise QuiesceError('source Gateway unexpectedly retains a migration credential')
    inspect_service(docker, request, quiesced=False)
    lines = r.docker_json(docker, ['service', 'ps', '--no-trunc', '--filter', 'desired-state=running',
                                   '--format', '{{json .}}', request['serviceName']], allow_text=True)
    tasks = [json.loads(line) for line in str(lines).splitlines() if line.strip()]
    if len(tasks) != 1 or not re.fullmatch(r'[a-z0-9]{25}', str(tasks[0].get('ID', ''))):
        raise QuiesceError('owner Gateway running task inventory is ambiguous')
    task_values = r.docker_json(docker, ['task', 'inspect', tasks[0]['ID']])
    if not isinstance(task_values, list) or len(task_values) != 1:
        raise QuiesceError('owner Gateway running task is unavailable')
    task = task_values[0]
    task_spec = task.get('Spec', {}).get('ContainerSpec', {})
    task_env = {}
    for value in task_spec.get('Env') or []:
        if isinstance(value, str) and '=' in value:
            key, item = value.split('=', 1)
            task_env[key] = item
    task_status = task.get('Status') or {}
    task_container = task_spec
    container_id = (task_status.get('ContainerStatus') or {}).get('ContainerID', '')
    node_id = task.get('NodeID', '')
    if (task.get('ID') != tasks[0]['ID'] or task.get('ServiceID') != request['serviceId']
            or task.get('DesiredState') != 'running' or task.get('Status', {}).get('State') != 'running'
            or not re.fullmatch(r'[a-z0-9]{25}', node_id)
            or task_container.get('Image') != expected_image
            or task_env != env
            or any(task_env.get(key) != env.get(key) for key in
                   ('OPENCLAW_LANCEDB_DB_PATH', 'OPENCLAW_LANCEDB_EMBEDDING_MODEL',
                    'OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS'))
            or not re.fullmatch(r'[0-9a-f]{64}', container_id)):
        raise QuiesceError('owner Gateway task is not running the requested embedding config')
    node_values = r.docker_json(docker, ['node', 'inspect', node_id])
    if (not isinstance(node_values, list) or len(node_values) != 1
            or node_values[0].get('ID') != node_id
            or (node_values[0].get('Status') or {}).get('State') != 'ready'
            or (node_values[0].get('Spec') or {}).get('Availability') != 'active'
            or str((node_values[0].get('Spec') or {}).get('Labels', {}).get(node_label, '')).lower() != 'true'):
        raise QuiesceError('owner Gateway task node is not ready or authorized')
    containers = r.docker_json(docker, ['container', 'inspect', container_id])
    if (not isinstance(containers, list) or len(containers) != 1
            or containers[0].get('Id') != container_id or containers[0].get('Image') != expected_image_id
            or (containers[0].get('State') or {}).get('Running') is not True
            or (containers[0].get('State') or {}).get('Health', {}).get('Status') != 'healthy'
            or (containers[0].get('Config') or {}).get('Labels', {}).get('com.docker.swarm.service.id')
                != request['serviceId']
            or (containers[0].get('Config') or {}).get('Labels', {}).get('com.docker.swarm.task.id')
                != task['ID']):
        raise QuiesceError('owner Gateway container identity or health differs')
    try:
        probe = subprocess.run([docker, 'exec', '--user', '10000:20000', container_id, 'curl', '--fail',
                                '--silent', '--max-time', '5', 'http://127.0.0.1:18789/healthz'],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise QuiesceError('owner Gateway health probe failed') from None
    if probe.returncode != 0:
        raise QuiesceError('owner Gateway health probe failed')
    service_version = (service.get('Version') or {}).get('Index')
    if type(service_version) is not int or service_version < 1:
        raise QuiesceError('owner Gateway service version is unavailable')
    latest_service = r.docker_json(docker, ['service', 'inspect', request['serviceName']])
    latest_task = r.docker_json(docker, ['task', 'inspect', task['ID']])
    latest_container = r.docker_json(docker, ['container', 'inspect', container_id])
    if (not isinstance(latest_service, list) or len(latest_service) != 1
            or latest_service[0].get('ID') != service.get('ID')
            or (latest_service[0].get('Version') or {}).get('Index') != service_version
            or not isinstance(latest_task, list) or len(latest_task) != 1 or latest_task[0] != task
            or not isinstance(latest_container, list) or len(latest_container) != 1
            or latest_container[0].get('Id') != container_id
            or (latest_container[0].get('State') or {}).get('Health', {}).get('Status') != 'healthy'):
        raise QuiesceError('owner Gateway changed during readiness proof')


def remove_transition_marker_and_reopen_route(docker: str, settings_path: Path, request: dict,
                                              runtime: dict, *, cycle_lock_fd: int | None = None,
                                              transition_id: str | None = None,
                                              owner_permit_nonce: str | None = None) -> dict:
    """Idempotently clear one marker and reopen only after fresh readiness checks.

    The shared tenant-cycle lock remains held through fresh Authentik
    admission, owner config/task checks, marker removal, route refresh, and
    final route verification. A failed refresh restores the exact marker and
    leaves the route closed.
    """
    settings = r.read_config(settings_path)
    manifest_path = r.absolute_path(settings['storage']['manifest'], 'storage.manifest')
    route = r.absolute_path(settings['storage']['routeMap'], 'storage.routeMap')
    lease = settings.get('routeLeaseSeconds', 120)
    marker = manifest_path.parent / 'embedding-transitions' / (request.get('tenantId', '') + '.json')
    if marker != manifest_path.parent / 'embedding-transitions' / (str(request.get('tenantId')) + '.json'):
        raise QuiesceError('owner marker identity is invalid')
    auth = r.Authentik(settings)
    group, users = auth.group_members(settings.get('group', 'ai-users'))
    manifest = r.previous_manifest(manifest_path)
    validate_request(request, settings, manifest, group, users)
    user = users.get(request['subject'])
    if (not isinstance(user, dict) or user.get('is_active') is not True
            or str(user.get('uid', '')).lower() != request['authentikUid']):
        raise QuiesceError('owner is no longer admitted')
    import embedding_phase as phase
    lock_path = Path(os.environ.get('OPENCLAW_CYCLE_LOCK', ''))
    cycle_fd = phase.locked_cycle(lock_path, inherited_fd=cycle_lock_fd)
    marker_raw = None
    try:
        latest_manifest = r.previous_manifest(manifest_path)
        latest_group, latest_users = auth.group_members(settings.get('group', 'ai-users'))
        if latest_group != group:
            raise QuiesceError('owner admission group changed before reopen')
        validate_request(request, settings, latest_manifest, latest_group, latest_users)
        _verify_reopen_gateway(docker, settings, request, runtime)
        current, gateway, ready = routes.read_route(route, lease, int(time.time()))
        uid = request['authentikUid']
        expected_route = ('gateway-' + request['tenantId'] + ':18789', request['tenantId'])
        closed_route = ('127.0.0.1:18083', None)
        if uid not in gateway or gateway[uid] not in (expected_route, closed_route):
            raise QuiesceError('owner route differs from its expected source or closed state')
        try:
            marker_value, marker_raw = private_json(marker)
            if marker_value != request:
                raise QuiesceError('owner marker differs from the reopen request')
        except FileNotFoundError:
            marker_raw = None

        if gateway[uid] == expected_route:
            if uid not in ready:
                raise QuiesceError('owner route target and status disagree')
            return {'tenantId': request['tenantId'], 'serviceId': request['serviceId'],
                    'state': 'route_already_open', 'runtimeModel': runtime['model']}
        if uid in ready:
            raise QuiesceError('closed owner route is incorrectly marked ready')
        if marker_raw is not None:
            lock_fd = os.open(route.with_name(route.name + '.lock'),
                              os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            with os.fdopen(lock_fd, 'r+b') as route_lock:
                info = os.fstat(route_lock.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                    raise QuiesceError('unsafe route lock')
                import fcntl
                fcntl.flock(route_lock.fileno(), fcntl.LOCK_EX)
                r.check_embedding_transition_fence(route, transaction_id=transition_id)
                latest, routes_now, ready_now = routes.read_route(route, lease, int(time.time()))
                existing, exact_raw = private_json(marker)
                if (latest != current or routes_now.get(uid) != closed_route or uid in ready_now
                        or existing != request or exact_raw != marker_raw):
                    raise QuiesceError('owner marker or route changed before reopen')
                os.unlink(marker)
                marker_dir_fd = os.open(marker.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(marker_dir_fd)
                finally:
                    os.close(marker_dir_fd)
                _after, routes_after, ready_after = routes.read_route(route, lease, int(time.time()))
                if routes_after.get(uid) != closed_route or uid in ready_after:
                    raise QuiesceError('owner route changed while removing its marker')
        try:
            if not routes.refresh(settings_path, docker, transition_id=transition_id,
                                  owner_permit_nonce=owner_permit_nonce):
                raise QuiesceError('fresh route refresh did not complete')
            _after, routes_after, ready_after = routes.read_route(route, lease, int(time.time()))
            if routes_after.get(uid) != expected_route or uid not in ready_after:
                raise QuiesceError('owner route did not reopen on the verified Gateway')
        except BaseException:
            # Restore the owner fence before releasing the shared cycle lock.
            install_marker_and_close(route, manifest_path, request, lease,
                                     transition_id=transition_id)
            raise
        return {'tenantId': request['tenantId'], 'serviceId': request['serviceId'],
                'state': 'route_open_verified', 'runtimeModel': runtime['model']}
    finally:
        os.close(cycle_fd)


def _open_directory_chain(path: Path) -> int:
    if not path.is_absolute() or '..' in path.parts:
        raise QuiesceError('unsafe directory path')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for component in path.parts[1:]:
            child=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _mount_identity(path: Path) -> int:
    """Get the Linux mount ID, distinguishing binds of the same filesystem."""
    fd=_open_directory_chain(path)
    try:
        with open(f'/proc/self/fdinfo/{fd}',encoding='ascii') as info:
            matches=[line.split(':',1)[1].strip() for line in info if line.startswith('mnt_id:')]
        if len(matches)!=1 or not matches[0].isdigit():
            raise QuiesceError('owner recovery mount identity is unavailable')
        return int(matches[0])
    finally:os.close(fd)


def _ensure_recovery_root(data_root: Path) -> Path:
    """Create root-private recovery staging inside the existing data bind."""
    parent_fd=_open_directory_chain(data_root)
    try:
        parent=os.fstat(parent_fd)
        if (parent.st_uid,parent.st_gid) not in ((0,0),(10000,20000)) or parent.st_mode & 0o022:
            raise QuiesceError('owner data root identity or permissions are unsafe')
        name='.embedding-recovery'
        try:
            os.mkdir(name,0o700,dir_fd=parent_fd)
            os.fsync(parent_fd)
        except FileExistsError:
            pass
        fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent_fd)
        try:
            opened=os.fstat(fd)
            current=os.stat(name,dir_fd=parent_fd,follow_symlinks=False)
            if (not stat.S_ISDIR(opened.st_mode) or stat.S_ISLNK(current.st_mode)
                    or (opened.st_dev,opened.st_ino)!=(current.st_dev,current.st_ino)
                    or opened.st_uid!=0 or opened.st_gid!=0 or stat.S_IMODE(opened.st_mode)!=0o700):
                raise QuiesceError('owner recovery staging root is unsafe or changed')
        finally:os.close(fd)
        # Re-read the root path to catch a changed bind or parent during setup.
        path_info=data_root.lstat()
        if stat.S_ISLNK(path_info.st_mode) or (path_info.st_dev,path_info.st_ino)!=(parent.st_dev,parent.st_ino):
            raise QuiesceError('owner data root changed during recovery setup')
        return data_root/name
    finally:os.close(parent_fd)


def _walk_fd(directory: int, relative: PurePosixPath):
    info=os.fstat(directory)
    if not stat.S_ISDIR(info.st_mode):raise QuiesceError('memory root is not a directory')
    yield relative,info,None
    for name in sorted(os.listdir(directory)):
        before=os.stat(name,dir_fd=directory,follow_symlinks=False)
        if stat.S_ISDIR(before.st_mode):
            child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
            try:
                opened=os.fstat(child)
                if (opened.st_dev,opened.st_ino)!=(before.st_dev,before.st_ino):
                    raise QuiesceError('directory changed during backup')
                yield from _walk_fd(child,relative/name)
            finally:os.close(child)
        elif stat.S_ISREG(before.st_mode) and before.st_nlink==1:
            child=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=directory)
            try:
                opened=os.fstat(child)
                if (opened.st_dev,opened.st_ino,opened.st_size)!=(before.st_dev,before.st_ino,before.st_size):
                    raise QuiesceError('file changed during backup')
                yield relative/name,opened,child
            finally:os.close(child)
        else:
            raise QuiesceError('unsupported owner memory file')


def _walk(path: Path):
    root=_open_directory_chain(path)
    try:yield from _walk_fd(root,PurePosixPath(path.name))
    finally:os.close(root)


def source_index_digest(data_root: Path, request: dict, source_path: str) -> str:
    tid=request.get('tenantId','')
    if (not re.fullmatch(r'[0-9a-f]{24}',tid) or not re.fullmatch(r'[a-zA-Z0-9_.-]+',source_path)
            or source_path in ('.','..')):
        raise QuiesceError('unsafe source index identity')
    parent=data_root/f'tenant-{tid}'/'gateway'/'.openclaw'
    parent_fd=_open_directory_chain(parent)
    try:
        try:
            memory_fd=os.open('memory',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent_fd)
        except FileNotFoundError:
            return ABSENT_MEMORY_INDEX_SHA256
        try:
            try:
                index_fd=os.open(source_path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=memory_fd)
            except FileNotFoundError:
                return ABSENT_INDEX_SHA256
            os.close(index_fd)
        finally:
            os.close(memory_fd)
    finally:
        os.close(parent_fd)
    return _index_tree_digest(parent/'memory'/source_path,source_path)


def _index_tree_digest(root: Path, source_path: str) -> str:
    if (not isinstance(source_path,str) or not re.fullmatch(r'[a-zA-Z0-9_.-]+',source_path)
            or source_path in ('.','..') or root.name!=source_path):
        raise QuiesceError('unsafe source index tree')
    files=[]
    for relative,info,fd in _walk(root):
        if fd is None:continue
        name=str(relative)[len(source_path)+1:]
        if not re.fullmatch(r'[A-Za-z0-9_./-]+',name):raise QuiesceError('unsupported source index filename')
        digest=hashlib.sha256()
        with os.fdopen(os.dup(fd),'rb') as stream:
            while chunk:=stream.read(1024*1024):digest.update(chunk)
            if os.fstat(stream.fileno()).st_mtime_ns!=info.st_mtime_ns:raise QuiesceError('source index changed')
        files.append({'path':name,'sha256':digest.hexdigest()})
    files.sort(key=lambda item:item['path'])
    return hashlib.sha256(json.dumps(files,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def backup_memory(docker: str, request: dict, marker: Path, route: Path, lease: int,
                  data_root: Path, source_path: str) -> dict:
    """Back up exact owner memory after quiesce, with post-write verification."""
    if not data_root.is_absolute() or '..' in data_root.parts:
        raise QuiesceError('unsafe data root')
    if not isinstance(request.get('tenantId'),str) or not re.fullmatch(r'[0-9a-f]{24}',request['tenantId']):
        raise QuiesceError('unsafe tenant identity')
    if not isinstance(source_path,str) or not re.fullmatch(r'[a-zA-Z0-9_.-]+',source_path) or source_path in ('.','..'):
        raise QuiesceError('unsafe source index path')
    memory_root = data_root / f"tenant-{request['tenantId']}" / 'gateway' / '.openclaw' / 'memory'
    backup_dir = data_root.parent / '_backups' / 'openclaw-embedding'
    inspect_service(docker,request,quiesced=True)
    marker_value,marker_raw=private_json(marker)
    if marker_value != request:
        raise QuiesceError('owner marker changed')
    _raw,gateway,ready=routes.read_route(route,lease,int(time.time()))
    if request['authentikUid'] not in gateway or request['authentikUid'] in ready:
        raise QuiesceError('owner ingress has not been withdrawn')
    initial_index_digest=source_index_digest(data_root,request,source_path)
    memory_absent=initial_index_digest==ABSENT_MEMORY_INDEX_SHA256
    # Explicitly reject symlink traversal in every owner data path component.
    checked_root=memory_root.parent if memory_absent else memory_root
    for path in reversed((checked_root,*checked_root.parents)):
        info=path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise QuiesceError('unsafe memory path')
    r.ensure_root_directory(backup_dir,mode=0o700)
    info=backup_dir.lstat()
    if info.st_uid != 0 or info.st_mode & 0o077:
        raise QuiesceError('unsafe backup directory')
    inventory={}
    directory_inventory={}
    fd,temp=tempfile.mkstemp(prefix='.owner-memory-',suffix='.tar',dir=backup_dir)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w+b') as out:
            with tarfile.open(fileobj=out,mode='w') as archive:
                if memory_absent:
                    # The empty archive placeholder is bound by the distinct
                    # absence digest and is never published during rollback.
                    entry=tarfile.TarInfo('memory')
                    entry.type=tarfile.DIRTYPE;entry.mode=0o700
                    entry.uid=memory_root.parent.stat().st_uid;entry.gid=memory_root.parent.stat().st_gid
                    archive.addfile(entry)
                for relative,stat_before,source_fd in (() if memory_absent else _walk(memory_root)):
                    name=relative.as_posix()
                    entry=tarfile.TarInfo(name)
                    entry.mode=stat_before.st_mode & 0o777;entry.uid=stat_before.st_uid;entry.gid=stat_before.st_gid
                    entry.mtime=int(stat_before.st_mtime)
                    if stat.S_ISDIR(stat_before.st_mode):
                        directory_inventory[name]=(stat_before.st_dev,stat_before.st_ino,stat_before.st_mtime_ns)
                        entry.type=tarfile.DIRTYPE;archive.addfile(entry);continue
                    with os.fdopen(os.dup(source_fd),'rb') as source:
                        opened=os.fstat(source.fileno())
                        if (opened.st_dev,opened.st_ino,opened.st_size)!=(stat_before.st_dev,stat_before.st_ino,stat_before.st_size):
                            raise QuiesceError('memory changed during backup')
                        digest=hashlib.sha256()
                        while chunk:=source.read(1024*1024):digest.update(chunk)
                        source.seek(0);entry.size=opened.st_size;archive.addfile(entry,source)
                        if os.fstat(source.fileno()).st_mtime_ns != opened.st_mtime_ns:
                            raise QuiesceError('memory changed during backup')
                        inventory[name]=digest.hexdigest()
            out.flush();os.fsync(out.fileno());out.seek(0)
            archive_hash=hashlib.sha256()
            while chunk:=out.read(1024*1024):archive_hash.update(chunk)
            out.seek(0)
            with tarfile.open(fileobj=out,mode='r') as archive:
                found={}
                for member in archive:
                    if member.isdir():continue
                    if not member.isfile() or member.name not in inventory or member.name in found:
                        raise QuiesceError('backup inventory mismatch')
                    data=archive.extractfile(member)
                    if data is None:raise QuiesceError('backup file unreadable')
                    digest=hashlib.sha256()
                    while chunk:=data.read(1024*1024):digest.update(chunk)
                    found[member.name]=digest.hexdigest()
                if found != inventory:raise QuiesceError('backup verification failed')
        # Re-read the complete quiesced tree; merely validating the archive
        # would miss a file added or changed while it was being constructed.
        current_files={};current_directories={}
        for relative,info,source_fd in (() if memory_absent else _walk(memory_root)):
            name=relative.as_posix()
            if stat.S_ISDIR(info.st_mode):
                current_directories[name]=(info.st_dev,info.st_ino,info.st_mtime_ns)
                continue
            with os.fdopen(os.dup(source_fd),'rb') as source:
                opened=os.fstat(source.fileno())
                if (opened.st_dev,opened.st_ino)!=(info.st_dev,info.st_ino):
                    raise QuiesceError('memory changed after backup')
                digest=hashlib.sha256()
                while chunk:=source.read(1024*1024):digest.update(chunk)
                if os.fstat(source.fileno()).st_mtime_ns != opened.st_mtime_ns:
                    raise QuiesceError('memory changed after backup')
                current_files[name]=digest.hexdigest()
        if current_files != inventory or current_directories != directory_inventory:
            raise QuiesceError('memory tree changed during backup')
        if source_index_digest(data_root,request,source_path)!=initial_index_digest:
            raise QuiesceError('source index presence or contents changed during backup')
        index_root='memory/'+source_path
        source_absent=initial_index_digest in (ABSENT_MEMORY_INDEX_SHA256,ABSENT_INDEX_SHA256)
        if (index_root not in directory_inventory) != source_absent:
            raise QuiesceError('source index is missing from owner backup')
        index_files=[]
        for name,digest in inventory.items():
            if name.startswith(index_root+'/'):
                relative=name[len(index_root)+1:]
                if not re.fullmatch(r'[A-Za-z0-9_./-]+',relative):
                    raise QuiesceError('unsupported source index filename')
                index_files.append({'path':relative,'sha256':digest})
        index_files.sort(key=lambda item:item['path'])
        tree_hash=(initial_index_digest if source_absent else
                   hashlib.sha256(json.dumps(index_files,sort_keys=True,separators=(',',':')).encode('utf-8')).hexdigest())
        inspect_service(docker,request,quiesced=True)
        if private_json(marker)[1] != marker_raw:
            raise QuiesceError('owner marker changed during backup')
        _raw,gateway,ready=routes.read_route(route,lease,int(time.time()))
        if request['authentikUid'] not in gateway or request['authentikUid'] in ready:
            raise QuiesceError('owner ingress changed during backup')
        name=f"{request['tenantId']}-{int(time.time())}-{uuid.uuid4().hex}.tar"
        final=backup_dir/name
        os.link(temp,final,follow_symlinks=False)
        os.unlink(temp)
        receipt={'version':1,'tenantId':request['tenantId'],'serviceId':request['serviceId'],
                 'sourceGeneration':request['sourceGeneration'],'targetGeneration':request['targetGeneration'],
                 'markerSha256':hashlib.sha256(marker_raw).hexdigest(),'archive':name,
                 'sha256':archive_hash.hexdigest(),'files':len(inventory),
                 'sourcePath':source_path,'sourceIndexTreeSha256':tree_hash}
        receipt_path=backup_dir/(name+'.json')
        receipt_fd=os.open(receipt_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(receipt_fd,'wb') as receipt_stream:
            receipt_stream.write((json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n').encode())
            receipt_stream.flush();os.fsync(receipt_stream.fileno())
        directory_fd=os.open(backup_dir,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory_fd)
        finally:os.close(directory_fd)
        return receipt
    finally:
        try:os.unlink(temp)
        except FileNotFoundError:pass


def prepare_recovery(docker: str, request: dict, marker: Path, route: Path, lease: int,
                     data_root: Path, receipt_path: Path, receipt_sha256: str) -> dict:
    """Verify a backup and restore it to a root-only staging directory.

    This does not swap the live memory directory, remove the marker, restart
    the gateway, or infer that a recovered index is compatible with a model.
    """
    if not data_root.is_absolute() or '..' in data_root.parts or not re.fullmatch(r'[0-9a-f]{24}',request.get('tenantId','')):
        raise QuiesceError('unsafe recovery identity or data root')
    inspect_service(docker,request,quiesced=True)
    marker_value,marker_raw=private_json(marker)
    if marker_value != request:raise QuiesceError('owner marker changed')
    _raw,gateway,ready=routes.read_route(route,lease,int(time.time()))
    if request['authentikUid'] not in gateway or request['authentikUid'] in ready:
        raise QuiesceError('owner ingress has not been withdrawn')
    backup_dir=data_root.parent/'_backups'/'openclaw-embedding'
    if receipt_path.parent != backup_dir or receipt_path.name in ('','.','..'):
        raise QuiesceError('receipt is outside owner backup directory')
    receipt,_=private_json(receipt_path,receipt_sha256)
    fields={'version','tenantId','serviceId','sourceGeneration','targetGeneration','markerSha256','archive','sha256','files',
            'sourcePath','sourceIndexTreeSha256'}
    archive_name=receipt.get('archive')
    if (set(receipt)!=fields or receipt.get('version')!=1 or receipt.get('tenantId')!=request['tenantId']
            or receipt.get('serviceId')!=request['serviceId'] or receipt.get('sourceGeneration')!=request['sourceGeneration']
            or receipt.get('targetGeneration')!=request['targetGeneration']
            or receipt.get('markerSha256')!=hashlib.sha256(marker_raw).hexdigest()
            or not isinstance(archive_name,str) or not re.fullmatch(rf"{request['tenantId']}-[0-9]+-[0-9a-f]{{32}}\.tar",archive_name)
            or receipt_path.name!=archive_name+'.json' or not re.fullmatch(r'[0-9a-f]{64}',receipt.get('sha256',''))
            or not isinstance(receipt.get('sourcePath'),str) or not re.fullmatch(r'[a-zA-Z0-9_.-]+',receipt['sourcePath'])
            or not re.fullmatch(r'[0-9a-f]{64}',receipt.get('sourceIndexTreeSha256',''))
            or type(receipt.get('files')) is not int or not 0<=receipt['files']<=1000000):
        raise QuiesceError('backup receipt does not match owner marker')
    archive_path=backup_dir/archive_name
    fd=os.open(archive_path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o077:
            raise QuiesceError('backup archive is not private and root-owned')
        digest=hashlib.sha256()
        while chunk:=source.read(1024*1024):digest.update(chunk)
        if digest.hexdigest()!=receipt['sha256']:raise QuiesceError('backup archive hash mismatch')
        source.seek(0)
        parent=data_root/f"tenant-{request['tenantId']}"/'gateway'/'.openclaw'
        for component in reversed((parent,*parent.parents)):
            entry=component.lstat()
            if not stat.S_ISDIR(entry.st_mode) or stat.S_ISLNK(entry.st_mode):
                raise QuiesceError('unsafe recovery path')
        # Staging lives below a root-only directory, not inside the
        # user's writable Gateway home where it could be renamed concurrently.
        # Backup and live data are separate Swarm bind mounts. Staging under
        # the backup bind would make the atomic swap fail with EXDEV.
        recovery_root=_ensure_recovery_root(data_root)
        recovery_info=recovery_root.lstat()
        if recovery_info.st_uid!=0 or not stat.S_ISDIR(recovery_info.st_mode) or recovery_info.st_mode & 0o077:
            raise QuiesceError('unsafe recovery staging root')
        stage=recovery_root/('.memory-recovery-'+uuid.uuid4().hex)
        stage.mkdir(mode=0o700)
        seen=set();directories=[];file_hashes={}
        with tarfile.open(fileobj=source,mode='r') as archive:
            for member in archive:
                name=PurePosixPath(member.name)
                if (name.is_absolute() or not name.parts or name.parts[0]!='memory'
                        or any(part in ('','.','..') for part in name.parts)
                        or member.name in seen or not (member.isdir() or member.isfile())):
                    raise QuiesceError('unsafe backup archive member')
                seen.add(member.name)
                target=stage.joinpath(*name.parts)
                if member.isdir():
                    target.mkdir(mode=0o700,parents=False,exist_ok=False)
                    directories.append((target,member));continue
                if not target.parent.is_dir() or member.size<0:
                    raise QuiesceError('invalid backup member hierarchy')
                file_fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                read=archive.extractfile(member)
                if read is None:raise QuiesceError('backup file unreadable')
                checksum=hashlib.sha256();remaining=member.size
                with os.fdopen(file_fd,'wb') as output:
                    while remaining:
                        chunk=read.read(min(1024*1024,remaining))
                        if not chunk:raise QuiesceError('short backup file')
                        output.write(chunk);checksum.update(chunk);remaining-=len(chunk)
                    output.flush();os.fsync(output.fileno())
                    os.fchown(output.fileno(),member.uid,member.gid)
                    os.fchmod(output.fileno(),member.mode & 0o777)
                file_hashes[member.name]=checksum.hexdigest()
        if len(file_hashes)!=receipt['files'] or not (stage/'memory').is_dir():
            raise QuiesceError('recovery inventory mismatch')
        for path,member in reversed(directories):
            os.chown(path,member.uid,member.gid,follow_symlinks=False)
            os.chmod(path,member.mode & 0o777,follow_symlinks=False)
        # Verify restored bytes independently of the extraction stream.
        for name,expected in file_hashes.items():
            recovered=stage.joinpath(*PurePosixPath(name).parts)
            recovered_fd=os.open(recovered,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(recovered_fd,'rb') as stream:
                check=hashlib.sha256()
                while chunk:=stream.read(1024*1024):check.update(chunk)
            if check.hexdigest()!=expected:raise QuiesceError('recovery verification failed')
        recovered_index=stage/'memory'/receipt['sourcePath']
        digest=receipt['sourceIndexTreeSha256']
        if digest in (ABSENT_MEMORY_INDEX_SHA256,ABSENT_INDEX_SHA256):
            if recovered_index.exists() or recovered_index.is_symlink():
                raise QuiesceError('absent source index appears in backup')
            if digest==ABSENT_MEMORY_INDEX_SHA256 and (file_hashes or set(seen)!={'memory'}):
                raise QuiesceError('absent memory archive contains unexpected data')
        elif _index_tree_digest(recovered_index,receipt['sourcePath'])!=digest:
            raise QuiesceError('recovered source index differs from its backup receipt')
    inspect_service(docker,request,quiesced=True)
    if private_json(marker)[1]!=marker_raw:raise QuiesceError('owner marker changed during recovery')
    _raw,gateway,ready=routes.read_route(route,lease,int(time.time()))
    if request['authentikUid'] not in gateway or request['authentikUid'] in ready:
        raise QuiesceError('owner ingress changed during recovery')
    return {'version':1,'tenantId':request['tenantId'],'sourceGeneration':request['sourceGeneration'],
            'backupSha256':receipt['sha256'],'recoveryDirectory':str(stage),'files':len(file_hashes),
            'sourcePath':receipt['sourcePath'],'sourceIndexTreeSha256':receipt['sourceIndexTreeSha256']}


def _memory_tree_digest(root: Path) -> str:
    """Hash every regular file and directory name in a memory tree."""
    entries=[]
    for relative,info,fd in _walk(root):
        name=relative.relative_to(PurePosixPath(root.name)).as_posix()
        if stat.S_ISDIR(info.st_mode):
            entries.append({'type':'directory','path':name})
            continue
        if fd is None:
            raise QuiesceError('memory tree contains an unsupported entry')
        digest=hashlib.sha256()
        with os.fdopen(os.dup(fd),'rb') as stream:
            while chunk:=stream.read(1024*1024):digest.update(chunk)
            if os.fstat(stream.fileno()).st_mtime_ns!=info.st_mtime_ns:
                raise QuiesceError('memory tree changed during verification')
        entries.append({'type':'file','path':name,'sha256':digest.hexdigest()})
    entries.sort(key=lambda item:(item['path'],item['type']))
    return hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def restore_memory_to_live(docker: str, request: dict, marker: Path, route: Path, lease: int,
                           data_root: Path, receipt_path: Path, receipt_sha256: str,
                           transaction_id: str) -> dict:
    """Restore and verify owner memory under the live path while the owner is fenced.

    The replaced tree is retained in private recovery storage. A repeated call
    recognizes a previously completed restore by its deterministic quarantine
    name and byte inventory; ambiguous states remain fenced and fail closed.
    """
    if not re.fullmatch(r'[0-9a-f]{24}',transaction_id):
        raise QuiesceError('invalid owner restore transaction')
    prepared=prepare_recovery(docker,request,marker,route,lease,data_root,
                              receipt_path,receipt_sha256)
    stage=Path(prepared['recoveryDirectory'])
    stage_memory=stage/'memory'
    recovery_root=stage.parent
    backup_dir=data_root.parent/'_backups'/'openclaw-embedding'
    live=data_root/f"tenant-{request['tenantId']}"/'gateway'/'.openclaw'/'memory'
    quarantine=recovery_root/f".memory-before-restore-{transaction_id}-{request['tenantId']}"
    stage_info=stage.lstat();staged_info=stage_memory.lstat()
    if (stage.parent!=data_root/'.embedding-recovery' or not stat.S_ISDIR(stage_info.st_mode)
            or stage_info.st_uid!=0 or stage_info.st_mode & 0o077
            or not stat.S_ISDIR(staged_info.st_mode) or stat.S_ISLNK(staged_info.st_mode)):
        raise QuiesceError('unsafe owner restore staging tree')
    if (os.stat(stage).st_dev!=os.stat(live.parent).st_dev
            or _mount_identity(stage)!=_mount_identity(live.parent)):
        raise QuiesceError('owner recovery staging and live memory are on different filesystems')
    expected_tree=_memory_tree_digest(stage_memory)
    # The source index digest is also bound by the immutable backup receipt.
    receipt,_raw=private_json(receipt_path,receipt_sha256)
    if (receipt.get('sourcePath')!=prepared.get('sourcePath')
            or receipt.get('sourceIndexTreeSha256')!=prepared.get('sourceIndexTreeSha256')):
        raise QuiesceError('owner restore staging differs from its backup receipt')
    memory_parent=live.parent
    for component in reversed((memory_parent,*memory_parent.parents)):
        info=component.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise QuiesceError('unsafe live memory parent')
    inspect_service(docker,request,quiesced=True)
    marker_value,marker_raw=private_json(marker)
    if marker_value!=request:raise QuiesceError('owner marker changed before live restore')
    _raw,gateway,ready=routes.read_route(route,lease,int(time.time()))
    if request['authentikUid'] not in gateway or request['authentikUid'] in ready:
        raise QuiesceError('owner ingress has not been withdrawn')

    try:
        current_info=live.lstat()
        if not stat.S_ISDIR(current_info.st_mode) or stat.S_ISLNK(current_info.st_mode):
            raise QuiesceError('live memory path is not a real directory')
        current_tree=_memory_tree_digest(live)
    except FileNotFoundError:
        current_tree=None
    try:
        quarantine_info=quarantine.lstat()
        if not stat.S_ISDIR(quarantine_info.st_mode) or stat.S_ISLNK(quarantine_info.st_mode):
            raise QuiesceError('owner restore quarantine is unsafe')
        quarantine_exists=True
    except FileNotFoundError:
        quarantine_exists=False

    source_memory_absent=receipt['sourceIndexTreeSha256']==ABSENT_MEMORY_INDEX_SHA256
    if source_memory_absent:
        if current_tree is not None:
            if quarantine_exists:
                raise QuiesceError('absent memory restore has ambiguous live/quarantine state')
            # The old memory path did not exist. Preserve the generated target
            # in private quarantine and leave the original path absent.
            os.rename(live,quarantine)
            quarantine_exists=True
            for parent in (memory_parent,recovery_root):
                directory_fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:os.fsync(directory_fd)
                finally:os.close(directory_fd)
    elif current_tree==expected_tree:
        pass
    elif current_tree is None and quarantine_exists:
        # Previous run moved the old tree aside but stopped before publishing
        # the verified archive. Continue from the freshly extracted backup.
        pass
    elif current_tree is None and not quarantine_exists:
        pass
    elif quarantine_exists:
        raise QuiesceError('owner restore has an ambiguous live/quarantine state')
    else:
        os.rename(live,quarantine)
        quarantine_exists=True
        for parent in (memory_parent,recovery_root):
            directory_fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(directory_fd)
            finally:os.close(directory_fd)

    if not source_memory_absent and current_tree!=expected_tree:
        try:
            os.rename(stage_memory,live)
            directory_fd=os.open(memory_parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(directory_fd)
            finally:os.close(directory_fd)
        except OSError as error:
            if quarantine_exists and not live.exists():
                try:os.rename(quarantine,live)
                except OSError:pass
            raise QuiesceError('could not publish verified owner recovery tree') from error

    inspect_service(docker,request,quiesced=True)
    if private_json(marker)[1]!=marker_raw:
        raise QuiesceError('owner marker changed during live restore')
    _raw,gateway,ready=routes.read_route(route,lease,int(time.time()))
    if request['authentikUid'] not in gateway or request['authentikUid'] in ready:
        raise QuiesceError('owner ingress changed during live restore')
    if ((not source_memory_absent and _memory_tree_digest(live)!=expected_tree)
            or source_index_digest(data_root,request,receipt['sourcePath'])!=receipt['sourceIndexTreeSha256']):
        raise QuiesceError('restored owner source index failed live verification')
    if source_memory_absent:
        try:stage_memory.rmdir()
        except OSError:pass
    try:stage.rmdir()
    except OSError:pass
    return {'version':1,'tenantId':request['tenantId'],'sourceGeneration':request['sourceGeneration'],
            'transactionId':transaction_id,'backupSha256':prepared['backupSha256'],
            'memoryTreeSha256':expected_tree,'sourceIndexTreeSha256':receipt['sourceIndexTreeSha256'],
            'restoredPath':str(live),'quarantinePath':str(quarantine) if quarantine.exists() else None,
            'verified':True}


def prepare_job_backup(docker: str, request: dict, marker: Path, route: Path, lease: int,
                       data_root: Path, receipt_path: Path, receipt_sha256: str) -> dict:
    """Create an owner-readable, read-only job copy; never alter the backup."""
    if not data_root.is_absolute() or '..' in data_root.parts or not re.fullmatch(r'[0-9a-f]{24}',request.get('tenantId','')):
        raise QuiesceError('unsafe job backup identity or data root')
    inspect_service(docker,request,quiesced=True)
    marker_value,marker_raw=private_json(marker)
    if marker_value!=request:raise QuiesceError('owner marker changed')
    _raw,gateway,ready=routes.read_route(route,lease,int(time.time()))
    if request['authentikUid'] not in gateway or request['authentikUid'] in ready:
        raise QuiesceError('owner ingress has not been withdrawn')
    backup_dir=data_root.parent/'_backups'/'openclaw-embedding'
    if receipt_path.parent!=backup_dir:raise QuiesceError('receipt is outside owner backup directory')
    receipt,_=private_json(receipt_path,receipt_sha256)
    archive=receipt.get('archive')
    fields={'version','tenantId','serviceId','sourceGeneration','targetGeneration','markerSha256','archive','sha256','files',
            'sourcePath','sourceIndexTreeSha256'}
    if (set(receipt)!=fields or receipt.get('version')!=1 or receipt.get('tenantId')!=request['tenantId']
            or receipt.get('serviceId')!=request['serviceId'] or receipt.get('sourceGeneration')!=request['sourceGeneration']
            or receipt.get('targetGeneration')!=request['targetGeneration']
            or receipt.get('markerSha256')!=hashlib.sha256(marker_raw).hexdigest()
            or not isinstance(archive,str) or not re.fullmatch(rf"{request['tenantId']}-[0-9]+-[0-9a-f]{{32}}\.tar",archive)
            or receipt_path.name!=archive+'.json' or not re.fullmatch(r'[0-9a-f]{64}',receipt.get('sha256',''))
            or not isinstance(receipt.get('sourcePath'),str) or not re.fullmatch(r'[a-zA-Z0-9_.-]+',receipt['sourcePath'])
            or receipt['sourcePath'] in ('.','..')
            or not re.fullmatch(r'[0-9a-f]{64}',receipt.get('sourceIndexTreeSha256',''))):
        raise QuiesceError('backup receipt does not match owner marker')
    source_fd=os.open(backup_dir/archive,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(source_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o077:
            raise QuiesceError('backup archive is not root-only')
        jobs=backup_dir/'job-copies'
        r.ensure_root_directory(jobs,mode=0o700)
        parent=jobs.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=0 or parent.st_mode & 0o077:
            raise QuiesceError('unsafe job backup directory')
        name=f"{request['tenantId']}-{uuid.uuid4().hex}.tar"
        target=jobs/name
        out_fd=os.open(target,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            digest=hashlib.sha256()
            with os.fdopen(os.dup(source_fd),'rb') as source, os.fdopen(os.dup(out_fd),'wb') as output:
                while chunk:=source.read(1024*1024):output.write(chunk);digest.update(chunk)
                output.flush();os.fsync(output.fileno())
            if digest.hexdigest()!=receipt['sha256']:raise QuiesceError('backup copy hash mismatch')
            os.fchown(out_fd,10000,20000);os.fchmod(out_fd,0o400)
            copy_info=os.fstat(out_fd)
            os.lseek(out_fd,0,os.SEEK_SET);check=hashlib.sha256()
            while chunk:=os.read(out_fd,1024*1024):check.update(chunk)
            if check.hexdigest()!=receipt['sha256']:raise QuiesceError('backup copy verification failed')
        finally:os.close(out_fd)
    finally:os.close(source_fd)
    inspect_service(docker,request,quiesced=True)
    if private_json(marker)[1]!=marker_raw:raise QuiesceError('owner marker changed during job preparation')
    _raw,gateway,ready=routes.read_route(route,lease,int(time.time()))
    if request['authentikUid'] not in gateway or request['authentikUid'] in ready:
        raise QuiesceError('owner ingress changed during job preparation')
    if receipt['sourceIndexTreeSha256']==ABSENT_MEMORY_INDEX_SHA256:
        # The worker needs a bindable owner-private directory for the new
        # generation. The durable backup still records that memory was absent,
        # so rollback quarantines this generated directory rather than exposing
        # a fabricated prior memory tree.
        if source_index_digest(data_root,request,receipt['sourcePath']) != ABSENT_MEMORY_INDEX_SHA256:
            raise QuiesceError('previously absent memory changed before candidate preparation')
        parent=data_root/f"tenant-{request['tenantId']}"/'gateway'/'.openclaw'
        parent_fd=_open_directory_chain(parent)
        try:
            parent_info=os.fstat(parent_fd)
            if (parent_info.st_uid,parent_info.st_gid)!=(10000,20000):
                raise QuiesceError('owner memory parent identity differs')
            os.mkdir('memory',0o700,dir_fd=parent_fd)
            memory_fd=os.open('memory',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent_fd)
            try:
                os.fchmod(memory_fd,0o700);os.fchown(memory_fd,10000,20000);os.fsync(memory_fd)
            finally:os.close(memory_fd)
            os.fsync(parent_fd)
        finally:os.close(parent_fd)
    # The returned inode/owner/hash must be rechecked before and after job;
    # cleanup is intentionally not provided until job lifecycle is integrated.
    return {'version':1,'tenantId':request['tenantId'],'path':str(target),'device':copy_info.st_dev,
            'inode':copy_info.st_ino,'uid':copy_info.st_uid,'gid':copy_info.st_gid,
            'sha256':receipt['sha256'],'sourcePath':receipt['sourcePath'],
            'sourceIndexTreeSha256':receipt['sourceIndexTreeSha256']}


def verify_job_backup(copy: dict, request: dict, data_root: Path) -> None:
    fields={'version','tenantId','path','device','inode','uid','gid','sha256','sourcePath','sourceIndexTreeSha256'}
    if (not isinstance(copy,dict) or set(copy)!=fields or copy.get('version')!=1
            or copy.get('tenantId')!=request.get('tenantId') or copy.get('uid')!=10000 or copy.get('gid')!=20000
            or type(copy.get('device')) is not int or type(copy.get('inode')) is not int
            or not isinstance(copy.get('sha256'),str) or not re.fullmatch(r'[0-9a-f]{64}',copy['sha256'])
            or not isinstance(copy.get('sourcePath'),str) or not re.fullmatch(r'[a-zA-Z0-9_.-]+',copy['sourcePath'])
            or copy['sourcePath'] in ('.','..') or not isinstance(copy.get('sourceIndexTreeSha256'),str)
            or not re.fullmatch(r'[0-9a-f]{64}',copy['sourceIndexTreeSha256'])):
        raise QuiesceError('invalid job backup binding')
    path=Path(copy['path'])
    jobs=data_root.parent/'_backups'/'openclaw-embedding'/'job-copies'
    if (path.parent!=jobs or not re.fullmatch(rf"{request['tenantId']}-[0-9a-f]{{32}}\.tar",path.name)):
        raise QuiesceError('job backup is outside its protected directory')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or (info.st_dev,info.st_ino)!=(copy['device'],copy['inode'])
                or info.st_uid!=10000 or info.st_gid!=20000 or stat.S_IMODE(info.st_mode)!=0o400 or info.st_nlink!=1):
            raise QuiesceError('job backup inode or ownership changed')
        digest=hashlib.sha256()
        while chunk:=stream.read(1024*1024):digest.update(chunk)
        if digest.hexdigest()!=copy['sha256']:raise QuiesceError('job backup hash changed')


def owner_binding(docker: str, settings: dict, request: dict, copy: dict,
                  candidate: dict, ready: dict, profile: dict) -> dict:
    """Bind a quiesced owner and its verified backup to a fresh relayed candidate.

    Caller must obtain all three model documents through root-only authenticated
    relay files; this function does not create a secret or start a job.
    """
    embedding_relay.verify_received(candidate,ready,profile)
    source,target=candidate['source'],candidate['candidate']
    if (source['generation']!=request['sourceGeneration'] or target['generation']!=request['targetGeneration']
            or source['memorySchema']!=target['memorySchema']):
        raise QuiesceError('relayed embedding generations differ from owner marker')
    data_root=r.absolute_path(settings['storage']['dataRoot'],'storage.dataRoot')
    manifest_path=r.absolute_path(settings['storage']['manifest'],'storage.manifest')
    route_path=r.absolute_path(settings['storage']['routeMap'],'storage.routeMap')
    marker=manifest_path.parent/'embedding-transitions'/(request['tenantId']+'.json')
    marker_value,marker_raw=private_json(marker)
    if marker_value!=request:raise QuiesceError('owner marker changed')
    _raw,gateway_map,ready_uids=routes.read_route(route_path,settings.get('routeLeaseSeconds',120),int(time.time()))
    if request['authentikUid'] not in gateway_map or request['authentikUid'] in ready_uids:
        raise QuiesceError('owner ingress is not closed')
    verify_job_backup(copy,request,data_root)
    inspect_service(docker,request,quiesced=True)
    gateway=r.docker_json(docker,['service','inspect',request['serviceName']])[0]
    env=gateway.get('Spec',{}).get('TaskTemplate',{}).get('ContainerSpec',{}).get('Env',[])
    if not isinstance(env,list):raise QuiesceError('owner gateway environment unavailable')
    entries={}
    for item in env:
        if not isinstance(item,str) or '=' not in item:raise QuiesceError('owner gateway environment invalid')
        key,value=item.split('=',1)
        if key in entries:raise QuiesceError('duplicate owner gateway environment')
        entries[key]=value
    if (entries.get('OPENCLAW_TENANT_ID')!=request['tenantId']
            or entries.get('OPENCLAW_TENANT_SUBJECT','').lower()!=request['subject']
            or entries.get('OPENCLAW_TENANT_AUTHENTIK_UID','').lower()!=request['authentikUid']
            or entries.get('OPENCLAW_LANCEDB_ENABLED')!='1'
            or entries.get('OPENCLAW_LANCEDB_EMBEDDING_MODEL')!=source['modelId']
            or entries.get('OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS')!=str(source['dimensions'])
            or entries.get('OPENCLAW_LANCEDB_DB_PATH')!=f"/home/ai/.openclaw/memory/{copy['sourcePath']}"):
        raise QuiesceError('observed owner embedding runtime differs from attested source')
    ready_records=embedding_relay.validate_ready(ready,profile,candidate['activeGeneration'])
    source_instances=[row['instance'] for row in ready_records if row['role']=='embedding'
                      and row['serviceId']==source['serviceId'] and row['taskId']==source['taskId']]
    if len(source_instances)!=1:raise QuiesceError('attested embedding source placement is ambiguous')
    expected_node=profile['instances'][source_instances[0]]['node']
    # A still-valid signed relay alone is not proof that either task remains
    # running. Recheck both exact service and task IDs using the local manager.
    for row in (source,target):
        services=r.docker_json(docker,['service','inspect',row['serviceId']])
        tasks=r.docker_json(docker,['inspect','--type','task',row['taskId']])
        if (not isinstance(services,list) or len(services)!=1 or services[0].get('ID')!=row['serviceId']
                or services[0].get('Spec',{}).get('Name')!=f"{settings['topology']['stack']}_{row['routeService']}"
                or services[0].get('Spec',{}).get('TaskTemplate',{}).get('ContainerSpec',{}).get('Image')!=row['runtimeImageId']
                or not isinstance(tasks,list) or len(tasks)!=1 or tasks[0].get('ID')!=row['taskId']
                or tasks[0].get('ServiceID')!=row['serviceId'] or tasks[0].get('DesiredState')!='running'
                or tasks[0].get('Status',{}).get('State')!='running'
                or tasks[0].get('Spec',{}).get('ContainerSpec',{}).get('Image')!=row['runtimeImageId']
                or not re.fullmatch(r'[a-z0-9]{25}',str(tasks[0].get('NodeID','')))):
            raise QuiesceError('attested embedding task is no longer running')
        node=r.docker_json(docker,['node','inspect',tasks[0]['NodeID']])
        if (not isinstance(node,list) or len(node)!=1 or node[0].get('ID')!=tasks[0]['NodeID']
                or node[0].get('Description',{}).get('Hostname')!=expected_node):
            raise QuiesceError('attested embedding task moved outside its installation node')
    if candidate['expiresAt']<=int(time.time()):raise QuiesceError('candidate lease expired')
    if private_json(marker)[1]!=marker_raw:raise QuiesceError('owner marker changed during binding')
    verify_job_backup(copy,request,data_root)
    return {'version':1,'issuer':request['issuer'],'subject':request['subject'],'tenantHash':request['tenantId'],
            'sourceGeneration':source['generation'],'sourceModel':source['modelId'],
            'sourceDimensions':source['dimensions'],'sourceModelSha256':source['modelSha256'],
            'sourceRuntimeImageId':source['runtimeImageId'],'sourceBackupSha256':copy['sha256'],
            'sourceIndexTreeSha256':copy['sourceIndexTreeSha256'],
            'targetGeneration':target['generation'],'targetModel':target['modelId'],
            'targetRouteModel':target['temporaryModelId'],'targetDimensions':target['dimensions'],
            'modelSha256':target['modelSha256'],'runtimeImageId':target['runtimeImageId'],
            'memorySchema':target['memorySchema'],'sourcePath':copy['sourcePath'],
            'targetPath':'lancedb-'+target['generation'][:16]}


def worker_command(settings: dict, request: dict, copy: dict, *, node_id: str, token_secret: str,
                   binding_secret: str, script_config: str, plugin_version: str,
                   source_path: str, target_model: str, target_dimensions: int, nonce: str) -> list[str]:
    """Render a candidate job only; caller must attest image, routes and secrets.

    The public CLI remains disabled: rendering is not permission to start a
    job and this helper never creates a Docker resource.
    """
    tid=request.get('tenantId','');generation=request.get('targetGeneration','')
    if (not re.fullmatch(r'[0-9a-f]{24}',tid) or not re.fullmatch(r'[0-9a-f]{64}',generation)
            or not re.fullmatch(r'[a-z0-9]{25}',node_id)
            or not re.fullmatch(rf'ai-oc-migrate-{tid}-[0-9a-f]{{16}}',token_secret)
            or not re.fullmatch(rf'ai-oc-embed-binding-{tid}-[0-9a-f]{{16}}',binding_secret)
            or not re.fullmatch(r'ai-oc-embed-script-[0-9a-f]{16}',script_config)
            or not re.fullmatch(r'[0-9a-f]{64}',nonce)
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',plugin_version)
            or not re.fullmatch(r'[a-zA-Z0-9_.-]+',source_path) or source_path in ('.','..')
            or target_model!=f'migration/embedding-{generation[:24]}'
            or type(target_dimensions) is not int or not 1<=target_dimensions<=65536):
        raise QuiesceError('invalid owner worker binding')
    data_root=r.absolute_path(settings['storage']['dataRoot'],'storage.dataRoot')
    verify_job_backup(copy,request,data_root)
    if source_path != copy['sourcePath']:
        raise QuiesceError('worker source path does not match verified backup')
    image=settings['gateway']['imageId']
    if not isinstance(image,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}',image):
        raise QuiesceError('invalid pinned owner worker image')
    owner=data_root/f'tenant-{tid}'/'gateway'/'.openclaw'
    memory=owner/'memory';packages=owner/'npm';backup=Path(copy['path'])
    # Commas have special meaning in Docker --mount syntax.
    if any(',' in str(value) or '\n' in str(value) for value in (memory,packages,backup)):
        raise QuiesceError('unsupported mount path')
    name=f'ai-oc-embed-{tid}-{generation[:12]}'
    return ['docker','service','create','--name',name,'--detach=true','--mode','replicated-job','--replicas','1',
            '--restart-condition','none','--constraint',f'node.id=={node_id}','--no-resolve-image',
            '--user','10000:20000','--read-only','--cap-drop','ALL','--no-healthcheck','--network',f'ai-om-{tid}',
            '--mount',f'type=bind,source={memory},destination=/memory',
            '--mount',f'type=bind,source={packages},destination=/packages,readonly',
            '--mount',f'type=bind,source={backup},destination=/run/ai-stand/source-backup.tar,readonly',
            '--mount','type=tmpfs,destination=/tmp,tmpfs-size=67108864,tmpfs-mode=1777',
            '--config',f'source={script_config},target=/run/configs/lancedb-migrate.mjs,mode=0444',
            '--secret',f'source={token_secret},target=agentgateway-token,uid=10000,gid=20000,mode=0400',
            '--secret',f'source={binding_secret},target=ai-stand-owner-binding,uid=10000,gid=20000,mode=0400',
            '--label',f'ai-stand.embedding-owner={tid}','--label',f'ai-stand.embedding-generation={generation}',
            '--label',f'ai-stand.embedding-nonce={nonce}','--label','ai-stand.embedding-purpose=worker',
            '--entrypoint','node',image,'/run/configs/lancedb-migrate.mjs','migrate',
            '--packages','/packages','--plugin-version',plugin_version,'--memory-root','/memory',
            '--source-path',source_path,'--target-path',f'lancedb-{generation[:16]}','--generation',generation,
            '--backend-url','http://agentgateway:4000/v1','--token-file','/run/secrets/agentgateway-token',
            '--model',target_model,'--dimensions',str(target_dimensions),
            '--owner-binding','/run/secrets/ai-stand-owner-binding']


def create_binding_and_script(docker: str, settings: dict, request: dict, binding: dict) -> tuple[dict,dict]:
    """Create immutable Swarm inputs from a verified binding, never log contents."""
    tid=request['tenantId'];generation=request['targetGeneration']
    if (binding.get('tenantHash')!=tid or binding.get('targetGeneration')!=generation
            or binding.get('sourceGeneration')!=request.get('sourceGeneration')):
        raise QuiesceError('owner binding differs from marker')
    raw=json.dumps(binding,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
    binding_sha=hashlib.sha256(raw).hexdigest()
    secret_name=f'ai-oc-embed-binding-{tid}-{binding_sha[:16]}'
    script=Path(__file__).with_name('lancedb-migrate.mjs')
    script_bytes=script.read_bytes();script_sha=hashlib.sha256(script_bytes).hexdigest()
    if settings.get('embeddingWorkerScriptSha256')!=script_sha:
        raise QuiesceError('worker script is not pinned in protected settings')
    config_name='ai-oc-embed-script-'+script_sha[:16]
    def create(kind: str, name: str, payload: bytes, labels: list[str]) -> str:
        if r.docker_exists(docker,kind,name):
            raise QuiesceError('immutable job input already exists; recovery is required')
        try:
            result=subprocess.run([docker,kind,'create',*labels,name,'-'],input=payload,
                                  stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True)
        except (OSError,subprocess.CalledProcessError,subprocess.TimeoutExpired):
            raise QuiesceError('could not create immutable job input') from None
        identifier=result.stdout.decode('ascii','strict').strip()
        if not re.fullmatch(r'[a-z0-9]{25}',identifier):raise QuiesceError('invalid immutable job input ID')
        return identifier
    secret_id=create('secret',secret_name,raw,['--label',f'ai-stand.embedding-owner={tid}',
                     '--label',f'ai-stand.embedding-generation={generation}'])
    # Config may already be in use by another tenant. Reuse it only after
    # re-reading and comparing the exact immutable bytes.
    if r.docker_exists(docker,'config',config_name):
        values=r.docker_json(docker,['config','inspect',config_name])
        try:
            config_id=values[0]['ID'];existing=base64.b64decode(values[0]['Spec']['Data'],validate=True)
        except (KeyError,IndexError,TypeError,ValueError):raise QuiesceError('invalid existing worker config') from None
        if not re.fullmatch(r'[a-z0-9]{25}',str(config_id)) or hashlib.sha256(existing).hexdigest()!=script_sha:
            raise QuiesceError('existing worker config content differs')
    else:
        config_id=create('config',config_name,script_bytes,[])
    return ({'name':secret_name,'id':secret_id,'sha256':binding_sha},
            {'name':config_name,'id':config_id,'sha256':script_sha})


def verifier_command(settings: dict, request: dict, *, node_id: str, binding_secret: str,
                     verifier_image_id: str, plugin_version: str, source_path: str, nonce: str) -> list[str]:
    """Render an independent verifier; caller must attest its private network."""
    tid=request.get('tenantId','');generation=request.get('targetGeneration','')
    if (not re.fullmatch(r'[0-9a-f]{24}',tid) or not re.fullmatch(r'[0-9a-f]{64}',generation)
            or not re.fullmatch(r'[a-z0-9]{25}',node_id) or not re.fullmatch(r'[0-9a-f]{64}',nonce)
            or not re.fullmatch(rf'ai-oc-embed-binding-{tid}-[0-9a-f]{{16}}',binding_secret)
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',plugin_version)
            or not re.fullmatch(r'[a-zA-Z0-9_.-]+',source_path) or source_path in ('.','..')):
        raise QuiesceError('invalid owner verifier binding')
    root=r.absolute_path(settings['storage']['dataRoot'],'storage.dataRoot')
    image=verifier_image_id
    if not isinstance(image,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}',image):
        raise QuiesceError('invalid pinned verifier image')
    owner=root/f'tenant-{tid}'/'gateway'/'.openclaw';memory=owner/'memory'
    if ',' in str(memory) or '\n' in str(memory):
        raise QuiesceError('unsupported verifier mount path')
    name=f'ai-oc-embed-verify-{tid}-{generation[:12]}'
    return ['docker','service','create','--name',name,'--detach=true','--mode','replicated-job','--replicas','1',
            '--restart-condition','none','--constraint',f'node.id=={node_id}','--no-resolve-image',
            '--user','10000:20000','--read-only','--cap-drop','ALL','--no-healthcheck','--network',f'ai-ov-{tid}',
            '--mount',f'type=bind,source={memory},destination=/memory,readonly',
            '--mount','type=tmpfs,destination=/tmp,tmpfs-size=67108864,tmpfs-mode=1777',
            '--secret',f'source={binding_secret},target=ai-stand-owner-binding,uid=10000,gid=20000,mode=0400',
            '--label',f'ai-stand.embedding-owner={tid}','--label',f'ai-stand.embedding-generation={generation}',
            '--label',f'ai-stand.embedding-nonce={nonce}','--label','ai-stand.embedding-purpose=verifier',
            '--entrypoint','node',image,'/opt/ai-stand-verifier/lancedb-verify.mjs',source_path,
            f'lancedb-{generation[:16]}',generation,plugin_version,nonce]


def verify_empty_verifier_network(docker: str, request: dict) -> None:
    tid=request.get('tenantId','')
    if not re.fullmatch(r'[0-9a-f]{24}',tid):raise QuiesceError('invalid verifier owner')
    result=r.docker_json(docker,['network','inspect',f'ai-ov-{tid}'])
    if not isinstance(result,list) or len(result)!=1:raise QuiesceError('invalid verifier network')
    network=result[0]
    if (network.get('Name')!=f'ai-ov-{tid}' or network.get('Driver')!='overlay'
            or network.get('Scope')!='swarm' or network.get('Internal') is not True
            or network.get('Attachable') is not False
            or (network.get('Options') or {}).get('encrypted') not in ('','true')
            or network.get('Labels',{}).get('ai-stand.embedding-owner')!=tid
            or bool(network.get('Containers'))):
        raise QuiesceError('verifier network is not isolated and empty')


def attest_job(docker: str, request: dict, *, purpose: str, service_id: str, task_id: str, node_id: str,
               image_id: str, nonce: str, expected_args: list[str], expected_mounts: list[tuple],
               network_id: str, expected_secrets: dict[str,str], expected_configs: dict[str,tuple[str,str]]) -> dict:
    """Check an actual completed Swarm job and return only its redacted proof.

    Expected mounts, secret IDs and script SHA values must be derived by the
    root-controlled orchestrator from its validated owner binding. This helper
    is not a standalone authorization or a job launcher.
    """
    tid=request.get('tenantId','');generation=request.get('targetGeneration','')
    if (purpose not in ('worker','verifier') or not re.fullmatch(r'[0-9a-f]{24}',tid)
            or not re.fullmatch(r'[0-9a-f]{64}',generation) or not re.fullmatch(r'[0-9a-f]{64}',nonce)
            or any(not re.fullmatch(r'[a-z0-9]{25}',value or '') for value in (service_id,task_id,node_id,network_id))
            or not re.fullmatch(r'sha256:[0-9a-f]{64}',image_id)):
        raise QuiesceError('invalid job attestation binding')
    service=r.docker_json(docker,['service','inspect',service_id])
    task=r.docker_json(docker,['inspect','--type','task',task_id])
    if not isinstance(service,list) or len(service)!=1 or not isinstance(task,list) or len(task)!=1:
        raise QuiesceError('job inventory is ambiguous')
    service,task=service[0],task[0];spec=service.get('Spec',{});template=spec.get('TaskTemplate',{})
    container=template.get('ContainerSpec',{});labels=spec.get('Labels',{})
    name=(f'ai-oc-embed-{tid}-{generation[:12]}' if purpose=='worker'
          else f'ai-oc-embed-verify-{tid}-{generation[:12]}')
    expected_labels={'ai-stand.embedding-owner':tid,'ai-stand.embedding-generation':generation,
                     'ai-stand.embedding-nonce':nonce,'ai-stand.embedding-purpose':purpose}
    mode=spec.get('Mode',{}).get('ReplicatedJob',{})
    allowed_container_fields={'Image','Command','Args','User','Init','ReadOnly','Mounts','StopGracePeriod',
                              'Healthcheck','DNSConfig','Secrets','Configs','Isolation','CapabilityDrop'}
    if (service.get('ID')!=service_id or spec.get('Name')!=name
            or any(labels.get(key)!=value for key,value in expected_labels.items())
            or mode.get('MaxConcurrent')!=1 or mode.get('TotalCompletions')!=1
            or set(container)-allowed_container_fields or container.get('Init') not in (None,False)
            or container.get('DNSConfig') not in (None,{}) or container.get('Isolation') not in (None,'default')
            or (container.get('Healthcheck') or {}).get('Test') not in (None,['NONE'])
            or container.get('Image')!=image_id or container.get('User')!='10000:20000'
            or container.get('ReadOnly') is not True or set(container.get('CapabilityDrop') or []) not in ({'ALL'},{'CAP_ALL'})
            or container.get('CapabilityAdd') or container.get('Command')!=['node']
            or container.get('Args')!=expected_args or container.get('Env')
            or template.get('Placement',{}).get('Constraints')!=[f'node.id=={node_id}']
            or template.get('RestartPolicy',{}).get('Condition')!='none'
            or (spec.get('EndpointSpec') or {}).get('Ports')):
        raise QuiesceError('job service specification differs')
    mounts={(item.get('Type'),item.get('Source',''),item.get('Target'),bool(item.get('ReadOnly',False)))
            for item in container.get('Mounts',[])}
    if mounts!=set(expected_mounts) or len(container.get('Mounts',[]))!=len(expected_mounts):
        raise QuiesceError('job mounts differ')
    secrets=container.get('Secrets') or []
    configs=container.get('Configs') or []
    if ({item.get('SecretID') for item in secrets}!=set(expected_secrets) or len(secrets)!=len(expected_secrets)
            or {item.get('ConfigID') for item in configs}!=set(expected_configs) or len(configs)!=len(expected_configs)
            or {item.get('Target') for item in template.get('Networks',[])}!={network_id}):
        raise QuiesceError('job secret, config or network identity differs')
    network=r.docker_json(docker,['network','inspect',network_id])
    if not isinstance(network,list) or len(network)!=1 or network[0].get('Id')!=network_id:
        raise QuiesceError('job network inventory differs')
    network=network[0]
    if purpose=='verifier':
        if (network.get('Name')!=f'ai-ov-{tid}' or network.get('Driver')!='overlay'
                or network.get('Scope')!='swarm' or network.get('Internal') is not True
                or network.get('Attachable') is not False
                or (network.get('Options') or {}).get('encrypted') not in ('','true')
                or network.get('Labels',{}).get('ai-stand.embedding-owner')!=tid):
            raise QuiesceError('verifier network is not owner-isolated')
    elif (network.get('Name')!=f'ai-om-{tid}' or network.get('Driver')!='overlay'
          or network.get('Scope')!='swarm' or network.get('Attachable') is not False
          or network.get('Labels',{}).get('ai-stand.openclaw-tenant-id')!=tid
          or network.get('Labels',{}).get('ai-stand.openclaw-network-purpose')!='model'):
        raise QuiesceError('worker model network differs')
    for secret in secrets:
        file=secret.get('File') or {}; expected_name=expected_secrets.get(secret.get('SecretID'))
        if (file.get('Name')!=expected_name or str(file.get('UID'))!='10000' or str(file.get('GID'))!='20000'
                or file.get('Mode')!=0o400):raise QuiesceError('job secret mount differs')
    for config_entry in configs:
        file=config_entry.get('File') or {}; expected_file,_sha=expected_configs[config_entry['ConfigID']]
        if file.get('Name')!=expected_file or file.get('Mode')!=0o444:
            raise QuiesceError('job config mount differs')
    for config_id,(_expected_file,expected_sha) in expected_configs.items():
        config=r.docker_json(docker,['config','inspect',config_id])
        try:
            data=base64.b64decode(config[0]['Spec']['Data'],validate=True)
        except (ValueError,KeyError,IndexError,TypeError):
            raise QuiesceError('job script config is invalid') from None
        if hashlib.sha256(data).hexdigest()!=expected_sha:
            raise QuiesceError('job script config hash differs')
    if (task.get('ID')!=task_id or task.get('ServiceID')!=service_id or task.get('NodeID')!=node_id
            or task.get('Status',{}).get('State')!='complete'):
        raise QuiesceError('job task did not complete on the pinned node')
    container_id=task.get('Status',{}).get('ContainerStatus',{}).get('ContainerID','')
    if not re.fullmatch(r'[0-9a-f]{64}',container_id):raise QuiesceError('job container identity unavailable')
    inspected=r.docker_json(docker,['container','inspect',container_id])
    if (not isinstance(inspected,list) or len(inspected)!=1 or inspected[0].get('Id')!=container_id
            or inspected[0].get('Image')!=image_id or inspected[0].get('State',{}).get('ExitCode')!=0):
        raise QuiesceError('completed job container differs from image pin')
    try:
        process=subprocess.Popen([docker,'service','logs','--raw','--no-trunc',service_id],
                                 stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        assert process.stdout is not None
        output=bytearray();deadline=time.monotonic()+30
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout,selectors.EVENT_READ)
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0:raise QuiesceError('job proof log timeout')
                events=selector.select(remaining)
                if not events:raise QuiesceError('job proof log timeout')
                chunk=os.read(process.stdout.fileno(),min(8192,65537-len(output)))
                if not chunk:break
                output.extend(chunk)
                if len(output)>65536:raise QuiesceError('job proof output exceeds limit')
        if process.wait(timeout=max(0.1,deadline-time.monotonic()))!=0:
            raise QuiesceError('job proof logs unavailable')
    except (OSError,subprocess.TimeoutExpired):
        raise QuiesceError('job proof logs unavailable') from None
    finally:
        if 'process' in locals() and process.poll() is None:
            process.kill();process.wait()
        if 'process' in locals() and process.stdout is not None:
            process.stdout.close()
    prefix=(b'AI_STAND_MODEL_MIGRATION_RECEIPT=' if purpose=='worker' else b'AI_STAND_LANCEDB_VERIFIED=')
    lines=[line for line in bytes(output).splitlines() if line.startswith(prefix)]
    if len(lines)!=1:raise QuiesceError('job proof output is missing or ambiguous')
    try:proof=json.loads(lines[0][len(prefix):])
    except (ValueError,UnicodeError):raise QuiesceError('job proof output is invalid') from None
    if not isinstance(proof,dict):raise QuiesceError('job proof output is invalid')
    return proof


def compare_job_proofs(request: dict, binding: dict, worker: dict, verifier: dict, nonce: str) -> dict:
    """Compare the outputs of already-attested worker and immutable verifier jobs."""
    binding_sha=hashlib.sha256(json.dumps(binding,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    worker_fields={'state','generation','model','rows','dimensions','source','target','metadataSha256',
                   'tenantHash','sourceGeneration','ownerBindingSha256'}
    verifier_fields={'version','tenantHash','generation','nonce','sourceGeneration','ownerBindingSha256',
                     'metadataSha256','rows','dimensions'}
    if (not isinstance(worker,dict) or set(worker)!=worker_fields or not isinstance(verifier,dict)
            or set(verifier)!=verifier_fields or verifier.get('version')!=1 or worker.get('state')!='complete'
            or worker.get('tenantHash')!=request.get('tenantId') or verifier.get('tenantHash')!=request.get('tenantId')
            or worker.get('generation')!=request.get('targetGeneration')
            or verifier.get('generation')!=request.get('targetGeneration') or verifier.get('nonce')!=nonce
            or worker.get('sourceGeneration')!=request.get('sourceGeneration')
            or verifier.get('sourceGeneration')!=request.get('sourceGeneration')
            or worker.get('ownerBindingSha256')!=binding_sha or verifier.get('ownerBindingSha256')!=binding_sha
            or worker.get('model')!=binding.get('targetRouteModel') or worker.get('source')!=binding.get('sourcePath')
            or worker.get('target')!=binding.get('targetPath') or worker.get('dimensions')!=binding.get('targetDimensions')
            or verifier.get('dimensions')!=binding.get('targetDimensions')
            or type(worker.get('rows')) is not int or not 0<=worker['rows']<=100000
            or verifier.get('rows')!=worker['rows'] or verifier.get('metadataSha256')!=worker.get('metadataSha256')
            or not isinstance(worker.get('metadataSha256'),str) or not re.fullmatch(r'[0-9a-f]{64}',worker['metadataSha256'])):
        raise QuiesceError('owner worker and verifier proofs differ')
    return {'ownerBindingSha256':binding_sha,'metadataSha256':worker['metadataSha256'],
            'rows':worker['rows'],'dimensions':worker['dimensions']}


def produce_owner_receipt(docker: str, settings: dict, request: dict, copy: dict,
                          candidate: dict, ready: dict, profile: dict, *, node_id: str, nonce: str,
                          worker_service_id: str, worker_task_id: str, verifier_service_id: str,
                          verifier_task_id: str, token_secret: str, binding_secret: str,
                          script_config: str, plugin_version: str) -> Path:
    """Produce a private receipt only after both actual Swarm jobs attest.

    The public CLI intentionally does not expose this operation until a
    coordinator controls creation, nonce, model-access leases and rollback.
    """
    data_root=r.absolute_path(settings['storage']['dataRoot'],'storage.dataRoot')
    verifier_image=settings.get('embeddingVerifierImageId')
    if not isinstance(verifier_image,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}',verifier_image):
        raise QuiesceError('root-only immutable verifier image pin is absent')
    binding=owner_binding(docker,settings,request,copy,candidate,ready,profile)
    binding_sha=hashlib.sha256(json.dumps(binding,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    if binding_secret!=f"ai-oc-embed-binding-{request['tenantId']}-{binding_sha[:16]}":
        raise QuiesceError('binding secret name differs from attested owner binding')
    worker_cmd=worker_command(settings,request,copy,node_id=node_id,token_secret=token_secret,
                              binding_secret=binding_secret,script_config=script_config,plugin_version=plugin_version,
                              source_path=binding['sourcePath'],target_model=binding['targetRouteModel'],
                              target_dimensions=binding['targetDimensions'],nonce=nonce)
    verifier_cmd=verifier_command(settings,request,node_id=node_id,binding_secret=binding_secret,
                                  verifier_image_id=verifier_image,plugin_version=plugin_version,
                                  source_path=binding['sourcePath'],nonce=nonce)
    def secret_id(name: str, labels: dict) -> str:
        values=r.docker_json(docker,['secret','inspect',name])
        if not isinstance(values,list) or len(values)!=1:raise QuiesceError('owner secret is unavailable')
        value=values[0]; spec=value.get('Spec',{})
        if (spec.get('Name')!=name or not re.fullmatch(r'[a-z0-9]{25}',str(value.get('ID','')))
                or any((spec.get('Labels') or {}).get(k)!=v for k,v in labels.items())):
            raise QuiesceError('owner secret identity differs')
        return value['ID']
    tid=request['tenantId'];generation=request['targetGeneration']
    token_id=secret_id(token_secret,{'ai-stand.migration-owner':tid,'ai-stand.migration-generation':generation})
    binding_id=secret_id(binding_secret,{'ai-stand.embedding-owner':tid,'ai-stand.embedding-generation':generation})
    config=r.docker_json(docker,['config','inspect',script_config])
    if not isinstance(config,list) or len(config)!=1 or config[0].get('Spec',{}).get('Name')!=script_config:
        raise QuiesceError('worker script config is unavailable')
    config_id=config[0].get('ID','');script=Path(__file__).with_name('lancedb-migrate.mjs')
    script_sha=hashlib.sha256(script.read_bytes()).hexdigest()
    if (settings.get('embeddingWorkerScriptSha256')!=script_sha
            or script_config!='ai-oc-embed-script-'+script_sha[:16] or not re.fullmatch(r'[a-z0-9]{25}',config_id)):
        raise QuiesceError('worker script pin differs from current approved source')
    def network_id(name: str) -> str:
        values=r.docker_json(docker,['network','inspect',name])
        if not isinstance(values,list) or len(values)!=1 or not re.fullmatch(r'[a-z0-9]{25}',str(values[0].get('Id',''))):
            raise QuiesceError('owner job network unavailable')
        return values[0]['Id']
    worker_net=network_id(f'ai-om-{tid}'); verifier_net=network_id(f'ai-ov-{tid}')
    owner=data_root/f'tenant-{tid}'/'gateway'/'.openclaw';memory=str(owner/'memory');packages=str(owner/'npm')
    worker_mounts=[('bind',memory,'/memory',False),('bind',packages,'/packages',True),
                   ('bind',copy['path'],'/run/ai-stand/source-backup.tar',True),('tmpfs','','/tmp',False)]
    verifier_mounts=[('bind',memory,'/memory',True),('tmpfs','','/tmp',False)]
    worker_image=settings['gateway']['imageId']
    worker=attest_job(docker,request,purpose='worker',service_id=worker_service_id,task_id=worker_task_id,
                      node_id=node_id,image_id=worker_image,nonce=nonce,
                      expected_args=worker_cmd[worker_cmd.index(worker_image)+1:],expected_mounts=worker_mounts,
                      network_id=worker_net,expected_secrets={token_id:'agentgateway-token',binding_id:'ai-stand-owner-binding'},
                      expected_configs={config_id:('/run/configs/lancedb-migrate.mjs',script_sha)})
    verifier=attest_job(docker,request,purpose='verifier',service_id=verifier_service_id,task_id=verifier_task_id,
                        node_id=node_id,image_id=verifier_image,nonce=nonce,
                        expected_args=verifier_cmd[verifier_cmd.index(verifier_image)+1:],expected_mounts=verifier_mounts,
                        network_id=verifier_net,expected_secrets={binding_id:'ai-stand-owner-binding'},expected_configs={})
    proof=compare_job_proofs(request,binding,worker,verifier,nonce)
    if not source_index_matches(copy['sourceIndexTreeSha256'],
                                source_index_digest(data_root,request,binding['sourcePath'])):
        raise QuiesceError('owner source index changed after its backup')
    if owner_binding(docker,settings,request,copy,candidate,ready,profile)!=binding:
        raise QuiesceError('owner or candidate changed while verifying jobs')
    receipt={'version':1,'tenantId':tid,'issuer':request['issuer'],'subject':request['subject'],
             'gatewayServiceId':request['serviceId'],'sourceGeneration':binding['sourceGeneration'],
             'targetGeneration':binding['targetGeneration'],'sourcePath':binding['sourcePath'],
             'targetPath':binding['targetPath'],'backupSha256':copy['sha256'],
             'sourceIndexTreeSha256':copy['sourceIndexTreeSha256'],**proof,
             'jobServiceId':worker_service_id,'jobTaskId':worker_task_id,'jobImageId':worker_image,
             'verifierServiceId':verifier_service_id,'verifierTaskId':verifier_task_id,
             'verifierImageId':verifier_image,'nonce':nonce,
             'candidateServiceId':candidate['candidate']['serviceId'],'candidateTaskId':candidate['candidate']['taskId'],
             'completedAt':int(time.time())}
    root=data_root.parent/'ai-stand-data'/'openclaw-tenants'/'embedding-receipts'
    r.ensure_root_directory(root,mode=0o700)
    info=root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o077:
        raise QuiesceError('unsafe owner receipt directory')
    path=root/f'{tid}-{generation}.json'
    try:
        previous,_raw=private_json(path)
    except FileNotFoundError:
        previous=None
    if previous is not None:
        if {k:v for k,v in previous.items() if k!='completedAt'}!={k:v for k,v in receipt.items() if k!='completedAt'}:
            raise QuiesceError('existing owner receipt differs')
        return path
    # Publish without overwriting an unknown receipt even if another process
    # races this one. A crash may leave an orphaned private temporary file.
    fd,temp=tempfile.mkstemp(prefix='.owner-receipt-',dir=root)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write((json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n').encode());stream.flush();os.fsync(stream.fileno())
        os.link(temp,path,follow_symlinks=False)
        directory_fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(directory_fd)
        finally:os.close(directory_fd)
    finally:
        try:os.unlink(temp)
        except FileNotFoundError:pass
    return path


def plan_target_runtime_phase(request: dict, receipt: dict, receipt_sha256: str, candidate: dict,
                              credential: dict, permissions: dict, migrations: dict, *, now: int) -> dict:
    """Validate candidate runtime binding; this never enables a Gateway.

    Inputs must already be read from protected files and independently
    validated by their native candidate/authorizer validators. A coordinator
    must also recheck live service/task IDs, source tree, Secret ID and the
    owner's closed ingress before using the returned plan.
    """
    fields={'version','tenantId','issuer','subject','gatewayServiceId','sourceGeneration','targetGeneration',
            'sourcePath','targetPath','backupSha256','sourceIndexTreeSha256','ownerBindingSha256','metadataSha256',
            'rows','dimensions','jobServiceId','jobTaskId','jobImageId','verifierServiceId','verifierTaskId',
            'verifierImageId','nonce','candidateServiceId','candidateTaskId','completedAt'}
    credential_fields={'version','tenantId','secretName','secretId','tokenSha256','sourceGeneration',
                       'targetGeneration','model','expiresAt','ownerReceiptSha256'}
    tid=request.get('tenantId','');gen=request.get('targetGeneration','')
    token_record=(migrations.get('tokens') or {}).get(credential.get('tokenSha256')) if isinstance(migrations,dict) and isinstance(credential,dict) else None
    if (not isinstance(receipt,dict) or set(receipt)!=fields or receipt.get('version')!=1
            or not isinstance(credential,dict) or set(credential)!=credential_fields or credential.get('version')!=1
            or not isinstance(receipt_sha256,str) or not re.fullmatch(r'[0-9a-f]{64}',receipt_sha256)
            or receipt.get('tenantId')!=tid or receipt.get('issuer')!=request.get('issuer')
            or receipt.get('subject')!=request.get('subject') or receipt.get('gatewayServiceId')!=request.get('serviceId')
            or receipt.get('sourceGeneration')!=request.get('sourceGeneration') or receipt.get('targetGeneration')!=gen
            or credential.get('tenantId')!=tid or credential.get('ownerReceiptSha256')!=receipt_sha256
            or credential.get('sourceGeneration')!=request.get('sourceGeneration') or credential.get('targetGeneration')!=gen
            or not isinstance(candidate,dict) or not isinstance(candidate.get('candidate'),dict)
            or not isinstance(candidate.get('source'),dict) or candidate['source'].get('generation')!=request.get('sourceGeneration')
            or candidate['candidate'].get('generation')!=gen
            or receipt.get('candidateServiceId')!=candidate['candidate'].get('serviceId')
            or receipt.get('candidateTaskId')!=candidate['candidate'].get('taskId')
            or receipt.get('dimensions')!=candidate['candidate'].get('dimensions')
            or receipt.get('targetPath')!='lancedb-'+str(gen)[:16]
            or credential.get('model')!=candidate['candidate'].get('temporaryModelId')
            or credential.get('model')!='migration/embedding-'+str(gen)[:24]
            or not isinstance(credential.get('tokenSha256'),str)
            or not re.fullmatch(r'[0-9a-f]{64}',credential['tokenSha256'])
            or credential.get('secretName')!=f"ai-oc-embed-runtime-{tid}-{credential['tokenSha256'][:16]}"
            or not isinstance(credential.get('secretId'),str) or not re.fullmatch(r'[a-z0-9]{25}',credential['secretId'])
            or type(credential.get('expiresAt')) is not int or type(candidate.get('expiresAt')) is not int
            or type(permissions.get('expiresAt')) is not int or type(migrations.get('expiresAt')) is not int
            or not now<credential['expiresAt']<=min(candidate['expiresAt'],permissions['expiresAt'],migrations['expiresAt'])
            or permissions.get('issuer')!=request.get('issuer') or tid not in permissions.get('subjects',{})
            or migrations.get('issuer')!=request.get('issuer') or migrations.get('version')!=2
            or not isinstance(token_record,dict)
            or set(token_record)!={'tenant','model','expiresAt'}
            or token_record.get('tenant')!=tid or token_record.get('model')!=credential['model']
            or type(token_record.get('expiresAt')) is not int
            or token_record['expiresAt']!=credential['expiresAt'] or token_record['expiresAt']<=now):
        raise QuiesceError('target runtime evidence differs or expired')
    return {'phase':'verify-target','tenantId':tid,'sourceGeneration':request['sourceGeneration'],
            'targetGeneration':gen,'dbPath':'/home/ai/.openclaw/memory/'+receipt['targetPath'],
            'model':credential['model'],'dimensions':receipt['dimensions'],'secretName':credential['secretName'],
            'secretId':credential['secretId'],'expiresAt':credential['expiresAt'],'ownerReceiptSha256':receipt_sha256}


def cleanup_job_copy(docker: str, request: dict, copy: dict, data_root: Path,
                     job_receipt: Path, job_receipt_sha256: str) -> None:
    """Remove only the attested disposable copy after its exact job is gone."""
    tid=request.get('tenantId','');generation=request.get('targetGeneration','')
    record,_=private_json(job_receipt,job_receipt_sha256)
    job_service_id=record.get('serviceId','')
    if (not re.fullmatch(r'[0-9a-f]{24}',tid) or not re.fullmatch(r'[0-9a-f]{64}',generation)
            or not isinstance(job_service_id,str) or not re.fullmatch(r'[a-z0-9]{25}',job_service_id)
            or set(record)!={'version','tenantId','generation','serviceName','serviceId','copyDevice','copyInode','copySha256'}
            or record.get('version')!=1 or record.get('tenantId')!=tid or record.get('generation')!=generation
            or record.get('serviceName')!=f'ai-oc-embed-{tid}-{generation[:12]}'
            or record.get('copyDevice')!=copy.get('device') or record.get('copyInode')!=copy.get('inode')
            or record.get('copySha256')!=copy.get('sha256')):
        raise QuiesceError('invalid job cleanup binding')
    verify_job_backup(copy,request,data_root)
    path=Path(copy['path'])
    directory=_open_directory_chain(path.parent)
    try:
        lock_fd=os.open(f'.{tid}.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600,dir_fd=directory)
        with os.fdopen(lock_fd,'r+b') as lock:
            lock_info=os.fstat(lock.fileno())
            if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid!=0 or lock_info.st_mode & 0o077:
                raise QuiesceError('unsafe owner job lock')
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
            # The future job creator must use this exact owner lock as well.
            name=f'ai-oc-embed-{tid}-{generation[:12]}'
            if r.docker_exists(docker,'service',name):
                raise QuiesceError('owner migration service still exists')
            containers=r.docker_json(docker,['ps','-a','--filter',f'label=com.docker.swarm.service.id={job_service_id}',
                                           '--format','{{.ID}}'],allow_text=True)
            if str(containers).strip():raise QuiesceError('owner migration task containers remain')
            verify_job_backup(copy,request,data_root)
            info=os.stat(path.name,dir_fd=directory,follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or (info.st_dev,info.st_ino)!=(copy['device'],copy['inode'])
                    or info.st_uid!=10000 or info.st_gid!=20000 or stat.S_IMODE(info.st_mode)!=0o400):
                raise QuiesceError('job copy changed before cleanup')
            os.unlink(path.name,dir_fd=directory);os.fsync(directory)
    finally:os.close(directory)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request',type=Path,required=True)
    parser.add_argument('--request-sha256',required=True)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--plan',action='store_true')
    parser.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    if args.plan == args.apply:parser.error('choose --plan or --apply')
    if args.apply:
        print('tenant embedding apply is disabled until source/candidate attestation, dual routes, and recovery are integrated',file=sys.stderr)
        return 1
    try:
        if not re.fullmatch(r'[0-9a-f]{64}',args.request_sha256):raise QuiesceError('invalid request hash')
        request,_=private_json(args.request,args.request_sha256)
        settings=r.read_config(args.config)
        auth=r.Authentik(settings);group_pk,users=auth.group_members(settings.get('group','ai-users'))
        manifest=r.previous_manifest(r.absolute_path(settings['storage']['manifest'],'storage.manifest'))
        validate_request(request,settings,manifest,group_pk,users)
        inspect_service('/usr/bin/docker',request,quiesced=False)
        print(json.dumps({'tenantId':request['tenantId'],'serviceId':request['serviceId'],
                          'state':'blocked_pending_source_candidate_attestation'},sort_keys=True))
        return 0
    except (OSError,ValueError,KeyError,TypeError,QuiesceError,r.ReconcileError):
        print('embedding quiesce plan rejected; no state changed',file=sys.stderr)
        return 1


if __name__=='__main__':sys.exit(main())
