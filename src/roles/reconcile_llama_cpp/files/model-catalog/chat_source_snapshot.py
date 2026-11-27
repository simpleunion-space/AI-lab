#!/usr/bin/env python3
"""Capture node-local chat source preimages before OpenClaw candidate apply."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import time
from urllib.parse import quote


SHA = re.compile(r'^[a-f0-9]{64}$')
ID = re.compile(r'^[a-z0-9]{25}$')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def protected_bytes(path: Path, limit=4 * 1024 * 1024, *, with_metadata=False):
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('chat source snapshot path is unsafe')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, 10000} or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > limit):
            raise ValueError('chat source snapshot input is not protected')
        before = (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(limit + 1)
        after_info = os.fstat(fd)
        after = (after_info.st_ino, after_info.st_size, after_info.st_mtime_ns, after_info.st_ctime_ns)
        if before != after:
            raise ValueError('chat source snapshot input changed during capture')
        if len(data) > limit:
            raise ValueError('chat source snapshot input is too large')
        metadata = {'uid': info.st_uid, 'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode)}
        return (data, metadata) if with_metadata else data
    finally:
        os.close(fd)


def docker(docker_cli, args):
    result = subprocess.run([docker_cli, *args], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=40, check=False)
    if result.returncode:
        raise ValueError('chat source snapshot Docker preflight failed')
    return result.stdout


def capture(candidate, active_bundle, settings, *, storage_root: Path, docker_cli='docker', now=None):
    from chat_transition import transition_key

    if (not isinstance(candidate, dict) or not isinstance(active_bundle, dict)
            or not isinstance(settings, dict) or not storage_root.is_absolute()):
        raise ValueError('chat source snapshot inputs are invalid')
    now = int(__import__('time').time()) if now is None else now
    key = transition_key(candidate)
    tenant_stack = settings.get('topology', {}).get('tenantStack')
    if not isinstance(tenant_stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', tenant_stack):
        raise ValueError('chat source snapshot tenant stack is invalid')
    root = storage_root / 'ai-stand-data' / 'openclaw-tenants' / 'model-catalog' / 'chat-source-snapshots'
    if any(part.is_symlink() for part in (root, *root.parents)):
        raise ValueError('chat source snapshot state path is unsafe')
    snapshot_path = root / f'{key}.json'
    if snapshot_path.exists():
        existing = json.loads(protected_bytes(snapshot_path, 32 * 1024 * 1024))
        if (not isinstance(existing, dict) or existing.get('version') != 1 or existing.get('key') != key
                or existing.get('tenantStack') != tenant_stack
                or existing.get('candidate') != {'activeGeneration': candidate.get('activeGeneration'),
                    'desiredGeneration': candidate.get('desiredGeneration'),
                    'sourceModel': candidate.get('source', {}).get('id'),
                    'destinationModel': candidate.get('candidate', {}).get('id')}):
            raise ValueError('existing chat source snapshot identity differs from candidate')
        digest = hashlib.sha256(canonical(existing)).hexdigest()
        return {'version': 1, 'key': key, **existing['candidate'], 'nodeId': existing['nodeId'],
                'snapshotSha256': digest, 'generatedAt': existing['generatedAt'],
                'fileHashes': {name: value['sha256'] for name, value in sorted(existing['files'].items())},
                'services': [{'serviceId': row['serviceId'], 'name': row['name'], 'version': row['version'],
                              'specSha256': row['specSha256'], 'taskId': row['taskId'],
                              'nodeId': row['nodeId']} for row in existing['services']]}
    # `role` is not part of the inference bundle schema. The single default
    # inference entry is the chat model selected by the active bundle.
    active_defaults = [item.get('id') for item in active_bundle.get('applied', {}).get('inference', [])
                       if isinstance(item, dict) and item.get('default') is True]
    if (candidate.get('activeGeneration') != active_bundle.get('ready', {}).get('generation')
            or len(active_defaults) != 1 or candidate.get('source', {}).get('id') != active_defaults[0]):
        raise ValueError('chat source snapshot does not match current active default')
    storage = settings.get('storage') or {}
    manifest_path = Path(storage.get('manifest', ''))
    permissions_path = Path(storage.get('modelAccessSnapshot', ''))
    route_path = Path(storage.get('routeMap', ''))
    compose_path = Path(storage.get('composeFile', ''))
    if any(not path.is_absolute() for path in (manifest_path, permissions_path, route_path, compose_path)):
        raise ValueError('chat source snapshot control paths are invalid')
    manifest = json.loads(protected_bytes(manifest_path))
    files = {}
    for path in (manifest_path, permissions_path, route_path, compose_path):
        raw, metadata = protected_bytes(path, with_metadata=True)
        files[str(path)] = {'sha256': hashlib.sha256(raw).hexdigest(),
                            'content': __import__('base64').b64encode(raw).decode('ascii'), **metadata}
    data_root = Path(storage.get('dataRoot', ''))
    if not data_root.is_absolute() or not isinstance(manifest.get('tenants'), dict):
        raise ValueError('chat source snapshot tenant inventory is invalid')
    for tenant_id in sorted(manifest['tenants']):
        if not re.fullmatch(r'[a-f0-9]{24}', tenant_id):
            raise ValueError('chat source snapshot tenant identity is invalid')
        gateway_config_path = data_root / f'tenant-{tenant_id}' / 'gateway' / 'openclaw.json'
        try:
            raw, metadata = protected_bytes(gateway_config_path, with_metadata=True)
        except FileNotFoundError:
            files[str(gateway_config_path)] = {'sha256': None, 'content': None,
                                               'uid': None, 'gid': None, 'mode': None}
        else:
            files[str(gateway_config_path)] = {'sha256': hashlib.sha256(raw).hexdigest(),
                                               'content': __import__('base64').b64encode(raw).decode('ascii'), **metadata}

    node_id = docker(docker_cli, ['info', '--format', '{{.Swarm.NodeID}}']).decode('ascii').strip()
    if not ID.fullmatch(node_id):
        raise ValueError('local OpenClaw node identity is unavailable')
    names = docker(docker_cli, ['service', 'ls', '--filter', 'label=ai-stand.openclaw-tenant',
                                '--format', '{{.Name}}']).decode('ascii').splitlines()
    services = []
    for name in sorted(value for value in names if value.startswith(tenant_stack + '_')):
        if not re.fullmatch(r'[a-z][a-z0-9_-]{0,127}', name):
            raise ValueError('chat source snapshot service name is invalid')
        rows = json.loads(docker(docker_cli, ['service', 'inspect', name]))
        if not isinstance(rows, list) or len(rows) != 1 or not ID.fullmatch(str(rows[0].get('ID', ''))):
            raise ValueError('chat source snapshot service identity is ambiguous')
        service = rows[0]
        spec = service.get('Spec')
        version = (service.get('Version') or {}).get('Index')
        if (not isinstance(spec, dict) or type(version) is not int or version <= 0
                or (spec.get('Labels') or {}).get('ai-stand.openclaw-tenant') is None):
            raise ValueError('chat source snapshot service preimage is incomplete')
        task_ids = docker(docker_cli, ['service', 'ps', '--no-trunc', '--quiet', service['ID']]).decode('ascii').split()
        if len(task_ids) != 1 or not ID.fullmatch(task_ids[0]):
            raise ValueError('chat source snapshot task inventory is ambiguous')
        task_rows = json.loads(docker(docker_cli, ['inspect', '--type', 'task', task_ids[0]]))
        if not isinstance(task_rows, list) or len(task_rows) != 1:
            raise ValueError('chat source snapshot task identity is ambiguous')
        task = task_rows[0]
        if (task.get('ID') != task_ids[0] or task.get('ServiceID') != service['ID']
                or task.get('NodeID') != node_id or (task.get('Status') or {}).get('State') != 'running'
                or task.get('DesiredState') != 'running'):
            raise ValueError('chat source snapshot service is not running on the exact local node')
        services.append({'serviceId': service['ID'], 'name': name, 'version': version,
                         'spec': spec, 'specSha256': hashlib.sha256(canonical(spec)).hexdigest(),
                         'taskId': task_ids[0], 'nodeId': node_id})
    snapshot = {'version': 1, 'key': key, 'tenantStack': tenant_stack, 'generatedAt': now,
                'candidate': {'activeGeneration': candidate['activeGeneration'],
                              'desiredGeneration': candidate['desiredGeneration'],
                              'sourceModel': candidate['source']['id'],
                              'destinationModel': candidate['candidate']['id']},
                'nodeId': node_id, 'files': files, 'services': services,
                'activeBundle': active_bundle}
    digest = hashlib.sha256(canonical(snapshot)).hexdigest()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.stat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('chat source snapshot directory must be root-owned 0700')
    from publish_ready import atomic_private_json
    atomic_private_json(snapshot_path, snapshot)
    return {'version': 1, 'key': key, 'activeGeneration': candidate['activeGeneration'],
            'desiredGeneration': candidate['desiredGeneration'], 'sourceModel': candidate['source']['id'],
            'destinationModel': candidate['candidate']['id'], 'nodeId': node_id,
            'snapshotSha256': digest, 'generatedAt': now,
            'fileHashes': {path: value['sha256'] for path, value in sorted(files.items())},
            'services': [{'serviceId': row['serviceId'], 'name': row['name'], 'version': row['version'],
                          'specSha256': row['specSha256'], 'taskId': row['taskId'], 'nodeId': row['nodeId']}
                         for row in services]}


def verify_current_preimage(snapshot_path: Path, candidate: dict, *, docker_cli='docker'):
    """Re-attest the captured preimage under the tenant owner write lock.

    A successful pre-capture alone does not fence writers that ran between the
    capture and reconcile. This comparison must run immediately before the
    first mutation, while the shared owner lock is held.
    """
    from chat_transition import transition_key

    if not isinstance(candidate, dict):
        raise ValueError('chat source snapshot candidate is invalid')
    snapshot = json.loads(protected_bytes(Path(snapshot_path), 32 * 1024 * 1024))
    key = transition_key(candidate)
    identity = {'activeGeneration': candidate.get('activeGeneration'),
                'desiredGeneration': candidate.get('desiredGeneration'),
                'sourceModel': candidate.get('source', {}).get('id'),
                'destinationModel': candidate.get('candidate', {}).get('id')}
    if (not isinstance(snapshot, dict) or snapshot.get('version') != 1 or snapshot.get('key') != key
            or snapshot.get('candidate') != identity or not isinstance(snapshot.get('files'), dict)
            or not isinstance(snapshot.get('services'), list)):
        raise ValueError('chat source preimage is not bound to the current candidate')
    for raw_path, expected in snapshot['files'].items():
        path = Path(raw_path)
        if (isinstance(expected, dict) and expected.get('sha256') is None
                and expected.get('content') is None):
            if path.exists() or path.is_symlink():
                raise ValueError('chat source preimage absence changed before reconcile')
            continue
        if (not isinstance(expected, dict) or set(expected) != {'sha256', 'content', 'uid', 'gid', 'mode'}
                or not SHA.fullmatch(str(expected.get('sha256', '')))):
            raise ValueError('chat source preimage file record is invalid')
        actual = hashlib.sha256(protected_bytes(path)).hexdigest()
        if actual != expected['sha256']:
            raise ValueError('chat source preimage file changed before reconcile')
    expected_services = snapshot['services']
    node_id = docker(docker_cli, ['info', '--format', '{{.Swarm.NodeID}}']).decode('ascii').strip()
    if node_id != snapshot.get('nodeId') or not ID.fullmatch(node_id):
        raise ValueError('chat source node changed before reconcile')
    observed_names = docker(docker_cli, ['service', 'ls', '--filter', 'label=ai-stand.openclaw-tenant',
                                         '--format', '{{.Name}}']).decode('ascii').splitlines()
    expected_names = sorted(row['name'] for row in snapshot['services'])
    tenant_stack = snapshot.get('tenantStack')
    if (not isinstance(tenant_stack, str)
            or sorted(value for value in observed_names if value.startswith(tenant_stack + '_')) != expected_names):
        raise ValueError('chat source service inventory changed after pre-capture')
    for prior in expected_services:
        rows = json.loads(docker(docker_cli, ['service', 'inspect', prior['serviceId']]))
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError('chat source service disappeared or became ambiguous')
        service = rows[0]
        spec = service.get('Spec')
        version = (service.get('Version') or {}).get('Index')
        if (service.get('ID') != prior['serviceId'] or service.get('Spec', {}).get('Name') != prior['name']
                or version != prior['version'] or not isinstance(spec, dict)
                or hashlib.sha256(canonical(spec)).hexdigest() != prior['specSha256']):
            raise ValueError('chat source service changed after pre-capture')
        tasks = docker(docker_cli, ['service', 'ps', '--no-trunc', '--quiet', prior['serviceId']]).decode('ascii').split()
        if tasks != [prior['taskId']]:
            raise ValueError('chat source task changed after pre-capture')
        task_rows = json.loads(docker(docker_cli, ['inspect', '--type', 'task', prior['taskId']]))
        if (not isinstance(task_rows, list) or len(task_rows) != 1
                or task_rows[0].get('ServiceID') != prior['serviceId']
                or task_rows[0].get('NodeID') != node_id
                or (task_rows[0].get('Status') or {}).get('State') != 'running'
                or task_rows[0].get('DesiredState') != 'running'):
            raise ValueError('chat source task is no longer running on its captured node')
    return {'key': key, 'snapshotSha256': hashlib.sha256(canonical(snapshot)).hexdigest(),
            'nodeId': node_id, 'verifiedAt': int(__import__('time').time())}


def capture_postimage(snapshot_path: Path, candidate: dict, *, docker_cli='docker', now=None):
    """Bind exact resulting file/service versions to the accepted source preimage."""
    from chat_transition import transition_key
    from publish_ready import atomic_private_json

    snapshot_path = Path(snapshot_path)
    preimage = json.loads(protected_bytes(snapshot_path, 32 * 1024 * 1024))
    key = transition_key(candidate)
    if preimage.get('key') != key:
        raise ValueError('chat source postimage candidate differs from its preimage')
    node_id = docker(docker_cli, ['info', '--format', '{{.Swarm.NodeID}}']).decode('ascii').strip()
    if node_id != preimage.get('nodeId') or not ID.fullmatch(node_id):
        raise ValueError('chat source postimage node differs from the captured node')
    observed_names = docker(docker_cli, ['service', 'ls', '--filter', 'label=ai-stand.openclaw-tenant',
                                         '--format', '{{.Name}}']).decode('ascii').splitlines()
    expected_names = sorted(row['name'] for row in preimage.get('services', []))
    tenant_stack = preimage.get('tenantStack')
    if (not isinstance(tenant_stack, str)
            or sorted(value for value in observed_names if value.startswith(tenant_stack + '_')) != expected_names):
        raise ValueError('chat source postimage service inventory differs from its preimage')
    files = {}
    for raw_path in sorted(preimage.get('files', {})):
        path = Path(raw_path)
        try:
            raw = protected_bytes(path)
        except FileNotFoundError:
            files[raw_path] = None
        else:
            files[raw_path] = hashlib.sha256(raw).hexdigest()
    services = []
    for prior in preimage.get('services', []):
        rows = json.loads(docker(docker_cli, ['service', 'inspect', prior['serviceId']]))
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError('chat source postimage service is missing or ambiguous')
        service = rows[0]
        spec = service.get('Spec')
        version = (service.get('Version') or {}).get('Index')
        if (service.get('ID') != prior['serviceId'] or not isinstance(spec, dict)
                or type(version) is not int or version <= 0):
            raise ValueError('chat source postimage service identity is incomplete')
        task_ids = docker(docker_cli, ['service', 'ps', '--no-trunc', '--quiet', prior['serviceId']]).decode('ascii').split()
        if len(task_ids) != 1 or not ID.fullmatch(task_ids[0]):
            raise ValueError('chat source postimage task inventory is ambiguous')
        task_rows = json.loads(docker(docker_cli, ['inspect', '--type', 'task', task_ids[0]]))
        if (not isinstance(task_rows, list) or len(task_rows) != 1
                or task_rows[0].get('ID') != task_ids[0]
                or task_rows[0].get('ServiceID') != prior['serviceId']
                or task_rows[0].get('NodeID') != node_id
                or (task_rows[0].get('Status') or {}).get('State') != 'running'
                or task_rows[0].get('DesiredState') != 'running'):
            raise ValueError('chat source postimage task is not running on the captured node')
        services.append({'serviceId': prior['serviceId'], 'name': prior['name'],
                         'version': version, 'specSha256': hashlib.sha256(canonical(spec)).hexdigest(),
                         'taskId': task_ids[0], 'nodeId': node_id})
    generated = int(__import__('time').time()) if now is None else now
    value = {'version': 1, 'key': key, 'tenantStack': preimage['tenantStack'], 'candidate': preimage['candidate'],
             'preimageSha256': hashlib.sha256(canonical(preimage)).hexdigest(),
             'generatedAt': generated, 'nodeId': node_id, 'fileHashes': files,
             'services': services}
    postimage_digest = hashlib.sha256(canonical(value)).hexdigest()
    stored_value = {**value, 'postimageSha256': postimage_digest}
    destination = snapshot_path.with_name(f'{key}.postimage.json')
    if destination.exists() or destination.is_symlink():
        existing = json.loads(protected_bytes(destination, 32 * 1024 * 1024))
        if existing != stored_value:
            raise ValueError('chat source postimage changed after its first attestation')
    else:
        atomic_private_json(destination, stored_value)
    return {'version': 1, 'key': key, **preimage['candidate'],
            'nodeId': node_id, 'preimageSha256': value['preimageSha256'],
            'postimageSha256': postimage_digest,
            'generatedAt': generated, 'fileHashes': files, 'services': services}


class _DockerSocket(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/var/run/docker.sock')


def _engine_api_version(connection_factory=None):
    connection_factory = connection_factory or _DockerSocket
    connection = connection_factory('localhost', timeout=30)
    try:
        connection.request('GET', '/version')
        response = connection.getresponse()
        payload = response.read(65536)
        if response.status != 200 or len(payload) >= 65536:
            raise ValueError('Docker Engine API version metadata is unavailable')
        info = json.loads(payload.decode('utf-8'))
    except (OSError, http.client.HTTPException, ValueError, UnicodeError):
        raise ValueError('Docker Engine API version metadata is unavailable') from None
    finally:
        connection.close()
    if not isinstance(info, dict):
        raise ValueError('Docker Engine API version metadata is invalid')

    def parse(value):
        if not isinstance(value, str) or not re.fullmatch(r'v?\d+\.\d+', value):
            raise ValueError('Docker Engine API version metadata is invalid')
        major, minor = value.removeprefix('v').split('.')
        return int(major), int(minor)

    minimum, maximum = parse(info.get('MinAPIVersion')), parse(info.get('ApiVersion'))
    if minimum > maximum:
        raise ValueError('Docker Engine API version range is invalid')
    override = os.environ.get('AI_STAND_DOCKER_API_VERSION')
    selected = parse(override) if override else maximum
    if not minimum <= selected <= maximum:
        raise ValueError('requested Docker Engine API version is outside daemon support')
    return 'v%d.%d' % selected


def _engine_update_spec(service_id, version, spec):
    api = _engine_api_version()
    connection = _DockerSocket('localhost', timeout=30)
    try:
        connection.request('POST', f'/{api}/services/{quote(service_id, safe="")}/update?version={version}',
                           body=canonical(spec), headers={'Content-Type': 'application/json'})
        response = connection.getresponse()
        response.read(65537)
        if response.status != 200:
            raise ValueError('Docker rejected the exact service Spec version-CAS restore')
    finally:
        connection.close()


def _inspect_service(docker_cli, service_id):
    rows = json.loads(docker(docker_cli, ['service', 'inspect', service_id]))
    if not isinstance(rows, list) or len(rows) != 1 or rows[0].get('ID') != service_id:
        raise ValueError('chat source restore service is missing or ambiguous')
    service = rows[0]
    if not isinstance(service.get('Spec'), dict) or type((service.get('Version') or {}).get('Index')) is not int:
        raise ValueError('chat source restore service state is incomplete')
    return service


def _atomic_restore_file(path: Path, prior: dict, expected_post_hash):
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('chat source restore file path is unsafe')
    try:
        current = protected_bytes(path)
    except FileNotFoundError:
        current_hash = None
    else:
        current_hash = hashlib.sha256(current).hexdigest()
    prior_hash = prior['sha256']
    if current_hash == prior_hash:
        return 'already-restored'
    if current_hash != expected_post_hash:
        raise ValueError('chat source file changed outside the captured postimage')
    if prior_hash is None:
        try:
            latest_hash = hashlib.sha256(protected_bytes(path)).hexdigest()
        except FileNotFoundError:
            latest_hash = None
        if latest_hash != expected_post_hash:
            raise ValueError('chat source file changed immediately before removal')
        path.unlink()
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_NOFOLLOW', 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return 'removed-candidate-file'
    import base64
    content = base64.b64decode(prior['content'], validate=True)
    if hashlib.sha256(content).hexdigest() != prior_hash:
        raise ValueError('chat source preimage content hash is invalid')
    temporary = path.with_name(f'.{path.name}.{secrets.token_hex(12)}.restore')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
        os.fchown(descriptor, prior['uid'], prior['gid'])
        os.fchmod(descriptor, prior['mode'])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        # Recheck under the caller's owner lock before replacing the path.
        if hashlib.sha256(protected_bytes(path)).hexdigest() != expected_post_hash:
            raise ValueError('chat source file changed immediately before restore')
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_NOFOLLOW', 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return 'restored'


def restore_preimage(snapshot_path: Path, postimage_path: Path, candidate: dict, *, docker_cli='docker',
                     update_service_spec=None, deferred_paths=(), before_deferred=None,
                     intermediate_file_hashes=None, intermediate_services=None):
    """Restore exact ai02 preimages only from the exact postimage under an external owner fence.

    Caller must hold the ai02 shared owner lock with a manager-issued permit.
    The function never removes a service and returns only after all old Specs
    and files are re-attested. It is retry-safe after partial restoration.
    """
    from chat_transition import transition_key

    snapshot = json.loads(protected_bytes(Path(snapshot_path), 32 * 1024 * 1024))
    postimage = json.loads(protected_bytes(Path(postimage_path), 32 * 1024 * 1024))
    key = transition_key(candidate)
    if (snapshot.get('key') != key or postimage.get('key') != key
            or postimage.get('preimageSha256') != hashlib.sha256(canonical(snapshot)).hexdigest()
            or postimage.get('candidate') != snapshot.get('candidate')
            or postimage.get('tenantStack') != snapshot.get('tenantStack')
            or postimage.get('nodeId') != snapshot.get('nodeId')):
        raise ValueError('chat source restore pre/postimage identity differs')
    receipt_sha = postimage.get('postimageSha256')
    unsigned_postimage = {name: value for name, value in postimage.items() if name != 'postimageSha256'}
    if receipt_sha != hashlib.sha256(canonical(unsigned_postimage)).hexdigest():
        raise ValueError('chat source restore postimage integrity differs')
    if set(snapshot.get('files', {})) != set(postimage.get('fileHashes', {})):
        raise ValueError('chat source restore file inventory differs')
    deferred_paths = {str(Path(value)) for value in deferred_paths}
    intermediate_file_hashes = {} if intermediate_file_hashes is None else intermediate_file_hashes
    intermediate_services = {} if intermediate_services is None else intermediate_services
    if (not deferred_paths.issubset(snapshot['files'])
            or (deferred_paths and not callable(before_deferred))
            or not isinstance(intermediate_file_hashes, dict)
            or not set(intermediate_file_hashes) <= set(snapshot['files'])
            or any(value is not None and not SHA.fullmatch(str(value))
                   for value in intermediate_file_hashes.values())
            or not isinstance(intermediate_services, dict)
            or not set(intermediate_services) <= set(prior['serviceId'] for prior in snapshot.get('services', []))):
        raise ValueError('chat source deferred restore path or proof callback is invalid')
    prior_services = {row['serviceId']: row for row in snapshot.get('services', [])}
    post_services = {row['serviceId']: row for row in postimage.get('services', [])}
    if set(prior_services) != set(post_services):
        raise ValueError('chat source restore service inventory differs')
    for service_id, state in intermediate_services.items():
        if (service_id not in prior_services or not isinstance(state, dict)
                or set(state) != {'version', 'specSha256'}
                or type(state.get('version')) is not int or state['version'] <= 0
                or not SHA.fullmatch(str(state.get('specSha256', '')))):
            raise ValueError('chat source intermediate service attestation is invalid')
    if docker(docker_cli, ['info', '--format', '{{.Swarm.NodeID}}']).decode('ascii').strip() != snapshot['nodeId']:
        raise ValueError('chat source restore is running on the wrong node')

    service_states = {}
    for service_id, prior in prior_services.items():
        current = _inspect_service(docker_cli, service_id)
        spec, version = current['Spec'], current['Version']['Index']
        current_hash = hashlib.sha256(canonical(spec)).hexdigest()
        post = post_services[service_id]
        prior_hash = prior['specSha256']
        if current_hash == prior_hash and version >= post['version']:
            service_states[service_id] = ('preimage', current)
        elif current_hash == post['specSha256'] and version == post['version']:
            service_states[service_id] = ('postimage', current)
        elif (service_id in intermediate_services
              and current_hash == intermediate_services[service_id].get('specSha256')
              and version == intermediate_services[service_id].get('version')):
            service_states[service_id] = ('intermediate', current)
        else:
            raise ValueError('chat source service changed outside the captured postimage')
        if (current.get('Spec', {}).get('Name') != prior['name']
                or post.get('name') != prior['name']):
            raise ValueError('chat source service name changed')

    # Preflight every file before writing anything, so unrelated edits block
    # the whole restore before it starts.
    for raw_path, prior in snapshot['files'].items():
        path = Path(raw_path)
        if not isinstance(prior, dict) or set(prior) != {'sha256', 'content', 'uid', 'gid', 'mode'}:
            raise ValueError('chat source restore preimage file record is invalid')
        try:
            raw = protected_bytes(path)
            current_hash = hashlib.sha256(raw).hexdigest()
        except FileNotFoundError:
            current_hash = None
        allowed_hashes = {prior['sha256'], postimage['fileHashes'][raw_path]}
        if raw_path in intermediate_file_hashes:
            allowed_hashes.add(intermediate_file_hashes[raw_path])
        if raw_path in intermediate_file_hashes:
            allowed_hashes.add(intermediate_file_hashes[raw_path])
        if current_hash not in allowed_hashes:
            raise ValueError(f'chat source file changed outside the captured postimage: {raw_path}')
    update = _engine_update_spec if update_service_spec is None else update_service_spec
    for raw_path, prior in snapshot['files'].items():
        if raw_path not in deferred_paths:
            expected_post_hash = intermediate_file_hashes.get(raw_path, postimage['fileHashes'][raw_path])
            _atomic_restore_file(Path(raw_path), prior, expected_post_hash)
    restored_services = []
    for service_id, prior in prior_services.items():
        state, current = service_states[service_id]
        post = post_services[service_id]
        minimum_version = post['version']
        if state in {'postimage', 'intermediate'}:
            update(service_id, current['Version']['Index'], prior['spec'])
            minimum_version += 1
        # Re-attest exact old service Spec after CAS, including retry recovery.
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            latest = _inspect_service(docker_cli, service_id)
            if (latest['Spec'] == prior['spec'] and latest['Version']['Index'] >= minimum_version
                    and (latest.get('UpdateStatus') or {}).get('State', '') in {'', 'completed'}):
                break
            time.sleep(1)
        else:
            raise ValueError('chat source service did not return to the exact old Spec')
        task_ids = docker(docker_cli, ['service', 'ps', '--no-trunc', '--quiet', service_id]).decode('ascii').split()
        if len(task_ids) != 1 or not ID.fullmatch(task_ids[0]):
            raise ValueError('restored chat source task inventory is ambiguous')
        task_rows = json.loads(docker(docker_cli, ['inspect', '--type', 'task', task_ids[0]]))
        if (not isinstance(task_rows, list) or len(task_rows) != 1
                or task_rows[0].get('ServiceID') != service_id
                or task_rows[0].get('NodeID') != snapshot['nodeId']
                or (task_rows[0].get('Status') or {}).get('State') != 'running'
                or task_rows[0].get('DesiredState') != 'running'):
            raise ValueError('restored chat source task is not running on the captured node')
        restored_services.append({'serviceId': service_id, 'version': latest['Version']['Index'],
                                  'specSha256': hashlib.sha256(canonical(prior['spec'])).hexdigest(),
                                  'taskId': task_ids[0], 'nodeId': snapshot['nodeId']})
    deferred_proof = before_deferred() if deferred_paths else None
    for raw_path in sorted(deferred_paths):
        expected_post_hash = intermediate_file_hashes.get(raw_path, postimage['fileHashes'][raw_path])
        _atomic_restore_file(Path(raw_path), snapshot['files'][raw_path], expected_post_hash)
    for raw_path, prior in snapshot['files'].items():
        path = Path(raw_path)
        try:
            current, metadata = protected_bytes(path, with_metadata=True)
            current_hash = hashlib.sha256(current).hexdigest()
        except FileNotFoundError:
            current_hash, metadata = None, None
        if current_hash != prior['sha256']:
            raise ValueError('chat source file did not return to its exact preimage')
        if current_hash is not None and metadata != {'uid': prior['uid'], 'gid': prior['gid'], 'mode': prior['mode']}:
            raise ValueError('chat source file metadata differs from its exact preimage')
    return {'version': 1, 'key': key, 'preimageSha256': hashlib.sha256(canonical(snapshot)).hexdigest(),
            'postimageSha256': receipt_sha, 'nodeId': snapshot['nodeId'],
            'fileHashes': {name: row['sha256'] for name, row in sorted(snapshot['files'].items())},
            'services': restored_services, 'deferredProof': deferred_proof,
            'restoredAt': int(time.time())}
