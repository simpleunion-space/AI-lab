#!/usr/bin/env python3
"""Reprove tenant inputs under the shared owner write fence and manager permit."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import copy
import http.client
import socket
import subprocess
import sys
import time

ROOT = Path('/run/proof-code')
OWNER_FILES = (
    'reconciles/llama-cpp/model-catalog/local_model_ready.py',
    'components/agentgateway/model-access-authorizer/server.py',
    'reconciles/llama-cpp/model-catalog/selection.py',
    'reconciles/llama-cpp/model-catalog/desired.py',
    'reconciles/llama-cpp/model-catalog/probe_task.py',
    'reconciles/llama-cpp/model-catalog/probe_job.py',
    'reconciles/llama-cpp/model-catalog/active_bundle.py',
    'reconciles/llama-cpp/model-catalog/publish_ready.py',
    'reconciles/llama-cpp/model-catalog/retire_runtime.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_http.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_authorizer.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_owner_job.py',
)
EXTRA_FILES = (
    'reconciles/openclaw/tenants/reconcile.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_remote_owner_job.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_remote_job.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_remote_owner_task.py',
)
FILES = tuple(dict.fromkeys((*OWNER_FILES, *EXTRA_FILES)))


def read_config(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size > 1024 * 1024):
            raise ValueError('unsafe remote owner fence request')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            return json.loads(stream.read(1024 * 1024 + 1))
    finally:
        os.close(fd)


def source_hashes_valid(expected):
    if not isinstance(expected, dict) or set(expected) != set(FILES):
        raise ValueError('remote owner fence source inventory is incomplete')
    for relative, digest in expected.items():
        if not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest):
            raise ValueError('remote owner fence source hash is invalid')
        fd = os.open(ROOT / relative, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or stat.S_IMODE(info.st_mode) != 0o400):
                raise ValueError('unsafe remote owner fence source')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                current = hashlib.sha256(stream.read(400 * 1024 + 1)).hexdigest()
        finally:
            os.close(fd)
        if current != digest:
            raise ValueError('remote owner fence source changed')


def validate_permit(permit, request, now=None):
    now = int(time.time()) if now is None else now
    fields = {'version', 'nonce', 'operation', 'targetGeneration', 'routeReceiptSha256',
              'tenantProofSha256', 'managerReceiptSha256', 'expiresAt', 'service',
              'fenceManagerReceiptSha256', 'terminalRecordSha256', 'candidateBinding',
              'fencePriorVersion'}
    service = permit.get('service') if isinstance(permit, dict) else None
    accepted_field_sets = (fields, fields - {'candidateBinding'}, fields - {'fencePriorVersion'},
                           fields - {'candidateBinding', 'fencePriorVersion'})
    if (not isinstance(permit, dict) or set(permit) not in accepted_field_sets or permit.get('version') != 1
            or permit.get('nonce') != request.get('nonce')
            or permit.get('operation') not in {'proof', 'stop', 'restore', 'release', 'release-restored'}
            or (permit['operation'] == 'proof' and service is not None)
            or (permit['operation'] in {'stop', 'restore', 'release', 'release-restored'} and
                (not isinstance(service, dict) or set(service) != {'serviceId', 'instance',
                    'instanceGeneration', 'routeService', 'version', 'specSha256'}
                 or not re.fullmatch(r'[a-z0-9]{25}', str(service.get('serviceId', '')))
                 or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}', str(service.get('instance', '')))
                 or not re.fullmatch(r'[a-f0-9]{64}', str(service.get('instanceGeneration', '')))
                 or not re.fullmatch(r'[a-z][a-z0-9-]{0,127}', str(service.get('routeService', '')))
                 or type(service.get('version')) is not int or service['version'] <= 0
                 or not re.fullmatch(r'[a-f0-9]{64}', str(service.get('specSha256', '')))))
            or (permit['operation'] in {'release', 'release-restored'}
                and (not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('fenceManagerReceiptSha256', '')))
                     or not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('terminalRecordSha256', '')))
                     or type(permit.get('fencePriorVersion')) is not int
                     or permit['fencePriorVersion'] <= 0))
            or (permit['operation'] not in {'release', 'release-restored'}
                and (permit.get('fenceManagerReceiptSha256') is not None
                     or permit.get('terminalRecordSha256') is not None
                     or permit.get('fencePriorVersion') is not None))
            or (permit.get('candidateBinding') is not None and
                (not isinstance(permit.get('candidateBinding'), dict)
                 or set(permit['candidateBinding']) != {'failedGeneration', 'newDesiredGeneration', 'desiredSha256'}
                 or any(not re.fullmatch(r'[a-f0-9]{64}', str(permit['candidateBinding'].get(key, '')))
                        for key in permit['candidateBinding'])
                 or permit['candidateBinding']['failedGeneration'] == permit['candidateBinding']['newDesiredGeneration']))
            or not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('targetGeneration', '')))
            or permit.get('targetGeneration') != request.get('targetGeneration')
            or not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('routeReceiptSha256', '')))
            or permit.get('routeReceiptSha256') != request.get('routeReceiptSha256')
            or not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('tenantProofSha256', '')))
            or not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('managerReceiptSha256', '')))
            or type(permit.get('expiresAt')) is not int or permit['expiresAt'] <= now
            or permit['expiresAt'] > now + 180):
        raise ValueError('manager owner fence permit is invalid or expired')


def main():
    request = read_config('/run/configs/remote-proof-request.json')
    required = {'version', 'nonce', 'stack', 'tenantStack', 'controlStack', 'reconcileStack',
                'probeImageId', 'manifestPath', 'permissionsPath', 'manifestName', 'activeModel',
                'withdrawn', 'targetGeneration', 'routeReceiptSha256', 'managerPermit', 'sourceHashes'}
    if (not isinstance(request, dict) or set(request) != required or request.get('version') != 1
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('nonce', '')))
            or not isinstance(request.get('manifestPath'), str)
            or not isinstance(request.get('permissionsPath'), str)):
        raise ValueError('invalid remote owner fence request')
    validate_permit(request['managerPermit'], request)
    source_hashes_valid(request['sourceHashes'])
    sys.path[:0] = [str(ROOT), str(ROOT / 'reconciles/llama-cpp/model-catalog'),
                    str(ROOT / 'reconciles/openclaw/tenants')]
    import reconcile
    from withdrawal_remote_owner_task import main as verify_owners
    from withdrawal_remote_owner_job import bindings

    operation = request['managerPermit']['operation']
    with reconcile.owner_write_lock(Path(request['manifestPath']),
                                    permit_nonce=request['nonce'] if operation in {'stop', 'release', 'release-restored'} else None):
        # The ordinary proof task reads node-local manifest/permissions and
        # runs the same owner Gateway HTTP probes while all writers are held.
        child_request = {
            'version': 1, 'nonce': request['nonce'], 'stack': request['stack'],
            'tenantStack': request['tenantStack'], 'probeImageId': request['probeImageId'],
            'activeModel': request['activeModel'], 'withdrawn': request['withdrawn'], 'role': 'chat',
            'manifestName': request['manifestName'],
            'sourceHashes': {name: request['sourceHashes'][name] for name in OWNER_FILES},
        }
        proof = verify_owners(child_request)
        state_binding = bindings(
            request['controlStack'], request['probeImageId'], request['manifestPath'],
            request['permissionsPath'], request['reconcileStack'])
        payload = {'authorization': proof['authorization'], 'owners': proof['owners'], 'binding': state_binding}
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if digest != request['managerPermit']['tenantProofSha256']:
            raise ValueError('tenant inputs differ from the manager receipt')
        # Each retry is a fresh live proof and must match its current manager permit.
        # The durable terminal receipt separately pins the stable policy and owner set;
        # its prior proof hash may differ because Authentik attestations expire.
        validate_permit(request['managerPermit'], request)
        result = {'version': 1, 'nonce': request['nonce'], 'managerReceiptSha256':
                  request['managerPermit']['managerReceiptSha256'], 'tenantProofSha256': digest,
                  'targetGeneration': request['targetGeneration'],
                  'routeReceiptSha256': request['routeReceiptSha256'],
                  'authorization': proof['authorization'], 'binding': state_binding}
        candidate_binding = request['managerPermit'].get('candidateBinding')
        candidate_binding_sha = (hashlib.sha256(json.dumps(
            candidate_binding, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            if candidate_binding is not None else None)
        if candidate_binding is not None:
            result['candidateBindingSha256'] = candidate_binding_sha
        service = request['managerPermit']['service']
        if operation in {'stop', 'resume-stop', 'restore'}:
            marker = {'version': 1, 'nonce': request['nonce'],
                      'managerReceiptSha256': request['managerPermit']['managerReceiptSha256'],
                      'serviceId': service['serviceId'], 'instance': service['instance'],
                      'routeService': service['routeService'],
                      'instanceGeneration': service['instanceGeneration'],
                      'priorVersion': service['version'], 'priorSpecSha256': service['specSha256'],
                      'targetGeneration': request['targetGeneration'],
                      'routeReceiptSha256': request['routeReceiptSha256'],
                      'expiresAt': request['managerPermit']['expiresAt']}
            if candidate_binding_sha is not None:
                marker['candidateBindingSha256'] = candidate_binding_sha
            if operation == 'stop':
                reconcile.set_owner_write_fence_locked(Path(request['manifestPath']), marker)
                stopped = stop_service_cas(request['stack'], service)
                result.update(stopped)
            else:
                current_marker = reconcile.read_owner_write_fence(Path(request['manifestPath']))
                if current_marker != marker:
                    raise ValueError('pending owner write fence does not match restore permit')
                restored = restore_service_cas(request['stack'], service)
                result.update(restored)
        elif operation in {'release', 'release-restored'}:
            marker = reconcile.read_owner_write_fence(Path(request['manifestPath']))
            fence_manager_sha = request['managerPermit']['fenceManagerReceiptSha256']
            terminal_sha = request['managerPermit']['terminalRecordSha256']
            expected_phase = 'retired' if operation == 'release' else 'restored'
            expected_receipt = {
                'version': 1, 'nonce': request['nonce'], 'operation': operation, 'phase': expected_phase,
                'managerReceiptSha256': fence_manager_sha, 'terminalRecordSha256': terminal_sha,
                'fencePriorVersion': request['managerPermit']['fencePriorVersion'],
                'targetGeneration': request['targetGeneration'],
                'routeReceiptSha256': request['routeReceiptSha256'], 'service': service,
                'candidateBindingSha256': candidate_binding_sha,
                'authorizationPolicySha256': proof['authorization']['policySha256'],
                'ownerSetSha256': hashlib.sha256(json.dumps(
                    {'policySha256': proof['authorization']['policySha256'], 'owners': proof['owners']},
                    sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                'tenantProofSha256': digest, 'generatedAt': int(time.time()),
            }
            prior_receipt = reconcile.read_owner_write_terminal_receipt(
                Path(request['manifestPath']), request['nonce'])
            if marker is not None:
                if (marker.get('nonce') != request['nonce']
                        or marker.get('managerReceiptSha256') != fence_manager_sha
                        or marker.get('serviceId') != service['serviceId']
                        or marker.get('instance') != service['instance']
                        or marker.get('instanceGeneration') != service['instanceGeneration']
                        or marker.get('routeService') != service['routeService']
                        or marker.get('priorVersion') != request['managerPermit']['fencePriorVersion']
                        or marker.get('targetGeneration') != request['targetGeneration']
                        or marker.get('routeReceiptSha256') != request['routeReceiptSha256']
                        or marker.get('candidateBindingSha256') != candidate_binding_sha
                        or marker.get('priorSpecSha256') != service['specSha256']
                        or (operation == 'release-restored'
                            and service['version'] <= marker.get('priorVersion', 0))):
                    raise ValueError('pending owner write fence does not match the release permit')
            if prior_receipt is not None:
                expected_identity = {key: value for key, value in expected_receipt.items()
                                     if key not in {'generatedAt', 'tenantProofSha256'}}
                prior_identity = {key: value for key, value in prior_receipt.items()
                                  if key not in {'generatedAt', 'tenantProofSha256'}}
                if prior_identity != expected_identity:
                    raise ValueError('durable owner terminal receipt differs from the release permit')
            if operation == 'release':
                verify_service_stopped(request['stack'], service)
            else:
                verify_service_restored(request['stack'], service)
            if prior_receipt is None:
                prior_receipt = reconcile.write_owner_write_terminal_receipt_locked(
                    Path(request['manifestPath']), expected_receipt)
            if marker is not None:
                reconcile.clear_owner_write_fence_locked(
                    Path(request['manifestPath']), nonce=request['nonce'],
                    manager_receipt_sha256=fence_manager_sha)
            receipt_sha = hashlib.sha256(json.dumps(
                prior_receipt, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            result.update({'releasedFenceNonce': request['nonce'],
                           'terminalRecordSha256': terminal_sha,
                           'terminalReceiptSha256': receipt_sha})
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))


class DockerConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/var/run/docker.sock')


def docker_engine_api_version(connection_factory=None):
    connection_factory = connection_factory or DockerConnection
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


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')


def stop_service_cas(stack, binding):
    service_id = binding['serviceId']
    inspect = subprocess.run(['docker', 'service', 'inspect', service_id], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=20, check=False)
    if inspect.returncode:
        raise ValueError('manager-authorized runtime service is unavailable')
    rows = json.loads(inspect.stdout)
    if not isinstance(rows, list) or len(rows) != 1 or rows[0].get('ID') != service_id:
        raise ValueError('runtime service identity is ambiguous')
    current = rows[0]
    spec = current.get('Spec')
    version = (current.get('Version') or {}).get('Index')
    labels = (spec or {}).get('Labels') or {}
    if (type(version) is not int or version != binding['version']
            or hashlib.sha256(canonical(spec)).hexdigest() != binding['specSha256']
            or (spec or {}).get('Name') != stack + '_' + binding['routeService']
            or labels.get('ai-stand.model-managed') != 'true'
            or labels.get('ai-stand.model-instance') != binding['instance']
            or labels.get('ai-stand.model-instance-generation') != binding['instanceGeneration']):
        raise ValueError('runtime changed after manager permit; refusing stop')
    replicas = ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas')
    if replicas not in {0, 1}:
        raise ValueError('runtime preimage is neither one running replica nor the exact stopped state')
    if replicas == 0:
        stopped = wait_stopped(service_id, spec, version, version)
        return {**stopped, 'alreadyStopped': True}
    updated = copy.deepcopy(spec)
    updated['Mode'] = {'Replicated': {'Replicas': 0}}
    connection = DockerConnection('localhost', timeout=30)
    try:
        connection.request('POST', f'/{docker_engine_api_version()}/services/{service_id}/update?version={version}',
                           body=canonical(updated), headers={'Content-Type': 'application/json'})
        response = connection.getresponse()
        response.read(65537)
        if response.status != 200:
            raise ValueError('Docker rejected version-CAS runtime stop')
    finally:
        connection.close()
    return {**wait_stopped(service_id, updated, version, version + 1), 'alreadyStopped': False}


def verify_service_stopped(stack, binding):
    service_id = binding['serviceId']
    inspect = subprocess.run(['docker', 'service', 'inspect', service_id], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=20, check=False)
    if inspect.returncode:
        raise ValueError('stopped runtime cannot be verified for fence release')
    rows = json.loads(inspect.stdout)
    if not isinstance(rows, list) or len(rows) != 1 or rows[0].get('ID') != service_id:
        raise ValueError('stopped runtime identity is ambiguous for fence release')
    current = rows[0]
    spec = current.get('Spec') or {}
    version = (current.get('Version') or {}).get('Index')
    labels = spec.get('Labels') or {}
    if ((spec.get('Name') != stack + '_' + binding['routeService'])
            or labels.get('ai-stand.model-managed') != 'true'
            or labels.get('ai-stand.model-instance') != binding['instance']
            or labels.get('ai-stand.model-instance-generation') != binding['instanceGeneration']
            or ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas') != 0
            or type(version) is not int or version < binding['version'] + 1):
        raise ValueError('runtime is not the exact stopped service for fence release')
    reconstructed = copy.deepcopy(spec)
    reconstructed['Mode'] = {'Replicated': {'Replicas': 1}}
    if hashlib.sha256(canonical(reconstructed)).hexdigest() != binding['specSha256']:
        raise ValueError('stopped service Spec differs from the original before fence release')
    expected = copy.deepcopy(spec)
    return wait_stopped(service_id, expected, binding['version'], binding['version'] + 1)


def verify_service_restored(stack, binding):
    service_id = binding['serviceId']
    inspect = subprocess.run(['docker', 'service', 'inspect', service_id], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=20, check=False)
    if inspect.returncode:
        raise ValueError('restored runtime cannot be verified for fence release')
    rows = json.loads(inspect.stdout)
    if not isinstance(rows, list) or len(rows) != 1 or rows[0].get('ID') != service_id:
        raise ValueError('restored runtime identity is ambiguous for fence release')
    service = rows[0]
    spec = service.get('Spec') or {}
    labels = spec.get('Labels') or {}
    version = (service.get('Version') or {}).get('Index')
    if (spec.get('Name') != stack + '_' + binding['routeService']
            or labels.get('ai-stand.model-managed') != 'true'
            or labels.get('ai-stand.model-instance') != binding['instance']
            or labels.get('ai-stand.model-instance-generation') != binding['instanceGeneration']
            or ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas') != 1
            or type(version) is not int or version != binding['version']
            or hashlib.sha256(canonical(spec)).hexdigest() != binding['specSha256']):
        raise ValueError('restored runtime differs from the exact recorded preimage')
    tasks = subprocess.run(['docker', 'service', 'ps', '--no-trunc', '--quiet', service_id],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False)
    if tasks.returncode or not tasks.stdout.decode('ascii').strip():
        raise ValueError('restored runtime has no task to verify')


def restore_service_cas(stack, binding):
    service_id = binding['serviceId']
    inspect = subprocess.run(['docker', 'service', 'inspect', service_id], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=20, check=False)
    if inspect.returncode:
        raise ValueError('stopped runtime is unavailable for exact rollback')
    rows = json.loads(inspect.stdout)
    if not isinstance(rows, list) or len(rows) != 1 or rows[0].get('ID') != service_id:
        raise ValueError('runtime identity is ambiguous for exact rollback')
    current = rows[0]
    spec = current.get('Spec')
    version = (current.get('Version') or {}).get('Index')
    labels = (spec or {}).get('Labels') or {}
    if ((spec or {}).get('Name') != stack + '_' + binding['routeService']
            or labels.get('ai-stand.model-managed') != 'true'
            or labels.get('ai-stand.model-instance') != binding['instance']
            or labels.get('ai-stand.model-instance-generation') != binding['instanceGeneration']
            or type(version) is not int
            or version <= binding['version']
            or ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas') != 0):
        raise ValueError('runtime is not the exact zero-replica preimage for rollback')
    wait_stopped(service_id, spec, version, version)
    restored = copy.deepcopy(spec)
    restored['Mode'] = {'Replicated': {'Replicas': 1}}
    if hashlib.sha256(canonical(restored)).hexdigest() != binding['specSha256']:
        raise ValueError('runtime stopped Spec does not reconstruct the exact original Spec')
    connection = DockerConnection('localhost', timeout=30)
    try:
        connection.request('POST', f'/{docker_engine_api_version()}/services/{service_id}/update?version={version}',
                           body=canonical(restored), headers={'Content-Type': 'application/json'})
        response = connection.getresponse()
        response.read(65537)
        if response.status != 200:
            raise ValueError('Docker rejected version-CAS runtime rollback')
    finally:
        connection.close()
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        check = subprocess.run(['docker', 'service', 'inspect', service_id], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=20, check=False)
        if check.returncode:
            raise ValueError('restored runtime is unavailable after CAS rollback')
        payload = json.loads(check.stdout)
        current = payload[0] if isinstance(payload, list) and len(payload) == 1 else {}
        current_version = (current.get('Version') or {}).get('Index')
        if (current.get('ID') != service_id or current.get('Spec') != restored
                or type(current_version) is not int or current_version <= version):
            raise ValueError('runtime changed during CAS rollback')
        update = (current.get('UpdateStatus') or {}).get('State', '')
        if update in {'', 'completed'}:
            return {'restoredServiceId': service_id, 'restoredVersion': current_version,
                    'restoredSpecSha256': hashlib.sha256(canonical(restored)).hexdigest()}
        time.sleep(1)
    raise ValueError('runtime did not reach the exact restored Spec before timeout')


def wait_stopped(service_id, expected_spec, prior_version, minimum_version):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        check = subprocess.run(['docker', 'service', 'inspect', service_id], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=20, check=False)
        if check.returncode:
            raise ValueError('runtime service disappeared during CAS stop')
        current_rows = json.loads(check.stdout)
        current = current_rows[0] if isinstance(current_rows, list) and len(current_rows) == 1 else {}
        current_spec = current.get('Spec') or {}
        current_version = (current.get('Version') or {}).get('Index')
        if (current_spec != expected_spec or type(current_version) is not int
                or current_version < minimum_version):
            raise ValueError('runtime Spec changed after CAS stop')
        update_state = (current.get('UpdateStatus') or {}).get('State', '')
        tasks = subprocess.run(['docker', 'service', 'ps', '--no-trunc', '--quiet', service_id],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False)
        if tasks.returncode:
            raise ValueError('runtime tasks cannot be inspected after CAS stop')
        task_ids = tasks.stdout.decode('ascii').split()
        active = False
        for task_id in task_ids:
            task = subprocess.run(['docker', 'inspect', '--type', 'task', task_id], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=20, check=False)
            if task.returncode:
                raise ValueError('runtime task identity is uncertain after CAS stop')
            payload = json.loads(task.stdout)
            if not isinstance(payload, list) or len(payload) != 1:
                raise ValueError('runtime task inventory is ambiguous after CAS stop')
            row = payload[0]
            state = (row.get('Status') or {}).get('State')
            if row.get('ServiceID') != service_id or state not in {'shutdown', 'complete', 'failed',
                                                                    'rejected', 'orphaned', 'remove'}:
                active = True
        if not active and update_state in {'', 'completed'}:
            return {'stoppedServiceId': service_id, 'stoppedVersion': current_version,
                    'stoppedSpecSha256': hashlib.sha256(canonical(expected_spec)).hexdigest()}
        time.sleep(1)
    raise ValueError('runtime did not reach an exact stopped state before timeout')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('remote owner fence proof unavailable', file=sys.stderr)
        sys.exit(1)
