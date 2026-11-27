#!/usr/bin/env python3
"""Pinned ai01 worker for authoritative embedding CAS.

The task receives only nonsecret identity metadata. It rechecks the live
Swarm permit immediately before the active bundle atomic replace.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time

PROOF_ROOT = Path('/run/proof-code')
REPO_ROOT = Path('/run/ai-stand/repo')
DATA_ROOT = Path('/run/ai-stand/data')
MODEL_ROOT = DATA_ROOT / 'models'
OPENWEBUI_ROOT = Path('/run/ai-stand/openwebui')
SHA = re.compile(r'^[a-f0-9]{64}$')
ID = re.compile(r'^[a-z0-9]{25}$')
TX = re.compile(r'^[a-f0-9]{24}$')
OPERATION_LOCK_NAME = 'ai-stand-operation-lock-v1'


def _read_request(path=Path('/run/configs/remote-proof-request.json')):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size > 1024 * 1024):
            raise ValueError('unsafe embedding CAS request')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            return json.loads(stream.read(1024 * 1024 + 1))
    finally:
        os.close(fd)


def _docker_json(*args):
    if len(args) == 2 and args[0] in {'service', 'task', 'container', 'image', 'node'}:
        args = (args[0], 'inspect', args[1])
    if len(args) != 3 or args[0] not in {'service', 'task', 'container', 'image', 'node', 'config'} or args[1] != 'inspect':
        raise ValueError('embedding CAS inspection command is invalid')
    result = subprocess.run(['docker', *args], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode or len(result.stdout) > 1024 * 1024:
        raise ValueError('embedding CAS Swarm inspection failed')
    value = json.loads(result.stdout)
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise ValueError('embedding CAS Swarm inspection is ambiguous')
    return value[0]


def _docker_output(*args, input_bytes=None):
    result = subprocess.run(['docker', *args], input=input_bytes, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode or len(result.stdout) > 1024 * 1024:
        raise ValueError('embedding CAS Swarm operation failed')
    return result.stdout


def _service_task_rows(service_id):
    raw = _docker_output('service', 'ps', '--no-trunc', '--format', '{{json .}}', service_id)
    rows = []
    for line in raw.decode('utf-8').splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError) as error:
            raise ValueError('embedding CAS task inventory is invalid') from error
        if not isinstance(row, dict):
            raise ValueError('embedding CAS task inventory is invalid')
        rows.append(row)
    return rows


def _service_has_live_tasks(service_id):
    terminal_state = re.compile(r'^(Shutdown|Complete|Failed|Rejected|Remove)\b')
    for row in _service_task_rows(service_id):
        if not terminal_state.match(str(row.get('CurrentState', ''))):
            return True
    return False


def _operation_lock_value(config, config_id, owner, nonce):
    labels = (config.get('Spec') or {}).get('Labels') or {}
    data = (config.get('Spec') or {}).get('Data')
    try:
        raw = base64.b64decode(data, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError('shared operation lock Config data is invalid') from error
    expected = {'ai-stand.operation-lock': 'true',
                'ai-stand.operation-lock.owner': owner,
                'ai-stand.operation-lock.nonce': nonce}
    payload = {'version': 1, 'owner': owner, 'nonce': nonce}
    expected_raw = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('ascii')
    if (config.get('ID') != config_id or not ID.fullmatch(str(config_id or ''))
            or (config.get('Spec') or {}).get('Name') != OPERATION_LOCK_NAME
            or labels != expected or raw != expected_raw):
        raise ValueError('shared operation lock identity or payload changed')
    return raw


def _acquire_operation_lock():
    owner = 'embedding-transition'
    nonce = secrets.token_hex(16)
    payload = json.dumps({'version': 1, 'owner': owner, 'nonce': nonce},
                         sort_keys=True, separators=(',', ':')).encode('ascii')
    labels = {'ai-stand.operation-lock': 'true',
              'ai-stand.operation-lock.owner': owner,
              'ai-stand.operation-lock.nonce': nonce}
    args = ['config', 'create']
    for key, value in sorted(labels.items()):
        args.extend(['--label', f'{key}={value}'])
    args.extend([OPERATION_LOCK_NAME, '-'])
    try:
        output = _docker_output(*args, input_bytes=payload).decode('ascii').strip()
        config_id = output
        if not ID.fullmatch(config_id):
            raise ValueError('shared operation lock creation returned an invalid ID')
        config = _docker_json('config', 'inspect', config_id)
    except Exception as create_error:
        # The create response may have been lost after Swarm committed it.
        # Claim ownership only when exact name, nonce, labels and payload match.
        try:
            config = _docker_json('config', 'inspect', OPERATION_LOCK_NAME)
            config_id = config.get('ID')
        except Exception:
            raise ValueError('shared operation lock acquisition is ambiguous') from create_error
    _operation_lock_value(config, config_id, owner, nonce)
    return {'configId': config_id, 'owner': owner, 'nonce': nonce}


def _release_operation_lock(lock):
    if (not isinstance(lock, dict) or set(lock) != {'configId', 'owner', 'nonce'}
            or lock.get('owner') != 'embedding-transition'
            or not re.fullmatch(r'[a-f0-9]{32}', str(lock.get('nonce', '')))):
        raise ValueError('shared operation lock receipt is invalid')
    config_id, owner, nonce = lock['configId'], lock['owner'], lock['nonce']
    _operation_lock_value(_docker_json('config', 'inspect', config_id), config_id, owner, nonce)
    try:
        _docker_output('config', 'rm', config_id)
    except Exception:
        # A lost rm response is resolved only by a successful live inventory.
        pass
    by_id = _docker_output('config', 'ls', '--filter', f'id={config_id}', '--format', '{{.ID}}').decode().strip()
    by_name = _docker_output('config', 'ls', '--filter', f'name={OPERATION_LOCK_NAME}',
                             '--format', '{{.ID}} {{.Name}}').decode().strip()
    if by_id or by_name:
        raise ValueError('shared operation lock removal could not be verified')


def _verify_permit(permit, expected):
    now = int(time.time())
    if (not isinstance(permit, dict) or set(permit) != {
            'version', 'transactionId', 'sourceGeneration', 'targetGeneration',
            'consumerProofSha256', 'chromaSwitchReceiptSha256', 'transitionFenceSha256',
            'ownerFenceNonce', 'ownerFenceSha256', 'sourceReceiptSha256',
            'issuedAt', 'expiresAt', 'name', 'configId', 'payloadSha256'}
            or permit.get('version') != 1 or permit.get('transactionId') != expected['transactionId']
            or permit.get('sourceGeneration') != expected['sourceGeneration']
            or permit.get('targetGeneration') != expected['targetGeneration']
            or permit.get('consumerProofSha256') != expected['consumerProofSha256']
            or permit.get('chromaSwitchReceiptSha256') != expected['chromaSwitchReceiptSha256']
            or permit.get('transitionFenceSha256') != expected['transitionFenceSha256']
            or permit.get('ownerFenceNonce') != expected['ownerFenceNonce']
            or permit.get('ownerFenceSha256') != expected['ownerFenceSha256']
            or permit.get('sourceReceiptSha256') != expected['sourceReceiptSha256']
            or type(permit.get('issuedAt')) is not int or permit['issuedAt'] > now + 5
            or type(permit.get('expiresAt')) is not int or not now < permit['expiresAt'] <= permit['issuedAt'] + 300
            or not re.fullmatch(r'ai-stand-embedding-cas-[a-f0-9]{24}-[a-f0-9]{8}', str(permit.get('name', '')))
            or not ID.fullmatch(str(permit.get('configId', '')))
            or not SHA.fullmatch(str(permit.get('payloadSha256', '')))):
        raise ValueError('embedding CAS permit is invalid or expired')
    config = _docker_json('config', 'inspect', permit['configId'])
    spec = config.get('Spec') or {}
    labels = spec.get('Labels') or {}
    payload = {
        key: permit[key] for key in ('version', 'transactionId', 'sourceGeneration', 'targetGeneration',
                                    'consumerProofSha256', 'chromaSwitchReceiptSha256',
                                    'transitionFenceSha256', 'ownerFenceNonce', 'ownerFenceSha256',
                                    'sourceReceiptSha256', 'issuedAt', 'expiresAt')
    }
    raw = (json.dumps(payload, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
    try:
        data = base64.b64decode(spec.get('Data', ''), validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError('embedding CAS permit Config data is invalid') from error
    expected_labels = {
        'ai-stand.embedding-cas-permit': 'true',
        'ai-stand.embedding-cas-permit.transaction-id': permit['transactionId'],
        'ai-stand.embedding-cas-permit.payload-sha256': permit['payloadSha256'],
    }
    if (config.get('ID') != permit['configId'] or spec.get('Name') != permit['name']
            or labels != expected_labels or hashlib.sha256(data).hexdigest() != permit['payloadSha256']
            or data != raw):
        raise ValueError('embedding CAS permit Config identity or content changed')


def _verify_code_hashes(hashes):
    if not isinstance(hashes, dict) or len(hashes) != 12:
        raise ValueError('embedding CAS code inventory is invalid')
    for relative, expected in hashes.items():
        path = REPO_ROOT / relative
        if (not isinstance(relative, str) or relative.startswith('/') or '..' in Path(relative).parts
                or not relative.endswith('.py') or not SHA.fullmatch(str(expected))):
            raise ValueError('embedding CAS code path is invalid')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 400 * 1024:
                raise ValueError('embedding CAS code file is invalid')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                digest = hashlib.sha256(stream.read(400 * 1024 + 1)).hexdigest()
        finally:
            os.close(fd)
        if digest != expected:
            raise ValueError('embedding CAS code changed')


def _attest_openwebui(request, expected):
    """Re-attest the target WebUI ServiceSpec while its writer is stopped."""
    proof = request['consumerProof']
    webui = proof.get('openwebui') if isinstance(proof, dict) else None
    if not isinstance(webui, dict):
        raise ValueError('Open WebUI CAS proof is unavailable')
    service_id = webui.get('serviceId')
    node_id = webui.get('nodeId')
    service_name = request['stack'] + '_openwebui'
    image_ref = webui.get('imageRef')
    image_id = webui.get('imageId')
    model = webui.get('model')
    if (webui.get('serviceName') != service_name or not ID.fullmatch(str(service_id or ''))
            or not ID.fullmatch(str(node_id or '')) or webui.get('stopped') is not True
            or webui.get('healthVerified') is not False
            or not isinstance(image_ref, str) or not image_ref
            or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(image_id or ''))
            or not isinstance(model, str) or not model
            or not SHA.fullmatch(str(webui.get('serviceSpecSha256', '')))
            or not SHA.fullmatch(str(webui.get('taskSpecSha256', '')))
            or not SHA.fullmatch(str(webui.get('containerConfigSha256', '')))
            or not SHA.fullmatch(str(webui.get('switchReceiptSha256', '')))
            or type(webui.get('serviceVersion')) is not int):
        raise ValueError('Open WebUI CAS identity fields are invalid')

    service = _docker_json('service', service_id)
    spec = service.get('Spec') or {}
    task_template = spec.get('TaskTemplate') or {}
    container_spec = task_template.get('ContainerSpec') or {}
    mounts = [item for item in container_spec.get('Mounts') or [] if isinstance(item, dict)
              and item.get('Type') == 'bind' and item.get('Target') == '/app/backend/data'
              and item.get('Source') == request['webuiDataSource'] and not item.get('ReadOnly', False)]
    service_version = (service.get('Version') or {}).get('Index')
    if (service.get('ID') != service_id or spec.get('Name') != service_name
            or ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas') != 0
            or service_version != webui['serviceVersion'] or len(mounts) != 1
            or container_spec.get('Image') != image_ref
            or hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
               != webui['serviceSpecSha256']
            or hashlib.sha256(json.dumps(task_template, sort_keys=True,
                                         separators=(',', ':')).encode()).hexdigest()
               != webui['taskSpecSha256']
            or hashlib.sha256(json.dumps(container_spec, sort_keys=True,
                                         separators=(',', ':')).encode()).hexdigest()
               != webui['containerConfigSha256']):
        raise ValueError('Open WebUI stopped ServiceSpec differs from the CAS proof')

    env = {}
    for value in container_spec.get('Env') or []:
        if not isinstance(value, str) or '=' not in value:
            raise ValueError('Open WebUI environment is invalid')
        key, item = value.split('=', 1)
        if not key or key in env:
            raise ValueError('Open WebUI environment is ambiguous')
        env[key] = item
    if env.get('RAG_EMBEDDING_MODEL') != model:
        raise ValueError('Open WebUI service RAG model differs from the CAS proof')
    if _service_has_live_tasks(service_id):
        raise ValueError('Open WebUI task is not stopped for active CAS')
    node = _docker_json('node', node_id)
    if (node.get('ID') != node_id or (node.get('Status') or {}).get('State') != 'ready'
            or (node.get('Spec') or {}).get('Availability') != 'active'):
        raise ValueError('Open WebUI owner node is not ready')
    image = _docker_json('image', image_ref)
    if image.get('Id') != image_id:
        raise ValueError('Open WebUI pinned image reference no longer maps to the proof image ID')
    latest_service = _docker_json('service', service_id)
    latest_tasks_running = _service_has_live_tasks(service_id)
    if (latest_service.get('ID') != service_id
            or (latest_service.get('Version') or {}).get('Index') != service_version
            or (latest_service.get('Spec') or {}) != spec or latest_tasks_running):
        raise ValueError('Open WebUI changed during stopped-state CAS re-attestation')

def _attest_manager(request):
    """Reconfirm the authoritative manager service/task/container under the shared deploy lock."""
    service = _docker_json('service', request['managerServiceId'])
    spec = service.get('Spec') or {}
    spec_sha = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    container_spec = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
    mounts = [item for item in container_spec.get('Mounts') or []
              if isinstance(item, dict) and item.get('Type') == 'bind']
    data_mount = [item for item in mounts if item.get('Source') == request['managerDataSource']
                  and item.get('Target') == request['managerDataTarget'] and not item.get('ReadOnly', False)]
    repo_mount = [item for item in mounts if item.get('Source') == request['managerRepoSource']
                  and item.get('Target') == request['managerRepoTarget'] and item.get('ReadOnly') is True]
    if (service.get('ID') != request['managerServiceId'] or spec_sha != request['managerSpecSha256']
            or spec.get('Name') != request['stack'] + '_llama-cpp-reconcile'
            or container_spec.get('Image') != request['managerImageRef']
            or len(data_mount) != 1 or len(repo_mount) != 1):
        raise ValueError('authoritative manager ServiceSpec changed under operation lock')
    task = _docker_json('task', request['managerTaskId'])
    status = task.get('Status') or {}
    task_spec = task.get('Spec') or {}
    if (task.get('ID') != request['managerTaskId'] or task.get('ServiceID') != request['managerServiceId']
            or task.get('NodeID') != request['managerNodeId'] or task.get('DesiredState') != 'running'
            or status.get('State') != 'running'
            or (task_spec.get('ContainerSpec') or {}) != container_spec):
        raise ValueError('authoritative manager task changed under operation lock')
    container_id = ((status.get('ContainerStatus') or {}).get('ContainerID'))
    if not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id):
        raise ValueError('authoritative manager container identity is unavailable')
    container = _docker_json('container', container_id)
    image = _docker_json('image', request['managerImageRef'])
    node_id = subprocess.run(['docker', 'info', '--format', '{{.Swarm.NodeID}}'],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=15, check=True).stdout.decode('ascii').strip()
    if (node_id != request['managerNodeId'] or container.get('Id') != container_id
            or container.get('Image') != request['managerImageId']
            or (container.get('State') or {}).get('Running') is not True
            or image.get('Id') != request['managerImageId']):
        raise ValueError('authoritative manager container or image changed under operation lock')

    latest_service = _docker_json('service', request['managerServiceId'])
    latest_task = _docker_json('task', request['managerTaskId'])
    latest_container = _docker_json('container', container_id)
    if (latest_service.get('ID') != request['managerServiceId']
            or (latest_service.get('Version') or {}).get('Index') != (service.get('Version') or {}).get('Index')
            or (latest_service.get('Spec') or {}) != spec
            or latest_task.get('ID') != request['managerTaskId']
            or latest_task.get('ServiceID') != request['managerServiceId']
            or latest_task.get('NodeID') != request['managerNodeId']
            or latest_task.get('DesiredState') != 'running'
            or (latest_task.get('Status') or {}).get('State') != 'running'
            or (latest_task.get('Spec') or {}) != task_spec
            or ((latest_task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID') != container_id
            or latest_container.get('Id') != container_id
            or latest_container.get('Image') != request['managerImageId']
            or (latest_container.get('State') or {}).get('Running') is not True
            or (latest_container.get('Config') or {}) != (container.get('Config') or {})):
        raise ValueError('authoritative manager changed during CAS re-attestation')


def _verify_remote_source_hashes(request):
    """Bind the node-job envelope to the same code inventory as the CAS permit."""
    if (not isinstance(request, dict) or not isinstance(request.get('codeHashes'), dict)
            or not isinstance(request.get('sourceHashes'), dict)
            or request['sourceHashes'] != request['codeHashes']):
        raise ValueError('embedding CAS remote source hashes differ')


def main():
    request = _read_request()
    required = {'version', 'nonce', 'transactionId', 'sourceGeneration', 'targetGeneration',
                'consumerProof', 'consumerProofSha256', 'chromaSwitchReceiptSha256',
                'chromaSwitchReceipt', 'transitionFenceSha256', 'permit', 'managerServiceId', 'managerTaskId',
                'managerNodeId', 'managerImageRef', 'managerImageId', 'managerSpecSha256',
                'managerDataSource', 'managerDataTarget', 'managerRepoSource', 'managerRepoTarget',
                'webuiDataSource', 'codeHashes', 'sourceHashes', 'catalogSha256', 'modelAccessRelativePath',
                'stack', 'tenantStack'}
    if (not isinstance(request, dict) or set(request) != required or request.get('version') != 1
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('nonce', '')))
            or not TX.fullmatch(str(request.get('transactionId', '')))
            or not SHA.fullmatch(str(request.get('sourceGeneration', '')))
            or not SHA.fullmatch(str(request.get('targetGeneration', '')))
            or not SHA.fullmatch(str(request.get('consumerProofSha256', '')))
            or not SHA.fullmatch(str(request.get('chromaSwitchReceiptSha256', '')))
            or not SHA.fullmatch(str(request.get('transitionFenceSha256', '')))
            or not isinstance(request.get('permit'), dict)
            or not SHA.fullmatch(str(request.get('permit', {}).get('ownerFenceSha256', '')))
            or not SHA.fullmatch(str(request.get('permit', {}).get('sourceReceiptSha256', '')))
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('permit', {}).get('ownerFenceNonce', '')))
            or not ID.fullmatch(str(request.get('managerServiceId', '')))
            or not ID.fullmatch(str(request.get('managerTaskId', '')))
            or not ID.fullmatch(str(request.get('managerNodeId', '')))
            or not isinstance(request.get('managerImageRef'), str)
            or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(request.get('managerImageId', '')))
            or not SHA.fullmatch(str(request.get('managerSpecSha256', '')))
            or not SHA.fullmatch(str(request.get('catalogSha256', '')))
            or any(not isinstance(request.get(key), str) or not Path(request[key]).is_absolute()
                   or '..' in Path(request[key]).parts
                   for key in ('managerDataSource', 'managerDataTarget', 'managerRepoSource',
                               'managerRepoTarget', 'webuiDataSource'))
            or not isinstance(request.get('consumerProof'), dict)
            or hashlib.sha256((json.dumps(request['consumerProof'], sort_keys=True,
                                         separators=(',', ':')) + '\n').encode()).hexdigest()
               != request['consumerProofSha256']
            or not isinstance(request.get('chromaSwitchReceipt'), dict)
            or hashlib.sha256((json.dumps(request['chromaSwitchReceipt'], sort_keys=True,
                                         separators=(',', ':')) + '\n').encode()).hexdigest()
               != request['chromaSwitchReceiptSha256']
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', str(request.get('stack', '')))
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', str(request.get('tenantStack', '')))):
        raise ValueError('embedding CAS request fields are invalid')
    _verify_remote_source_hashes(request)
    _verify_code_hashes(request['codeHashes'])
    node_id = subprocess.run(['docker', 'info', '--format', '{{.Swarm.NodeID}}'],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=15, check=True).stdout.decode('ascii').strip()
    if node_id != request['managerNodeId']:
        raise ValueError('embedding CAS job ran on an unexpected node')
    service = _docker_json('service', request['managerServiceId'])
    spec = service.get('Spec') or {}
    service_digest = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    container_spec = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
    manager_mounts = [m for m in container_spec.get('Mounts') or [] if isinstance(m, dict)
                      and m.get('Type') == 'bind']
    data_mount = [m for m in manager_mounts if m.get('Source') == request['managerDataSource']
                  and m.get('Target') == request['managerDataTarget'] and not m.get('ReadOnly', False)]
    repo_mount = [m for m in manager_mounts if m.get('Source') == request['managerRepoSource']
                  and m.get('Target') == request['managerRepoTarget'] and m.get('ReadOnly') is True]
    if (service.get('ID') != request['managerServiceId'] or service_digest != request['managerSpecSha256']
            or spec.get('Name') != request['stack'] + '_llama-cpp-reconcile'
            or container_spec.get('Image') != request['managerImageRef']
            or len(data_mount) != 1 or len(repo_mount) != 1):
        raise ValueError('ai01 manager ServiceSpec changed')
    task = _docker_json('task', request['managerTaskId'])
    if (task.get('ID') != request['managerTaskId'] or task.get('ServiceID') != request['managerServiceId']
            or task.get('NodeID') != request['managerNodeId'] or task.get('DesiredState') != 'running'
            or (task.get('Status') or {}).get('State') != 'running'
            or (task.get('Spec') or {}).get('ContainerSpec') != container_spec):
        raise ValueError('ai01 manager task changed')
    container_id = ((task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID')
    if not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id):
        raise ValueError('ai01 manager container identity is absent')
    manager_container = _docker_json('container', container_id)
    image = _docker_json('image', request['managerImageRef'])
    if (manager_container.get('Id') != container_id or manager_container.get('Image') != request['managerImageId']
            or (manager_container.get('State') or {}).get('Running') is not True
            or image.get('Id') != request['managerImageId']):
        raise ValueError('ai01 manager image mapping differs')
    expected = {key: request[key] for key in ('transactionId', 'sourceGeneration', 'targetGeneration',
                                               'consumerProofSha256', 'chromaSwitchReceiptSha256',
                                               'transitionFenceSha256')}
    expected.update({key: request['permit'][key] for key in (
        'ownerFenceNonce', 'ownerFenceSha256', 'sourceReceiptSha256')})
    _verify_permit(request['permit'], expected)
    remaining = request['permit']['expiresAt'] - int(time.time())
    if remaining <= 0:
        raise ValueError('embedding CAS permit expired before worker execution')
    monotonic_deadline = time.monotonic() + min(remaining, 240)
    _attest_openwebui(request, expected)
    relative = Path(request['modelAccessRelativePath'])
    if relative.is_absolute() or '..' in relative.parts or not relative.parts:
        raise ValueError('model-access relative path is invalid')
    # The manager image already carries this source tree as a read-only bind.
    catalog_root = REPO_ROOT / 'reconciles/llama-cpp/model-catalog'
    catalog_path = catalog_root / 'catalog.lock.json'
    if hashlib.sha256(catalog_path.read_bytes()).hexdigest() != request['catalogSha256']:
        raise ValueError('ai01 model catalog differs from transaction binding')
    sys.path[:0] = [str(REPO_ROOT / 'reconciles/llama-cpp/model-catalog'), str(REPO_ROOT / 'reconciles')]
    from embedding_candidate_config import promote_verified
    operation_lock = _acquire_operation_lock()
    _attest_manager(request)
    _attest_openwebui(request, expected)

    def verify_before_cas():
        if time.monotonic() >= monotonic_deadline:
            raise ValueError('embedding CAS permit monotonic deadline elapsed')
        _verify_permit(request['permit'], expected)
        _attest_manager(request)
        _attest_openwebui(request, expected)
        _verify_permit(request['permit'], expected)
        if hashlib.sha256(catalog_path.read_bytes()).hexdigest() != request['catalogSha256']:
            raise ValueError('ai01 model catalog changed before active CAS')
        _verify_code_hashes(request['codeHashes'])

    transaction = request['transactionId']
    state = MODEL_ROOT
    proof = request['consumerProof']
    result = promote_verified(
        '/usr/bin/docker', candidate_path=state / 'embedding-candidate.json',
        active_path=state / 'active.json', desired_path=state / 'desired.json',
        profile_path=state / 'instances.json', pins_path=state / 'image-pins.json',
        budgets_path=state / 'budgets.json', catalog_path=catalog_path,
        consumer_proof_path=Path('/dev/null'), consumer_proof=proof,
        model_access_path=DATA_ROOT / relative,
        chroma_switch_receipt_path=Path('/dev/null'),
        chroma_live_path=OPENWEBUI_ROOT / 'vector_db',
        chroma_quarantine_path=OPENWEBUI_ROOT / f'.vector-db-source-{transaction}',
        stack=request['stack'], tenant_stack=request['tenantStack'],
        lock_path=Path('/run/lock/ai-stand-local-models.lock'),
        transaction_id=transaction, source_generation=request['sourceGeneration'],
        target_generation=request['targetGeneration'], owner_ids=tuple(
            sorted(item['tenantId'] for item in proof.get('ownerProofs', []))),
        cas_permit_validator=verify_before_cas,
        chroma_switch_receipt=request['chromaSwitchReceipt'],
        chroma_node_receipt_path=OPENWEBUI_ROOT / '.ai-stand-embedding' / transaction / 'vector-switch.json',
        chroma_candidate_path=OPENWEBUI_ROOT / '.ai-stand-embedding' / transaction / 'chroma-candidate',
    )
    if (not isinstance(result, dict) or result.get('status') != 'promoted'
            or result.get('sourceGeneration') != request['sourceGeneration']
            or result.get('targetGeneration') != request['targetGeneration']):
        raise ValueError('authoritative embedding CAS returned a mismatched result')
    print(json.dumps({'version': 1, 'nonce': request['nonce'], 'status': 'promoted',
                      'sourceGeneration': request['sourceGeneration'],
                      'targetGeneration': request['targetGeneration'],
                      'activeGeneration': result['activeGeneration'],
                      'expiresAt': result['expiresAt'],
                      'operationLock': {'configId': operation_lock['configId'],
                                        'nonce': operation_lock['nonce']}},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('authoritative embedding CAS unavailable', file=sys.stderr)
        sys.exit(1)
