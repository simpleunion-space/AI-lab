#!/usr/bin/env python3
"""Read-only Open WebUI Chroma/backup attestation on its owning Swarm node.

This source is transported as a one-off Config and runs in the pinned Open
WebUI image. Its only data mount is the exact service bind root, mounted
read-only. It emits hashes, counts, and runtime identities; never file content.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import base64
import http.client
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import secrets
import shutil
import socket
import stat
import sys
import tarfile
import tempfile
import time
from urllib.parse import quote

DATA_ROOT = Path('/run/ai-stand/openwebui-data')
SCRATCH_ROOT = Path('/run/ai-stand/readback-work')
ID = re.compile(r'^[a-z0-9]{25}$')
SHA = re.compile(r'^[a-f0-9]{64}$')
IMAGE_ID = re.compile(r'^sha256:[a-f0-9]{64}$')
CONTAINER_ID = re.compile(r'^[a-f0-9]{64}$')
IMAGE_REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$')
CHROMA_REINDEX_SOURCE = 'reconciles/llama-cpp/model-migration/chroma_reindex.py'
RAG_STATUS_SOURCE = 'reconciles/llama-cpp/model-catalog/rag_status.py'
PREFLIGHT_TOKEN = Path('/run/ai-stand/openwebui-token')


def _pinned_image_reference(value: object) -> bool:
    if not isinstance(value, str) or not IMAGE_REF.fullmatch(value):
        return False
    if '@' in value:
        return bool(re.search(r'@sha256:[a-f0-9]{64}$', value))
    leaf = value.rsplit('/', 1)[-1]
    if ':' not in leaf:
        return False
    tag = leaf.rsplit(':', 1)[-1]
    return bool(tag) and tag.lower() != 'latest'


class _DockerSocketConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect('/var/run/docker.sock')


def _docker_request(path: str):
    """Use the existing local Engine API; the WebUI image need not ship Docker CLI."""
    connection = _DockerSocketConnection('localhost', timeout=15)
    try:
        connection.request('GET', path)
        response = connection.getresponse()
        data = response.read(8 * 1024 * 1024 + 1)
        if response.status != 200 or len(data) > 8 * 1024 * 1024:
            raise ValueError('Open WebUI readback identity inspection failed')
        return json.loads(data)
    finally:
        connection.close()


def _docker_json(kind: str, identity: str) -> dict:
    prefixes = {'service': ('services', ''), 'task': ('tasks', ''), 'container': ('containers', '/json'),
                'image': ('images', '/json'), 'secret': ('secrets', ''), 'config': ('configs', '')}
    if kind not in prefixes or not isinstance(identity, str) or not identity:
        raise ValueError('Open WebUI readback identity request is invalid')
    prefix, suffix = prefixes[kind]
    value = _docker_request('/' + prefix + '/' + quote(identity, safe='') + suffix)
    if not isinstance(value, dict):
        raise ValueError('Open WebUI readback identity inspection is ambiguous')
    return value


def _local_node_id() -> str:
    info = _docker_request('/info')
    node = (info.get('Swarm') or {}).get('NodeID') if isinstance(info, dict) else None
    if not isinstance(node, str) or not ID.fullmatch(node):
        raise ValueError('Open WebUI node identity is unavailable')
    return node


def preflight_source(request: object, *, docker_json=_docker_json, local_node=None,
                     data_root=DATA_ROOT, token_path=PREFLIGHT_TOKEN,
                     readonly_probe=None, status_fn=None, gateway_tasks_fn=None) -> dict:
    """Attest the live WebUI and RAG inventory on their actual owning node.

    Return only bound identities and aggregate inventory; token values and
    user documents stay on the owner. This is read-only and does not authorize
    a transition by itself.
    """
    expected = {'action', 'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId',
                'imageRef', 'dataMountSource', 'gatewayServiceId', 'gatewayServiceName', 'sourceModel'}
    if (not isinstance(request, dict) or set(request) != expected or request.get('action') != 'preflight'
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('transactionId', '')))
            or any(not ID.fullmatch(str(request.get(k, ''))) for k in
                   ('serviceId', 'taskId', 'nodeId', 'gatewayServiceId'))
            or not isinstance(request.get('serviceName'), str)
            or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,128}', request['serviceName'])
            or not isinstance(request.get('gatewayServiceName'), str)
            or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,128}', request['gatewayServiceName'])
            or not _pinned_image_reference(request.get('imageRef'))
            or not isinstance(request.get('sourceModel'), str)
            or not request['sourceModel'] or len(request['sourceModel']) > 256
            or not isinstance(request.get('dataMountSource'), str)
            or not Path(request['dataMountSource']).is_absolute()
            or '..' in Path(request['dataMountSource']).parts):
        raise ValueError('Open WebUI preflight request is invalid')
    if local_node is None:
        local_node = _local_node_id()
    if local_node != request['nodeId']:
        raise ValueError('Open WebUI preflight is running on the wrong node')
    readonly_probe = readonly_probe or _read_only_mount
    if (not readonly_probe(Path(data_root)) or not readonly_probe(Path(token_path))
            or Path(data_root).is_symlink() or not Path(data_root).is_dir()):
        raise ValueError('Open WebUI preflight data and token mounts must be read-only')
    info = Path(token_path).lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise ValueError('Open WebUI preflight token metadata is unsafe')
    token = Path(token_path).read_bytes()
    if not token or len(token) > 512 or any(c in token for c in b'\r\n \t'):
        raise ValueError('Open WebUI preflight token is invalid')
    token_text = token.decode('ascii')

    def env(container):
        rows = container.get('Env') if isinstance(container, dict) else None
        if not isinstance(rows, list):
            raise ValueError('Open WebUI preflight environment is invalid')
        result = {}
        for row in rows:
            if not isinstance(row, str) or '=' not in row:
                raise ValueError('Open WebUI preflight environment is invalid')
            key, value = row.split('=', 1)
            if not key or key in result:
                raise ValueError('Open WebUI preflight environment is ambiguous')
            result[key] = value
        return result

    service = docker_json('service', request['serviceId'])
    spec = service.get('Spec') or {}
    task = docker_json('task', request['taskId'])
    status = task.get('Status') or {}
    container_id = (status.get('ContainerStatus') or {}).get('ContainerID')
    if not CONTAINER_ID.fullmatch(str(container_id or '')):
        raise ValueError('Open WebUI preflight task container identity is invalid')
    live = docker_json('container', container_id)
    configured = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
    task_configured = (task.get('Spec') or {}).get('ContainerSpec') or {}
    mounts = [item for item in configured.get('Mounts', []) if isinstance(item, dict)
              and item.get('Target') == '/app/backend/data']
    live_mounts = [item for item in live.get('Mounts', []) if isinstance(item, dict)
                   and item.get('Destination') == '/app/backend/data']
    live_labels = (live.get('Config') or {}).get('Labels') or {}
    image = docker_json('image', request['imageRef'])
    image_id = image.get('Id')
    if (service.get('ID') != request['serviceId'] or spec.get('Name') != request['serviceName']
            or spec.get('Mode', {}).get('Replicated', {}).get('Replicas') != 1
            or task.get('ID') != request['taskId'] or task.get('ServiceID') != request['serviceId']
            or task.get('NodeID') != request['nodeId'] or task.get('DesiredState') != 'running'
            or status.get('State') != 'running' or live.get('Id') != container_id
            or live_labels.get('com.docker.swarm.service.id') != request['serviceId']
            or live_labels.get('com.docker.swarm.task.id') != request['taskId']
            or (live.get('State') or {}).get('Running') is not True
            or not IMAGE_ID.fullmatch(str(image_id or '')) or live.get('Image') != image_id
            or request['imageRef'] not in ((image.get('RepoDigests') or []) + (image.get('RepoTags') or []))
            or configured.get('Image') != request['imageRef'] or task_configured.get('Image') != request['imageRef']
            or len(mounts) != 1 or mounts[0].get('Type') != 'bind'
            or mounts[0].get('Source') != request['dataMountSource'] or len(live_mounts) != 1
            or live_mounts[0].get('Type') != 'bind'
            or live_mounts[0].get('Source') != request['dataMountSource']):
        raise ValueError('Open WebUI live task or data binding changed')
    expected_webui = {'RAG_EMBEDDING_ENGINE': 'openai', 'RAG_EMBEDDING_MODEL': request['sourceModel'],
                      'RAG_EMBEDDING_MODEL_AUTO_UPDATE': 'False',
                      'RAG_OPENAI_API_BASE_URL': 'http://agentgateway:4000/v1', 'VECTOR_DB': 'chroma'}
    for values in (env(configured), env(task_configured), env(live.get('Config') or {})):
        if (any(values.get(k) != v for k, v in expected_webui.items())
                or not hmac.compare_digest(values.get('RAG_OPENAI_API_KEY', ''), token_text)):
            raise ValueError('Open WebUI live embedding or credential binding differs')
    gateway = docker_json('service', request['gatewayServiceId'])
    gateway_spec = gateway.get('Spec') or {}
    if gateway_tasks_fn is None:
        def gateway_tasks_fn(service_id):
            filters = quote(json.dumps({'service': [service_id], 'desired-state': ['running']},
                                       separators=(',', ':')), safe='')
            rows = _docker_request('/tasks?filters=' + filters)
            if not isinstance(rows, list):
                raise ValueError('Agentgateway preflight task inventory is invalid')
            return [row.get('ID') for row in rows if isinstance(row, dict)]
    task_ids = gateway_tasks_fn(request['gatewayServiceId'])
    if len(task_ids) != 1 or not ID.fullmatch(task_ids[0]):
        raise ValueError('Agentgateway preflight task inventory is ambiguous')
    gateway_task = docker_json('task', task_ids[0])
    gateway_status = gateway_task.get('Status') or {}
    gateway_container_id = (gateway_status.get('ContainerStatus') or {}).get('ContainerID')
    gateway_live = docker_json('container', str(gateway_container_id or ''))
    gateway_labels = (gateway_live.get('Config') or {}).get('Labels') or {}
    gateway_config = ((gateway_spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
    gateway_task_config = (gateway_task.get('Spec') or {}).get('ContainerSpec') or {}
    if (gateway.get('ID') != request['gatewayServiceId'] or gateway_spec.get('Name') != request['gatewayServiceName']
            or gateway_task.get('ID') != task_ids[0]
            or gateway_task.get('ServiceID') != gateway.get('ID')
            or gateway_task.get('NodeID') != local_node or gateway_task.get('DesiredState') != 'running'
            or gateway_status.get('State') != 'running' or gateway_live.get('Id') != gateway_container_id
            or gateway_labels.get('com.docker.swarm.service.id') != request['gatewayServiceId']
            or gateway_labels.get('com.docker.swarm.task.id') != task_ids[0]
            or (gateway_live.get('State') or {}).get('Running') is not True):
        raise ValueError('Agentgateway live task binding changed')
    for values in (env(gateway_config), env(gateway_task_config), env(gateway_live.get('Config') or {})):
        if not hmac.compare_digest(values.get('AGENTGATEWAY_OPENWEBUI_TOKEN', ''), token_text):
            raise ValueError('Agentgateway live credential binding differs')
    if status_fn is None:
        raise ValueError('Open WebUI RAG preflight verifier is unavailable')
    rag = status_fn(Path(data_root) / 'webui.db', chroma_root=Path(data_root) / 'vector_db')
    if not isinstance(rag, dict):
        raise ValueError('Open WebUI RAG preflight is invalid')
    return {'transactionId': request['transactionId'], 'serviceId': request['serviceId'],
            'taskId': request['taskId'], 'nodeId': local_node, 'imageId': image_id,
            'serviceSpecSha256': hashlib.sha256(json.dumps(spec, sort_keys=True,
                                                          separators=(',', ':')).encode()).hexdigest(),
            'gatewayServiceId': gateway['ID'], 'gatewayTaskId': gateway_task['ID'],
            'bindingVerified': True, 'rag': rag}


def attest_completed_job(request: object, *, docker_json=_docker_json, local_node=None) -> dict:
    """Attest a completed WebUI job container on the node that ran it."""
    expected = {'action', 'transactionId', 'serviceId', 'taskId', 'nodeId',
                'containerId', 'imageRef', 'imageId', 'serviceSpecSha256'}
    if (not isinstance(request, dict) or set(request) != expected or request.get('action') != 'completed-job-identity'
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('transactionId', '')))
            or any(not ID.fullmatch(str(request.get(k, ''))) for k in ('serviceId', 'taskId', 'nodeId'))
            or not CONTAINER_ID.fullmatch(str(request.get('containerId', '')))
            or not IMAGE_ID.fullmatch(str(request.get('imageId', '')))
            or not SHA.fullmatch(str(request.get('serviceSpecSha256', '')))
            or not _pinned_image_reference(request.get('imageRef'))):
        raise ValueError('Open WebUI backup attestation request is invalid')
    if local_node is None:
        local_node = _local_node_id()
    if local_node != request['nodeId']:
        raise ValueError('Open WebUI backup attestation ran on the wrong node')
    service = docker_json('service', request['serviceId'])
    spec = service.get('Spec') or {}
    task = docker_json('task', request['taskId'])
    state = task.get('Status') or {}
    container = docker_json('container', request['containerId'])
    labels = (container.get('Config') or {}).get('Labels') or {}
    image = docker_json('image', request['imageRef'])
    actual_sha = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if (service.get('ID') != request['serviceId'] or actual_sha != request['serviceSpecSha256']
            or task.get('ID') != request['taskId'] or task.get('ServiceID') != request['serviceId']
            or task.get('NodeID') != local_node or task.get('DesiredState') != 'complete'
            or state.get('State') != 'complete'
            or (state.get('ContainerStatus') or {}).get('ContainerID') != request['containerId']
            or (task.get('Spec') or {}).get('ContainerSpec', {}).get('Image') != request['imageRef']
            or container.get('Id') != request['containerId'] or container.get('Image') != request['imageId']
            or (container.get('State') or {}).get('Running') is not False
            or (container.get('State') or {}).get('ExitCode') != 0
            or labels.get('com.docker.swarm.service.id') != request['serviceId']
            or labels.get('com.docker.swarm.task.id') != request['taskId']
            or image.get('Id') != request['imageId']
            or request['imageRef'] not in ((image.get('RepoTags') or []) + (image.get('RepoDigests') or []))):
        raise ValueError('Open WebUI completed backup task identity differs')
    return {'transactionId': request['transactionId'], 'serviceId': request['serviceId'],
            'taskId': request['taskId'], 'nodeId': local_node, 'containerId': request['containerId'],
            'imageId': request['imageId'], 'serviceSpecSha256': actual_sha, 'verified': True}


def attest_stopped_consumer(request: object, *, docker_json=_docker_json, local_node=None) -> dict:
    """Attest the exact stopped WebUI container and image on its owner node."""
    expected = {'action', 'transactionId', 'serviceId', 'taskId', 'nodeId',
                'containerId', 'imageRef', 'imageId', 'serviceSpecSha256'}
    if (not isinstance(request, dict) or set(request) != expected
            or request.get('action') != 'stopped-consumer-identity'
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('transactionId', '')))
            or any(not ID.fullmatch(str(request.get(k, ''))) for k in ('serviceId', 'taskId', 'nodeId'))
            or not CONTAINER_ID.fullmatch(str(request.get('containerId', '')))
            or not IMAGE_ID.fullmatch(str(request.get('imageId', '')))
            or not SHA.fullmatch(str(request.get('serviceSpecSha256', '')))
            or not _pinned_image_reference(request.get('imageRef'))):
        raise ValueError('stopped WebUI identity request is invalid')
    local_node = _local_node_id() if local_node is None else local_node
    service = docker_json('service', request['serviceId'])
    spec = service.get('Spec') or {}
    task = docker_json('task', request['taskId'])
    state = task.get('Status') or {}
    container = docker_json('container', request['containerId'])
    labels = (container.get('Config') or {}).get('Labels') or {}
    image = docker_json('image', request['imageRef'])
    image_refs = image.get('RepoDigests') if '@' in request['imageRef'] else image.get('RepoTags')
    digest = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if (local_node != request['nodeId'] or service.get('ID') != request['serviceId']
            or digest != request['serviceSpecSha256']
            or spec.get('Mode', {}).get('Replicated', {}).get('Replicas') != 0
            or ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}).get('Image') != request['imageRef']
            or task.get('ID') != request['taskId'] or task.get('ServiceID') != request['serviceId']
            or task.get('NodeID') != local_node or task.get('DesiredState') not in ('shutdown', 'complete')
            or state.get('State') not in ('shutdown', 'complete', 'failed', 'rejected', 'remove')
            or (state.get('ContainerStatus') or {}).get('ContainerID') != request['containerId']
            or ((task.get('Spec') or {}).get('ContainerSpec') or {}).get('Image') != request['imageRef']
            or container.get('Id') != request['containerId'] or container.get('Image') != request['imageId']
            or (container.get('State') or {}).get('Running') is not False
            or labels.get('com.docker.swarm.service.id') != request['serviceId']
            or labels.get('com.docker.swarm.task.id') != request['taskId']
            or image.get('Id') != request['imageId'] or request['imageRef'] not in (image_refs or [])):
        raise ValueError('stopped WebUI identity differs')
    return {key: request[key] for key in ('transactionId', 'serviceId', 'taskId', 'nodeId',
            'containerId', 'imageId', 'serviceSpecSha256')} | {'verified': True}


def attest_live_consumer(request: object, *, docker_json=_docker_json, local_node=None) -> dict:
    """Hash and verify a live WebUI container without exporting its environment."""
    expected = {'action', 'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId', 'imageRef',
                'imageId', 'dataMountSource', 'expectedModel', 'serviceSpecSha256', 'taskSpecSha256'}
    if (not isinstance(request, dict) or set(request) != expected
            or request.get('action') != 'live-consumer-identity'
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('transactionId', '')))
            or any(not ID.fullmatch(str(request.get(k, ''))) for k in ('serviceId', 'taskId', 'nodeId'))
            or not IMAGE_ID.fullmatch(str(request.get('imageId', '')))
            or any(not SHA.fullmatch(str(request.get(k, ''))) for k in ('serviceSpecSha256', 'taskSpecSha256'))
            or not _pinned_image_reference(request.get('imageRef'))
            or not isinstance(request.get('serviceName'), str)
            or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', request['serviceName'])
            or not isinstance(request.get('expectedModel'), str) or not request['expectedModel']
            or not isinstance(request.get('dataMountSource'), str)
            or not Path(request['dataMountSource']).is_absolute()
            or '..' in Path(request['dataMountSource']).parts):
        raise ValueError('live WebUI identity request is invalid')
    if local_node is None:
        local_node = _local_node_id()
    if local_node != request['nodeId']:
        raise ValueError('live WebUI identity job ran on the wrong node')
    service = docker_json('service', request['serviceId'])
    spec = service.get('Spec') or {}
    task = docker_json('task', request['taskId'])
    task_spec = task.get('Spec') or {}
    status = task.get('Status') or {}
    container_id = (status.get('ContainerStatus') or {}).get('ContainerID', '')
    if not CONTAINER_ID.fullmatch(str(container_id)):
        raise ValueError('live WebUI container identity is invalid')
    container = docker_json('container', container_id)
    image = docker_json('image', request['imageRef'])
    image_refs = image.get('RepoDigests') if '@' in request['imageRef'] else image.get('RepoTags')
    if image.get('Id') != request['imageId'] or request['imageRef'] not in (image_refs or []):
        raise ValueError('live WebUI image reference differs from its immutable image ID')
    container_config = container.get('Config') or {}
    labels = container_config.get('Labels') or {}
    service_config = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
    task_config = task_spec.get('ContainerSpec') or {}
    source = request['dataMountSource']
    service_mounts = [m for m in service_config.get('Mounts', []) if isinstance(m, dict)
                      and m.get('Target') == '/app/backend/data']
    live_mounts = [m for m in container.get('Mounts', []) if isinstance(m, dict)
                   and m.get('Destination') == '/app/backend/data']
    service_sha = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    task_sha = hashlib.sha256(json.dumps(task_spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if (service.get('ID') != request['serviceId'] or spec.get('Name') != request['serviceName']
            or spec.get('Mode', {}).get('Replicated', {}).get('Replicas') != 1
            or service_sha != request['serviceSpecSha256'] or task_sha != request['taskSpecSha256']
            or service_config.get('Image') != request['imageRef'] or task_config.get('Image') != request['imageRef']
            or task.get('ID') != request['taskId'] or task.get('ServiceID') != request['serviceId']
            or task.get('NodeID') != local_node or task.get('DesiredState') != 'running'
            or status.get('State') != 'running' or container.get('Id') != container_id
            or container.get('Image') != request['imageId'] or (container.get('State') or {}).get('Running') is not True
            or ((container.get('State') or {}).get('Health') or {}).get('Status') != 'healthy'
            or labels.get('com.docker.swarm.service.id') != request['serviceId']
            or labels.get('com.docker.swarm.task.id') != request['taskId']
            or len(service_mounts) != 1 or service_mounts[0].get('Type') != 'bind'
            or service_mounts[0].get('Source') != source or len(live_mounts) != 1
            or live_mounts[0].get('Type') != 'bind' or live_mounts[0].get('Source') != source):
        raise ValueError('live WebUI identity differs')
    for current in (service_config, task_config, container_config):
        env = current.get('Env')
        if not isinstance(env, list):
            raise ValueError('live WebUI environment is unavailable')
        models = [item.partition('=')[2] for item in env
                  if isinstance(item, str) and item.startswith('RAG_EMBEDDING_MODEL=')]
        if models != [request['expectedModel']]:
            raise ValueError('live WebUI model binding differs')
    return {'transactionId': request['transactionId'], 'serviceId': request['serviceId'],
            'taskId': request['taskId'], 'nodeId': local_node, 'imageId': request['imageId'],
            'containerId': container_id, 'serviceSpecSha256': service_sha, 'taskSpecSha256': task_sha,
            'healthVerified': True,
            'containerEnvSha256': hashlib.sha256(json.dumps(
                container_config.get('Env'), sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
            'containerConfigSha256': hashlib.sha256(json.dumps(
                container_config, sort_keys=True, separators=(',', ':')).encode()).hexdigest(), 'verified': True}


def attest_source_tree(request: object, *, docker_json=_docker_json, local_node=None,
                       data_root=DATA_ROOT, readonly_probe=None, tasks_fn=None) -> dict:
    """Hash the source Chroma tree on its owning node, with the mount read-only."""
    expected = {'action', 'transactionId', 'serviceId', 'serviceName', 'nodeId', 'imageRef',
                'dataMountSource', 'serviceSpecSha256', 'expectedReplicas'}
    if (not isinstance(request, dict) or set(request) != expected or request.get('action') != 'source-tree-identity'
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('transactionId', '')))
            or any(not ID.fullmatch(str(request.get(k, ''))) for k in ('serviceId', 'nodeId'))
            or not SHA.fullmatch(str(request.get('serviceSpecSha256', '')))
            or not _pinned_image_reference(request.get('imageRef'))
            or not isinstance(request.get('serviceName'), str)
            or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', request['serviceName'])
            or type(request.get('expectedReplicas')) is not int or request['expectedReplicas'] not in (0, 1)
            or not isinstance(request.get('dataMountSource'), str)
            or not Path(request['dataMountSource']).is_absolute()
            or '..' in Path(request['dataMountSource']).parts):
        raise ValueError('source Chroma attestation request is invalid')
    local_node = _local_node_id() if local_node is None else local_node
    if local_node != request['nodeId'] or not (readonly_probe or _read_only_mount)(Path(data_root)):
        raise ValueError('source Chroma attestation is not on its read-only owning node')
    service = docker_json('service', request['serviceId'])
    spec = service.get('Spec') or {}
    container = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
    mounts = [m for m in container.get('Mounts', []) if isinstance(m, dict)
              and m.get('Target') == '/app/backend/data']
    digest = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if (service.get('ID') != request['serviceId'] or spec.get('Name') != request['serviceName']
            or digest != request['serviceSpecSha256'] or container.get('Image') != request['imageRef']
            or spec.get('Mode', {}).get('Replicated', {}).get('Replicas') != request['expectedReplicas']
            or len(mounts) != 1 or mounts[0].get('Type') != 'bind'
            or mounts[0].get('Source') != request['dataMountSource']):
        raise ValueError('source Chroma service identity changed')
    if request['expectedReplicas'] == 0:
        if tasks_fn is None:
            def tasks_fn(service_id):
                filters = quote(json.dumps({'service': [service_id]}, separators=(',', ':')), safe='')
                return _docker_request('/tasks?filters=' + filters)
        tasks = tasks_fn(request['serviceId'])
        terminal = {'complete', 'shutdown', 'failed', 'rejected', 'orphaned', 'remove'}
        if not isinstance(tasks, list) or any(not isinstance(t, dict) or
                t.get('ServiceID') != request['serviceId'] or
                (t.get('Status') or {}).get('State') not in terminal for t in tasks):
            raise ValueError('source Chroma still has a live or unknown writer task')
    source = Path(data_root) / 'vector_db'
    tree_sha = _tree_digest(source)
    # Recheck the ServiceSpec after reading so a concurrent writer transition
    # cannot turn a read-only proof into a valid stopped-writer receipt.
    after = docker_json('service', request['serviceId'])
    if after.get('ID') != service.get('ID') or after.get('Spec') != spec:
        raise ValueError('source Chroma service changed during readback')
    return {'transactionId': request['transactionId'], 'serviceId': request['serviceId'],
            'nodeId': local_node, 'serviceSpecSha256': digest,
            'sourceTreeSha256': tree_sha, 'verified': True}


def _sha256(path: Path) -> str:
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1):
        raise ValueError('Open WebUI backup archive metadata is unsafe')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino, opened.st_size) != (info.st_dev, info.st_ino, info.st_size):
            raise ValueError('Open WebUI backup archive changed during readback')
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if after.st_mtime_ns != opened.st_mtime_ns:
            raise ValueError('Open WebUI backup archive changed during readback')
    return digest.hexdigest()


def _tree_digest(root: Path) -> str:
    if root.is_symlink() or not root.is_dir():
        raise ValueError('Chroma candidate is not a real directory')
    entries = []
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in tuple(directories):
            path = current_path / name
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise ValueError('Chroma candidate contains an unsupported directory')
            entries.append({'type': 'directory', 'path': path.relative_to(root).as_posix()})
        for name in files:
            path = current_path / name
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or before.st_nlink != 1:
                raise ValueError('Chroma candidate contains an unsupported file')
            digest = hashlib.sha256()
            with path.open('rb') as stream:
                opened = os.fstat(stream.fileno())
                if (opened.st_dev, opened.st_ino, opened.st_size) != (
                        before.st_dev, before.st_ino, before.st_size):
                    raise ValueError('Chroma candidate changed during readback')
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
                if after.st_mtime_ns != opened.st_mtime_ns:
                    raise ValueError('Chroma candidate changed during readback')
            entries.append({'type': 'file', 'path': path.relative_to(root).as_posix(),
                            'sha256': digest.hexdigest()})
    entries.sort(key=lambda row: (row['path'], row['type']))
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _private_artifact_parents(path: Path) -> None:
    directory = path.parent
    while directory != DATA_ROOT:
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError('Open WebUI transaction artifact directory is not root-private')
        directory = directory.parent
    info = DATA_ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError('Open WebUI node-local data mount is not a real directory')


def _read_only_mount(path: Path) -> bool:
    """Require the exact worker bind mount to have the kernel's read-only flag."""
    try:
        mountinfo = Path('/proc/self/mountinfo').read_text(encoding='ascii')
    except OSError:
        return False
    expected = str(path).replace('\\', '\\134').replace(' ', '\\040').replace('\t', '\\011')
    matches = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) < 10:
            continue
        if fields[4] == expected:
            separator = fields.index('-') if '-' in fields else len(fields)
            mount_options = set(fields[5].split(','))
            super_options = set(fields[separator + 3].split(',')) if separator + 3 < len(fields) else set()
            matches.append('ro' in mount_options or 'ro' in super_options)
    return len(matches) == 1 and matches[0]


def _read_write_mount(path: Path) -> bool:
    try:
        mountinfo = Path('/proc/self/mountinfo').read_text(encoding='ascii')
    except OSError:
        return False
    expected = str(path).replace('\\', '\\134').replace(' ', '\\040').replace('\t', '\\011')
    matches = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) < 10 or fields[4] != expected:
            continue
        separator = fields.index('-') if '-' in fields else len(fields)
        mount_options = set(fields[5].split(','))
        super_options = set(fields[separator + 3].split(',')) if separator + 3 < len(fields) else set()
        matches.append('rw' in mount_options or 'rw' in super_options)
    return len(matches) == 1 and matches[0]


def _validate_request(request: object, *, action: str) -> dict:
    identity = {'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId', 'imageRef', 'imageId',
                'serviceSpecSha256', 'dataMountSource'}
    if action == 'backup':
        expected = identity | {'action', 'archiveRelativePath', 'scratchRelativePath',
                               'archiveSha256', 'databaseSha256',
                               'chromaInventorySha256', 'collections', 'records'}
    elif action == 'terminal-readback':
        expected = identity | {'action', 'serviceVersion', 'taskSpecSha256',
                               'containerConfigSha256', 'targetModel',
                               'sourceServiceId', 'sourceTaskId', 'sourceNodeId', 'sourceImageId',
                               'sourceServiceSpecSha256',
                               'archiveRelativePath', 'scratchRelativePath',
                               'archiveSha256', 'sourceInventorySha256',
                               'sourceCollections', 'sourceRecords', 'targetDimensions',
                               'sourceGeneration', 'targetGeneration', 'candidateInventorySha256',
                               'candidateTreeSha256', 'candidateReceiptRelativePath',
                               'candidateReceiptSha256', 'collections', 'records'}
    elif action == 'source-terminal-readback':
        expected = identity | {'action', 'serviceVersion', 'taskSpecSha256',
                               'containerConfigSha256', 'sourceModel', 'sourceDimensions',
                               'archiveRelativePath', 'scratchRelativePath', 'archiveSha256',
                               'sourceInventorySha256', 'sourceCollections', 'sourceRecords',
                               'sourceGeneration', 'targetGeneration'}
    elif action == 'candidate':
        expected = identity | {'action', 'candidateRelativePath', 'candidateTreeSha256',
                               'candidateInventorySha256', 'dimensions', 'collections', 'records'}
    else:
        raise ValueError('Open WebUI readback action is unsupported')
    if (not isinstance(request, dict) or set(request) != expected or request.get('action') != action
            or not re.fullmatch(r'[0-9a-f]{24}', str(request.get('transactionId', '')))
            or request.get('serviceName') != 'ai-stand_openwebui'
            or not ID.fullmatch(str(request.get('serviceId', '')))
            or not ID.fullmatch(str(request.get('taskId', '')))
            or not ID.fullmatch(str(request.get('nodeId', '')))
            or not isinstance(request.get('imageRef'), str) or not IMAGE_REF.fullmatch(request['imageRef'])
            or not isinstance(request.get('imageId'), str) or not IMAGE_ID.fullmatch(request['imageId'])
            or not SHA.fullmatch(str(request.get('serviceSpecSha256', '')))
            or not isinstance(request.get('dataMountSource'), str)
            or not Path(request['dataMountSource']).is_absolute()
            or '..' in Path(request['dataMountSource']).parts
            or any(char in request['dataMountSource'] for char in (',', '\n', '\r'))):
        raise ValueError('Open WebUI readback request identity is invalid')
    rel_key = 'candidateRelativePath' if action == 'candidate' else 'archiveRelativePath'
    expected_path = (f'.ai-stand-embedding/{request["transactionId"]}/chroma-candidate'
                     if action == 'candidate' else
                     f'.ai-stand-embedding/{request["transactionId"]}/backup/{request["transactionId"]}.tar')
    if request.get(rel_key) != expected_path:
        raise ValueError('Open WebUI readback artifact path differs from the transaction')
    if action == 'backup' and request.get('scratchRelativePath') != (
            f'.ai-stand-embedding/{request["transactionId"]}/readback-work'):
        raise ValueError('Open WebUI readback scratch path differs from the transaction')
    if action == 'source-terminal-readback':
        if (request.get('scratchRelativePath') !=
                f'.ai-stand-embedding/{request["transactionId"]}/readback-work'
                or type(request.get('serviceVersion')) is not int or request['serviceVersion'] < 1
                or type(request.get('sourceDimensions')) is not int
                or not 1 <= request['sourceDimensions'] <= 65536
                or type(request.get('sourceCollections')) is not int or request['sourceCollections'] < 0
                or type(request.get('sourceRecords')) is not int or request['sourceRecords'] < 0
                or not isinstance(request.get('sourceModel'), str) or not request['sourceModel']):
            raise ValueError('source terminal Chroma readback parameters are invalid')
        for key in ('taskSpecSha256', 'containerConfigSha256', 'sourceGeneration', 'targetGeneration'):
            if not SHA.fullmatch(str(request.get(key, ''))):
                raise ValueError('source terminal WebUI identity digest is invalid')
    if action == 'terminal-readback':
        if (request.get('scratchRelativePath') !=
                f'.ai-stand-embedding/{request["transactionId"]}/readback-work'
                or type(request.get('serviceVersion')) is not int or request['serviceVersion'] < 1
                or type(request.get('sourceCollections')) is not int or request['sourceCollections'] < 0
                or type(request.get('sourceRecords')) is not int or request['sourceRecords'] < 0
                or type(request.get('targetDimensions')) is not int
                or not 1 <= request['targetDimensions'] <= 65536
                or type(request.get('collections')) is not int or request['collections'] < 0
                or type(request.get('records')) is not int or request['records'] < 0
                or not isinstance(request.get('targetModel'), str) or not request['targetModel']):
            raise ValueError('terminal Chroma readback parameters are invalid')
        for key in ('taskSpecSha256', 'containerConfigSha256', 'sourceGeneration',
                    'targetGeneration', 'candidateInventorySha256', 'candidateTreeSha256',
                    'candidateReceiptSha256', 'sourceServiceSpecSha256'):
            if not SHA.fullmatch(str(request.get(key, ''))):
                raise ValueError('terminal WebUI identity digest is invalid')
        if any(not ID.fullmatch(str(request.get(key, '')))
               for key in ('sourceServiceId', 'sourceTaskId', 'sourceNodeId')):
            raise ValueError('historical WebUI source identity is invalid')
        if not IMAGE_ID.fullmatch(str(request.get('sourceImageId', ''))):
            raise ValueError('historical WebUI source image identity is invalid')
        if request.get('candidateReceiptRelativePath') != (
                f'.ai-stand-embedding/{request["transactionId"]}/candidate-receipt/receipt.json'):
            raise ValueError('terminal candidate receipt path differs from the transaction')
    digest_keys = (('archiveSha256', 'sourceInventorySha256')
                   if action in ('terminal-readback', 'source-terminal-readback') else
                   (('archiveSha256', 'databaseSha256', 'chromaInventorySha256') if action == 'backup' else
                    ('candidateTreeSha256', 'candidateInventorySha256')))
    if any(not SHA.fullmatch(str(request.get(key, ''))) for key in digest_keys):
        raise ValueError('Open WebUI readback digest is invalid')
    count_keys = (('sourceCollections', 'sourceRecords') if action == 'source-terminal-readback'
                  else ('collections', 'records'))
    for key in count_keys:
        if type(request.get(key)) is not int or not 0 <= request[key] <= 100_000_000:
            raise ValueError('Open WebUI readback counts are invalid')
    if action == 'candidate' and (type(request.get('dimensions')) is not int
                                  or not 1 <= request['dimensions'] <= 65536):
        raise ValueError('Open WebUI candidate dimension is invalid')
    return request


def _validate_candidate_receipt_request(request: object) -> dict:
    """Validate the candidate build binding before making its node-local receipt durable.

    The receipt is historical evidence for the immutable artifact. Its embedded
    inference authorization has a short expiry and is never a promotion token.
    """
    expected = {
        'action', 'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId',
        'imageRef', 'imageId', 'serviceSpecSha256', 'dataMountSource',
        'candidateRelativePath', 'archiveRelativePath', 'sourceGeneration', 'targetGeneration', 'targetModel',
        'dimensions', 'archiveSha256', 'sourceInventorySha256',
        'candidateInventorySha256', 'candidateTreeSha256', 'collections', 'records',
        'jobServiceId', 'jobServiceName', 'jobTaskId', 'jobContainerId', 'jobNodeId',
        'jobImageRef', 'jobImageId', 'jobNetworkId', 'jobSecretId', 'jobSecretName',
        'jobConfigId', 'jobScriptSha256', 'jobServiceSpecSha256', 'tokenSha256',
        'leaseGeneratedAt', 'leaseExpiresAt',
    }
    if not isinstance(request, dict) or set(request) != expected or request.get('action') != 'candidate-receipt':
        raise ValueError('Open WebUI candidate receipt request fields differ')
    identity = {key: request[key] for key in (
        'action', 'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId',
        'imageRef', 'imageId', 'serviceSpecSha256', 'dataMountSource')}
    identity['action'] = 'prepare'
    _validate_prepare_request(identity)
    tx = request['transactionId']
    if request['candidateRelativePath'] != f'.ai-stand-embedding/{tx}/chroma-candidate':
        raise ValueError('Open WebUI candidate receipt path differs from its transaction')
    if request['archiveRelativePath'] != f'.ai-stand-embedding/{tx}/backup/{tx}.tar':
        raise ValueError('Open WebUI candidate archive path differs from its transaction')
    for key in ('sourceGeneration', 'targetGeneration'):
        if not SHA.fullmatch(str(request[key])):
            raise ValueError('Open WebUI candidate generation binding is invalid')
    if (not isinstance(request['targetModel'], str) or not request['targetModel']
            or len(request['targetModel']) > 255 or any(ch in request['targetModel'] for ch in '\r\n\x00')):
        raise ValueError('Open WebUI target model binding is invalid')
    if type(request['dimensions']) is not int or not 1 <= request['dimensions'] <= 65536:
        raise ValueError('Open WebUI candidate dimension is invalid')
    for key in ('archiveSha256', 'sourceInventorySha256', 'candidateInventorySha256',
                'jobScriptSha256', 'jobServiceSpecSha256', 'tokenSha256'):
        if not SHA.fullmatch(str(request[key])):
            raise ValueError('Open WebUI candidate receipt digest is invalid')
    if request['candidateTreeSha256'] is not None and not SHA.fullmatch(str(request['candidateTreeSha256'])):
        raise ValueError('Open WebUI candidate tree digest is invalid')
    for key in ('jobServiceId', 'jobTaskId', 'jobNodeId', 'jobSecretId', 'jobConfigId'):
        if not ID.fullmatch(str(request[key])):
            raise ValueError('Open WebUI candidate job identity is invalid')
    if not CONTAINER_ID.fullmatch(str(request['jobContainerId'])):
        raise ValueError('Open WebUI candidate container identity is invalid')
    if (request['jobNodeId'] != request['nodeId']
            or request['jobServiceName'] != f'ai-stand-embed-webui-candidate-{tx}'
            or not isinstance(request['jobSecretName'], str)
            or request['jobSecretName'] != f'ai-stand-rag-{tx}-{request["tokenSha256"][:12]}'
            or not IMAGE_REF.fullmatch(str(request['jobImageRef']))
            or not IMAGE_ID.fullmatch(str(request['jobImageId']))
            or not ID.fullmatch(str(request['jobNetworkId']))):
        raise ValueError('Open WebUI candidate job binding differs')
    if (type(request['collections']) is not int or not 0 <= request['collections'] <= 100_000_000
            or type(request['records']) is not int or not 0 <= request['records'] <= 100_000_000):
        raise ValueError('Open WebUI candidate receipt counts are invalid')
    if (type(request['leaseGeneratedAt']) is not int or type(request['leaseExpiresAt']) is not int
            or request['leaseGeneratedAt'] < 0
            or not request['leaseGeneratedAt'] < request['leaseExpiresAt']
            or request['leaseExpiresAt'] - request['leaseGeneratedAt'] > 120):
        raise ValueError('Open WebUI candidate inference authorization window is invalid')
    return request


def _candidate_job_attestation(request: dict, docker_json=_docker_json) -> dict:
    service = docker_json('service', request['jobServiceId'])
    task = docker_json('task', request['jobTaskId'])
    container = docker_json('container', request['jobContainerId'])
    spec = service.get('Spec') or {}
    task_status = task.get('Status') or {}
    container_spec = (spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}
    networks = {(item or {}).get('Target') for item in (spec.get('TaskTemplate') or {}).get('Networks') or []}
    labels = spec.get('Labels') or {}
    container_labels = (container.get('Config') or {}).get('Labels') or {}
    secrets = container_spec.get('Secrets') or []
    configs = container_spec.get('Configs') or []
    mounts = container_spec.get('Mounts') or []
    expected_mounts = {
        ('bind', str(Path(request['dataMountSource']) / PurePosixPath(request['archiveRelativePath'])),
         '/run/ai-stand/openwebui.tar', True),
        ('bind', str(Path(request['dataMountSource']) / '.ai-stand-embedding' / request['transactionId'] / 'chroma-candidate-work'),
         '/run/ai-stand/work', False),
        ('bind', str(Path(request['dataMountSource']) / PurePosixPath(request['candidateRelativePath'])),
         '/run/ai-stand/candidate', False),
        ('tmpfs', '', '/tmp', False),
    }
    actual_mounts = {(item.get('Type'), item.get('Source', ''), item.get('Target'),
                      bool(item.get('ReadOnly', False))) for item in mounts if isinstance(item, dict)}
    if (service.get('ID') != request['jobServiceId'] or spec.get('Name') != request['jobServiceName']
            or (service.get('Version') or {}).get('Index', 0) <= 0
            or labels.get('ai-stand.embedding-transaction') != request['transactionId']
            or labels.get('ai-stand.embedding-purpose') != 'chroma-candidate'
            or task.get('ID') != request['jobTaskId'] or task.get('ServiceID') != request['jobServiceId']
            or task.get('NodeID') != request['jobNodeId'] or task.get('DesiredState') != 'complete'
            or task_status.get('State') != 'complete'
            or (task.get('Spec') or {}).get('ContainerSpec') != container_spec
            or (task_status.get('ContainerStatus') or {}).get('ContainerID') != request['jobContainerId']
            or container.get('Id') != request['jobContainerId']
            or container.get('Image') != request['jobImageId']
            or (container.get('State') or {}).get('ExitCode') != 0
            or container_labels.get('com.docker.swarm.service.id') != request['jobServiceId']
            or container_labels.get('com.docker.swarm.task.id') != request['jobTaskId']
            or container_spec.get('Image') != request['jobImageRef']
            or container_spec.get('Command') != ['python3']
            or container_spec.get('User') != '0:0' or container_spec.get('ReadOnly') is not True
            or container_spec.get('Env') or container_spec.get('CapabilityAdd')
            or set(container_spec.get('CapabilityDrop') or []) not in ({'ALL'}, {'CAP_ALL'})
            or container_spec.get('Args') != [
                '/run/configs/chroma_reindex.py', 'candidate',
                '--archive-path', '/run/ai-stand/openwebui.tar', '--work-directory', '/run/ai-stand/work',
                '--archive-sha256', request['archiveSha256'],
                '--candidate-path', '/run/ai-stand/candidate', '--token-file', '/run/secrets/rag-migration-token',
                '--model', 'migration/embedding-' + request['targetGeneration'][:24],
                '--dimensions', str(request['dimensions']),
                '--source-inventory-sha256', request['sourceInventorySha256'],
            ]
            or actual_mounts != expected_mounts or len(mounts) != len(expected_mounts)
            or networks != {request['jobNetworkId']}
            or len(secrets) != 1 or secrets[0].get('SecretID') != request['jobSecretId']
            or (secrets[0].get('File') or {}).get('Name') != 'rag-migration-token'
            or str((secrets[0].get('File') or {}).get('UID')) != '0'
            or str((secrets[0].get('File') or {}).get('GID')) != '0'
            or (secrets[0].get('File') or {}).get('Mode') != 0o400
            or len(configs) != 1 or configs[0].get('ConfigID') != request['jobConfigId']
            or (configs[0].get('File') or {}).get('Name') != '/run/configs/chroma_reindex.py'
            or (configs[0].get('File') or {}).get('Mode') not in (0o444, 0o400)
            or (spec.get('Mode') or {}).get('ReplicatedJob', {}).get('TotalCompletions') != 1
            or (spec.get('Mode') or {}).get('ReplicatedJob', {}).get('MaxConcurrent') != 1
            or (spec.get('TaskTemplate') or {}).get('Placement', {}).get('Constraints')
               != [f'node.id=={request["jobNodeId"]}']
            or (spec.get('TaskTemplate') or {}).get('RestartPolicy', {}).get('Condition') != 'none'
            or (spec.get('EndpointSpec') or {}).get('Ports')):
        raise ValueError('Open WebUI candidate job task or artifact mount attestation differs')
    secret = docker_json('secret', request['jobSecretId'])
    secret_spec = secret.get('Spec') or {}
    secret_labels = secret_spec.get('Labels') or {}
    if (secret.get('ID') != request['jobSecretId']
            or secret_spec.get('Name') != request['jobSecretName']
            or secret_labels.get('ai-stand.embedding-transaction') != request['transactionId']
            or secret_labels.get('ai-stand.embedding-purpose') != 'chroma-candidate'):
        raise ValueError('Open WebUI candidate Secret identity differs')
    config = docker_json('config', request['jobConfigId'])
    config_spec = config.get('Spec') or {}
    config_labels = config_spec.get('Labels') or {}
    try:
        config_digest = hashlib.sha256(base64.b64decode(config_spec.get('Data', ''), validate=True)).hexdigest()
    except (ValueError, TypeError) as error:
        raise ValueError('Open WebUI candidate script Config is invalid') from error
    if (config.get('ID') != request['jobConfigId'] or config_digest != request['jobScriptSha256']
            or config_labels.get('ai-stand.embedding-transaction') != request['transactionId']
            or config_labels.get('ai-stand.embedding-purpose') != 'chroma-candidate'):
        raise ValueError('Open WebUI candidate script Config identity differs')
    image = docker_json('image', request['jobImageId'])
    if image.get('Id') != request['jobImageId']:
        raise ValueError('Open WebUI candidate image config identity differs')
    if '@sha256:' in request['jobImageRef']:
        repo_digests = image.get('RepoDigests') or []
        if request['jobImageRef'] not in repo_digests:
            raise ValueError('Open WebUI candidate image manifest is not bound to its config image')
    service_sha = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if service_sha != request['jobServiceSpecSha256']:
        raise ValueError('Open WebUI candidate job service spec digest differs')
    return {'service': service, 'task': task, 'container': container, 'serviceSpecSha256': service_sha}


def persist_candidate_receipt(request: dict, docker_json=_docker_json, *, inventory_fn=None,
                              extractor_module=None, clock_fn=None,
                              readonly_probe=_read_only_mount,
                              receipt_writable_probe=_read_write_mount) -> dict:
    """Read back and atomically persist a candidate receipt on the owning node.

    Repeated calls are idempotent only for byte-identical evidence. A changed
    tree, job identity, model/generation binding, or proof window is rejected.
    """
    request = _validate_candidate_receipt_request(request)
    now = int((clock_fn or time.time)())
    if not readonly_probe(DATA_ROOT):
        raise ValueError('Open WebUI candidate data bind must remain read-only')
    artifact = DATA_ROOT / PurePosixPath(request['candidateRelativePath'])
    if not artifact.resolve(strict=True).is_relative_to(DATA_ROOT.resolve(strict=True)):
        raise ValueError('Open WebUI candidate path escaped its node-local mount')
    _private_artifact_parents(artifact / 'placeholder')
    info = artifact.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0 \
            or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('Open WebUI candidate directory is unsafe')
    tree_sha = _tree_digest(artifact)
    module = extractor_module or _chroma_reindex_module()
    inventory = (inventory_fn or module.inventory)(artifact, require_private=True)
    if ((request['candidateTreeSha256'] is not None and tree_sha != request['candidateTreeSha256'])
            or inventory.get('inventorySha256') != request['candidateInventorySha256']
            or inventory.get('dimensions') != request['dimensions']
            or inventory.get('collections') != request['collections']
            or inventory.get('records') != request['records']):
        raise ValueError('Open WebUI candidate artifact differs from build receipt')
    transaction_dir = DATA_ROOT / '.ai-stand-embedding' / request['transactionId']
    receipt_dir = transaction_dir / 'candidate-receipt'
    receipt_path = receipt_dir / 'receipt.json'
    if not receipt_writable_probe(receipt_dir):
        raise ValueError('Open WebUI candidate receipt directory is not the exact writable node-local bind')
    if receipt_path.exists():
        return recover_candidate_receipt(request, inventory_fn=inventory_fn,
                                         extractor_module=extractor_module)
    if request['leaseGeneratedAt'] > now + 15 or now >= request['leaseExpiresAt']:
        raise ValueError('candidate inference authorization expired before durable receipt')
    webui_service = _attest_stopped(request, docker_json)
    job = _candidate_job_attestation(request, docker_json)
    receipt = {
        'version': 1, 'receiptCreatedAt': now, 'transactionId': request['transactionId'],
        'sourceGeneration': request['sourceGeneration'], 'targetGeneration': request['targetGeneration'],
        'targetModel': request['targetModel'], 'dimensions': request['dimensions'],
        'archiveSha256': request['archiveSha256'],
        'sourceInventorySha256': request['sourceInventorySha256'],
        'candidateInventorySha256': request['candidateInventorySha256'],
        'candidateTreeSha256': tree_sha, 'collections': request['collections'], 'records': request['records'],
        'authenticatedInferenceProbe': True,
        'inferenceAuthorization': {
            'generatedAt': request['leaseGeneratedAt'], 'expiresAt': request['leaseExpiresAt'],
            'tokenSha256': request['tokenSha256'], 'serviceId': request['jobServiceId'],
            'taskId': request['jobTaskId'], 'containerId': request['jobContainerId'],
            'nodeId': request['jobNodeId'], 'imageRef': request['jobImageRef'],
            'imageId': request['jobImageId'], 'networkId': request['jobNetworkId'],
            'secretId': request['jobSecretId'], 'secretName': request['jobSecretName'],
            'configId': request['jobConfigId'], 'scriptSha256': request['jobScriptSha256'],
            'serviceSpecSha256': job['serviceSpecSha256'],
            'scope': 'historical-candidate-build-only', 'targetAuthorizationAllowed': False,
        },
        'openwebui': {'serviceId': request['serviceId'], 'taskId': request['taskId'],
                      'nodeId': request['nodeId'], 'imageId': request['imageId'],
                      'serviceSpecSha256': request['serviceSpecSha256'],
                      'serviceVersion': (webui_service.get('Version') or {}).get('Index')},
    }
    raw = (json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n').encode()
    if not receipt_dir.is_dir():
        raise ValueError('Open WebUI candidate receipt directory was not prepared on its owner node')
    receipt_info = receipt_dir.lstat()
    if (not stat.S_ISDIR(receipt_info.st_mode) or stat.S_ISLNK(receipt_info.st_mode)
            or receipt_info.st_uid != 0 or stat.S_IMODE(receipt_info.st_mode) != 0o700):
        raise ValueError('Open WebUI candidate receipt directory is unsafe')
    temporary = receipt_dir / ('.receipt-' + secrets.token_hex(12) + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, receipt_path, follow_symlinks=False)
        except FileExistsError:
            return recover_candidate_receipt(request, inventory_fn=inventory_fn,
                                             extractor_module=extractor_module)
        os.unlink(temporary)
        parent_fd = os.open(receipt_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return {'version': 1, 'action': 'candidate-receipt', 'transactionId': request['transactionId'],
            'serviceId': request['serviceId'], 'taskId': request['taskId'],
            'nodeId': request['nodeId'], 'imageId': request['imageId'],
            'serviceSpecSha256': request['serviceSpecSha256'],
            'candidateTreeSha256': tree_sha, 'candidateInventorySha256': inventory['inventorySha256'],
            'receiptSha256': hashlib.sha256(raw).hexdigest(), 'receiptRelativePath':
            f'.ai-stand-embedding/{request["transactionId"]}/candidate-receipt/receipt.json',
            'authorizationExpiresAt': request['leaseExpiresAt'], 'targetAuthorizationAllowed': False}


def recover_candidate_receipt(request: dict, *, inventory_fn=None, extractor_module=None) -> dict:
    """Recover a previously fsynced receipt without requiring a live job or lease.

    This proves only that the immutable node-local artifact still matches the
    historical build receipt. It never refreshes authorization or opens routes.
    """
    request = _validate_candidate_receipt_request(request)
    artifact = DATA_ROOT / PurePosixPath(request['candidateRelativePath'])
    transaction_dir = DATA_ROOT / '.ai-stand-embedding' / request['transactionId']
    receipt_dir = transaction_dir / 'candidate-receipt'
    receipt_path = receipt_dir / 'receipt.json'
    _private_artifact_parents(artifact / 'placeholder')
    _private_artifact_parents(receipt_path)
    info = receipt_path.lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink not in (1, 2)):
        raise ValueError('Open WebUI durable candidate receipt metadata is unsafe')
    if info.st_nlink == 2:
        # Recover the tiny crash window after atomic link publication but
        # before unlinking its unique temporary name. Remove only a verified
        # same-inode sibling; any unexplained extra link remains fail-closed.
        siblings = []
        for temporary in receipt_dir.iterdir():
            if not temporary.name.startswith('.receipt-') or not temporary.name.endswith('.tmp'):
                continue
            sibling = temporary.lstat()
            if (not stat.S_ISREG(sibling.st_mode) or stat.S_ISLNK(sibling.st_mode)
                    or sibling.st_uid != 0 or stat.S_IMODE(sibling.st_mode) != 0o600
                    or sibling.st_nlink != 2):
                continue
            if (sibling.st_dev, sibling.st_ino) == (info.st_dev, info.st_ino):
                siblings.append(temporary)
        if len(siblings) != 1:
            raise ValueError('Open WebUI candidate receipt has an unexplained hard link')
        siblings[0].unlink()
        directory_fd = os.open(receipt_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        info = receipt_path.lstat()
        if info.st_nlink != 1:
            raise ValueError('Open WebUI durable candidate receipt link count is invalid')
    raw = receipt_path.read_bytes()
    value = json.loads(raw)
    if (not isinstance(value, dict) or value.get('version') != 1
            or raw != (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()):
        raise ValueError('Open WebUI durable candidate receipt is invalid')
    if (type(value.get('receiptCreatedAt')) is not int
            or value['receiptCreatedAt'] < request['leaseGeneratedAt']
            or value['receiptCreatedAt'] >= request['leaseExpiresAt']):
        raise ValueError('Open WebUI candidate receipt was persisted outside its inference proof window')
    auth = value.get('inferenceAuthorization') or {}
    webui = value.get('openwebui') or {}
    expected = {
        'transactionId': request['transactionId'], 'sourceGeneration': request['sourceGeneration'],
        'targetGeneration': request['targetGeneration'], 'targetModel': request['targetModel'],
        'dimensions': request['dimensions'], 'archiveSha256': request['archiveSha256'],
        'sourceInventorySha256': request['sourceInventorySha256'],
        'candidateInventorySha256': request['candidateInventorySha256'],
        'collections': request['collections'],
        'records': request['records'], 'authenticatedInferenceProbe': True,
    }
    expected_auth = {
        'generatedAt': request['leaseGeneratedAt'], 'expiresAt': request['leaseExpiresAt'],
        'tokenSha256': request['tokenSha256'], 'serviceId': request['jobServiceId'],
        'taskId': request['jobTaskId'], 'containerId': request['jobContainerId'],
        'nodeId': request['jobNodeId'], 'imageRef': request['jobImageRef'],
        'imageId': request['jobImageId'], 'networkId': request['jobNetworkId'],
        'secretId': request['jobSecretId'], 'secretName': request['jobSecretName'],
        'configId': request['jobConfigId'], 'scriptSha256': request['jobScriptSha256'],
        'serviceSpecSha256': request['jobServiceSpecSha256'],
        'scope': 'historical-candidate-build-only', 'targetAuthorizationAllowed': False,
    }
    expected_webui = {'serviceId': request['serviceId'], 'taskId': request['taskId'],
                      'nodeId': request['nodeId'], 'imageId': request['imageId'],
                      'serviceSpecSha256': request['serviceSpecSha256']}
    if (any(value.get(key) != item for key, item in expected.items())
            or (request['candidateTreeSha256'] is not None
                and value.get('candidateTreeSha256') != request['candidateTreeSha256'])
            or any(auth.get(key) != item for key, item in expected_auth.items())
            or any(webui.get(key) != item for key, item in expected_webui.items())):
        raise ValueError('Open WebUI durable candidate receipt binding differs')
    tree = _tree_digest(artifact)
    module = extractor_module or _chroma_reindex_module()
    inventory = (inventory_fn or module.inventory)(artifact, require_private=True)
    if ((request['candidateTreeSha256'] is not None and tree != request['candidateTreeSha256'])
            or inventory.get('inventorySha256') != request['candidateInventorySha256']
            or inventory.get('dimensions') != request['dimensions']
            or inventory.get('collections') != request['collections']
            or inventory.get('records') != request['records']):
        raise ValueError('Open WebUI candidate changed since durable receipt')
    return {'version': 1, 'action': 'candidate-receipt-recovered',
            'transactionId': request['transactionId'], 'candidateTreeSha256': tree,
            'candidateInventorySha256': inventory['inventorySha256'],
            'receiptSha256': hashlib.sha256(raw).hexdigest(),
            'authorizationExpired': int(time.time()) >= auth['expiresAt'],
            'targetAuthorizationAllowed': False}


def verify_candidate_receipt(request: dict, docker_json=_docker_json, *, inventory_fn=None,
                              extractor_module=None) -> dict:
    """Recover node-local candidate evidence from a protected receipt after restart."""
    expected = {'action', 'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId',
                'imageRef', 'imageId', 'serviceSpecSha256', 'dataMountSource',
                'candidateRelativePath', 'archiveRelativePath', 'sourceGeneration',
                'targetGeneration', 'targetModel', 'dimensions', 'archiveSha256',
                'sourceInventorySha256', 'candidateInventorySha256', 'candidateTreeSha256',
                'collections', 'records', 'receiptSha256'}
    if not isinstance(request, dict) or set(request) != expected or request.get('action') != 'verify-candidate-receipt':
        raise ValueError('Open WebUI candidate receipt recovery request fields differ')
    if (not re.fullmatch(r'[0-9a-f]{24}', str(request['transactionId']))
            or not ID.fullmatch(str(request['serviceId'])) or request['serviceName'] != 'ai-stand_openwebui'
            or not ID.fullmatch(str(request['taskId'])) or not ID.fullmatch(str(request['nodeId']))
            or not IMAGE_REF.fullmatch(str(request['imageRef']))
            or not IMAGE_ID.fullmatch(str(request['imageId']))
            or not SHA.fullmatch(str(request['serviceSpecSha256']))
            or not Path(request['dataMountSource']).is_absolute()
            or not SHA.fullmatch(str(request['sourceGeneration']))
            or not SHA.fullmatch(str(request['targetGeneration']))
            or not isinstance(request['targetModel'], str) or not request['targetModel']
            or type(request['dimensions']) is not int or not 1 <= request['dimensions'] <= 65536
            or any(not SHA.fullmatch(str(request[key])) for key in (
                'archiveSha256', 'sourceInventorySha256'))
            or any(request[key] is not None and not SHA.fullmatch(str(request[key])) for key in (
                'candidateInventorySha256', 'candidateTreeSha256', 'receiptSha256'))):
        raise ValueError('Open WebUI candidate receipt recovery binding is invalid')
    tx = request['transactionId']
    if (request['candidateRelativePath'] != f'.ai-stand-embedding/{tx}/chroma-candidate'
            or request['archiveRelativePath'] != f'.ai-stand-embedding/{tx}/backup/{tx}.tar'):
        raise ValueError('Open WebUI candidate receipt recovery paths differ')
    if not _read_only_mount(DATA_ROOT):
        raise ValueError('Open WebUI candidate receipt data bind must be read-only')
    service = _attest_stopped(request, docker_json)
    archive = DATA_ROOT / PurePosixPath(request['archiveRelativePath'])
    _private_artifact_parents(archive)
    if _sha256(archive) != request['archiveSha256']:
        raise ValueError('Open WebUI candidate receipt backup archive changed')
    artifact = DATA_ROOT / PurePosixPath(request['candidateRelativePath'])
    _private_artifact_parents(artifact / 'placeholder')
    receipt_path = DATA_ROOT / '.ai-stand-embedding' / tx / 'candidate-receipt' / 'receipt.json'
    _private_artifact_parents(receipt_path)
    try:
        receipt_info = receipt_path.lstat()
    except FileNotFoundError:
        if artifact.is_dir() and not artifact.is_symlink() and not any(artifact.iterdir()):
            return {'version': 1, 'action': 'verify-candidate-receipt', 'transactionId': tx,
                    'candidateReceiptFound': False, 'serviceId': request['serviceId'],
                    'taskId': request['taskId'], 'nodeId': request['nodeId'],
                    'imageId': request['imageId'], 'serviceSpecSha256': request['serviceSpecSha256']}
        raise ValueError('Open WebUI candidate has data but no durable candidate receipt')
    if (not stat.S_ISREG(receipt_info.st_mode) or stat.S_ISLNK(receipt_info.st_mode) or receipt_info.st_uid != 0
            or stat.S_IMODE(receipt_info.st_mode) != 0o600 or receipt_info.st_nlink != 1):
        raise ValueError('Open WebUI candidate receipt metadata is unsafe')
    tree = _tree_digest(artifact)
    module = extractor_module or _chroma_reindex_module()
    inventory = (inventory_fn or module.inventory)(artifact, require_private=True)
    raw = receipt_path.read_bytes()
    if request['receiptSha256'] is not None and hashlib.sha256(raw).hexdigest() != request['receiptSha256']:
        raise ValueError('Open WebUI candidate receipt changed')
    receipt = json.loads(raw)
    auth, webui = receipt.get('inferenceAuthorization') or {}, receipt.get('openwebui') or {}
    if (raw != (json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n').encode()
            or receipt.get('version') != 1 or receipt.get('transactionId') != tx
            or receipt.get('sourceGeneration') != request['sourceGeneration']
            or receipt.get('targetGeneration') != request['targetGeneration']
            or receipt.get('targetModel') != request['targetModel']
            or receipt.get('dimensions') != request['dimensions']
            or receipt.get('archiveSha256') != request['archiveSha256']
            or receipt.get('sourceInventorySha256') != request['sourceInventorySha256']
            or (request['candidateInventorySha256'] is not None
                and receipt.get('candidateInventorySha256') != request['candidateInventorySha256'])
            or (request['candidateTreeSha256'] is not None
                and receipt.get('candidateTreeSha256') != request['candidateTreeSha256'])
            or receipt.get('collections') != request['collections'] or receipt.get('records') != request['records']
            or auth.get('scope') != 'historical-candidate-build-only'
            or auth.get('targetAuthorizationAllowed') is not False
            or not SHA.fullmatch(str(auth.get('tokenSha256', '')))
            or type(auth.get('generatedAt')) is not int or type(auth.get('expiresAt')) is not int
            or auth['generatedAt'] >= auth['expiresAt'] or auth['expiresAt'] - auth['generatedAt'] > 120
            or webui.get('serviceId') != request['serviceId'] or webui.get('taskId') != request['taskId']
            or webui.get('nodeId') != request['nodeId'] or webui.get('imageId') != request['imageId']
            or webui.get('serviceSpecSha256') != request['serviceSpecSha256']
            or (service.get('Version') or {}).get('Index') != webui.get('serviceVersion')
            or (request['candidateTreeSha256'] is not None and tree != request['candidateTreeSha256'])
            or (request['candidateInventorySha256'] is not None
                and inventory.get('inventorySha256') != request['candidateInventorySha256'])
            or inventory.get('dimensions') != request['dimensions']
            or inventory.get('collections') != request['collections'] or inventory.get('records') != request['records']):
        raise ValueError('Open WebUI candidate receipt or artifact does not match recovery binding')
    return {'version': 1, 'action': 'verify-candidate-receipt', 'transactionId': tx,
            'candidateReceiptFound': True,
            'sourceInventorySha256': receipt['sourceInventorySha256'],
            'candidateTreeSha256': tree, 'candidateInventorySha256': inventory['inventorySha256'],
            'collections': inventory['collections'], 'records': inventory['records'],
            'dimensions': inventory['dimensions'], 'receiptSha256': hashlib.sha256(raw).hexdigest(),
            'candidateServiceId': auth['serviceId'], 'candidateTaskId': auth['taskId'],
            'candidateContainerId': auth['containerId'], 'candidateNodeId': auth['nodeId'],
            'candidateImageRef': auth['imageRef'], 'candidateImageId': auth['imageId'],
            'candidateNetworkId': auth['networkId'], 'candidateSecretId': auth['secretId'],
            'candidateSecretName': auth['secretName'], 'candidateConfigId': auth['configId'],
            'candidateScriptSha256': auth['scriptSha256'],
            'authenticatedInferenceProbe': True,
            'authorizationExpired': int(time.time()) >= auth['expiresAt'],
            'targetAuthorizationAllowed': False}


def _validate_restore_request(request: object) -> dict:
    expected = {'action', 'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId',
                'imageRef', 'imageId', 'serviceSpecSha256', 'dataMountSource',
                'archiveRelativePath', 'scratchRelativePath', 'archiveSha256', 'databaseSha256',
                'chromaInventorySha256', 'sourceTreeSha256', 'collections', 'records',
                'exposurePossible'}
    if not isinstance(request, dict) or set(request) != expected or request.get('action') != 'restore-from-backup':
        raise ValueError('Open WebUI backup restore request fields differ')
    identity = {key: request[key] for key in (
        'action', 'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId',
        'imageRef', 'imageId', 'serviceSpecSha256', 'dataMountSource')}
    identity['action'] = 'prepare'
    _validate_prepare_request(identity)
    tx = request['transactionId']
    if (request['archiveRelativePath'] != f'.ai-stand-embedding/{tx}/backup/{tx}.tar'
            or request['scratchRelativePath'] != f'.ai-stand-embedding/{tx}/readback-work'
            or request['exposurePossible'] is not False):
        raise ValueError('Open WebUI backup restore is not bound to a pre-exposure transaction')
    for key in ('archiveSha256', 'databaseSha256', 'chromaInventorySha256', 'sourceTreeSha256'):
        if not SHA.fullmatch(str(request[key])):
            raise ValueError('Open WebUI backup restore digest is invalid')
    for key in ('collections', 'records'):
        if type(request[key]) is not int or not 0 <= request[key] <= 100_000_000:
            raise ValueError('Open WebUI backup restore inventory count is invalid')
    return request


def _write_receipt(path: Path, value: dict) -> bytes:
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
    parent = path.parent
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('Open WebUI restore receipt directory is unsafe')
    temp = parent / ('.restore-' + secrets.token_hex(12) + '.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass
    return raw


def restore_from_backup(request: dict, docker_json=_docker_json, *, inventory_fn=None,
                        extractor_module=None, scratch_probe=_read_write_mount,
                        data_write_probe=_read_write_mount, disk_usage_fn=shutil.disk_usage) -> dict:
    """Restore only Chroma from the node-local backup, preserving old target data.

    This is allowed only before any write exposure. The archive and extracted
    index remain on the exact Open WebUI node; every rename is recoverable from
    a root-private receipt and same-filesystem quarantine.
    """
    request = _validate_restore_request(request)
    _attest_stopped(request, docker_json)
    if not data_write_probe(DATA_ROOT):
        raise ValueError('Open WebUI restore data bind is not writable')
    scratch = DATA_ROOT / PurePosixPath(request['scratchRelativePath'])
    if not scratch_probe(scratch):
        raise ValueError('Open WebUI restore scratch is not a writable node-local disk bind')
    archive_path = DATA_ROOT / PurePosixPath(request['archiveRelativePath'])
    if not archive_path.resolve(strict=True).is_relative_to(DATA_ROOT.resolve(strict=True)):
        raise ValueError('Open WebUI restore archive escaped its node-local mount')
    _private_artifact_parents(archive_path)
    if (_sha256(archive_path) != request['archiveSha256']
            or _database_digest(archive_path) != request['databaseSha256']):
        raise ValueError('Open WebUI restore archive or database digest differs')
    required_bytes = max(64 * 1024 * 1024,
                        _chroma_archive_bytes(archive_path) * 2 + 64 * 1024 * 1024)
    scratch_info = scratch.lstat()
    if (not stat.S_ISDIR(scratch_info.st_mode) or stat.S_ISLNK(scratch_info.st_mode)
            or scratch_info.st_uid != 0 or stat.S_IMODE(scratch_info.st_mode) != 0o700
            or disk_usage_fn(scratch).free < required_bytes):
        raise ValueError('Open WebUI restore scratch is unsafe or has insufficient disk space')
    module = extractor_module or _chroma_reindex_module()
    inventory = inventory_fn or module.inventory
    receipt_dir = DATA_ROOT / '.ai-stand-embedding' / request['transactionId'] / 'restore-receipt'
    receipt_path = receipt_dir / 'receipt.json'
    target = DATA_ROOT / 'vector_db'
    quarantine = DATA_ROOT / '.ai-stand-embedding' / request['transactionId'] / 'target-quarantine'
    extracted = scratch / 'source' / 'vector_db'
    identity = {key: request[key] for key in ('transactionId', 'serviceId', 'taskId', 'nodeId',
                'imageId', 'serviceSpecSha256', 'archiveSha256', 'databaseSha256',
                'chromaInventorySha256', 'sourceTreeSha256', 'collections', 'records')}
    try:
        receipt_info = receipt_path.lstat()
    except FileNotFoundError:
        receipt = None
    else:
        if (not stat.S_ISREG(receipt_info.st_mode) or stat.S_ISLNK(receipt_info.st_mode)
                or receipt_info.st_uid != 0 or stat.S_IMODE(receipt_info.st_mode) != 0o600
                or receipt_info.st_nlink != 1 or receipt_info.st_size > 32768):
            raise ValueError('Open WebUI restore receipt metadata is unsafe')
        receipt = json.loads(receipt_path.read_bytes())
    if receipt is None:
        _private_artifact_parents(receipt_path)
        fixed = scratch / 'restore-source'
        remaining = list(scratch.iterdir())
        if remaining == [fixed] and fixed.is_dir() and not fixed.is_symlink():
            source_path = fixed
            source_inventory = inventory(source_path, require_private=False)
            source_tree = _tree_digest(source_path)
        elif not remaining:
            with tempfile.TemporaryDirectory(prefix='restore-chroma-', dir=scratch) as temporary:
                work = Path(temporary)
                source_path = module.extract_chroma_snapshot(archive_path, work,
                                                               request['archiveSha256'], preserve_metadata=True)
                source_inventory = inventory(source_path, require_private=False)
                source_tree = _tree_digest(source_path)
                if (source_inventory.get('inventorySha256') != request['chromaInventorySha256']
                        or source_inventory.get('collections') != request['collections']
                        or source_inventory.get('records') != request['records']
                        or source_tree != request['sourceTreeSha256']):
                    raise ValueError('Open WebUI source Chroma snapshot differs from restore receipt')
                if fixed.exists() or fixed.is_symlink():
                    raise ValueError('Open WebUI restore staging path is already occupied')
                os.rename(source_path, fixed)
                for current, _directories, files in os.walk(fixed, topdown=False):
                    for name in files:
                        fd = os.open(Path(current) / name, os.O_RDONLY | os.O_NOFOLLOW)
                        try:
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                    directory_fd = os.open(current, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                directory_fd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            source_path = fixed
            source_inventory = inventory(source_path, require_private=False)
            source_tree = _tree_digest(source_path)
        else:
            raise ValueError('Open WebUI restore scratch has ambiguous unjournaled data')
        if (source_inventory.get('inventorySha256') != request['chromaInventorySha256']
                or source_inventory.get('collections') != request['collections']
                or source_inventory.get('records') != request['records']
                or source_tree != request['sourceTreeSha256']):
            raise ValueError('Open WebUI staged source Chroma differs from restore receipt')
        target_tree = _tree_digest(target) if target.is_dir() and not target.is_symlink() else None
        receipt = {'version': 1, 'identity': identity, 'state': 'source-ready',
                   'targetTreeSha256': target_tree,
                   'targetPath': str(target), 'quarantinePath': str(quarantine),
                   'stagingPath': str(scratch / 'restore-source')}
        _write_receipt(receipt_path, receipt)
    expected_receipt = {'version', 'identity', 'state', 'targetTreeSha256',
                        'targetPath', 'quarantinePath', 'stagingPath'}
    if (not isinstance(receipt, dict) or set(receipt) != expected_receipt
            or receipt.get('identity') != identity
            or (receipt.get('targetTreeSha256') is not None
                and not SHA.fullmatch(str(receipt.get('targetTreeSha256'))))
            or receipt.get('targetPath') != str(target)
            or receipt.get('quarantinePath') != str(quarantine)
            or receipt.get('stagingPath') != str(scratch / 'restore-source')
            or receipt.get('state') not in ('source-ready', 'target-quarantined', 'source-restored')):
        raise ValueError('Open WebUI restore receipt differs from this transaction')
    staging = scratch / 'restore-source'
    if staging.exists() and _tree_digest(staging) != request['sourceTreeSha256']:
        raise ValueError('Open WebUI restored source staging tree changed')
    target_digest = None
    if target.exists():
        target_digest = _tree_digest(target)
    if receipt['state'] == 'source-restored':
        if target_digest != request['sourceTreeSha256']:
            raise ValueError('Open WebUI restored source tree changed')
        if quarantine.exists():
            if (receipt['targetTreeSha256'] is None
                    or _tree_digest(quarantine) != receipt['targetTreeSha256']):
                raise ValueError('Open WebUI quarantined target tree changed after restore')
        elif receipt['targetTreeSha256'] not in (None, request['sourceTreeSha256']):
            raise ValueError('Open WebUI source restore lost its target quarantine')
    elif target_digest == request['sourceTreeSha256']:
        # Idempotent no-op when the live tree already equals the backup.
        receipt['state'] = 'source-restored'
        _write_receipt(receipt_path, receipt)
    elif (receipt['state'] == 'target-quarantined' and target_digest == request['sourceTreeSha256']
          and quarantine.is_dir()
          and receipt['targetTreeSha256'] is not None
          and _tree_digest(quarantine) == receipt['targetTreeSha256']):
        # Recover a crash after staging was renamed live and before journal update.
        receipt['state'] = 'source-restored'
        _write_receipt(receipt_path, receipt)
    else:
        if receipt['state'] == 'source-ready' and receipt['targetTreeSha256'] is None:
            if target.exists() or quarantine.exists():
                raise ValueError('Open WebUI restore target appeared after receipt')
            receipt['state'] = 'target-quarantined'
            _write_receipt(receipt_path, receipt)
        elif receipt['state'] == 'source-ready' and target.exists() and not quarantine.exists():
            if _tree_digest(target) != receipt['targetTreeSha256']:
                raise ValueError('Open WebUI target changed after restore receipt')
            quarantine.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chown(quarantine.parent, 0, 0)
            os.chmod(quarantine.parent, 0o700)
            os.rename(target, quarantine)
            directory_fd = os.open(DATA_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            receipt['state'] = 'target-quarantined'
            _write_receipt(receipt_path, receipt)
        elif receipt['state'] == 'source-ready' and not target.exists() and quarantine.exists():
            if receipt['targetTreeSha256'] is None or _tree_digest(quarantine) != receipt['targetTreeSha256']:
                raise ValueError('Open WebUI target quarantine differs from restore receipt')
            receipt['state'] = 'target-quarantined'
            _write_receipt(receipt_path, receipt)
        if receipt['state'] == 'target-quarantined':
            if not staging.is_dir() or target.exists():
                raise ValueError('Open WebUI restore rename state is ambiguous')
            if receipt['targetTreeSha256'] is None:
                if quarantine.exists():
                    raise ValueError('Open WebUI restore unexpectedly has a target quarantine')
            elif (not quarantine.is_dir()
                    or _tree_digest(quarantine) != receipt['targetTreeSha256']):
                raise ValueError('Open WebUI target quarantine changed before source restore')
            os.rename(staging, target)
            directory_fd = os.open(DATA_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            if _tree_digest(target) != request['sourceTreeSha256']:
                raise ValueError('Open WebUI source restore failed readback')
            receipt['state'] = 'source-restored'
            _write_receipt(receipt_path, receipt)
    _attest_stopped(request, docker_json)
    raw = receipt_path.read_bytes()
    return {'version': 1, 'action': 'restore-from-backup', 'transactionId': request['transactionId'],
            'serviceId': request['serviceId'], 'taskId': request['taskId'], 'nodeId': request['nodeId'],
            'imageId': request['imageId'], 'serviceSpecSha256': request['serviceSpecSha256'],
            'sourceTreeSha256': request['sourceTreeSha256'], 'state': receipt['state'],
            'verified': receipt['state'] == 'source-restored',
            'receiptSha256': hashlib.sha256(raw).hexdigest(),
            'quarantinePath': str(quarantine) if quarantine.exists() else None}


def _validate_prepare_request(request: object) -> dict:
    expected = {'action', 'transactionId', 'serviceId', 'serviceName', 'taskId', 'nodeId',
                'imageRef', 'imageId', 'serviceSpecSha256', 'dataMountSource'}
    if (not isinstance(request, dict) or set(request) != expected or request.get('action') != 'prepare'
            or not re.fullmatch(r'[0-9a-f]{24}', str(request.get('transactionId', '')))
            or request.get('serviceName') != 'ai-stand_openwebui'
            or not ID.fullmatch(str(request.get('serviceId', '')))
            or not ID.fullmatch(str(request.get('taskId', '')))
            or not ID.fullmatch(str(request.get('nodeId', '')))
            or not isinstance(request.get('imageRef'), str) or not IMAGE_REF.fullmatch(request['imageRef'])
            or not isinstance(request.get('imageId'), str) or not IMAGE_ID.fullmatch(request['imageId'])
            or not SHA.fullmatch(str(request.get('serviceSpecSha256', '')))
            or not isinstance(request.get('dataMountSource'), str)
            or not Path(request['dataMountSource']).is_absolute()
            or '..' in Path(request['dataMountSource']).parts
            or any(char in request['dataMountSource'] for char in (',', '\n', '\r'))):
        raise ValueError('Open WebUI artifact prepare request identity is invalid')
    return request


def _attest_stopped(request: dict, docker_json=_docker_json) -> dict:
    service = docker_json('service', request['serviceId'])
    spec = service.get('Spec') or {}
    container = (spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}
    replicas = ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas')
    mounts = [row for row in container.get('Mounts') or [] if isinstance(row, dict)
              and row.get('Type') == 'bind' and row.get('Target') == '/app/backend/data']
    spec_sha = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if (service.get('ID') != request['serviceId'] or spec.get('Name') != request['serviceName']
            or replicas != 0 or container.get('Image') != request['imageRef']
            or spec_sha != request['serviceSpecSha256'] or len(mounts) != 1
            or mounts[0].get('Source') != request['dataMountSource']
            or mounts[0].get('ReadOnly', False)):
        raise ValueError('Open WebUI stopped ServiceSpec or data mount differs')
    image = docker_json('image', request['imageRef'])
    if image.get('Id') != request['imageId']:
        raise ValueError('Open WebUI image config identity differs')
    if '@sha256:' in request['imageRef']:
        if request['imageRef'] not in (image.get('RepoDigests') or []):
            raise ValueError('Open WebUI manifest digest is not bound to the image config')
    elif request['imageRef'] not in (image.get('RepoTags') or []):
        raise ValueError('Open WebUI tag is not bound to the image config')
    task = docker_json('task', request['taskId'])
    status = task.get('Status') or {}
    if (task.get('ID') != request['taskId'] or task.get('ServiceID') != request['serviceId']
            or task.get('NodeID') != request['nodeId'] or task.get('DesiredState') not in ('shutdown', 'complete')
            or status.get('State') not in ('shutdown', 'complete')):
        raise ValueError('Open WebUI old task is not stopped on the bound node')
    container_id = (status.get('ContainerStatus') or {}).get('ContainerID')
    if not isinstance(container_id, str) or not CONTAINER_ID.fullmatch(container_id):
        raise ValueError('Open WebUI stopped task has no exact container identity')
    stopped = docker_json('container', container_id)
    labels = (stopped.get('Config') or {}).get('Labels') or {}
    if (stopped.get('Id') != container_id or stopped.get('Image') != request['imageId']
            or (stopped.get('State') or {}).get('Running') is not False
            or labels.get('com.docker.swarm.service.id') != request['serviceId']
            or labels.get('com.docker.swarm.task.id') != request['taskId']):
        raise ValueError('Open WebUI stopped container identity differs')
    return service


def prepare_node_artifacts(request: dict, docker_json=_docker_json, *, writable_probe=_read_write_mount) -> dict:
    request = _validate_prepare_request(request)
    service = _attest_stopped(request, docker_json)
    if not writable_probe(DATA_ROOT):
        raise ValueError('Open WebUI artifact prepare bind is not writable')
    root_info = DATA_ROOT.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode):
        raise ValueError('Open WebUI data mount is not a real directory')
    metadata = DATA_ROOT / '.ai-stand-embedding'
    if not metadata.exists():
        metadata.mkdir(mode=0o700)
        os.chown(metadata, 0, 0)
        os.chmod(metadata, 0o700)
    else:
        info = metadata.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError('Open WebUI node-local metadata root is unsafe')
    transaction = metadata / request['transactionId']
    if not transaction.exists():
        transaction.mkdir(mode=0o700)
        os.chown(transaction, 0, 0)
        os.chmod(transaction, 0o700)
    else:
        info = transaction.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError('Open WebUI node-local transaction directory is unsafe')
    prepared = []
    for name in ('backup', 'chroma-candidate', 'chroma-candidate-work', 'chroma-verify-work',
                 'readback-work', 'candidate-receipt', 'restore-receipt'):
        path = transaction / name
        if not path.exists():
            path.mkdir(mode=0o700)
            os.chown(path, 0, 0)
            os.chmod(path, 0o700)
        else:
            info = path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
                raise ValueError('Open WebUI node-local transaction artifact directory is unsafe')
        prepared.append(name)
    for path in (transaction, metadata, DATA_ROOT):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    _attest_stopped(request, docker_json)
    return {'version': 1, 'action': 'prepare', 'transactionId': request['transactionId'],
            'serviceId': request['serviceId'], 'taskId': request['taskId'], 'nodeId': request['nodeId'],
        'imageId': request['imageId'], 'serviceSpecSha256': request['serviceSpecSha256'],
            'preparedPaths': prepared,
            'serviceVersion': (service.get('Version') or {}).get('Index')}


def _chroma_reindex_module():
    path = Path('/run/proof-code') / CHROMA_REINDEX_SOURCE
    spec = importlib.util.spec_from_file_location('ai_stand_chroma_reindex_readback', path)
    if spec is None or spec.loader is None:
        raise ValueError('pinned Open WebUI Chroma verifier is unavailable')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _database_digest(archive_path: Path) -> str:
    found = []
    with tarfile.open(archive_path, mode='r') as archive:
        for member in archive:
            if member.name == 'server/webui.db':
                if not member.isfile():
                    raise ValueError('Open WebUI database archive member is not a regular file')
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError('Open WebUI database archive member is unreadable')
                digest = hashlib.sha256()
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                found.append(digest.hexdigest())
    if len(found) != 1:
        raise ValueError('Open WebUI database archive member is missing or duplicated')
    return found[0]


def _chroma_archive_bytes(archive_path: Path) -> int:
    total = 0
    with tarfile.open(archive_path, mode='r') as archive:
        for member in archive:
            if member.name.startswith('server/vector_db/') and member.isfile():
                if member.size < 0:
                    raise ValueError('Open WebUI Chroma archive size is invalid')
                total += member.size
                if total > 1024 * 1024 * 1024 * 1024:
                    raise ValueError('Open WebUI Chroma archive exceeds the readback size limit')
    return total


def readback(request: dict, docker_json=_docker_json, *, inventory_fn=None,
              extractor_module=None, readonly_probe=_read_only_mount,
              scratch_probe=_read_write_mount, disk_usage_fn=shutil.disk_usage) -> dict:
    request = _validate_request(request, action=request.get('action') if isinstance(request, dict) else '')
    service = _attest_stopped(request, docker_json)
    if not readonly_probe(DATA_ROOT):
        raise ValueError('Open WebUI artifact bind is not mounted read-only')
    if request['action'] == 'backup' and not scratch_probe(SCRATCH_ROOT):
        raise ValueError('Open WebUI archive readback scratch is not a separate writable node-local mount')
    relative = request['archiveRelativePath'] if request['action'] == 'backup' else request['candidateRelativePath']
    artifact = DATA_ROOT / PurePosixPath(relative)
    if not artifact.resolve(strict=True).is_relative_to(DATA_ROOT.resolve(strict=True)):
        raise ValueError('Open WebUI artifact path escaped its node-local mount')
    _private_artifact_parents(artifact)
    if request['action'] == 'backup':
        if _sha256(artifact) != request['archiveSha256']:
            raise ValueError('Open WebUI backup archive hash differs')
        if _database_digest(artifact) != request['databaseSha256']:
            raise ValueError('Open WebUI database hash differs from the backup receipt')
        reindex_module = extractor_module or _chroma_reindex_module()
        chroma_inventory = inventory_fn or reindex_module.inventory
        source_inventory = None
        scratch_source = DATA_ROOT / PurePosixPath(request['scratchRelativePath'])
        _private_artifact_parents(scratch_source / 'scratch-placeholder')
        scratch_root = SCRATCH_ROOT
        scratch_info = scratch_root.lstat()
        if (not stat.S_ISDIR(scratch_info.st_mode) or stat.S_ISLNK(scratch_info.st_mode)
                or scratch_info.st_uid != 0 or stat.S_IMODE(scratch_info.st_mode) != 0o700
                or any(scratch_root.iterdir())):
            raise ValueError('Open WebUI node-local readback scratch is not private and empty')
        required_bytes = max(64 * 1024 * 1024, _chroma_archive_bytes(artifact) * 2 + 64 * 1024 * 1024)
        if disk_usage_fn(scratch_root).free < required_bytes:
            raise ValueError('Open WebUI readback scratch disk budget is insufficient')
        with tempfile.TemporaryDirectory(prefix='chroma-node-readback-', dir=scratch_root) as temporary:
            work = Path(temporary)
            info = work.lstat()
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError('Open WebUI readback work directory is not private')
            source = reindex_module.extract_chroma_snapshot(artifact, work, request['archiveSha256'])
            source_inventory = chroma_inventory(source, require_private=False)
            source_tree_sha = _tree_digest(source)
        if (source_inventory.get('inventorySha256') != request['chromaInventorySha256']
                or source_inventory.get('collections') != request['collections']
                or source_inventory.get('records') != request['records']):
            raise ValueError('Open WebUI backup Chroma inventory differs')
        proof = {'archiveSha256': request['archiveSha256'], 'databaseSha256': request['databaseSha256'],
                 'chromaInventorySha256': source_inventory['inventorySha256'],
                 'collections': source_inventory['collections'], 'records': source_inventory['records'],
                 'sourceTreeSha256': source_tree_sha}
    else:
        info = artifact.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError('Open WebUI candidate directory is unsafe')
        tree_sha = _tree_digest(artifact)
        reindex_module = extractor_module or _chroma_reindex_module()
        chroma_inventory = inventory_fn or reindex_module.inventory
        inventory = chroma_inventory(artifact, require_private=True)
        if (tree_sha != request['candidateTreeSha256']
                or inventory.get('inventorySha256') != request['candidateInventorySha256']
                or inventory.get('dimensions') != request['dimensions']
                or inventory.get('collections') != request['collections']
                or inventory.get('records') != request['records']):
            raise ValueError('Open WebUI candidate readback differs from its receipt')
        proof = {'candidateTreeSha256': tree_sha,
                 'candidateInventorySha256': inventory['inventorySha256'],
                 'dimensions': inventory['dimensions'], 'collections': inventory['collections'],
                 'records': inventory['records']}
    _attest_stopped(request, docker_json)
    return {'version': 1, 'action': request['action'], 'transactionId': request['transactionId'],
            'serviceId': request['serviceId'], 'taskId': request['taskId'], 'nodeId': request['nodeId'],
            'imageId': request['imageId'],
            'serviceSpecSha256': request['serviceSpecSha256'], **proof}


def _attest_running_readonly(request: dict, docker_json=_docker_json) -> dict:
    """Bind a read-only terminal probe to the current running WebUI task."""
    service = docker_json('service', request['serviceId'])
    spec = service.get('Spec') or {}
    task = docker_json('task', request['taskId'])
    status = task.get('Status') or {}
    container_id = (status.get('ContainerStatus') or {}).get('ContainerID')
    container = docker_json('container', container_id)
    container_spec = (spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}
    task_spec = (task.get('Spec') or {}).get('ContainerSpec') or {}
    container_config = container.get('Config') or {}
    mounts = [item for item in container_spec.get('Mounts') or [] if isinstance(item, dict)
              and item.get('Target') == '/app/backend/data']
    envs = []
    for values in (container_spec.get('Env') or [], task_spec.get('Env') or [],
                   container_config.get('Env') or []):
        parsed = {}
        for item in values:
            if not isinstance(item, str) or '=' not in item:
                raise ValueError('running WebUI environment is malformed')
            key, value = item.split('=', 1)
            if key in parsed:
                raise ValueError('running WebUI environment is ambiguous')
            parsed[key] = value
        envs.append(parsed)
    labels = container_config.get('Labels') or {}
    if (service.get('ID') != request['serviceId'] or spec.get('Name') != request['serviceName']
            or (spec.get('Mode') or {}).get('Replicated', {}).get('Replicas') != 1
            or hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
               != request['serviceSpecSha256']
            or (service.get('Version') or {}).get('Index') != request['serviceVersion']
            or container_spec.get('Image') != request['imageRef']
            or len(mounts) != 1 or mounts[0].get('Type') != 'bind'
            or mounts[0].get('Source') != request['dataMountSource']
            or mounts[0].get('ReadOnly', False) is not False
            or task.get('ID') != request['taskId'] or task.get('ServiceID') != request['serviceId']
            or task.get('NodeID') != request['nodeId'] or task.get('DesiredState') != 'running'
            or status.get('State') != 'running' or task_spec.get('Image') != request['imageRef']
            or hashlib.sha256(json.dumps(task.get('Spec') or {}, sort_keys=True,
                                         separators=(',', ':')).encode()).hexdigest()
               != request['taskSpecSha256']
            or not isinstance(container_id, str) or not CONTAINER_ID.fullmatch(container_id)
            or container.get('Id') != container_id or container.get('Image') != request['imageId']
            or (container.get('State') or {}).get('Running') is not True
            or labels.get('com.docker.swarm.service.id') != request['serviceId']
            or labels.get('com.docker.swarm.task.id') != request['taskId']
            or hashlib.sha256(json.dumps(container_config, sort_keys=True,
                                         separators=(',', ':')).encode()).hexdigest()
               != request['containerConfigSha256']
            or any(env.get('RAG_EMBEDDING_MODEL') != request.get('targetModel', request.get('sourceModel'))
                   for env in envs)):
        raise ValueError('running WebUI task or Chroma mount differs from terminal readback identity')
    image = docker_json('image', request['imageRef'])
    if image.get('Id') != request['imageId']:
        raise ValueError('running WebUI config image differs from its pinned image reference')
    if '@sha256:' in request['imageRef'] and request['imageRef'] not in (image.get('RepoDigests') or []):
        raise ValueError('running WebUI manifest digest is not bound to its config image')
    return service


def terminal_readback(request: dict, docker_json=_docker_json, *, reindex_module=None,
                      readonly_probe=_read_only_mount, scratch_probe=_read_write_mount,
                      disk_usage_fn=shutil.disk_usage) -> dict:
    """Reattest the running target WebUI and readable target Chroma schema.

    The mounted WebUI data is read-only to this job. The source archive and
    durable candidate receipt are checked independently; live records may have
    been added, edited, or removed after routes reopened, so the current index
    is checked for readability and compatible vector dimension rather than
    equality with the archived contents.
    """
    request = _validate_request(request, action='terminal-readback')
    _attest_running_readonly(request, docker_json)
    if not readonly_probe(DATA_ROOT) or not scratch_probe(SCRATCH_ROOT):
        raise ValueError('terminal readback requires an exact RO data bind and disk-backed scratch')
    archive = DATA_ROOT / PurePosixPath(request['archiveRelativePath'])
    scratch_source = DATA_ROOT / PurePosixPath(request['scratchRelativePath'])
    scratch = SCRATCH_ROOT
    _private_artifact_parents(archive)
    _private_artifact_parents(scratch_source / 'scratch-placeholder')
    info = scratch.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o700 or any(scratch.iterdir())):
        raise ValueError('terminal readback scratch is not a private empty directory')
    if _sha256(archive) != request['archiveSha256']:
        raise ValueError('terminal readback source archive digest differs')
    receipt_path = DATA_ROOT / PurePosixPath(request['candidateReceiptRelativePath'])
    _private_artifact_parents(receipt_path)
    receipt_info = receipt_path.lstat()
    if (not stat.S_ISREG(receipt_info.st_mode) or stat.S_ISLNK(receipt_info.st_mode)
            or receipt_info.st_uid != 0 or stat.S_IMODE(receipt_info.st_mode) != 0o600
            or receipt_info.st_nlink != 1):
        raise ValueError('terminal candidate receipt metadata is unsafe')
    receipt_raw = receipt_path.read_bytes()
    receipt = json.loads(receipt_raw)
    authorization = receipt.get('inferenceAuthorization') or {}
    historical_webui = receipt.get('openwebui') or {}
    if (hashlib.sha256(receipt_raw).hexdigest() != request['candidateReceiptSha256']
            or receipt_raw != (json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n').encode()
            or receipt.get('transactionId') != request['transactionId']
            or receipt.get('sourceGeneration') != request['sourceGeneration']
            or receipt.get('targetGeneration') != request['targetGeneration']
            or receipt.get('targetModel') != request['targetModel']
            or receipt.get('dimensions') != request['targetDimensions']
            or receipt.get('archiveSha256') != request['archiveSha256']
            or receipt.get('sourceInventorySha256') != request['sourceInventorySha256']
            or receipt.get('candidateInventorySha256') != request['candidateInventorySha256']
            or receipt.get('candidateTreeSha256') != request['candidateTreeSha256']
            or receipt.get('collections') != request['collections']
            or receipt.get('records') != request['records']
            or historical_webui.get('serviceId') != request['sourceServiceId']
            or historical_webui.get('taskId') != request['sourceTaskId']
            or historical_webui.get('nodeId') != request['sourceNodeId']
            or historical_webui.get('imageId') != request['sourceImageId']
            or historical_webui.get('serviceSpecSha256') != request['sourceServiceSpecSha256']
            or receipt.get('authenticatedInferenceProbe') is not True
            or authorization.get('scope') != 'historical-candidate-build-only'
            or authorization.get('targetAuthorizationAllowed') is not False):
        raise ValueError('terminal candidate receipt does not bind the completed target build')
    required = max(64 * 1024 * 1024, _chroma_archive_bytes(archive) * 2 + 64 * 1024 * 1024)
    if disk_usage_fn(scratch).free < required:
        raise ValueError('terminal readback disk scratch budget is insufficient')
    module = reindex_module or _chroma_reindex_module()
    with tempfile.TemporaryDirectory(prefix='chroma-terminal-proof-', dir=scratch) as temporary:
        work = Path(temporary)
        source_path = module.extract_chroma_snapshot(archive, work, request['archiveSha256'])
        source_inventory = module.inventory(source_path, require_private=False)
        if (source_inventory.get('inventorySha256') != request['sourceInventorySha256']
                or source_inventory.get('collections') != request['sourceCollections']
                or source_inventory.get('records') != request['sourceRecords']):
            raise ValueError('terminal source archive inventory differs from durable receipt')
        live_path = DATA_ROOT / 'vector_db'
        live_inventory = module.inventory(live_path, require_private=False)
        if (live_inventory.get('dimensions') not in (None, request['targetDimensions'])
                or type(live_inventory.get('records')) is not int
                or live_inventory['records'] < 0
                or type(live_inventory.get('collections')) is not int
                or live_inventory['collections'] < 0):
            raise ValueError('terminal live Chroma schema or vector dimensions are incompatible')
        # The candidate receipt proves the initial migrated inventory. Live
        # content is mutable after exposure, so terminal recovery checks that
        # the current database is readable and dimension-compatible without
        # requiring its records or tree hash to remain unchanged.
        checked = request['sourceRecords']
    # Re-attest identity after the storage probe so a task replacement cannot
    # race a successful readback.
    _attest_running_readonly(request, docker_json)
    return {'version': 1, 'action': 'terminal-readback',
            'transactionId': request['transactionId'], 'serviceId': request['serviceId'],
            'taskId': request['taskId'], 'nodeId': request['nodeId'], 'imageId': request['imageId'],
            'serviceSpecSha256': request['serviceSpecSha256'], 'archiveSha256': request['archiveSha256'],
            'sourceInventorySha256': source_inventory['inventorySha256'],
            'candidateInventorySha256': request['candidateInventorySha256'],
            'candidateTreeSha256': request['candidateTreeSha256'],
            'candidateReceiptSha256': hashlib.sha256(receipt_raw).hexdigest(),
            'authenticatedInferenceProbe': True, 'targetAuthorizationAllowed': False,
            'liveInventorySha256': live_inventory['inventorySha256'],
            'checkedSourceRecords': checked, 'liveRecords': live_inventory['records'],
            'dimensions': live_inventory['dimensions']}


def source_terminal_readback(request: dict, docker_json=_docker_json, *, reindex_module=None,
                             readonly_probe=_read_only_mount, scratch_probe=_read_write_mount,
                             disk_usage_fn=shutil.disk_usage) -> dict:
    """Reattest a running source WebUI without replaying old Chroma contents.

    The immutable archive is verified independently. Live source Chroma may
    contain legitimate writes/edits/deletes after routes reopened, so this
    proof checks that the exact live database remains readable and has a
    source-compatible vector dimension; it never replaces or hashes live rows.
    """
    request = _validate_request(request, action='source-terminal-readback')
    _attest_running_readonly(request, docker_json)
    if not readonly_probe(DATA_ROOT) or not scratch_probe(SCRATCH_ROOT):
        raise ValueError('source terminal readback requires an exact RO data bind and disk scratch')
    archive = DATA_ROOT / PurePosixPath(request['archiveRelativePath'])
    scratch_source = DATA_ROOT / PurePosixPath(request['scratchRelativePath'])
    scratch = SCRATCH_ROOT
    _private_artifact_parents(archive)
    _private_artifact_parents(scratch_source / 'scratch-placeholder')
    info = scratch.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o700 or any(scratch.iterdir())):
        raise ValueError('source terminal scratch is not a private empty directory')
    if _sha256(archive) != request['archiveSha256']:
        raise ValueError('source terminal archive digest differs from durable receipt')
    required = max(64 * 1024 * 1024, _chroma_archive_bytes(archive) * 2 + 64 * 1024 * 1024)
    if disk_usage_fn(scratch).free < required:
        raise ValueError('source terminal readback disk scratch budget is insufficient')
    module = reindex_module or _chroma_reindex_module()
    with tempfile.TemporaryDirectory(prefix='chroma-source-terminal-', dir=scratch) as temporary:
        source_path = module.extract_chroma_snapshot(archive, Path(temporary), request['archiveSha256'])
        source_inventory = module.inventory(source_path, require_private=False)
        live_path = DATA_ROOT / 'vector_db'
        live_inventory = module.inventory(live_path, require_private=False)
        if (source_inventory.get('inventorySha256') != request['sourceInventorySha256']
                or source_inventory.get('collections') != request['sourceCollections']
                or source_inventory.get('records') != request['sourceRecords']):
            raise ValueError('source terminal archive inventory differs from durable backup')
        if (live_inventory.get('dimensions') not in (None, request['sourceDimensions'])
                or type(live_inventory.get('collections')) is not int
                or live_inventory['collections'] < 0
                or type(live_inventory.get('records')) is not int
                or live_inventory['records'] < 0):
            raise ValueError('live source Chroma schema or vector dimensions are incompatible')
    # Recheck after reading the live database to catch a service/task/image/env
    # replacement racing the storage proof.
    _attest_running_readonly(request, docker_json)
    return {'version': 1, 'action': 'source-terminal-readback',
            'transactionId': request['transactionId'], 'serviceId': request['serviceId'],
            'taskId': request['taskId'], 'nodeId': request['nodeId'], 'imageId': request['imageId'],
            'serviceSpecSha256': request['serviceSpecSha256'],
            'archiveSha256': request['archiveSha256'],
            'sourceInventorySha256': source_inventory['inventorySha256'],
            'sourceCollections': source_inventory['collections'],
            'sourceRecords': source_inventory['records'],
            'liveInventorySha256': live_inventory['inventorySha256'],
            'liveCollections': live_inventory['collections'], 'liveRecords': live_inventory['records'],
            'dimensions': live_inventory['dimensions'], 'sourceGeneration': request['sourceGeneration'],
            'sourceModel': request['sourceModel']}


def main() -> None:
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        raise ValueError('Open WebUI readback job requires root')
    envelope = json.loads(Path('/run/configs/remote-proof-request.json').read_bytes())
    if (not isinstance(envelope, dict) or envelope.get('version') != 1
            or not re.fullmatch(r'[a-f0-9]{24}', str(envelope.get('nonce', '')))):
        raise ValueError('Open WebUI readback envelope is invalid')
    sources = envelope.get('sourceHashes')
    expected_source = RAG_STATUS_SOURCE if envelope.get('action') == 'preflight' else CHROMA_REINDEX_SOURCE
    if not isinstance(sources, dict) or set(sources) != {expected_source}:
        raise ValueError('Open WebUI readback code inventory differs')
    for name, expected in sources.items():
        source = Path('/run/proof-code') / name
        if hashlib.sha256(source.read_bytes()).hexdigest() != expected:
            raise ValueError('Open WebUI readback source changed')
    payload = {key: value for key, value in envelope.items() if key not in {'version', 'nonce', 'sourceHashes'}}
    if payload.get('action') == 'source-tree-identity':
        result = attest_source_tree(payload)
    elif payload.get('action') == 'live-consumer-identity':
        result = attest_live_consumer(payload)
    elif payload.get('action') == 'completed-job-identity':
        result = attest_completed_job(payload)
    elif payload.get('action') == 'stopped-consumer-identity':
        result = attest_stopped_consumer(payload)
    elif payload.get('action') == 'preflight':
        module_spec = importlib.util.spec_from_file_location('ai_stand_remote_rag_status',
                                                              '/run/proof-code/' + RAG_STATUS_SOURCE)
        if module_spec is None or module_spec.loader is None:
            raise ValueError('Open WebUI RAG preflight verifier is unavailable')
        module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(module)
        result = preflight_source(payload, status_fn=module.status)
    elif payload.get('action') == 'prepare':
        result = prepare_node_artifacts(payload)
    elif payload.get('action') == 'candidate-receipt':
        result = persist_candidate_receipt(payload)
    elif payload.get('action') == 'verify-candidate-receipt':
        result = verify_candidate_receipt(payload)
    elif payload.get('action') == 'restore-from-backup':
        result = restore_from_backup(payload)
    elif payload.get('action') == 'terminal-readback':
        result = terminal_readback(payload)
    elif payload.get('action') == 'source-terminal-readback':
        result = source_terminal_readback(payload)
    else:
        result = readback(payload)
    print(json.dumps({'version': 1, 'nonce': envelope['nonce'], 'result': result},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('Open WebUI readback failed', file=sys.stderr)
        sys.exit(1)
