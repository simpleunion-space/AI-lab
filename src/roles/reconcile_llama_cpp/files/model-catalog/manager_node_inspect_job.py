#!/usr/bin/env python3
"""Attest a model manager's container and image on its own Docker node."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ID = re.compile(r'^[a-z0-9]{25}$')
SHA = re.compile(r'^[a-f0-9]{64}$')
IMAGE_ID = re.compile(r'^sha256:[a-f0-9]{64}$')
DEPENDENCY = 'reconciles/llama-cpp/model-catalog/node_identity.py'


def docker_json(kind: str, identity: str = '') -> dict:
    if kind not in {'info', 'service', 'task', 'container', 'image'}:
        raise ValueError('unsupported Docker identity kind')
    command = (['docker', 'info', '--format', '{{json .Swarm.NodeID}}'] if kind == 'info'
               else ['docker', kind, 'inspect', identity])
    output = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            check=False, timeout=30)
    if output.returncode or len(output.stdout) > 2 * 1024 * 1024:
        raise ValueError('Docker identity inspection failed')
    result = json.loads(output.stdout)
    if kind == 'info':
        return {'Swarm': {'NodeID': result}}
    if not isinstance(result, list) or len(result) != 1 or not isinstance(result[0], dict):
        raise ValueError('Docker identity response is invalid')
    return result[0]


def inspect_manager(request: dict, *, inspect=docker_json, dependency_root=Path('/run/proof-code')) -> dict:
    expected = {'version', 'nonce', 'sourceHashes', 'serviceId', 'serviceName', 'taskId', 'nodeId',
                'containerId', 'imageRef', 'serviceSpecSha256'}
    if (not isinstance(request, dict) or set(request) != expected or request['version'] != 1
            or not isinstance(request['nonce'], str) or not re.fullmatch(r'[a-f0-9]{24}', request['nonce'])
            or any(not isinstance(request[k], str) or not ID.fullmatch(request[k])
                   for k in ('serviceId', 'taskId', 'nodeId'))
            or not isinstance(request['containerId'], str) or not SHA.fullmatch(request['containerId'])
            or not isinstance(request['serviceSpecSha256'], str) or not SHA.fullmatch(request['serviceSpecSha256'])
            or not isinstance(request['serviceName'], str)
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,127}_llama-cpp-reconcile', request['serviceName'])
            or not isinstance(request['imageRef'], str)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}', request['imageRef'])
            or not isinstance(request['sourceHashes'], dict) or set(request['sourceHashes']) != {DEPENDENCY}):
        raise ValueError('manager proof request is invalid')
    dep = dependency_root / DEPENDENCY
    if dep.is_symlink() or not dep.is_file() or hashlib.sha256(dep.read_bytes()).hexdigest() != request['sourceHashes'][DEPENDENCY]:
        raise ValueError('manager proof dependency differs')
    info = inspect('info')
    service = inspect('service', request['serviceId'])
    task = inspect('task', request['taskId'])
    container = inspect('container', request['containerId'])
    image = inspect('image', request['imageRef'])
    spec = service.get('Spec') or {}
    template = spec.get('TaskTemplate') or {}
    task_container = (task.get('Spec') or {}).get('ContainerSpec') or {}
    status = task.get('Status') or {}
    labels = (container.get('Config') or {}).get('Labels') or {}
    digest = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    image_id = image.get('Id')
    refs = (image.get('RepoDigests') or []) + (image.get('RepoTags') or [])
    if ((info.get('Swarm') or {}).get('NodeID') != request['nodeId']
            or service.get('ID') != request['serviceId'] or spec.get('Name') != request['serviceName']
            or (spec.get('Labels') or {}).get('ai-stand.reconcile') != 'llama-cpp-reconcile'
            or (spec.get('Mode') or {}).get('Replicated', {}).get('Replicas') != 1
            or digest != request['serviceSpecSha256']
            or (template.get('ContainerSpec') or {}).get('Image') != request['imageRef']
            or task.get('ID') != request['taskId'] or task.get('ServiceID') != request['serviceId']
            or task.get('NodeID') != request['nodeId'] or task.get('DesiredState') != 'running'
            or status.get('State') != 'running'
            or (status.get('ContainerStatus') or {}).get('ContainerID') != request['containerId']
            or task_container.get('Image') != request['imageRef']
            or container.get('Id') != request['containerId'] or (container.get('State') or {}).get('Running') is not True
            or labels.get('com.docker.swarm.service.id') != request['serviceId']
            or labels.get('com.docker.swarm.task.id') != request['taskId']
            or not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id)
            or image_id != container.get('Image') or request['imageRef'] not in refs):
        raise ValueError('manager node identity differs')
    return {'serviceId': request['serviceId'], 'taskId': request['taskId'], 'nodeId': request['nodeId'],
            'containerId': request['containerId'], 'imageId': image_id, 'imageRef': request['imageRef'],
            'serviceSpecSha256': digest}


def main() -> None:
    request = json.loads(Path('/run/configs/remote-proof-request.json').read_text(encoding='utf-8'))
    result = inspect_manager(request)
    print(json.dumps({'version': 1, 'nonce': request['nonce'], 'result': result},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('manager node proof unavailable', file=sys.stderr)
        raise SystemExit(1)
