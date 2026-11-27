#!/usr/bin/env python3
"""Read-only proof of an isolated owner Gateway's task and HTTP health.

This proof is deliberately insufficient to reopen ingress: authenticated
embedding inference, fresh owner admission, candidate lease and rollback
proofs still have to be checked by the future coordinator.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import time

import embedding_phase as phase
import tenant_quiesce as q


def _verify_image_binding(docker: str, image_ref: str, image_id: str) -> None:
    """Bind the protected image ref (manifest/tag) to the running image config ID."""
    if (not isinstance(image_ref, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}', image_ref)
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id or '')):
        raise q.QuiesceError('invalid Gateway image binding')
    images = q.r.docker_json(docker, ['image', 'inspect', image_ref])
    image_names = (images[0].get('RepoDigests') or [] if '@' in image_ref
                   else images[0].get('RepoTags') or []) if isinstance(images, list) and len(images) == 1 else []
    if (not isinstance(images, list) or len(images) != 1 or images[0].get('Id') != image_id
            or image_ref not in image_names):
        raise q.QuiesceError('owner Gateway manifest digest is not bound to the runtime image ID')


def target_health(docker: str, lock: Path, manifest: Path, request: dict, marker: Path, route: Path,
                  lease: int, *, data_root: Path, phase_sha256: str, node_id: str, image_id: str,
                  image_ref: str, cycle_lock_fd: int | None = None) -> dict:
    if (not re.fullmatch(r'[a-z0-9]{25}', node_id or '')
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id or '')
            or not isinstance(image_ref, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}', image_ref)
            or not re.fullmatch(r'[0-9a-f]{64}', phase_sha256 or '')
            or not data_root.is_absolute() or '..' in data_root.parts):
        raise q.QuiesceError('invalid Gateway proof inputs')
    lock_fd = phase.locked_cycle(lock, inherited_fd=cycle_lock_fd)
    try:
        if marker != manifest.parent / 'embedding-transitions' / (str(request.get('tenantId')) + '.json'):
            raise q.QuiesceError('owner marker path differs')
        marker_sha = phase.closed_owner(request, marker, route, lease)
        record, _ = q.private_json(manifest.parent / 'embedding-phases' / (request['tenantId'] + '.json'), phase_sha256)
        plan = record.get('plan')
        if (record.get('phase') != 'verify-target' or record.get('markerSha256') != marker_sha
                or record.get('issuer') != request.get('issuer') or record.get('subject') != request.get('subject')
                or record.get('authentikUid') != request.get('authentikUid')
                or record.get('tenantId') != request.get('tenantId') or record.get('serviceId') != request.get('serviceId')
                or record.get('sourceGeneration') != request.get('sourceGeneration')
                or record.get('targetGeneration') != request.get('targetGeneration')
                or not isinstance(plan, dict) or type(plan.get('expiresAt')) is not int
                or plan['expiresAt'] <= int(time.time())):
            raise q.QuiesceError('owner target phase is invalid or expired')
        result = q.r.docker_json(docker, ['service', 'inspect', request['serviceId']])
        if not isinstance(result, list) or len(result) != 1:
            raise q.QuiesceError('owner Gateway service is unavailable')
        service = result[0]; spec = service.get('Spec') or {}; template = spec.get('TaskTemplate') or {}
        container = template.get('ContainerSpec') or {}
        service_image = container.get('Image')
        if (service.get('ID') != request['serviceId'] or spec.get('Name') != request['serviceName']
                or (spec.get('Labels') or {}).get('ai-stand.openclaw-tenant') != request['tenantId']
                or (spec.get('Mode') or {}).get('Replicated', {}).get('Replicas') != 1
                or service_image != image_ref or (spec.get('EndpointSpec') or {}).get('Ports')):
            raise q.QuiesceError('owner Gateway service identity or image differs')
        _verify_image_binding(docker, image_ref, image_id)
        service_version = (service.get('Version') or {}).get('Index')
        if type(service_version) is not int or service_version < 1:
            raise q.QuiesceError('owner Gateway service version is unavailable')
        mounts = container.get('Mounts') or []
        homes = [item for item in mounts if item.get('Target') == '/home/ai']
        expected_home = str(data_root / ('tenant-' + request['tenantId']) / 'gateway')
        if (len(homes) != 1 or homes[0].get('Type') != 'bind' or homes[0].get('Source') != expected_home
                or homes[0].get('ReadOnly') is True
                or any(item.get('Source') in ('/var/run/docker.sock', '/run/docker.sock')
                       or item.get('Target') in ('/var/run/docker.sock', '/run/docker.sock') for item in mounts)):
            raise q.QuiesceError('owner Gateway storage mount differs')
        env = {}
        for item in container.get('Env') or []:
            if not isinstance(item, str) or '=' not in item:
                raise q.QuiesceError('owner Gateway environment is invalid')
            key, value = item.split('=', 1)
            if key in env:
                raise q.QuiesceError('owner Gateway environment is ambiguous')
            env[key] = value
        expected = {'OPENCLAW_TENANT_ID': request['tenantId'], 'OPENCLAW_TENANT_SUBJECT': request['subject'],
                    'OPENCLAW_TENANT_AUTHENTIK_UID': request['authentikUid'],
                    'OPENCLAW_LANCEDB_DB_PATH': plan.get('dbPath'),
                    'OPENCLAW_LANCEDB_EMBEDDING_MODEL': plan.get('model'),
                    'OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS': str(plan.get('dimensions')),
                    'OPENCLAW_EMBEDDING_TOKEN_FILE': '/run/secrets/openclaw-embedding-token'}
        if any(env.get(k) != v for k, v in expected.items()):
            raise q.QuiesceError('owner Gateway environment differs from phase')
        matching = [item for item in container.get('Secrets') or []
                    if (item.get('File') or {}).get('Name') == 'openclaw-embedding-token']
        file = (matching[0].get('File') or {}) if len(matching) == 1 else {}
        if (len(matching) != 1 or matching[0].get('SecretID') != plan.get('secretId')
                or matching[0].get('SecretName') != plan.get('secretName')
                or str(file.get('UID')) != '10000' or str(file.get('GID')) != '20000' or file.get('Mode') != 0o400):
            raise q.QuiesceError('owner Gateway credential mount differs')
        lines = q.r.docker_json(docker, ['service', 'ps', '--no-trunc', '--filter', 'desired-state=running',
                                        '--format', '{{json .}}', request['serviceId']], allow_text=True)
        tasks = [json.loads(line) for line in str(lines).splitlines() if line.strip()]
        if len(tasks) != 1 or not re.fullmatch(r'[a-z0-9]{25}', str(tasks[0].get('ID', ''))):
            raise q.QuiesceError('owner Gateway running task is ambiguous')
        result = q.r.docker_json(docker, ['inspect', '--type', 'task', tasks[0]['ID']])
        if not isinstance(result, list) or len(result) != 1:
            raise q.QuiesceError('owner Gateway task is unavailable')
        task = result[0]; status = task.get('Status') or {}; container_id = (status.get('ContainerStatus') or {}).get('ContainerID', '')
        if (task.get('ServiceID') != request['serviceId'] or task.get('NodeID') != node_id
                or task.get('DesiredState') != 'running' or status.get('State') != 'running'
                or (task.get('Spec') or {}).get('ContainerSpec', {}).get('Image') != service_image
                or not re.fullmatch(r'[0-9a-f]{64}', container_id)):
            raise q.QuiesceError('owner Gateway task differs')
        inspected = q.r.docker_json(docker, ['container', 'inspect', container_id])
        if (not isinstance(inspected, list) or len(inspected) != 1 or inspected[0].get('Id') != container_id
                or inspected[0].get('Image') != image_id
                or (inspected[0].get('State') or {}).get('Health', {}).get('Status') != 'healthy'):
            raise q.QuiesceError('owner Gateway container is not healthy with the pinned image')
        try:
            proc = subprocess.run([docker, 'exec', '--user', '10000:20000', container_id, 'curl', '--fail', '--silent',
                                   '--max-time', '5', 'http://127.0.0.1:18789/healthz'],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise q.QuiesceError('owner Gateway health probe failed') from None
        if proc.returncode != 0 or plan['expiresAt'] <= int(time.time()):
            raise q.QuiesceError('owner Gateway health probe failed or lease expired')
        current_service = q.r.docker_json(docker, ['service', 'inspect', request['serviceId']])
        current_task = q.r.docker_json(docker, ['inspect', '--type', 'task', tasks[0]['ID']])
        if (not isinstance(current_service, list) or len(current_service) != 1
                or (current_service[0].get('Version') or {}).get('Index') != service_version
                or not isinstance(current_task, list) or len(current_task) != 1
                or current_task[0] != task):
            raise q.QuiesceError('owner Gateway changed during health proof')
        q.private_json(manifest.parent / 'embedding-phases' / (request['tenantId'] + '.json'), phase_sha256)
        phase.closed_owner(request, marker, route, lease)
        return {'status': 'pending_bearer_and_cutover_proof', 'tenantId': request['tenantId'],
                'serviceId': request['serviceId'], 'taskId': tasks[0]['ID'], 'imageId': image_id,
                'phaseSha256': phase_sha256}
    finally:
        os.close(lock_fd)
