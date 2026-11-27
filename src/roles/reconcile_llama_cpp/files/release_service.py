"""Attest the exact model reconciler service before/after a fenced release."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import quote


class ServiceError(RuntimeError):
    pass


TERMINAL = {'complete', 'shutdown', 'failed', 'rejected', 'orphaned', 'remove'}


def wait_spec(api, expected: dict, *, image_id: str | None = None,
              timeout: int = 180, clock=time.monotonic, sleep=time.sleep):
    """Wait for no live old tasks, or one local, healthy exact-spec task."""
    if type(timeout) is not int or not 1 <= timeout <= 600:
        raise ServiceError('invalid reconciler readiness timeout')
    if image_id is not None and not re.fullmatch(r'sha256:[a-f0-9]{64}', image_id):
        raise ServiceError('invalid reconciler image identity')
    name = expected.get('Name')
    replicas = ((expected.get('Mode') or {}).get('Replicated') or {}).get('Replicas')
    if name != 'ai-stand_llama-cpp-reconcile' or type(replicas) is not int or replicas not in (0, 1):
        raise ServiceError('invalid expected reconciler service')
    deadline = clock() + timeout
    while True:
        service = api.inspect_service(name)
        if not isinstance(service, dict) or service.get('Spec') != expected:
            raise ServiceError('reconciler ServiceSpec changed while waiting')
        service_id = service.get('ID')
        if not re.fullmatch(r'[a-z0-9]{25}', str(service_id)):
            raise ServiceError('reconciler service identity is invalid')
        query = quote(json.dumps({'service': [service_id]}, separators=(',', ':')), safe='')
        tasks = api.request('GET', '/tasks?filters=' + query)
        if not isinstance(tasks, list) or any(not isinstance(task, dict) for task in tasks):
            raise ServiceError('reconciler task inventory is unavailable')
        active = [task for task in tasks if (task.get('Status') or {}).get('State') not in TERMINAL]
        if replicas == 0 and not active:
            return
        if replicas == 1 and len(active) == 1:
            task = active[0]
            status = task.get('Status') or {}
            task_id = task.get('ID')
            container_id = (status.get('ContainerStatus') or {}).get('ContainerID')
            if task.get('DesiredState') == 'running' and status.get('State') == 'running':
                if (task.get('ServiceID') != service_id or not re.fullmatch(r'[a-z0-9]{25}', str(task_id))
                        or not re.fullmatch(r'[a-f0-9]{64}', str(container_id))):
                    raise ServiceError('running reconciler task identity is invalid')
                info = api.request('GET', '/info')
                node = (info.get('Swarm') or {}).get('NodeID') if isinstance(info, dict) else None
                if not isinstance(node, str) or not node or task.get('NodeID') != node:
                    raise ServiceError('reconciler is not running on this node')
                container_spec = ((expected.get('TaskTemplate') or {}).get('ContainerSpec') or {})
                task_spec = ((task.get('Spec') or {}).get('ContainerSpec') or {})
                for key in ('Image', 'Command', 'Args', 'Env', 'Mounts'):
                    if task_spec.get(key) != container_spec.get(key):
                        raise ServiceError('running reconciler task differs from ServiceSpec')
                container = api.request('GET', '/containers/' + quote(container_id, safe='') + '/json')
                if not isinstance(container, dict):
                    raise ServiceError('running reconciler container is unavailable')
                labels = ((container.get('Config') or {}).get('Labels') or {}) if isinstance(container, dict) else {}
                state = (container.get('State') or {}) if isinstance(container, dict) else {}
                if (container.get('Id') != container_id or state.get('Running') is not True
                        or image_id is not None and container.get('Image') != image_id
                        or labels.get('com.docker.swarm.service.id') != service_id
                        or labels.get('com.docker.swarm.task.id') != task_id):
                    raise ServiceError('running reconciler container identity differs')
                health = (state.get('Health') or {}).get('Status')
                if health == 'healthy':
                    return
                if health == 'unhealthy':
                    raise ServiceError('reconciler container is unhealthy')
        if clock() >= deadline:
            raise ServiceError('reconciler did not reach exact healthy/stopped state')
        sleep(1)
