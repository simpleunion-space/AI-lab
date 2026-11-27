"""Read-only Open WebUI embedding binding for a model-reconciler release."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat

from probe_job import docker, inspect_one
from retire_runtime import running_tasks


def _env(container: dict) -> dict:
    value = container.get('Env')
    if not isinstance(value, list) or any(not isinstance(item, str) or '=' not in item for item in value):
        raise ValueError('Open WebUI environment unavailable')
    result = {}
    for item in value:
        key, _, data = item.partition('=')
        if key in result:
            raise ValueError('Open WebUI environment is ambiguous')
        result[key] = data
    return result


def snapshot(storage: Path, stack: str, expected_model: str | None,
             *, allow_unconfigured_model: bool = False) -> dict:
    """Attest env on service/task/container and the existing Chroma root.

    No SQL, collection or document content is returned. This identifies the
    current store, but is not an inventory of its contents or index health.
    """
    if (not storage.is_absolute() or any(part.is_symlink() for part in (storage, *storage.parents))
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack)
            or expected_model is not None and
               (not isinstance(expected_model, str) or not expected_model or len(expected_model) > 256)
            or type(allow_unconfigured_model) is not bool):
        raise ValueError('invalid Open WebUI binding inputs')
    name = stack + '_openwebui'
    service = inspect_one('service', name)
    spec = service.get('Spec') or {}
    if (not re.fullmatch(r'[a-z0-9]{25}', str(service.get('ID', ''))) or spec.get('Name') != name
            or ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas') != 1):
        raise ValueError('Open WebUI service identity is ambiguous')
    tasks = running_tasks(service)
    node = docker(['info', '--format', '{{.Swarm.NodeID}}']).stdout.decode('ascii').strip()
    if len(tasks) != 1 or not re.fullmatch(r'[a-z0-9]{25}', node):
        raise ValueError('Open WebUI task or local node is ambiguous')
    task = inspect_one('task', tasks[0])
    status = task.get('Status') or {}
    container_id = (status.get('ContainerStatus') or {}).get('ContainerID')
    if (task.get('ID') != tasks[0] or task.get('ServiceID') != service['ID'] or task.get('NodeID') != node
            or task.get('DesiredState') != 'running' or status.get('State') != 'running'
            or not re.fullmatch(r'[a-f0-9]{64}', str(container_id))):
        raise ValueError('Open WebUI task is not running on this node')
    container = inspect_one('container', container_id)
    cconfig = container.get('Config') or {}
    labels = cconfig.get('Labels') or {}
    if (container.get('Id') != container_id or (container.get('State') or {}).get('Running') is not True
            or labels.get('com.docker.swarm.service.id') != service['ID']
            or labels.get('com.docker.swarm.task.id') != tasks[0]):
        raise ValueError('Open WebUI running container differs from task')
    service_container = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
    task_container = (task.get('Spec') or {}).get('ContainerSpec') or {}
    wanted = {'ENABLE_PERSISTENT_CONFIG': 'False', 'RAG_EMBEDDING_ENGINE': 'openai',
              'RAG_EMBEDDING_MODEL_AUTO_UPDATE': 'False',
              'RAG_OPENAI_API_BASE_URL': 'http://agentgateway:4000/v1'}
    observed_models = []
    for environment in (_env(service_container), _env(task_container), _env(cconfig)):
        if any(environment.get(key) != value for key, value in wanted.items()):
            raise ValueError('Open WebUI live embedding binding differs')
        model = environment.get('RAG_EMBEDDING_MODEL', '')
        if (not isinstance(model, str) or len(model) > 256
                or expected_model is not None and model and model != expected_model
                or not model and not allow_unconfigured_model):
            raise ValueError('Open WebUI live embedding binding differs')
        # Open WebUI defaults to Chroma when VECTOR_DB is not set. Record this
        # effective default, but reject an explicitly selected different store.
        if environment.get('VECTOR_DB', 'chroma').lower() != 'chroma':
            raise ValueError('Open WebUI live embedding binding differs')
        observed_models.append(model)
        if environment.get('CHROMA_HTTP_HOST') or environment.get('DATABASE_URL') or environment.get('DATABASE_TYPE'):
            raise ValueError('remote or external Open WebUI RAG storage is not covered')
    if len(set(observed_models)) != 1:
        raise ValueError('Open WebUI live embedding binding differs')
    data = storage / 'openwebui-data/server'
    mounts = [item for item in service_container.get('Mounts', []) if isinstance(item, dict)
              and item.get('Type') == 'bind' and item.get('Source') == str(data)
              and item.get('Target') == '/app/backend/data']
    if len(mounts) != 1:
        raise ValueError('Open WebUI data mount differs')
    root, catalog = data / 'vector_db', data / 'vector_db/chroma.sqlite3'
    if any(part.is_symlink() for part in (root, catalog, *root.parents)):
        raise ValueError('unsafe Chroma path')
    root_info, catalog_info = root.lstat(), catalog.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or not stat.S_ISREG(catalog_info.st_mode):
        raise ValueError('Chroma store unavailable')
    fingerprint = hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'serviceId': service['ID'], 'taskId': task['ID'], 'containerId': container_id, 'nodeId': node,
            'serviceSpecSha256': fingerprint, 'model': observed_models[0],
            'modelExplicitlyConfigured': bool(observed_models[0]),
            'store': {'rootDevice': root_info.st_dev, 'rootInode': root_info.st_ino,
                      'catalogDevice': catalog_info.st_dev, 'catalogInode': catalog_info.st_ino}}
