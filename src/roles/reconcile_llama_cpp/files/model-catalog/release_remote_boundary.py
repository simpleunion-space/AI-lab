#!/usr/bin/env python3
"""Read-only OpenClaw index binding boundary on the tenant node.

The interactive process keeps native tenant locks until its stdin closes.
The manager must check process/channel liveness throughout the transaction.
This does not prove or cover Open WebUI's independent RAG binding.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from desired import read_protected_json
from publish_ready import model_lock
from release_tree import tree_hash


def docker(*args):
    result = subprocess.run(['docker', *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            check=False, timeout=30)
    if result.returncode or len(result.stdout) > 4 * 1024 * 1024:
        raise ValueError('cannot inspect tenant Swarm state')
    return result.stdout


def _config(path: Path) -> dict:
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('unsafe tenant config path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4 * 1024 * 1024:
            raise ValueError('invalid tenant config')
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError('invalid tenant config')
    return value


def _environment(items):
    if not isinstance(items, list) or any(not isinstance(item, str) or '=' not in item for item in items):
        raise ValueError('invalid tenant environment')
    result = {}
    for item in items:
        key, _, value = item.partition('=')
        if key in result:
            raise ValueError('ambiguous tenant environment')
        result[key] = value
    return result


def _one(kind: str, identifier: str) -> dict:
    value = json.loads(docker('inspect', '--type', kind, identifier))
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise ValueError('ambiguous tenant object')
    return value[0]


def _running_task(service: dict, env: dict) -> dict:
    service_id = service['ID']
    ids = docker('service', 'ps', '--no-trunc', '--quiet', '--filter', 'desired-state=running',
                 service_id).decode('ascii').split()
    node_id = docker('info', '--format', '{{.Swarm.NodeID}}').decode('ascii').strip()
    if (len(ids) != 1 or not re.fullmatch(r'[a-z0-9]{25}', ids[0])
            or not re.fullmatch(r'[a-z0-9]{25}', node_id)):
        raise ValueError('tenant task or node is ambiguous')
    task = _one('task', ids[0])
    status = task.get('Status') or {}
    container_id = (status.get('ContainerStatus') or {}).get('ContainerID')
    if (task.get('ID') != ids[0] or task.get('ServiceID') != service_id or task.get('NodeID') != node_id
            or task.get('DesiredState') != 'running' or status.get('State') != 'running'
            or not re.fullmatch(r'[a-f0-9]{64}', str(container_id))):
        raise ValueError('tenant task is not running on the expected node')
    task_env = _environment(((task.get('Spec') or {}).get('ContainerSpec') or {}).get('Env'))
    keys = ('OPENCLAW_LANCEDB_ENABLED', 'OPENCLAW_LANCEDB_DB_PATH',
            'OPENCLAW_LANCEDB_EMBEDDING_MODEL', 'OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS')
    if any(task_env.get(key) != env.get(key) for key in keys):
        raise ValueError('tenant task memory binding differs from service')
    container = _one('container', container_id)
    labels = (container.get('Config') or {}).get('Labels') or {}
    if (container.get('Id') != container_id or (container.get('State') or {}).get('Running') is not True
            or labels.get('com.docker.swarm.service.id') != service_id
            or labels.get('com.docker.swarm.task.id') != ids[0]):
        raise ValueError('tenant container differs from running task')
    return {'taskId': ids[0], 'containerId': container_id, 'nodeId': node_id}


def snapshot(storage: Path, *, tenant_stack: str = 'ai-stand-openclaw', repo: Path | None = None) -> dict:
    """Read current owner bindings while native cycle and owner locks are held."""
    if (not storage.is_absolute() or any(part.is_symlink() for part in (storage, *storage.parents))
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', tenant_stack)):
        raise ValueError('invalid tenant boundary inputs')
    control = storage / 'ai-stand-data/openclaw-tenants'
    manifest = read_protected_json(control / 'manifest.json')
    tenants = manifest.get('tenants')
    if manifest.get('version') not in (2, 3) or not isinstance(tenants, dict) or len(tenants) > 1024:
        raise ValueError('invalid tenant manifest')
    for path in (control / '.owner-write-fence.json', control / 'routes/tenant-routes.map.embedding-transition-fence.json',
                 control / 'model-catalog/chat-candidate.json', control / 'model-catalog/embedding-candidate.json'):
        if path.exists() or path.is_symlink():
            raise ValueError('tenant model transition is pending')
    for name in ('embedding-transitions', 'embedding-phases'):
        directory = control / name
        if directory.is_symlink() or (directory.exists() and (not directory.is_dir() or any(directory.iterdir()))):
            raise ValueError('tenant embedding transition is pending')
    try:
        found = set(docker('service', 'ls', '--filter', 'label=ai-stand.openclaw-tenant',
                           '--format', '{{.Name}}').decode('ascii').splitlines())
    except UnicodeError as error:
        raise ValueError('invalid tenant service list') from error
    expected = set()
    result = {}
    for owner, record in sorted(tenants.items()):
        if (not re.fullmatch(r'[a-f0-9]{24}', str(owner)) or not isinstance(record, dict)
                or record.get('serviceKey') != 'gateway-' + owner
                or record.get('embeddingTransition') != 'none' or record.get('ready') is not True):
            raise ValueError('tenant manifest is not stable')
        service_name = tenant_stack + '_gateway-' + owner
        expected.add(service_name)
        items = json.loads(docker('service', 'inspect', service_name))
        if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
            raise ValueError('ambiguous tenant service')
        service = items[0]
        spec = service.get('Spec') or {}
        container = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
        if (not re.fullmatch(r'[a-z0-9]{25}', str(service.get('ID', '')))
                or spec.get('Name') != service_name or (spec.get('Labels') or {}).get('ai-stand.openclaw-tenant') != owner
                or ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas') != 1):
            raise ValueError('tenant service identity differs')
        env = _environment(container.get('Env'))
        task = _running_task(service, env)
        enabled = env.get('OPENCLAW_LANCEDB_ENABLED')
        if enabled not in ('0', '1'):
            raise ValueError('tenant memory setting is absent')
        home = storage / 'openclaw-data' / ('tenant-' + owner) / 'gateway'
        matching = [mount for mount in container.get('Mounts', []) if isinstance(mount, dict)
                    and mount.get('Type') == 'bind' and mount.get('Source') == str(home)
                    and mount.get('Target') == '/home/ai']
        if len(matching) != 1:
            raise ValueError('tenant home mount differs')
        config = _config(home / '.openclaw/openclaw.json')
        entry = (((config.get('plugins') or {}).get('entries') or {}).get('memory-lancedb') or {})
        binding = {'enabled': enabled == '1'}
        if enabled == '1':
            db_path = env.get('OPENCLAW_LANCEDB_DB_PATH')
            model = env.get('OPENCLAW_LANCEDB_EMBEDDING_MODEL')
            dimensions = env.get('OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS')
            if (not re.fullmatch(r'/home/ai/\.openclaw/memory/[A-Za-z0-9_.-]+', str(db_path))
                    or str(db_path).endswith(('/.', '/..')) or not isinstance(model, str) or not model
                    or not str(dimensions).isdigit() or not 1 <= int(dimensions) <= 65536):
                raise ValueError('invalid tenant memory binding')
            memory = entry.get('config') or {}
            embedding = memory.get('embedding') or {}
            if (entry.get('enabled') is not True or memory.get('dbPath') != db_path
                    or embedding.get('model') != model or embedding.get('dimensions') != int(dimensions)):
                raise ValueError('tenant live memory configuration differs')
            binding.update({'dbPath': db_path, 'model': model, 'dimensions': int(dimensions)})
        elif entry.get('enabled') is True:
            raise ValueError('disabled tenant memory remains enabled in its live config')
        result[owner] = {'serviceId': service['ID'], **task, 'binding': binding}
    if found != expected:
        raise ValueError('tenant manifest and live service inventory differ')
    value = {'tenants': result}
    if repo is not None:
        value['releaseSha256'] = tree_hash(repo)
    return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--storage', type=Path, required=True)
    parser.add_argument('--tenant-stack', default='ai-stand-openclaw')
    parser.add_argument('--cycle-lock', type=Path, default=Path('/run/lock/ai-stand-openclaw-cycle.lock'))
    args = parser.parse_args()
    control = args.storage / 'ai-stand-data/openclaw-tenants'
    try:
        with model_lock(args.cycle_lock), model_lock(control / '.owner-write.lock'):
            for line in sys.stdin:
                if line == 'snapshot\n':
                    print(json.dumps({'status': 'ok', **snapshot(args.storage, tenant_stack=args.tenant_stack,
                                                                 repo=Path(__file__).resolve().parents[3])},
                                     sort_keys=True, separators=(',', ':')), flush=True)
                elif line == 'exit\n':
                    return 0
                else:
                    raise ValueError('unknown boundary command')
    except Exception as error:
        print(json.dumps({'status': 'error', 'type': type(error).__name__}, separators=(',', ':')), flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
