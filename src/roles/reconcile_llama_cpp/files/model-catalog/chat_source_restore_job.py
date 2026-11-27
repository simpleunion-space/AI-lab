#!/usr/bin/env python3
"""Run a manager-permitted, node-pinned chat source restore on ai02."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
import time
import json

from desired import read_protected_json
from probe_job import docker, inspect_one
from ready_relay import read_relay_key
from withdrawal_remote_job import run

ID = re.compile(r'^[a-z0-9]{25}$')
IMAGE = re.compile(r'^sha256:[a-f0-9]{64}$')
FILES = (
    'components/agentgateway/model_policy.py',
    'reconciles/llama-cpp/model-catalog/chat_source_snapshot.py',
    'reconciles/llama-cpp/model-catalog/chat_transition.py',
    'reconciles/llama-cpp/model-catalog/desired.py',
    'reconciles/openclaw/tenants/reconcile.py',
    'reconciles/llama-cpp/model-catalog/active_bundle.py',
    'reconciles/llama-cpp/model-catalog/publish_ready.py',
    'reconciles/llama-cpp/model-catalog/local_model_ready.py',
    'reconciles/llama-cpp/model-catalog/selection.py',
)


def local_reconcile_image(service_name, expected_node, expected_stack):
    if (not isinstance(service_name, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}_openclaw-reconcile', service_name)
            or not ID.fullmatch(str(expected_node))
            or not isinstance(expected_stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', expected_stack)):
        raise ValueError('OpenClaw reconcile service identity is invalid')
    local_node = docker(['info', '--format', '{{.Swarm.NodeID}}']).stdout.decode('ascii').strip()
    if local_node != expected_node:
        raise ValueError('local reconcile host is not the captured source node')
    rows = json.loads(docker(['service', 'inspect', service_name]).stdout)
    if not isinstance(rows, list) or len(rows) != 1:
        raise ValueError('OpenClaw reconcile service is ambiguous')
    service = rows[0]
    spec = service.get('Spec') or {}
    service_id = service.get('ID')
    service_version = (service.get('Version') or {}).get('Index')
    labels = spec.get('Labels') or {}
    container_spec = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
    image_ref = container_spec.get('Image')
    if (not ID.fullmatch(str(service_id)) or type(service_version) is not int or service_version <= 0
            or spec.get('Name') != service_name or labels.get('ai-stand.reconcile') != 'openclaw-reconcile'
            or not isinstance(image_ref, str) or not image_ref):
        raise ValueError('OpenClaw reconcile service identity or image reference is unbound')
    task_ids = docker(['service', 'ps', '--no-trunc', '--quiet', service_id]).stdout.decode('ascii').split()
    live = []
    for task_id in task_ids:
        if not ID.fullmatch(task_id):
            raise ValueError('OpenClaw reconcile task ID is invalid')
        task = inspect_one('task', task_id)
        status = task.get('Status') or {}
        if task.get('DesiredState') == 'running' and status.get('State') == 'running':
            live.append((task_id, task))
    if len(live) != 1:
        raise ValueError('OpenClaw reconcile service does not have one exact running task')
    task_id, task = live[0]
    container_id = ((task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID', '')
    task_spec = task.get('Spec') or {}
    service_network_ids = [item.get('Target') for item in ((spec.get('TaskTemplate') or {}).get('Networks') or [])
                           if isinstance(item, dict)]
    task_network_ids = [item.get('Target') for item in (task_spec.get('Networks') or [])
                        if isinstance(item, dict)]
    if (task.get('ID') != task_id or task.get('ServiceID') != service_id or task.get('NodeID') != expected_node
            or (((task_spec.get('ContainerSpec') or {}).get('Image')) != image_ref)
            or len(task_network_ids) != len(task_spec.get('Networks') or [])
            or set(task_network_ids) != set(service_network_ids)
            or not re.fullmatch(r'[a-f0-9]{64}', str(container_id))):
        raise ValueError('OpenClaw reconcile task is not bound to the captured service/node')
    container = inspect_one('container', container_id)
    container_labels = (container.get('Config') or {}).get('Labels') or {}
    image_id = container.get('Image')
    if (container.get('Id') != container_id or (container.get('State') or {}).get('Running') is not True
            or container_labels.get('com.docker.swarm.service.id') != service_id
            or container_labels.get('com.docker.swarm.task.id') != task_id
            or not IMAGE.fullmatch(str(image_id))):
        raise ValueError('OpenClaw reconcile task image ID cannot be verified')
    secret_refs = container_spec.get('Secrets') or []
    network_refs = ((spec.get('TaskTemplate') or {}).get('Networks') or [])
    network_ids = {}
    for ref in network_refs:
        target = ref.get('Target') if isinstance(ref, dict) else None
        if not isinstance(target, str) or not ID.fullmatch(target) or target in network_ids.values():
            raise ValueError('OpenClaw reconcile network attachment is invalid or duplicated')
        network = inspect_one('network', target)
        name = network.get('Name')
        expected_names = {expected_stack + '_ai-core', expected_stack + '_ai-openclaw-route-config',
                          expected_stack + '_ai-openclaw-model-access'}
        if (network.get('Id') != target or name not in expected_names or network.get('Driver') != 'overlay'
                or network.get('Scope') != 'swarm'
                or (network.get('Labels') or {}).get('com.docker.stack.namespace') != expected_stack):
            raise ValueError('OpenClaw reconcile network is outside the installation allowlist')
        network_ids[name] = target
    expected_names = {expected_stack + '_ai-core', expected_stack + '_ai-openclaw-route-config',
                      expected_stack + '_ai-openclaw-model-access'}
    if set(network_ids) != expected_names:
        raise ValueError('OpenClaw reconcile network attachments differ from the approved Compose set')
    admission_secret = []
    for ref in secret_refs:
        file = ref.get('File') or {} if isinstance(ref, dict) else {}
        if file.get('Name') == '/run/secrets/openclaw-authentik-token':
            secret_id = ref.get('SecretID')
            uid, gid, mode = file.get('UID'), file.get('GID'), file.get('Mode')
            if (not re.fullmatch(r'[a-z0-9]{25}', str(secret_id))
                    or not re.fullmatch(r'[0-9]{1,10}', str(uid))
                    or not re.fullmatch(r'[0-9]{1,10}', str(gid))
                    or type(mode) is not int or mode not in (0o400, 0o440, 0o444)):
                raise ValueError('OpenClaw reconcile Authentik secret reference is invalid')
            admission_secret.append((secret_id, file['Name'], str(uid), str(gid), mode))
    if len(admission_secret) != 1:
        raise ValueError('OpenClaw reconcile service must mount one exact Authentik API secret')
    return {'serviceId': service_id, 'version': service_version,
            'specSha256': hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
            'taskId': task_id, 'nodeId': expected_node, 'containerId': container_id, 'imageId': image_id,
            'authentikSecret': admission_secret[0],
            # Authentik is reached on the approved core network. Route-config
            # and model-access overlays are intentionally not exposed to this job.
            'networkIds': (network_ids[expected_stack + '_ai-core'],)}


def _permit_signature(permit, key):
    unsigned = {name: value for name, value in permit.items() if name != 'signature'}
    body = b'ai-stand-chat-source-restore-permit\0' + json.dumps(
        unsigned, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def run_source_restore(*, node_id, image_id=None, reconcile_service=None, snapshot_path: Path, postimage_path: Path,
                       candidate_path: Path, manifest_path: Path, route_map_path: Path, storage_root: Path,
                       relay_key_path: Path, settings_path: Path, permit: dict, docker_cli='docker', timeout=900):
    if (not isinstance(node_id, str) or not ID.fullmatch(node_id)
            or (image_id is not None and (not isinstance(image_id, str) or not IMAGE.fullmatch(image_id)))
            or any(not Path(value).is_absolute() for value in
                   (snapshot_path, postimage_path, candidate_path, manifest_path, route_map_path,
                    storage_root, relay_key_path, settings_path))
            or not isinstance(timeout, int) or not 30 <= timeout <= 900):
        raise ValueError('chat source restore job inputs are invalid')
    settings = read_protected_json(Path(settings_path))
    topology = settings.get('topology') if isinstance(settings, dict) else None
    expected_stack = topology.get('stack') if isinstance(topology, dict) else None
    if not isinstance(expected_stack, str):
        raise ValueError('OpenClaw installation stack is unavailable for network allowlisting')
    reconcile_binding = local_reconcile_image(reconcile_service, node_id, expected_stack)
    if image_id is not None and image_id != reconcile_binding['imageId']:
        raise ValueError('requested restore image differs from the running OpenClaw reconcile image')
    image_id = reconcile_binding['imageId']
    storage_root = Path(storage_root)
    if (storage_root.is_symlink() or not storage_root.is_dir()
            or any(Path(value).is_symlink() for value in (snapshot_path, postimage_path,
                                                          candidate_path, manifest_path, route_map_path,
                                                          relay_key_path, settings_path))):
        raise ValueError('chat source restore storage path is unsafe')
    key = read_relay_key(Path(relay_key_path))
    fields = {'version', 'operation', 'nonce', 'transitionKey', 'nodeId', 'preimageSha256',
              'postimageSha256', 'managerReceiptSha256', 'routeCloseReceiptSha256',
              'closedRouteMapSha256', 'intermediateServices', 'intermediateFileHashes',
              'generatedAt', 'expiresAt', 'signature'}
    if (not isinstance(permit, dict) or set(permit) != fields or permit.get('version') != 1
            or permit.get('operation') != 'restore'
            or not re.fullmatch(r'[a-f0-9]{24}', str(permit.get('nonce', '')))
            or type(permit.get('expiresAt')) is not int
            or type(permit.get('generatedAt')) is not int
            or not permit['generatedAt'] <= int(time.time()) < permit['expiresAt'] <= permit['generatedAt'] + 900
            or not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('managerReceiptSha256', '')))
            or (permit.get('routeCloseReceiptSha256') is not None and
                not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('routeCloseReceiptSha256'))))
            or (permit.get('closedRouteMapSha256') is not None and
                not re.fullmatch(r'[a-f0-9]{64}', str(permit.get('closedRouteMapSha256'))))
            or ((permit.get('routeCloseReceiptSha256') is None) !=
                (permit.get('closedRouteMapSha256') is None))
            or not isinstance(permit.get('intermediateServices'), list)
            or len(permit['intermediateServices']) > 256
            or not isinstance(permit.get('intermediateFileHashes'), dict)
            or len(permit['intermediateFileHashes']) > 256
            or (permit.get('routeCloseReceiptSha256') is None and permit['intermediateServices'])
            or not hmac.compare_digest(_permit_signature(permit, key), str(permit.get('signature', '')))
            or permit.get('nodeId') != node_id):
        raise ValueError('chat source restore permit names a different node')
    candidate = read_protected_json(candidate_path)
    snapshot = read_protected_json(snapshot_path)
    postimage = read_protected_json(postimage_path)
    from chat_transition import transition_key
    key_id = transition_key(candidate)
    preimage_sha = hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(',', ':'),
                                             ensure_ascii=True).encode('ascii')).hexdigest()
    post_unsigned = {name: value for name, value in postimage.items() if name != 'postimageSha256'}
    post_sha = hashlib.sha256(json.dumps(post_unsigned, sort_keys=True, separators=(',', ':'),
                                         ensure_ascii=True).encode('ascii')).hexdigest()
    if (snapshot.get('key') != key_id or postimage.get('key') != key_id
            or permit.get('transitionKey') != key_id
            or permit.get('preimageSha256') != preimage_sha
            or permit.get('postimageSha256') != post_sha
            or postimage.get('postimageSha256') != post_sha
            or snapshot.get('nodeId') != node_id or postimage.get('nodeId') != node_id):
        raise ValueError('chat source restore permit does not match protected pre/postimage')
    if (str(route_map_path) not in snapshot.get('files', {})
            or str(route_map_path) not in postimage.get('fileHashes', {})
            or not Path(route_map_path).is_relative_to(storage_root)):
        raise ValueError('route map is not a captured source preimage under the mounted storage root')
    manifest_root = next((path for path in (Path(manifest_path), *Path(manifest_path).parents)
                          if path.name == 'openclaw-tenants'), None)
    if manifest_root is None or not Path(snapshot_path).is_relative_to(storage_root):
        raise ValueError('chat source restore paths do not share the expected protected storage root')
    fence = {'version': 1, 'purpose': 'chat-source-restore', 'nonce': permit['nonce'],
             'managerReceiptSha256': permit['managerReceiptSha256'], 'transitionKey': key_id,
             'preimageSha256': preimage_sha, 'postimageSha256': post_sha,
             'nodeId': node_id, 'expiresAt': permit['expiresAt']}
    tenants_dir = Path(__file__).resolve().parents[2] / 'openclaw/tenants'
    if str(tenants_dir) not in sys.path:
        sys.path.insert(0, str(tenants_dir))
    import reconcile
    with reconcile.owner_write_lock(Path(manifest_path), permit_nonce=permit['nonce']):
        reconcile.bind_chat_source_fence_permit_locked(Path(manifest_path), fence)
    result = run(node_id, image_id, 'reconciles/llama-cpp/model-catalog/chat_source_restore_task.py',
                 FILES, {'transitionKey': key_id, 'nodeId': node_id,
                         'snapshotPath': str(snapshot_path), 'postimagePath': str(postimage_path),
                         'manifestPath': str(manifest_path), 'routeMapPath': str(route_map_path),
                         'settingsPath': '/run/configs/chat-owner-settings.json',
                         'relayKeyPath': str(relay_key_path),
                         'candidate': candidate, 'preimageSha256': preimage_sha,
                         'postimageSha256': post_sha, 'managerPermit': permit},
                 [('/var/run/docker.sock', '/var/run/docker.sock', False),
                  (str(storage_root), str(storage_root), False),
                  (str(settings_path), '/run/configs/chat-owner-settings.json', True)], timeout=timeout,
                 nonce=permit['nonce'], secrets=[reconcile_binding['authentikSecret']],
                 networks=reconcile_binding['networkIds'])
    if (not isinstance(result, dict) or result.get('version') != 1 or result.get('nonce') != permit['nonce']
            or result.get('key') != key_id or result.get('nodeId') != node_id
            or result.get('preimageSha256') != preimage_sha or result.get('postimageSha256') != post_sha
            or result.get('managerReceiptSha256') != permit['managerReceiptSha256']
            or result.get('permitGeneratedAt') != permit['generatedAt']
            or result.get('permitExpiresAt') != permit['expiresAt']
            or result.get('routeCloseReceiptSha256') != permit.get('routeCloseReceiptSha256')
            or result.get('closedRouteMapSha256') != permit.get('closedRouteMapSha256')
            or result.get('intermediateServices') != permit.get('intermediateServices')
            or result.get('intermediateFileHashes') != permit.get('intermediateFileHashes')):
        raise ValueError('node-pinned chat source restore receipt differs from its manager permit')
    if reconcile_binding is not None and local_reconcile_image(reconcile_service, node_id, expected_stack) != reconcile_binding:
        raise ValueError('OpenClaw reconcile service changed during the node-pinned restore')
    return result
