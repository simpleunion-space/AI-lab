#!/usr/bin/env python3
"""Run owner withdrawal probes beside the active OpenClaw reconcile service.

This produces only bounded component evidence. Retirement requires independent
consumer, route and state checks repeated under the lifecycle lock.
"""
from __future__ import annotations

import argparse
import json
from pathlib import PurePosixPath, Path
import re
import sys

from desired import read_protected_json
from probe_job import inspect_one
from withdrawal_http import valid_model
from withdrawal_owner_job import service_snapshot
from withdrawal_remote_job import run
from withdrawal_remote_owner_task import FILES

IMAGE = re.compile(r'^sha256:[a-f0-9]{64}$')
TENANT = re.compile(r'^[a-f0-9]{24}$')


def bound_path(value):
    if not isinstance(value, str):
        raise ValueError('remote proof path is invalid')
    path = PurePosixPath(value)
    if not path.is_absolute() or '..' in path.parts or ',' in value or str(path) != value:
        raise ValueError('remote proof path is invalid')
    return path


def check_mounts(service, task_id, source, target, *, readonly):
    """Require the same unique bind in the service and currently running task."""
    service_container = (((service.get('Spec') or {}).get('TaskTemplate') or {}).get('ContainerSpec') or {})
    task_container = (inspect_one('task', task_id).get('Spec') or {}).get('ContainerSpec') or {}
    for container in (service_container, task_container):
        matches = [mount for mount in container.get('Mounts') or [] if isinstance(mount, dict)
                   and mount.get('Type') == 'bind' and mount.get('Source') == source
                   and mount.get('Target') == target and bool(mount.get('ReadOnly', False)) == readonly]
        if len(matches) != 1:
            raise ValueError('OpenClaw reconcile or authorizer state mount differs')


def bindings(control_stack, image_id, manifest, permissions, reconcile_stack=None):
    manifest, permissions = bound_path(manifest), bound_path(permissions)
    reconcile_stack = reconcile_stack or control_stack
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', reconcile_stack):
        raise ValueError('invalid OpenClaw reconcile stack')
    reconcile, reconcile_state = service_snapshot(reconcile_stack + '_openclaw-reconcile')
    auth, auth_state = service_snapshot(control_stack + '_openclaw-model-access-authorizer')
    if (reconcile_state['nodeId'] != auth_state['nodeId']
            or (reconcile.get('Spec') or {}).get('Name') != reconcile_stack + '_openclaw-reconcile'
            or (reconcile.get('Spec') or {}).get('Labels', {}).get('com.docker.stack.namespace') != reconcile_stack
            or (auth.get('Spec') or {}).get('Name') != control_stack + '_openclaw-model-access-authorizer'
            or (auth.get('Spec') or {}).get('Labels', {}).get('com.docker.stack.namespace') != control_stack
            or (reconcile.get('Spec') or {}).get('Labels', {}).get('ai-stand.reconcile') != 'openclaw-reconcile'
            or (auth.get('Spec') or {}).get('Labels', {}).get('ai-stand.model-access-authorizer') != 'true'):
        raise ValueError('model authorization services do not match OpenClaw reconcile')
    container = ((reconcile.get('Spec') or {}).get('TaskTemplate') or {}).get('ContainerSpec') or {}
    if container.get('Image') != image_id:
        raise ValueError('OpenClaw reconcile image differs from proof image')
    # Match the protected manifest to exactly one writable same-path reconcile
    # directory and the authorization snapshot to the author's read-only /data.
    sources = []
    for mount in container.get('Mounts') or []:
        if not isinstance(mount, dict) or mount.get('Type') != 'bind' or mount.get('ReadOnly', False):
            continue
        try:
            source, target = bound_path(mount.get('Source')), bound_path(mount.get('Target'))
            if source == target and manifest != source and manifest.is_relative_to(source):
                sources.append(str(source))
        except ValueError:
            continue
    if len(sources) != 1:
        raise ValueError('tenant manifest has no unique reconcile state mount')
    check_mounts(reconcile, reconcile_state['taskId'], sources[0], sources[0], readonly=False)
    if permissions.name != 'permissions.json':
        raise ValueError('unexpected model authorization snapshot')
    check_mounts(auth, auth_state['taskId'], str(permissions.parent), '/data', readonly=True)
    return {'reconcile': reconcile_state, 'authorizer': auth_state}


def run_remote_owners(stack, image_id, manifest, permissions, active_model, withdrawn, *, role, timeout=360,
                      tenant_stack=None, control_stack=None, reconcile_stack=None):
    tenant_stack = tenant_stack or stack + '-openclaw'
    control_stack = control_stack or stack
    reconcile_stack = reconcile_stack or control_stack
    if (not isinstance(stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack)
            or not isinstance(tenant_stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', tenant_stack)
            or not isinstance(control_stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', control_stack)
            or not isinstance(reconcile_stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', reconcile_stack)
            or not isinstance(image_id, str) or not IMAGE.fullmatch(image_id) or not valid_model(active_model)
            or not isinstance(withdrawn, list) or not withdrawn or len(withdrawn) > 64
            or any(not valid_model(item) for item in withdrawn)
            or len(set(withdrawn)) != len(withdrawn) or active_model in withdrawn or role not in {'chat', 'embedding'}):
        raise ValueError('invalid remote owner proof parameters')
    state = bindings(control_stack, image_id, manifest, permissions, reconcile_stack)
    manifest_path, permissions_path = bound_path(manifest), bound_path(permissions)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', manifest_path.name):
        raise ValueError('invalid manifest name')
    result = run(state['reconcile']['nodeId'], image_id,
                 'reconciles/llama-cpp/model-catalog/withdrawal_remote_owner_task.py', FILES,
                 {'stack': stack, 'tenantStack': tenant_stack, 'probeImageId': image_id, 'activeModel': active_model,
                  'withdrawn': withdrawn, 'role': role, 'manifestName': manifest_path.name},
                 [('/var/run/docker.sock', '/var/run/docker.sock', False),
                  (str(manifest_path.parent), '/run/proof-input/tenant', True),
                  (str(permissions_path.parent), '/run/proof-input/access', True)], timeout=timeout)
    authorization, owners = result.get('authorization'), result.get('owners')
    remote_job = result.get('remoteJob') if isinstance(result, dict) else None
    if (set(result) != {'version', 'nonce', 'role', 'authorization', 'owners', 'remoteJob'}
            or not isinstance(remote_job, dict) or remote_job.get('nodeId') != state['reconcile']['nodeId']
            or not re.fullmatch(r'[a-z0-9]{25}', str(remote_job.get('serviceId', '')))
            or not re.fullmatch(r'[a-f0-9]{64}', str(remote_job.get('containerId', '')))
            or remote_job.get('imageId') != image_id or result.get('role') != role
            or not isinstance(authorization, dict) or set(authorization) != {'snapshotSha256', 'policySha256', 'expiresAt', 'owners'}
            or not re.fullmatch(r'[a-f0-9]{64}', str(authorization.get('snapshotSha256', '')))
            or not re.fullmatch(r'[a-f0-9]{64}', str(authorization.get('policySha256', '')))
            or type(authorization.get('expiresAt')) is not int or type(authorization.get('owners')) is not int
            or not isinstance(owners, list) or authorization['owners'] != len(owners)):
        raise ValueError('remote owner authorization proof is incomplete')
    seen = set()
    for owner in owners:
        if (not isinstance(owner, dict) or set(owner) != {'tenant', 'role', 'checks', 'defaultTurn', 'binding'}
                or not TENANT.fullmatch(str(owner.get('tenant', ''))) or owner['tenant'] in seen
                or owner.get('role') != role or owner.get('checks') != {'catalog': True, 'metadata': True, 'completion': True}
                or owner.get('defaultTurn') != {'ok': True, 'model': active_model, 'provider': 'agentgateway'}
                or not isinstance(owner.get('binding'), dict)):
            raise ValueError('remote owner HTTP proof is incomplete')
        seen.add(owner['tenant'])
    if bindings(control_stack, image_id, manifest, permissions, reconcile_stack) != state:
        raise ValueError('OpenClaw reconcile or authorization service changed during proof')
    return {'version': 1, 'role': role, 'authorization': authorization, 'owners': owners, 'binding': state}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pins', type=Path, required=True)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--permissions', required=True)
    parser.add_argument('--stack', default='ai-stand')
    parser.add_argument('--tenant-stack')
    parser.add_argument('--control-stack')
    parser.add_argument('--reconcile-stack')
    parser.add_argument('--active-model', required=True)
    parser.add_argument('--withdrawn', action='append', required=True)
    parser.add_argument('--role', choices=['chat', 'embedding'], required=True)
    args = parser.parse_args()
    result = run_remote_owners(args.stack, read_protected_json(args.pins).get('probeImageId'),
                               args.manifest, args.permissions, args.active_model, args.withdrawn, role=args.role,
                               tenant_stack=args.tenant_stack, control_stack=args.control_stack,
                               reconcile_stack=args.reconcile_stack)
    print(json.dumps({'version': 1, 'role': result['role'], 'owners': len(result['owners'])},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('remote owner withdrawal proof unavailable', file=sys.stderr)
        sys.exit(1)
