#!/usr/bin/env python3
"""Run the Open WebUI withdrawal proof on its exact Swarm node.

This host-equivalent job receives only its pinned immutable code configs,
Docker socket, the one Open WebUI bearer file and the live Gateway config.
It is a component proof, never a retirement acknowledgement by itself.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time

from desired import read_protected_json
from probe_job import docker, inspect_one, recover_owned, resource_id
from withdrawal_http import valid_model
from withdrawal_owner_job import confirm_missing, remove_bounded, service_snapshot
from withdrawal_remote_ui_task import FILES

ID = re.compile(r'^[a-z0-9]{25}$')
IMAGE = re.compile(r'^sha256:[a-f0-9]{64}$')


def source_bytes(root, relative):
    path = root / relative
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('remote UI proof source path is unsafe')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 400 * 1024:
            raise ValueError('remote UI proof source is invalid')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            value = stream.read(400 * 1024 + 1)
        if len(value) > 400 * 1024:
            raise ValueError('remote UI proof source is too large')
        return value
    finally:
        os.close(descriptor)


def run_remote_ui(stack, image_id, token_source, gateway_config, active_model, withdrawn, timeout=360):
    if (not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack)
            or not isinstance(image_id, str) or not IMAGE.fullmatch(image_id) or not valid_model(active_model)
            or not isinstance(withdrawn, list) or not withdrawn or len(withdrawn) > 64
            or any(not valid_model(item) for item in withdrawn)
            or len(set(withdrawn)) != len(withdrawn) or active_model in withdrawn
            or type(timeout) is not int or not 30 <= timeout <= 900):
        raise ValueError('invalid remote Open WebUI proof parameters')
    for value in (token_source, gateway_config):
        path = Path(value)
        if not path.is_absolute() or '..' in path.parts or ',' in str(path):
            raise ValueError('invalid remote Open WebUI bind source')
    ui, ui_state = service_snapshot(stack + '_openwebui')
    _gateway, gateway_state = service_snapshot(stack + '_agentgateway')
    node = ui_state['nodeId']
    root = Path(__file__).resolve().parents[3]
    contents = {relative: source_bytes(root, relative) for relative in FILES}
    task_code = source_bytes(root, 'reconciles/llama-cpp/model-catalog/withdrawal_remote_ui_task.py')
    nonce = secrets.token_hex(12)
    sources = {name: hashlib.sha256(value).hexdigest() for name, value in contents.items()}
    request = {'version': 1, 'nonce': nonce, 'stack': stack, 'probeImageId': image_id,
               'gatewayConfig': str(gateway_config), 'activeModel': active_model,
               'withdrawn': withdrawn, 'sourceHashes': sources}
    labels = f'ai-stand.model-probe-run={nonce}'
    entries = [('task', task_code), ('request', json.dumps(request, sort_keys=True, separators=(',', ':')).encode())]
    entries.extend((f'src-{index}', contents[name]) for index, name in enumerate(FILES))
    names = [f'ai-ui-remote-{label}-{nonce}' for label, _ in entries]
    config_ids = [None] * len(entries)
    attempted = [False] * len(entries)
    job_name, job_id, job_attempted = f'ai-ui-remote-{nonce}', None, False
    try:
        for index, (_, value) in enumerate(entries):
            attempted[index] = True
            config_ids[index] = resource_id(docker(['config', 'create', '--label', labels, names[index], '-'],
                                                    input_data=value).stdout)
        args = ['service', 'create', '--name', job_name, '--label', labels, '--mode', 'replicated-job',
                '--detach=true', '--replicas', '1', '--restart-condition', 'none', '--user', '0:0',
                '--read-only', '--cap-drop', 'ALL', '--constraint', 'node.id==' + node, '--no-resolve-image',
                '--mount', 'type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock',
                '--mount', 'type=bind,source=' + str(token_source) + ',target=/run/proof-secrets/openwebui-token,readonly',
                '--mount', 'type=bind,source=' + str(gateway_config) + ',target=' + str(gateway_config) + ',readonly',
                '--config', 'source=' + names[0] + ',target=/run/proof-code/reconciles/llama-cpp/model-catalog/withdrawal_remote_ui_task.py,mode=0400',
                '--config', 'source=' + names[1] + ',target=/run/configs/remote-ui-request.json,mode=0400']
        for index, relative in enumerate(FILES, 2):
            args.extend(['--config', 'source=' + names[index] + ',target=/run/proof-code/' + relative + ',mode=0400'])
        args.extend(['--env', 'PYTHONDONTWRITEBYTECODE=1', '--entrypoint', '/usr/bin/python3', image_id,
                     '/run/proof-code/reconciles/llama-cpp/model-catalog/withdrawal_remote_ui_task.py'])
        job_attempted = True
        job_id = resource_id(docker(args, timeout=60).stdout)
        job = inspect_one('service', job_id)
        spec = job.get('Spec') or {}
        task = spec.get('TaskTemplate') or {}
        container = task.get('ContainerSpec') or {}
        mounts = container.get('Mounts') or []
        actual_mounts = {(item.get('Source'), item.get('Target'), bool(item.get('ReadOnly', False)))
                         for item in mounts if isinstance(item, dict) and item.get('Type') == 'bind'}
        expected_mounts = {('/var/run/docker.sock', '/var/run/docker.sock', False),
                           (str(token_source), '/run/proof-secrets/openwebui-token', True),
                           (str(gateway_config), str(gateway_config), True)}
        config_refs = container.get('Configs') or []
        expected_configs = {config_ids[0]: '/run/proof-code/reconciles/llama-cpp/model-catalog/withdrawal_remote_ui_task.py',
                            config_ids[1]: '/run/configs/remote-ui-request.json'}
        expected_configs.update({config_ids[index]: '/run/proof-code/' + relative
                                 for index, relative in enumerate(FILES, 2)})
        found_configs = {item.get('ConfigID'): (item.get('File') or {}).get('Name')
                         for item in config_refs if isinstance(item, dict)}
        if (spec.get('Name') != job_name or (spec.get('Labels') or {}).get('ai-stand.model-probe-run') != nonce
                or container.get('Image') != image_id or container.get('User') != '0:0'
                or container.get('ReadOnly') is not True or set(container.get('CapabilityDrop') or []) not in ({'ALL'}, {'CAP_ALL'})
                or container.get('CapabilityAdd') or container.get('Secrets') or len(mounts) != 3
                or actual_mounts != expected_mounts or found_configs != expected_configs
                or any((item.get('File') or {}).get('Mode') != 0o400 for item in config_refs)
                or (spec.get('EndpointSpec') or {}).get('Ports') or task.get('Networks')
                or (task.get('Placement') or {}).get('Constraints') != ['node.id==' + node]
                or container.get('Command') != ['/usr/bin/python3']
                or container.get('Args') != ['/run/proof-code/reconciles/llama-cpp/model-catalog/withdrawal_remote_ui_task.py']):
            raise ValueError('remote Open WebUI proof job scope differs')
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tasks = docker(['service', 'ps', '--no-trunc', '--quiet', job_id]).stdout.decode('ascii').split()
            if len(tasks) > 1:
                raise ValueError('remote Open WebUI proof has multiple tasks')
            if tasks:
                current = inspect_one('task', tasks[0])
                current_node = current.get('NodeID')
                if current.get('ServiceID') != job_id or (current_node and current_node != node):
                    raise ValueError('remote Open WebUI proof ran on the wrong node')
                state = (current.get('Status') or {}).get('State')
                if state == 'complete' and current_node == node:
                    break
                if state in {'failed', 'rejected', 'orphaned', 'shutdown'}:
                    raise ValueError('remote Open WebUI proof job failed')
            time.sleep(1)
        else:
            raise ValueError('remote Open WebUI proof job timed out')
        if inspect_one('service', job_id).get('Spec') != spec:
            raise ValueError('remote Open WebUI proof job changed')
        try:
            result = json.loads(docker(['service', 'logs', '--raw', job_id]).stdout)
        except (ValueError, UnicodeError) as error:
            raise ValueError('remote Open WebUI proof response is invalid') from error
        if (not isinstance(result, dict) or set(result) != {'version', 'nonce', 'proof'}
                or result['version'] != 1 or result['nonce'] != nonce or not isinstance(result['proof'], dict)):
            raise ValueError('remote Open WebUI proof response is invalid')
        proof = result['proof']
        if (proof.get('service') != 'openwebui' or proof.get('role') != 'chat'
                or proof.get('checks') != {'catalog': True, 'completion': True}
                or not isinstance(proof.get('configSha256'), str)
                or not re.fullmatch(r'[a-f0-9]{64}', proof['configSha256'])
                or not isinstance(proof.get('binding'), dict)
                or proof['binding'].get('ui') != ui_state or proof['binding'].get('gateway') != gateway_state):
            raise ValueError('remote Open WebUI proof is incomplete or stale')
        if (service_snapshot(stack + '_openwebui')[1] != ui_state
                or service_snapshot(stack + '_agentgateway')[1] != gateway_state
                or any(source_bytes(root, name) != contents[name] for name in FILES)):
            raise ValueError('consumers or code changed during remote Open WebUI proof')
        return proof
    finally:
        if job_id is None and job_attempted:
            job_id = recover_owned('service', job_name, nonce)
        if job_id is not None:
            remove_bounded('service', job_id, nonce, job_name)
        elif job_attempted:
            confirm_missing('service', name=job_name)
        for index in reversed(range(len(names))):
            identifier = config_ids[index]
            if identifier is None and attempted[index]:
                identifier = recover_owned('config', names[index], nonce)
            if identifier is not None:
                remove_bounded('config', identifier, nonce, names[index])
            elif attempted[index]:
                confirm_missing('config', name=names[index])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pins', type=Path, required=True)
    parser.add_argument('--token-source', type=Path, required=True)
    parser.add_argument('--gateway-config', type=Path, required=True)
    parser.add_argument('--stack', default='ai-stand')
    parser.add_argument('--active-model', required=True)
    parser.add_argument('--withdrawn', action='append', required=True)
    args = parser.parse_args()
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        raise ValueError('remote Open WebUI proof requires root')
    result = run_remote_ui(args.stack, read_protected_json(args.pins).get('probeImageId'),
                           args.token_source, args.gateway_config, args.active_model, args.withdrawn)
    print(json.dumps({'version': 1, 'service': result['service'], 'role': result['role'],
                      'checks': result['checks'], 'configSha256': result['configSha256']},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('remote Open WebUI withdrawal proof unavailable', file=sys.stderr)
        sys.exit(1)
