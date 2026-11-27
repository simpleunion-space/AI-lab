#!/usr/bin/env python3
"""Verify withdrawn chat models through the actual Open WebUI service bearer.

This is a component proof only. It never issues a retirement acknowledgement;
all owner jobs, authorization snapshots and consumer drains are separate gates.
Run on the node hosting the exact Open WebUI task, as a Swarm manager.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import hmac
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
from retire_runtime import config_hash
from withdrawal_http import valid_model
from withdrawal_owner_job import confirm_missing, remove_bounded, service_snapshot

ID = re.compile(r'^[a-z0-9]{25}$')
IMAGE = re.compile(r'^sha256:[a-f0-9]{64}$')


def protected_token(path):
    path = Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('unsafe Open WebUI token path')
    parent = path.parent.stat()
    expected_mode = 0o755 if str(path) == '/run/proof-secrets/openwebui-token' else 0o700
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) != expected_mode:
        raise ValueError('Open WebUI token directory is not protected')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or not 1 <= info.st_size <= 512):
            raise ValueError('Open WebUI token file is not protected')
        with os.fdopen(descriptor, 'r', encoding='ascii', closefd=False) as stream:
            token = stream.read(513).strip()
    finally:
        os.close(descriptor)
    if not token or any(ord(value) < 33 or ord(value) > 126 for value in token):
        raise ValueError('Open WebUI token is invalid')
    return token


def get_env(container, name):
    found = []
    for entry in container.get('Env') or []:
        if isinstance(entry, str) and entry.startswith(name + '='):
            found.append(entry.split('=', 1)[1])
    if len(found) != 1:
        raise ValueError('Gateway service token binding is ambiguous')
    return found[0]


def current_binding(stack, token, gateway_config):
    ui, ui_state = service_snapshot(stack + '_openwebui')
    gateway, gateway_state = service_snapshot(stack + '_agentgateway')
    ui_task = inspect_one('task', ui_state['taskId'])
    gateway_task = inspect_one('task', gateway_state['taskId'])
    node = docker(['info', '--format', '{{.Swarm.NodeID}}']).stdout.decode('ascii').strip()
    if not ID.fullmatch(node) or node != ui_state['nodeId']:
        raise ValueError('Open WebUI audit must run on its own Swarm node')
    container_id = ((ui_task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID')
    if not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id):
        raise ValueError('Open WebUI running container is unavailable')
    gateway_spec = ((gateway.get('Spec') or {}).get('TaskTemplate') or {}).get('ContainerSpec') or {}
    gateway_task_spec = (gateway_task.get('Spec') or {}).get('ContainerSpec') or {}
    if not hmac.compare_digest(get_env(gateway_spec, 'AGENTGATEWAY_OPENWEBUI_TOKEN'), token) or not hmac.compare_digest(
            get_env(gateway_task_spec, 'AGENTGATEWAY_OPENWEBUI_TOKEN'), token):
        raise ValueError('Open WebUI token does not match the live Gateway')
    config = Path(gateway_config)
    digest, _ = config_hash(config)
    for container in (gateway_spec, gateway_task_spec):
        mounts = [item for item in container.get('Mounts') or [] if item.get('Target') == '/config/config.yaml']
        if (len(mounts) != 1 or mounts[0].get('Type') != 'bind' or mounts[0].get('Source') != str(config)
                or mounts[0].get('ReadOnly') is not True):
            raise ValueError('Gateway config mount differs from the inspected file')
    try:
        started = datetime.fromisoformat((gateway_task['Status']['Timestamp']).replace('Z', '+00:00')).timestamp()
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError('Gateway task start time is invalid') from error
    if config.stat().st_mtime > started + 1:
        raise ValueError('Gateway task predates its configuration')
    network = inspect_one('network', stack + '_ai-core')
    network_id = network.get('Id')
    if (not isinstance(network_id, str) or not ID.fullmatch(network_id) or network.get('Name') != stack + '_ai-core'
            or network.get('Driver') != 'overlay' or network.get('Scope') != 'swarm'
            or str((network.get('Options') or {}).get('encrypted', '')).lower() != 'true'
            or (network.get('Labels') or {}).get('com.docker.stack.namespace') != stack):
        raise ValueError('Open WebUI network is not the protected installation overlay')
    def attached(task_or_service, service=False, alias=None):
        base = ((task_or_service.get('Spec') or {}).get('TaskTemplate') or {}) if service else task_or_service.get('Spec') or {}
        return any(item.get('Target') == network_id and (alias is None or alias in item.get('Aliases', []))
                   for item in base.get('Networks') or [] if isinstance(item, dict))
    if (not attached(ui, True) or not attached(ui_task) or not attached(gateway, True, 'agentgateway')
            or not attached(gateway_task, alias='agentgateway')):
        raise ValueError('running Open WebUI or Gateway task has an unexpected network')
    return {'ui': ui_state, 'gateway': gateway_state, 'uiContainerId': container_id,
            'networkId': network_id, 'gatewayConfigSha256': digest}


def audit_native(container, token_hash, active_model, withdrawn):
    script = Path(__file__).resolve().parents[3] / 'reconciles/openwebui/openwebui-scripts/withdrawal_audit.py'
    request = json.dumps({'version': 1, 'role': 'chat', 'tokenSha256': token_hash,
                          'activeModel': active_model, 'withdrawn': withdrawn}, separators=(',', ':')).encode()
    output = docker(['exec', '-i', container, 'python', '-c', script.read_text(encoding='utf-8')],
                    input_data=request, timeout=90).stdout
    # Only the deliberately structured result is returned; other process
    # output is never replayed because vendor logs can contain credentials.
    matches = []
    for line in output.splitlines():
        try:
            value = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if isinstance(value, dict) and set(value) == {'version', 'configSha256', 'inactiveRows'}:
            matches.append(value)
    if (len(matches) != 1 or matches[0].get('version') != 1
            or not isinstance(matches[0].get('configSha256'), str)
            or not re.fullmatch(r'[a-f0-9]{64}', matches[0]['configSha256'])
            or type(matches[0].get('inactiveRows')) is not int or matches[0]['inactiveRows'] < 0):
        raise ValueError('Open WebUI native audit was not verified')
    return matches[0]


def run_service_probe(stack, image_id, token_file, gateway_config, active_model, withdrawn, timeout=120):
    if (not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack)
            or not isinstance(image_id, str) or not IMAGE.fullmatch(image_id) or not valid_model(active_model)
            or not isinstance(withdrawn, list) or not withdrawn or len(withdrawn) > 64
            or any(not valid_model(item) or not item.startswith('local/') for item in withdrawn)
            or len(set(withdrawn)) != len(withdrawn) or active_model in withdrawn
            or type(timeout) is not int or not 10 <= timeout <= 600):
        raise ValueError('invalid Open WebUI withdrawal probe parameters')
    token = protected_token(token_file)
    token_hash = hashlib.sha256(token.encode('ascii')).hexdigest()
    binding = current_binding(stack, token, gateway_config)
    before = audit_native(binding['uiContainerId'], token_hash, active_model, withdrawn)
    nonce = secrets.token_hex(12)
    names = (f'ai-ui-proof-code-{nonce}', f'ai-ui-proof-request-{nonce}',
             f'ai-ui-proof-secret-{nonce}', f'ai-ui-proof-{nonce}')
    identifiers = [None, None, None, None]
    attempted = [False, False, False, False]
    try:
        request = {'version': 1, 'nonce': nonce, 'role': 'chat', 'fingerprint': token_hash,
                   'activeModel': active_model, 'withdrawn': withdrawn}
        contents = (Path(__file__).with_name('withdrawal_http.py').read_bytes(),
                    json.dumps(request, sort_keys=True, separators=(',', ':')).encode(), token.encode('ascii'))
        for index, content in enumerate(contents):
            kind = 'secret' if index == 2 else 'config'
            attempted[index] = True
            identifiers[index] = resource_id(docker([kind, 'create', '--label', f'ai-stand.model-probe-run={nonce}',
                                                      names[index], '-'], input_data=content).stdout)
        args = ['service', 'create', '--name', names[3], '--label', f'ai-stand.model-probe-run={nonce}',
                '--mode', 'replicated-job', '--detach=true', '--replicas', '1', '--restart-condition', 'none',
                '--user', '0:0', '--read-only', '--cap-drop', 'ALL', '--no-resolve-image',
                '--constraint', 'node.id==' + binding['ui']['nodeId'], '--network', binding['networkId'],
                '--secret', 'source=' + names[2] + ',target=openwebui-token,uid=0,gid=0,mode=0400',
                '--config', 'source=' + names[0] + ',target=/run/configs/withdrawal-http.py,mode=0400',
                '--config', 'source=' + names[1] + ',target=/run/configs/withdrawal-request.json,mode=0400',
                '--entrypoint', '/usr/bin/python3', image_id, '/run/configs/withdrawal-http.py',
                '--request', '/run/configs/withdrawal-request.json', '--service']
        attempted[3] = True
        identifiers[3] = resource_id(docker(args, timeout=60).stdout)
        job = inspect_one('service', identifiers[3])
        spec, task_spec = job.get('Spec') or {}, (job.get('Spec') or {}).get('TaskTemplate') or {}
        container = task_spec.get('ContainerSpec') or {}
        networks, secrets_list, configs = task_spec.get('Networks') or [], container.get('Secrets') or [], container.get('Configs') or []
        targets = {item.get('ConfigID'): (item.get('File') or {}).get('Name') for item in configs if isinstance(item, dict)}
        secret_file = (secrets_list[0].get('File') or {}) if len(secrets_list) == 1 else {}
        if (spec.get('Name') != names[3] or (spec.get('Labels') or {}).get('ai-stand.model-probe-run') != nonce
                or container.get('Image') != image_id or container.get('User') != '0:0' or container.get('ReadOnly') is not True
                or set(container.get('CapabilityDrop') or []) not in ({'ALL'}, {'CAP_ALL'})
                or container.get('CapabilityAdd') or container.get('Mounts') or (spec.get('EndpointSpec') or {}).get('Ports')
                or len(networks) != 1 or networks[0].get('Target') != binding['networkId']
                or len(secrets_list) != 1 or secrets_list[0].get('SecretID') != identifiers[2]
                or secret_file.get('Name') != 'openwebui-token' or secret_file.get('Mode') != 0o400
                or secret_file.get('UID') != '0' or secret_file.get('GID') != '0'
                or targets != {identifiers[0]: '/run/configs/withdrawal-http.py',
                               identifiers[1]: '/run/configs/withdrawal-request.json'}
                or any((item.get('File') or {}).get('Mode') != 0o400 for item in configs)
                or container.get('Command') != ['/usr/bin/python3']
                or container.get('Args') != ['/run/configs/withdrawal-http.py', '--request', '/run/configs/withdrawal-request.json', '--service']
                or (task_spec.get('Placement') or {}).get('Constraints') != ['node.id==' + binding['ui']['nodeId']]):
            raise ValueError('Open WebUI withdrawal job scope or identity differs')
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tasks = docker(['service', 'ps', '--no-trunc', '--quiet', identifiers[3]]).stdout.decode('ascii').split()
            if len(tasks) > 1:
                raise ValueError('Open WebUI withdrawal job has multiple tasks')
            if tasks:
                task = inspect_one('task', tasks[0])
                node = task.get('NodeID')
                if task.get('ServiceID') != identifiers[3] or (node and node != binding['ui']['nodeId']):
                    raise ValueError('Open WebUI withdrawal job ran on the wrong node')
                state = (task.get('Status') or {}).get('State')
                if state == 'complete' and node == binding['ui']['nodeId']:
                    break
                if state in {'failed', 'rejected', 'orphaned', 'shutdown'}:
                    raise ValueError('Open WebUI withdrawal job failed')
            time.sleep(1)
        else:
            raise ValueError('Open WebUI withdrawal job timed out')
        if inspect_one('service', identifiers[3]).get('Spec') != spec:
            raise ValueError('Open WebUI withdrawal job changed while running')
        try:
            proof = json.loads(docker(['service', 'logs', '--raw', identifiers[3]]).stdout)
        except (ValueError, UnicodeError) as error:
            raise ValueError('Open WebUI withdrawal job returned an invalid proof') from error
        if proof != {'version': 1, 'nonce': nonce, 'service': 'openwebui', 'role': 'chat',
                     'checks': {'catalog': True, 'completion': True}}:
            raise ValueError('Open WebUI withdrawal HTTP proof is incomplete')
        if (current_binding(stack, token, gateway_config) != binding
                or audit_native(binding['uiContainerId'], token_hash, active_model, withdrawn) != before
                or protected_token(token_file) != token):
            raise ValueError('Open WebUI configuration or consumers changed during the proof')
        return {'service': 'openwebui', 'role': 'chat', 'checks': proof['checks'],
                'configSha256': before['configSha256'], 'binding': binding}
    finally:
        for index, kind in ((3, 'service'), (2, 'secret'), (1, 'config'), (0, 'config')):
            identifier = identifiers[index]
            if identifier is None and attempted[index]:
                identifier = recover_owned(kind, names[index], nonce)
            if identifier is not None:
                remove_bounded(kind, identifier, nonce, names[index])
            elif attempted[index]:
                confirm_missing(kind, name=names[index])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pins', type=Path, required=True)
    parser.add_argument('--token-file', type=Path, required=True)
    parser.add_argument('--gateway-config', type=Path, required=True)
    parser.add_argument('--stack', default='ai-stand')
    parser.add_argument('--active-model', required=True)
    parser.add_argument('--withdrawn', action='append', required=True)
    args = parser.parse_args()
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        raise ValueError('Open WebUI withdrawal probe requires root')
    result = run_service_probe(args.stack, read_protected_json(args.pins).get('probeImageId'),
                               args.token_file, args.gateway_config, args.active_model, args.withdrawn)
    print(json.dumps({'version': 1, 'service': result['service'], 'role': result['role'],
                      'checks': result['checks'], 'configSha256': result['configSha256']},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('Open WebUI withdrawal job proof unavailable', file=sys.stderr)
        sys.exit(1)
