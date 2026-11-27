#!/usr/bin/env python3
"""Run one owner HTTP withdrawal proof on that owner's Swarm network.

This is one input to, not a producer of, a retirement acknowledgement. The
caller must independently bind models to the retirement generation, audit the
Open WebUI, inspect every consumer task and enforce worker drain.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import secrets
import sys
import subprocess
import time

from desired import read_protected_json
from probe_job import docker, inspect_one, recover_owned, resource_id
from retire_runtime import running_tasks
from withdrawal_http import valid_model

ID = re.compile(r"^[a-z0-9]{25}$")
TENANT = re.compile(r"^[a-f0-9]{24}$")
IMAGE = re.compile(r"^sha256:[a-f0-9]{64}$")
FINGERPRINT = re.compile(r"^[a-f0-9]{16}$")


def confirm_missing(kind, *, name):
    control = docker(['info', '--format', '{{.Swarm.ControlAvailable}}'], allow_failure=True)
    if control.returncode or control.stdout.decode('ascii').strip() != 'true':
        raise ValueError('cannot confirm probe cleanup without a Swarm manager')
    listing = docker([kind, 'ls', '--format', '{{.Name}}'])
    values = listing.stdout.decode('ascii').splitlines()
    if name in values:
        raise ValueError('probe resource remains after cleanup')


def remove_bounded(kind, identifier, nonce, expected_name, timeout=30):
    """Remove only our exact resource, allowing Swarm task detach to finish."""
    deadline = time.monotonic() + timeout
    while True:
        current = docker([kind, 'inspect', identifier], allow_failure=True)
        if current.returncode:
            confirm_missing(kind, name=expected_name)
            return
        try:
            entries = json.loads(current.stdout)
            if not isinstance(entries, list) or len(entries) != 1:
                raise ValueError
            item = entries[0]
            spec = item['Spec']
            if (item.get('ID') != identifier or spec.get('Name') != expected_name
                    or (spec.get('Labels') or {}).get('ai-stand.model-probe-run') != nonce):
                raise ValueError
        except (KeyError, TypeError, ValueError, UnicodeError) as error:
            raise ValueError('refusing to clean up a foreign probe resource') from error
        if docker([kind, 'rm', identifier], allow_failure=True).returncode == 0:
            return
        if time.monotonic() >= deadline:
            raise ValueError('owner probe resource is still in use')
        time.sleep(1)


def service_snapshot(name):
    service = inspect_one('service', name)
    update = (service.get('UpdateStatus') or {}).get('State', '')
    tasks = running_tasks(service)
    if (not ID.fullmatch(str(service.get('ID', ''))) or update not in {'', 'completed'}
            or len(tasks) != 1 or type((service.get('Version') or {}).get('Index')) is not int):
        raise ValueError('owner proof consumer is not a single stable task')
    task = inspect_one('task', tasks[0])
    node = task.get('NodeID')
    if not isinstance(node, str) or not ID.fullmatch(node) or task.get('ServiceID') != service['ID']:
        raise ValueError('owner proof consumer task is invalid')
    return service, {'serviceId': service['ID'], 'version': service['Version']['Index'],
                     'taskId': tasks[0], 'nodeId': node}


def owner_binding(manifest, tenant, stack, tenant_stack=None):
    tenant_stack = tenant_stack or stack + '-openclaw'
    if (not TENANT.fullmatch(tenant) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack)
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', tenant_stack)
            or not isinstance(manifest, dict) or not isinstance(manifest.get('issuer'), str)
            or not isinstance(manifest.get('tenants'), dict)):
        raise ValueError('invalid protected owner manifest')
    owner = manifest['tenants'].get(tenant)
    if (not isinstance(owner, dict) or owner.get('ready') is not True
            or owner.get('serviceKey') != 'gateway-' + tenant
            or owner.get('modelNetworkName') != 'ai-om-' + tenant
            or not isinstance(owner.get('subject'), str)
            or hashlib.sha256((manifest['issuer'] + '\0' + owner['subject'].lower()).encode()).hexdigest()[:24] != tenant
            or not isinstance(owner.get('modelAccessKeyFingerprint'), str)
            or not FINGERPRINT.fullmatch(owner['modelAccessKeyFingerprint'])):
        raise ValueError('owner manifest binding is invalid or unavailable')
    secret_name = 'ai-oc-model-' + tenant + '-' + owner['modelAccessKeyFingerprint']
    service, tenant_state = service_snapshot(tenant_stack + '_gateway-' + tenant)
    if (service.get('Spec') or {}).get('Labels', {}).get('ai-stand.openclaw-tenant') != tenant:
        raise ValueError('owner Gateway service label differs')
    references = ((service.get('Spec') or {}).get('TaskTemplate') or {}).get('ContainerSpec', {}).get('Secrets') or []
    refs = [entry for entry in references if isinstance(entry, dict)
            and (entry.get('File') or {}).get('Name') == 'agentgateway-token']
    if len(refs) != 1 or refs[0].get('SecretName') != secret_name or not ID.fullmatch(str(refs[0].get('SecretID', ''))):
        raise ValueError('owner Gateway secret binding differs')
    secret = inspect_one('secret', refs[0]['SecretID'])
    labels = (secret.get('Spec') or {}).get('Labels') or {}
    if (secret.get('ID') != refs[0]['SecretID'] or (secret.get('Spec') or {}).get('Name') != secret_name
            or labels.get('ai-stand.openclaw-managed') != 'true'
            or labels.get('ai-stand.openclaw-secret-kind') != 'model-access'
            or labels.get('ai-stand.openclaw-tenant-id') != tenant
            or labels.get('ai-stand.openclaw-secret-fingerprint') != owner['modelAccessKeyFingerprint']):
        raise ValueError('owner model Secret ownership differs')
    network = inspect_one('network', 'ai-om-' + tenant)
    network_id = network.get('Id')
    network_labels = network.get('Labels') or {}
    if (not isinstance(network_id, str) or not ID.fullmatch(network_id)
            or network.get('Name') != 'ai-om-' + tenant or network.get('Driver') != 'overlay'
            or network.get('Scope') != 'swarm' or network.get('Internal') is not False
            or network.get('Attachable') is not False or network.get('EnableIPv6') is not False
            or str((network.get('Options') or {}).get('encrypted', '')).lower() != 'true'
            or network_labels.get('ai-stand.openclaw-tenant') != 'true'
            or network_labels.get('ai-stand.openclaw-tenant-id') != tenant
            or network_labels.get('ai-stand.openclaw-network-purpose') != 'model'):
        raise ValueError('owner model network is invalid')
    gateway, gateway_state = service_snapshot(stack + '_agentgateway')
    def attached(service, alias=None):
        networks = ((service.get('Spec') or {}).get('TaskTemplate') or {}).get('Networks') or []
        return any(item.get('Target') == network_id and (alias is None or alias in item.get('Aliases', []))
                   for item in networks if isinstance(item, dict))
    if not attached(service) or not attached(gateway, 'agentgateway'):
        raise ValueError('owner network is not attached to the expected services')
    tenant_task = inspect_one('task', tenant_state['taskId'])
    gateway_task = inspect_one('task', gateway_state['taskId'])
    def task_attached(task, alias=None):
        networks = (task.get('Spec') or {}).get('Networks') or []
        return any(item.get('Target') == network_id and (alias is None or alias in item.get('Aliases', []))
                   for item in networks if isinstance(item, dict))
    task_secrets = ((tenant_task.get('Spec') or {}).get('ContainerSpec') or {}).get('Secrets') or []
    if (not task_attached(tenant_task) or not task_attached(gateway_task, 'agentgateway')
            or not any(item.get('SecretID') == refs[0]['SecretID']
                       and (item.get('File') or {}).get('Name') == 'agentgateway-token'
                       for item in task_secrets if isinstance(item, dict))):
        raise ValueError('running owner or Gateway task has an older network or secret')
    return {'tenant': tenant_state, 'gateway': gateway_state, 'networkId': network_id,
            'secretId': refs[0]['SecretID'], 'secretName': secret_name,
            'fingerprint': owner['modelAccessKeyFingerprint']}


def verify_withdrawn_owner_models(owner, service, task, active_model, withdrawn):
    """Bind effective owner selections and the default to the current running task."""
    selected = owner.get('allowedModels')
    if (not isinstance(selected, list) or any(not isinstance(value, str) for value in selected)
            or any(value in selected for value in withdrawn)):
        raise ValueError('withdrawn model remains in the owner selection')

    def env_values(container):
        result = {}
        for item in container.get('Env') or []:
            if not isinstance(item, str) or '=' not in item:
                raise ValueError('owner task environment is malformed')
            key, value = item.split('=', 1)
            if key in {'OPENCLAW_CHAT_MODEL_ID', 'OPENCLAW_CHAT_TRANSITION_MODEL_ID',
                       'OPENCLAW_ALLOWED_MODELS', 'OPENCLAW_PROVIDER_MODELS'}:
                if key in result:
                    raise ValueError('owner task model selection is ambiguous')
                result[key] = value
        return result

    service_env = env_values(((service.get('Spec') or {}).get('TaskTemplate') or {}).get('ContainerSpec') or {})
    task_env = env_values((task.get('Spec') or {}).get('ContainerSpec') or {})
    required = {'OPENCLAW_CHAT_MODEL_ID', 'OPENCLAW_CHAT_TRANSITION_MODEL_ID',
                'OPENCLAW_ALLOWED_MODELS', 'OPENCLAW_PROVIDER_MODELS'}
    if set(service_env) != required or set(task_env) != required or service_env != task_env:
        raise ValueError('owner Gateway model configuration differs from its running task')
    try:
        allowed = json.loads(task_env['OPENCLAW_ALLOWED_MODELS'])
        providers = json.loads(task_env['OPENCLAW_PROVIDER_MODELS'])
    except ValueError as error:
        raise ValueError('owner task model selection is invalid') from error
    if (task_env['OPENCLAW_CHAT_MODEL_ID'] != active_model
            or task_env['OPENCLAW_CHAT_TRANSITION_MODEL_ID']
            or allowed != selected or not isinstance(providers, list)
            or any(not isinstance(value, str) for value in providers)
            or any(value in providers for value in withdrawn)):
        raise ValueError('owner Gateway default or selected models retain the withdrawn model')


def probe_owner_default(docker_bin, container_id, tenant, active_model, timeout=20):
    nonce = secrets.token_hex(12)
    session_id = f'ai-stand-default-{tenant}-{nonce}'
    expected = f'ai-stand-default-{nonce}-ok'
    command = [docker_bin, 'exec', container_id, 'openclaw', 'agent', '--agent', 'main',
               '--session-id', session_id, '--message',
               f'Infrastructure default model check. Reply with exactly: {expected}',
               '--timeout', str(timeout), '--json']
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout + 10, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError('owner Gateway default-model turn result is unknown') from error
    if result.returncode != 0 or len(result.stdout) > 1024 * 1024:
        raise ValueError('owner Gateway default-model turn failed')
    try:
        response = json.loads(result.stdout.decode('utf-8'))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError('owner Gateway default-model turn returned invalid JSON') from error
    final = response.get('final') if isinstance(response, dict) else None
    if not isinstance(final, str):
        payloads = response.get('payloads') if isinstance(response, dict) else None
        final = payloads[0].get('text') if isinstance(payloads, list) and payloads \
            and isinstance(payloads[0], dict) else None
    if (not isinstance(response, dict) or response.get('ok') is not True
            or response.get('status') != 'ok' or response.get('provider') != 'agentgateway'
            or response.get('model') not in {active_model, f'agentgateway/{active_model}'}
            or not isinstance(final, str) or final.strip() != expected):
        raise ValueError('owner Gateway did not use the promoted default model')
    return {'ok': True, 'model': active_model, 'provider': 'agentgateway'}


def run_owner_probe(manifest_path, tenant, stack, image_id, active_model, withdrawn, timeout=120, *, role='chat', tenant_stack=None):
    if (not isinstance(image_id, str) or not IMAGE.fullmatch(image_id) or not valid_model(active_model)
            or not isinstance(withdrawn, list) or not withdrawn or len(withdrawn) > 64
            or any(not valid_model(item) for item in withdrawn)
            or len(set(withdrawn)) != len(withdrawn) or active_model in withdrawn
            or role not in {'chat', 'embedding'} or type(timeout) is not int or not 10 <= timeout <= 600):
        raise ValueError('invalid owner withdrawal probe parameters')
    manifest = read_protected_json(manifest_path)
    binding = owner_binding(manifest, tenant, stack, tenant_stack)
    owner = manifest['tenants'][tenant]
    current_task = inspect_one('task', binding['tenant']['taskId'])
    gateway = inspect_one('service', binding['tenant']['serviceId'])
    verify_withdrawn_owner_models(owner, gateway, current_task, active_model, withdrawn)
    status = current_task.get('Status') or {}
    container_id = (status.get('ContainerStatus') or {}).get('ContainerID')
    if not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id):
        raise ValueError('owner Gateway running container is unavailable')
    container = inspect_one('container', container_id)
    labels = (container.get('Config') or {}).get('Labels') or {}
    if (container.get('Id') != container_id or (container.get('State') or {}).get('Running') is not True
            or labels.get('com.docker.swarm.service.id') != binding['tenant']['serviceId']
            or labels.get('com.docker.swarm.task.id') != binding['tenant']['taskId']):
        raise ValueError('owner Gateway container identity differs from its running task')
    nonce = secrets.token_hex(12)
    names = (f'ai-owner-proof-code-{nonce}', f'ai-owner-proof-request-{nonce}', f'ai-owner-proof-{nonce}')
    identifiers = [None, None, None]
    attempted = [False, False, False]
    try:
        code = Path(__file__).with_name('withdrawal_http.py').read_bytes()
        request = {'version': 1, 'nonce': nonce, 'tenant': tenant, 'fingerprint': binding['fingerprint'],
                   'activeModel': active_model, 'withdrawn': withdrawn, 'role': role}
        for index, content in enumerate((code, json.dumps(request, sort_keys=True, separators=(',', ':')).encode())):
            attempted[index] = True
            identifiers[index] = resource_id(docker(['config', 'create', '--label', f'ai-stand.model-probe-run={nonce}',
                                                      names[index], '-'], input_data=content).stdout)
        args = ['service', 'create', '--name', names[2], '--label', f'ai-stand.model-probe-run={nonce}',
                '--mode', 'replicated-job', '--detach=true', '--replicas', '1', '--restart-condition', 'none',
                '--user', '0:0', '--read-only', '--cap-drop', 'ALL',
                '--constraint', 'node.id==' + binding['tenant']['nodeId'], '--no-resolve-image',
                '--network', binding['networkId'],
                '--secret', 'source=' + binding['secretName'] + ',target=tenant-token,uid=0,gid=0,mode=0400',
                '--config', 'source=' + names[0] + ',target=/run/configs/withdrawal-http.py,mode=0400',
                '--config', 'source=' + names[1] + ',target=/run/configs/withdrawal-request.json,mode=0400',
                '--entrypoint', '/usr/bin/python3', image_id, '/run/configs/withdrawal-http.py',
                '--request', '/run/configs/withdrawal-request.json']
        attempted[2] = True
        identifiers[2] = resource_id(docker(args, timeout=60).stdout)
        job = inspect_one('service', identifiers[2])
        spec = job.get('Spec') or {}
        task_spec = spec.get('TaskTemplate') or {}
        container = task_spec.get('ContainerSpec') or {}
        configured_networks = task_spec.get('Networks') or []
        configured_secrets = container.get('Secrets') or []
        configured_configs = container.get('Configs') or []
        config_targets = {item.get('ConfigID'): (item.get('File') or {}).get('Name')
                          for item in configured_configs if isinstance(item, dict)}
        secret_file = (configured_secrets[0].get('File') or {}) if len(configured_secrets) == 1 else {}
        if (spec.get('Name') != names[2] or (spec.get('Labels') or {}).get('ai-stand.model-probe-run') != nonce
                or container.get('Image') != image_id or container.get('User') != '0:0'
                or container.get('ReadOnly') is not True or set(container.get('CapabilityDrop') or []) not in ({'ALL'}, {'CAP_ALL'})
                or container.get('CapabilityAdd') or container.get('Mounts') or (spec.get('EndpointSpec') or {}).get('Ports')
                or len(configured_networks) != 1 or configured_networks[0].get('Target') != binding['networkId']
                or len(configured_secrets) != 1 or configured_secrets[0].get('SecretID') != binding['secretId']
                or secret_file.get('Name') != 'tenant-token' or secret_file.get('Mode') != 0o400
                or secret_file.get('UID') != '0' or secret_file.get('GID') != '0'
                or config_targets != {identifiers[0]: '/run/configs/withdrawal-http.py',
                                      identifiers[1]: '/run/configs/withdrawal-request.json'}
                or any((item.get('File') or {}).get('Mode') != 0o400 for item in configured_configs)
                or container.get('Command') != ['/usr/bin/python3']
                or container.get('Args') != ['/run/configs/withdrawal-http.py', '--request', '/run/configs/withdrawal-request.json']
                or (task_spec.get('Placement') or {}).get('Constraints') != ['node.id==' + binding['tenant']['nodeId']]):
            raise ValueError('owner withdrawal job scope, image or identity differs')
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tasks = docker(['service', 'ps', '--no-trunc', '--quiet', identifiers[2]]).stdout.decode('ascii').split()
            if len(tasks) > 1:
                raise ValueError('owner withdrawal job has multiple tasks')
            if tasks:
                task = inspect_one('task', tasks[0])
                node = task.get('NodeID')
                if task.get('ServiceID') != identifiers[2] or (node and node != binding['tenant']['nodeId']):
                    raise ValueError('owner withdrawal job ran on the wrong node')
                state = (task.get('Status') or {}).get('State')
                if state == 'complete' and node == binding['tenant']['nodeId']:
                    break
                if state in {'failed', 'rejected', 'orphaned', 'shutdown'}:
                    raise ValueError('owner withdrawal job failed')
            time.sleep(1)
        else:
            raise ValueError('owner withdrawal job timed out')
        after_job = inspect_one('service', identifiers[2])
        # Swarm may increment a replicated-job service version when it
        # completes. Its immutable proof inputs are the complete Spec.
        if after_job.get('Spec') != spec:
            raise ValueError('owner withdrawal job changed while running')
        output = docker(['service', 'logs', '--raw', identifiers[2]]).stdout
        try:
            proof = json.loads(output)
        except (ValueError, UnicodeError) as error:
            raise ValueError('owner withdrawal job did not return a valid proof') from error
        if proof != {'version': 1, 'nonce': nonce, 'tenant': tenant, 'role': role,
                     'checks': {'catalog': True, 'metadata': True, 'completion': True}}:
            raise ValueError('owner withdrawal HTTP proof is incomplete')
        default_turn = probe_owner_default('docker', container_id, tenant, active_model)
        after_binding = owner_binding(read_protected_json(manifest_path), tenant, stack, tenant_stack)
        after_task = inspect_one('task', after_binding['tenant']['taskId'])
        after_container = ((after_task.get('Status') or {}).get('ContainerStatus') or {}).get('ContainerID')
        if (read_protected_json(manifest_path) != manifest or after_binding != binding
                or after_task.get('ID') != binding['tenant']['taskId']
                or after_container != container_id):
            raise ValueError('owner Gateway identity changed during the default-model turn')
        if read_protected_json(manifest_path) != manifest or owner_binding(manifest, tenant, stack, tenant_stack) != binding:
            raise ValueError('owner identity, consumers or credentials changed during proof')
        return {'tenant': tenant, 'role': role, 'checks': proof['checks'],
                'defaultTurn': default_turn, 'binding': binding}
    finally:
        for index, kind in ((2, 'service'), (1, 'config'), (0, 'config')):
            identifier = identifiers[index]
            if identifier is None and attempted[index]:
                identifier = recover_owned(kind, names[index], nonce)
            if identifier is not None:
                remove_bounded(kind, identifier, nonce, names[index])
            elif attempted[index]:
                confirm_missing(kind, name=names[index])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--pins', type=Path, required=True)
    parser.add_argument('--tenant', required=True)
    parser.add_argument('--stack', default='ai-stand')
    parser.add_argument('--tenant-stack')
    parser.add_argument('--active-model', required=True)
    parser.add_argument('--withdrawn', action='append', required=True)
    parser.add_argument('--role', choices=['chat', 'embedding'], required=True)
    args = parser.parse_args()
    if not hasattr(__import__('os'), 'geteuid') or __import__('os').geteuid() != 0:
        raise ValueError('owner withdrawal probe requires root')
    pins = read_protected_json(args.pins)
    result = run_owner_probe(args.manifest, args.tenant, args.stack, pins.get('probeImageId'),
                             args.active_model, args.withdrawn, role=args.role, tenant_stack=args.tenant_stack)
    print(json.dumps({'version': 1, 'tenant': result['tenant'], 'role': result['role'], 'checks': result['checks']},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('owner withdrawal job proof unavailable', file=sys.stderr)
        sys.exit(1)
