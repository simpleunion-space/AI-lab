"""Read-only evidence for a model-reconciler release (not an authorization gate).

The caller must hold the model lifecycle locks. This evidence alone does not
cover index generations on other nodes, remote workers or release fencing.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from active_bundle import validate_bundle
from desired import NO_MEMORY_BUDGET, plan, read_protected_json
from probe_job import inspect_one
from retire_runtime import running_tasks
from runtime_stage import check_desired_receipt
from sync_desired import Authentik, Settings, desired_from_account


def collect_model_evidence(state: Path, catalog_path: Path, stack: str, *, require_fresh_receipt: bool = True,
                           inspect_service=None) -> dict:
    """Prove current Authentik desired, snapshot, bundle and live Swarm tasks.

    The complete ServiceSpecs are returned for comparison in a protected
    caller; they must never be printed to logs. No model or index is changed.
    """
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack):
        raise ValueError('invalid stack')
    paths = {name: state / (name + '.json') for name in (
        'instances', 'image-pins', 'active', 'desired',
        'desired-receipt', 'authentik-reader', 'authentik-identity')}
    budget_path = state / 'budgets.json'
    if budget_path.exists() or budget_path.is_symlink():
        paths['budgets'] = budget_path
    values = {name: read_protected_json(path) for name, path in paths.items()}
    catalog = json.loads(catalog_path.read_bytes())
    identity = values['authentik-identity']
    if (not isinstance(identity, dict) or set(identity) != {'version', 'serviceUserPk'}
            or type(identity['version']) is not int or identity['version'] != 1
            or type(identity['serviceUserPk']) is not int or identity['serviceUserPk'] <= 0):
        raise ValueError('invalid Authentik service identity')
    client = Authentik(Settings.from_path(paths['authentik-reader']))
    raw, generation = desired_from_account(client, identity['serviceUserPk'], values['instances'], catalog)
    desired = plan(values['desired'], values['instances']['instances'], catalog)
    actual = plan(raw, values['instances']['instances'], catalog)
    active, ready = validate_bundle(values['active'], values['instances'], catalog,
                                    values['image-pins'], values.get('budgets', NO_MEMORY_BUDGET))
    if active != desired or active != actual or generation != active['generation']:
        raise ValueError('desired model does not match active configuration')
    if require_fresh_receipt:
        check_desired_receipt(values['desired-receipt'], values['desired'], generation, int(time.time()))
    runtimes = {}
    for model in ready:
        name = stack + '_' + model['routeService']
        service = inspect_one('service', name) if inspect_service is None else inspect_service(name)
        if (not isinstance(service, dict) or service.get('ID') != model['serviceId']
                or (service.get('Spec') or {}).get('Name') != name
                or running_tasks(service) != [model['taskId']]):
            raise ValueError('model service or task differs from the active bundle')
        task = inspect_one('task', model['taskId'])
        if (task.get('ID') != model['taskId'] or task.get('ServiceID') != model['serviceId']
                or task.get('DesiredState') != 'running' or (task.get('Status') or {}).get('State') != 'running'):
            raise ValueError('model task is not current and running')
        runtimes[model['instance']] = {'serviceId': service['ID'], 'taskId': task['ID'],
                                        'imageId': model['imageId'], 'spec': copy.deepcopy(service['Spec'])}
    if not runtimes:
        raise ValueError('active model inventory is empty')
    if desired_from_account(client, identity['serviceUserPk'], values['instances'], catalog) != (raw, generation):
        raise ValueError('Authentik configuration changed during observation')
    if ({name: read_protected_json(path) for name, path in paths.items()} != values
            or ('budgets' not in paths and (budget_path.exists() or budget_path.is_symlink()))
            or json.loads(catalog_path.read_bytes()) != catalog):
        raise ValueError('protected model inputs changed during observation')
    return {'active': active, 'desired': desired, 'authentik': actual,
            'generation': generation, 'runtimes': runtimes}


def run_unchanged_stage(repo: Path, storage: Path, state: Path, stack: str, generation: str) -> dict:
    """Run the actual apply entrypoint in its mutation-forbidden mode.

    The caller verifies the release tree and runs this on the model writer's
    node with its exact mounts, environment and Docker socket. A pending or
    malformed result is a failure, regardless of the process exit code.
    """
    if (not all(Path(value).is_absolute() for value in (repo, storage, state))
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack)
            or not re.fullmatch(r'[a-f0-9]{64}', generation)):
        raise ValueError('invalid unchanged stage arguments')
    catalog = Path(repo) / 'reconciles/llama-cpp/model-catalog'
    command = [sys.executable, str(catalog / 'runtime_stage.py'), '--apply', '--unchanged-only',
               '--storage', str(storage), '--stack', stack, '--catalog', str(catalog / 'catalog.lock.json')]
    for name, filename in (('config', 'desired'), ('profile', 'instances'), ('pins', 'image-pins'),
                           ('observations', 'observations'), ('prepared', 'prepared'),
                           ('active', 'active'), ('desired-receipt', 'desired-receipt')):
        command.extend(['--' + name, str(Path(state) / (filename + '.json'))])
    budget_path = Path(state) / 'budgets.json'
    if budget_path.exists() or budget_path.is_symlink():
        command.extend(['--budgets', str(budget_path)])
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False,
                            env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    if result.returncode or len(result.stdout) > 4096:
        raise ValueError('unchanged model stage did not succeed')
    try:
        value = json.loads(result.stdout)
    except (ValueError, UnicodeError) as error:
        raise ValueError('unchanged model stage returned invalid evidence') from error
    if value != {'version': 1, 'action': 'unchanged', 'generation': generation}:
        raise ValueError('unchanged model stage evidence differs')
    return value
