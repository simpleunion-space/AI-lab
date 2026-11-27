"""Fenced release transaction kernel; callers must provide live, verified adapters.

There is deliberately no command-line entry point. Do not publish with this
module until a caller supplies the cluster lock, local model fences, real
observations and the native one-shot stage verifier.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import tempfile
from typing import Any


class ReleaseError(RuntimeError):
    pass


class FinalizationUncertain(ReleaseError):
    pass


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path: Path, value: dict) -> None:
    fd, temporary = tempfile.mkstemp(prefix='.llama-release-', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _sync_dir(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _read(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size > 16 * 1024 * 1024):
            raise ReleaseError('unsafe journal')
        value = json.load(stream)
    if not isinstance(value, dict) or value.get('version') != 1:
        raise ReleaseError('invalid journal')
    return value


def _repo(value: str) -> PurePosixPath:
    result = PurePosixPath(value)
    if (not result.is_absolute() or '..' in result.parts or str(result) != value
            or not value.startswith('/opt/ai-stand/releases/') or not value.endswith('/ai-stand')):
        raise ReleaseError('invalid release path')
    return result


def release_specs(old: dict, repo: str) -> tuple[dict, dict, dict]:
    """Return stopped, adoption-only and ordinary specs; preserve image and data mounts."""
    target = _repo(repo)
    if not isinstance(old, dict):
        raise ReleaseError('invalid original spec')
    base = copy.deepcopy(old)
    task = base.get('TaskTemplate') or {}
    container = task.get('ContainerSpec') or {}
    mode = (base.get('Mode') or {}).get('Replicated') or {}
    env, mounts = container.get('Env'), container.get('Mounts')
    if (base.get('Name') != 'ai-stand_llama-cpp-reconcile' or mode.get('Replicas') != 1
            or (base.get('Labels') or {}).get('ai-stand.reconcile') != 'llama-cpp-reconcile'
            or not isinstance(container.get('Image'), str) or not container['Image']
            or not isinstance(env, list) or any(not isinstance(item, str) for item in env)
            or not isinstance(mounts, list)):
        raise ReleaseError('unexpected writer spec')
    values = [item.partition('=')[2] for item in env if item.startswith('AI_STAND_REPO=')]
    adoption = [item for item in env if item.startswith('AI_STAND_MODEL_ADOPTION_ONLY=')]
    if len(values) != 1 or adoption not in ([], ['AI_STAND_MODEL_ADOPTION_ONLY=0'],
                                             ['AI_STAND_MODEL_ADOPTION_ONLY=1']):
        raise ReleaseError('writer source or mode is ambiguous')
    previous = _repo(values[0])
    if (container.get('Command') != ['/usr/bin/python3']
            or container.get('Args') != [str(previous / 'reconciles/llama-cpp/reconcile.py')]
            or (container.get('Healthcheck') or {}).get('Test') !=
            ['CMD', '/usr/bin/python3', str(previous / 'reconciles/_shared/runtime.py'), 'healthcheck']):
        raise ReleaseError('writer entrypoint is ambiguous')
    bind = [item for item in mounts if isinstance(item, dict) and item.get('Type') == 'bind'
            and item.get('Source') == str(previous) and item.get('Target') == str(previous)
            and item.get('ReadOnly') is True]
    if len(bind) != 1:
        raise ReleaseError('writer release mount is ambiguous')
    stopped = copy.deepcopy(old)
    stopped['Mode']['Replicated']['Replicas'] = 0
    bind[0]['Source'] = bind[0]['Target'] = str(target)
    container['Env'] = [('AI_STAND_REPO=' + str(target) if item.startswith('AI_STAND_REPO=') else item)
                        for item in env]
    container['Args'] = [str(target / 'reconciles/llama-cpp/reconcile.py')]
    container['Healthcheck']['Test'][2] = str(target / 'reconciles/_shared/runtime.py')
    if str(previous) != str(target) and str(previous) in json.dumps(base, sort_keys=True):
        raise ReleaseError('unhandled old release reference')
    force = task.get('ForceUpdate', 0)
    if type(force) is not int or force < 0:
        raise ReleaseError('invalid writer generation')
    if adoption == ['AI_STAND_MODEL_ADOPTION_ONLY=1']:
        container['Env'].remove('AI_STAND_MODEL_ADOPTION_ONLY=1')
    if base != old:
        task['ForceUpdate'] = force + 2
    ordinary = copy.deepcopy(base)
    task['ForceUpdate'] = force + 1
    container['Env'] = [item for item in container['Env'] if not item.startswith('AI_STAND_MODEL_ADOPTION_ONLY=')]
    container['Env'].append('AI_STAND_MODEL_ADOPTION_ONLY=1')
    return stopped, base, ordinary


def _state(value: Any) -> dict:
    fields = {'active', 'desired', 'authentik', 'generation', 'runtimes', 'indexes', 'candidates', 'transitions'}
    if (not isinstance(value, dict) or set(value) != fields or not isinstance(value['active'], dict)
            or value['active'] != value['desired'] or value['active'] != value['authentik']
            or not re.fullmatch(r'[a-f0-9]{64}', str(value['generation']))
            or not isinstance(value['runtimes'], dict) or not value['runtimes']
            or not isinstance(value['indexes'], dict) or value['candidates'] != [] or value['transitions'] != []):
        raise ReleaseError('model state is not confirmed stable')
    return copy.deepcopy(value)


def _inspect(api: Any, name: str, identity: str | None = None) -> dict:
    value = api.inspect_service(name)
    if (not isinstance(value, dict) or not isinstance(value.get('ID'), str)
            or identity is not None and value['ID'] != identity
            or type((value.get('Version') or {}).get('Index')) is not int
            or not isinstance(value.get('Spec'), dict) or value['Spec'].get('Name') != name):
        raise ReleaseError('writer identity unavailable')
    return value


def _lock_metadata(value: Any, scope: str = 'llama-cpp-release-v1') -> dict:
    if (not isinstance(value, dict) or set(value) != {'configId', 'owner', 'nonce', 'scope'}
            or value.get('owner') != 'deploy' or value.get('scope') != scope
            or not re.fullmatch(r'[a-z0-9]{25}', str(value.get('configId', '')))
            or not re.fullmatch(r'[a-f0-9]{32}', str(value.get('nonce', '')))):
        raise ReleaseError('invalid operation lock identity')
    return copy.deepcopy(value)


def _update(api: Any, name: str, identity: str, allowed: tuple[dict, ...], desired: dict,
            verify_lock: Any) -> None:
    verify_lock()
    current = _inspect(api, name, identity)
    if current['Spec'] not in allowed:
        raise ReleaseError('writer changed outside transaction')
    if current['Spec'] != desired:
        api.update_service_spec(identity, current['Version']['Index'], desired)
    after = _inspect(api, name, identity)
    verify_lock()
    if after['Spec'] != desired:
        raise ReleaseError('writer update unverified')


def _remove_journal(journal: Path) -> None:
    journal.unlink()
    try:
        _sync_dir(journal.parent)
    except OSError as error:
        raise FinalizationUncertain('journal removal not durable; keep cluster lock') from error


def recover(api: Any, *, journal: Path, fences: Any, observe: Any, wait: Any,
            operation_lock: dict, verify_lock: Any) -> None:
    """Rollback an attributable interrupted writer; caller holds the cluster lock."""
    value = _read(journal)
    required = {'version', 'service', 'serviceId', 'old', 'stopped', 'adoption', 'ordinary', 'observation', 'release', 'operationLock'}
    if set(value) != required:
        raise ReleaseError('invalid journal shape')
    stopped, adoption, ordinary = release_specs(value['old'], value['release'])
    if (value['service'] != 'ai-stand_llama-cpp-reconcile' or _lock_metadata(value['operationLock']) != _lock_metadata(operation_lock)
            or (stopped, adoption, ordinary) != (value['stopped'], value['adoption'], value['ordinary'])):
        raise ReleaseError('journal specs are inconsistent')
    with fences():
        verify_lock()
        before = _state(value['observation'])
        if _state(observe()) != before:
            raise ReleaseError('model state changed; recovery refused')
        _update(api, value['service'], value['serviceId'], (stopped, adoption, ordinary, value['old']), value['old'], verify_lock)
        wait(value['old'])
        if _state(observe()) != before:
            raise ReleaseError('model state changed during recovery')
        verify_lock()
        backup = journal.parent / ('llama-release-rollback-' + secrets.token_hex(12) + '.json')
        _write(backup, value)
        _remove_journal(journal)


def apply(api: Any, *, release: str, state_dir: Path, fences: Any, observe: Any,
          wait: Any, stage_unchanged: Any, validate_release: Any, operation_lock: dict,
          verify_lock: Any, preserve_lock: Any) -> str:
    """Switch source only when supplied adapters prove state and native stage unchanged.

    Callers must hold the shared Swarm operation lock for the entire operation,
    including recovery. ``fences`` acquires stage then model locks and checks
    cross-node transitions; ``observe`` re-reads Authentik and exact live
    runtime/index evidence; ``wait`` attests the requested service task (or
    absence of tasks for the stopped spec). ``stage_unchanged`` executes the
    native stage while the writer is adoption-only and confirms its action is
    unchanged. ``validate_release`` attests the immutable tree and image.
    """
    _lock_metadata(operation_lock)
    try:
        verify_lock()
    except Exception:
        preserve_lock()
        raise
    info = state_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ReleaseError('unsafe state directory')
    journal = state_dir / 'llama-release-journal.json'
    if journal.exists() or journal.is_symlink():
        try:
            recover(api, journal=journal, fences=fences, observe=observe, wait=wait,
                    operation_lock=operation_lock, verify_lock=verify_lock)
        except Exception:
            preserve_lock()
            raise
    service = 'ai-stand_llama-cpp-reconcile'
    try:
        with fences():
            verify_lock()
            validate_release(release)
            observation = _state(observe())
            current = _inspect(api, service)
            old = current['Spec']
            stopped, adoption, ordinary = release_specs(old, release)
            if old == ordinary:
                wait(old)
                verify_lock()
                if _state(observe()) != observation:
                    raise ReleaseError('model state changed during repeat verification')
                return 'unchanged'
            value = {'version': 1, 'service': service, 'serviceId': current['ID'], 'old': old,
                     'stopped': stopped, 'adoption': adoption, 'ordinary': ordinary,
                     'observation': observation, 'release': release, 'operationLock': _lock_metadata(operation_lock)}
            _write(journal, value)
            _update(api, service, current['ID'], (old,), stopped, verify_lock)
            wait(stopped)
            if _state(observe()) != observation:
                raise ReleaseError('model state changed while stopping writer')
            _update(api, service, current['ID'], (stopped,), adoption, verify_lock)
            wait(adoption)
        # Native stage takes the model locks itself; adoption-only cannot start
        # competing stage or sync jobs while this callback is running.
        verify_lock()
        proof = stage_unchanged()
        verify_lock()
        if not isinstance(proof, dict) or proof.get('action') != 'unchanged' or proof.get('generation') != observation['generation']:
            raise ReleaseError('native stage did not attest unchanged state')
        with fences():
            validate_release(release)
            if _state(observe()) != observation:
                raise ReleaseError('model state changed during native stage')
            _update(api, service, current['ID'], (adoption,), ordinary, verify_lock)
            wait(ordinary)
            if _state(observe()) != observation:
                raise ReleaseError('model state changed before commit')
            verify_lock()
            backup = state_dir / ('llama-release-backup-' + secrets.token_hex(12) + '.json')
            _write(backup, value)
            _remove_journal(journal)
        return 'updated'
    except FinalizationUncertain:
        preserve_lock()
        raise
    except Exception as error:
        if not journal.exists() and not journal.is_symlink():
            raise
        try:
            recover(api, journal=journal, fences=fences, observe=observe, wait=wait,
                    operation_lock=operation_lock, verify_lock=verify_lock)
        except Exception as recovery_error:
            preserve_lock()
            raise ReleaseError('release failed; recovery incomplete and journal retained') from recovery_error
        raise ReleaseError('release failed; previous writer restored') from error
