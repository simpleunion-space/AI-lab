"""Fail-closed model-transition preflight for a reconcile-only release."""
from __future__ import annotations

import json
from pathlib import Path
import re
from urllib.parse import quote

from chat_transition import _read as read_chat_journal, require_no_pending_chat_rollback
from desired import read_protected_json


class GuardError(RuntimeError):
    pass


TERMINAL = {'complete', 'shutdown', 'failed', 'rejected', 'orphaned', 'remove'}


def _tasks(api, service_id):
    filters = quote(json.dumps({'service': [service_id]}, separators=(',', ':')), safe='')
    tasks = api.request('GET', '/tasks?filters=' + filters)
    if not isinstance(tasks, list) or any(not isinstance(task, dict) for task in tasks):
        raise GuardError('service task inventory is unavailable')
    return tasks


def ensure_quiescent(api, state: Path, active_services: set[str], legacy_services: list[str]) -> None:
    """Verify candidates, old writers and interrupted transitions are absent.

    Called under the shared operation lock and local lifecycle locks. Historic
    terminal chat journals are allowed; ambiguous records block publication.
    """
    if (not state.is_absolute() or any(part.is_symlink() for part in (state, *state.parents))
            or not state.is_dir() or not active_services
            or any(not re.fullmatch(r'[a-z0-9]{25}', item) for item in active_services)):
        raise GuardError('invalid model state or active inventory')
    for name in ('chat-candidate.json', 'embedding-candidate.json'):
        path = state / name
        if path.exists() or path.is_symlink():
            raise GuardError('a model candidate is pending')
    initial = state / 'initial-launch.json'
    if initial.exists() or initial.is_symlink():
        value = read_protected_json(initial)
        if value.get('version') != 1 or value.get('phase') != 'published':
            raise GuardError('model initial launch requires recovery')
    require_no_pending_chat_rollback(state)
    chat = state / 'chat-transitions'
    if chat.is_symlink() or (chat.exists() and not chat.is_dir()):
        raise GuardError('unsafe chat transition directory')
    if chat.is_dir():
        for path in chat.iterdir():
            if re.fullmatch(r'[a-f0-9]{64}\.json', path.name):
                if path.is_symlink() or read_chat_journal(path).get('phase') not in ('promoted', 'failed'):
                    raise GuardError('chat transition has not terminated')
    retire = state / 'retire'
    if retire.is_symlink() or (retire.exists() and not retire.is_dir()):
        raise GuardError('unsafe model retirement directory')
    if retire.is_dir() and any(path.suffix == '.json' for path in retire.iterdir()):
        raise GuardError('model retirement record requires review')
    for name in legacy_services:
        service = api.inspect_service(name)
        if service is None:
            continue
        spec = service.get('Spec') or {}
        if (((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas') != 0
                or any((task.get('Status') or {}).get('State') not in TERMINAL
                       for task in _tasks(api, service['ID']))):
            raise GuardError('legacy model writer is still active')
    filters = quote(json.dumps({'label': ['ai-stand.model-stage-run']}, separators=(',', ':')), safe='')
    candidates = api.request('GET', '/services?filters=' + filters)
    if (not isinstance(candidates, list) or any(not isinstance(item, dict) or not isinstance(item.get('ID'), str)
                                                for item in candidates)):
        raise GuardError('candidate runtime inventory is unavailable')
    if any(item['ID'] not in active_services for item in candidates):
        raise GuardError('unowned candidate runtime is present')
