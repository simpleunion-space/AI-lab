#!/usr/bin/env python3
"""Explicit, backed-up migration of old flat component storage layouts."""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from contextlib import contextmanager

LAYOUTS = {
    'openwebui': ('openwebui-data', 'server', ()),
    'portainer': ('portainer-data', 'server', ()),
    'agentgateway': ('agentgateway-data', 'server', ('postgres', 'config')),
    'openclaw': ('openclaw-data', 'gateway', ('sandboxes', 'openclaw.json.manual-backup-*')),
}
SERVICES = {
    'openwebui': ('_openwebui', '_openwebui-reconcile'),
    'portainer': ('_portainer',),
    'agentgateway': ('_agentgateway', '_llama-cpp-reconcile', '_mcp-reconcile',
                     *(f'_{kind}-mcp-reconcile' for kind in ('jira', 'confluence', 'imap', 'webdav', 'exchange'))),
    'openclaw': ('_openclaw-gateway', '_openclaw-reconcile', '-openclaw_gateway-', '-openclaw_sandbox-'),
}

class MigrationError(ValueError):
    pass

def _directory(path: Path) -> None:
    if not path.is_absolute() or '..' in path.parts or not path.is_dir() or path.is_symlink():
        raise MigrationError('invalid or missing storage directory')
    if any(p.is_symlink() for p in path.parents):
        raise MigrationError('storage path contains a symlink')

def _entries(profile: dict, component: str) -> tuple[Path, Path, list[Path]]:
    storage = Path(profile['storage']['root'])
    _directory(storage)
    root_name, target_name, exclusions = LAYOUTS[component]
    root = storage / root_name
    _directory(root)
    target = root / target_name
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        raise MigrationError('destination has an unsafe type')
    if target.exists() and any(target.iterdir()):
        raise MigrationError('destination is not empty')
    entries = []
    for path in sorted(root.iterdir(), key=lambda p: p.name):
        if path.name in {target_name, '.ai-stand-owner'} or any(fnmatch.fnmatchcase(path.name, p) for p in exclusions):
            continue
        if path.is_symlink():
            raise MigrationError('top-level legacy entry is a symlink')
        if path.is_dir() and (path / '.ai-stand-owner').is_file():
            continue
        entries.append(path)
    # Older Agentgateway installations used config/ rather than flat files.
    if component == 'agentgateway' and (root / 'config').exists():
        if entries or (root / 'config').is_symlink() or not (root / 'config').is_dir():
            raise MigrationError('agentgateway config/ conflicts with flat data')
        entries = [root / 'config']
    return root, target, entries

def _digest(component: str, root: Path, target: Path, entries: list[Path]) -> str:
    records = []
    def record(path: Path) -> None:
        st = path.lstat()
        records.append([str(path.relative_to(root)), st.st_mode, st.st_size, st.st_mtime_ns, st.st_ino])
        if stat.S_ISDIR(st.st_mode):
            for child in sorted(path.iterdir(), key=lambda p: p.name):
                record(child)
    for entry in entries:
        record(entry)
    value = {'version': 1, 'component': component, 'root': str(root), 'target': str(target), 'entries': records}
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

def _ensure_stopped(profile: dict, component: str) -> None:
    try:
        stack = profile['stack']
        if not isinstance(stack, str) or not stack or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789_-' for c in stack):
            raise MigrationError('invalid stack name')
        names = subprocess.check_output(['docker', 'service', 'ls', '--format', '{{.Name}}'], text=True, timeout=30).splitlines()
        for name in names:
            if not any(name == stack + p or p.endswith('-') and name.startswith(stack + p) for p in SERVICES[component]):
                continue
            service = json.loads(subprocess.check_output(['docker', 'service', 'inspect', name], text=True, timeout=30))
            if len(service) != 1 or service[0].get('Spec', {}).get('Mode', {}).get('Replicated', {}).get('Replicas') != 0:
                raise MigrationError('component or reconcile is not scaled to zero')
            tasks = subprocess.check_output(['docker', 'service', 'ps', '--no-trunc', '--quiet', name],
                                            text=True, timeout=30).splitlines()
            if tasks:
                inspected = json.loads(subprocess.check_output(['docker', 'inspect', '--type', 'task', *tasks],
                                                               text=True, timeout=30))
                terminal = {'complete', 'shutdown', 'failed', 'rejected', 'orphaned', 'remove'}
                if (not isinstance(inspected, list) or len(inspected) != len(tasks)
                        or any(t.get('Status', {}).get('State') not in terminal for t in inspected)):
                    raise MigrationError('component has active or unknown tasks')
    except (OSError, subprocess.SubprocessError) as error:
        raise MigrationError('cannot verify component is stopped') from error

@contextmanager
def _deployment_lock():
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root))
    from runtime import swarm
    try:
        with swarm._operation_lock(swarm.DockerEngineAPI('unix:///var/run/docker.sock'), 'deploy'):
            yield
    except swarm.DeployError as error:
        raise MigrationError('deployment lock is unavailable or changed') from error

def migrate(profile: dict, component: str, expected: str) -> Path:
    with _deployment_lock():
        return _migrate_locked(profile, component, expected)

def _migrate_locked(profile: dict, component: str, expected: str) -> Path:
    root, target, entries = _entries(profile, component)
    if not entries:
        raise MigrationError('no legacy data to migrate')
    if _digest(component, root, target, entries) != expected:
        raise MigrationError('migration plan changed')
    _ensure_stopped(profile, component)
    backup_root = Path(profile['deployment']['backupRoot'])
    _directory(backup_root)
    if backup_root == root or root in backup_root.parents:
        raise MigrationError('backup directory must be outside the migrated data')
    info = backup_root.stat()
    if info.st_uid != 0 or info.st_mode & 0o077:
        raise MigrationError('backup directory is not root-protected')
    backup = backup_root / ('flat-storage-' + component + '-' + str(time.time_ns()))
    backup.mkdir(mode=0o700)
    archive = backup / 'data.tar'
    try:
        subprocess.run(['tar', '--acls', '--xattrs', '--numeric-owner', '-cpf', str(archive), '-C', str(root), '--',
                        *(p.name for p in entries)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        os.chmod(archive, 0o600)
        subprocess.run(['tar', '--compare', '--acls', '--xattrs', '--file', str(archive), '-C', str(root)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if _digest(component, root, target, entries) != expected:
            raise MigrationError('storage changed while creating backup')
        _ensure_stopped(profile, component)
        if component == 'agentgateway' and len(entries) == 1 and entries[0].name == 'config':
            if target.exists():
                target.rmdir()  # The destination was checked empty above.
            os.replace(entries[0], target)
            return backup
        if not target.exists():
            root_info = root.stat()
            target.mkdir(mode=stat.S_IMODE(root_info.st_mode))
            os.chown(target, root_info.st_uid, root_info.st_gid)
        moved = []
        try:
            for path in entries:
                if (target / path.name).exists() or (target / path.name).is_symlink():
                    raise MigrationError('destination changed during migration')
                os.replace(path, target / path.name)
                moved.append(path.name)
        except BaseException:
            for name in reversed(moved):
                if (root / name).exists() or (root / name).is_symlink():
                    raise MigrationError('migration rollback conflicts; backup retained')
                os.replace(target / name, root / name)
            raise
        for directory in (root, target):
            fd = os.open(directory, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except (OSError, subprocess.SubprocessError) as error:
        raise MigrationError('backup or migration failed; backup retained') from error
    return backup

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--component', choices=sorted(LAYOUTS), required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--plan', action='store_true')
    action.add_argument('--apply', action='store_true')
    parser.add_argument('--plan-hash')
    args = parser.parse_args()
    try:
        profile = json.loads(args.profile.read_text(encoding='utf-8'))
        if args.plan:
            if args.plan_hash:
                raise MigrationError('--plan-hash is only valid with --apply')
            root, target, entries = _entries(profile, args.component)
            print('entries=' + str(len(entries)))
            print('plan_sha256=' + _digest(args.component, root, target, entries))
        else:
            if not args.plan_hash or len(args.plan_hash) != 64:
                raise MigrationError('--apply requires a fresh --plan-hash')
            print('backup=' + str(migrate(profile, args.component, args.plan_hash)))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print('flat storage migration: ' + str(error), file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
