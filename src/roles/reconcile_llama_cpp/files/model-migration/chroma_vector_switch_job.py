#!/usr/bin/env python3
"""Node-pinned, one-off Open WebUI Chroma tree switch/restore worker.

The caller transports this file as a Swarm Config and pins the service to the
Open WebUI node.  It never removes either data generation.  The live service
must be stopped before either operation.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import secrets
import stat
import sys

ROOT = Path('/run/ai-stand/openwebui')
ID = re.compile(r'^[a-z0-9]{25}$')
SHA = re.compile(r'^[a-f0-9]{64}$')
IMAGE_ID = re.compile(r'^sha256:[a-f0-9]{64}$')
CONTAINER_ID = re.compile(r'^[a-f0-9]{64}$')
IMAGE_REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$')


READBACK_SOURCE = 'reconciles/llama-cpp/model-migration/chroma_node_readback_job.py'


def _json_docker(kind: str, identity: str) -> dict:
    # Reuse the read-only Engine HTTP/Unix client transported as an immutable
    # job Config. The WebUI image need not contain the Docker CLI.
    path = Path('/run/proof-code') / READBACK_SOURCE
    spec = importlib.util.spec_from_file_location('ai_stand_switch_node_api', path)
    if spec is None or spec.loader is None:
        raise ValueError('Chroma switch node API is unavailable')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module._docker_json(kind, identity)


def tree_digest(root: Path) -> str:
    if root.is_symlink() or not root.is_dir():
        raise ValueError('Chroma tree is not a real directory')
    entries = []
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in tuple(directories):
            path = current_path / name
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise ValueError('Chroma tree contains an unsupported directory entry')
            entries.append({'type': 'directory', 'path': path.relative_to(root).as_posix()})
        for name in files:
            path = current_path / name
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or before.st_nlink != 1:
                raise ValueError('Chroma tree contains an unsupported file entry')
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            digest = hashlib.sha256()
            with os.fdopen(fd, 'rb') as stream:
                opened = os.fstat(stream.fileno())
                if (opened.st_dev, opened.st_ino, opened.st_size) != (
                        before.st_dev, before.st_ino, before.st_size):
                    raise ValueError('Chroma tree changed during verification')
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
                if after.st_mtime_ns != opened.st_mtime_ns:
                    raise ValueError('Chroma file changed during verification')
            entries.append({'type': 'file', 'path': path.relative_to(root).as_posix(),
                            'sha256': digest.hexdigest()})
    entries.sort(key=lambda item: (item['path'], item['type']))
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_json(path: Path, value: dict) -> bytes:
    encoded = (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(path.parent, 0, 0)
    os.chmod(path.parent, 0o700)
    path.parent.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(path.parent.parent, 0, 0)
    os.chmod(path.parent.parent, 0o700)
    temp = path.with_name('.' + path.name + '.' + secrets.token_hex(8) + '.tmp')
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)
    _fsync_dir(path.parent)
    return encoded


def _read_receipt(path: Path) -> dict | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 16384):
        raise ValueError('Chroma switch receipt metadata is unsafe')
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict):
        raise ValueError('Chroma switch receipt is invalid')
    return value


def _assert_plain_directory(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError('Chroma switch directory is not a real directory')


def _assert_private_directory(path: Path) -> None:
    _assert_plain_directory(path)
    info = path.lstat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('Chroma switch metadata directory is not root-private')


def _validate_request(request: object, *, action: str) -> dict:
    required = {'transactionId', 'action', 'serviceId', 'serviceName', 'taskId', 'nodeId',
                'imageRef', 'imageId', 'serviceSpecSha256', 'candidateRelativePath',
                'candidateTreeSha256', 'serverSource'}
    if action == 'restore':
        required |= {'exposurePossible'}
    elif action == 'verify':
        required |= {'switchServiceSpecSha256'}
    if (not isinstance(request, dict) or set(request) != required
            or request.get('action') != action
            or not re.fullmatch(r'[0-9a-f]{24}', str(request.get('transactionId', '')))
            or not ID.fullmatch(str(request.get('serviceId', '')))
            or request.get('serviceName') != 'ai-stand_openwebui'
            or not ID.fullmatch(str(request.get('taskId', '')))
            or not ID.fullmatch(str(request.get('nodeId', '')))
            or not isinstance(request.get('imageRef'), str) or not IMAGE_REF.fullmatch(request['imageRef'])
            or not isinstance(request.get('imageId'), str) or not IMAGE_ID.fullmatch(request['imageId'])
            or not isinstance(request.get('serverSource'), str)
            or not Path(request['serverSource']).is_absolute() or '..' in Path(request['serverSource']).parts
            or any(character in request['serverSource'] for character in (',', '\n', '\r'))
            or not SHA.fullmatch(str(request.get('serviceSpecSha256', '')))
            or not SHA.fullmatch(str(request.get('candidateTreeSha256', '')))):
        raise ValueError('Chroma switch request identity is invalid')
    relative = PurePosixPath(request['candidateRelativePath'])
    expected_candidate = f".ai-stand-embedding/{request['transactionId']}/chroma-candidate"
    if (request['candidateRelativePath'] != expected_candidate or not relative.parts
            or relative.is_absolute() or '..' in relative.parts
            or str(relative) != request['candidateRelativePath'] or ',' in str(relative)):
        raise ValueError('Chroma candidate path is invalid')
    if action == 'restore' and request.get('exposurePossible') is not False:
        raise ValueError('Chroma restore is forbidden after possible write exposure')
    if action == 'verify' and not SHA.fullmatch(str(request.get('switchServiceSpecSha256', ''))):
        raise ValueError('Chroma switch receipt service binding is invalid')
    return request


def _attest_stopped_service(request: dict, docker_json=_json_docker) -> dict:
    service = docker_json('service', request['serviceId'])
    spec = service.get('Spec') or {}
    container = (spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}
    replicas = ((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas')
    mounts = [item for item in container.get('Mounts') or [] if isinstance(item, dict)
              and item.get('Type') == 'bind' and item.get('Target') == '/app/backend/data']
    if (service.get('ID') != request['serviceId'] or spec.get('Name') != request['serviceName']
            or replicas != 0 or container.get('Image') != request['imageRef']
            or hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
               != request['serviceSpecSha256']
            or len(mounts) != 1 or mounts[0].get('Source') != request.get('serverSource')
            or mounts[0].get('ReadOnly', False)):
        raise ValueError('Open WebUI stopped ServiceSpec or data mount changed')
    image = docker_json('image', request['imageRef'])
    if image.get('Id') != request['imageId']:
        raise ValueError('Open WebUI pinned image config identity differs')
    if '@sha256:' in request['imageRef']:
        if request['imageRef'] not in (image.get('RepoDigests') or []):
            raise ValueError('Open WebUI manifest digest is not bound to its image config')
    elif request['imageRef'] not in (image.get('RepoTags') or []):
        raise ValueError('Open WebUI image tag is not bound to its image config')
    task = docker_json('task', request['taskId'])
    status = task.get('Status') or {}
    if (task.get('ID') != request['taskId'] or task.get('ServiceID') != request['serviceId']
            or task.get('NodeID') != request['nodeId'] or task.get('DesiredState') not in ('shutdown', 'complete')
            or status.get('State') not in ('shutdown', 'complete')):
        raise ValueError('Open WebUI task is not stopped on its bound node')
    container_id = ((status.get('ContainerStatus') or {}).get('ContainerID'))
    if not isinstance(container_id, str) or not CONTAINER_ID.fullmatch(container_id):
        raise ValueError('Open WebUI stopped task has no exact container identity')
    container = docker_json('container', container_id)
    labels = (container.get('Config') or {}).get('Labels') or {}
    if (container.get('Id') != container_id or container.get('Image') != request['imageId']
            or (container.get('State') or {}).get('Running') is not False
            or labels.get('com.docker.swarm.service.id') != request['serviceId']
            or labels.get('com.docker.swarm.task.id') != request['taskId']):
        raise ValueError('Open WebUI stopped container identity or image differs')
    return service


def _copy_tree(source: Path, target: Path) -> None:
    if source.is_symlink() or not source.is_dir() or target.exists() or target.is_symlink():
        raise ValueError('Chroma copy source or target is unsafe')
    info = source.lstat()
    target.mkdir(mode=0o700)
    os.chown(target, info.st_uid, info.st_gid)
    for current, directories, files in os.walk(source, topdown=True, followlinks=False):
        relative = Path(current).relative_to(source)
        target_current = target / relative
        for name in directories:
            from_path = Path(current) / name
            from_info = from_path.lstat()
            if not stat.S_ISDIR(from_info.st_mode) or stat.S_ISLNK(from_info.st_mode):
                raise ValueError('Chroma copy contains an unsupported directory')
            to_path = target_current / name
            to_path.mkdir(mode=stat.S_IMODE(from_info.st_mode))
            shutil.copystat(from_path, to_path, follow_symlinks=False)
            os.chown(to_path, info.st_uid, info.st_gid)
        for name in files:
            from_path = Path(current) / name
            from_info = from_path.lstat()
            if not stat.S_ISREG(from_info.st_mode) or stat.S_ISLNK(from_info.st_mode) or from_info.st_nlink != 1:
                raise ValueError('Chroma copy contains an unsupported file')
            to_path = target_current / name
            shutil.copy2(from_path, to_path, follow_symlinks=False)
            os.chown(to_path, info.st_uid, info.st_gid)


def _receipt_identity(request: dict) -> dict:
    return {key: request[key] for key in (
        'transactionId', 'serviceId', 'taskId', 'nodeId', 'imageRef', 'imageId',
        'serviceSpecSha256', 'serverSource', 'candidateRelativePath',
    )}


def switch(request: dict, docker_json=_json_docker) -> dict:
    request = _validate_request(request, action='switch')
    service = _attest_stopped_service(request, docker_json)
    root = ROOT
    candidate = root / request['candidateRelativePath']
    # The remote bind is the exact Open WebUI /app/backend/data source
    # (`.../openwebui-data/server`), so vector_db and transaction artifacts
    # live directly below this root.
    live = root / 'vector_db'
    stage = root / f".vector-db-candidate-{request['transactionId']}"
    quarantine = root / f".vector-db-source-{request['transactionId']}"
    receipt_path = root / '.ai-stand-embedding' / request['transactionId'] / 'vector-switch.json'
    _assert_plain_directory(root)
    for directory in (root / '.ai-stand-embedding', receipt_path.parent):
        if directory.exists() or directory.is_symlink():
            _assert_private_directory(directory)
    for path in (candidate, live, stage, quarantine, receipt_path.parent):
        if not path.resolve(strict=False).is_relative_to(root):
            raise ValueError('Chroma switch path escaped the bound data root')
    candidate_digest = tree_digest(candidate)
    if candidate_digest != request['candidateTreeSha256']:
        raise ValueError('Open WebUI candidate changed before switch')
    receipt = _read_receipt(receipt_path)
    if receipt is None:
        if not live.is_dir() or stage.exists() or quarantine.exists():
            raise ValueError('Open WebUI switch has unjournaled rename paths')
        receipt = {'version': 1, 'transactionId': request['transactionId'],
                   'serviceId': request['serviceId'], 'nodeId': request['nodeId'],
                   'imageRef': request['imageRef'], 'imageId': request['imageId'],
                   'serviceSpecSha256': request['serviceSpecSha256'], 'sourcePath': str(live),
                   'candidatePath': str(candidate), 'stagePath': str(stage),
                   'quarantinePath': str(quarantine), 'sourceTreeSha256': tree_digest(live),
                   'candidateTreeSha256': candidate_digest, 'state': 'prepared',
                   'identity': _receipt_identity(request)}
        _atomic_json(receipt_path, receipt)
    expected = {'version', 'transactionId', 'serviceId', 'nodeId', 'imageRef', 'imageId',
                'serviceSpecSha256', 'sourcePath', 'candidatePath', 'stagePath',
                'quarantinePath', 'sourceTreeSha256', 'candidateTreeSha256', 'state', 'identity'}
    if (set(receipt) != expected or receipt.get('transactionId') != request['transactionId']
            or receipt.get('serviceId') != request['serviceId'] or receipt.get('sourcePath') != str(live)
            or receipt.get('nodeId') != request['nodeId']
            or receipt.get('imageRef') != request['imageRef'] or receipt.get('imageId') != request['imageId']
            or receipt.get('serviceSpecSha256') != request['serviceSpecSha256']
            or receipt.get('candidatePath') != str(candidate) or receipt.get('stagePath') != str(stage)
            or receipt.get('quarantinePath') != str(quarantine)
            or receipt.get('identity') != _receipt_identity(request)
            or receipt.get('candidateTreeSha256') != candidate_digest
            or not SHA.fullmatch(str(receipt.get('sourceTreeSha256', '')))
            or receipt.get('state') not in ('prepared', 'source-renamed', 'candidate-live')):
        raise ValueError('Open WebUI switch receipt does not match this transaction')
    source_digest = receipt['sourceTreeSha256']
    # Re-attest immediately before the first write-capable filesystem operation.
    service = _attest_stopped_service(request, docker_json)
    if receipt['state'] == 'candidate-live':
        if tree_digest(live) != candidate_digest or tree_digest(quarantine) != source_digest:
            raise ValueError('Open WebUI switched tree differs from receipt')
    else:
        if (receipt['state'] == 'prepared' and not live.exists() and quarantine.is_dir()
                and tree_digest(quarantine) == source_digest):
            receipt['state'] = 'source-renamed'
            _atomic_json(receipt_path, receipt)
        if (receipt['state'] == 'source-renamed' and live.is_dir() and quarantine.is_dir()
                and tree_digest(live) == candidate_digest and tree_digest(quarantine) == source_digest):
            receipt['state'] = 'candidate-live'
            _atomic_json(receipt_path, receipt)
        if receipt['state'] != 'candidate-live':
            if stage.exists():
                if tree_digest(stage) != candidate_digest:
                    raise ValueError('Open WebUI staging tree differs from candidate receipt')
            else:
                if receipt['state'] == 'prepared' and live.is_dir() and not quarantine.exists():
                    if tree_digest(live) != source_digest:
                        raise ValueError('Open WebUI source changed before switch')
                elif receipt['state'] == 'source-renamed' and not live.exists() and quarantine.is_dir():
                    if tree_digest(quarantine) != source_digest:
                        raise ValueError('Open WebUI source quarantine differs')
                else:
                    raise ValueError('Open WebUI switch recovery state is ambiguous')
                _copy_tree(candidate, stage)
                if tree_digest(stage) != candidate_digest:
                    raise ValueError('Open WebUI staged candidate failed readback')
                if os.stat(stage).st_dev != os.stat(root).st_dev:
                    raise ValueError('Open WebUI staged candidate is not on the live filesystem')
            if live.exists():
                if quarantine.exists():
                    if tree_digest(quarantine) != source_digest or tree_digest(live) != candidate_digest:
                        raise ValueError('Open WebUI source and candidate rename state is ambiguous')
                    receipt['state'] = 'candidate-live'
                    _atomic_json(receipt_path, receipt)
                else:
                    if tree_digest(live) != source_digest:
                        raise ValueError('Open WebUI source changed before atomic rename')
                    os.rename(live, quarantine)
                    _fsync_dir(root)
                    receipt['state'] = 'source-renamed'
                    _atomic_json(receipt_path, receipt)
            if receipt['state'] == 'source-renamed' and not live.exists():
                if not quarantine.is_dir() or tree_digest(quarantine) != source_digest:
                    raise ValueError('Open WebUI source quarantine is unavailable')
                if not stage.is_dir() or tree_digest(stage) != candidate_digest:
                    raise ValueError('Open WebUI stage is unavailable')
                os.rename(stage, live)
                _fsync_dir(root)
                receipt['state'] = 'candidate-live'
                _atomic_json(receipt_path, receipt)
            if tree_digest(live) != candidate_digest or tree_digest(quarantine) != source_digest:
                raise ValueError('Open WebUI candidate switch failed readback')
    raw = (json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n').encode()
    _attest_stopped_service(request, docker_json)
    return {'receipt': receipt, 'receiptSha256': hashlib.sha256(raw).hexdigest(),
            'serviceVersion': (service.get('Version') or {}).get('Index')}


def verify(request: dict, docker_json=_json_docker) -> dict:
    """Reattest a stopped service and its already switched live/quarantine trees."""
    request = _validate_request(request, action='verify')
    _attest_stopped_service(request, docker_json)
    # The host source is bound at ROOT inside the one-off worker; the host
    # pathname itself is not necessarily present in the container.
    root = ROOT
    candidate = root / request['candidateRelativePath']
    live = root / 'vector_db'
    stage = root / f".vector-db-candidate-{request['transactionId']}"
    quarantine = root / f".vector-db-source-{request['transactionId']}"
    receipt_path = root / '.ai-stand-embedding' / request['transactionId'] / 'vector-switch.json'
    _assert_plain_directory(root)
    for path in (candidate, live, quarantine, receipt_path.parent):
        if not path.resolve(strict=False).is_relative_to(root):
            raise ValueError('Chroma switch verification path escaped the bound data root')
    receipt = _read_receipt(receipt_path)
    if receipt is None:
        raise ValueError('Chroma switch verification receipt is absent')
    raw = receipt_path.read_bytes()
    canonical = (json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n').encode()
    if raw != canonical:
        raise ValueError('Chroma switch verification receipt is not canonical')
    expected = {'version', 'transactionId', 'serviceId', 'nodeId', 'imageRef', 'imageId',
                'serviceSpecSha256', 'sourcePath', 'candidatePath', 'stagePath',
                'quarantinePath', 'sourceTreeSha256', 'candidateTreeSha256', 'state', 'identity'}
    switch_identity = {**request, 'serviceSpecSha256': request['switchServiceSpecSha256']}
    quarantine_path = str(quarantine)
    if (set(receipt) != expected or receipt.get('version') != 1
            or receipt.get('transactionId') != request['transactionId']
            or receipt.get('serviceId') != request['serviceId'] or receipt.get('nodeId') != request['nodeId']
            or receipt.get('imageRef') != request['imageRef'] or receipt.get('imageId') != request['imageId']
            or receipt.get('serviceSpecSha256') != request['switchServiceSpecSha256']
            or receipt.get('sourcePath') != str(live) or receipt.get('candidatePath') != str(candidate)
            or receipt.get('stagePath') != str(stage) or receipt.get('quarantinePath') != quarantine_path
            or receipt.get('identity') != _receipt_identity(switch_identity)
            or receipt.get('candidateTreeSha256') != request['candidateTreeSha256']
            or receipt.get('state') != 'candidate-live'
            or not SHA.fullmatch(str(receipt.get('sourceTreeSha256', '')))):
        raise ValueError('Open WebUI switch receipt does not match its original service binding')
    if (tree_digest(live) != receipt['candidateTreeSha256']
            or tree_digest(quarantine) != receipt['sourceTreeSha256']):
        raise ValueError('Open WebUI candidate or source quarantine differs from its durable receipt')
    _attest_stopped_service(request, docker_json)
    return {'receipt': receipt, 'receiptSha256': hashlib.sha256(raw).hexdigest(),
            'serviceVersion': (docker_json('service', request['serviceId']).get('Version') or {}).get('Index')}


def restore(request: dict, docker_json=_json_docker) -> dict:
    request = _validate_request(request, action='restore')
    _attest_stopped_service(request, docker_json)
    root = ROOT
    live = root / 'vector_db'
    quarantine = root / f".vector-db-source-{request['transactionId']}"
    target_hold = root / f".vector-db-target-preserved-{request['transactionId']}"
    receipt_path = root / '.ai-stand-embedding' / request['transactionId'] / 'vector-switch.json'
    _assert_plain_directory(root)
    for directory in (root / '.ai-stand-embedding', receipt_path.parent):
        if directory.exists() or directory.is_symlink():
            _assert_private_directory(directory)
    receipt = _read_receipt(receipt_path)
    if (not isinstance(receipt, dict) or receipt.get('state') not in ('candidate-live', 'source-restored')
            or receipt.get('transactionId') != request['transactionId']
            or receipt.get('serviceId') != request['serviceId']
            or receipt.get('identity') != _receipt_identity(request)
            or receipt.get('candidateTreeSha256') != request['candidateTreeSha256']):
        raise ValueError('source Chroma restore lacks its exact switch receipt')
    source_digest, target_digest = receipt['sourceTreeSha256'], receipt['candidateTreeSha256']
    if receipt['state'] == 'source-restored':
        if tree_digest(live) != source_digest:
            raise ValueError('restored source Chroma differs from receipt')
    elif (live.is_dir() and not quarantine.exists() and target_hold.is_dir()
          and tree_digest(target_hold) == target_digest):
        # Recover the crash window after source quarantine was renamed live but
        # before the durable receipt advanced to source-restored.
        if tree_digest(live) != source_digest:
            raise ValueError('restored source Chroma differs from receipt')
        receipt['state'] = 'source-restored'
        _atomic_json(receipt_path, receipt)
    else:
        if tree_digest(quarantine) != source_digest:
            raise ValueError('source Chroma quarantine differs from receipt')
        _attest_stopped_service(request, docker_json)
        if live.exists():
            if tree_digest(live) != target_digest or target_hold.exists():
                raise ValueError('target Chroma cannot be retained safely during restore')
            os.rename(live, target_hold)
            _fsync_dir(root)
        if not live.exists():
            os.rename(quarantine, live)
            _fsync_dir(root)
        if tree_digest(live) != source_digest or tree_digest(target_hold) != target_digest:
            raise ValueError('source Chroma restore failed readback')
        receipt['state'] = 'source-restored'
        _atomic_json(receipt_path, receipt)
    raw = (json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n').encode()
    _attest_stopped_service(request, docker_json)
    return {'receipt': receipt, 'receiptSha256': hashlib.sha256(raw).hexdigest(),
            'targetPreservedPath': str(target_hold) if target_hold.exists() else None}


def main() -> None:
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        raise ValueError('Chroma switch job requires root')
    envelope = json.loads(Path('/run/configs/remote-proof-request.json').read_bytes())
    if (not isinstance(envelope, dict) or envelope.get('version') != 1
            or not re.fullmatch(r'[a-f0-9]{24}', str(envelope.get('nonce', '')))):
        raise ValueError('Chroma switch job request envelope is invalid')
    files = envelope.get('sourceHashes')
    relative = 'reconciles/llama-cpp/model-migration/chroma_vector_switch_job.py'
    if not isinstance(files, dict) or set(files) != {relative, READBACK_SOURCE}:
        raise ValueError('Chroma switch job source inventory differs')
    source = (Path('/run/proof-code') / relative).read_bytes()
    if hashlib.sha256(source).hexdigest() != files[relative]:
        raise ValueError('Chroma switch job source changed')
    readback_source = (Path('/run/proof-code') / READBACK_SOURCE).read_bytes()
    if hashlib.sha256(readback_source).hexdigest() != files[READBACK_SOURCE]:
        raise ValueError('Chroma switch node API source changed')
    payload = {key: value for key, value in envelope.items() if key not in {'version', 'nonce', 'sourceHashes'}}
    if payload.get('action') == 'switch':
        result = switch(payload)
    elif payload.get('action') == 'verify':
        result = verify(payload)
    else:
        result = restore(payload)
    # The pinned transport bootstrap attests this job's own service/task/node
    # through the same node-local socket and adds the remoteJob receipt.
    print(json.dumps({'version': 1, 'nonce': envelope['nonce'], 'result': result},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('Chroma switch job failed', file=sys.stderr)
        sys.exit(1)
