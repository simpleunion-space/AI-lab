#!/usr/bin/env python3
"""Execute the shared route snapshot on its Gateway bind node."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path('/run/proof-code')


def read_config(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size > 1024 * 1024):
            raise ValueError('unsafe remote route request')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            return json.loads(stream.read(1024 * 1024 + 1))
    finally:
        os.close(fd)


def main():
    request = read_config('/run/configs/remote-proof-request.json')
    required = {'version', 'nonce', 'stack', 'record', 'gatewayConfig', 'expectedNodeId', 'sourceHashes'}
    if (not isinstance(request, dict) or set(request) != required or request.get('version') != 1
            or not re.fullmatch(r'[a-f0-9]{24}', str(request.get('nonce', '')))
            or not re.fullmatch(r'[a-z0-9]{25}', str(request.get('expectedNodeId', '')))
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', str(request.get('stack', '')))
            or not isinstance(request.get('record'), dict)
            or not isinstance(request.get('gatewayConfig'), str)):
        raise ValueError('invalid remote route request fields')
    from withdrawal_remote_owner_task import FILES
    hashes = request['sourceHashes']
    if not isinstance(hashes, dict) or set(hashes) != set(FILES):
        raise ValueError('remote route source inventory is invalid')
    for relative in FILES:
        expected = hashes[relative]
        if not isinstance(expected, str) or not re.fullmatch(r'[a-f0-9]{64}', expected):
            raise ValueError('remote route source fingerprint is invalid')
        path = ROOT / relative
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o400:
                raise ValueError('unsafe remote route source')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                digest = hashlib.sha256(stream.read(400 * 1024 + 1)).hexdigest()
        finally:
            os.close(fd)
        if digest != expected:
            raise ValueError('remote route source changed')
    sys.path[:0] = [str(ROOT), str(ROOT / 'reconciles/llama-cpp/model-catalog')]
    from retire_runtime import _route_snapshot
    local_node = __import__('subprocess').run(
        ['docker', 'info', '--format', '{{.Swarm.NodeID}}'], check=True,
        stdout=__import__('subprocess').PIPE, stderr=__import__('subprocess').DEVNULL).stdout.decode('ascii').strip()
    if local_node != request['expectedNodeId']:
        raise ValueError('remote route job ran on a different node')
    snapshot = _route_snapshot(request['record'], request['stack'], request['gatewayConfig'])
    if snapshot.get('gatewayNodeId') != local_node:
        raise ValueError('Gateway task is not on the remote config node')
    print(json.dumps({'version': 1, 'nonce': request['nonce'], 'snapshot': snapshot},
                     sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('remote route snapshot unavailable', file=sys.stderr)
        sys.exit(1)
