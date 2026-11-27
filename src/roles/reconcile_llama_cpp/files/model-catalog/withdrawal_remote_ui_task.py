#!/usr/bin/env python3
"""Run a pinned Open WebUI withdrawal proof on its local Swarm node.

Code is supplied solely as immutable Swarm configs. The surrounding trusted
controller must attest this task, its mounts, node and image before trusting
its result. This task never emits credentials or creates an acknowledgement.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path('/run/proof-code')
FILES = (
    'reconciles/llama-cpp/model-catalog/local_model_ready.py',
    'reconciles/openwebui/openwebui-scripts/withdrawal_audit.py',
    'reconciles/llama-cpp/model-catalog/selection.py',
    'reconciles/llama-cpp/model-catalog/desired.py',
    'reconciles/llama-cpp/model-catalog/probe_task.py',
    'reconciles/llama-cpp/model-catalog/probe_job.py',
    'reconciles/llama-cpp/model-catalog/active_bundle.py',
    'reconciles/llama-cpp/model-catalog/publish_ready.py',
    'reconciles/llama-cpp/model-catalog/retire_runtime.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_http.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_owner_job.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_openwebui_job.py',
)


def read_config(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size > 1024 * 1024):
            raise ValueError('unsafe remote proof input')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            return stream.read(1024 * 1024 + 1)
    finally:
        os.close(descriptor)


def verify_sources(expected):
    if not isinstance(expected, dict) or set(expected) != set(FILES):
        raise ValueError('remote proof source inventory is incomplete')
    for relative in FILES:
        digest = expected[relative]
        if not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest):
            raise ValueError('remote proof source fingerprint is invalid')
        path = ROOT / relative
        if hashlib.sha256(read_config(path)).hexdigest() != digest:
            raise ValueError('remote proof source changed')


def main():
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        raise ValueError('remote proof requires root')
    request = json.loads(read_config('/run/configs/remote-ui-request.json'))
    fields = {'version', 'nonce', 'stack', 'probeImageId', 'gatewayConfig', 'activeModel', 'withdrawn', 'sourceHashes'}
    if (not isinstance(request, dict) or set(request) != fields or type(request.get('version')) is not int
            or request['version'] != 1 or not isinstance(request.get('nonce'), str)
            or not re.fullmatch(r'[a-f0-9]{24}', request['nonce'])
            or not isinstance(request.get('gatewayConfig'), str) or not request['gatewayConfig'].startswith('/')
            or '..' in Path(request['gatewayConfig']).parts):
        raise ValueError('invalid remote UI proof request')
    verify_sources(request['sourceHashes'])
    sys.path[:0] = [str(ROOT), str(ROOT / 'reconciles/llama-cpp/model-catalog')]
    from withdrawal_openwebui_job import run_service_probe
    result = run_service_probe(request['stack'], request['probeImageId'], '/run/proof-secrets/openwebui-token',
                               request['gatewayConfig'], request['activeModel'], request['withdrawn'])
    verify_sources(request['sourceHashes'])
    print(json.dumps({'version': 1, 'nonce': request['nonce'], 'proof': result}, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('remote Open WebUI proof unavailable', file=sys.stderr)
        sys.exit(1)
