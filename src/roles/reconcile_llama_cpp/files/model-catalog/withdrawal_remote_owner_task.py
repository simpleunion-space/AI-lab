#!/usr/bin/env python3
"""Attest all current owner withdrawal probes on the tenant-control node.

The caller must independently attest this task and its input bind mounts.
Only owner IDs, task bindings and one-way snapshot hashes are returned. This
component proof does not by itself authorize service retirement.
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
    'components/agentgateway/model-access-authorizer/server.py',
    'reconciles/llama-cpp/model-catalog/selection.py',
    'reconciles/llama-cpp/model-catalog/desired.py',
    'reconciles/llama-cpp/model-catalog/probe_task.py',
    'reconciles/llama-cpp/model-catalog/probe_job.py',
    'reconciles/llama-cpp/model-catalog/active_bundle.py',
    'reconciles/llama-cpp/model-catalog/publish_ready.py',
    'reconciles/llama-cpp/model-catalog/retire_runtime.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_http.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_authorizer.py',
    'reconciles/llama-cpp/model-catalog/withdrawal_owner_job.py',
)


def read_config(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size > 1024 * 1024):
            raise ValueError('unsafe remote owner proof input')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            return stream.read(1024 * 1024 + 1)
    finally:
        os.close(descriptor)


def verify_sources(expected):
    if not isinstance(expected, dict) or set(expected) != set(FILES):
        raise ValueError('remote owner proof source inventory is incomplete')
    for relative in FILES:
        digest = expected[relative]
        if not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest):
            raise ValueError('remote owner proof source fingerprint is invalid')
        if hashlib.sha256(read_config(ROOT / relative)).hexdigest() != digest:
            raise ValueError('remote owner proof source changed')


def main(request_override=None):
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        raise ValueError('remote owner proof requires root')
    request_path = os.environ.get('OPENCLAW_REMOTE_PROOF_REQUEST', '/run/configs/remote-proof-request.json')
    request = request_override if request_override is not None else json.loads(read_config(request_path))
    fields = {'version', 'nonce', 'stack', 'tenantStack', 'probeImageId', 'activeModel', 'withdrawn', 'role', 'manifestName', 'sourceHashes'}
    if (not isinstance(request, dict) or set(request) != fields or type(request.get('version')) is not int
            or request['version'] != 1 or not isinstance(request.get('nonce'), str)
            or not re.fullmatch(r'[a-f0-9]{24}', request['nonce']) or request.get('role') not in {'chat', 'embedding'}
            or not isinstance(request.get('manifestName'), str)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', request['manifestName'])):
        raise ValueError('invalid remote owner proof request')
    verify_sources(request['sourceHashes'])
    sys.path[:0] = [str(ROOT), str(ROOT / 'reconciles/llama-cpp/model-catalog')]
    from desired import read_protected_json
    from withdrawal_authorizer import check
    from withdrawal_owner_job import run_owner_probe
    # Mount directories, not file inodes: an atomic replacement during the job
    # must become visible to the before/after generation checks.
    manifest_path = Path('/run/proof-input/tenant') / request['manifestName']
    snapshot_path = Path('/run/proof-input/access/permissions.json')
    manifest = read_protected_json(manifest_path)
    if not isinstance(manifest.get('tenants'), dict):
        raise ValueError('tenant manifest is invalid')
    before = check(manifest, snapshot_path, request['withdrawn'])
    owners = []
    for tenant in sorted(manifest['tenants']):
        owners.append(run_owner_probe(manifest_path, tenant, request['stack'], request['probeImageId'],
                                      request['activeModel'], request['withdrawn'], role=request['role'],
                                      tenant_stack=request['tenantStack'], timeout=40))
    after = check(read_protected_json(manifest_path), snapshot_path, request['withdrawn'])
    if (read_protected_json(manifest_path) != manifest
            or before['policySha256'] != after['policySha256'] or before['owners'] != after['owners']):
        raise ValueError('owner inventory or authorization changed during the proof')
    verify_sources(request['sourceHashes'])
    return {'version': 1, 'nonce': request['nonce'], 'role': request['role'],
            'authorization': after, 'owners': owners}


if __name__ == '__main__':
    try:
        print(json.dumps(main(), sort_keys=True, separators=(',', ':')))
    except Exception:
        print('remote owner withdrawal proof unavailable', file=sys.stderr)
        sys.exit(1)
