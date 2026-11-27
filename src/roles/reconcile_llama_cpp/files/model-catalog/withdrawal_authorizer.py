#!/usr/bin/env python3
"""Verify that the live owner model-access snapshot withdrew local IDs.

This read-only check is an input to a later retirement acknowledgement, not an
acknowledgement by itself. It must be repeated around the HTTP and consumer
task proofs. No bearer values or owner identities are printed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

from desired import read_protected_json
from withdrawal_http import valid_model

TENANT = re.compile(r'^[a-f0-9]{24}$')


def check(manifest, snapshot_path, withdrawn):
    if (not isinstance(manifest, dict) or not isinstance(manifest.get('issuer'), str)
            or not isinstance(manifest.get('tenants'), dict) or not isinstance(withdrawn, list)
            or not withdrawn or any(not valid_model(value) for value in withdrawn)):
        raise ValueError('invalid authorization withdrawal inputs')
    path = Path(snapshot_path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('unsafe model authorization snapshot path')
    root = Path(__file__).resolve().parents[3]
    spec = importlib.util.spec_from_file_location('_ai_stand_live_model_authorizer',
                                                  root / 'components/agentgateway/model-access-authorizer/server.py')
    if spec is None or spec.loader is None:
        raise ValueError('model authorizer verifier is unavailable')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.SNAPSHOT = path
    def bounded():
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                    or info.st_size > module.MAX_SNAPSHOT_BYTES):
                raise ValueError('unsafe model authorization snapshot')
            with os.fdopen(descriptor, 'rb', closefd=False) as stream:
                return stream.read(module.MAX_SNAPSHOT_BYTES + 1)
        finally:
            os.close(descriptor)
    before = bounded()
    snapshot = module.Authorizer._read_permissions()
    after = bounded()
    if before != after or snapshot.get('version') != 2 or snapshot.get('issuer') != manifest['issuer']:
        raise ValueError('model authorization snapshot changed or uses an old schema')
    owners = set()
    for tenant, owner in manifest['tenants'].items():
        if (not isinstance(tenant, str) or not TENANT.fullmatch(tenant) or not isinstance(owner, dict)
                or not isinstance(owner.get('subject'), str)
                or hashlib.sha256((manifest['issuer'] + '\0' + owner['subject'].lower()).encode()).hexdigest()[:24] != tenant):
            raise ValueError('invalid owner identity binding')
        owners.add(tenant)
    if set(snapshot['subjects']) != owners:
        raise ValueError('model authorization subject inventory is incomplete')
    by_owner = {}
    for entry in snapshot['tokens'].values():
        tenant = entry['tenant']
        if tenant in by_owner:
            raise ValueError('owner has multiple model authorization tokens')
        by_owner[tenant] = entry
    if set(by_owner) != owners:
        raise ValueError('model authorization token inventory is incomplete')
    removed = set(withdrawn)
    if any(removed.intersection(snapshot['subjects'][tenant]['models'])
           or removed.intersection(by_owner[tenant]['models']) for tenant in owners):
        raise ValueError('withdrawn model remains in an owner authorization grant')
    # A normal lease renewal changes the timestamps and file hash, but need not
    # invalidate a long-running proof if the entire authorized policy is equal.
    policy = {key: value for key, value in snapshot.items() if key not in {'generatedAt', 'expiresAt'}}
    policy_hash = hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'snapshotSha256': hashlib.sha256(after).hexdigest(), 'policySha256': policy_hash,
            'expiresAt': snapshot['expiresAt'], 'owners': len(owners)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--withdrawn', action='append', required=True)
    args = parser.parse_args()
    result = check(read_protected_json(args.manifest), args.snapshot, args.withdrawn)
    print(json.dumps({'version': 1, **result}, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('model authorization withdrawal proof unavailable', file=sys.stderr)
        sys.exit(1)
