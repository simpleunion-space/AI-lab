#!/usr/bin/env python3
"""Collect baseline model evidence with manager-verified node-local jobs.

Workers cannot inspect Swarm services.  The manager binds each job to the
current task and rechecks the complete request set after all native probes;
the node jobs independently inspect the local container and hash its files.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from bootstrap import profile_data, profile_storage_root, verify_probe_image
from probe_job import run_probe
from prepare_evidence import run_job
from seed_node_evidence import canonical, protected_bytes, receipt_fields, write_new
from seed_prepare_requests import collect
from selection import one_artifact
from protected_state import ensure_adoption_evidence_directory


def build(requests, profile, catalog, receipt, receipt_hash, stack, storage, image, timeout):
    results = []
    for request in requests:
        policy = profile['instances'][request['instance']]
        root = Path(request['dataRoot'])
        if not root.is_absolute() or not root.is_relative_to(storage / 'llamacpp-data'):
            raise ValueError('profiled model root is outside installation storage')
        artifact = one_artifact(catalog, request['role'], request['upstreamId'], request['quantization'])
        projector = (one_artifact(catalog, 'chat', request['upstreamId'], kind='projector')
                     if request['role'] == 'chat' else None)
        artifacts = [artifact] + ([projector] if projector else [])
        proof_request = {'version': 1, 'generation': receipt['MODEL_FINGERPRINT'],
                         'instance': request['instance'], 'nodeId': request['nodeId'],
                         'node': policy['node'], 'root': str(root),
                         'artifacts': [{key: item[key] for key in ('path', 'size', 'sha256')}
                                       for item in artifacts]}
        run_probe(request, image, timeout=timeout)
        _, hashes = run_job(proof_request, str(storage), image, timeout)
        if hashes != sorted({item['sha256'] for item in artifacts}):
            raise ValueError('node artifact proof does not cover locked artifacts')
        run_probe(request, image, timeout=timeout)
        results.append({'version': 1, 'generatedAt': int(time.time()),
                        'modelGeneration': receipt['MODEL_FINGERPRINT'], 'receiptSha256': receipt_hash,
                        'node': policy['node'], 'request': request, 'artifact': artifact, 'projector': projector})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--installation', required=True)
    parser.add_argument('--receipt', required=True, type=Path)
    parser.add_argument('--storage', required=True, type=Path)
    parser.add_argument('--probe-image-id', required=True)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--stack', default='ai-stand')
    parser.add_argument('--timeout', type=int, default=180)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument('--plan', action='store_true')
    actions.add_argument('--write', action='store_true')
    parser.add_argument('--plan-hash')
    args = parser.parse_args()
    try:
        if (not args.storage.is_absolute() or args.storage.parent == Path('/') or '..' in args.storage.parts
                or any(character in str(args.storage) for character in (',', '\n', '\r'))
                or any(path.is_symlink() for path in (args.storage, *args.storage.parents))
                or not 10 <= args.timeout <= 600):
            raise ValueError('unsafe storage path or job timeout')
        profile, budgets, devices = profile_data(args.installation)
        if profile_storage_root(args.installation) != args.storage:
            raise ValueError('storage root differs from the installation profile')
        catalog_path = ROOT / 'reconciles/llama-cpp/model-catalog/catalog.lock.json'
        catalog_bytes = catalog_path.read_bytes()
        catalog = json.loads(catalog_bytes)
        body = protected_bytes(args.receipt)
        receipt, receipt_hash = receipt_fields(body), hashlib.sha256(body).hexdigest()
        verify_probe_image(args.stack, args.probe_image_id)
        requests = collect(profile, receipt, catalog, args.stack)
        binding = {'profile': profile, 'budgets': budgets, 'devices': devices, 'receiptSha256': receipt_hash,
                   'catalogSha256': hashlib.sha256(catalog_bytes).hexdigest(),
                   'requests': requests, 'probeImageId': args.probe_image_id, 'storage': str(args.storage)}
        plan_hash = hashlib.sha256(canonical(binding)).hexdigest()
        if args.write:
            if args.plan_hash != plan_hash:
                raise ValueError('baseline plan changed')
            proofs = build(requests, profile, catalog, receipt, receipt_hash, args.stack,
                           args.storage, args.probe_image_id, args.timeout)
            if (protected_bytes(args.receipt) != body or catalog_path.read_bytes() != catalog_bytes
                    or profile_data(args.installation) != (profile, budgets, devices)
                    or collect(profile, receipt, catalog, args.stack) != requests):
                raise ValueError('baseline changed while node evidence was collected')
            verify_probe_image(args.stack, args.probe_image_id)
            output_dir = ensure_adoption_evidence_directory(args.storage, args.output_dir)
            for proof in proofs:
                write_new(output_dir / (proof['request']['instance'] + '.evidence.json'), proof)
        print(json.dumps({'status': 'written' if args.write else 'planned', 'planHash': plan_hash,
                          'instances': [request['instance'] for request in requests]}, sort_keys=True))
    except Exception as error:
        print('manager model evidence failed: ' + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == '__main__':
    main()
