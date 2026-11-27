#!/usr/bin/env python3
"""Run a bounded ai02 owner proof under the common writer lock and manager permit."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import secrets
import time

from withdrawal_remote_job import RemoteProofOutcomeUnknown, run
from withdrawal_owner_fence_task import FILES
from withdrawal_remote_owner_job import bindings

IMAGE = re.compile(r'^sha256:[a-f0-9]{64}$')


def run_remote_owner_fence(stack, image_id, manifest, permissions, active_model, withdrawn, ack,
                           *, tenant_stack, control_stack, reconcile_stack, timeout=120, now=None,
                           service=None, operation=None, nonce=None,
                           fence_manager_receipt_sha256=None, terminal_record_sha256=None,
                           candidate_binding=None, fence_prior_version=None):
    now = int(time.time()) if now is None else now
    manifest = PurePosixPath(manifest)
    permissions = PurePosixPath(permissions)
    if (not isinstance(stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack)
            or not isinstance(image_id, str) or not IMAGE.fullmatch(image_id)
            or not manifest.is_absolute() or not permissions.is_absolute()
            or '..' in manifest.parts or '..' in permissions.parts or ',' in str(manifest) or ',' in str(permissions)
            or manifest.name == '' or permissions.name != 'permissions.json'
            or not isinstance(active_model, str) or not isinstance(withdrawn, list) or not withdrawn
            or not isinstance(ack, dict) or type(ack.get('expiresAt')) is not int
            or ack['expiresAt'] <= now or ack['expiresAt'] > now + 180
            or type(timeout) is not int or not 30 <= timeout <= 300):
        raise ValueError('invalid manager owner fence parameters')
    for stack_name in (tenant_stack, control_stack, reconcile_stack):
        if not isinstance(stack_name, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', stack_name):
            raise ValueError('invalid owner fence stack')
    required_ack = {'version', 'targetGeneration', 'routeReceiptSha256', 'tenantProofSha256',
                    'expiresAt', 'generatedAt', 'gatewayConfigSha256', 'checks', 'consumers', 'drainUntil'}
    if (set(ack) != required_ack or ack.get('version') != 1
            or not re.fullmatch(r'[a-f0-9]{64}', str(ack.get('targetGeneration', '')))
            or not re.fullmatch(r'[a-f0-9]{64}', str(ack.get('routeReceiptSha256', '')))
            or not re.fullmatch(r'[a-f0-9]{64}', str(ack.get('tenantProofSha256', '')))):
        raise ValueError('manager retirement receipt is incomplete')
    if service is not None and (not isinstance(service, dict)
            or set(service) != {'serviceId', 'instance', 'instanceGeneration', 'routeService', 'version', 'specSha256'}
            or not re.fullmatch(r'[a-z0-9]{25}', str(service.get('serviceId', '')))
            or type(service.get('version')) is not int or service['version'] <= 0
            or not re.fullmatch(r'[a-f0-9]{64}', str(service.get('instanceGeneration', '')))
            or not re.fullmatch(r'[a-f0-9]{64}', str(service.get('specSha256', '')))):
        raise ValueError('manager retirement service binding is invalid')
    state = bindings(control_stack, image_id, str(manifest), str(permissions), reconcile_stack)
    node_id = state['reconcile']['nodeId']
    if state['authorizer']['nodeId'] != node_id:
        raise ValueError('tenant authorization services are not on one exact node')
    operation = operation or ('stop' if service is not None else 'proof')
    if operation not in {'proof', 'stop', 'restore', 'release', 'release-restored'}:
        raise ValueError('invalid owner fence operation')
    if nonce is None:
        nonce = secrets.token_hex(12)
    if not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{24}', nonce):
        raise ValueError('invalid owner fence nonce')
    if operation == 'release' and fence_prior_version is None and service is not None:
        fence_prior_version = service['version']
    if operation in {'release', 'release-restored'} and (service is None
            or not re.fullmatch(r'[a-f0-9]{64}', str(fence_manager_receipt_sha256 or ''))
            or not re.fullmatch(r'[a-f0-9]{64}', str(terminal_record_sha256 or ''))
            or type(fence_prior_version) is not int or fence_prior_version <= 0):
        raise ValueError('owner fence release receipt is incomplete')
    if operation in {'release', 'release-restored'} and (type(fence_prior_version) is not int
            or fence_prior_version <= 0):
        raise ValueError('owner fence prior service version is invalid')
    if candidate_binding is not None and (not isinstance(candidate_binding, dict)
            or set(candidate_binding) != {'failedGeneration', 'newDesiredGeneration', 'desiredSha256'}
            or any(not re.fullmatch(r'[a-f0-9]{64}', str(candidate_binding.get(key, '')))
                   for key in candidate_binding)
            or candidate_binding['failedGeneration'] == candidate_binding['newDesiredGeneration']):
        raise ValueError('failed candidate stop generation binding is invalid')
    if operation not in {'release', 'release-restored'} and (fence_manager_receipt_sha256 is not None or terminal_record_sha256 is not None):
        raise ValueError('unexpected owner fence release receipt')
    if operation not in {'release', 'release-restored'} and fence_prior_version is not None:
        raise ValueError('unexpected owner fence prior service version')
    manager_receipt_sha = hashlib.sha256(
        json.dumps(ack, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    permit = {'version': 1, 'nonce': nonce, 'operation': operation,
              'targetGeneration': ack['targetGeneration'],
              'routeReceiptSha256': ack['routeReceiptSha256'], 'tenantProofSha256': ack['tenantProofSha256'],
              'managerReceiptSha256': manager_receipt_sha, 'expiresAt': ack['expiresAt'], 'service': service,
              'fenceManagerReceiptSha256': fence_manager_receipt_sha256,
              'terminalRecordSha256': terminal_record_sha256,
              'candidateBinding': candidate_binding,
              'fencePriorVersion': fence_prior_version}
    payload = {'stack': stack, 'tenantStack': tenant_stack, 'controlStack': control_stack,
               'reconcileStack': reconcile_stack, 'probeImageId': image_id,
               'manifestPath': str(manifest), 'permissionsPath': str(permissions),
               'manifestName': manifest.name, 'activeModel': active_model, 'withdrawn': withdrawn,
               'targetGeneration': ack['targetGeneration'], 'routeReceiptSha256': ack['routeReceiptSha256'],
               'managerPermit': permit}
    result = run(node_id, image_id,
                 'reconciles/llama-cpp/model-catalog/withdrawal_owner_fence_task.py', FILES,
                 payload,
                 [('/var/run/docker.sock', '/var/run/docker.sock', False),
                  (str(manifest.parent), '/run/proof-input/tenant', False),
                  (str(permissions.parent), '/run/proof-input/access', True),
                  (str(manifest.parent), str(manifest.parent), False)],
                 timeout=timeout, nonce=nonce)
    expected = {'version', 'nonce', 'managerReceiptSha256', 'tenantProofSha256',
                'targetGeneration', 'routeReceiptSha256', 'authorization', 'binding'}
    remote_job = result.get('remoteJob') if isinstance(result, dict) else None
    expected.add('remoteJob')
    remote_job_invalid = (not isinstance(remote_job, dict) or remote_job.get('nodeId') != node_id
                          or not re.fullmatch(r'[a-z0-9]{25}', str(remote_job.get('serviceId', '')))
                          or not re.fullmatch(r'[a-f0-9]{64}', str(remote_job.get('containerId', '')))
                          or remote_job.get('imageId') != image_id)
    if operation in {'stop', 'restore'}:
        expected |= {'stoppedServiceId', 'stoppedVersion', 'stoppedSpecSha256', 'alreadyStopped'}
    if operation == 'restore':
        expected -= {'stoppedServiceId', 'stoppedVersion', 'stoppedSpecSha256', 'alreadyStopped'}
        expected |= {'restoredServiceId', 'restoredVersion', 'restoredSpecSha256'}
    if operation in {'release', 'release-restored'}:
        expected |= {'releasedFenceNonce', 'terminalRecordSha256', 'terminalReceiptSha256'}
    if candidate_binding is not None:
        expected.add('candidateBindingSha256')
    stopped_invalid = False
    if operation == 'stop':
        stopped_invalid = (result.get('stoppedServiceId') != service['serviceId']
                           or type(result.get('stoppedVersion')) is not int
                           or result['stoppedVersion'] < service['version']
                           or (result.get('alreadyStopped') is True and result['stoppedVersion'] != service['version'])
                           or (result.get('alreadyStopped') is False and result['stoppedVersion'] <= service['version'])
                           or type(result.get('alreadyStopped')) is not bool
                           or not re.fullmatch(r'[a-f0-9]{64}', str(result.get('stoppedSpecSha256', ''))))
    restored_invalid = (operation == 'restore'
                        and (result.get('restoredServiceId') != service['serviceId']
                             or type(result.get('restoredVersion')) is not int
                             or result['restoredVersion'] <= service['version']
                             or result.get('restoredSpecSha256') != service['specSha256']))
    if (set(result) != expected or remote_job_invalid or result.get('version') != 1 or result.get('nonce') != nonce
            or result.get('managerReceiptSha256') != manager_receipt_sha
            or result.get('tenantProofSha256') != ack['tenantProofSha256']
            or result.get('targetGeneration') != ack['targetGeneration']
            or result.get('routeReceiptSha256') != ack['routeReceiptSha256']
            or result.get('binding') != state or stopped_invalid or restored_invalid):
        if operation in {'stop', 'restore', 'release', 'release-restored'}:
            raise RemoteProofOutcomeUnknown('owner stop job completed without a valid manager-bound receipt')
        raise ValueError('node-pinned owner fence result differs from the manager receipt')
    if operation in {'release', 'release-restored'} and (result.get('releasedFenceNonce') != nonce
            or result.get('terminalRecordSha256') != terminal_record_sha256
            or not re.fullmatch(r'[a-f0-9]{64}', str(result.get('terminalReceiptSha256', '')))):
        raise RemoteProofOutcomeUnknown('owner fence release did not confirm the exact terminal journal')
    if candidate_binding is not None:
        expected_candidate_sha = hashlib.sha256(
            json.dumps(candidate_binding, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if result.get('candidateBindingSha256') != expected_candidate_sha:
            raise RemoteProofOutcomeUnknown('owner fence result lost the candidate generation binding')
    return result
