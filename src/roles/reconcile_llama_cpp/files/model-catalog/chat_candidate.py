#!/usr/bin/env python3
"""Attest a staged chat candidate without granting or activating it.

This module performs no writes and never changes services, grants, active
models or default selections. Agentgateway may render the temporary route,
but access is limited by each request's extAuthZ model list. Grant issuance
and Gateway switching require the owner-bound transition coordinator.
"""
from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import time

from active_bundle import validate_bundle
from desired import instance_generation, plan
from probe_job import assert_current_task, run_probe
from publish_ready import current_request

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from local_model_ready import validate_ready


MODEL_ACCESS_SUBJECT = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
MODEL_ACCESS_TENANT = re.compile(r'^[0-9a-f]{24}$')
MODEL_ACCESS_DIGEST = re.compile(r'^[0-9a-f]{64}$')
MODEL_ACCESS_MODEL = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$')
MODEL_ACCESS_MAX_BYTES = 1024 * 1024


def read_model_access_snapshot(path):
    """Read the authorizer's root-owned public snapshot without following a leaf symlink."""
    path = Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('unsafe model-access snapshot path')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644
                or info.st_size > MODEL_ACCESS_MAX_BYTES):
            raise ValueError('model-access snapshot must be root-owned 0644 and at most one MiB')
        return json.loads(stream.read(MODEL_ACCESS_MAX_BYTES + 1))


def _valid_model_scope(value):
    return (isinstance(value, list) and len(value) <= 130
            and all(isinstance(item, str) and MODEL_ACCESS_MODEL.fullmatch(item)
                    and '..' not in item and '//' not in item for item in value)
            and len(set(value)) == len(value)
            and len(','.join(value).encode('ascii')) <= 8192)


def validate_owner_candidate_grant(permissions, model_id, owner_subject, now=None):
    """Require one current v2 authorizer subject/token owner for a candidate ID.

    The model-access authorizer emits only ``extauthz.models`` to Agentgateway.
    This validates that the candidate ID is present in exactly the subject
    derived from ``owner_subject`` and in that owner's personal token only.
    It does not create or broaden any grant.
    """
    now = int(time.time()) if now is None else now
    fields = {'version', 'generatedAt', 'expiresAt', 'issuer', 'jwtIssuer', 'tokens', 'subjects'}
    if (type(now) is not int or not isinstance(permissions, dict) or set(permissions) != fields
            or type(permissions.get('version')) is not int or permissions['version'] != 2
            or type(permissions.get('generatedAt')) is not int or type(permissions.get('expiresAt')) is not int
            or permissions['generatedAt'] > now + 30
            or not permissions['generatedAt'] < permissions['expiresAt'] <= permissions['generatedAt'] + 900
            or permissions['expiresAt'] <= now):
        raise ValueError('model-access snapshot is invalid or expired')
    issuer, jwt_issuer = permissions.get('issuer'), permissions.get('jwtIssuer')
    if (not isinstance(issuer, str) or not re.fullmatch(r'https://[^\s]{1,500}', issuer)
            or not isinstance(jwt_issuer, str) or not re.fullmatch(r'https://[^\s]{1,500}', jwt_issuer)):
        raise ValueError('model-access snapshot issuer is invalid')
    if (not isinstance(model_id, str) or not re.fullmatch(r'migration/chat-[0-9a-f]{24}', model_id)
            or not isinstance(owner_subject, str) or not MODEL_ACCESS_SUBJECT.fullmatch(owner_subject.lower())):
        raise ValueError('invalid candidate model or immutable owner subject')
    subjects, tokens = permissions.get('subjects'), permissions.get('tokens')
    if (not isinstance(subjects, dict) or not isinstance(tokens, dict)
            or len(subjects) > 10000 or len(tokens) > 10000):
        raise ValueError('model-access snapshot inventory is invalid')

    def tenant_models(tenant, record):
        if (not isinstance(tenant, str) or not MODEL_ACCESS_TENANT.fullmatch(tenant)
                or not isinstance(record, dict) or set(record) != {'models'}
                or not _valid_model_scope(record.get('models'))):
            raise ValueError('model-access snapshot contains an invalid subject grant')
        return set(record['models'])

    subject_scopes = {tenant: tenant_models(tenant, record) for tenant, record in subjects.items()}
    for digest, record in tokens.items():
        if (not isinstance(digest, str) or not MODEL_ACCESS_DIGEST.fullmatch(digest)
                or not isinstance(record, dict) or set(record) != {'tenant', 'models'}
                or record.get('tenant') not in subject_scopes or not _valid_model_scope(record.get('models'))
                or not set(record['models']) <= subject_scopes[record['tenant']]):
            raise ValueError('model-access snapshot contains an invalid token grant')

    owner_tenant = hashlib.sha256(f"{issuer}\0{owner_subject.lower()}".encode()).hexdigest()[:24]
    if owner_tenant not in subject_scopes or model_id not in subject_scopes[owner_tenant]:
        raise ValueError('candidate is not granted to the requested owner')
    scoped_tenants = {tenant for tenant, models in subject_scopes.items() if model_id in models}
    if scoped_tenants != {owner_tenant}:
        raise ValueError('candidate grant is not unique to the requested owner')
    owner_tokens = {digest for digest, record in tokens.items()
                    if record['tenant'] == owner_tenant and model_id in record['models']}
    other_tokens = {digest for digest, record in tokens.items()
                    if record['tenant'] != owner_tenant and model_id in record['models']}
    if not owner_tokens or other_tokens:
        raise ValueError('candidate token grant is missing or shared with another owner')
    return owner_tenant


def owner_scoped_model_expression(model_id):
    """Return the exact Agentgateway CEL rule for an extAuthZ-scoped model."""
    if not isinstance(model_id, str) or not re.fullmatch(r'migration/chat-[0-9a-f]{24}', model_id):
        raise ValueError('invalid owner-scoped chat candidate ID')
    return 'has(extauthz.models) && ' + json.dumps(model_id) + ' in extauthz.models.split(",")'


def extauthz_models_allow(models, model_id):
    """Mirror exact comma-separated ``extauthz.models`` membership for tests/callers."""
    if not isinstance(models, str) or not isinstance(model_id, str):
        return False
    return model_id in models.split(',')


def _transition(active, config, profile, catalog, pins, budgets, now):
    applied, ready = validate_bundle(active, profile, catalog, pins, budgets, now)
    desired = plan(config, profile['instances'], catalog)
    old = [item for item in applied['inference'] if item['role'] == 'chat' and item.get('default') is True]
    new = [item for item in desired['inference'] if item['role'] == 'chat' and item.get('default') is True]
    if (len(old) != 1 or len(new) != 1 or old[0]['id'] == new[0]['id']
            or old[0]['instance'] != new[0]['instance']):
        raise ValueError('chat candidate requires one same-instance default replacement')
    previous_others = [item for item in applied['inference'] if item is not old[0]]
    desired_others = [item for item in desired['inference'] if item is not new[0]]
    if previous_others != desired_others:
        raise ValueError('chat candidate cannot change other inference instances')
    old_ready = [item for item in ready if item['instance'] == old[0]['instance']]
    if len(old_ready) != 1:
        raise ValueError('active chat readiness is ambiguous')
    return applied, desired, old[0], new[0], old_ready[0]


def validate_candidate(snapshot, active, config, profile, catalog, pins, budgets, now=None, *, stack='ai-stand'):
    now = int(time.time()) if now is None else now
    fields = {'version', 'generatedAt', 'expiresAt', 'activeGeneration', 'desiredGeneration',
              'temporaryModelId', 'source', 'candidate'}
    if (type(now) is not int or not isinstance(snapshot, dict) or set(snapshot) != fields
            or type(snapshot.get('version')) is not int or snapshot['version'] != 1
            or type(snapshot.get('generatedAt')) is not int or type(snapshot.get('expiresAt')) is not int
            or snapshot['generatedAt'] > now + 10 or snapshot['expiresAt'] <= now
            or not 0 < snapshot['expiresAt'] - snapshot['generatedAt'] <= 60):
        raise ValueError('invalid or expired chat candidate lease')
    applied, desired, old, new, source = _transition(active, config, profile, catalog, pins, budgets, now)
    if (snapshot['activeGeneration'] != applied['generation'] or snapshot['desiredGeneration'] != desired['generation']
            or snapshot['expiresAt'] > active['ready']['expiresAt']
            or snapshot['source'] != {key: value for key, value in source.items() if key not in {'role', 'service'}}):
        raise ValueError('chat candidate source or generation differs')
    candidate = snapshot['candidate']
    temporary_ready = {'version': 1, 'generation': desired['generation'], 'generatedAt': snapshot['generatedAt'],
                       'expiresAt': snapshot['expiresAt'], 'models': [candidate]}
    validated = validate_ready(temporary_ready, profile, desired['generation'], now)
    entry = validated[0]
    policy = profile['instances'][new['instance']]
    image = pins['instances'].get(new['instance'])
    generation = instance_generation(new, policy, image, budgets['instances'].get(new['instance']))
    temporary_id = 'migration/chat-' + generation[:24]
    if (entry['role'] != 'chat' or entry['instance'] != new['instance'] or entry['id'] != new['id']
            or entry['upstreamId'] != new['artifact'] or entry['contextWindow'] != new['context']
            or entry['maxTokens'] != min(32768, max(1, new['context'] // 4)) or entry['reasoning'] is not False
            or entry['imageId'] != image or entry['instanceGeneration'] != generation
            or entry['routeService'] != policy['service'] + '-' + generation[:12]
            or entry['routeService'] == source['routeService'] or entry['serviceId'] == source['serviceId']
            or entry['taskId'] == source['taskId'] or snapshot['temporaryModelId'] != temporary_id):
        raise ValueError('chat candidate does not match protected runtime configuration')
    # A valid-looking lease is not an attestation. Rebind both records to the
    # currently running Swarm tasks before allowing even a deny-all route to
    # be rendered. This rejects stale or substituted service/task IDs.
    if not isinstance(stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack):
        raise ValueError('invalid model stack')
    requests = [current_request(model, profile, pins, stack, budgets) for model in (old, new)]
    for request, proof in zip(requests, (snapshot['source'], candidate)):
        if any(request.get(key) != proof.get(key) for key in
               ('instance', 'instanceGeneration', 'routeService', 'id', 'upstreamId', 'contextWindow',
                'maxTokens', 'serviceId', 'taskId', 'imageId')):
            raise ValueError('chat candidate task binding changed')
        assert_current_task(request)
    expected_state = str(PurePosixPath(policy['dataRoot']) / 'generations' / generation / 'state')
    if requests[1].get('requireNoNewPrivileges') is not True or requests[1].get('stateRoot') != expected_state:
        raise ValueError('chat candidate does not have an isolated generation state')
    return dict(candidate)


def collect_candidate(active, config, profile, catalog, pins, budgets, stack):
    """Re-probe both exact Swarm tasks and return an in-memory candidate lease."""
    if not isinstance(stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack):
        raise ValueError('invalid model stack')
    start = time.monotonic()
    now = int(time.time())
    applied, desired, old, new, source = _transition(active, config, profile, catalog, pins, budgets, now)
    requests = [current_request(model, profile, pins, stack, budgets) for model in (old, new)]
    target = requests[1]
    expected_state = str(PurePosixPath(profile['instances'][new['instance']]['dataRoot']) /
                         'generations' / target['instanceGeneration'] / 'state')
    if target.get('requireNoNewPrivileges') is not True or target.get('stateRoot') != expected_state:
        raise ValueError('chat candidate does not have an isolated generation state')
    proofs = []
    for request in requests:
        remaining = int(60 - (time.monotonic() - start))
        if remaining < 10:
            raise ValueError('chat candidate attestation exceeded its window')
        proofs.append(run_probe(request, pins['probeImageId'], timeout=remaining))
    for request in requests:
        assert_current_task(request)
    if time.monotonic() - start > 60:
        raise ValueError('chat candidate attestation exceeded its window')
    now = int(time.time())
    expiry = min(now + 60, active['ready']['expiresAt'])
    snapshot = {'version': 1, 'generatedAt': now, 'expiresAt': expiry,
                'activeGeneration': applied['generation'], 'desiredGeneration': desired['generation'],
                'temporaryModelId': 'migration/chat-' + target['instanceGeneration'][:24],
                'source': proofs[0], 'candidate': proofs[1]}
    validate_candidate(snapshot, active, config, profile, catalog, pins, budgets, now, stack=stack)
    return snapshot


def refresh_candidate(snapshot, active, config, profile, catalog, pins, budgets, stack):
    """Re-attest an unexpired candidate without changing its task identity."""
    validate_candidate(snapshot, active, config, profile, catalog, pins, budgets, stack=stack)
    refreshed = collect_candidate(active, config, profile, catalog, pins, budgets, stack)
    stable = {'version', 'activeGeneration', 'desiredGeneration', 'temporaryModelId', 'source', 'candidate'}
    if any(snapshot[key] != refreshed[key] for key in stable):
        raise ValueError('chat candidate task or configuration changed during refresh')
    return refreshed


def render_denied_route(snapshot, active, config, profile, catalog, pins, budgets,
                        existing_model_ids, existing_provider_names, now=None, *, stack='ai-stand'):
    """Render separate deny-all YAML fragments; callers must not replace active routes."""
    candidate = validate_candidate(snapshot, active, config, profile, catalog, pins, budgets, now, stack=stack)
    if (not isinstance(existing_model_ids, set) or not isinstance(existing_provider_names, set)
            or any(not isinstance(value, str) for value in existing_model_ids | existing_provider_names)):
        raise ValueError('existing route identifiers must be explicitly supplied')
    identifier = snapshot['temporaryModelId']
    provider = 'local-chat-candidate-' + candidate['instanceGeneration'][:12]
    active_plan = plan(active['applied'], profile['instances'], catalog)
    desired_plan = plan(config, profile['instances'], catalog)
    protected_ids = {item['id'] for item in active_plan['inference'] + desired_plan['inference']}
    protected_providers = {'local-' + item['instance'] for item in active_plan['inference'] + desired_plan['inference']}
    if (identifier in existing_model_ids | protected_ids
            or provider in existing_provider_names | protected_providers):
        raise ValueError('temporary chat route conflicts with an existing route')
    q = lambda value: json.dumps(value, ensure_ascii=True)
    provider_yaml = '\n'.join([f'    - name: {q(provider)}', '      provider:', '        custom:',
                                '          formats:', '            - type: completions', '      params:',
                                f'        baseUrl: {q("http://" + candidate["routeService"] + ":1234/v1")}',
                                f'        model: {q(candidate["upstreamId"])}', '        apiKey: local'])
    model_yaml = '\n'.join([f'    - name: {q(identifier)}', '      provider:', f'        reference: {q(provider)}',
                             '      authorization:', '        rules:', '          - allow: "false"'])
    return {'providerYaml': provider_yaml, 'modelYaml': model_yaml}


def owner_scoped_route_preview(snapshot, active, config, profile, catalog, pins, budgets,
                               permissions, owner_subject, existing_model_ids, existing_provider_names,
                               now=None, *, stack='ai-stand'):
    """Return a non-mutating render input only when one owner holds the candidate grant.

    The caller must pass the current root-owned v2 permissions snapshot. The
    result contains no authorization bypass or secret; render-profile emits an
    extAuthZ-only rule. This helper is intentionally not connected to the
    production renderer entry point yet.
    """
    now = int(time.time()) if now is None else now
    candidate = validate_candidate(snapshot, active, config, profile, catalog, pins,
                                   budgets, now, stack=stack)
    owner_tenant = validate_owner_candidate_grant(
        permissions, snapshot['temporaryModelId'], owner_subject, now)
    if (not isinstance(existing_model_ids, set) or not isinstance(existing_provider_names, set)
            or any(not isinstance(value, str) for value in existing_model_ids | existing_provider_names)):
        raise ValueError('existing route identifiers must be explicitly supplied')
    active_plan = plan(active['applied'], profile['instances'], catalog)
    desired_plan = plan(config, profile['instances'], catalog)
    protected_ids = {item['id'] for item in active_plan['inference'] + desired_plan['inference']}
    protected_providers = {'local-' + item['instance'] for item in active_plan['inference'] + desired_plan['inference']}
    provider = 'local-chat-candidate-' + candidate['instanceGeneration'][:12]
    identifier = snapshot['temporaryModelId']
    if (identifier in existing_model_ids | protected_ids
            or provider in existing_provider_names | protected_providers):
        raise ValueError('temporary chat route conflicts with an existing route')
    return {'ownerTenantId': owner_tenant, 'candidate': dict(candidate)}
