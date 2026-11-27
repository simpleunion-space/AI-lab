#!/usr/bin/env python3
"""Restrictively refresh existing model permissions; deliberately not scheduled.

The proof harness invokes these functions explicitly. Production enablement
requires native concurrent reconcile/renewal, user revocation and local-model
readiness smoke. No expired snapshot is ever revived.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

import reconcile as r

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'components' / 'agentgateway' / 'model-access-authorizer'))
import server as authorizer


def read_snapshot(path: Path) -> tuple[bytes, dict]:
    parent=path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=0 or parent.st_mode & 0o022:
        raise r.fail('unsafe model-access directory')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o022 or info.st_size>1024*1024:
            raise r.fail('unsafe model-access snapshot')
        raw=stream.read(1024*1024+1)
    authorizer.SNAPSHOT=path
    parsed=authorizer.Authorizer._read_permissions()
    if path.read_bytes()!=raw or parsed.get('version')!=2:
        raise r.fail('model-access snapshot changed or has legacy schema')
    return raw,parsed


def owner_digest(root: Path, tid: str, fingerprint: str) -> str:
    if not re.fullmatch(r'[0-9a-f]{24}',tid) or not re.fullmatch(r'[0-9a-f]{16}',fingerprint):
        raise r.fail('invalid owner token binding')
    parent=root.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=0 or parent.st_mode & 0o077:
        raise r.fail('unsafe owner token directory')
    fd=os.open(root/(tid+'.token'),os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600
                or info.st_nlink!=1 or info.st_size>1024):
            raise r.fail('unsafe owner token')
        token=stream.read().decode('ascii').strip()
    if not re.fullmatch(r'ai-oc-model-[A-Za-z0-9_-]{43}',token):raise r.fail('invalid owner token')
    digest=hashlib.sha256(token.encode('ascii')).hexdigest()
    if digest[:16]!=fingerprint:raise r.fail('owner token differs from protected manifest')
    return digest


def cas_snapshot(path: Path, expected: bytes, value: dict, local_expires: int | None, guard=None) -> bool:
    lock_fd=os.open(path.with_name(path.name+'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(lock_fd,'r+b') as lock:
        info=os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o077:
            raise r.fail('unsafe model-access lock')
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
        if path.read_bytes()!=expected:return False
        # Check expiry under the writer lock; no snapshot or secondary model
        # lease that elapsed while waiting may be resurrected.
        read_snapshot(path)
        if guard is not None and not guard():return False
        now=int(time.time())
        expiry=min(now+120,local_expires) if local_expires is not None else now+120
        if expiry<=now:raise r.fail('local model lease expired')
        value['generatedAt']=now;value['expiresAt']=expiry
        r.atomic_write(path,(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode('ascii'),mode=0o644,parent_mode=0o755)
        return True


def check_refresh_fence(manifest_path: Path, settings: dict, nonce: str, transaction_id: str) -> None:
    fence = r.read_owner_write_fence(manifest_path)
    route = r.absolute_path(settings['storage']['routeMap'], 'storage.routeMap')
    route_fence = r.read_embedding_transition_fence(route)
    route_raw = route.with_name(route.name + '.embedding-transition-fence.json').read_bytes()
    if (not isinstance(fence, dict) or fence.get('purpose') != 'embedding-transition'
            or fence.get('nonce') != nonce or fence.get('transactionId') != transaction_id
            or type(fence.get('expiresAt')) is not int or fence['expiresAt'] <= int(time.time())
            or not isinstance(route_fence, dict) or route_fence.get('transactionId') != transaction_id
            or hashlib.sha256(route_raw).hexdigest() != fence.get('routeFenceSha')):
        raise r.fail('embedding permission refresh fence differs')


def check_refresh_relay(settings: dict, ready_path: Path, profile_path: Path) -> None:
    if not isinstance(ready_path, Path) or not isinstance(profile_path, Path):
        raise r.fail('embedding permission refresh relay paths are invalid')
    cache_root = Path(settings['storage']['dataRoot']).parent / 'ai-stand-data/openclaw-tenants/model-catalog/authoritative-cache'
    if (ready_path.name != 'ready.json' or profile_path.name != 'instances.json'
            or ready_path.parent != profile_path.parent or ready_path.parent.parent != cache_root
            or not re.fullmatch(r'[a-f0-9]{64}', ready_path.parent.name)
            or any(p.is_symlink() for p in (ready_path, profile_path, ready_path.parent, *ready_path.parent.parents))):
        raise r.fail('embedding permission refresh relay paths are not protected')
    marker = r.read_local_ready_json(ready_path.parent / 'relay-cache.json')
    now = int(time.time())
    if (not isinstance(marker, dict) or set(marker) != {'version', 'authority', 'stateHash', 'generatedAt', 'expiresAt'}
            or marker.get('version') != 1 or marker.get('authority') != 'signed-model-ready-relay-read-only-cache'
            or marker.get('stateHash') != ready_path.parent.name
            or type(marker.get('generatedAt')) is not int or marker['generatedAt'] > now + 10
            or type(marker.get('expiresAt')) is not int or marker['expiresAt'] <= now
            or not 0 < marker['expiresAt'] - marker['generatedAt'] <= 45):
        raise r.fail('embedding permission refresh relay is expired or invalid')


def refresh(config: Path, *, permit_nonce: str | None = None, transaction_id: str | None = None,
            ready_path: Path | None = None, profile_path: Path | None = None,
            expected_owner_ids: tuple[str, ...] | None = None) -> bool:
    if ((permit_nonce is None) != (transaction_id is None)
            or (permit_nonce is not None and (not re.fullmatch(r'[a-f0-9]{24}', permit_nonce)
                or not isinstance(transaction_id, str) or not re.fullmatch(r'[a-f0-9]{24}', transaction_id)))):
        raise r.fail('embedding permission refresh permit is invalid')
    if permit_nonce is None:
        if expected_owner_ids is not None:
            raise r.fail('embedding owner inventory requires a transition permit')
    elif (not isinstance(expected_owner_ids, tuple) or not expected_owner_ids
          or any(not isinstance(owner, str) or not re.fullmatch(r'[a-f0-9]{24}', owner)
                 for owner in expected_owner_ids)
          or tuple(sorted(set(expected_owner_ids))) != expected_owner_ids):
        raise r.fail('embedding permission refresh owner inventory is invalid')
    settings=r.read_config(config)
    if (ready_path is None) != (profile_path is None):
        raise r.fail('embedding permission refresh needs both relay paths')
    if ready_path is not None:
        if permit_nonce is None:
            raise r.fail('embedding permission refresh relay paths are invalid')
        check_refresh_relay(settings, ready_path, profile_path)
    path=r.absolute_path(settings['storage']['modelAccessSnapshot'],'storage.modelAccessSnapshot')
    manifest_path=r.absolute_path(settings['storage']['manifest'],'storage.manifest')
    started=int(time.time());raw,old=read_snapshot(path)
    if permit_nonce is not None:
        allowed_owners = set(expected_owner_ids)
        if (not isinstance(old.get('subjects'), dict) or not isinstance(old.get('tokens'), dict)
                or set(old['subjects']) - allowed_owners
                or any(not isinstance(record, dict) or record.get('tenant') not in allowed_owners
                       for record in old['tokens'].values())):
            raise r.fail('embedding permission refresh has unrelated owners')
    auth=r.Authentik(settings);group,users=auth.group_members(settings.get('group','ai-users'))
    attrs=auth.service_account_attributes('ai-stand')
    manifest=r.previous_manifest(manifest_path)
    if (old.get('issuer')!=settings['issuer'] or manifest.get('issuer')!=settings['issuer']
            or str(manifest.get('aiUsersGroupPk'))!=str(group)
            or old.get('jwtIssuer')!=settings['authentik']['address'].rstrip('/')+'/application/o/ai-stand-llm/'):
        raise r.fail('model-access snapshot identity binding mismatch')
    settings,_features,_agents,_block,_restricted=r.resolved_openclaw_settings(settings,attrs,manifest,group)
    providers=r.read_model_catalog(settings)
    if ready_path is None:
        secondary,_metadata,local_expires=r.ready_secondary_models(settings['gateway']['chatModelId'])
    else:
        secondary,_metadata,local_expires=r.ready_secondary_models(
            settings['gateway']['chatModelId'], ready_path=ready_path, profile_path=profile_path)
    if set(providers)&set(secondary):raise r.fail('model catalog conflict')
    providers=sorted([*providers,*secondary])
    policy,restricted=r.resolved_model_policy(attrs,settings,providers,manifest,group)
    memberships=r.model_policy_memberships(auth,policy,users)
    local=settings['gateway']['chatModelId']; embedding=settings['gateway']['embeddingModelId']
    allowed_available=set(providers)|{local,embedding}
    token_root=r.absolute_path(settings['storage']['modelAccessKeysRoot'],'storage.modelAccessKeysRoot')
    subjects={};tokens={};secondary_used=False;token_bindings={}
    for subject_key,user in users.items():
        subject=str(user['uuid']).lower();uid=str(user['uid']).lower();tid=r.identity_hash(settings['issuer'],subject)
        previous=manifest['tenants'].get(tid,{})
        old_subject=old['subjects'].get(tid)
        if (not isinstance(previous,dict) or previous.get('subject','').lower()!=subject
                or previous.get('authentikUid','').lower()!=uid or not isinstance(old_subject,dict)
                or not r.tenant_has_default_model(policy,user,memberships[subject_key],local)):
            continue
        selected_refs,selected,_state=r.user_models(user,providers,local)
        old_selection=previous.get('allowedModels',[])
        if not isinstance(old_selection,list) or 'local-qwen' not in old_selection:continue
        selected=set(selected)&set(old_selection)
        if policy is None:
            current_jwt={local,*selected}
        else:
            current_jwt=r.effective_models(policy,subject,True,memberships[subject_key])
            if restricted or _restricted:current_jwt &= {local,*selected}
        current_jwt.add(embedding)
        jwt_models=set(old_subject['models'])&current_jwt&allowed_available
        if local not in jwt_models:continue
        subjects[tid]={'models':sorted(jwt_models)}
        secondary_used |= bool(set(secondary)&jwt_models)
        fingerprint=previous.get('modelAccessKeyFingerprint','')
        try:digest=owner_digest(token_root,tid,fingerprint)
        except (OSError,ValueError,r.ReconcileError):continue
        old_token=old['tokens'].get(digest)
        if not isinstance(old_token,dict) or old_token.get('tenant')!=tid:continue
        gateway_models={local,embedding,*selected}
        allowed=set(old_token['models'])&jwt_models&gateway_models
        if local in allowed:
            tokens[digest]={'tenant':tid,'models':sorted(allowed)}
            token_bindings[tid]=(fingerprint,digest)
            secondary_used |= bool(set(secondary)&allowed)
    if int(time.time())>=started+30:raise r.fail('model-access refresh inventory timed out')
    updated={'version':2,'issuer':old['issuer'],'jwtIssuer':old['jwtIssuer'],
             'generatedAt':0,'expiresAt':0,'tokens':tokens,'subjects':subjects}
    def owner_keys_unchanged() -> bool:
        try:
            return (r.previous_manifest(manifest_path) == manifest
                    and all(owner_digest(token_root,tid,fingerprint)==digest
                            for tid,(fingerprint,digest) in token_bindings.items()))
        except (OSError,ValueError,r.ReconcileError):
            return False
    with r.owner_write_lock(manifest_path, permit_nonce=permit_nonce):
        if permit_nonce is not None:
            check_refresh_fence(manifest_path, settings, permit_nonce, transaction_id)
            # Refresh may only keep or revoke existing grants. Recheck the
            # identity and policy inventory after taking the owner lock.
            fresh_group, fresh_users = auth.group_members(settings.get('group','ai-users'))
            if (fresh_group != group or fresh_users != users
                    or auth.service_account_attributes('ai-stand') != attrs
                    or r.model_policy_memberships(auth, policy, fresh_users) != memberships):
                raise r.fail('embedding permission refresh inventory changed')
        return cas_snapshot(path,raw,updated,local_expires if secondary_used else None,owner_keys_unchanged)
