#!/usr/bin/env python3
"""Bind external test-user/test-admin SSO checks to a fenced Gateway task."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import stat
import sys
import time
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from runtime import swarm as deploy
from components.agentgateway import config_transaction as tx


def snapshot(profile: dict) -> dict:
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        raise tx.GatewayTransactionError('root required')
    api=deploy.DockerEngineAPI('unix:///var/run/docker.sock')
    deploy._validate_agentgateway_scope_host(api,profile)
    root=Path(profile['storage']['root'])
    state=root/'readonly-mcp-data/reconciler'
    state_info=state.lstat()
    if state.is_symlink() or not stat.S_ISDIR(state_info.st_mode) or state_info.st_uid != 0 or state_info.st_gid != 0 or state_info.st_mode & 0o077:
        raise tx.GatewayTransactionError('gateway state directory unsafe')
    config=root/'agentgateway-data/server/config.yaml'
    journal=state/'gateway-oidc-journal.json'
    with tx._locks((Path('/run/lock/ai-stand-readonly-mcp.lock'),Path('/run/lock/ai-stand-apply.lock'))):
        value=tx._journal_read(journal)
        if value.get('state') != 'candidate-ready' or value.get('configPath') != str(config):
            raise tx.GatewayTransactionError('gateway candidate unavailable')
        lock=value.get('operationLock')
        if not isinstance(lock,dict):raise tx.GatewayTransactionError('gateway lock unavailable')
        current=deploy._inspect_optional_config(api,deploy.OPERATION_LOCK_CONFIG)
        deploy._validate_operation_lock_config(current,lock['configId'],'deploy',lock['nonce'])
        gateway=tx._service(api,value['serviceName'])
        if gateway['ID'] != value['serviceId'] or gateway['Spec'] != value['newSpec']:
            raise tx.GatewayTransactionError('gateway candidate changed')
        raw,meta=tx._safe_regular(config)
        if (tx.digest(raw) != value['newSha256'] or stat.S_IMODE(meta.st_mode) != value['mode']
                or meta.st_uid != value['uid'] or meta.st_gid != value['gid']):
            raise tx.GatewayTransactionError('gateway candidate config changed')
        writer=value.get('writer') or {}
        service=api.inspect_service((writer.get('oldSpec') or {}).get('Name',''))
        if not isinstance(service,dict) or service.get('ID') != writer.get('serviceId') or service.get('Spec') != writer.get('quiescedSpec'):
            raise tx.GatewayTransactionError('gateway writer not quiesced')
        filters=quote(json.dumps({'service':[gateway['ID']]},separators=(',',':')))
        tasks=api.request('GET','/tasks?filters='+filters)
        terminal={'complete','shutdown','failed','rejected','remove','orphaned'}
        if not isinstance(tasks,list) or any(not isinstance(t,dict) for t in tasks):
            raise tx.GatewayTransactionError('gateway task inventory invalid')
        writer_filter=quote(json.dumps({'service':[writer['serviceId']]},separators=(',',':')))
        writer_tasks=api.request('GET','/tasks?filters='+writer_filter)
        if (not isinstance(writer_tasks,list) or any(not isinstance(t,dict) for t in writer_tasks)
                or any((t.get('Status') or {}).get('State') not in terminal for t in writer_tasks)):
            raise tx.GatewayTransactionError('gateway writer task still active')
        active=[t for t in tasks if (t.get('Status') or {}).get('State') not in terminal]
        if len(active)!=1 or (active[0].get('Status') or {}).get('State') != 'running':
            raise tx.GatewayTransactionError('gateway task unavailable')
        task=active[0]
        if ((task.get('Spec') or {}).get('ForceUpdate',0) != gateway['Spec']['TaskTemplate'].get('ForceUpdate',0)
                or not isinstance(task.get('ID'),str) or not (task.get('Status') or {}).get('ContainerStatus',{}).get('ContainerID')):
            raise tx.GatewayTransactionError('gateway task identity invalid')
        return tx.candidate_sso_binding(value,task['ID'])


def main() -> int:
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=('snapshot','record'))
    parser.add_argument('--installation',required=True)
    args=parser.parse_args()
    try:
        profile=deploy.read_profile(ROOT / "deployment.json")
        if profile.get('installation') != args.installation:raise ValueError('installation mismatch')
        before=snapshot(profile)
        if args.action == 'snapshot':
            print(json.dumps(before,sort_keys=True,separators=(',',':')))
        else:
            request=json.load(sys.stdin)
            if (not isinstance(request,dict) or set(request)!={'binding','checks'} or request['binding']!=before
                    or request['checks']!={'test-admin':'PASS','test-user':'PASS'}):
                raise ValueError('SSO evidence mismatch')
            state=Path(profile['storage']['root'])/'readonly-mcp-data/reconciler'
            # Recheck before atomic write. Commit verifies the binding again;
            # no browser cookies, tokens or passwords cross this boundary.
            after=snapshot(profile)
            if after!=before:raise ValueError('gateway changed during SSO')
            receipt={'binding':before,'checks':request['checks'],'createdAt':int(time.time())}
            tx._atomic_bytes(state/'gateway-oidc-sso-receipt.json',json.dumps(receipt,sort_keys=True,separators=(',',':')).encode(),0o600,0,0)
            print('gateway_sso_receipt=recorded')
        return 0
    except Exception:
        print('gateway_sso_receipt=failed',file=sys.stderr)
        return 1


if __name__=='__main__':raise SystemExit(main())
