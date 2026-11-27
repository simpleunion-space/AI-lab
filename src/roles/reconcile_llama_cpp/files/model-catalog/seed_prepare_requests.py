#!/usr/bin/env python3
"""Prepare node-local SHA attestation requests from current Swarm services.

Requests are not evidence and do not validate a model file. They must be sent
protected to the target node and processed by seed_node_evidence.py. No Swarm
resource is created or changed by this command.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True

from desired import read_protected_json
from node_identity import node_matches_profile
from probe_job import assert_current_task, docker, inspect_one
from probe_task import validate_request
from seed_node_evidence import canonical, environment, protected_bytes, receipt_fields, write_new
from selection import one_artifact


def collect(profile,receipt,catalog,stack):
    if (not isinstance(profile,dict) or profile.get('version') != 1
            or not isinstance(profile.get('instances'),dict) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}',stack)):
        raise ValueError('invalid installation profile or stack')
    names=set(docker(['service','ls','--format','{{.Name}}']).stdout.decode('utf-8').splitlines())
    requests=[]
    for instance,policy in sorted(profile['instances'].items()):
        if not isinstance(policy,dict):
            raise ValueError('invalid instance policy')
        service_name=stack+'_'+str(policy.get('service',''))
        if service_name not in names:
            continue
        service=inspect_one('service',service_name);spec=service.get('Spec') or {}
        if ((spec.get('Labels') or {}).get('com.docker.stack.namespace') != stack
                or spec.get('Name') != service_name
                or (spec.get('Mode') or {}).get('Replicated',{}).get('Replicas') != 1):
            raise ValueError('unrecognized model service')
        ids=docker(['service','ps','--no-trunc','--quiet','--filter','desired-state=running',service['ID']]).stdout.decode('ascii').split()
        if len(ids) != 1:
            raise ValueError('model service has no single desired task')
        task=inspect_one('task',ids[0]);status=task.get('Status') or {}
        container=(status.get('ContainerStatus') or {}).get('ContainerID')
        if (task.get('ServiceID') != service['ID'] or task.get('DesiredState') != 'running'
                or status.get('State') != 'running'):
            raise ValueError('model task is not running')
        node=inspect_one('node',task['NodeID'])
        if not node_matches_profile(node, policy.get('node')):
            raise ValueError('model task is on the wrong node')
        env=environment(((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}).get('Env'))
        task_env=environment(((task.get('Spec') or {}).get('ContainerSpec') or {}).get('Env'))
        role=policy.get('role')
        if role not in {'chat','embedding'}:
            raise ValueError('invalid model role')
        prefix=role.upper()
        keys=['LLAMACPP_ROLE','LLAMACPP_MODEL_ID','LLAMACPP_MODEL_PATH','LLAMACPP_MODEL_SHA256',
              'LLAMACPP_REQUIRED_QUANT','LLAMACPP_CONTEXT_LENGTH','LLAMACPP_PARALLEL',
              'LLAMACPP_BATCH_SIZE','LLAMACPP_MODEL_CATALOG_FINGERPRINT']
        if any(env.get(key) != task_env.get(key) for key in keys):
            raise ValueError('model service and task configuration differ')
        if (env.get('LLAMACPP_ROLE') != role or env.get('LLAMACPP_MODEL_CATALOG_FINGERPRINT') != receipt['MODEL_FINGERPRINT']
                or env.get('LLAMACPP_CONTEXT_LENGTH') != receipt[prefix+'_CONTEXT_LENGTH']):
            raise ValueError('live model differs from active receipt')
        artifact=one_artifact(catalog,role,env['LLAMACPP_MODEL_ID'],env['LLAMACPP_REQUIRED_QUANT'])
        if artifact['path'] != env['LLAMACPP_MODEL_PATH'] or artifact['sha256'] != env['LLAMACPP_MODEL_SHA256']:
            raise ValueError('live model differs from pinned catalog')
        binding={'receiptGeneration':receipt['MODEL_FINGERPRINT'],'instance':instance,'serviceId':service['ID'],
                 'taskId':task['ID'],'imageId':receipt[prefix+'_IMAGE_ID'],'modelSha256':artifact['sha256']}
        request={'version':1,'instance':instance,'instanceGeneration':hashlib.sha256(canonical(binding)).hexdigest(),
                 'routeService':policy['service'],'serviceId':service['ID'],'taskId':task['ID'],
                 'nodeId':task['NodeID'],'containerId':container,'imageId':receipt[prefix+'_IMAGE_ID'],
                 'id':env['LLAMACPP_MODEL_ID'],'upstreamId':env['LLAMACPP_MODEL_ID'],
                 'modelPath':artifact['path'],'modelSha256':artifact['sha256'],'quantization':artifact['quantization'],
                 'role':role,'contextWindow':int(env['LLAMACPP_CONTEXT_LENGTH']),
                 'maxTokens':int(receipt['OPENCLAW_MAX_TOKENS']) if role == 'chat' else 1,
                 'parallel':int(env['LLAMACPP_PARALLEL']),'batchSize':int(env['LLAMACPP_BATCH_SIZE']),
                 'requireNoNewPrivileges':False,
                 'dataRoot':policy['dataRoot']}
        validate_request(request);assert_current_task(request)
        requests.append(request)
    if len(requests)!=2 or {r['role'] for r in requests} != {'chat','embedding'}:
        raise ValueError('initial migration requires exactly one running chat and one embedding instance')
    for request in requests:
        assert_current_task(request)
    return requests


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',required=True,type=Path);parser.add_argument('--receipt',required=True,type=Path)
    parser.add_argument('--catalog',type=Path,default=Path(__file__).with_name('catalog.lock.json'))
    parser.add_argument('--stack',required=True);parser.add_argument('--output-dir',required=True,type=Path)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan',action='store_true');mode.add_argument('--write',action='store_true')
    parser.add_argument('--plan-hash')
    args=parser.parse_args()
    try:
        receipt_raw=protected_bytes(args.receipt)
        receipt=receipt_fields(receipt_raw)
        profile=read_protected_json(args.profile)
        catalog=json.loads(args.catalog.read_bytes())
        requests=collect(profile,receipt,catalog,args.stack)
        plan_hash=hashlib.sha256(canonical({'receiptSha256':hashlib.sha256(receipt_raw).hexdigest(),
                                            'requests':requests})).hexdigest()
        if args.write:
            if args.plan_hash != plan_hash:
                raise ValueError('live model tasks differ from approved request plan')
            if protected_bytes(args.receipt) != receipt_raw:
                raise ValueError('active model receipt changed')
            for request in requests:
                assert_current_task(request)
            for request in requests:
                write_new(args.output_dir/(request['instance']+'.request.json'),request)
        print(json.dumps({'status':'written' if args.write else 'planned','planHash':plan_hash,
                          'instances':[r['instance'] for r in requests]},sort_keys=True))
    except Exception as error:
        print('model request preparation failed: '+type(error).__name__,file=__import__('sys').stderr)
        raise SystemExit(1) from None
if __name__=='__main__':
    main()
