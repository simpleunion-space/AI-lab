#!/usr/bin/env python3
"""Read-only reconstruction of an Authentik service seed from verified live state.

Run on the Swarm manager only after collecting protected node-local evidence.
This command never patches Authentik or updates services. The root-only seed
and inventory are created only after an explicitly repeated matching plan.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'reconciles/llama-cpp/model-catalog'))
sys.path.insert(0, str(ROOT / 'reconciles/openwebui/openwebui-scripts'))
from desired import plan as desired_plan, read_protected_json
from probe_job import assert_current_task, docker, inspect_one
from probe_task import validate_request
from seed_node_evidence import protected_bytes, receipt_fields, write_new
from node_identity import node_matches_profile
from seed_acl_audit import grants_from_snapshot, parse_snapshot
from components.authentik.attributes import resolve_block
from migrate_authentik_attributes import Authentik, load_config


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def current_task(service):
    ids = docker(['service', 'ps', '--no-trunc', '--quiet', '--filter', 'desired-state=running', service['ID']]).stdout.decode('ascii').split()
    if len(ids) != 1:
        raise ValueError('service must have exactly one desired task')
    task = inspect_one('task', ids[0])
    status = task.get('Status') or {}
    container = (status.get('ContainerStatus') or {}).get('ContainerID')
    if (task.get('ServiceID') != service['ID'] or task.get('DesiredState') != 'running'
            or status.get('State') != 'running' or not re.fullmatch(r'[a-f0-9]{64}', str(container))):
        raise ValueError('service task is not running')
    return {'serviceId': service['ID'], 'taskId': task['ID'], 'nodeId': task['NodeID'], 'containerId': container}


def model_records(paths, profile, receipt, receipt_hash, stack, catalog):
    records = []
    now = int(time.time())
    for path in paths:
        proof = read_protected_json(path)
        if (set(proof) != {'version','generatedAt','modelGeneration','receiptSha256','node','request','artifact','projector'}
                or proof['version'] != 1 or proof['modelGeneration'] != receipt['MODEL_FINGERPRINT']
                or proof['receiptSha256'] != receipt_hash or type(proof['generatedAt']) is not int
                or not now - 900 <= proof['generatedAt'] <= now + 5):
            raise ValueError('node model evidence is expired or bound to another receipt')
        request = validate_request(proof['request'])
        instance = profile['instances'].get(request['instance'])
        if (not isinstance(instance, dict) or instance.get('node') != proof['node']
                or instance.get('role') != request['role'] or instance.get('dataRoot') != request['dataRoot']
                or instance.get('service') != request['routeService']):
            raise ValueError('node model evidence differs from installation profile')
        role = request['role'].upper()
        if (receipt[role + '_IMAGE_ID'] != request['imageId']
                or int(receipt[role + '_CONTEXT_LENGTH']) != request['contextWindow']):
            raise ValueError('model evidence differs from active receipt')
        from selection import one_artifact
        artifact = one_artifact(catalog, request['role'], request['upstreamId'], request['quantization'])
        projector = one_artifact(catalog, 'chat', request['upstreamId'], kind='projector') if request['role'] == 'chat' else None
        if proof['artifact'] != artifact or proof['projector'] != projector:
            raise ValueError('node artifact evidence differs from locked catalog')
        service = inspect_one('service', request['serviceId'])
        spec = service.get('Spec') or {}
        if (spec.get('Name') != stack + '_' + instance['service']
                or (spec.get('Labels') or {}).get('com.docker.stack.namespace') != stack):
            raise ValueError('model service differs from installation profile')
        running = current_task(service)
        if any(running[k] != request[k] for k in ('serviceId','taskId','nodeId','containerId')):
            raise ValueError('model task changed since node-local SHA check')
        task = assert_current_task(request)
        from seed_node_evidence import environment
        expected = {'LLAMACPP_ROLE':request['role'],'LLAMACPP_MODEL_ID':request['upstreamId'],
                    'LLAMACPP_MODEL_PATH':request['modelPath'],'LLAMACPP_MODEL_SHA256':request['modelSha256'],
                    'LLAMACPP_REQUIRED_QUANT':request['quantization'],
                    'LLAMACPP_CONTEXT_LENGTH':str(request['contextWindow']),
                    'LLAMACPP_PARALLEL':str(request['parallel']),
                    'LLAMACPP_BATCH_SIZE':str(request['batchSize']),
                    'LLAMACPP_MODEL_CATALOG_FINGERPRINT':receipt['MODEL_FINGERPRINT']}
        for container_spec in (((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {}),
                               ((task.get('Spec') or {}).get('ContainerSpec') or {})):
            env = environment(container_spec.get('Env'))
            if any(env.get(key) != value for key,value in expected.items()):
                raise ValueError('model service specification changed since node-local evidence')
        node = inspect_one('node', request['nodeId'])
        if not node_matches_profile(node, proof['node']):
            raise ValueError('model task moved to another node')
        records.append(request)
    if len(records) != 2 or {r['role'] for r in records} != {'chat','embedding'}:
        raise ValueError('initial seed requires exactly one attested chat and embedding model')
    return records


def model_block(records, profile, catalog):
    downloads, inference = [], []
    for r in sorted(records, key=lambda x:x['instance']):
        downloads.append({'model':r['upstreamId'],'quantization':r['quantization'],'instance':r['instance']})
        inference.append({'id':r['id'],'artifact':r['upstreamId'],'instance':r['instance'],
                          'quantization':r['quantization'],'context':r['contextWindow'],
                          'parallel':r['parallel'],'batch_size':r['batchSize'],'default':True})
    block = {'version':1,'download':downloads,'inference':inference}
    desired_plan(block, profile['instances'], catalog)
    return block


def gateway_record(stack, config, records):
    gateway = config['gateway']
    chat = next(r for r in records if r['role'] == 'chat')
    embed = next(r for r in records if r['role'] == 'embedding')
    if (gateway['chatModelId'] != chat['upstreamId'] or gateway['embeddingModelId'] != embed['upstreamId']
            or gateway.get('chatContextLength') != chat['contextWindow']):
        raise ValueError('OpenClaw protected config differs from active models')
    names = docker(['service','ls','--quiet','--filter','label=ai-stand.openclaw-tenant']).stdout.decode('ascii').split()
    if not names:
        raise ValueError('no OpenClaw tenant gateway services found')
    result = []
    expected = {'OPENCLAW_CHAT_MODEL_ID':gateway['chatModelId'],
                'OPENCLAW_LANCEDB_EMBEDDING_MODEL':gateway['embeddingModelId'],
                'OPENCLAW_LANCEDB_ENABLED':'1' if gateway.get('lancedbEnabled',True) else '0',
                'OPENCLAW_READONLY_MCP_ENABLED':'1' if gateway.get('readonlyMcpEnabled',False) else '0',
                'OPENCLAW_CODER_MCP_ENABLED':'1' if gateway.get('coderMcpEnabled',False) else '0',
                'OPENCLAW_PROVIDER_TIMEOUT_SECONDS':str(gateway.get('providerTimeoutSeconds',86400))}
    from seed_node_evidence import environment
    for service_id in names:
        service = inspect_one('service',service_id)
        spec = service.get('Spec') or {}
        labels = spec.get('Labels') or {}
        if (not re.fullmatch(r'[a-f0-9]{24}', str(labels.get('ai-stand.openclaw-tenant', '')))
                or labels.get('com.docker.stack.namespace') != stack):
            raise ValueError('unrecognized tenant service')
        task = current_task(service)
        task_obj = inspect_one('task', task['taskId'])
        service_container = ((spec.get('TaskTemplate') or {}).get('ContainerSpec') or {})
        task_container = ((task_obj.get('Spec') or {}).get('ContainerSpec') or {})
        if (service_container.get('Image') != gateway['image']
                or task_container.get('Image') != gateway['image']):
            raise ValueError('OpenClaw image reference differs from protected config')
        node = inspect_one('node', task['nodeId'])
        if (node.get('Spec') or {}).get('Labels', {}).get(config['nodeLabel']) != 'true':
            raise ValueError('OpenClaw task is on an unexpected installation node')
        spec_env = environment(service_container.get('Env'))
        task_env = environment(task_container.get('Env'))
        if any(any(env.get(k) != v for k,v in expected.items()) for env in (spec_env,task_env)):
            raise ValueError('OpenClaw gateway service differs from protected config')
        result.append(task)
    return sorted(result,key=lambda x:x['serviceId'])


def native_acl_audit(stack, snapshot):
    service = inspect_one('service', stack + '_openwebui')
    task = current_task(service)
    local = docker(['info','--format','{{.Swarm.NodeID}}']).stdout.decode('ascii').strip()
    if task['nodeId'] != local:
        raise ValueError('native ACL audit must run on Open WebUI node')
    container = inspect_one('container', task['containerId'])
    labels = (container.get('Config') or {}).get('Labels') or {}
    image_id = container.get('Image')
    if ((container.get('State') or {}).get('Running') is not True
            or labels.get('com.docker.swarm.service.id') != task['serviceId']
            or labels.get('com.docker.swarm.task.id') != task['taskId']
            or not isinstance(image_id,str) or not re.fullmatch(r'sha256:[a-f0-9]{64}',image_id)):
        raise ValueError('Open WebUI container does not match the selected Swarm task')
    module = (ROOT/'reconciles/openwebui/openwebui-scripts/model_access.py').read_text(encoding='utf-8-sig')
    helper = (ROOT/'reconciles/openwebui/openwebui-scripts/seed_acl_audit.py').read_text(encoding='utf-8-sig')
    launcher = '''import asyncio,contextlib,io,json,sys,types\nx=json.load(sys.stdin)\nwith contextlib.redirect_stdout(io.StringIO()):\n m=types.ModuleType("model_access");sys.modules[m.__name__]=m;exec(compile(x["module"],"<model_access>","exec"),m.__dict__)\n a=types.ModuleType("seed_acl_audit");sys.modules[a.__name__]=a;exec(compile(x["audit"],"<audit>","exec"),a.__dict__)\n r=asyncio.run(a.audit_native(a.parse_snapshot(x["snapshot"])))\nprint(json.dumps(r,separators=(",",":")))'''
    payload = canonical({'module':module,'audit':helper,'snapshot':snapshot})
    proc = subprocess.run(['docker','exec','-i',task['containerId'],'python3','-B','-c',launcher],
                          input=payload,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60,check=False)
    if proc.returncode or len(proc.stdout) > 1024:
        raise ValueError('native Open WebUI ACL audit failed')
    result = json.loads(proc.stdout)
    if result.get('verified') is not True:
        raise ValueError('native Open WebUI ACL not verified')
    if current_task(inspect_one('service',service['ID'])) != task:
        raise ValueError('Open WebUI task changed during native ACL audit')
    return dict(task,imageId=image_id), result


def build(args):
    receipt_body = protected_bytes(args.receipt)
    receipt = receipt_fields(receipt_body)
    protected = {name:protected_bytes(getattr(args,name)) for name in
                 ('receipt','profile','tenant_config','identity_config','acl_snapshot')}
    if receipt_body != protected['receipt']:
        raise ValueError('model receipt changed during read')
    profile,config,identity,snapshot = (json.loads(protected[name]) for name in
                                       ('profile','tenant_config','identity_config','acl_snapshot'))
    catalog = json.loads(args.catalog.read_bytes())
    address,token,account = load_config(args.auth_config)
    account_data = Authentik(address,token).find_user(account,'service',account)
    attrs = account_data.get('attributes')
    if not isinstance(attrs,dict):
        raise ValueError('service account attributes are unavailable')
    existing = resolve_block(attrs,'openclaw','service')
    agent_catalog = existing.get('agent_catalog')
    if (not isinstance(agent_catalog,list) or 'main' not in agent_catalog
            or len(set(agent_catalog)) != len(agent_catalog)
            or any(item not in {'main','codex','claude','kimi'} for item in agent_catalog)):
        raise ValueError('service account has no valid agent catalog')
    canonical_issuer = identity['authentik']['canonicalIssuer']
    if (config['issuer'] != canonical_issuer
            or config['authentik']['address'].rstrip('/') != address
            or identity['authentik']['address'].rstrip('/') != address):
        raise ValueError('tenant and model policies use different canonical issuers')
    parsed_acl = parse_snapshot(snapshot)
    grants = grants_from_snapshot(parsed_acl,canonical_issuer)
    records = model_records(args.node_evidence,profile,receipt,digest(receipt_body),args.stack,catalog)
    if parsed_acl.qwen_id != next(r['id'] for r in records if r['role'] == 'chat'):
        raise ValueError('managed local chat ID differs from the verified model route')
    gateways = gateway_record(config['topology']['tenantStack'],config,records)
    ui_task,ui_audit = native_acl_audit(args.stack,snapshot)
    chat = next(r for r in records if r['role']=='chat')
    embed = next(r for r in records if r['role']=='embedding')
    gateway = config['gateway']
    openclaw = {'version':1,'agent_catalog':agent_catalog,'default_agent':'main',
                'default_model':'local/'+chat['upstreamId'],
                'memory':{'enabled':gateway.get('lancedbEnabled',True),'embedding_model':embed['upstreamId']},
                'integrations':{'readonly_mcp':gateway.get('readonlyMcpEnabled',False),
                                'coder_mcp':gateway.get('coderMcpEnabled',False)},
                'provider_timeout_seconds':gateway.get('providerTimeoutSeconds',86400)}
    blocks = {'ai_stand_llama_cpp':model_block(records,profile,catalog),
              'ai_stand_openwebui':{'version':1,'default_model':'local/'+chat['id'],
                                    'model_grants':grants},'ai_stand_openclaw':openclaw}
    for component in ('llama_cpp','openwebui','openclaw'):
        resolve_block(blocks,component,'service')
    if any(protected_bytes(getattr(args,name)) != data for name,data in protected.items()):
        raise ValueError('protected input changed during live observation')
    inventory = {'version':1,'modelGeneration':receipt['MODEL_FINGERPRINT'],
                 'modelTasks':[dict((k,r[k]) for k in ('instance','serviceId','taskId','nodeId','containerId','imageId')) for r in records],
                 'gatewayTasks':gateways,'openwebuiTask':ui_task,'openwebuiAudit':ui_audit,
                 'protectedInputs':{name:digest(data) for name,data in protected.items()}}
    return receipt_body, blocks, inventory


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('receipt','profile','tenant-config','identity-config','acl-snapshot','auth-config'):
        parser.add_argument('--'+name,required=True,type=Path)
    parser.add_argument('--node-evidence',required=True,action='append',type=Path)
    parser.add_argument('--catalog',type=Path,default=ROOT/'reconciles/llama-cpp/model-catalog/catalog.lock.json')
    parser.add_argument('--stack',required=True)
    parser.add_argument('--output-dir',required=True,type=Path)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan',action='store_true');mode.add_argument('--write',action='store_true')
    parser.add_argument('--plan-hash')
    args=parser.parse_args()
    try:
        if not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}',args.stack):
            raise ValueError('invalid stack')
        receipt,blocks,inventory=build(args)
        inventory_body=canonical(inventory)+b'\n'
        acl_body=protected_bytes(args.acl_snapshot)
        if digest(acl_body) != inventory['protectedInputs']['acl_snapshot']:
            raise ValueError('ACL snapshot changed after native audit')
        refs={'modelReceipt':{'path':str(args.receipt),'sha256':digest(receipt)},
              'aclSnapshot':{'path':str(args.acl_snapshot),'sha256':digest(acl_body)},
              'serviceInventory':{'path':str(args.output_dir/'service-inventory.json'),'sha256':digest(inventory_body)}}
        seed={'version':1,'generation':inventory['modelGeneration'],'evidence':refs,'blocks':blocks}
        plan_hash=digest(canonical({'seed':seed,'inventory':inventory}))
        if args.write:
            if not args.plan_hash or args.plan_hash != plan_hash:
                raise ValueError('current live observation differs from approved plan')
            write_new(args.output_dir/'service-inventory.json',inventory)
            write_new(args.output_dir/'service-seed.json',seed)
        print(json.dumps({'status':'written' if args.write else 'planned','planHash':plan_hash,
                          'modelGeneration':inventory['modelGeneration'],'modelInstances':len(inventory['modelTasks']),
                          'tenantGateways':len(inventory['gatewayTasks']),'nativeAclVerified':True},sort_keys=True))
    except Exception as error:
        print('service seed generation failed: '+type(error).__name__,file=sys.stderr)
        raise SystemExit(1) from None
if __name__=='__main__':
    main()
