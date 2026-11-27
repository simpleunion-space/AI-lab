#!/usr/bin/env python3
"""Run real Gateway SSO checks and bind their result to the fenced task."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from runtime import swarm as deploy
from checks import sso
from checks._shared import common

REMOTE=r'''
import base64,hashlib,json,os,stat,subprocess,sys
from pathlib import Path
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
root=Path(p['source']).resolve(strict=True)
for d in (root,*root.parents):
 i=d.stat()
 if i.st_uid != 0 or i.st_mode & 0o022: raise SystemExit(1)
script=root/'components/agentgateway/sso_receipt.py'
if script.is_symlink() or root not in script.resolve(strict=True).parents or hashlib.sha256(script.read_bytes()).hexdigest()!=p['sha256']: raise SystemExit(1)
for d in (script.parent,script.parent.parent):
 i=d.lstat()
 if stat.S_ISLNK(i.st_mode) or not stat.S_ISDIR(i.st_mode) or i.st_uid != 0 or i.st_mode & 0o022: raise SystemExit(1)
request=json.dumps(p['request']).encode() if p['action']=='record' else None
result=subprocess.run(['python3','-B',str(script),p['action'],'--installation',p['installation']],input=request,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=90)
if result.returncode:raise SystemExit(1)
sys.stdout.buffer.write(result.stdout)
'''


def main() -> int:
    parser=argparse.ArgumentParser()
    parser.add_argument('--installation',default='kurkin-family__labs__m01')
    parser.add_argument('--profile',type=Path)
    args=parser.parse_args()
    try:
        profile=deploy.read_profile((args.profile or ROOT / "deployment.json").resolve())
        if profile.get('installation')!=args.installation:raise ValueError('installation mismatch')
        source=profile['deployment']['sourcePath']
        if not isinstance(source,str) or not source.startswith('/') or '..' in Path(source).parts:raise ValueError('invalid source')
        node=profile['nodes'][profile['deploymentNode']]
        script=ROOT/'components/agentgateway/sso_receipt.py'
        payload={'source':source,'sha256':hashlib.sha256(script.read_bytes()).hexdigest(),
                 'installation':args.installation,'action':'snapshot','request':{}}
        success,output=common.ssh_python(node,REMOTE,json.dumps(payload),timeout=120)
        if not success:raise ValueError('candidate snapshot unavailable')
        binding=json.loads(output)
        if not isinstance(binding,dict):raise ValueError('candidate snapshot invalid')
        results=[]
        if not sso.run(profile,['agentgateway'],result_sink=results):raise ValueError('SSO checks failed')
        actual={(r['account'],r['status'],r['reason']) for r in results if r['component']=='agentgateway'}
        if len(results)!=2 or actual!={('test-admin','PASS','authenticated_target_session'),
                                     ('test-user','PASS','expected_access_denied')}:
            raise ValueError('SSO checks incomplete')
        payload['action']='record'
        payload['request']={'binding':binding,'checks':{'test-admin':'PASS','test-user':'PASS'}}
        success,output=common.ssh_python(node,REMOTE,json.dumps(payload),timeout=120)
        if not success or output.strip()!='gateway_sso_receipt=recorded':raise ValueError('candidate receipt unavailable')
        print('PASS agentgateway candidate_sso_receipt',flush=True)
        return 0
    except (OSError,ValueError,KeyError,TypeError,deploy.DeployError):
        print('FAIL agentgateway candidate_sso_receipt',flush=True)
        return 1


if __name__=='__main__':raise SystemExit(main())
