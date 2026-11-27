"""Check Portainer's login page and configured Authentik OAuth provider."""
import json
from _shared.common import report, ssh_python
from _shared.topology import service_hosts

REMOTE = r'''
import base64,json,subprocess,sys,urllib.parse
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
page=oauth=False
try:
 host=p['host']
 base='https://'+host
 def get(path):
  result=subprocess.run(['curl','--silent','--show-error','--fail','--connect-timeout','5',
   '--max-time','10','--resolve',host+':443:'+p['address'],base+path],
   capture_output=True,text=True,timeout=12,check=False)
  if result.returncode: raise ValueError()
  return result.stdout
 body=get('/').lower()
 page='portainer' in body
 settings=json.loads(get('/api/settings/public'))
 url=urllib.parse.urlsplit(settings.get('OAuthLoginURI',''))
 oauth=settings.get('AuthenticationMethod')==3 and url.scheme=='https' and url.hostname==p['authentik']
except Exception: pass
print(json.dumps({'start_page':page,'authentik_login':oauth}))
'''

CLUSTER_REMOTE = r"""
import base64,json,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
service=p['stack']+'_portainer-reconcile'
def run(args,timeout=30):
 return subprocess.run(['docker',*args],capture_output=True,text=True,timeout=timeout,check=True).stdout
phase='docker_inventory'
try:
 ids=run(['ps','-q','--filter','label=com.docker.swarm.service.name='+service]).split()
 if len(ids)!=1:
  print(json.dumps({'endpoint_ready':False,'node_count':0,'reason':'reconcile_container_unavailable'})); raise SystemExit()
 mounts=json.loads(run(['inspect',ids[0]]))[0].get('Mounts',[])
 candidates=[m for m in mounts if isinstance(m,dict) and m.get('Type')=='bind'
             and m.get('Destination','').startswith('/opt/ai-stand/releases/')
             and m.get('Destination','').endswith('/ai-stand')
             and m.get('Source')==m.get('Destination') and m.get('RW') is False]
 if len(candidates)!=1:
  print(json.dumps({'endpoint_ready':False,'node_count':0,'reason':'reconcile_source_mount'})); raise SystemExit()
 source_root=candidates[0]['Destination']
 inner=r'''import importlib.util,json,os,sys
from pathlib import Path
phase='module_import'
try:
 root=Path(os.environ['AI_STAND_DIR'])
 owner=root/'reconciles/portainer'
 if not owner.is_dir(): owner=root/'reconciles/portainer-reconcile'
 peer=root/'reconciles/gitea'
 if not peer.is_dir(): peer=root/'reconciles/gitea-reconcile'
 sys.path[:0]=[str(root),str(root/'reconciles/_shared'),str(root/'reconciles'),str(peer),str(owner)]
 from key_sync import Api
 spec=importlib.util.spec_from_file_location('portainer_reconcile',owner/'reconcile.py')
 m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
 phase='authentik_credential'
 auth=Api('Authentik',os.environ['AUTHENTIK_URL'],Path(os.environ['AUTHENTIK_API_TOKEN_FILE']),header='Authorization',prefix='Bearer ')
 token=m._profile(auth).get('reconcile_api_token')
 if not m._valid_portainer_token(token): raise ValueError()
 phase='portainer_api'
 portainer=Api('Portainer',os.environ['PORTAINER_URL'],Path('/nonexistent'),header='X-API-Key',token_reader=lambda:token)
 rows=portainer.request('GET','/api/endpoints')
 matches=[row for row in rows if isinstance(row,dict) and row.get('Name')=='ai-stand-swarm'] if isinstance(rows,list) else []
 if len(matches)!=1: raise ValueError()
 phase='endpoint_configuration'
 endpoint=matches[0]; tls=endpoint.get('TLSConfig')
 if (type(endpoint.get('Id')) is not int or endpoint.get('Id')<1 or endpoint.get('Type')!=2
     or endpoint.get('URL')!='tcp://tasks.portainer-agent:9001' or endpoint.get('Status')!=1
     or not isinstance(tls,dict) or tls.get('TLS') is not True
     or tls.get('TLSSkipVerify') is not True or tls.get('TLSSkipClientVerify') not in (None,False)):
  raise ValueError()
 phase='swarm_api'
 swarm=portainer.request('GET',f"/api/endpoints/{endpoint['Id']}/docker/swarm")
 nodes=portainer.request('GET',f"/api/endpoints/{endpoint['Id']}/docker/nodes")
 if not isinstance(swarm,dict) or not isinstance(swarm.get('ID'),str) or not swarm['ID'] or not isinstance(nodes,list): raise ValueError()
 print(json.dumps({'swarm_endpoint':'ready','swarm_nodes':len(nodes)},separators=(',',':')))
except Exception:
 print(json.dumps({'reason':phase},separators=(',',':')))
 raise SystemExit(1)
'''
 phase='reconcile_api'
 proc=subprocess.run(['docker','exec','-i','-e','AI_STAND_DIR='+source_root,ids[0],'python3','-'],input=inner,text=True,capture_output=True,timeout=75)
 if proc.returncode:
  try: reason=json.loads(proc.stdout).get('reason')
  except Exception: reason=None
  allowed={'module_import','authentik_credential','portainer_api','endpoint_configuration','swarm_api'}
  print(json.dumps({'endpoint_ready':False,'node_count':0,'reason':reason if reason in allowed else phase}))
  raise SystemExit()
 result=json.loads(proc.stdout)
 if result.get('swarm_endpoint')!='ready' or type(result.get('swarm_nodes')) is not int:
  print(json.dumps({'endpoint_ready':False,'node_count':0,'reason':'reconcile_api_response_invalid'})); raise SystemExit()
 print(json.dumps({'endpoint_ready':True,'node_count':result['swarm_nodes']}))
except Exception:
 print(json.dumps({'endpoint_ready':False,'node_count':0,'reason':phase}))
"""


def check(profile: dict) -> bool:
    okay=True
    for name,node in profile['nodes'].items():
        payload=json.dumps({'host':profile['domains']['portainer'],'authentik':profile['domains']['authentik'],
                            'address':node['address']})
        success,output=ssh_python(node,REMOTE,payload)
        try: result=json.loads(output) if success else {}
        except ValueError: result={}
        for label in ('start_page','authentik_login'):
            passed=result.get(label) is True
            report('portainer',name,label,passed)
            okay &= passed
    owners = service_hosts(profile, 'portainer', 'portainer')
    if len(owners) != 1:
        report('portainer', 'inventory', 'swarm_endpoint', False, 'server_owner_missing_or_ambiguous')
        return False
    owner = owners[0]
    node = profile.get('nodes', {}).get(owner)
    if not isinstance(node, dict):
        report('portainer', owner, 'swarm_endpoint', False, 'deployment_node_unavailable')
        return False
    payload = json.dumps({'stack': profile.get('stack', 'ai-stand')})
    success, output = ssh_python(node, CLUSTER_REMOTE, payload, timeout=90)
    try: result = json.loads(output) if success else {}
    except ValueError: result = {}
    ready = result.get('endpoint_ready') is True
    endpoint_reason = result.get('reason')
    endpoint_reasons = {'reconcile_container_unavailable','reconcile_source_mount','docker_inventory','module_import',
                        'authentik_credential','portainer_api','endpoint_configuration','swarm_api',
                        'reconcile_api','reconcile_api_response_invalid'}
    report('portainer', owner, 'swarm_endpoint', ready,
           None if ready else (endpoint_reason if endpoint_reason in endpoint_reasons else 'endpoint_api_or_cluster_unavailable'))
    nodes = result.get('node_count')
    node_count = type(nodes) is int and nodes == len(profile['nodes'])
    report('portainer', owner, 'swarm_node_count', node_count,
           None if node_count else 'swarm_node_count_differs_from_inventory')
    okay &= ready and node_count
    return okay
