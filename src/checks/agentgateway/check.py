"""Read-only Agentgateway API and configured MCP route checks."""
import json
from pathlib import Path
from _shared.common import report, ssh_python

ROOT = Path(__file__).resolve().parents[2]

PUBLIC = r'''
import base64,json,sys,urllib.error,urllib.request
p=json.loads(base64.urlsafe_b64decode(sys.argv[1])); out={}
for name,path in [('model_unauthorized','/v1/models'),('mcp_unauthorized','/mcp/work')]:
 try:
  with urllib.request.urlopen('https://'+p['host']+path,timeout=10) as response: out[name]=response.status
 except urllib.error.HTTPError as e: out[name]=e.code
 except Exception: out[name]=None
print(json.dumps(out))
'''
MANAGER = r'''
import base64,json,re,subprocess,sys,urllib.request,urllib.error
from pathlib import Path
p=json.loads(base64.urlsafe_b64decode(sys.argv[1])); out={'model_api':False,'routes':{},'embedding_alias':False,'legacy_embedding_route':False,'embedding_alias_api':False,'legacy_embedding_api':False}
sys.dont_write_bytecode=True
sys.path.insert(0,p['release'])
from reconciles._shared.mcp.state import catalog,read_private,renderer,split_active,split_record
try:
 s=json.loads(subprocess.check_output(['docker','service','inspect',p['stack']+'_agentgateway'],timeout=10))[0]
 env=s['Spec']['TaskTemplate']['ContainerSpec']['Env']
 tokens=[x.partition('=')[2] for x in env if x.startswith('AGENTGATEWAY_OPENWEBUI_TOKEN=')]
 if len(tokens)!=1 or not tokens[0]: raise ValueError('token unavailable')
 q=urllib.request.Request('http://'+p['address']+':4000/v1/models',headers={'Authorization':'Bearer '+tokens[0]})
 with urllib.request.urlopen(q,timeout=10) as r:
  models=json.load(r).get('data')
  out['model_api']=r.status==200 and isinstance(models,list)
  ids={row.get('id') for row in models if isinstance(row,dict)} if isinstance(models,list) else set()
  out['embedding_alias']='local/qwen/qwen3-embedding-8b' in ids
  out['legacy_embedding_route']='qwen3-embedding-8b' in ids
  for model,field in (('local/qwen/qwen3-embedding-8b','embedding_alias_api'),('qwen3-embedding-8b','legacy_embedding_api')):
   request=urllib.request.Request('http://'+p['address']+':4000/v1/embeddings',
     data=json.dumps({'model':model,'input':'ai-stand m01 route check'}).encode(),
     headers={'Authorization':'Bearer '+tokens[0],'Content-Type':'application/json'})
   try:
    with urllib.request.urlopen(request,timeout=120) as response:
     body=json.load(response); rows=body.get('data')
     vector=rows[0].get('embedding') if isinstance(rows,list) and rows and isinstance(rows[0],dict) else None
     out[field]=response.status==200 and isinstance(vector,list) and len(vector)==4096
   except Exception:
    out[field]=False
 root=Path(p['storage'])/'readonly-mcp-data'
 if split_active(root,p['kinds']):
  marker=split_record(root)
  fresh=marker['source']=='fresh' and not marker['complete']
  manifest=catalog(root,p['kinds'],allow_pending=fresh)
  if fresh: out['pending_mcp']=[kind for kind in p['kinds'] if kind not in manifest['services']]
 else:
  legacy=root/'reconciler/manifest.json'
  try: manifest=read_private(legacy)
  except FileNotFoundError:
   names=set(subprocess.check_output(['docker','service','ls','--format','{{.Name}}'],text=True,timeout=10).splitlines())
   expected={p['stack']+'_mcp-reconcile'}|{p['stack']+'_'+kind+'-readonly-mcp' for kind in p['kinds']}|{p['stack']+'_'+kind+'-mcp-reconcile' for kind in p['kinds']}
   if not legacy.is_symlink() and not names&expected: out['pending_mcp']=p['kinds']
   raise
 config=(Path(p['storage'])/'agentgateway-data/server/config.yaml').read_text()
 if manifest.get('version') == 8:
  kinds=tuple(kind for kind in p['kinds'] if kind in manifest['services'])
  hosts=set(re.findall(r'^[ \t]*host: (http://[a-z][a-z0-9-]*:8080/mcp/[a-z][a-z0-9-]*)[ \t]*$',config,re.M))
  for kind in kinds:
   prefix='http://'+renderer.backend_service_name(kind)
   actual={host for host in hosts if host.startswith((prefix+':',prefix+'-'))}
   expected={target[2] for target in renderer.route_targets(manifest,(kind,))}
   out['routes'][kind]=actual==expected
  out['mcp_route_expected']=renderer.mcp_route_enabled(manifest,kinds)
 else:
  types={k for u in manifest.get('users',[]) for k,v in (u.get('services') or {}).items() if v}
  for kind in p['kinds']: out['routes'][kind]=kind+'-readonly-mcp:8080' in config if kind in types else None
except Exception: pass
print(json.dumps(out))
'''


def check(profile: dict) -> bool:
    okay=True
    manager=profile['deploymentNode'];node=profile['nodes'][manager]
    kinds=[k for k in ('jira','confluence','imap','webdav','exchange') if k+'-mcp' in profile['components']]
    payload={'stack':profile['stack'],'address':node['address'],'storage':profile['storage']['root'],
             'kinds':kinds,'release':str(ROOT)}
    success,output=ssh_python(node,MANAGER,json.dumps(payload),timeout=300)
    try: value=json.loads(output) if success else {}
    except ValueError: value={}
    pending=set(value.get('pending_mcp',[]))
    for name,node in profile['nodes'].items():
        success,output=ssh_python(node,PUBLIC,json.dumps({'host':profile['domains']['agentgateway']}))
        try: public=json.loads(output) if success else {}
        except ValueError: public={}
        for field in ('model_unauthorized','mcp_unauthorized'):
            status=public.get(field)
            if field=='mcp_unauthorized' and kinds and pending==set(kinds) and status==404:
                report('agentgateway',name,field,None,'waiting_for_mcp_bootstrap')
            elif field=='mcp_unauthorized' and value.get('mcp_route_expected') is False:
                passed=status==404
                report('agentgateway',name,'mcp_route_absent',passed);okay &= passed
            else:
                passed=status in (401,403)
                report('agentgateway',name,field,passed);okay &= passed
    passed=value.get('model_api') is True
    report('agentgateway',manager,'model_api',passed);okay &= passed
    for field,name in (('embedding_alias','canonical_embedding_alias'),
                       ('embedding_alias_api','canonical_embedding_api'),
                       ('legacy_embedding_route','legacy_embedding_compatibility'),
                       ('legacy_embedding_api','legacy_embedding_api')):
        passed=value.get(field) is True
        report('agentgateway',manager,name,passed)
        okay &= passed
    routes=value.get('routes',{})
    for kind in kinds:
        if kind in pending:
            report('agentgateway',kind,'configured_route',None,'waiting_for_mcp_bootstrap')
        elif kind in routes and routes[kind] is None:
            print(f'SKIP agentgateway {kind} no configured connections',flush=True)
        else:
            passed=routes.get(kind) is True
            report('agentgateway',kind,'configured_route',passed);okay &= passed
    return okay
