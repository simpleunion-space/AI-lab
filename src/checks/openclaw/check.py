"""Read-only OpenClaw Gateway inventory and unauthenticated HTTPS entry."""
import json
from _shared.common import report, ssh_python

PUBLIC = r'''
import base64,json,sys,urllib.parse,urllib.request
p=json.loads(base64.urlsafe_b64decode(sys.argv[1])); out={}
try:
 with urllib.request.urlopen('https://'+p['host']+'/',timeout=10) as r:
  body=r.read(524288).decode('utf-8','replace').lower()
  out['entry']=r.status==200 and '<html' in body
  out['authentik_login']=(urllib.parse.urlsplit(r.url).hostname==p['authentik'] or p['authentik'] in body)
except Exception: pass
print(json.dumps(out))
'''
INVENTORY = r'''
import base64,json,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]));out={'gateways':False,'reconcile':False}
try:
 text=subprocess.check_output(['docker','service','ls','--format','{{json .}}'],text=True,timeout=15)
 rows=list(map(json.loads,text.splitlines()));gateway=[x for x in rows if x['Name'].startswith(p['stack']+'-openclaw_gateway-')]
 out['gateways']=bool(gateway) and all(x['Replicas']=='1/1' for x in gateway)
 out['reconcile']=any(x['Name']==p['stack']+'_openclaw-reconcile' and x['Replicas']=='1/1' for x in rows)
except Exception: pass
print(json.dumps(out))
'''


def check(profile: dict) -> bool:
    okay=True
    payload=json.dumps({'host':profile['domains']['openclaw'],'authentik':profile['domains']['authentik']})
    for name,node in profile['nodes'].items():
        success,output=ssh_python(node,PUBLIC,payload)
        try: value=json.loads(output) if success else {}
        except ValueError: value={}
        for field in ('entry','authentik_login'):
            passed=value.get(field) is True
            report('openclaw',name,field,passed);okay &= passed
    manager=profile['deploymentNode']
    success,output=ssh_python(profile['nodes'][manager],INVENTORY,json.dumps({'stack':profile['stack']}))
    try:value=json.loads(output) if success else {}
    except ValueError:value={}
    for field in ('gateways','reconcile'):
        passed=value.get(field) is True
        report('openclaw',manager,field,passed);okay &= passed
    return okay
