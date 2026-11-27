"""Check Gitea's landing page and its Authentik sign-in option."""
import json
from _shared.common import report, ssh_python

REMOTE = r'''
import base64,json,sys,urllib.parse,urllib.request
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]));base='https://'+p['host'];out={}
try:
 with urllib.request.urlopen(base+'/',timeout=10) as r:
  out['start_page']=r.status==200 and b'<html' in r.read(524288).lower()
 with urllib.request.urlopen(base+'/user/login',timeout=10) as r:
  body=r.read(524288).decode('utf-8','replace').lower()
  out['authentik_login']=r.status==200 and (urllib.parse.urlsplit(r.url).hostname==p['authentik'] or '/user/oauth2/authentik' in body)
except Exception: pass
print(json.dumps(out))
'''


def check(profile: dict) -> bool:
    okay=True
    payload=json.dumps({'host':profile['domains']['gitea'],'authentik':profile['domains']['authentik']})
    for name,node in profile['nodes'].items():
        success,output=ssh_python(node,REMOTE,payload)
        try: value=json.loads(output) if success else {}
        except ValueError: value={}
        for field in ('start_page','authentik_login'):
            passed=value.get(field) is True
            report('gitea',name,field,passed);okay &= passed
    return okay
