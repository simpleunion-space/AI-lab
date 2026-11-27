"""Check the existing Authentik HTTPS login page without signing in."""
import json
from _shared.common import report, ssh_python

REMOTE = r'''
import base64,json,sys,urllib.parse,urllib.request
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
try:
 with urllib.request.urlopen('https://'+p['host']+'/',timeout=12) as response:
  final=urllib.parse.urlsplit(response.geturl())
  body=response.read(524288).decode('utf-8','replace').lower()
  okay=(response.status==200 and final.scheme=='https' and final.hostname==p['host']
        and '/if/flow/' in final.path and 'ak-flow-executor' in body)
except Exception: okay=False
print(json.dumps({'login_page':okay}))
'''


def check(profile: dict) -> bool:
    okay = True
    payload = json.dumps({'host': profile['domains']['authentik']})
    for name, node in profile['nodes'].items():
        success, output = ssh_python(node, REMOTE, payload)
        try:
            value = json.loads(output) if success else {}
        except ValueError:
            value = {}
        passed = value.get('login_page') is True
        report('authentik', name, 'login_page', passed)
        okay &= passed
    return okay
