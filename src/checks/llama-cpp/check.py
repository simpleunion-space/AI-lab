"""Read-only native HTTP readiness and model identity checks."""
import json
from _shared.common import report, ssh_python

REMOTE = r'''
import base64,json,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
try:
 r=subprocess.run(['docker','ps','--filter','label=com.docker.swarm.service.name='+p['service'],
                   '--filter','status=running','--format','{{.ID}}'],capture_output=True,text=True,timeout=10,check=True)
 ids=r.stdout.split(); task=len(ids)==1
 ready=task and subprocess.run(['docker','exec',ids[0],'/usr/local/bin/llamacpp-healthcheck.sh','--ready'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20).returncode==0
 probe="import json,os,urllib.request; v=json.load(urllib.request.urlopen('http://127.0.0.1:1234/v1/models',timeout=5)); a=v.get('data',[]); assert len(a)==1 and a[0].get('id')==os.environ['LLAMACPP_MODEL_ID']"
 api=task and subprocess.run(['docker','exec',ids[0],'python3','-c',probe],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15).returncode==0
except (OSError,subprocess.SubprocessError): task=ready=api=False
print(json.dumps({'task':task,'readiness':ready,'model_api':api}))
'''
def check(profile: dict) -> bool:
    okay = True
    instances = profile['inference']['instances']
    for name in ('chat-primary', 'embedding-primary'):
        item = instances.get(name, {})
        node_name = item.get('node')
        node = profile['nodes'].get(node_name)
        if not node:
            report('llama-cpp', name, 'profile', False)
            okay = False
            continue
        payload = json.dumps({'service': profile['stack'] + '_' + item['service']})
        success, output = ssh_python(node, REMOTE, payload, timeout=60)
        try: value = json.loads(output) if success else {}
        except ValueError: value = {}
        for label in ('task', 'readiness', 'model_api'):
            passed = value.get(label) is True
            report('llama-cpp', name, label, passed)
            okay &= passed
    return okay
