"""Check the live firewall policy and Swarm peer connectivity without writes."""
import json
from _shared.common import report, ssh_python

REMOTE = r'''
import base64,json,socket,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
def command(args):
 try: return subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=10,check=True).stdout
 except (OSError,subprocess.SubprocessError): return ''
def reachable(port):
 try:
  with socket.create_connection((p['peer'],port),timeout=5): return True
 except OSError: return False
state=command(['firewall-cmd','--state']).strip()=='running'
runtime=command(['firewall-cmd','--zone=ai-stand','--list-all'])
permanent=command(['firewall-cmd','--permanent','--zone=ai-stand','--list-all'])
def policy(text):
 services=next((x.split(':',1)[1].split() for x in text.splitlines() if x.strip().startswith('services:')),[])
 return (all(x in services for x in ('ssh','http','https')) and all(
  any('source address="'+p['peer']+'"' in line and 'port="'+port+'"' in line and 'protocol="'+proto+'"' in line and 'accept' in line for line in text.splitlines())
  for port,proto in (('2377','tcp'),('7946','tcp'),('7946','udp'),('4789','udp'))))
helper=any(subprocess.run(['systemctl','is-active','--quiet',x],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0 for x in ('ai-stand-firewall.service','ai-stand-host-firewall.service'))
print(json.dumps({'firewalld':state,'runtime_policy':policy(runtime),'persistent_policy':policy(permanent),
                  'rules_service':helper,'peer_ssh':reachable(22),'peer_swarm':reachable(2377),'peer_gossip':reachable(7946)}))
'''


def check(profile: dict) -> bool:
    okay = True
    nodes = profile['nodes']
    for name, node in nodes.items():
        peers = [value['address'] for other, value in nodes.items() if other != name]
        if len(peers) != 1:
            report('firewall', name, 'peer configuration', False)
            okay = False
            continue
        success, output = ssh_python(node, REMOTE, json.dumps({'peer': peers[0]}))
        if not success:
            report('firewall', name, output, False)
            okay = False
            continue
        try:
            checks = json.loads(output)
            if set(checks) != {'firewalld', 'runtime_policy', 'persistent_policy', 'rules_service',
                               'peer_ssh', 'peer_swarm', 'peer_gossip'}:
                raise ValueError('invalid check results')
        except (ValueError, TypeError):
            report('firewall', name, 'invalid check results', False)
            okay = False
            continue
        for label, value in checks.items():
            passed = value is True
            report('firewall', name, label, passed)
            okay &= passed
    return okay
