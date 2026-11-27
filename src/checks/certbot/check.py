"""Check existing certificate validity, distribution and service replicas."""
import json
from _shared.common import report, ssh_python
from _shared.topology import service_name

REMOTE = r'''
import base64,hashlib,json,subprocess,sys
from pathlib import Path
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
cert=Path(p['storage'])/'certbot-data'/'live'/p['domain']/'fullchain.pem'
def openssl(*args):
 try: return subprocess.run(['openssl','x509','-in',str(cert),*args],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=True).stdout
 except (OSError,subprocess.SubprocessError): return None
valid=openssl('-checkend','0','-noout') is not None
hostname=openssl('-checkhost',p['authentik'],'-noout')
der=openssl('-outform','DER')
print(json.dumps({'certificate_valid':valid,'certificate_host':hostname is not None and b'does NOT match' not in hostname,
                  'fingerprint':hashlib.sha256(der).hexdigest() if der else ''}))
'''
SERVICES = r'''
import base64,json,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
try:
 text=subprocess.run(['docker','service','ls','--format','{{json .}}'],capture_output=True,text=True,timeout=15,check=True).stdout
 services={v['Name']:v['Replicas'] for v in map(json.loads,text.splitlines())}
 replicas=p['replicas']
 print(json.dumps({'cert-receiver':services.get(p['service'])==f'{replicas}/{replicas}'}))
except (ValueError,OSError,subprocess.SubprocessError): print('{}')
'''


def check(profile: dict) -> bool:
    okay = True
    fingerprints = []
    issuer = profile['owners']['certbot']
    receivers = profile['certificateReceivers']
    for name in sorted({issuer, *receivers}):
        node = profile['nodes'][name]
        payload = json.dumps({'storage': profile['storage']['root'], 'domain': profile['domains']['certificate'],
                              'authentik': profile['domains']['authentik']})
        success, output = ssh_python(node, REMOTE, payload)
        try:
            value = json.loads(output) if success else {}
        except ValueError:
            value = {}
        for label in ('certificate_valid', 'certificate_host'):
            passed = value.get(label) is True
            report('certbot', name, label, passed)
            okay &= passed
        fingerprints.append(value.get('fingerprint'))
    same = bool(fingerprints) and all(fingerprints) and len(set(fingerprints)) == 1
    report('certbot', 'inventory', 'certificate_match', bool(same))
    okay &= bool(same)
    settings = profile['servicePlacement']['certbot']['cert-receiver']
    replicas = len(receivers) if settings['mode'] == 'global' else settings['replicas']
    if replicas == 0:
        report('certbot', 'swarm', 'cert-receiver', None, 'receiver_disabled_in_inventory')
        return okay
    payload = json.dumps({'service': service_name(profile, 'certbot', 'cert-receiver'), 'replicas': replicas})
    success, output = ssh_python(profile['nodes'][profile['deploymentNode']], SERVICES, payload)
    try:
        services = json.loads(output) if success else {}
    except ValueError:
        services = {}
    passed = services.get('cert-receiver') is True
    report('certbot', 'swarm', 'cert-receiver', passed)
    return okay and passed
