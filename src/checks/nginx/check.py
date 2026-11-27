"""Check local ingress configuration and TLS on each installation node."""
import json
from _shared.common import report, ssh_python
from _shared.topology import service_hosts, swarm_name

REMOTE = r'''
import base64,hashlib,json,os,re,socket,ssl,stat,subprocess,sys
from pathlib import Path
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
try:
 result=subprocess.run(['docker','ps','--filter','label=com.docker.swarm.service.name='+p['service'],
                        '--filter','status=running','--format','{{.ID}}'],capture_output=True,text=True,timeout=10,check=True)
 ids=result.stdout.split()
 task=len(ids)==1
 config=task and subprocess.run(['docker','exec',ids[0],'nginx','-t'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15).returncode==0
except (OSError,subprocess.SubprocessError): task=config=False
routes_ok=False; route_hash=None; route_count=0; owner_routes=None; attached_routes=False
try:
 sys.path[:0]=[p['source_path']+'/reconciles/_shared',p['source_path']+'/reconciles']
 from network_intents import active_route_owners
 root=Path(p['storage_root'])/'ai-stand-data/openclaw-tenants'
 route_map=root/'routes/tenant-routes.map'
 for _ in range(3):
  raw=route_map.read_bytes()
  route_owners=active_route_owners(route_map)
  if route_map.read_bytes()==raw:
   break
 else:
  raise ValueError('route map changed during local verification')
 # active_route_owners validates the lease. Compare the routing rules across
 # nodes independently of the lease renewal timestamp.
 route_hash=hashlib.sha256(raw.split(b'\n',1)[1]).hexdigest()
 route_count=len(route_owners)
 routes_ok=True
 manifest_path=root/'manifest.json'
 try:
  fd=os.open(manifest_path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0))
 except FileNotFoundError:
  owner_routes=None
 else:
  with os.fdopen(fd,'rb') as stream:
   meta=os.fstat(stream.fileno())
   if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=0 or stat.S_IMODE(meta.st_mode)!=0o600 or meta.st_size>16*1024*1024: raise ValueError()
   manifest=json.loads(stream.read(16*1024*1024+1))
  tenants=manifest.get('tenants') if isinstance(manifest,dict) else None
  if not isinstance(tenants,dict): raise ValueError()
  owner_rows=[]
  for tid,row in tenants.items():
   if not isinstance(tid,str) or not re.fullmatch(r'[a-f0-9]{24}',tid) or not isinstance(row,dict): raise ValueError()
   uid=str(row.get('authentikUid','')).lower()
   if not re.fullmatch(r'(?:[a-f0-9]{64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})',uid): raise ValueError()
   owner_rows.append((uid,tid))
  if len({uid for uid,_ in owner_rows})!=len(owner_rows): raise ValueError()
  owner_map=dict(owner_rows)
  owner_routes=all(owner_map.get(uid.lower())==tenant for uid,tenant in route_owners.items())
 inspected=subprocess.run(['docker','service','inspect',p['service']],capture_output=True,text=True,timeout=15,check=True)
 services=json.loads(inspected.stdout)
 targets=[row.get('Target') for row in services[0]['Spec']['TaskTemplate'].get('Networks',[])]
 attached=set()
 for target in targets:
  network=json.loads(subprocess.run(['docker','network','inspect',target],capture_output=True,text=True,timeout=10,check=True).stdout)[0]
  labels=network.get('Labels') or {}
  if labels.get('ai-stand.openclaw-network-purpose')=='ingress':
   tenant=labels.get('ai-stand.openclaw-tenant-id')
   if (network.get('Name')!='ai-oi-'+str(tenant)
       or labels.get('ai-stand.network-owner') not in (None,'nginx')): raise ValueError()
   attached.add(network.get('Name'))
 expected={'ai-oi-'+tenant for tenant in route_owners.values()}
 attached_routes=attached==expected
except (KeyError,ValueError,OSError,TypeError,ImportError,subprocess.SubprocessError):
 routes_ok=False
try:
 with socket.create_connection(('127.0.0.1',443),timeout=8) as raw:
  with ssl.create_default_context().wrap_socket(raw,server_hostname=p['host']) as conn:
   conn.settimeout(8)
   conn.sendall(('GET / HTTP/1.1\r\nHost: '+p['host']+'\r\nConnection: close\r\n\r\n').encode())
   status=conn.recv(128).split(b'\r\n',1)[0]
   tls=status.startswith(b'HTTP/1.') and len(status.split())>=2 and status.split()[1].isdigit()
except (OSError,ssl.SSLError): tls=False
print(json.dumps({'local_task':task,'config':config,'https':tls,'routes_ok':routes_ok,
                  'route_hash':route_hash,'route_count':route_count,'owner_routes':owner_routes,
                  'attached_routes':attached_routes,'node_name':p.get('node_name')}))
'''


def check(profile: dict) -> bool:
    okay = True
    node_results = {}
    expected = service_hosts(profile, 'nginx', 'nginx')
    owner_node = swarm_name(profile, profile['owners']['nginx'])
    for name in expected:
        node = profile['nodes'][name]
        node_payload = json.dumps({'host': profile['domains']['authentik'],
                                   'source_path': profile['deployment']['sourcePath'],
                                   'service': profile['ingressRollout']['service'],
                                   'storage_root': profile['storage']['root'],
                                   'node_name': node.get('swarmName', node.get('hostname', name)),
                                   'reconcile_owner_node': owner_node})
        success, output = ssh_python(node, REMOTE, node_payload)
        try:
            checks = json.loads(output) if success else {}
        except ValueError:
            checks = {}
        if isinstance(checks, dict):
            node_results[name] = checks
        for label in ('local_task', 'config', 'https'):
            passed = checks.get(label) is True
            report('nginx', name, label, passed)
            okay &= passed
        routes_ok = checks.get('routes_ok') is True
        attached = checks.get('attached_routes') is True
        local_node = str(node.get('swarmName', node.get('hostname', name)))
        owner_result = checks.get('owner_routes')
        if owner_result is None and local_node != owner_node:
            report('nginx', name, 'route_owner_mapping', None, 'manifest-local-only-on-owner-node')
        else:
            passed = routes_ok and owner_result is True
            report('nginx', name, 'route_owner_mapping', passed,
                   None if passed else 'route-map-does-not-match-owner-manifest')
            okay &= passed
        report('nginx', name, 'personal_routes', routes_ok and attached,
               None if routes_ok and attached else 'route-map-network-set-mismatch')
        okay &= routes_ok and attached
    fingerprints = {values.get('route_hash') for values in node_results.values()
                    if isinstance(values.get('route_hash'), str)}
    counts = {values.get('route_count') for values in node_results.values()
              if isinstance(values.get('route_count'), int)}
    consistent = len(node_results) == len(expected) and len(fingerprints) == 1 and len(counts) == 1
    report('nginx', 'installation', 'route_map_consistency', consistent,
           None if consistent else 'route-maps-differ-or-unavailable')
    okay &= consistent
    return okay
