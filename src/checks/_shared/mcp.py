"""Read-only checks for the enabled MCP services on their Swarm node."""
import json
from _shared.common import report, ssh_python
from _shared.topology import service_hosts, service_name, swarm_name

KINDS = ('jira', 'confluence', 'imap', 'webdav', 'exchange')
INSTANCE_NAMES = r'''
import base64,json,sys
from pathlib import Path
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
sys.path.insert(0,p['release'])
from reconciles._shared.mcp.owner import instance_backend_names
profile=json.loads((Path(p['release'])/'deployment.json').read_text())
names=instance_backend_names(profile,p['kind'])
print(json.dumps({'names':names}))
'''
SERVICE = r'''
import base64,json,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
spec=json.loads(subprocess.check_output(
    ['docker','service','inspect','--format','{{json .Spec.TaskTemplate.ContainerSpec}}',p['service']],
    text=True,timeout=10))
tasks=subprocess.check_output(
    ['docker','service','ps','--filter','desired-state=running','--format','{{json .}}',p['service']],
    text=True,timeout=10)
nodes=[row['Node'] for row in map(json.loads,tasks.splitlines()) if row['CurrentState'].startswith('Running ')]
print(json.dumps({'user':spec.get('User'),'image':spec.get('Image'),'node':nodes[0] if len(nodes)==1 else None}))
'''
TASK = r'''
import base64,json,subprocess,sys
from pathlib import Path
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
result={}
try:
    ids=subprocess.check_output(['docker','ps','--filter','label=com.docker.swarm.service.name='+p['service'],
                                 '--filter','status=running','--format','{{.ID}}'],text=True,timeout=10).split()
    if len(ids)!=1:
        raise ValueError('task not running')
    inspected=subprocess.check_output(['docker','inspect','--format','{{.State.Pid}} {{.Image}}',ids[0]],
                                      text=True,timeout=10)
    pid,image_id=inspected.split()
    if not pid.isdigit() or int(pid)<=0:
        raise ValueError('task not running')
    result.update(task=True,image_id=image_id)
    process=Path('/proc')/pid
    identity={line.split(':',1)[0]:line.split()[2] for line in (process/'status').read_text().splitlines()
              if line.startswith(('Uid:', 'Gid:'))}
    result['user']=identity['Uid']+':'+identity['Gid']
    env=(process/'environ').read_bytes().split(b'\0')
    token_paths=[part.partition(b'=')[2].decode() for part in env if part.startswith(b'MCP_INTERNAL_TOKEN_FILE=')]
    if len(token_paths)!=1 or not token_paths[0].startswith('/run/secrets/') or '/' in token_paths[0][len('/run/secrets/'):]:
        raise ValueError('invalid token path')
    token=(process/'root'/token_paths[0].lstrip('/')).read_text().strip()
    probe=("import json,sys,urllib.request; "
           "q=urllib.request.Request('http://127.0.0.1:8080/readyz',"
           "headers={'Authorization':'Bearer '+sys.stdin.read().strip()}); "
           "a=json.load(urllib.request.urlopen(q,timeout=5)); assert a.get('status')=='ready'")
    result['ready']=subprocess.run(['nsenter','-t',pid,'-n','python3','-c',probe],input=token,text=True,
                                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0
except (KeyError,OSError,ValueError,subprocess.SubprocessError):
    pass
print(json.dumps(result))
'''


def inspect(node: dict, source: str, service: str) -> dict:
    success, output = ssh_python(node, source, json.dumps({'service': service}))
    try:
        return json.loads(output) if success else {}
    except ValueError:
        return {}


def backend_names(profile: dict, component: str) -> list[str] | None:
    manager = profile["nodes"][profile["deploymentNode"]]
    kind = component.removesuffix("-mcp")
    success, output = ssh_python(manager, INSTANCE_NAMES, json.dumps({
        "release": profile["deployment"]["sourcePath"], "kind": kind,
    }))
    if not success:
        return None
    names = json.loads(output)["names"]
    if names is None:
        return [service_name(profile, component, kind + "-readonly-mcp")]
    return names


LIVE_INSTANCE_NAMES = r'''
import base64,json,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
rows=subprocess.check_output(['docker','service','ls','--format','{{.Name}} {{.Replicas}}'],text=True,timeout=10)
result=[]
for row in rows.splitlines():
    name,replicas=row.split()[:2]
    if (name==p['prefix'] or name.startswith(p['prefix']+'-')) and replicas.split('/')[1]!='0':
        result.append(name)
print(json.dumps(result))
'''


def check(profile: dict, component: str) -> bool:
    kind = component.removesuffix("-mcp")
    if kind not in KINDS:
        raise ValueError("unknown MCP component")
    if component not in profile["components"]:
        print('SKIP mcp no services enabled', flush=True)
        return True
    manager = profile['deploymentNode']
    short_name = kind + '-readonly-mcp'
    names = backend_names(profile, component)
    if names is None:
        report('mcp', kind, 'backend_inventory', False)
        return False
    prefix = service_name(profile, component, short_name)
    success, output = ssh_python(profile['nodes'][manager], LIVE_INSTANCE_NAMES, json.dumps({'prefix': prefix}))
    inventory = success and set(json.loads(output)) == set(names)
    report('mcp', kind, 'backend_inventory', inventory)
    if not names:
        report('mcp', kind, 'instance_readiness', None, 'no_configured_endpoint')
        return inventory
    allowed = {swarm_name(profile, node): node for node in service_hosts(profile, component, short_name)}
    storage = profile['storage']
    user = f"{storage['uid']}:{storage['gid']}"
    results = [check_instance(profile, component, name, allowed, user) for name in names]
    return inventory and all(results)


def check_instance(profile: dict, component: str, name: str, allowed: dict, user: str) -> bool:
    manager = profile['deploymentNode']
    service = inspect(profile['nodes'][manager], SERVICE, name)
    node = allowed.get(service.get('node'))
    task = inspect(profile['nodes'][node], TASK, name) if node else {}
    results = {
        'task': task.get('task') is True,
        'service_user': service.get('user') == user,
        'process_uid_gid': task.get('user') == user,
        'ready': task.get('ready') is True,
    }
    if image := profile.get('localMcpImages', {}).get(component):
        results['local_image_id'] = (service.get('image') == image['reference']
                                     and task.get('image_id') == image['image_id'])
    for field, passed in results.items():
        report('mcp', name, field, passed)
    return all(results.values())
