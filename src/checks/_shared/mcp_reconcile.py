"""Read the selected MCP owner's live task, publication and Gateway ACK."""
import json
from pathlib import Path

from _shared.common import report, ssh_python
from _shared.mcp import backend_names, check as check_backend

ROOT = Path(__file__).resolve().parents[2]
REMOTE = r'''
import base64, datetime, json, pathlib, subprocess, sys, time
p = json.loads(base64.urlsafe_b64decode(sys.argv[1]))
sys.dont_write_bytecode = True
sys.path.insert(0, p['release'])
from reconciles._shared.mcp.state import manifest_payload_digest, owner_acknowledged, owner_state, read_private

def run(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=20)

def task(name):
    ids = run('service', 'ps', '--filter', 'desired-state=running', '--quiet', name).splitlines()
    if len(ids) != 1:
        return None
    row = json.loads(run('inspect', '--type', 'task', ids[0]))[0]
    return row if row.get('Status', {}).get('State') == 'running' else None

result = {'service_ready': False, 'colocated': False, 'latest_sync': None,
          'published_state': False, 'agentgateway_ack': False}
try:
    owner = task(p['stack'] + '_' + p['kind'] + '-mcp-reconcile')
    backends = [task(name) for name in p['backends']]
    result['service_ready'] = bool(owner and all(item is not None for item in backends))
    if result['service_ready']:
        result['colocated'] = all(owner['NodeID'] == item['NodeID'] for item in backends)
        root = pathlib.Path(p['storage']) / 'readonly-mcp-data'
        status = read_private(root / 'reconciler' / 'owners' / p['kind'] / 'status.json')
        task_started = int(datetime.datetime.fromisoformat(owner['Status']['Timestamp'].replace('Z', '+00:00')).timestamp())
        checked = status.get('checkedAt')
        if type(checked) is int and task_started <= checked <= int(time.time()) + 5:
            result['latest_sync'] = status.get('status') in {'ok', 'ready'}
            manifest = owner_state(root, p['kind'])
            result['published_state'] = status.get('publishedSha256') == manifest_payload_digest(manifest)
            ack_dir = pathlib.Path(p['storage']) / 'ai-stand-data' / 'openclaw-tenants' / 'network-intents'
            result['agentgateway_ack'] = owner_acknowledged(ack_dir, p['kind'], manifest, since=task_started)
except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError, IndexError):
    pass
print(json.dumps(result))
'''

NODE_ID = r'''
import json, subprocess
value = json.loads(subprocess.check_output(['docker', 'info', '--format', '{{json .Swarm}}'], text=True, timeout=15))
print(json.dumps(value.get('NodeID')))
'''


def check(profile: dict, component: str) -> bool:
    node_name = profile['deploymentNode']
    node = profile['nodes'][node_name]
    success, output = ssh_python(node, NODE_ID, '{}')
    if not success:
        report('reconcile', component, 'manager_access', False)
        return False
    node_id = json.loads(output)
    names = backend_names(profile, component)
    if names is None:
        report('reconcile', component, 'backend_inventory', False)
        return False
    request = json.dumps({'kind': component.removesuffix('-mcp'), 'release': str(ROOT),
                          'stack': profile['stack'], 'storage': profile['storage']['root'],
                          'nodeId': node_id, 'backends': names})
    success, output = ssh_python(node, REMOTE, request, timeout=75)
    if not success:
        report('reconcile', component, 'owner_state_available', False)
        return False
    result = json.loads(output)
    for field, value in result.items():
        report('reconcile', component, field, value,
               'latest_sync_not_completed' if value is None else None)
    return all(value is True for value in result.values()) and check_backend(profile, component)
