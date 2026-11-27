"""Authenticated checks. Passwords travel only through pipes, never argv or logs."""
from __future__ import annotations

from contextlib import suppress
from pathlib import Path
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

from _shared.common import ssh_python

HERE = Path(__file__).resolve().parent
ACCOUNTS = ('test-admin', 'test-user')
MCP_COMPONENTS = ('jira-mcp', 'confluence-mcp', 'imap-mcp', 'webdav-mcp', 'exchange-mcp')
MCP_CATALOG_SOURCE = r'''
import base64,json,sys
from pathlib import Path
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
root=Path(p['release'])
sys.path.insert(0,str(root))
from reconciles._shared.mcp.state import catalog, selected_kinds, split_active
profile=json.loads((root/'deployment.json').read_text())
kinds=selected_kinds(name.removesuffix('-mcp') for name in profile['components'] if name.endswith('-mcp'))
storage=Path(profile['storage']['root'])/'readonly-mcp-data'
if not split_active(storage,kinds):
    print('null')
else:
    manifest=catalog(storage,kinds)
    if manifest['version']!=8:
        print('null')
    else:
        services={kind:len(service.get('instances') or {}) if 'instances' in service else 1
                  for kind,service in manifest['services'].items()}
        users={user['subject']:{kind:sorted(entry['targetName'] for entry in records.values())
                                for kind,records in user['services'].items()}
               for user in manifest['users'] if user['services']}
        print(json.dumps({'instances':services,'users':users}))
'''
SECRET_SOURCE = r'''
import json,os,stat,sys
names=sys.argv[1].split(','); root='/mnt/storage/_secrets'
allowed={'test-user':'test-user-password','test-admin':'test-admin-password'}
result={}
for name in names:
 if name not in allowed: raise ValueError('unexpected account')
 fd=os.open(root+'/'+allowed[name],os.O_RDONLY|os.O_NOFOLLOW)
 try:
  s=os.fstat(fd)
  if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_gid != 0 or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1 or s.st_size < 1 or s.st_size > 4096: raise ValueError('unsafe secret')
  value=os.read(fd,4097).decode('utf-8').rstrip('\r\n')
  if not value: raise ValueError('empty secret')
  result[name]=value
 finally: os.close(fd)
print(json.dumps(result))
'''

PORTAINER_SUBJECT_SOURCE = r'''
import json,os,re,stat,sys,urllib.parse,urllib.request,uuid
host=sys.argv[1]
if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?",host) or ".." in host:
 raise ValueError("invalid authentik host")
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs): raise ValueError("unexpected Authentik redirect")
fd=os.open("/mnt/storage/_secrets/portainer-reconsiler-authentik-token",os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd,"r",encoding="ascii") as stream:
 info=os.fstat(stream.fileno())
 if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
  raise ValueError("unprotected Authentik token")
 token=stream.read(513).strip()
if not re.fullmatch(r"[!-~]{16,512}",token): raise ValueError("invalid Authentik token")
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def one(endpoint,key,value):
 query=urllib.parse.urlencode({key:value,"page_size":2})
 request=urllib.request.Request("https://"+host+"/api/v3/"+endpoint+"/?"+query,headers={"Authorization":"Bearer "+token})
 with opener.open(request,timeout=12) as response: raw=response.read(262145)
 if len(raw)>262144: raise ValueError("unexpected Authentik response")
 data=json.loads(raw)
 rows=data["results"]
 if data["pagination"]["count"]!=1 or len(rows)!=1 or rows[0].get(key)!=value:
  raise ValueError("ambiguous Authentik identity")
 return rows[0]
provider=one("providers/oauth2","name","ai-stand-portainer-oidc")
mode=provider["sub_mode"]
if provider.get("client_id")!="portainer" or mode not in ("user_email","user_uuid"):
 raise ValueError("Portainer provider unverified")
subjects={}
if mode=="user_uuid":
 profile_user=one("core/users","username","ai-stand")
 aliases=profile_user.get("attributes",{}).get("ai_stand_portainer",{}).get("login_aliases")
 if aliases is not None and not isinstance(aliases,dict):
  raise ValueError("invalid Portainer login registry")
 for name in ("test-admin","test-user"):
  user=one("core/users","username",name)
  if type(user["pk"]) is not int or user["pk"]<1 or user["is_active"] is not True:
   raise ValueError("unexpected test identity")
  subjects[name]={"pk":user["pk"],"uuid":str(uuid.UUID(user["uuid"]))}
  if aliases is not None:
   subjects[name]["login"]=aliases.get(subjects[name]["uuid"])
 if aliases is not None:
  if subjects["test-admin"]["login"]!="test-admin" or subjects["test-user"]["login"] is not None:
   raise ValueError("invalid Portainer test login bindings")
  mode="portainer_login"
print(json.dumps({"mode":mode,"subjects":subjects}))
'''
RAG_COLLECTION_CLEANUP = r'''
import json,re,sqlite3,sys
import chromadb
from chromadb.config import Settings
names=__NAMES_JSON__
pattern=re.compile(r'^file-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',re.I)
if not isinstance(names,list) or len(names)>100 or any(not isinstance(n,str) or not pattern.fullmatch(n) for n in names):
 raise SystemExit('invalid_collection_allowlist')
requested_count=len(names)
names=set(names)
client=chromadb.PersistentClient(path='/app/backend/data/vector_db',settings=Settings(anonymized_telemetry=False))
def collection_name(item): return item.name if hasattr(item,'name') else str(item)
present={collection_name(item) for item in client.list_collections()}
if not names.issubset({n for n in present if pattern.fullmatch(n)}):
 names &= present
for name in sorted(names): client.delete_collection(name=name)
remaining={collection_name(item) for item in client.list_collections()}
if names & remaining: raise SystemExit('collection_cleanup_incomplete')
db=sqlite3.connect('file:/app/backend/data/vector_db/chroma.sqlite3?mode=ro',uri=True,timeout=5)
db.execute('pragma query_only=on')
integrity=db.execute('pragma integrity_check').fetchone()[0]
db.close()
if integrity!='ok': raise SystemExit('vector_database_integrity_failed')
print(json.dumps({'integrity':'ok','requested':requested_count,'remaining':len(names & remaining)}))
'''


def _read_on_authentik_host(profile: dict, source: str, argument: str):
    if os.environ.get('AI_STAND_SSO_READ_SECRETS_LOCAL') == '1':
        command = [sys.executable, '-', argument]
    else:
        node = profile['nodes'][profile['deploymentNode']]
        user, host = node['sshUser'], node['hostname']
        if not all(re.fullmatch(r'[A-Za-z0-9._-]+', x) for x in (user, host)):
            raise ValueError('invalid node')
        command = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
        key = Path.home() / '.ssh' / 'setup'
        if key.is_file():
            command += ['-i', str(key)]
        command += [f'{user}@{host}', 'sudo', '-n', 'python3', '-', argument]
    if not re.fullmatch(r'[A-Za-z0-9.,_-]+', argument):
        raise ValueError('invalid Authentik host operation argument')
    result = subprocess.run(command, input=source, text=True, capture_output=True, timeout=55, check=True)
    return json.loads(result.stdout)


def _read_secrets(profile: dict, accounts: tuple[str, ...]) -> dict[str, str]:
    passwords = _read_on_authentik_host(profile, SECRET_SOURCE, ','.join(accounts))
    if set(passwords) != set(accounts) or not all(isinstance(v, str) and v for v in passwords.values()):
        raise ValueError('credentials unavailable')
    return passwords


def _container_tmp() -> Path:
    base = Path(os.environ.get('AI_STAND_SSO_CONTAINER_TMP', '/opt/ai-stand/.tmp/ai-stand-sso-container'))
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = base.lstat()
    if (not base.is_dir() or base.is_symlink() or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise ValueError('unsafe browser temp directory')
    os.chmod(base, 0o700)
    path = Path(tempfile.mkdtemp(prefix='run-', dir=base))
    os.chmod(path, 0o700)
    return path.resolve(strict=True)


def _cleanup_rag_test_collections(collections: list[str]) -> bool:
    pattern = re.compile(r'^file-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
    if not isinstance(collections, list) or len(collections) > 100 or any(
            not isinstance(name, str) or not pattern.fullmatch(name) for name in collections):
        return False
    if not collections:
        return True
    docker = shutil.which('docker')
    if not docker:
        return False
    try:
        found = subprocess.run([docker, 'ps', '--quiet', '--filter',
                                'label=com.docker.swarm.service.name=ai-stand_openwebui'],
                               capture_output=True, text=True, timeout=30, check=True).stdout.split()
        if len(found) != 1 or not re.fullmatch(r'[0-9a-f]{12,64}', found[0]):
            return False
        cleanup_script = RAG_COLLECTION_CLEANUP.replace(
            '__NAMES_JSON__', json.dumps(collections, separators=(',', ':')))
        result = subprocess.run([docker, 'exec', '-i', found[0], 'python3', '-'],
                                input=cleanup_script,
                                capture_output=True, text=True, timeout=60, check=False)
        if result.returncode:
            return False
        value = json.loads(result.stdout)
        return value == {'integrity': 'ok', 'requested': len(collections), 'remaining': 0}
    except (OSError, ValueError, subprocess.SubprocessError, json.JSONDecodeError):
        return False


def run(profile: dict, components: list[str], *, bootstrap: bool = False, result_sink: list | None = None) -> bool:
    if bootstrap:
        print('FAIL auth runner bootstrap_not_supported', flush=True)
        return False
    valid = {'authentik', 'openwebui', 'gitea', 'coder', 'portainer', 'agentgateway', 'openclaw',
             'host', 'docker-swarm', 'firewall', 'certbot', 'nginx', 'llama-cpp', 'mcp'}
    valid |= set(MCP_COMPONENTS)
    if not components or any(component not in valid for component in components):
        print('FAIL auth runner invalid_component', flush=True)
        return False
    components = list(dict.fromkeys(item for component in components
                                   for item in (MCP_COMPONENTS if component == 'mcp' else (component,))))
    image = os.environ.get('AI_STAND_SSO_BROWSER_IMAGE', '').strip()
    python = os.environ.get('AI_STAND_SSO_PYTHON') or sys.executable
    accounts = ACCOUNTS
    portainer_identities = None
    if 'portainer' in components and 'portainer' in profile.get('components', ()):
        try:
            portainer_identities = _read_on_authentik_host(profile, PORTAINER_SUBJECT_SOURCE, profile['domains']['authentik'])
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            print('FAIL portainer auth provider_or_subject_unavailable', flush=True)
            return False
    process = None
    temp_root = None
    check_container = None
    try:
        passwords = _read_secrets(profile, accounts)
        mcp_catalog = None
        if set(components) & set(MCP_COMPONENTS):
            node = profile['nodes'][profile['deploymentNode']]
            success, output = ssh_python(node, MCP_CATALOG_SOURCE,
                                         json.dumps({'release': profile['deployment']['sourcePath']}))
            if not success:
                print('FAIL auth runner mcp_catalog_unavailable', flush=True)
                return False
            mcp_catalog = json.loads(output)
        temp_root = _container_tmp()
        command = [python, '-B', '-m', '_shared.sso_browser']
        temporary_directory = str(temp_root)
        if image:
            docker = shutil.which('docker')
            if not docker:
                raise ValueError('docker unavailable')
            image_check = subprocess.run([docker, 'image', 'inspect', image], capture_output=True,
                                         text=True, timeout=30, check=False)
            if image_check.returncode:
                raise ValueError('browser image unavailable')
            source = HERE.resolve(strict=True)
            temporary_directory = '/runner'
            check_container = 'ai-stand-sso-' + temp_root.name
            command = [docker, 'run', '--rm', '-i', '--name', check_container, '--network', 'host', '--user', '0:0',
                       '--shm-size=512m', '--tmpfs', '/tmp:rw,nosuid,nodev,size=64m',
                       '-e', 'PLAYWRIGHT_BROWSERS_PATH=/ms-playwright',
                       '--mount', f'type=bind,src={source},dst=/checks,readonly',
                       '--mount', f'type=bind,src={temp_root},dst=/runner',
                       '--workdir', '/checks', '--entrypoint', 'python', image, '-B', '-m', '_shared.sso_browser']
        else:
            readiness = subprocess.run([python, '-B', '-c', 'from playwright.sync_api import sync_playwright'],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
            if readiness.returncode:
                print('FAIL auth runner python_playwright_unavailable', flush=True)
                return False
        request = {'profile': profile, 'components': components, 'accounts': list(accounts),
                   'passwords': passwords, 'temporary_directory': temporary_directory,
                   'portainerIdentities': portainer_identities, 'mcpCatalog': mcp_catalog}
        process = subprocess.Popen(command, cwd=HERE, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True, encoding='utf-8')
        with process.stdin as stream:
            stream.write(json.dumps(request))
        return _read_results(process, components, result_sink)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print('FAIL auth runner credentials_or_browser_unavailable', flush=True)
        return False
    finally:
        if process is not None and process.poll() is None:
            if check_container is not None:
                with suppress(OSError, subprocess.SubprocessError):
                    subprocess.run([docker, 'stop', '--time', '10', check_container], timeout=20,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            process.kill()
            process.wait()
        if temp_root is not None:
            shutil.rmtree(temp_root, ignore_errors=True)


def _read_results(process, components, result_sink):
    # The browser emits machine-readable records only; reject unexpected output.
    output: queue.Queue[str | None] = queue.Queue()
    def read_lines():
        try:
            for line in process.stdout:
                output.put(line)
        finally:
            output.put(None)
    threading.Thread(target=read_lines, daemon=True).start()
    accepted = True
    pending = {(component, account) for component in components for account in ACCOUNTS}
    deadline = time.monotonic() + 1800
    while True:
        if time.monotonic() >= deadline:
            print('FAIL auth runner browser_check_timeout', flush=True)
            return False
        try:
            line = output.get(timeout=30)
        except queue.Empty:
            print('INFO auth runner checks_in_progress', flush=True)
            continue
        if line is None:
            break
        try:
            result = json.loads(line)
            status, component, account, reason = (result[k] for k in ('status', 'component', 'account', 'reason'))
            if (status not in {'PASS', 'FAIL', 'SKIP'} or not re.fullmatch(r'[a-z0-9_-]{1,80}', component)
                    or (component, account) not in pending
                    or not re.fullmatch(r'[a-z0-9_-]{1,100}', reason)):
                raise ValueError('invalid result')
            cleanup_collections = result.get('cleanupCollections', [])
            if ('cleanupCollections' in result and component != 'openwebui') or not isinstance(cleanup_collections, list):
                raise ValueError('invalid cleanup request')
            cleanup_pattern = re.compile(r'^file-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
            if len(cleanup_collections) > 100 or any(
                    not isinstance(name, str) or not cleanup_pattern.fullmatch(name) for name in cleanup_collections):
                raise ValueError('invalid cleanup request')
        except (ValueError, KeyError, TypeError):
            print('FAIL auth runner invalid_result', flush=True)
            return False
        if cleanup_collections and not _cleanup_rag_test_collections(cleanup_collections):
            status, reason = 'FAIL', 'rag_test_vector_cleanup_failed'
        print(f'{status} {component} {account} {reason}', flush=True)
        if result_sink is not None:
            result_sink.append({'status':status,'component':component,'account':account,'reason':reason})
        pending.remove((component, account))
        accepted &= status != 'FAIL'
    if process.wait(timeout=10) != 0 or pending:
        print('FAIL auth runner browser_check_failed', flush=True)
        return False
    return accepted
