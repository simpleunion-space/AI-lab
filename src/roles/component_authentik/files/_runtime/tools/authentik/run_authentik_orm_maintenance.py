#!/usr/bin/env python3
"""Pinned, isolated Docker executor for the offline Authentik ORM worker.

Install this file and executor.json together in a root-owned 0700 directory.
The descriptor contains paths and hashes, not secret values. Authentik server
and worker lifecycle must be held by guarded_authentik_maintenance.py.
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, stat, subprocess, sys, time
from pathlib import Path
sys.dont_write_bytecode=True
ID=re.compile(r'^[a-z0-9]{25}$');SHA=re.compile(r'^[a-f0-9]{64}$');IMAGE=re.compile(r'^sha256:[a-f0-9]{64}$')
SAFE_WORKER_FAILURE_CODES={'database_sessions_not_drained','database_client_appeared_during_fence',
    'database_fence_precondition_failed','database_driver_error','database_integrity_error',
    'account_plan_changed','selected_accounts_unavailable','post_save_verification_failed',
    'attribute_configuration_error','migration_error','worker_dependency_error','worker_io_error',
    'worker_programming_error','worker_validation_error','worker_runtime_error','worker_error'}
SAFE_WORKER_FAILURE_TYPES=frozenset({
    'unknown','OperationalError','InterfaceError','DatabaseError','IntegrityError','DataError',
    'InternalError','NotSupportedError','ImportError','ModuleNotFoundError','OSError','PermissionError',
    'TimeoutError','TypeError','KeyError','AttributeError','IndexError','NameError','AssertionError',
    'ValueError','RuntimeError','ImproperlyConfigured','AppRegistryNotReady','ConnectionDoesNotExist',
    'MigrationError','ValidationError','SystemExit','SyntaxError',
})
SAFE_FAILURE_TYPE_CODES={
    'OperationalError':'database_driver_error','InterfaceError':'database_driver_error',
    'DatabaseError':'database_driver_error','IntegrityError':'database_integrity_error',
    'DataError':'database_integrity_error','InternalError':'database_driver_error',
    'NotSupportedError':'database_driver_error','ImportError':'worker_dependency_error',
    'ModuleNotFoundError':'worker_dependency_error','OSError':'worker_io_error',
    'PermissionError':'worker_io_error','TimeoutError':'worker_io_error',
    'TypeError':'worker_programming_error','KeyError':'worker_programming_error',
    'AttributeError':'worker_programming_error','IndexError':'worker_programming_error',
    'NameError':'worker_programming_error','AssertionError':'worker_programming_error',
    'ValueError':'worker_validation_error','RuntimeError':'worker_runtime_error',
    'ImproperlyConfigured':'worker_runtime_error','AppRegistryNotReady':'worker_runtime_error',
    'ConnectionDoesNotExist':'worker_runtime_error','MigrationError':'migration_error',
    'ValidationError':'worker_validation_error','SystemExit':'worker_runtime_error',
    'SyntaxError':'worker_programming_error',
}


class WorkerFailure(Exception):
    def __init__(self,code,failure_type='unknown'):
        self.code=code if code in SAFE_WORKER_FAILURE_CODES else 'worker_error'
        self.failure_type=failure_type if failure_type in SAFE_WORKER_FAILURE_TYPES else 'unknown'
        super().__init__(self.code)


def worker_failure(stderr):
    if not isinstance(stderr,bytes):return 'worker_error','unknown'
    # Startup diagnostics from the pinned runtime can precede the worker's
    # final allowlisted JSON. Keep only the tail so that verbose bootstrap
    # logs do not hide the safe result or force an unclassified failure.
    stderr=stderr[-8192:]
    for line in stderr.splitlines():
        try:value=json.loads(line)
        except (json.JSONDecodeError,UnicodeDecodeError):continue
        if (isinstance(value,dict) and set(value)=={'status','failureCode','failureType'}
                and value['status']=='failed' and value['failureCode'] in SAFE_WORKER_FAILURE_CODES
                and value['failureType'] in SAFE_WORKER_FAILURE_TYPES):
            return value['failureCode'],value['failureType']
    for line in reversed(stderr.splitlines()):
        match=re.match(rb'^([A-Za-z_][A-Za-z0-9_]{0,63})(?::|$)',line.strip())
        if match:
            name=match.group(1).decode('ascii')
            if name in SAFE_FAILURE_TYPE_CODES:
                return SAFE_FAILURE_TYPE_CODES[name],name
    return 'worker_error','unknown'


def private(path,mode=0o600,maxbytes=2*1024*1024):
    path=Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('unsafe protected executor path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=mode or info.st_size>maxbytes:
            raise ValueError('executor input ownership or mode invalid')
        with os.fdopen(fd,'rb',closefd=False) as stream:return stream.read()
    finally:os.close(fd)


def directory(path,mode=None):
    path=Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('unsafe executor directory')
    info=path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or (mode is not None and stat.S_IMODE(info.st_mode)!=mode):
        raise ValueError('executor directory is not root controlled')
    return path


def docker(args,allow_failure=False):
    p=subprocess.run(['docker',*args],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=False,timeout=90)
    if (p.returncode and not allow_failure) or len(p.stdout)>4*1024*1024:
        raise ValueError('Docker executor operation failed')
    return p


def inspect(kind,ident,allow_failure=False):
    p=docker(['inspect','--type',kind,ident],allow_failure)
    if p.returncode:return None
    value=json.loads(p.stdout)
    if not isinstance(value,list) or len(value)!=1 or not isinstance(value[0],dict):
        raise ValueError('Docker resource inspection is ambiguous')
    return value[0]


def check_inside(path,root):
    path=Path(path);root=Path(root)
    if not path.is_absolute() or path==root or root not in path.parents or '..' in path.parts:
        raise ValueError('protected input lies outside allowed storage')


def stage_service_seed_evidence(x,identity,own):
    if x['seedPath'] is None:return None
    seed=json.loads(private(x['seedPath']))
    evidence=seed.get('evidence') if isinstance(seed,dict) else None
    required={'modelReceipt','aclSnapshot','serviceInventory'}
    if not isinstance(evidence,dict) or set(evidence)!=required:
        raise ValueError('service seed evidence set is invalid')
    root=Path(x['storageRoot']);staged=own/('evidence-'+identity)
    check_inside(staged,root)
    if staged.exists():raise ValueError('service seed evidence stage already exists')
    os.mkdir(staged,0o700);os.chmod(staged,0o700)
    directory(staged,0o700)
    for name,ref in sorted(evidence.items()):
        if (not isinstance(ref,dict) or set(ref)!={'path','sha256'} or not isinstance(ref['sha256'],str)
                or not SHA.fullmatch(ref['sha256'])):
            raise ValueError('service seed evidence reference is invalid')
        source=Path(ref['path']);check_inside(source,root);data=private(source,maxbytes=8*1024*1024)
        if hashlib.sha256(data).hexdigest()!=ref['sha256']:
            raise ValueError('service seed evidence hash differs')
        target=staged/name
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        if hashlib.sha256(private(target,maxbytes=8*1024*1024)).hexdigest()!=ref['sha256']:
            raise ValueError('staged service seed evidence hash differs')
    return staged


def load_descriptor(path):
    raw=private(path);x=json.loads(raw)
    required={'version','postgresServiceId','postgresDatabase','postgresUser','imageId','storageRoot',
              'sourceDir','sourceHashes','secretFiles','configPath','seedPath','backupRoot','accounts','planHash'}
    if (not isinstance(x,dict) or set(x)!=required or x['version']!=1
            or not ID.fullmatch(str(x['postgresServiceId'])) or not IMAGE.fullmatch(str(x['imageId']))
            or not SHA.fullmatch(str(x['planHash']))
            or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]{0,62}',str(x['postgresDatabase']))
            or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]{0,62}',str(x['postgresUser']))):
        raise ValueError('invalid executor descriptor')
    root=directory(x['storageRoot']);directory(x['sourceDir'],0o700);directory(x['backupRoot'],0o700)
    for name in ('sourceDir','configPath','backupRoot'):
        check_inside(x[name],root)
    if not isinstance(x['accounts'],list) or not x['accounts'] or len(set(x['accounts']))!=len(x['accounts']) or any(
            not isinstance(a,str) or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,150}=(service|service-key|user)',a) for a in x['accounts']):
        raise ValueError('invalid explicit account selection')
    if x['seedPath'] is not None:
        check_inside(x['seedPath'],root)
        private(x['seedPath'])
    if any(account.endswith('=service') for account in x['accounts']) and x['seedPath'] is None:
        raise ValueError('service account migration requires a protected seed')
    files={'components/authentik/attributes.py','tools/authentik/migrate_authentik_attributes.py',
           'tools/authentik/migrate_authentik_attributes_offline.py'}
    if not isinstance(x['sourceHashes'],dict) or set(x['sourceHashes'])!=files:
        raise ValueError('incomplete source pin set')
    for name in files:
        expected=x['sourceHashes'][name]
        if not isinstance(expected,str) or not SHA.fullmatch(expected) or hashlib.sha256(private(Path(x['sourceDir'])/name)).hexdigest()!=expected:
            raise ValueError('offline worker source hash differs')
    secret_names={'ai-stand-authentik-postgres-password','ai-stand-authentik-secret-key'}
    if not isinstance(x['secretFiles'],dict) or set(x['secretFiles'])!=secret_names:
        raise ValueError('incomplete Authentik secret pin set')
    for name,ref in x['secretFiles'].items():
        if (not isinstance(ref,dict) or set(ref)!={'path','sha256'} or not isinstance(ref['sha256'],str)
                or not SHA.fullmatch(ref['sha256'])):
            raise ValueError('invalid Authentik secret reference')
        check_inside(ref['path'],root)
        if hashlib.sha256(private(ref['path'],maxbytes=65536)).hexdigest()!=ref['sha256']:
            raise ValueError('protected secret differs from approved pin')
    private(x['configPath'])
    return x,hashlib.sha256(raw).hexdigest()


def postgres_container(x):
    service=inspect('service',x['postgresServiceId']);spec=service.get('Spec') or {}
    if service.get('ID')!=x['postgresServiceId'] or (spec.get('Mode') or {}).get('Replicated',{}).get('Replicas')!=1:
        raise ValueError('PostgreSQL service is not an exact single replica')
    ids=docker(['service','ps','--no-trunc','--quiet','--filter','desired-state=running',x['postgresServiceId']]).stdout.decode('ascii').split()
    if len(ids)!=1 or not ID.fullmatch(ids[0]):raise ValueError('PostgreSQL task is absent or ambiguous')
    task=inspect('task',ids[0]);status=task.get('Status') or {};cid=(status.get('ContainerStatus') or {}).get('ContainerID')
    local=docker(['info','--format','{{.Swarm.NodeID}}']).stdout.decode('ascii').strip()
    if (task.get('ServiceID')!=x['postgresServiceId'] or task.get('NodeID')!=local
            or task.get('DesiredState')!='running' or status.get('State')!='running'
            or not isinstance(cid,str) or not re.fullmatch(r'[a-f0-9]{64}',cid)):
        raise ValueError('PostgreSQL task is not running on this host')
    container=inspect('container',cid);labels=(container.get('Config') or {}).get('Labels') or {}
    if ((container.get('State') or {}).get('Running') is not True
            or labels.get('com.docker.swarm.service.id')!=x['postgresServiceId']
            or labels.get('com.docker.swarm.task.id')!=ids[0]):
        raise ValueError('PostgreSQL container differs from Swarm task')
    env={}
    for item in (container.get('Config') or {}).get('Env') or []:
        key,_,value=item.partition('=')
        if key in env:raise ValueError('duplicate PostgreSQL environment')
        env[key]=value
    if env.get('POSTGRES_DB')!=x['postgresDatabase'] or env.get('POSTGRES_USER')!=x['postgresUser']:
        raise ValueError('PostgreSQL target differs from protected descriptor')
    return cid,ids[0]


def main():
    p=argparse.ArgumentParser(description=__doc__);mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--apply',action='store_true');mode.add_argument('--recover',action='store_true')
    p.add_argument('--guard-attestation',required=True,type=Path);a=p.parse_args()
    if os.geteuid()!=0:raise ValueError('executor requires root')
    own=Path(__file__).resolve().parent;directory(own,0o700)
    x,descriptor_hash=load_descriptor(own/'executor.json')
    root=Path(x['storageRoot']);check_inside(a.guard_attestation,root);private(a.guard_attestation)
    img=inspect('image',x['imageId'])
    if img.get('Id')!=x['imageId']:raise ValueError('local pinned Authentik image is absent')
    cid,task_id=postgres_container(x)
    identity=hashlib.sha256(str(a.guard_attestation.parent).encode()).hexdigest()[:24]
    seed_evidence=stage_service_seed_evidence(x,identity,own) if a.apply else None
    name='ai-stand-authentik-orm-'+identity
    existing=inspect('container',name,True)
    if existing:
        labels=(existing.get('Config') or {}).get('Labels') or {}
        if labels.get('ai-stand.maintenance-id')!=identity or existing.get('Image')!=x['imageId']:
            raise ValueError('refusing to handle an unowned maintenance container')
        if a.apply:raise ValueError('a prior ORM container already exists; recover first')
        docker(['stop','--time','10',name])
        deadline=time.monotonic()+30
        while inspect('container',name,True):
            if time.monotonic()>=deadline:
                raise ValueError('prior ORM container did not stop')
            time.sleep(0.5)
    cmd=['docker','run','--rm','--name',name,'--label','ai-stand.maintenance-id='+identity,
         '--network','container:'+cid,'--read-only','--user','0:0','--cap-drop','ALL',
         '--security-opt','no-new-privileges:true','--pids-limit','128','--memory','1g',
         '--workdir','/','--env','PYTHONPATH=/run/ai-stand-code',
         '--env','AUTHENTIK_POSTGRESQL__HOST=127.0.0.1','--env','AUTHENTIK_POSTGRESQL__PORT=5432',
         '--env','AUTHENTIK_POSTGRESQL__NAME='+x['postgresDatabase'],
         '--env','AUTHENTIK_POSTGRESQL__USER='+x['postgresUser'],
         '--env','AUTHENTIK_POSTGRESQL__PASSWORD=file:///run/secrets/ai-stand-authentik-postgres-password',
         '--env','AUTHENTIK_SECRET_KEY=file:///run/secrets/ai-stand-authentik-secret-key',
         '--mount','type=bind,source='+str(root)+',target='+str(root)+',readonly',
         '--mount','type=bind,source='+x['backupRoot']+',target='+x['backupRoot'],
         '--mount','type=bind,source='+x['sourceDir']+',target=/run/ai-stand-code,readonly']
    for name,ref in sorted(x['secretFiles'].items()):
        cmd+=['--mount','type=bind,source='+ref['path']+',target=/run/secrets/'+name+',readonly']
    if seed_evidence is not None:
        cmd+=['--mount','type=bind,source='+str(seed_evidence)+',target=/run/ai-stand-seed-evidence,readonly']
    cmd+=['--entrypoint','/ak-root/.venv/bin/python',x['imageId'],'-B',
          '/run/ai-stand-code/tools/authentik/migrate_authentik_attributes_offline.py',
          '--config',x['configPath'],'--database',x['postgresDatabase'],'--guard-attestation',str(a.guard_attestation)]
    if a.apply:
        cmd+=['--apply','--plan-hash',x['planHash'],'--backup-root',x['backupRoot']]
        if x['seedPath'] is not None:
            cmd+=['--service-seed',x['seedPath'],'--service-seed-evidence-root','/run/ai-stand-seed-evidence']
        for account in x['accounts']:cmd+=['--account',account]
    else:cmd+=['--recover']
    result=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=False)
    if result.returncode:raise WorkerFailure(*worker_failure(result.stderr))
    if postgres_container(x)!=(cid,task_id):raise ValueError('PostgreSQL task changed during maintenance')
    if hashlib.sha256(private(own/'executor.json')).hexdigest()!=descriptor_hash:
        raise ValueError('executor descriptor changed during maintenance')


if __name__=='__main__':
    try:main()
    except Exception as e:
        code=e.code if isinstance(e,WorkerFailure) else 'executor_error'
        payload={'status':'failed','stage':'orm-worker' if isinstance(e,WorkerFailure) else 'executor',
                 'failureCode':code}
        if isinstance(e,WorkerFailure):payload['failureType']=e.failure_type
        print(json.dumps(payload,sort_keys=True),file=sys.stderr)
        raise SystemExit(1) from None
