#!/usr/bin/env python3
"""Guard a short offline Authentik attributes migration maintenance window.

This host-side guard changes only the replica counts of the two exact Swarm
services selected by ID. A separately installed, root-owned pinned executor
must run the verified ORM worker with only DB network and protected mounts.
The guard never receives account attributes or credentials. It journals the
original service specs and provides an explicit crash-recovery path.
"""
from __future__ import annotations
import argparse, copy, fcntl, hashlib, json, os, re, stat, subprocess, sys, tempfile, time
from pathlib import Path
sys.dont_write_bytecode=True

ID=re.compile(r'^[a-z0-9]{25}$')
SHA=re.compile(r'^[a-f0-9]{64}$')
ACTIVE={'new','pending','assigned','accepted','preparing','ready','starting','running'}
SAFE_FAILURE_CODES={'database_sessions_not_drained','database_client_appeared_during_fence',
    'database_fence_precondition_failed','database_driver_error','database_integrity_error',
    'account_plan_changed','selected_accounts_unavailable','post_save_verification_failed',
    'attribute_configuration_error','migration_error','worker_dependency_error','worker_io_error',
    'worker_programming_error','worker_validation_error','worker_runtime_error','worker_error',
    'executor_error'}
SAFE_FAILURE_TYPES=frozenset({
    'unknown','OperationalError','InterfaceError','DatabaseError','IntegrityError','DataError',
    'InternalError','NotSupportedError','ImportError','ModuleNotFoundError','OSError','PermissionError',
    'TimeoutError','TypeError','KeyError','AttributeError','IndexError','NameError','AssertionError',
    'ValueError','RuntimeError','ImproperlyConfigured','AppRegistryNotReady','ConnectionDoesNotExist',
    'MigrationError','ValidationError','SystemExit','SyntaxError',
})


class ExecutorFailure(ValueError):
    def __init__(self,stage,code,failure_type='unknown'):
        self.stage=stage
        self.code=code
        self.failure_type=failure_type
        super().__init__('offline migration executor failed')


def executor_failure(stderr):
    if not isinstance(stderr,bytes) or len(stderr)>8192:return None
    for line in stderr.splitlines():
        try:value=json.loads(line)
        except (json.JSONDecodeError,UnicodeDecodeError):continue
        valid_keys={'status','stage','failureCode'}
        if isinstance(value,dict) and 'failureType' in value:valid_keys.add('failureType')
        if (isinstance(value,dict) and set(value)==valid_keys
                and value['status']=='failed' and value['stage'] in {'orm-worker','executor'}
                and value['failureCode'] in SAFE_FAILURE_CODES
                and value.get('failureType','unknown') in SAFE_FAILURE_TYPES):
            return value['stage'],value['failureCode'],value.get('failureType','unknown')
    return None


def canonical(v): return json.dumps(v,sort_keys=True,separators=(',',':')).encode()
def docker(args):
    p=subprocess.run(['docker',*args],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60,check=False)
    if p.returncode or len(p.stdout)>8*1024*1024: raise ValueError('Swarm inspection or operation failed')
    return p.stdout

def scale_service(ident,replicas):
    if not ID.fullmatch(ident) or type(replicas) is not int or not 0<=replicas<=16:
        raise ValueError('invalid service scale request')
    # The default CLI waits up to 600 seconds for convergence. The guard owns
    # bounded readiness checks, so return after the versioned Swarm update.
    docker(['service','scale','--detach',ident+'='+str(replicas)])

def inspect(kind,ident):
    rows=json.loads(docker(['inspect','--type',kind,ident]))
    if not isinstance(rows,list) or len(rows)!=1 or not isinstance(rows[0],dict): raise ValueError('ambiguous Swarm resource')
    return rows[0]

def protected_dir(path):
    path=Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('unsafe protected maintenance directory')
    info=path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o700:
        raise ValueError('maintenance directory must be root-owned 0700')
    return path

def protected_file(path):
    path=Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)): raise ValueError('unsafe protected file path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>2*1024*1024:
            raise ValueError('protected file must be root-owned 0600')
        with os.fdopen(fd,'rb',closefd=False) as stream: return stream.read()
    finally: os.close(fd)

def write_private(path,value,*,create=False):
    path=Path(path);protected_dir(path.parent)
    if path.is_symlink(): raise ValueError('unsafe journal path')
    if create and path.exists(): raise ValueError('maintenance journal already exists')
    if path.exists(): protected_file(path)
    fd,tmp=tempfile.mkstemp(prefix='.maintenance-',dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(canonical(value)+b'\n');stream.flush();os.fsync(stream.fileno())
        if create:
            os.link(tmp,path);os.unlink(tmp)
        else: os.replace(tmp,path)
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def check_executor(path,expected,config_sha=None):
    path=Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)) or not SHA.fullmatch(expected):
        raise ValueError('invalid executor pin')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o022
                or not info.st_mode & stat.S_IXUSR or info.st_size>2*1024*1024):
            raise ValueError('executor must be root-owned and not group/world writable')
        with os.fdopen(fd,'rb',closefd=False) as stream: found=hashlib.sha256(stream.read()).hexdigest()
        if found!=expected: raise ValueError('executor SHA differs from approved pin')
    finally: os.close(fd)
    for parent in path.parents:
        info=parent.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:
            raise ValueError('executor parent directory is not root controlled')
    if config_sha is not None:
        if not SHA.fullmatch(config_sha) or hashlib.sha256(protected_file(path.parent/'executor.json')).hexdigest()!=config_sha:
            raise ValueError('executor descriptor differs from approved pin')


def service_snapshot(role,ident):
    if not ID.fullmatch(ident): raise ValueError('service must be specified by exact full ID')
    obj=inspect('service',ident);spec=obj.get('Spec') or {};mode=spec.get('Mode') or {}
    replicas=(mode.get('Replicated') or {}).get('Replicas')
    if (obj.get('ID')!=ident or type(replicas) is not int or not 1<=replicas<=16
            or not isinstance((obj.get('Version') or {}).get('Index'),int)):
        raise ValueError('selected service is not a running replicated Swarm service')
    return {'role':role,'id':ident,'version':obj['Version']['Index'],'spec':spec,'replicas':replicas}

def equivalent(a,b):
    a=copy.deepcopy(a);b=copy.deepcopy(b)
    for item in (a,b):
        try: item['Mode']['Replicated']['Replicas']=0
        except (KeyError,TypeError): return False
    return a==b

def assert_held(records,allow_original=False):
    for item in records:
        obj=inspect('service',item['id']);spec=obj.get('Spec') or {}
        replicas=((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas')
        if (obj.get('ID')!=item['id'] or not equivalent(spec,item['spec'])
                or (replicas!=0 and not (allow_original and replicas==item['replicas']))):
            raise ValueError('maintenance service ID, spec or replicas drifted')
        if replicas==0:
            ids=docker(['service','ps','--no-trunc','--quiet',item['id']]).decode('ascii').split()
            for ident in ids:
                if not ID.fullmatch(ident): raise ValueError('invalid Swarm task ID')
                task=inspect('task',ident)
                if task.get('ServiceID')!=item['id']: raise ValueError('task service binding changed')
                if (task.get('Status') or {}).get('State') in ACTIVE:
                    raise ValueError('Authentik service still has an active task')

def await_held(records,timeout=120):
    deadline=time.monotonic()+timeout
    while True:
        try: assert_held(records);return
        except ValueError:
            if time.monotonic()>=deadline: raise
            time.sleep(1)

def await_stopped_or_original(records,timeout=120):
    """Wait until each exact service is either untouched or fully stopped."""
    deadline=time.monotonic()+timeout
    while True:
        try: assert_held(records,allow_original=True);return
        except ValueError:
            if time.monotonic()>=deadline: raise
            time.sleep(1)

def assert_restored(records):
    local=docker(['info','--format','{{.Swarm.NodeID}}']).decode('ascii').strip()
    if not ID.fullmatch(local): raise ValueError('local Swarm node identity is invalid')
    for item in records:
        obj=inspect('service',item['id']);spec=obj.get('Spec') or {}
        replicas=((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas')
        if obj.get('ID')!=item['id'] or not equivalent(spec,item['spec']) or replicas!=item['replicas']:
            raise ValueError('restored Authentik service identity or spec differs')
        task_ids=docker(['service','ps','--no-trunc','--quiet','--filter','desired-state=running',item['id']]).decode('ascii').split()
        if len(task_ids)!=item['replicas'] or any(not ID.fullmatch(task_id) for task_id in task_ids):
            raise ValueError('restored Authentik task count differs')
        for task_id in task_ids:
            task=inspect('task',task_id);status=task.get('Status') or {}
            container_id=(status.get('ContainerStatus') or {}).get('ContainerID')
            if (task.get('ID')!=task_id or task.get('ServiceID')!=item['id'] or task.get('NodeID')!=local
                    or task.get('DesiredState')!='running' or status.get('State')!='running'
                    or not isinstance(container_id,str) or not re.fullmatch(r'[a-f0-9]{64}',container_id)):
                raise ValueError('restored Authentik task is not running on this node')
            container=inspect('container',container_id);state=container.get('State') or {}
            labels=(container.get('Config') or {}).get('Labels') or {}
            if (container.get('Id')!=container_id or state.get('Running') is not True
                    or labels.get('com.docker.swarm.service.id')!=item['id']
                    or labels.get('com.docker.swarm.task.id')!=task_id):
                raise ValueError('restored Authentik container differs from its Swarm task')
            health=(state.get('Health') or {}).get('Status')
            if health is not None and health!='healthy':
                raise ValueError('restored Authentik container is not healthy')

def await_restored(records,timeout=600):
    deadline=time.monotonic()+timeout
    while True:
        try: assert_restored(records);return
        except ValueError:
            if time.monotonic()>=deadline: raise
            time.sleep(1)

def attest(directory,database,records):
    assert_held(records)
    path=directory/'guard-attestation.json'
    write_private(path,{'version':1,'database':database,'verifiedAt':int(time.time()),
                        'services':[{'role':r['role'],'id':r['id'],'desiredReplicas':0,'activeTasks':0} for r in records]})
    return path

def run_executor(executor,sha,config_sha,operation,attestation,records):
    check_executor(executor,sha,config_sha);assert_held(records)
    process=subprocess.Popen([str(executor),'--'+operation,'--guard-attestation',str(attestation)],
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
        env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
             'LANG':'C.UTF-8'},close_fds=True)
    try:
        while process.poll() is None:
            assert_held(records)
            try: process.wait(timeout=1)
            except subprocess.TimeoutExpired: pass
        assert_held(records)
        _,stderr=process.communicate()
        if process.returncode!=0:
            failure=executor_failure(stderr)
            if failure is not None:raise ExecutorFailure(*failure)
            raise ValueError('offline migration executor failed')
    finally:
        if process.poll() is None:
            process.terminate()
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill();process.wait()
            process.communicate()

def restore(records):
    assert_held(records,allow_original=True)
    for item in records:
        state=inspect('service',item['id'])
        current=state['Spec']['Mode']['Replicated']['Replicas']
        if current==0:
            scale_service(item['id'],item['replicas'])
    await_restored(records)


def quiesce_for_recovery(records):
    """Stop only pinned specs, including a partial stop left by an interrupted apply."""
    await_stopped_or_original(records)
    for item in records:
        live=inspect('service',item['id']);spec=live.get('Spec') or {}
        replicas=((spec.get('Mode') or {}).get('Replicated') or {}).get('Replicas')
        if live.get('ID')!=item['id'] or not equivalent(spec,item['spec']):
            raise ValueError('service changed during recovery')
        if replicas==item['replicas']:
            scale_service(item['id'],0)
    await_held(records)

def recover_database_and_restore(directory,database,executor,executor_sha,config_sha,records):
    """Reopen a possibly fenced DB, then restore and health-check both services."""
    quiesce_for_recovery(records)
    attestation=attest(directory,database,records)
    run_executor(executor,executor_sha,config_sha,'recover',attestation,records)
    restore(records)

def recover_after_apply_failure(failed_phase,directory,database,executor,executor_sha,config_sha,records):
    """Automatically restore a caught failure; process-loss recovery stays explicit."""
    if failed_phase in {'prepared','quiesced'}:
        await_stopped_or_original(records)
        restore(records)
        return
    recover_database_and_restore(directory,database,executor,executor_sha,config_sha,records)

def stop_services(records):
    """Stop every pinned service only after its exact spec/version check."""
    for item in records:
        live=inspect('service',item['id'])
        if live.get('Version',{}).get('Index')!=item['version'] or live.get('Spec')!=item['spec']:
            raise ValueError('service changed before stop')
        scale_service(item['id'],0)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--server-id',required=True);p.add_argument('--worker-id',required=True)
    p.add_argument('--database',required=True);p.add_argument('--executor',type=Path,required=True)
    p.add_argument('--executor-sha256',required=True);p.add_argument('--journal-dir',type=Path,required=True)
    p.add_argument('--executor-config-sha256',required=True)
    mode=p.add_mutually_exclusive_group(required=True);mode.add_argument('--plan',action='store_true');mode.add_argument('--apply',action='store_true');mode.add_argument('--recover',action='store_true')
    p.add_argument('--plan-hash');a=p.parse_args()
    if os.geteuid()!=0 or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]{0,62}',a.database) or a.server_id==a.worker_id:
        raise ValueError('invalid root, database, or service selection')
    directory=protected_dir(a.journal_dir);check_executor(a.executor,a.executor_sha256,a.executor_config_sha256)
    # The lock is provisioned before planning, so --plan is read-only.
    lock_fd=os.open(directory/'host-guard.lock',os.O_RDWR|os.O_NOFOLLOW)
    try:
        info=os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600:
            raise ValueError('unsafe host guard lock')
        fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        journal_path=directory/'journal.json'
        if a.recover:
            journal=json.loads(protected_file(journal_path))
            if (journal['database']!=a.database or journal['executor']!=str(a.executor)
                    or journal['executorSha256']!=a.executor_sha256
                    or journal['executorConfigSha256']!=a.executor_config_sha256
                    or [r['id'] for r in journal['services']]!=[a.server_id,a.worker_id]):
                raise ValueError('recovery does not match protected journal')
            records=journal['services']
            recover_database_and_restore(directory,a.database,a.executor,a.executor_sha256,
                                         a.executor_config_sha256,records)
            journal['status']='restored';write_private(journal_path,journal)
            print(json.dumps({'status':'restored'}));return
        records=[service_snapshot('server',a.server_id),service_snapshot('worker',a.worker_id)]
        base={'version':1,'database':a.database,'executor':str(a.executor),'executorSha256':a.executor_sha256,
              'executorConfigSha256':a.executor_config_sha256,'services':records}
        digest=hashlib.sha256(canonical(base)).hexdigest()
        if a.plan:
            print(json.dumps({'status':'planned','planHash':digest,'services':[{'role':r['role'],'id':r['id'],'replicas':r['replicas']} for r in records]}));return
        if not SHA.fullmatch(a.plan_hash or '') or a.plan_hash!=digest: raise ValueError('maintenance plan no longer matches')
        journal={**base,'planHash':digest,'status':'prepared'};write_private(journal_path,journal,create=True)
        try:
            stop_services(records)
            await_held(records)
            journal['status']='quiesced';write_private(journal_path,journal)
            attestation=attest(directory,a.database,records)
            journal['status']='executor-started';write_private(journal_path,journal)
            run_executor(a.executor,a.executor_sha256,a.executor_config_sha256,'apply',attestation,records)
            # Even after success, independently check the DB fence is open.
            attestation=attest(directory,a.database,records)
            run_executor(a.executor,a.executor_sha256,a.executor_config_sha256,'recover',attestation,records)
            journal['status']='database-recovered';write_private(journal_path,journal)
            restore(records)
            journal['status']='restored';write_private(journal_path,journal)
        except Exception as error:
            failed_phase=journal.get('status','unknown')
            journal['status']='recovery-required'
            journal['failurePhase']=failed_phase
            if isinstance(error,ExecutorFailure):
                journal['failureStage']=error.stage
                journal['failureCode']=error.code
                journal['failureType']=error.failure_type
            write_private(journal_path,journal)
            try:
                recover_after_apply_failure(failed_phase,directory,a.database,a.executor,
                                           a.executor_sha256,a.executor_config_sha256,records)
            except Exception:
                journal['status']='recovery-required';write_private(journal_path,journal)
                raise
            journal['status']='restored';write_private(journal_path,journal)
            result={'status':'restored','migration':'failed','failurePhase':failed_phase}
            if isinstance(error,ExecutorFailure):
                result.update({'failureStage':error.stage,'failureCode':error.code,'failureType':error.failure_type})
            print(json.dumps(result,sort_keys=True))
            raise
        print(json.dumps({'status':'restored','migration':'completed'}))
    finally:
        os.close(lock_fd)
if __name__=='__main__':
    try: main()
    except Exception as error:
        print('Authentik maintenance guard failed: '+type(error).__name__,file=sys.stderr)
        raise SystemExit(1) from None
