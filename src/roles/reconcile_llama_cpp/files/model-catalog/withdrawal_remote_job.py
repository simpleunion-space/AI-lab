#!/usr/bin/env python3
"""Run one immutable node-pinned withdrawal verification job.

Callers validate all bound inputs and results. This helper only executes fixed
Swarm Config code on the specified node, attests the service scope and removes
its own uniquely-labelled temporary resources; it never creates an ack.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets as _secrets
import stat
import subprocess
import time

from probe_job import docker, inspect_one, recover_owned, resource_id
from withdrawal_owner_job import confirm_missing, remove_bounded

ID = re.compile(r'^[a-z0-9]{25}$')
IMAGE = re.compile(r'^sha256:[a-f0-9]{64}$')
SOURCE = re.compile(r'^[A-Za-z0-9._/-]+\.py$')

# This fixed bootstrap runs *on the target node*. Docker's container API is
# node-local even when both nodes are Swarm managers; the caller cannot inspect
# the target container through its own socket. The service spec pins this code,
# its task source, the node and image, and the manager validates the resulting
# identity against the completed Swarm task before accepting the response.
NODE_BOOTSTRAP = r'''import http.client,json,re,socket,subprocess,sys
class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect('/var/run/docker.sock')
def get(path):
    conn=UnixConnection('localhost',timeout=15)
    try:
        conn.request('GET',path)
        response=conn.getresponse()
        data=response.read(2*1024*1024+1)
        if response.status!=200 or len(data)>2*1024*1024: raise ValueError('node inspection failed')
        value=json.loads(data)
        if not isinstance(value,dict): raise ValueError('node inspection invalid')
        return value
    finally: conn.close()
def identity(node,image):
    hostname=socket.gethostname()
    if not re.fullmatch(r'[a-f0-9]{12,64}',hostname): raise ValueError('container hostname invalid')
    info=get('/info')
    container=get('/containers/'+hostname+'/json')
    labels=(container.get('Config') or {}).get('Labels') or {}
    cid=container.get('Id')
    sid=labels.get('com.docker.swarm.service.id')
    tid=labels.get('com.docker.swarm.task.id')
    if ((info.get('Swarm') or {}).get('NodeID')!=node
        or not isinstance(cid,str) or not re.fullmatch(r'[a-f0-9]{64}',cid)
        or not cid.startswith(hostname) or container.get('Image')!=image
        or (container.get('State') or {}).get('Running') is not True
        or not isinstance(sid,str) or not re.fullmatch(r'[a-z0-9]{25}',sid)
        or not isinstance(tid,str) or not re.fullmatch(r'[a-z0-9]{25}',tid)):
        raise ValueError('node identity differs')
    return {'serviceId':sid,'taskId':tid,'nodeId':node,'containerId':cid,'imageId':image}
try:
    if len(sys.argv)!=4: raise ValueError('bootstrap arguments invalid')
    source,node,image=sys.argv[1:]
    before=identity(node,image)
    request=json.load(open('/run/configs/remote-proof-request.json',encoding='utf-8'))
    result=subprocess.run([sys.executable,source],stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
    if result.returncode or len(result.stdout)>1024*1024: raise ValueError('task did not complete')
    value=json.loads(result.stdout)
    if not isinstance(value,dict) or value.get('version')!=1 or value.get('nonce')!=request.get('nonce'):
        raise ValueError('task response invalid')
    after=identity(node,image)
    if before!=after or ('remoteJob' in value and value['remoteJob']!=before):
        raise ValueError('task identity changed')
    value['remoteJob']=before
    print(json.dumps(value,sort_keys=True,separators=(',',':')))
except Exception:
    print('remote proof node attestation failed',file=sys.stderr)
    raise SystemExit(1)
'''


class RemoteProofOutcomeUnknown(TimeoutError):
    """A job may have completed its protected operation but its receipt is unavailable."""


def source_bytes(root, relative):
    if not isinstance(relative, str) or not SOURCE.fullmatch(relative) or '..' in Path(relative).parts:
        raise ValueError('remote proof source name is invalid')
    path = root / relative
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('remote proof source path is unsafe')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 400 * 1024:
            raise ValueError('remote proof source is invalid')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            value = stream.read(400 * 1024 + 1)
        if len(value) > 400 * 1024:
            raise ValueError('remote proof source is too large')
        return value
    finally:
        os.close(descriptor)


def run(node, image_id, task_source, files, payload, mounts, *, timeout=360, nonce=None, secrets=None, networks=None,
        python_executable='/usr/bin/python3', capabilities=()):
    secrets = [] if secrets is None else secrets
    networks = [] if networks is None else networks
    if (not isinstance(node, str) or not ID.fullmatch(node) or not isinstance(image_id, str) or not IMAGE.fullmatch(image_id)
            or not isinstance(files, tuple) or not files or len(files) > 32 or len(set(files)) != len(files)
            or task_source in files
            or not isinstance(payload, dict) or set(payload) & {'version', 'nonce', 'sourceHashes'}
            or not isinstance(mounts, list) or not mounts or len(mounts) > 5
            or not isinstance(secrets, list) or len(secrets) > 4
            or python_executable not in {'/usr/bin/python3', '/usr/local/bin/python3'}
            or not isinstance(networks, (list, tuple)) or len(networks) > 8
            or any(not isinstance(value, str) or not ID.fullmatch(value) for value in networks)
            or len(set(networks)) != len(networks)
            or type(timeout) is not int or not 30 <= timeout <= 900
            or not isinstance(capabilities, tuple)
            or capabilities not in ((), ('DAC_OVERRIDE',), ('DAC_OVERRIDE', 'CHOWN'), ('DAC_READ_SEARCH',))):
        raise ValueError('invalid remote proof parameters')
    readback = 'reconciles/llama-cpp/model-migration/chroma_node_readback_job.py'
    switch = 'reconciles/llama-cpp/model-migration/chroma_vector_switch_job.py'
    cas = 'reconciles/llama-cpp/model-catalog/embedding_cas_task.py'
    if capabilities and (task_source not in (readback, switch, cas)
            or (task_source == readback and capabilities == ('DAC_OVERRIDE', 'CHOWN')
                and payload.get('action') != 'restore-from-backup')
            or (task_source == readback and capabilities == ('DAC_READ_SEARCH',))
            or (task_source == switch and capabilities != ('DAC_OVERRIDE', 'CHOWN'))
            or (task_source == cas and capabilities != ('DAC_READ_SEARCH',))):
        raise ValueError('remote proof capabilities not permitted for task')
    expected_mounts = set()
    for item in mounts:
        if (not isinstance(item, tuple) or len(item) != 3 or not isinstance(item[0], str)
                or not isinstance(item[1], str) or type(item[2]) is not bool):
            raise ValueError('invalid remote proof mount')
        source, target, readonly = item
        if (not Path(source).is_absolute() or not Path(target).is_absolute() or '..' in Path(source).parts
                or '..' in Path(target).parts or ',' in source or ',' in target):
            raise ValueError('invalid remote proof mount path')
        expected_mounts.add(item)
    if (len(expected_mounts) != len(mounts)
            or ('/var/run/docker.sock', '/var/run/docker.sock', False) not in expected_mounts):
        raise ValueError('remote proof mount set is incomplete or duplicated')
    expected_secrets = set()
    for item in secrets:
        if (not isinstance(item, tuple) or len(item) != 5
                or not isinstance(item[0], str) or not re.fullmatch(r'[a-z0-9]{25}', item[0])
                or not isinstance(item[1], str) or not re.fullmatch(r'/run/secrets/[a-z0-9._-]{1,128}', item[1])
                or not isinstance(item[2], str) or not re.fullmatch(r'[0-9]{1,10}', item[2])
                or not isinstance(item[3], str) or not re.fullmatch(r'[0-9]{1,10}', item[3])
                or type(item[4]) is not int or item[4] not in (0o400, 0o440, 0o444)):
            raise ValueError('invalid remote proof secret reference')
        expected_secrets.add(item)
    if len(expected_secrets) != len(secrets) or len({item[1] for item in secrets}) != len(secrets):
        raise ValueError('remote proof secret references are duplicated')
    root = Path(__file__).resolve().parents[3]
    contents = {name: source_bytes(root, name) for name in files}
    task_code = source_bytes(root, task_source)
    nonce = _secrets.token_hex(12) if nonce is None else nonce
    if not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{24}', nonce):
        raise ValueError('remote proof nonce is invalid')
    request = {'version': 1, 'nonce': nonce, **payload,
               'sourceHashes': {name: hashlib.sha256(value).hexdigest() for name, value in contents.items()}}
    labels = f'ai-stand.model-probe-run={nonce}'
    entries = [('task', task_code), ('request', json.dumps(request, sort_keys=True, separators=(',', ':')).encode())]
    entries.extend((f'src-{index}', contents[name]) for index, name in enumerate(files))
    names = [f'ai-remote-proof-{label}-{nonce}' for label, _ in entries]
    config_ids = [None] * len(entries)
    attempted = [False] * len(entries)
    job_name, job_id, job_attempted = f'ai-remote-proof-{nonce}', None, False
    target_task = '/run/proof-code/' + task_source
    request_path = '/run/configs/remote-proof-request.json'

    def cleanup_resources():
        nonlocal job_id
        if job_id is None and job_attempted:
            job_id = recover_owned('service', job_name, nonce)
        if job_id is not None:
            remove_bounded('service', job_id, nonce, job_name)
        elif job_attempted:
            confirm_missing('service', name=job_name)
        for index in reversed(range(len(names))):
            identifier = config_ids[index]
            if identifier is None and attempted[index]:
                identifier = recover_owned('config', names[index], nonce)
            if identifier is not None:
                remove_bounded('config', identifier, nonce, names[index])
            elif attempted[index]:
                confirm_missing('config', name=names[index])
    try:
        for index, (_, value) in enumerate(entries):
            attempted[index] = True
            config_ids[index] = resource_id(docker(['config', 'create', '--label', labels, names[index], '-'],
                                                    input_data=value).stdout)
        args = ['service', 'create', '--name', job_name, '--label', labels, '--mode', 'replicated-job',
                '--detach=true', '--replicas', '1', '--restart-condition', 'none', '--user', '0:0',
                '--read-only', '--cap-drop', 'ALL', '--constraint', 'node.id==' + node, '--no-resolve-image']
        for capability in capabilities:
            args.extend(['--cap-add', capability])
        for network_id in networks:
            args.extend(['--network', network_id])
        for source, target, readonly in mounts:
            args.extend(['--mount', 'type=bind,source=' + source + ',target=' + target + (',readonly' if readonly else '')])
        for source, target, uid, gid, mode in secrets:
            args.extend(['--secret', 'source=' + source + ',target=' + target
                         + ',uid=' + uid + ',gid=' + gid + ',mode=' + format(mode, 'o')])
        args.extend(['--config', 'source=' + names[0] + ',target=' + target_task + ',mode=0400',
                     '--config', 'source=' + names[1] + ',target=' + request_path + ',mode=0400'])
        for index, relative in enumerate(files, 2):
            args.extend(['--config', 'source=' + names[index] + ',target=/run/proof-code/' + relative + ',mode=0400'])
        bootstrap_args = ['-c', NODE_BOOTSTRAP, target_task, node, image_id]
        args.extend(['--env', 'PYTHONDONTWRITEBYTECODE=1', '--entrypoint', python_executable, image_id,
                     *bootstrap_args])
        job_attempted = True
        job_id = resource_id(docker(args, timeout=60).stdout)
        job = inspect_one('service', job_id)
        spec = job.get('Spec') or {}
        task = spec.get('TaskTemplate') or {}
        container = task.get('ContainerSpec') or {}
        actual_mount_list = container.get('Mounts') or []
        actual_mounts = {(item.get('Source'), item.get('Target'), bool(item.get('ReadOnly', False)))
                         for item in actual_mount_list if isinstance(item, dict) and item.get('Type') == 'bind'}
        actual_secret_list = container.get('Secrets') or []
        actual_secrets = set()
        for item in actual_secret_list:
            file = item.get('File') or {} if isinstance(item, dict) else {}
            actual_secrets.add((item.get('SecretID'), file.get('Name'), str(file.get('UID')),
                                str(file.get('GID')), file.get('Mode')))
        config_refs = container.get('Configs') or []
        expected_configs = {config_ids[0]: target_task, config_ids[1]: request_path}
        expected_configs.update({config_ids[index]: '/run/proof-code/' + relative
                                 for index, relative in enumerate(files, 2)})
        found_configs = {item.get('ConfigID'): (item.get('File') or {}).get('Name')
                         for item in config_refs if isinstance(item, dict)}
        actual_networks = task.get('Networks') or []
        actual_network_ids = []
        for attachment in actual_networks:
            if (not isinstance(attachment, dict) or set(attachment) - {'Target', 'Aliases'}
                    or attachment.get('Aliases') not in (None, [])):
                raise ValueError('remote proof network attachment has unexpected options or aliases')
            actual_network_ids.append(attachment.get('Target'))
        if (spec.get('Name') != job_name or (spec.get('Labels') or {}).get('ai-stand.model-probe-run') != nonce
                or container.get('Image') != image_id or container.get('User') != '0:0'
                or container.get('ReadOnly') is not True or set(container.get('CapabilityDrop') or []) not in ({'ALL'}, {'CAP_ALL'})
                or {str(cap).removeprefix('CAP_') for cap in (container.get('CapabilityAdd') or [])} != set(capabilities)
                or len(container.get('CapabilityAdd') or []) != len(capabilities)
                or len(actual_mount_list) != len(mounts)
                or actual_mounts != expected_mounts
                or actual_secrets != expected_secrets
                or found_configs != expected_configs
                or any((item.get('File') or {}).get('Mode') != 0o400 for item in config_refs)
                or (spec.get('EndpointSpec') or {}).get('Ports')
                or actual_network_ids != list(networks)
                or (task.get('Placement') or {}).get('Constraints') != ['node.id==' + node]
                or container.get('Command') != [python_executable] or container.get('Args') != bootstrap_args):
            raise ValueError('remote proof job scope differs')
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tasks = docker(['service', 'ps', '--no-trunc', '--quiet', job_id]).stdout.decode('ascii').split()
            if len(tasks) > 1:
                raise ValueError('remote proof has multiple tasks')
            if tasks:
                current = inspect_one('task', tasks[0])
                current_node = current.get('NodeID')
                if current.get('ServiceID') != job_id or (current_node and current_node != node):
                    raise ValueError('remote proof ran on the wrong node')
                state = (current.get('Status') or {}).get('State')
                if state == 'complete' and current_node == node:
                    break
                if state in {'failed', 'rejected', 'orphaned', 'shutdown'}:
                    raise RemoteProofOutcomeUnknown('remote proof job failed with an unknown outcome')
            time.sleep(1)
        else:
            raise RemoteProofOutcomeUnknown('remote proof job timed out with an unknown outcome')
        if inspect_one('service', job_id).get('Spec') != spec:
            raise ValueError('remote proof job changed')
        status = current.get('Status') or {}
        container_id = (status.get('ContainerStatus') or {}).get('ContainerID', '')
        if not re.fullmatch(r'[a-f0-9]{64}', str(container_id)):
            raise ValueError('remote proof completed task has no exact container identity')
        if ((current.get('Spec') or {}).get('ContainerSpec', {}).get('Image') != image_id
                or current.get('DesiredState') != 'complete'):
            raise ValueError('remote proof completed task image or state differs')
        try:
            result = json.loads(docker(['service', 'logs', '--raw', job_id]).stdout)
        except (ValueError, UnicodeError) as error:
            raise RemoteProofOutcomeUnknown('remote proof response is unavailable after task completion') from error
        if not isinstance(result, dict) or result.get('version') != 1 or result.get('nonce') != nonce:
            raise RemoteProofOutcomeUnknown('remote proof response is not bound to the completed job')
        remote_job = result.get('remoteJob')
        if not isinstance(remote_job, dict) or (remote_job.get('serviceId') != job_id
                or remote_job.get('taskId') != current.get('ID') or remote_job.get('nodeId') != node
                or remote_job.get('containerId') != container_id or remote_job.get('imageId') != image_id):
            raise RemoteProofOutcomeUnknown('remote proof response runtime identity differs from the attested task')
        result['remoteJob'] = {'serviceId': job_id, 'taskId': current.get('ID'), 'nodeId': node,
                               'containerId': container_id, 'imageId': image_id}
        if any(source_bytes(root, name) != contents[name] for name in files) or source_bytes(root, task_source) != task_code:
            raise RemoteProofOutcomeUnknown('remote proof source changed after operation execution')
        return result
    except RemoteProofOutcomeUnknown:
        raise
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        if job_attempted:
            raise RemoteProofOutcomeUnknown('remote proof job ended without a confirmed result') from error
        raise
    finally:
        try:
            cleanup_resources()
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            if job_attempted:
                raise RemoteProofOutcomeUnknown('remote proof cleanup ended with an unknown operation result') from error
            raise
