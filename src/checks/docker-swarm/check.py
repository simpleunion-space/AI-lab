"""Read-only checks for operating system, Docker, storage and accelerator."""
import json
from pathlib import Path

from _shared.common import report, ssh_python

REMOTE = r'''
import base64,glob,json,os,platform,shutil,subprocess,sys
from pathlib import Path
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
def active(name):
 r=subprocess.run(['systemctl','is-active','--quiet',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 return r.returncode==0
def docker_info():
 try:
  r=subprocess.run(['docker','info','--format','{{json .Swarm}}'],capture_output=True,text=True,timeout=15,check=True)
  v=json.loads(r.stdout)
  return v.get('LocalNodeState')=='active'
 except (OSError,ValueError,subprocess.SubprocessError): return False
def gpu_ready():
 if p['accelerator']=='cpu': return True
 if p['accelerator']=='amd':
  cards=glob.glob('/sys/class/drm/card[0-9]*/device/vendor')
  try: amd=any(Path(f).read_text().strip()=='0x1002' for f in cards)
  except OSError: return False
  return amd and Path('/dev/kfd').exists() and Path('/sys/module/amdgpu').is_dir()
 return shutil.which('nvidia-smi') is not None and subprocess.run(['nvidia-smi','-L'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
storage=Path(p['storage'])
try: free=storage.is_dir() and os.statvfs(storage).f_bavail>0
except OSError: free=False
out={'linux':platform.system()=='Linux','docker':active('docker'),'containerd':active('containerd'),
     'swarm':docker_info(),'storage':free,'gpu':gpu_ready()}
print(json.dumps(out,sort_keys=True))
'''


def check(profile: dict) -> bool:
    okay = True
    payload = json.dumps({'storage': profile['storage']['root'],
                          'accelerator': profile.get('inference', {}).get('accelerator', 'cpu')})
    for name, node in profile['nodes'].items():
        success, result = ssh_python(node, REMOTE, payload)
        if not success:
            report('host', name, result, False)
            okay = False
            continue
        try:
            checks = json.loads(result)
            if set(checks) != {'linux', 'docker', 'containerd', 'swarm', 'storage', 'gpu'}:
                raise ValueError('invalid check results')
        except (ValueError, TypeError):
            report('host', name, 'invalid check results', False)
            okay = False
            continue
        for label, value in checks.items():
            passed = value is True
            report('host', name, label, passed)
            okay &= passed
    return okay


if __name__ == '__main__':
    import sys
    sys.exit(0 if check(json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))) else 1)
