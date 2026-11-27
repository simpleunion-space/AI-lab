import json

from _shared.common import report, ssh_python
from _shared.reconcile import check as check_service


SANDBOX = r"""
import base64
import json
from pathlib import Path
import re
import subprocess
import sys

p = json.loads(base64.urlsafe_b64decode(sys.argv[1]))
result = {"pids": False, "ssh": False}

def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.DEVNULL, timeout=12)

try:
    manifest = Path(p["storage"]) / "ai-stand-data/openclaw-tenants/manifest.json"
    tenants = json.loads(manifest.read_bytes())["tenants"]
    user, = (key for key, value in tenants.items() if value.get("username") == "test-user")
    if not re.fullmatch(r"[a-f0-9]{24}", user):
        raise ValueError("invalid test tenant identity")

    def owned_container(kind):
        service = f"{p['stack']}_{kind}-{user}"
        container, = docker("ps", "--quiet", "--filter", f"label=com.docker.swarm.service.name={service}").split()
        if not re.fullmatch(r"[a-f0-9]{12,64}", container):
            raise ValueError("invalid owned container")
        return container

    sandbox = owned_container("sandbox")
    gateway = owned_container("gateway")
    result["pids"] = docker("inspect", "--format", "{{.HostConfig.PidsLimit}}", sandbox).strip() == "256"
    docker("exec", "--user", "10000:20000", gateway, "/usr/local/bin/openclaw-sandbox-ssh",
           "-a", "-T", "-o", "ConnectTimeout=5", f"sandbox-{user}", "/bin/true")
    result["ssh"] = True
except (OSError, ValueError, KeyError, subprocess.SubprocessError):
    pass
print(json.dumps(result))
"""


def check(profile: dict) -> bool:
    if not check_service(profile, "openclaw-reconcile"):
        return False
    nodes = [item for item in profile["nodes"].values() if (item.get("labels") or {}).get("ai-stand.openclaw") is True]
    if len(nodes) != 1:
        report("reconcile", "openclaw-reconcile", "test_user_sandbox", False, "sandbox_owner_missing_or_ambiguous")
        return False
    payload = json.dumps({"stack": profile.get("openclawPlacement", {}).get("tenantStack", profile["stack"] + "-openclaw"),
                          "storage": profile["storage"]["root"]})
    success, output = ssh_python(nodes[0], SANDBOX, payload)
    try:
        result = json.loads(output) if success else {}
    except ValueError:
        result = {}
    pids = result.get("pids") is True
    ssh = result.get("ssh") is True
    report("reconcile", "openclaw-reconcile", "test_user_sandbox_pids", pids)
    report("reconcile", "openclaw-reconcile", "test_user_sandbox_ssh", ssh)
    return pids and ssh
