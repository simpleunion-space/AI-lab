"""Swarm-backed probes for the narrow Agentgateway configuration transaction.

These adapters do not change the service. The caller supplies the existing MCP
reconciler module and DockerEngineAPI; no production entry point is wired here.
"""
from __future__ import annotations

import json
import datetime
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import secrets
import stat
import time
from typing import Any
from urllib.parse import quote


class ProbeError(RuntimeError):
    pass


def protected_manifest(path: Path, mcp: Any) -> dict:
    """Call only under both host locks; never accept a missing or symlink file."""
    if path.parent.is_symlink():
        raise ProbeError("MCP manifest directory is unsafe")
    try:
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_gid != 0 or parent.st_mode & 0o077:
            raise ProbeError("MCP manifest directory is unsafe")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or info.st_mode & 0o077 or info.st_size > 16 * 1024 * 1024):
                raise ProbeError("MCP manifest is unsafe")
            raw = stream.read()
        value = json.loads(raw)
        parsed = mcp.read_manifest(path)
        if value != parsed:
            raise ProbeError("MCP manifest changed while read")
        return value
    except (OSError, ValueError, TypeError) as error:
        raise ProbeError("MCP manifest is unavailable") from error


def protected_reconcile_snapshot(path: Path, mcp: Any, enabled_kinds: set[str]) -> dict:
    """Match current manifest, last-good and profile while both locks are held."""
    manifest = protected_manifest(path, mcp)
    snapshot = mcp.read_last_good(path.parent / "last-good.json")
    previous = mcp._read_previous_profile(path.parent / "status.json")
    if (not isinstance(snapshot, dict) or not isinstance(previous, set)
            or snapshot.get("manifestPayloadSha256") != mcp.manifest_payload_digest(manifest)):
        raise ProbeError("MCP manifest has no matching protected last-good snapshot")
    previous_kinds = {kind for kind in ("jira", "confluence", "imap", "webdav", "exchange")
                      if kind + "-mcp" in previous}
    if previous_kinds != enabled_kinds:
        raise ProbeError("MCP profile changed; separate the gateway and MCP transitions")
    return manifest


def mcp_writer_snapshot(api: Any, stack: str, expected_image: str) -> dict:
    """Attest the running local MCP writer, its image and task generation."""
    if (not re.fullmatch(r"[A-Za-z0-9_-]+", stack) or not isinstance(expected_image, str)
            or not (re.fullmatch(r"[^\s]+@sha256:[a-f0-9]{64}", expected_image)
                    or (re.fullmatch(r"[^\s]+:[A-Za-z0-9_.-]+", expected_image)
                        and not expected_image.endswith(":latest")))):
        raise ProbeError("MCP probe image must be pinned")
    name = stack + "_mcp-reconcile"
    service = api.inspect_service(name)
    if not isinstance(service, dict):
        raise ProbeError("MCP reconcile service unavailable")
    spec = service.get("Spec") or {}
    template = spec.get("TaskTemplate") or {}
    labels = spec.get("Labels") or {}
    if (spec.get("Name") != name or labels.get("com.docker.stack.namespace") != stack
            or labels.get("ai-stand.reconcile") != "mcp-reconcile"
            or ((spec.get("Mode") or {}).get("Replicated") or {}).get("Replicas") != 1
            or ((template.get("ContainerSpec") or {}).get("Image")) != expected_image
            or not isinstance(service.get("ID"), str)):
        raise ProbeError("MCP reconcile image or service mismatch")
    info = api.request("GET", "/info")
    node = ((info.get("Swarm") or {}).get("NodeID")) if isinstance(info, dict) else None
    filters = quote(json.dumps({"service": [service["ID"]], "desired-state": ["running"]}, separators=(",", ":")))
    tasks = api.request("GET", "/tasks?filters=" + filters)
    rows = [item for item in tasks if isinstance(item, dict) and item.get("DesiredState") == "running"
            and (item.get("Status") or {}).get("State") == "running"] if isinstance(tasks, list) else []
    if len(rows) != 1 or rows[0].get("NodeID") != node or not node or rows[0].get("ServiceID") != service["ID"]:
        raise ProbeError("MCP reconcile task is not running locally")
    task = rows[0]
    if (((task.get("Spec") or {}).get("ContainerSpec") or {}).get("Image")) != expected_image:
        raise ProbeError("MCP reconcile task image differs from service")
    task_spec = task.get("Spec") or {}
    task_container = task_spec.get("ContainerSpec") or {}
    service_container = template.get("ContainerSpec") or {}
    if task_spec.get("ForceUpdate", 0) != template.get("ForceUpdate", 0):
        raise ProbeError("MCP reconcile task generation differs from service")
    for key in ("AI_STAND_REPO", "AGENTGATEWAY_CONFIG_SOURCE", "AGENTGATEWAY_CONFIG_TARGET"):
        expected = [item for item in service_container.get("Env", []) if item.startswith(key + "=")]
        actual = [item for item in task_container.get("Env", []) if item.startswith(key + "=")]
        if len(expected) != 1 or actual != expected:
            raise ProbeError("MCP reconcile task source differs from service")
    if task_container.get("Args") != service_container.get("Args"):
        raise ProbeError("MCP reconcile task command differs from service")
    if (task_container.get("Healthcheck") or {}).get("Test") != (service_container.get("Healthcheck") or {}).get("Test"):
        raise ProbeError("MCP reconcile task healthcheck differs from service")
    def repo_mount(container: dict) -> list[tuple]:
        sources = [item[len("AI_STAND_REPO="):] for item in container.get("Env", [])
                   if item.startswith("AI_STAND_REPO=")]
        if len(sources) != 1 or not isinstance(container.get("Mounts"), list):
            raise ProbeError("MCP reconcile task release mount invalid")
        repo = sources[0]
        return [(m.get("Source"), m.get("Target"), m.get("ReadOnly")) for m in container["Mounts"]
                if isinstance(m, dict) and m.get("Type") == "bind" and m.get("Target") == repo]
    if repo_mount(task_container) != repo_mount(service_container) or len(repo_mount(service_container)) != 1:
        raise ProbeError("MCP reconcile task release mount differs from service")
    cid = ((task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID")
    if not isinstance(cid, str) or not isinstance(task.get("ID"), str):
        raise ProbeError("MCP reconcile container identity invalid")
    container = api.request("GET", "/containers/" + quote(cid, safe="") + "/json")
    config = container.get("Config") if isinstance(container, dict) else None
    image_id = container.get("Image") if isinstance(container, dict) else None
    container_labels = config.get("Labels") if isinstance(config, dict) else None
    if (not isinstance(container, dict) or container.get("Id") != cid or not (container.get("State") or {}).get("Running")
            or not isinstance(config, dict) or config.get("Image") != expected_image or not isinstance(container_labels, dict)
            or container_labels.get("com.docker.swarm.service.id") != service["ID"]
            or container_labels.get("com.docker.swarm.task.id") != task["ID"]
            or not isinstance(image_id, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)):
        raise ProbeError("MCP reconcile running image identity invalid")
    local_image = api.request("GET", "/images/" + quote(image_id, safe="") + "/json")
    if not isinstance(local_image, dict) or local_image.get("Id") != image_id:
        raise ProbeError("MCP reconcile image is not present locally")
    after = api.inspect_service(name)
    if not isinstance(after, dict) or after.get("ID") != service["ID"] or after.get("Spec") != spec:
        raise ProbeError("MCP reconcile service changed during image verification")
    return {"service": service, "taskId": task["ID"], "containerId": cid, "nodeId": node, "imageId": image_id}


def existing_reconcile_image_id(api: Any, stack: str, expected_image: str) -> str:
    return mcp_writer_snapshot(api, stack, expected_image)["imageId"]


def protected_recovery_image_id(api: Any, journal: dict, expected_image: str) -> str:
    writer = journal.get("writer") if isinstance(journal, dict) else None
    original = writer.get("oldSpec") if isinstance(writer, dict) else None
    image_id = writer.get("imageId") if isinstance(writer, dict) else None
    if (not isinstance(original, dict) or not isinstance(image_id, str)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)
            or (((original.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Image")) != expected_image):
        raise ProbeError("protected journal does not identify the MCP image")
    local = api.request("GET", "/images/" + quote(image_id, safe="") + "/json")
    if not isinstance(local, dict) or local.get("Id") != image_id:
        raise ProbeError("journalled MCP image is not present locally")
    return image_id


def writer_spec_for_release(spec: dict, new_repo: str, config_target: str) -> dict:
    """Rewrite exactly the MCP writer's immutable release references."""
    import copy
    new = PurePosixPath(new_repo)
    if not new.is_absolute() or ".." in new.parts or str(new) != new_repo:
        raise ProbeError("new MCP source path invalid")
    value = copy.deepcopy(spec)
    task = value.get("TaskTemplate")
    container = task.get("ContainerSpec") if isinstance(task, dict) else None
    if not isinstance(container, dict):
        raise ProbeError("MCP writer container specification invalid")
    env = container.get("Env")
    if not isinstance(env, list) or any(not isinstance(item, str) for item in env):
        raise ProbeError("MCP writer environment invalid")
    def get_env(key: str) -> str:
        values = [item[len(key)+1:] for item in env if item.startswith(key + "=")]
        if len(values) != 1:
            raise ProbeError("MCP writer release identity ambiguous")
        return values[0]
    old_repo = get_env("AI_STAND_REPO")
    old = PurePosixPath(old_repo)
    target = PurePosixPath(config_target)
    old_target = get_env("AGENTGATEWAY_CONFIG_TARGET")
    legacy_target = str(target.parent.parent / "config.yaml")
    if (not old.is_absolute() or ".." in old.parts or str(old) != old_repo
            or get_env("AGENTGATEWAY_CONFIG_SOURCE") != str(old / "components/agentgateway/config.yaml")
            or not target.is_absolute() or ".." in target.parts or str(target) != config_target
            or target.name != "config.yaml" or target.parent.name != "server"
            or old_target not in {config_target, legacy_target}):
        raise ProbeError("MCP writer old release invalid")
    mounts = container.get("Mounts")
    if not isinstance(mounts, list):
        raise ProbeError("MCP writer release mount missing")
    target = [item for item in mounts if isinstance(item, dict) and item.get("Type") == "bind"
              and item.get("Source") == old_repo and item.get("Target") == old_repo
              and item.get("ReadOnly") is True]
    if len(target) != 1:
        raise ProbeError("MCP writer release mount ambiguous")
    command = str(old / "reconciles/mcp-reconcile/reconcile.py")
    health = str(old / "reconciles/_shared/runtime.py")
    if container.get("Args") != [command] or (container.get("Healthcheck") or {}).get("Test") != [
            "CMD", "/usr/bin/python3", health, "healthcheck"]:
        raise ProbeError("MCP writer command or healthcheck differs from expected")
    if old_repo == new_repo and old_target == config_target:
        return value
    target[0]["Source"] = new_repo
    target[0]["Target"] = new_repo
    container["Env"] = [("AI_STAND_REPO=" + new_repo if item.startswith("AI_STAND_REPO=") else
                         "AGENTGATEWAY_CONFIG_SOURCE=" + str(new / "components/agentgateway/config.yaml")
                         if item.startswith("AGENTGATEWAY_CONFIG_SOURCE=") else
                         "AGENTGATEWAY_CONFIG_TARGET=" + config_target
                         if item.startswith("AGENTGATEWAY_CONFIG_TARGET=") else item) for item in env]
    container["Args"] = [str(new / "reconciles/mcp-reconcile/reconcile.py")]
    container["Healthcheck"]["Test"][2] = str(new / "reconciles/_shared/runtime.py")
    if old_repo != new_repo and old_repo in json.dumps(value, sort_keys=True):
        raise ProbeError("unhandled MCP writer release reference")
    force = task.get("ForceUpdate", 0)
    if type(force) is not int or force < 0:
        raise ProbeError("MCP writer force update invalid")
    task["ForceUpdate"] = force + 1
    return value


class McpWriter:
    def __init__(self, api: Any, stack: str, expected_image: str, image_id: str, new_repo: str, config_target: str,
                 verify: Any, *, timeout: int = 180):
        if not isinstance(image_id, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
            raise ProbeError("MCP writer image ID invalid")
        self.api, self.stack, self.expected_image, self.image_id, self.new_repo, self.config_target, self.verify, self.timeout = (
            api, stack, expected_image, image_id, new_repo, config_target, verify, timeout)

    def snapshot(self) -> dict:
        snapshot = mcp_writer_snapshot(self.api, self.stack, self.expected_image)
        if snapshot["imageId"] != self.image_id:
            raise ProbeError("MCP writer image ID changed")
        return snapshot

    def new_spec(self, spec: dict) -> dict:
        return writer_spec_for_release(spec, self.new_repo, self.config_target)

    def quiesced_spec(self, spec: dict) -> dict:
        import copy
        result = copy.deepcopy(spec)
        mode = result.get("Mode") or {}
        replicated = mode.get("Replicated") if isinstance(mode, dict) else None
        if not isinstance(replicated, dict) or replicated.get("Replicas") != 1:
            raise ProbeError("MCP writer replica mode is invalid")
        replicated["Replicas"] = 0
        return result

    def wait_stopped(self, service_id: str) -> None:
        filters = quote(json.dumps({"service": [service_id]}, separators=(",", ":")))
        terminal = {"complete", "shutdown", "failed", "rejected", "remove", "orphaned"}
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            tasks = self.api.request("GET", "/tasks?filters=" + filters)
            if not isinstance(tasks, list) or any(not isinstance(task, dict) for task in tasks):
                raise ProbeError("MCP writer task inventory invalid")
            if all((task.get("Status") or {}).get("State") in terminal for task in tasks):
                return
            time.sleep(1)
        raise ProbeError("MCP writer did not stop")

    def wait(self, old_task_id: str) -> None:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                if self.snapshot()["taskId"] != old_task_id:
                    return
            except Exception:
                pass
            time.sleep(1)
        raise ProbeError("MCP writer replacement timed out")

    def wait_spec(self, expected_spec: dict, previous_task_id: str | None = None) -> dict:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                snapshot = self.snapshot()
                if (snapshot["service"]["Spec"] == expected_spec
                        and (previous_task_id is None or snapshot["taskId"] != previous_task_id)):
                    return snapshot
            except Exception:
                pass
            time.sleep(1)
        raise ProbeError("MCP writer desired specification timed out")

    def wait_reconciled(self, expected_spec: dict, since_ns: int) -> dict:
        """Prove a completed real reconcile in the exact post-release task."""
        deadline = time.monotonic() + max(self.timeout, 480)
        while time.monotonic() < deadline:
            before = self.snapshot()
            if before['service']['Spec'] != expected_spec or before['imageId'] != self.image_id:
                raise ProbeError('MCP writer changed after release')
            cid = before['containerId']
            path = '/containers/' + quote(cid, safe='') + '/logs?stdout=1&stderr=1&timestamps=1&tail=1000&since=' + str(since_ns // 1_000_000_000)
            raw = self.api.request_bytes('GET', path)
            chunks=[]
            while raw:
                if len(raw)<8 or raw[0] not in (1,2) or raw[1:4] != b'\0\0\0':
                    raise ProbeError('MCP writer log framing invalid')
                size=int.from_bytes(raw[4:8],'big')
                if size>len(raw)-8:
                    raise ProbeError('MCP writer log framing invalid')
                chunks.append(raw[8:8+size]);raw=raw[8+size:]
            for line in b''.join(chunks).splitlines():
                match=re.match(rb'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z (\{.*\})$',line)
                if not match:continue
                try:
                    stamp=datetime.datetime.strptime(match.group(1).decode(),'%Y-%m-%dT%H:%M:%S').replace(tzinfo=datetime.timezone.utc)
                    timestamp=int(stamp.timestamp())*1_000_000_000+int((match.group(2) or b'').ljust(9,b'0'))
                    event=json.loads(match.group(3))
                except (ValueError,TypeError,UnicodeError):continue
                if (timestamp >= since_ns and isinstance(event,dict) and event.get('event')=='job'
                        and event.get('job')=='reconcile' and event.get('exit')==0):
                    after=self.snapshot()
                    if any(before.get(k)!=after.get(k) for k in ('taskId','containerId','nodeId','imageId')) or after['service']['Spec'] != expected_spec:
                        raise ProbeError('MCP writer changed during reconcile proof')
                    return after
            time.sleep(2)
        raise ProbeError('MCP reconcile completion timed out')


TLS_PROBE = r'''import json,ssl,urllib.request,urllib.error,sys
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**k): return None
host=sys.argv[1]
ctx=ssl.create_default_context(cafile='/run/ai-stand-trust/ca-bundle.pem')
o=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx),NoRedirect())
url='https://'+host+'/application/o/agentgateway/.well-known/openid-configuration'
with o.open(url,timeout=8) as r:
 data=r.read(1048577)
 if r.status!=200 or len(data)>1048576: raise SystemExit(11)
 v=json.loads(data)
 if v.get('issuer')!='https://'+host+'/application/o/agentgateway/': raise SystemExit(12)
 if v.get('token_endpoint')!='https://'+host+'/application/o/token/': raise SystemExit(13)
'''


class LiveAdapters:
    def __init__(self, api: Any, mcp: Any, stack: str, gateway_image: str, probe_image: str,
                 manifest_loader: Any, enabled_kinds: set[str], config_path: str, ca_path: str,
                 *, timeout: int = 180):
        if (not re.fullmatch(r"[A-Za-z0-9_-]+", stack) or not gateway_image
                or not isinstance(probe_image, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", probe_image)
                or not config_path.startswith("/") or not ca_path.startswith("/")
                or any(x in config_path or x in ca_path for x in ("..", "\n", ":"))
                or not callable(manifest_loader) or not isinstance(enabled_kinds, set)
                or not enabled_kinds <= {"jira", "confluence", "imap", "webdav", "exchange"}):
            raise ProbeError("invalid gateway probe inputs")
        self.api, self.mcp, self.stack = api, mcp, stack
        self.gateway_image, self.probe_image = gateway_image, probe_image
        self.manifest_loader, self.enabled_kinds = manifest_loader, enabled_kinds
        self.config_path, self.ca_path, self.timeout = config_path, ca_path, timeout

    def task(self) -> dict:
        result = self.mcp._gateway_task_snapshot(self.api, self.stack, self.gateway_image)
        service = result["service"]
        template = service["Spec"]["TaskTemplate"]
        container = template["ContainerSpec"]
        env = container.get("Env") or []
        if not isinstance(env, list) or any(not isinstance(item, str) for item in env) or [item for item in env if item.startswith("SSL_CERT_FILE=")] != [
                "SSL_CERT_FILE=/run/ai-stand-trust/ca-bundle.pem"]:
            raise ProbeError("gateway TLS trust path is unexpected")
        mounts = container.get("Mounts") or []
        expected = {"/config/config.yaml": self.config_path,
                    "/run/ai-stand-trust/ca-bundle.pem": self.ca_path}
        actual = {item.get("Target"): item.get("Source") for item in mounts if isinstance(item, dict)
                  and item.get("Type") == "bind" and item.get("ReadOnly") is True}
        if any(actual.get(target) != source for target, source in expected.items()):
            raise ProbeError("gateway mounted files do not match expected paths")
        task = self.api.request("GET", "/tasks/" + quote(result["taskId"], safe=""))
        spec = task.get("Spec") if isinstance(task, dict) else None
        if not isinstance(spec, dict) or spec.get("ForceUpdate", 0) != template.get("ForceUpdate", 0):
            raise ProbeError("gateway task does not match current service generation")
        expected_env = [item for item in (container.get("Env") or [])
                        if item.startswith("AGENTGATEWAY_OIDC_TOKEN_ENDPOINT=")]
        task_env = (spec.get("ContainerSpec") or {}).get("Env") or []
        if not isinstance(task_env, list) or any(not isinstance(item, str) for item in task_env):
            raise ProbeError("gateway task environment is invalid")
        actual_env = [item for item in task_env if item.startswith("AGENTGATEWAY_OIDC_TOKEN_ENDPOINT=")]
        if expected_env != actual_env:
            raise ProbeError("gateway task endpoint environment differs from service")
        return result

    def probe(self) -> dict:
        manifest = self.manifest_loader()
        if not isinstance(manifest, dict):
            raise ProbeError("MCP manifest unavailable")
        self.mcp._verify_gateway_provider_secrets(self.api, self.stack + "_agentgateway", manifest, self.stack)
        result = self.mcp._probe_gateway_routes(self.api, self.stack, self.gateway_image, self.probe_image,
                                                self.enabled_kinds, manifest)
        keys = ("mcpRoutePresent", "mcpTargetsSha256", "externalProviderModelsSha256")
        if not isinstance(result, dict) or any(key not in result for key in keys):
            raise ProbeError("gateway route proof unavailable")
        return {key: result[key] for key in keys}

    def wait(self, old_task_id: str) -> None:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                current = self.task()
                if current.get("taskId") != old_task_id:
                    self.probe()
                    if self.task().get("taskId") == current["taskId"]:
                        return
            except Exception:
                # Readiness is transient during Swarm replacement; never log
                # Docker responses or credentials from the service spec.
                pass
            time.sleep(1)
        raise ProbeError("gateway replacement or readiness timed out")

    def preflight(self, host: str) -> None:
        if (not isinstance(host, str) or len(host) > 253
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) or ".." in host):
            raise ProbeError("invalid Authentik hostname")
        before = self.task()
        nonce = secrets.token_hex(16)
        labels = {"ai-stand.gateway-oidc-probe": "true", "ai-stand.gateway-oidc-probe.nonce": nonce}
        image_id, expected_labels = self.mcp._probe_image_identity(self.api, self.probe_image, labels)
        helper_id = None
        try:
            created = self.api.request("POST", "/containers/create?name=" + quote("ai-stand-gateway-oidc-" + nonce, safe=""), {
                "Image": self.probe_image, "Entrypoint": ["python3", "-c", TLS_PROBE, host], "Cmd": [],
                "User": "10000:20000", "Tty": False, "Labels": labels,
                "HostConfig": {"NetworkMode": "container:" + before["containerId"], "AutoRemove": False,
                    "Binds": [self.ca_path + ":/run/ai-stand-trust/ca-bundle.pem:ro"],
                    "ReadonlyRootfs": True, "CapDrop": ["ALL"],
                    "SecurityOpt": ["no-new-privileges:true"], "Memory": 67108864, "PidsLimit": 32}})
            helper_id = created.get("Id") if isinstance(created, dict) else None
            if not isinstance(helper_id, str) or not helper_id:
                raise ProbeError("gateway TLS probe container was not created")
            path = "/containers/" + quote(helper_id, safe="")
            helper = self.api.request("GET", path + "/json")
            if not self.mcp._probe_helper_matches(helper, helper_id, self.probe_image, image_id, expected_labels):
                raise ProbeError("gateway TLS probe identity mismatch")
            self.api.request("POST", path + "/start")
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                helper = self.api.request("GET", path + "/json")
                state = helper.get("State") if isinstance(helper, dict) else None
                if isinstance(state, dict) and state.get("Running") is False:
                    break
                time.sleep(.2)
            else:
                raise ProbeError("gateway TLS probe timed out")
            if state.get("ExitCode") != 0:
                raise ProbeError("gateway Authentik HTTPS preflight failed")
            after = self.task()
            if any(before.get(key) != after.get(key) for key in ("taskId", "nodeId", "containerId", "image")):
                raise ProbeError("gateway changed during HTTPS preflight")
        finally:
            if helper_id:
                helper = self.api.request("GET", "/containers/" + quote(helper_id, safe="") + "/json")
                if not self.mcp._probe_helper_matches(helper, helper_id, self.probe_image, image_id, expected_labels):
                    raise ProbeError("gateway TLS probe cleanup identity mismatch")
                self.api.request("DELETE", "/containers/" + quote(helper_id, safe="") + "?force=1&v=1")
