#!/usr/bin/env python3
"""Keep Open WebUI's single managed MCP tool connection aligned with its profile."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(os.environ.get("AI_STAND_REPO", "/opt/ai-stand/releases/current/ai-stand"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "reconciles" / "_shared"))
from network_intents import NetworkIntentError, wait_for_component_ack
from service_env_lock import service_environment_lock
from reconciles._shared.mcp.state import catalog, manifest_payload_digest, renderer, split_active

MCP_COMPONENTS = {"jira-mcp", "confluence-mcp", "imap-mcp", "webdav-mcp", "exchange-mcp"}
MANAGED_ID = "ai-stand-readonly-mcp"
RETIRED_IDS = {"ai-stand-mcp-jira", "ai-stand-mcp-confluence", "ai-stand-mcp-imap",
               "ai-stand-mcp-webdav", "ai-stand-mcp-exchange", "ai-stand-mcp-personal"}
OPENWEBUI_DCR = r'''
import asyncio, json, os, sys, types
payload=json.load(sys.stdin)
if not os.environ.get("WEBUI_SECRET_KEY"):
    with open("/run/secrets/ai-stand-openwebui-secret-key", encoding="utf-8") as handle:
        os.environ["WEBUI_SECRET_KEY"] = handle.read().rstrip("\n")
sys.path.insert(0, "/app/backend")
enabled=payload["enabled"]
url=payload["url"].rstrip("/")
webui_url=payload["webuiUrl"].rstrip("/")
scope="openid profile email groups"
try: current=json.loads(payload.get("current") or "[]")
except json.JSONDecodeError: current=None
if not isinstance(current, list): raise SystemExit(31)
def entry_id(entry): return (entry.get("info") or {}).get("id") if isinstance(entry, dict) else None
previous=next((entry for entry in current if entry_id(entry)=="ai-stand-readonly-mcp"), None)
managed=RETIRED={"ai-stand-mcp-jira","ai-stand-mcp-confluence","ai-stand-mcp-imap","ai-stand-mcp-webdav","ai-stand-mcp-exchange","ai-stand-mcp-personal","ai-stand-readonly-mcp"}
unmanaged=[entry for entry in current if entry_id(entry) not in managed]
desired=[]
if enabled:
    from open_webui.utils.oauth import decrypt_data, encrypt_data, get_oauth_client_info_with_dynamic_client_registration
    client_id="mcp:ai-stand-readonly-mcp"
    request=types.SimpleNamespace(base_url=webui_url+"/")
    blob=(previous.get("info") or {}).get("oauth_client_info") if isinstance(previous, dict) else ""
    valid=False
    try:
        data=decrypt_data(blob)
        valid=bool(data.get("client_id")) and data.get("scope")==scope and data.get("redirect_uris")==[f"{webui_url}/oauth/clients/{client_id}/callback"]
    except Exception: pass
    if not valid:
        info=asyncio.run(get_oauth_client_info_with_dynamic_client_registration(request, client_id, url, oauth_scope=scope))
        blob=encrypt_data(info.model_dump(mode="json"))
    desired.append({"type":"mcp","url":url,"path":"","auth_type":"oauth_2.1","key":"",
        "config":{"enable":True,"function_name_filter_list":"","access_grants":[{"principal_type":"user","principal_id":"*","permission":"read"}]},
        "info":{"id":"ai-stand-readonly-mcp","name":"Read-only MCP","description":"Identity-scoped read-only tools through Agentgateway","oauth_scope":scope,"oauth_resource_parameter":"auto","oauth_client_info":blob}})
elif payload["retainRegistration"] and isinstance(previous, dict):
    previous["config"] = {**(previous.get("config") or {}), "enable": False}
    desired.append(previous)
print(json.dumps(unmanaged+desired, ensure_ascii=False, separators=(",",":")))
'''


def docker(args: list[str], *, timeout: int = 30, input_text: str | None = None) -> str:
    try:
        result = subprocess.run([os.environ.get("DOCKER_CLI", "docker"), *args], input=input_text,
                                check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError("docker-api-unavailable") from error
    return result.stdout.strip()


def _profile() -> tuple[dict, str, str, bool, str]:
    installation = os.environ.get("AI_STAND_INSTALLATION", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", installation):
        raise RuntimeError("installation-invalid")
    path = ROOT / "deployment.json"
    profile = json.loads(path.read_text(encoding="utf-8"))
    domains = profile.get("domains") if isinstance(profile, dict) else None
    components = profile.get("components") if isinstance(profile, dict) else None
    if not isinstance(domains, dict) or not isinstance(components, list):
        raise RuntimeError("installation-profile-invalid")
    ui_host, gateway_host = domains.get("openwebui"), domains.get("agentgateway")
    if not all(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9.-]+", value)
               for value in (ui_host, gateway_host)):
        raise RuntimeError("installation-domains-invalid")
    enabled = bool(MCP_COMPONENTS & set(components))
    prefix = "/mcp/work"
    override = Path(os.environ.get("STORAGE_ROOT", "/mnt/storage")) / "ai-stand-data/installation-overrides/readonly-mcp.env"
    try:
        info = override.lstat()
        if (override.is_symlink() or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o077):
            raise RuntimeError("mcp-override-unsafe")
        matches = []
        for line in override.read_text(encoding="utf-8").splitlines():
            match = re.fullmatch(r"\s*READONLY_MCP_PATH_PREFIX\s*=\s*(['\"])([^'\"]+)\1\s*", line)
            if match:
                matches.append(match.group(2))
        if len(matches) > 1:
            raise RuntimeError("mcp-override-ambiguous")
        if matches:
            prefix = matches[0]
    except FileNotFoundError:
        pass
    if not re.fullmatch(r"/[A-Za-z0-9/_-]{1,160}", prefix) or ".." in prefix.split("/"):
        raise RuntimeError("mcp-route-prefix-invalid")
    return profile, ui_host, gateway_host, enabled, prefix


def _service_env(service: str) -> dict[str, str]:
    raw = docker(["service", "inspect", "--format", "{{json .Spec.TaskTemplate.ContainerSpec.Env}}", service])
    values = json.loads(raw)
    if not isinstance(values, list):
        raise RuntimeError("openwebui-service-env-invalid")
    result = {}
    for value in values:
        if isinstance(value, str) and "=" in value:
            name, _, content = value.partition("=")
            result[name] = content
    return result


def _running_container(service: str) -> str:
    ids = docker(["ps", "--no-trunc", "--filter", f"label=com.docker.swarm.service.name={service}",
                  "--filter", "status=running", "--format", "{{.ID}}"]).splitlines()
    if len(ids) != 1 or not re.fullmatch(r"[a-f0-9]{64}", ids[0]):
        raise RuntimeError("openwebui-task-not-unique")
    return ids[0]


def _updated_service_ready(service: str, expected_connections: str) -> bool:
    """Confirm the desired task is healthy without waiting for Swarm's long monitor window.

    Open WebUI has a 30-minute Swarm update monitor. The reconcile operation is
    bounded to 180 seconds, so UpdateStatus may still say "updating" after the
    new task is already healthy. Require the desired service spec and running
    task to carry the exact value before accepting that state.
    """
    if _service_env(service).get("TOOL_SERVER_CONNECTIONS", "[]") != expected_connections:
        return False

    rows = docker(["service", "ps", "--no-trunc", "--filter", "desired-state=running",
                   "--format", "{{json .}}", service]).splitlines()
    tasks = [json.loads(row) for row in rows if row.strip()]
    running = [task for task in tasks
               if task.get("DesiredState") == "Running"
               and str(task.get("CurrentState", "")).startswith("Running")]
    if len(running) != 1 or not isinstance(running[0].get("ID"), str):
        return False

    task = json.loads(docker(["inspect", "--type", "task", running[0]["ID"]]))[0]
    task_status = task.get("Status") or {}
    task_env = (task.get("Spec") or {}).get("ContainerSpec", {}).get("Env", [])
    if task_status.get("State") != "running" or not any(
            value == f"TOOL_SERVER_CONNECTIONS={expected_connections}"
            for value in task_env if isinstance(value, str)):
        return False

    container_id = (task_status.get("ContainerStatus") or {}).get("ContainerID", "")
    if not re.fullmatch(r"[a-f0-9]{64}", container_id):
        return False
    container_state = json.loads(docker(["inspect", "--format", "{{json .State}}", container_id]))
    if not container_state.get("Running") or container_state.get("Status") != "running":
        return False
    health = container_state.get("Health") or {}
    return not health or health.get("Status") == "healthy"


def _route_ready(url: str) -> bool:
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status in {401, 403}
    except urllib.error.HTTPError as error:
        return error.code in {401, 403}
    except (OSError, urllib.error.URLError):
        return False


def _wait_for_gateway_ack(storage: Path, enabled_kinds: list[str]) -> bool:
    data_root = storage / "readonly-mcp-data"
    if split_active(data_root, enabled_kinds):
        value = catalog(data_root, enabled_kinds)
    else:
        legacy = data_root / "reconciler/manifest.json"
        info = legacy.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise RuntimeError("mcp-manifest-unavailable")
        value = json.loads(legacy.read_text(encoding="utf-8"))
    digest = manifest_payload_digest(value)
    if not wait_for_component_ack(storage / "ai-stand-data/openclaw-tenants/network-intents/agentgateway-config.json",
                                 digest, timeout=300):
        raise RuntimeError("agentgateway-manifest-not-acknowledged")
    return renderer.mcp_route_enabled(value, enabled_kinds)


def _render_inside_openwebui(container: str, current: str, enabled: bool, url: str, webui_url: str,
                             *, retain_registration: bool) -> str:
    payload = json.dumps({"current": current or "[]", "enabled": enabled, "url": url,
                          "webuiUrl": webui_url, "retainRegistration": retain_registration}, separators=(",", ":"))
    result = subprocess.run([os.environ.get("DOCKER_CLI", "docker"), "exec", "-i", container,
                             "python", "-c", OPENWEBUI_DCR], input=payload, check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=120)
    output = result.stdout.strip().splitlines()
    if not output:
        raise RuntimeError("openwebui-tool-config-empty")
    value = json.loads(output[-1])
    if not isinstance(value, list):
        raise RuntimeError("openwebui-tool-config-invalid")
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def run_once() -> dict:
    storage = Path(os.environ.get("STORAGE_ROOT", "/mnt/storage"))
    profile, ui_host, gateway_host, configured, prefix = _profile()
    service = os.environ.get("OPENWEBUI_SERVICE", "ai-stand_openwebui")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}_openwebui", service):
        raise RuntimeError("openwebui-service-name-invalid")
    enabled = configured
    if configured:
        enabled_kinds = sorted(name.removesuffix("-mcp") for name in MCP_COMPONENTS & set(profile["components"]))
        enabled = _wait_for_gateway_ack(storage, enabled_kinds)
    if enabled:
        url = f"https://{gateway_host}{prefix}"
        if not _route_ready(url):
            raise RuntimeError("agentgateway-mcp-route-not-ready")
    else:
        url = ""
    webui_url = f"https://{ui_host}"
    with service_environment_lock():
        current_env = _service_env(service)
        current = current_env.get("TOOL_SERVER_CONNECTIONS", "[]")
        desired = _render_inside_openwebui(_running_container(service), current, enabled, url, webui_url,
                                           retain_registration=configured)
        if desired == current:
            return {"status": "unchanged", "mcpEnabled": enabled}
        docker(["service", "update", "--detach=true", "--env-rm", "TOOL_SERVER_CONNECTIONS",
                "--env-add", f"TOOL_SERVER_CONNECTIONS={desired}", service], timeout=300)
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            raw = docker(["service", "inspect", "--format", "{{json .UpdateStatus}}", service])
            update = json.loads(raw) if raw else {}
            if not isinstance(update, dict) or update.get("State") in {
                    "paused", "rollback_started", "rollback_paused", "rollback_completed", "rollback_failed"}:
                raise RuntimeError("openwebui-service-update-failed")
            if _updated_service_ready(service, desired):
                return {"status": "updated", "mcpEnabled": enabled}
            time.sleep(2)
        raise RuntimeError("openwebui-service-readiness-timeout")


if __name__ == "__main__":
    try:
        print(json.dumps({"service": "openwebui-reconcile", "operation": "tool-servers", **run_once()},
                         separators=(",", ":")), flush=True)
    except Exception as error:
        reason = (str(error) if isinstance(error, (NetworkIntentError, RuntimeError))
                  and re.fullmatch(r"[a-z][a-z0-9-]{0,100}", str(error)) else "owner-sync-failed")
        print(json.dumps({"service": "openwebui-reconcile", "operation": "tool-servers",
                          "status": "error", "reason": reason}, separators=(",", ":")),
              file=sys.stderr, flush=True)
        raise SystemExit(1)
