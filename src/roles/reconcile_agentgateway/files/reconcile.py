#!/usr/bin/env python3
"""Apply Agentgateway-owned ACL snapshots and personal model networks."""
from __future__ import annotations

import hashlib
import importlib.util
import fcntl
import json
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[2]
TASK_ID = re.compile(r"[a-z0-9]{20,64}\Z")
RECONCILE_INTERVAL_SECONDS = 300
RECONCILE_FIRST_ATTEMPT_SECONDS = 180
PROVIDER_CATALOG_RELAY_LEASE_SECONDS = 600
PROVIDER_CATALOG_RELAY_PATH = "/v1/agentgateway/model-catalog"
MAX_PROVIDER_CATALOG_BYTES = 65536
import sys
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "reconciles" / "_shared"))
from network_intents import (NetworkIntentError, cache_remote_intent, read_payload_intent,
                             reconcile_network_owner, write_component_ack)
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reconciles._shared import runtime
from components.agentgateway.model_catalog import (configuration as provider_configuration,
                                                   validate_upstream_models)
from components.agentgateway.upgrade_config import GatewayTransactionError, config_for_image
from reconciles._shared.mcp.state import (acknowledge_catalog, catalog, manifest_payload_digest,
                                          ready_catalog, renderer, split_active, split_record)


def _authentik_service_attributes(values: dict[str, str]) -> dict:
    base = values.get("AUTHENTIK_URL", "").rstrip("/")
    token_path = Path(values.get("AUTHENTIK_API_TOKEN_FILE", ""))
    if not base.startswith("https://") or not token_path.is_absolute():
        raise NetworkIntentError("agentgateway-authentik-configuration-invalid")
    try:
        info = token_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or token_path.is_symlink() or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 8192):
            raise NetworkIntentError("agentgateway-authentik-token-metadata-invalid")
        token = token_path.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[A-Za-z0-9._~-]{20,8192}", token):
            raise NetworkIntentError("agentgateway-authentik-token-invalid")
    except OSError as error:
        raise NetworkIntentError("agentgateway-authentik-token-unavailable") from error
    query = urllib.parse.urlencode({"username": "ai-stand", "page": 1, "page_size": 100})
    request = urllib.request.Request(
        f"{base}/api/v3/core/users/?{query}",
        headers={"Accept": "application/json", "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200:
                raise NetworkIntentError("agentgateway-authentik-api-rejected")
            result = json.loads(response.read(2 * 1024 * 1024 + 1))
    except NetworkIntentError:
        raise
    except Exception as error:
        raise NetworkIntentError("agentgateway-authentik-api-unavailable") from error
    records = result.get("results") if isinstance(result, dict) else None
    if not isinstance(records, list):
        raise NetworkIntentError("agentgateway-authentik-profile-invalid")
    matches = [item for item in records if isinstance(item, dict)
               and item.get("username") == "ai-stand" and item.get("type") == "service_account"
               and item.get("is_active") is True]
    if len(matches) != 1 or not isinstance(matches[0].get("attributes"), dict):
        raise NetworkIntentError("agentgateway-authentik-profile-ambiguous")
    return matches[0]["attributes"]


def _sync_provider_catalog(storage: Path, attributes: dict, docker: str,
                           *, now: int | None = None) -> tuple[dict, int]:
    try:
        keys, catalog = provider_configuration(attributes)
    except (TypeError, ValueError) as error:
        raise NetworkIntentError("agentgateway-provider-attributes-invalid") from error
    try:
        validate_upstream_models(keys, catalog)
    except (TypeError, ValueError):
        raise NetworkIntentError("agentgateway-provider-model-validation-failed") from None
    created = 0
    for provider in catalog["providers"]:
        name = provider["secretName"]
        value = keys.get(provider["id"])
        if not isinstance(value, str) or not re.fullmatch(
                r"ai-stand-llm-[a-z][a-z0-9-]{0,23}-[0-9a-f]{24}", name):
            raise NetworkIntentError("agentgateway-provider-secret-invalid")
        result = _docker(docker, ["secret", "inspect", name], allow_failure=True)
        if result.returncode:
            try:
                created_result = subprocess.run([docker, "secret", "create", name, "-"],
                    input=value.encode("ascii"), text=False, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, timeout=60)
            except (OSError, subprocess.SubprocessError) as error:
                raise NetworkIntentError("agentgateway-provider-secret-create-failed") from error
            if created_result.returncode:
                _docker(docker, ["secret", "inspect", name])
            else:
                created += 1
    target = storage / "ai-stand-data/agentgateway/model-catalog.json"
    raw = (json.dumps(catalog, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    try:
        changed = target.read_bytes() != raw
    except FileNotFoundError:
        changed = True
    except OSError as error:
        raise NetworkIntentError("agentgateway-provider-catalog-unavailable") from error
    if changed:
        _atomic_component_write(target, raw)
    generated_at = int(time.time()) if now is None else now
    state = {
        "version": 1,
        "generatedAt": generated_at,
        "expiresAt": generated_at + PROVIDER_CATALOG_RELAY_LEASE_SECONDS,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    state_path = target.with_name("model-catalog-state.json")
    state_raw = (json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    try:
        state_changed = state_path.read_bytes() != state_raw
    except FileNotFoundError:
        state_changed = True
    except OSError as error:
        raise NetworkIntentError("agentgateway-provider-catalog-state-unavailable") from error
    if state_changed:
        _atomic_component_write(state_path, state_raw, mode=0o600)
    return catalog, created + int(changed)


def _authorizer_module():
    path = ROOT / "components/agentgateway/model-access-authorizer/server.py"
    spec = importlib.util.spec_from_file_location("ai_stand_agentgateway_authorizer", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("authorizer-validator-unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _validate_snapshot(name: str, value: dict, now: int) -> None:
    if (type(value.get("generatedAt")) is not int or type(value.get("expiresAt")) is not int
            or value["generatedAt"] > now + 30 or not now < value["expiresAt"] <= value["generatedAt"] + 900):
        raise NetworkIntentError("access-snapshot-lease-invalid")
    module = _authorizer_module()
    with tempfile.TemporaryDirectory(prefix="ag-snapshot-", dir="/tmp") as temp:
        candidate = Path(temp) / "snapshot.json"
        candidate.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")), encoding="ascii")
        os.chmod(candidate, 0o600)
        if name == "model-access":
            module.SNAPSHOT = candidate
            module.Authorizer._read_permissions()
        elif name == "mcp-access":
            module.MCP_SNAPSHOT = candidate
            module.Authorizer._read_mcp_permissions()
        else:
            raise NetworkIntentError("access-snapshot-type-invalid")


def _atomic_component_write(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    if mode not in (0o600, 0o644):
        raise NetworkIntentError("access-snapshot-mode-invalid")
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    directory = path.parent.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or path.parent.is_symlink()
            or directory.st_uid != 0 or stat.S_IMODE(directory.st_mode) != 0o755):
        raise NetworkIntentError("access-snapshot-target-directory-invalid")
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise NetworkIntentError("access-snapshot-target-invalid")
    fd, temp_name = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    temp = Path(temp_name)
    try:
        os.fchmod(fd, mode)
        os.fchown(fd, 0, 0)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        os.chown(path, 0, 0)
        os.chmod(path, mode)
        dfd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                      | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def _sync_access_snapshot(intent_dir: Path, effective_dir: Path, name: str, now: int) -> dict:
    payload = read_payload_intent(intent_dir / f"{name}.json", now=now)
    if payload is None:
        return {"status": "pending"}
    _validate_snapshot(name, payload, now)
    filename = "permissions.json" if name == "model-access" else "mcp-permissions.json"
    raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    digest = hashlib.sha256(raw).hexdigest()
    target = effective_dir / filename
    if target.exists() and not target.is_symlink() and target.read_bytes() == raw:
        return {"status": "unchanged", "sha256": digest[:16]}
    _atomic_component_write(target, raw)
    return {"status": "updated", "sha256": digest[:16]}


def _fetch_openclaw_intents(values: dict[str, str], intent_dir: Path, now: int) -> dict[str, str]:
    """Fetch only OpenClaw-owned intents through the encrypted Swarm relay.

    `/mnt/storage` is node-local, so Agentgateway must not interpret an empty
    local directory as the current OpenClaw state. Invalid or unavailable
    responses never replace a cached intent; its signed-in-envelope lease
    still bounds how long the old state can be applied.
    """
    base = values.get(
        "OPENCLAW_STATE_RELAY_URL",
        "http://openclaw-route-map:8088/v1/openclaw/intents",
    ).rstrip("/")
    try:
        parsed = urllib.parse.urlsplit(base)
        if (parsed.scheme != "http" or parsed.hostname != "openclaw-route-map"
                or parsed.port != 8088 or parsed.username or parsed.password
                or parsed.path != "/v1/openclaw/intents" or parsed.query or parsed.fragment):
            raise NetworkIntentError("openclaw-state-relay-configuration-invalid")
    except ValueError as error:
        raise NetworkIntentError("openclaw-state-relay-configuration-invalid") from error

    result: dict[str, str] = {}
    for name in ("networks", "model-access", "mcp-access"):
        url = f"{base}/{name}.json"
        request = urllib.request.Request(url, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if response.status != 200 or response.geturl() != url:
                    result[name] = "relay-rejected"
                    continue
                raw = response.read(1024 * 1024 + 1)
            cache_remote_intent(intent_dir / f"{name}.json", raw, name, now=now)
            result[name] = "fetched"
        except NetworkIntentError:
            result[name] = "invalid"
        except (OSError, TimeoutError, urllib.error.URLError, urllib.error.HTTPError):
            result[name] = "unavailable"
    return result


def _read_provider_catalog_file(path: Path, *, mode: int, maximum: int) -> bytes:
    try:
        parent = path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or path.parent.is_symlink() or parent.st_uid != 0
                or stat.S_IMODE(parent.st_mode) != 0o755):
            raise OSError("provider catalog directory metadata is unsafe")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
                    or stat.S_IMODE(metadata.st_mode) != mode or metadata.st_size > maximum):
                raise OSError("provider catalog file metadata is unsafe")
            raw = stream.read(maximum + 1)
        if not raw or len(raw) > maximum:
            raise OSError("provider catalog file size is invalid")
        return raw
    except OSError as error:
        raise NetworkIntentError("agentgateway-provider-catalog-unavailable") from error


def make_provider_catalog_server(storage_root: Path, bind_peer: str, port: int) -> ThreadingHTTPServer:
    """Serve a public, expiring provider catalog on the encrypted OpenClaw overlay."""
    if (not storage_root.is_absolute() or ".." in storage_root.parts
            or not bind_peer or len(bind_peer) > 253 or any(ch.isspace() for ch in bind_peer)
            or type(port) is not int or not 1024 <= port <= 65535):
        raise OSError("provider catalog relay configuration is invalid")
    catalog_path = storage_root / "ai-stand-data/agentgateway/model-catalog.json"
    state_path = storage_root / "ai-stand-data/agentgateway/model-catalog-state.json"

    class Handler(BaseHTTPRequestHandler):
        server_version = "ai-stand-agentgateway-catalog"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path != PROVIDER_CATALOG_RELAY_PATH:
                self.send_error(404)
                return
            try:
                raw = _read_provider_catalog_file(
                    catalog_path, mode=0o644, maximum=MAX_PROVIDER_CATALOG_BYTES)
                state_raw = _read_provider_catalog_file(state_path, mode=0o600, maximum=4096)
                state = json.loads(state_raw)
                now = int(time.time())
                if (not isinstance(state, dict)
                        or set(state) != {"version", "generatedAt", "expiresAt", "sha256"}
                        or type(state.get("version")) is not int or state["version"] != 1
                        or type(state.get("generatedAt")) is not int
                        or type(state.get("expiresAt")) is not int
                        or state["generatedAt"] > now + 30
                        or not now < state["expiresAt"] <= state["generatedAt"] + PROVIDER_CATALOG_RELAY_LEASE_SECONDS
                        or state.get("sha256") != hashlib.sha256(raw).hexdigest()):
                    raise NetworkIntentError("agentgateway-provider-catalog-state-invalid")
                catalog = json.loads(raw)
                if (not isinstance(catalog, dict) or type(catalog.get("version")) is not int
                        or catalog.get("version") not in (2, 3)
                        or not isinstance(catalog.get("providers"), list)):
                    raise NetworkIntentError("agentgateway-provider-catalog-invalid")
                envelope = {**state, "catalog": raw.decode("ascii")}
                body = (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            except (NetworkIntentError, OSError, ValueError, TypeError, UnicodeError):
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    address = runtime.route_network_bind_address(bind_peer, port)
    server = ThreadingHTTPServer((address, port), Handler)
    server.daemon_threads = True
    return server


def serve_provider_catalog_when_available(environ: dict[str, str], stop: threading.Event,
                                         state: dict[str, ThreadingHTTPServer]) -> None:
    """Bind the read-only catalog relay only to the existing encrypted overlay."""
    try:
        port = int(environ.get("AGENTGATEWAY_PROVIDER_CATALOG_RELAY_PORT", "8089"))
    except ValueError:
        raise SystemExit("provider catalog relay port is invalid") from None
    peer = environ.get("AGENTGATEWAY_PROVIDER_CATALOG_RELAY_BIND_PEER", "openclaw-route-map").strip()
    storage_root = Path(environ.get("STORAGE_ROOT", "/mnt/storage"))
    last_log = 0.0
    while not stop.is_set():
        try:
            server = make_provider_catalog_server(storage_root, peer, port)
        except OSError:
            now = time.monotonic()
            if now - last_log >= 30:
                print(json.dumps({"service": "agentgateway-reconcile", "event": "catalog-relay-waiting",
                                  "reason": "encrypted-overlay-peer-unavailable"}, separators=(",", ":")),
                      flush=True)
                last_log = now
            stop.wait(5)
            continue
        state["server"] = server
        print(json.dumps({"service": "agentgateway-reconcile", "event": "catalog-relay-ready",
                          "address": server.server_address[0], "port": port}, separators=(",", ":")),
              flush=True)
        try:
            server.serve_forever(poll_interval=1)
        finally:
            state.pop("server", None)
            server.server_close()
        return


def _docker(docker: str, arguments: list[str], *, allow_failure: bool = False) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run([docker, *arguments], text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=300)
    except (OSError, subprocess.SubprocessError) as error:
        raise NetworkIntentError("agentgateway-docker-operation-failed") from error
    if result.returncode and not allow_failure:
        raise NetworkIntentError("agentgateway-docker-operation-failed")
    return result


def _service_snapshot(docker: str, name: str) -> dict:
    result = _docker(docker, ["service", "inspect", name])
    try:
        rows = json.loads(result.stdout)
        service = rows[0]
        spec = service["Spec"]
        container = spec["TaskTemplate"]["ContainerSpec"]
        labels = spec.get("Labels") or {}
        secrets = container.get("Secrets") or []
        if (len(rows) != 1 or labels.get("com.docker.stack.namespace") != name.rsplit("_", 1)[0]
                or labels.get("ai-stand.agentgateway") != "true" or not isinstance(secrets, list)):
            raise ValueError
        mounted = {}
        for item in secrets:
            if not isinstance(item, dict) or not isinstance(item.get("SecretName"), str):
                raise ValueError
            mounted[item["SecretName"]] = (item.get("File") or {}).get("Name")
        return {"id": service["ID"], "spec": spec, "secrets": mounted,
                "updateState": (service.get("UpdateStatus") or {}).get("State")}
    except (ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError):
        raise NetworkIntentError("agentgateway-service-identity-invalid") from None


def _authentik_llm_jwks(values: dict[str, str]) -> str | None:
    base = values.get("AUTHENTIK_URL", "").rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise NetworkIntentError("agentgateway-authentik-url-invalid")
    request = urllib.request.Request(
        f"{base}/application/o/ai-stand-llm/jwks/", headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200:
                raise NetworkIntentError("agentgateway-llm-jwks-rejected")
            raw = response.read(65537)
    except urllib.error.HTTPError as error:
        if error.code in {404, 503}:
            return None
        raise NetworkIntentError("agentgateway-llm-jwks-unavailable") from None
    except (OSError, urllib.error.URLError) as error:
        raise NetworkIntentError("agentgateway-llm-jwks-unavailable") from error
    if len(raw) > 65536:
        raise NetworkIntentError("agentgateway-llm-jwks-too-large")
    try:
        value = json.loads(raw)
        keys = value.get("keys") if isinstance(value, dict) else None
        if (not isinstance(keys, list) or not keys or len(keys) > 64
                or any(not isinstance(key, dict) or not isinstance(key.get("kid"), str)
                       or not isinstance(key.get("kty"), str)
                       or any(secret in key for secret in ("d", "p", "q", "dp", "dq", "qi", "oth", "k"))
                       for key in keys)):
            raise ValueError
        normalized = json.dumps({"keys": sorted(keys, key=lambda key: key["kid"])},
                                sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        if "'" in normalized:
            raise ValueError
        return normalized
    except (json.JSONDecodeError, TypeError, ValueError, KeyError):
        raise NetworkIntentError("agentgateway-llm-jwks-invalid") from None


def _sync_llm_jwks(docker: str, service: str, values: dict[str, str]) -> str:
    desired = _authentik_llm_jwks(values)
    if desired is None:
        return "pending"
    info = _service_snapshot(docker, service)
    env = info["spec"]["TaskTemplate"]["ContainerSpec"].get("Env") or []
    if not isinstance(env, list):
        raise NetworkIntentError("agentgateway-service-env-invalid")
    current, seen = None, False
    for item in env:
        if not isinstance(item, str) or "=" not in item:
            raise NetworkIntentError("agentgateway-service-env-invalid")
        name, _, value = item.partition("=")
        if name == "LLM_AUTHENTIK_JWKS":
            if seen:
                raise NetworkIntentError("agentgateway-service-env-ambiguous")
            current, seen = value, True
    if current == desired:
        return "unchanged"
    _docker(docker, ["service", "update", "--detach=true", "--env-rm", "LLM_AUTHENTIK_JWKS",
                     "--env-add", f"LLM_AUTHENTIK_JWKS={desired}", service])
    _wait_service_ready(docker, service, info["id"])
    return "updated"


def _wait_service_ready(docker: str, service: str, expected_id: str, timeout: int = 300) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = _service_snapshot(docker, service)
        if info["id"] != expected_id:
            raise NetworkIntentError("agentgateway-service-identity-changed")
        update_state = info.get("updateState")
        if update_state in {"paused", "rollback_started", "rollback_paused", "rollback_completed"}:
            raise NetworkIntentError("agentgateway-service-update-failed")
        if update_state in {None, "updating", "completed"}:
            tasks = _docker(docker, ["service", "ps", "--no-trunc", service,
                                     "--filter", "desired-state=running", "--format", "{{.ID}}"])
            task_ids = [line.strip() for line in tasks.stdout.splitlines() if line.strip()]
            if len(task_ids) == 1 and TASK_ID.fullmatch(task_ids[0]):
                task_result = _docker(docker, ["inspect", "--type", "task", task_ids[0]])
                try:
                    task_rows = json.loads(task_result.stdout)
                    task = task_rows[0]
                    task_spec = task.get("Spec") or {}
                    container_spec = ((task.get("Spec") or {}).get("ContainerSpec") or {})
                    service_task_template = info["spec"].get("TaskTemplate") or {}
                    service_container_spec = service_task_template.get("ContainerSpec") or {}
                    current_state = (task.get("Status") or {}).get("State")
                    def equivalent_list(key: str) -> bool:
                        expected = service_container_spec.get(key) or []
                        observed = container_spec.get(key) or []
                        return (isinstance(expected, list) and isinstance(observed, list)
                                and json.dumps(expected, sort_keys=True, separators=(",", ":"))
                                == json.dumps(observed, sort_keys=True, separators=(",", ":")))
                    expected_networks = service_task_template.get("Networks") or []
                    observed_networks = task_spec.get("Networks") or []
                    networks_match = (isinstance(expected_networks, list)
                                      and isinstance(observed_networks, list)
                                      and json.dumps(expected_networks, sort_keys=True, separators=(",", ":"))
                                      == json.dumps(observed_networks, sort_keys=True, separators=(",", ":")))
                    if (len(task_rows) == 1 and task.get("ServiceID") == expected_id
                            and task.get("DesiredState") == "running" and current_state == "running"
                            and container_spec.get("Image") == service_container_spec.get("Image")
                            and equivalent_list("Env") and equivalent_list("Secrets") and networks_match):
                        return
                except (ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError):
                    pass
        time.sleep(2)
    raise NetworkIntentError("agentgateway-service-readiness-timeout")


def _secret_target(name: str) -> str:
    model = re.fullmatch(r"ai-stand-llm-([a-z][a-z0-9-]{0,23})-[0-9a-f]{24}", name)
    if model:
        return f"model-provider-{model.group(1)}-api-key"
    if re.fullmatch(r"ai-stand-mcp-[a-z0-9-]{3,100}", name):
        return name
    raise NetworkIntentError("agentgateway-secret-name-invalid")


def _update_secret_refs(docker: str, service: str, expected_id: str, current: dict,
                        desired_names: list[str], *, remove_stale: bool) -> int:
    if (not isinstance(desired_names, list) or len(desired_names) > 256
            or any(not isinstance(name, str) for name in desired_names)
            or len(desired_names) != len(set(desired_names))):
        raise NetworkIntentError("agentgateway-secret-inventory-invalid")
    for name in desired_names:
        _secret_target(name)
    desired = set(desired_names)
    args = ["service", "update", "--detach=true"]
    for name in sorted(desired - set(current["secrets"])):
        _docker(docker, ["secret", "inspect", name])
        target = _secret_target(name)
        if target == name:
            args.extend(["--secret-add", f"source={name},target={target},mode=0444"])
        else:
            args.extend(["--secret-add", f"source={name},target={target},uid=10000,gid=20000,mode=0444"])
    managed = {name for name in current["secrets"]
               if name.startswith(("ai-stand-mcp-", "ai-stand-llm-", "ai-stand-openrouter-key-"))}
    stale = sorted(managed - desired) if remove_stale else []
    for name in stale:
        args.extend(["--secret-rm", name])
    changed = len(args) > 3
    if changed:
        args.append(service)
        _docker(docker, args)
        _wait_service_ready(docker, service, expected_id)
    return len(desired - set(current["secrets"])) + len(stale)


def _write_config(path: Path, raw: bytes) -> bool:
    if len(raw) > 4 * 1024 * 1024 or b"\x00" in raw:
        raise NetworkIntentError("agentgateway-config-invalid")
    try:
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or path.parent.is_symlink():
            raise NetworkIntentError("agentgateway-config-directory-invalid")
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise NetworkIntentError("agentgateway-config-target-invalid")
        if path.exists() and path.read_bytes() == raw:
            return False
        fd, temp_name = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
        temp = Path(temp_name)
        try:
            os.fchmod(fd, 0o640)
            os.fchown(fd, 10000, 20000)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, path)
            os.chown(path, 10000, 20000)
            os.chmod(path, 0o640)
            dfd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                          | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    except OSError as error:
        raise NetworkIntentError("agentgateway-config-write-failed") from error
    return True


def _sync_agentgateway_config(intent_dir: Path, config_path: Path, service: str,
                              docker: str, values: dict[str, str], now: int,
                              provider_catalog: dict) -> dict:
    components_path = Path(values.get("AI_STAND_REPO", "/opt/ai-stand/ai-stand"))
    installation = values.get("AI_STAND_INSTALLATION", "")
    profile_path = components_path / "deployment.json"
    try:
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise NetworkIntentError("installation-profile-unavailable-or-invalid") from None
    if (not isinstance(profile, dict) or profile.get("installation") != installation
            or not isinstance(profile.get("components"), list)
            or not isinstance(profile.get("composeEnvironment"), dict)):
        raise NetworkIntentError("installation-profile-schema-invalid")
    enabled_kinds = [kind for kind in ("jira", "confluence", "imap", "webdav", "exchange")
                     if f"{kind}-mcp" in profile["components"]]
    data_root = Path(values.get("READONLY_MCP_DATA_ROOT", "/mnt/storage/readonly-mcp-data"))
    try:
        split = split_active(data_root, enabled_kinds)
        if split:
            record = split_record(data_root)
            manifest = catalog(data_root, enabled_kinds, allow_pending=record["source"] == "fresh" and not record["complete"])
            if not manifest["services"]:
                return {"status": "waiting-for-mcp-owners"}
        else:
            manifest_path = Path(values.get("READONLY_MCP_MANIFEST", str(data_root / "reconciler/manifest.json")))
            if not manifest_path.exists():
                return {"status": "pending"}
            metadata = manifest_path.lstat()
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077
                    or metadata.st_size > 16 * 1024 * 1024):
                raise NetworkIntentError("mcp-manifest-permissions-invalid")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (not isinstance(manifest, dict) or manifest.get("version") not in {6, 7, 8}
                or not isinstance(manifest.get("users"), list)
                or not isinstance(manifest.get("services"), dict)):
            raise NetworkIntentError("mcp-manifest-schema-invalid")
    except (OSError, ValueError, KeyError) as error:
        raise NetworkIntentError("mcp-manifest-unavailable-or-invalid") from error
    rendered_kinds = [kind for kind in enabled_kinds if kind in manifest["services"]]
    if not split and rendered_kinds != enabled_kinds:
        raise NetworkIntentError("mcp-manifest-incomplete")
    legacy = {renderer.backend_service_name(kind) for kind in rendered_kinds
              if "instances" not in manifest["services"][kind]}
    instances = {renderer.backend_service_name(kind, instance_id) for kind in rendered_kinds
                 for instance_id in manifest["services"][kind].get("instances", {})}
    stack = values.get("STACK_NAME", "ai-stand") + "_"
    ready = set()
    if legacy or instances:
        result = _docker(docker, ["service", "ls", "--format", "{{.Name}} {{.Replicas}}"], allow_failure=True)
        if result.returncode:
            raise NetworkIntentError("mcp-backend-inventory-unavailable")
        for line in result.stdout.splitlines():
            name, _, replicas = line.partition(" ")
            if name.startswith(stack) and replicas == "1/1":
                ready.add(name.removeprefix(stack))
    if legacy - ready:
        return {"status": "waiting-for-mcp-backends"}
    unavailable = instances - ready
    if unavailable:
        manifest = ready_catalog(manifest, ready)
    manifest_digest = manifest_payload_digest(manifest)

    model_state = Path(values.get("STORAGE_ROOT", "/mnt/storage")) / "ai-stand-data/models"
    with tempfile.TemporaryDirectory(prefix="agentgateway-config-", dir="/tmp") as temp_dir:
        temp = Path(temp_dir)
        base = temp / "base.yaml"
        output = temp / "config.yaml"
        render_manifest = temp / "render-manifest.json"
        try:
            base_text = (components_path / "components/agentgateway/config.yaml").read_text(encoding="utf-8")
        except OSError:
            raise NetworkIntentError("agentgateway-base-config-unavailable") from None
        legacy_entry = ("        - key: $AGENTGATEWAY_OPENCLAW_TOKEN\n"
                        "          metadata:\n"
                        "            name: openclaw\n")
        base_text = base_text.replace(legacy_entry, "")
        if "AGENTGATEWAY_OPENCLAW_TOKEN" in base_text:
            raise NetworkIntentError("legacy-openclaw-model-key-reference-remains")
        base.write_text(base_text, encoding="utf-8")
        rendered_manifest = dict(manifest)
        rendered_manifest["modelProviders"] = provider_catalog
        render_manifest.write_text(json.dumps(rendered_manifest, sort_keys=True,
                                              separators=(",", ":")), encoding="utf-8")
        os.chmod(render_manifest, 0o600)
        renderer_path = components_path / "reconciles/_shared/mcp/render-profile.py"
        env = profile["composeEnvironment"]
        args = [sys.executable, str(renderer_path), "--manifest", str(render_manifest),
                "--base-agentgateway-config", str(base), "--agentgateway-config-out", str(output),
                "--agentgateway-url", f"https://{profile['domains']['agentgateway']}",
                "--openwebui-url", f"https://{profile['domains']['openwebui']}",
                "--mcp-issuer", f"https://{profile['domains']['authentik']}/application/o/agentgateway-mcp/",
                "--state-root", str(data_root)]
        for kind in ("jira", "confluence", "imap", "webdav", "exchange"):
            key = f"{kind.upper()}_READONLY_MCP_IMAGE"
            args.extend([f"--{kind}-image", str(env.get(key, ""))])
        if rendered_kinds:
            for kind in rendered_kinds:
                args.extend(["--enabled-kind", kind])
        else:
            args.append("--disable-all-mcp")
        try:
            active_bundle = model_state / "active.json"
            instances = model_state / "instances.json"
            pins = model_state / "image-pins.json"
            budgets = model_state / "budgets.json"
            model_catalog_path = components_path / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
            if active_bundle.is_file():
                sys.path.insert(0, str(components_path / "reconciles/llama-cpp/model-catalog"))
                from active_bundle import read_bundle
                from desired import read_protected_json
                try:
                    read_bundle(active_bundle, read_protected_json(instances),
                                json.loads(model_catalog_path.read_text(encoding="utf-8")),
                                read_protected_json(pins),
                                read_protected_json(budgets) if budgets.exists() else None)
                    args.extend(["--local-model-bundle", str(active_bundle),
                                 "--local-instances-profile", str(instances), "--local-model-pins", str(pins)])
                    if budgets.exists():
                        args.extend(["--local-model-budgets", str(budgets)])
                    desired = model_state / "desired.json"
                    if desired.exists() and budgets.exists():
                        for name, candidate, desired_file in (
                                ("chat", model_state / "chat-candidate.json", desired),
                                ("embedding", model_state / "embedding-candidate.json", desired)):
                            if candidate.is_file():
                                flag = "--chat-candidate" if name == "chat" else "--embedding-candidate"
                                args.extend([flag, str(candidate),
                                             "--chat-desired" if name == "chat" else "--embedding-desired",
                                             str(desired_file)])
                except (OSError, ValueError, KeyError, TypeError):
                    args.append("--withdraw-local-models")
            elif (model_state / "applied.json").exists() or (model_state / "ready.json").exists():
                sys.path.insert(0, str(components_path / "reconciles/llama-cpp/model-catalog"))
                from desired import plan, read_protected_json
                generation = plan(read_protected_json(model_state / "applied.json"),
                                  read_protected_json(instances)["instances"],
                                  json.loads(model_catalog_path.read_text(encoding="utf-8")))["generation"]
                args.extend(["--local-models-manifest", str(model_state / "ready.json"),
                             "--local-instances-profile", str(instances),
                             "--local-model-generation", generation])
        except (OSError, ValueError, KeyError, TypeError, ImportError):
            raise NetworkIntentError("local-model-route-state-invalid") from None
        try:
            rendered = subprocess.run(args, text=True, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, timeout=60)
        except (OSError, subprocess.SubprocessError):
            raise NetworkIntentError("agentgateway-config-render-failed") from None
        if rendered.returncode or not output.is_file():
            raise NetworkIntentError("agentgateway-config-render-failed")
        raw = output.read_bytes()

    secret_names = set()
    services = manifest["services"]
    for kind in rendered_kinds:
        for instance_id, item in renderer.service_instances(services[kind]).items():
            if instance_id is None or item["accountCount"]:
                secret_names.add(item["internalTokenSecret"])
    for provider in manifest.get("modelProviders", {}).get("providers", []):
        if isinstance(provider, dict) and isinstance(provider.get("secretName"), str):
            secret_names.add(provider["secretName"])
    for provider in provider_catalog.get("providers", []):
        if isinstance(provider, dict) and isinstance(provider.get("secretName"), str):
            secret_names.add(provider["secretName"])
    desired_secrets = sorted(secret_names)
    current = _service_snapshot(docker, service)
    image = current["spec"]["TaskTemplate"]["ContainerSpec"].get("Image", "")
    try:
        raw = config_for_image(raw, image)
    except GatewayTransactionError as error:
        raise NetworkIntentError("agentgateway-image-policy-config-incompatible") from error
    _update_secret_refs(docker, service, current["id"], current, desired_secrets, remove_stale=False)
    changed = _write_config(config_path, raw)
    if changed:
        _docker(docker, ["service", "update", "--detach=true", "--force", service])
        _wait_service_ready(docker, service, current["id"])
    current = _service_snapshot(docker, service)
    retired = _update_secret_refs(docker, service, current["id"], current,
                                  desired_secrets, remove_stale=True)
    ack_path = intent_dir / "agentgateway-config.json"
    write_component_ack(ack_path, manifest_digest, "ready")
    if split and not unavailable:
        acknowledge_catalog(data_root, rendered_kinds, manifest, intent_dir)
    status = "updated" if changed or retired else "unchanged"
    return {"status": "mcp-backends-unready" if unavailable else status,
            "sha256": hashlib.sha256(raw).hexdigest()[:16], "manifest": manifest_digest[:16],
            "secretChanges": retired}


def run_once(env: dict[str, str] | None = None, *, now: int | None = None) -> dict:
    values = os.environ if env is None else env
    timestamp = int(time.time()) if now is None else now
    storage = Path(values.get("STORAGE_ROOT", "/mnt/storage"))
    tenant_root = Path(values.get("OPENCLAW_TENANT_ROOT", str(storage / "ai-stand-data/openclaw-tenants")))
    intent_dir = tenant_root / "network-intents"
    effective_dir = tenant_root / "model-access"
    attributes = _authentik_service_attributes(values)
    provider_catalog, provider_updates = _sync_provider_catalog(
        storage, attributes, values.get("DOCKER_CLI", "docker"), now=timestamp)
    service = values.get("AGENTGATEWAY_SERVICE", "ai-stand_agentgateway")
    docker = values.get("DOCKER_CLI", "docker")
    values = dict(values)
    values["STACK_NAME"] = service.split("_", 1)[0]
    config_path = Path(values.get("AGENTGATEWAY_CONFIG_TARGET", str(storage / "agentgateway-data/server/config.yaml")))
    relayed = _fetch_openclaw_intents(values, intent_dir, timestamp)
    networks = reconcile_network_owner("agentgateway", docker, service, intent_dir / "networks.json",
                                       now=timestamp)
    if networks.get("changed", 0):
        current = _service_snapshot(docker, service)
        _wait_service_ready(docker, service, current["id"])
    snapshots = {name: _sync_access_snapshot(intent_dir, effective_dir, name, timestamp)
                 for name in ("model-access", "mcp-access")}
    config = _sync_agentgateway_config(intent_dir, config_path, service, docker, values, timestamp,
                                       provider_catalog)
    llm_jwks = _sync_llm_jwks(docker, service, values)
    return {"status": "ready", "networks": networks["status"], "snapshots": snapshots,
            "openclawIntents": relayed,
            "configuration": config["status"], "providerCatalog": provider_catalog["version"],
            "providerUpdates": provider_updates, "llmJwks": llm_jwks}


def main() -> int:
    interval = RECONCILE_INTERVAL_SECONDS
    lock_path = Path(os.environ.get("AGENTGATEWAY_RECONCILE_LOCK", "/run/lock/ai-stand-agentgateway-reconcile.lock"))
    threading.Thread(target=runtime.heartbeat_forever, name="heartbeat", daemon=True).start()
    relay_state: dict[str, ThreadingHTTPServer] = {}
    relay_stop = threading.Event()
    threading.Thread(target=serve_provider_catalog_when_available,
                     args=(dict(os.environ), relay_stop, relay_state),
                     name="provider-catalog-relay", daemon=True).start()
    print(json.dumps({"service": "agentgateway-reconcile", "event": "first-attempt-wait",
                      "seconds": RECONCILE_FIRST_ATTEMPT_SECONDS}, separators=(",", ":")), flush=True)
    time.sleep(RECONCILE_FIRST_ATTEMPT_SECONDS)
    while True:
        started = time.monotonic()
        descriptor = None
        try:
            if not lock_path.is_absolute() or ".." in lock_path.parts:
                raise NetworkIntentError("agentgateway-reconcile-lock-path-invalid")
            descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print(json.dumps({"service": "agentgateway-reconcile", "status": "skipped",
                                  "reason": "operation-already-running"}, separators=(",", ":")), flush=True)
            else:
                result = run_once()
                print(json.dumps({"service": "agentgateway-reconcile", **result},
                                 separators=(",", ":")), flush=True)
        except (OSError, ValueError, TypeError, NetworkIntentError, RuntimeError) as error:
            print(json.dumps({"service": "agentgateway-reconcile", "status": "degraded",
                              "reason": str(error) if isinstance(error, NetworkIntentError)
                              else "owner-reconcile-failed"}, separators=(",", ":")), flush=True)
        finally:
            if descriptor is not None:
                os.close(descriptor)
        time.sleep(max(0, interval - (time.monotonic() - started)))


if __name__ == "__main__":
    raise SystemExit(main())
