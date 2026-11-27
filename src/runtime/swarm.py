"""Protected Swarm component operations used by the Ansible roles."""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from typing import Any
from urllib.parse import quote, urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener, urlopen

# Published sources are immutable and shared by bind-mounted reconciler tasks.
sys.dont_write_bytecode = True

from tools.host_secret_sync import safe_failure_code
from components.authentik.profile_attributes import managed_attributes


ROOT = Path(__file__).resolve().parents[1]
DEPLOYMENT_CONFIG = ROOT / "deployment.json"
COMPONENTS_DIR = ROOT / "components"
RECONCILES_DIR = ROOT / "reconciles"
COMPONENTS = frozenset({
    "authentik", "nginx", "certbot", "agentgateway", "llama-cpp", "openwebui",
    "openclaw", "coder", "gitea", "portainer", "jira-mcp", "confluence-mcp",
    "imap-mcp", "webdav-mcp", "exchange-mcp",
})
MCP_COMPONENTS = frozenset({"jira-mcp", "confluence-mcp", "imap-mcp", "webdav-mcp", "exchange-mcp"})
MCP_RECONCILES = frozenset(f"{name}-reconcile" for name in MCP_COMPONENTS)
COMPONENT_ORDER = ("nginx", "certbot", "authentik", "portainer", "llama-cpp", "agentgateway",
                   "jira-mcp", "confluence-mcp", "imap-mcp", "webdav-mcp", "exchange-mcp",
                   "openwebui", "gitea", "coder", "openclaw")
RECONCILES = frozenset({
    "nginx-reconcile", "certbot-reconcile", "llama-cpp-reconcile",
    "openwebui-reconcile", "openclaw-reconcile", "coder-reconcile",
    "gitea-reconcile", "portainer-reconcile", "agentgateway-reconcile",
}) | MCP_RECONCILES
# These pre-reconcile services are intentionally outside the publisher's
# Compose inventory. There is currently no trusted producer for end-to-end
# owner-bound Git and direct-backend MCP smoke receipts, so they must never be
# included in the generic writer-quiesce list or retired by this command.
SMOKE_GATED_LEGACY_SERVICES = frozenset({
    "ai-stand_ssh-key-sender",
    "ai-stand_ssh-key-receiver",
    "ai-stand_mcp-egress-proxy",
})
MCP_WITHDRAWAL_RECEIPT_READY = False
PORTAINER_GLOBAL_RETIREMENT_READY = True
HOST_PREPARE_BOOTSTRAP_SOURCES = (
    "runtime/swarm.py",
    "tools/host_prepare.py", "tools/host_preflight.py", "tools/host_maintenance.py",
    "tools/component_profile.py", "tools/host_secret_sync.py",
    "components/certbot/prepare-host.py",
    "components/authentik/maintenance.py", "components/authentik/provision_bootstrap.py",
    "components/authentik/provision_profile_owner.py", "components/authentik/provision_reconciler_account.py",
    "components/authentik/provision_reconciler_identity.py",
    "components/agentgateway/config.yaml", "components/agentgateway/prepare_host.py",
    "components/authentik/docker/icons/openwebui.png",
    "components/authentik/docker/icons/portainer.svg", "components/authentik/docker/icons/agentgateway.svg",
    "components/authentik/docker/icons/openclaw.png", "components/authentik/docker/icons/coder.svg",
    "components/authentik/docker/icons/gitea.svg", "components/openwebui/prepare_host.py",
    "reconciles/openwebui/openwebui-scripts/tool_server_sync.py",
    "reconciles/openwebui/openwebui-scripts/model_access_snapshot.py",
    "reconciles/openwebui/openwebui-scripts/model_access.py",
    "components/__init__.py", "components/authentik/__init__.py",
    "components/authentik/attributes.py", "components/authentik/profile_attributes.py", "components/agentgateway/__init__.py",
    "components/agentgateway/model_policy.py",
    "reconciles/llama-cpp/model-catalog/local_model_ready.py",
    "reconciles/llama-cpp/model-catalog/active_bundle.py",
    "reconciles/llama-cpp/model-catalog/desired.py",
    "reconciles/llama-cpp/model-catalog/selection.py",
    "reconciles/llama-cpp/model-catalog/catalog.lock.json",
)
# MCP services are rendered with owner-specific Secret mounts by their
# reconcile service. Their base Compose files remain component-owned inputs,
# but the publisher must not deploy them as a static stack fragment.
DYNAMIC_COMPONENTS = MCP_COMPONENTS
DEPENDENCIES: dict[str, frozenset[str]] = {
    "authentik": frozenset(), "nginx": frozenset(),
    "certbot": frozenset({"nginx"}),
    "agentgateway": frozenset({"authentik", "nginx"}),
    "llama-cpp": frozenset(),
    "openwebui": frozenset({"authentik", "nginx", "agentgateway"}),
    "openclaw": frozenset({"authentik", "nginx", "agentgateway", "gitea"}),
    "coder": frozenset({"authentik", "nginx", "gitea"}),
    "gitea": frozenset({"authentik", "nginx"}),
    "portainer": frozenset({"authentik", "nginx"}),
    "jira-mcp": frozenset({"authentik", "agentgateway"}),
    "confluence-mcp": frozenset({"authentik", "agentgateway"}),
    "imap-mcp": frozenset({"authentik", "agentgateway"}),
    "webdav-mcp": frozenset({"authentik", "agentgateway"}),
    "exchange-mcp": frozenset({"authentik", "agentgateway"}),
}
RECONCILE_REQUIREMENTS: dict[str, frozenset[str]] = {
    "nginx-reconcile": frozenset({"nginx"}),
    "certbot-reconcile": frozenset({"certbot"}),
    "llama-cpp-reconcile": frozenset({"llama-cpp"}),
    "openwebui-reconcile": frozenset({"openwebui"}),
    "openclaw-reconcile": frozenset({"openclaw"}),
    "coder-reconcile": frozenset({"coder"}),
    "gitea-reconcile": frozenset({"gitea"}),
    "portainer-reconcile": frozenset({"portainer", "authentik"}),
    "agentgateway-reconcile": frozenset({"agentgateway", "authentik"}),
    **{f"{name}-reconcile": frozenset({name}) for name in MCP_COMPONENTS},
}
ROUTED = frozenset({"authentik", "openwebui", "portainer", "agentgateway", "gitea", "openclaw", "coder"})
PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(?::[-?]|[-?])[^}]*)?\}")
PLACEMENT_TEST = re.compile(r"^(node\.labels\.[A-Za-z0-9_.-]+|node\.role|node\.platform\.os)\s*(==|!=)\s*([A-Za-z0-9_.-]+)$")
PROCESS_ENVIRONMENT = frozenset({
    "PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "HOMEDRIVE",
    "HOMEPATH", "HOME", "TMP", "TEMP", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_HOST",
    "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_API_VERSION", "SSL_CERT_FILE", "SSL_CERT_DIR",
    # Docker Desktop locates CLI plugins through its Program Files install path.
    # Keep these OS-owned discovery variables while filtering component overrides.
    "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
})


class DeployError(RuntimeError):
    pass


def _assert_legacy_service_retirement_authorized(name: str) -> None:
    """Fail closed: no trusted end-to-end smoke receipt producer exists yet."""
    if name in SMOKE_GATED_LEGACY_SERVICES:
        raise DeployError(
            f"retirement of {name} is disabled: no trusted producer verifies fresh owner-bound Git identity, "
            "exact live ServiceSpec, and direct MCP backend connectivity; service remains active"
        )


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str):
        super().__init__("localhost", timeout=30)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class _PipeSocket:
    def __init__(self, process: subprocess.Popen[bytes]):
        self.process = process

    def sendall(self, data: bytes) -> None:
        if self.process.stdin is None:
            raise OSError("Docker dial-stdio input is closed")
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def makefile(self, mode: str = "r", buffering: int | None = None):
        if self.process.stdout is None:
            raise OSError("Docker dial-stdio output is closed")
        return self.process.stdout

    def close(self) -> None:
        if self.process.stdin:
            self.process.stdin.close()
        if self.process.stdout:
            self.process.stdout.close()
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)


class _SSHDialHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, user: str | None, port: int, ssh: str = "ssh"):
        super().__init__("docker-ssh", timeout=30)
        self.host, self.user, self.port, self.ssh = host, user, port, ssh

    def connect(self) -> None:
        target = f"{self.user}@{self.host}" if self.user else self.host
        command = [self.ssh, "-T", "-o", "BatchMode=yes", "-p", str(self.port), target,
                   "docker", "system", "dial-stdio"]
        try:
            process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL)
        except OSError as error:
            raise DeployError("could not start Docker SSH API transport") from error
        self.sock = _PipeSocket(process)


class DockerEngineAPI:
    """Small Docker Engine API client for exact service-spec version-CAS rollback."""

    @staticmethod
    def _api_version_tuple(value: object) -> tuple[int, int]:
        if not isinstance(value, str):
            raise DeployError("Docker Engine returned an invalid API version")
        match = re.fullmatch(r"v?(\d+)\.(\d+)", value)
        if not match:
            raise DeployError("Docker Engine returned an invalid API version")
        return int(match.group(1)), int(match.group(2))

    def __init__(self, endpoint: str, *, tls_path: str | None = None, skip_tls_verify: bool = False):
        parsed = urlsplit(endpoint)
        if parsed.scheme in {"unix", "npipe"}:
            if parsed.scheme != "unix":
                raise DeployError("Docker Engine API rollback does not support npipe endpoints")
            self.connection_factory = lambda: _UnixHTTPConnection(parsed.path)
        elif parsed.scheme == "ssh" and parsed.hostname:
            user = parsed.username
            port = parsed.port or 22
            self.connection_factory = lambda: _SSHDialHTTPConnection(parsed.hostname, user, port)
        elif parsed.scheme in {"tcp", "http", "https"} and parsed.hostname:
            port = parsed.port or (2376 if parsed.scheme == "https" else 2375)
            if parsed.scheme == "https":
                context = ssl.create_default_context()
                if tls_path:
                    context.load_verify_locations(cafile=str(Path(tls_path) / "ca.pem"))
                    context.load_cert_chain(str(Path(tls_path) / "cert.pem"), str(Path(tls_path) / "key.pem"))
                if skip_tls_verify:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                self.connection_factory = lambda: http.client.HTTPSConnection(parsed.hostname, port, context=context, timeout=30)
            else:
                self.connection_factory = lambda: http.client.HTTPConnection(parsed.hostname, port, timeout=30)
        else:
            raise DeployError("Docker Engine API rollback requires a unix, tcp, https, or ssh context")

        # Negotiate against the daemon before making versioned requests. A stale
        # hardcoded API can omit fields from ServiceSpec and make a guarded
        # rollback compare or restore an incomplete object.
        connection = self.connection_factory()
        try:
            connection.request("GET", "/version")
            response = connection.getresponse()
            payload = response.read(65536)
            if response.status != 200 or len(payload) >= 65536:
                raise DeployError("could not negotiate Docker Engine API version")
            info = json.loads(payload.decode("utf-8"))
        except (OSError, http.client.HTTPException, json.JSONDecodeError, UnicodeError) as error:
            raise DeployError("could not negotiate Docker Engine API version") from error
        finally:
            connection.close()
        if not isinstance(info, dict):
            raise DeployError("Docker Engine returned invalid version metadata")
        maximum = info.get("ApiVersion")
        minimum = info.get("MinAPIVersion")
        max_tuple = self._api_version_tuple(maximum)
        min_tuple = self._api_version_tuple(minimum)
        if min_tuple > max_tuple:
            raise DeployError("Docker Engine returned an inconsistent API version range")
        override = os.environ.get("AI_STAND_DOCKER_API_VERSION")
        selected = self._api_version_tuple(override) if override else max_tuple
        if not min_tuple <= selected <= max_tuple:
            raise DeployError("requested Docker Engine API version is outside daemon support")
        self.version = "v%d.%d" % selected

    def request(self, method: str, path: str, value: dict[str, Any] | None = None) -> Any:
        connection = self.connection_factory()
        # ``http.client`` encodes string bodies with ISO-8859-1. Docker
        # ServiceSpecs may contain user-facing Unicode (for example Coder's
        # sign-in text), so serialize JSON to UTF-8 bytes explicitly.
        body = None if value is None else json.dumps(
            value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        try:
            connection.request(method, f"/{self.version}{path}", body=body,
                               headers={"Content-Type": "application/json"} if body else {})
            response = connection.getresponse()
            payload = response.read()
            if response.status < 200 or response.status >= 300:
                raise DeployError(f"Docker Engine API {method} failed with HTTP {response.status}")
            if not payload:
                return None
            return json.loads(payload.decode("utf-8"))
        except (OSError, http.client.HTTPException, json.JSONDecodeError) as error:
            raise DeployError(f"Docker Engine API {method} request failed") from error
        finally:
            connection.close()

    def request_bytes(self, method: str, path: str, value: dict[str, Any] | None = None) -> bytes:
        """Return an Engine API response body without JSON decoding (container logs)."""
        connection = self.connection_factory()
        body = None if value is None else json.dumps(
            value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        try:
            connection.request(method, f"/{self.version}{path}", body=body,
                               headers={"Content-Type": "application/json"} if body else {})
            response = connection.getresponse()
            payload = response.read()
            if response.status < 200 or response.status >= 300:
                raise DeployError(f"Docker Engine API {method} failed with HTTP {response.status}")
            return payload
        except (OSError, http.client.HTTPException) as error:
            raise DeployError(f"Docker Engine API {method} request failed") from error
        finally:
            connection.close()

    def inspect_service(self, name: str) -> dict[str, Any] | None:
        try:
            value = self.request("GET", f"/services/{quote(name, safe='')}")
        except DeployError as error:
            if "HTTP 404" in str(error):
                return None
            raise
        if not isinstance(value, dict) or not isinstance(value.get("Spec"), dict):
            raise DeployError(f"invalid Docker Engine service response for {name}")
        return value

    def update_service_spec(self, service_id: str, version: int, spec: dict[str, Any]) -> None:
        self.request("POST", f"/services/{quote(service_id, safe='')}/update?version={version}", spec)

    def inspect_network(self, network_id: str) -> dict[str, Any]:
        value = self.request("GET", f"/networks/{quote(network_id, safe='')}")
        if not isinstance(value, dict) or not isinstance(value.get("Name"), str):
            raise DeployError("invalid Docker Engine network response")
        return value

    def inspect_secret(self, secret_id: str) -> dict[str, Any]:
        value = self.request("GET", f"/secrets/{quote(secret_id, safe='')}")
        if not isinstance(value, dict) or not isinstance((value.get("Spec") or {}).get("Name"), str):
            raise DeployError("invalid Docker Engine secret response")
        return value

    def find_secret_by_name(self, name: str) -> dict[str, Any]:
        filters = quote(json.dumps({"name": [name]}, separators=(",", ":")), safe="")
        values = self.request("GET", f"/secrets?filters={filters}")
        matches = [item for item in values if isinstance(item, dict)
                   and (item.get("Spec") or {}).get("Name") == name] if isinstance(values, list) else []
        if len(matches) != 1 or not isinstance(matches[0].get("ID"), str):
            raise DeployError(f"Docker Engine secret lookup is ambiguous for {name}")
        return matches[0]

    def inspect_config(self, config_id: str) -> dict[str, Any]:
        value = self.request("GET", f"/configs/{quote(config_id, safe='')}")
        if not isinstance(value, dict) or not isinstance((value.get("Spec") or {}).get("Name"), str):
            raise DeployError("invalid Docker Engine config response")
        return value

    def find_config_by_name(self, name: str) -> dict[str, Any]:
        filters = quote(json.dumps({"name": [name]}, separators=(",", ":")), safe="")
        values = self.request("GET", f"/configs?filters={filters}")
        matches = [item for item in values if isinstance(item, dict)
                   and (item.get("Spec") or {}).get("Name") == name] if isinstance(values, list) else []
        if len(matches) != 1 or not isinstance(matches[0].get("ID"), str):
            raise DeployError(f"Docker Engine config lookup is ambiguous for {name}")
        return matches[0]


def _docker_engine_api(args: argparse.Namespace) -> DockerEngineAPI:
    context_name = args.context or os.environ.get("DOCKER_CONTEXT")
    if context_name:
        endpoint_result = _run([args.docker, "context", "inspect", context_name,
                                "--format", "{{json .Endpoints.docker}}"], os.environ.copy())
        tls_path_result = _run([args.docker, "context", "inspect", context_name,
                               "--format", "{{.Storage.TLSPath}}"], os.environ.copy())
        try:
            endpoint = json.loads(endpoint_result.stdout)
            host = endpoint["Host"]
            tls_path = tls_path_result.stdout.strip() or None
            return DockerEngineAPI(host, tls_path=tls_path, skip_tls_verify=bool(endpoint.get("SkipTLSVerify")))
        except (json.JSONDecodeError, KeyError, TypeError) as error:
            raise DeployError("could not resolve Docker context Engine API endpoint") from error
    host = os.environ.get("DOCKER_HOST")
    if not host:
        raise DeployError("Docker Engine API rollback needs an explicit context or DOCKER_HOST")
    verify_tls = bool(os.environ.get("DOCKER_TLS_VERIFY"))
    tls_path = os.environ.get("DOCKER_CERT_PATH") if verify_tls else None
    if host.startswith("tcp://") and verify_tls:
        host = "https://" + host.removeprefix("tcp://")
    return DockerEngineAPI(host, tls_path=tls_path, skip_tls_verify=not verify_tls)


OPERATION_LOCK_CONFIG = "ai-stand-operation-lock-v1"
OPERATION_LOCK_LABEL = "ai-stand.operation-lock"


def _operation_lock_payload(owner: str, nonce: str) -> tuple[bytes, dict[str, str]]:
    if owner not in {"deploy", "embedding-transition"} or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise DeployError("invalid operation lock owner or nonce")
    payload = json.dumps({"nonce": nonce, "owner": owner, "version": 1},
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
    labels = {OPERATION_LOCK_LABEL: "true", f"{OPERATION_LOCK_LABEL}.owner": owner,
              f"{OPERATION_LOCK_LABEL}.nonce": nonce}
    return payload, labels


def _inspect_optional_config(api: DockerEngineAPI, config_id: str) -> dict[str, Any] | None:
    try:
        return api.inspect_config(config_id)
    except DeployError as error:
        if "HTTP 404" in str(error):
            return None
        raise


def _validate_operation_lock_config(config: dict[str, Any], config_id: str,
                                    owner: str, nonce: str) -> None:
    expected_payload, expected_labels = _operation_lock_payload(owner, nonce)
    spec = config.get("Spec") or {}
    if (config.get("ID") != config_id or spec.get("Name") != OPERATION_LOCK_CONFIG
            or spec.get("Labels") != expected_labels
            or spec.get("Data") != base64.b64encode(expected_payload).decode("ascii")):
        raise DeployError("shared operation lock identity or payload changed; failing closed")


def _acquire_operation_lock(api: DockerEngineAPI, owner: str, nonce: str | None = None) -> tuple[str, str]:
    nonce = secrets.token_hex(16) if nonce is None else nonce
    payload, labels = _operation_lock_payload(owner, nonce)
    request = {"Name": OPERATION_LOCK_CONFIG, "Labels": labels,
               "Data": base64.b64encode(payload).decode("ascii")}
    created: dict[str, Any] | None = None
    create_error: Exception | None = None
    try:
        created = api.request("POST", "/configs/create", request)
    except Exception as error:
        # A transport failure may happen after the Engine accepted the create.
        # Resolve only our unguessable nonce by inspecting the fixed name.
        create_error = error
    config_id = created.get("ID") if isinstance(created, dict) else None
    if not isinstance(config_id, str) or not config_id:
        try:
            candidate = _inspect_optional_config(api, OPERATION_LOCK_CONFIG)
        except Exception as error:
            raise DeployError("shared operation lock create result is unknown; failing closed") from error
        if candidate is None:
            if create_error is not None:
                raise DeployError("could not acquire shared operation lock") from create_error
            raise DeployError("Docker Engine returned no ID for shared operation lock")
        candidate_id = candidate.get("ID")
        if not isinstance(candidate_id, str):
            raise DeployError("shared operation lock has an invalid identity; failing closed")
        try:
            _validate_operation_lock_config(candidate, candidate_id, owner, nonce)
        except DeployError as error:
            raise DeployError("another or stale operation owns the shared lock") from error
        config_id = candidate_id
    config = _inspect_optional_config(api, config_id)
    if config is None:
        raise DeployError("shared operation lock disappeared during acquisition")
    _validate_operation_lock_config(config, config_id, owner, nonce)
    return config_id, nonce


def _release_operation_lock(api: DockerEngineAPI, config_id: str, owner: str, nonce: str) -> None:
    current = _inspect_optional_config(api, config_id)
    if current is None:
        raise DeployError("shared operation lock disappeared before confirmed release")
    _validate_operation_lock_config(current, config_id, owner, nonce)
    try:
        api.request("DELETE", f"/configs/{quote(config_id, safe='')}")
    except DeployError as error:
        # A lost DELETE response is resolved by exact object ID only.
        if "HTTP 404" not in str(error):
            current = _inspect_optional_config(api, config_id)
            if current is not None:
                raise DeployError("shared operation lock release is unknown; failing closed") from error
    if _inspect_optional_config(api, config_id) is not None:
        raise DeployError("shared operation lock still exists after release")


@contextmanager
def _operation_lock(api: DockerEngineAPI, owner: str):
    config_id, nonce = _acquire_operation_lock(api, owner)
    lease = _OperationLockLease(config_id, owner, nonce)
    try:
        yield lease
    except BaseException as error:
        if not lease.keep_pending and isinstance(error, Exception):
            _release_operation_lock(api, config_id, owner, nonce)
        raise
    else:
        _release_operation_lock(api, config_id, owner, nonce)


class _OperationLockLease:
    def __init__(self, config_id: str | None = None, owner: str | None = None, nonce: str | None = None,
                 scope: str | None = None) -> None:
        self.keep_pending = False
        self.config_id, self.owner, self.nonce = config_id, owner, nonce
        self.scope = scope

    def metadata(self) -> dict[str, str]:
        if not isinstance(self.config_id, str) or self.owner != "deploy" or not isinstance(self.nonce, str):
            raise DeployError("shared operation lock identity unavailable")
        _operation_lock_payload(self.owner, self.nonce)
        result = {"configId": self.config_id, "owner": self.owner, "nonce": self.nonce}
        if self.scope is not None:
            result["scope"] = self.scope
        return result

    def preserve_pending(self) -> None:
        self.keep_pending = True


def _mcp_reconcile_transaction_action(api: DockerEngineAPI, profile: dict[str, Any], env: dict[str, str],
                                     action: str, nonce: str, timeout: int = 180) -> None:
    """Run a nonce-bound action in the exact local MCP reconcile task."""
    if action not in {"finalize", "rollback", "rollback-if-pending"} or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        raise DeployError("invalid MCP deployment transaction action")
    stack = profile["stack"]
    name = f"{stack}_mcp-reconcile"
    image = env.get("MCP_RECONCILE_IMAGE", "").strip()
    repo = env.get("AI_STAND_DIR", "").rstrip("/")
    manifest = env.get("READONLY_MCP_MANIFEST", "").strip()
    if not image or not repo or not manifest:
        raise DeployError("MCP reconcile transaction endpoint is not configured")

    def snapshot() -> dict[str, Any]:
        service = api.inspect_service(name)
        if service is None:
            raise DeployError("MCP reconcile service is missing during transaction action")
        spec = service.get("Spec") or {}
        labels = spec.get("Labels") or {}
        replicas = ((spec.get("Mode") or {}).get("Replicated") or {}).get("Replicas")
        container_spec = ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {})
        if (spec.get("Name") != name or labels.get("com.docker.stack.namespace") != stack
                or labels.get("ai-stand.reconcile") != "mcp-reconcile"
                or replicas != 1 or container_spec.get("Image") != image
                or not isinstance(service.get("ID"), str)):
            raise DeployError("MCP reconcile service identity or image is unexpected")
        info = api.request("GET", "/info")
        node_id = (info.get("Swarm") or {}).get("NodeID") if isinstance(info, dict) else None
        if not isinstance(node_id, str) or not node_id:
            raise DeployError("Docker Engine is not bound to a Swarm node for MCP action")
        filters = quote(json.dumps({"service": [service["ID"]], "desired-state": ["running"]},
                                   separators=(",", ":")))
        tasks = api.request("GET", f"/tasks?filters={filters}")
        active = [task for task in tasks if isinstance(task, dict) and task.get("DesiredState") == "running"
                  and (task.get("Status") or {}).get("State") == "running"] if isinstance(tasks, list) else []
        if len(active) != 1:
            raise DeployError("MCP reconcile does not have exactly one running task")
        task = active[0]
        container_id = ((task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID")
        task_image = (((task.get("Spec") or {}).get("ContainerSpec") or {}).get("Image"))
        if (task.get("ServiceID") != service["ID"] or task.get("NodeID") != node_id
                or task_image != image or not isinstance(task.get("ID"), str)
                or not isinstance(container_id, str)):
            raise DeployError("MCP reconcile task is not pinned to the local Engine and expected image")
        container = api.request("GET", f"/containers/{quote(container_id, safe='')}/json")
        c_labels = ((container.get("Config") or {}).get("Labels") or {}) if isinstance(container, dict) else {}
        if (not isinstance(container, dict) or container.get("Id") != container_id
                or not (container.get("State") or {}).get("Running")
                or (container.get("Config") or {}).get("Image") != image
                or c_labels.get("com.docker.swarm.service.id") != service["ID"]
                or c_labels.get("com.docker.swarm.task.id") != task["ID"]
                or c_labels.get("com.docker.swarm.node.id") != node_id
                or c_labels.get("com.docker.swarm.service.name") != name):
            raise DeployError("MCP reconcile task container identity is ambiguous")
        return {"service": service, "taskId": task["ID"], "nodeId": node_id,
                "containerId": container_id, "image": image}

    before = snapshot()
    script = f"{repo}/reconciles/mcp-reconcile/readonly-mcp/reconcile.py"
    created = api.request("POST", f"/containers/{quote(before['containerId'], safe='')}/exec", {
        "AttachStdout": False, "AttachStderr": False, "Tty": False,
        "Cmd": ["python3", script, "--manifest", manifest,
                "--transaction-action", action, "--transaction-nonce", nonce],
    })
    exec_id = created.get("Id") if isinstance(created, dict) else None
    if not isinstance(exec_id, str) or not exec_id:
        raise DeployError("Docker Engine did not create the MCP transaction action")
    api.request_bytes("POST", f"/exec/{quote(exec_id, safe='')}/start", {"Detach": True, "Tty": False})
    deadline = time.monotonic() + timeout
    result = None
    while time.monotonic() < deadline:
        result = api.request("GET", f"/exec/{quote(exec_id, safe='')}/json")
        if isinstance(result, dict) and result.get("Running") is False:
            break
        time.sleep(0.2)
    if not isinstance(result, dict) or result.get("Running") is not False or result.get("ExitCode") != 0:
        raise DeployError(f"MCP reconcile transaction {action} did not complete")
    after = snapshot()
    if any(after[key] != before[key] for key in ("taskId", "nodeId", "containerId", "image")):
        raise DeployError("MCP reconcile task changed during transaction action")
    if (after["service"].get("ID") != before["service"].get("ID")
            or after["service"].get("Spec") != before["service"].get("Spec")):
        raise DeployError("MCP reconcile ServiceSpec changed during transaction action")


def read_profile(path: Path) -> dict[str, Any]:
    try:
        profile = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise DeployError(f"cannot read installation profile: {path}") from error
    if not isinstance(profile, dict) or profile.get("schemaVersion") != 1:
        raise DeployError("unsupported profile schema")
    return profile


def _names(profile: dict[str, Any], key: str, allowed: frozenset[str], *, allow_empty: bool = False) -> frozenset[str]:
    values = profile.get(key)
    if (not isinstance(values, list) or (not values and not allow_empty)
            or any(not isinstance(value, str) for value in values)):
        qualifier = "list" if allow_empty else "non-empty list"
        raise DeployError(f"{key} must be a {qualifier} of names")
    if len(values) != len(set(values)):
        raise DeployError(f"{key} contains duplicate names")
    unknown = set(values) - allowed
    if unknown:
        raise DeployError(f"unknown {key}: {', '.join(sorted(unknown))}")
    return frozenset(values)


def validate_profile(profile: dict[str, Any]) -> tuple[frozenset[str], frozenset[str]]:
    try:
        managed_attributes(profile)
    except ValueError as error:
        raise DeployError(str(error)) from error
    installation = profile.get("installation")
    stack = profile.get("stack")
    if not isinstance(installation, str) or not re.fullmatch(r"[a-z0-9]+(?:[_-]+[a-z0-9]+)*", installation):
        raise DeployError("invalid installation identifier")
    if not isinstance(stack, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", stack):
        raise DeployError("invalid stack name")
    selected = _names(profile, "components", COMPONENTS)
    reconciles = _names(profile, "reconciles", RECONCILES, allow_empty=True)
    for component in sorted(selected):
        missing = DEPENDENCIES[component] - selected
        if missing:
            raise DeployError(f"{component} requires: {', '.join(sorted(missing))}")
    for service, required in RECONCILE_REQUIREMENTS.items():
        active = service in reconciles
        should_be_active = required <= selected
        if active != should_be_active:
            raise DeployError(f"{service} selection does not match its component dependencies")
    storage = profile.get("storage")
    if not isinstance(storage, dict) or not isinstance(storage.get("root"), str):
        raise DeployError("storage.root is required")
    if not PurePosixPath(storage["root"]).is_absolute() or ".." in PurePosixPath(storage["root"]).parts:
        raise DeployError("storage.root must be an absolute normalized path")
    nodes = profile.get("nodes")
    if not isinstance(nodes, dict) or len(nodes) < 1:
        raise DeployError("profile must define at least one node")
    for name, value in nodes.items():
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name) or not isinstance(value, dict):
            raise DeployError("invalid node inventory")
        if (not isinstance(value.get("hostname"), str) or not isinstance(value.get("address"), str)
                or not isinstance(value.get("swarmName"), str)
                or value.get("role") not in {"manager", "worker"}
                or value.get("platform") not in {"linux", "windows"}
                or not isinstance(value.get("labels"), dict)
                or any(not isinstance(key, str) or type(label) is not bool
                       for key, label in value["labels"].items())):
            raise DeployError(f"node {name} needs hostname and address")
        ssh_user = value.get("sshUser")
        if ssh_user is not None and (not isinstance(ssh_user, str)
                                     or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", ssh_user)):
            raise DeployError(f"node {name} has invalid sshUser")
    domains = profile.get("domains")
    if not isinstance(domains, dict) or not ROUTED <= set(domains):
        raise DeployError("domains must define every routed component")
    for key in ROUTED:
        host = domains.get(key)
        if not isinstance(host, str) or not re.fullmatch(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
            raise DeployError(f"invalid domain for {key}")
    inference = profile.get("inference")
    if not isinstance(inference, dict) or inference.get("accelerator") not in {"amd", "nvidia", "cpu"}:
        raise DeployError("inference.accelerator must be amd, nvidia, or cpu")
    instances = inference.get("instances")
    if not isinstance(instances, dict) or not instances:
        raise DeployError("inference instances are required")
    for name, instance in instances.items():
        if not isinstance(instance, dict) or instance.get("node") not in nodes:
            raise DeployError(f"invalid inference instance {name}")
    if not isinstance(profile.get("composeEnvironment", {}), dict):
        raise DeployError("composeEnvironment must be an object")
    component_stacks = profile.get("componentStacks", {})
    if not isinstance(component_stacks, dict):
        raise DeployError("componentStacks must be an object")
    for name, value in component_stacks.items():
        if name not in COMPONENTS or not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", value):
            raise DeployError(f"invalid stack override for component {name}")
    component_service_stacks = profile.get("componentServiceStacks", {})
    if not isinstance(component_service_stacks, dict):
        raise DeployError("componentServiceStacks must be an object")
    for component, services in component_service_stacks.items():
        if component not in COMPONENTS or not isinstance(services, dict) or not services:
            raise DeployError(f"invalid service stack overrides for component {component}")
        for service, service_stack in services.items():
            if (not isinstance(service, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", service)
                    or not isinstance(service_stack, str)
                    or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", service_stack)):
                raise DeployError(f"invalid service stack override for component {component}")
    if component_service_stacks and not selected & set(component_service_stacks):
        raise DeployError("componentServiceStacks refer to components that are not selected")
    if component_service_stacks and (set(component_service_stacks) != {"agentgateway"}
                                     or set(component_service_stacks["agentgateway"])
                                     != {"openclaw-model-access-authorizer"}):
        raise DeployError("only the existing agentgateway model-access authorizer may use a separate stack")
    deployment = profile.get("deployment", {})
    if not isinstance(deployment, dict):
        raise DeployError("deployment must be an object")
    if "tempRoot" in deployment:
        temp_root = deployment["tempRoot"]
        if (not isinstance(temp_root, str) or not PurePosixPath(temp_root).is_absolute()
                or ".." in PurePosixPath(temp_root).parts):
            raise DeployError("deployment.tempRoot must be an absolute normalized path")
        source_path = deployment.get("sourcePath")
        if isinstance(source_path, str):
            temp_parts, source_parts = PurePosixPath(temp_root).parts, PurePosixPath(source_path).parts
            if temp_parts[:len(source_parts)] == source_parts:
                raise DeployError("deployment.tempRoot must be outside the immutable release")
    if "backupRoot" in deployment:
        backup_root = deployment["backupRoot"]
        if (not isinstance(backup_root, str) or not PurePosixPath(backup_root).is_absolute()
                or ".." in PurePosixPath(backup_root).parts):
            raise DeployError("deployment.backupRoot must be an absolute normalized path")
    quiesce_services = deployment.get("quiesceServices", [])
    if (not isinstance(quiesce_services, list) or len(quiesce_services) > 32
            or any(not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,126}", name)
                   for name in quiesce_services)
            or len(quiesce_services) != len(set(quiesce_services))):
        raise DeployError("deployment.quiesceServices must contain unique Swarm service names")
    for service_name in quiesce_services:
        _assert_legacy_service_retirement_authorized(service_name)
    if quiesce_services and "backupRoot" not in deployment:
        raise DeployError("deployment.backupRoot is required when quiesceServices are configured")
    ingress = profile.get("ingressRollout")
    if not isinstance(ingress, dict):
        raise DeployError("ingressRollout is required")
    ingress_service = ingress.get("service")
    if not isinstance(ingress_service, str) or not re.fullmatch(r"[a-z0-9_-]+_nginx", ingress_service):
        raise DeployError("ingressRollout.service must be a stack-qualified nginx service")
    if component_stacks.get("nginx") != ingress_service.rsplit("_", 1)[0]:
        raise DeployError("componentStacks.nginx must match the ingress service stack prefix")
    networks = profile.get("networks")
    required_networks = {"stack", "ingress", "core", "models", "proxyAuthentik",
                         "openclawRouteConfig", "openclawModelAccess", "mcpBackend"}
    if not isinstance(networks, dict) or not required_networks <= set(networks):
        raise DeployError("networks must define all shared overlay names")
    if any(not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", value)
           for value in networks.values()):
        raise DeployError("network names must be valid Docker names")
    if networks["stack"] != stack:
        raise DeployError("networks.stack must match the installation stack")
    if profile.get("deploymentNode") not in nodes:
        raise DeployError("deploymentNode must identify a node in the profile")
    component_hosts = ingress.get("componentHosts")
    if (not isinstance(component_hosts, dict) or set(component_hosts) != ROUTED
            or any(not isinstance(value, str) or not value for value in component_hosts.values())):
        raise DeployError("ingressRollout.componentHosts must cover every routed component")
    if (not isinstance(ingress.get("backupRoot"), str) or not PurePosixPath(ingress["backupRoot"]).is_absolute()
            or not isinstance(ingress.get("sourcePath"), str) or not PurePosixPath(ingress["sourcePath"]).is_absolute()):
        raise DeployError("ingressRollout backupRoot and sourcePath must be absolute paths")
    reconcile_images = profile.get("reconcileImages", {})
    if (not isinstance(reconcile_images, dict) or set(reconcile_images) != RECONCILES
            or ingress.get("probeImage") != reconcile_images.get("nginx-reconcile")):
        raise DeployError("ingress probe image must match the nginx-reconcile image pin")
    compose_environment = profile.get("composeEnvironment", {})
    if (not isinstance(compose_environment, dict)
            or any(not isinstance(key, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key)
                   or not isinstance(value, str)
                   or any(ord(character) < 32 or ord(character) == 127 for character in value)
                   for key, value in compose_environment.items())):
        raise DeployError("composeEnvironment must map environment names to strings")
    return selected, reconciles


def _reconcile_directory(name: str) -> Path:
    return RECONCILES_DIR / name.removesuffix("-reconcile")


def compose_files(components: frozenset[str], reconciles: frozenset[str]) -> list[Path]:
    result = [COMPONENTS_DIR / name / "compose.yaml" for name in sorted(components)]
    result += [_reconcile_directory(name) / "compose.yaml" for name in sorted(reconciles)]
    missing = [path.relative_to(ROOT).as_posix() for path in result if not path.is_file()]
    if missing:
        raise DeployError("missing Compose files: " + ", ".join(missing))
    return result


def validate_repository_layout() -> list[Path]:
    """Require exactly the approved component and reconcile directories."""
    expected = ((COMPONENTS_DIR, COMPONENTS), (RECONCILES_DIR, {_reconcile_directory(name).name for name in RECONCILES}))
    all_paths: list[Path] = []
    for parent, names in expected:
        if not parent.is_dir():
            raise DeployError(f"missing directory: {parent.relative_to(ROOT).as_posix()}")
        actual = {path.name for path in parent.iterdir()
                  if path.is_dir() and path.name not in {"__pycache__", "_shared"}}
        if actual != names:
            missing, extra = sorted(names - actual), sorted(actual - names)
            details = []
            if missing:
                details.append("missing: " + ", ".join(missing))
            if extra:
                details.append("unexpected: " + ", ".join(extra))
            raise DeployError(f"invalid {parent.name}/ layout ({'; '.join(details)})")
        for name in sorted(names):
            compose = parent / name / "compose.yaml"
            if not compose.is_file():
                raise DeployError(f"missing Compose file: {compose.relative_to(ROOT).as_posix()}")
            all_paths.append(compose)
    return all_paths


def _compose_environment(profile: dict[str, Any], paths: list[Path], *, for_plan: bool) -> dict[str, str]:
    # Compose interpolation is profile-owned. Inherit only process and Docker
    # transport settings; a shell variable or repository .env must not silently
    # override component, domain, accelerator, or model values from the profile.
    env = {key: value for key, value in os.environ.items() if key in PROCESS_ENVIRONMENT}
    # Compose otherwise reads a nearby .env file as a second source of profile
    # values. Keep the installation profile authoritative for plan and deploy.
    env["COMPOSE_DISABLE_ENV_FILE"] = "1"
    values = profile.get("composeEnvironment", {})
    env.update({key: str(value) for key, value in values.items()})
    env.update({
        "AI_STAND_INSTALLATION": profile["installation"],
        "STACK_NAME": profile["stack"],
        "STORAGE_ROOT": profile["storage"]["root"],
        "IM_TZ": str(profile.get("timezone", "UTC")),
        "AI_STAND_COMPONENTS_JSON": json.dumps(profile.get("components", []), separators=(",", ":")),
        "AI_STAND_RECONCILES_JSON": json.dumps(profile.get("reconciles", []), separators=(",", ":")),
        "IM_UID": str(profile["storage"].get("uid", 10000)),
        "IM_GID": str(profile["storage"].get("gid", 20000)),
        "CERT_DOMAIN": str(profile["domains"]["certificate"]),
        "NGINX_INGRESS_SERVICE": str(profile["ingressRollout"]["service"]),
        "NGINX_SWARM_CONFIG_PATH": str(profile["ingressRollout"]["sourcePath"]),
    })
    network_environment = {
        "AI_STAND_NETWORK_INGRESS": "ingress",
        "AI_STAND_NETWORK_CORE": "core",
        "AI_STAND_NETWORK_MODELS": "models",
        "AI_STAND_NETWORK_PROXY_AUTHENTIK": "proxyAuthentik",
        "AI_STAND_NETWORK_OPENCLAW_ROUTE": "openclawRouteConfig",
        "AI_STAND_NETWORK_OPENCLAW_ACCESS": "openclawModelAccess",
        "AI_STAND_NETWORK_MCP_BACKEND": "mcpBackend",
    }
    for variable, key in network_environment.items():
        if key in profile["networks"]:
            env[variable] = str(profile["networks"][key])
    accelerator = profile.get("inference", {}).get("accelerator")
    if accelerator == "amd":
        env.update({"LLAMACPP_ACCELERATOR": "amd", "LLAMACPP_GPU_LAYERS": "all", "LLAMACPP_REQUIRE_GPU": "1",
                    "LLAMACPP_SUPPLEMENTAL_GIDS": "44:993", "AMD_VISIBLE_DEVICES": "all",
                    "NVIDIA_VISIBLE_DEVICES": "void"})
    elif accelerator == "nvidia":
        env.update({"LLAMACPP_ACCELERATOR": "nvidia", "LLAMACPP_GPU_LAYERS": "all", "LLAMACPP_REQUIRE_GPU": "1",
                    "LLAMACPP_SUPPLEMENTAL_GIDS": "", "AMD_VISIBLE_DEVICES": "", 
                    "NVIDIA_VISIBLE_DEVICES": "all", "NVIDIA_DRIVER_CAPABILITIES": "compute,utility"})
    else:
        env.update({"LLAMACPP_ACCELERATOR": "cpu", "LLAMACPP_GPU_LAYERS": "0", "LLAMACPP_REQUIRE_GPU": "0",
                    "LLAMACPP_SUPPLEMENTAL_GIDS": "", "AMD_VISIBLE_DEVICES": "", 
                    "NVIDIA_VISIBLE_DEVICES": "void"})
    deployment = profile.get("deployment", {})
    if isinstance(deployment, dict) and isinstance(deployment.get("sourcePath"), str):
        env["AI_STAND_DIR"] = deployment["sourcePath"]
        env["CERTBOT_HOOK_DIR"] = str(PurePosixPath(deployment["sourcePath"]) / "components/certbot/dns")
    env["AI_STAND_INSTALLATION"] = profile["installation"]
    for name, node in profile["nodes"].items():
        upper = re.sub(r"[^A-Za-z0-9]", "_", name).upper()
        env[f"{upper}_NODE_NAME"] = name
        env[f"{upper}_IP"] = str(node["address"])
    for key, value in profile["domains"].items():
        env[f"{key.upper()}_HOST"] = str(value)
    env["AUTHENTIK_URL"] = f"https://{profile['domains']['authentik']}"
    env["PORTAINER_RECONCILE_URL"] = f"https://{profile['domains']['portainer']}"
    images = profile.get("reconcileImages", {})
    if not isinstance(images, dict):
        raise DeployError("reconcileImages must be an object")
    for name, image in images.items():
        if name not in RECONCILES or not isinstance(image, str) or not image.strip():
            raise DeployError(f"invalid image for {name}")
        variable = name.replace("-", "_").upper() + "_IMAGE"
        env[variable] = image
    if for_plan:
        required = set()
        for path in paths:
            required.update(match.group(1) for match in PLACEHOLDER.finditer(path.read_text(encoding="utf-8")))
        for key in required:
            env.setdefault(key, f"PLAN_{key}")
    return env


def _run(command: list[str], env: dict[str, str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    # profile_rollout can wait for a global ingress task rollout, run per-node
    # probes, and then wait for its own CAS rollback. Give the operation enough
    # time to finish recovery before the parent publisher can terminate it.
    timeout = 1200 if any(Path(part).name == "profile_rollout.py" for part in command) else 180
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DeployError(f"failed to run {Path(command[0]).name}") from error
    if check and result.returncode:
        detail = result.stderr.strip().splitlines()[-1:] or ["command failed"]
        raise DeployError(detail[0][:400])
    return result


def _component_owner(profile: dict[str, Any], component: str) -> str:
    node = profile.get("owners", {}).get(component)
    if node not in profile["nodes"]:
        raise DeployError(f"inventory does not identify the owner for {component}")
    return node


def _storage_on(profile: dict[str, Any], node: str) -> str:
    return profile["nodes"][node].get("storage", profile["storage"])["root"]


def _reconcile_identity_steps(profile: dict[str, Any], *, fresh_empty_state: bool = False
                              ) -> list[tuple[str, str, str, list[str], str]]:
    """Return host-local, idempotent identity preparation steps in dependency order."""
    installation = profile["installation"]
    storage = profile["storage"]["root"]
    backup_root = str(PurePosixPath(profile["deployment"]["backupRoot"]) / "reconcile-identities")
    selected = set(profile.get("components", []))
    steps: list[tuple[str, str, str, list[str], str]] = []
    if "authentik" in selected:
        steps.append((_component_owner(profile, "authentik"), "python3", "components/authentik/maintenance.py",
                      ["provision-reconcile-accounts", "--installation", installation, "--node-name", _component_owner(profile, "authentik")],
                      "Authentik reconcile accounts"))
    # Coder reconcile uses a regular, non-Premium account with a narrowly scoped
    # API token; prepare it only after the Coder service is available.
    if "coder" in selected:
        steps.append((_component_owner(profile, "coder"), "python3", "components/coder/remote-mcp/maintenance.py",
                      ["prepare-reconcile-token", "--installation", installation, "--node-name", _component_owner(profile, "coder")],
                      "Coder reconcile account"))
    if "gitea" in selected:
        steps.append((_component_owner(profile, "gitea"), "python3", "components/gitea/maintenance.py",
                      ["prepare-reconcile-token", "--installation", installation, "--node-name", _component_owner(profile, "gitea")],
                      "Gitea reconcile account"))
    if "portainer" in selected and "portainer-reconcile" in profile.get("reconciles", []):
        steps.append((_component_owner(profile, "portainer"), "python3", "components/portainer/prepare_reconcile.py",
                      ["--installation", installation, "--node-name", _component_owner(profile, "portainer")],
                      "Portainer reconcile account"))
    if "openwebui" in selected:
        steps.append((_component_owner(profile, "openwebui"), "python3",
                      "reconciles/openwebui/openwebui-scripts/model_access_snapshot.py",
                      ["--migrate-service-account", "--backup-root", backup_root],
                      "OpenWebUI Authentik identity"))
    if "openclaw" in selected:
        steps.append((_component_owner(profile, "authentik"), "python3", "reconciles/openclaw/tenants/maintenance.py",
                      ["configure-openclaw-tenants" if fresh_empty_state else "migrate-openclaw-tenant-identity",
                       "--installation", installation, "--node-name", _component_owner(profile, "authentik")],
                      "OpenClaw reconcile identity"))
        if "openclaw-reconcile" in profile.get("reconciles", []):
            image = profile.get("composeEnvironment", {}).get("OPENCLAW_IMAGE")
            if not isinstance(image, str) or not image:
                raise DeployError("OpenClaw image is required for embedding verifier preparation")
            steps.append((_component_owner(profile, "openclaw"), "python3", "reconciles/llama-cpp/model-migration/verifier_pin.py",
                          ["--ensure-active", "--storage-root", storage, "--base-image-ref", image],
                          "OpenClaw embedding verifier"))
    return steps


def _run_verified_host_command(args: argparse.Namespace, profile: dict[str, Any], node_name: str,
                               interpreter: str, relative: str, arguments: list[str],
                               env: dict[str, str], label: str,
                               stdin_payload: bytes | None = None, capture: bool = False) -> bytes | None:
    """Run one maintenance entrypoint against its node's immutable release copy."""
    node = profile.get("nodes", {}).get(node_name)
    source_path = profile.get("deployment", {}).get("sourcePath")
    if (not isinstance(node, dict) or not isinstance(node.get("hostname"), str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", node["hostname"])
            or not isinstance(source_path, str) or not PurePosixPath(source_path).is_absolute()
            or ".." in PurePosixPath(source_path).parts):
        raise DeployError(f"cannot identify the protected host release for {label}")
    source_file = ROOT / relative
    if not source_file.is_file() or source_file.is_symlink():
        raise DeployError(f"maintenance entrypoint is missing for {label}")
    expected = hashlib.sha256(source_file.read_bytes()).hexdigest()
    local_names = {socket.gethostname().casefold(), socket.getfqdn().casefold()}
    local_names |= {name.split(".", 1)[0] for name in tuple(local_names)}
    remote_names = {node["hostname"].casefold(), node.get("swarmName", "").casefold()}
    remote_names |= {name.split(".", 1)[0] for name in tuple(remote_names) if name}
    if local_names & remote_names:
        _verify_runtime_source(profile)
        runtime = Path(source_path).resolve(strict=True)
        runtime_file = runtime / relative
        if (not runtime_file.is_file() or runtime_file.is_symlink()
                or not runtime_file.resolve().is_relative_to(runtime)
                or hashlib.sha256(runtime_file.read_bytes()).hexdigest() != expected):
            raise DeployError(f"verified local entrypoint differs for {label}")
        command = [interpreter, str(runtime_file), *arguments]
        run_env = dict(env, COMPOSE_DISABLE_ENV_FILE="1", PYTHONDONTWRITEBYTECODE="1")
        if args.context:
            run_env["DOCKER_CONTEXT"] = args.context
            run_env.pop("DOCKER_HOST", None)
        try:
            result = subprocess.run(command, cwd=runtime, env=run_env, input=stdin_payload,
                                    text=stdin_payload is None,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    check=False, timeout=1800)
        except (OSError, subprocess.SubprocessError) as error:
            raise DeployError(f"stage={label} node={node_name} error=LOCAL_COMMAND_UNAVAILABLE") from error
        if result.returncode:
            local_output = (result.stderr + b"\n" + result.stdout).decode("utf-8", errors="replace") \
                if isinstance(result.stderr, bytes) else result.stderr + "\n" + result.stdout
            code = safe_failure_code(local_output)
            raise DeployError(f"stage={label} node={node_name} error={code}")
        print(f"ai-stand deploy: prepared {label} on {node_name}")
        if capture:
            return result.stdout if isinstance(result.stdout, bytes) else result.stdout.encode("utf-8")
        return None

    loader = r'''import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

p = json.load(sys.stdin)
root = Path(p["sourcePath"]).resolve(strict=True)
if not root.is_dir():
    raise SystemExit("release is not a directory")
for directory in (root, *root.parents):
    info = directory.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit("release path is not root protected")
script = root / p["relative"]
if script.is_symlink() or root not in script.resolve(strict=True).parents or not script.is_file():
    raise SystemExit("maintenance entrypoint is unsafe")
for directory in script.parents:
    if root not in directory.parents and directory != root:
        raise SystemExit("maintenance path escapes release")
    info = directory.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit("maintenance directory is not root protected")
    if directory == root:
        break
if hashlib.sha256(script.read_bytes()).hexdigest() != p["sha256"]:
    raise SystemExit("maintenance entrypoint differs from the selected release")
env = dict(os.environ, COMPOSE_DISABLE_ENV_FILE="1", PYTHONDONTWRITEBYTECODE="1")
sys.path.insert(0, str(root))
from tools.host_secret_sync import safe_failure_code
encoded_input = p.get("stdinPayloadBase64")
payload_input = base64.b64decode(encoded_input, validate=True) if encoded_input is not None else None
result = subprocess.run([p["interpreter"], str(script), *p["arguments"]], cwd=root, env=env,
                        input=payload_input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
if result.returncode:
    output = (result.stderr + b"\n" + result.stdout).decode("utf-8", errors="replace")
    print("AI_STAND_SAFE_ERROR_CODE=" + safe_failure_code(output), file=sys.stderr)
else:
    sys.stdout.buffer.write(result.stdout)
    sys.stderr.buffer.write(result.stderr)
raise SystemExit(result.returncode)
'''
    payload = {"sourcePath": source_path, "relative": relative, "sha256": expected,
               "interpreter": interpreter, "arguments": arguments}
    if stdin_payload is not None:
        payload["stdinPayloadBase64"] = base64.b64encode(stdin_payload).decode("ascii")
    ssh_target = f"{node['sshUser']}@{node['hostname']}" if node.get("sshUser") else node["hostname"]
    command = [getattr(args, "ssh", "ssh"), "-A", "-T", "-o", "BatchMode=yes",
               "-o", "IdentityFile=none", "-o", "StrictHostKeyChecking=yes", ssh_target,
               "sudo -n python3 -B -c " + shlex.quote(loader)]
    try:
        result = subprocess.run(command, input=json.dumps(payload, separators=(",", ":")),
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                check=False, timeout=1800)
    except (OSError, subprocess.SubprocessError) as error:
        raise DeployError(f"stage={label} node={node_name} error=SSH_EXEC_UNAVAILABLE") from error
    if result.returncode:
        output = result.stderr + "\n" + result.stdout
        marker = re.search(r"AI_STAND_SAFE_ERROR_CODE=([A-Z0-9_]+)", output)
        code = marker.group(1) if marker else safe_failure_code(output)
        if (not re.fullmatch(r"PORTAINER_RECONCILE_PREPARE_[A-Z0-9_]+", code) and code not in {
            "SSH_HOST_KEY_FAILED", "SSH_AUTH_FAILED", "SSH_DNS_FAILED", "SSH_UNREACHABLE",
            "SSH_REFUSED", "HOST_LOCK_BUSY", "REQUIRED_CREDENTIAL_MISSING", "HOST_CREDENTIAL_MISSING",
            "HOST_CREDENTIAL_METADATA_INVALID", "HOST_CREDENTIAL_CONFLICT", "CODER_DEPENDENCY_NOT_READY",
            "SERVICE_NOT_READY", "CODER_API_HTTP_FAILURE", "CODER_TOKEN_AUTH_FAILED",
            "CODER_ACCOUNT_ROLE_INVALID", "OPENCLAW_IDENTITY_CONFIG_CONFLICT", "REMOTE_COMMAND_FAILED",
        }):
            code = "REMOTE_COMMAND_FAILED"
        raise DeployError(f"stage={label} node={node_name} error={code}")
    print(f"ai-stand deploy: prepared {label} on {node_name}")
    return result.stdout.encode("utf-8") if capture else None


IDENTITY_STEP_RECONCILES = {
    "MCP Authentik identity": "mcp-reconcile",
    "Coder reconcile account": "coder-reconcile",
    "Gitea reconcile account": "gitea-reconcile",
    "Portainer reconcile account": "portainer-reconcile",
    "OpenWebUI Authentik identity": "openwebui-reconcile",
    "OpenClaw reconcile identity": "openclaw-reconcile",
    "OpenClaw embedding verifier": "openclaw-reconcile",
}
IDENTITY_BOOTSTRAP_LABELS = frozenset({"Authentik reconcile accounts"})


def _identity_steps_before_reconcile(profile: dict[str, Any], reconcile: str,
                                     *, include_bootstrap: bool,
                                     fresh_empty_state: bool = False
                                     ) -> list[tuple[str, str, str, list[str], str]]:
    if reconcile not in RECONCILES:
        raise DeployError(f"unknown reconcile identity stage: {reconcile}")
    return [step for step in _reconcile_identity_steps(profile, fresh_empty_state=fresh_empty_state)
            if ((include_bootstrap and step[4] in IDENTITY_BOOTSTRAP_LABELS)
                or IDENTITY_STEP_RECONCILES.get(step[4]) == reconcile)]


def _prepare_reconcile_identities(args: argparse.Namespace, profile: dict[str, Any],
                                  env: dict[str, str], reconcile: str,
                                  *, include_bootstrap: bool) -> None:
    # Keep each live reconciler on its old, internally consistent config until
    # its replacement is about to start. In particular, MCP/OpenClaw identity
    # files switch immediately before their own Compose stage.
    for node_name, interpreter, relative, arguments, label in _identity_steps_before_reconcile(
            profile, reconcile, include_bootstrap=include_bootstrap,
            fresh_empty_state=getattr(args, "fresh_empty_state", False)):
        _run_verified_host_command(args, profile, node_name, interpreter, relative, arguments, env, label)


def _prepare_authentik_host_secrets(args: argparse.Namespace, profile: dict[str, Any],
                                    env: dict[str, str]) -> None:
    """Ensure the profile's host-owned secrets exist before dependent services start."""
    if "authentik" not in profile.get("components", []):
        raise DeployError("stage=host-credentials error=AUTHENTIK_COMPONENT_REQUIRED")
    _run_verified_host_command(
        args, profile, _component_owner(profile, "authentik"), "python3", "components/authentik/maintenance.py",
        ["prepare-host", "--installation", profile["installation"], "--node-name", _component_owner(profile, "authentik")],
        env, "host credential preparation",
    )


def _sync_coder_host_secrets(args: argparse.Namespace, profile: dict[str, Any],
                             env: dict[str, str]) -> None:
    """Deliver the two protected Coder bootstrap inputs to its node over SSH stdin."""
    source = _component_owner(profile, "authentik")
    target = _component_owner(profile, "coder")
    if source == target:
        return
    helper = "tools/host_secret_sync.py"
    payload = _run_verified_host_command(
        args, profile, source, "python3", helper,
        ["send", "--storage-root", _storage_on(profile, source)], env, "Coder credential source",
        capture=True,
    )
    if not payload:
        raise DeployError("Coder credential source returned no payload")
    _run_verified_host_command(
        args, profile, target, "python3", helper,
        ["receive", "--storage-root", _storage_on(profile, target)],
        env, "Coder host credentials", stdin_payload=payload,
    )


def _sync_openclaw_gitea_host_key(args: argparse.Namespace, profile: dict[str, Any],
                                   env: dict[str, str]) -> None:
    """Pin the public host key from Gitea's persistent data on the tenant node."""
    if not {"gitea", "openclaw"} <= set(profile.get("components", [])):
        return
    source = _component_owner(profile, "gitea")
    target = _component_owner(profile, "openclaw")
    storage = _storage_on(profile, target)
    host = profile.get("domains", {}).get("gitea")
    port = profile.get("composeEnvironment", {}).get("GITEA_SSH_PORT", "2222")
    if (not isinstance(storage, str) or not PurePosixPath(storage).is_absolute()
            or ".." in PurePosixPath(storage).parts or not isinstance(host, str)
            or not isinstance(port, (str, int))):
        raise DeployError("stage=OpenClaw Gitea host key error=PROFILE_INVALID")
    relative = "reconciles/openclaw/tenants/prepare_gitea_known_hosts.py"
    spec = importlib.util.spec_from_file_location("ai_stand_gitea_pin", ROOT / relative)
    if spec is None or spec.loader is None:
        raise DeployError("stage=OpenClaw Gitea host key error=ENTRYPOINT_UNAVAILABLE")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    data = str(PurePosixPath(_storage_on(profile, source)) / "gitea-data/gitea/data")
    try:
        raw = _run_verified_host_command(
            args, profile, source, "python3", relative,
            ["--read-public-key", data], env, "Gitea public host key", capture=True,
        )
        algorithm, key = module.parse_public_key_bytes(raw or b"")
    except (OSError, ValueError, module.PinError):
        raise DeployError("stage=OpenClaw Gitea host key error=PUBLIC_KEY_UNAVAILABLE") from None
    pin = str(PurePosixPath(storage) / "ai-stand-data/openclaw-tenants/ssh/gitea_known_hosts")
    _run_verified_host_command(
        args, profile, target, "python3", relative,
        ["--public-key-stdin", "--hostname", host, "--port", str(port), "--output", pin],
        env, "OpenClaw Gitea host key", stdin_payload=(algorithm + " " + key + "\n").encode("ascii"),
    )


def _prepare_component_integration(args: argparse.Namespace, profile: dict[str, Any],
                                   env: dict[str, str], component: str, stage_names: list[str]) -> None:
    if component == 'authentik' and f"{profile['stack']}_authentik-server" in stage_names:
        owner = _component_owner(profile, "authentik")
        _run_verified_host_command(
            args, profile, owner, 'python3', 'tools/backup_postgres.py',
            [f"{profile['stack']}_authentik-postgresql", profile['deployment']['backupRoot']],
            env, 'Authentik database backup')
        _run_verified_host_command(
            args, profile, owner, 'python3', 'components/authentik/maintenance.py',
            ['configure-authentik', '--installation', profile['installation'], '--node-name', owner],
            env, 'Authentik profile and groups')
        _run_verified_host_command(
            args, profile, owner, 'python3', 'components/authentik/provision_test_accounts.py',
            ['--storage-root', _storage_on(profile, owner), '--authentik-origin', env['AUTHENTIK_URL'],
             '--profile', str(PurePosixPath(profile["deployment"]["sourcePath"]) / "deployment.json")], env, 'Authentik managed accounts')
    if component == 'portainer' and f"{profile['stack']}_portainer" in stage_names:
        _run_verified_host_command(
            args, profile, _component_owner(profile, "portainer"), 'python3',
            'components/portainer/configure_authentik.py',
            ['--storage', profile['storage']['root'],
             '--authentik', 'https://' + profile['domains']['authentik'],
             '--portainer', 'https://' + profile['domains']['portainer']],
            env, 'Portainer Authentik integration')
    if component == 'gitea' and f"{profile['stack']}_gitea" in stage_names:
        owner = _component_owner(profile, "gitea")
        _run_verified_host_command(
            args, profile, owner, 'python3', 'components/gitea/maintenance.py',
            ['configure-authentik', '--installation', profile['installation'], '--node-name', owner],
            env, 'Gitea Authentik integration')


def _verify_nginx_certificates(args: argparse.Namespace, profile: dict[str, Any], env: dict[str, str]) -> None:
    release_profile = str(PurePosixPath(profile["deployment"]["sourcePath"]) / "deployment.json")
    for node in profile["servicePlacement"]["nginx"]["nginx"]["nodes"]:
        _run_verified_host_command(args, profile, node, "python3", "components/certbot/prepare-host.py",
                                   ["--profile", release_profile, "--installation", profile["installation"]],
                                   env, "trusted Nginx TLS certificate")


def _profile_node_matches(node: dict[str, Any], constraint: str) -> bool:
    match = PLACEMENT_TEST.fullmatch(constraint)
    if not match:
        raise DeployError(f"unsupported Swarm placement constraint: {constraint}")
    key, operator, expected = match.groups()
    if key.startswith("node.labels."):
        actual = node.get("labels", {}).get(key.removeprefix("node.labels."))
        actual = "true" if actual is True else "false" if actual is False else None
    elif key == "node.role":
        actual = node.get("role")
    else:
        actual = node.get("platform")
    return actual == expected if operator == "==" else actual != expected


def inspect_compose(paths: list[Path], env: dict[str, str], profile: dict[str, Any], *,
                    docker: str = "docker") -> dict[Path, list[str]]:
    if shutil.which(docker) is None:
        raise DeployError("Docker CLI is not installed")
    services: dict[Path, list[str]] = {}
    for path in paths:
        result = _run([docker, "compose", "-f", str(path), "config", "--format", "json"], env)
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise DeployError(f"Compose did not return valid JSON for {path.relative_to(ROOT)}") from error
        if not isinstance(data, dict) or not isinstance(data.get("services"), dict) or not data["services"]:
            raise DeployError(f"Compose file has no services: {path.relative_to(ROOT)}")
        for name, service in data["services"].items():
            if not isinstance(service, dict):
                raise DeployError(f"invalid service definition in {path.relative_to(ROOT)}")
            constraints = service.get("deploy", {}).get("placement", {}).get("constraints", [])
            if not isinstance(constraints, list) or any(not isinstance(item, str) for item in constraints):
                raise DeployError(f"invalid placement constraints for {name}")
            if constraints and not any(all(_profile_node_matches(node, item) for item in constraints)
                                       for node in profile["nodes"].values()):
                raise DeployError(f"no profile node satisfies placement for {name} in {path.parent.name}")
        services[path] = list(data["services"])
    validate_unique_service_names(services)
    return services


def _validate_git_key_reconcile_colocation(profile: dict[str, Any], paths: list[Path],
                                           env: dict[str, str], docker: str) -> str | None:
    """Require the rendered Git key reader and all selected writers on one node.

    These services use node-local bind mounts, so checking profile defaults or
    source YAML is insufficient: interpolation can change the actual placement.
    Resolve each rendered constraint against the explicitly declared profile
    nodes and fail closed when a placement is ambiguous or unsupported.
    """
    selected = {path.parent.name: path for path in paths
                if path.parent.parent == RECONCILES_DIR}
    consumer_name = "gitea-reconcile"
    if consumer_name not in selected:
        return None
    participants = [consumer_name] + [name for name in ("coder-reconcile", "openclaw-reconcile")
                                      if name in selected]
    if len(participants) == 1:
        return None

    resolved: dict[str, str] = {}
    for name in participants:
        path = selected[name]
        result = _run([docker, "compose", "-f", str(path), "config", "--format", "json"], env)
        try:
            config = json.loads(result.stdout)
            services = config["services"]
            service = services[name]
            constraints = service["deploy"]["placement"]["constraints"]
        except (json.JSONDecodeError, KeyError, TypeError) as error:
            raise DeployError(f"cannot attest rendered Git key placement for {name}") from error
        if not isinstance(constraints, list) or not constraints or any(not isinstance(item, str)
                                                                       for item in constraints):
            raise DeployError(f"Git key service has no attestable placement constraints: {name}")
        matches = [node_name for node_name, node in profile["nodes"].items()
                   if all(_profile_node_matches(node, item) for item in constraints)]
        if len(matches) != 1:
            raise DeployError(f"Git key service placement does not resolve to exactly one profile node: {name}")
        resolved[name] = matches[0]
    consumer_node = resolved[consumer_name]
    if any(node_name != consumer_node for name, node_name in resolved.items()
           if name != consumer_name):
        raise DeployError("Git key reader and selected key writers must share one node-local storage host")
    return consumer_node


def validate_unique_service_names(services: dict[Path, list[str]]) -> None:
    owners: dict[str, Path] = {}
    for path, names in services.items():
        for name in names:
            previous = owners.get(name)
            if previous is not None:
                raise DeployError(
                    f"Compose service {name} is defined by both "
                    f"{previous.relative_to(ROOT).as_posix()} and {path.relative_to(ROOT).as_posix()}"
                )
            owners[name] = path


def build_plan(profile_path: Path, *, docker: str = "docker") -> tuple[dict[str, Any], list[Path], dict[Path, list[str]]]:
    all_files = validate_repository_layout()
    profile = read_profile(profile_path)
    selected, reconciles = validate_profile(profile)
    files = compose_files(selected, reconciles)
    # Resolve every component file during `plan`, including disabled ones, so
    # a profile change cannot reveal a broken Compose file only at rollout.
    env = _compose_environment(profile, all_files, for_plan=True)
    all_services = inspect_compose(all_files, env, profile, docker=docker)
    return profile, files, {path: all_services[path] for path in files}


def plan_application(args: argparse.Namespace) -> int:
    profile, files, services = build_plan(args.profile, docker=args.docker)
    if getattr(args, "scope", "full") == "component":
        component = getattr(args, "component_name", None)
        if component not in profile.get("components", []):
            raise DeployError("component scope requires one enabled component")
        path = COMPONENTS_DIR / component / "compose.yaml"
        if path not in services:
            raise DeployError("component Compose input was not validated")
        files = [path]
        services = {path: services[path]}
        print(f"Область: component={component} (зависимости должны быть уже опубликованы)")
    elif getattr(args, "component_name", None) is not None:
        raise DeployError("--component-name requires --scope component")
    elif getattr(args, "scope", "full") == "agentgateway-oidc":
        raise DeployError("legacy Agentgateway OIDC recovery must use the original immutable release")
    elif getattr(args, "scope", "full") == "llama-cpp-runtime-upgrade":
        if "llama-cpp" not in profile["components"] or "llama-cpp-reconcile" not in profile["reconciles"]:
            raise DeployError("llama-cpp-runtime-upgrade requires the enabled component and reconcile")
        path = COMPONENTS_DIR / "llama-cpp" / "compose.yaml"
        files = [path]
        services = {path: services[path]}
        print("Область: llama-cpp-runtime-upgrade (образы действующих runtime с сохранением моделей)")
    elif getattr(args, "scope", "full") in {"llama-cpp-seed", "llama-cpp-release"}:
        scope = getattr(args, "scope", "full")
        if "llama-cpp-reconcile" not in profile.get("reconciles", []):
            raise DeployError(f"{scope} scope requires llama-cpp-reconcile in the profile")
        if scope == "llama-cpp-release" and not {"llama-cpp", "openwebui", "openclaw"}.issubset(profile.get("components", [])):
            raise DeployError("llama-cpp-release requires llama-cpp, Open WebUI and OpenClaw")
        path = RECONCILES_DIR / "llama-cpp" / "compose.yaml"
        files = [path]
        if path not in services:
            raise DeployError(f"{scope} Compose inputs were not validated")
        services = {path: services[path]}
        print(f"Область: {scope} (только reconcile; model runtime не разворачивается)")
    elif args.scope == "portainer-login":
        if "portainer" not in profile["components"] or "portainer-reconcile" not in profile["reconciles"]:
            raise DeployError("portainer-login scope requires Portainer and its reconcile service")
        files, services = [], {}
        print("Область: portainer-login (OAuth-провайдер и существующие учётные записи Portainer)")
    elif getattr(args, "scope", "full") == "portainer-reconcile":
        if "portainer" not in profile.get("components", []) or "portainer-reconcile" not in profile.get("reconciles", []):
            raise DeployError("portainer-reconcile scope requires Portainer and its reconcile service")
        path = RECONCILES_DIR / "portainer" / "compose.yaml"
        if path not in services:
            raise DeployError("portainer-reconcile Compose input was not validated")
        files = [path]
        services = {path: services[path]}
        print("Область: portainer-reconcile (только сверка ролей; Portainer data не меняется)")
    elif getattr(args, "scope", "full") == "reconcile":
        target = getattr(args, "reconcile_name", None)
        if target not in profile.get("reconciles", []):
            raise DeployError("reconcile scope requires one enabled reconcile service")
        path = _reconcile_directory(target) / "compose.yaml"
        if path not in services:
            raise DeployError("selected reconcile Compose input was not validated")
        files = [path]
        services = {path: services[path]}
        print(f"Область: reconcile ({target}; только выбранная reconcile-служба)")
    elif getattr(args, "scope", "full") == "agentgateway-authorizer":
        if "agentgateway" not in profile.get("components", []):
            raise DeployError("agentgateway-authorizer scope requires the Agentgateway component")
        path = COMPONENTS_DIR / "agentgateway" / "compose.yaml"
        if path not in services or "openclaw-model-access-authorizer" not in services[path]:
            raise DeployError("Agentgateway model-access authorizer Compose input is unavailable")
        files = [path]
        services = {path: ["openclaw-model-access-authorizer"]}
        print("Область: agentgateway-authorizer (только ACL authorizer; gateway и PostgreSQL не меняются)")
    elif getattr(args, "scope", "full") == "agentgateway-owner":
        if "agentgateway" not in profile.get("components", []):
            raise DeployError("agentgateway-owner scope requires the Agentgateway component")
        path = COMPONENTS_DIR / "agentgateway" / "compose.yaml"
        if path not in services or "agentgateway" not in services[path]:
            raise DeployError("Agentgateway owner marker Compose input is unavailable")
        files = [path]
        services = {path: ["agentgateway"]}
        print("Область: agentgateway-owner (только метка владельца основного Gateway; база и authorizer не меняются)")
    print(f"Профиль: {profile['installation']} (stack {profile['stack']})")
    for path in files:
        if path.parent.parent == COMPONENTS_DIR:
            component = path.parent.name
            component_stack = profile.get("componentStacks", {}).get(component, profile["stack"])
            names = ", ".join(
                f"{profile.get('componentServiceStacks', {}).get(component, {}).get(name, component_stack)}_{name}"
                for name in services[path])
        else:
            names = ", ".join(f"{profile['stack']}_{name}" for name in services[path])
        print(f"- {path.relative_to(ROOT).as_posix()}: {names}")
    print("Проверки профиля и Compose завершены; Docker API не вызывался.")
    return 0


def _verify_authoritative_model_state(args: argparse.Namespace, profile: dict[str, Any],
                                      env: dict[str, str]) -> None:
    """Refuse a normal infrastructure rollout until live model state is attested."""
    state = Path(profile["storage"]["root"]) / "ai-stand-data" / "models"
    required = ("active.json", "instances.json", "image-pins.json", "desired.json")
    if (not state.is_absolute() or state.is_symlink() or not state.is_dir()
            or any((state / name).is_symlink() or not (state / name).is_file() for name in required)):
        raise DeployError("authoritative model state is absent or incomplete; use llama-cpp-seed scope before full deploy")
    verification_env = dict(env)
    verification_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if args.context:
        verification_env["DOCKER_CONTEXT"] = args.context
        verification_env.pop("DOCKER_HOST", None)
    model_catalog = RECONCILES_DIR / "llama-cpp" / "model-catalog"
    bundle = state / "active.json"
    readiness_spec = importlib.util.spec_from_file_location("ai_stand_local_model_ready",
                                                            model_catalog / "local_model_ready.py")
    if readiness_spec is None or readiness_spec.loader is None:
        raise DeployError("local model readiness reader is unavailable")
    readiness = importlib.util.module_from_spec(readiness_spec)
    readiness_spec.loader.exec_module(readiness)
    # The native verifier holds the same exclusive lock as the owner refresh.
    # Start early in a fresh lease, away from the next 300-second refresh.
    # A missed renewal still requires an actual new lease from the owner.
    deadline = time.monotonic() + readiness.MAX_LEASE_SECONDS
    waiting = False
    while True:
        try:
            lease = readiness.read_protected_json(bundle)["ready"]
            generated, expires = lease["generatedAt"], lease["expiresAt"]
            now = int(time.time())
            if (type(generated) is not int or type(expires) is not int or not 0 < generated <= now + 10
                    or not 0 < expires - generated <= readiness.MAX_LEASE_SECONDS):
                raise ValueError("invalid readiness timestamps")
        except (KeyError, TypeError, ValueError, OSError):
            raise DeployError("protected local model readiness lease is invalid") from None
        if expires - now >= 240:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DeployError("local model owner did not renew readiness before the verification deadline")
        if not waiting:
            print("ai-stand deploy: waiting for a fresh model readiness lease from llama-cpp-reconcile", flush=True)
            waiting = True
        time.sleep(min(3, remaining))
    command = [sys.executable, str(model_catalog / "publish_ready.py"),
               "--bundle", str(bundle),
               "--profile", str(state / "instances.json"),
               "--pins", str(state / "image-pins.json"),
               "--desired", str(state / "desired.json"),
               "--catalog", str(model_catalog / "catalog.lock.json"),
               "--stack", profile["stack"], "--verify"]
    budgets = state / "budgets.json"
    if budgets.is_file() and not budgets.is_symlink():
        command.extend(["--budgets", str(budgets)])
    _run(command, verification_env)


def _deployment_preserved_components(args: argparse.Namespace, profile: dict[str, Any]) -> frozenset[str]:
    raw = getattr(args, "preserve_component", []) or []
    if not isinstance(raw, list) or any(not isinstance(item, str) or item not in COMPONENTS for item in raw):
        raise DeployError("invalid --preserve-component selection")
    if len(raw) != len(set(raw)):
        raise DeployError("--preserve-component contains duplicates")
    selected = set(profile.get("components", []))
    preserved = frozenset(raw)
    if not preserved <= selected:
        raise DeployError("preserved components must also be enabled in the installation profile")
    return preserved


def _deployment_skipped_reconciles(args: argparse.Namespace, profile: dict[str, Any]) -> frozenset[str]:
    raw = getattr(args, "skip_reconcile", []) or []
    if not isinstance(raw, list) or any(not isinstance(item, str) or item not in RECONCILES for item in raw):
        raise DeployError("invalid --skip-reconcile selection")
    if len(raw) != len(set(raw)):
        raise DeployError("--skip-reconcile contains duplicates")
    selected = set(profile.get("reconciles", []))
    skipped = frozenset(raw)
    if not skipped <= selected:
        raise DeployError("skipped reconcile services must also be enabled in the installation profile")
    if skipped - {"gitea-reconcile", "coder-reconcile"}:
        raise DeployError("only Git reconciles may be deferred until their service credentials are available")
    return skipped


def _filter_preserved_component_files(files: list[Path], preserved: frozenset[str]) -> list[Path]:
    return [path for path in files
            if not (path.parent.parent == COMPONENTS_DIR and path.parent.name in preserved)]


def _verify_fresh_empty_model_state(args: argparse.Namespace, profile: dict[str, Any],
                                    env: dict[str, str], docker_command: list[str]) -> None:
    if "llama-cpp" not in profile.get("components", []):
        raise DeployError("--fresh-empty-state requires llama-cpp in the installation profile")
    compose_path = COMPONENTS_DIR / "llama-cpp" / "compose.yaml"
    # We only need the declared service names here. The model runtime Compose
    # intentionally requires a desired model, artifact, and generation, which
    # may be unavailable during a fresh-empty rollout. Render synthetic plan
    # values for interpolation; never use them
    # to create the runtime service.
    compose_env = _compose_environment(profile, [compose_path], for_plan=True)
    for key in PROCESS_ENVIRONMENT:
        if key in env:
            compose_env[key] = env[key]
    names = _component_service_names(profile, "llama-cpp", compose_path, compose_env, args.docker)
    existing = _existing_named_services(names, env, docker_command)
    if existing:
        raise DeployError("--fresh-empty-state requires the old model runtime services to be absent: "
                          + ", ".join(sorted(existing)))


def _previous_model_reconcile_profile(original_specs: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any] | None:
    """Read the prior profile only from its protected, read-only release bind."""
    snapshot = original_specs.get(f"{profile['stack']}_llama-cpp-reconcile")
    if not isinstance(snapshot, dict):
        return None
    mounts = (((snapshot.get("spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Mounts") or []
    candidates = [mount.get("Source") for mount in mounts if isinstance(mount, dict)
                  and mount.get("Type") == "bind" and mount.get("ReadOnly") is True
                  and isinstance(mount.get("Source"), str) and mount.get("Source") == mount.get("Target")
                  and mount["Source"].startswith("/opt/ai-stand/releases/")
                  and mount["Source"].endswith("/ai-stand")]
    if len(candidates) != 1:
        return None
    source = Path(candidates[0])
    if not source.is_absolute() or ".." in source.parts:
        return None
    try:
        for path in (source, *source.parents):
            info = path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or info.st_uid != 0 or info.st_mode & 0o022):
                return None
        file = source / "installations" / profile["installation"] / "profile.json"
        for path in (file, *list(file.parents)[:2]):
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return None
            if path == file and not stat.S_ISREG(info.st_mode):
                return None
        previous = json.loads(file.read_bytes())
        if (not isinstance(previous, dict) or previous.get("installation") != profile["installation"]
                or previous.get("storage", {}).get("root") != profile["storage"]["root"]):
            return None
        return previous
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _authorize_initial_model_reconcile(profile: dict[str, Any], previous_profile: dict[str, Any] | None = None) -> None:
    """Record successful fresh deployment without fabricating an active model."""
    storage = Path(profile["storage"]["root"])
    state = storage / "ai-stand-data/models"
    try:
        if any(path.is_symlink() for path in (storage, storage / "ai-stand-data", state)):
            raise DeployError("initial model state path contains a symlink")
        metadata = state.lstat()
        if (not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
                or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o700):
            raise DeployError("initial model state directory is not protected")
        if (state / "active.json").exists() or (state / "active.json").is_symlink():
            raise DeployError("fresh model bootstrap cannot overwrite an active bundle")
        encoded = json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        marker = {"version": 1, "installation": profile["installation"],
                  "profileSha256": hashlib.sha256(encoded).hexdigest()}
        path = state / "fresh-start.json"
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600):
                raise DeployError("initial model bootstrap marker conflicts with the profile")
            previous_marker = json.loads(path.read_bytes())
            if previous_marker != marker:
                previous_bytes = json.dumps(previous_profile, sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=True).encode("ascii")
                expected_previous = {"version": 1, "installation": profile["installation"],
                                     "profileSha256": hashlib.sha256(previous_bytes).hexdigest()}
                if previous_profile is None or previous_marker != expected_previous:
                    raise DeployError("initial model bootstrap marker conflicts with the profile")
                fd, temporary = tempfile.mkstemp(prefix=".fresh-start-", dir=state)
                try:
                    with os.fdopen(fd, "wb") as stream:
                        stream.write((json.dumps(marker, sort_keys=True, separators=(",", ":")) + "\n").encode())
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.chmod(temporary, 0o600)
                    os.replace(temporary, path)
                    parent_fd = os.open(state, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                    try:
                        os.fsync(parent_fd)
                    finally:
                        os.close(parent_fd)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
        else:
            _write_private_json(path, marker)
    except (OSError, ValueError, TypeError, KeyError) as error:
        raise DeployError("cannot prepare the protected initial model bootstrap marker") from error


def _guard_seed_scope_writers(profile: dict[str, Any], docker_command: list[str],
                              env: dict[str, str], api: DockerEngineAPI,
                              reconcile_name: str, rendered: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Fail closed if any legacy controller that may write model state is active."""
    snapshots: dict[str, dict[str, Any]] = {}
    for name in profile.get("deployment", {}).get("quiesceServices", []):
        current = _inspect_replicated_service(name, docker_command, env)
        if current is None:
            continue
        replicas, service_id, _version, evidence = current
        if replicas != 0:
            raise DeployError(f"legacy controller may still write model state: {name}; stop it through an approved maintenance path")
        _wait_service_stopped(name, docker_command, env)
        snapshot = _service_snapshot(api, [name]).get(name)
        if (snapshot is None or snapshot["id"] != service_id
                or snapshot["spec"] != evidence["serviceSpec"]):
            raise DeployError(f"legacy controller identity is ambiguous: {name}")
        snapshots[name] = snapshot

    current = api.inspect_service(reconcile_name)
    if current is not None:
        spec = current.get("Spec") or {}
        container = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
        env_values = _container_environment(spec, reconcile_name)
        wanted = rendered["services"]["llama-cpp-reconcile"]
        namespace = (spec.get("Labels") or {}).get("com.docker.stack.namespace")
        replicated = (spec.get("Mode") or {}).get("Replicated") or {}
        if (namespace != profile["stack"]
                or env_values.get("AI_STAND_MODEL_ADOPTION_ONLY") != "1"
                or container.get("Image") != wanted.get("image")
                or container.get("Command") != wanted.get("entrypoint")
                or container.get("Args") != wanted.get("command")
                or (spec.get("Labels") or {}).get("ai-stand.reconcile") != "llama-cpp-reconcile"
                or type(replicated.get("Replicas")) is not int):
            raise DeployError("existing llama-cpp-reconcile is not attested adoption-only; refusing competing model writers")
    return snapshots


def _deploy_llama_cpp_seed_scope(args: argparse.Namespace, profile: dict[str, Any],
                                 files: list[Path], api: DockerEngineAPI,
                                 operation_lock: _OperationLockLease) -> int:
    """Apply only the llama-cpp reconciler with mutating model jobs disabled."""
    path = RECONCILES_DIR / "llama-cpp" / "compose.yaml"
    if ("llama-cpp" not in profile.get("components", [])
            or "llama-cpp-reconcile" not in profile.get("reconciles", [])
            or path not in files):
        raise DeployError("llama-cpp-seed scope requires the llama-cpp component and reconciler")
    if args.context:
        context = _run([args.docker, "context", "inspect", args.context, "--format", "{{.Name}}"],
                       os.environ.copy())
        if context.stdout.strip() != args.context:
            raise DeployError("selected Docker context did not match the requested name")
    env = _compose_environment(profile, [path], for_plan=False)
    if args.context:
        env["DOCKER_CONTEXT"] = args.context
        env.pop("DOCKER_HOST", None)
    docker_command = [args.docker] + (["--context", args.context] if args.context else [])
    _required_compose_inputs([path], env)
    _check_swarm_nodes(profile, docker_command, env)
    stack = profile["stack"]
    service_name = f"{stack}_llama-cpp-reconcile"
    model_names = [f"{stack}_llamacpp01", f"{stack}_llamacpp02"]
    model_before = _service_snapshot(api, model_names)

    rendered_result = _run([args.docker, "compose", "-f", str(path), "config", "--format", "json"], env)
    try:
        rendered = json.loads(rendered_result.stdout)
        service = rendered["services"]["llama-cpp-reconcile"]
        service_environment = service.get("environment")
        if not isinstance(service_environment, dict):
            raise TypeError
        if service_environment.get("AI_STAND_MODEL_ADOPTION_ONLY") not in (None, "1"):
            raise ValueError
        service_environment["AI_STAND_MODEL_ADOPTION_ONLY"] = "1"
        local_names = list(rendered["services"])
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        raise DeployError("llama-cpp reconciler does not support the protected adoption-only mode") from error

    writer_before = _guard_seed_scope_writers(profile, docker_command, env, api, service_name, rendered)
    stage_path, private_stage, stage_config = _prepare_stage_compose(
        rendered, "llama-cpp-seed", Path(profile["deployment"].get("tempRoot") or ROOT / ".tmp"))
    applied: dict[str, dict[str, Any]] = {}
    original: dict[str, dict[str, Any]] = {}
    created: dict[str, dict[str, Any]] = {}
    names = [f"{stack}_{name}" for name in local_names]
    before = _service_snapshot(api, names)
    stage_started = False
    try:
        writer_before = _guard_seed_scope_writers(profile, docker_command, env, api, service_name, rendered)
        stage_started = True
        result = _run(docker_command + ["stack", "deploy", "--resolve-image", "never",
                                       "--compose-file", str(stage_path), stack], env, check=False)
        after = _service_snapshot(api, names)
        created_by_stage = _created_service_names(result.stdout if result is not None else "")
        networks = stage_config.get("networks", {})
        expected_service = stage_config["services"]["llama-cpp-reconcile"]
        for name in names:
            old, current = before.get(name), after.get(name)
            if old is None:
                if (current is None or name not in created_by_stage
                        or not _new_stage_spec_result_allowed(current, expected_service, stack, networks, api)):
                    raise DeployError(f"ambiguous llama-cpp reconciler creation; refusing rollback of {name}")
                created[name] = current
                applied[name] = current
            else:
                if current is None or current["id"] != old["id"]:
                    raise DeployError(f"llama-cpp reconciler identity changed; refusing rollback of {name}")
                if current["spec"] != old["spec"]:
                    if not _stage_spec_result_allowed(old, {"Spec": current["spec"]},
                                                      expected_service, stack, networks, api,
                                                      stage_config.get("secrets", {}),
                                                      stage_config.get("configs", {})):
                        raise DeployError(f"llama-cpp reconciler ServiceSpec change is ambiguous: {name}")
                    original[name] = old
                    applied[name] = current
        if result is None or result.returncode:
            raise DeployError("llama-cpp seed stage failed after service attribution")
        targets = _compose_readiness_targets(stack, path, env, args.docker,
                                             "llama-cpp-reconcile", stage_config, profile=profile)
        _wait_named_services_ready(targets, docker_command, env, api, profile, "llama-cpp-reconcile")
        model_after = _service_snapshot(api, model_names)
        if {name: (item["id"], item["spec"]) for name, item in model_after.items()} != {
                name: (item["id"], item["spec"]) for name, item in model_before.items()}:
            raise DeployError("model runtime ServiceSpec changed during reconcile-only seed stage")
        writer_after = _guard_seed_scope_writers(profile, docker_command, env, api, service_name, rendered)
        if {name: (item["id"], item["spec"]) for name, item in writer_after.items()} != {
                name: (item["id"], item["spec"]) for name, item in writer_before.items()}:
            raise DeployError("legacy controller inventory changed during seed stage")
    except Exception:
        if stage_started:
            try:
                if applied:
                    _rollback_reconcile_cutover(profile, {}, docker_command, env, args.docker,
                                                 api, original, applied, created)
                after_rollback = _service_snapshot(api, names)
                expected_rollback = {name: (item["id"], item["spec"]) for name, item in before.items()}
                for name, item in created.items():
                    stopped = json.loads(json.dumps(item["spec"]))
                    replicated = (stopped.get("Mode") or {}).get("Replicated")
                    if isinstance(replicated, dict) and type(replicated.get("Replicas")) is int:
                        replicated["Replicas"] = 0
                    expected_rollback[name] = (item["id"], stopped)
                actual_rollback = {name: (item["id"], item["spec"]) for name, item in after_rollback.items()}
                if actual_rollback != expected_rollback:
                    raise DeployError("llama-cpp seed rollback did not restore the exact service inventory")
            except Exception:
                operation_lock.preserve_pending()
                raise
        raise
    finally:
        private_stage.cleanup()
    print("Опубликован только llama-cpp-reconcile в adoption-only режиме; model runtime и остальные reconcile не запускались.")
    return 0


def _service_names(stack: str, path: Path, env: dict[str, str], docker: str) -> list[str]:
    result = _run([docker, "compose", "-f", str(path), "config", "--format", "json"], env)
    data = json.loads(result.stdout)
    return [f"{stack}_{name}" for name in data["services"]]


PRESERVE_LIVE_ENV_COMPONENTS = frozenset({"agentgateway", "openwebui", "authentik", "coder", "openclaw", "gitea"})
SENSITIVE_ENV_KEY = re.compile(r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|CLIENT_ID|JWKS|_MODEL(?:_|$)|DEFAULT_MODELS|TOOL_SERVER_CONNECTIONS|OPENID_|OAUTH_|WEBUI_URL|RAG_|OPENAI_API_)", re.I)
PLACEHOLDER_VALUE_MARKERS = ("unconfigured", "pending-profile-apply", "0000000000000000", ".local")
FRESH_EMPTY_OPENWEBUI_MODEL_ENV = frozenset({
    "DEFAULT_MODELS", "OPENAI_API_CONFIGS", "RAG_EMBEDDING_MODEL",
})


def _container_environment(spec: dict[str, Any], name: str) -> dict[str, str]:
    container = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
    rows = container.get("Env", [])
    if not isinstance(rows, list):
        raise DeployError(f"live service environment is invalid for {name}")
    result: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, str) or "=" not in row:
            raise DeployError(f"live service environment is incomplete for {name}")
        key, value = row.split("=", 1)
        if key in result:
            raise DeployError(f"live service environment has duplicate keys for {name}")
        result[key] = value
    return result


def _is_unsafe_template_value(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    lowered = value.lower()
    return any(marker in lowered for marker in PLACEHOLDER_VALUE_MARKERS)


def _safe_stack_apply_detail(result: subprocess.CompletedProcess[str] | None,
                             stage_config: dict[str, Any]) -> str:
    """Return one useful Docker CLI error line with sensitive env values removed."""
    if result is None:
        return "Docker CLI did not return a result"
    output = (result.stderr or result.stdout or "").strip()
    if not output:
        return "Docker CLI returned a non-zero status without diagnostic text"
    line = next((item.strip() for item in reversed(output.splitlines()) if item.strip()), "")
    services = stage_config.get("services", {})
    if isinstance(services, dict):
        sensitive_values = []
        for service in services.values():
            environment = service.get("environment", {}) if isinstance(service, dict) else {}
            if not isinstance(environment, dict):
                continue
            sensitive_values.extend(value for key, value in environment.items()
                                   if SENSITIVE_ENV_KEY.search(str(key))
                                   and isinstance(value, str) and value)
        for value in sorted(set(sensitive_values), key=len, reverse=True):
            line = line.replace(value, "[redacted]")
    return line[:400]


def _merge_live_service_values(component: str, service_name: str, rendered: dict[str, Any],
                               live: dict[str, Any] | None, networks: dict[str, Any],
                               api: DockerEngineAPI, stack: str,
                               secret_definitions: dict[str, Any] | None = None,
                               config_definitions: dict[str, Any] | None = None,
                               fresh_empty_state: bool = False) -> None:
    environment = rendered.get("environment", {})
    if not isinstance(environment, dict):
        raise DeployError(f"rendered environment is invalid for {service_name}")
    if live is None:
        if component in PRESERVE_LIVE_ENV_COMPONENTS:
            raise DeployError(f"refusing to update {service_name} without its current ServiceSpec")
        unsafe = [key for key, value in environment.items()
                  if _is_unsafe_template_value(value)
                  or (SENSITIVE_ENV_KEY.search(key) and isinstance(value, str)
                      and ("qwen/" in value or "embedding" in value.lower()))]
        if unsafe:
            raise DeployError(f"refusing to bootstrap {service_name} with template values for: "
                              + ", ".join(sorted(unsafe)))
        return
    live_spec = live.get("Spec")
    if not isinstance(live_spec, dict) or live_spec.get("Name") != service_name:
        raise DeployError(f"live ServiceSpec is missing or mismatched for {service_name}")
    live_environment = _container_environment(live_spec, service_name)
    preserved = dict(live_environment) if component in PRESERVE_LIVE_ENV_COMPONENTS else {
        key: value for key, value in live_environment.items() if SENSITIVE_ENV_KEY.search(key)}
    if fresh_empty_state and component == "openwebui":
        # The old service spec may still name models whose runtime and state
        # were deliberately cleared. Keep integration credentials and URLs,
        # but let the new model-neutral template win until reconciliation has
        # validated a model, its pinned image and its node/GPU evidence.
        for key in FRESH_EMPTY_OPENWEBUI_MODEL_ENV:
            preserved.pop(key, None)
    if component == "coder" and service_name == f"{stack}_coder":
        # The installer binds owner to one verified OIDC record.
        preserved.pop("CODER_OIDC_USER_ROLE_FIELD", None)
        preserved.pop("CODER_OIDC_USER_ROLE_MAPPING", None)
    for key, value in environment.items():
        if component == "authentik" and key == "AUTHENTIK_BOOTSTRAP_EMAIL" and key in live_environment:
            # Bootstrap already ran for this existing Authentik. Its original
            # address may intentionally use .local; preserve it verbatim.
            preserved[key] = live_environment[key]
            continue
        if component == "openwebui" and key == "RAG_EMBEDDING_MODEL":
            # The canonical RAG route is part of the component's declared
            # configuration. Allow adopting it when the old ServiceSpec left
            # the value unset or used the compatible legacy alias, while
            # refusing to silently replace a different live RAG model.
            canonical_rag_model = "local/qwen/qwen3-embedding-8b"
            live_rag_model = live_environment.get(key, "")
            if (value != canonical_rag_model
                    or live_rag_model not in {"", canonical_rag_model, "qwen3-embedding-8b"}):
                raise DeployError(f"refusing unexpected RAG embedding model change for {service_name}")
            preserved.pop(key, None)
            continue
        if component == "openwebui" and key == "OAUTH_UPDATE_EMAIL_ON_LOGIN":
            if str(value).lower() != "true":
                raise DeployError("Open WebUI must synchronize email through OAuth login")
            preserved.pop(key, None)
            continue
        if fresh_empty_state and component == "openwebui" and key in FRESH_EMPTY_OPENWEBUI_MODEL_ENV:
            preserved.pop(key, None)
            continue
        if SENSITIVE_ENV_KEY.search(key) and key in live_environment:
            preserved[key] = live_environment[key]
        if _is_unsafe_template_value(value) or (SENSITIVE_ENV_KEY.search(key)
                and isinstance(value, str) and ("qwen/" in value or "embedding" in value.lower())):
            if key not in live_environment or _is_unsafe_template_value(live_environment[key]):
                raise DeployError(f"live ServiceSpec has no safe value for {service_name}.{key}")
            preserved[key] = live_environment[key]
    environment.update(preserved)

    service_networks = rendered.get("networks", {})
    if not isinstance(service_networks, dict):
        raise DeployError(f"rendered network attachments are invalid for {service_name}")
    targets = (live_spec.get("TaskTemplate") or {}).get("Networks", [])
    if not isinstance(targets, list):
        raise DeployError(f"live network attachments are invalid for {service_name}")
    for target in targets:
        if not isinstance(target, dict) or not isinstance(target.get("Target"), str):
            raise DeployError(f"live network attachment is incomplete for {service_name}")
        network = api.inspect_network(target["Target"])
        network_name = network["Name"]
        matching = next((logical for logical, config in networks.items()
                         if isinstance(config, dict) and config.get("name", f"{stack}_{logical}")
                         == network_name), None)
        if matching is None:
            # `docker compose config` materializes the source directory name
            # into network.name (for example `agentgateway_ai-core`), while
            # Swarm names the same logical stack network `ai-stand_ai-core`.
            # Rebind only suffix-matching declared networks to the exact live
            # overlay; unrelated per-user overlays remain separate externals.
            matching = next((logical for logical, config in networks.items()
                             if isinstance(config, dict) and config.get("external") is not True
                             and network_name == f"{stack}_{logical}"), None)
            if matching is not None:
                networks[matching] = {"external": True, "name": network_name}
        aliases = target.get("Aliases", [])
        if matching is None:
            matching = f"live-{target['Target'][:12]}"
            networks[matching] = {"external": True, "name": network_name}
            service_networks[matching] = {"aliases": aliases} if aliases else {}
        elif aliases:
            attachment = service_networks.setdefault(matching, {})
            if not isinstance(attachment, dict):
                attachment = {}
                service_networks[matching] = attachment
            existing_aliases = attachment.get("aliases", [])
            attachment["aliases"] = sorted(set(existing_aliases) | set(aliases))

    # Compose templates may not know about installation-specific live mounts.
    # Carry missing binds into this service only; conflicting target/source or
    # mode is ambiguous and must stop before `stack deploy`.
    compose_mounts = rendered.setdefault("volumes", [])
    live_mounts = ((live_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Mounts", [])
    if not isinstance(compose_mounts, list) or not isinstance(live_mounts, list):
        raise DeployError(f"live mounts are invalid for {service_name}")
    configured_by_target: dict[str, dict[str, Any]] = {}
    for mount in compose_mounts:
        if not isinstance(mount, dict) or not isinstance(mount.get("target"), str):
            raise DeployError(f"rendered mounts are invalid for {service_name}")
        configured_by_target[mount["target"]] = mount
    for mount in live_mounts:
        if not isinstance(mount, dict):
            raise DeployError(f"live mounts are incomplete for {service_name}")
        kind, source, target = mount.get("Type"), mount.get("Source", ""), mount.get("Target")
        if not isinstance(target, str) or not target.startswith("/"):
            raise DeployError(f"live mount target is invalid for {service_name}")
        existing = configured_by_target.get(target)
        live_read_only = bool(mount.get("ReadOnly", False))
        if existing is not None:
            if (existing.get("type", "volume") != kind or existing.get("source", "") != source
                    or bool(existing.get("read_only", False)) != live_read_only):
                raise DeployError(f"live mount conflicts with Compose for {service_name} at {target}")
            bind_options = mount.get("BindOptions") or {}
            propagation = bind_options.get("Propagation") if isinstance(bind_options, dict) else None
            if propagation and propagation != "rprivate":
                configured_propagation = (existing.get("bind") or {}).get("propagation")
                if configured_propagation not in {None, propagation}:
                    raise DeployError(f"live bind mode conflicts with Compose for {service_name} at {target}")
                existing.setdefault("bind", {})["propagation"] = propagation
            continue
        if kind != "bind" or not isinstance(source, str) or not source.startswith("/"):
            raise DeployError(f"unmodeled live mount for {service_name} at {target}")
        carried = {"type": "bind", "source": source, "target": target}
        if live_read_only:
            carried["read_only"] = True
        bind_options = mount.get("BindOptions") or {}
        propagation = bind_options.get("Propagation") if isinstance(bind_options, dict) else None
        if propagation and propagation != "rprivate":
            carried["bind"] = {"propagation": propagation}
        compose_mounts.append(carried)
        configured_by_target[target] = carried

    def carry_external_refs(kind: str, definitions: dict[str, Any] | None) -> None:
        refs = ((live_spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get(
            "Secrets" if kind == "secret" else "Configs", [])
        refs_key = "secrets" if kind == "secret" else "configs"
        rendered_refs = rendered.setdefault(refs_key, [])
        if not isinstance(refs, list) or not isinstance(rendered_refs, list):
            raise DeployError(f"live {kind} references are invalid for {service_name}")
        definitions = definitions if definitions is not None else {}

        def mode_number(value: Any) -> int:
            if isinstance(value, str):
                return int(value, 8) if re.fullmatch(r"[0-7]+", value) else int(value, 0)
            return int(value)

        by_target: dict[str, tuple[str, str, str, str, int]] = {}
        for ref in rendered_refs:
            if not isinstance(ref, dict) or not isinstance(ref.get("source"), str):
                raise DeployError(f"rendered {kind} references are invalid for {service_name}")
            logical = ref["source"]
            definition = definitions.get(logical, {})
            actual_name = definition.get("name", logical) if isinstance(definition, dict) else logical
            target = ref.get("target", logical)
            by_target[target] = (actual_name, target, str(ref.get("uid", "0")),
                                 str(ref.get("gid", "0")), mode_number(ref.get("mode", "0444")))
        for live_ref in refs:
            if not isinstance(live_ref, dict) or not isinstance(live_ref.get("SecretID" if kind == "secret" else "ConfigID"), str):
                raise DeployError(f"live {kind} reference is incomplete for {service_name}")
            identity = live_ref["SecretID" if kind == "secret" else "ConfigID"]
            inspected = api.inspect_secret(identity) if kind == "secret" else api.inspect_config(identity)
            name = inspected["Spec"]["Name"]
            file_spec = live_ref.get("File") or {}
            target = file_spec.get("Name")
            if not isinstance(target, str) or not target:
                raise DeployError(f"live {kind} target is incomplete for {service_name}")
            live_value = (name, target, str(file_spec.get("UID", "0")), str(file_spec.get("GID", "0")),
                          mode_number(file_spec.get("Mode", 0o444)))
            if target in by_target:
                if by_target[target] != live_value:
                    raise DeployError(f"live {kind} reference conflicts with Compose for {service_name}")
                continue
            logical = f"live-{kind}-{hashlib.sha256(name.encode()).hexdigest()[:20]}"
            if logical in definitions and definitions[logical] != {"external": True, "name": name}:
                raise DeployError(f"live {kind} logical name collision for {service_name}")
            definitions[logical] = {"external": True, "name": name}
            # Compose's JSON schema requires an integer mode. Returning an
            # octal-looking string is accepted by some parsers but rejected by
            # `docker stack deploy` during service creation.
            rendered_refs.append({"source": logical, "target": target, "uid": live_value[2],
                                 "gid": live_value[3], "mode": live_value[4]})
            by_target[target] = live_value

    carry_external_refs("secret", secret_definitions)
    carry_external_refs("config", config_definitions)


def _component_service_names(profile: dict[str, Any], component: str, path: Path,
                              env: dict[str, str], docker: str) -> list[str]:
    result = _run([docker, "compose", "-f", str(path), "config", "--format", "json"], env)
    try:
        services = json.loads(result.stdout)["services"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise DeployError(f"could not read Compose services for {component}") from error
    if not isinstance(services, dict):
        raise DeployError(f"invalid Compose services for {component}")
    overrides = profile.get("componentServiceStacks", {}).get(component, {})
    unknown = set(overrides) - set(services)
    if unknown:
        raise DeployError(f"unknown service stack override for {component}: {', '.join(sorted(unknown))}")
    return [f"{overrides.get(name, profile.get('componentStacks', {}).get(component, profile['stack']))}_{name}"
            for name in services]


def _skip_stopped_legacy_openclaw_stage(profile: dict[str, Any], path: Path,
                                       env: dict[str, str], docker: str,
                                       api: DockerEngineAPI) -> bool:
    """Do not recreate the retired shared Gateway and its socket proxy at 0/0."""
    if profile.get("composeEnvironment", {}).get("OPENCLAW_LEGACY_GATEWAY_REPLICAS") != "0":
        return False
    if env.get("OPENCLAW_LEGACY_GATEWAY_REPLICAS") != "0":
        raise DeployError("legacy OpenClaw replica setting differs from the installation profile")
    result = _run([docker, "compose", "-f", str(path), "config", "--format", "json"], env)
    try:
        services = json.loads(result.stdout)["services"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise DeployError("cannot verify legacy OpenClaw Compose services") from error
    legacy = {"openclaw-gateway", "docker-socket-proxy-openclaw"}
    if not isinstance(services, dict) or set(services) != legacy:
        raise DeployError("legacy OpenClaw Compose contains unexpected services")
    for name in sorted(legacy):
        service = services[name]
        if (not isinstance(service, dict) or not isinstance(service.get("deploy"), dict)
                or type(service["deploy"].get("replicas")) is not int
                or service["deploy"]["replicas"] != 0):
            raise DeployError("legacy OpenClaw Compose does not disable both services")
        stack = profile.get("componentServiceStacks", {}).get("openclaw", {}).get(
            name, profile.get("componentStacks", {}).get("openclaw", profile["stack"]))
        full_name = f"{stack}_{name}"
        current = api.inspect_service(full_name)
        if current is None:
            continue
        spec = current.get("Spec")
        service_id = current.get("ID")
        version = (current.get("Version") or {}).get("Index")
        mode = spec.get("Mode") if isinstance(spec, dict) else None
        replicas = mode.get("Replicated") if isinstance(mode, dict) else None
        if (not isinstance(spec, dict) or spec.get("Name") != full_name
                or (spec.get("Labels") or {}).get("com.docker.stack.namespace") != stack
                or not isinstance(service_id, str) or not re.fullmatch(r"[a-z0-9]{25}", service_id)
                or type(version) is not int or version < 1
                or not isinstance(replicas, dict) or type(replicas.get("Replicas")) is not int
                or replicas["Replicas"] != 0):
            raise DeployError(f"legacy OpenClaw service is active or not attributable: {full_name}")
        filters = quote(json.dumps({"service": [service_id]}, separators=(",", ":")), safe="")
        tasks = api.request("GET", f"/tasks?filters={filters}")
        terminal = {"complete", "shutdown", "failed", "rejected", "orphaned", "remove"}
        if (not isinstance(tasks, list) or any(
                not isinstance(task, dict) or task.get("ServiceID") != service_id
                or (task.get("Status") or {}).get("State") not in terminal for task in tasks)):
            raise DeployError(f"legacy OpenClaw service still has active or unknown tasks: {full_name}")
        confirmed = api.inspect_service(full_name)
        if (not isinstance(confirmed, dict) or confirmed.get("ID") != service_id
                or (confirmed.get("Version") or {}).get("Index") != version or confirmed.get("Spec") != spec):
            raise DeployError(f"legacy OpenClaw service changed during verification: {full_name}")
    return True


def _write_sensitive_compose(path: Path, value: dict[str, Any]) -> None:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, 0o600, follow_symlinks=False)


def _stack_compose_without_nulls(value: Any, *, keep_network_nulls: bool = False) -> Any:
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if item is None and not keep_network_nulls:
                continue
            result[key] = _stack_compose_without_nulls(
                item, keep_network_nulls=(key == "networks" and isinstance(item, dict)))
        return result
    if isinstance(value, list):
        return [_stack_compose_without_nulls(item) for item in value]
    return value


def _normalize_stack_port_types(value: dict[str, Any]) -> None:
    """Convert Compose's numeric-string fields to Docker stack integers."""
    services = value.get("services")
    if not isinstance(services, dict):
        return
    for service in services.values():
        ports = service.get("ports", []) if isinstance(service, dict) else []
        if not isinstance(ports, list):
            continue
        for port in ports:
            if not isinstance(port, dict):
                continue
            for field in ("target", "published"):
                number = port.get(field)
                if isinstance(number, str) and number.isdecimal():
                    port[field] = int(number)
        volumes = service.get("volumes", [])
        if isinstance(volumes, list):
            for volume in volumes:
                if not isinstance(volume, dict):
                    continue
                tmpfs = volume.get("tmpfs")
                if not isinstance(tmpfs, dict) or "size" not in tmpfs:
                    continue
                size = tmpfs["size"]
                if type(size) is int:
                    continue
                if not isinstance(size, str):
                    raise DeployError("invalid tmpfs size in rendered Compose")
                try:
                    tmpfs["size"] = _size_bytes(size)
                except ValueError as error:
                    raise DeployError("invalid tmpfs size in rendered Compose") from error
        for field in ("secrets", "configs"):
            refs = service.get(field, [])
            if not isinstance(refs, list):
                continue
            for ref in refs:
                if not isinstance(ref, dict) or not isinstance(ref.get("mode"), str):
                    continue
                mode = ref["mode"]
                try:
                    ref["mode"] = int(mode, 8) if re.fullmatch(r"[0-7]+", mode) else int(mode, 0)
                except ValueError as error:
                    raise DeployError(f"invalid {field} mode in rendered Compose") from error


def _prepare_stage_compose(config: dict[str, Any], name: str, temp_root: Path
                           ) -> tuple[Path, tempfile.TemporaryDirectory[str], dict[str, Any]]:
    """Write a private JSON Compose document carrying per-service ownership nonces."""
    if temp_root != ROOT / ".tmp":
        _ensure_private_directory(temp_root)
    else:
        temp_root.mkdir(parents=True, exist_ok=True)
        if temp_root.is_symlink():
            raise DeployError("deployment temporary directory is unsafe")
    temporary = tempfile.TemporaryDirectory(prefix="ai-stand-stage-", dir=temp_root)
    try:
        if os.name != "nt":
            os.chmod(temporary.name, 0o700)
        rendered = json.loads(json.dumps(config))
        services = rendered.get("services")
        if not isinstance(services, dict) or not services:
            raise DeployError("deployment stage has no services")
        for service in services.values():
            deploy = service.setdefault("deploy", {})
            labels = deploy.setdefault("labels", {})
            if not isinstance(labels, dict):
                raise DeployError("deployment stage labels are invalid")
            labels["ai-stand.deploy-nonce"] = secrets.token_hex(24)
        # JSON is a YAML subset; keep a YAML suffix because stack deploy
        # validates Compose file extensions before decoding the content.
        path = Path(temporary.name) / f"{name}.yaml"
        stack_config = _stack_compose_without_nulls(rendered)
        # Compose config emits the CLI project name, which stack deploy rejects
        # because the stack name is already provided as a positional argument.
        stack_config.pop("name", None)
        # `docker compose config --format json` serializes fixed published
        # ports and tmpfs sizes as strings, while `docker stack deploy` requires integers.
        _normalize_stack_port_types(stack_config)
        _write_sensitive_compose(path, stack_config)
        return path, temporary, rendered
    except Exception:
        temporary.cleanup()
        raise


def _created_service_names(output: str) -> set[str]:
    """Return only exact service names the Docker CLI reported as created."""
    names = set()
    for line in output.splitlines():
        match = re.fullmatch(r"\s*Creating service\s+([^\s]+)\s*", line, re.I)
        if match:
            names.add(match.group(1))
    return names


def _prepare_component_stack_files(component: str, source: Path, profile: dict[str, Any],
                                   env: dict[str, str], docker: str, api: DockerEngineAPI | None = None,
                                   temp_root: Path | None = None,
                                   fresh_empty_state: bool = False
                                   ) -> tuple[dict[str, list[Path]], tempfile.TemporaryDirectory[str] | None]:
    """Render one component into stack-specific JSON Compose files when service ownership is split."""
    base_stack = profile.get("componentStacks", {}).get(component, profile["stack"])
    overrides = profile.get("componentServiceStacks", {}).get(component, {})
    result = _run([docker, "compose", "-f", str(source), "config", "--format", "json"], env)
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise DeployError(f"Compose did not return valid JSON for {source.relative_to(ROOT)}") from error
    services = data.get("services") if isinstance(data, dict) else None
    networks = data.get("networks") if isinstance(data, dict) else None
    if not isinstance(services, dict) or not isinstance(networks, dict) or set(overrides) - set(services):
        raise DeployError(f"invalid split Compose input for {component}")
    groups: dict[str, dict[str, Any]] = {}
    for name, service in services.items():
        stack = overrides.get(name, base_stack)
        groups.setdefault(stack, {})[name] = service
    target_root = temp_root or ROOT / ".tmp"
    if temp_root is not None:
        _ensure_private_directory(target_root)
    else:
        target_root.mkdir(exist_ok=True)
    temp = tempfile.TemporaryDirectory(prefix="ai-stand-deploy-", dir=target_root)
    if os.name != "nt":
        os.chmod(temp.name, 0o700)
    files: dict[str, list[Path]] = {}
    try:
        for stack, selected in groups.items():
            rendered = json.loads(json.dumps({key: value for key, value in data.items()
                                              if key not in {"services", "networks", "secrets", "configs"}}))
            rendered["services"] = json.loads(json.dumps(selected))
            referenced_networks = set()
            referenced_secrets = set()
            for service in selected.values():
                service_networks = service.get("networks", {})
                referenced_networks.update(service_networks if isinstance(service_networks, dict) else service_networks or [])
                refs = service.get("secrets", [])
                referenced_secrets.update(item.get("source") for item in refs if isinstance(item, dict))
            secret_definitions = json.loads(json.dumps({name: value for name, value in
                                                        (data.get("secrets") or {}).items()
                                                        if name in referenced_secrets}))
            referenced_configs = set()
            for service in selected.values():
                refs = service.get("configs", [])
                referenced_configs.update(item.get("source") for item in refs if isinstance(item, dict))
            config_definitions = json.loads(json.dumps({name: value for name, value in
                                                        (data.get("configs") or {}).items()
                                                        if name in referenced_configs}))
            rendered_networks = json.loads(json.dumps({name: value for name, value in networks.items()
                                                       if name in referenced_networks}))
            if stack != base_stack:
                if set(rendered_networks) != {"ai-openclaw-model-access"}:
                    raise DeployError("split model-access authorizer has unexpected network dependencies")
                rendered_networks["ai-openclaw-model-access"] = {
                    "external": True, "name": profile["networks"]["openclawModelAccess"]}
            if api is None:
                if overrides or component in PRESERVE_LIVE_ENV_COMPONENTS:
                    raise DeployError("live Docker API is required to preserve current ServiceSpec values")
            for name, service in rendered["services"].items():
                live = api.inspect_service(f"{stack}_{name}") if api is not None else None
                _merge_live_service_values(component, f"{stack}_{name}", service, live,
                                           rendered_networks, api, stack, secret_definitions,
                                           config_definitions,
                                           fresh_empty_state=fresh_empty_state) if api is not None else None
                if component == "openwebui" and name == "openwebui" and api is not None:
                    _repair_openwebui_placeholder_credential(service, profile, api)
            rendered["networks"] = rendered_networks
            if secret_definitions:
                rendered["secrets"] = secret_definitions
            if config_definitions:
                rendered["configs"] = config_definitions
            path = Path(temp.name) / f"{component}-{stack}.json"
            _write_sensitive_compose(path, rendered)
            files[stack] = [path]
        return files, temp
    except Exception:
        temp.cleanup()
        raise


def _repair_openwebui_placeholder_credential(service: dict[str, Any], profile: dict[str, Any],
                                               api: DockerEngineAPI) -> None:
    """Replace only an Open WebUI template key proven against the active gateway.

    Existing non-placeholder credentials and model configuration are retained.
    The gateway, RAG binding and protected installation pin must agree before
    the corrected key is placed in the private scoped Compose render.
    """
    environment = service.get("environment")
    if not isinstance(environment, dict):
        raise DeployError("Open WebUI rendered environment is invalid")
    current = environment.get("OPENAI_API_KEYS")
    if current not in ("unconfigured", "pending-profile-apply"):
        return
    if environment.get("OPENAI_API_BASE_URLS") != "http://agentgateway:4000/v1":
        raise DeployError("Open WebUI placeholder credential has an unexpected upstream")
    try:
        config = json.loads(environment.get("OPENAI_API_CONFIGS") or "{}")
    except (ValueError, TypeError):
        raise DeployError("Open WebUI provider configuration is invalid") from None
    if config not in ({}, {"0": {}}):
        raise DeployError("Open WebUI provider override requires explicit inspection")
    gateway_name = f"{profile['stack']}_agentgateway"
    gateway = api.inspect_service(gateway_name)
    if not isinstance(gateway, dict) or not isinstance(gateway.get("Spec"), dict):
        raise DeployError("Agentgateway ServiceSpec is unavailable for Open WebUI credential repair")
    gateway_env = _container_environment(gateway["Spec"], gateway_name)
    token = gateway_env.get("AGENTGATEWAY_OPENWEBUI_TOKEN", "")
    rag_token = environment.get("RAG_OPENAI_API_KEY", "")
    storage = profile.get("storage", {}).get("root")
    if not isinstance(storage, str) or not PurePosixPath(storage).is_absolute() or ".." in PurePosixPath(storage).parts:
        raise DeployError("Open WebUI credential pin path is invalid")
    pin = Path(storage) / "_secrets" / "agentgateway-openwebui-token"
    try:
        descriptor = os.open(pin, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_gid != 0
                    or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_size > 8192):
                raise DeployError("Open WebUI credential pin has unsafe metadata")
            pinned = stream.read(8193).decode("utf-8").strip()
    except (OSError, UnicodeError):
        raise DeployError("Open WebUI credential pin is unavailable") from None
    if (not token or _is_unsafe_template_value(token) or not isinstance(rag_token, str)
            or not secrets.compare_digest(token, pinned) or not secrets.compare_digest(token, rag_token)):
        raise DeployError("Open WebUI credential pin, RAG and Agentgateway do not agree")
    if not _http_readiness_probe("agentgateway", gateway_name, profile, api):
        raise DeployError("Agentgateway model catalog is not ready for Open WebUI credential repair")
    environment["OPENAI_API_KEYS"] = token


def _existing_named_services(names: list[str], env: dict[str, str], docker_command: list[str]) -> set[str]:
    existing: set[str] = set()
    for name in names:
        result = _run(docker_command + ["service", "inspect", name], env, check=False)
        if result.returncode == 0:
            existing.add(name)
        elif "no such service" not in result.stderr.lower() and "not found" not in result.stderr.lower():
            raise DeployError(f"could not inspect service {name}")
    return existing


def _service_snapshot(api: DockerEngineAPI, names: list[str]) -> dict[str, dict[str, Any]]:
    snapshots: dict[str, dict[str, Any]] = {}
    for name in names:
        current = api.inspect_service(name)
        if current is None:
            continue
        version = current.get("Version", {}).get("Index")
        service_id = current.get("ID")
        spec = current.get("Spec")
        if (not isinstance(service_id, str) or type(version) is not int or version < 1
                or not isinstance(spec, dict) or spec.get("Name") != name):
            raise DeployError(f"invalid Docker Engine service snapshot for {name}")
        snapshots[name] = {"id": service_id, "version": version,
                           "spec": json.loads(json.dumps(spec))}
    return snapshots


def _attest_mcp_rollback_postimage(api: DockerEngineAPI, before_mcp: dict[str, dict[str, Any]],
                                  applied_specs: dict[str, dict[str, Any]]) -> None:
    """Bind generic rollback to the exact MCP journal-restored postimage."""
    for name, expected in before_mcp.items():
        current = _service_snapshot(api, [name]).get(name)
        if current is None or current["id"] != expected["id"] or current["spec"] != expected["spec"]:
            raise DeployError(f"MCP rollback did not restore the exact pre-stage ServiceSpec: {name}")
        # This postimage is trusted only after the nonce-bound MCP rollback action
        # completed and the full ServiceSpec/ID were re-inspected above.
        applied_specs[name] = current


def _restore_service_specs(api: DockerEngineAPI, original: dict[str, dict[str, Any]],
                           expected_current: dict[str, dict[str, Any]]) -> None:
    failures = []
    failure_codes: dict[str, str] = {}
    for name in reversed(list(original)):
        before = original[name]
        expected = expected_current.get(name)
        if expected is None:
            continue
        try:
            current = api.inspect_service(name)
            if current is None:
                failures.append(name)
                failure_codes[name] = "SERVICE_MISSING"
                continue
            version = current.get("Version", {}).get("Index")
            if (current.get("ID") != expected["id"] or type(version) is not int or version < 1):
                failures.append(name)
                failure_codes[name] = "SERVICE_ID_OR_VERSION_CHANGED"
                continue
            current_spec = current.get("Spec")
            if not _stage_spec_difference_paths(before["spec"], current_spec):
                continue
            if _stage_spec_difference_paths(expected["spec"], current_spec):
                failures.append(name)
                failure_codes[name] = "SERVICE_SPEC_DRIFT"
                continue
            # Swarm may advance Version.Index as tasks transition without
            # changing Spec. It also canonicalizes empty optional fields and
            # unordered mount references; compare all meaningful fields, then
            # CAS against the freshly inspected live version.
            api.update_service_spec(current["ID"], version, before["spec"])
            restored = api.inspect_service(name)
            if (restored is None or restored.get("ID") != before["id"]
                    or _stage_spec_difference_paths(before["spec"], restored.get("Spec"))):
                failures.append(name)
                failure_codes[name] = "RESTORE_VERIFICATION_FAILED"
        except DeployError as error:
            failures.append(name)
            http = re.fullmatch(r"Docker Engine API (?:GET|POST|DELETE) failed with HTTP ([1-5][0-9]{2})", str(error))
            failure_codes[name] = "DOCKER_HTTP_" + http.group(1) if http else "DOCKER_OPERATION_FAILED"
    if failures:
        error = DeployError("could not restore full ServiceSpec with version CAS: " + ", ".join(sorted(set(failures))))
        error.safe_failure_codes = failure_codes
        raise error


def _stop_created_services(api: DockerEngineAPI, created: dict[str, dict[str, Any]],
                           docker_command: list[str], env: dict[str, str]) -> None:
    failures = []
    for name, expected in created.items():
        try:
            current = api.inspect_service(name)
            if current is None or current.get("ID") != expected["id"]:
                failures.append(name)
                continue
            version = current.get("Version", {}).get("Index")
            if (type(version) is not int or version < 1
                    or current.get("Spec") != expected["spec"]):
                failures.append(name)
                continue
            spec = current["Spec"]
            replicated = (spec.get("Mode") or {}).get("Replicated")
            if not isinstance(replicated, dict) or type(replicated.get("Replicas")) is not int:
                failures.append(name)
                continue
            if replicated["Replicas"] > 0:
                stopped_spec = json.loads(json.dumps(spec))
                stopped_spec["Mode"]["Replicated"]["Replicas"] = 0
                api.update_service_spec(expected["id"], version, stopped_spec)
                stopped = api.inspect_service(name)
                if (stopped is None or stopped.get("ID") != expected["id"]
                        or stopped.get("Spec") != stopped_spec):
                    failures.append(name)
                    continue
            _wait_service_stopped(name, docker_command, env)
        except DeployError:
            failures.append(name)
    if failures:
        raise DeployError("could not safely stop newly created stage services: " + ", ".join(sorted(set(failures))))


def _compose_file_mode(value: Any) -> int:
    if type(value) is int:
        return value
    if isinstance(value, str):
        try:
            return int(value, 8) if re.fullmatch(r"[0-7]+", value) else int(value, 0)
        except ValueError as error:
            raise DeployError("invalid file reference mode in rendered Compose") from error
    raise DeployError("invalid file reference mode in rendered Compose")


def _expected_file_references(service: dict[str, Any], kind: str, stack: str,
                              definitions: dict[str, Any], api: DockerEngineAPI) -> list[dict[str, Any]]:
    key = "secrets" if kind == "secret" else "configs"
    api_key = "find_secret_by_name" if kind == "secret" else "find_config_by_name"
    id_key = "SecretID" if kind == "secret" else "ConfigID"
    name_key = "SecretName" if kind == "secret" else "ConfigName"
    refs = service.get(key)
    if refs is None:
        return []
    if not isinstance(refs, list):
        raise DeployError(f"rendered {kind} references are invalid")
    output = []
    for ref in refs:
        if not isinstance(ref, dict) or not isinstance(ref.get("source"), str):
            raise DeployError(f"rendered {kind} reference is invalid")
        source = ref["source"]
        definition = definitions.get(source)
        if not isinstance(definition, dict):
            raise DeployError(f"rendered {kind} definition is missing")
        if isinstance(definition.get("name"), str):
            name = definition["name"]
        elif definition.get("external") is True:
            name = source
        else:
            name = f"{stack}_{source}"
        lookup = getattr(api, api_key, None)
        if not callable(lookup):
            raise DeployError(f"Docker API cannot verify rendered {kind} references")
        resource = lookup(name)
        resource_id = resource.get("ID") if isinstance(resource, dict) else None
        if not isinstance(resource_id, str):
            raise DeployError(f"Docker Engine {kind} identity is invalid")
        target = ref.get("target", source)
        if not isinstance(target, str) or not target:
            raise DeployError(f"rendered {kind} target is invalid")
        file = {"Name": target, "UID": str(ref.get("uid", "0")),
                "GID": str(ref.get("gid", "0")), "Mode": _compose_file_mode(ref.get("mode", 0o444))}
        output.append({id_key: resource_id, name_key: name, "File": file})
    return output


def _canonical_image_reference(value: str) -> str:
    name, marker, digest = value.partition("@")
    slash = name.rfind("/")
    last = name[slash + 1:]
    tag_index = last.rfind(":")
    if tag_index >= 0:
        repository, tag = name[:slash + 1] + last[:tag_index], last[tag_index + 1:]
    else:
        repository, tag = name, ""
    first = repository.split("/", 1)[0]
    if "." not in first and ":" not in first and first != "localhost":
        repository = "docker.io/" + (repository if "/" in repository else f"library/{repository}")
    suffix = f":{tag}" if tag else ""
    return repository + suffix + (marker + digest if marker else "")


def _compose_mounts_to_engine(mounts: Any) -> list[dict[str, Any]]:
    """Project supported Compose mounts onto the Docker Swarm ServiceSpec form."""
    if not isinstance(mounts, list):
        raise DeployError("rendered Compose mounts are invalid")
    projected: list[dict[str, Any]] = []
    for mount in mounts:
        if not isinstance(mount, dict):
            raise DeployError("rendered Compose mount is invalid")
        kind = mount.get("type", "volume")
        target = mount.get("target")
        if kind not in {"bind", "volume", "tmpfs"} or not isinstance(target, str) or not target.startswith("/"):
            raise DeployError("rendered Compose mount has an unsupported type or target")
        item: dict[str, Any] = {"Type": kind, "Target": target}
        source = mount.get("source")
        if kind != "tmpfs":
            if not isinstance(source, str) or not source:
                raise DeployError("rendered bind or volume mount has no source")
            item["Source"] = source
        if mount.get("read_only"):
            item["ReadOnly"] = True

        if kind == "bind":
            options = mount.get("bind") or {}
            if not isinstance(options, dict) or set(options) - {"propagation"}:
                raise DeployError("rendered bind mount has unsupported options")
            propagation = options.get("propagation")
            if propagation and propagation != "rprivate":
                item["BindOptions"] = {"Propagation": propagation}
        elif kind == "volume":
            options = mount.get("volume") or {}
            if not isinstance(options, dict) or set(options) - {"nocopy", "subpath"}:
                raise DeployError("rendered named volume has unsupported options")
            volume_options: dict[str, Any] = {}
            if "nocopy" in options:
                volume_options["NoCopy"] = bool(options["nocopy"])
            if options.get("subpath"):
                volume_options["Subpath"] = options["subpath"]
            if volume_options:
                item["VolumeOptions"] = volume_options
        else:
            options = mount.get("tmpfs") or {}
            if not isinstance(options, dict) or set(options) - {"size", "mode"}:
                raise DeployError("rendered tmpfs mount has unsupported options")
            # Swarm's Mount.TmpfsOptions persists SizeBytes; Compose's tmpfs
            # mode is not represented in the ServiceSpec accepted by Engine.
            if options.get("size") not in (None, ""):
                item["TmpfsOptions"] = {"SizeBytes": _size_bytes(options["size"])}
        projected.append(item)
    return projected


def _approved_stage_spec(before: dict[str, Any], service: dict[str, Any], stack: str,
                         networks: dict[str, Any], api: DockerEngineAPI,
                         secret_definitions: dict[str, Any] | None = None,
                         config_definitions: dict[str, Any] | None = None) -> dict[str, Any]:
    """Project the Compose fields this publisher supports onto an existing ServiceSpec."""
    expected = json.loads(json.dumps(before))
    task = expected.setdefault("TaskTemplate", {})
    container = task.setdefault("ContainerSpec", {})
    if "image" in service:
        requested_image = service["image"]
        current_image = container.get("Image")
        container["Image"] = (current_image if isinstance(current_image, str)
                              and _canonical_image_reference(current_image)
                              == _canonical_image_reference(requested_image)
                              else requested_image)
    if "environment" in service:
        container["Env"] = sorted(f"{key}={value}" for key, value in service["environment"].items())
    for compose_key, engine_key in (("user", "User"), ("hostname", "Hostname"),
                                    ("working_dir", "Dir"), ("read_only", "ReadOnly"),
                                    ("entrypoint", "Command"), ("command", "Args")):
        if compose_key in service:
            value = service[compose_key]
            if value is None:
                container.pop(engine_key, None)
            else:
                container[engine_key] = value
    if "labels" in service:
        container["Labels"] = service["labels"]
    if "volumes" in service:
        container["Mounts"] = _compose_mounts_to_engine(service.get("volumes") or [])
    # `docker stack deploy` removes the field from ServiceSpec when Compose
    # omits stop_grace_period. A prior explicit value must not be carried
    # through as though it were still declared by the component.
    stop_grace_period = service.get("stop_grace_period")
    if stop_grace_period is None:
        container.pop("StopGracePeriod", None)
    else:
        container["StopGracePeriod"] = _duration_nanoseconds(stop_grace_period)
    for kind, definitions in (("secret", secret_definitions or {}),
                              ("config", config_definitions or {})):
        field = "Secrets" if kind == "secret" else "Configs"
        file_refs = _expected_file_references(service, kind, stack, definitions, api)
        if service.get("secrets" if kind == "secret" else "configs") is not None:
            container[field] = file_refs
    if "healthcheck" in service:
        source_health = service["healthcheck"] or {}
        health = {}
        if source_health.get("disable"):
            health["Test"] = ["NONE"]
        elif "test" in source_health:
            health["Test"] = source_health["test"]
        for source_key, target_key in (("interval", "Interval"), ("timeout", "Timeout"),
                                       ("start_period", "StartPeriod"), ("start_interval", "StartInterval")):
            if source_key in source_health:
                health[target_key] = _duration_nanoseconds(source_health[source_key])
        if "retries" in source_health:
            health["Retries"] = source_health["retries"]
        container["Healthcheck"] = health
    deploy = service.get("deploy", {})
    if "labels" in deploy or "image" in service:
        expected["Labels"] = {
            "com.docker.stack.image": service.get("image", (expected.get("Labels") or {}).get(
                "com.docker.stack.image")),
            **(deploy.get("labels") or {}),
            "com.docker.stack.namespace": stack,
        }
    mode = deploy.get("mode", "replicated")
    if mode == "global":
        expected["Mode"] = {"Global": {}}
    elif mode == "replicated":
        mode = expected.setdefault("Mode", {}).setdefault("Replicated", {})
        if "replicas" in deploy:
            mode["Replicas"] = deploy["replicas"]
    else:
        raise DeployError("rendered Compose service mode is unsupported")
    if "placement" in deploy:
        placement = deploy["placement"] or {}
        expected_placement = expected.setdefault("TaskTemplate", {}).setdefault("Placement", {})
        if "constraints" in placement:
            expected_placement["Constraints"] = placement["constraints"]
        if "max_replicas_per_node" in placement:
            expected_placement["MaxReplicas"] = placement["max_replicas_per_node"]
    if "resources" in deploy:
        resources = deploy["resources"] or {}
        expected_resources = expected.setdefault("TaskTemplate", {}).setdefault("Resources", {})
        for source_key, target_key in (("limits", "Limits"), ("reservations", "Reservations")):
            if source_key in resources:
                spec = resources[source_key] or {}
                resource = {}
                if "memory" in spec:
                    resource["MemoryBytes"] = _size_bytes(spec["memory"])
                if "cpus" in spec:
                    resource["NanoCPUs"] = int(float(spec["cpus"]) * 1_000_000_000)
                expected_resources[target_key] = resource
    for source_key, target_key in (("restart_policy", "RestartPolicy"),):
        if source_key in deploy:
            policy = deploy[source_key] or {}
            restart = {"MaxAttempts": 0}
            for source, target in (("condition", "Condition"), ("max_attempts", "MaxAttempts")):
                if source in policy:
                    restart[target] = policy[source]
            for source, target in (("delay", "Delay"), ("window", "Window")):
                if source in policy:
                    restart[target] = _duration_nanoseconds(policy[source])
            expected.setdefault("TaskTemplate", {})[target_key] = restart
    for source_key, target_key in (("update_config", "UpdateConfig"), ("rollback_config", "RollbackConfig")):
        if source_key in deploy:
            config = deploy[source_key] or {}
            update = {"FailureAction": "pause", "MaxFailureRatio": 0}
            for source, target in (("parallelism", "Parallelism"), ("failure_action", "FailureAction"),
                                   ("max_failure_ratio", "MaxFailureRatio"), ("order", "Order")):
                if source in config:
                    update[target] = config[source]
            for source, target in (("delay", "Delay"), ("monitor", "Monitor")):
                if source in config:
                    update[target] = _duration_nanoseconds(config[source])
            expected[target_key] = update
    if "networks" in service:
        targets = []
        attachments = service["networks"] or {}
        for logical, attachment in attachments.items():
            config = networks.get(logical, {})
            name = config.get("name", f"{stack}_{logical}") if isinstance(config, dict) else f"{stack}_{logical}"
            resolved = api.inspect_network(name)
            target = {"Target": resolved.get("Id") or resolved.get("ID")}
            aliases = attachment.get("aliases", []) if isinstance(attachment, dict) else []
            # Swarm adds the Compose service name as a network alias even when
            # the Compose config has no explicit aliases.
            local_service_name = expected.get("Name", "").removeprefix(f"{stack}_")
            aliases = sorted(set(aliases) | ({local_service_name} if local_service_name else set()))
            if aliases:
                target["Aliases"] = aliases
            targets.append(target)
        task["Networks"] = sorted(targets, key=lambda item: item["Target"])
    ports = service.get("ports")
    if ports is not None:
        expected["EndpointSpec"] = expected.get("EndpointSpec") or {}
        expected["EndpointSpec"]["Ports"] = [
            {"Protocol": str(port.get("protocol", "tcp")).upper(),
             "TargetPort": int(port["target"]), "PublishedPort": int(port["published"]),
             "PublishMode": port.get("mode", "ingress")}
            for port in ports
        ]
    return expected


def _duration_nanoseconds(value: Any) -> int:
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        raise ValueError
    matches = list(re.finditer(r"(\d+(?:\.\d+)?)(ns|us|ms|s|m|h)", value))
    if not matches or "".join(match.group(0) for match in matches) != value:
        raise ValueError
    factors = {"ns": 1, "us": 1_000, "ms": 1_000_000, "s": 1_000_000_000,
               "m": 60_000_000_000, "h": 3_600_000_000_000}
    return sum(int(float(match.group(1)) * factors[match.group(2)]) for match in matches)


def _service_readiness_timeout_seconds(service: dict[str, Any]) -> int:
    """Allow health startup and Swarm's update-monitor window to complete."""
    healthcheck = service.get("healthcheck")
    if not isinstance(healthcheck, dict) or healthcheck.get("disable"):
        return 180
    health_window_ns = 0
    start_period_ns = _duration_nanoseconds(healthcheck.get("start_period", "0s"))
    interval_ns = _duration_nanoseconds(healthcheck.get("interval", "30s"))
    timeout_ns = _duration_nanoseconds(healthcheck.get("timeout", "30s"))
    retries = healthcheck.get("retries", 3)
    if type(retries) is not int or retries < 1:
        raise DeployError("readiness healthcheck retries must be a positive integer")
    health_window_ns = start_period_ns + interval_ns * retries + timeout_ns
    deploy = service.get("deploy", {})
    if not isinstance(deploy, dict):
        deploy = {}
    update = deploy.get("update_config", {})
    if not isinstance(update, dict):
        update = {}
    monitor_ns = _duration_nanoseconds(update.get("monitor", "0s"))
    delay_ns = _duration_nanoseconds(update.get("delay", "0s"))
    replicas = deploy.get("replicas", 1)
    if type(replicas) is not int or replicas < 1:
        replicas = 1
    update_window_ns = monitor_ns + delay_ns * max(0, replicas - 1)
    safety_margin_ns = 60_000_000_000
    required_ns = max(health_window_ns, update_window_ns) + safety_margin_ns
    required_seconds = (required_ns + 999_999_999) // 1_000_000_000
    return max(180, required_seconds)


def _size_bytes(value: Any) -> int:
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        raise ValueError
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(b|kb|mb|gb|tb|kib|mib|gib|tib)?", value.strip(), re.I)
    if not match:
        raise ValueError
    magnitude, unit = match.groups()
    factors = {"b": 1, "kb": 1000, "mb": 1000 ** 2, "gb": 1000 ** 3, "tb": 1000 ** 4,
               "kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3, "tib": 1024 ** 4}
    return int(float(magnitude) * factors.get((unit or "b").lower()))


def _stage_spec_result_allowed(before: dict[str, Any], current: dict[str, Any], service: dict[str, Any],
                               stack: str, networks: dict[str, Any], api: DockerEngineAPI,
                               secret_definitions: dict[str, Any] | None = None,
                               config_definitions: dict[str, Any] | None = None,
                               *, skip_unchanged: bool = False) -> bool:
    try:
        expected = _approved_stage_spec(before["spec"], service, stack, networks, api,
                                        secret_definitions, config_definitions)
        actual = current["Spec"]
        if skip_unchanged:
            # Compose injects its service name on every network when it
            # applies a stack. An owner-managed attachment carried from the
            # live spec already has exactly the aliases its owner selected.
            # Adding the implicit service alias alone must not force a rollout.
            local = actual["Name"].removeprefix(f"{stack}_")
            attached = {row["Target"]: row for row in actual["TaskTemplate"].get("Networks", [])}
            for row in expected.get("TaskTemplate", {}).get("Networks", []):
                prior = attached.get(row["Target"])
                logical = f"live-{row['Target'][:12]}"
                carried = (service.get("networks") or {}).get(logical)
                definition = networks.get(logical)
                if (prior is not None and isinstance(carried, dict)
                        and isinstance(definition, dict) and definition.get("external") is True
                        and set(prior.get("Aliases", [])) == set(carried.get("aliases", []))
                        and set(row.get("Aliases", [])) == set(prior.get("Aliases", [])) | {local}):
                    if prior.get("Aliases"):
                        row["Aliases"] = prior["Aliases"]
                    else:
                        row.pop("Aliases", None)
        return not _stage_spec_difference_paths(expected, actual)
    except (DeployError, KeyError, TypeError, ValueError):
        return False


def _stage_specs_match(stage_names: list[str], before: dict[str, dict[str, Any]],
                       stage_config: dict[str, Any], stack: str, api: DockerEngineAPI) -> bool:
    """Skip a stack update only when every live service matches its rendered projection."""
    if not stage_names or not isinstance(stage_config.get('services'), dict):
        return False
    services = stage_config['services']
    for name in stage_names:
        local = name[len(stack) + 1:] if name.startswith(stack + '_') else ''
        item = before.get(name)
        if not item or local not in services:
            return False
        candidate = json.loads(json.dumps(services[local]))
        labels = candidate.setdefault('deploy', {}).setdefault('labels', {})
        if not isinstance(labels, dict):
            return False
        # This nonce attributes an actual update to the current deployment;
        # it must not by itself force an otherwise unnecessary update.
        previous_nonce = (item['spec'].get('Labels') or {}).get('ai-stand.deploy-nonce')
        if previous_nonce is None:
            labels.pop('ai-stand.deploy-nonce', None)
        else:
            labels['ai-stand.deploy-nonce'] = previous_nonce
        if not _stage_spec_result_allowed(
                item, {'Spec': item['spec']}, candidate, stack,
                stage_config.get('networks', {}), api,
                stage_config.get('secrets', {}), stage_config.get('configs', {}), skip_unchanged=True):
            return False
    return True


def _stage_spec_difference_paths(expected: dict[str, Any], actual_spec: Any) -> list[str]:
    # This function normalizes representations for comparison only; callers
    # retain the originals for exact Docker Engine rollback and CAS checks.
    expected = json.loads(json.dumps(expected))
    actual = json.loads(json.dumps(actual_spec))
    for value in (expected, actual):
        container = ((value.get("TaskTemplate") or {}).get("ContainerSpec") or {})
        if isinstance(container.get("Image"), str):
            container["Image"] = _canonical_image_reference(container["Image"])
        for field in ("Secrets", "Configs"):
            refs = container.get(field)
            if isinstance(refs, list):
                refs.sort(key=lambda ref: ((ref.get("File") or {}).get("Name", ""),
                                           ref.get("SecretName", ref.get("ConfigName", "")),
                                           ref.get("SecretID", ref.get("ConfigID", ""))))
        networks_list = (value.get("TaskTemplate") or {}).get("Networks")
        if isinstance(networks_list, list):
            networks_list.sort(key=lambda item: item.get("Target", ""))
            for network in networks_list:
                aliases = network.get("Aliases")
                if isinstance(aliases, list):
                    network["Aliases"] = sorted(set(aliases))
        mounts = container.get("Mounts")
        if isinstance(mounts, list):
            mounts.sort(key=lambda item: (item.get("Type", ""), item.get("Target", ""),
                                          item.get("Source", "")))
        environment = container.get("Env")
        if isinstance(environment, list):
            environment.sort()
        ports = (value.get("EndpointSpec") or {}).get("Ports")
        if isinstance(ports, list):
            ports.sort(key=lambda item: (item.get("Protocol", ""), item.get("TargetPort", 0),
                                         item.get("PublishedPort", 0)))
            for port in ports:
                if isinstance(port.get("Protocol"), str):
                    port["Protocol"] = port["Protocol"].upper()

    def flatten(value: Any, prefix: str = "") -> dict[str, Any]:
        if isinstance(value, dict):
            flattened: dict[str, Any] = {}
            for key, child in value.items():
                flattened.update(flatten(child, f"{prefix}.{key}" if prefix else key))
            return flattened
        if isinstance(value, list):
            flattened = {}
            for index, child in enumerate(value):
                flattened.update(flatten(child, f"{prefix}[{index}]"))
            return flattened
        return {prefix: value}

    left, right = flatten(expected), flatten(actual)
    return [key for key in sorted(left.keys() | right.keys()) if left.get(key) != right.get(key)]


def _new_stage_spec_result_allowed(current: dict[str, Any], service: dict[str, Any], stack: str,
                                   networks: dict[str, Any], api: DockerEngineAPI) -> bool:
    """Validate the created service's stage-owned fields before treating it as this stage's output."""
    # _service_snapshot uses a compact lower-case record, while direct Docker
    # Engine inspections use the API's capitalized field names.
    spec = current.get("spec", current.get("Spec"))
    if not isinstance(spec, dict) or not isinstance(spec.get("Name"), str):
        return False
    container = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
    if "image" in service:
        actual_image = container.get("Image")
        if (not isinstance(actual_image, str)
                or _canonical_image_reference(actual_image) != _canonical_image_reference(service["image"])):
            return False
    if "environment" in service and _container_environment(spec, spec["Name"]) != service["environment"]:
        return False
    deploy = service.get("deploy", {})
    if deploy.get("mode", "replicated") == "replicated":
        mode = spec.get("Mode", {}).get("Replicated", {})
        if mode.get("Replicas") != deploy.get("replicas", 1):
            return False
    expected_labels = deploy.get("labels", {})
    service_labels = spec.get("Labels", {})
    nonce = expected_labels.get("ai-stand.deploy-nonce")
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{48}", nonce):
        return False
    if any(service_labels.get(key) != value for key, value in expected_labels.items()):
        return False
    if service_labels.get("com.docker.stack.namespace") != stack:
        return False
    configured_networks = service.get("networks")
    if configured_networks is None:
        # Compose attaches services without an explicit network declaration to
        # the stack's generated default network.
        configured_networks = {"default": {}}
    else:
        configured_networks = configured_networks or {}
    actual_targets = (spec.get("TaskTemplate") or {}).get("Networks", [])
    actual_names = {}
    for target in actual_targets:
        if not isinstance(target, dict) or not isinstance(target.get("Target"), str):
            return False
        network = api.inspect_network(target["Target"])
        actual_names[network["Name"]] = set(target.get("Aliases", []))
    for logical, attachment in configured_networks.items():
        config = networks.get(logical, {})
        expected_name = config.get("name", f"{stack}_{logical}") if isinstance(config, dict) else f"{stack}_{logical}"
        expected_aliases = set(attachment.get("aliases", [])) if isinstance(attachment, dict) else set()
        if expected_name not in actual_names or not expected_aliases <= actual_names[expected_name]:
            return False
    expected_network_names = {
        (networks.get(logical, {}).get("name", f"{stack}_{logical}")
         if isinstance(networks.get(logical, {}), dict) else f"{stack}_{logical}")
        for logical in configured_networks
    }
    if set(actual_names) != expected_network_names:
        return False
    requested_ports = service.get("ports")
    if requested_ports is not None:
        expected_ports = sorted((str(port.get("protocol", "tcp")).upper(), int(port["target"]),
                                 int(port["published"]), port.get("mode", "ingress")) for port in requested_ports)
        actual_ports = sorted((str(port.get("Protocol", "tcp")).upper(), port.get("TargetPort"),
                               port.get("PublishedPort"), port.get("PublishMode", "ingress"))
                              for port in (spec.get("EndpointSpec") or {}).get("Ports", []))
        if actual_ports != expected_ports:
            return False
    requested_mounts = []
    for mount in service.get("volumes", []):
        requested_mounts.append((mount.get("type", "volume"), str(mount.get("source", "")),
                                 mount.get("target"), bool(mount.get("read_only", False))))
    actual_mounts = [(mount.get("Type"), mount.get("Source", ""), mount.get("Target"),
                      bool(mount.get("ReadOnly", False)))
                     for mount in container.get("Mounts", [])]
    if sorted(requested_mounts) != sorted(actual_mounts):
        return False
    return True


def _required_compose_inputs(paths: list[Path], env: dict[str, str]) -> list[str]:
    required: set[str] = set()
    for path in paths:
        source = path.read_text(encoding="utf-8")
        required.update(re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*):\?", source))
    return sorted(name for name in required if not env.get(name, "").strip())


def _preflight_unselected_service_specs(profile: dict[str, Any], snapshot: dict[str, dict[str, Any]],
                                        env: dict[str, str], docker: str) -> None:
    """Require rollback-capable specs before any route or service mutation."""
    names: set[str] = set()
    selected_components = frozenset(profile.get("components", []))
    for component in COMPONENTS - selected_components - DYNAMIC_COMPONENTS:
        if component == "nginx":
            # Ingress remains the control surface that proves route withdrawal.
            continue
        path = COMPONENTS_DIR / component / "compose.yaml"
        component_names = set(_component_service_names(profile, component, path, env, docker))
        if component == "llama-cpp" and component_names & snapshot.keys():
            raise DeployError("model runtime retirement requires the model workflow; refusing structural deploy")
        names.update(component_names)
    selected_reconciles = frozenset(profile.get("reconciles", []))
    for reconcile in RECONCILES - selected_reconciles:
        path = _reconcile_directory(reconcile) / "compose.yaml"
        names.update(_service_names(profile["stack"], path, env, docker))
    for kind in _mcp_disabled_kinds(profile):
        names.add(f"{profile['stack']}_{kind}-readonly-mcp")
    for name in sorted(names & snapshot.keys()):
        spec = snapshot[name].get("spec")
        mode = spec.get("Mode") if isinstance(spec, dict) else None
        if name == f"{profile['stack']}_portainer-agent":
            global_mode = mode.get("Global") if isinstance(mode, dict) else None
            task = (spec.get("TaskTemplate") or {}) if isinstance(spec, dict) else {}
            container = task.get("ContainerSpec") or {}
            placement = task.get("Placement") or {}
            constraints = placement.get("Constraints") or []
            if (not isinstance(global_mode, dict) or global_mode
                    or not isinstance(container.get("Image"), str)
                    or not isinstance(constraints, list)
                    or not constraints
                    or any(not isinstance(value, str) for value in constraints)):
                raise DeployError("unselected global Portainer Agent has an unsupported ServiceSpec: " + name)
            if not PORTAINER_GLOBAL_RETIREMENT_READY:
                raise DeployError("global Portainer Agent retirement is blocked until the ingress rollback handshake "
                                  "is verified; service remains active: " + name)
            continue
        replicated = mode.get("Replicated") if isinstance(mode, dict) else None
        container = (((spec or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {})
        healthcheck = container.get("Healthcheck") or {}
        health = healthcheck.get("Test", []) if isinstance(healthcheck, dict) else []
        if (not isinstance(replicated, dict) or type(replicated.get("Replicas")) is not int
                or not isinstance(health, list) or not health or health[0] not in {"CMD", "CMD-SHELL"}):
            raise DeployError("unselected service is not safe for CAS stop and health-checked restore: " + name)


def _global_tasks(api: DockerEngineAPI, service_id: str) -> list[dict[str, Any]]:
    filters = quote(json.dumps({"service": [service_id]}, separators=(",", ":")), safe="")
    rows = api.request("GET", f"/tasks?filters={filters}")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise DeployError("Docker Engine returned an invalid global service task inventory")
    return rows


def _global_service_running_nodes(api: DockerEngineAPI, service_id: str) -> set[str]:
    return {task["NodeID"] for task in _global_tasks(api, service_id)
            if task.get("DesiredState") == "running" and task.get("Status", {}).get("State") == "running"
            and isinstance(task.get("NodeID"), str)}


def _global_service_target_nodes(api: DockerEngineAPI, profile: dict[str, Any],
                                spec: dict[str, Any]) -> set[str]:
    constraints = ((spec.get("TaskTemplate") or {}).get("Placement") or {}).get("Constraints", [])
    if not isinstance(constraints, list) or any(not isinstance(value, str) for value in constraints):
        raise DeployError("global service placement constraints are invalid")
    nodes = api.request("GET", "/nodes")
    if not isinstance(nodes, list) or any(not isinstance(node, dict) for node in nodes):
        raise DeployError("Docker Engine returned an invalid global node inventory")
    known_hostnames = {item.get("swarmName") for item in profile.get("nodes", {}).values()}
    if {((node.get("Description") or {}).get("Hostname")) for node in nodes} != known_hostnames:
        raise DeployError("Swarm node inventory differs from the profile for global service readiness")
    expected: set[str] = set()
    for node in nodes:
        description, node_spec = node.get("Description") or {}, node.get("Spec") or {}
        platform = description.get("Platform") or {}
        labels = node_spec.get("Labels") or {}
        matches = True
        for raw in constraints:
            match = re.fullmatch(r"\s*(node\.platform\.os|node\.role|node\.labels\.[A-Za-z0-9_.-]+)\s*(==|!=)\s*([^\s]+)\s*", raw)
            if not match:
                raise DeployError("global service uses a placement expression that readiness cannot verify")
            field, operator, wanted = match.groups()
            actual = (platform.get("OS") if field == "node.platform.os" else
                      node_spec.get("Role") if field == "node.role" else
                      labels.get(field.removeprefix("node.labels.")))
            equal = str(actual).lower() == wanted.lower() if actual is not None else False
            if equal != (operator == "=="):
                matches = False
                break
        if matches:
            node_id = node.get("ID")
            if not isinstance(node_id, str) or not node_id:
                raise DeployError("Docker Engine returned a global node without identity")
            expected.add(node_id)
    return expected


def _wait_global_service_nodes(api: DockerEngineAPI, service_id: str, required_nodes: set[str],
                               *, stopped: bool, timeout: int = 90) -> None:
    deadline = time.monotonic() + timeout
    while True:
        running = _global_service_running_nodes(api, service_id)
        if (not running if stopped else required_nodes <= running):
            return
        if time.monotonic() >= deadline:
            raise DeployError("global Portainer Agent tasks did not reach the requested state")
        time.sleep(1)


def _stop_global_portainer_agent(api: DockerEngineAPI, original: dict[str, Any],
                                 applied_specs: dict[str, dict[str, Any]],
                                 restore_nodes: dict[str, set[str]], timeout: int = 90) -> None:
    """CAS a global Agent to an impossible nonce constraint, retaining full Spec for rollback."""
    name = original["spec"]["Name"]
    service_id = original["id"]
    before_tasks = _global_service_running_nodes(api, service_id)
    if not before_tasks:
        raise DeployError("global Portainer Agent has no running task inventory to prove a reversible stop")
    if name in restore_nodes and restore_nodes[name] != before_tasks:
        raise DeployError("global Portainer Agent task inventory changed after preflight")
    restore_nodes[name] = before_tasks
    nodes = api.request("GET", "/nodes")
    if not isinstance(nodes, list) or any(not isinstance(node, dict) for node in nodes):
        raise DeployError("cannot verify that a unique Portainer retirement constraint is unsatisfiable")
    nonce = secrets.token_hex(24)
    label = f"ai-stand.retire-{nonce}"
    for node in nodes:
        labels = (node.get("Spec") or {}).get("Labels") or {}
        if label in labels:
            raise DeployError("unique Portainer retirement label unexpectedly exists on a Swarm node")
    current = api.inspect_service(name)
    version = current.get("Version", {}).get("Index") if isinstance(current, dict) else None
    if (current is None or current.get("ID") != service_id or type(version) is not int
            or current.get("Spec") != original["spec"]):
        raise DeployError("global Portainer Agent changed before its CAS stop")
    stopped_spec = json.loads(json.dumps(original["spec"]))
    task_template = stopped_spec.setdefault("TaskTemplate", {})
    placement = task_template.setdefault("Placement", {})
    constraints = placement.setdefault("Constraints", [])
    constraints.append(f"node.labels.{label} == {nonce}")
    # Register the only allowed postimage before the API call so an exception
    # after the Engine accepts the update can still use exact-spec rollback.
    applied_specs[name] = {"id": service_id, "version": version, "spec": stopped_spec}
    api.update_service_spec(service_id, version, stopped_spec)
    stopped = api.inspect_service(name)
    if (stopped is None or stopped.get("ID") != service_id or stopped.get("Spec") != stopped_spec
            or type(stopped.get("Version", {}).get("Index")) is not int):
        raise DeployError("global Portainer Agent did not accept the exact nonce stop ServiceSpec")
    applied_specs[name] = {"id": service_id, "version": stopped["Version"]["Index"], "spec": stopped_spec}
    _wait_global_service_nodes(api, service_id, set(), stopped=True, timeout=timeout)
    nodes_after = api.request("GET", "/nodes")
    if (not isinstance(nodes_after, list) or _global_node_inventory_fingerprint(nodes_after)
            != _global_node_inventory_fingerprint(nodes) or any(
            label in ((node.get("Spec") or {}).get("Labels") or {}) for node in nodes_after)):
        raise DeployError("global Portainer Agent retirement constraint became satisfiable during stop")
    final = api.inspect_service(name)
    if (final is None or final.get("ID") != service_id or final.get("Spec") != stopped_spec):
        raise DeployError("global Portainer Agent changed after its tasks stopped")


def _global_node_inventory_fingerprint(nodes: list[dict[str, Any]]) -> str:
    public = []
    for node in nodes:
        if not isinstance(node, dict) or not isinstance(node.get("ID"), str):
            raise DeployError("Docker Engine returned an invalid node identity")
        spec = node.get("Spec") or {}
        status = node.get("Status") or {}
        public.append({"id": node["ID"], "state": status.get("State"), "availability": spec.get("Availability"),
                       "labels": spec.get("Labels") or {}})
    return hashlib.sha256(json.dumps(sorted(public, key=lambda item: item["id"]), sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _preflight_enabled_mcp_services(profile: dict[str, Any], snapshot: dict[str, dict[str, Any]]) -> None:
    """Fail before any stage if a retirement transaction would need to create an enabled backend."""
    disabled = _mcp_disabled_kinds(profile)
    if not disabled:
        return
    if MCP_WITHDRAWAL_RECEIPT_READY:
        # The production mcp-reconcile writer owns first-profile bootstrap and
        # supplies a nonce-bound backend receipt; this publisher only verifies
        # the resulting ID and full spec after that receipt arrives.
        return
    selected = MCP_COMPONENTS & frozenset(profile.get("components", []))
    for component in sorted(selected):
        name = f"{profile['stack']}_{component.removesuffix('-mcp')}-readonly-mcp"
        if name not in snapshot:
            raise DeployError("selected MCP backend is missing before partial withdrawal; bootstrap it with the "
                              "full MCP profile first: " + name)


def _guard_mcp_backend_retirement(profile: dict[str, Any]) -> None:
    """Require the sole writer that can attest Gateway MCP route retirement."""
    disabled = MCP_COMPONENTS - frozenset(profile.get("components", []))
    if disabled and "mcp-reconcile" not in profile.get("reconciles", []):
        raise DeployError("MCP retirement requires the selected mcp-reconcile writer")
    if disabled and not MCP_WITHDRAWAL_RECEIPT_READY:
        raise DeployError("MCP backend retirement is blocked until the receipt and rollback path passes its "
                          "end-to-end checks: " + ", ".join(sorted(disabled)))


def _mcp_disabled_kinds(profile: dict[str, Any]) -> list[str]:
    return sorted(kind.removesuffix("-mcp") for kind in MCP_COMPONENTS
                  if kind not in frozenset(profile.get("components", [])))


def _mcp_provider_model_digest(manifest: dict[str, Any]) -> str:
    catalog = manifest.get("modelProviders")
    if not isinstance(catalog, dict) or not isinstance(catalog.get("providers"), list):
        raise DeployError("MCP withdrawal manifest has an invalid external provider catalog")
    public = [{"id": item.get("id"), "baseUrl": item.get("baseUrl"),
               "models": [model.get("id") for model in item.get("models", [])]}
              for item in catalog["providers"] if isinstance(item, dict)]
    return hashlib.sha256(json.dumps(public, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _mcp_target_mapping_digest(manifest: dict[str, Any], enabled_kinds: set[str]) -> str:
    """Hash the exact selected MCP target names and backend URLs, without exposing them."""
    services = manifest.get("services")
    users = manifest.get("users")
    if (not isinstance(services, dict) or not isinstance(users, list)
            or not enabled_kinds <= {kind.removesuffix("-mcp") for kind in MCP_COMPONENTS}):
        raise DeployError("MCP withdrawal manifest has an invalid target inventory")
    mapping: list[dict[str, str]] = []
    for user in users:
        if not isinstance(user, dict) or not isinstance(user.get("services"), dict):
            raise DeployError("MCP withdrawal manifest has an invalid user target inventory")
        for kind in sorted(enabled_kinds):
            records = user["services"].get(kind, {})
            if not isinstance(records, dict):
                raise DeployError("MCP withdrawal manifest has an invalid backend target inventory")
            for connection_id, record in records.items():
                if (not isinstance(connection_id, str) or not isinstance(record, dict)
                        or not isinstance(record.get("targetName"), str)):
                    raise DeployError("MCP withdrawal manifest has an invalid backend target")
                mapping.append({"name": record["targetName"],
                                "host": f"http://{kind}-readonly-mcp:8080/mcp/{connection_id}"})
    mapping.sort(key=lambda item: (item["name"], item["host"]))
    if len({item["name"] for item in mapping}) != len(mapping):
        raise DeployError("MCP withdrawal target names are not unique")
    return hashlib.sha256(json.dumps(mapping, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def _wait_mcp_withdrawal_receipt(profile: dict[str, Any], nonce: str, env: dict[str, str],
                                 api: DockerEngineAPI, timeout: int = 1800,
                                 bootstrap_names: set[str] | None = None) -> dict[str, Any]:
    disabled = _mcp_disabled_kinds(profile)
    data_root = env.get("READONLY_MCP_DATA_ROOT", "")
    if not data_root:
        raise DeployError("MCP withdrawal receipt path is not configured")
    receipt_path = Path(data_root) / "reconciler" / "status.json"
    manifest_path = Path(env.get("READONLY_MCP_MANIFEST", ""))
    gateway_config_path = Path(env.get("AGENTGATEWAY_CONFIG_TARGET", ""))
    gateway_name = f"{profile['stack']}_agentgateway"
    expected_components = sorted(profile.get("components", []))
    deadline = time.monotonic() + timeout
    last_reason = "receipt not yet written"
    while time.monotonic() < deadline:
        try:
            metadata = receipt_path.lstat()
            if (not receipt_path.is_file() or receipt_path.is_symlink()
                    or metadata.st_uid != 0 or metadata.st_mode & 0o077):
                raise DeployError("MCP withdrawal receipt is not root-owned mode 0600")
            status = json.loads(receipt_path.read_text(encoding="utf-8"))
            proof = status.get("withdrawalReceipt") if isinstance(status, dict) else None
            if (not isinstance(proof, dict) or proof.get("deploymentNonce") != nonce
                    or status.get("components") != expected_components
                    or proof.get("components") != expected_components
                    or proof.get("disabledKinds") != disabled
                    or type(proof.get("version")) is not int or proof["version"] != 1
                    or not re.fullmatch(r"[a-f0-9]{64}", str(proof.get("configurationFingerprint", "")))
                    or not re.fullmatch(r"[a-f0-9]{64}", str(proof.get("manifestPayloadSha256", "")))
                    or not re.fullmatch(r"[a-f0-9]{64}", str(proof.get("externalProviderModelsSha256", "")))):
                raise DeployError("MCP withdrawal receipt does not match this deployment profile")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            payload = {key: manifest[key] for key in ("version", "users", "services", "modelProviders", "oidcJwksSecret")}
            if "egressPolicySecret" in manifest:
                payload["egressPolicySecret"] = manifest["egressPolicySecret"]
            manifest_digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            if (manifest_digest != proof["manifestPayloadSha256"]
                    or _mcp_provider_model_digest(manifest) != proof["externalProviderModelsSha256"]):
                raise DeployError("MCP withdrawal receipt does not match the current manifest/providers")
            config_info = proof.get("gateway")
            if (not isinstance(config_info, dict) or not isinstance(config_info.get("serviceId"), str)
                    or type(config_info.get("versionIndex")) is not int
                    or not re.fullmatch(r"[a-f0-9]{64}", str(config_info.get("specSha256", "")))
                    or not re.fullmatch(r"[a-f0-9]{64}", str(config_info.get("configSha256", "")))):
                raise DeployError("MCP withdrawal receipt has an invalid Gateway proof")
            gateway = api.inspect_service(gateway_name)
            gateway_spec_digest = hashlib.sha256(json.dumps(gateway["Spec"], sort_keys=True,
                separators=(",", ":")).encode()).hexdigest() if gateway else ""
            if (gateway is None or gateway.get("ID") != config_info["serviceId"]
                    or gateway.get("Version", {}).get("Index", 0) < config_info["versionIndex"]
                    or gateway_spec_digest != config_info["specSha256"]):
                raise DeployError("Agentgateway ServiceSpec changed after its withdrawal proof")
            if hashlib.sha256(gateway_config_path.read_bytes()).hexdigest() != config_info["configSha256"]:
                raise DeployError("Agentgateway config changed after its withdrawal proof")
            bootstrap_names = bootstrap_names or set()
            expected_backends = ({f"{profile['stack']}_{kind}-readonly-mcp" for kind in disabled}
                                 | bootstrap_names)
            backends = proof.get("backendServices")
            if not isinstance(backends, dict) or set(backends) != expected_backends:
                raise DeployError("MCP withdrawal receipt has an incomplete backend inventory")
            for name, item in backends.items():
                live = api.inspect_service(name)
                if item.get("state") == "absent":
                    if live is not None:
                        raise DeployError("MCP backend reappeared after withdrawal proof")
                    continue
                if item.get("state") == "created":
                    spec_digest = hashlib.sha256(json.dumps(live["Spec"], sort_keys=True,
                        separators=(",", ":")).encode()).hexdigest() if live else ""
                    label_nonce = item.get("bootstrapNonce")
                    mode = (live.get("Spec", {}).get("Mode") or {}).get("Replicated") if live else None
                    if (name not in bootstrap_names or live is None
                            or live.get("ID") != item.get("serviceId")
                            or not isinstance(label_nonce, str) or not re.fullmatch(r"[a-f0-9]{64}", label_nonce)
                            or (live.get("Spec", {}).get("Labels") or {}).get("ai-stand.mcp-bootstrap-nonce")
                            != label_nonce or type(item.get("replicas")) is not int or item["replicas"] < 1
                            or not isinstance(mode, dict) or mode.get("Replicas") != item["replicas"]
                            or spec_digest != item.get("specSha256")):
                        raise DeployError("bootstrapped MCP backend differs from the exact nonce-bound receipt")
                    continue
                spec_digest = hashlib.sha256(json.dumps(live["Spec"], sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest() if live else ""
                if (item.get("state") not in {"stopped", "already-stopped"} or live is None
                        or live.get("ID") != item.get("serviceId")
                        or type(item.get("replicas")) is not int or item["replicas"] != 0
                        or spec_digest != item.get("specSha256")):
                    raise DeployError("MCP backend spec differs from the withdrawal proof")
                replicated = (live.get("Spec", {}).get("Mode") or {}).get("Replicated")
                if not isinstance(replicated, dict) or replicated.get("Replicas") != 0:
                    raise DeployError("MCP backend is not stopped")
                tasks = api.request("GET", f"/tasks?filters={quote(json.dumps({'service': [live['ID']]}, separators=(',', ':')))}")
                if not isinstance(tasks, list) or any((task.get("Status") or {}).get("State") == "running" for task in tasks):
                    raise DeployError("MCP backend still has a running task")
            route_probes = proof.get("routeProbes")
            expected_route = bool({kind.removesuffix("-mcp") for kind in MCP_COMPONENTS} - set(disabled))
            if not isinstance(route_probes, list) or len(route_probes) != 1:
                raise DeployError("MCP withdrawal receipt lacks the node-pinned live Gateway config proof")
            route_probe = route_probes[0]
            expected_image = env.get("AGENTGATEWAY_IMAGE", "")
            enabled_kinds = {component.removesuffix("-mcp") for component in MCP_COMPONENTS
                             if component in profile.get("components", [])}
            identity = {"serviceId": config_info["serviceId"], "taskId": route_probe.get("taskId"),
                        "nodeId": route_probe.get("nodeId"), "containerId": route_probe.get("containerId"),
                        "image": expected_image}
            if (route_probe.get("mcpRoutePresent") is not expected_route
                    or route_probe.get("mcpTargetsSha256") != _mcp_target_mapping_digest(manifest, enabled_kinds)
                    or route_probe.get("externalProviderModelsSha256") != proof["externalProviderModelsSha256"]
                    or not all(isinstance(identity[key], str) and identity[key]
                               for key in ("taskId", "nodeId", "containerId", "image"))
                    or any(route_probe.get(key) != value for key, value in identity.items())
                    or expected_image != ((gateway.get("Spec", {}).get("TaskTemplate", {})
                                           .get("ContainerSpec", {})).get("Image"))):
                raise DeployError("node-pinned live Gateway config proof differs from the selected profile")
            task_filters = quote(json.dumps({"service": [config_info["serviceId"]],
                                             "desired-state": ["running"]}, separators=(",", ":")))
            tasks = api.request("GET", f"/tasks?filters={task_filters}")
            active = [task for task in tasks if isinstance(task, dict)
                      and task.get("DesiredState") == "running"
                      and (task.get("Status") or {}).get("State") == "running"] if isinstance(tasks, list) else []
            if len(active) != 1:
                raise DeployError("Gateway task changed after the node-pinned config probe")
            task = active[0]
            if (task.get("ID") != route_probe["taskId"] or task.get("NodeID") != route_probe["nodeId"]
                    or ((task.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID")
                    != route_probe["containerId"]
                    or (((task.get("Spec") or {}).get("ContainerSpec") or {}).get("Image")
                        != route_probe["image"])):
                raise DeployError("Gateway task identity changed after the route proof")
            return proof
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, DeployError) as error:
            last_reason = str(error) if isinstance(error, DeployError) else "receipt is incomplete"
        time.sleep(2)
    raise DeployError("timed out waiting for MCP reconcile withdrawal receipt: " + last_reason)


def _snapshot_gateway_config(path_value: str) -> dict[str, Any]:
    path = Path(path_value)
    try:
        metadata = path.lstat()
        if not path.is_file() or path.is_symlink() or metadata.st_size > 4 * 1024 * 1024:
            raise DeployError("Agentgateway config is not safe to snapshot for MCP retirement")
        content = path.read_bytes()
    except OSError as error:
        raise DeployError("cannot snapshot Agentgateway config for MCP retirement") from error
    return {"path": path, "bytes": content, "sha256": hashlib.sha256(content).hexdigest(),
            "mode": stat.S_IMODE(metadata.st_mode), "uid": metadata.st_uid, "gid": metadata.st_gid}


def _restore_gateway_config(snapshot: dict[str, Any], expected_sha256: str) -> None:
    path = snapshot["path"]
    try:
        metadata = path.lstat()
        if not path.is_file() or path.is_symlink():
            raise DeployError("Agentgateway config changed type before rollback")
        current = path.read_bytes()
        if hashlib.sha256(current).hexdigest() != expected_sha256:
            raise DeployError("Agentgateway config changed after MCP receipt; refusing rollback overwrite")
        if current == snapshot["bytes"]:
            return
        descriptor, temporary = tempfile.mkstemp(prefix=".mcp-config-rollback-", dir=path.parent)
        try:
            os.fchmod(descriptor, snapshot["mode"])
            if hasattr(os, "fchown"):
                os.fchown(descriptor, snapshot["uid"], snapshot["gid"])
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(snapshot["bytes"])
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    except OSError as error:
        raise DeployError("could not restore the previous Agentgateway config") from error


def _check_swarm_nodes(profile: dict[str, Any], docker_command: list[str], env: dict[str, str],
                       *, local_component: str | None = None) -> None:
    info = _run(docker_command + ["info", "--format", "{{.Swarm.ControlAvailable}}|{{.Swarm.LocalNodeState}}|{{.Name}}"], env)
    fields = info.stdout.strip().split("|", 2)
    if len(fields) != 3 or fields[0] != "true" or fields[1] != "active":
        raise DeployError("selected Docker endpoint is not an active Swarm manager")
    deploy_node = profile["nodes"][profile["deploymentNode"]]
    allowed = {deploy_node["swarmName"]}
    if (local_component is not None and env.get("DOCKER_HOST") == "unix:///var/run/docker.sock"
            and not env.get("DOCKER_CONTEXT") and hasattr(os, "geteuid") and os.geteuid() == 0):
        owner = profile["nodes"].get(profile.get("owners", {}).get(local_component), {})
        owners = [owner["swarmName"]] if owner.get("role") == "manager" else []
        hostname = socket.gethostname().casefold()
        if len(owners) == 1 and hostname in {owners[0].casefold(), owners[0].split(".", 1)[0].casefold()}:
            allowed.add(owners[0])
    if fields[2] not in allowed:
        raise DeployError("Docker context is connected to an unexpected deployment manager")
    for name, expected in profile["nodes"].items():
        command = docker_command + ["node", "inspect", expected["swarmName"], "--format",
                                    "{{.Description.Hostname}}|{{.Spec.Role}}|{{.Description.Platform.OS}}|"
                                    "{{.Status.State}}|{{.Spec.Availability}}|{{json .Spec.Labels}}"]
        result = _run(command, env, check=False)
        if result.returncode:
            raise DeployError(f"profile node {name} is not visible in this Swarm")
        parts = result.stdout.strip().split("|", 5)
        if len(parts) != 6 or parts[1] != expected["role"] or parts[2] != expected["platform"]:
            raise DeployError(f"Swarm role or platform differs from profile node {name}")
        if parts[3] != "ready" or parts[4] != "active":
            raise DeployError(f"profile node {name} is not ready and active")
        try:
            labels = json.loads(parts[5])
        except json.JSONDecodeError as error:
            raise DeployError(f"Swarm returned invalid labels for node {name}") from error
        def expected_label_value(value: Any) -> str:
            # Docker Swarm stores every node label as text, while profile.json
            # deliberately models boolean placement flags as JSON booleans.
            if type(value) is bool:
                return "true" if value else "false"
            return str(value)

        if not isinstance(labels, dict) or any(
                labels.get(key) != expected_label_value(value)
                for key, value in expected["labels"].items()):
            raise DeployError(f"required Swarm labels differ from profile node {name}")


def _check_ingress_paths(settings: dict[str, Any]) -> None:
    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
        raise DeployError("ingress profile rollout must run as root before any stack is changed")
    backup_root = Path(settings["backupRoot"])
    source_path = Path(settings["sourcePath"])
    try:
        backup_info = backup_root.lstat()
        source_info = source_path.lstat()
    except OSError as error:
        raise DeployError("ingress backup directory or current config file is unavailable") from error
    if (not backup_root.is_dir() or backup_root.is_symlink() or backup_info.st_uid != 0
            or backup_info.st_mode & 0o077):
        raise DeployError("ingress backup directory must be an existing root-only directory")
    if not stat.S_ISREG(source_info.st_mode) or source_path.is_symlink():
        raise DeployError("ingress source path must be a regular non-symlink config file")


def _replicated_service(service: dict[str, Any], name: str) -> tuple[int, str, int, dict[str, Any]]:
    spec = service.get("Spec")
    mode = spec.get("Mode") if isinstance(spec, dict) else None
    replicated = mode.get("Replicated") if isinstance(mode, dict) else None
    service_id = service.get("ID")
    version = service.get("Version")
    index = version.get("Index") if isinstance(version, dict) else None
    image = ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Image") if isinstance(spec, dict) else None
    if (not isinstance(spec, dict) or spec.get("Name") != name or not isinstance(replicated, dict)
            or type(replicated.get("Replicas")) is not int or replicated["Replicas"] < 0
            or not isinstance(service_id, str) or not re.fullmatch(r"[a-z0-9]{25}", service_id)
            or type(index) is not int or index < 1 or not isinstance(image, str) or not image):
        raise DeployError(f"legacy service inventory is invalid for {name}")
    encoded = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False).encode("utf-8")
    digest = hashlib.sha256(encoded(spec)).hexdigest()
    stable_spec = json.loads(json.dumps(spec))
    stable_spec["Mode"]["Replicated"]["Replicas"] = 0
    stable_digest = hashlib.sha256(encoded(stable_spec)).hexdigest()
    return replicated["Replicas"], service_id, index, {
        "image": image, "specSha256": digest, "replicaIndependentSpecSha256": stable_digest,
        "serviceSpec": spec,
    }


def _inspect_replicated_service(name: str, docker_command: list[str], env: dict[str, str]
                                ) -> tuple[int, str, int, dict[str, Any]] | None:
    result = _run(docker_command + ["service", "inspect", name], env, check=False)
    if result.returncode:
        if "no such service" in result.stderr.lower() or "not found" in result.stderr.lower():
            return None
        raise DeployError(f"could not inspect service {name}")
    try:
        rows = json.loads(result.stdout)
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError
        return _replicated_service(rows[0], name)
    except (json.JSONDecodeError, ValueError, KeyError, TypeError) as error:
        raise DeployError(f"could not validate legacy service {name}") from error


def _ensure_private_directory(path: Path) -> None:
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise DeployError("deployment backup path is unsafe")
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.stat()
    except OSError as error:
        raise DeployError("deployment backup directory is unavailable") from error
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise DeployError("deployment backup directory must be root-owned 0700")


def _write_private_json(path: Path, value: dict[str, Any]) -> None:
    payload = (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(path, 0o600, follow_symlinks=False)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as error:
        raise DeployError("could not write protected deployment backup") from error


def _save_service_spec_backup(root: Path, label: str, snapshots: dict[str, dict[str, Any]]) -> Path:
    """Persist complete pre-change service specifications before changing Swarm."""
    if not re.fullmatch(r"[a-z0-9-]+", label):
        raise DeployError("invalid deployment backup label")
    _ensure_private_directory(root)
    suffix = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{os.urandom(6).hex()}"
    path = root / f"service-specs-{label}-{suffix}.json"
    _write_private_json(path, {"version": 1, "services": snapshots})
    return path


def _wait_service_stopped(name: str, docker_command: list[str], env: dict[str, str], timeout: int = 90) -> None:
    deadline = time.monotonic() + timeout
    while True:
        result = _run(docker_command + ["service", "ps", "--no-trunc", "--quiet",
                                        "--filter", "desired-state=running", name], env, check=False)
        if result.returncode and "no such service" in result.stderr.lower():
            return
        if result.returncode:
            raise DeployError(f"could not verify stopped legacy service {name}")
        if not result.stdout.strip():
            return
        if time.monotonic() >= deadline:
            raise DeployError(f"legacy service tasks did not stop: {name}")
        time.sleep(1)


def _published_readiness_url(component: str, service: dict[str, Any],
                             profile: dict[str, Any]) -> str:
    """Probe a component's published host port before profile ingress is rolled out."""
    contracts = {
        "gitea": (3000, "/api/healthz", "http", "ai-stand.gitea"),
        "openwebui": (8080, "/health", "http", "ai-stand.openwebui"),
        "coder": (7080, "/healthz", "http", "ai-stand.coder"),
        "portainer": (9443, "/api/status", "https", "ai-stand.portainer"),
    }
    contract = contracts.get(component)
    if contract is None:
        raise ValueError
    target_port, path, scheme, node_label = contract
    ports = service.get("ports")
    if not isinstance(ports, list):
        raise ValueError
    published_ports = []
    for port in ports:
        if not isinstance(port, dict) or port.get("target") not in {target_port, str(target_port)}:
            continue
        if port.get("protocol", "tcp") != "tcp" or port.get("mode", "ingress") != "host":
            raise ValueError
        published = port.get("published")
        if isinstance(published, str) and published.isdecimal():
            published = int(published)
        if type(published) is not int or not 1 <= published <= 65535:
            raise ValueError
        published_ports.append(published)
    if len(published_ports) != 1:
        raise ValueError
    nodes = [node for node in profile.get("nodes", {}).values()
             if isinstance(node, dict) and (node.get("labels") or {}).get(node_label) is True]
    if len(nodes) != 1:
        raise ValueError
    address = nodes[0].get("address")
    if not isinstance(address, str) or not address:
        raise ValueError
    return f"{scheme}://{address}:{published_ports[0]}{path}"


def _compose_readiness_targets(stack: str, path: Path, env: dict[str, str], docker: str,
                              component: str, configured: dict[str, Any] | None = None,
                              profile: dict[str, Any] | None = None
                              ) -> dict[str, dict[str, Any]]:
    data = configured
    if data is None:
        result = _run([docker, "compose", "-f", str(path), "config", "--format", "json"], env)
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise DeployError(f"invalid readiness configuration for {path.name}") from error
    try:
        services = data["services"]
        targets = {}
        for service_name, service in services.items():
            deploy = service.get("deploy", {})
            mode = deploy.get("mode", "replicated")
            replicas = deploy.get("replicas", 1)
            if mode == "global" and (
                    (component == "portainer" and service_name == "portainer-agent")
                    or (component == "nginx" and service_name == "nginx")
                    or (component == "nginx-reconcile" and service_name == "nginx-reconcile")):
                targets[f"{stack}_{service_name}"] = {"global": True, "healthcheck": False,
                                                       "httpProbe": None, "timeoutSeconds": 180}
                continue
            if (mode != "replicated" or type(replicas) is not int or replicas < 0
                    or (replicas == 0 and component != "openclaw")):
                raise ValueError
            probe_services = {"agentgateway": "agentgateway", "authentik": "authentik-server",
                              "openwebui": "openwebui", "gitea": "gitea", "coder": "coder",
                              "portainer": "portainer"}
            http_probe = component if replicas > 0 and service_name == probe_services.get(component) else None
            http_probe_url = (_published_readiness_url(component, service, profile or {})
                              if service_name == component and component in {
                                  "gitea", "openwebui", "coder", "portainer"} else None)
            targets[f"{stack}_{service_name}"] = {
                "replicas": replicas,
                "healthcheck": isinstance(service.get("healthcheck"), dict),
                "httpProbe": http_probe,
                "httpProbeUrl": http_probe_url,
                "timeoutSeconds": _service_readiness_timeout_seconds(service),
            }
        return targets
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        raise DeployError(f"invalid readiness target for {path.name}") from error


def _coder_overlay_readiness_probe(service_name: str, profile: dict[str, Any],
                                   docker_command: list[str], env: dict[str, str]) -> bool:
    """Probe Coder through the shared ingress overlay from the local Nginx task."""
    rollout = profile.get("ingressRollout", {})
    ingress_service = rollout.get("service") if isinstance(rollout, dict) else None
    if (not isinstance(ingress_service, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", ingress_service)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", service_name)):
        return False
    containers = _run(docker_command + ["ps", "--filter",
                                        f"label=com.docker.swarm.service.name={ingress_service}",
                                        "--format", "{{.ID}}"], env, check=False)
    if containers.returncode:
        return False
    container_ids = [item.strip() for item in containers.stdout.splitlines()
                     if re.fullmatch(r"[0-9a-f]{12,64}", item.strip())]
    if not container_ids:
        return False
    url = f"http://{service_name}:7080/healthz"
    for container_id in container_ids:
        result = _run(docker_command + ["exec", container_id, "curl", "--fail", "--silent",
                                        "--show-error", "--max-time", "5", url], env, check=False)
        if result.returncode == 0:
            return True
    return False


def _http_readiness_probe(component: str | None, service_name: str, profile: dict[str, Any],
                          api: DockerEngineAPI, url_override: str | None = None,
                          *, docker_command: list[str] | None = None,
                          env: dict[str, str] | None = None) -> bool:
    if component is None:
        return True
    headers = {"Accept": "application/json"}
    if component == "agentgateway":
        inspected = api.inspect_service(service_name)
        if inspected is None:
            return False
        values = _container_environment(inspected["Spec"], service_name)
        token = values.get("AGENTGATEWAY_OPENWEBUI_TOKEN")
        if not token or _is_unsafe_template_value(token):
            return False
        node = next((value for value in profile["nodes"].values()
                     if value.get("labels", {}).get("ai-stand.agentgateway") is True), None)
        if node is None:
            return False
        url = f"http://{node['address']}:4000/v1/models"
        headers["Authorization"] = f"Bearer {token}"
    elif component in {"gitea", "openwebui", "coder", "portainer"} and url_override:
        parsed = urlsplit(url_override)
        allowed_addresses = {node.get("address") for node in profile.get("nodes", {}).values()
                             if isinstance(node, dict)}
        direct_contracts = {
            "gitea": ("http", 18082, "/api/healthz", "ai-stand.gitea"),
            "openwebui": ("http", 18080, "/health", "ai-stand.openwebui"),
            "coder": ("http", 17080, "/healthz", "ai-stand.coder"),
            "portainer": ("https", 9443, "/api/status", "ai-stand.portainer"),
        }
        scheme, port, path, node_label = direct_contracts[component]
        component_addresses = {node.get("address") for node in profile.get("nodes", {}).values()
                               if isinstance(node, dict)
                               and (node.get("labels") or {}).get(node_label) is True}
        if (parsed.scheme != scheme or parsed.hostname not in allowed_addresses
                or parsed.hostname not in component_addresses or parsed.port != port or parsed.path != path
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            return False
        if component == "coder" and docker_command is not None and env is not None:
            return _coder_overlay_readiness_probe(service_name, profile, docker_command, env)
        url = url_override
    else:
        domain_key = {"authentik": "authentik", "openwebui": "openwebui", "gitea": "gitea",
                      "coder": "coder", "portainer": "portainer"}.get(component)
        paths = {"authentik": "/-/health/live/", "openwebui": "/health", "gitea": "/api/healthz",
                 "coder": "/healthz", "portainer": "/api/status"}
        if domain_key is None:
            return True
        url = f"https://{profile['domains'][domain_key]}{paths[component]}"
    try:
        request_options: dict[str, Any] = {"timeout": 5}
        if component == "portainer" and url_override:
            # Portainer serves its local API with a self-signed certificate.
            # The override is restricted above to the profile's Portainer node,
            # fixed published port, and exact health path.
            request_options["context"] = ssl._create_unverified_context()
        with urlopen(Request(url, headers=headers), **request_options) as response:
            if not 200 <= response.status < 300:
                return False
            payload = response.read(65536)
        if component == "agentgateway":
            document = json.loads(payload.decode("utf-8"))
            return isinstance(document, dict) and isinstance(document.get("data"), list)
        return True
    except Exception:
        return False


def _wait_named_services_ready(expected: dict[str, dict[str, Any]], docker_command: list[str], env: dict[str, str],
                               api: DockerEngineAPI, profile: dict[str, Any], component: str,
                               timeout: int = 180, allow_existing_update: bool = False) -> None:
    deadline = time.monotonic() + timeout
    pending = set(expected)
    while pending:
        for name in sorted(tuple(pending)):
            result = _run(docker_command + ["service", "ps", "--no-trunc", "--format", "{{.CurrentState}}",
                                            "--filter", "desired-state=running", name], env, check=False)
            if result.returncode:
                if "no such service" not in result.stderr.lower():
                    raise DeployError(f"could not verify service readiness for {name}")
                continue
            running = sum(line.strip().lower().startswith("running") for line in result.stdout.splitlines())
            target = expected[name]
            if target.get("global"):
                service = api.inspect_service(name)
                if service is None or service.get("Spec", {}).get("Mode", {}).get("Global") != {}:
                    continue
                required_nodes = _global_service_target_nodes(api, profile, service["Spec"])
                if required_nodes and required_nodes <= _global_service_running_nodes(api, service["ID"]):
                    pending.remove(name)
                continue
            if running != target["replicas"]:
                continue
            service = api.inspect_service(name)
            if service is None:
                continue
            update_state = (service.get("UpdateStatus") or {}).get("State")
            if update_state in {"paused", "rollback_started", "rollback_paused", "rollback_completed"}:
                raise DeployError(f"Swarm update did not pass health monitoring for {name}")
            # Swarm leaves UpdateStatus unset when an existing service is
            # scaled from zero. In that case RUNNING replicas plus any
            # component HTTP probe are the available readiness evidence.
            if target["healthcheck"] and update_state not in {None, "completed"} and not allow_existing_update:
                continue
            if not _http_readiness_probe(target["httpProbe"], name, profile, api,
                                         url_override=target.get("httpProbeUrl"),
                                         docker_command=docker_command, env=env):
                continue
            pending.remove(name)
        if not pending:
            return
        if time.monotonic() >= deadline:
            raise DeployError("services did not reach desired running replicas: " + ", ".join(sorted(pending)))
        time.sleep(1)


def _require_component_dependencies_ready(component: str, profile: dict[str, Any],
                                          docker_command: list[str], env: dict[str, str],
                                          api: DockerEngineAPI, docker: str) -> None:
    """Refuse a one-component rollout until every declared dependency is ready."""
    dependencies = sorted(DEPENDENCIES[component])
    if not dependencies:
        return
    for dependency in dependencies:
        path = COMPONENTS_DIR / dependency / "compose.yaml"
        result = _run([docker, "compose", "-f", str(path), "config", "--format", "json"], env)
        try:
            config = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise DeployError(f"could not read dependency Compose for {dependency}") from error
        stack = profile.get("componentStacks", {}).get(dependency, profile["stack"])
        targets = _compose_readiness_targets(stack, path, env, docker, dependency,
                                             configured=config, profile=profile)
        if component == "coder" and dependency == "gitea":
            # Use verified HTTPS ingress when Gitea and Coder have separate owners.
            for target in targets.values():
                if target["httpProbe"] == "gitea":
                    target["httpProbeUrl"] = None
        actual_names = _component_service_names(profile, dependency, path, env, docker)
        if len(targets) != len(actual_names) or not targets:
            raise DeployError(f"could not map dependency services for {dependency}")
        # Component stack overrides are applied in Compose service order.
        targets = dict(zip(actual_names, targets.values(), strict=True))
        timeout = max((target.get("timeoutSeconds", 180) for target in targets.values()), default=180)
        _wait_named_services_ready(targets, docker_command, env, api, profile, dependency,
                                   timeout=timeout, allow_existing_update=True)
        print(f"ai-stand deploy: dependency={dependency} ready", flush=True)


def _service_exists(docker_command: list[str], name: str, env: dict[str, str]) -> bool:
    result = _run(docker_command + ["service", "inspect", name], env, check=False)
    if result.returncode == 0:
        return True
    if "no such service" in result.stderr.lower() or "not found" in result.stderr.lower():
        return False
    raise DeployError(f"could not inspect service {name}")


def _quiesce_legacy_services(names: list[str], docker_command: list[str], env: dict[str, str],
                             backup_root: str | None,
                             on_rollback_failure: Any | None = None) -> tuple[dict[str, dict[str, Any]], str | None]:
    """Save a protected replica-state receipt, then stop old writers before new reconcilers start."""
    previous: dict[str, dict[str, Any]] = {}
    records: list[dict[str, Any]] = []
    for name in names:
        _assert_legacy_service_retirement_authorized(name)
        inspected = _inspect_replicated_service(name, docker_command, env)
        if inspected is None:
            continue
        replicas, service_id, version, evidence = inspected
        previous[name] = {"replicas": replicas, "serviceId": service_id,
                          "replicaIndependentSpecSha256": evidence["replicaIndependentSpecSha256"],
                          "serviceSpec": evidence["serviceSpec"]}
        records.append({"name": name, "serviceId": service_id, "versionIndex": version,
                        "replicas": replicas, **evidence})
    backup_path = None
    if records:
        if not backup_root:
            raise DeployError("deployment.backupRoot is required to replace legacy reconcile services")
        root = Path(backup_root)
        _ensure_private_directory(root)
        suffix = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(6)}"
        path = root / f"legacy-reconcilers-{suffix}.json"
        _write_private_json(path, {"version": 1, "createdAtUtc": suffix,
                                  "services": sorted(records, key=lambda item: item["name"])})
        backup_path = str(path)
    scaled: list[str] = []
    try:
        for name, state in previous.items():
            replicas = state["replicas"]
            if replicas == 0:
                continue
            current = _inspect_replicated_service(name, docker_command, env)
            if (current is None or current[1] != state["serviceId"] or current[0] != replicas
                    or current[3]["replicaIndependentSpecSha256"] != state["replicaIndependentSpecSha256"]):
                raise DeployError(f"legacy service changed during deployment preflight: {name}")
            scaled.append(name)
            _run(docker_command + ["service", "scale", f"{name}=0"], env)
            _wait_service_stopped(name, docker_command, env)
    except Exception as error:
        try:
            _restore_legacy_services({name: previous[name] for name in scaled}, docker_command, env)
        except Exception as rollback_error:
            if on_rollback_failure is not None:
                on_rollback_failure()
            raise DeployError("legacy service stop failed and rollback is unconfirmed") from rollback_error
        raise
    return previous, backup_path


def _wait_service_running(name: str, expected: int, docker_command: list[str], env: dict[str, str],
                          timeout: int = 120) -> None:
    deadline = time.monotonic() + timeout
    while True:
        result = _run(docker_command + ["service", "ps", "--no-trunc", "--format", "{{.CurrentState}}",
                                        "--filter", "desired-state=running", name], env, check=False)
        if result.returncode:
            raise DeployError(f"could not verify restored legacy service {name}")
        running = sum(line.strip().lower().startswith("running") for line in result.stdout.splitlines())
        if running == expected:
            return
        if time.monotonic() >= deadline:
            raise DeployError(f"legacy service did not return to {expected} running replicas: {name}")
        time.sleep(1)


def _restore_legacy_services(previous: dict[str, dict[str, Any]], docker_command: list[str], env: dict[str, str]) -> None:
    failures = []
    for name, state in previous.items():
        replicas = state["replicas"]
        current = _inspect_replicated_service(name, docker_command, env)
        if (current is None or current[1] != state["serviceId"]
                or current[3]["replicaIndependentSpecSha256"] != state["replicaIndependentSpecSha256"]):
            failures.append(name)
            continue
        if current[0] == replicas:
            continue
        if current[0] != 0:
            failures.append(name)
            continue
        try:
            _run(docker_command + ["service", "scale", f"{name}={replicas}"], env)
            _wait_service_running(name, replicas, docker_command, env)
        except DeployError:
            failures.append(name)
    if failures:
        raise DeployError("could not restore legacy reconcile services: " + ", ".join(sorted(failures)))


def _rollback_reconcile_cutover(profile: dict[str, Any], previous: dict[str, dict[str, Any]],
                                docker_command: list[str], env: dict[str, str], docker: str,
                                api: DockerEngineAPI | None = None,
                                original_specs: dict[str, dict[str, Any]] | None = None,
                                applied_specs: dict[str, dict[str, Any]] | None = None,
                                created_specs: dict[str, dict[str, Any]] | None = None) -> None:
    # Restore in this order so old and new writers are never active together.
    _stop_new_reconcilers(profile, docker_command, env, docker, api, applied_specs)
    if api is not None and created_specs:
        created_current = {name: (applied_specs.get(name) or expected)
                           for name, expected in created_specs.items()}
        _stop_created_services(api, created_current, docker_command, env)
    if api is not None and original_specs and applied_specs:
        _restore_service_specs(api, original_specs, applied_specs)
    _restore_legacy_services(previous, docker_command, env)


def _stop_new_reconcilers(profile: dict[str, Any], docker_command: list[str], env: dict[str, str],
                          docker: str, api: DockerEngineAPI | None = None,
                          expected_current: dict[str, dict[str, Any]] | None = None) -> None:
    failures = []
    failure_codes: dict[str, str] = {}
    for name in sorted(RECONCILES & frozenset(profile.get("reconciles", []))):
        path = _reconcile_directory(name) / "compose.yaml"
        for service in _service_names(profile["stack"], path, env, docker):
            expected = (expected_current or {}).get(service)
            if expected_current is not None and expected is None:
                continue
            if not _service_exists(docker_command, service, env):
                continue
            try:
                before = _service_snapshot(api, [service]).get(service) if api else None
                if expected and (before is None or before["id"] != expected["id"]
                                 or before["spec"] != expected["spec"]):
                    raise DeployError(f"reconcile ServiceSpec changed before rollback: {service}")
                if api is not None and before is not None and expected is not None:
                    stopped_spec = json.loads(json.dumps(before["spec"]))
                    replicated = (stopped_spec.get("Mode") or {}).get("Replicated")
                    if not isinstance(replicated, dict) or type(replicated.get("Replicas")) is not int:
                        raise DeployError(f"reconcile service has an unsupported mode: {service}")
                    if replicated["Replicas"] > 0:
                        stopped_spec["Mode"]["Replicated"]["Replicas"] = 0
                        api.update_service_spec(before["id"], before["version"], stopped_spec)
                else:
                    _run(docker_command + ["service", "scale", f"{service}=0"], env)
                _wait_service_stopped(service, docker_command, env)
                after = _service_snapshot(api, [service]).get(service) if api else None
                if expected_current is not None and (after is None or after["id"] != expected["id"]):
                    raise DeployError(f"reconcile service identity changed during rollback: {service}")
                if after and expected_current is not None:
                    expected_spec = json.loads(json.dumps(expected["spec"]))
                    replicated = (expected_spec.get("Mode") or {}).get("Replicated")
                    if isinstance(replicated, dict) and type(replicated.get("Replicas")) is int:
                        replicated["Replicas"] = 0
                    if after["spec"] != expected_spec:
                        raise DeployError(f"reconcile service changed while stopping: {service}")
                    expected_current[service] = after
            except DeployError as error:
                failures.append(service)
                message = str(error)
                http = re.fullmatch(r"Docker Engine API (?:GET|POST|DELETE) failed with HTTP ([1-5][0-9]{2})", message)
                if http:
                    code = "DOCKER_HTTP_" + http.group(1)
                elif message.startswith("reconcile ServiceSpec changed before rollback:"):
                    code = "SERVICE_SPEC_DRIFT"
                elif message.startswith("reconcile service has an unsupported mode:"):
                    code = "SERVICE_MODE_UNSUPPORTED"
                elif message.startswith("reconcile service identity changed during rollback:"):
                    code = "SERVICE_ID_CHANGED"
                elif message.startswith("reconcile service changed while stopping:"):
                    code = "STOP_VERIFICATION_FAILED"
                elif message.startswith("legacy service tasks did not stop:"):
                    code = "STOP_TIMEOUT"
                else:
                    code = "STOP_OPERATION_FAILED"
                failure_codes[service] = code
    if failures:
        error = DeployError("could not quiesce newly deployed reconcile services: " + ", ".join(sorted(failures)))
        error.safe_failure_codes = failure_codes
        raise error


def _nginx_profile_rollout_command(profile: dict[str, Any], args: argparse.Namespace,
                                   enabled_components: set[str], *,
                                   deferred_global_services: set[str] | None = None,
                                   transaction_id: str | None = None,
                                   rollback_transaction: str | None = None) -> list[str]:
    """Build the reviewed profile-rollout command for one route generation."""
    settings = profile.get("ingressRollout")
    if not isinstance(settings, dict):
        raise DeployError("deploy requires ingressRollout configuration")
    if transaction_id is not None and rollback_transaction is not None:
        raise DeployError("ingress rollout cannot request apply and rollback together")
    if not isinstance(enabled_components, set) or not enabled_components <= ROUTED:
        raise DeployError("invalid ingress route selection")
    route = RECONCILES_DIR / "nginx" / "profile_rollout.py"
    command = [sys.executable, str(route),
               "--template", str(COMPONENTS_DIR / "nginx" / "config/swarm/ai-stand-combined.conf"),
               "--components", ",".join(sorted(enabled_components)),
               "--stack", profile["stack"],
               "--selected-components", ",".join(sorted(profile["components"])),
               "--service", str(settings["service"]),
               "--image", str(settings["probeImage"]),
               "--backup-root", str(settings["backupRoot"]),
               "--source-path", str(settings["sourcePath"]),
               # profile_rollout compares the installation-owned ai-stand.node
               # label, whose value is the inventory host alias, not the
               # Docker Swarm FQDN in swarmName.
               "--node-names", ",".join(sorted(profile["nodes"])),
               "--hosts-json", json.dumps({key: profile["domains"][key] for key in ROUTED}, separators=(",", ":")),
               "--component-hosts-json", json.dumps(settings["componentHosts"], separators=(",", ":")),
               "--reconciles", ",".join(sorted(profile.get("reconciles", []))),
               "--service-stack-overrides-json", json.dumps({
                   service_name: service_stack
                   for component_services in profile.get("componentServiceStacks", {}).values()
                   for service_name, service_stack in component_services.items()},
                   separators=(",", ":")),
               "--cert-domain", str(profile["domains"]["certificate"])]
    for name in sorted(deferred_global_services or set()):
        command += ["--defer-global-service", name]
    if settings.get("quiesceService"):
        command += ["--quiesce-openclaw-reconcile", str(settings["quiesceService"])]
    if transaction_id is not None:
        command += ["--transaction-id", transaction_id]
    if rollback_transaction is not None:
        command += ["--rollback-transaction", rollback_transaction]
    return command


def _authentik_discovery_ca_file(profile: dict[str, Any]) -> Path:
    storage = profile.get("storage")
    domains = profile.get("domains")
    root = storage.get("root") if isinstance(storage, dict) else None
    domain = domains.get("certificate") if isinstance(domains, dict) else None
    if not isinstance(root, str) or not Path(root).is_absolute():
        raise DeployError("absolute storage root is missing for Authentik TLS verification")
    if not isinstance(domain, str) or not re.fullmatch(r"[A-Za-z0-9.-]+", domain):
        raise DeployError("certificate domain is invalid for Authentik TLS verification")
    certificate = Path(root) / "certbot-data" / "live" / domain / "fullchain.pem"
    if not certificate.is_file():
        raise DeployError("trusted TLS certificate for Authentik discovery is unavailable")
    return certificate


def _wait_authentik_agentgateway_discovery(profile: dict[str, Any], *, timeout: int = 120) -> None:
    """Wait until the public Authentik OIDC issuer Agentgateway uses is reachable."""
    domain = profile.get("domains", {}).get("authentik")
    if not isinstance(domain, str) or not domain:
        raise DeployError("Authentik domain is missing for the Agentgateway OIDC readiness check")
    issuer = f"https://{domain}/application/o/agentgateway/"
    url = issuer + ".well-known/openid-configuration"
    try:
        tls_context = ssl.create_default_context(cafile=str(_authentik_discovery_ca_file(profile)))
    except DeployError:
        raise
    except (OSError, ssl.SSLError) as error:
        raise DeployError("could not load the trusted TLS certificate for Authentik discovery") from error
    deadline = time.monotonic() + timeout
    while True:
        try:
            with _urlopen_local_ingress(Request(url, headers={"Accept": "application/json"}),
                                        timeout=5, context=tls_context) as response:
                payload = json.loads(response.read(65536).decode("utf-8"))
            if (isinstance(payload, dict) and payload.get("issuer") == issuer
                    and isinstance(payload.get("jwks_uri"), str)
                    and payload["jwks_uri"].startswith(issuer)):
                return
        except Exception:
            pass
        if time.monotonic() >= deadline:
            raise DeployError("Authentik OIDC discovery for Agentgateway is not ready through ingress")
        time.sleep(2)


class _LocalIngressHTTPSConnection(http.client.HTTPSConnection):
    """Connect through this node's published ingress while keeping the issuer host for SNI and Host."""

    def connect(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
            sock = self.sock
        self.sock = self._context.wrap_socket(sock, server_hostname=self._tunnel_host or self.host)


class _LocalIngressHTTPSHandler(HTTPSHandler):
    def https_open(self, request: Request):
        return self.do_open(_LocalIngressHTTPSConnection, request, context=self._context)


def _urlopen_local_ingress(request: Request, *, timeout: int, context: ssl.SSLContext):
    """Avoid a host-to-own-public-IP hairpin while still verifying the real TLS hostname."""
    opener = build_opener(ProxyHandler({}), _LocalIngressHTTPSHandler(context=context))
    return opener.open(request, timeout=timeout)


def _prepare_portainer_reconcile_deploy_preflight(args: argparse.Namespace, profile: dict[str, Any],
                                                   env: dict[str, str]) -> None:
    """Create a readable backup and verify all current Portainer owner bindings."""
    _run_verified_host_command(
        args, profile, profile["deploymentNode"], "python3",
        "components/portainer/prepare_owner_capture.py",
        ["deploy-preflight", "--installation", profile["installation"],
         "--node-name", profile["deploymentNode"]],
        env, "Portainer backup and owner-binding preflight",
    )


def _agentgateway_config_digest(path: Path) -> str:
    """Hash the active rendered config without exposing its content."""
    try:
        for parent in reversed(path.parents):
            parent_info = parent.lstat()
            if stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
                raise DeployError("Agentgateway config path contains an unsafe parent")
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_size > 16 * 1024 * 1024
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise DeployError("Agentgateway active config is not a safe regular file")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        digest = hashlib.sha256()
        with os.fdopen(descriptor, "rb") as stream:
            current = os.fstat(stream.fileno())
            if (current.st_dev, current.st_ino, current.st_size) != (info.st_dev, info.st_ino, info.st_size):
                raise DeployError("Agentgateway active config changed while opening")
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except DeployError:
        raise
    except OSError as error:
        raise DeployError("Agentgateway active config is unavailable") from error


@contextmanager
def _agentgateway_stage_guard(profile: dict[str, Any], args: argparse.Namespace,
                              api: DockerEngineAPI, *, lock_path: Path | None = None,
                              timeout: float = 120):
    """Serialize a Gateway ServiceSpec update with the MCP config writer."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise DeployError("Agentgateway deployment requires root on its configured owner")
    deployment_node = profile.get("nodes", {}).get(profile.get("deploymentNode"), {})
    expected = str(deployment_node.get("swarmName", "")).lower()
    local = socket.gethostname().lower()
    if not expected or local not in {expected, expected.split(".", 1)[0]}:
        raise DeployError("Agentgateway full deployment must run on the profile deployment node")
    try:
        info = api.request("GET", "/info")
        node_id = (info.get("Swarm") or {}).get("NodeID") if isinstance(info, dict) else None
        node = api.request("GET", f"/nodes/{quote(node_id, safe='')}") if isinstance(node_id, str) else None
        actual = ((node.get("Description") or {}).get("Hostname") if isinstance(node, dict) else "")
    except DeployError:
        raise
    except Exception as error:
        raise DeployError("Agentgateway Docker endpoint identity could not be verified") from error
    if not isinstance(actual, str) or actual.lower() not in {expected, expected.split(".", 1)[0]}:
        raise DeployError("Agentgateway Docker endpoint is not the local deployment node")

    lock_path = lock_path or Path("/run/lock/ai-stand-apply.lock")
    try:
        import fcntl
        parent = lock_path.parent.lstat()
        writable_parent = parent.st_mode & 0o022
        sticky_shared_lock_dir = bool(parent.st_mode & stat.S_ISVTX) and bool(parent.st_mode & 0o002)
        if (not stat.S_ISDIR(parent.st_mode) or lock_path.parent.is_symlink()
                or parent.st_uid != 0 or (writable_parent and not sticky_shared_lock_dir)):
            raise DeployError("Agentgateway writer lock directory is unsafe")
        descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o644)
    except DeployError:
        raise
    except OSError as error:
        raise DeployError("Agentgateway writer lock is unavailable") from error
    locked = False
    try:
        lock_info = os.fstat(descriptor)
        path_info = lock_path.lstat()
        if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != 0 or lock_info.st_mode & 0o022
                or lock_info.st_nlink != 1 or (path_info.st_dev, path_info.st_ino) !=
                (lock_info.st_dev, lock_info.st_ino)):
            raise DeployError("Agentgateway writer lock file is unsafe")
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise DeployError("Agentgateway writer lock is busy")
                time.sleep(0.25)
        storage = profile.get("storage", {}).get("root")
        if not isinstance(storage, str) or not PurePosixPath(storage).is_absolute() or ".." in PurePosixPath(storage).parts:
            raise DeployError("Agentgateway config path is invalid in the profile")
        config_path = Path(storage) / "agentgateway-data/server/config.yaml"
        from components.agentgateway.upgrade_config import GatewayTransactionError, staged_config

        cli = [args.docker, "--context", args.context] if args.context else [args.docker]
        service = f"{profile['stack']}_agentgateway"
        try:
            with staged_config(config_path, Path(profile["deployment"]["backupRoot"]),
                               profile["composeEnvironment"]["AGENTGATEWAY_IMAGE"], service, cli,
                               existing=api.inspect_service(service) is not None):
                before = _agentgateway_config_digest(config_path)
                yield before
                if _agentgateway_config_digest(config_path) != before:
                    raise DeployError("Agentgateway active MCP routes or providers changed during its deployment stage")
        except GatewayTransactionError as error:
            raise DeployError(str(error)) from error
    finally:
        if locked:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _rollback_agentgateway_upgrade(api: DockerEngineAPI, profile: dict[str, Any],
                                   docker: list[str], env: dict[str, str],
                                   before: dict[str, dict[str, Any]], applied: dict[str, dict[str, Any]]) -> None:
    from components.agentgateway.upgrade_config import TARGET_IMAGE, rollback_log_migrations

    name = f"{profile['stack']}_agentgateway"
    if name not in before or name not in applied:
        return
    old_image = before[name]["spec"]["TaskTemplate"]["ContainerSpec"]["Image"]
    new_image = applied[name]["spec"]["TaskTemplate"]["ContainerSpec"]["Image"]
    if not TARGET_IMAGE.fullmatch(new_image) or not old_image.startswith("cr.agentgateway.dev/agentgateway:v1.6.0"):
        return
    current = _service_snapshot(api, [name]).get(name)
    if current is None or current["id"] != applied[name]["id"] or current["spec"] != applied[name]["spec"]:
        raise DeployError("Agentgateway ServiceSpec changed before downgrade")
    stopped = json.loads(json.dumps(current["spec"]))
    stopped["Mode"]["Replicated"]["Replicas"] = 0
    api.update_service_spec(current["id"], current["version"], stopped)
    _wait_service_stopped(name, docker, env)
    captured = _service_snapshot(api, [name]).get(name)
    if captured is None or captured["id"] != current["id"] or captured["spec"] != stopped:
        raise DeployError("Agentgateway stopped ServiceSpec differs before database downgrade")
    rollback_log_migrations(docker, name, f"{name}-postgres")
    applied[name] = captured


@contextmanager
def _agentgateway_operation_lock(api: DockerEngineAPI, profile: dict[str, Any]):
    """Resume only this scoped operation, after proving its owner is gone."""
    from components.agentgateway import config_transaction
    state_dir = Path(profile["storage"]["root"]) / "readonly-mcp-data" / "reconciler"
    journal = state_dir / "gateway-oidc-journal.json"
    release = state_dir / "gateway-oidc-release.json"
    intent_path = state_dir / "gateway-oidc-lock-intent.json"
    lock_paths = (Path("/run/lock/ai-stand-readonly-mcp.lock"), Path("/run/lock/ai-stand-apply.lock"))
    owner_lock = (Path("/run/lock/ai-stand-gateway-oidc-owner.lock"),)
    with config_transaction._locks(owner_lock):
        with config_transaction._locks(lock_paths):
            try:
                info = state_dir.lstat()
            except OSError as error:
                raise DeployError("agentgateway transaction directory unavailable") from error
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o077:
                raise DeployError("agentgateway transaction directory is not root protected")
            try:
                pending = config_transaction._journal_read(journal) if journal.exists() or journal.is_symlink() else None
                pending_release = config_transaction._journal_read(release) if release.exists() or release.is_symlink() else None
                intent = config_transaction._lock_intent_read(intent_path) if intent_path.exists() or intent_path.is_symlink() else None
            except (OSError, config_transaction.GatewayTransactionError) as error:
                raise DeployError("agentgateway transaction journal or lock intent is invalid; refusing lock takeover") from error
            current = _inspect_optional_config(api, OPERATION_LOCK_CONFIG)
            if current is None:
                if pending is not None or pending_release is not None:
                    raise DeployError("agentgateway journal exists but its operation lock is missing; investigation is required")
                nonce = intent["nonce"] if intent is not None else secrets.token_hex(16)
                # Durable intent precedes the Swarm create call. If its response
                # is lost or this process dies, only this nonce may be adopted.
                config_transaction._lock_intent_write(intent_path, nonce)
                config_id, nonce = _acquire_operation_lock(api, "deploy", nonce)
                config_transaction._lock_intent_write(intent_path, nonce, config_id)
            else:
                pending_metadata = pending if isinstance(pending, dict) else pending_release
                metadata = pending_metadata.get("operationLock") if isinstance(pending_metadata, dict) else None
                if pending_metadata is None and intent is not None:
                    metadata = {"configId": current.get("ID"), "owner": intent["owner"],
                                "nonce": intent["nonce"], "scope": intent["scope"]}
                    if "configId" in intent and intent["configId"] != current.get("ID"):
                        raise DeployError("agentgateway lock intent names a different Swarm lock; refusing takeover")
                if pending_metadata is None and intent is None:
                    # A completed transaction is atomically renamed to a
                    # protected backup before the global lock is released.
                    # The owner flock proves its original process is gone.
                    backups = list(state_dir.glob("gateway-oidc-backup-*.json"))
                    if len(backups) > 1024:
                        raise DeployError("too many agentgateway backups to attribute operation lock")
                    matches = []
                    for backup in backups:
                        try:
                            record = config_transaction._journal_read(backup)
                            candidate = record.get("operationLock")
                            if isinstance(candidate, dict) and candidate.get("configId") == current.get("ID"):
                                matches.append(candidate)
                        except (OSError, config_transaction.GatewayTransactionError):
                            continue
                    if len(matches) == 1:
                        metadata = matches[0]
                if (not isinstance(metadata, dict) or set(metadata) != {"configId", "owner", "nonce", "scope"}
                        or metadata.get("owner") != "deploy" or metadata.get("scope") != "agentgateway-oidc-v1"
                        or metadata.get("configId") != current.get("ID")):
                    raise DeployError("existing operation lock has no matching agentgateway journal or backup; refusing takeover")
                config_id, nonce = metadata["configId"], metadata["nonce"]
                if intent is not None and (intent["nonce"] != nonce or ("configId" in intent and intent["configId"] != config_id)):
                    raise DeployError("agentgateway journal and lock intent do not match")
                _validate_operation_lock_config(current, config_id, "deploy", nonce)
                if pending_metadata is None and intent is not None:
                    # Retry a possibly unconfirmed directory fsync after the
                    # journal was removed and its backup made durable.
                    try:
                        config_transaction._sync_directory(state_dir)
                    except OSError as error:
                        raise DeployError("agentgateway transaction directory sync is not confirmed; lock retained") from error
                config_transaction._lock_intent_write(intent_path, nonce, config_id)
            lease = _OperationLockLease(config_id, "deploy", nonce, "agentgateway-oidc-v1")
            lease.pending_journal = pending if pending is not None else pending_release
        def release_owned_lock() -> None:
            _release_operation_lock(api, config_id, "deploy", nonce)
            saved = config_transaction._lock_intent_read(intent_path)
            if saved.get("nonce") != nonce or saved.get("configId") != config_id:
                raise DeployError("agentgateway lock intent changed before cleanup")
            intent_path.unlink()
            config_transaction._sync_directory(state_dir)
        try:
            yield lease
        except BaseException as error:
            if (not lease.keep_pending and isinstance(error, Exception)
                    and not (journal.exists() or journal.is_symlink() or release.exists() or release.is_symlink())):
                release_owned_lock()
            raise
        else:
            if (journal.exists() or journal.is_symlink() or release.exists() or release.is_symlink()):
                if lease.keep_pending:
                    return
                raise DeployError("agentgateway transaction remains pending; operation lock retained")
            release_owned_lock()


def _load_mcp_transaction_module() -> Any:
    """Load the existing host MCP verifier, including its shared sibling modules."""
    import sys
    directory = RECONCILES_DIR / "mcp-reconcile" / "readonly-mcp"
    path = directory / "reconcile.py"
    if path.is_symlink() or not path.is_file():
        raise DeployError("MCP transaction verifier is unavailable")
    sys.path.insert(0, str(directory))
    try:
        spec = importlib.util.spec_from_file_location("ai_stand_mcp_gateway_transaction", path)
        if spec is None or spec.loader is None:
            raise DeployError("MCP transaction verifier cannot be loaded")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(directory))


def _validate_agentgateway_scope_host(api: DockerEngineAPI, profile: dict[str, Any],
                                      scope: str = "agentgateway-oidc") -> None:
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise DeployError(f"{scope} must run as root on the deployment node")
    info = api.request("GET", "/info")
    node_id = ((info.get("Swarm") or {}).get("NodeID")) if isinstance(info, dict) else None
    if not isinstance(node_id, str) or not node_id:
        raise DeployError(f"{scope} requires a local Swarm manager")
    node = api.request("GET", f"/nodes/{quote(node_id, safe='')}")
    expected = profile["nodes"][profile["deploymentNode"]]["swarmName"].lower()
    actual = ((node.get("Description") or {}).get("Hostname") if isinstance(node, dict) else "")
    local = socket.gethostname().lower()
    if not isinstance(actual, str) or actual.lower() != expected or local not in {expected, expected.split(".", 1)[0]}:
        raise DeployError(f"{scope} must run locally on the profile deployment node")


def _agentgateway_owner_marker_spec(service: dict[str, Any], name: str,
                                    expected_image: str) -> dict[str, Any] | None:
    """Return a copy of the exact Gateway ServiceSpec with its owner marker set."""
    spec = service.get("Spec") if isinstance(service, dict) else None
    if not isinstance(spec, dict) or spec.get("Name") != name:
        raise DeployError("Agentgateway service identity is invalid")
    labels = spec.get("Labels")
    if not isinstance(labels, dict):
        raise DeployError("Agentgateway service labels are invalid")
    stack = name.rsplit("_", 1)[0]
    marker = labels.get("ai-stand.agentgateway")
    if labels.get("com.docker.stack.namespace") != stack or marker not in {None, "true"}:
        raise DeployError("Agentgateway service ownership marker conflicts with the installation")
    task = spec.get("TaskTemplate")
    container = task.get("ContainerSpec") if isinstance(task, dict) else None
    image = container.get("Image") if isinstance(container, dict) else None
    if not isinstance(image, str) or image.split("@", 1)[0] != expected_image:
        raise DeployError("Agentgateway service image differs from the installation profile")
    if marker == "true":
        return None
    updated = json.loads(json.dumps(spec))
    updated.setdefault("Labels", {})["ai-stand.agentgateway"] = "true"
    return updated


def _deploy_agentgateway_owner_scope(args, profile, api):
    """Add only the service-level owner label required by agentgateway-reconcile."""
    if ("agentgateway" not in profile.get("components", [])
            or getattr(args, "fresh_empty_state", False)
            or getattr(args, "preserve_component", [])
            or getattr(args, "skip_reconcile", [])):
        raise DeployError("agentgateway-owner scope accepts only the enabled component without full-deploy filters")
    if (args.context or args.docker != "docker"
            or os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock") != "unix:///var/run/docker.sock"):
        raise DeployError("agentgateway-owner scope requires the local Docker socket")
    source = COMPONENTS_DIR / "agentgateway" / "compose.yaml"
    env = _compose_environment(profile, [source], for_plan=False)
    configured_result = _run([args.docker, "compose", "-f", str(source), "config", "--format", "json"], env)
    try:
        configured = json.loads(configured_result.stdout)
        service_config = configured["services"]["agentgateway"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise DeployError("Agentgateway owner marker Compose configuration is invalid") from error
    replicas = (service_config.get("deploy") or {}).get("replicas", 1)
    if type(replicas) is not int or replicas != 1:
        raise DeployError("Agentgateway owner marker scope requires one Gateway replica")
    component_stack = profile.get("componentStacks", {}).get("agentgateway", profile["stack"])
    if not isinstance(component_stack, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", component_stack):
        raise DeployError("Agentgateway component stack identity is invalid")
    name = f"{component_stack}_agentgateway"
    current = api.inspect_service(name)
    if current is None:
        raise DeployError("Agentgateway service is missing; owner marker stage cannot bootstrap it")
    updated = _agentgateway_owner_marker_spec(current, name, service_config.get("image", ""))
    if updated is not None:
        version = (current.get("Version") or {}).get("Index")
        service_id = current.get("ID")
        if type(version) is not int or version < 1 or not isinstance(service_id, str):
            raise DeployError("Agentgateway service version is invalid")
        backup_root = profile.get("deployment", {}).get("backupRoot")
        if not isinstance(backup_root, str):
            raise DeployError("deployment backup root is missing from the profile")
        snapshot = {name: {"id": service_id, "version": version,
                          "spec": json.loads(json.dumps(current["Spec"]))}}
        backup = _save_service_spec_backup(Path(backup_root), "agentgateway-owner", snapshot)
        print(f"ai-stand deploy: protected Agentgateway ServiceSpec backup saved at {backup}", flush=True)
        try:
            api.update_service_spec(service_id, version, updated)
        except DeployError:
            observed = api.inspect_service(name)
            observed_spec = observed.get("Spec") if isinstance(observed, dict) else None
            if observed_spec != updated:
                raise DeployError("Agentgateway owner marker update failed; current ServiceSpec was preserved") from None
    expected = {name: {"replicas": replicas, "healthcheck": isinstance(service_config.get("healthcheck"), dict),
                       "httpProbe": "agentgateway", "timeoutSeconds": _service_readiness_timeout_seconds(service_config)}}
    _wait_named_services_ready(expected, [args.docker], env, api, profile, "agentgateway", timeout=180)
    verified = api.inspect_service(name)
    if verified is None or _agentgateway_owner_marker_spec(verified, name, service_config.get("image", "")) is not None:
        raise DeployError("Agentgateway owner marker did not converge")
    print("ai-stand deploy: stage=agentgateway-owner status=ready; PostgreSQL and authorizer were untouched",
          flush=True)
    return 0


def _load_portainer_scope_helpers():
    directory = ROOT / "components/portainer"
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
    import prepare_identity
    import prepare_owner_capture
    import uuid_scope
    return prepare_identity, prepare_owner_capture, uuid_scope


def _deploy_portainer_identity_scope(args, profile, api):
    _, _, scope = _load_portainer_scope_helpers()
    stage = args.scope
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise DeployError(f"{stage} must run as root on the deployment node")
    if (args.context or args.docker != "docker" or os.environ.get("DOCKER_CONTEXT")
            or os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock") != "unix:///var/run/docker.sock"):
        raise DeployError(f"{stage} requires the local Docker socket")
    info = api.request("GET", "/info")
    node_id = (info.get("Swarm") or {}).get("NodeID") if isinstance(info, dict) else None
    if not isinstance(node_id, str) or not node_id:
        raise DeployError(f"{stage} requires a local Swarm manager")
    node = api.request("GET", f"/nodes/{quote(node_id, safe='')}")
    expected = profile["nodes"][profile["deploymentNode"]]["swarmName"].lower()
    hostname = (node.get("Description") or {}).get("Hostname", "") if isinstance(node, dict) else ""
    if not isinstance(hostname, str) or hostname.lower() != expected or socket.gethostname().lower() not in {expected, expected.split('.', 1)[0]}:
        raise DeployError(f"{stage} must run locally on the profile deployment node")
    settings = scope.parse_profile(profile)
    try:
        if stage == "portainer-login":
            import login_scope
            status = login_scope.run(profile, recover=args.portainer_login_recover, registration=args.portainer_login_account)
            print(f"ai-stand deploy: stage=portainer-login status={status}", flush=True)
        else:
            scope.run(profile, settings["node"])
    except scope.ScopeError as error:
        raise DeployError(f"{stage}: {error}") from None
    except Exception as error:
        raise DeployError(f"{stage} failed; check protected recovery state") from error
    return 0


def _deploy_portainer_reconcile_scope(args, profile, api):
    """Apply only the Portainer role reconciler after its identity is prepared."""
    _identity, _capture, uuid_scope = _load_portainer_scope_helpers()
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise DeployError("portainer-reconcile must run as root on the deployment node")
    if (args.context or args.docker != "docker"
            or os.environ.get("DOCKER_HOST") != "unix:///var/run/docker.sock"):
        raise DeployError("portainer-reconcile requires the local Docker socket")
    info = api.request("GET", "/info")
    node_id = (info.get("Swarm") or {}).get("NodeID") if isinstance(info, dict) else None
    if not isinstance(node_id, str) or not node_id:
        raise DeployError("portainer-reconcile requires a local Swarm manager")
    node = api.request("GET", f"/nodes/{quote(node_id, safe='')}")
    expected_node = profile["nodes"][profile["deploymentNode"]]["swarmName"].lower()
    actual_node = ((node.get("Description") or {}).get("Hostname") if isinstance(node, dict) else "")
    local_node = socket.gethostname().lower()
    if (not isinstance(actual_node, str) or actual_node.lower() != expected_node
            or local_node not in {expected_node, expected_node.split(".", 1)[0]}):
        raise DeployError("portainer-reconcile must run locally on the profile deployment node")

    path = RECONCILES_DIR / "portainer" / "compose.yaml"
    env = _compose_environment(profile, [path], for_plan=False)
    configured = _run([args.docker, "compose", "-f", str(path), "config", "--format", "json"], env)
    try:
        stage_config = json.loads(configured.stdout)
        services = stage_config["services"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise DeployError("portainer-reconcile Compose configuration is invalid") from error
    if not isinstance(services, dict) or set(services) != {"portainer-reconcile"}:
        raise DeployError("portainer-reconcile Compose must contain exactly its own service")
    expected_image = profile.get("reconcileImages", {}).get("portainer-reconcile")
    if not isinstance(expected_image, str) or services["portainer-reconcile"].get("image") != expected_image:
        raise DeployError("portainer-reconcile image differs from the installation profile")

    storage = profile.get("storage", {}).get("root")
    backup_root = profile.get("deployment", {}).get("backupRoot")
    if not isinstance(storage, str) or not isinstance(backup_root, str):
        raise DeployError("portainer-reconcile backup paths are missing from the profile")
    _prepare_reconcile_identities(args, profile, env, "portainer-reconcile", include_bootstrap=True)
    _prepare_portainer_reconcile_deploy_preflight(args, profile, env)

    names = _service_names(profile["stack"], path, env, args.docker)
    expected_name = f"{profile['stack']}_portainer-reconcile"
    if names != [expected_name]:
        raise DeployError("portainer-reconcile Compose service name is unexpected")
    stage_path, private_stage, stage_config = _prepare_stage_compose(
        stage_config, "portainer-reconcile",
        Path(profile.get("deployment", {}).get("tempRoot") or ROOT / ".tmp"))
    try:
        before = _service_snapshot(api, names)
        spec_backup = _save_service_spec_backup(Path(backup_root), "portainer-reconcile", before)
        print(f"ai-stand deploy: protected Portainer reconcile ServiceSpec backup saved at {spec_backup}", flush=True)
        if not _stage_specs_match(names, before, stage_config, profile["stack"], api):
            command = [args.docker, "stack", "deploy", "--resolve-image", "never", "--with-registry-auth",
                       "--compose-file", str(stage_path), profile["stack"]]
            _run(command, env)
        readiness = _compose_readiness_targets(profile["stack"], stage_path, env, args.docker,
                                               "portainer-reconcile", stage_config, profile=profile)
        _wait_named_services_ready(readiness, [args.docker], env, api, profile,
                                   "portainer-reconcile", timeout=180)
        after = _service_snapshot(api, names)
        if not _stage_specs_match(names, after, stage_config, profile["stack"], api):
            raise DeployError("portainer-reconcile service did not converge to its validated Compose spec")
        print("ai-stand deploy: stage=portainer-reconcile status=ready; only the reconcile service was applied", flush=True)
        return 0
    finally:
        private_stage.cleanup()


def _deploy_reconcile_scope(args, profile, api, files):
    """Apply one selected owner reconciler and leave other profile services untouched."""
    target = getattr(args, "reconcile_name", None)
    if target not in profile.get("reconciles", []) or target not in RECONCILES:
        raise DeployError("reconcile scope requires one enabled reconcile service")
    if target == "portainer-reconcile":
        return _deploy_portainer_reconcile_scope(args, profile, api)
    if (getattr(args, "fresh_empty_state", False) or getattr(args, "preserve_component", [])
            or getattr(args, "skip_reconcile", [])):
        raise DeployError("reconcile scope does not accept full-deploy filtering options")
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise DeployError("reconcile scope must run as root on the deployment node")
    if (args.context or args.docker != "docker"
            or os.environ.get("DOCKER_HOST") != "unix:///var/run/docker.sock"):
        raise DeployError("reconcile scope requires the local Docker socket")
    info = api.request("GET", "/info")
    node_id = (info.get("Swarm") or {}).get("NodeID") if isinstance(info, dict) else None
    if not isinstance(node_id, str) or not node_id:
        raise DeployError("reconcile scope requires a local Swarm manager")
    node = api.request("GET", f"/nodes/{quote(node_id, safe='')}")
    expected_node = profile["nodes"][profile["deploymentNode"]]["swarmName"].lower()
    actual_node = ((node.get("Description") or {}).get("Hostname") if isinstance(node, dict) else "")
    local_node = socket.gethostname().lower()
    if (not isinstance(actual_node, str) or actual_node.lower() != expected_node
            or local_node not in {expected_node, expected_node.split(".", 1)[0]}):
        raise DeployError("reconcile scope must run on the profile deployment node")

    path = _reconcile_directory(target) / "compose.yaml"
    if path not in files:
        raise DeployError("selected reconcile Compose input was not validated")
    env = _compose_environment(profile, [path], for_plan=False)
    configured = _run([args.docker, "compose", "-f", str(path), "config", "--format", "json"], env)
    try:
        stage_config = json.loads(configured.stdout)
        services = stage_config["services"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise DeployError("selected reconcile Compose configuration is invalid") from error
    expected_local_services = set(profile["servicePlacement"][target])
    if (not isinstance(services, dict) or set(services) != expected_local_services):
        raise DeployError("selected reconcile Compose has an unexpected service inventory")
    expected_image = profile.get("reconcileImages", {}).get(target)
    if (not isinstance(expected_image, str)
            or any((services[name] or {}).get("image") != expected_image
                   for name in expected_local_services)):
        raise DeployError("selected reconcile image differs from the installation profile")

    if target == "openwebui-reconcile":
        _run_verified_host_command(
            args, profile, _component_owner(profile, "openwebui"), "python3", "components/openwebui/prepare_host.py",
            [str(DEPLOYMENT_CONFIG), profile["storage"]["root"],
             profile["domains"]["authentik"]], env, "Open WebUI identity preparation")
    # A scoped reconcile deployment must not prepare host credentials owned by
    # the component. The full deployment path still synchronizes Coder's
    # bootstrap secrets before deploying the Coder component.
    if target == "openclaw-reconcile":
        _sync_openclaw_gitea_host_key(args, profile, env)
    _prepare_reconcile_identities(args, profile, env, target,
                                  include_bootstrap=(target == "agentgateway-reconcile"))

    names = _service_names(profile["stack"], path, env, args.docker)
    expected_names = {f"{profile['stack']}_{name}" for name in expected_local_services}
    if set(names) != expected_names or len(names) != len(expected_names):
        raise DeployError("selected reconcile service name is unexpected")
    backup_root = profile.get("deployment", {}).get("backupRoot")
    if not isinstance(backup_root, str):
        raise DeployError("deployment backup root is missing from the profile")
    stage_path, private_stage, stage_config = _prepare_stage_compose(
        stage_config, target, Path(profile.get("deployment", {}).get("tempRoot") or ROOT / ".tmp"))
    try:
        before = _service_snapshot(api, names)
        spec_backup = _save_service_spec_backup(Path(backup_root), target, before)
        print(f"ai-stand deploy: protected {target} ServiceSpec backup saved at {spec_backup}", flush=True)
        if not _stage_specs_match(names, before, stage_config, profile["stack"], api):
            command = [args.docker, "stack", "deploy", "--resolve-image", "never", "--with-registry-auth",
                       "--compose-file", str(stage_path), profile["stack"]]
            _run(command, env)
        readiness = _compose_readiness_targets(profile["stack"], stage_path, env, args.docker,
                                               target, stage_config, profile=profile)
        _wait_named_services_ready(readiness, [args.docker], env, api, profile,
                                   target, timeout=180)
        deadline = time.monotonic() + 420
        while True:
            statuses = {(api.inspect_service(name) or {}).get("UpdateStatus", {}).get("State") for name in names}
            if statuses & {"paused", "rollback_started", "rollback_paused", "rollback_completed"}:
                raise DeployError(f"{target} Swarm rollout paused or rolled back")
            if "updating" not in statuses:
                break
            if time.monotonic() >= deadline:
                raise DeployError(f"{target} Swarm rollout did not finish")
            time.sleep(2)
        after = _service_snapshot(api, names)
        if not _stage_specs_match(names, after, stage_config, profile["stack"], api):
            raise DeployError(f"{target} service did not converge to its validated Compose spec")
        print(f"ai-stand deploy: stage={target} status=ready; only the selected reconcile service was applied",
              flush=True)
        return 0
    finally:
        private_stage.cleanup()


def _validate_agentgateway_authorizer_snapshots(profile: dict[str, Any]) -> None:
    """Require fresh owner-published ACL snapshots before moving the authorizer."""
    try:
        root = Path(profile["storage"]["root"]) / "ai-stand-data/openclaw-tenants/model-access"
        module_path = COMPONENTS_DIR / "agentgateway" / "model-access-authorizer" / "server.py"
        spec = importlib.util.spec_from_file_location("ai_stand_authorizer_scope_check", module_path)
        if spec is None or spec.loader is None:
            raise ValueError
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.SNAPSHOT = root / "permissions.json"
        module.MCP_SNAPSHOT = root / "mcp-permissions.json"
        module.Authorizer._read_permissions()
        module.Authorizer._read_mcp_permissions()
    except (KeyError, OSError, ValueError, TypeError, json.JSONDecodeError, ImportError):
        raise DeployError("Agentgateway owner snapshots are missing, expired, or invalid on the deployment node") from None


def _deploy_agentgateway_authorizer_scope(args, profile, api):
    """Move only the Agentgateway-owned authorizer after its local snapshots are ready."""
    if ("agentgateway" not in profile.get("components", [])
            or getattr(args, "fresh_empty_state", False)
            or getattr(args, "preserve_component", [])
            or getattr(args, "skip_reconcile", [])):
        raise DeployError("agentgateway-authorizer scope accepts only the enabled component without full-deploy filters")
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise DeployError("agentgateway-authorizer scope must run as root on the deployment node")
    if (args.context or args.docker != "docker"
            or os.environ.get("DOCKER_HOST") != "unix:///var/run/docker.sock"):
        raise DeployError("agentgateway-authorizer scope requires the local Docker socket")
    info = api.request("GET", "/info")
    node_id = (info.get("Swarm") or {}).get("NodeID") if isinstance(info, dict) else None
    if not isinstance(node_id, str) or not node_id:
        raise DeployError("agentgateway-authorizer scope requires a local Swarm manager")
    node = api.request("GET", f"/nodes/{quote(node_id, safe='')}")
    expected_node = profile["nodes"][profile["deploymentNode"]]["swarmName"].lower()
    actual_node = ((node.get("Description") or {}).get("Hostname") if isinstance(node, dict) else "")
    local_node = socket.gethostname().lower()
    if (not isinstance(actual_node, str) or actual_node.lower() != expected_node
            or local_node not in {expected_node, expected_node.split(".", 1)[0]}):
        raise DeployError("agentgateway-authorizer scope must run on the profile deployment node")

    _validate_agentgateway_authorizer_snapshots(profile)
    source = COMPONENTS_DIR / "agentgateway" / "compose.yaml"
    env = _compose_environment(profile, [source], for_plan=False)
    stack_files, rendered_temp = _prepare_component_stack_files(
        "agentgateway", source, profile, env, args.docker, api,
        Path(profile.get("deployment", {}).get("tempRoot") or ROOT / ".tmp"))
    if rendered_temp is None:
        raise DeployError("Agentgateway component did not produce scoped Compose files")
    service = "openclaw-model-access-authorizer"
    target_stack = profile.get("componentServiceStacks", {}).get("agentgateway", {}).get(service)
    if not isinstance(target_stack, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", target_stack):
        rendered_temp.cleanup()
        raise DeployError("Agentgateway authorizer stack identity is invalid")
    try:
        paths = stack_files.get(target_stack)
        if not isinstance(paths, list) or len(paths) != 1:
            raise DeployError("Agentgateway authorizer did not render into its own stack")
        try:
            configured = json.loads(paths[0].read_text(encoding="utf-8"))
            services = configured.get("services")
        except (OSError, json.JSONDecodeError, AttributeError) as error:
            raise DeployError("Agentgateway authorizer Compose is unavailable") from error
        if not isinstance(services, dict) or set(services) != {service}:
            raise DeployError("Agentgateway authorizer scope contains another service")
        names = [f"{target_stack}_{service}"]
        if _existing_named_services(names, env, [args.docker]) != set(names):
            raise DeployError("Agentgateway authorizer must already exist; scoped bootstrap is not allowed")
        backup_root = profile.get("deployment", {}).get("backupRoot")
        if not isinstance(backup_root, str):
            raise DeployError("deployment backup root is missing from the profile")
        stage_path, private_stage, stage_config = _prepare_stage_compose(
            configured, "agentgateway-authorizer", Path(profile.get("deployment", {}).get("tempRoot") or ROOT / ".tmp"))
        try:
            before = _service_snapshot(api, names)
            if set(before) != set(names):
                raise DeployError("Agentgateway authorizer ServiceSpec is unavailable")
            spec_backup = _save_service_spec_backup(Path(backup_root), "agentgateway-authorizer", before)
            print(f"ai-stand deploy: protected Agentgateway authorizer ServiceSpec backup saved at {spec_backup}", flush=True)
            if not _stage_specs_match(names, before, stage_config, target_stack, api):
                _run([args.docker, "stack", "deploy", "--resolve-image", "never",
                      "--compose-file", str(stage_path), target_stack], env)
            readiness = _compose_readiness_targets(target_stack, stage_path, env, args.docker,
                                                   "agentgateway", stage_config, profile=profile)
            _wait_named_services_ready(readiness, [args.docker], env, api, profile,
                                       "agentgateway-authorizer", timeout=180)
            after = _service_snapshot(api, names)
            if not _stage_specs_match(names, after, stage_config, target_stack, api):
                raise DeployError("Agentgateway authorizer did not converge to its validated Compose spec")
            print("ai-stand deploy: stage=agentgateway-authorizer status=ready; Gateway and PostgreSQL were untouched",
                  flush=True)
            return 0
        finally:
            private_stage.cleanup()
    finally:
        rendered_temp.cleanup()


def _verify_gateway_template_bytes(raw: bytes) -> None:
    endpoints = [line for line in raw.splitlines() if line.startswith(b"      tokenEndpoint:")]
    if endpoints != [b"      tokenEndpoint: $AGENTGATEWAY_OIDC_TOKEN_ENDPOINT"]:
        raise DeployError("MCP reconcile active Gateway template is outdated; source rollout is required")


def _verify_protected_gateway_template(source_path: Path) -> None:
    try:
        for item in (source_path, *source_path.parents):
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise DeployError("MCP reconcile source is not protected")
        info = source_path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4 * 1024 * 1024:
            raise DeployError("MCP reconcile Gateway template is invalid")
        raw = source_path.read_bytes()
    except OSError as error:
        raise DeployError("MCP reconcile Gateway template is unavailable") from error
    _verify_gateway_template_bytes(raw)


def _verify_immutable_mcp_release(repo: Path) -> None:
    """MCP switches its entire bind, so verify the whole release tree."""
    def fail_walk(error: OSError) -> None:
        raise error
    try:
        for root, directories, files in os.walk(repo, followlinks=False, onerror=fail_walk):
            for item in (Path(root), *(Path(root) / name for name in directories + files)):
                info = item.lstat()
                if (stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                        or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
                    raise DeployError("MCP release contains an unsafe file or directory")
    except OSError as error:
        raise DeployError("MCP release tree is unavailable") from error
    _verify_protected_gateway_template(repo / "components/agentgateway/config.yaml")
    try:
        python_writer = (repo / "reconciles/mcp-reconcile/readonly-mcp/reconcile.py").read_text(encoding="utf-8")
        shell_writer = (repo / "reconciles/mcp-reconcile/reconcile-mcp.sh").read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise DeployError("MCP release journal guards are unavailable") from error
    if ("gateway_transaction = manifest_path.parent / \"gateway-oidc-journal.json\"" not in python_writer
            or 'gateway_journal="$(dirname -- "$READONLY_MCP_MANIFEST")/gateway-oidc-journal.json"' not in shell_writer):
        raise DeployError("MCP release does not include the gateway transaction guards")


def _verify_live_mcp_gateway_template(api: DockerEngineAPI, service_name: str) -> None:
    """Refuse the switch while the active MCP writer still has the old template."""
    service = api.inspect_service(service_name)
    spec = (service or {}).get("Spec") or {}
    container = ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {})
    env = container.get("Env") or []
    mounts = container.get("Mounts") or []
    if not isinstance(env, list) or any(not isinstance(item, str) for item in env) or not isinstance(mounts, list):
        raise DeployError("MCP reconcile source inventory is invalid")
    def one(key: str) -> str:
        matches = [item[len(key) + 1:] for item in env if item.startswith(key + "=")]
        if len(matches) != 1 or not matches[0]:
            raise DeployError("MCP reconcile source configuration is ambiguous")
        return matches[0]
    repo = one("AI_STAND_REPO")
    source = one("AGENTGATEWAY_CONFIG_SOURCE")
    repo_path = PurePosixPath(repo)
    if (not repo_path.is_absolute() or ".." in repo_path.parts or str(repo_path) != repo
            or source != str(repo_path / "components/agentgateway/config.yaml")
            or not any(isinstance(item, dict) and item.get("Type") == "bind" and item.get("Source") == repo
                       and item.get("Target") == repo and item.get("ReadOnly") is True for item in mounts)):
        raise DeployError("MCP reconcile active source mount is unexpected")
    _verify_protected_gateway_template(Path(source))


def _selected_agentgateway_release(profile: dict[str, Any]) -> str:
    source_path = profile.get("deployment", {}).get("sourcePath")
    if not isinstance(source_path, str) or not PurePosixPath(source_path).is_absolute() or ".." in PurePosixPath(source_path).parts:
        raise DeployError("agentgateway-oidc requires an immutable release path")
    try:
        if Path(source_path).resolve(strict=True) != ROOT.resolve(strict=True):
            raise DeployError("agentgateway-oidc must execute from the selected release")
    except OSError as error:
        raise DeployError("agentgateway-oidc selected release is unavailable") from error
    return source_path


def _deploy_agentgateway_oidc_scope(args: argparse.Namespace, profile: dict[str, Any], files: list[Path],
                                    engine_api: DockerEngineAPI, operation_lock: _OperationLockLease) -> int:
    if ("agentgateway" not in profile.get("components", []) or "mcp-reconcile" not in profile.get("reconciles", [])
            or getattr(args, "fresh_empty_state", False) or getattr(args, "preserve_component", [])
            or getattr(args, "skip_reconcile", [])):
        raise DeployError("agentgateway-oidc scope requires Gateway and MCP reconcile without other deployment options")
    _validate_agentgateway_scope_host(engine_api, profile)
    env = _compose_environment(profile, files, for_plan=False)
    storage = Path(profile["storage"]["root"])
    manifest = storage / "readonly-mcp-data" / "reconciler" / "manifest.json"
    config = storage / "agentgateway-data" / "server" / "config.yaml"
    ca = storage / "agentgateway-data" / "server" / "ca-bundle.pem"
    stack = profile["stack"]
    service = engine_api.inspect_service(f"{stack}_mcp-reconcile")
    container = (((service or {}).get("Spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}
    values = container.get("Env") or []
    mounts = container.get("Mounts") or []
    if (not isinstance(values, list) or [v for v in values if isinstance(v, str) and v.startswith("READONLY_MCP_MANIFEST=")]
            != [f"READONLY_MCP_MANIFEST={manifest}"] or not isinstance(mounts, list)
            or not any(isinstance(item, dict) and item.get("Type") == "bind" and item.get("Source") == "/run/lock"
                       and item.get("Target") == "/run/lock" for item in mounts)):
        raise DeployError("MCP reconcile manifest or shared host lock mount is unexpected")
    from components.agentgateway import config_transaction, transaction_adapter
    mcp = _load_mcp_transaction_module()
    source_path = _selected_agentgateway_release(profile)
    expected_image = env.get("MCP_RECONCILE_IMAGE", "")
    pending_journal = getattr(operation_lock, "pending_journal", None)
    try:
        probe_image = (transaction_adapter.protected_recovery_image_id(engine_api, pending_journal, expected_image)
                       if pending_journal is not None else
                       transaction_adapter.existing_reconcile_image_id(engine_api, stack, expected_image))
    except transaction_adapter.ProbeError as error:
        raise DeployError("agentgateway-oidc protected MCP probe image is unavailable") from error
    kinds = {component.removesuffix("-mcp") for component in profile["components"] if component in MCP_COMPONENTS}
    live = transaction_adapter.LiveAdapters(engine_api, mcp, stack, env.get("AGENTGATEWAY_IMAGE", ""), probe_image,
        lambda: transaction_adapter.protected_reconcile_snapshot(manifest, mcp, kinds), kinds, str(config), str(ca))
    writer = transaction_adapter.McpWriter(engine_api, stack, expected_image, probe_image, source_path, str(config),
                                            lambda: _verify_live_mcp_gateway_template(engine_api, f"{stack}_mcp-reconcile"))
    def preflight(host: str) -> None:
        if transaction_adapter.existing_reconcile_image_id(engine_api, stack, expected_image) != probe_image:
            raise DeployError("MCP reconcile probe image changed during gateway preparation")
        _verify_immutable_mcp_release(Path(source_path))
        live.preflight(host)
    try:
        phase = getattr(args, "gateway_phase", "prepare")
        if phase == "prepare":
            result = config_transaction.apply(engine_api, config=config, state_dir=manifest.parent,
                service_name=f"{stack}_agentgateway", authentik_host=profile["domains"]["authentik"],
                task=live.task, wait=live.wait, probe=live.probe, preflight=preflight, writer=writer,
                operation_lock=operation_lock.metadata(), phase="prepare")
            if result == "prepared":
                operation_lock.preserve_pending()
        else:
            result = config_transaction.finish(engine_api, action=phase, config=config, state_dir=manifest.parent,
                service_name=f"{stack}_agentgateway", task=live.task, wait=live.wait, probe=live.probe,
                writer=writer, operation_lock=operation_lock.metadata(),
                sso_proof=lambda value, task: config_transaction.verify_sso_receipt(
                    manifest.parent / "gateway-oidc-sso-receipt.json", value, task))
    except Exception as error:
        # The journal itself fences MCP if automatic recovery was incomplete.
        # Preserve the Docker-wide lease too; explicit recovery is required.
        if ((manifest.parent / "gateway-oidc-journal.json").exists()
                or (manifest.parent / "gateway-oidc-release.json").exists()
                or isinstance(error, config_transaction.GatewayFinalizationError)):
            operation_lock.preserve_pending()
        raise DeployError("agentgateway-oidc transaction failed; check protected journal and service state") from error
    print(f"ai-stand deploy: stage=agentgateway-oidc status={result}; MCP routes and providers preserved", flush=True)
    return 0


def apply_scope(args: argparse.Namespace) -> int:
    profile, files, _ = build_plan(args.profile, docker=args.docker)
    if args.scope == "agentgateway-oidc":
        raise DeployError("legacy Agentgateway OIDC recovery must use the original immutable release")
    if getattr(args, "scope", "full") == "component":
        component = getattr(args, "component_name", None)
        if component not in profile.get("components", []):
            raise DeployError("component scope requires one enabled component")
        if args.preserve_component or args.skip_reconcile or args.fresh_empty_state:
            raise DeployError("component scope cannot be combined with preserve, skip, or empty-state options")
        path = COMPONENTS_DIR / component / "compose.yaml"
        if path not in files:
            raise DeployError("component Compose input was not validated")
        files = [path]
    elif getattr(args, "component_name", None) is not None:
        raise DeployError("--component-name requires --scope component")
    api = _docker_engine_api(args)
    if getattr(args, "scope", "full") in {"llama-cpp-release", "llama-cpp-runtime-upgrade"}:
        model_scope = args.scope
        if (args.context or os.environ.get("DOCKER_CONTEXT") or args.docker != "docker"
                or os.environ.get("DOCKER_HOST") != "unix:///var/run/docker.sock"):
            raise DeployError("llama-cpp-release requires the local Docker socket and default docker CLI")
        if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise DeployError("llama-cpp-release must run as root on the deployment node")
        info = api.request("GET", "/info")
        node_id = (info.get("Swarm") or {}).get("NodeID") if isinstance(info, dict) else None
        if not isinstance(node_id, str) or not node_id:
            raise DeployError("llama-cpp-release requires a local Swarm manager")
        node = api.request("GET", f"/nodes/{quote(node_id, safe='')}")
        expected = profile["nodes"][_component_owner(profile, "llama-cpp")]["swarmName"].lower()
        actual = (node.get("Description") or {}).get("Hostname") if isinstance(node, dict) else None
        if not isinstance(actual, str) or actual.lower() != expected or socket.gethostname().lower() not in {expected, expected.split(".", 1)[0]}:
            raise DeployError("llama-cpp-release must run locally on the profile deployment node")
        sys.dont_write_bytecode = True
        directory = ROOT / "reconciles/llama-cpp"
        catalog = directory / "model-catalog"
        for path in (directory, catalog):
            if str(path) not in sys.path:
                sys.path.insert(0, str(path))
        from types import SimpleNamespace
        lock_helpers = SimpleNamespace(OPERATION_LOCK_CONFIG=OPERATION_LOCK_CONFIG,
            _inspect_optional_config=_inspect_optional_config, _acquire_operation_lock=_acquire_operation_lock,
            _validate_operation_lock_config=_validate_operation_lock_config, _release_operation_lock=_release_operation_lock)
        try:
            if model_scope == "llama-cpp-runtime-upgrade":
                if "llama-cpp" not in profile["components"] or "llama-cpp-reconcile" not in profile["reconciles"]:
                    raise DeployError("llama-cpp-runtime-upgrade requires the enabled component and reconcile")
                import runtime_upgrade_scope
                result = runtime_upgrade_scope.apply(api, lock_helpers, profile, ROOT)
            else:
                import release_scope
                result = release_scope.apply(api, lock_helpers, profile, ROOT, ssh=args.ssh)
        except Exception as error:
            raise DeployError(f"{model_scope} failed; protected model state requires inspection") from error
        print(f"ai-stand deploy: stage={model_scope} status={result}; native models verified", flush=True)
        return 0
    if getattr(args, "scope", "full") in {"agentgateway-oidc", "agentgateway-owner"}:
        _validate_agentgateway_scope_host(api, profile, getattr(args, "scope", "agentgateway-oidc"))
        selected_lock = (_agentgateway_operation_lock(api, profile)
                         if getattr(args, "scope", "full") == "agentgateway-oidc"
                         else _operation_lock(api, "deploy"))
    else:
        selected_lock = _operation_lock(api, "deploy")
    with selected_lock as operation_lock:
        if args.scope == "full":
            raise DeployError("full publication must be orchestrated by Ansible")
        return _command_deploy_locked(args, profile, files, api, operation_lock)


def _enabled_mcp_kinds(profile: dict[str, Any]) -> tuple[str, ...]:
    return tuple(name.removesuffix("-mcp") for name in COMPONENT_ORDER
                 if name in MCP_COMPONENTS and name in profile["components"])


def _stop_mcp_writer(api: DockerEngineAPI, name: str, snapshot: dict[str, Any]) -> None:
    current = _service_snapshot(api, [name]).get(name)
    if current is None or current["id"] != snapshot["id"] or current["spec"] != snapshot["spec"]:
        raise DeployError(f"MCP writer changed before stop: {name}")
    spec = json.loads(json.dumps(current["spec"]))
    if (spec.get("Labels", {}).get("ai-stand.reconcile") != name.split("_", 1)[1]
            or type(spec.get("Mode", {}).get("Replicated", {}).get("Replicas")) is not int):
        raise DeployError(f"MCP writer has an unexpected owner or mode: {name}")
    if spec["Mode"]["Replicated"]["Replicas"]:
        spec["Mode"]["Replicated"]["Replicas"] = 0
        api.update_service_spec(current["id"], current["version"], spec)
    filters = quote(json.dumps({"service": [current["id"]]}), safe="")
    deadline = time.monotonic() + 120
    terminal = {"complete", "shutdown", "failed", "rejected", "remove", "orphaned"}
    while time.monotonic() < deadline:
        tasks = api.request("GET", f"/tasks?filters={filters}")
        if isinstance(tasks, list) and all(task.get("Status", {}).get("State") in terminal for task in tasks):
            return
        time.sleep(2)
    raise DeployError(f"MCP writer did not stop: {name}")


@contextmanager
def _mcp_ownership_transition(profile: dict[str, Any], api: DockerEngineAPI,
                              operation_lock: _OperationLockLease):
    import fcntl
    from reconciles._shared.mcp.state import (activate_split, archive_owners, deactivate_split, finalize_split,
                                              protected_dir, read_private, seed_legacy, split_record, write_private)

    kinds = _enabled_mcp_kinds(profile)
    if not kinds:
        yield False
        return
    root = Path(profile["storage"]["root"]) / "readonly-mcp-data"
    record = split_record(root)
    if record is not None:
        if not record["complete"] or set(record["kinds"]) != set(kinds):
            raise DeployError("MCP ownership transition is incomplete or the published profile selection differs")
        yield False
        return
    legacy = f"{profile['stack']}_mcp-reconcile"
    owner_names = [f"{profile['stack']}_{kind}-mcp-reconcile" for kind in kinds]
    backend_names = [f"{profile['stack']}_{kind}-readonly-mcp" for kind in kinds]
    before = _service_snapshot(api, [legacy, *owner_names, *backend_names])
    rollback_receipt = root / "reconciler" / "owner-rollback.json"

    def stopped_owners(snapshots):
        owners = {}
        for name, item in snapshots.items():
            spec = item["spec"]
            if (spec.get("Labels", {}).get("ai-stand.reconcile") != name.split("_", 1)[1]
                    or spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 0):
                raise DeployError(f"unexpected stopped MCP writer: {name}")
            owners[name] = {"id": item["id"], "spec": spec}
        return owners

    remaining = {name: before[name] for name in owner_names if name in before}
    if legacy not in before and before:
        raise DeployError("MCP ownership cannot be attributed to a complete legacy or fresh installation")
    if remaining:
        try:
            previous = read_private(rollback_receipt)
        except (OSError, ValueError):
            raise DeployError("stopped MCP owners have no verified rollback receipt") from None
        if previous != {"version": 1, "stoppedOwners": stopped_owners(remaining)}:
            raise DeployError("stopped MCP owners differ from the verified rollback receipt")
    backup_root = Path(profile["deployment"]["backupRoot"])
    backup = _save_service_spec_backup(backup_root, "mcp-owner-transition", before)
    if read_private(backup).get("services") != before:
        raise DeployError("MCP transition ServiceSpec backup verification failed")
    print(f"ai-stand deploy: MCP transition ServiceSpec backup {backup}", flush=True)
    legacy_path = root / "reconciler" / "manifest.json"
    started = False
    try:
        if legacy in before:
            fd = os.open("/run/lock/ai-stand-readonly-mcp.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "rb") as lock:
                info = os.fstat(lock.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                    raise DeployError("legacy MCP writer lock is unsafe")
                fcntl.flock(lock, fcntl.LOCK_EX)
                manifest = read_private(legacy_path)
                manifest_backup = backup.with_name(backup.stem + "-registry.json")
                _write_private_json(manifest_backup, manifest)
                if read_private(manifest_backup) != manifest:
                    raise DeployError("legacy MCP registry backup verification failed")
                started = True
                seed_legacy(root, kinds)
                _stop_mcp_writer(api, legacy, before[legacy])
                activate_split(root, kinds, source="seeded")
        else:
            if legacy_path.exists() or legacy_path.is_symlink():
                raise DeployError("legacy MCP data exists without its writer; transition requires recovery")
            protected_dir(root / "reconciler", create=True)
            started = True
            activate_split(root, kinds, source="fresh")
        yield legacy not in before
        finalize_split(root, kinds)
    except (Exception, KeyboardInterrupt) as error:
        if not started:
            raise
        was_pending = operation_lock.keep_pending
        operation_lock.preserve_pending()
        current = _service_snapshot(api, owner_names)
        for name, snapshot in current.items():
            _stop_mcp_writer(api, name, snapshot)
        current_backends = _service_snapshot(api, backend_names)
        previous_backends = {name: before[name] for name in backend_names if name in before}
        if previous_backends.keys() - current_backends.keys():
            raise DeployError("MCP rollback cannot see all original backends; saved ServiceSpec is required")
        _restore_service_specs(api, previous_backends, current_backends)
        deactivate_split(root)
        archived_path = archive_owners(root, backup_root)
        if archived_path is not None:
            print(f"ai-stand deploy: interrupted MCP owner state preserved at {archived_path}", flush=True)
        if legacy in before:
            _restore_service_specs(api, {legacy: before[legacy]}, _service_snapshot(api, [legacy]))
        write_private(rollback_receipt, {"version": 1, "stoppedOwners": stopped_owners(
            _service_snapshot(api, owner_names))})
        operation_lock.keep_pending = was_pending
        if isinstance(error, KeyboardInterrupt):
            raise DeployError("MCP transition interrupted and rolled back") from None
        raise


def _run_installation_check(profile: dict[str, Any], selection: str, name: str) -> None:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", AI_STAND_SSO_READ_SECRETS_LOCAL="1",
               AI_STAND_CHECK_LOCAL_HOST=profile["nodes"][profile["deploymentNode"]]["hostname"])
    command = [sys.executable, str(ROOT / "checks/run.py"), "--installation", profile["installation"],
               selection, name]
    deadline = time.monotonic() + (1450 if selection == "--reconcile" else 0)
    while True:
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=650)
        lines = [line for line in result.stdout.splitlines() if line.startswith(("PASS ", "FAIL ", "SKIP "))]
        if result.returncode == 0 and lines and not any(line.startswith("FAIL ") for line in lines):
            print("\n".join(lines), flush=True)
            return
        pending = selection == "--reconcile" and (
            any("latest_sync_not_completed" in line for line in lines)
            or (time.monotonic() < deadline - 1210 and len(lines) == 1 and lines[0].endswith(" service_ready"))
            or (name in MCP_RECONCILES and any(line.endswith(" agentgateway_ack") for line in lines
                                               if line.startswith("FAIL "))))
        if not pending or time.monotonic() >= deadline:
            if lines:
                print("\n".join(lines), flush=True)
            raise DeployError(f"installation check failed for {name}")
        time.sleep(20)


def _publish_nginx_runtime_image(args: argparse.Namespace, profile: dict[str, Any],
                                 api: DockerEngineAPI, env: dict[str, str]) -> None:
    """Pin the Nginx image in its global service without replacing live routes or networks."""
    service = profile["ingressRollout"]["service"]
    before = _service_snapshot(api, [service])
    if service not in before:
        return
    snapshot = before[service]
    spec = snapshot["spec"]
    container = spec["TaskTemplate"]["ContainerSpec"]
    image = profile["composeEnvironment"]["NGINX_SWARM_IMAGE"]
    if container["Image"].split("@", 1)[0] == image:
        return
    stack = profile["componentStacks"]["nginx"]
    if "Global" not in spec.get("Mode", {}) or spec.get("Labels", {}).get("com.docker.stack.namespace") != stack:
        raise DeployError("unexpected global Nginx service identity")
    result = _run([args.docker, "image", "inspect", "--format", "{{.Id}}", image], env)
    image_id = result.stdout.strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise DeployError("Nginx target image has no immutable ID")
    for node in profile["nodes"]:
        _run_verified_host_command(args, profile, node, "python3", "tools/verify_image.py",
                                   [image, image_id], env, "Nginx image identity")
    backup_path = _save_service_spec_backup(Path(profile["deployment"]["backupRoot"]), "nginx-runtime-image", before)
    print(f"ai-stand deploy: protected Nginx ServiceSpec backup {backup_path}", flush=True)
    updated_spec = json.loads(json.dumps(spec))
    updated_spec["TaskTemplate"]["ContainerSpec"]["Image"] = image
    required = _global_service_target_nodes(api, profile, spec)
    if not required:
        raise DeployError("no ready Nginx ingress nodes")
    api.update_service_spec(snapshot["id"], snapshot["version"], updated_spec)
    try:
        filters = quote(json.dumps({"service": [snapshot["id"]], "desired-state": ["running"]}), safe="")
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            live = api.inspect_service(service)
            if live is None or live.get("ID") != snapshot["id"] or live.get("Spec") != updated_spec:
                raise DeployError("Nginx image update changed the expected service")
            status = (live.get("UpdateStatus") or {}).get("State")
            if status in {"paused", "rollback_started", "rollback_paused", "rollback_completed"}:
                raise DeployError("Nginx runtime image rollout did not converge")
            tasks = api.request("GET", f"/tasks?filters={filters}")
            running = {row.get("NodeID") for row in tasks if row.get("Status", {}).get("State") == "running"
                       and row.get("Spec", {}).get("ContainerSpec", {}).get("Image") == image}
            if status == "completed" and running == required:
                print("ai-stand deploy: Nginx runtime image ready on all ingress nodes", flush=True)
                return
            time.sleep(2)
        raise DeployError("Nginx runtime image activation timed out")
    except Exception:
        _restore_service_specs(api, before, {service: {**snapshot, "spec": updated_spec}})
        raise


def _verify_runtime_source(profile: dict[str, Any]) -> None:
    runtime = Path(profile["deployment"]["sourcePath"])
    if runtime == ROOT:
        for path in (runtime, *runtime.parents, *runtime.rglob("*")):
            info = path.lstat()
            if (info.st_uid != 0 or info.st_mode & 0o022
                    or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
                raise DeployError("release source is not root protected")
        return
    if runtime.name != ROOT.name or runtime.parent.parent != ROOT.parent.parent:
        raise DeployError("runtime source must be in the same immutable release directory")

    # Coder's Dockerfile is consumed only when building the image. Its runtime
    # inputs are the checked Compose, helper scripts and prebuilt image.
    publisher_files = {Path("runtime/swarm.py"), Path("README.md"), Path("components/coder/docker/Dockerfile")}

    def immutable_sources(root: Path) -> dict[Path, str]:
        if not root.is_dir() or root.resolve() != root:
            raise DeployError("release source path is unavailable or uses symlinks")
        files = {}
        for path in (root, root.parent, *root.rglob("*")):
            info = path.lstat()
            if (info.st_uid != 0 or info.st_mode & 0o022
                    or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
                raise DeployError("release source is not root protected")
            if stat.S_ISREG(info.st_mode):
                relative = path.relative_to(root)
                cached = re.fullmatch(r"([\w-]+)\.cpython-\d+(?:\.opt-[12])?\.pyc", path.name)
                if (path.parent.name == "__pycache__" and cached is not None
                        and (path.parent.parent / f"{cached[1]}.py").is_file()):
                    continue
                if relative not in publisher_files and relative.parts[0] != "checks":
                    files[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
        return files

    if immutable_sources(ROOT) != immutable_sources(runtime):
        raise DeployError("publisher and runtime releases differ in runtime source files")


def _deploy_mcp_component(args: argparse.Namespace, profile: dict[str, Any], api: DockerEngineAPI,
                          compose: Path) -> int:
    """Apply one MCP backend under the same lock as its owner job."""
    from components.mcp_overlays import overlay
    from reconciles._shared.mcp.owner import instance_backend_names, owner_lock, prepare, prepare_instance_backends
    from reconciles._shared.mcp.state import OwnerStateError, split_active

    if os.geteuid() != 0:
        raise DeployError("MCP component publication requires root on the installation release host")
    _verify_runtime_source(profile)
    host = profile["nodes"][profile["deploymentNode"]]["swarmName"]
    if socket.gethostname().lower().split(".")[0] != host.lower().split(".")[0]:
        raise DeployError("MCP component publication requires the installation manager")
    component = args.component_name
    kind = component.removesuffix("-mcp")
    state = Path(profile["storage"]["root"]) / "readonly-mcp-data"
    env = _compose_environment(profile, [compose], for_plan=False)
    cli = [args.docker] + (["--context", args.context] if args.context else [])
    _check_swarm_nodes(profile, cli, env)
    _require_component_dependencies_ready(component, profile, cli, env, api, args.docker)
    if not split_active(state, _enabled_mcp_kinds(profile)):
        raise DeployError("MCP ownership must be activated by the ordered profile deployment")
    instance_names = instance_backend_names(profile, kind)
    if instance_names is not None:
        expected = getattr(args, "expected_mcp_names", None)
        prepare_instance_backends(profile, kind, expected_names=instance_names if expected is None else expected)
        print(f"ai-stand deploy: stage={component} instance backends ready", flush=True)
        return 0
    if component in profile.get("localMcpImages", {}):
        raise DeployError("migrate the Authentik MCP catalog before applying the pinned local image")
    with owner_lock(kind):
        try:
            manifest = prepare(profile, kind)
            mounts = overlay(manifest, kind, str(state))
            registry = manifest["services"][kind]
        except (OSError, OwnerStateError, ValueError, KeyError, SystemExit) as error:
            raise DeployError(f"MCP component registry preparation failed for {component}") from error
        env.update({
            "MCP_OIDC_AUTHORITY": env["AUTHENTIK_URL"] + "/application/o/agentgateway-mcp/",
            "MCP_OIDC_AUDIENCE": "agentgateway-mcp",
            "MCP_OIDC_JWKS_SECRET": manifest["oidcJwksSecret"],
            kind.upper() + "_MCP_REGISTRY_SECRET": registry["registrySecret"],
            kind.upper() + "_MCP_INTERNAL_TOKEN_SECRET": registry["internalTokenSecret"],
        })
        local_name = kind + "-readonly-mcp"
        stack = profile["stack"]
        names = [f"{stack}_{local_name}"]
        with tempfile.TemporaryDirectory(prefix="mcp-component-", dir=profile["deployment"].get("tempRoot")) as temporary:
            files = ["-f", str(compose)]
            if mounts != "services: {}\n":
                attachments = Path(temporary) / "attachments.yaml"
                attachments.write_text(mounts, encoding="utf-8")
                files.extend(["-f", str(attachments)])
            config = json.loads(_run([*cli, "compose", *files, "config", "--format", "json"], env).stdout)
            if set(config.get("services", {})) != {local_name}:
                raise DeployError("MCP component render changed another service")
            snapshot = _service_snapshot(api, names)
            unchanged = _stage_specs_match(names, snapshot, config, stack, api)
            if not unchanged:
                _save_service_spec_backup(Path(profile["deployment"]["backupRoot"]), component, snapshot)
                stack_files = ["--compose-file" if value == "-f" else value for value in files]
                _run([*cli, "stack", "deploy", "--resolve-image", "never", "--with-registry-auth", *stack_files, stack], env)
            readiness = _compose_readiness_targets(stack, compose, env, args.docker, component, config, profile=profile)
            _wait_named_services_ready(readiness, cli, env, api, profile, component, timeout=300,
                                       allow_existing_update=unchanged)
        print(f"ai-stand deploy: stage={component} {'unchanged' if unchanged else 'applied'} and ready", flush=True)
        return 0


def _command_deploy_locked(args: argparse.Namespace, profile: dict[str, Any],
                           files: list[Path], engine_api: DockerEngineAPI,
                           operation_lock: _OperationLockLease) -> int:
    if args.scope == "component" and args.component_name in DYNAMIC_COMPONENTS:
        return _deploy_mcp_component(args, profile, engine_api, files[0])
    if args.scope in ("portainer-uuid", "portainer-login"):
        if args.scope == "portainer-login" and (
                "portainer" not in profile["components"] or "portainer-reconcile" not in profile["reconciles"]
                or args.preserve_component or args.skip_reconcile or args.fresh_empty_state):
            raise DeployError("portainer-login scope requires the enabled Portainer and reconcile")
        return _deploy_portainer_identity_scope(args, profile, engine_api)
    if getattr(args, "scope", "full") == "portainer-reconcile":
        return _deploy_portainer_reconcile_scope(args, profile, engine_api)
    if getattr(args, "scope", "full") == "reconcile":
        target = getattr(args, "reconcile_name", None)
        if target not in profile.get("reconciles", []):
            raise DeployError("reconcile scope requires one enabled reconcile service")
        return _deploy_reconcile_scope(args, profile, engine_api,
                                       [_reconcile_directory(target) / "compose.yaml"])
    if getattr(args, "scope", "full") == "agentgateway-authorizer":
        return _deploy_agentgateway_authorizer_scope(args, profile, engine_api)
    if getattr(args, "scope", "full") == "agentgateway-owner":
        return _deploy_agentgateway_owner_scope(args, profile, engine_api)
    if getattr(args, "scope", "full") == "llama-cpp-seed":
        return _deploy_llama_cpp_seed_scope(args, profile, files, engine_api, operation_lock)
    if getattr(args, "scope", "full") == "agentgateway-oidc":
        return _deploy_agentgateway_oidc_scope(args, profile, files, engine_api, operation_lock)
    component_scope = getattr(args, "scope", "full") == "component"
    component_scope_name = getattr(args, "component_name", None) if component_scope else None
    run_ingress_rollout = not component_scope or component_scope_name == "nginx"
    if args.context:
        context = _run([args.docker, "context", "inspect", args.context, "--format", "{{.Name}}"], os.environ.copy())
        if context.stdout.strip() != args.context:
            raise DeployError("selected Docker context did not match the requested name")
    elif not os.environ.get("DOCKER_HOST") and os.environ.get("DOCKER_CONTEXT") is None:
        raise DeployError("deploy requires --context or an explicit DOCKER_HOST/DOCKER_CONTEXT")
    env = _compose_environment(profile, files, for_plan=False)
    if args.context:
        env["DOCKER_CONTEXT"] = args.context
        env.pop("DOCKER_HOST", None)
    docker_command = [args.docker]
    if args.context:
        docker_command += ["--context", args.context]
    preserved_components = _deployment_preserved_components(args, profile)
    skipped_reconciles = _deployment_skipped_reconciles(args, profile)
    verify_models = (not component_scope or component_scope_name == "llama-cpp")
    if "llama-cpp" in profile.get("components", []) and verify_models:
        if getattr(args, "fresh_empty_state", False):
            if getattr(args, "scope", "full") != "full":
                raise DeployError("--fresh-empty-state can only be used with a full deployment")
            _verify_fresh_empty_model_state(args, profile, env, docker_command)
            print("ai-stand deploy: model runtime remains empty until llama-cpp-reconcile verifies selected artifacts, pinned images, node placement and GPU readiness")
        else:
            _verify_authoritative_model_state(args, profile, env)
    plan_env = _compose_environment(profile, files, for_plan=True)
    # MCP Compose files are inputs to the owner-aware reconciler. Applying
    # them here would bypass its Secret and route ordering.
    deployment_files = []
    for path in _filter_preserved_component_files(files, preserved_components):
        if path.parent.parent != COMPONENTS_DIR or path.parent.name in DYNAMIC_COMPONENTS:
            continue
        if path.parent.name in {"nginx", "llama-cpp"}:
            # Swarm Nginx has dynamically attached per-user networks and
            # model services have a protected runtime identity. A generic
            # profile rollout must not replace either live specification.
            expected = set(_component_service_names(profile, path.parent.name, path, plan_env, args.docker))
            existing = _existing_named_services(sorted(expected), plan_env, docker_command)
            if existing and existing != expected:
                raise DeployError(f"refusing partial bootstrap of protected component {path.parent.name}")
            if existing == expected:
                continue
            if path.parent.name == "llama-cpp":
                # Structural publication installs llama-cpp-reconcile and the
                # shared ai-models-backend overlay through its other consumers.
                # Only the model workflow may create an inference runtime, after
            # validating Authentik attributes, artifacts, image identity,
                # node capacity, and state. Do not bootstrap an empty template.
                continue
        deployment_files.append(path)
    # A component-scoped publication must leave every reconciler untouched.
    # Reconciles have their own explicit scope and are published only after
    # their owning component has been checked.
    if not component_scope:
        deployment_files.extend(path for path in files
                                if path.parent.parent == RECONCILES_DIR
                                and (path.parent.name if path.parent.name == "mcp-reconcile" else path.parent.name + "-reconcile") not in skipped_reconciles)
    missing_inputs = _required_compose_inputs(deployment_files, env)
    if missing_inputs:
        raise DeployError("deploy inputs are missing from profile/environment: " + ", ".join(missing_inputs))
    _validate_git_key_reconcile_colocation(profile, deployment_files, env, args.docker)
    _guard_mcp_backend_retirement(profile)
    mcp_disabled_kinds = _mcp_disabled_kinds(profile)
    mcp_receipt_nonce = secrets.token_hex(32) if mcp_disabled_kinds else ""
    if run_ingress_rollout:
        _check_ingress_paths(profile["ingressRollout"])
    # The cold Coder upgrade runs against the local Swarm manager on the
    # storage owner. Other component scopes retain the profile manager.
    _check_swarm_nodes(profile, docker_command, env,
                       local_component="coder" if component_scope_name == "coder" and not args.context else None)
    if component_scope_name == "nginx" or any(path.parent == COMPONENTS_DIR / "nginx" for path in deployment_files):
        _verify_nginx_certificates(args, profile, env)
        print("ai-stand deploy: trusted Nginx TLS verified on every profile node", flush=True)
    if component_scope_name == "nginx":
        _publish_nginx_runtime_image(args, profile, engine_api, env)
    # Apply one component fragment at a time. This keeps each successful
    # stack update inspectable and rollbackable without --prune.
    deployment_stages: list[tuple[str, str, Path, list[str], dict[str, Any]]] = []
    split_compose_dirs: list[tempfile.TemporaryDirectory[str]] = []
    stage_temp_root = (Path(profile["deployment"]["tempRoot"])
                       if profile.get("deployment", {}).get("tempRoot") else ROOT / ".tmp")
    stage_number = 0
    try:
        component_paths = {path.parent.name: path for path in deployment_files
                           if path.parent.parent == COMPONENTS_DIR}
        pending = set(component_paths)
        component_order: list[str] = []
        while pending - {"nginx"}:
            ready = sorted(name for name in pending - {"nginx"}
                           if (DEPENDENCIES[name] & pending) <= {"nginx"})
            if not ready:
                raise DeployError("component dependency graph cannot be ordered")
            component_order.extend(ready)
            pending.difference_update(ready)
        if "nginx" in pending:
            component_order.append("nginx")
        for component in component_order:
            path = component_paths[component]
            if (component == "openclaw" and _skip_stopped_legacy_openclaw_stage(
                    profile, path, env, args.docker, engine_api)):
                print("ai-stand deploy: retired OpenClaw shared services remain stopped or absent", flush=True)
                continue
            component_temp_root = (Path(profile["deployment"]["tempRoot"])
                                   if profile.get("deployment", {}).get("tempRoot") else None)
            if getattr(args, "fresh_empty_state", False):
                prepared, temporary = _prepare_component_stack_files(
                    component, path, profile, env, args.docker, engine_api, component_temp_root,
                    fresh_empty_state=True)
            else:
                prepared, temporary = _prepare_component_stack_files(
                    component, path, profile, env, args.docker, engine_api, component_temp_root)
            if temporary is not None:
                split_compose_dirs.append(temporary)
            for stack, paths in prepared.items():
                for stage_path in paths:
                    result = _run([args.docker, "compose", "-f", str(stage_path), "config", "--format", "json"], env)
                    try:
                        stage_config = json.loads(result.stdout)
                        local_names = list(stage_config["services"])
                    except (json.JSONDecodeError, KeyError, TypeError) as error:
                        raise DeployError(f"invalid deployment stage for {component}") from error
                    stage_number += 1
                    apply_path, private_stage, stage_config = _prepare_stage_compose(
                        stage_config, f"{component}-{stack}-{stage_number}", stage_temp_root)
                    split_compose_dirs.append(private_stage)
                    deployment_stages.append((component, stack, apply_path,
                                              [f"{stack}_{name}" for name in local_names], stage_config))
        for path in deployment_files:
            if path.parent.parent != RECONCILES_DIR:
                continue
            result = _run([args.docker, "compose", "-f", str(path), "config", "--format", "json"], env)
            try:
                stage_config = json.loads(result.stdout)
                local_names = list(stage_config["services"])
            except (json.JSONDecodeError, KeyError, TypeError) as error:
                raise DeployError(f"invalid deployment stage for {path.parent.name}") from error
            if path.parent.name == "mcp-reconcile" and mcp_receipt_nonce:
                service_config = stage_config["services"].get("mcp-reconcile")
                if not isinstance(service_config, dict):
                    raise DeployError("MCP reconcile stage does not contain its writer service")
                service_environment = service_config.setdefault("environment", {})
                if not isinstance(service_environment, dict):
                    raise DeployError("MCP reconcile environment has an unsupported shape")
                service_environment["AI_STAND_DEPLOY_RECEIPT_NONCE"] = mcp_receipt_nonce
            stage_number += 1
            apply_path, private_stage, stage_config = _prepare_stage_compose(
                stage_config, f"{path.parent.name}-{profile['stack']}-{stage_number}", stage_temp_root)
            split_compose_dirs.append(private_stage)
            stage = path.parent.name if path.parent.name == "mcp-reconcile" else path.parent.name + "-reconcile"
            deployment_stages.append((stage, profile["stack"], apply_path,
                                      [f"{profile['stack']}_{name}" for name in local_names], stage_config))
    except Exception:
        for temporary in split_compose_dirs:
            temporary.cleanup()
        raise
    command = docker_command
    legacy_replicas: dict[str, dict[str, Any]] = {}
    backup_path: str | None = None
    cutover_started = False
    original_specs: dict[str, dict[str, Any]] = {}
    applied_specs: dict[str, dict[str, Any]] = {}
    global_agent_restore_nodes: dict[str, set[str]] = {}
    created_specs: dict[str, dict[str, Any]] = {}
    mcp_retirement_receipt: dict[str, Any] | None = None
    mcp_stage_before_specs: dict[str, dict[str, Any]] = {}
    mcp_stage_started = False
    stage_attribution_pending = False
    ingress_rollback_command: list[str] | None = None
    ingress_rollout_completed = False
    reconcile_identity_bootstrap_prepared = False
    agentgateway_stage_guard = None
    host_secrets_prepared = False
    current_stage = "preflight"
    try:
        inventory_env = _compose_environment(profile, validate_repository_layout(), for_plan=True)
        if component_scope_name is not None:
            _require_component_dependencies_ready(component_scope_name, profile, docker_command,
                                                  env, engine_api, args.docker)
        all_service_names = {name for _, _, _, names, _ in deployment_stages for name in names}
        for component in sorted(COMPONENTS - DYNAMIC_COMPONENTS):
            path = COMPONENTS_DIR / component / "compose.yaml"
            all_service_names.update(_component_service_names(profile, component, path, inventory_env, args.docker))
        for reconcile in sorted(RECONCILES):
            all_service_names.update(_service_names(profile["stack"], _reconcile_directory(reconcile) / "compose.yaml",
                                                     inventory_env, args.docker))
        for kind in ("jira", "confluence", "imap", "webdav", "exchange"):
            all_service_names.add(f"{profile['stack']}_{kind}-readonly-mcp")
        all_service_names = sorted(all_service_names)
        original_specs = _service_snapshot(engine_api, all_service_names)
        _preflight_enabled_mcp_services(profile, original_specs)
        _preflight_unselected_service_specs(profile, original_specs, inventory_env, args.docker)
        backup_root = profile.get("deployment", {}).get("backupRoot")
        if not backup_root:
            raise DeployError("deployment.backupRoot is required for complete ServiceSpec backups")
        spec_backup = _save_service_spec_backup(Path(backup_root), "pre-deploy", original_specs)
        print(f"ai-stand deploy: protected ServiceSpec backup saved at {spec_backup}", flush=True)
        global_agent_name = f"{profile['stack']}_portainer-agent"
        if ("portainer" not in profile.get("components", [])
                and global_agent_name in original_specs):
            agent = engine_api.inspect_service(global_agent_name)
            if agent is None or agent.get("ID") != original_specs[global_agent_name]["id"]:
                raise DeployError("global Portainer Agent identity changed during preflight")
            expected_nodes = _global_service_target_nodes(engine_api, profile, agent["Spec"])
            if not expected_nodes or _global_service_running_nodes(engine_api, agent["ID"]) != expected_nodes:
                raise DeployError("global Portainer Agent is not running on every expected node before cutover")
            global_agent_restore_nodes[global_agent_name] = expected_nodes
        cutover_started = True
        if component_scope:
            legacy_replicas, backup_path = {}, None
        else:
            legacy_replicas, backup_path = _quiesce_legacy_services(
                profile.get("deployment", {}).get("quiesceServices", []), docker_command, env,
                profile.get("deployment", {}).get("backupRoot"), operation_lock.preserve_pending)
        if getattr(args, "fresh_empty_state", False) and "agentgateway" in profile.get("components", []):
            # Agentgateway loads its console OIDC discovery document during
            # startup. On a clean install the ingress may still carry the
            # temporary reset constraint, so bootstrap only Authentik's route
            # before creating Agentgateway. Keep the other public routes closed
            # until their services have passed readiness checks.
            try:
                _wait_authentik_agentgateway_discovery(profile, timeout=6)
            except DeployError:
                bootstrap_command = _nginx_profile_rollout_command(
                    profile, args, {"authentik"})
                _run(bootstrap_command, env)
                _wait_authentik_agentgateway_discovery(profile, timeout=120)
                print("Ingress bootstrapped with the Authentik route; Agentgateway OIDC discovery is ready")
        for component, stack, stage_path, stage_names, stage_config in deployment_stages:
            current_stage = component
            if (not getattr(args, "inventory_publication", False) and not host_secrets_prepared
                    and "authentik" in profile.get("components", [])):
                _prepare_authentik_host_secrets(args, profile, env)
                host_secrets_prepared = True
            if component == "coder":
                _sync_coder_host_secrets(args, profile, env)
            if component.endswith("-reconcile"):
                if component == "coder-reconcile":
                    _sync_coder_host_secrets(args, profile, env)
                if component == "openclaw-reconcile":
                    _sync_openclaw_gitea_host_key(args, profile, env)
                _prepare_reconcile_identities(
                    args, profile, env, component,
                    include_bootstrap=not reconcile_identity_bootstrap_prepared)
                reconcile_identity_bootstrap_prepared = True
                if component == "portainer-reconcile":
                    _prepare_portainer_reconcile_deploy_preflight(args, profile, env)
            if component == "agentgateway":
                # The gateway mounts a host-rendered config and a trust bundle
                # for this installation's Authentik TLS certificate. Prepare
                # both before the first task can start; a follow-up service
                # update races with Agentgateway's synchronous OIDC discovery.
                if not getattr(args, "inventory_publication", False):
                    _run([sys.executable, str(COMPONENTS_DIR / "agentgateway" / "prepare_host.py"),
                          "--storage-root", profile["storage"]["root"],
                          "--certificate-domain", profile["domains"]["certificate"]], env)
                guard = _agentgateway_stage_guard(profile, args, engine_api)
                guard.__enter__()
                agentgateway_stage_guard = guard
            if component == "openwebui" and not getattr(args, "inventory_publication", False):
                owner = _component_owner(profile, "openwebui")
                _run_verified_host_command(
                    args, profile, owner, "python3", "components/openwebui/prepare_host.py",
                    [str(DEPLOYMENT_CONFIG), _storage_on(profile, owner), profile["domains"]["authentik"]],
                    env, "Open WebUI identity preparation")
            before_stage = _service_snapshot(engine_api, stage_names)
            if component == "mcp-reconcile" and mcp_receipt_nonce:
                affected_names = [f"{profile['stack']}_agentgateway"] + [
                    f"{profile['stack']}_{kind}-readonly-mcp"
                    for kind in ("jira", "confluence", "imap", "webdav", "exchange")]
                mcp_stage_before_specs = _service_snapshot(
                    engine_api, affected_names)
            original_specs.update({name: before_stage[name] for name in before_stage})
            unchanged = (not (component == "mcp-reconcile" and mcp_receipt_nonce)
                         and _stage_specs_match(stage_names, before_stage, stage_config, stack, engine_api))
            if unchanged:
                readiness = _compose_readiness_targets(stack, stage_path, env, args.docker,
                                                       component, stage_config, profile=profile)
                readiness_timeout = max((target.get("timeoutSeconds", 180)
                                         for target in readiness.values()), default=180)
                _wait_named_services_ready(readiness, docker_command, env, engine_api, profile,
                                           component, timeout=readiness_timeout, allow_existing_update=True)
                if not getattr(args, "inventory_publication", False):
                    _prepare_component_integration(args, profile, env, component, stage_names)
                print(f"ai-stand deploy: stage={component} unchanged and ready", flush=True)
                if component == "agentgateway" and agentgateway_stage_guard is not None:
                    guard, agentgateway_stage_guard = agentgateway_stage_guard, None
                    guard.__exit__(None, None, None)
                    print("ai-stand deploy: stage=agentgateway active MCP config and routes unchanged", flush=True)
                continue
            if before_stage and getattr(args, "inventory_publication", False):
                if component in {"authentik", "agentgateway", "gitea", "coder"} and (
                        os.environ.get("AI_STAND_VERIFIED_DATABASE") != component):
                    raise DeployError(f"{component}: a readable PostgreSQL backup is required")
                if component in {"portainer", "openwebui", "gitea", "coder", "openclaw"} and (
                        os.environ.get("AI_STAND_VERIFIED_ARCHIVE") != component):
                    raise DeployError(f"{component}: a readable owner data archive is required")
            spec_backup = _save_service_spec_backup(Path(backup_root), component, before_stage)
            if json.loads(spec_backup.read_bytes()).get("services") != before_stage:
                raise DeployError(f"{component}: ServiceSpec backup failed its read-back")
            stack_args = command + ["stack", "deploy", "--resolve-image", "never"]
            stack_args += ["--compose-file", str(stage_path)]
            stack_args.append(stack)
            stage_attribution_pending = True
            apply_error = None
            try:
                if component == "mcp-reconcile" and mcp_receipt_nonce:
                    # Mark before invoking the CLI: it may mutate Engine state and
                    # still fail or time out before returning an attributable result.
                    mcp_stage_started = True
                apply_result = _run(stack_args, env, check=False)
            except DeployError:
                apply_error = True
                apply_result = None
            try:
                after_stage = _service_snapshot(engine_api, stage_names)
            except DeployError as error:
                raise DeployError(f"cannot attribute partial stack result for {stack}/{stage_path.stem}; "
                                  "the stage may remain changed and was not overwritten") from error
            rendered_services = stage_config.get("services", {})
            rendered_networks = stage_config.get("networks", {})
            created_by_stage = _created_service_names(
                apply_result.stdout if apply_result is not None else "")
            try:
                for name in stage_names:
                    before = before_stage.get(name)
                    after = after_stage.get(name)
                    if before is None:
                        if after is not None:
                            local_name = name[len(stack) + 1:] if name.startswith(stack + "_") else ""
                            if (name not in created_by_stage
                                    or type(after["version"]) is not int or after["version"] < 1
                                    or local_name not in rendered_services
                                    or not _new_stage_spec_result_allowed(after, rendered_services[local_name],
                                                                          stack, rendered_networks, engine_api)):
                                raise DeployError(f"ambiguous partial creation during stage; refusing rollback of {name}")
                            created_specs[name] = after
                            applied_specs[name] = after
                        continue
                    if after is None or after["id"] != before["id"]:
                        raise DeployError(f"service identity changed during stage; refusing rollback of {name}")
                    if after["version"] == before["version"] and after["spec"] == before["spec"]:
                        continue
                    local_name = name[len(stack) + 1:] if name.startswith(stack + "_") else ""
                    if local_name not in rendered_services:
                        raise DeployError(f"ambiguous ServiceSpec change during stage; refusing rollback of {name}")
                    stage_service = rendered_services[local_name]
                    secret_definitions = stage_config.get("secrets", {})
                    config_definitions = stage_config.get("configs", {})
                    if not _stage_spec_result_allowed(
                            before, {"Spec": after["spec"]}, stage_service, stack,
                            rendered_networks, engine_api, secret_definitions, config_definitions):
                        try:
                            expected_spec = _approved_stage_spec(before["spec"], stage_service, stack,
                                                                 rendered_networks, engine_api,
                                                                 secret_definitions, config_definitions)
                            fields = _stage_spec_difference_paths(expected_spec, after["spec"])
                        except (DeployError, KeyError, TypeError, ValueError):
                            fields = ["projection-unavailable"]
                        summary = ", ".join(fields[:12]) or "unknown-field"
                        raise DeployError(f"ambiguous ServiceSpec change during stage; refusing rollback of {name}; "
                                          f"differing fields: {summary}")
                    applied_specs[name] = after
            except Exception:
                stage_attribution_pending = True
                raise
            stage_attribution_pending = False
            if apply_error or apply_result is None or apply_result.returncode:
                detail = _safe_stack_apply_detail(apply_result, stage_config)
                raise DeployError(f"stack apply failed after stage inspection: {stack}/{stage_path.stem}: {detail}")
            if stage_names:
                readiness = _compose_readiness_targets(stack, stage_path, env, args.docker,
                                                       component, stage_config, profile=profile)
                readiness_timeout = max((target.get("timeoutSeconds", 180)
                                         for target in readiness.values()), default=180)
                _wait_named_services_ready(readiness, docker_command, env, engine_api, profile,
                                           component, timeout=readiness_timeout)
            if not getattr(args, "inventory_publication", False):
                _prepare_component_integration(args, profile, env, component, stage_names)
            print(f"ai-stand deploy: stage={component} applied and ready", flush=True)
            if component == "mcp-reconcile" and mcp_receipt_nonce:
                mcp_bootstrap_names = {
                    f"{profile['stack']}_{component.removesuffix('-mcp')}-readonly-mcp"
                    for component in (MCP_COMPONENTS & frozenset(profile.get("components", [])))
                    if f"{profile['stack']}_{component.removesuffix('-mcp')}-readonly-mcp" not in original_specs
                }
                proof = _wait_mcp_withdrawal_receipt(profile, mcp_receipt_nonce, env, engine_api,
                                                      bootstrap_names=mcp_bootstrap_names)
                mcp_retirement_receipt = proof
                disabled_set = set(mcp_disabled_kinds)
                for kind in ("jira", "confluence", "imap", "webdav", "exchange"):
                    if kind in disabled_set:
                        continue
                    name = f"{profile['stack']}_{kind}-readonly-mcp"
                    before = original_specs.get(name)
                    current = _service_snapshot(engine_api, [name]).get(name)
                    if before is None or current is None or current["id"] != before["id"] \
                            or current["spec"] != before["spec"]:
                        raise DeployError(f"enabled MCP backend changed during retirement: {name}")
                for name, backend in proof["backendServices"].items():
                    current = _service_snapshot(engine_api, [name]).get(name)
                    if backend["state"] == "created":
                        if current is None or name not in mcp_bootstrap_names:
                            raise DeployError(f"new MCP backend is missing after bootstrap receipt: {name}")
                        if (current["id"] != backend.get("serviceId")
                                or hashlib.sha256(json.dumps(current["spec"], sort_keys=True,
                                    separators=(",", ":")).encode()).hexdigest() != backend.get("specSha256")):
                            raise DeployError(f"new MCP backend changed after bootstrap receipt: {name}")
                        continue
                    if backend["state"] == "absent":
                        if current is not None or name in original_specs:
                            raise DeployError(f"unexpected MCP service absence after withdrawal: {name}")
                        continue
                    if (current is None or current["id"] != backend.get("serviceId")
                            or hashlib.sha256(json.dumps(current["spec"], sort_keys=True,
                                separators=(",", ":")).encode()).hexdigest() != backend.get("specSha256")):
                        raise DeployError(f"MCP service changed after withdrawal receipt: {name}")
                    original_specs.setdefault(name, current)
                    applied_specs[name] = current
                gateway_name = f"{profile['stack']}_agentgateway"
                gateway_current = _service_snapshot(engine_api, [gateway_name]).get(gateway_name)
                if (gateway_current is None or gateway_current["id"] != proof["gateway"]["serviceId"]
                        or hashlib.sha256(json.dumps(gateway_current["spec"], sort_keys=True,
                            separators=(",", ":")).encode()).hexdigest() != proof["gateway"]["specSha256"]):
                    raise DeployError("Agentgateway changed after MCP withdrawal receipt")
                applied_specs[gateway_name] = gateway_current
            if component == "agentgateway" and agentgateway_stage_guard is not None:
                guard, agentgateway_stage_guard = agentgateway_stage_guard, None
                guard.__exit__(None, None, None)
                print("ai-stand deploy: stage=agentgateway active MCP config and routes unchanged", flush=True)

        if component_scope and component_scope_name == "authentik":
            _run_verified_host_command(
                args, profile, _component_owner(profile, "authentik"), "python3", "components/authentik/maintenance.py",
                ["provision-reconcile-accounts", "--installation", profile["installation"],
                 "--node-name", _component_owner(profile, "authentik")], env, "Authentik reconcile accounts")

        # Route withdrawal precedes stopping services. The rollout helper owns a
        # version-CAS backup and verifies the exact Config on every ingress node.
        # All deployment Compose files and their secret-bearing temporary copies
        # are no longer needed once stages are ready. Clean them before changing
        # ingress so cleanup cannot become a post-cutover failure.
        for temporary in split_compose_dirs:
            temporary.cleanup()
        split_compose_dirs.clear()
        if profile.get("ingressRollout") and run_ingress_rollout:
            deferred_global_agent = f"{profile['stack']}_portainer-agent"
            deferred_global_services: set[str] = set()
            if deferred_global_agent in global_agent_restore_nodes:
                deferred_global_services.add(deferred_global_agent)
            ingress_transaction = secrets.token_hex(24)
            rollout_command = _nginx_profile_rollout_command(
                profile, args, set(profile["components"]) & ROUTED,
                deferred_global_services=deferred_global_services,
                transaction_id=ingress_transaction)
            ingress_rollback_command = _nginx_profile_rollout_command(
                profile, args, set(profile["components"]) & ROUTED,
                deferred_global_services=deferred_global_services,
                rollback_transaction=ingress_transaction)
            _run(rollout_command, env)
            ingress_rollout_completed = True
        elif run_ingress_rollout:
            raise DeployError("deploy requires ingressRollout configuration; no component was stopped")
        else:
            print(f"ai-stand deploy: stage={component_scope_name} left ingress unchanged", flush=True)
        global_agent_name = f"{profile['stack']}_portainer-agent"
        if ("portainer" not in profile.get("components", [])
                and global_agent_name in original_specs):
            _stop_global_portainer_agent(engine_api, original_specs[global_agent_name], applied_specs,
                                         global_agent_restore_nodes)
        if mcp_retirement_receipt is not None:
            _mcp_reconcile_transaction_action(engine_api, profile, env, "finalize", mcp_receipt_nonce)
        if getattr(args, "fresh_empty_state", False) and "llama-cpp-reconcile" in profile.get("reconciles", []):
            _verify_fresh_empty_model_state(args, profile, env, docker_command)
            _authorize_initial_model_reconcile(profile, _previous_model_reconcile_profile(original_specs, profile))

    except Exception as deployment_error:
        if stage_attribution_pending:
            operation_lock.preserve_pending()
        if cutover_started:
            rollback_failures: list[str] = []
            if agentgateway_stage_guard is not None:
                guard, agentgateway_stage_guard = agentgateway_stage_guard, None
                try:
                    guard.__exit__(*sys.exc_info())
                except Exception as rollback_error:
                    if rollback_error is not deployment_error:
                        rollback_failures.append(f"Agentgateway config rollback: {type(rollback_error).__name__}")
                try:
                    _rollback_agentgateway_upgrade(engine_api, profile, docker_command, env,
                                                  original_specs, applied_specs)
                except Exception as rollback_error:
                    applied_specs.pop(f"{profile['stack']}_agentgateway", None)
                    rollback_failures.append(f"Agentgateway database rollback: {type(rollback_error).__name__}")
            if mcp_stage_started:
                try:
                    # This action is a nonce-bound no-op only when no journal was
                    # created. If a mutation outlived receipt polling, it recovers
                    # the exact journal postimage before generic rollback proceeds.
                    _mcp_reconcile_transaction_action(engine_api, profile, env,
                                                     "rollback-if-pending", mcp_receipt_nonce)
                    _attest_mcp_rollback_postimage(engine_api, mcp_stage_before_specs, applied_specs)
                except Exception as rollback_error:
                    rollback_failures.append(f"MCP rollback: {type(rollback_error).__name__}")
            # First restore the exact ingress preimage captured by the route
            # helper. This returns a stage-updated ingress ServiceSpec to the
            # precise post-stage state so the generic snapshot rollback can then
            # safely restore the original pre-deploy ServiceSpec.
            if ingress_rollout_completed and ingress_rollback_command is not None:
                try:
                    _run(ingress_rollback_command, env)
                except Exception as rollback_error:
                    rollback_failures.append(f"ingress rollback: {type(rollback_error).__name__}")
            try:
                _rollback_reconcile_cutover(profile, legacy_replicas, docker_command, env, args.docker,
                                             engine_api, original_specs, applied_specs, created_specs)
            except Exception as rollback_error:
                safe_codes = getattr(rollback_error, "safe_failure_codes", {})
                if (isinstance(safe_codes, dict) and safe_codes
                        and all(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                                and isinstance(code, str) and re.fullmatch(r"[A-Z0-9_]+", code)
                                for name, code in safe_codes.items())):
                    rollback_failures.append("service rollback: " + ", ".join(
                        f"{name}={code}" for name, code in sorted(safe_codes.items())))
                else:
                    rollback_failures.append(f"service rollback: {type(rollback_error).__name__}")
            try:
                for name, nodes in global_agent_restore_nodes.items():
                    restored = engine_api.inspect_service(name)
                    if (restored is None or restored.get("ID") != original_specs[name]["id"]
                            or restored.get("Spec") != original_specs[name]["spec"]):
                        raise DeployError("global Portainer Agent rollback did not restore its exact ServiceSpec")
                    _wait_global_service_nodes(engine_api, restored["ID"], nodes, stopped=False)
            except Exception as rollback_error:
                rollback_failures.append(f"Portainer Agent rollback: {type(rollback_error).__name__}")
            if rollback_failures:
                operation_lock.preserve_pending()
                safe_error = re.search(r"\berror=([A-Z][A-Z0-9_]*)\b", str(deployment_error))
                error_code = safe_error.group(1) if safe_error else "DEPLOYMENT_FAILED"
                raise DeployError(f"deployment failed at stage={current_stage} error={error_code} "
                                  "and automatic rollback was incomplete; "
                                  "pending state was preserved: " + ", ".join(rollback_failures)) from deployment_error
        raise
    finally:
        if agentgateway_stage_guard is not None:
            guard, agentgateway_stage_guard = agentgateway_stage_guard, None
            guard.__exit__(*sys.exc_info())
        for temporary in split_compose_dirs:
            temporary.cleanup()
    print(f"Профиль {profile['installation']} применён к Docker context; MCP переданы MCP reconcile, данные не очищались.")
    if backup_path:
        print(f"Состояние остановленных прежних reconcile-служб сохранено: {backup_path}")
    return 0


def scope_arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "deploy"))
    parser.add_argument("--scope", choices=("full", "component", "llama-cpp-seed", "llama-cpp-release", "llama-cpp-runtime-upgrade", "agentgateway-oidc", "agentgateway-owner", "agentgateway-authorizer", "portainer-uuid", "portainer-login", "portainer-reconcile", "reconcile"), default="full",
                        help="limit publication to a separately supported deployment stage")
    parser.add_argument("--component-name", help="single component selected by --scope component")
    parser.add_argument("--reconcile-name", help="reconcile service selected by --scope reconcile")
    portainer_login = parser.add_mutually_exclusive_group()
    portainer_login.add_argument("--portainer-login-recover", action="store_true", help="recover a pending Portainer login migration")
    portainer_login.add_argument("--portainer-login-account", help="register the login of one active Portainer administrator")
    parser.add_argument("--gateway-phase", choices=("prepare", "commit", "rollback"), default="prepare",
                        help="explicit Agentgateway OIDC transaction phase")
    parser.add_argument("--installation", required=True)
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--context", help="explicit Docker context required for deployment")
    parser.add_argument("--preserve-component", action="append", default=[],
                        help="leave a selected component and its live ServiceSpecs untouched")
    parser.add_argument("--fresh-empty-state", action="store_true",
                        help="deploy after reset confirmed that old model runtime Service objects were removed")
    parser.add_argument("--skip-reconcile", action="append", default=[],
                        help="defer a selected Git reconcile until its new service credential has been prepared")
    parser.add_argument("--node", help="profile node for host commands; defaults to deploymentNode")
    parser.add_argument("--ssh", default="ssh", help="SSH executable for host commands")
    parser.add_argument("--new-host", action="store_true", help="allow Swarm init/join only if target is inactive")
    parser.add_argument("--trusted-cidr", action="append", default=[],
                        help="trusted IPv4 CIDR allowed to reach SSH and public ingress (repeatable)")
    args = parser.parse_args(argv)
    if args.scope != "portainer-login" and (args.portainer_login_recover or args.portainer_login_account):
        parser.error("Portainer login options require --scope portainer-login")
    if args.command != "deploy" and (args.portainer_login_recover or args.portainer_login_account):
        parser.error("Portainer login recovery and registration require the deploy command")
    args.profile = (args.profile or DEPLOYMENT_CONFIG).resolve()
    if args.command == "deploy" and not args.context and not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"):
        parser.error("deploy requires --context or an explicit DOCKER_HOST/DOCKER_CONTEXT")
    return args



parse_args = scope_arguments
