#!/usr/bin/env python3
"""Apply a profile-rendered Swarm ingress Config before stopping services.

The CLI is used by the deployment path on a Swarm manager. It uses Docker API
version CAS, a protected ServiceSpec backup, and task-bound probes on every
manager. Lifecycle changes remain fail-closed for components without a
verified route withdrawal and service restoration path.
"""
from __future__ import annotations

import argparse
import hashlib
import contextlib
import re
import copy
import base64
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from typing import Protocol

import profile_spec
import route_profile


class RolloutError(RuntimeError):
    pass


_ROUTE_COMPONENTS = frozenset({
    "control", "authentik", "agentgateway", "openclaw", "coder", "gitea", "openwebui", "portainer",
})
_INGRESS_PROBE_FAILURE_CODES = frozenset({
    "container_not_healthy", "config_not_loaded", "health_endpoint_failed",
    "route_marker_failed", "route_upstream_failed", "withdrawn_route_reachable",
    "docker_info_failed", "docker_ps_failed", "docker_inspect_failed",
    "nginx_config_exec_failed", "health_endpoint_timeout", "health_endpoint_unavailable",
    "route_probe_failed", "unexpected_probe_error", "probe_task_failed",
    "probe_failed_on_multiple_checks", "no_ingress_container", "multiple_ingress_containers",
    "unexpected_wait_nginx_ready", "unexpected_active_route_marker",
    "unexpected_active_route_upstream", "unexpected_withdrawn_route", "unexpected_observation",
}) | frozenset(
    f"route_upstream_failed_{component}_{status}"
    for component in _ROUTE_COMPONENTS
    for status in {"curl_error", "curl_dns", "curl_connect", "curl_timeout", "curl_tls",
                   "curl_empty_reply", "curl_send", "curl_recv", "curl_other",
                   "000", "502", "503", "504", "invalid_status"}
)


def _safe_ingress_failure_code(error: BaseException) -> str:
    """Return a reviewed diagnostic token, never an arbitrary exception string."""
    message = str(error) if isinstance(error, RolloutError) else ""
    for code in _INGRESS_PROBE_FAILURE_CODES:
        if re.search(rf"INGRESS_PROBE_(?:FAILED|TIMEOUT):{re.escape(code)}(?:$|[^a-z0-9_])", message):
            return code
    if "ingress readiness evidence" in message or "ingress readiness verification" in message:
        return "readiness_evidence_invalid"
    if "ingress changed" in message:
        return "concurrent_ingress_change"
    return "ingress_validation_failed"


class _UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(20)
        self.sock.connect("/var/run/docker.sock")


def _engine_api_version(connection_factory=_UnixHTTP) -> str:
    """Negotiate a supported Engine API version before versioned requests."""
    connection = connection_factory("localhost")
    try:
        connection.request("GET", "/version")
        response = connection.getresponse()
        payload = response.read(65536)
        if response.status != 200 or len(payload) >= 65536:
            raise RolloutError("Docker API version metadata is unavailable")
        value = json.loads(payload.decode("utf-8"))
    except (OSError, http.client.HTTPException, ValueError, UnicodeError):
        raise RolloutError("Docker API version metadata is unavailable") from None
    finally:
        connection.close()
    if not isinstance(value, dict):
        raise RolloutError("Docker API version metadata is invalid")

    def parse(version: object) -> tuple[int, int]:
        if not isinstance(version, str) or not re.fullmatch(r"v?\d+\.\d+", version):
            raise RolloutError("Docker API version metadata is invalid")
        raw = version.removeprefix("v").split(".")
        return int(raw[0]), int(raw[1])

    maximum, minimum = parse(value.get("ApiVersion")), parse(value.get("MinAPIVersion"))
    if minimum > maximum:
        raise RolloutError("Docker API version range is invalid")
    override = os.environ.get("AI_STAND_DOCKER_API_VERSION")
    selected = parse(override) if override else maximum
    if not minimum <= selected <= maximum:
        raise RolloutError("requested Docker API version is outside daemon support")
    return "v%d.%d" % selected


class Adapter(Protocol):
    def inspect(self) -> dict: ...
    def validate_services(self, names: list[str]) -> list[str] | None: ...
    def save_backup(self, inspection: dict) -> None: ...
    def prepare_quiesce(self) -> None: ...
    def quiesce(self) -> None: ...
    def resume(self) -> None: ...
    def create_config(self, name: str, content: bytes) -> str: ...
    def update(self, version: int, spec: dict) -> int: ...
    def wait(self, version: int) -> int: ...
    def probe_nodes(self, config_id: str, digest: str) -> dict[str, dict]: ...
    def stop_service(self, name: str) -> None: ...
    def restore_services(self, names: list[str]) -> None: ...
    def wait_restored_services(self, names: list[str]) -> None: ...


class DockerAdapter:
    """Local Swarm manager adapter; observation uses a temporary global job.

    The job runs the already deployed reconcile image, never publishes a
    port, and accesses each node's Docker socket to inspect its local ingress
    task. Nothing is deployed unless the caller explicitly invokes rollout.
    """

    _ALLOWED = {
        "authentik-postgresql", "authentik-redis", "authentik-server", "authentik-worker",
        "agentgateway-postgres", "agentgateway", "openclaw-gateway", "openclaw-reconcile",
        "openclaw-model-access-authorizer",
        "coder", "coder-postgresql", "docker-socket-proxy-coder", "gitea", "gitea-postgresql",
        "openwebui", "portainer", "portainer-agent",
    }
    _SERVICE_COMPONENT = {
        **{name: "authentik" for name in ("authentik-postgresql", "authentik-redis", "authentik-server", "authentik-worker")},
        **{name: "agentgateway" for name in ("agentgateway-postgres", "agentgateway",
                                               "openclaw-model-access-authorizer")},
        **{name: "openclaw" for name in ("openclaw-gateway", "openclaw-reconcile")},
        "coder": "coder", "coder-postgresql": "coder", "docker-socket-proxy-coder": "coder",
        "gitea": "gitea", "gitea-postgresql": "gitea", "openwebui": "openwebui",
        "portainer": "portainer", "portainer-agent": "portainer", "cert-receiver": "certbot",
    }
    _RECONCILE_COMPONENT = {
        "nginx-reconcile": "nginx", "certbot-reconcile": "certbot",
        "agentgateway-reconcile": "agentgateway",
        "llama-cpp-reconcile": "llama-cpp", "openwebui-reconcile": "openwebui",
        "openclaw-reconcile": "openclaw", "coder-reconcile": "coder",
        "gitea-reconcile": "gitea",
        **{f"{kind}-mcp-reconcile": f"{kind}-mcp"
           for kind in ("jira", "confluence", "imap", "webdav", "exchange")},
        "portainer-reconcile": "portainer",
    }

    def __init__(self, service: str, stack: str, image: str, backup_root: Path,
                 expected_nodes: set[str], *, control_host: str, withdrawn_hosts: set[str],
                 component_hosts: dict[str, str],
                 active_hosts: dict[str, str] | None = None,
                 service_stack_overrides: dict[str, str] | None = None,
                 quiesce_service: str | None = None,
                 transaction_id: str | None = None,
                 docker: str = "docker", timeout: int = 300):
        host_re = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
        if (not re.fullmatch(r"[a-z][a-z0-9_-]{1,47}", stack) or service != f"{stack}-ingress_nginx"
                or not isinstance(expected_nodes, set) or not expected_nodes
                or any(not isinstance(n, str) or not re.fullmatch(r"[a-z0-9]{25}", n) for n in expected_nodes)
                or not isinstance(image, str) or not image or any(ord(c) < 33 for c in image)
                or not isinstance(control_host, str) or (control_host and not host_re.fullmatch(control_host))
                or not isinstance(withdrawn_hosts, set) or control_host in withdrawn_hosts
                or any(not isinstance(h, str) or not host_re.fullmatch(h) for h in withdrawn_hosts)
                or not isinstance(component_hosts, dict)
                or set(component_hosts) != {"authentik", "agentgateway", "openclaw", "coder", "gitea", "openwebui", "portainer"}
                or any(not isinstance(h, str) or not host_re.fullmatch(h) for h in component_hosts.values())
                or len(set(component_hosts.values())) != len(component_hosts)
                or (quiesce_service is not None
                    and quiesce_service != f"{stack}_openclaw-reconcile")
                or (active_hosts is not None and (not isinstance(active_hosts, dict)
                    or any(not isinstance(k, str) or not isinstance(h, str) or not host_re.fullmatch(h)
                           for k, h in active_hosts.items())
                    or len(set(active_hosts.values())) != len(active_hosts)
                    or any(h in withdrawn_hosts for h in active_hosts.values())))
                or (service_stack_overrides is not None and (not isinstance(service_stack_overrides, dict)
                    or any(not isinstance(k, str) or k not in self._SERVICE_COMPONENT
                           or not isinstance(v, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", v)
                           for k, v in service_stack_overrides.items())))
                or (transaction_id is not None and not re.fullmatch(r"[a-f0-9]{48}", transaction_id))
                or not backup_root.is_absolute() or not 30 <= timeout <= 900):
            raise RolloutError("invalid Docker ingress adapter configuration")
        self.service, self.stack, self.image = service, stack, image
        self.backup_root, self.expected_nodes, self.docker, self.timeout = backup_root, expected_nodes, docker, timeout
        self.control_host, self.withdrawn_hosts = control_host, withdrawn_hosts
        self.component_hosts = component_hosts
        self.service_stack_overrides = dict(service_stack_overrides or {})
        self.active_hosts = active_hosts if active_hosts is not None else ({"control": control_host} if control_host else {})
        self.quiesce_service = quiesce_service
        self.transaction_id = transaction_id
        self.backup_path: Path | None = None
        self.transaction_config: dict[str, str] | None = None
        self._quiesce_snapshot: dict | None = None
        self._quiesce_spec: dict | None = None
        self._quiesce_version: int | None = None
        self._quiesce_started = False
        self._keep_quiesced = "openclaw" in self.component_hosts and self.component_hosts["openclaw"] in self.withdrawn_hosts
        self._service_snapshots: dict[str, dict] = {}
        self._restored_services: dict[str, tuple[str, int]] = {}
        self._stopped_specs: dict[str, dict] = {}
        self._wait_service_id: str | None = None
        self._wait_spec: dict | None = None
        self._engine_api_version: str | None = None

    def _api_version(self) -> str:
        if self._engine_api_version is None:
            self._engine_api_version = _engine_api_version()
        return self._engine_api_version

    def _run(self, args: list[str], *, data: bytes | None = None) -> bytes:
        try:
            result = subprocess.run([self.docker, *args], input=data, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, check=True, timeout=self.timeout)
        except (OSError, subprocess.SubprocessError):
            # Docker stderr can contain sensitive service-spec values.
            raise RolloutError("Docker ingress operation failed") from None
        return result.stdout

    def _json(self, args: list[str]) -> object:
        try:
            return json.loads(self._run(args))
        except (ValueError, UnicodeError):
            raise RolloutError("Docker returned malformed ingress state") from None

    def inspect(self) -> dict:
        value = self._json(["service", "inspect", self.service])
        if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
            raise RolloutError("invalid ingress service inventory")
        return value[0]

    def save_backup(self, inspection: dict) -> None:
        info = self.backup_root.lstat()
        if (not self.backup_root.is_dir() or self.backup_root.is_symlink()
                or info.st_uid != 0 or info.st_mode & 0o077):
            raise RolloutError("ingress backup directory must be root-only")
        suffix = self.transaction_id or os.urandom(12).hex()
        path = self.backup_root / ("nginx-profile-" + suffix + ".json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(json.dumps({"version": 1, "transactionId": self.transaction_id,
                                        "ingress": inspection, "services": self._service_snapshots,
                                        "openclaw_reconcile": self._quiesce_snapshot,
                                        "preimageConfig": self.transaction_config},
                                        sort_keys=True, separators=(",", ":")).encode())
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(fd)
        dir_fd = os.open(self.backup_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        self.backup_path = path

    def prepare_transaction(self, inspection: dict) -> None:
        if self.transaction_id is None:
            return
        backup_path = self.backup_root / ("nginx-profile-" + self.transaction_id + ".json")
        if backup_path.exists() or backup_path.is_symlink():
            raise RolloutError("ingress rollback transaction backup already exists")
        container = (inspection.get("Spec", {}).get("TaskTemplate", {})
                     .get("ContainerSpec", {}))
        refs = [item for item in container.get("Configs", []) if isinstance(item, dict)
                and (item.get("File") or {}).get("Name") == profile_spec.TARGET]
        if (len(refs) != 1 or not profile_spec.ID.fullmatch(refs[0].get("ConfigID", ""))
                or not profile_spec.MANAGED.fullmatch(refs[0].get("ConfigName", ""))):
            raise RolloutError("transaction rollback requires the original managed Swarm Config preimage")
        try:
            rows = self._json(["config", "inspect", refs[0]["ConfigID"]])
            if not isinstance(rows, list) or len(rows) != 1:
                raise ValueError
            config = rows[0]
            content = base64.b64decode(config["Spec"]["Data"], validate=True)
            if (config.get("ID") != refs[0]["ConfigID"]
                    or config.get("Spec", {}).get("Name") != refs[0]["ConfigName"]):
                raise ValueError
        except (KeyError, TypeError, ValueError, RolloutError):
            raise RolloutError("original managed ingress Config cannot be snapshotted for rollback") from None
        self.transaction_config = {"id": refs[0]["ConfigID"], "name": refs[0]["ConfigName"],
                                   "sha256": hashlib.sha256(content).hexdigest()}
        self.save_backup(inspection)

    def mark_committed(self, inspection: dict) -> None:
        if self.transaction_id is None:
            return
        if self.backup_path is None or not isinstance(inspection.get("Spec"), dict):
            raise RolloutError("ingress transaction backup is unavailable after rollout")
        try:
            metadata = self.backup_path.lstat()
            if (not self.backup_path.is_file() or self.backup_path.is_symlink()
                    or metadata.st_uid != 0 or metadata.st_mode & 0o077):
                raise RolloutError("ingress transaction backup is not protected")
            value = json.loads(self.backup_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            raise RolloutError("ingress transaction backup is unreadable") from None
        if (not isinstance(value, dict) or value.get("version") != 1
                or value.get("transactionId") != self.transaction_id
                or not isinstance(value.get("ingress"), dict)
                or value["ingress"].get("ID") != inspection.get("ID")):
            raise RolloutError("ingress transaction backup identity changed")
        value["appliedIngress"] = inspection
        applied_services = {}
        for name, before in self._service_snapshots.items():
            current = self._service_inspect(name)
            expected_spec = self._stopped_specs.get(name, before["Spec"])
            if current["ID"] != before["ID"] or current["Spec"] != expected_spec:
                raise RolloutError("component service changed before ingress transaction commit")
            applied_services[name] = {"ID": current["ID"], "Version": current["Version"],
                                      "Spec": expected_spec}
        value["appliedServices"] = applied_services
        descriptor, temporary = tempfile.mkstemp(prefix=".nginx-profile-commit-", dir=self.backup_root)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(value, stream, sort_keys=True, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.backup_path)
            directory = os.open(self.backup_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError:
            raise RolloutError("could not commit protected ingress transaction postimage") from None
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary)

    def restore_transaction(self, transaction_id: str) -> None:
        if not re.fullmatch(r"[a-f0-9]{48}", transaction_id):
            raise RolloutError("invalid ingress rollback transaction identity")
        path = self.backup_root / ("nginx-profile-" + transaction_id + ".json")
        try:
            metadata = path.lstat()
            if (not path.is_file() or path.is_symlink() or metadata.st_uid != 0
                    or metadata.st_mode & 0o077):
                raise RolloutError("ingress rollback backup is not protected")
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            raise RolloutError("ingress rollback backup is unavailable") from None
        before = value.get("ingress") if isinstance(value, dict) else None
        applied = value.get("appliedIngress") if isinstance(value, dict) else None
        if (value.get("version") != 1 or value.get("transactionId") != transaction_id
                or not isinstance(before, dict) or not isinstance(applied, dict)
                or not isinstance(before.get("Spec"), dict) or not isinstance(applied.get("Spec"), dict)
                or before.get("ID") != applied.get("ID")
                or not isinstance(value.get("preimageConfig"), dict)):
            raise RolloutError("ingress rollback backup has no exact applied identity")
        current = self.inspect()
        current_version = current.get("Version", {}).get("Index")
        if (current.get("ID") != before.get("ID") or type(current_version) is not int
                or current.get("Spec") != applied["Spec"]):
            raise RolloutError("ingress changed after profile rollout; refusing rollback overwrite")
        service_snapshots = value.get("services")
        applied_services = value.get("appliedServices")
        if not isinstance(service_snapshots, dict) or not isinstance(applied_services, dict):
            raise RolloutError("ingress rollback backup has no component service postimages")
        self._service_snapshots = service_snapshots
        self._stopped_specs = {}
        for name, expected in applied_services.items():
            if not isinstance(expected, dict) or not isinstance(expected.get("Spec"), dict):
                raise RolloutError("ingress rollback component postimage is invalid")
            original_service = service_snapshots.get(name)
            if not isinstance(original_service, dict) or expected.get("ID") != original_service.get("ID"):
                raise RolloutError("ingress rollback component identity is invalid")
            if expected["Spec"] != original_service.get("Spec"):
                self._stopped_specs[name] = expected["Spec"]
        try:
            ref = [item for item in (before.get("Spec", {}).get("TaskTemplate", {})
                                     .get("ContainerSpec", {}).get("Configs", []))
                   if isinstance(item, dict)
                   and (item.get("File") or {}).get("Name") == profile_spec.TARGET]
            if (len(ref) != 1 or not profile_spec.ID.fullmatch(ref[0].get("ConfigID", ""))
                    or not profile_spec.MANAGED.fullmatch(ref[0].get("ConfigName", ""))):
                raise ValueError
            config_rows = self._json(["config", "inspect", ref[0]["ConfigID"]])
            if not isinstance(config_rows, list) or len(config_rows) != 1:
                raise ValueError
            config_item = config_rows[0]
            config_bytes = base64.b64decode(config_item["Spec"]["Data"], validate=True)
            if (config_item.get("ID") != ref[0]["ConfigID"]
                    or config_item.get("Spec", {}).get("Name") != ref[0]["ConfigName"]):
                raise ValueError
        except (KeyError, TypeError, ValueError, RolloutError):
            raise RolloutError("original managed ingress Config cannot be attested for rollback") from None
        digest = hashlib.sha256(config_bytes).hexdigest()
        expected_config = value["preimageConfig"]
        if (expected_config.get("id") != ref[0]["ConfigID"]
                or expected_config.get("name") != ref[0]["ConfigName"]
                or expected_config.get("sha256") != digest):
            raise RolloutError("original ingress Config differs from the protected transaction preimage")
        if applied_services:
            self.restore_services(sorted(applied_services))
            self.wait_restored_services(sorted(applied_services))
        current = self.inspect()
        version = current.get("Version", {}).get("Index")
        if (current.get("ID") != before.get("ID") or type(version) is not int
                or current.get("Spec") != applied["Spec"]):
            raise RolloutError("ingress changed during rollback preparation; refusing overwrite")
        if before["Spec"] == applied["Spec"]:
            return
        updated_version = self.update(version, before["Spec"])
        self.wait(updated_version)
        restored = self.inspect()
        if (restored.get("ID") != before["ID"] or restored.get("Spec") != before["Spec"]
                or type(restored.get("Version", {}).get("Index")) is not int
                or restored["Version"]["Index"] < updated_version):
            raise RolloutError("ingress full ServiceSpec rollback was not confirmed")
        evidence = self.probe_nodes(ref[0]["ConfigID"], digest)
        if set(evidence) != self.expected_nodes or any(
                item.get("config") != ref[0]["ConfigID"] or item.get("digest") != digest
                or item.get("routesWithdrawn") is not True for item in evidence.values()):
            raise RolloutError("restored ingress Config was not attested on every manager")

    def create_config(self, name: str, content: bytes) -> str:
        if not profile_spec.MANAGED.fullmatch(name):
            raise RolloutError("invalid managed ingress config name")
        try:
            value = self._json(["config", "inspect", name])
        except RolloutError:
            try:
                result = self._run(["config", "create", name, "-"], data=content).decode().strip()
            except UnicodeError:
                raise RolloutError("Docker returned invalid ingress config ID") from None
            if not profile_spec.ID.fullmatch(result):
                raise RolloutError("Docker returned invalid ingress config ID")
            return result
        try:
            if not isinstance(value, list) or len(value) != 1:
                raise ValueError
            item = value[0]
            if (item["Spec"]["Name"] != name or base64.b64decode(item["Spec"]["Data"], validate=True) != content
                    or not profile_spec.ID.fullmatch(item["ID"])):
                raise ValueError
            return item["ID"]
        except (KeyError, TypeError, ValueError):
            raise RolloutError("existing ingress config does not match requested content") from None

    def update(self, version: int, spec: dict) -> int:
        current = self.inspect()
        service_id = current.get("ID")
        if (not isinstance(service_id, str) or not profile_spec.ID.fullmatch(service_id)
                or current.get("Version", {}).get("Index") != version):
            raise RolloutError("ingress changed before version-CAS update")
        updated_version = self._update_service(service_id, version, spec, "ingress")
        self._wait_service_id = service_id
        self._wait_spec = copy.deepcopy(spec)
        return updated_version

    def _update_service(self, service_id: str, version: int, spec: dict, purpose: str) -> int:
        connection = _UnixHTTP("localhost")
        try:
            connection.request("POST", f"/{self._api_version()}/services/{service_id}/update?version={version}",
                               body=json.dumps(spec, separators=(",", ":")).encode(),
                               headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            response.read(65536)
            if response.status != 200:
                raise RolloutError(f"{purpose} update failed or its Docker version changed")
        except (OSError, http.client.HTTPException):
            raise RolloutError(f"Docker {purpose} update could not be confirmed") from None
        finally:
            connection.close()
        result = self._service_inspect(service_id)
        if result.get("Spec") != spec:
            raise RolloutError(f"{purpose} specification changed concurrently after update")
        value = result.get("Version", {}).get("Index")
        if type(value) is not int or value <= version:
            raise RolloutError(f"Docker did not confirm {purpose} update version")
        return value

    def _service_inspect(self, identity: str) -> dict:
        value = self._json(["service", "inspect", identity])
        if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
            raise RolloutError("invalid Swarm service inventory")
        service = value[0]
        if (not profile_spec.ID.fullmatch(service.get("ID", ""))
                or type(service.get("Version", {}).get("Index")) is not int
                or not isinstance(service.get("Spec"), dict)):
            raise RolloutError("invalid Swarm service identity")
        return service

    def prepare_quiesce(self) -> None:
        """Snapshot and health-check the OpenClaw reconcile service without changing it."""
        if self.quiesce_service is None:
            return
        try:
            names = self._run(["service", "ls", "--format", "{{.Name}}"]).decode("utf-8", "strict").splitlines()
        except UnicodeError:
            raise RolloutError("invalid service inventory before OpenClaw reconcile quiesce") from None
        if len(names) != len(set(names)):
            raise RolloutError("duplicate service names before OpenClaw reconcile quiesce")
        if self.quiesce_service not in names:
            self._quiesce_snapshot = None
            return
        snapshot = self._service_inspect(self.quiesce_service)
        spec = snapshot["Spec"]
        labels = spec.get("Labels") or {}
        replicas = spec.get("Mode", {}).get("Replicated", {}).get("Replicas")
        health = spec.get("TaskTemplate", {}).get("ContainerSpec", {}).get("Healthcheck", {}).get("Test", [])
        if (labels.get("ai-stand.reconcile") != "openclaw-reconcile"
                or labels.get("com.docker.stack.namespace") != self.stack
                or type(replicas) is not int or replicas not in {0, 1}
                or (replicas == 1 and (not isinstance(health, list) or not health
                                       or health[0] not in {"CMD", "CMD-SHELL"}))):
            raise RolloutError("OpenClaw reconcile ownership, mode, or healthcheck is not supported")
        self._quiesce_snapshot = copy.deepcopy(snapshot)
        if replicas == 1:
            self._wait_reconcile_ready(snapshot, snapshot["Version"]["Index"])

    def _reconcile_tasks(self, snapshot: dict, replicas: int) -> dict[str, tuple[str, str]] | None:
        service_id = snapshot["ID"]
        try:
            ids = self._run(["service", "ps", "--no-trunc", "--quiet", "--filter",
                             "desired-state=running", service_id]).decode("ascii", "strict").split()
        except UnicodeError:
            raise RolloutError("invalid OpenClaw reconcile task inventory") from None
        if len(set(ids)) != len(ids) or any(not profile_spec.ID.fullmatch(task_id) for task_id in ids):
            raise RolloutError("invalid OpenClaw reconcile task identities")
        if len(ids) != replicas:
            return None
        tasks: dict[str, tuple[str, str]] = {}
        for task_id in ids:
            task = self._task(task_id)
            node = task.get("NodeID")
            if task.get("ServiceID") != service_id:
                raise RolloutError("OpenClaw reconcile task identity changed")
            # Swarm may return a task from the desired-state filter just before
            # replacing it. If it has since been shut down (or is not assigned
            # yet), let the readiness loop fetch the new task instead of
            # treating this normal scheduler race as an identity violation.
            if node is None or task.get("DesiredState") != "running":
                return None
            if node not in self.expected_nodes:
                raise RolloutError("OpenClaw reconcile task identity changed")
            if task.get("Status", {}).get("State") != "running":
                return None
            tasks[task_id] = (service_id, node)
        return tasks

    def _wait_reconcile_ready(self, snapshot: dict, version: int) -> None:
        replicas = snapshot["Spec"]["Mode"]["Replicated"]["Replicas"]
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            current = self._service_inspect(snapshot["ID"])
            current_version = current.get("Version", {}).get("Index")
            if (current["ID"] != snapshot["ID"] or type(current_version) is not int
                    or current_version < version or current["Spec"] != snapshot["Spec"]):
                raise RolloutError("OpenClaw reconcile changed during readiness check")
            update = (current.get("UpdateStatus") or {}).get("State")
            if update not in {None, "completed", "updating"}:
                raise RolloutError("OpenClaw reconcile update is not healthy")
            if update == "updating":
                time.sleep(2)
                continue
            tasks = self._reconcile_tasks(snapshot, replicas)
            if tasks is not None:
                self._probe_restored(tasks)
                verified = self._service_inspect(snapshot["ID"])
                verified_version = verified.get("Version", {}).get("Index")
                if (verified.get("ID") != snapshot["ID"] or type(verified_version) is not int
                        or verified_version < current_version or verified.get("Spec") != snapshot["Spec"]):
                    raise RolloutError("OpenClaw reconcile changed during health verification")
                verified_update = (verified.get("UpdateStatus") or {}).get("State")
                if verified_update == "updating":
                    time.sleep(2)
                    continue
                if verified_update not in {None, "completed"}:
                    raise RolloutError("OpenClaw reconcile update is not healthy")
                verified_tasks = self._reconcile_tasks(snapshot, replicas)
                if verified_tasks is None or verified_tasks != tasks:
                    time.sleep(2)
                    continue
                return
            time.sleep(2)
        raise RolloutError("OpenClaw reconcile did not become ready")

    def _wait_reconcile_stopped(self) -> None:
        snapshot = self._quiesce_snapshot
        spec = self._quiesce_spec
        version = self._quiesce_version
        if snapshot is None or spec is None or version is None:
            raise RolloutError("OpenClaw reconcile quiesce state is incomplete")
        active = {"new", "allocated", "pending", "assigned", "accepted", "preparing", "ready", "starting", "running"}
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            current = self._service_inspect(snapshot["ID"])
            if (current["ID"] != snapshot["ID"] or current["Version"]["Index"] != version
                    or current["Spec"] != spec):
                raise RolloutError("OpenClaw reconcile changed while it was being quiesced")
            update = (current.get("UpdateStatus") or {}).get("State")
            if update not in {None, "completed", "updating"}:
                raise RolloutError("OpenClaw reconcile did not scale down cleanly")
            if update == "updating":
                time.sleep(2)
                continue
            ids = self._run(["service", "ps", "--no-trunc", "--quiet", snapshot["ID"]]).decode().split()
            if len(set(ids)) != len(ids) or any(not profile_spec.ID.fullmatch(task_id) for task_id in ids):
                raise RolloutError("invalid OpenClaw reconcile shutdown task inventory")
            active_task = False
            for task_id in ids:
                task = self._task(task_id)
                if task.get("ServiceID") != snapshot["ID"]:
                    raise RolloutError("OpenClaw reconcile task ownership changed while stopping")
                state = task.get("Status", {}).get("State")
                if state in active:
                    active_task = True
                elif state not in {"complete", "shutdown", "failed", "rejected", "orphaned", "remove"}:
                    raise RolloutError("OpenClaw reconcile returned an unknown shutdown task state")
            if not active_task:
                return
            time.sleep(2)
        raise RolloutError("OpenClaw reconcile tasks did not stop before the timeout")

    def quiesce(self) -> None:
        snapshot = self._quiesce_snapshot
        if snapshot is None or snapshot["Spec"]["Mode"]["Replicated"]["Replicas"] == 0:
            return
        current = self._service_inspect(snapshot["ID"])
        version = snapshot["Version"]["Index"]
        if (current["ID"] != snapshot["ID"] or current["Version"]["Index"] != version
                or current["Spec"] != snapshot["Spec"]):
            raise RolloutError("OpenClaw reconcile changed before quiesce")
        spec = copy.deepcopy(snapshot["Spec"])
        spec["Mode"]["Replicated"]["Replicas"] = 0
        self._quiesce_spec = spec
        self._quiesce_started = True
        try:
            self._quiesce_version = self._update_service(snapshot["ID"], version, spec, "OpenClaw reconcile")
        except Exception as error:
            current = self._service_inspect(snapshot["ID"])
            current_version = current["Version"]["Index"]
            if current.get("Spec") == snapshot["Spec"] and current_version == version:
                self._quiesce_started = False
                self._quiesce_spec = None
                raise
            if (current.get("Spec") != spec or type(current_version) is not int or current_version <= version):
                raise RolloutError("OpenClaw reconcile changed ambiguously; protected snapshot retained") from error
            self._quiesce_version = current_version
        self._wait_reconcile_stopped()

    def resume(self) -> None:
        snapshot = self._quiesce_snapshot
        if snapshot is None or not self._quiesce_started:
            return
        if self._quiesce_spec is None or self._quiesce_version is None:
            raise RolloutError("OpenClaw reconcile cannot be resumed without a confirmed quiesce version")
        current = self._service_inspect(snapshot["ID"])
        if current["ID"] != snapshot["ID"]:
            raise RolloutError("OpenClaw reconcile identity changed while quiesced")
        if current["Spec"] == snapshot["Spec"] and current["Version"]["Index"] > self._quiesce_version:
            resumed_version = current["Version"]["Index"]
        else:
            if (current["Version"]["Index"] != self._quiesce_version
                    or current["Spec"] != self._quiesce_spec):
                raise RolloutError("OpenClaw reconcile changed while quiesced; backup retained")
            try:
                resumed_version = self._update_service(snapshot["ID"], current["Version"]["Index"],
                                                       snapshot["Spec"], "OpenClaw reconcile resume")
            except Exception as error:
                recovered = self._service_inspect(snapshot["ID"])
                if (recovered.get("Spec") != snapshot["Spec"]
                        or recovered["Version"]["Index"] <= self._quiesce_version):
                    raise RolloutError("OpenClaw reconcile resume is unknown; backup retained") from error
                resumed_version = recovered["Version"]["Index"]
        self._wait_reconcile_ready(snapshot, resumed_version)
        self._quiesce_started = False

    def complete_quiesce(self) -> None:
        """Leave OpenClaw reconciliation stopped when its public route is withdrawn."""
        if self._keep_quiesced:
            self._quiesce_started = False
        self._quiesce_spec = None
        self._quiesce_version = None

    def _task(self, task_id: str) -> dict:
        if not profile_spec.ID.fullmatch(task_id):
            raise RolloutError("invalid Docker task identity")
        connection = _UnixHTTP("localhost")
        try:
            connection.request("GET", f"/{self._api_version()}/tasks/{task_id}")
            response = connection.getresponse()
            data = response.read(1024 * 1024 + 1)
            if response.status != 200 or len(data) > 1024 * 1024:
                raise RolloutError("Docker task inventory unavailable")
            value = json.loads(data)
            if not isinstance(value, dict):
                raise RolloutError("Docker task inventory invalid")
            return value
        except (OSError, http.client.HTTPException, ValueError):
            raise RolloutError("Docker task inventory unavailable") from None
        finally:
            connection.close()

    def wait(self, version: int) -> int:
        expected_id = self._wait_service_id
        expected_spec = self._wait_spec
        if expected_id is None or expected_spec is None:
            raise RolloutError("ingress update state is missing")
        latest_version = version
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            current = self.inspect()
            current_version = current.get("Version", {}).get("Index")
            if (current.get("ID") != expected_id or current.get("Spec") != expected_spec
                    or type(current_version) is not int or current_version < latest_version):
                raise RolloutError("ingress changed while waiting for tasks")
            latest_version = current_version
            state = (current.get("UpdateStatus") or {}).get("State")
            if state not in {"completed", "updating", None}:
                raise RolloutError("ingress update failed or rolled back")
            mode = expected_spec.get("Mode") or {}
            if "Global" in mode:
                constraints = (expected_spec.get("TaskTemplate", {}).get("Placement", {}) or {}).get("Constraints", [])
                if "node.hostname==__ai_stand_reset_disabled__" in constraints:
                    # A rollback can intentionally restore the clean-reset
                    # preimage, which has no eligible nodes. Global services
                    # have no UpdateStatus; confirm that all prior tasks have
                    # drained instead of waiting forever for a running task.
                    try:
                        task_ids = self._run(["service", "ps", "--no-trunc", "--quiet", expected_id]).decode(
                            "ascii", "strict").split()
                    except UnicodeError:
                        raise RolloutError("invalid disabled ingress task inventory") from None
                    if len(task_ids) != len(set(task_ids)) or any(
                            not profile_spec.ID.fullmatch(task_id) for task_id in task_ids):
                        raise RolloutError("invalid disabled ingress task identities")
                    active_states = {"new", "allocated", "pending", "assigned", "accepted", "preparing",
                                     "ready", "starting", "running", "remove"}
                    terminal_states = {"complete", "shutdown", "failed", "rejected", "orphaned"}
                    active = False
                    for task_id in task_ids:
                        task = self._task(task_id)
                        if task.get("ServiceID") != expected_id:
                            raise RolloutError("disabled ingress task ownership changed")
                        task_state = task.get("Status", {}).get("State")
                        if task_state in active_states:
                            active = True
                        elif task_state not in terminal_states:
                            raise RolloutError("disabled ingress task returned an unknown state")
                    if not active and state in {"completed", None}:
                        return latest_version
                    time.sleep(3)
                    continue
                # Docker Engine does not populate UpdateStatus for Global
                # services. Wait for one desired, running task on each expected
                # node, and bind readiness to the ConfigID in the new task spec.
                try:
                    task_ids = self._run(["service", "ps", "--no-trunc", "--quiet", "--filter",
                                          "desired-state=running", expected_id]).decode("ascii", "strict").split()
                except UnicodeError:
                    raise RolloutError("invalid ingress task inventory") from None
                if len(task_ids) != len(set(task_ids)) or any(
                        not profile_spec.ID.fullmatch(task_id) for task_id in task_ids):
                    raise RolloutError("invalid ingress task identities")
                expected_configs = {
                    item.get("ConfigID")
                    for item in (expected_spec.get("TaskTemplate", {}).get("ContainerSpec", {}).get("Configs") or [])
                    if isinstance(item, dict) and item.get("File", {}).get("Name") == profile_spec.TARGET
                    and isinstance(item.get("ConfigID"), str)
                }
                if len(expected_configs) != 1:
                    raise RolloutError("updated ingress config identity is missing")
                tasks_by_node: dict[str, dict] = {}
                retry_inventory = False
                for task_id in task_ids:
                    task = self._task(task_id)
                    if task.get("ServiceID") != expected_id:
                        raise RolloutError("ingress task ownership changed while waiting")
                    node = task.get("NodeID")
                    task_state = task.get("Status", {}).get("State")
                    if task.get("DesiredState") != "running" or node is None or task_state != "running":
                        if task_state in {"failed", "rejected", "orphaned"}:
                            raise RolloutError("ingress update failed or rolled back")
                        retry_inventory = True
                        continue
                    refs = task.get("Spec", {}).get("ContainerSpec", {}).get("Configs", [])
                    has_expected_config = any(
                        isinstance(ref, dict) and ref.get("ConfigID") in expected_configs
                        and ref.get("File", {}).get("Name") == profile_spec.TARGET
                        for ref in refs
                    )
                    if not has_expected_config:
                        retry_inventory = True
                        continue
                    if node in tasks_by_node:
                        retry_inventory = True
                        continue
                    tasks_by_node[node] = task
                if (not retry_inventory and set(tasks_by_node) == self.expected_nodes
                        and len(task_ids) == len(self.expected_nodes)):
                    return latest_version
            elif state == "completed":
                return latest_version
            time.sleep(3)
        raise RolloutError("ingress update timed out")

    def wait_current(self, inspection: dict) -> int:
        """Check a no-op deployment's current global tasks before route probes."""
        service_id = inspection.get("ID") if isinstance(inspection, dict) else None
        version = (inspection.get("Version") or {}).get("Index") if isinstance(inspection, dict) else None
        spec = inspection.get("Spec") if isinstance(inspection, dict) else None
        current = self.inspect()
        if (current.get("ID") != service_id or current.get("Spec") != spec
                or type(version) is not int or type(current.get("Version", {}).get("Index")) is not int
                or current["Version"]["Index"] < version):
            raise RolloutError("ingress changed before repeat-apply readiness check")
        self._wait_service_id = service_id
        self._wait_spec = copy.deepcopy(spec)
        return self.wait(current["Version"]["Index"])

    def _probe_failure_code(self, service: str) -> str:
        try:
            output = self._run(["service", "logs", "--raw", service]).decode("utf-8", "strict")
        except (UnicodeError, RolloutError):
            return "probe_task_failed"
        failures = re.findall(
            r"(?m)^AI_STAND_INGRESS_FAILURE (unknown|[a-z0-9]{25}) ([a-z_]{1,64})$", output)
        allowed_nodes = self.expected_nodes
        codes = {code for node, code in failures
                 if (node == "unknown" or node in allowed_nodes) and code in _INGRESS_PROBE_FAILURE_CODES}
        if len(codes) == 1:
            return next(iter(codes))
        if len(codes) > 1:
            return "probe_failed_on_multiple_checks"
        return "probe_task_failed"

    def probe_nodes(self, config_id: str, digest: str) -> dict[str, dict]:
        if not profile_spec.ID.fullmatch(config_id) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise RolloutError("invalid ingress observation request")
        service_id = self.inspect().get("ID")
        if not isinstance(service_id, str) or not profile_spec.ID.fullmatch(service_id):
            raise RolloutError("invalid managed ingress identity")
        name = self.stack + "-nginx-profile-probe-" + os.urandom(6).hex()
        # The inspected file comes from an immutable Swarm Config in a fresh
        # task. A healthy running Nginx task has started with that file; its
        # independently changing tenant map is not part of this digest.
        program = r'''import hashlib,json,subprocess,sys,time
def run(*args):
    return subprocess.check_output(['docker',*args],stderr=subprocess.DEVNULL,timeout=20).decode().strip()
def fail(node,code):
    print('AI_STAND_INGRESS_FAILURE',node,code,flush=True)
    raise SystemExit(1)
try:
    phase='wait_nginx_ready'
    try: node=run('info','--format','{{.Swarm.NodeID}}')
    except (OSError,subprocess.SubprocessError,ValueError): fail('unknown','docker_info_failed')
    digest=sys.argv[2]
    deadline=time.monotonic()+int(sys.argv[5])
    last_code='container_not_healthy'
    ready=None
    while time.monotonic()<deadline:
        try:
            ids=run('ps','--filter','label=com.docker.swarm.service.name='+sys.argv[1],
                    '--format','{{.ID}}').splitlines()
        except (OSError,subprocess.SubprocessError,ValueError):
            last_code='docker_ps_failed'
            time.sleep(2)
            continue
        if len(ids)!=1:
            last_code='no_ingress_container' if not ids else 'multiple_ingress_containers'
            time.sleep(2)
            continue
        try:
            item=json.loads(run('inspect',ids[0]))[0]
            state=item['State']
            health_state=state.get('Health',{}).get('Status')
            if state.get('Running') is not True or health_state!='healthy':
                time.sleep(2)
                continue
            task=item['Config']['Labels']['com.docker.swarm.task.id']
        except (OSError,subprocess.SubprocessError,ValueError,KeyError,IndexError,TypeError):
            last_code='docker_inspect_failed'
            time.sleep(2)
            continue
        try:
            content=subprocess.check_output(['docker','exec',ids[0],'cat','/etc/nginx/conf.d/ai-stand.conf'],
                                             stderr=subprocess.DEVNULL,timeout=20)
        except (OSError,subprocess.SubprocessError):
            last_code='nginx_config_exec_failed'
            time.sleep(2)
            continue
        if hashlib.sha256(content).hexdigest()!=sys.argv[2]:
            last_code='config_not_loaded'
            time.sleep(2)
            continue
        try:
            health=subprocess.run(['docker','exec',ids[0],'curl','--noproxy','*','--fail','--silent','--max-time','5',
                                   'http://127.0.0.1:8080/_ai-stand-health'],stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL,timeout=10)
        except subprocess.TimeoutExpired:
            last_code='health_endpoint_timeout'
            time.sleep(2)
            continue
        except (OSError,subprocess.SubprocessError):
            last_code='health_endpoint_unavailable'
            time.sleep(2)
            continue
        if health.returncode!=0 or health.stdout.strip()!=b'ok':
            last_code='health_endpoint_failed'
            time.sleep(2)
            continue
        ready=(ids[0],task)
        break
    if ready is None: fail(node,last_code)
    container,task=ready
    def check(host,path):
        command=['docker','exec',container,'curl','--noproxy','*','--insecure','--silent','--max-time','5',
                 '--output','/dev/null','--write-out','%{http_code}','--resolve',host+':443:127.0.0.1',
                 'https://'+host+path]
        try: result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
        except (OSError,subprocess.SubprocessError): return 127,'000'
        return result.returncode,result.stdout.decode()
    phase='active_route_marker'
    for component,host in json.loads(sys.argv[3]):
        route=['docker','exec',container,'curl','--noproxy','*','--insecure','--silent','--max-time','5',
               '--dump-header','-','--output','/dev/null','--write-out','\\n%{http_code}',
               '--resolve',host+':443:127.0.0.1','https://'+host+'/_ai-stand-route-check']
        try: result=subprocess.run(route,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
        except (OSError,subprocess.SubprocessError): fail(node,'route_probe_failed')
        try: lines=result.stdout.decode('ascii','strict').splitlines()
        except UnicodeError: fail(node,'route_marker_failed')
        headers=[line.lower() for line in lines[:-1]]
        if (result.returncode!=0 or not lines or lines[-1]!='204'
                or ('x-ai-stand-route: '+host.lower()) not in headers): fail(node,'route_marker_failed')
        phase='active_route_upstream'
        rc,code=check(host,'/')
        if rc!=0 or len(code)!=3 or not code.isdigit() or code in ('502','503','504'):
            curl_errors={6:'curl_dns',7:'curl_connect',28:'curl_timeout',35:'curl_tls',52:'curl_empty_reply',
                         55:'curl_send',56:'curl_recv'}
            status=code if rc==0 and code in ('000','502','503','504') else (curl_errors.get(rc,'curl_other') if rc!=0 else 'invalid_status')
            fail(node,'route_upstream_failed_'+component+'_'+status)
        phase='active_route_marker'
    phase='withdrawn_route'
    for host in json.loads(sys.argv[4]):
        rc,code=check(host,'/')
        if rc not in (35,52) or code!='000': fail(node,'withdrawn_route_reachable')
    phase='observation'
    print('AI_STAND_INGRESS_OBSERVATION',node,task,digest,flush=True)
except Exception:
    try: fail(node,'unexpected_'+phase)
    except NameError: fail('unknown','unexpected_probe_error')
'''
        self._run(["service", "create", "--detach=true", "--no-resolve-image", "--name", name,
                   "--label", "ai-stand.nginx-profile-probe=true", "--mode", "global-job",
                   "--constraint", "node.role==manager", "--restart-condition", "none",
                   "--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
                   "--entrypoint", "/usr/bin/python3", self.image, "-I", "-c", program, self.service, digest,
                   json.dumps(sorted(self.active_hosts.items())), json.dumps(sorted(self.withdrawn_hosts)),
                   str(self.timeout)])
        try:
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                ids = self._run(["service", "ps", "--no-trunc", "--quiet", name]).decode().split()
                if ids:
                    tasks = [self._task(task_id) for task_id in ids]
                    states = {t.get("NodeID"): t.get("Status", {}).get("State") for t in tasks}
                    if any(s in {"failed", "rejected", "orphaned"} for s in states.values()):
                        code = self._probe_failure_code(name)
                        raise RolloutError(f"INGRESS_PROBE_FAILED:{code}")
                    if (len(tasks) == len(self.expected_nodes) and set(states) == self.expected_nodes
                            and all(s == "complete" for s in states.values())):
                        break
                time.sleep(2)
            else:
                code = self._probe_failure_code(name)
                raise RolloutError(f"INGRESS_PROBE_TIMEOUT:{code}")
            logs = self._run(["service", "logs", "--raw", name]).decode("utf-8", "strict")
            lines = re.findall(r"(?m)^AI_STAND_INGRESS_OBSERVATION ([a-z0-9]{25}) ([a-z0-9]{25}) ([0-9a-f]{64})$", logs)
            evidence: dict[str, dict] = {}
            for node, task, observed in lines:
                if node in evidence or node not in self.expected_nodes or observed != digest:
                    raise RolloutError("duplicate or unexpected ingress task observation")
                value = self._task(task)
                refs = value.get("Spec", {}).get("ContainerSpec", {}).get("Configs", [])
                if (value.get("ServiceID") != service_id or value.get("NodeID") != node or value.get("DesiredState") != "running"
                        or value.get("Status", {}).get("State") != "running"
                        or not any(ref.get("ConfigID") == config_id
                                   and ref.get("File", {}).get("Name") == profile_spec.TARGET for ref in refs)):
                    raise RolloutError("ingress task is not running the requested Swarm Config")
                evidence[node] = {"task": task, "config": config_id, "digest": digest, "routesWithdrawn": True}
            if set(evidence) != self.expected_nodes:
                raise RolloutError("not every ingress node returned task-bound evidence")
            return evidence
        except (UnicodeError, KeyError, TypeError):
            raise RolloutError("invalid ingress probe output") from None
        finally:
            self._run(["service", "rm", name])

    def validate_services(self, names: list[str]) -> list[str]:
        names = list(names)
        openclaw_host = self.component_hosts.get("openclaw")
        if openclaw_host in self.withdrawn_hosts:
            for label in ("ai-stand.openclaw-tenant", "ai-stand.openclaw-sandbox"):
                try:
                    rows = self._run(["service", "ls", "--filter", f"label={label}", "--format", "{{.Name}}"])
                    discovered = rows.decode("utf-8", "strict").splitlines()
                except UnicodeError:
                    raise RolloutError("invalid OpenClaw tenant service inventory") from None
                for name in discovered:
                    if name and name not in names:
                        names.append(name)
        if any(name not in self._static_service_names() and not name.startswith(f"{self.stack}-openclaw_")
               for name in names):
            raise RolloutError("service is not an approved component service")
        if len(names) != len(set(names)):
            raise RolloutError("duplicate component service names")
        for name in names:
            if name.startswith(f"{self.stack}-openclaw_"):
                component = "openclaw"
            else:
                component = self._static_service_component(name)
            if (component in self.component_hosts
                    and self.component_hosts[component] not in self.withdrawn_hosts):
                raise RolloutError("service route has not been selected for withdrawal")
        try:
            existing = set(self._run(["service", "ls", "--format", "{{.Name}}"]).decode().splitlines())
        except UnicodeError:
            raise RolloutError("cannot enumerate component services") from None
        self._service_snapshots = {}
        for name in names:
            if name not in existing:
                continue
            value = self._json(["service", "inspect", name])
            labels = value[0].get("Spec", {}).get("Labels", {}) if isinstance(value, list) and value else {}
            if name.startswith(f"{self.stack}-openclaw_"):
                tenant_id = labels.get("ai-stand.openclaw-tenant") or labels.get("ai-stand.openclaw-sandbox")
                owned = (labels.get("com.docker.stack.namespace") == f"{self.stack}-openclaw"
                         and isinstance(tenant_id, str) and re.fullmatch(r"[0-9a-f]{24}", tenant_id))
            else:
                reconcile_name = (name[len(self.stack) + 1:]
                                  if name.startswith(self.stack + "_") else "")
                if reconcile_name in self._RECONCILE_COMPONENT:
                    owned = (labels.get("com.docker.stack.namespace") == self.stack
                             and labels.get("ai-stand.reconcile") == reconcile_name)
                else:
                    owned = labels.get("com.docker.stack.namespace") == self._service_stack(name)
            if (not isinstance(value, list) or len(value) != 1
                    or not owned
                    or not profile_spec.ID.fullmatch(value[0].get("ID", ""))
                    or type(value[0].get("Version", {}).get("Index")) is not int):
                raise RolloutError("component service ownership is not verified")
            mode = value[0].get("Spec", {}).get("Mode", {})
            replicated = mode.get("Replicated") if isinstance(mode, dict) else None
            container = (value[0].get("Spec", {}).get("TaskTemplate", {}).get("ContainerSpec", {}) or {})
            healthcheck = container.get("Healthcheck") or {}
            health = healthcheck.get("Test", []) if isinstance(healthcheck, dict) else []
            if (not isinstance(replicated, dict) or type(replicated.get("Replicas")) is not int
                    or not isinstance(health, list) or not health or health[0] not in {"CMD", "CMD-SHELL"}):
                raise RolloutError("component service has no supported replicated mode or healthcheck")
            self._service_snapshots[name] = value[0]
        return list(self._service_snapshots)

    def _static_service_names(self) -> set[str]:
        return ({f"{self.service_stack_overrides.get(suffix, self.stack)}_{suffix}"
                 for suffix in self._SERVICE_COMPONENT} |
                {f"{self.stack}_{suffix}" for suffix in self._RECONCILE_COMPONENT})

    def _static_service_component(self, name: str) -> str:
        for suffix, component in self._SERVICE_COMPONENT.items():
            if name == f"{self.service_stack_overrides.get(suffix, self.stack)}_{suffix}":
                return component
        for suffix, component in self._RECONCILE_COMPONENT.items():
            if name == f"{self.stack}_{suffix}":
                return component
        raise RolloutError("service is not an approved component service")

    def _service_stack(self, name: str) -> str:
        for suffix in self._SERVICE_COMPONENT:
            if name == f"{self.service_stack_overrides.get(suffix, self.stack)}_{suffix}":
                return self.service_stack_overrides.get(suffix, self.stack)
        if any(name == f"{self.stack}_{suffix}" for suffix in self._RECONCILE_COMPONENT):
            return self.stack
        raise RolloutError("service stack ownership is not configured")

    def stop_service(self, name: str) -> None:
        snapshot = self._service_snapshots.get(name)
        if snapshot is None:
            return
        current = self._service_inspect(name)
        snapshot_spec = snapshot["Spec"]
        if (current["ID"] != snapshot["ID"] or current["Version"]["Index"] != snapshot["Version"]["Index"]
                or current["Spec"] != snapshot_spec):
            raise RolloutError("component service changed before CAS stop")
        replicated = snapshot_spec.get("Mode", {}).get("Replicated")
        if not isinstance(replicated, dict) or type(replicated.get("Replicas")) is not int:
            raise RolloutError("component service has no supported replicated mode")
        stopped_spec = copy.deepcopy(snapshot_spec)
        stopped_spec["Mode"]["Replicated"]["Replicas"] = 0
        if replicated["Replicas"] == 0:
            self._stopped_specs[name] = stopped_spec
            return
        version = current["Version"]["Index"]
        try:
            stopped_version = self._update_service(snapshot["ID"], version, stopped_spec, "component stop")
        except Exception as error:
            recovered = self._service_inspect(name)
            if (recovered["ID"] == snapshot["ID"] and type(recovered["Version"]["Index"]) is int
                    and recovered["Version"]["Index"] > version and recovered["Spec"] == stopped_spec):
                stopped_version = recovered["Version"]["Index"]
            else:
                raise RolloutError("component CAS stop was not confirmed; full backup retained") from error
        self._stopped_specs[name] = stopped_spec
        self._wait_service_stopped(snapshot["ID"], stopped_spec, stopped_version)

    def _wait_service_stopped(self, service_id: str, expected_spec: dict, version: int) -> None:
        active_states = {"new", "allocated", "pending", "assigned", "accepted", "preparing",
                         "ready", "starting", "running"}
        terminal_states = {"complete", "shutdown", "failed", "rejected", "orphaned", "remove"}
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            current = self._service_inspect(service_id)
            if (current["ID"] != service_id or current["Spec"] != expected_spec
                    or type(current["Version"]["Index"]) is not int or current["Version"]["Index"] < version):
                raise RolloutError("component service changed while stopping")
            update = (current.get("UpdateStatus") or {}).get("State")
            if update not in {None, "completed", "updating"}:
                raise RolloutError("component service stop did not complete cleanly")
            if update == "updating":
                time.sleep(2)
                continue
            try:
                task_ids = self._run(["service", "ps", "--no-trunc", "--quiet", service_id]).decode("ascii", "strict").split()
            except UnicodeError:
                raise RolloutError("invalid component shutdown task inventory") from None
            if len(task_ids) != len(set(task_ids)) or any(not profile_spec.ID.fullmatch(task) for task in task_ids):
                raise RolloutError("invalid component shutdown task identities")
            active = False
            for task_id in task_ids:
                task = self._task(task_id)
                state = task.get("Status", {}).get("State")
                if task.get("ServiceID") != service_id:
                    raise RolloutError("component task ownership changed while stopping")
                if state in active_states:
                    active = True
                elif state not in terminal_states:
                    raise RolloutError("component shutdown task returned an unknown state")
            if not active:
                return
            time.sleep(2)
        raise RolloutError("component service tasks did not stop before timeout")

    def restore_services(self, names: list[str]) -> None:
        """Restore stopped services by version-CAS to their full pre-change specs."""
        self._restored_services = {}
        for name in reversed(names):
            snapshot = self._service_snapshots.get(name)
            if snapshot is None:
                continue
            current = self._service_inspect(name)
            if current["ID"] != snapshot["ID"]:
                raise RolloutError("component identity changed during recovery; backup retained")
            stopped_spec = self._stopped_specs.get(name)
            if current["Spec"] == snapshot["Spec"]:
                restored_version = current["Version"]["Index"]
            elif stopped_spec is not None and current["Spec"] == stopped_spec:
                version = current["Version"]["Index"]
                try:
                    restored_version = self._update_service(snapshot["ID"], version,
                                                            snapshot["Spec"], "component restore")
                except Exception as error:
                    recovered = self._service_inspect(name)
                    if (recovered["ID"] != snapshot["ID"] or recovered["Spec"] != snapshot["Spec"]
                            or type(recovered["Version"]["Index"]) is not int
                            or recovered["Version"]["Index"] <= version):
                        raise RolloutError("component full-spec CAS restore failed; backup retained") from error
                    restored_version = recovered["Version"]["Index"]
            else:
                raise RolloutError("component changed before CAS restore; backup retained")
            verified = self._service_inspect(name)
            if (verified["ID"] != snapshot["ID"] or verified["Spec"] != snapshot["Spec"]
                    or verified["Version"]["Index"] != restored_version):
                raise RolloutError("component full-spec restore could not be verified; backup retained")
            self._restored_services[name] = (snapshot["ID"], restored_version)

    def _restored_tasks(self, names: list[str]) -> dict[str, tuple[str, str]] | None:
        tasks: dict[str, tuple[str, str]] = {}
        for name in names:
            snapshot = self._service_snapshots.get(name)
            if snapshot is None:
                continue
            identity = self._restored_services.get(name)
            if identity is None:
                raise RolloutError("restored component identity is missing")
            inspected = self._json(["service", "inspect", name])
            if (not isinstance(inspected, list) or len(inspected) != 1
                    or (inspected[0].get("ID"), inspected[0].get("Version", {}).get("Index")) != identity
                    or inspected[0].get("Spec") != snapshot["Spec"]):
                raise RolloutError("restored component changed before health verification")
            spec = snapshot["Spec"]
            replicas = spec.get("Mode", {}).get("Replicated", {}).get("Replicas")
            health = spec.get("TaskTemplate", {}).get("ContainerSpec", {}).get("Healthcheck", {}).get("Test", [])
            if type(replicas) is not int or replicas < 0 or not health or health[0] not in {"CMD", "CMD-SHELL"}:
                raise RolloutError("restored component has no verifiable replicated health check")
            try:
                ids = self._run(["service", "ps", "--no-trunc", "--quiet", "--filter", "desired-state=running", identity[0]]).decode().split()
            except UnicodeError:
                raise RolloutError("invalid restored task inventory") from None
            if len(set(ids)) != len(ids) or any(not profile_spec.ID.fullmatch(item) for item in ids):
                raise RolloutError("invalid restored task identities")
            if len(ids) != replicas:
                return None
            for task_id in ids:
                task = self._task(task_id)
                node = task.get("NodeID")
                if (task.get("ServiceID") != identity[0] or node not in self.expected_nodes
                        or task.get("DesiredState") != "running"):
                    raise RolloutError("restored task identity changed")
                if task.get("Status", {}).get("State") != "running":
                    return None
                if task_id in tasks:
                    raise RolloutError("duplicate restored task")
                tasks[task_id] = (identity[0], node)
        return tasks

    def _probe_restored(self, tasks: dict[str, tuple[str, str]]) -> None:
        if not tasks:
            return
        name = self.stack + "-restore-health-" + os.urandom(6).hex()
        program = r'''import json,subprocess,sys,time
try:
    node=subprocess.check_output(['docker','info','--format','{{.Swarm.NodeID}}'],timeout=20).decode().strip()
    expected=json.loads(sys.argv[1]); deadline=time.monotonic()+int(sys.argv[2])
    for task,(service,owner) in expected.items():
        if owner!=node: continue
        while True:
            ids=subprocess.check_output(['docker','ps','--filter','label=com.docker.swarm.task.id='+task,'--format','{{.ID}}'],timeout=20).decode().split()
            if len(ids)==1:
                item=json.loads(subprocess.check_output(['docker','inspect',ids[0]],timeout=20))[0]
                labels=item['Config']['Labels']; state=item['State']
                if (labels.get('com.docker.swarm.task.id')==task and labels.get('com.docker.swarm.service.id')==service
                        and state.get('Running') is True and state.get('Health',{}).get('Status')=='healthy'):
                    break
            if time.monotonic()>=deadline: raise ValueError()
            time.sleep(2)
        print('AI_STAND_RESTORED_HEALTH',node,service,task,flush=True)
except Exception:
    raise SystemExit(1)
'''
        self._run(["service", "create", "--detach=true", "--no-resolve-image", "--name", name,
                   "--label", "ai-stand.restore-health-probe=true", "--mode", "global-job",
                   "--constraint", "node.role==manager", "--restart-condition", "none",
                   "--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
                   "--entrypoint", "/usr/bin/python3", self.image, "-I", "-c", program,
                   json.dumps(tasks, separators=(",", ":")), str(self.timeout)])
        try:
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                ids = self._run(["service", "ps", "--no-trunc", "--quiet", name]).decode().split()
                rows = [self._task(item) for item in ids]
                states = {row.get("NodeID"): row.get("Status", {}).get("State") for row in rows}
                if len(states) != len(rows) or any(state in {"failed", "rejected", "orphaned"} for state in states.values()):
                    raise RolloutError("restored health probe failed")
                if set(states) == self.expected_nodes and all(state == "complete" for state in states.values()):
                    break
                time.sleep(2)
            else:
                raise RolloutError("restored health probe timed out")
            logs = self._run(["service", "logs", "--raw", name]).decode("utf-8", "strict")
            lines = re.findall(r"(?m)^AI_STAND_RESTORED_HEALTH ([a-z0-9]{25}) ([a-z0-9]{25}) ([a-z0-9]{25})$", logs)
            expected = {(node, service, task) for task, (service, node) in tasks.items()}
            if len(lines) != len(expected) or set(lines) != expected:
                raise RolloutError("restored health evidence is incomplete or stale")
        except UnicodeError:
            raise RolloutError("invalid restored health probe output") from None
        finally:
            self._run(["service", "rm", name])

    def wait_restored_services(self, names: list[str]) -> None:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            tasks = self._restored_tasks(names)
            if tasks is not None:
                self._probe_restored(tasks)
                if self._restored_tasks(names) != tasks:
                    raise RolloutError("restored tasks changed after health verification")
                return
            time.sleep(2)
        raise RolloutError("restored component tasks did not become ready")


def _verify_ingress(adapter: Adapter, original: dict, minimum_version: int, config_id: str,
                    digest: str, nodes: set[str], expected_spec: dict | None = None) -> int:
    """Require task-bound route evidence and an unchanged live ServiceSpec."""
    if (type(minimum_version) is not int or minimum_version < 1
            or not profile_spec.ID.fullmatch(config_id)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(nodes, set) or not nodes):
        raise RolloutError("invalid ingress verification request")
    evidence = adapter.probe_nodes(config_id, digest)
    if not isinstance(evidence, dict) or set(evidence) != nodes:
        raise RolloutError("ingress readiness evidence does not cover every manager")
    seen_tasks: set[str] = set()
    for node, result in evidence.items():
        if (not isinstance(node, str) or not isinstance(result, dict)
                or not profile_spec.ID.fullmatch(result.get("task", ""))
                or result.get("task") in seen_tasks
                or result.get("config") != config_id
                or result.get("digest") != digest
                or result.get("routesWithdrawn") is not True):
            raise RolloutError("ingress readiness evidence is stale or incomplete")
        seen_tasks.add(result["task"])

    current = adapter.inspect()
    current_version = (current.get("Version") or {}).get("Index") if isinstance(current, dict) else None
    expected_identity = original.get("ID")
    required_spec = original.get("Spec") if expected_spec is None else expected_spec
    if (not isinstance(expected_identity, str) or current.get("ID") != expected_identity
            or type(current_version) is not int or current_version < minimum_version
            or current.get("Spec") != required_spec):
        raise RolloutError("ingress changed during readiness verification")
    return current_version


def rollout(adapter: Adapter, *, site: bytes, source_path: str, nodes: set[str],
            services_to_stop: list[str]) -> None:
    """Never stop a service without complete task-bound ingress observations.

    An adapter observation must come from the actual running task on the node,
    include the ConfigID and SHA-256 of the loaded site, and verify that the
    requested routes have been withdrawn. Missing or stale evidence fails
    before any service is stopped. Data, volumes and secrets are never removed.
    """
    if (not isinstance(site, bytes) or not site or len(site) > 512_000
            or not isinstance(nodes, set) or not nodes
            or any(not isinstance(n, str) or not n for n in nodes)
            or len(set(services_to_stop)) != len(services_to_stop)
            or any(not isinstance(n, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{1,127}", n)
                   for n in services_to_stop)):
        raise RolloutError("invalid ingress rollout inputs")
    digest = hashlib.sha256(site).hexdigest()
    name = "ai-stand-nginx-profile-" + digest[:24]
    pending = adapter.validate_services(services_to_stop)
    if pending is not None:
        services_to_stop = pending
    original = copy.deepcopy(adapter.inspect())
    prepare_transaction = getattr(adapter, "prepare_transaction", None)
    if callable(prepare_transaction):
        prepare_transaction(original)
    config_id = adapter.create_config(name, site)
    version, spec = profile_spec.prepare(
        original, config_id, name, source_path,
        active_hosts=getattr(adapter, "active_hosts", None),
    )
    update_needed = spec != original.get("Spec")
    if not update_needed and not services_to_stop:
        wait_current = getattr(adapter, "wait_current", None)
        if not callable(wait_current):
            raise RolloutError("INGRESS_REPEAT_APPLY_NOT_VERIFIABLE")
        try:
            current_version = wait_current(original)
            current_version = _verify_ingress(adapter, original, current_version, config_id, digest, nodes)
        except RolloutError as error:
            raise RolloutError(f"INGRESS_REPEAT_APPLY_FAILED:{error}") from error
        return
    prepare_quiesce = getattr(adapter, "prepare_quiesce", None)
    if callable(prepare_quiesce):
        prepare_quiesce()
    if getattr(adapter, "backup_path", None) is None:
        adapter.save_backup(original)
    quiesce = getattr(adapter, "quiesce", None)
    resume = getattr(adapter, "resume", None)
    if callable(quiesce):
        try:
            quiesce()
        except Exception as error:
            try:
                if callable(resume):
                    resume()
            except Exception as recovery_error:
                raise RolloutError(
                    "OpenClaw reconcile quiesce failed; reconcile recovery is incomplete; backup retained"
                ) from recovery_error
            raise RolloutError("OpenClaw reconcile could not be quiesced; ingress was not changed") from error
    committed_version = version

    def resume_reconcile() -> None:
        if callable(resume):
            resume()

    def restore_original_after_failed_rollout(cause: BaseException, expected_live_version: int | None = None) -> None:
        """Restore only if the live ServiceSpec is still exactly ours."""
        # If the update response was lost, use the inspected current version
        # for rollback CAS, but require the complete requested spec to be
        # present before touching it.
        try:
            current = adapter.inspect()
        except Exception as inspect_error:
            raise RolloutError("ingress state is unknown; original spec remains in protected backup") from inspect_error
        current_version = current.get("Version", {}).get("Index")
        if (current.get("Spec") == original.get("Spec") and type(current_version) is int
                and current_version >= version):
            return
        version_matches = (current_version > version if expected_live_version is None
                           and type(current_version) is int else
                           type(current_version) is int and current_version >= expected_live_version)
        if (type(current_version) is not int or not version_matches
                or current.get("Spec") != spec):
            raise RolloutError("ingress changed; original spec remains in protected backup") from cause
        try:
            rollback_version = adapter.update(current_version, original["Spec"])
        except Exception as rollback_error:
            # The Docker reply can be lost after the rollback was accepted.
            try:
                recovered = adapter.inspect()
            except Exception as inspect_error:
                raise RolloutError("ingress rollback is unknown; original spec remains in protected backup") from inspect_error
            rollback_version = recovered.get("Version", {}).get("Index")
            if (type(rollback_version) is not int or rollback_version <= current_version
                    or recovered.get("Spec") != original["Spec"]):
                raise RolloutError("ingress rollback failed; original spec remains in protected backup") from rollback_error
        if type(rollback_version) is not int or rollback_version <= current_version:
            raise RolloutError("ingress rollback could not be confirmed") from cause
        rollback_version = adapter.wait(rollback_version)
        recovered = adapter.inspect()
        if (recovered.get("Version", {}).get("Index") != rollback_version
                or recovered.get("Spec") != original["Spec"]):
            raise RolloutError("ingress rollback could not be confirmed; original spec remains in protected backup") from cause

    if update_needed:
        try:
            committed_version = adapter.update(version, spec)
        except Exception as error:
            restore_original_after_failed_rollout(error)
            resume_reconcile()
            raise RolloutError("ingress update failed; original specification restored") from error
        if type(committed_version) is not int or committed_version <= version:
            error = RolloutError("ingress CAS update did not confirm a new version")
            restore_original_after_failed_rollout(error)
            resume_reconcile()
            raise error
    try:
        if update_needed:
            committed_version = adapter.wait(committed_version)
        current_version = _verify_ingress(adapter, original, committed_version, config_id, digest, nodes,
                                          expected_spec=spec)
        committed_version = current_version
        current = adapter.inspect()
        if (current.get("ID") != original.get("ID")
                or current.get("Version", {}).get("Index") != committed_version
                or current.get("Spec") != spec):
            raise RolloutError("ingress changed after readiness verification")
        mark_committed = getattr(adapter, "mark_committed", None)
        if callable(mark_committed):
            mark_committed(current)
    except Exception as error:
        if update_needed:
            restore_original_after_failed_rollout(error, committed_version)
        resume_reconcile()
        code = _safe_ingress_failure_code(error)
        raise RolloutError(f"INGRESS_VALIDATION_FAILED:{code}; original specification restored") from error
    attempted: list[str] = []
    try:
        for service in services_to_stop:
            current = adapter.inspect()
            current_version = current.get("Version", {}).get("Index")
            if (current.get("Spec") != spec or type(current_version) is not int
                    or current_version < committed_version):
                raise RolloutError("ingress changed before component removal")
            committed_version = current_version
            # Include the current service: a failed Docker response may follow a
            # successful removal on the manager.
            attempted.append(service)
            adapter.stop_service(service)
            mark_committed = getattr(adapter, "mark_committed", None)
            if callable(mark_committed):
                mark_committed(adapter.inspect())
    except Exception as error:
        adapter.restore_services(attempted)
        adapter.wait_restored_services(attempted)
        if update_needed:
            try:
                restore_original_after_failed_rollout(error, committed_version)
            except RolloutError as recovery_error:
                raise RolloutError("services restored; ingress recovery incomplete; backup retained") from recovery_error
        resume_reconcile()
        raise RolloutError("component removal failed; services and ingress specifications restored") from error
    try:
        if getattr(adapter, "_keep_quiesced", False):
            complete_quiesce = getattr(adapter, "complete_quiesce", None)
            if callable(complete_quiesce):
                complete_quiesce()
        else:
            resume_reconcile()
        mark_committed = getattr(adapter, "mark_committed", None)
        if callable(mark_committed):
            mark_committed(adapter.inspect())
    except Exception as resume_error:
        try:
            adapter.restore_services(attempted)
            adapter.wait_restored_services(attempted)
            if update_needed:
                restore_original_after_failed_rollout(resume_error, committed_version)
            resume_reconcile()
        except Exception as recovery_error:
            raise RolloutError(
                "OpenClaw reconcile resume failed; ingress or component recovery is incomplete; backup retained"
            ) from recovery_error
        # Keep the recovery summary visible to the operator. Docker CLI stderr
        # and arbitrary exception text are deliberately excluded because they
        # may contain service configuration; RolloutError messages are fixed,
        # reviewed diagnostics emitted by this module.
        reason = (str(resume_error) if isinstance(resume_error, RolloutError)
                  else type(resume_error).__name__)
        raise RolloutError(
            "OpenClaw reconcile failed to resume; component services and ingress were restored; "
            f"resume reason: {reason}"
        ) from resume_error


def manager_nodes(docker: str, expected_names: set[str], timeout: int) -> set[str]:
    try:
        result = subprocess.run([docker, "node", "ls", "--filter", "role=manager", "--format", "{{.ID}}"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=timeout, text=True)
    except (OSError, subprocess.SubprocessError):
        raise RolloutError("cannot inspect Swarm managers") from None
    ids = result.stdout.splitlines()
    if not ids or any(not profile_spec.ID.fullmatch(node_id) for node_id in ids) or len(set(ids)) != len(ids):
        raise RolloutError("Swarm returned an invalid manager inventory")
    found: dict[str, str] = {}
    for node_id in ids:
        try:
            value = json.loads(subprocess.run([docker, "node", "inspect", node_id], stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE, check=True, timeout=timeout).stdout)
            if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
                raise ValueError
            item = value[0]
            name = item["Spec"]["Labels"]["ai-stand.node"]
            status = item["Status"]["State"]
            availability = item["Spec"]["Availability"]
            manager_status = item["ManagerStatus"]["Reachability"]
        except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
            raise RolloutError("Swarm manager labels or readiness could not be verified") from None
        if (not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name)
                or status.lower() != "ready" or availability.lower() != "active"
                or manager_status.lower() not in {"leader", "reachable"}):
            raise RolloutError("every ingress manager must be ready and active")
        if name in found:
            raise RolloutError("duplicate Swarm manager hostname")
        found[name] = node_id
    if set(found) != expected_names:
        raise RolloutError("Swarm managers do not match the installation profile")
    return set(found.values())


def render_site(template: Path, components: set[str], substitutions: dict[str, str]) -> bytes:
    if not template.is_file() or template.is_symlink():
        raise RolloutError("Nginx profile template is unavailable")
    try:
        text = route_profile.render(template.read_text(encoding="utf-8"), components)
    except (OSError, UnicodeError, ValueError):
        raise RolloutError("Nginx profile could not be rendered") from None
    for key, value in substitutions.items():
        if not re.fullmatch(r"[A-Z0-9_]+", key) or not re.fullmatch(r"[a-z0-9.-]+", value):
            raise RolloutError("invalid Nginx profile substitution")
        text = text.replace(f"@{key}@", value)
    if re.search(r"@[A-Z0-9_]+@", text):
        raise RolloutError("Nginx profile contains an unresolved placeholder")
    encoded = text.encode("utf-8")
    if not encoded or len(encoded) > 512_000 or b"\x00" in encoded or b"\r" in encoded:
        raise RolloutError("rendered Nginx profile is invalid")
    return encoded


def services_to_stop(components: set[str], stack: str,
                     service_stack_overrides: dict[str, str] | None = None,
                     reconciles: set[str] | None = None,
                     deferred_global_services: set[str] | None = None) -> list[str]:
    supported = {
        "authentik": ("authentik-postgresql", "authentik-redis", "authentik-server", "authentik-worker"),
        "agentgateway": ("agentgateway-postgres", "agentgateway", "openclaw-model-access-authorizer"),
        "openclaw": ("openclaw-gateway", "openclaw-reconcile"),
        "coder": ("coder", "coder-postgresql", "docker-socket-proxy-coder"),
        "gitea": ("gitea", "gitea-postgresql"),
        "openwebui": ("openwebui",),
        "portainer": ("portainer", "portainer-agent"),
        "certbot": ("cert-receiver",),
    }
    routed = set(route_profile.HOST_COMPONENT.values())
    unsupported = (routed - components) - set(supported)
    if unsupported:
        raise RolloutError("route withdrawal is not wired to service lifecycle for: " + ", ".join(sorted(unsupported)))
    overrides = service_stack_overrides or {}
    if (not isinstance(overrides, dict) or any(not isinstance(suffix, str) or suffix not in
            {item for values in supported.values() for item in values}
            or not isinstance(owner_stack, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", owner_stack)
            for suffix, owner_stack in overrides.items())):
        raise RolloutError("invalid component service stack overrides")
    selected_reconciles = (set(DockerAdapter._RECONCILE_COMPONENT) if reconciles is None
                           else reconciles)
    if (not isinstance(selected_reconciles, set)
            or selected_reconciles - set(DockerAdapter._RECONCILE_COMPONENT)):
        raise RolloutError("invalid reconcile selection")
    services = [f"{overrides.get(suffix, stack)}_{suffix}"
                for component, suffixes in supported.items()
                if component not in components for suffix in suffixes]
    services.extend(f"{stack}_{suffix}" for suffix in DockerAdapter._RECONCILE_COMPONENT
                    if suffix not in selected_reconciles)
    deferred = deferred_global_services or set()
    allowed_deferred = {f"{stack}_portainer-agent"} if "portainer" not in components else set()
    if (not isinstance(deferred, set) or not deferred <= allowed_deferred):
        raise RolloutError("only the exact unselected global Portainer Agent may be deferred to deploy CAS")
    services = [name for name in services if name not in deferred]
    return list(dict.fromkeys(services))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--components", required=True)
    parser.add_argument("--selected-components", required=True)
    parser.add_argument("--reconciles", default=",".join(DockerAdapter._RECONCILE_COMPONENT))
    parser.add_argument("--stack", required=True)
    parser.add_argument("--service", required=True)
    parser.add_argument("--quiesce-openclaw-reconcile", default="")
    parser.add_argument("--image", required=True)
    parser.add_argument("--backup-root", type=Path, required=True)
    parser.add_argument("--source-path", required=True)
    parser.add_argument("--node-names", required=True)
    parser.add_argument("--hosts-json", required=True)
    parser.add_argument("--component-hosts-json", required=True)
    parser.add_argument("--service-stack-overrides-json", default="{}")
    parser.add_argument("--defer-global-service", action="append", default=[])
    parser.add_argument("--cert-domain", required=True)
    parser.add_argument("--stop-services", default="")
    parser.add_argument("--transaction-id")
    parser.add_argument("--rollback-transaction")
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        components = set(args.components.split(","))
        selected_components = set(args.selected_components.split(","))
        reconciles = set(args.reconciles.split(",")) if args.reconciles else set()
        all_routes = set(route_profile.HOST_COMPONENT.values())
        if ("" in components or len(components) != len(args.components.split(","))
                or not components <= all_routes or not selected_components
                or "" in selected_components or not components <= selected_components):
            raise RolloutError("invalid component selection")
        hosts = json.loads(args.hosts_json)
        component_hosts = json.loads(args.component_hosts_json)
        service_stack_overrides = json.loads(args.service_stack_overrides_json)
        if (not isinstance(hosts, dict) or set(hosts) != all_routes
                or not isinstance(component_hosts, dict)
                or set(component_hosts) != {"authentik", "agentgateway", "openclaw", "coder", "gitea", "openwebui", "portainer"}
                or not isinstance(service_stack_overrides, dict)):
            raise RolloutError("invalid route host inventory")
        deferred_global_services = set(args.defer_global_service)
        if len(deferred_global_services) != len(args.defer_global_service):
            raise RolloutError("duplicate deferred global service")
        for values in (hosts, component_hosts):
            if any(not isinstance(k, str) or not isinstance(v, str) for k, v in values.items()):
                raise RolloutError("invalid route host inventory")
        enabled_routes = components & all_routes
        active_hosts = {key: value for key, value in hosts.items() if key in enabled_routes}
        withdrawn_hosts = {value for key, value in hosts.items() if key not in enabled_routes}
        rollback_mode = args.rollback_transaction is not None
        if rollback_mode:
            if not re.fullmatch(r"[a-f0-9]{48}", args.rollback_transaction) or args.transaction_id is not None:
                raise RolloutError("invalid ingress rollback transaction arguments")
            active_hosts, withdrawn_hosts = {}, set()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", args.cert_domain):
            raise RolloutError("invalid certificate domain")
        substitutions = {"STACK_NAME": args.stack, "CERT_DOMAIN": args.cert_domain}
        substitutions.update({
            "AUTHENTIK_HOST": hosts["authentik"], "OPENWEBUI_HOST": hosts["openwebui"],
            "PORTAINER_HOST": hosts["portainer"], "AGENTGATEWAY_HOST": hosts["agentgateway"],
            "GITEA_HOST": hosts["gitea"], "OPENCLAW_HOST": hosts["openclaw"],
            "CODER_HOST": hosts["coder"],
        })
        if not re.fullmatch(r"[a-z0-9.-]+", args.stack) or not re.fullmatch(r"[a-z0-9_-]+", args.service):
            raise RolloutError("invalid Swarm component identity")
        expected_reconcile = f"{args.stack}_openclaw-reconcile"
        if args.quiesce_openclaw_reconcile not in {"", expected_reconcile}:
            raise RolloutError("invalid OpenClaw reconcile service identity")
        if not args.backup_root.is_absolute() or not args.source_path.startswith("/"):
            raise RolloutError("backup and source paths must be absolute")
        expected_names = set(args.node_names.split(","))
        if len(expected_names) != len(args.node_names.split(",")) or not expected_names:
            raise RolloutError("invalid expected manager list")
        nodes = manager_nodes(args.docker, expected_names, args.timeout)
        stop_services = services_to_stop(selected_components, args.stack, service_stack_overrides, reconciles,
                                         deferred_global_services)
        if os.geteuid() != 0:
            raise RolloutError("ingress rollout must run as root")
        backup_info = args.backup_root.lstat()
        if (not args.backup_root.is_dir() or args.backup_root.is_symlink()
                or backup_info.st_uid != 0 or backup_info.st_mode & 0o077):
            raise RolloutError("ingress backup directory must be root-only")
        site = render_site(args.template, enabled_routes, substitutions)
        adapter = DockerAdapter(
            args.service, args.stack, args.image, args.backup_root, nodes, control_host="",
            withdrawn_hosts=withdrawn_hosts, component_hosts=component_hosts, active_hosts=active_hosts,
            service_stack_overrides=service_stack_overrides,
            quiesce_service=args.quiesce_openclaw_reconcile or None,
            transaction_id=args.transaction_id,
            docker=args.docker, timeout=args.timeout,
        )
        if rollback_mode:
            adapter.restore_transaction(args.rollback_transaction)
        else:
            rollout(adapter, site=site, source_path=args.source_path, nodes=nodes, services_to_stop=stop_services)
    except (OSError, ValueError, RolloutError) as error:
        print(f"nginx profile rollout: {error}", file=sys.stderr)
        return 1
    print("Nginx profile routes verified on all Swarm ingress nodes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
