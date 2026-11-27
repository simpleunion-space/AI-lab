#!/usr/bin/env python3
"""Prepare an ai-stand Ubuntu host without replacing existing host state.

Only missing standard packages, Docker Engine, ai-stand-owned directories,
firewalld rules, and declared Swarm node labels are managed. Accelerator
drivers, kernel packages, existing storage contents, Docker data, and an active
Swarm are never removed or reset. System Nginx is never installed/stopped.
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.request
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

try:
    from host_preflight import HostPreflightError, inspect_host, validate_state
except ImportError:
    from tools.host_preflight import HostPreflightError, inspect_host, validate_state


BASE_PACKAGES = (
    "ca-certificates", "curl", "firewalld", "gnupg", "iproute2", "iptables",
    "jq", "openssl", "pciutils", "util-linux",
)
DOCKER_PACKAGES = ("docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin")
DOCKER_KEY_URL = "https://download.docker.com/linux/ubuntu/gpg"
DOCKER_KEY_FINGERPRINT = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
DOCKER_SOURCE = "Types: deb\nURIs: https://download.docker.com/linux/ubuntu\nSuites: {codename}\nComponents: stable\nSigned-By: /etc/apt/keyrings/docker.asc\nArchitectures: {arch}\n"
SWARM_TCP_PORTS = (2377, 7946)
SWARM_UDP_PORTS = (7946, 4789)
SWARM_ESP_PROTOCOL = "esp"
TECH_PORTS = (18789, 9443, 18080, 19001, 9001, 4000, 17080, 18082)
PROFILE_TECH_COMPONENTS = frozenset({"authentik", "agentgateway", "openwebui", "openclaw", "coder",
                                    "gitea", "portainer", "jira-mcp", "confluence-mcp", "imap-mcp",
                                    "webdav-mcp", "exchange-mcp"})
FIREWALL_RULE_MARKER = "ai-stand-host-prepare:v1"
FIREWALL_STATE = Path("/etc/ai-stand/host-firewall.json")
FIREWALL_HELPER_DIR = Path("/usr/local/lib/ai-stand-host-firewall")
FIREWALL_UNIT = Path("/etc/systemd/system/ai-stand-host-firewall.service")
LEGACY_FIREWALL_UNIT = Path("/etc/systemd/system/ai-stand-firewall.service")
LEGACY_FIREWALL_HELPER = Path("/usr/local/sbin/ai-stand-firewall")


class PrepareError(RuntimeError):
    pass


def run(command: list[str], *, input_text: str | None = None, check: bool = True) -> str:
    try:
        result = subprocess.run(command, input=input_text, text=True, capture_output=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PrepareError(f"не удалось выполнить {command[0]}") from exc
    if check and result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise PrepareError(f"команда {command[0]} завершилась с кодом {result.returncode}: {detail[:500]}")
    return result.stdout.strip()


def _os_release() -> dict[str, str]:
    values: dict[str, str] = {}
    for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key] = value.strip().strip('"')
    if values.get("ID") != "ubuntu" or not re.fullmatch(r"[a-z]+", values.get("VERSION_CODENAME", "")):
        raise PrepareError("подготовка поддерживает только Ubuntu с VERSION_CODENAME")
    arch = platform.machine()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(arch, arch)
    if arch not in {"amd64", "arm64"}:
        raise PrepareError(f"архитектура Ubuntu не поддерживается Docker repo: {arch}")
    return {"codename": values["VERSION_CODENAME"], "arch": arch}


def _installed_packages() -> set[str]:
    output = run(["dpkg-query", "-W", "-f=${binary:Package} ${db:Status-Status}\\n"], check=False)
    return {line.split()[0].split(":", 1)[0] for line in output.splitlines()
            if len(line.split()) == 2 and line.split()[1] == "installed"}


def ensure_timezone(value: str) -> None:
    """Apply the profile timezone when systemd exposes timezone management."""
    if not isinstance(value, str) or not value or value.startswith("/") or ".." in value.split("/"):
        raise PrepareError("некорректный часовой пояс профиля")
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as error:
        raise PrepareError("часовой пояс профиля не установлен") from error
    if not shutil.which("timedatectl"):
        return
    current = run(["timedatectl", "show", "--property=Timezone", "--value"], check=False)
    if current and current != value:
        run(["timedatectl", "set-timezone", value])


def install_packages() -> None:
    if run(["systemctl", "is-active", "ufw"], check=False) == "active":
        raise PrepareError("UFW активен; настройка firewalld остановлена, существующий firewall не изменён")
    os_info = _os_release()
    installed = _installed_packages()
    missing_base = [name for name in BASE_PACKAGES if name not in installed]
    docker_present = bool({"docker-ce", "docker.io"} & installed) or shutil.which("docker") is not None
    docker_cli = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=30) if shutil.which("docker") else None
    if docker_cli and docker_cli.returncode:
        raise PrepareError("Docker установлен, но daemon недоступен; автоматический restart запрещён")
    if not docker_present:
        if Path("/var/lib/docker").exists() or Path("/etc/docker/daemon.json").exists():
            raise PrepareError("Docker data/config найдены без установленного Docker; установка остановлена для сохранения состояния")
        missing_base = list(dict.fromkeys([*missing_base, "gnupg", "curl", "ca-certificates"]))
    if missing_base:
        run(["apt-get", "update"])
        run(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends", *missing_base])

    if not docker_present:
        # Do not remove conflicting runtimes or use apt upgrade. Only add the
        # official Docker source and install Docker CE packages if absent.
        source_path = Path("/etc/apt/sources.list.d/docker.sources")
        if source_path.exists():
            source_text = source_path.read_text(encoding="utf-8")
            if "download.docker.com/linux/ubuntu" not in source_text:
                raise PrepareError("docker.sources уже занят другим репозиторием")
        keyring = Path("/etc/apt/keyrings/docker.asc")
        if not keyring.exists():
            with urllib.request.urlopen(DOCKER_KEY_URL, timeout=30) as response:
                key = response.read()
            Path("/etc/apt/keyrings").mkdir(mode=0o755, parents=True, exist_ok=True)
            temp_key = keyring.with_suffix(".asc.tmp")
            temp_key.write_bytes(key)
            temp_key.chmod(0o644)
            temp_key.replace(keyring)
        fingerprints = run(["gpg", "--show-keys", "--with-colons", str(keyring)])
        found_fingerprints = {line.split(":")[9] for line in fingerprints.splitlines()
                              if line.startswith("fpr:") and len(line.split(":")) > 9}
        if DOCKER_KEY_FINGERPRINT not in found_fingerprints:
            raise PrepareError("fingerprint Docker APT key не совпадает с доверенным")
        if not source_path.exists():
            source_path.write_text(DOCKER_SOURCE.format(**os_info), encoding="utf-8")
            source_path.chmod(0o644)
        else:
            existing_source = source_path.read_text(encoding="utf-8")
            if f"Suites: {os_info['codename']}" not in existing_source or f"Architectures: {os_info['arch']}" not in existing_source:
                raise PrepareError("Docker APT source уже настроен для другого Ubuntu codename/architecture")
        run(["apt-get", "update"])
        run(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
             "--no-install-recommends", *DOCKER_PACKAGES])
        run(["systemctl", "enable", "--now", "docker"])
    elif docker_cli is None or run(["systemctl", "is-active", "docker"], check=False) != "active":
        raise PrepareError("Docker CLI отвечает, но systemd service не active; автоматический restart запрещён")


def _validate_profile(profile: dict, node_name: str) -> tuple[dict, dict, dict]:
    node = profile.get("nodes", {}).get(node_name)
    if not isinstance(node, dict):
        raise PrepareError(f"узел отсутствует в профиле: {node_name}")
    storage = {**profile.get("storage", {}), **node.get("storage", {})}
    root = storage.get("root")
    if not isinstance(root, str) or not root.startswith("/") or ".." in PurePosixPath(root).parts:
        raise PrepareError("storage.root должен быть безопасным абсолютным путём")
    return node, storage, profile.get("nodes", {})


def _create_owned_directory(path: Path, uid: int, gid: int, mode: int) -> None:
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_dir():
            raise PrepareError(f"путь данных существует, но не является обычным каталогом: {path}")
        return  # preserve existing owner, mode, and data byte-for-byte
    path.mkdir(mode=mode, parents=False)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


class _UnixDockerConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str = "/var/run/docker.sock"):
        super().__init__("localhost", timeout=60)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


def _docker_swarm_join(token: str, host_ip: str, peer_ip: str) -> None:
    """Join through the Engine API so the secret token never enters argv or logs."""
    body = json.dumps({
        "ListenAddr": f"{host_ip}:2377",
        "AdvertiseAddr": f"{host_ip}:2377",
        "DataPathAddr": host_ip,
        "RemoteAddrs": [f"{peer_ip}:2377"],
        "JoinToken": token,
    }, separators=(",", ":"))
    connection = _UnixDockerConnection()
    try:
        connection.request("POST", "/v1.41/swarm/join", body=body,
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        response.read()
        if response.status < 200 or response.status >= 300:
            raise PrepareError(f"Docker Engine Swarm join failed with HTTP {response.status}; response suppressed")
    except PrepareError:
        raise
    except (OSError, http.client.HTTPException) as exc:
        raise PrepareError("Docker Engine Swarm join request failed; details suppressed") from exc
    finally:
        connection.close()


def prepare_storage(profile: dict, node_name: str) -> None:
    validate_storage(profile, node_name)
    node, storage, _nodes = _validate_profile(profile, node_name)
    root = Path(storage["root"])
    uid, gid = int(storage.get("uid", 10000)), int(storage.get("gid", 20000))
    candidates = _storage_directories(profile, node_name, uid, gid)
    for relative, owner_uid, owner_gid, mode in candidates:
        _create_owned_directory(root / relative, owner_uid, owner_gid, mode)
    secrets_dir = root / "_secrets"
    metadata = secrets_dir.stat()
    if (metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o777) != (0, 0, 0o700):
        raise PrepareError(f"protected secrets directory has unexpected owner/mode: {secrets_dir}; preserving it")


def _storage_directories(profile: dict, node_name: str, uid: int, gid: int) -> list[tuple[str, int, int, int]]:
    placement = profile.get("servicePlacement")
    if not isinstance(placement, dict):
        raise PrepareError("inventory service placement is required for storage preparation")

    def hosts(component):
        return {host for service in placement.get(component, {}).values() for host in service["nodes"]}

    result: list[tuple[str, int, int, int]] = [
        ("_backups", 0, 0, 0o750), ("_secrets", 0, 0, 0o700), ("ai-stand-data", 0, 0, 0o700),
        ("ai-stand-data/nginx-swarm", 0, 0, 0o755),
        ("ai-stand-data/nginx-swarm/sites", 0, 0, 0o755),
        ("ai-stand-data/installation-overrides", 0, 0, 0o700),
        ("ai-stand-data/openclaw-tenants", 0, 0, 0o700),
        ("ai-stand-data/openclaw-tenants/routes", 0, 0, 0o755),
        ("ai-stand-data/openclaw-tenants/model-access", 0, 0, 0o755),
        ("ai-stand-data/openclaw-tenants/model-access-keys", 0, 0, 0o700),
        ("ai-stand-data/openclaw-tenants/sandbox-ssh", 0, 0, 0o700),
    ]
    component_dirs = {
        "authentik": ("postgresql", "redis", "server", "server/data", "server/templates"),
        "agentgateway": ("postgres", "server"),
        "openwebui": ("server",),
        "openclaw": ("gateway", "sandboxes"),
        "coder": ("server", "postgres"),
        "gitea": ("gitea", "gitea/data", "gitea/config", "gitea/postgres", "gitea/backups"),
        "portainer": ("server",),
        "certbot": (),
    }
    components = set(profile.get("components", []))
    portainer = placement.get("portainer", {}).get("portainer", {}).get("nodes", [])
    for component, subdirs in component_dirs.items():
        members = portainer if component == "portainer" else hosts(component)
        if component not in components or node_name not in members:
            continue
        result.append((f"{component}-data", uid, gid, 0o750))
        result.extend((f"{component}-data/{subdir}", uid, gid,
                       0o700 if subdir.endswith("backups") else 0o750) for subdir in subdirs)
    if "nginx" in components and node_name in hosts("authentik"):
        result.append(("authentik-data/icons", uid, gid, 0o750))
    model_instances = profile.get("inference", {}).get("instances", {})
    model_roots = [instance["data"] for instance in model_instances.values() if instance["node"] == node_name]
    if model_roots and "llama-cpp" in components:
        # The model provisioner verifies these parents as root controlled;
        # runtime-writable model/state leaves remain owned by the service.
        result.append(("llamacpp-data", 0, 0, 0o755))
        for relative in model_roots:
            path = PurePosixPath(relative)
            if not path.parts or path.parts[0] != "llamacpp-data" or ".." in path.parts or str(path) != relative:
                raise PrepareError("inventory model data directory is unsafe")
            result.append((relative, 0, 0, 0o755))
            result.extend((f"{relative}/{leaf}", uid, gid, 0o750) for leaf in ("models", "state"))
    if any(node_name in hosts(name) for name in components if name.endswith("-mcp")):
        result.extend((("readonly-mcp-data", 0, 0, 0o700), ("readonly-mcp-data/reconciler", 0, 0, 0o700)))
    # Parents are created before children and receive the same ownership as
    # the specific service subtree. Existing parent directories remain intact.
    expanded: dict[str, tuple[int, int, int]] = {}
    for relative, owner_uid, owner_gid, mode in result:
        parts = PurePosixPath(relative).parts
        for index in range(1, len(parts) + 1):
            current = "/".join(parts[:index])
            expanded.setdefault(current, (owner_uid, owner_gid, mode))
    return [(path, *metadata) for path, metadata in expanded.items()]


def validate_storage(profile: dict, node_name: str) -> None:
    node, storage, _nodes = _validate_profile(profile, node_name)
    root = Path(storage["root"])
    if not root.is_dir() or root.is_symlink():
        raise PrepareError(f"storage root отсутствует или не является обычным каталогом: {root}; каталог автоматически не создаётся")
    required_mountpoints = storage.get("requiredMountpoints", [])
    if not isinstance(required_mountpoints, list):
        raise PrepareError("storage.requiredMountpoints должен быть списком абсолютных путей")
    for mountpoint in required_mountpoints:
        if (not isinstance(mountpoint, str) or not mountpoint.startswith("/")
                or ".." in PurePosixPath(mountpoint).parts):
            raise PrepareError("storage.requiredMountpoints содержит небезопасный путь")
        path = Path(mountpoint)
        if not path.is_dir() or not path.is_mount():
            raise PrepareError(f"обязательная точка монтирования отсутствует: {mountpoint}")
    roots = [root / relative for relative, _uid, _gid, _mode
             in _storage_directories(profile, node_name, int(storage.get("uid", 10000)),
                                     int(storage.get("gid", 20000)))]
    for path in roots:
        if path.is_symlink() or (path.exists() and not path.is_dir()):
            raise PrepareError(f"путь данных конфликтует с существующим объектом: {path}; ничего не менялось")
    secrets_dir = root / "_secrets"
    if secrets_dir.exists():
        metadata = secrets_dir.stat()
        if (metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o777) != (0, 0, 0o700):
            raise PrepareError(f"protected secrets directory has unexpected owner/mode: {secrets_dir}; preserving it")


def _swarm_info() -> dict:
    return json.loads(run(["docker", "info", "--format", "{{json .Swarm}}" ]))


def ensure_swarm_membership(profile: dict, node_name: str, host_ip: str,
                            manager_address: str, new_host: bool, join_token: str | None) -> tuple[str, bool]:
    node, _storage, _nodes = _validate_profile(profile, node_name)
    if host_ip != node["address"] or ipaddress.ip_address(host_ip).version != 4:
        raise PrepareError("the local Swarm address must match the inventory IPv4 address")
    hostname = run(["docker", "info", "--format", "{{.Name}}"])
    if hostname != node.get("swarmName"):
        raise PrepareError(f"Docker node name {hostname!r} не совпадает с профилем {node.get('swarmName')!r}")
    info = _swarm_info()
    state = info.get("LocalNodeState")
    changed = False
    if state == "inactive":
        if not new_host:
            raise PrepareError("существующий узел не состоит в Swarm; требуется --new-host для явного join/init")
        if node_name == profile.get("deploymentNode"):
            if node.get("role") != "manager":
                raise PrepareError("the inventory deployment node must be a manager")
            run(["docker", "swarm", "init", "--advertise-addr", host_ip,
                 "--listen-addr", f"{host_ip}:2377", "--data-path-addr", host_ip])
        else:
            if not join_token or ipaddress.ip_address(manager_address).version != 4:
                raise PrepareError("the designated manager address and a role-specific join token are required")
            _docker_swarm_join(join_token, host_ip, manager_address)
        changed = True
        info = _swarm_info()
        state = info.get("LocalNodeState")
    if (state != "active" or info.get("ControlAvailable") is not (node.get("role") == "manager")
            or not re.fullmatch(r"[a-z0-9]{25}", str(info.get("NodeID")))):
        raise PrepareError("the local Swarm membership must match its inventory role")
    return info["NodeID"], changed


def ensure_swarm_labels(profile: dict, node_name: str, node_id: str) -> bool:
    node, _storage, _nodes = _validate_profile(profile, node_name)
    if not isinstance(node_id, str) or not re.fullmatch(r"[a-z0-9]{25}", node_id):
        raise PrepareError("Swarm node ID is invalid")
    inspected = json.loads(run(["docker", "node", "inspect", node_id, "--format", "{{json .}}" ]))
    if (inspected.get("ID") != node_id or inspected.get("Description", {}).get("Hostname") != node["swarmName"]
            or inspected.get("Spec", {}).get("Role") != node.get("role")
            or inspected.get("Status", {}).get("State") != "ready"):
        raise PrepareError("manager cannot prove the configured ready node and role")
    labels = {"ai-stand.node": node_name, "ai-stand.role": str(node.get("role", "manager"))}
    labels.update({str(key): str(value).lower() if isinstance(value, bool) else str(value)
                   for key, value in node.get("labels", {}).items()})
    installed = inspected["Spec"].get("Labels") or {}
    if installed.get("ai-stand.node", node_name) != node_name:
        raise PrepareError("the selected node already owns another installation alias")
    changes: list[str] = []
    owned_labels = {key for host in profile["nodes"].values() for key in host.get("labels", {})}
    obsolete_labels = [key for key in sorted(owned_labels - labels.keys())
                       if key.startswith("ai-stand.") and installed.get(key) in {"false", "true"}]
    for key in obsolete_labels:
        changes.extend(["--label-rm", key])
    for key, value in labels.items():
        if installed.get(key) != value:
            changes.extend(["--label-add", f"{key}={value}"])
    if changes:
        run(["docker", "node", "update", *changes, node_id])
    # Verify exact values, while preserving unrelated labels.
    updated = json.loads(run(["docker", "node", "inspect", node_id, "--format", "{{json .Spec.Labels}}" ])) or {}
    if any(updated.get(key) != value for key, value in labels.items()) or any(key in updated for key in obsolete_labels):
        raise PrepareError("Swarm label verification failed")
    return bool(changes)


def configure_firewall(trusted_cidrs: list[str], peer_ips: list[str], *, require_ipv6_hook: bool = False) -> None:
    if not trusted_cidrs:
        raise PrepareError("нужен хотя бы один --trusted-cidr; firewall без доверенной сети не менялся")
    _validate_network_inputs(trusted_cidrs, peer_ips)
    legacy_helper = _legacy_firewall_helper_is_present()
    if legacy_helper:
        if len(peer_ips) != 1:
            raise PrepareError("the legacy host firewall requires an explicit migration before changing cluster topology")
        run(["systemctl", "enable", "--now", "ai-stand-firewall.service"])
        # Encrypted Swarm overlays need IPsec ESP in addition to UDP/4789.
        # The legacy iptables helper only manages TCP published ports; add
        # this peer-scoped rule through firewalld without replacing its rules.
        rule = _swarm_esp_peer_rule(peer_ips[0])
        _ensure_firewall_setting(["--query-rich-rule", rule],
                                 [f"--add-rich-rule={rule}"], "ai-stand")
        return
    firewall_state = _read_managed_firewall_state()
    managed_state = firewall_state is not None
    zones_before = _existing_firewalld_zones()
    _validate_firewalld_zone_ownership(zones_before, managed_state, state=firewall_state)
    if (zones_before & {"ai-stand", "ai-stand-peer"} and firewall_state is not None
            and (set(firewall_state.get("trustedCidrs", [])) != set(trusted_cidrs)
                 or set(_state_peers(firewall_state)) != set(peer_ips))):
        raise PrepareError("firewalld owner inputs changed; preserving existing managed zones")
    _validate_existing_managed_chains(managed_state)
    run(["systemctl", "enable", "--now", "firewalld"])
    permanent_zones = _firewalld_zones(permanent=True)
    runtime_zones = _firewalld_zones(permanent=False)
    _validate_firewalld_zone_ownership(permanent_zones, managed_state, state=firewall_state,
                                       zone_reader=lambda name: _read_firewalld_zone(name, permanent=True))
    _validate_firewalld_zone_ownership(runtime_zones, managed_state, state=firewall_state,
                                       zone_reader=lambda name: _read_firewalld_zone(name, permanent=False))
    _write_firewall_state(trusted_cidrs, peer_ips)
    for zone in ("ai-stand", "ai-stand-peer"):
        if zone not in permanent_zones:
            run(["firewall-cmd", "--permanent", f"--new-zone={zone}"])
        if zone not in runtime_zones:
            run(["firewall-cmd", f"--new-zone={zone}"])
    for cidr in trusted_cidrs:
        _ensure_firewall_setting(["--query-source", cidr], [f"--add-source={cidr}"], "ai-stand")
    for service in ("ssh", "http", "https"):
        _ensure_firewall_setting(["--query-service", service], [f"--add-service={service}"], "ai-stand")
    for peer in peer_ips:
        _ensure_firewall_setting(["--query-source", f"{peer}/32"],
                                 [f"--add-source={peer}/32"], "ai-stand-peer")
    for rule in sorted(_swarm_peer_rules(peer_ips)):
        _ensure_firewall_setting(["--query-rich-rule", rule], [f"--add-rich-rule={rule}"], "ai-stand-peer")
    # Apply only to these managed zones in both configurations. A global
    # reload would discard runtime-only changes made by other operators.
    persisted = persist_docker_user_helper(trusted_cidrs, peer_ips)
    if not persisted:
        run(["systemctl", "enable", "--now", "ai-stand-firewall.service"])
        return
    apply_docker_user_rules(trusted_cidrs, managed_state=True,
                            active_ipv6_technical_publishing=(lambda: True) if require_ipv6_hook else _ipv6_technical_exposure)


def _command_status(command: list[str]) -> int:
    try:
        return subprocess.run(command, text=True, capture_output=True, timeout=30).returncode
    except (OSError, subprocess.SubprocessError) as exc:
        raise PrepareError(f"не удалось проверить firewall command {command[0]}") from exc


def _ensure_jump(binary: str, parent: str, child: str, execute=run, command_status=_command_status) -> None:
    while True:
        status = command_status([binary, "-w", "-C", parent, "-j", child])
        if status == 1:
            break
        if status != 0:
            raise PrepareError(f"could not query iptables jump from {parent} to {child}")
        execute([binary, "-w", "-D", parent, "-j", child])
    execute([binary, "-w", "-I", parent, "1", "-j", child])


def _chain_rules(binary: str, chain: str) -> list[str]:
    return run([binary, "-w", "-S", chain]).splitlines()


def _published_technical_ports() -> set[int]:
    services = [name for name in run(["docker", "service", "ls", "--format", "{{.Name}}"])
                .splitlines() if name]
    result: set[int] = set()
    for service in services:
        raw = run(["docker", "service", "inspect", service,
                   "--format", "{{json .Endpoint.Spec.Ports}}"])
        try:
            published = json.loads(raw or "null") or []
        except json.JSONDecodeError as exc:
            raise PrepareError("cannot verify IPv6 published service ports; preserving firewall state") from exc
        result.update(int(port.get("PublishedPort", 0)) for port in published
                      if int(port.get("PublishedPort", 0)) in TECH_PORTS)
    return result


def _ipv6_technical_exposure() -> bool | None:
    """Return whether active Swarm technical publications can be reached over IPv6.

    ``None`` means host/daemon configuration did not prove either exposure or
    IPv4-only operation, so callers must fail closed if ip6tables lacks a hook.
    """
    if not shutil.which("docker"):
        return False
    published = _published_technical_ports()
    if not published:
        return False
    try:
        ingress = json.loads(run(["docker", "network", "inspect", "ingress", "--format", "{{json .EnableIPv6}}" ]))
        v6_sockets = run(["ss", "-6", "-H", "-ltnp"])
        global_addresses = run(["ip", "-6", "addr", "show", "scope", "global"])
        ipv6_enabled = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").read_text().strip() != "1"
        config_path = Path("/etc/docker/daemon.json")
        daemon = json.loads(config_path.read_text(encoding="utf-8")) if config_path.exists() else {}
    except (PrepareError, OSError, json.JSONDecodeError, TypeError):
        return None
    socket_ports: set[int] = set()
    for line in v6_sockets.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        port_text = fields[3].rsplit(":", 1)[-1].rstrip("]")
        if port_text.isdigit() and int(port_text) in published:
            socket_ports.add(int(port_text))
    return classify_ipv6_technical_exposure(published, ingress, daemon,
                                            bool(global_addresses.strip()), socket_ports,
                                            ipv6_enabled)


def _profile_may_publish_technical_ports(profile: dict) -> bool | None:
    components = profile.get("components")
    if not isinstance(components, list) or any(not isinstance(item, str) for item in components):
        return None
    if set(components) - PROFILE_TECH_COMPONENTS - {"nginx", "certbot", "llama-cpp"}:
        return None
    return bool(PROFILE_TECH_COMPONENTS.intersection(components))


def _host_ipv6_capability() -> bool | None:
    try:
        disabled = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").read_text(encoding="ascii").strip()
    except OSError:
        return None
    if disabled == "1":
        return False
    if disabled == "0":
        return True
    return None


def classify_ipv6_technical_exposure(published: set[int], ingress_ipv6: bool | None,
                                     daemon: dict, has_global_address: bool,
                                     socket_ports: set[int], ipv6_enabled: bool | None) -> bool | None:
    if not isinstance(daemon, dict):
        return None
    if not published or ipv6_enabled is False:
        return False
    if published & socket_ports:
        return True
    if ingress_ipv6 is True or daemon.get("ipv6") is True:
        return True
    userland_proxy = daemon.get("userland-proxy", True)
    if not isinstance(userland_proxy, bool) or not isinstance(ingress_ipv6, bool) or ipv6_enabled is None:
        return None
    if userland_proxy and has_global_address:
        return True
    if has_global_address is False or (ingress_ipv6 is False and daemon.get("ipv6", False) is False and not userland_proxy):
        return False
    return None


def _preflight_ipv6_hook(*, require_ipv6_hook: bool = False) -> None:
    exposure = _ipv6_technical_exposure()
    if require_ipv6_hook:
        exposure = True
    if shutil.which("docker"):
        if not shutil.which("iptables") or _command_status(["iptables", "-w", "-S", "DOCKER-USER"]) != 0:
            raise PrepareError("IPv4 Docker DOCKER-USER hook is not available; host preparation stopped before changes")
    if not shutil.which("ip6tables"):
        if exposure is False:
            return
        detail = "IPv6 technical-port exposure is active" if exposure is True else "IPv6 exposure is ambiguous"
        raise PrepareError(f"{detail} and ip6tables DOCKER-USER is not confirmed; host preparation stopped before changes")
    ipv6_status = _command_status(["ip6tables", "-w", "-S", "DOCKER-USER"])
    if ipv6_status not in (0, 1):
        raise PrepareError("could not inspect ip6tables DOCKER-USER before host changes")
    if ipv6_status == 1 and exposure is not False:
        detail = "IPv6 technical-port exposure is active" if exposure is True else "IPv6 exposure is ambiguous"
        raise PrepareError(f"{detail} and ip6tables DOCKER-USER is not confirmed; host preparation stopped before changes")
    if require_ipv6_hook:
        checks = ((["ip6tables", "-w", "-C", "FORWARD", "-j", "DOCKER-USER"], "FORWARD -> DOCKER-USER"),
                  (["ip6tables", "-w", "-C", "DOCKER-USER", "-j", "AI-STAND-PROTECT"],
                   "DOCKER-USER -> AI-STAND-PROTECT"))
        for command, description in checks:
            if _command_status(command) != 0:
                raise PrepareError(f"IPv6 Docker protection hook {description} is not active; refusing Swarm join")


def _preflight_ipv6_docker_user_capability() -> None:
    """Check Docker's IPv6 forwarding hook before touching firewalld or state."""
    if not shutil.which("ip6tables"):
        raise PrepareError("IPv6 is required by the profile but ip6tables is unavailable; host firewall was not changed")
    if _command_status(["ip6tables", "-w", "-S", "DOCKER-USER"]) != 0:
        raise PrepareError("IPv6 is required by the profile but ip6tables DOCKER-USER is absent; host firewall was not changed")
    if _command_status(["ip6tables", "-w", "-C", "FORWARD", "-j", "DOCKER-USER"]) != 0:
        raise PrepareError("IPv6 is required by the profile but FORWARD -> DOCKER-USER is absent; host firewall was not changed")


def _firewalld_zones(*, permanent: bool) -> set[str]:
    if shutil.which("firewall-cmd"):
        active = subprocess.run(["systemctl", "is-active", "firewalld"],
                                text=True, capture_output=True, timeout=20)
        if active.stdout.strip() == "active":
            command = ["firewall-cmd"]
            if permanent:
                command.append("--permanent")
            command.append("--get-zones")
            return set(run(command).split())
    if not permanent:
        return set()
    zones_dir = Path("/etc/firewalld/zones")
    return {name for name in ("ai-stand", "ai-stand-peer")
            if (zones_dir / f"{name}.xml").exists() or Path("/usr/lib/firewalld/zones", f"{name}.xml").exists()}


def _existing_firewalld_zones() -> set[str]:
    return _firewalld_zones(permanent=True)


def _read_firewalld_zone(zone: str, *, permanent: bool = True) -> dict[str, set[str]]:
    command = ["firewall-cmd"]
    if permanent:
        command.append("--permanent")
    command.extend([f"--zone={zone}", "--list-all"])
    output = run(command)
    result: dict[str, set[str]] = {}
    current_key = None
    for line in output.splitlines():
        stripped = line.strip()
        key, separator, value = stripped.partition(":")
        if separator and key in {"target", "interfaces", "sources", "services", "ports", "protocols",
                                  "forward", "masquerade", "forward-ports", "source-ports",
                                  "icmp-block-inversion", "icmp-blocks", "rich rules"}:
            current_key = key
            if key == "rich rules":
                result[key] = {value} if value else set()
            else:
                result[key] = set(value.split())
        elif current_key == "rich rules" and stripped:
            result[current_key].add(stripped)
    return result


def _validate_firewalld_zone_ownership(existing: set[str], managed_state: bool,
                                       *, state: dict | None = None, zone_reader=_read_firewalld_zone) -> None:
    owned_names = {"ai-stand", "ai-stand-peer"}
    unclaimed = existing & owned_names
    if unclaimed and not managed_state:
        raise PrepareError("ai-stand firewalld zone exists without matching managed state; preserving it")
    if not unclaimed:
        return
    if not isinstance(state, dict):
        raise PrepareError("managed firewalld zones cannot be verified against saved state; preserving them")
    trusted = set(state.get("trustedCidrs", []))
    peers = _state_peers(state)
    if not trusted:
        raise PrepareError("saved firewalld owner state lacks expected zone configuration; preserving zones")
    expected = {
        "ai-stand": {"target": {"default"}, "interfaces": set(), "sources": trusted,
                     "services": {"ssh", "http", "https"}, "ports": set(), "protocols": set(),
                     "forward": {"no"}, "masquerade": {"no"}, "forward-ports": set(),
                     "source-ports": set(), "icmp-block-inversion": {"no"}, "icmp-blocks": set(), "rich rules": set()},
        "ai-stand-peer": {"target": {"default"}, "interfaces": set(), "sources": {f"{peer}/32" for peer in peers},
                          "services": set(), "ports": set(), "protocols": set(), "forward-ports": set(),
                          "forward": {"no"}, "masquerade": {"no"}, "source-ports": set(),
                          "icmp-block-inversion": {"no"}, "icmp-blocks": set(),
                          "rich rules": _swarm_peer_rules(peers)},
    }
    for name in unclaimed:
        actual = zone_reader(name)
        for key, value in expected[name].items():
            actual_value = actual.get(key, set())
            # Accept the exact previously managed ruleset so an upgrade can
            # add ESP. Any unknown/foreign rule remains a hard stop.
            if name == "ai-stand-peer" and key == "rich rules":
                previous_rules = _swarm_peer_rules(peers, include_esp=False)
                if actual_value not in (value, previous_rules):
                    raise PrepareError(f"managed firewalld zone {name} has configuration drift; preserving it")
            elif actual_value != value:
                raise PrepareError(f"managed firewalld zone {name} has configuration drift; preserving it")


def _swarm_esp_peer_rule(peer_ip: str) -> str:
    return f'rule family="ipv4" source address="{peer_ip}" protocol value="{SWARM_ESP_PROTOCOL}" accept'


def _swarm_peer_rules(peer_ips: list[str], *, include_esp: bool = True) -> set[str]:
    rules = {
        f'rule family="ipv4" source address="{peer_ip}" port port="{port}" protocol="{protocol}" accept'
        for peer_ip in peer_ips
        for port, protocol in [*((port, "tcp") for port in SWARM_TCP_PORTS),
                              *((port, "udp") for port in SWARM_UDP_PORTS)]
    }
    if include_esp:
        rules.update(_swarm_esp_peer_rule(peer_ip) for peer_ip in peer_ips)
    return rules


def _state_peers(state: dict) -> list[str]:
    peers = [state.get("peerIp")] if state.get("schemaVersion") == 1 else state.get("peerIps")
    _validate_network_inputs(state.get("trustedCidrs"), peers)
    return peers


def _write_firewall_state(trusted_cidrs: list[str], peer_ips: list[str]) -> None:
    # Keep the existing single-peer state schema readable by an older release.
    topology = ({"schemaVersion": 1, "peerIp": peer_ips[0]} if len(peer_ips) == 1
                else {"schemaVersion": 2, "peerIps": peer_ips})
    state = json.dumps({"managedBy": "ai-stand-host-prepare", **topology,
                        "managedChains": ["AI-STAND-PROTECT", "AI-STAND-HOST-PROTECT"],
                        "managedZones": ["ai-stand", "ai-stand-peer"],
                        "trustedCidrs": trusted_cidrs}, sort_keys=True,
                       separators=(",", ":")) + "\n"
    _managed_write(FIREWALL_STATE, state.encode("utf-8"), 0o600)


def _read_managed_firewall_state() -> dict | None:
    if FIREWALL_STATE.is_symlink() or not FIREWALL_STATE.is_file():
        return None
    try:
        state = json.loads(FIREWALL_STATE.read_text(encoding="utf-8"))
        metadata = FIREWALL_STATE.stat()
    except (OSError, json.JSONDecodeError):
        return None
    if not (isinstance(state, dict)
            and (metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o777) == (0, 0, 0o600)
            and state.get("managedBy") == "ai-stand-host-prepare"
            and state.get("schemaVersion") in {1, 2}
            and state.get("managedChains") == ["AI-STAND-PROTECT", "AI-STAND-HOST-PROTECT"]
            and state.get("managedZones") == ["ai-stand", "ai-stand-peer"]):
        return None
    _state_peers(state)
    return state


def _has_managed_firewall_state() -> bool:
    return _read_managed_firewall_state() is not None


def _legacy_firewall_helper_is_present() -> bool:
    if not LEGACY_FIREWALL_UNIT.exists():
        return False
    content = LEGACY_FIREWALL_UNIT.read_text(encoding="utf-8")
    if "ExecStart=/usr/local/sbin/ai-stand-firewall" not in content:
        raise PrepareError(f"existing ai-stand firewall unit has unknown contents; preserving: {LEGACY_FIREWALL_UNIT}")
    if not LEGACY_FIREWALL_HELPER.is_file():
        raise PrepareError("legacy persistent firewall unit exists but its helper is missing")
    return True


def _validate_existing_managed_chains(managed_state: bool,
                                      *, command_status=_command_status,
                                      chain_reader=_chain_rules,
                                      which=shutil.which) -> None:
    found: list[tuple[str, str]] = []
    for binary in ("iptables", "ip6tables"):
        if not which(binary):
            raise PrepareError(f"{binary} is required for Docker host-port protection")
        for chain in ("AI-STAND-PROTECT", "AI-STAND-HOST-PROTECT"):
            status = command_status([binary, "-w", "-S", chain])
            if status == 0:
                found.append((binary, chain))
            elif status != 1:
                raise PrepareError(f"could not inspect firewall chain {binary}:{chain}")
    if found and not managed_state:
        raise PrepareError("ai-stand-named firewall chain exists without matching managed state; preserving it")
    for binary, chain in found:
        rules = chain_reader(binary, chain)
        foreign = [line for line in rules if line.startswith("-A ") and FIREWALL_RULE_MARKER not in line]
        if foreign:
            raise PrepareError(f"firewall chain {binary}:{chain} contains unmanaged rules; preserving it")


def _add_managed_rule(execute, binary: str, chain: str, *parts: str) -> None:
    rule = list(parts)
    try:
        target_index = rule.index("-j")
    except ValueError as exc:
        raise PrepareError("internal firewall rule is missing a target") from exc
    rule[target_index:target_index] = ["-m", "comment", "--comment", FIREWALL_RULE_MARKER]
    execute([binary, "-w", "-A", chain, *rule])


def apply_docker_user_rules(trusted_cidrs: list[str],
                            *, execute=run, command_status=_command_status,
                            which=shutil.which, chain_reader=_chain_rules,
                            managed_state: bool | None = None,
                            active_ipv6_technical_publishing=_ipv6_technical_exposure) -> None:
    """Replace only tagged rules after saved state proves chain ownership."""
    if managed_state is None:
        managed_state = _has_managed_firewall_state()
    _validate_existing_managed_chains(managed_state, command_status=command_status,
                                      chain_reader=chain_reader, which=which)
    ipv4_user_status = command_status(["iptables", "-w", "-S", "DOCKER-USER"])
    if ipv4_user_status != 0:
        raise PrepareError("Docker DOCKER-USER chain is unavailable; refusing unprotected published ports")
    ipv6_user_status = command_status(["ip6tables", "-w", "-S", "DOCKER-USER"])
    if ipv6_user_status not in (0, 1):
        raise PrepareError("could not inspect ip6tables DOCKER-USER chain")
    if ipv6_user_status == 1 and active_ipv6_technical_publishing() is not False:
        raise PrepareError("IPv6 technical-port publishing is active or ambiguous but ip6tables DOCKER-USER is unavailable")
    for binary in ("iptables", "ip6tables"):
        protect, host_protect = "AI-STAND-PROTECT", "AI-STAND-HOST-PROTECT"
        docker_user_status = ipv4_user_status if binary == "iptables" else ipv6_user_status
        docker_hooked = docker_user_status == 0
        if docker_hooked:
            execute([binary, "-w", "-N", protect], check=False)
        execute([binary, "-w", "-N", host_protect], check=False)
        if ((docker_hooked and command_status([binary, "-w", "-S", protect]) != 0)
                or command_status([binary, "-w", "-S", host_protect]) != 0):
            raise PrepareError(f"could not create ai-stand-owned iptables chains via {binary}")
        if docker_hooked:
            _ensure_jump(binary, "FORWARD", "DOCKER-USER", execute, command_status)
            _ensure_jump(binary, "DOCKER-USER", protect, execute, command_status)
        _ensure_jump(binary, "INPUT", host_protect, execute, command_status)
        chains = ([protect, host_protect] if docker_hooked else [host_protect])
        for chain in chains:
            for line in chain_reader(binary, chain):
                if not line.startswith(f"-A {chain} ") or FIREWALL_RULE_MARKER not in line:
                    continue
                rule = shlex.split(line)
                rule[0] = "-D"
                execute([binary, "-w", *rule])
        if docker_hooked:
            _add_managed_rule(execute, binary, protect, "-i", "lo", "-j", "RETURN")
        _add_managed_rule(execute, binary, host_protect, "-i", "lo", "-j", "RETURN")
        if binary == "iptables":
            for bridge in ("docker0", "docker_gwbridge", "br+"):
                for port in (80, 443):
                    _add_managed_rule(execute, binary, host_protect, "-i", bridge, "-p", "tcp",
                                      "--dport", str(port), "-j", "ACCEPT")
            for port in (80, 443):
                for cidr in trusted_cidrs:
                    _add_managed_rule(execute, binary, host_protect, "-s", cidr, "-p", "tcp",
                                      "--dport", str(port), "-j", "ACCEPT")
                _add_managed_rule(execute, binary, host_protect, "-p", "tcp", "--dport", str(port), "-j", "DROP")
        else:
            for port in (80, 443):
                _add_managed_rule(execute, binary, host_protect, "-p", "tcp", "--dport", str(port), "-j", "DROP")
        for port in TECH_PORTS:
            if docker_hooked:
                _add_managed_rule(execute, binary, protect, "-p", "tcp", "-m", "conntrack",
                                  "--ctorigdstport", str(port), "-j", "DROP")
                _add_managed_rule(execute, binary, protect, "-p", "tcp", "--dport", str(port), "-j", "DROP")
            _add_managed_rule(execute, binary, host_protect, "-p", "tcp", "--dport", str(port), "-j", "DROP")
        if docker_hooked:
            _add_managed_rule(execute, binary, protect, "-j", "RETURN")
        _add_managed_rule(execute, binary, host_protect, "-j", "RETURN")


def _managed_write(path: Path, content: bytes, mode: int) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise PrepareError(f"managed host file conflicts with a non-file: {path}")
    if path.exists() and path.read_bytes() == content:
        metadata = path.stat()
        if (metadata.st_mode & 0o777) != mode or (os.geteuid() == 0 and (metadata.st_uid, metadata.st_gid) != (0, 0)):
            raise PrepareError(f"managed file has unexpected owner/mode and was preserved: {path}")
        return
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as temporary:
        temporary.write(content)
        temp_path = Path(temporary.name)
    os.chmod(temp_path, mode)
    os.chown(temp_path, 0, 0)
    os.replace(temp_path, path)


def persist_docker_user_helper(trusted_cidrs: list[str], peer_ips: list[str]) -> bool:
    if _legacy_firewall_helper_is_present():
        return False  # the pre-existing ai-stand helper already persists these exact chains
    source_prepare = os.environ.get("AI_STAND_HOST_PREPARE_SOURCE")
    source_preflight = os.environ.get("AI_STAND_HOST_PREFLIGHT_SOURCE")
    if source_prepare is None:
        source_prepare = Path(__file__).read_text(encoding="utf-8")
    if source_preflight is None:
        source_preflight = Path(__file__).with_name("host_preflight.py").read_text(encoding="utf-8")
    if FIREWALL_HELPER_DIR.is_symlink() or (FIREWALL_HELPER_DIR.exists() and not FIREWALL_HELPER_DIR.is_dir()):
        raise PrepareError("persistent firewall helper directory conflicts with existing host path")
    FIREWALL_HELPER_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    directory_metadata = FIREWALL_HELPER_DIR.stat()
    if (directory_metadata.st_mode & 0o777) != 0o755 or (
            os.geteuid() == 0 and (directory_metadata.st_uid, directory_metadata.st_gid) != (0, 0)):
        raise PrepareError("persistent firewall helper directory has unexpected owner/mode")
    _managed_write(FIREWALL_HELPER_DIR / "host_prepare.py", source_prepare.encode("utf-8"), 0o755)
    _managed_write(FIREWALL_HELPER_DIR / "host_preflight.py", source_preflight.encode("utf-8"), 0o644)
    os.environ.pop("AI_STAND_HOST_PREPARE_SOURCE", None)
    os.environ.pop("AI_STAND_HOST_PREFLIGHT_SOURCE", None)
    _write_firewall_state(trusted_cidrs, peer_ips)
    unit = (
        "[Unit]\nDescription=Protect ai-stand Docker published ports\n"
        "After=docker.service firewalld.service\nWants=docker.service firewalld.service\n\n"
        "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
        f"ExecStart=/usr/bin/python3 {FIREWALL_HELPER_DIR / 'host_prepare.py'} --firewall-only --state-file {FIREWALL_STATE}\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    ).encode("utf-8")
    if FIREWALL_UNIT.exists() and FIREWALL_UNIT.read_bytes() != unit:
        raise PrepareError(f"persistent firewall unit exists with different contents; preserved: {FIREWALL_UNIT}")
    _managed_write(FIREWALL_UNIT, unit, 0o644)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", "ai-stand-host-firewall.service"])
    return True


def _ensure_firewall_setting(query: list[str], add: list[str], zone: str) -> None:
    query_arg = f"{query[0]}={query[1]}"
    for permanent in (True, False):
        command = ["firewall-cmd"]
        if permanent:
            command.append("--permanent")
        command.extend([f"--zone={zone}", query_arg])
        result = subprocess.run(command, text=True, capture_output=True, timeout=30)
        if result.returncode == 0:
            continue
        if result.returncode != 1:
            raise PrepareError(f"firewalld query failed for zone {zone}: {(result.stderr or result.stdout).strip()}")
        command = ["firewall-cmd"]
        if permanent:
            command.append("--permanent")
        run([*command, f"--zone={zone}", *add])


def _validate_network_inputs(trusted_cidrs: list[str], peer_ips: list[str], host_ip: str | None = None) -> None:
    if not isinstance(trusted_cidrs, list) or not trusted_cidrs:
        raise PrepareError("нужен хотя бы один --trusted-cidr")
    try:
        if any(ipaddress.ip_network(cidr, strict=False).version != 4 for cidr in trusted_cidrs):
            raise ValueError("IPv4 only")
        if (not isinstance(peer_ips, list) or any(not isinstance(peer, str) or ipaddress.ip_address(peer).version != 4
                for peer in peer_ips) or len(peer_ips) != len(set(peer_ips)) or host_ip in peer_ips):
            raise ValueError("distinct IPv4 peer addresses required")
        if host_ip is not None and ipaddress.ip_address(host_ip).version != 4:
            raise ValueError("IPv4 only")
    except ValueError as exc:
        raise PrepareError("trusted CIDR и peer IP должны быть корректными IPv4 значениями") from exc


def prepare_host(profile: dict, node_name: str, *, new_host: bool) -> None:
    node, _storage, _nodes = _validate_profile(profile, node_name)
    validate_storage(profile, node_name)
    if shutil.which("docker"):
        current_swarm = json.loads(run(["docker", "info", "--format", "{{json .Swarm}}" ]))
        if current_swarm.get("LocalNodeState") == "inactive" and not new_host:
            raise PrepareError("существующий узел не состоит в Swarm; отсутствует --new-host, изменения не начаты")
        if current_swarm.get("LocalNodeState") == "active":
            if current_swarm.get("ControlAvailable") is not (node.get("role") == "manager"):
                raise PrepareError("роль действующего узла отличается от inventory; перевод в другую роль запрещён")
            local_name = run(["docker", "info", "--format", "{{.Name}}"])
            if local_name != node.get("swarmName"):
                raise PrepareError(f"Docker node name {local_name!r} не совпадает с профилем {node.get('swarmName')!r}")
    elif not new_host:
        raise PrepareError("Docker отсутствует; установка на существующий узел запрещена без --new-host")
    state = inspect_host(ingress_service=profile.get("ingressRollout", {}).get("service", "ai-stand-ingress_nginx"),
                         allow_missing_ingress=True)
    validate_state(state)
    legacy_helper = _legacy_firewall_helper_is_present()
    if not legacy_helper:
        saved_firewall_state = _read_managed_firewall_state()
        _validate_firewalld_zone_ownership(_existing_firewalld_zones(), saved_firewall_state is not None,
                                           state=saved_firewall_state)
        if shutil.which("iptables") and shutil.which("ip6tables"):
            _validate_existing_managed_chains(saved_firewall_state is not None)
    _preflight_ipv6_hook()
    install_packages()
    if profile.get("timezone"):
        ensure_timezone(profile["timezone"])
    prepare_storage(profile, node_name)


def prepare_firewall(profile: dict, new_host: bool) -> bool:
    profile_ports = _profile_may_publish_technical_ports(profile)
    ipv6_capability = _host_ipv6_capability()
    require_hook = new_host and profile_ports is not False and ipv6_capability is not False
    if require_hook:
        _preflight_ipv6_docker_user_capability()
    return require_hook


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    profile_source = parser.add_mutually_exclusive_group(required=False)
    profile_source.add_argument("--profile", type=Path)
    profile_source.add_argument("--profile-json-env", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--node")
    parser.add_argument("--host-ip")
    parser.add_argument("--peer-ip", action="append", default=[])
    parser.add_argument("--trusted-cidr", action="append", default=[])
    parser.add_argument("--phase", choices=("host", "firewall", "membership", "labels"), default="host")
    parser.add_argument("--manager-address")
    parser.add_argument("--node-id")
    parser.add_argument("--new-host", action="store_true", help="allow only a new Swarm init/join when local state is inactive")
    parser.add_argument("--manager-token-stdin", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--manager-token-env", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--firewall-only", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--state-file", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.firewall_only:
            if args.state_file is None:
                raise PrepareError("--state-file is required with --firewall-only")
            firewall_state = json.loads(args.state_file.read_text(encoding="utf-8"))
            cidrs = firewall_state["trustedCidrs"]
            _state_peers(firewall_state)
            apply_docker_user_rules(cidrs)
            return 0
        if args.profile is None and not args.profile_json_env:
            raise PrepareError("--profile is required for host preparation")
        if not args.node:
            raise PrepareError("--node is required for host preparation")
        if args.profile_json_env:
            profile = json.loads(os.environ.pop("AI_STAND_HOST_PROFILE_JSON"))
        else:
            profile = json.loads(args.profile.read_text(encoding="utf-8"))
        token = (os.environ.pop("AI_STAND_MANAGER_JOIN_TOKEN", "") if args.manager_token_env
                 else sys.stdin.readline().strip() if args.manager_token_stdin else None)
        if token and not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            raise PrepareError("manager join token имеет недопустимый формат")
        if args.phase == "host":
            prepare_host(profile, args.node, new_host=args.new_host)
        elif args.phase == "firewall":
            _validate_network_inputs(args.trusted_cidr, args.peer_ip, args.host_ip)
            require_hook = prepare_firewall(profile, args.new_host)
            configure_firewall(args.trusted_cidr, args.peer_ip, require_ipv6_hook=require_hook)
            if require_hook:
                _preflight_ipv6_hook(require_ipv6_hook=True)
        elif args.phase == "membership":
            node, changed = ensure_swarm_membership(profile, args.node, args.host_ip, args.manager_address,
                                                     args.new_host, token)
            print(json.dumps({"nodeId": node, "changed": changed}, separators=(",", ":")))
            return 0
        else:
            changed = ensure_swarm_labels(profile, args.node, args.node_id)
            print(json.dumps({"changed": changed}, separators=(",", ":")))
            return 0
    except (PrepareError, HostPreflightError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"ai-stand host prepare: {exc}", file=sys.stderr)
        return 1
    print(f"Host preparation completed for {args.node}; existing data, drivers, kernel and active Swarm preserved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
