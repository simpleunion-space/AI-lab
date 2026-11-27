#!/usr/bin/env python3
"""Read-only acceptance gate for retiring the shared OpenClaw Gateway."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import urllib.parse

from reconcile import (
    Authentik,
    absolute_path,
    docker_json,
    docker_exists,
    identity_hash,
    previous_manifest,
    read_config,
    installation_agent_catalog,
    apply_openclaw_policy,
    model_policy_context,
    model_access_grants,
    permitted_user_models,
    read_model_catalog_details,
    service_is_managed_tenant,
    prepare_openclaw_gitea_key,
    validate_gitea_known_hosts,
    user_agents,
)


class AcceptanceError(RuntimeError):
    pass


def env_map(container: dict) -> dict[str, str]:
    result: dict[str, str] = {}
    values = container.get("Env", [])
    if not isinstance(values, list):
        raise AcceptanceError("Gateway environment inventory is invalid")
    for item in values:
        if not isinstance(item, str) or "=" not in item:
            raise AcceptanceError("Gateway environment inventory is invalid")
        name, value = item.split("=", 1)
        result[name] = value
    return result


def require_single_running_replica(docker: str, service: str) -> None:
    try:
        info = docker_json(docker, ["service", "inspect", service])[0]
        replicated = info.get("Spec", {}).get("Mode", {}).get("Replicated")
        if not isinstance(replicated, dict) or replicated.get("Replicas") != 1:
            raise AcceptanceError(f"{service} must be configured for exactly one replica")
        rows = docker_json(docker, ["service", "ps", "--no-trunc", "--filter", "desired-state=running",
                                    "--format", "{{.CurrentState}}", service], allow_text=True)
    except (RuntimeError, IndexError, AttributeError) as error:
        raise AcceptanceError(f"could not verify the single-replica state of {service}") from error
    states = [line.strip() for line in str(rows).splitlines() if line.strip()]
    if len(states) != 1 or not states[0].startswith("Running"):
        raise AcceptanceError(f"{service} must have exactly one running task and no replacement task")


def require_ready_manager_replicas(docker: str, service: str) -> int:
    try:
        node_rows = docker_json(
            docker,
            ["node", "ls", "--filter", "role=manager", "--format", "{{.Hostname}} {{.Status}}"],
            allow_text=True,
        )
        ready_managers = set()
        for line in str(node_rows).splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[1] == "Ready":
                ready_managers.add(fields[0])
        if not ready_managers:
            raise AcceptanceError("no Ready Swarm manager is available for Nginx ingress")
        info = docker_json(docker, ["service", "inspect", service])[0]
        service_spec = info.get("Spec", {})
        mode = service_spec.get("Mode", {})
        constraints = service_spec.get("TaskTemplate", {}).get("Placement", {}).get("Constraints")
        if not isinstance(mode.get("Global"), dict) or constraints != ["node.role == manager"]:
            raise AcceptanceError(f"{service} must be a global service placed on Swarm managers")
        rows = docker_json(
            docker,
            ["service", "ps", "--no-trunc", "--filter", "desired-state=running",
             "--format", "{{.Node}} {{.CurrentState}}", service],
            allow_text=True,
        )
    except AcceptanceError:
        raise
    except (RuntimeError, IndexError, AttributeError) as error:
        raise AcceptanceError(f"could not verify manager replicas for {service}") from error
    running_nodes = []
    for line in str(rows).splitlines():
        node, separator, state = line.strip().partition(" ")
        if not separator or not state.startswith("Running"):
            raise AcceptanceError(f"{service} has a non-running or replacement manager task")
        running_nodes.append(node)
    if len(running_nodes) != len(ready_managers) or set(running_nodes) != ready_managers:
        raise AcceptanceError(f"{service} must have exactly one running task on each Ready Swarm manager")
    return len(ready_managers)


def route_inventory(path: Path, expected: dict[str, str], lease_seconds: int) -> None:
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or (os.geteuid() == 0 and info.st_uid != 0) or info.st_mode & 0o022):
            raise AcceptanceError("Nginx route map has unsafe ownership or permissions")
        lines = path.read_text(encoding="ascii").splitlines()
    except AcceptanceError:
        raise
    except (OSError, UnicodeError) as error:
        raise AcceptanceError("Nginx route map is unavailable") from error
    if not lines or not re.fullmatch(r"# ai-stand-route-lease-until: [0-9]{1,12}", lines[0]):
        raise AcceptanceError("Nginx route map lease is invalid")
    lease_until = int(lines[0].rsplit(" ", 1)[1])
    now = int(time.time())
    if not now < lease_until <= now + lease_seconds + 30:
        raise AcceptanceError("Nginx route map lease is expired or unexpectedly long")
    gateway_start = lines.index("map $authentik_uid $openclaw_tenant_gateway {") if len(lines) > 1 else -1
    status_start = lines.index("map $authentik_uid $openclaw_tenant_status {") if len(lines) > 1 else -1
    if gateway_start != 1 or status_start <= gateway_start:
        raise AcceptanceError("Nginx route maps are missing")
    gateway_lines = lines[gateway_start + 1:status_start]
    # render_route_map() intentionally separates its two Nginx maps with one
    # empty line.  Permit that exact formatting separator, while keeping all
    # other unexpected entries fail-closed.
    if gateway_lines and gateway_lines[-1] == "":
        gateway_lines = gateway_lines[:-1]
    status_lines = lines[status_start + 1:]
    gateway_rows = {}
    status_rows = {}
    authentik_uid_pattern = r"[0-9a-fA-F]{64}"
    gateway_pattern = re.compile(r'    "(' + authentik_uid_pattern + r')" "(gateway-[0-9a-f]{24}:18789)";')
    status_pattern = re.compile(r'    "(' + authentik_uid_pattern + r')" (200|503);')
    for line in gateway_lines:
        match = gateway_pattern.fullmatch(line)
        if match:
            uid = match.group(1).lower()
            if uid in gateway_rows:
                raise AcceptanceError("Nginx gateway map contains a duplicate Authentik UID")
            gateway_rows[uid] = match.group(2)
        elif line != '    default "127.0.0.1:18081";' and line != "}":
            raise AcceptanceError("Nginx gateway map contains an unexpected entry")
    for line in status_lines:
        match = status_pattern.fullmatch(line)
        if match:
            uid = match.group(1).lower()
            if uid in status_rows:
                raise AcceptanceError("Nginx status map contains a duplicate Authentik UID")
            status_rows[uid] = match.group(2)
        elif line not in ('    default 403;', "}"):
            raise AcceptanceError("Nginx status map contains an unexpected entry")
    if gateway_rows != {key.lower(): value for key, value in expected.items()}:
        raise AcceptanceError("Nginx Gateway routes do not match the eligible Authentik identities")
    if status_rows != {key.lower(): "200" for key in expected}:
        raise AcceptanceError("Every eligible identity must have a ready Gateway route")
    if lines.count("}") != 2 or lines[-1] != "}":
        raise AcceptanceError("Nginx route map has an invalid structure")


def verify_nginx_ingress(docker: str, service: str, public_origin: str) -> None:
    containers = docker_json(
        docker,
        ["ps", "--no-trunc", "--filter", f"label=com.docker.swarm.service.name={service}", "--format", "{{.ID}}"],
        allow_text=True,
    )
    container_ids = [line.strip() for line in str(containers).splitlines() if line.strip()]
    if len(container_ids) != 1:
        raise AcceptanceError("the current node must have exactly one local OpenClaw Nginx task")
    for container_id in container_ids:
        try:
            result = subprocess.run([docker, "exec", container_id, "nginx", "-T"], check=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            active_config = result.stdout.decode("utf-8", "strict")
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, UnicodeError) as error:
            raise AcceptanceError("could not inspect an active OpenClaw Nginx configuration") from error

        hostname = urllib.parse.urlparse(public_origin).hostname
        if not hostname or f"server_name {hostname};" not in active_config:
            raise AcceptanceError("active Nginx config does not serve the configured OpenClaw origin")
        required = (
            "auth_request /outpost.goauthentik.io/auth/nginx;",
            "auth_request_set $authentik_uid $upstream_http_x_authentik_uid;",
            "proxy_pass http://$openclaw_tenant_gateway;",
            "proxy_http_version 1.1;",
            "proxy_set_header Upgrade $http_upgrade;",
            "proxy_set_header Connection $connection_upgrade;",
            "proxy_set_header X-Authentik-Uid $authentik_uid;",
            "proxy_set_header X-Forwarded-For $remote_addr;",
            "resolver 127.0.0.11 valid=10s ipv6=off;",
            'proxy_set_header X-OpenClaw-Scopes "operator.read,operator.write,operator.approvals,operator.questions,operator.admin";',
        )
        if any(directive not in active_config for directive in required):
            raise AcceptanceError("active Nginx config is missing WebSocket, identity, DNS, client-IP, or owner-admin scope handling")
        if not re.search(r"listen 127\.0\.0\.1:18081;\s*server_name _;\s*return 403;", active_config):
            raise AcceptanceError("active Nginx config has no loopback-only 403 responder for unknown users")
        if not re.search(r"listen 127\.0\.0\.1:18083;\s*server_name _;\s*return 503;", active_config):
            raise AcceptanceError("active Nginx config has no loopback-only 503 responder for unready users")


def verify_gitea_ssh_config(docker: str, service: str, host: str, port: int, owner_login: str) -> bool:
    """Verify SSH policy and authenticate the exact owner's mounted Git key.

    The probe opens only an SSH transport with no command or Git operation. It
    cannot read or modify repositories, and it accepts Gitea's expected
    no-shell exit only when the server confirms the configured owner identity.
    """
    tasks = docker_json(
        docker,
        ["ps", "--no-trunc", "--filter", f"label=com.docker.swarm.service.name={service}", "--format", "{{.ID}}"],
        allow_text=True,
    )
    container_ids = [line.strip() for line in str(tasks).splitlines() if line.strip()]
    if len(container_ids) != 1:
        raise AcceptanceError("tenant Gateway must have exactly one running task for SSH verification")
    identity_file = "/run/ai-stand/ssh/id_ed25519"
    known_hosts = "/run/ai-stand/gitea_known_hosts"
    try:
        result = subprocess.run(
            [docker, "exec", container_ids[0], "ssh", "-G", "-p", str(port), "-i", identity_file,
             "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={known_hosts}",
             "-o", "GlobalKnownHostsFile=/dev/null", f"git@{host}"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
        )
        lines = result.stdout.decode("utf-8", "strict").splitlines()
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, UnicodeError) as error:
        raise AcceptanceError("could not inspect the Gateway's effective SSH host-key policy") from error
    required = {
        "identitiesonly": "yes",
        "stricthostkeychecking": "yes",
        "userknownhostsfile": known_hosts,
        "globalknownhostsfile": "/dev/null",
    }
    values = {}
    for line in lines:
        key, _, value = line.partition(" ")
        if key in required:
            values[key] = value.strip()
    # OpenSSH versions differ in how `ssh -G` renders boolean options:
    # both `yes` and `true` represent the enabled policy.
    if (values.get("identitiesonly") not in {"yes", "true"}
            or values.get("stricthostkeychecking") not in {"yes", "true"}
            or values.get("userknownhostsfile") != required["userknownhostsfile"]
            or values.get("globalknownhostsfile") != required["globalknownhostsfile"]
            or identity_file not in {line.partition(" ")[2].strip() for line in lines
                                     if line.startswith("identityfile ")}):
        raise AcceptanceError("Gateway SSH does not enforce the pinned Gitea host key")

    try:
        authenticated = subprocess.run(
            [docker, "exec", container_ids[0], "ssh", "-T", "-p", str(port), "-i", identity_file,
             "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
             "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no",
             "-o", f"UserKnownHostsFile={known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
             f"git@{host}"],
            check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
        )
        response = (authenticated.stdout + b"\n" + authenticated.stderr).decode("utf-8", "replace").casefold()
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AcceptanceError("could not authenticate the owner's OpenClaw Git identity") from error
    greeting = re.search(
        r"(?:^|\n)hi(?: there,)? (?P<login>[a-z0-9][a-z0-9_.-]{0,63})! "
        r"you've successfully authenticated(?:\s|[,.!])",
        response,
    )
    if (authenticated.returncode not in {0, 1} or greeting is None
            or greeting.group("login") != owner_login.casefold()):
        raise AcceptanceError("Gitea did not confirm the owner's OpenClaw Git identity")
    return True


def verify_pid1_no_new_privileges(docker: str, service: str, description: str) -> None:
    tasks = docker_json(
        docker,
        ["ps", "--no-trunc", "--filter", f"label=com.docker.swarm.service.name={service}", "--format", "{{.ID}}"],
        allow_text=True,
    )
    container_ids = [line.strip() for line in str(tasks).splitlines() if line.strip()]
    if len(container_ids) != 1:
        raise AcceptanceError(f"{description} must have exactly one running task for privilege verification")
    try:
        result = subprocess.run(
            [docker, "exec", container_ids[0], "grep", "-E", "^NoNewPrivs:[[:space:]]*1$", "/proc/1/status"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise AcceptanceError(f"{description} PID 1 does not have no-new-privileges enabled") from error
    if not result.stdout.strip().startswith(b"NoNewPrivs:"):
        raise AcceptanceError(f"{description} PID 1 does not have no-new-privileges enabled")


def service_secret_targets(container: dict) -> dict[str, str]:
    references = container.get("Secrets", [])
    if not isinstance(references, list):
        raise AcceptanceError("service secret inventory is invalid")
    targets = {}
    for reference in references:
        if not isinstance(reference, dict):
            raise AcceptanceError("service secret reference is invalid")
        name = reference.get("SecretName")
        target = (reference.get("File") or {}).get("Name")
        if isinstance(name, str) and isinstance(target, str):
            if target in targets:
                raise AcceptanceError("service has duplicate mounted secret targets")
            targets[target] = name
    return targets


def verify_gateway_auth_config(docker: str, service: str, authentik_uid: str) -> None:
    tasks = docker_json(
        docker,
        ["ps", "--no-trunc", "--filter", f"label=com.docker.swarm.service.name={service}", "--format", "{{.ID}}"],
        allow_text=True,
    )
    container_ids = [line.strip() for line in str(tasks).splitlines() if line.strip()]
    if len(container_ids) != 1:
        raise AcceptanceError("tenant Gateway must have one task for owner-scope verification")
    script = (
        'const fs=require("fs");'
        'const c=JSON.parse(fs.readFileSync("/home/ai/.openclaw/openclaw.json","utf8"));'
        'process.stdout.write(JSON.stringify(c.gateway?.auth||{}));'
    )
    try:
        result = subprocess.run([docker, "exec", container_ids[0], "node", "-e", script], check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        auth = json.loads(result.stdout.decode("utf-8", "strict"))
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, UnicodeError, json.JSONDecodeError) as error:
        raise AcceptanceError("could not inspect the tenant Gateway's effective trusted-proxy policy") from error
    if not isinstance(auth, dict):
        raise AcceptanceError("tenant Gateway auth configuration is invalid")
    trusted = auth.get("trustedProxy")
    expected_device_scopes = {"operator.read", "operator.write", "operator.approvals", "operator.questions"}
    device = trusted.get("deviceAutoApprove") if isinstance(trusted, dict) else None
    device_scopes = device.get("scopes") if isinstance(device, dict) else None
    if (auth.get("mode") != "trusted-proxy" or not isinstance(trusted, dict)
            or trusted.get("userHeader") != "x-authentik-uid"
            or trusted.get("allowUsers") != [authentik_uid]
            or trusted.get("allowLoopback") is not False
            or auth.get("identityScopes") != {authentik_uid: ["operator.admin"]}
            or not isinstance(device, dict) or device.get("enabled") is not True
            or not isinstance(device_scopes, list)
            or any(not isinstance(scope, str) for scope in device_scopes)
            or set(device_scopes) != expected_device_scopes):
        raise AcceptanceError("Gateway owner admin grant or persistent device scope is not owner-bound")


def verify_model_access(settings: dict, tenant_id: str, fingerprint: str) -> str:
    storage = settings["storage"]
    key_path = absolute_path(storage["modelAccessKeysRoot"], "storage.modelAccessKeysRoot") / f"{tenant_id}.token"
    try:
        key_info = key_path.lstat()
        if (not stat.S_ISREG(key_info.st_mode) or stat.S_ISLNK(key_info.st_mode)
                or key_info.st_uid != 0 or key_info.st_nlink != 1
                or stat.S_IMODE(key_info.st_mode) != 0o600):
            raise AcceptanceError("model-access key has unsafe metadata")
        token = key_path.read_text(encoding="ascii").strip()
    except AcceptanceError:
        raise
    except (OSError, UnicodeError) as error:
        raise AcceptanceError("personal model-access credential is unavailable") from error
    if not re.fullmatch(r"ai-oc-model-[A-Za-z0-9_-]{43}", token):
        raise AcceptanceError("personal model-access credential has an invalid format")
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    if fingerprint != digest[:16]:
        raise AcceptanceError("personal model-access credential differs from its manifest fingerprint")
    return digest


def verify_model_access_snapshot(settings: dict, expected_permissions: dict[str, dict],
                                 expected_subjects: dict[str, dict]) -> None:
    path = absolute_path(settings["storage"]["modelAccessSnapshot"], "storage.modelAccessSnapshot")
    try:
        parent = path.parent.lstat()
        info = path.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode)
                or parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) != 0o755
                or not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644):
            raise AcceptanceError("model-access snapshot has unsafe ownership or permissions")
        snapshot = json.loads(path.read_text(encoding="utf-8"))
    except AcceptanceError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise AcceptanceError("personal model-access snapshot is unavailable") from error
    now = int(time.time())
    tokens = snapshot.get("tokens") if isinstance(snapshot, dict) else None
    generated = snapshot.get("generatedAt") if isinstance(snapshot, dict) else None
    expires = snapshot.get("expiresAt") if isinstance(snapshot, dict) else None
    if (not isinstance(snapshot, dict) or snapshot.get("version") != 2
            or isinstance(generated, bool) or not isinstance(generated, int)
            or isinstance(expires, bool) or not isinstance(expires, int)
            or generated > now + 30 or not now < expires <= now + 120
            or expires <= generated or expires - generated > 120
            or snapshot.get("issuer") != settings["issuer"]
            or snapshot.get("jwtIssuer") != settings["authentik"]["address"].rstrip("/") + "/application/o/ai-stand-llm/"
            or not isinstance(tokens, dict) or tokens != expected_permissions
            or snapshot.get("subjects") != expected_subjects):
        raise AcceptanceError("model-access snapshot is stale or does not exactly match eligible tenant keys")


def verify(config_path: Path, docker: str, require_legacy_stopped: bool = False) -> dict:
    settings = read_config(config_path)
    gitea_known_hosts = validate_gitea_known_hosts(settings)
    auth = Authentik(settings)
    group_pk, users = auth.group_members(settings.get("group", "ai-users"))
    installation_attributes = auth.service_account_attributes("ai-stand")
    settings, features = apply_openclaw_policy(settings, installation_attributes)
    agent_catalog = installation_agent_catalog(installation_attributes)
    provider_models, provider_model_metadata = read_model_catalog_details(settings)
    issuer = settings["issuer"]
    manifest_path = absolute_path(settings["storage"]["manifest"], "storage.manifest")
    state = previous_manifest(manifest_path)
    manifest = state["tenants"]
    policy, memberships = model_policy_context(auth, installation_attributes, settings, users, provider_models)
    eligible = {identity_hash(issuer, str(user["uuid"])): user for user in users.values()}
    if set(eligible) != set(manifest):
        raise AcceptanceError("Tenant manifest does not match the current ai-users membership")

    gateway = settings["gateway"]
    image = docker_json(docker, ["image", "inspect", gateway["image"]])[0]
    if image.get("Id") != gateway["imageId"]:
        raise AcceptanceError("Local OpenClaw image does not match the immutable profile pin")
    sandbox_image = docker_json(docker, ["image", "inspect", gateway["sandboxImage"]])[0]
    if sandbox_image.get("Id") != gateway["sandboxImageId"]:
        raise AcceptanceError("Local SSH sandbox image does not match the immutable profile pin")

    storage = settings["storage"]
    data_root = absolute_path(storage["dataRoot"], "storage.dataRoot")
    git_key_catalog_root = absolute_path(storage["gitKeyCatalogRoot"], "storage.gitKeyCatalogRoot")
    sandbox_ssh_root = absolute_path(storage["sandboxSshRoot"], "storage.sandboxSshRoot")
    expected_routes: dict[str, str] = {}
    expected_services: set[str] = set()
    expected_sandbox_services: set[str] = set()
    authenticated_git_owners = 0
    expected_model_permissions: dict[str, dict] = {}
    expected_model_subjects: dict[str, dict] = {}
    nginx_networks: set[str] = set()
    agentgateway_networks: set[str] = set()
    sandbox_network_ids: dict[str, str] = {}
    for tenant_id, user in eligible.items():
        subject = str(user["uuid"]).lower()
        authentik_uid = str(user.get("uid", "")).lower()
        if not re.fullmatch(r"[0-9a-f]{64}", authentik_uid):
            raise AcceptanceError("Authentik user has an invalid stable UID for ingress routing")
        row = manifest[tenant_id]
        if (not isinstance(row, dict) or str(row.get("subject", "")).lower() != subject
                or str(row.get("authentikUid", "")).lower() != authentik_uid
                or row.get("ready") is not True):
            raise AcceptanceError("Tenant manifest has a missing or unready Authentik identity")
        if row.get("profile") != "local":
            raise AcceptanceError("Every eligible user must receive a clean local profile")

        service_name = f"{settings['topology']['tenantStack']}_{settings['topology']['openclawServicePrefix']}{tenant_id}"
        expected_services.add(service_name)
        if not service_is_managed_tenant(docker, service_name, tenant_id):
            raise AcceptanceError("An eligible Gateway service is missing, unready, or not owned by its tenant")
        require_single_running_replica(docker, service_name)
        service = docker_json(docker, ["service", "inspect", service_name])[0]
        spec = service.get("Spec", {})
        container = spec.get("TaskTemplate", {}).get("ContainerSpec", {})
        env = env_map(container)
        expected_agents, _ = user_agents(user, agent_catalog)
        expected_models, expected_provider_models, _ = permitted_user_models(
            user, provider_models, settings, policy, memberships[str(user["uuid"]).lower()], state, group_pk)
        expected_provider_metadata = [
            {"id": model_id, **provider_model_metadata[model_id]}
            for model_id in expected_provider_models if model_id in provider_model_metadata
        ]
        try:
            configured_agents = json.loads(env.get("OPENCLAW_ENABLED_AGENTS", ""))
            configured_models = json.loads(env.get("OPENCLAW_ALLOWED_MODELS", ""))
            configured_provider_models = json.loads(env.get("OPENCLAW_PROVIDER_MODELS", ""))
            configured_provider_metadata = json.loads(
                env.get("OPENCLAW_PROVIDER_MODEL_METADATA", "[]")
            )
        except json.JSONDecodeError as error:
            raise AcceptanceError("Gateway model/agent selection is not valid JSON") from error
        if (env.get("OPENCLAW_TENANT_ID") != tenant_id or env.get("OPENCLAW_TENANT_SUBJECT", "").lower() != subject
                or env.get("OPENCLAW_TENANT_AUTHENTIK_UID", "").lower() != authentik_uid
                or env.get("OPENCLAW_TRUSTED_PROXY_ALLOW_USERS", "").lower() != authentik_uid
                or env.get("OPENCLAW_SANDBOX_MODE") != "all"
                or env.get("OPENCLAW_SANDBOX_BACKEND") != "ssh"
                or env.get("OPENCLAW_SANDBOX_TARGET") != f"sandbox@sandbox-{tenant_id}"
                or env.get("OPENCLAW_SANDBOX_SSH_COMMAND") != "/usr/local/bin/openclaw-sandbox-ssh"
                or configured_agents != expected_agents
                or configured_models != expected_models
                or configured_provider_models != expected_provider_models
                or configured_provider_metadata != expected_provider_metadata
                or env.get("OPENCLAW_CHAT_MODEL_ID") != gateway["chatModelId"]
                or env.get("OPENCLAW_CHAT_MODEL_SOURCE") != gateway["chatModelSource"]
                or env.get("AGENTGATEWAY_TOKEN_FILE") != "/run/secrets/agentgateway-token"
                or "AGENTGATEWAY_TOKEN" in env
                or env.get("OPENCLAW_AUTHENTIK_TRUSTED_PROXY_ENABLED") != "1"):
            raise AcceptanceError("Gateway identity, sandbox, or model credential is not owner-bound")
        if container.get("Image", "").split("@", 1)[0] != gateway["image"]:
            raise AcceptanceError("Gateway service is not using the configured image reference")
        ports = service.get("Endpoint", {}).get("Spec", {}).get("Ports") or []
        if ports:
            raise AcceptanceError("A tenant Gateway publishes a host or ingress port")
        model_fingerprint = row.get("modelAccessKeyFingerprint")
        if not isinstance(model_fingerprint, str) or not re.fullmatch(r"[0-9a-f]{16}", model_fingerprint):
            raise AcceptanceError("Tenant manifest has no valid personal model-access key fingerprint")
        model_digest = verify_model_access(settings, tenant_id, model_fingerprint)
        gateway_grants, jwt_grants = model_access_grants(
            settings, policy, user, memberships[str(user["uuid"]).lower()], expected_provider_models)
        expected_model_permissions[model_digest] = {"tenant": tenant_id, "models": gateway_grants}
        expected_model_subjects[tenant_id] = {"models": jwt_grants}
        mounted_secrets = service_secret_targets(container)
        expected_model_secret = f"ai-oc-model-{tenant_id}-{model_fingerprint}"
        if (mounted_secrets.get("agentgateway-token") != expected_model_secret
                or expected_model_secret not in mounted_secrets.values()
                or "ai-stand-agentgateway-openclaw-token" in mounted_secrets.values()):
            raise AcceptanceError("Gateway does not use only its owner-scoped model-access Secret")
        verify_gateway_auth_config(docker, service_name, authentik_uid)
        mounts = container.get("Mounts", [])
        git_identity = (prepare_openclaw_gitea_key(
            data_root / f"tenant-{tenant_id}" / "gateway", git_key_catalog_root,
            tenant_id, subject, str(user["username"]), False,
        ) if features["gitea_ssh"] else None)
        ssh_available = git_identity is not None
        if row.get("sshKeyAvailable") is not ssh_available:
            raise AcceptanceError("Tenant Git key manifest does not match its owner-bound OpenClaw identity")
        if ssh_available:
            if row.get("sshKeyFingerprint") != git_identity["fingerprint"]:
                raise AcceptanceError("OpenClaw Git key fingerprint does not match the owner's Gateway state")
            catalog_path = git_key_catalog_root / "openclaw" / f"{subject}.json"
            try:
                catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as error:
                raise AcceptanceError("OpenClaw Git public-key catalog is unavailable") from error
            if (not isinstance(catalog, dict) or catalog.get("source") != "openclaw"
                    or catalog.get("subject") != subject
                    or not isinstance(catalog.get("login"), str)
                    or catalog.get("login", "").casefold() != str(user["username"]).casefold()
                    or catalog.get("publicKey") != git_identity["publicKey"]):
                raise AcceptanceError("OpenClaw Git catalog is not bound to the matching owner identity")
        expected_mounts = {
            (str(data_root / f"tenant-{tenant_id}" / "gateway"), "/home/ai", False),
            (str(data_root / f"tenant-{tenant_id}" / "sandboxes"), "/home/ai/.openclaw/sandboxes", False),
            (str(gitea_known_hosts), "/run/ai-stand/gitea_known_hosts", True),
            (str(sandbox_ssh_root / f"tenant-{tenant_id}" / "gateway_known_hosts"),
             "/run/ai-stand/sandbox_known_hosts", True),
            (str(sandbox_ssh_root / f"tenant-{tenant_id}" / "gateway_ssh_config"),
             "/run/ai-stand/sandbox_ssh_config", True),
        }
        if ssh_available:
            expected_mounts.add((str(data_root / f"tenant-{tenant_id}" / "gateway" / ".ssh"),
                                 "/run/ai-stand/ssh", True))
        actual_mounts = set()
        for mount in mounts:
            if not isinstance(mount, dict):
                raise AcceptanceError("Gateway mount inventory is invalid")
            source, target = mount.get("Source"), mount.get("Target")
            if source == "/var/run/docker.sock" or target == "/var/run/docker.sock":
                raise AcceptanceError("A tenant Gateway has access to the Docker socket")
            actual_mounts.add((source, target, bool(mount.get("ReadOnly", False))))
        if actual_mounts != expected_mounts:
            raise AcceptanceError("Gateway mounts do not match its isolated data and SSH paths")
        if ssh_available:
            verify_gitea_ssh_config(docker, service_name, gateway["giteaHost"],
                                    gateway["giteaSshPort"], str(user["username"]))
            authenticated_git_owners += 1

        network_rows = spec.get("TaskTemplate", {}).get("Networks", [])
        if not isinstance(network_rows, list) or len(network_rows) != 3:
            raise AcceptanceError("Gateway must attach only its owner ingress, model, and SSH sandbox networks")
        found = set()
        for attachment in network_rows:
            network_id = attachment.get("Target") if isinstance(attachment, dict) else None
            if not isinstance(network_id, str) or not network_id:
                raise AcceptanceError("Gateway network attachment is invalid")
            info = docker_json(docker, ["network", "inspect", network_id])[0]
            labels = info.get("Labels") or {}
            purpose = labels.get("ai-stand.openclaw-network-purpose")
            if (info.get("Driver") != "overlay" or info.get("Scope") != "swarm"
                    or labels.get("ai-stand.openclaw-tenant") != "true"
                    or labels.get("ai-stand.openclaw-tenant-id") != tenant_id
                    or purpose not in {"ingress", "model", "sandbox"}
                    or str((info.get("Options") or {}).get("encrypted", "")).lower() != "true"
                    or info.get("Internal") is not (purpose == "ingress")
                    or purpose in found):
                raise AcceptanceError("Gateway network is not its encrypted owner-specific network")
            found.add(purpose)
            if purpose == "ingress":
                expected_routes[authentik_uid] = f"gateway-{tenant_id}:18789"
                nginx_networks.add(network_id)
            elif purpose == "model":
                agentgateway_networks.add(network_id)
            else:
                sandbox_network_ids[tenant_id] = network_id
        if found != {"ingress", "model", "sandbox"}:
            raise AcceptanceError("Gateway is missing an owner-specific ingress, model, or SSH sandbox network")

        sandbox_service = f"{settings['topology']['tenantStack']}_{row['sandboxServiceKey']}"
        expected_sandbox_services.add(sandbox_service)
        require_single_running_replica(docker, sandbox_service)
        sandbox_info = docker_json(docker, ["service", "inspect", sandbox_service])[0]
        sandbox_spec = sandbox_info.get("Spec", {})
        sandbox_labels = sandbox_spec.get("Labels") or {}
        sandbox_container = sandbox_spec.get("TaskTemplate", {}).get("ContainerSpec", {})
        sandbox_capability_add = {
            value.removeprefix("CAP_")
            for value in sandbox_container.get("CapabilityAdd", [])
            if isinstance(value, str)
        }
        if (sandbox_labels.get("ai-stand.openclaw-sandbox") != tenant_id
                or sandbox_container.get("Image", "").split("@", 1)[0] != gateway["sandboxImage"]
                or sandbox_container.get("Privileged") is True
                or set(sandbox_container.get("CapabilityDrop", [])) != {"ALL"}
                or sandbox_capability_add != {"NET_BIND_SERVICE", "SETGID", "SETUID", "SYS_CHROOT"}):
            raise AcceptanceError("SSH sandbox does not match the unprivileged owner-specific profile")
        verify_pid1_no_new_privileges(docker, sandbox_service, "SSH sandbox")
        if sandbox_info.get("Endpoint", {}).get("Spec", {}).get("Ports"):
            raise AcceptanceError("Owner SSH sandbox publishes a host or ingress port")
        sandbox_mounts = sandbox_container.get("Mounts", [])
        expected_sandbox_binds = {
            (str(data_root / f"tenant-{tenant_id}" / "sandboxes" / "ssh"), "/home/sandbox/workspaces", False),
            (str(gitea_known_hosts), "/home/sandbox/.ssh/known_hosts", True),
            (str(absolute_path(storage["sandboxSshRoot"], "storage.sandboxSshRoot") / f"tenant-{tenant_id}" / "gitea_ssh_config"),
             "/home/sandbox/.ssh/config", True),
        }
        for agent_id, home_target in (("codex", "/home/sandbox/.codex"),
                                      ("claude", "/home/sandbox/.claude"),
                                      ("kimi", "/home/sandbox/.kimi-code")):
            if agent_id in expected_agents:
                expected_sandbox_binds.add((
                    str(data_root / f"tenant-{tenant_id}" / "native-homes" / agent_id), home_target, False
                ))
        actual_sandbox_binds = set()
        for mount in sandbox_mounts:
            if not isinstance(mount, dict):
                raise AcceptanceError("SSH sandbox mount inventory is invalid")
            source, target = mount.get("Source"), mount.get("Target")
            if source == "/var/run/docker.sock" or target == "/var/run/docker.sock":
                raise AcceptanceError("Owner SSH sandbox has access to the Docker socket")
            if mount.get("Type") == "bind":
                actual_sandbox_binds.add((source, target, bool(mount.get("ReadOnly", False))))
        if actual_sandbox_binds != expected_sandbox_binds:
            raise AcceptanceError("SSH sandbox mounts do not match its owner-only workspace and host-key policy")
        sandbox_network_rows = sandbox_spec.get("TaskTemplate", {}).get("Networks", [])
        expected_sandbox_count = 1
        if not isinstance(sandbox_network_rows, list) or len(sandbox_network_rows) != expected_sandbox_count:
            raise AcceptanceError("SSH sandbox is attached to another tenant network")
        sandbox_network_targets = {item.get("Target") for item in sandbox_network_rows if isinstance(item, dict)}
        if sandbox_network_ids[tenant_id] not in sandbox_network_targets:
            raise AcceptanceError("SSH sandbox is missing its owner-only SSH network")
        sandbox_network_info = docker_json(
            docker, ["network", "inspect", sandbox_network_ids[tenant_id]])[0]
        sandbox_network_labels = sandbox_network_info.get("Labels") or {}
        if (sandbox_network_info.get("Internal") is not False
                or sandbox_network_labels.get("ai-stand.openclaw-network-purpose") != "sandbox"):
            raise AcceptanceError("SSH sandbox owner network must allow direct outbound connections")
        sandbox_secrets = service_secret_targets(sandbox_container)
        if not {"ssh-host-key", "authorized-keys"}.issubset(sandbox_secrets):
            raise AcceptanceError("SSH sandbox is missing its owner-specific SSH server Secrets")

    all_tenant_services = docker_json(
        docker, ["service", "ls", "--filter", "label=ai-stand.openclaw-tenant", "--format", "{{.Name}}"],
        allow_text=True,
    )
    actual_services = {line.strip() for line in str(all_tenant_services).splitlines() if line.strip()}
    if actual_services != expected_services:
        raise AcceptanceError("Unexpected or stale tenant Gateway service exists")
    all_sandbox_services = docker_json(
        docker, ["service", "ls", "--filter", "label=ai-stand.openclaw-sandbox", "--format", "{{.Name}}"],
        allow_text=True,
    )
    actual_sandbox_services = {line.strip() for line in str(all_sandbox_services).splitlines() if line.strip()}
    if actual_sandbox_services != expected_sandbox_services:
        raise AcceptanceError("Unexpected or stale tenant SSH sandbox service exists")

    for nginx_service in settings["topology"]["nginxServices"]:
        nginx = docker_json(docker, ["service", "inspect", nginx_service])[0]
        if nginx.get("Spec", {}).get("Labels", {}).get("ai-stand.openclaw-ingress") != "true":
            raise AcceptanceError("Managed Nginx ingress service is missing or unready")
        require_ready_manager_replicas(docker, nginx_service)
        attached = {item.get("Target") for item in nginx.get("Spec", {}).get("TaskTemplate", {}).get("Networks", [])
                    if isinstance(item, dict)}
        if not nginx_networks <= attached:
            raise AcceptanceError("Nginx is not attached to every tenant ingress network")
        verify_nginx_ingress(docker, nginx_service, settings["publicOrigin"])
    agentgateway = docker_json(docker, ["service", "inspect", settings["topology"]["agentgatewayService"]])[0]
    attached = {item.get("Target") for item in agentgateway.get("Spec", {}).get("TaskTemplate", {}).get("Networks", [])
                if isinstance(item, dict)}
    if not agentgateway_networks <= attached:
        raise AcceptanceError("Agentgateway is not attached to every tenant model network")
    model_access_network_name = f"{settings['topology']['stack']}_ai-openclaw-model-access"
    if not docker_exists(docker, "network", model_access_network_name):
        raise AcceptanceError("The model-access authorizer network is missing")
    model_access_network = docker_json(docker, ["network", "inspect", model_access_network_name])[0]
    if (model_access_network.get("Driver") != "overlay" or model_access_network.get("Scope") != "swarm"
            or model_access_network.get("Internal") is not True
            or str((model_access_network.get("Options") or {}).get("encrypted", "")).lower() != "true"):
        raise AcceptanceError("The model-access authorizer network is not private and encrypted")
    authorizer_service = settings["topology"]["modelAccessAuthorizerService"]
    authorizer = docker_json(docker, ["service", "inspect", authorizer_service])[0]
    authorizer_spec = authorizer.get("Spec", {})
    authorizer_container = authorizer_spec.get("TaskTemplate", {}).get("ContainerSpec", {})
    authorizer_networks = {item.get("Target") for item in authorizer_spec.get("TaskTemplate", {}).get("Networks", [])
                           if isinstance(item, dict)}
    expected_snapshot_dir = str(absolute_path(storage["modelAccessSnapshot"], "storage.modelAccessSnapshot").parent)
    authorizer_mounts = authorizer_container.get("Mounts", [])
    if (authorizer_spec.get("Labels", {}).get("ai-stand.model-access-authorizer") != "true"
            or authorizer_container.get("Image", "").split("@", 1)[0] != gateway["modelAccessAuthorizerImage"]
            or authorizer_container.get("User") != "10000:20000"
            or authorizer_container.get("ReadOnly") is not True
            or authorizer_container.get("Privileged") is True
            or authorizer_networks != {model_access_network.get("Id")}
            or not any(isinstance(mount, dict) and mount.get("Source") == expected_snapshot_dir
                       and mount.get("Target") == "/data" and mount.get("ReadOnly") is True
                       for mount in authorizer_mounts)
            or authorizer.get("Endpoint", {}).get("Spec", {}).get("Ports")):
        raise AcceptanceError("Model-access authorizer service is not isolated or is using an unexpected image")
    require_single_running_replica(docker, authorizer_service)
    verify_pid1_no_new_privileges(docker, authorizer_service, "Model-access authorizer")
    if model_access_network.get("Id") not in attached:
        raise AcceptanceError("Agentgateway is not attached to the model-access authorizer network")

    legacy_services_stopped = False
    if require_legacy_stopped:
        legacy_services = {
            settings["topology"]["legacyOpenClawService"],
            f"{settings['topology']['stack']}_docker-socket-proxy-openclaw",
        }
        for service_name in legacy_services:
            if not docker_exists(docker, "service", service_name):
                continue
            service = docker_json(docker, ["service", "inspect", service_name])[0]
            labels = service.get("Spec", {}).get("Labels") or {}
            mode = service.get("Spec", {}).get("Mode", {}).get("Replicated")
            if labels.get("com.docker.stack.namespace") != settings["topology"]["stack"]:
                raise AcceptanceError("Legacy OpenClaw resource is not owned by the configured Swarm stack")
            if not isinstance(mode, dict) or mode.get("Replicas") != 0:
                raise AcceptanceError("Legacy shared OpenClaw service has not been scaled to zero")
            tasks = docker_json(docker, ["service", "ps", "--no-trunc", "--filter", "desired-state=running",
                                         "--format", "{{.CurrentState}}", service_name], allow_text=True)
            if any(line.strip().startswith(("Running", "Starting", "Preparing"))
                   for line in str(tasks).splitlines()):
                raise AcceptanceError("Legacy shared OpenClaw service still has an active task")
        legacy_services_stopped = True

    verify_model_access_snapshot(settings, expected_model_permissions, expected_model_subjects)
    route_inventory(absolute_path(storage["routeMap"], "storage.routeMap"), expected_routes,
                    settings.get("routeLeaseSeconds", 900))
    return {"eligibleUsers": len(eligible), "readyGateways": len(expected_services),
            "readySshSandboxes": len(expected_sandbox_services), "publishedTenantPorts": 0,
            "authenticatedGitOwners": authenticated_git_owners,
            "sharedDockerSocket": False, "childSandboxMode": "ssh-all-agents",
            "nginxIdentityRoute": True, "ownerAdminScope": True, "modelAccessOwnerBound": True,
            "routeLeaseValid": True,
            "legacyServicesStopped": legacy_services_stopped}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--docker", default="/usr/bin/docker")
    parser.add_argument("--require-legacy-stopped", action="store_true")
    args = parser.parse_args()
    try:
        result = verify(args.config, args.docker, args.require_legacy_stopped)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AcceptanceError, RuntimeError) as error:
        print(f"openclaw-tenant-cutover-check: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
