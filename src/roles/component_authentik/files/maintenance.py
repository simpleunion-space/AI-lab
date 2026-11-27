#!/usr/bin/env python3
"""Maintain Authentik's host credentials, bootstrap and service identities."""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile

COMPONENT = Path(__file__).resolve().parent
ROOT = COMPONENT.parents[1]
sys.path.insert(0, str(ROOT))
from runtime.swarm import DeployError
from tools.host_maintenance import (MaintenanceError, docker, installation_lock, load_profile,
                                    local_service_container, wait_service)
from tools.host_secret_sync import _read_protected_file, _validate_directory


MCP_COMPONENTS = ("jira-mcp", "confluence-mcp", "imap-mcp", "webdav-mcp", "exchange-mcp")
RECONCILE_PERMISSIONS = {"openwebui": "read-user-group", "agentgateway": "read-user",
                         "llama-cpp": "read-user", "openclaw": "read-user-group",
                         "coder": "read-user-group", "gitea": "read-user-group",
                         "portainer": "read-user-group", "mcp": "read-user-group",
                         **dict.fromkeys(MCP_COMPONENTS, "read-user-group")}

HOST_CREDENTIALS = (
    ("authentik-bootstrap-token", 32, False, True, None),
    ("authentik-bootstrap-password", 24, False, True, None),
    ("authentik-openwebui-client-secret", 32, False, False, None),
    ("authentik-portainer-client-secret", 32, False, False, None),
    ("authentik-agentgateway-client-secret", 32, False, False, None),
    ("authentik-coder-client-secret", 32, False, True, None),
    ("agentgateway-openwebui-token", 32, False, False, None),
    ("agentgateway-openclaw-token", 32, False, True, None),
    ("agentgateway-coder-token", 32, False, False, None),
    ("agentgateway-oidc-cookie-secret", 32, True, False, None),
    ("portainer-admin-password", 24, False, False, None),
    ("openwebui-secret-key", 32, False, True, None),
    ("openclaw-gateway-token", 32, False, True, None),
    ("agentgateway-postgres-password", 24, True, True, None),
    ("coder-postgres-password", 24, True, True, "coder"),
    ("coder-admin-password", 24, False, False, "coder"),
    ("gitea-postgres-password", 24, True, True, "gitea"),
    ("authentik-gitea-client-secret", 32, False, True, "gitea"),
    ("certbot-receiver-token", 32, False, True, "certbot"),
)


def read_secret(directory: Path, name: str) -> bytes:
    return _read_protected_file(directory / name, expected_directory=directory)


def save_secret(directory: Path, name: str, value: bytes, *, update: bool = False) -> None:
    if not value or len(value) > 16_384:
        raise MaintenanceError(f"invalid credential size for {name}")
    path = directory / name
    if path.exists() or path.is_symlink():
        current = read_secret(directory, name)
        if hmac.compare_digest(value, current):
            return
        if not update:
            raise MaintenanceError(f"credential conflicts with the existing file: {name}")
    with NamedTemporaryFile(dir=directory, prefix=".host-secret-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchown(stream.fileno(), 0, 0)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
            if update:
                os.replace(temporary, path)
            else:
                os.link(temporary, path, follow_symlinks=False)
                temporary.unlink()
            dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        finally:
            temporary.unlink(missing_ok=True)


def get_or_create_secret(directory: Path, name: str, size: int, hex_encoding: bool = False) -> bytes:
    path = directory / name
    if path.exists() or path.is_symlink():
        return read_secret(directory, name)
    random = secrets.token_bytes(size)
    value = random.hex().encode("ascii") if hex_encoding else base64.b64encode(random)
    save_secret(directory, name, value)
    return value


def get_swarm_secret(name: str) -> dict | None:
    result = docker("secret", "inspect", name, check=False)
    if result.returncode == 0:
        value, = json.loads(result.stdout)
        return value
    inventory = docker("secret", "ls", "--filter", f"name={name}", "--format", "{{.Name}}")
    if name not in inventory.stdout.decode("ascii").splitlines():
        return None
    raise MaintenanceError(f"cannot determine whether Docker Secret exists: {name}")


def create_swarm_secret(name: str, value: bytes, labels: dict[str, str] | None = None) -> None:
    command = ["secret", "create"]
    for key, label in (labels or {}).items():
        command.extend(["--label", f"{key}={label}"])
    docker(*command, name, "-", data=value)


def prepare_credentials(profile: dict, directory: Path) -> dict[str, bytes]:
    _validate_directory(directory, create=True)
    stack = profile["stack"]
    for name, service, size in (("authentik-secret-key", "authentik-server", 60),
                                ("authentik-postgres-password", "authentik-postgresql", 36)):
        secret = f"ai-stand-{name}"
        if get_swarm_secret(secret) is None:
            create_swarm_secret(secret, get_or_create_secret(directory, name, size))
            continue
        container = local_service_container(f"{stack}_{service}")
        live = docker("exec", container, "cat", "--", f"/run/secrets/{secret}").stdout
        save_secret(directory, name, live)
    result = {}
    for name, size, hex_encoding, swarm, component in HOST_CREDENTIALS:
        if component is not None and component not in profile["components"]:
            continue
        value = get_or_create_secret(directory, name, size, hex_encoding)
        result[name] = value
        if swarm and get_swarm_secret(f"ai-stand-{name}") is None:
            create_swarm_secret(f"ai-stand-{name}", value)
    return result


def orm(container: str, file: str, variables: dict[str, str] | None = None) -> list[str]:
    command = ["exec", "-i"]
    for name in variables or {}:
        command.extend(["-e", name])
    result = docker(*command, container, "ak", "shell", data=(COMPONENT / file).read_bytes(),
                    variables=variables, timeout=180)
    return result.stdout.decode("utf-8").splitlines()


def provision_accounts(profile: dict, directory: Path, container: str) -> None:
    if "AI_STAND_PROFILE_ACCOUNT_READY" not in orm(container, "provision_profile_owner.py"):
        raise MaintenanceError("Authentik did not confirm the profile account")
    selected = set(profile["components"])
    for name in sorted(selected & {"certbot", "nginx"}):
        username = f"ai-stand-{name}-reconsiler"
        if f"AI_STAND_RECONCILER_IDENTITY_READY {username}" not in orm(
                container, "provision_reconciler_identity.py", {"AK_SERVICE_ACCOUNT": username}):
            raise MaintenanceError(f"Authentik did not confirm identity {username}")
    # An existing legacy account remains available for rollback after the split.
    active = selected
    legacy_token = directory / "mcp-reconsiler-authentik-token"
    if "mcp-reconcile" in profile.get("reconciles", []) or legacy_token.exists() or legacy_token.is_symlink():
        active = selected | {"mcp"}
    for name, permission in RECONCILE_PERMISSIONS.items():
        if name not in active:
            continue
        username = f"ai-stand-{name}-reconsiler"
        variables = {"AK_SERVICE_ACCOUNT": username, "AK_SERVICE_PERMISSION_PROFILE": permission}
        prefix = "AI_STAND_RECONCILER_TOKEN "
        reported = [line.removeprefix(prefix) for line in orm(
            container, "provision_reconciler_account.py", variables) if line.startswith(prefix)]
        if len(reported) != 1 or not re.fullmatch(r"[!-~]{16,4096}", reported[0]):
            raise MaintenanceError(f"Authentik did not return one valid token for {username}")
        filename = f"{name}-reconsiler-authentik-token"
        secret_path = directory / filename
        value = reported[0].encode("ascii") + b"\n"
        if secret_path.exists() or secret_path.is_symlink():
            live = read_secret(directory, filename)
            if not hmac.compare_digest(live.removesuffix(b"\n"), value[:-1]):
                raise MaintenanceError(f"credential conflicts with the existing file: {filename}")
            value = live
        else:
            save_secret(directory, filename, value)
        if name in {"openclaw", "coder", "gitea", "portainer"}:
            expose_reconcile_secret(profile, name, username, value)


def expose_reconcile_secret(profile: dict, name: str, account: str, value: bytes) -> None:
    key = ("OPENCLAW_TENANT" if name == "openclaw" else f"{name.upper()}_RECONCILE") + "_AUTHENTIK_SECRET_NAME"
    swarm_name = profile["composeEnvironment"].get(key, f"{account}-authentik-token-v1")
    if not re.fullmatch(r"ai-stand-[a-z0-9-]{8,100}", swarm_name):
        raise MaintenanceError(f"invalid Docker Secret name for {account}")
    digest = hashlib.sha256(value).hexdigest()
    if name == "openclaw":
        labels = {"ai-stand.openclaw-secret-type": "authentik-token", "ai-stand.openclaw-secret-sha256": digest}
    else:
        labels = {"ai-stand.reconcile-secret-type": "authentik-api-token",
                  "ai-stand.reconcile-secret-account": account, "ai-stand.reconcile-secret-sha256": digest}
    existing = get_swarm_secret(swarm_name)
    if existing is None:
        create_swarm_secret(swarm_name, value, labels)
    elif any((existing["Spec"].get("Labels") or {}).get(key) != val for key, val in labels.items()):
        raise MaintenanceError(f"credential conflicts with the existing Swarm Secret for {account}")


def bootstrap(profile: dict, directory: Path, container: str, credentials: dict[str, bytes]) -> str:
    username = profile["composeEnvironment"].get("AUTHENTIK_BOOTSTRAP_USERNAME", "akadmin")
    variables = {"AK_EXPECTED_USERNAME": username,
                 "AK_EXPECTED_PASSWORD": credentials["authentik-bootstrap-password"].decode("utf-8")}
    prefix = "AK_BOOTSTRAP_TOKEN "
    tokens = [line.removeprefix(prefix) for line in orm(container, "provision_bootstrap.py", variables)
              if line.startswith(prefix)]
    if len(tokens) != 1 or not re.fullmatch(r"[!-~]{16,4096}", tokens[0]):
        raise MaintenanceError("Authentik did not confirm the bootstrap identity")
    if not hmac.compare_digest(tokens[0].encode("ascii"), credentials["authentik-bootstrap-token"]):
        # On a fresh bootstrap Authentik's generated key is authoritative.
        save_secret(directory, "authentik-bootstrap-token", tokens[0].encode("ascii"), update=True)
    return tokens[0]


def configure(profile: dict, directory: Path) -> None:
    credentials = prepare_credentials(profile, directory)
    stack = profile["stack"]
    for name in ("authentik-postgresql", "authentik-redis", "authentik-server", "authentik-worker"):
        wait_service(f"{stack}_{name}")
    image = profile["composeEnvironment"]["AUTHENTIK_CONFIGURATOR_IMAGE"]
    docker("image", "inspect", image)
    network = profile["networks"]["core"]
    docker("network", "inspect", network)
    container = local_service_container(f"{stack}_authentik-server")
    token = bootstrap(profile, directory, container, credentials)
    provision_accounts(profile, directory, container)

    origin = {name: "https://" + profile["domains"][name] for name in
              ("authentik", "openwebui", "openclaw", "portainer", "agentgateway", "coder", "gitea")}
    variables = {"AUTHENTIK_API_TOKEN": token}
    for name in ("openwebui", "portainer", "agentgateway", "coder", "gitea"):
        variables[f"AUTHENTIK_{name.upper()}_CLIENT_SECRET"] = credentials.get(
            f"authentik-{name}-client-secret", b"").decode("utf-8")
    public = {f"AUTHENTIK_{name.upper()}_URL": value for name, value in origin.items() if name != "authentik"}
    public.update(AUTHENTIK_BASE_URL="http://authentik:9000", AUTHENTIK_PUBLIC_URL=origin["authentik"],
                  AUTHENTIK_BOOTSTRAP_USERNAME=profile["composeEnvironment"].get("AUTHENTIK_BOOTSTRAP_USERNAME", "akadmin"),
                  AUTHENTIK_GITEA_ENABLED=str("gitea" in profile["components"]).lower())
    source = COMPONENT / "docker/configure.mjs"
    if not source.is_file() or source.is_symlink():
        raise MaintenanceError("Authentik configurator source is missing or unsafe")
    command = ["run", "--rm", "--pull", "never", "--network", network,
               "--mount", f"type=bind,src={source},dst=/opt/authentik-configurator/configure.mjs,readonly"]
    for name in variables:
        command.extend(["-e", name])
    for key, value in public.items():
        command.extend(["--env", f"{key}={value}"])
    if docker(*command, image, variables=variables, timeout=900, check=False).returncode:
        raise MaintenanceError("Authentik configurator failed")
    print("Authentik configuration stage complete")


def install_icons(profile: dict) -> None:
    storage = profile["storage"]
    target = Path(storage["root"]) / "authentik-data/icons"
    for name in ("openwebui.png", "portainer.svg", "agentgateway.svg", "openclaw.png", "coder.svg", "gitea.svg"):
        source = COMPONENT / "docker/icons" / name
        path = target / name
        metadata = path.lstat() if path.exists() or path.is_symlink() else None
        if metadata is not None:
            if not stat.S_ISREG(metadata.st_mode):
                raise MaintenanceError("Authentik icon path is unsafe")
            if (metadata.st_uid, metadata.st_gid, stat.S_IMODE(metadata.st_mode)) == (10000, 20000, 0o644):
                if path.read_bytes() == source.read_bytes():
                    continue
        subprocess.run(["install", "-D", "-m", "0644", "-o", "10000", "-g", "20000",
                        str(source), str(path)], check=True, timeout=30)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare-host", "configure-authentik", "provision-reconcile-accounts"))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    os.environ.update(PYTHONDONTWRITEBYTECODE="1", COMPOSE_DISABLE_ENV_FILE="1")
    try:
        profile = load_profile(ROOT, args.installation)
        selected = profile["servicePlacement"]["authentik"]["authentik-server"]["nodes"]
        if args.node_name not in selected:
            raise MaintenanceError("host is not an Authentik server owner in inventory")
        hostname = profile["nodes"][args.node_name]["hostname"].casefold()
        if socket.gethostname().casefold() not in {hostname, hostname.split(".", 1)[0]}:
            raise MaintenanceError("current host does not match the Authentik inventory owner")
        storage = profile["storage"]
        if (storage.get("uid", 10000), storage.get("gid", 20000)) != (10000, 20000):
            raise MaintenanceError("profile service identity must be 10000:20000")
        directory = Path(storage["root"]) / "_secrets"
        with installation_lock(wait=0 if args.operation == "configure-authentik" else 120):
            if args.operation == "prepare-host":
                prepare_credentials(profile, directory)
                install_icons(profile)
                print("Authentik pre-deployment secrets and public icons are ready")
            elif args.operation == "provision-reconcile-accounts":
                for name in ("authentik-server", "authentik-postgresql"):
                    wait_service(f"{profile['stack']}_{name}")
                _validate_directory(directory, create=True)
                provision_accounts(profile, directory, local_service_container(f"{profile['stack']}_authentik-server"))
                print("Authentik reconcile accounts and tokens are ready")
            else:
                configure(profile, directory)
    except (DeployError, MaintenanceError) as error:
        print(f"[authentik-maintenance] {error}", file=sys.stderr)
        return 1
    except (OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError) as error:
        print(f"[authentik-maintenance] failed: {type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
