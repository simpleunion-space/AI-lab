#!/usr/bin/env python3
"""Prepare the protected OpenClaw reconcile inputs on the installation manager."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CATALOG = ROOT / "reconciles/llama-cpp/model-catalog"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(CATALOG))
from runtime.swarm import DeployError
from selection import selection
from tools.host_maintenance import MaintenanceError, docker, installation_lock, load_profile, service_environment
from tools.host_gpu import select_accelerator


def protected_bytes(path: Path) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 1024 * 1024):
            raise MaintenanceError("OpenClaw source is not a protected file")
        return stream.read()


def secret_exists(name: str) -> bool:
    return docker("secret", "inspect", name, check=False).returncode == 0


def ensure_secret(name: str, source: Path, purpose: str, *, already_published: bool = False) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", name):
        raise MaintenanceError("invalid OpenClaw Secret name")
    data = protected_bytes(source)
    if not data:
        raise MaintenanceError("empty OpenClaw Secret source")
    wanted = {"ai-stand.openclaw-secret-type": purpose,
              "ai-stand.openclaw-secret-sha256": hashlib.sha256(data).hexdigest()}
    if secret_exists(name):
        labels = json.loads(docker("secret", "inspect", "--format", "{{json .Spec.Labels}}", name).stdout)
        if not isinstance(labels, dict) or any(labels.get(key) != value for key, value in wanted.items()):
            raise MaintenanceError("OpenClaw Secret does not match its protected source")
        return
    if already_published:
        raise MaintenanceError("previous OpenClaw Secret is unavailable")
    labels = [argument for key, value in wanted.items() for argument in ("--label", f"{key}={value}")]
    docker("secret", "create", *labels, name, "-", data=data)


def run(name: str, *args: str, environment: dict[str, str] | None = None) -> None:
    result = subprocess.run([sys.executable, str(HERE / name), *args], cwd=ROOT,
                            env=dict(os.environ, **(environment or {})), capture_output=True, timeout=300)
    if result.returncode:
        if name == "migrate_service_account_config.py" and (
                b"OpenClaw identity migration target differs from legacy config" in result.stderr):
            raise MaintenanceError("OPENCLAW_IDENTITY_CONFIG_CONFLICT")
        raise MaintenanceError(f"OpenClaw {name} failed")


def image_id(ref: str) -> str:
    value = docker("image", "inspect", "--format", "{{.Id}}", ref).stdout.decode().strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
        raise MaintenanceError("OpenClaw image has no immutable ID")
    return value


def prepare_runtime_pin_change(profile: dict, directory: Path, target: Path) -> None:
    """Copy a verified published controller config, replacing only the four image fields."""
    values = profile["composeEnvironment"]
    previous = values["OPENCLAW_RUNTIME_PIN_SOURCE_REVISION"]
    if not re.fullmatch(r"[A-Za-z0-9-]+", previous):
        raise MaintenanceError("invalid previous OpenClaw runtime revision")
    source = directory / f"controller-{previous}.json"
    if source == target:
        raise MaintenanceError("OpenClaw runtime change requires a new protected revision")
    ensure_secret(values["OPENCLAW_RUNTIME_PIN_SOURCE_SECRET"], source, "tenant-config", already_published=True)
    desired = json.loads(protected_bytes(source))
    gateway = desired["gateway"]
    for key, ref in (("image", values["OPENCLAW_IMAGE"]), ("sandboxImage", values["OPENCLAW_SSH_SANDBOX_IMAGE"])):
        if not isinstance(gateway.get(key), str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", gateway.get(key + "Id", "")):
            raise MaintenanceError("previous OpenClaw runtime image pin is invalid")
        gateway[key] = ref
        gateway[key + "Id"] = image_id(ref)
    if target.exists() or target.is_symlink():
        if json.loads(protected_bytes(target)) != desired:
            raise MaintenanceError("OPENCLAW_IDENTITY_CONFIG_CONFLICT")
        return
    with tempfile.NamedTemporaryFile(mode="wb", dir=directory, prefix=".controller-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write((json.dumps(desired, sort_keys=True, indent=2) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.link(temporary, target)
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            temporary.unlink(missing_ok=True)


def approved_context(path: Path, generation: str) -> dict[str, str]:
    if not path.exists() and not path.is_symlink():
        return {}
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise MaintenanceError("invalid OpenClaw model approval directory")
    values = {}
    for line in protected_bytes(path).decode().splitlines():
        key, separator, value = line.partition("=")
        if not separator:
            continue
        if key in values:
            raise MaintenanceError("duplicate OpenClaw model approval field")
        values[key] = value
    if values.get("MODEL_FINGERPRINT") != generation:
        return {}
    context = values.get("CHAT_CONTEXT_LENGTH", "")
    if not re.fullmatch(r"[1-9][0-9]*", context) or any(
            not re.fullmatch(r"sha256:[a-f0-9]{64}", values.get(key, ""))
            for key in ("CHAT_IMAGE_ID", "EMBEDDING_IMAGE_ID")):
        raise MaintenanceError("OpenClaw model approval lacks context or image identity")
    tokens = values.get("OPENCLAW_MAX_TOKENS", "")
    if tokens and (not re.fullmatch(r"[1-9][0-9]*", tokens) or int(tokens) > int(context)):
        raise MaintenanceError("invalid approved response token limit")
    return values


def configure(profile: dict, storage: Path, tenant_dir: Path, config: Path, *, migrate_image: bool) -> None:
    compose = profile["composeEnvironment"]
    domains = profile["domains"]
    stack = profile["stack"]
    if "gitea" not in profile["components"]:
        raise MaintenanceError("personal OpenClaw SSH requires Gitea")
    gitea_data = storage / "gitea-data/gitea/data"
    gitea_port = compose.get("GITEA_SSH_PORT", "2222")
    run("prepare_gitea_known_hosts.py", "--gitea-data-root", str(gitea_data), "--public-key-file",
        str(gitea_data / "ssh/gitea.ed25519.pub"), "--hostname", domains["gitea"], "--port", gitea_port,
        "--output", str(tenant_dir / "ssh/gitea_known_hosts"))

    inference = profile["inference"]
    chat = inference["chat"]
    embedding = inference["embedding"]
    versions = [re.search(r":(\d{4}\.\d{2}\.\d{2}-\d+)-(?:cpu|nvidia|amd-gfx[0-9a-f]+)$", compose[image])
                for image in ("LLAMACPP01_RUNTIME_IMAGE", "LLAMACPP02_RUNTIME_IMAGE")]
    if any(match is None for match in versions) or versions[0].group(1) != versions[1].group(1):
        raise MaintenanceError("OpenClaw bootstrap model runtime versions differ")
    result = selection(json.loads((CATALOG / "catalog.lock.json").read_bytes()), chat["model"], embedding["model"],
                       versions[0].group(1), compose.get("AI01_ROCM_GFX_VERSION", "none"),
                       compose.get("AI02_ROCM_GFX_VERSION", "none"), chat["contextLength"], embedding["contextLength"],
                       accelerator=select_accelerator(inference["accelerator"]), chat_quantization=chat["quantization"],
                       embedding_quantization=embedding["quantization"])

    gateway = compose["OPENCLAW_IMAGE"]
    sandbox = compose["OPENCLAW_SSH_SANDBOX_IMAGE"]
    image = image_id(gateway)
    sandbox_image = image_id(sandbox)
    legacy = f"{stack}_openclaw-gateway"
    legacy_env = service_environment(legacy) if docker("service", "inspect", legacy, check=False).returncode == 0 else {}
    prefix = "/home/ai/.openclaw/memory/lancedb-"
    default_db = prefix + result["generation"][:16]
    db_path = legacy_env.get("OPENCLAW_LANCEDB_DB_PATH", "")
    if not re.fullmatch(re.escape(prefix) + "[a-f0-9]{16}", db_path):
        db_path = default_db
    context_file = storage / "llamacpp-data/llamacpp01/state/.ai-stand" / profile["installation"] / "context.env"
    approved = approved_context(context_file, result["generation"])
    context = int(approved.get("CHAT_CONTEXT_LENGTH", chat["contextLength"]))
    tokens = legacy_env.get("OPENCLAW_MAX_TOKENS", "")
    if not re.fullmatch(r"[1-9][0-9]*", tokens):
        tokens = compose.get("OPENCLAW_MAX_TOKENS", str(context // 4)) or str(context // 4)
    tokens = approved.get("OPENCLAW_MAX_TOKENS") or tokens
    mcp = any(name.endswith("-mcp") for name in profile["components"])
    coder_mcp = compose.get("OPENCLAW_CODER_MCP_ENABLED", "0")
    if coder_mcp not in {"0", "1"} or (coder_mcp == "1" and "coder" not in profile["components"]):
        raise MaintenanceError("invalid OpenClaw Coder MCP selection")
    for path, mode in ((tenant_dir, 0o700), (tenant_dir / "model-access-keys", 0o700),
                       (tenant_dir / "sandbox-ssh", 0o700), (tenant_dir / "routes", 0o755),
                       (tenant_dir / "model-access", 0o755)):
        path.mkdir(parents=True, exist_ok=True, mode=mode)
    values = {
        "AUTHENTIK_ADDRESS": f"https://{domains['authentik']}", "ISSUER_PATH": profile["authentik"]["identityIssuerPath"],
        "GROUP": "ai-users", "ADMIN_GROUP": "ai-admins",
        "AUTHENTIK_TOKEN_FILE": str(storage / "_secrets/openclaw-reconsiler-authentik-token"),
        "PUBLIC_ORIGIN": f"https://{domains['openclaw']}", "GITEA_HOST": domains["gitea"], "GITEA_SSH_PORT": gitea_port,
        "GITEA_SERVICE": f"{stack}_gitea", "STORAGE_ROOT": str(storage), "GATEWAY_IMAGE": gateway,
        "GATEWAY_IMAGE_ID": image, "SSH_SANDBOX_IMAGE": sandbox, "SSH_SANDBOX_IMAGE_ID": sandbox_image,
        "MODEL_ACCESS_AUTHORIZER_IMAGE": compose["MODEL_ACCESS_AUTHORIZER_IMAGE"], "CHAT_MODEL_ID": chat["model"],
        "CHAT_MODEL_SOURCE": f"{chat['model']}@{chat['quantization'].lower()}", "CHAT_CONTEXT_LENGTH": str(context),
        "MAX_TOKENS": tokens, "EMBEDDING_MODEL_ID": embedding["model"],
        "EMBEDDING_DIMENSIONS": str(result["roles"]["embedding"]["dimensions"]),
        "LANCEDB_ENABLED": "1", "LANCEDB_DB_PATH": db_path, "READONLY_MCP_ENABLED": str(int(mcp)),
        "WEBDAV_MCP_ENABLED": compose.get("OPENCLAW_READONLY_MCP_WEBDAV_ENABLED", "0"),
        "READONLY_MCP_BASE_URL": f"https://{domains['agentgateway']}",
        "READONLY_MCP_PATH_PREFIX": compose.get("READONLY_MCP_PATH_PREFIX", "/mcp/work"),
        "CODER_MCP_ENABLED": coder_mcp, "CODER_MCP_URL": f"https://{domains['coder']}/api/experimental/mcp/http",
        "AGENTGATEWAY_BASE_URL": "http://agentgateway:4000/v1", "PROVIDER_TIMEOUT_SECONDS": "86400",
        "STACK": stack, "TENANT_STACK": f"{stack}-openclaw", "AGENTGATEWAY_SERVICE": f"{stack}_agentgateway",
        "MODEL_ACCESS_AUTHORIZER_SERVICE": f"{stack}_openclaw-model-access-authorizer", "LEGACY_SERVICE": legacy,
        "NGINX_SERVICE": profile["ingressRollout"]["service"], "TIMEZONE": profile.get("timezone", "UTC"),
        "NODE_LABEL": "ai-stand.openclaw",
    }
    environment = {f"OPENCLAW_BOOTSTRAP_{key}": value for key, value in values.items()}
    if migrate_image:
        backup = storage / "_backups"
        backup.mkdir(mode=0o700, exist_ok=True)
        digest = hashlib.sha256(protected_bytes(config)).hexdigest()
        arguments = ("--config", str(config), "--backup-dir", str(backup), "--expected-current-sha256", digest)
        run("configure.py", *arguments, "--image-pin-migration-plan", environment=environment)
        run("configure.py", *arguments, "--image-pin-migration-apply", environment=environment)
    for action in ("--plan", "--write"):
        run("configure.py", "--config", str(config), action, environment=environment)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("configure-openclaw-tenants", "migrate-openclaw-tenant-identity",
                                               "migrate-openclaw-tenant-image-pin"))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    try:
        profile = load_profile(ROOT, args.installation)
        owner = profile["nodes"][profile["deploymentNode"]]["hostname"].casefold()
        if args.node_name != profile["deploymentNode"] or socket.gethostname().casefold() not in {owner, owner.split(".")[0]}:
            raise MaintenanceError("OpenClaw input preparation requires the installation manager")
        if "openclaw" not in profile["components"]:
            raise MaintenanceError("OpenClaw is disabled")
        compose = profile["composeEnvironment"]
        storage = Path(profile["storage"]["root"])
        tenant_dir = storage / "ai-stand-data/openclaw-tenants"
        revision = compose["OPENCLAW_TENANT_CONFIG_REVISION"]
        previous = compose.get("OPENCLAW_TENANT_CONFIG_LEGACY_REVISION", "2026-11-08-1")
        if any(not re.fullmatch(r"[A-Za-z0-9-]+", value) for value in (revision, previous)):
            raise MaintenanceError("invalid OpenClaw configuration revision")
        config = tenant_dir / f"controller-{revision}.json"
        config_secret = compose["OPENCLAW_TENANT_CONFIG_SECRET_NAME"]
        token = storage / "_secrets/openclaw-reconsiler-authentik-token"
        with installation_lock(wait=120):
            protected_bytes(token)
            if args.operation == "migrate-openclaw-tenant-identity" and "OPENCLAW_RUNTIME_PIN_SOURCE_REVISION" in compose:
                prepare_runtime_pin_change(profile, tenant_dir, config)
            elif args.operation == "migrate-openclaw-tenant-identity":
                legacy = tenant_dir / f"controller-{previous}.json"
                protected_bytes(legacy)
                verify = []
                if config.is_file() and secret_exists(config_secret):
                    ensure_secret(config_secret, config, "tenant-config")
                    verify.append("--accept-existing-verified-target")
                run("migrate_service_account_config.py", "--source", str(legacy), "--target", str(config),
                    "--backup-dir", str(storage / "_backups/openclaw-tenant-identity"), *verify)
            else:
                configure(profile, storage, tenant_dir, config,
                          migrate_image=args.operation == "migrate-openclaw-tenant-image-pin")
            ensure_secret(compose["OPENCLAW_TENANT_AUTHENTIK_SECRET_NAME"], token, "authentik-token")
            ensure_secret(config_secret, config, "tenant-config")
    except MaintenanceError as error:
        if str(error) == "OPENCLAW_IDENTITY_CONFIG_CONFLICT":
            print("AI_STAND_SAFE_ERROR_CODE=OPENCLAW_IDENTITY_CONFIG_CONFLICT", file=sys.stderr)
        print(f"FAIL openclaw {args.operation}", file=sys.stderr)
        return 1
    except (DeployError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        print(f"FAIL openclaw {args.operation}", file=sys.stderr)
        return 1
    print(f"PASS openclaw {args.operation}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
