#!/usr/bin/env python3
"""Create the root-only OpenClaw tenant controller configuration for one installation."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import urllib.parse
from typing import Any

from reconcile import json_request, read_token_file


class ConfigureError(RuntimeError):
    pass


def required_env(name: str, maximum: int = 2048) -> str:
    value = os.environ.get(name, "").strip()
    if not value or len(value) > maximum:
        raise ConfigureError(f"{name} is required and must be at most {maximum} characters")
    return value


def absolute_env(name: str) -> str:
    value = required_env(name)
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigureError(f"{name} must be an absolute path without traversal")
    return str(path)


def enabled_env(name: str) -> bool:
    value = os.environ.get(name, "0").strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off", ""}:
        return False
    raise ConfigureError(f"{name} must be a boolean value")


def integer_env(name: str, minimum: int = 1, maximum: int = 1048576) -> int:
    value = required_env(name, 32)
    if not re.fullmatch(r"[0-9]+", value):
        raise ConfigureError(f"{name} must be an integer")
    number = int(value)
    if not minimum <= number <= maximum:
        raise ConfigureError(f"{name} is outside the accepted range")
    return number


def list_result(address: str, token: str, path: str) -> list[dict[str, Any]]:
    separator = "&" if "?" in path else "?"
    response = json_request(f"{address.rstrip('/')}/api/v3{path}{separator}page_size=1000", token)
    results = response.get("results")
    if not isinstance(results, list) or response.get("next"):
        raise ConfigureError("Authentik returned an incomplete identity inventory")
    if any(not isinstance(item, dict) for item in results):
        raise ConfigureError("Authentik returned an invalid identity inventory")
    return results


def verify_group_exists(address: str, token: str, group_name: str) -> None:
    groups = list_result(address, token, f"/core/groups/?name={urllib.parse.quote(group_name)}")
    group = next((item for item in groups if item.get("name") == group_name and item.get("pk") is not None), None)
    if group is None:
        raise ConfigureError(f"Authentik group is missing: {group_name}")


def build_config() -> dict[str, Any]:
    address = required_env("OPENCLAW_BOOTSTRAP_AUTHENTIK_ADDRESS")
    parsed_address = urllib.parse.urlparse(address)
    if (parsed_address.scheme != "https" or not parsed_address.netloc or parsed_address.username
            or parsed_address.password or parsed_address.path not in ("", "/")
            or parsed_address.query or parsed_address.fragment):
        raise ConfigureError("OPENCLAW_BOOTSTRAP_AUTHENTIK_ADDRESS must be an HTTPS origin")
    issuer_path = required_env("OPENCLAW_BOOTSTRAP_ISSUER_PATH", 512).rstrip("/")
    if not re.fullmatch(r"/application/o/[a-z0-9-]+", issuer_path):
        raise ConfigureError("OPENCLAW_BOOTSTRAP_ISSUER_PATH must identify an Authentik OIDC provider")
    issuer = f"{address.rstrip('/')}{issuer_path}/"
    group = os.environ.get("OPENCLAW_BOOTSTRAP_GROUP", "ai-users").strip()
    admin_group = os.environ.get("OPENCLAW_BOOTSTRAP_ADMIN_GROUP", "ai-admins").strip()
    if not group or not admin_group or len(group) > 128 or len(admin_group) > 128:
        raise ConfigureError("OpenClaw tenant group names are invalid")

    api_token_host_file = Path(absolute_env("OPENCLAW_BOOTSTRAP_AUTHENTIK_TOKEN_FILE"))
    token = read_token_file(api_token_host_file)
    verify_group_exists(address, token, group)
    verify_group_exists(address, token, admin_group)
    public_origin = required_env("OPENCLAW_BOOTSTRAP_PUBLIC_ORIGIN")
    public = urllib.parse.urlparse(public_origin)
    if (public.scheme != "https" or not public.netloc or public.username or public.password
            or public.path not in ("", "/") or public.query or public.fragment):
        raise ConfigureError("OPENCLAW_BOOTSTRAP_PUBLIC_ORIGIN must be an HTTPS origin")
    gitea_host = required_env("OPENCLAW_BOOTSTRAP_GITEA_HOST", 253).lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", gitea_host):
        raise ConfigureError("OPENCLAW_BOOTSTRAP_GITEA_HOST must be a DNS hostname")
    gitea_ssh_port = integer_env("OPENCLAW_BOOTSTRAP_GITEA_SSH_PORT", 1, 65535)

    storage_root = Path(absolute_env("OPENCLAW_BOOTSTRAP_STORAGE_ROOT"))
    data_root = storage_root / "openclaw-data"
    control_root = storage_root / "ai-stand-data" / "openclaw-tenants"
    gateway_image = required_env("OPENCLAW_BOOTSTRAP_GATEWAY_IMAGE", 256)
    image_id = required_env("OPENCLAW_BOOTSTRAP_GATEWAY_IMAGE_ID", 80)
    sandbox_image_id = required_env("OPENCLAW_BOOTSTRAP_SSH_SANDBOX_IMAGE_ID", 80)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ConfigureError("candidate Gateway image ID must be an immutable SHA-256 ID")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", sandbox_image_id):
        raise ConfigureError("candidate SSH sandbox image ID must be an immutable SHA-256 ID")
    gateway = {
        "image": gateway_image,
        "imageId": image_id,
        "sandboxImage": required_env("OPENCLAW_BOOTSTRAP_SSH_SANDBOX_IMAGE", 256),
        "sandboxImageId": sandbox_image_id,
        "modelAccessAuthorizerImage": required_env("OPENCLAW_BOOTSTRAP_MODEL_ACCESS_AUTHORIZER_IMAGE", 256),
        "chatModelId": required_env("OPENCLAW_BOOTSTRAP_CHAT_MODEL_ID", 256),
        "chatModelSource": required_env("OPENCLAW_BOOTSTRAP_CHAT_MODEL_SOURCE", 256),
        "chatContextLength": integer_env("OPENCLAW_BOOTSTRAP_CHAT_CONTEXT_LENGTH", 1024),
        "maxTokens": integer_env("OPENCLAW_BOOTSTRAP_MAX_TOKENS", 1),
        "embeddingModelId": required_env("OPENCLAW_BOOTSTRAP_EMBEDDING_MODEL_ID", 256),
        "embeddingDimensions": integer_env("OPENCLAW_BOOTSTRAP_EMBEDDING_DIMENSIONS", 1),
        "giteaHost": gitea_host,
        "giteaSshPort": gitea_ssh_port,
        "lancedbEnabled": enabled_env("OPENCLAW_BOOTSTRAP_LANCEDB_ENABLED"),
        "lancedbDbPath": os.environ.get(
            "OPENCLAW_BOOTSTRAP_LANCEDB_DB_PATH", "/home/ai/.openclaw/memory/lancedb"
        ).strip(),
        "readonlyMcpEnabled": enabled_env("OPENCLAW_BOOTSTRAP_READONLY_MCP_ENABLED"),
        "webdavMcpEnabled": enabled_env("OPENCLAW_BOOTSTRAP_WEBDAV_MCP_ENABLED"),
        "readonlyMcpBaseUrl": os.environ.get("OPENCLAW_BOOTSTRAP_READONLY_MCP_BASE_URL", "").strip(),
        "readonlyMcpPathPrefix": os.environ.get("OPENCLAW_BOOTSTRAP_READONLY_MCP_PATH_PREFIX", "/mcp/work").strip(),
        "coderMcpEnabled": enabled_env("OPENCLAW_BOOTSTRAP_CODER_MCP_ENABLED"),
        "agentgatewayBaseUrl": os.environ.get(
            "OPENCLAW_BOOTSTRAP_AGENTGATEWAY_BASE_URL", "http://agentgateway:4000/v1"
        ).strip(),
        "telegramSecretPrefix": "ai-stand-openclaw-telegram",
        "providerTimeoutSeconds": integer_env("OPENCLAW_BOOTSTRAP_PROVIDER_TIMEOUT_SECONDS", 30, 604800),
    }
    if gateway["maxTokens"] >= gateway["chatContextLength"] / 2:
        raise ConfigureError("OPENCLAW_BOOTSTRAP_MAX_TOKENS leaves too little input/history context")
    if gateway["lancedbEnabled"] and not gateway["lancedbDbPath"].startswith("/home/ai/"):
        raise ConfigureError("LanceDB must remain inside this tenant's OpenClaw home")
    if gateway["readonlyMcpEnabled"]:
        mcp_url = urllib.parse.urlparse(gateway["readonlyMcpBaseUrl"])
        if mcp_url.scheme != "https" or not mcp_url.netloc or mcp_url.path not in ("", "/"):
            raise ConfigureError("enabled read-only MCP needs an HTTPS origin")
    if gateway["coderMcpEnabled"]:
        coder_url = required_env("OPENCLAW_BOOTSTRAP_CODER_MCP_URL", 2048)
        gateway["coderMcpUrl"] = coder_url

    return {
        "version": 2,
        "issuer": issuer,
        "authentik": {
            "address": address.rstrip("/"),
            "apiTokenFile": "/run/secrets/openclaw-authentik-token",
            "serviceAccount": "ai-stand-openclaw-reconsiler",
            "profileAccount": "ai-stand",
        },
        "publicOrigin": public_origin.rstrip("/"),
        "group": group,
        "adminGroup": admin_group,
        "topology": {
            "stack": os.environ.get("OPENCLAW_BOOTSTRAP_STACK", "ai-stand"),
            "openclawReconcileService": os.environ.get(
                "OPENCLAW_BOOTSTRAP_RECONCILE_SERVICE",
                os.environ.get("OPENCLAW_BOOTSTRAP_STACK", "ai-stand") + "_openclaw-reconcile",
            ),
            "tenantStack": os.environ.get("OPENCLAW_BOOTSTRAP_TENANT_STACK", "ai-stand-openclaw"),
            "agentgatewayService": os.environ.get("OPENCLAW_BOOTSTRAP_AGENTGATEWAY_SERVICE", "ai-stand_agentgateway"),
            "modelAccessAuthorizerService": os.environ.get(
                "OPENCLAW_BOOTSTRAP_MODEL_ACCESS_AUTHORIZER_SERVICE",
                "ai-stand_openclaw-model-access-authorizer",
            ),
            "giteaService": os.environ.get("OPENCLAW_BOOTSTRAP_GITEA_SERVICE", "ai-stand_gitea"),
            "openclawServicePrefix": "gateway-",
            "legacyOpenClawService": os.environ.get("OPENCLAW_BOOTSTRAP_LEGACY_SERVICE", "ai-stand_openclaw-gateway"),
            "nginxServices": [os.environ.get("OPENCLAW_BOOTSTRAP_NGINX_SERVICE", "ai-stand-ingress_nginx")],
        },
        "storage": {
            "dataRoot": str(data_root),
            "gitKeyCatalogRoot": str(storage_root / "ai-stand-data" / "git-keys"),
            "giteaKnownHostsFile": str(control_root / "ssh" / "gitea_known_hosts"),
            "sandboxSshRoot": str(control_root / "sandbox-ssh"),
            "modelAccessKeysRoot": str(control_root / "model-access-keys"),
            "modelAccessSnapshot": str(control_root / "model-access" / "permissions.json"),
            "openrouterModelsFile": str(control_root / "openrouter-models.json"),
            "composeFile": str(control_root / "tenants.compose.yaml"),
            "routeMap": str(control_root / "routes" / "tenant-routes.map"),
            "manifest": str(control_root / "manifest.json"),
        },
        "gateway": gateway,
        "networkTrustedProxy": "tenant-network-only",
        "routeLeaseSeconds": 600,
        "startupWaitSeconds": 180,
        "timezone": os.environ.get("OPENCLAW_BOOTSTRAP_TIMEZONE", "UTC"),
        "nodeLabel": os.environ.get("OPENCLAW_BOOTSTRAP_NODE_LABEL", "ai-stand.openclaw"),
    }


def atomic_create(path: Path, data: bytes) -> None:
    if os.geteuid() != 0:
        raise ConfigureError("writing the OpenClaw tenant configuration requires root")
    parent = path.parent
    if parent.exists():
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ConfigureError("OpenClaw tenant configuration directory must be private and root-owned")
    else:
        raise ConfigureError("OpenClaw tenant configuration directory must be prepared by the host stage")
    temporary = parent / f".{path.name}.{os.getpid()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, 0, 0)
        os.chmod(temporary, 0o600)
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            current = path.lstat()
            if not stat.S_ISREG(current.st_mode) or stat.S_ISLNK(current.st_mode) or current.st_uid != 0 or current.st_mode & 0o077:
                raise ConfigureError("existing OpenClaw tenant configuration has unsafe ownership or mode")
            if path.read_bytes() != data:
                raise ConfigureError("existing OpenClaw tenant configuration differs; refusing to overwrite drift")
        os.chmod(path, 0o600)
        os.chown(path, 0, 0)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def secure_regular_file(path: Path, label: str) -> bytes:
    descriptor = -1
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or info.st_size > 65536):
            raise ConfigureError(f"{label} must be a root-owned 0600 regular file")
        chunks = bytearray()
        while len(chunks) <= 65536:
            part = os.read(descriptor, min(8192, 65537 - len(chunks)))
            if not part:
                return bytes(chunks)
            chunks.extend(part)
        raise ConfigureError(f"{label} exceeds its maximum size")
    except OSError as error:
        raise ConfigureError(f"{label} cannot be read safely") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def migrate_image_pin(path: Path, desired: dict[str, Any], backup_dir: Path,
                      apply: bool, expected_sha256: str | None) -> dict[str, Any]:
    if os.geteuid() != 0:
        raise ConfigureError("image-pin migration requires root")
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigureError("--config must be an absolute path without traversal")
    if not backup_dir.is_absolute() or ".." in backup_dir.parts:
        raise ConfigureError("--backup-dir must be an absolute path without traversal")
    parent_dir = path.parent
    parent_info = parent_dir.lstat()
    if (not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode)
            or parent_info.st_uid != 0 or stat.S_IMODE(parent_info.st_mode) != 0o700):
        raise ConfigureError("OpenClaw tenant configuration directory must be root-owned and 0700")
    current_bytes = secure_regular_file(path, "existing OpenClaw tenant configuration")
    current_sha = hashlib.sha256(current_bytes).hexdigest()
    if expected_sha256 is not None and current_sha != expected_sha256:
        raise ConfigureError("protected OpenClaw configuration changed after the migration plan")
    try:
        current = json.loads(current_bytes)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ConfigureError("existing OpenClaw tenant configuration is invalid JSON") from error
    if not isinstance(current, dict) or not isinstance(current.get("gateway"), dict):
        raise ConfigureError("existing OpenClaw tenant configuration has an invalid shape")

    # Compare the full configuration. Only the pinned image reference and its
    # immutable Docker image ID are permitted to differ in this migration.
    unchanged_candidate = json.loads(json.dumps(desired))
    unchanged_candidate["gateway"]["image"] = current["gateway"].get("image")
    unchanged_candidate["gateway"]["imageId"] = current["gateway"].get("imageId")
    if current != unchanged_candidate:
        raise ConfigureError("OpenClaw tenant configuration has unrelated drift; image-pin migration refused")
    if current["gateway"].get("image") == desired["gateway"]["image"] \
            and current["gateway"].get("imageId") == desired["gateway"]["imageId"]:
        return {"state": "unchanged", "configurationSha256": current_sha,
                "gatewayImage": desired["gateway"]["image"], "backup": None}
    old_image = current["gateway"].get("image")
    old_image_id = current["gateway"].get("imageId")
    if (not isinstance(old_image, str) or not isinstance(old_image_id, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", old_image_id)):
        raise ConfigureError("existing OpenClaw image pin is invalid")

    backup_info = backup_dir.lstat()
    if (not stat.S_ISDIR(backup_info.st_mode) or stat.S_ISLNK(backup_info.st_mode)
            or backup_info.st_uid != 0 or stat.S_IMODE(backup_info.st_mode) != 0o700):
        raise ConfigureError("--backup-dir must be a root-owned 0700 directory")
    backup = backup_dir / f"openclaw-tenant-config-before-image-pin-{current_sha[:16]}.json"
    backup_reused = False
    if backup.exists() or backup.is_symlink():
        existing_backup = secure_regular_file(backup, "existing OpenClaw image-pin backup")
        if hashlib.sha256(existing_backup).hexdigest() != current_sha:
            raise ConfigureError("an image-pin backup with this receipt has unexpected content")
        backup_reused = True

    new_bytes = (json.dumps(desired, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    if not apply:
        return {"state": "would-migrate", "configurationSha256": current_sha,
                "gatewayImage": desired["gateway"]["image"],
                "gatewayImageId": desired["gateway"]["imageId"],
                "previousGatewayImage": old_image,
                "previousGatewayImageId": old_image_id,
                "backup": str(backup)}

    if not backup_reused:
        descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchown(descriptor, 0, 0)
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(current_bytes)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            try:
                backup.unlink()
            except OSError:
                pass
            raise
        backup_fd = os.open(backup_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(backup_fd)
        finally:
            os.close(backup_fd)
    if hashlib.sha256(secure_regular_file(backup, "OpenClaw image-pin backup")).hexdigest() != current_sha:
        raise ConfigureError("OpenClaw image-pin backup checksum verification failed")

    if hashlib.sha256(secure_regular_file(path, "existing OpenClaw tenant configuration")).hexdigest() != current_sha:
        raise ConfigureError("protected OpenClaw configuration changed during migration")
    temporary = parent_dir / f".{path.name}.{os.getpid()}.image-pin.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchown(descriptor, 0, 0)
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(new_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(parent_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return {"state": "migrated", "configurationSha256": hashlib.sha256(new_bytes).hexdigest(),
            "gatewayImage": desired["gateway"]["image"], "backup": str(backup),
            "backupSha256": current_sha}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--image-pin-migration-plan", action="store_true")
    mode.add_argument("--image-pin-migration-apply", action="store_true")
    parser.add_argument("--backup-dir", type=Path)
    parser.add_argument("--expected-current-sha256")
    args = parser.parse_args()
    try:
        config = build_config()
        raw = (json.dumps(config, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
        path = args.config
        if args.image_pin_migration_plan or args.image_pin_migration_apply:
            if args.backup_dir is None:
                raise ConfigureError("--backup-dir is required for image-pin migration")
            if args.expected_current_sha256 is not None and not re.fullmatch(
                    r"[0-9a-f]{64}", args.expected_current_sha256):
                raise ConfigureError("--expected-current-sha256 must be a SHA-256 digest")
            if args.image_pin_migration_apply and args.expected_current_sha256 is None:
                raise ConfigureError("image-pin migration apply requires --expected-current-sha256 from plan")
            result = migrate_image_pin(path, config, args.backup_dir,
                                       args.image_pin_migration_apply, args.expected_current_sha256)
            print(json.dumps({"configuration": str(path), **result}, sort_keys=True))
            return 0
        if not path.is_absolute() or ".." in path.parts:
            raise ConfigureError("--config must be an absolute path without traversal")
        state = "absent"
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                raise ConfigureError("existing OpenClaw tenant configuration has unsafe ownership or mode")
            if path.read_bytes() != raw:
                raise ConfigureError("existing OpenClaw tenant configuration differs; refusing to overwrite drift")
            state = "unchanged"
        if args.write and state == "absent":
            atomic_create(path, raw)
            state = "created"
        print(json.dumps({
            "configuration": str(path),
            "state": state,
            "issuer": config["issuer"],
            "cleanInstall": True,
            "gatewayImageId": config["gateway"]["imageId"],
            "modelAccessAuthorizerImage": config["gateway"]["modelAccessAuthorizerImage"],
            "enabledMcp": config["gateway"]["readonlyMcpEnabled"],
            "coderMcpEnabled": config["gateway"]["coderMcpEnabled"],
            "sha256": hashlib.sha256(raw).hexdigest(),
            "subject": "[redacted]",
        }, sort_keys=True))
        return 0
    except (ConfigureError, OSError, ValueError, TypeError) as error:
        print(f"openclaw-tenant-configure: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
