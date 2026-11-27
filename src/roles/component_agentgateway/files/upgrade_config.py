"""Adapt and validate the deployed Agentgateway configuration before a 1.7 rollout."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile

from .config_transaction import GatewayTransactionError, _atomic_bytes, _locks, _safe_regular, _sync_directory


OWNER_LOCK = Path("/run/lock/ai-stand-agentgateway-reconcile.lock")
TARGET_IMAGE = re.compile(r"cr\.agentgateway\.dev/agentgateway:v1\.7\.0(?:@sha256:[a-f0-9]{64})?\Z")
SINGLE_AUTH = b'"authorization" in request.headers && size(request.headers.raw()["authorization"]) == 1'
OLD_AUTH = b'("authorization" in request.headers) && '
AUTH_HEADER = b'request.headers["authorization"]'
AUTH_VALUE = b'request.headers.raw()["authorization"][0]'
IDENTITY_HEADER = b'request.headers["x-openwebui-user-email"]'
MODEL_HEADER = b'response.headers["x-ai-stand-allowed-models"]'
MAX_INPUT = 16 * 1024 * 1024


def _substitute(raw: bytes, before: bytes, after: bytes, count: int = 1) -> bytes:
    existing = raw.count(after)
    if existing == count:
        return raw
    if existing or raw.count(before) != count:
        raise GatewayTransactionError("Agentgateway 1.7 configuration preimage is ambiguous")
    return raw.replace(before, after)


def config_for_image(raw: bytes, image: str) -> bytes:
    """Retain routes/secrets and apply only the 1.7 policy compatibility changes."""
    if not TARGET_IMAGE.fullmatch(image):
        return raw
    raw = _substitute(raw, b"    mode: readOnly\n", b"    mode: readOnly\n  session:\n    key: disabled\n")
    raw = _substitute(raw, b"    oidc:\n      issuer: ", b"    oidc:\n      credentials: session\n      issuer: ")
    raw = _substitute(raw, OLD_AUTH, b"(" + SINGLE_AUTH + b") && ", 3)
    raw = _substitute(raw, AUTH_HEADER, AUTH_VALUE, 6)
    raw = _substitute(raw, b'"x-openwebui-user-email" in request.headers ? ' + IDENTITY_HEADER,
                      b'"x-openwebui-user-email" in request.headers && '
                      b'size(request.headers.raw()["x-openwebui-user-email"]) == 1 ? '
                      b'request.headers.raw()["x-openwebui-user-email"][0]')
    raw = _substitute(raw, MODEL_HEADER,
                      b'("x-ai-stand-allowed-models" in response.headers && '
                      b'size(response.headers.raw()["x-ai-stand-allowed-models"]) == 1) ? '
                      b'response.headers.raw()["x-ai-stand-allowed-models"][0] : ""')
    raw = _substitute(raw, b'&& has(extauthz.models))\'\n',
                      b'&& has(extauthz.models) && extauthz.models != "")\'\n')
    return raw


def _docker(cli: list[str], *args: str) -> bytes:
    try:
        return subprocess.run([*cli, *args], check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=30).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise GatewayTransactionError("Agentgateway validation Docker query failed") from error


def _one_row(raw: bytes) -> dict:
    rows = json.loads(raw)
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise GatewayTransactionError("Agentgateway validation inventory is ambiguous")
    return rows[0]


def _local_task(cli: list[str], service: dict) -> str:
    ids = _docker(cli, "ps", "--no-trunc", "--filter", f"label=com.docker.swarm.service.id={service['ID']}",
                  "--format", "{{.ID}}").decode("ascii").splitlines()
    if len(ids) != 1 or not re.fullmatch(r"[a-f0-9]{64}", ids[0]):
        raise GatewayTransactionError("Agentgateway operation requires one local running task")
    return ids[0]


def _validation_inputs(cli: list[str], name: str, work: Path) -> str:
    service = _one_row(_docker(cli, "service", "inspect", name))
    declared = service["Spec"]["TaskTemplate"]["ContainerSpec"]
    if service["Spec"]["Labels"].get("ai-stand.agentgateway") != "true" or declared.get("User") != "10000:20000":
        raise GatewayTransactionError("Agentgateway validation service identity differs")
    task = _local_task(cli, service)
    current = _one_row(_docker(cli, "container", "inspect", task))
    pid = current["State"]["Pid"]
    if type(pid) is not int or pid <= 1 or current["State"]["Running"] is not True:
        raise GatewayTransactionError("Agentgateway validation task is unavailable")
    env = declared.get("Env") or []
    if (not isinstance(env, list) or not all(isinstance(item, str) and
            re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*=[^\x00\r\n]*", item) for item in env)
            or len({item.partition("=")[0] for item in env}) != len(env)
            or any(item.startswith("SESSION_KEY=") and item != "SESSION_KEY=disabled" for item in env)):
        raise GatewayTransactionError("Agentgateway validation environment is incompatible")
    _atomic_bytes(work / "environment", "\n".join(env).encode() + b"\n", 0o600, 0, 0)
    copied = work / "secrets"
    copied.mkdir(mode=0o750)
    os.chown(copied, 0, 20000)
    os.chmod(copied, 0o750)
    for secret in declared.get("Secrets") or []:
        filename = secret.get("File", {}).get("Name")
        if not isinstance(filename, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,253}", filename):
            raise GatewayTransactionError("Agentgateway validation secret target is invalid")
        with (Path("/proc") / str(pid) / "root/run/secrets" / filename).open("rb") as stream:
            content = stream.read(MAX_INPUT + 1)
        if not content or len(content) > MAX_INPUT:
            raise GatewayTransactionError("Agentgateway validation secret content is invalid")
        _atomic_bytes(copied / filename, content, 0o440, 0, 20000)
    latest = _one_row(_docker(cli, "container", "inspect", task))
    if latest["State"]["Pid"] != pid or latest["State"]["Running"] is not True:
        raise GatewayTransactionError("Agentgateway validation task changed during preparation")
    return task


def _validate_candidate(cli: list[str], image: str, service: str, path: Path, work: Path) -> None:
    task = _validation_inputs(cli, service, work)
    container = "ai-stand-agentgateway-validation-" + secrets.token_hex(8)
    try:
        subprocess.run([*cli, "run", "--rm", "--pull=never", "--name", container,
                        "--network", f"container:{task}", "--user", "10000:20000", "--read-only",
                        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                        "--env-file", str(work / "environment"),
                        "--mount", f"type=bind,src={work / 'candidate.yaml'},dst=/config/config.yaml,readonly",
                        "--mount", f"type=bind,src={work / 'secrets'},dst=/run/secrets,readonly",
                        "--mount", f"type=bind,src={path.parent / 'ca-bundle.pem'},dst=/run/ai-stand-trust/ca-bundle.pem,readonly",
                        image, "--validate-only", "-f", "/config/config.yaml"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
    except (OSError, subprocess.SubprocessError) as error:
        try:
            _docker(cli, "rm", "-f", container)
        except GatewayTransactionError:
            pass
        raise GatewayTransactionError("Agentgateway 1.7 candidate validation failed") from error


@contextmanager
def staged_config(path: Path, backup_root: Path, image: str, service: str, cli: list[str], *, existing: bool = True):
    """Keep the old bind-mounted inode running until deployment activates its replacement."""
    if not TARGET_IMAGE.fullmatch(image):
        yield
        return
    with _locks((OWNER_LOCK,)):
        for parent in path.parents:
            if not stat.S_ISDIR(parent.lstat().st_mode):
                raise GatewayTransactionError("Agentgateway configuration has an unsafe parent")
        if existing or path.exists() or path.is_symlink():
            original, info = _safe_regular(path)
            ownership = stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid
            if (ownership[1:] not in {(0, 0), (10000, 20000)}
                    or ownership[0] & 0o022 or info.st_nlink != 1):
                raise GatewayTransactionError("Agentgateway active configuration is unsafe")
            candidate = config_for_image(original, image)
        else:
            original = None
            ownership = 0o640, 10000, 20000
            candidate = config_for_image(Path(__file__).with_name("config.yaml").read_bytes(), image)
        if candidate == original:
            yield
            return
        root_info = backup_root.lstat()
        if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != 0 or root_info.st_mode & 0o077:
            raise GatewayTransactionError("Agentgateway upgrade backup parent is unsafe")
        backup = Path(tempfile.mkdtemp(prefix="agentgateway-1.7-config-", dir=backup_root))
        if original is not None:
            preimage = backup / "config.yaml"
            _atomic_bytes(preimage, original, 0o600, 0, 0)
            if preimage.read_bytes() != original:
                raise GatewayTransactionError("Agentgateway upgrade backup did not round-trip")
        if existing:
            with tempfile.TemporaryDirectory(prefix="validation-", dir=backup) as work_name:
                work = Path(work_name)
                _atomic_bytes(work / "candidate.yaml", candidate, 0o644, 0, 0)
                _validate_candidate(cli, image, service, path, work)
        current = _safe_regular(path)[0] if path.exists() or path.is_symlink() else None
        if current != original:
            raise GatewayTransactionError("Agentgateway active configuration changed during validation")
        print(f"ai-stand deploy: protected Agentgateway config transaction at {backup}; "
              f"candidate SHA-256 {hashlib.sha256(candidate).hexdigest()}", flush=True)
        try:
            _atomic_bytes(path, candidate, *ownership)
            yield
        except BaseException:
            current = _safe_regular(path)[0] if path.exists() or path.is_symlink() else None
            if current == original:
                raise
            if current != candidate:
                raise GatewayTransactionError("Agentgateway config changed after staging; backup retained")
            if original is not None:
                _atomic_bytes(path, original, *ownership)
            else:
                path.unlink()
                _sync_directory(path.parent)
            raise


def rollback_log_migrations(cli: list[str], gateway: str, database: str) -> None:
    """Revert the 1.7 PostgreSQL migration journal after the new writer stops."""
    stack = gateway.removesuffix("_agentgateway")
    if stack == gateway or database != stack + "_agentgateway-postgres":
        raise GatewayTransactionError("Agentgateway rollback target names differ")
    service = _one_row(_docker(cli, "service", "inspect", gateway))
    spec = service["Spec"]
    declared = spec["TaskTemplate"]["ContainerSpec"]
    if (spec["Labels"].get("ai-stand.agentgateway") != "true"
            or spec["Labels"].get("com.docker.stack.namespace") != stack
            or not TARGET_IMAGE.fullmatch(declared.get("Image", ""))
            or spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 0):
        raise GatewayTransactionError("Agentgateway downgrade requires the scaled-down 1.7 service")
    tasks = _docker(cli, "service", "ps", "--format", "{{.CurrentState}}", gateway).decode("ascii").splitlines()
    stopped_states = {"Shutdown", "Failed", "Rejected", "Complete", "Remove"}
    if any(not item or item.split()[0] not in stopped_states for item in tasks):
        raise GatewayTransactionError("Agentgateway downgrade requires all proxy tasks to have stopped")
    postgres = _one_row(_docker(cli, "service", "inspect", database))
    if postgres["Spec"]["Labels"].get("com.docker.stack.namespace") != stack:
        raise GatewayTransactionError("Agentgateway downgrade database belongs to a different stack")
    container = _local_task(cli, postgres)
    latest = _one_row(_docker(cli, "service", "inspect", gateway))
    if (latest["ID"], latest["Version"]) != (service["ID"], service["Version"]):
        raise GatewayTransactionError("Agentgateway service changed during downgrade preparation")
    # 1.7 adds only versions 2 and 3. Their columns and user records are kept.
    sql = """
BEGIN;
SET LOCAL statement_timeout = '10s';
LOCK TABLE public._agentgateway_request_log_migrations IN SHARE ROW EXCLUSIVE MODE;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM public._agentgateway_request_log_migrations WHERE version = 1 AND success)
       OR EXISTS (SELECT 1 FROM public._agentgateway_request_log_migrations WHERE version NOT IN (1, 2, 3)) THEN
        RAISE EXCEPTION 'Unexpected Agentgateway PostgreSQL migrations';
    END IF;
END $$;
DELETE FROM public._agentgateway_request_log_migrations WHERE version IN (2, 3);
COMMIT;
"""
    credential = '''
test "$POSTGRES_USER" = agentgateway && test "$POSTGRES_DB" = agentgateway
PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"
export PGPASSWORD
exec psql -X -q -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -c "$1"
'''
    _docker(cli, "exec", container, "sh", "-ec", credential, "sh", sql)
