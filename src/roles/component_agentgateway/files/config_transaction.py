"""Journalled update of the existing Agentgateway OIDC token endpoint.

The caller must provide real Swarm task and live route probes; this module has
no implicit CLI or fake defaults. MCP and deployment take the same host locks.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
from typing import Any, Callable


class GatewayTransactionError(RuntimeError):
    pass


class GatewayFinalizationError(GatewayTransactionError):
    """The checked result exists but journal cleanup was not confirmed."""


OLD = b"      tokenEndpoint: http://authentik-server:9000/application/o/token/"


def candidate_bytes(old: bytes, authentik_host: str) -> bytes:
    if (not isinstance(authentik_host, str) or len(authentik_host) > 253
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", authentik_host)
            or ".." in authentik_host):
        raise GatewayTransactionError("invalid authentik host")
    target = ("      tokenEndpoint: https://" + authentik_host + "/application/o/token/").encode()
    lines = old.splitlines(keepends=True)
    indexes = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n").startswith(b"      tokenEndpoint:")]
    if len(indexes) != 1:
        raise GatewayTransactionError("token endpoint is missing or ambiguous")
    index = indexes[0]
    content = lines[index].rstrip(b"\r\n")
    if content in (target, b"      tokenEndpoint: $AGENTGATEWAY_OIDC_TOKEN_ENDPOINT"):
        return old
    if content != OLD:
        raise GatewayTransactionError("existing token endpoint is not the expected preimage")
    lines[index] = target + lines[index][len(content):]
    return b"".join(lines)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _safe_regular(path: Path, *, root_owned: bool = False) -> tuple[bytes, os.stat_result]:
    if path.parent.is_symlink():
        raise GatewayTransactionError("unsafe file directory")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024 * 1024
                    or (root_owned and (info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o077))):
                raise GatewayTransactionError("unsafe transaction file")
            return stream.read(), info
    except OSError as error:
        raise GatewayTransactionError("transaction file unavailable") from error


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_bytes(path: Path, content: bytes, mode: int, uid: int, gid: int) -> None:
    if path.parent.is_symlink() or path.is_symlink():
        raise GatewayTransactionError("unsafe replacement target")
    fd, temp = tempfile.mkstemp(prefix=".agentgateway-transaction-", dir=path.parent)
    try:
        os.fchmod(fd, mode & 0o777)
        os.fchown(fd, uid, gid)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        _sync_directory(path.parent)
    finally:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass


def _journal_write(path: Path, value: dict) -> None:
    _atomic_bytes(path, json.dumps(value, sort_keys=True, separators=(",", ":")).encode(), 0o600, 0, 0)


def _journal_read(path: Path) -> dict:
    raw, _ = _safe_regular(path, root_owned=True)
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise GatewayTransactionError("invalid transaction journal") from error
    if not isinstance(value, dict) or value.get("version") != 1 or value.get("state") not in {
            "prepared", "quiesced", "candidate-ready", "committing", "release-pending", "rolling-back", "gateway-restored", "rollback-completed"}:
        raise GatewayTransactionError("invalid transaction journal")
    return value


def _lock_intent_read(path: Path) -> dict:
    raw, _ = _safe_regular(path, root_owned=True)
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise GatewayTransactionError("invalid gateway lock intent") from error
    if (not isinstance(value, dict) or set(value) not in ({"version", "owner", "scope", "nonce"},
                                                          {"version", "owner", "scope", "nonce", "configId"})
            or value.get("version") != 1 or value.get("owner") != "deploy"
            or value.get("scope") != "agentgateway-oidc-v1"
            or not isinstance(value.get("nonce"), str) or not re.fullmatch(r"[a-f0-9]{32}", value["nonce"])
            or ("configId" in value and (not isinstance(value["configId"], str) or not value["configId"]))):
        raise GatewayTransactionError("invalid gateway lock intent")
    return value


def _lock_intent_write(path: Path, nonce: str, config_id: str | None = None) -> None:
    if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{32}", nonce):
        raise GatewayTransactionError("invalid gateway lock nonce")
    value = {"version": 1, "owner": "deploy", "scope": "agentgateway-oidc-v1", "nonce": nonce}
    if config_id is not None:
        if not isinstance(config_id, str) or not config_id:
            raise GatewayTransactionError("invalid gateway lock identity")
        value["configId"] = config_id
    _atomic_bytes(path, json.dumps(value, sort_keys=True, separators=(",", ":")).encode(), 0o600, 0, 0)


@contextmanager
def _locks(lock_paths: tuple[Path, ...]):
    import fcntl
    handles = []
    try:
        # Same ordering as MCP: outer reconciler lock, then apply lock.
        for path in lock_paths:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            handles.append(fd)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or (path.name == "ai-stand-gateway-oidc-owner.lock"
                    and (info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o077))):
                raise GatewayTransactionError("gateway operation lock file is unsafe")
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        for fd in reversed(handles):
            os.close(fd)


def _service(api: Any, name: str) -> dict:
    value = api.inspect_service(name)
    if (not isinstance(value, dict) or not isinstance(value.get("ID"), str)
            or type((value.get("Version") or {}).get("Index")) is not int
            or not isinstance(value.get("Spec"), dict) or value["Spec"].get("Name") != name):
        raise GatewayTransactionError("gateway service identity unavailable")
    spec = value["Spec"]
    if (spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 1
            or spec.get("Labels", {}).get("com.docker.stack.namespace") != name.removesuffix("_agentgateway")):
        raise GatewayTransactionError("unexpected gateway service specification")
    return value


def _endpoint_env(spec: dict, host: str, *, insert: bool) -> bool:
    container = (spec.get("TaskTemplate") or {}).get("ContainerSpec")
    if not isinstance(container, dict):
        raise GatewayTransactionError("gateway container specification unavailable")
    env = container.get("Env")
    if env is None:
        env = []
    if not isinstance(env, list) or any(not isinstance(item, str) for item in env):
        raise GatewayTransactionError("gateway environment invalid")
    key = "AGENTGATEWAY_OIDC_TOKEN_ENDPOINT="
    expected = key + "https://" + host + "/application/o/token/"
    selected = [item for item in env if item.startswith(key)]
    if len(selected) > 1 or (selected and selected[0] != expected):
        raise GatewayTransactionError("gateway endpoint environment conflicts")
    if not selected and insert:
        container["Env"] = [*env, expected]
    return bool(selected)


def _refresh_original_spec(spec: dict) -> dict:
    result = copy.deepcopy(spec)
    task = result.setdefault("TaskTemplate", {})
    old = task.get("ForceUpdate", 0)
    if type(old) is not int or old < 0:
        raise GatewayTransactionError("unexpected gateway force update")
    task["ForceUpdate"] = old + 1
    return result


def _restart_spec(spec: dict, host: str) -> dict:
    result = _refresh_original_spec(spec)
    _endpoint_env(result, host, insert=True)
    return result


def _yaml_without_ambiguity(raw: bytes) -> Any:
    """Parse configuration without aliases, duplicate keys or lossy YAML objects."""
    try:
        import yaml
        class Loader(yaml.SafeLoader):
            def compose_node(self, parent: Any, index: Any) -> Any:
                if self.check_event(yaml.AliasEvent):
                    raise GatewayTransactionError("YAML aliases are not permitted")
                return super().compose_node(parent, index)
            def construct_mapping(self, node: Any, deep: bool = False) -> dict:
                result: dict[str, Any] = {}
                for key_node, value_node in node.value:
                    key = self.construct_object(key_node, deep=deep)
                    if not isinstance(key, str) or key in result:
                        raise GatewayTransactionError("YAML mapping keys are ambiguous")
                    result[key] = self.construct_object(value_node, deep=deep)
                return result
        value = yaml.load(raw.decode("utf-8"), Loader=Loader)
        # JSON canonicalization preserves scalar types (True is not 1).
        json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))
        return value
    except GatewayTransactionError:
        raise
    except Exception as error:
        raise GatewayTransactionError("gateway YAML cannot be safely compared") from error


def observed_postimage(value: dict, spec: dict, raw: bytes, rendered: bytes) -> dict:
    """Attest one reconciler-generated postimage without trusting arbitrary drift."""
    try:
        if not isinstance(rendered, bytes) or raw != rendered:
            raise GatewayTransactionError("observed gateway configuration differs from the expected rendering")
        expected_spec = copy.deepcopy(value["newSpec"])
        force = expected_spec["TaskTemplate"].get("ForceUpdate", 0)
        if type(force) is not int or force < 0:
            raise GatewayTransactionError("gateway force update is invalid")
        expected_spec["TaskTemplate"]["ForceUpdate"] = force + 1
        if spec != expected_spec:
            raise GatewayTransactionError("observed gateway service specification differs")
        host = value["authentikHost"]
        if not _endpoint_env(spec, host, insert=False):
            raise GatewayTransactionError("observed gateway endpoint environment is unavailable")
        baseline = base64.b64decode(value["newConfig"], validate=True)
        left, right = _yaml_without_ambiguity(baseline), _yaml_without_ambiguity(raw)
        expected_endpoint = "https://" + host + "/application/o/token/"
        for document in (left, right):
            oidc = document["ui"]["policies"]["oidc"]
            if oidc["tokenEndpoint"] not in (expected_endpoint, "$AGENTGATEWAY_OIDC_TOKEN_ENDPOINT"):
                raise GatewayTransactionError("gateway token endpoint is not the expected postimage")
            oidc["tokenEndpoint"] = expected_endpoint
        if json.dumps(left, sort_keys=True, allow_nan=False, separators=(",", ":")) != json.dumps(right, sort_keys=True, allow_nan=False, separators=(",", ":")):
            raise GatewayTransactionError("observed gateway configuration differs semantically")
        return {"spec": copy.deepcopy(spec), "config": base64.b64encode(raw).decode("ascii"),
                "renderedConfig": base64.b64encode(rendered).decode("ascii"), "sha256": digest(raw)}
    except GatewayTransactionError:
        raise
    except (KeyError, TypeError, ValueError) as error:
        raise GatewayTransactionError("observed gateway postimage is invalid") from error


def _validate_journal(value: dict, path: Path, service_name: str, writer: Any = None,
                      operation_lock: dict | None = None) -> tuple[bytes, bytes, dict, dict]:
    try:
        old = base64.b64decode(value["oldConfig"], validate=True)
        new = base64.b64decode(value["newConfig"], validate=True)
        original, updated = value["oldSpec"], value["newSpec"]
        host = value["authentikHost"]
        if (value["configPath"] != str(path) or value["serviceName"] != service_name
                or digest(old) != value["oldSha256"] or digest(new) != value["newSha256"]
                or candidate_bytes(old, host) != new
                or not isinstance(original, dict) or type(value["gatewayUpdate"]) is not bool
                or value.get("refreshSpec") != _refresh_original_spec(original)
                or updated != (_restart_spec(original, host) if value["gatewayUpdate"] else original)
                or not isinstance(value["serviceId"], str)
                or type(value["mode"]) is not int or type(value["uid"]) is not int or type(value["gid"]) is not int):
            raise GatewayTransactionError("transaction journal does not match target")
        if not value["gatewayUpdate"] and (old != new or not _endpoint_env(original, host, insert=False)):
            raise GatewayTransactionError("gateway no-op journal is inconsistent")
        writer_data = value.get("writer")
        if operation_lock is not None and value.get("operationLock") != operation_lock:
            raise GatewayTransactionError("transaction journal operation lock does not match")
        if writer_data is not None:
            if (writer is None or not isinstance(writer_data, dict) or not isinstance(writer_data.get("serviceId"), str)
                    or not isinstance(writer_data.get("oldSpec"), dict)
                    or not isinstance(writer_data.get("imageId"), str)
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", writer_data["imageId"])
                    or writer_data["imageId"] != writer.image_id
                    or writer_data.get("quiescedSpec") != writer.quiesced_spec(writer_data["oldSpec"])
                    or writer_data.get("newSpec") != writer.new_spec(writer_data["oldSpec"])):
                raise GatewayTransactionError("MCP writer journal is inconsistent")
        observed = value.get("observedPostimage")
        if observed is not None:
            if not isinstance(observed, dict) or set(observed) != {"spec", "config", "renderedConfig", "sha256"}:
                raise GatewayTransactionError("observed gateway postimage is invalid")
            observed_raw = base64.b64decode(observed["config"], validate=True)
            rendered = base64.b64decode(observed["renderedConfig"], validate=True)
            if observed_postimage(value, observed["spec"], observed_raw, rendered) != observed:
                raise GatewayTransactionError("observed gateway postimage proof is invalid")
            updated = observed["spec"]
        return old, new, original, updated
    except (KeyError, ValueError, TypeError) as error:
        raise GatewayTransactionError("transaction journal is invalid") from error


def _finish_rollback(journal: Path, value: dict) -> None:
    """Durably record completed rollback before removing its fencing journal."""
    value["state"] = "rollback-completed"
    backup = journal.parent / ("gateway-oidc-backup-" + secrets.token_hex(12) + ".json")
    _journal_write(backup, value)
    journal.unlink()
    try:
        _sync_directory(journal.parent)
    except OSError as error:
        raise GatewayFinalizationError("gateway rollback finalization uncertain; operation lock must be retained") from error


def _recover(api: Any, journal: Path, config: Path, service_name: str,
             task: Callable[[], dict], wait: Callable[[str], None], probe: Callable[[], Any],
             writer: Any = None, operation_lock: dict | None = None) -> None:
    value = _journal_read(journal)
    old, new, original, updated = _validate_journal(value, config, service_name, writer, operation_lock)
    current, metadata = _safe_regular(config)
    def verify_metadata(info: os.stat_result) -> None:
        if (stat.S_IMODE(info.st_mode) != value["mode"] or info.st_uid != value["uid"] or info.st_gid != value["gid"]):
            raise GatewayTransactionError("gateway config ownership or mode changed; recovery refused")
    verify_metadata(metadata)
    service = _service(api, service_name)
    refresh = value["refreshSpec"]
    if service["ID"] != value["serviceId"] or service["Spec"] not in (original, updated, refresh):
        raise GatewayTransactionError("gateway changed outside transaction; recovery refused")
    writer_data = value.get("writer")
    if writer_data is not None:
        writer_service = api.inspect_service(writer_data["oldSpec"]["Name"])
        if (not isinstance(writer_service, dict) or writer_service.get("ID") != writer_data["serviceId"]
                or writer_service.get("Spec") not in (writer_data["oldSpec"], writer_data["quiescedSpec"], writer_data["newSpec"])):
            raise GatewayTransactionError("MCP writer changed outside transaction; recovery refused")
    def verify_gateway() -> None:
        before = task()
        if not isinstance(before, dict) or not isinstance(before.get("taskId"), str) or not before["taskId"]:
            raise GatewayTransactionError("restored gateway task unavailable")
        if probe() != value["oldProbe"]:
            raise GatewayTransactionError("gateway recovered routes unverified")
        after = task()
        if not isinstance(after, dict) or any(before.get(k) != after.get(k) for k in ("taskId", "nodeId", "containerId", "image")):
            raise GatewayTransactionError("restored gateway task changed during verification")
    if value["state"] == "rollback-completed":
        if service["Spec"] != original or (writer_data is not None and writer_service["Spec"] != writer_data["oldSpec"]):
            raise GatewayTransactionError("completed rollback service specifications changed")
        if writer_data is not None:
            writer.wait_spec(writer_data["oldSpec"])
        verify_gateway()
        _finish_rollback(journal, value)
        return
    if value["state"] == "prepared" and writer_data is not None:
        # The old writer may have resumed after a crash before it was stopped;
        # Gateway was not touched yet, so never overwrite its current config.
        if service["Spec"] != original or writer_service["Spec"] == writer_data["newSpec"] and writer_data["newSpec"] != writer_data["oldSpec"]:
            raise GatewayTransactionError("prepared transaction has an unexpected postimage")
        if writer_service["Spec"] != writer_data["oldSpec"]:
            api.update_service_spec(writer_service["ID"], writer_service["Version"]["Index"], writer_data["oldSpec"])
        writer.wait_spec(writer_data["oldSpec"])
        _finish_rollback(journal, value)
        return
    if value["state"] == "gateway-restored" and writer_data is not None and writer_service["Spec"] == writer_data["oldSpec"]:
        # The restored legacy writer may have legitimately changed config
        # after a crash. The Gateway is already restored; retain those changes.
        if service["Spec"] != original:
            raise GatewayTransactionError("restored gateway specification changed")
        writer.wait_spec(writer_data["oldSpec"])
        verify_gateway()
        _finish_rollback(journal, value)
        return
    observed = value.get("observedPostimage")
    observed_raw = base64.b64decode(observed["config"], validate=True) if observed else new
    if current not in (old, new, observed_raw):
        raise GatewayTransactionError("gateway config changed outside transaction; recovery refused")
    if writer_data is not None:
        if writer_service["Spec"] != writer_data["quiescedSpec"]:
            api.update_service_spec(writer_service["ID"], writer_service["Version"]["Index"], writer_data["quiescedSpec"])
        writer.wait_stopped(writer_data["serviceId"])
        fresh = _service(api, service_name)
        now, now_meta = _safe_regular(config)
        verify_metadata(now_meta)
        if fresh["ID"] != service["ID"] or fresh["Spec"] != service["Spec"] or now != current:
            raise GatewayTransactionError("gateway changed while stopping MCP writer; recovery refused")
        service = fresh
    value["state"] = "rolling-back"
    _journal_write(journal, value)
    if current != old:
        _atomic_bytes(config, old, value["mode"], value["uid"], value["gid"])
    # If a task restarted after file replacement but before service update,
    # the old spec can still be mounting the candidate inode. Force a refresh.
    def previous_task_id() -> str:
        # Rollback must not depend on a successful candidate startup. The
        # readiness adapter verifies the restored task against the live spec.
        try:
            current_task = task()
            return current_task.get("taskId", "") if isinstance(current_task, dict) else ""
        except Exception:
            return ""

    if value["gatewayUpdate"] and service["Spec"] == original:
        prior_id = previous_task_id()
        api.update_service_spec(service["ID"], service["Version"]["Index"], refresh)
        wait(prior_id)
        service = _service(api, service_name)
    if service["Spec"] not in (updated, refresh):
        raise GatewayTransactionError("gateway changed during recovery")
    if value["gatewayUpdate"]:
        prior_id = previous_task_id()
        api.update_service_spec(service["ID"], service["Version"]["Index"], original)
        wait(prior_id)
    restored = _service(api, service_name)
    if restored["ID"] != value["serviceId"] or restored["Spec"] != original or _safe_regular(config)[0] != old:
        raise GatewayTransactionError("gateway recovery unverified")
    if probe() != value["oldProbe"]:
        raise GatewayTransactionError("gateway recovered routes unverified")
    if writer_data is not None:
        value["state"] = "gateway-restored"
        _journal_write(journal, value)
        writer_service = api.inspect_service(writer_data["oldSpec"]["Name"])
        if (not isinstance(writer_service, dict) or writer_service.get("ID") != writer_data["serviceId"]
                or writer_service.get("Spec") not in (writer_data["oldSpec"], writer_data["quiescedSpec"], writer_data["newSpec"])):
            raise GatewayTransactionError("MCP writer changed during gateway recovery")
        if writer_service["Spec"] != writer_data["oldSpec"]:
            api.update_service_spec(writer_service["ID"], writer_service["Version"]["Index"], writer_data["oldSpec"])
        writer.wait_spec(writer_data["oldSpec"])
        verify_gateway()
    _finish_rollback(journal, value)


def _check_candidate(api: Any, value: dict, config: Path, service_name: str,
                     task: Callable[[], dict], probe: Callable[[], Any], writer: Any,
                     operation_lock: dict, *, allow_writer_started: bool = False) -> dict:
    _old, new, _original, updated = _validate_journal(value, config, service_name, writer, operation_lock)
    if value.get("state") not in ("candidate-ready", "committing") or value.get("writer") is None:
        raise GatewayTransactionError("gateway candidate journal invalid")
    raw, metadata = _safe_regular(config)
    if (raw != new or stat.S_IMODE(metadata.st_mode) != value["mode"]
            or metadata.st_uid != value["uid"] or metadata.st_gid != value["gid"]):
        raise GatewayTransactionError("gateway candidate config changed")
    service = _service(api, service_name)
    if service["ID"] != value["serviceId"] or service["Spec"] != updated:
        raise GatewayTransactionError("gateway candidate service changed")
    writer_data = value["writer"]
    live_writer = api.inspect_service(writer_data["oldSpec"]["Name"])
    allowed = [writer_data["quiescedSpec"]]
    if allow_writer_started and value["state"] == "committing":
        allowed.append(writer_data["newSpec"])
    if (not isinstance(live_writer, dict) or live_writer.get("ID") != writer_data["serviceId"]
            or live_writer.get("Spec") not in allowed):
        raise GatewayTransactionError("gateway candidate writer changed")
    if live_writer["Spec"] == writer_data["quiescedSpec"]:
        writer.wait_stopped(writer_data["serviceId"])
    before = task()
    if not isinstance(before, dict) or not before.get("taskId") or probe() != value["oldProbe"]:
        raise GatewayTransactionError("gateway candidate readiness failed")
    after = task()
    if not isinstance(after, dict) or any(before.get(k) != after.get(k) for k in ("taskId", "nodeId", "containerId", "image")):
        raise GatewayTransactionError("gateway candidate changed during probe")
    return before


def candidate_sso_binding(value: dict, task_id: str) -> dict:
    if (not isinstance(task_id, str) or not task_id or value.get("state") not in ("candidate-ready", "committing")
            or not isinstance(value.get("operationLock"), dict)):
        raise GatewayTransactionError("gateway SSO binding invalid")
    protected = {"serviceId": value["serviceId"], "spec": value["newSpec"], "configSha256": value["newSha256"],
                 "operationLock": value["operationLock"]}
    context = json.dumps(protected, sort_keys=True, separators=(",", ":")).encode()
    return {"version": 1, "serviceId": value["serviceId"], "taskId": task_id,
            "configSha256": value["newSha256"], "contextSha256": digest(context)}


def verify_sso_receipt(path: Path, value: dict, task: dict) -> bool:
    try:
        raw, _ = _safe_regular(path, root_owned=True)
        receipt = json.loads(raw)
        if not isinstance(receipt, dict) or set(receipt) != {"binding", "createdAt", "checks"}:
            return False
        created = receipt["createdAt"]
        if type(created) is not int or not 0 <= int(time.time()) - created <= 600:
            return False
        if receipt["checks"] != {"test-admin": "PASS", "test-user": "PASS"}:
            return False
        return receipt["binding"] == candidate_sso_binding(value, task.get("taskId"))
    except (GatewayTransactionError, KeyError, TypeError, ValueError, OSError):
        return False


def finish(api: Any, *, action: str, config: Path, state_dir: Path, service_name: str,
           task: Callable[[], dict], wait: Callable[[str], None], probe: Callable[[], Any],
           writer: Any, operation_lock: dict, sso_proof: Callable[[dict, dict], bool] | None = None,
           lock_paths: tuple[Path, Path] = (Path("/run/lock/ai-stand-readonly-mcp.lock"),
                                          Path("/run/lock/ai-stand-apply.lock"))) -> str:
    """Release a checked candidate, then prove a real MCP reconciliation."""
    if action not in ("commit", "rollback") or writer is None or not isinstance(operation_lock, dict):
        raise GatewayTransactionError("gateway transaction phase invalid")
    journal = state_dir / "gateway-oidc-journal.json"
    release = state_dir / "gateway-oidc-release.json"
    committed = state_dir / "gateway-oidc-committed.json"
    with _locks(lock_paths):
        if action == "rollback":
            if release.exists() or release.is_symlink():
                raise GatewayTransactionError("gateway already released; rollback is not part of this stage")
            _recover(api, journal, config, service_name, task, wait, probe, writer, operation_lock)
            return "restored"
        if not (journal.exists() or journal.is_symlink() or release.exists() or release.is_symlink()):
            value = _journal_read(committed)
            _validate_journal(value, config, service_name, writer)
            service = _service(api, service_name)
            raw, info = _safe_regular(config)
            live_writer = writer.snapshot()
            before = task()
            if (service["ID"] != value["serviceId"] or service["Spec"] != value.get("finalServiceSpec")
                    or digest(raw) != value.get("finalConfigSha256")
                    or stat.S_IMODE(info.st_mode) != value["mode"] or info.st_uid != value["uid"] or info.st_gid != value["gid"]
                    or live_writer["service"]["Spec"] != value["writer"]["newSpec"]
                    or live_writer.get("taskId") != value.get("finalWriterTaskId")
                    or not isinstance(before, dict) or before.get("taskId") != value.get("finalTaskId")
                    or probe() != value["oldProbe"]):
                raise GatewayTransactionError("previous gateway commit changed; new checks required")
            after = task()
            if not isinstance(after, dict) or any(before.get(k) != after.get(k) for k in ("taskId", "nodeId", "containerId", "image")):
                raise GatewayTransactionError("previous gateway task changed during verification")
            return "unchanged"
        if release.exists() or release.is_symlink():
            value = _journal_read(release)
            _validate_journal(value, config, service_name, writer, operation_lock)
            if (value.get("state") != "release-pending" or type(value.get("releaseSinceNs")) is not int
                    or not isinstance(value.get("ssoTaskId"), str) or not value["ssoTaskId"]):
                raise GatewayTransactionError("gateway release journal invalid")
            if journal.exists() or journal.is_symlink():
                previous = _journal_read(journal)
                expected = {k: v for k, v in value.items() if k not in ("releaseSinceNs", "ssoTaskId")}
                expected["state"] = "committing"
                if previous != expected:
                    raise GatewayTransactionError("gateway release journals conflict")
                _check_candidate(api, previous, config, service_name, task, probe, writer, operation_lock,
                                 allow_writer_started=True)
                journal.unlink()
                _sync_directory(state_dir)
        else:
            value = _journal_read(journal)
            before = _check_candidate(api, value, config, service_name, task, probe, writer, operation_lock,
                                      allow_writer_started=True)
            if sso_proof is None or sso_proof(value, before) is not True:
                raise GatewayTransactionError("gateway SSO proof unavailable")
            writer_data = value["writer"]
            if value["state"] != "committing":
                value["state"] = "committing"
                _journal_write(journal, value)
            current = api.inspect_service(writer_data["oldSpec"]["Name"])
            if current.get("ID") != writer_data["serviceId"] or current.get("Spec") not in (writer_data["quiescedSpec"], writer_data["newSpec"]):
                raise GatewayTransactionError("gateway candidate writer changed")
            if current["Spec"] != writer_data["newSpec"]:
                api.update_service_spec(current["ID"], current["Version"]["Index"], writer_data["newSpec"])
            writer.wait_spec(writer_data["newSpec"])
            writer.verify()
            _check_candidate(api, value, config, service_name, task, probe, writer, operation_lock,
                             allow_writer_started=True)
            value["state"] = "release-pending"
            value["releaseSinceNs"] = time.time_ns()
            value["ssoTaskId"] = before["taskId"]
            _journal_write(release, value)
            journal.unlink()
            _sync_directory(state_dir)
    # The writer can run only after the shared host locks are released.
    writer_data = value["writer"]
    proof = writer.wait_reconciled(writer_data["newSpec"], value["releaseSinceNs"])
    with _locks(lock_paths):
        latest = _journal_read(release)
        if latest != value or journal.exists() or journal.is_symlink():
            raise GatewayTransactionError("gateway release state changed")
        _validate_journal(value, config, service_name, writer, operation_lock)
        live_writer = writer.snapshot()
        if (live_writer["service"]["Spec"] != writer_data["newSpec"]
                or any(live_writer.get(k) != proof.get(k) for k in ("taskId", "containerId", "nodeId", "imageId"))):
            raise GatewayTransactionError("MCP writer changed after reconcile")
        service = _service(api, service_name)
        expected = value["newSpec"]
        refreshed = _refresh_original_spec(expected)
        if service["ID"] != value["serviceId"] or service["Spec"] not in (expected, refreshed):
            raise GatewayTransactionError("gateway service changed after MCP reconcile")
        raw, info = _safe_regular(config)
        if (stat.S_IMODE(info.st_mode) != value["mode"] or info.st_uid != value["uid"] or info.st_gid != value["gid"]):
            raise GatewayTransactionError("gateway config ownership or mode changed")
        baseline = base64.b64decode(value["newConfig"], validate=True)
        left, right = _yaml_without_ambiguity(baseline), _yaml_without_ambiguity(raw)
        endpoint = "https://" + value["authentikHost"] + "/application/o/token/"
        for document in (left, right):
            oidc = document["ui"]["policies"]["oidc"]
            if oidc["tokenEndpoint"] not in (endpoint, "$AGENTGATEWAY_OIDC_TOKEN_ENDPOINT"):
                raise GatewayTransactionError("gateway token endpoint changed after reconcile")
            oidc["tokenEndpoint"] = endpoint
        if json.dumps(left,sort_keys=True,allow_nan=False,separators=(",",":")) != json.dumps(right,sort_keys=True,allow_nan=False,separators=(",",":")):
            raise GatewayTransactionError("gateway config changed after MCP reconcile")
        before = task()
        if not isinstance(before, dict) or not before.get("taskId") or probe() != value["oldProbe"]:
            raise GatewayTransactionError("gateway routes unavailable after MCP reconcile")
        after = task()
        if not isinstance(after, dict) or any(before.get(k) != after.get(k) for k in ("taskId", "nodeId", "containerId", "image")):
            raise GatewayTransactionError("gateway task changed during final probe")
        value["finalTaskId"] = after["taskId"]
        value["finalConfigSha256"] = digest(raw)
        value["finalServiceSpec"] = service["Spec"]
        value["finalWriterTaskId"] = live_writer["taskId"]
        backup = state_dir / ("gateway-oidc-backup-" + secrets.token_hex(12) + ".json")
        _journal_write(backup, value)
        _journal_write(committed, value)
        release.unlink()
        try:
            _sync_directory(state_dir)
        except OSError as error:
            raise GatewayFinalizationError("gateway finalization uncertain; operation lock must be retained") from error
        return "committed" if after["taskId"] == value["ssoTaskId"] else "committed-sso-recheck-required"


def apply(api: Any, *, config: Path, state_dir: Path, service_name: str, authentik_host: str,
          task: Callable[[], dict], wait: Callable[[str], None], probe: Callable[[], Any],
          preflight: Callable[[str], None], writer: Any = None, operation_lock: dict | None = None,
          lock_paths: tuple[Path, Path] = (Path("/run/lock/ai-stand-readonly-mcp.lock"),
                                          Path("/run/lock/ai-stand-apply.lock")),
          phase: str = "single") -> str:
    """Apply one field with fenced backup, CAS, readiness and exact rollback.

    task() must attest the live service/container identity and return taskId;
    wait(id) must require a *different* ready task with the expected service;
    probe() must verify live MCP routes and providers and return their stable
    digest; preflight(host) must check HTTPS from the gateway network.
    """
    if phase not in ("single", "prepare") or (phase == "prepare" and (writer is None or operation_lock is None)):
        raise GatewayTransactionError("gateway transaction phase invalid")
    with _locks(lock_paths):
        state = state_dir.lstat()
        if not stat.S_ISDIR(state.st_mode) or state.st_uid != 0 or state.st_gid != 0 or state.st_mode & 0o077:
            raise GatewayTransactionError("transaction directory unsafe")
        journal = state_dir / "gateway-oidc-journal.json"
        if journal.exists() or journal.is_symlink():
            pending = _journal_read(journal)
            if phase == "prepare" and pending.get("state") == "candidate-ready":
                _check_candidate(api, pending, config, service_name, task, probe, writer, operation_lock)
                return "prepared"
            if phase == "prepare":
                raise GatewayTransactionError("gateway prior transaction requires investigation")
            if pending.get("state") in ("candidate-ready", "committing"):
                raise GatewayTransactionError("gateway candidate awaits explicit commit or rollback")
            _recover(api, journal, config, service_name, task, wait, probe, writer, operation_lock)
        for marker in ("retirement-journal.json", "update-intent.json", "recovery-required.json"):
            if (state_dir / marker).exists() or (state_dir / marker).is_symlink():
                raise GatewayTransactionError("another MCP transaction requires recovery")
        old, metadata = _safe_regular(config)
        new = candidate_bytes(old, authentik_host)
        before = _service(api, service_name)
        before_task = task()
        before_probe = probe()
        writer_before = writer.snapshot() if writer is not None else None
        writer_new = writer.new_spec(writer_before["service"]["Spec"]) if writer is not None else None
        if not isinstance(before_task, dict) or not isinstance(before_task.get("taskId"), str) or not isinstance(before_probe, dict) or not before_probe:
            raise GatewayTransactionError("gateway readiness proof unavailable")
        preflight(authentik_host)
        gateway_update = old != new or not _endpoint_env(before["Spec"], authentik_host, insert=False)
        writer_update = writer is not None and writer_before["service"]["Spec"] != writer_new
        if not gateway_update and not writer_update and phase == "single":
            if writer is not None:
                writer.verify()
            return "unchanged"
        post_spec = _restart_spec(before["Spec"], authentik_host) if gateway_update else before["Spec"]
        value = {"version": 1, "state": "prepared", "configPath": str(config), "serviceName": service_name,
                 "authentikHost": authentik_host,
                 "serviceId": before["ID"], "oldSpec": before["Spec"], "newSpec": post_spec,
                 "refreshSpec": _refresh_original_spec(before["Spec"]), "gatewayUpdate": gateway_update,
                 "oldConfig": base64.b64encode(old).decode(), "newConfig": base64.b64encode(new).decode(),
                 "oldSha256": digest(old), "newSha256": digest(new), "oldProbe": before_probe,
                 "mode": stat.S_IMODE(metadata.st_mode), "uid": metadata.st_uid, "gid": metadata.st_gid}
        if operation_lock is not None:
            value["operationLock"] = operation_lock
        if writer is not None:
            value["writer"] = {"serviceId": writer_before["service"]["ID"],
                               "oldSpec": writer_before["service"]["Spec"], "newSpec": writer_new,
                               "quiescedSpec": writer.quiesced_spec(writer_before["service"]["Spec"]),
                               "imageId": writer_before["imageId"]}
        _journal_write(journal, value)
        try:
            # Fence both the service and config immediately before writing.
            fresh = _service(api, service_name)
            if fresh != before or _safe_regular(config)[0] != old:
                raise GatewayTransactionError("gateway changed before update")
            if writer is not None:
                fresh_writer = writer.snapshot()
                if fresh_writer["service"] != writer_before["service"] or fresh_writer["taskId"] != writer_before["taskId"]:
                    raise GatewayTransactionError("MCP writer changed before update")
                api.update_service_spec(fresh_writer["service"]["ID"], fresh_writer["service"]["Version"]["Index"],
                                        value["writer"]["quiescedSpec"])
                writer.wait_stopped(fresh_writer["service"]["ID"])
            value["state"] = "quiesced"
            _journal_write(journal, value)
            if gateway_update:
                _atomic_bytes(config, new, value["mode"], value["uid"], value["gid"])
                api.update_service_spec(before["ID"], before["Version"]["Index"], post_spec)
                wait(before_task["taskId"])
            after = _service(api, service_name)
            after_task = task()
            if (after["ID"] != before["ID"] or after["Spec"] != post_spec
                    or (gateway_update and after_task.get("taskId") == before_task["taskId"])
                    or _safe_regular(config)[0] != new or probe() != before_probe):
                raise GatewayTransactionError("gateway update unverified")
            if phase == "prepare":
                value["state"] = "candidate-ready"
                _journal_write(journal, value)
                return "prepared"
            if writer is not None:
                before_writer_service = api.inspect_service(writer_before["service"]["Spec"]["Name"])
                if (not isinstance(before_writer_service, dict) or before_writer_service.get("ID") != writer_before["service"]["ID"]
                        or before_writer_service.get("Spec") != value["writer"]["quiescedSpec"]):
                    raise GatewayTransactionError("MCP writer changed after quiescing")
                api.update_service_spec(before_writer_service["ID"], before_writer_service["Version"]["Index"], writer_new)
                writer.wait_spec(writer_new, writer_before["taskId"])
            if writer is not None:
                writer.verify()
                if probe() != before_probe:
                    raise GatewayTransactionError("gateway routes changed during MCP writer update")
            backup = state_dir / ("gateway-oidc-backup-" + secrets.token_hex(12) + ".json")
            # Make the protected backup durable before removing the journal.
            _journal_write(backup, value)
            journal.unlink()
            try:
                _sync_directory(state_dir)
            except OSError as error:
                raise GatewayFinalizationError("gateway finalization uncertain; operation lock must be retained") from error
            return "updated"
        except GatewayFinalizationError:
            raise
        except Exception as error:
            if phase == "prepare":
                raise GatewayTransactionError("gateway preparation failed; transaction retained") from error
            try:
                _recover(api, journal, config, service_name, task, wait, probe, writer, operation_lock)
            except GatewayFinalizationError:
                raise
            except Exception as recovery_error:
                raise GatewayTransactionError("gateway update and automatic recovery failed; journal retained") from recovery_error
            raise GatewayTransactionError("gateway update failed; previous service restored") from error
