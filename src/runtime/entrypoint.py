"""Host-side operations for an Ansible publication of a staged release."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import mkstemp

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

from runtime import swarm


def fingerprint() -> str:
    manifest = ROOT.parent / "SHA256SUMS"
    info = manifest.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise swarm.DeployError("release manifest is not protected")
    return hashlib.sha256(manifest.read_bytes()).hexdigest()


def transaction_root(profile: dict) -> Path:
    backup_root = Path(profile["deployment"]["backupRoot"])
    swarm._ensure_private_directory(backup_root)
    path = backup_root / "ansible-runs"
    swarm._ensure_private_directory(path)
    if path.resolve() != path:
        raise swarm.DeployError("transaction path must be canonical")
    return path


@contextmanager
def journal_lock(directory: Path):
    import fcntl

    fd = os.open(directory / ".lock", os.O_NOFOLLOW | os.O_CREAT | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise swarm.DeployError("unsafe publication journal lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def read_journal(path: Path, run_id: str, installation: str) -> dict:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise swarm.DeployError("publication journal is not protected")
    journal = json.loads(path.read_bytes())
    if (journal.get("version") != 1 or journal.get("run") != run_id
            or journal.get("installation") != installation or journal.get("release") != fingerprint()):
        raise swarm.DeployError("publication journal does not match this installation and release")
    return journal


def save_journal(path: Path, state: dict) -> None:
    fd, temp_name = mkstemp(prefix=".journal-", dir=path.parent)
    temporary = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(state, stream, ensure_ascii=False, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def begin(api: swarm.DockerEngineAPI, path: Path, args: argparse.Namespace) -> None:
    if path.exists() or path.is_symlink():
        raise swarm.DeployError("run ID already has a journal")
    nonce = os.urandom(16).hex()
    state = {"version": 1, "run": args.run_id, "installation": args.installation,
             "release": fingerprint(), "nonce": nonce, "status": "acquiring", "stages": []}
    save_journal(path, state)
    config_id, _ = swarm._acquire_operation_lock(api, "deploy", nonce)
    state.update(status="started", configId=config_id)
    save_journal(path, state)
    print(f"Publication journal {args.run_id}")


def acquire_recorded_lock(api: swarm.DockerEngineAPI, journal: dict) -> swarm._OperationLockLease | None:
    config_id = journal.get("configId")
    current = swarm._inspect_optional_config(api, config_id or swarm.OPERATION_LOCK_CONFIG)
    if current is None:
        if journal["status"] in {"acquiring", "releasing"}:
            return None
        raise swarm.DeployError("recorded operation lock is missing")
    if config_id is None and journal["status"] == "acquiring":
        config_id = current.get("ID")
    if not isinstance(config_id, str):
        raise swarm.DeployError("recorded operation lock is invalid")
    swarm._validate_operation_lock_config(current, config_id, "deploy", journal["nonce"])
    return swarm._OperationLockLease(config_id, "deploy", journal["nonce"])


def selected_names(profile: dict, scope: str, name: str) -> list[str]:
    if scope == "component" and name in swarm.MCP_COMPONENTS and name in profile["components"]:
        from reconciles._shared.mcp.owner import instance_backend_names

        instance_names = instance_backend_names(profile, name.removesuffix("-mcp"))
        if instance_names is not None:
            return sorted(instance_names)
    env = swarm._compose_environment(profile, swarm.validate_repository_layout(), for_plan=True)
    if scope == "component" and name in profile["components"]:
        path = ROOT / "components" / name / "compose.yaml"
        names = swarm._component_service_names(profile, name, path, env, "docker")
    elif scope == "reconcile" and f"{name}-reconcile" in profile["reconciles"]:
        path = swarm._reconcile_directory(f"{name}-reconcile") / "compose.yaml"
        names = swarm._service_names(profile["stack"], path, env, "docker")
    else:
        raise swarm.DeployError("scope requires an enabled component or reconcile")
    if not names:
        raise swarm.DeployError("selected role has no services")
    return sorted(set(names))


def apply_stage(api, path, journal, lease, profile, args):
    if journal["status"] != "started" or lease is None or journal.get("pending"):
        raise swarm.DeployError("publication is pending explicit recovery")
    if any(item["status"] != "complete" for item in journal["stages"]):
        raise swarm.DeployError("an earlier stage is pending recovery")
    names = selected_names(profile, args.scope, args.name)
    before = swarm._service_snapshot(api, names)
    stage = {"scope": args.scope, "name": args.name, "names": names,
             "status": "applying", "before": before}
    journal["stages"].append(stage)
    save_journal(path, journal)
    scoped = swarm.scope_arguments([
        "deploy", "--installation", args.installation, "--scope", args.scope,
        *(["--component-name", args.name] if args.scope == "component" else
          ["--reconcile-name", args.name + "-reconcile"]),
    ])
    scoped.inventory_publication = True
    scoped.expected_mcp_names = tuple(names) if args.name in swarm.MCP_COMPONENTS else None
    source = (ROOT / "components" / args.name / "compose.yaml" if args.scope == "component"
              else swarm._reconcile_directory(scoped.reconcile_name) / "compose.yaml")
    try:
        swarm._command_deploy_locked(scoped, profile, [source], api, lease)
        stage["after"] = swarm._service_snapshot(api, names)
        stage["status"] = "complete"
        save_journal(path, journal)
    except (Exception, KeyboardInterrupt):
        if lease.keep_pending:
            journal["pending"] = True
            save_journal(path, journal)
        raise
    changed = (before.keys() != stage["after"].keys() or any(
        before[name]["id"] != stage["after"][name]["id"]
        or swarm._stage_spec_difference_paths(before[name]["spec"], stage["after"][name]["spec"])
        for name in before.keys() & stage["after"].keys()))
    print("AI_STAND_CHANGED" if changed else "AI_STAND_UNCHANGED")


def recover(api, path, journal):
    if journal.get("pending"):
        raise swarm.DeployError("component transaction pending; use its protected recovery procedure")
    for stage in reversed(journal["stages"]):
        if stage["status"] == "restored":
            continue
        before = stage["before"]
        actual = swarm._service_snapshot(api, stage["names"])
        if stage["status"] != "complete":
            if (actual.keys() != before.keys() or any(
                    actual[name]["id"] != snapshot["id"] or swarm._stage_spec_difference_paths(
                        snapshot["spec"], actual[name]["spec"]) for name, snapshot in before.items())):
                raise swarm.DeployError("interrupted stage has an unconfirmed postimage; lock preserved")
        else:
            after = stage["after"]
            for name, snapshot in actual.items():
                candidates = [candidate[name] for candidate in (before, after) if name in candidate]
                if name not in before and name in after:
                    stopped = json.loads(json.dumps(after[name]))
                    replicated = stopped["spec"].get("Mode", {}).get("Replicated")
                    if isinstance(replicated, dict):
                        replicated["Replicas"] = 0
                        candidates.append(stopped)
                if not any(snapshot["id"] == item["id"] and not swarm._stage_spec_difference_paths(
                        item["spec"], snapshot["spec"]) for item in candidates):
                    raise swarm.DeployError(f"ServiceSpec drift during recovery: {name}")
            if not before.keys() <= actual.keys() or not after.keys() <= actual.keys():
                raise swarm.DeployError("service identity is missing; lock preserved")
            swarm._restore_service_specs(api, before, after)
            created = {name: after[name] for name in after.keys() - before.keys()}
            if created:
                stopped = {name: actual[name] if actual[name]["spec"].get("Mode", {}).get(
                    "Replicated", {}).get("Replicas") == 0 else snapshot for name, snapshot in created.items()}
                swarm._stop_created_services(api, stopped, ["docker"], os.environ.copy())
        stage["status"] = "restored"
        save_journal(path, journal)


def finalize(api, path, journal, lease, result):
    if lease is not None:
        journal.update(configId=lease.config_id, status="releasing", result=result)
        save_journal(path, journal)
        swarm._release_operation_lock(api, lease.config_id, "deploy", lease.nonce)
    journal.update(status=result, result=result)
    save_journal(path, journal)
    print(f"Publication journal {journal['run']} {result}")


def migrate_mcp_owners(profile: dict, installation: str) -> int:
    """Keep the old writer cutover under one lock until all new owners pass."""
    from reconciles._shared.mcp.state import split_record

    state = Path(profile["storage"]["root"]) / "readonly-mcp-data"
    kinds = swarm._enabled_mcp_kinds(profile)
    if not kinds:
        raise swarm.DeployError("no MCP components selected")
    api = swarm.DockerEngineAPI("unix:///var/run/docker.sock")
    with swarm._operation_lock(api, "deploy") as lease:
        record = split_record(state)
        if record and record["complete"] and set(record["kinds"]) == set(kinds):
            print("MCP ownership unchanged")
            return 0
        with swarm._mcp_ownership_transition(profile, api, lease):
            for kind in kinds:
                name = f"{kind}-mcp"
                for scope, select, owner in (
                    ("component", "--component-name", name),
                    ("reconcile", "--reconcile-name", name + "-reconcile"),
                ):
                    scoped = swarm.scope_arguments([
                        "deploy", "--installation", installation, "--scope", scope, select, owner,
                    ])
                    source = (ROOT / "components" / name / "compose.yaml" if scope == "component"
                              else swarm._reconcile_directory(owner) / "compose.yaml")
                    swarm._command_deploy_locked(scoped, profile, [source], api, lease)
                    swarm._run_installation_check(profile, f"--{scope}", owner)
    return 0


def migrate_mcp_instances(profile: dict, args: argparse.Namespace) -> int:
    from runtime import mcp_transition

    if args.name == "mcp-instances-plan":
        instances, changes = mcp_transition._changes(profile)
        counts = {name: sum(item["kind"] == name.removesuffix("-mcp") for item in instances.values())
                  for name in sorted(swarm.MCP_COMPONENTS)}
        print(json.dumps({"instances": counts, "attributeUpdates": len(changes)}, sort_keys=True))
        return 0
    directory = transaction_root(profile)
    if args.run_id and not re.fullmatch(r"[a-f0-9]{32}", args.run_id):
        raise swarm.DeployError("invalid MCP migration run ID")
    if args.name == "mcp-instances-recover" and not args.run_id:
        raise swarm.DeployError("MCP migration recovery requires RUN_ID")
    args.run_id = args.run_id or os.urandom(16).hex()
    path = directory / (args.run_id + ".json")
    assets = directory / (args.run_id + "-mcp")
    api = swarm.DockerEngineAPI("unix:///var/run/docker.sock")
    with journal_lock(directory):
        if args.name != "mcp-instances-recover":
            assets.mkdir(mode=0o700)
            begin(api, path, args)
        journal = read_journal(path, args.run_id, args.installation)
        if journal["status"] in {"completed", "recovered"}:
            return 0
        if args.name == "mcp-instances-recover" and not assets.is_dir():
            raise swarm.DeployError("run has no protected MCP migration directory")
        lease = acquire_recorded_lock(api, journal)
        if lease is None or journal["status"] == "releasing":
            finalize(api, path, journal, lease, journal.get("result", "recovered"))
            return 0
        if args.name == "mcp-instances-recover":
            mcp_transition.recover(api, profile, journal, assets)
            finalize(api, path, journal, lease, "recovered")
            return 0
        try:
            mcp_transition.transition(api, profile, lease, journal, lambda: save_journal(path, journal), assets)
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
            transaction = journal.get("mcpTransition")
            if transaction is None or transaction.get("restored"):
                finalize(api, path, journal, lease, "recovered")
            message = str(error) if isinstance(error, (swarm.DeployError, ValueError)) else type(error).__name__
            raise swarm.DeployError(f"MCP instance migration failed (RUN_ID={args.run_id}): {message}") from None
        finalize(api, path, journal, lease, "completed")
    return 0


def run(args):
    profile = swarm.read_profile(ROOT / "deployment.json")
    if profile["installation"] != args.installation:
        raise swarm.DeployError("release does not match the selected inventory")
    if args.action == "plan":
        return swarm.plan_application(swarm.scope_arguments([
            "plan", "--installation", args.installation,
        ]))
    if os.name != "posix" or os.geteuid() != 0:
        raise swarm.DeployError("host operation requires the installation's Linux administrator")
    if args.action == "check":
        if args.name == "all":
            from subprocess import run as run_process

            env = dict(os.environ, AI_STAND_SSO_READ_SECRETS_LOCAL="1",
                       AI_STAND_CHECK_LOCAL_HOST=profile["nodes"][profile["deploymentNode"]]["hostname"])
            return run_process([sys.executable, "-B", str(ROOT / "checks/run.py"),
                                "--installation", args.installation, "--all"], env=env, check=False).returncode
        selector = "--reconcile" if args.scope == "reconcile" else "--component"
        name = args.name + "-reconcile" if args.scope == "reconcile" else args.name
        swarm._run_installation_check(profile, selector, name)
        return 0
    if profile["deployment"]["sourcePath"] != str(ROOT):
        raise swarm.DeployError("run publication from the immutable release path in inventory")
    swarm._verify_runtime_source(profile)
    if os.environ.get("DOCKER_HOST") != "unix:///var/run/docker.sock" or os.environ.get("DOCKER_CONTEXT"):
        raise swarm.DeployError("publication requires the local Docker manager socket")
    local_component = "llama-cpp" if args.action == "operation" and args.name in {
        "llama-cpp-release", "llama-cpp-runtime-upgrade",
    } else None
    swarm._check_swarm_nodes(profile, ["docker"], os.environ.copy(), local_component=local_component)
    if args.action == "operation":
        if args.name == "mcp-owner-transition":
            return migrate_mcp_owners(profile, args.installation)
        if args.name in {"mcp-instances-plan", "mcp-instances-migrate", "mcp-instances-recover"}:
            return migrate_mcp_instances(profile, args)
        if args.name not in {"llama-cpp-seed", "llama-cpp-release", "llama-cpp-runtime-upgrade",
                             "agentgateway-owner", "agentgateway-authorizer", "portainer-uuid",
                             "portainer-login", "portainer-reconcile"}:
            raise swarm.DeployError("unknown explicit maintenance operation")
        extra = ["--portainer-login-recover"] if args.portainer_login_recover else []
        if args.portainer_login_account:
            extra.extend(["--portainer-login-account", args.portainer_login_account])
        return swarm.apply_scope(swarm.scope_arguments([
            "deploy", "--installation", args.installation, "--scope", args.name, *extra,
        ]))
    api = swarm.DockerEngineAPI("unix:///var/run/docker.sock")
    directory = transaction_root(profile)
    path = directory / (args.run_id + ".json")
    with journal_lock(directory):
        if args.action == "begin":
            begin(api, path, args)
            return 0
        journal = read_journal(path, args.run_id, args.installation)
        if journal["status"] in {"completed", "recovered"}:
            if args.action != "scope":
                return 0
            raise swarm.DeployError("publication journal is closed")
        lease = acquire_recorded_lock(api, journal)
        if journal["status"] == "releasing":
            finalize(api, path, journal, lease, journal["result"])
        elif args.action == "scope":
            apply_stage(api, path, journal, lease, profile, args)
        elif args.action == "recover":
            recover(api, path, journal)
            finalize(api, path, journal, lease, "recovered")
        elif journal["status"] == "started" and not journal.get("pending") and all(
                stage["status"] == "complete" for stage in journal["stages"]):
            finalize(api, path, journal, lease, "completed")
        else:
            raise swarm.DeployError("publication has pending operations")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "check", "begin", "scope", "finish", "recover", "operation"))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--scope", choices=("component", "reconcile"), default="component")
    parser.add_argument("--name", default="all")
    parser.add_argument("--run-id")
    owner = parser.add_mutually_exclusive_group()
    owner.add_argument("--portainer-login-recover", action="store_true")
    owner.add_argument("--portainer-login-account")
    args = parser.parse_args()
    if args.action in {"begin", "scope", "finish", "recover"} and not re.fullmatch(
            r"[a-f0-9]{32}", args.run_id or ""):
        parser.error("publication transaction requires a 32-character hexadecimal run ID")
    try:
        return run(args)
    except (swarm.DeployError, OSError, ValueError, KeyError) as error:
        print(f"ai-stand: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
