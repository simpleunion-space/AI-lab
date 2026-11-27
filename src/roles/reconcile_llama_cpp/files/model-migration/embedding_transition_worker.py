#!/usr/bin/env python3
"""Run embedding transition/recovery independently under the OpenClaw cycle lock."""
from __future__ import annotations

import argparse
import fcntl
import os
from pathlib import Path
import re
import stat
import sys
import time


def _modules(repo: Path):
    migration = repo / "reconciles/llama-cpp/model-migration"
    catalog = repo / "reconciles/llama-cpp/model-catalog"
    tenants = repo / "reconciles/openclaw/tenants"
    for path in (repo, catalog, tenants, migration):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    import desired
    import embedding_candidate_config
    import embedding_coordinator as coordinator
    import reconcile as tenant_reconcile
    import transition_operations
    return desired, embedding_candidate_config, coordinator, tenant_reconcile, transition_operations


def _actionable(paths, desired, candidate_config, coordinator, tenant_reconcile, *, refresh_candidate=False) -> bool:
    settings = tenant_reconcile.read_config(paths.settings)
    manifest = tenant_reconcile.absolute_path(settings["storage"]["manifest"], "storage.manifest")
    journal_dir = manifest.parent / "embedding-journals"
    try:
        metadata = journal_dir.lstat()
    except FileNotFoundError:
        pending = False
    else:
        if (not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
                or metadata.st_uid != 0 or metadata.st_mode & 0o077):
            raise ValueError("embedding recovery journal directory is unsafe")
        entries = sorted(path for path in journal_dir.glob("*.json")
                         if re.fullmatch(r"[a-f0-9]{24}\.json", path.name))
        if len(entries) > 128:
            raise ValueError("embedding recovery journal inventory exceeds its bound")
        pending = False
        for path in entries:
            if path.is_symlink() or not path.is_file() or path.name != path.stem + ".json":
                raise ValueError("embedding recovery journal path is unsafe")
            record = coordinator.DurableJournal(path, owner_uid=0).read()
            if record["phase"] not in coordinator._JOURNAL_TERMINAL:
                pending = True
                continue
            # A terminal journal can still have a manager operation Config
            # awaiting receipt-gated release after a crash. Dispatch that
            # repair even when the route fence was already cleared.
            txid = path.stem
            lock_receipt_path = (paths.storage_root / "ai-stand-data" / "openclaw-tenants"
                                 / "embedding-backups" / "openwebui" / txid
                                 / "operation-lock-receipt.json")
            try:
                receipt_info = lock_receipt_path.lstat()
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(receipt_info.st_mode) or stat.S_ISLNK(receipt_info.st_mode)
                    or receipt_info.st_uid != 0 or receipt_info.st_mode & 0o077):
                raise ValueError("terminal shared operation lock receipt is unsafe")
            pending = True

    route = tenant_reconcile.absolute_path(settings["storage"]["routeMap"], "storage.routeMap")
    fenced = tenant_reconcile.read_embedding_transition_fence(route) is not None
    if pending or fenced:
        return True

    try:
        candidate = desired.read_protected_json(paths.candidate)
    except FileNotFoundError:
        return False
    expiry = candidate.get("expiresAt") if isinstance(candidate, dict) else None
    if type(expiry) is not int:
        raise ValueError("protected embedding candidate expiry is invalid")
    if expiry <= int(time.time()):
        return False
    if refresh_candidate:
        received = candidate_config.receive(os.environ.get("DOCKER_CLI", "docker"), paths.candidate)
        return received.get("status") in {"received", "unchanged"}
    return True


def run(config: Path, repo: Path, lock_file: Path) -> int:
    if not all(path.is_absolute() for path in (config, repo, lock_file)):
        raise ValueError("worker config, repository and lock paths must be absolute")
    if not repo.is_dir() or not config.is_file():
        raise ValueError("worker protected inputs are unavailable")
    os.environ["OPENCLAW_TENANT_CONFIG"] = str(config)
    os.environ["OPENCLAW_CYCLE_LOCK"] = str(lock_file)

    lock_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd = os.open(lock_file, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            # The normal tenant cycle or another worker owns the same mutation lock.
            return 0
        desired, candidate_config, coordinator, tenant_reconcile, transition_operations = _modules(repo)
        paths = transition_operations.TransitionPaths.from_environment(repo)
        if not _actionable(paths, desired, candidate_config, coordinator, tenant_reconcile,
                           refresh_candidate=True):
            return 0
        os.environ["OPENCLAW_CYCLE_LOCK_FD"] = str(fd)
        return transition_operations.main()
    finally:
        os.environ.pop("OPENCLAW_CYCLE_LOCK_FD", None)
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--lock-file", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        return run(args.config, args.repo, args.lock_file)
    except Exception as error:
        print("embedding transition worker stopped: " + type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
