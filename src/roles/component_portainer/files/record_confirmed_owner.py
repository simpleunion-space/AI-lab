#!/usr/bin/env python3
"""Record owner evidence from the trusted isolated OAuth capture process.

Input travels only through stdin. This is a privileged internal endpoint, not
an HTTP interface: invoking it directly with untrusted JSON is unsafe.
"""
from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import urllib.request
import urllib.error

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "reconciles" / "portainer"))
sys.path.insert(0, str(ROOT / "components" / "portainer"))
import prepare_reconcile

_RECONCILE_SPEC = importlib.util.spec_from_file_location(
    "ai_stand_portainer_reconcile_owner_capture",
    ROOT / "reconciles" / "portainer" / "reconcile.py",
)
if _RECONCILE_SPEC is None or _RECONCILE_SPEC.loader is None:
    raise RuntimeError("portainer_reconcile_unavailable")
reconcile = importlib.util.module_from_spec(_RECONCILE_SPEC)
sys.modules[_RECONCILE_SPEC.name] = reconcile
_RECONCILE_SPEC.loader.exec_module(reconcile)


class EvidenceError(ValueError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        raise EvidenceError("unexpected_api_redirect")


def validated_binding(evidence: object, user: object, target: object, account: str = "test-admin",
                      portainer_id: int | None = None) -> dict:
    if (not isinstance(evidence, dict) or set(evidence) != {"account", "authentik_pk", "email", "portainer_id", "portainer_cookie"}
            or account not in ("test-admin", "akadmin") or (account == "akadmin" and portainer_id is None)
            or (portainer_id is not None and evidence.get("portainer_id") != portainer_id)
            or evidence.get("account") != account
            or type(evidence.get("authentik_pk")) is not int or evidence["authentik_pk"] < 1
            or type(evidence.get("portainer_id")) is not int or evidence["portainer_id"] <= 1
            or not isinstance(user, dict) or user.get("pk") != evidence["authentik_pk"]
            or user.get("username") != evidence["account"] or user.get("is_active") is not True
            or not isinstance(target, dict) or target.get("Id") != evidence["portainer_id"]):
        raise EvidenceError("owner_evidence_invalid")
    try:
        email = reconcile._email(evidence["email"])
        if reconcile._email(user.get("email")) != email or reconcile._email(target.get("Username")) != email:
            raise EvidenceError("owner_identity_mismatch")
        owner = reconcile._subject(user.get("uuid"))
    except reconcile.KeySyncError:
        raise EvidenceError("owner_identity_invalid") from None
    return {"authentik_uuid":owner, "portainer_id":evidence["portainer_id"], "email":email}


def owner_session_identity(origin: str, cookie: object) -> dict:
    if not isinstance(cookie, str) or len(cookie) > 8192 or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", cookie):
        raise EvidenceError("owner_session_invalid")
    request = urllib.request.Request(origin + "/api/users/me", headers={"Accept":"application/json",
                                     "Cookie":"portainer_api_key=" + cookie})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read(1048577)
        if len(raw) > 1048576:
            raise EvidenceError("owner_session_invalid")
        target = json.loads(raw)
    except (OSError, urllib.error.URLError, ValueError, UnicodeError):
        raise EvidenceError("owner_session_unavailable") from None
    if not isinstance(target, dict):
        raise EvidenceError("owner_session_invalid")
    return target


def store(directory: Path, binding: dict) -> str:
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o077:
        raise EvidenceError("owner_registry_directory_invalid")
    lock_path = directory / ".owner-bindings.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        lock = os.fstat(fd)
        if not stat.S_ISREG(lock.st_mode) or lock.st_uid != 0 or lock.st_gid != 0 or lock.st_mode & 0o077:
            raise EvidenceError("owner_registry_lock_invalid")
        fcntl.flock(fd, fcntl.LOCK_EX)
        path = directory / "identities.json"
        records = reconcile.load_bindings(path) if path.exists() or path.is_symlink() else []
        for old in records:
            if old == binding:
                return "unchanged"
            if (old["portainer_id"] == binding["portainer_id"] or old["authentik_uuid"] == binding["authentik_uuid"]
                    or old["email"].casefold() == binding["email"].casefold()):
                raise EvidenceError("owner_registry_conflict")
        target = directory / (".owner-binding-" + secrets.token_hex(12))
        tempfd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(tempfd, "w", encoding="utf-8") as stream:
                json.dump({"version":1, "bindings":[*records, binding]}, stream, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(target, path)
            prepare_reconcile.fsync_directory(directory)
        finally:
            target.unlink(missing_ok=True)
        return "added"
    finally:
        os.close(fd)


def run(installation: str, node: str, evidence: dict, account: str, portainer_id: int | None) -> str:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise EvidenceError("root_required")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", installation):
        raise EvidenceError("installation_invalid")
    profile = json.loads((ROOT / "deployment.json").read_text(encoding="utf-8"))
    if profile.get("installation") != installation:
        raise EvidenceError("profile_invalid")
    settings = prepare_reconcile.parse_profile(profile)
    if node != settings["node"]:
        raise EvidenceError("wrong_node")
    storage = settings["storage"]
    for directory in (storage, storage / "ai-stand-data"):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise EvidenceError("unsafe_storage_directory")
    prepare_reconcile.secure_directory(storage / "_secrets")
    # Never forward either service credential through environment proxies or
    # an API redirect. TLS validation remains enabled.
    urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()))
    token_file = storage / "_secrets/portainer-reconsiler-authentik-token"
    info = token_file.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or info.st_mode & 0o077 or info.st_nlink != 1 or token_file.is_symlink()):
        raise EvidenceError("service_token_file_invalid")
    authentik = reconcile.Api("Authentik", "https://" + settings["auth"], token_file,
                              header="Authorization", prefix="Bearer ")
    me = authentik.request("GET", "/api/v3/core/users/me/")
    service = me.get("user") if isinstance(me, dict) else None
    if (not isinstance(service, dict) or service.get("username") != "ai-stand-portainer-reconsiler"
            or service.get("is_active") is not True):
        raise EvidenceError("service_token_identity_invalid")
    if not isinstance(evidence, dict) or type(evidence.get("authentik_pk")) is not int or type(evidence.get("portainer_id")) is not int:
        raise EvidenceError("owner_evidence_invalid")
    user = authentik.request("GET", f"/api/v3/core/users/{evidence['authentik_pk']}/")
    target = owner_session_identity("https://" + settings["portainer"], evidence.get("portainer_cookie"))
    binding = validated_binding(evidence, user, target, account, portainer_id)
    directory = storage / "ai-stand-data/portainer"
    prepare_reconcile.secure_directory(directory, create=True)
    return store(directory, binding)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    parser.add_argument("--account", choices=("test-admin", "akadmin"), default="test-admin")
    parser.add_argument("--portainer-id", type=int)
    args = parser.parse_args()
    try:
        evidence = json.load(sys.stdin)
        result = run(args.installation, args.node_name, evidence, args.account, args.portainer_id)
        print("owner_capture=" + result)
    except (EvidenceError, reconcile.KeySyncError, prepare_reconcile.PrepareError, OSError, ValueError, TypeError, KeyError):
        print("owner_capture=failed")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
