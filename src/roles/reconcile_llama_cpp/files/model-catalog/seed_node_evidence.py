#!/usr/bin/env python3
"""Collect node-local evidence for a future Authentik service-seed producer.

This is NOT a seed and does not authorize changing Authentik. A manager must
independently re-inspect all bound tasks and verify the native Open WebUI ACL.
Only protected manager-generated probe requests and a protected active receipt
are accepted. Weight checks read the real bind-mounted files on this node.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
sys.dont_write_bytecode = True

from desired import read_protected_json
from node_identity import node_matches_profile
from probe_job import assert_current_task, inspect_one
from probe_task import attest, docker_json, validate_request
from selection import one_artifact

SHA = re.compile(r"^[a-f0-9]{64}$")
RECEIPT_KEYS = {"MODEL_FINGERPRINT", "CHAT_CONTEXT_LENGTH", "EMBEDDING_CONTEXT_LENGTH",
                "CHAT_IMAGE_ID", "EMBEDDING_IMAGE_ID", "OPENCLAW_MAX_TOKENS"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def protected_bytes(path, limit=1024 * 1024):
    path = Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("protected evidence input path is unsafe")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("evidence input must be root-owned 0600")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(limit + 1)
        if len(body) > limit:
            raise ValueError("protected input is too large")
        return body
    finally:
        os.close(fd)


def receipt_fields(body):
    try:
        lines = body.decode("ascii").splitlines()
        pairs = [line.split("=", 1) for line in lines]
        result = dict(pairs)
    except (ValueError, UnicodeError) as error:
        raise ValueError("invalid active model receipt") from error
    if (len(lines) != 6 or len(result) != 6 or set(result) != RECEIPT_KEYS
            or not SHA.fullmatch(result["MODEL_FINGERPRINT"])
            or any(not re.fullmatch(r"sha256:[a-f0-9]{64}", result[k]) for k in ("CHAT_IMAGE_ID", "EMBEDDING_IMAGE_ID"))
            or any(not re.fullmatch(r"[1-9][0-9]*", result[k]) for k in
                   ("CHAT_CONTEXT_LENGTH", "EMBEDDING_CONTEXT_LENGTH", "OPENCLAW_MAX_TOKENS"))
            or int(result["OPENCLAW_MAX_TOKENS"]) * 2 >= int(result["CHAT_CONTEXT_LENGTH"])):
        raise ValueError("invalid active model receipt fields")
    return result


def check_artifact(root, artifact):
    """Hash without traversing symlinks; refuse changes during streaming read."""
    root = Path(root)
    if not root.is_absolute() or any(part.is_symlink() for part in (root, *root.parents)):
        raise ValueError("model root path is unsafe")
    components = ("models", *artifact["path"].split("/"))
    if any(part in ("", ".", "..") or "/" in part or "\\" in part for part in components):
        raise ValueError("model artifact path is unsafe")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = None
    try:
        for component in components[:-1]:
            next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = next_fd
        fd = os.open(components[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size != artifact["size"]:
            raise ValueError("model artifact size or type differs from pinned catalog")
        digest = hashlib.sha256()
        while chunk := os.read(fd, 4 * 1024 * 1024):
            digest.update(chunk)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or digest.hexdigest() != artifact["sha256"]):
            raise ValueError("model artifact changed or its SHA-256 differs from pinned catalog")
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def environment(items):
    result = {}
    for item in items or []:
        if not isinstance(item, str) or "=" not in item:
            raise ValueError("invalid native service environment")
        key, value = item.split("=", 1)
        if key in result:
            raise ValueError("duplicate native service environment")
        result[key] = value
    return result


def collect(request, profile, catalog, receipt, receipt_sha, stack):
    request = validate_request(request)
    if not isinstance(stack, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", stack):
        raise ValueError("invalid installation stack name")
    policy = profile.get("instances", {}).get(request["instance"])
    if (profile.get("version") != 1 or not isinstance(policy, dict)
            or policy.get("role") != request["role"] or policy.get("dataRoot") != request["dataRoot"]
            or request["routeService"] != policy.get("service")):
        raise ValueError("probe request differs from installation instance profile")
    role = request["role"].upper()
    if (request["imageId"] != receipt[role + "_IMAGE_ID"]
            or request["contextWindow"] != int(receipt[role + "_CONTEXT_LENGTH"])):
        raise ValueError("running instance differs from active model receipt")
    node = inspect_one("node", request["nodeId"])
    if not node_matches_profile(node, policy.get("node")):
        raise ValueError("task node differs from installation profile")
    service = inspect_one("service", request["serviceId"])
    spec = service.get("Spec") or {}
    if (spec.get("Name") != stack + "_" + policy["service"]
            or (spec.get("Labels") or {}).get("com.docker.stack.namespace") != stack
            or (spec.get("Mode") or {}).get("Replicated", {}).get("Replicas") != 1):
        raise ValueError("model service identity or replica count differs")
    task = assert_current_task(request)
    container = docker_json(["inspect", "--type", "container", request["containerId"]])
    expected = {"LLAMACPP_ROLE": request["role"], "LLAMACPP_MODEL_ID": request["upstreamId"],
                "LLAMACPP_MODEL_PATH": request["modelPath"], "LLAMACPP_MODEL_SHA256": request["modelSha256"],
                "LLAMACPP_REQUIRED_QUANT": request["quantization"],
                "LLAMACPP_CONTEXT_LENGTH": str(request["contextWindow"]),
                "LLAMACPP_PARALLEL": str(request["parallel"]), "LLAMACPP_BATCH_SIZE": str(request["batchSize"]),
                "LLAMACPP_MODEL_CATALOG_FINGERPRINT": receipt["MODEL_FINGERPRINT"]}
    spec_env = environment(((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Env"))
    task_env = environment(((task.get("Spec") or {}).get("ContainerSpec") or {}).get("Env"))
    run_env = environment((container.get("Config") or {}).get("Env"))
    if any(any(env.get(k) != v for k, v in expected.items()) for env in (spec_env, task_env, run_env)):
        raise ValueError("service, task or running model settings differ from active receipt")
    pinned = one_artifact(catalog, request["role"], request["upstreamId"], request["quantization"])
    if pinned["path"] != request["modelPath"] or pinned["sha256"] != request["modelSha256"]:
        raise ValueError("running model differs from pinned artifact")
    projector = one_artifact(catalog, request["role"], request["upstreamId"], kind="projector") if request["role"] == "chat" else None
    for env in (spec_env, task_env, run_env):
        if env.get("LLAMACPP_PROJECTOR_PATH", "") != (projector or {}).get("path", "") or env.get("LLAMACPP_PROJECTOR_SHA256", "") != (projector or {}).get("sha256", ""):
            raise ValueError("running auxiliary artifact differs from catalog")
    native_before = attest(request)
    check_artifact(request["dataRoot"], pinned)
    if projector:
        check_artifact(request["dataRoot"], projector)
    if attest(request) != native_before:
        raise ValueError("native model changed during artifact verification")
    assert_current_task(request)
    return {"version": 1, "generatedAt": int(time.time()), "modelGeneration": receipt["MODEL_FINGERPRINT"],
            "receiptSha256": receipt_sha, "node": policy["node"], "request": request,
            "artifact": pinned, "projector": projector}


def write_new(path, data):
    path = Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("evidence output path is unsafe")
    directory = path.parent.stat()
    if directory.st_uid != 0 or stat.S_IMODE(directory.st_mode) != 0o700:
        raise ValueError("evidence directory must be root-owned 0700")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(canonical(data) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--stack", required=True)
    parser.add_argument("--catalog", type=Path, default=Path(__file__).with_name("catalog.lock.json"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        body = protected_bytes(args.receipt)
        request, profile = read_protected_json(args.request), read_protected_json(args.profile)
        catalog = json.loads(args.catalog.read_bytes())
        evidence = collect(request, profile, catalog, receipt_fields(body), hashlib.sha256(body).hexdigest(), args.stack)
        write_new(args.output, evidence)
        print(json.dumps({"status": "node-evidence-written", "instance": request["instance"],
                          "modelGeneration": evidence["modelGeneration"]}, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("node evidence failed: " + str(error), file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
