#!/usr/bin/env python3
"""Node-local native model attestation; intended for a short-lived Swarm job.

The request is created by the trusted manager from the installation profile,
an immutable image pin and a single running task.  No desired attributes can
grant readiness by themselves. Only bounded, non-secret metadata is printed.
"""
from __future__ import annotations

import argparse
import base64
import json
import math
from pathlib import Path
import re
import struct
import subprocess
import sys

SWARM_ID = re.compile(r"^[a-z0-9]{25}$")
CONTAINER_ID = re.compile(r"^[a-f0-9]{64}$")
IMAGE_ID = re.compile(r"^sha256:[a-f0-9]{64}$")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
INSTANCE = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
IMAGE_REF = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,254}$")
EMBEDDING_SAMPLES = (
    "ai-stand comparison sample: the local model serves embeddings.",
    "Тестовый документ для проверки совместимости индекса.",
    "Air temperature and precipitation are recorded every hour.",
)


def docker_json(args):
    proc = subprocess.run(["docker", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=False, timeout=20)
    if proc.returncode != 0 or len(proc.stdout) > 4 * 1024 * 1024:
        raise ValueError("node-local Docker inspection failed")
    try:
        value = json.loads(proc.stdout)
    except (ValueError, UnicodeError) as error:
        raise ValueError("node-local Docker inspection returned invalid JSON") from error
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise ValueError("node-local Docker inspection is ambiguous")
    return value[0]


def validate_request(request):
    fields = {"version", "instance", "instanceGeneration", "routeService", "serviceId", "taskId", "nodeId", "containerId", "imageId",
              "id", "upstreamId", "modelPath", "modelSha256", "quantization", "role", "contextWindow",
              "maxTokens", "parallel", "batchSize", "requireNoNewPrivileges", "dataRoot"}
    if (not isinstance(request, dict) or not fields <= set(request)
            or set(request) - fields - {"stateRoot", "upgradeImage", "upgradeFence"}
            or type(request.get("version")) is not int or request["version"] != 1):
        raise ValueError("invalid model probe request")
    for key in ("serviceId", "taskId", "nodeId"):
        if not isinstance(request[key], str) or not SWARM_ID.fullmatch(request[key]):
            raise ValueError("invalid Swarm binding")
    if (not isinstance(request["containerId"], str) or not CONTAINER_ID.fullmatch(request["containerId"])
            or not isinstance(request["imageId"], str) or not IMAGE_ID.fullmatch(request["imageId"])
            or not isinstance(request["modelSha256"], str) or not SHA256.fullmatch(request["modelSha256"])
            or not isinstance(request["instanceGeneration"], str) or not SHA256.fullmatch(request["instanceGeneration"])
            or not isinstance(request["instance"], str) or not INSTANCE.fullmatch(request["instance"])
            or not isinstance(request["routeService"], str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", request["routeService"])):
        raise ValueError("invalid image or model binding")
    for key in ("id", "upstreamId"):
        value = request[key]
        if not isinstance(value, str) or not MODEL_ID.fullmatch(value) or ".." in value or "//" in value:
            raise ValueError("invalid model ID")
    if "upgradeImage" in request:
        upgrade = request["upgradeImage"]
        if (not isinstance(upgrade, dict)
                or set(upgrade) != {"reference", "revision", "gfx", "archive", "previous"}
                or not re.fullmatch(r"ghcr\.io/kukurusik/ai-stand-llamacpp:20\d{2}(?:\.\d{2}){2}-\d+-amd-gfx[0-9a-f]{3,5}",
                                    str(upgrade["reference"]))
                or not re.fullmatch(r"[a-f0-9]{40}", str(upgrade["revision"]))
                or not re.fullmatch(r"gfx[0-9a-f]{3,5}", str(upgrade["gfx"]))
                or not SHA256.fullmatch(str(upgrade["archive"]))
                or not IMAGE_REF.fullmatch(str(upgrade["previous"]))):
            raise ValueError("invalid model runtime upgrade image")
    if "upgradeFence" in request:
        fence = request["upgradeFence"]
        if (not isinstance(fence, dict) or set(fence) != {"nonce", "closed"}
                or not re.fullmatch(r"[a-f0-9]{32}", str(fence["nonce"]))
                or type(fence["closed"]) is not bool):
            raise ValueError("invalid runtime upgrade fence")
    relative = Path(request["modelPath"]) if isinstance(request["modelPath"], str) else Path("/")
    root = Path(request["dataRoot"]) if isinstance(request["dataRoot"], str) else Path(".")
    state_root = request.get("stateRoot")
    if state_root is not None and (not isinstance(state_root, str)
            or Path(state_root) != root / "generations" / request["instanceGeneration"] / "state"
            or request["requireNoNewPrivileges"] is not True):
        raise ValueError("candidate state root differs from the instance generation")
    if (relative.is_absolute() or ".." in relative.parts or len(relative.parts) != 3
            or "\\" in request["modelPath"]
            or not root.is_absolute() or ".." in root.parts or any(p.is_symlink() for p in (root, *root.parents))
            or request["quantization"] not in {"Q4_K_M", "Q8_0", "F16", "BF16"}
            or request["role"] not in {"chat", "embedding"}
            or type(request["contextWindow"]) is not int or not 0 < request["contextWindow"] <= 10_000_000
            or type(request["maxTokens"]) is not int or not 0 < request["maxTokens"] <= request["contextWindow"]
            or type(request["parallel"]) is not int or not 1 <= request["parallel"] <= 128
            or type(request["batchSize"]) is not int or not 1 <= request["batchSize"] <= 65536
            or type(request["requireNoNewPrivileges"]) is not bool):
        raise ValueError("invalid model runtime parameters")
    return request


def inspect_container(request):
    container = docker_json(["inspect", "--type", "container", request["containerId"]])
    labels = container.get("Config", {}).get("Labels") or {}
    if (container.get("Id") != request["containerId"] or container.get("Image") != request["imageId"]
            or container.get("State", {}).get("Running") is not True
            or labels.get("com.docker.swarm.service.id") != request["serviceId"]
            or labels.get("com.docker.swarm.task.id") != request["taskId"]):
        raise ValueError("running task or image differs from request")
    host = container.get("HostConfig") or {}
    if ((container.get("Config") or {}).get("User") != "10000:20000"
            or host.get("ReadonlyRootfs") is not True or host.get("Privileged") is not False
            or host.get("CapAdd") or set(host.get("CapDrop") or []) not in ({"ALL"}, {"CAP_ALL"})):
        raise ValueError("running model container security settings differ")
    options = container.get("HostConfig", {}).get("SecurityOpt") or []
    if request["requireNoNewPrivileges"] and not any(
            option in {"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"} for option in options):
        raise ValueError("candidate task lacks no-new-privileges")
    entries = container.get("Config", {}).get("Env") or []
    environment = {}
    for entry in entries:
        if not isinstance(entry, str) or "=" not in entry:
            raise ValueError("container environment is malformed")
        key, value = entry.split("=", 1)
        if key in environment:
            raise ValueError("container environment contains duplicate keys")
        environment[key] = value
    expected = {
        "LLAMACPP_ROLE": request["role"], "LLAMACPP_MODEL_ID": request["upstreamId"],
        "LLAMACPP_MODEL_PATH": request["modelPath"], "LLAMACPP_MODEL_SHA256": request["modelSha256"],
        "LLAMACPP_REQUIRED_QUANT": request["quantization"],
        "LLAMACPP_CONTEXT_LENGTH": str(request["contextWindow"]),
        "LLAMACPP_PARALLEL": str(request["parallel"]), "LLAMACPP_BATCH_SIZE": str(request["batchSize"]),
    }
    if any(environment.get(key) != value for key, value in expected.items()):
        raise ValueError("running task model configuration differs from request")
    mounts = container.get("Mounts") or []
    expected_mounts = {"/models": (str(Path(request["dataRoot"]) / "models"), False),
                       "/state": (request.get("stateRoot", str(Path(request["dataRoot"]) / "state")), True)}
    for destination, (source, writable) in expected_mounts.items():
        matching = [item for item in mounts if item.get("Destination") == destination]
        if (len(matching) != 1 or matching[0].get("Type") != "bind"
                or matching[0].get("Source") != source or matching[0].get("RW") is not writable):
            raise ValueError("running task mounts differ from installation profile")
    return {"id": container["Id"], "startedAt": container.get("State", {}).get("StartedAt")}


def _upgrade_image(request):
    upgrade = request["upgradeImage"]
    current = docker_json(["image", "inspect", upgrade["previous"]])
    target = docker_json(["image", "inspect", upgrade["reference"]])
    labels = (target.get("Config") or {}).get("Labels") or {}
    if (current.get("Id") != request["imageId"]
            or not IMAGE_ID.fullmatch(str(target.get("Id")))
            or labels.get("org.opencontainers.image.revision") != upgrade["revision"]
            or labels.get("org.ai-stand.rocm.gfx") != upgrade["gfx"]
            or labels.get("org.ai-stand.llama.archive-sha256") != upgrade["archive"]):
        raise ValueError("node-local model image does not match the upgrade pin")
    return target["Id"]


def _embedding_vectors(request, dimensions):
    # Query only the already verified local task, with fixed non-user inputs.
    script = """
import json, os, sys, urllib.request
url = 'http://127.0.0.1:%d/v1/embeddings' % (int(os.environ['LLAMACPP_PORT']) + 1)
req = urllib.request.Request(url, data=sys.argv[1].encode(), headers={'Content-Type': 'application/json'})
with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as response:
    sys.stdout.buffer.write(response.read(4 * 1024 * 1024 + 1))
"""
    body = json.dumps({"model": request["upstreamId"], "input": EMBEDDING_SAMPLES})
    proc = subprocess.run(["docker", "exec", "--user", "10000:20000", request["containerId"],
                           "/usr/bin/python3", "-c", script, body], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=False, timeout=40)
    if proc.returncode or len(proc.stdout) > 4 * 1024 * 1024:
        raise ValueError("synthetic embedding inference failed")
    rows = json.loads(proc.stdout).get("data")
    if not isinstance(rows, list) or len(rows) != len(EMBEDDING_SAMPLES):
        raise ValueError("unexpected synthetic embedding result count")
    vectors = []
    for index, row in enumerate(rows):
        vector = row.get("embedding")
        if (row.get("index") != index or not isinstance(vector, list) or len(vector) != dimensions
                or any(type(value) not in (float, int) or not math.isfinite(value) for value in vector)
                or abs(math.hypot(*vector) - 1) >= 1e-4):
            raise ValueError("invalid synthetic embedding vector")
        vectors.append(vector)
    return vectors


def _upgrade_fence(request):
    script = """
import os, secrets, stat, sys
root = os.open("/state", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
name = ".runtime-upgrade-fence"
nonce = sys.argv[1].encode("ascii")
closed = sys.argv[2] == "close"
try:
    if closed:
        temporary = name + "." + secrets.token_hex(8)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(nonce)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, name, src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
            except FileExistsError:
                pass
        finally:
            os.unlink(temporary, dir_fd=root)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=root)
    except FileNotFoundError:
        if closed:
            raise
    else:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or stream.read(33) != nonce):
                raise ValueError("unowned upgrade fence")
            if not closed:
                os.unlink(name, dir_fd=root)
    os.fsync(root)
finally:
    os.close(root)
"""
    fence = request["upgradeFence"]
    proc = subprocess.run(["docker", "exec", "--user", "10000:20000", request["containerId"],
                           "/usr/bin/python3", "-c", script, fence["nonce"], "close" if fence["closed"] else "open"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          check=False, timeout=20)
    if proc.returncode:
        raise ValueError("runtime upgrade fence was not applied")
    return fence["closed"]


def attest(request, embedding_details=False, embedding_vectors=False):
    request = validate_request(request)
    node = subprocess.run(["docker", "info", "--format", "{{.Swarm.NodeID}}"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False, timeout=20)
    if node.returncode != 0 or node.stdout.decode("ascii", "strict").strip() != request["nodeId"]:
        raise ValueError("probe is running on the wrong Swarm node")
    before = inspect_container(request)
    command = ["docker", "exec", "--user", "10000:20000", request["containerId"],
               "/usr/local/bin/llamacpp-healthcheck.sh", "--ready"]
    proc = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          check=False, timeout=30)
    if proc.returncode != 0:
        raise ValueError("native model inference/GPU readiness proof failed")
    dimensions = None
    if embedding_details or embedding_vectors:
        if request["role"] != "embedding":
            raise ValueError("embedding details require an embedding task")
        marker = subprocess.run(["docker", "exec", "--user", "10000:20000", request["containerId"],
                                 "cat", "/state/readiness.json"], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=False, timeout=20)
        if marker.returncode or len(marker.stdout) > 65536:
            raise ValueError("embedding native readiness marker unavailable")
        try:
            data = json.loads(marker.stdout)
            dimensions = data["proof"]["dimensions"]
            if (data["state"] != "ready" or data["role"] != "embedding"
                    or data["modelId"] != request["upstreamId"] or data["sha256"] != request["modelSha256"]
                    or data["contextLength"] != request["contextWindow"]
                    or data["proof"]["realInference"] is not True
                    or data["proof"]["normalization"] != "l2"
                    or type(dimensions) is not int or not 0 < dimensions <= 65536
                    or data["embeddingDimensions"] != dimensions):
                raise ValueError("embedding native dimensions proof differs")
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
            raise ValueError("embedding native dimensions proof differs") from error
    vectors = _embedding_vectors(request, dimensions) if embedding_vectors else None
    upgrade_image = _upgrade_image(request) if "upgradeImage" in request else None
    fenced = _upgrade_fence(request) if "upgradeFence" in request else None
    if before != inspect_container(request):
        raise ValueError("container changed during native readiness probe")
    result = {key: request[key] for key in ("instance", "instanceGeneration", "routeService", "id", "upstreamId", "contextWindow", "maxTokens",
                                             "serviceId", "taskId", "imageId")} | {"reasoning": False}
    if dimensions is not None:
        result["dimensions"] = dimensions
    if upgrade_image is not None:
        result["upgradeImageId"] = upgrade_image
    if fenced is not None:
        result["upgradeFenced"] = fenced
    if vectors is not None:
        result["vectors"] = vectors
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--embedding-details", action="store_true")
    parser.add_argument("--embedding-vectors", action="store_true")
    args = parser.parse_args()
    try:
        if args.request.stat().st_size > 16384:
            raise ValueError("probe request is too large")
        result = attest(json.loads(args.request.read_text(encoding="utf-8")),
                        args.embedding_details, args.embedding_vectors)
        vectors = result.pop("vectors", None)
        print(json.dumps({"version": 1, "model": result}, sort_keys=True, separators=(",", ":")))
        if vectors is not None:
            for vector in vectors:
                packed = struct.pack(f"!{len(vector)}f", *vector)
                for start in range(0, len(packed), 4096):
                    # Keep each log record below Docker's line-splitting limit.
                    print(base64.b64encode(packed[start:start + 4096]).decode("ascii"))
    except (OSError, ValueError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"model probe failed: {type(error).__name__}: {error}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
