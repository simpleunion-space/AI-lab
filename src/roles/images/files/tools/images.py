#!/usr/bin/env python3
"""Build or pull the profile's component images on their installation hosts."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from runtime.swarm import DeployError
from tools.host_gpu import select_accelerator
from tools.host_maintenance import MaintenanceError, docker, installation_lock, load_profile

BASE = "ghcr.io/simpleunion/base:2026.10.13-1"
DIAGNOSTIC = "ghcr.io/kukurusik/ai-stand-diagnostic:2026.10.13-1"
NGINX_BASE = "ai-stand-nginx:2026.10.27-1"
DOCKER_SANDBOX = "openclaw-sandbox:bookworm-slim"
VERIFIER_DIR = ROOT / "reconciles/llama-cpp/model-migration"
ROCM = "10.1"
MCP_KINDS = ("jira", "confluence", "imap", "webdav", "exchange")


def build(image: str, recipe: Path, *, context: Path = ROOT, base: str | None = BASE,
          target: str | None = None, options: tuple[str, ...] = ()) -> None:
    if available_image_id(image):
        print(f"Reusing immutable image reference {image}", flush=True)
        return
    args = ["docker", "build", *options]
    if base is not None:
        args.extend(["--build-arg", f"BASE_IMAGE={base}"])
    if target is not None:
        args.extend(["--target", target])
    subprocess.run([*args, "--tag", image, "-f", str(recipe), str(context)], check=True, timeout=7200)
    print(f"AI_STAND_IMAGE_BUILT {image}", flush=True)


def pull(image: str) -> None:
    subprocess.run(["docker", "pull", image], check=True, timeout=3600)


def available_image_id(image: str) -> str | None:
    inspected = docker("image", "inspect", "--format", "{{.Id}}", image, check=False)
    if inspected.returncode:
        if b"No such image" in inspected.stderr:
            return None
        raise MaintenanceError("could not inspect the selected image")
    result = inspected.stdout.decode().strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", result):
        raise MaintenanceError("could not prove the selected image ID")
    return result


def image_id(image: str) -> str:
    result = available_image_id(image)
    if result is None:
        raise MaintenanceError("the selected image is unavailable")
    return result


def add_image_tag(source_id: str, tag: str) -> None:
    existing = available_image_id(tag)
    if existing is None:
        docker("image", "tag", source_id, tag)
    elif existing != source_id:
        raise MaintenanceError("an existing image tag refers to different content")


def build_llama(values: dict[str, str], slot: dict, accelerator: str, temp: Path) -> str:
    pin = slot["image"]
    image = pin.split("@", 1)[0]
    if pin != values[slot["imageVariable"]] or not re.fullmatch(r"[a-zA-Z0-9._:/-]+:[a-zA-Z0-9._-]+", image):
        raise MaintenanceError("llama.cpp image pin is invalid")
    gfx = slot["architecture"] if accelerator == "amd" else ""
    options = ()
    if accelerator == "amd":
        if not re.fullmatch(r"gfx[0-9a-f]{3,5}", gfx):
            raise MaintenanceError("profile is missing the AMD runtime architecture")
        options = ("--build-arg", f"AMD_ROCM_RELEASE={ROCM}", "--build-arg", f"AMD_ROCM_GFX_VERSION={gfx}")
    temp.mkdir(mode=0o700, exist_ok=True)
    with TemporaryDirectory(dir=temp, prefix="ai-stand-llamacpp.") as directory:
        context = Path(directory)
        copied = context / "docker/llamacpp"
        shutil.copytree(ROOT / "components/llama-cpp/docker", copied,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.md"))
        build(image, copied / "Dockerfile", context=context, base=values.get("AI_STAND_BASE_IMAGE", BASE),
              target=f"llamacpp-{accelerator}", options=options)

    lock = json.loads((ROOT / "reconciles/llama-cpp/model-catalog/catalog.lock.json").read_bytes())["runtime"]
    probe = (ROOT / "tools/verify_llama_image.py").read_bytes()
    docker("run", "-i", "--rm", "--network", "none", "--read-only", "--entrypoint", "python3",
           image, "-", lock["commit"], lock["archiveSha256"], accelerator, gfx, ROCM, lock["tag"],
           data=probe, timeout=120)
    if gfx and docker("image", "inspect", "--format", '{{index .Config.Labels "org.ai-stand.rocm.gfx"}}',
                      image).stdout.decode().strip() != gfx:
        raise MaintenanceError("AMD runtime architecture label mismatch")
    docker("run", "-i", "--rm", "--user", "10000:20000", "--network", "none", "--read-only", "--cap-drop",
           "ALL", "--entrypoint", "python3", image, "-", data=probe, timeout=120)
    if "@" in pin and image_id(pin) != image_id(image):
        raise MaintenanceError("llama.cpp image differs from its inventory digest")
    return pin


def build_openclaw_verifier(values: dict[str, str]) -> list[str]:
    base_id = image_id(values["OPENCLAW_IMAGE"])
    base = "ai-stand-embedding-verifier-base:" + base_id.removeprefix("sha256:")
    add_image_tag(base_id, base)
    if image_id(base) != base_id:
        raise MaintenanceError("embedding verifier base tag mismatch")
    options = ["--build-arg", f"OPENCLAW_BASE={base}", "--label", f"ai-stand.embedding.base-image={base_id}"]
    sources = {"verifier": "lancedb-verify.mjs", "package": "package.json", "lock": "package-lock.json",
               "worker": "lancedb-migrate.mjs", "dockerfile": "Dockerfile.verifier"}
    hashes = {label: hashlib.sha256((VERIFIER_DIR / filename).read_bytes()).hexdigest()
              for label, filename in sources.items()}
    for label, digest in sorted(hashes.items()):
        options.extend(["--label", f"ai-stand.embedding.{label}-sha256={digest}"])
    # Publication's verifier_pin.py looks up this content-derived tag before
    # activating the verifier on the owner node. Building it never writes state.
    recipe = json.dumps({"base": base_id, "source": hashes}, sort_keys=True, separators=(",", ":")).encode()
    pinned = "ai-stand-openclaw-embedding-verifier:" + hashlib.sha256(recipe).hexdigest()[:32]
    image = values.get("OPENCLAW_EMBEDDING_VERIFIER_IMAGE", pinned)
    build(image, VERIFIER_DIR / "Dockerfile.verifier", context=VERIFIER_DIR, base=None, options=tuple(options))
    if image_id(base) != base_id:
        raise MaintenanceError("embedding verifier base changed while building")
    if pinned != image:
        add_image_tag(image_id(image), pinned)
    return list(dict.fromkeys((image, pinned)))


def build_reconciles(profile: dict, base: str) -> list[str]:
    builds: dict[str, Path] = {}
    shared_mcp = {"agentgateway", "mcp", *(f"{kind}-mcp" for kind in MCP_KINDS)}
    for reconcile in profile["reconciles"]:
        component = reconcile.removesuffix("-reconcile")
        recipe_dir = "_shared/mcp" if component in shared_mcp else component
        recipe = ROOT / "reconciles" / recipe_dir / "Dockerfile"
        image = profile["reconcileImages"][reconcile]
        if builds.setdefault(image, recipe) != recipe:
            raise MaintenanceError("reconcile recipes share one image reference")
    for image, recipe in builds.items():
        build(image, recipe, base=base)
    return list(builds)


def build_shared(profile: dict, version: str, codename: str) -> list[str]:
    values = profile["composeEnvironment"]
    selected = set(profile["components"])
    base = values.get("AI_STAND_BASE_IMAGE", BASE)
    diagnostic = values.get("AI_STAND_DIAGNOSTIC_IMAGE", DIAGNOSTIC)
    build(base, ROOT / "docker/base/Dockerfile", base=None, options=("--pull",))
    build(diagnostic, ROOT / "docker/diagnostic/Dockerfile", base=base)
    images = [base, diagnostic]
    if "nginx" in selected:
        nginx_base = values.get("NGINX_BASE_IMAGE", NGINX_BASE)
        options = ("--pull", "--build-arg", f"UBUNTU_CODENAME={codename}")
        if "NGINX_VERSION" in values:
            options += ("--build-arg", f"NGINX_VERSION={values['NGINX_VERSION']}")
        build(nginx_base, ROOT / "components/nginx/docker/Dockerfile", base=f"ubuntu:{version}", options=options)
        nginx = values["NGINX_SWARM_IMAGE"]
        build(nginx, ROOT / "components/nginx/docker/runtime.Dockerfile", base=nginx_base)
        images.extend((nginx_base, nginx))
    images.extend(build_reconciles(profile, base))
    if "authentik" in selected:
        recipe = ROOT / "components/authentik/docker/Dockerfile"
        authentik = values["AUTHENTIK_IMAGE"]
        configurator = values["AUTHENTIK_CONFIGURATOR_IMAGE"]
        build(authentik, recipe, base=base, target="authentik",
              options=("--build-arg", f"AUTHENTIK_VERSION={values['AUTHENTIK_VERSION']}"))
        build(configurator, recipe, base=base, target="authentik-configurator")
        images.extend((authentik, configurator))
    if "agentgateway" in selected:
        authorizer = values["MODEL_ACCESS_AUTHORIZER_IMAGE"]
        build(authorizer, ROOT / "components/agentgateway/model-access-authorizer/Dockerfile", base=base)
        images.append(authorizer)
    if "openclaw" in selected:
        openclaw = values["OPENCLAW_IMAGE"]
        build(openclaw, ROOT / "components/openclaw/docker/Dockerfile", base=base, target="openclaw",
              options=("--build-arg", f"OPENCLAW_VERSION={values['OPENCLAW_VERSION']}"))
        images.append(openclaw)
        images.extend(build_openclaw_verifier(values))
        ssh_sandbox = values["OPENCLAW_SSH_SANDBOX_IMAGE"]
        docker_sandbox = values.get("OPENCLAW_DOCKER_SANDBOX_IMAGE", DOCKER_SANDBOX)
        build(ssh_sandbox, ROOT / "components/openclaw/ssh-sandbox/Dockerfile", base=base)
        build(docker_sandbox, ROOT / "components/openclaw/docker-sandbox/Dockerfile",
              base=None, options=("--pull",))
        images.extend((ssh_sandbox, docker_sandbox))
    if "coder" in selected:
        coder = values["CODER_IMAGE"]
        context = ROOT / "components/coder/docker"
        coder_base = values.get("CODER_BASE_IMAGE", "ghcr.io/coder/coder:v" + values.get("CODER_VERSION", "2.38.0"))
        build(coder, context / "Dockerfile", context=context, base=None,
              options=("--pull", "--build-arg", f"CODER_BASE_IMAGE={coder_base}"))
        images.append(coder)
    if "llama-cpp" in selected:
        context = ROOT / "reconciles/llama-cpp/model-catalog"
        quantizer = json.loads((context / "catalog.lock.json").read_bytes())["quantizer"]["image"]
        build(quantizer, context / "Dockerfile.quantizer", context=context, base=None, options=("--pull",))
        images.append(quantizer)
    if browser := values.get("AI_STAND_SSO_BROWSER_IMAGE"):
        context = ROOT / "checks"
        build(browser, context / "Dockerfile.playwright", context=context, base=None, options=("--pull",))
        images.append(browser)
    return images


def pull_upstream(profile: dict, node: str) -> list[str]:
    values = profile["composeEnvironment"]
    variables = {
        "authentik": ("AUTHENTIK_POSTGRES_IMAGE", "AUTHENTIK_REDIS_IMAGE"),
        "agentgateway": ("AGENTGATEWAY_IMAGE", "AGENTGATEWAY_POSTGRES_IMAGE"),
        "certbot": ("CERTBOT_IMAGE",),
        "coder": ("CODER_POSTGRES_IMAGE", "DOCKER_SOCKET_PROXY_IMAGE"),
        "gitea": ("GITEA_IMAGE", "GITEA_POSTGRES_IMAGE"),
        "openclaw": ("DOCKER_SOCKET_PROXY_IMAGE",),
        "openwebui": ("OPENWEBUI_IMAGE",),
        "portainer": ("PORTAINER_IMAGE", "PORTAINER_AGENT_IMAGE"),
    }
    images = list(dict.fromkeys(values[key] for component in profile["components"]
                                for key in variables.get(component, ())))
    for kind in MCP_KINDS:
        name = f"{kind}-mcp"
        if name not in profile["components"]:
            continue
        placement = profile["servicePlacement"][name][f"{kind}-readonly-mcp"]
        if node in placement["nodes"]:
            image = values[f"{kind.upper()}_READONLY_MCP_IMAGE"]
            if not re.fullmatch(r"[^/@\s]+/[^@\s]+@sha256:[0-9a-f]{64}", image):
                raise MaintenanceError(f"{name} requires a registry image pinned by digest")
            images.append(image)
    for image in images:
        pull(image)
    return images


def build_images(profile: dict, node: str, accelerator: str, phase: str) -> None:
    os_release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    version = os_release.get("VERSION_ID", "").strip('"')
    codename = os_release.get("VERSION_CODENAME", "").strip('"')
    if os_release.get("ID", "").strip('"') != "ubuntu" or version not in {"24.04", "26.04"} or not codename:
        raise MaintenanceError("image build requires supported Ubuntu")
    if (profile["storage"].get("uid", 10000), profile["storage"].get("gid", 20000)) != (10000, 20000):
        raise MaintenanceError("profile service identity must be 10000:20000")
    if node not in profile["nodes"]:
        raise MaintenanceError("image building host is absent from inventory")
    hostname = profile["nodes"][node]["hostname"]
    if socket.gethostname().lower() not in {hostname.lower(), hostname.split(".", 1)[0].lower()}:
        raise MaintenanceError("build host differs from the selected profile node")
    images: list[str] = []
    if phase in ("all", "shared"):
        if node != profile["imageBuilder"]:
            raise MaintenanceError("shared image builds require the inventory image builder")
        images.extend(build_shared(profile, version, codename))
    if phase in ("all", "runtime") and "llama-cpp" in profile["components"]:
        values = profile["composeEnvironment"]
        image_id(values.get("AI_STAND_BASE_IMAGE", BASE))
        temp = Path(profile.get("deployment", {}).get("tempRoot") or ROOT / ".tmp")
        slots = [slot for slot in profile["inference"]["runtimeSlots"].values() if slot["node"] == node]
        if phase == "runtime" and not slots:
            raise MaintenanceError("inventory has no local llama.cpp runtime slot")
        configured = profile["nodes"][node].get("gpu", {}).get("accelerator", profile["inference"]["accelerator"])
        if slots and accelerator != "auto" and configured not in {"auto", accelerator}:
            raise MaintenanceError("selected accelerator differs from the inventory host configuration")
        for slot in {entry["image"]: entry for entry in slots}.values():
            images.append(build_llama(values, slot, select_accelerator(configured if accelerator == "auto" else accelerator), temp))
    if phase in ("all", "upstream"):
        images.extend(pull_upstream(profile, node))
    for image in dict.fromkeys(images):
        print(f"IMAGE {image} {image_id(image)}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("images",))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    parser.add_argument("--accelerator", choices=("auto", "cpu", "amd", "nvidia"), default="auto")
    parser.add_argument("--phase", choices=("all", "shared", "runtime", "upstream"), default="all",
                        help="build shared images, build the node's GPU runtime, or pull upstream images")
    args = parser.parse_args()
    try:
        profile = load_profile(ROOT, args.installation)
        with installation_lock():
            build_images(profile, args.node_name, args.accelerator, args.phase)
    except (DeployError, MaintenanceError) as error:
        print(f"[ai-stand-images] {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f"[ai-stand-images] failed: {type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
