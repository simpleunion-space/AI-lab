"""Assemble the immutable Swarm release from Ansible-owned source files."""

from __future__ import annotations

import argparse
from copy import deepcopy
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile

import yaml


PRIVATE_DIRECTORIES = {".git", ".tmp", ".cache", "__pycache__", "node_modules"}
PRIVATE_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".pyc", ".bak", ".log", ".tmp"}
OWNER_NAME = re.compile(r"[a-z][a-z0-9_]*")


class ComposeLoader(yaml.SafeLoader):
    """Recognize the YAML 1.2 octal file modes accepted by Docker Compose."""


ComposeLoader.add_implicit_resolver("!compose-octal", re.compile(r"^0o[0-7]+$"), ["0"])
ComposeLoader.add_constructor("!compose-octal", lambda loader, node: int(loader.construct_scalar(node), 8))


def regular_file(path: Path) -> bool:
    return stat.S_ISREG(path.lstat().st_mode)


def copy_tree(source: Path, destination: Path, *, exclude: set[str] | None = None) -> None:
    if source.is_symlink() or not source.is_dir():
        raise ValueError(f"invalid release source directory: {source.name}")
    destination.mkdir(parents=True, exist_ok=True)
    for path in sorted(source.iterdir()):
        if exclude and path.name in exclude:
            continue
        if (path.name in PRIVATE_DIRECTORIES or path.name == ".env" or path.name.startswith(".env.")
                or path.suffix.lower() in PRIVATE_SUFFIXES or path.name == ".gitkeep"):
            continue
        target = destination / path.name
        if path.is_symlink():
            raise ValueError(f"symlink in release source: {path.name}")
        if path.is_dir():
            copy_tree(path, target)
        elif regular_file(path) and not target.exists():
            shutil.copyfile(path, target)
        else:
            raise ValueError(f"invalid or duplicated release asset: {target.name}")


def load_object(path: Path) -> dict:
    result = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(result, dict):
        raise ValueError(f"expected a JSON object in {path.name}")
    return result


def write_object(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def llama_reconcile_services(templates: dict, placement: dict, owner_node: str) -> dict:
    services = {}
    for name, settings in placement.items():
        nodes = settings.get("nodes", [])
        if len(nodes) != 1:
            raise ValueError(f"llama.cpp reconcile must select one local runtime node: {name}")
        template = "model-owner" if nodes[0] == owner_node else "model-observer"
        service = deepcopy(templates[template])
        service["networks"]["ai-core"]["aliases"] = [name]
        services[name] = service
    if sum(service["environment"]["AI_STAND_MODEL_ROLE"] == "owner" for service in services.values()) != 1:
        raise ValueError("inventory must designate one llama.cpp reconcile owner")
    return services


def apply_placement(path: Path, owner: str, deployment: dict) -> None:
    compose = yaml.load(path.read_text(encoding="utf-8"), Loader=ComposeLoader)
    if not isinstance(compose, dict) or not isinstance(compose.get("services"), dict):
        raise ValueError(f"invalid Compose services for {owner}")
    placement_map = deployment["servicePlacement"]
    placement = placement_map[owner]
    if owner == "llama-cpp-reconcile":
        compose["services"] = llama_reconcile_services(compose["services"], placement, deployment["owners"]["llama-cpp"])
    if not isinstance(placement, dict) or set(placement) != set(compose["services"]):
        raise ValueError(f"inventory placement must cover all services of {owner}")
    for name, service in compose["services"].items():
        settings = placement[name]
        if not isinstance(settings, dict):
            raise ValueError(f"invalid service placement for {owner}/{name}")
        mode = settings.get("mode")
        constraints = settings.get("constraints")
        replicas = settings.get("replicas")
        if (mode not in {"global", "replicated"} or not isinstance(constraints, list)
                or any(not isinstance(item, str) or not item.strip() for item in constraints)
                or (mode == "replicated" and (type(replicas) is not int or replicas < 0))
                or (mode == "global" and replicas is not None)):
            raise ValueError(f"invalid service placement for {owner}/{name}")
        deploy_settings = service.setdefault("deploy", {})
        deploy_settings["mode"] = mode
        deploy_settings.setdefault("placement", {})["constraints"] = constraints
        if mode == "replicated":
            deploy_settings["replicas"] = replicas
        else:
            deploy_settings.pop("replicas", None)
        if owner in {"llama-cpp-reconcile", "openclaw-reconcile"}:
            nodes = settings.get("nodes", [])
            if len(nodes) != 1:
                raise ValueError(f"reconcile must select one local runtime node: {name}")
            service["environment"]["AI_STAND_NODE"] = nodes[0]
        elif owner == "llama-cpp":
            runtime_slots = deployment["inference"]["runtimeSlots"]
            matches = [slot for slot in runtime_slots.values() if slot["service"] == name]
            if len(matches) != 1:
                raise ValueError(f"llama.cpp service has no unique runtime slot: {name}")
            slot = matches[0]
            service["environment"]["LLAMACPP_GFX"] = slot["architecture"]
            service["image"] = slot["image"]
        elif owner == "certbot-reconcile":
            receivers = placement_map["certbot"]["cert-receiver"]
            count = len(receivers["nodes"]) if receivers["mode"] == "global" else receivers["replicas"]
            service["environment"]["CERTBOT_PEER_COUNT"] = str(count)
    # JSON is valid Compose YAML and keeps values such as bool, int and mode
    # explicit when the result is read again by the Docker YAML parser.
    write_object(path, compose)


def materialize(repository: Path, target: Path, deployment: dict, ownership: dict) -> None:
    source = repository / "src"
    roles = source / "roles"
    target.mkdir(parents=True, exist_ok=False)
    copy_tree(source / "checks", target / "checks")
    copy_tree(source / "runtime", target / "runtime", exclude={"shared"})
    copy_tree(source / "runtime" / "shared", target)
    copy_tree(roles / "release" / "files", target, exclude={Path(__file__).name, "install_release.py"})
    for role in ("images", "backup", "checks", "maintenance", "host_prepare"):
        copy_tree(roles / role / "files", target)

    placement = deployment.get("servicePlacement")
    enabled = set(deployment["components"]) | set(deployment["reconciles"])
    if not isinstance(placement, dict) or set(placement) != enabled:
        raise ValueError("inventory placement must match the enabled components and reconciles")
    found = set()
    for kind in ("component", "reconcile"):
        for role in sorted(roles.glob(f"{kind}_*")):
            source_name = role.name.removeprefix(f"{kind}_")
            if not OWNER_NAME.fullmatch(source_name):
                raise ValueError(f"invalid Compose role: {role.name}")
            name = source_name.replace("_", "-")
            owner = name if kind == "component" else f"{name}-reconcile"
            assets = role / "files"
            destination = target / f"{kind}s" / name
            copy_tree(assets, destination, exclude={"_runtime"})
            if (assets / "_runtime").exists():
                copy_tree(assets / "_runtime", target)
            compose = destination / "compose.yaml"
            if not compose.is_file():
                raise ValueError(f"missing Compose for {owner}")
            if owner in enabled:
                apply_placement(compose, owner, deployment)
                found.add(owner)
    if found != enabled:
        raise ValueError(f"missing Compose roles: {', '.join(sorted(enabled - found))}")
    write_object(target / "deployment.json", deployment)
    write_object(target / "ownership.json", ownership)


def write_manifest(directory: Path) -> None:
    with (directory / "SHA256SUMS").open("x", encoding="utf-8", newline="\n") as manifest:
        for path in sorted((directory / "ai-stand").rglob("*")):
            if path.is_file():
                with path.open("rb") as source:
                    digest = hashlib.file_digest(source, "sha256").hexdigest()
                manifest.write(f"{digest}  {path.relative_to(directory).as_posix()}\n")


def archive_metadata(member: tarfile.TarInfo) -> tarfile.TarInfo:
    member.mtime = 0
    member.uid = member.gid = 0
    member.uname = member.gname = "root"
    member.mode = 0o755 if member.isdir() else 0o644
    return member


def write_archive(output: Path, directory: Path) -> None:
    with output.open("xb") as destination:
        with gzip.GzipFile(filename="", mode="wb", fileobj=destination, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                archive.add(directory / "ai-stand", arcname="ai-stand", filter=archive_metadata)
                archive.add(directory / "SHA256SUMS", arcname="SHA256SUMS", filter=archive_metadata)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--deployment", type=Path, required=True)
    parser.add_argument("--ownership", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args(argv)
    output = args.output.resolve()
    try:
        if output.exists() and (not output.is_dir() or any(output.iterdir())):
            raise ValueError("release output must be absent or empty")
        if args.archive and args.archive.resolve().is_relative_to(output):
            raise ValueError("archive must be outside the release output")
        deployment = load_object(args.deployment)
        ownership = load_object(args.ownership)
        if ownership.get("installation") != deployment.get("installation"):
            raise ValueError("deployment and ownership identify different inventories")
        materialize(args.repository, output / "ai-stand", deployment, ownership)
        write_manifest(output)
        if args.archive:
            write_archive(args.archive, output)
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
        print(f"release assembly failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
