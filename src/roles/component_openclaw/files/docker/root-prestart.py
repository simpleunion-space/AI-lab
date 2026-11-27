#!/usr/bin/env python3
"""Prepare only the image-managed OpenClaw npm generations before dropping root."""
from contextlib import suppress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


HOST = Path("/usr/local/lib/node_modules/openclaw")
VERSION = "2026.11.10"
MEMORY = "@openclaw/memory-lancedb"
STEMS = {"@openclaw/codex": "openclaw-codex-8902d781d4",
         "@openclaw/acpx": "openclaw-acpx-052d680d6d",
         MEMORY: "openclaw-memory-lancedb-6a4d78c41e"}
ENABLED = {"1", "true", "TRUE", "yes", "YES", "on", "ON"}


def run(*args):
    subprocess.run(args, check=True)


def version(path):
    try:
        data = json.loads(path.read_bytes())
        value = data.get("version")
        return value if isinstance(value, str) else ""
    except (OSError, ValueError, AttributeError):
        return ""


def regular_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Refusing unexpected managed file")
    return info


def private_directory(path, uid, gid, owners, mode, *, exact_mode=False):
    try:
        path.mkdir(mode=mode)
    except FileExistsError:
        existed = True
    else:
        existed = False
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if existed and (info.st_uid not in owners or
                        exact_mode and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, mode)):
            raise ValueError("Refusing unexpected managed directory ownership or mode")
        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, mode)
    finally:
        os.close(descriptor)


class ManagedPlugins:
    def __init__(self, state, uid, gid):
        self.state = state
        self.projects = state / "npm" / "projects"
        self.uid = uid
        self.gid = gid

    def prepare(self):
        if not self.state.exists() and not self.state.is_symlink():
            private_directory(self.state, self.uid, self.gid, {self.uid}, 0o700)
        info = self.state.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid:
            raise ValueError("Refusing unexpected runtime state root ownership or type")
        for path in (self.projects.parent, self.projects):
            private_directory(path, self.uid, self.gid, {0, self.uid}, 0o700)

    def project_manifests(self, package):
        scope, name = package.split("/")
        for project in self.projects.iterdir():
            if project.name.startswith(".openclaw-install-stage-") or not self.plain_directory(project):
                continue
            modules = project / "node_modules"
            package_root = modules / scope
            if any(not self.plain_directory(path) for path in (modules, package_root, package_root / name)):
                continue
            manifest = package_root / name / "package.json"
            with suppress(FileNotFoundError):
                info = manifest.lstat()
                if stat.S_ISREG(info.st_mode):
                    yield info.st_mtime_ns, project, manifest

    @staticmethod
    def plain_directory(path):
        return not path.is_symlink() and path.is_dir()

    def latest(self, package):
        return max(self.project_manifests(package), default=(0, None, None))

    def validate(self, project, package):
        expression = re.escape(STEMS[package]) + r"(?:__openclaw-generation__g-[0-9a-f]{16})?"
        if (project.parent != self.projects or not re.fullmatch(expression, project.name)
                or not self.plain_directory(project)):
            raise ValueError("Refusing unexpected managed package generation")

    def set_retention(self, package, *, immutable):
        owner = (0, 0) if immutable else (self.uid, self.gid)
        mode, file_mode = (0o755, 0o644) if immutable else (0o700, 0o600)
        for _, project, _ in self.project_manifests(package):
            self.validate(project, package)
            retention = project / ".openclaw-retained-npm-installs"
            if immutable and not retention.exists() and not retention.is_symlink():
                continue
            private_directory(retention, *owner, {0, self.uid}, mode)
            for marker in retention.iterdir():
                if marker.suffix != ".json":
                    raise ValueError("Refusing unexpected retention metadata")
                descriptor = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                try:
                    info = os.fstat(descriptor)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("Refusing linked retention metadata")
                    os.fchown(descriptor, *owner)
                    os.fchmod(descriptor, file_mode)
                finally:
                    os.close(descriptor)

    def restore_ownership(self):
        try:
            for package in STEMS:
                self.set_retention(package, immutable=True)
        finally:
            for name in ("openclaw.json", "openclaw.json.bak"):
                path = self.state / name
                with suppress(FileNotFoundError):
                    regular_file(path)
                    os.chown(path, self.uid, self.gid, follow_symlinks=False)

    def protect(self, project, package):
        self.validate(project, package)
        run("chown", "-R", "--no-dereference", "root:root", str(project))
        # GNU chmod's recursive traversal is physical and skips links.
        run("chmod", "-R", "u=rwX,go=rX", str(project))

    def adopt_memory(self):
        for project in self.projects.glob("openclaw-memory-lancedb-*"):
            if project.is_dir():
                self.protect(project, MEMORY)

    def ensure(self, package):
        _, project, manifest = self.latest(package)
        if project is not None:
            self.validate(project, package)
        if project is None or version(manifest) != VERSION or project.stat().st_uid != 0:
            print(f"[openclaw] Installing immutable {package}@{VERSION}", flush=True)
            self.set_retention(package, immutable=False)
            run("gosu", f"{self.uid}:{self.gid}", "openclaw", "plugins", "install",
                "--force", "--accept-capabilities", f"npm:{package}@{VERSION}")
            _, project, manifest = self.latest(package)
            if project is None or version(manifest) != VERSION:
                raise ValueError("Managed OpenClaw plugin installation could not be verified")
        self.protect(project, package)

    def ensure_peer(self, package, *, optional=False):
        _, project, _ = self.latest(package)
        if project is None and optional:
            return
        if project is None or not HOST.is_dir():
            raise ValueError("Managed plugin manifest or selected OpenClaw host is missing")
        self.validate(project, package)
        peer = project / "node_modules" / "openclaw"
        if peer.exists() and not peer.is_symlink():
            raise ValueError("Refusing non-link OpenClaw peer dependency")
        if peer.is_symlink() and peer.readlink() == HOST and peer.exists():
            return
        peer.unlink(missing_ok=True)
        peer.symlink_to(HOST, target_is_directory=True)
        with suppress(OSError):
            os.chown(peer, 0, 0, follow_symlinks=False)
        if not peer.exists():
            raise ValueError("Failed to establish OpenClaw peer link")


def main():
    if version(HOST / "package.json") != VERSION or os.environ.get("OPENCLAW_LANCEDB_PLUGIN_VERSION") != VERSION:
        raise ValueError("Managed host/plugin version contract mismatch")
    tenant = bool(os.environ.get("OPENCLAW_TENANT_ID"))
    agent = "@openclaw/acpx" if tenant else "@openclaw/codex"
    if os.environ.get("OPENCLAW_ACPX_PLUGIN_VERSION" if tenant else "OPENCLAW_CODEX_PLUGIN_VERSION") != VERSION:
        raise ValueError("Managed agent plugin version contract mismatch")
    uid, gid = (int(os.environ[name]) for name in ("IM_UID", "IM_GID"))
    if not uid or not gid or os.geteuid() != 0:
        raise ValueError("OpenClaw prestart requires root and non-root runtime IDs")
    plugins = ManagedPlugins(Path(os.environ["OPENCLAW_STATE_DIR"]), uid, gid)
    if token := os.environ.get("AGENTGATEWAY_TOKEN_FILE"):
        os.environ["AGENTGATEWAY_TOKEN"] = Path(token).read_text(encoding="utf-8").rstrip("\n")
    cache = Path("/tmp/openclaw-managed-npm-cache")
    private_directory(cache, uid, gid, {uid}, 0o700, exact_mode=True)
    os.environ["npm_config_cache"] = str(cache)
    plugins.prepare()
    if tenant:
        run("node", "/opt/openclaw/archive-disabled-agents.mjs")

    try:
        # An existing memory slot can be active before the embedding profile
        # reaches this service. Adopt only the known memory generations.
        plugins.adopt_memory()
        plugins.ensure_peer(MEMORY, optional=True)
        plugins.ensure(agent)
        plugins.ensure_peer(agent)
        if os.environ.get("OPENCLAW_LANCEDB_ENABLED", "0") in ENABLED or plugins.latest(MEMORY)[1] is not None:
            plugins.ensure(MEMORY)
            plugins.ensure_peer(MEMORY)
    finally:
        plugins.restore_ownership()


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        print("[openclaw]", error, file=sys.stderr)
        sys.exit(1)
    except (OSError, KeyError, subprocess.SubprocessError):
        print("[openclaw] managed plugin preparation failed", file=sys.stderr)
        sys.exit(1)
