"""Shared Linux and Docker operations for host maintenance entry points."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from runtime.swarm import read_profile


class MaintenanceError(RuntimeError):
    """A value-free deployment diagnostic."""


def load_profile(root: Path, installation: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", installation):
        raise MaintenanceError("invalid installation name")
    if os.geteuid() != 0:
        raise MaintenanceError("root is required for host maintenance")
    profile = read_profile(root / "deployment.json")
    if profile.get("installation") != installation:
        raise MaintenanceError("release configuration does not match the selected installation")
    return profile


def docker(*args: str, data: bytes | None = None, variables: dict[str, str] | None = None,
           timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["docker", *args], input=data,
                          env=dict(os.environ, **(variables or {})), check=check,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def local_service_container(service: str) -> str:
    running = docker("ps", "--filter", f"label=com.docker.swarm.service.name={service}",
                     "--filter", "status=running", "--format", "{{.ID}}").stdout.decode("ascii").splitlines()
    if len(running) != 1 or not re.fullmatch(r"[a-f0-9]{12,64}", running[0]):
        raise MaintenanceError(f"did not find one local running container for {service}")
    return running[0]


def service_environment(service: str) -> dict[str, str]:
    raw = docker("service", "inspect", "--format", "{{json .Spec.TaskTemplate.ContainerSpec.Env}}",
                 service).stdout
    return dict(entry.split("=", 1) for entry in (json.loads(raw) or []) if "=" in entry)


def wait_service(service: str, timeout: int = 1800) -> None:
    docker("service", "inspect", service)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = docker("service", "ls", "--filter", f"name={service}", "--format",
                      "{{.Name}} {{.Replicas}}").stdout.decode("ascii").splitlines()
        if f"{service} 1/1" in rows:
            return
        time.sleep(5)
    raise MaintenanceError(f"service {service} did not become ready")


@contextmanager
def installation_lock(wait: int = 0):
    path = Path(os.environ.get("AI_STAND_LOCK_FILE", "/run/lock/ai-stand-apply.lock"))
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022 or meta.st_nlink != 1:
            raise MaintenanceError("installation lock metadata is unsafe")
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise MaintenanceError("another ai-stand apply operation is already running") from None
                time.sleep(0.25)
        yield
    finally:
        os.close(fd)
