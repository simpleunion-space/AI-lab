"""Serialize Open WebUI Swarm service environment updates across reconcile jobs."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat


LOCK_PATH = Path("/run/lock/ai-stand-openwebui-service-env.lock")


@contextmanager
def service_environment_lock():
    if os.geteuid() != 0:
        raise RuntimeError("openwebui_service_lock_unavailable")
    descriptor = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise RuntimeError("openwebui_service_lock_unavailable")
        with os.fdopen(descriptor, "r+") as lock:
            descriptor = -1
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield
    finally:
        if descriptor >= 0:
            os.close(descriptor)
