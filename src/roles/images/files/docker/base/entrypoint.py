#!/usr/bin/env python3
"""Normalize writable state and hand the service to the unprivileged ai user."""
from contextlib import suppress
import grp
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile


def log(message):
    print("[bootstrap]", message, file=sys.stderr, flush=True)


def identifier(value, setting):
    if not re.fullmatch(r"[0-9]+", value) or not 0 < int(value) < 2**32 - 1:
        raise ValueError(f"{setting} must be a positive Linux user or group ID")
    return int(value)


def command(*args):
    subprocess.run(args, check=True)


def prepare_account(uid, gid):
    current = pwd.getpwnam("ai")
    if current.pw_gid != gid:
        log(f"Changing ai group id to {gid}")
        command("groupmod", "--non-unique", "--gid", str(gid), "ai")
    if current.pw_uid != uid:
        log(f"Changing ai user id to {uid}")
        command("usermod", "--non-unique", "--uid", str(uid), "ai")
    command("usermod", "--gid", str(gid), "ai")
    command("usermod", "--groups", "", "ai")

    supplemental = os.environ.get("AI_SUPPLEMENTAL_GIDS")
    if not supplemental:
        return
    for value in supplemental.split(":"):
        device_gid = identifier(value, "AI_SUPPLEMENTAL_GIDS")
        if device_gid == gid:
            continue
        try:
            device_group = grp.getgrgid(device_gid).gr_name
        except KeyError:
            device_group = f"ai-device-{device_gid}"
            command("groupadd", "--non-unique", "--gid", str(device_gid), device_group)
        command("usermod", "--append", "--groups", device_group, "ai")


def prepare_timezone(timezone):
    root = Path("/usr/share/zoneinfo")
    zone = root / timezone
    if (Path(timezone).is_absolute() or ".." in Path(timezone).parts
            or not zone.is_file() or not zone.resolve().is_relative_to(root)):
        raise ValueError("Unknown timezone")
    command("ln", "-snf", str(zone), "/etc/localtime")
    Path("/etc/timezone").write_text(timezone + "\n", encoding="utf-8")


def marked_owner(marker, uid, gid):
    with suppress(FileNotFoundError):
        descriptor = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Writable-path ownership marker is unsafe")
            return ((info.st_uid, info.st_gid) == (uid, gid)
                    and stream.read(32) == f"{uid}:{gid}\n".encode())
    return False


def prepare_writable_path(path, uid, gid):
    path.mkdir(parents=True, exist_ok=True)
    marker = path / ".ai-container-owner"
    if marked_owner(marker, uid, gid):
        return
    owner = f"{uid}:{gid}"
    log(f"Applying ownership {owner} to {path}")
    command("chown", "-R", owner, str(path))
    descriptor, temporary = tempfile.mkstemp(prefix=".ai-container-owner-", dir=path)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write((owner + "\n").encode())
            os.fchown(stream.fileno(), uid, gid)
        os.replace(temporary, marker)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temporary)


def main():
    uid = identifier(os.environ.get("IM_UID") or "1000", "IM_UID")
    gid = identifier(os.environ.get("IM_GID") or "1000", "IM_GID")
    timezone = os.environ.get("IM_TZ") or "UTC"
    prepare_timezone(timezone)
    prepare_account(uid, gid)
    paths = ("/home/ai", *os.environ.get("AI_WRITABLE_PATHS", "").split(":"))
    for name in filter(None, paths):
        prepare_writable_path(Path(name), uid, gid)

    hook = os.environ.get("AI_ROOT_PRESTART")
    if hook:
        path = Path(hook)
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError("AI_ROOT_PRESTART must be an absolute executable path")
        command(hook)
    service = sys.argv[1:] or ["/bin/bash"]
    os.execvp("gosu", ["gosu", "ai", "/usr/bin/tini", "--", *service])


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        log(str(error))
        sys.exit(1)
    except (OSError, KeyError, subprocess.SubprocessError):
        log("Container bootstrap failed")
        sys.exit(1)
