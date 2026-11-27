"""Validate and activate a transferred Certbot lineage on its peer."""
from __future__ import annotations

import fcntl
import io
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

from renew import fingerprint, openssl, wait_served

MAX_BYTES = 16 * 1024 * 1024


def extract(archive: tarfile.TarFile, destination: Path, domain: str, gid: int) -> None:
    seen: set[PurePosixPath] = set()
    links = []
    for part in ("live", "archive"):
        directory = destination / part / domain
        directory.mkdir(mode=0o750, parents=True)
    for member in archive:
        name = PurePosixPath(member.name)
        parts = name.parts
        if (name in seen or not parts or len(parts) > 3 or len(seen) >= 512
                or parts[0] not in {"archive", "live"} or (len(parts) > 1 and parts[1] != domain)):
            raise ValueError("invalid certificate archive member")
        seen.add(name)
        if len(parts) < 3:
            if not member.isdir():
                raise ValueError("expected a lineage directory")
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", parts[2]):
            raise ValueError("invalid certificate filename")
        output = destination.joinpath(*parts)
        if parts[0] == "live" and member.issym():
            prefix = f"../../archive/{domain}/"
            target = member.linkname.removeprefix(prefix)
            if not member.linkname.startswith(prefix) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", target):
                raise ValueError("certificate symbolic link leaves the lineage")
            links.append((output, member.linkname, destination / "archive" / domain / target))
        elif member.isfile() and member.size <= 1024 * 1024:
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("unreadable certificate file")
            with source, output.open("xb") as stream:
                shutil.copyfileobj(source, stream)
            os.chown(output, 0, gid)
            output.chmod(0o640)
        else:
            raise ValueError("unsupported certificate archive member")
    for output, target, expected in links:
        if not expected.is_file() or expected.is_symlink():
            raise ValueError("missing certificate symbolic link target")
        output.symlink_to(target)


def activate(env: dict[str, str], stream: bytes) -> None:
    domain = env["CERT_DOMAIN"]
    data = Path(env["CERTBOT_DATA"])
    if (os.geteuid() != 0 or not re.fullmatch(r"[A-Za-z0-9.-]+", domain)
            or not data.is_absolute() or data.resolve(strict=True) != data or len(stream) > MAX_BYTES):
        raise ValueError("invalid certificate receive context or size")
    gid = data.stat().st_gid
    fd = os.open(data / ".receive.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as lock, tempfile.TemporaryDirectory(prefix=".incoming.", dir=data) as temporary:
        fcntl.flock(lock, fcntl.LOCK_EX)
        root = Path(temporary)
        with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as archive:
            extract(archive, root, domain, gid)
        live = root / "live" / domain
        fullchain, key = live / "fullchain.pem", live / "privkey.pem"
        archive_root = root / "archive" / domain
        if not all(path.is_symlink() and path.resolve(strict=True).is_relative_to(archive_root)
                   for path in (fullchain, key)):
            raise ValueError("missing certificate lineage links")
        openssl("verify", "-purpose", "sslserver", "-verify_hostname", "check." + domain,
                "-untrusted", str(fullchain), str(fullchain))
        openssl("x509", "-in", str(fullchain), "-noout", "-checkend", "2592000")
        if openssl("x509", "-in", str(fullchain), "-noout", "-pubkey") != openssl("pkey", "-in", str(key), "-pubout"):
            raise ValueError("certificate and key do not match")
        digest = fingerprint(fullchain)
        for part in ("archive", "live"):
            destination = data / part
            destination.mkdir(mode=0o750, exist_ok=True)
            if destination.is_symlink() or destination.stat().st_uid != 0:
                raise ValueError("unsafe lineage destination")
            candidate = root / part / domain
            os.chown(candidate, 0, gid)
            candidate.chmod(0o750)
        moved = []
        try:
            for part in ("archive", "live"):
                target = data / part / domain
                candidate = root / part / domain
                backup = target.with_name(f".{domain}.before-{time.time_ns()}")
                if target.is_symlink() or (target.exists() and not target.is_dir()):
                    raise ValueError("unsafe existing certificate lineage")
                existed = target.exists()
                if existed:
                    target.rename(backup)
                moved.append((target, candidate, backup, existed))
                candidate.rename(target)
            wait_served(Path(env.get("CERTBOT_SERVED_FINGERPRINT_FILE", str(data / ".served-fingerprint"))), digest)
        except (OSError, ValueError):
            for target, candidate, backup, existed in reversed(moved):
                if target.exists():
                    target.rename(candidate)
                if existed:
                    backup.rename(target)
            raise
    print("certbot: peer serves the verified certificate", flush=True)


if __name__ == "__main__":
    try:
        activate(dict(os.environ), sys.stdin.buffer.read(MAX_BYTES + 1))
    except (KeyError, OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        print("certbot receive failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None
