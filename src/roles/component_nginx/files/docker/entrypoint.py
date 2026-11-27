#!/usr/bin/env python3
"""Run Nginx, activate verified route maps and confirm the served certificate."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile
import time


ROUTE = Path("/etc/nginx/tenant-routes/tenant-routes.map")
SERVED = Path("/run/nginx-state/served-fingerprint")
LEASE = re.compile(rb"# ai-stand-route-lease-until: ([0-9]{1,12})")
GATEWAY_HEADER = b"map $authentik_uid $openclaw_tenant_gateway {"
STATUS_HEADER = b"map $authentik_uid $openclaw_tenant_status {"
GATEWAY_DEFAULT = b'    default "127.0.0.1:18081";'
UID = rb"[0-9a-fA-F]{64}"
GATEWAY = re.compile(rb'    "(' + UID + rb')" "(gateway-[0-9a-f]{24}:18789|127\.0\.0\.1:18083)";')
STATUS = re.compile(rb'    "(' + UID + rb')" (200|503);')
SAFE_HOST = re.compile(r"[A-Za-z0-9.-]+")


def log(message: str) -> None:
    print(f"[ai-stand-nginx] {message}", file=sys.stderr, flush=True)


@contextmanager
def route_lock():
    fd = os.open(ROUTE.with_suffix(".map.lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("route lock metadata is invalid")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def atomic_file(path: Path, content: bytes) -> None:
    with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def safe_read_map() -> bytes:
    fd = os.open(ROUTE, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 65_536:
            raise ValueError("route map metadata is invalid")
        return handle.read(65_537)


def parse_map(content: bytes) -> tuple[int, set[bytes]]:
    if not content or len(content) > 65_536 or b"\r" in content or b"\0" in content:
        raise ValueError("route map size or encoding is invalid")
    lines = content.splitlines()
    if len(lines) < 7:
        raise ValueError("route map is incomplete")
    lease = LEASE.fullmatch(lines[0])
    if lease is None or lines[1] != GATEWAY_HEADER or lines[2] not in (b'    default "";', GATEWAY_DEFAULT):
        raise ValueError("invalid lease or route header")
    end = lines.index(b"}", 3)
    gateway = parse_entries(lines[3:end], GATEWAY)
    status_start = end + 1
    if lines[status_start:status_start + 1] == [b""]:
        status_start += 1
    if lines[status_start:status_start + 2] != [STATUS_HEADER, b"    default 403;"] or lines[-1] != b"}":
        raise ValueError("invalid route status map")
    statuses = parse_entries(lines[status_start + 2:-1], STATUS)
    if statuses.keys() != gateway.keys():
        raise ValueError("route and status maps differ")
    for uid, code in statuses.items():
        if ((code == b"200" and not gateway[uid].startswith(b"gateway-"))
                or (code == b"503" and gateway[uid] != b"127.0.0.1:18083")):
            raise ValueError("a route has an inconsistent status")
    return int(lease.group(1)), set(statuses)


def parse_entries(lines: list[bytes], pattern: re.Pattern[bytes]) -> dict[bytes, bytes]:
    entries = {}
    for line in lines:
        match = pattern.fullmatch(line)
        if match is None or match[1].lower() in entries:
            raise ValueError("invalid or repeated route entry")
        entries[match[1].lower()] = match[2]
    return entries


def closed_map(users: set[bytes]) -> bytes:
    lines = [b"# ai-stand-route-lease-until: 0", GATEWAY_HEADER, GATEWAY_DEFAULT]
    lines.extend(b'    "' + uid + b'" "127.0.0.1:18083";' for uid in sorted(users))
    lines.extend([b"}", STATUS_HEADER, b"    default 403;"])
    lines.extend(b'    "' + uid + b'" 503;' for uid in sorted(users))
    return b"\n".join([*lines, b"}", b""])


def route_hash(content: bytes) -> bytes:
    return hashlib.sha256(content.partition(b"\n")[2]).digest()


def pull_routes(url: str) -> None:
    if not url:
        return
    request = subprocess.run(["curl", "--fail", "--silent", "--max-time", "3", "--max-filesize", "65536", url],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False)
    if request.returncode:
        return
    candidate = request.stdout
    try:
        parse_map(candidate)
    except ValueError:
        log("ignored invalid route-table response")
        return
    with route_lock():
        previous = safe_read_map()
        if candidate == previous:
            return
        atomic_file(ROUTE, candidate)
        try:
            nginx("-t")
        except (OSError, subprocess.SubprocessError):
            atomic_file(ROUTE, previous)
            log("ignored route-table response that failed Nginx validation")


def expire_routes(forced_closed: bool) -> tuple[bool, bytes]:
    with route_lock():
        current = safe_read_map()
        lease, users = parse_map(current)
        if lease > time.time():
            return False, current
        closed = closed_map(users)
        if forced_closed and current == closed:
            return True, current
        atomic_file(ROUTE, closed)
    log("route lease expired; known users receive 503 and unknown users remain denied")
    return True, closed


def nginx(*args: str) -> None:
    subprocess.run(("nginx", *args), check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=15)


def start_nginx() -> subprocess.Popen:
    nginx("-t")
    process = subprocess.Popen(["nginx", "-g", "daemon off;"])
    time.sleep(1)
    if process.poll() is not None:
        raise ValueError("Nginx failed to start")
    return process


def stop_nginx(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    try:
        nginx("-s", "stop")
    except (OSError, subprocess.SubprocessError):
        process.terminate()
    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def disk_fingerprint(chain: Path) -> str | None:
    try:
        pem = chain.read_text(encoding="ascii")
        cert = re.search(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", pem)
        if cert is not None:
            return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert[0])).hexdigest().upper()
    except (OSError, UnicodeError, ValueError):
        pass
    return None


def served_fingerprint(hostname: str) -> str | None:
    # Loopback probe. Match the leaf to the disk fingerprint independently.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", 443), timeout=8) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest().upper()
    except (OSError, ValueError):
        return None


def main() -> int:
    data = Path(os.environ.get("CERTBOT_DATA", ""))
    domain = os.environ.get("CERT_DOMAIN", "")
    probe = os.environ.get("NGINX_CERT_PROBE_HOST", "")
    if not data.is_absolute() or ".." in data.parts or not SAFE_HOST.fullmatch(domain) or not SAFE_HOST.fullmatch(probe):
        raise ValueError("invalid Nginx TLS configuration")
    lineage = data / "live" / domain
    chain = lineage / "fullchain.pem"
    if not chain.is_file() or not os.access(lineage / "privkey.pem", os.R_OK):
        raise ValueError("TLS certificate lineage is unavailable")
    if not all(path.is_dir() and os.access(path, os.W_OK) for path in (ROUTE.parent, SERVED.parent)):
        raise ValueError("Nginx route or state directory is unavailable")

    with route_lock():
        if not ROUTE.exists() and not ROUTE.is_symlink():
            atomic_file(ROUTE, closed_map(set()))
    forced_closed, active = expire_routes(False)
    current_hash = route_hash(active)
    certificate = None
    process = start_nginx()
    try:
        while process.poll() is None:
            try:
                pull_routes(os.environ.get("OPENCLAW_ROUTE_URL", ""))
            except subprocess.TimeoutExpired:
                log("route-table request timed out")
            forced_closed, active = expire_routes(forced_closed)
            digest = route_hash(active)
            if digest != current_hash:
                # Close previously authorized WebSockets on route revocation.
                stop_nginx(process)
                process = start_nginx()
                current_hash = digest
                log("verified route table changed; restarted Nginx to close stale connections")
            wanted = disk_fingerprint(chain)
            if wanted is not None and wanted != certificate:
                if certificate is not None:
                    nginx("-s", "reload")
                for _ in range(10):
                    if served_fingerprint(probe) == wanted:
                        atomic_file(SERVED, (wanted + "\n").encode("ascii"))
                        certificate = wanted
                        log("confirmed active TLS certificate fingerprint")
                        break
                    time.sleep(2)
                else:
                    raise ValueError("Nginx did not begin serving the current TLS certificate")
            time.sleep(5)
        return process.wait()
    finally:
        stop_nginx(process)


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        log(f"ERROR: {error if isinstance(error, ValueError) else type(error).__name__}")
        raise SystemExit(1) from None
