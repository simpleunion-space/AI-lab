"""Run native Certbot renewal, then distribute the certificate Nginx serves."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import io
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tarfile
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


def openssl(*args: str) -> str:
    return subprocess.run(["openssl", *args], check=True, capture_output=True, text=True, timeout=30).stdout


def fingerprint(fullchain: Path) -> str:
    value = openssl("x509", "-in", str(fullchain), "-noout", "-fingerprint", "-sha256")
    digest = value.partition("=")[2].strip().replace(":", "").upper()
    if not re.fullmatch(r"[A-F0-9]{64}", digest):
        raise ValueError("invalid certificate fingerprint")
    return digest


def read_optional(path: Path) -> str:
    try:
        return path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return ""


def wait_served(path: Path, digest: str) -> None:
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if read_optional(path).replace(":", "").upper() == digest:
            return
        time.sleep(2)
    raise ValueError("local Nginx has not started serving the renewed certificate")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("certificate receiver redirected the request")


def distribute(url: str, token_file: Path, data: Path, domain: str) -> None:
    target = urlsplit(url)
    if (target.scheme not in {"http", "https"} or not target.hostname or target.username or target.password
            or target.query or target.fragment or target.path not in {"", "/"}):
        raise ValueError("invalid certificate receiver URL")
    token = token_file.read_text(encoding="ascii").strip()
    if not token or len(token) > 4096 or any(not 32 < ord(char) < 127 for char in token):
        raise ValueError("invalid certificate receiver token")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", dereference=False) as archive:
        for part in ("archive", "live"):
            lineage = part + "/" + domain
            archive.add(data / lineage, arcname=lineage)
    if stream.tell() > 16 * 1024 * 1024:
        raise ValueError("certificate transfer exceeds its size limit")
    request = Request(url.rstrip("/") + "/v1/certificate", data=stream.getvalue(), method="PUT",
                      headers={"Content-Type": "application/x-tar", "Authorization": "Bearer " + token})
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=180) as response:
        if response.status not in {200, 204}:
            raise ValueError("certificate receiver rejected the transfer")


def peer_urls(env: dict[str, str]) -> list[str]:
    url = env.get("CERTBOT_PEER_URL", "")
    count = int(env.get("CERTBOT_PEER_COUNT", "1" if url else "0"))
    if count == 0:
        return []
    target = urlsplit(url)
    if (count < 0 or target.scheme not in {"http", "https"} or not target.hostname
            or target.username or target.password or target.query or target.fragment
            or target.path not in {"", "/"}):
        raise ValueError("invalid certificate receiver configuration")
    if count == 1:
        return [url]
    if target.scheme != "http" or target.port is None or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]+", target.hostname):
        raise ValueError("multiple certificate receivers require an overlay service name and port")
    records = socket.getaddrinfo("tasks." + target.hostname, target.port, socket.AF_INET, socket.SOCK_STREAM)
    peers = sorted({row[4][0] for row in records})
    if len(peers) != count:
        raise ValueError("certificate receiver tasks differ from inventory")
    return [f"http://{peer}:{target.port}" for peer in peers]


def renew(env: dict[str, str], *, mode: str = "renew", force: bool = False) -> None:
    domain = env["CERT_DOMAIN"]
    if not re.fullmatch(r"[A-Za-z0-9.-]+", domain):
        raise ValueError("invalid certificate domain")
    data = Path(env["CERTBOT_DATA"])
    state = Path(env.get("CERTBOT_STATE_DIR", "/var/lib/ai-stand/certbot"))
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.is_symlink() or state.stat().st_uid != 0 or state.stat().st_mode & 0o022:
        raise ValueError("unsafe renewal state directory")
    lock_fd = os.open(state / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fullchain = data / "live" / domain / "fullchain.pem"
        credentials = Path(env["CERTBOT_CREDENTIALS"])
        if not credentials.exists():
            if mode != "renew":
                raise ValueError("DNS credentials are required for issuance or rehearsal")
            openssl("x509", "-in", str(fullchain), "-noout", "-checkend", env.get("CERTBOT_WARN_SECONDS", "1814400"))
            print("certbot: DNS credentials unavailable; certificate still valid beyond warning window", flush=True)
            return
        metadata = credentials.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise ValueError("unsafe DNS credential file")
        if mode == "renew":
            arguments = ["renew", "--non-interactive", "--no-random-sleep-on-renew"]
        else:
            arguments = ["certonly", "--non-interactive", "--manual", "--preferred-challenges", "dns",
                         "--manual-auth-hook", env["CERTBOT_AUTH_HOOK"],
                         "--manual-cleanup-hook", env["CERTBOT_CLEANUP_HOOK"], "--cert-name", domain,
                         "-d", domain, "-d", f"*.{domain}", "--email", env["CERTBOT_EMAIL"],
                         "--agree-tos", "--key-type", "ecdsa"]
        if mode == "dry-run":
            arguments.append("--dry-run")
        elif force:
            arguments.append("--force-renewal")
        before = fingerprint(fullchain) if fullchain.is_file() else ""
        subprocess.run(["docker", "run", "--rm", "--name", "ai-stand-certbot", "--env-file", str(credentials),
                        "-v", f"{data}:/etc/letsencrypt", "-v", f"{env['CERTBOT_HOOK_DIR']}:/hooks:ro",
                        env["CERTBOT_IMAGE"], *arguments],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3600)
        if mode == "dry-run":
            print("certbot: DNS-01 rehearsal completed against staging", flush=True)
            return
        after = fingerprint(fullchain)
        distributed = state / "distributed.sha256"
        peers = peer_urls(env)
        target_hash = hashlib.sha256("\n".join(peers).encode("ascii")).hexdigest()
        receipt = f"{after} {target_hash}"
        if after == before and receipt == read_optional(distributed):
            print("certbot: certificate unchanged and already distributed", flush=True)
            return
        openssl("x509", "-in", str(fullchain), "-noout", "-checkend", "2592000")
        openssl("verify", "-purpose", "sslserver", "-verify_hostname", "check." + domain,
                "-untrusted", str(fullchain), str(fullchain))
        key = fullchain.with_name("privkey.pem")
        if openssl("x509", "-in", str(fullchain), "-noout", "-pubkey") != openssl("pkey", "-in", str(key), "-pubout"):
            raise ValueError("certificate and private key do not match")
        wait_served(Path(env.get("CERTBOT_SERVED_FINGERPRINT_FILE", str(data / ".served-fingerprint"))), after)
        for url in peers:
            distribute(url, Path(env["CERTBOT_PEER_TOKEN_FILE"]), data, domain)
        temporary = state / ("distributed." + str(os.getpid()))
        with temporary.open("x", encoding="ascii") as handle:
            handle.write(receipt + "\n")
        os.replace(temporary, distributed)
        print("certbot: verified certificate distribution", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", action="store_const", dest="mode", const="dry-run")
    modes.add_argument("--issue", action="store_const", dest="mode", const="issue")
    parser.set_defaults(mode="renew")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.force and args.mode != "issue":
        parser.error("--force requires --issue")
    try:
        renew(dict(os.environ), mode=args.mode, force=args.force)
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        print("certbot renewal failed: " + type(error).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
