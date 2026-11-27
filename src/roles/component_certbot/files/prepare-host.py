#!/usr/bin/env python3
"""Ensure the profile's shared wildcard TLS certificate is usable."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys


class CertificateError(RuntimeError):
    pass


def _run(arguments: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(arguments, text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CertificateError(f"cannot run {arguments[0]}") from exc


def _safe_directory(path: Path, stop: Path) -> None:
    if path == stop:
        return
    _safe_directory(path.parent, stop)
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=0o750)
        metadata = path.lstat()
    if path.is_symlink() or not path.is_dir():
        raise CertificateError(f"certificate path contains a non-directory: {path}")
    if os.geteuid() == 0 and (metadata.st_uid, metadata.st_gid) != (0, 0):
        raise CertificateError(f"certificate directory has unexpected owner: {path}")


def _certificate_file(path: Path, data: Path) -> Path:
    resolved = path.resolve(strict=True)
    if resolved != path and not resolved.is_relative_to(data / "archive" / path.parent.name):
        raise CertificateError("certificate link leaves its managed lineage")
    metadata = resolved.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise CertificateError("certificate file has unsafe ownership or mode")
    return resolved


def verify_certificate(data: Path, domain: str, hosts: list[str]) -> None:
    lineage = data / "live" / domain
    fullchain = _certificate_file(lineage / "fullchain.pem", data)
    privkey = _certificate_file(lineage / "privkey.pem", data)
    if stat.S_IMODE(privkey.stat().st_mode) not in (0o600, 0o640):
        raise CertificateError("TLS private key has unexpected mode")
    public = _run(["openssl", "x509", "-in", str(fullchain), "-noout", "-pubkey"])
    derived = _run(["openssl", "pkey", "-in", str(privkey), "-pubout"])
    if public.returncode or derived.returncode or not public.stdout or public.stdout != derived.stdout:
        raise CertificateError("TLS certificate and key do not match")
    for host in hosts:
        result = _run(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", host,
                       "-untrusted", str(fullchain), str(fullchain)])
        if result.returncode:
            raise CertificateError(f"TLS certificate is untrusted, expired or does not cover {host}")


def _issue(environment: dict, root: Path, data: Path, domain: str) -> None:
    credentials = Path(environment["CERTBOT_CREDENTIALS_FILE"])
    if credentials.is_symlink() or credentials.parent != root / "_secrets":
        raise CertificateError("DNS credentials must be a protected host file")
    metadata = credentials.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
        raise CertificateError("DNS credentials have unsafe ownership or mode")
    hooks = Path(__file__).resolve().parent / "dns"
    result = _run([
        "docker", "run", "--rm", "--env-file", str(credentials),
        "-v", f"{data}:/etc/letsencrypt", "-v", f"{hooks}:/hooks:ro", environment["CERTBOT_IMAGE"],
        "certonly", "--non-interactive", "--agree-tos", "--manual", "--preferred-challenges", "dns",
        "--manual-auth-hook", environment["CERTBOT_AUTH_HOOK"],
        "--manual-cleanup-hook", environment["CERTBOT_CLEANUP_HOOK"],
        "--email", environment["CERTBOT_EMAIL"], "--cert-name", domain,
        "-d", domain, "-d", "*." + domain,
    ], timeout=420)
    if result.returncode:
        raise CertificateError("Certbot DNS-01 issuance failed")


def ensure_certificate(profile: dict, *, issue: bool = False) -> None:
    storage = profile.get("storage")
    environment = profile.get("composeEnvironment")
    domain = profile.get("domains", {}).get("certificate")
    if not isinstance(storage, dict) or not isinstance(environment, dict):
        raise CertificateError("profile storage or compose environment is missing")
    root = Path(storage.get("root", ""))
    data = Path(environment.get("CERTBOT_DATA", ""))
    if (not root.is_absolute() or not data.is_absolute() or ".." in PurePosixPath(str(data)).parts
            or data != root / "certbot-data"):
        raise CertificateError("CERTBOT_DATA must be the profile storage root's certbot-data directory")
    if not isinstance(domain, str) or not re.fullmatch(r"[A-Za-z0-9.-]+", domain):
        raise CertificateError("profile certificate domain is invalid")
    if not root.is_dir() or root.is_symlink():
        raise CertificateError(f"storage root is unavailable or unsafe: {root}")
    cert_dir = data / "live" / domain
    fullchain, privkey = cert_dir / "fullchain.pem", cert_dir / "privkey.pem"
    for path in (data, data / "live", cert_dir):
        _safe_directory(path, root)
    hosts = sorted({host for key, host in profile["domains"].items()
                    if key != "certificate" and isinstance(host, str) and host.endswith("." + domain)})
    if not hosts:
        raise CertificateError("no installation HTTPS domains found")
    if not any(path.exists() or path.is_symlink() for path in (fullchain, privkey)):
        if not issue:
            raise CertificateError("install a trusted certificate before publishing Nginx")
        fd = os.open(data / ".bootstrap.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not any(path.exists() or path.is_symlink() for path in (fullchain, privkey)):
                _issue(environment, root, data, domain)
    verify_certificate(data, domain, hosts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--issue", action="store_true", help="issue a missing certificate via DNS-01")
    args = parser.parse_args(argv)
    try:
        profile = json.loads(args.profile.read_text(encoding="utf-8"))
        if profile.get("installation") != args.installation:
            raise CertificateError("installation does not match profile")
        ensure_certificate(profile, issue=args.issue)
    except (KeyError, OSError, ValueError, CertificateError) as exc:
        print(f"certbot host assets: {exc}", file=sys.stderr)
        return 1
    print("Profile TLS certificate is ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
