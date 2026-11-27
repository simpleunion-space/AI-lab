#!/usr/bin/env python3
"""Prepare Agentgateway's system trust bundle with the installation TLS certificate."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys


SYSTEM_CA_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")
MAX_SYSTEM_BUNDLE_BYTES = 16 * 1024 * 1024
MAX_INSTALLATION_CHAIN_BYTES = 1024 * 1024
PEM_CERTIFICATE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+?\s+-----END CERTIFICATE-----"
)


class PrepareError(RuntimeError):
    pass


def _read_regular_file(path: Path, *, limit: int, label: str) -> bytes:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_size > limit:
            raise PrepareError(f"{label} is not a regular file within the size limit")
        return path.read_bytes()
    except OSError as error:
        raise PrepareError(f"{label} is unavailable") from error


def build_trust_bundle(system_bundle: bytes, installation_chain: bytes) -> bytes:
    """Keep normal public roots and add the installation's explicit TLS trust anchor."""
    if not PEM_CERTIFICATE.search(system_bundle):
        raise PrepareError("system CA bundle contains no PEM certificates")
    certificates = PEM_CERTIFICATE.findall(installation_chain)
    if not certificates:
        raise PrepareError("installation TLS chain contains no PEM certificates")
    for certificate in certificates:
        try:
            ssl.PEM_cert_to_DER_cert(certificate.decode("ascii"))
        except (UnicodeDecodeError, ValueError) as error:
            raise PrepareError("installation TLS chain contains an invalid PEM certificate") from error
    return system_bundle.rstrip() + b"\n" + b"\n".join(certificates) + b"\n"


def _reject_symlink_parents(path: Path) -> None:
    for parent in reversed(path.parents):
        try:
            info = parent.lstat()
        except OSError as error:
            raise PrepareError("Agentgateway trust path has a missing parent") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise PrepareError("Agentgateway trust path contains an unsafe parent")


def _atomic_write_root_file(path: Path, content: bytes) -> bool:
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    _reject_symlink_parents(path.parent)
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    except OSError as error:
        raise PrepareError("existing Agentgateway trust bundle is unavailable") from error
    if info is not None:
        if not stat.S_ISREG(info.st_mode) or path.is_symlink():
            raise PrepareError("existing Agentgateway trust bundle is not a regular file")
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o644):
            raise PrepareError("existing Agentgateway trust bundle metadata is unsafe")
        try:
            if path.read_bytes() == content:
                return False
        except OSError as error:
            raise PrepareError("existing Agentgateway trust bundle cannot be read") from error

    temporary = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}"
    descriptor = -1
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.fchown(descriptor, 0, 0)
        os.fchmod(descriptor, 0o644)
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return True
    except OSError as error:
        raise PrepareError("could not install Agentgateway trust bundle") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def prepare(storage_root: Path, certificate_domain: str,
            system_bundle_path: Path = SYSTEM_CA_BUNDLE) -> bool:
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise PrepareError("Agentgateway trust preparation must run as root")
    if (not storage_root.is_absolute() or ".." in storage_root.parts
            or storage_root.is_symlink()):
        raise PrepareError("installation storage root is invalid")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", certificate_domain):
        raise PrepareError("installation certificate domain is invalid")

    certificate_root = storage_root / "certbot-data"
    certificate = certificate_root / "live" / certificate_domain / "fullchain.pem"
    try:
        resolved_certificate_root = certificate_root.resolve(strict=True)
        resolved_certificate = certificate.resolve(strict=True)
        resolved_certificate.relative_to(resolved_certificate_root)
    except (OSError, ValueError) as error:
        raise PrepareError("installation TLS chain is missing or resolves outside its certificate store") from error
    certificate_bytes = _read_regular_file(resolved_certificate, limit=MAX_INSTALLATION_CHAIN_BYTES,
                                           label="installation TLS chain")
    check = subprocess.run(
        ["openssl", "x509", "-in", str(resolved_certificate), "-noout", "-checkhost", certificate_domain,
         "-checkend", "0"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if check.returncode:
        raise PrepareError("installation TLS certificate is expired or does not cover its domain")
    system_bundle = _read_regular_file(system_bundle_path, limit=MAX_SYSTEM_BUNDLE_BYTES,
                                       label="system CA bundle")
    content = build_trust_bundle(system_bundle, certificate_bytes)
    target = storage_root / "agentgateway-data" / "server" / "ca-bundle.pem"
    return _atomic_write_root_file(target, content)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage-root", type=Path, required=True)
    parser.add_argument("--certificate-domain", required=True)
    args = parser.parse_args(argv)
    try:
        changed = prepare(args.storage_root, args.certificate_domain)
    except PrepareError as error:
        print(f"agentgateway prepare-host: {error}", file=sys.stderr)
        return 1
    print("Agentgateway TLS trust bundle prepared" if changed
          else "Agentgateway TLS trust bundle already current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
