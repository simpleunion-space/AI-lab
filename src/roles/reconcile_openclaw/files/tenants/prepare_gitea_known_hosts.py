#!/usr/bin/env python3
"""Create a pinned OpenSSH known_hosts file from Gitea's persistent host key."""
from __future__ import annotations

import argparse
import base64
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


class PinError(RuntimeError):
    pass


def parse_public_key_bytes(raw: bytes) -> tuple[str, str]:
    if len(raw) > 4096:
        raise PinError("Gitea host public key has unsafe size")
    try:
        fields = raw.decode("ascii").strip().split()
    except UnicodeError as error:
        raise PinError("Gitea host public key is not ASCII") from error
    if len(fields) < 2 or fields[0] != "ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", fields[1]):
        raise PinError("Gitea host public key must be one OpenSSH Ed25519 public key")
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except ValueError as error:
        raise PinError("Gitea host public key is malformed") from error
    if (len(blob) != 4 + len(b"ssh-ed25519") + 4 + 32
            or blob[:4] != len(b"ssh-ed25519").to_bytes(4, "big")
            or blob[4:4 + len(b"ssh-ed25519")] != b"ssh-ed25519"
            or blob[4 + len(b"ssh-ed25519"):8 + len(b"ssh-ed25519")] != (32).to_bytes(4, "big")):
        raise PinError("Gitea host key is not a valid Ed25519 public-key blob")
    return fields[0], fields[1]


def parse_public_key(path: Path, data_root: Path) -> tuple[str, str]:
    try:
        resolved_root = data_root.resolve(strict=True)
        metadata = path.lstat()
        resolved_path = path.resolve(strict=True)
        relative = resolved_path.relative_to(resolved_root)
        raw = path.read_bytes()
    except (OSError, ValueError) as error:
        raise PinError("Gitea's persisted Ed25519 host public key is unavailable") from error
    if (not relative.parts or stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_mode & 0o022):
        raise PinError("Gitea host public key has unsafe type or permissions")
    return parse_public_key_bytes(raw)


def ensure_private_parent(path: Path) -> None:
    if os.geteuid() != 0:
        raise PinError("writing the Gitea host-key pin requires root")
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_mode & 0o077):
        raise PinError("Gitea known_hosts parent must be a private root-owned directory")


def write_pin(path: Path, content: bytes) -> None:
    ensure_private_parent(path)
    try:
        current = path.lstat()
    except FileNotFoundError:
        current = None
    except OSError as error:
        raise PinError("cannot inspect the existing Gitea host-key pin") from error
    if current is not None:
        if (stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode)
                or current.st_uid != 0 or stat.S_IMODE(current.st_mode) != 0o644):
            raise PinError("existing Gitea known_hosts file has unsafe ownership or permissions")
        try:
            existing = path.read_bytes()
        except OSError as error:
            raise PinError("cannot read the existing Gitea host-key pin") from error
        if existing != content:
            raise PinError("Gitea host key changed; preserve and explicitly rotate the existing known_hosts pin")
        return

    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, 0, 0)
        os.chmod(temporary, 0o644)
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            raced = path.lstat()
            if (not stat.S_ISREG(raced.st_mode) or stat.S_ISLNK(raced.st_mode)
                    or raced.st_uid != 0 or stat.S_IMODE(raced.st_mode) != 0o644
                    or path.read_bytes() != content):
                raise PinError("Gitea known_hosts was concurrently created with another pin")
        parent_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    except OSError as error:
        raise PinError("cannot write the protected Gitea known_hosts pin") from error
    finally:
        temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--read-public-key", type=Path)
    parser.add_argument("--gitea-data-root", type=Path)
    key_source = parser.add_mutually_exclusive_group()
    key_source.add_argument("--public-key-file", type=Path)
    key_source.add_argument("--public-key-stdin", action="store_true")
    parser.add_argument("--hostname")
    parser.add_argument("--port", type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        if args.read_public_key:
            root = args.read_public_key
            algorithm, encoded_key = parse_public_key(root / "ssh/gitea.ed25519.pub", root)
            print(f"{algorithm} {encoded_key}")
            return 0
        if args.port is None or args.output is None or not args.hostname:
            raise PinError("Gitea pin requires the hostname, port and output path")
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", args.hostname):
            raise PinError("Gitea SSH hostname is invalid")
        if not 1 <= args.port <= 65535:
            raise PinError("Gitea SSH port is invalid")
        if args.public_key_stdin:
            algorithm, encoded_key = parse_public_key_bytes(sys.stdin.buffer.read(4097))
        else:
            if args.gitea_data_root is None or args.public_key_file is None:
                raise PinError("Gitea data root is required for a public-key file")
            algorithm, encoded_key = parse_public_key(args.public_key_file, args.gitea_data_root)
        host = args.hostname if args.port == 22 else f"[{args.hostname}]:{args.port}"
        content = f"{host} {algorithm} {encoded_key} ai-stand-gitea\n".encode("ascii")
        write_pin(args.output, content)
        print("Gitea SSH host key is pinned; no key material was printed")
        return 0
    except (OSError, PinError) as error:
        print(f"openclaw-gitea-host-key: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
