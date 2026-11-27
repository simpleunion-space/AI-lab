"""Verify and install one immutable release under an explicit Linux path."""

from __future__ import annotations

from argparse import ArgumentParser
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
from shutil import copyfileobj
import stat
import tarfile
from tempfile import TemporaryDirectory


def verify_tree(root: Path) -> bytes:
    directory = root.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022:
        raise ValueError("release directory is not protected")
    manifest = root / "SHA256SUMS"
    if not manifest.is_file() or manifest.is_symlink():
        raise ValueError("release checksum manifest is unavailable")
    raw = manifest.read_bytes()
    expected = {}
    for line in raw.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        member = PurePosixPath(name)
        if (not separator or not re.fullmatch(r"[a-f0-9]{64}", digest)
                or member.is_absolute() or str(member) != name or ".." in member.parts
                or member.parts[:1] != ("ai-stand",) or name in expected):
            raise ValueError("invalid path or SHA-256 in release manifest")
        expected[name] = digest
    actual = {}
    for path in root.rglob("*"):
        info = path.lstat()
        if (info.st_uid != 0 or info.st_mode & 0o022
                or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
            raise ValueError("release file is not protected")
        if path != manifest and path.is_file():
            with path.open("rb") as source:
                actual[path.relative_to(root).as_posix()] = hashlib.file_digest(source, "sha256").hexdigest()
    if not expected or actual != expected:
        raise ValueError("release files differ from the manifest")
    return raw


def extract(archive: Path, root: Path) -> None:
    seen = set()
    with tarfile.open(archive, "r:gz") as stream:
        for member in stream:
            path = PurePosixPath(member.name)
            if (path.is_absolute() or str(path) != member.name or ".." in path.parts
                    or not path.parts or path.parts[0] not in {"ai-stand", "SHA256SUMS"}
                    or (path.parts[0] == "SHA256SUMS" and path.parts != ("SHA256SUMS",))
                    or path in seen or not (member.isdir() or member.isfile())):
                raise ValueError("unsafe file in release archive")
            seen.add(path)
            target = root / Path(*path.parts)
            if member.isdir() and path.parts != ("SHA256SUMS",):
                target.mkdir(mode=0o755, parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                with target.open("xb") as destination, stream.extractfile(member) as source:
                    copyfileobj(source, destination)
                target.chmod(0o644)
            else:
                raise ValueError("invalid release manifest entry")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("release", type=Path)
    args = parser.parse_args()
    release = args.release
    if (os.geteuid() != 0 or not release.is_absolute() or release == Path("/")
            or release.resolve() != release):
        parser.error("release destination must be a canonical absolute path owned by root")
    release.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    for path in (release.parent, *release.parent.parents):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            parser.error("release parent is not protected")
    with TemporaryDirectory(prefix=".release-", dir=release.parent) as temporary:
        unpacked = Path(temporary) / "verified"
        unpacked.mkdir(mode=0o755)
        extract(args.archive, unpacked)
        manifest = verify_tree(unpacked)
        if release.exists():
            if not release.is_dir() or verify_tree(release) != manifest:
                parser.error("release already exists with other contents")
            print("AI_STAND_RELEASE_UNCHANGED")
        else:
            unpacked.rename(release)
            print("AI_STAND_INSTALLED")


if __name__ == "__main__":
    main()
