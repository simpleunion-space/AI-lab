"""Read-check a protected archive against a pinned SHA-256."""

from argparse import ArgumentParser
import hashlib
import os
from pathlib import Path
import re
import stat
import tarfile


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    args = parser.parse_args()
    archive = args.archive
    if (os.geteuid() != 0 or not archive.is_absolute() or archive.resolve() != archive
            or not re.fullmatch(r"[a-f0-9]{64}", args.sha256)):
        parser.error("invalid protected archive path or SHA-256")
    with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            parser.error("archive must be a private regular file owned by root")
        if hashlib.file_digest(source, "sha256").hexdigest() != args.sha256:
            parser.error("archive SHA-256 differs")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:*") as image:
            if not image.getmembers():
                parser.error("archive is empty")
    print(archive)


if __name__ == "__main__":
    main()
