"""Deterministic bounded digest of an ai-stand release without following links."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat


def _protected_ancestors(root: Path) -> None:
    for parent in (root, *root.parents):
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('release tree parent is not protected')


def tree_hash(root: Path) -> str:
    root = Path(root)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError('release tree unavailable')
    _protected_ancestors(root)
    digest = hashlib.sha256()
    count = size = 0
    def fail(error): raise error
    for directory, names, files in os.walk(root, followlinks=False, onerror=fail):
        names.sort(); files.sort()
        for name in [*names, *files]:
            path = Path(directory) / name
            info = path.lstat()
            if (stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                    or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))):
                raise ValueError('release tree contains a link or special file')
            relative = path.relative_to(root).as_posix().encode('utf-8')
            digest.update((b'd' if stat.S_ISDIR(info.st_mode) else b'f') + len(relative).to_bytes(4, 'big') + relative)
            count += 1
            if count > 20000:
                raise ValueError('release tree exceeds file count limit')
            if stat.S_ISREG(info.st_mode):
                size += info.st_size
                if size > 512 * 1024 * 1024:
                    raise ValueError('release tree exceeds size limit')
                with path.open('rb') as stream:
                    content = hashlib.file_digest(stream, 'sha256').digest()
                digest.update(info.st_size.to_bytes(8, 'big') + content)
    return digest.hexdigest()
