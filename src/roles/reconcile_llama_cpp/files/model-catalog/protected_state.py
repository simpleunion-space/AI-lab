"""Small helpers for creating root-owned model adoption state safely."""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path


def _safe_path(path: Path) -> Path:
    path = Path(path)
    if (not path.is_absolute() or ".." in path.parts
            or any(part.is_symlink() for part in (path, *path.parents))):
        raise ValueError("unsafe protected model state path")
    return path


def _check_directory(path: Path, *, private: bool) -> None:
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0:
        raise ValueError("model state directories must be root-owned directories")
    mode = stat.S_IMODE(metadata.st_mode)
    if private and mode != 0o700:
        raise ValueError("private model state directories must have mode 0700")
    if not private and mode & 0o022:
        raise ValueError("model storage parent must not be group/world writable")


def _mkdir_checked(path: Path, mode: int, *, private: bool) -> None:
    try:
        os.mkdir(path, mode)
    except FileExistsError:
        pass
    _check_directory(path, private=private)


def ensure_model_state_directory(storage_root: Path) -> Path:
    """Create only empty adoption state directories, never alter existing modes."""
    storage = _safe_path(storage_root)
    if storage == Path("/") or not storage.is_dir():
        raise ValueError("installation storage root must already exist")
    _check_directory(storage, private=False)

    data_root = storage / "ai-stand-data"
    if not data_root.exists():
        _mkdir_checked(data_root, 0o755, private=False)
    else:
        _check_directory(_safe_path(data_root), private=False)

    state = data_root / "models"
    if not state.exists():
        _mkdir_checked(state, 0o700, private=True)
    else:
        _check_directory(_safe_path(state), private=True)
    return state


def ensure_adoption_evidence_directory(storage_root: Path, output_dir: Path) -> Path:
    """Create a new, empty per-run evidence directory under protected state."""
    state = ensure_model_state_directory(storage_root)
    output = _safe_path(output_dir)
    if (output.parent != state / "adoption-evidence"
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", output.name)
            or ".." in output.name):
        raise ValueError("evidence output must be a unique child of adoption-evidence")
    evidence_root = state / "adoption-evidence"
    if not evidence_root.exists():
        _mkdir_checked(evidence_root, 0o700, private=True)
    else:
        _check_directory(_safe_path(evidence_root), private=True)
    try:
        os.mkdir(output, 0o700)
    except FileExistsError as error:
        raise ValueError("evidence run directory already exists") from error
    _check_directory(output, private=True)
    return output
