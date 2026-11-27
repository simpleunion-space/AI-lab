"""Node-local model lifecycle fences for a reconcile release.

These locks do not fence another host, cluster operations, Authentik edits or
embedding writers. They are one part of the required transaction boundary.
"""
from contextlib import contextmanager
from pathlib import Path

from publish_ready import model_lock


@contextmanager
def local_fences(*, state: Path, lock_dir: Path = Path('/run/lock'), wait_seconds: int = 30):
    """Fence stage and chat before commit, matching each native lock order."""
    lock_dir = Path(lock_dir)
    with model_lock(lock_dir / 'ai-stand-model-stage.lock', wait_seconds=wait_seconds):
        with model_lock(Path(state) / '.chat-transition.lock', wait_seconds=wait_seconds):
            with model_lock(lock_dir / 'ai-stand-local-models.lock', wait_seconds=wait_seconds):
                yield
