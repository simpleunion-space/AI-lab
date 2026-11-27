"""Durable ownership of the existing shared Swarm operation lock for a model release."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import secrets
import stat

from release_transaction import ReleaseError, _lock_metadata, _read, _write, _sync_dir


class Lease:
    def __init__(self, api, helpers, metadata):
        self.api, self.helpers, self._metadata = api, helpers, metadata
        self.keep_pending = False

    def metadata(self):
        return _lock_metadata(self._metadata, self._metadata['scope'])

    def preserve_pending(self):
        self.keep_pending = True

    def verify_lock(self):
        value = self.metadata()
        current = self.helpers._inspect_optional_config(self.api, value['configId'])
        if current is None:
            raise ReleaseError('model release operation lock is absent')
        self.helpers._validate_operation_lock_config(current, value['configId'], value['owner'], value['nonce'])


def _intent(path, scope):
    value = _read(path)
    if (set(value) not in ({'version', 'owner', 'scope', 'nonce'},
                           {'version', 'owner', 'scope', 'nonce', 'configId'})
            or value.get('owner') != 'deploy' or value.get('scope') != scope
            or not re.fullmatch(r'[a-f0-9]{32}', str(value.get('nonce', '')))
            or ('configId' in value and not re.fullmatch(r'[a-z0-9]{25}', str(value['configId'])))):
        raise ReleaseError('invalid model release lock intent')
    return value


@contextmanager
def operation_lock(api, helpers, state_dir: Path, *,
                   owner_lock: Path = Path('/run/lock/ai-stand-llama-release-owner.lock'),
                   runtime_upgrade: bool = False):
    """Hold one Swarm lock across interruption and permit only self-attributed recovery.

    The owning process must run on the deployment node. ``helpers`` is the
    running deploy module; its Docker API functions inspect and CAS the real
    shared lock. A previous owner is excluded by the native host flock.
    """
    from publish_ready import model_lock
    state_dir = Path(state_dir)
    info = state_dir.lstat()
    if (not state_dir.is_absolute() or any(part.is_symlink() for part in (state_dir, *state_dir.parents))
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ReleaseError('unsafe model release lock directory')
    purpose, other = ('llama-runtime-upgrade', 'llama-release') if runtime_upgrade else ('llama-release', 'llama-runtime-upgrade')
    scope = 'llama-cpp-runtime-upgrade-v1' if runtime_upgrade else 'llama-cpp-release-v1'
    intent_path = state_dir / (purpose + '-lock-intent.json')
    journal_path = state_dir / (purpose + '-journal.json')
    with model_lock(owner_lock):
        peer_path = state_dir / (other + '-journal.json')
        if peer_path.exists() or peer_path.is_symlink():
            raise ReleaseError('another model transaction requires recovery')
        intent = _intent(intent_path, scope) if intent_path.exists() or intent_path.is_symlink() else None
        journal = _read(journal_path) if journal_path.exists() or journal_path.is_symlink() else None
        current = helpers._inspect_optional_config(api, helpers.OPERATION_LOCK_CONFIG)
        if current is None:
            if journal is not None:
                raise ReleaseError('model journal exists without its Swarm operation lock')
            nonce = intent['nonce'] if intent else secrets.token_hex(16)
            intent = {'version': 1, 'owner': 'deploy', 'scope': scope, 'nonce': nonce}
            _write(intent_path, intent)
            config_id, returned_nonce = helpers._acquire_operation_lock(api, 'deploy', nonce)
            if returned_nonce != nonce or not re.fullmatch(r'[a-z0-9]{25}', str(config_id)):
                raise ReleaseError('acquired operation lock identity is invalid')
            intent['configId'] = config_id
            _write(intent_path, intent)
        else:
            if intent is None:
                raise ReleaseError('existing Swarm operation lock has no model release intent')
            config_id = current.get('ID')
            if not isinstance(config_id, str) or ('configId' in intent and intent['configId'] != config_id):
                raise ReleaseError('model release intent names another Swarm lock')
            helpers._validate_operation_lock_config(current, config_id, 'deploy', intent['nonce'])
            intent['configId'] = config_id
            _write(intent_path, intent)
        metadata = _lock_metadata({key: intent[key] for key in ('configId', 'owner', 'nonce', 'scope')}, scope)
        if journal is not None and _lock_metadata(journal.get('operationLock'), scope) != metadata:
            raise ReleaseError('model journal does not own this operation lock')
        lease = Lease(api, helpers, metadata)
        lease.verify_lock()
        try:
            yield lease
        except BaseException as error:
            if (not isinstance(error, Exception) or lease.keep_pending
                    or journal_path.exists() or journal_path.is_symlink()):
                raise
            lease.verify_lock()
            helpers._release_operation_lock(api, metadata['configId'], 'deploy', metadata['nonce'])
            intent_path.unlink()
            _sync_dir(state_dir)
            raise
        else:
            if lease.keep_pending or journal_path.exists() or journal_path.is_symlink():
                raise ReleaseError('model release is pending; Swarm lock retained')
            lease.verify_lock()
            helpers._release_operation_lock(api, metadata['configId'], 'deploy', metadata['nonce'])
            intent_path.unlink()
            _sync_dir(state_dir)
