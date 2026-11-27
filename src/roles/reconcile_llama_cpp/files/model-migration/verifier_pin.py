#!/usr/bin/env python3
"""Record immutable verifier build candidates; never activate a migration."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
FILES = {
    'verifier': 'lancedb-verify.mjs',
    'package': 'package.json',
    'lock': 'package-lock.json',
    'worker': 'lancedb-migrate.mjs',
    'dockerfile': 'Dockerfile.verifier',
}
IMAGE_ID = re.compile(r'^sha256:[0-9a-f]{64}$')


def checked_directory(fd: int, *, private: bool = False) -> None:
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or info.st_mode & (0o077 if private else 0o022)):
        raise ValueError('candidate pin directory has unsafe ownership or permissions')


def candidate(args):
    if not IMAGE_ID.fullmatch(args.image_id) or not IMAGE_ID.fullmatch(args.base_image_id):
        raise ValueError('image IDs must be immutable sha256 digests')
    hashes = {name: hashlib.sha256((HERE / filename).read_bytes()).hexdigest()
              for name, filename in FILES.items()}
    data = subprocess.check_output(['docker', 'image', 'inspect', args.image_id], timeout=30)
    images = json.loads(data)
    if not isinstance(images, list) or len(images) != 1 or images[0].get('Id') != args.image_id:
        raise ValueError('verifier image is unavailable or has changed')
    labels = images[0].get('Config', {}).get('Labels') or {}
    if labels.get('ai-stand.embedding.base-image') != args.base_image_id:
        raise ValueError('verifier parent label differs from the pinned parent image')
    for name, digest in hashes.items():
        if labels.get(f'ai-stand.embedding.{name}-sha256') != digest:
            raise ValueError('verifier source changed during or after image build')
    return {'version': 1, 'status': 'candidate', 'verifierImageId': args.image_id,
            'baseImageId': args.base_image_id, 'sourceSha256': hashes}


def write_candidate(root: Path, payload: dict) -> Path:
    if not root.is_absolute() or '..' in root.parts or root.resolve(strict=True) != root:
        raise ValueError('storage root must be an existing absolute path without symlinks')
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        checked_directory(fd)
        for name in ('ai-stand-data', 'openclaw-tenants', 'embedding-verifier-candidates'):
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
                os.fsync(fd)
            except FileExistsError:
                pass
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            checked_directory(fd, private=name == 'embedding-verifier-candidates')
        raw = (json.dumps(payload, sort_keys=True, separators=(',', ':')) + '\n').encode()
        receipt_hash = hashlib.sha256(raw).hexdigest()
        name = receipt_hash + '.json'
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        try:
            out = os.open(name, flags, 0o600, dir_fd=fd)
        except FileExistsError:
            out = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                info = os.fstat(out)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                        or os.read(out, len(raw) + 1) != raw):
                    raise ValueError('existing candidate receipt differs or is unsafe')
            finally:
                os.close(out)
        else:
            try:
                with os.fdopen(out, 'wb') as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.fsync(fd)
            except BaseException:
                os.unlink(name, dir_fd=fd)
                raise
        return root / 'ai-stand-data' / 'openclaw-tenants' / 'embedding-verifier-candidates' / name
    finally:
        os.close(fd)


def _image_id(reference: str) -> str:
    raw = subprocess.check_output(['docker', 'image', 'inspect', reference], timeout=30)
    images = json.loads(raw)
    image = images[0].get('Id') if isinstance(images, list) and len(images) == 1 else None
    if not isinstance(image, str) or not IMAGE_ID.fullmatch(image):
        raise ValueError('local Docker image identity is unavailable')
    return image


def prepare_owner_backup_directory(root: Path) -> Path:
    """Prepare only the owner-index backup bind, without modifying old backups."""
    if not root.is_absolute() or '..' in root.parts or root.resolve(strict=True) != root:
        raise ValueError('storage root is invalid')
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(root_fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('storage root metadata is unsafe')
        backup_fd = os.open('_backups', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        try:
            info = os.fstat(backup_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError('backup root metadata is unsafe')
            try:
                os.mkdir('openclaw-embedding', 0o700, dir_fd=backup_fd)
                os.fsync(backup_fd)
            except FileExistsError:
                pass
            owner_fd = os.open('openclaw-embedding', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                               dir_fd=backup_fd)
            try:
                info = os.fstat(owner_fd)
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                        or stat.S_IMODE(info.st_mode) != 0o700):
                    raise ValueError('owner embedding backup directory must be root-owned 0700')
            finally:
                os.close(owner_fd)
        finally:
            os.close(backup_fd)
    finally:
        os.close(root_fd)
    return root / '_backups' / 'openclaw-embedding'


def read_active(root: Path, expected_base_id: str) -> dict | None:
    """Read an optional local pin without changing the immutable tenant Secret."""
    path = root / 'ai-stand-data' / 'openclaw-tenants' / 'embedding-verifier-active.json'
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    os.close(fd)
    for parent in (root, root / 'ai-stand-data', path.parent):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            return None
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o022):
            raise ValueError('active verifier pin parent metadata is unsafe')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 65536):
            raise ValueError('active verifier pin metadata is unsafe')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            payload = json.loads(stream.read(65537))
    finally:
        os.close(fd)
    hashes = {name: hashlib.sha256((HERE / filename).read_bytes()).hexdigest()
              for name, filename in FILES.items()}
    if (not isinstance(payload, dict) or set(payload) !=
            {'version', 'status', 'verifierImageId', 'baseImageId', 'sourceSha256'}
            or payload.get('version') != 1 or payload.get('status') != 'candidate'
            or payload.get('baseImageId') != expected_base_id
            or not IMAGE_ID.fullmatch(str(payload.get('verifierImageId', '')))
            or payload.get('sourceSha256') != hashes):
        raise ValueError('active verifier pin differs from its base or source')
    return payload


def ensure_active(root: Path, base_ref: str) -> dict:
    """Build/reuse the locked verifier on the owner node and atomically pin it."""
    if os.geteuid() != 0:
        raise ValueError('verifier preparation requires root')
    if not isinstance(base_ref, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}', base_ref):
        raise ValueError('verifier base image reference is invalid')
    if not root.is_absolute() or '..' in root.parts or root.resolve(strict=True) != root:
        raise ValueError('storage root is invalid')
    prepare_owner_backup_directory(root)
    state_dir = root / 'ai-stand-data' / 'openclaw-tenants'
    for path in (root, root / 'ai-stand-data', state_dir):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o022):
            raise ValueError('verifier pin directory metadata is unsafe')
    base_id = _image_id(base_ref)
    hashes = {name: hashlib.sha256((HERE / filename).read_bytes()).hexdigest()
              for name, filename in FILES.items()}
    recipe = hashlib.sha256(json.dumps({'base': base_id, 'source': hashes}, sort_keys=True,
                                        separators=(',', ':')).encode()).hexdigest()
    tag = 'ai-stand-openclaw-embedding-verifier:' + recipe[:32]
    try:
        image_id = _image_id(tag)
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        base_tag = 'ai-stand-embedding-verifier-base:' + base_id.removeprefix('sha256:')
        subprocess.run(['docker', 'image', 'tag', base_id, base_tag], check=True, timeout=30)
        if _image_id(base_tag) != base_id:
            raise ValueError('verifier base image changed')
        command = ['docker', 'build', '--pull=false', '--build-arg', 'OPENCLAW_BASE=' + base_tag,
                   '--label', 'ai-stand.embedding.base-image=' + base_id]
        for name, digest in sorted(hashes.items()):
            command.extend(['--label', 'ai-stand.embedding.' + name + '-sha256=' + digest])
        command.extend(['--tag', tag, '-f', str(HERE / 'Dockerfile.verifier'), str(HERE)])
        subprocess.run(command, check=True, timeout=1800)
        if _image_id(base_tag) != base_id:
            raise ValueError('verifier base image changed during build')
        image_id = _image_id(tag)
    from types import SimpleNamespace
    payload = candidate(SimpleNamespace(image_id=image_id, base_image_id=base_id))
    if payload['sourceSha256'] != hashes:
        raise ValueError('verifier source changed during preparation')
    write_candidate(root, payload)
    return _activate_pin(root, state_dir, payload, image_id)


def _activate_pin(root: Path, state_dir: Path, payload: dict, image_id: str) -> dict:
    # Use exactly the same lock and fence as tenant transitions; checking a
    # marker outside this lock races with a new migration installing it.
    tenants = HERE.parents[1] / 'openclaw' / 'tenants'
    sys.path.insert(0, str(tenants))
    import reconcile as tenant
    with tenant.owner_write_lock(state_dir / 'manifest.json'):
        return _activate_pin_locked(root, state_dir, payload, image_id)


def _activate_pin_locked(root: Path, state_dir: Path, payload: dict, image_id: str) -> dict:
    active = state_dir / 'embedding-verifier-active.json'
    raw = (json.dumps(payload, sort_keys=True, separators=(',', ':')) + '\n').encode()
    try:
        fd = os.open(active, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        old = None
    else:
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 65536):
                raise ValueError('active verifier pin metadata is unsafe')
            old = stream.read(65537)
    if old == raw:
        return {'status': 'unchanged', 'verifierImageId': image_id}
    fence = state_dir / '.owner-write-fence.json'
    if fence.exists() or fence.is_symlink():
        raise ValueError('cannot change verifier pin during an owner transition')
    # Content-addressed candidate receipts also preserve any previous active pin.
    if old is not None:
        try:
            old_value = json.loads(old)
        except (ValueError, UnicodeError) as error:
            raise ValueError('previous verifier pin is invalid') from error
        write_candidate(root, old_value)
    fd, temporary = tempfile.mkstemp(prefix='.embedding-verifier-active-', dir=state_dir)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, active)
        dfd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return {'status': 'activated', 'verifierImageId': image_id}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--plan', action='store_true')
    action.add_argument('--write', action='store_true')
    action.add_argument('--ensure-active', action='store_true')
    parser.add_argument('--storage-root', type=Path, required=True)
    parser.add_argument('--image-id')
    parser.add_argument('--base-image-id')
    parser.add_argument('--base-image-ref')
    args = parser.parse_args()
    try:
        if args.ensure_active:
            print(json.dumps(ensure_active(args.storage_root, args.base_image_ref)))
            return 0
        payload = candidate(args)
        path = write_candidate(args.storage_root, payload) if args.write else None
        print(json.dumps({'status': 'candidate', 'verifierImageId': payload['verifierImageId'],
                          'receipt': str(path) if path else None, 'activated': False}))
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'verifier candidate: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
