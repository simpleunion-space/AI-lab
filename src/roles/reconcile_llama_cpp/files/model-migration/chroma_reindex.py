#!/usr/bin/env python3
"""Reindex a *quiesced copy* of an embedded Open WebUI Chroma store.

This library never switches a service, touches its live store or authorizes a
cutover. The caller must establish the owner-independent backup, quiescence,
model identity and credential lease, and independently verify the candidate.
Texts and metadata stay in memory or the protected candidate store and are
never printed. A failed or partial candidate must not be mounted by Open WebUI.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import sqlite3
import stat
import shutil
import tarfile
import tempfile
import time
from typing import Callable
from urllib.parse import quote, urlsplit
import urllib.error
import urllib.request


def private_directory(path: Path, *, empty: bool) -> Path:
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or any(item.is_symlink() for item in (path, *path.parents)):
        raise ValueError('unsafe Chroma candidate path')
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('Chroma candidate directory must be root-owned 0700')
    if empty and any(path.iterdir()):
        raise ValueError('Chroma candidate directory must be empty')
    def fail_walk(error):
        raise ValueError('cannot inspect Chroma store') from error
    for root, directories, names in os.walk(path, followlinks=False, onerror=fail_walk):
        for name in directories + names:
            entry = Path(root) / name
            info = entry.lstat()
            mode = info.st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)) or (stat.S_ISREG(mode) and info.st_nlink != 1):
                raise ValueError('Chroma store contains an unsafe entry')
    return path


def readonly_source_directory(path: Path) -> Path:
    """Validate a source mounted read-only by the caller's attested job."""
    path = Path(path)
    if (not path.is_absolute() or '..' in path.parts
            or any(item.is_symlink() for item in (path, *path.parents))):
        raise ValueError('unsafe Chroma source path')
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('Chroma source is not a directory')
    total = 0
    def fail_walk(error):
        raise ValueError('cannot inspect Chroma source') from error
    for root, directories, names in os.walk(path, followlinks=False, onerror=fail_walk):
        for name in directories + names:
            entry = Path(root) / name
            current = entry.lstat()
            if stat.S_ISLNK(current.st_mode):
                raise ValueError('Chroma source contains a symlink')
            if stat.S_ISREG(current.st_mode) and current.st_nlink != 1:
                raise ValueError('Chroma source contains a multiply-linked file')
            if not (stat.S_ISREG(current.st_mode) or stat.S_ISDIR(current.st_mode)):
                raise ValueError('Chroma source contains an unsupported entry')
            total += 1
            if total > 100000:
                raise ValueError('Chroma source inventory exceeds its bound')
    return path


def canonical(value) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'),
                          allow_nan=False).encode('utf-8')
    except (ValueError, TypeError) as error:
        raise ValueError('unsupported Chroma collection content') from error


def descriptor(collection) -> dict:
    configuration = collection.configuration
    schema = collection.schema.serialize_to_json()
    # Reuse the existing index configuration, not a model-downloading default
    # embedding function; unknown stored embedding functions require a separate
    # migration implementation rather than arbitrary execution.
    if (not isinstance(collection.name, str) or not isinstance(configuration, dict)
            or configuration.get('embedding_function') is not None):
        raise ValueError('unsupported Chroma collection configuration')
    result = {'name': collection.name, 'metadata': collection.metadata,
              'configuration': configuration, 'schema': schema}
    canonical(result)
    return result


def enumerate_records(collection, *, batch_size: int):
    count = collection.count()
    if type(count) is not int or count < 0:
        raise ValueError('invalid Chroma collection count')
    seen = set()
    for offset in range(0, count, batch_size):
        page = collection.get(limit=batch_size, offset=offset, include=['documents', 'metadatas'])
        ids, docs, metadata = page.get('ids'), page.get('documents'), page.get('metadatas')
        expected = min(batch_size, count - offset)
        if (not isinstance(ids, list) or not isinstance(docs, list) or not isinstance(metadata, list)
                or len(ids) != expected or len(docs) != expected or len(metadata) != expected):
            raise ValueError('incomplete Chroma collection inventory')
        for key, text, meta in zip(ids, docs, metadata):
            if (not isinstance(key, str) or not key or key in seen or not isinstance(text, str)
                    or (meta is not None and not isinstance(meta, dict))):
                raise ValueError('unsupported or duplicate Chroma record')
            seen.add(key)
            canonical([key, text, meta])
        yield ids, docs, metadata
    if collection.count() != count or len(seen) != count:
        raise ValueError('Chroma source changed while being read')


def summary(collection, *, batch_size: int) -> dict:
    """Fingerprint logical data only; hashes do not constitute a backup."""
    record_hashes = []
    for ids, docs, metadata in enumerate_records(collection, batch_size=batch_size):
        record_hashes.extend(hashlib.sha256(canonical([key, text, meta])).hexdigest()
                             for key, text, meta in zip(ids, docs, metadata))
    return {'count': len(record_hashes),
            'recordsSha256': hashlib.sha256(canonical(sorted(record_hashes))).hexdigest(),
            'configurationSha256': hashlib.sha256(canonical(descriptor(collection))).hexdigest()}


def verify_catalog(path: Path, collections: int, records: int) -> None:
    """Fail closed if data exists outside the supported default database."""
    catalog = path / 'chroma.sqlite3'
    if not catalog.is_file() or catalog.is_symlink():
        raise ValueError('embedded Chroma catalog is unavailable')
    db = sqlite3.connect('file:' + quote(os.fspath(catalog), safe='/') + '?mode=ro', uri=True, timeout=5)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        tenants = db.execute('SELECT id FROM tenants').fetchall()
        databases = db.execute('SELECT name, tenant_id FROM databases').fetchall()
        collection_count = db.execute('SELECT COUNT(*) FROM collections').fetchone()[0]
        record_count = db.execute('SELECT COUNT(*) FROM embeddings').fetchone()[0]
        db.rollback()
    finally:
        db.close()
    if (tenants != [('default_tenant',)] or databases != [('default_database', 'default_tenant')]
            or collection_count != collections or record_count != records):
        raise ValueError('Chroma catalog has unsupported or unenumerated records')


def verify_vectors(collection, *, dimensions: int, batch_size: int) -> None:
    count = collection.count()
    if type(count) is not int or count < 0:
        raise ValueError('invalid candidate vector count')
    sample = None
    seen: set[str] = set()
    for offset in range(0, count, batch_size):
        page = collection.get(limit=batch_size, offset=offset, include=['embeddings'])
        ids, vectors = page.get('ids'), page.get('embeddings')
        expected = min(batch_size, count - offset)
        if (not isinstance(ids, list) or len(ids) != expected or vectors is None or len(vectors) != expected):
            raise ValueError('candidate vector inventory is incomplete')
        if (any(not isinstance(key, str) or not key for key in ids) or len(set(ids)) != len(ids)
                or any(key in seen for key in ids)):
            raise ValueError('candidate vector inventory has invalid or duplicate IDs')
        seen.update(ids)
        for key, vector in zip(ids, vectors):
            try:
                values = vector.tolist() if hasattr(vector, 'tolist') else list(vector)
                if (len(values) != dimensions or any(type(value) not in (int, float) or not math.isfinite(value)
                                                       for value in values)):
                    raise ValueError('candidate vector dimensions are invalid')
            except (TypeError, OverflowError) as error:
                raise ValueError('candidate vector is invalid') from error
            if sample is None:
                sample = values
    if collection.count() != count or len(seen) != count:
        raise ValueError('candidate vector inventory changed while being read')
    if sample is not None:
        result = collection.query(query_embeddings=[sample], n_results=1, include=[])
        matches = result.get('ids') if isinstance(result, dict) else None
        if (not isinstance(matches, list) or len(matches) != 1 or not isinstance(matches[0], list)
                or len(matches[0]) != 1 or not isinstance(matches[0][0], str)
                or matches[0][0] not in seen or collection.count() != count):
            raise ValueError('candidate Chroma query is unavailable')


def inventory(path: Path, *, batch_size: int = 32, require_private: bool = True) -> dict:
    """Read and fingerprint a private, quiesced Chroma store without writes.

    This enumerates the complete collection/record catalog and validates all
    stored vector dimensions. It does not prove that the path came from a
    particular Open WebUI archive; the caller must bind that copy to its
    verified archive receipt.
    """
    if type(batch_size) is not int or not 1 <= batch_size <= 256:
        raise ValueError('invalid Chroma inventory batch size')
    path = private_directory(path, empty=False) if require_private else readonly_source_directory(path)
    import chromadb
    from chromadb import Settings

    client = chromadb.PersistentClient(path=str(path), settings=Settings(anonymized_telemetry=False))
    collections = client.list_collections()
    descriptors = [descriptor(collection) for collection in collections]
    if len({item['name'] for item in descriptors}) != len(descriptors):
        raise ValueError('duplicate Chroma collection')
    records = sum(collection.count() for collection in collections)
    verify_catalog(path, len(collections), records)
    summaries = []
    dimensions = set()
    for item in sorted(descriptors, key=lambda value: value['name']):
        collection = client.get_collection(name=item['name'], embedding_function=None)
        summaries.append(summary(collection, batch_size=batch_size))
        count = collection.count()
        seen = set()
        for offset in range(0, count, batch_size):
            page = collection.get(limit=batch_size, offset=offset, include=['embeddings'])
            ids, vectors = page.get('ids'), page.get('embeddings')
            expected = min(batch_size, count - offset)
            if (not isinstance(ids, list) or len(ids) != expected or vectors is None
                    or len(vectors) != expected):
                raise ValueError('Chroma source vector inventory is incomplete')
            for key, vector in zip(ids, vectors):
                values = vector.tolist() if hasattr(vector, 'tolist') else list(vector)
                if (not isinstance(key, str) or not key or key in seen or not values
                        or any(type(value) not in (int, float) or not math.isfinite(value) for value in values)):
                    raise ValueError('Chroma source vector inventory is invalid')
                seen.add(key)
                dimensions.add(len(values))
        if len(seen) != count or collection.count() != count:
            raise ValueError('Chroma source changed while being inventoried')
    if len(dimensions) > 1:
        raise ValueError('Chroma source contains mixed embedding dimensions')
    fingerprint = hashlib.sha256(canonical(sorted(
        summaries, key=lambda value: (value['configurationSha256'], value['recordsSha256'])))).hexdigest()
    return {'version': 1, 'inventorySha256': fingerprint, 'collections': len(collections),
            'records': records, 'dimensions': next(iter(dimensions), None)}


def backup_and_inventory(source_root: Path, backup_directory: Path, transaction_id: str) -> dict:
    """Create and read-verify a full Open WebUI data archive while quiesced.

    Intended for a one-off job using the exact pinned Open WebUI image, on the
    source service's node, with its data mount stopped and attached read/write
    only for this archival operation. The source is never modified.
    """
    source_root, backup_directory = Path(source_root), Path(backup_directory)
    if (not re_full_transaction(transaction_id) or not source_root.is_absolute()
            or not backup_directory.is_absolute() or '..' in source_root.parts
            or '..' in backup_directory.parts):
        raise ValueError('invalid Open WebUI backup identity')
    readonly_source_directory(source_root)
    parent = backup_directory.parent
    if parent.is_symlink():
        raise ValueError('Open WebUI backup parent is unavailable')
    if not parent.exists():
        parent.mkdir(mode=0o700)
    if not parent.is_dir():
        raise ValueError('Open WebUI backup parent is unavailable')
    if backup_directory.exists():
        info = backup_directory.lstat()
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError('Open WebUI backup directory is unsafe')
    else:
        backup_directory.mkdir(mode=0o700)
    archive_path = backup_directory / f'{transaction_id}.tar'
    if archive_path.exists() or archive_path.is_symlink():
        raise ValueError('Open WebUI backup archive already exists')

    source_files: dict[str, str] = {}
    source_directories: dict[str, tuple[int, int, int]] = {}
    fd, temporary = tempfile.mkstemp(prefix=f'.{transaction_id}-', suffix='.tmp', dir=backup_directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w+b') as output, tarfile.open(fileobj=output, mode='w') as archive:
            for current_root, directories, names in os.walk(source_root, followlinks=False,
                                                            onerror=lambda error: (_ for _ in ()).throw(error)):
                directories.sort(); names.sort()
                for name in [*directories, *names]:
                    path = Path(current_root) / name
                    info = path.lstat()
                    if stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                        raise ValueError('Open WebUI data contains an unsupported entry')
                    relative = path.relative_to(source_root.parent).as_posix()
                    if not re_full_archive_path(relative):
                        raise ValueError('Open WebUI archive path is unsupported')
                    entry = tarfile.TarInfo(relative)
                    entry.mode = stat.S_IMODE(info.st_mode)
                    entry.uid, entry.gid, entry.mtime = info.st_uid, info.st_gid, int(info.st_mtime)
                    if stat.S_ISDIR(info.st_mode):
                        source_directories[relative] = (info.st_dev, info.st_ino, info.st_mtime_ns)
                        entry.type = tarfile.DIRTYPE
                        archive.addfile(entry)
                        continue
                    if info.st_nlink != 1:
                        raise ValueError('Open WebUI data contains a multiply-linked file')
                    digest = hashlib.sha256()
                    with path.open('rb') as source:
                        opened = os.fstat(source.fileno())
                        if (opened.st_dev, opened.st_ino, opened.st_size) != (info.st_dev, info.st_ino, info.st_size):
                            raise ValueError('Open WebUI data changed during backup')
                        while chunk := source.read(1024 * 1024):
                            digest.update(chunk)
                        source.seek(0)
                        entry.size = opened.st_size
                        archive.addfile(entry, source)
                    source_files[relative] = digest.hexdigest()
            archive.close()
            output.flush(); os.fsync(output.fileno()); output.seek(0)
            archive_sha = hashlib.sha256()
            while chunk := output.read(1024 * 1024):
                archive_sha.update(chunk)
            archive_sha256 = archive_sha.hexdigest()
            output.seek(0)
            with tarfile.open(fileobj=output, mode='r') as check:
                archived = {}
                for entry in check:
                    if entry.isdir():
                        continue
                    if not entry.isfile() or entry.name not in source_files or entry.name in archived:
                        raise ValueError('Open WebUI archive inventory differs')
                    stream = check.extractfile(entry)
                    if stream is None:
                        raise ValueError('Open WebUI archive member is unreadable')
                    digest = hashlib.sha256()
                    while chunk := stream.read(1024 * 1024):
                        digest.update(chunk)
                    archived[entry.name] = digest.hexdigest()
                if archived != source_files:
                    raise ValueError('Open WebUI archive readback failed')
        os.replace(temporary, archive_path)
        directory_fd = os.open(backup_directory, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        # Detect source changes after the archive readback before issuing any
        # inventory or backup receipt.
        for relative, expected in source_files.items():
            current = source_root.parent / relative
            info = current.lstat()
            digest = hashlib.sha256()
            with current.open('rb') as stream:
                opened = os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                    raise ValueError('Open WebUI data changed after backup')
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
            if digest.hexdigest() != expected or info.st_mtime_ns != opened.st_mtime_ns:
                raise ValueError('Open WebUI data changed after backup')
        for relative, expected in source_directories.items():
            info = (source_root.parent / relative).lstat()
            if (info.st_dev, info.st_ino, info.st_mtime_ns) != expected:
                raise ValueError('Open WebUI directory changed after backup')
        database = source_root / 'webui.db'
        database_sha256 = source_files.get(database.relative_to(source_root.parent).as_posix())
        if not database_sha256:
            raise ValueError('Open WebUI database is absent from the verified archive')
        chroma = inventory(source_root / 'vector_db', require_private=False)
        return {'version': 1, 'archiveSha256': archive_sha256,
                'databaseSha256': database_sha256, 'chroma': chroma}
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def re_full_transaction(value: str) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r'[a-f0-9]{24}', value))


def re_full_archive_path(value: str) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r'[A-Za-z0-9_.\-/]+', value))


def reindex(source_path: Path, candidate_path: Path, embed: Callable, *, dimensions: int,
            batch_size: int = 32) -> dict:
    """Prepare a fresh candidate; caller owns all lifecycle and authorization.

    ``embed`` receives a list of source texts and returns one finite numeric
    vector per text, in order, from the independently verified target model.
    It must not log requests or responses. The receipt contains only counts
    and digests and must itself be stored as protected state.
    """
    if (not callable(embed) or type(dimensions) is not int or not 1 <= dimensions <= 65536
            or type(batch_size) is not int or not 1 <= batch_size <= 256):
        raise ValueError('invalid Chroma reindex parameters')
    source_path = private_directory(source_path, empty=False)
    candidate_path = private_directory(candidate_path, empty=True)
    if (source_path == candidate_path or source_path in candidate_path.parents
            or candidate_path in source_path.parents):
        raise ValueError('source and candidate Chroma stores overlap')
    import chromadb
    from chromadb import Settings

    settings = Settings(anonymized_telemetry=False)
    source = chromadb.PersistentClient(path=str(source_path), settings=settings)
    target = chromadb.PersistentClient(path=str(candidate_path), settings=settings)
    source_collections = source.list_collections()
    descriptors = [descriptor(collection) for collection in source_collections]
    if len({item['name'] for item in descriptors}) != len(descriptors):
        raise ValueError('duplicate Chroma collection')
    source_records = sum(collection.count() for collection in source_collections)
    verify_catalog(source_path, len(descriptors), source_records)
    results = []
    for item in sorted(descriptors, key=lambda value: value['name']):
        original = source.get_collection(name=item['name'], embedding_function=None)
        before = summary(original, batch_size=batch_size)
        # Open WebUI normally creates collections from metadata. Recreate in
        # that same mode and require the *entire* resulting schema and config
        # to match; custom schemas are left pending rather than downgraded.
        candidate = target.create_collection(name=item['name'], metadata=item['metadata'], embedding_function=None)
        initial = descriptor(candidate)
        if any(initial[key] != item[key] for key in ('name', 'metadata', 'configuration')):
            raise ValueError('candidate Chroma collection configuration differs')
        for ids, docs, metadata in enumerate_records(original, batch_size=batch_size):
            vectors = embed(docs)
            if (not isinstance(vectors, list) or len(vectors) != len(ids)
                    or any(not isinstance(vector, list) or len(vector) != dimensions
                           or any(type(number) not in (int, float) or not math.isfinite(number)
                                  for number in vector) for vector in vectors)):
                raise ValueError('embedding result does not match candidate model')
            candidate.add(ids=ids, documents=docs, metadatas=metadata, embeddings=vectors)
        # Chroma may infer metadata indexes while adding records; refresh the
        # collection handles before comparing the persisted schemas.
        after = summary(source.get_collection(name=item['name'], embedding_function=None), batch_size=batch_size)
        persisted = target.get_collection(name=item['name'], embedding_function=None)
        created = summary(persisted, batch_size=batch_size)
        if before != after or before != created:
            raise ValueError('Chroma source or candidate changed during reindex')
        verify_vectors(persisted, dimensions=dimensions, batch_size=batch_size)
        results.append(before)
    if len(target.list_collections()) != len(descriptors) or len(source.list_collections()) != len(descriptors):
        raise ValueError('Chroma collection inventory changed during reindex')
    verify_catalog(source_path, len(descriptors), source_records)
    verify_catalog(candidate_path, len(descriptors), source_records)
    # Only content hashes/counts leave this function, never collection names or text.
    return {'version': 1, 'collections': len(results), 'records': sum(item['count'] for item in results),
            'dimensions': dimensions, 'inventorySha256': hashlib.sha256(canonical(sorted(
                results, key=lambda value: (value['configurationSha256'], value['recordsSha256'])))).hexdigest()}


def protected_token(path: Path) -> str:
    path = Path(path)
    info = path.lstat()
    if (not path.is_absolute() or '..' in path.parts or stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 4096):
        raise ValueError('embedding credential file is unsafe')
    raw = path.read_bytes()
    if not raw or b'\n' in raw.rstrip(b'\n') or b'\r' in raw or len(raw.strip()) > 2048:
        raise ValueError('embedding credential file is invalid')
    token = raw.strip().decode('ascii', 'strict')
    if not re.fullmatch(r'(?:ai-ui-rag-migrate|ai-oc-migrate|ai-oc-model)-[A-Za-z0-9_-]{43}', token):
        raise ValueError('embedding credential has an unsupported owner-bound token format')
    return token


def agentgateway_embedder(token: str, model: str, dimensions: int, *, endpoint: str =
                          'http://agentgateway:4000/v1/embeddings', timeout: int = 300) -> Callable:
    """Build a quiet OpenAI-compatible callback for the scoped RAG job token."""
    parsed = urlsplit(endpoint)
    migration_token = token.startswith(('ai-ui-rag-migrate-', 'ai-oc-migrate-'))
    valid_model = (re.fullmatch(r'migration/embedding-[a-f0-9]{24}', model) if migration_token else
                   (re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}', model)
                    and not model.startswith('migration/')))
    if (parsed.scheme != 'http' or parsed.hostname != 'agentgateway' or parsed.port != 4000
            or parsed.path != '/v1/embeddings' or parsed.query or parsed.fragment
            or not valid_model
            or type(dimensions) is not int or not 1 <= dimensions <= 65536
            or not re.fullmatch(r'(?:ai-ui-rag-migrate|ai-oc-migrate|ai-oc-model)-[A-Za-z0-9_-]{43}', token)
            or type(timeout) is not int or not 1 <= timeout <= 600):
        raise ValueError('invalid protected embedding endpoint binding')

    def embed(texts: list[str]) -> list[list[float]]:
        if (not isinstance(texts, list) or not texts or len(texts) > 32
                or any(not isinstance(value, str) or len(value.encode('utf-8')) > 1024 * 1024 for value in texts)):
            raise ValueError('invalid embedding batch')
        body = json.dumps({'model': model, 'input': texts}, separators=(',', ':')).encode('utf-8')
        request = urllib.request.Request(endpoint, data=body, headers={
            'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
        }, method='POST')
        raw = None
        for attempt in range(10):
            try:
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    raw = response.read(16 * 1024 * 1024 + 1)
                    if response.status != 200 or len(raw) > 16 * 1024 * 1024:
                        raise ValueError('embedding backend response is invalid')
                break
            except urllib.error.HTTPError as error:
                # The bounded retry bridges only the short publish-after-task
                # start race; no other credential/model fallback is tried.
                if error.code not in (403, 503) or attempt == 9:
                    raise ValueError('authenticated embedding backend is unavailable') from None
                time.sleep(2)
            except (OSError, urllib.error.URLError) as error:
                raise ValueError('authenticated embedding backend is unavailable') from error
        if raw is None:
            raise ValueError('authenticated embedding backend is unavailable')
        try:
            result = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError('embedding backend response is invalid') from error
        rows = result.get('data') if isinstance(result, dict) else None
        if (not isinstance(rows, list) or len(rows) != len(texts)
                or any(not isinstance(row, dict) or type(row.get('index')) is not int for row in rows)
                or sorted(row['index'] for row in rows) != list(range(len(texts)))):
            raise ValueError('embedding backend inventory is invalid')
        ordered = sorted(rows, key=lambda row: row['index'])
        vectors = [row.get('embedding') for row in ordered]
        if (any(not isinstance(vector, list) or len(vector) != dimensions
                or any(type(number) not in (int, float) or not math.isfinite(number) for number in vector)
                for vector in vectors)):
            raise ValueError('embedding backend dimensions differ')
        return vectors
    return embed


def reindex_verified_snapshot(source_path: Path, candidate_path: Path, embed: Callable, *,
                              dimensions: int, expected_source_inventory_sha256: str) -> dict:
    if not re.fullmatch(r'[a-f0-9]{64}', expected_source_inventory_sha256):
        raise ValueError('invalid expected Chroma snapshot inventory')
    before = inventory(source_path, require_private=True)
    if before['inventorySha256'] != expected_source_inventory_sha256:
        raise ValueError('Chroma snapshot differs from its backup inventory')
    candidate = reindex(source_path, candidate_path, embed, dimensions=dimensions)
    after = inventory(source_path, require_private=True)
    candidate_inventory = inventory(candidate_path, require_private=True)
    if before != after or candidate['inventorySha256'] != candidate_inventory['inventorySha256']:
        raise ValueError('Chroma source or candidate changed after reindex')
    return {'version': 1, 'sourceInventorySha256': before['inventorySha256'],
            'candidateInventorySha256': candidate_inventory['inventorySha256'],
            'collections': candidate_inventory['collections'], 'records': candidate_inventory['records'],
            'dimensions': dimensions}


def extract_chroma_snapshot(archive_path: Path, work_directory: Path, expected_archive_sha256: str,
                           *, preserve_metadata: bool = False) -> Path:
    """Extract only the verified Chroma subtree from the Open WebUI archive."""
    archive_path, work_directory = Path(archive_path), Path(work_directory)
    if not re.fullmatch(r'[a-f0-9]{64}', expected_archive_sha256):
        raise ValueError('invalid Open WebUI archive digest')
    info = archive_path.lstat()
    if (not archive_path.is_absolute() or '..' in archive_path.parts or stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077):
        raise ValueError('Open WebUI archive is unsafe')
    digest = hashlib.sha256()
    with archive_path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    if digest.hexdigest() != expected_archive_sha256:
        raise ValueError('Open WebUI archive digest differs')
    work_directory = private_directory(work_directory, empty=True)
    source_root = work_directory / 'source'
    source_root.mkdir(mode=0o700)
    target_root = source_root / 'vector_db'
    seen: set[str] = set()
    directories: list[tuple[Path, tarfile.TarInfo]] = []
    total = 0
    with tarfile.open(archive_path, mode='r') as archive:
        for member in archive:
            try:
                name = PurePosixPath(member.name)
            except (TypeError, ValueError) as error:
                raise ValueError('Open WebUI archive path is invalid') from error
            if (name.is_absolute() or any(part in ('', '.', '..') for part in name.parts)
                    or not re.fullmatch(r'[A-Za-z0-9_.\-/]+', member.name)
                    or member.name in seen or not (member.isdir() or member.isfile())):
                raise ValueError('Open WebUI archive member is unsafe')
            seen.add(member.name)
            if name.parts[0] != 'server' or len(name.parts) < 2 or name.parts[1] != 'vector_db':
                continue
            relative = PurePosixPath(*name.parts[1:])
            target = source_root.joinpath(*relative.parts)
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=False)
                directories.append((target, member))
                continue
            if preserve_metadata and (member.mode & 0o7022 or member.uid > 2**31 - 1 or member.gid > 2**31 - 1):
                raise ValueError('Open WebUI snapshot has unsafe ownership or permissions')
            total += member.size
            if member.size < 0 or total > 1024 * 1024 * 1024 * 1024:
                raise ValueError('Open WebUI Chroma snapshot exceeds the supported archive size')
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            source = archive.extractfile(member)
            if source is None:
                os.close(descriptor)
                raise ValueError('Open WebUI Chroma snapshot file is unreadable')
            remaining = member.size
            with os.fdopen(descriptor, 'wb') as output, source:
                while remaining:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError('Open WebUI Chroma snapshot file is truncated')
                    output.write(chunk)
                    remaining -= len(chunk)
                output.flush()
                os.fsync(output.fileno())
                if preserve_metadata:
                    os.fchmod(output.fileno(), member.mode & 0o777)
                    os.fchown(output.fileno(), member.uid, member.gid)
    if preserve_metadata:
        for target, member in reversed(directories):
            if member.mode & 0o7022 or member.uid > 2**31 - 1 or member.gid > 2**31 - 1:
                raise ValueError('Open WebUI snapshot has unsafe ownership or permissions')
            os.chmod(target, member.mode & 0o777, follow_symlinks=False)
            os.chown(target, member.uid, member.gid, follow_symlinks=False)
    if not target_root.is_dir() or target_root.is_symlink():
        raise ValueError('Open WebUI backup has no Chroma snapshot')
    return target_root if preserve_metadata else private_directory(target_root, empty=False)


def main(argv=None) -> int:
    """One-off Open WebUI image entry point for verified backup and reindex."""
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest='operation', required=True)
    backup = subparsers.add_parser('backup')
    backup.add_argument('--source-root', type=Path, required=True)
    backup.add_argument('--backup-directory', type=Path, required=True)
    backup.add_argument('--transaction-id', required=True)
    candidate = subparsers.add_parser('candidate')
    candidate.add_argument('--archive-path', type=Path, required=True)
    candidate.add_argument('--work-directory', type=Path, required=True)
    candidate.add_argument('--archive-sha256', required=True)
    candidate.add_argument('--candidate-path', type=Path, required=True)
    candidate.add_argument('--token-file', type=Path, required=True)
    candidate.add_argument('--model', required=True)
    candidate.add_argument('--dimensions', required=True, type=int)
    candidate.add_argument('--source-inventory-sha256', required=True)
    probe = subparsers.add_parser('probe')
    probe.add_argument('--token-file', type=Path, required=True)
    probe.add_argument('--model', required=True)
    probe.add_argument('--dimensions', required=True, type=int)
    verify = subparsers.add_parser('verify')
    verify.add_argument('--archive-path', type=Path, required=True)
    verify.add_argument('--work-directory', type=Path, required=True)
    verify.add_argument('--archive-sha256', required=True)
    verify.add_argument('--candidate-path', type=Path, required=True)
    verify.add_argument('--source-inventory-sha256', required=True)
    verify.add_argument('--candidate-inventory-sha256', required=True)
    verify.add_argument('--dimensions', required=True, type=int)
    args = parser.parse_args(argv)
    if args.operation == 'backup':
        receipt = backup_and_inventory(args.source_root, args.backup_directory, args.transaction_id)
        prefix = 'AI_STAND_OPENWEBUI_BACKUP='
    elif args.operation == 'probe':
        token = protected_token(args.token_file)
        model = args.model
        if (not isinstance(model, str) or type(args.dimensions) is not int
                or not 1 <= args.dimensions <= 65536):
            raise ValueError('invalid owner embedding probe binding')
        vector = agentgateway_embedder(token, model, args.dimensions)(['ai-stand owner embedding verification probe'])[0]
        if len(vector) != args.dimensions:
            raise ValueError('owner embedding probe dimensions differ')
        receipt = {'version': 1, 'model': model, 'dimensions': args.dimensions,
                   'authenticatedInference': True}
        prefix = 'AI_STAND_EMBEDDING_PROBE='
    elif args.operation == 'candidate':
        token = protected_token(args.token_file)
        embed = agentgateway_embedder(token, args.model, args.dimensions)
        # Prove the exact authenticated temporary route even when Chroma is
        # empty and reindex() therefore has no document batch to submit.
        probe = embed(['ai-stand embedding migration probe'])
        if (not isinstance(probe, list) or len(probe) != 1 or not isinstance(probe[0], list)
                or len(probe[0]) != args.dimensions):
            raise ValueError('authenticated embedding probe differs from candidate dimensions')
        source = extract_chroma_snapshot(args.archive_path, args.work_directory, args.archive_sha256)
        try:
            receipt = reindex_verified_snapshot(source, args.candidate_path, embed,
                                                dimensions=args.dimensions,
                                                expected_source_inventory_sha256=args.source_inventory_sha256)
            receipt['authenticatedInferenceProbe'] = True
        finally:
            work = private_directory(args.work_directory, empty=False)
            shutil.rmtree(work)
        prefix = 'AI_STAND_CHROMA_CANDIDATE='
    else:
        if (not re.fullmatch(r'[a-f0-9]{64}', args.source_inventory_sha256)
                or not re.fullmatch(r'[a-f0-9]{64}', args.candidate_inventory_sha256)
                or type(args.dimensions) is not int or not 1 <= args.dimensions <= 65536):
            raise ValueError('invalid Chroma verification binding')
        source_path = extract_chroma_snapshot(args.archive_path, args.work_directory, args.archive_sha256)
        try:
            source = inventory(source_path, require_private=True)
            candidate_value = inventory(args.candidate_path, require_private=True)
            if (source['inventorySha256'] != args.source_inventory_sha256
                    or candidate_value['inventorySha256'] != args.candidate_inventory_sha256
                    or source['collections'] != candidate_value['collections']
                    or source['records'] != candidate_value['records']
                    or candidate_value['dimensions'] not in (None, args.dimensions)):
                raise ValueError('Chroma candidate differs from its verified archive source')
            receipt = {'version': 1, 'sourceInventorySha256': source['inventorySha256'],
                       'candidateInventorySha256': candidate_value['inventorySha256'],
                       'collections': candidate_value['collections'], 'records': candidate_value['records'],
                       'dimensions': args.dimensions}
        finally:
            work = private_directory(args.work_directory, empty=False)
            shutil.rmtree(work)
        prefix = 'AI_STAND_CHROMA_VERIFIED='
    # No paths, records, prompts, metadata values or credentials are emitted.
    print(prefix + json.dumps(receipt, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
