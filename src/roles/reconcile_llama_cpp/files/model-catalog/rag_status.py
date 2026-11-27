#!/usr/bin/env python3
"""Read-only Open WebUI RAG dependency indication; never approves a swap."""
import json
import os
from pathlib import Path
import sqlite3
import sys
from urllib.parse import quote


TABLES = ('knowledge', 'knowledge_file', 'file', 'memory')


def chroma_status(root: Path, *, remote: bool, backend: str) -> dict:
    result = {'backend': backend, 'inventory': 'unavailable', 'collections': None,
              'embeddings': None, 'files': None, 'symlinks': None}
    if backend != 'chroma' or remote:
        result['inventory'] = 'remote_or_other_backend'
        return result
    try:
        if not root.is_dir() or root.is_symlink():
            raise ValueError('Chroma storage is unavailable')
        files = links = directories = 0
        for current, dirs, names in os.walk(root, followlinks=False,
                                            onerror=lambda error: (_ for _ in ()).throw(error)):
            directories += len(dirs)
            for name in dirs + names:
                path = Path(current) / name
                if path.is_symlink():
                    links += 1
                elif path.is_file():
                    files += 1
            if files + links + directories > 100000:
                raise ValueError('Chroma inventory exceeds bounded limit')
        database = root / 'chroma.sqlite3'
        if not database.is_file() or database.is_symlink():
            raise ValueError('Chroma catalog is unavailable')
        db = sqlite3.connect('file:' + quote(os.fspath(database), safe='/') + '?mode=ro', uri=True, timeout=5)
        try:
            db.execute('pragma query_only=ON')
            db.execute('BEGIN')
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {'collections', 'embeddings'}.issubset(tables):
                raise ValueError('Chroma catalog schema is unavailable')
            collections = db.execute('SELECT COUNT(*) FROM collections').fetchone()[0]
            embeddings = db.execute('SELECT COUNT(*) FROM embeddings').fetchone()[0]
            db.rollback()
        finally:
            db.close()
        result.update(inventory='partial_read_only', collections=collections, embeddings=embeddings,
                      files=files, symlinks=links)
    except (OSError, ValueError, sqlite3.Error):
        pass
    return result


def status(database: Path | None, *, chroma_root: Path | None = None, remote: bool = False,
           backend: str = 'chroma') -> dict:
    # A zero SQL count does not establish that the vector store has no data:
    # orphaned file collections, external backends and transient writes may
    # exist. Therefore every outcome remains pending until independent vector
    # inventory, reindex, cutover and rollback proofs have been implemented.
    result = {'status': 'pending', 'embeddingSwitchAllowed': False,
              'reason': 'rag_vector_inventory_and_reindex_not_verified', 'counts': None}
    try:
        if database is None or not database.is_absolute() or not database.is_file() or database.is_symlink():
            raise ValueError('database is missing or not a regular file')
        uri = 'file:' + quote(os.fspath(database), safe='/') + '?mode=ro'
        db = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            db.execute('pragma query_only=ON')
            db.execute('BEGIN')
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not set(TABLES).issubset(tables):
                raise ValueError('expected Open WebUI tables are unavailable')
            counts = {name: db.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0] for name in TABLES}
            db.rollback()
        finally:
            db.close()
        result['counts'] = counts
        result['detectedSqlDependencies'] = any(counts.values())
    except (OSError, ValueError, sqlite3.Error):
        result['reason'] = 'openwebui_sql_inventory_unavailable'
        result['detectedSqlDependencies'] = None
    root = chroma_root or ((database.parent / 'vector_db') if database is not None else None)
    result['vectorStore'] = (chroma_status(root, remote=remote, backend=backend) if root is not None
                             else {'backend': backend, 'inventory': 'unavailable', 'collections': None,
                                   'embeddings': None, 'files': None, 'symlinks': None})
    return result


if __name__ == '__main__':
    # The path is fixed by the pinned Open WebUI container; it is never
    # derived from user input and neither SQL data nor credentials are logged.
    data_dir = Path(os.environ.get('DATA_DIR', '/app/backend/data'))
    slim = os.environ.get('USE_SLIM_DOCKER', 'false').lower() == 'true'
    backend = os.environ.get('VECTOR_DB', 'pgvector' if slim else 'chroma').lower()
    remote = bool(os.environ.get('CHROMA_HTTP_HOST', ''))
    # Do not guess whether an explicit DATABASE_URL/DATABASE_TYPE is an alias
    # for this file. A different SQLite, SQLCipher or PostgreSQL backend may
    # be live while an obsolete webui.db remains on the mounted volume.
    sql_path = None if os.environ.get('DATABASE_URL') or os.environ.get('DATABASE_TYPE') else data_dir / 'webui.db'
    print(json.dumps(status(sql_path, chroma_root=data_dir / 'vector_db',
                            remote=remote, backend=backend), separators=(',', ':')))
