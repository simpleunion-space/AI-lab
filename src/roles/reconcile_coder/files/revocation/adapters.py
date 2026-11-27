#!/usr/bin/env python3
"""Narrow Coder 2.38.0 API and read-only key-inventory adapters.

Not connected to production: setup must provision a dedicated owner and a
Postgres role limited to id, user_id, login_type on api_keys. Coder's OIDC
debug endpoint is version-specific; update this adapter only after native test.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from reconcile import RevokeError, canonical_uuid


def protected_file(path):
    path = Path(path)
    if not path.is_absolute():
        raise RevokeError('secret path must be absolute')
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise RevokeError('secret must be a root-owned regular file mode 0600')
    for parent in path.parents:
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise RevokeError('untrusted secret parent directory')
    return path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class CoderAPI:
    def __init__(self, base_url, issuer, token_file, *, opener=None, allow_fixture_http=False):
        url = urllib.parse.urlsplit(base_url)
        if (url.scheme not in (('https', 'http') if allow_fixture_http else ('https',))
                or not url.hostname or url.username or url.password or url.path not in ('', '/')
                or url.query or url.fragment):
            raise RevokeError('invalid Coder API base URL')
        self.base = base_url.rstrip('/')
        self.issuer = issuer
        self.token_path = protected_file(token_file)
        self.opener = opener or urllib.request.build_opener(NoRedirect())

    def request(self, method, path, payload=None, expected=(200,)):
        if not path.startswith('/api/v2/') or '\r' in path or '\n' in path:
            raise RevokeError('invalid Coder API path')
        token = protected_file(self.token_path).read_text(encoding='ascii').strip()
        if not re.fullmatch(r'[A-Za-z0-9_-]{16,256}', token):
            raise RevokeError('invalid technical Coder credential')
        data = None if payload is None else json.dumps(payload, separators=(',', ':')).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={'Coder-Session-Token': token, 'Content-Type': 'application/json'})
        try:
            with self.opener.open(req, timeout=10) as resp:
                if resp.status not in expected:
                    raise RevokeError('Coder returned unexpected status')
                raw = resp.read(1048577)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RevokeError('Coder API request failed') from exc
        if len(raw) > 1048576:
            raise RevokeError('Coder API response too large')
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise RevokeError('invalid Coder API response') from exc

    def me(self): return self.request('GET', '/api/v2/users/me')
    def user(self, uid): return self.request('GET', '/api/v2/users/' + canonical_uuid(uid))
    def roles(self, uid):
        body = self.request('GET', '/api/v2/users/' + canonical_uuid(uid) + '/roles')
        if not isinstance(body, dict) or not isinstance(body.get('roles'), list):
            raise RevokeError('invalid Coder roles')
        return body['roles']
    def put_roles(self, uid, roles):
        self.request('PUT', '/api/v2/users/' + canonical_uuid(uid) + '/roles', {'roles': roles})
    def suspend(self, uid):
        self.request('PUT', '/api/v2/users/' + canonical_uuid(uid) + '/status/suspend')
    def delete_key(self, uid, key):
        if not re.fullmatch(r'[A-Za-z0-9]{1,64}', key):
            raise RevokeError('invalid key id')
        self.request('DELETE', '/api/v2/users/' + canonical_uuid(uid) + '/keys/' + key, expected=(204,))
    def identity(self, uid):
        result = self.request('GET', '/api/v2/debug/' + canonical_uuid(uid) + '/debug-link')
        if not isinstance(result, dict):
            raise RevokeError('invalid Coder OIDC link')
        signed = result.get('id_token_claims')
        merged = result.get('merged_claims')
        info = result.get('user_info_claims')
        if (not isinstance(signed, dict) or not isinstance(merged, dict) or not isinstance(info, dict)
                or signed.get('iss') != self.issuer or merged.get('iss') != self.issuer
                or signed.get('sub') != merged.get('sub') or signed.get('sub') != info.get('sub')):
            raise RevokeError('Coder issuer or subject link mismatch')
        return self.issuer, canonical_uuid(signed.get('sub'))

    def workspaces(self, uid):
        uid = canonical_uuid(uid)
        found, seen = [], set()
        offset = 0
        while True:
            # Coder 2.38.0 interprets owner: as a username, not an immutable
            # UUID. Enumerate the full owner-visible inventory and match the
            # returned owner_id instead of relying on a mutable username.
            query = urllib.parse.urlencode({'limit': 100, 'offset': offset})
            body = self.request('GET', '/api/v2/workspaces?' + query)
            if not isinstance(body, dict) or not isinstance(body.get('workspaces'), list):
                raise RevokeError('invalid Coder workspace inventory')
            page = body['workspaces']
            for row in page:
                if not isinstance(row, dict):
                    raise RevokeError('invalid workspace record')
                wid = canonical_uuid(row.get('id'))
                canonical_uuid(row.get('owner_id'))
                if wid in seen:
                    raise RevokeError('duplicate workspace inventory')
                seen.add(wid)
                if row['owner_id'] == uid:
                    found.append(row)
            if len(seen) > 10000:
                raise RevokeError('duplicate or oversized workspace inventory')
            if len(page) < 100:
                break
            offset += len(page)
        return found

    def stop_workspace(self, workspace_id):
        return self.request('POST', '/api/v2/workspaces/' + canonical_uuid(workspace_id) + '/builds',
                            {'transition': 'stop'}, expected=(201,))


class ReadOnlyKeyInventory:
    def __init__(self, service_file, service_name):
        self.service_file = protected_file(service_file)
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', service_name):
            raise RevokeError('invalid PostgreSQL service name')
        self.service_name = service_name

    def ids_and_types(self, uid):
        uid = canonical_uuid(uid)
        # PostgreSQL does not support parameter binding in psql -c; strict UUID
        # normalization above makes this the only permitted literal.
        query = ("BEGIN READ ONLY; SELECT id, login_type FROM api_keys WHERE user_id='"
                 + uid + "'::uuid ORDER BY id; COMMIT;")
        env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'PGSERVICEFILE': str(protected_file(self.service_file)),
               'PGSERVICE': self.service_name,
               'PGOPTIONS': '-c default_transaction_read_only=on -c statement_timeout=5000'}
        try:
            done = subprocess.run(['psql', '-X', '-qAt', '-F', '\t', '-v', 'ON_ERROR_STOP=1'],
                                  input=query, text=True, capture_output=True, timeout=10,
                                  check=True, env=env)
        except (subprocess.SubprocessError, OSError) as exc:
            raise RevokeError('read-only Coder key inventory failed') from exc
        result = []
        for row in done.stdout.splitlines():
            values = row.split('\t')
            if len(values) != 2:
                raise RevokeError('invalid Coder key inventory response')
            result.append(tuple(values))
        return result
