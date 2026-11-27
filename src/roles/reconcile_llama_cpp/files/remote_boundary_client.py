"""Bounded SSH channel to a read-only, lock-holding tenant-node boundary."""
from __future__ import annotations

from pathlib import PurePosixPath
import json
import os
import re
import select
import shlex
import subprocess
import time


class RemoteBoundaryError(RuntimeError):
    pass


class RemoteBoundary:
    def __init__(self, *, host: str, user: str, repo: str, storage: str,
                 tenant_stack: str = 'ai-stand-openclaw', ssh: str = 'ssh', timeout: int = 30):
        if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', host)
                or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user)
                or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', tenant_stack)
                or type(timeout) is not int or not 1 <= timeout <= 120):
            raise RemoteBoundaryError('invalid tenant boundary endpoint')
        for path in (repo, storage):
            parsed = PurePosixPath(path)
            if not parsed.is_absolute() or '..' in parsed.parts or str(parsed) != path:
                raise RemoteBoundaryError('invalid tenant boundary path')
        script = repo + '/reconciles/llama-cpp/model-catalog/release_remote_boundary.py'
        command = ['sudo', '-n', 'python3', '-B', '-u', script, '--storage', storage, '--tenant-stack', tenant_stack]
        self.command = [ssh, '-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                        '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2',
                        user + '@' + host, ' '.join(shlex.quote(value) for value in command)]
        self.timeout = timeout
        self.process = None
        self.pending = b''

    def __enter__(self):
        self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, bufsize=0)
        try:
            self.snapshot()
        except Exception:
            self.close()
            raise
        return self

    def snapshot(self) -> dict:
        process = self.process
        if process is None or process.poll() is not None or process.stdin is None or process.stdout is None:
            raise RemoteBoundaryError('tenant boundary channel is unavailable')
        try:
            process.stdin.write(b'snapshot\n')
            process.stdin.flush()
            deadline = time.monotonic() + self.timeout
            while b'\n' not in self.pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                    raise RemoteBoundaryError('tenant boundary response timed out')
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    raise RemoteBoundaryError('tenant boundary channel closed')
                self.pending += chunk
                if len(self.pending) > 1024 * 1024:
                    raise RemoteBoundaryError('tenant boundary response exceeded limit')
            line, self.pending = self.pending.split(b'\n', 1)
            value = json.loads(line)
        except (OSError, ValueError, BrokenPipeError) as error:
            raise RemoteBoundaryError('tenant boundary response is unavailable') from error
        if (not isinstance(value, dict) or set(value) != {'status', 'tenants', 'releaseSha256'}
                or value['status'] != 'ok' or not isinstance(value['tenants'], dict)
                or not re.fullmatch(r'[a-f0-9]{64}', str(value['releaseSha256']))
                or process.poll() is not None):
            raise RemoteBoundaryError('tenant boundary did not attest a live snapshot')
        return {'tenants': value['tenants'], 'releaseSha256': value['releaseSha256']}

    def close(self):
        process = self.process
        if process is None:
            return
        try:
            if process.poll() is None and process.stdin:
                try:
                    process.stdin.write(b'exit\n')
                    process.stdin.flush()
                except OSError:
                    pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        finally:
            for stream in (process.stdin, process.stdout):
                if stream:
                    stream.close()
            self.process = None

    def __exit__(self, *_):
        self.close()
