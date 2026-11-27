"""Shared, read-only installation checks with safe status output."""
from __future__ import annotations

import base64
import os
import subprocess


def ssh_python(node: dict, source: str, payload: str, *, timeout: int = 45) -> tuple[bool, str]:
    host = node.get('hostname', '')
    user = node.get('sshUser', '')
    if not host or not user or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_' for c in host + user):
        return False, 'invalid node identity'
    encoded = base64.urlsafe_b64encode(payload.encode('utf-8')).decode('ascii')
    local_host = os.environ.get('AI_STAND_CHECK_LOCAL_HOST', '').strip().lower()
    if os.name == 'posix' and local_host == host.lower():
        # A check runner on a stand node should not SSH back into itself: its
        # own host key may not be pinned in the setup account's known_hosts.
        # This opt-in is exact-match only; other nodes still use strict SSH.
        command = ['sudo', '-n', 'python3', '-B', '-', encoded]
    else:
        # Use the forwarded agent for peer checks from an installation node.
        command = ['ssh', '-A', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                   '-o', 'IdentityFile=none', '-o', 'StrictHostKeyChecking=yes']
        command += [f'{user}@{host}', 'sudo', '-n', 'python3', '-B', '-', encoded]
    try:
        result = subprocess.run(command, input=source, text=True, capture_output=True,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False, 'SSH unavailable or timed out'
    if result.returncode:
        return False, 'remote check failed'
    return True, result.stdout


def report(component: str, node: str, name: str, passed: bool | None,
           reason: str | None = None) -> None:
    status = 'SKIP' if passed is None else ('PASS' if passed else 'FAIL')
    suffix = f' reason={reason}' if reason else ''
    print(f'{status} {component} {node} {name}{suffix}', flush=True)
