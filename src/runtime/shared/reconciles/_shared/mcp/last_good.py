"""Protected, owner-bound last applied MCP connections.

This private snapshot is not an Agentgateway manifest.  It contains credentials
and must never be returned by a status endpoint or included in logs.
"""
from __future__ import annotations

import base64
import copy
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from .connection_catalog import KINDS

_SUBJECT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_MAX_BYTES = 16 * 1024 * 1024


class SnapshotError(ValueError):
    """Safe-to-log snapshot error without stored values."""


def _parent(path: Path) -> None:
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise SnapshotError("unsafe MCP snapshot path")
    info = path.parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise SnapshotError("MCP snapshot directory must be root-owned 0700")


def _owner(subject, uid):
    return (isinstance(subject, str) and bool(_SUBJECT.fullmatch(subject))
            and isinstance(uid, str) and 0 < len(uid) <= 256)


def encode_connections(connections):
    if not isinstance(connections, dict) or set(connections) != set(KINDS):
        raise SnapshotError("invalid MCP connections")
    result = {}
    for kind, entries in connections.items():
        if not isinstance(entries, list):
            raise SnapshotError("invalid MCP connections")
        saved = []
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("kind") != kind:
                raise SnapshotError("invalid MCP connection")
            value = entry.get("credentialBytes")
            if not isinstance(value, bytes) or not value or len(value) > 65536:
                raise SnapshotError("invalid MCP credentials")
            item = copy.deepcopy(entry)
            item["credentialBytes"] = base64.b64encode(value).decode("ascii")
            saved.append(item)
        result[kind] = saved
    return result


def decode_connections(connections):
    if not isinstance(connections, dict) or set(connections) != set(KINDS):
        raise SnapshotError("invalid MCP snapshot connections")
    result = {}
    for kind, entries in connections.items():
        if not isinstance(entries, list):
            raise SnapshotError("invalid MCP snapshot connections")
        decoded = []
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("kind") != kind:
                raise SnapshotError("invalid MCP snapshot connection")
            item = copy.deepcopy(entry)
            try:
                value = base64.b64decode(item["credentialBytes"], validate=True)
            except (KeyError, ValueError, TypeError):
                raise SnapshotError("invalid MCP snapshot credentials") from None
            if not value or len(value) > 65536:
                raise SnapshotError("invalid MCP snapshot credentials")
            item["credentialBytes"] = value
            decoded.append(item)
        result[kind] = decoded
    return result


def validate(snapshot):
    if (not isinstance(snapshot, dict) or set(snapshot) != {"version", "issuer", "serviceUid", "manifestPayloadSha256", "mcp", "providers", "users"}
            or type(snapshot.get("version")) is not int or snapshot["version"] != 1
            or not isinstance(snapshot.get("issuer"), str) or not snapshot["issuer"].startswith("https://")
            or not isinstance(snapshot.get("serviceUid"), str) or not snapshot["serviceUid"]
            or not isinstance(snapshot.get("manifestPayloadSha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", snapshot["manifestPayloadSha256"])
            or not isinstance(snapshot.get("mcp"), dict) or not isinstance(snapshot.get("providers"), dict)
            or not isinstance(snapshot.get("users"), dict)):
        raise SnapshotError("invalid MCP snapshot")
    for subject, user in snapshot["users"].items():
        if (not isinstance(user, dict) or set(user) != {"uid", "connections"}
                or not _owner(subject, user.get("uid"))):
            raise SnapshotError("invalid MCP snapshot owner")
        decode_connections(user["connections"])
    return snapshot


def read(path):
    path = Path(path)
    _parent(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise SnapshotError("MCP snapshot must be root-owned 0600")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(_MAX_BYTES + 1)
        if len(data) > _MAX_BYTES:
            raise SnapshotError("MCP snapshot is too large")
        try:
            return validate(json.loads(data))
        except (ValueError, UnicodeError):
            raise SnapshotError("invalid MCP snapshot") from None
    finally:
        os.close(fd)


def read_intent(path):
    """Read the write-ahead journal without following an untrusted link."""
    path = Path(path)
    _parent(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise SnapshotError("MCP update intent must be root-owned 0600")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(_MAX_BYTES + 1)
        if len(data) > _MAX_BYTES:
            raise SnapshotError("MCP update intent is too large")
        try:
            value = json.loads(data)
        except (ValueError, UnicodeError):
            raise SnapshotError("invalid MCP update intent") from None
        required = {"version", "issuer", "serviceUid", "previous", "desiredPayloadSha256"}
        if (not isinstance(value, dict) or not required.issubset(value)
                or set(value) - (required | {"recoveryPayloadSha256"})
                or type(value.get("version")) is not int or value["version"] != 1
                or not isinstance(value.get("issuer"), str) or not isinstance(value.get("serviceUid"), str)
                or not isinstance(value.get("previous"), dict)
                or not isinstance(value.get("desiredPayloadSha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", value["desiredPayloadSha256"])
                or ("recoveryPayloadSha256" in value and (not isinstance(value["recoveryPayloadSha256"], str)
                    or not re.fullmatch(r"[a-f0-9]{64}", value["recoveryPayloadSha256"])))):
            raise SnapshotError("invalid MCP update intent")
        return value
    finally:
        os.close(fd)


def write(path, snapshot):
    path = Path(path)
    _parent(path)
    data = serialize(snapshot)
    if path.exists():
        read(path)
    fd, temporary = tempfile.mkstemp(prefix=".mcp-last-good-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def serialize(snapshot):
    """Validate capacity before any service mutation."""
    validate(snapshot)
    data = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(data) > _MAX_BYTES:
        raise SnapshotError("MCP snapshot is too large")
    return data


def owner_connections(snapshot, issuer, subject, uid):
    if not snapshot or snapshot.get("issuer") != issuer or not _owner(subject, uid):
        return None
    entry = snapshot["users"].get(subject)
    if not isinstance(entry, dict) or entry.get("uid") != uid:
        return None
    return decode_connections(entry["connections"])
