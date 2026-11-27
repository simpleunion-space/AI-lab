"""Owner-bound, additive SSH public-key registration helpers for Gitea."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable


UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,38}")
SECRET = re.compile(r"[A-Za-z0-9._~+/-]{8,4096}")
MAX_RESPONSE = 2 * 1024 * 1024


class KeySyncError(RuntimeError):
    pass


def read_token(path: Path) -> str:
    try:
        token = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise KeySyncError(f"credential file {path.name} is unavailable") from None
    if not SECRET.fullmatch(token):
        raise KeySyncError(f"credential file {path.name} is malformed")
    return token


def parse_public_key(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 8192:
        raise KeySyncError("public key is invalid")
    # Coder's native API returns an OpenSSH key with a trailing newline.
    if value.endswith("\r\n"):
        value = value[:-2]
    elif value.endswith("\n"):
        value = value[:-1]
    if "\n" in value or "\r" in value:
        raise KeySyncError("public key is invalid")
    fields = value.strip().split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise KeySyncError("only Ed25519 public keys are supported")
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except (ValueError, base64.binascii.Error):
        raise KeySyncError("public key is malformed") from None
    name = b"ssh-ed25519"
    prefix = struct.pack(">I", len(name)) + name + struct.pack(">I", 32)
    if len(blob) != len(prefix) + 32 or not blob.startswith(prefix):
        raise KeySyncError("public key is not a valid Ed25519 key")
    return f"ssh-ed25519 {fields[1]}"


def fingerprint(public_key: str) -> str:
    blob = base64.b64decode(parse_public_key(public_key).split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


class Api:
    def __init__(self, name: str, base: str, token_file: Path, *, header: str,
                 prefix: str = "", timeout: int = 15,
                 token_reader: Callable[[], str] | None = None):
        if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", base.rstrip("/")):
            raise KeySyncError(f"{name} URL is invalid")
        self.name, self.base, self.token_file = name, base.rstrip("/"), token_file
        self.header, self.prefix, self.timeout = header, prefix, timeout
        self.token_reader = token_reader

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        token = self.token_reader() if self.token_reader is not None else read_token(self.token_file)
        headers = {"Accept": "application/json", self.header: self.prefix + token}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = response.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise KeySyncError(f"{self.name} {method} request failed with HTTP {error.code}") from None
        except (OSError, ValueError):
            raise KeySyncError(f"{self.name} API is unavailable") from None
        if len(payload) > MAX_RESPONSE:
            raise KeySyncError(f"{self.name} response exceeds the size limit")
        if not payload:
            return None
        try:
            return json.loads(payload)
        except (UnicodeError, json.JSONDecodeError):
            raise KeySyncError(f"{self.name} returned invalid JSON") from None


def authentik_group_members(api: Api, group_name: str) -> list[dict[str, Any]]:
    """Read complete group membership through the Authentik v3 API."""
    if not isinstance(group_name, str) or not group_name or len(group_name) > 255:
        raise KeySyncError("Authentik group name is invalid")

    def pages(path: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        total: int | None = None
        for page in range(1, 51):
            response = api.request("GET", f"{path}&page={page}&page_size=100")
            if not isinstance(response, dict) or not isinstance(response.get("results"), list):
                raise KeySyncError("Authentik inventory is unavailable")
            batch = response["results"]
            pagination = response.get("pagination")
            if (any(not isinstance(row, dict) for row in batch) or not isinstance(pagination, dict)
                    or type(pagination.get("count")) is not int or pagination["count"] < 0):
                raise KeySyncError("Authentik inventory is incomplete")
            if total is not None and total != pagination["count"]:
                raise KeySyncError("Authentik inventory changed during paging")
            total = pagination["count"]
            rows.extend(batch)
            if len(rows) == total:
                return rows
            if not batch or len(rows) > total:
                raise KeySyncError("Authentik inventory changed during paging")
        raise KeySyncError("Authentik inventory exceeded its page limit")

    groups = pages("/api/v3/core/groups/?name=" + urllib.parse.quote(group_name, safe=""))
    matches = [row for row in groups if row.get("name") == group_name]
    if len(matches) != 1 or not isinstance(matches[0].get("pk"), str):
        raise KeySyncError("Authentik membership group is missing or ambiguous")
    group_pk = matches[0]["pk"].lower()
    if not UUID.fullmatch(group_pk):
        raise KeySyncError("Authentik membership group identity is invalid")
    return pages("/api/v3/core/users/?groups_by_pk=" + urllib.parse.quote(group_pk, safe=""))


def safe_catalog_path(root: Path, owner: str) -> Path:
    if not UUID.fullmatch(owner):
        raise KeySyncError("SSH key catalog owner is invalid")
    path = root / f"{owner}.json"
    try:
        root.mkdir(mode=0o755, parents=True, exist_ok=True)
        info = root.lstat()
    except OSError:
        raise KeySyncError("SSH key catalog directory is unavailable") from None
    if not root.is_dir() or root.is_symlink() or info.st_mode & 0o022:
        raise KeySyncError("SSH key catalog directory has unsafe permissions")
    return path


def write_catalog(root: Path, owner: str, record: dict[str, Any]) -> Path:
    key = parse_public_key(record.get("publicKey"))
    if (record.get("subject") != owner or record.get("version") != 1
            or record.get("source") not in {"coder", "openclaw"}):
        raise KeySyncError("SSH key catalog identity is inconsistent")
    if not isinstance(record.get("login"), str) or not LOGIN.fullmatch(record["login"]):
        raise KeySyncError("SSH key catalog login is invalid")
    record = {**record, "publicKey": key, "fingerprint": fingerprint(key)}
    path = safe_catalog_path(root, owner)
    data = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        fd, temp_name = tempfile.mkstemp(prefix=".key-", dir=root)
        try:
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "wb") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temp_name, path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
    except OSError:
        raise KeySyncError("SSH key catalog could not be written") from None
    return path


def read_catalog(path: Path, expected_source: str | None = None) -> dict[str, Any]:
    try:
        info = path.lstat()
        if path.is_symlink() or not path.is_file() or info.st_mode & 0o022 or info.st_size > 16384:
            raise ValueError
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        raise KeySyncError("SSH key catalog record is unavailable or unsafe") from None
    if not isinstance(value, dict) or value.get("version") != 1:
        raise KeySyncError("SSH key catalog schema is invalid")
    if value.get("source") not in {"coder", "openclaw"} or (
            expected_source is not None and value.get("source") != expected_source):
        raise KeySyncError("SSH key catalog source is inconsistent")
    value["publicKey"] = parse_public_key(value.get("publicKey"))
    if not isinstance(value.get("subject"), str) or not UUID.fullmatch(value["subject"]):
        raise KeySyncError("SSH key catalog owner is invalid")
    if not isinstance(value.get("login"), str) or not LOGIN.fullmatch(value["login"]):
        raise KeySyncError("SSH key catalog login is invalid")
    if path.stem != value["subject"]:
        raise KeySyncError("SSH key catalog filename does not match its owner")
    return value


def gitea_list(api: Api, path: str) -> list[dict[str, Any]]:
    """Read all Gitea pages, including installations with a lower API page limit."""
    rows: list[dict[str, Any]] = []
    pages_seen: set[str] = set()
    for page in range(1, 101):
        separator = "&" if "?" in path else "?"
        batch = api.request("GET", f"{path}{separator}page={page}&limit=50")
        if not isinstance(batch, list) or any(not isinstance(row, dict) for row in batch):
            raise KeySyncError("Gitea inventory is unavailable")
        if not batch:
            return rows
        digest = hashlib.sha256(json.dumps(batch, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if digest in pages_seen:
            raise KeySyncError("Gitea returned a repeated inventory page")
        pages_seen.add(digest)
        rows.extend(batch)
    raise KeySyncError("Gitea inventory exceeded its page limit")


def register_additively(api: Api, login: str, subject: str, public_key: str, source: str) -> str:
    """Add a missing key for exactly one Gitea account; preserve every existing key."""
    if not LOGIN.fullmatch(login) or not UUID.fullmatch(subject) or source not in {"coder", "openclaw"}:
        raise KeySyncError("Gitea key owner identity is invalid")
    key = parse_public_key(public_key)
    quoted = urllib.parse.quote(login, safe="")
    keys = gitea_list(api, f"/api/v1/users/{quoted}/keys")
    if any(isinstance(row.get("key"), str) and " ".join(row["key"].split()[:2]) == key for row in keys):
        return "verified"
    title = f"ai-stand {source} key [{subject}]"
    result = api.request("POST", f"/api/v1/admin/users/{quoted}/keys", {"title": title, "key": key, "read_only": False})
    if not isinstance(result, dict) or parse_public_key(result.get("key")) != key:
        raise KeySyncError("Gitea did not confirm the owner-scoped key")
    verified = gitea_list(api, f"/api/v1/users/{quoted}/keys")
    if not any(row.get("title") == title and isinstance(row.get("key"), str)
               and " ".join(row["key"].split()[:2]) == key for row in verified):
        raise KeySyncError("registered Gitea key could not be verified")
    return "registered"
