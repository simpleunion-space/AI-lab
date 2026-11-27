"""Read Authentik identities and construct backend-owned credential references."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .state import KINDS as CONNECTION_KINDS, OwnerStateError

SUBJECT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


@dataclass(frozen=True)
class Settings:
    authentik_address: str
    authentik_api_token_file: Path
    authentik_group: str = "ai-users"
    upstream_ca_file: Path | None = None
    profile_account_username: str = "ai-stand"

    @classmethod
    def from_path(cls, path: Path) -> "Settings":
        raw = require_object(json.loads(read_limited(path, "Authentik read settings")), "configuration")
        if raw.get("version") != 1:
            raise fail("configuration version must be 1")
        auth = require_object(raw.get("authentik"), "authentik")
        network = require_object(raw.get("network", {}), "network")
        return cls(
            authentik_address=https_url(auth.get("address"), "authentik.address"),
            authentik_api_token_file=Path(require_string(auth.get("apiTokenFile"), "authentik.apiTokenFile")),
            authentik_group=require_string(auth.get("aiUsersGroup", "ai-users"), "authentik.aiUsersGroup", 128),
            upstream_ca_file=Path(network["caFile"]) if network.get("caFile") else None,
            profile_account_username=require_string(
                auth.get("profileAccount", "ai-stand"), "authentik.profileAccount", 150),
        )


def fail(message: str) -> OwnerStateError:
    return OwnerStateError(message)


def read_limited(path: Path, label: str, maximum: int = 32 * 1024) -> str:
    """Read a root-only host credential without following a symbolic link."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_gid != 0
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1):
            raise fail(f"{label} must be root-owned with mode 0600")
        value = handle.read(maximum + 1)
    if len(value) > maximum or not value.strip():
        raise fail(f"{label} is empty or too large")
    return value.decode("utf-8").strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def require_object(value: object, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise fail(f"{field} must be an object")
    return value


def require_string(value: object, field: str, maximum: int = 4096) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise fail(f"{field} must be a non-empty string")
    return value


def https_url(value: object, field: str) -> str:
    raw = require_string(value, field)
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise fail(f"{field} must be an HTTPS URL without credentials, query or fragment")
    return raw.rstrip("/")


def ssl_context(ca_file: Path | None) -> ssl.SSLContext:
    try:
        return ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    except OSError as error:
        raise fail("cannot load configured CA trust store") from error


def request_json(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    context: ssl.SSLContext | None = None,
    accepted: tuple[int, ...] = (200,),
) -> dict[str, Any]:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
    all_headers = {"Accept": "application/json"}
    if payload is not None:
        all_headers["Content-Type"] = "application/json"
    if headers:
        all_headers.update(headers)
    request = urllib.request.Request(url, data=body, headers=all_headers, method=method)
    try:
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
        with opener.open(request, timeout=30) as response:
            if response.status not in accepted:
                raise fail("unexpected upstream status")
            raw = response.read(1024 * 1024 + 1)
    except urllib.error.HTTPError as error:
        # Do not read error.body: it can reflect a credential or upstream data.
        raise fail(f"remote request failed with HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, ssl.SSLError) as error:
        raise fail("remote request failed") from error
    if len(raw) > 1024 * 1024:
        raise fail("remote metadata response is too large")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as error:
        raise fail("remote response was not JSON") from error
    return require_object(value, "remote response")


class Authentik:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.token = read_limited(settings.authentik_api_token_file, "Authentik API token")
        self.context = ssl_context(None)

    def _api(self, path: str, method: str = "GET", payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return request_json(
            f"{self.settings.authentik_address}/api/v3{path}",
            method=method,
            headers={"Authorization": f"Bearer {self.token}"},
            payload=payload,
            context=self.context,
            accepted=(200, 201),
        )

    def _list(self, path: str) -> list[dict[str, Any]]:
        page = 1
        records: list[dict[str, Any]] = []
        expected_total = None
        while page <= 1000:
            sep = "&" if "?" in path else "?"
            response = self._api(f"{path}{sep}page={page}&page_size=100")
            current = response.get("results")
            if not isinstance(current, list):
                raise fail("Authentik list response is invalid")
            records.extend(require_object(item, "Authentik list item") for item in current)
            total = require_object(response.get("pagination"), "Authentik pagination").get("count")
            if type(total) is not int or total < 0 or (expected_total is not None and total != expected_total):
                raise fail("Authentik list inventory changed during pagination")
            expected_total = total
            if len(records) > total or (not current and len(records) != total):
                raise fail("Authentik list inventory is incomplete")
            if len(records) == total:
                return records
            page += 1
        raise fail("Authentik pagination exceeded limit")

    def ai_users(self) -> list[dict[str, Any]]:
        groups = self._list(f"/core/groups/?name={urllib.parse.quote(self.settings.authentik_group)}")
        matches = [item for item in groups if item.get("name") == self.settings.authentik_group]
        if len(matches) != 1 or matches[0].get("pk") is None:
            raise fail("Authentik ai-users group is missing or ambiguous")
        group = matches[0]
        group_pk = str(group["pk"])
        users = []
        seen_subjects: set[str] = set()
        # Do not enumerate the whole directory.  Authentik exposes a group
        # filter for the users endpoint; membership is checked again below
        # because serializers can be configured to omit related objects.
        for user in self._list(f"/core/users/?groups_by_pk={urllib.parse.quote(group_pk)}"):
            memberships = {str(item) for item in user.get("groups", []) if isinstance(item, (str, int))}
            subject = user.get("uuid")
            # Authentik can keep an inactive account in its groups. Inactive
            # users are never eligible for attribute reads, Secret creation
            # or Agentgateway routes; the next reconcile retires their targets.
            if (
                user.get("is_active") is not True
                or group_pk not in memberships
                or not isinstance(subject, str)
                or not SUBJECT.fullmatch(subject)
            ):
                continue
            if subject.lower() in seen_subjects:
                raise fail("Authentik returned a duplicate user identity")
            seen_subjects.add(subject.lower())
            users.append(user)
        return users

    def service_account(self) -> dict[str, Any]:
        """Return the unique active installation profile owner."""
        name = self.settings.profile_account_username
        matches = [item for item in self._list(f"/core/users/?username={urllib.parse.quote(name)}")
                   if item.get("username") == name and item.get("type") == "service_account"
                   and item.get("is_active") is True]
        if len(matches) != 1:
            raise fail("Authentik must contain exactly one active ai-stand service account")
        return matches[0]


def authentik_signing_keys(settings: Settings, issuer: str) -> bytes:
    """Fetch only Authentik's public signing keys for offline backend JWT validation."""
    issuer_uri = urllib.parse.urlparse(issuer)
    authority_uri = urllib.parse.urlparse(settings.authentik_address)
    if issuer_uri.scheme != "https" or issuer_uri.hostname != authority_uri.hostname:
        raise fail("MCP OIDC issuer does not match the configured Authentik host")
    metadata_url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    metadata = request_json(metadata_url, context=ssl_context(settings.upstream_ca_file))
    jwks_url = metadata.get("jwks_uri")
    parsed_jwks = urllib.parse.urlparse(jwks_url) if isinstance(jwks_url, str) else None
    if (parsed_jwks is None or parsed_jwks.scheme != "https"
            or parsed_jwks.hostname != authority_uri.hostname
            or parsed_jwks.username or parsed_jwks.password or parsed_jwks.query or parsed_jwks.fragment):
        raise fail("Authentik OIDC discovery has an invalid JWKS URL")
    payload = request_json(jwks_url, context=ssl_context(settings.upstream_ca_file))
    keys = payload.get("keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 32:
        raise fail("Authentik JWKS is empty or has an invalid shape")
    for key in keys:
        if (not isinstance(key, dict) or key.get("use", "sig") != "sig"
                or key.get("kty") != "RSA" or key.get("alg", "RS256") != "RS256"):
            raise fail("Authentik JWKS contains an unsupported signing key")
        if set(key) & {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}:
            raise fail("Authentik JWKS unexpectedly contains private key material")
        if (not isinstance(key.get("kid"), str) or not key["kid"]
                or not isinstance(key.get("n"), str) or not isinstance(key.get("e"), str)):
            raise fail("Authentik JWKS signing key is missing RSA verification parameters")
    return (json.dumps({"keys": keys}, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def connection_credential_secret_name(kind: str, slug: str, connection_id: str, version: int, fingerprint: str) -> str:
    connection_tag = hashlib.sha256(connection_id.encode("utf-8")).hexdigest()[:8]
    owner_tag = slug[2:10]
    # Docker Swarm limits Secret names to 64 characters.  Keep enough of
    # the credential fingerprint to distinguish rotations while fitting the
    # longest kind (Confluence) and the stable owner/connection tags.
    name = f"ai-stand-mcp-{kind}-{owner_tag}-{connection_tag}-v{version}-{fingerprint[:18]}"
    if len(name) > 64:
        raise fail("MCP credential Secret name exceeds Docker's 64-character limit")
    return name


def registry_secret_name(kind: str, fingerprint: str) -> str:
    # The longest kind prefix is 33 characters, leaving 31 hex characters
    # under Docker's 64-character Secret-name limit.
    name = f"ai-stand-mcp-{kind}-registry-{fingerprint[:31]}"
    if len(name) > 64:
        raise fail("MCP registry Secret name exceeds Docker's 64-character limit")
    return name


def oauth_state_key_secret_name(kind: str, slug: str, connection_id: str) -> str:
    connection_tag = hashlib.sha256(connection_id.encode("utf-8")).hexdigest()[:8]
    return f"ai-stand-mcp-state-{kind}-{slug[2:10]}-{connection_tag}-v1"


def previous_connections_allowed(connections, shared_endpoints, allowed_types, allow_personal):
    """A failed user update may preserve only previously active destinations.

    In particular a changed shared endpoint must never receive cached
    credentials that were only approved for the earlier destination.
    """
    result = {kind: [] for kind in CONNECTION_KINDS}
    for kind, items in connections.items():
        if kind not in result or kind not in allowed_types:
            continue
        for item in items:
            if item.get("connectionId") != "shared":
                if allow_personal:
                    result[kind].append(item)
                continue
            endpoint = shared_endpoints.get(kind)
            if not isinstance(endpoint, dict):
                continue
            if kind == "imap":
                matches = all(item.get(name) == endpoint.get(key) for name, key in (
                    ("imapHost", "host"), ("imapPort", "port"), ("imapTlsMode", "tlsMode")))
            else:
                value = endpoint.get("endpoint")
                matches = isinstance(value, str) and item.get("baseUrl") == value.rstrip("/")
            if matches:
                result[kind].append(item)
    return result
