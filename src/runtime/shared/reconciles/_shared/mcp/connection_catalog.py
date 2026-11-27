"""Strict parser for Authentik-backed shared and personal MCP connections.

Credentials are returned only as bytes for Docker Secret creation. The
deployment manifest receives endpoint-free connection metadata and Secret
references; no credentials or upstream URLs are written there.
"""
from __future__ import annotations

from components.authentik.attributes import AttributeConfigurationError, migrate_attributes, resolve_block

import hashlib
import ipaddress
import json
import re
import urllib.parse
from typing import Any


KINDS = ("jira", "confluence", "imap", "webdav", "exchange")
SHARED_CREDENTIALS_ATTRIBUTE = "ai_stand_mcp_shared_credentials"
PERSONAL_CONNECTIONS_ATTRIBUTE = "ai_stand_mcp_connections"
ID = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
INSTANCE_ID = re.compile(r"[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?")
SUBJECT = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.IGNORECASE)
TOKEN_URL_MODES = {"oauth-client-credentials", "oauth-refresh-token"}


class ConnectionError(ValueError):
    pass


def _object(value: Any, description: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConnectionError(f"{description} must be an object")
    return value


def _attribute(value: Any, description: str, expected: type) -> Any:
    if value is None or value == "":
        return expected()
    if isinstance(value, str):
        if len(value.encode("utf-8")) > 1_048_576:
            raise ConnectionError(f"{description} is too large")
        try:
            value = json.loads(value)
        except json.JSONDecodeError as error:
            raise ConnectionError(f"{description} must contain valid JSON") from error
    if not isinstance(value, expected):
        raise ConnectionError(f"{description} has an invalid shape")
    return value


def _clean_text(value: Any, description: str, maximum: int = 8192, *, trim: bool = True) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum or any(ord(ch) < 32 for ch in value):
        raise ConnectionError(f"{description} is invalid")
    result = value.strip() if trim else value
    if not result.strip():
        raise ConnectionError(f"{description} is empty")
    return result


def _https_endpoint(value: Any, description: str) -> str:
    text = _clean_text(value, description, 4096)
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConnectionError(f"{description} must be an HTTPS URL without credentials, query or fragment")
    try:
        _ = parsed.port
    except ValueError as error:
        raise ConnectionError(f"{description} has an invalid port") from error
    return text.rstrip("/")


def _imap_endpoint(value: Any, description: str) -> dict[str, Any]:
    record = _object(value, description)
    if set(record) != {"host", "port", "tlsMode"}:
        raise ConnectionError(f"{description} must contain host, port and tlsMode")
    host = _clean_text(record.get("host"), f"{description}.host", 253)
    if any(ch in host for ch in "/@ \t\r\n"):
        raise ConnectionError(f"{description}.host is invalid")
    port = record.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConnectionError(f"{description}.port must be a TCP port")
    tls_mode = record.get("tlsMode")
    if tls_mode not in ("implicit", "starttls"):
        raise ConnectionError(f"{description}.tlsMode must be implicit or starttls")
    return {"imapHost": host, "imapPort": port, "imapTlsMode": tls_mode}


def _credentials(kind: str, auth_mode: Any, raw: Any, *, instance_mode: bool = False) -> tuple[str, bytes, dict[str, Any]]:
    if kind not in KINDS:
        raise ConnectionError("unsupported MCP type")
    mode = _clean_text(auth_mode, f"{kind}.authMode", 64).lower().replace("_", "-")
    fields = _object(raw, f"{kind}.credentials")
    token_url: str | None = None
    scope: str | None = None

    if kind in ("jira", "confluence"):
        allowed = {"basic", "pat", *TOKEN_URL_MODES}
        if mode not in allowed:
            raise ConnectionError(f"{kind}.authMode is unsupported")
        if mode == "basic":
            required = {"username", "password"}
            output = {"username": _clean_text(fields.get("username"), f"{kind}.username", 1024),
                      "password": _clean_text(fields.get("password"), f"{kind}.password", 8192, trim=False)}
        elif mode == "pat":
            required = {"pat"}
            output = {"pat": _clean_text(fields.get("pat"), f"{kind}.pat", 8192, trim=False)}
        else:
            required = {"client_id", "client_secret", "token_url"}
            output = {
                "client_id": _clean_text(fields.get("client_id"), f"{kind}.client_id", 2048),
                "client_secret": _clean_text(fields.get("client_secret"), f"{kind}.client_secret", 8192, trim=False),
            }
            token_url = _https_endpoint(fields.get("token_url"), f"{kind}.token_url")
            if mode == "oauth-refresh-token":
                required.add("refresh_token")
                output["refresh_token"] = _clean_text(fields.get("refresh_token"), f"{kind}.refresh_token", 8192, trim=False)
            scope = fields.get("scope")
            if scope is not None:
                scope = _clean_text(scope, f"{kind}.scope", 2048)
                output["scope"] = scope
        if set(fields) - (required | ({"scope"} if mode in TOKEN_URL_MODES else set())):
            raise ConnectionError(f"{kind}.credentials contains unsupported fields")
    elif kind == "imap":
        if mode == "basic":
            if set(fields) != {"username", "password"}:
                raise ConnectionError("imap basic credentials require username and password")
            output = {"username": _clean_text(fields.get("username"), "imap.username", 1024),
                      "password": _clean_text(fields.get("password"), "imap.password", 8192, trim=False)}
        elif mode in TOKEN_URL_MODES:
            required = {"username", "client_id", "client_secret", "token_url"}
            if mode == "oauth-refresh-token":
                required.add("refresh_token")
            if set(fields) - (required | {"scope"}) or not required.issubset(fields):
                raise ConnectionError("imap OAuth credentials are incomplete or contain unsupported fields")
            output = {"username": _clean_text(fields.get("username"), "imap.username", 1024),
                      "client_id": _clean_text(fields.get("client_id"), "imap.client_id", 2048),
                      "client_secret": _clean_text(fields.get("client_secret"), "imap.client_secret", 8192, trim=False)}
            token_url = _https_endpoint(fields.get("token_url"), "imap.token_url")
            output["token_url"] = token_url
            if mode == "oauth-refresh-token":
                output["refresh_token"] = _clean_text(fields.get("refresh_token"), "imap.refresh_token", 8192, trim=False)
            scope = fields.get("scope")
            if scope is not None:
                scope = _clean_text(scope, "imap.scope", 2048)
                output["scope"] = scope
        else:
            raise ConnectionError("imap.authMode is unsupported")
    elif kind == "webdav":
        if mode == "basic":
            if set(fields) != {"username", "password"}:
                raise ConnectionError("webdav basic credentials require username and password")
            output = {"username": _clean_text(fields.get("username"), "webdav.username", 1024),
                      "password": _clean_text(fields.get("password"), "webdav.password", 8192, trim=False)}
        elif mode in ("bearer", "pat"):
            if set(fields) != {"token"}:
                raise ConnectionError("webdav bearer credentials require token")
            mode = "bearer"
            output = {"token": _clean_text(fields.get("token"), "webdav.token", 8192, trim=False)}
        elif mode == "oauth-refresh-token":
            required = {"client_id", "client_secret", "refresh_token", "token_url"}
            if set(fields) - (required | {"scope"}) or not required.issubset(fields):
                raise ConnectionError("webdav OAuth credentials are incomplete or contain unsupported fields")
            token_url = _https_endpoint(fields.get("token_url"), "webdav.token_url")
            output = {key: _clean_text(fields.get(key), f"webdav.{key}", 8192, trim=key == "client_id")
                      for key in ("client_id", "client_secret", "refresh_token")}
            output.update({"token_url": token_url})
            scope = fields.get("scope")
            if scope is not None:
                scope = _clean_text(scope, "webdav.scope", 2048)
                output["scope"] = scope
        else:
            raise ConnectionError("webdav.authMode is unsupported")
    else:  # on-prem Exchange EWS
        if mode not in ("basic", "ntlm") or set(fields) - {"username", "password", "domain"}:
            raise ConnectionError("exchange authMode must be basic or ntlm")
        output = {"username": _clean_text(fields.get("username"), "exchange.username", 512),
                  "password": _clean_text(fields.get("password"), "exchange.password", 4096, trim=False)}
        domain = fields.get("domain")
        if domain not in (None, ""):
            output["domain"] = _clean_text(domain, "exchange.domain", 256)

    metadata = {"authMode": mode}
    if token_url:
        metadata["oauthTokenUrl"] = token_url
    if scope:
        metadata["scope"] = scope
    if instance_mode:
        output.pop("token_url", None)
    return mode, (json.dumps(output, sort_keys=True, separators=(",", ":")) + "\n").encode(), metadata


def _name_slug(name: str) -> str:
    result = re.sub(r"[^a-z0-9]+", "-", name.lower().encode("ascii", "ignore").decode("ascii")).strip("-")
    return result[:24].rstrip("-") or "connection"


def _connection(
    *, kind: str, connection_id: str, display_name: str, endpoint: Any, auth_mode: Any,
    credentials: Any, subject_slug: str, shared: bool = False, instance_id: str | None = None,
) -> dict[str, Any]:
    if not ID.fullmatch(connection_id) or (connection_id == "shared" and not shared):
        raise ConnectionError("connection id must be a unique lowercase slug; shared is reserved for shared accounts")
    if kind == "imap":
        endpoint_metadata = _imap_endpoint(endpoint, f"{kind}.{connection_id}.endpoint")
    else:
        endpoint_value = _https_endpoint(endpoint, f"{kind}.{connection_id}.endpoint")
        endpoint_metadata = {"baseUrl": endpoint_value}
    name = _clean_text(display_name, f"{kind}.{connection_id}.name", 128)
    mode, credential_bytes, auth_metadata = _credentials(kind, auth_mode, credentials, instance_mode=instance_id is not None)
    target = f"{kind}-{_name_slug(name)}-{subject_slug[2:10]}-{connection_id}"
    result = {
        "kind": kind,
        "connectionId": connection_id,
        "displayName": name,
        "targetName": target[:96],
        **endpoint_metadata,
        **auth_metadata,
        "credentialBytes": credential_bytes,
    }
    if instance_id is not None:
        result["instanceId"] = instance_id
    return result


def collect_user_connections(
    user: dict[str, Any], subject_slug: str, shared_endpoints: dict[str, Any],
    *, only_kind: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    attributes = user.get("attributes")
    attributes = attributes if isinstance(attributes, dict) else {}
    try:
        block = resolve_block(attributes, "mcp", "user")
    except AttributeConfigurationError as error:
        raise ConnectionError(str(error)) from error
    shared_credentials = _attribute(block.get("shared_credentials"),
                                    SHARED_CREDENTIALS_ATTRIBUTE, dict)
    personal = _attribute(block.get("connections"), PERSONAL_CONNECTIONS_ATTRIBUTE, list)
    if set(shared_credentials) - set(KINDS):
        raise ConnectionError(f"{SHARED_CREDENTIALS_ATTRIBUTE} contains an unsupported MCP type")
    result: dict[str, list[dict[str, Any]]] = {kind: [] for kind in KINDS}
    for kind in (KINDS if only_kind is None else (only_kind,)):
        endpoint_record = shared_endpoints.get(kind)
        raw_credentials = shared_credentials.get(kind)
        if endpoint_record is None and raw_credentials is None:
            continue
        if endpoint_record is None:
            continue
        if raw_credentials is None:
            continue
        shared = _object(raw_credentials, f"shared {kind} credentials")
        if set(shared) != {"authMode", "credentials"}:
            raise ConnectionError(f"shared {kind} credentials must contain authMode and credentials")
        endpoint = endpoint_record if kind == "imap" else _object(endpoint_record, f"shared {kind} endpoint").get("endpoint")
        if kind == "imap":
            endpoint = {
                "host": endpoint_record["host"],
                "port": endpoint_record["port"],
                "tlsMode": endpoint_record["tlsMode"],
            }
        result[kind].append(_connection(
            kind=kind, connection_id="shared", display_name=f"Shared {kind.title()}", endpoint=endpoint,
            auth_mode=shared.get("authMode"), credentials=shared.get("credentials"), subject_slug=subject_slug,
            shared=True,
        ))

    seen: set[tuple[str, str]] = set()
    for index, raw in enumerate(personal):
        record = _object(raw, f"{PERSONAL_CONNECTIONS_ATTRIBUTE}[{index}]")
        if only_kind is not None and record.get("type") in KINDS and record["type"] != only_kind:
            continue
        if set(record) != {"id", "name", "type", "endpoint", "authMode", "credentials"}:
            raise ConnectionError(f"{PERSONAL_CONNECTIONS_ATTRIBUTE}[{index}] has unsupported or missing fields")
        kind = record.get("type")
        if kind not in KINDS:
            raise ConnectionError(f"{PERSONAL_CONNECTIONS_ATTRIBUTE}[{index}].type is unsupported")
        connection_id = _clean_text(record.get("id"), f"{PERSONAL_CONNECTIONS_ATTRIBUTE}[{index}].id", 32)
        pair = (kind, connection_id)
        if pair in seen or connection_id == "shared":
            raise ConnectionError("personal connection ids must be unique per type and shared is reserved")
        seen.add(pair)
        result[kind].append(_connection(
            kind=kind, connection_id=connection_id, display_name=record.get("name"),
            endpoint=record.get("endpoint"), auth_mode=record.get("authMode"),
            credentials=record.get("credentials"), subject_slug=subject_slug,
        ))
    return result


def validate_shared_endpoints(value: Any) -> dict[str, Any]:
    endpoints = _attribute(value, "ai_stand_mcp_shared_endpoints", dict)
    if set(endpoints) - set(KINDS):
        raise ConnectionError("ai_stand_mcp_shared_endpoints contains an unsupported MCP type")
    normalized: dict[str, Any] = {}
    for kind, raw in endpoints.items():
        if kind == "imap":
            parsed = _imap_endpoint(raw, "shared imap endpoint")
            normalized[kind] = {"host": parsed["imapHost"], "port": parsed["imapPort"], "tlsMode": parsed["imapTlsMode"]}
            continue
        endpoint = _object(raw, f"shared {kind} endpoint")
        if set(endpoint) != {"endpoint"}:
            raise ConnectionError(f"shared {kind} endpoint must contain only endpoint")
        normalized[kind] = {"endpoint": _https_endpoint(endpoint["endpoint"], f"shared {kind} endpoint")}
    return normalized


def _normalized_host(value: str) -> str:
    if "%" in value:
        raise ConnectionError("MCP instance host is invalid")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        try:
            host = value.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ConnectionError("MCP instance host is invalid") from error
        if not host or len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            raise ConnectionError("MCP instance host is invalid")
        return host


def _instance_https(value: Any) -> str:
    try:
        parsed = urllib.parse.urlsplit(_https_endpoint(value, "MCP instance address"))
        host = _normalized_host(parsed.hostname or "")
        port = parsed.port
    except ValueError as error:
        raise ConnectionError("MCP instance address is invalid") from error
    path = parsed.path
    if port == 0 or any(char.isspace() or char == "\\" for char in path):
        raise ConnectionError("MCP instance address is invalid")
    if any(urllib.parse.unquote(segment) in {".", ".."} for segment in path.split("/")):
        raise ConnectionError("MCP instance address contains an ambiguous path")
    authority = f"[{host}]" if ":" in host else host
    if port not in (443, None):
        authority += f":{port}"
    return urllib.parse.urlunsplit(("https", authority, path.rstrip("/"), "", ""))


def _instance_endpoint(kind: str, value: Any) -> str | dict[str, Any]:
    if kind == "imap":
        imap = _imap_endpoint(value, "IMAP instance address")
        return {"host": _normalized_host(imap["imapHost"]), "port": imap["imapPort"], "tlsMode": imap["imapTlsMode"]}
    return _instance_https(value)


def _endpoint_key(kind: str, endpoint: str | dict[str, Any]) -> tuple:
    if kind == "imap":
        # A listener on one host and port cannot be assigned twice by changing TLS mode.
        return kind, endpoint["host"], endpoint["port"]
    return kind, endpoint


def validate_instances(value: Any) -> dict[str, dict[str, Any]]:
    """Validate the installation's only source of MCP destinations."""
    catalog = _object(value, "MCP instance catalog")
    result = {}
    addresses = set()
    for instance_id, item in catalog.items():
        if not isinstance(instance_id, str) or not INSTANCE_ID.fullmatch(instance_id):
            raise ConnectionError("MCP instance ID must be a lowercase slug")
        row = _object(item, "MCP instance")
        if not {"kind", "name", "endpoint"} <= row.keys() or row.keys() - {"kind", "name", "endpoint", "oauthTokenUrl"}:
            raise ConnectionError("MCP instance has unsupported or missing fields")
        kind = row["kind"]
        if kind not in KINDS:
            raise ConnectionError("MCP instance kind is unsupported")
        endpoint = _instance_endpoint(kind, row["endpoint"])
        key = _endpoint_key(kind, endpoint)
        if key in addresses:
            raise ConnectionError("MCP instance address is already assigned")
        addresses.add(key)
        record = {"kind": kind, "name": _clean_text(row["name"], "MCP instance name", 128), "endpoint": endpoint}
        if "oauthTokenUrl" in row:
            if kind == "exchange":
                raise ConnectionError("Exchange instance does not support OAuth")
            record["oauthTokenUrl"] = _instance_https(row["oauthTokenUrl"])
        result[instance_id] = record
    return result


def collect_instance_connections(
    user: dict[str, Any], subject_slug: str, instances: dict[str, dict[str, Any]], *,
    only_kind: str | None = None, retired_instances=(),
) -> dict[str, list[dict[str, Any]]]:
    """Resolve user entries against an already validated instance catalog."""
    try:
        block = resolve_block(user.get("attributes") or {}, "mcp", "user")
    except AttributeConfigurationError as error:
        raise ConnectionError(str(error)) from error
    result: dict[str, list[dict[str, Any]]] = {kind: [] for kind in KINDS}
    if block["version"] != 2:
        if block.get("connections") or block.get("shared_credentials"):
            raise ConnectionError("MCP user connections have not been migrated")
        return result
    seen_instances: set[str] = set()
    seen_connections: set[tuple[str, str]] = set()
    for row in block.get("connections", []):
        entry = _object(row, "MCP user connection")
        required = {"instanceId", "authMode", "credentials"}
        if not required <= entry.keys() or entry.keys() - (required | {"id", "name"}):
            raise ConnectionError("MCP user connection has unsupported or missing fields")
        instance_id = entry["instanceId"]
        if not isinstance(instance_id, str) or not INSTANCE_ID.fullmatch(instance_id):
            raise ConnectionError("MCP user connection instance ID is invalid")
        if instance_id in seen_instances:
            raise ConnectionError("one MCP connection per user and instance is allowed")
        seen_instances.add(instance_id)
        instance = instances.get(instance_id)
        if instance is None:
            if instance_id in retired_instances:
                continue
            raise ConnectionError("MCP user connection references an unknown instance")
        kind = instance["kind"]
        if only_kind is not None and kind != only_kind:
            continue
        connection_id = entry.get("id", instance_id)
        if not isinstance(connection_id, str) or not ID.fullmatch(connection_id):
            raise ConnectionError("MCP user connection ID is invalid")
        key = (kind, connection_id)
        if key in seen_connections:
            raise ConnectionError("MCP user connection IDs must be unique within a kind")
        seen_connections.add(key)
        credentials = _object(entry["credentials"], "MCP user credentials")
        if "token_url" in credentials:
            raise ConnectionError("MCP OAuth address must be configured on the instance")
        auth_mode = _clean_text(entry["authMode"], "MCP user auth mode", 64).lower().replace("_", "-")
        if auth_mode in TOKEN_URL_MODES:
            if "oauthTokenUrl" not in instance:
                raise ConnectionError("MCP OAuth requires a token address on the instance")
            credentials = {**credentials, "token_url": instance["oauthTokenUrl"]}
        result[kind].append(_connection(
            kind=kind, connection_id=connection_id, display_name=entry.get("name", instance["name"]),
            endpoint=instance["endpoint"], auth_mode=auth_mode, credentials=credentials, subject_slug=subject_slug,
            shared=connection_id == "shared", instance_id=instance_id,
        ))
    return result


def _migration_block(attributes: dict, scope: str) -> tuple[dict, dict]:
    try:
        canonical = migrate_attributes(attributes, scope, components=frozenset({"mcp"}))
        return canonical, resolve_block(canonical, "mcp", scope)
    except AttributeConfigurationError as error:
        raise ConnectionError(str(error)) from error


def _migration_instance(
    instances: dict, addresses: dict, kind: str, address: Any, token_url: str | None, *, seed: bool,
) -> str:
    endpoint = _instance_endpoint(kind, address)
    key = _endpoint_key(kind, endpoint)
    token_url = _instance_https(token_url) if token_url else None
    instance_id = addresses.get(key)
    if instance_id is None:
        if not seed:
            raise ConnectionError("legacy MCP connection has no matching catalog address")
        suffix = hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()[:16]
        instance_id = f"{kind}-{suffix}"
        if instance_id in instances:
            raise ConnectionError("generated MCP instance ID conflicts with another address")
        instances[instance_id] = {"kind": kind, "name": kind.title(), "endpoint": endpoint}
        addresses[key] = instance_id
    instance = instances[instance_id]
    if instance["endpoint"] != endpoint:
        raise ConnectionError("legacy MCP connections disagree on TLS for the same address")
    if token_url and instance.get("oauthTokenUrl") != token_url:
        if not seed or "oauthTokenUrl" in instance:
            raise ConnectionError("legacy OAuth connections disagree on the token address for one MCP instance")
        instance["oauthTokenUrl"] = token_url
    return instance_id


def migrate_instance_attributes(service_attrs: dict, users: list[dict]) -> tuple[dict, list[dict]]:
    """Prepare a protected, all-or-nothing v1-to-v2 MCP attribute migration."""
    service_attrs, policy = _migration_block(service_attrs, "service")
    seed = policy["version"] == 1
    instances = {} if seed else validate_instances(policy["instances"])
    addresses = {_endpoint_key(row["kind"], row["endpoint"]): key for key, row in instances.items()}
    shared = validate_shared_endpoints(policy.get("shared_endpoints"))
    for kind, address in shared.items():
        _migration_instance(instances, addresses, kind, address if kind == "imap" else address["endpoint"], None, seed=seed)

    migrated = []
    seen_subjects = set()
    for user in users:
        subject = user.get("uuid")
        if not isinstance(subject, str) or not SUBJECT.fullmatch(subject) or subject.lower() in seen_subjects:
            raise ConnectionError("MCP migration has invalid or duplicate user identity")
        subject = subject.lower()
        seen_subjects.add(subject)
        slug = "u-" + hashlib.sha256(subject.encode("ascii")).hexdigest()[:23]
        attributes, legacy = _migration_block(user.get("attributes"), "user")
        result = {**user, "attributes": attributes}
        if legacy["version"] == 2:
            # A previously migrated user's inactive entries remain stored after instance removal.
            if seed:
                raise ConnectionError("MCP migration requires the service catalog for existing version 2 users")
        elif "ai_stand_mcp" in attributes:
            shared_credentials = _attribute(legacy.get("shared_credentials"), SHARED_CREDENTIALS_ATTRIBUTE, dict)
            if shared_credentials.keys() - shared.keys():
                raise ConnectionError("legacy shared MCP credentials lack a corresponding installation address")
            connections = collect_user_connections(result, slug, shared)
            entries = []
            for kind, rows in connections.items():
                for row in rows:
                    endpoint = ({"host": row["imapHost"], "port": row["imapPort"], "tlsMode": row["imapTlsMode"]}
                                if kind == "imap" else row["baseUrl"])
                    instance_id = _migration_instance(
                        instances, addresses, kind, endpoint, row.get("oauthTokenUrl"), seed=seed)
                    credentials = json.loads(row["credentialBytes"])
                    credentials.pop("token_url", None)
                    entries.append({"instanceId": instance_id, "id": row["connectionId"], "name": row["displayName"],
                                    "authMode": row["authMode"], "credentials": credentials})
            block = {"version": 2, "connections": entries}
            if "status" in legacy:
                block["status"] = legacy["status"]
            attributes["ai_stand_mcp"] = block
            collect_instance_connections(result, slug, instances)
        migrated.append(result)

    policy.pop("shared_endpoints", None)
    policy.update({"version": 2, "instances": validate_instances(instances)})
    service_attrs["ai_stand_mcp"] = policy
    return service_attrs, migrated


def secret_account(connection: dict[str, Any], issuer: str, subject: str, secret_path: str,
                   state_path: str | None = None, key_path: str | None = None) -> dict[str, Any]:
    record = {
        "issuer": issuer,
        "subject": subject,
        "connectionId": connection["connectionId"],
        "displayName": connection["displayName"],
        "authMode": connection["authMode"],
        "credentialFile": secret_path,
    }
    fields = ("scope",) if "instanceId" in connection else (
        "baseUrl", "imapHost", "imapPort", "imapTlsMode", "oauthTokenUrl", "scope")
    for name in fields:
        if name in connection:
            record[name] = connection[name]
    if state_path and key_path:
        record["tokenStateDirectory"] = state_path
        record["tokenStateKeyFile"] = key_path
    return record


def connection_fingerprint(connection: dict[str, Any]) -> str:
    nonsecret = {key: value for key, value in connection.items() if key != "credentialBytes"}
    return hashlib.sha256(json.dumps(nonsecret, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
