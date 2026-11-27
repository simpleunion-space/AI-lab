#!/usr/bin/env python3
"""Fail-closed HTTP authorizer for per-tenant OpenClaw model credentials."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time


SNAPSHOT = Path(os.environ.get("MODEL_ACCESS_SNAPSHOT", "/data/permissions.json"))
MIGRATION_SNAPSHOT = Path(os.environ.get("MODEL_ACCESS_MIGRATION_SNAPSHOT", "/data/migration-permissions.json"))
RAG_MIGRATION_SNAPSHOT = Path(os.environ.get("MODEL_ACCESS_RAG_MIGRATION_SNAPSHOT", "/data/rag-migration/permissions.json"))
MCP_SNAPSHOT = Path(os.environ.get("MCP_ACCESS_SNAPSHOT", "/data/mcp-permissions.json"))
TOKEN = re.compile(r"^ai-oc-model-[A-Za-z0-9_-]{43}$")
MIGRATION_TOKEN = re.compile(r"^ai-oc-migrate-[A-Za-z0-9_-]{43}$")
RAG_MIGRATION_TOKEN = re.compile(r"^ai-ui-rag-migrate-[A-Za-z0-9_-]{43}$")
MIGRATION_MODEL = re.compile(r"^migration/embedding-[a-f0-9]{24}$")
TENANT = re.compile(r"^[0-9a-f]{24}$")
SUBJECT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
MAX_SNAPSHOT_BYTES = 1024 * 1024
MAX_LEASE_SECONDS = 900
MAX_CLOCK_SKEW_SECONDS = 30


class Authorizer(BaseHTTPRequestHandler):
    server_version = "ai-stand-model-access/1"

    def log_message(self, _format: str, *_args: object) -> None:
        # Never write bearer tokens or request headers to logs.
        return

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_PATCH(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_DELETE(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_OPTIONS(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def _reply(self, status: int, models: list[str] | None = None) -> None:
        self.send_response(status)
        if models is not None:
            # Only model IDs, never prompts, user names or credentials.
            self.send_header("X-Ai-Stand-Allowed-Models", ",".join(models))
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _handle(self) -> None:
        if self.path == "/healthz" and self.command == "GET":
            self._reply(200)
            return
        if self.path == "/authorize-mcp":
            self._authorize_mcp()
            return
        if self.path != "/authorize":
            self._reply(404)
            return

        headers = self.headers.get_all("Authorization", [])
        if len(headers) > 1 or (headers and not headers[0].startswith("Bearer ")):
            self._reply(403)
            return
        # Agentgateway removes a validated JWT from the authorization header;
        # personal non-JWT bearer credentials are forwarded unchanged.
        token = headers[0][len("Bearer "):] if headers else ""

        # This narrow capability is independent of a user's permission lease.
        # Its publisher must re-attest the migration job and both models on
        # every renewal; without that publisher the private lease expires.
        if RAG_MIGRATION_TOKEN.fullmatch(token):
            if (any(self.headers.get_all('X-Ai-Stand-Verified-Subject', []))
                    or any(self.headers.get_all('X-Ai-Stand-Verified-Issuer', []))):
                self._reply(403)
                return
            try:
                lease = self._read_rag_migrations()
                record = lease['tokens'].get(hashlib.sha256(token.encode('ascii')).hexdigest())
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                record = None
            if not isinstance(record, dict) or record['expiresAt'] <= int(time.time()):
                self._reply(403)
                return
            self._reply(200, [record['model']])
            return

        try:
            snapshot = self._read_permissions()
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            self._reply(503)
            return

        subjects = self.headers.get_all("X-Ai-Stand-Verified-Subject", [])
        issuers = self.headers.get_all("X-Ai-Stand-Verified-Issuer", [])
        if len(subjects) > 1 or len(issuers) > 1:
            self._reply(403)
            return
        subject = subjects[0] if subjects else ""
        issuer = issuers[0] if issuers else ""
        if snapshot["version"] == 1:
            # Transitional compatibility with the old Agentgateway only.
            # The new per-model policies require metadata, so they deny this
            # response even when a legacy token remains valid.
            if TOKEN.fullmatch(token) and not subject and not issuer:
                digest = hashlib.sha256(token.encode("ascii")).hexdigest()
                self._reply(200 if digest in snapshot["tokens"] else 403)
            else:
                self._reply(403)
            return
        if MIGRATION_TOKEN.fullmatch(token) and not subject and not issuer:
            try:
                migrations = self._read_migrations(snapshot)
                digest = hashlib.sha256(token.encode("ascii")).hexdigest()
                record = migrations["tokens"].get(digest)
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                record = None
            if not isinstance(record, dict):
                self._reply(403)
                return
            if migrations["version"] == 2 and record["expiresAt"] <= int(time.time()):
                self._reply(403)
                return
            self._reply(200, [record["model"]])
            return
        if TOKEN.fullmatch(token) and not subject and not issuer:
            digest = hashlib.sha256(token.encode("ascii")).hexdigest()
            record = snapshot["tokens"].get(digest)
        elif (not token and SUBJECT.fullmatch(subject)
              and issuer == snapshot["jwtIssuer"]):
            # Agentgateway validates signature, issuer and audience before it
            # computes these headers from JWT claims. Client-supplied versions
            # are not forwarded by the gateway's includeRequestHeaders list.
            tenant = hashlib.sha256(f"{snapshot['issuer']}\0{subject}".encode()).hexdigest()[:24]
            record = snapshot["subjects"].get(tenant)
        else:
            record = None
        if not isinstance(record, dict):
            self._reply(403)
            return
        self._reply(200, record["models"])

    def _authorize_mcp(self) -> None:
        """Require a fresh ai-users inventory after gateway JWT verification.

        The only identity inputs are headers generated by the trusted gateway
        from validated JWT claims. No bearer, request body or MCP arguments
        are forwarded to this endpoint. Snapshot v1 cannot prove membership.
        """
        subjects = self.headers.get_all("X-Ai-Stand-Verified-Subject", [])
        issuers = self.headers.get_all("X-Ai-Stand-Verified-Issuer", [])
        if len(subjects) != 1 or len(issuers) != 1 or not SUBJECT.fullmatch(subjects[0]):
            self._reply(403)
            return
        try:
            snapshot = self._read_mcp_permissions()
            if issuers[0] != snapshot["issuer"]:
                self._reply(403)
                return
            self._reply(200 if subjects[0] in snapshot["subjects"] else 403)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            self._reply(503)

    @staticmethod
    def _read_mcp_permissions() -> dict:
        metadata = MCP_SNAPSHOT.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
                or metadata.st_uid != 0 or metadata.st_mode & 0o022
                or metadata.st_size > MAX_SNAPSHOT_BYTES):
            raise ValueError("MCP membership snapshot has unsafe metadata")
        value = json.loads(MCP_SNAPSHOT.read_text(encoding="utf-8"))
        if (not isinstance(value, dict) or set(value) != {"version", "generatedAt", "expiresAt", "issuer", "subjects"}
                or type(value["version"]) is not int or value["version"] != 1
                or type(value["generatedAt"]) is not int or type(value["expiresAt"]) is not int
                or not isinstance(value["issuer"], str)
                or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/application/o/agentgateway-mcp/", value["issuer"])
                or not isinstance(value["subjects"], list) or len(value["subjects"]) > 10000
                or any(not isinstance(sub, str) or not SUBJECT.fullmatch(sub) for sub in value["subjects"])
                or len(set(value["subjects"])) != len(value["subjects"])):
            raise ValueError("invalid MCP membership snapshot")
        now = int(time.time())
        if (value["generatedAt"] > now + MAX_CLOCK_SKEW_SECONDS or value["expiresAt"] <= now
                or not value["generatedAt"] < value["expiresAt"] <= value["generatedAt"] + MAX_LEASE_SECONDS):
            raise ValueError("MCP membership snapshot is expired")
        return value

    @staticmethod
    def _read_permissions() -> dict:
        metadata = SNAPSHOT.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode)
                or metadata.st_uid != 0 or metadata.st_mode & 0o022
                or metadata.st_size > MAX_SNAPSHOT_BYTES):
            raise ValueError("permission snapshot has unsafe metadata")
        snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        if (not isinstance(snapshot, dict) or type(snapshot.get("version")) is not int
                or snapshot["version"] not in (1, 2)):
            raise ValueError("permission snapshot schema is invalid")
        generated = snapshot.get("generatedAt")
        expires = snapshot.get("expiresAt")
        if (isinstance(generated, bool) or not isinstance(generated, int)
                or isinstance(expires, bool) or not isinstance(expires, int)):
            raise ValueError("permission snapshot lease is invalid")
        now = int(time.time())
        if (generated > now + MAX_CLOCK_SKEW_SECONDS or expires <= now
                or expires <= generated or expires - generated > MAX_LEASE_SECONDS):
            raise ValueError("permission snapshot lease is expired or overlong")
        if snapshot["version"] == 1:
            tokens = snapshot.get("tokens")
            if (not isinstance(tokens, dict) or len(tokens) > 10000
                    or any(not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key)
                           or not isinstance(value, str) or not TENANT.fullmatch(value)
                           for key, value in tokens.items())):
                raise ValueError("legacy permission snapshot is invalid")
            return snapshot
        issuer = snapshot.get("issuer")
        jwt_issuer = snapshot.get("jwtIssuer")
        if (not isinstance(issuer, str) or not issuer.startswith("https://") or len(issuer) > 512
                or not isinstance(jwt_issuer, str) or not jwt_issuer.startswith("https://") or len(jwt_issuer) > 512):
            raise ValueError("permission snapshot issuer is invalid")
        tokens, subjects = snapshot.get("tokens"), snapshot.get("subjects")
        if not isinstance(tokens, dict) or not isinstance(subjects, dict) or len(tokens) > 10000 or len(subjects) > 10000:
            raise ValueError("permission snapshot inventory is invalid")
        def valid_models(value: object) -> bool:
            return (isinstance(value, list) and len(value) <= 130 and len(set(value)) == len(value)
                    and all(isinstance(item, str) and MODEL.fullmatch(item) and ".." not in item
                            and "//" not in item for item in value)
                    and len(",".join(value).encode("ascii")) <= 8192)
        for tenant, record in subjects.items():
            if (not isinstance(tenant, str) or not TENANT.fullmatch(tenant) or not isinstance(record, dict)
                    or set(record) != {"models"} or not valid_models(record["models"])):
                raise ValueError("permission snapshot contains an invalid subject grant")
        for digest, record in tokens.items():
            if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                    or not isinstance(record, dict) or set(record) != {"tenant", "models"}
                    or not isinstance(record.get("tenant"), str) or record["tenant"] not in subjects
                    or not valid_models(record.get("models"))
                    or not set(record["models"]).issubset(set(subjects[record["tenant"]]["models"]))):
                raise ValueError("permission snapshot contains an invalid owner binding")
        return snapshot

    @staticmethod
    def _read_rag_migrations() -> dict:
        parent = RAG_MIGRATION_SNAPSHOT.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_gid != 20000
                or stat.S_IMODE(parent.st_mode) not in (0o550, 0o750)):
            raise ValueError('unsafe RAG migration lease directory')
        fd = os.open(RAG_MIGRATION_SNAPSHOT, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 20000
                    or stat.S_IMODE(info.st_mode) != 0o640 or info.st_size > MAX_SNAPSHOT_BYTES):
                raise ValueError('unsafe RAG migration lease')
            raw = stream.read(MAX_SNAPSHOT_BYTES + 1)
        if len(raw) > MAX_SNAPSHOT_BYTES:
            raise ValueError('RAG migration lease too large')
        value = json.loads(raw)
        now = int(time.time())
        if (not isinstance(value, dict) or set(value) != {'version', 'generatedAt', 'expiresAt', 'tokens'}
                or type(value['version']) is not int or value['version'] != 1 or type(value['generatedAt']) is not int
                or type(value['expiresAt']) is not int or value['generatedAt'] > now + MAX_CLOCK_SKEW_SECONDS
                or not value['generatedAt'] < value['expiresAt'] <= value['generatedAt'] + MAX_LEASE_SECONDS
                or value['expiresAt'] <= now or not isinstance(value['tokens'], dict)
                or len(value['tokens']) > 128):
            raise ValueError('invalid RAG migration lease')
        fields = {'model', 'sourceGeneration', 'targetGeneration', 'serviceId', 'taskId', 'imageId', 'expiresAt'}
        for digest, record in value['tokens'].items():
            if (not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest)
                    or not isinstance(record, dict) or set(record) != fields
                    or not all(isinstance(record[key], str) and re.fullmatch(r'[a-f0-9]{64}', record[key])
                               for key in ('sourceGeneration', 'targetGeneration'))
                    or record['sourceGeneration'] == record['targetGeneration']
                    or record['model'] != 'migration/embedding-' + record['targetGeneration'][:24]
                    or not all(isinstance(record[key], str) and re.fullmatch(r'[a-z0-9]{25}', record[key])
                               for key in ('serviceId', 'taskId'))
                    or not isinstance(record['imageId'], str) or not re.fullmatch(r'sha256:[a-f0-9]{64}', record['imageId'])
                    or type(record['expiresAt']) is not int
                    or not value['generatedAt'] < record['expiresAt'] <= value['expiresAt']):
                raise ValueError('invalid RAG migration job binding')
        return value

    @staticmethod
    def _read_migrations(permissions: dict) -> dict:
        """Only a dedicated bearer can use one temporary embedding route.

        The normal, independently leased owner inventory remains mandatory;
        removal of the owner immediately invalidates a migration credential.
        """
        info = MIGRATION_SNAPSHOT.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or info.st_size > MAX_SNAPSHOT_BYTES):
            raise ValueError("unsafe migration snapshot")
        value = json.loads(MIGRATION_SNAPSHOT.read_text(encoding="utf-8"))
        if (not isinstance(value, dict)
                or set(value) != {"version", "generatedAt", "expiresAt", "issuer", "tokens"}
                or type(value["version"]) is not int or value["version"] not in (1, 2) or type(value["generatedAt"]) is not int
                or type(value["expiresAt"]) is not int or value["issuer"] != permissions["issuer"]
                or value["generatedAt"] > int(time.time()) + MAX_CLOCK_SKEW_SECONDS
                or not value["generatedAt"] < value["expiresAt"] <= permissions["expiresAt"]
                or value["expiresAt"] <= int(time.time())
                or value["expiresAt"] - value["generatedAt"] > MAX_LEASE_SECONDS
                or not isinstance(value["tokens"], dict) or len(value["tokens"]) > 1000):
            raise ValueError("invalid migration snapshot lease")
        for digest, record in value["tokens"].items():
            if (not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                    or not isinstance(record, dict) or set(record) != ({"tenant", "model", "expiresAt"} if value["version"] == 2 else {"tenant", "model"})
                    or record["tenant"] not in permissions["subjects"]
                    or not isinstance(record["model"], str) or not MIGRATION_MODEL.fullmatch(record["model"])
                    or (value["version"] == 2 and (type(record["expiresAt"]) is not int
                         or record["expiresAt"] <= 0))):
                raise ValueError("invalid migration owner binding")
        return value


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    server = Server(("0.0.0.0", 8080), Authorizer)
    server.serve_forever(poll_interval=0.5)
