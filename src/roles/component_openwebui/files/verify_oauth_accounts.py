#!/usr/bin/env python3
"""Read-only preflight of local Open WebUI OAuth links and account email collisions."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "authentik"))
from provision_test_accounts import Api, ProvisionError, _read, _directory


MANAGED = {"test-admin", "test-user", "ai-admin", "ai-user"}


def subject(value: object) -> str | None:
    try:
        return str(UUID(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def audit(api: Api, database: Path) -> tuple[int, int]:
    providers = [row for row in api.listed("/providers/oauth2/", {"name": "ai-stand-openwebui-oidc"})
                 if row.get("name") == "ai-stand-openwebui-oidc"]
    if len(providers) != 1 or (providers[0].get("client_id"), providers[0].get("sub_mode")) != ("openwebui", "user_uuid"):
        raise ProvisionError("openwebui_uuid_provider_unverified")
    users = api.listed("/core/users/", {})
    expected = {row["username"]: subject(row.get("uuid")) for row in users if row.get("username") in MANAGED}
    known = {subject(row.get("uuid")) for row in users} - {None}
    reserved = {name + "@ai-stand.local": name for name in MANAGED}
    old_test_mail = {name + "@example.invalid": name for name in MANAGED if name.startswith("test-")}
    seen, linked, unresolved = set(), 0, 0
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as conn:
        rows = conn.execute("SELECT u.email, u.oauth, a.email FROM user u LEFT JOIN auth a ON a.id = u.id")
        for user_email, oauth, auth_email in rows:
            mapping = json.loads(oauth or "{}") or {}
            identity = mapping.get("oidc") if isinstance(mapping, dict) else None
            oidc = subject(identity.get("sub")) if isinstance(identity, dict) else None
            if oidc is None or oidc not in known or oidc in seen:
                unresolved += 1
            else:
                linked += 1
            if oidc is not None:
                seen.add(oidc)
            for email in (user_email, auth_email):
                if not isinstance(email, str):
                    continue
                name = reserved.get(email.casefold()) or old_test_mail.get(email.casefold())
                if name and (oidc is None or oidc != expected.get(name)):
                    raise ProvisionError("openwebui_managed_email_collision_or_unverified_link")
    return linked, unresolved


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage-root", type=Path, required=True)
    parser.add_argument("--authentik-origin", required=True)
    parser.add_argument("--require-uuid-links", action="store_true")
    args = parser.parse_args()
    try:
        secrets = args.storage_root / "_secrets"
        _directory(secrets)
        token = _read(secrets / "authentik-bootstrap-token").decode("ascii").strip()
        database = args.storage_root / "openwebui-data/server/webui.db"
        linked, unresolved = audit(Api(args.authentik_origin, token), database)
        print(f"openwebui_oauth_links verified={linked} unresolved={unresolved}")
        if args.require_uuid_links and unresolved:
            raise ProvisionError("openwebui_unresolved_oauth_links")
        return 0
    except (ProvisionError, OSError, ValueError, TypeError, sqlite3.Error) as error:
        reason = str(error) if isinstance(error, ProvisionError) else "audit_unavailable"
        print("openwebui_oauth_links=failed reason=" + reason, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
