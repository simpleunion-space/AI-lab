#!/usr/bin/env python3
"""Bootstrap Portainer reconcile using its own Authentik OAuth identity.

Run as root on the Authentik manager. The initial local Portainer admin is
used only to grant the OAuth identity its role, never to issue its API key.
"""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from uuid import UUID

ACCOUNT = "ai-stand-portainer-reconsiler"


class BootstrapError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def origin(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise BootstrapError("invalid_public_origin")
    return f"https://{parsed.netloc}"


def protected(path: Path) -> str:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise BootstrapError("invalid_secret_permissions")
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise BootstrapError("empty_secret")
    return value


def directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise BootstrapError("invalid_state_directory")


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save_issued_key(path: Path, subject: str, portainer_id: int, token: str) -> None:
    """Persist an operation-bound key before writing Authentik attributes."""
    if not isinstance(token, str) or not token or type(portainer_id) is not int or portainer_id <= 1:
        raise BootstrapError("issued_key_invalid")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        raise BootstrapError("issued_key_journal_exists") from None
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump({"version": 1, "subject": subject, "portainer_id": portainer_id, "token": token}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(path.parent)


def shell(container: str, source: str) -> dict:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", container):
        raise BootstrapError("invalid_authentik_container")
    process = subprocess.run(["docker", "exec", "-i", container, "ak", "shell"],
                             input=source, text=True, capture_output=True, timeout=90, check=False)
    rows = [line[15:] for line in process.stdout.splitlines() if line.startswith("AI_STAND_VALUE ")]
    if process.returncode or len(rows) != 1:
        raise BootstrapError("authentik_profile_operation_failed")
    try:
        value = json.loads(rows[0])
    except (ValueError, TypeError):
        raise BootstrapError("authentik_profile_response_invalid") from None
    if not isinstance(value, dict):
        raise BootstrapError("authentik_profile_response_invalid")
    return value


def profile_token(container: str, replacement: str | None = None) -> str:
    # The database row lock makes preservation of the other attributes and
    # concurrent changes to the token explicit. The script travels over stdin.
    source = '''
import json
from django.db import transaction
from authentik.core.models import User
replacement = REPLACEMENT
with transaction.atomic():
    owner = User.objects.select_for_update().get(username="ai-stand")
    attrs = dict(owner.attributes or {})
    block = dict(attrs.get("ai_stand_portainer") or {})
    if block and block.get("version") != 1:
        raise RuntimeError("portainer block version conflict")
    existing = block.get("reconcile_api_token", "")
    if not isinstance(existing, str):
        raise RuntimeError("portainer token invalid")
    if replacement is not None:
        if existing and existing != replacement:
            raise RuntimeError("portainer token conflict")
        block.update({"version": 1, "reconcile_api_token": replacement})
        attrs["ai_stand_portainer"] = block
        owner.attributes = attrs
        owner.save(update_fields=["attributes"])
        existing = replacement
print("AI_STAND_VALUE " + json.dumps({"token": existing}))
'''.replace("REPLACEMENT", repr(replacement))
    result = shell(container, source)
    if not isinstance(result.get("token"), str):
        raise BootstrapError("authentik_profile_response_invalid")
    return result["token"]


def service_identity(container: str) -> dict:
    source = '''
import json
from authentik.core.models import User
u = User.objects.get(username="ai-stand-portainer-reconsiler")
if (u.type != "service_account" or not u.is_active or u.is_staff or u.is_superuser
    or (u.attributes or {}).get("ai_stand_reconcile_service_account") != "ai-stand-portainer-reconsiler/v1"):
    raise RuntimeError("service identity mismatch")
if not u.email or User.objects.exclude(pk=u.pk).filter(email__iexact=u.email).exists():
    raise RuntimeError("service identity email ambiguous")
print("AI_STAND_VALUE " + json.dumps({"pk": u.pk, "uuid": str(u.uuid), "email": u.email}))
'''
    identity = shell(container, source)
    try:
        UUID(identity["uuid"])
    except (KeyError, ValueError, TypeError, AttributeError):
        raise BootstrapError("authentik_identity_unverified") from None
    if (type(identity.get("pk")) is not int or not isinstance(identity.get("email"), str)
            or not identity["email"]):
        raise BootstrapError("authentik_identity_unverified")
    return identity


def identity_mode(container: str, settings: object) -> str:
    if not isinstance(settings, dict) or settings.get("AuthenticationMethod") != 3:
        raise BootstrapError("portainer_oauth_configuration_invalid")
    oauth = settings.get("OAuthSettings")
    if not isinstance(oauth, dict) or oauth.get("ClientID") != "portainer":
        raise BootstrapError("portainer_oauth_configuration_invalid")
    mode = oauth.get("UserIdentifier")
    if mode == "email":
        return mode
    if mode not in ("sub", "portainer_login"):
        raise BootstrapError("portainer_oauth_identity_mode_invalid")
    source = '''
import json
from authentik.core.models import Application
from authentik.providers.oauth2.models import OAuth2Provider
p = OAuth2Provider.objects.get(name="ai-stand-portainer-oidc")
app = Application.objects.get(slug="portainer")
if app.provider_id != p.pk or p.client_id != "portainer" or p.sub_mode not in ("user_uuid", "user_email"):
    raise RuntimeError("provider identity mode mismatch")
print("AI_STAND_VALUE " + json.dumps({"verified": True, "sub_mode": p.sub_mode}))
'''
    result = shell(container, source)
    if (result.get("verified") is not True
            or result.get("sub_mode") not in ("user_uuid", "user_email")):
        raise BootstrapError("authentik_provider_identity_mode_invalid")
    if mode == "portainer_login":
        if (result["sub_mode"] != "user_uuid" or oauth.get("OAuthAutoCreateUsers") is not False
                or oauth.get("Scopes") != "openid profile email portainer_login"):
            raise BootstrapError("portainer_oauth_identity_mode_invalid")
        return "login"
    # Portainer persists OAuth users by the configured UserIdentifier. When it
    # uses `sub`, Authentik's provider mode determines whether that subject is
    # the immutable UUID or the email. Respect the live, verified mapping so a
    # bootstrap retry never silently creates a second Portainer identity.
    return "uuid" if result["sub_mode"] == "user_uuid" else "email"


def save_identity(path: Path, identity: dict, portainer_id: int) -> None:
    data = {"version": 1, "authentik_uuid": identity["uuid"], "email": identity["email"],
            "portainer_id": portainer_id}
    fd, temporary = tempfile.mkstemp(prefix=".portainer-service-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_identity(path: Path) -> dict:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise BootstrapError("invalid_service_identity_state")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {"version", "authentik_uuid", "email", "portainer_id"} or value["version"] != 1:
        raise BootstrapError("invalid_service_identity_state")
    return value


class Client:
    def __init__(self, auth: str, portainer: str):
        self.auth, self.portainer = origin(auth), origin(portainer)
        self.jar = http.cookiejar.CookieJar()
        self.auth_client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())
        self.portainer_client = urllib.request.build_opener(NoRedirect())

    def call(self, url: str, body=None, *, jwt=None, key=None, method=None, html=False):
        target = urllib.parse.urlsplit(url)
        target_origin = f"{target.scheme}://{target.netloc}"
        if target_origin not in (self.auth, self.portainer) or target.username or target.password:
            raise BootstrapError("untrusted_http_target")
        headers = {"Accept": "text/html" if html else "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            if target_origin == self.portainer:
                headers["Origin"] = self.portainer
            else:
                headers["Origin"] = self.auth
                headers["Referer"] = self.auth + "/"
                csrf = next((c.value for c in self.jar if c.name == "authentik_csrf"), None)
                if csrf:
                    headers["X-authentik-CSRF"] = csrf
        if jwt:
            headers["Authorization"] = "Bearer " + jwt
        if key:
            headers["X-API-Key"] = key
        req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                     headers=headers, method=method)
        try:
            response = (self.auth_client if target_origin == self.auth else self.portainer_client).open(req, timeout=30)
        except urllib.error.HTTPError as error:
            if error.code in (301, 302, 303):
                return {"redirect": error.headers.get("Location", "")}
            raise BootstrapError("http_status_" + str(error.code)) from None
        except (OSError, TimeoutError, urllib.error.URLError):
            raise BootstrapError("http_unavailable") from None
        with response:
            data = response.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise BootstrapError("http_response_too_large")
        if html:
            return {}
        try:
            result = json.loads(data) if data else {}
        except ValueError:
            raise BootstrapError("http_response_invalid") from None
        if not isinstance(result, dict):
            raise BootstrapError("http_response_invalid")
        return result

    def follow_auth(self, response: dict) -> dict:
        for _ in range(8):
            if "redirect" not in response:
                return response
            url = urllib.parse.urljoin(self.auth, response["redirect"])
            if not url.startswith(self.auth + "/api/v3/flows/executor/"):
                raise BootstrapError("unexpected_auth_redirect")
            response = self.call(url)
        raise BootstrapError("too_many_auth_redirects")

    def login(self, password: str, expected: dict) -> dict:
        self.call(self.auth + "/if/flow/default-authentication-flow/", html=True)
        endpoint = self.auth + "/api/v3/flows/executor/default-authentication-flow/"
        response = self.call(endpoint)
        for _ in range(8):
            response = self.follow_auth(response)
            component = response.get("component")
            if response.get("response_errors"):
                raise BootstrapError("authentik_login_rejected")
            if component == "ak-stage-identification":
                response = self.call(endpoint, {"component": component, "uid_field": ACCOUNT})
            elif component == "ak-stage-password":
                response = self.call(endpoint, {"component": component, "password": password})
            elif component == "xak-flow-redirect":
                break
            else:
                raise BootstrapError("unsupported_authentik_login_stage")
        else:
            raise BootstrapError("authentik_login_incomplete")
        me = self.call(self.auth + "/api/v3/core/users/me/").get("user")
        if (not isinstance(me, dict) or me.get("username") != ACCOUNT or not me.get("is_active")
                or me.get("pk") != expected["pk"] or me.get("email", "").lower() != expected["email"].lower()):
            raise BootstrapError("authentik_identity_unverified")
        return expected

    def oauth(self, redirect_uri: str, username: str, scope: str = "openid profile email") -> tuple[dict, str]:
        parsed = urllib.parse.urlsplit(redirect_uri)
        if f"{parsed.scheme}://{parsed.netloc}" != self.portainer or parsed.fragment or parsed.query:
            raise BootstrapError("portainer_redirect_invalid")
        state = secrets.token_urlsafe(24)
        query = urllib.parse.urlencode({"client_id": "portainer", "response_type": "code",
            "redirect_uri": redirect_uri, "scope": scope, "state": state})
        response = self.call(self.auth + "/application/o/authorize/?" + query)
        location = response.get("redirect", "")
        parts = urllib.parse.urlsplit(urllib.parse.urljoin(self.auth, location))
        if f"{parts.scheme}://{parts.netloc}" == self.auth:
            if not re.fullmatch(r"/if/flow/[a-zA-Z0-9-]+/", parts.path):
                raise BootstrapError("unexpected_oauth_flow")
            self.call(urllib.parse.urlunsplit(parts), html=True)
            slug = parts.path.split("/")[3]
            endpoint = self.auth + "/api/v3/flows/executor/" + slug + "/?" + urllib.parse.urlencode({"query": parts.query})
            response = self.call(endpoint)
            for _ in range(12):
                if response.get("response_errors"):
                    raise BootstrapError("oauth_consent_rejected")
                if "redirect" in response:
                    next_url = urllib.parse.urljoin(self.auth, response["redirect"])
                    if next_url.startswith(self.auth + "/api/v3/flows/executor/"):
                        response = self.call(next_url)
                        continue
                    location = next_url
                    break
                if response.get("component") == "ak-stage-consent":
                    token = response.get("token")
                    if not isinstance(token, str) or not token:
                        raise BootstrapError("oauth_consent_token_missing")
                    response = self.call(endpoint, {"component": "ak-stage-consent", "token": token})
                elif response.get("component") == "xak-flow-redirect":
                    location = urllib.parse.urljoin(self.auth, response.get("to", ""))
                    break
                else:
                    raise BootstrapError("unsupported_oauth_consent_stage")
            else:
                raise BootstrapError("oauth_consent_incomplete")
        else:
            location = urllib.parse.urlunsplit(parts)
        callback = urllib.parse.urlsplit(location)
        expected = urllib.parse.urlsplit(redirect_uri)
        parameters = urllib.parse.parse_qs(callback.query, strict_parsing=True)
        if ((callback.scheme, callback.netloc, callback.path) != (expected.scheme, expected.netloc, expected.path)
                or parameters.get("state") != [state] or len(parameters.get("code", [])) != 1
                or "error" in parameters):
            raise BootstrapError("oauth_callback_invalid")
        jwt = self.call(self.portainer + "/api/auth/oauth/validate", {"code": parameters["code"][0]}).get("jwt")
        if not isinstance(jwt, str) or not jwt:
            raise BootstrapError("portainer_oauth_failed")
        me = self.call(self.portainer + "/api/users/me", jwt=jwt)
        if (not isinstance(me.get("Id"), int) or me["Id"] <= 1
                or me.get("Username", "").lower() != username.lower() or me.get("Role") not in (1, 2)):
            raise BootstrapError("portainer_identity_unverified")
        return me, jwt


def bootstrap(args) -> str:
    directory(args.state_dir)
    client = Client(args.authentik, args.portainer)
    marker = args.state_dir / "portainer-key-issuance.json"
    ledger = args.state_dir / "portainer-service-identity.json"
    owner = service_identity(args.authentik_container)
    existing = profile_token(args.authentik_container)
    if existing:
        me = client.call(client.portainer + "/api/users/me", key=existing)
        mode = identity_mode(args.authentik_container, client.call(client.portainer + "/api/settings", key=existing))
        verified = load_identity(ledger)
        username = owner["email"] if mode == "email" else owner["uuid"]
        if (me.get("Role") != 1 or not isinstance(me.get("Id"), int) or me["Id"] <= 1
                or str(me.get("Username", "")).lower() != username.lower()
                or verified != {"version": 1, "authentik_uuid": owner["uuid"], "email": owner["email"],
                                "portainer_id": me["Id"]}):
            raise BootstrapError("existing_service_key_invalid")
        if marker.exists():
            marker.unlink()
            sync_directory(args.state_dir)
        return "unchanged"
    if marker.exists():
        raise BootstrapError("key_issuance_result_unknown")
    if ledger.exists():
        raise BootstrapError("service_identity_state_without_key")
    owner = client.login(protected(args.app_password_file), owner)
    admin = client.call(client.portainer + "/api/auth", {
        "Username": "admin", "Password": protected(args.admin_password_file)}).get("jwt")
    if not isinstance(admin, str) or not admin:
        raise BootstrapError("initial_admin_auth_failed")
    settings = client.call(client.portainer + "/api/settings", jwt=admin)
    mode = identity_mode(args.authentik_container, settings)
    oauth_settings = settings.get("OAuthSettings") or {}
    redirect_uri = oauth_settings.get("RedirectURI")
    if settings.get("AuthenticationMethod") != 3 or oauth_settings.get("ClientID") != "portainer" or not isinstance(redirect_uri, str):
        raise BootstrapError("portainer_oauth_configuration_invalid")
    username = owner["email"] if mode == "email" else owner["uuid"]
    scopes = oauth_settings["Scopes"] if mode == "login" else "openid profile email"
    me, jwt = client.oauth(redirect_uri, username, scopes)
    if me["Role"] == 2:
        service_id = me["Id"]
        client.call(client.portainer + f"/api/users/{me['Id']}", {"Role": 1}, jwt=admin, method="PUT")
        me, jwt = client.oauth(redirect_uri, username, scopes)
        if me["Id"] != service_id:
            raise BootstrapError("portainer_identity_changed")
    if me["Role"] != 1:
        raise BootstrapError("service_role_not_granted")
    # Persist the intent before the non-idempotent API call. If the reply is
    # lost, never silently issue another credential on a subsequent run.
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump({"version": 1, "subject": owner["uuid"], "portainer_id": me["Id"]}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(args.state_dir)
    result = client.call(client.portainer + f"/api/users/{me['Id']}/tokens",
                         {"description": "ai-stand portainer reconcile"}, jwt=jwt)
    token = result.get("rawAPIKey")
    if not isinstance(token, str) or not token:
        raise BootstrapError("key_issuance_result_unknown")
    check = client.call(client.portainer + "/api/users/me", key=token)
    if check.get("Id") != me["Id"] or check.get("Role") != 1:
        raise BootstrapError("issued_service_key_invalid")
    if service_identity(args.authentik_container) != owner:
        raise BootstrapError("authentik_identity_changed")
    save_identity(ledger, owner, me["Id"])
    issued = args.state_dir / "portainer-issued-key.json"
    if getattr(args, "retain_issued_token", False):
        save_issued_key(issued, owner["uuid"], me["Id"], token)
    profile_token(args.authentik_container, token)
    marker.unlink()
    sync_directory(args.state_dir)
    return "created"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authentik", required=True)
    parser.add_argument("--portainer", required=True)
    parser.add_argument("--authentik-container", required=True)
    parser.add_argument("--app-password-file", type=Path, required=True)
    parser.add_argument("--admin-password-file", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--retain-issued-token", action="store_true")
    args = parser.parse_args()
    try:
        print("portainer_reconcile_bootstrap=" + bootstrap(args))
        return 0
    except BootstrapError as error:
        print("portainer_reconcile_bootstrap=failed reason=" + str(error))
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("portainer_reconcile_bootstrap=failed reason=operation_failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
