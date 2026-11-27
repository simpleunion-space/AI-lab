#!/usr/bin/env python3
"""Confirm a legacy Portainer OAuth owner through an isolated browser session."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "checks"))
from runtime import swarm as deploy
import sso


class CaptureError(ValueError):
    """A safe, value-free owner capture failure."""


def capture(context, page, profile: dict, account: str, password: str | None,
            portainer_id: int | None) -> dict:
    from _shared.sso_browser import get_identity, login_authentik
    from playwright.sync_api import Error as BrowserError

    trust = "https://" + profile["domains"]["authentik"]
    target = "https://" + profile["domains"]["portainer"]

    def identity():
        try:
            row = get_identity(context, trust)
        except BrowserError:
            return None
        if isinstance(row, dict) and row.get("username") == account and row.get("is_active") is True:
            return row
        return None

    if password is None:
        page.goto(trust + "/if/user/", wait_until="domcontentloaded", timeout=45000)
        before = None
        for _ in range(180):
            before = identity()
            if before:
                break
            page.wait_for_timeout(1000)
    else:
        before = login_authentik(context, page, trust, account, password)
    if not before or before.get("username") != account or before.get("is_active") is not True:
        raise CaptureError("authentik_session_unverified")

    oauth_state = None
    callback_state = None

    def observe(request):
        nonlocal oauth_state, callback_state
        if not request.is_navigation_request():
            return
        parsed = urlsplit(request.url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        query = parse_qs(parsed.query)
        state = query.get("state", [])
        if len(state) != 1 or not state[0]:
            return
        if (origin == trust and parsed.path == "/application/o/authorize/"
                and query.get("client_id") == ["portainer"]):
            oauth_state = state[0]
        elif origin == target and len(query.get("code", [])) == 1 and "error" not in query:
            callback_state = state[0]

    page.on("request", observe)
    try:
        page.goto(target + "/", wait_until="domcontentloaded", timeout=45000)
        link = page.get_by_role("link", name=re.compile("login with oauth|authentik|sign in with", re.I)).first
        link.wait_for(state="visible", timeout=15000)
        link.click()
        deadline = time.monotonic() + (180 if password is None else 45)
        reauthenticated = False
        while time.monotonic() < deadline:
            current = urlsplit(page.url)
            origin = f"{current.scheme}://{current.netloc}"
            if oauth_state and callback_state == oauth_state and origin == target:
                break
            if (password is not None and oauth_state and not reauthenticated and origin == trust
                    and current.path == "/if/flow/default-authentication-flow/"):
                reauthenticate(page, account, password)
                reauthenticated = True
            if origin == trust and current.path == "/if/flow/default-provider-authorization-explicit-consent/":
                button = page.get_by_role("button", name=re.compile(r"^(continue|продолжить)$", re.I)).first
                if button.is_visible():
                    button.click()
            page.wait_for_timeout(250)
        else:
            raise CaptureError("oauth_callback_unverified")
    finally:
        page.remove_listener("request", observe)

    for _ in range(80):
        response = context.request.get(target + "/api/users/me", max_redirects=0, timeout=12000)
        cookies = [row for row in context.cookies(target)
                   if row["name"] == "portainer_api_key" and row["httpOnly"]]
        if response.ok and len(cookies) == 1:
            principal = response.json()
            break
        page.wait_for_timeout(250)
    else:
        raise CaptureError("portainer_session_unverified")

    after = identity()
    pk, email = before.get("pk"), before.get("email")
    if not isinstance(principal, dict):
        raise CaptureError("owner_evidence_unverified")
    target_id, login = principal.get("Id"), principal.get("Username")
    cookie = cookies[0]["value"]
    if (after is None or type(pk) is not int or pk < 1 or after.get("pk") != pk
            or not isinstance(email, str) or not re.fullmatch(r"[^\s@]+@[^\s@]+", email)
            or not isinstance(after.get("email"), str) or after["email"].casefold() != email.casefold()
            or type(target_id) is not int or target_id <= 1
            or (portainer_id is not None and target_id != portainer_id)
            or not isinstance(login, str) or login.casefold() != email.casefold()
            or not cookie or len(cookie) > 8192 or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", cookie)):
        raise CaptureError("owner_evidence_unverified")
    return {"account": account, "authentik_pk": pk, "email": email.lower(),
            "portainer_id": target_id, "portainer_cookie": cookie}


def reauthenticate(page, account: str, password: str) -> None:
    identifier = page.locator("#ak-identifier-input")
    identifier.wait_for(state="visible", timeout=15000)
    identifier.fill(account)
    identifier.press("Enter")
    for _ in range(120):
        for field in page.locator('input[type="password"]').all():
            box = field.bounding_box() if field.is_visible() else None
            if box and box["x"] >= 0 and box["y"] >= 0:
                field.fill(password)
                field.press("Enter")
                return
        page.wait_for_timeout(250)
    raise CaptureError("authentik_reauthentication_unavailable")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", default="kurkin-family__labs__m01")
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--account", choices=("test-admin", "akadmin"), default="test-admin")
    parser.add_argument("--portainer-id", type=int)
    args = parser.parse_args()
    if args.account == "akadmin" and (args.portainer_id is None or args.portainer_id <= 1):
        parser.error("--account akadmin requires a non-bootstrap --portainer-id")

    phase = "profile"
    try:
        profile = deploy.read_profile(args.profile or ROOT / "deployment.json")
        deploy.validate_profile(profile)
        if profile["installation"] != args.installation:
            raise CaptureError("profile_mismatch")
        node = profile["deploymentNode"]
        remote = SimpleNamespace(context=None, ssh="ssh")
        common = ["--installation", profile["installation"], "--node-name", node]

        def verify_backup() -> None:
            deploy._run_verified_host_command(remote, profile, node, "python3",
                "components/portainer/prepare_owner_capture.py", ["verify", *common], {},
                "Portainer owner capture backup")

        phase = "backup_before_capture"
        verify_backup()
        phase = "browser_setup"
        from playwright.sync_api import sync_playwright
        interactive = args.account == "akadmin"
        password = None if interactive else sso._read_secrets(profile, (args.account,))[args.account]
        executable = os.environ.get("AI_STAND_BROWSER") or None
        temp_base = ROOT.parent / ".tmp"
        temp_base.mkdir(mode=0o700, exist_ok=True)
        if temp_base.is_symlink():
            raise CaptureError("browser_temp_unsafe")
        with tempfile.TemporaryDirectory(prefix="portainer-owner-", dir=temp_base) as browser_data:
            with sync_playwright() as browser:
                phase = "browser_capture"
                context = browser.chromium.launch_persistent_context(
                    browser_data, executable_path=executable, headless=not interactive)
                try:
                    if interactive:
                        print("INFO owner_capture requires interactive Authentik and Portainer sign-ins", flush=True)
                    page = context.pages[0] if context.pages else context.new_page()
                    evidence = capture(context, page, profile, args.account, password, args.portainer_id)
                    phase = "backup_after_capture"
                    verify_backup()
                    phase = "record_confirmed_owner"
                    target = ["--account", args.account]
                    if args.portainer_id is not None:
                        target.extend(["--portainer-id", str(args.portainer_id)])
                    deploy._run_verified_host_command(remote, profile, node, "python3",
                        "components/portainer/record_confirmed_owner.py", [*common, *target], {},
                        "Portainer owner capture", stdin_payload=json.dumps(evidence).encode("utf-8"))
                finally:
                    context.close()
    except CaptureError as error:
        print(f"FAIL owner_capture {error} phase={phase}", flush=True)
        return 1
    except (ImportError, OSError, ValueError, KeyError, subprocess.SubprocessError, deploy.DeployError):
        print(f"FAIL owner_capture verification_unavailable phase={phase}", flush=True)
        return 1
    except Exception as error:
        if type(error).__module__.startswith("playwright."):
            print(f"FAIL owner_capture browser_unavailable phase={phase}", flush=True)
            return 1
        raise
    print("PASS owner_capture confirmed", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
