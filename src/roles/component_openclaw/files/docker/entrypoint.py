#!/usr/bin/env python3
"""Prepare the unprivileged Gateway and wait for its configured model route."""
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


ENABLED = {"1", "true", "TRUE", "yes", "YES", "on", "ON"}


def log(message, *, error=False):
    print("[openclaw]", message, file=sys.stderr if error else sys.stdout, flush=True)


def start_ssh_agent():
    key = Path("/run/ai-stand/ssh/id_ed25519")
    host_key = Path("/run/ai-stand/gitea_known_hosts")
    passphrase = Path("/run/ai-stand/ssh/passphrase")
    if not os.access(key, os.R_OK):
        return
    if not os.access(host_key, os.R_OK):
        log("Personal SSH key is present but the pinned Gitea host key is unavailable; SSH identity withheld",
            error=True)
        return
    directory = Path("/tmp/ai-stand-ssh")
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    expected = (int(os.environ.get("IM_UID") or "10000"), int(os.environ.get("IM_GID") or "20000"))
    if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != expected or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Refusing unexpected SSH agent directory")
    agent = directory / "agent.sock"
    try:
        if not stat.S_ISSOCK(agent.lstat().st_mode):
            raise ValueError("Refusing unexpected SSH agent socket path")
        agent.unlink()
    except FileNotFoundError:
        pass
    subprocess.run(["ssh-agent", "-a", str(agent)], check=True, stdout=subprocess.DEVNULL)
    os.environ["SSH_AUTH_SOCK"] = str(agent)
    environment = dict(os.environ)
    if os.access(passphrase, os.R_OK):
        environment.update(SSH_ASKPASS="/usr/local/bin/openclaw-ssh-askpass",
                           SSH_ASKPASS_REQUIRE="force", DISPLAY=":ai-stand")
    try:
        result = subprocess.run(["ssh-add", str(key)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env=environment, check=False, timeout=20)
        loaded = result.returncode == 0
    except subprocess.TimeoutExpired:
        loaded = False
    if loaded:
        log("Personal SSH key is available with strict Gitea host-key checking")
    else:
        os.environ.pop("SSH_AUTH_SOCK", None)
        log("Personal SSH key could not be loaded; Gitea SSH access is unavailable", error=True)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def wait_for_agentgateway(url, timeout):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    request = Request(url, headers={"Authorization": "Bearer " + os.environ["AGENTGATEWAY_TOKEN"]})
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            socket.getaddrinfo("agentgateway", None)
            with opener.open(request, timeout=5) as response:
                if 200 <= response.status < 300:
                    return
        except OSError:
            pass
        time.sleep(5)
    raise ValueError(f"Agentgateway was not reachable within {timeout}s")


def read_token(setting, *, fixed_path=None):
    path = os.environ.get(setting + "_FILE")
    if not path:
        return
    if fixed_path is not None and path != fixed_path:
        raise ValueError(f"Refusing unexpected {setting}_FILE")
    token = Path(path).read_text(encoding="utf-8").rstrip("\n")
    if fixed_path is not None and not token:
        raise ValueError(f"{setting} is empty")
    os.environ[setting] = token


def main():
    os.environ["PATH"] = "/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin:/home/ai/.local/bin"
    port = os.environ.get("OPENCLAW_GATEWAY_PORT") or "18789"
    base = os.environ.get("OPENCLAW_AGENTGATEWAY_BASE_URL", "").rstrip("/")
    parsed = urlsplit(base)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or parsed.query):
        raise ValueError("OPENCLAW_AGENTGATEWAY_BASE_URL is invalid")
    timeout = int(os.environ.get("OPENCLAW_AGENTGATEWAY_WAIT_SECONDS") or "600")
    if os.environ.get("OPENCLAW_AUTHENTIK_TRUSTED_PROXY_ENABLED", "0") not in ENABLED:
        read_token("OPENCLAW_GATEWAY_TOKEN")
    read_token("AGENTGATEWAY_TOKEN")
    read_token("OPENCLAW_EMBEDDING_TOKEN", fixed_path="/run/secrets/openclaw-embedding-token")
    start_ssh_agent()
    subprocess.run(["openclaw", "plugins", "registry", "--refresh"], check=True)
    log("Merging managed local-provider configuration")
    subprocess.run(["node", "/opt/openclaw/init.mjs"], check=True)
    log("Waiting for the Agentgateway model route")
    wait_for_agentgateway(base + "/models", timeout)
    log(f"Starting gateway on 0.0.0.0:{port}")
    os.execvp("openclaw", ["openclaw", "gateway", "run", "--bind", "lan", "--port", port])


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        log(str(error), error=True)
        sys.exit(1)
    except (KeyError, OSError, subprocess.SubprocessError):
        log("Gateway startup failed", error=True)
        sys.exit(1)
