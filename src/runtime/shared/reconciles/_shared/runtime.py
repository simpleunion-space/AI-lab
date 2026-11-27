#!/usr/bin/env python3
"""Shared scheduler and HTTP helpers used by the independent reconcile services.

    runtime.py run          run jobs selected by RECONCILE_JOBS
    runtime.py receive      accept a certificate transfer on the receiver node
    runtime.py healthcheck  exit 0 while the process is alive and making progress

Jobs of `run` start after a 180-second delay and then run every 300 seconds,
except Certbot renewal, which runs every 24 hours. Each job has its own request
timeout and never overlaps itself. A long run delays its next attempt until the
current operation has finished. Healthchecks remain independent.

The scheduled functions reconcile Open WebUI settings, OpenClaw
tenant state and intents, and llama.cpp runtime/model state. Agentgateway and
Nginx have their own owner loops. A missing optional input is skipped instead
of treated as a failure.

Nothing here prints secrets: the jobs' own output is passed through, and they were written not to emit any.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import re
import stat
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

HEARTBEAT = Path(os.environ.get("RECONCILE_HEARTBEAT", "/tmp/reconcile.heartbeat"))
HEARTBEAT_SECONDS = 15
HEALTHY_WITHIN = 90
OUTPUT_TAIL_BYTES = 64 * 1024
MAX_CERT_BODY = 8 * 1024 * 1024
MAX_ROUTE_MAP_BODY = 64 * 1024
RECONCILE_INTERVAL_SECONDS = 300
RECONCILE_FIRST_ATTEMPT_SECONDS = 180
CERTBOT_INTERVAL_SECONDS = 24 * 60 * 60


def log(**event) -> None:
    print(json.dumps(event, sort_keys=True, separators=(",", ":")), flush=True)


# --- jobs --------------------------------------------------------------------------------------------------------------

class Job:
    def __init__(self, name: str, argv: list[str], interval: int, timeout: int, first_delay: int,
                 requires: list[str] | None = None, env: dict[str, str] | None = None):
        self.name, self.argv, self.interval, self.timeout = name, argv, interval, timeout
        self.first_delay, self.requires, self.env = first_delay, requires or [], env or {}


def seconds(env: dict[str, str], name: str, default: int, low: int = 1, high: int = 7 * 86400) -> int:
    raw = env.get(name, str(default)).strip()
    if not raw.isdigit() or not low <= int(raw) <= high:
        raise SystemExit(f"{name} must be an integer from {low} to {high}")
    return int(raw)


def storage_root(env: dict[str, str]) -> str:
    """The installation's storage root; compose passes it, so no path under it is spelled out here."""
    root = env.get("STORAGE_ROOT", "")
    if not root.startswith("/") or root.endswith("/") or ".." in root:
        raise SystemExit("STORAGE_ROOT must be the installation's absolute storage root")
    return root


def job_table(env: dict[str, str]) -> dict[str, Job]:
    storage = storage_root(env)
    repo = env.get("AI_STAND_REPO", "/home/setup/ai-stand")
    installation = env.get("AI_STAND_INSTALLATION", "")
    node = env.get("AI_STAND_NODE", "")
    identity_config = env.get("OPENWEBUI_MODEL_ACCESS_CONFIG", f"{storage}/ai-stand-data/identity/openwebui-model-access.json")
    openclaw_tenant_config = env.get(
        "OPENCLAW_TENANT_CONFIG", f"{storage}/ai-stand-data/openclaw-tenants/controller.json"
    )
    openclaw_cycle_lock = env.get("OPENCLAW_CYCLE_LOCK", "/run/lock/ai-stand-openclaw-cycle.lock")
    python = sys.executable or "/usr/bin/python3"
    return {
        "model-access": Job(
            "model-access", [python, f"{repo}/reconciles/openwebui/openwebui-scripts/model_access_snapshot.py", "--apply"],
            interval=RECONCILE_INTERVAL_SECONDS, timeout=seconds(env, "RECONCILE_MODEL_ACCESS_TIMEOUT", 240),
            first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS, requires=[identity_config]),
        "tool-servers": Job(
            "tool-servers", [python, f"{repo}/reconciles/openwebui/openwebui-scripts/tool_server_sync.py"],
            interval=RECONCILE_INTERVAL_SECONDS, timeout=seconds(env, "RECONCILE_TOOL_SERVERS_TIMEOUT", 600),
            first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS,
            requires=[f"{repo}/deployment.json"]),
        "openclaw-cycle": Job(
            "openclaw-cycle",
            [python, f"{repo}/reconciles/openclaw/tenants/cycle.py", "--config", openclaw_tenant_config,
             "--repo", repo, "--lock-file", openclaw_cycle_lock],
            interval=RECONCILE_INTERVAL_SECONDS,
            timeout=seconds(env, "RECONCILE_OPENCLAW_TENANT_TIMEOUT", 1200),
            first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS,
            requires=[openclaw_tenant_config]),
        "openclaw-route-refresh": Job(
            "openclaw-route-refresh",
            [python, f"{repo}/reconciles/openclaw/tenants/refresh_routes.py", "--config", openclaw_tenant_config],
            interval=RECONCILE_INTERVAL_SECONDS,
            timeout=seconds(env, "RECONCILE_OPENCLAW_ROUTE_TIMEOUT", 600),
            first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS, requires=[openclaw_tenant_config]),
        "mcp-membership": Job(
            "mcp-membership",
            [python, f"{repo}/reconciles/openclaw/tenants/publish_mcp_access.py", "--config", openclaw_tenant_config],
            interval=RECONCILE_INTERVAL_SECONDS,
            timeout=seconds(env, "RECONCILE_MCP_MEMBERSHIP_TIMEOUT", 100, low=10, high=110),
            first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS, requires=[openclaw_tenant_config]),
        # Separate worker threads keep the short readiness lease and route
        # withdrawal independent of long model downloads/bootstraps.
        # These model jobs remain opt-in until the complete protected
        # bootstrap, relay and withdrawal checks have been accepted.
        "local-model-sync": Job(
            "local-model-sync", [python, f"{repo}/reconciles/llama-cpp/model-catalog/cycle.py", "sync", "--repo", repo,
                                 "--storage", storage, "--installation", installation, "--node", node],
            interval=RECONCILE_INTERVAL_SECONDS, timeout=120, first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS),
        "local-model-prepare": Job(
            "local-model-prepare", [python, f"{repo}/reconciles/llama-cpp/model-catalog/cycle.py", "prepare", "--repo", repo,
                                    "--storage", storage, "--installation", installation, "--node", node],
            interval=RECONCILE_INTERVAL_SECONDS, timeout=86400, first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS),
        "local-model-observe": Job(
            "local-model-observe",
            ([python, f"{repo}/reconciles/llama-cpp/model-catalog/node_observe.py",
              "--repo", repo, "--installation", installation, "--node", node]
             if env.get("AI_STAND_MODEL_ROLE", "owner") == "observer" else
             [python, f"{repo}/reconciles/llama-cpp/model-catalog/cycle.py", "observe", "--repo", repo,
              "--storage", storage, "--installation", installation, "--node", node]),
            interval=RECONCILE_INTERVAL_SECONDS, timeout=180, first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS),
        "local-model-adoption-refresh": Job(
            "local-model-adoption-refresh",
            [python, f"{repo}/reconciles/llama-cpp/model-catalog/publish_ready.py", "--apply",
             "--adoption-refresh", "--profile", f"{storage}/ai-stand-data/models/instances.json",
             "--pins", f"{storage}/ai-stand-data/models/image-pins.json",
             "--budgets", f"{storage}/ai-stand-data/models/budgets.json",
             "--bundle", f"{storage}/ai-stand-data/models/active.json"],
            interval=RECONCILE_INTERVAL_SECONDS, timeout=180, first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS,
            requires=[f"{storage}/ai-stand-data/models/instances.json",
                      f"{storage}/ai-stand-data/models/image-pins.json",
                      f"{storage}/ai-stand-data/models/budgets.json",
                      f"{storage}/ai-stand-data/models/active.json"]),
        "local-model-adoption-confirm": Job(
            "local-model-adoption-confirm",
            [python, f"{repo}/reconciles/llama-cpp/model-catalog/confirm_adoption.py",
             "--installation", installation, "--storage", storage],
            interval=RECONCILE_INTERVAL_SECONDS, timeout=180, first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS,
            requires=[f"{storage}/ai-stand-data/models/active.json"]),
        "local-model-stage": Job(
            "local-model-stage", [python, f"{repo}/reconciles/llama-cpp/model-catalog/cycle.py", "stage", "--repo", repo,
                                  "--storage", storage, "--installation", installation, "--node", node],
            interval=RECONCILE_INTERVAL_SECONDS,
            timeout=seconds(env, "RECONCILE_LOCAL_MODEL_STAGE_TIMEOUT", 3600), first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS),
        "local-model-refresh": Job(
            "local-model-refresh", [python, f"{repo}/reconciles/llama-cpp/model-catalog/cycle.py", "refresh", "--repo", repo,
                                    "--storage", storage, "--installation", installation, "--node", node],
            interval=RECONCILE_INTERVAL_SECONDS,
            timeout=seconds(env, "RECONCILE_LOCAL_MODEL_REFRESH_TIMEOUT", 240), first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS),
        "local-model-chat-refresh": Job(
            "local-model-chat-refresh", [python, f"{repo}/reconciles/llama-cpp/model-catalog/cycle.py", "refresh-chat",
                                         "--repo", repo, "--storage", storage, "--installation", installation,
                                         "--node", node],
            interval=RECONCILE_INTERVAL_SECONDS, timeout=180, first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS),
        "local-model-chat-promote": Job(
            "local-model-chat-promote", [python, f"{repo}/reconciles/llama-cpp/model-catalog/cycle.py", "promote-chat",
                                          "--repo", repo, "--storage", storage, "--installation", installation,
                                          "--node", node],
            interval=RECONCILE_INTERVAL_SECONDS, timeout=240, first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS),
        "certbot": Job(
            "certbot", [python, env.get("CERTBOT_RENEW_SCRIPT",
                                         f"{repo}/reconciles/certbot/renew.py")],
            interval=CERTBOT_INTERVAL_SECONDS, timeout=seconds(env, "RECONCILE_CERTBOT_TIMEOUT", 3600),
            first_delay=RECONCILE_FIRST_ATTEMPT_SECONDS),
    }


def run_command(argv: list[str], timeout: int, env: dict[str, str], *,
                stop_event: threading.Event | None = None) -> tuple[int, str]:
    """Run argv in its own process group; on timeout kill the whole group. Returns (exit code, output tail)."""
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                               start_new_session=True)
    try:
        if stop_event is None:
            try:
                output, _ = process.communicate(timeout=timeout)
                code = process.returncode
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                output, _ = process.communicate()
                code = 124
        else:
            deadline = time.monotonic() + timeout
            while True:
                if stop_event.is_set():
                    was_running = process.poll() is None
                    if was_running:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    output, _ = process.communicate()
                    code = 125 if was_running else process.returncode
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if process.poll() is None:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    output, _ = process.communicate()
                    code = 124
                    break
                try:
                    output, _ = process.communicate(timeout=min(0.25, remaining))
                    code = process.returncode
                    break
                except subprocess.TimeoutExpired:
                    continue
        return code, output[-OUTPUT_TAIL_BYTES:].decode("utf-8", "replace")
    except BaseException:
        # Do not leave a detached writer behind if its runner fails unexpectedly.
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            process.communicate()
        except Exception:
            pass
        raise


class Runner(threading.Thread):
    def __init__(self, job: Job, stop: threading.Event, environ: dict[str, str]):
        super().__init__(name=job.name, daemon=True)
        self.job, self.stop_event, self.environ = job, stop, environ
        self.cancel_on_stop = False
        self.last: dict = {}

    def run(self) -> None:
        if self.stop_event.wait(self.job.first_delay):
            return
        while True:
            started = time.monotonic()
            succeeded = self.once()
            if self.stop_event.is_set():
                return
            # Cadence is installation policy, not a user attribute.
            candidate = self.job.interval
            elapsed = time.monotonic() - started
            # A timed-out, failed, or overlong cycle must not widen the next one.
            self.job.interval = (candidate if succeeded and elapsed <= self.job.interval
                                 else min(self.job.interval, candidate))
            # A slow job must not spin and flood Authentik on completion.
            delay = max(10, self.job.interval - (time.monotonic() - started))
            if self.stop_event.wait(delay):
                return

    def once(self) -> bool:
        missing = [path for path in self.job.requires if not os.path.exists(path)]
        if missing:
            self.last = {"job": self.job.name, "result": "skipped"}
            log(event="job-skipped", job=self.job.name, missing=missing)
            return False
        started = time.monotonic()
        env = {**self.environ, **self.job.env}
        try:
            if self.cancel_on_stop:
                code, output = run_command(self.job.argv, self.job.timeout, env, stop_event=self.stop_event)
            else:
                code, output = run_command(self.job.argv, self.job.timeout, env)
        except OSError as error:
            code, output = 127, f"cannot start: {type(error).__name__}"
        took = round(time.monotonic() - started, 1)
        for line in output.splitlines():
            print(f"[{self.job.name}] {line}", flush=True)
        self.last = {"job": self.job.name, "exit": code, "seconds": took, "at": int(time.time())}
        log(event="job" if code == 0 else "job-failed", job=self.job.name, exit=code, seconds=took)
        return code == 0


class DynamicRunnerSet:
    """Switch selected job threads without overlapping jobs across a handoff."""

    def __init__(self, table: dict[str, Job], environ: dict[str, str], *,
                 runner_factory=None, stop_wait_seconds: float = 10):
        self.table = table
        self.environ = environ
        self.runner_factory = runner_factory or Runner
        self.stop_wait_seconds = max(0.0, stop_wait_seconds)
        self.runners: dict[str, Runner] = {}
        self.faulted = False

    @property
    def healthy(self) -> bool:
        if self.faulted:
            return False
        crashed = [name for name, runner in self.runners.items()
                   if not runner.is_alive() and not runner.stop_event.is_set()]
        if crashed:
            self.quarantine("runner-exited", crashed)
            return False
        return True

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self.runners)

    def sync(self, requested: list[str]) -> bool:
        names = list(dict.fromkeys(requested))
        if not names or any(name not in self.table for name in names):
            return False

        if self.faulted:
            busy = self._stop_and_wait(list(self.runners.values()))
            if busy:
                log(event="job-handoff-blocked", reason="faulted-runner-still-running", jobs=sorted(busy))
            else:
                self.runners.clear()
            return False

        # A failed runner makes the result of the whole selected set uncertain.
        # Stop every other job before refusing further work; do not restart any
        # job set in this container after that fault.
        crashed = [name for name, runner in self.runners.items()
                   if not runner.is_alive() and not runner.stop_event.is_set()]
        if crashed:
            self.quarantine("runner-exited", crashed)
            return False

        desired = set(names)
        stopping = {name: runner for name, runner in self.runners.items()
                    if name not in desired or runner.stop_event.is_set()}
        busy = self._stop_and_wait(list(stopping.values()))
        if busy:
            log(event="job-handoff-blocked", reason="old-job-still-running", jobs=sorted(busy))
            return False

        for name in stopping:
            self.runners.pop(name, None)
        for name in names:
            if name in self.runners:
                continue
            runner = self.runner_factory(self.table[name], threading.Event(), self.environ)
            runner.cancel_on_stop = True
            self.runners[name] = runner
            runner.start()
        return True

    def quarantine(self, reason: str, jobs: list[str] | None = None) -> None:
        """Latch a fault and stop every writer before the process is unhealthy."""
        if not self.faulted:
            self.faulted = True
            log(event="job-handoff-blocked", reason=reason, jobs=sorted(jobs or []))
        busy = self._stop_and_wait(list(self.runners.values()))
        if busy:
            log(event="job-handoff-blocked", reason="peer-job-still-running", jobs=sorted(busy))
        else:
            self.runners.clear()

    def _stop_and_wait(self, runners: list[Runner]) -> list[str]:
        for runner in runners:
            runner.stop_event.set()
        deadline = time.monotonic() + self.stop_wait_seconds
        for runner in runners:
            runner.join(timeout=max(0.0, deadline - time.monotonic()))
        return [runner.job.name for runner in runners if runner.is_alive()]

    def stop_all(self, timeout: float = 10) -> bool:
        runners = list(self.runners.values())
        for runner in runners:
            runner.stop_event.set()
        deadline = time.monotonic() + max(0.0, timeout)
        for runner in runners:
            runner.join(timeout=max(0.0, deadline - time.monotonic()))
        return not any(runner.is_alive() for runner in runners)


def beat() -> None:
    HEARTBEAT.write_text(str(int(time.time())), encoding="ascii")


def quarantine_marker() -> Path:
    return HEARTBEAT.with_name(HEARTBEAT.name + ".quarantined")


def mark_quarantined() -> bool:
    """Make the separate healthcheck fail immediately after a sticky fault."""
    marker = quarantine_marker()
    try:
        marker.write_text("unhealthy\n", encoding="ascii")
        return True
    except OSError:
        try:
            HEARTBEAT.unlink(missing_ok=True)
            return True
        except OSError:
            return False


def clear_quarantine_marker() -> bool:
    try:
        quarantine_marker().unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _dynamic_heartbeat(runners: DynamicRunnerSet) -> bool:
    if not runners.healthy:
        return False
    beat()
    return True


def healthy(now: float | None = None) -> bool:
    if quarantine_marker().exists():
        return False
    try:
        timestamp = int(HEARTBEAT.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return False
    age = (time.time() if now is None else now) - timestamp
    return 0 <= age <= HEALTHY_WITHIN


def _validate_job_names(table: dict[str, Job], names: list[str]) -> None:
    if not names:
        raise ValueError("RECONCILE_JOBS must select at least one job")
    unknown = [name for name in names if name not in table]
    if unknown:
        raise ValueError(f"unknown job(s): {', '.join(unknown)}")


def _dynamic_job_selection(job_selector, table: dict[str, Job],
                           fail_closed_jobs: list[str] | None) -> tuple[list[str], bool]:
    try:
        selected = job_selector()
        if (not isinstance(selected, (list, tuple))
                or any(not isinstance(name, str) or not name.strip() for name in selected)):
            raise ValueError("invalid dynamic job selection")
        names = [name.strip() for name in selected]
        _validate_job_names(table, names)
        return names, False
    except Exception:
        fallback = list(fail_closed_jobs or [])
        _validate_job_names(table, fallback)
        return fallback, True


def run_reconcile(environ: dict[str, str], *, job_selector=None,
                  poll_interval: int = HEARTBEAT_SECONDS, runner_factory=None,
                  fail_closed_jobs: list[str] | None = None) -> int:
    table = job_table(environ)
    names = [name.strip() for name in environ.get("RECONCILE_JOBS", "").split(",") if name.strip()]
    try:
        _validate_job_names(table, names)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    if job_selector is not None:
        return _run_reconcile_dynamic(environ, table, names, job_selector,
                                      poll_interval=poll_interval, runner_factory=runner_factory,
                                      fail_closed_jobs=fail_closed_jobs)
    return _run_reconcile_static(environ, table, names)


def _run_reconcile_static(environ: dict[str, str], table: dict[str, Job], names: list[str]) -> int:
    """Keep the shared runtime's established static selection path unchanged."""
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    runners = [Runner(table[name], stop, environ) for name in names]
    for runner in runners:
        runner.start()
    route_server_state: dict[str, ThreadingHTTPServer] = {}
    route_server_thread = None
    route_config = environ.get("OPENCLAW_TENANT_CONFIG", "").strip()
    if "openclaw-cycle" in names and route_config:
        route_server_thread = threading.Thread(
            target=serve_route_map_when_available,
            args=(route_config, environ, stop, route_server_state),
            name="route-map",
            daemon=True,
        )
        route_server_thread.start()
    model_server_state: dict[str, ThreadingHTTPServer] = {}
    model_server_thread = None
    if environ.get("RECONCILE_MODEL_READY_RELAY_ENABLED", "0") == "1":
        model_server_thread = threading.Thread(
            target=serve_model_ready_when_available, args=(environ, stop, model_server_state),
            name="model-ready", daemon=True,
        )
        model_server_thread.start()
    log(event="started", jobs=names)
    while not stop.is_set():
        beat()
        stop.wait(HEARTBEAT_SECONDS)
    log(event="stopping")
    route_server = route_server_state.get("server")
    if route_server is not None:
        route_server.shutdown()
        route_server.server_close()
    if route_server_thread is not None:
        route_server_thread.join(timeout=5)
    model_server = model_server_state.get("server")
    if model_server is not None:
        model_server.shutdown()
        model_server.server_close()
    if model_server_thread is not None:
        model_server_thread.join(timeout=5)
    for runner in runners:
        runner.join(timeout=20)
    return 0


def _run_reconcile_dynamic(environ: dict[str, str], table: dict[str, Job], names: list[str],
                           job_selector, *, poll_interval: int, runner_factory=None,
                           fail_closed_jobs: list[str] | None = None) -> int:
    """Re-evaluate a protected job policy without restarting the service task."""
    if type(poll_interval) is not int or not 1 <= poll_interval <= 60:
        print("dynamic reconcile poll interval is invalid", file=sys.stderr)
        return 2
    if not clear_quarantine_marker():
        print("dynamic reconcile could not clear its quarantine marker", file=sys.stderr)
        return 1
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    runners = DynamicRunnerSet(table, environ, runner_factory=runner_factory)
    if not runners.sync(names):
        print("dynamic reconcile could not start its initial job set", file=sys.stderr)
        return 1
    model_server_state: dict[str, ThreadingHTTPServer] = {}
    model_server_thread = None
    if environ.get("RECONCILE_MODEL_READY_RELAY_ENABLED", "0") == "1":
        model_server_thread = threading.Thread(
            target=serve_model_ready_when_available, args=(environ, stop, model_server_state),
            name="model-ready", daemon=True)
        model_server_thread.start()
    log(event="started", jobs=list(runners.names), dynamic=True)
    fault_cleanup_done = False
    while not stop.is_set():
        if not _dynamic_heartbeat(runners):
            # Do not restart writers inside this process after a runner fault.
            # The marker makes the container healthcheck fail; Swarm may replace
            # this task according to its restart policy, which remains an
            # operational limitation for deterministic faults.
            if not fault_cleanup_done:
                marker_written = mark_quarantined()
                model_server = model_server_state.get("server")
                if model_server is not None:
                    model_server.shutdown()
                    model_server.server_close()
                    model_server_state.clear()
                if model_server_thread is not None:
                    model_server_thread.join(timeout=5)
                fault_cleanup_done = True
                log(event="job-set-quarantined", reason="unexpected-runner-exit",
                    health_marker=marker_written)
            runners.sync(list(runners.names))
            stop.wait(poll_interval)
            continue
        if stop.wait(poll_interval):
            break
        try:
            requested, failed_closed = _dynamic_job_selection(job_selector, table, fail_closed_jobs)
        except ValueError:
            runners.quarantine("invalid-fail-closed-policy")
            mark_quarantined()
            runners.sync(list(runners.names))
            log(event="job-set-quarantined", reason="invalid-fail-closed-policy")
            continue
        if failed_closed:
            log(event="job-selection-failed-closed", reason="policy-unavailable")
        previous = set(runners.names)
        if runners.sync(requested):
            if previous != set(requested):
                log(event="job-set-changed", removed=sorted(previous - set(requested)),
                    added=sorted(set(requested) - previous))
    log(event="stopping", dynamic=True)
    model_server = model_server_state.get("server")
    if model_server is not None:
        model_server.shutdown()
        model_server.server_close()
    if model_server_thread is not None:
        model_server_thread.join(timeout=5)
    if not runners.stop_all(timeout=10):
        log(event="job-shutdown-incomplete", jobs=list(runners.names))
    return 0


def route_network_bind_address(peer: str, port: int) -> str:
    """Find this task's source address for a peer reachable only on the route overlay."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect((peer, port))
        address = probe.getsockname()[0]
    except OSError as error:
        raise OSError("route overlay peer is not resolvable") from error
    finally:
        probe.close()
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as error:
        raise OSError("route overlay address is invalid") from error
    if parsed.version != 4 or parsed.is_loopback or parsed.is_unspecified or not parsed.is_private:
        raise OSError("route overlay address is not private IPv4")
    return address


def make_route_map_server(config_path: str, port: int, bind_peer: str) -> ThreadingHTTPServer:
    """Serve bounded OpenClaw-owned routing intents on its encrypted overlays."""
    try:
        from . import network_intents
    except ImportError:  # Script execution inside the reconcile image.
        import network_intents
    config = Path(config_path)
    try:
        metadata = config.lstat()
        if (metadata.st_mode & 0o170000) != 0o100000 or metadata.st_mode & 0o077 or metadata.st_uid != 0:
            raise SystemExit("OpenClaw tenant config must be a private regular file")
        settings = json.loads(config.read_text(encoding="utf-8"))
        route_map = Path(settings["storage"]["routeMap"])
        manifest = Path(settings["storage"]["manifest"])
        if not route_map.is_absolute() or ".." in route_map.parts:
            raise SystemExit("OpenClaw route map path is invalid")
        if (not manifest.is_absolute() or ".." in manifest.parts or manifest.name != "manifest.json"
                or manifest.parent != route_map.parent.parent):
            raise SystemExit("OpenClaw manifest path is invalid")
        intent_dir = manifest.parent / "network-intents"
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit("OpenClaw tenant config cannot configure the route-map endpoint") from error
    try:
        if not 1024 <= port <= 65535:
            raise SystemExit("OPENCLAW_ROUTE_MAP_PORT is invalid")
    except TypeError as error:
        raise SystemExit("OPENCLAW_ROUTE_MAP_PORT is invalid") from error

    class Handler(BaseHTTPRequestHandler):
        server_version = "ai-stand-route-map"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path == "/v1/openclaw/routes":
                target, kind = route_map, "routes"
            elif self.path in {
                    "/v1/openclaw/intents/networks.json",
                    "/v1/openclaw/intents/model-access.json",
                    "/v1/openclaw/intents/mcp-access.json"}:
                name = self.path.rsplit("/", 1)[-1]
                target = intent_dir / name
                kind = name.removesuffix(".json")
            else:
                self.send_error(404)
                return
            try:
                parent = target.parent.lstat()
                if (not stat.S_ISDIR(parent.st_mode) or target.parent.is_symlink()
                        or parent.st_uid != 0
                        or (kind == "routes" and parent.st_mode & 0o022)
                        or (kind != "routes" and stat.S_IMODE(parent.st_mode) != 0o700)):
                    raise OSError("unsafe owner state directory")
                fd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                with os.fdopen(fd, "rb") as stream:
                    file_info = os.fstat(stream.fileno())
                    size_limit = MAX_ROUTE_MAP_BODY if kind == "routes" else 1024 * 1024
                    expected_mode = 0o600 if kind != "routes" else None
                    if (not stat.S_ISREG(file_info.st_mode) or file_info.st_size > size_limit
                            or (os.geteuid() == 0 and file_info.st_uid != 0)
                            or (expected_mode is not None and stat.S_IMODE(file_info.st_mode) != expected_mode)
                            or (kind == "routes" and file_info.st_mode & 0o022)):
                        raise OSError("unsafe owner state file")
                    body = stream.read(size_limit + 1)
                if not body or len(body) > size_limit:
                    raise OSError("invalid owner state size")
                if kind == "routes":
                    first_line = body.splitlines()[0].decode("ascii")
                    if not re.fullmatch(r"# ai-stand-route-lease-until: [0-9]{1,12}", first_line):
                        raise OSError("invalid route map lease")
                elif kind == "networks":
                    network_intents.validate_network_intent_bytes(body)
                else:
                    network_intents.validate_payload_intent_bytes(body)
            except (OSError, UnicodeError, IndexError, ValueError, network_intents.NetworkIntentError):
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8" if kind == "routes"
                             else "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    bind_address = route_network_bind_address(bind_peer, port)
    server = ThreadingHTTPServer((bind_address, port), Handler)
    server.daemon_threads = True
    return server


def serve_route_map_when_available(config_path: str, environ: dict[str, str], stop: threading.Event,
                                   state: dict[str, ThreadingHTTPServer]) -> None:
    """Wait for Nginx DNS/network admission without exposing the endpoint on ai-core."""
    raw_port = environ.get("OPENCLAW_ROUTE_MAP_PORT", "8088")
    peer = environ.get("OPENCLAW_ROUTE_MAP_BIND_PEER", "openclaw-route-ingress").strip()
    if not peer or len(peer) > 253 or any(ch.isspace() for ch in peer):
        raise SystemExit("OPENCLAW_ROUTE_MAP_BIND_PEER is invalid")
    try:
        port = int(raw_port)
    except ValueError as error:
        raise SystemExit("OPENCLAW_ROUTE_MAP_PORT is invalid") from error
    if not 1024 <= port <= 65535:
        raise SystemExit("OPENCLAW_ROUTE_MAP_PORT is invalid")
    last_log = 0.0
    while not stop.is_set():
        try:
            server = make_route_map_server(config_path, port, peer)
        except OSError as error:
            now = time.monotonic()
            if now - last_log >= 30:
                log(event="route-map-listener-waiting", reason=str(error))
                last_log = now
            stop.wait(5)
            continue
        state["server"] = server
        log(event="route-map-listener-ready", address=server.server_address[0], port=port)
        try:
            server.serve_forever(poll_interval=1)
        finally:
            state.pop("server", None)
            server.server_close()
        return


def serve_model_ready_when_available(environ: dict[str, str], stop: threading.Event,
                                     state: dict[str, ThreadingHTTPServer]) -> None:
    """Serve signed model evidence inside the existing llama-cpp-reconcile process.

    This is opt-in until the full transition is integrated. Only a private
    overlay address selected through the configured peer can be bound.
    """
    repo = Path(environ.get("AI_STAND_REPO", ""))
    key_path = Path(environ.get("RECONCILE_MODEL_READY_KEY_FILE", ""))
    peer = environ.get("RECONCILE_MODEL_READY_BIND_PEER", "").strip()
    try:
        port = int(environ.get("RECONCILE_MODEL_READY_PORT", "8092"))
    except ValueError:
        log(event="model-ready-listener-invalid", reason="invalid port")
        return
    if (not repo.is_absolute() or not key_path.is_absolute() or not peer or len(peer) > 253
            or any(ch.isspace() for ch in peer) or not 1024 <= port <= 65535):
        log(event="model-ready-listener-invalid", reason="incomplete configuration")
        return
    model_dir = repo / "reconciles/llama-cpp/model-catalog"
    sys.path.insert(0, str(model_dir))
    try:
        from ready_relay import make_server, read_relay_key
        key = read_relay_key(key_path)
        model_state = Path(storage_root(environ)) / "ai-stand-data/models"
    except (ImportError, OSError, ValueError):
        log(event="model-ready-listener-invalid", reason="protected inputs unavailable")
        return
    while not stop.is_set():
        try:
            address = route_network_bind_address(peer, port)
            server = make_server(address, port, model_state / "active.json", model_state / "instances.json", key,
                                 model_state / "image-pins.json", model_dir / "catalog.lock.json",
                                 model_state / "budgets.json", model_state / "chat-candidate.json",
                                 model_state / "desired.json")
        except OSError:
            stop.wait(5)
            continue
        state["server"] = server
        log(event="model-ready-listener-ready", address=address, port=port)
        try:
            server.serve_forever(poll_interval=1)
        finally:
            state.pop("server", None)
            server.server_close()
        return


# --- certificate receiver ----------------------------------------------------------------------------------------------

def make_receiver(environ: dict[str, str], host: str = "0.0.0.0", port: int = 8443) -> ThreadingHTTPServer:
    token_file = Path(environ.get("CERTBOT_RECEIVER_TOKEN_FILE", "/run/secrets/ai-stand-certbot-receiver-token"))
    script = environ.get("CERTBOT_RECEIVE_SCRIPT", "/opt/ai-stand/reconciles/certbot/receive.py")
    for name in ("CERT_DOMAIN", "CERTBOT_DATA"):
        if not environ.get(name):
            raise SystemExit(f"{name} is required")
    script_env = {**environ}
    busy = threading.Lock()

    def expected_token() -> str:
        try:
            return token_file.read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            return ""

    class Handler(BaseHTTPRequestHandler):
        server_version = "ai-stand-cert-receiver"

        def log_message(self, format: str, *args) -> None:  # noqa: A002 - signature fixed by the base class
            log(event="request", client=self.client_address[0], line=self.requestline.split(" HTTP/")[0])

        def reply(self, status: int, text: str = "") -> None:
            body = text.encode("utf-8", "replace")
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self.reply(200, "ok\n") if self.path == "/healthz" else self.reply(404, "not found\n")

        def do_PUT(self) -> None:
            if self.path != "/v1/certificate":
                return self.reply(404, "not found\n")
            token = expected_token()
            given = self.headers.get("Authorization", "")
            if not token or not hmac.compare_digest(given.encode(), f"Bearer {token}".encode()):
                return self.reply(403, "forbidden\n")
            length = self.headers.get("Content-Length", "")
            if not length.isdigit():
                return self.reply(411, "Content-Length is required\n")
            if int(length) > MAX_CERT_BODY:
                return self.reply(413, "too large\n")
            body = self.rfile.read(int(length))
            if not busy.acquire(blocking=False):
                return self.reply(409, "another certificate is being received\n")
            try:
                try:
                    result = subprocess.run([sys.executable, script], input=body, capture_output=True, env=script_env, timeout=300)
                except (OSError, subprocess.TimeoutExpired) as error:
                    return self.reply(500, f"receiver failed: {type(error).__name__}\n")
            finally:
                busy.release()
            text = (result.stdout + result.stderr).decode("utf-8", "replace")[-4000:]
            log(event="certificate", exit=result.returncode)
            self.reply(200 if result.returncode == 0 else 422, text)

    return ThreadingHTTPServer((host, port), Handler)


def heartbeat_forever() -> None:
    while True:
        beat()
        time.sleep(HEARTBEAT_SECONDS)


def run_receiver(environ: dict[str, str]) -> int:
    server = make_receiver(environ, port=int(environ.get("CERTBOT_RECEIVER_PORT", "8443")))
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    threading.Thread(target=heartbeat_forever, daemon=True).start()
    log(event="receiving", port=server.server_address[1])
    server.serve_forever()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    command = args[0] if args else "run"
    if command == "healthcheck":
        return 0 if healthy() else 1
    if command == "run":
        return run_reconcile(dict(os.environ))
    if command == "receive":
        return run_receiver(dict(os.environ))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
