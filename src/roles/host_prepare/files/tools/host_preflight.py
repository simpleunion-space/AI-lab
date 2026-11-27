#!/usr/bin/env python3
"""Read-only host checks before ai-stand preparation.

This module is intentionally conservative: it never installs packages, edits
systemd, changes firewall/storage, or touches Docker Swarm state.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable


class HostPreflightError(RuntimeError):
    pass


@dataclass(frozen=True)
class HostState:
    nginx_active: bool
    listeners: tuple[str, ...]
    swarm_ingress_ports: tuple[int, ...]


def _run(command: list[str]) -> str:
    try:
        return subprocess.run(command, check=True, text=True, capture_output=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise HostPreflightError(f"не удалось проверить хост командой {command[0]}") from exc


def _nginx_active() -> bool:
    try:
        result = subprocess.run(["systemctl", "is-active", "nginx"], text=True,
                                capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        raise HostPreflightError("не удалось проверить состояние системного Nginx") from exc
    return result.stdout.strip() == "active"


def validate_state(state: HostState) -> None:
    if state.nginx_active:
        raise HostPreflightError("системный Nginx активен; остановка без изменений")
    conflicts = []
    for listener in state.listeners:
        port_text = listener.split(";", 1)[0].rsplit(":", 1)[-1]
        if not port_text.isdigit() or int(port_text) not in (80, 443):
            continue
        is_ingress_proxy = "docker-proxy" in listener and int(port_text) in state.swarm_ingress_ports
        if not is_ingress_proxy:
            conflicts.append(listener)
    if conflicts:
        raise HostPreflightError("порты 80/443 заняты не текущим Swarm ingress: " + ", ".join(conflicts))


def inspect_host(run: Callable[[list[str]], str] = _run,
                 ingress_service: str = "ai-stand-ingress_nginx",
                 allow_missing_ingress: bool = False) -> HostState:
    active = _nginx_active()
    listeners_text = run(["ss", "-H", "-ltnp"])
    listeners = tuple(f"{line.split()[3]};{line[line.find('users:'):] if 'users:' in line else 'owner=unknown'}"
                      for line in listeners_text.splitlines() if len(line.split()) >= 4)
    ports: set[int] = set()
    try:
        raw = run(["docker", "service", "inspect", ingress_service, "--format", "{{json .Endpoint.Spec.Ports}}"])
    except HostPreflightError:
        if not allow_missing_ingress:
            raise
        raw = "null"
    try:
        published = json.loads(raw or "null") or []
    except json.JSONDecodeError as exc:
        raise HostPreflightError("не удалось прочитать опубликованные порты текущего Swarm ingress") from exc
    ports.update(int(item["PublishedPort"]) for item in published if item.get("PublishedPort"))
    return HostState(active, listeners, tuple(sorted(ports)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ingress-service", default="ai-stand-ingress_nginx")
    args = parser.parse_args(argv)
    try:
        state = inspect_host(ingress_service=args.ingress_service)
        validate_state(state)
    except HostPreflightError as exc:
        print(f"ai-stand host preflight: {exc}", file=sys.stderr)
        return 1
    print("Host preflight passed; no changes made.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
