#!/usr/bin/env python3
"""Reconcile ingress intents from one owner while checking Nginx on every node."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reconciles._shared import runtime
from network_intents import (NetworkIntentError, active_route_owners, materialize_route_intent,
                             reconcile_network_owner)


def emit(**event) -> None:
    print(json.dumps({"service": "nginx-reconcile", **event}, separators=(",", ":")), flush=True)


def docker_output(docker: str, args: list[str], *, timeout: int = 20) -> str:
    result = subprocess.run([docker, *args], check=True, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout)
    return result.stdout.strip()


def local_node(docker: str) -> tuple[str, str, dict]:
    node_id = docker_output(docker, ["info", "--format", "{{.Swarm.NodeID}}"])
    if not re.fullmatch(r"[a-z0-9]{25}", node_id):
        raise RuntimeError("local-swarm-node-unavailable")
    rows = json.loads(docker_output(docker, ["node", "inspect", node_id]))
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise RuntimeError("local-swarm-node-unavailable")
    item = rows[0]
    hostname = (item.get("Description") or {}).get("Hostname")
    labels = (item.get("Spec") or {}).get("Labels") or {}
    if (not isinstance(hostname, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", hostname)
            or not isinstance(labels, dict)):
        raise RuntimeError("local-swarm-node-unavailable")
    return node_id, hostname, labels


def ingress_nodes(docker: str, owner_label: str) -> set[str]:
    node_ids = docker_output(docker, ["node", "ls", "-q"]).split()
    if not node_ids:
        raise RuntimeError("swarm-node-inventory-unavailable")
    owners = set()
    for node_id in node_ids:
        rows = json.loads(docker_output(docker, ["node", "inspect", node_id]))
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            raise RuntimeError("swarm-node-inventory-unavailable")
        item = rows[0]
        hostname = (item.get("Description") or {}).get("Hostname")
        labels = (item.get("Spec") or {}).get("Labels") or {}
        if labels.get(owner_label) == "true":
            if not isinstance(hostname, str):
                raise RuntimeError("owner-node-identity-invalid")
            owners.add(hostname)
    if len(owners) != 1:
        raise RuntimeError("owner-node-ambiguous")
    return owners


def local_nginx_status(docker: str, service: str) -> tuple[bool, bool]:
    ids = docker_output(docker, ["ps", "--filter", f"label=com.docker.swarm.service.name={service}",
                                 "--filter", "status=running", "--format", "{{.ID}}"])
    containers = ids.split()
    if len(containers) != 1:
        return False, False
    inspected = json.loads(docker_output(docker, ["inspect", containers[0]]))
    if not isinstance(inspected, list) or len(inspected) != 1 or not isinstance(inspected[0], dict):
        return False, False
    state = inspected[0].get("State") or {}
    healthy = (state.get("Running") is True
               and (state.get("Health") or {}).get("Status") == "healthy")
    config = subprocess.run([docker, "exec", containers[0], "nginx", "-t"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15).returncode == 0
    return healthy, config


def running_ingress_nodes(docker: str, service: str) -> set[str]:
    output = docker_output(docker, ["service", "ps", service, "--filter", "desired-state=running",
                                    "--format", "{{.Node}}\t{{.CurrentState}}"])
    return {line.split("\t", 1)[0] for line in output.splitlines()
            if "\t" in line and line.split("\t", 1)[1].startswith("Running")}


def main() -> int:
    docker = os.environ.get("DOCKER_CLI", "docker")
    service = os.environ.get("NGINX_INGRESS_SERVICE", "ai-stand-ingress_nginx")
    tenant_root = Path(os.environ.get("OPENCLAW_TENANT_ROOT", "/mnt/storage/ai-stand-data/openclaw-tenants"))
    expected = set(filter(None, os.environ.get("NGINX_EXPECTED_NODES", "").split(",")))
    owner_label = os.environ.get("NGINX_RECONCILE_OWNER_LABEL", "")
    interval = int(os.environ.get("NGINX_RECONCILE_INTERVAL", "300"))
    if (not re.fullmatch(r"[a-z0-9_-]{1,128}", service) or not expected
            or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", node) for node in expected)
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", owner_label) or interval != 300):
        raise SystemExit("invalid nginx reconcile configuration")
    threading.Thread(target=runtime.heartbeat_forever, name="heartbeat", daemon=True).start()
    emit(event="first-attempt-wait", seconds=180)
    time.sleep(180)
    while True:
        started = time.monotonic()
        try:
            _node_id, node_name, labels = local_node(docker)
            owners = ingress_nodes(docker, owner_label)
            owner_node = next(iter(owners))
            if owner_node not in expected:
                raise RuntimeError("owner-node-outside-ingress")
            running = running_ingress_nodes(docker, service)
            local_task, local_config = local_nginx_status(docker, service)
            cluster_ready = running == expected
            if not cluster_ready or not local_task or not local_config:
                emit(event="node-local", node=node_name, ownerNode=owner_node, status="degraded",
                     localTask=local_task, config=local_config,
                     reason="ingress-placement-or-health-incomplete",
                     expectedNodes=sorted(expected), runningNodes=sorted(running))
            elif labels.get(owner_label) != "true":
                # On the other ingress node this worker is deliberately read-only.
                emit(event="node-local", node=node_name, ownerNode=owner_node, status="ready",
                     localTask=True, config=True, expectedNodes=sorted(expected),
                     runningNodes=sorted(running))
            else:
                route_map = tenant_root / "routes" / "tenant-routes.map"
                routes = materialize_route_intent(tenant_root / "network-intents" / "routes.json", route_map)
                route_confirmed = (set(active_route_owners(route_map).values())
                                   if routes.get("status") == "ready" else set())
                networks = reconcile_network_owner(
                    "nginx", docker, service, tenant_root / "network-intents" / "networks.json",
                    route_confirmed_tenants=route_confirmed)
                state = "ready" if (networks.get("status") in {"ready", "route-confirmed"}
                                    and routes.get("status") == "ready") else "degraded"
                emit(event="owner-state", node=node_name, ownerNode=owner_node, status=state,
                     networks=networks.get("status"), routes=routes.get("status"),
                     networkReason=networks.get("reason"), networkChanges=networks.get("changed", 0),
                     withdrawn=networks.get("withdrawn", 0), expectedNodes=sorted(expected),
                     runningNodes=sorted(running))
        except NetworkIntentError as error:
            emit(event="owner-state", status="degraded", reason=str(error))
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, RuntimeError):
            emit(event="node-local", status="unavailable", reason="docker-or-owner-state-unavailable")
        time.sleep(max(0, interval - (time.monotonic() - started)))


if __name__ == "__main__":
    raise SystemExit(main())
