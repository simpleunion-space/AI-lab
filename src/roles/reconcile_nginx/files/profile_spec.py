#!/usr/bin/env python3
"""Build a version-bound Swarm Config update without changing tenant networks.

Docker Configs supply the same immutable site file to every ingress task. The
caller creates the Config, saves the complete original inspect object in a
protected backup and submits the returned spec with Docker's version CAS.
Successful submission alone is not proof that every task loaded the file.
"""
from __future__ import annotations

import copy
import re


TARGET = "/etc/nginx/conf.d/ai-stand.conf"
MANAGED = re.compile(r"^ai-stand-nginx-profile-[0-9a-f]{24}$")
ID = re.compile(r"^[a-z0-9]{25}$")
HOST = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def prepare(inspection: dict, config_id: str, config_name: str, source_path: str,
            active_hosts: dict[str, str] | None = None) -> tuple[int, dict]:
    if (not isinstance(inspection, dict) or not isinstance(inspection.get("Spec"), dict)
            or not isinstance(config_id, str) or not ID.fullmatch(config_id)
            or not isinstance(config_name, str) or not MANAGED.fullmatch(config_name)
            or not isinstance(source_path, str) or not source_path.startswith("/")
            or ".." in source_path.split("/") or "\x00" in source_path):
        raise ValueError("invalid ingress update input")
    metadata = inspection.get("Version")
    version = metadata.get("Index") if isinstance(metadata, dict) else None
    if type(version) is not int or version < 1:
        raise ValueError("invalid ingress service version")
    spec = copy.deepcopy(inspection["Spec"])
    if spec.get("Labels", {}).get("ai-stand.openclaw-ingress") != "true":
        raise ValueError("service is not the managed OpenClaw ingress")
    try:
        container = spec["TaskTemplate"]["ContainerSpec"]
        mounts = container.get("Mounts", [])
        configs = container.get("Configs", [])
        if not isinstance(mounts, list) or not isinstance(configs, list):
            raise ValueError
        if active_hosts is not None:
            if (not isinstance(active_hosts, dict) or not active_hosts
                    or any(not isinstance(key, str) or not key
                           or not isinstance(host, str) or not HOST.fullmatch(host)
                           for key, host in active_hosts.items())
                    or len(set(active_hosts.values())) != len(active_hosts)):
                raise ValueError
            env = container.get("Env", [])
            if not isinstance(env, list) or any(not isinstance(item, str) for item in env):
                raise ValueError
            probe_indexes = [index for index, item in enumerate(env)
                             if item.partition("=")[0] == "NGINX_CERT_PROBE_HOST"]
            if len(probe_indexes) != 1:
                raise ValueError
            probe_index = probe_indexes[0]
            configured_host = env[probe_index].partition("=")[2]
            if not HOST.fullmatch(configured_host):
                raise ValueError
            if configured_host not in active_hosts.values():
                # Keep the existing probe stable whenever its vhost remains
                # active. Otherwise switch it in the same ServiceSpec CAS as
                # the profile Config, preferring Authentik's always-on route.
                probe_host = active_hosts.get("authentik") or active_hosts[sorted(active_hosts)[0]]
                env[probe_index] = f"NGINX_CERT_PROBE_HOST={probe_host}"
                container["Env"] = env
            # clean_runtime_state temporarily adds this exact constraint to
            # global services so they cannot restart while their writable
            # state is archived and cleared. Re-enable managed ingress in the
            # same CAS as its verified profile Config; retain every real
            # placement constraint.
            placement = spec["TaskTemplate"].get("Placement")
            if placement is not None:
                if not isinstance(placement, dict):
                    raise ValueError
                constraints = placement.get("Constraints", [])
                if not isinstance(constraints, list) or any(not isinstance(item, str) for item in constraints):
                    raise ValueError
                disabled = "node.hostname==__ai_stand_reset_disabled__"
                if constraints.count(disabled) > 1:
                    raise ValueError
                if disabled in constraints:
                    placement["Constraints"] = [item for item in constraints if item != disabled]
        site_mounts = [m for m in mounts if m.get("Target") == TARGET]
        site_configs = [c for c in configs if c.get("File", {}).get("Name") == TARGET]
        if len(site_mounts) + len(site_configs) != 1:
            raise ValueError
        if site_mounts:
            mount = site_mounts[0]
            if (mount.get("Type") != "bind" or mount.get("Source") != source_path
                    or mount.get("ReadOnly") is not True):
                raise ValueError
            container["Mounts"] = [m for m in mounts if m.get("Target") != TARGET]
        else:
            old = site_configs[0]
            if not MANAGED.fullmatch(old.get("ConfigName", "")) or not ID.fullmatch(old.get("ConfigID", "")):
                raise ValueError
        container["Configs"] = [c for c in configs if c.get("File", {}).get("Name") != TARGET]
        container["Configs"].append({"File": {"Name": TARGET, "UID": "0", "GID": "0", "Mode": 0o444},
                                     "ConfigID": config_id, "ConfigName": config_name})
    except (KeyError, TypeError, AttributeError, ValueError):
        raise ValueError("unexpected ingress site mount or config") from None
    return version, spec
