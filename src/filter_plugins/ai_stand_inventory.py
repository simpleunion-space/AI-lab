"""Compile the selected Ansible inventory for the publisher and runtime helpers."""
from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path, PurePosixPath
import re
from shlex import quote

import yaml


COMPONENT_ORDER = (
    "nginx", "certbot", "authentik", "portainer", "llama-cpp", "agentgateway",
    "jira-mcp", "confluence-mcp", "imap-mcp", "webdav-mcp", "exchange-mcp",
    "openwebui", "gitea", "coder", "openclaw",
)
# Dependencies are used for selection validation. TLS is prepared before nginx;
# the Certbot service and reconcile finish after the ingress is available.
DEPENDENCIES = {
    "authentik": set(),
    "nginx": set(),
    "certbot": {"nginx"},
    "portainer": {"authentik", "nginx"},
    "llama-cpp": set(),
    "agentgateway": {"authentik", "nginx"},
    "jira-mcp": {"authentik", "agentgateway"},
    "confluence-mcp": {"authentik", "agentgateway"},
    "imap-mcp": {"authentik", "agentgateway"},
    "webdav-mcp": {"authentik", "agentgateway"},
    "exchange-mcp": {"authentik", "agentgateway"},
    "openwebui": {"authentik", "nginx", "agentgateway"},
    "gitea": {"authentik", "nginx"},
    "coder": {"authentik", "nginx", "gitea"},
    "openclaw": {"authentik", "nginx", "agentgateway", "gitea"},
}
PRIMARY_SERVICES = {
    "authentik": "authentik-server",
    **{name: name for name in ("agentgateway", "coder", "gitea", "nginx", "openwebui", "portainer")},
    "openclaw": "openclaw-gateway",
}
SINGLETON_OWNERS = {"nginx", "certbot", "llama-cpp"}
PROFILE_PARTS = (
    "ai_stand_deployment", "ai_stand_network", "ai_stand_storage",
    "ai_stand_components", "ai_stand_authentik", "ai_stand_models",
)
MCP_ENVIRONMENT_KEYS = {
    key: f"{key.removesuffix('-mcp').upper()}_READONLY_MCP_IMAGE"
    for key in COMPONENT_ORDER if key.endswith("-mcp")
}
REGISTRY_DIGEST = re.compile(r"[^/\s]+/[^\s@]+@sha256:[0-9a-f]{64}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
CONSTRAINT = re.compile(r"^(node\.labels\.[a-zA-Z0-9_.-]+|node\.role|node\.platform\.os)\s*(==|!=)\s*([a-zA-Z0-9_.-]+)$")
ROLES = Path(__file__).resolve().parents[1] / "roles"


def mapping(value, name):
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a mapping")
    return deepcopy(dict(value))


def distinct_strings(value, name):
    if not isinstance(value, (list, tuple)) or any(not isinstance(item, str) or not item for item in value):
        raise ValueError(f"{name} must contain names")
    if len(set(value)) != len(value):
        raise ValueError(f"{name} contains duplicate names")
    return list(value)


def single_host(groups, name, allowed):
    members = distinct_strings(groups.get(name, []), name)
    if len(members) != 1 or members[0] not in allowed:
        raise ValueError(f"{name} must designate exactly one eligible host")
    return members[0]


def profile_parts(variables, inventory_dir):
    profile = {}
    for key in PROFILE_PARTS:
        part = mapping(variables.get(key), key)
        if set(profile) & set(part):
            raise ValueError(f"{key} repeats a setting defined by another inventory variable")
        profile.update(part)
    if profile.get("installation") != Path(inventory_dir).name:
        raise ValueError("inventory directory and installation identifier differ")
    return profile


def hosts_from_inventory(hostvars, groups):
    nodes_group = distinct_strings(groups.get("ai_stand_nodes", []), "ai_stand_nodes")
    managers = set(distinct_strings(groups.get("swarm_managers", []), "swarm_managers"))
    workers = set(distinct_strings(groups.get("swarm_workers", []), "swarm_workers"))
    if not managers or managers & workers or managers | workers != set(nodes_group):
        raise ValueError("swarm_managers and swarm_workers must partition ai_stand_nodes")
    deployer = single_host(groups, "swarm_deployer", managers)
    builder = single_host(groups, "image_builder", set(nodes_group))
    nodes, devices, slots = {}, {}, {}
    for alias in nodes_group:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", alias):
            raise ValueError(f"invalid host alias: {alias}")
        variables = hostvars[alias]
        host = mapping(variables.get("ai_stand_host"), f"{alias}.ai_stand_host")
        node = {
            "hostname": host.get("hostname"),
            "sshUser": variables.get("ansible_user"),
            "address": variables.get("ansible_host"),
            "swarmName": host.get("swarm_name"),
            "role": "manager" if alias in managers else "worker",
            "platform": host.get("platform"),
            "labels": mapping(host.get("labels", {}), f"{alias}.labels"),
        }
        if any(not isinstance(node[key], str) or not node[key] for key in ("hostname", "address", "swarmName")):
            raise ValueError(f"{alias} needs an address, hostname and Swarm node name")
        if not isinstance(node["sshUser"], str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", node["sshUser"]):
            raise ValueError(f"{alias} needs an SSH user")
        if node["platform"] not in {"linux", "windows"} or any(type(value) is not bool for value in node["labels"].values()):
            raise ValueError(f"invalid Swarm platform or labels for {alias}")
        if device := mapping(host.get("gpu", {}), f"{alias}.gpu"):
            devices[alias] = {name: value for name, value in device.items() if name != "architecture"}
            node["gpu"] = device
        if "storage" in host:
            node["storage"] = mapping(host["storage"], f"{alias}.storage")
        if "allow_new_host" in host:
            if type(host["allow_new_host"]) is not bool:
                raise ValueError(f"{alias}.allow_new_host must be a boolean")
            node["allowNewHost"] = host["allow_new_host"]
        for name in distinct_strings(host.get("ownership_slots", []), f"{alias}.ownership_slots"):
            if name in slots:
                raise ValueError(f"duplicate ownership slot: {name}")
            slots[name] = alias
        nodes[alias] = node
    for key in ("address", "swarmName"):
        if len({node[key] for node in nodes.values()}) != len(nodes):
            raise ValueError(f"Swarm nodes must have distinct {key}")
    return nodes, devices, slots, deployer, builder


def selection(profile):
    components = distinct_strings(profile.get("components"), "components")
    unknown = set(components) - set(COMPONENT_ORDER)
    if not components or unknown:
        raise ValueError("unknown or empty component selection: " + ", ".join(sorted(unknown)))
    for component in components:
        missing = DEPENDENCIES[component] - set(components)
        if missing:
            raise ValueError(f"{component} requires: {', '.join(sorted(missing))}")
    reconciles = distinct_strings(profile.get("reconciles"), "reconciles")
    eligible = {f"{owner}-reconcile" for owner in components if owner != "authentik"}
    if set(reconciles) != eligible:
        raise ValueError("reconcile selection must match the enabled component owners")
    return components, reconciles


def placement_nodes(raw, groups, nodes, name):
    if ("group" in raw) == ("nodes" in raw):
        raise ValueError(f"{name} must select one group or list of hosts")
    if "group" in raw:
        if not isinstance(raw["group"], str) or raw["group"] not in groups:
            raise ValueError(f"{name} refers to an unknown inventory group")
        selected = groups[raw["group"]]
    else:
        selected = raw["nodes"]
    aliases = distinct_strings(selected, name)
    if set(aliases) - nodes.keys():
        raise ValueError(f"{name} placement refers to unknown hosts")
    return aliases


def matching_hosts(nodes, constraints, name):
    matches = set(nodes)
    for constraint in constraints:
        match = CONSTRAINT.fullmatch(constraint)
        if match is None:
            raise ValueError(f"{name} contains an unsupported Swarm constraint")
        key, operator, expected = match.groups()
        for alias, node in nodes.items():
            if key == "node.role":
                actual = node["role"]
            elif key == "node.platform.os":
                actual = node["platform"]
            else:
                actual = node["labels"].get(key.removeprefix("node.labels."))
                actual = str(actual).lower() if actual is not None else None
            if (actual == expected) != (operator == "=="):
                matches.discard(alias)
    return matches


def service_placement(variables, groups, nodes, enabled):
    source = mapping(variables.get("ai_stand_service_placement"), "ai_stand_service_placement")
    result = {}
    for owner in enabled:
        services = mapping(source.get(owner), f"{owner} placement")
        if not services:
            raise ValueError(f"{owner} has no configured Swarm services")
        result[owner] = {}
        for service, raw in services.items():
            if not isinstance(service, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", service):
                raise ValueError(f"{owner} has an invalid Swarm service name")
            name = f"{owner}/{service}"
            raw = mapping(raw, name)
            aliases = placement_nodes(raw, groups, nodes, name)
            mode = raw.get("mode", "replicated")
            if mode not in {"global", "replicated"}:
                raise ValueError(f"{name} needs a Swarm service mode")
            entry = {"nodes": aliases, "mode": mode}
            if mode == "replicated":
                replicas = raw.get("replicas", 1)
                if not isinstance(replicas, int) or isinstance(replicas, bool) or replicas < 0:
                    raise ValueError(f"{name} replicas must be a nonnegative integer")
                entry["replicas"] = int(replicas)
            elif "replicas" in raw:
                raise ValueError(f"{name} uses global mode with a replica count")
            if not aliases and (mode == "global" or entry["replicas"]):
                raise ValueError(f"{name} has no eligible hosts")
            if "constraints" in raw:
                constraints = distinct_strings(raw["constraints"], f"{name} constraints")
            else:
                label = f"ai-stand.placement.{owner}.{service}"
                constraints = [f"node.labels.{label} == true"]
                for alias, node in nodes.items():
                    node["labels"][label] = alias in aliases
            entry["constraints"] = constraints
            result[owner][service] = entry
    for owner, services in result.items():
        for service, entry in services.items():
            name = f"{owner}/{service}"
            if matching_hosts(nodes, entry["constraints"], name) != set(entry["nodes"]):
                raise ValueError(f"{name} constraints do not select exactly the inventory hosts")
    return source, result


def service_owners(variables, nodes, placement):
    owners = mapping(variables.get("ai_stand_shared_owners", {}), "ai_stand_shared_owners")
    for component, alias in owners.items():
        if component not in COMPONENT_ORDER or not isinstance(alias, str) or alias not in nodes:
            raise ValueError(f"{component} has an invalid operation owner")
    for component in SINGLETON_OWNERS & placement.keys():
        if component not in owners:
            raise ValueError(f"{component} requires an explicit shared operation owner")
    for component, service in PRIMARY_SERVICES.items():
        if component not in placement:
            continue
        members = placement[component][service]["nodes"]
        if component not in owners and len(members) == 1:
            owners[component] = members[0]
        if owners.get(component) not in members:
            raise ValueError(f"{component} needs an operation owner on one of its service hosts")
    return owners


def validate_colocation(selected, source, placement, owners):
    for owner in selected:
        for service, entry in placement[owner].items():
            raw = source[owner][service]
            expected = None
            if "with_owner" in raw:
                alias = owners.get(raw["with_owner"])
                if alias is None:
                    raise ValueError(f"{service} references an unknown operation owner")
                expected = {alias}
            elif "with_service" in raw:
                target = raw["with_service"]
                if (not isinstance(target, (list, tuple)) or len(target) != 2
                        or any(not isinstance(value, str) for value in target)
                        or target[1] not in placement.get(target[0], {})):
                    raise ValueError(f"{service} references an unknown placement")
                expected = set(placement[target[0]][target[1]]["nodes"])
            if expected is None or expected != set(entry["nodes"]):
                raise ValueError(f"{service} must be colocated with its inventory component")


def runtime_slots(profile, variables, environment, placement):
    config = mapping(profile["inference"], "inference")
    instances = mapping(config.get("instances"), "inference.instances")
    for instance, value in instances.items():
        if not isinstance(value, Mapping) or value.get("node") not in profile["nodes"]:
            raise ValueError(f"invalid inference instance: {instance}")
    slots = {}
    source = mapping(variables.get("ai_stand_runtime_slots", {}), "ai_stand_runtime_slots")
    for instance, options in source.items():
        if instance not in instances or not isinstance(options, Mapping):
            raise ValueError(f"unknown runtime slot: {instance}")
        entry = instances[instance]
        node = entry["node"]
        service = entry["service"]
        reconcile = options.get("reconcileService")
        image_variable = options.get("imageVariable")
        image = environment.get(image_variable)
        architecture = profile["nodes"][node].get("gpu", {}).get("architecture", "")
        if not isinstance(image, str) or not image or not isinstance(reconcile, str):
            raise ValueError(f"runtime slot {instance} requires an image and reconcile service")
        if "llama-cpp" in placement:
            component_task = placement["llama-cpp"].get(service, {})
            reconcile_task = placement["llama-cpp-reconcile"].get(reconcile, {})
            if component_task.get("nodes") != [node] or reconcile_task.get("nodes") != [node]:
                raise ValueError(f"runtime slot {instance} must match its component and reconcile host")
        if key := options.get("legacyGfxVariable"):
            environment[key] = architecture
        slots[instance] = {
            "node": node, "service": service, "reconcileService": reconcile,
            "imageVariable": image_variable, "image": image, "architecture": architecture,
        }
    if "llama-cpp" in placement:
        if {entry["service"] for entry in slots.values()} != set(placement["llama-cpp"]):
            raise ValueError("all llama.cpp services must have an inventory runtime slot")
        if profile["owners"]["llama-cpp"] not in {slot["node"] for slot in slots.values()}:
            raise ValueError("llama.cpp operation owner must host a runtime slot")
    return slots


def mcp_images(variables, profile, environment):
    registry = mapping(variables.get("ai_stand_mcp_registry_images", {}), "ai_stand_mcp_registry_images")
    local = mapping(variables.get("ai_stand_mcp_local_images", {}), "ai_stand_mcp_local_images")
    if (registry.keys() | local.keys()) - MCP_ENVIRONMENT_KEYS.keys():
        raise ValueError("unknown MCP image owner")
    if registry.keys() & local.keys():
        raise ValueError("an MCP component must select a single image source")
    for name, reference in registry.items():
        if not isinstance(reference, str) or not REGISTRY_DIGEST.fullmatch(reference):
            raise ValueError(f"{name} registry image must pin a SHA-256 digest")
        environment[MCP_ENVIRONMENT_KEYS[name]] = reference
    for name, value in local.items():
        image = mapping(value, f"local image for {name}")
        image_id = image.get("image_id")
        if image.keys() != {"reference", "image_id"} or not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id):
            raise ValueError(f"{name} local image requires a tag and a full Docker image ID")
        service = name.removesuffix("-mcp") + "-readonly-mcp"
        if image["reference"] != f"ai-stand-{service}:local-{image_id.removeprefix('sha256:')}":
            raise ValueError(f"{name} local image tag must match its Docker image ID")
        environment[MCP_ENVIRONMENT_KEYS[name]] = image["reference"]
    profile["localMcpImages"] = local
    enabled = set(profile["components"]) & MCP_ENVIRONMENT_KEYS.keys()
    if enabled:
        uid_gid = (profile["storage"].get(key) for key in ("uid", "gid"))
        if any(not isinstance(value, int) or isinstance(value, bool) or not 0 < value < 2**32 - 1
               for value in uid_gid):
            raise ValueError("MCP services require positive integer storage.uid and storage.gid")
    return [
        name for name, key in MCP_ENVIRONMENT_KEYS.items()
        if name in enabled and name not in local
        and not REGISTRY_DIGEST.fullmatch(environment.get(key, ""))
    ]


def environment_for(variables, profile, placement):
    images = mapping(variables.get("ai_stand_images"), "ai_stand_images")
    environment = mapping(variables.get("ai_stand_compose_settings"), "ai_stand_compose_settings")
    compose_images = mapping(images.get("compose"), "ai_stand_images.compose")
    if environment.keys() & compose_images.keys():
        raise ValueError("image names must be defined solely in images.yml")
    environment.update(compose_images)
    missing = mcp_images(variables, profile, environment)
    if "nginx" in placement:
        nginx_nodes = placement["nginx"]["nginx"]["nodes"]
        environment["NGINX_EXPECTED_NODES"] = ",".join(profile["nodes"][node]["swarmName"] for node in nginx_nodes)
        owner = profile["owners"]["nginx"]
        label = variables.get("ai_stand_nginx_owner_label", "ai-stand.placement.nginx.owner")
        if "ai_stand_nginx_owner_label" not in variables:
            for alias, node in profile["nodes"].items():
                node["labels"][label] = alias == owner
        if {alias for alias, node in profile["nodes"].items() if node["labels"].get(label)} != {owner}:
            raise ValueError("nginx owner label must select exactly the inventory operation owner")
        environment["NGINX_RECONCILE_OWNER_LABEL"] = label
    if "certbot" in placement:
        receiver = placement["certbot"].get("cert-receiver", {})
        if receiver:
            profile["certificateReceivers"] = receiver["nodes"]
            if receiver["mode"] == "replicated":
                environment["CERTBOT_RECEIVER_REPLICAS"] = str(receiver["replicas"])
    if "openclaw" in placement:
        gateway = placement["openclaw"].get("openclaw-gateway", {})
        if gateway and gateway["mode"] == "replicated":
            environment["OPENCLAW_LEGACY_GATEWAY_REPLICAS"] = str(gateway["replicas"])
    if "gitea-reconcile" in placement:
        constraints = placement["gitea-reconcile"]["gitea-reconcile"]["constraints"]
        labels = [
            match.group(1).removeprefix("node.labels.")
            for constraint in constraints
            if (match := CONSTRAINT.fullmatch(constraint))
            and match.group(1).startswith("node.labels.") and match.group(2, 3) == ("==", "true")
        ]
        if len(labels) == 1:
            environment["GIT_KEY_RECONCILE_NODE_LABEL"] = labels[0]
    profile["reconcileImages"] = mapping(images.get("reconcile"), "ai_stand_images.reconcile")
    if any(not isinstance(key, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key)
           or not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value)
           for key, value in environment.items()):
        raise ValueError("Compose settings must map variable names to one-line strings")
    return environment, missing


def ownership_registry(variables, profile, node_slots):
    registry = mapping(variables.get("ai_stand_ownership"), "ai_stand_ownership")
    if registry.get("installation") != profile["installation"]:
        raise ValueError("ownership registry targets another installation")
    components = {}
    for path in sorted(ROLES.glob("*/data/ownership.yml")):
        records = mapping(yaml.safe_load(path.read_text(encoding="utf-8")), str(path.relative_to(ROLES)))
        if components.keys() & records.keys():
            raise ValueError(f"duplicate resource ownership records in {path.parent.parent.name}")
        components.update(records)
    if not components:
        raise ValueError("no role-defined ownership records")
    runtime = PurePosixPath(profile["deployment"]["sourcePath"])
    model_owner = profile["owners"].get("llama-cpp", profile["deploymentNode"])
    model_storage = profile["nodes"][model_owner].get("storage", {}).get("root", profile["storage"]["root"])
    references = {
        "@installation@": quote(profile["installation"]),
        "@release_root@": quote(str(runtime.parent)),
        "@runtime@": quote(str(runtime)),
        "@model_owner@": quote(model_owner),
        "@storage@": quote(model_storage),
    }
    for component in components.values():
        for index, stage in enumerate(component.get("reprepareStages", [])):
            for marker, value in references.items():
                stage = stage.replace(marker, value)
            component["reprepareStages"][index] = stage
    registry["nodeSlots"] = node_slots
    registry["components"] = components
    return registry


def ai_stand_inventory(hostvars, groups, inventory_dir, release_root=None):
    """Resolve one inventory into data accepted by the standalone Swarm tools."""
    nodes, devices, node_slots, deployer, builder = hosts_from_inventory(hostvars, groups)
    variables = hostvars[deployer]
    profile = profile_parts(variables, inventory_dir)
    profile.update(nodes=nodes, deploymentNode=deployer, imageBuilder=builder)
    profile["inference"]["nodeDevices"] = devices
    if release_root is not None:
        if not isinstance(release_root, str):
            raise ValueError("release root must be a normalized absolute path")
        root = PurePosixPath(release_root)
        if not root.is_absolute() or ".." in root.parts or root == PurePosixPath("/") or str(root) != release_root:
            raise ValueError("release root must be a normalized absolute path")
        profile["deployment"]["sourcePath"] = str(root / "ai-stand")
    components, reconciles = selection(profile)
    source, placement = service_placement(variables, groups, nodes, components + reconciles)
    owners = service_owners(variables, nodes, placement)
    validate_colocation(reconciles, source, placement, owners)
    profile["servicePlacement"] = placement
    profile["owners"] = owners
    environment, missing = environment_for(variables, profile, placement)
    profile["inference"]["runtimeSlots"] = runtime_slots(profile, variables, environment, placement)
    profile["composeEnvironment"] = environment
    return {
        "profile": profile,
        "ownership": ownership_registry(variables, profile, node_slots),
        "placement": placement,
        "order": [component for component in COMPONENT_ORDER if component in components],
        "image_builder": builder,
        "missing_mcp_images": missing,
        "local_mcp_image_targets": [
            {"component": name, "node": node, **image}
            for name, image in profile["localMcpImages"].items() if name in components
            for node in placement[name][name.removesuffix("-mcp") + "-readonly-mcp"]["nodes"]
        ],
    }


class FilterModule:
    def filters(self):
        return {"ai_stand_inventory": ai_stand_inventory}

