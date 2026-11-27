"""Resolve protected model operations to their inventory host and image."""
from __future__ import annotations

import re
from urllib.parse import quote

from node_identity import node_matches_profile


def operation_owner(api, profile):
    """Prove the local Docker manager is the configured model data owner."""
    owner = profile.get("owners", {}).get("llama-cpp")
    expected = profile.get("nodes", {}).get(owner)
    info = api.request("GET", "/info")
    swarm = info.get("Swarm", {}) if isinstance(info, dict) else {}
    node_id = swarm.get("NodeID")
    if (not isinstance(expected, dict) or expected.get("role") != "manager"
            or swarm.get("ControlAvailable") is not True
            or not isinstance(node_id, str) or not re.fullmatch(r"[a-z0-9]{25}", node_id)):
        raise ValueError("operation requires the inventory model owner and local Swarm manager")
    node = api.request("GET", "/nodes/" + quote(node_id, safe=""))
    if not isinstance(node, dict) or node.get("ID") != node_id:
        raise ValueError("local model node identity is unavailable")
    logical_alias = ((node.get("Spec") or {}).get("Labels") or {}).get("ai-stand.node")
    hostname = (node.get("Description") or {}).get("Hostname")
    if (not node_matches_profile(node, owner)
            and not (logical_alias is None and hostname == expected.get("swarmName"))):
        raise ValueError("local Swarm manager is not the inventory model owner")
    return owner


def target_image(profile, instance):
    """Select an explicit runtime slot or an unambiguous shared image on its node."""
    inference = profile["inference"]
    placement = inference["instances"][instance]
    node = placement["node"]
    slots = inference["runtimeSlots"]
    direct = slots.get(instance)
    if direct is not None and (direct.get("node") != node or direct.get("service") != placement["service"]):
        raise ValueError(f"image slot does not match inventory placement for {instance}")
    candidates = [direct] if direct is not None else [item for item in slots.values() if item["node"] == node]
    choices = {(item.get("image"), item.get("architecture")) for item in candidates}
    if len(choices) != 1:
        raise ValueError(f"image slot is missing or ambiguous for {instance}")
    image, architecture = next(iter(choices))
    if not isinstance(image, str) or not image or not isinstance(architecture, str):
        raise ValueError(f"invalid image slot for {instance}")
    return node, image, architecture
