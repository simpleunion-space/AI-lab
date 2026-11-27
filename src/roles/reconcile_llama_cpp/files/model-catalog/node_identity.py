"""Resolve installation node aliases through stable Swarm node labels."""
from __future__ import annotations

import re

_LOGICAL_NODE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
_SERVICE = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")


def node_matches_profile(node: dict, expected: str) -> bool:
    """Match profile aliases such as ``ai01`` to their Swarm node.

    Installation profiles deliberately use stable logical names. Swarm's
    ``Description.Hostname`` may be an FQDN, so prefer the dedicated
    ``ai-stand.node`` label and use an exact hostname only for older nodes
    without that label.
    """
    if not isinstance(expected, str) or not _LOGICAL_NODE.fullmatch(expected) or not isinstance(node, dict):
        return False
    spec = node.get("Spec") or {}
    labels = spec.get("Labels") or {}
    if not isinstance(labels, dict):
        return False
    logical_name = labels.get("ai-stand.node")
    if logical_name is not None:
        return isinstance(logical_name, str) and logical_name == expected
    hostname = (node.get("Description") or {}).get("Hostname")
    return isinstance(hostname, str) and hostname == expected


def select_profile_node(nodes: list[dict], expected: str) -> dict:
    """Return exactly one ready Swarm node for a logical profile name."""
    if not isinstance(nodes, list):
        raise ValueError("Swarm node inventory is invalid")
    matches = [node for node in nodes if node_matches_profile(node, expected)]
    if (len(matches) != 1 or not isinstance(matches[0].get("ID"), str)
            or (matches[0].get("Status") or {}).get("State") != "ready"):
        raise ValueError("installation node is not uniquely ready")
    return matches[0]


def model_placement_constraint(policy: dict) -> str:
    """Use the same per-instance node label as the installation Compose file."""
    if not isinstance(policy, dict):
        raise ValueError("installation model policy is invalid")
    service = policy.get("service")
    if not isinstance(service, str) or not _SERVICE.fullmatch(service):
        raise ValueError("installation model service is invalid")
    return f"node.labels.ai-stand.{service} == true"
