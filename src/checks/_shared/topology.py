"""Resolve expected Swarm placement from the inventory-rendered release."""


def service_hosts(profile: dict, owner: str, service: str) -> list[str]:
    return profile["servicePlacement"][owner][service]["nodes"]


def swarm_name(profile: dict, node: str) -> str:
    return profile["nodes"][node]["swarmName"]


def service_name(profile: dict, component: str, service: str) -> str:
    stack = profile.get("componentServiceStacks", {}).get(component, {}).get(service)
    if stack is None:
        stack = profile.get("componentStacks", {}).get(component, profile["stack"])
    return f"{stack}_{service}"
