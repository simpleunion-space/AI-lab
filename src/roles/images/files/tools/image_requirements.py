"""Return exact image requirements for inventory-selected Swarm services."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from runtime import swarm


OWN_VARIABLES = {
    "AI_STAND_BASE_IMAGE", "AI_STAND_DIAGNOSTIC_IMAGE", "AI_STAND_SSO_BROWSER_IMAGE",
    "NGINX_BASE_IMAGE", "NGINX_SWARM_IMAGE", "AUTHENTIK_IMAGE", "AUTHENTIK_CONFIGURATOR_IMAGE",
    "MODEL_ACCESS_AUTHORIZER_IMAGE", "OPENCLAW_IMAGE", "OPENCLAW_DOCKER_SANDBOX_IMAGE",
    "OPENCLAW_SSH_SANDBOX_IMAGE", "OPENCLAW_EMBEDDING_VERIFIER_IMAGE", "CODER_IMAGE",
}


def selected_owners(profile: dict, scope: str, name: str) -> list[str]:
    components = profile["components"]
    reconciles = profile["reconciles"]
    if scope == "full":
        return [*components, *reconciles]
    if scope == "component" and name in components:
        return [name, *(match for match in reconciles if match == name + "-reconcile")]
    if scope == "reconcile" and name + "-reconcile" in reconciles:
        return [name + "-reconcile"]
    raise ValueError("image verification requires an enabled component or reconcile")


def read_compose(path: Path, env: dict[str, str]) -> dict:
    result = swarm._run(["docker", "compose", "-f", str(path), "config", "--format", "json"], env)
    return json.loads(result.stdout)["services"]


def requirements(profile: dict, scope: str, name: str) -> list[dict]:
    owners = selected_owners(profile, scope, name)
    paths = {
        owner: (swarm._reconcile_directory(owner) if owner.endswith("-reconcile") else ROOT / "components" / owner)
        / "compose.yaml"
        for owner in owners
    }
    env = swarm._compose_environment(profile, list(paths.values()), for_plan=True)
    runtime = profile.get("inference", {}).get("runtimeSlots", {})
    owned = set(profile["reconcileImages"].values())
    owned.update(image["reference"] for image in profile.get("localMcpImages", {}).values())
    owned.update(env[key] for key in OWN_VARIABLES if env.get(key))
    owned.update(item["image"] for item in runtime.values())
    refs: dict[tuple[str, str], bool] = {}

    def require(ref: str, nodes: list[str]) -> None:
        if not isinstance(ref, str) or not ref or ref.startswith("-") or any(char.isspace() for char in ref):
            raise ValueError("invalid Compose image reference")
        for node in nodes:
            if node not in profile["nodes"]:
                raise ValueError(f"unknown node in image placement: {node}")
            refs[node, ref] = ref not in owned

    for owner, path in paths.items():
        services = read_compose(path, env)
        placement = profile["servicePlacement"][owner]
        if services.keys() != placement.keys():
            raise ValueError(f"image placement differs from services of {owner}")
        for service, settings in services.items():
            require(settings["image"], placement[service]["nodes"])

    if {"nginx", "certbot", "certbot-reconcile"} & set(owners):
        issuer = profile.get("owners", {}).get("certbot")
        if issuer and env.get("CERTBOT_IMAGE"):
            require(env["CERTBOT_IMAGE"], [issuer])

    if {"openclaw", "openclaw-reconcile"} & set(owners):
        # Tenant services are reconciled dynamically on these same nodes.
        tenant_nodes = sorted({node for item in profile["servicePlacement"]["openclaw"].values() for node in item["nodes"]})
        for key in ("OPENCLAW_DOCKER_SANDBOX_IMAGE", "OPENCLAW_SSH_SANDBOX_IMAGE", "OPENCLAW_EMBEDDING_VERIFIER_IMAGE"):
            if env.get(key):
                require(env[key], tenant_nodes)

    if "authentik" in owners and env.get("AUTHENTIK_CONFIGURATOR_IMAGE"):
        require(env["AUTHENTIK_CONFIGURATOR_IMAGE"], profile["servicePlacement"]["authentik"]["authentik-server"]["nodes"])
    if env.get("AI_STAND_SSO_BROWSER_IMAGE"):
        browser_nodes = {profile["deploymentNode"]}
        if scope == "full":
            for owner in {"authentik", "portainer", "openwebui", "gitea", "coder"} & set(owners):
                browser_nodes.update(node for service in profile["servicePlacement"][owner].values() for node in service["nodes"])
        require(env["AI_STAND_SSO_BROWSER_IMAGE"], sorted(browser_nodes))
    if scope == "full" and env.get("AI_STAND_DIAGNOSTIC_IMAGE"):
        require(env["AI_STAND_DIAGNOSTIC_IMAGE"], list(profile["nodes"]))
    if "llama-cpp" in owners:
        runtime_nodes = sorted({slot["node"] for slot in runtime.values()})
        if env.get("AI_STAND_BASE_IMAGE"):
            require(env["AI_STAND_BASE_IMAGE"], runtime_nodes)
        lock = json.loads((ROOT / "reconciles" / "llama-cpp" / "model-catalog" / "catalog.lock.json").read_bytes())
        quantizer = lock["quantizer"]["image"]
        owned.add(quantizer)
        require(quantizer, runtime_nodes)

    return [{"node": node, "ref": ref, "external": external} for (node, ref), external in sorted(refs.items())]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", default="full")
    parser.add_argument("--name", default="")
    parser.add_argument("--inventory-sha256", required=True)
    args = parser.parse_args()
    try:
        profile = json.loads((ROOT / "deployment.json").read_text(encoding="utf-8"))
        canonical = json.dumps(profile, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        if hashlib.sha256(canonical).hexdigest() != args.inventory_sha256:
            raise ValueError("selected inventory differs from the immutable release")
        print(json.dumps(requirements(profile, args.scope, args.name)))
    except (KeyError, OSError, TypeError, ValueError, swarm.DeployError) as error:
        print(f"image requirements: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
