"""Проверка контракта шаблона и Ansible без подключения к установке."""

import argparse
import json
import subprocess

from run_ansible import PLAYBOOKS, ROOT, ansible_environment
from verify_template import verify


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract-only", action="store_true", help="выполнить только проверку шаблона")
    args = parser.parse_args()
    verify(ROOT)
    if args.contract_only:
        return

    inventory_paths = sorted((ROOT / "src" / "inventories").glob("*/hosts.yml"))
    if not inventory_paths:
        raise SystemExit("Не найден ни один inventory.")
    env = ansible_environment()
    env["ANSIBLE_LINT_SKIP_SCHEMA_UPDATE"] = "1"
    for directory in ("local", "cache"):
        (ROOT / ".tmp" / "ansible" / directory).mkdir(parents=True, exist_ok=True)
    for inventory in inventory_paths:
        result = subprocess.run(
            ["ansible-inventory", "-i", str(inventory), "--list"],
            cwd=ROOT, env=env, check=True, capture_output=True,
        )
        if not json.loads(result.stdout).get("_meta", {}).get("hostvars"):
            raise SystemExit(f"Inventory пуст или не прочитан: {inventory.relative_to(ROOT)}")
        for name in PLAYBOOKS:
            subprocess.run(
                ["ansible-playbook", "-i", str(inventory), f"src/playbooks/{name}.yml", "--syntax-check"],
                cwd=ROOT, env=env, check=True,
            )
    subprocess.run(["ansible-lint", "src/playbooks", "src/roles"], cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
