"""Вызов playbook из целей Make."""

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PLAYBOOKS = ("plan", "prepare", "build", "apply", "checks", "recover")
INSTALLATION_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}\Z")
MAKE_HELP = """Цели ai-lab:
  verify                        — контракт, inventory, синтаксис и lint
  ansible-plan INSTALLATION=…    — локальная проверка плана и Compose
  ansible-prepare INSTALLATION=… — подготовка хостов и релиза
  build INSTALLATION=…           — сборка и доставка образов на хостах
  ansible-apply INSTALLATION=…   — публикация и проверки выбранного этапа
  tests INSTALLATION=…           — проверки работающей установки
  ansible-recover INSTALLATION=… RUN_ID=… — проверка журнала и восстановление
  up / down                     — локального стенда нет, код выхода 2
Адресный запуск: SCOPE=component|reconcile NAME=имя. Путь релиза: RELEASE_ROOT.
Для удалённых операций нужен отдельный SSH-agent с ключом setup."""


def ansible_environment():
    cache = ROOT / ".tmp" / "ansible"
    return {
        **os.environ,
        "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"),
        "ANSIBLE_HOME": str(cache),
        "ANSIBLE_LOCAL_TEMP": str(cache / "local"),
        "ANSIBLE_HOST_KEY_CHECKING": "True",
        "PYTHONDONTWRITEBYTECODE": "1",
        "XDG_CACHE_HOME": str(cache / "cache"),
    }


def ssh_options(env, *, forward_agent=True):
    socket = env.get("SSH_AUTH_SOCK")
    known = Path(env.get("SSH_KNOWN_HOSTS") or Path.home() / ".ssh" / "known_hosts")
    public = Path(env.get("SSH_SETUP_PUBLIC_KEY") or Path.home() / ".ssh" / "setup.pub")
    if not socket or not Path(socket).is_socket():
        raise ValueError("SSH_AUTH_SOCK должен указывать на сокет SSH-agent с ключом setup.")
    if not known.is_file() or not public.is_file():
        raise ValueError("Задайте SSH_KNOWN_HOSTS и SSH_SETUP_PUBLIC_KEY.")
    public_fields = public.read_text(encoding="utf-8").split()
    if len(public_fields) < 2 or not public_fields[0].startswith(("ssh-", "ecdsa-", "sk-")):
        raise ValueError("SSH_SETUP_PUBLIC_KEY должен указывать на публичный ключ OpenSSH.")
    agent = subprocess.run(["ssh-add", "-L"], env=env, capture_output=True, text=True, check=False)
    identities = [line.split()[:2] for line in agent.stdout.splitlines() if line.strip()]
    if agent.returncode or identities != [public_fields[:2]]:
        raise ValueError("Для forwarding нужен отдельный SSH-agent, в котором загружен только ключ setup.")
    return shlex.join([
        "-o", "IdentitiesOnly=yes",
        "-o", f"IdentityFile={public.resolve()}",
        "-o", f"UserKnownHostsFile={known.resolve()}",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"ForwardAgent={'yes' if forward_agent else 'no'}",
    ])


def main(argv=None):
    if (sys.argv[1:] if argv is None else argv) == ["--make-help"]:
        print(MAKE_HELP)
        return 0
    parser = argparse.ArgumentParser(
        description="Цели Ansible используют INSTALLATION, SCOPE и NAME.",
        epilog="Для восстановления укажите RUN_ID. Для prepare, build, apply, tests и recover используется SSH.",
    )
    parser.add_argument("playbook", choices=PLAYBOOKS)
    args = parser.parse_args(argv)
    installation = os.environ.get("INSTALLATION", "")
    if not INSTALLATION_NAME.fullmatch(installation):
        parser.error("INSTALLATION должен содержать имя каталога inventory.")
    inventory = ROOT / "src" / "inventories" / installation / "hosts.yml"
    if not inventory.is_file():
        parser.error(f"Inventory отсутствует: {inventory.relative_to(ROOT)}")

    options = {"ai_stand_scope": os.environ.get("SCOPE") or "full"}
    for variable, key in (("NAME", "name"), ("RUN_ID", "run_id"), ("RELEASE_ROOT", "release_root")):
        if value := os.environ.get(variable):
            options[f"ai_stand_{key}"] = value
    if args.playbook == "recover" and "ai_stand_run_id" not in options:
        parser.error("Для recover требуется RUN_ID.")
    executable = shutil.which("ansible-playbook")
    if not executable:
        parser.error("Запустите контроллер Ansible с зависимостями из requirements.txt.")

    env = ansible_environment()
    command = [executable, "-i", str(inventory), str(ROOT / "src" / "playbooks" / f"{args.playbook}.yml")]
    try:
        if args.playbook != "plan":
            command.append(f"--ssh-common-args={ssh_options(env)}")
        command.extend(["--extra-vars", json.dumps(options)])
        return subprocess.run(command, cwd=ROOT, env=env, check=False).returncode
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
