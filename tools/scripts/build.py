"""Цель build в шаблоне запускает playbook сборки образов."""

from run_ansible import main


if __name__ == "__main__":
    raise SystemExit(main(["build"]))
