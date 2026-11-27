"""Цель tests в шаблоне запускает проверки установки."""

from run_ansible import main


if __name__ == "__main__":
    raise SystemExit(main(["checks"]))
