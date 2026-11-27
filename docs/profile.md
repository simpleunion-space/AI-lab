# Профиль `repo-template`

`templates.json` сгенерирован из локального каталога `repo-template` версии `1.0.0` командой `generate_repository.py --profile ansible --name ai-lab`. Профиль включает `base` и `iac-base`, источник указан как `working-tree`.

Снимок состоит из `VERSION`, `tools/generators` и деревьев `src/base-tmpl`, `src/iac-base-tmpl`, `src/ansible-tmpl`. Для 59 файлов зафиксирован SHA-256 списка отпечатков `27feffa39385bd36fbb1d4f96b71c73c890ac345efcee3c2103d5386ed75b61a`. Список использует формат `SHA-256`, два пробела, относительный POSIX-путь и перевод строки LF. Пути отсортированы лексикографически. Python-кэши исключены.

`make/common.mk` и `tools/scripts/run_compose.py` сохраняют интерфейс шаблона. `make/ansible.mk` определяет параметры и запускает playbook. Проектные сценарии `tools/scripts/build.py` и `tools/scripts/tests.py` делегируют работу Ansible. Исходники проекта и его документация на русском хранятся в текущем репозитории.
