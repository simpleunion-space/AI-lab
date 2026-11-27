# Контроллер Ansible и команды Make

Цели `make` запускаются из корня репозитория. Хост контроллера использует GNU Make, Python 3.12 или выше и Docker Compose. Для удалённых операций контейнеру контроллера нужны доступ по SSH к узлам inventory и Unix-сокет локального SSH-agent. Контейнер работает как временный контроллер. Сборка сервисных образов и проверки установки выполняются на целевых узлах.

Подготовьте отдельный SSH-agent, добавьте в него ключ `setup` и укажите доверенный `known_hosts` всех целевых узлов. `SSH_KNOWN_HOSTS` по умолчанию указывает на `$HOME/.ssh/known_hosts`, `SSH_SETUP_PUBLIC_KEY` на `$HOME/.ssh/setup.pub`. Проверьте, что эти файлы и сокет из `SSH_AUTH_SOCK` доступны локальному Docker для bind mount. Контроллер получает публичный ключ, `known_hosts` и сокет. Для адресных удалённых операций он использует отдельные SSH-сессии. Дополнительные межузловые шаги могут использовать перенаправление выделенного агента.

```sh
make verify
make ansible-plan INSTALLATION=kurkin-family__labs__m01
```

`verify` проверяет контракт `templates.json`, Ansible inventory, синтаксис playbook и линтинг без SSH. `ansible-plan` проверяет данные установки и Compose в контроллере без обращения к Swarm. Для использования обновлённого образа контроллера после изменения зависимостей выполните `docker compose -f tools/docker/verify.yaml build`.

```sh
make ansible-prepare INSTALLATION=kurkin-family__labs__m01
make build INSTALLATION=kurkin-family__labs__m01
make ansible-apply INSTALLATION=kurkin-family__labs__m01
make tests INSTALLATION=kurkin-family__labs__m01
```

Для адресной публикации или проверки передайте `SCOPE=component NAME=nginx` либо `SCOPE=reconcile NAME=nginx`. `ansible-recover` принимает `INSTALLATION` и `RUN_ID`, выбранный из журнала. Явный `RELEASE_ROOT` переопределяет путь к релизу для playbook. Публикацию и операции обслуживания запускают с разрешения владельца установки. `up` и `down` завершаются кодом `2`.

Нативный Linux-контроллер может запускать `python3 -B tools/scripts/run_ansible.py <playbook>` с теми же переменными окружения. Установите зависимости `requirements.txt`. Для рендеринга Compose нужен Docker CLI с Compose plugin. Сохраните временные файлы контроллера в `.tmp`. Итоговые результаты целей шаблона попадают в `reports/`.
