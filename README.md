# ai-lab

Лабораторная установка Docker Swarm. Inventory задаёт состав, адреса, размещение, GPU, пути, образы и управляемые атрибуты Authentik. Ansible подготавливает хосты и публикует службы. Python-reconcile сверяют состояние компонентов в Swarm.

## Исходники и настройки

| Каталог | Назначение |
|---|---|
| `src/inventories/<инсталляция>/` | YAML inventory, общие параметры в `group_vars/all/` и свойства отдельных узлов в `host_vars/`. |
| `src/playbooks/` | План, подготовка, сборка, публикация, проверки и восстановление. |
| `src/roles/` | Инфраструктура и отдельные роли 15 компонентов и 14 reconcile. Compose хранится в `files/compose.yaml` роли владельца. |
| `src/checks/` | Python-проверки 15 компонентов, Swarm и firewall. |
| `src/runtime/` | Общие библиотеки reconcile и защищённые операции с Docker Engine API. |
| `tools/` | Контейнер контроллера Ansible и точки входа Make. |

`swarm_deployer` и `image_builder` определяют исполнителей публикации и общей сборки. `placement.yml` задаёт размещение сервисов и reconcile и владельцев общих операций. `models.yml` связывает логические роли моделей с runtime и GPU из `host_vars`. Добавление хоста и изменение размещения описываются в inventory.

Роль Authentik проверяет схему и применяет явно управляемые поля служебной записи `ai-stand` из `authentik.yml`, сохраняя остальные поля и личные атрибуты пользователей. Пароли и токены хранятся в защищённых файлах на хостах.

Пример настройки Open WebUI:

    ai_stand_authentik:
      profileAccountAttributes:
        ai_stand_openwebui:
          version: 1
          default_model: local/qwen/qwen3.8-27b

Роль `release` собирает дерево `<релиз>/ai-stand` из файлов ролей. Хосты получают одинаковый архив, проверяют SHA-256 и отклоняют замену существующего релиза другим содержимым. Файлы `deployment.json` и `ownership.json` в архиве генерируются из inventory и правил ролей для Python-процессов на узлах.

Шаблон Ansible взят из локального каталога repo-template версии 1.0.0. Происхождение и отпечаток указаны в [описании профиля](docs/profile.md). `templates.json` хранит контракт из локального снимка.

## Команды

| Цель Make | Назначение |
|---|---|
| `help` | Команды и параметры. |
| `verify` | Контракт шаблона, структура, синтаксис playbook и линтинг. |
| `ansible-plan` | Офлайн-проверка размещения, порядка публикации и 29 Compose. |
| `ansible-prepare` | Подготовка хостов, Swarm, firewall, GPU и релиза. Загрузка внешних образов. |
| `build` | Сборка собственных образов, раздача образов на узлы и сверка image ID. |
| `ansible-apply` | Публикация полного состава или выбранного компонента, reconcile либо операции обслуживания. |
| `tests` | Проверки работающей установки. `SCOPE=component` или `SCOPE=reconcile` вместе с `NAME` задают один этап. |
| `ansible-recover` | Восстановление изменений, которые журнал связывает с указанным `RUN_ID`. |
| `up`, `down` | Цели локального запуска возвращают код 2. |

Укажите `INSTALLATION=kurkin-family__labs__m01` и `RELEASE_ROOT` как новый абсолютный путь под защищённым каталогом релизов на узлах. Сначала выполните `make verify` и `make ansible-plan INSTALLATION=…`. Публикуйте по порядку `ansible-prepare → build → ansible-apply → tests` с одинаковыми параметрами.

Удалённые цели используют выделенный SSH-agent под `setup`, его публичный ключ и проверенный `known_hosts`. Приватный ключ остаётся на рабочей станции. Контроллер подключается к каждому узлу отдельно. Сборка и проверки используют локальный Docker на целевых хостах.

В `images.yml` для каждого MCP задаётся один источник. В `ai_stand_mcp_registry_images` указывают ссылки `registry/image@sha256:…`. Для приватного реестра подготовьте защищённые данные входа на узлах и менеджере. В `ai_stand_mcp_local_images` указывают `reference` вида `ai-stand-<kind>-readonly-mcp:local-<hex-id>` и полный `image_id` вида `sha256:<hex-id>`.

Inventory m01 закрепляет пять готовых локальных MCP-образов. Поставьте тег по проверенному ID, передайте архив через `docker image save` и `docker image load` и сверяйте ID на всех узлах размещения. `ansible-prepare` и `ansible-apply` проверяют точный ID до изменений. Для загруженных образов используйте `ansible-prepare → ansible-apply → tests`. Приёмка MCP проверяет защищённый readiness, image ID локальной сборки и UID/GID из inventory в ServiceSpec и у работающего процесса, в том числе после сверки и подтверждения от Agentgateway.

### Каталог экземпляров MCP

Блок `ai_stand_mcp` версии 2 на служебной записи `ai-stand` задаёт экземпляры. Ключ в `instances` — постоянный идентификатор. Один адрес в рамках типа соответствует одной задаче Swarm. Reconcile типа обслуживает все его экземпляры. Для IMAP поле `endpoint` содержит `host`, `port` и `tlsMode`. Для OAuth адрес выдачи токена задаётся в `oauthTokenUrl` экземпляра.

```yaml
ai_stand_mcp:
  version: 2
  instances:
    jira-main:
      kind: jira
      name: Jira
      endpoint: https://jira.example.invalid/jira/
```

В пользовательском блоке `ai_stand_mcp` версии 2 список `connections` хранит `instanceId`, `authMode` и `credentials`. Поля `id` и `name` можно опустить. На пользователя приходится одна запись на экземпляр. Адрес определяет каталог. При смене адреса создайте новый идентификатор и перепривяжите учётные данные. При удалении записи из каталога Agentgateway отозвёт её маршруты перед остановкой backend. Пользовательская настройка сохраняется.

Для перехода с прежней схемы на работающей установке подготовьте релиз и проверьте `SCOPE=operation NAME=mcp-instances-plan`. Опубликуйте совместимый reconcile Agentgateway через `SCOPE=reconcile NAME=agentgateway` и затем запустите `SCOPE=operation NAME=mcp-instances-migrate`. Миграция сохраняет защищённый журнал и копии. Для незавершённого запуска предусмотрены `SCOPE=operation NAME=mcp-instances-recover RUN_ID=…` из того же релиза. После перехода проверьте полный профиль и повторное применение. Для типа с пустым каталогом проверяется отсутствие активных backend.

## Публикация и восстановление

После проверки Swarm и firewall доверенный TLS готовится до Nginx. Затем идут Nginx, Certbot, Authentik, Portainer, llama.cpp, Agentgateway, Jira MCP, Confluence MCP, IMAP MCP, WebDAV MCP, Exchange MCP, Open WebUI, Gitea, Coder и OpenClaw.

На каждом узле ingress должен быть доверенный сертификат. Для выпуска недостающего сертификата на владельце Certbot в inventory можно явно включить `ai_stand_certbot_bootstrap`. До запуска Nginx проверяется сертификат на каждом узле размещения. При смене топологии действующего firewall с прежними правилами Ansible останавливается, если происхождение или текущее состояние зон нельзя подтвердить.

Первичное разделение владельцев MCP на старой или пустой установке выполняется отдельной транзакцией `SCOPE=operation NAME=mcp-owner-transition` после готовности Agentgateway. Она сохраняет журнал и использует прежнюю процедуру отката. В действующем m01 разделение владельцев уже отражено в исходном состоянии.

На каждом этапе выполняются копирование и проверка ServiceSpec, публикация компонента, его проверка, публикация reconcile и проверка завершённой сверки. Для PostgreSQL роль `backup` делает логическую копию, читает её через `pg_restore --list` и проверяет SHA-256. Для архивных копий можно передать `ai_stand_readable_backups` в `maintenance.yml`. Для каждого компонента это список объектов с `node`, `path` и `sha256`.

Публикация использует блокировку Swarm и защищённый журнал `ansible-runs/<RUN_ID>.json` в каталоге копий из inventory. При сбое следующий этап останавливается. Для восстановления из того же релиза выполните `make ansible-recover INSTALLATION=… RELEASE_ROOT=… RUN_ID=…`. При неподтверждённом состоянии блокировка сохраняется до проверки журнала. Общий `--prune` исключён.

Первая попытка reconcile через 180 секунд, следующие каждые 5 минут, для Certbot каждые 24 часа. Для тестовых входов используются `test-admin` и `test-user`. Отсутствующее личное MCP-подключение или подходящий Git-репозиторий помечается `SKIP` с причиной.

## Состояние перехода

В рабочем дереве `make verify` прошёл проверку контракта, синтаксис шести playbook и линтинг. Офлайн-план m01 отрендерил 29 Compose и сохранил прежние имена, образы и размещение служб. Отдельно проверены inventory с другим составом хостов, воспроизводимость архива и отказ при конфликте размещения.

На m01 применён каталог MCP v2. На ai01 работают по одному экземпляру Jira, Confluence и Exchange. Каталоги IMAP и WebDAV пусты. Пять локальных образов проверены по полным image ID из inventory, включая проверку работающих задач для трёх активных экземпляров. Agentgateway подтвердил каталог до остановки прежних backend. Исторические результаты ниже относятся к предыдущим релизам.

3 декабря 2026 года оба полных прогона `make tests` для `ai-stand-release-2026.12.03-mcp-instances3` завершились с 246 `PASS`, 0 `FAIL` и 24 `SKIP`. Повторное применение вернуло `AI_STAND_UNCHANGED` для всех 29 этапов. Постоянные ServiceSpec и задачи, маршруты, секреты и поколения моделей сохранились. Личные прикладные сценарии MCP пропущены из-за отсутствия тестовых подключений. При первой публикации OpenClaw временно получил `503` после истечения снимка прав Agentgateway. После очередной успешной сверки проверка генерации прошла.


## Владение компонентами и доступ

| Компонент | Reconcile и зона ответственности |
|---|---|
| Certbot | `certbot-reconcile` проверяет, продлевает и передаёт сертификаты. |
| Nginx | `nginx-reconcile` проверяет ingress на обоих узлах, применяет маршруты и сети, публикуемые OpenClaw. |
| Authentik | Самостоятельный reconcile отсутствует. Публикация готовит группы, управляемые записи, приложения OIDC и секреты. |
| Portainer | `portainer-reconcile` сверяет Swarm endpoint и роли подтверждённых OAuth-записей. |
| llama.cpp | `llama-cpp-reconcile` управляет собственными артефактами, нативными runtime и доказательствами готовности. |
| Agentgateway | `agentgateway-reconcile` применяет маршруты MCP и моделей, свои ACL snapshots, provider Secrets и сети. Публикует подтверждение после применения конфигурации и проверки задачи. |
| Jira MCP | `jira-mcp-reconcile` ведёт свой backend, реестр подключений, Secrets и состояние Jira. |
| Confluence MCP | `confluence-mcp-reconcile` ведёт свой backend, реестр подключений, Secrets и состояние Confluence. |
| IMAP MCP | `imap-mcp-reconcile` ведёт свой backend, реестр подключений, Secrets и состояние IMAP. |
| WebDAV MCP | `webdav-mcp-reconcile` ведёт свой backend, реестр подключений, Secrets и состояние WebDAV. |
| Exchange MCP | `exchange-mcp-reconcile` ведёт свой backend, реестр подключений, Secrets и состояние Exchange EWS. |
| Open WebUI | `openwebui-reconcile` сверяет собственные модельные grants, настройки модели по умолчанию и MCP tool servers. Использует helper для закреплённой версии Open WebUI. |
| Gitea | `gitea-reconcile` поддерживает свои сети и добавляет публичные ключи владельцев по опубликованным каталогам Coder/OpenClaw. |
| Coder | `coder-reconcile` поддерживает ограниченный API token и публикует публичные ключи Coder. |
| OpenClaw | `openclaw-reconcile` управляет персональными Gateway, sandbox, их сетевыми intents и каталогом публичных ключей. |

Службы размещаются рядом со своими компонентами. На m01 Agentgateway, Gitea и MCP работают на ai01, OpenClaw и Coder на ai02, ingress и его локальные проверки на обоих узлах. `/mnt/storage` локален для узла. Intents OpenClaw передаются на ai01 через зашифрованную сеть с проверкой срока и хеша. Agentgateway проверяет срок действия ACL на запросе. Публичные Git-ключи добавляются в Gitea с сохранением существующих, а отзыв действующих сессий зависит от версии компонента.

### MCP и переход владения

За каждым типом закреплён один reconcile. Он управляет одним multi-account backend на адрес. Agentgateway передаёт проверенный пользовательский JWT и внутренний bearer соответствующего экземпляра. Backend проверяет `(issuer, sub, connectionId)`. MCP хранит credentials в версионированных Docker Secrets и защищённом состоянии. Состояние владельца публикует ссылки и каталог без значений credentials. Agentgateway сверяет пять состояний, применяет маршруты и выдаёт подтверждение. Open WebUI использует подтверждённый каталог. Путь общего MCP endpoint задаётся профилем.

При переходе с общего MCP reconcile сначала сохраните прежний manifest, реестр, Secrets, маршруты и ServiceSpec общего и затрагиваемых сервисов. Из старого состояния подготавливаются пять соответствующих начальных состояний; каталог и привязки проверяются до переключения. Общая служба останавливается до запуска первого нового reconcile. При сбое выключите новые записи, восстановите прежний reconcile по ServiceSpec и верните читателей на прежний manifest. После перехода проверить готовность всех backend, состояние каждого владельца и подтверждение каждого маршрута. Снятие backend при незавершённом старом журнале требует отдельного разбора.

При первом запуске без прежнего manifest проверка Agentgateway помечает ещё отсутствующие MCP-маршруты как ожидающие публикации. Публичный маршрут до публикации может вернуть `404`. После первых сверок всех MCP полный deploy повторяет проверку Agentgateway до применения Open WebUI.

На старых установках проверьте `/run/lock/ai-stand-readonly-mcp.lock`. Публикация требует доступ только для root. Если у существующего файла режим `0644`, подтвердите владельца `root:root`, отсутствие содержимого, ссылок и подмены inode, затем под той же блокировкой установите `0600` для существующего файла.

Backend обращаются к внешним системам по сети `ai-mcp-backend`. Фильтрация сетевых назначений при необходимости обеспечивается firewall. Exchange — on-premises EWS с Basic или NTLM, только чтение. Microsoft 365 / Exchange Online и Graph требуют другого компонента.

### Authentik, аккаунты и секреты

| Аккаунт m01 | Назначение |
|---|---|
| `test-admin@ai-stand.local` | Проверочная роль `ai-admins`. Входит в Authentik, Portainer, Agentgateway, Open WebUI и Gitea. Запрет Coder и OpenClaw подтверждается отдельно. |
| `test-user@ai-stand.local` | Проверочная роль `ai-users`. Входит в Authentik, Open WebUI, Gitea, Coder и OpenClaw. Запрет Portainer и административного интерфейса Agentgateway подтверждается отдельно. |
| `ai-admin@ai-stand.local` | Оператор с `ai-admins`, `ai-users` и отдельной группой `ai-stand-authentik-admins`. Роль `owner` Coder назначается после проверенного первого OIDC-входа. |
| `ai-user@ai-stand.local` | Обычный пользователь `ai-users`. Получает доступ к разрешённым приложениям и инструментам. |

Пароли создаются один раз на узле Authentik. Защищённые файлы паролей и происхождения живут в `<storage.root>/_secrets` с режимом `0600`, владелец root. Authentik сохраняет ID, членства и пароли существующих управляемых учётных записей. `akadmin` Authentik и локальные администраторы Portainer и Coder обслуживаются отдельно. API Portainer не предусматривает отдельный email локального администратора.

Reconcile с Authentik API использует собственную `ai-stand-<компонент>-reconsiler` и отдельно смонтированный файл или Docker Secret. Пять MCP получают пять отдельных записей. Nginx и Certbot используют service identity без API-токенов. Даже для отдельной службы Authentik право `view_user` возвращает весь объект пользователя. Поэтому резервные копии базы и токены сохраняйте как чувствительные данные.

Gitea API-токен для регистрации публичных ключей имеет scopes `write:admin` и `read:user` и читается из `ai_stand_gitea.reconcile_api_token`. Coder использует обычную отдельную учётную запись с правом `owner` для работы API опубликованной версии и ограниченным токеном. Его защищённое состояние находится на ai02 в `<storage.root>/ai-stand-data/coder-reconcile-credentials/credential.json`. Два bootstrap-секрета Coder передаются по SSH через stdin; получение проверяет metadata и совпадение существующих значений.

**Portainer.** m01 перешла на UUID Authentik в OAuth-привязках. Если обслуживаете прежнюю привязку по email, сначала выполните защищённую подготовку копий и затем отдельную команду `capture_owner.py`. Совпадение email служит лишь для проверки согласованности. Доказательство связывает точный Authentik PK, Portainer ID и проверенную OAuth-сессию. Не вводите пароли или cookie в аргументах и журнале.

~~~sh
sudo python3 components/portainer/prepare_owner_capture.py prepare --installation "$INSTALLATION" --node-name ai01
python3 components/portainer/capture_owner.py --installation "$INSTALLATION" --account test-admin
~~~

Для подтверждения особого прежнего владельца предусмотрены интерактивные `--account akadmin --portainer-id <id>` в обновлённом CLI. До операции требуется подтверждённое назначение конкретной записи. При неоднозначности сохраните состояние и остановитесь. Переход прежнего провайдера на UUID выполняется отдельно через `make ansible-apply SCOPE=operation NAME=portainer-uuid`. Обычный reconcile проверяет роли по подтверждённым связям. Open WebUI и Coder обновляют email существующей записи при штатном входе по неизменяемой OIDC-связи; для Open WebUI условие отказа от сопоставления по email проверяется `components/openwebui/verify_oauth_accounts.py --require-uuid-links`.

**Имена Portainer и первый вход.** После обновления Server и Agent до 2.45.4 на m01 выполнена OAuth-миграция. Провайдер Portainer передаёт отдельный атрибут `portainer_login`. Реестр `ai_stand_portainer.login_aliases` на сервисной записи `ai-stand` закрепляет имена за UUID, которые также остаются в `sub`. Записи `ai-admin`, `akadmin` и `test-admin` переименованы с сохранением Portainer ID и ролей. Встроенный `admin` и служебная запись сохранили свои имена и учётные данные. В браузере `test-admin` увидел своё имя и оба узла Swarm, а `test-user` получил ожидаемый отказ.

При будущей публикации сначала подготовьте неизменяемый релиз на обоих узлах и укажите его в `deployment.sourcePath`. Опубликуйте обновлённый `portainer-reconcile` и проверьте его сверку в текущем UUID-режиме. Затем на менеджере из того же релиза запустите:

~~~sh
make ansible-apply INSTALLATION="$INSTALLATION" RELEASE_ROOT="$RELEASE_ROOT" SCOPE=operation NAME=portainer-login
~~~

Команда проверяет копии Authentik и Portainer, записывает ServiceSpec и временно приостанавливает пользовательский OAuth Portainer. После истечения выданных кодов она применяет реестр, переименовывает записи, переключает OAuth и открывает вход после контрольной сверки. При прерывании используйте тот же вызов с `--portainer-login-recover`. Команда завершает записанное решение или возвращает сохранённые настройки и имена.

Для нового активного участника `ai-admins` запустите тот же вызов с `--portainer-login-account <имя>`. Его закреплённое имя создаётся один раз. Reconcile сверяет Authentik и защищённый реестр на хосте, затем создаёт запись с административной ролью без локального пароля. Автоматическое создание записей при OAuth-входе в этом режиме выключено. Существующие сессии могут отображать прежнее имя до следующего входа. После публикации запустите проверки `--component portainer` и `--reconcile portainer`. Компонентная проверка подтверждает отображаемое имя, административную роль и видимость двух узлов для `test-admin`, а также ожидаемый отказ `test-user`.

### Атрибуты и персональные настройки

Inventory задаёт инфраструктуру. Общие настройки хранятся у сервисной записи `ai-stand`. Персональные настройки задаются в Authentik для соответствующего пользователя в пределах общих разрешений. Каталог MCP и пользовательские подключения используют `version: 2`. Остальные блоки `ai_stand_<компонент>` используют `version: 1`. Схема и допустимые поля находятся в [валидаторе атрибутов](src/roles/component_authentik/files/attributes.py). Старые поля читаются для переноса. При конфликте миграция останавливается.

| Блок | Основные значения |
|---|---|
| `ai_stand_llama_cpp` | `download` и `inference` задают desired модели и артефакты, размещение и GPU задаёт профиль. |
| `ai_stand_agentgateway` | `providers` и `models` задают общий каталог и точные upstream model IDs. |
| `ai_stand_openwebui` | `default_model` и `model_grants` задают общую модель и права по группам и неизменяемой identity. Для m01 общая модель нового чата — `local/qwen/qwen3.8-27b`. |
| `ai_stand_openclaw` | Общие `agent_catalog`, `default_model`, `memory`, `integrations`; личные `agents`, `models`, `telegram`. Значение `local` выбирает действующую локальную чат-модель в пределах гранта. |
| `ai_stand_mcp` | Общий каталог `instances` на записи `ai-stand` и пользовательский список `connections` со ссылками `instanceId`. |
| `ai_stand_portainer`, `ai_stand_gitea` | API identities и управляемые служебные токены. Токены выпускаются компонентными операциями. |

Поле inventory `ai_stand_authentik.profileAccountAttributes` принимает явно управляемые несекретные настройки. Пустой объект сохраняет текущие атрибуты. При ручном обновлении Authentik сохраните посторонние поля объекта, так как клиент может заменить блок целиком. Пример общего блока для модели по умолчанию:

~~~yaml
ai_stand_openwebui:
  version: 1
  default_model: local/qwen/qwen3.8-27b
~~~

Пример подключения в личных атрибутах:

~~~yaml
ai_stand_mcp:
  version: 1
  connections:
    - id: jira-lab
      name: Личная Jira
      type: jira
      endpoint: https://jira.example.invalid/
      authMode: pat
      credentials: {pat: "<фиктивное значение>"}
~~~

Jira/Confluence поддерживают basic, PAT и OAuth; IMAP — basic/OAuth; WebDAV — basic, bearer, PAT и OAuth refresh; Exchange — basic/NTLM. При отсутствии личного блока соответствующая интеграция не создаётся. Реальные credentials и Telegram tokens не хранятся в Git.

OpenClaw назначает активному владельцу из `ai-users` персональный Gateway по `(issuer, immutable sub)`. Nginx выбирает конкретный Gateway по подтверждённому Authentik UID. Для неподтверждённого пользователя возвращается 403, для неготового Gateway — 503. Состояние Gateways, sandbox, workspace, память и OAuth homes разделены по `<storage.root>/openclaw-data/tenant-<hash>`. У пользовательских Gateways и sandbox отсутствуют host-порты и Docker socket.

`main` — основной агент. Дополнительные Codex, Claude и Kimi работают через ACPX в личном SSH sandbox с native OAuth homes. Для Kimi есть команда `docker exec --interactive --tty --user 10000:20000 <owner-sandbox-container-id> /usr/local/bin/ai-stand-kimi-login`; точный контейнер берётся из защищённого реестра владельцев, а device code вводит сам владелец. Telegram использует личный bot, одну форумную группу и отдельную тему для каждого разрешённого агента. Coder Remote MCP включается через штатный OAuth2/DCR после проверки с тестовым пользователем. Персональные ключи остаются у владельцев; Gitea получает только публичную часть и проверяет существующие OIDC-привязки.



### Примеры блоков Authentik

<details>
<summary>Атрибуты служебной записи</summary>

~~~yaml
# Пример attributes сервисного пользователя ai-stand.
# URL и credentials вымышлены; перед использованием задайте свои значения.
# Размещение экземпляров и лимиты узлов определяет inventory.
ai_stand_llama_cpp:
  version: 1
  download:
    - { model: qwen/qwen3.8-27b, quantization: Q4_K_M, instance: chat-primary }
    - { model: qwen/qwen3.6-27b, quantization: Q4_K_M, instance: chat-secondary }
    - { model: qwen3-embedding-8b, quantization: Q4_K_M, instance: embedding-primary }
    # Для нового артефакта вне закреплённого каталога замените все значения,
    # особенно размер и SHA-256, на проверенные для реального файла Hugging Face:
    # - model: example/new-chat-model
    #   quantization: Q4_K_M
    #   instance: chat-secondary
    #   source:
    #     repo: example-org/example-model-gguf
    #     revision: "0123456789abcdef0123456789abcdef01234567"
    #     file: example-model-Q4_K_M.gguf
    #     size: 123456789
    #     sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  inference:
    - id: local/qwen/qwen3.8-27b
      artifact: qwen/qwen3.8-27b
      instance: chat-primary
      quantization: Q4_K_M
      context: 262144
      parallel: 1
      batch_size: 512
      default: true
    - id: local/qwen/qwen3.6-27b
      artifact: qwen/qwen3.6-27b
      instance: chat-secondary
      quantization: Q4_K_M
      context: 65536
      parallel: 1
      batch_size: 512
    - id: local/qwen3-embedding-8b
      artifact: qwen3-embedding-8b
      instance: embedding-primary
      quantization: Q4_K_M
      context: 32768
      default: true
  reconcile_seconds: 300

ai_stand_agentgateway:
  version: 1
  providers:
    - { id: local, type: installation-local }
    - id: routerai
      type: openai-compatible
      base_url: https://routerai.example.invalid/api/v1
      api_key: "<секрет RouterAI>"
    - id: openrouter
      type: openai-compatible
      base_url: https://openrouter.example.invalid/api/v1
      api_key: "<секрет OpenRouter>"
  models:
    - { id: local/qwen/qwen3.8-27b, provider: local, model: qwen/qwen3.8-27b, default: true }
    - { id: routerai/example-model, provider: routerai, model: example-model }
    - { id: openrouter/example-model, provider: openrouter, model: example-model }

ai_stand_openwebui:
  version: 1
  default_model: local/qwen/qwen3.8-27b
  model_grants:
    groups:
      ai-users:
        read: [local/qwen/qwen3.8-27b]
      ai-admins:
        read: [routerai/example-model]
    users:
      - issuer: "<issuer установки>"
        sub: "<immutable sub пользователя>"
        read: [routerai/example-model]
  reconcile_seconds: 300

ai_stand_openclaw:
  version: 1
  agent_catalog: [main, codex, claude, kimi]
  default_agent: main
  default_model: local/qwen/qwen3.8-27b
  memory:
    enabled: true
    embedding_model: local/qwen3-embedding-8b
  integrations:
    telegram: true
    readonly_mcp: true
    coder_mcp: true
    gitea_ssh: true
  provider_timeout_seconds: 3600
  reconcile_seconds: 60

ai_stand_mcp:
  version: 2
  instances:
    jira-main: { kind: jira, name: "Jira", endpoint: "https://jira.example.invalid/" }
    jira-lab: { kind: jira, name: "Jira Lab", endpoint: "https://jira-lab.example.invalid/" }

# Git keys are owned and reconciled by Coder/OpenClaw; no key attributes are set here.
~~~

</details>

<details>
<summary>Атрибуты пользователя</summary>

~~~yaml
# Пример attributes обычного пользователя. Все значения вымышлены.
ai_stand_openclaw:
  version: 1
  agents: [main, codex, kimi]
  default_agent: main
  # Выбор модели не предоставляет права, не выданные установкой.
  models:
    - local/qwen/qwen3.8-27b
    - routerai/example-model
  telegram:
    user_id: "<числовой Telegram sender ID>"
    bot_token: "<токен личного бота>"
    groups:
      "<Telegram group ID>":
        requireMention: true
        topics:
          main: "<topic ID Main>"
          codex: "<topic ID Codex>"
          kimi: "<topic ID Kimi>"

ai_stand_mcp:
  version: 2
  connections:
    - instanceId: jira-main
      authMode: pat
      credentials: { pat: "<личный токен Jira>" }
    - instanceId: jira-lab
      authMode: pat
      credentials: { pat: "<личный токен Jira Lab>" }

# Git keys are generated and reconciled by Coder/OpenClaw services, not user attributes.
~~~

</details>

## Проверки m01

| Проверка | Что подтверждает |
|---|---|
| `docker-swarm`, `firewall` | Состояние узлов, Docker, хранилища, GPU и защитных правил. |
| `certbot`, `nginx` | Доверенный сертификат, согласованность на узлах размещения, ingress и персональные маршруты. |
| `authentik`, `portainer` | Вход и группы Authentik, роль Portainer и видимость узлов из inventory в `ai-stand-swarm`. |
| `llama-cpp`, `agentgateway` | Нативная готовность, модельное API и оба embedding-маршрута. Проверки Gateway включают OIDC, отказ анонимному клиенту и настроенные MCP routes. |
| `jira-mcp`, `confluence-mcp`, `imap-mcp`, `webdav-mcp`, `exchange-mcp` | Готовность соответствующего backend. При наличии тестового подключения SSO проверяет авторизацию маршрута MCP; внешние операции требуют доступного endpoint и credentials. |
| `openwebui` | Вход обеих ролей, каталог, фактический default нового чата, RAG с синтетическим файлом и удаление созданных тестовых объектов. |
| `gitea`, `coder` | Доступность, ожидаемые роли и OIDC. Проверка reconcile сверяет каталоги ключей. Операции `clone/push` и Git из Coder workspace проверяются отдельно, если есть подходящие тестовые ресурсы. |
| `openclaw` | Ожидаемый запрет для `test-admin`, персональная сессия `test-user` и ответ локальной модели через браузерный Gateway. Созданная проверкой сессия удаляется по её точному ID. |
| `--reconcile <имя>` | Размещение, завершённая сверка и результат. Для каждого MCP проверяются также его состояние и подтверждение Agentgateway. |

`PASS` означает подтверждённое условие, включая ожидаемый отказ в доступе. `SKIP` указывается с причиной, например отсутствие у компонента пользовательского входа или тестового подключения. `FAIL` останавливает приёмку обязательного условия. После первого полного прохода повторите применение профиля и сравните ServiceSpec, задачи, токены, ключи, модели и поколения индексов. Разрешённые внешние пропуски отражайте отдельно от базовой готовности backend.

## Модели, резервные копии и обслуживание

`catalog.lock.json` закрепляет vendor reference, ревизию, тип, размер и SHA-256 веса. `prepare.py --plan` показывает операции до скачивания. Внешний GGUF требует Hugging Face repository, неизменяемый revision, имя файла, размер и SHA-256. Допустимые форматы проверяются по каталогу и фактическому заголовку. Модельный runtime привязывается к node ID, образу, GPU и проверенной нативной готовности. Inventory задаёт допустимое размещение, а desired — Authentik. Структурный deploy сравнивает активные поколения и readiness по `publish_ready.py`.

Задания `prepare` и `stage` ожидают подтверждение текущего поколения от параллельной сверки Authentik. При просроченном или несовпадающем подтверждении операции завершаются без изменения моделей. При совпадающих планах сверка сохраняет действующий runtime. Структурный deploy выполняет нативную проверку в свежем подтверждении готовности, оставляя время до очередной сверки владельца. Если подтверждение просрочено, deploy ждёт его фактического обновления до семи минут, после чего останавливается.

Для обслуживания моделей доступны `reconciles/llama-cpp/model-catalog/maintenance.py status|verify|rag-status`. `rag-status` собирает раздельные снимки счётчиков SQL и локального Chroma без вывода пользовательского содержимого. Для принятия действующего runtime используются `make ansible-apply SCOPE=operation NAME=llama-cpp-seed`, подтверждение узла через `seed_manager_evidence.py`, согласование active/desired и `confirm_adoption.py`. Для публикации исходников reconcile с сохранением runtime применяется `make ansible-apply SCOPE=operation NAME=llama-cpp-release`. Устаревшая команда `maintenance.py apply` останавливается перед изменением runtime.

При изменении `catalog.lock.json` проверьте совместимость развернутого OpenClaw с выпускаемым каталогом до переключения relay llama.cpp. OpenClaw сверяет хеш каталога в подписанном состоянии моделей. После переключения проверьте обновление его сетевых intent и разрешений на модели, затем успешную сверку Agentgateway.

`make ansible-apply SCOPE=operation NAME=llama-cpp-runtime-upgrade` заменяет образы активных runtime по одному. Операция сохраняет GGUF, размещение и параметры, проверяет нативное исполнение и сравнивает embedding-векторы на фиксированных запросах. Клиентский трафик к новой задаче открывается после переаттестации. При ошибке операция восстанавливает предыдущие образы и пересоздаёт подтверждение их готовности. Для восстановления прерванной операции повторите тот же вызов из исходного релиза операции.

Проверки runtime и GPU-наблюдения используют временную службу Swarm с одной репликой и `restart-condition=none`. При обновлении менеджеров m01 режим `ReplicatedJob` создал несколько выполняющихся задач при одном запланированном завершении. Проверка по-прежнему требует ровно одну задачу на заданном узле и удаляет только собственные временные ресурсы.

Staged chat-переход использует временного кандидата и подтверждение владельцев перед promotion. Удаление старого runtime требует подтверждения потребителей. Автоматический переход embeddings отключён. При его отдельной реализации Open WebUI управляет Chroma и остановкой своих писателей, OpenClaw — LanceDB и Gateway, llama.cpp — runtime, Agentgateway — маршрутами и ACL. Обычная приёмка m01 не требует переключать модели или перестраивать индексы.

Перед обслуживанием проверьте доступное место, node/task/image IDs, runtime data mounts и полную ServiceSpec. Храните архивы и контрольные суммы root-only. Для PostgreSQL используйте логический dump и проверку `pg_restore --list`, которые выполняет команда:

~~~sh
sudo python3 tools/backup_postgres.py ai-stand_authentik-postgresql /mnt/storage/_backups
~~~

Поддерживаются также `ai-stand_agentgateway-postgres`, `ai-stand_gitea-postgresql`, `ai-stand_coder-postgresql`. Для файловых данных остановите писателей или возьмите согласованный snapshot. Проверьте чтение архива и SHA-256. Учитывайте фактические mounts OpenClaw и Coder workspace, OAuth homes, SSH, данные SQLite/Chroma/LanceDB, Git-репозитории, Nginx Config, сертификаты, MCP state и защищённые файлы. Дамп или архив сам по себе не проверяет восстановление.

Для обновления OpenClaw с изменением схемы подготовьте холодную копию на остановленном Gateway. При наличии `agents.defaults.heartbeat` штатный `openclaw doctor --fix --non-interactive` переносит настройку в Automations. Затем `openclaw doctor --client-credentials --repair --non-interactive --json` готовит клиентские учётные данные. Сверьте итоговую конфигурацию и проверьте персональный маршрут и генерацию под `test-user`. [Перенос heartbeat](https://docs.openclaw.ai/gateway/heartbeat), [запуск Doctor](https://docs.openclaw.ai/cli/doctor/running)

Для обновления Authentik, Portainer, Open WebUI, Gitea и Coder на m01 используйте `tools/stateful_upgrade.py --installation "$INSTALLATION" --component <имя>`. Запускайте из неизменяемого релиза на узле данных с `DOCKER_HOST=unix:///var/run/docker.sock` и SSH-agent forwarding. Режим `--preflight` сверяет задачи, тома и образы до остановки. Рабочий запуск сохраняет ServiceSpec, останавливает писателей, проверяет холодную копию, вызывает компонентный deploy и выполняет `checks`. При откате сохраняются данные обеих версий. Затем публикация reconcile идёт своим этапом.

Переход Agentgateway на 1.7 сохраняет актуальные маршруты, явно задаёт браузерный режим OIDC и адаптирует проверки заголовков CEL. Перед обновлением сохраните дамп PostgreSQL и приостановите прежнюю сверку до публикации её совместимой версии. Deploy проверяет конфигурацию в целевом образе и восстанавливает предыдущий YAML при ошибке. При возврате с 1.7 на 1.6 после остановки новой задачи сервисный шаг откатывает поддерживаемые записи журнала миграций PostgreSQL перед запуском 1.6.

Миграция плоского storage выполняется через `tools/maintenance/migrate_flat_storage.py` после остановки компонента, сначала `--plan`, затем `--apply --plan-hash <hash>`. Сброс отдельных данных выполняется только по отдельному согласованному действию через `tools/maintenance/clean_runtime_state.py` с реестром владения из релиза, свежим `--plan` и проверенной копией. Этот CLI сохраняет копию и показывает команды подготовки; содержимое копии оператор восстанавливает отдельно. После согласованного полного сброса Portainer нужна штатная настройка локального администратора.


## История приёмки на m01

На 26 ноября 2026 года службы используют `ai-stand-release-2026.11.26-unified6`. В `ai-stand-release-2026.11.26-unified14` опубликованы проверки и deploy. Оба каталога размещены на ai01 и ai02. Для операторского релиза на обоих узлах сверены 358 файлов, синтаксис 273 Python-файлов, план m01 и 29 Compose. SHA-256 дерева исходников — `ea75e0ad849188e58151834dddb3ab127792c7cc21f9b0e8c8ae54c5628de94c`. Итоговый отчёт в рабочем README добавляется после сборки неизменяемого релиза.

| Результат | Этап |
|---|---|
| `PASS` | Целевая структура подтверждена на обоих узлах. 15 компонентов, 14 reconcile и 17 каталогов проверок. Браузерные проверки используют Python Playwright. |
| `PASS` | Swarm, firewall, доверенный TLS, Nginx, оба runtime и сверки llama.cpp по узлам. В Portainer подтверждены административный доступ и оба узла Swarm. |
| `PASS` | В семи веб-приложениях проверены `test-admin` и `test-user` с учётом ожидаемых отказов. В Open WebUI подтверждены модель по умолчанию и RAG для обеих ролей. В Agentgateway работают оба embedding-маршрута. OpenClaw под `test-user` вернул ответ локальной модели `local/qwen/qwen3.8-27b`. |
| `PASS` | Jira, Confluence, IMAP, WebDAV и Exchange работают со своими владельцами. Для пяти backend сохранены ServiceSpec и ID. Подтверждены состояния владельцев, ACK Agentgateway и чтение подтверждённого каталога Open WebUI. Общий `mcp-reconcile` остановлен с нулём реплик, его ServiceSpec сохранена для отката. |
| `PASS` | Полный профиль `unified14` повторно применён с кодом 0. Все 14 reconcile прошли проверку размещения и завершённой сверки. В журнале 208 `PASS`, 0 `FAIL` и 27 `SKIP`. ServiceSpec и активные задачи 52 служб совпали со снимками до запуска. Контрольные суммы 62 защищённых файлов, идентификаторы Swarm Secrets, отпечатки SSH-ключей, активные модели, поколение и каталог Chroma сохранились. |
| `SKIP` | Прикладные сценарии внешних MCP. У тестовых пользователей отсутствуют личные тестовые подключения. |
| `SKIP` | В Gitea отсутствует подходящий тестовый репозиторий. Отдельный Coder workspace тестового пользователя также отсутствует. Ключ `test-user` подтверждён. Для `test-admin` отсутствует key intent, эта запись не входит в `ai-users`. |
| `SKIP` | Пользовательский вход в компоненты без своего браузерного входа. Локальная проверка файла персональных маршрутов Nginx выполняется на владельце карты ai02. Согласованность маршрутов на двух узлах подтверждена отдельно. |

Защищённый журнал итогового deploy хранится на ai01 в `/opt/ai-stand/.tmp/unified14-acceptance.IYnm98oo/deploy.log`. При предварительном прогоне Agentgateway снял маршруты после истечения подтверждения llama.cpp. Следующая сверка восстановила маршруты. Итоговый deploy после исправления прошёл с сохранением задач Agentgateway.

Копии хранятся на соответствующих узлах в `/mnt/storage/_backups/ai-stand-deployment/`. Перед изменениями проверены читаемость архивов, списки PostgreSQL и контрольные суммы.

| Узел | Копии и снимки |
|---|---|
| ai01 | Исходные ServiceSpec и модельное состояние — `unified-profile-pre.LROqo4bc`. Ingress — `unified-ingress-pre.6whbHtL7`. Portainer — `portainer-uuid-k9c8xufi`. PostgreSQL Authentik, Agentgateway и Gitea — `ai-stand_authentik-postgresql.e1d9h93u`, `ai-stand_agentgateway-postgres.3_zjs6r6`, `ai-stand_gitea-postgresql.05b3kx_n`. Open WebUI — `unified-webui-pre.6i90NEeK`. |
| ai01 | Переход MCP — `service-specs-mcp-owner-transition-20261126T041248Z-268de391745b.json` и `service-specs-mcp-owner-transition-20261126T041248Z-268de391745b-registry.json`. Снимок перед повторным применением — `unified-repeat14-ai01.json`. Контрольные суммы защищённых файлов — `unified-credentials-pre.mhyznioW`. |
| ai02 | Ingress — `unified-ingress-pre.FiIelVbo`. Coder — `ai-stand_coder-postgresql.5kapa7bl`. OpenClaw — `unified-openclaw-pre.Es3oj4xq`. Снимок перед повторным применением — `unified-repeat14-ai02.json`. Контрольные суммы защищённых файлов — `unified-credentials-pre.aYuhEvsI`. |

26 ноября 2026 года scoped-релиз `ai-stand-release-2026.11.26-account-identity5` применил Authentik, Open WebUI и Coder. Подтверждены прежние ID `test-admin` и `test-user`, их новые адреса, создание `ai-admin` и `ai-user`, ожидаемые OIDC-роли и сохранность пользовательских привязок. Scoped-релиз `ai-stand-release-2026.11.26-account-openclaw3` подготовил обоим новым пользователям персональные Gateway, sandbox и маршруты Nginx. Повторное scoped-применение сохранило ServiceSpec и задачи OpenClaw, отпечатки ключей и активное поколение моделей. Использованные копии находятся в `/mnt/storage/_backups/ai-stand-deployment/`, включая `account-identity-pre-ulhnz2zt`, `openclaw-account-pre.XLLFATxr` и `openclaw-account-specs-pre.cKdJyvw1`. История более ранних публикаций и копий доступна в предыдущих ревизиях Git.

### Обновление m01 от 27 ноября 2026 года

| Компоненты | Версии релиза |
|---|---|
| Docker Engine и firewalld | 29.10.1 и 2.3.1-3 на ai01 и ai02 |
| Certbot и Nginx | 5.10.0 и 1.30.8 stable |
| Authentik и Portainer | 2026.8.7 и 2.45.4 LTS для Server и Agent |
| llama.cpp и Agentgateway | 1.1.0 и 1.7.0. Для llama.cpp отдельные образы AMD `gfx1151` и `gfx1103`. |
| Open WebUI, Gitea, Coder и OpenClaw | 0.13.5, 28.4.0, 2.38.11 Stable и 2026.11.10 |
| Jira, Confluence, IMAP, WebDAV и Exchange MCP | Собственные сборки из исходников репозитория на .NET 10.0.15 |
| PostgreSQL и Redis | 18.7 во всех четырёх экземплярах PostgreSQL и 8.12.0 для Redis |
| Docker Socket Proxy и Playwright | `lts@sha256:be1ac64f33bd82043beb504822a17ba6b71668ea1ad7cf51a9a01d27bb7ab047` и 1.65.2 |

Релиз рабочих исходников `ai-stand-release-2026.11.27-upgrade16` размещён на ai01 и ai02. SHA-256 дерева модуля на узлах совпадает, `8dbdc3d5518da82122a47bcb38034bb6c037aec80bf0f6062495781b4dd6f4ab`. Итоговая приёмка выполнена из `ai-stand-release-2026.11.27-upgrade18`, SHA-256 `225a95c8757751e1aa135001099225159bbbf68600d2ee01faee22e4d5155640`. Рабочие файлы этих версий совпадают. Проверены 29 Compose.

OpenClaw 2026.11.10 выбирает ClawHub для имени пакета без префикса. Точка входа явно указывает `npm:` для закреплённых версий управляемых плагинов, чтобы штатный установщик подготовил проверяемые npm-проекты. [Установка плагинов OpenClaw](https://docs.openclaw.ai/cli/plugins/install)

После длительной первой установки плагинов Swarm перезапустил две задачи. OpenClaw сохранил блокировки их прежних процессов. На ai02 проверили, что прежние контейнеры и их PID namespaces отсутствуют, сохранили записи блокировок и применили штатный `openclaw gateway recover-lock --confirm <fingerprint> --json` версии 2026.11.10. Отпечаток получен через `openclaw gateway recover-lock --json` при остановленных задачах. Возраст блокировки сам по себе не подтверждает завершение процесса. [Блокировки Gateway](https://docs.openclaw.ai/gateway/gateway-lock)

SSH sandbox использует лимит 256 задач на контейнер через `deploy.resources.limits.pids` в Docker Stack Compose 3.9. Прежний `nproc` учитывал потоки всех процессов с общим UID на узле и блокировал команды SSH при росте числа потоков Gateway. Проверка `openclaw-reconcile` сверяет действующий лимит и выполняет `/bin/true` через закреплённую SSH-связь Gateway и sandbox для `test-user`. Проверка ответа OpenClaw ожидает до пяти минут, поскольку нативная chat-модель обслуживает один запрос за раз. [Лимиты Docker Swarm](https://docs.docker.com/reference/cli/docker/service/update/)

<details>
<summary>Docker image ID подготовленного релиза</summary>

| Образ | Docker image ID |
|---|---|
| `AI_STAND_BASE_IMAGE` | `sha256:3de4aa28122846617b6314499cdd4caaf54fff177e0febb65f70e40955ab485b` |
| `AI_STAND_DIAGNOSTIC_IMAGE` | `sha256:935ff1e92b92537b2afcf572115f465db252255760ffeb96accaf6714a4b413b` |
| Playwright | `sha256:09c82fe79691e5ad8e53d2a4c1d6a423e4f55d049cf33036c6929d41b079d356` |
| Certbot | `sha256:c5698da859429ccee0fcc299a8000368198222d1f9e789ab6e388b491e8ce06d` |
| Базовый Nginx | `sha256:c4864fed2a3a99b684c71b6a141e2e7a74cd76770c482db406a978295b7eea56` |
| Nginx | `sha256:b03c8b50bf4072630221326d7fdbe5c6f0dea69942d376236282bd823474cc4d` |
| Authentik | `sha256:0caba8f67cb3633de0c8475d4299e7728c0a8e171446e78da633bfc5299d1b06` |
| Конфигуратор Authentik | `sha256:27f2f5e642a1008f4c716a5a00f1f2a71b7f2c16f6181989a6ec4707858ff26b` |
| Portainer Server | `sha256:18616fff2998f8ca0e8ebe7f028658ae1682859cf43f212f81a849c1093ad639` |
| Portainer Agent | `sha256:481254e877ca278b8d6e4ffd37e352ee221fbf712dfb4635edf93c6378ae8c35` |
| llama.cpp `gfx1151` | `sha256:d9333bf7479b8da26ed748ac13bef046e7f5b49717d1b894163f30875007a613` |
| llama.cpp `gfx1103` | `sha256:ed643f97c476ccae18cb6e9f8be312b046aef62e3fc8ceeb4b49d8ff0a25f1f3` |
| Квантование llama.cpp | `sha256:5d6d1865057d0f0de66d2648589fec3f1d19e330ca7f7e9bb19c0ab965ea6a1e` |
| Agentgateway | `sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b` |
| Authorizer | `sha256:b268ecf1250aa25b955fbf4e2d5617a9da8f03c293032d686b1b322d7215cac0` |
| Jira MCP | `sha256:574d0311b95a3f1f4df12fb3b2154b5746cc053bfb29dc1873f85b5e706562ad` |
| Confluence MCP | `sha256:df700c11927c8c959f4a7061e85b46df719ccbbaa44f617afccd34fc0311577b` |
| IMAP MCP | `sha256:4e37c5f9dcfac921169bdb5c3d023b0756f09a1b02f3a3ab5f07ae6f2f850cea` |
| WebDAV MCP | `sha256:c2e7f7ed6d60dead51ea4a884ed8227b57142dd9717b3019c30cc2cfd7a0d120` |
| Exchange MCP | `sha256:1fcf86163fe4850d58ff22c03e71d88791cb2b580d0ec4c13de2bff8aecfc0e6` |
| Open WebUI | `sha256:e0dc5a8bf5c71cadf339d1e7b9408b357da75fb2854f82cad57a1609fadf2a22` |
| Gitea | `sha256:15ab7fadb44981a2b781f40c712cad07066197f395100ea1c6326e14e5bb073a` |
| Coder | `sha256:0c8d537fe0b86a3cce31e0316670dd074a28efa4aa4d0895c85486ac7fd2e0bd` |
| OpenClaw Gateway | `sha256:b0fd3bc3eae9b1747c6b7debc04713d3f6afdf58ce1ec5f53428844569e09791` |
| OpenClaw SSH sandbox | `sha256:fb436f203424cda22c01e9fe31c3cfb5f3e4e211d8e166640814e6dbc3b400bc` |
| OpenClaw Docker sandbox | `sha256:76e60dcf6252182ea39fe568dc5148eb33059cc4b9312cfbe705a1084447865c` |
| OpenClaw embedding verifier | `sha256:16dd754fc13ab447db73593abc2322c762dffae4cb8a2839a8621684bfdf09e9` |
| Docker Socket Proxy | `sha256:be1ac64f33bd82043beb504822a17ba6b71668ea1ad7cf51a9a01d27bb7ab047` |
| PostgreSQL | `sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71` |
| Redis | `sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483` |
| `agentgateway-reconcile` | `sha256:e6419d2873c2d0188727c3facdf465d93a488ebc7c7b7fa79c5e0ae95d1ce646` |
| `certbot-reconcile` | `sha256:d6e0b7da415b803757b9910e07b03562284dab8e1f437732cfcd873a34b4f930` |
| `coder-reconcile` | `sha256:0f96567758fca50b3074ea5396bfb9f29e3427b3885e78ae6a1fea64215665c7` |
| `confluence-mcp-reconcile` | `sha256:e6419d2873c2d0188727c3facdf465d93a488ebc7c7b7fa79c5e0ae95d1ce646` |
| `exchange-mcp-reconcile` | `sha256:e6419d2873c2d0188727c3facdf465d93a488ebc7c7b7fa79c5e0ae95d1ce646` |
| `gitea-reconcile` | `sha256:4fcb74998dda2a6e0cae6b7f0f9ddc359d5381fd535d6c8b6304b2068e230e7a` |
| `imap-mcp-reconcile` | `sha256:e6419d2873c2d0188727c3facdf465d93a488ebc7c7b7fa79c5e0ae95d1ce646` |
| `jira-mcp-reconcile` | `sha256:e6419d2873c2d0188727c3facdf465d93a488ebc7c7b7fa79c5e0ae95d1ce646` |
| `llama-cpp-reconcile` | `sha256:a74901b09e817078caee7a02cc6b2bfa891679b0421f50663f435654f39cc56d` |
| `nginx-reconcile` | `sha256:babb40cfff3f952a217064f40dc558034428eb74889be83865b76a74e337bd40` |
| `openclaw-reconcile` | `sha256:509d05bfb38b9a8545bb0627d45c17d860a64279754cd8ab4d0abf41c35781d1` |
| `openwebui-reconcile` | `sha256:330c192489033cbd9e07c862f62b2b26c845d4807c06161bb6ca6fd26e193c2e` |
| `portainer-reconcile` | `sha256:5e906ee6ade0a15392fb1cebf6cc5b6b60840452efc1428cba172d07057118b1` |
| `webdav-mcp-reconcile` | `sha256:e6419d2873c2d0188727c3facdf465d93a488ebc7c7b7fa79c5e0ae95d1ce646` |

</details>

Копии обновления находятся на соответствующих узлах в `/mnt/storage/_backups/ai-stand-deployment/`. Проверены читаемость архивов и списки восстановления четырёх PostgreSQL.

| Узел | Копии и снимки |
|---|---|
| ai01 | Общий снимок и старые образы — `version-upgrade-pre-ai01.piNkgVe3`. Docker и Raft — `docker-apt-pre-ai01.Vfri2492`. TLS и ingress — `tls-nginx-upgrade-pre-ai01.hgTKWMOB`. |
| ai01 | Данные приложений — `stateful-authentik-c0z1rsuu`, `stateful-portainer-fe4r1nyr`, `stateful-agentgateway-ybtlmeko`, `stateful-openwebui-nwdaewns`, `stateful-gitea-gqt2z2_f`. OAuth Portainer — `portainer-uuid-zod3tjqu`. Маршруты Agentgateway — `agentgateway-1.7-config-40nigjdm`. Модельные runtime — `llama-runtime-upgrade.p7opco72`. ServiceSpec перед восстановлением chat-runtime — `llama-chat-runtime-restart-58nbuu3x`. |
| ai02 | Общий снимок и старые образы — `version-upgrade-pre-ai02.c3VR5OP7`. Docker и Raft — `docker-apt-pre-ai02.r2521EUZ`. TLS и ingress — `tls-nginx-upgrade-pre-ai02.aKKjZTZR`. Coder — `stateful-coder-c3zn9zm8`. |
| ai02 | OpenClaw — `version-upgrade-openclaw-m2xszh1b`. Холодная копия перед миграцией учётных данных и heartbeat — `openclaw-client-migration-tq5d_gvq`, после неё — `openclaw-post-doctor-npm-fmtm00x2`. Блокировки и ServiceSpec двух задач — `openclaw-startup-lock-recovery-xdqh1aqw`. ServiceSpec пяти SSH sandbox — `openclaw-sandbox-pids-pre.Jdvklohi`. |

Полный набор проверок компонентов на m01 дал **115 PASS, 0 FAIL, 23 SKIP**. Отдельный прогон всех 14 reconcile дал **95 PASS, 0 FAIL, 4 SKIP**. Входы выполнялись под `test-admin` и `test-user`. Подтверждены оба узла Swarm в Portainer, оба embedding-маршрута Agentgateway, модель по умолчанию и RAG в Open WebUI, SSH sandbox и ответ локальной модели в OpenClaw. Повтор `--scope portainer-login` из рабочего каталога релиза вернул `unchanged`.

Повторный полный deploy завершился с **210 PASS, 0 FAIL, 27 SKIP**. Снимки `before.json` и `after.json` совпали по 50 ServiceSpec, 52 задачам, 70 ссылкам на Swarm Secrets и привязкам образов моделей. Все 68 исходных Swarm Secrets сохранили ID. Контрольные суммы 52 защищённых файлов на ai01 и 15 на ai02 совпали с исходными. После восстановления chat-runtime сохранены его образ, GGUF и активное поколение `e36b949a062d613d16b009b61698e9b874a91158330f3644d713e4d91680a2ac`.

Все 145 исходных файлов RAG остались на месте. Проверки на синтетических документах добавили технические файлы хранилища. Состав коллекций, размерности, идентификаторы embedding-записей и счётчики RAG совпали с исходным снимком.

| Пропуск | Причина |
|---|---|
| Входы в Docker Swarm, firewall, Nginx, Certbot и llama.cpp | У этапов нет собственного пользовательского входа. |
| Проверка владельца персональной карты Nginx на ai01 | Manifest владельцев находится на ai02. Действующие правила маршрутизации и состояние ingress проверены на двух узлах. |
| Личные операции Jira, Confluence, IMAP, WebDAV и Exchange MCP | У `test-admin` и `test-user` отсутствуют личные подключения. Готовность backend и подтверждения Agentgateway проверены. Для IMAP и WebDAV также отсутствуют настроенные личные маршруты Agentgateway. |
| Каталоги ключей Gitea и Coder для `test-admin` | У записи нет key intent в Gitea, и она не входит в `ai-users` для Coder. Ключ `test-user` проверен. |
| Git `clone/push` и Git из Coder workspace | Для сценария не было подходящего существующего тестового репозитория и тестового workspace. Эти ручные сценарии не входят в счётчики выше. |

Журналы приёмки на ai01 хранятся в `/mnt/storage/_backups/ai-stand-deployment/version-upgrade-acceptance-aVJ1EGTU`. `checks-all-verified.log`, `checks-reconcile.log` и `profile-repeat.log` содержат результаты выше. `images-ai01.txt` и `images-ai02.txt` содержат итоговые Docker image ID. В первом прогоне `checks-all.log` проверка Nginx дала расхождение при сравнении файлов с обновляемой отметкой срока аренды. Итоговая проверка валидирует срок аренды локально и сопоставляет действующие правила маршрутизации на двух узлах.

## Значки Authentik

Значки обслуживаются из локального каталога `src/roles/component_authentik/files/docker/icons`. Хеши относятся к полученным оригиналам. `openclaw.png` — обработанная копия Molty на прозрачном холсте 512×512.

| Файл | SHA-256 оригинала и источник |
|---|---|
| `agentgateway.svg` | `f10b16d30516f12bd4538dd70c9c4d95b54cbd57546774e7e394a9bfbd704aec` · [Agentgateway](https://github.com/agentgateway/agentgateway) |
| `openclaw.png` | `6f9ab876d21dfc80b4a8e683bee32edcaa96691f5eafce9cbbe679bc17a73830` · [OpenClaw](https://raw.githubusercontent.com/openclaw/openclaw/2a6251bafbbdcf79f67453c6b52d31b9093aaeff/docs/assets/openclaw-hero-dark.png) |
| `coder.svg` | `73c8ae0b9ffb112b30d5bdabe96c8f47de1cfe7e7e26034c5d425cf8a6c4c654` · [Coder](https://raw.githubusercontent.com/coder/coder/d1b0722034b782a449774878d3cccd24a967ea34/site/static/icon/coder.svg) |
| `gitea.svg` | `ab8b24d9c8863b8961221e3a64e349d7bc8d7a1f2d10ea5b96049ad1740efdba` · [Gitea](https://raw.githubusercontent.com/go-gitea/gitea/main/public/assets/img/logo.svg) |
