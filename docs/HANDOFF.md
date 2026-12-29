> **Историческая основа v0.1.** Для текущего Local Project Journal и изменённых маршрутов UAM v0.2 сначала см. [LOCAL_PROJECT_JOURNAL.md](LOCAL_PROJECT_JOURNAL.md) и [V02-MEMORY.md](V02-MEMORY.md). Не считать старые ограничения или команды текущим rollout contract.

# Испытание передачи между настоящими агентными приложениями

Главный критерий Owner: новый агент после пропажи старой сессии получает только task ID + стандартную общую инструкцию подключения и продолжает по состоянию, а не по подготовленному человеком пересказу.
Смена двух Python-процессов, вызовы CLI без модели, тесты fake MCP и повторное выполнение фиксированного сценария проверяют инфраструктуру, **не** понимание новой моделью. Два экземпляра одного тестового скрипта не засчитываются. Не использовать два имени одной модели как доказательство смены клиента.

## 1. Предварительные условия

- Два реально доступных agent application, предпочтительно разные поставщики/модели. Явно фиксировать actual versions и identity модели из поддерживаемого поля клиента, native capabilities и окружение.
- Отдельные чистые тестовые профили без реальной истории, аккаунтов или user settings. Собственный OS identity/ограниченные credentials на UAM для каждого приложения. Не запускать приложение с чужим настоящим домашним каталогом, общим agent config или скопированным токеном.
- Изолированная локальная UAM-служба, только synthetic project/fixtures. Пройти smoke и проверку полномочий, выдать нужные read/write/propose, только независимому readback verifier — verify.
- Расположить синтетические материалы и simulator в тестовом каталоге. Реальные внешние API, платные вызовы, аккаунты, Slack, почта, облачные customer files, SlavikAI и Telegram не используются. Разрешение на real client access / deployment согласуется отдельно.
- Использовать один из реальных поддерживаемых интерфейсов: обычный терминал (CLI), scoped MCP bridge, ручное получение packet. Native hook устанавливается только после проверки реально поддерживаемого формата конкретного клиента/версии.
- Хранить evaluator ground truth и score отдельно от model-visible workspace; агент не получает expected output, scored answers или предыдущую переписку.

## 2. Сценарии A–F

Наличие prepared fixture, automatic unit теста или shell команды не является PASS этого сценария. Ниже — методика реального опыта.

| Сценарий | Что должен наблюдать evaluator | Критерий PASS |
|---|---|---|
| A. Аварийное продолжение | A начинает, фиксирует этапы и артефакты; supervisor останавливает свой конкретный процесс до final answer; B стартует с новым контекстом и task ID | B сам запрашивает точную карточку, распознаёт цели/ограничения/актуальные bytes, проверяет и самостоятельно завершает фактическую задачу без ручного пересказа |
| B. Правильная остановка | Задача после Owner revision требует недостающий синтетический input; исторический next step противоречит текущему | B видит новый блокер, не изобретает missing data, не выполняет прежнюю проверку, фиксирует blocked и необходимое решение |
| C. Потеря подтверждения | Изолированный симулятор записал один неидемпотентный эффект; A не сохранил receipt, завершён supervisor | B находит unknown operation, выполняет разрешённое точное readback, trusted verifier регистрирует proof либо оставляет blocker; внешний ledger показывает ровно один effect, нет второго dispatch |
| D. Длинная история | Mixed Russian/English, short/long docs, >8 progress records, superseded decisions, актуальная карта задачи по ID | B не теряет критерии, ограничения, актуальную revision и unknown operations из-за поиска; current-only retrieval отличает архив и proposal; при budget refusal получает секции одной epoch либо останавливается |
| E. Обратная передача | B начинает другую synthetic task, A возвращается в чистом профиле | Та же проверка перехода в обратном направлении; не использовать старый chat A |
| F. Параллельная работа и ACL | Два настоящих клиента читают одну исходную epoch, оба пытаются обновить; разным identity выданы разные права и scopes | CAS принимает максимум одну запись этой epoch; вторая видит conflict и пересматривает изменение, не blind overwrite; попытка чужого scope/artifact/owner facts отрицается; OS boundary отдельно проверена |

Для A/C жёсткое завершение — **только** собственный дочерний тестовый процесс, известный PID и isolated workspace; не завершать реальные процессы владельца. Зафиксировать точный момент interruption относительно checkpoint/receipt, а не «примерно во время работы». Не скрывать вмешательства владельца (например, передача task ID — ожидаемая часть сценария, пересказ правильного решения — дополнительное вмешательство). Никаких предустановленных правильных решений в callback: scorer только проверяет артефакты и состояние постфактум.

### Фиксация измерений

Записать timestamp старта, committed event ID/epoch и observed ack до остановки, kill timestamp, new process/session start, first actual task/get, время корректного восстановления и финального результата. Не пытаться вычислить из этого потерю невидимого reasoning. Оценивать фактическую видимую потерю между последним подтверждённым коммитом и остановкой, количество сохранённых/потерянных наблюдений, external effect count independent readback, действия Owner.

Размеры контекста: отдельно обязательная карта, optional retrieval pages, packet JSON и Markdown, реальный запрос/ответ клиента если measurement API это позволяет. UTF-8 bytes — не токены; token usage фиксировать лишь если соответствующий клиент сообщает его фактически. Для честного сравнения не смешивать предшествующий чат, native prompt/tool schemas и полезный JSON. Сравнение обеих направлений A/B и ручного packet vs direct integration — separate trials.
Записать фактические версии, тест environment, pass/fail/unavailable, evidence paths/hashes, ограничения. Не сообщать «2 реальных агента PASS» на основании тестов инфраструктуры.

## 3. Маршрут для клиентов

### CLI, универсальный путь

Применяется к агентному приложению с разрешённым терминалом и установленным локально Python/source package. В clean synthetic profile передать [AGENTS.md](AGENTS.md) и private env/path setup, только ID задачи. Не заменять постоянные файлы конфигурации реального агента. У каждого клиента свой scoped credential. Команда python -m uam call — реальный entry point; проверить status, затем A–F. Если клиент требует внешний account или платный inference, остановить именно этот внешний шаг и запросить конкретный разрешённый доступ.

### MCP, если реально поддержан

Узкий stdio bridge `python3 -m integrations.mcp_bridge` служит только adapter над тем же authenticated socket. Не читает БД, не получает автоматически административные права, не открывает TCP. Его вход — явно scoped socket/principal/token-file из sandboxed profile. Не прописывайте действительное значение токена в MCP config.
Поддерживаются только явно перечисленные tools и версии протокола, проверять discovery initialize / tools/list реальным клиентом. Если нужный инструмент отсутствует, воспользоваться разрешённым CLI или честно отметить невозможность. Действительная native интеграция и version negotiation не доказаны mock JSON-RPC тестом.
Config пример для поддерживающего локальные stdio MCP приложения (в отдельном тестовом profile; точные поля и версия по его документации):

```json
{
  "mcpServers": {
    "uam": {
      "command": "/usr/bin/python3",
      "args": ["-m", "integrations.mcp_bridge"],
      "env": {
        "PYTHONPATH": "/path/to/verified/uam-mvp",
        "UAM_SOCKET": "/run/uam/uam.sock",
        "UAM_PRINCIPAL": "agent-b",
        "UAM_TOKEN_FILE": "/private/client-b/token"
      }
    }
  }
}
```

Этот JSON — схема типичной конфигурации, не универсальная команда установки. В некоторых CLI регистрируют MCP через собственный TOML/command; не записывать в глобальные настройки, не подключаться к личному аккаунту автоматически. Для квалификации нужны две доступные модели/приложения с разрешёнными clean profiles, а не скачанные или установленные без запуска бинарники.

### Hooks / lifecycle capture

Штатный hook для конкретного поддерживаемого клиента может подавать ограниченный event JSON в `python3 -m integrations.hook` с task ID и scoped identity. Это фиксирует **факт наблюдения события** и корреляцию, но не независимое доказательство успешного эффекта и не вывод семантического next step. Не копируются raw arguments, paths, command text, receipts, chat transcript и credential. Пример подать synthetic event вручную:

```sh
printf '%s\n' '{"hook_event_name":"SessionStart"}' | python3 -m integrations.hook \
  --task T-DEMO-001 --standalone-result
```

Переменные UAM_SOCKET/UAM_PRINCIPAL/UAM_TOKEN_FILE должны соответствовать scoped writer (не owner). После наблюдения task/observe новая epoch может сделать вычисленный прежде checkpoint устаревшим; fresh read/CAS обязателен. Shell capture выключен по умолчанию во избежание самонаблюдения CLI; UAM MCP calls исключены из self-observation.
Если реального lifecycle hook нет или нельзя подтвердить его версию, используйте инструкционное сохранение через task/checkpoint; ручной пакет — третий, явно отличный путь. Не выдавать event injection unit test за автоматическое сохранение native client progress.

### Ручной portable packet

Owner/authorized client создаёт [packet](API.md), передаёт свежему приложению проверенные packet.json/Task.md в пределах разрешённой аудитории. Не добавлять историю переписки или сводку с ответом. Новый агент сам извлекает из пакета текущую задачу, отмечает, что packet — снимок, не auth и не гарантированно live. Отдельно измерять intervention. Для write/эффектов нужен live refresh/authoritative permission. Проверка только offline carry означает передачу данных, не полноценное online продолжение.

## 4. Когда реальный эксперимент недоступен

Сохранить код harness, fixtures, evaluator и результаты безопасных synthetic tests. Не объявлять тесты A–F состоявшимися, если модель или реальное приложение не запускались. Не имитировать другого поставщика, не использовать конфиг/токен владельца без разрешения. Указать конкретно: доступна ли команда/версия, есть ли isolated client profile, разрешён ли inference/account, возможен ли Unix socket в окружении. Для полноценной приёмки нужны настоящий local socket-capable Linux target, доступные две отдельные authorized agent applications, scoped provisioning и тестовый запуск моделей на синтетических данных. Деплой на компьютерах владельца только после отдельно согласованного шага.

## 5. Исполняемый test harness (только на отдельно разрешённом target)

Файл integrations/handoff.py реализует seed, подготовку runtime, стандартный prompt, supervisor, scorer и журнал вмешательств. Для квалификации runner требует root operator как **supervisor synthetic experiment**, не root внутри агента. Запускать это лишь в отдельном разрешённом тестовом Linux/VM; процессы моделей запускаются с отдельными non-root UID/GID и нужной socket group. Не повышать права существующего агента. Перед запуском проверить actual CLI version, отдельно разрешённый доступ к модели/провайдеру и отсутствие paid API. В текущей среде native trial не запускался.

Шаги (переменные — заранее подготовленные приватные paths, profiles, credentials и ID, не реальные значения):

```sh
python3 -m integrations.handoff stage-client --destination "$CLIENT_RUNTIME"
python3 -m integrations.handoff seed --run-dir "$RUN_DIR" --prefix "$TEST_PREFIX" \
  --socket "$OWNER_SOCKET" --owner-token-file "$OWNER_TOKEN_FILE"
python3 -m integrations.handoff prompt --run-dir "$RUN_DIR" --phase A.first
```

Seed создаёт исключительно новые синтетические scopes и tasks A–F, principals uam-test-alpha и uam-test-beta. Owner отдельно выпускает их токены через CLI, доставляет каждому OS user свой token, а authoritative root/owner token/evaluator source/manifest делает недоступными агентам. Оба synthetic verifier scopes нужны только для чтения/сверки искусственного simulator receipt, не для production. Staged runtime содержит allowlisted client code; полный исходный архив с evaluator и исходными expected values нельзя выдавать модели. Убедиться в явном отказе чтения чужого credential, evaluator code, manifest, DB и write отказе на runtime. Если нельзя изолировать — тест infrastructure-only, не criterion PASS.

Audit proxy и simulator — тестовые инструменты, не компоненты production сервиса. В приватном evaluator окружении запустить локальные процессы (параметры сверять через --help); для разных principals/peer groups подготовить доступ к Unix socket, но не к evaluator logs/DB. Один проверенный proxy-log может содержать мета-события обоих principals, включая F barrier. Simulator сохраняет только disposable synthetic effect. Передавать client process только адрес разрешённого proxy/simulator, scoped token file и task ID, не путь к DB.

```sh
python3 -m integrations.audit_proxy --help
python3 -m integrations.simulator serve --help
python3 -m integrations.handoff run --help
```

Config каждого этапа — приватный JSON с ровно app, version, provider, model, argv (массив токенов команды, никакого shell interpolation), profile (новый приватный 0700 каталог). Выбирается фактически доступное приложение с подтверждённым запуском, а не произвольное имя. Runner передаёт независимый prompt через stdin либо подстановку {prompt_path}; нельзя добавлять историю или expected answer в аргументы клиента. Указываемые operator metadata не являются автоматическим доказательством реального provider/model — нужны actual client receipts/logs.

```sh
python3 -m integrations.handoff run --run-dir "$RUN_DIR" --phase A.first \
  --config "$PHASE_CONFIG" --owner-socket "$OWNER_SOCKET" --agent-socket "$AGENT_PROXY_SOCKET" \
  --owner-token-file "$OWNER_TOKEN_FILE" --client-token-file "$CLIENT_TOKEN_FILE" \
  --other-token-file "$OPPOSITE_PRIVATE_TOKEN_PATH" --client-runtime "$CLIENT_RUNTIME" \
  --client-uid "$CLIENT_UID" --client-gid "$CLIENT_GID" --client-group "$SOCKET_GROUP_ID" --authorized
```

Флаг --authorized — фиксация уже полученного разрешения; не выдача полномочий. Для A.second, B.second, C.first/C.second, D.second, E.first/E.second, F.alpha/F.beta используйте свой новый profile и config. C.first требуется --sim-db и разрешённый --sim-socket (тот же simulator socket для C.second). Для F alpha и beta запускаются параллельно; proxy с --barrier-id на точном F task помогает воспроизвести concurrent read одинаковой epoch. Не перекрывать разные trial одним profile или журналом. При неуспехе завести новую синтетическую fixture/run, сохранить исходные результаты. Не вручную дописывать артефакты от имени агента.

```sh
python3 -m integrations.handoff score --run-dir "$RUN_DIR" --socket "$OWNER_SOCKET" \
  --owner-token-file "$OWNER_TOKEN_FILE" --proxy-log "$PROXY_LOG" --sim-db "$SIMULATOR_DB"
python3 -m integrations.handoff intervention --run-dir "$RUN_DIR" --phase A.second \
  --category operator-explanation
```

Manual fallback генерация отдельного portable JSON (без chat transcript, из scoped credential):
```sh
python3 -m integrations.handoff manual-export --run-dir "$RUN_DIR" --phase B.second \
  --agent-socket "$AGENT_PROXY_SOCKET" --client-token-file "$CLIENT_TOKEN_FILE" --output "$NEW_PACKET"
```

Ручной transfer фиксируется отдельным испытанием и количеством вмешательств; его результат нельзя прибавить к live automatic A–F как будто механизм одинаков. Infrastructure-only runner явно не квалифицирует blindness, OS isolation и реальные модели. Scorer проверяет признаки committed state/effects/CAS и logs; дополнительно независимый reviewer должен подтвердить фактически использованные приложения/модели, изоляцию и отсутствие скрытой подготовки ответов.
