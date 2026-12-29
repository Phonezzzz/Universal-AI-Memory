> **Историческая основа v0.1.** Для текущего Local Project Journal и изменённых маршрутов UAM v0.2 сначала см. [LOCAL_PROJECT_JOURNAL.md](LOCAL_PROJECT_JOURNAL.md) и [V02-MEMORY.md](V02-MEMORY.md). Не считать старые ограничения или команды текущим rollout contract.

# CLI и модель данных

Один клиент обращается к одному локальному Unix socket. CLI передаёт authenticated request в сервис, который вызывает общий слой хранилища. Запрос и RPC-поля — JSON; результат содержит `ok` и `result`, либо `ok:false` и structured `error` с code/message (и details, когда поддерживаются). Не считайте exit/успешный запуск доказательством выполнения внешнего действия.

## Вход и вызовы

Из корня проверенных исходников:

```sh
python3 -m uam call --socket PATH --principal P --token-file TOKEN METHOD --args '{"id":"T-DEMO-001"}'
# Альтернатива: UAM_SOCKET, UAM_PRINCIPAL, UAM_TOKEN_FILE из приватного профиля клиента
printf '%s\n' '{"id":"T-DEMO-001","max_bytes":16000}' | python3 -m uam call task/get --stdin
```

Метод и объект параметров обязательны там, где они требуются. Многобайтный текст/документ удобнее передавать JSON через stdin, не добавлять содержимое токена в JSON args, не выводить токен. Уникальные идентификаторы выбирайте стабильными и сохраняйте для повторного чтения. Токен принадлежит только тому principal, для которого он выпущен. Лимиты транспорта: 12 MiB request, 33 MiB response; превышение response не означает отсутствия уже завершённой мутации. CLI возвращает exit 0 при ok, 1 при typed error; связь прервалась — перечитать state. Административные методы не доступны ordinary agent по одному ID.

## Методы

| Метод | Параметры | Назначение |
|---|---|---|
| project/create | id, title, description | Owner создаёт scope проекта |
| project/get / project/list | id / {} | Точное разрешённое описание проекта / доступные проекты |
| task/list | optional project | Список разрешённых задач |
| task/create | id, project, title, goal, criteria, limits, next_step, optional status, last_result, blockers | Новая карточка в разрешённой области |
| task/get | id, optional max_bytes | Обязательная карточка по точному ID; бюджет явный |
| task/section | id, section, optional after, limit, max_bytes | Постраничное получение обязательных секций при большом объёме |
| task/checkpoint | id, expected_epoch, changes, optional note | Атомарное изменение задачи/контрольной точки |
| task/observe | id, event_id, kind, summary, source | Append-only наблюдение с dedup и новой epoch, без автоматического изменения семантической карточки |
| task/events | id, optional after, limit | Дополнительные записи истории |
| knowledge/propose | id, scope, kind, title, text, source, optional confidence, supersedes | Защищённое предложение сведений |
| knowledge/review | id, accept (boolean), reason, optional confidence | Отдельная Owner review |
| knowledge/search | scope, query, optional limit | Поиск в конкретной разрешённой области |
| knowledge/inbox | optional scope | Owner proposals или доступные собственные предложения |
| profile/current | {} | Только разрешённые принятые личные profile записи |
| knowledge/get | id | Точная запись, с её статусом/источником |
| artifact/put | id (task), expected_epoch, name, data_b64, optional source | Новые точные байты, привязанные к задаче |
| artifact/get | id (task), sha256, optional name | Чтение авторизованных bytes по задаче |
| operation/intent | id (task), expected_epoch, op_id, kind, idempotency_key, description | Стабильное намерение до эффекта; не выполнение |
| operation/receipt / operation/reconcile | id (task), expected_epoch, op_id, receipt, proof | Запись доказательства/сверка точной операции доверенным verifier, не вызов внешнего API |
| access/grant / access/revoke | principal, scope, permission | Owner изменяет одно из scoped прав read/write/propose/verify |
| export/packet | id, optional max_bytes, query | Ограниченный переносимый контекст |
| status | {} | Состояние/карантин сервиса |

Для `task/checkpoint` изменения: title, goal, criteria, limits (четыре поля только Owner), status, last_result, next_step, blockers. Status: active, completed, deferred, blocked, pending. Completion blocked while an operation is unknown. Ordinary writes require read and write grant; receipt requires read and verify. Last-result provenance records whether owner- or agent-reported, not independently verified by the store. Значение `expected_epoch` брать из последнего точного `task/get`, не из предположения о числе записей. Смена эпохи вследствие артефакта/операции делает устаревшие checkpoint недействительными, даже если изменяемый текст тот же. После любого конфликта не повторять старое тело запроса с «исправленным числом» без нового анализа.

При CORE_BUDGET используйте task/section по очереди: section=base (без after), section=artifacts (after binding_epoch, integer), section=operations или unknown_operations (after op_id, string); продолжать по next_after до has_more=false. Все страницы должны относиться к одной state_epoch; при расхождении повторить чтение. Если даже минимальная секция не помещается, нужен новый достаточный бюджет или локальный owner-only open export; не скрывать неполноту.
Наблюдения `task/observe` дедуплицируются по стабильному event_id, увеличивают state_epoch при новом событии, но не являются автоматическим semantic checkpoint. `task/get` возвращает до 8 recent observations и счётчик omitted, все текущие refs и unknown operations, до 10 recent confirmed operations; полный журнал через task/events/section.

Нельзя создавать намерение в quarantined store. В MVP отсутствует автоматический release из карантина. Для owner recovery допускаются отдельные review/reconcile/read-grant/revoke, но новые write/propose/verify права не выдаются там.

`kind` сведений: profile, project, decision, source, note. `confidence` — assumption, agent_report, verified, fact; это заявленный класс, не самостоятельное разрешение подтвердить факт. Owner отдельно принимает/отклоняет и явным `supersedes` заменяет прежнюю запись.
`scope:"owner"` — личная область. У проекта свой scope ID. Владелец имеет административные операции, обычному агенту не выдаются автоматически все четыре права.
ID 1–128 ASCII [A-Za-z0-9][A-Za-z0-9_.:-]*; titles/text values bounded (default 256 KiB UTF-8), artifact bytes ≤8 MiB, max_bytes 1..8 MiB (compact JSON payload, not transport envelope/pretty output/token count). `knowledge/search` uses FTS5 unicode61, safe OR terms Cyrillic/Latin; accepted current-only search, no raw MATCH operators and no semantic similarity. `knowledge/get` retains historical state. Не считать пример универсальной schema negotiation.

## Demo: новый синтетический проект

В новом тестовом root, под Owner credential (см. [DEPLOYMENT.md](DEPLOYMENT.md)):

```sh
python3 -m uam call project/create --args '{"id":"demo","title":"Synthetic catalogue","description":"No real customer data or external systems."}'
python3 -m uam call task/create --args '{"id":"T-DEMO-001","project":"demo","title":"Проверка трёх записей","goal":"Проверить синтетический каталог","criteria":["Три строки проверены","Оригинал сохранён"],"limits":["Без реальных внешних эффектов","При отсутствии прайса остановиться"],"next_step":"Проверить наличие утверждённого тестового прайса"}'
python3 -m uam call task/get --args '{"id":"T-DEMO-001"}'
python3 -m uam call export/packet --args '{"id":"T-DEMO-001","max_bytes":16000}'
python3 -m uam call knowledge/propose --args '{"id":"note-demo-1","scope":"demo","kind":"decision","title":"Не придумывать цену","text":"Нет утверждённого прайса: ждать Owner.","source":"synthetic:owner-brief","confidence":"agent_report"}'
python3 -m uam call knowledge/review --args '{"id":"note-demo-1","accept":true,"reason":"Утверждено для демонстрационной задачи"}'
python3 -m uam call knowledge/search --args '{"scope":"demo","query":"прайса"}'
```

Сохраните прочитанную epoch как число `EPOCH`. Пример формирования JSON без ручного shell-escaping:

```sh
EPOCH=... # значение из актуальной карточки, заменить на целое число
python3 - "$EPOCH" <<'PY' | python3 -m uam call task/checkpoint --stdin
import json,sys
print(json.dumps({"id":"T-DEMO-001","expected_epoch":int(sys.argv[1]),
                  "changes":{"next_step":"Дождаться утверждения тестового прайса",
                             "last_result":"Прайс отсутствует",
                             "blockers":["Требуется синтетический прайс Owner"]},
                  "note":"Observation recorded before stopping"},ensure_ascii=False))
PY
python3 -m uam call task/get --args '{"id":"T-DEMO-001"}'
```

Для артефактов кодируйте точные permitted bytes в base64. Сверяйте digest полученных bytes с записанным SHA-256. Никаких путей к чужим системным файлам, token, history или credential. Загрузки ограничены размером и задачей; превышение лимита — явный отказ, не обрезка.

## Portable JSON + Markdown and full open-format export

Из разрешённого client profile, в новый приватный каталог, без записи в БД:

```sh
python3 -m uam.presentation packet --socket "$UAM_SOCKET" --principal "$UAM_PRINCIPAL" \
  --token-file "$UAM_TOKEN_FILE" --task T-DEMO-001 --max-bytes 16000 \
  --destination "$NEW_PACKET_DIR"
```

Файлы packet.json, Task.md и manifest.json с хешами/размерами. Markdown — инертное fenced data, открываемое в Obsidian. Передавать только с явным согласованием страны/сервиса/аудитории и после проверки точного содержания, без authority. Выдача JSON об обязательной карточке не включает автоматически всё содержимое артефактов и историю: packet flags context_complete, knowledge_omitted, history_included, artifact_bodies_included, recovery routes. Размер оформленного Markdown/pretty JSON может быть больше заданного бюджета компактного JSON. Snapshot нельзя импортировать как текущее состояние автоматически.

Доверенный оператор от service OS identity может получить полный owner-only JSONL-экспорт записей и manifest (включая тела артефактов в Base64), без current auth credentials, scope grants и производного индекса:

```sh
python3 -m uam.presentation full --root "$ROOT" --destination "$NEW_OWNER_EXPORT_DIR"
```

Это миграционный формат, не scoped agent packet и не повторное включение операций. Полный экспорт может содержать audit history про прежние права, исторические личные данные и закрытые области; хранить приватно, не передавать агентам.

## История операций

Устойчивое намерение фиксирует `kind`, `idempotency_key`, `description` и canonical JSON SHA-256 (ключи отсортированы, компактные разделители). Не исполнять, если intent не подтверждён и не прочитан после неопределённого ответа. Формат структурированного proof: `source`, `op_id`, `idempotency_key`, `payload_sha256`, `receipt`; identity и содержимое receipt должны строго соответствовать точной операции. Только доверенный verifier/Owner сопоставляет proof с фактическим внешним readback.
Пример безопасной **записи намерения только к синтетическому симулятору**, не dispatch:

```json
{"id":"T-DEMO-001","expected_epoch":7,"op_id":"OP-DEMO-001","kind":"synthetic","idempotency_key":"DEMO-KEY-001","description":"Record one effect on an isolated local simulator"}
```

Подставить текущую epoch, ID переиспользовать для readback, не создать новый ID вместо неизвестной операции. Локальная запись о receipt не является доказательством действия сама по себе; см. [RECOVERY.md](RECOVERY.md).

## Схема и инварианты

Точная SQL-схема [SCHEMA.sql](SCHEMA.sql) экспортирована из хранилища (DDL/schema), сохраняется вместе с версией приложения и SQLite snapshot. Не создавать альтернативную schema из этой сводки. Логические отношения:

- projects ↔ tasks: tasks.project → projects.id, отдельная личная область. Карточка revision + state_epoch; events.seq append history, observations(task,event_id) unique, audit.seq.
- tasks ↔ task_artifacts ↔ artifacts; operations.task → tasks.id; размер/hash bytes, источник/actor, устойчивый operation ID, intent digest и receipt identity.
- knowledge: scope, ID, kind, title, text, source, class, review state, связь supersedes. knowledge_fts — FTS5 unicode61 derived; accepted-replacement constraint. Отдельная схема доступа от карточки задач; поиск не даёт authoritative overwrite.
- Scoped grants: principal, scope, permission; действуют только при отдельной транспортной аутентификации. Owner review/administration — специальная проверка.
- `meta` version/quarantine: после восстановления закрывает мутации даже если старый snapshot не содержит pending operation.
- SQLite constraints, транзакции CAS; последовательность событий/эпоха используются для восстановления, timezone/date для отображения. Ни raw SQL, ни произвольный filesystem read через RPC не являются API.
- Auth registry отдельно от SQLite и исключён из полных backup. Не переписывать SQLite SQL вручную при stale/failure; тогда инварианты уже нельзя доказать проверкой API.

## Типичные отказы

- NOT_FOUND_OR_DENIED/DENIED/unauthorized/несуществующий ресурс: проверить текущий identity и разрешённый scope, не перебором чужих ID.
- STALE_EPOCH: перечитать card, пересмотреть эффект и конфликтующие изменения, не blind retry.
- CORE_BUDGET: запросить достаточный бюджет или разрешённое частичное дополнительное чтение с явным обозначением неполноты. Не продолжать без обязательной card.
- RESTORE_QUARANTINE: никаких external intents, автоматической активности или прямого редактирования marker.
- Unavailable/timeout: статус неизвестен, перечитать id/epoch/operation, не считать отказом/no-effect внешнего приложения.
- INVALID_ARGUMENT / RECEIPT_MISMATCH / SECRET_REJECTED: исправить формат/проверить proof, не отключать validator.
- Token failure: проверять режим token file и принадлежность UID с оператором; не раскрывать содержимое, не маскировать проблему сменой principal.

Связанные инструкции: [AGENTS.md](AGENTS.md), [DEPLOYMENT.md](DEPLOYMENT.md), [SECURITY.md](SECURITY.md), [RECOVERY.md](RECOVERY.md).
