# Universal AI Memory (UAM)

**Private research and development project · core MVP v0.2.0 · Linux, local-first.**

Начните с [индекса документации](docs/INDEX.md) и [AGENTS.md](AGENTS.md). Система состоит из независимых долговременной памяти и Local Project Journal. Не требует аккаунта модели и не привязана к конкретному ИИ-провайдеру.

Локальная независимая непрерывность проекта: **наблюдатель работает независимо от агента**, на зарегистрированном рабочем компьютере. Если агент исчез, следующий может прочитать текущую задачу, фактическое состояние, доступный журнал, проверить рабочее дерево и самостоятельно выбрать следующий шаг. Не требует специального handoff от первого агента. Если цель не была зарегистрирована при запуске задачи или недоступны необходимые доказательства, не обещает восстановить неизвестное из воздуха.

## Компоненты

- `uam/`: долговременная память v0.2, scope/ACL, знания и значимые зависимости задачи, FTS, миграция v1 → v2, контролируемый recovery, проверяемые immutable artifacts и portable context.
- `journal/`: самостоятельный, локальный проектный SQLite-журнал семантически ограниченных событий, snapshot/reconcile, последовательность, ACL, фильтры, L0–L3, локальный observer (A), адаптер событий/hook (B), явно разрешённый managed local execution (C), CLI и scoped MCP. Никакой синхронизации, telemetry или LLM по умолчанию.
- `integrations/`: UAM адаптеры, synthetic trial kit и опциональный пример continuity view для ограниченного локального клиента; private evaluator и отдельный client runtime. Agent Network и SlavikAI Node не реализованы.
- `docs/`: [спецификация Local Project Journal](docs/LOCAL_PROJECT_JOURNAL.md), [приватность](docs/JOURNAL_PRIVACY.md), [операции/установка](docs/JOURNAL_OPERATIONS.md), [AGENTS.md](docs/JOURNAL_AGENTS.md), [изменения памяти v0.2](docs/V02-MEMORY.md), схемы, ограничения. [README v0.1](README-v01.md) и исходные документы/доказательства v0.1 сохранены как история, не текущие инструкции для миграции.
- `tests/`, `evidence/`, `examples/`: предыдущие и новые тесты, независимое ревью, измерения, synthetic project и инструкция приёмки. Главная реальная приёмка I (два разных агента) не заменяется тестом двух Python-процессов.

## Автоматическая общая проектная память

Новый пакет `uam.workspace_*` индексирует утверждённые Git-источники Agent-Workspace в отдельный производный каталог: точные Git-версии, bounded evidence, history, searchable research, pending enrichment, unsupported format notices, scoped CLI/MCP and optional separately authorized same-audience GitHub-only view. Исследование не является полномочием или решением Owner; существующие UAM Store/Journal сохраняют свои границы. Состояние реальной эксплуатации и инструкции — [WORKSPACE-OPERATIONS](docs/WORKSPACE-OPERATIONS.md), [WORKSPACE-CLIENTS](docs/WORKSPACE-CLIENTS.md), [WORKSPACE-PUBLISH](docs/WORKSPACE-PUBLISH.md).

## Проверка архива и среды

Linux Ubuntu/другой совместимый Linux, Python 3.12 stdlib и фактически связанная SQLite с FTS5, поддержка безопасного anchored Linux `openat2`; без обязательного внешнего пакета, GPU, аккаунта, сетевого сервиса, модели. Установка в рабочие профили не выполнялась. Распакуйте в новый изолированный каталог, выполните:

```sh
# In a Git clone, verify the revision with git rev-parse HEAD and git status --short.
sha256sum -c SHA256SUMS
python3 -m uam --version
python3 -m uam journal --help
python3 -m unittest discover -s tests -v
```

Cloud AF_UNIX creation EPERM, поэтому реальные Unix socket tests отдельно отмечаются SKIP; локальный trusted owner CLI, actual observer процесс и Store/interface tests проверяются отдельно. На socket-capable Linux требуется обязательное испытание живого IPC и отдельной OS identity. Не считать skipped PASS.

## Пример на тестовой папке (без реального проекта)

```sh
umask 077
LAB=$(mktemp -d)
mkdir "$LAB/project"
printf 'version 1\n' > "$LAB/project/demo.txt"
python3 -m uam journal init --root "$LAB/journal" --workspace "$LAB/project" \
  --project-id demo --workspace-id ws --device-id test-device \
  --owner-token-file "$LAB/owner.token"
printf '%s' '{"task_id":"T-1","title":"Check demo","goal":"Verify fixture","criteria":["evidence"],"limits":["Do not invent data"],"status":"active"}' | \
  python3 -m uam journal task-set --root "$LAB/journal" --stdin
python3 -m uam journal start --root "$LAB/journal" --interval 1 &
P=$!
```

В другом терминале, с тем же известным `LAB` (или в этой оболочке):

```sh
python3 -m uam journal status --root "$LAB/journal" --pretty
printf 'version 2\n' > "$LAB/project/demo.txt"  # обычное действие без UAM
sleep 2
python3 -m uam journal recover --root "$LAB/journal" --pretty
python3 -m uam journal tail --root "$LAB/journal" --limit 50 --pretty
python3 -m uam journal diff --root "$LAB/journal" --pretty
python3 -m uam journal compact --root "$LAB/journal" --pretty
python3 -m uam journal verify --root "$LAB/journal" --pretty
python3 -m uam journal stop --root "$LAB/journal"
wait "$P"
```

Проверяйте `recover` и `last_scan`, `session`/observer status, gap и actual workspace. Периодическое наблюдение фиксирует доступные стабильные изменения, а не все переходы между polls. Не выполняет операцию автоматически и не угадывает автора. Сырой файл/diff/командный ввод не копируются. `diff` — metadata and hash changes. `compact` — L0 refs, L1 grouped correlation, L2 technical progress, L3 current state; оригиналы не удаляет. См. [подробные команды](docs/JOURNAL_OPERATIONS.md). Для обычного агента provision separate scoped socket/token, не выдавать owner `--root` или токен.

## Защита и восстановление

Обязательные границы: workspace explicit, private root вне workspace, built-in exclusions + owner-approved .uamignore, bounded no-follow (no outside links/mounts), отсутствие raw secrets/logs. Generic detection не является гарантией от произвольных секретов. Если privacy rule меняется, остановить наблюдатель и явно согласовать актуальную политику. Один UID не является границей безопасности. Токен/полномочия и разрешение передачи облачной модели — отдельные решения.

Миграция 1 → 2 только на доверенной изолированной копии после остановки старой службы и verified backup, см. [V02-MEMORY.md](docs/V02-MEMORY.md). Новое восстановление требует независимого current authoritative ledger, exact snapshot, полноты покрытия, остановки старых writers, staged digest и явного Owner approval, иначе quarantine. Ни успешное integrity, ни короткий свободный «всё проверил» не разрешают будущий replay.

## Практическая приёмка

В первом облачном тесте AF_UNIX был недоступен. Позднее на отдельном Linux-стенде прошли 150/150 тестов исходного MVP, включая оба socket smoke. Один реальный переход Codex → Antigravity прошёл независимую проверку: 7/7 критериев, 24/24 тестов. См. [обезличенный отчёт](evidence/CODEX-ANTIGRAVITY.md) и [границы квалификации](docs/STATUS.md). [Локальный kit I](integrations/JOURNAL_TRIAL.md) подготовлен для отдельно разрешённого Linux-стенда: реальные разные приложения, два направления, variants continue vs wait, clean profiles/principals, private evaluator. У второго только обычная универсальная инструкция проекта и «Продолжай текущую задачу»; первый работает с обычными файлами и пропадает без handoff. No synthetic process PASS labelled as real inference. Доказательства и измерения в `evidence/`.

Синтетические измерения не подтверждают производительность любого целевого диска/CPU. Вторая машина и независимая общая память/agent network — только будущая согласованная возможность. Работающий отдельный стенд не является частью Git-репозитория. В репозитории только исходники, синтетические fixtures и обезличенные доказательства. Реализация автоматического сохранения обсуждений не начата: [исследуемая концепция](docs/research/INTELLECTUAL-CONTINUITY.md).
