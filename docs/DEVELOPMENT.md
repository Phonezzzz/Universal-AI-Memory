> Архив базовой квалификации/план испытаний. Утверждения о тогда ещё не проведённых live-тестах относятся к исходному этапу. Актуальный статус: [STATUS.md](STATUS.md).

> **Историческая основа v0.1.** Для текущего Local Project Journal и изменённых маршрутов UAM v0.2 сначала см. [LOCAL_PROJECT_JOURNAL.md](LOCAL_PROJECT_JOURNAL.md) и [V02-MEMORY.md](V02-MEMORY.md). Не считать старые ограничения или команды текущим rollout contract.

# Продолжение разработки другим агентом

Начинайте с нового чистого контекста: задача, `README.md`, `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/SECURITY.md`, `docs/RECOVERY.md`, `evidence/ACCEPTANCE.md`, `evidence/independent-review.md`. Не выдумывайте сведения о предыдущей сессии. Сверьте хеши перед изменениями. Сохраните локальную копию исходного архива и отдельный рабочий каталог. Используйте исключительно synthetic fixtures до отдельного решения Owner.

## Карта реализации

- `uam/store.py`: единственный авторитетный API `Store.call(principal, method, args)`, схема, проверки роли, транзакции, epoch, event ledger, FTS, BLOB, packet. Административный `prepare_restore` не RPC. `docs/SCHEMA.sql` — проекция точной версии схемы, не миграция.
- `uam/server.py`: local AF_UNIX framing, private-root checks, auth registry/credential rotation and revoke, bounded workers. `uam/cli.py`: стандартный entrypoint. Не добавлять прямой доступ агента к внутреннему DB как обход.
- `uam/backup.py`: snapshot, trusted-schema and consistency validation, staging/no-clobber publication, quarantine. Принципиальный инвариант: нет safe-auto-release stale snapshot без доказательства полноты внешнего журнала и revocation. Реальная внешняя история могла отсутствовать в любом старом snapshot.
- `uam/presentation.py`: scoped JSON/Markdown packet, доверенный полный offline export. Источник истины только SQLite. Экспорт не включает активные права/токены; private export не отдавать обычному агенту.
- `integrations/`: ограниченный MCP и lifecycle capture, test scaffold; изolate client runtime subset от evaluator. Не внедрять agent configuration автоматически. Не превращать hooks в скрытый импорт переписок.
- `tests/`: тесты компонентов, независимые adversarial regressions и crash recovery, synthetic harness. Отдельно обязательный IPC `UAM_REQUIRE_SOCKET=1`. `evidence/benchmark.py`: direct Store benchmark, не модель/не target hardware.

## Проверки любого следующего изменения

1. Прочитать реальный путь выполнения, сформулировать invariant и воспроизводимый RED, затем исправить причину. Не маскировать исключением теста.
2. Выполнить `python3 -m unittest discover -s tests -v`. Отдельно проверить IPC на socket-capable Linux и scoped permissions с разными OS UID. Не обозначать skipped как PASS. Сверять `python3` actual linked SQLite, не только binary cli.
3. При изменении schema — договориться о migration/backup compatibility и повторить no-clobber stale restore. Не менять production-данные прямо; MVP версия схемы 1, универсального migration пока нет.
4. При изменении client profile/protocol — проверить native discovery/hook actual version; isolated profile сопоставить с A–F через `docs/HANDOFF.md` и инструкции `integrations/`. Не допускать доступа клиента к scored manifest/expected values, чужому токену или private DB.
5. При изменении бюджета/контекста — обязательно вернуть всю карточку или typed refusal с маршрутом paged recovery; не терять unknown operations и current artifacts. Проверять epoch между секциями.
6. При изменении operation contract — независимая synthetic external ledger: before-intent, duplicate, receipt lost, stale backup before op, scope revoke. Не считать запись в UAM подтверждением стороннего эффекта. Убедиться, что ни один path не исполняет external operations автоматически.
7. Пересобрать хеши, обновить docs/provenance/evidence с точными измерениями и известным статусом. Независимый reviewer воспроизводит исправление и проверяет финальный код.

## Следующий разблокирующий шаг (не новая автоматическая задача)

Owner должен отдельно разрешить Linux-стенд с рабочим AF_UNIX и двумя реально доступными приложениями/моделями. Подготовить только synthetic profiles/roles, поднять isolated service, провести A–F с честным независимым scorer (реальное аварийное завершение, отсутствие предыдущего чата и эталонных ответов, фактические артефакты), измерить native hook delay/context и OS separation. Затем согласовать backup encryption/restore drill и размер необходимого доступа реальным агентам. Никаких изменений SlavikAI, действующих agent settings или развёртывания на компьютерах Owner без его отдельного решения.
