# Local Project Journal — эксплуатация, CLI и восстановление

Это инструкция для локального **изолированного синтетического** запуска, не разрешение развернуть систему на настоящих компьютерах. Никаких глобальных установок/deployment в рамках этого задания. Источники и все исполняемые файлы внутри архива; использовать из корня проверенного пакета `python3 -m uam` или `bin/uam`.

## 1. Предварительная квалификация

```sh
python3 --version
python3 - <<'PY'
import sqlite3,sys
print(sys.version,sqlite3.sqlite_version)
with sqlite3.connect(':memory:') as c:
    c.execute('CREATE VIRTUAL TABLE x USING fts5(text)')
    c.execute('INSERT INTO x VALUES (?)',('тест test',))
    print(c.execute('SELECT text FROM x WHERE x MATCH ?',('тест',)).fetchone())
PY
python3 -m uam journal --help
```

Требуется Linux, поддерживаемая архитектура/syscall `openat2` с `RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS|NO_XDEV`, Python и SQLite FTS5. Базовый journal и UAM используют rollback journal, не WAL. Реальная cloud версия Python 3.12.16/SQLite 3.55.0; проверять связанную библиотеку на целевом хосте. При неподдерживаемом безопасном способе открытия/scan не ослаблять защиту, а получить gap/refusal. Для IPC нужен локальный Unix socket; cloud блокирует его даже на создании. В отдельном Linux pilot пройти `UAM_REQUIRE_SOCKET=1 python3 -m unittest discover -s tests -p test_transport.py -v` и `UAM_REQUIRE_JOURNAL_SOCKET=1 python3 -m unittest discover -s tests -p test_journal_cli.py -v`; отдельно провести разные OS UID. Не ставить socket в group/world-writable директории.

## 2. Создание проекта и запуск

Используйте [README](../README.md) для отдельного `mktemp` demo. `journal init` создаёт журнал непосредственно при регистрации workspace, Project/Device/Workspace ID, DB и owner credential. Отдельная UAM project запись сама не знает рабочую машину и каталог, поэтому не запускает наблюдателя автоматически. Не регистрировать чужие real workspaces, whole HOME или текущее рабочее дерево без согласия. Для нескольких проектов создаются разные private roots и отдельные credentials; не использовать один root для другого workspace. Журнал находится **вне** workspace, что предотвращает случайное попадание в Git.

Перед началом обычной работы owner/launcher регистрирует задачу:

```sh
printf '%s' '{"task_id":"T-1","title":"Check demo","goal":"Verify fixture","criteria":["evidence"],"limits":["Do not invent data"],"status":"active"}' | \
 python3 -m uam journal task-set --root "$LAB/journal" --stdin
```

При изменении требований повторить с тем же task ID, новой актуальной goal/criteria/limits и `expected_epoch` из status при зависимой записи. Owner controls assignment; агент не может подделать authoritative task intake. Отдельная явно подтверждённая запись владельца через `owner-record --root ... --stdin` (например, `OWNER_CONFIRMATION`, `OWNER_BLOCKER`, `OWNER_REQUIREMENT_NOTE`) — атрибутированное заявление, не полномочие внешнего исполнения. `recover` возвращает уникальную active task или explicit unknown/ambiguous. Это registration at start, не обязанность предыдущего агента сделать handoff.

`start` — foreground, отдельная session + exclusive observer lock. `--interval 1` default seconds, `--max-scans N` bounded synthetic run. `stop`/`pause` ставят только session-bound stop marker; не убивают произвольный PID. `status` показывает сессию, текущие scan, gap, liveness indication. Запись старой открытой сессии после SIGKILL не является доказательством живого процесса. При crash контролируемый restart с тем же root сверяет actual workspace и пишет observation gap. Не переиспользовать другой workspace path/identity. Если изменились `.uamignore` или root identity, не игнорировать refusal. Остановить наблюдатель, проверить новую privacy policy и явно выполнить `journal privacy-approve --root "$LAB/journal"` только при правильном workspace. Утверждение новой политики не делает старый журнал доказательством полного покрытия. Не удалять lock/state файлы при работающем наблюдателе.

## 3. Команды журнала

Все ниже — owner-local trusted `--root`; при обычной работе агента вместо него только local socket + scoped principal/token-file. JSON envelope по умолчанию, `--pretty` для чтения человеком, stdin предпочтителен для аргументов. `follow` стримит NDJSON committed sequence pages, не wiretap.

```sh
python3 -m uam journal status --root "$LAB/journal"
python3 -m uam journal tail --root "$LAB/journal" --limit 50
python3 -m uam journal follow --root "$LAB/journal" --after 0 --interval 1
python3 -m uam journal search --root "$LAB/journal" --query 'ошибка test' --limit 30
python3 -m uam journal task --root "$LAB/journal" T-1 --limit 20
python3 -m uam journal agent --root "$LAB/journal" agent-a --limit 20
python3 -m uam journal errors --root "$LAB/journal" --limit 20
python3 -m uam journal diff --root "$LAB/journal" --limit 50
python3 -m uam journal timeline --root "$LAB/journal" --after 0 --limit 100
python3 -m uam journal compact --root "$LAB/journal" --args '{"limit":50}'
python3 -m uam journal summary --root "$LAB/journal"
python3 -m uam journal recover --root "$LAB/journal" --args '{"limit":20,"file_limit":50}'
python3 -m uam journal verify --root "$LAB/journal"
```

Filters depending on route: `--task-id`, `--agent-id`, `--event-type`, `--status`, `--session-id`, `--operation-id`, `--since`, `--until`, `--error-level`, `--before/--after`, `--limit`, checked by route. Sequence, not system clock, orders events. Bound response; use explicit pagination/filters when size too large. `recover` includes current file page and `files_next_after`, event cursors, active assignment, unknown operations, epoch, gap. Compare epoch between pages before dependent decisions; a stale partial page isn't an execution grant. `diff` is metadata-only, not raw code. Read actual permitted files for content. `verify` owner-only checks ledger/snapshot/index; corruption requires refusal and manual trusted restore/inspection rather than continuation on altered evidence.

`export` is an authorized local JSON event page, no auth registry or raw code. `--after 0 --limit 500` and returned cursors can export permitted pages to owner-controlled private storage; inspect `has_more`, retention boundary and `latest_seq`. A multi-page export while writes are active is not a single consistent DB snapshot; stop writers for a consistent offline snapshot where needed. Do not copy live SQLite including journal files over a sync folder or hand out private state root. Example:

```sh
umask 077
python3 -m uam journal export --root "$LAB/journal" --after 0 --limit 500 > "$LAB/events-page.json"
python3 -m uam journal retention --root "$LAB/journal"  # preview
# Owner only, after reviewing protected_before and backup: --before-seq N --confirm
```

Retention controlled prefix deletion (not automatic) refuses protected unresolved operations/authoritative task refs, preserves dedup tombstones/current state and explicit lost-history boundary. Deleted rows/FTS stale evidence can't be retrieved through API, physical erasure not guaranteed, SQLite file may not immediately shrink. Disk-full commit fail closed, restore service storage and rescan; authoritative operation outcome preserved or unknown. Rotation/automatic disk quotas and authenticated off-host backup are future deployment discipline. If cleanup is wanted, stop related synthetic observer/service and manually select exact new test folder; do not delete arbitrary paths or original workspace.

## 4. Scoped client access

Future Linux local service identity owns root0700/DB0600 and tokens; regular agents have no raw DB access. Configure a separate non-writable socket directory owned by service identity (0700 for single-UID functional demo, 2750/group for an intentional separate-UID deployment), grant scoped permissions explicitly. No root-scope credential for model.

```sh
python3 -m uam journal token-issue --root "$LAB/journal" --principal agent-a --token-file "$LAB/agent-a.token"
python3 -m uam journal grant --root "$LAB/journal" --principal agent-a --permission read
# Optional agent-reported metadata only: add explicit write grant if needed.
mkdir -m 700 "$LAB/run"
python3 -m uam journal serve --root "$LAB/journal" --socket "$LAB/run/journal.sock"
```

In separate authorized client profile:

```sh
export UAM_JOURNAL_SOCKET="$LAB/run/journal.sock"
export UAM_JOURNAL_PRINCIPAL=agent-a
export UAM_JOURNAL_TOKEN_FILE="$LAB/agent-a.token"
python3 -m uam journal recover
python3 -m journal.mcp  # local stdio adapter; start by actually checking tools/list in the client
```

For user-specific OS profiles, securely provision the token file to correct owner 0600; never print or copy raw token into prompt, shell argv or exports. `journal revoke --root ... --principal ... --permission ...` and `journal token-revoke ...` owner-local. Already distributed data is not erasable by revoking. Separate OS identities and actual socket qualification are mandatory. Never use same-UID owner path as proof of real client security. Optional Level B hooks only in supported test profile; source and actor formatting asserted, no raw output. See [client compatibility](../evidence/client-compatibility-v02.md).

## 5. Managed Level C

Only trusted local owner opts in to exact allowlisted argv (not a shell string). Store private JSON allowlist outside observed workspace. See `python3 -m uam journal run --help`. Example synthetic check uses an explicit path to installed Python, no shell or network; `--synthetic-same-uid` only for isolated tests, not security qualification:

```sh
# Create private policy file with exact installed Python path and exact args.
python3 -m uam journal run --root "$LAB/journal" --operation-id run-1 --kind tests \
  --policy-file "$LAB/policy.json" --synthetic-same-uid -- /usr/bin/python3 -m unittest discover
```

Tool records durable intent before launching, process exit/timeout/unknown and bounded metadata, never raw argv/stdout. Missing receipt refuses duplicate operation ID. This is not a secure sandbox for arbitrary third-party binaries, does not prove external effects, and not a remote executor. For live OS-separated configuration use the accepted local sandbox/UID policy independently vetted; in tests never use user projects or external services.

## 6. Migration of UAM and recovery (separate authority)

Review [V02-MEMORY.md](V02-MEMORY.md). Existing UAM commands in historical docs apply only where compatible. For exact v1 copy, stop all old writers and use:

```sh
python3 -m uam.migrations --root /isolated/v1-root --backup /isolated/new-v1-backup --writers-stopped
```

`--writers-stopped` is explicit operator attestation, do not assert falsely. New migration preserves the verified original backup, invalidates scoped grants and uses explicit follow-up issuance. Reopen, verify schema and evidence. Never migrate deployed Owner DB here.

`python3 -m uam.recovery stage --help` displays private external inventory exact input flags. Successful backup verification cannot alone leave quarantine. Offline staged evidence + owner `restore/plan`, `restore/approve`, `restore/activate` exact plan digest then affected `task/restore-review` if applicable. Consult `tests/test_v02_memory.py` for synthetic examples and actual contract. Old writers stopped, source completeness and external freshness independently verified by trusted operator; unavailable/partial/stale inventory -> stay quarantine. No automatic proof of arbitrary external system or new operation's semantic equivalence.

## 7. Next live test and removal

Use [JOURNAL_TRIAL.md](../integrations/JOURNAL_TRIAL.md) on an approved Linux isolated host, never on a working project by default. Need two actual available distinct agent apps and explicitly authorized models, clean profiles and real OS scopes. The local kit cannot establish model behavior without a model. After test, stop observer and foreground service using their own verified process handles, revoke test credentials, archive evidence privately if wanted, inspect exact synthetic workspace/journal path before manual deletion. Do not change global service/user configuration. Full OS installation/service file, cross-device backup/sync and device migration are separate decisions before production. No persistent installation performed by this archive.

Optional future supervisor template: [uam-journal.service.example](../examples/systemd/uam-journal.service.example). This is only illustrative, not installed or validated with systemd. The separate service identity needs explicit read access to that workspace and write access only to its private journal root. A supervisor can restart a failed observer, but cannot prove no missed activity; the restart gap remains. Do not enable service units until separate Owner approval.
