# Local Project Journal: интерфейсы и проверка Level B/C

## Что реально проверено

`python -m unittest discover -s tests -p test_journal_cli.py -v` на изолированном синтетическом облачном стенде: **13 тестов, 12 PASS, 1 SKIP, 0 FAIL** (5,054 с при профильном запуске). Пропущен только настоящий Unix socket: `socket.socket(AF_UNIX, SOCK_STREAM)` возвращает EPERM ещё до bind/connect. Повторить на разрешённом локальном Linux: `UAM_REQUIRE_JOURNAL_SOCKET=1 python -m unittest discover -s tests -p test_journal_cli.py -v`. Не считать тест authenticated handler живой IPC-проверкой.

Выполнены настоящие CLI subprocess с `uam journal`: init, task-set, recover без ID, tail с cursor, search, task, verify, scoped export, owner-record, access grant/revoke, token issue/revoke. Независимый наблюдатель запущен через `start` и остановлен через `stop` с session-bound marker; follow отдаёт последовательные NDJSON-page. Проверены read-only и write-only credentials, отказ другого проекта с отдельным registry, недоступность административных/исполнительных маршрутов по RPC, принудительное происхождение client assertions. Staged runtime без `journal/store.py` и evaluator выдаёт типизированный `UNAVAILABLE`, не traceback. Протокол MCP legacy и native hook metadata проверены через actual Store/handler в тесте; настоящие модели/клиенты/OS multi-UID не запускались.

Level C actual subprocess: разрешённая точная Python-команда вывела два искусственных секрета и завершилась с кодом 7. CLI вернул код 7; journal сохранил intent, статус failed, код и количество байт, не сохранил строки, командные аргументы или stdout/stderr. Запуск того же operation ID и другого argv вне allowlist отказаны. Отдельно проверены timeout и capped output. В сценарии SIGKILL wrapper реальный дочерний синтетический процесс записал счётчик `x`, wrapper убит после эффекта перед receipt; дочерний процесс закончил сам. Новый wrapper с тем же ID отказан, счётчик остаётся `x`, событие unknown сохранилось. Это не гарантия exactly-once внешних событий и не доказательство завершения произвольных команд.

## Owner-local и агентский режимы

Примеры на заранее согласованном disposable Linux-проекте. `ROOT` обязан быть приватным и находиться вне workspace; token-файлы тоже вне workspace и root, родительские директории приватные. Запуск от OS service identity. `--root` не предоставлять модельному процессу; одинаковый UID не граница. Для owner-local CLI не устанавливать scoped `UAM_JOURNAL_*` credentials.

```sh
python -m uam journal init --root "$ROOT" --workspace "$WORKSPACE" \
  --project-id P --workspace-id W --device-id D --owner-token-file "$PRIVATE/owner.token"
python -m uam journal task-set --root "$ROOT" --stdin <<'JSON'
{"task_id":"T1","title":"Synthetic task","goal":"Check fixture","criteria":["Read fixture"],"limits":["No network"],"status":"active"}
JSON
python -m uam journal start --root "$ROOT" --interval 0.25
# else terminal:
python -m uam journal status --root "$ROOT" --pretty
python -m uam journal follow --root "$ROOT" --after 0 --limit 50
python -m uam journal recover --root "$ROOT" --file-limit 50 --max-bytes 65536
python -m uam journal owner-record --root "$ROOT" --stdin <<'JSON'
{"event_id":"statement-1","event_type":"OWNER_CONFIRMATION","summary":"Synthetic owner statement","details":{"approved":true}}
JSON
python -m uam journal stop --root "$ROOT"
```

Owner can verify integrity (`verify`), query metadata diff (`diff`), search (`search --query text`), filter by task/agent/session/operation/event type/status/timestamps/error level, compact projection (`summary`, `compact`), export successive authorized pages (`export --after N --limit 100`), and preview/explicitly prune retention (`retention`, `retention --before-seq N --confirm`). Pruning is not guaranteed physical erasure. `privacy-approve` is a stopped-observer local admin action; check active status before/after.

For scoped service, create secure socket parent 0700 (or preconfigured 2750 trusted group, no group write), invoke `serve --root "$ROOT" --socket "$SOCKET" [--socket-mode 0660]`. Issue each distinct agent token outside state/workspace and grant `read` and optionally `write`, independently:

```sh
python -m uam journal token-issue --root "$ROOT" --principal reader --token-file "$PRIVATE/reader.token"
python -m uam journal grant --root "$ROOT" --principal reader --permission read
# In separate non-service UID/profile with its own provisioned token file:
export UAM_JOURNAL_SOCKET="$SOCKET" UAM_JOURNAL_PRINCIPAL=reader UAM_JOURNAL_TOKEN_FILE="$CLIENT_PRIVATE/reader.token"
python -m uam journal recover --pretty
python -m uam journal tail --after 0 --limit 50
python -m journal.mcp
```

Token use is not transferable access/approval. `token-revoke` invalidates credential, `revoke --permission read|write` invalidates grant. Both are local admin. RPC never executes commands, controls observation, grants scope, modifies intake, or prunes data. Remote `status` only stored status; owner-local `status` also includes instantaneous observer lock/session check (not permanent guarantee).

MCP exposes read routes/status/recover/tail/timeline/search/task/agent/errors/diff/summary/compact + `journal_observe` fixed metadata event. Pagination includes `after`, `file_after`, `file_limit`, `max_bytes` as appropriate; integrity verification owner-only. Protocol versions 2024-11-05 through 2025-11-25 legacy handshake; stateless 2026/native negotiation unverified. Staged client path may include `journal/{__init__,__main__,cli,rpc,mcp}.py` and UAM transport/CLI files only; not owner store/observer/execution or evaluator.

## Optional lifecycle observation

Hook input can include raw private material; adapter discards it, never forwards arguments/output/prompt/hidden reasoning. `python -m uam journal hook --task-id T1` reads recognized Codex-style lifecycle event JSON stdin with scoped write identity; successful native stdout is empty, `--standalone-result` prints safe envelope for synthetic/manual verification. Correlation IDs hashed where available, fixed type/category per recognized event, no inferred actual exit/receipt; shell and journal MCP self-observations skipped by default. This is asynchronous behavior of client invocation only; actual supported lifecycle delivery/ordering must be qualified in a fresh local profile. No global hook installed.

## Managed execution (Level C, owner-local only)

Owner-private file outside workspace and journal root, 0600, `{"version":1,"commands":[["/usr/bin/true"]]}`. Exact argv list; absolute non-workspace executable, no direct shell/privilege/network wrapper, no arbitrary RPC dispatch. No argv or output bytes persisted. Do not put credential material in command arguments/policy; argv may be visible to OS process inspection. The child starts in the verified registered workspace and receives minimal environment, no owner credentials. `--synthetic-same-uid` only for explicitly trusted synthetic tests, refused for root UID. Real local supervisor (privileged in isolated stand) can select distinct non-root `--run-uid N --run-gid N`; OS permission setup and live isolation not proven here. This wrapper is not a security sandbox: the approved code may itself execute nested commands, network calls or escape process groups; do not approve untrusted/externally effectful commands.

```sh
python -m uam journal run --root "$ROOT" --operation-id synthetic-op --kind tests \
  --policy-file "$PRIVATE/command-policy.json" --synthetic-same-uid -- /usr/bin/true
```

Intent fsync/transaction before process launch; operation ID never grants repeat. Exact process exit and bounded byte counts recorded; CLI `ok:true` indicates receipt recorded, child failure uses `result.status=failed`, exact exit code and nonzero shell exit. Unknown outcome after crash: stop, inspect actual workspace and independently verify any external result, never reuse operation ID blindly. There is no general external-effect guarantee.
