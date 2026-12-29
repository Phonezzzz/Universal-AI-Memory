# Общая память Agent-Workspace — эксплуатация
**Рабочая граница:** код и инструкции; статус живого развёртывания фиксируется отдельно. Не выполнять установку на действующую систему без согласования Owner. Старый UAM/Journal стенд не мигрировать и не останавливать.

## Единичная публикация
1. Агент публикует оригинал в `Phonezzzz/Agent-Workspace`, ветка источника на момент старта `master`, под `projects/SlavikAI/...`. Git хранит версии. Автор Git — provenance издателя, не подтверждение личности Owner; текст в документе — утверждение автора.
2. Отдельный негосударственный производный каталог UAM получает точный Git commit и blobs. Не копирует оригиналы, только bounded snippets, literal evidence, keywords/terms, историю source links и состояние обработки. Все рекомендации доступны без ручного review. Ни одно предложение, факт, указание, принятие или реализация из исходника не становится авторитетным решением.
3. Только existing UAM knowledge/propose → owner knowledge/review (или retirement/supersedes) управляет подтверждёнными решениями. Local Project Journal остаётся локальной отдельной authority, raw events не импортируются. Индивидуальные памяти агентов не синхронизируются.
4. Детерминированное обнаружение не зависит от домашнего компьютера. Optional Ollama выбирает только разрешённые номера полных строк (до 240 символов), а код извлекает точные цитаты и вычисляет неавторитетную классификацию. Модель не генерирует сами факты, метки или полномочия; запрос использует UTF-8 и think=false. Недоступность или невалидный результат модели — явно pending/retry; oversized documents и отсутствие подходящих строк дают явный skipped. Модельный успех означает валидную выборку, не полноту знаний; большие строки остаются в детерминированном обнаружении. Не считать summary или keywords полным пониманием исследования.

## Minimum deployment (Linux)
Check Python 3.12+, actual SQLite FTS5, disk and private paths. Pin approved UAM Git revision; install root-owned source independently of data using normal trusted admin procedure. Create dedicated service OS UID (`uam-workspace`), private state/credential dirs 0700, files 0600; never run unrestricted agent shell as that UID. Do not copy owner auth token between agents. No public network listener.

Create dedicated **bare** mirror of approved private GitHub repo under service UID, verify exact repo ID/visibility and branch; prefer repository-limited read-only credential. Configure source JSON owned by service UID mode 0600, e.g. (paths are examples):
```json
{"repo_path":"/var/lib/uam-workspace/source.git","repo":"Phonezzzz/Agent-Workspace","branch":"master","projects":{"SlavikAI":"slavikai"},"fetch":false}
```
For a local initial smoke use isolated committed clone and `fetch:false`. For real polling enable exact verified remote origin and a scoped service credential; see `python3 -m uam.workspace_source --help` and source config validation. Do not use a broad personal GitHub token. Source polling doesn't write to Agent-Workspace.

One-shot:
```sh
python3 -m uam.workspace_source --config /private/source.json --catalog /private/catalog/catalog.sqlite3
```
Long-lived service command: append `--watch-seconds 120`; restart on failure with systemd. The dedicated unit should have umask 0077, NoNewPrivileges, separate working directory and no write access outside dedicated state, credentials/config and private temporary directory. Save configuration/pinned revision under operator control, not project inputs. Startup preflight and smoke on isolated copy first. A separate worker-only service may process enrichment, sharing only the trusted catalog and mirror via same service UID. Use explicit local model and numeric loopback URL; if Ryzen hosts Ollama, an separately approved SSH port forward to its loopback, dedicated key, pinned host keys and no arbitrary remote shell. No public Ollama listener or cloud fallback. Without qualified local model, disable enrichment, leave discoverable data and explicit pending items.

UAM existing owner state can be initialized separately using `python3 -m uam init`; create project and issue non-owner read/propose grants with existing operator CLI/service. Use new empty isolated state for first deployment; preserve older lab. If existing real authoritative store is to be used, perform existing verified backup/migration approval procedure and never silently reinitialize it.

## Reads and clients
See [WORKSPACE-CLIENTS.md](WORKSPACE-CLIENTS.md). `integrations.workspace_access` is trusted server-side NDJSON, not an unrestricted agent command running as service OS user, must be pinned in a private local broker or separately authorized remote forced command. An ordinary agent only has scoped requests. The GitHub-only export via `uam.workspace_projection` is a distinct, same-audience derived index; optional publisher explicitly approved, branch-only non-force writes, no owner decisions. Only client/tool routes actually configured and checked count; GitHub source alone is not UAM live read/proposal access.

## State, failures, backup
- Git poll status shows attempted/current source commit and completeness; partial failures never retire previous inventory. Compare current upstream branch with indexed commit, even if prior poll complete. Ignore stale views for current-decision claims; source pin always readable through authorized Git history if retained.
- Persistent catalog queue has claimed attempt identity, expiry and retry backoff. On model outage it doesn't block source indexing; output must be grounded before settle. Poll failure before commit records visible incomplete state. Unknown publish result: inspect remote branch and exact source/index before retry; no force.
- Catalog is rebuildable from Git history to the extent still retained. Preserve observed revision history via consistent SQLite backup from trusted owner service; do not copy live SQLite with sidecars or backup tokens in Git. For a simple deployment stop catalog writers during verified private backup or use SQLite backup API. Verify integrity and test restore in separate private location, compare source/history/queue and force a fresh poll before reporting freshness. Existing UAM authority restore requires its own existing current evidence/revocation/quarantine procedure; do not reuse catalog status as approval.
- Backup originals via private Git; local encrypted backups for curated state and raw journal on separate owner-authorized device, never upload raw journal/Git secrets. Lost/re-written Git history may remove source availability: surface gap.
- Report source coverage/actual latest commit, pending/failed counts, unsupported/oversized paths, no model authority, baseline/qualified model. Check idle memory/CPU, model duration and peak RAM/VRAM locally; no paid services by default.

## Operator acceptance checklist
Use isolated new directories/account and synthetic test identities. 155 baseline tests must remain green, new catalog+source+extract+scope+projection/publisher tests, fresh authenticated clone; no skipped IPC called PASS. Confirm real source SHA, duplicate zero new model calls, history after source update/delete, honest stale status, scope/revoke, proposal vs accepted decision, backup/restore and restart. For actual agent cross-client checks follow WORKSPACE-CLIENTS.md; record exact app/version and identities (no credentials), which steps required Owner. Existing one-direction Codex→Antigravity proves local continuity only. Do not mark the eight Owner scenarios PASS merely from fixtures or implementation.

## Initial systemd deployment files (specific Owner environment)
`deploy/workspace/install-first.sh` is an explicit **initial-only**, reviewed administrative installer for the approved Agent-Workspace repository/scope on the basement Linux server. It validates empty new service paths, exact externally provided source archive SHA256 and tracked source manifest. It does not update a current UAM deployment, alter SlavikAI, change remote profiles, authorize a model or modify the source branch.

Before running, the operator provisions dedicated service account `uam-workspace` (locked nologin shell), empty private catalog and authority roots, a read-only GitHub deploy key for the exact repo and pinned GitHub known_hosts file, and a separate fine-grained publisher token restricted to that one private repository. Never paste tokens into chat, pass them as argv or load a broad personal GitHub credential. Installer creates distinct `uam-publish` UID, moves the newly provisioned write credential to its private directory, creates source mirror and initializes new original UAM owner authority with a project and **no ordinary agent grants**. Source and publisher have separate OS UIDs and credentials. Source service cannot access authority or publisher credentials; publisher sees only the atomic group-readable discovery projection, not the database. The narrow local Unix broker uses an empty `uam-clients` group until separate operator authorization. Both root-controlled code and the data directories are separate from existing projects. The first run starts the source and local socket services only. Enable publication and backup timers separately after verifying catalog state/identity/audience, and confirm the exact readonly source branch and distinct publisher branch. The current source supports the text formats listed in code; archives/PDF and other safe unsupported artifacts remain metadata-only notices, not an extracted research result. Credential-like documents are separately quarantined as locator-only notices; never send their content to the model, while other validated documents remain discoverable. Total unprocessed count includes both classes. Fresh schema v3 only; an earlier derived test schema v2 must be rebuilt separately.

Enable and verify approved timers:
```sh
sudo systemctl start uam-workspace-projection.service
sudo systemctl start uam-workspace-publish.service
sudo systemctl enable --now uam-workspace-publish.timer
sudo systemctl start uam-workspace-backup.service
sudo systemctl enable --now uam-workspace-backup.timer
```
Publication is an explicit same-audience GitHub operation, not authority to change original reports. If push result is unknown, check remote index/readback before deciding whether to retry. Local backup is a derived catalog backup only, daily snapshots accumulate; operator defines retention and encrypted off-host copy, not automatic deletion. Authority backup/restore is separate via existing UAM tooling under its owner procedure.

Inspect service state with `systemctl status uam-workspace.service uam-workspace-api.service` and sanitized journal lines. To pause, stop/disable only these dedicated units/timers without removing state. Do not run `install-first.sh` again; a future pinned upgrade requires an explicit migration/review and rollback plan.
