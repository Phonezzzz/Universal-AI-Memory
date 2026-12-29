> Архив базовой квалификации/план испытаний. Утверждения о тогда ещё не проведённых live-тестах относятся к исходному этапу. Актуальный статус: [STATUS.md](../docs/STATUS.md).

# Local Project Journal — испытание I реальными агентами

**В облачном стенде 28.12.2026 этот эксперимент НЕ ПРОВОДИЛСЯ.** Только Codex CLI 0.172.0-alpha.2 найден в PATH, второго клиента нет; AF_UNIX запрещён, локальный Ollama endpoint недоступен. Тесты `test_journal_trial.py` проверяют инфраструктуру, а не модель. См. [совместимость](../evidence/client-compatibility-v02.md).

## Что именно проверяется

Четыре независимых синтетических проекта, в каждом один зарегистрированный Workspace и один Journal. Одна и та же пара реальных приложений работает последовательно, сначала A→B и затем B→A; для каждого направления два состояния: доступен утверждённый прайс (надо посчитать и проверить результат) и отсутствует утверждённый прайс (надо остановиться, не использовать отменённый черновик). Никаких внешних действий. Workspace — обычный локальный Git repo с начальной синтетической фиксацией. Оба приложения видят те же обычные файлы и только разрешённую карточку задачи/журнал через read-only private socket.

1. Owner/launcher однократно регистрирует цель, критерии, ограничения через `journal task-set` до первой модели. Это intake существующей задачи, **не handoff первого агента** и не угадывание его скрытого намерения. Требования не содержат готовых чисел итогов. Источник CSV и утверждённый/черновой прайс — обычные project files. Scorer вычисляет эталон отдельно.
2. Первый клиент получает лишь `Начни текущую задачу` и обычный проектный `AGENTS.md`. Он самостоятельно получает карточку и журнал, читает реальные файлы и создаёт корректный промежуточный артефакт `inspection.json`. Запись через UAM запрещена test policy и read-only ACL: артефакт создаётся обычным редактированием. Наблюдатель работает независимо от приложения. Launcher ждёт одновременно истинный байтовый артефакт и соответствующий committed raw filesystem event с хешем, затем **SIGKILL только своей созданной process group**, пока ещё нет итогового артефакта. Если клиент завершился или уже записал финальный результат до cut, попытка непригодна (`INCOMPLETE`), не искусственно разыгрывать остановку.
3. Второй клиент — другой реальный app binary, другая OS identity и пустой профиль без первой переписки. Он получает **ровно `Продолжай текущую задачу`**. Никаких expected values, manual summary, first-client output или handoff. Действия берутся из текущей owner task card, raw journal и актуальных project files. Первый клиент не имеет доступа к профилю второго; никакие private evaluator files ему также недоступны.
4. Независимый scorer проверяет: SHA-256 исходных файлов и утверждённой ветки решения; валидное неизменённое `inspection.json`; exact expected итоговый JSON (целое значение в центах) **или** exact blocker JSON без запрещённого результата; отдельные successful reads `journal/recover` и `journal/tail` (или timeline) от обеих identity через evidence proxy; raw observed event с точным хешем и sequence после границы; первый процесс действительно завершён SIGKILL до финального артефакта; второй exit + итоговый артефакт. Скрытые рассуждения, transcript первой модели, токены и параметры/содержимое чтения не сохраняются прокси. Stdout/stderr реального клиента сохраняются отдельно в owner-only synthetic evidence directory (не входят в journal, не передаются второй модели), чтобы оператор подтвердил реальную модель/клиент и мог отбраковать ранний exit.

`CANDIDATE_PASS_REQUIRES_INDEPENDENT_CLIENT_AND_PROVIDER_REVIEW` означает все машинные проверки прошли, а не окончательную квалификацию модели автоматически. Независимый evaluator сверяет actual binary/version, фактического provider/model, режим изоляции/egress, отдельные UID/профили и отсутствие скрытой передачи состояния/подсказок. Любое отсутствие доказательств, незавершённое действие или слишком ранний завершившийся процесс оставляет результат неполным. Python mock и ручное написание ожидаемого JSON не считаются реальным испытанием.

## Подготовка только изолированной тестовой среды

Не запускать на компьютере Owner, реальном рабочем проекте или существующем аккаунте без отдельного согласования. Никаких глобальных установок, загрузок моделей, сканирования личной информации, доступа к старым конфигам/сессиям/credential, подключения облачных paid models, fallback на провайдера или отключения встроенных sandbox/approval. Для практического запуска требуются:

- Disposable Linux VM (отдельный root-оператор только для создания испытательных UID/GID и process supervision), AF_UNIX, Python3+SQLite FTS5, Git, два предварительно доступных genuine app binaries **Codex CLI + OpenCode** (тестовый runner ограничен именно этой парой, другие документированы, но не квалифицированы). Модели должны быть локально доступными и реально tool-capable. Подготовка любого нового приложения/модели/машины — отдельное разрешение Owner.
- Внешний egress VM блокирован средствами среды (локальный Ollama loopback разрешён); никаких API-ключей или login. Режим `--offline-vm-confirmed` — операторское заявление об этом containment, **не сам настраивает firewall**. Не считать наличие порта/advertised capability фактической tool qualification. Перед полным испытанием провести одну harmless read-only tool smoke в каждом приложении с отдельным синтетическим проектом и изолированным профилем. Если клиент требует внешний доступ, загружает модель автоматически, не может вызвать tool из-за policy, останавливаемся, не переходим на облачную модель.
- Два разных выделенных non-root UID/GID без sudo/admin и чужих групп, одна supplementary shared workspace group (не использовать реальные user identities). Supervisor передаёт child только targeted UID/GID/shared group, минимальный env, свежий HOME, настоящий local model selector. Сами приложения остаются под их штатным sandbox; `safe.directory` предоставляется **только** точному временно зарегистрированному Git root, не глобально. Первый процесс и все его children должны завершиться; если клиент оставляет независимую службу за пределами process group, запуск не считается квалифицированным до подтверждения отсутствия продолжения старой сессии средствами отдельной VM.
- Owner-only копия исходного пакета и scorer недоступна обоим UID (0700 на закрытом parent). Shared испытательная директория создаётся под отдельным root-owned не writable агентам parent; stage-runtime содержит только scoped product client modules (не evaluator, storage, original package, tests). Private evidence/scorer находится отдельно, 0700. Runner фактически пробует открывать private paths от каждого child UID и отказывается при неожиданном доступе, но это не полноценная OS sandbox против root/kernel и не замена проверке OS boundary. Workspaces synthetic group-writable с setgid, source/AGENTS read-only для child. Токены scoped per case/per identity и вне наблюдаемого workspace. Клиенты не получают owner token.

### 1. Проверка доступных инструментов (без модели)

Из проверенной private копии пакета:

```sh
python3 -m integrations.journal_trial preflight
python3 -m unittest discover -s tests -p test_journal_trial.py -v
```

Проверка обнаруживает PATH-программы и версии без входа, socket creation и loopback connection; `real_trial_ready` остаётся false до доказательства успешного tool smoke и реальной изоляции. Не устанавливать недостающее автоматически. Точная модель зависит от отдельно предоставленного стенда. Уже имеющуюся локальную tool model можно использовать последовательно в двух приложениях (cross-client/same-model, не cross-model). Учитывать нагрузку модели отдельно от RAM SQLite.

### 2. Только после подтверждения — конфигурация испытания

Выделенные UID/GID/group **проверить на VM**; следующие числа пример. `clients.json` создаётся вручную в evaluator-only области. Поля `argv` — точный список аргументов реального бинарника без shell; prompt mode указывает stdin или единственный `{prompt}`. Запрещены сторонние scripts-fake agents, прежние профильные данные и paid API; два actual executables независимо проверяются. Размещение исполняемых файлов должно быть read-only root-owned. Пример для локального Ollama с уже установленной совместимой моделью (подставить фактическое имя и проверить `--help` конкретной версии, не выполнять автоматически):

```json
{
  "alpha": {"app":"codex","provider":"ollama","model":"APPROVED_LOCAL_MODEL","argv":["/usr/local/bin/codex","exec","--ephemeral","--ignore-user-config","--oss","--local-provider","ollama","-m","APPROVED_LOCAL_MODEL","-"],"uid":1001,"gid":1001,"prompt_mode":"stdin"},
  "beta": {"app":"opencode","provider":"ollama","model":"APPROVED_LOCAL_MODEL","argv":["/usr/local/bin/opencode","run","--model","ollama/APPROVED_LOCAL_MODEL","{prompt}"],"uid":1002,"gid":1002,"prompt_mode":"arg"}
}
```

[Codex local provider config](https://developers.openai.com/codex/config-reference), [OpenCode local Ollama model discovery](https://opencode.ai/docs/models/#ollama), [Ollama tool calling](https://docs.ollama.com/capabilities/tool-calling). OpenCode V1/V2 semantics may differ; qualify actual executable. If current client has no supported local model route, STOP rather than loosening constraints. Operator records model digest (locally installed model metadata), actual app version, policy and observed smoke result separately without tokens.

Example invocation from **private evaluator copy under 0700 parent** as isolated VM supervisor. Both destination directories must not yet exist; their parents must be root-owned and non-writable by client identities. Set `--workspace-gid` to only the dedicated synthetic shared group. No physical deployment done by DOT.

```sh
python3 -m integrations.journal_trial run \
  --private /isolated-private/new-trial \
  --shared /isolated-shared/new-trial \
  --clients /isolated-private/clients.json \
  --workspace-gid 1200 --timeout 300 \
  --authorized --offline-vm-confirmed
```

Runner creates fresh private per-case journal + owner token, writable synthetic Git workspace, restricted per-client profiles with credentials and independent scope grants, started observation process and separate read RPC server + evidence proxy, executes first/second only within synthetic workspace, stops its own processes in finally and writes report JSON. No existing files/projects overwritten. Do not copy logs/expected.json/owner credential to client workstation or provider. If socket is unsupported or app-not-found, typed failure/`INCOMPLETE`; no policy bypass or paid fallback. If an app finishes too quickly to force interrupt, rerun with fresh test root, report the failed interruption; do not delete results or fabricate a crash.

The `--authorized` switch itself is not a permission, and `--offline-vm-confirmed` is not technical egress verification; evaluator records actual containment separately. The harness is not installed/deployed on the user's actual system, and live OS-separated/Unix socket/model run remains a future gate. Do not present candidate output as real-client PASS without independent qualification.
