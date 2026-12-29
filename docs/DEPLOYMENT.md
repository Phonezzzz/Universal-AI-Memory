> **Историческая основа v0.1.** Для текущего Local Project Journal и изменённых маршрутов UAM v0.2 сначала см. [LOCAL_PROJECT_JOURNAL.md](LOCAL_PROJECT_JOURNAL.md) и [V02-MEMORY.md](V02-MEMORY.md). Не считать старые ограничения или команды текущим rollout contract.

# Установка, запуск и удаление (Linux)

**Это подготовленная инструкция, не факт установки на компьютеры владельца.** До отдельного согласования не подключать их, не менять существующие настройки агентов и не переносить реальные данные. UAM не требует API-ключа LLM, платной подписки, GPU, интернета или глобальной установки пакетов. Linux/Unix socket; другие ОС, удалённый доступ и сетевой транспорт не квалифицированы.

## 1. Проверка среды

Распакуйте архив в отдельный новый каталог от обычного пользователя. Проверьте контрольные суммы релиза согласно корневому README. Не запускать файлы из непроверенного архива. Из корня исходников:

```sh
python3 --version
python3 - <<'PY'
import sqlite3, sys
print("Python:", sys.version)
print("Linked SQLite:", sqlite3.sqlite_version)
with sqlite3.connect(":memory:") as c:
    print("SQLite foreign keys supported:", c.execute("PRAGMA foreign_keys").fetchone() is not None)
    c.execute("CREATE VIRTUAL TABLE x USING fts5(text)")
    c.execute("INSERT INTO x VALUES (?)", ("проверка test",))
    print("FTS5:", c.execute("SELECT text FROM x WHERE x MATCH ?", ("проверка",)).fetchone())
PY
python3 -m uam --help
```

Используйте фактическую версию SQLite, связанную с Python, а не только вывод отдельной команды sqlite3. Проверка FTS5 нужна в сборках, где используется полнотекстовый поиск. Если отсутствует требуемый модуль/возможность, не подменять поведение незаметно. MVP рассчитан на стандартную библиотеку Python; точные версии тестируемой среды см. evidence. Перед переходом на WAL проверить версию и исправления дистрибутива, в частности [SQLite WAL reset](https://sqlite.org/wal.html#the_wal_reset_bug); не включать WAL самостоятельно ради «ускорения». Не хранить активный SQLite на сетевой FS или в синхронизируемой папке.

## 2. Синтетический smoke на одной машине, без изменения конфигов

Демонстрация одного UID проверяет функциональность, **не** изоляцию между OS-пользователями. В командах ниже используется Bash, cwd — корень проверенных исходников. Создаётся новый приватный временный каталог. Не указывайте путь существующего UAM/реальной БД.

```sh
umask 077
LAB="$(mktemp -d)"
mkdir -m 700 "$LAB/run"
python3 -m uam init --root "$LAB/state" --owner-token-file "$LAB/owner.token"
python3 -m uam serve --root "$LAB/state" --socket "$LAB/run/uam.sock" &
PID=$!
# Проверить, что новый процесс действительно поднял socket.
for ((i=0;i<50;i++)); do
    test -S "$LAB/run/uam.sock" && break
    kill -0 "$PID" 2>/dev/null || break
    sleep 0.1
done
test -S "$LAB/run/uam.sock" || { echo "service unavailable"; exit 1; }
export UAM_SOCKET="$LAB/run/uam.sock"
export UAM_PRINCIPAL=owner
export UAM_TOKEN_FILE="$LAB/owner.token"
python3 -m uam call status
```

Сохраните путь `LAB` и PID только вашего тестового процесса. В текущем окружении вывод содержит служебные данные, а не токены. Для создания синтетических проекта и задачи см. [API.md](API.md); [examples/obsidian-vault](../examples/obsidian-vault/) — пример структуры, не содержимое вашей БД. Сгенерируйте обычную identity и отдельный токен:

```sh
python3 -m uam token-issue --root "$LAB/state" --principal agent-a --token-file "$LAB/agent-a.token"
# Владелец отдельно выдаёт права на проект после project/create:
python3 -m uam call access/grant --args '{"principal":"agent-a","scope":"demo","permission":"read"}'
python3 -m uam call access/grant --args '{"principal":"agent-a","scope":"demo","permission":"write"}'
UAM_PRINCIPAL=agent-a UAM_TOKEN_FILE="$LAB/agent-a.token" \
    python3 -m uam call task/get --args '{"id":"T-DEMO-001"}'
```

Не передавайте значение токена параметром командной строки, не открывайте/печатывайте его содержимое. В поставленной cloud test среде создание AF_UNIX socket было явно запрещено; обязательная проверка на разрешённом target: UAM_REQUIRE_SOCKET=1 python -m unittest discover -s tests -p test_transport.py -v. Не обходить отказ внешним listener. Подробнее: [TRANSPORT evidence](../evidence/TRANSPORT.md).
После smoke, при желании проверить [резервирование](RECOVERY.md), затем остановите **только** созданный вами PID (не запускайте `killall` или процесс по неточному имени):

```sh
kill "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
unset UAM_SOCKET UAM_PRINCIPAL UAM_TOKEN_FILE
printf 'Приватный тестовый каталог остался: %s\n' "$LAB"
```

Не удаляйте каталог автоматически: в нём могут быть необходимые доказательства и резервная копия. Убедитесь, что путь принадлежит именно этому тесту, затем удалите его обычным файловым менеджером/точной вручную подтверждённой командой.

## 3. Изолированная локальная конфигурация (план будущего пилота)

До реального ввода данных владелец подтверждает план, реальные OS-пользователи и клиентские приложения. Не запускать следующие команды автоматически. Предполагается Linux с локальными учётными записями, без sudo/root у процессов обычных агентов. Один отдельно выделенный непривилегированный service-user, например `uam-svc`, с каталогом состояния 0700 и private token registry. Каталог создания token file должен быть private 0700 соответствующему UID и находиться вне state root. Отдельная group, например `uam-clients`, для доступа к socket; в группе только разрешённые OS-аккаунты. Не переносить state root в shared group.

Пример **целевой** структуры:

```text
/opt/uam-mvp/                         # проверенные исходники, не agent-writable
/var/lib/uam/state/                   # uam-svc only, 0700
    state.sqlite3                     # 0600
    auth.json                         # 0600, hashes, only under service
    auth.lock                         # private
/run/uam/                             # uam-svc:uam-clients 2750
    uam.sock                          # 0660; group access, no group write to dir
/home/<client-user>/.local/share/uam/
    token                             # owned by that identity, 0600/0400
/private-owner-staging/               # owner credentials, not model-accessible
```

Приватный state root должен принадлежать effective UID сервиса. Код/конфигурация сервиса не доступны ordinary agent на запись. Каталог socket должен быть отдельным, владелец сервиса, setgid/group разрешение на проход, **без** group write. Socket создаётся с mode 0660; group должна наследоваться от корректного родительского каталога. Не размещать socket в общем writable /tmp непосредственно, не выдавать world access. При перезапуске сервер не должен перетирать произвольный уже существующий путь; проверьте, что процесс остановлен, и удалите только его известный stale socket вручную.

Выделенный оператор выполняет от service UID:
- `python3 -m uam init --root ... --owner-token-file ...` на новом root; сохранить owner token закрытым от агентов.
- `python3 -m uam token-issue --root ... --principal ... --token-file ...` для каждой identity отдельно. Передача с защищённой локальной staging-директории производится доверенным оператором в приватный каталог конкретного OS-пользователя; сверить UID и mode, не отправлять через чат и не использовать общую учётную запись.
- `python3 -m uam serve --root /var/lib/uam/state --socket /run/uam/uam.sock --socket-mode 0660`.
- Owner через private CLI отдельно выдаёт ограниченные scope grants (без `verify` для обычного writer). Действие транспортного credential без выдачи scope недостаточно.
- Для отзыва через RPC `access/revoke` на нужный scope, для полной инвалидизации credential от service UID `python3 -m uam token-revoke --root ... --principal ...`. Для ротации `token-issue ... --rotate` с новым token-file. Не печатать старое/новое значение.

### Подготовка systemd, только как будущая конфигурация

В systemd можно использовать unit с `User=uam-svc`, `Group=uam-clients` (либо нужная отдельная группа для socket через защищённый runtime-dir), `UMask=0077`, `WorkingDirectory=/opt/uam-mvp`, `ExecStart=/usr/bin/python3 -m uam serve --root /var/lib/uam/state --socket /run/uam/uam.sock --socket-mode 0660`, `NoNewPrivileges=yes`, `PrivateTmp=yes` и read-only кодом. Получение/создание runtime directory и его setgid после reboot зависит от выбранного Linux-дистрибутива; должен делать доверенный оператор или проверенная systemd-конфигурация, не агент. Unit **не поставлен в активную систему и не квалифицирован**, готовить/включать его только после отдельного решения.

Перед эксплуатацией проверить двумя настоящими OS-identity:
1. Успешная авторизация каждого scope через socket, запись только по ожидаемой epoch.
2. Запрет чтения файлов state/auth и чужого token напрямую; ordinary identity не может заменить socket или код.
3. Ошибка для поддельного principal с чужим token и для revoked token.
4. Чужой scope/owner facts, search и artifact-by-hash недоступны; независимая проверка после рестарта.
5. Владельцу доступен снимок и карантинный restore, ordinary agents туда не имеют старого доступа.

Два приложения с одним UID и общим домашним каталогом могут читать чужие файлы, в том числе токены. Это не пригодная security-конфигурация для личных данных.

## 4. Хост и измерение ресурсов

Архитектура рассчитана на один локальный Linux-хост без обязательных GPU, облачных сервисов или векторной БД. Производительность на реальном целевом оборудовании требует отдельной проверки.

## 5. Удаление и откат

Сначала остановить известный экземпляр сервиса, отключить только его собственный unit (если создан при одобренном deployment), отозвать выданные тестовые credentials, очистить тестовые client adapters/переменные. Не изменять существующие общие конфиги Codex/OpenCode и других агентов. Сохранить утверждённые snapshot и portable exports, затем удалить только подтверждённый новый проектный каталог/данные по решению Owner. Удаление рабочего файла не гарантирует удаление резервных копий, логов или ранее переданного контекста. Учётные записи OS и группы удаляются только при отдельном подтверждении и проверке, что они служили исключительно UAM. Нет global install, который нужно массово откатывать.
