#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
case "${1-}" in
  "") ;;
  --require-ipc) export UAM_REQUIRE_SOCKET=1 UAM_REQUIRE_JOURNAL_SOCKET=1 ;;
  *) echo "Usage: scripts/check.sh [--require-ipc]" >&2; exit 2 ;;
esac
export PYTHONDONTWRITEBYTECODE=1
python3 - <<'PY'
import sqlite3, sys
print("Python", sys.version.split()[0], "SQLite", sqlite3.sqlite_version)
with sqlite3.connect(":memory:") as db:
    db.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
    db.execute("INSERT INTO t VALUES ('тест test')")
    assert db.execute("SELECT COUNT(*) FROM t WHERE t MATCH 'тест'").fetchone()[0] == 1
PY
python3 -m uam --version
python3 -m unittest discover -s tests -v
