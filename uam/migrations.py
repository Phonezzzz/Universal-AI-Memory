"""Explicit offline v1 -> v2 migration. Never automatically migrate a live DB.

Stop all v1 writers/servers first. Original verified snapshot remains untouched;
scoped grants are revoked and must be explicitly reissued after migration.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import hashlib
import os
import sqlite3
import stat
import sys

from . import backup
from .store import MIGRATION_V2, Store, StoreError, now, dumps


def migrate_database(path: Path, *, revoke_grants=True, expected_source_sha256=None):
    """Migrate validated, offline DB transactionally; caller owns service lock.

    This is also used on a private copied v1 restore stage; no agent RPC.
    """
    path=Path(path).absolute()
    if backup._database_metadata(path)["schema"]["user_version"]!=1:
        raise backup.BackupError("migration requires exact validated v1 schema")
    c=sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,timeout=5)
    try:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA synchronous=FULL")
        c.execute("BEGIN EXCLUSIVE")
        if c.execute("PRAGMA user_version").fetchone()!=(1,):
            raise backup.BackupError("v1 schema changed before migration")
        if expected_source_sha256 is not None and backup._sha_size(path)[0]!=expected_source_sha256:
            raise backup.BackupError("source changed after snapshot; stop all writers and retry with new backup")
        # Do not use executescript: it can implicitly commit the caller's transaction.
        for statement in MIGRATION_V2.split(";"):
            if statement.strip(): c.execute(statement)
        revoked=0
        if revoke_grants:
            revoked=c.execute("DELETE FROM grants").rowcount
        c.execute("INSERT INTO audit(principal,action,scope,body,created_at) VALUES(?,?,?,?,?)",
                  ("owner","schema/migrate","owner",dumps({"from":1,"to":2,"revoked_grants":revoked,"dependency_inference":False}),now()))
        if c.execute("PRAGMA foreign_key_check").fetchone() or backup._schema_digest(c)!=backup._trusted_schema_digest(2):
            raise backup.BackupError("migrated schema/integrity mismatch")
        c.commit()
    except BaseException:
        c.rollback();raise
    finally:
        c.close()
    backup._sync(path)
    return {"schema_version":2,"revoked_grants":revoked}


def migrate(root, destination):
    root=Path(root).absolute();destination=Path(destination).absolute()
    st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)&0o077:
        raise backup.BackupError("migration requires private owner-controlled root")
    path=root/backup.DB
    if backup._database_metadata(path)["schema"]["user_version"]!=1:
        raise backup.BackupError("source must be exact v1; no automatic migration")
    if any((root/(backup.DB+suffix)).exists() for suffix in ('-journal','-wal','-shm')):
        raise backup.BackupError("active SQLite sidecar; stop writers and verify state")
    original_sha=backup._sha_size(path)[0]
    snapshot=backup.create_backup(root,destination)
    backup.verify_backup(destination)
    if backup._sha_size(path)[0]!=original_sha:
        raise backup.BackupError("source changed during backup; original snapshot retained")
    result=migrate_database(path,expected_source_sha256=original_sha)
    Store(root)
    return {"status":"migrated","backup_manifest":snapshot["manifest"],**result,"required":"explicitly review and reissue scoped grants; no automatic authority transfer"}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",required=True);p.add_argument("--backup",required=True)
    p.add_argument("--writers-stopped",action="store_true",required=True,help="Owner attests all live v1 writers stopped")
    a=p.parse_args(argv)
    try:
        print(json.dumps({"ok":True,"result":migrate(a.root,a.backup)},ensure_ascii=False));return 0
    except (backup.BackupError,StoreError,OSError,sqlite3.Error):
        print(json.dumps({"ok":False,"error":{"code":"MIGRATION_REFUSED","message":"Migration not confirmed; inspect local state and preserved backup before retry"}}));return 1


if __name__=="__main__":raise SystemExit(main())
