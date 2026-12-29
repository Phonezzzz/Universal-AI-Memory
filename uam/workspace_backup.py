"""Offline derived-catalog backup, not authority or permission backup.

A bundle contains private bounded excerpts and Git-derived metadata. Keep it
private; SHA-256 detects corruption, not malicious replacement. Restore into a
new directory only, after independently verifying trusted backup provenance.
Uses Linux atomic no-clobber publication; no fallback to unsafe rename.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys

from .backup import (BackupError, _canonical_json, _exclusive_file, _publish,
                     _schema_digest, _sha_size, _stage, _sync)
from .workspace_catalog import SCHEMA, SCHEMA_VERSION

DB = "catalog.sqlite3"
MANIFEST = "manifest.json"
FORMAT = "uam.workspace-catalog.backup.v1"
MAX_MANIFEST = 4096
HASH = re.compile(r"[0-9a-f]{64}\Z")


def _canonical(path):
    p = Path(path).absolute()
    if p.resolve() != p:
        raise BackupError("noncanonical or symbolic path refused")
    return p


def _private(path, *, directory=False):
    st = path.lstat()
    if (st.st_uid != os.geteuid() or
            (not stat.S_ISDIR(st.st_mode) if directory else
             not stat.S_ISREG(st.st_mode) or st.st_nlink != 1) or
            stat.S_IMODE(st.st_mode) != (0o700 if directory else 0o600)):
        raise BackupError("expected an owner-only private regular file or directory")


def _validate(c):
    c.execute("PRAGMA trusted_schema=OFF")
    c.execute("PRAGMA foreign_keys=ON")
    if c.execute("PRAGMA user_version").fetchone() != (SCHEMA_VERSION,):
        raise BackupError("unsupported derived catalog schema version")
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(SCHEMA)
        expected = _schema_digest(reference)
    actual = _schema_digest(c)
    if actual != expected:
        raise BackupError("derived catalog schema does not match implementation")
    if c.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise BackupError("derived catalog integrity check failed")
    if c.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise BackupError("derived catalog reference check failed")
    if c.execute("SELECT id FROM catalog_meta").fetchall() != [(1,)]:
        raise BackupError("derived catalog metadata is missing")
    if c.execute("PRAGMA journal_mode").fetchone() != ("delete",):
        raise BackupError("derived catalog requires rollback journal")
    return actual


def _check_no_claims(c):
    if c.execute("SELECT 1 FROM jobs WHERE state='running' OR token IS NOT NULL OR "
                 "lease_until IS NOT NULL OR claim_path IS NOT NULL OR claim_commit IS NOT NULL LIMIT 1").fetchone():
        raise BackupError("unexpected inherited job claim in backup")


def _fence(c):
    # Claim tokens are process authority, not durable knowledge. Never preserve
    # them in backup; retain attempts and retryable jobs instead. Clear all claim
    # columns, including inconsistent values on non-running rows.
    c.execute("UPDATE jobs SET state=CASE WHEN state='running' THEN 'pending' ELSE state END,"
              "next_at=CASE WHEN state='running' THEN 0 ELSE next_at END,"
              "token=NULL,lease_until=NULL,claim_path=NULL,claim_commit=NULL")


def _connect(path, mode):
    return sqlite3.connect(path.as_uri()+"?mode="+mode, uri=True, timeout=10)


def _validate_file(path):
    _private(path)
    with closing(_connect(path,"ro")) as c:
        c.execute("PRAGMA query_only=ON")
        digest = _validate(c)
        _check_no_claims(c)
        return digest


def _verify(folder):
    _private(folder,directory=True)
    if {p.name for p in folder.iterdir()} != {DB,MANIFEST}:
        raise BackupError("unexpected or missing files in backup bundle")
    _private(folder/MANIFEST)
    with (folder/MANIFEST).open("rb") as stream:
        raw=stream.read(MAX_MANIFEST+1)
    if len(raw)>MAX_MANIFEST:
        raise BackupError("backup manifest exceeds bound")
    def strict_pairs(pairs):
        result={}
        for k,v in pairs:
            if k in result:
                raise BackupError("duplicate manifest field")
            result[k]=v
        return result
    m=json.loads(raw,object_pairs_hook=strict_pairs)
    required={"format","schema_version","schema_sha256","sha256","bytes","created_at"}
    if (not isinstance(m,dict) or set(m)!=required or m["format"]!=FORMAT or
            type(m["schema_version"]) is not int or m["schema_version"]!=SCHEMA_VERSION or
            type(m["bytes"]) is not int or m["bytes"]<=0 or
            any(not isinstance(m[key],str) or not HASH.fullmatch(m[key]) for key in ("sha256","schema_sha256")) or
            not isinstance(m["created_at"],str)):
        raise BackupError("invalid backup manifest")
    if datetime.fromisoformat(m["created_at"]).utcoffset() is None:
        raise BackupError("manifest timestamp requires timezone")
    path=folder/DB
    _private(path)
    if _sha_size(path)!=(m["sha256"],m["bytes"]):
        raise BackupError("backup database digest or length mismatch")
    if _validate_file(path)!=m["schema_sha256"]:
        raise BackupError("backup schema digest mismatch")
    if _sha_size(path)!=(m["sha256"],m["bytes"]):
        raise BackupError("backup changed during verification")
    return m


def _guard(function):
    # CLI errs without raw source/document data, syscall paths or SQL messages.
    from functools import wraps
    @wraps(function)
    def guarded(*args, **kwargs):
        try:
            return function(*args,**kwargs)
        except BackupError:
            raise
        except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
            raise BackupError("derived catalog backup operation failed") from exc
    return guarded


@_guard
def create_backup(db, destination):
    db, destination = _canonical(db), _canonical(destination)
    _private(db.parent,directory=True)
    _private(db)
    _private(destination.parent,directory=True)
    with _stage(destination) as stage:
        p=stage/DB
        with _exclusive_file(p):
            pass
        # SQLite online backup API holds a consistent snapshot; never copy live
        # files or their rollback journals. Normalize ephemeral claims on the
        # destination only. The live DB remains unchanged.
        with closing(_connect(db,"ro")) as src, closing(_connect(p,"rw")) as dst:
            src.execute("PRAGMA trusted_schema=OFF")
            src.backup(dst)
            digest=_validate(dst)
            dst.execute("PRAGMA secure_delete=ON")
            with dst:
                _fence(dst)
            # Repack the offline copy so old lease tokens cannot remain in
            # free pages/slack of the published SQLite snapshot.
            dst.execute("VACUUM")
        _sync(p)
        sha,size=_sha_size(p)
        m={"format":FORMAT,"schema_version":SCHEMA_VERSION,"schema_sha256":digest,
           "sha256":sha,"bytes":size,"created_at":datetime.now(timezone.utc).isoformat()}
        with _exclusive_file(stage/MANIFEST) as stream:
            stream.write(_canonical_json(m))
        _verify(stage)
        _publish(stage,destination)
    return m


@_guard
def verify_backup(backup_dir):
    return _verify(_canonical(backup_dir))


@_guard
def restore_backup(backup_dir,destination):
    folder,destination=_canonical(backup_dir),_canonical(destination)
    _private(destination.parent,directory=True)
    m=_verify(folder)
    with _stage(destination) as stage:
        p=stage/DB
        # Copy only the verified offline file, then independently verify exact
        # staged bytes to close the verify/copy accident window.
        from shutil import copyfileobj
        with (folder/DB).open("rb") as src, _exclusive_file(p) as dst:
            copyfileobj(src,dst,length=1024*1024)
        if _sha_size(p)!=(m["sha256"],m["bytes"]) or _validate_file(p)!=m["schema_sha256"]:
            raise BackupError("staged database differs from verified backup")
        with closing(_connect(p,"rw")) as c:
            with c:
                _fence(c)
                c.execute("UPDATE catalog_meta SET complete=0,errors=? WHERE id=1",
                          ('[{"code":"RESTORED_REQUIRES_FRESH_POLL"}]',))
            _validate(c)
            _check_no_claims(c)
        _sync(p)
        _publish(stage,destination)
    return {"restored":True,"complete":False,"non_authoritative":True,
            "source_sha256":m["sha256"],"schema_version":SCHEMA_VERSION}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    create=commands.add_parser("create")
    create.add_argument("--db",required=True)
    create.add_argument("--destination",required=True)
    verify=commands.add_parser("verify")
    verify.add_argument("--backup-dir",required=True)
    restore=commands.add_parser("restore")
    restore.add_argument("--backup-dir",required=True)
    restore.add_argument("--destination",required=True)
    args=parser.parse_args(argv)
    try:
        if args.command=="create": result=create_backup(args.db,args.destination)
        elif args.command=="verify": result=verify_backup(args.backup_dir)
        else: result=restore_backup(args.backup_dir,args.destination)
    except BackupError as exc:
        print(json.dumps({"ok":False,"error":str(exc)}),file=sys.stderr)
        return 1
    print(json.dumps({"ok":True,**result}))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
