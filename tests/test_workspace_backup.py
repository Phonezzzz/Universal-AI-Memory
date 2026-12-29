"""Derived catalog backup tests: real SQLite, synthetic documents only."""
from pathlib import Path
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing

from uam.workspace_catalog import Catalog, SCHEMA_VERSION
from uam.workspace_backup import create_backup, verify_backup, restore_backup, BackupError, DB, MANIFEST


def doc(text):
    raw=text.encode()
    return {"path":"projects/a/note.md", "project":"a", "blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(), "author":"Synthetic", "date":"2026-12-29T10:00:00+00:00", "text":text}


def snap(n, text):
    return {"repo":"test/knowledge", "commit":f"{n:040x}", "observed_at":f"2026-12-29T10:{n:02}:00+00:00", "documents":[doc(text)], "errors":[]}


class WorkspaceBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/DB
        self.catalog=Catalog(self.path, create=True)
        self.catalog.reconcile(snap(1,"Initial proposal"))
        self.catalog.reconcile(snap(2,"Second proposal"))
        self.job=self.catalog.next_job()
        self.backup=self.root/"backup"
        self.restore=self.root/"restore"

    def test_roundtrip_revisions_jobs_fenced_and_fresh_poll(self):
        create_backup(self.path,self.backup)
        manifest=verify_backup(self.backup)
        self.assertEqual(manifest["schema_version"],SCHEMA_VERSION)
        self.assertEqual(self.backup.stat().st_mode & 0o777,0o700)
        for name in (DB, MANIFEST):
            self.assertEqual((self.backup/name).stat().st_mode & 0o777,0o600)
        self.assertEqual(set(p.name for p in self.backup.iterdir()),{DB,MANIFEST})
        # Original working catalog unchanged, no token in backup.
        with closing(sqlite3.connect(self.path)) as c:
            self.assertEqual(c.execute("select token from jobs where id=?",(self.job["id"],)).fetchone()[0],self.job["token"])
        with closing(sqlite3.connect(self.backup/DB)) as c:
            self.assertEqual(c.execute("select token from jobs where id=?",(self.job["id"],)).fetchone()[0],None)
        self.assertFalse(self.job["token"].encode() in (self.backup/DB).read_bytes(),"claim token remains in snapshot pages")
        restore_backup(self.backup,self.restore)
        recovered=Catalog(self.restore/DB)
        status=recovered.status("a")
        self.assertFalse(status["complete"])
        self.assertEqual(status["history_revisions"],2)
        self.assertEqual(status["commit"],f"{2:040x}")
        self.assertFalse(recovered.fail_job(self.job,"OLD_TOKEN"))
        retried=recovered.next_job()
        self.assertEqual(retried["id"],self.job["id"])
        self.assertNotEqual(retried["token"],self.job["token"])
        self.assertEqual(retried["attempts"],self.job["attempts"]+1)
        self.assertTrue(recovered.fail_job(retried,"RETRY_TEST"))
        recovered.reconcile(snap(3,"Second proposal"))
        self.assertTrue(recovered.status("a")["complete"])

    def test_corruption_and_manifest_tamper_no_new_restore(self):
        create_backup(self.path,self.backup)
        with (self.backup/DB).open("ab") as fp:
            fp.write(b"tamper")
        with self.assertRaises(BackupError): verify_backup(self.backup)
        with self.assertRaises(BackupError): restore_backup(self.backup,self.restore)
        self.assertFalse(self.restore.exists())

    def test_malicious_extra_schema_with_updated_hash_rejected(self):
        create_backup(self.path,self.backup)
        p=self.backup/DB
        with closing(sqlite3.connect(p)) as c:
            c.execute("CREATE TABLE extra(secret TEXT)"); c.commit()
        m=json.loads((self.backup/MANIFEST).read_text())
        m["sha256"]=hashlib.sha256(p.read_bytes()).hexdigest()
        m["bytes"]=p.stat().st_size
        (self.backup/MANIFEST).write_text(json.dumps(m))
        with self.assertRaises(BackupError): verify_backup(self.backup)

    def test_destinations_and_symlink_refusal(self):
        create_backup(self.path,self.backup)
        with self.assertRaises(BackupError): create_backup(self.path,self.backup)
        self.restore.mkdir(mode=0o700)
        with self.assertRaises(BackupError): restore_backup(self.backup,self.restore)
        link=self.root/"linked"
        link.symlink_to(self.backup,target_is_directory=True)
        with self.assertRaises(BackupError): verify_backup(link)
        dangling=self.root/"dangling"
        dangling.symlink_to(self.root/"missing")
        with self.assertRaises(BackupError): restore_backup(self.backup,dangling)
        (self.backup/MANIFEST).chmod(0o644)
        with self.assertRaises(BackupError): verify_backup(self.backup)

    def test_cli_create_verify_restore_and_existing_refusal(self):
        def cli(*args):
            return subprocess.run([sys.executable,"-m","uam.workspace_backup",*args],capture_output=True,text=True)
        made=cli("create","--db",str(self.path),"--destination",str(self.backup))
        self.assertEqual(made.returncode,0,made.stderr)
        self.assertTrue(json.loads(made.stdout)["ok"])
        checked=cli("verify","--backup-dir",str(self.backup))
        self.assertEqual(checked.returncode,0,checked.stderr)
        restored=cli("restore","--backup-dir",str(self.backup),"--destination",str(self.restore))
        self.assertEqual(restored.returncode,0,restored.stderr)
        self.assertFalse(json.loads(restored.stdout)["complete"])
        denied=cli("restore","--backup-dir",str(self.backup),"--destination",str(self.restore))
        self.assertEqual(denied.returncode,1)
        self.assertFalse(json.loads(denied.stderr)["ok"])

    def test_incomplete_db_and_unapproved_sidecar(self):
        create_backup(self.path,self.backup)
        unrelated=self.backup/"foreign.sqlite3"
        unrelated.write_bytes(b"not part of bundle")
        with self.assertRaises(BackupError): verify_backup(self.backup)

if __name__=="__main__": unittest.main()
