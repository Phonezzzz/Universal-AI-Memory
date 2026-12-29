"""Integration and adversarial tests of SQLite snapshot/restore quarantine."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from uam import backup
from uam.backup import BackupError, create_backup, restore_backup, verify_backup
from uam.store import Store, StoreError


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class UnsafeSimulator:
    """A deliberately non-idempotent synthetic external destination."""
    def __init__(self, path: Path):
        self.path = path
        with sqlite3.connect(path) as c:
            c.execute("CREATE TABLE effects(op TEXT, key TEXT, payload TEXT, receipt TEXT)")

    def effect(self, intent: dict) -> str:
        # This is the test harness's explicit simulator action, not UAM dispatch.
        assert intent["newly_recorded"] and intent["dispatch_authorized"] is False
        with sqlite3.connect(self.path) as c:
            receipt = f'effect-{c.execute("SELECT count(*) FROM effects").fetchone()[0] + 1}'
            c.execute("INSERT INTO effects VALUES(?,?,?,?)",
                      (intent["op_id"], intent["idempotency_key"],
                       intent["payload_sha256"], receipt))
            return receipt

    def count(self) -> int:
        with sqlite3.connect(self.path) as c:
            return c.execute("SELECT count(*) FROM effects").fetchone()[0]

    def observe(self, intent: dict) -> dict:
        with sqlite3.connect(self.path) as c:
            rows = c.execute("SELECT op,key,payload,receipt FROM effects WHERE op=?",
                             (intent["op_id"],)).fetchall()
        if len(rows) != 1 or rows[0][:3] != (intent["op_id"], intent["idempotency_key"],
                                             intent["payload_sha256"]):
            raise ValueError("ambiguous simulator observation")
        op_id, key, payload, receipt = rows[0]
        return {"source": "isolated SQLite simulator verified readback",
                "op_id": op_id, "idempotency_key": key,
                "payload_sha256": payload, "receipt": receipt}


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="uam-backup-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.live = self.root / "live"
        self.bundle = self.root / "bundle"
        self.recovered = self.root / "recovered"
        self.store = Store(self.live, create=True)
        self.store.call("owner", "project/create",
                        {"id": "p", "title": "Synthetic", "description": "Fixture"})
        self.store.call("owner", "task/create",
                        {"id": "t", "project": "p", "title": "Проверка",
                         "goal": "Обработать CSV", "criteria": ["Точная сумма"],
                         "limits": ["Только синтетические данные"],
                         "next_step": "Read fixture", "last_result": "checkpoint 0"})

    def card(self, store=None):
        return (store or self.store).call("owner", "task/get", {"id": "t"})

    def op_args(self, store=None, op="op-1"):
        return {"id": "t", "expected_epoch": self.card(store)["state_epoch"],
                "op_id": op, "kind": "synthetic", "idempotency_key": "test-key-" + op,
                "description": "Record synthetic effect once"}

    def grant(self, principal, permission):
        return self.store.call("owner", "access/grant",
                               {"principal": principal, "scope": "p",
                                "permission": permission})

    def add_artifact(self):
        data = "строка,✓\nA,2".encode() + b"\x00\xff"
        art = self.store.call("owner", "artifact/put",
                              {"id": "t", "expected_epoch": self.card()["state_epoch"],
                               "name": "fixture.csv", "source": "synthetic",
                               "data_b64": base64.b64encode(data).decode()})
        return art["sha256"], data

    def denied(self, code, call):
        with self.assertRaises(StoreError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def test_snapshot_private_exact_bytes_and_no_auth(self):
        digest, raw = self.add_artifact()
        self.grant("old-client", "read")
        self.grant("old-client", "write")
        fake = b"synthetic-auth-file-should-never-copy"
        (self.live / "auth.json").write_bytes(fake)
        before = sha(self.live / backup.DB)

        result = create_backup(self.live, self.bundle)
        self.assertEqual(result["status"], "backup_verified")
        self.assertEqual(result["manifest"]["counts"]["artifacts"], 1)
        self.assertEqual(result["manifest"]["counts"]["grants"], 2)
        self.assertEqual(sha(self.live / backup.DB), before, "source changed")
        self.assertEqual(set(p.name for p in self.bundle.iterdir()), {backup.DB, backup.MANIFEST})
        self.assertNotIn(fake, (self.bundle / backup.DB).read_bytes())
        self.assertEqual(stat.S_IMODE(self.bundle.stat().st_mode), 0o700)
        for file in self.bundle.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        verified = verify_backup(self.bundle)
        self.assertFalse(verified["authenticated"])
        self.assertEqual(verified["manifest"], result["manifest"])
        bundle_before = {p.name: sha(p) for p in self.bundle.iterdir()}
        restored = restore_backup(self.bundle, self.recovered)
        self.assertTrue(restored["quarantined"])
        self.assertEqual(restored["historical_grants_revoked"], 2)
        self.assertFalse(restored["release_supported"])
        self.assertEqual(bundle_before, {p.name: sha(p) for p in self.bundle.iterdir()})
        self.assertEqual(set(p.name for p in self.recovered.iterdir()), {backup.DB})
        self.assertEqual(stat.S_IMODE(self.recovered.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.recovered / backup.DB).stat().st_mode), 0o600)
        recovered = Store(self.recovered)
        with sqlite3.connect(self.recovered / backup.DB) as c:
            audit = json.loads(c.execute(
                "SELECT body FROM audit WHERE action='restore/quarantine' ORDER BY seq DESC LIMIT 1"
            ).fetchone()[0])
        self.assertEqual(audit["snapshot_sha256"], restored["snapshot_sha256"])
        self.assertEqual(audit["revoked_grants"], 2)
        got = recovered.call("owner", "artifact/get", {"id": "t", "sha256": digest})
        self.assertEqual(base64.b64decode(got["data_b64"]), raw)
        self.assertEqual(self.card(recovered)["goal"], "Обработать CSV")
        self.denied("NOT_FOUND_OR_DENIED",
                    lambda: recovered.call("old-client", "task/get", {"id": "t"}))
        self.denied("RESTORE_QUARANTINE",
                    lambda: recovered.call("old-client", "task/checkpoint",
                                           {"id": "t", "expected_epoch": self.card(recovered)["state_epoch"],
                                            "changes": {"status": "active"}}))
        # Read access only can be explicitly reissued; old grants do not revive.
        self.denied("RESTORE_QUARANTINE",
                    lambda: recovered.call("owner", "access/grant",
                                           {"principal": "new-client", "scope": "p", "permission": "write"}))
        recovered.call("owner", "access/grant",
                       {"principal": "new-client", "scope": "p", "permission": "read"})
        self.assertTrue(recovered.call("new-client", "task/get", {"id": "t"})["quarantined"])

    def test_restore_predates_intent_and_effect_no_replay(self):
        """Reproduce the GPT failure: snapshot has *no* op row before the effect."""
        simulator = UnsafeSimulator(self.root / "simulator.sqlite")
        create_backup(self.live, self.bundle)
        args = self.op_args()
        intent = self.store.call("owner", "operation/intent", args)
        simulator.effect(intent)
        self.assertEqual(simulator.count(), 1)
        self.assertEqual(self.card()["unknown_operations"][0]["op_id"], "op-1")
        restored = restore_backup(self.bundle, self.recovered)
        self.assertEqual(restored["known_unknown_operations"], 0)
        self.assertFalse(restored["external_completeness_verified"])
        recovered = Store(self.recovered)
        self.assertEqual(self.card(recovered)["operations"], [])
        self.assertTrue(self.card(recovered)["quarantined"])
        # If a stale restored intent were accepted, the deliberately non-idempotent
        # simulator would perform a second effect. It must not be accepted.
        def retry(op_id):
            accepted = recovered.call("owner", "operation/intent", self.op_args(recovered, op_id))
            simulator.effect(accepted)
        self.denied("RESTORE_QUARANTINE", lambda: retry("op-1"))
        self.denied("RESTORE_QUARANTINE", lambda: retry("unseen-new-intent"))
        self.assertEqual(simulator.count(), 1)
        self.denied("RESTORE_QUARANTINE",
                    lambda: recovered.call("owner", "task/checkpoint",
                                           {"id": "t", "expected_epoch": self.card(recovered)["state_epoch"],
                                            "changes": {"next_step": "retry"}}))
        # Reopening process does not remove quarantine.
        self.assertTrue(Store(self.recovered).call("owner", "status", {})["quarantined"])

    def test_known_unknown_receipt_requires_owner_and_exact_observation(self):
        simulator = UnsafeSimulator(self.root / "simulator.sqlite")
        self.grant("old-agent", "verify")
        intent = self.store.call("owner", "operation/intent", self.op_args())
        receipt = simulator.effect(intent)
        create_backup(self.live, self.bundle)
        restored = restore_backup(self.bundle, self.recovered)
        self.assertEqual(restored["known_unknown_operations"], 1)
        recovered = Store(self.recovered)
        card = self.card(recovered)
        self.assertEqual(card["unknown_operations"][0]["op_id"], "op-1")
        proof = simulator.observe(intent)
        args = {"id": "t", "expected_epoch": card["state_epoch"], "op_id": "op-1",
                "receipt": receipt, "proof": proof}
        self.denied("RESTORE_QUARANTINE",
                    lambda: recovered.call("old-agent", "operation/reconcile", args))
        self.denied("RECEIPT_MISMATCH",
                    lambda: recovered.call("owner", "operation/reconcile",
                                           {**args, "proof": {**proof, "payload_sha256": "0"*64}}))
        observed = recovered.call("owner", "operation/reconcile", args)
        self.assertEqual(observed["state"], "confirmed")
        self.assertEqual(observed["receipt"], receipt)
        self.assertEqual(simulator.count(), 1)
        self.assertEqual(self.card(recovered)["unknown_operations"], [])
        self.denied("RESTORE_QUARANTINE",
                    lambda: recovered.call("owner", "operation/intent", self.op_args(recovered, "op-2")))

    def test_snapshot_consistent_during_real_concurrent_writer(self):
        started = threading.Event()
        stopped = threading.Event()
        errors = []

        def writer():
            try:
                local = Store(self.live)
                for i in range(1, 41):
                    current = self.card(local)["state_epoch"]
                    local.call("owner", "task/checkpoint",
                               {"id": "t", "expected_epoch": current,
                                "changes": {"last_result": f"checkpoint {i}",
                                            "next_step": f"step {i}"}})
                    started.set()
            except BaseException as exc:
                errors.append(exc)
            finally:
                stopped.set()

        thread = threading.Thread(target=writer)
        thread.start()
        self.assertTrue(started.wait(10))
        try:
            create_backup(self.live, self.bundle)
        finally:
            thread.join(15)
        self.assertTrue(stopped.is_set())
        self.assertEqual(errors, [])
        verify_backup(self.bundle)
        restore_backup(self.bundle, self.recovered)
        card = self.card(Store(self.recovered))
        i = card["state_epoch"] - 1
        self.assertGreaterEqual(i, 1)
        self.assertLessEqual(i, 40)
        self.assertEqual(card["last_result"], f"checkpoint {i}")
        self.assertEqual(card["next_step"], f"step {i}")
        self.assertEqual(self.card()["state_epoch"], 41)

    def test_corruption_rejects_restore_and_no_partial_destination(self):
        create_backup(self.live, self.bundle)
        with (self.bundle / backup.DB).open("ab") as out:
            out.write(b"corruption")
        with self.assertRaises(BackupError):
            verify_backup(self.bundle)
        with self.assertRaises(BackupError):
            restore_backup(self.bundle, self.recovered)
        self.assertFalse(self.recovered.exists())
        self.assertEqual(list(self.root.glob(".uam-stage-*")), [])

    def rehash_manifest(self):
        path = self.bundle / backup.MANIFEST
        manifest = json.loads(path.read_text())
        manifest["database"]["sha256"] = sha(self.bundle / backup.DB)
        manifest["database"]["bytes"] = (self.bundle / backup.DB).stat().st_size
        path.write_text(json.dumps(manifest), encoding="utf-8")

    def test_artifact_corruption_with_valid_outer_hash_rejected(self):
        digest, data = self.add_artifact()
        create_backup(self.live, self.bundle)
        with sqlite3.connect(self.bundle / backup.DB) as c:
            c.execute("UPDATE artifacts SET data=? WHERE sha256=?", (b"X"*len(data), digest))
        self.rehash_manifest()
        with self.assertRaisesRegex(BackupError, "artifact hash or length"):
            verify_backup(self.bundle)
        with self.assertRaises(BackupError):
            restore_backup(self.bundle, self.recovered)
        self.assertFalse(self.recovered.exists())

    def test_schema_tamper_with_valid_outer_hash_rejected(self):
        create_backup(self.live, self.bundle)
        with sqlite3.connect(self.bundle / backup.DB) as c:
            c.execute("CREATE TABLE extra(message TEXT)")
            new_schema = backup._schema_digest(c)
        self.rehash_manifest()
        path = self.bundle / backup.MANIFEST
        manifest = json.loads(path.read_text())
        manifest["schema"]["sha256"] = new_schema
        path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(BackupError, "schema does not match"):
            verify_backup(self.bundle)

    def test_invalid_operation_identity_with_valid_outer_hash_rejected(self):
        simulator = UnsafeSimulator(self.root / "simulator.sqlite")
        intent = self.store.call("owner", "operation/intent", self.op_args())
        receipt = simulator.effect(intent)
        self.store.call("owner", "operation/reconcile",
                        {"id": "t", "expected_epoch": self.card()["state_epoch"],
                         "op_id": "op-1", "receipt": receipt, "proof": simulator.observe(intent)})
        create_backup(self.live, self.bundle)
        with sqlite3.connect(self.bundle / backup.DB) as c:
            c.execute("UPDATE operations SET description='tampered' WHERE op_id='op-1'")
        self.rehash_manifest()
        with self.assertRaisesRegex(BackupError, "operation payload digest mismatch"):
            verify_backup(self.bundle)

    def test_invalid_receipt_identity_with_valid_outer_hash_rejected(self):
        simulator = UnsafeSimulator(self.root / "simulator.sqlite")
        intent = self.store.call("owner", "operation/intent", self.op_args())
        receipt = simulator.effect(intent)
        self.store.call("owner", "operation/reconcile",
                        {"id": "t", "expected_epoch": self.card()["state_epoch"],
                         "op_id": "op-1", "receipt": receipt, "proof": simulator.observe(intent)})
        create_backup(self.live, self.bundle)
        with sqlite3.connect(self.bundle / backup.DB) as c:
            c.execute("UPDATE operations SET receipt='other-receipt' WHERE op_id='op-1'")
        self.rehash_manifest()
        with self.assertRaisesRegex(BackupError, "operation receipt proof identity mismatch"):
            verify_backup(self.bundle)

    def test_missing_event_even_with_valid_outer_hash_rejected(self):
        self.store.call("owner", "task/checkpoint",
                        {"id": "t", "expected_epoch": self.card()["state_epoch"],
                         "changes": {"next_step": "Read updated fixture"}})
        create_backup(self.live, self.bundle)
        with sqlite3.connect(self.bundle / backup.DB) as c:
            c.execute("DELETE FROM events WHERE task='t' AND state_epoch=1")
        self.rehash_manifest()
        with self.assertRaisesRegex(BackupError, "task event epochs are inconsistent"):
            verify_backup(self.bundle)

    def test_search_index_consistency_and_loss_detection(self):
        first = {"id": "old", "scope": "p", "kind": "decision", "title": "Старый план",
                 "text": "wait for file", "source": "synthetic"}
        self.store.call("owner", "knowledge/propose", first)
        self.store.call("owner", "knowledge/review", {"id": "old", "accept": True, "reason": "initial"})
        self.store.call("owner", "knowledge/propose", {
            **first, "id": "new", "title": "Новая версия", "text": "проверить CSV",
            "supersedes": "old"})
        self.store.call("owner", "knowledge/review", {"id": "new", "accept": True, "reason": "supersede"})
        create_backup(self.live, self.bundle)
        verify_backup(self.bundle)
        restore_backup(self.bundle, self.recovered)
        recovered = Store(self.recovered)
        results = recovered.call("owner", "knowledge/search", {"scope": "p", "query": "проверить"})
        self.assertEqual([r["id"] for r in results["results"]], ["new"])
        with sqlite3.connect(self.bundle / backup.DB) as c:
            c.execute("DELETE FROM knowledge_fts WHERE id='new'")
        self.rehash_manifest()
        with self.assertRaisesRegex(BackupError, "knowledge index disagrees"):
            verify_backup(self.bundle)

    def test_manifest_duplicate_key_and_extra_member(self):
        create_backup(self.live, self.bundle)
        path = self.bundle / backup.MANIFEST
        original = path.read_text()
        path.write_text(original.replace('"format":', '"format":"uam.sqlite-backup.v1","format":', 1))
        with self.assertRaises(BackupError):
            verify_backup(self.bundle)
        path.write_text(original)
        (self.bundle / "unexpected.json").write_text("{}")
        with self.assertRaises(BackupError):
            verify_backup(self.bundle)

    def test_symlink_and_fifo_members_fail_closed(self):
        create_backup(self.live, self.bundle)
        db = self.bundle / backup.DB
        db.rename(self.root / "db")
        db.symlink_to(self.root / "db")
        with self.assertRaises(BackupError):
            verify_backup(self.bundle)
        db.unlink()
        os.mkfifo(db)
        with self.assertRaises(BackupError):
            verify_backup(self.bundle)

    def test_existing_destination_not_overwritten(self):
        create_backup(self.live, self.bundle)
        self.recovered.mkdir()
        (self.recovered / "sentinel").write_text("do not remove")
        with self.assertRaises(BackupError):
            restore_backup(self.bundle, self.recovered)
        self.assertEqual((self.recovered / "sentinel").read_text(), "do not remove")
        prior = sha(self.bundle / backup.DB)
        with self.assertRaises(BackupError):
            create_backup(self.live, self.bundle)
        self.assertEqual(sha(self.bundle / backup.DB), prior)
        dangling = self.root / "dangling"
        dangling.symlink_to(self.root / "missing")
        with self.assertRaises(BackupError):
            restore_backup(self.bundle, dangling)
        self.assertTrue(dangling.is_symlink())

    def test_publication_race_no_clobber_empty_directory(self):
        stage = self.root / "stage"
        stage.mkdir()
        (stage / "sentinel").write_text("staged")
        self.recovered.mkdir()
        # Simulate the destination appearing after the check. The kernel
        # RENAME_NOREPLACE, not just the precheck, must refuse to replace it.
        with patch.object(backup, "_path_not_exists", return_value=None):
            with self.assertRaisesRegex(BackupError, "already exists"):
                backup._publish(stage, self.recovered)
        self.assertEqual(list(self.recovered.iterdir()), [])
        self.assertEqual((stage / "sentinel").read_text(), "staged")

    def test_restore_of_quarantined_backup_remains_quarantined(self):
        create_backup(self.live, self.bundle)
        restore_backup(self.bundle, self.recovered)
        second = self.root / "second"
        result = create_backup(self.recovered, second)
        self.assertTrue(result["manifest"]["quarantined"])
        again = self.root / "again"
        restore_backup(second, again)
        self.assertTrue(Store(again).call("owner", "status", {})["quarantined"])


if __name__ == "__main__":
    unittest.main()
