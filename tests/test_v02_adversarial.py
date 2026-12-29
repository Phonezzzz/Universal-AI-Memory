"""Independent adversarial tests for v0.2; synthetic filesystem and state only.

These tests exercise actual interfaces rather than classifying fixture scripts as
real agent applications. They do not require a live Unix socket or model.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path


class JournalAdversarialTests(unittest.TestCase):
    def setUp(self):
        from journal.store import Journal
        self.tmp = tempfile.TemporaryDirectory(prefix="uam-v02-adversarial-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.workspace = self.base / "workspace"
        self.workspace.mkdir(mode=0o700)
        self.root = self.base / "journal"
        self.journal = Journal(self.root, create=True, config={
            "project_id": "project-a", "workspace_id": "workspace-a",
            "device_id": "device-a", "workspace_root": str(self.workspace),
            "project_name": "Synthetic project", "description": "Adversarial fixture",
            "device_name": "Synthetic device", "os": "Linux",
        })

    def sha(self, b: bytes):
        return hashlib.sha256(b).hexdigest()

    def snap(self, mapping: dict[str, bytes]):
        return {name: {"sha256": self.sha(data), "size": len(data)}
                for name, data in mapping.items()}

    def call(self, method, args=None, principal="owner"):
        return self.journal.call(principal, method, args or {})

    def rows(self, value):
        """Normalize common response envelopes without confusing semantic values."""
        if isinstance(value, list):
            return value
        for key in ("events", "items", "rows", "results"):
            if key in value and isinstance(value[key], list):
                return value[key]
        raise AssertionError(f"Expected a bounded event list, got keys {list(value)}")

    def test_incomplete_snapshot_must_not_infer_deleted_path(self):
        initial = self.journal.state()
        self.journal.reconcile(self.snap({"keep.txt": b"safe", "unseen.txt": b"not deleted"}), {},
                               complete=True, reason="initial", expected_epoch=initial["state_epoch"])
        epoch = self.journal.state()["state_epoch"]
        # Simulate a cap or permission failure, not a confirmed deletion.
        self.journal.reconcile(self.snap({"keep.txt": b"safe"}), {}, complete=False,
                               reason="partial", gap=True, expected_epoch=epoch)
        tail = self.rows(self.call("tail", {"limit": 100}))
        self.assertFalse(any(row.get("event_type") == "FILE_DELETED" and
                             "unseen.txt" in json.dumps(row) for row in tail))
        recovery = json.dumps(self.call("recover"), ensure_ascii=False).lower()
        self.assertTrue(any(word in recovery for word in ("gap", "incomplete", "unknown", "uncertain")),
                        "Incomplete observation must remain explicit in recovery")

    def test_stale_reconciliation_cannot_overwrite_new_snapshot(self):
        from journal.store import StoreError
        initial = self.journal.state()["state_epoch"]
        self.journal.reconcile(self.snap({"f.txt": b"new data"}), {}, complete=True,
                               reason="writer one", expected_epoch=initial)
        current = self.journal.state()
        with self.assertRaises(StoreError):
            self.journal.reconcile(self.snap({"f.txt": b"stale data"}), {}, complete=True,
                                   reason="stale observer", expected_epoch=initial)
        self.assertEqual(self.journal.state()["files"], current["files"])
        self.assertEqual(self.journal.state()["state_epoch"], current["state_epoch"])

    def test_default_deny_unknown_principal(self):
        from journal.store import StoreError
        for route in ("status", "tail", "search", "recover", "export"):
            with self.subTest(route=route), self.assertRaises(StoreError):
                self.call(route, {}, principal="unprovisioned-agent")

    def test_duplicate_event_identity_cannot_change_existing_event(self):
        from journal.store import StoreError
        event = {"event_id": "fixed-event-id", "event_type": "OPERATION_STARTED",
                 "source": "execution", "attribution": "observed", "status": "unknown",
                 "summary": "Synthetic operation started", "operation_id": "op-one"}
        self.journal.append([event])
        n = len(self.rows(self.call("tail", {"limit": 100})))
        self.journal.append([event])
        self.assertEqual(len(self.rows(self.call("tail", {"limit": 100}))), n)
        with self.assertRaises(StoreError):
            self.journal.append([{**event, "summary": "different event body"}])
        self.assertEqual(len(self.rows(self.call("tail", {"limit": 100}))), n)

    def test_recognizable_credential_shapes_refused_by_event_store(self):
        from journal.store import StoreError
        from journal.privacy import secret_like
        # Artificial shapes, no actual credentials or provider requests.
        values = ["AKIA" + "ABCDEFGHIJKLMNOP", "AIza" + "B" * 30,
                  "eyJ" + "A" * 12 + "." + "B" * 12 + "." + "C" * 12]
        for n, value in enumerate(values):
            self.assertTrue(secret_like(value))
            event = {"event_id": f"secret-shape-{n}", "event_type": "TOOL_EVENT",
                     "source": "client", "attribution": "asserted", "status": "observed",
                     "summary": value}
            with self.subTest(n=n), self.assertRaises(StoreError):
                self.journal.append([event])
            with self.subTest(n=n, metadata=True), self.assertRaises(StoreError):
                self.journal.append([{**event, "event_id": f"secret-meta-{n}", "summary": "Synthetic event", "details": {"label": value}}])
        raw = (self.root / "journal.sqlite3").read_bytes()
        for value in values:
            self.assertFalse(value.encode() in raw, "Recognizable credential-shaped data persisted in SQLite")

    def test_scanner_never_projects_linked_outside_or_secret_files(self):
        from journal.observer import scan_workspace
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "outside.txt").write_bytes(b"outside synthetic private text")
        (self.workspace / "allowed.txt").write_bytes(b"ordinary allowed content")
        (self.workspace / ".env").write_bytes(b"synthetic excluded credential file")
        (self.workspace / "mixed.txt").write_text("hello\napi_key=synthetic-fixture-key\n")
        (self.workspace / "scratch").mkdir()
        (self.workspace / "scratch" / "ignored.txt").write_text("ignored ordinary content")
        (self.workspace / ".uamignore").write_text("scratch/\n")
        os.symlink(outside, self.workspace / "escape-dir")
        os.symlink(outside / "outside.txt", self.workspace / "escape-file")
        os.link(outside / "outside.txt", self.workspace / "hardlink.txt")
        (self.workspace / ".git").write_text("gitdir: ../outside/.git\n")
        (outside / ".git").mkdir()
        (outside / ".git" / "HEAD").write_text("ref: refs/heads/private-branch\n")
        result = scan_workspace(self.workspace, expected_identity=self.journal.config()["workspace_identity"])
        if "workspace_or_policy_unavailable" in result.omissions:
            self.skipTest("Kernel sandbox does not permit required anchored scanner")
        self.assertIn("allowed.txt", result.files)
        self.assertEqual(set(result.files), {"allowed.txt"})
        self.assertIsNone(result.git)
        self.journal.reconcile(result.files, result.git, complete=result.complete,
                               gap=result.gap, omissions=result.omissions)
        raw = (self.root / "journal.sqlite3").read_bytes()
        for value in ("outside.txt", "escape-dir", "escape-file", "hardlink.txt", "mixed.txt", ".env",
                      "ignored.txt", "private-branch", "synthetic-fixture-key"):
            self.assertFalse(value.encode() in raw, "Excluded path or material entered persisted journal")
        self.assertFalse(self.sha(b"outside synthetic private text").encode() in raw,
                         "Hard-linked/outside file digest entered journal")

    def test_workspace_replacement_is_explicit_gap_never_rebind(self):
        from journal.observer import scan_workspace
        identity = self.journal.config()["workspace_identity"]
        (self.workspace / "allowed.txt").write_text("original")
        initial = scan_workspace(self.workspace, expected_identity=identity)
        if "workspace_or_policy_unavailable" in initial.omissions:
            self.skipTest("Kernel sandbox does not permit required anchored scanner")
        self.assertIn("allowed.txt", initial.files)
        original = self.base / "moved-original"
        self.workspace.rename(original)
        self.workspace.mkdir()
        (self.workspace / "replacement.txt").write_text("not the registered workspace")
        changed = scan_workspace(self.workspace, expected_identity=identity)
        self.assertFalse(changed.complete)
        self.assertTrue(changed.gap)
        self.assertFalse(changed.files)

    def test_scoped_agent_cannot_forge_observation_or_read_private_event(self):
        from journal.store import StoreError
        self.call("grant", {"principal": "worker", "permission": "write"})
        self.call("grant", {"principal": "reader", "permission": "read"})
        with self.assertRaises(StoreError):
            self.call("status", principal="worker")
        with self.assertRaises(StoreError):
            self.call("append", {"events": []}, principal="reader")
        event = {"event_id": "observed-fake", "event_type": "FILE_MODIFIED",
                 "source": "filesystem", "attribution": "observed", "status": "completed",
                 "summary": "Should not become observed", "agent_id": "owner"}
        with self.assertRaises(StoreError):
            self.call("append", {"events": [event]}, principal="worker")
        safe = {**event, "event_id": "asserted-event", "event_type": "TOOL_REPORTED"}
        self.call("append", {"events": [safe]}, principal="worker")
        self.journal.append([{"event_id": "private-event", "event_type": "OWNER_NOTE", "source": "owner",
                              "attribution": "owner_confirmed", "status": "informational",
                              "summary": "PrivateSyntheticMarker", "privacy_class": "private"}])
        rows = self.rows(self.call("tail", {"limit": 100}, principal="reader"))
        asserted = next(r for r in rows if r["event_id"] == "asserted-event")
        self.assertEqual(asserted["agent_id"], "worker")
        self.assertEqual(asserted["attribution"], "agent_asserted")
        self.assertEqual(asserted["source"], "client")
        for route,args in [("tail", {"limit":100}), ("search", {"query":"PrivateSyntheticMarker"}),
                           ("recover",{}), ("compact",{}), ("export",{"limit":100})]:
            result = self.call(route,args,principal="reader")
            self.assertNotIn("PrivateSyntheticMarker", json.dumps(result))
            self.assertNotIn("private-event", json.dumps(result))
        self.call("revoke", {"principal": "reader", "permission": "read"})
        with self.assertRaises(StoreError):
            self.call("recover", principal="reader")

    def test_compaction_and_pruning_preserve_unknown_operations(self):
        from journal.store import StoreError
        self.journal.reconcile(self.snap({"allowed.txt": b"before"}), {}, complete=True)
        event = {"event_id": "unknown-intent", "event_type": "EXECUTION_INTENT", "source": "execution",
                 "attribution": "observed", "status": "unknown", "summary": "Uncertain local operation",
                 "operation_id": "unknown-op", "task_id": "task-one"}
        intent = self.journal.begin_execution(event)
        self.assertTrue(intent["newly_recorded"])
        self.assertFalse(self.journal.begin_execution(event)["newly_recorded"])
        self.journal.reconcile(self.snap({"allowed.txt": b"after"}), {}, complete=True)
        compact = self.call("compact", {"limit": 100})
        self.assertFalse(compact["originals_deleted"])
        self.assertIn("unknown-op", json.dumps(compact["L3"]))
        self.assertIn("unknown-intent", json.dumps(compact["L0"]))
        self.assertTrue(compact["L2"]["no_semantic_inference"])
        latest = self.journal.state()["latest_seq"]
        self.call("grant", {"principal": "worker", "permission": "write"})
        with self.assertRaises(StoreError):
            self.call("retention", {"before_seq": latest+1, "confirm": True}, principal="worker")
        with self.assertRaises(StoreError):
            self.call("retention", {"before_seq": latest+1, "confirm": True})
        policy = self.call("retention")
        # Prune only earlier evidence, leaving unknown intent and current projection.
        self.call("retention", {"before_seq": policy["protected_before"], "confirm": True})
        recovery = self.call("recover")
        self.assertIn("unknown-op", json.dumps(recovery["unknown_operations"]))
        self.assertEqual(recovery["files"]["allowed.txt"]["sha256"], self.sha(b"after"))
        self.assertTrue(self.call("verify")["ok"])
        self.assertFalse(self.journal.begin_execution(event)["newly_recorded"])

    def test_corrupted_event_never_returned_as_normal_recovery_evidence(self):
        from journal.store import StoreError
        self.journal.append([{"event_id":"damage-fixture","event_type":"TOOL_EVENT","source":"client",
                              "attribution":"asserted","status":"observed","summary":"Original synthetic observation"}])
        with sqlite3.connect(self.root / "journal.sqlite3") as c:
            c.execute("UPDATE events SET summary='Corrupted synthetic observation' WHERE event_id='damage-fixture'")
        self.assertFalse(self.call("verify")["ok"])
        for route,args in [("recover",{}),("tail",{"limit":100}),("export",{"limit":100}),("compact",{})]:
            with self.subTest(route=route), self.assertRaises(StoreError):
                self.call(route,args)

    def test_corrupted_unknown_projection_never_hides_pending_intent(self):
        from journal.store import StoreError
        self.journal.begin_execution({"event_id":"damage-intent","event_type":"EXECUTION_INTENT","source":"execution",
                                      "attribution":"observed","status":"unknown","summary":"Synthetic pending intent",
                                      "operation_id":"unknown-op"})
        with sqlite3.connect(self.root / "journal.sqlite3") as c:
            c.execute("UPDATE operations SET state='completed' WHERE operation_id='unknown-op'")
        self.assertFalse(self.call("verify")["ok"])
        for route in ("recover", "compact"):
            with self.subTest(route=route), self.assertRaises(StoreError): self.call(route)

    def test_deleted_asserted_operation_projection_and_owner_intake_detected(self):
        from journal.store import StoreError
        self.call("task-set", {"task_id":"task-fixture","title":"Synthetic task","goal":"Inspect",
                               "criteria":["read evidence"],"limits":["local only"],"status":"active"})
        self.journal.append([{"event_id":"asserted-unknown","event_type":"CLIENT_OPERATION_STARTED","source":"client",
                              "attribution":"agent_asserted","status":"unknown","summary":"Synthetic pending assertion",
                              "agent_id":"worker","operation_id":"unknown-assertion"}])
        recovered=self.call("recover")
        self.assertEqual(recovered["task_selection"],"unique")
        self.assertIn("unknown-assertion",json.dumps(recovered["unknown_operations"]))
        with sqlite3.connect(self.root / "journal.sqlite3") as c:
            c.execute("DELETE FROM operations WHERE operation_id='unknown-assertion'")
            c.execute("DELETE FROM intake WHERE task_id='task-fixture'")
        self.assertFalse(self.call("verify")["ok"])
        for route in ("recover","compact"):
            with self.subTest(route=route), self.assertRaises(StoreError): self.call(route)


class MemoryV02AdversarialTests(unittest.TestCase):
    def setUp(self):
        from uam.store import Store
        self.tmp = tempfile.TemporaryDirectory(prefix="uam-v02-memory-review-")
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "state", create=True)
        for p in ("p", "private"):
            self.owner("project/create", {"id": p, "title": p, "description": "synthetic scope"})
        for permission in ("read", "write", "propose"):
            self.owner("access/grant", {"principal": "worker", "scope": "p", "permission": permission})

    def owner(self, method, args):
        return self.store.call("owner", method, args)

    def worker(self, method, args):
        return self.store.call("worker", method, args)

    def knowledge(self, kid, title, body, *, scope="p", supersedes=None):
        args = {"id": kid, "scope": scope, "kind": "decision", "title": title, "text": body,
                "source": "independent synthetic evidence", "confidence": "fact"}
        if supersedes is not None:
            args["supersedes"] = supersedes
        self.owner("knowledge/propose", args)
        self.owner("knowledge/review", {"id": kid, "accept": True, "reason": "synthetic review"})

    def create_task(self, tid, dependencies):
        return self.owner("task/create", {"id": tid, "project": "p", "title": "Task", "goal": "Observe",
                                         "criteria": ["Exact current decision"], "limits": ["No external effects"],
                                         "next_step": "Wait for evidence", "decision_ids": dependencies})

    def test_decision_supersession_stale_only_bound_task(self):
        from uam.store import StoreError
        self.knowledge("d-old", "Решение / legacy", "Old local option")
        affected = self.create_task("affected", ["d-old"])
        unrelated = self.create_task("unrelated", [])
        self.knowledge("d-new", "Решение / current", "Now wait for owner", supersedes="d-old")
        with self.assertRaises(StoreError) as err:
            self.worker("task/checkpoint", {"id": "affected", "expected_epoch": affected["state_epoch"],
                                           "changes": {"next_step": "stale action"}})
        self.assertIn(err.exception.code, {"STALE_EPOCH", "STALE_DECISION"})
        with self.assertRaises(StoreError):
            self.worker("operation/intent", {"id": "affected", "expected_epoch": affected["state_epoch"],
                     "op_id": "stale-op", "idempotency_key": "synthetic-stale", "kind": "synthetic",
                     "description": "Must refuse a stale dependent intent"})
        ok = self.worker("task/checkpoint", {"id": "unrelated", "expected_epoch": unrelated["state_epoch"],
                                            "changes": {"next_step": "Independent progress"}})
        self.assertGreater(ok["state_epoch"], unrelated["state_epoch"])
        current = self.worker("task/get", {"id": "affected"})
        self.assertNotEqual(current["next_step"], "stale action")
        self.assertIn("d-new", json.dumps(current))
        with self.assertRaises(StoreError):
            self.worker("task/dependencies/set", {"id": "affected", "expected_epoch": current["state_epoch"],
                                                "decision_ids": [], "reason": "worker may not remove owner binding"})
        rebound = self.owner("task/dependencies/set", {"id": "affected", "expected_epoch": current["state_epoch"],
                                                       "decision_ids": ["d-new"], "reason": "owner verified replacement"})
        with self.assertRaises(StoreError):
            self.worker("task/checkpoint", {"id": "affected", "expected_epoch": affected["state_epoch"],
                                           "changes": {"next_step": "stale after rebind"}})
        final = self.worker("task/checkpoint", {"id": "affected", "expected_epoch": rebound["state_epoch"],
                                               "changes": {"next_step": "Wait for owner"}})
        self.assertEqual(final["next_step"], "Wait for owner")

    def test_ranked_mixed_text_cursor_scope_privacy(self):
        from uam.store import StoreError
        for i in range(40):
            self.knowledge(f"a{i:02}", "Routine journal", "unrelated generic journal record")
        self.knowledge("z-important", "Локальный журнал continuity", "Scope-local current important decision")
        query = {"scope": "p", "query": "локальный журнал continuity journal", "limit": 7}
        first = self.worker("knowledge/search", query)
        ids = [row["id"] for row in first["results"]]
        self.assertIn("z-important", ids, "Relevant mixed-language decision should not be hidden by lexical IDs")
        self.assertTrue(first["has_more"])
        # Inaccessible corpus changes must neither perturb ordering nor invalidate cursor.
        for i in range(7):
            self.knowledge(f"hidden{i}", "Локальный журнал continuity", "journal", scope="private")
        unchanged = self.worker("knowledge/search", query)
        self.assertEqual([x["id"] for x in unchanged["results"]], ids)
        self.assertEqual(unchanged["next_after"], first["next_after"])
        all_ids = list(ids)
        page = first
        while page["has_more"]:
            page = self.worker("knowledge/search", {**query, "after": page["next_after"]})
            all_ids.extend(row["id"] for row in page["results"])
        self.assertEqual(len(all_ids), 41)
        self.assertEqual(len(set(all_ids)), 41)
        self.knowledge("reordered", "Локальный журнал continuity", "new relevant accepted record")
        with self.assertRaises(StoreError) as err:
            self.worker("knowledge/search", {**query, "after": first["next_after"]})
        self.assertEqual(err.exception.code, "STALE_CURSOR")

    def test_restore_preintent_inventory_and_owner_review_prevent_replay(self):
        from uam.store import Store, StoreError, digest, dumps
        from uam.backup import create_backup, restore_backup, DB
        from uam.recovery import FORMAT, COVERAGE
        from datetime import datetime, timezone
        self.create_task("restore-task", [])
        base = Path(self.tmp.name)
        backup = base / "old-backup"
        create_backup(self.store.root, backup)
        # External effect occurred after snapshot. A separate disposable SQLite
        # ledger proves one synthetic effect and the exact operation identity.
        external = sqlite3.connect(base / "external.sqlite3")
        external.execute("CREATE TABLE effects(opid TEXT, receipt TEXT)")
        external.execute("INSERT INTO effects VALUES('post-snapshot-op','receipt-one')")
        external.commit()
        self.addCleanup(external.close)
        restored_root = base / "restored"
        restore_backup(backup, restored_root)
        restored = Store(restored_root)
        def owner(m, a): return restored.call("owner", m, a)
        card = owner("task/get", {"id": "restore-task"})
        attempt = {"id":"restore-task","expected_epoch":card["state_epoch"],"op_id":"post-snapshot-op",
                   "idempotency_key":"post-snapshot-key","kind":"synthetic","description":"one local effect"}
        with self.assertRaises(StoreError): owner("operation/intent", attempt)
        with self.assertRaises(StoreError): owner("restore/activate", {"id":"invented","digest":"0"*64,"confirm":True})
        snapshot_sha = hashlib.sha256((backup/DB).read_bytes()).hexdigest()
        inventory = {"format":FORMAT,"snapshot_sha256":snapshot_sha,"source_id":"external synthetic durable ledger",
                     "watermark":"effect-count-1","observed_at":datetime.now(timezone.utc).isoformat(),
                     "coverage":COVERAGE,"writers_frozen":True,"old_instance_disabled":True,
                     "operations":[{"op_id":"post-snapshot-op","task_id":"restore-task","kind":"synthetic",
                                     "idempotency_key":"post-snapshot-key","description":"one local effect",
                                     "payload_sha256":digest(dumps({"kind":"synthetic","idempotency_key":"post-snapshot-key",
                                                                       "description":"one local effect"}).encode()),
                                     "receipt":external.execute("SELECT receipt FROM effects").fetchone()[0],
                                     "source":"independent synthetic ledger readback"}]}
        bad = {**inventory, "coverage":"partial"}
        with self.assertRaises(StoreError): restored.stage_restore_inventory(bad,digest(dumps(bad).encode()))
        plan = restored.stage_restore_inventory(inventory,digest(dumps(inventory).encode()))
        exact = {"id":plan["id"],"digest":plan["digest"],"confirm":True}
        with self.assertRaises(StoreError): owner("restore/activate", exact)
        owner("restore/approve", exact)
        # An authorized read grant changes the planned state; stale approval must fail.
        owner("access/grant", {"principal":"observer","scope":"p","permission":"read"})
        with self.assertRaises(StoreError): owner("restore/activate", exact)
        plan = restored.stage_restore_inventory(inventory,digest(dumps(inventory).encode()))
        exact = {"id":plan["id"],"digest":plan["digest"],"confirm":True}
        owner("restore/approve", exact)
        activated=owner("restore/activate", exact)
        self.assertFalse(activated["quarantined"])
        with self.assertRaises(StoreError): restored.call("observer","task/get",{"id":"restore-task"})
        card=owner("task/get", {"id":"restore-task"})
        self.assertTrue(card["restore_review_required"])
        with self.assertRaises(StoreError): owner("operation/intent", {**attempt,"expected_epoch":card["state_epoch"]})
        card=owner("task/restore-review", {"id":"restore-task","expected_epoch":card["state_epoch"],"confirm":True,
                                          "reason":"Reviewed exact external receipt from independent fixture"})
        replay=owner("operation/intent", {**attempt,"expected_epoch":card["state_epoch"]})
        self.assertFalse(replay["newly_recorded"])
        self.assertFalse(replay["dispatch_authorized"])
        with self.assertRaises(StoreError): owner("operation/intent", {**attempt,"expected_epoch":card["state_epoch"],
             "op_id":"different-id","idempotency_key":"different-key"})
        self.assertEqual(external.execute("SELECT count(*) FROM effects").fetchone()[0],1)

    def test_exact_v1_migration_preserves_data_and_revokes_grants(self):
        from uam.store import Store, StoreError, SCHEMA_V1
        from uam.migrations import migrate
        from uam.backup import verify_backup, restore_backup, DB
        base = Path(self.tmp.name)
        old = base / "legacy-state"
        old.mkdir(mode=0o700)
        path = old / DB
        # Build a genuine v1 schema with coherent task/event records; the v1
        # schema is preserved verbatim in v2 for exact migration fingerprinting.
        fd=os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600);os.close(fd)
        with sqlite3.connect(path) as c:
            c.executescript(SCHEMA_V1)
            stamp="2026-12-28T15:00:00+00:00"
            c.execute("INSERT INTO projects VALUES(?,?,?,?,?)",("legacy-p","Legacy project","Synthetic",stamp,"owner"))
            c.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",("legacy-t","legacy-p","Legacy task","Recover source",
                     '["proof"]','["read only"]',"active","first observation","Continue after review",'[]',1,1,stamp,stamp))
            c.execute("INSERT INTO events(task,state_epoch,kind,principal,body,created_at) VALUES(?,?,?,?,?,?)",
                      ("legacy-t",1,"task/create","owner",json.dumps({"title":"Legacy task","goal":"Recover source","last_result":"first observation"}),stamp))
            c.execute("INSERT INTO grants VALUES('legacy-agent','legacy-p','read')")
        original=hashlib.sha256(path.read_bytes()).hexdigest()
        dest=base/"legacy-backup"
        result=migrate(old,dest)
        self.assertEqual(result["schema_version"],2)
        self.assertEqual(result["revoked_grants"],1)
        self.assertTrue(path.exists())
        migrated=Store(old)
        card=migrated.call("owner","task/get",{"id":"legacy-t"})
        self.assertEqual(card["next_step"],"Continue after review")
        self.assertEqual(card["last_result"],"first observation")
        self.assertEqual(card["decision_dependencies"],[])
        with self.assertRaises(StoreError): migrated.call("legacy-agent","task/get",{"id":"legacy-t"})
        verify_backup(dest)
        with sqlite3.connect(dest/DB) as c:
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0],1)
            self.assertEqual(c.execute("SELECT next_step FROM tasks WHERE id='legacy-t'").fetchone()[0],"Continue after review")
        restored=base/"legacy-restored"
        restore_backup(dest,restored)
        state=Store(restored)
        self.assertTrue(state.call("owner","status",{})["quarantined"])
        self.assertEqual(state.call("owner","task/get",{"id":"legacy-t"})["next_step"],"Continue after review")
