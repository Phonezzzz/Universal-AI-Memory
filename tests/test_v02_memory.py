"""Independent regressions for v0.2 knowledge dependencies, search and restore."""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from uam import backup, migrations
from uam.store import Store, StoreError, SCHEMA_V1, dumps, digest, now
from uam.recovery import FORMAT,COVERAGE,read_inventory
from integrations.mcp_bridge import Bridge


class MemoryV02(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="uam-v02-test-");self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.s=Store(self.root/"state",create=True)
        for p in ("p","q"):
            self.call("project/create",id=p,title=p,description="synthetic")
        for permission in ("read","write","propose","verify"):
            self.call("access/grant",principal="agent",scope="p",permission=permission)
    def call(self,method,as_principal="owner",store=None,**args):return (store or self.s).call(as_principal,method,args)
    def refuse(self,code,method,as_principal="owner",store=None,**args):
        with self.assertRaises(StoreError) as c:self.call(method,as_principal=as_principal,store=store,**args)
        self.assertEqual(c.exception.code,code)
    def know(self,id,*,scope="p",title="Решение CSV",text="English schema",priority=0,supersedes=None,kind="decision"):
        args={"id":id,"scope":scope,"title":title,"text":text,"kind":kind,"source":"fixture"}
        if supersedes is not None:args["supersedes"]=supersedes
        self.call("knowledge/propose",**args)
        return self.call("knowledge/review",id=id,accept=True,reason="synthetic confirmation",priority=priority)
    def task(self,id,*,project="p",decision_ids=None,store=None):
        a={"id":id,"project":project,"title":"Synthetic task","goal":"verify", "criteria":[],"limits":[],"next_step":"local check"}
        if decision_ids is not None:a["decision_ids"]=decision_ids
        return self.call("task/create",store=store,**a)
    def card(self,id,store=None):return self.call("task/get",store=store,id=id)
    def intent(self,id="A",op="effect1",key="fixture-1",desc="Record once",store=None,principal="owner"):
        return self.call("operation/intent",as_principal=principal,store=store,id=id,expected_epoch=self.card(id,store)["state_epoch"],op_id=op,kind="simulation",idempotency_key=key,description=desc)

    def test_only_bound_tasks_advance_and_stale_decision_blocks_dependent_writes(self):
        self.know("d-old");self.know("d-unrelated",title="Other project decision")
        a=self.task("A",decision_ids=["d-old"]);b=self.task("B",decision_ids=["d-unrelated"]);self.task("C")
        self.assertEqual(a["decision_dependencies"][0]["id"],"d-old")
        self.know("d-new",supersedes="d-old")
        updated=self.card("A");self.assertEqual(updated["state_epoch"],a["state_epoch"]+1)
        self.assertEqual(updated["decision_dependencies"],[{"id":"d-old","status":"superseded","kind":"decision","replaced_by":"d-new"}])
        self.assertEqual(self.card("B")["state_epoch"],b["state_epoch"])
        self.refuse("STALE_EPOCH","task/checkpoint",as_principal="agent",id="A",expected_epoch=a["state_epoch"],changes={"last_result":"stale result"})
        self.refuse("STALE_DECISION","task/checkpoint",as_principal="agent",id="A",expected_epoch=updated["state_epoch"],changes={"last_result":"still unreviewed"})
        self.refuse("STALE_DECISION","artifact/put",as_principal="agent",id="A",expected_epoch=updated["state_epoch"],name="out",data_b64="YQ==")
        self.refuse("STALE_DECISION","operation/intent",as_principal="agent",id="A",expected_epoch=updated["state_epoch"],op_id="op",kind="simulation",description="x",idempotency_key="fixture-key")
        self.call("task/checkpoint",as_principal="agent",id="B",expected_epoch=b["state_epoch"],changes={"last_result":"unrelated task fine"})
        dep=self.call("task/dependencies",as_principal="agent",id="A");self.assertTrue(dep["stale"])
        self.refuse("DENIED","task/dependencies/set",as_principal="agent",id="A",expected_epoch=updated["state_epoch"],decision_ids=[],reason="drop")
        fresh=self.call("task/dependencies/set",id="A",expected_epoch=updated["state_epoch"],decision_ids=["d-new"],reason="Owner reviewed replacement")
        self.assertFalse(self.call("task/dependencies",id="A")["stale"])
        self.call("task/checkpoint",as_principal="agent",id="A",expected_epoch=fresh["state_epoch"],changes={"last_result":"reviewed version"})

    def test_stale_dependency_does_not_hide_existing_receipt_or_observation(self):
        self.know("old");self.task("A",decision_ids=["old"]);op=self.intent()
        self.know("new",supersedes="old")
        current=self.card("A")
        proof={"source":"independent fixture","op_id":op["op_id"],"idempotency_key":op["idempotency_key"],"payload_sha256":op["payload_sha256"],"receipt":"synthetic-receipt"}
        self.call("operation/reconcile",as_principal="agent",id="A",expected_epoch=current["state_epoch"],op_id=op["op_id"],receipt=proof["receipt"],proof=proof)
        self.call("task/observe",as_principal="agent",id="A",event_id="ev1",kind="tool",source="fixture",summary="Observed result")
        self.assertTrue(self.call("task/dependencies",id="A")["stale"])
        self.assertFalse(self.card("A")["unknown_operations"])

    def test_owner_cancellation_without_replacement_prevents_stale_work(self):
        self.know("d1");card=self.task("A",decision_ids=["d1"])
        self.refuse("DENIED","knowledge/retire",as_principal="agent",id="d1",reason="cancel")
        self.call("knowledge/retire",id="d1",reason="Owner canceled decision")
        after=self.card("A");self.assertEqual(after["state_epoch"],card["state_epoch"]+1)
        self.assertIsNone(after["decision_dependencies"][0]["replaced_by"])
        self.refuse("STALE_DECISION","task/checkpoint",as_principal="agent",id="A",expected_epoch=after["state_epoch"],changes={"last_result":"old"})
        self.assertEqual(self.call("knowledge/search",scope="p",query="CSV")["results"],[])

    def test_scope_and_current_only_dependency_bindings(self):
        self.know("private",scope="q");self.know("retired");self.know("now",supersedes="retired")
        for decision in ("private","retired","absent"):
            self.refuse("NOT_FOUND_OR_DENIED","task/create",as_principal="agent",id="A",project="p",title="A",goal="x",criteria=[],limits=[],next_step="x",decision_ids=[decision])
        self.assertFalse(self.call("task/list",as_principal="agent")["tasks"])

    def test_ranked_multilingual_search_prioritizes_relevant_current_and_stable_pages(self):
        for i in range(35):self.know(f"aaa{i:03}",title="CSV",text="ordinary technical note",kind="note")
        self.know("zzz-important",title="Решение CSV",text="Решение CSV format",priority=100)
        self.know("retired",title="Решение CSV",text="old format",priority=100)
        self.know("current",title="Решение CSV",text="new format",priority=90,supersedes="retired")
        first=self.call("knowledge/search",as_principal="agent",scope="p",query="решение CSV",limit=10)
        self.assertEqual([r["id"] for r in first["results"][:2]],["zzz-important","current"])
        all_ids=[r["id"] for r in first["results"]];page=first
        # Unauthorized corpus changes do not perturb public ranking/cursor.
        self.know("hidden",scope="q",title="Решение CSV",priority=100)
        repeat=self.call("knowledge/search",as_principal="agent",scope="p",query="решение CSV",limit=10)
        self.assertEqual(repeat,first)
        while page["has_more"]:
            page=self.call("knowledge/search",as_principal="agent",scope="p",query="решение CSV",limit=7,after=page["next_after"])
            all_ids.extend(r["id"] for r in page["results"])
        self.assertEqual(len(all_ids),37);self.assertEqual(len(set(all_ids)),37);self.assertNotIn("retired",all_ids);self.assertNotIn("hidden",all_ids)
        self.know("newly-accepted",title="Решение CSV")
        self.refuse("STALE_CURSOR","knowledge/search",as_principal="agent",scope="p",query="решение CSV",limit=10,after=first["next_after"])

    def test_mcp_search_pagination_matches_internal_api(self):
        self.know("A");self.know("B")
        calls=[]
        def invoke(method,args):calls.append((method,args));return {"ok":True,"result":self.call(method,as_principal="agent",**args)}
        bridge=Bridge(invoke)
        def rpc(m,p):return bridge.request({"jsonrpc":"2.0","method":m,"id":1,"params":p})
        rpc("initialize",{"protocolVersion":"2025-11-25"});bridge.request({"jsonrpc":"2.0","method":"notifications/initialized"})
        tools={t["name"]:t for t in rpc("tools/list",{})["result"]["tools"]}
        self.assertIn("after",tools["uam_knowledge_search"]["inputSchema"]["properties"])
        self.assertNotIn("uam_task_dependencies_set",tools);self.assertNotIn("uam_restore_activate",tools)
        def search(args):return json.loads(rpc("tools/call",{"name":"uam_knowledge_search","arguments":args})["result"]["content"][0]["text"])["result"]
        p=search({"scope":"p","query":"CSV","limit":1});second=search({"scope":"p","query":"CSV","limit":1,"after":p["next_after"]})
        self.assertNotEqual(p["results"][0]["id"],second["results"][0]["id"])
        self.assertEqual(calls[-1][1]["after"],p["next_after"])

    def snapshot(self):
        bundle=self.root/"bundle";backup.create_backup(self.s.root,bundle);return bundle
    def recover(self,bundle):
        path=self.root/"recovered";r=backup.restore_backup(bundle,path);return Store(path),r
    def evidence(self,restore,operations):
        return {"format":FORMAT,"snapshot_sha256":restore["snapshot_sha256"],"coverage":COVERAGE,"source_id":"independent synthetic ledger","watermark":"fixture-high-water-1","observed_at":now(),"writers_frozen":True,"old_instance_disabled":True,"operations":operations}
    def stage(self,recovered,inventory):return recovered.stage_restore_inventory(inventory,digest(dumps(inventory).encode()))
    def approved(self,recovered,plan):
        return self.call("restore/approve",store=recovered,id=plan["id"],digest=plan["digest"],confirm=True)
    def activate(self,recovered,plan):
        return self.call("restore/activate",store=recovered,id=plan["id"],digest=plan["digest"],confirm=True)

    def test_preintent_backup_recovers_real_synthetic_external_ledger_without_replay(self):
        self.task("A");bundle=self.snapshot()
        # The independent fixture retains identity and receipt even though backup lacks intent.
        op=self.intent();external=self.root/"external.sqlite3"
        with sqlite3.connect(external) as c:
            c.execute("CREATE TABLE fixture(op_id TEXT PRIMARY KEY,task_id,kind,idempotency_key,description,payload_sha256,receipt,source)")
            c.execute("INSERT INTO fixture VALUES(?,?,?,?,?,?,?,?)",(op["op_id"],op["task"],op["kind"],op["idempotency_key"],op["description"],op["payload_sha256"],"effect-1","independent fixture ledger readback"))
        recovered,r=self.recover(bundle)
        self.assertEqual(self.card("A",recovered)["operations"],[])
        self.refuse("RESTORE_QUARANTINE","operation/intent",store=recovered,id="A",expected_epoch=1,op_id="retry",kind="simulation",idempotency_key="retry-key",description="Record once")
        with sqlite3.connect(external) as c:
            c.row_factory=sqlite3.Row;rows=[dict(row) for row in c.execute("SELECT * FROM fixture")]
        inventory=self.evidence(r,rows)
        src=self.root/"evidence.json";src.write_text(dumps(inventory));src.chmod(0o600)
        checked=read_inventory(src,digest(src.read_bytes()))
        plan=self.stage(recovered,checked)
        self.assertFalse(plan["external_authentication_verified_by_uam"])
        self.refuse("RESTORE_APPROVAL_REQUIRED","restore/activate",store=recovered,id=plan["id"],digest=plan["digest"],confirm=True)
        self.refuse("RESTORE_APPROVAL_MISMATCH","restore/approve",store=recovered,id=plan["id"],digest="a"*64,confirm=True)
        self.approved(recovered,plan);result=self.activate(recovered,plan)
        self.assertTrue(result["activated"]);self.assertFalse(result["dispatch_authorized"])
        state=self.card("A",recovered);self.assertEqual(state["operations"][0]["receipt"],"effect-1")
        self.assertTrue(state["restore_review_required"])
        self.refuse("RESTORE_REVIEW_REQUIRED","operation/intent",store=recovered,id="A",expected_epoch=state["state_epoch"],op_id="new",kind="simulation",idempotency_key="new-key",description="Record once")
        self.call("task/restore-review",store=recovered,id="A",expected_epoch=state["state_epoch"],confirm=True,reason="reviewed task and imported receipt")
        same=self.intent(store=recovered);self.assertFalse(same["newly_recorded"]);self.assertFalse(same["dispatch_authorized"])
        self.refuse("RESTORE_REPLAY_GUARD","operation/intent",store=recovered,id="A",expected_epoch=self.card("A",recovered)["state_epoch"],op_id="fresh",kind="simulation",idempotency_key="fresh-key",description="Record once")
        self.refuse("NOT_FOUND_OR_DENIED","task/get",as_principal="agent",store=recovered,id="A")
        self.call("access/grant",store=recovered,principal="agent",scope="p",permission="read")
        self.call("task/get",as_principal="agent",store=recovered,id="A")
        with sqlite3.connect(external) as c:self.assertEqual(c.execute("SELECT count(*) FROM fixture").fetchone()[0],1)

    def test_known_unknown_partial_mismatch_and_stale_plan_refuse(self):
        self.task("A");op=self.intent();bundle=self.snapshot();recovered,r=self.recover(bundle)
        inventory=self.evidence(r,[])
        with self.assertRaises(StoreError) as exc:self.stage(recovered,inventory)
        self.assertEqual(exc.exception.code,"INCOMPLETE_RESTORE_EVIDENCE")
        v={"op_id":op["op_id"],"task_id":op["task"],"kind":op["kind"],"idempotency_key":op["idempotency_key"],"description":op["description"],"payload_sha256":op["payload_sha256"],"receipt":"known-positive-readback","source":"fixture authority"}
        inventory=self.evidence(r,[v])
        bad=copy.deepcopy(inventory);bad["operations"][0]["description"]="mismatched payload"
        with self.assertRaises(StoreError) as exc:self.stage(recovered,bad)
        self.assertEqual(exc.exception.code,"RECEIPT_MISMATCH")
        bad=copy.deepcopy(inventory);bad["observed_at"]=(datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
        with self.assertRaises(StoreError) as exc:self.stage(recovered,bad)
        self.assertEqual(exc.exception.code,"STALE_RESTORE_EVIDENCE")
        plan=self.stage(recovered,inventory);self.approved(recovered,plan)
        self.call("access/grant",store=recovered,principal="new-reader",scope="p",permission="read")
        self.refuse("STALE_RESTORE_PLAN","restore/activate",store=recovered,id=plan["id"],digest=plan["digest"],confirm=True)
        self.assertTrue(self.call("status",store=recovered)["quarantined"])
        plan=self.stage(recovered,inventory);self.approved(recovered,plan);self.activate(recovered,plan)
        self.assertFalse(self.card("A",recovered)["unknown_operations"])
        self.refuse("NOT_FOUND_OR_DENIED","task/get",store=recovered,as_principal="new-reader",id="A")

    def test_post_snapshot_missing_task_identity_reserved_and_backup_integrity(self):
        self.task("A");bundle=self.snapshot();self.task("B")
        op=self.intent("B",op="effect-from-new-task",key="new-task-key")
        recovered,r=self.recover(bundle)
        v={"op_id":op["op_id"],"task_id":op["task"],"kind":op["kind"],"idempotency_key":op["idempotency_key"],"description":op["description"],"payload_sha256":op["payload_sha256"],"receipt":"later-receipt","source":"fixture authority"}
        plan=self.stage(recovered,self.evidence(r,[v]));self.assertEqual(plan["missing_task_reservations"],1)
        self.approved(recovered,plan);self.activate(recovered,plan)
        self.refuse("RESTORE_REVIEW_REQUIRED","task/create",store=recovered,id="B",project="p",title="B",goal="reconstruct original task",criteria=[],limits=[],next_step="review history")
        card=self.call("task/create",store=recovered,id="B",project="p",title="B",goal="reconstruct original task",criteria=[],limits=[],next_step="review history",restore_reserved_task=True)
        self.assertTrue(card["restore_review_required"]);self.assertEqual(card["operations"][0]["receipt"],"later-receipt")
        self.call("task/restore-review",store=recovered,id="B",expected_epoch=card["state_epoch"],confirm=True,reason="reviewed reconstructed task identity")
        card=self.card("B",recovered)
        same=self.call("operation/intent",store=recovered,id="B",expected_epoch=card["state_epoch"],op_id=op["op_id"],kind="simulation",idempotency_key=op["idempotency_key"],description=op["description"])
        self.assertFalse(same["newly_recorded"])
        self.refuse("RESTORE_REPLAY_GUARD","operation/intent",store=recovered,id="B",expected_epoch=card["state_epoch"],op_id="fresh",kind="simulation",idempotency_key="fresh-key",description=op["description"])
        path=self.root/"recovered-bundle";backup.create_backup(recovered.root,path)
        later=self.root/"later";backup.restore_backup(path,later)
        s=Store(later);self.assertTrue(self.call("status",store=s)["quarantined"])
        self.refuse("NOT_FOUND_OR_DENIED","restore/activate",store=s,id=plan["id"],digest=plan["digest"],confirm=True)

    def test_backup_detects_lost_v2_binding_and_restored_reservation(self):
        self.know("decision");self.task("A",decision_ids=["decision"])
        bundle=self.snapshot()
        # Mutation simulates corruption even if someone recomputes outer hash.
        changed=bundle/backup.DB
        with sqlite3.connect(changed) as c:c.execute("DELETE FROM task_dependencies")
        old=json.loads((bundle/backup.MANIFEST).read_text());old["database"]["sha256"]=digest(changed.read_bytes());old["database"]["bytes"]=changed.stat().st_size
        (bundle/backup.MANIFEST).write_text(json.dumps(old))
        with self.assertRaises(backup.BackupError):backup.verify_backup(bundle)
        # Real restored reservation ledger cannot be erased while activated plan survives.
        bundle2=self.root/"original2";backup.create_backup(self.s.root,bundle2)
        op=self.intent();recovered,r=self.recover(bundle2)
        item={"op_id":op["op_id"],"task_id":op["task"],"kind":op["kind"],"idempotency_key":op["idempotency_key"],"description":op["description"],"payload_sha256":op["payload_sha256"],"receipt":"later-receipt","source":"readback source"}
        p=self.stage(recovered,self.evidence(r,[item]));self.approved(recovered,p);self.activate(recovered,p)
        with sqlite3.connect(recovered.path) as c:c.execute("DELETE FROM restore_reservations")
        with self.assertRaises(backup.BackupError):backup.create_backup(recovered.root,self.root/"bad-new")

    def test_latest_plan_only_private_inventory_digest_and_empty_snapshot_stays_quarantined_without_evidence(self):
        self.task("A");bundle=self.snapshot();recovered,r=self.recover(bundle)
        self.refuse("NOT_FOUND_OR_DENIED","restore/activate",store=recovered,id="made-up",digest="0"*64,confirm=True)
        inventory=self.evidence(r,[])
        # Only a genuinely complete independently obtained empty inventory can be
        # attested by Owner; an integrity-verified stale snapshot alone is insufficient.
        src=self.root/"evidence.json";src.write_text(dumps(inventory));src.chmod(0o600)
        with self.assertRaises(StoreError) as exc:read_inventory(src,"0"*64)
        self.assertEqual(exc.exception.code,"RESTORE_EVIDENCE_MISMATCH")
        first=self.stage(recovered,inventory);self.approved(recovered,first)
        second=self.stage(recovered,inventory)
        self.refuse("STALE_RESTORE_PLAN","restore/activate",store=recovered,id=first["id"],digest=first["digest"],confirm=True)
        self.assertTrue(self.call("status",store=recovered)["quarantined"])
        self.approved(recovered,second);self.activate(recovered,second)
        self.assertFalse(self.call("status",store=recovered)["quarantined"])

    def test_explicit_v1_migration_and_legacy_backup_restore(self):
        root=self.root/"old";root.mkdir(mode=0o700);db=root/backup.DB
        with sqlite3.connect(db) as c:
            c.executescript(SCHEMA_V1)
            stamp=now()
            c.execute("INSERT INTO projects VALUES(?,?,?, ?,?)",("legacy","Legacy","fixture",stamp,"owner"))
            c.execute("INSERT INTO grants VALUES(?,?,?)",("old-agent","legacy","read"))
        db.chmod(0o600)
        with self.assertRaises(StoreError) as exc:Store(root)
        self.assertEqual(exc.exception.code,"SCHEMA_MISMATCH")
        bundle=self.root/"before-migration";r=migrations.migrate(root,bundle)
        self.assertEqual(r["schema_version"],2);self.assertEqual(r["revoked_grants"],1)
        self.assertEqual(backup.verify_backup(bundle)["manifest"]["schema"]["user_version"],1)
        self.assertEqual(Store(root).call("owner","project/get",{"id":"legacy"})["title"],"Legacy")
        self.refuse("NOT_FOUND_OR_DENIED","project/get",as_principal="old-agent",store=Store(root),id="legacy")
        dst=self.root/"v1-restored";restored=backup.restore_backup(bundle,dst)
        self.assertEqual(restored["source_schema_version"],1);self.assertTrue(Store(dst).call("owner","status",{})["quarantined"])


if __name__=="__main__":unittest.main()
