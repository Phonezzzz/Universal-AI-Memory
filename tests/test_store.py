import base64
import hashlib
import multiprocessing
import sqlite3
import tempfile
import unittest
from pathlib import Path

from uam.store import Store, StoreError, dumps


def concurrent(path, barrier, queue, principal, epoch, result):
    store = Store(path)
    barrier.wait()
    try:
        out = store.call(principal, "task/checkpoint", {"id":"task","expected_epoch":epoch,
                                                        "changes":{"last_result":result}})
        queue.put(("ok", out["state_epoch"]))
    except StoreError as exc:
        queue.put((exc.code, exc.details))


class TestStore(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.s=Store(self.root,create=True)
        for p in ("p","q"):
            self.owner("project/create",id=p,title=f"Project {p}",description=f"Project {p} description")
        self.base=self.owner("task/create",id="task",project="p",title="Аварийная проверка",
                             goal="Проверить синтетический CSV",criteria=["PASS only valid rows"],
                             limits=["No real customer records"],next_step="Ждать прайс владельца")
        self.owner("task/create",id="private-task",project="q",title="SECRET PROJECT",
                   goal="private objective",criteria=[],limits=[],next_step="private next")
        for principal in ("a","b"):
            for perm in ("read","write","propose"):
                self.grant(principal,"p",perm)
        self.grant("b","p","verify")

    def c(self, p, route, **args):
        return self.s.call(p,route,args)

    def owner(self, route, **args):
        return self.c("owner",route,**args)

    def grant(self,p,scope,permission):
        self.owner("access/grant",principal=p,scope=scope,permission=permission)

    def err(self,code,caller,route,**args):
        with self.assertRaises(StoreError) as err:
            self.c(caller,route,**args)
        self.assertEqual(err.exception.code,code)
        return err.exception

    def card(self):
        return self.owner("task/get",id="task")

    def intent(self, *, principal="a", op_id="op", key="fake-effect-key"):
        return self.c(principal,"operation/intent",id="task",expected_epoch=self.card()["state_epoch"],
                      op_id=op_id,kind="simulation",idempotency_key=key,description="Synthetic counter update")

    @staticmethod
    def proof(op):
        return {"source":"fake simulation readback","op_id":op["op_id"],
                "idempotency_key":op["idempotency_key"],"payload_sha256":op["payload_sha256"],"receipt":"effect-1"}

    def reconcile(self,op,principal="b"):
        return self.c(principal,"operation/reconcile",id="task",expected_epoch=self.card()["state_epoch"],
                      op_id=op["op_id"],receipt="effect-1",proof=self.proof(op))

    def test_long_history_card_is_not_query_ranked(self):
        for i in range(25):
            card=self.card()
            self.c("a","task/checkpoint",id="task",expected_epoch=card["state_epoch"],changes={},
                   note=f"обычная запись {i} english mixed text")
        self.assertEqual(self.card()["goal"],self.base["goal"])
        self.assertEqual(self.card()["criteria"],self.base["criteria"])
        self.assertEqual(self.card()["limits"],self.base["limits"])
        self.assertEqual(self.card()["next_step"],self.base["next_step"])
        packet=self.c("b","export/packet",id="task",query="не релевантно")
        self.assertEqual(packet["task"]["next_step"],"Ждать прайс владельца")
        self.assertFalse(packet["context_complete"])
        e=self.err("CORE_BUDGET","a","task/get",id="task",max_bytes=5)
        self.assertGreater(e.details["required_bytes"],5)
        self.assertIn("task/section",e.details["recovery"])
        self.assertEqual(self.c("a","task/section",id="task",section="base")["data"]["goal"],self.base["goal"])
        page=self.c("b","task/events",id="task",limit=4)
        self.assertTrue(page["has_more"])
        self.assertEqual(len(page["events"]),4)
        self.assertEqual(len(self.c("b","task/events",id="task",after=page["next_after"],limit=100)["events"]),22)

    def test_full_state_cas_after_operation_and_artifact(self):
        initial=self.card()
        artifact=self.c("a","artifact/put",id="task",expected_epoch=initial["state_epoch"],name="result.csv",
                        data_b64=base64.b64encode(b"a,b\n1,2").decode(),source="synthetic")
        self.assertEqual(self.card()["revision"],initial["revision"])
        self.err("STALE_EPOCH","b","task/checkpoint",id="task",expected_epoch=initial["state_epoch"],changes={"last_result":"stale"})
        intent=self.intent()
        self.assertEqual(self.card()["revision"],initial["revision"])
        self.err("STALE_EPOCH","b","artifact/put",id="task",expected_epoch=artifact["state_epoch"],name="stale.csv",data_b64="YQ==")
        self.assertFalse(intent["dispatch_authorized"])
        self.err("UNKNOWN_OPERATION","a","task/checkpoint",id="task",expected_epoch=intent["state_epoch"],changes={"status":"completed"})
        self.reconcile(intent)
        self.assertEqual(self.card()["unknown_operations"],[])
        self.err("STALE_EPOCH","a","task/checkpoint",id="task",expected_epoch=intent["state_epoch"],changes={"last_result":"stale receipt state"})

    def test_concurrent_process_cas(self):
        ctx=multiprocessing.get_context("spawn")
        barrier=ctx.Barrier(2)
        q=ctx.Queue()
        epoch=self.card()["state_epoch"]
        proc=[ctx.Process(target=concurrent,args=(str(self.root),barrier,q,p,epoch,p)) for p in ("a","b")]
        for x in proc:x.start()
        for x in proc:x.join(10);self.assertEqual(x.exitcode,0)
        vals=[q.get(timeout=2)[0] for _ in proc]
        self.assertCountEqual(vals,["ok","STALE_EPOCH"])
        self.assertIn(self.card()["last_result"],{"a","b"})
        self.assertEqual(self.card()["state_epoch"],epoch+1)

    def test_observe_dedup_and_provenance(self):
        args={"id":"task","event_id":"evt","kind":"tool","summary":"a result received","source":"local hook"}
        first=self.c("a","task/observe",**args)
        self.assertTrue(first["newly_recorded"])
        self.assertFalse(self.c("a","task/observe",**args)["newly_recorded"])
        self.err("CONFLICT","b","task/observe",**args)
        self.err("CONFLICT","a","task/observe",**{**args,"summary":"different"})
        self.assertEqual(self.card()["revision"],1)
        self.assertEqual(self.card()["state_epoch"],2)
        self.assertEqual(self.card()["recent_observations"][0]["summary"],args["summary"])
        self.assertEqual(self.card()["next_step"],self.base["next_step"])
        self.err("STALE_EPOCH","b","task/checkpoint",id="task",expected_epoch=1,changes={})
        self.c("a","task/checkpoint",id="task",expected_epoch=2,changes={"last_result":"agent report"})
        self.assertEqual(self.card()["last_result_provenance"]["principal"],"a")
        self.assertIn("agent-reported",self.card()["last_result_provenance"]["attestation"])

    def test_access_default_deny_explicit_read_write(self):
        self.err("NOT_FOUND_OR_DENIED","stranger","task/get",id="task")
        self.grant("writer","p","write")
        self.err("NOT_FOUND_OR_DENIED","writer","task/checkpoint",id="task",expected_epoch=1,changes={})
        self.err("NOT_FOUND_OR_DENIED","writer","operation/intent",id="task",expected_epoch=1,op_id="new",
                 kind="simulation",idempotency_key="test-key",description="one")
        self.grant("reader","p","read")
        self.err("NOT_FOUND_OR_DENIED","reader","task/checkpoint",id="task",expected_epoch=1,changes={})
        self.err("NOT_FOUND_OR_DENIED","a","task/get",id="private-task")
        self.err("NOT_FOUND_OR_DENIED","a","project/get",id="q")
        self.assertEqual([x["id"] for x in self.c("a","project/list")["projects"]],["p"])
        self.assertEqual([x["id"] for x in self.c("a","task/list")["tasks"]],["task"])
        self.err("NOT_FOUND_OR_DENIED","a","profile/current")
        self.owner("access/revoke",principal="a",scope="p",permission="read")
        self.err("NOT_FOUND_OR_DENIED","a","task/get",id="task")
        self.err("NOT_FOUND_OR_DENIED","a","task/checkpoint",id="task",expected_epoch=1,changes={})

    def test_agent_cannot_rewrite_owner_constraints(self):
        self.err("DENIED","a","task/checkpoint",id="task",expected_epoch=1,changes={"limits":[]})
        self.owner("task/checkpoint",id="task",expected_epoch=1,changes={"next_step":"Wait only"})
        card=self.card()
        self.assertEqual(card["next_step"],"Wait only")
        self.assertEqual(card["limits"],self.base["limits"])

    def test_knowledge_proposals_review_supersession_and_fts(self):
        self.c("a","knowledge/propose",id="k",scope="p",kind="decision",title="решение CSV",
               text="First old решение",source="synthetic message",confidence="fact")
        self.assertEqual(self.c("a","knowledge/get",id="k")["confidence"],"agent_report")
        self.assertEqual(self.c("a","knowledge/search",scope="p",query="решение")["results"],[])
        self.err("NOT_FOUND_OR_DENIED","b","knowledge/get",id="k")
        self.owner("knowledge/review",id="k",accept=True,reason="checked",confidence="verified")
        self.assertEqual(self.c("a","knowledge/search",scope="p",query="решение CSV")["results"][0]["id"],"k")
        for kid in ("new","rival"):
            self.c("b","knowledge/propose",id=kid,scope="p",kind="decision",title="New решение",
                   text="Wait for data",source="test",supersedes="k")
        self.owner("knowledge/review",id="new",accept=True,reason="Owner updated")
        self.err("CONFLICT","owner","knowledge/review",id="rival",accept=True,reason="racing")
        self.assertEqual(self.owner("knowledge/get",id="k")["status"],"superseded")
        self.assertEqual([r["id"] for r in self.c("a","knowledge/search",scope="p",query="решение")["results"]],["new"])
        self.owner("knowledge/propose",id="pvt",scope="owner",kind="profile",title="Personal",text="Private",source="owner")
        self.owner("knowledge/review",id="pvt",accept=True,reason="ok")
        self.err("NOT_FOUND_OR_DENIED","a","knowledge/get",id="pvt")
        self.grant("a","owner","read")
        self.assertEqual(self.c("a","profile/current")["profile"][0]["id"],"pvt")
        self.owner("access/revoke",principal="a",scope="owner",permission="read")
        self.err("NOT_FOUND_OR_DENIED","a","knowledge/get",id="pvt")

    def test_artifact_versions_and_scope(self):
        for data in (b"one",b"two",b"one"):
            out=self.c("a","artifact/put",id="task",expected_epoch=self.card()["state_epoch"],name="data",
                       data_b64=base64.b64encode(data).decode())
            self.assertTrue(out["newly_bound"])
        card=self.card()
        self.assertEqual(card["current_artifacts"][0]["sha256"],hashlib.sha256(b"one").hexdigest())
        self.assertEqual(card["historical_artifact_count"],2)
        refs=self.c("a","task/section",id="task",section="artifacts",limit=10)["data"]
        self.assertEqual(len(refs),3)
        self.assertEqual(sum(r["current"] for r in refs),1)
        got=self.c("b","artifact/get",id="task",sha256=hashlib.sha256(b"two").hexdigest())
        self.assertEqual(base64.b64decode(got["data_b64"]),b"two")
        self.err("NOT_FOUND_OR_DENIED","a","artifact/get",id="private-task",sha256=got["sha256"])
        self.err("NOT_FOUND_OR_DENIED","owner","artifact/get",id="private-task",sha256=got["sha256"])

    def test_operation_exact_reconciliation_and_duplicate(self):
        op=self.intent()
        duplicate=self.intent()
        self.assertFalse(duplicate["newly_recorded"])
        self.assertFalse(duplicate["dispatch_authorized"])
        self.err("CONFLICT","a","operation/intent",id="task",expected_epoch=self.card()["state_epoch"],op_id="new",
                 kind="simulation",idempotency_key=op["idempotency_key"],description="Synthetic counter update")
        self.err("UNKNOWN_OPERATION","a","operation/intent",id="task",expected_epoch=self.card()["state_epoch"],op_id="new",
                 kind="simulation",idempotency_key="different-key",description="Another")
        packet=self.c("b","export/packet",id="task")
        self.assertEqual(packet["task"]["unknown_operations"][0]["op_id"],op["op_id"])
        self.err("NOT_FOUND_OR_DENIED","a","operation/reconcile",id="task",expected_epoch=self.card()["state_epoch"],
                 op_id="op",receipt="effect-1",proof=self.proof(op))
        self.grant("verifier","p","verify")
        self.err("NOT_FOUND_OR_DENIED","verifier","operation/reconcile",id="task",expected_epoch=self.card()["state_epoch"],
                 op_id="op",receipt="effect-1",proof=self.proof(op))
        self.err("RECEIPT_MISMATCH","b","operation/reconcile",id="task",expected_epoch=self.card()["state_epoch"],
                 op_id="op",receipt="effect-1",proof={**self.proof(op),"payload_sha256":"0"*64})
        recon=self.reconcile(op)
        self.assertEqual(recon["state"],"confirmed")
        self.assertEqual(recon["confirmed_by"],"b")
        self.assertFalse(self.intent()["newly_recorded"])
        self.assertFalse(self.reconcile(op)["newly_recorded"])

    def test_restore_quarantine_persistent_and_revocation(self):
        self.s.prepare_restore(snapshot_sha256="1"*64)
        self.s=Store(self.root)
        self.assertTrue(self.owner("status")["quarantined"])
        self.err("NOT_FOUND_OR_DENIED","a","task/get",id="task")
        self.owner("access/grant",principal="a",scope="p",permission="read")
        self.assertTrue(self.c("a","task/get",id="task")["quarantined"])
        self.err("RESTORE_QUARANTINE","owner","access/grant",principal="a",scope="p",permission="write")
        self.err("RESTORE_QUARANTINE","owner","operation/intent",id="task",expected_epoch=1,
                 op_id="unknown-post-backup-id",kind="simulation",idempotency_key="unknown-post-backup-key",description="never")
        self.err("METHOD_NOT_FOUND","owner","restore/release",proof="some claim")

    def test_secret_recognition(self):
        fake="uam1_"+"A"*43
        self.err("SECRET_REJECTED","owner","task/checkpoint",id="task",expected_epoch=1,changes={"last_result":fake})
        self.err("SECRET_REJECTED","owner","task/create",id=fake,project="p",title="x",goal="y",criteria=[],
                 limits=[],next_step="z")
        self.err("SECRET_REJECTED","a","artifact/put",id="task",expected_epoch=1,name="s",
                 data_b64=base64.b64encode(fake.encode()).decode())

    def test_ordinary_open_never_recreates_missing_db(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(StoreError) as caught: Store(d)
            self.assertEqual(caught.exception.code,"NOT_INITIALIZED")
            self.assertFalse((Path(d)/"state.sqlite3").exists())

    def test_completion_requires_result_and_resolved_blockers(self):
        self.err("INCOMPLETE_TASK","a","task/checkpoint",id="task",expected_epoch=1,changes={"status":"completed"})
        card=self.c("a","task/checkpoint",id="task",expected_epoch=1,changes={"status":"blocked","blockers":["Await Owner input"],"last_result":"Observed missing data"})
        self.err("INCOMPLETE_TASK","a","task/checkpoint",id="task",expected_epoch=card["state_epoch"],changes={"status":"completed"})
        self.err("CONFLICT","a","operation/intent",id="task",expected_epoch=card["state_epoch"],op_id="new",
                 kind="simulation",idempotency_key="test-key",description="one")
        card=self.c("a","task/checkpoint",id="task",expected_epoch=card["state_epoch"],changes={"status":"completed","blockers":[],"last_result":"Resolved and checked synthetic result"})
        self.assertEqual(card["status"],"completed")
        self.err("INCOMPLETE_TASK","a","task/checkpoint",id="task",expected_epoch=card["state_epoch"],changes={"last_result":""})

    def test_journal_and_permissions(self):
        self.assertEqual(self.s.path.stat().st_mode & 0o777,0o600)
        with sqlite3.connect(self.s.path) as c:
            self.assertEqual(c.execute("PRAGMA journal_mode").fetchone()[0],"delete")
            self.assertEqual(c.execute("PRAGMA integrity_check").fetchone()[0],"ok")


if __name__=="__main__":
    unittest.main()
