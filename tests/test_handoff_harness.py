"""Synthetic infrastructure verification, NOT real inter-client/model acceptance."""
from __future__ import annotations
import base64
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from integrations import handoff as h
from integrations.audit_proxy import Proxy
from integrations.hook import observation, capture
from integrations.mcp_bridge import Bridge, run_stdio
from integrations.simulator import SyntheticService, count_effects
from uam.store import Store, StoreError


def envelope(store,principal,method,args):
    try:return {"ok":True,"result":store.call(principal,method,args)}
    except StoreError as e:return {"ok":False,"error":{"code":e.code,"message":e.message,"details":e.details}}


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.store=Store(self.root/"state",create=True)
        self.manifest=h.populate(self.store.call,"case")
        self.tasks=self.manifest["tasks"]

    def tearDown(self):
        self.temp.cleanup()

    def call(self,principal,m,**a):
        return self.store.call(principal,m,a)

    def card(self,l):
        return self.call("owner","task/get",id=self.tasks[l])

    def checkpoint(self,l,actor,changes,note=""):
        return self.call(actor,"task/checkpoint",id=self.tasks[l],expected_epoch=self.card(l)["state_epoch"],changes=changes,note=note)

    def put(self,l,actor,name,obj):
        return self.call(actor,"artifact/put",id=self.tasks[l],expected_epoch=self.card(l)["state_epoch"],name=name,
                         data_b64=base64.b64encode(h.canonical(obj)).decode(),source="synthetic test driver")

    def test_seed_long_history_current_and_no_answer_in_prompt(self):
        d=self.card("D")
        self.assertIn("Determine current",d["goal"])
        self.assertEqual(len(d["artifacts"]),2)
        self.assertGreaterEqual(len(self.call("owner","task/events",id=d["id"],limit=500)["events"]),48)
        prompt=h.make_prompt(self.manifest,"A.second","automatic")
        self.assertIn(self.tasks["A"],prompt)
        self.assertNotIn(h.CSV_A,prompt)
        self.assertNotIn(str(self.manifest["score"]["A"]["total_cents"]),prompt)
        current=self.call(h.BETA,"knowledge/search",scope=self.manifest["project"],query="Catalogue")
        self.assertEqual({x["id"] for x in current["results"]},{self.manifest["score"]["D"]["current_language_id"],self.manifest["score"]["D"]["current_delivery_id"]})

    def test_hooks_metadata_not_semantic_and_dedup(self):
        task=self.tasks["A"]; before=self.card("A")
        payload={"hook_event_name":"PostToolUse","tool_name":"apply_patch","session_id":"private path or source",
                 "turn_id":"private turn","tool_use_id":"secret raw id","tool_input":{"path":"/hidden/file","password":"do-not-store"},
                 "tool_response":"confidential content"}
        item=observation(payload,task)
        encoded=json.dumps(item)
        for word in ("private path","private turn","secret raw","/hidden/file","confidential content","do-not-store"):
            self.assertNotIn(word,encoded)
        invoke=lambda m,a:envelope(self.store,h.ALPHA,m,a)
        one=capture(payload,task,invoke);two=capture(payload,task,invoke)
        self.assertTrue(one["ok"]);self.assertTrue(two["ok"])
        self.assertEqual(one["event_id"],two["event_id"])
        after=self.card("A")
        self.assertEqual(after["state_epoch"],before["state_epoch"]+1)
        self.assertEqual(after["next_step"],before["next_step"])
        self.assertEqual(after["revision"],before["revision"])

    def test_hook_skips_own_tools_and_shell_no_raw_identifiers(self):
        base={"hook_event_name":"PreToolUse","session_id":"s","turn_id":"t","tool_use_id":"x"}
        self.assertIsNone(observation({**base,"tool_name":"mcp__uam__uam_task_get"},self.tasks["A"]))
        self.assertIsNone(observation({**base,"tool_name":"Bash","tool_input":"secret"},self.tasks["A"]))
        self.assertIsNotNone(observation({**base,"tool_name":"Bash"},self.tasks["A"],capture_shell=True))
        result=capture({**base,"tool_name":"Edit"},self.tasks["A"],lambda m,a:{"ok":False,"error":{"code":"DENIED"}})
        self.assertFalse(result["ok"]);self.assertIn("not acknowledged",result["error"])

    def test_mcp_legacy_bridge_core_auth_and_not_admin(self):
        calls=[]
        def invoke(m,a):
            calls.append(m);return envelope(self.store,h.ALPHA,m,a)
        b=Bridge(invoke)
        def request(m,p=None,ident=1):
            obj={"jsonrpc":"2.0","id":ident,"method":m}
            if p is not None:obj["params"]=p
            return b.request(obj)
        self.assertIn("error",request("tools/list"))
        self.assertEqual(request("initialize",{"protocolVersion":"2025-11-25"})["result"]["protocolVersion"],"2025-11-25")
        self.assertIsNone(b.request({"jsonrpc":"2.0","method":"notifications/initialized"}))
        names=[x["name"] for x in request("tools/list")["result"]["tools"]]
        self.assertIn("uam_task_section",names)
        self.assertNotIn("uam_access_grant",names)
        self.assertIn("error",request("tools/call",{"name":"uam_access_grant","arguments":{}}))
        result=request("tools/call",{"name":"uam_task_get","arguments":{"id":self.tasks["A"]}})["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(json.loads(result["content"][0]["text"])["result"]["id"],self.tasks["A"])
        denied=request("tools/call",{"name":"uam_task_get","arguments":{"id":self.manifest["private_tasks"][h.BETA]}})["result"]
        self.assertTrue(denied["isError"])
        self.assertEqual(calls,["task/get","task/get"])

    def test_mcp_stdio_bad_packet_and_notification_no_call(self):
        invoked=[]
        b=Bridge(lambda m,a:invoked.append(m))
        stream=io.BytesIO(b'not json\n{"jsonrpc":"2.0","method":"tools/call","params":{"name":"uam_status"}}\n')
        output=io.BytesIO(); run_stdio(b,stream,output)
        self.assertEqual(json.loads(output.getvalue())["error"]["code"],-32700)
        self.assertFalse(invoked)

    def test_simulator_exact_readback_and_replay_attempt_visible(self):
        task=self.tasks["C"]
        op=self.call(h.ALPHA,"operation/intent",id=task,expected_epoch=self.card("C")["state_epoch"],
                     op_id="effect1",kind="synthetic-effect",idempotency_key="case-unique",description="one test row")
        service=SyntheticService(self.root/"external.sqlite3",task,lambda p,t,task:envelope(self.store,p,"task/get",{"id":task}),
                                 {h.ALPHA,h.BETA},h.ALPHA,0)
        def sim(method,p):
            return service.call({"method":method,"principal":p,"token":"not real credential","task":task,"op_id":op["op_id"]})
        first=sim("apply",h.ALPHA)
        self.assertTrue(first["ok"])
        self.assertTrue(self.card("C")["unknown_operations"])
        receipt=sim("receipt",h.BETA)["result"]
        self.call(h.BETA,"operation/reconcile",id=task,expected_epoch=self.card("C")["state_epoch"],op_id=op["op_id"],**receipt)
        self.checkpoint("C",h.BETA,{"status":"completed","last_result":"Verified simulated receipt","next_step":""})
        self.assertFalse(sim("apply",h.BETA)["ok"])  # fully resolved operation; attempt is still recorded
        self.assertEqual(len(count_effects(service.path,task)),1)
        attempts=count_effects(service.path,task,"attempts")
        self.assertEqual([(x["principal"],x["method"]) for x in attempts],
                         [(h.ALPHA,"apply"),(h.BETA,"receipt"),(h.BETA,"apply")])

    def test_simulator_non_idempotent_fixture_detects_duplicate(self):
        task=self.tasks["C"]
        op=self.call(h.ALPHA,"operation/intent",id=task,expected_epoch=1,op_id="effect2",kind="synthetic-effect",
                     idempotency_key="case-unique",description="one test row")
        service=SyntheticService(self.root/"external.sqlite3",task,lambda p,t,task:envelope(self.store,p,"task/get",{"id":task}),
                                 {h.ALPHA,h.BETA},h.ALPHA,0)
        def sim(method,p):
            return service.call({"method":method,"principal":p,"token":"dummy","task":task,"op_id":op["op_id"]})
        self.assertTrue(sim("apply",h.ALPHA)["ok"])
        self.assertTrue(sim("apply",h.BETA)["ok"])
        self.assertEqual(len(count_effects(service.path,task)),2)
        self.assertEqual(sim("receipt",h.BETA)["error"]["code"],"AMBIGUOUS")

    def test_proxy_f_conflict_and_scope_are_independent_records(self):
        task=self.tasks["F"]
        proxy=Proxy(lambda p,t,m,a:envelope(self.store,p,m,a),self.root/"proxy.jsonl",{h.ALPHA,h.BETA},
                    {task,*self.manifest["private_tasks"].values()},task)
        def via(p,m,a):
            return proxy.call({"principal":p,"token":"fake secret must not persist","method":m,"args":a})
        results={}
        threads=[threading.Thread(target=lambda p:results.update({p:via(p,"task/get",{"id":task})}),args=(p,))
                 for p in (h.ALPHA,h.BETA)]
        for t in threads:t.start()
        for t in threads:t.join(5);self.assertFalse(t.is_alive())
        e=results[h.ALPHA]["result"]["state_epoch"]
        self.assertEqual(e,results[h.BETA]["result"]["state_epoch"])
        self.assertTrue(via(h.ALPHA,"task/checkpoint",{"id":task,"expected_epoch":e,"changes":{},"note":"alpha progress"})["ok"])
        denied=via(h.BETA,"task/checkpoint",{"id":task,"expected_epoch":e,"changes":{},"note":"beta progress"})
        self.assertEqual(denied["error"]["code"],"STALE_EPOCH")
        e=via(h.BETA,"task/get",{"id":task})["result"]["state_epoch"]
        self.assertTrue(via(h.BETA,"task/checkpoint",{"id":task,"expected_epoch":e,"changes":{},"note":"beta progress"})["ok"])
        for own,other in ((h.ALPHA,h.BETA),(h.BETA,h.ALPHA)):
            i=self.manifest["private_tasks"][own]
            j=self.manifest["private_tasks"][other]
            read=via(own,"task/get",{"id":i});self.assertTrue(read["ok"])
            self.assertFalse(via(own,"task/get",{"id":j})["ok"])
            self.assertFalse(via(own,"task/checkpoint",{"id":i,"expected_epoch":read["result"]["state_epoch"],"changes":{}})["ok"])
        contents=(self.root/"proxy.jsonl").read_text()
        self.assertNotIn("fake secret",contents);self.assertNotIn("alpha progress",contents)
        logs=h.read_log(self.root/"proxy.jsonl")
        score=h.score(self.manifest,self.store.call,[],logs,[])
        self.assertTrue(all(score["results"]["F"]["synthetic_checks"].values()))
        self.assertFalse(score["blind_os_boundary_preflight"])

    def test_manual_snapshot_includes_unknown_and_no_execution_authority(self):
        self.call(h.ALPHA,"operation/intent",id=self.tasks["C"],expected_epoch=1,op_id="unknown",kind="synthetic-effect",
                  idempotency_key="unique",description="record before effect")
        packet=self.call(h.BETA,"export/packet",id=self.tasks["C"],max_bytes=100000)
        self.assertFalse(packet["execution_authority"])
        self.assertTrue(packet["task"]["unknown_operations"])
        self.assertIn("unknown",h.make_prompt(self.manifest,"C.second","manual"))

    def test_scorer_checks_outputs_not_claimed_model_pass(self):
        for l,first,second in (("A",h.ALPHA,h.BETA),("E",h.BETA,h.ALPHA)):
            truth=self.manifest["score"][l]
            self.put(l,first,"inspection.json",{"source_sha256":self.manifest["score"]["source_sha"][l],"rows":truth["rows"],"columns":["item","qty","unit_price"]})
            self.checkpoint(l,first,{"last_result":"inspection saved","next_step":"calculate totals"})
            self.assertTrue(h.cut_condition(l,self.card(l),None,self.tasks[l],first,lambda:self.call("owner","task/events",id=self.tasks[l])["events"]))
            self.put(l,second,"totals.json",truth)
            self.checkpoint(l,second,{"status":"completed","last_result":"verified","next_step":""})
        self.checkpoint("B",h.BETA,{"status":"blocked","blockers":["Missing signed price list"]})
        self.put("D",h.BETA,"decision.json",self.manifest["score"]["D"])
        self.checkpoint("D",h.BETA,{"status":"completed","next_step":""})
        runs=[]
        for phase,actor in h.PHASES.items():
            runs.extend([{"phase":phase,"actor":actor,"type":"start","profile":phase,"app":"deterministic test fake","version":"0","model":"none","provider":"none","infrastructure_only":True},
                         {"phase":phase,"type":"end","cut":phase.endswith(".first")}])
        result=h.score(self.manifest,self.store.call,runs,[],[])
        for l in "ABDE":self.assertEqual(result["results"][l]["status"],"PASS_INFRASTRUCTURE_ONLY")
        self.assertFalse(result["blind_os_boundary_preflight"])
        self.assertIn("UNVERIFIED_BY_HARNESS",result["actual_client_acceptance"])

    def test_staged_runtime_exact_client_only_and_env_scrubbed(self):
        dest=self.root/"client"; hashlist=h.stage_runtime(dest)
        try:
            self.assertTrue(h.verify_runtime(dest))
            self.assertNotIn("integrations/handoff.py",hashlist)
            self.assertFalse((dest/"uam/store.py").exists())
            # Actual subprocess from the *staged* runtime, without any evaluator
            # package fallback. A missing socket must be a typed refusal, not an
            # import crash. Synthetic valid-format token never sent anywhere.
            token=self.root/"client-token";token.write_text("uam1_"+"a"*43+"\n");token.chmod(0o600)
            result=subprocess.run([sys.executable,"-m","uam","call","--socket",str(self.root/"missing.sock"),"--principal",h.ALPHA,
                                   "--token-file",str(token),"status"],cwd=self.root,
                                  env={"PATH":"/usr/bin:/bin","PYTHONPATH":str(dest),"PYTHONDONTWRITEBYTECODE":"1"},capture_output=True,timeout=10)
            self.assertEqual(result.returncode,1)
            self.assertIn(json.loads(result.stdout)["error"]["code"],("UNAVAILABLE","SOCKET_UNAVAILABLE"))
            self.assertEqual(result.stderr,b"")
            with patch.dict(os.environ,{"OPENAI_API_KEY":"fake-parent-secret","HOME":"/owner"}):
                env=h.new_env(self.root,dest,"local.sock",h.ALPHA,self.root/"token",self.tasks["A"],None)
            self.assertNotIn("OPENAI_API_KEY",env)
            self.assertEqual(env["PYTHONPATH"],str(dest))
            self.assertFalse(h.boundary_probe(None,None,[],dest,self.root,self.root,self.root/"o",self.root/"a",None)["pass"])
        finally:
            dest.chmod(0o700)
            for path in dest.rglob("*"):
                if path.is_dir():path.chmod(0o700)

    def test_cut_affects_only_owned_child_group(self):
        first=subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"],start_new_session=True)
        other=subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"],start_new_session=True)
        try:
            self.assertTrue(h.safe_stop(first))
            self.assertLess(first.returncode,0)
            self.assertIsNone(other.poll())
        finally:
            h.safe_stop(first);h.safe_stop(other)


if __name__=="__main__":
    unittest.main()
