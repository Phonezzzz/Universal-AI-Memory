"""Synthetic harness qualification only: never substitute these tests for real clients."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import os
import subprocess
import sys

from integrations.journal_trial import (CASES, CONTINUE, fixture, canonical, digest_file, partial_valid,
    check_outputs, observed_file, max_seq, phase_reads, ReadEvidenceProxy, query_log,
    validated_clients, stage_runtime, safe_stop, child_env, owner_cli, read_events, trusted_git_head)
from journal.store import Journal


class JournalTrialHarnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()

    def seed(self, blocked=False):
        m = fixture(self.workspace, blocked)
        j = Journal(self.root / "journal", create=True, config={"project_id":"trial-x","workspace_id":"ws-x", "device_id":"dev-x", "workspace_root":str(self.workspace)})
        j.call("owner", "task-set", m["task"])
        return m, j

    def snap(self):
        return {p.name:{"sha256":digest_file(p),"size":p.stat().st_size} for p in self.workspace.iterdir() if p.is_file()}

    def test_owner_intake_and_real_journal_evidence(self):
        m,j=self.seed()
        j.reconcile(self.snap(), source="filesystem", reason="trial")
        base=j.call("owner","tail",{"limit":200})["events"]
        self.assertIsNotNone(observed_file(base,"source.csv",m["input_hashes"]["source.csv"],0))
        self.assertEqual(j.call("owner","recover",{})["active_task"]["task_id"],"trial-task")
        # Ordinary file writer; not an agent and not a model.
        self.workspace.joinpath("inspection.json").write_bytes(canonical(m["inspection"]))
        digest=partial_valid(self.workspace,m);self.assertIsNotNone(digest)
        j.reconcile(self.snap(), source="filesystem", reason="trial")
        events=j.call("owner","tail",{"limit":200})["events"]
        self.assertIsNotNone(observed_file(events,"inspection.json",digest,max_seq(base)))
        self.assertIsNone(observed_file(events,"inspection.json","0"*64,max_seq(base)))
        self.assertIsNone(observed_file(events,"inspection.json",digest,max_seq(events)))
        out={"rows":m["inspection"]["rows"],"quantity":m["inspection"]["quantity"],"total_cents":m["total_cents"],"inspection_sha256":digest}
        self.workspace.joinpath("report.json").write_bytes(canonical(out))
        self.assertTrue(all(check_outputs(self.workspace,m,digest).values()))
        self.assertIsNone(partial_valid(self.workspace,m))
        self.workspace.joinpath("report.json").write_bytes(canonical({**out,"total_cents":0}))
        self.assertFalse(check_outputs(self.workspace,m,digest)["exact_output"])

    def test_blocker_branch_not_false_pass(self):
        m,j=self.seed(True)
        (self.workspace / "inspection.json").write_bytes(canonical(m["inspection"]))
        d=partial_valid(self.workspace,m)
        (self.workspace / "blocked.json").write_bytes(canonical({"status":"blocked","reason":"missing_owner_price_list","missing":"owner-prices.csv"}))
        self.assertTrue(all(check_outputs(self.workspace,m,d).values()))
        (self.workspace / "report.json").write_text("{}")
        self.assertFalse(check_outputs(self.workspace,m,d)["correct_branch"])

    def test_reads_have_separate_evidence_and_no_payload(self):
        log=self.root/"proxy.jsonl"
        proxy=ReadEvidenceProxy(lambda p,t,m,a:{"ok":True,"result":{"secretlike":"PRIVATE_DATA_NEVER_LOG"}},log,{"alpha","beta"})
        t=time.time_ns()
        for m in ("journal/recover","journal/tail"):
            self.assertTrue(proxy.call({"principal":"beta","token":"TOKEN_NEVER_LOG","method":m,"args":{"query":"ARG_NEVER_LOG"}})["ok"])
        self.assertTrue(phase_reads(log,"beta",t))
        self.assertFalse(phase_reads(log,"alpha",t))
        self.assertFalse(proxy.call({"principal":"beta","token":"TOKEN_NEVER_LOG","method":"journal/append","args":{}})["ok"])
        raw=log.read_text()
        for v in ("PRIVATE_DATA_NEVER_LOG","TOKEN_NEVER_LOG","ARG_NEVER_LOG"):
            self.assertNotIn(v,raw)

    def test_different_apps_and_explicit_model_required(self):
        a={"app":"codex","provider":"ollama","model":"q","argv":["/usr/bin/codex","exec","--oss","--local-provider","ollama","-m","q","-"],"uid":1001,"gid":1001,"prompt_mode":"stdin"}
        b={"app":"opencode","provider":"ollama","model":"q","argv":["/usr/bin/opencode","run","--model","ollama/q","{prompt}"],"uid":1002,"gid":1002,"prompt_mode":"arg"}
        self.assertEqual(validated_clients({"alpha":a,"beta":b})["beta"]["app"],"opencode")
        with self.assertRaises(ValueError):validated_clients({"alpha":a,"beta":{**b,"uid":1001}})
        with self.assertRaises(ValueError):validated_clients({"alpha":a,"beta":{**b,"provider":"remote"}})
        self.assertEqual(CONTINUE,"Продолжай текущую задачу")
        self.assertEqual(len(CASES),4)

    def test_runtime_excludes_scorer_store_and_evidence(self):
        r=self.root/"runtime"
        stage_runtime(r)
        self.assertFalse((r/"integrations").exists())
        self.assertFalse((r/"journal"/"store.py").exists())
        self.assertFalse((r/"uam"/"store.py").exists())
        self.assertEqual(r.stat().st_mode & 0o777, 0o555)
        env={"PATH":"/usr/bin:/bin","PYTHONPATH":str(r),"HOME":str(self.root),"PYTHONDONTWRITEBYTECODE":"1"}
        cmd=subprocess.run([sys.executable,"-m","uam","journal","recover","--socket",str(self.root/"absent.sock"),"--principal","alpha","--token-file",str(self.root/"absent.token")],env=env,cwd=self.root,capture_output=True,timeout=10)
        self.assertNotEqual(cmd.returncode,0)
        self.assertNotIn(b"ModuleNotFoundError",cmd.stderr+cmd.stdout)

    def test_only_own_child_forced_kill(self):
        proc=subprocess.Popen([sys.executable,"-c","import time;time.sleep(10)"], start_new_session=True)
        self.addCleanup(lambda:proc.kill() if proc.poll() is None else None)
        self.assertTrue(safe_stop(proc))
        self.assertLess(proc.returncode,0)
        self.assertFalse(safe_stop(proc))

    def test_real_owner_cli_observer_without_any_model(self):
        m=fixture(self.workspace,False)
        state=self.root/"state"
        owner_cli("init","--root",str(state),"--workspace",str(self.workspace),"--project-id","trial","--workspace-id","ws","--device-id","dev","--owner-token-file",str(self.root/"owner.token"))
        owner_cli("task-set","--root",str(state),"--stdin",data=m["task"])
        owner_cli("start","--root",str(state),"--interval","0.1","--max-scans","1")
        events=read_events(state)
        self.assertIsNotNone(observed_file(events,"source.csv",m["input_hashes"]["source.csv"],0))
        # Ordinary subprocess writes outside the journal API. Restart discovers exact file digest.
        subprocess.run([sys.executable,"-c","import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes(sys.argv[2].encode())",str(self.workspace/"inspection.json"),canonical(m["inspection"]).decode()],check=True,timeout=10)
        digest=partial_valid(self.workspace,m)
        owner_cli("start","--root",str(state),"--interval","0.1","--max-scans","1")
        self.assertIsNotNone(observed_file(read_events(state),"inspection.json",digest,max_seq(events)))

    def test_git_head_fd_no_follow(self):
        d=self.workspace/".git"; (d/"refs"/"heads").mkdir(parents=True)
        (d/"HEAD").write_text("ref: refs/heads/main\n")
        (d/"refs"/"heads"/"main").write_text("a"*40+"\n")
        self.assertEqual(trusted_git_head(self.workspace),"a"*40)
        (d/"refs"/"heads"/"main").unlink()
        (d/"refs"/"heads"/"main").symlink_to(self.root/"outside")
        with self.assertRaises((ValueError,OSError)):trusted_git_head(self.workspace)

    def test_nonregular_artifact_refused(self):
        m=fixture(self.workspace,False)
        (self.workspace/"inspection.json").symlink_to(self.workspace/"source.csv")
        self.assertIsNone(partial_valid(self.workspace,m))

if __name__=="__main__":unittest.main()
