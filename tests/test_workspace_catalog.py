"""Synthetic catalog contracts; no live source/network/LLM."""
from __future__ import annotations

import hashlib
import pathlib
import tempfile
import unittest
from unittest.mock import patch

from uam.store import StoreError
from uam.workspace_catalog import Catalog


def blob(text):
    raw = text.encode("utf-8")
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def doc(path="projects/a/note.md", project="a", text="First proposal.\nSecond observation."):
    return {"path": path, "project": project, "blob": blob(text), "author": "Synthetic",
            "date": "2026-12-29T10:00:00+00:00", "text": text}


def snap(number, docs, errors=None):
    return {"repo": "example/knowledge", "commit": f"{number:040x}",
            "observed_at": f"2026-12-29T10:{number:02}:00+00:00",
            "documents": docs, "errors": [] if errors is None else errors}


def extraction(quote="First proposal."):
    return {"title": quote, "summary": quote, "claims": [{"kind": "proposal",
            "text": quote, "line_start": 1, "line_end": 1, "quote": quote}],
            "keywords": ["proposal"], "possible_conflicts": [],
            "method": "deterministic", "status": "complete"}


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = pathlib.Path(self.temp.name) / "catalog.sqlite3"
        self.catalog = Catalog(self.path, create=True)

    def test_not_created_on_read(self):
        with self.assertRaises(StoreError):
            Catalog(self.path.parent / "missing.sqlite3")
        self.assertFalse((self.path.parent / "missing.sqlite3").exists())

    def test_search_scope_and_same_blob_dedup(self):
        d = doc()
        d["extraction"] = extraction()
        same = doc("projects/a/duplicate.md")
        other = doc("projects/b/private.md", "b", text=d["text"])
        self.assertTrue(self.catalog.needs_extraction("a", d["blob"]))
        self.catalog.reconcile(snap(1, [d, same, other]))
        self.assertFalse(self.catalog.needs_extraction("a", d["blob"]))
        a = self.catalog.search("a", "proposal")
        self.assertEqual(len(a), 2)
        self.assertTrue(all(x["project"] == "a" and x["non_authoritative"] for x in a))
        self.assertEqual(self.catalog.status("a")["pending_jobs"], 1)
        self.assertEqual(self.catalog.status("b")["pending_jobs"], 1)
        self.assertEqual(self.catalog.search("c", "proposal"), [])
        self.assertTrue(self.catalog.status("a")["complete"])
        self.assertEqual(a[0]["source"]["commit"], f"{1:040x}")

    def test_versions_delete_rename_readd_and_current(self):
        a = doc()
        self.catalog.reconcile(snap(1, [a]))
        self.catalog.reconcile(snap(2, [doc(text="New note")]))
        self.assertEqual(self.catalog.search("a", "proposal"), [])
        hist = self.catalog.search("a", "proposal", history=True)
        self.assertEqual(len(hist), 1)
        self.assertFalse(hist[0]["current"])
        self.assertEqual(hist[0]["retired_reason"], "replaced")
        self.assertEqual(hist[0]["retired_commit"], f"{2:040x}")
        moved = doc("projects/a/renamed.md", text="New note")
        self.catalog.reconcile(snap(3, [moved]))
        past = self.catalog.source("a", a["path"], f"{2:040x}", moved["blob"])
        self.assertEqual(past["retired_reason"], "renamed")
        self.assertEqual(past["renamed_to"], moved["path"])
        self.catalog.reconcile(snap(4, []))
        self.assertFalse(self.catalog.search("a", "note"))
        self.catalog.reconcile(snap(5, [a]))
        self.assertEqual(len(self.catalog.search("a", "proposal", history=True)), 2)
        self.assertEqual(self.catalog.list_current("a")[0]["commit"], f"{5:040x}")
        self.assertEqual(self.catalog.status("a")["pending_jobs"], 2)

    def test_incomplete_and_stale_preserve_previous_snapshot(self):
        d = doc()
        self.catalog.reconcile(snap(1, [d]))
        self.catalog.reconcile(snap(2, [], [{"project":"b","path":"projects/b/private.txt","code":"forbidden"}]))
        st = self.catalog.status("a")
        self.assertFalse(st["complete"])
        self.assertEqual(st["commit"], f"{1:040x}")
        self.assertEqual(st["attempted_commit"], f"{2:040x}")
        self.assertNotIn("private", str(st))
        self.assertEqual(len(self.catalog.list_current("a")), 1)
        with self.assertRaises(StoreError):
            self.catalog.reconcile(snap(1, []))
        self.assertEqual(len(self.catalog.list_current("a")), 1)

    def test_invalid_blob_rejects_all_documents(self):
        d = doc(); bad = doc("projects/a/new.md"); bad["blob"] = "0"*40
        self.catalog.reconcile(snap(1, [d]))
        self.catalog.reconcile(snap(2, [bad, doc("projects/a/valid.md")]))
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertEqual([x["path"] for x in self.catalog.list_current("a")], [d["path"]])

    def test_same_commit_idempotence_and_conflict(self):
        d = doc(); s = snap(1, [d])
        self.catalog.reconcile(s)
        self.catalog.reconcile(s)
        self.assertEqual(self.catalog.status("a")["history_revisions"], 1)
        self.catalog.reconcile({**s, "observed_at": "2026-12-29T11:00:00+00:00", "documents": []})
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertEqual(len(self.catalog.list_current("a")), 1)

    def test_interrupted_poll_and_recovery(self):
        self.catalog.reconcile(snap(1, [doc()]))
        self.catalog.begin_poll("example/knowledge", "2026-12-29T10:02:00+00:00")
        reopened = Catalog(self.path)
        self.assertFalse(reopened.status("a")["complete"])
        self.assertEqual(len(reopened.list_current("a")), 1)
        reopened.reconcile(snap(2, [doc()]))
        self.assertTrue(reopened.status("a")["complete"])

    def test_bounded_projection_no_full_text_persisted(self):
        original = "First proposal.\n" + ("repeat_data " * 4000) + "\nUnique tail sentinel."
        d = doc(text=original)
        d["extraction"] = extraction()
        self.catalog.reconcile(snap(1, [d]))
        self.assertNotIn(original.encode(), self.path.read_bytes())
        self.assertLessEqual(len(self.catalog.list_current("a")[0]["excerpt"]), 500)

    def test_malicious_extraction_cannot_grant_authority_or_false_quote(self):
        d = doc(); d["extraction"] = extraction("not in source")
        self.catalog.reconcile(snap(1, [d]))
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertFalse(self.catalog.list_current("a"))
        d["extraction"] = {**extraction(), "accepted": True}
        self.catalog.reconcile(snap(2, [d]))
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertFalse(self.catalog.list_current("a"))

    def test_retry_lease_and_finish_exact_source(self):
        d = doc(); d["extraction"] = extraction()
        self.catalog.reconcile(snap(1, [d]))
        with patch("uam.workspace_catalog.time.time", return_value=1000):
            job = self.catalog.next_job()
            self.assertEqual(job["project"], "a")
            self.assertEqual(job["blob"], d["blob"])
            self.assertNotIn("text", job)
            self.assertIsNone(self.catalog.next_job())
            self.assertTrue(self.catalog.fail_job(job, "ollama_unavailable"))
            self.assertIsNone(self.catalog.next_job())
        with patch("uam.workspace_catalog.time.time", return_value=1002):
            reopened = Catalog(self.path)
            second = reopened.next_job()
            self.assertEqual(second["id"], job["id"])
            self.assertNotEqual(second["token"], job["token"])
            self.assertFalse(reopened.finish_job({**job, "text": d["text"]}, extraction()))
            with self.assertRaises(StoreError):
                reopened.finish_job({**second, "text": "fake"}, extraction())
            ok = {**extraction(), "method":"deterministic+ollama",
                  "enrichment_status":"complete"}
            self.assertTrue(reopened.finish_job({**second, "text": d["text"]}, ok))
            self.assertIsNone(reopened.next_job())
        self.assertEqual(reopened.status("a")["completed_jobs"], 1)

    def test_crashed_job_lease_expires_and_stale_worker_cannot_finish(self):
        d = doc(); self.catalog.reconcile(snap(1,[d]))
        with patch("uam.workspace_catalog.time.time", return_value=1000):
            old = self.catalog.next_job()
        with patch("uam.workspace_catalog.time.time", return_value=100000):
            c = Catalog(self.path); new = c.next_job()
            self.assertEqual(new["id"], old["id"])
            self.assertFalse(c.fail_job(old, "old"))
            self.assertTrue(c.fail_job(new, "network"))

    def test_large_report_rare_late_term_and_explicit_coverage_bound(self):
        text = (" ".join(f"concept{i:05}" for i in range(22000)) + "\n" +
                "rare_later_section_marker\n")
        d=doc("projects/a/report.md",text=text)
        self.catalog.reconcile(snap(1,[d]))
        hit=self.catalog.search("a","rare_later_section_marker")
        self.assertEqual(len(hit),1)
        self.assertFalse(hit[0]["search_coverage"]["truncated"])
        self.assertGreater(hit[0]["search_coverage"]["terms"],21000)
        larger=doc("projects/a/report.md",text=" ".join(f"lexeme{i:05}" for i in range(34000)))
        self.catalog.reconcile(snap(2,[larger]))
        row=self.catalog.list_current("a")[0]
        self.assertTrue(row["search_coverage"]["truncated"])
        self.assertEqual(row["search_coverage"]["terms"],32768)
        self.assertEqual(self.catalog.status("a")["search_truncated_documents"],1)

    def test_terminal_skip_is_not_retried_and_reason_scoped(self):
        d=doc(); d["extraction"]=extraction()
        self.catalog.reconcile(snap(1,[d,doc("projects/b/private.md","b")]))
        job=self.catalog.next_job()
        self.assertEqual(job["project"],"a")
        skip={**extraction(),"enrichment_status":"skipped","enrichment_error":"source_exceeds_model_budget"}
        self.assertTrue(self.catalog.finish_job({**job,"text":d["text"]},skip))
        self.assertEqual(self.catalog.status("a")["skipped_jobs"],1)
        self.assertEqual(self.catalog.status("a")["job_errors"],[{"code":"source_exceeds_model_budget","count":1}])
        self.assertEqual(self.catalog.status("b")["job_errors"],[])
        self.assertEqual(self.catalog.next_job()["project"],"b")
        self.assertIsNone(self.catalog.next_job())

    def test_cannot_remove_prior_grounded_claims(self):
        d=doc();d["extraction"]=extraction()
        self.catalog.reconcile(snap(1,[d]))
        job=self.catalog.next_job()
        bad={**extraction(),"claims":[],"method":"deterministic+ollama","enrichment_status":"complete"}
        with self.assertRaises(StoreError):
            self.catalog.finish_job({**job,"text":d["text"]},bad)
        self.assertEqual(self.catalog.search("a","proposal")[0]["extraction"]["claims"],extraction()["claims"])

    def test_enrichment_added_claim_cannot_drop_negation_or_change_kind(self):
        d=doc(text="First proposal.\nDo not use SQLite for production.")
        d["extraction"]=extraction()
        self.catalog.reconcile(snap(1,[d]))
        job=self.catalog.next_job()
        base={**extraction(),"method":"deterministic+ollama","enrichment_status":"complete"}
        def result(quote,kind="proposal"):
            claim={"kind":kind,"text":quote,"line_start":2,"line_end":2,"quote":quote}
            return {**base,"claims":[*base["claims"],claim]}
        with self.assertRaises(StoreError):
            self.catalog.finish_job({**job,"text":d["text"]},result("use SQLite for production."))
        with self.assertRaises(StoreError):
            self.catalog.finish_job({**job,"text":d["text"]},result("Do not use SQLite for production.","reported_decision"))
        self.assertEqual(self.catalog.list_current("a")[0]["extraction"]["claims"],base["claims"])
        self.assertTrue(self.catalog.finish_job({**job,"text":d["text"]},result("Do not use SQLite for production.")))
        self.assertEqual(self.catalog.status("a")["completed_jobs"],1)

    def test_secret_and_invalid_claim_type_fail_closed(self):
        bad=doc(text="Synthetic test " + "AKIA" + "A"*16)
        self.catalog.reconcile(snap(1,[bad]))
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertFalse(self.catalog.list_current("a"))
        d=doc(); d["extraction"]=extraction()
        d["extraction"]["claims"][0]["kind"]=[]
        self.catalog.reconcile(snap(2,[d]))
        self.assertFalse(self.catalog.status("a")["complete"])

    def test_crlf_evidence_preserves_lf_numbering(self):
        original="First proposal.\r\nSecond observation.\r"
        d=doc(text=original)
        d["extraction"]=extraction()
        self.catalog.reconcile(snap(1,[d]))
        self.assertTrue(self.catalog.status("a")["complete"])

    def test_technical_budget_citations_are_not_credentials(self):
        from uam.workspace_extract import extract
        text=("## Recommendations\n"
              "- max_tokens: 120000\n"
              "- See workspace_token.py:123-145\n"
              "- €/token: лимит для проверки.\n")
        d=doc("projects/a/tech.md",text=text)
        d["extraction"]=extract(text,path=d["path"])
        self.catalog.reconcile(snap(1,[d]))
        self.assertTrue(self.catalog.status("a")["complete"])
        self.assertEqual(len(self.catalog.search("a","max_tokens")),1)
        unsafe=doc(text="token: fixture.py:123")
        self.catalog.reconcile(snap(2,[unsafe]))
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertEqual(self.catalog.list_current("a")[0]["path"],d["path"])

    def test_integrated_actual_git_snapshot_enrichment_skip(self):
        from uam.workspace_source import GitSource, poll_once, enrich_one
        from uam.workspace_extract import enrich_ollama
        import os, subprocess
        repo=self.path.parent/"git-source"
        repo.mkdir()
        env={"PATH":os.environ["PATH"],"GIT_CONFIG_NOSYSTEM":"1",
             "GIT_CONFIG_GLOBAL":"/dev/null","HOME":str(self.path.parent),
             "GIT_AUTHOR_NAME":"Synthetic","GIT_AUTHOR_EMAIL":"none@example.invalid",
             "GIT_COMMITTER_NAME":"Synthetic","GIT_COMMITTER_EMAIL":"none@example.invalid"}
        def git(*args):
            return subprocess.check_output(["git","-C",str(repo),*args],env=env,
                                           stderr=subprocess.DEVNULL).decode().strip()
        git("init","--initial-branch=main")
        git("remote","add","origin","https://github.com/example/knowledge.git")
        path=repo/"projects/a/report.md";path.parent.mkdir(parents=True)
        path.write_text("# Report\n"+("ordinary synthetic evidence " * 18000)+
                        "\nRecommendation: rare_late_check\n",encoding="utf-8")
        git("add","--all");git("commit","-m","Synthetic fixture")
        head=git("rev-parse","HEAD")
        src=GitSource(repo,repo="example/knowledge",branch="main",projects={"a":"a"})
        result=poll_once(src,self.catalog)
        self.assertTrue(result["complete"])
        self.assertEqual(result["last_complete_commit"],head)
        self.assertEqual(self.catalog.search("a","rare_late_check")[0]["source"]["commit"],head)
        # Repeated poll leaves one source occurrence and no duplicate extraction job.
        self.assertTrue(poll_once(src,self.catalog)["complete"])
        self.assertEqual(self.catalog.status("a")["history_revisions"],1)
        with patch("uam.workspace_extract._request_ollama",side_effect=AssertionError("network forbidden")):
            self.assertTrue(enrich_one(src,self.catalog,lambda text,path: enrich_ollama(
                text,path=path,model="synthetic-local")))
        self.assertEqual(self.catalog.status("a")["skipped_jobs"],1)
        self.assertIsNone(self.catalog.next_job())

    def test_related_duplicate_conflict_reference_and_scope(self):
        positive = "Proposal: use SQLite catalog for discovery."
        negative = "Proposal: do not use SQLite catalog for discovery."
        a = doc("projects/a/anchor.md", text=positive)
        b = doc("projects/a/opposition.md", text=negative)
        same = doc("projects/a/duplicate.md", text=positive)
        link = doc("projects/a/reference.md", text="See projects/a/anchor.md.")
        foreign = doc("projects/b/private.md", "b", text=negative)
        for d in (a, b, foreign):
            d["extraction"] = {**extraction(d["text"]), "keywords":["sqlite","catalog"]}
        self.catalog.reconcile(snap(1,[a,b,same,link,foreign]))
        result = self.catalog.related("a",a["path"],f"{1:040x}")
        self.assertTrue(result["non_authoritative"])
        self.assertTrue(result["partial"])
        self.assertTrue(result["snapshot_complete"])
        self.assertEqual(result["scanned_documents"],3)
        rows = {r["source"]["path"]:r for r in result["related"]}
        self.assertEqual(set(rows),{b["path"],same["path"],link["path"]})
        self.assertIn("identical_blob", rows[same["path"]]["reasons"])
        self.assertIn("source_reference",rows[link["path"]]["reasons"])
        self.assertIn("keyword_overlap", rows[b["path"]]["reasons"])
        self.assertIn("possible_conflict", rows[b["path"]]["reasons"])
        pair=rows[b["path"]]["possible_conflicts"][0]
        self.assertEqual(pair["left_claim"]["quote"],positive)
        self.assertEqual(pair["right_claim"]["quote"],negative)
        self.assertIn("sqlite",pair["shared_terms"])
        self.assertNotIn("private",str(result))
        self.assertIsNone(self.catalog.related("b",a["path"],f"{1:040x}"))
        self.assertIsNone(self.catalog.related("a",a["path"],f"{2:040x}"))
        self.assertTrue(self.catalog.related("a",a["path"],f"{1:040x}",limit=1)["truncated"])

    def test_related_historical_anchor_current_candidates(self):
        anchor=doc("projects/a/old.md")
        duplicate=doc("projects/a/same.md")
        self.catalog.reconcile(snap(1,[anchor,duplicate]))
        self.catalog.reconcile(snap(2,[duplicate]))
        result=self.catalog.related("a",anchor["path"],f"{1:040x}")
        self.assertEqual(result["source"]["commit"],f"{1:040x}")
        self.assertEqual(result["snapshot_commit"],f"{2:040x}")
        self.assertEqual(result["related"][0]["source"]["path"],duplicate["path"])
        self.catalog.reconcile(snap(3,[],[{"code":"offline"}]))
        result=self.catalog.related("a",anchor["path"],f"{1:040x}")
        self.assertFalse(result["snapshot_complete"])
        self.assertEqual(len(result["related"]),1)
        with patch("uam.workspace_catalog.MAX_RELATED_CANDIDATES",0):
            result=self.catalog.related("a",anchor["path"],f"{1:040x}")
        self.assertTrue(result["truncated"])
        self.assertEqual(result["scanned_documents"],0)

    def test_unsupported_format_notice_scope_and_snapshot_provenance(self):
        def notice(path,project):
            return {"code":"UNSUPPORTED_FORMAT","path":path,"project":project,"blob":"a"*40}
        a=notice("projects/a/research.tar.gz","a")
        b=notice("projects/b/foreign.zip","b")
        first={**snap(1,[doc()]),"notices":[a,b]}
        self.assertTrue(self.catalog.reconcile(first)["complete"])
        reopened=Catalog(self.path)
        status=reopened.status("a")
        self.assertEqual(status["unsupported_documents"],1)
        self.assertTrue(status["projection_partial"])
        self.assertTrue(status["complete"])
        self.assertEqual(status["notices"],[{**a,"commit":f"{1:040x}"}])
        self.assertNotIn("foreign",str(status))
        self.assertNotIn("research.tar.gz",str(reopened.list_current("a")))
        self.assertEqual(reopened.status("b")["notices"],[{**b,"commit":f"{1:040x}"}])
        self.assertFalse(reopened.status("other")["projection_partial"])
        reopened.reconcile({**snap(2,[],[{"code":"offline"}]),"notices":[]})
        self.assertEqual(reopened.status("a")["notices"],[{**a,"commit":f"{1:040x}"}])
        self.assertFalse(reopened.status("a")["complete"])
        reopened.reconcile(snap(3,[doc()]))
        self.assertEqual(reopened.status("a")["unsupported_documents"],0)
        self.assertFalse(reopened.status("a")["projection_partial"])

    def test_unsupported_notices_invalid_sensitive_conflict_and_limit(self):
        value={"code":"UNSUPPORTED_FORMAT","path":"projects/a/private/credentials.zip",
               "project":"a","blob":"a"*40}
        self.catalog.reconcile({**snap(1,[doc()]),"notices":[value]})
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertNotIn("credentials",str(self.catalog.status("a")))
        self.assertFalse(self.catalog.list_current("a"))
        notices=[{**value,"path":f"projects/a/archive-{n}.zip"} for n in range(65)]
        self.catalog.reconcile({**snap(2,[doc()]),"notices":notices})
        status=self.catalog.status("a")
        self.assertEqual(status["unsupported_documents"],65)
        self.assertEqual(len(status["notices"]),64)
        self.assertTrue(status["notices_truncated"])
        self.catalog.reconcile({**snap(2,[doc()]),"observed_at":"2026-12-29T11:00:00+00:00","notices":[]})
        status=self.catalog.status("a")
        self.assertFalse(status["complete"])
        self.assertEqual(status["unsupported_documents"],65)

    def test_quarantined_notice_retires_prior_safe_revision_without_raw_content(self):
        old=doc(text="Prior safe source")
        self.catalog.reconcile(snap(1,[old]))
        quarantined={"code":"QUARANTINED_CONTENT","project":"a","path":old["path"],"blob":"b"*40}
        foreign={**quarantined,"project":"b","path":"projects/b/foreign.md"}
        unsupported={**quarantined,"code":"UNSUPPORTED_FORMAT","path":"projects/a/archive.zip"}
        self.assertTrue(self.catalog.reconcile({**snap(2,[]),"notices":[quarantined,foreign,unsupported]})["complete"])
        status=self.catalog.status("a")
        self.assertTrue(status["complete"])
        self.assertTrue(status["projection_partial"])
        self.assertEqual(status["unsupported_documents"],1)
        self.assertEqual(status["quarantined_documents"],1)
        self.assertEqual(status["unprocessed_documents"],2)
        self.assertNotIn("foreign",str(status))
        self.assertEqual(self.catalog.list_current("a"),[])
        self.assertEqual(self.catalog.search("a","safe"),[])
        historical=self.catalog.source("a",old["path"],f"{1:040x}")
        self.assertEqual(historical["retired_reason"],"quarantined")
        self.assertEqual(historical["retired_commit"],f"{2:040x}")
        self.assertIsNone(self.catalog.source("a",old["path"],f"{2:040x}"))
        self.catalog.reconcile(snap(3,[doc(text="Safe replacement")]))
        self.assertEqual(self.catalog.status("a")["quarantined_documents"],0)
        self.assertEqual(len(self.catalog.search("a","replacement")),1)

    def test_quarantined_notice_rejects_sensitive_or_non_text_path(self):
        value={"code":"QUARANTINED_CONTENT","path":"projects/a/private/credentials.md",
               "project":"a","blob":"a"*40}
        self.catalog.reconcile({**snap(1,[doc()]),"notices":[value]})
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertNotIn("credentials",str(self.catalog.status("a")))
        self.catalog.reconcile({**snap(2,[doc()]),"notices":[{**value,"path":"projects/a/archive.zip"}]})
        self.assertFalse(self.catalog.status("a")["complete"])
        self.assertFalse(self.catalog.list_current("a"))

    def test_page_scope_and_stale_commit(self):
        self.catalog.reconcile(snap(1,[doc("projects/a/z.md"),doc("projects/a/a.md"),doc("projects/b/a.md","b")]))
        commit = self.catalog.status("a")["commit"]
        first = self.catalog.list_current("a", limit=1, expected_commit=commit)
        self.assertEqual(first[0]["path"], "projects/a/a.md")
        second = self.catalog.list_current("a", after=first[0]["path"], limit=1, expected_commit=commit)
        self.assertEqual(second[0]["path"], "projects/a/z.md")
        self.catalog.reconcile(snap(2,[]))
        with self.assertRaises(StoreError):
            self.catalog.list_current("a", expected_commit=commit)


if __name__ == "__main__":
    unittest.main()
