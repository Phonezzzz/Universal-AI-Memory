"""Git source tests: only synthetic repositories; never fetch a real remote."""
from __future__ import annotations

import hashlib
import io
import tarfile
import json
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from uam import workspace_source as ws


class GitFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="uam-knowledge-source-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.base),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": "Synthetic Git Author",
            "GIT_AUTHOR_EMAIL": "author@example.invalid",
            "GIT_COMMITTER_NAME": "Synthetic Publisher",
            "GIT_COMMITTER_EMAIL": "publisher@example.invalid",
            "GIT_AUTHOR_DATE": "2026-01-02T03:04:05+00:00",
            "GIT_COMMITTER_DATE": "2026-01-02T04:05:06+00:00",
        }
        self.git("init", "--initial-branch=main")
        self.git("remote", "add", "origin", "https://github.com/Synthetic/Knowledge.git")
        self.write("projects/demo/report.md", "# Synthetic report\nclaimed author: Another author\n")
        self.commit()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.repo), *args], env=self.env, stderr=subprocess.DEVNULL
        ).decode().strip()

    def write(self, name, data):
        file = self.repo / name
        file.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            file.write_bytes(data)
        else:
            file.write_text(data, encoding="utf-8")

    def commit(self):
        self.git("add", "--all")
        self.git("commit", "-m", "Synthetic fixture")
        return self.git("rev-parse", "HEAD")

    def source(self, **kwargs):
        return ws.GitSource(self.repo, repo="Synthetic/Knowledge", projects={"demo": "demo-scope"}, **kwargs)

    def test_reads_pinned_commit_not_the_dirty_worktree(self):
        original = self.git("rev-parse", "HEAD")
        self.write("projects/demo/report.md", "uncommitted counterfeit")
        self.write("projects/demo/untracked.md", "untracked")
        snapshot = self.source().snapshot()
        self.assertEqual(snapshot["commit"], original)
        self.assertFalse(snapshot["errors"])
        self.assertEqual([x["path"] for x in snapshot["documents"]], ["projects/demo/report.md"])
        doc = snapshot["documents"][0]
        self.assertIn("claimed author: Another author", doc["text"])
        self.assertNotIn("counterfeit", doc["text"])
        self.assertEqual(doc["author"], "Synthetic Git Author")
        self.assertEqual(doc["date"][:10], "2026-01-02")
        self.assertEqual(doc["project"], "demo-scope")
        self.assertEqual(doc["blob"], self.git("rev-parse", original + ":projects/demo/report.md"))

    def test_unknown_project_is_explicit_partial(self):
        self.write("projects/unmapped/report.md", "never disclose unmapped text")
        self.commit()
        snapshot = self.source().snapshot()
        self.assertEqual(len(snapshot["documents"]), 1)
        self.assertIn("unmapped_project", {e["code"] for e in snapshot["errors"]})
        self.assertNotIn("never disclose unmapped text", json.dumps(snapshot))

    def test_secret_journal_and_generated_blobs_are_never_read(self):
        excluded = [
            "projects/demo/.env", "projects/demo/private/memo.md",
            "projects/demo/raw-journal.md", "projects/demo/credentials.json",
            "projects/demo/_generated/INDEX.md", "projects/demo/id_ed25519",
        ]
        for n in excluded:
            self.write(n, "UNREAD SYNTHETIC " + n)
        sha = self.commit()
        # Missing excluded blobs must not abort the poll: proves no cat-file read.
        for n in excluded:
            oid = self.git("rev-parse", sha + ":" + n)
            (self.repo / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
        s = self.source().snapshot()
        self.assertEqual([d["path"] for d in s["documents"]], ["projects/demo/report.md"])
        self.assertFalse(s["errors"])
        self.assertNotIn("UNREAD SYNTHETIC", json.dumps(s))

    def test_unsupported_archive_pdf_and_other_safe_paths_notice_without_reads(self):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            raw = b"SYNTHETIC NEVER READ RAW JOURNAL"
            member = tarfile.TarInfo("../../private/raw-journal.md")
            member.size = len(raw)
            tar.addfile(member, io.BytesIO(raw))
        unsupported = {
            "projects/demo/Buffy-Self-Research-2026-12-29.tar.gz": archive.getvalue(),
            "projects/demo/report.pdf": b"%PDF-1.0 synthetic",
            "projects/demo/table.xlsx": b"synthetic spreadsheet",
        }
        excluded = {
            "projects/demo/raw-journal.tar.gz": archive.getvalue(),
            "projects/demo/.private.pdf": b"private fixture",
            "projects/demo/credentials.zip": b"private fixture",
            "projects/demo/user.sqlite.tar.gz": b"private fixture",
            "projects/demo/auth/report.pdf": b"private fixture",
            "projects/demo/report.exe": b"private fixture",
            "projects/demo/_generated/index.pdf": b"generated fixture",
        }
        for path, data in {**unsupported, **excluded}.items():
            self.write(path, data)
        commit = self.commit()
        expected = []
        for path in sorted(unsupported):
            oid = self.git("rev-parse", commit + ":" + path)
            expected.append({"code": "UNSUPPORTED_FORMAT", "project": "demo-scope",
                             "path": path, "blob": oid})
        # All archive/document blobs are removed. A source must never read
        # them, even to determine content type or inspect member names.
        for path in {**unsupported, **excluded}:
            oid = self.git("rev-parse", commit + ":" + path)
            obj = self.repo / ".git" / "objects" / oid[:2] / oid[2:]
            obj.unlink(missing_ok=True)
        s = self.source().snapshot()
        self.assertFalse(s["errors"])
        self.assertEqual(s["notices"], expected)
        self.assertEqual([d["path"] for d in s["documents"]], ["projects/demo/report.md"])
        self.assertNotIn("NEVER READ", json.dumps(s))
        for path in excluded:
            self.assertNotIn(path, json.dumps(s))

    def test_notice_and_document_share_snapshot_limit(self):
        self.write("projects/demo/report.pdf", b"synthetic pdf")
        self.commit()
        with patch.object(ws, "MAX_DOCUMENTS", 1):
            s = self.source().snapshot()
        self.assertIn("snapshot_document_limit", {e["code"] for e in s["errors"]})
        self.assertEqual(len(s["documents"]) + len(s["notices"]), 1)

    def test_unknown_project_unsupported_not_disclosed(self):
        self.write("projects/unmapped/a.tar.gz", b"private fixture")
        self.commit()
        s = self.source().snapshot()
        self.assertEqual(s["errors"], [{"code": "unmapped_project"}])
        self.assertEqual(s["notices"], [])
        self.assertNotIn("unmapped/a", json.dumps(s))

    def test_poll_notices_count_without_paths(self):
        self.write("projects/demo/report.pdf", b"synthetic")
        self.commit()
        class Catalog:
            def begin_poll(self, *args):
                pass
            def needs_extraction(self, *args):
                return False
            def reconcile(self, snapshot):
                self.snapshot = snapshot
                return {"complete": True, "commit": snapshot["commit"], "errors": []}
        c = Catalog()
        result = ws.poll_once(self.source(), c)
        self.assertTrue(result["complete"])
        self.assertEqual(result["notices"], 1)
        self.assertEqual(c.snapshot["notices"][0]["path"], "projects/demo/report.pdf")
        self.assertNotIn("report.pdf", json.dumps(result))

    def test_symlink_and_gitlink_are_not_regular_documents(self):
        link = self.repo / "projects/demo/link.md"
        link.symlink_to(self.base / "secret-target")
        self.write("projects/demo/normal.csv", "item,count\none,1\n")
        commit = self.commit()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{commit},projects/demo/submodule")
        self.git("commit", "-m", "Synthetic gitlink")
        s = self.source().snapshot()
        self.assertEqual({"projects/demo/report.md", "projects/demo/normal.csv"}, {d["path"] for d in s["documents"]})
        self.assertIn("unsupported_git_mode", {e["code"] for e in s["errors"]})

    def test_large_report_supported_and_oversize_explicit(self):
        self.write("projects/demo/large.md", "A" * 450_000)
        self.write("projects/demo/oversize.txt", b"b" * (ws.MAX_DOCUMENT_BYTES + 1))
        self.commit()
        s = self.source().snapshot()
        docs = {d["path"]: d for d in s["documents"]}
        self.assertEqual(len(docs["projects/demo/large.md"]["text"]), 450_000)
        self.assertNotIn("projects/demo/oversize.txt", docs)
        self.assertIn("document_too_large", {e["code"] for e in s["errors"]})

    def test_bad_utf8_is_partial(self):
        self.write("projects/demo/nontext.md", b"\xff\xfe\x00")
        self.commit()
        s = self.source().snapshot()
        self.assertEqual(len(s["documents"]), 1)
        self.assertIn("invalid_document_encoding", {e["code"] for e in s["errors"]})

    def test_missing_ref_failure_has_no_commit(self):
        s = self.source(branch="absent").snapshot()
        self.assertIsNone(s["commit"])
        self.assertEqual(s["documents"], [])
        self.assertTrue(s["errors"])

    def test_worker_reads_historical_exact_blob_and_checks_mapping(self):
        source = self.source()
        s = source.snapshot()
        doc = s["documents"][0]
        job = {"repo": s["repo"], "commit": s["commit"], "project": doc["project"], "path": doc["path"], "blob": doc["blob"]}
        self.write(doc["path"], "new version")
        self.commit()
        self.assertEqual(source.read_job(job), doc["text"])
        for tamper in ({"project": "foreign"}, {"blob": "a" * 40}, {"repo": "Other/Repo"}, {"path": "projects/demo/../demo/report.md"}, {"commit": "HEAD"}):
            with self.assertRaises(ws.SourceError):
                source.read_job({**job, **tamper})

    def test_fetch_requires_dedicated_bare_mirror_before_network(self):
        src = self.source(fetch=True)
        s = src.snapshot()
        self.assertIn("fetch_requires_bare_mirror", {e["code"] for e in s["errors"]})

    def test_fetch_credential_is_scoped_in_environment_not_argv(self):
        # Capture the fetch boundary but never perform an external call.
        bare = self.base / "mirror.git"
        subprocess.check_call(["git", "init", "--bare", str(bare)], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.check_call(["git", "--git-dir", str(bare), "remote", "add", "origin", "https://github.com/Synthetic/Knowledge.git"], env=self.env)
        token = self.base / "source.token"
        token.write_text("SYNTHETIC_SOURCE_TOKEN__NEVER_REAL")
        token.chmod(0o600)
        src = ws.GitSource(bare, repo="Synthetic/Knowledge", projects={"demo": "demo-scope"}, fetch=True, credential_file=token)
        real_git = src._git
        def bounded(*args, **kwargs):
            if args[0] != "fetch":
                return real_git(*args, **kwargs)
            self.assertIn("https://github.com/Synthetic/Knowledge.git", args)
            self.assertIn("+refs/heads/main:refs/uam/heads/main", args)
            self.assertNotIn("SYNTHETIC_SOURCE_TOKEN", repr(args))
            extra = kwargs["extra_env"]
            self.assertEqual(extra["GIT_CONFIG_KEY_0"], "http.https://github.com/Synthetic/Knowledge.git.extraHeader")
            self.assertTrue(extra["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic "))
            self.assertTrue(kwargs["allowed_https"])
            self.assertNotIn("GIT_CONFIG_VALUE_0", src._environment())
            raise ws.SourceError("synthetic_fetch_intercepted")
        with patch.object(src, "_git", side_effect=bounded):
            s = src.snapshot()
        self.assertEqual([e["code"] for e in s["errors"]], ["source_fetch_failed"])
        self.assertNotIn("SYNTHETIC_SOURCE_TOKEN", json.dumps(s))
        token.chmod(0o644)
        with self.assertRaises(ws.SourceError):
            src._credential_env()

    def test_exact_ssh_deploy_key_fetch_has_fixed_host_and_no_agent(self):
        bare = self.base / "mirror.git"
        subprocess.check_call(["git", "init", "--bare", str(bare)], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        url = "git@github.com:Synthetic/Knowledge.git"
        subprocess.check_call(["git", "--git-dir", str(bare), "remote", "add", "origin", url], env=self.env)
        key = self.base / "synthetic deploy key"
        key.write_text("NOT A REAL KEY - test command structure only")
        key.chmod(0o600)
        hosts = self.base / "synthetic-known-hosts"
        hosts.write_text("NOT A REAL HOST KEY - test command structure only")
        hosts.chmod(0o644)
        src = ws.GitSource(bare, repo="Synthetic/Knowledge", projects={"demo": "demo-scope"}, origin_url=url,
                           fetch=True, ssh_key_file=key, ssh_known_hosts_file=hosts)
        real_git = src._git
        def bounded(*args, **kwargs):
            if args[0] != "fetch":
                return real_git(*args, **kwargs)
            self.assertIn(url, args)
            self.assertIn("+refs/heads/main:refs/uam/heads/main", args)
            self.assertFalse(kwargs["allowed_https"])
            self.assertTrue(kwargs["allowed_ssh"])
            extra = kwargs["extra_env"]
            ssh = shlex.split(extra["GIT_SSH_COMMAND"])
            self.assertEqual(ssh[:3], ["/usr/bin/ssh", "-F", "/dev/null"])
            self.assertIn(str(key), ssh)
            self.assertIn("IdentitiesOnly=yes", ssh)
            self.assertIn("IdentityAgent=none", ssh)
            self.assertIn("BatchMode=yes", ssh)
            self.assertIn("StrictHostKeyChecking=yes", ssh)
            self.assertIn("UserKnownHostsFile=" + str(hosts), ssh)
            self.assertIn("GlobalKnownHostsFile=/dev/null", ssh)
            self.assertIn("ClearAllForwardings=yes", ssh)
            self.assertNotIn("SSH_AUTH_SOCK", src._environment())
            self.assertNotIn("NOT A REAL KEY", repr(kwargs))
            raise ws.SourceError("synthetic_no_network")
        with patch.object(src, "_git", side_effect=bounded):
            s = src.snapshot()
        self.assertIn("source_fetch_failed", {e["code"] for e in s["errors"]})
        key.chmod(0o644)
        with self.assertRaises(ws.SourceError):
            src._ssh_env()

    def test_ssh_origin_requires_paired_explicit_deploy_key_and_pinned_hosts(self):
        url = "git@github.com:Synthetic/Knowledge.git"
        for kw in ({"fetch":True}, {"fetch":True,"ssh_key_file":self.base/"key"},
                   {"fetch":True,"ssh_key_file":self.base/"key","ssh_known_hosts_file":self.base/"hosts",
                    "credential_file":self.base/"token"}):
            with self.assertRaises(ws.SourceError):
                self.source(origin_url=url, **kw)
        with self.assertRaises(ws.SourceError):
            self.source(origin_url="git@evil.invalid:Synthetic/Knowledge.git")

    def test_private_source_config_rejects_rewrites(self):
        self.git("config", "url.https://example.invalid/.insteadOf", "https://github.com/")
        s = self.source().snapshot()
        self.assertEqual([e["code"] for e in s["errors"]], ["unsupported_git_config"])

    def test_local_askpass_or_other_external_helpers_rejected(self):
        for key in ("core.askPass", "core.fsmonitor", "core.hooksPath", "gpg.program", "foo.bar"):
            with self.subTest(key=key):
                self.git("config", key, "/bin/false")
                snapshot = self.source().snapshot()
                self.assertEqual([e["code"] for e in snapshot["errors"]], ["unsupported_git_config"])
                self.git("config", "--unset", key)

    def test_prompt_helpers_cannot_be_inherited(self):
        with patch.dict(os.environ, {"GIT_ASKPASS": "/tmp/unsafe", "SSH_ASKPASS": "/tmp/unsafe"}):
            env = self.source()._environment()
        self.assertEqual(env["GIT_ASKPASS"], "/bin/false")
        self.assertEqual(env["SSH_ASKPASS"], "/bin/false")
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")

    def test_ordinary_clone_and_mirror_metadata_config_allowed(self):
        self.git("config", "branch.main.remote", "origin")
        self.git("config", "branch.main.merge", "refs/heads/main")
        self.git("config", "user.name", "Synthetic Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.assertFalse(self.source().snapshot()["errors"])

    def test_poll_reconcile_rejection_does_not_run_enrichment(self):
        class Catalog:
            def begin_poll(self, *args):
                pass
            def needs_extraction(self, *args):
                return False
            def reconcile(self, snapshot):
                return {"complete":False, "errors":[{"code":"SNAPSHOT_CONFLICT"}]}
            def next_job(self):
                raise AssertionError("must not start enrichment after rejection")
        s = ws.poll_once(self.source(), Catalog(), enrich=lambda *a, **k: {})
        self.assertFalse(s["complete"])
        self.assertEqual(s["error_codes"], ["SNAPSHOT_CONFLICT"])

    def test_wrong_origin_rejected_without_fetch(self):
        self.git("remote", "set-url", "origin", "https://github.com/Other/Repo.git")
        s = self.source().snapshot()
        self.assertIsNone(s["commit"])
        self.assertIn("origin_mismatch", {e["code"] for e in s["errors"]})

    def test_workspace_technical_notation_is_not_a_credential(self):
        self.write("projects/demo/technical.md", "max_tokens=3000, config/api_keys.py:88–122, €/token: лимит стоимости зависит от модели\n")
        self.commit()
        snapshot = self.source().snapshot()
        self.assertEqual(len(snapshot["documents"]), 2)
        self.assertFalse(snapshot["errors"], snapshot["errors"])

    def test_safe_notation_cannot_hide_actual_credential_assignment(self):
        self.write("projects/demo/technical.md", "max_tokens=3000; password: SYNTHETIC_PASSWORD_VALUE\n")
        self.commit()
        snapshot = self.source().snapshot()
        self.assertFalse(snapshot["errors"])
        self.assertEqual([n["code"] for n in snapshot["notices"]], ["QUARANTINED_CONTENT"])
        self.assertNotIn("SYNTHETIC_PASSWORD_VALUE", json.dumps(snapshot))

    def test_credential_like_content_not_indexed(self):
        self.write("projects/demo/injected.md", "-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n")
        self.commit()
        s = self.source().snapshot()
        self.assertFalse(s["errors"])
        self.assertEqual([n["code"] for n in s["notices"]], ["QUARANTINED_CONTENT"])
        self.assertNotIn("SYNTHETIC", json.dumps(s))

    def test_quarantined_blob_mixed_with_safe_docs_is_never_extracted(self):
        bad = "-----BEGIN PRIVATE KEY-----\nSYNTHETIC PRIVATE VALUE\n"
        self.write("projects/demo/research.md", bad)
        self.write("projects/demo/research-copy.md", bad)
        self.write("projects/demo/safe.md", "Safe source report")
        commit = self.commit()
        bad_oid = self.git("rev-parse", commit + ":projects/demo/research.md")
        class Cache:
            def needs_extraction(self, project, blob):
                return True
        def extraction(text, *, path):
            self.assertNotIn("SYNTHETIC PRIVATE VALUE", text)
            return {"title": path}
        src = self.source()
        with patch("uam.workspace_extract.extract", side_effect=extraction) as call:
            snap = src.snapshot(catalog=Cache())
        self.assertEqual(call.call_count, 2)
        self.assertFalse(snap["errors"])
        self.assertEqual(len(snap["documents"]), 2)
        self.assertEqual(snap["notices"], [
            {"code": "QUARANTINED_CONTENT", "project": "demo-scope",
             "path": path, "blob": bad_oid}
            for path in ["projects/demo/research-copy.md", "projects/demo/research.md"]])
        self.assertNotIn("SYNTHETIC PRIVATE VALUE", json.dumps(snap))
        with self.assertRaises(ws.SourceError):
            src.read_job({"repo":snap["repo"], "commit":commit, "project":"demo-scope",
                          "path":"projects/demo/research.md", "blob":bad_oid})

    def test_extractor_secret_guard_is_quarantine_not_general_error(self):
        from uam.workspace_extract import ExtractionError
        self.write("projects/demo/research.md", "# Synthetic source")
        self.commit()
        class Cache:
            def needs_extraction(self, project, blob):
                return True
        def extraction(text, *, path):
            if path.endswith("research.md"):
                raise ExtractionError("secret_like_source")
            return {"title": path}
        with patch("uam.workspace_extract.extract", side_effect=extraction):
            snap = self.source().snapshot(catalog=Cache())
        self.assertFalse(snap["errors"])
        self.assertEqual(len(snap["documents"]), 1)
        self.assertEqual(snap["notices"][0]["code"], "QUARANTINED_CONTENT")

    def test_quarantined_bytes_count_towards_snapshot_budget(self):
        self.write("projects/demo/a.md", "password: SYNTHETIC_VALUE\n" + "x" * 100)
        self.commit()
        with patch.object(ws, "MAX_SNAPSHOT_BYTES", 100):
            s = self.source().snapshot()
        self.assertIn("snapshot_byte_limit", {e["code"] for e in s["errors"]})

    def test_same_project_blob_reuses_deterministic_extraction_once(self):
        self.write("projects/demo/copy.md", "# Synthetic report\nclaimed author: Another author\n")
        self.commit()
        class Cache:
            def needs_extraction(self, project, blob):
                return True
        def extract(text, *, path):
            return {"title": path}
        with patch("uam.workspace_extract.extract", side_effect=extract) as call:
            snap = self.source().snapshot(catalog=Cache())
        self.assertEqual(call.call_count, 1)
        self.assertEqual(len(snap["documents"]), 2)
        self.assertEqual(snap["documents"][0]["extraction"], snap["documents"][1]["extraction"])

    def test_real_catalog_poll_large_document_then_no_same_blob_reextract(self):
        from uam.workspace_catalog import Catalog
        self.write("projects/demo/large.md", "# Large synthetic report\n" + ("Paragraph with evidence.\n" * 19_000))
        sha = self.commit()
        catalog = Catalog(self.base / "private-catalog.sqlite3", create=True)
        s = ws.poll_once(self.source(), catalog)
        self.assertTrue(s["complete"], s)
        self.assertEqual(s["commit"], sha)
        self.assertEqual(catalog.status("demo-scope")["documents"], 2)
        self.assertEqual(catalog.status("demo-scope")["pending_jobs"], 2)
        with patch("uam.workspace_extract.extract", side_effect=AssertionError("no repeat extraction")) as call:
            repeat = ws.poll_once(self.source(), catalog)
        self.assertTrue(repeat["complete"], repeat)
        self.assertEqual(call.call_count, 0)
        self.assertEqual(catalog.status("demo-scope")["pending_jobs"], 2)

    def test_cli_catalog_startup_failure_has_only_fixed_diagnostics(self):
        config = self.base / "source.json"
        config.write_text(json.dumps({"repo_path": str(self.repo), "repo": "Synthetic/Knowledge", "projects": {"demo": "demo-scope"}}))
        config.chmod(0o600)
        unsafe = self.base / "unsafe"
        unsafe.mkdir(mode=0o755)
        unsafe.chmod(0o755)
        result = subprocess.run([sys.executable, "-m", "uam.workspace_source", "--config", str(config),
                                 "--catalog", str(unsafe / "catalog.sqlite3")],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(str(unsafe), result.stderr)
        self.assertTrue(json.loads(result.stderr)["error_codes"])

    def test_worker_cli_passes_bounded_model_timeout(self):
        from uam.workspace_catalog import Catalog
        config = self.base / "source.json"
        config.write_text(json.dumps({"repo_path": str(self.repo), "repo": "Synthetic/Knowledge", "projects": {"demo": "demo-scope"}}))
        config.chmod(0o600)
        db = self.base / "catalog.sqlite3"
        catalog = Catalog(db, create=True)
        ws.poll_once(self.source(), catalog)
        argv = ["--config", str(config), "--catalog", str(db), "--worker-only",
                "--model", "test-model", "--model-timeout", "90"]
        with patch("uam.workspace_extract._request_ollama",
                   return_value={"done": True, "response": '{"lines":[2]}'}) as req:
            self.assertEqual(ws.main(argv), 0)
        self.assertEqual(req.call_args.args[3], 90)
        self.assertEqual(catalog.status("demo-scope")["completed_jobs"], 1)
        for invalid in ("0", "91"):
            with self.subTest(invalid=invalid), self.assertRaises(SystemExit) as exc:
                ws.main(argv[:-1] + [invalid])
            self.assertEqual(exc.exception.code, 2)

    def test_cancelled_worker_does_not_claim(self):
        source = self.source()
        source.cancel.set()
        class Catalog:
            def next_job(self):
                raise AssertionError("cancelled worker must not claim")
        self.assertFalse(ws.enrich_one(source, Catalog(), lambda *a, **k: {}))

    def test_poll_reconciles_then_worker_uses_exact_transient_text(self):
        source = self.source()
        class Catalog:
            def needs_extraction(self, project, blob):
                return False
            def begin_poll(self, repo, observed_at):
                self.attempt = (repo, observed_at)
            def reconcile(self, snapshot):
                self.snapshot = snapshot
                return {"complete": True, "errors": []}
            def next_job(self):
                doc = self.snapshot["documents"][0]
                return {"id": 1, "token": "synthetic", "repo": self.snapshot["repo"], "commit": self.snapshot["commit"],
                        "project": doc["project"], "blob": doc["blob"], "path": doc["path"]}
            def finish_job(self, job, result):
                self.done = (job, result)
                return True
            def fail_job(self, job, code):
                self.failed = (job, code)
                return True
        cat = Catalog()
        ws.poll_once(source, cat)  # discovery only, no next_job or enrichment
        self.assertFalse(hasattr(cat, "done"))
        ws.poll_once(source, cat, enrich=lambda text, *, path: {"method": "deterministic", "status": "complete", "enrichment_status": "complete"})
        self.assertIn("Synthetic report", cat.done[0]["text"])
        self.assertEqual(cat.done[1]["status"], "complete")
        cat2 = Catalog()
        ws.poll_once(source, cat2, enrich=lambda text, *, path: {"status": "complete", "enrichment_status": "pending", "enrichment_error": "offline"})
        self.assertTrue(hasattr(cat2, "failed"))
        self.assertFalse(hasattr(cat2, "done"))


if __name__ == "__main__":
    unittest.main()
