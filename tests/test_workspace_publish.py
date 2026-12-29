"""Synthetic local Git only; never network, no actual credentials."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from uam.workspace_publish import PublishError, Publisher
from uam.workspace_projection import build_projection
import os

REPO = "Phonezzzz/Agent-Workspace"
PROJECT = "slavikai"
SOURCE = "master"
SOURCE_REF = "refs/heads/" + SOURCE
INDEX_REF = "refs/heads/uam-index"


class FakeCatalog:
    def __init__(self, source):
        self.source = source
        self.stamp = "2026-12-29T20:00:00Z"
        self.summary = "Synthetic report"
        self.complete = True
        self.pending = 0
        self.skipped = 0
        self.failed = 0
        self.search_truncated = 0
        self.extraction_partial = 0

    def status(self, project):
        return {"repo": REPO, "commit": self.source, "observed_at": self.stamp,
                "complete": self.complete, "pending_jobs": self.pending,
                "failed_jobs": self.failed, "skipped_jobs": self.skipped,
                "search_truncated_documents": self.search_truncated,
                "extraction_partial_documents": self.extraction_partial}

    def list_current(self, project, after="", limit=100, **kw):
        if after:
            return []
        return [{"project": project, "path": "projects/SlavikAI/report.md",
                 "blob": "b" * 40, "commit": self.source, "current": True,
                 "author": "Researcher", "date": "2026-12-29",
                 "extraction": {"title": "Synthetic", "summary": self.summary,
                                "status": "partial" if self.extraction_partial else "complete",
                                "enrichment_status": "complete"},
                 "search_truncated": bool(self.search_truncated),
                 "search_terms_truncated": bool(self.search_truncated),
                 "unsafe_extra": "DO_NOT_EXPORT"}]


def git(cwd, *args, data=None):
    return subprocess.check_output(["git", "-C", str(cwd), *args], input=data,
                                   stderr=subprocess.DEVNULL).decode().strip()


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.remote = base / "remote.git"
        self.repo = base / "source"
        self.remote.mkdir()
        self.repo.mkdir()
        git(self.remote, "init", "--bare", "--initial-branch=master")
        git(self.repo, "init", "--initial-branch=master")
        git(self.repo, "config", "user.name", "Fixture")
        git(self.repo, "config", "user.email", "fixture@example.invalid")
        (self.repo / "original.txt").write_text("source\n")
        git(self.repo, "add", "original.txt")
        git(self.repo, "commit", "-m", "source")
        git(self.repo, "push", str(self.remote), SOURCE_REF)
        self.source = git(self.repo, "rev-parse", SOURCE_REF)
        self.catalog = FakeCatalog(self.source)

    def publisher(self, **kw):
        return Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE,
                         origin=str(self.remote), _allow_local_test=True, **kw)

    def index(self):
        return json.loads(git(self.remote, "show", INDEX_REF + ":INDEX.json"))

    def heads(self):
        return git(self.remote, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads")

    def index_commit(self):
        return git(self.remote, "rev-parse", INDEX_REF)

    def test_exact_source_branch_and_index_only_root(self):
        result = self.publisher().publish(self.catalog)
        self.assertEqual(result.status, "published")
        self.assertEqual(result.commit, self.index_commit())
        self.assertEqual(result.source_commit, self.source)
        self.assertEqual(git(self.remote, "rev-parse", SOURCE_REF), self.source)
        self.assertEqual(git(self.remote, "ls-tree", "--name-only", INDEX_REF), "INDEX.json\nREADME.md")
        self.assertEqual(git(self.remote, "rev-list", "--count", INDEX_REF), "1")
        self.assertEqual(self.index()["source_commit"], self.source)
        self.assertEqual(self.index()["source_branch"], SOURCE)
        self.assertTrue(self.index()["complete_at_source_commit"])
        self.assertEqual(self.index()["currentness"], "verify_source_branch_at_read")
        self.assertNotIn("DO_NOT_EXPORT", json.dumps(self.index()))

    def test_unchanged_semantics_skip_without_new_commit(self):
        before = self.publisher().publish(self.catalog)
        self.catalog.stamp = "2026-12-29T23:00:00Z"
        self.assertEqual(self.publisher().publish(self.catalog).status, "unchanged")
        self.assertEqual(before.commit, self.index_commit())
        self.catalog.summary = "Updated synthetic report"
        second = self.publisher().publish(self.catalog)
        self.assertEqual(second.status, "published")
        self.assertEqual(git(self.remote, "rev-parse", INDEX_REF+"^"), before.commit)

    def test_partial_and_pending_never_claim_complete(self):
        self.catalog.pending = 1
        self.publisher().publish(self.catalog)
        index = self.index()
        self.assertFalse(index["complete"])
        self.assertFalse(index["complete_at_source_commit"])
        self.assertTrue(index["source_scan_complete"])
        self.assertEqual(index["pending_jobs"], 1)
        self.catalog.pending = 0
        self.catalog.complete = False
        self.publisher().publish(self.catalog)
        self.assertFalse(self.index()["source_scan_complete"])
        self.assertFalse(self.index()["complete_at_source_commit"])

    def test_all_coverage_omissions_are_incomplete(self):
        for attr, key in (("skipped", "skipped_jobs"), ("failed", "failed_jobs"),
                          ("search_truncated", "search_truncated_documents"),
                          ("extraction_partial", "extraction_partial_documents")):
            with self.subTest(attr=attr):
                setattr(self.catalog, attr, 1)
                self.publisher().publish(self.catalog)
                view = self.index()
                self.assertEqual(view[key], 1)
                self.assertFalse(view["complete"])
                self.assertFalse(view["complete_at_source_commit"])
                self.assertTrue(view["source_scan_complete"])
                setattr(self.catalog, attr, 0)

    def test_refuse_stale_catalog_source(self):
        self.catalog.source = "a"*40
        previous = self.heads()
        with self.assertRaises(PublishError) as raised:
            self.publisher().publish(self.catalog)
        self.assertEqual(raised.exception.code, "source_tip_mismatch")
        self.assertEqual(self.heads(), previous)

    def test_refuse_foreign_branch(self):
        git(self.repo, "push", str(self.remote), SOURCE_REF+":"+INDEX_REF)
        old = self.index_commit()
        with self.assertRaises(PublishError) as raised:
            self.publisher().publish(self.catalog)
        self.assertEqual(raised.exception.code, "foreign_index_branch")
        self.assertEqual(self.index_commit(), old)

    def test_refuse_index_branch_with_different_project(self):
        self.publisher().publish(self.catalog)
        # Repo-wide single reserved publication branch cannot erase other project.
        old = self.index_commit()
        other = Publisher(repo=REPO, project="other", source_branch=SOURCE,
                          origin=str(self.remote), _allow_local_test=True)
        with self.assertRaises(PublishError) as raised:
            other.publish(self.catalog)
        self.assertEqual(raised.exception.code, "foreign_index_branch")
        self.assertEqual(self.index_commit(), old)

    def test_detect_concurrent_branch_creation_before_push(self):
        publisher = self.publisher()
        def create_foreign():
            git(self.repo, "push", str(self.remote), SOURCE_REF+":"+INDEX_REF)
        with patch.object(publisher, "_before_push", side_effect=create_foreign):
            with self.assertRaises(PublishError) as raised:
                publisher.publish(self.catalog)
        self.assertIn(raised.exception.code, {"concurrent_index_update", "push_refused_or_unknown"})
        self.assertEqual(self.index_commit(), self.source)

    def test_detect_concurrent_branch_delete_even_old_parent_would_fast_forward(self):
        original = self.publisher().publish(self.catalog)
        self.catalog.summary = "Changed synthetic report"
        publisher = self.publisher()
        def delete():
            git(self.remote, "update-ref", "-d", INDEX_REF, original.commit)
        with patch.object(publisher, "_before_push", side_effect=delete):
            with self.assertRaises(PublishError) as raised:
                publisher.publish(self.catalog)
        self.assertIn(raised.exception.code, {"concurrent_index_update", "push_refused_or_unknown"})
        self.assertNotIn(INDEX_REF, self.heads())

    def test_pre_push_hook_detects_delete_after_last_preflight(self):
        old = self.publisher().publish(self.catalog).commit
        self.catalog.summary = "Changed synthetic report"
        publisher = self.publisher()
        real_heads = publisher._heads
        calls = 0
        def race(directory):
            nonlocal calls
            calls += 1
            heads = real_heads(directory)
            if calls == 2:
                # A normal push might otherwise recreate the deleted ref;
                # only the advertised-old-OID pre-push check can catch it.
                git(self.remote, "update-ref", "-d", INDEX_REF, old)
            return heads
        with patch.object(publisher, "_heads", side_effect=race):
            with self.assertRaises(PublishError) as raised:
                publisher.publish(self.catalog)
        self.assertEqual(raised.exception.code, "push_refused_or_unknown")
        self.assertNotIn(INDEX_REF, self.heads())

    def test_post_push_source_advance_is_explicit_historical_projection(self):
        publisher = self.publisher()
        real_git = publisher._git
        def race(directory, *args, **kw):
            out = real_git(directory, *args, **kw)
            if args[0] == "push":
                (self.repo / "later.txt").write_text("later")
                git(self.repo, "add", "later.txt")
                git(self.repo, "commit", "-m", "later")
                git(self.repo, "push", str(self.remote), SOURCE_REF)
            return out
        with patch.object(publisher, "_git", side_effect=race):
            result = publisher.publish(self.catalog)
        self.assertEqual(result.status, "published_source_advanced")
        self.assertEqual(self.index()["source_commit"], self.source)
        self.assertEqual(self.index()["currentness"], "verify_source_branch_at_read")
        self.assertNotEqual(git(self.remote, "rev-parse", SOURCE_REF), self.source)

    def test_detect_source_moved_before_push(self):
        publisher = self.publisher()
        def move_source():
            (self.repo / "later.txt").write_text("later")
            git(self.repo, "add", "later.txt")
            git(self.repo, "commit", "-m", "later")
            git(self.repo, "push", str(self.remote), SOURCE_REF)
        with patch.object(publisher, "_before_push", side_effect=move_source):
            with self.assertRaises(PublishError) as raised:
                publisher.publish(self.catalog)
        self.assertEqual(raised.exception.code, "source_tip_mismatch")
        self.assertNotIn(INDEX_REF, self.heads())

    def test_production_repo_metadata_requires_exact_id_name_and_private(self):
        for bad in (None, 0, -1, True):
            with self.subTest(expected_id=bad):
                with self.assertRaises(PublishError):
                    Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE,
                              expected_repo_id=bad, use_gh_credential_helper=True)
        publisher = Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE,
                              expected_repo_id=1517121114, use_gh_credential_helper=True)
        valid = {"id":1517121114, "full_name":REPO, "private":True, "visibility":"private"}
        for update in ({"id":99}, {"full_name":"Other/Repo"}, {"private":False},
                       {"visibility":"public"}, {"visibility":"internal"}, {"id":True}):
            with self.subTest(update=update):
                with patch.object(publisher, "_repo_metadata",
                                  return_value={**valid, **update}):
                    with self.assertRaises(PublishError) as raised:
                        publisher._verify_remote_identity()
                    self.assertEqual(raised.exception.code, "repo_identity_or_visibility_mismatch")
        with patch.object(publisher, "_repo_metadata", return_value=valid):
            publisher._verify_remote_identity()

    def test_production_metadata_failure_prevents_git_activity(self):
        publisher = self.publisher()
        with patch.object(publisher, "_verify_remote_identity",
                          side_effect=PublishError("repo_metadata_unavailable")):
            with patch.object(publisher, "_git") as git_mock:
                with self.assertRaises(PublishError):
                    publisher.publish(self.catalog)
                git_mock.assert_not_called()

    def test_token_file_is_private_and_outside_catalog_state(self):
        base = Path(self.tmp.name)
        creds = base / "creds"
        creds.mkdir(mode=0o700)
        token = creds / "publisher.token"
        token.write_text("synthetic-fixture-token-not-real")
        token.chmod(0o600)
        publisher = Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE,
                              expected_repo_id=1517121114, credential_file=token)
        state = base / "state"
        state.mkdir(mode=0o700)
        self.catalog.path = state / "derived.sqlite3"
        self.assertEqual(publisher._read_credential(self.catalog),
                         b"synthetic-fixture-token-not-real")
        token.chmod(0o644)
        with self.assertRaises(PublishError):
            publisher._read_credential(self.catalog)
        token.chmod(0o600)
        link = creds / "symlink.token"
        link.symlink_to(token)
        linked = Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE,
                           expected_repo_id=1517121114, credential_file=link)
        with self.assertRaises(PublishError):
            linked._read_credential(self.catalog)
        inside = state / "publisher.token"
        inside.write_text("synthetic-fixture-token-not-real")
        inside.chmod(0o600)
        wrong = Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE,
                          expected_repo_id=1517121114, credential_file=inside)
        with self.assertRaises(PublishError):
            wrong._read_credential(self.catalog)

    def test_token_metadata_rejects_redirect_without_network(self):
        from unittest.mock import Mock
        base = Path(self.tmp.name)
        token = base / "publisher.token"
        publisher = Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE,
                              expected_repo_id=1517121114, credential_file=token)
        publisher._active_token = b"synthetic-fixture-token-not-real"
        conn = Mock()
        response = Mock(status=302)
        conn.getresponse.return_value = response
        with patch("uam.workspace_publish.http.client.HTTPSConnection", return_value=conn) as https:
            with self.assertRaises(PublishError) as raised:
                publisher._repo_metadata()
            self.assertEqual(raised.exception.code, "repo_metadata_unavailable")
            https.assert_called_once()
            self.assertEqual(https.call_args.args[0], "api.github.com")
            self.assertEqual(conn.request.call_args.args[:2], ("GET", "/repos/"+REPO))
            self.assertEqual(response.read.call_count, 0)
            conn.close.assert_called_once()
        response.status = 200
        response.read.return_value = json.dumps({"id":1517121114,"full_name":REPO,
                                                  "private":True,"visibility":"private"}).encode()
        with patch("uam.workspace_publish.http.client.HTTPSConnection", return_value=conn):
            publisher._verify_remote_identity()

    def test_token_git_auth_only_in_network_environment(self):
        base = Path(self.tmp.name)
        publisher = Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE,
                              expected_repo_id=1517121114,
                              credential_file=base/"publisher.token")
        publisher._active_token = b"synthetic-fixture-token-not-real"
        with patch.object(publisher, "_run", return_value=b"") as run:
            publisher._git(base, "ls-remote", publisher.origin)
            positional, kwargs = run.call_args
            self.assertNotIn("synthetic-fixture-token-not-real", " ".join(positional[0]))
            auth = kwargs["extra_env"]
            self.assertEqual(auth["GIT_CONFIG_KEY_0"], f"http.{publisher.origin}.extraHeader")
            self.assertTrue(auth["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic "))
            publisher._git(base, "init", "--bare")
            self.assertEqual(run.call_args.kwargs["extra_env"], {})

    def test_metadata_recheck_refuses_before_push(self):
        publisher = self.publisher()
        with patch.object(publisher, "_verify_remote_identity",
                          side_effect=[None, PublishError("repo_identity_or_visibility_mismatch")]):
            with self.assertRaises(PublishError) as raised:
                publisher.publish(self.catalog)
        self.assertEqual(raised.exception.code, "repo_identity_or_visibility_mismatch")
        self.assertNotIn(INDEX_REF, self.heads())

    def _handoff(self):
        directory = Path(self.tmp.name) / "projection-handoff"
        directory.mkdir(mode=0o750, exist_ok=True)
        path = directory / "projection.json"
        view = build_projection(self.catalog, project=PROJECT, repo=REPO)
        path.write_text(json.dumps(view))
        path.chmod(0o640)
        return path, view

    def test_projection_file_without_catalog(self):
        path, view = self._handoff()
        with patch("uam.workspace_publish.build_projection", side_effect=AssertionError):
            result = self.publisher().publish_file(path, source_uid=os.geteuid(),
                                                   source_project_path="projects/SlavikAI")
        self.assertEqual(result.status, "published")
        self.assertEqual(self.index()["documents"], view["documents"])

    def test_projection_file_rejects_bad_schema_authority_scope_or_path(self):
        path, original = self._handoff()
        mutations = [
            {"scope": "foreign"}, {"source_repo": "Other/Repo"},
            {"authority": "owner"}, {"owner_knowledge": "forbidden"},
            {"documents": [{**original["documents"][0], "is_owner_decision": True}]},
            {"documents": [{**original["documents"][0], "claims": ["forbidden"]}]},
            {"documents": [{**original["documents"][0], "path": "projects/Foreign/a.md"}]},
            {"documents": [{**original["documents"][0], "source_url": "https://attacker.invalid/"}]},
            {"documents": [{**original["documents"][0], "extraction_status": "partial"}]},
        ]
        for change in mutations:
            with self.subTest(change=change):
                path.write_text(json.dumps({**original, **change}))
                with self.assertRaises(PublishError):
                    self.publisher().publish_file(path, source_uid=os.geteuid(),
                                                  source_project_path="projects/SlavikAI")
                self.assertNotIn(INDEX_REF, self.heads())

    def test_unsupported_source_is_pinned_pointer_and_incomplete(self):
        path, view = self._handoff()
        source_path = "projects/SlavikAI/reports/report.tar.gz"
        item = {"path":source_path, "blob":"c"*40, "commit":self.source,
                "source_url":f"https://github.com/{REPO}/blob/{self.source}/{source_path}",
                "reason":"UNSUPPORTED_FORMAT"}
        view.update(unsupported_documents=1, quarantined_documents=0, unprocessed_documents=1,
                    unsupported_sources=[item], unsupported_sources_truncated=False)
        path.write_text(json.dumps(view))
        self.publisher().publish_file(path, source_uid=os.geteuid(),
                                      source_project_path="projects/SlavikAI")
        self.assertEqual(self.index()["unsupported_sources"], [item])
        self.assertFalse(self.index()["complete_at_source_commit"])
        old = self.index_commit()
        for bad in ({**item,"reason":"OWNER_ACCEPTED"}, {**item,"content":"forbidden"},
                    {**item,"path":"projects/Foreign/other.tar.gz"},
                    {**item,"source_url":"https://attacker.invalid/"}):
            path.write_text(json.dumps({**view,"unsupported_sources":[bad]}))
            with self.assertRaises(PublishError):
                self.publisher().publish_file(path, source_uid=os.geteuid(),
                                              source_project_path="projects/SlavikAI")
            self.assertEqual(self.index_commit(), old)

    def test_quarantined_notice_is_pointer_only_and_count_checked(self):
        path, view = self._handoff()
        def notice(name, reason):
            source_path = "projects/SlavikAI/reports/" + name
            return {"path":source_path, "blob":"c"*40, "commit":self.source,
                    "source_url":f"https://github.com/{REPO}/blob/{self.source}/{source_path}",
                    "reason":reason}
        quarantined = notice("report.md", "QUARANTINED_CONTENT")
        unsupported = notice("report.tar.gz", "UNSUPPORTED_FORMAT")
        view.update(unsupported_documents=1, quarantined_documents=1, unprocessed_documents=2,
                    unsupported_sources=[quarantined, unsupported],
                    unsupported_sources_truncated=False)
        path.write_text(json.dumps(view))
        self.publisher().publish_file(path, source_uid=os.geteuid(),
                                      source_project_path="projects/SlavikAI")
        published = self.index()
        self.assertEqual(published["quarantined_documents"], 1)
        self.assertEqual(published["unsupported_sources"], [quarantined, unsupported])
        self.assertFalse(published["complete_at_source_commit"])
        original = self.index_commit()
        for change in (
                {"quarantined_documents":0}, {"quarantined_documents":2},
                {"quarantined_documents":3}, {"quarantined_documents":True},
                {"unsupported_documents":0}, {"unprocessed_documents":3},
                {"unsupported_documents":2,"quarantined_documents":0},
                {"unsupported_sources":[{**quarantined,"content":"DO_NOT_EXPORT"}, unsupported]},
                {"unsupported_sources":[{**quarantined,"reason":"OWNER_ACCEPTED"}, unsupported]},
                {"unsupported_sources":[{**quarantined,"path":"projects/Other/report.md"}, unsupported]},
                {"unsupported_sources":[{**quarantined,"source_url":"https://attacker.invalid/"}, unsupported]},
                {"unsupported_sources":[quarantined], "unsupported_sources_truncated":False}):
            with self.subTest(change=change):
                path.write_text(json.dumps({**view, **change}))
                with self.assertRaises(PublishError):
                    self.publisher().publish_file(path, source_uid=os.geteuid(),
                                                  source_project_path="projects/SlavikAI")
                self.assertEqual(self.index_commit(), original)
        view.update(unsupported_documents=1, quarantined_documents=3, unprocessed_documents=4,
                    unsupported_sources_truncated=True)
        path.write_text(json.dumps(view))
        self.publisher().publish_file(path, source_uid=os.geteuid(),
                                      source_project_path="projects/SlavikAI")
        self.assertEqual(self.index()["quarantined_documents"],3)
        self.assertFalse(self.index()["complete"])

    def test_projection_file_rejects_corruption_mode_symlink_uid(self):
        path, _ = self._handoff()
        old = path.read_text()
        path.write_text('{"scope":"a","scope":"b"}')
        with self.assertRaises(PublishError):
            self.publisher().publish_file(path, source_uid=os.geteuid(),
                                          source_project_path="projects/SlavikAI")
        path.write_text(old)
        path.chmod(0o666)
        with self.assertRaises(PublishError):
            self.publisher().publish_file(path, source_uid=os.geteuid(),
                                          source_project_path="projects/SlavikAI")
        path.chmod(0o640)
        link = path.parent / "symlink.json"
        link.symlink_to(path)
        with self.assertRaises(PublishError):
            self.publisher().publish_file(link, source_uid=os.geteuid(),
                                          source_project_path="projects/SlavikAI")
        with self.assertRaises(PublishError):
            self.publisher().publish_file(path, source_uid=os.geteuid()+1,
                                          source_project_path="projects/SlavikAI")
        self.assertNotIn(INDEX_REF, self.heads())

    def test_origin_and_source_configuration_are_fail_closed(self):
        for origin in ("https://attacker.invalid/Phonezzzz/Agent-Workspace.git",
                       "https://github.com/Other/Agent-Workspace.git",
                       "https://user:secret@github.com/Phonezzzz/Agent-Workspace.git",
                       "file:///tmp/other.git", str(self.remote)):
            with self.subTest(origin=origin):
                with self.assertRaises(PublishError):
                    Publisher(repo=REPO, project=PROJECT, source_branch=SOURCE, origin=origin)
        with self.assertRaises(PublishError):
            Publisher(repo=REPO, project=PROJECT, source_branch="uam-index")


if __name__ == "__main__":
    unittest.main()
