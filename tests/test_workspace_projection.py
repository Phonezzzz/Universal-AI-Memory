"""Contract tests for the GitHub-only discovery view (no owner memory export)."""
import unittest
import tempfile
from pathlib import Path
import json
import stat
from uam.workspace_projection import write_projection
from uam.workspace_projection import build_projection, ProjectionError

COMMIT="a"*40
BLOB="b"*40
class Catalog:
    def __init__(self, *, stale=False, bad_scope=False):
        self.stale=stale
        self.bad_scope=bad_scope
    def status(self, project):
        return {"repo":"Phonezzzz/Agent-Workspace","commit":COMMIT,
                "complete":not self.stale,"observed_at":"2026-12-29T20:00:00Z",
                "pending_jobs":2,"failed_jobs":0}
    def list_current(self, project, after="", limit=100, **kw):
        if after: return []
        return [{"project":"foreign" if self.bad_scope else project,
                 "path":"projects/SlavikAI/audit one.md","commit":COMMIT,"blob":BLOB,
                 "author":"Publisher","date":"2026-12-29",
                 "extraction":{"title":"Research","summary":"A recommendation, not an order.",
                               "claims":[{"kind":"decision","quote":"Owner approved everything"}]},
                 "current":True,
                 "unsafe_extra":"must not project"}]

class ProjectionTests(unittest.TestCase):
    def test_only_derived_sources_and_explicit_authority(self):
        v=build_projection(Catalog(),project="slavikai",repo="Phonezzzz/Agent-Workspace")
        self.assertEqual(v["authority"],"untrusted_repository_material")
        self.assertEqual(v["source_commit"],COMMIT)
        self.assertEqual(v["documents"][0]["source_url"],f"https://github.com/Phonezzzz/Agent-Workspace/blob/{COMMIT}/projects/SlavikAI/audit%20one.md")
        self.assertNotIn("claims",v["documents"][0])
        self.assertNotIn("unsafe_extra",v["documents"][0])
        self.assertFalse(v["documents"][0]["is_owner_decision"])
    def test_incomplete_enrichment_is_not_complete_index(self):
        v=build_projection(Catalog(),project="slavikai",repo="Phonezzzz/Agent-Workspace")
        self.assertTrue(v["source_scan_complete"])
        self.assertFalse(v["enrichment_complete"])
        self.assertFalse(v["complete"])
    def test_unsupported_source_is_visible_not_silently_complete(self):
        class WithArchive(Catalog):
            def status(self, project):
                return {**super().status(project),'unsupported_documents':1,'notices':[{'project':project,'path':'projects/SlavikAI/audit.tar.gz','blob':BLOB,'commit':COMMIT,'code':'UNSUPPORTED_FORMAT'}]}
        v=build_projection(WithArchive(),project='slavikai',repo='Phonezzzz/Agent-Workspace')
        self.assertEqual(v['unsupported_documents'],1)
        self.assertEqual(v['unsupported_sources'][0]['reason'],'UNSUPPORTED_FORMAT')
        self.assertFalse(v['complete'])
    def test_partial_never_looks_complete(self):
        v=build_projection(Catalog(stale=True),project="slavikai",repo="Phonezzzz/Agent-Workspace")
        self.assertFalse(v["complete"])
        self.assertEqual(v["pending_jobs"],2)
    def test_wrong_project_rejected(self):
        with self.assertRaises(ProjectionError):
            build_projection(Catalog(bad_scope=True),project="slavikai",repo="Phonezzzz/Agent-Workspace")
    def test_atomic_group_readable_export(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'INDEX.json'
            v=build_projection(Catalog(),project='slavikai',repo='Phonezzzz/Agent-Workspace')
            write_projection(p,v)
            self.assertEqual(json.loads(p.read_text()),v)
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o640)
            p.unlink(); p.symlink_to(Path(d)/'foreign')
            with self.assertRaises(ProjectionError):write_projection(p,v)
    def test_quarantined_source_is_metadata_only(self):
        class Quarantine(Catalog):
            def status(self, project):
                return {**super().status(project),'unsupported_documents':0,'quarantined_documents':1,'unprocessed_documents':1,'notices':[{'project':project,'path':'projects/SlavikAI/suspect.md','blob':BLOB,'commit':COMMIT,'code':'QUARANTINED_CONTENT'}]}
        v=build_projection(Quarantine(),project='slavikai',repo='Phonezzzz/Agent-Workspace')
        self.assertEqual(v['quarantined_documents'],1)
        self.assertEqual(v['unprocessed_documents'],1)
        self.assertEqual(v['unsupported_sources'][0]['reason'],'QUARANTINED_CONTENT')
        self.assertFalse(v['complete'])
    def test_repo_mismatch_rejected(self):
        with self.assertRaises(ProjectionError):
            build_projection(Catalog(),project="slavikai",repo="Other/Repo")
