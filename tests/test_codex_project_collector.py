import json, os, tempfile, unittest
from pathlib import Path
from uam.dialogue_archive import Scope, Vault

FENCE='2026-12-30T08:33:15Z'
SCOPE=Scope('slavikai','codex','owner-local','codex')

class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        self.src=self.root/'sessions'; self.src.mkdir()
        self.project=self.root/'Slavikai'; self.project.mkdir()
        self.vault=self.root/'vault'; self.vault.mkdir(mode=0o700)
        self.day=self.src/'2026'/'12'/'30'; self.day.mkdir(parents=True)
    def tearDown(self): self.tmp.cleanup()
    def file(self, filename='rollout-2026-12-30T10-34-00-new.jsonl', cwd=None, timestamp='2026-12-30T08:34:00Z', extra=(), raw_tail=''):
        f=self.day/filename
        meta={'timestamp':timestamp,'type':'session_meta','payload':{'id':filename,'timestamp':timestamp,'cwd':str(cwd or self.project),'source':'cli'}}
        msg={'timestamp':'2026-12-30T08:34:01Z','type':'event_msg','payload':{'type':'user_message','message':'synthetic only'}}
        f.write_text('\n'.join(json.dumps(x) for x in [meta,msg,*extra])+'\n'+raw_tail); f.chmod(0o600); return f
    def scan(self):
        from uam.codex_project_collector import collect
        return collect(self.src,self.project,self.vault,FENCE,'Europe/Vilnius',SCOPE)
    def count(self):
        v=Vault(self.vault)
        try: return len(v.day(SCOPE,'2026-12-30')['items'])
        finally: v.close()
    def test_new_and_repeat(self):
        self.file(); self.assertEqual(self.scan()['new_revisions'],1); self.assertEqual(self.scan()['new_revisions'],0); self.assertEqual(self.count(),1)
    def test_old_resumed_filename(self):
        self.file('rollout-2026-12-30T10-00-00-old.jsonl'); self.assertEqual(self.scan()['new_revisions'],0); self.assertEqual(self.count(),0)
    def test_fresh_filename_old_metadata(self):
        self.file(timestamp='2026-12-30T08:00:00Z'); self.assertEqual(self.scan()['new_revisions'],0)
    def test_other_project_invalid_tail_not_parsed(self):
        self.file(cwd=self.root/'private',raw_tail='DO NOT PARSE'); s=self.scan(); self.assertEqual(s['new_revisions'],0); self.assertEqual(s['failed'],0); self.assertEqual(self.count(),0)
    def test_changed_cwd(self):
        self.file(extra=[{'type':'turn_context','payload':{'cwd':str(self.root/'private')}}]); self.assertEqual(self.scan()['new_revisions'],0); self.assertEqual(self.count(),0)
    def test_pre_fence_event(self):
        self.file(extra=[{'timestamp':'2026-12-29T00:00:00Z','type':'event_msg','payload':{'type':'agent_message','message':'old'}}]); self.assertEqual(self.scan()['new_revisions'],0)
    def test_partial_retry(self):
        f=self.file(raw_tail='{'); self.assertEqual(self.scan()['new_revisions'],0); self.assertEqual(self.scan()['failed'],1); f.write_text(f.read_text()[:-1]); self.assertEqual(self.scan()['new_revisions'],1)
    def test_symlink_and_insecure(self):
        f=self.file(); f.chmod(0o644); (self.day/'rollout-2026-12-30T10-35-00-link.jsonl').symlink_to(f); self.assertEqual(self.scan()['new_revisions'],0); self.assertEqual(self.count(),0)
    def test_forked(self):
        f=self.file(); lines=f.read_text().splitlines(); d=json.loads(lines[0]); d['payload']['forked_from_id']='old'; lines[0]=json.dumps(d); f.write_text('\n'.join(lines)+'\n'); self.assertEqual(self.scan()['new_revisions'],0)
    def test_actual_exec_source_shape(self):
        f=self.file(); lines=f.read_text().splitlines(); d=json.loads(lines[0]); d['payload']['source']='exec'; d['payload']['thread_source']='user'; lines[0]=json.dumps(d); f.write_text('\n'.join(lines)+'\n'); self.assertEqual(self.scan()['new_revisions'],1)
    def test_non_user_thread_source(self):
        f=self.file(); lines=f.read_text().splitlines(); d=json.loads(lines[0]); d['payload']['thread_source']='subagent'; lines[0]=json.dumps(d); f.write_text('\n'.join(lines)+'\n'); self.assertEqual(self.scan()['new_revisions'],0)
    def test_owner_group_writable_date_directory(self):
        self.day.parent.chmod(0o775); self.file(); s=self.scan(); self.assertEqual(s['new_revisions'],1); self.assertEqual(s['failed'],0)
    def test_world_writable_date_directory_remains_rejected(self):
        self.day.parent.chmod(0o777); self.file(); self.assertEqual(self.scan()['new_revisions'],0); self.assertEqual(self.count(),0)
