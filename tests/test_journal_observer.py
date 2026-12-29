"""Independent observer regressions using real synthetic Linux processes/files.

No existing project, model, credentials or Owner machine touched. Disk-full
case is fault injection, polling has no event queue and cannot observe transient
writes between snapshots.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from journal.observer import (ScanLimits, approve_ignore, observe, observer_status,
                              request_stop, scan_workspace)
from journal.privacy import PrivacyError, anchored_open, open_workspace, parse_ignore
from journal.store import Journal
from uam.store import StoreError


def wait_for(predicate, timeout=5):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        value = predicate()
        if value:
            return value
        time.sleep(.025)
    raise AssertionError('condition did not become observable')


def digest(text):
    return sha256(text.encode()).hexdigest()


class TestObserver(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='uam-observer-')
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.work = self.parent / 'workspace'
        self.work.mkdir(mode=0o700)
        self.root = self.parent / 'journal'
        self.journal = Journal(self.root, create=True, config={
            'project_id': 'example', 'workspace_id': 'workspace', 'device_id': 'device',
            'workspace_root': str(self.work)})
        self.identity = self.journal.config()['workspace_identity']
        # Fail-closed production behavior is tested when unsupported; these
        # live observation regressions require an actual supported openat2.
        try:
            fd = open_workspace(str(self.work), self.identity)
        except PrivacyError as exc:
            if str(exc) == 'OPENAT2_UNAVAILABLE':
                self.skipTest('Actual Linux openat2 is unavailable; observer refuses to downgrade')
            raise
        else:
            os.close(fd)

    def write(self, name, content):
        p = self.work / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding='utf-8')
        return p

    def state(self):
        return self.journal.state()

    def file_has(self, name, value):
        return self.state()['files'].get(name, {}).get('sha256') == digest(value)

    def events(self):
        return self.journal.call('owner', 'timeline', {'limit': 200})['events']

    def oneshot(self):
        return observe(self.root, interval=.05, max_scans=1)

    def start_worker(self):
        child = subprocess.Popen([sys.executable, '-c',
            'from journal.observer import observe; import sys; observe(sys.argv[1],interval=.05)', str(self.root)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        def cleanup():
            if child.poll() is None:
                child.kill(); child.wait(timeout=5)
            if child.stderr is not None:
                child.stderr.close()
        self.addCleanup(cleanup)
        wait_for(lambda: child.poll() is None and observer_status(self.root)['observer_active'])
        return child

    def external(self, code, *args):
        subprocess.run([sys.executable, '-c', code, str(self.work), *args], check=True, timeout=5)

    def test_A_real_normal_process_create_edit_rename_remove_and_session_stop(self):
        child = self.start_worker()
        self.external("from pathlib import Path; import sys; (Path(sys.argv[1])/'report.txt').write_text('phase one')")
        wait_for(lambda: self.file_has('report.txt', 'phase one'))
        self.external("from pathlib import Path; import sys; (Path(sys.argv[1])/'report.txt').write_text('phase two')")
        wait_for(lambda: self.file_has('report.txt', 'phase two'))
        self.external("from pathlib import Path; import sys; p=Path(sys.argv[1]); (p/'report.txt').rename(p/'renamed.txt')")
        wait_for(lambda: self.file_has('renamed.txt', 'phase two') and 'report.txt' not in self.state()['files'])
        self.external("from pathlib import Path; import sys; (Path(sys.argv[1])/'renamed.txt').unlink()")
        wait_for(lambda: 'renamed.txt' not in self.state()['files'])
        with self.assertRaises(StoreError) as ctx:
            self.oneshot()
        self.assertEqual(ctx.exception.code, 'OBSERVER_ALREADY_ACTIVE')
        req = request_stop(self.root)
        self.assertTrue(req['requested'])
        self.assertEqual(req['confirmation'], 'requested_not_stopped')
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertFalse(observer_status(self.root)['lock_held'])
        self.assertIsNone(self.state()['session_open'])
        events = self.events()
        kinds = [e['event_type'] for e in events]
        for kind in ('FILE_CREATED', 'FILE_MODIFIED', 'FILE_RENAMED', 'FILE_REMOVED', 'SESSION_STARTED', 'SESSION_STOPPED'):
            self.assertIn(kind, kinds)
        self.assertTrue(all(e['agent_id'] is None for e in events if e['event_type'].startswith('FILE_')))

    def test_B_C_sigkill_observer_unacknowledged_change_reconciles_on_restart(self):
        self.write('work.txt', 'before')
        child = self.start_worker()
        wait_for(lambda: self.file_has('work.txt', 'before'))
        session = self.state()['session_open']
        child.kill(); self.assertEqual(child.wait(timeout=5), -signal.SIGKILL)
        self.assertEqual(self.state()['session_open'], session)
        self.external("from pathlib import Path; import sys; p=Path(sys.argv[1]); (p/'work.txt').write_text('after crash'); (p/'new.txt').write_text('new content')")
        self.assertTrue(self.file_has('work.txt', 'before'))
        self.assertFalse(observer_status(self.root)['observer_active'])
        r = self.oneshot()
        self.assertTrue(r['restart_gap'])
        self.assertTrue(self.file_has('work.txt', 'after crash'))
        self.assertTrue(self.file_has('new.txt', 'new content'))
        events = self.events()
        self.assertIn('OBSERVATION_GAP', [x['event_type'] for x in events])
        mods = [e for e in events if e['event_type'] == 'FILE_MODIFIED']
        self.assertEqual(mods[-1]['attribution'], 'reconciled')
        self.assertIsNone(mods[-1]['agent_id'])

    def test_D_overlapping_real_workers_snapshot_final_state_no_fake_attribution(self):
        child = self.start_worker()
        code = "import sys,time; from pathlib import Path; p=Path(sys.argv[1]); n=sys.argv[2]; (p/(n+'.txt')).write_text(n); (p/'overlap.txt').write_text(n+' first'); time.sleep(.02); (p/'overlap.txt').write_text(n+' last')"
        writers = [subprocess.Popen([sys.executable, '-c', code, str(self.work), n]) for n in ('alpha','beta')]
        for p in writers:
            self.assertEqual(p.wait(timeout=5), 0)
        final = (self.work/'overlap.txt').read_text()
        wait_for(lambda: self.file_has('alpha.txt','alpha') and self.file_has('beta.txt','beta') and self.file_has('overlap.txt', final))
        self.assertTrue(request_stop(self.root)['requested'])
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertTrue(all(e['agent_id'] is None for e in self.events() if e['event_type'].startswith('FILE_')))

    def test_F_secret_names_contents_opaque_and_link_exclusions_never_fingerprinted(self):
        self.write('normal.txt','allowed')
        forbidden = {
            '.env':'password=synthetic-value-A',
            '.ssh/id_rsa':'-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n',
            'credentials.json':'synthetic-name-only-content',
            'docs/secret-archive.txt':'synthetic-secret-path-content',
            'notes.txt':'password="SYNTHETIC_LONG_SECRET_abc123"',
            'node_modules/foreign.js':'synthetic-module-content',
            'build/output.txt':'synthetic-build-content',
            'custom-omit/data.txt':'custom-hidden-content',
            'ghp_SYNTHETIC_TOKEN_12345678901234.txt':'secret-path-fingerprint',
        }
        for name, value in forbidden.items():
            self.write(name, value)
        self.write('.uamignore','custom-omit/**\n')
        opaque = b'\x00opaque-private-binary'
        (self.work/'opaque.dat').write_bytes(opaque)
        outside = self.parent/'outside.txt'; outside.write_text('external-file-not-authorized')
        (self.work/'outside-link.txt').symlink_to(outside)
        os.link(outside,self.work/'outside-hardlink.txt')
        scan = scan_workspace(self.work,self.identity)
        self.assertTrue(scan.complete)
        self.assertEqual(set(scan.files), {'normal.txt'})
        self.assertGreater(scan.omissions.get('policy_excluded',0),0)
        self.oneshot()
        self.assertEqual(set(self.state()['files']), {'normal.txt'})
        # Check persisted DB/index/export metadata, not merely scanner output.
        exported = json.dumps(self.journal.call('owner','export',{'limit':200}),ensure_ascii=False).encode()
        db = self.journal.path.read_bytes()
        combined = exported + db
        for name, value in forbidden.items():
            self.assertNotIn(name.encode(), combined)
            self.assertNotIn(value.encode(), combined)
            self.assertNotIn(digest(value).encode(), combined)
        for value in ('external-file-not-authorized','outside-link.txt','outside-hardlink.txt'):
            self.assertNotIn(value.encode(), combined)
        self.assertNotIn(sha256(opaque).hexdigest().encode(), combined)

    def test_F_prior_plaintext_becomes_sensitive_current_baseline_tombstone_other_progress(self):
        self.write('draft.txt','ordinary prior')
        self.oneshot()
        old_seq = self.state()['latest_seq']
        new_secret = 'password=synthetic-hidden-after-change'
        self.write('draft.txt',new_secret)
        self.write('progress.txt','new legitimate progress')
        r=self.oneshot()
        self.assertTrue(r['last']['complete'])
        self.assertEqual(set(self.state()['files']),{'progress.txt'})
        future = [e for e in self.events() if e['sequence']>old_seq]
        kinds = [e['event_type'] for e in future]
        self.assertIn('PRIVACY_REDACTED',kinds)
        self.assertNotIn('FILE_REMOVED',kinds)
        text = json.dumps(future, ensure_ascii=False)
        self.assertNotIn('draft.txt',text)
        self.assertNotIn(new_secret,text)
        self.assertNotIn(digest(new_secret),text)

    def test_F_ignore_policy_file_change_requires_explicit_owner_approval_then_redacts(self):
        self.write('before.txt','ordinary')
        self.write('skip/me.txt','owner excludes')
        self.write('.uamignore','skip/**\n')
        self.oneshot()
        self.assertEqual(set(self.state()['files']),{'before.txt'})
        self.write('.uamignore','before.txt\n')
        r=self.oneshot()
        self.assertFalse(r['last']['complete'])
        self.assertFalse(observer_status(self.root)['policy_matches'])
        self.assertEqual(set(self.state()['files']),{'before.txt'})
        self.assertTrue(approve_ignore(self.root)['approved'])
        r=self.oneshot()
        self.assertTrue(r['last']['complete'])
        self.assertEqual(set(self.state()['files']),{'skip/me.txt'})
        self.assertIn('PRIVACY_REDACTED',[e['event_type'] for e in self.events()])
        self.write('.uamignore','!secret.txt\n')
        with self.assertRaises(StoreError):
            approve_ignore(self.root)
        self.assertFalse(self.oneshot()['last']['complete'])

    def test_G_root_replacement_or_symlink_never_rebinds_project(self):
        self.write('old.txt','old')
        self.oneshot()
        original=self.parent/'moved'; self.work.rename(original)
        self.work.mkdir()
        self.write('new.txt','external replacement')
        r=self.oneshot()
        self.assertFalse(r['last']['complete'])
        self.assertEqual(set(self.state()['files']),{'old.txt'})
        shutil.rmtree(self.work)
        self.work.symlink_to(original,target_is_directory=True)
        self.assertFalse(self.oneshot()['last']['complete'])
        self.assertEqual(set(self.state()['files']),{'old.txt'})

    def test_G_scan_limit_and_reconciliation_never_claim_missing_deletions(self):
        self.write('existing.txt','existing')
        self.oneshot()
        for i in range(10): self.write(f'f{i}.txt', 'new content')
        scan=scan_workspace(self.work,self.identity,limits=ScanLimits(max_entries=1),prior_paths=self.state()['files'])
        self.assertFalse(scan.complete)
        self.assertIn('entry_limit',scan.omissions)
        self.journal.reconcile(scan.files,scan.git,complete=False,gap=True,omissions=scan.omissions,reason='test_scan_budget')
        self.assertTrue(self.file_has('existing.txt','existing'))
        self.assertTrue(self.state()['gap_since_complete'])
        self.assertTrue(self.oneshot()['last']['complete'])
        self.assertEqual(len(self.state()['files']),11)

    def test_G_storage_full_failure_injection_leaves_unknown_session_then_recovers(self):
        self.write('work.txt','before')
        self.oneshot()
        self.write('work.txt','after')
        with patch.object(Journal,'reconcile',side_effect=StoreError('STORAGE_FULL','synthetic injected transaction failure')):
            with self.assertRaises(StoreError) as ctx:
                self.oneshot()
        self.assertEqual(ctx.exception.code,'STORAGE_FULL')
        self.assertIsNotNone(self.state()['session_open'])
        self.assertTrue(self.file_has('work.txt','before'))
        r=self.oneshot()
        self.assertTrue(r['restart_gap'])
        self.assertTrue(self.file_has('work.txt','after'))

    @unittest.skipUnless(shutil.which('git'),'git CLI required for synthetic fixture construction only')
    def test_real_git_fixture_index_head_branch_metadata_and_untrusted_config(self):
        def git(*args):
            env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':str(self.parent),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','LC_ALL':'C.UTF-8'}
            return subprocess.run(['git','-C',str(self.work),'-c','user.name=Synthetic','-c','user.email=synthetic@example.invalid',*args],env=env,check=True,capture_output=True,timeout=10).stdout.decode().strip()
        git('init','-b','main')
        self.write('tracked.txt','initial')
        git('add','tracked.txt'); git('commit','-m','synthetic initial')
        head=git('rev-parse','HEAD')
        a=scan_workspace(self.work,self.identity)
        self.assertEqual(a.git['head'],head)
        self.assertEqual(a.git['branch'],'main')
        self.assertIsNone(a.git['dirty']) # index-vs-HEAD/global status not claimed
        self.assertIsNotNone(a.git['status_digest'])
        self.write('tracked.txt','edited')
        b=scan_workspace(self.work,self.identity)
        self.assertTrue(b.git['dirty'])
        self.assertNotEqual(a.git['status_digest'],b.git['status_digest'])
        git('add','tracked.txt'); git('commit','-m','synthetic change'); git('checkout','-b','other')
        self.oneshot()
        self.assertEqual(self.state()['git']['branch'],'other')
        # Observer must not use local Git config (include points outside scope).
        external=self.parent/'not-authorized-config'; external.write_text('synthetic-exclusive-value')
        with (self.work/'.git/config').open('a') as f: f.write('\n[include]\n path='+str(external)+'\n')
        c=scan_workspace(self.work,self.identity)
        self.assertEqual(c.git['branch'],'other')
        self.assertNotIn(str(external),json.dumps(c.git))
        # Secret-looking branch names are not emitted at all.
        (self.work/'.git/HEAD').write_text('ref: refs/heads/ghp_SYNTHETIC_SECRET1234567890\n')
        d=scan_workspace(self.work,self.identity)
        self.assertIsNone(d.git)
        self.assertIn('git_metadata_unavailable',d.omissions)

    def test_git_pointer_to_external_gitdir_does_not_read_external_state(self):
        external=self.parent/'external-git'; external.mkdir()
        (external/'HEAD').write_text('ref: refs/heads/forbidden-branch\n')
        self.write('.git','gitdir: '+str(external)+'\n')
        scan=scan_workspace(self.work,self.identity)
        self.assertIsNone(scan.git)
        self.assertIn('git_metadata_unavailable',scan.omissions)
        self.assertNotIn('forbidden-branch',str(scan))


if __name__ == '__main__':
    unittest.main()
