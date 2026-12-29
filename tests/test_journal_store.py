import hashlib
import json
import multiprocessing
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from journal.store import Journal, StoreError


def event(eid,kind='CLIENT_TOOL_FINISHED',status='completed',**kw):
    return {'event_id':eid,'event_type':kind,'source':'client','attribution':'asserted','status':status,'summary':'проверка mixed test',**kw}


def writer(root, prefix, count):
    j=Journal(root)
    j.append([event(f'{prefix}-{i}') for i in range(count)])


class JournalStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name);self.work=self.base/'workspace';self.work.mkdir()
        self.root=self.base/'journal'
        self.j=Journal(self.root,create=True,config={'project_id':'project','device_id':'device','workspace_id':'workspace','workspace_root':str(self.work)})

    def assertCode(self,code,fn,*a,**kw):
        with self.assertRaises(StoreError) as ctx: fn(*a,**kw)
        self.assertEqual(ctx.exception.code,code)

    def test_create_private_and_binding(self):
        self.assertEqual(self.j.config()['workspace_identity'],{'dev':self.work.stat().st_dev,'ino':self.work.stat().st_ino})
        self.assertEqual(self.root.stat().st_mode&0o777,0o700)
        self.assertEqual((self.root/'journal.sqlite3').stat().st_mode&0o777,0o600)
        self.assertCode('ROOT_NOT_EMPTY',Journal,self.root,create=True,config=self.j.config())
        self.assertCode('WORKSPACE_ROOT',Journal,self.work/'db',create=True,config=self.j.config())
        self.assertTrue(self.j.call('owner','verify',{})['ok'])

    def test_idempotent_append_and_atomic_invalid_batch(self):
        e=event('evt')
        b=self.j.state()['latest_seq'];a=self.j.append([e]);self.assertEqual(a['accepted'],1)
        self.assertEqual(self.j.append([e])['duplicates'],1)
        self.assertEqual(self.j.state()['latest_seq'],b+1)
        self.assertCode('CONFLICT',self.j.append,[{**e,'summary':'changed'}])
        self.assertCode('INVALID_ARGUMENT',self.j.append,[event('good'),{'event_id':'bad'}])
        self.assertEqual(self.j.state()['latest_seq'],b+1)
        self.assertTrue(self.j.call('owner','verify',{})['ok'])

    def test_privacy_metadata_and_input(self):
        examples=['AKIA'+'ABCDEFGHIJKLMNOP','AIza'+'B'*30,'eyJAAAAAAAAAAAA.BBBBBBBBBBBB.CCCCCCCCCCCC','password=abc12345']
        for i,secret in enumerate(examples):
            self.assertCode('SECRET_REJECTED',self.j.append,[event(f'e-{i}',summary=secret)])
            self.assertCode('SECRET_REJECTED',self.j.append,[event(f'd-{i}',details={'note':secret})])
        self.assertCode('PRIVACY_EXCLUDED',self.j.reconcile,{'.env':{'sha256':'a'*64,'size':1}})
        self.assertCode('PRIVACY_EXCLUDED',self.j.append,[event('e-raw',details={'stdout':'raw output'})])
        self.assertCode('INVALID_ARGUMENT',self.j.append,[event('e-count',details={'stdout_bytes':'sensitive text'})])
        raw=json.dumps(self.j.call('owner','export',{}))
        for s in examples: self.assertNotIn(s,raw)
        self.assertTrue(self.j.call('owner','verify',{})['ok'])

    def test_scope_read_write_and_revoke(self):
        self.assertCode('NOT_FOUND_OR_DENIED',self.j.call,'agent','recover',{})
        self.j.call('owner','grant',{'principal':'agent','permission':'read'})
        self.assertCode('NOT_FOUND_OR_DENIED',self.j.call,'agent','append',{'events':[event('ev')]})
        self.j.call('owner','grant',{'principal':'writer','permission':'write'})
        result=self.j.call('writer','append',{'events':[event('ev',agent_id='victim',source='filesystem',attribution='observed')]})
        self.assertEqual(result['accepted'],1)
        self.assertCode('NOT_FOUND_OR_DENIED',self.j.call,'writer','tail',{})
        self.assertCode('DENIED',self.j.call,'writer','append',{'events':[event('forged',kind='FILE_MODIFIED')]})
        self.j.append([event('private',privacy_class='owner',summary='Owner-only synthetic note')]);tail=self.j.call('agent','tail',{})
        self.assertFalse(any(x['event_id']=='private' for x in tail['events']))
        row=next(x for x in tail['events'] if x['event_id']=='ev')
        self.assertEqual((row['agent_id'],row['source'],row['attribution']),('writer','client','agent_asserted'))
        self.assertNotIn('workspace_root',self.j.call('agent','status',{})['config'])
        self.j.call('owner','revoke',{'principal':'agent','permission':'read'})
        self.assertCode('NOT_FOUND_OR_DENIED',self.j.call,'agent','recover',{})

    def test_reconcile_and_restart_no_fake_deletion(self):
        snapshot={'file.txt':{'sha256':'a'*64,'size':1,'dev':2,'ino':4}}
        self.j.start_session('s1');first=self.j.reconcile(snapshot,session_id='s1',event_id='scan1');self.assertEqual(first['counts']['discovered'],1)
        self.assertTrue(self.j.reconcile(snapshot,session_id='s1',event_id='scan1')['duplicate'])
        self.j.reconcile({},complete=False,session_id='s1',omissions={'file_unavailable':1})
        self.assertIn('file.txt',self.j.state()['files']);self.assertTrue(self.j.state()['gap_since_complete'])
        j=Journal(self.root);st=j.start_session('s2');self.assertTrue(st['gap'])
        j.reconcile({'renamed.txt':snapshot['file.txt']},session_id='s2')
        r=j.call('owner','diff',{})['events'];rename=next(e for e in r if e['event_type']=='FILE_RENAMED')
        self.assertEqual(rename['attribution'],'reconciled');self.assertIsNone(rename['agent_id'])
        self.assertEqual(rename['details']['old_path'],'file.txt')
        j.stop_session('s2');self.assertTrue(j.call('owner','verify',{})['ok'])

    def test_privacy_tombstone_does_not_emit_path(self):
        self.j.reconcile({'previously-safe.txt':{'sha256':'a'*64,'size':2}})
        seq=self.j.state()['latest_seq'];self.j.reconcile({},complete=False,redacted_paths=['previously-safe.txt'],omissions={'sensitive_content_excluded':1})
        recovered=self.j.call('owner','recover',{})
        self.assertNotIn('previously-safe.txt',recovered['files'])
        new=self.j.call('owner','tail',{'after':seq})
        self.assertNotIn('previously-safe.txt',json.dumps(new));self.assertIn('PRIVACY_REDACTED',json.dumps(new));self.assertTrue(recovered['gap_since_complete'])
        self.assertTrue(self.j.call('owner','verify',{})['ok'])

    def test_repeated_gap_coalesced_but_changes_and_recovery_visible(self):
        self.j.reconcile({},complete=False,omissions={'limit':1},reason='poll')
        first=self.j.state()['latest_seq']
        for _ in range(10): self.j.reconcile({},complete=False,omissions={'limit':1},reason='poll')
        self.assertEqual(self.j.state()['latest_seq'],first)
        self.assertTrue(self.j.state()['gap_since_complete'])
        self.j.reconcile({},complete=False,omissions={'limit':2},reason='poll')
        self.assertEqual(self.j.state()['latest_seq'],first+1)
        self.j.reconcile({},complete=True,reason='poll');self.assertFalse(self.j.state()['gap_since_complete'])
        self.assertIn('SNAPSHOT_RECONCILED',json.dumps(self.j.call('owner','tail',{})))

    def test_disk_full_transaction_refused(self):
        from unittest.mock import patch
        import journal.store as store
        real=sqlite3.connect;latest=self.j.state()['latest_seq']
        def limited(*args,**kwargs):
            conn=real(*args,**kwargs)
            pages=conn.execute('PRAGMA page_count').fetchone()[0]
            conn.execute('PRAGMA max_page_count='+str(pages))
            return conn
        # No actual disk fill; SQLite connection page quota induces SQLITE_FULL.
        with patch.object(store.sqlite3,'connect',side_effect=limited):
            self.assertCode('STORAGE_FULL',self.j.append,[event(f'full-{i}',summary='x'*1000) for i in range(1000)])
        self.assertEqual(self.j.state()['latest_seq'],latest)
        self.assertTrue(self.j.call('owner','verify',{})['ok'])

    def test_snapshot_epoch_cas(self):
        epoch=self.j.state()['state_epoch'];self.j.append([event('event')])
        self.assertCode('STALE_EPOCH',self.j.reconcile,{},expected_epoch=epoch)
        self.assertFalse(self.j.call('owner','status',{})['baseline_available'])

    def test_task_intake_and_budget(self):
        self.assertEqual(self.j.call('owner','recover',{})['task_selection'],'unknown')
        args={'task_id':'T1','title':'Задача','goal':'fix sample','criteria':['validate'],'limits':['stop on missing data'],'status':'active'}
        a=self.j.call('owner','task-set',args);self.assertEqual(a['revision'],1)
        self.assertEqual(self.j.call('owner','recover',{})['active_task']['goal'],'fix sample')
        self.j.call('owner','task-set',{**args,'task_id':'T2','status':'blocked'});self.assertEqual(self.j.call('owner','recover',{})['task_selection'],'ambiguous')
        self.j.call('owner','task-set',{**args,'task_id':'T1','status':'completed'});self.assertEqual(self.j.call('owner','recover',{})['active_task']['task_id'],'T2')
        self.assertCode('CORE_BUDGET',self.j.call,'owner','recover',{'max_bytes':5})
        self.assertCode('DENIED',self.j.call,'agent','task-set',args)

    def test_operations_unknown_conflict_and_retention(self):
        common={'operation_id':'operation1','source':'execution','attribution':'observed'}
        intent=event('intent',kind='EXECUTION_INTENT',status='unknown',**common)
        first=self.j.begin_execution(intent);self.assertTrue(first['newly_recorded']);self.assertFalse(self.j.begin_execution({**intent,'event_id':'intent2'})['dispatch_authorized'])
        self.j.call('owner','grant',{'permission':'write','principal':'writer'})
        self.j.call('writer','append',{'events':[event('assert-finish',kind='CLIENT_OPERATION_FINISHED',operation_id='operation1')]})
        state=self.j.call('owner','recover',{});self.assertEqual(state['unknown_operations'][0]['state'],'unknown')
        self.assertCode('PROTECTED_EVIDENCE',self.j.call,'owner','retention',{'before_seq':self.j.state()['latest_seq']+1,'confirm':True})
        self.j.finish_execution(event('finish',kind='EXECUTION_FINISHED',**common,details={'exit_code':0,'stdout_bytes':10}))
        self.assertFalse(self.j.begin_execution({**intent,'event_id':'intent3'})['dispatch_authorized'])
        self.assertTrue(self.j.call('owner','verify',{})['ok'])

    def test_retention_and_compaction_evidence(self):
        self.j.append([event(f'e-{i}',operation_id=f'group-{i//2}') for i in range(10)])
        a=self.j.call('owner','compact',{'limit':10});self.assertTrue(a['deterministic']);self.assertFalse(a['originals_deleted']);self.assertTrue(a['L0']['event_refs'])
        # Terminal-only unmatched operations are conflicts/protected; prune init only.
        self.assertCode('CONFIRM_REQUIRED',self.j.call,'owner','retention',{'before_seq':2})
        result=self.j.call('owner','retention',{'before_seq':2,'confirm':True});self.assertEqual(result['removed'],1);self.assertEqual(result['retained_from'],2)
        tail=self.j.call('owner','tail',{'after':0});self.assertTrue(tail['requested_cursor_pruned']);self.assertTrue(tail['history_pruned'])
        self.assertTrue(self.j.call('owner','verify',{})['ok'])

    def test_search_page_and_unicode(self):
        self.j.append([event(f'e-{i}',summary='Техническая проверка mixed verification') for i in range(12)])
        p=self.j.call('owner','search',{'query':'проверка verification','limit':3,'after':0});self.assertEqual(len(p['events']),3);self.assertTrue(p['has_more'])
        q=self.j.call('owner','search',{'query':'проверка verification','limit':3,'after':p['next_after']});self.assertGreater(q['events'][0]['seq'],p['events'][-1]['seq']);self.assertNotEqual(p['events'],q['events'])

    def test_concurrent_process_monotonic_and_integrity(self):
        ctx=multiprocessing.get_context('spawn');processes=[ctx.Process(target=writer,args=(str(self.root),f'p{i}',100)) for i in range(2)]
        for p in processes:p.start()
        for p in processes:p.join(15);self.assertEqual(p.exitcode,0)
        events=self.j.call('owner','tail',{'limit':500})['events'];self.assertEqual([e['seq'] for e in events],list(range(1,202)))
        self.assertTrue(self.j.call('owner','verify',{})['ok'])

    def test_corrupted_current_projection_and_event_withheld(self):
        task={'task_id':'T','title':'Example','goal':'validate sample','criteria':['safe'],'limits':['local only'],'status':'active'}
        self.j.call('owner','task-set',task)
        common={'operation_id':'managed1','source':'execution','attribution':'observed'}
        self.j.begin_execution(event('intent-1',kind='EXECUTION_INTENT',status='unknown',**common))
        with sqlite3.connect(self.root/'journal.sqlite3') as c:c.execute("UPDATE operations SET state='completed' WHERE operation_id='managed1'")
        self.assertCode('CORRUPT',self.j.call,'owner','recover',{})
        with sqlite3.connect(self.root/'journal.sqlite3') as c:c.execute("DELETE FROM operations WHERE operation_id='managed1'")
        self.assertCode('CORRUPT',self.j.begin_execution,event('intent-2',kind='EXECUTION_INTENT',status='unknown',**common))
        self.assertCode('CORRUPT',self.j.call,'owner','recover',{})
        with sqlite3.connect(self.root/'journal.sqlite3') as c:c.execute("UPDATE intake SET body='{}' WHERE task_id='T'")
        self.assertCode('CORRUPT',self.j.call,'owner','status',{})
        self.j.append([event('later')])
        with sqlite3.connect(self.root/'journal.sqlite3') as c:c.execute("UPDATE events SET summary='altered result' WHERE event_id='later'")
        for route in ('tail','export','recover','compact'):
            self.assertCode('CORRUPT',self.j.call,'owner',route,{})

    def test_active_task_identity_deletion_corruption_refused(self):
        task={'task_id':'T','title':'Example','goal':'validate sample','criteria':['safe'],'limits':['local only'],'status':'active'}
        self.j.call('owner','task-set',task)
        self.assertEqual(self.j.call('owner','recover',{})['active_task']['task_id'],'T')
        with sqlite3.connect(self.root/'journal.sqlite3') as c:c.execute("DELETE FROM intake")
        for route in ('recover','status','compact'):
            self.assertCode('CORRUPT',self.j.call,'owner',route,{})
        self.assertFalse(self.j.call('owner','verify',{})['ok'])
        self.assertCode('CORRUPT',self.j.call,'owner','task-set',task)

    def test_generic_unknown_operation_identity_corruption_refused(self):
        self.j.append([event('ordinary-op',kind='OPERATION_STARTED',status='unknown',operation_id='uncertain')])
        self.assertEqual(self.j.call('owner','recover',{})['unknown_operations'][0]['operation_id'],'uncertain')
        with sqlite3.connect(self.root/'journal.sqlite3') as c:c.execute("DELETE FROM operations WHERE operation_id='uncertain'")
        self.assertCode('CORRUPT',self.j.call,'owner','recover',{})
        self.assertFalse(self.j.call('owner','verify',{})['ok'])
        self.assertCode('CORRUPT',self.j.call,'owner','retention',{'before_seq':2,'confirm':True})
        self.assertCode('CORRUPT',self.j.append,[event('ordinary-op-next',kind='OPERATION_STARTED',status='unknown',operation_id='uncertain')])

    def test_private_parent_and_secret_event_kind_refused(self):
        self.j.append([event('private-parent',privacy_class='private')])
        self.assertCode('NOT_FOUND_OR_DENIED',self.j.append,[event('public-child',parent_event_id='private-parent')])
        self.assertCode('INVALID_ARGUMENT',self.j.append,[event('secret-kind',kind='AKIA'+'ABCDEFGHIJKLMNOP')])

    def test_snapshot_and_row_tamper_detected(self):
        self.j.reconcile({'file.txt':{'sha256':'a'*64,'size':1}})
        with sqlite3.connect(self.root/'journal.sqlite3') as c:c.execute("UPDATE files SET body=? WHERE path='file.txt'",(json.dumps({'sha256':'b'*64,'size':1}),))
        self.assertFalse(self.j.call('owner','verify',{})['ok'])
        with sqlite3.connect(self.root/'journal.sqlite3') as c:c.execute("UPDATE events SET summary='tampered' WHERE seq=2")
        res=self.j.call('owner','verify',{});self.assertFalse(res['ok']);self.assertTrue(any('event integrity' in x for x in res['errors']))

if __name__=='__main__': unittest.main()
