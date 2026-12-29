"""Independent tests for the owner-approved UAM MVP (synthetic only)."""
import base64
import hashlib
import json
import multiprocessing as mp
import sqlite3
import subprocess
import sys
import signal
import time
import select
from integrations.hook import capture
from uam.backup import create_backup,restore_backup,verify_backup,BackupError
from uam.server import initialize,Registry,read_token,_handle_request,TransportError,json_decode
from pathlib import Path
import tempfile
import unittest
from uam.store import Store, StoreError


def same_epoch_writer(root, barrier, out, epoch, step):
    s = Store(root)
    barrier.wait()
    try:
        result = s.call('worker', 'task/checkpoint', {
            'id': 'T1', 'expected_epoch': epoch, 'changes': {'next_step': step},
            'note': f'contention {step}'})
    except StoreError as exc:
        out.put(('error', exc.code))
    else:
        out.put(('ok', result))


class AdversarialMVP(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='uam-independent-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'state'
        self.s = Store(self.root, create=True)
        self.owner('project/create', {'id':'P1','title':'Synthetic P1','description':'isolated project'})
        self.owner('project/create', {'id':'P2','title':'Synthetic PRIVATE','description':'closed project'})
        for task, project in [('T1','P1'), ('T2','P2')]:
            self.owner('task/create', {'id':task,'project':project,'title':'Контрольная точка',
                'goal':'Сверить список без догадок', 'criteria':['проверенные данные'],
                'limits':['не выполнять отправку'], 'next_step':'Дождаться прайса владельца'})
        for role in ['read','write','propose']:
            self.owner('access/grant', {'principal':'worker','scope':'P1','permission':role})
        self.owner('access/grant', {'principal':'observer','scope':'P1','permission':'read'})
    def owner(self, method, args):
        return self.s.call('owner',method,args)
    def worker(self, method,args):
        return self.s.call('worker',method,args)
    def card(self, task='T1'):
        return self.worker('task/get',{'id':task})
    def epoch(self, task='T1'):
        return self.card(task)['state_epoch']
    def put(self, b, name='fixture.txt'):
        return self.worker('artifact/put',{'id':'T1','expected_epoch':self.epoch(),'name':name,
            'data_b64':base64.b64encode(b).decode(), 'source':'independent synthetic fixture'})
    def intent(self, op_id='O1', key='key-synthetic-1'):
        return self.worker('operation/intent',{'id':'T1','expected_epoch':self.epoch(),
           'op_id':op_id,'kind':'synthetic','idempotency_key':key,'description':'non-idempotent synthetic operation'})
    def test_long_history_budget_and_packet(self):
        for i in range(24):
            self.worker('task/checkpoint',{'id':'T1','expected_epoch':self.epoch(),
                                    'changes':{'last_result':f'Промежуточный {i} / checkpoint'},
                                    'note':f'Unrelated item {i} ' + 'Случайный текст '*10})
        doc=json.dumps(self.card(), ensure_ascii=False)
        self.assertIn('Сверить список без догадок',doc)
        self.assertIn('не выполнять отправку',doc)
        self.assertIn('Дождаться прайса владельца',doc)
        self.assertIn('проверенные данные',doc)
        self.put(b'abc')
        self.intent()
        full = self.worker('export/packet', {'id':'T1'})
        exported=json.dumps(full, ensure_ascii=False)
        self.assertIn('O1',exported)
        self.assertIn('unknown',exported.lower())
        self.assertIn(hashlib.sha256(b'abc').hexdigest(), exported)
        self.assertIn('Дождаться прайса владельца', exported)
        with self.assertRaises(StoreError): self.worker('task/get', {'id':'T1','max_bytes':2})
    def test_stale_after_artifact_and_operation(self):
        epoch = self.epoch()
        self.put(b'abc')
        next_epoch = self.epoch()
        self.assertGreater(next_epoch, epoch)
        with self.assertRaises(StoreError):
            self.worker('task/checkpoint',{'id':'T1','expected_epoch':epoch,'changes':{'next_step':'stale result'}})
        self.assertNotIn('stale result', json.dumps(self.card()))
        self.assertEqual(self.epoch(),next_epoch)
        self.intent()
        newer = self.epoch()
        self.assertGreater(newer,next_epoch)
        with self.assertRaises(StoreError):
            self.worker('task/checkpoint',{'id':'T1','expected_epoch':next_epoch,'changes':{'next_step':'stale operation view'}})
        self.assertNotIn('stale operation view', json.dumps(self.card()))
        self.assertEqual(self.epoch(),newer)
    def test_real_process_cas_contention(self):
        epoch = self.epoch()
        ctx = mp.get_context('spawn')
        out = ctx.Queue()
        barrier = ctx.Barrier(2)
        ps = [ctx.Process(target=same_epoch_writer,args=(self.root,barrier,out,epoch,str(i))) for i in [1,2]]
        try:
            for p in ps: p.start()
            results=[out.get(timeout=15),out.get(timeout=15)]
            for p in ps:
                p.join(5);self.assertEqual(p.exitcode,0)
        finally:
            for p in ps:
                if p.is_alive(): p.kill();p.join()
        self.assertEqual(sum(r[0]=='ok' for r in results),1,results)
        self.assertEqual(sum(r[0]=='error' for r in results),1,results)
        self.assertEqual(self.epoch(),epoch+1)
    def test_scope_and_revocation(self):
        for p,m,a in [('anonymous','task/get',{'id':'T1'}),('worker','task/get',{'id':'T2'}),
                      ('observer','task/checkpoint',{'id':'T1','expected_epoch':self.epoch(),'changes':{'next_step':'malicious'}}),
                      ('worker','access/grant',{'scope':'P2','permission':'read','principal':'worker'})]:
            with self.assertRaises(StoreError): self.s.call(p,m,a)
        self.put(b'private fixture')
        digest=hashlib.sha256(b'private fixture').hexdigest()
        with self.assertRaises(StoreError): self.worker('artifact/get',{'id':'T2','sha256':digest})
        for role in ['read','write','propose']:
            self.owner('access/revoke',{'principal':'worker','scope':'P1','permission':role})
        with self.assertRaises(StoreError): self.card()
    def test_write_only_cannot_read_card(self):
        self.owner('access/grant', {'principal':'writer-only','scope':'P1','permission':'write'})
        with self.assertRaises(StoreError):
            self.s.call('writer-only','task/get',{'id':'T1'})
        # Attempt a no-op checkpoint with guessed current epoch. This must not disclose fields.
        try:
            value = self.s.call('writer-only','task/checkpoint',{'id':'T1','expected_epoch':self.epoch(),'changes':{}})
        except StoreError:
            pass
        else:
            self.assertNotIn('Сверить список без догадок',json.dumps(value,ensure_ascii=False))
            self.assertNotIn('Дождаться прайса владельца',json.dumps(value,ensure_ascii=False))
        self.intent()
        try:
            value = self.s.call('writer-only','operation/intent',{'id':'T1','expected_epoch':self.epoch(),
                'op_id':'O1','kind':'synthetic','idempotency_key':'key-synthetic-1','description':'non-idempotent synthetic operation'})
        except StoreError:
            pass
        else:
            self.assertNotIn('receipt',value)
            self.assertNotIn('proof',value)
    def test_proposal_review_scope_and_competing_supersession(self):
        item={'id':'K1','scope':'P1','kind':'decision','title':'Смешанный decision',
              'text':'Старое решение / baseline','source':'synthetic note','confidence':'fact'}
        proposed=self.worker('knowledge/propose',item)
        self.assertEqual(proposed['status'],'proposed')
        self.assertNotEqual(proposed['confidence'],'fact')
        self.assertEqual(self.worker('knowledge/search',{'scope':'P1','query':'решение'})['results'],[])
        with self.assertRaises(StoreError):
            self.worker('knowledge/review',{'id':'K1','accept':True,'reason':'not authorized'})
        self.owner('knowledge/review',{'id':'K1','accept':True,'reason':'synthetic owner review'})
        for kid,text in [('K2','Первое новое решение'),('K3','Второе новое решение')]:
            self.worker('knowledge/propose',{**item,'id':kid,'text':text,'supersedes':'K1'})
        self.owner('knowledge/review',{'id':'K2','accept':True,'reason':'review source'})
        with self.assertRaises(StoreError):
            self.owner('knowledge/review',{'id':'K3','accept':True,'reason':'must conflict'})
        result=self.worker('knowledge/search',{'scope':'P1','query':'решение'})['results']
        self.assertEqual([x['id'] for x in result],['K2'])
        self.owner('knowledge/propose',{**item,'id':'PRIVATE-K','scope':'P2','title':'Private'})
        self.owner('knowledge/review',{'id':'PRIVATE-K','accept':True,'reason':'private review'})
        with self.assertRaises(StoreError) as denied:
            self.worker('knowledge/get',{'id':'PRIVATE-K'})
        with self.assertRaises(StoreError) as absent:
            self.worker('knowledge/get',{'id':'NO-SUCH'})
        self.assertEqual(denied.exception.code,absent.exception.code)
        with self.assertRaises(StoreError):
            self.worker('knowledge/propose',{**item,'id':'BAD','supersedes':'PRIVATE-K'})
    def test_receipt_requires_verified_role_and_exact_identity(self):
        op=self.intent()
        proof={'source':'external independent simulated readback','op_id':op['op_id'],
              'idempotency_key':op['idempotency_key'],'payload_sha256':op['payload_sha256'],'receipt':'R1'}
        args={'id':'T1','expected_epoch':self.epoch(),'op_id':'O1','receipt':'R1','proof':proof}
        with self.assertRaises(StoreError): self.worker('operation/receipt',args)
        with self.assertRaises(StoreError): self.owner('operation/reconcile',{**args,'proof':{**proof,'payload_sha256':'0'*64}})
        self.assertEqual(self.epoch(),args['expected_epoch'])
        self.owner('operation/reconcile',args)
        with self.assertRaises(StoreError):
            self.owner('operation/reconcile',{**args,'expected_epoch':self.epoch(),'receipt':'R2','proof':{**proof,'receipt':'R2'}})
        self.assertEqual(self.card()['unknown_operations'],[])
    def test_stale_backup_before_intent_quarantine_no_second_effect(self):
        bundle=Path(self.tmp.name)/'pre-intent-backup'
        restored=Path(self.tmp.name)/'restored'
        external=Path(self.tmp.name)/'independent-simulator.sqlite'
        self.put(b'original artifact')
        create_backup(self.root,bundle)
        self.assertEqual(verify_backup(bundle)['status'],'backup_verified')
        op=self.intent()
        # External simulator deliberately does not enforce idempotency.
        with sqlite3.connect(external) as c:
            c.execute('CREATE TABLE effects(op TEXT, payload TEXT)')
            c.execute('INSERT INTO effects VALUES(?,?)',(op['op_id'],op['payload_sha256']))
        restore_result=restore_backup(bundle,restored)
        self.assertTrue(restore_result['quarantined'])
        self.assertFalse(restore_result['external_completeness_verified'])
        self.assertEqual(set(x.name for x in restored.iterdir()),{'state.sqlite3'})
        recovered=Store(restored)
        card=recovered.call('owner','task/get',{'id':'T1'})
        self.assertEqual(card['unknown_operations'],[])  # effect absent from snapshot
        self.assertEqual(len(card['artifacts']),1)
        with self.assertRaises(StoreError): recovered.call('worker','task/get',{'id':'T1'})
        for p in ['owner','worker']:
            for key,op_id in [('key-synthetic-1','O1'),('new-key','O2')]:
                with self.assertRaises(StoreError) as err:
                    recovered.call(p,'operation/intent',{'id':'T1','expected_epoch':card['state_epoch'],
                       'op_id':op_id,'kind':'synthetic','idempotency_key':key,'description':'non-idempotent synthetic operation'})
                self.assertEqual(err.exception.code,'RESTORE_QUARANTINE')
        with self.assertRaises(StoreError): recovered.call('owner','restore/release',{'proof':'arbitrary text'})
        with self.assertRaises(StoreError): recovered.call('owner','access/grant',{'scope':'P1','principal':'worker','permission':'write'})
        with sqlite3.connect(external) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM effects').fetchone()[0],1)
        self.assertEqual(recovered.call('owner','task/get',{'id':'T1'})['state_epoch'],card['state_epoch'])
        with self.assertRaises(BackupError): restore_backup(bundle,restored)
        # Corrupt exact verified member after backing up; new restore must refuse.
        with (bundle/'state.sqlite3').open('ab') as out: out.write(b'corrupt')
        with self.assertRaises(BackupError): restore_backup(bundle,Path(self.tmp.name)/'corrupt')
        self.assertFalse((Path(self.tmp.name)/'corrupt').exists())
    def test_observation_dedup_attribution_and_owner_constraints(self):
        epoch=self.epoch()
        obs={'id':'T1','event_id':'event-first','kind':'tool.after','summary':'Synthetic output occurred; not verified','source':'test hook'}
        result=self.worker('task/observe',obs)
        self.assertTrue(result['newly_recorded']);self.assertEqual(result['state_epoch'],epoch+1)
        result2=self.worker('task/observe',obs)
        self.assertFalse(result2['newly_recorded']);self.assertEqual(self.epoch(),epoch+1)
        with self.assertRaises(StoreError): self.worker('task/observe',{**obs,'summary':'contradictory duplicate'})
        card=self.card()
        self.assertEqual(card['observations_after_checkpoint'],1)
        self.assertIn('Synthetic output occurred',json.dumps(card))
        self.assertEqual(card['last_result'],'')
        with self.assertRaises(StoreError): self.worker('task/checkpoint',{'id':'T1','expected_epoch':epoch,'changes':{'next_step':'stale result despite live observation'}})
        with self.assertRaises(StoreError): self.worker('task/checkpoint',{'id':'T1','expected_epoch':self.epoch(),'changes':{'limits':[]}})
        self.worker('task/checkpoint',{'id':'T1','expected_epoch':self.epoch(),'changes':{'last_result':'agent found 2 rows'}})
        card=self.card();self.assertEqual(card['last_result_provenance']['principal'],'worker')
        self.assertIn('not implied',card['last_result_provenance']['attestation'])
        self.assertEqual(card['observations_after_checkpoint'],0)
        self.assertEqual(card['limits'],['не выполнять отправку'])
    def test_artifact_history_and_paginated_historical_operations(self):
        a=self.put(b'first version')
        b=self.put(b'revised version')
        self.assertEqual(self.card()['current_artifacts'][0]['sha256'],b['sha256'])
        self.assertEqual(self.card()['historical_artifact_count'],1)
        page=self.worker('task/section',{'id':'T1','section':'artifacts','limit':1})
        self.assertTrue(page['has_more']);self.assertEqual(page['data'][0]['sha256'],a['sha256'])
        p2=self.worker('task/section',{'id':'T1','section':'artifacts','limit':1,'after':page['next_after']})
        self.assertEqual(p2['data'][0]['sha256'],b['sha256']);self.assertFalse(p2['has_more'])
        self.assertEqual(base64.b64decode(self.worker('artifact/get',{'id':'T1','sha256':a['sha256']})['data_b64']),b'first version')
        for i in range(12):
            op=self.intent(op_id=f'OP{i:02}',key=f'operation-key-{i}')
            proof={'source':'synthetic receipt log','op_id':op['op_id'],'idempotency_key':op['idempotency_key'],
              'payload_sha256':op['payload_sha256'],'receipt':f'R{i}'}
            self.owner('operation/reconcile',{'id':'T1','expected_epoch':self.epoch(),'op_id':op['op_id'],'receipt':f'R{i}','proof':proof})
        self.intent(op_id='PENDING',key='pending-key')
        card=self.card();self.assertEqual(card['operations_omitted'],2)
        self.assertEqual([x['op_id'] for x in card['unknown_operations']],['PENDING'])
        found=[]; cursor='';seen_epochs=set()
        while True:
            page=self.worker('task/section',{'id':'T1','section':'operations','limit':3,'after':cursor})
            found.extend(x['op_id'] for x in page['data']);seen_epochs.add(page['state_epoch'])
            cursor=page['next_after']
            if not page['has_more']:break
        self.assertEqual(len(found),13);self.assertEqual(len(set(found)),13);self.assertEqual(len(seen_epochs),1)
        with self.assertRaises(StoreError) as err: self.worker('task/get',{'id':'T1','max_bytes':16})
        self.assertEqual(err.exception.code,'CORE_BUDGET');self.assertIn('task/section',err.exception.details['recovery'])
    def test_crash_after_committed_checkpoint_and_hook_observation(self):
        # Separate real OS process, not a model/client; direct Store trusted test seam.
        child = """
import sys,time,json
from uam.store import Store
s=Store(sys.argv[1]);card=s.call('worker','task/get',{'id':'T1'})
result=s.call('worker','task/checkpoint',{'id':'T1','expected_epoch':card['state_epoch'],'changes':{'last_result':'durable child result','next_step':'wait for owner'}})
print(json.dumps({'epoch':result['state_epoch'],'committed':True}),flush=True)
time.sleep(30)
"""
        begin=time.monotonic_ns()
        p=subprocess.Popen([sys.executable,'-c',child,str(self.root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            ready,_,_=select.select([p.stdout],[],[],10)
            self.assertTrue(ready, "Child did not emit a committed checkpoint within 10 seconds")
            raw=p.stdout.readline()
            self.assertTrue(raw.strip())
            ack=json.loads(raw);self.assertTrue(ack['committed'])
            self.assertIsNone(p.poll())
            observed=time.monotonic_ns()
            p.kill();p.wait(timeout=5)
            self.assertEqual(p.returncode,-signal.SIGKILL)
        finally:
            if p.poll() is None:p.kill();p.wait()
            p.stdout.close();p.stderr.close()
        result=Store(self.root).call('worker','task/get',{'id':'T1'})
        self.assertEqual(result['state_epoch'],ack['epoch']);self.assertEqual(result['last_result'],'durable child result')
        self.assertEqual(result['next_step'],'wait for owner')
        # Hook test is adapter call through synthetic in-process transport, not native Codex lifecycle.
        envelope=lambda m,a:{'ok':True,'result':self.worker(m,a)}
        payload={'hook_event_name':'PostToolUse','tool_name':'apply_patch','session_id':'synthetic session',
                 'turn_id':'T','tool_use_id':'U','tool_response':'MUST-NOT-CAPTURE secret-like raw payload',
                 'tool_input':{'file':'/private/path'}}
        result=capture(payload,'T1',envelope)
        self.assertTrue(result['ok'])
        card=self.card();serialized=json.dumps(card)
        self.assertNotIn('MUST-NOT-CAPTURE',serialized)
        self.assertNotIn('/private/path',serialized)
        self.assertIn('success not established',serialized)
        self.assertEqual(card['observations_after_checkpoint'],1)
        self.assertTrue(capture(payload,'T1',envelope)['ok'])
        self.assertEqual(self.card()['observations_after_checkpoint'],1)
        self.assertTrue(capture(payload|{'tool_name':'mcp__uam__uam_task_get'},'T1',envelope)['skipped'])
        self.assertTrue(capture(payload|{'tool_name':'Bash'},'T1',envelope)['skipped'])
        _ = begin, observed  # actual kill test proves only committed checkpoint recovery, not maximum loss window
    def test_duplicate_intent_does_not_make_new_effect(self):
        self.intent()
        epoch=self.epoch()
        for op in ['O1','O2']:
            try:
                result=self.intent(op_id=op)
            except StoreError:
                continue
            self.assertTrue(result.get('newly_recorded') is False and result.get('dispatch_authorized') is False, result)
        self.assertEqual(self.epoch(),epoch)


class AdversarialTransport(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='uam-independent-wire-')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/'state';self.ownerfile=Path(self.tmp.name)/'owner.token';self.workerfile=Path(self.tmp.name)/'worker.token'
        self.initialized=initialize(self.root,self.ownerfile)
        self.registry=Registry(self.root)
        self.issued=self.registry.issue('worker',self.workerfile)
        self.owner=read_token(self.ownerfile);self.worker=read_token(self.workerfile)
    def wire(self,p,t,m,a):
        return _handle_request({'principal':p,'token':t,'method':m,'args':a},self.root,self.registry)
    def test_auth_binding_revoke_and_no_token_export(self):
        self.assertNotIn(self.owner,json.dumps(self.initialized))
        self.assertNotIn(self.worker,json.dumps(self.issued))
        self.assertNotIn(self.worker,(self.root/'auth.json').read_text())
        self.assertEqual(self.workerfile.stat().st_mode & 0o777,0o600)
        with self.assertRaises(TransportError):self.wire('owner',self.worker,'status',{})
        self.assertTrue(self.wire('owner',self.owner,'project/create',{'id':'P1','title':'Synthetic','description':'fixture'})['ok'])
        self.assertFalse(self.wire('worker',self.worker,'project/get',{'id':'P1'})['ok'])
        self.assertTrue(self.wire('owner',self.owner,'access/grant',{'scope':'P1','principal':'worker','permission':'read'})['ok'])
        self.assertTrue(self.wire('worker',self.worker,'project/get',{'id':'P1'})['ok'])
        self.registry.revoke('worker')
        with self.assertRaises(TransportError):self.wire('worker',self.worker,'project/get',{'id':'P1'})
        # Attempt to ingest an actual disposable synthetic service credential.
        for args in [{'id':'P2','title':'Synthetic','description':self.worker},
                     {'id':self.worker,'title':'Synthetic','description':'fixture'}]:
            try:
                value=self.wire('owner',self.owner,'project/create',args)
            except TransportError as exc:
                self.assertEqual(exc.code,'SECRET_REJECTED')
                self.assertNotIn(self.worker,exc.message)
            else:
                self.assertFalse(value['ok'])
                self.assertEqual(value['error']['code'],'SECRET_REJECTED')
                self.assertNotIn(self.worker,json.dumps(value))
        bundle=Path(self.tmp.name)/'bundle'
        create_backup(self.root,bundle)
        self.assertEqual(set(x.name for x in bundle.iterdir()),{'manifest.json','state.sqlite3'})
        self.assertNotIn(self.worker.encode(),(bundle/'state.sqlite3').read_bytes())
        target=Path(self.tmp.name)/'recovered'
        restore_backup(bundle,target)
        target_registry=Registry(target)
        with self.assertRaises(TransportError):target_registry.check()
        newfile=Path(self.tmp.name)/'new-owner.token';target_registry.issue('owner',newfile)
        with self.assertRaises(TransportError):
            _handle_request({'principal':'owner','token':self.owner,'method':'status','args':{}},target,target_registry)
        reply=_handle_request({'principal':'owner','token':read_token(newfile),'method':'status','args':{}},target,target_registry)
        self.assertTrue(reply['ok']);self.assertTrue(reply['result']['quarantined'])
    def test_strict_json(self):
        for raw in [b'{"a":1,"a":2}',b'{"x":NaN}',b'{"x":1e9999}',b'"\xff"']:
            with self.assertRaises(TransportError):json_decode(raw)

if __name__ == '__main__': unittest.main()
