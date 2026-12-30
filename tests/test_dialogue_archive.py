import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from uam.dialogue_archive import ArchiveError, Scope, Vault, normalize_chatgpt
from uam import dialogue_archive


SCOPE = Scope('slavikai', 'chatgpt', 'fixture-account', 'dot')
OTHER = Scope('other', 'chatgpt', 'fixture-account', 'dot')

def msg(i, text, time='2026-12-29T22:30:00Z', role='user', parent=None):
    return dict(id=i, role=role, created_at=time, text=text, parent=parent)

def snap(messages, version='2026-12-30T00:00:00Z', conversation='fixture-conv'):
    return dict(schema_version=1, conversation_id=conversation,
                source_version=version, messages=messages, omitted=0)

class DialogueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / 'vault'
        self.root.mkdir(mode=0o700)
        self.v = Vault(self.root)

    def tearDown(self):
        self.v.close()
        self.tmp.cleanup()

    def test_repeat_and_reopen(self):
        s = snap([msg('m1','Решение')])
        a = self.v.import_snapshot(SCOPE,s)
        b = self.v.import_snapshot(SCOPE,s)
        self.assertEqual(a['new_revisions'],1)
        self.assertEqual(b['new_revisions'],0)
        self.assertTrue(b['duplicate'])
        self.v.close(); self.v = Vault(self.root)
        day = self.v.day(SCOPE,'2026-12-30')
        self.assertEqual(len(day['items']),1)
        self.assertEqual(day['coverage'],'unknown')

    def test_updated_and_old_imports_preserve_revisions(self):
        old = snap([msg('m1','старая версия')], '2026-12-29T23:00:00Z')
        new = snap([msg('m1','новая версия'),msg('m2','ответ',role='assistant')], '2026-12-30T01:00:00Z')
        self.v.import_snapshot(SCOPE,new)
        self.v.import_snapshot(SCOPE,old)
        records=self.v.day(SCOPE,'2026-12-30')['items']
        self.assertEqual(len(records),3)
        self.assertEqual({r['preview'] for r in records},{'старая версия','новая версия','ответ'})
        self.assertEqual({r['preview'] for r in records if r['latest_observed']},{'новая версия','ответ'})
        for r in records:
            self.assertEqual(r['authority'],'untrusted_transcript')

    def test_missing_is_unknown_not_deleted(self):
        self.v.import_snapshot(SCOPE,snap([msg('m1','first'),msg('m2','second')]))
        self.v.import_snapshot(SCOPE,snap([msg('m1','first')], '2026-12-30T01:00:00Z'))
        out=self.v.day(SCOPE,'2026-12-30')
        self.assertEqual(out['coverage'],'unknown')
        missing=next(r for r in out['items'] if r['message_id']=='m2')
        self.assertFalse(missing['latest_observed'])
        self.assertTrue(missing['missing_from_latest_snapshot'])

    def test_equal_source_versions_conflict(self):
        self.v.import_snapshot(SCOPE,snap([msg('m1','A')]))
        self.v.import_snapshot(SCOPE,snap([msg('m1','B')]))
        out=self.v.day(SCOPE,'2026-12-30')
        self.assertEqual(len(out['items']),2)
        self.assertTrue(all(r['latest_conflict'] for r in out['items']))
        self.assertFalse(any(r['latest_observed'] for r in out['items']))

    def test_scope_and_exact_read(self):
        self.v.import_snapshot(SCOPE,snap([msg('m1','Решение о STOP')]))
        self.v.import_snapshot(OTHER,snap([msg('m1','other data')]))
        records=self.v.search(SCOPE,'решени')['items']
        self.assertEqual(len(records),1)
        r=records[0]
        self.assertEqual(self.v.read(SCOPE,r['conversation_id'],r['message_id'],r['revision'])['text'],'Решение о STOP')
        with self.assertRaises(ArchiveError):
            self.v.read(OTHER,r['conversation_id'],r['message_id'],r['revision'])
        self.assertEqual(self.v.search(OTHER,'решени')['items'],[])

    def test_local_day_and_pagination_epoch(self):
        self.v.import_snapshot(SCOPE,snap([msg('m1','a','2026-12-29T21:59:59Z'),msg('m2','b'),msg('m3','c')]))
        self.assertEqual([x['message_id'] for x in self.v.day(SCOPE,'2026-12-29')['items']],['m1'])
        p=self.v.day(SCOPE,'2026-12-30',limit=1)
        self.assertTrue(p['next_offset'] is not None)
        self.v.import_snapshot(SCOPE,snap([msg('m4','d')],conversation='c2'))
        with self.assertRaises(ArchiveError):
            self.v.day(SCOPE,'2026-12-30',limit=1,offset=p['next_offset'],epoch=p['epoch'])

    def test_validation_is_atomic(self):
        with self.assertRaises(ArchiveError): self.v.import_snapshot(SCOPE,snap([msg('m1','valid'),msg('m2','hidden', role='system')]))
        self.assertEqual(self.v.day(SCOPE,'2026-12-30')['items'],[])
        with self.assertRaises(ArchiveError): self.v.import_snapshot(SCOPE,snap([msg('m1','one'),msg('m1','two')]))
        self.assertEqual(self.v.day(SCOPE,'2026-12-30')['items'],[])

    def test_unknown_source_version_never_claims_current(self):
        self.v.import_snapshot(SCOPE,snap([msg('m1','one')],None))
        r=self.v.day(SCOPE,'2026-12-30')['items'][0]
        self.assertFalse(r['latest_observed'])

    def test_private_root_required(self):
        public=Path(self.tmp.name)/'public'; public.mkdir(mode=0o755); public.chmod(0o755)
        with self.assertRaises(ArchiveError): Vault(public)

    def test_chatgpt_visible_branch_normalization(self):
        def node(mid,role,body,**extra):
            message=dict(id=mid,author={'role':role},content={'content_type':'text','parts':[body]},create_time=1798583400,recipient='all',**extra)
            return dict(id=mid,message=message,parent='root',children=[])
        data={'id':'fixture','update_time':1798583500,'mapping':{
            'root':{'id':'root','message':None,'parent':None,'children':['a','b','c','d']},
            'a':node('a','user','question'), 'b':node('b','assistant','answer',channel='final'),
            'c':node('c','assistant','NOT VISIBLE',channel='analysis'),
            'd':node('d','system','INTERNAL')}}
        out=normalize_chatgpt(data)
        self.assertEqual({m['id'] for m in out['messages']},{'a','b'})
        self.assertEqual(out['omitted'],2)
        self.v.import_snapshot(SCOPE,out)
        self.assertFalse(self.v.search(SCOPE,'NOT VISIBLE')['items'])
        self.assertFalse(self.v.search(SCOPE,'INTERNAL')['items'])

    def test_chatgpt_export_selection_is_exact(self):
        def graph(cid,body):
            return {'id':cid,'update_time':1798583500,'mapping':{'a':{'message':{'id':'a','author':{'role':'user'},'content':{'content_type':'text','parts':[body]},'create_time':1798583400,'recipient':'all'},'parent':None}}}
        data=[graph('selected','Synthetic project note'),graph('other','Unselected synthetic note')]
        selected=dialogue_archive.select_chatgpt_export(data,'selected')
        self.v.import_snapshot(SCOPE,selected)
        self.assertEqual(len(self.v.search(SCOPE,'project note')['items']),1)
        self.assertEqual(self.v.search(SCOPE,'Unselected')['items'],[])
        with self.assertRaises(ArchiveError): dialogue_archive.select_chatgpt_export(data,'missing')
        with self.assertRaises(ArchiveError): dialogue_archive.select_chatgpt_export(data+[data[0]],'selected')

    def test_inbox_idempotent_and_reports_bad_file(self):
        inbox=Path(self.tmp.name)/'inbox'; inbox.mkdir(mode=0o700)
        good=inbox/'good.json'; good.write_text(json.dumps(snap([msg('m1','x')])),encoding='utf8'); good.chmod(0o600)
        bad=inbox/'bad.json'; bad.write_text('broken',encoding='utf8'); bad.chmod(0o600)
        first=self.v.scan(SCOPE,inbox)
        self.assertEqual(first['new_revisions'],1); self.assertEqual(first['failed'],1)
        second=self.v.scan(SCOPE,inbox)
        self.assertEqual(second['new_revisions'],0); self.assertEqual(second['failed'],1)
        self.assertFalse(second['complete'])

    def test_project_day_across_agents_not_across_projects(self):
        other_agent=Scope('slavikai','muse','fixture-muse','muse2')
        self.v.import_snapshot(SCOPE,snap([msg('m1','DOT')]))
        self.v.import_snapshot(other_agent,snap([msg('m1','MUSE')]))
        self.v.import_snapshot(OTHER,snap([msg('m1','OTHER')]))
        out=self.v.day_project('slavikai','2026-12-30')
        self.assertEqual({r['preview'] for r in out['items']},{'DOT','MUSE'})
        self.assertEqual({r['scope'][3] for r in out['items']},{'dot','muse2'})

    def test_secret_like_message_is_not_persisted(self):
        synthetic='Authorization: Bearer '+'x'*35
        with self.assertRaises(ArchiveError):
            self.v.import_snapshot(SCOPE,snap([msg('m1',synthetic)]))
        self.assertFalse(self.v.search(SCOPE,'Authorization')['items'])
        self.assertNotIn(synthetic.encode(),(self.root/'dialogues.sqlite3').read_bytes())

    def test_codex_event_adapter_ignores_model_internal_events(self):
        events=[{'timestamp':'2026-12-30T00:00:00Z','type':'event_msg','payload':{'type':'user_message','message':'hello'}},
                {'timestamp':'2026-12-30T00:00:01Z','type':'response_item','payload':{'type':'reasoning','content':'private'}},
                {'timestamp':'2026-12-30T00:00:02Z','type':'event_msg','payload':{'type':'agent_message','message':'world','phase':'final_answer'}}]
        text='\n'.join(json.dumps(e) for e in events)+'\n'
        s=dialogue_archive.normalize_codex_events(text,'fixture')
        self.assertEqual([m['text'] for m in s['messages']],['hello','world'])
        self.assertEqual(s['omitted'],1)
        self.assertEqual(s['source_version'],None)
        self.assertEqual(self.v.import_snapshot(SCOPE,s)['new_revisions'],2)
        self.assertEqual(self.v.import_snapshot(SCOPE,s)['new_revisions'],0)

    def test_codex_0164_completed_items_capture_visible_not_prompt_injection(self):
        def event(typ,payload): return {'timestamp':'2026-12-30T08:18:00Z','type':typ,'payload':payload}
        def item(typ,id,content): return event('event_msg',{'type':'item_completed','turn_id':'turn1','item':{'type':typ,'id':id,'content':content}})
        rows=[event('session_meta',{'id':'fixture-0164','session_id':'fixture-0164'}),event('event_msg',{'type':'task_started','turn_id':'turn1'}),
              event('response_item',{'type':'message','role':'user','content':[{'type':'input_text','text':'Injected runtime context, not a user message'}]}),
              item('UserMessage','user1',[{'type':'text','text':'Synthetic user prompt','text_elements':[]}]),
              item('Reasoning','reason1',[{'type':'text','text':'Internal reasoning excluded'}]),
              event('response_item',{'type':'message','role':'assistant','content':[{'type':'output_text','text':'Synthetic reply'}]}),
              item('AgentMessage','reply1',[{'type':'Text','text':'Synthetic reply'}]),
              event('event_msg',{'type':'task_complete','turn_id':'turn1'})]
        text='\n'.join(json.dumps(row) for row in rows)+'\n'
        s=dialogue_archive.normalize_codex_events(text,'fixture-0164')
        self.assertEqual({(m['role'],m['text']) for m in s['messages']},{('user','Synthetic user prompt'),('assistant','Synthetic reply')})
        self.assertEqual(s['omitted'],6)
        self.assertEqual(self.v.import_snapshot(SCOPE,s)['new_revisions'],2)

    def test_codex_mixed_turn_duplicate_layers_not_same_text_across_turns(self):
        def line(payload):return json.dumps({'timestamp':'2026-12-30T08:18:00Z','type':'event_msg','payload':payload})
        rows=[line({'type':'task_started','turn_id':'t1'}),line({'type':'user_message','message':'same'}),
              line({'type':'item_completed','turn_id':'t1','item':{'type':'UserMessage','id':'u1','content':[{'type':'text','text':'same'}]}}),
              line({'type':'task_complete','turn_id':'t1'}),line({'type':'task_started','turn_id':'t2'}),
              line({'type':'user_message','message':'same'}),line({'type':'task_complete','turn_id':'t2'})]
        s=dialogue_archive.normalize_codex_events('\n'.join(rows)+'\n','mixed')
        self.assertEqual(len(s['messages']),2)
        self.assertEqual({m['text'] for m in s['messages']},{'same'})
        self.assertEqual(len({m['id'] for m in s['messages']}),2)

    def test_automatic_codex_inbox_scan_append(self):
        inbox=Path(self.tmp.name)/'codex-inbox'; inbox.mkdir(mode=0o700)
        transcript=inbox/'fixture-session.jsonl'
        def line(role,content):
            return json.dumps({'timestamp':'2026-12-30T00:00:00Z','type':'event_msg','payload':{'type':role,'message':content}})+'\n'
        transcript.write_text(line('user_message','Question')); transcript.chmod(0o600)
        self.assertEqual(self.v.scan(SCOPE,inbox,codex_events=True)['new_revisions'],1)
        with transcript.open('a') as f: f.write(line('agent_message','Answer'))
        self.assertEqual(self.v.scan(SCOPE,inbox,codex_events=True)['new_revisions'],1)
        self.assertEqual(self.v.scan(SCOPE,inbox,codex_events=True)['new_revisions'],0)
        self.assertEqual(len(self.v.day(SCOPE,'2026-12-30')['items']),2)

    def test_agy_visible_turn_prompt_final_only_and_repeated_import(self):
        rows=[{'event':'init','conversation_id':'agy-fixture','init':{'cwd':'fixture-only'}},
              {'event':'step_update','step_update':{'conversation_id':'agy-fixture','step_index':1,'step_type':'internal','text_delta':'hidden content is not a user-visible reply'}},
              {'event':'result','result':{'conversation_id':'agy-fixture','status':'SUCCESS','response':'Fixture final text','num_turns':1}}]
        stream='\n'.join(json.dumps(r) for r in rows)+'\n'
        s=dialogue_archive.normalize_agy_stream(stream,'Fixture user text','turn1','2026-12-30T00:00:00Z','2026-12-30T00:00:01Z')
        self.assertEqual({(m['role'],m['text']) for m in s['messages']},{('user','Fixture user text'),('assistant','Fixture final text')})
        self.assertEqual(s['conversation_id'],'agy-fixture'); self.assertEqual(s['source_version'],None)
        self.assertEqual(self.v.import_snapshot(SCOPE,s)['new_revisions'],2)
        self.assertEqual(self.v.import_snapshot(SCOPE,s)['new_revisions'],0)
        self.assertFalse(self.v.search(SCOPE,'hidden content')['items'])
        s2=dialogue_archive.normalize_agy_stream(stream,'Fixture second user text','turn2','2026-12-30T00:00:02Z','2026-12-30T00:00:03Z')
        self.assertEqual(self.v.import_snapshot(SCOPE,s2)['new_revisions'],2)
        self.assertEqual(len(self.v.day(SCOPE,'2026-12-30')['items']),4)

    def test_agy_incomplete_or_cross_conversation_stream_rejected(self):
        init={'event':'init','conversation_id':'agy-fixture'}
        wrong={'event':'result','result':{'conversation_id':'other','status':'SUCCESS','response':'wrong'}}
        for rows in ([init],[init,wrong]):
            with self.assertRaises(ArchiveError): dialogue_archive.normalize_agy_stream('\n'.join(json.dumps(r) for r in rows),'hello','turn1','2026-12-30T00:00:00Z','2026-12-30T00:00:01Z')

    def test_codex_scan_identity_is_session_not_filename(self):
        inbox=Path(self.tmp.name)/'codex-id'; inbox.mkdir(mode=0o700)
        rows=[{'timestamp':'2026-12-30T00:00:00Z','type':'session_meta','payload':{'id':'stable-session','session_id':'stable-session'}},
              {'timestamp':'2026-12-30T00:00:01Z','type':'event_msg','payload':{'type':'user_message','message':'message'}}]
        f=inbox/'original.jsonl'; f.write_text('\n'.join(json.dumps(r) for r in rows)+'\n'); f.chmod(0o600)
        self.assertEqual(self.v.scan(SCOPE,inbox,codex_events=True)['new_revisions'],1)
        f.rename(inbox/'rotated.jsonl')
        self.assertEqual(self.v.scan(SCOPE,inbox,codex_events=True)['new_revisions'],0)
        self.assertEqual(self.v.day(SCOPE,'2026-12-30')['items'][0]['conversation_id'],'stable-session')
        with self.assertRaises(ArchiveError): dialogue_archive.normalize_codex_events('\n'.join(json.dumps(r) for r in rows),'wrong-selected-id')

    def test_inbox_rejects_symlink_without_import(self):
        inbox=Path(self.tmp.name)/'safe-inbox'; inbox.mkdir(mode=0o700)
        outside=Path(self.tmp.name)/'outside.json'; outside.write_text(json.dumps(snap([msg('m1','outside')])))
        outside.chmod(0o600); (inbox/'symlink.json').symlink_to(outside)
        result=self.v.scan(SCOPE,inbox)
        self.assertEqual(result['failed'],1)
        self.assertEqual(self.v.day(SCOPE,'2026-12-30')['items'],[])

    def test_scan_status_survives_restart(self):
        inbox=Path(self.tmp.name)/'broken-inbox'; inbox.mkdir(mode=0o700)
        f=inbox/'bad.json'; f.write_text('broken'); f.chmod(0o600)
        self.v.scan(SCOPE,inbox)
        self.v.close(); self.v=Vault(self.root)
        status=self.v.status(SCOPE)
        self.assertEqual(status['last_scan']['failed'],1)
        self.assertEqual(status['coverage'],'unknown')
        f.unlink()
        self.v.scan(SCOPE,inbox)
        self.assertEqual(self.v.status(SCOPE)['last_scan']['files'],0)
        self.assertEqual(self.v.status(SCOPE)['coverage'],'unknown')

    def test_missing_inbox_records_explicit_failure(self):
        missing=Path(self.tmp.name)/'offline-source'
        result=self.v.scan(SCOPE,missing)
        self.assertEqual(result['failed'],1)
        self.assertFalse(result['inbox_scan_complete'])
        self.assertEqual(self.v.status(SCOPE)['last_scan']['errors'],{'MISSING_PRIVATE_DIRECTORY':1})

    def test_credential_like_identifier_is_blocked(self):
        synthetic='ghp_'+'a'*35
        with self.assertRaises(ArchiveError):
            self.v.import_snapshot(SCOPE,snap([msg(synthetic,'ordinary')]))
        self.assertFalse(self.v.search(SCOPE,'ordinary')['items'])

    def test_project_search_scope(self):
        s=Scope('slavikai','muse','fixture-muse','muse1')
        self.v.import_snapshot(SCOPE,snap([msg('a','РЕШЕНИЕ')]))
        self.v.import_snapshot(s,snap([msg('a','Решение')]))
        self.v.import_snapshot(OTHER,snap([msg('a','решение')]))
        found=self.v.search_project('slavikai','решение')['items']
        self.assertEqual(len(found),2)
        self.assertEqual({r['scope'][3] for r in found},{'dot','muse1'})

    def test_cli_import_then_query(self):
        base=[sys.executable,'-m','uam.dialogue_archive','--root',str(self.root),'--project','slavikai','--provider','chatgpt','--account','fixture-account','--agent','dot']
        imported=subprocess.run(base+['import'],input=json.dumps(snap([msg('m1','cli fixture')])),text=True,capture_output=True,check=True)
        self.assertEqual(json.loads(imported.stdout)['result']['new_revisions'],1)
        fetched=subprocess.run(base+['day','2026-12-30'],text=True,capture_output=True,check=True)
        self.assertEqual(json.loads(fetched.stdout)['result']['items'][0]['preview'],'cli fixture')

if __name__=='__main__': unittest.main()
