"""Synthetic tests of actual Journal CLI, handler and integration adapters.

No network/LLM/real workspace. Socket smoke attempts the real AF_UNIX server;
if this host forbids socket creation, explicitly skip only that smoke.
"""
from __future__ import annotations

import io
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from journal import mcp,rpc
from journal.store import Journal, StoreError
from uam.server import Registry, TransportError,read_token

ROOT=Path(__file__).resolve().parents[1]


class JournalCliTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="uam-jcli-");self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name);os.chmod(self.base,0o700)
        self.ws=self.base/'workspace';self.ws.mkdir(mode=0o700)
        self.creds=self.base/'credentials';self.creds.mkdir(mode=0o700)
        self.root=self.base/'journal';self.owner=self.creds/'owner.token'
        self.env=os.environ.copy()
        for k in list(self.env):
            if k.startswith('UAM_JOURNAL_'): self.env.pop(k)
        self.env['PYTHONPATH']=str(ROOT)
        got=self.cli('init','--root',self.root,'--workspace',self.ws,'--project-id','p','--workspace-id','w','--device-id','d','--owner-token-file',self.owner)
        self.assertTrue(got[1]['ok']);self.assertEqual(got[0],0)
        self.journal=Journal(self.root)

    def cli(self,*args,body=None,timeout=10):
        p=subprocess.run([sys.executable,'-m','uam','journal',*map(str,args)], cwd=ROOT,env=self.env,
                         input=None if body is None else json.dumps(body).encode(),capture_output=True,timeout=timeout)
        self.assertEqual(p.stderr,b'')
        try: return p.returncode,json.loads(p.stdout)
        except Exception as exc: self.fail(f'CLI did not return JSON: {type(exc).__name__}')

    def result(self,*args,body=None):
        exit,env=self.cli(*args,body=body);self.assertEqual(exit,0,env);self.assertTrue(env['ok'],env);return env['result']

    def issue(self,principal='agent-a'):
        f=self.creds/(principal+'.token')
        self.result('token-issue','--root',self.root,'--principal',principal,'--token-file',f)
        return f

    def grant(self,p,perm):self.result('grant','--root',self.root,'--principal',p,'--permission',perm)

    def request(self,p,f,method,args):
        try:return rpc._handle_request({'principal':p,'token':read_token(f),'method':method,'args':args},self.root,Registry(self.root))
        except TransportError as e:return {'ok':False,'error':{'code':e.code,'message':e.message}}

    def policy(self,commands):
        f=self.creds/'policy.json';f.write_text(json.dumps({'version':1,'commands':commands}));os.chmod(f,0o600);return f

    def managed(self,op,argv,policy,*opts):
        return self.cli('run','--root',self.root,'--operation-id',op,'--kind','tests','--policy-file',policy,'--synthetic-same-uid',*opts,'--',*argv)

    def test_owner_intake_and_cli_filters_pagination(self):
        card={'task_id':'T1','title':'Synthetic task','goal':'Check fixture','criteria':['read metadata'],'limits':['no network'],'status':'active'}
        self.result('task-set','--root',self.root,'--stdin',body=card)
        recovery=self.result('recover','--root',self.root,'--file-limit','1','--limit','2','--max-bytes','32000')
        self.assertEqual(recovery['active_task']['task_id'],'T1')
        self.assertEqual(recovery['task_selection'],'unique')
        self.assertTrue(recovery['requires_live_workspace_verification'])
        first=self.result('tail','--root',self.root,'--after','0','--limit','1')
        second=self.result('tail','--root',self.root,'--after',str(first['next_after']),'--limit','1')
        self.assertGreater(second['events'][0]['sequence'],first['events'][0]['sequence'])
        self.assertEqual(self.result('task','T1','--root',self.root)['intake']['task_id'],'T1')
        self.assertTrue(self.result('verify','--root',self.root)['ok'])
        search=self.result('search','--root',self.root,'--query','registered','--limit','20')
        self.assertTrue(search['events'])
        self.assertTrue(self.result('export','--root',self.root,'--limit','2')['export_scope'])

    def test_distinct_project_registry_and_owner_statement(self):
        token=self.issue('reader');self.grant('reader','read')
        ws=self.base/'workspace2';ws.mkdir(mode=0o700)
        root=self.base/'journal2';owner=self.creds/'owner2.token'
        self.result('init','--root',root,'--workspace',ws,'--project-id','p2','--workspace-id','w2','--device-id','d','--owner-token-file',owner)
        second=self.creds/'reader2.token';self.result('token-issue','--root',root,'--principal','reader','--token-file',second)
        self.result('grant','--root',root,'--principal','reader','--permission','read')
        with self.assertRaises(TransportError):
            rpc._handle_request({'principal':'reader','token':read_token(token),'method':'status','args':{}},root,Registry(root))
        self.result('owner-record','--root',self.root,'--stdin',body={'event_id':'owner-statement','event_type':'OWNER_CONFIRMATION','summary':'Synthetic owner approved a project statement only','details':{'approved':True}})
        event=self.request('reader',token,'tail',{})['result']['events'][-1]
        self.assertEqual(event['source'],'owner');self.assertEqual(event['attribution'],'owner_confirmed')
        self.assertIsNone(event['operation_id'])
        self.assertFalse(self.request('reader',token,'owner-record',{})['ok'])

    def test_staged_read_client_without_private_store(self):
        # Source runtime as held by an agent: no writer/evaluator/observer code,
        # only transport, CLI, adapter. A missing socket must be typed, not an
        # eager private-store import failure.
        import shutil
        stage=self.base/'runtime';stage.mkdir()
        for package,names in {'uam':('__init__.py','__main__.py','cli.py','server.py'),
                              'journal':('__init__.py','__main__.py','cli.py','rpc.py','mcp.py')}.items():
            q=stage/package;q.mkdir()
            for name in names:shutil.copyfile(ROOT/package/name,q/name)
        token=self.issue('reader');env=self.env.copy();env['PYTHONPATH']=str(stage)
        p=subprocess.run([sys.executable,'-m','uam','journal','recover','--socket',str(self.base/'none.sock'),'--principal','reader','--token-file',str(token)],cwd=stage,env=env,capture_output=True,timeout=10)
        self.assertNotEqual(p.returncode,0);self.assertEqual(p.stderr,b'')
        self.assertEqual(json.loads(p.stdout)['error']['code'],'UNAVAILABLE')

    def test_scoped_handler_read_write_revoke_and_no_rpc_execution(self):
        read=self.issue('reader');write=self.issue('writer')
        self.grant('reader','read');self.grant('writer','write')
        self.assertTrue(self.request('reader',read,'journal/status',{})['ok'])
        self.assertFalse(self.request('writer',write,'journal/status',{})['ok'])
        event={'event_id':'e1','event_type':'CLIENT_TEST_RESULT','status':'completed','source':'filesystem','attribution':'observed','agent_id':'someone-else','summary':'Synthetic client claim'}
        self.assertFalse(self.request('reader',read,'append',{'events':[event]})['ok'])
        self.assertTrue(self.request('writer',write,'append',{'events':[event]})['ok'])
        seen=self.request('reader',read,'tail',{})['result']['events'][-1]
        self.assertEqual(seen['source'],'client');self.assertEqual(seen['agent_id'],'writer')
        self.assertIn(seen['attribution'],('asserted','agent_asserted'))
        for route in ('run','grant','task-set','retention'):
            self.assertFalse(self.request('owner',self.owner,route,{})['ok'])
        self.assertFalse(self.request('writer',write,'append',{'events':[{**event,'event_id':'bad','event_type':'FILE_MODIFIED'}]})['ok'])
        self.result('revoke','--root',self.root,'--principal','reader','--permission','read')
        self.assertFalse(self.request('reader',read,'status',{})['ok'])
        self.result('token-revoke','--root',self.root,'--principal','writer')
        self.assertFalse(self.request('writer',write,'append',{'events':[event]})['ok'])

    def test_credential_outside_observed_workspace(self):
        f=self.ws/'outside-policy.token'
        self.assertNotEqual(self.cli('token-issue','--root',self.root,'--principal','x','--token-file',f)[0],0)
        self.assertFalse(f.exists())

    def test_mcp_scope_metadata_and_native_hook_redaction(self):
        token=self.issue('worker');self.grant('worker','read');self.grant('worker','write')
        bridge=mcp.Bridge(lambda method,args:self.request('worker',token,method,args))
        init=bridge.request({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}})
        self.assertIn('result',init)
        bridge.request({'jsonrpc':'2.0','method':'notifications/initialized'})
        tools=bridge.request({'jsonrpc':'2.0','id':2,'method':'tools/list'})['result']['tools']
        names={x['name'] for x in tools}; self.assertIn('journal_recover',names);self.assertNotIn('journal_run',names)
        recover=next(t for t in tools if t['name']=='journal_recover')
        self.assertIn('file_after',recover['inputSchema']['properties'])
        self.assertFalse(bridge.request({'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'journal_tail','arguments':{'after':0,'limit':1}}})['result']['isError'])
        raw={'hook_event_name':'PostToolUse','tool_name':'SyntheticTool','session_id':'s','turn_id':'t','tool_use_id':'u','tool_input':{'password':'FAKE_NEVER_PERSIST_897'},'tool_response':{'stdout':'FAKE_NEVER_PERSIST_898'}}
        safe=mcp.native_observation(raw,task_id='task1');self.assertEqual(safe,mcp.native_observation(raw,task_id='task1'))
        self.assertNotIn('FAKE_NEVER',json.dumps(safe));self.assertNotIn('SyntheticTool',json.dumps(safe))
        self.assertTrue(self.request('worker',token,'append',safe)['ok'])
        records=self.result('tail','--root',self.root,'--limit','20')['events'];self.assertNotIn('FAKE_NEVER',json.dumps(records))
        last=records[-1];self.assertEqual(last['source'],'client');self.assertEqual(last['status'],'informational')
        self.assertEqual(last['event_type'],'CLIENT_TOOL_FINISHED')

    def test_observer_foreground_status_and_recover_cli(self):
        (self.ws/'sample.txt').write_text('Synthetic content')
        self.result('start','--root',self.root,'--interval','0.05','--max-scans','1')
        status=self.result('status','--root',self.root)
        self.assertIn('observer_runtime',status)
        recover=self.result('recover','--root',self.root)
        self.assertIn('sample.txt',recover['files'])
        self.assertTrue(recover['requires_live_workspace_verification'])

    def test_follow_and_stop_live_only(self):
        (self.ws/'one.txt').write_text('one')
        command=[sys.executable,'-m','uam','journal','start','--root',str(self.root),'--interval','0.05']
        p=subprocess.Popen(command,cwd=ROOT,env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+5
            while time.monotonic()<deadline and self.journal.state()['session_open'] is None and p.poll() is None:time.sleep(.03)
            self.assertIsNone(p.poll())
            self.assertIsNotNone(self.journal.state()['session_open'])
            follow=subprocess.run([sys.executable,'-m','uam','journal','follow','--root',str(self.root),'--after','0','--max-polls','2','--limit','1','--interval','0.05'],cwd=ROOT,env=self.env,capture_output=True,timeout=5)
            self.assertEqual(follow.returncode,0,follow.stdout)
            pages=[json.loads(line) for line in follow.stdout.splitlines()]
            self.assertEqual(len(pages),2);self.assertGreater(pages[-1]['result']['next_after'],pages[0]['result']['next_after'])
            self.result('stop','--root',self.root)
            out,err=p.communicate(timeout=6);self.assertEqual(p.returncode,0,(out,err))
            self.assertIsNone(self.journal.state()['session_open'])
        finally:
            if p.poll() is None:p.terminate();p.communicate(timeout=5)

    def test_managed_exact_policy_exit_code_no_raw_and_no_replay(self):
        exe=str(Path(sys.executable).absolute())
        command=[exe,'-c','import sys; print("FAKE_OUTPUT_SECRET_580"); sys.stderr.write("FAKE_ERR_581"); sys.exit(7)']
        policy=self.policy([command])
        code,envelope=self.managed('op1',command,policy)
        self.assertEqual(code,7);self.assertTrue(envelope['ok']);self.assertEqual(envelope['result']['exit_code'],7)
        self.assertEqual(envelope['result']['status'],'failed');self.assertGreater(envelope['result']['stdout_bytes'],0)
        all_values=json.dumps(self.result('export','--root',self.root,'--limit','50'))
        for forbidden in ('FAKE_OUTPUT_SECRET_580','FAKE_ERR_581','import sys'):
            self.assertNotIn(forbidden,all_values)
            self.assertNotIn(forbidden,json.dumps(envelope))
        self.assertIn('EXECUTION_INTENT',all_values);self.assertIn('EXECUTION_FINISHED',all_values)
        self.assertEqual(self.managed('op1',command,policy)[1]['error']['code'],'OPERATION_ALREADY_RECORDED')
        self.assertEqual(self.managed('op2',[exe,'-c','print(1)'],policy)[1]['error']['code'],'COMMAND_NOT_ALLOWED')
        recover=self.result('recover','--root',self.root)
        self.assertNotIn('op1',{o['operation_id'] for o in recover['unknown_operations']})

    def test_unknown_intent_refused_even_after_process_loss(self):
        # Reproduce a committed intent without a receipt; wrapper must not
        # assume a process was never launched or re-execute it.
        event={'event_id':'loss','event_type':'EXECUTION_INTENT','status':'unknown','summary':'Synthetic interrupted execution','source':'execution','attribution':'observed','operation_id':'lost'}
        self.assertTrue(self.journal.begin_execution(event)['newly_recorded'])
        command=['/usr/bin/true'];policy=self.policy([command])
        self.assertEqual(self.managed('lost',command,policy)[1]['error']['code'],'OPERATION_ALREADY_RECORDED')
        recover=self.result('recover','--root',self.root)
        self.assertIn('lost',{o['operation_id'] for o in recover['unknown_operations']})

    def test_real_wrapper_killed_without_receipt_never_replays(self):
        exe=str(Path(sys.executable).absolute())
        # Synthetic child only. It records one marker, sleeps briefly, then
        # exits; forcibly killing its journal wrapper loses the receipt.
        command=[exe,'-c','from pathlib import Path; import time; p=Path("counter.txt"); p.write_text(p.read_text()+"x" if p.exists() else "x"); time.sleep(0.7); Path("done.txt").write_text("done")']
        policy=self.policy([command])
        argv=[sys.executable,'-m','uam','journal','run','--root',str(self.root),'--operation-id','crash-op','--kind','check','--policy-file',str(policy),'--synthetic-same-uid','--',*command]
        p=subprocess.Popen(argv,cwd=ROOT,env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+5
            while time.monotonic()<deadline and not (self.ws/'counter.txt').exists() and p.poll() is None:time.sleep(.02)
            self.assertTrue((self.ws/'counter.txt').exists());self.assertIsNone(p.poll())
            p.kill();self.assertEqual(p.wait(timeout=3),-signal.SIGKILL)
            # The synthetic child is short-lived and deliberately completes
            # independently; do not terminate any unrelated process.
            deadline=time.monotonic()+5
            while time.monotonic()<deadline and not (self.ws/'done.txt').exists():time.sleep(.03)
            self.assertTrue((self.ws/'done.txt').exists())
            self.assertEqual(self.managed('crash-op',command,policy)[1]['error']['code'],'OPERATION_ALREADY_RECORDED')
            self.assertEqual((self.ws/'counter.txt').read_text(),'x')
            rec=self.result('recover','--root',self.root)
            self.assertIn('crash-op',{o['operation_id'] for o in rec['unknown_operations']})
        finally:
            if p.poll() is None:p.terminate();p.wait(timeout=5)
            p.stdout.close();p.stderr.close()

    def test_managed_output_limit_and_timeout(self):
        exe=str(Path(sys.executable).absolute())
        flood=[exe,'-c','import sys; sys.stdout.write("X" * 1000000)']
        delay=[exe,'-c','import time; time.sleep(2)']
        policy=self.policy([flood,delay])
        code,envelope=self.managed('flood',flood,policy,'--max-output-bytes','1024')
        self.assertNotEqual(code,0);self.assertEqual(envelope['result']['status'],'failed')
        self.assertTrue(envelope['result']['output_limit_reached']);self.assertFalse(envelope['result']['output_complete'])
        self.assertLess(envelope['result']['stdout_bytes'],1000000)
        code,envelope=self.managed('delay',delay,policy,'--timeout','0.1')
        self.assertNotEqual(code,0);self.assertTrue(envelope['result']['timed_out'])
        self.assertTrue(envelope['result']['process_exit_observed'])

    def test_live_socket_or_explicit_environment_skip(self):
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM):pass
        except OSError as e:
            if os.environ.get('UAM_REQUIRE_JOURNAL_SOCKET')=='1':raise
            self.skipTest(f'AF_UNIX socket creation unavailable in environment (errno={e.errno})')
        token=self.issue('socketreader');self.grant('socketreader','read')
        sdir=self.base/'socket';sdir.mkdir(mode=0o700);path=sdir/'journal.sock'
        p=subprocess.Popen([sys.executable,'-m','uam','journal','serve','--root',str(self.root),'--socket',str(path)],cwd=ROOT,env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+5
            while not path.exists() and p.poll() is None and time.monotonic()<deadline:time.sleep(.03)
            self.assertIsNone(p.poll());self.assertTrue(path.exists())
            self.assertTrue(self.result('status','--socket',path,'--principal','socketreader','--token-file',token)['local_only'])
        finally:
            if p.poll() is None:p.terminate()
            p.communicate(timeout=5)

if __name__=='__main__':unittest.main()
