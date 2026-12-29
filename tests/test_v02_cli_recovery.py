"""Independent root-level CLI/process acceptance A/B/C/D/H (synthetic only).
Uses real foreground observer, ordinary file writers and a new process after
SIGKILL. This is not two real AI applications or a power-loss test.
"""
from pathlib import Path
import hashlib,json,os,signal,subprocess,sys,tempfile,time,unittest


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux observer test')
class JournalCLIRecovery(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='uam-real-observer-');self.addCleanup(self.temp.cleanup)
        self.d=Path(self.temp.name);self.workspace=self.d/'workspace';self.workspace.mkdir();self.root=self.d/'journal';self.processes=[]
        self.addCleanup(self.stop_all)
        self.cli('init','--root',self.root,'--workspace',self.workspace,'--project-id','p','--workspace-id','w','--device-id','d','--owner-token-file',self.d/'owner.token')
        self.cli('task-set','--root',self.root,'--stdin',data={'task_id':'T','title':'Synthetic price check','goal':'Verify supplied prices','criteria':['exact price evidence'],'limits':['Do not invent prices'],'next_step':'Inspect fixture; wait if owner price missing','status':'active'})
    def command(self,*args):return [sys.executable,'-m','uam','journal',*map(str,args)]
    def cli(self,*args,data=None):
        p=subprocess.run(self.command(*args),input=json.dumps(data,ensure_ascii=False) if data is not None else None,text=True,capture_output=True,timeout=10)
        self.assertEqual(p.returncode,0,(p.stdout,p.stderr));response=json.loads(p.stdout);self.assertTrue(response['ok'],response);return response['result']
    def spawn_observer(self):
        p=subprocess.Popen(self.command('start','--root',self.root,'--interval','0.1'),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
        self.processes.append(p);return p
    def stop_all(self):
        for p in self.processes:
            if p.poll() is None:p.kill();p.wait(timeout=5)
            if p.stderr:p.stderr.close()
            if p.stdout:p.stdout.close()
    def recover(self):return self.cli('recover','--root',self.root,'--args','{"limit":100,"file_limit":100}')
    def await_state(self,p,predicate):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            if p.poll() is not None:self.fail('observer unexpectedly exited: '+(p.stderr.read() if p.stderr else ''))
            c=self.recover()
            if predicate(c):return c
            time.sleep(.05)
        self.fail('observable state did not converge')
    def write(self,path,contents):
        subprocess.run([sys.executable,'-c','from pathlib import Path;import sys;Path(sys.argv[1]).write_text(sys.argv[2])',str(self.workspace/path),contents],check=True,timeout=5)
    def test_independent_observer_crash_reconcile_without_handoff(self):
        p=self.spawn_observer()
        self.await_state(p,lambda c:c.get('baseline_available') is True)
        # Ordinary process writes a file and sleeps, never calls UAM. Kill it
        # before any final report; the independent observer must see bytes.
        producer=subprocess.Popen([sys.executable,'-c','from pathlib import Path;import sys,time;Path(sys.argv[1]).write_text("no signed price\\n");print("written",flush=True);time.sleep(30)',str(self.workspace/'fixture.txt')],stdout=subprocess.PIPE,text=True)
        self.processes.append(producer);self.assertEqual(producer.stdout.readline().strip(),'written');producer.kill();producer.wait(timeout=5)
        first=self.await_state(p,lambda c:'fixture.txt' in c['files'])
        self.assertEqual(first['files']['fixture.txt']['sha256'],hashlib.sha256(b'no signed price\n').hexdigest())
        self.assertEqual(first['active_task']['task_id'],'T')
        # Observer killed, then a different ordinary process changes file.
        # Neither producer knows about UAM; no event could be committed by old observer.
        p.kill();self.assertEqual(p.wait(timeout=5),-signal.SIGKILL)
        self.write('fixture.txt','still missing owner price\n');self.write('new.txt','ordinary process progress\n')
        # Another process reads current materialized state only after observer restart.
        q=self.spawn_observer();expected=hashlib.sha256(b'still missing owner price\n').hexdigest()
        final=self.await_state(q,lambda c:c['files'].get('fixture.txt',{}).get('sha256')==expected and 'new.txt' in c['files'])
        self.assertEqual(final['active_task']['next_step'],'Inspect fixture; wait if owner price missing')
        events=final['events'];self.assertTrue(any(x['event_type']=='OBSERVATION_GAP' for x in events))
        self.assertTrue(any(x['event_type']=='FILE_MODIFIED' and x['attribution']=='reconciled' and x['details'].get('path')=='fixture.txt' for x in events),events)
        self.assertTrue(all(x.get('agent_id') is None for x in events if x['event_type'].startswith('FILE_')))
        self.assertTrue(final['requires_live_workspace_verification'])
        # No compact/LLM step required for recovery. A controlled stop is explicit.
        self.cli('stop','--root',self.root);q.wait(timeout=10);self.assertEqual(q.returncode,0)
        self.assertTrue(self.cli('verify','--root',self.root)['ok'])
