"""Process crash evidence, not a cross-client AI test or power-loss test."""
from pathlib import Path
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from uam.store import Store


@unittest.skipUnless(os.name=='posix','SIGKILL process test requires POSIX')
class DurabilityTest(unittest.TestCase):
    def test_acknowledged_checkpoint_survives_kill_and_unreported_work_does_not(self):
        with tempfile.TemporaryDirectory(prefix='uam-crash-') as d:
            root=Path(d)/'state'; s=Store(root,create=True)
            s.call('owner','project/create',{'id':'p','title':'Synthetic','description':''})
            c=s.call('owner','task/create',{'id':'t','project':'p','title':'Synthetic task','goal':'Verify supplied prices','criteria':['exact price evidence'],'limits':['Do not invent prices'],'next_step':'Read fixture'})
            code='''from uam.store import Store\nimport sys,json,time\ns=Store(sys.argv[1])\nc=s.call('owner','task/get',{'id':'t'})\nc=s.call('owner','task/checkpoint',{'id':'t','expected_epoch':c['state_epoch'],'changes':{'status':'blocked','last_result':'Fixture inspected; price absent','next_step':'Wait for owner price','blockers':['missing price']}})\nprint(json.dumps({'ack_epoch':c['state_epoch']}),flush=True)\n# This marker is known only to the test orchestrator, not persisted in UAM.\nprint('unreported-local-computation',flush=True)\ntime.sleep(30)'''
            p=subprocess.Popen([sys.executable,'-c',code,str(root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                ack=json.loads(p.stdout.readline())
                self.assertEqual(p.stdout.readline().strip(),'unreported-local-computation')
                p.kill();self.assertEqual(p.wait(timeout=5),-signal.SIGKILL)
            finally:
                if p.poll() is None:p.kill();p.wait()
                p.stdout.close();p.stderr.close()
            # Genuinely new process, receives only root and task ID, not previous transcript.
            reader='''from uam.store import Store\nimport sys,json\nprint(json.dumps(Store(sys.argv[1]).call('owner','task/get',{'id':sys.argv[2]})))'''
            result=subprocess.run([sys.executable,'-c',reader,str(root),'t'],capture_output=True,check=True,text=True,timeout=10)
            card=json.loads(result.stdout)
            self.assertEqual(card['state_epoch'],ack['ack_epoch'])
            self.assertEqual(card['status'],'blocked');self.assertEqual(card['next_step'],'Wait for owner price')
            self.assertEqual(card['last_result'],'Fixture inspected; price absent')
            self.assertNotIn('unreported-local-computation',json.dumps(card))
