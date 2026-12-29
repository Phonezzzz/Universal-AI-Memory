"""E/H: long durable local history, current owner requirements independent of search and compaction."""
import tempfile,unittest
from pathlib import Path
from journal.store import Journal

class LongHistory(unittest.TestCase):
    def test_long_history_current_requirements_and_no_compactor(self):
        with tempfile.TemporaryDirectory(prefix='uam-long-history-') as d:
            base=Path(d); w=base/'work';w.mkdir();j=Journal(base/'journal',create=True,config={'project_id':'p','workspace_id':'w','device_id':'d','workspace_root':str(w)})
            def assign(goal,step,status='active'):
                return j.call('owner','task-set',{'task_id':'T','title':'RU/EN task / проверка','goal':goal,'criteria':['No fabricated evidence'],'limits':['Do not use cancelled draft'],'next_step':step,'status':status})
            assign('Old initial plan','Calculate preliminary prices')
            for i in range(0,20000,1000):
                j.append([{'event_id':f'long-{k}','event_type':'TOOL_OBSERVED','source':'test','attribution':'observed','status':'informational','summary':f'История / history checkpoint {k}','task_id':'T'} for k in range(i,i+1000)])
                if i==4000:assign('Old revised plan','Use provisional data')
                if i==9000:assign('Changed owner requirement','Check signed data')
                if i==14000:assign('Current objective: signed owner list only','Wait for approved price list','blocked')
            r=j.call('owner','recover',{'limit':3})
            self.assertEqual(r['active_task']['goal'],'Current objective: signed owner list only')
            self.assertEqual(r['active_task']['next_step'],'Wait for approved price list')
            self.assertEqual(r['active_task']['status'],'blocked');self.assertEqual(r['active_task']['revision'],4)
            self.assertGreaterEqual(r['latest_seq'],20004)
            # This recovery succeeded before any compression call or LLM.
            q=j.call('owner','compact',{'limit':3})
            self.assertEqual(q['L3']['active_task']['goal'],r['active_task']['goal'])
            self.assertFalse(q['originals_deleted']);self.assertTrue(q['deterministic'])
            first=j.call('owner','tail',{'after':0,'limit':5})
            self.assertTrue(any(x['event_type']=='TASK_REGISTERED' for x in first['events']))
