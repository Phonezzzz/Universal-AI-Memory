"""Synthetic Local Project Journal benchmark; no agent, model, network or real project.
Run from package root: python -m evidence.journal_benchmark [--max-events N].
Results measure this machine and API path. Batch timings not physical SSD proof.
"""
from __future__ import annotations
import argparse,hashlib,json,os,platform,resource,shutil,sqlite3,statistics,tempfile,time
from pathlib import Path
from journal.store import Journal,MAX_BATCH


def size(x):return len(json.dumps(x,ensure_ascii=False,separators=(',',':'),sort_keys=True).encode())
def timed(fn):
    start=time.perf_counter();cpu=time.process_time();result=fn();return result,(time.perf_counter()-start)*1000,(time.process_time()-cpu)*1000

def event(i):
    return {'event_id':f'bench-{i}', 'event_type':'TOOL_OBSERVED','source':'observer','attribution':'observed','status':'informational', 'summary':f'Синтетическое наблюдение / synthetic build check {i%100}', 'task_id':'T-BENCH','details':{'count':i%100,'category':'build'}}

def dbbytes(root):return sum(p.stat().st_size for p in root.rglob('*') if p.is_file())
def safe_call(j,method,args):return j.call('owner',method,args)

def run(maximum:int):
    reports=[];skip_reason=None
    with tempfile.TemporaryDirectory(prefix='uam-journal-bench-') as tmp:
        d=Path(tmp);workspace=d/'workspace';workspace.mkdir();root=d/'journal'
        j=Journal(root,create=True,config={'project_id':'benchmark','workspace_id':'w1','device_id':'d1','workspace_root':str(workspace),'project_name':'Synthetic benchmark'})
        safe_call(j,'task-set',{'task_id':'T-BENCH','title':'Synthetic mixed RU/EN benchmark','goal':'Verify staged project evidence','criteria':['exact hashes'],'limits':['no inferred outcomes'],'status':'active'})
        # Filesystem payload remains on workspace; journal does not copy content.
        fixture=workspace/'artifact.bin';fixture.write_bytes(b'a'*1024*1024)
        n=0; cumulative_wall=0.;cumulative_cpu=0.
        for target in [1000,10000,100000,1000000]:
            if target>maximum:skip_reason='operator benchmark limit';break
            free=shutil.disk_usage(d).free
            # Bound resource usage: preserve at least 256 MiB free, avoid a
            # projected >80% of currently free space. Existing DB gives slope.
            if n:
                projected=(dbbytes(root)/n)*(target-n)*1.3
                if projected>min(free*.8,free-256*1024*1024):
                    skip_reason=f'predicted additional {int(projected)} bytes exceeds safe free-space budget {free}';break
            wall0=time.perf_counter();cpu0=time.process_time();batches=[];startn=n
            while n<target:
                count=min(MAX_BATCH,target-n)
                t=time.perf_counter();j.append([event(i) for i in range(n,n+count)]);batches.append(time.perf_counter()-t);n+=count
                if shutil.disk_usage(d).free <256*1024*1024:raise RuntimeError('free-space floor reached before benchmark target; stop')
            writewall=time.perf_counter()-wall0;writecpu=time.process_time()-cpu0;cumulative_wall+=writewall;cumulative_cpu+=writecpu
            # Scope these actual responses, no arbitrary fake token counts.
            raw,tail_ms,_=timed(lambda:safe_call(j,'tail',{'limit':100}))
            search,search_ms,_=timed(lambda:safe_call(j,'search',{'query':'synthetic build','limit':30}))
            recovered,recover_ms,_=timed(lambda:safe_call(j,'recover',{}))
            compact,compact_ms,_=timed(lambda:safe_call(j,'compact',{}))
            reports.append({'synthetic_events':n,'new_events':n-startn,'journal_bytes':dbbytes(root),'workspace_artifact_bytes':fixture.stat().st_size,'copied_artifact_bytes':0,'write_wall_seconds':round(writewall,3),'write_cpu_seconds':round(writecpu,3),'write_cpu_percent_one_core':round(100*writecpu/writewall,1),'events_per_second':round((n-startn)/writewall,1),'batch_median_ms':round(statistics.median(batches)*1000,3),'peak_process_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'tail100_ms':round(tail_ms,3),'search30_ms':round(search_ms,3),'recover_ms':round(recover_ms,3),'compact_ms':round(compact_ms,3),'raw_tail100_bytes':size(raw),'search_page_bytes':size(search),'recover_bytes':size(recovered),'compaction_response_bytes':size(compact),'L0_compaction_source_bytes':compact.get('L0',{}).get('source_bytes'),'L3_current_state_bytes':size(compact.get('L3',{})),'scope':'trusted direct Journal batch append and queries, not IPC or actual model'})
    return {'journal_store_sha256':hashlib.sha256((Path(__file__).resolve().parents[1]/'journal'/'store.py').read_bytes()).hexdigest(),'python':platform.python_version(),'sqlite_linked':sqlite3.sqlite_version,'platform':platform.platform(),'result':reports,'limited':skip_reason,'model_tokens':None,'notes':'CPU measured process CPU/wall (one-core basis), RSS peak in synthetic process. UTF-8 bytes not tokens. No target host/physical-disk qualification. Batch writes, no external artifacts copied; workspace fixture exists independently.'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--max-events',type=int,default=1000000);args=p.parse_args();print(json.dumps(run(args.max_events),ensure_ascii=False,indent=2))
