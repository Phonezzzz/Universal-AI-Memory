"""Reproducible synthetic local Store benchmark; no model, network or real data.
Run from package root: python -m evidence.benchmark > result.json
"""
from __future__ import annotations
import argparse
import base64
import json
from pathlib import Path
import platform
import resource
import sqlite3
import statistics
import tempfile
import time
from uam.store import Store


def compact_size(x):
    return len(json.dumps(x,ensure_ascii=False,separators=(',',':'),sort_keys=True).encode())

def summary(xs):
    ys=sorted(xs)
    return {'samples':len(xs),'median_ms':round(statistics.median(xs)*1000,3),'p95_ms':round(ys[min(len(ys)-1, int(len(ys)*.95))]*1000,3),'max_ms':round(max(xs)*1000,3)}

def run(n, events):
    with tempfile.TemporaryDirectory(prefix='uam-bench-') as d:
        root=Path(d)/'state'; s=Store(root,create=True)
        def call(m,a):return s.call('owner',m,a)
        call('project/create',{'id':'p','title':'Example synthetic project','description':'Тест документации / mixed English'})
        card=call('task/create',{'id':'t','project':'p','title':'Смешанный task','goal':'Проверить синтетический CSV','criteria':['exact values'], 'limits':['не подставлять missing data'], 'next_step':'await synthetic owner data'})
        call('knowledge/propose',{'id':'profile1','scope':'owner','kind':'profile','title':'Synthetic profile','text':'Synthetic preference: local/offline','source':'fixture'})
        call('knowledge/review',{'id':'profile1','accept':True,'reason':'synthetic acceptance'})
        base={'profile_bytes':compact_size(call('profile/current',{})),'project_bytes':compact_size(call('project/get',{'id':'p'})),'task_bytes':compact_size(call('task/get',{'id':'t'})),'packet_bytes':compact_size(call('export/packet',{'id':'t','max_bytes':8192,'query':'контрольная invoice'}))}
        started=time.perf_counter()
        for i in range(n):
            kid=f'k{i}'
            call('knowledge/propose',{'id':kid,'scope':'p','kind':'decision','title':f'Контрольная decision {i}','text':f'Invoice {i} / проверка synthetic ' + 'x'*180,'source':'synthetic benchmark'})
            call('knowledge/review',{'id':kid,'accept':True,'reason':'synthetic acceptance'})
        ingest=time.perf_counter()-started
        obs=[]
        for i in range(events):
            t=time.perf_counter();call('task/observe',{'id':'t','event_id':f'e{i}','kind':'tool','summary':f'Synthetic completed tool event {i}','source':'benchmark'});obs.append(time.perf_counter()-t)
        card=call('task/get',{'id':'t'})
        call('artifact/put',{'id':'t','expected_epoch':card['state_epoch'],'name':'fixture.txt','data_b64':base64.b64encode(b'a'*1024*1024).decode(),'source':'synthetic benchmark'})
        reads=[]; searches=[]; packet=[]
        for _ in range(50):
            t=time.perf_counter(); card=call('task/get',{'id':'t'});reads.append(time.perf_counter()-t)
            t=time.perf_counter(); results=call('knowledge/search',{'scope':'p','query':'контрольная invoice','limit':10});searches.append(time.perf_counter()-t)
            t=time.perf_counter(); p=call('export/packet',{'id':'t','max_bytes':8192,'query':'контрольная invoice'});packet.append(time.perf_counter()-t)
        return {'scope':'synthetic direct Store only; NOT target machine, client LLM, socket or genuine token benchmark','python':platform.python_version(),'sqlite_linked':sqlite3.sqlite_version,'platform':platform.platform(),'knowledge_records':n,'observations':events,'artifact_bytes':1024*1024,'knowledge_ingestion_seconds':round(ingest,3),'db_bytes':(root/'state.sqlite3').stat().st_size,'peak_process_rss_kib_linux':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'base_context':base,'after_context':{'task_bytes':compact_size(card),'packet_bytes_budget8192':compact_size(p),'matched_knowledge_entries':len(results['results']),'packet_knowledge_entries':len(p['knowledge']),'packet_optional_knowledge_omitted':p['knowledge_omitted']},'durable_observe_call_latency':summary(obs),'task_read_latency':summary(reads),'search_latency':summary(searches),'packet_latency':summary(packet),'loss_bound':'each acknowledged observe commits FULL synchronous SQLite; unreported client work before observer/checkpoint has no finite bound; these measures are call latency, not power-loss guarantee','model_token_usage':None}

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--knowledge',type=int,default=1000);parser.add_argument('--events',type=int,default=1000);args=parser.parse_args();print(json.dumps(run(args.knowledge,args.events),ensure_ascii=False,indent=2))
