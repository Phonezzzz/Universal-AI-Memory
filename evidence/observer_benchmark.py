"""Synthetic local observer overhead and idle CPU/RSS measurement, Linux only."""
from __future__ import annotations
import hashlib,json,os,statistics,subprocess,sys,tempfile,time
from pathlib import Path

PACKAGE=Path(__file__).resolve().parents[1]

def cli(*args, data=None):
    p=subprocess.run([sys.executable,'-m','uam','journal',*map(str,args)],input=json.dumps(data) if data is not None else None,text=True,capture_output=True,timeout=10,cwd=PACKAGE,check=True)
    envelope=json.loads(p.stdout);assert envelope['ok'];return envelope['result']
def sample(pid):
    # /proc stat after final ')' permits command names with whitespace.
    fields=Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
    cpu=(int(fields[11])+int(fields[12]))/os.sysconf('SC_CLK_TCK')
    rss=next(int(line.split()[1]) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if line.startswith('VmRSS:'))
    return cpu,rss

def measure(workspace):
    t=time.perf_counter();subprocess.run([sys.executable,'-m','compileall','-q','-f',str(workspace)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=30)
    build=time.perf_counter()-t;t=time.perf_counter();subprocess.run([sys.executable,'-m','unittest','discover','-s',str(workspace),'-p','test_*.py'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=30)
    return {'compile_ms':round(build*1000,3),'tests_ms':round((time.perf_counter()-t)*1000,3)}
def run():
    with tempfile.TemporaryDirectory(prefix='uam-observer-measure-') as tmp:
        d=Path(tmp);w=d/'project';w.mkdir();root=d/'journal'
        for i in range(200):(w/f'module_{i}.py').write_text(f'VALUE = {i}\n'+'# synthetic benchmark\n'*30)
        (w/'test_smoke.py').write_text('import unittest\nclass Test(unittest.TestCase):\n def test_ok(self): self.assertEqual(2+2,4)\n')
        cli('init','--root',root,'--workspace',w,'--project-id','p','--workspace-id','w','--device-id','d','--owner-token-file',d/'owner.token')
        # Warmup and separate baseline samples; same workload, compile forced.
        measure(w); baseline=[measure(w) for _ in range(5)]
        p=subprocess.Popen([sys.executable,'-m','uam','journal','start','--root',str(root),'--interval','1.0'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,cwd=PACKAGE)
        try:
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                if p.poll() is not None:raise RuntimeError('observer exited')
                s=cli('status','--root',root)
                if s.get('baseline_available'):break
                time.sleep(.1)
            else:raise RuntimeError('observer baseline not ready')
            before=cli('status','--root',root);a,rss1=sample(p.pid);t=time.monotonic();time.sleep(4.0);elapsed=time.monotonic()-t;b,rss2=sample(p.pid);after=cli('status','--root',root)
            observed=[measure(w) for _ in range(5)]
            cli('stop','--root',root);p.wait(timeout=10);assert p.returncode==0
            return {'observer_sha256':hashlib.sha256((PACKAGE/'journal'/'observer.py').read_bytes()).hexdigest(),'journal_store_sha256':hashlib.sha256((PACKAGE/'journal'/'store.py').read_bytes()).hexdigest(),'synthetic_source_files':201,'observer_interval_seconds':1.0,'idle_sample_seconds':round(elapsed,3),'idle_cpu_percent_one_core':round((b-a)/elapsed*100,3),'idle_RSS_kib_before':rss1,'idle_RSS_kib_after':rss2,'idle_new_event_count':after['latest_seq']-before['latest_seq'],'baseline_samples':baseline,'observed_samples':observed,'baseline_compile_median_ms':statistics.median(v['compile_ms'] for v in baseline),'observed_compile_median_ms':statistics.median(v['compile_ms'] for v in observed),'baseline_test_median_ms':statistics.median(v['tests_ms'] for v in baseline),'observed_test_median_ms':statistics.median(v['tests_ms'] for v in observed),'journal_bytes':sum(x.stat().st_size for x in root.iterdir() if x.is_file()),'source_bytes':sum(x.stat().st_size for x in w.glob('*.py')),'scope':'short synthetic Python fixture, compile/test times vary with cloud shared resources/cache; no statistically robust target PC overhead claim; __pycache__ excluded'}
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=5)
            p.stderr.close()

if __name__=='__main__':print(json.dumps(run(),indent=2))
