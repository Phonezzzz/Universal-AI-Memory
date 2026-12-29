#!/usr/bin/env python3
"""Synthetic direct observer scan timing; run from project root, no Git/LLM.

Includes elapsed and process CPU during scan_workspace only. RSS is cumulative
peak for the running Python process (includes fixture creation/previous scan),
not dedicated observer RSS or target-machine measurement.
"""
from pathlib import Path
import json
import platform
import resource
import sqlite3
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from journal.observer import scan_workspace


def main():
    report={'scope':'synthetic direct anchored scanner only, no Git, no provider, not target hardware',
            'python':platform.python_version(),'sqlite_linked':sqlite3.sqlite_version,
            'platform':platform.platform(),'per_file_bytes':270,'results':[]}
    fixture='ordinary synthetic fixture\n'*10
    assert len(fixture.encode())==270
    with tempfile.TemporaryDirectory(prefix='uam-scan-bench-') as d:
        project=Path(d)/'project';project.mkdir(mode=0o700)
        last=0
        for n in (1000,10000):
            for i in range(last,n):(project/f'f{i}.txt').write_text(fixture, encoding='utf-8')
            last=n
            t=time.perf_counter();c=time.process_time()
            snapshot=scan_workspace(project)
            wall=time.perf_counter()-t;cpu=time.process_time()-c
            assert snapshot.complete and len(snapshot.files)==n
            report['results'].append({'files':len(snapshot.files),'complete':snapshot.complete,
                                      'wall_seconds':round(wall,6),'cpu_seconds':round(cpu,6),
                                      'peak_process_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                                      'bytes_scanned':sum(x['size'] for x in snapshot.files.values())})
    print(json.dumps(report,indent=2,ensure_ascii=False))


if __name__=='__main__':main()
