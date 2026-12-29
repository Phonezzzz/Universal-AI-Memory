"""Test-only evidence proxy for synthetic A–F runs; not a production component.

Forwards scoped agent requests to the actual local UAM server. Records only
operation names, timing, expected/result epochs and result category. No tokens,
parameters, tool outputs, content, or paths are written to the evidence log.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import socketserver
import threading
import time

from .mcp_bridge import SPECS
from .simulator import failure

ALLOWED={method for method,_ in SPECS}|{"task/list","project/list","profile/current","knowledge/inbox","task/create"}
MAX_LINE=12*1024*1024


class Proxy:
    def __init__(self, backend, db_log: Path, principals: set[str], ids: set[str], barrier_id: str | None=None):
        self.backend=backend
        self.log=db_log
        self.principals=frozenset(principals)
        self.ids=frozenset(ids)
        self.lock=threading.Lock()
        self.barrier_id=barrier_id
        self.condition=threading.Condition()
        self.arrived=set()
        self.barrier_released=False

    def call(self, item):
        if not isinstance(item,dict) or set(item)!={"principal","token","method","args"}:
            return failure("BAD_REQUEST","Malformed test-proxy request")
        principal=item["principal"]
        method=item["method"]
        if not isinstance(principal,str) or principal not in self.principals:
            return failure("DENIED","Unknown proxy principal")
        if not isinstance(method,str) or method not in ALLOWED or not isinstance(item["token"],str) or not isinstance(item["args"],dict):
            return failure("DENIED","Method outside test-agent allowlist")
        args=item["args"]
        start=time.time_ns()
        try:
            result=self.backend(principal,item["token"],method,args)
        except Exception:
            result=failure("TRANSPORT_UNKNOWN","Backend response unavailable; reconcile before retry")
        elapsed=time.time_ns()-start
        event={"t_ns":start,"end_ns":start+elapsed,"principal":principal,"method":method,
               "ok":result.get("ok") is True,"code":result.get("error",{}).get("code") if result.get("ok") is not True else "OK"}
        # Bounded identifiers from a predeclared synthetic fixture only.
        ident=args.get("id")
        if isinstance(ident,str) and ident in self.ids:
            event["id"]=ident
        expected=args.get("expected_epoch")
        if type(expected) is int:
            event["expected_epoch"]=expected
        if result.get("ok") is True and isinstance(result.get("result"),dict):
            epoch=result["result"].get("state_epoch")
            if type(epoch) is int:
                event["state_epoch"]=epoch
        # F only: hold the first successful shared-task read until both actors
        # have fetched a baseline, making the competing writes reproducible.
        if (self.barrier_id is not None and ident==self.barrier_id and method=="task/get" and event["ok"]):
            with self.condition:
                if not self.barrier_released:
                    self.arrived.add(principal)
                    if self.arrived==self.principals:
                        self.barrier_released=True
                        self.condition.notify_all()
                    else:
                        self.condition.wait_for(lambda:self.barrier_released,timeout=20)
                        if not self.barrier_released:
                            self.barrier_released=True
                            self.condition.notify_all()
                    event["f_read_barrier"]=("both-arrived" if self.arrived==self.principals else "timeout")
        event["response_bytes"]=len(json.dumps(result,ensure_ascii=False,separators=(",",":")).encode())
        secure_append(self.log,event,self.lock)
        return result


def secure_append(path:Path,event:dict,lock):
    line=json.dumps(event,separators=(",",":"),ensure_ascii=False).encode()+b"\n"
    with lock:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
        try:
            os.write(fd,line)
            os.fsync(fd)
        finally:
            os.close(fd)


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads=True
    request_queue_size=8


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(15)
            raw=self.rfile.readline(MAX_LINE+1)
            if len(raw)>MAX_LINE or not raw.endswith(b"\n"):
                response=failure("BAD_REQUEST","Oversized or incomplete request")
            else:
                response=self.server.proxy.call(json.loads(raw))
            self.wfile.write(json.dumps(response,separators=(",",":"),ensure_ascii=False).encode()+b"\n")
        except (ValueError,TypeError,OSError):
            return


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket",required=True)
    parser.add_argument("--backend",required=True)
    parser.add_argument("--log",required=True)
    parser.add_argument("--principal",action="append",required=True)
    parser.add_argument("--id",action="append",default=[])
    parser.add_argument("--barrier-id",help="Optional synthetic F task ID: synchronize first reads")
    parser.add_argument("--group-socket",action="store_true")
    args=parser.parse_args()
    from uam.server import request
    path=Path(args.socket)
    if path.exists() or path.is_symlink() or "owner" in args.principal:
        parser.error("Use a new socket and non-owner principals only")
    proxy=Proxy(lambda p,t,m,a:request(args.backend,p,t,m,a),Path(args.log),set(args.principal),set(args.id),args.barrier_id)
    with Server(str(path),Handler) as server:
        server.proxy=proxy
        os.chmod(path,0o660 if args.group_socket else 0o600)
        try: server.serve_forever()
        finally: path.unlink(missing_ok=True)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
