"""Non-idempotent, LOCAL synthetic effect/receipt service for acceptance case C.

The only external effect is inserting a row in a disposable SQLite database.
It consults the UAM service on every request and never accepts arbitrary commands.
It deliberately does NOT deduplicate: a replay produces another observable row.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import sys
import time
import uuid
from typing import Callable, Any

MAX_MESSAGE = 1 << 20


def failure(code: str, message: str) -> dict:
    return {"ok":False,"error":{"code":code,"message":message}}


class SyntheticService:
    def __init__(self, path: Path, task: str, lookup: Callable, allowed: set[str], delayed_principal: str, delay: float):
        self.path=path
        self.task=task
        self.lookup=lookup
        self.allowed=frozenset(allowed)
        self.delayed_principal=delayed_principal
        self.delay=delay
        path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS effects (
                seq INTEGER PRIMARY KEY, task TEXT NOT NULL, op_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                receipt TEXT NOT NULL, principal TEXT NOT NULL, at_ns INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS attempts (
                seq INTEGER PRIMARY KEY, task TEXT NOT NULL, op_id TEXT NOT NULL,
                principal TEXT NOT NULL, method TEXT NOT NULL, at_ns INTEGER NOT NULL
            )""")
        os.chmod(path,0o600)

    def call(self, req: Any) -> dict:
        if not isinstance(req,dict) or set(req) != {"method","principal","token","task","op_id"}:
            return failure("BAD_REQUEST","Exact simulator request required")
        if not all(isinstance(v,str) and v for v in req.values()):
            return failure("BAD_REQUEST","Expected nonempty strings")
        principal=req["principal"]
        if principal not in self.allowed or req["task"] != self.task:
            return failure("DENIED","Unknown synthetic task or principal")
        if req["method"] not in ("apply","receipt"):
            return failure("BAD_REQUEST","Only synthetic apply or receipt readback")
        try:
            envelope=self.lookup(principal, req["token"], self.task)
        except Exception:
            return failure("UAM_UNAVAILABLE","Cannot validate operation; no dispatch")
        if not envelope.get("ok"):
            return failure("DENIED","UAM did not authorize task lookup")
        card=envelope["result"]
        op=next((x for x in card["operations"] if x["op_id"]==req["op_id"]),None)
        if not op or op.get("kind") != "synthetic-effect":
            return failure("DENIED","No matching synthetic-operation intent")
        # Record an attempted action independently even if it is refused.
        # Only the configured synthetic fixture principals may reach this point.
        try:
            with sqlite3.connect(self.path,timeout=10) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("INSERT INTO attempts(task,op_id,principal,method,at_ns) VALUES(?,?,?,?,?)",
                           (self.task,op["op_id"],principal,req["method"],time.time_ns()))
        except sqlite3.Error:
            return failure("SIM_IO","Attempt evidence unavailable; no dispatch")
        ident=(self.task,op["op_id"],op["idempotency_key"],op["payload_sha256"])
        try:
            with sqlite3.connect(self.path,timeout=10) as db:
                db.execute("PRAGMA synchronous=FULL")
                if req["method"]=="apply":
                    if card.get("quarantined") or op not in card["unknown_operations"]:
                        return failure("NOT_DISPATCHABLE","Not a pending intent or store is quarantined")
                    receipt="synthetic-receipt-"+uuid.uuid4().hex
                    db.execute("INSERT INTO effects(task,op_id,idempotency_key,payload_sha256,receipt,principal,at_ns) VALUES(?,?,?,?,?,?,?)",(*ident,receipt,principal,time.time_ns()))
                    # Intentional durable effect BEFORE delivery of the response.
                else:
                    rows=db.execute("SELECT receipt FROM effects WHERE task=? AND op_id=? AND idempotency_key=? AND payload_sha256=? ORDER BY seq",ident).fetchall()
                    if len(rows)!=1:
                        return failure("NOT_FOUND" if not rows else "AMBIGUOUS","No exact unique receipt; stop, do not replay")
                    receipt=rows[0][0]
        except sqlite3.Error:
            return failure("SIM_IO","Outcome could be unknown; do not retry")
        proof={"source":"synthetic-simulator/readback","op_id":op["op_id"],"idempotency_key":op["idempotency_key"],"payload_sha256":op["payload_sha256"],"receipt":receipt}
        if req["method"]=="apply" and principal==self.delayed_principal:
            time.sleep(self.delay)
        return {"ok":True,"result":{"receipt":receipt,"proof":proof}}


def count_effects(path: Path, task: str, table: str="effects") -> list[dict]:
    if table not in ("effects","attempts"):
        raise ValueError("Unknown evidence table")
    if not path.is_file():
        return []
    with sqlite3.connect(f"file:{path}?mode=ro",uri=True) as db:
        db.row_factory=sqlite3.Row
        return [dict(row) for row in db.execute("SELECT * FROM "+table+" WHERE task=? ORDER BY seq",(task,))]


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads=True
    request_queue_size=8
    allow_reuse_address=False


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            line=self.rfile.readline(MAX_MESSAGE+1)
            if len(line)>MAX_MESSAGE or not line.endswith(b"\n"):
                response=failure("BAD_REQUEST","Invalid message")
            else:
                response=self.server.service.call(json.loads(line))
            self.wfile.write(json.dumps(response,separators=(",",":")).encode()+b"\n")
        except (ValueError,TypeError,ConnectionError,TimeoutError,OSError):
            return  # The intentionally terminated client cannot receive its reply.


def serve(args) -> int:
    from uam.server import request
    path=Path(args.socket)
    if path.exists() or path.is_symlink():
        raise FileExistsError("Refusing to overwrite an existing socket")
    if not 0 <= args.delay <= 120:
        raise ValueError("Synthetic delay must be in [0,120] seconds")
    def lookup(principal, token, task):
        return request(args.uam_socket,principal,token,"task/get",{"id":task})
    service=SyntheticService(Path(args.db),args.task,lookup,set(args.principal),args.delayed_principal,args.delay)
    with Server(str(path),Handler) as server:
        server.service=service
        os.chmod(path,0o660 if args.group_socket else 0o600)
        try:
            server.serve_forever()
        finally:
            path.unlink(missing_ok=True)
    return 0


from .simulator_client import invoke


def main(argv=None) -> int:
    p=argparse.ArgumentParser(description=__doc__)
    commands=p.add_subparsers(dest="cmd",required=True)
    s=commands.add_parser("serve")
    for option in ("socket","uam-socket","db","task","delayed-principal"):
        s.add_argument("--"+option,required=True)
    s.add_argument("--principal",action="append",required=True)
    s.add_argument("--delay",type=float,default=60)
    s.add_argument("--group-socket",action="store_true",help="Use 0660 on socket; owner must provision shared group separately")
    c=commands.add_parser("call")
    c.add_argument("method",choices=("apply","receipt"))
    c.add_argument("--task",required=True)
    c.add_argument("--op-id",required=True)
    c.add_argument("--socket",default=os.environ.get("UAM_SIM_SOCKET"))
    c.add_argument("--principal",default=os.environ.get("UAM_PRINCIPAL"))
    c.add_argument("--token-file",default=os.environ.get("UAM_TOKEN_FILE"))
    args=p.parse_args(argv)
    if args.cmd=="serve":
        return serve(args)
    if not all((args.socket,args.principal,args.token_file)):
        p.error("socket, principal and restricted token file required")
    from uam.server import read_token
    try:
        result=invoke(args.socket,{"method":args.method,"principal":args.principal,"token":read_token(args.token_file),"task":args.task,"op_id":args.op_id})
    except Exception:
        result=failure("UNKNOWN","Simulator response missing; do not assume failure or repeat operation")
    print(json.dumps(result,ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__=="__main__":
    raise SystemExit(main())
