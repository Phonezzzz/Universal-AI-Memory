"""Client-only shim for the local synthetic acceptance simulator (not production)."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import socket
import stat
import struct

MAX_MESSAGE=1<<20


def invoke(path:str,req:dict,timeout:float=130)->dict:
    target=Path(path).absolute()
    info=target.lstat(); parent=target.parent.lstat()
    if (not stat.S_ISSOCK(info.st_mode) or not stat.S_ISDIR(parent.st_mode) or
        parent.st_uid!=info.st_uid or stat.S_IMODE(parent.st_mode)&0o027 or stat.S_IMODE(info.st_mode)&0o007):
        raise ValueError("Untrusted simulator socket; credentials not sent")
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(timeout);s.connect(str(target))
        if hasattr(socket,"SO_PEERCRED"):
            _,uid,_=struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
            if uid!=info.st_uid:
                raise ValueError("Simulator peer mismatch; credentials not sent")
        s.sendall(json.dumps(req,separators=(",",":")).encode()+b"\n")
        with s.makefile("rb") as f:
            raw=f.readline(MAX_MESSAGE+1)
        if len(raw)>MAX_MESSAGE or not raw.endswith(b"\n"):
            raise ValueError("Unknown synthetic result")
        return json.loads(raw)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("call",))
    p.add_argument("method",choices=("apply","receipt"))
    p.add_argument("--task",required=True);p.add_argument("--op-id",required=True)
    p.add_argument("--socket",default=os.getenv("UAM_SIM_SOCKET"))
    p.add_argument("--principal",default=os.getenv("UAM_PRINCIPAL"))
    p.add_argument("--token-file",default=os.getenv("UAM_TOKEN_FILE"))
    args=p.parse_args(argv)
    if not all((args.socket,args.principal,args.token_file)) or args.principal=="owner":
        p.error("Socket, non-owner scoped principal and restricted token file required")
    try:
        from uam.server import read_token
        r=invoke(args.socket,{"method":args.method,"principal":args.principal,"token":read_token(args.token_file),"task":args.task,"op_id":args.op_id})
    except Exception:
        r={"ok":False,"error":{"code":"UNKNOWN","message":"Synthetic result not confirmed; do not retry"}}
    print(json.dumps(r,ensure_ascii=False))
    return 0 if r.get("ok") else 1


if __name__=="__main__":
    raise SystemExit(main())
