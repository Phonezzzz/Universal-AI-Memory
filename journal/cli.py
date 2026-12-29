"""Owner-local administration and scoped client CLI for a single project journal.

JSON/NDJSON by default; --pretty renders a human-readable JSON envelope. The
observer and execution wrapper are owner-local, never exposed by the RPC API.
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from pathlib import Path

from uam.cli import _Parser, _emit, _mode
from uam.server import MAX_REQUEST, TransportError, _private_root, error, json_decode
from . import rpc

FILTERS = ("limit", "after", "before", "event_type", "task_id", "agent_id",
           "operation_id", "session_id", "status", "since", "until", "error_level", "max_bytes", "file_after", "file_limit")
EVENT_ROUTES = {"tail", "search", "task", "agent", "errors", "timeline"}
PAGE_ROUTES = {"diff", "summary", "compact", "recover", "export"}
LOCAL_ADMIN = {"init", "start", "stop", "pause", "privacy-approve", "serve",
               "token-issue", "token-revoke", "grant", "revoke", "retention", "task-set", "owner-record", "run"}


def _root_only(p):
    p.add_argument("--root", type=Path, required=True, help="Private per-journal root; service OS user only")


def _connect(p):
    g = p.add_mutually_exclusive_group()
    g.add_argument("--root", type=Path, help="Owner-local access by journal service OS identity")
    g.add_argument("--socket", type=Path, help="Scoped socket, or UAM_JOURNAL_SOCKET")
    p.add_argument("--principal", default=os.environ.get("UAM_JOURNAL_PRINCIPAL"))
    p.add_argument("--token-file", type=Path, default=os.environ.get("UAM_JOURNAL_TOKEN_FILE"))


def _format(p):
    p.add_argument("--pretty", action="store_true", help="Human-readable JSON; follow is NDJSON")


def _json_args(p):
    g = p.add_mutually_exclusive_group()
    g.add_argument("--args", help="JSON object (non-sensitive values only)")
    g.add_argument("--stdin", action="store_true", help="Read JSON object from standard input")


def _filter(p, *, task=True, agent=True):
    p.add_argument("--limit", type=int)
    p.add_argument("--after", type=int, help="Exclusive sequence cursor")
    p.add_argument("--before", type=int, help="Exclusive sequence upper bound")
    p.add_argument("--event-type")
    if task: p.add_argument("--task-id")
    if agent: p.add_argument("--agent-id")
    p.add_argument("--operation-id")
    p.add_argument("--session-id")
    p.add_argument("--status")
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--error-level")


def parser() -> argparse.ArgumentParser:
    p = _Parser(prog="uam journal", description=__doc__)
    s = p.add_subparsers(dest="action", required=True, parser_class=_Parser)
    init = s.add_parser("init", help="Register an explicit local workspace; initialize its separate journal and owner credential")
    _root_only(init)
    init.add_argument("--workspace", type=Path, required=True)
    for key in ("project-id", "workspace-id", "device-id"):
        init.add_argument("--"+key, required=True)
    for key in ("project-name", "description", "device-name", "os"):
        init.add_argument("--"+key)
    init.add_argument("--owner-token-file", type=Path, required=True)
    _format(init)
    for name in ("start", "stop", "pause", "privacy-approve"):
        x = s.add_parser(name, help={"start":"Observe in foreground until a scoped stop or SIGINT/SIGTERM", "stop":"Request stop of this observer session only", "pause":"Stop observation; next start reports the gap", "privacy-approve":"Approve exact .uamignore policy for this registered workspace"}[name])
        _root_only(x); _format(x)
        if name == "start":
            x.add_argument("--interval", type=float, default=1.0)
            x.add_argument("--max-scans", type=int, help="Bound a foreground synthetic observation run")
    x = s.add_parser("serve", help="Serve scope-checked journal data over a separate private Unix socket")
    _root_only(x); x.add_argument("--socket", type=Path, required=True); x.add_argument("--socket-mode", type=_mode, default=0o600); _format(x)
    for name in ("token-issue", "token-revoke", "grant", "revoke"):
        x = s.add_parser(name); _root_only(x); x.add_argument("--principal", required=True); _format(x)
        if name == "token-issue":
            x.add_argument("--token-file", required=True, type=Path); x.add_argument("--rotate", action="store_true")
        if name in ("grant", "revoke"):
            x.add_argument("--permission", choices=("read", "write"), required=True)
    x = s.add_parser("retention", help="Owner-only retention preview or explicitly confirmed pruning")
    _root_only(x); _format(x); x.add_argument("--before-seq", type=int); x.add_argument("--confirm", action="store_true")
    x = s.add_parser("task-set", help="Register current task and requirements; not derived from inaccessible conversations")
    _root_only(x); _format(x); _json_args(x)
    x = s.add_parser("owner-record", help="Explicit owner-local statement/confirmation, not external execution authority")
    _root_only(x); _format(x); _json_args(x)
    for name in ("status", "tail", "search", "task", "agent", "errors", "timeline", "diff",
                 "summary", "compact", "recover", "verify", "export", "append"):
        x = s.add_parser(name)
        _connect(x); _format(x); _json_args(x)
        if name in EVENT_ROUTES:
            _filter(x, task=name!="task", agent=name!="agent")
        if name == "task": x.add_argument("task_id", nargs="?")
        if name == "agent": x.add_argument("agent_id", nargs="?")
        if name == "search": x.add_argument("--query")
        if name in PAGE_ROUTES:
            x.add_argument("--limit", type=int); x.add_argument("--after", type=int)
        if name != "verify" and name != "append": x.add_argument("--max-bytes",type=int)
        if name == "recover": x.add_argument("--file-after"); x.add_argument("--file-limit",type=int)
    x = s.add_parser("hook",help="Optional native lifecycle intake, fixed metadata only; no raw input or output persisted")
    _connect(x); _format(x); x.add_argument("--task-id",default=os.environ.get("UAM_JOURNAL_TASK_ID")); x.add_argument("--standalone-result",action="store_true",help="Print JSON envelope for synthetic/manual verification")
    x = s.add_parser("follow", help="Poll successive committed sequence pages, emit NDJSON; never invent missing observations")
    _connect(x); _filter(x); x.add_argument("--interval", type=float, default=1.0); x.add_argument("--max-polls", type=int)
    x = s.add_parser("run", help="Explicit owner-local execution of exact allowlisted argv (no shell, no RPC execution)")
    _root_only(x); _format(x)
    x.add_argument("--operation-id", required=True)
    x.add_argument("--kind", choices=("tests", "build", "check", "local"), required=True)
    x.add_argument("--policy-file", type=Path, required=True)
    x.add_argument("--task-id"); x.add_argument("--timeout", type=float, default=120.0)
    x.add_argument("--max-output-bytes", type=int, default=1024*1024)
    x.add_argument("--run-uid", type=int); x.add_argument("--run-gid", type=int)
    x.add_argument("--synthetic-same-uid", action="store_true", help="Trusted synthetic test only; no OS isolation claim")
    x.add_argument("argv", nargs=argparse.REMAINDER)
    return p


def _journal(path):
    from .store import Journal
    return Journal(_private_root(Path(path)))


def _args(a):
    raw = sys.stdin.buffer.read(MAX_REQUEST+1) if getattr(a,"stdin",False) else (
        a.args.encode("utf-8") if getattr(a,"args",None) is not None else b"{}")
    if len(raw) > MAX_REQUEST:
        raise TransportError("REQUEST_TOO_LARGE", "JSON argument object exceeds maximum size.")
    args = json_decode(raw)
    if not isinstance(args,dict):
        raise TransportError("INVALID_REQUEST", "Route arguments must be a JSON object.")
    for key in (*FILTERS,"query"):
        value = getattr(a,key,None)
        if value is not None:
            if key in args:
                raise TransportError("DUPLICATE_ARGUMENT", "Specify a filter either as JSON or via a flag, not both.")
            args[key] = value
    return args


def _call(a, method, args):
    if a.root is not None:
        # Explicit --root is an OS administrator path, never a remote/file
        # token substitute. Other UID agents must use the scoped service.
        if a.principal not in (None, "owner") or a.token_file is not None:
            raise TransportError("USAGE", "Owner-local --root and client credentials are separate modes.")
        return {"ok":True, "result":_journal(a.root).call("owner", method,args)}
    sock = a.socket or os.environ.get("UAM_JOURNAL_SOCKET")
    if not sock or not a.principal or not a.token_file:
        raise TransportError("USAGE", "Use explicit owner --root, or scoped --socket --principal --token-file (UAM_JOURNAL_*).")
    return rpc.invoke(sock,a.principal,a.token_file,method,args)


def _interval(value):
    if not 0.05 <= value <= 3600:
        raise TransportError("INVALID_ARGUMENT", "Interval must be 0.05–3600 seconds.")
    return value


def _follow(a):
    interval = _interval(a.interval)
    if a.max_polls is not None and not 1 <= a.max_polls <= 1_000_000:
        raise TransportError("INVALID_ARGUMENT", "max-polls must be 1–1000000.")
    filters = _args(a)
    after = filters.pop("after", 0)
    polls = 0
    while a.max_polls is None or polls<a.max_polls:
        result = _call(a,"tail",{**filters,"after":after})
        if not result["ok"]:
            return result
        obj = result["result"]
        # Use the store's actual cursor where provided. Never regress or skip
        # rows by assuming arithmetic increments. Each page is an envelope.
        events = obj.get("events",obj.get("items",[])) if isinstance(obj,dict) else []
        nxt = obj.get("next_after",obj.get("cursor",after)) if isinstance(obj,dict) else after
        if events:
            seqs = [e.get("sequence",e.get("seq")) for e in events if isinstance(e,dict)]
            seqs = [n for n in seqs if type(n) is int]
            if seqs: nxt = max([after,*seqs, nxt if type(nxt) is int else after])
        if type(nxt) is not int or nxt<after:
            raise TransportError("INVALID_PAGE", "Journal page cursor invalid; no further events were skipped.")
        _emit(result, False)
        after=nxt
        polls+=1
        if a.max_polls is None or polls < a.max_polls:
            time.sleep(interval)
    return None


def _execute(a):
    action=a.action
    if action=="init":
        config={"workspace_root":str(a.workspace),"project_id":a.project_id,"workspace_id":a.workspace_id,"device_id":a.device_id}
        for k in ("project_name","description","device_name","os"):
            if getattr(a,k) is not None: config[k]=getattr(a,k)
        return {"ok":True,"result":rpc.initialize(a.root,config,a.owner_token_file)}
    if action=="start":
        from .observer import observe
        root=_private_root(a.root)
        stop=threading.Event()
        if a.max_scans is not None and not 1<=a.max_scans<=1_000_000:
            raise TransportError("INVALID_ARGUMENT", "max-scans must be 1–1000000.")
        former={sig:signal.signal(sig,lambda *_:stop.set()) for sig in (signal.SIGTERM,signal.SIGINT)}
        try: return {"ok":True,"result":observe(root,interval=_interval(a.interval),stop_event=stop,max_scans=a.max_scans)}
        finally:
            for sig,handler in former.items(): signal.signal(sig,handler)
    if action in ("stop","pause","privacy-approve"):
        from .observer import request_stop, approve_ignore
        root=_private_root(a.root)
        fn=approve_ignore if action=="privacy-approve" else request_stop
        return {"ok":True,"result":fn(root)}
    if action=="serve":
        root=_private_root(a.root)
        def stop(*_): raise KeyboardInterrupt
        former=signal.signal(signal.SIGTERM,stop)
        try: rpc.serve(root,a.socket,a.socket_mode)
        finally: signal.signal(signal.SIGTERM,former)
        return None
    if action=="token-issue": return {"ok":True,"result":rpc.issue(a.root,a.principal,a.token_file,rotate=a.rotate)}
    if action=="token-revoke": return {"ok":True,"result":rpc.revoke(a.root,a.principal)}
    if action in ("grant","revoke"):
        return {"ok":True,"result":_journal(a.root).call("owner",action,{"principal":a.principal,"permission":a.permission})}
    if action=="retention":
        args={}
        if a.before_seq is not None: args["before_seq"]=a.before_seq
        if a.confirm: args["confirm"]=True
        return {"ok":True,"result":_journal(a.root).call("owner",action,args)}
    if action=="task-set": return {"ok":True,"result":_journal(a.root).call("owner",action,_args(a))}
    if action=="owner-record":
        data=_args(a)
        required={"event_id","event_type","summary"}
        allowed=required|{"task_id","session_id","parent_event_id","details","status","privacy_class"}
        types={"OWNER_CONFIRMATION","OWNER_REQUIREMENT_NOTE","OWNER_BLOCKER","OWNER_RESOLUTION","OWNER_NOTE","OWNER_TEST_ATTESTATION"}
        if not required<=data.keys() or not data.keys()<=allowed or data["event_type"] not in types:
            raise TransportError("INVALID_ARGUMENT","Owner record requires exact metadata fields and an approved owner statement type; no external receipt or execution authority.")
        event={**data,"source":"owner","attribution":"owner_confirmed","status":data.get("status","informational")}
        return {"ok":True,"result":_journal(a.root).append([event])}
    if action=="run":
        from .execution import run
        argv=a.argv[1:] if a.argv and a.argv[0]=="--" else a.argv
        def stop(*_): raise KeyboardInterrupt
        former=signal.signal(signal.SIGTERM,stop)
        try:
            return {"ok":True,"result":run(_private_root(a.root), operation_id=a.operation_id,kind=a.kind,
                argv=argv,policy_file=a.policy_file,task_id=a.task_id,timeout=a.timeout,max_output_bytes=a.max_output_bytes,
                run_uid=a.run_uid,run_gid=a.run_gid,synthetic_same_uid=a.synthetic_same_uid)}
        finally: signal.signal(signal.SIGTERM,former)
    if action=="follow": return _follow(a)
    if action=="hook":
        if a.root is not None or not a.principal or a.principal in {"owner","observer","execution"}:
            raise TransportError("SCOPED_PRINCIPAL_REQUIRED","Native hook requires a non-administrative scoped client identity.")
        raw=sys.stdin.buffer.read(MAX_REQUEST+1)
        if len(raw)>MAX_REQUEST: raise TransportError("REQUEST_TOO_LARGE","Hook event exceeds maximum input size.")
        from .mcp import native_observation
        event=native_observation(json_decode(raw),task_id=a.task_id)
        if event is None: return {"ok":True,"result":{"accepted":0,"ignored_unsupported_event":True}}
        return _call(a,"append",event)
    result=_call(a,action,_args(a))
    if action=="status" and result["ok"] and a.root is not None:
        from .observer import observer_status
        result["result"]["observer_runtime"]=observer_status(_private_root(a.root))
    return result


def main(argv=None):
    old_mask=os.umask(0o077)
    pretty=False
    try:
        a=parser().parse_args(argv)
        pretty=getattr(a,"pretty",False)
        result=_execute(a)
        if result is None: return 0
        # For a native hook, keep successful stdout empty; use the explicit
        # standalone mode for human/machine JSON receipts. No raw event echo.
        if a.action=="hook" and not a.standalone_result:
            if not result["ok"]:
                _emit({"systemMessage":"Local journal lifecycle observation was not recorded; verify actual workspace. Do not retry unknown operations blindly."},False)
            return 0 if result["ok"] else 1
        _emit(result,pretty)
        # A recorded failed child is a successful journal receipt, not a
        # successful command. Keep its process code in JSON and return nonzero.
        if a.action=="run" and result["ok"] and result["result"]["status"]!="completed":
            code=result["result"].get("exit_code")
            return code if type(code) is int and 1<=code<=125 else 1
        return 0 if result["ok"] else 1
    except TransportError as exc:
        _emit(error(exc.code,exc.message,exc.details),pretty); return 1
    except KeyboardInterrupt:
        _emit(error("INTERRUPTED","Interrupted; if a mutation was dispatched, reconcile state first."),pretty); return 130
    except (BrokenPipeError,OSError):
        try: _emit(error("IO_ERROR","Local journal IO failed; reconcile state before retries."),pretty)
        except OSError: pass
        return 1
    except Exception as exc:
        cls=getattr(sys.modules.get(__package__+".store"),"StoreError",())
        if isinstance(exc,cls): _emit(error(exc.code,exc.message,exc.details),pretty)
        else: _emit(error("INTERNAL","Journal command failed; re-read state before retrying."),pretty)
        return 1
    finally: os.umask(old_mask)
