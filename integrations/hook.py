"""Opt-in local Codex lifecycle event adapter. No raw inputs, results or paths persisted.

Requires reviewed hook config and an explicitly scoped task/principal. A hook is
not a semantic checkpoint and never asserts success of the operation it observed.
Run "python -m integrations.hook --help"; no native config is changed by this module.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import uuid
from typing import Any, Callable

MAX_INPUT = 8*1024*1024
EVENTS = {
    "SessionStart": ("session.start", "Session-start hook observed."),
    "SessionEnd": ("session.end", "Session-end hook observed; completion not established."),
    "PreToolUse": ("tool.before", "Supported tool hook observed before execution."),
    "PostToolUse": ("tool.after", "Supported tool hook observed after output; success not established."),
    "Stop": ("session.stop", "Stop hook observed; completion not established."),
    "Interrupt": ("session.interrupt", "Interrupt hook observed; in-flight outcome unknown."),
    "PreCompact": ("context.before_compact", "Context compaction hook observed."),
    "PostCompact": ("context.after_compact", "Context compaction hook observed after transformation."),
}
TOOL_CATEGORIES = {
    "Bash": "shell", "apply_patch": "file edit", "Write": "file edit", "Edit": "file edit",
    "Agent": "subagent", "update_plan": "plan",
}


def observation(payload: Any, task_id: str, *, bridge_alias: str="uam", capture_shell: bool=False) -> dict | None:
    if not isinstance(payload,dict):
        raise ValueError("Hook event object required")
    name=payload.get("hook_event_name")
    if name not in EVENTS:
        raise ValueError("Unknown or missing supported hook event")
    kind,summary=EVENTS[name]
    if name in ("PreToolUse","PostToolUse"):
        tool=payload.get("tool_name")
        if not isinstance(tool,str):
            raise ValueError("Tool identity missing")
        # Never observe the UAM MCP calls themselves: doing so would alter their
        # state epoch between read and CAS mutation, and may trigger recursion.
        if tool.startswith("mcp__"+bridge_alias+"__"):
            return None
        # Shell is excluded by default; it could include a UAM CLI read/write.
        if tool=="Bash" and not capture_shell:
            return None
        category=TOOL_CATEGORIES.get(tool, "MCP" if tool.startswith("mcp__") else "other supported tool")
        summary=f"{summary} Category: {category}."
    # Raw identities can contain caller-supplied strings, so never export them:
    # stable one-way digest of correlation IDs only for tool-specific retries.
    session=payload.get("session_id")
    turn=payload.get("turn_id")
    use=payload.get("tool_use_id")
    if name in ("PreToolUse","PostToolUse") and all(isinstance(v,str) and v for v in (session,turn,use)):
        digest=hashlib.sha256(json.dumps(["codex",task_id,name,session,turn,use],separators=(",",":")).encode()).hexdigest()
    else:
        digest=uuid.uuid4().hex  # no stable invocation id available: no claim of dedup
    return {"id":task_id,"event_id":"codex-"+digest,"kind":kind,"summary":summary,"source":"codex-hook"}


def capture(payload: Any, task_id: str, invoke: Callable[[str,dict],dict], **kw) -> dict:
    item=observation(payload,task_id,**kw)
    if item is None:
        return {"ok":True,"skipped":True,"reason":"self-observation or shell excluded"}
    start=time.monotonic_ns()
    try:
        envelope=invoke("task/observe",item)
    except Exception:
        return {"ok":False,"error":"Local observation transport failed; progress was not confirmed"}
    elapsed=(time.monotonic_ns()-start)/1e6
    if not isinstance(envelope,dict) or envelope.get("ok") is not True:
        return {"ok":False,"error":"Observation was not acknowledged; inspect task state after reconnect","elapsed_ms":elapsed}
    return {"ok":True,"event_id":item["event_id"],"elapsed_ms":elapsed,
            "state_epoch":envelope.get("result",{}).get("state_epoch")}


def main(argv=None) -> int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--socket",default=os.getenv("UAM_SOCKET"))
    p.add_argument("--principal",default=os.getenv("UAM_PRINCIPAL"))
    p.add_argument("--token-file",default=os.getenv("UAM_TOKEN_FILE"))
    p.add_argument("--task",default=os.getenv("UAM_TASK_ID"))
    p.add_argument("--bridge-alias",default="uam")
    p.add_argument("--capture-shell",action="store_true",help="Can disturb CLI CAS; disabled by default")
    p.add_argument("--standalone-result",action="store_true",help="Print safe timing/ack JSON for synthetic test, not native Codex hook")
    args=p.parse_args(argv)
    if not all((args.socket,args.principal,args.token_file,args.task)) or args.principal=="owner":
        p.error("Explicit task, non-owner principal, socket and scoped token file required")
    try:
        raw=sys.stdin.buffer.read(MAX_INPUT+1)
        if len(raw)>MAX_INPUT:
            raise ValueError("Oversized input")
        event=json.loads(raw)
        from uam.server import request
        from uam.cli import read_token
        def call(method,item):
            return request(args.socket,args.principal,read_token(args.token_file),method,item)
        result=capture(event,args.task,call,bridge_alias=args.bridge_alias,capture_shell=args.capture_shell)
    except Exception:
        result={"ok":False,"error":"Observation not recorded: malformed event or unavailable service"}
    if args.standalone_result:
        print(json.dumps(result,ensure_ascii=False))
    elif not result["ok"]:
        # Native Codex command hook warning, generic and visible; no raw event.
        print(json.dumps({"systemMessage":"UAM: progress hook did not receive a durable acknowledgement. Save checkpoint or verify task when service returns."}))
        print("UAM observation failed or unconfirmed; no semantic result claimed.",file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__=="__main__":
    raise SystemExit(main())
