"""Owner-local, explicit managed-command observation (Level C).

This wrapper is NOT a sandbox, external-action authorization mechanism, or
remote dispatcher. It admits only a command whose exact argv appears in an
owner-private policy, starts at the registered workspace, records intent
before launch, observes process exit/byte counts, and never saves stdout,
stderr, argv or environment. It never retries an operation ID. Production use
requires a distinct, constrained execution identity; same UID is a labelled
synthetic-only opt-in. Command descendants can escape a process group; do not
use this for hostile or externally effectful commands.
"""
from __future__ import annotations

import os
import re
import selectors
import signal
import stat
import subprocess
import time
import uuid
from pathlib import Path

from uam.server import TransportError, _read_private, json_decode

IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
POLICY_MAX=64*1024
FORBIDDEN_EXECUTABLE_NAMES={"bash","sh","zsh","fish","dash","ksh","csh","tcsh","sudo","su","env","ssh","scp","curl","wget","nc","ncat","netcat"}


def _validate(argv, policy_file, root, workspace):
    if not isinstance(argv,list) or not 1<=len(argv)<=128 or not all(isinstance(s,str) and 1<=len(s.encode())<=4096 and "\0" not in s for s in argv):
        raise TransportError("POLICY", "Command must be a non-empty bounded exact argv list.")
    file=Path(policy_file).absolute()
    try:
        resolved=file.parent.resolve(strict=True)/file.name
        if resolved.is_relative_to(Path(workspace).resolve()) or resolved.is_relative_to(Path(root).resolve()):
            raise TransportError("POLICY", "Policy file must be outside workspace and journal root.")
        policy = json_decode(_read_private(file,POLICY_MAX,"POLICY"))
    except (OSError,ValueError) as exc:
        raise TransportError("POLICY","Cannot read exact owner-private command policy.") from exc
    if not isinstance(policy,dict) or set(policy)!={"version","commands"} or type(policy["version"]) is not int or policy["version"]!=1 or not isinstance(policy["commands"],list):
        raise TransportError("POLICY","Exact command policy must use version 1 and commands arrays.")
    if not any(isinstance(c,list) and c==argv for c in policy["commands"]):
        raise TransportError("COMMAND_NOT_ALLOWED","Exact argv is not in the owner-private allowlist; no execution admitted.")
    if not Path(argv[0]).is_absolute():
        raise TransportError("COMMAND_NOT_ALLOWED","Absolute executable path is required.")
    try:
        exe=Path(argv[0]).resolve(strict=True)
        st=exe.stat()
        if (exe.name.lower() in FORBIDDEN_EXECUTABLE_NAMES or Path(argv[0]).name.lower() in FORBIDDEN_EXECUTABLE_NAMES
                or not stat.S_ISREG(st.st_mode) or (st.st_mode&0o022) or not os.access(exe,os.X_OK)
                or exe.is_relative_to(Path(workspace).resolve()) or exe.is_relative_to(Path(root).resolve())):
            raise TransportError("COMMAND_NOT_ALLOWED","Shells, privilege/network wrappers, workspace-local or writable/non-executables are not admitted.")
    except OSError as exc:
        raise TransportError("COMMAND_NOT_ALLOWED","Allowlisted executable unavailable.") from exc
    # No shell=True, no PATH selection; resolve executable to avoid launch via
    # a subsequently replaced symlink. Trust the owner's selected executable.
    return str(exe)


def _identity(run_uid,run_gid,synthetic_same_uid):
    if synthetic_same_uid:
        if run_uid is not None or run_gid is not None:
            raise TransportError("EXECUTION_IDENTITY","Choose either isolated execution identity or explicitly synthetic same UID.")
        if os.geteuid()==0:
            raise TransportError("EXECUTION_IDENTITY","Refusing synthetic same-UID root execution.")
        return {},"synthetic_same_uid_not_isolated"
    if type(run_uid) is not int or type(run_gid) is not int or os.geteuid()!=0 or run_uid<=0 or run_gid<=0:
        raise TransportError("EXECUTION_IDENTITY","A privileged local supervisor must select a distinct non-root UID/GID, or use explicit trusted synthetic same-UID mode.")
    return {"user":run_uid,"group":run_gid,"extra_groups":[]},"distinct_nonroot_uid"


def _kill_owned(proc):
    """Only this invocation's still-live group leader may receive SIGKILL."""
    if proc.poll() is not None:
        return False
    try:
        if os.getpgid(proc.pid)!=proc.pid:
            return False
        os.killpg(proc.pid,signal.SIGKILL)
        return True
    except ProcessLookupError:
        return False


def _capture(proc, timeout, max_bytes):
    counts={"stdout_bytes":0,"stderr_bytes":0}
    selector=selectors.DefaultSelector()
    truncated=False; timed_out=False; output_complete=True
    start=time.monotonic(); deadline=start+timeout
    try:
        for stream,label in ((proc.stdout,"stdout_bytes"),(proc.stderr,"stderr_bytes")):
            os.set_blocking(stream.fileno(),False)
            selector.register(stream,selectors.EVENT_READ,label)
        # Poll both exit status and pipe EOF; if a descendant holds a pipe
        # after the direct child exits, stop waiting at the deadline.
        while selector.get_map() or proc.poll() is None:
            left=deadline-time.monotonic()
            if left<=0:
                timed_out=True; output_complete=False
                _kill_owned(proc)
                break
            if not selector.get_map():
                try: proc.wait(timeout=min(left,.05))
                except subprocess.TimeoutExpired: pass
                continue
            for key,_ in selector.select(min(left,.1)):
                try: chunk=os.read(key.fileobj.fileno(),min(65536,max(1,max_bytes-sum(counts.values()))))
                except BlockingIOError: continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                counts[key.data]+=len(chunk)
                if sum(counts.values())>=max_bytes:
                    truncated=True; output_complete=False; _kill_owned(proc)
                    break
            if truncated: break
        if proc.poll() is None:
            try: proc.wait(timeout=2)
            except subprocess.TimeoutExpired: output_complete=False
        code=proc.poll()
        return {**counts,"exit_code":code,"output_complete":output_complete,
                "output_limit_reached":truncated,"timed_out":timed_out,
                "duration_ms":round((time.monotonic()-start)*1000),
                "process_exit_observed":code is not None}
    finally:
        selector.close()
        for pipe in (proc.stdout,proc.stderr):
            if pipe: pipe.close()


def run(root, *, operation_id, kind, argv, policy_file, task_id=None, timeout=120,
        max_output_bytes=1024*1024, run_uid=None, run_gid=None, synthetic_same_uid=False):
    from .store import Journal
    from .privacy import open_workspace, PrivacyError
    if not isinstance(operation_id,str) or not IDENT.fullmatch(operation_id) or (task_id is not None and (not isinstance(task_id,str) or not IDENT.fullmatch(task_id))):
        raise TransportError("INVALID_ARGUMENT","Operation and task identities must be bounded opaque identifiers.")
    if kind not in {"tests","build","check","local"} or isinstance(timeout,bool) or not isinstance(timeout,(int,float)) or not .1<=timeout<=3600 or type(max_output_bytes) is not int or not 1024<=max_output_bytes<=64*1024*1024:
        raise TransportError("INVALID_ARGUMENT","Invalid command kind, timeout or output cap.")
    journal=Journal(root); config=journal.config()
    workspace=config["workspace_root"]
    exe=_validate(argv,policy_file,root,workspace)
    child_ids,identity=_identity(run_uid,run_gid,synthetic_same_uid)
    try:
        fd=open_workspace(workspace,config.get("workspace_identity"))
    except (OSError,PrivacyError) as exc:
        raise TransportError("WORKSPACE_CHANGED","Registered workspace is unavailable; no execution admitted.") from exc
    proc=None
    try:
        st=os.fstat(fd)
        if config.get("workspace_identity")!={"dev":st.st_dev,"ino":st.st_ino}:
            raise TransportError("WORKSPACE_CHANGED","Registered workspace identity changed; no execution admitted.")
        common={"operation_id":operation_id,"source":"execution","attribution":"observed"}
        if task_id is not None: common["task_id"]=task_id
        intent={**common,"event_id":uuid.uuid4().hex,"event_type":"EXECUTION_INTENT","status":"unknown",
                "summary":"Managed local process intent committed before launch.","details":{"kind":kind,"category":identity}}
        admitted=journal.begin_execution(intent)
        if not admitted.get("newly_recorded") or not admitted.get("dispatch_authorized"):
            raise TransportError("OPERATION_ALREADY_RECORDED","Operation already exists; inspect journal and external state. No execution or replay admitted.")
        try:
            # Anchor cwd to the verified opened workspace; pass only the
            # workspace directory FD, never journal/credential descriptors.
            # The child has a minimal environment, no owner tokens inherited.
            proc=subprocess.Popen([exe,*argv[1:]],executable=exe,cwd=f"/proc/self/fd/{fd}",
                env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","HOME":"/nonexistent","PYTHONNOUSERSITE":"1","PYTHONDONTWRITEBYTECODE":"1"},
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                shell=False,start_new_session=True,pass_fds=(fd,),**child_ids)
        except OSError:
            receipt={**common,"event_id":uuid.uuid4().hex,"event_type":"EXECUTION_FINISHED","status":"failed",
                "summary":"Managed local process launch failed; no process receipt.","details":{"kind":kind,"result":"launch_failed","failed":True}}
            journal.finish_execution(receipt)
            return {"operation_id":operation_id,"status":"failed","launch_failed":True,"exit_code":None}
        try:
            outcome=_capture(proc,timeout,max_output_bytes)
        except BaseException:
            # Preserve UNKNOWN; no fabricated receipt on observer/interruption
            # failure. Reattempting the same operation remains forbidden.
            _kill_owned(proc)
            try: proc.wait(timeout=2)
            except Exception: pass
            raise
        code=outcome["exit_code"]
        status="unknown" if code is None else ("completed" if code==0 and outcome["output_complete"] and not outcome["timed_out"] else "failed")
        receipt={**common,"event_id":uuid.uuid4().hex,"event_type":"EXECUTION_FINISHED","status":status,
            "summary":"Managed local process exit observed." if code is not None else "Managed local process outcome remains uncertain.",
            "details":{"kind":kind,"exit_code":outcome["exit_code"],"output_count":outcome["stdout_bytes"]+outcome["stderr_bytes"],"truncated":not outcome["output_complete"],"timed_out":outcome["timed_out"],"duration_ms":outcome["duration_ms"],"result":"process_exit_observed" if code is not None else "unobserved"}}
        journal.finish_execution(receipt)
        return {"operation_id":operation_id,"status":status,**outcome,"raw_output_retained":False,
                "execution_identity":identity,"external_effect_proven":False}
    finally:
        os.close(fd)
