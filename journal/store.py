"""Per-workspace local journal and deterministic recovery projections.

Journal's direct Python methods are trusted service-account entry points, not
an ACL for adversarial same-UID callers. Authenticated transports must only
expose :meth:`Journal.call`, with the principal verified by that transport.
Never store raw source/file contents, shell arguments, command output, or
hidden model reasoning. Integrity hashes detect damage, not owner tampering.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import uuid
from typing import Any

from uam.store import StoreError
from .privacy import secret_like, builtin_ignored

SCHEMA_VERSION = 1
MAX_BATCH = 1000
MAX_RECORD = 16 * 1024
MAX_PAGE = 500
MAX_RESPONSE = 8 * 1024 * 1024
MAX_PATH = 1024
MAX_SNAPSHOT = 250_000
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
KIND = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")
SECRET = re.compile(r"(?i)(?:-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:sk|ghp|gho|ghu|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{16,}|uam1_[A-Za-z0-9_-]{43}|\bBearer\s+[A-Za-z0-9._~+/-]{16,}|\b(?:password|passwd|api[_ -]?key|access[_ -]?token|client[_ -]?secret|secret[_ -]?key|credential|cookie)\s*[:=]\s*['\"]?[^\s'\",;}{]{4,})")
SOURCES = {"filesystem", "git", "observer", "lifecycle", "managed_exec", "node", "owner", "client", "journal", "execution", "command", "wrapper", "hook", "mcp", "test", "execution_node"}
ATTRIBUTION = {"observed", "reconciled", "asserted", "unknown", "managed", "owner_confirmed", "agent_asserted", "system"}
STATUSES = {"started", "completed", "failed", "unknown", "pending", "blocked", "cancelled", "informational", "observed", "warning", "error", "in_progress", "skipped"}
PRIVACY = {"project", "owner", "private"}
# Defense in depth: the scanner is the primary pre-read boundary. The store
# rejects these path segments even when called from a misconfigured scanner.
EXCLUDED_SEGMENTS = {".git", ".ssh", ".aws", ".gnupg", ".kube", ".config", ".cache", ".npmrc", ".netrc", ".pypirc", ".docker", ".secrets", "secrets", "credentials", "cookies", "node_modules", "__pycache__", ".venv", "venv", "build", "dist", "target", ".uamignore", ".uam"}
SENSITIVE_NAMES = re.compile(r"(?i)(?:^\.env(?:$|[._-])|(?:^|[._-])(?:secret|credentials?|tokens?|cookies?|auth(?:entication)?|private[_-]?key)(?:$|[._-])|^(?:id_rsa|id_ed25519|id_dsa|id_ecdsa)(?:$|\.)|\.(?:pem|key|p12|pfx|kdbx|keystore)$)")
# Free-form nested payloads are intentionally not supported. These metadata
# keys may be extended in a future schema version using a reviewed allowlist.
DETAIL_KEYS = {"path", "old_path", "new_path", "sha256", "old_sha256", "new_sha256", "size", "old_size", "new_size", "mode", "old_mode", "new_mode", "mtime_ns", "dev", "ino", "head", "old_head", "new_head", "branch", "old_branch", "new_branch", "dirty", "old_dirty", "new_dirty", "status_digest", "old_status_digest", "new_status_digest", "merge", "rebase", "old_merge", "new_merge", "old_rebase", "new_rebase", "complete", "gap", "reason", "omissions", "count", "created", "modified", "deleted", "renamed", "discovered", "removed", "changed", "unchanged", "from_seq", "through_seq", "retained_from", "elapsed_ms", "duration_ms", "exit_code", "returncode", "signal", "tool", "tool_name", "command_kind", "test_kind", "tests_passed", "tests_failed", "error_code", "error_level", "result", "label", "kind", "category", "policy_digest", "workspace_identity", "task_status", "revision", "status", "previous_session_id", "note", "artifact_kind", "failed", "timeout", "timed_out", "truncated", "input_count", "output_count", "bytes", "observed", "correlation_id", "risk", "execution_id", "phase", "profile", "model", "provider", "source_id", "approved", "approval_id", "index_digest", "old_index_digest", "new_index_digest", "detached", "old_detached", "new_detached", "present", "old_present", "new_present", "size_bytes", "stdout_bytes", "stderr_bytes", "input_bytes", "output_bytes", "operation_kind", "observed_files", "watcher"}
RAW_FORBIDDEN = re.compile(r"(?i)(?:^|[_-])(?:raw|content|stdout|stderr|argv|args|password|token|credential|cookie|secret|traceback|prompt|reasoning|output_text|diff_text|environment|env)(?:$|[_-])")

SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE binding(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);
CREATE TABLE grants(principal TEXT NOT NULL,permission TEXT NOT NULL CHECK(permission IN('read','write')),PRIMARY KEY(principal,permission));
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL UNIQUE,
 event_type TEXT NOT NULL,source TEXT NOT NULL,attribution TEXT NOT NULL,status TEXT NOT NULL,
 task_id TEXT,session_id TEXT,agent_id TEXT,operation_id TEXT,parent_event_id TEXT,
 privacy_class TEXT NOT NULL,summary TEXT NOT NULL,timestamp TEXT NOT NULL,state_epoch INTEGER NOT NULL,
 details TEXT NOT NULL,artifact_refs TEXT NOT NULL,prev_hash TEXT NOT NULL,event_hash TEXT NOT NULL);
CREATE INDEX events_type ON events(event_type,seq);
CREATE INDEX events_task ON events(task_id,seq);
CREATE INDEX events_agent ON events(agent_id,seq);
CREATE INDEX events_status ON events(status,seq);
CREATE INDEX events_operation ON events(operation_id,seq);
CREATE INDEX events_session ON events(session_id,seq);
CREATE INDEX events_time ON events(timestamp,seq);
CREATE VIRTUAL TABLE events_fts USING fts5(summary,event_type,metadata,tokenize='unicode61');
CREATE TABLE dedup(event_id TEXT PRIMARY KEY,payload_sha256 TEXT NOT NULL,seq INTEGER NOT NULL);
CREATE TABLE files(path TEXT PRIMARY KEY,body TEXT NOT NULL,last_seq INTEGER NOT NULL);
CREATE TABLE scan_receipts(event_id TEXT PRIMARY KEY,payload_sha256 TEXT NOT NULL,state_epoch INTEGER NOT NULL,latest_seq INTEGER NOT NULL);
CREATE TABLE operation_identities(operation_id TEXT PRIMARY KEY,open_seq INTEGER NOT NULL);
CREATE TABLE managed_intents(operation_id TEXT PRIMARY KEY,event_id TEXT NOT NULL,seq INTEGER NOT NULL);
CREATE TABLE operations(operation_id TEXT PRIMARY KEY,open_seq INTEGER NOT NULL,latest_seq INTEGER NOT NULL,
 state TEXT NOT NULL,source TEXT NOT NULL,attribution TEXT NOT NULL,agent_id TEXT,task_id TEXT,privacy_class TEXT NOT NULL,
 conflict INTEGER NOT NULL DEFAULT 0);
CREATE TABLE intake_identities(task_id TEXT PRIMARY KEY,last_seq INTEGER NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE intake(task_id TEXT PRIMARY KEY,body TEXT NOT NULL,last_seq INTEGER NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE task_state(task_id TEXT PRIMARY KEY,status TEXT NOT NULL,last_seq INTEGER NOT NULL,
 attribution TEXT NOT NULL,agent_id TEXT,privacy_class TEXT NOT NULL);
PRAGMA user_version=1;
"""


def fail(code: str, message: str, **details: Any):
    raise StoreError(code, message, details)


def canonical(obj: Any) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        fail("INVALID_ARGUMENT", "Non-JSON journal payload")


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def text(value: Any, label: str, maximum=1024, empty=False) -> str:
    if not isinstance(value, str) or (not empty and not value.strip()):
        fail("INVALID_ARGUMENT", f"Invalid {label}")
    try:
        valid = len(value.encode("utf-8")) <= maximum
    except UnicodeError:
        valid = False
    if not valid or any(ord(c)<32 and c not in "\t\n" for c in value) or "\x7f" in value:
        fail("INVALID_ARGUMENT", f"Invalid or oversized {label}")
    if SECRET.search(value) or secret_like(value):
        fail("SECRET_REJECTED", "Recognizable credential-like string rejected; contents not logged")
    return value


def ident(v: Any, label="id", nullable=False):
    if v is None and nullable:
        return None
    if not isinstance(v, str) or not ID.fullmatch(v) or SECRET.search(v) or secret_like(v):
        fail("INVALID_ARGUMENT", f"Invalid {label}")
    return v


def number(v: Any, label="number", low=0, high=2**63-1):
    if type(v) is not int or not low<=v<=high:
        fail("INVALID_ARGUMENT", f"Invalid {label}")
    return v


def path_ok(path: Any) -> str:
    path = text(path,"relative path",MAX_PATH)
    p = PurePosixPath(path)
    if p.is_absolute() or path!=p.as_posix() or not p.parts or "." in p.parts or ".." in p.parts or "\\" in path or any(ord(c)<32 for c in path):
        fail("INVALID_ARGUMENT", "Path must be a canonical relative workspace path")
    if builtin_ignored(path): fail("PRIVACY_EXCLUDED", "Sensitive or excluded path rejected; path not logged")
    for component in p.parts:
        if component.casefold() in EXCLUDED_SEGMENTS or SENSITIVE_NAMES.search(component):
            fail("PRIVACY_EXCLUDED", "Sensitive or excluded path rejected; path not logged")
    return path


def _enum(value, allowed, label):
    if not isinstance(value,str) or value not in allowed:
        fail("INVALID_ARGUMENT", f"Invalid {label}")
    return value


def _keys(args, required=(), optional=()):
    if not isinstance(args,dict) or set(required)-args.keys() or args.keys()-(set(required)|set(optional)):
        fail("INVALID_ARGUMENT", "Missing or unexpected parameters", required=sorted(required), optional=sorted(optional))


def safe_details(value: Any) -> dict:
    if not isinstance(value,dict) or len(value)>64:
        fail("INVALID_ARGUMENT", "Expected limited metadata object")
    result={}
    for key,v in value.items():
        if not isinstance(key,str) or key not in DETAIL_KEYS or (RAW_FORBIDDEN.search(key) and key not in {"stdout_bytes","stderr_bytes","input_bytes","output_bytes"}):
            fail("PRIVACY_EXCLUDED", "Unsupported/raw metadata field refused; contents not logged")
        if key in {"stdout_bytes","stderr_bytes","input_bytes","output_bytes"}: result[key]=number(v,key)
        elif key in {"path","old_path","new_path"}:
            if v is None: result[key]=None
            else: result[key]=path_ok(v)
        elif key.endswith("sha256") or key.endswith("digest") or key in {"head","old_head","new_head"}:
            if v is None: result[key]=None
            elif not isinstance(v,str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})" if key in {"head","old_head","new_head"} else r"[0-9a-f]{64}",v):
                fail("INVALID_ARGUMENT", "Invalid digest metadata")
            else: result[key]=v
        elif key in {"omissions","workspace_identity"}:
            if not isinstance(v,dict) or len(v)>32:
                fail("INVALID_ARGUMENT", "Invalid count metadata")
            result[key]={ident(k,"count category"):number(n,"count") for k,n in v.items()}
        elif isinstance(v,str): result[key]=text(v,"metadata",512,True)
        elif v is None or type(v) is bool: result[key]=v
        elif type(v) is int: result[key]=number(v,"metadata",-2**31,2**63-1)
        else: fail("INVALID_ARGUMENT", "Only bounded scalar metadata and counts are accepted")
    return result


def safe_git(git):
    if git is None: return None
    if not isinstance(git,dict): fail("INVALID_ARGUMENT", "Git state must be metadata object or null")
    return safe_details(git)


def file_record(record):
    _keys(record,{"sha256","size"},{"mode","mtime_ns","dev","ino"})
    if not isinstance(record["sha256"],str) or not SHA.fullmatch(record["sha256"]):
        fail("INVALID_ARGUMENT", "Invalid file digest")
    out={"sha256":record["sha256"],"size":number(record["size"],"size")}
    for k in ("mode","mtime_ns","dev","ino"):
        if k in record: out[k]=number(record[k],k,0,0o7777 if k=="mode" else 2**63-1)
    return out


def _budget(value,args,route):
    limit=number(args.get("max_bytes",MAX_RESPONSE),"max_bytes",1,MAX_RESPONSE)
    size=len(canonical(value).encode("utf-8"))
    if size>limit: fail("CORE_BUDGET","Mandatory context exceeds byte budget; no partial response",required_bytes=size,max_bytes=limit,recovery=route)
    return value


class Journal:
    def __init__(self, root: str|Path, *, create=False, config: dict|None=None):
        self.root=Path(root).absolute()
        self.path=self.root/"journal.sqlite3"
        if create:
            self._create(config)
        try:
            st=self.root.lstat(); db=self.path.lstat()
        except OSError:
            fail("NOT_INITIALIZED","Journal does not exist")
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)&0o077:
            fail("PRIVATE_ROOT","Journal root must be a private real directory owned by service UID")
        if not stat.S_ISREG(db.st_mode) or db.st_uid!=os.geteuid() or stat.S_IMODE(db.st_mode)&0o077 or db.st_nlink!=1:
            fail("PRIVATE_ROOT","Journal DB must be a private regular file owned by service UID")
        with self.db() as c:
            if c.execute("PRAGMA user_version").fetchone()[0]!=SCHEMA_VERSION:
                fail("SCHEMA_MISMATCH","Unsupported journal schema")
            if not c.execute("SELECT 1 FROM binding WHERE id=1").fetchone():
                fail("CORRUPT","Journal binding is missing")

    def _create(self,config):
        _keys(config,{"project_id","workspace_id","device_id","workspace_root"},{"project_name","description","device_name","os","workspace_identity","journal_id"})
        data={k:ident(config[k],k) for k in ("project_id","workspace_id","device_id")}
        work=Path(config["workspace_root"])
        if not work.is_absolute(): fail("INVALID_ARGUMENT","Workspace root must be absolute")
        try:
            ws=work.lstat()
            if work.resolve(strict=True)!=work or not stat.S_ISDIR(ws.st_mode):
                fail("WORKSPACE_ROOT","Workspace must be a canonical real directory")
            dest=self.root.resolve(strict=False)
        except OSError:
            fail("WORKSPACE_ROOT","Workspace unavailable")
        # Never put journal inside (or around) the observed workspace.
        if dest==work or work in dest.parents or dest in work.parents:
            fail("WORKSPACE_ROOT","Journal directory must be outside workspace")
        if self.root!=dest: fail("PRIVATE_ROOT","Journal root cannot traverse symlinks")
        data["workspace_root"]=text(str(work),"workspace root",4096)
        identity={"dev":ws.st_dev,"ino":ws.st_ino}
        if config.get("workspace_identity", identity)!=identity: fail("WORKSPACE_ROOT","Workspace identity mismatch")
        data["workspace_identity"]=identity
        data["journal_id"]=ident(config.get("journal_id",uuid.uuid4().hex))
        for k in ("project_name","description","device_name","os"):
            if k in config: data[k]=text(config[k],k,1024,True)
        if self.root.exists():
            st=self.root.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)&0o077 or any(self.root.iterdir()):
                fail("ROOT_NOT_EMPTY","Initialization requires empty private root")
        else: self.root.mkdir(mode=0o700,parents=False)
        try:
            fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600); os.close(fd)
        except OSError: fail("CONFLICT","Journal database already exists or could not be created")
        with self.db(write=True) as c:
            c.executescript("BEGIN IMMEDIATE;\n"+SCHEMA)
            c.execute("INSERT INTO binding VALUES(1,?)",(canonical(data),))
            meta={"state_epoch":"0","git":"null","last_complete":"0","session_open":"null","latest_seq":"0","latest_hash":"0"*64,"floor_seq":"0","floor_hash":"0"*64,"gap_since_complete":"0","retained_gaps":"0","last_scan":"null","binding_hash":digest(data),"snapshot_hash":digest({"files":{},"git":None})}
            c.executemany("INSERT INTO meta VALUES(?,?)",meta.items())
            self._insert(c,self._normal({"event_id":uuid.uuid4().hex,"event_type":"JOURNAL_INITIALIZED","source":"journal","attribution":"observed","status":"completed","summary":"Local project journal initialized"}),0)

    @contextmanager
    def db(self,write=False):
        c=None
        try:
            c=sqlite3.connect(self.path.as_uri()+"?mode=rw",uri=True,timeout=10)
            c.row_factory=sqlite3.Row
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA synchronous=FULL")
            if c.execute("PRAGMA journal_mode").fetchone()[0].lower()!="delete":
                fail("STORAGE_ERROR","Expected rollback journal (DELETE)")
            if write: c.execute("BEGIN IMMEDIATE")
            else: c.execute("BEGIN")
            yield c
            c.commit()
        except sqlite3.Error as exc:
            if c is not None: c.rollback()
            code=getattr(exc,"sqlite_errorcode",0)&0xff
            if code==sqlite3.SQLITE_FULL: fail("STORAGE_FULL","Journal disk full; no successful capture; reconcile after freeing space")
            if code in {sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED}: fail("BUSY","Journal busy; retry with fresh baseline")
            if code in {sqlite3.SQLITE_CORRUPT,sqlite3.SQLITE_NOTADB}: fail("CORRUPT","Journal DB damaged; stop and inspect before restart")
            fail("STORAGE_ERROR","Journal transaction failed; capture not confirmed")
        finally:
            if c is not None: c.close()

    def _meta(self,c,key):
        row=c.execute("SELECT value FROM meta WHERE key=?",(key,)).fetchone()
        if row is None: fail("CORRUPT","Missing journal metadata")
        return row[0]

    def _set(self,c,key,value):
        c.execute("UPDATE meta SET value=? WHERE key=?",(str(value),key))

    def _config(self,c):
        try:
            r=c.execute("SELECT body FROM binding WHERE id=1").fetchone()
            if r is None: fail("CORRUPT","Journal binding is missing")
            value=json.loads(r[0])
            if digest(value)!=self._meta(c,"binding_hash"): fail("CORRUPT","Journal binding digest mismatch")
            return value
        except (ValueError,TypeError,KeyError,UnicodeError): fail("CORRUPT","Malformed journal binding")

    def config(self):
        with self.db() as c: return self._config(c)

    def _state(self,c):
        return {"state_epoch":int(self._meta(c,"state_epoch")),"files":{r[0]:json.loads(r[1]) for r in c.execute("SELECT path,body FROM files ORDER BY path")},"git":json.loads(self._meta(c,"git")),"session_open":json.loads(self._meta(c,"session_open")),"latest_seq":int(self._meta(c,"latest_seq")),"last_complete":self._meta(c,"last_complete")=="1","gap_since_complete":self._meta(c,"gap_since_complete")=="1"}

    def _checked_state(self,c):
        try:
            state=self._state(c)
            if digest({"files":state["files"],"git":state["git"]})!=self._meta(c,"snapshot_hash"): fail("CORRUPT","Materialized snapshot digest mismatch; stop and inspect before continuing")
            return state
        except (ValueError,TypeError,KeyError,UnicodeError):fail("CORRUPT","Malformed journal snapshot")

    def state(self):
        with self.db() as c: return self._checked_state(c)

    def _normal(self,event):
        required={"event_id","event_type","source","attribution","status","summary"}
        optional={"task_id","session_id","agent_id","operation_id","parent_event_id","details","artifact_refs","privacy_class"}
        _keys(event,required,optional)
        kind=event["event_type"]
        if not isinstance(kind,str) or not KIND.fullmatch(kind) or secret_like(kind): fail("INVALID_ARGUMENT","Invalid event type")
        out={"event_id":ident(event["event_id"],"event id"),"event_type":kind,"source":_enum(event["source"],SOURCES,"source"),"attribution":_enum(event["attribution"],ATTRIBUTION,"attribution"),"status":_enum(event["status"],STATUSES,"status"),"summary":text(event["summary"],"summary",1024),"privacy_class":_enum(event.get("privacy_class","project"),PRIVACY,"privacy class"),"details":safe_details(event.get("details",{}))}
        for k in ("task_id","session_id","agent_id","operation_id","parent_event_id"): out[k]=ident(event.get(k),k,True)
        refs=event.get("artifact_refs",[])
        if not isinstance(refs,list) or len(refs)>32: fail("INVALID_ARGUMENT","Invalid artifact references")
        out["artifact_refs"]=[]
        for item in refs:
            if isinstance(item,str):
                if SHA.fullmatch(item): out["artifact_refs"].append(item)
                else: out["artifact_refs"].append(path_ok(item))
            elif isinstance(item,dict): out["artifact_refs"].append(safe_details(item))
            else: fail("INVALID_ARGUMENT","Invalid artifact reference")
        if len(canonical(out).encode("utf-8"))>MAX_RECORD: fail("TOO_LARGE","Journal event too large")
        return out

    def _insert(self,c,ev,epoch):
        ev_digest=digest(ev)
        existing=c.execute("SELECT payload_sha256,seq FROM dedup WHERE event_id=?",(ev["event_id"],)).fetchone()
        if existing:
            if ev_digest!=existing[0]: fail("CONFLICT","Event ID reused with different payload")
            return int(existing[1]),False
        if ev["parent_event_id"] is not None:
            parent=c.execute("SELECT seq FROM dedup WHERE event_id=?",(ev["parent_event_id"],)).fetchone()
            if not parent: fail("INVALID_ARGUMENT","Parent event is not in this journal")
            if ev["privacy_class"]=="project":
                visible=c.execute("SELECT 1 FROM events WHERE event_id=? AND privacy_class='project'",(ev["parent_event_id"],)).fetchone()
                if visible is None: fail("NOT_FOUND_OR_DENIED","Parent event unavailable in requested disclosure scope")
        timestamp=utc(); prev=self._meta(c,"latest_hash"); last=int(self._meta(c,"latest_seq")); seq=last+1
        h=digest({"seq":seq,"state_epoch":epoch,"timestamp":timestamp,"prev_hash":prev,"event":ev})
        columns=(seq,ev["event_id"],ev["event_type"],ev["source"],ev["attribution"],ev["status"],ev["task_id"],ev["session_id"],ev["agent_id"],ev["operation_id"],ev["parent_event_id"],ev["privacy_class"],ev["summary"],timestamp,epoch,canonical(ev["details"]),canonical(ev["artifact_refs"]),prev,h)
        c.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",columns)
        c.execute("INSERT INTO dedup VALUES(?,?,?)",(ev["event_id"],ev_digest,seq))
        c.execute("INSERT INTO events_fts(rowid,summary,event_type,metadata) VALUES(?,?,?,?)",(seq,ev["summary"],ev["event_type"],canonical(ev["details"])))
        self._set(c,"latest_seq",seq); self._set(c,"latest_hash",h)
        self._operation(c,ev,seq)
        if ev["task_id"] and ev["event_type"] in {"TASK_RECEIVED","TASK_STARTED","TASK_STATE","TASK_BLOCKED","TASK_COMPLETED","TASK_FAILED","TASK_UPDATED","TASK_STATUS"}:
            status=ev["details"].get("task_status",ev["status"])
            if status in {"started","active","in_progress","pending","blocked","completed","failed","unknown","cancelled","deferred"}:
                # Explicit events, not inferred file intent; conflicting/weak assertions remain labeled.
                old=c.execute("SELECT attribution,privacy_class FROM task_state WHERE task_id=?",(ev["task_id"],)).fetchone()
                if old is None or (old[0] in {"asserted","agent_asserted"} or ev["attribution"] not in {"asserted","agent_asserted"}) and (old[1]=="project" or ev["privacy_class"]!="project"):
                    c.execute("INSERT INTO task_state VALUES(?,?,?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET status=excluded.status,last_seq=excluded.last_seq,attribution=excluded.attribution,agent_id=excluded.agent_id,privacy_class=excluded.privacy_class",(ev["task_id"],status,seq,ev["attribution"],ev["agent_id"],ev["privacy_class"]))
        if ev["attribution"] not in {"asserted","agent_asserted"} and ev["event_type"] in {"OBSERVATION_GAP","JOURNAL_GAP","QUEUE_OVERFLOW","OBSERVER_RESTARTED"}: self._set(c,"gap_since_complete","1")
        return seq,True

    def _operation(self,c,e,seq):
        op=e["operation_id"]
        if not op or e["event_type"].startswith(("FILE_","GIT_","SNAPSHOT_","JOURNAL_","OBSERVATION_")): return
        status=e["status"]
        if status not in {"started","pending","unknown","in_progress","completed","failed","error","cancelled"}: return
        old=c.execute("SELECT * FROM operations WHERE operation_id=?",(op,)).fetchone()
        state="unknown" if status in {"started","pending","unknown","in_progress"} else "failed" if status=="error" else status
        if old is None:
            if c.execute("SELECT 1 FROM operation_identities WHERE operation_id=?",(op,)).fetchone(): fail("CORRUPT","Operation identity missing its retained projection")
            c.execute("INSERT INTO operation_identities VALUES(?,?)",(op,seq))
            # Terminal without start can be observed but not correlated to a full operation.
            conflict=int(state!="unknown")
            c.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?)",(op,seq,seq,state,e["source"],e["attribution"],e["agent_id"],e["task_id"],e["privacy_class"],conflict))
            return
        if old["privacy_class"]!="project" and e["privacy_class"]=="project": return
        same=(old["source"],old["attribution"],old["agent_id"],old["task_id"],old["privacy_class"])==(e["source"],e["attribution"],e["agent_id"],e["task_id"],e["privacy_class"])
        if not same or (old["state"]!="unknown" and state!=old["state"]):
            # Keep original observed state and explicit conflict flag. An assertion
            # cannot settle a managed operation with stronger provenance.
            if same or old["privacy_class"]==e["privacy_class"]:
                c.execute("UPDATE operations SET conflict=1 WHERE operation_id=?",(op,))
            return
        c.execute("UPDATE operations SET state=?,latest_seq=? WHERE operation_id=?",(state,seq,op))

    def _append_in_tx(self,c,events):
        if not isinstance(events,list) or not events or len(events)>MAX_BATCH: fail("INVALID_ARGUMENT","Append requires 1..1000 events")
        parsed=[self._normal(ev) for ev in events]
        epoch=int(self._meta(c,"state_epoch")); added=0; seqs=[]
        for event in parsed:
            seq,new=self._insert(c,event,epoch+1); seqs.append(seq)
            if new: epoch+=1;added+=1
        self._set(c,"state_epoch",epoch)
        return {"accepted":added,"duplicates":len(events)-added,"sequences":seqs,"state_epoch":epoch,"latest_seq":int(self._meta(c,"latest_seq"))}

    def append(self,events):
        """Trusted observer/owner/local controlled-execution path."""
        with self.db(write=True) as c: return self._append_in_tx(c,events)

    def start_session(self,session_id):
        session_id=ident(session_id,"session id")
        with self.db(write=True) as c:
            prev=json.loads(self._meta(c,"session_open")); ev=[]
            # Any restart has an unobserved interval, even previously graceful stop.
            if self._meta(c,"last_complete")=="1" or prev:
                ev.append({"event_id":uuid.uuid4().hex,"event_type":"OBSERVATION_GAP","source":"observer","attribution":"unknown","status":"unknown","summary":"Observation unavailable between observer sessions","session_id":session_id,"details":{"previous_session_id":prev}})
            ev.append({"event_id":uuid.uuid4().hex,"event_type":"SESSION_STARTED","source":"observer","attribution":"observed","status":"started","summary":"Observer session started","session_id":session_id})
            result=self._append_in_tx(c,ev);self._set(c,"session_open",canonical(session_id));result["gap"]=len(ev)>1;return result

    def stop_session(self,session_id):
        session_id=ident(session_id,"session id")
        with self.db(write=True) as c:
            if json.loads(self._meta(c,"session_open"))!=session_id: fail("CONFLICT","Observer session identity changed")
            result=self._append_in_tx(c,[{"event_id":uuid.uuid4().hex,"event_type":"SESSION_STOPPED","source":"observer","attribution":"observed","status":"completed","summary":"Observer session stopped","session_id":session_id}]); self._set(c,"session_open","null"); self._set(c,"gap_since_complete","1"); return result

    def reconcile(self, files, git=None, *, source="filesystem", reason="poll", complete=True,gap=False,event_id=None,expected_epoch=None,omissions=None,session_id=None,redacted_paths=None):
        """Atomic snapshot reconciliation. No delete inferred from incomplete scan."""
        if not isinstance(files,dict) or len(files)>MAX_SNAPSHOT: fail("TOO_LARGE","Snapshot too large")
        if type(complete) is not bool or type(gap) is not bool: fail("INVALID_ARGUMENT","Invalid scan status")
        source=_enum(source,SOURCES,"source"); reason=text(reason,"reason",256); session_id=ident(session_id,"session id",True)
        scanid=ident(event_id or uuid.uuid4().hex,"scan id"); git=safe_git(git)
        omissions=safe_details({"omissions":omissions or {}})["omissions"]
        cleaned={path_ok(path):file_record(rec) for path,rec in files.items()}
        if redacted_paths is None: redacted_paths=[]
        if not isinstance(redacted_paths,(list,tuple,set)) or any(not isinstance(p,str) for p in redacted_paths) or len(redacted_paths)>MAX_SNAPSHOT: fail("INVALID_ARGUMENT","Invalid privacy tombstone paths")
        redacted_paths=sorted(set(redacted_paths))
        if any(p in cleaned for p in redacted_paths): fail("CONFLICT","Privacy tombstone and visible snapshot conflict")
        receipt=digest({"files":cleaned,"git":git,"source":source,"reason":reason,"complete":complete,"gap":gap,"omissions":omissions,"session_id":session_id,"redacted_paths":redacted_paths})
        with self.db(write=True) as c:
            self._checked_state(c)
            old=c.execute("SELECT * FROM scan_receipts WHERE event_id=?",(scanid,)).fetchone()
            if old:
                if old["payload_sha256"]!=receipt: fail("CONFLICT","Scan ID reused with different snapshot")
                return {"duplicate":True,"changed":0,"state_epoch":old["state_epoch"],"latest_seq":old["latest_seq"],"complete":complete}
            epoch=int(self._meta(c,"state_epoch"))
            if expected_epoch is not None and number(expected_epoch,"expected epoch")!=epoch: fail("STALE_EPOCH","Journal changed; rescan before writing snapshot",current_epoch=epoch)
            if session_id is not None and json.loads(self._meta(c,"session_open"))!=session_id: fail("CONFLICT","Observer session changed")
            initial=self._meta(c,"last_complete")!="1"; had_gap=gap or bool(redacted_paths) or self._meta(c,"gap_since_complete")=="1"
            attributed="reconciled" if had_gap else "observed"
            changed=0; stats={"created":0,"modified":0,"deleted":0,"renamed":0,"discovered":0}
            def emit(kind,summary,details=None,status="completed",attr=attributed):
                nonlocal epoch
                # Deterministic ID per unique scan + monotonic local event ordinal.
                key=hashlib.sha256((scanid+":"+str(epoch)).encode()).hexdigest()
                ev=self._normal({"event_id":key,"event_type":kind,"source":source,"attribution":attr,"status":status,"summary":summary,"operation_id":scanid,"session_id":session_id,"details":details or {}})
                epoch+=1;seq,_=self._insert(c,ev,epoch);return seq
            if redacted_paths:
                # Only previous known safe baseline paths can be tombstoned;
                # log aggregate count, never path or content of newly excluded data.
                known={r[0] for r in c.execute("SELECT path FROM files")}
                if any(p not in known for p in redacted_paths): fail("INVALID_ARGUMENT","Privacy tombstone must refer to previous baseline")
                c.executemany("DELETE FROM files WHERE path=?",[(p,) for p in redacted_paths]);changed+=len(redacted_paths)
                emit("PRIVACY_REDACTED","Previously visible entries removed from current baseline due to privacy policy",{"count":len(redacted_paths)},"informational","reconciled")
                current={r[0]:json.loads(r[1]) for r in c.execute("SELECT path,body FROM files")}
                self._set(c,"snapshot_hash",digest({"files":current,"git":json.loads(self._meta(c,"git"))}))
            previous_scan=json.loads(self._meta(c,"last_scan"))
            ongoing_same_gap=(not complete and not redacted_paths and self._meta(c,"gap_since_complete")=="1" and isinstance(previous_scan,dict) and previous_scan.get("complete") is False and previous_scan.get("reason")==reason and previous_scan.get("omissions")==omissions and previous_scan.get("session_id")==session_id)
            if (gap or redacted_paths or not complete) and not ongoing_same_gap:
                emit("OBSERVATION_GAP","Observation incomplete; ordering and unseen effects unknown",{"reason":reason,"complete":complete,"omissions":omissions},"unknown","unknown")
            if not complete:
                self._set(c,"gap_since_complete","1")
            else:
                previous={r[0]:json.loads(r[1]) for r in c.execute("SELECT path,body FROM files")}
                removed=set(previous)-set(cleaned); added=set(cleaned)-set(previous)
                old_ids={}; new_ids={}
                def signature(r):
                    if "dev" in r and "ino" in r: return (r["dev"],r["ino"],r["sha256"],r["size"])
                    return None
                for p in removed:
                    s=signature(previous[p]);
                    if s is not None: old_ids.setdefault(s,[]).append(p)
                for p in added:
                    s=signature(cleaned[p]);
                    if s is not None: new_ids.setdefault(s,[]).append(p)
                # Hard-linked/multi-match paths never guessed as rename.
                renames=[]
                old_counts={};new_counts={}
                for r in previous.values():
                    sig=signature(r);old_counts[sig]=old_counts.get(sig,0)+1
                for r in cleaned.values():
                    sig=signature(r);new_counts[sig]=new_counts.get(sig,0)+1
                for k,v in old_ids.items():
                    if len(v)==1 and len(new_ids.get(k,[]))==1:
                        oldpath=v[0]; newpath=new_ids[k][0]
                        if old_counts[k]!=1 or new_counts[k]!=1: continue
                        renames.append((oldpath,newpath));removed.remove(oldpath);added.remove(newpath)
                for oldpath,newpath in sorted(renames):
                    record=cleaned[newpath]; seq=emit("FILE_RENAMED","File path changed (same unique inode and digest)",{"old_path":oldpath,"new_path":newpath,"sha256":record["sha256"],"size":record["size"]})
                    stats["renamed"]+=1; changed+=1;c.execute("DELETE FROM files WHERE path=?",(oldpath,));c.execute("INSERT INTO files VALUES(?,?,?)",(newpath,canonical(record),seq))
                for p in sorted(removed):
                    r=previous[p]; emit("FILE_REMOVED","File absent from complete allowed snapshot; deletion or exclusion not distinguished",{"path":p,"old_sha256":r["sha256"],"old_size":r["size"]});stats["deleted"]+=1;changed+=1;c.execute("DELETE FROM files WHERE path=?",(p,))
                for p in sorted(added):
                    r=cleaned[p]; kind="FILE_DISCOVERED" if initial else "FILE_CREATED"; seq=emit(kind,"File discovered in complete snapshot" if initial else "File newly present in allowed snapshot",{"path":p,"sha256":r["sha256"],"size":r["size"]});stats["discovered" if initial else "created"]+=1;changed+=1;c.execute("INSERT INTO files VALUES(?,?,?)",(p,canonical(r),seq))
                for p in sorted(set(previous)&set(cleaned)):
                    before=previous[p]; after=cleaned[p]
                    if before==after: continue
                    content=any(before.get(k)!=after.get(k) for k in ("sha256","size","mode"))
                    kind="FILE_MODIFIED" if content else "FILE_METADATA_CHANGED"
                    d={"path":p,"old_sha256":before["sha256"],"new_sha256":after["sha256"],"old_size":before["size"],"new_size":after["size"]}
                    if before.get("mode") is not None: d["old_mode"]=before["mode"]
                    if after.get("mode") is not None: d["new_mode"]=after["mode"]
                    seq=emit(kind,"Allowed file state changed",d); stats["modified"]+=1;changed+=1;c.execute("UPDATE files SET body=?,last_seq=? WHERE path=?",(canonical(after),seq,p))
                prev_git=json.loads(self._meta(c,"git"))
                if git!=prev_git:
                    # No claim of a merge/rebase/commit based on a snapshot alone.
                    fields={}
                    for p in ("head","branch","dirty","status_digest","merge","rebase","index_digest","detached","present"):
                        if isinstance(prev_git,dict) and p in prev_git: fields["old_"+p]=prev_git[p]
                        if isinstance(git,dict) and p in git: fields["new_"+p]=git[p]
                    emit("GIT_STATE_CHANGED","Observed Git metadata changed; command not inferred",fields)
                    self._set(c,"git",canonical(git));changed+=1
                # Emit snapshot boundary only if informative; no idle polling log spam.
                if changed or initial or had_gap:
                    emit("SNAPSHOT_RECONCILED","Allowed workspace snapshot reconciled",{**stats,"complete":True,"gap":had_gap,"omissions":omissions,"reason":reason})
                self._set(c,"last_complete","1");self._set(c,"gap_since_complete","0");self._set(c,"snapshot_hash",digest({"files":cleaned,"git":git}))
            self._set(c,"state_epoch",epoch)
            latest=int(self._meta(c,"latest_seq"))
            self._set(c,"last_scan",canonical({"timestamp":utc(),"complete":complete,"omissions":omissions,"reason":reason,"state_epoch":epoch,"latest_seq":latest,"files_seen":len(files),"session_id":session_id}))
            if event_id is not None: c.execute("INSERT INTO scan_receipts VALUES(?,?,?,?)",(scanid,receipt,epoch,latest))
            return {"duplicate":False,"changed":changed,"state_epoch":epoch,"latest_seq":latest,"complete":complete,"counts":stats,"gap":had_gap or not complete}

    def begin_execution(self,event):
        """Trusted managed operation intent; committed before any dispatch.

        Duplicate operation ID is never permission to rerun, including when
        its raw event was pruned. A failed intent transaction must not dispatch.
        """
        event=self._normal(event)
        if event["event_type"]!="EXECUTION_INTENT" or not event["operation_id"] or event["status"] not in {"unknown","started","pending"} or event["attribution"] not in {"observed","managed"}: fail("INVALID_ARGUMENT","Managed execution intent required")
        with self.db(write=True) as c:
            op=c.execute("SELECT * FROM operations WHERE operation_id=?",(event["operation_id"],)).fetchone()
            prior_intent=c.execute("SELECT 1 FROM managed_intents WHERE operation_id=?",(event["operation_id"],)).fetchone()
            if prior_intent and op is None: fail("CORRUPT","Managed intent projection missing; do not dispatch")
            if op:
                return {"newly_recorded":False,"dispatch_authorized":False,"state":op["state"],"operation_id":event["operation_id"],"latest_seq":op["latest_seq"]}
            # Reuse of an event ID, even after retention, cannot authorize dispatch.
            if c.execute("SELECT 1 FROM dedup WHERE event_id=?",(event["event_id"],)).fetchone(): fail("CONFLICT","Intent event ID already used")
            result=self._append_in_tx(c,[event]);c.execute("INSERT INTO managed_intents VALUES(?,?,?)",(event["operation_id"],event["event_id"],result["latest_seq"]));return {**result,"newly_recorded":True,"dispatch_authorized":True,"operation_id":event["operation_id"],"state":"unknown"}

    def finish_execution(self,event):
        event=self._normal(event)
        if event["event_type"] not in {"EXECUTION_FINISHED","EXECUTION_FAILED","EXECUTION_UNKNOWN"} or not event["operation_id"] or event["status"] not in {"completed","failed","error","unknown","cancelled"}: fail("INVALID_ARGUMENT","Managed execution result required")
        with self.db(write=True) as c:
            op=c.execute("SELECT * FROM operations WHERE operation_id=?",(event["operation_id"],)).fetchone()
            if op is None or any(op[k]!=event[k] for k in ("source","attribution","agent_id","task_id","privacy_class")): fail("CONFLICT","No exact matching managed intent")
            if op["state"]!="unknown":
                prior=c.execute("SELECT payload_sha256 FROM dedup WHERE event_id=?",(event["event_id"],)).fetchone()
                if prior is not None and prior[0]==digest(event): return {"accepted":0,"duplicates":1,"state":op["state"],"operation_id":event["operation_id"]}
                fail("CONFLICT","Managed operation already settled; do not overwrite result")
            result=self._append_in_tx(c,[event]); current=c.execute("SELECT * FROM operations WHERE operation_id=?",(event["operation_id"],)).fetchone();return {**result,"state":current["state"],"operation_id":event["operation_id"]}

    def _allowed(self,c,principal,permission):
        if principal!="owner" and c.execute("SELECT 1 FROM grants WHERE principal=? AND permission=?",(principal,permission)).fetchone() is None: fail("NOT_FOUND_OR_DENIED","Journal action not available for requested permission")

    def _visibility(self, principal, prefix=""):
        return "1=1" if principal=="owner" else f"{prefix}privacy_class='project'"

    def _validated_event(self,c,r):
        try:
            event={k:r[k] for k in ("event_id","event_type","source","attribution","status","summary","task_id","session_id","agent_id","operation_id","parent_event_id","privacy_class")}
            event["details"]=json.loads(r["details"]);event["artifact_refs"]=json.loads(r["artifact_refs"])
            h=digest({"seq":r["seq"],"state_epoch":r["state_epoch"],"timestamp":r["timestamp"],"prev_hash":r["prev_hash"],"event":event})
            dedup=c.execute("SELECT payload_sha256,seq FROM dedup WHERE event_id=?",(r["event_id"],)).fetchone()
            if r["event_hash"]!=h or not dedup or dedup["seq"]!=r["seq"] or dedup["payload_sha256"]!=digest(event):
                fail("CORRUPT","Journal event integrity mismatch; recovery stopped",sequence=r["seq"])
            return event
        except (ValueError,TypeError,KeyError,UnicodeError):fail("CORRUPT","Malformed journal event; recovery stopped")

    def _event_row(self,c,r,binding,principal):
        self._validated_event(c,r)
        result=dict(r);result["schema_version"]=SCHEMA_VERSION
        for k in ("project_id","workspace_id","device_id","journal_id"): result[k]=binding[k]
        for k in ("details","artifact_refs"): result[k]=json.loads(result[k])
        result["sequence"]=result["seq"]
        if principal!="owner": result.pop("prev_hash",None)
        return result

    def _query(self,c,principal,args,*,types=None,failed=False):
        _keys(args,(),{"limit","after","before","event_type","type","task_id","agent_id","operation_id","session_id","status","since","until","error_level","query","max_bytes"})
        limit=number(args.get("limit",50),"limit",1,MAX_PAGE)
        clause=[self._visibility(principal,"e.")];values=[]; join="";order="e.seq DESC"
        if "query" in args:
            q=text(args["query"],"search query",512)
            # Match tokens, never interpolate arbitrary FTS query syntax.
            tokens=re.findall(r"[^\W_]+",q,re.UNICODE)[:32]
            if not tokens: fail("INVALID_ARGUMENT","Search query requires text tokens")
            join=" JOIN events_fts f ON f.rowid=e.seq";clause.append("events_fts MATCH ?");values.append(" OR ".join('"'+t+'"' for t in tokens))
        if "after" in args:
            clause.append("e.seq>?");values.append(number(args["after"],"after"));order="e.seq ASC"
        if "before" in args:
            clause.append("e.seq<?");values.append(number(args["before"],"before",1))
        for field in ("task_id","agent_id","operation_id","session_id"):
            if field in args: clause.append("e."+field+"=?");values.append(ident(args[field],field))
        if "event_type" in args or "type" in args:
            value=args.get("event_type",args.get("type"));
            if not isinstance(value,str) or not KIND.fullmatch(value) or secret_like(value): fail("INVALID_ARGUMENT","Invalid event type filter")
            clause.append("e.event_type=?");values.append(value)
        if "status" in args: clause.append("e.status=?");values.append(_enum(args["status"],STATUSES,"status"))
        for field,sign in (("since",">="),("until","<=")):
            if field in args: clause.append("e.timestamp"+sign+"?");values.append(text(args[field],field,64))
        if "error_level" in args:
            clause.append("json_extract(e.details,'$.error_level')=?");values.append(text(args["error_level"],"error level",32))
        if types=="file": clause.append("(e.event_type LIKE 'FILE\\_%' ESCAPE '\\' OR e.event_type='GIT_STATE_CHANGED')")
        if failed: clause.append("(e.status IN ('failed','error','blocked','warning','unknown') OR e.event_type LIKE '%ERROR%')")
        query="SELECT e.* FROM events e"+join+" WHERE "+" AND ".join(clause)+" ORDER BY "+order+" LIMIT ?";rows=c.execute(query,(*values,limit+1)).fetchall();more=len(rows)>limit;rows=rows[:limit]
        if order.endswith("DESC"): rows.reverse()
        binding=self._config(c);events=[self._event_row(c,r,binding,principal) for r in rows]
        floor=int(self._meta(c,"floor_seq"));latest=int(self._meta(c,"latest_seq"))
        result={"events":events,"latest_seq":latest,"retained_from":floor+1,"next_after":events[-1]["seq"] if events else args.get("after",latest),"next_before":events[0]["seq"] if events else None,"has_more":more,"history_pruned":floor>0,"requested_cursor_pruned":args.get("after",floor)<floor,"untrusted_event_content":True}
        return _budget(result,args,"journal/tail with smaller limit")

    def _public_config(self,c,principal):
        cfg=self._config(c)
        if principal!="owner":
            cfg={k:v for k,v in cfg.items() if k not in {"workspace_root","workspace_identity","device_name"}}
        return cfg

    def _intake_identity_mismatch(self,c):
        return c.execute("SELECT 1 FROM intake_identities i LEFT JOIN intake t ON t.task_id=i.task_id WHERE t.task_id IS NULL OR t.last_seq!=i.last_seq OR t.revision!=i.revision UNION ALL SELECT 1 FROM intake t LEFT JOIN intake_identities i ON i.task_id=t.task_id WHERE i.task_id IS NULL LIMIT 1").fetchone() is not None

    def _intakes(self,c):
        if self._intake_identity_mismatch(c):fail("CORRUPT","Task intake identity projection missing or altered")
        result=[]
        try:
            for r in c.execute("SELECT * FROM intake ORDER BY task_id"):
                body=json.loads(r["body"]);ev=c.execute("SELECT * FROM events WHERE seq=?",(r["last_seq"],)).fetchone()
                if ev is None or ev["task_id"]!=r["task_id"] or ev["event_type"] not in {"TASK_REGISTERED","TASK_REQUIREMENTS_CHANGED"} or ev["source"]!="owner" or ev["attribution"]!="owner_confirmed": fail("CORRUPT","Current intake authority evidence missing")
                normalized=self._validated_event(c,ev)
                if normalized["details"].get("sha256")!=digest(body) or normalized["details"].get("revision")!=r["revision"]: fail("CORRUPT","Task intake integrity mismatch")
                result.append({**body,"revision":r["revision"],"last_seq":r["last_seq"]})
            return result
        except (ValueError,TypeError,KeyError,UnicodeError):fail("CORRUPT","Malformed task intake")

    def _select_task(self,c):
        active=[t for t in self._intakes(c) if t["status"] in {"active","started","in_progress","pending","blocked"}]
        return {"active_task":active[0] if len(active)==1 else None,"task_selection":"unique" if len(active)==1 else ("ambiguous" if active else "unknown"),"task_candidates":[{"task_id":x["task_id"],"title":x["title"],"status":x["status"],"last_seq":x["last_seq"]} for x in active],"task_selection_basis":"explicit owner task intake only; filesystem observations do not reveal intent"}

    def _status(self,c,principal):
        return {"config":self._public_config(c,principal),"state_epoch":int(self._meta(c,"state_epoch")),"latest_seq":int(self._meta(c,"latest_seq")),"retained_from":int(self._meta(c,"floor_seq"))+1,"git":json.loads(self._meta(c,"git")),"files_count":c.execute("SELECT COUNT(*) FROM files").fetchone()[0],"session_open":json.loads(self._meta(c,"session_open")),"baseline_available":self._meta(c,"last_complete")=="1","gap_since_complete":self._meta(c,"gap_since_complete")=="1","last_scan":json.loads(self._meta(c,"last_scan")),"local_only":True,"observer_alive_proven":False,**self._select_task(c)}

    def _validate_operations(self,c):
        floor=int(self._meta(c,"floor_seq"));latest=int(self._meta(c,"latest_seq"))
        if c.execute("SELECT 1 FROM operation_identities i LEFT JOIN operations o ON o.operation_id=i.operation_id WHERE o.operation_id IS NULL OR o.open_seq!=i.open_seq UNION ALL SELECT 1 FROM operations o LEFT JOIN operation_identities i ON i.operation_id=o.operation_id WHERE i.operation_id IS NULL LIMIT 1").fetchone():fail("CORRUPT","Operation identity projection missing or altered; recovery stopped")
        if c.execute("SELECT 1 FROM managed_intents m LEFT JOIN operations o ON o.operation_id=m.operation_id WHERE o.operation_id IS NULL LIMIT 1").fetchone():fail("CORRUPT","Managed intent projection missing; recovery stopped")
        for op in c.execute("SELECT * FROM operations"):
            if op["state"] not in {"unknown","completed","failed","cancelled"} or op["open_seq"]>op["latest_seq"] or op["latest_seq"]>latest:fail("CORRUPT","Invalid operation projection")
            if op["open_seq"]>floor:
                opening=c.execute("SELECT * FROM events WHERE seq=?",(op["open_seq"],)).fetchone()
                if not opening or any(opening[k]!=op[k] for k in ("operation_id","source","attribution","agent_id","task_id","privacy_class")):fail("CORRUPT","Operation opening evidence inconsistent")
                self._validated_event(c,opening)
            elif op["state"]=="unknown" or op["conflict"]:fail("CORRUPT","Unresolved operation opening evidence pruned")
            if op["latest_seq"]<=floor:
                if op["state"]=="unknown" or op["conflict"]:fail("CORRUPT","Unresolved operation evidence pruned")
                continue
            ev=c.execute("SELECT * FROM events WHERE seq=?",(op["latest_seq"],)).fetchone()
            if not ev or any(ev[k]!=op[k] for k in ("operation_id","source","attribution","agent_id","task_id","privacy_class")):fail("CORRUPT","Operation projection evidence missing")
            self._validated_event(c,ev)
            state="unknown" if ev["status"] in {"started","pending","unknown","in_progress"} else "failed" if ev["status"]=="error" else ev["status"]
            if state!=op["state"]:fail("CORRUPT","Operation receipt projection inconsistent")

    def _unknown(self,c,principal):
        self._validate_operations(c)
        return [dict(r) for r in c.execute("SELECT * FROM operations WHERE (state='unknown' OR conflict=1) AND "+self._visibility(principal)+" ORDER BY open_seq")]

    def _recover(self,c,principal,args):
        self._checked_state(c)
        _keys(args,(),{"limit","after","max_bytes","file_after","file_limit"})
        limit=number(args.get("limit",50),"limit",1,MAX_PAGE);file_limit=number(args.get("file_limit",limit),"file limit",1,MAX_PAGE)
        file_after=args.get("file_after","")
        if file_after: path_ok(file_after)
        rows=c.execute("SELECT path,body,last_seq FROM files WHERE path>? ORDER BY path LIMIT ?",(file_after,file_limit+1)).fetchall();page=rows[:file_limit];files={r[0]:{**json.loads(r[1]),"last_seq":r[2]} for r in page}
        q={"limit":limit};
        if "after" in args:q["after"]=args["after"]
        history=self._query(c,principal,q)
        result={**self._status(c,principal),"files":files,"files_has_more":len(rows)>file_limit,"files_next_after":page[-1][0] if page else file_after,"events":history["events"],"events_next_after":history["next_after"],"events_has_more":history["has_more"],"unknown_operations":self._unknown(c,principal),"requires_live_workspace_verification":True,"capture_not_semantic_truth":True,"limitations":["Unobserved actions and original chat intent are unknown; only owner intake establishes task requirements.","Filesystem metadata does not identify author or prove command execution; intermediate edits may be missed.","Unknown operations must not be blindly repeated; reconcile external evidence.","Last snapshot is not proof of present filesystem state; verify workspace and latest epoch before acting."]}
        return _budget(result,args,"journal/recover with smaller file_limit/limit, then page; task/status/unknown evidence")

    def _compact(self,c,principal,args):
        self._checked_state(c)
        _keys(args,(),{"limit","after","max_bytes"})
        query={k:args[k] for k in ("limit","after") if k in args};raw=self._query(c,principal,query);groups={}
        counts={}; refs=[]; failures=[]; observed_files=[]
        for e in raw["events"]:
            # L1 is a correlation group in this page, not proof of actor or exact physical operation.
            g=e["operation_id"] or e["event_id"]
            group=groups.setdefault(g,{"correlation_id":g,"first_seq":e["seq"],"last_seq":e["seq"],"event_types":{},"event_refs":[],"sources":[],"attributions":[],"statuses":[],"group_semantics":"observed correlation within returned page only; not an inferred editor save or actor"})
            group["last_seq"]=e["seq"];group["event_refs"].append(e["event_id"]);group["event_types"][e["event_type"]]=group["event_types"].get(e["event_type"],0)+1
            for key,field in (("sources","source"),("attributions","attribution"),("statuses","status")):
                if e[field] not in group[key]: group[key].append(e[field])
            counts[e["event_type"]]=counts.get(e["event_type"],0)+1;refs.append(e["event_id"])
            if e["status"] in {"unknown","failed","error","blocked","warning"}: failures.append({"seq":e["seq"],"event_id":e["event_id"],"status":e["status"],"source":e["source"],"attribution":e["attribution"]})
            if e["event_type"].startswith("FILE_") and e["attribution"] in {"observed","reconciled"}: observed_files.append({"event_id":e["event_id"],"details":e["details"],"event_type":e["event_type"]})
        l1=list(groups.values());l2={"counts_in_page":counts,"evidence_refs":refs,"observed_file_changes":observed_files,"failure_or_unknown_evidence":failures,"no_semantic_inference":True,"historical_conflicts_not_resolved_by_compaction":True}
        l3={**self._status(c,principal),"unknown_operations":self._unknown(c,principal),"workspace_snapshot_route":"journal/recover","raw_route":"journal/tail with cursor"}
        result={"L0":{"event_refs":refs,"retained_from":raw["retained_from"],"latest_seq":raw["latest_seq"],"next_after":raw["next_after"],"next_before":raw["next_before"],"has_more":raw["has_more"],"source_bytes":len(canonical(raw["events"]).encode())},"L1":l1,"L2":l2,"L3":l3,"originals_deleted":False,"deterministic":True,"history_pruned":raw["history_pruned"]}
        # L1/L2 for explicit limited slice may be larger than raw; measure actual bytes, don't promise compression ratio.
        result["projection_bytes"]=len(canonical(result).encode())
        return _budget(result,args,"journal/compact with smaller limit")

    def _task_set(self,c,args):
        self._intakes(c)
        _keys(args,{"task_id","title","goal","criteria","limits","status"},{"next_step","expected_epoch"})
        epoch=int(self._meta(c,"state_epoch"))
        if "expected_epoch" in args and number(args["expected_epoch"],"expected epoch")!=epoch: fail("STALE_EPOCH","Journal changed; refresh task state",current_epoch=epoch)
        task=ident(args["task_id"],"task id");status=_enum(args["status"],{"active","started","in_progress","pending","blocked","completed","failed","cancelled","deferred"},"task status")
        body={"task_id":task,"title":text(args["title"],"title",512),"goal":text(args["goal"],"goal",4096),"status":status,"next_step":text(args.get("next_step",""),"next step",2048,True),"provenance":"owner explicitly registered task; not inferred"}
        for key in ("criteria","limits"):
            value=args[key];
            if isinstance(value,str): value=[value]
            if not isinstance(value,list) or len(value)>64: fail("INVALID_ARGUMENT","Expected task requirement list")
            body[key]=[text(v,key,1024) for v in value]
        if len(canonical(body).encode())>16384: fail("TOO_LARGE","Task intake too large")
        old=c.execute("SELECT revision,body,last_seq FROM intake WHERE task_id=?",(task,)).fetchone()
        if old is not None and old["body"]==canonical(body): return {**body,"revision":old["revision"],"last_seq":old["last_seq"],"state_epoch":epoch,"changed":False}
        revision=1 if old is None else old["revision"]+1
        ev={"event_id":uuid.uuid4().hex,"event_type":"TASK_REGISTERED" if old is None else "TASK_REQUIREMENTS_CHANGED","source":"owner","attribution":"owner_confirmed","status":"completed","summary":"Owner registered or revised task intake","task_id":task,"details":{"task_status":status,"revision":revision,"sha256":digest(body)}}
        result=self._append_in_tx(c,[ev]);seq=result["latest_seq"]
        c.execute("INSERT INTO intake VALUES(?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET body=excluded.body,last_seq=excluded.last_seq,revision=excluded.revision",(task,canonical(body),seq,revision));c.execute("INSERT INTO intake_identities VALUES(?,?,?) ON CONFLICT(task_id) DO UPDATE SET last_seq=excluded.last_seq,revision=excluded.revision",(task,seq,revision));return {**body,"revision":revision,"last_seq":seq,"state_epoch":result["state_epoch"],"changed":True}

    def _retention(self,c,args):
        _keys(args,(),{"before_seq","confirm"})
        self._checked_state(c);self._validate_operations(c);self._intakes(c)
        floor=int(self._meta(c,"floor_seq"));latest=int(self._meta(c,"latest_seq"))
        protected=[r[0] for r in c.execute("SELECT open_seq FROM operations WHERE state='unknown' OR conflict=1")]
        protected.extend(r[0] for r in c.execute("SELECT last_seq FROM intake"))
        minimum=min(protected) if protected else latest+1
        if "before_seq" not in args: return {"retained_from":floor+1,"latest_seq":latest,"protected_before":minimum,"policy":"owner-confirmed prefix pruning; tombstones and current state retained; no auto-prune"}
        before=number(args["before_seq"],"before sequence",1,latest+1)
        if args.get("confirm") is not True: fail("CONFIRM_REQUIRED","Explicit owner pruning confirmation required")
        if before>minimum: fail("PROTECTED_EVIDENCE","Cannot remove unresolved or task-authoritative evidence",protected_before=minimum)
        through=before-1
        if through<=floor: return {"removed":0,"retained_from":floor+1,"latest_seq":latest}
        tail=c.execute("SELECT event_hash FROM events WHERE seq=?",(through,)).fetchone()
        if tail is None: fail("CORRUPT","Retention boundary missing")
        c.execute("DELETE FROM events_fts WHERE rowid<=?",(through,));deleted=c.execute("DELETE FROM events WHERE seq<=?",(through,)).rowcount
        self._set(c,"floor_seq",through);self._set(c,"floor_hash",tail[0]);self._set(c,"retained_gaps",int(self._meta(c,"retained_gaps"))+1)
        result=self._append_in_tx(c,[{"event_id":uuid.uuid4().hex,"event_type":"RETENTION_GAP","source":"owner","attribution":"owner_confirmed","status":"informational","summary":"Owner-pruned historical prefix; prior raw evidence no longer available","details":{"from_seq":floor+1,"through_seq":through,"count":deleted,"retained_from":through+1}}]);return {"removed":deleted,"retained_from":through+1,"latest_seq":result["latest_seq"],"current_state_retained":True,"dedup_tombstones_retained":True,"physical_erasure_guaranteed":False}

    def _verify(self,c):
        errors=[];check=c.execute("PRAGMA quick_check").fetchall()
        if any(r[0]!="ok" for r in check): errors.append("SQLite quick_check failed")
        if digest(self._config(c))!=self._meta(c,"binding_hash"):errors.append("Binding digest mismatch")
        state=self._state(c)
        if digest({"files":state["files"],"git":state["git"]})!=self._meta(c,"snapshot_hash"): errors.append("Materialized snapshot digest mismatch")
        floor=int(self._meta(c,"floor_seq"));previous=self._meta(c,"floor_hash");seq=floor; prior_epoch=0;count=0
        for r in c.execute("SELECT * FROM events ORDER BY seq"):
            seq+=1;count+=1
            ev={k:r[k] for k in ("event_id","event_type","source","attribution","status","summary","task_id","session_id","agent_id","operation_id","parent_event_id","privacy_class")};ev["details"]=json.loads(r["details"]);ev["artifact_refs"]=json.loads(r["artifact_refs"])
            h=digest({"seq":seq,"state_epoch":r["state_epoch"],"timestamp":r["timestamp"],"prev_hash":previous,"event":ev})
            dedup=c.execute("SELECT payload_sha256,seq FROM dedup WHERE event_id=?",(r["event_id"],)).fetchone()
            if r["seq"]!=seq or r["event_hash"]!=h or r["prev_hash"]!=previous or not dedup or dedup["seq"]!=seq or dedup["payload_sha256"]!=digest(ev): errors.append(f"Broken event integrity at sequence {seq}");break
            indexed=c.execute("SELECT summary,event_type,metadata FROM events_fts WHERE rowid=?",(seq,)).fetchone()
            if not indexed or tuple(indexed)!=(ev["summary"],ev["event_type"],canonical(ev["details"])): errors.append(f"Search index mismatch at sequence {seq}");break
            if r["state_epoch"]<prior_epoch or r["state_epoch"]>state["state_epoch"]: errors.append(f"Nonmonotonic epoch at sequence {seq}");break
            previous=h;prior_epoch=r["state_epoch"]
        if count!=c.execute("SELECT count(*) FROM events_fts").fetchone()[0]:errors.append("FTS count mismatch")
        if self._intake_identity_mismatch(c): errors.append("Task intake identity projection missing or altered")
        for task in c.execute("SELECT * FROM intake"):
            evidence=c.execute("SELECT * FROM events WHERE seq=?",(task["last_seq"],)).fetchone()
            if not evidence or evidence["task_id"]!=task["task_id"] or evidence["source"]!="owner" or evidence["attribution"]!="owner_confirmed" or evidence["event_type"] not in {"TASK_REGISTERED","TASK_REQUIREMENTS_CHANGED"}:
                errors.append("Current task intake evidence missing")
                continue
            details=json.loads(evidence["details"])
            if details.get("sha256")!=digest(json.loads(task["body"])) or details.get("revision")!=task["revision"]:
                errors.append("Current task intake digest mismatch")
        for op in c.execute("SELECT * FROM operations"):
            if op["state"] not in {"unknown","completed","failed","cancelled"} or op["open_seq"]>op["latest_seq"] or op["latest_seq"]>state["latest_seq"]:
                errors.append("Invalid operation projection")
                continue
            if op["latest_seq"]<=floor:
                # Explicitly pruned terminal evidence; never a source of new dispatch authority.
                if op["state"]=="unknown" or op["conflict"]: errors.append("Unresolved operation evidence pruned")
                continue
            ev=c.execute("SELECT * FROM events WHERE seq=?",(op["latest_seq"],)).fetchone()
            if not ev or any(ev[k]!=op[k] for k in ("operation_id","source","attribution","agent_id","task_id","privacy_class")):
                errors.append("Operation projection evidence mismatch")
                continue
            projected="unknown" if ev["status"] in {"started","pending","unknown","in_progress"} else "failed" if ev["status"]=="error" else ev["status"]
            if projected!=op["state"]: errors.append("Operation state mismatch")
        if seq!=state["latest_seq"] or previous!=self._meta(c,"latest_hash"):errors.append("Ledger head mismatch")
        if c.execute("SELECT 1 FROM operation_identities i LEFT JOIN operations o ON o.operation_id=i.operation_id WHERE o.operation_id IS NULL OR o.open_seq!=i.open_seq UNION ALL SELECT 1 FROM operations o LEFT JOIN operation_identities i ON i.operation_id=o.operation_id WHERE i.operation_id IS NULL LIMIT 1").fetchone():errors.append("Operation identity projection missing or altered")
        if c.execute("SELECT 1 FROM managed_intents m LEFT JOIN operations o ON o.operation_id=m.operation_id WHERE o.operation_id IS NULL LIMIT 1").fetchone():errors.append("Managed intent projection missing")
        return {"ok":not errors,"errors":errors,"checked_events":count,"retained_from":floor+1,"latest_seq":state["latest_seq"],"verification":"local integrity, not tamper-proof against database owner"}

    def call(self,principal,method,args):
        """Authenticated local service dispatch. No direct file/exec/reconfigure RPC."""
        principal=ident(principal,"principal")
        if not isinstance(method,str):fail("INVALID_ARGUMENT","Invalid method")
        if method.startswith("journal/"):method=method[8:]
        if method.startswith("access/"):method=method[7:]
        if method.startswith("task/"):method="task-"+method[5:]
        if not isinstance(args,dict):fail("INVALID_ARGUMENT","Expected argument object")
        mut=method in {"append","grant","revoke","retention","task-set","task-register"}
        with self.db(write=mut) as c:
            if method in {"grant","revoke","retention","task-set","task-register"}:
                if principal!="owner":fail("DENIED","Owner permission required")
                if method=="retention":return self._retention(c,args)
                if method in {"task-set","task-register"}:return self._task_set(c,args)
                _keys(args,{"principal","permission"})
                target=ident(args["principal"],"principal");permission=_enum(args["permission"],{"read","write"},"permission")
                if target=="owner":fail("INVALID_ARGUMENT","Owner cannot be granted or revoked")
                if method=="grant":c.execute("INSERT OR IGNORE INTO grants VALUES(?,?)",(target,permission))
                else:c.execute("DELETE FROM grants WHERE principal=? AND permission=?",(target,permission))
                return {"principal":target,"permission":permission,"granted":method=="grant"}
            if method=="append":
                self._allowed(c,principal,"write");_keys(args,{"events"});events=args["events"]
                if not isinstance(events,list):fail("INVALID_ARGUMENT","Expected events list")
                out=[]
                for event in events:
                    if not isinstance(event,dict):fail("INVALID_ARGUMENT","Invalid event")
                    # No principal-controlled provenance, source, device/workspace or observed event claims.
                    event={**event,"agent_id":principal,"source":"client","attribution":"agent_asserted","privacy_class":"project"}
                    if event.get("event_type","").startswith(("FILE_","GIT_","SNAPSHOT_","JOURNAL_","OBSERVATION_","RETENTION_","EXECUTION_","TASK_REGISTERED","TASK_REQUIREMENTS_CHANGED")): fail("DENIED","Agent cannot publish authoritative observer events")
                    out.append(event)
                return self._append_in_tx(c,out)
            self._allowed(c,principal,"read")
            if method=="status":_keys(args,(),{"max_bytes"});return _budget(self._status(c,principal),args,"journal/recover/task")
            if method in {"tail","search","timeline","errors","diff","export","task","agent"}:
                if method=="search" and "query" not in args: fail("INVALID_ARGUMENT","Search query required")
                if method=="task" and "task_id" not in args: fail("INVALID_ARGUMENT","Task id required")
                if method=="agent" and "agent_id" not in args: fail("INVALID_ARGUMENT","Agent id required")
                result=self._query(c,principal,args,types="file" if method=="diff" else None,failed=method=="errors")
                if method=="task":
                    result["intake"]=next((t for t in self._intakes(c) if t["task_id"]==args["task_id"]),None)
                    result["assertions"]= [dict(r) for r in c.execute("SELECT * FROM task_state WHERE task_id=? AND "+self._visibility(principal),(args["task_id"],))]
                if method=="diff":result["raw_diff_available"]=False;result["diff_semantics"]="path and metadata/hash changes only; no raw source contents"
                if method=="export":result["export_scope"]="local authorized event page; no authentication data";result["config"]=self._public_config(c,principal)
                return _budget(result,args,"journal/"+method+" with smaller limit")
            if method in {"compact","summary"}:return self._compact(c,principal,args)
            if method=="recover":return self._recover(c,principal,args)
            if method=="verify":
                if principal!="owner":fail("DENIED","Owner integrity verification required")
                _keys(args)
                try:return self._verify(c)
                except (ValueError,TypeError,KeyError,UnicodeError,StoreError):return {"ok":False,"errors":["Malformed journal record or invalid projection"],"verification":"local integrity"}
            fail("NOT_FOUND_OR_DENIED","Unknown journal route")
