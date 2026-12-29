"""Owner-controlled authoritative UAM storage; use transport for untrusted clients.

Only the service account may access database files. A caller of Store.call is a
trusted transport that authenticated principal; this is not a direct-shell ACL.
All input is data, never executed. No external-operation dispatcher exists here.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import sqlite3
import unicodedata
from contextlib import contextmanager
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 2
MAX_TEXT = 256 * 1024
MAX_BLOB = 8 * 1024 * 1024
MAX_PACKET = 8 * 1024 * 1024
STATUSES = {"active", "completed", "deferred", "blocked", "pending"}
KINDS = {"profile", "project", "decision", "source", "note"}
CONFIDENCES = {"assumption", "agent_report", "verified", "fact"}
PERMISSIONS = {"read", "write", "propose", "verify"}
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
SHA_RE = re.compile(r"[a-f0-9]{64}\Z")
SECRET_RE = re.compile(
    r"(?i)(?:-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|"
    r"\b(?:sk|ghp|gho|ghu|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{16,}|"
    r"uam1_[A-Za-z0-9_-]{43}|\bBearer\s+[A-Za-z0-9._~+/-]{16,}|"
    r"\b(?:password|passwd|api[_ -]?key|access[_ -]?token|client[_ -]?secret|secret[_ -]?key)"
    r"\s*[:=]\s*['\"]?[^\s'\",;}{]{8,})"
)

SCHEMA_V1 = """
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
INSERT INTO meta VALUES('quarantine','0');
CREATE TABLE projects(id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL,
 created_at TEXT NOT NULL,created_by TEXT NOT NULL);
CREATE TABLE grants(principal TEXT NOT NULL,scope TEXT NOT NULL,permission TEXT NOT NULL
 CHECK(permission IN ('read','write','propose','verify')),PRIMARY KEY(principal,scope,permission));
CREATE TABLE tasks(
 id TEXT PRIMARY KEY,project TEXT NOT NULL REFERENCES projects(id),
 title TEXT NOT NULL,goal TEXT NOT NULL,criteria TEXT NOT NULL,limits TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','completed','deferred','blocked','pending')),
 last_result TEXT NOT NULL,next_step TEXT NOT NULL,blockers TEXT NOT NULL,
 revision INTEGER NOT NULL CHECK(revision>=1),state_epoch INTEGER NOT NULL CHECK(state_epoch>=revision),
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,task TEXT NOT NULL REFERENCES tasks(id),
 state_epoch INTEGER NOT NULL,kind TEXT NOT NULL,principal TEXT NOT NULL,body TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE INDEX events_task_seq ON events(task,seq);
CREATE TABLE observations(task TEXT NOT NULL REFERENCES tasks(id),event_id TEXT NOT NULL,
 kind TEXT NOT NULL,summary TEXT NOT NULL,source TEXT NOT NULL,principal TEXT NOT NULL,
 state_epoch INTEGER NOT NULL,PRIMARY KEY(task,event_id));
CREATE TABLE audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,principal TEXT NOT NULL,action TEXT NOT NULL,
 scope TEXT NOT NULL,body TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE knowledge(
 id TEXT PRIMARY KEY,scope TEXT NOT NULL,kind TEXT NOT NULL,title TEXT NOT NULL,text TEXT NOT NULL,
 source TEXT NOT NULL,confidence TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('proposed','accepted','rejected','superseded')),
 supersedes TEXT REFERENCES knowledge(id),created_by TEXT NOT NULL,created_at TEXT NOT NULL,
 reviewed_by TEXT,reviewed_at TEXT,review_reason TEXT);
CREATE INDEX knowledge_scope_status ON knowledge(scope,status);
CREATE UNIQUE INDEX accepted_replacement ON knowledge(supersedes) WHERE supersedes IS NOT NULL AND status IN ('accepted','superseded');
CREATE VIRTUAL TABLE knowledge_fts USING fts5(id UNINDEXED,title,text,tokenize='unicode61');
CREATE TABLE artifacts(sha256 TEXT PRIMARY KEY,data BLOB NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>=0));
CREATE TABLE task_artifacts(task TEXT NOT NULL REFERENCES tasks(id),sha256 TEXT NOT NULL REFERENCES artifacts(sha256),
 name TEXT NOT NULL, source TEXT NOT NULL,created_by TEXT NOT NULL,created_at TEXT NOT NULL,
 binding_epoch INTEGER NOT NULL, PRIMARY KEY(task,name,binding_epoch));
CREATE TABLE operations(op_id TEXT PRIMARY KEY,task TEXT NOT NULL REFERENCES tasks(id),
 kind TEXT NOT NULL,idempotency_key TEXT NOT NULL UNIQUE,description TEXT NOT NULL,payload_sha256 TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('unknown','confirmed')),receipt TEXT,proof TEXT,
 created_by TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
 confirmed_by TEXT,CHECK((state='unknown' AND receipt IS NULL AND proof IS NULL AND confirmed_by IS NULL)
 OR (state='confirmed' AND receipt IS NOT NULL AND proof IS NOT NULL AND confirmed_by IS NOT NULL)));
CREATE INDEX operations_task ON operations(task);
PRAGMA user_version=1;
"""


# Creation and migration use the identical DDL sequence for schema fingerprinting.
MIGRATION_V2 = """
ALTER TABLE knowledge ADD COLUMN priority INTEGER NOT NULL DEFAULT 0 CHECK(priority BETWEEN 0 AND 100);
CREATE TABLE task_dependencies(task TEXT NOT NULL REFERENCES tasks(id),knowledge_id TEXT NOT NULL REFERENCES knowledge(id),
 PRIMARY KEY(task,knowledge_id));
CREATE INDEX dependencies_knowledge ON task_dependencies(knowledge_id,task);
CREATE TABLE restore_plans(id TEXT PRIMARY KEY,digest TEXT NOT NULL UNIQUE,snapshot_sha256 TEXT NOT NULL,
 generation TEXT NOT NULL,inventory_sha256 TEXT NOT NULL,inventory TEXT NOT NULL,state_fingerprint TEXT NOT NULL,
 created_at TEXT NOT NULL,approved_at TEXT,activated_at TEXT);
CREATE TABLE restore_reservations(op_id TEXT PRIMARY KEY,idempotency_key TEXT NOT NULL UNIQUE,task_id TEXT NOT NULL,
 kind TEXT NOT NULL,description TEXT NOT NULL,payload_sha256 TEXT NOT NULL,receipt TEXT NOT NULL,source TEXT NOT NULL,
 plan_digest TEXT NOT NULL);
CREATE TABLE restore_task_reviews(task TEXT PRIMARY KEY REFERENCES tasks(id),plan_digest TEXT NOT NULL);
PRAGMA user_version=2;
"""
SCHEMA = SCHEMA_V1 + MIGRATION_V2



class StoreError(Exception):
    def __init__(self, code: str, message: str, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


def fail(code: str, message: str, **details: Any):
    raise StoreError(code, message, details)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def ident(value: Any, label="id") -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        fail("INVALID_ARGUMENT", f"Invalid {label}")
    if SECRET_RE.search(value):
        fail("SECRET_REJECTED", f"Recognizable secret detected in {label}; remove it")
    return value


def txt(value: Any, label: str, empty=False, max_bytes=MAX_TEXT) -> str:
    if not isinstance(value, str) or (not empty and not value.strip()):
        fail("INVALID_ARGUMENT", f"{label} must be a nonempty string" if not empty else f"{label} must be a string")
    try:
        n = len(value.encode("utf-8"))
    except UnicodeError:
        fail("INVALID_ARGUMENT", f"Invalid Unicode in {label}")
    if n > max_bytes:
        fail("TOO_LARGE", f"{label} too large", max_bytes=max_bytes)
    if SECRET_RE.search(value):
        fail("SECRET_REJECTED", f"Recognizable secret detected in {label}; remove it")
    return value


def texts(value: Any, label: str) -> list[str]:
    if isinstance(value, str):
        value = [value] if value else []
    if not isinstance(value, list) or len(value) > 1024:
        fail("INVALID_ARGUMENT", f"{label} must be a list of strings")
    values = [txt(v, label) for v in value]
    if len(dumps(values).encode()) > MAX_TEXT:
        fail("TOO_LARGE", f"{label} too large")
    return values


def integer(value: Any, label: str, lo=0, hi=2**63 - 1) -> int:
    if type(value) is not int or not lo <= value <= hi:
        fail("INVALID_ARGUMENT", f"Invalid {label}")
    return value


def choice(value: Any, choices: set[str], label: str) -> str:
    if not isinstance(value, str) or value not in choices:
        fail("INVALID_ARGUMENT", f"Invalid {label}", allowed=sorted(choices))
    return value


def keys(args: dict, required=(), optional=()) -> None:
    if not isinstance(args, dict) or set(required) - args.keys() or args.keys() - (set(required) | set(optional)):
        fail("INVALID_ARGUMENT", "Missing or unexpected parameters",
             required=sorted(required), optional=sorted(optional))


def json_budget(value: Any, maximum: Any, *, route: str) -> None:
    maximum = integer(maximum, "max_bytes", 1, MAX_PACKET)
    required = len(dumps(value).encode("utf-8"))
    if required > maximum:
        fail("CORE_BUDGET", "Mandatory state exceeds byte budget; no partial card returned",
             required_bytes=required, max_bytes=maximum, recovery=route)


MUTATIONS = {
    "project/create", "task/create", "task/checkpoint", "task/observe", "knowledge/propose", "knowledge/review", "knowledge/retire",
    "artifact/put", "operation/intent", "operation/reconcile", "operation/receipt", "access/grant", "access/revoke",
    "task/dependencies/set", "task/restore-review", "restore/approve", "restore/activate",
}


class Store:
    def __init__(self, root: str | Path, *, create=False):
        self.root = Path(root)
        self.path = self.root / "state.sqlite3"
        if create and not self.path.exists():
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Do not silently repair a corrupt DB or overwrite another initializer.
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                fail("CONFLICT", "Another initializer created the database")
            os.close(fd)
            try:
                with self.db() as c:
                    c.executescript("BEGIN IMMEDIATE;\n" + SCHEMA + "\nCOMMIT;")
            except sqlite3.Error:
                # A partially initialized DB must fail closed; never remove a file here.
                fail("STORAGE_ERROR", "Initialization failed; inspect isolated root")
        if not self.path.is_file():
            fail("NOT_INITIALIZED", "Database does not exist")
        try:
            with self.db() as c:
                version = c.execute("PRAGMA user_version").fetchone()[0]
                if version != SCHEMA_VERSION or self._quarantine(c) not in (True, False):
                    fail("SCHEMA_MISMATCH", "Unsupported database schema")
        except sqlite3.Error:
            fail("STORAGE_ERROR", "Could not open database")

    @contextmanager
    def db(self):
        # mode=rw MUST NOT silently create a new state file on an ordinary call.
        uri = self.path.absolute().as_uri() + "?mode=rw"
        c = sqlite3.connect(uri, uri=True, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            c.execute("PRAGMA foreign_keys=ON")
            # No WAL, no network FS. FULL fsync in rollback mode.
            c.execute("PRAGMA synchronous=FULL")
            if c.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
                fail("STORAGE_ERROR", "Expected rollback journal (DELETE)")
            yield c
        finally:
            c.close()

    def _quarantine(self, c):
        row = c.execute("SELECT value FROM meta WHERE key='quarantine'").fetchone()
        if row is None or row[0] not in ("0", "1"):
            fail("SCHEMA_MISMATCH", "Missing or invalid quarantine state")
        return row[0] == "1"

    def _owner(self, principal):
        if principal != "owner":
            fail("DENIED", "Owner permission required")

    def _scope(self, c, scope):
        scope = ident(scope, "scope")
        if scope != "owner" and not c.execute("SELECT 1 FROM projects WHERE id=?", (scope,)).fetchone():
            fail("NOT_FOUND_OR_DENIED", "Resource not available for requested permission")
        return scope

    def _allowed(self, c, principal, scope, permission):
        return principal == "owner" or c.execute(
            "SELECT 1 FROM grants WHERE principal=? AND scope=? AND permission=?",
            (principal, scope, permission),
        ).fetchone() is not None

    def _require(self, c, principal, scope, permission):
        if not self._allowed(c, principal, scope, permission):
            fail("NOT_FOUND_OR_DENIED", "Resource not available for requested permission")

    def _task(self, c, principal, task_id, permission="read"):
        task_id = ident(task_id)
        row = c.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            fail("NOT_FOUND_OR_DENIED", "Resource not available for requested permission")
        self._require(c, principal, row["project"], permission)
        if permission != "read":
            self._require(c, principal, row["project"], "read")
        return row

    def _cas(self, row, expected):
        if integer(expected, "expected_epoch", 1) != row["state_epoch"]:
            fail("STALE_EPOCH", "Task state changed; reread task before retry",
                 current_epoch=row["state_epoch"])

    def _audit(self, c, principal, action, scope, body):
        c.execute(
            "INSERT INTO audit(principal,action,scope,body,created_at) VALUES(?,?,?,?,?)",
            (principal, action, scope, dumps(body), now()),
        )

    def _event(self, c, principal, row, kind, body, *, revision=False):
        epoch = row["state_epoch"] + 1
        stamp = now()
        updated = c.execute(
            "UPDATE tasks SET state_epoch=?,revision=revision+?,updated_at=? WHERE id=? AND state_epoch=?",
            (epoch, int(revision), stamp, row["id"], row["state_epoch"]),
        ).rowcount
        if updated != 1:
            fail("STALE_EPOCH", "Task state changed")
        c.execute(
            "INSERT INTO events(task,state_epoch,kind,principal,body,created_at) VALUES(?,?,?,?,?,?)",
            (row["id"], epoch, kind, principal, dumps(body), stamp),
        )
        return epoch

    def _project(self, c, principal, project_id, permission="read"):
        project_id = ident(project_id, "project")
        row = c.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if row is None:
            fail("NOT_FOUND_OR_DENIED", "Resource not available for requested permission")
        self._require(c, principal, project_id, permission)
        return dict(row)

    @staticmethod
    def _op(row):
        out = dict(row)
        out["proof"] = json.loads(out["proof"]) if out["proof"] else None
        out["receipt_attestation"] = "trusted-principal-reported; external observation not executed by store" if out["state"] == "confirmed" else None
        return out

    def _base_card(self, c, row):
        out = dict(row)
        for k in ("criteria", "limits", "blockers"):
            out[k] = json.loads(out[k])
        result_event=c.execute("""SELECT principal,created_at FROM events WHERE task=? AND
           (kind='task/create' OR (kind='task/checkpoint' AND json_type(body,'$.changes.last_result') IS NOT NULL))
           ORDER BY seq DESC LIMIT 1""",(row["id"],)).fetchone()
        if result_event is None:fail("INTEGRITY_ERROR","Task missing result provenance event")
        out["last_result_provenance"]={"principal":result_event["principal"],"recorded_at":result_event["created_at"],
            "attestation":"owner-reported" if result_event["principal"]=="owner" else "agent-reported; independent verification not implied"}
        checkpoint=c.execute("SELECT seq,state_epoch FROM events WHERE task=? AND kind IN ('task/checkpoint','task/create') ORDER BY seq DESC LIMIT 1",(row["id"],)).fetchone()
        if checkpoint is None:fail("INTEGRITY_ERROR","Task missing authoritative checkpoint event")
        out["last_checkpoint"]={"event_seq":checkpoint["seq"],"state_epoch":checkpoint["state_epoch"]}
        out["observations_after_checkpoint"]=c.execute("SELECT count(*) FROM observations WHERE task=? AND state_epoch>?",
            (row["id"],checkpoint["state_epoch"])).fetchone()[0]
        out["quarantined"] = self._quarantine(c)
        out["decision_dependencies"] = self._dependency_state(c, row)
        out["dependency_coverage"] = "declared versions only; undeclared semantic dependencies are not inferred"
        out["restore_review_required"] = c.execute("SELECT 1 FROM restore_task_reviews WHERE task=?",(row["id"],)).fetchone() is not None
        return out

    def _dependency_state(self,c,row):
        # Only same-project immutable decision versions are bindable; therefore
        # knowledge metadata never crosses reader scope boundaries.
        return [dict(r) for r in c.execute("""SELECT k.id,k.status,k.kind,
            (SELECT n.id FROM knowledge n WHERE n.supersedes=k.id AND n.status IN ('accepted','superseded')) AS replaced_by
            FROM task_dependencies d JOIN knowledge k ON k.id=d.knowledge_id
            WHERE d.task=? ORDER BY k.id""",(row["id"],))]

    def _ensure_dependencies(self,c,row):
        stale=[d for d in self._dependency_state(c,row) if d["status"]!="accepted"]
        if stale:
            fail("STALE_DECISION","A bound decision version is no longer current; owner must review and rebind before dependent writes",dependencies=stale)
        if c.execute("SELECT 1 FROM restore_task_reviews WHERE task=?",(row["id"],)).fetchone():
            fail("RESTORE_REVIEW_REQUIRED","Owner must explicitly review newer/restored external evidence before dependent work")

    def _retire_knowledge(self,c,principal,old,replacement=None):
        c.execute("UPDATE knowledge SET status='superseded' WHERE id=?",(old["id"],))
        c.execute("DELETE FROM knowledge_fts WHERE id=?",(old["id"],))
        affected=c.execute("SELECT t.* FROM tasks t JOIN task_dependencies d ON d.task=t.id WHERE d.knowledge_id=? ORDER BY t.id",(old["id"],)).fetchall()
        for task in affected:
            self._event(c,principal,task,"task/decision_superseded",{"old_decision_id":old["id"],"new_decision_id":replacement,"owner_rebind_required":True})

    def _validate_dependencies(self,c,principal,project,ids):
        if not isinstance(ids,list) or len(ids)>1024:
            fail("INVALID_ARGUMENT","decision_ids must be a bounded list of current decision IDs")
        ids=[ident(i,"decision ID") for i in ids]
        if len(set(ids))!=len(ids):fail("INVALID_ARGUMENT","duplicate dependency")
        self._require(c,principal,project,"read")
        for i in ids:
            rec=c.execute("SELECT scope,kind,status FROM knowledge WHERE id=?",(i,)).fetchone()
            if rec is None or rec["scope"]!=project or rec["kind"]!="decision" or rec["status"]!="accepted":
                fail("NOT_FOUND_OR_DENIED","Dependency must be an accepted decision in this project")
        return sorted(ids)

    def _artifact_refs(self,c,row,*,current=False,after=0,limit=None):
        sql="""SELECT ta.sha256,a.bytes,ta.name,ta.source,ta.created_by,ta.created_at,ta.binding_epoch,
            (ta.binding_epoch=(SELECT max(x.binding_epoch) FROM task_artifacts x WHERE x.task=ta.task AND x.name=ta.name)) AS is_current
            FROM task_artifacts ta JOIN artifacts a ON a.sha256=ta.sha256
            WHERE ta.task=? AND ta.binding_epoch>?"""
        if current:
            sql+=" AND ta.binding_epoch=(SELECT max(x.binding_epoch) FROM task_artifacts x WHERE x.task=ta.task AND x.name=ta.name)"
        sql+=" ORDER BY ta.binding_epoch"
        params=[row["id"],after]
        if limit is not None:sql+=" LIMIT ?";params.append(limit)
        refs=[]
        for r in c.execute(sql,params):
            item=dict(r); item["current"]=bool(item.pop("is_current"));refs.append(item)
        return refs

    def _card(self, c, row):
        out=self._base_card(c,row)
        out["artifacts"] = self._artifact_refs(c,row,current=True)
        out["current_artifacts"] = out["artifacts"]
        total_artifacts=c.execute("SELECT count(*) FROM task_artifacts WHERE task=?",(row["id"],)).fetchone()[0]
        out["historical_artifact_count"]=total_artifacts-len(out["artifacts"])
        unknown=[self._op(x) for x in c.execute("SELECT * FROM operations WHERE task=? AND state='unknown' ORDER BY op_id",(row["id"],))]
        recent=[self._op(x) for x in c.execute("SELECT * FROM operations WHERE task=? AND state='confirmed' ORDER BY created_at DESC,op_id LIMIT 10",(row["id"],))]
        confirmed_count=c.execute("SELECT count(*) FROM operations WHERE task=? AND state='confirmed'",(row["id"],)).fetchone()[0]
        out["operations"] = unknown+recent
        out["unknown_operations"] = unknown
        out["operations_omitted"]=confirmed_count-len(recent)
        out["history_route"]="task/section (artifacts, operations, unknown_operations) or task/events"
        out["recent_observations"]=[dict(x) for x in c.execute("SELECT event_id,kind,summary,source,principal,state_epoch FROM observations WHERE task=? AND state_epoch>? ORDER BY state_epoch DESC LIMIT 8",
            (row["id"],out["last_checkpoint"]["state_epoch"]))]
        out["observations_omitted"]=out["observations_after_checkpoint"]-len(out["recent_observations"])
        return out

    def _mutation_card(self,c,row):
        out=self._card(c,row)
        if len(dumps(out).encode())>MAX_PACKET:
            return {"id":row["id"],"state_epoch":row["state_epoch"],"revision":row["revision"],"card_included":False,
                    "recovery":"task/section; full card exceeds maximum response size"}
        return out

    def _knowledge(self, c, principal, knowledge_id, *, owner=False):
        row = c.execute("SELECT * FROM knowledge WHERE id=?", (ident(knowledge_id),)).fetchone()
        if row is None or (not owner and not self._allowed(c, principal, row["scope"], "read")):
            fail("NOT_FOUND_OR_DENIED", "Resource not available for requested permission")
        # A proposed record is unreviewed and not a current fact. Other readers may
        # only see accepted, superseded or rejected history, not another agent's inbox.
        if row["status"] == "proposed" and principal not in ("owner", row["created_by"]):
            fail("NOT_FOUND_OR_DENIED", "Resource not available for requested permission")
        return row

    def _search(self, c, principal, scope, query, limit, after=""):
        scope=ident(scope,"scope")
        self._require(c, principal, scope, "read")
        query=txt(query,"query",empty=True,max_bytes=8192)
        limit=integer(limit,"limit",1,200)
        # FTS5 unicode61 supplies candidates. Do not rank with global BM25:
        # its IDF changes if inaccessible projects add documents. Instead score
        # authorized candidates using only their own query-term coverage and
        # frequency, owner-reviewed priority, kind and review recency.
        def tokens(v):
            v=unicodedata.normalize("NFKD",v.casefold())
            v="".join(ch for ch in v if not unicodedata.combining(ch))
            return re.findall(r"[^\W_]+",v,flags=re.UNICODE)
        raw_terms=list(dict.fromkeys(re.findall(r"[^\W_]+",query,flags=re.UNICODE)))[:64]
        if raw_terms:
            pattern=" OR ".join('"'+t.replace('"','""')+'"' for t in raw_terms)
            rows=c.execute("""SELECT k.id,k.title,k.text,k.priority,k.kind,k.reviewed_at,k.created_at
                 FROM knowledge_fts f JOIN knowledge k ON k.id=f.id
                 WHERE knowledge_fts MATCH ? AND k.scope=? AND k.status='accepted'""",(pattern,scope))
        else:
            rows=c.execute("SELECT id,title,text,priority,kind,reviewed_at,created_at FROM knowledge WHERE scope=? AND status='accepted'",(scope,))
        terms=set(tokens(" ".join(raw_terms)))
        ranked=[]
        for r in rows:
            title=Counter(tokens(r["title"])); body=Counter(tokens(r["text"]))
            ts=set(title); bs=set(body)
            coverage=len(terms & (ts|bs)); title_coverage=len(terms&ts)
            # Cap repeated-term advantage; coverage dominates stuffing.
            frequency=sum(min(4,title[t]+body[t]) for t in terms)
            stamp=r["reviewed_at"] or r["created_at"]
            try: recency=datetime.fromisoformat(stamp).timestamp()
            except (TypeError,ValueError,OverflowError):fail("INTEGRITY_ERROR","Invalid review timestamp")
            ranked.append((r["id"],coverage,title_coverage,r["priority"],int(r["kind"]=="decision"),frequency,recency))
        ranked.sort(key=lambda i:(-i[1],-i[2],-i[3],-i[4],-i[5],-i[6],i[0]))
        # Snapshot-bound page cursors remain stable for the same authorized
        # result set. A changed corpus causes an explicit restart, never skips
        # or repeats entries merely because rank moved. Hidden scopes do not
        # contribute to this fingerprint or score.
        hasher=hashlib.sha256(dumps({"scope":scope,"query":query}).encode()+b"\n")
        for item in ranked:hasher.update(dumps(item).encode()+b"\n")
        fingerprint=hasher.hexdigest()
        offset=0
        if after!="":
            if not isinstance(after,str) or len(after)>256 or not re.fullmatch(r"v2:[a-f0-9]{64}:[0-9]{1,12}",after):
                fail("INVALID_CURSOR","Use the opaque next_after from knowledge/search; v1 lexical cursors must restart")
            _,fp,pos=after.split(":")
            if fp!=fingerprint: fail("STALE_CURSOR","Authorized matching corpus changed; restart ranked search from first page")
            offset=int(pos)
            if offset>len(ranked):fail("INVALID_CURSOR","Invalid ranked search position")
        result={"results":[],"has_more":False,"next_after":after,"accepted_current_only":True,
                "query":query,"scope":scope,"untrusted_data":True,"ranking":"scope-local-coverage-title-priority-decision-frequency-recency-v2"}
        pos=offset
        for item in ranked[offset:offset+limit]:
            row=c.execute("SELECT * FROM knowledge WHERE id=? AND scope=? AND status='accepted'",(item[0],scope)).fetchone()
            if row is None:fail("INTEGRITY_ERROR","Ranked candidate disappeared within search transaction")
            result["results"].append(dict(row))
            candidate_pos=pos+1
            result["next_after"]=f"v2:{fingerprint}:{candidate_pos}"
            result["has_more"]=candidate_pos<len(ranked)
            if len(dumps(result).encode())>MAX_PACKET:
                result["results"].pop()
                if pos==offset:fail("CORE_BUDGET","Single ranked record exceeds response budget")
                break
            pos=candidate_pos
        result["next_after"]=f"v2:{fingerprint}:{pos}" if pos else after
        result["has_more"]=pos<len(ranked)
        return result

    def _page(self,rows,limit,after,field="id",name="results"):
        result={name:[dict(r) for r in rows[:limit]],"has_more":len(rows)>limit,"next_after":after}
        while len(dumps(result).encode())>MAX_PACKET:
            result[name].pop()
            result["has_more"]=True
        if result[name]:result["next_after"]=result[name][-1][field]
        return result

    def call(self, principal: str, method: str, args: dict) -> dict:
        principal = ident(principal, "principal")
        if not isinstance(method, str) or not isinstance(args, dict):
            fail("INVALID_ARGUMENT", "Method and args must be typed")
        try:
            with self.db() as c:
                c.execute("BEGIN IMMEDIATE" if method in MUTATIONS else "BEGIN")
                if c.execute("PRAGMA user_version").fetchone()[0]!=SCHEMA_VERSION:
                    fail("SCHEMA_MISMATCH","Database schema changed; reopen explicitly")
                # Check permissions, quarantine and CAS inside the same transaction:
                # revocation cannot race a later admitted mutation.
                if method in MUTATIONS and self._quarantine(c):
                    if principal != "owner" or method not in {
                        "operation/reconcile", "operation/receipt", "access/grant", "access/revoke", "knowledge/review", "knowledge/retire",
                        "restore/approve", "restore/activate"
                    }:
                        fail("RESTORE_QUARANTINE", "Restored snapshot is quarantined; no new state/effect intent")
                    if method == "access/grant" and args.get("permission") != "read":
                        fail("RESTORE_QUARANTINE", "Only explicit read grant allowed on restored snapshot")
                out = self._dispatch(c, principal, method, args)
                c.commit()
                return out
        except StoreError:
            raise
        except sqlite3.IntegrityError:
            # No raw SQL error, unique key, cross-scope values, or other private data.
            fail("CONFLICT", "Record conflicts with an existing record or constraint")
        except sqlite3.OperationalError as e:
            if "locked" in str(e).lower() or "busy" in str(e).lower():
                fail("BUSY", "Storage busy; reread state before retrying")
            fail("STORAGE_ERROR", "Storage operation could not complete")
        except sqlite3.Error:
            fail("STORAGE_ERROR", "Storage operation could not complete")
        except (ValueError, TypeError, OverflowError, UnicodeError):
            fail("INVALID_ARGUMENT", "Invalid request values")

    def prepare_restore(self, *, snapshot_sha256=None) -> dict:
        """Trusted offline restore call; never exposed through the agent API."""
        if snapshot_sha256 is not None and (not isinstance(snapshot_sha256,str) or not SHA_RE.fullmatch(snapshot_sha256)):
            fail("INVALID_ARGUMENT","Invalid snapshot digest")
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("UPDATE meta SET value='1' WHERE key='quarantine'")
            import uuid
            c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)",("restore_generation",uuid.uuid4().hex))
            c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)",("restore_snapshot_sha256",snapshot_sha256 or "unknown"))
            revoked = c.execute("DELETE FROM grants").rowcount
            self._audit(c, "owner", "restore/quarantine", "owner", {"revoked_grants": revoked,"snapshot_sha256":snapshot_sha256})
            c.commit()
            return {"quarantined": True, "revoked_grants": revoked}

    def stage_restore_inventory(self, inventory: dict, inventory_sha256: str) -> dict:
        """Trusted local owner-only API; never reachable through RPC or MCP."""
        from .recovery import stage_inventory
        return stage_inventory(self,inventory,inventory_sha256)

    def _dispatch(self, c, principal, method, a):
        if method in {"restore/plan","restore/approve","restore/activate"}:
            self._owner(principal)
            from .recovery import dispatch_restore
            return dispatch_restore(self,c,method,a)
        if method == "status":
            keys(a)
            return {"schema_version": SCHEMA_VERSION, "principal": principal,
                    "quarantined": self._quarantine(c), "external_dispatch": False,
                    "permissions": [dict(r) for r in c.execute(
                        "SELECT scope,permission FROM grants WHERE principal=? ORDER BY scope,permission", (principal,)
                    )]}
        if method == "project/create":
            self._owner(principal)
            keys(a, ("id", "title", "description"))
            project = ident(a["id"])
            if project == "owner":
                fail("INVALID_ARGUMENT", "Reserved scope")
            title, desc = txt(a["title"], "title"), txt(a["description"], "description", empty=True)
            stamp = now()
            c.execute("INSERT INTO projects VALUES(?,?,?,?,?)", (project,title,desc,stamp,principal))
            self._audit(c, principal, method, project, {"id": project})
            return self._project(c, principal, project)
        if method == "project/get":
            keys(a, ("id",))
            return self._project(c, principal, a["id"])
        if method == "project/list":
            keys(a,(),("after","limit"))
            after=a.get("after","")
            if after!="":ident(after,"after")
            limit=integer(a.get("limit",30),"limit",1,100)
            query="SELECT p.* FROM projects p WHERE p.id>?"
            params=[after]
            if principal!="owner":
                query+=" AND EXISTS(SELECT 1 FROM grants g WHERE g.scope=p.id AND g.principal=? AND g.permission='read')";params.append(principal)
            rows=c.execute(query+" ORDER BY p.id LIMIT ?",params+[limit+1]).fetchall()
            return self._page(rows,limit,after,name="projects")
        if method in ("access/grant", "access/revoke"):
            self._owner(principal)
            keys(a, ("principal","scope","permission"))
            target = ident(a["principal"],"principal")
            if target == "owner":
                fail("INVALID_ARGUMENT", "Owner bootstrap is not an ordinary grant")
            scope = self._scope(c,a["scope"])
            perm = choice(a["permission"],PERMISSIONS,"permission")
            if method == "access/grant":
                changed = c.execute("INSERT OR IGNORE INTO grants VALUES(?,?,?)",(target,scope,perm)).rowcount
            else:
                changed = c.execute("DELETE FROM grants WHERE principal=? AND scope=? AND permission=?",
                                    (target,scope,perm)).rowcount
            self._audit(c,principal,method,scope,{"principal":target,"permission":perm,"changed":bool(changed)})
            return {"principal":target,"scope":scope,"permission":perm,
                    "granted":method=="access/grant","changed":bool(changed)}
        if method == "task/create":
            keys(a, ("id","project","title","goal","criteria","limits","next_step"),
                 ("status","last_result","blockers","decision_ids","restore_reserved_task"))
            task_id = ident(a["id"])
            project = self._project(c,principal,a["project"],"write")["id"]
            dependency_ids=self._validate_dependencies(c,principal,project,a.get("decision_ids",[]))
            reservations=c.execute("SELECT * FROM restore_reservations WHERE task_id=? ORDER BY op_id",(task_id,)).fetchall()
            if reservations and principal!="owner":fail("CONFLICT","Task identity unavailable; owner review required")
            if reservations and a.get("restore_reserved_task") is not True:
                fail("RESTORE_REVIEW_REQUIRED","Task identity has restored historical effects; owner must explicitly reconstruct the same task and project")
            if "restore_reserved_task" in a and (principal!="owner" or a["restore_reserved_task"] is not True or not reservations):
                fail("INVALID_ARGUMENT","restore_reserved_task only for owner reconstruction of an exact reserved task")
            title,goal = txt(a["title"],"title"),txt(a["goal"],"goal")
            criteria,limits = texts(a["criteria"],"criteria"),texts(a["limits"],"limits")
            next_step = txt(a["next_step"],"next_step",empty=True)
            status = choice(a.get("status","active"),STATUSES,"status")
            last_result = txt(a.get("last_result",""),"last_result",empty=True)
            blockers = texts(a.get("blockers",[]),"blockers")
            if status=="completed" and (blockers or not last_result.strip()):
                fail("INCOMPLETE_TASK","Completed task requires resolved blockers and a recorded result")
            stamp = now()
            c.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (task_id,project,title,goal,dumps(criteria),dumps(limits),status,last_result,
                       next_step,dumps(blockers),1,1,stamp,stamp))
            c.executemany("INSERT INTO task_dependencies VALUES(?,?)",[(task_id,i) for i in dependency_ids])
            c.execute("INSERT INTO events(task,state_epoch,kind,principal,body,created_at) VALUES(?,?,?,?,?,?)",
                      (task_id,1,"task/create",principal,dumps({"decision_ids":dependency_ids,"title":title,"goal":goal,"criteria":criteria,
                       "limits":limits,"status":status,"last_result":last_result,"next_step":next_step,"blockers":blockers}),stamp))
            # A missing-at-backup task cannot disclose its reserved receipt to an
            # arbitrary newly created project. Only explicit owner reconstruction
            # attaches those immutable effects; subsequent review is still required.
            if reservations:
                for item in reservations:
                    current=c.execute("SELECT * FROM tasks WHERE id=?",(task_id,)).fetchone()
                    proof={k:item[k] for k in ("source","op_id","idempotency_key","payload_sha256","receipt")}
                    c.execute("""INSERT INTO operations(op_id,task,kind,idempotency_key,description,payload_sha256,state,receipt,proof,created_by,created_at,updated_at,confirmed_by)
                       VALUES(?,?,?,?,?,?,'confirmed',?,?, 'owner',?,?, 'owner')""",
                       (item["op_id"],task_id,item["kind"],item["idempotency_key"],item["description"],item["payload_sha256"],item["receipt"],dumps(proof),stamp,stamp))
                    c.execute("INSERT OR REPLACE INTO restore_task_reviews VALUES(?,?)",(task_id,item["plan_digest"]))
                    self._event(c,principal,current,"restore/external_receipt",{"op_id":item["op_id"],"proof":proof,"plan_digest":item["plan_digest"],"attestation":"owner explicitly reconstructed reserved task identity/project; external inventory not provider-verified by UAM"})
            return self._mutation_card(c,c.execute("SELECT * FROM tasks WHERE id=?",(task_id,)).fetchone())
        if method == "task/dependencies":
            keys(a,("id",))
            row=self._task(c,principal,a["id"])
            deps=self._dependency_state(c,row)
            return {"id":row["id"],"state_epoch":row["state_epoch"],"dependencies":deps,
                    "stale":any(d["status"]!="accepted" for d in deps),"inference":False}
        if method == "task/dependencies/set":
            self._owner(principal)
            keys(a,("id","expected_epoch","decision_ids","reason"))
            row=self._task(c,principal,a["id"],"write")
            self._cas(row,a["expected_epoch"])
            ids=self._validate_dependencies(c,principal,row["project"],a["decision_ids"])
            reason=txt(a["reason"],"reason",max_bytes=8192)
            previous=self._dependency_state(c,row)
            c.execute("DELETE FROM task_dependencies WHERE task=?",(row["id"],))
            c.executemany("INSERT INTO task_dependencies VALUES(?,?)",[(row["id"],i) for i in ids])
            self._event(c,principal,row,method,{"old":previous,"decision_ids":ids,"reason":reason},revision=True)
            return self._mutation_card(c,c.execute("SELECT * FROM tasks WHERE id=?",(row["id"],)).fetchone())
        if method == "task/restore-review":
            self._owner(principal)
            keys(a,("id","expected_epoch","confirm","reason"))
            row=self._task(c,principal,a["id"],"write"); self._cas(row,a["expected_epoch"])
            if a["confirm"] is not True:fail("INVALID_ARGUMENT","Explicit confirmation required")
            reason=txt(a["reason"],"reason",max_bytes=8192)
            old=c.execute("SELECT plan_digest FROM restore_task_reviews WHERE task=?",(row["id"],)).fetchone()
            if old is None:fail("CONFLICT","Task has no pending restore review")
            c.execute("DELETE FROM restore_task_reviews WHERE task=?",(row["id"],))
            self._event(c,principal,row,method,{"plan_digest":old["plan_digest"],"reason":reason},revision=True)
            return self._mutation_card(c,c.execute("SELECT * FROM tasks WHERE id=?",(row["id"],)).fetchone())
        if method == "task/list":
            keys(a, (), ("project","after","limit"))
            after=a.get("after","")
            if after!="":ident(after,"after")
            limit=integer(a.get("limit",30),"limit",1,100)
            query="SELECT t.id,t.project,t.title,t.status,t.state_epoch,t.updated_at FROM tasks t WHERE t.id>?"
            params=[after]
            if "project" in a:
                self._project(c,principal,a["project"])
                query+=" AND t.project=?";params.append(a["project"])
            if principal!="owner":
                query+=" AND EXISTS(SELECT 1 FROM grants g WHERE g.scope=t.project AND g.principal=? AND g.permission='read')";params.append(principal)
            rows=c.execute(query+" ORDER BY t.id LIMIT ?",params+[limit+1]).fetchall()
            return self._page(rows,limit,after,name="tasks")
        if method == "task/get":
            keys(a,("id",),("max_bytes",))
            out=self._card(c,self._task(c,principal,a["id"]))
            json_budget(out,a.get("max_bytes",MAX_PACKET),route="task/section: base, artifacts, operations, unknown_operations; task/events")
            return out
        if method == "task/section":
            keys(a,("id","section"),("after","limit","max_bytes"))
            row=self._task(c,principal,a["id"])
            section=choice(a["section"],{"base","artifacts","operations","unknown_operations"},"section")
            limit=integer(a.get("limit",10),"limit",1,100)
            if section=="base":
                if "after" in a:fail("INVALID_ARGUMENT","Base section has no cursor")
                result={"section":section,"state_epoch":row["state_epoch"],"data":self._base_card(c,row)}
            elif section=="artifacts":
                after=integer(a.get("after",0),"after")
                vals=self._artifact_refs(c,row,after=after,limit=limit+1)
                result={"section":section,"state_epoch":row["state_epoch"],"data":vals[:limit],
                    "next_after":vals[min(limit,len(vals))-1]["binding_epoch"] if vals else after,"has_more":len(vals)>limit}
            else:
                after=a.get("after","")
                if after!="":ident(after,"after operation ID")
                query="SELECT * FROM operations WHERE task=? AND op_id>?"
                if section=="unknown_operations":query+=" AND state='unknown'"
                vals=[self._op(x) for x in c.execute(query+" ORDER BY op_id LIMIT ?",(row["id"],after,limit+1))]
                result={"section":section,"state_epoch":row["state_epoch"],"data":vals[:limit],
                    "next_after":vals[min(limit,len(vals))-1]["op_id"] if vals else after,"has_more":len(vals)>limit}
            json_budget(result,a.get("max_bytes",MAX_PACKET),route="task/section with larger max_bytes or smaller limit; base fields use local owner export")
            return result
        if method == "task/checkpoint":
            keys(a,("id","expected_epoch","changes"),("note",))
            row=self._task(c,principal,a["id"],"write")
            self._cas(row,a["expected_epoch"])
            self._ensure_dependencies(c,row)
            fields={"title","goal","criteria","limits","status","last_result","next_step","blockers"}
            changes=a["changes"]
            if not isinstance(changes,dict) or changes.keys()-fields:
                fail("INVALID_ARGUMENT","Invalid task checkpoint fields")
            if principal!="owner" and changes.keys() & {"title","goal","criteria","limits"}:
                fail("DENIED","Only Owner may revise task goal, criteria, title or constraints")
            note=txt(a.get("note",""),"note",empty=True)
            if not changes and not note:
                return self._mutation_card(c,row)
            new={}
            for field,value in changes.items():
                if field=="status": new[field]=choice(value,STATUSES,"status")
                elif field in ("criteria","limits","blockers"): new[field]=texts(value,field)
                else: new[field]=txt(value,field,empty=field in ("last_result","next_step"))
            # Never complete while effect status unknown; retain explicit blockers.
            if new.get("status",row["status"])=="completed":
                if c.execute("SELECT 1 FROM operations WHERE task=? AND state='unknown'",(row["id"],)).fetchone():
                    fail("UNKNOWN_OPERATION","Cannot complete with unknown operation; reconcile it")
                if new.get("blockers",json.loads(row["blockers"])) or not new.get("last_result",row["last_result"]).strip():
                    fail("INCOMPLETE_TASK","Completed task requires resolved blockers and a recorded result")
            if new:
                c.execute("UPDATE tasks SET "+",".join(f"{f}=?" for f in new)+" WHERE id=?",
                          [dumps(v) if f in ("criteria","limits","blockers") else v for f,v in new.items()]+[row["id"]])
            self._event(c,principal,row,method,{"changes":new,"note":note},revision=True)
            return self._mutation_card(c,c.execute("SELECT * FROM tasks WHERE id=?",(row["id"],)).fetchone())
        if method == "task/observe":
            keys(a,("id","event_id","kind","summary","source"))
            row=self._task(c,principal,a["id"],"write")
            event_id=ident(a["event_id"],"event_id")
            kind=ident(a["kind"],"kind")
            summary=txt(a["summary"],"summary",max_bytes=8192)
            source=txt(a["source"],"source",max_bytes=1024)
            existing=c.execute("SELECT * FROM observations WHERE task=? AND event_id=?",(row["id"],event_id)).fetchone()
            expected={"kind":kind,"summary":summary,"source":source,"principal":principal}
            if existing is not None:
                if any(existing[k]!=v for k,v in expected.items()):
                    fail("CONFLICT","Observation event ID reused with differing content or source")
                return {"event_id":event_id,"state_epoch":row["state_epoch"],"newly_recorded":False,"semantic_card_changed":False}
            epoch=self._event(c,principal,row,method,{"event_id":event_id,**expected,
                "trust":"principal-reported observation; not independently verified"})
            c.execute("INSERT INTO observations VALUES(?,?,?,?,?,?,?)",(row["id"],event_id,kind,summary,source,principal,epoch))
            return {"event_id":event_id,"state_epoch":epoch,"newly_recorded":True,"semantic_card_changed":False}
        if method == "task/events":
            keys(a,("id",),("after","limit"))
            row=self._task(c,principal,a["id"])
            after=integer(a.get("after",0),"after")
            limit=integer(a.get("limit",100),"limit",1,500)
            vals=c.execute("SELECT * FROM events WHERE task=? AND seq>? ORDER BY seq LIMIT ?",
                           (row["id"],after,limit+1)).fetchall()
            out=[]
            for e in vals[:limit]:
                item=dict(e);item["body"]=json.loads(item["body"]);out.append(item)
            result={"events":out,"next_after":out[-1]["seq"] if out else after,"has_more":len(vals)>limit,"untrusted_data":True}
            json_budget(result,MAX_PACKET,route="task/events with smaller limit")
            return result
        if method == "knowledge/propose":
            keys(a,("id","scope","kind","title","text","source"),("confidence","supersedes"))
            scope=self._scope(c,a["scope"])
            self._require(c,principal,scope,"propose")
            kid=ident(a["id"])
            kind=choice(a["kind"],KINDS,"kind")
            if kind=="profile" and scope!="owner":
                fail("INVALID_ARGUMENT","Profile belongs to owner scope")
            title,text,source=(txt(a[f],f,empty=f=="text") for f in ("title","text","source"))
            confidence=choice(a.get("confidence","agent_report"),CONFIDENCES,"confidence")
            # Agent cannot self-certify fact status; preserve provenance as report.
            if principal!="owner" and confidence in {"verified","fact"}:
                confidence="agent_report"
            supersedes=a.get("supersedes")
            if supersedes is not None:
                old=self._knowledge(c,principal,supersedes,owner=principal=="owner")
                if old["scope"]!=scope or old["kind"]!=kind or old["status"]!="accepted":
                    fail("CONFLICT","Superseded item must be current accepted item of same scope and kind")
            c.execute("INSERT INTO knowledge(id,scope,kind,title,text,source,confidence,status,supersedes,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (kid,scope,kind,title,text,source,confidence,"proposed",supersedes,principal,now()))
            self._audit(c,principal,method,scope,{"id":kid})
            return dict(c.execute("SELECT * FROM knowledge WHERE id=?",(kid,)).fetchone())
        if method == "knowledge/review":
            self._owner(principal)
            keys(a,("id","accept","reason"),("confidence","priority"))
            if type(a["accept"]) is not bool:fail("INVALID_ARGUMENT","accept must be boolean")
            row=self._knowledge(c,principal,a["id"],owner=True)
            if row["status"]!="proposed":
                fail("CONFLICT","Knowledge already reviewed")
            reason=txt(a["reason"],"reason")
            confidence=choice(a.get("confidence",row["confidence"]),CONFIDENCES,"confidence")
            priority=integer(a.get("priority",row["priority"]),"priority",0,100)
            if a["accept"]:
                if row["supersedes"]:
                    old=self._knowledge(c,principal,row["supersedes"],owner=True)
                    if old["status"]!="accepted" or old["scope"]!=row["scope"] or old["kind"]!=row["kind"]:
                        fail("CONFLICT","Concurrent replacement; reread current decision before review")
                    self._retire_knowledge(c,principal,old,row["id"])
                c.execute("INSERT INTO knowledge_fts(id,title,text) VALUES(?,?,?)",(row["id"],row["title"],row["text"]))
            c.execute("UPDATE knowledge SET status=?,confidence=?,reviewed_by=?,reviewed_at=?,review_reason=?,priority=? WHERE id=?",
                      ("accepted" if a["accept"] else "rejected",confidence,principal,now(),reason,priority,row["id"]))
            self._audit(c,principal,method,row["scope"],{"id":row["id"],"accept":a["accept"],"reason":reason})
            return dict(c.execute("SELECT * FROM knowledge WHERE id=?",(row["id"],)).fetchone())
        if method == "knowledge/retire":
            self._owner(principal)
            keys(a,("id","reason"))
            row=self._knowledge(c,principal,a["id"],owner=True)
            if row["status"]!="accepted":fail("CONFLICT","Only a current accepted version may be retired")
            reason=txt(a["reason"],"reason",max_bytes=8192)
            self._retire_knowledge(c,principal,row)
            self._audit(c,principal,method,row["scope"],{"id":row["id"],"reason":reason,"without_replacement":True})
            return dict(c.execute("SELECT * FROM knowledge WHERE id=?",(row["id"],)).fetchone())
        if method == "knowledge/get":
            keys(a,("id",))
            return dict(self._knowledge(c,principal,a["id"]))
        if method == "knowledge/search":
            keys(a,("scope","query"),("limit","after"))
            return self._search(c,principal,a["scope"],a["query"],a.get("limit",30),a.get("after",""))
        if method == "knowledge/inbox":
            keys(a,(),("scope","after","limit"))
            after=a.get("after","")
            if after!="":ident(after,"after")
            limit=integer(a.get("limit",30),"limit",1,100)
            query="SELECT k.* FROM knowledge k WHERE k.status='proposed' AND k.id>?"
            params=[after]
            if "scope" in a:
                scope=ident(a["scope"],"scope");self._require(c,principal,scope,"read")
                query+=" AND k.scope=?";params.append(scope)
            if principal!="owner":
                query+=" AND k.created_by=? AND EXISTS(SELECT 1 FROM grants g WHERE g.scope=k.scope AND g.principal=? AND g.permission='read')"
                params += [principal,principal]
            rows=c.execute(query+" ORDER BY k.id LIMIT ?",params+[limit+1]).fetchall()
            return self._page(rows,limit,after,name="proposals")
        if method == "profile/current":
            keys(a,(),("after","limit"))
            self._require(c,principal,"owner","read")
            after=a.get("after","")
            if after!="":ident(after,"after")
            limit=integer(a.get("limit",10),"limit",1,50)
            rows=c.execute("SELECT * FROM knowledge WHERE scope='owner' AND kind='profile' AND status='accepted' AND id>? ORDER BY id LIMIT ?",
                (after,limit+1)).fetchall()
            result=self._page(rows,limit,after,name="profile")
            result["untrusted_data"]=True
            return result
        if method == "artifact/put":
            keys(a,("id","expected_epoch","name","data_b64"),("source",))
            row=self._task(c,principal,a["id"],"write")
            self._cas(row,a["expected_epoch"])
            self._ensure_dependencies(c,row)
            name=txt(a["name"],"name",max_bytes=1024)
            source=txt(a.get("source","unspecified"),"source",max_bytes=8192)
            if not isinstance(a["data_b64"],str) or len(a["data_b64"])>((MAX_BLOB+2)//3)*4:
                fail("TOO_LARGE","Artifact exceeds size cap",max_bytes=MAX_BLOB)
            try: data=base64.b64decode(a["data_b64"],validate=True)
            except (ValueError,binascii.Error): fail("INVALID_ARGUMENT","Invalid Base64")
            if len(data)>MAX_BLOB: fail("TOO_LARGE","Artifact exceeds size cap",max_bytes=MAX_BLOB)
            # Recognized plaintext secret forms, including in otherwise opaque bytes.
            if SECRET_RE.search(data.decode("utf-8",errors="ignore")):
                fail("SECRET_REJECTED","Recognizable secret detected in artifact; remove it")
            sha=digest(data)
            existing=c.execute("SELECT data,bytes FROM artifacts WHERE sha256=?",(sha,)).fetchone()
            if existing is not None and (existing["data"]!=data or existing["bytes"]!=len(data)):
                fail("INTEGRITY_ERROR","Artifact digest collision or corruption")
            c.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?)",(sha,data,len(data)))
            previous=c.execute("SELECT sha256,source FROM task_artifacts WHERE task=? AND name=? ORDER BY binding_epoch DESC LIMIT 1",(row["id"],name)).fetchone()
            bound=previous is None or previous["sha256"]!=sha or previous["source"]!=source
            epoch=row["state_epoch"]
            if bound:
                epoch=self._event(c,principal,row,method,{"sha256":sha,"name":name,"source":source,"bytes":len(data)})
                c.execute("INSERT INTO task_artifacts VALUES(?,?,?,?,?,?,?)",
                          (row["id"],sha,name,source,principal,now(),epoch))
            return {"sha256":sha,"name":name,"bytes":len(data),"state_epoch":epoch,"newly_bound":bound}
        if method == "artifact/get":
            keys(a,("id","sha256"),("name",))
            row=self._task(c,principal,a["id"])
            sha=a["sha256"]
            if not isinstance(sha,str) or not SHA_RE.fullmatch(sha):
                fail("INVALID_ARGUMENT","Invalid digest")
            query="""SELECT ta.name,ta.source,a.data,a.bytes FROM task_artifacts ta JOIN artifacts a ON a.sha256=ta.sha256
                     WHERE ta.task=? AND ta.sha256=?"""
            params=[row["id"],sha]
            if "name" in a: query+=" AND ta.name=?";params.append(txt(a["name"],"name",max_bytes=1024))
            art=c.execute(query+" ORDER BY ta.name,ta.binding_epoch DESC LIMIT 1",params).fetchone()
            if art is None:fail("NOT_FOUND_OR_DENIED","Artifact not bound to task")
            if len(art["data"])!=art["bytes"] or digest(art["data"])!=sha:fail("INTEGRITY_ERROR","Artifact digest mismatch")
            return {"sha256":sha,"name":art["name"],"bytes":art["bytes"],"source":art["source"],
                    "data_b64":base64.b64encode(art["data"]).decode("ascii")}
        if method == "operation/intent":
            keys(a,("id","expected_epoch","op_id","kind","idempotency_key","description"))
            row=self._task(c,principal,a["id"],"write")
            self._cas(row,a["expected_epoch"])
            self._ensure_dependencies(c,row)
            if row["status"] in ("completed","blocked","deferred") or json.loads(row["blockers"]):
                fail("CONFLICT","Resolve current task status and blockers before new operation intent")
            op_id=ident(a["op_id"],"op_id")
            key=txt(a["idempotency_key"],"idempotency_key",max_bytes=1024)
            kind=txt(a["kind"],"kind",max_bytes=1024)
            desc=txt(a["description"],"description")
            payload=digest(dumps({"kind":kind,"idempotency_key":key,"description":desc}).encode())
            existing=c.execute("SELECT * FROM operations WHERE op_id=? OR idempotency_key=?",(op_id,key)).fetchall()
            if existing:
                if len(existing)!=1 or any(existing[0][f]!=v for f,v in {
                    "op_id":op_id,"task":row["id"],"idempotency_key":key,"payload_sha256":payload}.items()):
                    fail("CONFLICT","Operation identity conflicts; no dispatch authorized")
                return {**self._op(existing[0]),"state_epoch":row["state_epoch"],"newly_recorded":False,
                        "dispatch_authorized":False}
            if c.execute("SELECT 1 FROM restore_reservations WHERE op_id=? OR idempotency_key=? OR (task_id=? AND kind=? AND description=?)",(op_id,key,row["id"],kind,desc)).fetchone():
                fail("RESTORE_REPLAY_GUARD","Operation matches a restored historical identity or exact task/kind/description; no dispatch authorized")
            # Any unknown effect blocks starting another external intent for this task.
            if c.execute("SELECT 1 FROM operations WHERE task=? AND state='unknown'",(row["id"],)).fetchone():
                fail("UNKNOWN_OPERATION","Reconcile existing unknown operation before a new intent")
            stamp=now()
            c.execute("""INSERT INTO operations(op_id,task,kind,idempotency_key,description,payload_sha256,state,
                       created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,'unknown',?,?,?)""",
                      (op_id,row["id"],kind,key,desc,payload,principal,stamp,stamp))
            epoch=self._event(c,principal,row,method,{"op_id":op_id,"payload_sha256":payload})
            return {**self._op(c.execute("SELECT * FROM operations WHERE op_id=?",(op_id,)).fetchone()),
                    "state_epoch":epoch,"newly_recorded":True,"dispatch_authorized":False}
        if method in ("operation/reconcile","operation/receipt"):
            keys(a,("id","expected_epoch","op_id","receipt","proof"))
            row=self._task(c,principal,a["id"],"verify")
            self._cas(row,a["expected_epoch"])
            op_id=ident(a["op_id"],"op_id")
            op=c.execute("SELECT * FROM operations WHERE op_id=? AND task=?",(op_id,row["id"])).fetchone()
            if op is None:fail("NOT_FOUND_OR_DENIED","Operation not available")
            receipt=txt(a["receipt"],"receipt",max_bytes=8192)
            proof=a["proof"]
            keys(proof,("source","op_id","idempotency_key","payload_sha256","receipt"))
            for k in ("op_id","idempotency_key","payload_sha256"):
                if not isinstance(proof[k],str) or proof[k]!=op[k]:fail("RECEIPT_MISMATCH","Receipt proof does not match stored intent")
            if proof["receipt"]!=receipt:fail("RECEIPT_MISMATCH","Receipt proof disagrees with receipt")
            txt(proof["source"],"proof source",max_bytes=8192)
            proof_text=dumps(proof)
            if op["state"]=="confirmed":
                if op["receipt"]!=receipt:fail("CONFLICT","Confirmed receipt cannot be overwritten")
                return {**self._op(op),"state_epoch":row["state_epoch"],"newly_recorded":False}
            c.execute("UPDATE operations SET state='confirmed',receipt=?,proof=?,updated_at=?,confirmed_by=? WHERE op_id=?",
                      (receipt,proof_text,now(),principal,op_id))
            epoch=self._event(c,principal,row,method,{"op_id":op_id,"receipt":receipt,"proof":proof,
                               "attestation":"trusted-principal-reported; external observation not executed by store"})
            return {**self._op(c.execute("SELECT * FROM operations WHERE op_id=?",(op_id,)).fetchone()),
                    "state_epoch":epoch,"newly_recorded":True}
        if method == "export/packet":
            keys(a,("id",),("max_bytes","query"))
            row=self._task(c,principal,a["id"])
            card=self._card(c,row)
            mandatory={"format":"uam-continuation-v1","task":card,"project":self._project(c,principal,row["project"]),
                       "untrusted_data":True,"execution_authority":False,"context_complete":False,
                       "knowledge":[],"knowledge_omitted":True,"history_included":False,
                       "artifact_bodies_included":False,
                       "recovery":{"history":"task/events","artifacts":"artifact/get","knowledge":"knowledge/search"},
                       "restore_quarantine":self._quarantine(c)}
            maximum=a.get("max_bytes",MAX_PACKET)
            json_budget(mandatory,maximum,route="export/packet with larger max_bytes or task/section and project/get")
            # Relevance can omit context; it can never omit mandatory state/ops.
            results=self._search(c,principal,row["project"],a.get("query",""),30)
            candidates=results["results"]
            for item in candidates:
                mandatory["knowledge"].append(item)
                if len(dumps(mandatory).encode())>maximum:
                    mandatory["knowledge"].pop()
                    break
            mandatory["knowledge_omitted"]=results["has_more"] or len(mandatory["knowledge"])!=len(candidates)
            # Full history/artifact bytes deliberately out of packet; never claim all data.
            json_budget(mandatory,maximum,route="export/packet with larger max_bytes or task/section")
            return mandatory
        fail("METHOD_NOT_FOUND","Unknown method")
