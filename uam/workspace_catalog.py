"""Private, rebuildable Git-derived discovery. Never an acceptance authority.

Only a trusted service/worker calls this local object. Authenticate and enforce
project grants through the authoritative Store before exposing any result.
Source text is ephemeral: retain only bounded excerpts, grounded extraction,
terms and exact Git provenance. Database is a separate rollback-journal file.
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
import time
import uuid

from journal.privacy import safe_relative
from .workspace_extract import extract, model_claim_grounded, workspace_secret_like
from .store import SECRET_RE, StoreError, dumps, fail, ident

SCHEMA_VERSION = 3
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_DOCUMENTS = 2000
MAX_EXCERPT = 500
MAX_SEARCH_TERMS = 32768
MAX_ERRORS = 256
MAX_STATUS_NOTICES = 64
MAX_RELATED_CANDIDATES = 512
MAX_RELATED_CONFLICTS = 2
_NEGATIVE = re.compile(r"\b(?:must not|do not|don't|never|should not|forbid(?:den)?|prohibit(?:ed)?|not allowed|не использовать|не следует|не нужно|не разрешено|нельзя|запрещено|запретить)\b",re.I)
_POSITIVE = re.compile(r"\b(?:must|should|use|allow(?:ed)?|recommend|prefer|использовать|следует|нужно|разрешено|рекомендуется|разрешить)\b",re.I)
_RELATION_STOP = set("""proposal proposals recommendation decision reported rationale
observation question use must not do don t never should forbid forbidden prohibit
prohibited allowed allow recommend prefer for the and of to from with or in is it this
that be a an no yes предложение решение рекомендация использовать следует нужно
разрешено рекомендуется разрешить не нельзя запрещено запретить для при на это
и или из с по от что""".split())
JOB_LEASE_SECONDS = 120
MAX_RETRY_SECONDS = 3600
GIT_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
REPO_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")
CODE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,95}\Z")
TOKEN_RE = re.compile(r"[^\W_]+(?:[-_][^\W_]+)*", re.UNICODE)
KINDS = {"proposal", "reported_fact", "reported_decision", "reported_rationale",
         "question", "observation"}
SCHEMA = """
CREATE TABLE catalog_meta(
 id INTEGER PRIMARY KEY CHECK(id=1),repo TEXT,
 commit_id TEXT, observed_at TEXT, attempted_commit TEXT, attempted_at TEXT,
 complete INTEGER NOT NULL CHECK(complete IN (0,1)), errors TEXT NOT NULL);
INSERT INTO catalog_meta VALUES(1,NULL,NULL,NULL,NULL,NULL,0,'[]');
CREATE TABLE snapshots(commit_id TEXT PRIMARY KEY, digest TEXT NOT NULL);
CREATE TABLE content(
 project TEXT NOT NULL,blob TEXT NOT NULL,sha256 TEXT NOT NULL,
 excerpt TEXT NOT NULL,terms TEXT NOT NULL,term_count INTEGER NOT NULL,
 terms_truncated INTEGER NOT NULL CHECK(terms_truncated IN (0,1)),extraction TEXT,search_text TEXT NOT NULL,
 PRIMARY KEY(project,blob));
CREATE TABLE revisions(
 id INTEGER PRIMARY KEY,project TEXT NOT NULL,path TEXT NOT NULL,path_search TEXT NOT NULL,
 blob TEXT NOT NULL,commit_id TEXT NOT NULL,author TEXT NOT NULL,date TEXT NOT NULL,
 observed_at TEXT NOT NULL,retired_commit TEXT,retired_at TEXT,retired_reason TEXT,
 renamed_to TEXT,FOREIGN KEY(project,blob) REFERENCES content(project,blob),
 FOREIGN KEY(commit_id) REFERENCES snapshots(commit_id));
CREATE UNIQUE INDEX revision_current ON revisions(path) WHERE retired_commit IS NULL;
CREATE INDEX revision_history ON revisions(project,path,commit_id);
CREATE INDEX revision_scope ON revisions(project,retired_commit,path);
CREATE TABLE notices(
 path TEXT PRIMARY KEY,project TEXT NOT NULL,blob TEXT NOT NULL,
 commit_id TEXT NOT NULL,code TEXT NOT NULL CHECK(code IN ('UNSUPPORTED_FORMAT','QUARANTINED_CONTENT')),
 FOREIGN KEY(commit_id) REFERENCES snapshots(commit_id));
CREATE INDEX notices_scope ON notices(project,path);
CREATE TABLE jobs(
 id INTEGER PRIMARY KEY,project TEXT NOT NULL,blob TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','running','failed','complete','skipped')),
 attempts INTEGER NOT NULL DEFAULT 0,next_at REAL NOT NULL DEFAULT 0,
 token TEXT,lease_until REAL,claim_path TEXT,claim_commit TEXT,error TEXT,
 UNIQUE(project,blob),FOREIGN KEY(project,blob) REFERENCES content(project,blob));
CREATE INDEX jobs_due ON jobs(state,next_at,lease_until);
PRAGMA user_version=3;
"""


def _text(value, label, maximum, *, empty=False):
    if (not isinstance(value, str) or len(value) > maximum or
            (not empty and not value.strip()) or "\x00" in value):
        fail("INVALID_ARGUMENT", f"Invalid {label}")
    try:
        value.encode("utf-8")
    except UnicodeError:
        fail("INVALID_ARGUMENT", f"Invalid Unicode in {label}")
    if SECRET_RE.search(value) or workspace_secret_like(value):
        fail("SECRET_REJECTED", f"Recognizable secret detected in {label}")
    return value


def _oid(value, label):
    if not isinstance(value, str) or not GIT_OID.fullmatch(value):
        fail("INVALID_ARGUMENT", f"Invalid {label}")
    return value


def _repo(value):
    if (not isinstance(value, str) or not REPO_RE.fullmatch(value)
            or any(v in (".", "..") for v in value.split("/"))
            or SECRET_RE.search(value)):
        fail("INVALID_ARGUMENT", "Invalid Git repository identity")
    return value


def _path(value):
    value = _text(value, "source path", 1024)
    parts = value.split("/")
    if (not safe_relative(value) or "\\" in value or any(p in {"", ".", "..", ".git"} for p in parts)
            or PurePosixPath(value).is_absolute()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        fail("INVALID_ARGUMENT", "Invalid relative source path")
    return value


def _date(value, label):
    value = _text(value, label, 64)
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            raise ValueError
        return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        fail("INVALID_ARGUMENT", f"Invalid {label}; timezone required")


def _raw_text(value):
    value = _text(value, "source document", MAX_DOCUMENT_BYTES, empty=True)
    raw = value.encode("utf-8")
    if len(raw) > MAX_DOCUMENT_BYTES:
        fail("TOO_LARGE", "Source document exceeds bound")
    return raw


def _verify_blob(text, blob):
    raw = _raw_text(text)
    header = b"blob " + str(len(raw)).encode() + b"\0"
    computed = (hashlib.sha1(header + raw) if len(blob) == 40 else
                hashlib.sha256(header + raw)).hexdigest()
    if computed != blob:
        fail("SOURCE_MISMATCH", "Source text does not match Git blob identity")
    return hashlib.sha256(raw).hexdigest()


def _code(value):
    if not isinstance(value, str) or not CODE_RE.fullmatch(value) or SECRET_RE.search(value):
        return "INVALID_ERROR_CODE"
    return value


def _object(value, required, optional=()):
    if (not isinstance(value, dict) or set(value) - set(required) - set(optional)
            or set(required) - set(value)):
        fail("INVALID_ARGUMENT", "Unexpected fields in catalog contract")
    return value


def _errors(values):
    if not isinstance(values, list):
        fail("INVALID_ARGUMENT", "Invalid bounded snapshot errors")
    result = []
    for value in values[:MAX_ERRORS]:
        _object(value, ("code",), ("project", "path"))
        item = {"code": _code(value["code"])}
        if value.get("project") is not None:
            try:
                item["project"] = ident(value["project"], "error project")
                if value.get("path") is not None:
                    item["path"] = _path(value["path"])
            except StoreError:
                item = {"code": "INVALID_ERROR_SCOPE"}
        result.append(item)
    if len(values) > MAX_ERRORS:
        result[-1] = {"code":"ERROR_LIST_TRUNCATED"}
    return result


def _words(text, n):
    # Scan the entire bounded document; preserve rare later-section terms,
    # never the sequence of the source. Over-limit coverage is explicit.
    words = set()
    for match in TOKEN_RE.finditer(text.casefold()):
        word = match[0]
        if 2 <= len(word) <= 64:
            words.add(word)
    ordered=sorted(words)
    return ordered[:n],len(ordered)>n


def _excerpt(text):
    return text[:MAX_EXCERPT]


def _extraction(value, text=None, path=None):
    if value is None:
        return None
    required = ("title", "summary", "claims", "keywords", "possible_conflicts", "method", "status")
    _object(value, required, ("enrichment_status", "enrichment_error"))
    _text(value["title"], "extraction title", 160, empty=True)
    _text(value["summary"], "extraction summary", 500, empty=True)
    if value["method"] not in ("deterministic", "deterministic+ollama"):
        fail("INVALID_ARGUMENT", "Unsupported extraction method")
    if value["status"] not in ("complete", "partial"):
        fail("INVALID_ARGUMENT", "Invalid extraction status")
    enrichment = value.get("enrichment_status")
    if enrichment not in (None, "complete", "pending", "skipped"):
        fail("INVALID_ARGUMENT", "Invalid enrichment status")
    if enrichment in ("pending", "skipped"):
        if value.get("enrichment_error") != _code(value.get("enrichment_error")):
            fail("INVALID_ARGUMENT", "Invalid enrichment error code")
    elif "enrichment_error" in value:
        fail("INVALID_ARGUMENT", "Unexpected enrichment error")
    claims = value["claims"]
    if not isinstance(claims, list) or len(claims) > (16 if value["method"]=="deterministic" else 24):
        fail("TOO_LARGE", "Extraction claims exceed bound")
    # Match Git LF-based line numbering. CR is stripped only for CRLF.
    lines = None if text is None else text.split("\n")
    if lines is not None:
        lines = [line[:-1] if line.endswith("\r") and i < len(lines)-1 else line
                 for i,line in enumerate(lines)]
    for claim in claims:
        _object(claim, ("kind", "text", "line_start", "line_end", "quote"))
        if not isinstance(claim["kind"],str) or claim["kind"] not in KINDS:
            fail("INVALID_ARGUMENT", "Extraction cannot assert authority")
        reported = _text(claim["text"], "reported claim", 240)
        quote = _text(claim["quote"], "literal claim evidence", 240)
        start, end = claim["line_start"], claim["line_end"]
        if (type(start) is not int or type(end) is not int or not
                1 <= start <= end <= MAX_DOCUMENT_BYTES + 1 or end - start > 4
                or quote.count("\n") != end-start):
            fail("INVALID_ARGUMENT", "Invalid claim evidence line range")
        if lines is not None and (end > len(lines) or
                quote not in "\n".join(lines[start-1:end])):
            fail("SOURCE_MISMATCH", "Claim has no literal evidence at cited source")
        if " ".join(reported.split()) != " ".join(quote.split()):
            fail("SOURCE_MISMATCH", "Reported claim differs from literal evidence")
    if text is not None:
        # Summary is a bounded presentation of grounded claims, not arbitrary
        # model prose. Accept a literal source excerpt or the extractor's
        # deterministic labelled composition. A title may derive from filename.
        source_norm=" ".join(text.split())
        title_norm=" ".join(value["title"].split())
        stem=" ".join(PurePosixPath(path).stem[:160].split()) if path is not None else ""
        if title_norm and title_norm not in source_norm and title_norm != stem and title_norm!="Source":
            fail("SOURCE_MISMATCH","Extraction title has no source evidence")
        rank={kind:i for i,kind in enumerate(("reported_decision","proposal","reported_rationale",
                                            "reported_fact","question","observation"))}
        parts=[]
        for claim in sorted(claims,key=lambda c:rank[c["kind"]]):
            candidate=f'{claim["kind"]}: {claim["text"]}'
            if sum(len(p) for p in parts)+len(candidate)+2*len(parts)<=500:
                parts.append(candidate)
            if len(parts)>=3:
                break
        derived="; ".join(parts) or "No extractable evidence in source."
        summary=value["summary"]
        if summary and " ".join(summary.split()) not in source_norm and summary != derived:
            fail("SOURCE_MISMATCH","Extraction summary has no grounded source evidence")
    keywords = value["keywords"]
    if not isinstance(keywords, list) or len(keywords) > 24:
        fail("INVALID_ARGUMENT", "Invalid extraction keywords")
    folded_text=text.casefold() if text is not None else None
    for item in keywords:
        _text(item, "keyword", 80)
        if folded_text is not None and item.casefold() not in folded_text:
            fail("SOURCE_MISMATCH","Extraction keyword has no source evidence")
    conflicts = value["possible_conflicts"]
    if not isinstance(conflicts,list) or len(conflicts) > 8:
        fail("INVALID_ARGUMENT", "Invalid possible conflict list")
    for conflict in conflicts:
        _object(conflict, ("left_claim","right_claim","reason"))
        a,b = conflict["left_claim"],conflict["right_claim"]
        if (type(a) is not int or type(b) is not int or a==b
                or not 0 <= a < len(claims) or not 0 <= b < len(claims)):
            fail("INVALID_ARGUMENT", "Invalid conflict claim indices")
        _text(conflict["reason"], "possible conflict reason", 240)
    # Serialize strictly to reject NaN/unsupported values; small complete result.
    encoded = dumps(value)
    if len(encoded.encode("utf-8")) > 48 * 1024:
        fail("TOO_LARGE", "Extraction exceeds byte bound")
    return encoded


def _search_text(excerpt, terms, encoded):
    return " ".join((excerpt, terms, encoded or "")).casefold()


def _claim_topics(claim):
    # Derive only from literal grounded evidence, not from model classifications
    # or unverified interpretation. Explicit negation takes precedence; this
    # is intentionally a discovery cue rather than semantic conflict proof.
    quote=claim["quote"]
    if claim["kind"]=="question" or quote.rstrip().endswith("?"):
        return 0,set()
    negative=bool(_NEGATIVE.search(quote))
    positive=bool(_POSITIVE.search(quote))
    polarity=-1 if negative else (1 if positive else 0)
    words={w for w in TOKEN_RE.findall(quote.casefold())
           if 3<=len(w)<=64 and w not in _RELATION_STOP}
    return polarity,words


def _references(entry, target):
    # Exact relative path only, not a basename. Bounded available evidence;
    # absence of a link here never implies there is no link in the source.
    extracted=entry["extraction"] or {}
    pattern=re.compile(r"(?<![\w./-])"+re.escape(target)+r"(?![\w/-]|\.[\w.-])")
    parts=[entry["excerpt"],extracted.get("summary","")]
    parts.extend(claim["quote"] for claim in extracted.get("claims",[]))
    return any(pattern.search(part) is not None for part in parts)


def _limit(value):
    if type(value) is not int or not 1 <= value <= 100:
        fail("INVALID_ARGUMENT", "Limit must be an integer from 1 to 100")
    return value


class Catalog:
    """Trusted local derived catalog; shared scope authority is external."""

    def __init__(self, path, create=False):
        self.path = Path(path).absolute()
        if create:
            self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self._parent()
        if create and not os.path.lexists(self.path):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                             os.O_NOFOLLOW, 0o600)
            except OSError:
                fail("STORAGE_ERROR", "Could not initialize private catalog")
            os.close(fd)
            with self._db() as c:
                try:
                    c.executescript("BEGIN IMMEDIATE;\n"+SCHEMA+"\nCOMMIT;")
                except sqlite3.Error:
                    fail("STORAGE_ERROR", "Catalog initialization failed; rebuild separate copy")
        self._file()
        with self._db() as c:
            if c.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                fail("SCHEMA_MISMATCH", "Unsupported derived catalog schema")
            if c.execute("SELECT COUNT(*) FROM catalog_meta WHERE id=1").fetchone()[0] != 1:
                fail("SCHEMA_MISMATCH", "Invalid derived catalog metadata")
            if c.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                fail("STORAGE_ERROR", "Derived catalog database integrity failed")

    def _parent(self):
        try:
            info = self.path.parent.lstat()
        except OSError:
            fail("NOT_INITIALIZED", "Private catalog directory missing")
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077
                or self.path.parent.resolve() != self.path.parent):
            fail("STORAGE_ERROR", "Catalog parent must be private and canonical")

    def _file(self):
        try:
            info = self.path.lstat()
        except OSError:
            fail("NOT_INITIALIZED", "Derived catalog missing")
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            fail("STORAGE_ERROR", "Catalog must be a private regular file")

    @contextmanager
    def _db(self, write=False):
        c = None
        try:
            self._parent()
            self._file()
            c = sqlite3.connect(self.path.as_uri()+"?mode=rw", uri=True, timeout=10)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA synchronous=FULL")
            if c.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
                fail("STORAGE_ERROR", "Derived catalog requires rollback journal")
            if write:
                c.execute("BEGIN IMMEDIATE")
            yield c
            if write:
                c.commit()
        except sqlite3.Error:
            if c is not None:
                c.rollback()
            fail("STORAGE_ERROR", "Derived catalog operation failed; rebuild if corrupt")
        except BaseException:
            if c is not None:
                c.rollback()
            raise
        finally:
            if c is not None:
                c.close()

    @staticmethod
    def _meta(c):
        return c.execute("SELECT * FROM catalog_meta WHERE id=1").fetchone()

    @staticmethod
    def _admit_poll(meta, repo, stamp):
        if meta["repo"] is not None and meta["repo"].casefold() != repo.casefold():
            fail("SOURCE_MISMATCH", "Catalog is bound to another repository")
        if meta["attempted_at"] is not None and stamp < meta["attempted_at"]:
            fail("STALE_SNAPSHOT", "Older source observation cannot replace newer state")

    @staticmethod
    def _attempt(c, repo, commit, stamp, complete, errors):
        c.execute(
            "UPDATE catalog_meta SET repo=COALESCE(repo,?),attempted_commit=?,"
            "attempted_at=?,complete=?,errors=? WHERE id=1",
            (repo,commit,stamp,int(complete),dumps(errors)),
        )

    def begin_poll(self, repo, observed_at):
        repo, stamp = _repo(repo), _date(observed_at, "observed_at")
        with self._db(write=True) as c:
            self._admit_poll(self._meta(c), repo, stamp)
            self._attempt(c, repo, None, stamp, False, [{"code":"POLL_IN_PROGRESS"}])
            return self._sync_status(c)

    def needs_extraction(self, project, blob):
        project, blob = ident(project, "project"), _oid(blob, "blob")
        with self._db() as c:
            row = c.execute("SELECT extraction FROM content WHERE project=? AND blob=?",
                            (project,blob)).fetchone()
            return row is None or row["extraction"] is None

    @staticmethod
    def _sync_status(c):
        m = Catalog._meta(c)
        return {"repo":m["repo"],"commit":m["commit_id"],"observed_at":m["observed_at"],
                "attempted_commit":m["attempted_commit"],"attempted_at":m["attempted_at"],
                "complete":bool(m["complete"]),"errors":json.loads(m["errors"]),
                "non_authoritative":True}

    def reconcile(self, snapshot):
        """One complete (owner-attested) snapshot or a visible incomplete poll.

        Never retire/publish any documents from an incomplete snapshot.
        All metadata and literal evidence are validated before mutation.
        """
        _object(snapshot, ("repo","commit","observed_at","documents","errors"), ("notices",))
        repo, stamp = _repo(snapshot["repo"]), _date(snapshot["observed_at"], "observed_at")
        errors = _errors(snapshot["errors"])
        commit = snapshot["commit"]
        if commit is not None:
            commit = _oid(commit, "commit")
        elif not errors:
            fail("INVALID_ARGUMENT", "Complete poll must identify exact commit")
        prepared = {}
        content = {}
        notices = {}
        if not errors:
            try:
                docs = snapshot["documents"]
                unsupported = snapshot.get("notices",[])
                if (not isinstance(docs,list) or not isinstance(unsupported,list)
                        or len(docs)+len(unsupported)>MAX_DOCUMENTS):
                    fail("TOO_LARGE", "Invalid bounded document inventory")
                total = 0
                for d in docs:
                    _object(d, ("path","project","blob","author","date","text"), ("extraction",))
                    project, path = ident(d["project"],"project"), _path(d["path"])
                    blob = _oid(d["blob"],"blob")
                    author = _text(d["author"], "reported Git author", 300, empty=True)
                    date = _date(d["date"], "Git author date")
                    text = d["text"]
                    sha = _verify_blob(text,blob)
                    total += len(text.encode("utf-8"))
                    if total > MAX_SNAPSHOT_BYTES:
                        fail("TOO_LARGE", "Complete source inventory exceeds byte bound")
                    if path in prepared:
                        fail("INVALID_ARGUMENT","Duplicate source path")
                    prepared[path]=(project,blob,author,date)
                    ext = _extraction(d.get("extraction"), text, path)
                    key = (project,blob)
                    if key not in content:
                        excerpt = _excerpt(text)
                        words,truncated = _words(text,MAX_SEARCH_TERMS)
                        terms = " ".join(words)
                        content[key]=(sha,excerpt,terms,len(words),int(truncated),ext)
                    elif content[key][0] != sha:
                        fail("SOURCE_MISMATCH","Conflicting same-blob source bytes")
                    elif content[key][5] is None and ext is not None:
                        content[key]=(*content[key][:5],ext)
                # Reuse the source adapter's exclusions as defense in depth;
                # no lookup of archive content or unapproved filenames.
                from .workspace_source import notice_path_allowed, quarantine_path_allowed
                for item in unsupported:
                    _object(item,("code","project","path","blob"))
                    path,project=_path(item["path"]),ident(item["project"],"project")
                    blob=_oid(item["blob"],"blob")
                    parts=path.split("/")
                    code=item["code"]
                    allowed=(code=="UNSUPPORTED_FORMAT" and notice_path_allowed(path)
                             or code=="QUARANTINED_CONTENT" and quarantine_path_allowed(path))
                    if (not allowed or len(parts)<3 or parts[0]!="projects"
                            or path in prepared or path in notices):
                        fail("INVALID_ARGUMENT","Invalid coverage notice")
                    if code=="QUARANTINED_CONTENT" and (project,blob) in content:
                        fail("SOURCE_MISMATCH","Quarantined content cannot also enter current discovery")
                    notices[path]=(project,blob,item["code"])
            except StoreError as exc:
                errors=[{"code":exc.code}]
        with self._db(write=True) as c:
            m = self._meta(c)
            self._admit_poll(m,repo,stamp)
            if stamp == m["attempted_at"] and m["attempted_commit"] is not None and commit != m["attempted_commit"]:
                fail("STALE_SNAPSHOT", "Conflicting observation time; repoll source")
            if errors:
                self._attempt(c,repo,commit,stamp,False,errors)
                return self._sync_status(c)
            # Same immutable commit may be observed again, never with a new
            # inventory/provenance or a silently changed project mapping.
            digest = hashlib.sha256(dumps({"documents":sorted(prepared.items()),"notices":sorted(notices.items())}).encode()).hexdigest()
            historical = c.execute("SELECT digest FROM snapshots WHERE commit_id=?",
                                   (commit,)).fetchone()
            if historical is not None and historical["digest"] != digest:
                self._attempt(c,repo,commit,stamp,False,[{"code":"SNAPSHOT_CONFLICT"}])
                return self._sync_status(c)
            # Reject conflicting raw identity for a previously seen content key.
            for (project,blob),(sha,_,_,_,_,_) in content.items():
                old=c.execute("SELECT sha256 FROM content WHERE project=? AND blob=?",
                              (project,blob)).fetchone()
                if old is not None and old["sha256"] != sha:
                    self._attempt(c,repo,commit,stamp,False,[{"code":"SOURCE_MISMATCH"}])
                    return self._sync_status(c)
            c.execute("INSERT OR IGNORE INTO snapshots VALUES(?,?)",(commit,digest))
            for (project,blob),(sha,excerpt,terms,term_count,truncated,ext) in content.items():
                old=c.execute("SELECT extraction FROM content WHERE project=? AND blob=?",
                              (project,blob)).fetchone()
                if old is None:
                    c.execute("INSERT INTO content VALUES(?,?,?,?,?,?,?,?,?)",
                              (project,blob,sha,excerpt,terms,term_count,truncated,ext,_search_text(excerpt,terms,ext)))
                    c.execute("INSERT INTO jobs(project,blob,state) VALUES(?,?,'pending')",
                              (project,blob))
                elif old["extraction"] is None and ext is not None:
                    c.execute("UPDATE content SET extraction=?,search_text=? WHERE project=? AND blob=?",
                              (ext,_search_text(excerpt,terms,ext),project,blob))
            current = {row["path"]:row for row in c.execute(
                "SELECT * FROM revisions WHERE retired_commit IS NULL")}
            added = set(prepared)-set(current)
            deleted = set(current)-set(prepared)
            # Content-identical unique moves only: record inferred rename,
            # never arbitrarily pair duplicate content or cross scope.
            removed_keys = {}
            added_keys = {}
            for path in deleted:
                if path in notices:
                    continue
                row=current[path]
                removed_keys.setdefault((row["project"],row["blob"]),[]).append(path)
            for path in added:
                project,blob,_,_=prepared[path]
                added_keys.setdefault((project,blob),[]).append(path)
            renames = {
                values[0]:added_keys[key][0]
                for key,values in removed_keys.items()
                if len(values)==1 and len(added_keys.get(key,()))==1
            }
            for path,row in current.items():
                if path in prepared and prepared[path] == (row["project"],row["blob"],row["author"],row["date"]):
                    continue
                replacement = path in prepared
                reason=("quarantined" if path in notices and notices[path][2]=="QUARANTINED_CONTENT"
                        else "replaced" if replacement else "renamed" if path in renames else "deleted")
                c.execute("UPDATE revisions SET retired_commit=?,retired_at=?,"
                          "retired_reason=?,renamed_to=? WHERE id=?",
                          (commit,stamp,reason,renames.get(path),row["id"]))
            for path,(project,blob,author,date) in prepared.items():
                before=current.get(path)
                if before is not None and (before["project"],before["blob"],before["author"],before["date"]) == (project,blob,author,date):
                    continue
                c.execute("INSERT INTO revisions(project,path,path_search,blob,commit_id,author,date,observed_at)"
                          " VALUES(?,?,?,?,?,?,?,?)",(project,path,path.casefold(),blob,commit,author,date,stamp))
            # Current notices belong to the exact latest complete tree.
            # Incomplete attempts cannot erase or substitute their evidence.
            c.execute("DELETE FROM notices")
            c.executemany("INSERT INTO notices(path,project,blob,commit_id,code) VALUES(?,?,?,?,?)",
                          [(path,project,blob,commit,code) for path,(project,blob,code) in notices.items()])
            self._attempt(c,repo,commit,stamp,True,[])
            c.execute("UPDATE catalog_meta SET commit_id=?,observed_at=? WHERE id=1",(commit,stamp))
            return self._sync_status(c)

    @staticmethod
    def _entry(row, repo):
        # Validate persisted extraction structure again on read; it is not
        # accepted knowledge and does not form an authority even if grounded.
        ext=json.loads(row["extraction"]) if row["extraction"] is not None else None
        if ext is not None:
            _extraction(ext)
        current=row["retired_commit"] is None
        return {"project":row["project"],"path":row["path"],"blob":row["blob"],
                "repo":repo,"commit":row["commit_id"],"author":row["author"],
                "date":row["date"],"observed_at":row["observed_at"],
                "excerpt":row["excerpt"],"extraction":ext,"current":current,
                "search_coverage":{"terms":row["term_count"],"truncated":bool(row["terms_truncated"]),
                                   "normalization":"casefold_lexemes_2_to_64_chars"},
                "retired_commit":row["retired_commit"],"retired_at":row["retired_at"],
                "retired_reason":row["retired_reason"],"renamed_to":row["renamed_to"],
                "non_authoritative":True,
                "source":{"repo":repo,"commit":row["commit_id"],"path":row["path"],
                          "blob":row["blob"]}}

    def search(self, project, query, limit=20, history=False):
        project, limit = ident(project,"project"), _limit(limit)
        query = _text(query,"query",256,empty=True)
        if type(history) is not bool:
            fail("INVALID_ARGUMENT","history must be boolean")
        words=list(dict.fromkeys(TOKEN_RE.findall(query.casefold())))[:12]
        if query.strip() and not words:
            return []
        with self._db() as c:
            c.execute("BEGIN")
            repo=self._meta(c)["repo"]
            cond="r.project=?"
            if not history:
                cond+=" AND r.retired_commit IS NULL"
            args=[project]
            rank=""
            if words:
                term="(instr(r.path_search,?)>0 OR instr(d.search_text,?)>0)"
                cond+=" AND ("+" OR ".join(term for _ in words)+")"
                rank="+".join(term for _ in words)+" DESC,"
                for w in words:
                    args.extend((w,w))
                for w in words:
                    args.extend((w,w))
            sql=("SELECT r.*,d.excerpt,d.extraction,d.term_count,d.terms_truncated FROM revisions r JOIN content d "
                 "ON r.project=d.project AND r.blob=d.blob WHERE "+cond+
                 " ORDER BY (r.retired_commit IS NULL) DESC,"+rank+
                 "r.observed_at DESC,r.path,r.id DESC LIMIT ?")
            return [self._entry(x,repo) for x in c.execute(sql,(*args,limit))]

    def list_current(self, project, after="", limit=100, expected_commit=None):
        project,limit=ident(project,"project"),_limit(limit)
        if after:
            after=_path(after)
        elif after != "":
            fail("INVALID_ARGUMENT","Invalid path cursor")
        if expected_commit is not None:
            expected_commit=_oid(expected_commit,"commit")
        with self._db() as c:
            c.execute("BEGIN")
            m=self._meta(c)
            if expected_commit is not None and m["commit_id"]!=expected_commit:
                fail("STALE_SNAPSHOT","Current source commit changed; restart listing")
            rows=c.execute("SELECT r.*,d.excerpt,d.extraction,d.term_count,d.terms_truncated FROM revisions r JOIN content d "
                           "ON r.project=d.project AND r.blob=d.blob WHERE r.project=? "
                           "AND r.retired_commit IS NULL AND r.path>? ORDER BY r.path LIMIT ?",
                           (project,after,limit))
            return [self._entry(x,m["repo"]) for x in rows]

    def source(self, project, path, commit, blob=None):
        project,path=ident(project,"project"),_path(path)
        commit=_oid(commit,"commit")
        args=[project,path,commit]
        sql=("SELECT r.*,d.excerpt,d.extraction,d.term_count,d.terms_truncated FROM revisions r JOIN content d "
             "ON r.project=d.project AND r.blob=d.blob WHERE r.project=? AND r.path=? AND r.commit_id=?")
        if blob is not None:
            sql+=" AND r.blob=?"
            args.append(_oid(blob,"blob"))
        sql+=" ORDER BY r.id DESC LIMIT 1"
        with self._db() as c:
            c.execute("BEGIN")
            row=c.execute(sql,args).fetchone()
            return self._entry(row,self._meta(c)["repo"]) if row else None

    def related(self, project, path, commit, limit=20):
        """Bounded same-project discovery hints, *not* contradiction proof.

        Exact historical anchor, latest complete snapshot candidates. A single
        read transaction avoids mixing snapshots. No cross-project candidates,
        chronological authority, accepted decisions or inferred supersession.
        """
        project,path=ident(project,"project"),_path(path)
        commit,limit=_oid(commit,"commit"),_limit(limit)
        with self._db() as c:
            c.execute("BEGIN")
            m=self._meta(c)
            select=("SELECT r.*,d.excerpt,d.extraction,d.term_count,d.terms_truncated FROM revisions r JOIN content d "
                    "ON r.project=d.project AND r.blob=d.blob WHERE r.project=?")
            anchor=c.execute(select+" AND r.path=? AND r.commit_id=? ORDER BY r.id DESC LIMIT 1",
                             (project,path,commit)).fetchone()
            if anchor is None:
                return None
            left=self._entry(anchor,m["repo"])
            candidates=c.execute(select+" AND r.retired_commit IS NULL AND r.id<>? "
                                 "ORDER BY (r.blob=?) DESC,r.path LIMIT ?",
                                 (project,anchor["id"],anchor["blob"],MAX_RELATED_CANDIDATES+1)).fetchall()
            base=left["extraction"] or {}
            base_keywords={w.casefold() for w in base.get("keywords",[])}
            base_claims=[(claim,*_claim_topics(claim)) for claim in base.get("claims",[])]
            matches=[]
            for row in candidates[:MAX_RELATED_CANDIDATES]:
                right=self._entry(row,m["repo"])
                extracted=right["extraction"] or {}
                shared=sorted(base_keywords.intersection(w.casefold() for w in extracted.get("keywords",[])))
                reasons=[]
                conflicts=[]
                if left["blob"]==right["blob"]:
                    reasons.append("identical_blob")
                if _references(left,right["path"]) or _references(right,left["path"]):
                    reasons.append("source_reference")
                if shared:
                    reasons.append("keyword_overlap")
                if left["blob"]!=right["blob"]:
                    right_claims=[(claim,*_claim_topics(claim)) for claim in extracted.get("claims",[])]
                    for first,sign,topics in base_claims:
                        if not sign:
                            continue
                        for second,other_sign,other_topics in right_claims:
                            common=sorted(topics.intersection(other_topics))
                            if other_sign==-sign and common:
                                conflicts.append({"left_claim":first,"right_claim":second,
                                                  "reason":"opposite_polarity_shared_terms",
                                                  "shared_terms":common[:12]})
                                if len(conflicts)>=MAX_RELATED_CONFLICTS:
                                    break
                        if len(conflicts)>=MAX_RELATED_CONFLICTS:
                            break
                if conflicts:
                    reasons.append("possible_conflict")
                if not reasons:
                    continue
                rank=(int("identical_blob" in reasons),int(bool(conflicts)),
                      int("source_reference" in reasons),len(shared))
                matches.append((rank,right["path"],{"source":right["source"],"reasons":reasons,
                        "shared_keywords":shared,"possible_conflicts":conflicts}))
            matches.sort(key=lambda item:(tuple(-v for v in item[0]),item[1]))
            return {"project":project,"source":left["source"],"snapshot_commit":m["commit_id"],
                    "snapshot_complete":bool(m["complete"]),"non_authoritative":True,"partial":True,
                    "scanned_documents":min(len(candidates),MAX_RELATED_CANDIDATES),
                    "candidate_limit":MAX_RELATED_CANDIDATES,
                    "truncated":len(candidates)>MAX_RELATED_CANDIDATES or len(matches)>limit,
                    "related":[item[2] for item in matches[:limit]]}

    def status(self, project):
        project=ident(project,"project")
        with self._db() as c:
            c.execute("BEGIN")
            result=self._sync_status(c)
            # Never include paths, counts or detailed errors of other projects.
            own=[e for e in result["errors"] if e.get("project")==project]
            if not result["complete"] and not own:
                own=[{"code":"INCOMPLETE_SNAPSHOT"}]
            result["errors"]=own
            stats=c.execute("SELECT COUNT(*) n,COALESCE(SUM(retired_commit IS NULL),0) active "
                            "FROM revisions WHERE project=?",(project,)).fetchone()
            truncated=c.execute("SELECT COUNT(*) FROM revisions r JOIN content d ON r.project=d.project "
                                "AND r.blob=d.blob WHERE r.project=? AND r.retired_commit IS NULL "
                                "AND d.terms_truncated=1",(project,)).fetchone()[0]
            job_counts={r["state"]:r["n"] for r in c.execute(
                "SELECT state,COUNT(*) n FROM jobs WHERE project=? GROUP BY state",(project,))}
            notice_counts={r["code"]:r["n"] for r in c.execute(
                "SELECT code,COUNT(*) n FROM notices WHERE project=? GROUP BY code",(project,))}
            unsupported=notice_counts.get("UNSUPPORTED_FORMAT",0)
            quarantined=notice_counts.get("QUARANTINED_CONTENT",0)
            unprocessed=unsupported+quarantined
            notices=[{"code":r["code"],"project":r["project"],"path":r["path"],
                      "blob":r["blob"],"commit":r["commit_id"]} for r in c.execute(
                          "SELECT * FROM notices WHERE project=? ORDER BY path LIMIT ?",
                          (project,MAX_STATUS_NOTICES))]
            result.update(project=project,documents=stats["active"],history_revisions=stats["n"],
                          search_truncated_documents=truncated,unsupported_documents=unsupported,
                          quarantined_documents=quarantined,unprocessed_documents=unprocessed,
                          notices=notices,notices_truncated=unprocessed>len(notices),
                          projection_partial=bool(not result["complete"] or unprocessed or truncated),
                          pending_jobs=job_counts.get("pending",0)+job_counts.get("running",0),
                          failed_jobs=job_counts.get("failed",0),completed_jobs=job_counts.get("complete",0),
                          skipped_jobs=job_counts.get("skipped",0),
                          job_errors=[{"code":r["error"],"count":r["n"]} for r in c.execute(
                              "SELECT error,COUNT(*) n FROM jobs WHERE project=? AND state IN ('failed','skipped') "
                              "AND error IS NOT NULL GROUP BY error ORDER BY n DESC,error LIMIT 32",(project,))])
            return result

    def next_job(self):
        now=time.time()
        with self._db(write=True) as c:
            row=c.execute("SELECT * FROM jobs WHERE state='pending' OR "
                          "(state='failed' AND next_at<=?) OR (state='running' AND lease_until<=?) "
                          "ORDER BY CASE state WHEN 'pending' THEN 0 ELSE 1 END,id LIMIT 1",(now,now)).fetchone()
            if row is None:
                return None
            ref=c.execute("SELECT path,commit_id FROM revisions WHERE project=? AND blob=? "
                          "ORDER BY id LIMIT 1",
                          (row["project"],row["blob"])).fetchone()
            if ref is None:
                fail("STORAGE_ERROR","No immutable source reference for job")
            token=uuid.uuid4().hex
            attempts=row["attempts"]+1
            c.execute("UPDATE jobs SET state='running',token=?,lease_until=?,claim_path=?,"
                      "claim_commit=?,attempts=? WHERE id=?",(token,now+JOB_LEASE_SECONDS,
                            ref["path"],ref["commit_id"],attempts,row["id"]))
            return {"id":row["id"],"token":token,"project":row["project"],"blob":row["blob"],
                    "repo":self._meta(c)["repo"],"commit":ref["commit_id"],"path":ref["path"],
                    "attempts":attempts}

    @staticmethod
    def _claimed(c,job):
        if not isinstance(job,dict) or type(job.get("id")) is not int:
            return None
        row=c.execute("SELECT * FROM jobs WHERE id=?",(job["id"],)).fetchone()
        if (row is None or row["state"]!="running" or row["lease_until"]<=time.time()
                or not isinstance(job.get("token"),str) or job["token"]!=row["token"]
                or job.get("repo")!=Catalog._meta(c)["repo"] or
                any(job.get(k)!=row[v] for k,v in (("project","project"),("blob","blob"),
                  ("commit","claim_commit"),("path","claim_path"),("attempts","attempts")))):
            return None
        return row

    def finish_job(self,job,result):
        """Settle only an exact unexpired attempt with literal pinned evidence.

        The trusted worker includes transient job['text'] read from the exact
        Git ref; it is not persisted. A stale token never settles a newer job.
        """
        with self._db(write=True) as c:
            row=self._claimed(c,job)
            if row is None:
                return False
            text=job.get("text")
            sha=_verify_blob(text,row["blob"])
            encoded=_extraction(result,text,row["claim_path"])
            if encoded is None:
                fail("INVALID_ARGUMENT","Job result requires extraction")
            old=c.execute("SELECT sha256,excerpt,terms,extraction FROM content WHERE project=? AND blob=?",
                          (row["project"],row["blob"])).fetchone()
            if old is None or old["sha256"]!=sha:
                fail("SOURCE_MISMATCH","Exact source differs from stored content identity")
            status=result.get("enrichment_status")
            if status == "pending":
                self._fail_row(c,row,_code(result.get("enrichment_error")))
                return True
            if status not in {"complete","skipped"}:
                fail("INVALID_ARGUMENT","Job result must declare enrichment outcome")
            if status=="complete" and result["method"]!="deterministic+ollama":
                fail("INVALID_ARGUMENT","Complete enrichment must identify its method")
            if status=="skipped" and result["method"]!="deterministic":
                fail("INVALID_ARGUMENT","Skipped enrichment must retain deterministic method")
            existing=json.loads(old["extraction"]) if old["extraction"] else None
            if existing is not None and any(claim not in result["claims"] for claim in existing["claims"]):
                fail("SOURCE_MISMATCH","Enrichment cannot remove prior grounded claims")
            # The deterministic baseline may contain deliberately bounded literal
            # clips. New model-selected claims must instead retain complete
            # trimmed lines and the deterministic label, so negation/conditions
            # cannot be dropped or reclassified by a model or worker.
            baseline=existing["claims"] if existing is not None else extract(text,path=row["claim_path"])["claims"]
            if any(claim not in baseline and not model_claim_grounded(claim,text)
                   for claim in result["claims"]):
                fail("SOURCE_MISMATCH","Added claim lacks complete grounded evidence or deterministic kind")
            c.execute("UPDATE content SET extraction=?,search_text=? WHERE project=? AND blob=?",
                      (encoded,_search_text(old["excerpt"],old["terms"],encoded),
                       row["project"],row["blob"]))
            state="skipped" if status=="skipped" else "complete"
            error=_code(result["enrichment_error"]) if status=="skipped" else None
            c.execute("UPDATE jobs SET state=?,token=NULL,lease_until=NULL,"
                      "claim_path=NULL,claim_commit=NULL,error=? WHERE id=?",(state,error,row["id"]))
            return True

    @staticmethod
    def _fail_row(c,row,code):
        # Failed attempts are retryable, but no tight loop can starve discovery.
        delay=min(MAX_RETRY_SECONDS,2 ** min(12,max(0,row["attempts"]-1)))
        c.execute("UPDATE jobs SET state='failed',next_at=?,error=?,token=NULL,lease_until=NULL,"
                  "claim_path=NULL,claim_commit=NULL WHERE id=?",(time.time()+delay,code,row["id"]))

    def fail_job(self,job,code):
        with self._db(write=True) as c:
            row=self._claimed(c,job)
            if row is None:
                return False
            self._fail_row(c,row,_code(code))
            return True
