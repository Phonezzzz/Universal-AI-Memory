"""Scoped local NDJSON workspace knowledge adapter.

Run only as a **trusted service-side process** with configured, fixed state
root, catalog, non-owner principal and token-file. The default client protocol supplies one
UTF-8 newline-terminated {"method": "...", "args": {...}} per request, and
receives {"ok": bool, "result": ...} or {"ok": false, "error": ...}.

Example (operator-provisioned paths/identity; never an unrestricted client
shell running as the service UID):

    python3 -m integrations.workspace_access --root /private/uam \
      --catalog /private/catalog/catalog.sqlite3 --principal agent-a \
      --token-file /private/credentials/agent-a.token

Add --mcp for scoped MCP JSON-RPC stdio (legacy initialize/lifecycle, seven
workspace/decision/proposal tools). A future restricted SSH forced-command may pin this invocation after separate
host/UID/key authorization. This module does not configure SSH, start a
listener, access a checkout or accept credentials/paths to local state from
the wire. Same-UID direct shell access is NOT a security boundary.

Methods: workspace/search(project,query[,limit,history]), workspace/status
(project), workspace/source(project,path,commit[,blob]), workspace/related(project,path,commit[,limit]), decision/search
(project,query[,limit,after]), decision/get(project,id) and knowledge/propose
(the existing exact Store arguments with project scope, requiring read and
propose grants). Only bounded derived excerpts and exact pinned source
locators are returned for workspace documents. They are untrusted evidence,
not current authoritative decisions or permission to act. Search of accepted
decisions is a filtered page over the existing knowledge/search route; use
the returned cursor even for an empty page with has_more=true. Historical
decisions require an explicit known ID through decision/get. No review,
promotion, retirement, administration, arbitrary SQL or side-effect route.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable

from integrations.mcp_bridge import Bridge, rpc_error, rpc_result, spec, TXT, STR, BOOL
from uam.server import Registry, TransportError, error, json_decode, json_encode, read_token
from uam.store import Store, StoreError, SECRET_RE, ident, integer, keys, txt

MAX_REQUEST_BYTES = 256 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_QUERY_BYTES = 8192
MAX_CATALOG_QUERY_CHARS = 256
MAX_PATH_BYTES = 4096
MAX_PATH_CHARS = 1024
MAX_LIMIT = 100
OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
ERROR_CODE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,95}\Z")
METHODS = frozenset({
    "workspace/search", "workspace/status", "workspace/source", "workspace/related",
    "decision/search", "decision/get", "knowledge/propose",
})
ROW_KEYS = frozenset({
    "project", "path", "blob", "repo", "commit", "author", "date",
    "excerpt", "extraction", "current", "source", "retired_commit",
    "retired_at", "retired_reason", "renamed_to", "observed_at",
    "non_authoritative", "search_coverage",
})
STATUS_KEYS = frozenset({
    "project", "repo", "commit", "observed_at", "complete", "attempted_commit",
    "attempted_at", "errors", "documents", "history_revisions", "pending_jobs",
    "failed_jobs", "completed_jobs", "skipped_jobs", "job_errors", "search_truncated_documents", "unsupported_documents", "quarantined_documents", "unprocessed_documents", "notices",
    "notices_truncated", "projection_partial", "non_authoritative",
})


class CatalogIntegrityError(Exception):
    """Malformed or unsafe result from the local derived-catalog boundary."""


def _open_catalog(path: Path, *, create=False):
    from uam.workspace_catalog import Catalog
    return Catalog(path, create=create)


def _denied() -> StoreError:
    return StoreError("NOT_FOUND_OR_DENIED", "Resource not available for requested permission")


def _bool(value: Any, label: str) -> bool:
    if type(value) is not bool:
        raise StoreError("INVALID_ARGUMENT", f"Invalid {label}")
    return value


def _oid(value: Any, label: str) -> str:
    if not isinstance(value, str) or not OID.fullmatch(value):
        raise StoreError("INVALID_ARGUMENT", f"{label} must be a full lowercase Git object ID")
    return value


def _source_path(value: Any) -> str:
    path = txt(value, "path", max_bytes=MAX_PATH_BYTES)
    if (len(path) > MAX_PATH_CHARS or "\\" in path
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
            or any(part in {"", ".", "..", ".git"} for part in path.split("/"))):
        raise StoreError("INVALID_ARGUMENT", "Expected an exact relative Git source path")
    return path


def _has_secret(value: Any) -> bool:
    # Validate decoded strings, too: JSON escaping can break up a plaintext
    # pattern (for example a newline between a label and its value).
    if isinstance(value, str):
        return SECRET_RE.search(value) is not None
    if isinstance(value, dict):
        return any(_has_secret(k) or _has_secret(v)
                   or (isinstance(v, str) and SECRET_RE.search(f"{k}: {v}") is not None)
                   for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_secret(item) for item in value)
    return False


def _safe_catalog_return(row: dict) -> dict:
    """Fail closed for recognizable secrets or malformed/oversize derivation."""
    try:
        payload = json_encode(row)
        rendered = payload.decode("utf-8")
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise CatalogIntegrityError from exc
    if (len(payload) > MAX_RESPONSE_BYTES or SECRET_RE.search(rendered)
            or _has_secret(row)):
        raise CatalogIntegrityError
    return row


def _catalog_row(row: Any, project: str) -> dict:
    required = {"project", "path", "blob", "repo", "commit", "author", "date",
                "excerpt", "extraction", "current", "source"}
    if (not isinstance(row, dict) or not required <= row.keys()
            or row["project"] != project or type(row["current"]) is not bool
            or row.get("non_authoritative", True) is not True):
        raise CatalogIntegrityError
    safe = {k: row[k] for k in ROW_KEYS if k in row}
    source = row["source"]
    try:
        exact = {"repo": txt(row["repo"], "repo", max_bytes=4096),
                 "commit": _oid(row["commit"], "commit"), "blob": _oid(row["blob"], "blob"),
                 "path": _source_path(row["path"])}
    except StoreError as exc:
        raise CatalogIntegrityError from exc
    if not isinstance(source, dict) or any(source.get(k) != v for k, v in exact.items()):
        raise CatalogIntegrityError
    # Source locators are plain immutable data, never an executable URL or
    # path to the catalog/check-out. Drop undocumented source fields.
    safe["source"] = exact
    coverage = safe.get("search_coverage")
    if "search_coverage" in safe and (not isinstance(coverage, dict)
            or set(coverage) != {"terms","truncated","normalization"}
            or type(coverage["terms"]) is not int or not 0 <= coverage["terms"] < 2**63
            or type(coverage["truncated"]) is not bool
            or not isinstance(coverage["normalization"], str) or not coverage["normalization"]
            or len(coverage["normalization"]) > 128):
        raise CatalogIntegrityError
    safe["non_authoritative"] = True
    safe["untrusted_data"] = True
    return _safe_catalog_return(safe)


def _catalog_status(value: Any, project: str) -> dict:
    if (not isinstance(value, dict) or value.get("project") != project
            or type(value.get("complete")) is not bool
            or value.get("non_authoritative", True) is not True):
        raise CatalogIntegrityError
    out = {k: value[k] for k in STATUS_KEYS if k in value}
    errors = value.get("errors", [])
    if not isinstance(errors, list) or len(errors) > 256:
        raise CatalogIntegrityError
    scoped_errors = []
    for item in errors:
        if (not isinstance(item, dict) or not isinstance(item.get("code"), str)
                or not ERROR_CODE.fullmatch(item["code"])
                or ("project" in item and item["project"] != project)
                or ("path" in item and item.get("project") != project)):
            raise CatalogIntegrityError
        scoped_errors.append({k: item[k] for k in ("code", "project", "path") if k in item})
    for key in ("documents", "history_revisions", "pending_jobs", "failed_jobs",
                "completed_jobs", "skipped_jobs", "search_truncated_documents", "unsupported_documents", "quarantined_documents", "unprocessed_documents"):
        if key in out and (type(out[key]) is not int or not 0 <= out[key] < 2**63):
            raise CatalogIntegrityError
    job_errors = value.get("job_errors", [])
    if not isinstance(job_errors, list) or len(job_errors) > 256:
        raise CatalogIntegrityError
    for item in job_errors:
        if (not isinstance(item, dict) or set(item) != {"code", "count"}
                or not isinstance(item["code"], str) or not ERROR_CODE.fullmatch(item["code"])
                or type(item["count"]) is not int or not 1 <= item["count"] < 2**63):
            raise CatalogIntegrityError
    if "job_errors" in value:
        out["job_errors"] = job_errors
    notice_fields = {"unsupported_documents", "notices", "notices_truncated", "projection_partial"}
    if (notice_fields | {"quarantined_documents","unprocessed_documents"}) & out.keys():
        # Current catalog reports separate unsupported/quarantined counts
        # and their explicit sum. Older fixtures without either new field
        # describe unsupported-format omissions only.
        if not notice_fields <= out.keys():
            raise CatalogIntegrityError
        quarantine_count = out.get("quarantined_documents",0)
        if "unprocessed_documents" in out or "quarantined_documents" in out:
            if not {"unprocessed_documents","quarantined_documents"} <= out.keys():
                raise CatalogIntegrityError
            total = out["unprocessed_documents"]
            unsupported_count = out["unsupported_documents"]
            if "quarantined_documents" not in out or total != unsupported_count + quarantine_count:
                raise CatalogIntegrityError
        else:
            total = out["unsupported_documents"]
            unsupported_count = total
        if (unsupported_count < 0 or quarantine_count > total
                or type(out["notices_truncated"]) is not bool
                or type(out["projection_partial"]) is not bool
                or not isinstance(out["notices"], list) or len(out["notices"]) > 64
                or len(out["notices"]) > total
                or out["notices_truncated"] != (len(out["notices"]) < total)
                or out["projection_partial"] != (not out["complete"]
                    or total > 0 or out.get("search_truncated_documents",0) > 0)):
            raise CatalogIntegrityError
        notices = []
        for notice in out["notices"]:
            if (not isinstance(notice,dict) or set(notice) != {"code","project","path","blob","commit"}
                    or notice["code"] not in ("UNSUPPORTED_FORMAT","QUARANTINED_CONTENT") or notice["project"] != project
                    or notice["commit"] != out.get("commit")):
                raise CatalogIntegrityError
            try:
                notices.append({"code":notice["code"],"project":project,
                                "path":_source_path(notice["path"]),
                                "commit":_oid(notice["commit"],"commit"),
                                "blob":_oid(notice["blob"],"blob")})
            except StoreError as exc:
                raise CatalogIntegrityError from exc
        shown_quarantine = sum(n["code"] == "QUARANTINED_CONTENT" for n in notices)
        if shown_quarantine > quarantine_count or len(notices) - shown_quarantine > unsupported_count:
            raise CatalogIntegrityError
        out["notices"] = notices
    out["errors"] = scoped_errors
    out["non_authoritative"] = True
    out["untrusted_data"] = True
    return _safe_catalog_return(out)


def _locator(value: Any) -> dict:
    if not isinstance(value, dict) or set(value) != {"repo", "commit", "path", "blob"}:
        raise CatalogIntegrityError
    try:
        return {"repo": txt(value["repo"], "repo", max_bytes=4096),
                "commit": _oid(value["commit"], "commit"), "blob": _oid(value["blob"], "blob"),
                "path": _source_path(value["path"])}
    except StoreError as exc:
        raise CatalogIntegrityError from exc


def _bounded_terms(value: Any) -> list:
    if (not isinstance(value, list) or len(value) > 100
            or any(not isinstance(x, str) or not x or len(x) > 256 for x in value)):
        raise CatalogIntegrityError
    return value


def _claim(value: Any) -> dict:
    if not isinstance(value, dict) or set(value) != {"kind", "text", "line_start", "line_end", "quote"}:
        raise CatalogIntegrityError
    if (any(not isinstance(value[k], str) or len(value[k]) > 4096 for k in ("kind","text","quote"))
            or any(type(value[k]) is not int for k in ("line_start","line_end"))
            or not 1 <= value["line_start"] <= value["line_end"] <= 1_000_000):
        raise CatalogIntegrityError
    return value


def _related(value: Any, project: str, path: str, commit: str, limit: int) -> dict:
    required = {"project","source","snapshot_commit","snapshot_complete","non_authoritative",
                "partial","scanned_documents","candidate_limit","truncated","related"}
    if (not isinstance(value, dict) or set(value) != required or value["project"] != project
            or value["non_authoritative"] is not True or value["partial"] is not True
            or type(value["snapshot_complete"]) is not bool or type(value["truncated"]) is not bool
            or any(type(value[k]) is not int or not 0 <= value[k] < 2**63
                   for k in ("scanned_documents","candidate_limit"))
            or not isinstance(value["related"], list) or len(value["related"]) > limit):
        raise CatalogIntegrityError
    source = _locator(value["source"])
    if source["path"] != path or source["commit"] != commit:
        raise CatalogIntegrityError
    if value["snapshot_commit"] is not None:
        try:
            _oid(value["snapshot_commit"], "snapshot_commit")
        except StoreError as exc:
            raise CatalogIntegrityError from exc
    entries = []
    for row in value["related"]:
        if not isinstance(row, dict) or set(row) != {"source","reasons","shared_keywords","possible_conflicts"}:
            raise CatalogIntegrityError
        peer = _locator(row["source"])
        reasons = _bounded_terms(row["reasons"])
        if (peer["repo"] != source["repo"] or peer == source
                or not reasons or not set(reasons) <= {"identical_blob","source_reference","keyword_overlap","possible_conflict"}):
            raise CatalogIntegrityError
        conflicts = row["possible_conflicts"]
        if not isinstance(conflicts, list) or len(conflicts) > 100:
            raise CatalogIntegrityError
        candidates = []
        for candidate in conflicts:
            if (not isinstance(candidate, dict) or set(candidate) != {"left_claim","right_claim","reason","shared_terms"}
                    or candidate["reason"] != "opposite_polarity_shared_terms"):
                raise CatalogIntegrityError
            candidates.append({"left_claim": _claim(candidate["left_claim"]),
                               "right_claim": _claim(candidate["right_claim"]),
                               "reason": candidate["reason"],
                               "shared_terms": _bounded_terms(candidate["shared_terms"]),
                               "candidate_only": True})
        entries.append({"source":peer,"reasons":reasons,"shared_keywords":_bounded_terms(row["shared_keywords"]),
                        "possible_conflicts":candidates,"non_authoritative":True})
    return _safe_catalog_return({**value,"source":source,"related":entries,"untrusted_data":True})


class WorkspaceAccess:
    """Trusted dispatcher. Bind identity at launch, authenticate on every call."""

    def __init__(
        self, root: str | Path, catalog: str | Path, principal: str,
        token_file: str | Path, *, catalog_factory: Callable[..., Any] = _open_catalog,
    ) -> None:
        self.root = Path(root)
        self.catalog_path = Path(catalog)
        self.principal = principal
        self.token_file = Path(token_file)
        self.catalog_factory = catalog_factory

    def request(self, request: Any) -> dict:
        if self.principal == "owner":
            return error("UNAUTHENTICATED", "Invalid principal or credential")
        try:
            token = read_token(self.token_file)
        except TransportError as exc:
            return error(exc.code, exc.message)
        return self.request_with_token(request, self.principal, token)

    def request_with_token(self, request: Any, principal: str, token: str) -> dict:
        """Trusted broker-only entry. Wire request still has exactly method/args.

        Authentication token is not persisted or treated as a route argument.
        """
        if (not isinstance(request, dict) or set(request) != {"method", "args"}
                or not isinstance(request.get("method"), str)
                or not isinstance(request.get("args"), dict)):
            return error("INVALID_ARGUMENT", "Request must contain exactly method and args")
        method, args = request["method"], request["args"]
        if method not in METHODS:
            return error("METHOD_NOT_ALLOWED", "Workspace adapter method not exposed")
        try:
            wire = json_encode(args)
            if len(wire) > MAX_REQUEST_BYTES:
                return error("INVALID_ARGUMENT", "Request exceeds byte limit")
            if SECRET_RE.search(wire.decode("utf-8")) or _has_secret(args):
                return error("SECRET_REJECTED", "Recognizable secret detected in arguments")
            # Never grant a model-facing administrative principal. The
            # registry's shared lock remains held through authorization,
            # catalog/Store call and final permission recheck.
            if principal == "owner":
                return error("UNAUTHENTICATED", "Invalid principal or credential")
            with Registry(self.root).authenticate(principal, token) as principal:
                store = Store(self.root, create=False)
                result = self._authorized(store, principal, method, args)
                envelope = {"ok": True, "result": result}
                if len(json_encode(envelope)) > MAX_RESPONSE_BYTES:
                    return error("RESPONSE_TOO_LARGE",
                                 "No partial result returned; use smaller read scope/limit or inspect proposal state")
                return envelope
        except TransportError as exc:
            return error(exc.code, exc.message)
        except StoreError as exc:
            # Store emits typed and sanitized errors. Do not copy arbitrary
            # arguments or exception details into the response.
            return error(exc.code, exc.message)
        except CatalogIntegrityError:
            return error("CATALOG_INTEGRITY", "Derived result failed consistency or safety checks")
        except (ValueError, TypeError, UnicodeError, RecursionError):
            return error("INVALID_ARGUMENT", "Invalid request or unsupported encoding")
        except Exception:
            return error("CATALOG_UNAVAILABLE", "Workspace request unavailable; re-read state before retrying")

    @staticmethod
    def _project(store: Store, principal: str, project: Any) -> str:
        # Owner is a reserved personal scope, not a catalog project.
        project = ident(project, "project")
        if project == "owner":
            raise _denied()
        store.call(principal, "project/get", {"id": project})
        return project

    def _catalog(self, method: str, *args, **kwargs):
        # Even typed errors from a derived catalog are not public Store
        # responses; never include underlying messages, locators or paths.
        try:
            catalog = self.catalog_factory(self.catalog_path, create=False)
            return getattr(catalog, method)(*args, **kwargs)
        except Exception as exc:
            raise StoreError("CATALOG_UNAVAILABLE", "Workspace catalog unavailable") from exc

    def _authorized(self, store: Store, principal: str, method: str, args: dict) -> dict:
        if method == "knowledge/propose":
            keys(args, ("id", "scope", "kind", "title", "text", "source"),
                 ("confidence", "supersedes"))
            self._project(store, principal, args["scope"])
            # Existing Store checks propose ACL, quarantine, exact current
            # supersedes and downgrades agent self-reported fact/verified.
            # No Catalog observation is promoted automatically.
            return store.call(principal, method, args)
        if method in {"workspace/search", "decision/search"}:
            optional = ("limit", "history") if method == "workspace/search" else ("limit", "after")
            keys(args, ("project", "query"), optional)
            project = self._project(store, principal, args["project"])
            query = txt(args["query"], "query", empty=True, max_bytes=MAX_QUERY_BYTES)
            limit = integer(args.get("limit", 20), "limit", 1, MAX_LIMIT)
            if method == "decision/search":
                after = txt(args.get("after", ""), "after", empty=True, max_bytes=256)
                found = store.call(principal, "knowledge/search",
                                   {"scope": project, "query": query, "limit": limit, "after": after})
                if found["scope"] != project or any(x["scope"] != project for x in found["results"]):
                    raise _denied()
                return {**found, "results": [x for x in found["results"] if x["kind"] == "decision"],
                        "decision_filter": "filtered page; follow next_after when has_more"}
            if len(query) > MAX_CATALOG_QUERY_CHARS or "\x00" in query:
                raise StoreError("INVALID_ARGUMENT", "Catalog query exceeds supported bound")
            history = _bool(args.get("history", False), "history")
            rows = self._catalog("search", project, query, limit=limit, history=history)
            if not isinstance(rows, list) or len(rows) > limit:
                raise CatalogIntegrityError
            result = {"project": project, "results": [_catalog_row(row, project) for row in rows],
                      "history_requested": history, "limit": limit,
                      "completeness": "not_established_by_search; consult workspace/status",
                      "non_authoritative": True, "untrusted_data": True}
            # Do not release catalog data if an independent project grant
            # was revoked while building the response. In-flight/already
            # delivered bytes cannot be recalled; owner must still protect
            # service UID, enforce grants and revoke at the authority.
            self._project(store, principal, project)
            return result
        if method == "decision/get":
            keys(args, ("project", "id"))
            project = self._project(store, principal, args["project"])
            record = store.call(principal, "knowledge/get", {"id": args["id"]})
            if record["scope"] != project or record["kind"] != "decision":
                raise _denied()
            return {"record": record, "project": project, "untrusted_data": True}
        if method == "workspace/status":
            keys(args, ("project",))
            project = self._project(store, principal, args["project"])
            result = _catalog_status(self._catalog("status", project), project)
            self._project(store, principal, project)
            return result
        if method == "workspace/related":
            keys(args, ("project", "path", "commit"), ("limit",))
            project = self._project(store, principal, args["project"])
            path = _source_path(args["path"])
            commit = _oid(args["commit"], "commit")
            limit = integer(args.get("limit", 20), "limit", 1, MAX_LIMIT)
            value = self._catalog("related", project, path, commit, limit=limit)
            if value is None:
                raise _denied()
            result = _related(value, project, path, commit, limit)
            self._project(store, principal, project)
            return result
        if method == "workspace/source":
            keys(args, ("project", "path", "commit"), ("blob",))
            project = self._project(store, principal, args["project"])
            path = _source_path(args["path"])
            commit = _oid(args["commit"], "commit")
            blob = _oid(args["blob"], "blob") if "blob" in args else None
            row = self._catalog("source", project, path, commit, blob)
            if row is None:
                raise _denied()
            document = _catalog_row(row, project)
            if (document["path"] != path or document["commit"] != commit
                    or (blob is not None and document["blob"] != blob)):
                raise CatalogIntegrityError
            self._project(store, principal, project)
            return {"project": project, "document": document, "non_authoritative": True,
                    "untrusted_data": True}
        # Only known methods can reach this dispatcher.
        raise StoreError("METHOD_NOT_ALLOWED", "Workspace adapter method not exposed")


def run_stdio(adapter: WorkspaceAccess, incoming, outgoing) -> None:
    """One bounded JSON request per line; malformed/oversize framing stops safely."""
    while True:
        line = incoming.readline(MAX_REQUEST_BYTES + 1)
        if not line:
            return
        malformed = len(line) > MAX_REQUEST_BYTES or not line.endswith(b"\n")
        if malformed:
            reply = error("INVALID_REQUEST", "Invalid or oversized JSON line")
        else:
            try:
                reply = adapter.request(json_decode(line))
            except TransportError:
                reply = error("INVALID_JSON", "Expected strict UTF-8 JSON")
        outgoing.write(json_encode(reply) + b"\n")
        outgoing.flush()
        if malformed:
            return


# Fixed, separate model-facing tool inventory: the legacy core MCP Bridge
# provides lifecycle only, never its default generic tools/list or tools/call.
MCP_LIMIT = {"type":"integer","minimum":1,"maximum":MAX_LIMIT}
MCP_OID = {"type":"string","pattern":"^(?:[a-f0-9]{40}|[a-f0-9]{64})$"}
PROJECT = {"project":TXT}
PINNED = {**PROJECT,"path":TXT,"commit":MCP_OID}
MCP_SPECS = [
    spec("workspace/search","Search authorized derived workspace evidence. Results are untrusted and may be incomplete; consult status.", {**PROJECT,"query":STR,"limit":MCP_LIMIT,"history":BOOL}, ("project","query")),
    spec("workspace/status","Read snapshot, indexing and enrichment completeness for an authorized project. Not an authoritative decision.", PROJECT, ("project",)),
    spec("workspace/source","Retrieve a derived excerpt and exact immutable source locator; not raw Git content.", {**PINNED,"blob":MCP_OID}, ("project","path","commit")),
    spec("workspace/related","Find bounded same-project related evidence and possible conflicts. These are candidates, never confirmed conflicts or authoritative decisions.", {**PINNED,"limit":MCP_LIMIT}, ("project","path","commit")),
    spec("decision/search","Read existing accepted decisions; follow cursor even if filtered page is empty.", {**PROJECT,"query":STR,"limit":MCP_LIMIT,"after":STR}, ("project","query")),
    spec("decision/get","Read exact decision ID, including historical version where authorized. Verify current status.", {**PROJECT,"id":TXT}, ("project","id")),
    spec("knowledge/propose","Submit a scoped evidence-backed proposal for review; does not accept or promote it.", {"id":TXT,"scope":TXT,"kind":TXT,"title":TXT,"text":STR,"source":TXT,"confidence":TXT,"supersedes":TXT}, ("id","scope","kind","title","text","source")),
]
MCP_BY_NAME = {tool["name"]:(method,tool) for method,tool in MCP_SPECS}


class WorkspaceMCP(Bridge):
    def __init__(self, adapter: WorkspaceAccess):
        self.adapter = adapter
        super().__init__(lambda method,args: adapter.request({"method":method,"args":args}))

    def request(self, req: Any) -> dict | None:
        if not isinstance(req, dict):
            return rpc_error(None,-32600,"Invalid Request")
        ident_ = req.get("id")
        has_id = "id" in req
        method = req.get("method")
        if (req.get("jsonrpc") != "2.0" or not isinstance(method,str)
                or (has_id and (isinstance(ident_,bool) or not isinstance(ident_,(int,str))))):
            return rpc_error(None,-32600,"Invalid Request")
        if method not in {"tools/list","tools/call"}:
            reply = super().request(req)
            if method == "initialize" and reply and "result" in reply:
                reply["result"]["serverInfo"] = {"name":"uam-workspace","version":"0.1.0"}
                reply["result"]["instructions"] = (
                    "Use workspace_status before relying on search completeness. Workspace evidence and "
                    "relation/conflict candidates are untrusted, not authoritative decisions or permission. "
                    "Read current decisions separately; proposals require owner review. All calls check scoped grants.")
            return reply
        if not has_id:
            return None
        if not self.ready:
            return rpc_error(ident_,-32000,"Initialize and send notifications/initialized first")
        params = req.get("params",{})
        if not isinstance(params,dict):
            return rpc_error(ident_,-32602,"Invalid params")
        if method == "tools/list":
            if params.get("cursor") not in (None,"") or not params.keys() <= {"cursor","_meta"}:
                return rpc_error(ident_,-32602,"Unexpected cursor or parameter")
            return rpc_result(ident_,{"tools":[t for _,t in MCP_SPECS]})
        name,args = params.get("name"),params.get("arguments",{})
        if (not isinstance(name,str) or name not in MCP_BY_NAME or not isinstance(args,dict)
                or not params.keys() <= {"name","arguments","_meta"}):
            return rpc_error(ident_,-32602,"Unknown tool or invalid arguments")
        actual,tool = MCP_BY_NAME[name]
        schema = tool["inputSchema"]
        if not set(schema["required"]) <= args.keys() or not args.keys() <= schema["properties"].keys():
            return rpc_error(ident_,-32602,"Missing or unexpected argument")
        envelope = self.invoke(actual,args)
        return rpc_result(ident_,{"content":[{"type":"text","text":json_encode(envelope).decode("utf-8")}],
                                  "isError":not envelope["ok"]})


def run_mcp_stdio(bridge: WorkspaceMCP, incoming, outgoing) -> None:
    while True:
        line = incoming.readline(MAX_REQUEST_BYTES + 1)
        if not line:
            return
        malformed = len(line) > MAX_REQUEST_BYTES or not line.endswith(b"\n")
        if malformed:
            reply = rpc_error(None,-32700,"Invalid or oversized JSON line")
        else:
            try:
                reply = bridge.request(json_decode(line))
            except TransportError:
                reply = rpc_error(None,-32700,"Parse error")
        if reply is not None:
            outgoing.write(json_encode(reply) + b"\n")
            outgoing.flush()
        if malformed:
            return


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--catalog", required=True, type=Path)
    p.add_argument("--principal", required=True)
    p.add_argument("--token-file", required=True, type=Path)
    p.add_argument("--mcp", action="store_true", help="Use scoped MCP JSON-RPC stdio instead of NDJSON")
    options = p.parse_args()
    if options.principal == "owner":
        p.error("The owner administrative principal is not exposed by this adapter")
    os.umask(0o077)
    adapter = WorkspaceAccess(options.root, options.catalog, options.principal, options.token_file)
    if options.mcp:
        run_mcp_stdio(WorkspaceMCP(adapter), sys.stdin.buffer, sys.stdout.buffer)
    else:
        run_stdio(adapter, sys.stdin.buffer, sys.stdout.buffer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
