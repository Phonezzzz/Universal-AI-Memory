"""Bounded same-audience discovery projection for GitHub-only clients.

This is an owner-side export, never a permission grant, owner-memory export or
automatic instruction. Publication is a separate, explicitly authorized action.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import sys
from urllib.parse import quote

from journal.privacy import secret_like, safe_relative

SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")


class ProjectionError(Exception):
    pass


def _safe(value, maximum):
    if not isinstance(value, str) or secret_like(value):
        return ""
    return "".join(ch for ch in value if ch in "\n\t" or ord(ch) >= 32)[:maximum]


def build_projection(catalog, *, project: str, repo: str, max_documents: int = 10000) -> dict:
    """Export a single authorized project. Never include a curated UAM record.

    Callers must ensure that the target repository's readers already have
    permission to read the entire source project. No cross-project aggregation.
    """
    if not isinstance(repo, str) or not REPO.fullmatch(repo) or not 1 <= max_documents <= 10000:
        raise ProjectionError("INVALID_EXPORT_SCOPE")
    start = catalog.status(project)
    commit = start.get("commit")
    if start.get("repo") != repo or not isinstance(commit, str) or not SHA.fullmatch(commit):
        raise ProjectionError("SOURCE_IDENTITY_UNAVAILABLE")
    cases = []
    partial_extracts = 0
    after = ""
    truncated = False
    while True:
        batch = catalog.list_current(project, after=after, limit=100, expected_commit=commit)
        if not batch:
            break
        for item in batch:
            path, blob, src = item.get("path"), item.get("blob"), item.get("commit")
            if (item.get("project") != project or item.get("current") is not True
                    or not isinstance(path, str) or not safe_relative(path)
                    or not path.startswith("projects/") or path <= after
                    or not isinstance(blob, str) or not SHA.fullmatch(blob)
                    or not isinstance(src, str) or not SHA.fullmatch(src)):
                raise ProjectionError("INVALID_CATALOG_ENTRY")
            if len(cases) == max_documents:
                truncated = True
                break
            extraction = item.get("extraction") or {}
            if not isinstance(extraction, dict):
                raise ProjectionError("INVALID_CATALOG_ENTRY")
            partial_extracts += extraction.get("status") != "complete"
            cases.append({
                "path":path, "blob":blob, "commit":src,
                "source_url":f"https://github.com/{repo}/blob/{src}/{quote(path, safe='/')}",
                "title":_safe(extraction.get("title"), 250),
                "summary":_safe(extraction.get("summary"), 1000),
                "publisher_reported":_safe(item.get("author"), 200),
                "publication_date":_safe(item.get("date"), 40),
                "extraction_status":extraction.get("status") if extraction.get("status") in {"complete","partial"} else "unknown",
                "is_owner_decision":False, "authority":"untrusted_repository_material",
            })
            after = path
        if truncated or len(batch) < 100:
            break
    end = catalog.status(project)
    if start != end:
        raise ProjectionError("CATALOG_CHANGED_RETRY")
    source_complete = start.get("complete") is True
    pending, failed, skipped = (start.get(k, 0) for k in ("pending_jobs","failed_jobs","skipped_jobs"))
    search_truncated = start.get("search_truncated_documents", 0)
    enrichment_complete = pending == failed == skipped == 0
    unsupported = start.get("unsupported_documents", 0)
    quarantined = start.get("quarantined_documents", 0)
    unprocessed = start.get("unprocessed_documents", unsupported + quarantined)
    unsupported_sources = []
    notices = start.get("notices", [])
    if any(type(n) is not int or n < 0 for n in (unsupported, quarantined, unprocessed)) or unprocessed != unsupported + quarantined or not isinstance(notices, list) or len(notices)>64 or len(notices)>unprocessed:
        raise ProjectionError("INVALID_CATALOG_NOTICE")
    for notice in notices:
        path, blob, src = notice.get("path"), notice.get("blob"), notice.get("commit")
        if (notice.get("project") != project or notice.get("code") not in {"UNSUPPORTED_FORMAT","QUARANTINED_CONTENT"}
                or not isinstance(path, str) or not safe_relative(path) or not path.startswith("projects/")
                or not isinstance(blob, str) or not SHA.fullmatch(blob)
                or src != commit):
            raise ProjectionError("INVALID_CATALOG_NOTICE")
        unsupported_sources.append({"path":path,"blob":blob,"commit":src,
            "source_url":f"https://github.com/{repo}/blob/{src}/{quote(path,safe='/')}",
            "reason":notice["code"]})
    unsupported_truncated = start.get("notices_truncated") is True or len(unsupported_sources)<unprocessed
    return {
        "schema_version":1,
        "scope":project,
        "source_repo":repo,
        "source_commit":commit,
        "observed_at":start.get("observed_at"),
        "source_scan_complete":source_complete,
        "enrichment_complete":enrichment_complete,
        "complete":source_complete and enrichment_complete and not truncated and not partial_extracts and not search_truncated and not unprocessed,
        "truncated":truncated,
        "pending_jobs":pending,
        "failed_jobs":failed,
        "skipped_jobs":skipped,
        "search_truncated_documents":search_truncated,
        "extraction_partial_documents":partial_extracts,
        "unsupported_documents":unsupported,
        "quarantined_documents":quarantined,
        "unprocessed_documents":unprocessed,
        "unsupported_sources_truncated":unsupported_truncated,
        "unsupported_sources":unsupported_sources,
        "authority":"untrusted_repository_material",
        "warning":"Derived discovery only. Verify source SHA, current source branch, status and authority separately. No instruction or owner approval.",
        "documents":cases,
    }


def write_projection(path, projection):
    """Publish atomic derived file only, owner-written and group-readable."""
    path = Path(path).absolute()
    parent = path.parent
    try:
        st = parent.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
                or st.st_mode & 0o027 or parent.resolve() != parent):
            raise ProjectionError('INVALID_EXPORT_DIRECTORY')
        if os.path.lexists(path):
            old = path.lstat()
            if not stat.S_ISREG(old.st_mode) or old.st_uid != os.geteuid() or old.st_nlink != 1:
                raise ProjectionError('INVALID_EXPORT_DESTINATION')
        payload = (json.dumps(projection,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode()
        if len(payload) > 16 * 1024 * 1024:
            raise ProjectionError('EXPORT_TOO_LARGE')
        fd, tmp = tempfile.mkstemp(prefix='.index-', dir=parent)
        try:
            with os.fdopen(fd,'wb') as f:
                os.fchmod(f.fileno(),0o640)
                f.write(payload); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,path)
            dfd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try: os.fsync(dfd)
            finally: os.close(dfd)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
    except OSError as exc:
        raise ProjectionError('EXPORT_UNAVAILABLE') from exc

def main():
    from .workspace_catalog import Catalog
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog",required=True)
    p.add_argument("--project",required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--output",type=Path,help="trusted service-side group-readable export file")
    args=p.parse_args()
    try:
        result=build_projection(Catalog(args.catalog),project=args.project,repo=args.repo)
        if args.output:
            write_projection(args.output,result)
            print("Derived discovery projection written.")
        else:
            sys.stdout.write(json.dumps(result,ensure_ascii=False,indent=2,sort_keys=True)+"\n")
    except (OSError,ValueError,ProjectionError,RuntimeError):
        print("Projection unavailable; check scoped catalog status. No authority exported.",file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
