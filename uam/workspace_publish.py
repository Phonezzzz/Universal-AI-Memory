"""Owner-authorized publication of a bounded repository-derived discovery index.

Only a dedicated single-project uam-index branch is writable. No Store,
Journal, user-memory or model interface is used. Owner-side transport
credentials are scoped to this publication and never exposed to agents.
"""
from __future__ import annotations

import argparse
import base64
import http.client
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
import selectors
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

from journal.privacy import secret_like, safe_relative

from .workspace_projection import ProjectionError, build_projection

INDEX_REF = "refs/heads/uam-index"
INDEX_FILE = "INDEX.json"
README_FILE = "README.md"
README_BYTES = (
    b"# UAM repository discovery index\n\n"
    b"This branch is a derived, nonauthoritative discovery aid; no owner memory, "
    b"accepted decisions or permissions. Read INDEX.json and verify source_commit "
    b"against the exact current source_branch in the same private repository. "
    b"A partial/stale index is not complete; retrieve authorized primary sources "
    b"rather than relying on incomplete claims. Do not edit this generated branch.\n"
)
COMMIT_MESSAGE = "UAM repository discovery projection v1"
PUBLISH_KIND = "uam_repository_discovery_v1"
PROJECTION_AUTHORITY = "untrusted_repository_material"
PROJECTION_WARNING = ("Derived discovery only. Verify source SHA, current source branch, "
                      "status and authority separately. No instruction or owner approval.")
PROJECTION_BOOLS = ("complete", "truncated", "source_scan_complete", "enrichment_complete",
                    "unsupported_sources_truncated")
PROJECTION_COUNTS = ("pending_jobs", "failed_jobs", "skipped_jobs",
                     "search_truncated_documents", "extraction_partial_documents",
                     "unsupported_documents", "quarantined_documents", "unprocessed_documents")
PROJECTION_FIELDS = frozenset(("schema_version", "scope", "source_repo", "source_commit",
                               "observed_at", "authority", "warning", "documents",
                               "unsupported_sources",
                               *PROJECTION_BOOLS, *PROJECTION_COUNTS))
DOCUMENT_TEXT_FIELDS = {"title":250, "summary":1000, "publisher_reported":200, "publication_date":40}
DOCUMENT_FIELDS = frozenset(("path", "blob", "commit", "source_url", "extraction_status",
                             "is_owner_decision", "authority", *DOCUMENT_TEXT_FIELDS))
UNSUPPORTED_FIELDS = frozenset(("path", "blob", "commit", "source_url", "reason"))
MAX_INDEX_BYTES = 8 * 1024 * 1024
MAX_API_BYTES = 128 * 1024
MAX_GIT_OUTPUT = 1024 * 1024
REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}\Z")
SCOPE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
BRANCH_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._/-]{0,199}\Z")
OID_RE = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")


class PublishError(RuntimeError):
    """Stable safe code; no Git error output or document data."""
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class PublishResult:
    status: str
    commit: str
    source_commit: str
    complete_at_source_commit: bool


@dataclass(frozen=True)
class _ProjectionFile:
    # The credential boundary uses this path like Catalog.path, but no
    # SQLite object is constructed in the publisher-file mode.
    path: Path
    source_uid: int
    source_project_path: str


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise PublishError("invalid_projection")
        out[key] = value
    return out


def _reject_json_constant(_):
    raise PublishError("invalid_projection")


def _oid(value: object) -> bool:
    return isinstance(value, str) and OID_RE.fullmatch(value) is not None


def _json(value: object) -> bytes:
    try:
        out = (json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise PublishError("invalid_projection") from exc
    if len(out) > MAX_INDEX_BYTES:
        raise PublishError("projection_size_limit")
    return out


def _semantic(view: dict) -> bytes:
    # Observation timestamp is deliberately excluded. Changes to source
    # revision, coverage, content or other metadata still trigger publication.
    return _json({k: v for k, v in view.items() if k != "observed_at"})


class Publisher:
    """One explicit private repository and scope; authorization is owner-side.

    HTTPS origin is derived from the exact declared repository. Local file
    transport is possible only through the private synthetic-test flag, which
    is not surfaced by the CLI.
    """
    def __init__(self, *, repo: str, project: str, source_branch: str,
                 origin: str | None = None, expected_repo_id: int | None = None,
                 use_gh_credential_helper: bool = False,
                 credential_file: str | Path | None = None,
                 _allow_local_test: bool = False):
        if (not isinstance(repo, str) or not REPO_RE.fullmatch(repo)
                or repo.split("/")[1] in {".", ".."}):
            raise PublishError("invalid_repo")
        if (not isinstance(project, str) or not SCOPE_RE.fullmatch(project)
                or project.casefold() == "owner"):
            raise PublishError("invalid_project")
        if (not isinstance(source_branch, str) or not BRANCH_RE.fullmatch(source_branch)
                or source_branch == "uam-index" or ".." in source_branch
                or "//" in source_branch or source_branch.endswith(("/", ".", ".lock"))
                or any(c.startswith(".") or c.endswith(".lock") for c in source_branch.split("/"))):
            raise PublishError("invalid_source_branch")
        if type(use_gh_credential_helper) is not bool:
            raise PublishError("invalid_credential_setting")
        canonical = f"https://github.com/{repo}.git"
        self.local_test = _allow_local_test is True
        self.credential_file = Path(credential_file).absolute() if credential_file is not None else None
        self._active_token: bytes | None = None
        if self.local_test:
            # Tests use only a temporary explicitly selected local bare repo.
            # Production cannot activate the local transport via CLI.
            if not isinstance(origin, str) or use_gh_credential_helper or self.credential_file is not None:
                raise PublishError("invalid_test_origin")
            path = Path(origin)
            if (not path.is_absolute() or path.resolve() != path
                    or not path.is_dir() or not (path/"objects").is_dir()):
                raise PublishError("invalid_test_origin")
            self.origin = path.as_uri()
        else:
            if origin is not None and origin != canonical:
                raise PublishError("origin_mismatch")
            self.origin = canonical
            if type(expected_repo_id) is not int or expected_repo_id <= 0:
                raise PublishError("invalid_repo_id")
            if (self.credential_file is not None) == use_gh_credential_helper:
                raise PublishError("exactly_one_scoped_credential_required")
        self.expected_repo_id = expected_repo_id
        self.repo = repo
        self.project = project
        self.source_branch = source_branch
        self.source_ref = "refs/heads/" + source_branch
        self.use_gh_credential_helper = use_gh_credential_helper

    def _read_credential(self, catalog) -> bytes | None:
        if self.credential_file is None:
            return None
        path = self.credential_file
        try:
            catalog_path = Path(catalog.path).absolute()
            parent = path.parent.lstat()
            if (path.resolve(strict=True) != path
                    or path.is_relative_to(catalog_path.parent.resolve(strict=True))
                    or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                    or stat.S_IMODE(parent.st_mode) != 0o700):
                raise PublishError("invalid_publish_credential")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise PublishError("invalid_publish_credential")
                raw = stream.read(1025)
            if raw.endswith(b"\n"):
                raw = raw[:-1]
            if not re.fullmatch(rb"[A-Za-z0-9_-]{20,512}", raw):
                raise PublishError("invalid_publish_credential")
            return raw
        except (OSError, AttributeError, TypeError, ValueError) as exc:
            raise PublishError("invalid_publish_credential") from exc

    def _credential_env(self) -> dict[str, str]:
        if self.credential_file is None:
            return {}
        if self._active_token is None:
            raise PublishError("publish_credential_unavailable")
        encoded = base64.b64encode(b"x-access-token:" + self._active_token).decode("ascii")
        return {"GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": f"http.{self.origin}.extraHeader",
                "GIT_CONFIG_VALUE_0": "Authorization: Basic " + encoded}

    def _environment(self) -> dict[str, str]:
        # Ignore inherited Git config/transforms/askpass and credential env.
        # The optional exact gh helper is operator managed; credentials are
        # never read directly or emitted. Never propagate GH_TOKEN etc.
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C", "LC_ALL": "C",
            "HOME": os.environ.get("HOME", "/") if self.use_gh_credential_helper else "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_LITERAL_PATHSPECS": "1", "GIT_OPTIONAL_LOCKS": "0",
            "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1",
            "GH_PAGER": "cat", "NO_COLOR": "1",
            "GIT_AUTHOR_NAME": "UAM Repository Index",
            "GIT_AUTHOR_EMAIL": "uam-index@example.invalid",
            "GIT_COMMITTER_NAME": "UAM Repository Index",
            "GIT_COMMITTER_EMAIL": "uam-index@example.invalid",
        }

    def _git(self, directory: Path, *args: str, limit: int = MAX_GIT_OUTPUT,
             timeout: int = 60, data: bytes | None = None,
             hookdir: Path | None = None, code: str = "git_refused_or_unknown") -> bytes:
        argv = ["git", "-C", str(directory),
                "-c", f"core.hooksPath={hookdir or '/dev/null'}",
                "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false",
                "-c", "credential.helper=", "-c", "credential.useHttpPath=true",
                "-c", "protocol.allow=never",
                "-c", f"protocol.https.allow={'never' if self.local_test else 'always'}",
                "-c", f"protocol.file.allow={'always' if self.local_test else 'never'}",
                "-c", "http.followRedirects=false", "-c", "fetch.recurseSubmodules=false",
                "-c", "push.recurseSubmodules=no",
                "-c", "gc.auto=0", "-c", "maintenance.auto=false",
                "-c", "receive.autogc=false"]
        if self.use_gh_credential_helper:
            argv += ["-c", "credential.helper=!gh auth git-credential"]
        argv += list(args)
        network = args[0] in {"ls-remote", "fetch", "push"}
        extra_env = self._credential_env() if network else {}
        return self._run(argv, limit=limit, timeout=timeout, data=data, code=code,
                         extra_env=extra_env)

    def _run(self, argv: list[str], *, limit: int, timeout: int,
             data: bytes | None = None, code: str,
             extra_env: dict[str, str] | None = None) -> bytes:
        with tempfile.TemporaryFile() as inp:
            if data is not None:
                inp.write(data)
                inp.seek(0)
            try:
                proc = subprocess.Popen(
                    argv, stdin=inp if data is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    env={**self._environment(), **(extra_env or {})}, start_new_session=True,
                )
            except OSError as exc:
                raise PublishError("git_unavailable") from exc
            assert proc.stdout is not None
            out = bytearray()
            deadline = time.monotonic() + timeout
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise PublishError(code)
                        piece = os.read(proc.stdout.fileno(), min(65536, limit + 1 - len(out)))
                        if not piece:
                            break
                        out.extend(piece)
                        if len(out) > limit:
                            raise PublishError(code)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise PublishError(code)
                try:
                    status = proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired as exc:
                    raise PublishError(code) from exc
                if status:
                    raise PublishError(code)
                return bytes(out)
            finally:
                proc.stdout.close()
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()

    def _repo_metadata(self) -> dict:
        # Same exact credential for metadata and Git publication. A private
        # token-file route needs no gh login and refuses redirects by using
        # a single stdlib HTTPS connection to the hard-coded host.
        if self.credential_file is not None:
            if self._active_token is None:
                raise PublishError("publish_credential_unavailable")
            conn = None
            try:
                conn = http.client.HTTPSConnection("api.github.com", timeout=30,
                                                   context=ssl.create_default_context())
                conn.request("GET", f"/repos/{self.repo}", headers={
                    "Authorization": "Bearer " + self._active_token.decode("ascii"),
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "UAM-Repository-Index",
                })
                response = conn.getresponse()
                if response.status != 200:
                    raise PublishError("repo_metadata_unavailable")
                raw = response.read(MAX_API_BYTES + 1)
                if len(raw) > MAX_API_BYTES:
                    raise PublishError("repo_metadata_unavailable")
            except (OSError, http.client.HTTPException, UnicodeError) as exc:
                raise PublishError("repo_metadata_unavailable") from exc
            finally:
                if conn is not None:
                    conn.close()
        else:
            raw = self._run(["gh", "api", "--hostname", "github.com", "--method", "GET",
                             f"repos/{self.repo}", "--jq",
                             "{id, full_name, private, visibility}"],
                            limit=4096, timeout=30, code="repo_metadata_unavailable")
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeError) as exc:
            raise PublishError("repo_metadata_unavailable") from exc
        if not isinstance(value, dict):
            raise PublishError("repo_metadata_unavailable")
        return value

    def _verify_remote_identity(self) -> None:
        if self.local_test:
            return
        try:
            meta = self._repo_metadata()
        except PublishError as exc:
            raise PublishError("repo_metadata_unavailable") from exc
        if (type(meta.get("id")) is not int or meta["id"] != self.expected_repo_id
                or meta.get("full_name") != self.repo
                or meta.get("private") is not True
                or meta.get("visibility") != "private"):
            raise PublishError("repo_identity_or_visibility_mismatch")

    def _heads(self, directory: Path) -> tuple[str | None, str | None]:
        raw = self._git(directory, "ls-remote", "--refs", self.origin,
                        self.source_ref, INDEX_REF, timeout=60, limit=4096,
                        code="remote_refs_unavailable")
        result = {}
        try:
            for line in raw.decode("ascii").splitlines():
                sha, ref = line.split("\t")
                if not _oid(sha) or ref not in (self.source_ref, INDEX_REF) or ref in result:
                    raise ValueError
                result[ref] = sha
        except (UnicodeError, ValueError) as exc:
            raise PublishError("invalid_remote_refs") from exc
        return result.get(self.source_ref), result.get(INDEX_REF)

    def _read_existing(self, directory: Path, expected: str) -> dict:
        # Fetch only reserved branch, shallow, no checkout or hooks.
        self._git(directory, "fetch", "--no-tags", "--depth=1", "--no-recurse-submodules",
                  self.origin, INDEX_REF, code="index_fetch_refused")
        fetched = self._git(directory, "rev-parse", "--verify", "FETCH_HEAD^{commit}").decode().strip()
        if fetched != expected:
            raise PublishError("concurrent_index_update")
        tree = self._git(directory, "ls-tree", "-z", expected, limit=4096)
        match = re.fullmatch(
            rb"100644 blob ([a-f0-9]{40}|[a-f0-9]{64})\tINDEX\.json\x00"
            rb"100644 blob ([a-f0-9]{40}|[a-f0-9]{64})\tREADME\.md\x00", tree)
        if not match:
            raise PublishError("foreign_index_branch")
        blob = match.group(1).decode("ascii")
        readme = match.group(2).decode("ascii")
        readme_size = self._git(directory, "cat-file", "-s", readme, limit=40)
        try:
            if int(readme_size.strip()) != len(README_BYTES):
                raise ValueError
        except ValueError as exc:
            raise PublishError("foreign_index_branch") from exc
        if self._git(directory, "cat-file", "blob", readme, limit=len(README_BYTES)) != README_BYTES:
            raise PublishError("foreign_index_branch")
        commit_marker = self._git(directory, "show", "-s", "--format=%an%n%ae%n%cn%n%ce%n%B", expected,
                                  limit=4096).decode("utf-8", "replace").strip()
        marker = ("UAM Repository Index\nuam-index@example.invalid\n"
                  "UAM Repository Index\nuam-index@example.invalid\n" + COMMIT_MESSAGE)
        if commit_marker != marker:
            raise PublishError("foreign_index_branch")
        size = self._git(directory, "cat-file", "-s", blob, limit=40)
        try:
            if not 0 < int(size.strip()) <= MAX_INDEX_BYTES:
                raise ValueError
            view = json.loads(self._git(directory, "cat-file", "blob", blob,
                                       limit=MAX_INDEX_BYTES))
        except (ValueError, UnicodeError) as exc:
            raise PublishError("foreign_index_branch") from exc
        if (not isinstance(view, dict) or view.get("publication_kind") != PUBLISH_KIND
                or view.get("source_repo") != self.repo
                or view.get("scope") != self.project
                or view.get("source_branch") != self.source_branch
                or view.get("schema_version") != 1
                or not _oid(view.get("source_commit"))
                or view.get("currentness") != "verify_source_branch_at_read"
                or not isinstance(view.get("documents"), list)
                or type(view.get("complete_at_source_commit")) is not bool):
            raise PublishError("foreign_index_branch")
        # A syntactically valid reserved branch is not cryptographic
        # publisher authentication. Operator must enforce branch audience and
        # who can change it; refuse unrelated content, never overwrite source.
        return view

    def _read_projection_file(self, source: _ProjectionFile) -> dict:
        if (type(source.source_uid) is not int or source.source_uid < 0
                or (not self.local_test and os.geteuid() in (0, source.source_uid))
                or not isinstance(source.source_project_path, str)
                or not safe_relative(source.source_project_path)
                or not re.fullmatch(r"projects/[A-Za-z0-9][A-Za-z0-9._-]{0,127}",
                                    source.source_project_path)):
            raise PublishError("invalid_projection_handoff_scope")
        path = source.path
        try:
            if path.resolve(strict=True) != path:
                raise PublishError("invalid_projection_handoff")
            # Open the parent first, then the already validated basename
            # beneath the pinned directory fd. Do not follow symlinks.
            pfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                parent = os.fstat(pfd)
                if (parent.st_uid not in (0, source.source_uid)
                        or stat.S_IMODE(parent.st_mode) not in (0o750, 0o2750)):
                    raise PublishError("invalid_projection_handoff")
                fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=pfd)
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != source.source_uid
                            or stat.S_IMODE(info.st_mode) != 0o640 or info.st_nlink != 1
                            or not 1 <= info.st_size <= MAX_INDEX_BYTES):
                        raise PublishError("invalid_projection_handoff")
                    raw = stream.read(MAX_INDEX_BYTES + 1)
                    final = os.fstat(stream.fileno())
                    # Atomic replacement remains valid (open inode is stable);
                    # in-place mutable handoff is not permitted.
                    if ((info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                            != (final.st_size, final.st_mtime_ns, final.st_ctime_ns)
                            or len(raw) != info.st_size):
                        raise PublishError("projection_handoff_changed")
            finally:
                os.close(pfd)
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                               parse_constant=_reject_json_constant)
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            raise PublishError("invalid_projection_handoff") from exc
        return value

    def _validate_projection(self, view: object, *, source_project_path: str | None = None) -> dict:
        if (not isinstance(view, dict) or set(view) != PROJECTION_FIELDS
                or type(view.get("schema_version")) is not int or view["schema_version"] != 1
                or view.get("scope") != self.project or view.get("source_repo") != self.repo
                or not _oid(view.get("source_commit"))
                or view.get("authority") != PROJECTION_AUTHORITY
                or view.get("warning") != PROJECTION_WARNING
                or not all(type(view.get(key)) is bool for key in PROJECTION_BOOLS)
                or not all(type(view.get(key)) is int and view[key] >= 0 for key in PROJECTION_COUNTS)
                or not isinstance(view.get("documents"), list)
                or len(view["documents"]) > 10000):
            raise PublishError("invalid_projection")
        stamp = view["observed_at"]
        try:
            if (not isinstance(stamp, str) or not 1 <= len(stamp) <= 64
                    or datetime.fromisoformat(stamp).utcoffset() is None):
                raise ValueError
        except (TypeError, ValueError) as exc:
            raise PublishError("invalid_projection") from exc
        previous = ""
        partial = 0
        paths = set()
        for doc in view["documents"]:
            if (not isinstance(doc, dict) or set(doc) != DOCUMENT_FIELDS
                    or doc.get("is_owner_decision") is not False
                    or doc.get("authority") != PROJECTION_AUTHORITY
                    or doc.get("extraction_status") not in ("complete","partial","unknown")):
                raise PublishError("invalid_projection_document")
            path = doc.get("path")
            if (not isinstance(path, str) or not safe_relative(path)
                    or not path.startswith("projects/") or path <= previous
                    or secret_like(path)
                    or (source_project_path is not None
                        and not path.startswith(source_project_path + "/"))
                    or not _oid(doc.get("commit")) or not _oid(doc.get("blob"))
                    or not len(doc["commit"]) == len(doc["blob"]) == len(view["source_commit"])
                    or doc["source_url"] != f"https://github.com/{self.repo}/blob/{doc['commit']}/{quote(path, safe='/')}"):
                raise PublishError("invalid_projection_document")
            for key, maximum in DOCUMENT_TEXT_FIELDS.items():
                text = doc.get(key)
                if (not isinstance(text, str) or len(text) > maximum or secret_like(text)
                        or any(ord(ch) < 32 and ch not in "\n\t" for ch in text)):
                    raise PublishError("invalid_projection_document")
            previous = path
            paths.add(path)
            partial += doc["extraction_status"] != "complete"
        unsupported = view["unsupported_sources"]
        if (not isinstance(unsupported, list) or len(unsupported) > 64
                or view["unprocessed_documents"] != (view["unsupported_documents"] +
                                                       view["quarantined_documents"])
                or len(unsupported) > view["unprocessed_documents"]
                or (len(unsupported) < view["unprocessed_documents"]
                    and not view["unsupported_sources_truncated"])):
            raise PublishError("invalid_projection_coverage")
        shown_quarantined = 0
        for item in unsupported:
            if (not isinstance(item, dict) or set(item) != UNSUPPORTED_FIELDS
                    or item.get("reason") not in ("UNSUPPORTED_FORMAT", "QUARANTINED_CONTENT")):
                raise PublishError("invalid_projection_document")
            path = item.get("path")
            if (not isinstance(path, str) or not safe_relative(path)
                    or not path.startswith("projects/") or path in paths
                    or secret_like(path)
                    or (source_project_path is not None
                        and not path.startswith(source_project_path + "/"))
                    or item.get("commit") != view["source_commit"] or not _oid(item.get("blob"))
                    or not len(item["commit"]) == len(item["blob"]) == len(view["source_commit"])
                    or item["source_url"] != f"https://github.com/{self.repo}/blob/{item['commit']}/{quote(path, safe='/')}"):
                raise PublishError("invalid_projection_document")
            paths.add(path)
            shown_quarantined += item["reason"] == "QUARANTINED_CONTENT"
        # Both subcounts must be consistent even when the pointer listing is
        # truncated. Hidden omitted pointers cannot reduce either total.
        if (shown_quarantined > view["quarantined_documents"]
                or len(unsupported) - shown_quarantined > view["unsupported_documents"]):
            raise PublishError("invalid_projection_coverage")
        if partial != view["extraction_partial_documents"]:
            raise PublishError("invalid_projection_coverage")
        return view

    def _view(self, catalog) -> dict:
        if isinstance(catalog, _ProjectionFile):
            view = self._validate_projection(self._read_projection_file(catalog),
                                             source_project_path=catalog.source_project_path)
        else:
            try:
                view = build_projection(catalog, project=self.project, repo=self.repo)
            except (ProjectionError, RuntimeError, OSError, ValueError) as exc:
                raise PublishError("projection_unavailable") from exc
            view = self._validate_projection(view)
        # Never turn partial into complete, even if a future builder produces
        # optimistic/inconsistent status. Keep scan and enrichment independent:
        # a fully indexed repo can still have pending/skipped/partial enrichment.
        scan_complete = view["source_scan_complete"]
        enrichment_complete = (view["enrichment_complete"]
                               and not any(view[key] for key in
                                           ("pending_jobs", "failed_jobs", "skipped_jobs",
                                            "extraction_partial_documents")))
        complete = (view["complete"] and scan_complete and enrichment_complete
                    and not view["truncated"] and not view["search_truncated_documents"]
                    and not view["unprocessed_documents"] and not view["unsupported_sources_truncated"])
        # Complete here means coverage at EXACT source_commit only. Reader
        # must compare live source ref and refuse stale/partial as current truth.
        return {**view, "publication_kind": PUBLISH_KIND,
                "source_branch": self.source_branch,
                "source_scan_complete": scan_complete,
                "enrichment_complete": enrichment_complete,
                "complete": complete, "complete_at_source_commit": complete,
                "currentness": "verify_source_branch_at_read"}

    def _before_push(self) -> None:
        """Test seam, no production action."""

    @staticmethod
    def _hook(directory: Path, expected: str | None, new: str) -> Path:
        # Git uses the exact advertised old OID (hook input) in its receive-pack
        # ref transaction. The hook rejects reset/deletion races even if a plain
        # normal push would be a fast-forward or creation.
        hooks = directory / "uam-cas-hooks"
        hooks.mkdir(mode=0o700)
        zero = "0" * len(new)
        expected = expected or zero
        if not _oid(expected) or not _oid(new):
            raise PublishError("invalid_commit")
        hook = hooks / "pre-push"
        hook.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            "IFS=' ' read -r localref localoid remoteref remoteoid\n"
            f'test "$localoid" = "{new}"\n'
            f'test "$remoteref" = "{INDEX_REF}"\n'
            f'test "$remoteoid" = "{expected}"\n'
            "if IFS=' ' read -r extra; then exit 1; fi\n"
            ': > "$(dirname "$0")/cas-ok"\n',
            encoding="ascii",
        )
        hook.chmod(0o700)
        return hooks

    def publish_file(self, path: str | Path, *, source_uid: int,
                     source_project_path: str) -> PublishResult:
        """Publish the explicitly scoped, fixed-schema source-service handoff."""
        return self.publish(_ProjectionFile(Path(path).absolute(), source_uid, source_project_path))

    def publish(self, catalog) -> PublishResult:
        if self._active_token is not None:
            raise PublishError("publisher_already_active")
        self._active_token = self._read_credential(catalog)
        try:
            return self._publish(catalog)
        finally:
            # No durable credential cache, no data is emitted or persisted.
            self._active_token = None

    def _publish(self, catalog) -> PublishResult:
        self._verify_remote_identity()
        view = self._view(catalog)
        content = _json(view)
        src = view["source_commit"]
        complete = view["complete_at_source_commit"]
        with tempfile.TemporaryDirectory(prefix="uam-publish-") as temp:
            directory = Path(temp)
            # Detect hash format from exact source identity. The branch is
            # never checked out, and no user Git config/hooks are loaded.
            hash_format = "sha1" if len(src) == 40 else "sha256"
            self._git(directory, "init", "--bare", f"--object-format={hash_format}",
                      "--initial-branch=uam-local")
            source, old = self._heads(directory)
            if source != src:
                raise PublishError("source_tip_mismatch")
            if old is not None:
                previous = self._read_existing(directory, old)
                if set(previous) != set(view):
                    raise PublishError("foreign_index_branch")
                if _semantic(previous) == _semantic(view):
                    # Re-read both to ensure the reported no-op did not race.
                    now_source, now_old = self._heads(directory)
                    if now_source != src:
                        raise PublishError("source_tip_mismatch")
                    if now_old != old:
                        raise PublishError("concurrent_index_update")
                    return PublishResult("unchanged", old, src, complete)

            blob = self._git(directory, "hash-object", "-w", "--stdin",
                             data=content).decode().strip()
            if not _oid(blob):
                raise PublishError("invalid_commit")
            readme = self._git(directory, "hash-object", "-w", "--stdin",
                               data=README_BYTES).decode().strip()
            if not _oid(readme):
                raise PublishError("invalid_commit")
            tree_data = (f"100644 blob {blob}\t{INDEX_FILE}\n"
                         f"100644 blob {readme}\t{README_FILE}\n").encode("ascii")
            tree = self._git(directory, "mktree", data=tree_data).decode().strip()
            if not _oid(tree):
                raise PublishError("invalid_commit")
            parents = ["-p", old] if old else []
            commit = self._git(directory, "commit-tree", tree, *parents,
                               "-m", COMMIT_MESSAGE).decode().strip()
            if not _oid(commit):
                raise PublishError("invalid_commit")
            # Ref compare before push and pre-push advertised-OID compare.
            # Normal push only, never --force or a +refspec. Git server enforces
            # the negotiated old OID transaction; no retries on uncertainty.
            self._before_push()
            self._verify_remote_identity()
            check_source, check_old = self._heads(directory)
            if check_source != src:
                raise PublishError("source_tip_mismatch")
            if check_old != old:
                raise PublishError("concurrent_index_update")
            hooks = self._hook(directory, old, commit)
            self._git(directory, "push", "--porcelain", self.origin,
                      f"{commit}:{INDEX_REF}", hookdir=hooks, timeout=120,
                      code="push_refused_or_unknown")
            if not (hooks / "cas-ok").is_file():
                raise PublishError("concurrent_index_update")
            try:
                final_source, final_commit = self._heads(directory)
            except PublishError as exc:
                raise PublishError("push_refused_or_unknown") from exc
            if final_commit != commit:
                raise PublishError("push_refused_or_unknown")
            # Git cannot atomically test a separate ref without writing it.
            # Source advances after preflight are detected here. Any published
            # content is still visibly bound to historical source SHA, not
            # current completeness. The caller must not claim live freshness.
            status = "published" if final_source == src else "published_source_advanced"
            return PublishResult(status, commit, src, complete)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    input_group = p.add_mutually_exclusive_group(required=True)
    input_group.add_argument("--catalog")
    input_group.add_argument("--projection-file", type=Path)
    p.add_argument("--source-uid", type=int)
    p.add_argument("--source-project-path")
    p.add_argument("--repo", required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--source-branch", required=True)
    p.add_argument("--expected-repo-id", type=int, required=True)
    p.add_argument("--origin")
    auth = p.add_mutually_exclusive_group(required=True)
    auth.add_argument("--use-gh-credential-helper", action="store_true")
    auth.add_argument("--credential-file", type=Path)
    p.add_argument("--authorize-same-audience-private-index", action="store_true",
                   help="Owner asserts exact private repo and same audience are verified")
    args = p.parse_args(argv)
    if not args.authorize_same_audience_private_index:
        print("Publication refused: explicit same-audience authorization required.", file=sys.stderr)
        return 2
    if ((args.projection_file is not None and
         (args.source_uid is None or args.source_project_path is None))
            or (args.catalog is not None and
                (args.source_uid is not None or args.source_project_path is not None))):
        print("Publication refused: projection handoff scope required only with file input.", file=sys.stderr)
        return 2
    try:
        publisher = Publisher(repo=args.repo, project=args.project,
                              source_branch=args.source_branch, origin=args.origin,
                              expected_repo_id=args.expected_repo_id,
                              credential_file=args.credential_file,
                              use_gh_credential_helper=args.use_gh_credential_helper)
        if args.projection_file is not None:
            result = publisher.publish_file(args.projection_file, source_uid=args.source_uid,
                                            source_project_path=args.source_project_path)
        else:
            from .workspace_catalog import Catalog
            result = publisher.publish(Catalog(args.catalog))
        print(json.dumps({"status": result.status, "commit": result.commit,
                          "source_commit": result.source_commit,
                          "complete_at_source_commit": result.complete_at_source_commit},
                         sort_keys=True))
    except PublishError as exc:
        print(f"Publication refused or uncertain: {exc.code}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError):
        print("Publication unavailable; reconcile remote before retry.", file=sys.stderr)
        return 1
    return 0 if result.status != "published_source_advanced" else 3


if __name__ == "__main__":
    raise SystemExit(main())
