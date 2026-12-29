"""Read-only, bounded Git snapshots for shared workspace discovery.

The configured mirror/repository is operator-managed, never model-writable.
No document is interpreted as a command or authority. The optional fetch
path only updates a dedicated bare mirror; local polling is offline.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from journal.privacy import builtin_ignored, safe_relative
from uam.workspace_extract import workspace_secret_like
from uam.store import StoreError

MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_DOCUMENTS = 2_000
MAX_ERRORS = 256
SNAPSHOT_TIMEOUT_SECONDS = 300
MAX_TREE_BYTES = 8 * 1024 * 1024
MAX_PATH_CHARS = 1024
GIT_TIMEOUT_SECONDS = 30
FETCH_TIMEOUT_SECONDS = 120
_SUFFIXES = {".md", ".markdown", ".txt", ".csv", ".json"}
_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}\Z")
_BRANCH = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._/-]{0,199}\Z")
_SCOPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SENSITIVE_NAME = re.compile(r"(?:^|[-_. ])(?:"
    r"credentials?|secrets?|tokens?|passwords?|"
    r"(?:raw[-_. ]*)?(?:journals?|transcripts?|conversations?|chats?|logs?)|"
    r"activity[-_. ]*logs?|private|backups?|exports?|runtime|state"
    r")(?:$|[-_. ])", re.I)
_GENERATED_NAME = re.compile(r"^(?:_?generated(?:[-_. ]index)?|"
    r"_index|discovery[-_. ]index|uam[-_. ]index|index[-_. ]generated)(?:\.|$)", re.I)
_SECRET_CONTENT = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
    r"\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|"
    r"xox[baprs]-[A-Za-z0-9-]{20,}|uam1_[A-Za-z0-9_-]{43})\b",
    re.I,
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class SourceError(RuntimeError):
    """Stable non-sensitive diagnostic. Never carries git stderr or raw data."""

    def __init__(self, code: str, *, screened_bytes: int = 0):
        super().__init__(code)
        self.code = code
        self.screened_bytes = screened_bytes


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_oid(value: object) -> bool:
    return isinstance(value, str) and _OID.fullmatch(value) is not None


def _looks_secret(text: str) -> bool:
    # Defense in depth, not a promise to detect every possible secret.
    return bool(_SECRET_CONTENT.search(text) or workspace_secret_like(text))


def _safe_components(path: str) -> list[str]:
    if not safe_relative(path):
        raise SourceError("invalid_document_path")
    parts = path.split("/")
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise SourceError("invalid_document_path")
    return parts


def _excluded(parts: list[str]) -> bool:
    # Check before looking up or opening any object or metadata.
    return builtin_ignored("/".join(parts)) or any(
        p.startswith(".")
        or p.lower() in {"id_rsa", "id_ed25519", "id_dsa", "id_ecdsa", "auth.json", "auth.lock"}
        or _SENSITIVE_NAME.search(p)
        or _GENERATED_NAME.search(p)
        or PurePosixPath(p.lower()).suffix in {".pem", ".key", ".sqlite", ".sqlite3", ".db", ".jsonl", ".ndjson", ".log", ".token", ".bak"}
        for p in parts
    )


_NOTICE_SUFFIXES = {".zip", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".pdf"}


def notice_path_allowed(path: str) -> bool:
    """Only metadata of safe-name unsupported files; never open their blobs.

    Journal treats every archive/PDF as unreadable. Keep that content policy,
    but permit their *published tree entry* as an explicit coverage notice.
    Recheck the stripped name, so private/credential/DB names remain hidden.
    """
    try:
        parts = _safe_components(path)
    except SourceError:
        return False
    if len(parts) < 3 or parts[0] != "projects" or _looks_secret(path):
        return False
    if PurePosixPath(path).suffix.lower() in _SUFFIXES:
        return False
    if not _excluded(parts[1:]):
        return True
    leaf = parts[-1]
    stripped = leaf
    while PurePosixPath(stripped).suffix.lower() in _NOTICE_SUFFIXES:
        stripped = PurePosixPath(stripped).stem
    return (stripped != leaf and bool(stripped)
            and not _excluded(parts[1:-1] + [stripped]))


def quarantine_path_allowed(path: str) -> bool:
    """Safe supported text path only; quarantined notices contain no content."""
    try:
        parts = _safe_components(path)
    except SourceError:
        return False
    return (len(parts) >= 3 and parts[0] == "projects"
            and not _looks_secret(path) and not _excluded(parts[1:])
            and PurePosixPath(path).suffix.lower() in _SUFFIXES)


def _blob_digest(raw: bytes, oid: str) -> str:
    h = hashlib.sha1() if len(oid) == 40 else hashlib.sha256()
    h.update(f"blob {len(raw)}\0".encode("ascii"))
    h.update(raw)
    return h.hexdigest()


class GitSource:
    """One explicit Git repository and branch, exact object-only reads."""

    def __init__(
        self,
        repo_path: str | Path,
        *,
        repo: str,
        projects: dict[str, str],
        branch: str = "main",
        fetch: bool = False,
        origin_url: str | None = None,
        credential_file: str | Path | None = None,
        ssh_key_file: str | Path | None = None,
        ssh_known_hosts_file: str | Path | None = None,
    ):
        if not isinstance(repo, str) or not _REPO.fullmatch(repo) or repo.split("/")[1] in {".", ".."}:
            raise SourceError("invalid_repo_identity")
        if (
            not isinstance(branch, str) or not _BRANCH.fullmatch(branch)
            or ".." in branch or "//" in branch or branch.endswith(("/", ".", ".lock"))
            or any(p.startswith(".") or p.endswith(".lock") for p in branch.split("/"))
        ):
            raise SourceError("invalid_branch")
        if not isinstance(projects, dict) or not projects:
            raise SourceError("invalid_project_mapping")
        for key, scope in projects.items():
            if (
                not isinstance(key, str) or not _SCOPE.fullmatch(key) or _excluded([key])
                or not isinstance(scope, str) or not _SCOPE.fullmatch(scope)
                or scope in {"owner", ".", ".."}
            ):
                raise SourceError("invalid_project_mapping")
        if len(set(projects.values())) != len(projects):
            raise SourceError("duplicate_project_scope")
        if type(fetch) is not bool:
            raise SourceError("invalid_fetch_setting")
        canonical = f"https://github.com/{repo}.git"
        ssh_canonical = f"git@github.com:{repo}.git"
        url = origin_url if origin_url is not None else canonical
        if not isinstance(url, str):
            raise SourceError("origin_mismatch")
        self.ssh = url.startswith("git@github.com:")
        if self.ssh:
            if url.lower() != ssh_canonical.lower():
                raise SourceError("origin_mismatch")
        elif not url.startswith("https://github.com/") or url.lower() != canonical.lower():
            raise SourceError("origin_mismatch")
        self.repo_path = Path(repo_path).absolute()
        self.repo = repo
        self.branch = branch
        self.projects = dict(projects)
        self.fetch = fetch
        self.origin_url = url
        self.credential_file = Path(credential_file).absolute() if credential_file is not None else None
        self.ssh_key_file = Path(ssh_key_file).absolute() if ssh_key_file is not None else None
        self.ssh_known_hosts_file = Path(ssh_known_hosts_file).absolute() if ssh_known_hosts_file is not None else None
        if self.credential_file is not None and (not self.fetch or self.ssh):
            raise SourceError("credential_requires_https_fetch")
        if self.ssh and self.fetch:
            if (self.ssh_key_file is None or self.ssh_known_hosts_file is None
                    or self.ssh_key_file == self.ssh_known_hosts_file):
                raise SourceError("ssh_requires_key_and_pinned_hosts")
        elif self.ssh_key_file is not None or self.ssh_known_hosts_file is not None:
            raise SourceError("ssh_credentials_require_ssh_fetch")
        self.cancel = threading.Event()
        self._snapshot_deadline: float | None = None
        # A local worktree is accepted for offline reads, never fetched into.
        self.git_dir = self.repo_path / ".git" if (self.repo_path / ".git").is_dir() else self.repo_path
        self.source_ref = f"refs/heads/{branch}"
        self.fetch_ref = f"refs/uam/heads/{branch}"

    def _environment(self) -> dict[str, str]:
        # Inherited GIT_DIR, config, replacement, tracing, helpers and askpass
        # must not influence the configured repository or leak credentials.
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C", "LC_ALL": "C", "HOME": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false",
            "SSH_ASKPASS": "/bin/false", "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_REPLACE_OBJECTS": "1", "GIT_LITERAL_PATHSPECS": "1",
            "GIT_LFS_SKIP_SMUDGE": "1",
        }

    def _credential_env(self) -> dict[str, str]:
        if self.credential_file is None:
            return {}
        path = self.credential_file
        try:
            if path.resolve(strict=True) != path or path.is_relative_to(self.repo_path):
                raise SourceError("invalid_source_credential")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise SourceError("invalid_source_credential")
                raw = stream.read(1025)
            if raw.endswith(b"\n"):
                raw = raw[:-1]
            if not re.fullmatch(rb"[A-Za-z0-9_-]{20,512}", raw):
                raise SourceError("invalid_source_credential")
        except OSError as exc:
            raise SourceError("invalid_source_credential") from exc
        # The operator provisions a read-only repository credential. Git's
        # standard HTTPS Basic authentication is scoped to the exact origin;
        # no token in argv, no URL userinfo, no inherited auth config or trace.
        encoded = base64.b64encode(b"x-access-token:" + raw).decode("ascii")
        return {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"http.{self.origin_url}.extraHeader",
            "GIT_CONFIG_VALUE_0": "Authorization: Basic " + encoded,
        }

    def _ssh_env(self) -> dict[str, str]:
        key, hosts = self.ssh_key_file, self.ssh_known_hosts_file
        if not self.ssh or key is None or hosts is None:
            raise SourceError("ssh_requires_key_and_pinned_hosts")
        try:
            for path, is_key in ((key, True), (hosts, False)):
                if (path.resolve(strict=True) != path or path.is_relative_to(self.repo_path)
                        or _CONTROL.search(str(path))):
                    raise SourceError("invalid_ssh_credential")
                info = path.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_nlink != 1 or info.st_size <= 0):
                    raise SourceError("invalid_ssh_credential")
                mode = stat.S_IMODE(info.st_mode)
                if (is_key and mode != 0o600) or (not is_key and mode & 0o022):
                    raise SourceError("invalid_ssh_credential")
        except OSError as exc:
            raise SourceError("invalid_ssh_credential") from exc
        # The private key is never read or exposed by UAM. Git invokes only
        # the system SSH client, for the validated github.com remote. The
        # operator obtains and verifies pinned host keys independently.
        argv = [
            "/usr/bin/ssh", "-F", "/dev/null", "-i", str(key),
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=" + str(hosts),
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
            "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
            "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
            "-o", "PermitLocalCommand=no", "-o", "LogLevel=ERROR",
        ]
        return {"GIT_SSH_COMMAND": shlex.join(argv), "GIT_SSH_VARIANT": "ssh"}

    def _git(self, *args: str, limit: int = 1024 * 1024, timeout: int = GIT_TIMEOUT_SECONDS,
             allowed_https: bool = False, allowed_ssh: bool = False,
             extra_env: dict[str, str] | None = None) -> bytes:
        if self.cancel.is_set():
            raise SourceError("poll_cancelled")
        if self._snapshot_deadline is not None and time.monotonic() >= self._snapshot_deadline:
            raise SourceError("snapshot_timeout")
        if (allowed_https and allowed_ssh) or (extra_env and not (allowed_https or allowed_ssh)):
            raise SourceError("invalid_git_environment")
        argv = [
            "git", f"--git-dir={self.git_dir}",
            "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "credential.helper=", "-c", "protocol.allow=never",
            "-c", f"protocol.https.allow={'always' if allowed_https else 'never'}",
            "-c", f"protocol.ssh.allow={'always' if allowed_ssh else 'never'}",
            "-c", "http.followRedirects=false", "-c", "fetch.recurseSubmodules=false",
            "-c", "gc.auto=0", "-c", "maintenance.auto=false",
            *args,
        ]
        # stdout is incrementally bounded. stderr is never returned, printed or
        # persisted; CLI errors must not disclose URLs/credential-helper output.
        try:
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, env={**self._environment(), **(extra_env or {})},
                start_new_session=True,
            )
        except OSError as exc:
            raise SourceError("git_unavailable") from exc
        assert proc.stdout is not None
        deadline = time.monotonic() + timeout
        if self._snapshot_deadline is not None:
            deadline = min(deadline, self._snapshot_deadline)
        out = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remain = deadline - time.monotonic()
                    if self.cancel.is_set():
                        raise SourceError("poll_cancelled")
                    if remain <= 0:
                        raise SourceError("git_timeout")
                    if not selector.select(min(0.25, remain)):
                        continue
                    piece = os.read(proc.stdout.fileno(), min(65_536, limit + 1 - len(out)))
                    if not piece:
                        break
                    out.extend(piece)
                    if len(out) > limit:
                        raise SourceError("git_output_limit")
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise SourceError("git_timeout")
            try:
                status = proc.wait(timeout=remain)
            except subprocess.TimeoutExpired as exc:
                raise SourceError("git_timeout") from exc
            if status != 0:
                raise SourceError("git_command_failed")
            return bytes(out)
        finally:
            proc.stdout.close()
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()

    def _validate_repository(self) -> None:
        try:
            # No linked worktree or alternates: object-store provenance stays
            # within the explicitly configured repository.
            if (
                self.repo_path.resolve() != self.repo_path
                or self.git_dir.resolve() != self.git_dir
                or not self.git_dir.is_dir()
                or not (self.git_dir / "objects").is_dir()
                or (self.git_dir / "objects").resolve() != self.git_dir / "objects"
                or not (self.git_dir / "config").is_file()
                or (self.git_dir / "config").resolve() != self.git_dir / "config"
                or (self.repo_path / ".git").is_file()
                or os.path.lexists(self.git_dir / "commondir")
                or os.path.lexists(self.git_dir / "objects/info/alternates")
                or os.path.lexists(self.git_dir / "objects/info/http-alternates")
            ):
                raise SourceError("invalid_repository")
            # Config query reads only the explicit file, refuses included
            # configs and URL rewrites before commands which load local config.
            raw = self._git("config", "--file", str(self.git_dir / "config"),
                            "--no-includes", "--list", "--null", limit=65_536)
            options: dict[str, list[str]] = {}
            for entry in raw.split(b"\0"):
                if not entry:
                    continue
                key, sep, value = entry.partition(b"\n")
                if not sep:
                    raise SourceError("unsupported_git_config")
                k = key.decode("utf-8").lower()
                v = value.decode("utf-8")
                options.setdefault(k, []).append(v)
                # Allow only inert repository metadata from init/clone/mirror.
                # Denying known helpers is insufficient: Git has many option
                # namespaces capable of launching programs or redirecting data.
                if k not in {
                    "core.repositoryformatversion", "core.filemode", "core.bare",
                    "core.logallrefupdates", "core.ignorecase", "core.precomposeunicode",
                    "extensions.objectformat", "remote.origin.url", "remote.origin.fetch",
                    "remote.origin.mirror", "user.name", "user.email",
                    f"branch.{self.branch.lower()}.remote", f"branch.{self.branch.lower()}.merge",
                }:
                    raise SourceError("unsupported_git_config")
            origin = options.get("remote.origin.url", [])
            prefix = "git@github.com:" if self.ssh else "https://github.com/"
            if len(origin) != 1 or not origin[0].startswith(prefix) or origin[0].lower() != self.origin_url.lower():
                raise SourceError("origin_mismatch")
            if self.fetch and (
                self.git_dir != self.repo_path or options.get("core.bare") != ["true"]
            ):
                raise SourceError("fetch_requires_bare_mirror")
        except (OSError, UnicodeError) as exc:
            raise SourceError("invalid_repository") from exc

    def _commit(self) -> str:
        self._validate_repository()
        if self.fetch:
            # Exact origin and branch only; no tags, checkout, hooks, external
            # protocol, user config helpers, URL rewrite or redirects.
            try:
                self._git(
                    "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
                    "--no-auto-maintenance", "--", self.origin_url,
                    f"+{self.source_ref}:{self.fetch_ref}", limit=65_536,
                    timeout=FETCH_TIMEOUT_SECONDS, allowed_https=not self.ssh,
                    allowed_ssh=self.ssh, extra_env=self._ssh_env() if self.ssh else self._credential_env(),
                )
            except SourceError as exc:
                raise SourceError("source_fetch_failed") from exc
        ref = self.fetch_ref if self.fetch else self.source_ref
        try:
            oid = self._git("rev-parse", "--verify", f"{ref}^{{commit}}", limit=128).decode("ascii").strip()
        except (SourceError, UnicodeError) as exc:
            raise SourceError("source_ref_unavailable") from exc
        if not _is_oid(oid):
            raise SourceError("source_ref_unavailable")
        return oid

    def _parse_tree(self, raw: bytes):
        for row in raw.split(b"\0"):
            if not row:
                continue
            meta, sep, path = row.partition(b"\t")
            if not sep:
                raise SourceError("invalid_git_tree")
            try:
                mode, kind, oid = meta.decode("ascii").split(" ")
                decoded = path.decode("utf-8")
            except (UnicodeError, ValueError) as exc:
                raise SourceError("invalid_git_tree") from exc
            if not _is_oid(oid):
                raise SourceError("invalid_git_tree")
            yield mode, kind, oid, decoded

    def _scope(self, path: str) -> str | None:
        # A credential-shaped path is refused without ever disclosing its name.
        if _looks_secret(path):
            return None
        parts = _safe_components(path)
        if len(parts) < 3 or parts[0] != "projects":
            return None
        if _excluded(parts[1:]) and not notice_path_allowed(path):
            return None
        project = self.projects.get(parts[1])
        if project is None:
            raise SourceError("unmapped_project")
        return project

    def _read_blob(self, oid: str) -> tuple[str, int]:
        try:
            raw_size = self._git("cat-file", "-s", oid, limit=64)
            size = int(raw_size)
        except (SourceError, ValueError) as exc:
            raise SourceError("source_blob_unavailable") from exc
        if size < 0:
            raise SourceError("source_blob_unavailable")
        if size > MAX_DOCUMENT_BYTES:
            raise SourceError("document_too_large")
        try:
            raw = self._git("cat-file", "blob", oid, limit=size)
        except SourceError as exc:
            raise SourceError("source_blob_unavailable") from exc
        if len(raw) != size or _blob_digest(raw, oid) != oid:
            raise SourceError("source_blob_mismatch")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SourceError("invalid_document_encoding") from exc
        if any(ord(ch) < 32 and ch not in "\r\n\t" for ch in text) or "\x7f" in text:
            raise SourceError("invalid_document_encoding")
        if _looks_secret(text):
            raise SourceError("credential_like_content", screened_bytes=size)
        return text, size

    def _metadata(self, commit: str, path: str) -> tuple[str, str]:
        try:
            raw = self._git(
                "log", "-1", "--no-show-signature", "--format=%an%x00%aI",
                commit, "--", path, limit=2048,
            ).decode("utf-8")
            author, date = raw.rstrip("\n").split("\0")
            if (
                not author or len(author) > 256 or _CONTROL.search(author)
                or _looks_secret(author) or len(date) > 64
            ):
                raise ValueError
            dt = datetime.fromisoformat(date)
            if dt.tzinfo is None:
                raise ValueError
        except (SourceError, UnicodeError, ValueError) as exc:
            raise SourceError("git_metadata_unavailable") from exc
        return author, date

    def snapshot(self, catalog=None, *, observed_at: str | None = None) -> dict[str, Any]:
        snapshot: dict[str, Any] = {
            "repo": self.repo, "commit": None, "observed_at": observed_at or _now(),
            "documents": [], "errors": [], "notices": [],
        }
        self._snapshot_deadline = time.monotonic() + SNAPSHOT_TIMEOUT_SECONDS
        try:
            commit = self._commit()
            snapshot["commit"] = commit
            tree = self._git("ls-tree", "-r", "-z", commit, "--", "projects", limit=MAX_TREE_BYTES)
            extracted: dict[tuple[str, str], dict[str, Any]] = {}
            seen: set[str] = set()
            byte_count = 0
            for mode, kind, oid, path in self._parse_tree(tree):
                project: str | None = None
                try:
                    project = self._scope(path)
                    if project is None:
                        continue
                    if mode not in {"100644", "100755"} or kind != "blob":
                        raise SourceError("unsupported_git_mode")
                    if path in seen:
                        raise SourceError("duplicate_document_path")
                    seen.add(path)
                    if len(seen) > MAX_DOCUMENTS:
                        raise SourceError("snapshot_document_limit")
                    if PurePosixPath(path).suffix.lower() not in _SUFFIXES:
                        if notice_path_allowed(path):
                            snapshot["notices"].append({"code": "UNSUPPORTED_FORMAT", "project": project, "path": path, "blob": oid})
                        continue
                    try:
                        text, size = self._read_blob(oid)
                    except SourceError as exc:
                        if exc.code != "credential_like_content" or not quarantine_path_allowed(path):
                            raise
                        byte_count += exc.screened_bytes
                        if byte_count > MAX_SNAPSHOT_BYTES:
                            raise SourceError("snapshot_byte_limit") from None
                        snapshot["notices"].append({"code": "QUARANTINED_CONTENT", "project": project,
                                                    "path": path, "blob": oid})
                        continue
                    byte_count += size
                    if byte_count > MAX_SNAPSHOT_BYTES:
                        raise SourceError("snapshot_byte_limit")
                    author, date = self._metadata(commit, path)
                    document = {
                        "path": path, "project": project, "blob": oid,
                        "author": author, "date": date, "text": text,
                    }
                    if catalog is not None:
                        key = (project, oid)
                        if key in extracted:
                            document["extraction"] = extracted[key]
                        elif catalog.needs_extraction(project, oid):
                            from uam.workspace_extract import ExtractionError, extract
                            try:
                                value = extract(text, path=path)
                            except ExtractionError as exc:
                                if exc.code == "secret_like_source" and quarantine_path_allowed(path):
                                    snapshot["notices"].append({"code": "QUARANTINED_CONTENT", "project": project,
                                                                "path": path, "blob": oid})
                                    continue
                                raise SourceError("deterministic_extraction_failed") from exc
                            except Exception as exc:
                                raise SourceError("deterministic_extraction_failed") from exc
                            if not isinstance(value, dict):
                                raise SourceError("deterministic_extraction_failed")
                            extracted[key] = value
                            document["extraction"] = value
                    snapshot["documents"].append(document)
                except SourceError as exc:
                    # No path for an unmapped, invalid or excluded name.
                    item = {"code": exc.code}
                    if project is not None:
                        item.update(path=path, project=project)
                    snapshot["errors"].append(item)
                    if len(snapshot["errors"]) >= MAX_ERRORS - 1:
                        snapshot["errors"].append({"code": "snapshot_error_limit"})
                        break
                    if exc.code in {"snapshot_document_limit", "snapshot_byte_limit", "snapshot_timeout", "poll_cancelled"} or self.cancel.is_set() or time.monotonic() >= self._snapshot_deadline:
                        break
        except SourceError as exc:
            snapshot["errors"].append({"code": exc.code})
        finally:
            self._snapshot_deadline = None
        return snapshot

    def read_job(self, job: dict[str, Any]) -> str:
        self._validate_repository()
        repo, commit, path, oid = (job.get(k) for k in ("repo", "commit", "path", "blob"))
        if (
            not isinstance(repo, str) or repo.lower() != self.repo.lower()
            or not _is_oid(commit) or not _is_oid(oid) or not isinstance(path, str)
        ):
            raise SourceError("invalid_job_source")
        project = self._scope(path)
        if project is None or job.get("project") != project or PurePosixPath(path).suffix.lower() not in _SUFFIXES:
            raise SourceError("invalid_job_source")
        try:
            resolved = self._git("rev-parse", "--verify", f"{commit}^{{commit}}", limit=128).decode("ascii").strip()
            if resolved != commit:
                raise SourceError("invalid_job_source")
            entries = tuple(self._parse_tree(self._git(
                "ls-tree", "-z", commit, "--", path, limit=4096,
            )))
            if len(entries) != 1:
                raise SourceError("invalid_job_source")
            mode, kind, actual_oid, actual_path = entries[0]
            if mode not in {"100644", "100755"} or kind != "blob" or actual_path != path or actual_oid != oid:
                raise SourceError("invalid_job_source")
            return self._read_blob(oid)[0]
        except (SourceError, UnicodeError) as exc:
            raise SourceError("job_source_unavailable") from exc


def enrich_one(source: GitSource, catalog, enrich: Callable[..., dict[str, Any]]) -> bool:
    """Claim at most one durable job. Never invent/retry a lost completion."""
    if source.cancel.is_set():
        return False
    job = catalog.next_job()
    if job is None:
        return False
    try:
        text = source.read_job(job)
    except SourceError:
        catalog.fail_job(job, "job_source_unavailable")
        return False
    if source.cancel.is_set():
        catalog.fail_job(job, "worker_cancelled")
        return False
    try:
        result = enrich(text, path=job["path"])
        if not isinstance(result, dict) or result.get("enrichment_status") not in {"complete", "skipped"}:
            catalog.fail_job(job, "model_unavailable")
            return False
    except Exception:
        catalog.fail_job(job, "worker_error")
        return False
    if source.cancel.is_set():
        catalog.fail_job(job, "worker_cancelled")
        return False
    # In-memory raw source passed solely for exact evidence validation; Catalog
    # is responsible for not persisting this field.
    return bool(catalog.finish_job({**job, "text": text}, result))


def poll_once(source: GitSource, catalog, *, enrich: Callable[..., dict[str, Any]] | None = None) -> dict[str, Any]:
    observed_at = _now()
    # Persist incomplete attempted state before source work, so interruption
    # cannot be mistaken for a newly complete snapshot.
    catalog.begin_poll(source.repo, observed_at)
    snapshot = source.snapshot(catalog, observed_at=observed_at)
    settled = catalog.reconcile(snapshot)
    complete = settled.get("complete") is True
    # A failed/partial snapshot may not retire docs or revive enrichment on
    # stale evidence. No model configured = queue remains visibly pending.
    if complete and enrich is not None and not source.cancel.is_set():
        enrich_one(source, catalog, enrich)
    # CLI/output exposes counts/status only, not document text or credentials.
    return {
        "repo": snapshot["repo"], "commit": snapshot["commit"],
        "complete": complete, "documents": len(snapshot["documents"]),
        "notices": len(snapshot["notices"]),
        "last_complete_commit": settled.get("commit"),
        "error_codes": sorted({e["code"] for e in settled.get("errors", [])}),
    }


def _config(path: Path) -> dict[str, Any]:
    try:
        # Owner-controlled private file; limit bytes and reject symlink/extra
        # keys so arbitrary URLs/credentials/commands cannot be smuggled in.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise SourceError("invalid_config_permissions")
            data = stream.read(65_537)
        if len(data) > 65_536:
            raise SourceError("invalid_config")
        def no_duplicates(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError
                obj[key] = value
            return obj
        cfg = json.loads(data, object_pairs_hook=no_duplicates)
        if (
            not isinstance(cfg, dict)
            or set(cfg) - {"repo_path", "repo", "branch", "projects", "fetch", "origin_url", "credential_file", "ssh_key_file", "ssh_known_hosts_file", "model", "ollama_url"}
            or not {"repo_path", "repo", "projects"} <= set(cfg)
        ):
            raise SourceError("invalid_config")
        return cfg
    except (OSError, ValueError, UnicodeError) as exc:
        raise SourceError("invalid_config") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="owner-controlled mode 0600 JSON")
    parser.add_argument("--catalog", type=Path, required=True, help="private catalog database")
    parser.add_argument("--watch-seconds", type=int, help="repeat polling; minimum 5 seconds")
    parser.add_argument("--model", help="explicit local Ollama model; omitted means no model calls")
    parser.add_argument("--ollama-url", help="numeric loopback URL, default http://127.0.0.1:11434")
    parser.add_argument("--model-timeout", type=int, default=30, help="local model request deadline in seconds (1–90, default 30)")
    parser.add_argument("--worker-only", action="store_true", help="process one queued enrichment job only")
    args = parser.parse_args(argv)
    if not 1 <= args.model_timeout <= 90:
        parser.error("--model-timeout must be between 1 and 90 (kept below the job lease)")
    if args.watch_seconds is not None and not 5 <= args.watch_seconds <= 86400:
        parser.error("--watch-seconds must be between 5 and 86400")
    try:
        cfg = _config(args.config)
        model = args.model or cfg.get("model")
        cfg.pop("model", None)
        ollama_url = args.ollama_url or cfg.pop("ollama_url", "http://127.0.0.1:11434")
        cfg.pop("ollama_url", None)
        source = GitSource(**cfg)
        from uam.workspace_catalog import Catalog
        catalog = Catalog(args.catalog, create=not args.worker_only)
        enrich = None
        if model:
            if not isinstance(model, str) or len(model) > 200 or _CONTROL.search(model):
                raise SourceError("invalid_model")
            from uam.workspace_extract import enrich_ollama, _endpoint
            try:
                _endpoint(ollama_url, model, args.model_timeout)
            except Exception as exc:
                raise SourceError("invalid_model_configuration") from exc
            def enrich(text, *, path):
                return enrich_ollama(text, path=path, model=model, base_url=ollama_url, timeout=args.model_timeout)
        if args.worker_only and enrich is None:
            raise SourceError("model_not_configured")
    except (SourceError, StoreError, TypeError, OSError, ValueError) as exc:
        code = exc.code if isinstance(exc, SourceError) else "startup_failed"
        print(json.dumps({"complete": False, "error_codes": [code]}), file=sys.stderr)
        return 2
    stop = source.cancel
    previous = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        previous[sig] = signal.signal(sig, lambda *_: stop.set())
    try:
        while not stop.is_set():
            try:
                if args.worker_only:
                    outcome = {"enrichment_completed": enrich_one(source, catalog, enrich)}
                    complete = True
                else:
                    outcome = poll_once(source, catalog, enrich=enrich)
                    complete = outcome["complete"]
                print(json.dumps(outcome, ensure_ascii=False), flush=True)
            except Exception:
                # Any interrupted/failed reconcile preserves the prior
                # begin_poll marker; never dump traceback containing data.
                complete = False
                print(json.dumps({"complete": False, "error_codes": ["poll_failed"]}), file=sys.stderr, flush=True)
            if args.watch_seconds is None:
                return 0 if complete else 1
            stop.wait(args.watch_seconds)
        return 0
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    raise SystemExit(main())
