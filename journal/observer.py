"""Independent, metadata-only Linux project observer.

Polling reconciliation is the source of correctness, not a notification queue.
It observes committed filesystem snapshots; it cannot see transient writes
between polls, reads, commands, actors, or semantic decisions by itself.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import time
import uuid
from typing import Any

from .privacy import (PrivacyError, IgnorePolicy, anchored_open, builtin_ignored,
                      load_ignore, open_workspace, read_regular, safe_relative,
                      secret_like)


@dataclass(frozen=True)
class ScanLimits:
    max_entries: int = 20_000
    max_depth: int = 32
    max_file_bytes: int = 4 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024


@dataclass
class ScanResult:
    files: dict[str, dict] = field(default_factory=dict)
    git: dict | None = None
    omissions: dict[str, int] = field(default_factory=dict)
    complete: bool = True
    gap: bool = False
    policy_sha256: str | None = None
    redacted_paths: set[str] = field(default_factory=set)  # previous safe baseline paths only

    def omit(self, reason: str, *, incomplete=False):
        self.omissions[reason] = self.omissions.get(reason, 0) + 1
        if incomplete:
            self.complete = False
            self.gap = True


def _same_dir(a, b):
    return ((a.st_dev, a.st_ino, a.st_mtime_ns, a.st_ctime_ns, a.st_mode)
            == (b.st_dev, b.st_ino, b.st_mtime_ns, b.st_ctime_ns, b.st_mode))


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _oid(data: bytes, hash_len=20):
    head = f'blob {len(data)}\0'.encode('ascii')
    if hash_len == 32:
        return hashlib.sha256(head + data).hexdigest()
    return hashlib.sha1(head + data, usedforsecurity=False).hexdigest()


_HEX_OID = re.compile(r'(?:[a-f0-9]{40}|[a-f0-9]{64})\Z')


def _metadata_exists(anchor: int, relative: str, *, directory=False):
    try:
        fd = anchored_open(anchor, relative, os.O_PATH | (os.O_DIRECTORY if directory else 0))
    except FileNotFoundError:
        return False
    try:
        s = os.fstat(fd)
        if directory:
            if not stat.S_ISDIR(s.st_mode):
                raise PrivacyError('GIT_METADATA_UNAVAILABLE')
            return True
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise PrivacyError('GIT_METADATA_UNAVAILABLE')
        return True
    finally:
        os.close(fd)


def _read_optional(anchor, path, cap):
    try:
        return read_regular(anchor, path, cap)[0]
    except FileNotFoundError:
        return None


def _parse_git_index(buf: bytes, oid_len: int, *, cap_entries=20_000):
    # Strict bounded DIRC v2/v3 parse. Never inspect config, object storage,
    # alternates, remotes, hooks, worktrees, filters, submodules or system config.
    # Unsupported index formats require an unavailable status, not fake clean.
    if len(buf) < 12 + oid_len or buf[:4] != b'DIRC':
        raise PrivacyError('GIT_INDEX_INVALID')
    expected = hashlib.sha1(buf[:-oid_len], usedforsecurity=False).digest() if oid_len == 20 else hashlib.sha256(buf[:-oid_len]).digest()
    if expected != buf[-oid_len:]:
        raise PrivacyError('GIT_INDEX_CHECKSUM')
    version, n = struct.unpack_from('!II', buf, 4)
    if version not in {2, 3} or n > cap_entries:
        raise PrivacyError('GIT_INDEX_UNSUPPORTED')
    off, end = 12, len(buf) - oid_len
    out = []
    fixed = 40 + oid_len + 2
    for _ in range(n):
        start = off
        if off + fixed > end:
            raise PrivacyError('GIT_INDEX_INVALID')
        mode = struct.unpack_from('!I', buf, off + 24)[0]
        oid = buf[off+40:off+40+oid_len].hex()
        flags = struct.unpack_from('!H', buf, off+40+oid_len)[0]
        off += fixed
        if flags & 0x4000:
            if version != 3 or off + 2 > end:
                raise PrivacyError('GIT_INDEX_UNSUPPORTED')
            off += 2
        nul = buf.find(b'\x00', off, end)
        if nul < 0 or nul - off > 4096:
            raise PrivacyError('GIT_INDEX_INVALID')
        raw_path = buf[off:nul]
        if flags & 0xfff != min(len(raw_path), 0xfff):
            raise PrivacyError('GIT_INDEX_INVALID')
        off = start + ((nul + 1 - start + 7) // 8) * 8
        if off > end:
            raise PrivacyError('GIT_INDEX_INVALID')
        try:
            path = raw_path.decode('utf-8', 'strict')
        except UnicodeError:
            continue
        # Never pass an unsafe/index-only path into file access.
        if safe_relative(path):
            out.append((path, (flags >> 12) & 3, mode, oid))
    # Split/sparse indexes are not complete; reject mandatory/unsupported
    # extensions rather than giving a misleading status over a partial index.
    while off < end:
        if off + 8 > end:
            raise PrivacyError('GIT_INDEX_INVALID')
        signature = buf[off:off+4]
        size = struct.unpack_from('!I', buf, off+4)[0]
        off += 8
        if off + size > end or not signature[:1].isupper():
            raise PrivacyError('GIT_INDEX_UNSUPPORTED')
        off += size
    return out


def observe_git(root_fd: int, files: dict, blob_ids: dict, policy: IgnorePolicy,
                omitted: set[str], result: ScanResult) -> dict | None:
    try:
        git_fd = anchored_open(root_fd, '.git', os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        return None
    except (OSError, PrivacyError):
        result.omit('git_metadata_unavailable', incomplete=False)
        return None
    try:
        before = os.fstat(git_fd)
        head_raw = _read_optional(root_fd, '.git/HEAD', 4096)
        if head_raw is None:
            raise PrivacyError('GIT_HEAD_UNAVAILABLE')
        try:
            s = head_raw.decode('utf-8', 'strict').strip()
        except UnicodeError:
            raise PrivacyError('GIT_HEAD_UNAVAILABLE') from None
        head, branch = None, None
        ref_path = None
        ref_raw = None
        packed_raw = None
        if s.startswith('ref: refs/heads/'):
            ref = s[5:]
            name = ref[len('refs/heads/'):]
            # Never include secret-like refs or navigate unusual ref paths.
            if policy.ignored(name) or not safe_relative(ref) or secret_like(s):
                raise PrivacyError('GIT_REF_PRIVATE')
            branch = name
            ref_path = '.git/' + ref
            ref_raw = _read_optional(root_fd, ref_path, 4096)
            if ref_raw is not None:
                value = ref_raw.decode('ascii', 'strict').strip()
                if not _HEX_OID.fullmatch(value):
                    raise PrivacyError('GIT_REF_INVALID')
                head = value
            else:
                packed_raw = _read_optional(root_fd, '.git/packed-refs', 16 * 1024 * 1024)
                if packed_raw is not None:
                    needle = ref.encode('utf-8')
                    for line in packed_raw.splitlines():
                        pair = line.split(b' ', 1)
                        if len(pair) == 2 and pair[1] == needle:
                            value = pair[0].decode('ascii', 'strict')
                            if not _HEX_OID.fullmatch(value):
                                raise PrivacyError('GIT_REF_INVALID')
                            head = value
                            break
        elif _HEX_OID.fullmatch(s):
            head = s
        else:
            raise PrivacyError('GIT_HEAD_INVALID')
        # For unknown/unborn object format, default SHA-1, and fail closed on
        # unsupported index checksum. Explicitly SHA256 when head is 64 chars.
        oid_len = 32 if head and len(head) == 64 else 20
        status_digest, dirty = None, None
        index = None
        index_parsed = False
        try:
            index = _read_optional(root_fd, '.git/index', 16 * 1024 * 1024)
            if index is not None:
                entries = _parse_git_index(index, oid_len)
                evidence = []
                dirty_proven = False
                for path, stage, mode, oid in entries:
                    if policy.ignored(path):
                        continue
                    # Never fingerprint opaque Git entries or omitted files.
                    if path not in files:
                        if result.complete and not any('/'.join(path.split('/')[:i]) in omitted for i in range(1,len(path.split('/'))+1)):
                            # Only identify existence mismatch, not path/hash of
                            # missing tracked content (could have been sensitive).
                            dirty_proven = True
                        continue
                    if mode & 0o170000 != 0o100000:
                        continue
                    actual = blob_ids[path][oid_len]
                    changed = actual != oid or stage != 0
                    # Only currently read, allowed plaintext can enter evidence.
                    # Do not fingerprint an unobserved, potentially sensitive
                    # version in the index. Only equality with scanned safe
                    # bytes, mode, stage and actual safe digest are evidence.
                    evidence.append([path, stage, mode, actual, actual == oid])
                    dirty_proven |= changed
                if evidence or dirty_proven:
                    status_digest = _sha(json.dumps([sorted(evidence), bool(dirty_proven)], ensure_ascii=False,
                                                        separators=(',', ':')).encode('utf-8'))
                # False-clean would overstate: index vs HEAD, .gitignore rules,
                # filtered content, sparse/split index, untracked, omitted files
                # aren't fully evaluated. True only observed index/worktree mismatch.
                dirty = True if dirty_proven else None
                index_parsed = True
        except (OSError, PrivacyError, UnicodeError, ValueError, struct.error):
            result.omit('git_index_status_unavailable')
        merge = _metadata_exists(root_fd, '.git/MERGE_HEAD')
        rebase = (_metadata_exists(root_fd, '.git/rebase-merge', directory=True)
                  or _metadata_exists(root_fd, '.git/rebase-apply', directory=True))
        # If HEAD/index changed during scan, don't manufacture a consistent
        # Git state from two different snapshots. Reconcile again next poll.
        reopened = anchored_open(root_fd, '.git', os.O_PATH | os.O_DIRECTORY)
        try:
            if not _same_dir(before, os.fstat(git_fd)) or not _same_dir(before, os.fstat(reopened)):
                raise PrivacyError('GIT_CHANGED_DURING_SCAN')
        finally:
            os.close(reopened)
        # Branch switching may rewrite HEAD in place without dir mtime change.
        if _read_optional(root_fd, '.git/HEAD', 4096) != head_raw:
            raise PrivacyError('GIT_CHANGED_DURING_SCAN')
        if ref_path is not None:
            if _read_optional(root_fd, ref_path, 4096) != ref_raw:
                raise PrivacyError('GIT_CHANGED_DURING_SCAN')
            if ref_raw is None and _read_optional(root_fd, '.git/packed-refs', 16 * 1024 * 1024) != packed_raw:
                raise PrivacyError('GIT_CHANGED_DURING_SCAN')
        if index_parsed and _read_optional(root_fd, '.git/index', 16 * 1024 * 1024) != index:
            raise PrivacyError('GIT_CHANGED_DURING_SCAN')
        return {'head': head, 'branch': branch, 'dirty': dirty, 'status_digest': status_digest,
                'merge': merge, 'rebase': rebase}
    except (PrivacyError, OSError, UnicodeError, ValueError):
        result.omit('git_metadata_unavailable', incomplete=False)
        return None
    finally:
        os.close(git_fd)


def scan_workspace(workspace: str | Path, expected_identity: dict | None = None, *,
                   limits: ScanLimits | None = None, prior_paths=(), policy_sha256: str | None = None) -> ScanResult:
    """Bounded snapshot of authorized plaintext files only.

    Complete means within the registered policy/limits for this scan, not all
    possible filesystem activity. All excluded paths/contents are discarded;
    counts only remain. No absolute path or OS exception is stored as event data.
    """
    result = ScanResult()
    limits = limits or ScanLimits()
    if (type(limits.max_entries) is not int or not 1 <= limits.max_entries <= 200_000
            or type(limits.max_depth) is not int or not 1 <= limits.max_depth <= 64
            or type(limits.max_file_bytes) is not int or not 1 <= limits.max_file_bytes <= 16 * 1024 * 1024
            or type(limits.max_total_bytes) is not int or not 1 <= limits.max_total_bytes <= 256 * 1024 * 1024):
        raise ValueError('invalid scan limits')
    root_fd = None
    omitted: set[str] = set()
    prior_paths = set(prior_paths)
    ancestor_paths = {prefix for p in prior_paths for prefix in ('/'.join(p.split('/')[:i]) for i in range(1,len(p.split('/'))+1))}
    blob_ids = {}
    entries_seen = 0
    bytes_seen = 0

    def omit(path, reason, *, uncertain=False):
        # Paths remain ephemeral only, needed to avoid false deletion evidence
        # when baseline already contained a now-excluded file.
        omitted.add(path)
        affects_prior = path in ancestor_paths
        if affects_prior and not uncertain:
            # Intentional exclusion is not a deletion. Remove only keys that
            # were in the previous safe baseline, via aggregate tombstone.
            result.redacted_paths.update(p for p in prior_paths if p == path or p.startswith(path + '/'))
            result.gap = True
        result.omit(reason, incomplete=uncertain)

    try:
        root_fd = open_workspace(str(workspace), expected_identity)
        identity = os.fstat(root_fd)
        policy = load_ignore(root_fd)
        result.policy_sha256 = policy.sha256
        if policy_sha256 is not None and policy_sha256 != policy.sha256:
            result.omit('ignore_policy_changed', incomplete=True)
            return result

        def walk(relative, depth):
            nonlocal entries_seen, bytes_seen
            if depth > limits.max_depth:
                omit(relative, 'depth_limit', uncertain=True)
                return
            if relative:
                try:
                    dfd = anchored_open(root_fd, relative, os.O_RDONLY | os.O_DIRECTORY)
                except (OSError, PrivacyError):
                    omit(relative, 'unsafe_or_changed_directory', uncertain=True)
                    return
            else:
                dfd = os.dup(root_fd)
            try:
                before = os.fstat(dfd)
                with os.scandir(dfd) as it:
                    for ent in it:
                        entries_seen += 1
                        if entries_seen > limits.max_entries:
                            result.omit('entry_limit', incomplete=True)
                            return
                        path = relative + '/' + ent.name if relative else ent.name
                        if policy.ignored(path):
                            omit(path, 'policy_excluded')
                            continue
                        try:
                            st = ent.stat(follow_symlinks=False)
                        except OSError:
                            omit(path, 'entry_changed', uncertain=True)
                            continue
                        if stat.S_ISLNK(st.st_mode):
                            omit(path, 'symlink_excluded')
                            continue
                        if st.st_dev != identity.st_dev:
                            omit(path, 'cross_mount_excluded')
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            walk(path, depth+1)
                            if entries_seen > limits.max_entries:
                                return
                            continue
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                            omit(path, 'special_or_hardlink_excluded')
                            continue
                        if st.st_size > limits.max_file_bytes:
                            omit(path, 'file_size_limit')
                            continue
                        if bytes_seen + st.st_size > limits.max_total_bytes:
                            omit(path, 'scan_bytes_limit', uncertain=True)
                            return
                        try:
                            data, st2 = read_regular(root_fd, path, limits.max_file_bytes, expected_stat=st)
                        except (PrivacyError, OSError):
                            omit(path, 'file_unavailable_or_changed', uncertain=True)
                            continue
                        bytes_seen += len(data)
                        # Only stable UTF-8 plaintext enters the observed set;
                        # never store bytes, previews, diffs, or secret digests.
                        if b'\x00' in data:
                            omit(path, 'opaque_content_excluded')
                            continue
                        try:
                            data.decode('utf-8', 'strict')
                        except UnicodeError:
                            omit(path, 'opaque_content_excluded')
                            continue
                        if secret_like(data):
                            omit(path, 'sensitive_content_excluded')
                            continue
                        result.files[path] = {'sha256': _sha(data), 'size': st2.st_size,
                                              'mode': stat.S_IMODE(st2.st_mode), 'mtime_ns': st2.st_mtime_ns,
                                              'dev': st2.st_dev, 'ino': st2.st_ino}
                        blob_ids[path] = {20: _oid(data, 20), 32: _oid(data, 32)}
                after = os.fstat(dfd)
                try:
                    reopened = anchored_open(root_fd, relative or '.', os.O_PATH | os.O_DIRECTORY)
                    try:
                        if not _same_dir(before, after) or not _same_dir(before, os.fstat(reopened)):
                            result.omit('directory_changed_during_scan', incomplete=True)
                    finally:
                        os.close(reopened)
                except (OSError, PrivacyError):
                    result.omit('directory_changed_during_scan', incomplete=True)
            except OSError:
                result.omit('directory_unavailable', incomplete=True)
            finally:
                os.close(dfd)

        walk('', 0)
        result.git = observe_git(root_fd, result.files, blob_ids, policy, omitted, result)
        # Root moved/replaced or ignore modified -> reject all data, rather
        # than use a mixed-identity/policy snapshot on restart.
        verify_fd = open_workspace(str(workspace), {'dev': identity.st_dev, 'ino': identity.st_ino})
        try:
            second_policy = load_ignore(verify_fd)
            if second_policy.sha256 != policy.sha256:
                result.files.clear(); result.git = None; result.redacted_paths.clear()
                result.omit('ignore_policy_changed', incomplete=True)
        finally:
            os.close(verify_fd)
        return result
    except (PrivacyError, OSError):
        result.files.clear(); result.git = None; result.redacted_paths.clear()
        result.omit('workspace_or_policy_unavailable', incomplete=True)
        return result
    finally:
        if root_fd is not None:
            os.close(root_fd)

# Observer lifecycle: a single owner/service-UID foreground process holds the
# lock. A stop request only names its current session, not a PID: no guessing,
# no killall, no risk from PID reuse. These files are never placed in workspace.
_LOCK = 'observer.lock'
_STOP = 'observer.stop'
_POLICY = 'observer.policy'


def _journal_root(journal):
    cfg = journal.config()  # verified private root, not agent-facing route
    root_fd = open_workspace(str(journal.root))
    st = os.fstat(root_fd)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        os.close(root_fd)
        raise PrivacyError('PRIVATE_ROOT_REQUIRED')
    return cfg, root_fd


def _control_file(fd, name, flags, mode=0o600):
    x = os.open(name, flags | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, mode, dir_fd=fd)
    st = os.fstat(x)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) & 0o077:
        os.close(x)
        raise PrivacyError('PRIVATE_CONTROL_FILE_REQUIRED')
    return x


def _read_control(root_fd, name):
    try:
        fd = _control_file(root_fd, name, os.O_RDONLY)
    except FileNotFoundError:
        return None
    try:
        b = os.read(fd, 129)
        if len(b) > 128:
            raise PrivacyError('INVALID_CONTROL_FILE')
        return b.decode('ascii', 'strict').strip()
    finally:
        os.close(fd)


def _atomic_control(root_fd, target, value):
    temp = '.observer-' + uuid.uuid4().hex
    fd = _control_file(root_fd, temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        data = (value + '\n').encode('ascii')
        if os.write(fd, data) != len(data):
            raise OSError('short private control write')
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(temp, target, src_dir_fd=root_fd, dst_dir_fd=root_fd)
        os.fsync(root_fd)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(temp, dir_fd=root_fd)
        except FileNotFoundError:
            pass


def _lock_fd(root_fd, *, create=False, blocking=False):
    flags = os.O_RDWR | (os.O_CREAT if create else 0)
    fd = _control_file(root_fd, _LOCK, flags)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
    except BaseException:
        os.close(fd)
        raise
    return fd


def _observer_active(root_fd):
    try:
        lock = _lock_fd(root_fd)
    except FileNotFoundError:
        return False
    except BlockingIOError:
        return True
    else:
        os.close(lock)
        return False


def _policy_for_workspace(cfg):
    fd = open_workspace(cfg['workspace_root'], cfg['workspace_identity'])
    try:
        return load_ignore(fd).sha256
    finally:
        os.close(fd)


def _typed_error(code: str, message: str):
    from uam.store import StoreError
    return StoreError(code, message)


def approve_ignore(journal_root) -> dict:
    """Owner-local explicit approval of current opt-out rules; stopped only."""
    from .store import Journal
    journal = Journal(journal_root)
    lock = None
    root_fd = None
    try:
        cfg, root_fd = _journal_root(journal)
        try:
            lock = _lock_fd(root_fd, create=True)
        except BlockingIOError:
            raise _typed_error('OBSERVER_ACTIVE', 'Stop this observer session before approving changed ignore rules.') from None
        digest = _policy_for_workspace(cfg)
        _atomic_control(root_fd, _POLICY, digest)
        return {'approved': True, 'policy_pinned': True}
    except PrivacyError:
        raise _typed_error('POLICY_UNAVAILABLE', 'Workspace identity or privacy policy cannot be verified; no change approved.') from None
    finally:
        if lock is not None:
            os.close(lock)
        if root_fd is not None:
            os.close(root_fd)


def observer_status(journal_root) -> dict:
    from .store import Journal
    journal = Journal(journal_root)
    root_fd = None
    try:
        cfg, root_fd = _journal_root(journal)
        active = _observer_active(root_fd)
        state = journal.state()
        pinned = _read_control(root_fd, _POLICY)
        current = None
        try:
            current = _policy_for_workspace(cfg)
        except (PrivacyError, OSError):
            pass
        return {'lock_held': active, 'session_id': state['session_open'],
                'observer_active': active and bool(state['session_open']),
                'status_is_instantaneous': True,
                'policy_pinned': pinned is not None,
                'policy_matches': pinned is not None and pinned == current,
                'last_complete': state['last_complete'],
                'gap_since_complete': state['gap_since_complete']}
    except PrivacyError:
        raise _typed_error('OBSERVER_STATUS_UNAVAILABLE', 'Private observer state cannot be verified.') from None
    finally:
        if root_fd is not None:
            os.close(root_fd)


def request_stop(journal_root) -> dict:
    from .store import Journal
    journal = Journal(journal_root)
    root_fd = None
    try:
        _, root_fd = _journal_root(journal)
        session = journal.state()['session_open']
        if not session or not _observer_active(root_fd):
            return {'requested': False, 'observer_active': False, 'stale_session': bool(session)}
        _atomic_control(root_fd, _STOP, session)
        return {'requested': True, 'session_id': session, 'confirmation': 'requested_not_stopped'}
    except PrivacyError:
        raise _typed_error('STOP_UNAVAILABLE', 'Private observer state cannot be verified; no stop request issued.') from None
    finally:
        if root_fd is not None:
            os.close(root_fd)


def observe(journal_root, *, interval=1.0, stop_event=None, max_scans=None) -> dict:
    """Run polling observer in foreground; no background installation.

    Callers can supply a threading.Event for SIGINT/SIGTERM handling. Unexpected
    store errors propagate; the open session remains durable, so a later start
    records the gap rather than assuming last scan stopped cleanly.
    """
    from .store import Journal
    from uam.store import StoreError
    if not isinstance(interval, (int, float)) or not 0.05 <= interval <= 3600:
        raise _typed_error('INVALID_ARGUMENT', 'Observer interval must be 0.05–3600 seconds.')
    if max_scans is not None and (type(max_scans) is not int or not 1 <= max_scans <= 1_000_000):
        raise _typed_error('INVALID_ARGUMENT', 'Invalid bounded scan count.')
    journal = Journal(journal_root)
    cfg, root_fd = _journal_root(journal)
    lock = None
    session = uuid.uuid4().hex
    scans = 0
    last = None
    completed = False
    restarted = False
    try:
        try:
            lock = _lock_fd(root_fd, create=True)
        except BlockingIOError:
            raise _typed_error('OBSERVER_ALREADY_ACTIVE', 'This journal already has an observer lock.') from None
        pinned = _read_control(root_fd, _POLICY)
        if pinned is not None and not re.fullmatch(r'[0-9a-f]{64}', pinned):
            raise _typed_error('POLICY_UNAVAILABLE', 'Stored privacy policy marker is invalid.')
        if pinned is None:
            # First start binds the policy of the owner-registered workspace.
            # Future rule changes require deliberate owner approval after stop.
            try:
                pinned = _policy_for_workspace(cfg)
                _atomic_control(root_fd, _POLICY, pinned)
            except (PrivacyError, OSError):
                # Record fail-closed observation gap rather than silently
                # scanning with no known approved exclusions.
                pinned = '0' * 64
        started = journal.start_session(session)
        restarted = bool(started.get('gap'))
        def stopping():
            return ((stop_event is not None and stop_event.is_set()) or _read_control(root_fd, _STOP) == session)
        while not stopping() and (max_scans is None or scans < max_scans):
            state = journal.state()
            scan = scan_workspace(cfg['workspace_root'], cfg['workspace_identity'],
                                  prior_paths=state['files'], policy_sha256=pinned)
            scans += 1
            # Previous actual Git metadata now unreadable != evidence of
            # repository removal. Mark uncertain scan rather than false state.
            if state['git'] is not None and scan.git is None and 'git_metadata_unavailable' in scan.omissions:
                scan.omit('previous_git_state_unavailable', incomplete=True)
            try:
                last = journal.reconcile(scan.files, scan.git, source='filesystem',
                                         reason='poll_reconcile', complete=scan.complete,
                                         gap=scan.gap, omissions=scan.omissions,
                                         redacted_paths=sorted(scan.redacted_paths),
                                         session_id=session, expected_epoch=state['state_epoch'])
            except StoreError as exc:
                if exc.code != 'STALE_EPOCH':
                    raise
                # Re-read actual workspace rather than replaying stale scan.
                last = {'complete': False, 'changed': 0, 'race_retry_required': True}
            if max_scans is not None and scans >= max_scans:
                break
            if stop_event is not None:
                stop_event.wait(interval)
            else:
                time.sleep(interval)
        journal.stop_session(session)
        completed = True
        if _read_control(root_fd, _STOP) == session:
            try:
                os.unlink(_STOP, dir_fd=root_fd)
                os.fsync(root_fd)
            except FileNotFoundError:
                pass
        return {'session_id': session, 'scans': scans, 'stopped': True,
                'restart_gap': restarted, 'last': last,
                'observation_mode': 'bounded_periodic_reconcile',
                'interval_seconds': interval,
                'transient_between_polls_unobservable': True}
    except KeyboardInterrupt:
        if lock is not None and journal.state()['session_open'] == session:
            journal.stop_session(session)
        return {'session_id': session, 'scans': scans, 'stopped': True, 'interrupted': True,
                'last': last, 'restart_gap': restarted}
    except PrivacyError:
        raise _typed_error('OBSERVER_CONTROL_UNAVAILABLE', 'Private observer control state cannot be verified; no capture claimed.') from None
    finally:
        if lock is not None:
            os.close(lock)
        os.close(root_fd)
