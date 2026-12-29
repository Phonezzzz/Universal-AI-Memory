"""Fail-closed metadata-only project file policy. Linux openat2 confinement.

No dependency on a model, Git subprocess, provider, or user's home. Patterns
are conservative, not a proof that all secrets in arbitrary files are detected.
"""
from __future__ import annotations

from dataclasses import dataclass
import ctypes
import errno
import fnmatch
import hashlib
import os
import platform
import re
import stat
from pathlib import PurePosixPath

# Linux openat2 (x86-64, arm64, riscv64). Refuse unsupported platforms/kernels,
# instead of silently downgrading bind-mount/no-symlink confinement.
_OPENAT2 = 437
_RESOLVE_NO_XDEV = 0x01
_RESOLVE_NO_MAGICLINKS = 0x02
_RESOLVE_NO_SYMLINKS = 0x04
_RESOLVE_BENEATH = 0x08
_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.syscall.restype = ctypes.c_long

class PrivacyError(Exception):
    """Fixed safe error code; never embed an untrusted path or file contents."""

class _How(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


def anchored_open(anchor: int, relative: str, flags: int, *, cross_mount=False) -> int:
    if platform.system() != 'Linux' or platform.machine() not in {'x86_64', 'aarch64', 'riscv64'}:
        raise PrivacyError('OPENAT2_UNAVAILABLE')
    if relative != '.' and (not relative or relative.startswith('/') or any(p in {'', '.', '..'} for p in relative.split('/'))):
        raise PrivacyError('INVALID_ANCHORED_PATH')
    resolve = _RESOLVE_NO_MAGICLINKS | _RESOLVE_NO_SYMLINKS | _RESOLVE_BENEATH
    if not cross_mount:
        resolve |= _RESOLVE_NO_XDEV
    h = _How(flags | os.O_CLOEXEC | os.O_NOFOLLOW, 0, resolve)
    result = _LIBC.syscall(_OPENAT2, anchor, os.fsencode(relative), ctypes.byref(h), ctypes.sizeof(h))
    if result < 0:
        error = ctypes.get_errno()
        if error in {errno.ENOSYS, errno.EINVAL, errno.EPERM}:
            raise PrivacyError('OPENAT2_UNAVAILABLE')
        raise OSError(error, os.strerror(error))
    return int(result)


def open_workspace(root: str, expected: dict | None = None) -> int:
    if not isinstance(root, str) or not root.startswith('/') or root == '/' or os.path.normpath(root) != root:
        raise PrivacyError('INVALID_WORKSPACE_ROOT')
    slash = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fd = anchored_open(slash, root.lstrip('/'), os.O_RDONLY | os.O_DIRECTORY, cross_mount=True)
    finally:
        os.close(slash)
    st = os.fstat(fd)
    if expected is not None and (st.st_dev != expected.get('dev') or st.st_ino != expected.get('ino')):
        os.close(fd)
        raise PrivacyError('WORKSPACE_IDENTITY_CHANGED')
    return fd


# Built-in exclusions cannot be removed by project configuration. All hidden
# file/dir names are excluded except metadata-safe .gitignore; .uamignore is
# read as an opt-out policy and never emitted as a path or digest.
_PRIVATE_PARTS = {
    'node_modules', 'build', 'dist', 'target', 'out', 'bin', 'obj', 'cache', 'caches',
    '__pycache__', 'venv', 'virtualenv', 'coverage', '.git', '.hg', '.svn', '.uamignore',
    'credentials', 'credential', 'secrets', 'secret', 'private', 'auth', 'authorization',
    'cookies', 'cookie', 'passwords', 'password', 'keys', 'ssh', 'sessions', 'session',
    'wallet', 'password-manager', 'passwordmanager', 'keyring', 'log', 'logs',
}
_PRIVATE_EXT = {
    '.pem', '.key', '.p12', '.pfx', '.jks', '.kdbx', '.keystore', '.crt', '.cer', '.der',
    '.sqlite', '.sqlite3', '.db', '.db-journal', '.sqlite-wal', '.log', '.dump', '.bak',
    '.zip', '.tgz', '.gz', '.bz2', '.xz', '.7z', '.rar', '.tar', '.pkl', '.pickle',
    '.exe', '.dll', '.so', '.bin', '.a', '.o', '.iso', '.img', '.pdf', '.apk', '.jar',
    '.png', '.jpeg', '.jpg', '.gif', '.webp', '.mp3', '.mp4', '.wav', '.webm', '.mov',
}
_PRIVATE_BASENAME = re.compile(r'(?i)^(?:id_(?:rsa|dsa|ecdsa|ed25519)|authorized_keys|known_hosts|credentials?|secrets?|passwords?|passwd|tokens?|api[-_]?keys?|access[-_]?tokens?|auth(?:entication|orization)?|cookies?|private[-_]?keys?)(?:[._-].*)?$')
_SECRET = re.compile(rb'''(?ix)
 (?:-----BEGIN\s+(?:[A-Z]+\s+)*PRIVATE\s+KEY-----|
 \b(?:sk|ghp|gho|ghu|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{12,}|
 \buam1_[A-Za-z0-9_-]{20,}|\bAIza[A-Za-z0-9_-]{25,}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|
 \beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|\bBearer\s+[A-Za-z0-9._~+/-]{8,}|
 \b[\w.-]{0,64}(?:password|passwd|secret|api[_-]?key|token|credential|cookie|client[_-]?secret|private[_-]?key)[\w.-]{0,64}\s*["']?\s*[:=]\s*["']?[^\s'",;}{]{4,}
 )''')


def secret_like(data: bytes | str) -> bool:
    if isinstance(data, str):
        try:
            data = data.encode('utf-8')
        except UnicodeError:
            return True
    return bool(_SECRET.search(data))


def safe_relative(path: str) -> bool:
    try:
        parts = path.split('/')
        return (bool(path) and not path.startswith('/') and len(path.encode('utf-8')) <= 1024
                and all(part not in {'', '.', '..'} and len(part.encode('utf-8')) <= 255 for part in parts)
                and not any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
                and '\\' not in path and not secret_like(path))
    except UnicodeError:
        return False


def builtin_ignored(path: str) -> bool:
    if not safe_relative(path):
        return True
    for part in path.split('/'):
        lower = part.casefold()
        if lower.startswith('.') and lower != '.gitignore':
            return True
        if lower in _PRIVATE_PARTS or _PRIVATE_BASENAME.match(part):
            return True
        if any(lower.endswith(ext) for ext in _PRIVATE_EXT):
            return True
    return False


@dataclass(frozen=True)
class IgnorePolicy:
    patterns: tuple[str, ...]
    sha256: str

    def ignored(self, relative: str) -> bool:
        if builtin_ignored(relative):
            return True
        parts = relative.split('/')
        # Patterns with slash match full relative prefixes, and simple names
        # match components. These are opt-outs only; no negation.
        for p in self.patterns:
            if '/' in p:
                if any(fnmatch.fnmatchcase('/'.join(parts[:i]), p) for i in range(1, len(parts)+1)):
                    return True
            elif any(fnmatch.fnmatchcase(part, p) for part in parts):
                return True
        return False


def parse_ignore(data: bytes) -> IgnorePolicy:
    if len(data) > 65536:
        raise PrivacyError('IGNORE_TOO_LARGE')
    try:
        lines = data.decode('utf-8', errors='strict').splitlines()
    except UnicodeError:
        raise PrivacyError('INVALID_IGNORE_FORMAT') from None
    if secret_like(data):
        raise PrivacyError('SENSITIVE_IGNORE_POLICY')
    rules = []
    for line in lines:
        p = line.strip()
        if not p or p.startswith('#'):
            continue
        p = p.rstrip('/')
        if (not p or len(p) > 256 or p.startswith(('!', '/', '~')) or '\\' in p
                or any(c in {'.', '..', ''} for c in p.split('/'))
                or any(ord(c) < 32 or ord(c) == 127 for c in p)):
            raise PrivacyError('INVALID_IGNORE_PATTERN')
        rules.append(p)
        if len(rules) > 256:
            raise PrivacyError('TOO_MANY_IGNORE_PATTERNS')
    return IgnorePolicy(tuple(rules), hashlib.sha256(('\n'.join(rules) + '\n').encode('utf-8')).hexdigest())


def _unchanged(before, after) -> bool:
    return ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink, before.st_mode)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink, after.st_mode))


def read_regular(anchor: int, relative: str, cap: int, *, expected_stat=None) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | os.O_NONBLOCK
    fd = anchored_open(anchor, relative, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise PrivacyError('UNSAFE_FILE_TYPE_OR_HARDLINK')
        if expected_stat and not _unchanged(expected_stat, before):
            raise PrivacyError('FILE_CHANGED_DURING_SCAN')
        if before.st_size > cap:
            raise PrivacyError('FILE_SIZE_LIMIT')
        chunks = []
        remaining = cap + 1
        while remaining:
            b = os.read(fd, min(remaining, 65536))
            if not b:
                break
            remaining -= len(b)
            chunks.append(b)
        data = b''.join(chunks)
        after = os.fstat(fd)
        if len(data) > cap or len(data) != before.st_size or not _unchanged(before, after):
            raise PrivacyError('FILE_CHANGED_DURING_SCAN')
        # Re-open anchored name after read; a rename/substitution cannot cause
        # the result to be attributed to an entirely different file.
        again = anchored_open(anchor, relative, os.O_PATH)
        try:
            if not _unchanged(before, os.fstat(again)):
                raise PrivacyError('FILE_CHANGED_DURING_SCAN')
        finally:
            os.close(again)
        return data, after
    finally:
        os.close(fd)


def load_ignore(anchor: int) -> IgnorePolicy:
    try:
        data, _ = read_regular(anchor, '.uamignore', 65536)
    except FileNotFoundError:
        data = b''
    return parse_ignore(data)
