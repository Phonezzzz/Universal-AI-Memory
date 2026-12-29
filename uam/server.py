"""Local Unix-socket transport and credential registry for Universal AI Memory.

The service OS identity owns the data and authentication registry. Agents use
separately provisioned bearer credentials through a protected Unix socket.
The transport is not an isolation boundary against another process with the
service's UID or administrator privileges.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import stat
import struct
import tempfile
import threading
from typing import Any

MAX_REQUEST = 12 * 1024 * 1024
MAX_RESPONSE = 33 * 1024 * 1024
MAX_AUTH_FILE = 1024 * 1024
MAX_CONCURRENT = 8
READ_TIMEOUT = 8.0
CALL_TIMEOUT = 40.0
TOKEN_RE = re.compile(r"uam1_[A-Za-z0-9_-]{43}\Z")
TOKEN_IN_TEXT = re.compile(rb"uam1_[A-Za-z0-9_-]{43}")
PRINCIPAL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
METHOD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_/-]{0,127}\Z")


class TransportError(Exception):
    """Public transport/admin error; the message never includes credentials."""

    def __init__(self, code: str, message: str, details: dict | None = None):
        super().__init__(message)
        self.code, self.message = code, message
        self.details = details or {}


def error(code: str, message: str, details: dict | None = None) -> dict:
    return {"ok": False, "error": {"code": code, "message": message,
                                    "details": details or {}}}


def _pairs(pairs: list[tuple[str, Any]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _reject_constant(_value: str):
    raise ValueError("invalid JSON constant")


def json_decode(data: bytes | str) -> Any:
    """Strict JSON, no duplicate keys or non-finite numeric literals."""
    try:
        if isinstance(data, bytes):
            data = data.decode("utf-8", errors="strict")
        def finite_float(value: str):
            number = float(value)
            if number == float("inf") or number == float("-inf"):
                raise ValueError("non-finite")
            return number
        return json.loads(data, object_pairs_hook=_pairs,
                          parse_constant=_reject_constant, parse_float=finite_float)
    except (ValueError, RecursionError, UnicodeError) as exc:
        raise TransportError("INVALID_JSON", "Expected strict UTF-8 JSON.") from exc


def json_encode(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def _private_root(root: Path, *, must_exist: bool = True) -> Path:
    p = Path(root).absolute()
    if not must_exist and not os.path.lexists(p):
        p.mkdir(mode=0o700, parents=False)
    try:
        info = p.lstat()
    except FileNotFoundError as exc:
        raise TransportError("NO_ROOT", "State root does not exist.") from exc
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise TransportError("INSECURE_ROOT", "State root must be a non-symlink private directory owned by the service UID (0700).")
    # Private root means another UID cannot inspect its state files even if a
    # library creates files with more permissive default modes. The CLI uses
    # umask 077 as a second layer.
    return p


def _read_private(path: Path, maximum: int, code: str) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1):
                raise TransportError(code, "File must be a private regular file owned by the current UID.")
            data = file.read(maximum + 1)
            if len(data) > maximum:
                raise TransportError(code, "Private file exceeds maximum size.")
            return data
    except TransportError:
        raise
    except OSError as exc:
        raise TransportError(code, "Cannot securely read the private file.") from exc


def read_token(path: str | Path) -> str:
    data = _read_private(Path(path), 128, "TOKEN_FILE")
    try:
        value = data.decode("ascii").rstrip("\n")
    except UnicodeError as exc:
        raise TransportError("TOKEN_FILE", "Invalid credential file.") from exc
    if not TOKEN_RE.fullmatch(value):
        raise TransportError("TOKEN_FILE", "Invalid credential file.")
    return value


def _principal(value: Any) -> str:
    if not isinstance(value, str) or not PRINCIPAL_RE.fullmatch(value):
        raise TransportError("INVALID_PRINCIPAL", "Principal must start with an ASCII letter or digit and use at most 128 letters, digits, dot, underscore, colon or hyphen.")
    return value


def _token_digest(token: str) -> str:
    # Secret is 256 bits of CSPRNG entropy; a fast digest is sufficient for
    # lookup/comparison. This is not a user-selected password verifier.
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _fsync_dir(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _new_token_file(path: Path, token: str):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except FileExistsError as exc:
        raise TransportError("TOKEN_EXISTS", "Credential destination already exists; it was not overwritten.") from exc
    except OSError as exc:
        raise TransportError("TOKEN_FILE", "Cannot create private credential file.") from exc
    try:
        with os.fdopen(fd, "wb") as f:
            f.write((token + "\n").encode("ascii"))
            f.flush()
            os.fsync(f.fileno())
        _fsync_dir(path.parent)
    except OSError as exc:
        path.unlink(missing_ok=True)
        raise TransportError("TOKEN_FILE", "Failed to durably create credential file.") from exc


class Registry:
    """Separate local administrative credential registry, no RPC for editing it.

    Re-read on each request. Exclusive changes wait for in-flight calls to
    finish; once revoke/rotate returns, old credentials cannot admit a new call.
    The DB, auth JSON and auth lock must be service-private. Backups exclude auth.
    """

    def __init__(self, root: str | Path):
        self.root = _private_root(Path(root))
        self.path = self.root / "auth.json"
        self.lockpath = self.root / "auth.lock"

    @contextmanager
    def locked(self, exclusive: bool):
        flags = os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR
        try:
            fd = os.open(self.lockpath, flags, 0o600)
        except OSError as exc:
            raise TransportError("AUTH_CONFIG", "Cannot open authentication lock.") from exc
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) & 0o077 or st.st_nlink != 1):
                raise TransportError("AUTH_CONFIG", "Insecure authentication lock.")
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            os.close(fd)

    def _load(self, *, allow_missing: bool = False) -> dict[str, str]:
        if not os.path.lexists(self.path):
            if allow_missing:
                return {}
            raise TransportError("AUTH_CONFIG", "Authentication registry missing; owner provisioning is required.")
        try:
            data = json_decode(_read_private(self.path, MAX_AUTH_FILE, "AUTH_CONFIG"))
        except TransportError as exc:
            raise TransportError("AUTH_CONFIG", "Authentication registry is invalid.") from exc
        if (not isinstance(data, dict) or set(data) != {"version", "principals"}
                or type(data["version"]) is not int or data["version"] != 1
                or not isinstance(data["principals"], dict)):
            raise TransportError("AUTH_CONFIG", "Authentication registry format is invalid.")
        for p, digest in data["principals"].items():
            if (not PRINCIPAL_RE.fullmatch(p) or not isinstance(digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise TransportError("AUTH_CONFIG", "Authentication registry entry is invalid.")
        return data["principals"]

    def _save(self, values: dict[str, str]) -> None:
        path = None
        try:
            data = json_encode({"version": 1, "principals": values}) + b"\n"
            if len(data) > MAX_AUTH_FILE:
                raise TransportError("AUTH_CONFIG", "Authentication registry exceeds maximum size.")
            with tempfile.NamedTemporaryFile(mode="wb", dir=self.root, prefix=".auth-", delete=False) as f:
                path = Path(f.name)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(path, self.path)
            _fsync_dir(self.root)
        except OSError as exc:
            raise TransportError("AUTH_CONFIG", "Failed to persist authentication registry; credential state may require owner reconciliation.") from exc
        finally:
            if path is not None:
                path.unlink(missing_ok=True)

    def check(self) -> None:
        with self.locked(False):
            values = self._load()
            if "owner" not in values:
                raise TransportError("AUTH_CONFIG", "Owner credential is not provisioned.")

    def issue(self, principal: str, token_path: str | Path, *, rotate: bool = False) -> dict:
        p = _principal(principal)
        token_path = Path(token_path).absolute()
        # Avoid collisions with database/auth/backup files and keep credential
        # material separate from state. Resolve parent before path containment.
        parent = token_path.parent
        try:
            info = parent.lstat()
            resolved_parent = parent.resolve(strict=True)
        except OSError as exc:
            raise TransportError("TOKEN_FILE", "Create a private credential directory first.") from exc
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077
                or (resolved_parent / token_path.name).is_relative_to(self.root.resolve())):
            raise TransportError("TOKEN_FILE", "Credential must be created outside the state root in a private owner directory (0700).")
        with self.locked(True):
            had_registry = os.path.lexists(self.path)
            if not had_registry and p != "owner":
                raise TransportError("AUTH_CONFIG", "Provision owner first.")
            values = self._load(allow_missing=not had_registry)
            if p in values and not rotate:
                raise TransportError("TOKEN_EXISTS", "Principal already has a credential; explicit rotation is required.")
            token = "uam1_" + secrets.token_urlsafe(32)
            _new_token_file(token_path, token)
            values[p] = _token_digest(token)
            # Persist credential after writing token file. On uncertain save,
            # leave token file intact for reconciliation rather than silently
            # orphaning a possibly valid credential.
            self._save(values)
        return {"principal": p, "credential_created": True, "rotated": bool(had_registry and rotate)}

    def revoke(self, principal: str) -> dict:
        p = _principal(principal)
        with self.locked(True):
            values = self._load()
            if p not in values:
                return {"principal": p, "revoked": False}
            del values[p]
            self._save(values)
        return {"principal": p, "revoked": True}

    @contextmanager
    def authenticate(self, principal: Any, token: Any):
        # Do not expose whether a syntactically valid principal exists.
        if (not isinstance(principal, str) or not PRINCIPAL_RE.fullmatch(principal)
                or not isinstance(token, str) or not TOKEN_RE.fullmatch(token)):
            raise TransportError("UNAUTHENTICATED", "Invalid principal or credential.")
        with self.locked(False):
            values = self._load()
            expected = values.get(principal, "0" * 64)
            valid = hmac.compare_digest(_token_digest(token), expected)
            if not valid or principal not in values:
                raise TransportError("UNAUTHENTICATED", "Invalid principal or credential.")
            yield principal


def initialize(root: str | Path, token_path: str | Path) -> dict:
    from .store import Store
    root = _private_root(Path(root), must_exist=False)
    if any(root.iterdir()):
        raise TransportError("ROOT_NOT_EMPTY", "Initialization requires an empty private state root.")
    if os.path.lexists(Path(token_path)):
        raise TransportError("TOKEN_EXISTS", "Credential destination already exists; it was not overwritten.")
    Store(root, create=True)
    out = Registry(root).issue("owner", token_path)
    return {**out, "initialized": True}


def _handle_request(obj: Any, root: Path, registry: Registry) -> dict:
    from .store import Store, StoreError
    if not isinstance(obj, dict) or set(obj) != {"principal", "token", "method", "args"}:
        raise TransportError("INVALID_REQUEST", "Request must contain exactly principal, token, method and args.")
    with registry.authenticate(obj["principal"], obj["token"]) as principal:
        method, args = obj["method"], obj["args"]
        if not isinstance(method, str) or not METHOD_RE.fullmatch(method) or not isinstance(args, dict):
            raise TransportError("INVALID_REQUEST", "method must be a route string and args must be an object.")
        if TOKEN_IN_TEXT.search(json_encode(args)):
            raise TransportError("SECRET_REJECTED", "Credential-like content is not accepted in route arguments.")
        try:
            store = Store(root, create=False)
            return {"ok": True, "result": store.call(principal, method, args)}
        except StoreError as exc:
            return error(exc.code, exc.message, exc.details)


def _write_response(file, response: dict) -> None:
    try:
        payload = json_encode(response) + b"\n"
    except (ValueError, TypeError, RecursionError, UnicodeError):
        payload = json_encode(error("INTERNAL", "Response could not be encoded; a mutation may already have committed. Re-read state before retrying.")) + b"\n"
    if len(payload) > MAX_RESPONSE:
        payload = json_encode(error("RESPONSE_TOO_LARGE", "Response exceeds transport limit. Use a smaller context, pagination, or smaller artifact. A mutation may already have committed; re-read state before retrying.", {"maximum_bytes": MAX_RESPONSE})) + b"\n"
    file.write(payload)
    file.flush()


class _Handler(socketserver.StreamRequestHandler):
    timeout = READ_TIMEOUT

    def handle(self):
        # One request per connection. Never log the body or underlying
        # exception; a token is in the request and a secret may be in input.
        try:
            data = self.rfile.readline(MAX_REQUEST + 1)
            if len(data) > MAX_REQUEST:
                raise TransportError("REQUEST_TOO_LARGE", "Request exceeds maximum size.", {"maximum_bytes": MAX_REQUEST})
            if not data or not data.endswith(b"\n"):
                raise TransportError("INVALID_REQUEST", "Request must be newline-delimited UTF-8 JSON.")
            obj = json_decode(data)
            self.request.settimeout(CALL_TIMEOUT)
            response = _handle_request(obj, self.server.root, self.server.registry)
        except TransportError as exc:
            response = error(exc.code, exc.message, exc.details)
        except TimeoutError:
            response = error("TIMEOUT", "Request timed out. If a call was dispatched, its outcome may be unknown; reconcile rather than replaying.")
        except Exception:
            response = error("INTERNAL", "Service could not complete the request. Re-read state before retrying a mutation.")
        try:
            _write_response(self.wfile, response)
        except (OSError, ValueError):
            pass


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = False
    request_queue_size = 16
    block_on_close = True

    def __init__(self, path: str, root: Path, registry: Registry):
        self.root = root
        self.registry = registry
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        # Explicit bind/activate in serve, so startup failure can identify
        # exactly which socket inode we own.
        super().__init__(path, _Handler, bind_and_activate=False)

    def process_request(self, request_, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request_.settimeout(0.1)
                request_.sendall(json_encode(error("BUSY", "Service has reached its concurrent request limit; no call admitted.")) + b"\n")
            except OSError:
                pass
            self.shutdown_request(request_)
            return
        try:
            super().process_request(request_, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request_, client_address):
        try:
            super().process_request_thread(request_, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request_, client_address):
        # Default socketserver logs traceback; do not allow that.
        return


def _socket_path(path: str | Path, mode: int) -> Path:
    path = Path(path).absolute()
    if mode not in (0o600, 0o660):
        raise TransportError("SOCKET_MODE", "Socket mode must be 0600 or 0660.")
    if os.path.lexists(path):
        raise TransportError("SOCKET_EXISTS", "Socket path already exists; confirm the old service stopped before removing a stale socket.")
    try:
        parent = path.parent.lstat()
    except FileNotFoundError as exc:
        raise TransportError("SOCKET_PARENT", "Create a private socket directory first.") from exc
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid():
        raise TransportError("SOCKET_PARENT", "Socket directory must be a real directory owned by the service UID.")
    # Never allow other UIDs to replace or remove the bound socket entry.
    # For default mode, no group access to the parent; group mode may permit
    # read/traverse (e.g. setgid 2750), but not group write or world access.
    forbidden = 0o077 if mode == 0o600 else 0o027
    if stat.S_IMODE(parent.st_mode) & forbidden:
        raise TransportError("SOCKET_PARENT", "Socket parent must be private (0700) or preconfigured for trusted group read/traverse only (2750).")
    return path


def serve(root: str | Path, socket_path: str | Path, mode: int = 0o600):
    from .store import Store
    root = _private_root(Path(root))
    Store(root, create=False)
    registry = Registry(root)
    registry.check()
    path = _socket_path(socket_path, mode)
    try:
        server = _Server(str(path), root, registry)
    except OSError as exc:
        raise TransportError("SOCKET_UNAVAILABLE", "The execution environment does not permit a local Unix socket.") from exc
    identity = None
    try:
        server.server_bind()
        st = path.lstat()
        identity = (st.st_dev, st.st_ino)
        path.chmod(mode)
        server.server_activate()
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        raise TransportError("SOCKET_ERROR", "Could not bind or operate the local Unix socket.") from exc
    finally:
        server.server_close()
        # Never unlink a caller's unrelated replacement.
        if identity:
            try:
                now = path.lstat()
                if identity == (now.st_dev, now.st_ino) and stat.S_ISSOCK(now.st_mode):
                    path.unlink()
            except FileNotFoundError:
                pass


def request(socket_path: str | Path, principal: str, token: str,
            method: str, args: dict, *, timeout: float = CALL_TIMEOUT) -> dict:
    """Client helper. The token must originate from a private file, not a model.

    Successful and typed server refusals return their full response envelope.
    Disconnect/timeout raises TransportError with unknown-dispatch warning;
    never automatically retries.
    """
    try:
        payload = json_encode({"principal": principal, "token": token,
                               "method": method, "args": args}) + b"\n"
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise TransportError("INVALID_REQUEST", "Request could not be encoded.") from exc
    if len(payload) > MAX_REQUEST:
        raise TransportError("REQUEST_TOO_LARGE", "Request exceeds maximum size.", {"maximum_bytes": MAX_REQUEST})
    sent = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            path = Path(socket_path).absolute()
            st = path.lstat()
            parent = path.parent.lstat()
            if (not stat.S_ISSOCK(st.st_mode) or not stat.S_ISDIR(parent.st_mode)
                    or st.st_uid != parent.st_uid or stat.S_IMODE(parent.st_mode) & 0o027
                    or stat.S_IMODE(st.st_mode) & 0o007):
                raise TransportError("UNTRUSTED_SOCKET", "Socket and its directory are not securely configured; no credential sent.")
            s.connect(str(path))
            # On Linux tie the peer process to the UID that owns the socket.
            # This does not isolate malicious code under that same UID.
            if hasattr(socket, "SO_PEERCRED"):
                _pid, peer_uid, _gid = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
                if peer_uid != st.st_uid:
                    raise TransportError("UNTRUSTED_SOCKET", "Unix socket peer UID mismatch; no credential sent.")
            # sendall may write a partial request before failing; mark the
            # outcome unknown as soon as sending begins.
            sent = True
            s.sendall(payload)
            with s.makefile("rb") as f:
                data = f.readline(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE or not data.endswith(b"\n"):
            raise TransportError("OUTCOME_UNKNOWN", "Missing or oversized response; reconcile state before retrying a mutation.")
        try:
            response = json_decode(data)
        except TransportError as exc:
            raise TransportError("OUTCOME_UNKNOWN", "Invalid response; reconcile state before retrying a mutation.") from exc
        if (not isinstance(response, dict) or type(response.get("ok")) is not bool
                or (response["ok"] and set(response) != {"ok", "result"})
                or (not response["ok"] and (set(response) != {"ok", "error"}
                    or not isinstance(response["error"], dict)
                    or not isinstance(response["error"].get("code"), str)
                    or not isinstance(response["error"].get("message"), str)))):
            raise TransportError("OUTCOME_UNKNOWN", "Malformed response; reconcile state before retrying a mutation.")
        return response
    except OSError as exc:
        if sent:
            raise TransportError("OUTCOME_UNKNOWN", "Connection interrupted after dispatch may have begun; reconcile state before retrying.") from exc
        raise TransportError("UNAVAILABLE", "Could not connect to the local Universal AI Memory socket; no request sent.") from exc
