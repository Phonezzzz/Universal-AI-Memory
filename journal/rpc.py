"""Private local Journal RPC. No workspace or command execution route is exposed.

Uses the UAM bearer registry/framing/socket identity helpers, but the registry
and database reside in a separate per-journal root. The OS service identity is
the boundary; a process with its UID is not isolated by bearer authentication.
"""
from __future__ import annotations

import os
import socketserver
import stat
import threading
from pathlib import Path
from typing import Any

from uam.server import (
    CALL_TIMEOUT, MAX_CONCURRENT, MAX_REQUEST, METHOD_RE, READ_TIMEOUT,
    TOKEN_IN_TEXT, Registry, TransportError, _Server, _private_root,
    _socket_path, _write_response, error, json_decode, json_encode,
    read_token, request,
)

# Administration and execution are deliberately local-only. A read principal is
# still subject to Journal's project-bound grants on every call.
RPC_ROUTES = frozenset({"status", "tail", "search", "task", "agent", "errors",
                        "timeline", "diff", "summary", "compact", "recover",
                        "verify", "export", "append"})


def _route(method: str) -> str:
    return method.removeprefix("journal/")


def _credential_outside_workspace(journal, token_path: str | Path) -> None:
    path = Path(token_path).absolute()
    try:
        resolved = path.parent.resolve(strict=True) / path.name
        workspace = Path(journal.config()["workspace_root"]).resolve(strict=True)
    except (OSError, KeyError) as exc:
        raise TransportError("TOKEN_FILE", "Credential location cannot be verified.") from exc
    if resolved.is_relative_to(workspace):
        raise TransportError("TOKEN_FILE", "Credential must be outside the observed workspace.")


def initialize(root: str | Path, config: dict, token_file: str | Path) -> dict:
    from .store import Journal
    root = _private_root(Path(root), must_exist=False)
    if any(root.iterdir()):
        raise TransportError("ROOT_NOT_EMPTY", "Journal initialization requires a new empty private root.")
    if os.path.lexists(Path(token_file)):
        raise TransportError("TOKEN_EXISTS", "Credential destination already exists; it was not overwritten.")
    # Reject credential placement before creating the database.
    try:
        credential = Path(token_file).absolute()
        dest = credential.parent.resolve(strict=True) / credential.name
        workspace = Path(config["workspace_root"]).resolve(strict=True)
        if dest.is_relative_to(workspace) or dest.is_relative_to(root.resolve(strict=True)):
            raise TransportError("TOKEN_FILE", "Credential must be outside observed workspace and journal root.")
    except (OSError, KeyError, TypeError) as exc:
        raise TransportError("TOKEN_FILE", "Credential/workspace location cannot be verified.") from exc
    journal = Journal(root, create=True, config=config)
    _credential_outside_workspace(journal, token_file)
    out = Registry(root).issue("owner", token_file)
    return {**out, "initialized": True, "journal": journal.call("owner", "status", {})}


def issue(root: str | Path, principal: str, token_file: str | Path, *, rotate=False):
    from .store import Journal
    root = _private_root(Path(root))
    journal = Journal(root)
    _credential_outside_workspace(journal, token_file)
    if principal in {"observer", "execution"}:
        raise TransportError("RESERVED_PRINCIPAL", "The observed-source identities cannot be issued client credentials.")
    return Registry(root).issue(principal, token_file, rotate=rotate)


def revoke(root: str | Path, principal: str):
    from .store import Journal
    root = _private_root(Path(root))
    Journal(root)
    return Registry(root).revoke(principal)


def _handle_request(obj: Any, root: Path, registry: Registry) -> dict:
    from .store import Journal, StoreError
    if not isinstance(obj, dict) or set(obj) != {"principal", "token", "method", "args"}:
        raise TransportError("INVALID_REQUEST", "Request must contain exactly principal, token, method and args.")
    with registry.authenticate(obj["principal"], obj["token"]) as principal:
        method, args = obj["method"], obj["args"]
        if not isinstance(method, str) or not METHOD_RE.fullmatch(method) or not isinstance(args, dict):
            raise TransportError("INVALID_REQUEST", "method must be a route string and args must be an object.")
        route = _route(method)
        if route not in RPC_ROUTES:
            raise TransportError("LOCAL_ADMIN_ONLY", "Route is not available on the scoped journal socket.")
        if TOKEN_IN_TEXT.search(json_encode(args)):
            raise TransportError("SECRET_REJECTED", "Credential-like content is not accepted in route arguments.")
        # Never route a model-supplied event as a privileged owner observation.
        if route == "append" and principal in {"owner", "observer", "execution"}:
            raise TransportError("SCOPED_PRINCIPAL_REQUIRED", "Client events require a separately scoped non-administrative identity.")
        try:
            result = Journal(root).call(principal, route, args)
            return {"ok": True, "result": result}
        except StoreError as exc:
            return error(exc.code, exc.message, exc.details)


class _Handler(socketserver.StreamRequestHandler):
    timeout = READ_TIMEOUT

    def handle(self):
        try:
            data = self.rfile.readline(MAX_REQUEST + 1)
            if len(data) > MAX_REQUEST:
                raise TransportError("REQUEST_TOO_LARGE", "Request exceeds maximum size.")
            if not data or not data.endswith(b"\n"):
                raise TransportError("INVALID_REQUEST", "Request must be newline-delimited UTF-8 JSON.")
            obj = json_decode(data)
            self.request.settimeout(CALL_TIMEOUT)
            response = _handle_request(obj, self.server.root, self.server.registry)
        except TransportError as exc:
            response = error(exc.code, exc.message, exc.details)
        except TimeoutError:
            response = error("TIMEOUT", "Request timed out. If a call was dispatched, reconcile state rather than retrying blindly.")
        except Exception:
            response = error("INTERNAL", "Journal service could not complete its request. Re-read state before retrying.")
        try:
            _write_response(self.wfile, response)
        except (OSError, ValueError):
            pass


class _JournalServer(_Server):
    def __init__(self, path: str, root: Path, registry: Registry):
        self.root, self.registry = root, registry
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        socketserver.UnixStreamServer.__init__(self, path, _Handler, bind_and_activate=False)


def serve(root: str | Path, socket_path: str | Path, mode: int = 0o600):
    from .store import Journal
    root = _private_root(Path(root))
    journal = Journal(root)
    registry = Registry(root)
    registry.check()
    path = _socket_path(socket_path, mode)
    # Never place the socket in the observed workspace (its contents must not be
    # treated as a project artifact; filesystem ACLs are separate).
    if path.resolve(strict=False).is_relative_to(Path(journal.config()["workspace_root"]).resolve(strict=True)):
        raise TransportError("SOCKET_WORKSPACE", "Journal socket must be outside observed workspace.")
    try:
        server = _JournalServer(str(path), root, registry)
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
        if identity:
            try:
                now = path.lstat()
                if identity == (now.st_dev, now.st_ino) and stat.S_ISSOCK(now.st_mode):
                    path.unlink()
            except FileNotFoundError:
                pass


def invoke(socket_path, principal, token_file, method, args):
    """Client route, uses independent per-request auth and secure peer checks."""
    return request(socket_path, principal, read_token(token_file), method, args)
