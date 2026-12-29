"""Command line interface. Credentials are file-only and never printed."""
from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path

from . import __version__
from .server import (MAX_REQUEST, Registry, TransportError, error, initialize,
                     json_decode, json_encode, read_token, request, serve,
                     _private_root)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse usually includes entire unrecognized strings; do not echo
        # them when a caller accidentally supplies a raw credential.
        raise TransportError("USAGE", "Invalid arguments; run python -m uam --help or the subcommand's --help.")


def _mode(text: str) -> int:
    if text not in ("0600", "0660"):
        raise argparse.ArgumentTypeError("socket mode must be 0600 or 0660")
    return int(text, 8)


def parser() -> argparse.ArgumentParser:
    p = _Parser(prog="uam", description="Local Universal AI Memory. Use a provisioned Unix socket and private token file. Commands never send accounts or credentials to a provider.")
    p.add_argument("--version", action="version", version=__version__)
    modes = p.add_subparsers(dest="command", required=True, parser_class=_Parser)

    init = modes.add_parser("init", help="Owner: initialize an empty private state root and a new credential file.")
    init.add_argument("--root", required=True, type=Path)
    init.add_argument("--owner-token-file", required=True, type=Path)

    daemon = modes.add_parser("serve", help="Owner: run foreground Unix socket service (no TCP listener).")
    daemon.add_argument("--root", required=True, type=Path)
    daemon.add_argument("--socket", required=True, type=Path)
    daemon.add_argument("--socket-mode", type=_mode, default=0o600, metavar="0600|0660")

    issue = modes.add_parser("token-issue", help="Owner OS user: create a new token. This does not grant data access.")
    issue.add_argument("--root", required=True, type=Path)
    issue.add_argument("--principal", required=True)
    issue.add_argument("--token-file", required=True, type=Path)
    issue.add_argument("--rotate", action="store_true", help="Explicitly replace an existing principal credential; requires a new file path.")

    revoke = modes.add_parser("token-revoke", help="Owner OS user: invalidate a principal credential. Existing calls finish before revocation returns.")
    revoke.add_argument("--root", required=True, type=Path)
    revoke.add_argument("--principal", required=True)

    call = modes.add_parser("call", help="Agent: invoke a scoped route through the local service; response is JSON.")
    call.add_argument("--socket", type=Path, default=os.environ.get("UAM_SOCKET"), help="or UAM_SOCKET")
    call.add_argument("--principal", default=os.environ.get("UAM_PRINCIPAL"), help="or UAM_PRINCIPAL")
    call.add_argument("--token-file", type=Path, default=os.environ.get("UAM_TOKEN_FILE"), help="or UAM_TOKEN_FILE; never provide the token itself")
    call.add_argument("method", metavar="METHOD", help="Route string, e.g. task/get")
    args = call.add_mutually_exclusive_group()
    args.add_argument("--args", metavar="JSON", help="JSON argument object for non-sensitive inputs only; default {}")
    args.add_argument("--stdin", action="store_true", help="Read JSON argument object from stdin (preferred, avoids shell history/argv exposure).")
    call.add_argument("--pretty", action="store_true", help="Indented JSON output for human use.")

    backup = modes.add_parser("backup", help="Owner OS user only: manage local verified snapshots; no authentication material in snapshot.")
    b = backup.add_subparsers(dest="backup_cmd", required=True, parser_class=_Parser)
    create = b.add_parser("create", help="Create a consistent snapshot in a new directory.")
    create.add_argument("--root", required=True, type=Path)
    create.add_argument("--destination", required=True, type=Path)
    verify = b.add_parser("verify", help="Verify integrity and manifest of an existing snapshot.")
    verify.add_argument("--source", required=True, type=Path)
    restore = b.add_parser("restore", help="Restore into a new private state root in fail-closed quarantine.")
    restore.add_argument("--source", required=True, type=Path)
    restore.add_argument("--destination", required=True, type=Path)
    return p


def _backup(a) -> dict:
    from .backup import BackupError, create_backup, restore_backup, verify_backup
    try:
        if a.backup_cmd == "create":
            root = _private_root(a.root)
            # Never include the auth registry or private token material: the
            # backup module snapshots only the SQLite DB and manifest.
            return create_backup(root, a.destination)
        if a.backup_cmd == "verify":
            return verify_backup(a.source)
        return restore_backup(a.source, a.destination)
    except BackupError as exc:
        raise TransportError("BACKUP_ERROR", str(exc)) from exc


def _execute(a) -> dict | None:
    if a.command == "init":
        return {"ok": True, "result": initialize(a.root, a.owner_token_file)}
    if a.command == "token-issue":
        from .store import Store
        root = _private_root(a.root)
        Store(root, create=False)
        return {"ok": True, "result": Registry(root).issue(a.principal, a.token_file, rotate=a.rotate)}
    if a.command == "token-revoke":
        from .store import Store
        root = _private_root(a.root)
        Store(root, create=False)
        return {"ok": True, "result": Registry(root).revoke(a.principal)}
    if a.command == "serve":
        # Convert SIGTERM to graceful shutdown via the main thread. An
        # asynchronous interruption while an active DB mutation is running
        # applies only to main thread; server_close waits for admitted calls.
        previous = signal.signal(signal.SIGTERM, _shutdown)
        try:
            serve(a.root, a.socket, a.socket_mode)
        finally:
            signal.signal(signal.SIGTERM, previous)
        return None
    if a.command == "backup":
        return {"ok": True, "result": _backup(a)}
    if a.socket is None or a.principal is None or a.token_file is None:
        raise TransportError("USAGE", "Set --socket, --principal and --token-file (or UAM_SOCKET, UAM_PRINCIPAL, UAM_TOKEN_FILE).")
    if a.stdin:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
    elif a.args is not None:
        raw = a.args.encode("utf-8")
    else:
        raw = b"{}"
    if len(raw) > MAX_REQUEST:
        raise TransportError("REQUEST_TOO_LARGE", "JSON argument object exceeds maximum size.")
    args = json_decode(raw)
    if not isinstance(args, dict):
        raise TransportError("INVALID_REQUEST", "Route arguments must be a JSON object.")
    return request(a.socket, a.principal, read_token(a.token_file), a.method, args)


def _shutdown(_sig, _frame):
    raise KeyboardInterrupt


def _emit(obj: dict, pretty: bool):
    if pretty:
        import json
        text = json.dumps(obj, ensure_ascii=False, allow_nan=False, indent=2)
        sys.stdout.buffer.write(text.encode("utf-8") + b"\n")
    else:
        sys.stdout.buffer.write(json_encode(obj) + b"\n")
    sys.stdout.buffer.flush()


def main(argv: list[str] | None = None) -> int:
    selected = list(sys.argv[1:] if argv is None else argv)
    if selected and selected[0] == "journal":
        try:
            from journal.cli import main as journal_main
        except ImportError:
            _emit(error("JOURNAL_UNAVAILABLE", "The staged client runtime does not include Local Project Journal."), False)
            return 1
        return journal_main(selected[1:])
    # CLI-created state, auth and backup files are private even if a delegated
    # library would default to a broad mode. Socket group mode is made explicit.
    old_mask = os.umask(0o077)
    pretty = False
    try:
        args = parser().parse_args(selected)
        pretty = getattr(args, "pretty", False)
        result = _execute(args)
        if result is None:
            return 0
        _emit(result, pretty)
        return 0 if result["ok"] else 1
    except TransportError as exc:
        _emit(error(exc.code, exc.message, exc.details), pretty)
        return 1
    except KeyboardInterrupt:
        _emit(error("INTERRUPTED", "Interrupted; if a mutation was dispatched, re-read state before retrying."), pretty)
        return 130
    except (BrokenPipeError, OSError):
        # No raw exception or path/token data. A lost stdout could hide a
        # committed mutation; never make automatic replay safe by assertion.
        try:
            _emit(error("IO_ERROR", "Local IO failed; if a mutation was dispatched, reconcile state before retrying."), pretty)
        except OSError:
            pass
        return 1
    except Exception as exc:
        # Store bootstrap/reopen may raise its safe public typed error.
        # Agent-only staged runtime deliberately excludes the owner database module.
        store_error = getattr(sys.modules.get(__package__ + ".store"), "StoreError", ())
        if isinstance(exc, store_error):
            _emit(error(exc.code, exc.message, exc.details), pretty)
        else:
            _emit(error("INTERNAL", "Local command failed; re-read state before retrying a mutation."), pretty)
        return 1
    finally:
        os.umask(old_mask)
