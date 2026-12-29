"""Opt-in local example of a scoped journal projection, not an authority.

The producer owns a private destination directory. The consumer may read a
recent snapshot only; it must not treat it as permission or live state.
No access to a Journal root or owner credential is accepted.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import tempfile
import time

from journal.rpc import invoke
from uam.server import json_decode

NAME = ".uam-continuity-view.json"
MAX_BYTES = 1024 * 1024
MAX_AGE = 15


class ViewError(ValueError):
    pass


def _validate_recovery(result, binding):
    if not isinstance(result, dict):
        raise ViewError("Recovery unavailable")
    cfg = result.get("config")
    if not isinstance(cfg, dict) or any(cfg.get(k) != v for k, v in binding.items()):
        raise ViewError("Recovery binding mismatch")
    if any(type(result.get(k)) is not int or result[k] < 0
           for k in ("state_epoch", "latest_seq")):
        raise ViewError("Invalid recovery sequence")
    for key in ("active_task", "task_selection", "unknown_operations",
                "last_scan", "gap_since_complete", "files_has_more", "events_has_more"):
        if key not in result:
            raise ViewError("Incomplete recovery")
    if not isinstance(result["unknown_operations"], list):
        raise ViewError("Invalid unknown operation list")
    return result


def make_view(fetch, binding, *, clock=time.time):
    # Timestamp before the RPC, so a delayed result cannot appear newer.
    started = clock()
    envelope = fetch()
    if not isinstance(envelope, dict) or envelope.get("ok") is not True:
        raise ViewError("Scoped recovery refused or unavailable")
    result = _validate_recovery(envelope.get("result"), binding)
    if not 0 <= clock() - started <= MAX_AGE:
        raise ViewError("Recovery exceeded freshness budget")
    return {"schema": 1, "kind": "scoped_recovery_snapshot",
            "generated_at": started, "binding": binding,
            "execution_authority": False, "recovery": result}


def _private_parent(directory):
    directory = Path(directory).absolute()
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or directory.resolve() != directory):
        raise ViewError("Projection directory must be private, owned and not a symlink")
    return directory


def publish(directory, view):
    # Explicit trusted private destination; never use a real shared workspace
    # without a separate disclosure decision. Same-UID tampering is not blocked.
    directory = _private_parent(directory)
    content = json.dumps(view, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(content) > MAX_BYTES:
        raise ViewError("Projection exceeds byte limit")
    fd, temporary = tempfile.mkstemp(prefix=".uam-continuity-view.json.", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, directory / NAME)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def read_view(path, binding, *, clock=time.time):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
            raise ViewError("Projection not a private regular file")
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ViewError("Projection exceeds byte limit")
    view = json_decode(data)
    if (not isinstance(view, dict) or view.get("schema") != 1
            or view.get("kind") != "scoped_recovery_snapshot"
            or view.get("execution_authority") is not False
            or view.get("binding") != binding):
        raise ViewError("Invalid projection contract")
    ts = view.get("generated_at")
    if type(ts) not in (int, float) or not 0 <= clock() - ts <= MAX_AGE:
        raise ViewError("Projection stale or clock invalid")
    _validate_recovery(view.get("recovery"), binding)
    return view


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("publish", "read"))
    parser.add_argument("--directory", type=Path, required=True)
    for field in ("project", "workspace", "device"):
        parser.add_argument("--" + field + "-id", required=True)
    parser.add_argument("--socket", type=Path)
    parser.add_argument("--principal")
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--authorize-disclosure", action="store_true",
                        help="Operator explicitly authorizes this scoped local copy")
    args = parser.parse_args()
    binding = {key + "_id": getattr(args, key + "_id") for key in
               ("project", "workspace", "device")}
    try:
        if args.action == "publish":
            if (not args.authorize_disclosure or not args.socket or not args.token_file
                    or not args.principal or args.principal in {"owner", "observer", "execution"}):
                raise ViewError("Explicit local disclosure and a read-scoped non-owner are required")
            view = make_view(lambda: invoke(args.socket, args.principal,
                             args.token_file, "journal/recover",
                             {"limit": 20, "file_limit": 50, "max_bytes": MAX_BYTES - 4096}),
                             binding)
            publish(args.directory, view)
        else:
            print(json.dumps(read_view(args.directory / NAME, binding), ensure_ascii=False))
        return 0
    except Exception:
        # Never print a credential, raw error payload or partially decoded data.
        print("Continuity view unavailable/refused; no authority or live state established.",
              file=__import__("sys").stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
