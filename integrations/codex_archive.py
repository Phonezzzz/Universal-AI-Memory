"""Opt-in local Codex CLI text archive. No model, network or UAM writes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from typing import Any

# Adapted from NousResearch/hermes-agent hermes_cli/foreign_sessions.py.
# See HERMES-LICENSE.txt. Keep message boundaries and omit tool placeholders.
_WRAPPER_TAG_RE = re.compile(
    r"^<(?:user_instructions|environment_context|recommended_plugins|"
    r"skills_instructions|permissions[_-]instructions|turn_context|"
    r"command-name|command-message|local-command-stdout|system-reminder)\b", re.IGNORECASE)


def _block_text(block: Any) -> str:
    """Plain text of one content block; tool_result, thinking/reasoning and unknown types yield ''."""
    if isinstance(block, str):
        return block
    if not isinstance(block, dict):
        return ""
    btype = block.get("type")
    if btype in ("text", "input_text", "output_text"):
        return text if isinstance(text := block.get("text"), str) else ""
    return ""


def connect(state):
    state.mkdir(mode=0o700, exist_ok=True)
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("Use a private archive directory (0700)")
    path = state / "codex-archive-v1.sqlite3"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise PermissionError("Use a private archive file")
    finally:
        os.close(fd)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS cursors(
            session TEXT PRIMARY KEY, pos INTEGER, digest TEXT, fingerprint TEXT);
        CREATE TABLE IF NOT EXISTS messages(
            session TEXT, offset INTEGER, timestamp TEXT, source_id TEXT,
            role TEXT, text TEXT, PRIMARY KEY(session, offset));
        CREATE VIRTUAL TABLE IF NOT EXISTS idx USING fts5(text, content='messages');
        CREATE TRIGGER IF NOT EXISTS index_insert AFTER INSERT ON messages BEGIN
            INSERT INTO idx(rowid,text) VALUES(new.rowid,new.text);
        END;
    """)
    return db


def _read(f):
    raw = f.readline(16 * 1024 * 1024 + 1)
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("record exceeds limit")
    if not raw.endswith(b"\n"):
        return None, None
    obj = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
        raise ValueError("unknown record")
    return raw, obj


def _message(obj):
    if obj["type"] != "response_item":
        return
    p = obj.get("payload")
    if not isinstance(p, dict):
        raise ValueError("invalid response item")
    if p.get("type") != "message" or p.get("role") not in ("user", "assistant"):
        return
    blocks = p.get("content")
    if not isinstance(blocks, (str, list)):
        raise ValueError("unknown message content")
    parts = [blocks] if isinstance(blocks, str) else [_block_text(b) for b in blocks]
    if p["role"] == "user" and any(_WRAPPER_TAG_RE.match(t.lstrip()) for t in parts):
        return
    text = "".join(parts)
    if text.strip():
        return obj.get("timestamp"), p.get("id"), p["role"], text


def _import(db, f):
    st = os.fstat(f.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("expected regular file")
    fingerprint = str((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
    header, obj = _read(f)
    if not header:
        return 0, 1
    meta = obj.get("payload")
    if obj["type"] != "session_meta" or not isinstance(meta, dict):
        raise ValueError("expected Codex session")
    sid = meta.get("session_id") or meta.get("id")
    if not isinstance(sid, str) or not sid.strip():
        raise ValueError("missing session id")
    with db:
        db.execute("BEGIN IMMEDIATE")
        old = db.execute("SELECT * FROM cursors WHERE session=?", (sid,)).fetchone()
        if old and old["fingerprint"] == fingerprint:
            return 0, int(old["pos"] < st.st_size)
        digest = hashlib.sha256(header)
        if old:
            remaining = old["pos"] - f.tell()
            while remaining > 0:
                chunk = f.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError("truncated")
                digest.update(chunk)
                remaining -= len(chunk)
            if remaining or digest.hexdigest() != old["digest"]:
                raise ValueError("history changed")
        added = 0
        while True:
            pos = f.tell()
            raw, obj = _read(f)
            if not raw:
                break
            if obj["type"] == "session_meta":
                raise ValueError("unexpected second header")
            digest.update(raw)
            row = _message(obj)
            if row:
                db.execute("INSERT INTO messages VALUES(?,?,?,?,?,?)", (sid, pos, *row))
                added += 1
        if os.fstat(f.fileno()).st_ctime_ns != st.st_ctime_ns:
            raise ValueError("file changed during read")
        db.execute("INSERT OR REPLACE INTO cursors VALUES(?,?,?,?)",
                   (sid, pos, digest.hexdigest(), fingerprint))
        return added, int(pos < st.st_size)


def scan(db, root):
    stats = dict(files=0, added=0, partial=0, errors=0)

    def failed(_):
        stats["errors"] += 1

    if root.is_symlink() or not root.is_dir():
        raise ValueError("expected sessions directory")
    for _, _, files, directory in os.fwalk(root, onerror=failed, follow_symlinks=False):
        for name in files:
            if not (name.startswith("rollout-") and name.endswith(".jsonl")):
                continue
            stats["files"] += 1
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                with os.fdopen(fd, "rb") as f:
                    added, partial = _import(db, f)
                stats["added"] += added
                stats["partial"] += partial
            except (OSError, ValueError, sqlite3.Error, RecursionError, OverflowError) as exc:
                failed(exc)
    return stats


def search(db, phrase):
    query = '"' + phrase.replace('"', '""') + '"'
    return [dict(row) for row in db.execute("""
        SELECT m.* FROM idx JOIN messages m ON m.rowid=idx.rowid
        WHERE idx MATCH ? ORDER BY m.session,m.offset LIMIT 50
    """, (query,))]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sessions", type=Path)
    mode.add_argument("--search")
    parser.add_argument("--interval", type=int, default=0)
    args = parser.parse_args()
    if args.interval < 0 or (args.interval and args.sessions is None):
        parser.error("interval requires --sessions and positive seconds")
    db = connect(args.state)
    try:
        if args.search is not None:
            print(json.dumps(search(db, args.search), ensure_ascii=False))
            return 0
        while True:
            stats = scan(db, args.sessions)
            print(json.dumps(stats), flush=True)
            if not args.interval:
                return int(bool(stats["errors"]))
            time.sleep(args.interval)
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
