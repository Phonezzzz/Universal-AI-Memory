"""Owner-selected local ChatGPT Work events. No transcript access or model calls."""
import argparse
from contextlib import closing
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import sys

from .dialogue_archive import ArchiveError, Scope, Vault, _identifier, _json, _record

MAX_EVENT = 1024 * 1024


def accept(event, args):
    if not isinstance(event, dict):
        raise ArchiveError('INVALID_EVENT')
    session = _identifier(event.get('session_id'))
    if ((args.session is not None and session != args.session)
            or not args.cwd.is_absolute() or not args.cwd.is_dir()
            or event.get('cwd') != str(args.cwd.resolve(strict=True))
            or event.get('agent_id') is not None or event.get('agent_type') is not None):
        raise ArchiveError('OUT_OF_SCOPE')
    role, field = {
        'UserPromptSubmit': ('user', 'prompt'),
        'Stop': ('assistant', 'last_assistant_message'),
    }.get(event.get('hook_event_name'), (None, None))
    if not role:
        raise ArchiveError('UNSUPPORTED_EVENT')
    turn = _identifier(event.get('turn_id'))
    scope = Scope(args.project, 'chatgpt-work-local', args.account, 'main')
    key = scope.key()
    msg = _record(dict(id=role + ':' + turn, role=role, text=event.get(field),
                       created_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                       parent='user:' + turn if role == 'assistant' else None))

    with closing(Vault(args.root)) as vault:
        # Serialize first-observation timestamps across concurrent local hook processes.
        fd = os.open(vault.root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            lookup = 'SELECT text FROM revisions WHERE scope=? AND conversation=? AND message=?'
            if msg['parent']:
                parents = vault.db.execute(lookup + ' LIMIT 2', (key, session, msg['parent'])).fetchall()
                if len(parents) != 1:
                    raise ArchiveError('MISSING_OR_AMBIGUOUS_PROMPT')
            if vault.db.execute(lookup + ' AND text=? LIMIT 1',
                                (key, session, msg['id'], msg['text'])).fetchone():
                return
            # One partial observation, never a complete version of a conversation.
            vault.import_snapshot(scope, dict(schema_version=1, conversation_id=session,
                                               source_version=None, messages=[msg]))
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('root', 'cwd', 'project', 'account'):
        parser.add_argument('--' + name, required=True, type=Path if name in ('root', 'cwd') else str)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--session')
    choice.add_argument('--all-sessions-in-cwd', action='store_true')
    args = parser.parse_args()
    try:
        if not args.root.is_absolute():
            raise ArchiveError('ABSOLUTE_VAULT_REQUIRED')
        raw = sys.stdin.buffer.read(MAX_EVENT + 1)
        if len(raw) > MAX_EVENT:
            raise ArchiveError('EVENT_TOO_LARGE')
        accept(_json(raw), args)
    except ArchiveError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (ValueError, TypeError, OSError, sqlite3.Error, OverflowError):
        print('INVALID_EVENT_OR_LOCAL_ERROR', file=sys.stderr)
        return 1
    # No extra model context, approval, denial or follow-up request.
    print(json.dumps({}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
