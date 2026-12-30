"""Owner-operated, new-session-only Codex CLI collector. No network or raw output."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sqlite3
import stat
from collections import Counter
from pathlib import Path
from zoneinfo import ZoneInfo

from .dialogue_archive import (ArchiveError, Scope, Vault, MAX_INPUT, _json,
                               _stamp, normalize_codex_events)

_FILENAME = re.compile(r'^rollout-(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2})-[A-Za-z0-9-]+\.jsonl$')
_META_LIMIT = 1024 * 1024
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _directory(fd):
    s = os.fstat(fd)
    # Native Codex may create date directories 0775 in the user's primary
    # group. The open directory descriptor is pinned; every child directory
    # must be owner-owned and every source file 0600, owner-owned, one link.
    # Group-write can affect availability, not admit a foreign-owned file.
    if s.st_uid != os.geteuid() or s.st_mode & 0o002 or (s.st_mode & 0o020 and s.st_gid != os.getegid()):
        raise ArchiveError('UNSAFE_SOURCE_DIRECTORY')


def _child(fd, name):
    child = os.open(name, _DIR_FLAGS, dir_fd=fd)
    try:
        _directory(child)
        return child
    except BaseException:
        os.close(child)
        raise


def _candidate(fd, name, project, fence):
    """Read only first metadata line before project/time admission; no raw output."""
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd), 'rb') as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_mode & 0o077 or before.st_nlink != 1:
            raise ArchiveError('UNSAFE_SOURCE_FILE')
        line = f.readline(_META_LIMIT + 1)
        if len(line) > _META_LIMIT or not line.endswith(b'\n'):
            raise ArchiveError('INCOMPLETE_METADATA')
        meta = _json(line)
        if not isinstance(meta, dict) or meta.get('type') != 'session_meta' or not isinstance(meta.get('payload'), dict):
            raise ArchiveError('MISSING_SESSION_METADATA')
        payload = meta['payload']
        # Never inspect further records of old or foreign sessions.
        if payload.get('cwd') != str(project) or _stamp(meta.get('timestamp')) < fence or _stamp(payload.get('timestamp')) < fence:
            return None
        if payload.get('source') not in ('cli','exec') or payload.get('thread_source','user') != 'user' or payload.get('forked_from_id') or payload.get('parent_thread_id') or not payload.get('id'):
            raise ArchiveError('UNQUALIFIED_SESSION_SOURCE')
        if before.st_size > MAX_INPUT:
            raise ArchiveError('INPUT_TOO_LARGE')
        # Read only this admitted source; never copy raw logs to another location.
        tail = f.read(MAX_INPUT - len(line) + 1)
        raw = line + tail
        after = os.fstat(f.fileno())
        if (before.st_size,before.st_mtime_ns,before.st_ctime_ns) != (after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ArchiveError('SOURCE_CHANGED_DURING_READ')
        if len(raw) > MAX_INPUT or not raw.endswith(b'\n'):
            raise ArchiveError('INCOMPLETE_OR_OVERSIZED_SOURCE')
    for pos, event in enumerate(raw.splitlines()):
        if not event.strip(): continue
        d = _json(event)
        if not isinstance(d, dict): raise ArchiveError('INVALID_EVENT')
        p = d.get('payload')
        if pos and d.get('type') == 'session_meta':
            raise ArchiveError('REPEATED_SESSION_METADATA')
        if d.get('type') == 'turn_context' and (not isinstance(p, dict) or p.get('cwd') != str(project)):
            raise ArchiveError('PROJECT_SCOPE_CHANGED')
    snapshot = normalize_codex_events(raw.decode('utf8'), conversation_id=payload['id'])
    if any(m['created_at'] < fence for m in snapshot['messages']):
        raise ArchiveError('PRE_APPROVAL_MESSAGE')
    return snapshot


def collect(source, project, vault_root, activated_at, timezone, scope):
    fence = _stamp(activated_at)
    zone = ZoneInfo(timezone)
    local_fence = dt.datetime.fromisoformat(fence.replace('Z','+00:00')).astimezone(zone).replace(tzinfo=None,microsecond=0)
    project = Path(project).absolute(); source = Path(source).absolute()
    if not project.is_dir() or project.resolve(strict=True) != project or source.resolve(strict=True) != source:
        raise ArchiveError('NONCANONICAL_SOURCE_OR_PROJECT')
    errors = Counter(); totals = Counter(); v = Vault(vault_root)
    try:
        root_fd = os.open(source, _DIR_FLAGS)
        try:
            _directory(root_fd)
            # Enumerate only date directories on/after consent, no old log reads.
            for year in sorted(os.listdir(root_fd)):
                if not re.fullmatch(r'\d{4}',year) or int(year)<local_fence.year: continue
                yfd = _child(root_fd,year)
                try:
                    for month in sorted(os.listdir(yfd)):
                        if not re.fullmatch(r'\d{2}',month) or (int(year),int(month))<(local_fence.year,local_fence.month): continue
                        mfd = _child(yfd,month)
                        try:
                            for day in sorted(os.listdir(mfd)):
                                if not re.fullmatch(r'\d{2}',day) or (int(year),int(month),int(day))<(local_fence.year,local_fence.month,local_fence.day): continue
                                dfd = _child(mfd,day)
                                try:
                                    for name in sorted(os.listdir(dfd)):
                                        match=_FILENAME.fullmatch(name)
                                        if not match: continue
                                        try: t=dt.datetime.strptime(match[1],'%Y-%m-%dT%H-%M-%S')
                                        except ValueError: continue
                                        if t<local_fence: continue
                                        totals['candidates']+=1
                                        try:
                                            # Exact snapshot deduplication happens in Vault; no raw source copies.
                                            snapshot=_candidate(dfd,name,project,fence)
                                            if snapshot is None: totals['excluded']+=1; continue
                                            result=v.import_snapshot(scope,snapshot)
                                            totals['admitted']+=1; totals['new_revisions']+=result['new_revisions']; totals['duplicate_snapshots']+=int(result['duplicate'])
                                        except (ArchiveError,OSError,UnicodeError,sqlite3.Error) as exc:
                                            errors[str(exc) if isinstance(exc,ArchiveError) else 'LOCAL_IO_OR_DB_ERROR']+=1
                                finally: os.close(dfd)
                        finally: os.close(mfd)
                finally: os.close(yfd)
        except (ArchiveError,OSError) as exc:
            errors[str(exc) if isinstance(exc,ArchiveError) else 'SOURCE_DIRECTORY_IO_ERROR']+=1
        finally: os.close(root_fd)
        result={key:totals[key] for key in ('candidates','excluded','admitted','new_revisions','duplicate_snapshots')}
        result.update(failed=sum(errors.values()),errors=dict(errors),coverage='unknown',complete=False,observed_at=_stamp(dt.datetime.now(dt.timezone.utc).isoformat()))
        with v.db:
            v.db.execute('INSERT INTO scan_status VALUES (?,?) ON CONFLICT(scope) DO UPDATE SET result=excluded.result',(scope.key(),json.dumps(result,sort_keys=True)))
        return result
    finally: v.close()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('source','project-root','vault','activated-at','timezone','project','account'):
        p.add_argument('--'+key,required=True)
    a=p.parse_args(argv)
    try:
        result=collect(a.source,a.project_root,a.vault,a.activated_at,a.timezone,Scope(a.project,'codex',a.account,'codex'))
        print(json.dumps(result,sort_keys=True)); return int(result['failed']>0)
    except (ArchiveError,OSError,ValueError,sqlite3.Error):
        print('{"complete":false,"coverage":"unknown","error":"COLLECTOR_FAILED"}'); return 1

if __name__=='__main__': raise SystemExit(main())
