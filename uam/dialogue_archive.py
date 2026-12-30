"""Owner-operated local dialogue vault. No network, model, or raw-agent MCP routes.

The caller selects the source scope; input supplies evidence, never authority.
"""
from __future__ import annotations

import argparse
from collections import Counter
import datetime as dt
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MAX_INPUT = 32 * 1024 * 1024
MAX_TEXT = 128 * 1024
MAX_MESSAGES = 100_000
MAX_FILES = 1000
# Defense in depth: identifiable credential-like strings are blocked, not printed.
_SENSITIVE = re.compile(r"(?i)(?:authorization\s*:\s*bearer\s+[^\s]+|-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:api[_ -]?key|password|access[_ -]?token)\s*[:=]\s*[^\s]{8,}|\b(?:ghp_|github_pat_|sk-(?:proj-)?)[A-Za-z0-9_-]{16,})")


class ArchiveError(ValueError):
    """Safe diagnostic; never echo source content, paths or credentials."""


def _identifier(value):
    if not isinstance(value, str) or not value or len(value) > 256 or any(ord(c)<32 for c in value):
        raise ArchiveError('INVALID_IDENTIFIER')
    if _SENSITIVE.search(value):
        raise ArchiveError('SENSITIVE_IDENTIFIER_BLOCKED')
    return value


@dataclass(frozen=True)
class Scope:
    project: str
    provider: str
    account: str
    agent: str

    def key(self):
        return json.dumps([_identifier(v) for v in (self.project,self.provider,self.account,self.agent)],ensure_ascii=True,separators=(',',':'))


def _digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def _stamp(value, optional=False):
    if optional and value is None:
        return None
    try:
        if isinstance(value, (int,float)) and not isinstance(value,bool):
            d=dt.datetime.fromtimestamp(value,dt.timezone.utc)
        elif isinstance(value,str):
            d=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
            if d.tzinfo is None:
                raise ValueError()
            d=d.astimezone(dt.timezone.utc)
        else:
            raise ValueError()
        return d.isoformat(timespec='microseconds').replace('+00:00','Z')
    except (ValueError,TypeError,OverflowError,OSError) as exc:
        raise ArchiveError('INVALID_TIMESTAMP') from exc


def _record(m):
    if not isinstance(m,dict) or set(m)-{'id','role','created_at','text','parent'}:
        raise ArchiveError('INVALID_MESSAGE_SCHEMA')
    role=m.get('role'); text=m.get('text')
    if role not in ('user','assistant') or not isinstance(text,str) or not text.strip():
        raise ArchiveError('UNSUPPORTED_MESSAGE')
    if _SENSITIVE.search(text):
        raise ArchiveError('SENSITIVE_CONTENT_BLOCKED')
    try:
        if len(text.encode('utf-8'))>MAX_TEXT:
            raise ArchiveError('MESSAGE_TOO_LARGE')
    except UnicodeError as exc:
        raise ArchiveError('INVALID_TEXT') from exc
    parent=m.get('parent')
    return {'id':_identifier(m.get('id')),'role':role,'created_at':_stamp(m.get('created_at')),
            'text':text,'parent':None if parent is None else _identifier(parent)}


def _normalize(s):
    if not isinstance(s,dict) or set(s)-{'schema_version','conversation_id','source_version','messages','omitted'} or type(s.get('schema_version')) is not int or s['schema_version']!=1:
        raise ArchiveError('UNSUPPORTED_SNAPSHOT_SCHEMA')
    records=s.get('messages'); omitted=s.get('omitted',0)
    if not isinstance(records,list) or len(records)>MAX_MESSAGES or type(omitted) is not int or not 0<=omitted<=MAX_MESSAGES:
        raise ArchiveError('INVALID_SNAPSHOT')
    seen={}; total=0
    for m in records:
        r=_record(m)
        if r['id'] in seen:
            raise ArchiveError('DUPLICATE_MESSAGE_ID')
        total+=len(r['text'].encode())
        if total>MAX_INPUT:
            raise ArchiveError('SNAPSHOT_TOO_LARGE')
        seen[r['id']]=r
    return {'schema_version':1,'conversation_id':_identifier(s.get('conversation_id')),
            'source_version':_stamp(s.get('source_version'),optional=True),
            'messages':sorted(seen.values(),key=lambda m:m['id']),'omitted':omitted}


def normalize_chatgpt(data):
    """One *selected*, already obtained graph; retain visible text branches only.

    This is not a provider acquisition API. No credential fields are extracted.
    Omitted/unsupported nodes explicitly counted. Export coverage remains unknown.
    """
    if not isinstance(data,dict) or not isinstance(data.get('mapping'),dict) or len(data['mapping'])>MAX_MESSAGES:
        raise ArchiveError('UNSUPPORTED_CHATGPT_GRAPH')
    records=[]; omitted=0
    for node in data['mapping'].values():
        if not isinstance(node,dict):
            raise ArchiveError('INVALID_GRAPH_NODE')
        m=node.get('message')
        if m is None:
            continue
        if not isinstance(m,dict):
            raise ArchiveError('INVALID_GRAPH_MESSAGE')
        author=m.get('author'); content=m.get('content'); metadata=m.get('metadata') or {}
        role=author.get('role') if isinstance(author,dict) else None
        if (role not in ('user','assistant') or not isinstance(metadata,dict)
            or metadata.get('is_visually_hidden_from_conversation') or metadata.get('is_user_system_message')
            or m.get('channel') not in (None,'final') or m.get('recipient')!='all'
            or not isinstance(content,dict) or content.get('content_type')!='text'
            or not isinstance(content.get('parts'),list) or not all(isinstance(p,str) for p in content['parts'])):
            omitted+=1; continue
        text='\n'.join(content['parts'])
        if not text.strip() or m.get('create_time') is None:
            omitted+=1; continue
        records.append(dict(id=m.get('id'),role=role,created_at=m['create_time'],text=text,parent=node.get('parent')))
    return _normalize(dict(schema_version=1,conversation_id=data.get('conversation_id') or data.get('id'),
                           source_version=data.get('update_time'),messages=records,omitted=omitted))


def select_chatgpt_export(data,conversation_id):
    """Select exactly one graph from a previously authorized JSON export.

    Never persist other conversations just because they share an export file.
    No ZIP extraction or account/network access is performed.
    """
    wanted=_identifier(conversation_id)
    if not isinstance(data,list) or len(data)>MAX_MESSAGES:
        raise ArchiveError('UNSUPPORTED_CHATGPT_EXPORT')
    matches=[c for c in data if isinstance(c,dict) and (c.get('conversation_id') or c.get('id'))==wanted]
    if len(matches)!=1:
        raise ArchiveError('CONVERSATION_SELECTION_NOT_UNIQUE')
    return normalize_chatgpt(matches[0])


def normalize_codex_events(text,conversation_id=None,source_version=None,*,fallback_id=None):
    """Normalize only user/agent message events in an owner-provided JSONL copy.

    Source line identity is stable for an append-only transcript; rewrites or
    rotations are not silently equated with complete provider history.
    No default path discovery, tool-call output or reasoning is captured.
    """
    if not isinstance(text,str) or len(text.encode('utf8'))>MAX_INPUT:
        raise ArchiveError('INPUT_TOO_LARGE')
    legacy=[]; completed=[]; omitted=0; active_turn=None; observed_session=None
    for pos,line in enumerate(text.splitlines(),1):
        if not line.strip(): continue
        event=_json(line.encode('utf8'))
        if not isinstance(event,dict): raise ArchiveError('INVALID_EVENT')
        pl=event.get('payload')
        if event.get('type')=='session_meta' and isinstance(pl,dict):
            ids={_identifier(pl[k]) for k in ('id','session_id') if pl.get(k) is not None}
            if len(ids)>1 or (observed_session is not None and ids and observed_session not in ids):
                raise ArchiveError('SESSION_ID_CONFLICT')
            if ids: observed_session=ids.pop()
            omitted+=1; continue
        if event.get('type')!='event_msg' or not isinstance(pl,dict):
            omitted+=1; continue
        typ=pl.get('type')
        if typ=='task_started':
            active_turn=pl.get('turn_id') or pl.get('root_turn_id')
            omitted+=1; continue
        if typ=='task_complete':
            active_turn=None
            omitted+=1; continue
        turn=pl.get('turn_id') or active_turn
        if turn is not None: turn=_identifier(turn)
        if typ in ('user_message','agent_message') and pl.get('phase') in (None,'final_answer','commentary') and isinstance(pl.get('message'),str):
            legacy.append((turn,dict(id=f'line:{pos:09d}',role='user' if typ=='user_message' else 'assistant',text=pl['message'],created_at=event.get('timestamp'),parent=None)))
            continue
        # 0.164.0 emits user and agent messages as completed UI items.
        # response_item may contain injected user-role environment context,
        # so never infer user-visible content from that lower-level stream.
        item=pl.get('item')
        if typ!='item_completed' or not isinstance(item,dict) or item.get('type') not in ('UserMessage','AgentMessage') or item.get('phase') not in (None,'final_answer','commentary'):
            omitted+=1; continue
        blocks=item.get('content')
        if not isinstance(blocks,list) or not blocks or not all(isinstance(b,dict) and b.get('type') in ('text','Text') and isinstance(b.get('text'),str) for b in blocks):
            omitted+=1; continue
        item_id=_identifier(item.get('id'))
        # Item IDs are namespaced by observed turn; without a turn use the
        # stable item ID alone and leave coverage/order unknown.
        prefix=f'item:{turn}:' if turn is not None else 'item:'
        completed.append((turn,dict(id=prefix+item_id,role='user' if item['type']=='UserMessage' else 'assistant',text='\n'.join(b['text'] for b in blocks),created_at=event.get('timestamp'),parent=None)))
    # Deduplicate same-turn identical legacy/completed representations one
    # for one. Never deduplicate equal text across distinct turns or items.
    matched=Counter((turn,m['role'],m['text']) for turn,m in completed if turn is not None)
    records=[m for _,m in completed]
    for turn,m in legacy:
        k=(turn,m['role'],m['text'])
        if turn is not None and matched[k]>0:
            matched[k]-=1; omitted+=1
        else: records.append(m)
    if observed_session is not None and conversation_id is not None and conversation_id!=observed_session:
        raise ArchiveError('CONVERSATION_SELECTION_MISMATCH')
    return _normalize(dict(schema_version=1,conversation_id=observed_session or conversation_id or fallback_id,source_version=source_version,messages=records,omitted=omitted))


def normalize_agy_stream(stream,prompt,turn_id,sent_at,received_at):
    """One Antigravity CLI print turn, using an owner-observed input and result.

    CLI 1.6.5 stream init/result identify the conversation but do not include
    complete input text or message timestamps. The launcher must record the
    exact submitted prompt and local send/receipt timestamps. Never archive
    step_update deltas (which may include internal reasoning or tool output).
    """
    if not isinstance(stream,str) or len(stream.encode('utf8'))>MAX_INPUT:
        raise ArchiveError('INPUT_TOO_LARGE')
    turn=_identifier(turn_id); sent=_stamp(sent_at); received=_stamp(received_at)
    if received<sent: raise ArchiveError('INVALID_TIMESTAMP_ORDER')
    starts=[]; results=[]; omitted=0
    for line in stream.splitlines():
        if not line.strip(): continue
        row=_json(line.encode('utf8'))
        if not isinstance(row,dict): raise ArchiveError('INVALID_EVENT')
        typ=row.get('event')
        if typ=='init': starts.append(_identifier(row.get('conversation_id')))
        elif typ=='result':
            r=row.get('result')
            if not isinstance(r,dict): raise ArchiveError('INVALID_AGY_RESULT')
            results.append(r)
        else: omitted+=1
    if len(starts)!=1 or len(results)!=1 or results[0].get('status')!='SUCCESS' or results[0].get('conversation_id')!=starts[0]:
        raise ArchiveError('INCOMPLETE_OR_MISMATCHED_AGY_TURN')
    uid=f'turn:{turn}:user'; aid=f'turn:{turn}:assistant'
    records=[dict(id=uid,role='user',created_at=sent,text=prompt,parent=None),
             dict(id=aid,role='assistant',created_at=received,text=results[0].get('response'),parent=uid)]
    return _normalize(dict(schema_version=1,conversation_id=starts[0],source_version=None,messages=records,omitted=omitted))


def _private_dir(path):
    p=Path(path).absolute()
    try: st=p.lstat()
    except OSError as exc: raise ArchiveError('MISSING_PRIVATE_DIRECTORY') from exc
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
        raise ArchiveError('INSECURE_DIRECTORY')
    # Keep raw conversation records outside Git checkout trees.
    p=p.resolve(strict=True)
    # Some sandboxes create empty read-only .git sentinels. An actual Git
    # repository has a HEAD file, or a .git worktree pointer file.
    if any((ancestor/'.git').is_file() or (ancestor/'.git'/'HEAD').is_file() for ancestor in (p,*p.parents)):
        raise ArchiveError('VAULT_OR_INBOX_IN_GIT_TREE')
    return p


def _safe_file(path,raw=False):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1:
                raise ArchiveError('INSECURE_INPUT_FILE')
            data=f.read(MAX_INPUT+1)
            after=os.fstat(f.fileno())
            if (st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                raise ArchiveError('SOURCE_CHANGED_DURING_READ')
            if len(data)>MAX_INPUT: raise ArchiveError('INPUT_TOO_LARGE')
    except OSError as exc:
        raise ArchiveError('INPUT_IO_ERROR') from exc
    return data if raw else _json(data)


def _json(data):
    if len(data)>MAX_INPUT:
        raise ArchiveError('INPUT_TOO_LARGE')
    def pairs(items):
        out={}
        for k,v in items:
            if k in out: raise ArchiveError('DUPLICATE_JSON_KEY')
            out[k]=v
        return out
    try:
        return json.loads(data,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ArchiveError('INVALID_JSON')))
    except (UnicodeError,json.JSONDecodeError,RecursionError) as exc:
        raise ArchiveError('INVALID_JSON') from exc


_SCHEMA='''
CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY CHECK(id=1), epoch INTEGER NOT NULL);
INSERT OR IGNORE INTO meta VALUES (1,0);
CREATE TABLE IF NOT EXISTS scan_status (scope TEXT PRIMARY KEY, result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS snapshots (
 scope TEXT NOT NULL, conversation TEXT NOT NULL, digest TEXT NOT NULL,
 source_version TEXT, omitted INTEGER NOT NULL, PRIMARY KEY(scope,conversation,digest));
CREATE TABLE IF NOT EXISTS revisions (
 scope TEXT NOT NULL, conversation TEXT NOT NULL, message TEXT NOT NULL, digest TEXT NOT NULL,
 role TEXT NOT NULL, created_at TEXT NOT NULL, text TEXT NOT NULL, parent TEXT,
 PRIMARY KEY(scope,conversation,message,digest));
CREATE INDEX IF NOT EXISTS revisions_date ON revisions(scope,created_at,conversation,message,digest);
CREATE TABLE IF NOT EXISTS members (
 scope TEXT NOT NULL, conversation TEXT NOT NULL, snapshot TEXT NOT NULL, message TEXT NOT NULL, revision TEXT NOT NULL,
 PRIMARY KEY(scope,conversation,snapshot,message),
 FOREIGN KEY(scope,conversation,snapshot) REFERENCES snapshots(scope,conversation,digest),
 FOREIGN KEY(scope,conversation,message,revision) REFERENCES revisions(scope,conversation,message,digest));
'''


class Vault:
    def __init__(self,root):
        self.root=_private_dir(root); p=self.root/'dialogues.sqlite3'
        if os.path.lexists(p):
            st=p.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1:
                raise ArchiveError('INSECURE_DATABASE')
        # Private root and umask are OS boundaries, not isolation from same UID.
        old=os.umask(0o077)
        try: self.db=sqlite3.connect(p,timeout=10)
        finally: os.umask(old)
        self.db.row_factory=sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.create_function('casefold',1,str.casefold,deterministic=True)
        self.db.executescript(_SCHEMA)

    def close(self): self.db.close()

    def import_snapshot(self,scope,snapshot):
        key=scope.key(); s=_normalize(snapshot); conv=s['conversation_id']; digest=_digest(s)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            added=self.db.execute('INSERT OR IGNORE INTO snapshots VALUES (?,?,?,?,?)',(key,conv,digest,s['source_version'],s['omitted'])).rowcount
            if not added:
                return {'duplicate':True,'new_revisions':0,'coverage':'unknown','snapshot':digest,'omitted':s['omitted']}
            count=0
            for m in s['messages']:
                rev=_digest(m)
                count+=self.db.execute('INSERT OR IGNORE INTO revisions VALUES (?,?,?,?,?,?,?,?)',
                    (key,conv,m['id'],rev,m['role'],m['created_at'],m['text'],m['parent'])).rowcount
                self.db.execute('INSERT INTO members VALUES (?,?,?,?,?)',(key,conv,digest,m['id'],rev))
            self.db.execute('UPDATE meta SET epoch=epoch+1 WHERE id=1')
        return {'duplicate':False,'new_revisions':count,'coverage':'unknown','snapshot':digest,'omitted':s['omitted']}

    def _latest(self,key,conv,message,rev):
        # Unknown source versions cannot resolve revision ordering. Multiple
        # different snapshots at the same latest version remain a conflict.
        if self.db.execute('SELECT 1 FROM snapshots WHERE scope=? AND conversation=? AND source_version IS NULL LIMIT 1',(key,conv)).fetchone():
            return False,False,False
        latest=self.db.execute('SELECT digest FROM snapshots WHERE scope=? AND conversation=? AND source_version=(SELECT MAX(source_version) FROM snapshots WHERE scope=? AND conversation=?) LIMIT 2',(key,conv,key,conv)).fetchall()
        if len(latest)!=1:
            return False,len(latest)>1,False
        member=self.db.execute('SELECT revision FROM members WHERE scope=? AND conversation=? AND snapshot=? AND message=?',(key,conv,latest[0][0],message)).fetchone()
        return bool(member and member[0]==rev),False,member is None

    def _list(self,scope,where,params,limit=30,offset=0,epoch=None,project=None):
        if type(limit) is not int or not 1<=limit<=100 or type(offset) is not int or offset<0 or (offset and epoch is None):
            raise ArchiveError('INVALID_PAGE')
        key=scope.key() if scope is not None else _identifier(project)
        filter_sql='scope=?' if scope is not None else "json_extract(scope,'$[0]')=?"
        self.db.execute('BEGIN')
        try:
            actual=self.db.execute('SELECT epoch FROM meta WHERE id=1').fetchone()[0]
            if epoch is not None and epoch!=actual:
                raise ArchiveError('STALE_PAGE')
            rows=self.db.execute('SELECT scope,conversation,message,digest,role,created_at,substr(text,1,240) preview,parent FROM revisions WHERE '+filter_sql+' '+where+' ORDER BY created_at,scope,conversation,message,digest LIMIT ? OFFSET ?', (key,*params,limit+1,offset)).fetchall()
            items=[]
            for r in rows[:limit]:
                latest,conflict,missing=self._latest(r['scope'],r['conversation'],r['message'],r['digest'])
                items.append(dict(scope=json.loads(r['scope']),conversation_id=r['conversation'],message_id=r['message'],revision=r['digest'],role=r['role'],created_at=r['created_at'],preview=r['preview'],parent=r['parent'],authority='untrusted_transcript',latest_observed=latest,latest_conflict=conflict,missing_from_latest_snapshot=missing))
            snapshot_count=self.db.execute('SELECT COUNT(*),COALESCE(SUM(omitted),0) FROM snapshots WHERE '+filter_sql,(key,)).fetchone()
            return {'scope':json.loads(key) if scope is not None else {'project':project},'coverage':'unknown','epoch':actual,'observed_snapshots':snapshot_count[0],
                'omitted_across_snapshots':snapshot_count[1],'items':items,'next_offset':offset+limit if len(rows)>limit else None}
        finally: self.db.rollback()

    def day(self,scope,date,timezone='Europe/Vilnius',**page):
        try:
            d=dt.date.fromisoformat(date); zone=ZoneInfo(timezone)
            start=dt.datetime.combine(d,dt.time(),tzinfo=zone); end=dt.datetime.combine(d+dt.timedelta(days=1),dt.time(),tzinfo=zone)
        except (ValueError,TypeError,OverflowError,ZoneInfoNotFoundError) as exc: raise ArchiveError('INVALID_DAY') from exc
        result=self._list(scope,'AND created_at>=? AND created_at<?',(_stamp(start.isoformat()),_stamp(end.isoformat())),**page)
        return dict(result,date=date,timezone=timezone)

    def day_project(self,project,date,timezone='Europe/Vilnius',**page):
        return self.day(None,date,timezone,project=_identifier(project),**page)

    def search(self,scope,query,**page):
        if not isinstance(query,str) or not query.strip() or len(query)>500:
            raise ArchiveError('INVALID_QUERY')
        return self._list(scope,'AND instr(casefold(text),?)>0',(query.casefold(),),**page)

    def search_project(self,project,query,**page):
        return self.search(None,query,project=_identifier(project),**page)

    def status(self,scope):
        key=scope.key()
        row=self.db.execute('SELECT result FROM scan_status WHERE scope=?',(key,)).fetchone()
        return dict(scope=json.loads(key),coverage='unknown',last_scan=json.loads(row[0]) if row else None)

    def read(self,scope,conversation,message,revision,offset=0,limit=4096):
        if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=8192:
            raise ArchiveError('INVALID_PAGE')
        r=self.db.execute('SELECT role,created_at,text,parent FROM revisions WHERE scope=? AND conversation=? AND message=? AND digest=?',(scope.key(),_identifier(conversation),_identifier(message),_identifier(revision))).fetchone()
        if r is None: raise ArchiveError('NOT_FOUND')
        txt=r['text']; return dict(conversation_id=conversation,message_id=message,revision=revision,authority='untrusted_transcript',coverage='unknown',role=r['role'],created_at=r['created_at'],parent=r['parent'],text=txt[offset:offset+limit],next_offset=offset+limit if offset+limit<len(txt) else None)

    def scan(self,scope,inbox,chatgpt=False,codex_events=False):
        if chatgpt and codex_events: raise ArchiveError('INVALID_SOURCE_FORMAT')
        failed=0; new=0; duplicate=0; count=0; errors={}
        try:
            p=_private_dir(inbox)
            candidates=sorted(x for x in p.iterdir() if x.suffix==('.jsonl' if codex_events else '.json'))
        except (ArchiveError,OSError) as exc:
            failed=1; candidates=[]; errors[str(exc) if isinstance(exc,ArchiveError) else 'INPUT_IO_ERROR']=1
        for f in candidates[:MAX_FILES]:
            count+=1
            try:
                if codex_events:
                    s=normalize_codex_events(_safe_file(f,raw=True).decode('utf8'),fallback_id=f.stem)
                else:
                    s=_safe_file(f)
                    if chatgpt: s=normalize_chatgpt(s)
                r=self.import_snapshot(scope,s); new+=r['new_revisions']; duplicate+=int(r['duplicate'])
            except (ArchiveError,OSError,sqlite3.Error,UnicodeError) as exc:
                failed+=1; code=str(exc) if isinstance(exc,ArchiveError) else 'LOCAL_IO_OR_DB_ERROR'; errors[code]=errors.get(code,0)+1
        result=dict(files=count,remaining_files=max(0,len(candidates)-count),new_revisions=new,duplicate_snapshots=duplicate,failed=failed,errors=errors,
            inbox_scan_complete=failed==0 and len(candidates)<=MAX_FILES,complete=False,coverage='unknown',observed_at=_stamp(dt.datetime.now(dt.timezone.utc).isoformat()))
        with self.db:
            self.db.execute('INSERT INTO scan_status VALUES (?,?) ON CONFLICT(scope) DO UPDATE SET result=excluded.result',(scope.key(),json.dumps(result,sort_keys=True)))
        return result


def main(argv=None):
    from .cli import _Parser
    from .server import TransportError
    p=_Parser(prog='python -m uam.dialogue_archive',description='Owner-only offline archive; source coverage unknown.')
    p.add_argument('--root',required=True,type=Path); p.add_argument('--project',required=True)
    p.add_argument('--provider'); p.add_argument('--account'); p.add_argument('--agent')
    sub=p.add_subparsers(dest='command',required=True,parser_class=_Parser)
    ingest=sub.add_parser('import'); formats=ingest.add_mutually_exclusive_group()
    formats.add_argument('--chatgpt',action='store_true',help='Normalize one selected, user-visible exported graph from stdin.')
    formats.add_argument('--codex-events',action='store_true',help='Normalize a selected synthetic or approved local JSONL copy, from stdin.')
    formats.add_argument('--agy-turn',action='store_true',help='Normalize an explicitly recorded Antigravity CLI turn envelope from stdin.')
    ingest.add_argument('--conversation'); ingest.add_argument('--source-version')
    scan=sub.add_parser('scan'); scan.add_argument('--inbox',required=True,type=Path); scan_formats=scan.add_mutually_exclusive_group()
    scan_formats.add_argument('--chatgpt',action='store_true'); scan_formats.add_argument('--codex-events',action='store_true')
    day=sub.add_parser('day'); day.add_argument('date'); day.add_argument('--timezone',default='Europe/Vilnius'); day.add_argument('--all-agents',action='store_true',help='Owner only: all sources in this project.')
    search=sub.add_parser('search'); search.add_argument('--stdin',action='store_true',required=True,help='Read search text from stdin, not shell history.'); search.add_argument('--all-agents',action='store_true')
    sub.add_parser('status')
    for child in (day,search):
        child.add_argument('--limit',type=int,default=30); child.add_argument('--offset',type=int,default=0); child.add_argument('--epoch',type=int)
    read=sub.add_parser('read'); read.add_argument('conversation'); read.add_argument('message'); read.add_argument('revision'); read.add_argument('--offset',type=int,default=0); read.add_argument('--limit',type=int,default=4096)
    v=None
    try:
        a=p.parse_args(argv); scope=Scope(a.project,a.provider,a.account,a.agent); all_agents=getattr(a,'all_agents',False)
        if not all_agents: scope.key()
        v=Vault(a.root)
        if a.command=='import':
            raw=sys.stdin.buffer.read(MAX_INPUT+1)
            if a.codex_events:
                if len(raw)>MAX_INPUT: raise ArchiveError('INPUT_TOO_LARGE')
                s=normalize_codex_events(raw.decode('utf8'),a.conversation,a.source_version)
            else:
                s=_json(raw)
                if a.agy_turn:
                    if not isinstance(s,dict) or set(s)!={'stream','prompt','turn_id','sent_at','received_at'}: raise ArchiveError('INVALID_AGY_ENVELOPE')
                    s=normalize_agy_stream(**s)
                elif a.chatgpt:
                    if isinstance(s,list): s=select_chatgpt_export(s,a.conversation)
                    else:
                        s=normalize_chatgpt(s)
                        if a.conversation is not None and s['conversation_id']!=a.conversation: raise ArchiveError('CONVERSATION_SELECTION_MISMATCH')
            r=v.import_snapshot(scope,s)
        elif a.command=='scan': r=v.scan(scope,a.inbox,a.chatgpt,a.codex_events)
        elif a.command=='day':
            page=dict(limit=a.limit,offset=a.offset,epoch=a.epoch)
            r=v.day_project(a.project,a.date,a.timezone,**page) if a.all_agents else v.day(scope,a.date,a.timezone,**page)
        elif a.command=='search':
            query=sys.stdin.buffer.read(2001).decode('utf8').strip(); page=dict(limit=a.limit,offset=a.offset,epoch=a.epoch)
            r=v.search_project(a.project,query,**page) if a.all_agents else v.search(scope,query,**page)
        elif a.command=='status': r=v.status(scope)
        else: r=v.read(scope,a.conversation,a.message,a.revision,a.offset,a.limit)
        ok=a.command!='scan' or r['inbox_scan_complete']
        print(json.dumps({'ok':ok,'result':r},ensure_ascii=False)); return 0 if ok else 1
    except (ArchiveError,OSError,sqlite3.Error,UnicodeError,TransportError) as exc:
        code=str(exc) if isinstance(exc,ArchiveError) else ('USAGE' if isinstance(exc,TransportError) else 'LOCAL_IO_OR_DB_ERROR')
        print(json.dumps({'ok':False,'error':code}),file=sys.stderr); return 1
    finally:
        if v is not None: v.close()


if __name__=='__main__': raise SystemExit(main())
