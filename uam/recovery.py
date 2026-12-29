"""Controlled owner-mediated activation of a restored vault.

The external inventory must come from an independently trusted, authoritative
operator. The digest verifies exact received bytes, not source authentication
or completeness. No network request or provider readback is performed by UAM.
An absent/ambiguous effect cannot be resolved automatically. All prior writers
and external dispatch must stay stopped from evidence collection through activation.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone, timedelta
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import uuid

from .store import (Store, StoreError, fail, keys, txt, ident, dumps, digest, now,
                    SHA_RE, MAX_PACKET, integer)

FORMAT="uam.external-inventory.v1"
COVERAGE="all-vault-external-operations-from-genesis-through-watermark"
MAX_AGE=timedelta(minutes=30)
MAX_INVENTORY=MAX_PACKET
OP_FIELDS=("op_id","task_id","kind","idempotency_key","description","payload_sha256","receipt","source")


def _meta(c,key):
    row=c.execute("SELECT value FROM meta WHERE key=?",(key,)).fetchone()
    return row[0] if row else None


def _hash(v,label):
    if not isinstance(v,str) or not SHA_RE.fullmatch(v):fail("INVALID_ARGUMENT",f"Invalid {label}")
    return v


def _fresh(stamp):
    try:
        when=datetime.fromisoformat(stamp)
    except (TypeError,ValueError):fail("INVALID_ARGUMENT","Inventory observed_at must be UTC datetime")
    if when.tzinfo is None or when.utcoffset()!=timedelta(0):fail("INVALID_ARGUMENT","Inventory observed_at must be UTC")
    current=datetime.now(timezone.utc)
    if when>current+timedelta(seconds=30) or current-when>MAX_AGE:
        fail("STALE_RESTORE_EVIDENCE","Inventory is outside freshness window; recollect current source evidence")


def _validate_inventory(c,inventory):
    keys(inventory,("format","snapshot_sha256","source_id","watermark","observed_at","coverage","writers_frozen","old_instance_disabled","operations"))
    if inventory["format"]!=FORMAT or inventory["coverage"]!=COVERAGE:
        fail("INCOMPLETE_RESTORE_EVIDENCE","Restore requires authoritative complete vault-wide operation inventory, not partial history")
    if inventory["writers_frozen"] is not True or inventory["old_instance_disabled"] is not True:
        fail("INCOMPLETE_RESTORE_EVIDENCE","Old writers and external dispatch must be stopped throughout reconciliation")
    snapshot=_hash(inventory["snapshot_sha256"],"snapshot SHA-256")
    if snapshot!=_meta(c,"restore_snapshot_sha256"):
        fail("RESTORE_SNAPSHOT_MISMATCH","Evidence is not for this exact restored snapshot")
    txt(inventory["source_id"],"authoritative source identity",max_bytes=2048)
    txt(inventory["watermark"],"authoritative current watermark",max_bytes=2048)
    _fresh(inventory["observed_at"])
    values=inventory["operations"]
    if not isinstance(values,list) or len(values)>100_000:
        fail("INVALID_ARGUMENT","Invalid operation inventory; maximum 100000 entries")
    if len(dumps(inventory).encode())>MAX_INVENTORY:
        fail("TOO_LARGE","Complete inventory exceeds MVP cap; remain quarantined")
    by_op={}; keyset=set()
    for value in values:
        keys(value,OP_FIELDS)
        opid=ident(value["op_id"],"operation ID"); ident(value["task_id"],"task ID")
        kind=txt(value["kind"],"kind",max_bytes=1024)
        key=txt(value["idempotency_key"],"idempotency key",max_bytes=1024)
        description=txt(value["description"],"description")
        receipt=txt(value["receipt"],"positive exact receipt",max_bytes=8192)
        txt(value["source"],"independent receipt source",max_bytes=8192)
        actual=digest(dumps({"kind":kind,"idempotency_key":key,"description":description}).encode())
        if actual!=_hash(value["payload_sha256"],"payload SHA-256"):
            fail("RECEIPT_MISMATCH","Inventory payload identity mismatch")
        if opid in by_op or key in keyset:
            fail("INCOMPLETE_RESTORE_EVIDENCE","Ambiguous duplicate operation identity in evidence")
        by_op[opid]=value;keyset.add(key)
    # Full inventory must contain every known effect/intent and reservation.
    # Unknown or absent receipts block activation rather than becoming replayable.
    for row in c.execute("SELECT * FROM operations"):
        value=by_op.get(row["op_id"])
        if value is None:fail("INCOMPLETE_RESTORE_EVIDENCE","Known operation absent from authoritative inventory; exact reconciliation required")
        expected={"task_id":row["task"],"kind":row["kind"],"idempotency_key":row["idempotency_key"],"description":row["description"],"payload_sha256":row["payload_sha256"]}
        if any(value[k]!=v for k,v in expected.items()) or (row["state"]=="confirmed" and value["receipt"]!=row["receipt"]):
            fail("RECEIPT_MISMATCH","Inventory disagrees with known operation identity or confirmed receipt")
    for row in c.execute("SELECT * FROM restore_reservations"):
        value=by_op.get(row["op_id"])
        if value is None or any(value[k]!=row[k] for k in ("task_id","kind","idempotency_key","description","payload_sha256","receipt")):
            fail("INCOMPLETE_RESTORE_EVIDENCE","Prior restored operation reservation absent or mismatched")
    return by_op


def _fingerprint(c):
    # Bind approval to the exact relevant vault state, not just an inventory
    # digest. Exclude only the stage/approve audit records themselves.
    h=hashlib.sha256()
    for query in (
        "SELECT key,value FROM meta ORDER BY key",
        "SELECT id,state_epoch FROM tasks ORDER BY id",
        "SELECT * FROM operations ORDER BY op_id",
        "SELECT * FROM restore_reservations ORDER BY op_id",
        "SELECT * FROM restore_task_reviews ORDER BY task",
        "SELECT * FROM grants ORDER BY principal,scope,permission",
        "SELECT seq,action FROM audit WHERE action NOT IN ('restore/stage','restore/approve') ORDER BY seq",
    ):
        h.update(query.encode()+b'\0')
        for row in c.execute(query):h.update(dumps(list(row)).encode()+b'\n')
    return h.hexdigest()


def _preview(c, inventory):
    ops=inventory["operations"]
    known={r["op_id"]:r["state"] for r in c.execute("SELECT op_id,state FROM operations")}
    tasks={r[0] for r in c.execute("SELECT id FROM tasks")}
    touched={v["task_id"] for v in ops if v["task_id"] in tasks and known.get(v["op_id"])!="confirmed"}
    return {"inventory_count":len(ops),"known_unknown_resolved":sum(v=="unknown" for v in known.values()),
            "new_confirmed_receipts":sum(v["op_id"] not in known and v["task_id"] in tasks for v in ops),
            "missing_task_reservations":sum(v["op_id"] not in known and v["task_id"] not in tasks for v in ops),
            "task_reviews_required":sorted(touched),"external_authentication_verified_by_uam":False,
            "trust_boundary":"independently obtained authority inventory and stopped writers are owner/operator attested; UAM validates structure and exact identities only"}


def stage_inventory(store,inventory,inventory_sha256):
    """Offline owner intent to review exact externally obtained evidence.

    CLI verifies raw file digest from a separately trusted channel before call.
    The trusted Store boundary can accept only already-reviewed data.
    """
    _hash(inventory_sha256,"inventory SHA-256")
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        if not store._quarantine(c):fail("CONFLICT","Restore inventory is only staged while quarantined")
        _validate_inventory(c,inventory)
        generation=_meta(c,"restore_generation")
        if not generation:fail("RESTORE_SNAPSHOT_MISMATCH","No current bound restore generation")
        state=_fingerprint(c); plan_id=uuid.uuid4().hex
        plan_digest=digest(dumps({"plan_id":plan_id,"snapshot_sha256":inventory["snapshot_sha256"],"generation":generation,
            "inventory_sha256":inventory_sha256,"inventory":inventory,"state_fingerprint":state}).encode())
        c.execute("INSERT INTO restore_plans(id,digest,snapshot_sha256,generation,inventory_sha256,inventory,state_fingerprint,created_at) VALUES(?,?,?,?,?,?,?,?)",
            (plan_id,plan_digest,inventory["snapshot_sha256"],generation,inventory_sha256,dumps(inventory),state,now()))
        store._audit(c,"owner","restore/stage","owner",{"id":plan_id,"digest":plan_digest,"inventory_sha256":inventory_sha256,"source_id":inventory["source_id"],"watermark":inventory["watermark"]})
        result={"id":plan_id,"digest":plan_digest,"inventory_sha256":inventory_sha256,"approved":False,"quarantined":True,**_preview(c,inventory)}
        c.commit();return result


def _plan(c,a, *, explicit=False):
    keys(a,("id", "digest", "confirm") if explicit else ("id",))
    requested=ident(a["id"],"plan ID")
    plan=c.execute("SELECT * FROM restore_plans WHERE generation=? ORDER BY rowid DESC LIMIT 1",(_meta(c,"restore_generation"),)).fetchone()
    if plan is None:fail("NOT_FOUND_OR_DENIED","No plan for current restore generation")
    if plan["id"]!=requested:fail("STALE_RESTORE_PLAN","Only the latest staged evidence may be approved or activated")
    if explicit and (a["confirm"] is not True or _hash(a["digest"],"plan digest")!=plan["digest"]):
        fail("RESTORE_APPROVAL_MISMATCH","Explicit confirmation of exact staged plan digest required")
    inventory=json.loads(plan["inventory"])
    canonical=digest(dumps({"plan_id":plan["id"],"snapshot_sha256":plan["snapshot_sha256"],"generation":plan["generation"],
        "inventory_sha256":plan["inventory_sha256"],"inventory":inventory,"state_fingerprint":plan["state_fingerprint"]}).encode())
    if canonical!=plan["digest"] or _fingerprint(c)!=plan["state_fingerprint"]:
        fail("STALE_RESTORE_PLAN","Vault state or staged evidence changed; recollect/review exact inventory")
    _validate_inventory(c,inventory)
    return plan,inventory


def dispatch_restore(store,c,method,a):
    if not store._quarantine(c):fail("CONFLICT","Vault is not quarantined")
    plan,inventory=_plan(c,a,explicit=method!="restore/plan")
    summary=_preview(c,inventory)
    if method=="restore/plan":
        return {"id":plan["id"],"digest":plan["digest"],"inventory_sha256":plan["inventory_sha256"],"snapshot_sha256":plan["snapshot_sha256"],
            "source_id":inventory["source_id"],"watermark":inventory["watermark"],"observed_at":inventory["observed_at"],
            "approved":bool(plan["approved_at"]),**summary}
    if method=="restore/approve":
        c.execute("UPDATE restore_plans SET approved_at=? WHERE id=?",(now(),plan["id"]))
        store._audit(c,"owner","restore/approve","owner",{"id":plan["id"],"digest":plan["digest"],"explicit_owner_review":True})
        return {"id":plan["id"],"digest":plan["digest"],"approved":True,"quarantined":True,**summary}
    if not plan["approved_at"]:fail("RESTORE_APPROVAL_REQUIRED","Owner must approve the exact staged plan before activation")
    # Every external identity is reserved, even those whose task did not exist
    # at backup time. Positive matching receipts are imported for actual tasks.
    # No external action is dispatched and this is not physical exactly-once.
    for item in inventory["operations"]:
        existing=c.execute("SELECT * FROM operations WHERE op_id=?",(item["op_id"],)).fetchone()
        if not c.execute("SELECT 1 FROM restore_reservations WHERE op_id=?",(item["op_id"],)).fetchone():
            c.execute("INSERT INTO restore_reservations(op_id,task_id,kind,idempotency_key,description,payload_sha256,receipt,source,plan_digest) VALUES(?,?,?,?,?,?,?,?,?)",
                tuple(item[k] for k in OP_FIELDS)+(plan["digest"],))
        task=c.execute("SELECT * FROM tasks WHERE id=?",(item["task_id"],)).fetchone()
        if task is None or (existing is not None and existing["state"]=="confirmed"):
            continue
        stamp=now(); proof={"source":item["source"],"op_id":item["op_id"],"idempotency_key":item["idempotency_key"],"payload_sha256":item["payload_sha256"],"receipt":item["receipt"]}
        if existing is None:
            c.execute("""INSERT INTO operations(op_id,task,kind,idempotency_key,description,payload_sha256,state,receipt,proof,created_by,created_at,updated_at,confirmed_by)
                       VALUES(?,?,?,?,?,?,'confirmed',?,?, 'owner',?,?, 'owner')""",
                (item["op_id"],task["id"],item["kind"],item["idempotency_key"],item["description"],item["payload_sha256"],item["receipt"],dumps(proof),stamp,stamp))
        else:
            c.execute("UPDATE operations SET state='confirmed',receipt=?,proof=?,updated_at=?,confirmed_by='owner' WHERE op_id=?",(item["receipt"],dumps(proof),stamp,item["op_id"]))
        c.execute("INSERT OR REPLACE INTO restore_task_reviews VALUES(?,?)",(task["id"],plan["digest"]))
        store._event(c,"owner",task,"restore/external_receipt",{"op_id":item["op_id"],"proof":proof,"plan_digest":plan["digest"],"attestation":"owner-reviewed external inventory, not provider-verified by UAM"})
    if c.execute("SELECT 1 FROM operations WHERE state='unknown'").fetchone():
        fail("INCOMPLETE_RESTORE_EVIDENCE","Unknown intent remains; activation refused")
    revoked=c.execute("DELETE FROM grants").rowcount
    c.execute("UPDATE restore_plans SET activated_at=? WHERE id=?",(now(),plan["id"]))
    c.execute("UPDATE meta SET value='0' WHERE key='quarantine'")
    store._audit(c,"owner","restore/activate","owner",{"id":plan["id"],"digest":plan["digest"],"revoked_grants":revoked,"external_authentication_verified_by_uam":False})
    return {"id":plan["id"],"digest":plan["digest"],"activated":True,"quarantined":False,"grants_revoked":revoked,
            "grant_reissue_required":True,"dispatch_authorized":False,**summary}


def read_inventory(path,expected_sha256):
    _hash(expected_sha256,"inventory SHA-256")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)&0o077:
            fail("DENIED","Evidence must be a private regular file owned by the operator")
        raw=f.read(MAX_INVENTORY+1)
    if len(raw)>MAX_INVENTORY or digest(raw)!=expected_sha256:
        fail("RESTORE_EVIDENCE_MISMATCH","Inventory bytes disagree with separately trusted digest or exceed cap")
    def unique(pairs):
        out={}
        for k,v in pairs:
            if k in out:fail("INVALID_ARGUMENT","Duplicate JSON key")
            out[k]=v
        return out
    try:return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:fail("INVALID_ARGUMENT","Non-finite JSON value"))
    except (ValueError,UnicodeError,RecursionError):fail("INVALID_ARGUMENT","Invalid inventory JSON")


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sp=p.add_subparsers(dest="route",required=True)
    stage=sp.add_parser("stage",help="Stage independently obtained private inventory, before separate RPC owner approval")
    stage.add_argument("--root",required=True);stage.add_argument("--inventory",required=True);stage.add_argument("--expected-sha256",required=True)
    stage.add_argument("--authority-reviewed",action="store_true",required=True,help="Owner attests separately trusted current complete source, writers frozen, authentic digest from independent channel")
    args=p.parse_args(argv)
    try:
        from .server import _private_root
        root=_private_root(Path(args.root))
        data=read_inventory(args.inventory,args.expected_sha256)
        result=Store(root).stage_restore_inventory(data,args.expected_sha256)
        print(json.dumps({"ok":True,"result":result},ensure_ascii=False));return 0
    except StoreError as exc:
        print(json.dumps({"ok":False,"error":{"code":exc.code,"message":exc.message,"details":exc.details}},ensure_ascii=False));return 1
    except (OSError,ValueError,sqlite3.Error):
        print(json.dumps({"ok":False,"error":{"code":"RESTORE_STAGE_REFUSED","message":"Could not stage exact private evidence; vault remains quarantined"}}));return 1


if __name__=="__main__":raise SystemExit(main())
