"""Private offline snapshot and quarantined restore for the UAM SQLite MVP.

A backup is *not* a portable disclosure-safe context packet. It contains the
whole database (all scopes, including embedded original artifacts). Protect
the bundle as sensitive data. The manifest detects corruption, not forgery;
verify an authenticated external manifest/backup medium separately.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DB = "state.sqlite3"
MANIFEST = "manifest.json"
FORMAT = "uam.sqlite-backup.v1"
SCHEMA_VERSION = 2
SUPPORTED_SCHEMA_VERSIONS = {1, 2}
CHUNK = 1024 * 1024
MAX_MANIFEST = 32 * 1024
HASH = re.compile(r"[0-9a-f]{64}\Z")
REQUIRED_TABLES = frozenset({"meta", "artifacts", "operations", "grants"})


class BackupError(ValueError):
    """No successful backup/restore claim was established."""


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _non_symlink_directory(path: Path) -> None:
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise BackupError("directory missing or inaccessible") from exc
    if not stat.S_ISDIR(mode):
        raise BackupError("expected a real, non-symlink directory")


def _regular(path: Path) -> None:
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise BackupError("database file missing or inaccessible") from exc
    if not stat.S_ISREG(mode):
        raise BackupError("expected a regular non-symlink database file")


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _path_not_exists(path: Path) -> None:
    # Path.exists() follows links and returns False for dangling symlinks.
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise BackupError("destination already exists; refusing overwrite")


def _sha_size(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _canonical_json(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


@contextmanager
def _exclusive_file(path: Path) -> Iterator[Any]:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        yield stream
        stream.flush()
        os.fsync(stream.fileno())


@contextmanager
def _stage(destination: Path) -> Iterator[Path]:
    """Build privately under the same filesystem; never remove a final path."""
    _non_symlink_directory(destination.parent)
    _path_not_exists(destination)
    stage = Path(tempfile.mkdtemp(prefix=".uam-stage-", dir=destination.parent))
    try:
        stage.chmod(0o700)
        yield stage
    finally:
        # After publication the staging name no longer exists. Never remove dest.
        if stage.exists():
            shutil.rmtree(stage)


def _publish(stage: Path, destination: Path) -> None:
    """Atomic no-clobber directory publication (Linux renameat2)."""
    _path_not_exists(destination)
    _sync(stage)
    # POSIX rename() can replace an existing empty destination directory.
    # Linux RENAME_NOREPLACE prevents this even against a concurrent creator.
    # Do not silently downgrade if the kernel/filesystem lacks support.
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError as exc:
        raise BackupError("atomic no-replace directory rename is unavailable") from exc
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    parent_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if rename(parent_fd, os.fsencode(stage.name), parent_fd,
                  os.fsencode(destination.name), 1) != 0:
            error = ctypes.get_errno()
            if error == errno.EEXIST:
                raise BackupError("destination already exists; refusing overwrite")
            raise BackupError("atomic no-replace publication failed") from OSError(error, os.strerror(error))
        try:
            os.fsync(parent_fd)
        except OSError as exc:
            raise BackupError("bundle was published; directory durability uncertain; inspect destination before retry") from exc
    finally:
        os.close(parent_fd)


def _readonly(path: Path) -> sqlite3.Connection:
    _regular(path)
    c = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        c.execute("PRAGMA query_only=ON")
        c.execute("PRAGMA trusted_schema=OFF")
        c.execute("PRAGMA foreign_keys=ON")
    except BaseException:
        c.close()
        raise
    return c


def _schema_digest(c: sqlite3.Connection) -> str:
    rows = c.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema "
        "WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name"
    ).fetchall()
    return hashlib.sha256(_canonical_json(rows)).hexdigest()


def _trusted_schema_digest(version: int = SCHEMA_VERSION) -> str:
    """Obtain exact implementation DDL, supporting original v1 snapshots."""
    from .store import SCHEMA_V1, SCHEMA
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise BackupError("unsupported schema version")
    with tempfile.TemporaryDirectory(prefix="uam-schema-") as temp:
        path=Path(temp)/DB
        c=sqlite3.connect(path)
        try:
            c.executescript(SCHEMA_V1 if version==1 else SCHEMA)
            if c.execute("PRAGMA user_version").fetchone()!=(version,):
                raise BackupError("local implementation schema version mismatch")
            return _schema_digest(c)
        finally:
            c.close()


def _verify_semantic_metadata(c: sqlite3.Connection) -> None:
    """Supplement SQLite structural checks with the v1 application invariants."""
    if c.execute(
        """SELECT t.id FROM tasks t LEFT JOIN events e ON e.task=t.id
           GROUP BY t.id,t.state_epoch
           HAVING count(e.seq) != t.state_epoch
               OR count(DISTINCT e.state_epoch) != t.state_epoch
               OR min(e.state_epoch) != 1
               OR max(e.state_epoch) != t.state_epoch LIMIT 1"""
    ).fetchone() is not None:
        raise BackupError("task event epochs are inconsistent")
    for row in c.execute("SELECT criteria,limits,blockers FROM tasks"):
        for encoded in row:
            try:
                value = json.loads(encoded)
            except (TypeError, ValueError) as exc:
                raise BackupError("invalid mandatory task-card data") from exc
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise BackupError("invalid mandatory task-card data")
    # Scopes are polymorphic (owner or existing project), not plain FK columns.
    for table in ("grants", "knowledge"):
        if c.execute(
            f"SELECT 1 FROM {table} WHERE scope != 'owner' "
            "AND scope NOT IN (SELECT id FROM projects) LIMIT 1"
        ).fetchone() is not None:
            raise BackupError("invalid scope reference")
    # Check receipt identity and payload fingerprint; this authenticates neither
    # a real external destination nor the identity of the original observer.
    for op_id, kind, key, description, digest, state, receipt, raw_proof in c.execute(
        "SELECT op_id,kind,idempotency_key,description,payload_sha256,state,receipt,proof FROM operations"
    ):
        expected_digest = hashlib.sha256(_canonical_json({
            "kind": kind, "idempotency_key": key, "description": description
        })).hexdigest()
        if digest != expected_digest:
            raise BackupError("operation payload digest mismatch")
        if state == "confirmed":
            try:
                proof = json.loads(raw_proof)
            except (ValueError, TypeError) as exc:
                raise BackupError("invalid operation receipt proof") from exc
            expected = {"op_id": op_id, "idempotency_key": key,
                        "payload_sha256": digest, "receipt": receipt}
            if (not isinstance(proof, dict) or set(proof) != set(expected) | {"source"}
                    or not isinstance(proof["source"], str) or not proof["source"].strip()
                    or any(proof[k] != v for k, v in expected.items())):
                raise BackupError("operation receipt proof identity mismatch")
    # An otherwise structurally valid DB with missing/foreign FTS rows can
    # silently lose accepted facts during retrieval. Compare materialized rows
    # with the authoritative accepted records, including duplicate count.
    if (c.execute("SELECT count(*) FROM knowledge_fts").fetchone()[0] !=
            c.execute("SELECT count(*) FROM knowledge WHERE status='accepted'").fetchone()[0]
            or c.execute(
                """SELECT id,title,text FROM knowledge_fts
                   EXCEPT SELECT id,title,text FROM knowledge WHERE status='accepted' LIMIT 1"""
            ).fetchone() is not None
            or c.execute(
                """SELECT id,title,text FROM knowledge WHERE status='accepted'
                   EXCEPT SELECT id,title,text FROM knowledge_fts LIMIT 1"""
            ).fetchone() is not None):
        raise BackupError("knowledge index disagrees with accepted records")


def _verify_v2_metadata(c: sqlite3.Connection) -> None:
    """Detect loss/tampering of dependency and restore safety evidence.

    This is consistency checking, not cryptographic source authentication.
    """
    # The current dependency bindings and pending restore-review markers must
    # agree with authoritative task events, not just foreign-key validity.
    for task,project in c.execute("SELECT id,project FROM tasks"):
        event=c.execute("SELECT body FROM events WHERE task=? AND kind IN ('task/create','task/dependencies/set') ORDER BY seq DESC LIMIT 1",(task,)).fetchone()
        try:
            ids=json.loads(event[0]).get("decision_ids",[])
            if not isinstance(ids,list) or not all(isinstance(v,str) for v in ids) or len(set(ids))!=len(ids):raise ValueError()
        except (ValueError,TypeError,AttributeError,IndexError) as exc:raise BackupError("invalid task dependency evidence") from exc
        refs=c.execute("SELECT k.id,k.scope,k.kind,k.status FROM task_dependencies d JOIN knowledge k ON k.id=d.knowledge_id WHERE d.task=? ORDER BY k.id",(task,)).fetchall()
        if [r[0] for r in refs]!=sorted(ids) or any(r[1]!=project or r[2]!="decision" or r[3] not in {"accepted","superseded"} for r in refs):
            raise BackupError("task dependency bindings disagree with authoritative events")
        latest=c.execute("SELECT kind,body FROM events WHERE task=? AND kind IN ('restore/external_receipt','task/restore-review') ORDER BY seq DESC LIMIT 1",(task,)).fetchone()
        marker=c.execute("SELECT plan_digest FROM restore_task_reviews WHERE task=?",(task,)).fetchone()
        expected=None
        if latest and latest[0]=="restore/external_receipt":
            try:expected=json.loads(latest[1])["plan_digest"]
            except (TypeError,ValueError,KeyError) as exc:raise BackupError("invalid pending restore evidence") from exc
        if (marker[0] if marker else None)!=expected:raise BackupError("pending task restore review disagrees with authoritative events")
    # Activated external inventories form the durable reservation ledger.
    # Validate canonical plan digest, exact operation payloads and completeness
    # of reservations, including effects whose task was absent at backup time.
    from .recovery import FORMAT as INVENTORY_FORMAT,COVERAGE,OP_FIELDS
    activated={}; expected_ops={}
    for row in c.execute("SELECT id,digest,snapshot_sha256,generation,inventory_sha256,inventory,state_fingerprint,approved_at,activated_at FROM restore_plans ORDER BY rowid"):
        ident,plan_hash,snapshot,generation,file_hash,raw,state,approval,activation=row
        try:
            inv=json.loads(raw)
            if (not all(isinstance(v,str) and HASH.fullmatch(v) for v in (plan_hash,snapshot,file_hash,state))
                or not isinstance(inv,dict) or inv.get("format")!=INVENTORY_FORMAT or inv.get("coverage")!=COVERAGE
                or inv.get("snapshot_sha256")!=snapshot or inv.get("writers_frozen") is not True or inv.get("old_instance_disabled") is not True
                or not isinstance(inv.get("operations"),list)):
                raise ValueError()
            expected=hashlib.sha256(_canonical_json({"plan_id":ident,"snapshot_sha256":snapshot,"generation":generation,
                          "inventory_sha256":file_hash,"inventory":inv,"state_fingerprint":state})).hexdigest()
            if expected!=plan_hash or (activation and not approval):raise ValueError()
            values={}; keys_seen=set()
            for item in inv["operations"]:
                if not isinstance(item,dict) or set(item)!=set(OP_FIELDS) or not all(isinstance(x,str) and x for x in item.values()):raise ValueError()
                if item["op_id"] in values or item["idempotency_key"] in keys_seen:raise ValueError()
                payload=hashlib.sha256(_canonical_json({"kind":item["kind"],"idempotency_key":item["idempotency_key"],"description":item["description"]})).hexdigest()
                if payload!=item["payload_sha256"]:raise ValueError()
                values[item["op_id"]]=item;keys_seen.add(item["idempotency_key"])
            if activation:
                activated[plan_hash]=values
                for opid,item in values.items():
                    old=expected_ops.setdefault(opid,item)
                    # Source label can differ on later independently reviewed
                    # readback, but identity and receipt cannot change.
                    if any(old[k]!=item[k] for k in OP_FIELDS if k!="source"):raise ValueError()
        except (TypeError,ValueError,KeyError,AttributeError) as exc:raise BackupError("restore plan integrity mismatch") from exc
    reservations={}
    for row in c.execute("SELECT op_id,task_id,kind,idempotency_key,description,payload_sha256,receipt,source,plan_digest FROM restore_reservations"):
        item=dict(zip(OP_FIELDS,row[:8])); plan=row[8]; opid=item["op_id"]
        if plan not in activated or activated[plan].get(opid)!=item:raise BackupError("restored operation reservation not tied to activated evidence")
        reservations[opid]=item
        known=c.execute("SELECT task,kind,idempotency_key,description,payload_sha256,receipt,state FROM operations WHERE op_id=?",(opid,)).fetchone()
        if known and tuple(known)!=(item["task_id"],item["kind"],item["idempotency_key"],item["description"],item["payload_sha256"],item["receipt"],"confirmed"):
            raise BackupError("restored reservation disagrees with ordinary confirmed operation")
    if set(reservations)!=set(expected_ops):raise BackupError("restored operation reservations are incomplete")
    if any(row[0] not in activated for row in c.execute("SELECT plan_digest FROM restore_task_reviews")):
        raise BackupError("pending task review not tied to activated evidence")


def _database_metadata(path: Path, *, expected_schema: str | None = None) -> dict[str, Any]:
    """Check actual SQLite integrity and all embedded immutable artifact bytes."""
    c = _readonly(path)
    try:
        version=c.execute("PRAGMA user_version").fetchone()[0]
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            raise BackupError("unsupported schema version")
        schema = _schema_digest(c)
        if expected_schema is None:
            expected_schema = _trusted_schema_digest(version)
        if schema != expected_schema:
            raise BackupError("database schema does not match this MVP version")
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        if not REQUIRED_TABLES <= tables:
            raise BackupError("required database tables missing")
        if c.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise BackupError("SQLite integrity check failed")
        if c.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise BackupError("database contains broken references")
        quarantine = c.execute("SELECT value FROM meta WHERE key='quarantine'").fetchall()
        if quarantine not in [[("0",)], [("1",)]]:
            raise BackupError("missing or invalid quarantine state")
        artifacts = 0
        for digest, data, size in c.execute("SELECT sha256,data,bytes FROM artifacts"):
            if (not isinstance(digest, str) or not HASH.fullmatch(digest)
                    or not isinstance(data, bytes) or type(size) is not int
                    or len(data) != size or hashlib.sha256(data).hexdigest() != digest):
                raise BackupError("embedded artifact hash or length mismatch")
            artifacts += 1
        _verify_semantic_metadata(c)
        if version>=2:_verify_v2_metadata(c)
        operations = c.execute("SELECT count(*) FROM operations").fetchone()[0]
        unknown = c.execute("SELECT count(*) FROM operations WHERE state='unknown'").fetchone()[0]
        grants = c.execute("SELECT count(*) FROM grants").fetchone()[0]
        return {
            "schema": {"user_version": version, "sha256": schema},
            "counts": {"artifacts": artifacts, "operations": operations,
                       "unknown_operations": unknown, "grants": grants},
            "quarantined": quarantine == [("1",)],
        }
    finally:
        c.close()


def _no_sidecars(path: Path) -> None:
    if {p.name for p in path.iterdir()} != {DB, MANIFEST}:
        raise BackupError("bundle must contain exactly a database and manifest")


def _manifest(path: Path, created_at: str, *, expected_schema: str | None = None) -> dict[str, Any]:
    info = _database_metadata(path, expected_schema=expected_schema)
    digest, size = _sha_size(path)
    return {
        "format": FORMAT,
        "created_at": created_at,
        "database": {"name": DB, "sha256": digest, "bytes": size},
        **info,
    }


def _write_manifest(path: Path, data: dict[str, Any]) -> None:
    with _exclusive_file(path) as output:
        output.write(_canonical_json(data) + b"\n")


def _safe_member(directory_fd: int, name: str) -> Any:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BackupError("bundle member must be a regular non-symlink file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _parse_manifest(raw: bytes) -> dict[str, Any]:
    def unique_keys(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in items:
            if key in out:
                raise BackupError("duplicate key in manifest")
            out[key] = value
        return out

    try:
        value = json.loads(raw, object_pairs_hook=unique_keys)
        if not isinstance(value, dict) or set(value) != {
            "format", "created_at", "database", "schema", "counts", "quarantined"
        }:
            raise BackupError("invalid manifest fields")
        created_at = datetime.fromisoformat(value["created_at"])
        if created_at.tzinfo is None or created_at.utcoffset() != timezone.utc.utcoffset(created_at):
            raise BackupError("invalid manifest timestamp")
        db = value["database"]
        schema = value["schema"]
        counts = value["counts"]
        if (value["format"] != FORMAT or not isinstance(db, dict)
                or set(db) != {"name", "sha256", "bytes"} or db["name"] != DB
                or not isinstance(db["sha256"], str) or not HASH.fullmatch(db["sha256"])
                or type(db["bytes"]) is not int or db["bytes"] <= 0
                or not isinstance(schema, dict) or set(schema) != {"user_version", "sha256"}
                or type(schema["user_version"]) is not int
                or schema["user_version"] not in SUPPORTED_SCHEMA_VERSIONS
                or not isinstance(schema["sha256"], str) or not HASH.fullmatch(schema["sha256"])
                or not isinstance(counts, dict) or set(counts) != {
                    "artifacts", "operations", "unknown_operations", "grants"}
                or any(type(n) is not int or n < 0 for n in counts.values())
                or counts["unknown_operations"] > counts["operations"]
                or type(value["quarantined"]) is not bool):
            raise BackupError("invalid manifest values")
        return value
    except (ValueError, KeyError, TypeError, UnicodeError) as exc:
        raise BackupError("malformed or unsupported manifest") from exc


def _copy_verified_bundle(source: Path, stage: Path) -> dict[str, Any]:
    """Copy exact opened bytes, then validate the copy; source never mutated."""
    _non_symlink_directory(source)
    directory_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if set(os.listdir(directory_fd)) != {DB, MANIFEST}:
            raise BackupError("bundle must contain exactly a database and manifest")
        with _safe_member(directory_fd, MANIFEST) as stream:
            raw = stream.read(MAX_MANIFEST + 1)
        if len(raw) > MAX_MANIFEST:
            raise BackupError("manifest is too large")
        declared = _parse_manifest(raw)
        digest = hashlib.sha256()
        size = 0
        with _safe_member(directory_fd, DB) as stream, _exclusive_file(stage / DB) as output:
            while chunk := stream.read(CHUNK):
                size += len(chunk)
                if size > declared["database"]["bytes"]:
                    raise BackupError("database exceeds declared size")
                digest.update(chunk)
                output.write(chunk)
        if (digest.hexdigest() != declared["database"]["sha256"]
                or size != declared["database"]["bytes"]):
            raise BackupError("database byte hash or length does not match manifest")
    finally:
        os.close(directory_fd)
    actual = _manifest(stage / DB, declared["created_at"])
    if actual != declared:
        raise BackupError("manifest metadata does not match database")
    return declared


def create_backup(root: str | Path, destination: str | Path) -> dict[str, Any]:
    """Create a consistent SQLite snapshot, isolated from live commits.

    Only state.sqlite3 is read via SQLite. Auth/token files, live journals and
    derived Markdown are not copied; referenced immutable artifacts are BLOBs
    inside this snapshot. The final destination must not exist.
    """
    root, destination = Path(root), Path(destination).absolute()
    try:
        _non_symlink_directory(root)
        _regular(root / DB)
        with _stage(destination) as stage:
            db_path = stage / DB
            # Make the private file before SQLite opens it.
            with _exclusive_file(db_path):
                pass
            source = _readonly(root / DB)
            try:
                target = sqlite3.connect(db_path, timeout=5)
                try:
                    deadline = time.monotonic() + 120.0

                    def progress(_status: int, _remaining: int, _total: int) -> None:
                        if time.monotonic() > deadline:
                            raise BackupError("snapshot timed out; retry when the writer is less busy")

                    source.backup(target, pages=128, progress=progress, sleep=0.025)
                    if target.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                        raise BackupError("snapshot could not be made self-contained")
                    target.commit()
                finally:
                    target.close()
            finally:
                source.close()
            _sync(db_path)
            info = _manifest(db_path, _utc())
            _write_manifest(stage / MANIFEST, info)
            _no_sidecars(stage)
            _publish(stage, destination)
            return {"status": "backup_verified", "manifest": info}
    except BackupError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise BackupError("backup failed; no verified snapshot claim") from exc


def verify_backup(source: str | Path) -> dict[str, Any]:
    """Check a staged copy. Requires temporary space for a full DB duplicate."""
    try:
        with tempfile.TemporaryDirectory(prefix="uam-verify-") as temp:
            info = _copy_verified_bundle(Path(source), Path(temp))
            return {"status": "backup_verified", "manifest": info,
                    "authenticated": False}
    except BackupError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise BackupError("backup verification failed") from exc


def restore_backup(source: str | Path, destination: str | Path) -> dict[str, Any]:
    """Restore only to a new private root, under unconditional quarantine.

    No automatic release: a snapshot may predate external effects and intent.
    Historical grants and auth are absent. New intents remain blocked until
    separately staged authoritative inventory evidence and explicit approval.
    """
    from .store import Store

    destination = Path(destination).absolute()
    try:
        with _stage(destination) as stage:
            source_info = _copy_verified_bundle(Path(source), stage)
            # Prepare restore against the already-verified snapshot; never
            # expose a root containing stale grants with quarantine still off.
            if source_info["schema"]["user_version"]==1:
                from .migrations import migrate_database
                migrate_database(stage/DB, revoke_grants=False)
            Store(stage).prepare_restore(snapshot_sha256=source_info["database"]["sha256"])
            restored = _database_metadata(stage / DB)
            if not restored["quarantined"] or restored["counts"]["grants"] != 0:
                raise BackupError("quarantine or grant invalidation did not take effect")
            if {p.name for p in stage.iterdir()} != {DB}:
                raise BackupError("unexpected files in restored root")
            _sync(stage / DB)
            _publish(stage, destination)
            return {
                "status": "restored_quarantined",
                "quarantined": True,
                "automatic_operation_intents": False,
                "release_supported": False,  # obsolete free-text route remains unsupported
                "controlled_activation_supported": True,
                "source_schema_version": source_info["schema"]["user_version"],
                "historical_grants_revoked": source_info["counts"]["grants"],
                "known_unknown_operations": restored["counts"]["unknown_operations"],
                "snapshot_sha256": source_info["database"]["sha256"],
                "external_completeness_verified": False,
            }
    except BackupError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise BackupError("restore failed; no verified recovered root claim") from exc
