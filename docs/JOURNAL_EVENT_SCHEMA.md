# Local Project Journal event schema v1 (product 0.2.0)

Authority: `journal/store.py::SCHEMA`, `docs/JOURNAL_SCHEMA.sql`, and actual route validators. This describes the wire/output projection, not permission to insert arbitrary observed events. The journal's database schema is independently versioned from UAM's database schema v2.

Example safe **observed** event (illustrative values, no real data):

```json
{
  "schema_version": 1,
  "sequence": 42,
  "seq": 42,
  "event_id": "synthetic-event-id",
  "timestamp": "2026-12-28T12:00:00+00:00",
  "project_id": "demo",
  "workspace_id": "ws",
  "device_id": "test-device",
  "journal_id": "journal-demo",
  "task_id": null,
  "session_id": "observer-demo",
  "agent_id": null,
  "operation_id": "scan-id",
  "parent_event_id": null,
  "event_type": "FILE_MODIFIED",
  "source": "filesystem",
  "attribution": "observed",
  "status": "completed",
  "summary": "Allowed file state changed",
  "details": {"path": "example.txt", "old_size": 10, "new_size": 12},
  "artifact_refs": [],
  "state_epoch": 42,
  "privacy_class": "project",
  "event_hash": "<64 hex SHA-256>"
}
```

Owner projection also includes previous hash; ordinary scoped client projection omits it. Canonical encoding + sequence/event hash and retained dedup guard detect tested local corruption, not signed proof of the OS administrator. `sequence` is monotonic local order; UTC timestamp only display/filter. `event_id` unique; same ID+same payload returns duplicate, changed payload typed conflict. Scope identity from registered DB binding, never caller supplied. A stale snapshot writer with `expected_epoch` mismatch must reread; reconcile commits event + snapshot atomically. Partial scans cannot infer deletion. Retention boundary records what was pruned; no silent inference of absent events.

## Families and trust

- `JOURNAL_INITIALIZED`, `SESSION_STARTED/STOPPED`, `OBSERVATION_GAP`, `SNAPSHOT_RECONCILED`, privacy tombstone and retention markers: local system/observer, complete/unknown and evidence boundary. No repeat identical gap flood.
- `FILE_DISCOVERED`, `FILE_CREATED`, `FILE_MODIFIED`, `FILE_METADATA_CHANGED`, `FILE_REMOVED`, `FILE_RENAMED`: observed or reconciled permitted stable metadata; not proof of actor or exact physical action. Remove signifies absent from allowed complete snapshot, not certain deletion vs exclusion. Rename is only reported for uniquely matched inode+digest; uncertain becomes separate changes.
- `GIT_STATE_CHANGED`: local safe `.git` metadata observation; no inferred command/hook. Unknown dirty state possible.
- `TASK_REGISTERED`, `TASK_REQUIREMENTS_CHANGED`, owner record events: explicit owner intake/attestation; active task and current version retained. No inferred task from files.
- Managed execution intent/end: trusted local explicit runner, durable START/unknown followed by observed process result, receipt may remain unknown after crash, no automatic dispatch retry. Does not prove external side effect.
- Optional client/lifecycle observation: caller `agent_id` from authenticated principal, normalized source `client`, attribution `agent_asserted`, allowed metadata only; cannot publish authoritative file/Git/managed/owner task events. A write permission never implies read of private events.

`details` is bounded allowlisted metadata; no raw stdout/stderr/commands, raw file contents, hidden reasoning, prompts, arbitrary nested payloads, creds or secrets. `artifact_refs` are scoped references, not copying file bytes. Sensitive classifications and paths are filtered before storage and response. Unknown values stay explicit null/unknown rather than guessed. Local journal project ACL does not replace OS isolation, external approval, or disclosure permission to a cloud model.

Schema evolution: new event types/version require reviewed compatible validators and migration with exact preserved source evidence. Do not silently reinterpret existing event status or change identity. Future execution Node may send versioned proposals through an explicitly authenticated adapter (not implemented). Future Agent Network may reference journal IDs/allowed scoped evidence but does not own authoritative filesystem state.
