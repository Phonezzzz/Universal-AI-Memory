# Current architecture — v0.2 core

The implementation has two independent authorities on one local Linux host. Separation is intentional: task observations are not durable owner knowledge until explicitly curated.

```mermaid
flowchart LR
  O[Owner / launcher] --> M[UAM admin / scoped API]
  O --> J[Project Journal task intake]
  A[Agent client] --> C[Scoped CLI or MCP]
  C --> M
  C --> J
  W[Registered workspace] --> S[Independent observer]
  S --> J
  H[Optional bounded hooks] --> J
  X[Owner-approved managed argv] --> J
  M --> D[(Private memory SQLite)]
  J --> E[(Private project journal SQLite)]
  M --> P[Scoped portable packet]
  J --> V[Optional scoped recovery view]
  D --> B[Private verified backup / quarantine]
```

- **UAM:** `uam/store.py` transactional knowledge and immutable artifacts, project ACL, task epoch and operation receipts, FTS5 lexical retrieval. `uam/server.py` bounded AF_UNIX bearer RPC. `uam/backup.py`, `uam/migrations.py`, `uam/recovery.py` handle verified backup, v1→v2 migration and explicit quarantine-release workflow. Markdown/JSON are views, not independent authority. `docs/V02-MEMORY.md` supersedes old release notes on decision dependencies/versioned restore.
- **Journal:** `journal/store.py` local event chain, stable sequence, task intake, privacy/attribution, projection integrity, unknown operation records and scoped reads; `journal/observer.py` independently reconciles metadata/hash snapshots of a specific workspace using bounded safe Linux path traversal; `journal/privacy.py` excludes sensitive paths/content and tracks the approved ignore policy. Raw source, shell args and output are not captured by default. Local journal is outside monitored workspace.
- **Client integration:** `journal/cli.py`, `journal/rpc.py`, `journal/mcp.py` expose scoped methods; optional hooks are *asserted* metadata. Managed local execution in `journal/execution.py` is an explicit, exact allowlisted argv workflow, not a general shell or sandbox. No remote transport, sync, user accounts or Agent Network in MVP.
- **Recovery:** the next agent opens the same registered workspace, reads active task/cursors/gap/unknowns from scoped recover, checks actual files and tests, then chooses a next safe step. A workflow with no registered assignment yields unknown/ambiguous, not invented intent. A completed scan reconciles current state, not all intermediate writes between polls. Cursor freshness and task truth must be distinguished from proof of the effect.

See [security](SECURITY.md), [journal privacy](JOURNAL_PRIVACY.md), [journal contracts](LOCAL_PROJECT_JOURNAL.md) and [memory v0.2](V02-MEMORY.md). No current implementation captures complete intellectual discussion history; see the separately marked [research proposal](research/INTELLECTUAL-CONTINUITY.md).
