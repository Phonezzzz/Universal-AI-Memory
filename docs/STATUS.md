# Current state and known limitations

## Scope

Core implementation: v0.2.0, source-only import from the verified original distribution including the three corrected independent-review findings (secret-like metadata exposure, corrupted event summary/projection, missing unknown-operation/active-task projections). This repo also documents the later isolated laboratory adaptation and provides an opt-in portable continuity-view example. Neither changes the original laboratory services nor claims new model integration.

What is implemented: curated memory, scoped access and proposals/review; versioned decisions and task epochs; search and artifact/effect records; backup/migration/quarantine; separate project/device/workspace journal, bounded observer, explicit owner intake, safe metadata events, local CLI/MCP, synthetic managed execution and trial kits.

## Evidence chronology

- Original cloud suite: 150 tests, 148 passed, 2 explicit AF_UNIX environment skips, 0 failures; independent adversarial review 16 passes after corrections.
- Original v0.2 distribution on a socket-capable Linux host: 150/150, including both live socket tests. Scoped CLI/MCP protocol worked; wrong identity and read-only append refused. Independent capture after observer restart reconciled changes with explicit gap record. This was a functional same-UID lab, not OS separation proof.
- One actual Codex → Antigravity interruption/recovery: independent 7/7 criteria, 24/24 tests, preserved baseline and interrupted work. See [anonymized report](../evidence/CODEX-ANTIGRAVITY.md). This is one live direction; the original planned multi-direction and blocked scenarios remain open.
- Re-run `scripts/check.sh --require-ipc` for current source evidence. Do not equate any previous test result with a different commit.

## Isolated dialogue archive candidate

`uam.dialogue_archive`: owner-only private SQLite, normalized JSON, selected single graph from ChatGPT export, selected/staged Codex JSONL message events, idempotent inbox scan, version history, scoped project/day/lexical recall, bounded exact reads and durable last scan. Coverage remains unknown. Synthetic fixture tests and real separately isolated synthetic CLI capture: Codex 4 and Antigravity 6 visible messages, exact repeat 0; [trial evidence](../evidence/DIALOGUE-ARCHIVE-REAL-CLI-TRIAL-2026-12-30.md). A separately authorized new-project native Codex CLI pilot now runs on the owner’s home computer. Initial live scan and timer succeeded; no new real project chat yet observed. See [pilot evidence](../evidence/CODEX-PROJECT-COLLECTOR-PILOT-2026-12-30.md). No ordinary ChatGPT capture, data sharing, hook installation, or agent MCP integration. See [dialogue archive](DIALOGUE_ARCHIVE.md).

## Unresolved

- Secure distinct-UID service/client/evaluator and host OS lifecycle, actual native hooks, full multi-client/multi-model and blocked-case verification, power-loss, storage/retention and authenticated/encrypted off-host backup are not fully qualified.
- A local journal reconstructs current observable state and registered assignment, not unknown chat intent, hidden model reasoning, invisible reads, every transient change, or a complete activity history. A clean reconciliation does not erase historical gaps.
- Direct scoped online read is authoritative for the local store at its epoch. Offline projection/packet is only a bounded previous view; it can be stale or tampered with and cannot transfer authorization, prove a live observer, or authorize effects.
- Recognizable credential patterns are defense in depth, not guaranteed redaction. Scope cannot retract a previous disclosure. No production personal data is provided here.
- Restore requires independent complete fresh external evidence and explicit approval (not successful integrity alone); arbitrary effects cannot be made exactly-once by new IDs. Unknown remains blocked.
- Linux/openat2/FTS5 required; no broad cross-platform, remote executor, Agent Network, HA, automatic sync, external model API or live autonomous discussion collection qualified.
- Old [LIMITATIONS](LIMITATIONS.md) and prior evidence are retained as historical base; where they say live test had not been done, the above chronology supersedes that status only.

Experimental local Work hook adapter in [Dialogue archive](DIALOGUE_ARCHIVE.md). Synthetic event tests only. No desktop profile or cloud hook configured.
