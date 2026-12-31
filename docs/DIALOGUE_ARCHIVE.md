# Dialogue archive — isolated source adapter MVP

Status: implementation in an isolated branch; synthetic inputs only, including real CLI sessions on an isolated test directory. This component is inside the UAM project, but is a separate **Owner-operated** local store. It does not change curated memory, existing journal, service processes, access grants, or publishing to Agent-Workspace. No model or network call. No automatic extraction of facts/decisions or promotion of old text into instructions. Do not expose this owner CLI/database to ordinary agents or an existing MCP server. Not a production collector. Two real synthetic CLI paths have been qualified; broader acquisition and disclosure still require explicit permission and qualification.

## Why a common vault

An owner can use different applications/devices and later ask for discussion by agent, local date or project. Store each text revision once within its source namespace `project/provider/account/agent`, preserving conversation/message IDs, role, time and the parent reference. An adapter is only an input transport: whether JSON export, supported agent event stream, or local authorized transcript, it feeds the same format. Agent-specific private memory remains independent. Raw archive is never sent to GitHub. Date and lexical lookup are deterministic; a strong agent can analyze selected text on demand. A semantic index is optional, not implemented in the MVP.

The local query returns bounded previews, provenance (scope + conversation + message + content revision), explicit `coverage: unknown`, and `next_offset`/`epoch`. `latest_observed` is only evidence from the unique latest *provided* snapshot by source version. Equal source versions with different snapshots are conflicts; absent from a newer view is not proof of deletion. An unknown source version prevents current-state inference. Old text is retained, no silent replacement. Scope is an owner-assigned label, not authentication or proof that content was written by that agent. Entire selected snapshot validated before a single SQLite transaction; interrupted import either commits or rolls back. Repeated identical imports do not add records. `status` records the most recent inbox scan and failures; this is not a coverage proof. In particular, zero records or scan completion does not mean there were no conversations. Reader and writer share one private OS UID and must not be delegated to another agent.

## Run the synthetic example (no real data)

Linux, Python 3.12 stdlib; SQLite JSON functions; time zone database. Use private 0700 directories outside every Git checkout. Do not use any existing UAM state directory; do not upload contents of the vault or inbox. Example scope below is fictional. Secure input files in the staged inbox require regular file, 0600, owned by current UID, one link, no followed symlinks. `scan` refuses a changing file, reports failed input without source text, and limits each pass to 1000 input files. Repeated scan of a designated inbox is deterministic and does not require the user to repeatedly submit individual messages.

```sh
umask 077
LAB=$(mktemp -d)
mkdir "$LAB/vault" "$LAB/inbox"
# Source adapter would produce this input atomically in its explicitly approved inbox.
cat > "$LAB/inbox/example.json" <<'JSON'
{"schema_version":1,"conversation_id":"fixture-thread","source_version":"2026-12-30T00:00:00Z","omitted":0,"messages":[{"id":"fixture-1","role":"user","created_at":"2026-12-29T22:30:00Z","text":"Synthetic project question","parent":null}]}
JSON
python3 -m uam.dialogue_archive --root "$LAB/vault" --project demo --provider fixture --account fixture --agent muse scan --inbox "$LAB/inbox"
# Repeat same scan: duplicate snapshot and zero new revisions.
python3 -m uam.dialogue_archive --root "$LAB/vault" --project demo --provider fixture --account fixture --agent muse scan --inbox "$LAB/inbox"
python3 -m uam.dialogue_archive --root "$LAB/vault" --project demo day 2026-12-30 --all-agents
printf 'project question' | python3 -m uam.dialogue_archive --root "$LAB/vault" --project demo search --all-agents --stdin
python3 -m uam.dialogue_archive --root "$LAB/vault" --project demo --provider fixture --account fixture --agent muse status
```

All reads through this CLI are owner-only. Use an item's full scope, conversation ID, message ID, revision digest and the `read` subcommand to retrieve a bounded original text window. Page by the returned offset and epoch; if the archive has changed, restart the query. A later scoped UAM adapter must enforce recipient/project/agent access and review what content is safe to disclose to that recipient. No authority for a new action is conferred by retrieved conversations.

## Adapters and producer contract

- Normalized schema v1 above: one conversation snapshot, required message ID, role `user` or visibly delivered `assistant`, RFC3339/UTC timestamp, text, optional parent, optional source version (null means order unknown), counts of omitted content. Do not create invented timestamps or IDs. Source version is metadata, not trusted evidence of the full account state. A stable source provider/agent namespace and unique conversation ID must be chosen by the owner at configuration time. For source formats lacking stable IDs, report uncertainty.
- `import --chatgpt --conversation <selected-id>` consumes a single selected JSON graph, or selects **exactly one** matching graph from an already-authorized exported JSON list on stdin. The normalizer filters visible user/assistant text and counts other non-null nodes as omitted, including system/tool/analysis, non-text, missing timestamps, or unsupported recipient. Multiple visible branches are kept. No network, ZIP processing or hidden-data collection. A selected graph can be fed by conservative `scan --chatgpt` from a private inbox (one graph per JSON file); a multi-conversation export must use explicit exact selection. Parsing a graph is not proof of either system-wide completeness or current support from the provider. No live ChatGPT account has been accessed for capture.
- `import --codex-events --conversation <selected-id>` accepts an owner-provided JSONL copy via stdin and recognizes legacy user/agent message events and Codex 0.164.0 visible completed UserMessage/AgentMessage items; other event types counted omitted, no response-item prompt context, internal tool payloads or reasoning. `scan --codex-events` periodically reads explicitly staged JSONL copies in a private inbox; native session ID if present (explicit selection must match); fallback filename stem only when metadata is absent, line-number identity for legacy append-only records; stable turn/item IDs for newer schema. In absence of authoritative source versions, current revision remains unknown. Partial/broken JSONL rejects the file rather than guessing; updated append-only copy is ingested idempotently next scan. No automatic discovery of native private files, capture of all output, or source-coverage assertion. Real isolated Codex CLI poll-and-resume captured 4 messages; see trial evidence. Never read unapproved private logs or change agent hooks. Existing Codex/Claude/Antigravity local history parsers can be future producers, subject to separate consent and test.
- `import --agy-turn` consumes a single JSON envelope on stdin: `stream` (Antigravity CLI stream-JSON string), `prompt` (exact submitted text), `turn_id` (stable launcher-generated ID), `sent_at` and `received_at` (observed local timestamps). It accepts a matching init and successful final result, filters step updates/raw internals, and never treats the CLI stream as a complete account history. Use the same ID/timestamps on retry. Actual 1.6.5 isolated launcher captured 6 messages across 3 turns, including one automatic end-to-end import. This does not capture normal GUI discussions. Incomplete/failed turns remain source gaps rather than guessed responses.
- Repeated scans can be triggered by an owner-provisioned existing scheduler or an explicit source adapter; install no extra server. Make each producer write complete snapshots by atomic rename to an assigned private inbox. Scope must be provisioned outside document contents. No production service installed in this stage. Real source qualification must prove newly appended native and mobile conversation data is actually produced; repeated import by itself does not solve acquisition. Secret-like strings blocked (defense in depth, not guaranteed redaction). Reject invalid inputs; raw archive must not go into current shared index or remote service. Plaintext local SQLite, not encrypted. Owner must decide access/retention, deletion/tombstones, backup and recovery before real capture.

## Reused research and remaining source gap

- [CLI exporter](https://github.com/brianjlacy/export-chatgpt/tree/4cfc3f235ad41c864e7fe2369fb0037875537dbd) supports JSON backup but not robust ongoing synchronization, depends on an unsupported user-session interface. Do not use session credentials or its private interface. The portable JSON principle is reused, not the code or authentication method.
- [coding.sh](https://github.com/jackulau/coding.sh/tree/cc55f7e8bc5af4c31d21db8a79578a6f6bfc9f4a) describes native hooks/backfill/local history and local storage. [local-memory-mcp](https://github.com/BigApple12138/local-memory-mcp/tree/d86868f76be9f2a7a10135957f60f22310e58079) describes multi-agent JSONL adapters and on-demand lookup without LLM. They are sources for adapter formats, not dependencies. Both need live scope/privacy qualification; local-memory-mcp clips some large event text, not guaranteed lossless. The MVP's event parser is independent and only reads provided fixtures.
- [agento11y](https://github.com/grafana/agento11y/blob/c9cce4d1b23e65fd5dee8e4c4010a28ca7d844d9/plugins/agento11y/README.md) specifically limits its ChatGPT Desktop hook to **Codex threads**, not ordinary ChatGPT conversations. It supports local mode but also cloud forwarding, so do not adopt by default. [Claude-Mem](https://github.com/thedotmack/claude-mem/tree/14d5e9ca0a5082411104d6ad4c6ea953056739c2) uses a second agent and optional cloud/telemetry; not necessary to store transcripts. [OS-Memory](https://github.com/XiaoMi/os-memory/tree/03ca7ca6920f963ba8e208b618c766f770429102) is a batch build pipeline, not live capture. Research source documentation read only; no packages or hooks installed.
- [OpenAI Help Center](https://help.openai.com/en/articles/8798634-managing-data-sharing-and-privacy-in-chatgpt-business): conditional workspace owner export from Members page; [Compliance Platform](https://help.openai.com/en/articles/9261474-openai-compliance-platform-for-enterprise-and-edu-customers) for Enterprise/Edu. Business has no officially supported conversation export API. Owner-specific administrative export UI availability and payload format are unverified. If available, approved project-specific export is a candidate for backfill, not proof of fully automatic synchronization. Muse/Buffy/DOT/cloud-native capture not yet qualified. Deliver the common archive first, verify access per platform, then integrate only approved sources.

## Candidate verification

Cloud Linux, Python 3.12: 27 new synthetic tests, full portable suite 182 collected, 180 passed, 2 explicit pre-existing AF_UNIX environment skips, 0 failures. Synthetic 10,000 short messages: 178 ms initial import, 69 ms exact repeat (0 additional records), 3 ms first 30-item day view, 3 ms exact text search; about 8.3 MB SQLite file. Timings are a one-run local cloud measurement, not a basement hardware qualification. No provider, network, real transcript or deployment in portable synthetic tests. See [real separate CLI test](../evidence/DIALOGUE-ARCHIVE-REAL-CLI-TRIAL-2026-12-30.md): Codex 0.164.0 and Antigravity CLI 1.6.5, 10 actual synthetic user-visible messages, 27 focused tests on home PC. Broader source collection, ordinary-agent scoped MCP access, retention/deletion, encrypted backup, power loss and device lifecycle remain outstanding.

## Opt-in new-project Codex CLI pilot

`python3 -m uam.codex_project_collector` is an explicit, local acquisition adapter, not an unrestricted history crawler. The owner defines one canonical existing project root, a native CLI session directory, a UTC consent timestamp, an IANA source filename timezone and a private vault. It ignores rollout filenames before consent, then inspects only the initial metadata of candidate files to reject pre-consent or foreign-project sessions before reading their message records. Only native `cli`/`exec` user sessions are qualified, with exact project CWD and no explicit fork/parent metadata; later foreign `turn_context`, pre-consent visible messages, unsupported sources, insecure files, incomplete or changing input fail closed. No ordinary ChatGPT Desktop/Web/Android or other agents are claimed. A new Codex GUI format needs independent qualification. The filename fence assumes the specified local timezone and source timestamp conventions; coverage remains unknown, including clock discontinuities and omitted source forms.

Linux directory traversal uses pinned directory descriptors, never follows child symlinks, requires owner-owned directories and private single-link regular source files. A date directory in the user's primary group may be group-writable (native Codex can create mode 0775); world-writable or foreign-group-writable directories are refused. This does not grant access to raw files: each must independently be owner-owned/private, and all metadata scope gates still apply. Group write can affect availability. The vault is owner-only 0700 with 0600 SQLite, not encrypted or isolated from other same-UID applications.

Example with explicitly authorized paths and time (fictional):

```sh
umask 077
python3 -m uam.codex_project_collector --source /home/owner/.codex/sessions \
  --project-root /home/owner/projects/example --vault /home/owner/private/uam-vault \
  --activated-at 2026-12-30T12:00:00Z --timezone Europe/Vilnius \
  --project example --account owner-local
```

A local systemd user oneshot/timer can run every minute without user interface or a model. Keep the consent fence fixed across restart. Use a separate private vault outside Git; no raw output in the service log, only counters and safe failure codes. Stop future capture with `systemctl --user disable --now uam-dialogue-codex.timer` and `systemctl --user stop uam-dialogue-codex.service`; existing data is not deleted. The pilot makes no source/profile edits or shared publication, and does not automatically grant model access. If the user manager stops on logout, the next login re-scans eligible logs still present. No automatic retention deletion or backup transfer. Long logs exceeding the bounded input size fail visibly (not silently truncated); no claim of complete capture. New actual source types and scoped cross-agent read APIs remain separate work.

Pilot evidence: 13 dedicated scope/negative tests passed on an actual Linux home computer; an actual previously recorded synthetic Codex CLI log admitted exactly four messages (repeat zero). The owner-authorized live project timer and initial scan were verified; no actual new eligible project conversation had appeared at activation. See `evidence/CODEX-PROJECT-COLLECTOR-PILOT-2026-12-30.md`. No real conversation text, identifiers or private state are committed.

## Local Work hook (experimental, disabled)

For **locally orchestrated** Work with local execution only. [Hook contract](https://learn.chatgpt.com/docs/hooks). No assumption that ordinary ChatGPT chats, mobile, Work Cloud or a dot can invoke a local command. An installed desktop or a running child process does not establish delivery. No attempt to read transcript paths, profiles, credentials or other application state.

Use a trusted installation outside the monitored checkout, a fresh private (0700) vault outside Git, a synthetic empty project and a single synthetic session for qualification. Configure the following command separately for UserPromptSubmit and Stop in a test profile only, replacing paths and labels. Do not interpolate event fields into the command.

```sh
cd /trusted/Universal-AI-Memory && /usr/bin/python3 -m uam.work_hook --root /private/work-vault --cwd /lab/example --project example --account fixture --session fixture-session
```

Supply one hook JSON event on stdin. The command accepts an exact absolute resolved cwd, session and turn ID. For an explicitly authorized dedicated project folder only, replacing --session ID with --all-sessions-in-cwd covers future sessions in that exact folder, regardless of account. Account is a label, not a credential. Never use a shared working directory. Hook delivery is synchronous. Remove both handlers to stop future capture. No persistent service. Same-UID, retention and plaintext restrictions above apply.

The prompt event is an observed submission attempt. Stop supplies the latest assistant message, which may be incomplete. No task success inferred. Uses first receipt time in UTC (not provider creation time) and derived role:turn IDs within the original session. Same-role changed text is retained as another revision. Identical repeats for the same turn collapse. Ambiguous or absent prompt, missing reply, identified subagents, oversized events (>1 MiB) and known sensitive patterns fail with exit 1 and no input echo. Events never request denial or inject text. No durable delivery guarantee. Verify two unique markers, roles and parent with the owner CLI before relying on an installation:

```sh
printf '%s' 'fixture-marker' | python3 -m uam.dialogue_archive --root /private/work-vault --project example --provider chatgpt-work-local --agent main --account fixture search
```

Each event is partial with unknown source version. No claims of complete history, author identity or latest revision. No automatic disclosure to agents or promotion to decisions.
