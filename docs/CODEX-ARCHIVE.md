# Optional Codex CLI text archive (Linux, experimental)

One owner-selected sessions tree per new private archive, outside any checkout. Only run on authorized data. No automatic startup, model calls, telemetry, writes to source, or promotion to decisions. Separate from Journal and UAM, outside their ACLs, backup and recovery. No ChatGPT Desktop or cloud history support.

From the repository root, using an isolated synthetic source directory:

```sh
python3 -m integrations.codex_archive --state /private/example/archive --sessions /private/example/fixtures
python3 -m integrations.codex_archive --state /private/example/archive --sessions /private/example/fixtures --interval 60
python3 -m integrations.codex_archive --state /private/example/archive --search "example"
```

The second command polls in foreground until interrupted. Scan reports counts only. Errors cause a nonzero single-scan exit and are retried on subsequent polls. Search returns at most 50 matching full messages, ordered by session and byte offset. Search arguments and terminal output can disclose text. Use trusted private paths and terminal. Plaintext local SQLite, directory 0700, file 0600. No protection from same UID. Message text may include secrets or injected instructions. No automatic deletion or redaction. Source deletion leaves the archive intact. To discard, stop all readers/writers and remove the dedicated archive directory, including SQLite side files.

## v1 coverage

Adapted wrapper and text handling from [Hermes foreign_sessions.py](https://github.com/NousResearch/hermes-agent/blob/main/hermes_cli/foreign_sessions.py), [MIT notice](../integrations/HERMES-LICENSE.txt). No Hermes dependency. Independent importer and persistence. Scans rollout-*.jsonl recursively, expects a session_meta header with id or session_id. Reads newline-terminated response_item messages with user/assistant roles, preserving boundaries and joining text blocks without trimming. Skips known user context wrappers, non-text blocks, other events, reasoning and tool results. Role is observed metadata, never proof of human authorship. Unknown wrappers may pass through. Unknown event types may be omitted. This is a text projection, not a complete audit trail.

SQLite messages(session, offset) identifies each record by original session and byte position. timestamp and source_id are nullable original outer timestamp and payload id. idx is an FTS5 external-content index. cursors stores committed prefix length, SHA-256 and filesystem fingerprint. New rows, index and checkpoint commit together per file. Unchanged files still require a header read. Changed files rehash the committed prefix before parsing the tail. A partial final line waits. Corruption, records over 16 MiB, conflicting prefixes, or concurrent edits fail that file's transaction. Investigate errors against source before rebuilding into a new directory. No in-place migrations. To roll back, stop polling and retain or discard the separate v1 directory. Validate on new synthetic formats before enabling any new source.
