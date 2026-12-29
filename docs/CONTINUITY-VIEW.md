# Optional scoped recovery projection for constrained local clients

The live experiment used a laboratory-specific, automatically regenerated `.uam-continuity-view.json` when the client's own shell could not access AF_UNIX. That was a read-only, scoped recovery snapshot, not a previous agent's handoff or a way to bypass an access denial. The portable example in this repository is a clean adaptation of this operational mechanism, not the lab's original service/configuration or a new core protocol. It does not configure or start a service automatically.

## Operator-only preparation (synthetic lab)

Provision the journal as in [JOURNAL_OPERATIONS](JOURNAL_OPERATIONS.md) and a separate **read-only, non-owner** principal. Choose an explicitly approved local destination owned by the producer with mode 0700, no symlink, outside the real repository and state root. Example using the registered test values:

```sh
umask 077
VIEW_DIR=$(mktemp -d)
python3 -m integrations.continuity_view publish --directory "$VIEW_DIR" \
  --project-id demo --workspace-id ws --device-id test-device \
  --socket "$LAB/run/journal.sock" --principal agent-a \
  --token-file "$LAB/agent-a.token" --authorize-disclosure
python3 -m integrations.continuity_view read --directory "$VIEW_DIR" \
  --project-id demo --workspace-id ws --device-id test-device
```

No token is placed in the generated file. The writer uses the existing scoped RPC and atomic replacement of a private file; plain JSON is not authenticated. The operator can perform repeated refreshes (e.g. every two seconds) only within an explicitly approved synthetic scope and a trusted supervisor; on errors stop and inspect, not widen permissions. Reject timestamps older than 15 seconds or in the future, wrong project/workspace/device and incomplete recovery envelopes. The example is same-UID functional infrastructure, not an OS-separated publishing service. A distinct-UID deployment needs separately reviewed access control and producer-owned location that clients cannot modify, and a fresh revocation policy. Never expose a whole directory, raw journal, private token or evaluator.

## Project instruction for a scoped agent

Prefer live `journal recover` or MCP. A denied permission is a denial, not grounds for finding another route. Only if the operator has expressly provisioned a scoped view for your client, and local transport is unavailable, inspect it using the provided reader. It is a snapshot, not proof of current state or grant to act. Check actual files, scope, task revision, gap, unknown operations, page flags and observer liveness separately. An unknown operation remains unknown. Missing/expired/ambiguous view, unavailable required page or mismatch: say what is missing and stop dependent work. Do not write to the view or infer results from it. On revocation, stop the producer and remove its latest authorized projection; previously disclosed copies cannot be recalled.

The journal itself is still the evidence authority at its current epoch. The snapshot time measures retrieval, not age of every observation, and `gap_since_complete=false` does not mean all history was observed. No arbitrary command is sent through this mechanism. Real second-client protocol and independent results: [experiment report](../evidence/CODEX-ANTIGRAVITY.md).
