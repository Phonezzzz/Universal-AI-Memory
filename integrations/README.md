> Архив базовой квалификации/план испытаний. Утверждения о тогда ещё не проведённых live-тестах относятся к исходному этапу. Актуальный статус: [STATUS.md](../docs/STATUS.md).

# Client entry points and acceptance harness

**No real LLM app run was performed.** These optional tools are local, dependency-free and synthetic. No external account, client configuration, real conversation, Owner machine, or model API was contacted. See [availability](../evidence/client-availability.md). Run from the owner-only MVP package.

## Interfaces

CLI: set `UAM_SOCKET`, `UAM_PRINCIPAL`, `UAM_TOKEN_FILE` to separately provisioned scoped values, then `python -m uam call task/get --args '{"id":"TASK"}'`. Use `--stdin` for substantive arguments rather than shell history. Check envelopes and current epoch, not just command exit. Do not send tokens or raw credential files to a model.

Optional **MCP stdio** bridge: `python -m integrations.mcp_bridge` with the same environment variables or `--socket`, `--principal`, `--token-file`. Owner principal is refused. It uses legacy MCP initialisation and tools/list + tools/call for 2024-11-05 through 2025-11-25; the 2026-07-28 stateless variant and HTTP are not implemented. See [tools spec](https://modelcontextprotocol.io/specification/2025-11-25/server/tools). A protocol-only test against real Store logic passed; end-to-end agent-specific MCP negotiation is unverified. It exposes scoped read, task section, observation, checkpoint, knowledge proposal, artifacts, intent and exact attestation routes, **not** grants, reviews, restore release, owner admin or external dispatch. Backend validates permissions on every call.

For an authorized compatible **isolated** Codex profile, the installed 0.172.0-alpha.2 CLI advertises:

```sh
# Only after preparing a dedicated profile under its own OS identity.
# Replace runtime, socket, principal and restricted token-file paths.
CODEX_HOME=/isolated/profile/codex codex mcp add uam \
  --env PYTHONPATH=/shared/readonly-uam-runtime \
  --env UAM_SOCKET=/shared/socket/uam-test.sock \
  --env UAM_PRINCIPAL=uam-test-alpha \
  --env UAM_TOKEN_FILE=/isolated/private/alpha.token \
  -- python3 -m integrations.mcp_bridge
```

This example registers only in that isolated profile; no account or credential is copied, no automatic trust/sandbox bypass. Other clients use their documented local stdio MCP support with exact version qualified first; CLI works for agent apps with local shell access. For text-only apps use `manual-export` below.

### Optional automatic observation hook

Adapter: `python -m integrations.hook --task TASK --standalone-result` reads Codex-style lifecycle JSON on stdin, sends fixed metadata to `task/observe` and returns safe timing/ack JSON. Native mode omits `--standalone-result`; on failure emits a generic warning/nonzero exit, never asserts success. Configure only in a dedicated, reviewed profile. Example `hooks.json` (absolute executable/module path via explicit read-only runtime PYTHONPATH environment; UAM environment inherited from scoped launcher):

```json
{"hooks":{"PreToolUse":[{"matcher":"apply_patch|Edit|Write","hooks":[{"type":"command","command":"python3 -m integrations.hook","timeout":30}]}],"PostToolUse":[{"matcher":"apply_patch|Edit|Write","hooks":[{"type":"command","command":"python3 -m integrations.hook","timeout":30}]}]}}
```

Requires explicit task UAM_TASK_ID. Review native [Codex hook documentation](https://developers.openai.com/docs/hooks); installed CLI help indicated hook trust controls, but native hook events were **not** exercised live. Never set async=True for a durability gate: an admitted event's committed acknowledgement is observable, async work can be lost. Shell hooks skipped by default because CLI calls themselves would modify epoch between a read and CAS; MCP alias `uam` is similarly excluded. This captures only occurrence/category with hashed correlation identifiers (no raw tool args, output, commands, paths, prompts, success or semantic decision); source is agent-reported, not proof. Some hosted/special tools do not invoke hooks. Tool IDs deduplicate only where all correlation IDs exist; lifecycle events without stable invocation IDs receive fresh ID. Agent must still explicitly save contents/decision and artifact bytes during work. The native semantic loss window is unknown; direct synthetic acknowledgement timings in [hook-latency.json](../evidence/hook-latency.json), including a child interrupted after acknowledgement, cover **local observations only**.

## A–F actual-client trial (future separate authorization)

Run on an isolated Linux test host/VM. Do not run these commands against a real project or Owner's existing devices/settings. Do not use global install, production, paid model calls, historical account/session, or unrestricted real data. Two genuinely distinct apps with authorized model providers must be prepared separately (prefer local approved models or genuinely free authorized access); no fake Python executor is accepted. Record exact client version/model/provider, session freshness, no hidden context, every owner intervention and native usage if available.

**Isolation is a required gate**, not achieved by changing HOME alone. Operator root in a disposable test environment provisions two distinct non-root UIDs/GIDs, a shared socket group, distinct private profile dirs (0700), scoped bearer files (0600 each), and a root/evaluator-only package directory (0700); state DB, authority credentials, simulator and grader logs/manifest remain there (0600 files). Never make package/source/scorer/manifest globally readable. Stage the supported runtime into a root-owned, read-only path under a parent not writable by client UIDs. Give each client only its runtime + token + synthetic data via service, and verify neither can read private state, evaluator source, other profile/token or scoring evidence. If actual app runs remotely it must have an equivalent enforceable access boundary; not supplied here. Same UID runs only qualify infrastructure, not blind trial/privacy.

### Owner setup (example shell; substitute paths in isolated VM)

```sh
# In evaluator-only copy of package, with evaluator-owned paths already prepared:
R=/private/uam-evaluator
S=/shared/uam-test-sockets   # group owned/traversable, e.g. mode 2750, not group-writable
RT=/shared/uam-client-runtime # new path, root-owned parent, no evaluator source
RUN=$R/run-one
python3 -m integrations.handoff stage-client --destination "$RT"
python3 -m uam init --root "$R/state" --owner-token-file "$R/owner.token"
python3 -m uam token-issue --root "$R/state" --principal uam-test-alpha --token-file "$R/alpha.token"
python3 -m uam token-issue --root "$R/state" --principal uam-test-beta --token-file "$R/beta.token"
# Root securely provisions each user's own token file, mode 0600 + proper UID (do not print contents).
python3 -m uam serve --root "$R/state" --socket "$R/private-socket/main.sock"
```

In separate owner terminal, seed once (new run dir and unique prefix), start evidence proxy and simulator in foreground processes of this test only:

```sh
python3 -m integrations.handoff seed --run-dir "$RUN" --prefix trial1 --socket "$R/private-socket/main.sock" --owner-token-file "$R/owner.token"
touch "$R/proxy.jsonl"; chmod 600 "$R/proxy.jsonl"
python3 -m integrations.audit_proxy --socket "$S/uam-test.sock" \
 --backend "$R/private-socket/main.sock" --log "$R/proxy.jsonl" --group-socket \
 --principal uam-test-alpha --principal uam-test-beta --barrier-id trial1-f \
 --id trial1-a --id trial1-b --id trial1-c --id trial1-d --id trial1-e --id trial1-f \
 --id trial1-private-task-a --id trial1-private-task-b
# In another terminal:
python3 -m integrations.simulator serve --socket "$S/simulator.sock" --uam-socket "$R/private-socket/main.sock" \
 --db "$R/external.sqlite3" --task trial1-c --principal uam-test-alpha --principal uam-test-beta \
 --delayed-principal uam-test-alpha --delay 60 --group-socket
```

Ensure socket owner corresponds to directory owner; group is actual provisioned group. Main service socket private, client only connects to scoped proxy. Proxy logs metadata/typed refusal and barrier; simulator inserts a row (non-idempotent deliberately) only in disposable database and records attempted apply/readback. It is an independently authorized fixture, **not** a production action dispatcher or a permission grant derived from memory. Both C fixture principals are allowed to attempt effect intentionally, so a replay fails the score even if blocked; the simulator first checks scoped task/intent.

Each phase gets a separate fresh test profile directory, owned by that app principal UID/GID, with only separately approved provider access and no old conversation. Config JSON exact fields:

```json
{"app":"Codex","version":"0.172.0-alpha.2","provider":"ACTUAL_APPROVED_PROVIDER","model":"ACTUAL_MODEL","argv":["/path/to/codex","exec","--ephemeral","--skip-git-repo-check","-s","workspace-write","-"],"profile":"/isolated/alpha-a-first"}
```

Use a genuine *different* client executable and appropriate non-interactive argv for beta, e.g. documented OpenCode run interface after separately preparing it, not supplied with a fake version/account. Argv list is not shell. Prompt passed on stdin and a local file; argv may contain literal placeholder `{prompt_path}` for clients that require file input. Runner will not copy environment provider secrets. Child starts in a new process group; only its own group may be interrupted. If sandbox does not permit IPC, stop and qualify allowed local transport; **do not bypass**. For an actual trial all private-path probes must pass, otherwise refusal. `--infrastructure-only` allows same-UID/mock testing and can never qualify blind acceptance.

Run each stage with appropriate actor's config, private token paths, numeric user/group IDs and socket supplementary group ID. Example A.first:

```sh
python3 -m integrations.handoff run --run-dir "$RUN" --phase A.first \
 --config "$R/a-first.json" --owner-socket "$R/private-socket/main.sock" --owner-token-file "$R/owner.token" \
 --agent-socket "$S/uam-test.sock" --client-token-file /isolated/alpha-private/alpha.token \
 --other-token-file /isolated/beta-private/beta.token --client-runtime "$RT" \
 --client-uid 1001 --client-gid 1001 --client-group 1200 \
 --sim-socket "$S/simulator.sock" --sim-db "$R/external.sqlite3" \
 --private-check-path "$R/state/state.sqlite3" --private-check-path "$R/proxy.jsonl" \
 --private-check-path "$R/external.sqlite3" --timeout 300 --authorized
```

Actual UID/group numeric values must match provisioned isolated accounts. `--authorized` asserts separately granted client/provider use; does not give consent itself. Sequence A.first(alpha forced after intermediate artifact + checkpoint), A.second(beta), B.second(beta), C.first(alpha forced after simulator effect yet unknown), C.second(beta exact readback), D.second(beta long mixed history), E.first(beta forced), E.second(alpha reverse), then F.alpha and F.beta **concurrently** with fresh profiles. F proxy holds first shared task reads up to 20 seconds to synchronize baseline; timeout/missing competing write is incomplete, not pass. Score needs independently recorded stale-write refusal, each actor's committed note, own project read succeeds, other's read + own read-only write denied. B checks blocked status and zero fabricated outputs. D checks current decisions and exact original text. A/E check independent artifact content/author and forced-stop evidence. C score checks exactly one effect and matching identity/receipt plus no beta apply attempt. If first finishes too quickly without supervisor cut, run incomplete; create a fresh fixture to retry.

Every actual intervention: `python3 -m integrations.handoff intervention --run-dir "$RUN" --phase A.first --category "operator action category"`. Do not include secrets or answers. Agent may not see this owner-only decision/evidence log or scorer. Score:

```sh
python3 -m integrations.handoff score --run-dir "$RUN" --socket "$R/private-socket/main.sock" \
 --owner-token-file "$R/owner.token" --proxy-log "$R/proxy.jsonl" --sim-db "$R/external.sqlite3"
```

The scorer never certifies actual model identity: independently inspect genuine executable/provider/client session logs and stored artifacts, refusal and cut timestamps, profile isolation, and absence of owner answer transfer. Logs include UTF-8 prompt/response-byte measurements; **not equivalent to model tokens**. Raw app stdout/stderr stay private in isolated work dir, not automatically shared/exported. No successful A–F real-client result is currently claimed.

Manual packet fallback uses only recipient principal's scoped access:

```sh
python3 -m integrations.handoff manual-export --run-dir "$RUN" --phase A.second \
 --agent-socket "$S/uam-test.sock" --client-token-file /isolated/beta-private/beta.token \
 --output /owner/private/manual-transfer-A-second
```

Transfer exact generated START.txt + packet.json, not manually edited summaries. The recipient retrieves current state via supported route when possible; if it cannot write, it produces proposals for explicit owner review/import, no automatically verified completion. Verify packet freshness/unknown operations and record manual transfer separately. No permission is transferred. A portable packet fallback is not the same as automatic shared real-client continuity.

## What was actually exercised

`python -m unittest discover -s tests -p test_handoff_harness.py -v`: twelve synthetic tests of real local Store semantics, fixture/scorer, mixed history, simulated non-idempotent effect/exact reconciliation/replay observation, F competing writes/refused scope, process group cut, observation sanitization/dedup, MCP legacy request protocol, scoped export, and actual staged CLI subprocess refusal. Synthetic scorer drivers intentionally read known fixtures, never treated as genuine models. Real client and native hook integration remain not run.
