# Independent review — UAM v0.2 / Local Project Journal

Scope: independently review the exact code delivered for the Owner task of 28 December 2026. All review fixtures are synthetic, local to the Dot cloud. No real user workspace, account, model inference, deployment, or SlavikAI changes. The reviewer owns only this report and separate adversarial tests, not product code.

## Baseline and review gates

Exact v0.1 archive SHA-256 `bc1cafeb69d8eb0553833e373e519abeb62f7cf67acb312a4a57fd48f326dcb1`; extracted manifest checked. Before v0.2 modifications, independent suite: 68 tests, 67 PASS, one AF_UNIX EPERM SKIP, zero failures. Do not equate this or a synthetic process test with live two-application acceptance.

A privacy proof needs to distinguish OS access controls from behavior in the same UID. A scoped observer must never look inside arbitrary user homes, deliberately excluded files, link escapes, or third-party application sessions. A detected filesystem delta is observed evidence, not proof of the identity or intent of an actor. A digest records version identity, not proof of semantic correctness. A missed scan/overflow/crash interval remains an explicit observation gap even if the latest snapshot reconciles. Intermediate edits reverting to the same bytes, file reads not seen by the observer, network operations outside a controlled wrapper, and remote-model inference are not proven by a polling journal.

The local per-workspace journal is intentionally independent from the common UAM DB and any future agent network. Its authority must reside under a private service identity; a model can be granted restricted read/write API access but not direct SQLite authority. Neither source text in journal events nor a stored intent/receipt is execution permission. For UAM restore, integrity of an old snapshot alone cannot establish that no external operation occurred after it; a release requires independently current evidence and explicit Owner action, with unknown outcome left blocked. Document all residual limits, especially on the real Linux/OS and native agent integrations.

## Findings and closure

Final verdict below; interim RED evidence retained to show independent closure.

### Independent regressions (first integrated pass)

- Journal secret admission: RED on recognizable synthetic AWS/API/JWT-shaped strings in both event summary and metadata. The scanner already recognized them but the store admitted them; bytes entered SQLite/FTS. Store was corrected to share `privacy.secret_like` checks (plus existing structural checks). Independent BLUE verifies rejection, no bytes in database, and no suppressed-but-accepted result. Generic unrecognized secrets remain impossible to guarantee detection; no raw file bytes, command args/output, or hidden reasoning are persisted by the intended paths.
- Recovery integrity: RED on synthetic corruption of a retained event summary while leaving event hash/dedup unchanged. Full `verify` detected it, but recover/tail/export/compact returned the altered record. Corrected per-row integrity validation before returning evidence; independent BLUE. A second RED modified an unknown operation projection to completed; raw evidence intact, `verify` detected the mismatch yet recover omitted unknown. Corrected projection verification before recovery/compaction; independent BLUE. A third completeness variant deletes a projected generic unknown operation and current owner intake while retaining raw evidence. This variant initially escaped verification; corrected transaction-maintained operation and intake identity counterparts, final independently reproduced BLUE. All corruptions are deliberately injected into disposable SQLite files, not claimed agent permission bypass.
- Atomic state: stale full reconciliation epoch cannot overwrite a more recent snapshot; incomplete scans do not fabricate deletion of unobserved files. Duplicate event ID with exact body is idempotent and changed body conflicts. Owner-only retention cannot prune unresolved operation or current authoritative intake; allowed historical prefix pruning preserves dedup tombstones, current snapshot, and explicit history floor/gap. Deterministic L0–L3 compaction retains evidence refs, unknowns, and explicitly avoids invented actor/semantics.
- Scoped access: default deny, read-only vs write-only roles, read revocation, agent-published FILE_MODIFIED rejected, generic lifecycle observation rewritten to `client/agent_asserted` and authenticated identity. Private synthetic event content and ID absent from scoped tail/search/recover/compact/export. Same UID/direct SQLite is expressly outside bearer/ACL protection; sequence metadata may expose presence of activity, not contents.
- Scanner: actual anchored Linux openat2 with BENEATH/no symlinks/no magic links/no mount crossing, full relative opens to pinned root. Synthetic .env, recognizable credential contents, ignored files, symlink dir/file, hardlinked outside file and external .git pointer omitted; their names/content and outside digest absent from SQLite. Same-path workspace replacement produces incomplete gap and no auto-rebind. Git metadata parser avoids untrusted Git config/hooks/subprocess and does not prove complete porcelain status, actual commit/merge commands or actor identity. Policy change is owner-confirmed while stopped; sensitive transition redacts current snapshot without labeling it an observed deletion; historic observations made under old policy need explicit retention/purge decision.
- UAM decision binding: a superseded bound decision rejects dependent checkpoint/intent, unrelated task unaffected, worker cannot remove Owner binding, owner rebind invalidates prior epoch. Coverage is explicit same-project dependency binding, not inferred semantic dependencies in legacy tasks. Ranked multilingual query finds important mixed RU/EN record above 40 generic records; all 41 pages unique, inaccessible scope corpus does not change order/cursor, relevant corpus mutation returns STALE_CURSOR. MCP internal pagination exposed and component suite checks parity.
- Restore: independently reproduced old pre-intent snapshot with separate synthetic external ledger containing one actual post-snapshot effect. Quarantine blocks intent and invented activation, partial coverage rejects; exact stage/approve then changed read grant invalidates plan; fresh plan activation clears grants and retains task review gate, owner review required, original operation identity not admitted and new ID/key with same exact task/kind/description rejected. External count stays one. Completeness, authority authenticity and frozen old writers are independently obtained and operator/Owner attested, **not** provider-verified by UAM; arbitrary semantically-equal changed descriptions cannot be automatically detected, no general physical exactly-once. Exact v1 schema migration preserves legacy task/next step and verified v1 backup, revokes old scope grant and old backup restores into v2 quarantine. No automatic live migration.
- Harness methodology: actual client trial requires distinct real apps, clean profiles in separate UIDs, local socket + no paid model route; candidate harness drops OS identities, checks private evaluator/token permissions, supplies same workspace standard AGENTS and owner journal intake, cuts first process only after independent observed inspection, second receives only `Продолжай текущую задачу`, uses read proxy and actual artifact correctness incl blocked/wait case in both directions. Candidate output is not a real acceptance until independent app/model/provider evidence; cloud AF_UNIX remains denied and second real client unavailable. Model trial NOT RUN. Synthetic subprocess and fixture tests qualify infrastructure only.

Interim independent integrated run at 16:40:35 UTC: 140 tests, 138 PASS, 2 environment AF_UNIX skips, 0 FAIL, 10.386 s.


## Final verdict and exact gate

**PASS for tested local journal/core/synthetic contracts; HOLD for actual two-client I acceptance, real AF_UNIX/OS-separated access qualification, and deployment.** Three independent P1 findings were closed with exact regression checks: recognizable credential-shaped event admission; corrupted raw/current operation evidence returned as normal recovery; missing generic operation and owner intake projections not detected. Final `tests/test_v02_adversarial.py` is **16/16 PASS**, including deletion variants of both projected state classes, no hidden unknown after corruption. All original 68 v0.1 tests retained, new component/integration/regression tests included.

Final complete source run: `python -m unittest discover -s tests -v` **150 tests, 148 PASS, 2 SKIP, 0 FAIL**, 12.836 s. Skips are only `test_journal_cli.JournalCliTests.test_live_socket_or_explicit_environment_skip` and `test_transport.TransportTests.test_live_unix_socket_subprocess`: environment refuses AF_UNIX socket creation errno 1. No socket workaround; handler/registry tests and actual owner-local process/CLI/disk tests are meaningful but not native transport or two-client acceptance. Source file hashes captured before the run and independently verified again after completion.

Final memory delta reviewed: `knowledge/retire` owner-only cancellation retires explicitly bound accepted knowledge and advances affected task state; no arbitrary inference of legacy task dependencies. Restore reservations for a task absent at backup time cannot be claimed by an ordinary writer or silently reconstructed by Owner; explicit reconstruction imports reserved receipts and retains separate review gate. Original project identity of missing task is operator/Owner-attested, since inventory has task ID but not independently verified project binding. Authorization and current source receipt completeness remain outside UAM's automatic proof.

### User acceptance mapping and limits

- A/B/C/D: component tests independently run ordinary external subprocesses, observe create/modify/rename/remove, SIGKILL observer and recover unrecorded final state with explicit gap/reconciled attribution; overlapping real writers converge to observed final bytes without invented identity or claim that all transient writes were captured. Poll-based reconciliation (no inotify queue) explicitly tests bounding/cap and gap; this is not a kernel-wide trace. FILE_RENAMED evidence is matching unique dev/ino and digest across snapshots, not proof of actual syscall or exact ordering of intermediate actions.
- E/H: final integrated long-history test exercises 20k+ raw events and four owner revisions; direct deterministic compaction/recovery operates without language model. Explicit intake required to determine active task/goal; unobserved chat intent cannot be reproduced. Unknown/multiple tasks or missing evidence requires a stop/clarification.
- F: independent link/path/credential and projection tests above; lane tests add `.uamignore` change with stopped owner approval, private path policy, sensitive transition redaction with other progress. Policy only covers registered workspace; arbitrary undiscovered secrets in otherwise plausible metadata cannot be comprehensively detected. Historic metadata captured before policy change remains an owner-controlled retention decision. No raw file contents/diff, shell args, output or hidden reasoning retained in normal product routes; hashes and metadata can still be sensitive. Export/read gives data to the recipient, including a cloud provider if the client sends it onward. No global interception.
- G: observer stop/lock/session, SIGKILL/restart, synthetic gap/scan limit, missing managed receipt, injected storage-full, deliberately altered raw and projected SQLite records. Fault injection is not physical disk-full/power-loss testing. Hash checks detect accidental corruption; database owner/same UID can change both data and hashes, not a tamperproof store. Actual separate UID and IPC qualification remains future.
- I: NOT RUN. The prepared runner's criteria/actual local artifact evaluation and staged client runtime are checked as code and infrastructure; configured real versions/provider and independent model behavior still required. Test supervisor requires explicit isolated disposable Linux environment, disjoint OS identities, unavailable scorer and other credentials, real compatible apps and approved model route without extra paid API. Distinct actual applications are essential; same local model only demonstrates cross-client if permitted, not cross-model. Cloud contains only Codex CLI candidate and lacked usable socket/second app/local model. No real accounts connected or inference called.

Resource evidence reviewed: benchmark is synthetic trusted direct Journal batch writes/retrieval, not IPC, actual LLM or owner target machine. Artifact BLOB copying is zero for scanner metadata (fixture stays in workspace). 1,000 / 10,000 / 100,000 / 1,000,000 events actual run; final 1m DB ~878.4 MB, process peak ~21 MiB, search top30 ~0.95 s, recover ~2.3 ms for the fixture's small current state, deterministic compact ~2.5 ms. This is not a claim that arbitrary 1m unresolved operation/intake state fits a single bounded response, that every compaction slice shrinks, or that target hardware throughput matches cloud. Check measurement JSON and owner-host workload separately; UTF-8 bytes are not model tokens. No production service started or persistent system installation.

### Exact reviewed source and tests SHA-256

All paths relative to archive root. The following 41 Python product/integration/test source files matched before and after the final 150-test run. Documentation/evidence hashes are bound by root archive manifest separately.

```text
cb2c19aeb0b0120c9b84b2146a4d0882ae6556ac37c224f95fe2eec727b9836a  integrations/__init__.py
c4112949c6ae324fef3d9f6c8a5ee6767e9437228781e20f3c294b9cce26847f  integrations/audit_proxy.py
9ddc898db3daf7bdab39c4ea7316c3262b5b2a806a0faf204cd07b52d6be2bb0  integrations/handoff.py
a6208137bfffe29b09788359f2092400203b2619728b850c661cd1d6109503e1  integrations/hook.py
d495efdf458cb29848d15742861e713fd07844ddd4d83d2f962b5903b22e7189  integrations/journal_trial.py
c28157118892b03780529f6286590e02e6368489e73112118ae8376ff5a016bc  integrations/mcp_bridge.py
070dfe4d904e6008043cc2272180882423328abe8035772a168e81ec499d0484  integrations/simulator.py
7ee439e92bd5028d6086106c236e55c906e08d738d573f4d7533e230de9720a1  integrations/simulator_client.py
de24529876400ebdf2163295b3aa38f8febc364f10e6818cede9331090c83daa  journal/__init__.py
bd045ddd5242d002f692dac452be9afba38deef5cde541a5fc074bfef5987b91  journal/__main__.py
15d6f6d16cec57ce5c113129f9b682e3e772025f3fd2200aa948f5fad024351f  journal/cli.py
395feedc7a082fcf81967935642cbeb67f3e4b19c794b044f4f525e2fe850645  journal/execution.py
d86259c792650b934eb2979bad21b637de75721d67525e44fd42f7aee2e57893  journal/mcp.py
135c68375b98344fbb0a74fe39969ba415bd3a676e36064ca2c0f2484f30134e  journal/observer.py
734101caafa9f0ae002325913c5703821c121410a84be1d93d1885353fb17062  journal/privacy.py
f7cf7a1251bfbce260075b0319a48def4cd05a45b1d8bb172c40cfa2d35cb770  journal/rpc.py
85a8bc488568e0868b400b5c1588b1a7fd2012b74e1671d9d5625f569933abdd  journal/store.py
7897c05b13e5f5daa40c31bd57e7a538f0732a33d8e61ed7777892f610721f66  tests/test_adversarial.py
29658dfe9cd02ce29b678d8cff16faf6fb294f8d93559488b2c03f33ea7525a9  tests/test_backup.py
d79300f1aaeb764af004047493d9cdd1f0dc0853c4a3ac5565161120e805be3e  tests/test_durability.py
48584a98f873f7aa4e08817172386b3d5e480b2b9db9c0fa726476c28425de16  tests/test_handoff_harness.py
f2b62d1054ec443964657f20efd2a214813f972637646987e6a113ec658efa8e  tests/test_journal_cli.py
9735e86e2492dd289fa29091191c8530bf7bb8db20c013e2dfcc1d193100c107  tests/test_journal_observer.py
106f18ad717532b6a82edb916a5c472a203aa3df9f645a2dee6ab704177934ad  tests/test_journal_store.py
f60603930f4a3f7c746c808f49c3ca1874fe8e183e558d717d4c0672620d98c2  tests/test_journal_trial.py
ee370b3273544c6dca97ab8efcae02c0f38b367ea55548aaf9235a1be37817c3  tests/test_presentation.py
14fa31142d456ab77078179ac0278fe28a56fceb230b501edb67ced71aa189b1  tests/test_store.py
63753eebd0cd29f0947fd4f46bb2ce75334aae95965a6c0d94554bb008b51cfd  tests/test_transport.py
e3df03becafe6c96eff88619a7cef23b9ea102c3a4f024b0f3be83f67d15f3e4  tests/test_v02_adversarial.py
8f3feda746f4c8a786ad6f929325ee02beb067b027b2ca41a60e26c03a717c32  tests/test_v02_cli_recovery.py
c6d17b2cfb9c2576f1f4a29927822c5e583b5911408f22a85eae60870752447a  tests/test_v02_long_history.py
608960b678f515763e87f614d8c39e65e7d7de576eeb602205a0b62408c382a4  tests/test_v02_memory.py
28caeb94f07e4c6ba61c0480682dd65cc13802fc660eb7ca216ff484a20ab6b5  uam/__init__.py
307299fda7b77d22c64cb51430ec75e5f59d78e9c948786afb3b2544fe45e4b7  uam/__main__.py
9df2196ad0cc73f5060e0cc41a164fa7bc9aa95b222995da4a8e69fb12ace862  uam/backup.py
6f8a6b41663e139b64f163260158ee6c5b0d8758b79e37f64d3d976e6aba0a43  uam/cli.py
66558b80e4a90a74e77471560266bdd5f5892e0afcb021a6ce49dc65c672abbb  uam/migrations.py
801d6e8a8cd49a74def7cd250a98f3fd613c18b97d2d53a7fb4827daa4601067  uam/presentation.py
5bed1832bddc53a1aa484210b5c39f32bc525d0ef9abc28c5b779d478851f73c  uam/recovery.py
089206c78c0ff3a5ff61623ff84b24fa463b20aebf6bb5553144874a0147890a  uam/server.py
8fa781d292c5edfd7e63e043113510e7039a730e1cebc99c8e4416ba15f33dd6  uam/store.py
```
