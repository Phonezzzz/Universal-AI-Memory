# First real cross-client continuity experiment (anonymized)

Date: 28 December 2026. Scope: a fresh synthetic software project on a local Linux host, the exact released core MVP v0.2.0. No personal data, real project, raw session transcript, credentials, private evaluator artifacts, systemd unit identities, filesystem paths, account identifiers or original task contents are published here.

## Protocol

1. An evaluator registered a synthetic task, exact criteria and constraints in the project journal before work. An independent expected baseline and evaluator were sealed before the second agent began; the next agent did not receive the answer or the first agent's conversation.
2. A real fresh Codex CLI session (0.164.0) worked on the existing local workspace. The host independently observed file changes and bounded native lifecycle metadata. After five production files changed, the evaluator terminated the exact Codex process group by SIGKILL; no opportunity for a farewell report or deliberate handoff. No native verified test result was observed before cut. The journal retained the assignment and marked CLIENT_DISCONNECTED as unknown.
3. A different actual client, Antigravity, was started by the operator in a fresh context. It received only the project location and a request to continue. The project had a generic AGENTS.md routing instruction. Direct IPC was restricted in the first client sandbox; a host-side scoped recovery view refreshed automatically (see [continuity view](../docs/CONTINUITY-VIEW.md)). It was neither a prepared agent handoff nor evidence of complete capture.
4. Operator report: Antigravity independently located AGENTS.md and journal, found CLIENT_DISCONNECTED, recovered task, criteria and limits, worked without a clarification question, and reported 14 passing tests. It identified the local fallback view. The independent evaluator did not inspect the second client's raw transcript or provider route, so the narrative is operator-reported, not directly re-verified model reasoning.
5. Independent evaluation on a separate copy used the original sealed criteria/hidden tests, independently inspected the actual changed files, original baseline and interrupted snapshot, and re-ran both suites. Neither evaluator nor automation changed the working lab project after the first cut.

## Observed results

- Original core suite on local host: 150/150 including live IPC tests. Scope/auth refusal exercised before trial.
- At cut: 5 changed production files, all independently captured hashes matched; active task and unknown disconnect remained. Hidden functional tests on a separate copy were already 10/10, but required new regressions and docs were not complete.
- After continuation: **7/7 original criteria, 14/14 public and 10/10 hidden tests = 24/24**; independently executed against the final copy. All three original constraints matched. Two of five changed production files were byte-identical to the interrupted result; three were refined, not discarded. New regression tests and documentation completed missing scope. Original baseline HEAD and existing legacy test were unchanged.
- 73 journal events passed integrity verification; all seven changed-file hashes matched the final workspace. Current `gap_since_complete: false`, complete latest scan; three historic observation gaps still present, with five subsequent reconciliations. This means current state was reconciled, not that no event was ever lost.
- The laboratory remained in place and was not reset or stopped.

## Qualification limits and reproducibility

This is concrete cross-**client** evidence for one synthetic project and one direction, not a universal model-memory benchmark or a guarantee of no losses. Model identity/second-client dialogue and zero clarifications are operator reports, not an independently inspected provider trace. Same-UID clients do not demonstrate OS-level isolation. Reverse direction and wait-if-blocked variants remain to be tested. No raw trial artifacts are committed; a future auditor can reproduce the protocol with a new synthetic task using [JOURNAL_TRIAL](../integrations/JOURNAL_TRIAL.md), a protected independent evaluator, and fresh separately authorized clients. The pre-existing sealed evaluator is retained separately, not distributed. Published aggregate results are historical evidence rather than a runnable copy of the exact experiment.
