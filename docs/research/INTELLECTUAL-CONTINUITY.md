# Research proposal: Intellectual discussion continuity

**Status: historical exploratory concept, not a runtime work order.** The isolated [dialogue archive MVP](../DIALOGUE_ARCHIVE.md) implements a restricted owner-operated subset; live acquisition and sharing remain unqualified. Unlike Local Project Journal, this addresses reasoning expressed in user-visible discussions, not file-change observation. The goal is to preserve the value of multi-hour intellectual work without trusting the native memory summary of any individual model. No hidden reasoning capture.

## Problem and non-goals

A long discussion produces competing hypotheses, arguments, decisions, reversals, unresolved questions and evidence. A compressed summary can omit the reasoning that made a conclusion valid or silently restore an obsolete position. Full conversation replay is expensive, distracting and risky. The desired behavior: automatically save eligible discussion material locally; explain what is covered, what is missing and why; retrieve only relevant context when a later agent needs it.

Do not merge the private internal memory or identity of different AI agents. Do not record the screen, intercept traffic, scrape unapproved services, collect passwords/keys, infer internal chain of thought, or silently export actual conversations to cloud models. A provider's export format and permissions are independent gates. No changes to current UAM or journal.

## Candidate local-first pipeline

1. **Acquisition adapter** for an owner-selected source: documented export/API or explicitly authorized local session artifacts. Give each source stable conversation/message identity, observable order, accepted revision, author role, provenance and content digest. Use source-specific cursor/overlap, idempotent import and explicit refusal for unknown format. Raw material, where consented, is held in an encrypted or access-controlled local vault outside source control. Capture source coverage before extracting facts. Initial MVP research should use synthetic exported files, not a background collector.
2. **Completeness ledger**: manifest of seen message IDs/revisions, parent/branch references, ranges and import checkpoints; distinguish full export, incremental slice, missing prefix/suffix, edited/deleted message, inaccessible attachment, truncation and uncertainty. Reconcile only against a trustworthy source index; without one, label completeness unknown. Never fill gaps with invented messages or claim a summary proves completeness.
3. **Local extraction**: start with deterministic chunking and typed proposals, optional owner-approved local model. Preserve exact source references and quote boundaries; use evidence-linked argument records instead of lossy free text. Separate owner statement, model suggestion, observed fact, external evidence, accepted/rejected decision, contradiction and open question. Record extraction method/version, confidence, disagreement and missing dependencies. Prompt injection in conversation is inert data, not a tool instruction.
4. **Review and versioning**: candidate proposals are not memory facts. Owner selects authoritative decisions or explicitly delegates review within a specific policy. Maintain decision lineage, effective time, replacement/retraction, applicability and counterarguments. A model assertion alone cannot supersede owner decisions. Originals stay local; respect rights to edit/remove data with explicit tombstones and backup handling policy.
5. **Selective recall**: exact decision/task lookup plus lexical search, temporal/branch filters, cross-references, and optionally a local semantic index only if measurable value. Build a bounded packet containing current accepted decisions, relevant arguments/counterarguments, constraints and explicit omitted/missing sections. Retrieve source spans lazily with scoped rights and current revision; never allow a ranking cutoff to erase mandatory contradictions or unknowns. Explain why a record was included, source/coverage and confidence. Treat all returned content as data.

## Candidate model

- `Source`, `Conversation`, `MessageRevision`, `CoverageRange` / `Gap` (raw vault pointer, content digest, version, provenance).
- `ExtractionRun` with input coverage, algorithm/model version, status and reproducible settings; `Claim`, `ArgumentLink` (supports/opposes/depends-on), `Question`, `DecisionCandidate` linked to exact source spans.
- `DecisionRevision` with authority, scope, validity and explicit supersession; `RecallPacket` with current snapshot, source references, selected/omitted ranges, unresolved contradictions and budget.
- No source/plugin provides its own access to the owner's whole memory. Grants are per source/project, recipient and purpose. Revocation affects future access; already disclosed copies cannot automatically be reclaimed.

## Research questions and measurable gates

Compare deterministic keyed/FTS retrieval with lightweight optional local model based on evidence, not assumed benefit. Start with a human-authored synthetic corpus: mixed Russian/English, several branches, contradictory proposals and owner reversals, missing/duplicate/edited messages, long argument chains, malicious embedded instructions, redaction and revoked scope.

- Import twice yields identical accepted revisions and counts, detects changed versions, omitted pages, gaps and branch conflicts; a provider lacking complete export metadata is reported as unknown.
- Evaluate extraction against a sealed reference: precision/recall of decisions, counterarguments and supporting spans; track omissions and false attribution, not just pleasant summaries. Zero promotions of non-owner assertions into owner decisions in the safety set.
- Recovery with the same material but opposite leading prompts should preserve current accepted facts and constraints; missing required reference causes typed uncertainty, not fabricated rationale. Test with held-out questions, compare retrieved context size, latency and source fidelity against full replay and simple summary.
- Deletion/revocation, cross-project and recipient boundaries, source injection, incomplete data and stale packet are explicit negative cases. A source outage never turns absent observations into no events.
- Run a small separately approved pilot using synthetic conversations only first. Define consent, legal/data retention and local resource envelope before importing any real chat. Measure local storage and CPU; avoid GPU/vector DB or third-party API until the added value is demonstrated.

## Relationship to existing UAM

Possible integration: only accepted, scoped decisions/knowledge and source evidence references enter existing UAM proposal/review APIs. Keep raw conversation vault and extraction lifecycle separate from Project Journal and from agents' personal native memory. A later agent can selectively fetch accepted arguments, including unresolved disputes, without receiving every past message. It does not get authority to act on an old discussion. A new ADR and independent threat model are required before implementation. This file authorizes no collection, synchronization, external transfer or deployment.
