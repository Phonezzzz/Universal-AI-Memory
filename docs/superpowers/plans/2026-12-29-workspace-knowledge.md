# Shared workspace knowledge Implementation Plan
> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax.
**Goal:** Automatically make Agent-Workspace materials discoverable, versioned and nonauthoritative until verified.
**Architecture:** Separate derived catalog plus existing UAM permission/decision store; pinned Git scan, deterministic extraction, optional offline worker and scoped client adapter.
**Tech stack:** Python 3.12 stdlib, SQLite, Git, optional local Ollama; no new mandatory dependency.
**Spec:** docs/superpowers/specs/2026-12-29-workspace-knowledge-design.md

- [ ] Task A: catalog storage/snapshot/revision/durable jobs/search/status + synthetic tests; files uam/workspace_catalog.py, tests/test_workspace_catalog.py.
- [ ] Task B: pinned Git fetch/scan + daemon CLI orchestration, use Catalog API; files uam/workspace_source.py, tests/test_workspace_source.py; test malformed/partial Git, symlinks, generated paths.
- [ ] Task C: evidence-grounded deterministic extraction and optional loopback Ollama enrichment; files uam/workspace_extract.py, tests/test_workspace_extract.py; test malicious model classification, duplicate, bounded input/evidence, offline errors.
- [ ] Task D: scoped read/search/source/status via existing registry and UAM authority, proposal through existing Store, stdio/MCP or local transport; files integrations/workspace_access.py, tests/test_workspace_access.py; test ACL/revoke/denial/no admin.
- [ ] Task E: integration, fixture from real approved research, deployment/ops/backup runbook, generated optional GitHub discovery projection and independent security review. Qualify deployment on separately permitted hosts and independent agent sessions.
- [ ] Exact branch review, full regression, source manifest, prepare PR. No main merge or host changes before relevant approvals.
