# Optional GitHub discovery-index publisher

**Deployment gate:** owner-side operation, off by default. Local tests prove the Git publication contract; they do not prove GitHub credentials, network permissions, repository collaborators or real client use. The Git-only fallback is not UAM memory access.

## Scope

For a separately authorized private **same-repository, same-audience** scope, the trusted poller/indexer may periodically call the publisher after refreshing its local derived catalog. The publisher imports only `workspace_projection.build_projection(catalog, project, repo)`; it does not open the authoritative UAM Store, Journal, credential registry, raw chats or owner knowledge. It does not interpret repository text or model output as instructions. The derived JSON contains bounded discovery metadata, source commit/blob/path and exact versioned source URLs, bounded title/summary from the repository-derived projection and explicit nonauthority. Its coverage at an exact source SHA must never be treated as evidence of accepted decisions, permission or a new approved task. Secret-pattern hygiene is defense in depth, not declassification; only separately verified same-audience materials may be put in the source repo or projected.

The initial publisher reserves **one single-project branch `uam-index`** in the configured Agent-Workspace repo, containing exactly two root files: static `README.md` and generated `INDEX.json`. This branch is not the original source branch, not a second authoritative store, and not an import source. It starts as an independent root commit, then uses ordinary direct-child fast-forwards; no force push, no rebase, no overwrite of source branch. Existing unrelated branch/tree, different project or different source branch is refused rather than replaced. Additional projects require an explicitly redesigned multi-scope branch manifest, not running this publisher for another scope. Use the existing source branch configuration; Agent-Workspace was observed with branch `master`, but verify it before deployment. The Git scanner reads only the original configured branch and excludes generated names, so index commits cannot trigger ingestion loops.

## Run by owner or approved private service only

Verify the exact GitHub repository identity (including numeric repository ID), private visibility and current collaborators before enabling; the publisher also rechecks the ID, exact full name and private visibility at the metadata endpoint before each update and again just before push, failing closed if unavailable. A private repo is **not** automatically the same audience as a UAM project. The explicit flag is a new operator assertion of this exact same private repo/audience, not a programmatic proof and not an ordinary agent permission. Do not enable for a restricted document that any existing repository reader must not see. Do not use a personal broad token or share its helper with subscribers/ordinary agents. A GitHub write credential may allow writing other branches despite this program's restrictions; prefer a separately isolated service credential limited to the exact repository and required operations; enforce source protection, restricted generated-branch writer, revoke/rotate independently. Read-only source polling must not inherit write credentials.

```sh
# Owner-side example — adapt only to the actual verified private repo,
# local catalog path, project scope and approved source ref.
python3 -m uam.workspace_publish \
  --catalog /absolute/owner-only/discovery.sqlite3 \
  --repo Phonezzzz/Agent-Workspace \
  --project slavikai \
  --source-branch master \
  --expected-repo-id 1517121114 \
  --authorize-same-audience-private-index \
  --credential-file /absolute/publisher-credentials/github.token
```

Prefer a separately approved fine-grained GitHub credential restricted to this exact private repository (Contents read/write plus Metadata read for publication); source polling should use a different read-only credential. Provision the publisher token as an owner/service-UID-owned regular nonlinked file with mode 0600, inside a private owned 0700 directory outside the catalog state directory. No symlink, public permissions, inherited environment token, command line token, global Git credentials or raw secret in output. The token is read once per invocation only; metadata uses the exact fixed `api.github.com/repos/<repo>` HTTPS endpoint (TLS, no redirect, bounded response), and Git receives scoped Authorization only through subprocess environment for HTTPS network calls. **The OS service UID and trusted machine are the actual credential boundary:** another process running as the same UID may inspect process memory/environment. Use an isolated service identity, not agent shell access. Alternatively, `--use-gh-credential-helper` (instead of `--credential-file`) selects the explicitly provisioned service gh authentication for metadata and Git, never an ambient broad personal account. Exactly one option is required, and no unspecified inherited Git credential helper is consulted. Publisher permits the canonical HTTPS origin only (an explicitly specified `--origin` must exactly equal `https://github.com/<repo>.git`); redirects, other transports, inherited Git config and external hooks are disabled. The program performs local Git operations in a disposable bare directory, never checks out source, changes existing workspace, runs repository hooks or reads owner database. Git stdout/stderr and credentials do not enter output; only safe status codes and SHAs. No model or paid broker call is made.

For an automated loop, use a separately owner-enabled scheduler with fixed CLI configuration and credential environment, after successful source polling. Do not allow arbitrary argument injection from a document. The publisher itself does not install a timer or touch host settings. If authentication, network, branch, visibility/audience, source freshness or repository identity cannot be verified, keep publishing disabled and use read-only GitHub original source fallback.

## Preferred production handoff: source reader and publisher are separate OS identities

The source-reader service owns its 0600 SQLite catalog and *read-only* Git credential. The publisher service has no filesystem access to that catalog, owner Store or Journal and uses its *own* exact-repository Contents write credential. They exchange only the bounded projection generated by the source service using `python3 -m uam.workspace_projection`. The source service writes a new temporary file, fsyncs and atomically renames it to the agreed path (never writes final in place). An operator-owned parent protects the handoff; the immediate source-owned (or root-owned through trusted root-managed staging) directory is 0750 (or 2750 setgid), group traversable/readable by publisher but not group writable; the regular nonlinked file is owned by exact configured source UID and mode 0640, publisher group read only. Keep both identities isolated from ordinary agents; do not make catalog or either credential group-readable. If root-managed staging is used, explicitly authorize source UID 0 only for that root-produced handoff.

```sh
# Source-only service identity, after successful source poll, inside approved
# private handoff directory. Source credential never reaches publisher.
set -eu
umask 027
tmp=$(mktemp /absolute/shared-discovery/.projection.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT
python3 -m uam.workspace_projection --catalog /absolute/source-only/catalog.sqlite3 \
  --repo Phonezzzz/Agent-Workspace --project slavikai > "$tmp"
chmod 0640 "$tmp"
# Ensure the intended publisher-reader group via trusted directory setgid
# or explicit service configuration. fsync file and directory for durability, if needed.
mv -T -- "$tmp" /absolute/shared-discovery/projection.json
```

```sh
# Dedicated publisher service identity; no access to the source catalog.
python3 -m uam.workspace_publish \
  --projection-file /absolute/shared-discovery/projection.json \
  --source-uid 1234 \
  --source-project-path projects/SlavikAI \
  --repo Phonezzzz/Agent-Workspace --project slavikai \
  --source-branch master --expected-repo-id 1517121114 \
  --authorize-same-audience-private-index \
  --credential-file /absolute/publisher-credentials/github.token
```

Use the actual dedicated source UID, not the example number. The file input and `--catalog` are mutually exclusive; the source UID must differ from publisher UID, and actual file publication must run as non-root. Exact top-level/document schema, nonowner authority, scope/path prefix, pinned link reconstruction, safe text/secret hygiene, timestamp, count and coverage validation apply to file and catalog routes. The reader pins directory/inode, refuses symlinks, wrong UID/mode, hardlinks, oversized, malformed or duplicate-key JSON and changed in-place content; a valid atomically replaced inode is safe to read. A source actor can still lie about repository provenance; source-service code and filesystem control are trusted, metadata/branch SHA verified independently, and projection remains nonauthoritative. The publisher does not read raw SQLite or source credentials in this mode. Direct `--catalog` remains a local smoke/owner-only option, not the distinct-UID deployed route.

## Exact update, refusal, recovery

- Build the projection from stable catalog status; compare exact source branch SHA against catalog SHA before work and just before publication. Source stale/unavailable = refuse, no push. Index branch must be absent or have the reserved file and corresponding project/repo/source-branch/schema identity. A target with unrelated contents is refused, not adopted. Owner must independently restrict branch writes; a marker is not cryptographic publisher authentication.
- Generate a bounded deterministic JSON; skip if unchanged semantically (only `observed_at` is ignored, all source/content/coverage differences count). The previous timestamp remains intentionally unchanged in a no-op, not an assertion of current sync health.
- Construct direct-child commit of observed target, or initial root. A second remote ref read, then private generated pre-push check of the actual advertised old OID (also all-zero branch-creation sentinel), normal nonforce Git push, server old-OID compare and final readback protect against unexpected concurrent commits, replacement or deletion. No auto retry if dispatch or result becomes uncertain. Reconcile remote SHA and payload first.
- Source and index refs cannot be atomically compared by normal Git push without writing both. A post-push source advance emits `published_source_advanced` (nonzero exit) with the actual index commit and historical source SHA, no overwrite or rollback; every file states `currentness: verify_source_branch_at_read`. A reader MUST independently compare the exact current original source branch SHA to the index's `source_commit`; even a just-published complete index can become stale one moment later. Never infer freshness from branch existence or an observed timestamp.
- `complete` and `complete_at_source_commit` are true only if scan and enrichment are complete and not truncated, pending, failed, skipped or partially extracted; search-term truncation and any unsupported/quarantined documents also block overall completeness. `source_scan_complete`, `enrichment_complete`, `pending_jobs`, `failed_jobs`, `skipped_jobs`, `search_truncated_documents`, `extraction_partial_documents`, `unsupported_documents`, `quarantined_documents`, `unprocessed_documents`, `unsupported_sources_truncated` and `truncated` distinguish partial. Up to 64 pinned `unsupported_sources` pointers provide path/blob/commit/link and typed reason `UNSUPPORTED_FORMAT` or `QUARANTINED_CONTENT` only. The latter is a safe pointer to a withheld document whose contents matched a credential-like quarantine rule, not evidence that the credential is real. Unprocessed count is the sum of unsupported-format and quarantined counts; neither quarantined nor unsupported contents are ever exported. Inspect unsupported originals through a separately approved safe route; quarantine review requires explicit trusted owner-side procedure, not agent extraction. A partial index is discovery only, not a complete list. Incomplete/old entries never authorize dependent action; primary source must be read.
- Successful `published` or `unchanged` results include index commit, exact source commit and `complete_at_source_commit`. Errors contain safe refusal code. `push_refused_or_unknown` is ambiguous, not proof network push had no effect. If a timeout struck after a remote receipt, compare the remote current index SHA and source before considering retry; never force-write or repair automatically.

## Consumer fallback

An authorized GitHub-only client may read `uam-index:INDEX.json`, compare `source_commit` to current original ref, and retrieve exact pinned original documents from sources. If no index, stale/partial/unknown index, source inaccessible or insufficient audience proof: read authorized original files directly and disclose uncertainty. This cannot expose or update UAM curated owner decisions and cannot authenticate the author's claims. The existing scoped UAM access path remains distinct. Revoking UAM or GitHub future access cannot retract previously cloned Git objects or provider-retained data. A Git history publication is durable disclosure; do not generate it for confidential data that should remain in scoped requests only.

## Verification

`python3 -m unittest discover -s tests -p test_workspace_publish.py -v`

The suite builds isolated temporary repositories, confirms the exact source SHA and unchanged source branch, direct-child history, missing/foreign branch refusal, semantic no-op, honest partial/pending status, source advance before and after push, and a branch delete race between final preflight and actual pre-push OID check. Additional tests cover exact repo ID/name/private visibility, metadata outage and privacy change before push, token-file mode/symlink/state-directory checks, no token in Git argv, scoped header only in subprocess environment and redirect refusal on mocked HTTPS. Local bare repository fixture transport is a private testing seam only; production CLI has no file transport option. It does not execute external network operations or use credentials. Production qualification requires a new separately approved GitHub transaction and reader verification.
