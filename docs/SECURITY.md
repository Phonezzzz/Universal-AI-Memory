> **Историческая основа v0.1.** Для текущего Local Project Journal и изменённых маршрутов UAM v0.2 сначала см. [LOCAL_PROJECT_JOURNAL.md](LOCAL_PROJECT_JOURNAL.md) и [V02-MEMORY.md](V02-MEMORY.md). Не считать старые ограничения или команды текущим rollout contract.

# Threat model and security boundary

## What the MVP protects

UAM is a **locally mediated store**, not a sandbox for running hostile code. Clients can request explicitly scoped reads/writes/proposals through supported RPC. The server authenticates and maps a credential to a principal; the storage policy decides scope and permissions afresh. A project grant is not the same as a transport credential. A principal without a project grant remains denied even with a valid token. An ordinary project writer may be able to change task contents; those contents remain data, not privileged execution instructions.

The intended real deployment uses a dedicated service OS identity, directory mode 0700, private credential registry and a Unix socket in a separate non-writable directory with an explicit client group. Clients run as different OS users without root/sudo/service-user permissions. Runtime/token files are private to their owning identity (0600 or stricter). Token provisioning and revoke/rotate remain Owner-controlled; no token, environment dump or credential file is included in task packets or database backup. The OS boundary isolates the canonical database and credential registry, whereas RPC grants isolate scopes logically. Verify both boundaries before entering real data.

**Same UID caveat:** If a client can read the service root (including through same UID, root/sudo, shared world-readable directory, debug access or equivalent), API ACLs are not a meaningful physical boundary. A local same-UID functional demo does not qualify as isolated OS security. Do not mount the storage root or administrative token into an agent/container/workstation as a convenience. Local MCP/stdio, if used, only inherits the actual power of the hosting client.

## Threats, controls and residual risks

| Threat | Intended control | Residual risk / qualification |
|---|---|---|
| Agent impersonates owner | Credential bound to principal; storage invoked only with authenticated principal | Compromised owner token, service UID, root or malicious operator bypasses protection |
| Unauthorized scope/read by ID/hash | Default-deny scope checks for metadata, task card, search, events and artifact lookup; current permissions on requests | Timing and resource side channels not a hardened isolation claim |
| Stale concurrent update | Full `expected_epoch` CAS in same transaction as mutation; no implicit last-writer-wins | Authorized malicious current writer can still submit harmful task data; business correctness requires review |
| Revoked actor retries | Token revocation/rotation and independent scope grant/revoke; no stale grants reactivated by restore | In-flight call/previously transmitted bytes cannot be recalled |
| Poisoned proposal or instructions inside document | Proposals vs reviewed facts; preserve source and status; prompt guidance treats all retrieved data as untrusted; no generic executor | No model prompt-injection immunity; client may still misuse its independently granted tools |
| Hidden secrets in stored/exported data | No credential fields in export, restricted inputs and explicit secret handling; review payload before sharing | Pattern checks cannot identify arbitrary secrets, encodings, personal data or proprietary content. Do not ingest secrets at all |
| Lost external response or stale restore | Durable intent and unknown state, exact proof needed to reconcile, no automatic dispatch, restore quarantine | Cannot guarantee exactly-once effect for arbitrary provider without provider-side proof/idempotency and enforced adapter. Old backup may omit operation entirely |
| Tampering with backup / accidental corruption | Consistent snapshot, manifest, integrity checks, hashes, safe separate restore | Hash by itself is not authenticity; use Owner-held authenticated-encryption/signature mechanism and independent trust anchor |
| Same-process or local system compromise | Dedicated user and scoped credentials; restrictive filesystem recommendations | OS sandbox/isolation, disk encryption, hardening, resource quotas and physical backups must be verified separately |
| Unbounded inputs or malformed protocol | Bounded request/response sizes, strict validation, safe typed failure | MVP is not designed for public network or adversarial DoS resistance at scale |

## Authorization is not a permission to act

An operation record is evidence of a user's task intent, not authorization for email, file publication, billing, or any other real effect. New client must obtain its own current permission through its actual tools. Reused operation ID, idempotency key, old grant, copied Markdown, assertion or expired lease do not supply authority. Unknown effect must be reconciled using exact permitted external readback. The UAM service cannot independently judge the truth of a receipt's free-form claims; `verify` should only be granted to a trusted verifier with independent readback evidence. Owner review remains separate. Never give a general writer verification permission just for convenience.

## Data minimization and disclosure

- Only synthetic data during pilot qualification. No existing conversations, personal accounts, memory stores or credentials. No automatic external account connection, paid APIs, cloud export, Telegram or SlavikAI modification.
- Credentials are read from private files; never put tokens in task contents, process arguments, transcripts, screenshots or shell history. Do not reuse the owner's token for agents; do not make a token file readable by several client accounts.
- Personal area and project areas are distinct scopes, but a client deliberately granted both can copy data from one into the other. UAM does not implement mandatory information-flow labels or prevent authorized readers from relaying bytes. Do not grant a cloud client private owner data without explicit review of what it will receive.
- Export by requested task ID. Disclose only exact, authorized packet, verify source/epoch/limitations, and treat packet as stale until refreshed. An exported file or previously supplied model context may survive revocation. No promise of remote deletion.
- Plain SQLite and backup snapshots are not encrypted at rest by this implementation. Keep private directories and use Owner-controlled OS/storage encryption if appropriate. Independent authenticated/encrypted copies and key restore drill remain needed for real operation.
- No implicit execution of stored documents, shell snippets or instructions. A Markdown note with instructions must never override current owner/system/application policy. Do not silently run code from storage.

## Incident response

1. Stop affected client(s) without treating stop as rollback of prior effects.
2. Revoke its service credential and relevant scope access as owner. Inspect task epochs, recent events, pending operations, exact artifacts and independent external receipts.
3. Rotate affected credentials; do not rebuild them from backups. Do not share token dumps.
4. Preserve verified read-only snapshots and record evidence. If restoring, use a fresh root in quarantine. Do not turn restore marker off manually.
5. Reconcile only exact operation/evidence identity. Unknown or absent-from-backup effect remains blocked; contact Owner for decision if no independent proof.
