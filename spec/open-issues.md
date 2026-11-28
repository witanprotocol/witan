# Open issues

Informative. Choices this draft needs that no ruling has yet settled. Requirements that depend on one are marked **Provisional** and name the issue. Identifiers are stable; resolved issues stay listed.

## Open

### OI-13. Proposing an existing private item, and withdrawing a proposal

The tool list has no `propose` or `withdraw`. In this draft a writer proposes a private item by superseding it with a `target_scope_id` (a new version), and withdraws a proposal by deleting it. The security model (BP-SEC-024, BP-AUTHZ-002) assumes an in-place `propose` (private to pending, same id) and a `withdraw` (pending to private).

- A. Keep supersede and delete (this draft). Nine tools; no new transitions. Proposing makes a new version id, and withdrawing loses the item.
- B. Add `brain_propose` and `brain_withdraw` (eleven tools), with transitions private to pending and pending to private on the same version. Matches the security model and is clearer to agents. Two more tools to secure and test.

### OI-06. Does removing a published version restore its predecessor?

Provisional: rollback restores the superseded predecessor (`BP-ERA-032`); an ordinary delete does not (`BP-ERA-012`).

- A. Rollback restores, delete does not (this draft). Rollback undoes a bad correction; a delete means "this knowledge is gone".
- B. Neither restores. Simplest; after a rollback of a poisoned correction, the good version must be re-proposed.
- C. Both restore. A delete can silently bring back older knowledge the steward did not review again.

### OI-04. Version numbers

Provisional: `version` counts only predecessors visible to the caller (`BP-ITEM-022`).

- A. Per-caller count (this draft). Leak-free; the same version may show different numbers to different callers.
- B. Drop the `version` integer; the `supersedes` chain is the only order. Leak-free and stable; less convenient to show.
- C. Count only published versions in the same scope. Stable for scope members, because the successor keeps the scope (BP-AUTHZ-041); a writer's private drafts do not count.

### OI-08. Project domain for identifiers

The extension identifier `org.brainprotocol/brain`, the schema `$id` base `https://brainprotocol.org/schemas/0.1/` and the PROV namespace `https://brainprotocol.org/ns/0.1#` assume the project controls `brainprotocol.org`. Under the MCP extensions framework an extension identifier never changes, so this must be settled before any client ships.

### OI-10. Tool set and names

This draft adds `brain_list_scopes` (agents need a scope id to propose) and prefixes every tool with `brain_` using underscores (clients that pass names to model function calling reject dots).

- A. Keep both (this draft).
- B. No list tool: accept scope names in `target_scope_id`. Names are not unique and are confidential (BP-AUTHZ-035).

### OI-09. Label vocabulary

Provisional: each deployment configures its label names and order (`BP-ITEM-031`).

- A. Deployment-defined (this draft). Fits existing company schemes; labels differ between brains.
- B. A fixed protocol set (for example modelled on TLP 2.0). Interoperable; may not match a company's scheme or a later Purview mapping.

### OI-12. Where extension-only data goes

This draft puts `provenance.history` into `structuredContent` as an optional field, present only when the extension is negotiated.

- A. Optional fields in `structuredContent` (this draft). One output schema; SDKs read one place.
- B. Result `_meta` under the extension identifier. Plain results stay byte-identical; data is split across two places.

### OI-11. URL-mode elicitation for confirmation links

MCP 2026-07-28 URL-mode elicitation (through multi round-trip requests) is the standard way to send a user to an out-of-band page. This draft returns the link in the tool result only, which works in every client.

- A. Link in the result only (this draft).
- B. Also allow URL-mode elicitation when the client declares `elicitation.url`. Better client UI; client support is uneven, and the client's `accept` must never count as approval.

### OI-14. Size limits

`title` up to 200 and `content` up to 16384 characters (`BP-ITEM-041`). Fixed limits make tests simple; long documents belong in their source system and can be cited.

### OI-15. Confirmation link lifetime

`BP-WRT-027` says SHOULD NOT exceed 24 hours. A shorter default (for example 1 hour) reduces exposure; stewards may then need a new link more often. The page lists pending items without a link anyway (`BP-WRT-024`).

## Resolved

| Issue | Ruling |
|---|---|
| OI-01. Deleting a shared item | Confirmation link and approval page, never direct (BP-SEC-040). |
| OI-02. Derived items when a source is removed | They become `withheld`, never removed automatically (BP-SEC-038, `BP-ERA-011`). |
| OI-03. Scope of a successor | Same scope as the predecessor (BP-AUTHZ-041, `BP-WRT-030`). |
| OI-05. Rejecting through an agent | Allowed for stewards with a reject grant (BP-SEC-032). |
| OI-07. Pseudonym mapping | Random pseudonym, no mapping kept (BP-SEC-046). |
| On-behalf-of in version 0.1 | Out of scope; custom apps sign in through the brain (BP-PRIN-020, `spec/layers.md`). |
