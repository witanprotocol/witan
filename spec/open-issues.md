# Open issues

Informative. Choices this draft needs that no ruling has yet settled. Requirements that depend on one are marked **Provisional** and name the issue. Identifiers are stable; resolved issues stay listed with the ruling. All issues below marked resolved were resolved on 2026-11-28.

## Open

### OI-16. Private versions derived from a source that is later removed

`REQ-ERA-011` leaves a writer's `private` versions unchanged when one of their sources is erased or withheld, because only the writer can see them and the writer could see the source. The recorded `observed_sources` still name the removed source. The draft does not say what happens when the writer later proposes such a version (T14).

- A. Propose is allowed; the removed source is ignored by the source checks. Simple; content from a deliberately deleted item can reach a wider scope with nobody from the source scope involved.
- B. Propose is allowed, but a removed source counts as incompatible and needs a declassification by a steward of its former scope, as if it still existed. Safe; the source steward is asked about an item that no longer exists.
- C. The cascade also returns such private versions to the writer with a notice, and propose is refused while a source is removed. Safest; most work for the writer, and the private version is no longer usable as written.

### OI-17. Rejection reasons for the writer

`REQ-PROV-010` keeps every `reason` out of tool results, so that a steward's withhold or rollback reason cannot reveal a hidden source. That also hides a steward's rejection reason from the writer, who is the person who needs it.

- A. No reason in any tool result (this draft). One simple rule; the writer sees why only on a brain page, or not at all.
- B. The `reason` of a `reject` event by a steward of the target scope is returned to the writer only. Useful; one more filtering rule to test, and stewards must know their rejection text is shown to the writer.

## Resolved

All resolved on 2026-11-28.

| Issue | Ruling | Rationale |
|---|---|---|
| OI-01. Deleting a shared item | Confirmation link and approval page, never direct (REQ-SEC-040). | A deleted shared item affects everyone in the scope, so a human confirms it outside the agent. |
| OI-02. Derived items when a source is removed | They become `withheld`, never removed automatically (REQ-SEC-038, `REQ-ERA-011`). | Hides possibly tainted knowledge at once without destroying work a steward may want to keep. |
| OI-03. Scope of a successor | Same scope as the predecessor (REQ-AUTHZ-041, `REQ-WRT-030`). | A correction must not move knowledge to a wider or narrower audience. |
| OI-04. Version numbers | Count only versions published in the same scope; private and pending versions carry none (`REQ-ITEM-022`). | Stable for every member of the scope and never reveals drafts or proposals. |
| OI-05. Rejecting through an agent | Allowed for stewards with a reject grant (REQ-SEC-032). | Rejecting only narrows visibility. |
| OI-06. Does removing a published version restore its predecessor? | Rollback moves the predecessor to `withheld` and a steward restores it with one action; a delete never restores (`REQ-ERA-012`, `REQ-ERA-032`). Restoring a version withheld because of a removed source in another scope also needs that scope's steward (`REQ-WRT-061`). | Nothing comes back into view without a steward seeing it. |
| OI-07. Pseudonym mapping | One random person handle from the first sign-in; erasure makes it unresolvable and rewrites nothing (REQ-SEC-046, REQ-CRYPT-050, `REQ-PROV-009`). | Records and backups never hold a name, and rollback by writer keeps working after erasure. |
| OI-08. Project domain for identifiers | `witanprotocol.dev`: extension identifier `dev.witanprotocol/witan`, schema `$id` base `https://witanprotocol.dev/schemas/0.1/`, PROV namespace `https://witanprotocol.dev/ns/0.1#` (`REQ-EXT-001`). | An extension identifier can never change, so it follows the project domain. |
| OI-09. Label vocabulary | Deployment-defined (`REQ-ITEM-031`). | Fits each company's existing scheme; labels carry no access meaning in version 0.1. |
| OI-10. Tool set and names | Keep `brain_list_scopes` and the `brain_` prefix. | Agents need scope ids, and the prefix describes the tools to models independently of the product name. |
| OI-11. URL-mode elicitation for confirmation links | Link in the tool result only in version 0.1 (`REQ-WRT-028`). | Works in every client, and a client's accept can never be mistaken for approval. |
| OI-12. Where extension-only data goes | Optional fields in `structuredContent` (`REQ-EXT-008`). | One output schema; SDKs read one place. |
| OI-13. Proposing an existing private item, and withdrawing a proposal | Eleven tools: `brain_propose` and `brain_withdraw` change the state of the same version (T14, T15). | Proposals keep their recorded sources and withdrawing keeps the writer's copy. |
| OI-14. Size limits | Title 200, content 16384 characters (`REQ-ITEM-041`). | Fixed limits are simple to test; long documents stay in their source system and are cited. |
| OI-15. Confirmation link lifetime | 1 hour by default, 24 hours at most (`REQ-WRT-027`). | Short exposure of a leaked link; the page lists pending items without a link anyway. |
| On-behalf-of in version 0.1 | Out of scope; custom apps sign in through the brain (REQ-PRIN-020, `spec/layers.md`). | No token exchange is needed for the first deployments. |
