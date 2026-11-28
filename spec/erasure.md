# Erasure

Requirement prefix: `BP-ERA-`.

## Purpose

Defines three separate removal operations:

1. **Deleting an item version**: removes that version and everything derived from it inside the brain's stores. Available through `brain_delete` for the writer's own private and pending versions, and through a confirmed steward action for shared versions.
2. **Personal-data erasure**: an admin action for one person. It removes the person's private and pending items and pseudonymises their identity in provenance and history. Items already approved into a group or org scope stay, as company knowledge.
3. **Rollback**: a steward action that removes everything a given person or agent wrote in the scopes the steward stewards.

Published items that were derived from something removed are never removed automatically. They become `withheld` until a steward of their scope decides.

The security requirements for all three are BP-SEC-038 to BP-SEC-047 in `spec/security/access-model.md`. This section defines the observable behaviour in terms of the item model and the lifecycle.

## Builds on

- GDPR Article 4(5) for the meaning of pseudonymisation. Under BP-SEC-046 the brain keeps no mapping back to the person, which goes further than pseudonymisation strictly requires.
- W3C PROV invalidation (`prov:wasInvalidatedBy`) for how erasure and withholding appear in provenance (`spec/provenance.md`).
- New here: the split between item deletion, personal-data erasure and rollback, and the withheld state for derived items. No existing standard covers erasure across derived knowledge.

## Normative requirements

### Erasing a version

**BP-ERA-001.** Erasing a version MUST remove its title, content, label and sources, and every index entry, embedding, chunk, cache entry and pending proposal or declassification that refers to it, from every store the server controls, before the operation is reported complete (BP-SEC-042, including the backup rule there).

**BP-ERA-002.** Once an erase operation has completed, tools MUST NOT return the version or any part of it. A `brain_search` for its exact title or content MUST NOT return it, and `brain_get` for its id MUST return `not_found`.

**BP-ERA-003.** The server MAY keep a tombstone of an erased version for audit: its id, `org_id`, scope id, status `erased`, timestamps and provenance events (pseudonymised where `BP-ERA-020` applies). A tombstone MUST NOT hold the title, content, label or sources, and MUST NOT be returned by any tool.

**BP-ERA-004.** Every tool MUST treat an `erased` or `withheld` version exactly as a version that never existed (`BP-TOOL-008`, BP-AUTHZ-030).

### Deleting through `brain_delete`

**BP-ERA-010.** The writer of a `private` or `pending` version MAY delete it through an agent; the server erases it at once (T7). A `published` or `superseded` version can be deleted only by a steward of its scope, confirmed on the approval page; through MCP the request returns a confirmation link only (BP-SEC-040, `BP-TOOL-902`).

**BP-ERA-011.** When a version is erased, rolled back or withheld, every `published` version that lists it as a declared or observed source MUST move to `withheld` (T10), and the rule applies again to versions derived from those (BP-SEC-038). The server MUST NOT erase derived versions automatically.

**BP-ERA-012.** **Provisional** (OI-06). Deleting a `published` version does not restore its predecessor: the predecessor stays `superseded`. Only rollback restores (`BP-ERA-032`).

### Personal-data erasure

**BP-ERA-020.** A personal-data erasure of a person MUST be performed by an admin on the admin page. It MUST:

1. erase every version of which the person is the writer and which is in the person's private scope, whatever its status (`private`, `pending`, or a `superseded` private draft), applying `BP-ERA-001` and `BP-ERA-011` to each;
2. leave in place every version the person wrote that was already published into a group or org scope, including superseded ones (BP-SEC-044);
3. replace the person in every `writer`, `approver` and event `actor` with one pseudonymous principal reference: a random id, `pseudonymised: true` and no `display_name`; the same pseudonym for every record of that person; and no mapping kept from pseudonym to person (BP-SEC-046);
4. record a `pseudonymise` event, with the admin as actor, on each version it changed;
5. meet BP-SEC-043 and BP-SEC-047 (sessions revoked, audit record without personal data).

**BP-ERA-021.** After a personal-data erasure has completed, tool results and the approval page MUST NOT contain the person's former principal id or display name.

**BP-ERA-022.** Agent references (`client_id`, name, assurance) are not personal data of the erased person and MUST be left unchanged.

**BP-ERA-023.** Personal-data erasure does not look for personal data inside the content of shared items (BP-SEC-045). Removing such content is done by a steward with `brain_supersede` or a confirmed delete.

### Rollback

**BP-ERA-030.** Rollback MUST be performed by a steward on the admin page, for the scopes they steward, or by an admin for all scopes (BP-SEC-041). It selects every version in those scopes whose provenance names a given writer or a given agent, optionally within a time range. Selection by a pseudonymised writer MUST work.

**BP-ERA-031.** Before confirming, the page MUST show the steward the versions selected. On confirmation each selected version MUST move to `withheld` (T10) or be erased (T8), as the steward chooses, and `BP-ERA-011` applies. Each change is recorded as a `rollback` event.

**BP-ERA-032.** **Provisional** (OI-06). When rollback removes a `published` version whose predecessor is `superseded` and not itself selected, the predecessor MUST return to `published` (T9).

**BP-ERA-033.** No tool, argument or extension can start a rollback or a personal-data erasure.

## Data shapes

Erasure adds no new shapes. It uses the `withheld` and `erased` values of `Status`, the `withhold`, `restore`, `delete`, `erase`, `rollback` and `pseudonymise` event activities, and `PrincipalRef.pseudonymised` (`schemas/common.schema.json`, `schemas/provenance.schema.json`).

## Examples

A writer deleting her own pending version, and a steward requesting deletion of a published one, are shown in `spec/tools.md` (`brain_delete`).

A published item after its writer's personal-data erasure, as returned with the extension negotiated (`schemas/examples/item.pseudonymised.example.json`). The item stays; the writer and her history entries are a pseudonym; the approver is unchanged:

<!-- include: item.pseudonymised.example.json -->
```json
{
  "id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS",
  "org_id": "org_7f3k2m",
  "version": 1,
  "status": "published",
  "scope": {
    "id": "scp_sales_emea",
    "type": "group",
    "name": "Sales EMEA"
  },
  "title": "EMEA discount approval threshold",
  "content": "Discounts above 15% on EMEA deals need sign-off from the regional sales lead before the quote is sent.",
  "label": {
    "name": "internal",
    "rank": 1
  },
  "agent_written": true,
  "trust_level": "reviewed",
  "provenance": {
    "writer": {
      "id": "usr_psn_8XkQ2v",
      "type": "user",
      "pseudonymised": true
    },
    "agent": {
      "client_id": "https://chat.example.com/oauth/client-metadata.json",
      "name": "Example Chat",
      "assurance": "A2"
    },
    "created_at": "2026-11-20T09:02:11Z",
    "approver": {
      "id": "usr_pr1y4n4",
      "type": "user",
      "display_name": "Priya Nair"
    },
    "approved_at": "2026-11-20T11:40:03Z",
    "sources": [
      {
        "type": "external",
        "uri": "https://docs.example.com/policies/emea-pricing",
        "title": "EMEA pricing policy",
        "accessed_at": "2026-11-20T08:55:00Z"
      }
    ],
    "history": [
      {
        "activity": "write",
        "at": "2026-11-20T09:02:11Z",
        "actor": {
          "id": "usr_psn_8XkQ2v",
          "type": "user",
          "pseudonymised": true
        },
        "agent": {
          "client_id": "https://chat.example.com/oauth/client-metadata.json",
          "name": "Example Chat",
          "assurance": "A2"
        },
        "channel": "mcp"
      },
      {
        "activity": "propose",
        "at": "2026-11-20T09:02:11Z",
        "actor": {
          "id": "usr_psn_8XkQ2v",
          "type": "user",
          "pseudonymised": true
        },
        "agent": {
          "client_id": "https://chat.example.com/oauth/client-metadata.json",
          "name": "Example Chat",
          "assurance": "A2"
        },
        "channel": "mcp"
      },
      {
        "activity": "approve",
        "at": "2026-11-20T11:40:03Z",
        "actor": {
          "id": "usr_pr1y4n4",
          "type": "user",
          "display_name": "Priya Nair"
        },
        "agent": null,
        "channel": "approval_page"
      },
      {
        "activity": "pseudonymise",
        "at": "2026-12-15T08:00:00Z",
        "actor": {
          "id": "usr_4dm1n01",
          "type": "user",
          "display_name": "Brain Admin"
        },
        "agent": null,
        "channel": "admin",
        "reason": "Personal-data erasure request"
      }
    ]
  }
}
```

## Error cases

| Situation | Result |
|---|---|
| `brain_delete` by someone other than the writer on a private or pending version | `not_found` |
| `brain_delete` on a shared version by a non-steward | `not_found` |
| `brain_delete` on a shared version by a steward | `confirmation_required` and a link; nothing erased yet |
| Any tool call naming an erased or withheld version | `not_found` (`BP-ERA-004`) |

## Security considerations

- **Derived knowledge** cannot outlive its sources unseen: removing a source withholds what was built on it (`BP-ERA-011`), so a poisoned or wrongly shared item cannot keep spreading through summaries. Undeclared derivations are caught only as far as observed sources reach (BP-SEC-035).
- **Rollback is the poisoning remedy.** It works by writer and by agent, so a compromised client's writes can be removed in one action, and it keeps working after the writer is erased (`BP-ERA-030`).
- **Pseudonyms** are random and unmapped, so the history cannot be re-linked to the person by the brain. Content about the person in shared items is a known limit (`BP-ERA-023`).
- **Backups** are a common place for erased data to survive. BP-SEC-042 requires replaying the erasure log on restore.
- For review by the security model owner: all requirements in this section.
