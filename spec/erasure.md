# Erasure

Requirement prefix: `REQ-ERA-`.

## Purpose

Defines three separate removal operations:

1. **Deleting an item version**: removes that version and everything derived from it inside the brain's stores. Available through `brain_delete` for the writer's own versions in their private scope, and through a confirmed steward action for shared versions.
2. **Personal-data erasure**: an admin action for one person. It removes the person's private and pending items and makes their identity unresolvable in provenance and history. Items already approved into a group or org scope stay, as company knowledge.
3. **Rollback**: a steward action that removes everything a given person or agent wrote in the scopes the steward stewards.

Published and superseded shared versions that were derived from something removed are never removed automatically. They become `withheld` until a steward of their scope decides. Nothing that has been erased can come back (REQ-CRYPT-058), and a delete never brings back an earlier version.

The security requirements for all three are REQ-SEC-038 to REQ-SEC-047 in `spec/security/access-model.md`; the mechanism (destroying keys) is in `spec/security/crypto/key-management.md`. This section defines the observable behaviour in terms of the item model and the lifecycle.

## Builds on

- GDPR Article 4(5) for the meaning of pseudonymisation. Every record refers to a person by a random handle from the first sign-in (REQ-CRYPT-050); erasure destroys the person record, the person key and the lookup entry, so no mapping back to the person remains in the live system (REQ-SEC-046, REQ-CRYPT-051). That goes further than pseudonymisation strictly requires.
- Crypto-shredding (REQ-CRYPT-054): each deletion destroys the version's data key in the same operation, so backups cannot bring it back.
- W3C PROV invalidation (`prov:wasInvalidatedBy`) for how erasure and withholding appear in provenance (`spec/provenance.md`).
- New here: the split between item deletion, personal-data erasure and rollback, and the withheld state for derived items. No existing standard covers erasure across derived knowledge.

## Normative requirements

### Erasing a version

**REQ-ERA-001.** Erasing a version MUST remove its title, content, label and sources, its listed scopes (REQ-SEC-084), the scopes set aside for it (REQ-SEC-085) and the time it last came back to its writer (`spec/brain-page.md` REQ-BRAIN-030), and every index entry, embedding, chunk and cache entry derived from it, and the version's own proposal and declassification records, from every store the server controls, before the operation is reported complete (REQ-SEC-042, including the backup rule there). Three things stay, and none of them holds a title or content: the copy of IDs that REQ-SEC-070 item 7 keeps for a day; the entries of the read log and the read audit until they expire, of which a personal-data erasure removes those of the erased person (an entry of the kind `listed` can name a listed scope of the version, REQ-SEC-070 item 5); and the audit records (`spec/audit-log.md` REQ-AUD-061), of which `version.set_aside` names the scope that was set aside. The mechanism MUST include destroying the version's data key in the same operation (REQ-CRYPT-054). Erasing a version MUST NOT erase or change any other version, except as `REQ-ERA-010` and `REQ-ERA-011` require.

**REQ-ERA-002.** Once an erase operation has completed, tools MUST NOT return the version or any part of it. A `brain_search` for its exact title or content MUST NOT return it, and `brain_get` for its id MUST return `not_found`. No path, including restore, rollback and backup restore, can return an erased version to any other state (REQ-CRYPT-058).

**REQ-ERA-003.** The server MAY keep a tombstone of an erased version for audit: its id, `org_id`, scope id, its writer's handle, status `erased`, timestamps, provenance events, which refer to people only by handle (`REQ-PROV-009`) and hold no agent `name` (`REQ-PROV-013`), and the server's own identifier of its chain (the versions linked by `supersedes`), which no tool, page or export returns. A tombstone MUST NOT hold the title, content, label or sources, the listed scopes, the scopes set aside or the time the version last came back, and MUST NOT be returned by any tool. The time the version last came back means the value that `spec/brain-page.md` REQ-BRAIN-030 keeps for its page; an event that the tombstone holds keeps its own time. The server MUST keep, apart from the tombstone, what it needs so that `REQ-ITEM-022` never gives a number twice and `REQ-WRT-061` still finds the later versions of the item, and so that, as long as a version that corrects it exists, `REQ-WRT-030` and `REQ-TOOL-111` still find the scope of an erased predecessor and that it is erased, and so that, as long as a source snapshot, a copy that REQ-SEC-070 item 7 keeps or a read log entry within the observation window names an erased version, the walk of REQ-SEC-059 still finds the group or org scope that it was erased from.

**REQ-ERA-004.** Every tool MUST treat an `erased` or `withheld` version exactly as a version that never existed (`REQ-TOOL-008`, REQ-AUTHZ-030). One exception: `brain_propose` refuses a correction whose predecessor is `withheld` or `erased`, under the conditions of `REQ-TOOL-111`.

### Deleting through `brain_delete`

**REQ-ERA-010.** The writer of a version in their private scope (`private`, `pending`, or a superseded private draft) MAY delete it through an agent; the server erases it at once (T7), together with its earlier private drafts (`REQ-TOOL-901`). `REQ-ERA-011` and REQ-SEC-070 item 7 apply to each version it erases. A `published` version, or a `superseded` version in a group or org scope, can be deleted only by a steward of its scope, confirmed on the approval page; through MCP the request returns a confirmation link only (REQ-SEC-040, `REQ-TOOL-902`). That page MUST always show the same sentence, whether or not there are any such notes, saying that private notes written with the help of this one stay with their writers, and that a note is not hidden only because its writer saw the title of this one (REQ-SEC-084 item 6).

**REQ-ERA-011.** (REQ-SEC-038, REQ-SEC-050, REQ-SEC-051.) The source set of a version D is its declared `sources`, its `observed_sources` and its `supersedes` predecessor. A version of which D's writer saw only the title in a list (REQ-SEC-084) is not in it. It also holds every version that the source chain of D names (REQ-SEC-059). When a version V is erased, or is withheld because of this rule or because a rollback selected it, the server MUST, in the same operation, for every version D whose source set contains V, and for every version D built on one of those, whatever state the versions between are in:

1. move D to `withheld` if D is `published` (T10) or `superseded` in a group or org scope (T13), and apply this rule again with D in place of V;
2. return D to `private` if D is `pending` (T4, a system reject under `REQ-WRT-041`), voiding the declassifications and links of that proposal;
3. leave D unchanged if D is `private` or a superseded private draft. If the writer later proposes D, V is checked under `REQ-WRT-037`, unless `REQ-TOOL-111` refuses the proposal.

Exception: when V is in a private scope (`private`, `pending`, or a superseded private draft), its removal MUST NOT change any D, except that, when V is `pending` at the moment it is removed, a `pending` D of another writer whose source set contains V is returned under item 2 (REQ-SEC-051). Only its writer could read it (and, for a pending version, the target scope's stewards, who are covered by REQ-SEC-052), and its own sources are already in each dependant's snapshot (`REQ-PROV-007`, `REQ-PROV-011`), so the cascade still follows the shared sources behind V. A version withheld by `REQ-ERA-032` does not trigger this rule; erasing it later does. The server MUST NOT erase any D automatically, and restoring V MUST NOT restore any D (`REQ-WRT-061`). Each D keeps its own source chain (REQ-SEC-059, `REQ-PROV-011`), so erasing V does not lose the versions behind V: when D is later restored or proposed, the removed-source walk continues behind V and behind every other source that does not pass. Erasing a version that is already `withheld` does not change a version built on it that was restored or proposed after it became `withheld`. The server decides this by the order in which it recorded the two events, not by a clock; when that order is not known, the version built on it is changed. A replay of the erasure log applies this rule to an entry with a scope without this exception and without the rule on a version that is already `withheld` (REQ-CRYPT-062).

**REQ-ERA-012.** Deleting a `published` version MUST NOT restore its predecessor: the predecessor stays `superseded`.

### Personal-data erasure

**REQ-ERA-020.** A personal-data erasure of a person MUST be performed by an admin on the admin page, with the fresh sign-in of `REQ-WRT-020`. It MUST:

1. erase every version in the person's private scope, whatever its status (`private`, `pending`, or a superseded private draft), applying `REQ-ERA-001` to each; by the exception in `REQ-ERA-011`, this withholds nothing, so the person's published versions stay readable;
2. leave in place every version the person wrote that was already published into a group or org scope, including superseded ones (REQ-SEC-044);
3. destroy the person record, the person key and the lookup entry as REQ-CRYPT-053 requires, so that the person's handle can no longer be resolved; the server MUST NOT rewrite provenance or history and MUST NOT replace the handle (`REQ-PROV-009`);
4. add no event to any item, also none to the versions that item 1 erases; apart from the notices of item 6, the erasure is recorded only in the audit log, without personal data (REQ-SEC-047);
5. meet REQ-SEC-043 and REQ-SEC-047 (sessions revoked, audit record without personal data), and show the admin the confirmation REQ-CRYPT-057 requires;
6. tell every admin of the org that an erasure was started, and when, through the channels and with the next-sign-in fallback of REQ-SEC-062 item 4. The notice names the person only by handle. The notice page names the acting admin by handle; a notice sent outside the brain says only "an admin" (REQ-CRYPT-112). The page MUST say before the confirmation that the record of what this person opened is deleted too.

**REQ-ERA-021.** After a personal-data erasure has completed, every reference to the person in tool results and on the approval and admin pages MUST carry the same handle as before with `pseudonymised: true` and no `display_name` (`REQ-PROV-009`), and MUST NOT contain the person's former display name or any directory identifier (subject, email, UPN). A person who signs in again after erasure gets a new handle and nothing of their former private scope (REQ-CRYPT-052).

**REQ-ERA-022.** Agent references (`client_id`, name, assurance) are not personal data of the erased person and MUST be left unchanged, except that a tombstone holds no agent `name` (`REQ-ERA-003`).

**REQ-ERA-023.** Personal-data erasure does not look for personal data inside the content of shared items (REQ-SEC-045). Removing such content is done by a steward with `brain_supersede` or a confirmed delete.

### Rollback

**REQ-ERA-030.** Rollback MUST be performed by a steward on the admin page, for the scopes they steward, or by an admin for all scopes (REQ-SEC-041), with the fresh sign-in of `REQ-WRT-020`. It selects every `published` version and every `superseded` version in those scopes whose provenance names a given writer or a given agent, optionally within a time range, and every `pending` version whose target scope is one of those scopes and which names that writer or agent. Selection by the handle of an erased writer MUST work.

**REQ-ERA-031.** Before confirming, the page MUST show the steward the versions selected and the predecessors `REQ-ERA-032` would withhold. The page MUST show titles, versions and numbers only for versions the person may read. For every other version that is selected or that `REQ-ERA-032` would withhold, including a `pending` version whose source-scope confirmations are not complete, it MUST show nothing, and one fixed sentence MUST say in every case that versions the person cannot see may be affected too. A change among versions it does not show MUST NOT make the confirmation fail. On confirmation each selected `published` or `superseded` version MUST move to `withheld` (T10, T13) or be erased (T8), as the steward chooses, and `REQ-ERA-011` applies; each selected `pending` version MUST be rejected (T4). Each change is recorded as a `rollback` event. A server of version 0.1 MAY offer only `withheld` in this step, if a steward can erase a withheld version on the admin page and its documentation says so.

**REQ-ERA-032.** (REQ-SEC-054.) When rollback withholds or erases a `published` version whose predecessor is `superseded` and not itself selected, the predecessor MUST move to `withheld` (T13). It MUST NOT return to `published` without a steward: the page MUST let a steward of its scope restore it with one action in the same session (T11, `REQ-WRT-061`), and otherwise it stays withheld.

**REQ-ERA-033.** No tool, argument or extension can start a rollback or a personal-data erasure.

## Data shapes

Erasure adds no new shapes. It uses the `withheld` and `erased` values of `Status`, the `withhold`, `restore`, `delete`, `erase` and `rollback` event activities (never returned by tools, `REQ-PROV-010`), and `PrincipalRef.pseudonymised` (`schemas/common.schema.json`, `schemas/provenance.schema.json`).

## Examples

A writer deleting her own pending version, and a steward requesting deletion of a published one, are shown in `spec/tools.md` (`brain_delete`).

A published item after its writer's personal-data erasure, as returned with the extension negotiated (`schemas/examples/item.pseudonymised.example.json`). The item stays. The writer and her history entries keep the same handle as before, now with `pseudonymised: true` and no display name; nothing was rewritten and no event was added. The approver is unchanged:

<!-- include: item.pseudonymised.example.json -->
```json
{
  "id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb",
  "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
  "version": 1,
  "status": "published",
  "scope": {
    "id": "scp_2d89jyapp79btcgaw8h2v5twdy",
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
      "id": "usr_77myd823y1fgdh651n6391xnzs",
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
      "id": "usr_mh6q9z4jz3w01fw761pjkef5q9",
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
          "id": "usr_77myd823y1fgdh651n6391xnzs",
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
          "id": "usr_77myd823y1fgdh651n6391xnzs",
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
          "id": "usr_mh6q9z4jz3w01fw761pjkef5q9",
          "type": "user",
          "display_name": "Priya Nair"
        },
        "agent": null,
        "channel": "approval_page"
      }
    ]
  }
}
```

## Error cases

| Situation | Result |
|---|---|
| `brain_delete` by someone other than the writer on a version in a private scope | `not_found` |
| `brain_delete` on a shared version by a non-steward, or through an agent without the grant `REQ-TOOL-012` requires | `not_found` |
| `brain_delete` on a shared version by a steward | `confirmation_required` and a link; nothing erased yet |
| Any tool call naming an erased or withheld version | `not_found` (`REQ-ERA-004`) |
| Restore of an erased version, by any path | Not possible (`REQ-ERA-002`) |

## Security considerations

- **Derived knowledge** cannot outlive its sources unseen: removing a source withholds what was built on it, including superseded versions that are still readable as history (`REQ-ERA-011`), so a poisoned or wrongly shared item cannot keep spreading through summaries. Undeclared derivations are caught only as far as observed sources reach (REQ-SEC-035).
- **Own drafts do not cascade.** Whether a published item survives its writer's erasure must not depend on which tool the writer used to propose it. Removing a version in a private scope therefore never withholds anything; its taint was copied into its dependants at write time (`REQ-ERA-011`, `REQ-PROV-007`).
- **Rollback is the poisoning remedy.** It works by writer and by agent, also clears their pending proposals, so a compromised client's writes can be removed in one action, and it keeps working after the writer is erased (`REQ-ERA-030`). It never republishes an older version without a steward step (`REQ-ERA-032`), because that version may have been superseded to remove a leaked secret or personal data.
- **Pseudonyms** are the random handles assigned at first sign-in; once the person record and key are destroyed, the history cannot be re-linked to the person by the brain. Content about the person in shared items is a known limit (`REQ-ERA-023`), as are copies outside the brain, such as client chat history (REQ-CRYPT-057).
- **Backups** are a common place for erased data to survive. Destroying the data key on every deletion (REQ-CRYPT-054) makes item-store backups unreadable for erased versions; REQ-SEC-042 adds replay of the erasure log on restore as a second line.
- For review by the security model owner: all requirements in this section.
