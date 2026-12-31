# Admin page

Requirement prefix: `REQ-ADM-`. Test cases: `TC-AUTH-`, `TC-LEAK-`, `TC-CRYPT-` and `TC-AUD-` in `spec/security/conformance-cases.md`, `spec/security/crypto/conformance-cases.md` and `spec/audit-log.md`. Schema: `schemas/audit-log.schema.json` (records the page writes, kept chain heads).

Status: draft, 2026-12-06 (BP-39, slice 3 design), under the calls of that date on the reviews of the security model owner and the crypto architect; revised the same day after the review of PR #41 (round 1) and the ruling on `spec/open-issues.md` OI-37 (option B): plain page numbers for the account list (REQ-ADM-004), input kept across a step-up as a SHOULD and how it is stored (REQ-ADM-005), the overview list as a minimum (REQ-ADM-007), groups at account creation and the address of the setup page (REQ-ADM-014), the reset page's factor sentence without the length flag (REQ-ADM-015), the length of a short reference (REQ-ADM-021), giving earlier grants again (REQ-ADM-041), the unblock page (REQ-ADM-043), group subjects of alerts (REQ-ADM-051) and what the erasure bound covers (REQ-ADM-070). Revised 2026-12-09 after the review of the slice 3 build plan: the step-up return rule of REQ-ADM-005 holds for every step-up the server serves, through either factor, allows the holder's own password and second factor pages next to the admin, approval and declassification pages, matches paths at a segment boundary, falls back to the start page, and does not govern the return of sign-in. Revised 2026-12-09 after the slice 3 review (BP-39): the three admin forms that only narrow access are not bound to a generation (REQ-SEC-049). Revised 2026-12-11 (BP-62, decision #312): REQ-ADM-040 marks only a name the agent chose, as REQ-PRIN-013 requires. Revised 2026-12-11 (decisions #315 and #316): the approval example records no `removed` grant, an approval whose inputs disagree on a cell is refused and the form is shown again, and a blocked entry that returns to `new` takes no grant change (REQ-AUTHZ-044 items 1 and 2); then decision #317: such an entry is offered no form that changes its grants (REQ-ADM-043), and a grant given again over a stored grant with the other effect is refused. Revised 2026-12-15 (decisions #327 and #331): every option of the approval form starts from the starting values of REQ-AUTHZ-044 item 6, submits every cell and names its option, and the page should explain the prefill (REQ-ADM-042), with an example, an error row and a security note; then, as built: entries that could not be kept across a step-up are reported as not kept, and the approval form may keep only its changed cells (REQ-ADM-005 items 5 and 6); then (PREFILL fix round 2): such a kept approval form is shown again only while the state its starting values came from is unchanged (REQ-ADM-005 item 6); then (PREFILL fix round 3): that state is the one the submitted form's token is bound to, the entry's generation included, so a change before the submission or a reset during the step-up is also shown as a change (REQ-ADM-005 item 6); 2026-12-17 (decision #337): the text on a `private` cell that starts at not set because of an earlier deny, before the table and naming the cell, and the general prefill text placed before the table or at the `private` row (REQ-ADM-042), with a crafted cell or value as stale in the error cases; then its review: an option shown disabled is not offered, and the approval form shown with a stale answer starts from the current state (REQ-ADM-042, error cases); 2026-12-18 (decision #348): every admin page response, the audit view included, names an agent in its own text by an identity the server knows, never by a chosen name, which appears only in its marked place and, in an accessible name or an option, last (REQ-ADM-002 item 5, pointed to from REQ-ADM-040); 2026-12-19 (#95): an entry's hosts come before any chosen name, not next to it (REQ-ADM-040); then (decision #350): every time is shown in one stated zone, and the script that changed times into the browser's zone is no longer allowed (REQ-ADM-002); 2026-12-22 (I-5 of the review of PR #141): no part of a chosen name names an agent, and an accessible name or option holds a chosen name only whole, once and last (REQ-ADM-002 item 5); 2026-12-31 (decision #380): the deny on `private` that a reset keeps (REQ-ADM-041 to 043); 2026-12-31: the warning before a save that widens an A3 or A4 entry is a page of its own, also for a removed deny (REQ-ADM-042), and kept input of every admin form, also behind that page, comes back only while the state it was entered for still holds (REQ-ADM-005 items 6 and 7). 2026-12-30 (BRAIN-PAGE): the Brain pages are allowed return paths of a step-up and of binding a factor (REQ-ADM-005). 2026-12-31: kept input of every admin form, not only the approval form, comes back only while the state it was entered for still holds (REQ-ADM-005 items 6 and 7). Every requirement here is normative.

## Purpose

The admin page is the web page of the brain on which the admins of an org manage who may do what: accounts of the built-in directory, groups, scopes and their mappings and stewards, the agent registry and agent grants, integrity alerts, the audit log, a small set of settings and the signing keys. It is where every client a person connects stops being `new` and is given access (REQ-AUTHZ-011, REQ-AUTHZ-012).

This file states what the admin page shows and offers, and in which form. The security rules it relies on stay with their owners: who may act and with which freshness in `spec/security/access-model.md` (REQ-PRIN-029 to 033, REQ-SEC-048, 049, 082, REQ-AUTHZ-044), what is recorded in `spec/audit-log.md` (REQ-AUD-051, 070, 071), and how secrets, names and alerts are stored in `spec/security/crypto/key-management.md` (REQ-CRYPT-025, 111 item 12, 124, 130). The parts of the admin page where stewards act on withheld versions, restore, roll back and erase (REQ-SEC-039, 041, 053, REQ-ERA-020) are specified in those requirements and are not repeated here.

The admin page is not an MCP surface. No tool, extension method, resource or token claim reaches anything on it (REQ-AUTHZ-011, REQ-AUD-002).

## Builds on

- HTTP semantics (RFC 9110): every state change is a POST; GET is safe and changes nothing. Caching (RFC 9111): `Cache-Control: no-store`.
- W3C Content Security Policy Level 3, W3C Referrer Policy, and `X-Frame-Options` (RFC 7034), as profiled by REQ-SEC-028 and REQ-SEC-078.
- The page session of REQ-SEC-026 (an OAuth 2.1 authorization server's own browser session, separate from any MCP access token) and the freshness window of REQ-SEC-027.
- The access model's single enforcement point (REQ-AUTHZ-021), so the admin page shows no item data an admin may not read (REQ-PRIN-018).
- Unicode: NFC and NFKC (UAX #15), full case folding, `Default_Ignorable_Code_Point`, and confusable skeletons (UTS #39) for group and scope names (REQ-PRIN-033, REQ-ITEM-015).
- Crockford base32 for setup codes (REQ-CRYPT-111 item 12) and short references (REQ-ADM-021).
- SCIM 2.0 and OIDC directory modes: with an external identity provider the directory provisions accounts and groups, so the sections that edit them do not exist (REQ-ADM-001). Everything else is the same in every mode (REQ-PRIN-021).
- WCAG 2.2 level AA is the accessibility target of the reference server (informative; not a conformance condition of this file).

What this file adds: a closed set of sections and actions, what each screen may show, how identifiers appear in URLs and forms, how form input survives a step-up, and the alerts, audit view and settings screens. Nothing here is invented where an existing standard fits; the setup code and the short reference are new because no standard credential or display reference fits a one-time first password set by a person who has no account session yet.

## Terms

- **Admin page**: the pages of this file, served by the brain (REQ-WRT-020).
- **Admin form**: a form of the admin page that changes state when posted.
- **Generation**: a number, or any value the server changes on every change of an object, that tells the server whether the object changed since a page showed it (REQ-SEC-049).
- **Short reference**: a few characters derived from the random part of a group's ID, shown next to its name (REQ-ADM-021).
- **Setup code**: the one-time secret of REQ-PRIN-029 with which the holder of a new account sets its first password.
- **Fresh**: inside the freshness window of REQ-SEC-027.

## 1. Page-wide rules

**REQ-ADM-001.** Sections and modes. The admin page offers these sections to admins of the org: overview, accounts, groups, scopes, agents, notices and alerts, audit log, and settings with signing keys. Access to every section follows REQ-SEC-082. The accounts and groups sections, and every action that creates an account, issues a setup code or edits a group, exist only in built-in directory mode; in a mode with an external identity provider the server MUST NOT offer them, and the admin page shows the directory's accounts and groups only as far as other requirements here need (for example a mapping's group and a steward's account). Every other section and action MUST behave the same in every directory mode.

**REQ-ADM-002.** Responses. Every admin page response MUST:

1. be served over HTTPS (REQ-WRT-020) and meet REQ-SEC-028 items 1 and 2 and REQ-SEC-078;
2. send `Cache-Control: no-store` and `Referrer-Policy: no-referrer`;
3. load no resource from another origin;
4. render every client-supplied URL, host and client ID as text, never as a link, and never inside an `href`, `src` or `action` attribute;
5. wherever it names an agent in its own text, in every section of the admin page, the audit view (REQ-ADM-060) included, for example in a heading, the page title, a legend, a button, a link, an accessible name, an error message or a sentence such as a confirmation, name the agent by an identity the server knows: the display name the deployment gave a pre-registered client (REQ-PRIN-035), as the agent registry holds it; otherwise, for a client ID metadata document client, the client ID's host with its port where not the scheme's default; otherwise the client ID. It MUST NOT name the agent there by a chosen name or any part of one (REQ-PRIN-013): a chosen name, or a part of one, appears only in the place that marks it as chosen by the agent, and in an accessible name or an option only whole, once and last, after the identity above and a phrase such as "calls itself".

Every time an admin page shows MUST be shown in one time zone, which the page states with the time (for example `UTC`). A page MUST NOT change a time into the browser's time zone.

**REQ-ADM-003.** State changes. Every admin form MUST change state only on POST with an anti-CSRF token (REQ-SEC-028 item 1), MUST require the freshness window as REQ-SEC-048 states, MUST be bound to the state it shows and work once (REQ-SEC-049), and MUST be checked against the actor's admin role inside the committing transaction (REQ-SEC-082 item 1). Every admin form that changes state MUST write the audit records of REQ-AUD-070 or REQ-AUD-071 for it, in the same transaction (REQ-AUD-020), whether or not it needs the freshness window. Marking an alert as seen (REQ-ADM-051) is the one state change of the admin page that is not an audited action.

**REQ-ADM-004.** Identifiers in URLs and forms. An admin page URL path or form field MAY carry a person handle, a group ID, a scope ID under the exception of REQ-CRYPT-025, a signing key ID, and the agent registry entry's own random reference. It MUST NOT carry an account name, a display name, an email address, a group or scope name, a search term, a client ID, or a version ID other than as REQ-CRYPT-025 allows. A search of accounts by name MUST be sent as a POST, and its term is carried only in a POST body. The account list MAY be paged by a plain page number in the URL or a form field, which names no account and carries no search term (REQ-CRYPT-025). The lists of the approval page and the audit view keep their sealed cursors (REQ-WRT-029 item 4, REQ-AUD-051 item 1). A URL or form that names a person handle, group, scope, agent registry entry or key that does not exist gets the response for a random reference (REQ-SEC-082 item 4).

**REQ-ADM-005.** Input kept across a step-up. When an admin form needs the freshness window and the page session is not fresh, the page SHOULD keep the values the admin entered so that they are shown again after the step-up. The page SHOULD do the same when it shows a warning page before the save (REQ-ADM-042) and the admin goes back. If it does:

1. the server MUST keep them on the server side, keyed to the page session and the form, and MUST discard them when the page session ends, when the form is submitted, or 30 minutes after they were kept, whichever is first. The server MUST hold them only in process memory, or, if it stores them, sealed under a class S key (`spec/security/crypto/key-management.md` REQ-CRYPT-013) with AAD that binds the page session and the form. It MUST NOT write them to a log, a cache outside the process or a plaintext column;
2. they MUST NOT appear in a URL, and the form MUST NOT be submitted again without the admin's own click;
3. after the step-up the page MUST render them as text (REQ-SEC-078) for the admin to review, and the server MUST check every value again when the form is submitted;
4. the server MUST NOT keep a password, a setup code, a TOTP code, a recovery code or an anti-CSRF token in this way;
5. when the page comes back from a step-up and the values cannot be shown, because the server could not keep them (for example a size or count limit) or discarded them under item 1, the page MUST say that the entries were not kept, and MUST NOT say that they were;
6. the server MUST keep with the values the state that the submitted form's token is bound to (REQ-SEC-049), taken from that binding and never from the state read at the submission. When the page comes back from the step-up or the warning page and that state still holds, the page shows the kept values. Otherwise, also when the submitted form carried no valid token, the page MUST NOT show the kept values, MUST show the form as the current state starts it, and MUST say that the object changed in the meantime, as for a form whose state changed (REQ-SEC-049); it MUST NOT say that the entries were kept. A form that creates a new object, and is bound to no state, has nothing that can change in this way;
7. for the approval form of an agent (REQ-ADM-042), item 6 applies with these additions. The server MAY keep only the option, the earlier grants ticked and the cells whose value differs from their starting value (REQ-AUTHZ-044 item 6). The state it keeps with them is that of the entry (REQ-AUTHZ-044 item 6.7): the generation of the entry, which changes with its grants, its status and how it identifies itself (REQ-PRIN-022), and the earlier grants offered. Where the entry is no longer in that state at the submission, the page MUST NOT show a cell as changed against the state the server then reads. The page shows the kept values, and every other cell at its starting value, only when the entry is still in that state and every earlier grant ticked is still offered. A group scope made since does not change that state.

Where a step-up returns. The address a step-up started from an admin form returns to MUST be a relative path on the brain's own origin whose path is one of the allowed paths below. The server cannot tell from the address which page started a step-up, so it MUST apply this rule to the address of every step-up it serves, whichever factor (a TOTP code or a passkey) verifies it. The allowed paths are the path of, and every path under, the admin page, the approval page, the declassification page, the Brain pages (`spec/brain-page.md`), the holder's own password change page (REQ-SEC-081) and the holder's own second factor pages (REQ-SEC-076). A path is under another only at a segment boundary: with the admin page at `/admin`, the paths `/admin`, `/admin/agents` and `/admin?page=2` are allowed and `/administrator` is not. Where Home of the Brain pages is served at `/`, that adds only the path `/` itself and the paths of the other Brain pages, never every path under `/`. The same rule governs where the page returns to after a person bound a second factor on the way to an action (REQ-SEC-076), so that they can come back to the version. The server MUST ignore any other value and return to the brain's start page (`/`). This paragraph governs only where a step-up returns; it does not govern where any other page returns, for example the sign-in page, which returns to the OAuth authorization request that sent the person to sign in.

**REQ-ADM-006.** Banners. Every admin page screen MUST show that the server is a test build when it is one (REQ-SEC-068 item 2), and that writes are paused with the resume time while a write pause is in force (REQ-SEC-071 item 8).

**REQ-ADM-007.** Overview. The admin overview MUST show at least, where each applies: the accounts whose person record fails to open (REQ-PRIN-028 item 2); that no out-of-band channel is configured, or the accounts a configured channel cannot reach (REQ-SEC-062 item 4, REQ-SEC-069); agent registry entries with status `new`, and entries reset under REQ-PRIN-022 (REQ-AUTHZ-012); per scope with no effective steward, the number of pending versions there (REQ-WRT-050, REQ-AUTHZ-031 exception 1); scopes shown as broken (REQ-SEC-012); integrity alerts the viewing admin has not marked as seen (REQ-ADM-051); and admins and stewards with no active second factor (REQ-SEC-017 item 3). It MUST NOT show a title, content, label or ID of any version.

## 2. Accounts (built-in directory mode)

**REQ-ADM-010.** Account list. The account list follows REQ-PRIN-028: admins first, search and sort by name in memory, an account whose person record fails to open listed as unreadable with its roles and person handle. For an account whose record opens it MAY show: the account name, the display name, the person handle (shortened in the list, in full on the account's own screen), the admin role and steward roles, whether the account is enabled, whether password sign-in is disabled, whether its setup has completed, the state of its email address (none, unconfirmed or confirmed; the address itself only on the account's own screen), the kinds and number of its bound second factors, whether its TOTP factor is disabled, the end of any hold of REQ-SEC-077 item 4 or REQ-SEC-080 items 4 and 5, and the count of REQ-ADM-012. It MUST NOT show the length flag of the password (REQ-CRYPT-111 item 1), the names the holder gave credentials, the times factors were bound, the number of unused recovery codes, or the time of the last sign-in. The server MUST read these values from the record it opens for the request; it MUST NOT keep opened values between requests outside process memory, and a server that keeps them in memory MUST key them by person handle and record generation and drop them at erasure.

**REQ-ADM-011.** Finding an account by handle. The accounts section MUST let an admin find an account by its full person handle, compared without spaces and without regard to the case of its letters. A handle that is incomplete, or that matches no account, MUST find nothing; the server MUST NOT offer a search by part of a handle.

**REQ-ADM-012.** Rising failure count. The account list SHOULD mark an account whose password counter (REQ-SEC-062 item 1) holds 10 or more consecutive failures since its last successful sign-in, and show the number (REQ-SEC-062 item 6).

**REQ-ADM-013.** Actions per account state. The account's own screen MUST offer only these actions:

1. For an account whose person record fails to open: removing the admin role and steward roles, removing it from groups, revoking its sessions, and disabling it. Nothing else, and the server MUST refuse any other action on it (REQ-PRIN-030 item 2, REQ-PRIN-031 item 2, REQ-PRIN-032 item 1, REQ-PRIN-033 item 1, REQ-CRYPT-111 item 5). The screen states that a restore (REQ-CRYPT-062) is the way back for such an account.
2. For an account whose setup has not completed: issuing a new setup code, cancelling the code, adding it to or removing it from groups, disabling and enabling it, and, where offered, its email address and display name. Not the admin role or a steward role (REQ-PRIN-029 item 6), and not a reset (it has no factor).
3. For every other account: every action of REQ-PRIN-024, 026, 030, 031, 032, 033, REQ-SEC-016, REQ-SEC-062 item 4 and REQ-SEC-076 item 3 that the server offers.

An admin's own account offers no reset of its own factors (the admin uses their own factor pages) and no disabling of itself when REQ-PRIN-031 item 3 would refuse it.

**REQ-ADM-014.** Creating an account. The creation form MUST ask for the account name and MAY ask for an email address, a display name and groups to add the account to; it MUST NOT offer a role or a password (REQ-PRIN-029 item 1). The response to the creating POST, and to a POST that issues a new code, MUST show the setup code once, in that response itself and never through a redirect to a page that shows it, under the headers of REQ-CRYPT-111 item 6, together with its expiry and the address of the setup page. The address of the setup page carries no code, account name or person handle. The server MUST NOT show the code again on any later page.

**REQ-ADM-015.** Admin reset. The reset form (REQ-SEC-076 item 3) MUST ask for a reason from the reason list for `factor.reset` (REQ-AUD-070) and take no free text. It is bound to the person record's generation as REQ-SEC-049 states, so a reset sent after the holder bound a new factor is refused. The page MUST say that every session of the account ends and that the holder and every admin are told. It MUST state when the holder has to bind a new factor at the next sign-in (REQ-SEC-063, REQ-SEC-017 item 3) in a form that does not depend on the length flag of the account's password (REQ-ADM-010): for an account that holds neither the admin role nor a steward role, it states the rule in general terms (for example, that the holder binds a new factor at the next sign-in if their password is shorter than 15 characters); for an admin or a steward it MAY say plainly that the holder binds a new factor at the next sign-in.

**REQ-ADM-016.** Roles. The page that changes the admin role MUST show the warning of REQ-PRIN-031 item 4 when it applies. While the org has one enabled admin, the overview SHOULD say that a second admin is the only way back inside the product if that admin loses access, and that the local operator command of REQ-SEC-079 exists for an admin who has lost every factor.

## 3. Groups (built-in directory mode)

**REQ-ADM-020.** Groups and their names. The groups section lists the org's built-in groups by name, read from the opened records when the page renders, with the number of members of each. A group whose name fails to open MUST be listed as an unknown group with its short reference, never left out, and the integrity alert is raised (REQ-PRIN-007, REQ-CRYPT-124). Wherever a group name is shown on the groups, mapping, membership and steward screens, the page MUST show its short reference and its number of members next to it. The groups list and the mapping screen SHOULD mark two groups whose names have the same key form (REQ-PRIN-027 item 2), which a restore can bring back.

**REQ-ADM-021.** Short reference. The short reference of a group is the first characters, in lower-case Crockford base32, of the random part of its ID (never of a time prefix): at least 4 characters, and more only where needed to tell two groups of the org apart. The server computes it when it renders a page and MUST NOT store it or derive it from the name.

**REQ-ADM-022.** Group actions. The groups section offers creating, renaming and deleting a group and adding and removing members, under REQ-PRIN-033 and REQ-SEC-048. A group that is mapped to a scope MUST be shown with the scopes it is mapped to, and deleting it is refused until it is unmapped. The page MAY offer creating a scope and a new group mapped to it in one form; that form writes the two actions with their records under one `action_id` and needs the freshness window.

## 4. Scopes, mappings and stewards

**REQ-ADM-030.** Scope screens. The scopes section lists the org scope and every group scope by name (REQ-AUTHZ-035), each with its mapped groups (REQ-ADM-020), its stewards and, where the scope has no effective steward, the number of pending versions there (REQ-WRT-050). It MUST show a scope as broken when a mapped group cannot be evaluated (REQ-SEC-012), and a steward role whose holder is not a current member as inactive with that reason (REQ-PRIN-032 item 3). A screen that names a scope shows its configuration only (REQ-CRYPT-025): it MUST NOT show the number of versions in the scope, or any title, content, label or ID of a version.

**REQ-ADM-031.** Scope actions. The scopes section offers creating a group scope, renaming it and changing its description (REQ-ITEM-015), adding and removing group mappings (REQ-PRIN-007), and creating and removing steward roles (REQ-PRIN-032), under REQ-SEC-048. The org scope's name is changed under settings (REQ-ADM-070). Deleting a scope is not defined in this version: the page offers no such action.

## 5. Agents

**REQ-ADM-040.** Agent list and identity. The agents section lists the agent registry (REQ-PRIN-011) by status, `new` first. Wherever it shows an entry it MUST show the client ID's host and the redirect URI hosts, with their ports where not the scheme's default, before any chosen name, and mark a name the agent chose as chosen by the agent, as REQ-PRIN-013 items 1, 3 and 4 require. Where it names an entry in its own text, it does so as REQ-ADM-002 item 5 states. For an entry at level A3 or A4 it MUST show a warning that states the reason that gives the level: dynamic registration, only loopback redirect URIs, a redirect URI on another origin than the metadata document, or loopback and other redirect URIs together (REQ-PRIN-012). A client ID metadata document URL is shown as text (REQ-ADM-002 item 4).

**REQ-ADM-041.** Reset entries. For an entry reset under REQ-PRIN-022, the page MUST show the earlier and the new authentication method and redirect URI hosts, and SHOULD list the grants the reset removed, without the new-agent defaults (REQ-AUTHZ-044 item 4), each with an action, in the approval form or once the entry is approved, that gives it again as an ordinary grant (REQ-AUTHZ-044 item 1).

**REQ-ADM-042.** Approving and setting access. Approving a `new` entry and setting its grants is one admin form (REQ-AUTHZ-044 item 2). The page MAY offer the preset of REQ-AUTHZ-044 item 3, and MUST NOT offer it for an entry at level A3 or A4. Grants are set per selector (`private`, `groups`, `org`, and each group scope by name) and per grantable action (REQ-AUTHZ-010), each as allow, deny or not set; the page MUST state that a deny overrides an allow and that `approve`, `declassify`, `restore`, `rollback`, `erase` and `manage` are never granted to an agent (REQ-AUTHZ-013, 016). When a save would add an allow, or remove a deny, on `groups` or `org` for an entry at level A3 or A4, the page MUST show the warning of REQ-ADM-040 again before the save. The server MUST show it on a page of its own, after the form is submitted and before anything is saved. That page MUST list every allow on `groups`, `org` or a group scope that the save adds, and every deny there that it removes, as the server finds them by comparing the grants stored with those the save would leave, and MUST say that nothing is saved yet. Whether a save needs the freshness window follows the difference rule of REQ-SEC-048. The approval form MAY offer the admin a choice of how to set access: the new-agent defaults only, the preset, or setting each cell one by one; an approval form that offers no such choice sets the cells one by one. Under every option the form MUST start each cell at its starting value under REQ-AUTHZ-044 item 6 (the prefill on `private`), MUST submit a value for every cell it shows, and MUST name the option chosen in the submission; the server reads the submission as item 6.6 states, and the option the form opens on follows item 6.8. The page SHOULD state, before the table and outside the choice of option, or next to the `private` row, that the `private` cells start at the new-agent defaults, which let the agent read, write and delete each person's own private notes, except a cell that holds a deny a reset kept (REQ-PRIN-022), which starts at deny, and that the admin can change them under whichever option is selected. Where a cell of `private` starts at not set because of an earlier deny (REQ-AUTHZ-044 item 6.2), the page MUST, before the table in the page's reading order and outside the choice of option, so that it is shown whatever option is selected, name each such cell with the words the table uses for its action and its row, and say that it was denied before and starts at not set; where the form offers the defaults-only option or the preset (an option shown disabled is not offered), it MUST also say that under those options a cell left at not set is given allow, so that the admin sets it to deny or gives the earlier deny again to keep it out. The page SHOULD associate that text with the control of each such cell, so that assistive technology announces it with the cell (for example with `aria-describedby`).

**REQ-ADM-043.** Blocking and unblocking. Blocking is a confirmation page that says that every session through the agent ends at once and that its pending proposals cannot be confirmed while it is blocked (REQ-AUTHZ-014, REQ-SEC-030); it needs no freshness window. Unblocking follows REQ-AUTHZ-044 item 5 and needs the freshness window. The unblock page MUST show the status the entry returns to, its client ID host and redirect hosts, the warning of REQ-ADM-040 for an entry at level A3 or A4, and the grants that apply again, a deny on `private` that a reset kept (REQ-PRIN-022) among them. For a blocked entry that returns to `new`, the page MUST NOT offer a form that changes its grants or gives an earlier grant again (REQ-ADM-041), because the server refuses every such change (REQ-AUTHZ-044 item 1), and SHOULD say that its access is chosen when it is approved.

## 6. Notices and alerts

**REQ-ADM-050.** Notices about another account. The notice page shows a notice about another account under the second exception of REQ-PRIN-026: the account name and display name only to a recipient who is an admin when the page renders, and for that recipient MAY link to the account's screen; to any other recipient neither the name nor the link. A notice that the server sends out of band about another account MUST carry that account's full person handle as text, and MUST NOT carry its account name, its display name, the org scope's name (REQ-CRYPT-112) or a link that carries a handle or an ID; it MAY carry a plain link to the admin page.

**REQ-ADM-051.** Integrity alerts. The alerts screen lists the alerts of REQ-CRYPT-130, newest first by last occurrence, each with its kind, its first and last time, its count, and its subject only where REQ-CRYPT-130 item 1 allows one; an alert about an item version shows no subject. A group ID subject is shown with the group's name and short reference (REQ-ADM-020, 021), as on every other screen. Each admin MAY mark an alert as seen, with a POST and an anti-CSRF token and without the freshness window; the mark hides nothing from any other admin. Alerts derived from a live condition (REQ-CRYPT-130 item 6) show whether the condition still holds.

## 7. Audit log

**REQ-ADM-060.** Audit view. The audit view follows REQ-AUD-051: admins only, entries newest first, paged by entries with a sealed cursor bound to the page session and filters, no totals, no titles, the marker for references the viewing admin may not read, and the filters that requirement allows. A person handle filter is an exact match, as REQ-ADM-011 states.

**REQ-ADM-061.** Checking the log. The audit log section offers the verification of REQ-AUD-041 item 2 and shows its result as REQ-AUD-051 item 6 states, with a form for kept chain heads and the download of the current chain head.

## 8. Settings and signing keys

**REQ-ADM-070.** Settings. The settings section MUST offer two changeable settings: the observation window (REQ-SEC-072), showing the window in force and, while a lowered value waits to come into force, that value and the time it does; and the org scope's name (REQ-ITEM-014, REQ-ITEM-015), recorded as `setting.org_name` without the name. Both need the freshness window. The section MUST show, and MUST NOT offer to change, the key ownership mode (REQ-CRYPT-039), the erasure bound in force (REQ-CRYPT-061 item 4), with what it covers as REQ-CRYPT-057 states, whether an out-of-band channel is configured, the access token, session and confirmation link lifetimes (REQ-SEC-008, REQ-SEC-015, REQ-WRT-027), and whether dynamic client registration is enabled (REQ-SEC-004).

**REQ-ADM-071.** Signing keys. The settings section MUST list every key in the JWK Set (REQ-SEC-007) by key ID, with whether it is the current key or retired, and MUST offer rotation and revocation as compromised (REQ-SEC-067), each needing the freshness window and a reason from the reason list of REQ-AUD-070 with no free text. The revocation page MUST say whether the key is the current one, and that revoking the current key makes a new key at once and makes every agent sign in again. It SHOULD say, for the reasons `key_exposed` and `host_compromised`, that the person who runs the server should also rotate the org key (REQ-CRYPT-123).

## Approval page lists

The approval page is specified in `spec/write-approval.md`. Its lists of pending versions and declassification requests page and filter under REQ-WRT-029.

## Data shapes

The admin page exchanges HTML forms, not JSON messages, so it defines no wire schema of its own. The data it writes and reads have these shapes:

- the audit records of every admin action: `AuditRecord` of `schemas/audit-log.schema.json`, with the actions, references (including the reference type `group`) and attributes of REQ-AUD-070 and REQ-AUD-071;
- kept chain heads posted to the log check, and the head offered for download: `ChainHead` of the same schema;
- the log check's result: `VerifyResult` of the same schema.

Examples of the records: `schemas/examples/audit-record.agent-grant.example.json` (a grant added while approving an agent) and `schemas/examples/audit-record.group-member-add.example.json` (a member added to a group).

## Examples

Informative. Paths and field names are those a server might choose; REQ-ADM-004 limits what they may hold.

Approving an agent and setting its access, inside the freshness window:

```http
POST /admin/agents/agt_4k9m2x7c1q8v5n3b6z0t/approve HTTP/1.1
Host: brain.example.com
Cookie: __Host-witan_session=3Jd8...
Content-Type: application/x-www-form-urlencoded

csrf=Qm7x...&form=frm_8c2v5n1b7z4t0w3k6m9q&preset=read_propose_supersede
```

```http
HTTP/1.1 303 See Other
Location: /admin/agents/agt_4k9m2x7c1q8v5n3b6z0t
Cache-Control: no-store
Referrer-Policy: no-referrer
```

The server records `agent.status` with `change` `approve` and `status` `approved`, three `agent.grant` records for the defaults on `private`, and the `agent.grant` records of the preset, all with `change` `added` and under one `action_id`, and no `removed` record (REQ-AUTHZ-044 item 2).

Approving an agent by setting the cells one by one, with the prefilled `private` cells left as shown (REQ-AUTHZ-044 item 6). The form as served for an entry with status `new`, no stored grant and no earlier grant, abridged to the `private` row and one shared cell:

```html
<select id="cell-private-read" name="c__private.read"><option value="unset">Not set</option><option value="allow" selected>Allow</option><option value="deny">Deny</option></select>
<select id="cell-private-write_private" name="c__private.write_private"><option value="unset">Not set</option><option value="allow" selected>Allow</option><option value="deny">Deny</option></select>
<select id="cell-private-delete" name="c__private.delete"><option value="unset">Not set</option><option value="allow" selected>Allow</option><option value="deny">Deny</option></select>
<select id="cell-org-read" name="c__org.read"><option value="unset" selected>Not set</option><option value="allow">Allow</option><option value="deny">Deny</option></select>
```

The admin sets `read` on `org` to allow and submits:

```http
POST /admin/agents/agt_4k9m2x7c1q8v5n3b6z0t/approve HTTP/1.1
Host: brain.example.com
Cookie: __Host-witan_session=3Jd8...
Content-Type: application/x-www-form-urlencoded

csrf=Qm7x...&form=frm_2t6w9k3m0q5v8n1b4z7c&access=choose&c__private.read=allow&c__private.write_private=allow&c__private.delete=allow&c__org.read=allow&c__org.propose=unset&...
```

```http
HTTP/1.1 303 See Other
Location: /admin/agents/agt_4k9m2x7c1q8v5n3b6z0t
Cache-Control: no-store
Referrer-Policy: no-referrer
```

The server stores exactly allow `read`, `write_private` and `delete` on `private` and allow `read` on `org`, and records `agent.status` with `change` `approve` and four `agent.grant` records with `change` `added`, under one `action_id`. Had the admin set `delete` on `private` to not set, no grant of it would be stored: under the one-by-one option no default is added to a submitted cell (REQ-AUTHZ-044 item 6.6). Had the admin instead kept the defaults-only option (`access=personal`) and changed only `read` on `private` to not set, the server would store allow `write_private` and `delete` on `private` and no `read`: the changed cell differs from its starting value and is an input, the unchanged cells are not, and the defaults fill only the cells left without a value. A submission with `access=everything`, an option the page does not offer, is refused and changes nothing.

The same POST after the client changed its redirect hosts since the page loaded (REQ-SEC-049, REQ-PRIN-022):

```http
HTTP/1.1 409 Conflict
Content-Type: text/html; charset=utf-8
Cache-Control: no-store
Referrer-Policy: no-referrer
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
X-Frame-Options: DENY

(the agent's screen with its current state, the A4 warning and a note that it changed while the page was open; nothing was changed)
```

## Error cases

| Situation | Result |
|---|---|
| A human who is not an admin opens or posts to any admin page URL | One fixed response for every URL, decided before any lookup; nothing changes (REQ-SEC-082 item 2) |
| A binding or recovery session opens the admin page | Refused (REQ-SEC-082 item 3) |
| A reference that does not exist, or a random one | The response for a random reference; nothing changes (REQ-SEC-082 item 4) |
| An action that needs the freshness window, from a session that is not fresh or whose every factor is held | Nothing changes; the page sends the admin to step up, and may keep the input (REQ-SEC-048, REQ-ADM-005) |
| The object changed since the page showed it, or the form was already used | Nothing changes; the page shows the current state (REQ-SEC-049). The approval form then starts from its starting values with the option of REQ-AUTHZ-044 item 6.8, never from the option or values of the stale submission (item 6.3) |
| The actor stopped being an enabled admin before the commit | Nothing changes (REQ-SEC-082 item 1) |
| The change would leave no enabled admin whose record opens | Refused; nothing changes (REQ-PRIN-031 item 3) |
| A setup code for an account that has a password; an admin or steward role before setup | Refused; nothing changes (REQ-PRIN-029 items 3 and 6) |
| A group or scope name equal in key form to another | Refused with that reason (REQ-PRIN-033 item 2, REQ-ITEM-015) |
| Deleting a mapped group | Refused until unmapped (REQ-PRIN-033 item 3) |
| A widening action on an account whose record fails to open | Not offered, and refused if posted (REQ-ADM-013 item 1) |
| The preset for an A3 or A4 entry; a grant on a `new` entry outside its approval, or on a `blocked` entry that returns to `new` | Refused; nothing changes (REQ-AUTHZ-044 items 1 and 3) |
| An approval whose inputs (the form's cells, the preset, earlier grants given again) give one cell two different values, for example a deny in the form and the preset's allow, or that gives an earlier grant again over a stored grant with the other effect | Refused; nothing changes and no record is written. The page shows the approval form again, bound to the entry's current state, with a message that two choices for one cell disagree (REQ-AUTHZ-044 item 2, REQ-ADM-003) |
| An approval that carries a cell the form did not show (a scope that is not one of its rows, an ID that names no scope, a person's private scope, an action the row does not offer) or a cell value other than allow, deny and not set | Ended as stale before any write; nothing changes and no record is written; the page shows the current state. The cell is never dropped while the rest is saved (REQ-AUTHZ-044 item 6.7, REQ-SEC-049) |
| An approval that names an option the page does not offer | Refused; nothing changes and no record is written. A submission that names no option is read as setting the cells one by one (REQ-AUTHZ-044 item 6.6) |
| The audit append fails | The action fails and changes nothing (REQ-AUD-023) |
| The key service is not serving | Actions that need a person record or the last-admin count are refused; the page says the service is unavailable, the same for every account (REQ-CRYPT-111 item 5, REQ-PRIN-031 item 3) |

## Security considerations

- **The page is the brain's control plane.** Every grant, role and mapping comes from it, so it is human only (REQ-SEC-026), separate from every MCP token (REQ-AUTHZ-011), and every action is recorded, the narrowing ones included (REQ-AUD-071). A change with no record points at a change made outside the server (`key-management.md` section 1.3 item 8).
- **A held or stolen admin session.** Actions that only narrow stay fast for incident response, except those aimed at other admins, which need the freshness window, so a held factor or a stolen cookie cannot lock every other admin out (REQ-SEC-048, threat model AB67). The last-admin rule takes one lock and counts only admins who can sign in (REQ-PRIN-031 item 3).
- **Swap before click.** A client can change its metadata at any moment; every admin form, other than the three that only narrow access, is bound to the generation it showed (REQ-SEC-049, AB70).
- **Admin is not a read override.** The page shows scope names and configuration to admins who are not members, never item counts, titles or version IDs (REQ-PRIN-018, REQ-CRYPT-025). Alerts about versions carry no version reference (REQ-CRYPT-130 item 1). The audit view pages by entries and never shows titles (REQ-AUD-051, AB69); the log check still bounds the size of a hidden action between two checks (R18).
- **Names stay sealed.** Account, group and scope names are opened per request, compared in memory under a lock, and never indexed or put into URLs or logs (REQ-PRIN-028, REQ-CRYPT-124, REQ-ADM-004); the page is not cached and sends no referrer (REQ-ADM-002).
- **Setup codes.** The admin never knows a password; whoever uses a code first sets it, and the use is announced to every admin. A code is never issued for an account that has a password, so it is no admin back door to an existing account (REQ-PRIN-029, AB68).
- **A prefill is not a hidden default.** The approval form starts `read`, `write_private` and `delete` on `private` at allow, never over a stored grant or an earlier deny, and never on the form for an approved or blocked entry; the admin sees each prefilled value and can change it, and under every option a cell the admin changes is stored as changed (REQ-AUTHZ-044 item 6). It gives an approved agent no more than it had while `new`. An admin who approves without changing them keeps those grants, as intended; the agent page then lists them like every other grant, and they can be removed at any time (threat model AB74). A deny on `private` that a reset kept (REQ-PRIN-022) is a stored grant, so its cell starts at deny. Where an earlier deny offered again, as an earlier release could leave it, makes a `private` cell start at not set, the form opens on the one-by-one option and names that cell above the table, so that no default gives the denied cell back to an admin who changes nothing (REQ-AUTHZ-044 item 6.8, REQ-ADM-042).
- **A crafted post is not trimmed.** An approval that carries a cell the form did not show, or a value the form does not offer, is stale as a whole; the server never drops the odd cell and saves the rest, so a crafted or broken submission cannot pass as the form the admin saw (REQ-AUTHZ-044 item 6.7).
- **An agent driving a fresh admin's browser** can act within the window like the admin (R19); the announcements of role changes and enables, and the audit log, are the detective controls.
- For review by the security model owner: every requirement of this file. For review by the crypto architect: REQ-ADM-002, 004, 005, 010, 014, 020, 021, 051, 061 and 071.

## Conformance cases

| Case | What it checks here |
|---|---|
| TC-AUTH-050 | Actions against admins need the freshness window (REQ-SEC-048, REQ-ADM-003) |
| TC-AUTH-051 | The last enabled admin (REQ-PRIN-031, REQ-ADM-013) |
| TC-AUTH-052 | Account creation and the setup code (REQ-PRIN-029, REQ-ADM-014) |
| TC-AUTH-053 | Access to the admin page is live (REQ-SEC-082, REQ-ADM-001) |
| TC-AUTH-054 | Forms bound to the state shown; approval defaults; preset; the prefill of the approval form; mixed saves (REQ-SEC-049, REQ-AUTHZ-044, REQ-ADM-042) |
| TC-AUTH-055 | Notices to admins and lookup by handle (REQ-PRIN-026, REQ-ADM-011, 050) |
| TC-AUTH-056 | Sign-out of binding and recovery sessions (REQ-SEC-016) |
| TC-AUTH-057 | Input kept across a step-up, and where the step-up returns to (REQ-ADM-005) |
| TC-LEAK-086 | Audit view paging (REQ-AUD-051, REQ-ADM-060) |
| TC-LEAK-087 | Approval list paging (REQ-WRT-029) |
| TC-CRYPT-036 | Setup codes at rest (REQ-CRYPT-111 item 12) |
| TC-CRYPT-037 | Alerts, headers, URLs and kept input leak nothing (REQ-CRYPT-130, REQ-ADM-002, 004, 005, 051) |
| TC-CRYPT-038 | Group and scope names under uniqueness (REQ-CRYPT-124, REQ-ADM-020) |
| TC-CRYPT-013 (admin page clause) | The log check equals the setup CLI's (REQ-AUD-041 item 2, REQ-ADM-061) |

Existing cases that run on the admin page once it exists: TC-AUTH-011, 013, 016, 030 (g) to (g4), 031 (e), 032, 035, 044, 047 (d1) and (f), 048 (d), 049 (b), TC-LEAK-022, 023, 075, 081, 085, TC-POIS-018, 019, 027, 035, TC-AUD-004, 006, TC-CRYPT-006, 008, 034 (a).

## Traceability

| Requirement | Security rule it relies on | Cases |
|---|---|---|
| REQ-ADM-001 | REQ-SEC-082, REQ-PRIN-021 | TC-AUTH-053 |
| REQ-ADM-002 | REQ-SEC-028, 078, REQ-CRYPT-111 item 6, REQ-PRIN-013 (item 5) | TC-CRYPT-037, TC-POIS-035, TC-AUTH-016 (item 5) |
| REQ-ADM-003 | REQ-SEC-048, 049, 082, REQ-AUD-071 | TC-AUTH-050, 054, TC-AUD-004 |
| REQ-ADM-004 | REQ-CRYPT-025, REQ-SEC-082 item 4 | TC-AUTH-053, TC-CRYPT-037 |
| REQ-ADM-005 | REQ-SEC-048, REQ-SEC-078, REQ-CRYPT-013 | TC-AUTH-057, TC-CRYPT-037 |
| REQ-ADM-006, 007 | REQ-SEC-068, 071, REQ-PRIN-028, REQ-SEC-069, REQ-WRT-050 | TC-LEAK-023, TC-AUTH-030 (g) |
| REQ-ADM-010 to 016 | REQ-PRIN-024 to 031, REQ-SEC-062, 076 | TC-AUTH-044, 049, 051, 052, 055 |
| REQ-ADM-020 to 022 | REQ-PRIN-007, 008, 033, REQ-CRYPT-124 | TC-LEAK-075, 085, TC-CRYPT-038 |
| REQ-ADM-030, 031 | REQ-PRIN-007, 032, REQ-ITEM-015, REQ-SEC-012 | TC-LEAK-023, TC-AUTH-011 |
| REQ-ADM-040 to 043 | REQ-PRIN-011 to 013, 022, REQ-AUTHZ-012, 014, 044 | TC-AUTH-013, 016, 032, 054 |
| REQ-ADM-050, 051 | REQ-PRIN-026, REQ-CRYPT-112, 130 | TC-AUTH-055, TC-CRYPT-037 |
| REQ-ADM-060, 061 | REQ-AUD-041, 051 | TC-LEAK-086, TC-AUD-006, TC-CRYPT-013 |
| REQ-ADM-070, 071 | REQ-SEC-067, 072, REQ-ITEM-014 | TC-LEAK-081, TC-AUTH-035 |
