# Witan: scope and v0.1 surface

Status: approved 2026-11-28. Later rulings noted inline. The project was renamed from BrainProtocol to Witan on 2026-11-28.

## 1. Intent

Companies now use several AI tools at once: Claude, ChatGPT, Copilot, and agents they build themselves. Each tool keeps its own memory, and none of them knows who in the company may see what. Witan is an open protocol, shipped as an MCP extension, plus a self-hostable reference server, for one shared company brain that any of those agents can read and write under the company's own access rules.

It is not another memory store. It is the governed layer: who may write, who may read, who approved, where it came from, and how it is removed.

## 2. Who v0.1 is for

- **Small businesses** running the reference server with stock commercial clients (Claude, ChatGPT and others), built-in users and groups, one `docker compose up`.
- **Enterprises** using the same server from stock clients and from their own custom-built agents, with identity from their existing provider.
- **First enterprise design partner:** a company on Entra ID that uses Claude and a custom-built ChatGPT-style app. v0.1 is proven at this partner before it is called done.

Success for v0.1: at the design partner, staff use the brain from Claude and from the custom app, knowledge written in one is found in the other, and no one has ever seen an item they should not see.

## 3. Anti-goal (overrides everything)

**No leakage.** No principal ever sees an item, or any part of an item, that it is not allowed to see. Any access check that fails, errors or is uncertain denies. Speed, convenience and features come second.

## 4. Goals for v0.1

1. **Works with stock MCP clients.** A plain MCP tool layer that Claude, ChatGPT and any MCP client can use over remote MCP with OAuth, with no client changes.
2. **Extension layer for clients that know the protocol.** Full provenance history and other richer metadata in responses. Used by SDKs and custom agents. Acting on behalf of a user (token exchange) is a later extension point, not v0.1.
3. **Two-principal access.** Effective permission is what the human may see AND what the agent is granted. The human comes from the sign-in, the agent from the OAuth client.
4. **Scopes:** private (user), group, org.
5. **Write and approval flow** (section 6).
6. **Retrieval rules:** filter before anything reaches the model, fail closed, deny wins, labels and provenance returned with every result.
7. **Provenance on every item:** writer, agent, approver, timestamps, and cited sources (brain items or outside documents).
8. **Erasure:** deleting an item also removes anything derived from it and its search index entries. A personal-data erasure removes the person's private items and pseudonymises their identity in provenance and history; items already approved into group or org scope stay as company knowledge. Rolling back everything a person or agent wrote is a separate steward action.
9. **Identity:** built-in users and groups; OIDC sign-in with Entra ID. The brain issues its own short-lived tokens (about 15 minutes) and checks group membership live through Microsoft Graph on refresh, denying if Graph is unreachable, so a group removal takes effect within about 15 minutes. Okta is in the spec but not tested in v0.1.
10. **Approval web page:** a small page, outside any agent, where stewards confirm or reject pending items.
11. **Conformance suite** with leakage and poisoning tests. Passing every leakage and poisoning test is the release gate.

## 5. Non-goals for v0.1

- **Connectors and ingestion.** The brain holds curated knowledge only. Google Drive, SharePoint, Notion and others are never ingested or mirrored. Users who want agents to reach them use those sources' own MCP servers next to Witan.
- SCIM provisioning and RFC 8693 token exchange as tested features (specced where needed, built later).
- Okta testing, Purview label mapping, retention policies, multi-region, a multi-tenant hosted service. (We do operate single-tenant deployments for design partners, as containers, cloud independent.)
- Pluggable storage and authorisation engines beyond the one reference implementation. The interfaces are specced; only one of each ships.
- Server-side summarisation or fact merging. Agents summarise on their side.

## 6. Write and approval flow

1. A person tells their agent to remember something. The agent writes an item, private to that person, with a suggested target scope (a group or the org).
2. The writer can use the item at once. No one else sees it.
3. A **steward** of the target scope approves or rejects it. On approval it becomes visible in that scope.
4. **Only humans approve, outside the agent.** An agent can propose and can help review, but can never approve or promote. The approve action available to agents only returns a link; the steward confirms on a small web page the agent cannot drive. This is a protocol rule, not a setting.
5. A steward writing into a scope they steward still confirms with one click on that page. The item is flagged as agent-written.
6. **No in-place edits of shared items.** A correction is a new item that supersedes the old one, through the same flow. The old one stays in history.
7. Every step is recorded in the item's provenance, so everything a given agent or person wrote can be found and rolled back.

**Citations of outside documents** are references only. The source system enforces its own permissions when the link is opened. Text copied from an outside document into an item is governed by the item's own scope.

## 7. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Full spec first, then server | Cleanest protocol, but months before real use and the spec is untested by code. |
| B | Build for the design partner, write the spec afterwards | Fastest, but the spec describes one customer and access rules get settled under pressure. |
| **C (chosen)** | **Thin spec and reference server in lockstep, leakage tests as the gate** | Real use within weeks, spec proven by code, and the anti-goal decides the release. Costs more coordination and some spec revisions. |

Chosen by Sammy, 2026-11-28, because it is the only option that checks the anti-goal before release.

## 8. How the work runs

- **Ada** specs the core only: item model, scopes, write and approval flow, retrieval rules, the plain MCP tool layer, the extension layer.
- **Kai** owns the principal and permission model and writes leakage and poisoning conformance tests in parallel.
- The reference server is built against those tests, section by section. Nothing ships to the design partner until every leakage test passes.

## 9. Calls made by Cora (correct any of these)

- One org per deployment in v0.1. The model carries an org identifier so multi-tenant hosting can follow without a protocol change.
- Reference storage is Postgres with row-level security as a second line of defence behind the authorisation check, not instead of it.
- Sensitivity labels exist as a plain item field in v0.1 and are returned with results. Mapping to Purview comes later.
- The plain MCP tool layer starts with: remember (write or propose), search, get, list pending, approve, reject, supersede, delete. Ada may rename or regroup.
- **What counts as leakage (starting oracle, Kai refines):** for an item a principal may not see, the principal learns nothing about it: not its existence, not result or pending counts that include it, not its ID or title through someone else's provenance or citations. "Not found" and "forbidden" look the same. Superseded versions follow the scope of the version. Timing and ranking side channels are out of scope for v0.1 and listed as known limits.
- **Poisoning tests are structural and part of the release gate:** no unapproved write reaches a shared scope, no agent can approve, promote or forge provenance, rollback by writer or agent works. Detecting prompt injection inside content is a non-goal for v0.1.
- **Groups and stewards:** scopes are defined in the brain and mapped to Entra groups (or built-in groups); not every Entra group becomes a scope. Stewards are assigned in the brain by an admin; admins steward the org scope. Items aimed at a scope with no steward stay pending and the admin is told.
- **Labels are metadata only in v0.1.** Access is scope membership AND agent grant. "Deny wins" covers explicit denies in agent grants.
- **Search:** keyword plus vector search, with permission filtering before ranking. The default embedding model runs locally inside the `docker compose` stack; an admin may point it at a provider in their own tenant. Item text is never sent to a provider the admin did not configure.

## 10. Open questions for Kai and Ada

1. **Sign-in for stock clients.** Claude and ChatGPT custom connectors expect to register themselves with the authorisation server, which as far as we know Entra ID does not support. If so, the reference server needs its own OAuth front door that hands login off to Entra or to built-in users. Kai to verify and design.
2. **Laundering through derived items.** An agent can read an item in group A and write a summary of it to the org. A steward of the org may not be in group A and would not notice. How does the protocol stop this: required declaration of brain sources with intersection rules, a check at approval time, or both?
3. **Agent grants.** How an admin grants an agent (an OAuth client) read or write on a scope, and the default for a newly seen client (proposed: private scope only).
4. **Erasure of derived items** when the derivation was not declared.

## 11. Design partner setup

1. **How the custom app calls the brain:** it signs users in through the brain like a stock client, so token exchange stays out of v0.1.
2. **Hosting:** we host the design partner's deployment, single-tenant, shipped as containers, cloud independent. The master key is either provided by us or brought by the customer in their own key vault; bring your own key is offered, never a blocker.
3. **Still open:** who grants admin consent for the Entra app registration and Graph permission, data residency rules, the target date for first real use, and confirmation of the 30-day backup erasure bound by their data protection officer.
