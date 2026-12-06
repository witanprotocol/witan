// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The approval page (REQ-WRT-010 to 013, 020 to 024, REQ-SEC-026 to 030, 048, 070 item 5, REQ-AUTHZ-032, REQ-CRYPT-025): the queue of the proposals a steward
// may publish, one page per version with its content in full, and the confirm.
//   GET  /approvals                  the ready proposals of the scopes the person stewards (REQ-WRT-024)
//   GET  /approvals/:id              one version in full, with the confirm form bound to the version and the proposal reference (REQ-SEC-029)
//   POST /approvals/:id/confirm      publishes that one version (T3, `items/approve.ts`)
//   POST /approvals/:id/reject       returns that one version to its writer (T4, `items/reject.ts`); no reason, no fresh window (REQ-SEC-048)
// A version or reference the signed-in human may not act on gets the response of a random reference, byte for byte, on the page and on the confirm (REQ-SEC-028
// item 5). Every page that carries a title or content records the read under the target scope and commits it before the first byte; if that fails the page
// carries nothing of any version (Kai PI12). Every value that came from a version, an agent or an account is shown as text (`showText`, REQ-SEC-078).
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Audit } from "../audit/index.js";
import { requireFresh } from "../accounts/fresh.js";
import type { Guard } from "../accounts/guard.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import { checkVersionForPage, commitPageReads, establishPageContext, type PageCtx } from "../authz/page.js";
import { ContextRejected, ContextUnavailable } from "../authz/context.js";
import type { PagePermit, VersionRef } from "../authz/permit.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import type { PersonHandle } from "../directory/types.js";
import { approveVersion } from "../items/approve.js";
import { rejectVersion } from "../items/reject.js";
import { offeredTo } from "../items/declass.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { openScopeNames, type ItemBody } from "../items/sealing.js";
import { loadVersionMeta, type VersionMeta } from "../items/store.js";
import type { ToolDeps } from "../tools/shared.js";
import { externalLink, html, markerNote, showText, type Html } from "./html.js";
import { doneLine, forbiddenPage, notFoundPage, page, sendHtml, steppedLine } from "./layout.js";
import { pageOpener } from "./page-open.js";
import { humanRoute } from "./pages.js";
import { declassPath, isProposalRef, isVersionId, oneValue, versionPath } from "./refs.js";
import { csrfOk, issueCsrf } from "./signin.js";

export interface ApprovalDeps {
  cfg: Config;
  sessions: Sessions;
  accounts: AccountRecordStore;
  guard: Guard;
  clock: Clock;
  tools: ToolDeps;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
  log?: (m: string) => void;
}

const QUEUE_LIMIT = 100;

/** Plain words for the codes of the registry and the item (final review U11). A value not listed is shown as it is, as text. */
const LEVELS: Record<string, string> = {
  A1: "A1: proved its identity with a key or secret",
  A2: "A2: its identity is tied to its own website",
  A3: "A3: runs on a computer you may share with other programs, so another program could claim to be it",
  A4: "A4: registered by itself, so its name is not checked",
};
const TRUST: Record<string, string> = { unreviewed: "Not yet reviewed by a steward", reviewed: "Reviewed by a steward" };
const AGENT_STATUS: Record<string, string> = { approved: "approved", new: "new, not yet approved", blocked: "blocked" };
const SOURCE_KINDS: Record<string, string> = { observed: "Read by the agent before writing", cited: "Cited by the writer" };

const unavailablePage = (reply: FastifyReply): FastifyReply => sendHtml(reply, 503, page("Unavailable", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`));
const noLongerPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 409, page("No longer available", html`<h1>No longer available</h1><p>This version can no longer be confirmed from this page. Nothing was changed.</p><p><a href="/approvals">Back to the queue</a></p>`));

export function registerApprovals(app: FastifyInstance, deps: ApprovalDeps): void {
  const { sessions, tools, clock } = deps;
  const sessionOf = (req: FastifyRequest): Promise<PageSession | null> => sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
  const toSignin = (req: FastifyRequest, reply: FastifyReply): FastifyReply => reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
  const reportIntegrity = makeIntegrityReporter({ pool: tools.context.pool, ring: tools.ring, clock });

  /** One page request's context, or the response to send instead (a rejected person gets what a person with nothing to see gets). */
  async function contextFor(reply: FastifyReply, handle: PersonHandle): Promise<PageCtx | null> {
    try {
      return await establishPageContext(tools.context, handle);
    } catch (e) {
      if (e instanceof ContextRejected) notFoundPage(reply);
      else {
        deps.log?.(`approval page unavailable: ${e instanceof ContextUnavailable ? "context" : "unexpected"}`);
        unavailablePage(reply);
      }
      return null;
    }
  }

  const open = pageOpener(tools, reportIntegrity);

  // ---- The queue -----------------------------------------------------------------------------------------------------------------------------

  humanRoute(app, { method: "GET", path: "/approvals", session: "page" }, async (req, reply) => {
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    const ctx = await contextFor(reply, session.handle);
    if (!ctx) return reply;
    let later: () => Promise<void> = async () => undefined;
    try {
      const { rows } = await ctx.client.query<{ id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string }>(
        `select id, scope_id, status, writer_handle, target_scope_id from item_versions
          where status = 'pending' and target_scope_id = any ($1::text[]) and witan_proposal_ready(id, target_scope_id)
          order by created_at, id limit ${QUEUE_LIMIT}`,
        [ctx.stewardScopes],
      );
      const refs: VersionRef[] = rows.map((r) => ({ id: r.id, scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id }));
      const permits = (await Promise.all(refs.map((r) => checkVersionForPage(ctx, r, "approve")))).filter((p): p is PagePermit => p !== null);
      const opened = await open(ctx, permits);
      later = opened.later;
      const shown = refs.filter((r) => opened.bodies.has(r.id));
      // The declassification requests offered to this person (Task 11), as links only: a list names no title and no source, and a person to whom nothing is
      // offered sees no mention of them.
      const requests = await offeredTo(ctx.client, session.handle);
      const names = await openScopeNames(tools.keys, ctx.client, [...new Set([...shown.map((r) => r.targetScopeId as string), ...requests.flatMap((r) => [r.recordedScopeId, r.targetScopeId])])]);
      // Recorded and committed before the first byte; a failure here is thrown and the page is the unavailable page, with no title.
      await commitPageReads(ctx, shown);
      let markers = 0;
      const show = (s: string): Html => {
        const r = showText(s);
        markers += r.markers;
        return r.html;
      };
      const items = shown.map((r) => {
        const body = opened.bodies.get(r.id) as ItemBody;
        return html`<li><a href="${versionPath(r.id)}">${show(body.title)}</a> <span class="muted">for ${show(names.get(r.targetScopeId as string) ?? "a scope")}</span></li>`;
      });
      sendHtml(reply, 200, page("Approvals", html`<h1>Waiting for approval</h1>
${doneLine(req.query)}${markerNote(markers)}${items.length === 0 ? html`<p>Nothing is waiting for you.</p>` : html`<ul>
${items}
</ul>`}${
        requests.length === 0
          ? ""
          : html`<h2>Requests to declassify</h2>
<ul>
${requests.map((r) => html`<li><a href="${declassPath(r.id)}">Content of ${show(names.get(r.recordedScopeId) ?? "a scope")}, proposed for ${show(names.get(r.targetScopeId) ?? "another scope")}</a></li>`)}
</ul>`
      }`));
    } catch (e) {
      deps.log?.(`approval queue unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
      await later();
    }
    return reply;
  });

  // ---- One version -----------------------------------------------------------------------------------------------------------------------------

  humanRoute(app, { method: "GET", path: "/approvals/:id", session: "page" }, async (req, reply) => {
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    const id = (req.params as { id: string }).id;
    if (!isVersionId(id)) return notFoundPage(reply);
    const ctx = await contextFor(reply, session.handle);
    if (!ctx) return reply;
    let later: () => Promise<void> = async () => undefined;
    try {
      const ref = (await ctx.versionRefs([id]))[0];
      const permit = ref ? await checkVersionForPage(ctx, ref, "approve") : null;
      if (!ref || !permit) return notFoundPage(reply);
      const opened = await open(ctx, [permit]);
      later = opened.later;
      const body = opened.bodies.get(id);
      const meta = (await loadVersionMeta(ctx.client, [id]))[0];
      const proposal = (await ctx.client.query<{ ref: string }>("select ref from proposals where version_id = $1 and state = 'open'", [id])).rows[0];
      if (!body || !meta || !proposal) return notFoundPage(reply);
      const view = await versionView(ctx, meta, body);
      await commitPageReads(ctx, [ref]);
      const csrf = issueCsrf(reply);
      return sendHtml(reply, 200, page("Approval", html`${steppedLine(req.query, "Now choose Confirm and publish, or Reject.")}${view(csrf, proposal.ref)}`));
    } catch (e) {
      deps.log?.(`approval page unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      return unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
      await later();
    }
  });

  /** What a version page shows, built from the opened body and the plaintext columns. Every value goes through `show`. */
  async function versionView(ctx: PageCtx, meta: VersionMeta, body: ItemBody): Promise<(csrf: string, proposalRef: string) => Html> {
    const q = ctx.client.query.bind(ctx.client) as PageCtx["client"]["query"];
    // The writer's name is read from the writer's own sealed record, never from a column (REQ-PRIN-026, TC-POIS-051). A record that does not open shows the
    // writer as unknown, and the open raises the alert once; an outage shows unknown and raises none.
    const opened = await deps.accounts.openRecord(meta.writerHandle as PersonHandle);
    const writer = opened.kind === "ok" ? opened.record.name : undefined;
    const agent = meta.agentClientId ? (await q<{ status: string }>("select status from agents where client_id = $1", [meta.agentClientId])).rows[0]?.status : undefined;
    const names = await openScopeNames(tools.keys, ctx.client, meta.targetScopeId ? [meta.targetScopeId] : []);
    const sources = (
      await q<{ id: string; kind: string }>(
        `select s.source_version_id as id, s.kind from version_sources s
          where s.version_id = $1 and s.kind <> 'chain' and exists (select 1 from item_versions v where v.id = s.source_version_id)
          order by s.kind, s.source_version_id`,
        [meta.id],
      )
    ).rows;
    let markers = 0;
    const show = (s: string): Html => {
      const r = showText(s);
      markers += r.markers;
      return r.html;
    };
    const title = show(body.title);
    const content = show(body.content);
    const label = body.label !== null ? show(body.label) : null;
    const target = show(names.get(meta.targetScopeId ?? "") ?? "a scope");
    const who = show(writer ?? "unknown");
    const agentLine =
      meta.agentClientId === null
        ? html`<dd>None: written by a person.</dd>`
        : html`<dd>${show(meta.agentName ?? "unnamed")} <span class="muted">(${show(LEVELS[meta.agentLevel ?? ""] ?? meta.agentLevel ?? "unknown level")} when it wrote this; status now: ${show(AGENT_STATUS[agent ?? ""] ?? agent ?? "unknown")})</span></dd>`;
    const external = body.external.map((c) => html`<li>${externalLink(c.uri)}${c.title ? html` <span class="muted">${show(c.title)}</span>` : ""}</li>`);
    const note = markerNote(markers);
    const blocked = agent === "blocked";
    const reset = agent === "new";
    return (csrf, proposalRef) => html`<h1>${title}</h1>
${note}<dl>
<dt>Target scope</dt><dd>${target}</dd>
<dt>Written by (sign-in name)</dt><dd>${who}</dd>
<dt>Agent</dt>${agentLine}
<dt>Review status</dt><dd>${show(TRUST[meta.trustLevel] ?? meta.trustLevel)}</dd>
${label ? html`<dt>Label</dt><dd>${label}</dd>\n` : ""}</dl>
<h2>Content</h2>
<pre class="content">${content}</pre>
${external.length > 0 ? html`<h2>External citations</h2>\n<ul>\n${external}\n</ul>\n` : ""}${sources.length > 0 ? html`<h2>Sources you can read</h2>\n<ul>\n${sources.map((s) => html`<li>${show(SOURCE_KINDS[s.kind] ?? s.kind)}: <span class="muted">${s.id}</span></li>`)}\n</ul>\n` : ""}${
      blocked
        ? html`<p class="error" role="alert">The agent that wrote this is blocked, so it cannot be confirmed now. It can be confirmed again once the agent is unblocked.</p>`
        : html`${reset ? html`<p class="warning" role="note"><strong>Warning.</strong> The agent that wrote this has not been approved since it was reset.</p>\n` : ""}<form method="post" action="${versionPath(meta.id)}/confirm">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="version" value="${meta.id}">
<input type="hidden" name="proposal" value="${proposalRef}">
<button type="submit">Confirm and publish</button>
</form>`
    }
<form method="post" action="${versionPath(meta.id)}/reject">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="version" value="${meta.id}">
<input type="hidden" name="proposal" value="${proposalRef}">
<button type="submit" class="danger">Reject and return to the writer</button>
</form>
<p><a href="/approvals">Back to the queue</a></p>`;
  }

  // ---- Reject ----------------------------------------------------------------------------------------------------------------------------------

  humanRoute(app, { method: "POST", path: "/approvals/:id/reject", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    const id = (req.params as { id: string }).id;
    const formVersion = oneValue(req.body, "version");
    const formRef = oneValue(req.body, "proposal");
    if (!isVersionId(id) || formVersion !== id || !isProposalRef(formRef)) return notFoundPage(reply);
    // The same access check as the confirm: a human who may not act on the version gets the response of a random reference.
    const ctx = await contextFor(reply, session.handle);
    if (!ctx) return reply;
    let org: string;
    let privateScopeId: string;
    try {
      const ref = (await ctx.versionRefs([id]))[0];
      const permit = ref ? await checkVersionForPage(ctx, ref, "approve") : null;
      const proposal = permit ? (await ctx.client.query<{ ref: string }>("select ref from proposals where version_id = $1 and state = 'open'", [id])).rows[0] : undefined;
      if (!permit || !proposal || proposal.ref !== formRef) return notFoundPage(reply);
      org = ctx.org;
      privateScopeId = ctx.privateScopeId;
    } catch {
      return unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
    }
    // No freshness window: a reject adds no exposure (REQ-SEC-048), and it stays available while a write pause or a blocked agent stops a confirm.
    if (!tools.transition) return unavailablePage(reply);
    try {
      const out = await rejectVersion(
        { keys: tools.keys, ring: tools.ring, transition: tools.transition, directory: tools.context.directory, clock, audit: deps.audit },
        { versionId: id, proposalRef: formRef, session, orgId: org, privateScopeId },
      );
      if (out.kind === "rejected") return reply.code(303).header("location", "/approvals?done=returned").send();
      return noLongerPage(reply);
    } catch (e) {
      deps.log?.(`approval reject unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      return unavailablePage(reply);
    }
  });

  // ---- Confirm ---------------------------------------------------------------------------------------------------------------------------------

  humanRoute(app, { method: "POST", path: "/approvals/:id/confirm", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    const id = (req.params as { id: string }).id;
    // One version, named by the path and by the form, each exactly once: a repeated or listed field, or another version's ID, is a reference the human may not act on.
    const formVersion = oneValue(req.body, "version");
    const formRef = oneValue(req.body, "proposal");
    if (!isVersionId(id) || formVersion !== id || !isProposalRef(formRef)) return notFoundPage(reply);

    // The access check, before anything else, so that a human who may not act on the version gets the response of a random reference.
    const ctx = await contextFor(reply, session.handle);
    if (!ctx) return reply;
    let org: string;
    let privateScopeId: string;
    try {
      const ref = (await ctx.versionRefs([id]))[0];
      const permit = ref ? await checkVersionForPage(ctx, ref, "approve") : null;
      const proposal = permit ? (await ctx.client.query<{ ref: string }>("select ref from proposals where version_id = $1 and state = 'open'", [id])).rows[0] : undefined;
      if (!permit || !proposal || proposal.ref !== formRef) return notFoundPage(reply);
      org = ctx.org;
      privateScopeId = ctx.privateScopeId;
    } catch {
      return unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
    }

    // The window, before the lock (and again inside it). A closed window goes to step-up and back to the page; the confirm is never replayed.
    const fresh = await requireFresh(session, { accounts: deps.accounts, guard: deps.guard, clock });
    if (fresh === "needs_stepup") return reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(versionPath(id))}`).send();
    if (fresh === "unavailable") return unavailablePage(reply);
    if (fresh !== "fresh") {
      return sendHtml(reply, 403, page("Second factor needed", html`<h1>A second factor is needed</h1><p>Confirming needs a second factor. Add one in your account settings, or recover your account.</p>`));
    }

    if (!tools.transition) return unavailablePage(reply);
    try {
      const out = await approveVersion(
        { keys: tools.keys, ring: tools.ring, transition: tools.transition, directory: tools.context.directory, clock, audit: deps.audit },
        { versionId: id, proposalRef: formRef, session, orgId: org, privateScopeId },
      );
      if (out.kind === "published") return reply.code(303).header("location", "/approvals?done=published").send();
      if (out.why === "not_fresh") return reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(versionPath(id))}`).send();
      return noLongerPage(reply);
    } catch (e) {
      deps.log?.(`approval confirm unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      return unavailablePage(reply);
    }
  });
}
