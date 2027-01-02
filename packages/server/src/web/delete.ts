// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The delete page (REQ-TOOL-902, REQ-WRT-027, REQ-SEC-038, 040): a steward opens the link that `brain_delete` gave their agent, sees the note and what goes with it,
// and confirms.
//   GET  /confirm/:ref     the note in full and what a delete does
//   POST /confirm/:ref     deletes it for good (T8, `items/withhold.ts`)
// A link that does not work gets one page, byte for byte the same whatever the cause, and nothing is read, recorded or used up. Only a confirm that deletes uses a
// link up. The page never says how many notes the steward cannot see: a line that is always there says that they are hidden too (REQ-SEC-040).
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { requireFresh } from "../accounts/fresh.js";
import type { OpenOutcome } from "../accounts/store.js";
import { SESSION_COOKIE, type PageSession } from "../auth/sessions.js";
import { ContextRejected, failureClass } from "../authz/context.js";
import { checkDeleteForPage, checkPredecessorForPage, commitPageReads, establishPageContext, type PageCtx } from "../authz/page.js";
import type { PagePermit, VersionRef } from "../authz/permit.js";
import type { PersonHandle } from "../directory/types.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { openScopeNames, type ItemBody } from "../items/sealing.js";
import { loadVersionMeta, type VersionMeta } from "../items/store.js";
import { affectedBy, deleteLinkHash, eraseSharedVersion, mayDeleteThrough, type Affected } from "../items/withhold.js";
import { agentRowHtml, LEVELS, TRUST, warningFor, worseLevel, writerFacts, type ApprovalDeps } from "./approval.js";
import { overtaken } from "../tools/shared.js";
import { html, markerNote, showText, titleHtml, written, type Html } from "./html.js";
import { forbiddenPage, notOpenedPage, page, sendHtml, steppedLine } from "./layout.js";
import { isBackground, isPreload } from "./opened-by.js";
import { pageOpener } from "./page-open.js";
import { humanRoute } from "./pages.js";
import { deletePath, isDeleteRef, notePath, oneValue } from "./refs.js";
import { shellFor } from "./shell.js";
import { csrfOk, issueCsrf } from "./signin.js";

/** One for each state, so that a screen reader says first what happened (WCAG 2.4.2). */
const TITLES = { ask: "Delete a note", damaged: "Note cannot be deleted", done: "Note deleted", refused: "Link does not work", failed: "Not finished" } as const;
const DIGEST = /^[0-9a-f]{64}$/;
const BACK = html`<p><a href="/">Back to the start</a></p>`;

/** It names no time: that would say when this link was made, or that there was one (REQ-WRT-027). */
const refusedPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(
    reply,
    404,
    page(TITLES.refused, html`<h1>This link does not work</h1><p>A link to delete a note works once, for a limited time, and only for the person who asked for it. If you already deleted the note, you are done. If not, ask your AI app for a new link.</p>${BACK}`),
  );
/** The same words for every cause: "too many notes" would tell that there are some the steward cannot see. For those a new try never helps, so none is promised. */
const failedPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(
    reply,
    503,
    page(TITLES.failed, html`<h1>Witan could not finish this</h1><p>Open the link again. If you see the note, it was not deleted, and you can try once more.</p><p>If you see this page again, tell the person who runs Witan. More tries may not help.</p>${BACK}`),
  );
/** Sent as the answer to the confirm, so that no address says "deleted" to a person who deleted nothing. */
const donePage = (reply: FastifyReply, finished: boolean): FastifyReply =>
  sendHtml(
    reply,
    200,
    page(
      TITLES.done,
      html`<h1>The note is deleted</h1><p>Nobody can read it any more, and it cannot be brought back. Any shared or waiting notes that were built on it went back to their writers, or are hidden until a steward brings them back.</p><p>If people used this note, tell them yourself: Witan does not.</p><p>Hidden notes of your places are under Approvals, Hidden notes.</p>${
        finished ? "" : html`<p>Witan is still clearing the last of it and keeps trying by itself. You do not have to do anything.</p>`
      }${BACK}`,
    ),
  );

/** The notice takes the focus, so that it is read before the page is (WCAG 2.4.3). */
export const inFocus = (notice: Html): Html => (notice.value === "" ? notice : html`<div tabindex="-1" autofocus>${notice}</div>\n`);
const CHANGED = inFocus(html`<p class="warning" role="status"><strong>The notes that this delete affects have changed since you opened this page.</strong> Nothing was deleted. Read what happens below and decide again.</p>`);

/** The status of the agent that the note was written through, and what the page says about it (REQ-WRT-021). Nothing of it stops a delete (REQ-TOOL-902). */
function statusNow(entry: { status: string; reset_at: Date | null } | undefined): [status: string, warning: string | null] {
  switch (entry?.status) {
    case "approved":
      return ["approved", null];
    case "blocked":
      return ["blocked", "The agent that wrote this is blocked. You can still delete the note."];
    case "new":
      return entry.reset_at !== null
        ? ["new since it was reset", "Warning: the agent that wrote this has not been approved since it was reset."]
        : ["new, never approved", "Warning: no admin has ever approved the agent that wrote this."];
    default:
      return ["unknown", "Witan cannot tell the status of the agent that wrote this."];
  }
}

/** What the registry holds now of an agent that a page about one note names. */
export interface PageAgent {
  client_id: string;
  registration: string;
  status: string;
  reset_at: Date | null;
  client_name: string | null;
  redirect_hosts: string[];
  level: string;
}
export async function agentsNamed(ctx: PageCtx, ids: ReadonlyArray<string | null>): Promise<Map<string, PageAgent>> {
  const { rows } = await ctx.client.query<PageAgent>("select a.client_id, a.registration, a.status, a.reset_at, coalesce(a.client_name, c.client_name) as client_name, a.redirect_hosts, a.level from agents a left join oauth_clients c on c.client_id = a.client_id where a.client_id = any ($1)", [ids]);
  return new Map(rows.map((r) => [r.client_id, r]));
}

const agentRow = (text: (s: string) => Html, agents: ReadonlyMap<string, PageAgent>, id: string, name: string | null, level: string | null): Html => {
  const entry = agents.get(id);
  return html`<dd>${agentRowHtml(text, id, entry?.registration ?? null, name, entry?.redirect_hosts ?? [], warningFor(worseLevel(level, entry?.level), level))}</dd>`;
};

/** Who wrote a note and through what, for the pages on which a steward decides about one: the rows of their list of facts. */
export function writtenFacts(text: (s: string) => Html, v: { meta: VersionMeta; body: ItemBody; writer: OpenOutcome; agents: ReadonlyMap<string, PageAgent> }): Html {
  const { meta, body, writer, agents } = v;
  const level = (l: string | null): Html => text(LEVELS[l ?? ""] ?? l ?? "unknown level");
  const through = meta.agentClientId === null ? undefined : agents.get(meta.agentClientId);
  const agentFacts =
    meta.agentClientId === null
      ? ""
      : html`<dt>Agent level when it wrote this</dt><dd>${level(meta.agentLevel)}</dd>
${through && through.level !== meta.agentLevel ? html`<dt>Agent level now</dt><dd>${level(through.level)}</dd>\n` : ""}<dt>Agent status now</dt><dd>${statusNow(through)[0]}</dd>
`;
  return html`${writerFacts(text, writer.kind === "ok" ? writer.record : undefined)}
${agentFacts}${body.label !== null ? html`<dt>Label</dt><dd>${written(text(body.label))}</dd>\n` : ""}<dt>Review status</dt><dd>${text(TRUST[meta.trustLevel] ?? meta.trustLevel)}</dd>
<dt>Agent</dt>${meta.agentClientId === null ? html`<dd>None: written by a person.</dd>` : agentRow(text, agents, meta.agentClientId, meta.agentName, meta.agentLevel)}`;
}

/** The line about backups of every page that deletes a note for good. */
export const backupsLine = (days: number): string => `Backups made before now can still hold an encrypted copy, and the key to it for up to ${days === 1 ? "1 day" : `${days} days`}.`;

/** What the box says about the notes this steward may read. */
function affectedText(a: Affected): Html[] {
  const lines: Html[] = [];
  if (a.hidden === 0 && a.returned === 0) return [html`<li>No shared or waiting note that you can read was built on this one.</li>`];
  if (a.hidden > 0) {
    const [many, current] =
      a.hidden === 1
        ? ["1 shared note that you can read was built on this one. It will be hidden until a steward brings it back.", "It is"]
        : [`${a.hidden} shared notes that you can read were built on this one. They will be hidden until a steward brings them back.`, "One of them is"];
    lines.push(html`<li>${many}${a.hidesCurrent ? ` ${current} the current version of this note, so people will no longer find this note in a search.` : ""}</li>`);
  }
  if (a.returned > 0) {
    lines.push(html`<li>${a.returned === 1 ? "1 note that you can read and that waits for approval goes back to its writer." : `${a.returned} notes that you can read and that wait for approval go back to their writers.`}</li>`);
  }
  return lines;
}

export function registerDeletePage(app: FastifyInstance, deps: ApprovalDeps): void {
  const { sessions, tools, clock } = deps;
  const sessionOf = (req: FastifyRequest): Promise<PageSession | null> => sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
  const open = pageOpener(tools, makeIntegrityReporter({ pool: tools.context.pool, ring: tools.ring, clock }));

  interface Asked {
    ref: VersionRef;
    permit: PagePermit;
    agentId: string;
  }
  /** What the link asks for, when it works for this person now. Null for every reason it does not. */
  async function askedFor(ctx: PageCtx, link: Buffer): Promise<Asked | null> {
    const row = (await ctx.client.query<{ version_id: string; agent_client_id: string }>("select version_id, agent_client_id from witan_delete_link($1, $2)", [link, clock.now()])).rows[0];
    const ref = row && (await ctx.versionRefs([row.version_id]))[0];
    if (!ref || !(await mayDeleteThrough(ctx, row.agent_client_id, ref))) return null;
    const permit = await checkDeleteForPage(ctx, ref);
    return permit && { ref, permit, agentId: row.agent_client_id };
  }

  const toSignin = (req: FastifyRequest, reply: FastifyReply): FastifyReply => reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();

  /** It changes nothing but the record of what was read, and a try that is overtaken records nothing. So it is tried once more, also after a confirm that was refused. */
  async function show(req: FastifyRequest, reply: FastifyReply, session: PageSession, linkRef: string, notice: Html, again = false): Promise<FastifyReply> {
    let ctx: PageCtx | undefined;
    let later = async (): Promise<void> => undefined;
    try {
      ctx = await establishPageContext(tools.context, session.handle, session.id);
      const asked = await askedFor(ctx, deleteLinkHash(linkRef));
      if (!asked) return refusedPage(reply);
      const opened = await open(ctx, [asked.permit]);
      later = opened.later;
      const body = opened.bodies.get(asked.ref.id);
      const meta = (await loadVersionMeta(ctx.client, [asked.ref.id]))[0];
      let view: (csrf: string) => Html;
      if (!body || !meta) {
        view = () => html`<h1>This note cannot be deleted here</h1>\n<p class="error" role="alert">It cannot be shown now. Tell the person who runs Witan.</p>${BACK}`;
        await ctx.abort();
      } else {
        const affected = await affectedBy(ctx.client, asked.ref.id);
        const facts = await noteFacts(ctx, asked, meta);
        // Recorded and committed before the first byte (REQ-SEC-070 item 5).
        await commitPageReads(ctx, [asked.ref], "content");
        // It takes a connection of its own, so it waits until the page has given its connection back.
        const writer = await deps.accounts.openRecord(meta.writerHandle as PersonHandle);
        view = (csrf) => html`${notice}${noteView({ asked, meta, body, affected, facts, writer, csrf, linkRef })}`;
      }
      const csrf = issueCsrf(reply);
      return sendHtml(reply, notice === CHANGED ? 409 : 200, page(body && meta ? TITLES.ask : TITLES.damaged, view(csrf), { shell: await shellFor(reply, session.handle, undefined, csrf) }));
    } catch (e) {
      if (e instanceof ContextRejected) return refusedPage(reply);
      if (overtaken(e) && !again) {
        await ctx?.abort().catch(() => undefined);
        // The first try may have waited: the session is looked at again.
        const now = await sessionOf(req).catch(() => undefined);
        if (now === undefined) return failedPage(reply);
        return now ? await show(req, reply, now, linkRef, notice, true) : toSignin(req, reply);
      }
      deps.log?.(`delete page unavailable: ${failureClass(e)}`);
      return failedPage(reply);
    } finally {
      await ctx?.abort().catch(() => undefined);
      await later();
    }
  }

  /** What the page shows besides the body and the columns of the version, read on the page's own connection. */
  async function noteFacts(ctx: PageCtx, asked: Asked, meta: VersionMeta) {
    const agents = await agentsNamed(ctx, [meta.agentClientId, asked.agentId]);
    const names = await openScopeNames(tools.keys, ctx.client, [meta.scopeId]);
    const before = meta.supersedes !== null ? (await ctx.versionRefs([meta.supersedes]))[0] : undefined;
    const earlierStays = before !== undefined && before.scopeId === meta.scopeId && before.status === "superseded" && (await checkPredecessorForPage(ctx, before)) !== null;
    return { agents, names, earlierStays };
  }

  function noteView(v: { asked: Asked; meta: VersionMeta; body: ItemBody; affected: Affected; facts: Awaited<ReturnType<typeof noteFacts>>; writer: OpenOutcome; csrf: string; linkRef: string }): Html {
    const { meta, body, writer } = v;
    const { agents, names, earlierStays } = v.facts;
    let markers = 0;
    const text = (s: string): Html => {
      const r = showText(s);
      markers += r.markers;
      return r.html;
    };
    const scope = html`<bdi>${text(names.get(meta.scopeId) ?? "a scope")}</bdi>`;
    const asking = agents.get(v.asked.agentId);
    const askedThrough = agentRow(text, agents, v.asked.agentId, asking?.client_name ?? null, asking?.level ?? null);
    const agentWarning = statusNow(meta.agentClientId === null ? undefined : agents.get(meta.agentClientId))[1];
    const title = titleHtml(text, body.title);
    const content = written(text(body.content), "pre");
    const facts = html`<dt>Scope</dt><dd>${scope}</dd>
<dt>Version</dt><dd>${meta.status === "published" ? "Current" : "Older version"}</dd>
${writtenFacts(text, { meta, body, writer, agents })}`;
    return html`${markerNote(markers)}<h1>Delete this note?</h1>
<p class="asked">You are asked to delete this version of a note from <strong>${scope}</strong> for good. This agent asked for the link in your name:</p>
<dl class="facts"><dt>Asked through</dt>${askedThrough}
<dt>The note</dt><dd class="doomed">${title}</dd></dl>
<section class="notice consequences" aria-labelledby="what-happens">
<h2 id="what-happens">What happens</h2>
<p><strong>Nothing is deleted yet.</strong> If you did not want this, close this page.</p>
<h3>Gone for good</h3>
<ul>
<li>This note, for every member of ${scope}. Nobody can read it or find it again, and nobody can bring it back.</li>
</ul>
<h3>Hidden or sent back, not deleted</h3>
<ul>
${affectedText(v.affected)}
<li>Shared and waiting notes that you cannot see, and notes built on them, are hidden or go back too, if they were built on this one. Witan shows this line every time, whether there are any or not.</li>
</ul>
<h3>What stays</h3>
<ul>
${earlierStays ? html`<li>An earlier version of this note. People can still read it, but it does not become the current one. If it must go too, ask your AI app to delete that version as well.</li>\n` : ""}<li>${backupsLine(deps.cfg.erasureBoundDays)}</li>
<li>Private notes that people wrote with the help of this note: they stay with their writers. Also notes by people who saw only its title and nothing that was built on it. Witan shows this line every time, whether there are any or not.</li>
<li>Copies outside Witan, for example in a chat with an AI app.</li>
</ul>
<p><strong>Witan does not tell anyone.</strong> If people use this note, tell them yourself.</p>
</section>
<div class="version">
<section class="about-version" aria-label="About this version">
<dl class="facts">
${facts}
</dl>
</section>
<section class="body">
${agentWarning === null || meta.agentClientId === null ? "" : html`<p class="warning" role="note">${agentWarning}</p>\n`}<h2>Content</h2>
${content}
<p><strong>This deletes the note for every member of ${scope}. It cannot be undone.</strong> This can take a moment.</p>
<div class="decision">
<form method="post" action="${deletePath(v.linkRef)}">
<input type="hidden" name="csrf" value="${v.csrf}">
<input type="hidden" name="seen" value="${v.affected.digest}">
<button type="submit" class="danger">Delete for good</button>
</form>
<a class="cancel" href="${notePath(v.asked.ref.id)}">Keep the note</a>
</div>
</section>
</div>`;
  }

  humanRoute(app, { method: "GET", path: "/confirm/:ref", session: "page" }, async (req, reply) => {
    // Before the session and the link are looked at, so that it is the same for a link that works and one that does not. The link still opens afterwards.
    if (isPreload(req) || isBackground(req)) return notOpenedPage(reply);
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    const ref = (req.params as { ref: string }).ref;
    if (!isDeleteRef(ref)) return refusedPage(reply);
    return show(req, reply, session, ref, inFocus(steppedLine(req.query, "Now choose Delete for good, or keep the note.")));
  });

  humanRoute(app, { method: "POST", path: "/confirm/:ref", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    const ref = (req.params as { ref: string }).ref;
    const seen = oneValue(req.body, "seen");
    if (!isDeleteRef(ref) || seen === null || !DIGEST.test(seen)) return refusedPage(reply);
    const link = deleteLinkHash(ref);
    const toStepup = (): FastifyReply => reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(deletePath(ref))}`).send();
    let ctx: PageCtx | undefined;
    try {
      ctx = await establishPageContext(tools.context, session.handle, session.id);
      const asked = await askedFor(ctx, link);
      if (!asked) return refusedPage(reply);
      const input = { versionId: asked.ref.id, link, seen, session, caller: ctx };
      // The page's connection goes back before anything takes one of its own.
      await ctx.abort();

      // The window, before the locks (and again inside them). A closed one goes to step-up and back to the page; the confirm is never replayed.
      const fresh = await requireFresh(session, { accounts: deps.accounts, guard: deps.guard, clock });
      if (fresh === "needs_stepup") return toStepup();
      if (fresh === "unavailable" || !tools.transition) return failedPage(reply);
      if (fresh !== "fresh") {
        return sendHtml(reply, 403, page("Second factor needed", html`<h1>A second factor is needed</h1><p>Deleting a shared note needs a second factor. Add one in your account settings, or recover your account.</p>${BACK}`));
      }
      const out = await eraseSharedVersion(
        { keys: tools.keys, ring: tools.ring, transition: tools.transition, directory: tools.context.directory, clock, audit: deps.audit, ...(deps.log ? { log: deps.log } : {}) },
        input,
      );
      if (out.kind === "erased") return donePage(reply, out.finished);
      if (out.why === "not_fresh") return toStepup();
      return out.why === "changed" ? await show(req, reply, session, ref, CHANGED) : refusedPage(reply);
    } catch (e) {
      if (e instanceof ContextRejected) return refusedPage(reply);
      deps.log?.(`delete confirm unavailable: ${failureClass(e)}`);
      return failedPage(reply);
    } finally {
      await ctx?.abort().catch(() => undefined);
    }
  });
}
