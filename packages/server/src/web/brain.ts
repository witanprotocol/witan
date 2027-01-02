// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The Brain pages (spec/brain-page.md), read only: what is in the brain, for a person without an agent. The decision is the person's alone (REQ-BRAIN-003); a list
// shows titles and records them as listed, a note's page is a read (REQ-BRAIN-012).
import type { FastifyInstance } from "fastify";
import { isOrgAdmin } from "../directory/admin.js";
import { offeredTo } from "../items/declass.js";
import { offeredRestores } from "../items/restore.js";
import { registerLists } from "./brain-lists.js";
import { registerLinks } from "./brain-links.js";
import { registerNote } from "./brain-note.js";
import { registerSearch } from "./brain-search.js";
import { BrainPages, nameOf, partRow, placePath, placesOf, readersOf, searchForm, searchStopped, type BrainDeps } from "./brain-page.js";
import { html } from "./html.js";
import { FROM_HIDDEN_LINK, FROM_QUEUE_LINK } from "./opened-by.js";

export function registerBrain(app: FastifyInstance, deps: BrainDeps): void {
  const pages = new BrainPages(deps);
  registerLists(app, pages);
  registerSearch(app, pages);
  registerNote(app, pages);
  registerLinks(app, pages);

  // Home (REQ-BRAIN-004): numbers and links. Nothing of a version is opened, so nothing is recorded, and the page works while no read can be recorded.
  pages.route(app, "GET", "/brain", "home", async ({ ctx, session }, req) => {
    const places = await placesOf(pages, ctx);
    const { rows } = await ctx.client.query<{ scope_id: string; n: number; pending: number; returned: number }>(
      `select v.scope_id, count(*)::int as n, (count(*) filter (where v.status = 'pending'))::int as pending,
              (count(*) filter (where v.status = 'private' and p.state = 'rejected'))::int as returned
         from item_versions v left join proposals p on p.version_id = v.id
        where v.org_id = $1 and ((v.status = 'published' and v.scope_id = any ($2::text[])) or (v.scope_id = $3 and v.writer_handle = $4 and v.status in ('private', 'pending')))
        group by v.scope_id`,
      [ctx.org, ctx.readScopes, ctx.privateScopeId, ctx.person],
    );
    const count = new Map(rows.map((r) => [r.scope_id, r]));
    const mine = count.get(ctx.privateScopeId);
    const ready = (
      await ctx.client.query<{ n: number }>(
        "select count(*)::int as n from item_versions v where v.status = 'pending' and v.target_scope_id = any ($1::text[]) and witan_proposal_ready(v.id, v.target_scope_id)",
        [ctx.stewardScopes],
      )
    ).rows[0]?.n;
    const waiting = (ready ?? 0) + (await offeredTo(ctx.client, session.handle)).length + (await offeredRestores(ctx.client)).length;
    const why = [mine && mine.pending > 0 ? `${mine.pending} waiting for approval` : null, mine && mine.returned > 0 ? `${mine.returned} returned to you` : null].filter((x) => x !== null);
    const approves = ctx.stewardScopes.length > 0 || waiting > 0;
    // Another site's link to the queue or to the list of hidden notes ends here (REQ-WRT-029 item 7). The line says why, and nothing about what waits.
    const from = approves ? (req.query as Record<string, unknown>)["from"] : undefined;
    const empty = waiting === 0 && rows.length === 0;
    const admin = empty && (await isOrgAdmin(ctx.client, session.handle));
    return {
      title: "Brain",
      body: (csrf) => html`<h1>Brain</h1>
${from === FROM_HIDDEN_LINK ? html`<p class="notice" role="note">The list of hidden notes does not open from a link on another site. <a href="/hidden">Open the list of hidden notes</a></p>\n` : ""}${from === FROM_QUEUE_LINK ? html`<p class="notice" role="note">The approval queue does not open from a link on another site. <a href="/approvals">Open the approval queue</a></p>\n` : ""}<p class="lede">Notes that you and your colleagues saved with your AI apps. You see only the notes you may read.</p>
${searchStopped(req) ? html`<p role="status">You were signed out before your search ran. Please search again.</p>\n` : ""}${searchForm(csrf)}
${empty ? html`<div class="start"><p><strong>No notes for you to read yet.</strong> Notes are written by the AI apps that people connect to Witan. ${admin ? html`You decide which apps may do what under <a href="/admin">Administration</a>.` : html`Ask your admin how to connect yours. Then tell it, for example: "Save this in Witan".`}</p></div>\n` : ""}<ul class="parts" role="list">
${approves ? html`${partRow("/approvals", html`Waiting for you`, waiting, html`Requests that need your decision`, waiting > 0, "request")}\n` : ""}${partRow("/brain/mine", html`Mine`, mine?.n ?? 0, html`Notes you wrote that are not shared${why.length > 0 ? `: ${why.join(", ")}` : ""}`)}
${places.map((p) => html`${partRow(placePath(p.id), nameOf(p.name), count.get(p.id)?.n ?? 0, html`${readersOf(p)} can read these`)}\n`)}</ul>`,
    };
  });
}
