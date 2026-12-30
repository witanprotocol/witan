// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// One note of the Brain pages (REQ-BRAIN-011): where it is and who can read it, the note in full, and what the server knows about it. Read only.
import type { FastifyInstance } from "fastify";
import { checkVersionsForBrain, commitBrainReads } from "../authz/page.js";
import { openScopeNames } from "../items/sealing.js";
import { loadVersionMeta, type VersionMeta } from "../items/store.js";
import { LEVELS, WARNINGS, worseLevel } from "./approval.js";
import { linksHtml, loadLinks, titlesOf } from "./brain-links.js";
import { MAY_WAIT_LONGER, openTitles } from "./brain-lists.js";
import { backTo, ICONS, nameOf, placePath, type BrainPages } from "./brain-page.js";
import { html, markerNote, nameBlock, showText, written, type Html } from "./html.js";
import { isVersionId } from "./refs.js";
import { dateText } from "./time.js";

/** What an admin decided about an app, as anyone may read it. */
const ALLOWED: Record<string, string> = { approved: "Allowed by your admin.", new: "Not yet allowed by your admin.", blocked: "Blocked by your admin." };
/** The events of a note's history that anyone who may read it sees, and the one more that its writer sees. A return is never one of them (REQ-BRAIN-011, 030). */
const EVENTS: Record<string, string> = { write: "Written", approve: "Approved" };
const WRITER_EVENTS: Record<string, string> = { ...EVENTS, propose: "Sent for approval" };

interface AppEntry {
  status: string;
  level: string;
  redirect_hosts: string[];
}

/**
 * The app a note was written through (REQ-PRIN-013, REQ-WRT-021): first what the server knows (where it runs and returns to, the level when it wrote and now,
 * the warning, what the admin decided), and last, in a block of its own, the name the app chose.
 */
function appFact(meta: VersionMeta, entry: AppEntry | undefined, show: (s: string) => Html): Html {
  if (meta.agentClientId === null) return html`<dd class="wide">None: written by a person.</dd>`;
  const registered = !meta.agentClientId.startsWith("https://");
  let host = meta.agentClientId;
  try {
    host = new URL(meta.agentClientId).host || host;
  } catch {
    // shown as the whole client ID
  }
  const returns = (entry?.redirect_hosts ?? []).map((h) => h.replace(/^https:\/\//, "")).join(", ");
  const from = registered ? html`${show(meta.agentName ?? meta.agentClientId)}, an app registered with this server` : html`An AI app at ${show(host)}`;
  const level = (l: string | null): string => LEVELS[l ?? ""] ?? l ?? "unknown level";
  const worse = worseLevel(meta.agentLevel, entry?.level);
  const warning = worse === "A1" || worse === "A2" ? null : (WARNINGS[worse ?? ""] ?? WARNINGS["A4"] ?? "");
  return html`<dd class="wide">${from}${returns === "" ? "" : html` that returns to ${show(returns)}`}.</dd>
<dd class="wide">When it wrote this: ${show(level(meta.agentLevel))}.${entry && entry.level !== meta.agentLevel ? html` Now: ${show(level(entry.level))}.` : ""}</dd>
${warning === null ? "" : html`<dd class="wide app-warning">${ICONS.warning} <strong>Warning:</strong> ${warning}.</dd>\n`}<dd class="wide">${ALLOWED[entry?.status ?? ""] ?? "Not known to this server any more."}</dd>${registered || meta.agentName === null ? "" : html`
<dd class="wide">${nameBlock(show(meta.agentName))}</dd>`}`;
}

export function registerNote(app: FastifyInstance, b: BrainPages): void {
  b.route(app, "GET", "/brain/notes/:id", "note", async (r, req) => {
    const { ctx } = r;
    const id = (req.params as { id: string }).id;
    const ref = isVersionId(id) ? (await ctx.versionRefs([id]))[0] : undefined;
    if (!ref || (await checkVersionsForBrain(ctx, [ref])).length === 0) return null;
    const body = (await openTitles(b, r, [ref])).get(id);
    const meta = (await loadVersionMeta(ctx.client, [id]))[0];
    if (!body || !meta) return null;

    const own = meta.scopeKind === "private";
    const names = await openScopeNames(b.deps.tools.keys, ctx.client, [...(own ? [] : [meta.scopeId]), ...(meta.targetScopeId !== null ? [meta.targetScopeId] : [])]);
    const events = (await ctx.client.query<{ event: string; at: Date }>("select event, at from version_events where version_id = $1 order by id", [id])).rows;
    const back = own ? (await ctx.client.query<{ decided_at: Date | null }>("select decided_at from proposals where version_id = $1 and state = 'rejected'", [id])).rows[0]?.decided_at : null;
    const entry =
      meta.agentClientId === null ? undefined : (await ctx.client.query<AppEntry>("select status, level, redirect_hosts from agents where client_id = $1", [meta.agentClientId])).rows[0];
    const sides = [await loadLinks(b, r, ref, "based", body, null), await loadLinks(b, r, ref, "used", null, null)];
    await commitBrainReads(ctx, { content: [ref], titles: titlesOf(sides) });
    const people = await b.peopleNames([meta.writerHandle, ...(meta.approverHandle !== null ? [meta.approverHandle] : [])]);

    let markers = 0;
    const show = (s: string): Html => {
      const shown = showText(s);
      markers += shown.markers;
      return shown.html;
    };
    const day = (d: Date): string => dateText(d, b.deps.clock.now());
    const person = (h: string): Html => (h === ctx.person ? html`You` : nameOf(people.get(h) ?? "unknown"));
    const title = written(show(body.title));
    const content = written(show(body.content), "pre");
    const label = body.label !== null ? written(show(body.label)) : null;
    const appRows = appFact(meta, entry, show);
    const place = nameOf(names.get(meta.scopeId) ?? "a place");
    const where = !own
      ? html`<p class="spot">In ${place}</p>
<p class="muted">Everyone ${meta.scopeKind === "org" ? "at" : "in"} ${place} can read it.</p>`
      : meta.status === "pending"
        ? html`<p class="spot">Waiting for approval</p>
<p>You asked to share it with ${nameOf(names.get(meta.targetScopeId ?? "") ?? "a place")}. You see the answer here.</p>
<p class="muted">${MAY_WAIT_LONGER}</p>`
        : html`<p class="spot">Only you can see this</p>${back ? html`
<p>Returned to you on ${day(back)}. Not shared.</p>` : ""}`;
    const words = meta.writerHandle === ctx.person ? WRITER_EVENTS : EVENTS;
    const history = events.flatMap((e) => (words[e.event] === undefined ? [] : [html`<li>${words[e.event]} <time datetime="${e.at.toISOString()}">${day(e.at)}</time></li>`]));
    const approval =
      meta.approverHandle === null
        ? html`No one yet`
        : html`${person(meta.approverHandle)}${meta.approvedAt ? `, ${day(meta.approvedAt)}` : ""}${meta.approverHandle === meta.writerHandle ? ". No second person reviewed it." : ""}`;
    return {
      title: "Note",
      body: () => html`${own ? backTo("/brain/mine", "Mine") : backTo(placePath(meta.scopeId), place)}
<h1 class="title">${title}</h1>
<div class="where">
${where}
</div>
${markerNote(markers)}<div class="version">
<section class="body" aria-label="The note">
${content}
</section>
<section class="about-version" aria-label="About this note">
<dl class="facts">
<dt>Written by</dt><dd>${person(meta.writerHandle)}</dd>
<dt>Approved by</dt><dd>${approval}</dd>
<dt>Review</dt><dd>${meta.trustLevel === "reviewed" ? "Reviewed" : "Not reviewed yet"}</dd>
${label ? html`<dt>Label</dt><dd>${label}</dd>\n` : ""}${history.length === 0 ? "" : html`<dt>History</dt><dd><ul class="history">${history}</ul></dd>\n`}<dt class="wide">Written through</dt>
${appRows}
</dl>
</section>
</div>
${linksHtml(b, r, id, sides)}`,
    };
  });
}
