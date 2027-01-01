// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// One note of the Brain pages (REQ-BRAIN-011): where it is and who can read it, the note in full, and what the server knows about it. Read only.
import type { FastifyInstance } from "fastify";
import { displayForm } from "../admin/names.js";
import { checkVersionsForBrain, commitBrainReads, establishPageContext } from "../authz/page.js";
import { KeyServiceUnavailable } from "../crypto/key-service.js";
import type { PersonHandle } from "../directory/types.js";
import { loadVersionLinks, loadVersionMeta, type VersionMeta } from "../items/store.js";
import { replacedBy } from "../tools/wire.js";
import { requestFor, worseLevel } from "./approval.js";
import { linksHtml, loadLinks, readableUnopened, titlesOf } from "./brain-links.js";
import { ICONS, nameOf, personName, placePath, placesOf, type BrainPages, type BrainRequest } from "./brain-page.js";
import { MAY_WAIT_LONGER, openTitles } from "./brain-rows.js";
import { CHOSEN_MARK_APP, html, markerNote, nameBlock, showText, titleHtml, written, type Html } from "./html.js";
import { DATES_LINE } from "./layout.js";
import { isVersionId, notePath, versionPath } from "./refs.js";
import { dateText } from "./time.js";

/** What an admin decided about an app, as anyone may read it. */
const ALLOWED: Record<string, string> = { approved: "Allowed by your admin.", new: "Not yet allowed by your admin.", blocked: "Blocked by your admin." };
/** The events of a note's history that anyone who may read it sees, and the one more that its writer sees. A return is never one of them (REQ-BRAIN-011, 030). */
const EVENTS: Record<string, string> = { write: "Written", approve: "Approved", supersede: "Replaced" };
const WRITER_EVENTS: Record<string, string> = { ...EVENTS, propose: "Sent for approval" };

interface AppEntry {
  status: string;
  registration: string;
  level: string;
  redirect_hosts: string[];
}

/** How the server knows an app, by its level (REQ-WRT-021 allows plain words): now, then, and as a sentence of its own for a level that needs no warning. */
const APP_LEVEL = {
  A1: { now: "it proves its identity with a key or secret", then: "it proved its identity with a key or secret", alone: "It proves its identity with a key or secret." },
  A2: { now: "its identity is tied to its own website", then: "its identity was tied to its own website", alone: "Its identity is tied to its own website." },
  A3: { now: "it runs on a computer where another program could pretend to be it", then: "it ran on a computer where another program could pretend to be it", alone: null },
  A4: { now: "Witan cannot confirm which app it is", then: "Witan could not confirm which app it was", alone: null },
} as const;
/** The warning of REQ-PRIN-013 item 2, whose computer it is said of included: the reader's own or the writer's. */
const APP_WARNING = {
  A3: { own: "another program on your computer could pretend to be this app.", other: "another program on the writer's computer could pretend to be this app." },
  A4: "Witan cannot confirm which app this is.",
} as const;
/** A level that is none of the four is the lowest. */
const levelOf = (l: string | null): keyof typeof APP_LEVEL => (l !== null && Object.hasOwn(APP_LEVEL, l) ? (l as keyof typeof APP_LEVEL) : "A4");

/**
 * The app a note was written with (REQ-PRIN-013, REQ-WRT-021): first what the server knows (where it runs and returns to, how it is known, the warning, what the
 * admin decided), and last, in a block of its own, the name the app chose. When its level changed, one line says both; the warning is for the weaker one.
 * Whose name it is, the registration in the registry says and never the shape of the client ID, as on the approval page (#128).
 */
function appFact(meta: VersionMeta, entry: AppEntry | undefined, own: boolean, show: (s: string) => Html): Html {
  if (meta.agentClientId === null) return html`<dd class="wide">None: written by a person.</dd>`;
  const registered = entry?.registration === "pre_registered";
  let host: string | null = null;
  try {
    if (meta.agentClientId.startsWith("https://")) host = new URL(meta.agentClientId).host;
  } catch {
    // shown as the whole client ID
  }
  const returns = (entry?.redirect_hosts ?? []).map((h) => h.replace(/^https:\/\//, "")).join(", ");
  const from = registered ? html`${show(meta.agentName ?? meta.agentClientId)}, an app registered with this server` : host !== null ? html`An AI app at ${show(host)}` : html`An AI app with client ID ${show(meta.agentClientId)}`;
  const then = levelOf(meta.agentLevel);
  const now = entry ? levelOf(entry.level) : then;
  const known = then === now ? APP_LEVEL[now].alone : `When it wrote this, ${APP_LEVEL[then].then}. Now ${APP_LEVEL[now].now}.`;
  const worse = levelOf(worseLevel(then, now));
  const warning = worse === "A3" ? APP_WARNING.A3[own ? "own" : "other"] : worse === "A4" ? APP_WARNING.A4 : null;
  return html`<dd class="wide">${from}${returns === "" ? "" : html` that returns to ${show(returns)}`}.</dd>
${known === null ? "" : html`<dd class="wide">${known}</dd>\n`}${warning === null ? "" : html`<dd class="wide app-warning">${ICONS.warning} <strong>Warning:</strong> ${warning}</dd>\n`}<dd class="wide">${ALLOWED[entry?.status ?? ""] ?? "Not known to this server any more."}</dd>${registered || meta.agentName === null ? "" : html`
<dd class="wide">${nameBlock(show(meta.agentName), CHOSEN_MARK_APP)}</dd>`}`;
}

/**
 * The display names of these people, each from that person's own record. As in the tools (`withNames`): a record that does not open gives no name, an outage gives
 * no page, and it is asked only when the page has given its connection back.
 */
async function displayNames(b: BrainPages, handles: readonly string[]): Promise<Map<string, string>> {
  const opened = (await b.deps.tools.accounts?.openRecords(handles.map((h) => h as PersonHandle))) ?? new Map<PersonHandle, never>();
  const names = new Map<string, string>();
  for (const [handle, o] of opened) {
    if (o.kind === "unavailable") throw new KeyServiceUnavailable();
    if (o.kind === "ok" && o.record.displayName !== undefined) names.set(handle, o.record.displayName);
  }
  return names;
}

/**
 * Who approved a note, so that two people do not read as one and one does not read as two (decision #381): also when their display names are the same, as the
 * admin is warned about it (`displayForm`). Which of the two is the reader, the page says with "You".
 */
function approver(meta: VersionMeta, viewer: string, names: ReadonlyMap<string, string>): Html | string {
  if (meta.approverHandle === null) return "No one yet";
  const same = meta.approverHandle === meta.writerHandle;
  const [wrote, approved] = [names.get(meta.writerHandle), names.get(meta.approverHandle)];
  if (!same && ![meta.writerHandle, meta.approverHandle].includes(viewer) && wrote !== undefined && approved !== undefined && displayForm(wrote) === displayForm(approved)) {
    return html`Another colleague, also called ${nameOf(approved)}`;
  }
  return personName(meta.approverHandle, viewer, names, same ? "The same colleague" : meta.writerHandle === viewer ? "A colleague" : "Another colleague");
}

/**
 * A note this person may not read here: whoever may approve it now is sent to the request, everyone else gets the one "not found". It asks what
 * `/approvals/<id>` asks, for a steward of any place whatever the ID names, so neither the answer nor the work tells anyone else that a note exists. Nothing is
 * opened or recorded.
 */
async function notReadable(b: BrainPages, { ctx, session }: BrainRequest, id: string): Promise<{ goTo: string } | null> {
  if (ctx.stewardScopes.length === 0) return null;
  // This connection hides the waiting notes of others by design, so the question takes one of its own; this one goes back to the pool first.
  await ctx.abort();
  const asSteward = await establishPageContext(b.deps.tools.context, session.handle, session.id);
  try {
    return (await requestFor(asSteward, id)) === null ? null : { goTo: versionPath(id) };
  } finally {
    await asSteward.abort();
  }
}

/**
 * The version that replaced this one, the one it replaced, and the shared one that it corrects while it waits or after it came back (REQ-BRAIN-030 item 8), each
 * only when the person may read it now (REQ-BRAIN-011, REQ-ITEM-021). None is opened: the page links to them without a title, and nothing is recorded. A
 * correction that only waits, came back or came too late replaced nothing, and only its own page, which its writer alone opens, says what it corrects.
 */
async function otherVersions(b: BrainPages, r: BrainRequest, meta: VersionMeta): Promise<{ newer: string | undefined; older: string | undefined; corrects: VersionMeta | undefined }> {
  const { client } = r.ctx;
  const newer = (await loadVersionLinks(client, [meta.id])).get(meta.id)?.successors.find((s) => replacedBy(meta, s))?.id;
  const before = meta.supersedes === null ? undefined : (await loadVersionMeta(client, [meta.supersedes]))[0];
  const older = before && replacedBy(before, meta) ? before.id : undefined;
  const corrects = before && before.scopeKind !== "private" && (meta.status === "pending" || meta.status === "private") ? before : undefined;
  const readable = await readableUnopened(b, r, await r.ctx.versionRefs([newer, older, corrects?.id].filter((x) => x !== undefined)));
  const shown = (id: string | undefined): string | undefined => (id !== undefined && readable.has(id) ? id : undefined);
  return { newer: shown(newer), older: shown(older), corrects: shown(corrects?.id) !== undefined ? corrects : undefined };
}

/** The way from a note to its place. It names the place and does not say "back": the person may have come from a search or a further page. */
const toPlace = (href: string, name: Html | string): Html => html`<p class="back"><a href="${href}"><span>${name}</span></a></p>`;

export function registerNote(app: FastifyInstance, b: BrainPages): void {
  b.route(app, "GET", "/brain/notes/:id", "note", async (r, req) => {
    const { ctx } = r;
    const id = (req.params as { id: string }).id;
    const ref = isVersionId(id) ? (await ctx.versionRefs([id]))[0] : undefined;
    if (!ref || (await checkVersionsForBrain(ctx, [ref])).length === 0) return notReadable(b, r, id);
    const body = (await openTitles(b, r, [ref])).get(id);
    const meta = (await loadVersionMeta(ctx.client, [id]))[0];
    if (!body || !meta) return null;

    const own = meta.scopeKind === "private";
    // The places the person is in now, and no other: a waiting note does not name a place its writer has left (REQ-BRAIN-011).
    const places = await placesOf(b, ctx);
    const events = (await ctx.client.query<{ event: string; at: Date }>("select event, at from version_events where version_id = $1 order by id", [id])).rows;
    const back = own ? (await ctx.client.query<{ decided_at: Date | null }>("select decided_at from proposals where version_id = $1 and state = 'rejected'", [id])).rows[0]?.decided_at : null;
    const entry =
      meta.agentClientId === null ? undefined : (await ctx.client.query<AppEntry>("select status, registration, level, redirect_hosts from agents where client_id = $1", [meta.agentClientId])).rows[0];
    const sides = [await loadLinks(b, r, ref, "based", body, null), await loadLinks(b, r, ref, "used", null, null)];
    const versions = await otherVersions(b, r, meta);
    await commitBrainReads(ctx, { content: [ref], titles: titlesOf(sides) });
    const names = await displayNames(b, [meta.writerHandle, ...(meta.approverHandle !== null ? [meta.approverHandle] : [])]);

    let markers = 0;
    const show = (s: string): Html => {
      const shown = showText(s);
      markers += shown.markers;
      return shown.html;
    };
    const day = (d: Date): string => dateText(d, b.deps.clock.now());
    const mine = meta.writerHandle === ctx.person;
    const title = titleHtml(show, body.title);
    const content = written(show(body.content), "pre");
    const label = body.label !== null ? written(show(body.label)) : null;
    const appRows = appFact(meta, entry, mine, show);
    const links = linksHtml(b, r, id, sides, show);
    const nameIn = (scopeId: string | null): Html | null => {
      const p = places.find((x) => x.id === scopeId);
      return p ? nameOf(p.name) : null;
    };
    const place = nameIn(meta.scopeId) ?? html`a place`;
    const target = nameIn(meta.targetScopeId);
    const everyone = (scopeId: string | null, name: Html): Html => html`veryone ${places.find((x) => x.id === scopeId)?.isOrg ? "at" : "in"} ${name} can read it.`;
    // What this correction corrects: its words follow the place and the status of that note and whether this one waits, and nothing else (REQ-BRAIN-030 item 8).
    const { corrects } = versions;
    const correctsIn = nameIn(corrects?.scopeId ?? null);
    const waits = meta.status === "pending";
    const late = correctsIn !== null && corrects?.status === "superseded";
    const correction =
      !corrects || correctsIn === null
        ? ""
        : html`\n<p><strong>This is a correction${waits && !late ? "." : ""}</strong>${
            late
              ? html` of a note in ${correctsIn} that has been replaced since. It can no longer ${waits ? "be published" : "replace that note"}. To change the note, ask your AI app to correct the newest version.`
              : waits
                ? html` If it is approved, it replaces a note in ${correctsIn}.`
                : html` of a note in ${correctsIn}.`
          } <a href="${notePath(corrects.id)}">Open the note it corrects</a></p>`;
    const where = !own
      ? html`<p class="spot">In ${place}</p>
<p class="muted">E${everyone(meta.scopeId, place)}</p>`
      : waits
        ? html`<p class="spot">Waiting for approval</p>
<p>You asked to share it with ${target ?? "a place you are no longer in"}. For now, only you and the people who are asked to approve it can read it.${target ? html`${late ? "" : html` If it is approved, e${everyone(meta.targetScopeId, target)}`} You see the answer here.` : ""}</p>
<p class="muted">${MAY_WAIT_LONGER}</p>`
        : html`<p class="spot">Only you can see this</p>${back ? html`
<p>Returned to you on ${day(back)}. Not shared.</p>` : ""}`;
    const replaced =
      meta.status !== "superseded"
        ? ""
        : html`\n<p><strong>This is an older version.</strong> It was replaced${meta.supersededAt ? html` on ${day(meta.supersededAt)}` : ""}.${versions.newer ? html` <a href="${notePath(versions.newer)}">Open the version that replaced it</a>` : ""}</p>`;
    const replaces = versions.older ? html`\n<p class="muted">This version replaced an older one. <a href="${notePath(versions.older)}">Open the older version</a></p>` : "";
    const words = mine ? WRITER_EVENTS : EVENTS;
    const history = events.flatMap((e) => (words[e.event] === undefined ? [] : [html`<li>${words[e.event]} <time datetime="${e.at.toISOString()}">${day(e.at)}</time></li>`]));
    const approval = html`${approver(meta, ctx.person, names)}${meta.approverHandle !== null && meta.approvedAt ? `, ${day(meta.approvedAt)}` : ""}${meta.approverHandle === meta.writerHandle ? ". No second person reviewed it." : ""}`;
    // Of a private note that waits for nobody, nobody was asked, or it came back: the page says nothing about an approval.
    const asked = !own || waits;
    return {
      title: "Note",
      body: () => html`${own ? toPlace("/brain/mine", "Mine") : toPlace(placePath(meta.scopeId), place)}
${markerNote(markers)}<h1 class="title">${title}</h1>
<div class="where">
${where}${replaced}${replaces}${correction}
</div>
<div class="version">
<section class="body" aria-label="The note">
${content}
</section>
<section class="about-version" aria-label="About this note">
<dl class="facts">
<dt>Written by</dt><dd>${personName(meta.writerHandle, ctx.person, names)}</dd>
${asked ? html`<dt>Approved by</dt><dd>${approval}</dd>\n` : ""}<dt>Review</dt><dd>${meta.trustLevel === "reviewed" ? "A person approved it for sharing" : "No one has approved it for sharing"}</dd>
${label ? html`<dt>Label</dt><dd>${label}</dd>\n` : ""}${history.length === 0 ? "" : html`<dt>History</dt><dd><ul class="history" role="list">${history}</ul></dd>\n`}<dt class="wide">Written with</dt>
${appRows}
</dl>
${DATES_LINE}
</section>
</div>
${links}`,
    };
  });
}
