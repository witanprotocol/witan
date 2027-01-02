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
import type { AccountRecordStore, OpenOutcome } from "../accounts/store.js";
import { SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import { checkPredecessorForPage, checkVersionForPage, commitPageReads, establishPageContext, type PageCtx } from "../authz/page.js";
import { ContextRejected, ContextUnavailable } from "../authz/context.js";
import type { PagePermit, VersionRef } from "../authz/permit.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import type { PersonHandle } from "../directory/types.js";
import { approveVersion, writerMayPublish } from "../items/approve.js";
import { rejectVersion } from "../items/reject.js";
import { offeredTo } from "../items/declass.js";
import { offeredRestores } from "../items/restore.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { openScopeNames, type ItemBody } from "../items/sealing.js";
import { loadVersionMeta, type VersionMeta } from "../items/store.js";
import { overtaken, type ToolDeps } from "../tools/shared.js";
import { externalLink, html, markerNote, nameBlock, showText, titleHtml, written, type Html } from "./html.js";
import { restoreRow } from "./hidden-page.js";
import { DATES_LINE, doneLine, forbiddenPage, notFoundPage, notOpenedPage, page, queueNotOpenedPage, sendHtml, steppedLine } from "./layout.js";
import { pageOpener } from "./page-open.js";
import { shellFor } from "./shell.js";
import { FROM_QUEUE_LINK, HOME, isBackground, isOwnNavigation, isPreload, saysNoSite } from "./opened-by.js";
import { humanRoute } from "./pages.js";
import { declassPath, isProposalRef, isVersionId, notePath, oneValue, versionPath } from "./refs.js";
import { fillPage, InvalidCursor, openPageCursor, sealPageCursor, type PageCursor } from "./page-cursor.js";
import { csrfOk, issueCsrf } from "./signin.js";
import { dayText } from "./time.js";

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

/** One page of a queue (Uma F11). */
const QUEUE_PAGE = 25;

/** Plain words for the codes of the registry and the item (final review U11). A value not listed is shown as it is, as text. */
export const LEVELS: Record<string, string> = {
  A1: "A1: proved its identity with a key or secret",
  A2: "A2: its identity is tied to its own website",
  A3: "A3: runs on a computer you may share with other programs, so another program could claim to be it",
  A4: "A4: the lowest level. Witan cannot confirm which application this is",
};
/**
 * The server's warning for an agent at A3 or A4 (REQ-PRIN-013), as a sentence without its capital or full stop. It comes before any name the agent chose. A
 * level that is neither A1 nor A2 gets the A4 words. The A4 words give no cause. A4 has several routes (dynamic registration, another origin or port, mixed
 * return addresses, a pre-registered public client), so they state only the outcome, which is true for all of them (#94).
 */
export const WARNINGS: Record<string, string> = {
  A3: "another program on the computer it runs on could claim to be it",
  A4: "Witan cannot confirm which application this is",
};
/** The queue entry's warning opens the entry, above a title and a name the agent supplied, so it names its subject and says what to do (#94). */
export const QUEUE_WARNINGS: Record<string, string> = {
  A3: "The application that wrote this runs on a computer where another program could claim to be it. Check it with care before you confirm it.",
  A4: "Witan cannot confirm which application wrote this. Check it with care before you confirm it.",
};
const warningStem = (level: string | null): string | null => (level === "A1" || level === "A2" ? null : (WARNINGS[level ?? ""] ?? WARNINGS.A4 ?? null));
/** The warning in running text. With the level written, a level that is now worse says so, so the level row and the warning do not seem to disagree (#94). */
export const warningFor = (level: string | null, written: string | null = level): string | null => {
  const stem = warningStem(level);
  return stem === null ? null : `warning${level === written || written === null ? "" : ` (level now ${level})`}: ${stem}`;
};
/** The warning at the level that is the worse of two (A4, a level that is neither A1 nor A2, then A3, A2, A1); the other when one is unknown. */
export const worseLevel = (written: string | null, now: string | null | undefined): string | null => {
  const rank = (l: string | null | undefined): number => (l === null || l === undefined ? 0 : l === "A1" ? 1 : l === "A2" ? 2 : l === "A3" ? 3 : 4);
  return rank(now) > rank(written) ? (now ?? null) : written;
};
/** The level a block warning is for: A3, or A4 for A4 and for a level that is neither A1 nor A2; null for A1 and A2. */
const warnKey = (level: string | null): "A3" | "A4" | null => (warningStem(level) === null ? null : level === "A3" ? "A3" : "A4");
/** The warning as a block, marked up as the consent page marks its own (#94). Null for A1 and A2. */
function warningBlock(level: string | null): Html | null {
  const key = warnKey(level);
  return key === null ? null : html`<p class="warning" role="note" data-warning="${key.toLowerCase()}"><strong>Warning:</strong> ${QUEUE_WARNINGS[key]}</p>`;
}
export const TRUST: Record<string, string> = { unreviewed: "Not yet reviewed by a steward", reviewed: "Reviewed by a steward" };
/** The status words of the version page. No one contains another or the words of a level or warning (the declared texts of conformance section 1). */
export const AGENT_STATUS: Record<string, string> = { approved: "approved", new: "new, awaiting approval", blocked: "blocked" };
/** REQ-WRT-014 item 1: server text, in the queue entry and on the version page before the confirm control, when the signed-in steward wrote the version. */
export const SELF_TEXT = "You wrote this. No one else will review it.";
const SOURCE_KINDS: Record<string, string> = { observed: "Read by the agent before writing", cited: "Cited by the writer" };

/**
 * An agent as a person sees it on the queue line, the agent filter and the version page (REQ-PRIN-013, REQ-WRT-021). The registry's `registration` decides
 * whose name it is, never the shape of the client ID: only a pre-registered client's name was given by an administrator; any other value, or none (a client
 * the registry does not hold), makes it the agent's own choice (#128). For a metadata document client, what
 * the server knows comes first: the host of its client ID (taken from the version, so not self-asserted) and the return hosts its registry entry holds. The
 * name it chose follows, quoted, so it cannot pass for the server's own notes (Kai R1); with no name, its client ID follows instead, never "unnamed" and
 * never its host alone as a name (Uma M1). Any other client whose name is its own choice is known by its client ID in place of the host. A pre-registered client's name was given by an administrator and stays first: "Name (registered with this server)".
 * At A3 and A4 the server's part also carries `warning` (REQ-PRIN-013), before the chosen name; the name is always last, with only the closing quote after it.
 * The queue passes none: it shows the warning as a block of its own. `known` is the server's part, `chosen` the name the agent chose or null.
 */
function agentParts(clientId: string, registration: string | null, name: string | null, redirectHosts: readonly string[], warning: string | null): { known: string; chosen: string | null } {
  const warned = (s: string): string => (warning === null ? s : `${s}, ${warning}`);
  // An https return host is shown without its scheme, with its port where not the default; another scheme stays visible (as on the admin page).
  const returns = redirectHosts.length > 0 ? `returns to ${redirectHosts.map((h) => h.replace(/^https:\/\//, "")).join(", ")}` : null;
  if (registration === "pre_registered") {
    const notes = [name === null ? "gave no name" : null, "registered with this server", returns].filter((n) => n !== null);
    return { known: warned(`${name ?? clientId} (${notes.join("; ")})`), chosen: null };
  }
  let host: string | null = null;
  try {
    if (clientId.startsWith("https://")) host = new URL(clientId).host;
  } catch {
    // shown as the whole client ID
  }
  const identity = host ?? `client ID ${clientId}`;
  const known = warned(returns === null ? identity : `${identity} (${returns})`);
  return name === null ? { known: `${known}, gave no name${host === null ? "" : `; client ID ${clientId}`}`, chosen: null } : { known, chosen: name };
}

/**
 * The agent in the version page's Agent field and in a queue entry: the server's part, then the name the agent chose in a block of its own, last (#93). The
 * server's label and the name are separate elements (a term and its description) and no quote characters wrap the name, so nothing it holds can close a
 * boundary, with or without the stylesheet. The field keeps the host (REQ-PRIN-013 item 1). The queue passes no warning: it shows the warning as a block of
 * its own, at the head of the entry.
 */
export function agentRowHtml(show: (s: string) => Html, clientId: string, registration: string | null, name: string | null, redirectHosts: readonly string[], warning: string | null): Html {
  const parts = agentParts(clientId, registration, name, redirectHosts, warning);
  return parts.chosen === null ? show(parts.known) : html`${show(parts.known)}${nameBlock(show(parts.chosen))}`;
}

/** The writer: by display name where the record holds one, always with the account name, labelled as the sign-in name (REQ-WRT-021, decision #386). No record: unknown. */
export function writerFacts(show: (s: string) => Html, writer: { name: string; displayName?: string | undefined } | undefined): Html {
  const signIn = writer ? html`<dd><bdi>${show(writer.name)}</bdi></dd>` : "";
  return !writer
    ? html`<dt>Written by</dt><dd>unknown</dd>`
    : writer.displayName === undefined
      ? html`<dt>Written by (sign-in name)</dt>${signIn}`
      : html`<dt>Written by</dt><dd><bdi>${show(writer.displayName)}</bdi></dd>\n<dt>Sign-in name</dt>${signIn}`;
}

/** A level as a chip (REQ-PRIN-013). A level that is not one of the four is shown as it is, with no colour of its own. */
const levelChip = (show: (s: string) => Html, level: string): Html => html`<strong class="level${/^A[1-4]$/.test(level) ? ` ${level.toLowerCase()}` : ""}">${show(level)}</strong>`;

/** The agent in a filter option, which holds text only: the chosen name quoted. */
function agentOption(clientId: string, registration: string, name: string | null, redirectHosts: readonly string[], level: string | null): string {
  const { known, chosen } = agentParts(clientId, registration, name, redirectHosts, warningFor(level));
  return chosen === null ? known : `${known}, calls itself "${chosen}"`;
}

/**
 * The request behind `/approvals/<id>`, when this person may open it now: the one check of that page, and of the note page that sends an approver there. It
 * opens nothing of the version.
 */
export async function requestFor(ctx: PageCtx, id: string): Promise<{ ref: VersionRef; permit: PagePermit; proposalRef: string } | null> {
  const ref = isVersionId(id) ? (await ctx.versionRefs([id]))[0] : undefined;
  const permit = ref ? await checkVersionForPage(ctx, ref, "approve") : null;
  if (!ref || !permit) return null;
  const proposal = (await ctx.client.query<{ ref: string }>("select ref from proposals where version_id = $1 and state = 'open'", [id])).rows[0];
  return proposal ? { ref, permit, proposalRef: proposal.ref } : null;
}

const unavailablePage = (reply: FastifyReply): FastifyReply => sendHtml(reply, 503, page("Unavailable", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`));
const noLongerPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 409, page("No longer available", html`<h1>No longer available</h1><p>This version can no longer be confirmed from this page. Nothing was changed.</p><p><a href="/approvals">Back to the queue</a></p>`));

/** The answer to a confirm of a correction whose note was replaced since. The version page says the same (`late`), so it tells this steward nothing new. */
const replacedFirstPage = (reply: FastifyReply, id: string): FastifyReply =>
  sendHtml(
    reply,
    409,
    page(
      "Another correction was published first",
      html`<h1>Another correction was published first</h1><p>Nothing was changed. This correction can no longer be published. You can reject it, which returns it to its writer.</p><p><a href="${versionPath(id)}">Open this request again</a></p>`,
    ),
  );

export function registerApprovals(app: FastifyInstance, deps: ApprovalDeps): void {
  const { sessions, tools, clock } = deps;
  const sessionOf = (req: FastifyRequest): Promise<PageSession | null> => sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
  const toSignin = (req: FastifyRequest, reply: FastifyReply): FastifyReply => reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
  const reportIntegrity = makeIntegrityReporter({ pool: tools.context.pool, ring: tools.ring, clock });

  /** One page request's context, or the response to send instead (a rejected person gets what a person with nothing to see gets). */
  async function contextFor(reply: FastifyReply, session: PageSession): Promise<PageCtx | null> {
    try {
      return await establishPageContext(tools.context, session.handle, session.id);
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
  // REQ-WRT-029: the permit first (stewarded target, every declassification complete), then the fill loop that opens only what a page shows, 25 a page;
  // a total from the permitted set without opening anything; filters by scope, agent and order drawn only from the permitted set; a sealed cursor bound to
  // the page session and the filters.

  type QueueRow = { id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string; agent_client_id: string | null; agent_name: string | null; agent_level: string | null; current_level: string | null; registration: string | null; redirect_hosts: string[] | null; corrects: string | null; t: string; created_at: Date };
  type Filters = { scope: string | null; agent: string | null; order: "oldest" | "newest" };

  /** The permitted set as SQL, with its parameters from $1: proposals ready for review in a scope the person stewards effectively, then the filters. */
  function permitted(ctx: PageCtx, f: Filters, withFilters = true): { where: string; params: unknown[] } {
    const params: unknown[] = [ctx.stewardScopes];
    let where = "v.status = 'pending' and v.target_scope_id = any ($1::text[]) and witan_proposal_ready(v.id, v.target_scope_id)";
    if (withFilters && f.scope !== null) {
      params.push(f.scope);
      where += ` and v.target_scope_id = $${params.length}`;
    }
    if (withFilters && f.agent !== null) {
      params.push(f.agent);
      where += ` and exists (select 1 from agents a where a.client_id = v.agent_client_id and a.ref = $${params.length})`;
    }
    return { where, params };
  }

  /** One value of the query string, or `bad` for a repeated field. */
  const queryValue = (q: unknown, name: string): string | null | "bad" => {
    const v = (q as Record<string, unknown> | undefined)?.[name];
    if (v === undefined || v === "") return null;
    return typeof v === "string" ? v : "bad";
  };
  const queueHref = (f: Filters, cursor?: string): string => {
    const p = new URLSearchParams();
    if (f.scope !== null) p.set("scope", f.scope);
    if (f.agent !== null) p.set("agent", f.agent);
    if (f.order !== "oldest") p.set("order", f.order);
    if (cursor) p.set("cursor", cursor);
    const s = p.toString();
    return s ? `/approvals?${s}` : "/approvals";
  };

  const queuePage = async (req: FastifyRequest, reply: FastifyReply, again = false): Promise<FastifyReply> => {
    // The titles of the queue are recorded, so only the person may open it (REQ-WRT-029 item 7).
    if (isPreload(req)) return notOpenedPage(reply);
    if (saysNoSite(req)) return queueNotOpenedPage(reply, req.query);
    if (!isOwnNavigation(req)) return reply.code(303).header("location", `${HOME}?from=${FROM_QUEUE_LINK}`).send();
    if (isBackground(req)) return notOpenedPage(reply);
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    const scope = queryValue(req.query, "scope");
    const agent = queryValue(req.query, "agent");
    const order = queryValue(req.query, "order");
    const cursorText = queryValue(req.query, "cursor");
    if (scope === "bad" || agent === "bad" || cursorText === "bad" || (order !== null && order !== "oldest" && order !== "newest")) return notFoundPage(reply);
    const f: Filters = { scope, agent, order: order ?? "oldest" };
    const ctx = await contextFor(reply, session);
    if (!ctx) return reply;
    const laters: Array<() => Promise<void>> = [];
    try {
      // A filter naming a scope the person does not steward effectively, or an agent with no version in the permitted set, gets a random reference's answer.
      const all = permitted(ctx, f, false);
      if (f.scope !== null && !ctx.stewardScopes.includes(f.scope)) return notFoundPage(reply);
      const agents = (
        await ctx.client.query<{ ref: string; client_id: string; redirect_hosts: string[]; name: string | null; level: string; registration: string }>(
          `select a.ref, a.client_id, a.redirect_hosts, min(v.agent_name) as name, a.level, a.registration from item_versions v join agents a on a.client_id = v.agent_client_id
            where ${all.where} group by a.ref, a.client_id, a.redirect_hosts, a.level, a.registration order by 4, 1`,
          all.params,
        )
      ).rows;
      if (f.agent !== null && !agents.some((x) => x.ref === f.agent)) return notFoundPage(reply);
      const binding = { kind: "page:approval" as const, viewer: session.handle, sessionId: session.id, filters: { scope: f.scope, agent: f.agent, order: f.order } };
      let from: PageCursor | null = null;
      if (cursorText !== null) {
        try {
          from = openPageCursor(tools.keys, clock, binding, cursorText);
        } catch (e) {
          if (!(e instanceof InvalidCursor)) throw e;
          // The band takes connections of its own: the page's connection goes back to the pool first.
          await ctx.abort().catch(() => undefined);
          return sendHtml(reply, 200, page("Approvals", html`<h1>Waiting for you</h1>
<p role="status">This page of the list is out of date. Start again from the first page.</p>
<p><a href="${queueHref(f)}">First page</a></p>`, { shell: await shellFor(reply, session.handle, "approvals", issueCsrf(reply)) }));
        }
      }
      const set = permitted(ctx, f);
      const total = Number((await ctx.client.query<{ n: string }>(`select count(*) as n from item_versions v where ${set.where}`, set.params)).rows[0]?.n ?? 0);
      // Every version waiting for this person, whatever filter the list wears. Counted here, while the page's transaction still holds its settings.
      const waiting = f.scope === null && f.agent === null ? total : Number((await ctx.client.query<{ n: string }>(`select count(*) as n from item_versions v where ${all.where}`, all.params)).rows[0]?.n ?? 0);
      const toRef = (r: QueueRow): VersionRef => ({ id: r.id, scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id });
      const bodies = new Map<string, ItemBody>();
      const filled = await fillPage<QueueRow>({
        size: QUEUE_PAGE,
        from,
        posOf: (r) => [r.t, r.id],
        next: async (dir, pos, n) => {
          const up = (f.order === "oldest") === (dir === "after");
          const params = [...set.params];
          let where = set.where;
          if (pos) {
            params.push(pos[0], pos[1]);
            where += ` and (v.created_at, v.id) ${up ? ">" : "<"} ($${params.length - 1}::timestamp at time zone 'UTC', $${params.length}::text)`;
          }
          params.push(n);
          const dirSql = up ? "asc" : "desc";
          return (
            await ctx.client.query<QueueRow>(
              `select v.id, v.scope_id, v.status, v.writer_handle, v.target_scope_id, v.agent_client_id, v.agent_name, v.agent_level, v.created_at,
                      (select a.redirect_hosts from agents a where a.client_id = v.agent_client_id) as redirect_hosts,
                      (select a.level from agents a where a.client_id = v.agent_client_id) as current_level,
                      (select a.registration from agents a where a.client_id = v.agent_client_id) as registration,
                      -- The state of the version a correction replaces, under the conditions of its own page (replacedBy). Row-level security hides one this person may not see.
                      (select p.status from item_versions p where p.id = v.supersedes and p.scope_id = v.target_scope_id and p.status in ('published', 'superseded')) as corrects,
                      to_char(v.created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') as t
                 from item_versions v where ${where} order by v.created_at ${dirSql}, v.id ${dirSql} limit $${params.length}`,
              params,
            )
          ).rows;
        },
        open: async (rows) => {
          const permits = (await Promise.all(rows.map((r) => checkVersionForPage(ctx, toRef(r), "approve")))).filter((p): p is PagePermit => p !== null);
          const opened = await open(ctx, permits);
          laters.push(opened.later);
          for (const [id, b] of opened.bodies) bodies.set(id, b);
          return new Set(opened.bodies.keys());
        },
      });
      const shown = filled.shown;
      // The declassification requests offered to this person (Task 11), as links only: a list names no title and no source, and a person to whom nothing is
      // offered sees no mention of them. The first page is here; the rest is on the declassification page.
      const offered = await offeredTo(ctx.client, session.handle);
      const requests = offered.slice(0, QUEUE_PAGE);
      // The same for the requests to bring back a hidden note (REQ-SEC-082).
      const hidden = await offeredRestores(ctx);
      const restores = hidden.slice(0, QUEUE_PAGE);
      const names = await openScopeNames(tools.keys, ctx.client, [...new Set([...ctx.stewardScopes, ...shown.map((r) => r.target_scope_id), ...requests.flatMap((r) => [r.recordedScopeId, r.targetScopeId]), ...restores.flatMap((r) => [r.place, r.sourcePlace])])]);
      // Recorded and committed before the first byte; a failure here is thrown and the page is the unavailable page, with no title (REQ-WRT-029 item 3).
      await commitPageReads(ctx, shown.map(toRef), "title");
      const writers = await deps.accounts.openRecords(shown.map((r) => r.writer_handle as PersonHandle));
      let markers = 0;
      const show = (s: string): Html => {
        const r = showText(s);
        markers += r.markers;
        return r.html;
      };
      // A display name is not unique, so the sign-in name always stands beside it, labelled (REQ-WRT-021, decision #386).
      const writtenBy = (o: OpenOutcome | undefined): Html => {
        if (o?.kind !== "ok") return html`unknown`;
        const signIn = html`<bdi>${show(o.record.name)}</bdi>`;
        return o.record.displayName === undefined ? html`${signIn} (sign-in name)` : html`<bdi>${show(o.record.displayName)}</bdi> (sign-in name: ${signIn})`;
      };
      const items = shown.map((r) => {
        const body = bodies.get(r.id) as ItemBody;
        // The warning is for the worse of the level written and the level now, and opens the entry, before the title and before any name (#94).
        // An agent whose level is unknown gets the A4 words, as on the version page (`warningBlock(null)`).
        const level = r.agent_client_id !== null ? worseLevel(r.agent_level, r.current_level) : null;
        const warning = r.agent_client_id !== null ? warningBlock(level) : null;
        // Heading navigation skips the block above the heading, so the heading carries the signal too: a hidden prefix, outside the link, so the link name stays the title.
        const key = r.agent_client_id !== null ? warnKey(level) : null;
        // The server's part (a level chip, "through", the host and where it returns to), then the name the agent chose in a block of its own, last.
        const parts = r.agent_client_id !== null ? agentParts(r.agent_client_id, r.registration, r.agent_name, r.redirect_hosts ?? [], null) : null;
        const agent =
          parts === null
            ? ""
            : html`<div class="item-agent"><p class="agent-line">${level !== null ? html`${levelChip(show, level)} ` : ""}through ${show(parts.known)}</p>${parts.chosen === null ? "" : nameBlock(show(parts.chosen))}</div>`;
        return html`<li class="item${warning === null ? "" : " warn"}">${warning ?? ""}<div class="item-main"><h3>${key === null ? "" : html`<span class="visually-hidden">Warning, ${key}: </span>`}<a href="${versionPath(r.id)}">${titleHtml(show, body.title)}</a></h3><p class="item-meta">${r.corrects === null ? "" : html`<span class="status${r.corrects === "superseded" ? " attn" : ""}">Correction</span> ${r.corrects === "superseded" ? "Cannot be published now. " : ""}`}For <strong><bdi>${show(names.get(r.target_scope_id) ?? "a scope")}</bdi></strong>. Proposed ${dayText(r.created_at)} by ${writtenBy(writers.get(r.writer_handle as PersonHandle))}.</p>${r.writer_handle === session.handle ? html`<p class="self"><strong>${SELF_TEXT}</strong></p>` : ""}</div>${agent}</li>`;
      });
      const option = (value: string, label: Html | string, current: string | null) => html`<option value="${value}"${value === (current ?? "") ? html` selected` : ""}>${label}</option>`;
      const filterForm = html`<form method="get" action="/approvals" class="filters">
<div class="field"><label for="f-scope">Scope</label> <select id="f-scope" name="scope">${option("", "All my scopes", f.scope)}${ctx.stewardScopes.map((s) => option(s, show(names.get(s) ?? "a scope"), f.scope))}</select></div>
<div class="field"><label for="f-agent">Agent</label> <select id="f-agent" name="agent">${option("", "All agents", f.agent)}${agents.map((x) => option(x.ref, show(agentOption(x.client_id, x.registration, x.name, x.redirect_hosts, x.level)), f.agent))}</select></div>
<div class="field"><label for="f-order">Order</label> <select id="f-order" name="order">${option("oldest", "Oldest first", f.order)}${option("newest", "Newest first", f.order)}</select></div>
<button type="submit" class="secondary">Show</button>
</form>`;
      const restoreRows = restores.map((r) => restoreRow(r, clock.now(), (id) => html`<bdi>${show(names.get(id) ?? "a scope")}</bdi>`));
      const everything = waiting + offered.length + hidden.length;
      const kinds = offered.length + hidden.length === 0
          ? ""
          : html`<p>${waiting} to approve${offered.length === 0 ? "" : html`, <a href="#declassify">${offered.length} to declassify</a>`}${hidden.length === 0 ? "" : html`, <a href="#restore">${hidden.length} ${hidden.length === 1 ? "request" : "requests"} to bring back a note</a>`}.</p>\n`;
      const filtered = items.length > 0 && (f.scope !== null || f.agent !== null) ? html`<p>${total} to approve with this filter.</p>\n` : "";
      const first = shown[0];
      const last = shown[shown.length - 1];
      const prev = filled.earlier && first ? html`<a href="${queueHref(f, sealPageCursor(tools.keys, clock, binding, { dir: "before", pos: [first.t, first.id] }))}">Previous page</a> ` : "";
      const next =
        filled.later && last ? html`<a href="${queueHref(f, sealPageCursor(tools.keys, clock, binding, { dir: "after", pos: [last.t, last.id] }))}">Next page</a>` : html`<span>This is the last page.</span>`;
      const empty =
        f.scope !== null || f.agent !== null
          ? html`<p>Nothing to approve with this filter. <a href="/approvals">Show all my scopes.</a></p>`
          : html`<p>${offered.length + hidden.length > 0 ? "Nothing to approve." : "Nothing is waiting for you."}</p>`;
      // The band takes connections of its own: the page's connection goes back to the pool first. Its number, the one of the heading and the one
      // of Home are the same: every version to approve and every request to declassify or to bring back a note, whatever filter the list wears.
      await ctx.abort().catch(() => undefined);
      const shell = await shellFor(reply, session.handle, "approvals", issueCsrf(reply), { approvals: everything });
      sendHtml(reply, 200, page("Approvals", html`<h1>Waiting for you: ${everything}</h1>
${kinds}${filtered}${doneLine(req.query)}${markerNote(markers)}${filterForm}
${items.length === 0 ? empty : html`<h2 class="visually-hidden">Proposals</h2>
<ul class="queue">
${items}
</ul>
<p class="pager">${prev}${next}</p>`}${
        requests.length === 0
          ? ""
          : html`<h2 class="section" id="declassify">Requests to declassify</h2>
<ul class="links">
${requests.map((r) => html`<li><a href="${declassPath(r.id)}">Content of <bdi>${show(names.get(r.recordedScopeId) ?? "a scope")}</bdi>, proposed for <bdi>${show(names.get(r.targetScopeId) ?? "another scope")}</bdi></a></li>`)}
</ul>${offered.length > requests.length ? html`\n<p><a href="/declassifications">All requests to declassify</a></p>` : ""}`
      }${
        restores.length === 0
          ? ""
          : html`<h2 class="section" id="restore">Requests to bring back a note</h2>
<ul class="links">
${restoreRows}
</ul>${hidden.length > restores.length ? html`\n<p><a href="/restore-requests">All requests to bring back a note</a></p>` : ""}`
      }${ctx.stewardScopes.length === 0 ? "" : html`\n<p><a href="/hidden">Hidden notes</a></p>`}${items.length + restores.length === 0 ? "" : DATES_LINE}`, { shell }));
    } catch (e) {
      if (overtaken(e) && !again) {
        await ctx.abort().catch(() => undefined);
        return await queuePage(req, reply, true);
      }
      deps.log?.(`approval queue unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
      for (const later of laters) await later();
    }
    return reply;
  };
  humanRoute(app, { method: "GET", path: "/approvals", session: "page" }, (req, reply) => queuePage(req, reply));

  // ---- One version -----------------------------------------------------------------------------------------------------------------------------

  const versionPage = async (req: FastifyRequest, reply: FastifyReply, again = false): Promise<FastifyReply> => {
    if (isPreload(req) || isBackground(req)) return notOpenedPage(reply);
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    const id = (req.params as { id: string }).id;
    if (!isVersionId(id)) return notFoundPage(reply);
    const ctx = await contextFor(reply, session);
    if (!ctx) return reply;
    const laters: Array<() => Promise<void>> = [];
    try {
      const request = await requestFor(ctx, id);
      if (!request) return notFoundPage(reply);
      const opened = await open(ctx, [request.permit]);
      laters.push(opened.later);
      const body = opened.bodies.get(id);
      const meta = (await loadVersionMeta(ctx.client, [id]))[0];
      if (!body || !meta) return notFoundPage(reply);
      const replaced = await replacedBy(ctx, meta);
      laters.push(replaced.later);
      const facts = await versionFacts(ctx, meta);
      // The text of the proposal, and the title alone of the version it corrects, each recorded as what it is.
      await commitPageReads(ctx, [request.ref, ...(replaced.note?.body ? [replaced.note.ref] : [])], (v) => (v.id === id ? "content" : "title"));
      // The writer's name is read from the writer's own sealed record, never from a column (REQ-PRIN-026, TC-POIS-051). A record that does not open shows the
      // writer as unknown, and the open raises the alert once; an outage shows unknown and raises none. It takes a connection of its own, so it waits until the
      // commit has given the page's connection back: ten pages that each held one while waiting for a second would starve the pool.
      const writer = await deps.accounts.openRecord(meta.writerHandle as PersonHandle);
      const { view, confirm } = versionView(session.handle, meta, body, replaced.note, facts, writer);
      const csrf = issueCsrf(reply);
      await ctx.abort().catch(() => undefined);
      return sendHtml(reply, 200, page("Approval", html`${steppedLine(req.query, confirm !== null ? `Now choose ${confirm}, or Reject.` : "Now choose Reject.")}${view(csrf, request.proposalRef)}`, { shell: await shellFor(reply, session.handle, "approvals", csrf) }));
    } catch (e) {
      if (overtaken(e) && !again) {
        await ctx.abort().catch(() => undefined);
        return await versionPage(req, reply, true);
      }
      deps.log?.(`approval page unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      return unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
      for (const later of laters) await later();
    }
  };
  humanRoute(app, { method: "GET", path: "/approvals/:id", session: "page" }, (req, reply) => versionPage(req, reply));

  /** The version that a correction replaces. `body` is null when it cannot be shown: the page then says that a note is replaced, and nothing else of it. */
  interface ReplacedNote {
    ref: VersionRef;
    body: ItemBody | null;
  }

  /**
   * The predecessor of a proposal, when it is `published` or `superseded` in the scope the proposal is for and this person sees its row (REQ-WRT-021). Any other
   * gives nothing: no line and no sign (REQ-AUTHZ-033). One whose content does not open, or whose check for this person fails, is there without its body, so
   * the steward is told that a note is replaced; content that does not open is reported like any version. The queue asks for the same row (`corrects`).
   */
  async function replacedBy(ctx: PageCtx, meta: VersionMeta): Promise<{ note: ReplacedNote | null; later: () => Promise<void> }> {
    const nothing = async (): Promise<void> => undefined;
    const ref = meta.supersedes !== null ? (await ctx.versionRefs([meta.supersedes]))[0] : undefined;
    if (!ref || ref.scopeId !== meta.targetScopeId || (ref.status !== "published" && ref.status !== "superseded")) return { note: null, later: nothing };
    const permit = await checkPredecessorForPage(ctx, ref);
    if (!permit) return { note: { ref, body: null }, later: nothing };
    const opened = await open(ctx, [permit]);
    return { note: { ref, body: opened.bodies.get(ref.id) ?? null }, later: opened.later };
  }

  /** What a version page shows besides the body and the columns of the version, read on the page's own connection. */
  async function versionFacts(ctx: PageCtx, meta: VersionMeta) {
    const q = ctx.client.query.bind(ctx.client) as PageCtx["client"]["query"];
    const entry = meta.agentClientId
      ? (await q<{ status: string; registration: string; redirect_hosts: string[]; level: string }>("select status, registration, redirect_hosts, level from agents where client_id = $1", [meta.agentClientId])).rows[0]
      : undefined;
    const names = await openScopeNames(tools.keys, ctx.client, meta.targetScopeId ? [meta.targetScopeId] : []);
    const sources = (
      await q<{ id: string; kind: string }>(
        `select distinct s.source_version_id as id, s.kind from version_sources s
          where s.version_id = $1 and s.kind not in ('chain', 'request') and exists (select 1 from item_versions v where v.id = s.source_version_id)
            and (s.source_version_id is distinct from $2 or exists (select 1 from version_citations c where c.version_id = s.version_id and c.cited_version_id = $2))
          order by s.kind, s.source_version_id`,
        // The version this one corrects counts as a source (REQ-SEC-034) and is not one the writer cited, unless they listed it.
        [meta.id, meta.supersedes],
      )
    ).rows;
    // A confirm the writer check would refuse is not offered. The sentence names no cause: the spec does not say a steward may learn it (#168).
    const kind = (await q<{ kind: "group" | "org" | "private" }>("select kind from scopes where id = $1", [meta.targetScopeId])).rows[0]?.kind;
    const held = kind === undefined || !(await writerMayPublish(ctx.client, tools.context.directory, { id: meta.targetScopeId ?? "", kind }, meta.writerHandle));
    return { entry, names, sources, held };
  }

  /** What a version page shows, built from the opened body, the plaintext columns and the facts. Every value goes through `show`. `confirm`: the words of its confirm button, or null without one. */
  function versionView(
    person: PersonHandle,
    meta: VersionMeta,
    body: ItemBody,
    replaced: ReplacedNote | null,
    { entry, names, sources, held }: Awaited<ReturnType<typeof versionFacts>>,
    opened: OpenOutcome,
  ): { confirm: string | null; view: (csrf: string, proposalRef: string) => Html } {
    const writer = opened.kind === "ok" ? opened.record : undefined;
    const agent = entry?.status;
    let markers = 0;
    const show = (s: string): Html => {
      const r = showText(s);
      markers += r.markers;
      return r.html;
    };
    const title = titleHtml(show, body.title);
    const content = written(show(body.content), "pre");
    const label = body.label !== null ? written(show(body.label)) : null;
    const target = html`<bdi>${show(names.get(meta.targetScopeId ?? "") ?? "a scope")}</bdi>`;
    const writtenBy = writerFacts(show, writer);
    const agentLine =
      meta.agentClientId === null
        ? html`<dd>None: written by a person.</dd>`
        : html`<dd>${agentRowHtml(show, meta.agentClientId, entry?.registration ?? null, meta.agentName, entry?.redirect_hosts ?? [], warningFor(worseLevel(meta.agentLevel, entry?.level), meta.agentLevel))}</dd>`;
    // The level and the status are rows of their own and come before the Agent field, and the Agent field is the last fact, so no level or status in a name the agent chose sits above or beside the true ones (REQ-PRIN-013).
    // The level is a chip, then the server's words for it; at A3 and A4 the row wears the warning colour.
    const levelText = (l: string | null): Html => {
      const words = LEVELS[l ?? ""];
      if (words === undefined) return html`${show(l ?? "unknown level")}`;
      const rest = words.slice(l === null ? 0 : l.length + 1).trim();
      // The colon after the code stays for a listener, hidden from the eye: the chip already separates the code from the words.
      return html`${levelChip(show, l ?? "")}<span class="visually-hidden">:</span> <span>${show(rest)}</span>`;
    };
    const agentFacts =
      meta.agentClientId === null
        ? ""
        : html`<dt>Agent level when it wrote this</dt><dd class="level-row${meta.agentLevel === "A3" || meta.agentLevel === "A4" ? " warn" : ""}">${levelText(meta.agentLevel)}</dd>
<dt>Agent status now</dt><dd>${show(AGENT_STATUS[agent ?? ""] ?? agent ?? "unknown")}</dd>
`;
    const external = body.external.map((c) => html`<li>${written(externalLink(c.uri, deps.cfg.publicBaseUrl))}${c.title ? html` <span class="muted">${written(show(c.title))}</span>` : ""}</li>`);
    // What a correction replaces, in a box of the server's words directly under the title. The old title was written by a person or an agent: it wears the
    // voice of written text inside the box, as everywhere (`titleHtml`).
    const late = replaced?.ref.status === "superseded";
    const old = replaced?.body ? html`<a href="${notePath(replaced.ref.id)}">${titleHtml(show, replaced.body.title)}</a>` : null;
    const labelled = (l: string | null): Html => (l === null ? html`no label` : html`the label ${written(show(l))}`);
    const oldLabel = replaced?.body ? { shown: labelled(replaced.body.label), lost: replaced.body.label !== null && body.label === null, same: replaced.body.label === body.label } : null;
    const note = markerNote(markers);
    const blocked = agent === "blocked";
    // A correction of a version that is replaced already is never published: no confirm is offered, and the server refuses one that is sent (REQ-WRT-023).
    const confirm = held || blocked || late ? null : replaced ? "Confirm and replace the old note" : "Confirm and publish";
    const LATE = "This correction cannot be published now. You can reject it, which returns it to its writer.";
    const everyone = html`Confirming replaces that note for every member of ${target}.`;
    const correction = !replaced
      ? ""
      : html`<div class="${late ? "warning" : "notice"} correction" role="note"><p>${
          old !== null
            ? late
              ? html`<strong>This is a correction</strong> of an older version: <strong>${old}</strong>. That note has been replaced since.`
              : html`<strong>This is a correction.</strong> It replaces: <strong>${old}</strong>`
            : late
              ? html`<strong>This is a correction</strong> of a note in ${target} that has been replaced since and cannot be shown now.`
              : html`<strong>This is a correction.</strong> It replaces a note in ${target} that cannot be shown now.`
        }</p>${late ? html`<p>${LATE}</p>` : confirm === null ? "" : html`<p>${everyone}${old === null ? " Ask the writer what changes before you confirm." : ""}</p>`}</div>\n`;
    const labels =
      !oldLabel || oldLabel.same
        ? ""
        : oldLabel.lost && confirm !== null
          ? html`<p class="warning" role="note"><strong>Warning:</strong> the note it replaces has ${oldLabel.shown}. This correction has no label, so the label is gone once you confirm.</p>\n`
          : html`<p>The note it replaces has ${oldLabel.shown}. This correction has ${labelled(body.label)}.</p>\n`;
    const reset = agent === "new";
    const own = meta.writerHandle === person;
    // At A3 and A4 the queue's warning block opens the sheet, so it is met before the content and the buttons (the facts margin keeps its own rows).
    const warnTop = meta.agentClientId !== null ? warningBlock(worseLevel(meta.agentLevel, entry?.level)) : null;
    // In the source the facts come first and the written sheet second; from 60rem the sheet is on the left and the facts in a margin on the right.
    const view = (csrf: string, proposalRef: string): Html => html`<p class="back"><a href="/approvals">Back to the queue</a></p>
${note}<h1 class="title">${title}</h1>
${correction}<div class="version">
<section class="about-version" aria-label="About this version">
<dl class="facts">
<dt>Target scope</dt><dd>${target}</dd>
${writtenBy}
${agentFacts}<dt>Review status</dt><dd>${show(TRUST[meta.trustLevel] ?? meta.trustLevel)}</dd>
${label ? html`<dt>Label</dt><dd>${label}</dd>\n` : ""}<dt>Agent</dt>${agentLine}
</dl>
</section>
<section class="body">
${warnTop ? html`${warnTop}\n` : ""}${labels}<h2>Content</h2>
${content}
${external.length > 0 ? html`<h2>External citations</h2>\n<ul class="links">\n${external}\n</ul>\n` : ""}${sources.length > 0 ? html`<h2>Sources you can read</h2>\n<ul class="links">\n${sources.map((s) => html`<li>${show(SOURCE_KINDS[s.kind] ?? s.kind)}: <span class="muted ref">${s.id}</span></li>`)}\n</ul>\n` : ""}${own ? html`<p role="note" class="self"><strong>${SELF_TEXT}</strong></p>\n` : ""}${
      late
        ? html`<p role="note">${LATE}</p>\n`
        : held
        ? html`<p class="error" role="alert">This note cannot be confirmed as things stand. You can reject it, which returns it to its writer.</p>`
        : blocked
        ? html`<p class="error" role="alert">The agent that wrote this is blocked, so it cannot be confirmed now. It can be confirmed again once the agent is unblocked.</p>`
        : reset
          ? html`<p class="warning" role="note"><strong>Warning.</strong> The agent that wrote this has not been approved since it was reset.</p>\n`
          : ""
    }${replaced && confirm !== null ? html`<p role="note" class="replacing">${everyone}</p>\n` : ""}<div class="decision">
${
  confirm === null
    ? ""
    : html`<form method="post" action="${versionPath(meta.id)}/confirm">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="version" value="${meta.id}">
<input type="hidden" name="proposal" value="${proposalRef}">
<button type="submit">${confirm}</button>
</form>
`
}<form method="post" action="${versionPath(meta.id)}/reject">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="version" value="${meta.id}">
<input type="hidden" name="proposal" value="${proposalRef}">
<button type="submit" class="secondary">Reject and return to the writer</button>
</form>
</div>
</section>
</div>`;
    return { confirm, view };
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
    const ctx = await contextFor(reply, session);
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
    const ctx = await contextFor(reply, session);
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
      if (out.kind === "published") return reply.code(303).header("location", `/approvals?done=${out.replaced ? "replaced" : "published"}`).send();
      if (out.why === "not_fresh") return reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(versionPath(id))}`).send();
      if (out.why === "replaced_before") return replacedFirstPage(reply, id);
      return noLongerPage(reply);
    } catch (e) {
      deps.log?.(`approval confirm unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      return unavailablePage(reply);
    }
  });
}
