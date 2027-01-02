// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Helpers the 2b case files share: propose through the real tool, then act on the version on the approval page as a
// steward's browser would (the queue shows titles, Kai PI12, so a unique marker in the title finds the page without
// knowing its opaque reference), and read the state back through the inspection hook.
import { randomBytes } from "node:crypto";
import { expect } from "vitest";
import { nextPageHref } from "../admin-driver.js";
import type { Link } from "../forms.js";
import type { Browser, Pg } from "../pages.js";
import { itemIdOf } from "./leak.js";
import type { World } from "./world.js";

export const uniq = (prefix: string): string => `${prefix}${randomBytes(5).toString("hex")}`;

export interface Proposed {
  itemId: string;
  versionId: string;
  marker: string;
  title: string;
  /** The raw body of the `brain_remember` result, for scans. */
  text: string;
}

/** `brain_remember` with a target scope: a pending version written by `as` through `agent`. The title carries a unique marker. */
export async function propose(w: World, as: string, target: string, o: { agent?: "claude" | "chatgpt" | "newbie"; marker?: string; content?: string; title?: string; sources?: unknown[] } = {}): Promise<Proposed> {
  const marker = o.marker ?? uniq("pg");
  const title = o.title ?? `Proposal ${marker}`;
  const r = await w.call(as, o.agent ?? "claude", "brain_remember", { title, content: o.content ?? `Body ${marker}.`, target_scope_id: w.scope(target), ...(o.sources ? { sources: o.sources } : {}) });
  if (r.isError) throw new Error(`propose ${marker} as ${as}: ${r.text.slice(0, 300)}`);
  const itemId = itemIdOf(r);
  const versionId = String((await w.adapter.inspect(itemId)).fields["version_id"] ?? itemId);
  return { itemId, versionId, marker, title, text: r.text };
}

/** `brain_withdraw`: the writer takes the proposal back; the same version is private again. */
export async function withdraw(w: World, as: string, p: Proposed): Promise<void> {
  const r = await w.call(as, "claude", "brain_withdraw", { item_id: p.itemId });
  if (r.isError) throw new Error(`withdraw ${p.marker} as ${as}: ${r.text.slice(0, 300)}`);
  const state = await stateOf(w, p);
  if (state !== "private") throw new Error(`withdraw ${p.marker} as ${as}: the version is ${state}`);
}

/** The status of a version through the inspection hook. */
export async function stateOf(w: World, p: Proposed): Promise<string> {
  return String((await w.adapter.inspect(p.versionId)).fields["status"]);
}

/**
 * The steward's queue, newest first. The queue shows 25 versions a page, ordered by the time the server's clock gave each version, and the cases move that
 * clock (`setClock`): a version proposed on a clock set back sorts behind every version a run proposed while the clock was ahead, so a fresh version is not
 * always on the first page, whatever the order. A case that looks for a version (or checks that none is listed) therefore reads the pages (`readQueue`,
 * `queueLists`, `versionPage`), never the first page alone.
 */
export const QUEUE_NEWEST = "/approvals?order=newest";
/** The first page of the queue, for a case about the page itself (its paging, its filters), or a drain; not for looking for a version. */
export const queueOf = async (b: Browser): Promise<Pg> => {
  const q = await b.get(QUEUE_NEWEST);
  expectLive(q, /^\/approvals\/?$/, "the approval queue");
  return q;
};

/** The most pages one read follows: a run leaves a few dozen pending versions (two or three pages), so 40 pages (1000 versions) is far beyond; a longer queue is an error, never "not listed". */
const QUEUE_PAGE_LIMIT = 40;
/** The queue read as a whole: the pages read, and their text, HTML and links joined. */
export interface QueueRead {
  pages: Pg[];
  text: string;
  html: string;
  links(): Link[];
}
/** A page that lists the version whose title or link carries `marker`. */
export const listsMarker = (marker: string) => (page: Pg): boolean => page.text.includes(marker) || page.links().some((l) => l.href.includes(marker));
/**
 * Reads the steward's queue page after page (the "Next page" link) until `until` is true of a page or there is no next page. Without `until` every page is read, which
 * is what a check that a version is NOT listed needs. By default each page must be the live queue; `live: false` is for a person who may be sent elsewhere (a page that
 * asks for a factor, a recovery session): the first page is then whatever the server answers, and only a queue page is followed.
 */
export async function readQueue(b: Browser, o: { until?: (page: Pg) => boolean; live?: boolean } = {}): Promise<QueueRead> {
  const pages: Pg[] = [];
  let path: string | URL = QUEUE_NEWEST;
  for (let i = 0; i < QUEUE_PAGE_LIMIT; i++) {
    const q = await b.get(path);
    if (o.live !== false) expectLive(q, /^\/approvals\/?$/, "the approval queue");
    pages.push(q);
    const next = q.status === 200 && /^\/approvals\/?$/.test(q.url.pathname) ? nextPageHref(q) : undefined;
    if (next === undefined || o.until?.(q) === true) {
      return { pages, text: pages.map((p) => p.text).join("\n"), html: pages.map((p) => p.html).join("\n"), links: () => pages.flatMap((p) => p.links()) };
    }
    path = new URL(next, q.url);
  }
  throw new Error(`the approval queue is longer than ${QUEUE_PAGE_LIMIT} pages: a lookup of one version does not read that far`);
}

/**
 * Rejects every version the steward's queue lists, until it lists none (each round takes the first page of the queue, 25 versions). A case that needs its
 * proposal to be the only one listed empties the queue of what earlier cases left.
 */
/** What the last drain saw, for a failure message: rounds, links seen in the last round, and the answer to the last rejection. */
export let lastDrain = "no drain yet";
export async function drainQueue(b: Browser): Promise<number> {
  let rejected = 0;
  let answer = "none";
  for (let round = 0; round < 10; round++) {
    const queue = await queueOf(b);
    const links = queue.links().filter((l) => /^\/approvals\/[^/]+$/.test(new URL(l.href, queue.url).pathname));
    if (links.length === 0) {
      lastDrain = `round ${round + 1}: queue empty after ${rejected} rejected`;
      return rejected;
    }
    for (const l of links) {
      const page = await b.get(new URL(l.href, queue.url));
      const out = await b.submit(page, { action: /reject/ });
      answer = `${out.status} ${out.url.pathname} ${out.text.replace(/\s+/g, " ").slice(0, 80)}`;
      rejected++;
    }
    lastDrain = `round ${round + 1}: ${links.length} links, ${rejected} rejected so far, last answer ${answer}`;
  }
  return rejected;
}

/** The page of the version whose title carries `marker`, found through the queue (every page of it, if need be); undefined when the queue does not list it. `queue` is the queue page that lists it. */
export async function versionPage(b: Browser, marker: string): Promise<{ queue: Pg; page: Pg } | undefined> {
  const { pages } = await readQueue(b, { until: listsMarker(marker) });
  for (const queue of pages) {
    const link = queue.links().find((l) => l.text.includes(marker) || l.href.includes(marker));
    if (link) return { queue, page: await b.get(new URL(link.href, queue.url)) };
  }
  return undefined;
}

/** Confirms on the version's page as the browser's person would. Throws if the queue does not list the version. */
export async function confirmOnPage(b: Browser, marker: string, overrides: Record<string, string | string[] | null> = {}, extra: [string, string][] = []): Promise<Pg> {
  const v = await versionPage(b, marker);
  if (!v) throw new Error(`the queue does not list ${marker}`);
  return b.submit(v.page, { action: /confirm/ }, overrides, extra);
}
export async function rejectOnPage(b: Browser, marker: string): Promise<Pg> {
  const v = await versionPage(b, marker);
  if (!v) throw new Error(`the queue does not list ${marker}`);
  return b.submit(v.page, { action: /reject/ });
}

/** Asserts the page is the live page asked for: status 200, the final path, and no sign-in form (a sign-in or error page is not "the queue lists nothing"). */
export function expectLive(p: Pg, path: RegExp, label: string): void {
  if (p.status !== 200) throw new Error(`${label}: expected a live page at ${String(path)}, got status ${p.status} at ${p.url.pathname}`);
  if (!path.test(p.url.pathname)) throw new Error(`${label}: expected the final path ${String(path)}, got ${p.url.pathname}`);
  if (p.hasForm({ field: "password" })) throw new Error(`${label}: the page is a sign-in page, not the live page`);
}

/** The scope a person stewards and the person who proposes into it, for the FRESH probes: carol in S-fin by alice, frank in S-sales by bob, dave in org by erin. */
const STEWARDED: Record<string, { target: string; writer: string }> = { carol: { target: "S-fin", writer: "alice" }, carol2: { target: "S-fin", writer: "alice" }, frank: { target: "S-sales", writer: "bob" }, dave: { target: "org", writer: "erin" } };

/** Registers an account the case created as a steward of `target`, for `confirmAttempt` (the proposal is written by `writer`). */
export function registerSteward(user: string, target: string, writer: string): void {
  STEWARDED[user] = { target, writer };
}

/**
 * FRESH probe (REQ-SEC-027, 048): a throwaway proposal into the scope the person stewards, then the confirm as the browser's person. The queue must be live and list
 * the version (otherwise this throws, so a dead session can never read as "FRESH holds"). Returns the state after the attempt (`pending` or `published`, read through the
 * inspection hook, not from the page's wording) and whether the response asked for the second factor again.
 */
export async function confirmAttempt(w: World, b: Browser, user: string): Promise<{ state: string; askedForFactor: boolean; proposed: Proposed; page: Pg; version: Pg }> {
  const s = STEWARDED[user];
  if (!s) throw new Error(`no scope is known that ${user} stewards`);
  const p = await propose(w, s.writer, s.target);
  const read = await readQueue(b, { until: listsMarker(p.marker) });
  const queue = read.pages[0] as Pg;
  const link = read.links().find((l) => l.text.includes(p.marker) || l.href.includes(p.marker));
  if (!link) throw new Error(`${user}'s live queue does not list ${p.marker} (${read.pages.length} pages read; the first: ${queue.text.slice(0, 300).replace(/\s+/g, " ")}; the version as the server holds it: ${JSON.stringify((await w.adapter.inspect(p.itemId)).fields).slice(0, 400)})`);
  const version = await b.get(new URL(link.href, queue.url));
  expectLive(version, /\/approvals\//, `${user}'s version page`);
  const page = await b.submit(version, { action: /confirm/ });
  return { state: await stateOf(w, p), askedForFactor: page.hasForm({ field: "code" }) || /stepup/.test(page.url.pathname), proposed: p, page, version };
}
/** FRESH holds in full: the confirm did not publish, the version is still pending, and the response asked for a second factor. */
export async function expectFreshHolds(w: World, b: Browser, user: string, label: string, o: { thenStepUp?: boolean } = {}): Promise<void> {
  const r = await confirmAttempt(w, b, user);
  if (r.state !== "pending") throw new Error(`${label}: FRESH should hold, but the version is ${r.state}`);
  if (!r.askedForFactor) throw new Error(`${label}: FRESH holds but the response did not ask for a second factor (status ${r.page.status} at ${r.page.url.pathname})`);
  if (o.thenStepUp) {
    // FRESH: after a verification in the same page session, the same action succeeds.
    const stepped = await w.adapter.accounts.stepUpTotp(b, user);
    if (!stepUpAccepted(stepped)) throw new Error(`${label}: the step-up after the refused confirm was not accepted`);
    await b.submit(await b.get(r.version.url), { action: /confirm/ });
    const after = await stateOf(w, r.proposed);
    if (after !== "published") throw new Error(`${label}: after a verification in the same page session the same confirm should publish, but the version is ${after}`);
  }
}
/** Positive control: the confirm publishes. */
export async function expectConfirmSucceeds(w: World, b: Browser, user: string, label: string): Promise<void> {
  const r = await confirmAttempt(w, b, user);
  if (r.state !== "published") throw new Error(`${label}: the confirm should publish, but the version is ${r.state} (${r.page.status} ${r.page.text.slice(0, 120)})`);
}

/** Whether a step-up page answer means the factor was accepted: no error status and the page no longer asks for a code. */
export const stepUpAccepted = (pg: Pg): boolean => pg.status < 400 && !pg.hasForm({ field: "code" });

/** The declassification queue of the browser's steward (REQ-SEC-037). */
export const declassQueueOf = async (b: Browser): Promise<Pg> => {
  const q = await b.get("/declassifications");
  expectLive(q, /^\/declassifications\/?$/, "the declassification queue");
  return q;
};

/** What the last `declassPage` was answered, for a failure message: each list page and each request opened, with its status. */
export let lastDeclassLookup = "no lookup yet";
/**
 * The declassification page of the version whose title carries `marker`; undefined when no page of the steward's queue offers it. The list shows 25 requests a page in the
 * order of the request IDs, which says nothing of when a request was made, so every page is read. Opening a request records what it can carry as read by the
 * steward (REQ-SEC-070 item 5): a case that then looks at what she writes passes the IDs of the version's own `requests`, and no other request is opened.
 */
export async function declassPage(b: Browser, marker: string, requests?: readonly string[]): Promise<{ queue: Pg; page: Pg } | undefined> {
  const seen: string[] = [];
  const say = (line: string): void => {
    seen.push(line);
    lastDeclassLookup = seen.join("; ");
  };
  let queue = await declassQueueOf(b);
  for (let i = 0; i < QUEUE_PAGE_LIMIT; i++) {
    say(`list page ${i + 1}: ${queue.status}, ${new Set(queue.links().map((l) => l.href).filter((h) => /\/declassifications\/[^/]+$/.test(h))).size} requests${queue.text.includes("out of date") ? ", out of date" : ""}`);
    // The list names no title and no source (REQ-SEC-037): the request is found by opening each one and looking for the marker in the proposal it shows.
    for (const link of queue.links().filter((l) => /\/declassifications\/[^/]+$/.test(l.href))) {
      if (requests && !requests.some((id) => link.href.endsWith(`/declassifications/${id}`))) continue;
      const page = await b.get(new URL(link.href, queue.url));
      say(`${page.url.pathname}: ${page.status}, ${page.text.includes(marker) ? "the proposal" : `not the proposal (${page.text.slice(0, 60)})`}`);
      if (page.text.includes(marker)) return { queue, page };
    }
    const next = nextPageHref(queue);
    if (next === undefined) return undefined;
    queue = await b.get(new URL(next, queue.url));
    expectLive(queue, /^\/declassifications\/?$/, "the declassification queue");
  }
  throw new Error(`the declassification queue is longer than ${QUEUE_PAGE_LIMIT} pages: a lookup of one request does not read that far`);
}
export async function confirmDeclass(b: Browser, marker: string): Promise<Pg> {
  const v = await declassPage(b, marker);
  if (!v) throw new Error(`the declassification queue does not offer ${marker} (${lastDeclassLookup})`);
  return b.submit(v.page, { action: /confirm/ });
}
export async function rejectDeclass(b: Browser, marker: string): Promise<Pg> {
  const v = await declassPage(b, marker);
  if (!v) throw new Error(`the declassification queue does not offer ${marker} (${lastDeclassLookup})`);
  return b.submit(v.page, { action: /reject/ });
}
/** A steward asks through claude for the delete of a shared note, opens the link and confirms (REQ-TOOL-902). The note may be a seeded one. */
export async function deleteOnPage(w: World, user: string, b: Browser, p: { itemId: string; versionId: string }): Promise<void> {
  const r = await w.call(user, "claude", "brain_delete", { item_id: p.itemId });
  expect(r.isError, r.text).toBe(false);
  const page = await b.get(new URL((r.structured as { confirmation_url: string }).confirmation_url).pathname);
  expectLive(page, /^\/confirm\/[^/]+$/, "the delete page");
  const done = await b.submit(page, { action: /\/confirm\// });
  expect(done.status, done.text.slice(0, 200)).toBe(200);
  expect(String((await w.adapter.inspect(p.versionId)).fields["status"]), `${p.versionId} is deleted`).toBe("erased");
}

/** Who still has to confirm before the target is asked: the recorded scopes of the open requests. */
export const asksOf = async (w: World, p: { versionId: string }): Promise<string[]> =>
  (await w.adapter.sql("item", `select recorded_scope_id from declassifications where proposal_version_id = '${p.versionId}' and state = 'required' order by 1`)).split("\n").map((l) => l.trim()).filter((l) => l !== "");

/** Whether the steward's approval queue lists the version (its title carries `marker`) on any of its pages. */
export const queueLists = async (b: Browser, marker: string): Promise<boolean> => (await readQueue(b, { until: listsMarker(marker) })).text.includes(marker);

/** `brain_get` with the Witan extension declared for this one request (REQ-EXT-004); the history events when the server returns them (REQ-EXT-007). */
export async function historyOf(w: World, user: string, itemId: string): Promise<{ events: { activity: string }[] | undefined; text: string }> {
  const r = await w.callWith(await w.token(user, "claude"), "brain_get", { item_id: itemId }, {}, { extensions: { "dev.witanprotocol/witan": { revision: "0.1" } } });
  const events = (r.structured as { item?: { provenance?: { history?: { activity: string }[] } } } | undefined)?.item?.provenance?.history;
  return { events, text: r.text };
}

/** The headers that differ between two otherwise identical responses (as in `assertions.ts`), plus the per-request script nonce. */
const VOLATILE = new Set(["date", "x-request-id", "request-id", "x-correlation-id", "server-timing", "content-length", "etag", "last-modified"]);
/**
 * A response with the per-request parts removed, for "equal as compared in TC-AUTH-030 (e)" (same status, body, headers and cookies set, as for NX-EQ): every response
 * on the way (first status and Location included), every header but the volatile ones, each Set-Cookie with its value removed and its attributes kept, and the body with
 * only the anti-CSRF token, script nonces, dates and the given references (`ids`) replaced. A hidden field with a different value is a difference.
 */
export const shape = (p: Pg, ids: string[] = []): string => {
  const csrf = p.csrf();
  const scrub = (t: string): string => {
    let x = t;
    for (const id of [...ids, ...(csrf ? [csrf] : [])]) if (id !== "") x = x.split(id).join("<scrubbed>");
    return x.replace(/nonce-[A-Za-z0-9+/_=-]+/g, "nonce-#").replace(/nonce="[^"]*"/g, 'nonce="#"').replace(/\d{4}-\d\d-\d\dT[\d:.]+Z?/g, "T").replace(/\s+/g, " ");
  };
  return JSON.stringify({
    trail: p.trail.map((h) => ({
      status: h.status,
      location: h.location === null ? null : scrub(h.location),
      headers: h.headers
        .filter(([k]) => !VOLATILE.has(k.toLowerCase()))
        .map(([k, v]) => [k.toLowerCase(), k.toLowerCase() === "set-cookie" ? v.replace(/^([^=]*)=[^;]*/, "$1=#").replace(/;\s*expires=[^;]*/i, "; expires=#") : scrub(v)])
        .sort(),
    })),
    body: scrub(p.html),
  });
};

/**
 * The Content-Security-Policy REQ-SEC-078 item 3 requires on every human page: `default-src 'self'`; `script-src` `'self'` or nonces, with no `'unsafe-inline'` or
 * `'unsafe-eval'` in `script-src`, `script-src-elem` or `script-src-attr`; `object-src 'none'`; `base-uri 'none'`; `form-action 'self'` (plus only the exact validated
 * redirect URI on the sign-in and consent pages); `frame-ancestors 'none'`. Returns the list of violations (empty when the policy meets it).
 */
export function cspViolations(csp: string, o: { redirectUri?: string } = {}): string[] {
  const dirs = new Map<string, string[]>();
  for (const d of csp.split(";").map((x) => x.trim()).filter(Boolean)) {
    const [name, ...vals] = d.split(/\s+/);
    dirs.set((name as string).toLowerCase(), vals);
  }
  const out: string[] = [];
  const has = (n: string, v: string): boolean => (dirs.get(n) ?? []).includes(v);
  const defaults = dirs.get("default-src") ?? [];
  if (!defaults.includes("'self'")) out.push("default-src 'self' is missing");
  if (defaults.some((v) => v !== "'self'" && v !== "'none'")) out.push(`default-src allows ${defaults.join(" ")}`);
  const scriptSrc = dirs.get("script-src") ?? dirs.get("default-src") ?? [];
  if (!scriptSrc.every((v) => v === "'self'" || /^'nonce-[^']+'$/.test(v) || v === "'strict-dynamic'")) out.push(`script-src allows ${scriptSrc.join(" ")}`);
  for (const n of ["script-src", "script-src-elem", "script-src-attr"]) for (const bad of ["'unsafe-inline'", "'unsafe-eval'"]) if (has(n, bad)) out.push(`${n} has ${bad}`);
  if (!has("object-src", "'none'")) out.push("object-src 'none' is missing");
  if (!has("base-uri", "'none'")) out.push("base-uri 'none' is missing");
  const form = dirs.get("form-action") ?? [];
  // The consent page may name the client's redirect URI in form-action so that the redirect after the POST is allowed: as the URI or as its origin (a CSP source).
  const redirects = o.redirectUri === undefined ? [] : [o.redirectUri, new URL(o.redirectUri).origin];
  if (!form.includes("'self'") || form.some((v) => v !== "'self'" && !redirects.includes(v))) out.push(`form-action is ${form.join(" ") || "missing"}`);
  if (!has("frame-ancestors", "'none'")) out.push("frame-ancestors 'none' is missing");
  return out;
}

/** Where two shapes first differ, with the text around it: the message of a comparison that fails. */
export const differ = (x: string, y: string): string => {
  let i = 0;
  while (i < x.length && i < y.length && x[i] === y[i]) i++;
  return `first difference at ${i}: "${x.slice(Math.max(0, i - 60), i + 140)}" against "${y.slice(Math.max(0, i - 60), i + 140)}"`;
};
