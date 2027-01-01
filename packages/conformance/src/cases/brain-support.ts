// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Helpers of the Brain page cases (spec/brain-page.md; TC-LEAK-088 to 115 and 123, TC-POIS-056, 063, 066, TC-CRYPT-041). The harness assumes the addresses `/brain`,
// `/brain/mine`, `/brain/wrote`, `/brain/scopes/<scope ID>` and `/brain/notes/<version ID>`; everything else is found by following the links and the one search
// form of a page, as a person does.
import { randomBytes } from "node:crypto";
import { expect } from "vitest";
import { nextPageHref } from "../admin-driver.js";
import type { Link } from "../forms.js";
import type { Browser, Pg } from "../pages.js";
import { declassPage, differ, readQueue, shape, uniq, type Proposed } from "./approval-support.js";
import { getItem, itemIdOf, pendingList, randomId } from "./leak.js";
import { expectNxEq, type World } from "./world.js";

export interface Note {
  /** The version ID. */
  id: string;
  title: string;
  content: string;
}

/** Crockford base32 in lower case, as the IDs are written. */
const ID_LETTERS = "0123456789abcdefghjkmnpqrstvwxyz";
const random130 = (): string => `0${[...randomBytes(25)].map((b) => ID_LETTERS[b % 32]).join("")}`;
/** IDs in the server's format that no server ever minted: "a random reference" of a note's address, and of a list's. */
export const randomVersionId = (): string => `iv_${random130()}`;
export const randomScopeId = (): string => `sc_${random130()}`;
/** A word of letters only, which no version holds and none begins like. */
export const madeUpWord = (n = 14): string => [...randomBytes(n)].map((b) => "bcdfghjklmnpqrstvwxz"[b % 20]).join("");

export const notePath = (id: string): string => `/brain/notes/${id}`;
export const placePath = (scopeId: string): string => `/brain/scopes/${scopeId}`;
export const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;

/** The links to notes on a page, each once per place it stands: the version and the text of the link. */
export const noteLinks = (p: Pg): (Link & { id: string })[] => p.links().flatMap((l) => {
  const id = /^\/brain\/notes\/([^/?#]+)$/.exec(l.href)?.[1];
  return id === undefined ? [] : [{ ...l, id }];
});
export const noteIds = (p: Pg): string[] => noteLinks(p).map((l) => l.id);
/** The notes a page links under a heading ("Based on", "Used in"); undefined when the page has no such side. */
export const side = (p: Pg, heading: "Based on" | "Used in"): (Link & { id: string })[] | undefined => {
  const at = p.html.indexOf(`<h2>${heading}</h2>`);
  if (at < 0) return undefined;
  const rest = p.html.slice(at + 4);
  const end = rest.search(/<h2>|<p class="fine">/);
  return noteLinks({ links: () => p.links().filter((l) => (end < 0 ? rest : rest.slice(0, end)).includes(`href="${l.href}"`)) } as unknown as Pg);
};
/** What a page says between two marks of its visible text. */
export const between = (text: string, from: string, to: string): string => {
  const i = text.indexOf(from);
  expect(i, `the page says "${from}" (${text.slice(0, 300)})`).toBeGreaterThanOrEqual(0);
  const j = text.indexOf(to, i);
  return text.slice(i, j < 0 ? undefined : j);
};
/** The part of a note's page that says where the note is and who can read it, as HTML. */
export const whereOf = (p: Pg): string => {
  const m = /<div class="where">([\s\S]*?)<\/div>/.exec(p.html);
  expect(m, `the page of a note says where it is (${p.status} ${p.url.pathname}: ${p.text.slice(0, 200)})`).not.toBeNull();
  return (m as RegExpExecArray)[1] as string;
};
/** The page without what the person's own shell around it says (the names, the counts of what waits). */
export const mainOf = (p: Pg): string => /<main[\s\S]*<\/main>/.exec(p.html)?.[0] ?? p.html;
/** Everything an answer said, the headers of every step included. */
export const whole = (p: Pg): string => p.html + JSON.stringify(p.trail);

export function brainSupport(w: World) {
  const a = w.adapter;
  const acc = a.accounts;
  const SWEEPER = { username: "brain-sweeper", password: "brain-sweeper-conformance-pw", groups: [] as string[] };
  const sql = async (text: string): Promise<string> => (await a.sql("item", text)).trim();
  const rows = async (text: string): Promise<string[]> => (await sql(text)).split("\n").filter((x) => x !== "");

  /** A page session of the person, just signed in with every factor they have. It lands on Home, which records nothing. */
  const session = async (user: string): Promise<Browser> => (await acc.pageSession(user)).browser;
  /** An account of this case, in these groups. */
  const person = async (groups: string[], name = uniq("brain-")): Promise<string> => {
    await a.addUser({ username: name, password: `${name}-conformance-pw`, groups });
    return name;
  };

  /**
   * Every earlier read is older than W (set to 10 minutes), and everybody has the full allowance of REQ-BRAIN-008 again: on the later clock one person opens two
   * pages, by which the server forgets the allowances that are full.
   */
  const quiet = async (): Promise<void> => {
    await a.addUser(SWEEPER).catch((e: unknown) => {
      if (!/409|exist/i.test(String(e))) throw e;
    });
    await a.setReadLogWindow(600);
    await a.setClock(new Date(Math.max(Date.now(), a.serverNow().getTime()) + 2 * 3600_000));
    const b = await session(SWEEPER.username);
    expect((await b.get("/brain")).status, "Home opens").toBe(200);
    expect((await b.get(notePath(randomVersionId()))).status, "a random note is not found").toBe(404);
    await a.setClock(new Date());
    w.forget();
  };

  const PEOPLE: Record<string, { writer: string; approver: string }> = { "S-fin": { writer: "alice", approver: "carol" }, "S-sales": { writer: "bob", approver: "frank" }, org: { writer: "erin", approver: "dave" } };
  /** A published note with a canary title and content of its own; `sources` are version IDs it names. */
  const seed = async (scope: "S-fin" | "S-sales" | "org", o: { writer?: string; approver?: string; title?: string; content?: string; sources?: string[] } = {}): Promise<Note> => {
    const key = uniq("B").toUpperCase();
    const people = PEOPLE[scope] as { writer: string; approver: string };
    const title = o.title ?? `Note CANARY-${key}-TITLE`;
    const content = o.content ?? `Text CANARY-${key}-BODY`;
    const prior = Object.fromEntries((o.sources ?? []).map((id, i) => [`s${i}`, { itemId: id, versionId: id }]));
    const made = await a.seedItems([{ key, scope, status: "published", writer: o.writer ?? people.writer, approver: o.approver ?? people.approver, title, content, ...(o.sources ? { sources: Object.keys(prior) } : {}) }], { [scope]: w.scope(scope) }, prior);
    return { id: (made[key] as { versionId: string }).versionId, title, content };
  };
  /** A note written with `brain_remember` through claude: private, or pending to `target` (a scope's label, or its ID). With `corrects`, a correction of that note. */
  const write = async (user: string, o: { target?: string; sources?: string[]; title?: string; content?: string; external?: { uri: string; title?: string }[]; corrects?: string } = {}): Promise<Proposed> => {
    const marker = uniq("pg");
    const title = o.title ?? `Written ${marker}`;
    const sources = [...(o.sources ?? []).map((item_id) => ({ type: "item", item_id })), ...(o.external ?? []).map((x) => ({ type: "external", ...x }))];
    const target = o.target === undefined ? undefined : o.target.startsWith("sc_") ? o.target : w.scope(o.target);
    const r = await w.call(user, "claude", o.corrects === undefined ? "brain_remember" : "brain_supersede", { title, content: o.content ?? `Body ${marker}.`, ...(o.corrects === undefined ? {} : { item_id: o.corrects }), ...(target === undefined ? {} : { target_scope_id: target }), ...(sources.length > 0 ? { sources } : {}) });
    expect(r.isError, `${user} writes ${marker}: ${r.text.slice(0, 300)}`).toBe(false);
    const itemId = itemIdOf(r);
    return { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title, text: r.text };
  };

  // --- Pages --------------------------------------------------------------------------------------------------------------------------------------

  const live = (p: Pg, label: string): Pg => {
    expect(p.status, `${label}: a live page (${p.url.pathname}: ${p.text.slice(0, 200)})`).toBe(200);
    expect(p.hasForm({ field: "password" }), `${label}: not the sign-in page`).toBe(false);
    return p;
  };
  const home = async (b: Browser): Promise<Pg> => live(await b.get("/brain"), "Home");
  /** Follows the link of Home with this address. */
  const follow = async (b: Browser, path: string): Promise<Pg> => {
    const from = await home(b);
    expect(from.links().map((l) => l.href), `Home links to ${path}`).toContain(path);
    return live(await b.get(path), path);
  };
  const openPlace = (b: Browser, scope: string): Promise<Pg> => follow(b, placePath(w.scope(scope)));
  /** This page of a list and the ones after it, until one shows `until`; without it, to the end. */
  const further = async (b: Browser, first: Pg, until?: string): Promise<Pg[]> => {
    const pages = [first];
    for (let next = nextPageHref(first); next !== undefined && (until === undefined || !noteIds(pages[pages.length - 1] as Pg).includes(until)); next = nextPageHref(pages[pages.length - 1] as Pg)) {
      expect(pages.length, "a list ends").toBeLessThan(40);
      pages.push(live(await b.get(next), "a further page"));
    }
    if (until !== undefined) expect(pages.flatMap(noteIds), "the list shows the note").toContain(until);
    return pages;
  };
  /** Opens the list of a scope from Home and reads on until it shows this note. */
  const seeTitle = async (b: Browser, scope: string, id: string): Promise<Pg[]> => further(b, await openPlace(b, scope), id);
  const note = async (b: Browser, id: string): Promise<Pg> => live(await b.get(notePath(id)), "the page of a note");
  /** Sends the search form of Home, as a browser does. */
  const searchFor = async (b: Browser, q: string, o: { manual?: boolean } = {}): Promise<Pg> => b.submit(await home(b), { action: "/brain/search", field: "q" }, { q }, [], o);
  /** Two answers are one answer: the same but for the references asked for and what every answer has of its own. */
  const same = (x: Pg, y: Pg, ids: string[], label: string): void => {
    const [p, q] = [shape(x, ids), shape(y, ids)];
    expect(p === q, `${label}: ${p === q ? "" : differ(p, q)}`).toBe(true);
  };
  /** The address of a note or of a list gives the answer for a random reference. */
  const nothingAt = async (b: Browser, path: string, label: string): Promise<Pg> => {
    const random = path.startsWith("/brain/notes/") ? notePath(randomVersionId()) : path.replace(/[^/]+$/, randomScopeId());
    const [real, other] = [await b.get(path), await b.get(random)];
    expect(real.status, `${label}: not found`).toBe(404);
    same(real, other, [path.split("/").pop() as string, random.split("/").pop() as string], label);
    return real;
  };
  /** The number in the row of Home with this address. */
  const numberAt = (p: Pg, path: string): number | undefined => {
    const text = p.links().find((l) => l.href === path && /\d+\s+(?:note|request)s?\b/.test(l.text))?.text;
    return text === undefined ? undefined : Number(/(\d+)\s+(?:note|request)s?\b/.exec(text)?.[1]);
  };

  // --- What the server holds -----------------------------------------------------------------------------------------------------------------------

  /** The read log entries of a person: `<version> <recorded scope> <kind>`. */
  const entries = async (user: string): Promise<string[]> => rows(`select concat_ws(' ', version_id, recorded_scope_id, kind) from readlog.entries where person_handle = ${lit(await w.handle(user))} order by 1`);
  /** The scopes of titles kept with a version (REQ-SEC-084 item 3). */
  const listedOf = (p: { versionId: string }): Promise<string[]> => rows(`select scope_id from version_listed_scopes where version_id = ${lit(p.versionId)} order by 1`);
  /** The scopes whose stewards must still declassify a version. */
  const asks = (p: { versionId: string }): Promise<string[]> => rows(`select recorded_scope_id from declassifications where proposal_version_id = ${lit(p.versionId)} and state = 'required' order by 1`);
  const requestsOf = (p: { versionId: string }): Promise<string[]> => rows(`select id from declassifications where proposal_version_id = ${lit(p.versionId)}`);
  /** The declassification page of this version alone: no other request is opened. */
  const requestPage = async (b: Browser, p: Proposed): Promise<Pg | undefined> => (await declassPage(b, p.marker, await requestsOf(p)))?.page;
  /** Every source of a version, whatever its kind, as `<version> <recorded scope>`. */
  const sourcesOf = async (p: { versionId: string }) => {
    const { sources } = await a.inspect(p.versionId);
    const of = (k: keyof typeof sources): string[] => sources[k].map((s) => `${s.versionId} ${s.recordedScopeId}`).sort();
    return { observed: of("observed"), all: [...of("declared"), ...of("observed"), ...of("chain"), ...of("request")] };
  };
  /** How many requests a queue lists. Home leaves the row with their number out for a person who has nothing to decide on. */
  const waitingIn = (queue: { links: () => Link[] }): number => new Set(queue.links().map((l) => l.href).filter((h) => /^\/(approvals|declassifications)\/[^/?#]+$/.test(h))).size;
  /** The tools, the queue and Home of this person say nothing of the version. */
  const hiddenFrom = async (user: string, p: Proposed, label: string): Promise<void> => {
    expectNxEq(await getItem(w, user, "claude", p.itemId), await getItem(w, user, "claude", randomId()), `${label}: brain_get is NX-EQ`);
    expect((await pendingList(w, user)).ids, `${label}: absent from brain_list_pending`).not.toContain(p.itemId);
    const b = await session(user);
    const queue = await readQueue(b);
    expect(queue.text, `${label}: absent from the queue`).not.toContain(p.marker);
    expect(numberAt(await home(b), "/approvals") ?? 0, `${label}: and not in the number on Home`).toBe(waitingIn(queue));
  };

  return { a, acc, sql, rows, session, person, quiet, seed, write, live, home, follow, openPlace, further, seeTitle, note, searchFor, same, nothingAt, numberAt, waitingIn, entries, listedOf, asks, requestsOf, requestPage, sourcesOf, hiddenFrom };
}
