// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The steps that the cases about shared notes have in common: publishing F1 and Z1 (TC-LEAK-031) anew for each case, deleting a shared note on its confirmation page, and
// bringing back or deleting a withheld one on the page for withheld versions (REQ-SEC-053, 082).
import { expect } from "vitest";
import { nextPageHref } from "../admin-driver.js";
import type { Browser, Pg } from "../pages.js";
import { confirmDeclass, confirmOnPage, deleteOnPage, expectLive, propose, stateOf, stepUpAccepted, uniq, type Proposed } from "./approval-support.js";
import { getItem, itemIdOf, randomId, search } from "./leak.js";
import { expectNxEq, resultIds, type AgentName, type ToolResult, type World } from "./world.js";

const PAGE = /^\/confirm\/[^/]+$/;

export function sharedNotes(w: World) {
  const a = w.adapter;
  const acc = a.accounts;
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  const cite = (...p: Proposed[]): { sources: unknown[] } => ({ sources: p.map((x) => ({ type: "item", item_id: x.itemId })) });
  /** Published in the scope by its steward, after the confirmations of `declass`. */
  const publish = async (p: Proposed, steward: string, declass: string[] = []): Promise<Proposed> => {
    for (const s of declass) expect((await confirmDeclass(await session(s), p.marker)).status).toBeLessThan(400);
    await confirmOnPage(await session(steward), p.marker);
    expect(await stateOf(w, p), `setup: ${p.marker} is published`).toBe("published");
    return p;
  };
  /** A note of alice in S-fin with no sources, as F1 is. */
  const newF1 = async (o: { agent?: "claude" | "chatgpt" } = {}): Promise<Proposed> => {
    await w.quiesceReads(600);
    const f1 = await publish(await propose(w, "alice", "S-fin", o), "carol");
    await w.quiesceReads(600);
    return f1;
  };
  /** Z1 of TC-LEAK-031: alice read F1 and wrote a summary to org, which carol declassified and dave published. */
  const newZ1 = async (f1: Proposed): Promise<Proposed> => {
    await reads("alice", f1);
    const z1 = await publish(await propose(w, "alice", "org"), "dave", ["carol"]);
    await w.quiesceReads(600);
    return z1;
  };
  const reads = async (user: string, p: { itemId: string }): Promise<void> => expect((await getItem(w, user, "claude", p.itemId)).isError, `${user} reads ${p.itemId}`).toBe(false);
  const privateNote = async (user: string, o: { sources?: unknown[] } = {}): Promise<Proposed> => {
    const marker = uniq("ds");
    const r = await w.call(user, "claude", "brain_remember", { title: `Note ${marker}`, content: `Body ${marker}.`, ...o });
    expect(r.isError, r.text).toBe(false);
    const itemId = itemIdOf(r);
    return { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title: `Note ${marker}`, text: r.text };
  };
  /** The IDs of the requests of this proposal. */
  const requestsOf = async (p: Proposed): Promise<string[]> => (await a.sql("item", `select id from declassifications where proposal_version_id = '${p.versionId}'`)).split("\n").filter((id) => id !== "");
  const proposeAgain = async (user: string, p: Proposed, target: string): Promise<void> => {
    const r = await w.call(user, "claude", "brain_propose", { item_id: p.itemId, target_scope_id: w.scope(target) });
    expect(r.isError, r.text).toBe(false);
  };
  /** `user` corrects the published note and proposes the correction for the same place. */
  const correction = async (user: string, p: Proposed, target: string): Promise<Proposed> => {
    const marker = uniq("ds");
    const r = await w.call(user, "claude", "brain_supersede", { item_id: p.itemId, title: `Note ${marker}`, content: `Body ${marker}.` });
    expect(r.isError, r.text).toBe(false);
    const itemId = itemIdOf(r);
    const next: Proposed = { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title: marker, text: r.text };
    if ((await stateOf(w, next)) === "private") await proposeAgain(user, next, target);
    return next;
  };
  /** The same, and the steward publishes it. */
  const correct = async (user: string, p: Proposed, target: string, steward: string): Promise<Proposed> => publish(await correction(user, p, target), steward);

  const erase = (user: string, id: string, agent: AgentName = "claude"): Promise<ToolResult> => w.call(user, agent, "brain_delete", { item_id: id });
  const openPage = async (b: Browser, path: string): Promise<Pg> => {
    const page = await b.get(path);
    expectLive(page, PAGE, "the delete page");
    return page;
  };
  /** The steward asks for the link, opens it and confirms. */
  const deleteShared = async (user: string, p: Proposed): Promise<void> => {
    await deleteOnPage(w, user, await session(user), p);
    expect((await a.inspect(p.versionId)).stores, "nothing of it is stored").toMatchObject({ ciphertext: false, data_key: false, projection_row: false });
  };
  const expectNotFound = async (user: string, p: Proposed, label: string): Promise<void> => {
    expectNxEq(await getItem(w, user, "claude", p.itemId), await getItem(w, user, "claude", randomId()), `${label}: brain_get, NX-EQ`);
    expect(resultIds(await search(w, user, "claude", p.marker, { limit: 50 })), `${label}: brain_search`).not.toContain(p.itemId);
  };
  /** The entry of a note in a queue. */
  const entry = (queue: { html: string }, p: Proposed): string => {
    const hit = [...queue.html.matchAll(/<li[\s>].*?<\/li>/gs)].map((m) => m[0]).filter((li) => li.includes(p.marker));
    expect(hit, `one entry for ${p.marker}`).toHaveLength(1);
    return hit[0] as string;
  };
  const withMembers = async (members: [string, string][], run: () => Promise<unknown>): Promise<void> => {
    try {
      for (const [group, user] of members) await a.addMember(group, user);
      w.forget();
      await run();
    } finally {
      for (const [group, user] of members) await a.removeMember(group, user);
      w.forget();
    }
  };
  /** No sign of these notes in the text; `about` is the part that is about the note itself, since the rest of a queue page may link to requests of other notes. */
  const noTrace = (text: string, label: string, about: string, ...of: Proposed[]): void => {
    for (const p of of) for (const s of [p.marker, p.itemId, p.versionId]) expect(text, `${label} does not mention ${s}`).not.toContain(s);
    for (const s of ["S-fin", "declassif", "removed", "withheld"]) expect(about.toLowerCase(), `${label} does not mention ${s}`).not.toContain(s.toLowerCase());
  };

  // ---- The page for withheld versions ------------------------------------------------------------------------------------------------------------

  const hiddenPath = (p: { versionId: string }): string => `/hidden/${p.versionId}`;
  /** Every page of the steward's list, joined. */
  const hiddenList = async (b: Browser): Promise<{ text: string; html: string }> => {
    const pages = [await b.get("/hidden")];
    for (let next = nextPageHref(pages[0] as Pg); next !== undefined; next = nextPageHref(pages.at(-1) as Pg)) pages.push(await b.get(next));
    for (const p of pages) expectLive(p, /^\/hidden$/, "the list of withheld versions");
    return { text: pages.map((p) => p.text).join("\n"), html: pages.map((p) => p.html).join("\n") };
  };
  const openHidden = async (b: Browser, p: { versionId: string }): Promise<Pg> => {
    const page = await b.get(hiddenPath(p));
    expectLive(page, /^\/hidden\/[^/]+$/, "the page of a withheld version");
    return page;
  };
  /** The steward opens the page of the withheld version and presses "Bring it back"; the answer. */
  const bringBack = async (user: string, p: Proposed): Promise<Pg> => {
    const b = await session(user);
    const done = await b.submit(await openHidden(b, p), { action: /\/restore$/ });
    expect(done.status, done.text.slice(0, 200)).toBe(200);
    return done;
  };
  /** The steward deletes the withheld version on that page. */
  const deleteHidden = async (user: string, p: Proposed): Promise<void> => {
    const b = await session(user);
    const done = await b.submit(await b.get(`${hiddenPath(p)}/delete`), { action: /\/delete$/ });
    expect(done.status, done.text.slice(0, 200)).toBe(200);
    expect(await stateOf(w, p), `${p.marker} is deleted`).toBe("erased");
  };
  /** The places whose steward still has to agree before the version comes back. */
  const restoreAsks = async (p: Proposed): Promise<string[]> =>
    (await a.sql("item", `select c.scope_id from restore_confirmations c join restore_requests r using (version_id) where r.open and c.confirmed_at is null and c.version_id = '${p.versionId}' order by 1`)).split("\n").map((l) => l.trim()).filter((l) => l !== "");
  /** The steward's page that asks about this version, found through the list; undefined when the list offers none. No request of another version is opened. */
  const restoreRequest = async (b: Browser, p: Proposed): Promise<Pg | undefined> => {
    const ids = (await a.sql("item", `select id from restore_confirmations where version_id = '${p.versionId}'`)).split("\n").map((l) => l.trim()).filter((l) => l !== "");
    for (let href: string | undefined = "/restore-requests"; href !== undefined; ) {
      const list: Pg = await b.get(href);
      expectLive(list, /^\/restore-requests$/, "the list of requests to bring back a note");
      const link = list.links().find((l) => ids.some((id) => l.href.endsWith(`/restore-requests/${id}`)));
      if (link) return b.get(new URL(link.href, list.url));
      href = nextPageHref(list);
    }
    return undefined;
  };
  const answerRestore = async (user: string, p: Proposed, answer: "confirm" | "refuse"): Promise<Pg> => {
    const b = await session(user);
    const page = await restoreRequest(b, p);
    if (!page) throw new Error(`${user} is not asked about ${p.marker}`);
    expect(page.text, "the request shows the version").toContain(p.marker);
    const done = await b.submit(page, { action: answer === "confirm" ? /\/confirm$/ : /\/refuse$/ });
    expect(done.status, done.text.slice(0, 200)).toBe(200);
    return done;
  };
  /** The steward asks, the version stays withheld, and nobody but the stewards of `asked` has to agree. The page says that the request was sent, and no more. */
  const asksFor = async (user: string, p: Proposed, asked: string[], unseen: Proposed[], label: string): Promise<void> => {
    const sent = await bringBack(user, p);
    expect(await stateOf(w, p), `${label}: it stays withheld`).toBe("withheld");
    expect(await restoreAsks(p), `${label}: who is asked`).toEqual(asked.map((s) => w.scope(s)).sort());
    expect(sent.text, `${label}: the restore was submitted`).toContain("Your request was sent");
    noTrace(sent.html, `${label}: the answer to ${user}`, sent.text, ...unseen);
  };

  return { session, cite, publish, newF1, newZ1, reads, privateNote, requestsOf, proposeAgain, correction, correct, erase, openPage, deleteShared, expectNotFound, entry, withMembers, noTrace, hiddenPath, hiddenList, openHidden, bringBack, deleteHidden, restoreAsks, restoreRequest, answerRestore, asksFor };
}
