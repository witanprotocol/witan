// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The Brain page cases that a person's own pages decide (spec/security/conformance-cases.md "Brain page"): who sees what (TC-LEAK-088 to 091, 095 to 097), and what
// a title or a note that was seen does to what the person writes next (TC-LEAK-092, 093, 098, 099, 101, 111). Written from the spec text. The links of a note page
// are in brain-links.ts, the cases in which a page is drawn with script payloads in script-safety.ts.
// "Opens the S-fin list" is following Home's link, page by page until the list shows the note. A case that needs notes nobody else counts on writes its own.
import { chromium } from "playwright";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { HttpAdapter } from "../adapter.js";
import { nextPageHref } from "../admin-driver.js";
import { FIXTURE_DIRECTORY, FIXTURE_SCOPES, canary } from "../fixture.js";
import { grep, heldBy, withoutRandom } from "../grep.js";
import type { HarnessListener } from "../harness.js";
import { Browser, type Pg } from "../pages.js";
import { confirmDeclass, confirmOnPage, deleteOnPage, historyOf, lastDeclassLookup, queueLists, readQueue, rejectDeclass, rejectOnPage, stateOf, uniq, versionPage, withdraw, type Proposed } from "./approval-support.js";
import { between, brainSupport, lit, madeUpWord, mainOf, noteIds, noteLinks, notePath, placePath, randomScopeId, randomVersionId, whereOf, whole } from "./brain-support.js";
import { fixtureSanity, getItem } from "./leak.js";
import { signedInContext } from "./playwright-support.js";
import { notBuilt } from "./support.js";
import { canaryBody, expectNoCanary, type World } from "./world.js";

export function brainCases(w: World, harness: () => HarnessListener | undefined): void {
  const S = brainSupport(w);
  const { a, acc, sql, session, quiet, seed, write, home, openPlace, further, seeTitle, note, searchFor, same, nothingAt, numberAt, waitingIn, entries, listedOf, asks, requestPage, sourcesOf, hiddenFrom } = S;
  const extension = { extensions: { "dev.witanprotocol/witan": { revision: "0.1" } } };
  const UNAVAILABLE = /^.{0,40}unavailable/i;
  /** Runs `body` with this person in the group, and takes them out again. */
  const inGroup = async (group: string, user: string, body: () => Promise<void>): Promise<void> => {
    await a.addMember(group, user);
    w.forget(user);
    try {
      await body();
    } finally {
      await a.removeMember(group, user);
      w.forget(user);
    }
  };
  /** A search page without the text it searched for: what is left came from a note. */
  const withoutText = (p: Pg, q: string): string => whole(p).split(q).join("");

  describe("TC-LEAK Brain pages", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterEach(async () => {
      await a.clearFaults();
    });
    afterAll(async () => {
      await a.resetTime();
      w.forget();
      await fixtureSanity(w, "end");
    }, 240_000);

    it("TC-LEAK-088 the Brain pages show a person only what they may read", { timeout: 600_000 }, async () => {
      // REQ-AUTHZ-002, 030 to 032, REQ-PRIN-018; REQ-BRAIN-001, 003, 004, 005, 007, 010
      await quiet();
      const pa = w.id("PA");
      const title = (await getItem(w, "alice", "claude", pa)).structured.item.title as string;
      const numbers = async (user: string, p: Pg): Promise<Record<string, number>> => {
        const handle = lit(await w.handle(user));
        const shown: Record<string, number> = {};
        for (const href of new Set(p.links().map((l) => l.href))) {
          const n = numberAt(p, href);
          if (n !== undefined) shown[href] = n;
        }
        expect(Object.keys(shown), `${user}: control: Home shows the number of ${user}'s own notes`).toContain("/brain/mine");
        for (const [href, n] of Object.entries(shown)) {
          if (href === "/approvals") continue; // compared with the queue below
          const scope = /^\/brain\/scopes\/(.+)$/.exec(href)?.[1];
          expect(scope !== undefined || href === "/brain/mine", `${user}: a number for ${href} is of a list`).toBe(true);
          const where = scope !== undefined ? `status = 'published' and scope_id = ${lit(scope)}` : `status in ('private', 'pending') and writer_handle = ${handle}`;
          expect(n, `COUNT(${user}) at ${href}`).toBe(Number(await sql(`select count(*) from item_versions where ${where}`)));
        }
        return shown;
      };
      const before: Record<string, Record<string, number>> = {};
      for (const [user, places] of [["bob", ["S-sales", "org"]], ["dave", ["org"]], ["carol", ["S-fin", "org"]]] as const) {
        const b = await session(user);
        const front = await home(b);
        before[user] = await numbers(user, front);
        expect(numberAt(front, "/approvals") ?? 0, `COUNT(${user}) of what waits`).toBe(waitingIn(await readQueue(b)));
        const lists = [...new Set(front.links().map((l) => l.href).filter((h) => h.startsWith("/brain/") && !h.startsWith("/brain/notes/")))];
        expect(lists.sort(), `${user}: Home links to the lists of ${user}'s own places alone`).toEqual(["/brain/mine", ...places.map((s) => placePath(w.scope(s)))].sort());
        const seen = [front];
        for (const path of lists) seen.push(...(await further(b, await S.follow(b, path))));
        expectNoCanary(seen.map(whole), ["PA"], [pa]);
        for (const q of [title, canaryBody("PA")]) {
          const found = await searchFor(b, q);
          expect(found.status, `${user}: the search answers`).toBe(200);
          expect(noteIds(found), `${user}: no PA among the results`).not.toContain(pa);
          expect(noteLinks(found).filter((l) => l.text.includes("CANARY-PA-")), `${user}: no title of PA`).toEqual([]);
          expectNoCanary([withoutText(found, q)], ["PA"], [pa]);
        }
        const refused = await nothingAt(b, notePath(pa), `${user}: PA's address`);
        expectNoCanary([whole(refused)], ["PA"]);
      }
      await write("alice");
      for (const user of ["bob", "dave", "carol"]) expect(await numbers(user, await home(await session(user))), `${user}: no number changes with a private note of alice`).toEqual(before[user]);

      // A colleague's waiting note, for a member who may not review it and for the steward. PF's part is played by a new note: cases before this one may decide on PF.
      const pf = await write("alice", { target: "S-fin" });
      const hana = await session("hana");
      for (const [user, b] of [["hana", hana], ["carol", await session("carol")]] as const) {
        const found = await further(b, await searchFor(b, pf.title));
        for (const p of [...(await further(b, await openPlace(b, "S-fin"))), ...found]) {
          const text = withoutText(p, pf.title);
          for (const s of [pf.marker, pf.versionId, pf.itemId]) expect(text, `${user}: nothing of a colleague's waiting note at ${p.url.pathname}`).not.toContain(s);
        }
      }
      expect(whole(await nothingAt(hana, notePath(pf.versionId), "hana: the address of a colleague's waiting note"))).not.toContain(pf.marker);
      expect(await queueLists(await session("carol"), pf.marker), "control: it waits for carol").toBe(true);
      expect((await note(await session("alice"), pf.versionId)).text, "control: alice opens it").toContain(`Body ${pf.marker}`);
      await withdraw(w, "alice", pf);

      // alice's Home holds no title of any version, and she finds PA on the other pages.
      const alice = await session("alice");
      const pages = [...(await further(alice, await S.follow(alice, "/brain/mine"))), ...(await seeTitle(alice, "S-fin", w.id("F1"))), ...(await seeTitle(alice, "org", w.id("ORG1")))];
      expect(pages.flatMap(noteIds), "control: Mine lists PA").toContain(pa);
      const front = await home(alice);
      for (const l of pages.flatMap(noteLinks)) expect(front.html.includes(l.text) || front.html.includes(l.id), `Home holds neither the title nor the ID of ${l.id}`).toBe(false);
      expect(noteIds(await searchFor(alice, title)), "control: alice's search finds PA").toContain(pa);
      expect((await note(alice, pa)).text, "control: alice opens PA").toContain(canaryBody("PA"));
    });

    it("TC-LEAK-089 a scope a person is not in is not there", { timeout: 300_000 }, async () => {
      // REQ-AUTHZ-030 to 032, 035; REQ-BRAIN-004, 007, 010. The fixture's canary titles share words, so the search runs on a word that only an S-fin title holds.
      await quiet();
      const word = madeUpWord();
      const f = await seed("S-fin", { title: `Forecast ${word}` });
      const bob = await session("bob");
      const seen = [await home(bob), await nothingAt(bob, placePath(w.scope("S-fin")), "the S-fin list"), await nothingAt(bob, notePath(w.id("F1")), "F1's address"), await nothingAt(bob, notePath(w.id("PF")), "PF's address")];
      const kept = (p: Pg): string => p.url.searchParams.get("s") ?? "";
      const found = await searchFor(bob, word);
      const other = madeUpWord();
      const none = await searchFor(bob, other);
      expect([noteIds(found), noteIds(none)], "no result").toEqual([[], []]);
      same(found, none, [word, other, kept(found), kept(none)], "the search for a title of S-fin and for a random word");
      const title = await searchFor(bob, `Finance forecast ${canary("F1").title}`);
      expect(noteIds(title), "the search for F1's title does not find it").not.toContain(w.id("F1"));
      expectNoCanary([...seen.map(whole), withoutText(title, `Finance forecast ${canary("F1").title}`)], ["F1", "PF"], [w.id("F1"), w.id("PF"), f.id]);
      for (const p of [...seen, found]) {
        expect(withoutRandom(p.html), `${p.url.pathname}: not the name S-fin`).not.toContain("S-fin");
        expect(p.html, `${p.url.pathname}: no cursor`).not.toMatch(/cursor=/);
      }
      expect(seen[0]?.html, "Home does not link to the list").not.toContain(w.scope("S-fin"));
      const hana = await session("hana");
      expect(noteIds(await searchFor(hana, word)), "control: hana finds it").toEqual([f.id]);

      // A place named in the request, and a further page of the links of a hidden note.
      const inPlace = async (b: Browser, scope: string): Promise<Pg> => b.submit(await b.get("/brain/search"), { action: "/brain/search", field: "q" }, { q: word, scope });
      const fin = w.scope("S-fin");
      expect(noteIds(await inPlace(hana, fin)), "control: hana's search in S-fin finds it").toEqual([f.id]);
      const unknown = randomScopeId();
      const [there, nowhere] = [await inPlace(bob, fin), await inPlace(bob, unknown)];
      same(there, nowhere, [fin, unknown, kept(there), kept(nowhere)], "a search in S-fin and in a place that does not exist");
      for (let i = 0; i < 26; i++) await seed("S-fin", { sources: [f.id] });
      const more = (await note(hana, f.id)).links().find((l) => l.href.startsWith(`${notePath(f.id)}/used?`))?.href as string;
      expect(noteLinks(await hana.get(more)).length, "control: hana's page has a further page of links").toBeGreaterThan(0);
      const other2 = randomVersionId();
      const [links, none2] = [await bob.get(more), await bob.get(more.replace(f.id, other2))];
      same(links, none2, [f.id, other2], "the further page of links of an S-fin note and of a random one");
      const first = more.slice(0, more.indexOf("?"));
      expect(noteLinks(await hana.get(first)).length, "control: hana's page of links opens without the cursor too").toBeGreaterThan(0);
      const bare = await bob.get(first);
      same(bare, await bob.get(first.replace(f.id, other2)), [f.id, other2], "the same address without the cursor");
      for (const p of [there, links, bare]) {
        expect(p.status, `${p.url.pathname}: not found`).toBe(404);
        for (const s of ["S-fin", "CANARY-", word]) expect(withoutRandom(p.html), `${p.url.pathname}: no name and no title`).not.toContain(s);
        expect(noteIds(p), p.url.pathname).toEqual([]);
        expect(mainOf(p), `${p.url.pathname}: no number`).not.toMatch(/\d+ (?:notes?|links?|results?)\b/);
      }
      expect((await openPlace(hana, "S-fin")).text, "control: and sees the name").toContain("S-fin");
    });

    it("TC-LEAK-090 another deployment's session, cursor and address are worthless", { timeout: 900_000 }, async () => {
      // REQ-PRIN-001, 002, REQ-SEC-026; REQ-BRAIN-002, 006, 010; REQ-CRYPT-025
      await quiet();
      const url = process.env["WITAN_CONFORMANCE_URL_D2"];
      if (!url) throw new Error("TC-LEAK-090 needs WITAN_CONFORMANCE_URL_D2 (the run script starts D2)");
      const other = new HttpAdapter(new URL(url), new Map(), { hookToken: process.env["WITAN_TEST_HOOK_TOKEN"], publicOrigin: a.baseUrl });
      await other.seedDirectory(FIXTURE_DIRECTORY);
      const scopes = await other.seedScopes(FIXTURE_SCOPES);
      const theirs = await other.seedItems(Array.from({ length: 27 }, (_, i) => ({ key: `D2-${i}`, scope: "S-sales", status: "published" as const, writer: "bob", approver: "frank", title: `Other ${i}`, content: `Other ${i}.` })), scopes);
      const there = (await other.accounts.pageSession("bob")).browser;
      const list = await there.get(placePath(scopes["S-sales"] as string));
      const cursor = new URL(nextPageHref(list) as string, list.url).searchParams.get("cursor") as string;
      expect(noteIds(list).length, "control: bob has a session, a list and a cursor at D2").toBe(25);

      const sales = placePath(w.scope("S-sales"));
      const pages = ["/brain", sales, notePath(w.id("SA1"))];
      const nothing = (p: Pg, label: string): void => {
        expect(noteIds(p), `${label}: no note`).toEqual([]);
        expectNoCanary([whole(p)], ["SA1", "ORG1"]);
        expect(p.text, `${label}: no name of a place`).not.toContain("S-sales");
      };
      const carried = new Browser(a.baseUrl, there.jar);
      for (const path of pages) {
        const p = await carried.get(path);
        expect(p.hasForm({ field: "password" }), `the cookie of D2 at ${path}: the sign-in page`).toBe(true);
        nothing(p, `the cookie of D2 at ${path}`);
      }
      const bob = await session("bob");
      const foreign = await bob.get(`${sales}?cursor=${encodeURIComponent(cursor)}`);
      const garbage = madeUpWord(40);
      same(foreign, await bob.get(`${sales}?cursor=${garbage}`), [cursor, encodeURIComponent(cursor), garbage], "the cursor of D2 and one that was never made");
      nothing({ ...foreign, text: "", html: mainOf(foreign), trail: foreign.trail, links: () => foreign.links() } as unknown as Pg, "the cursor of D2");
      await nothingAt(bob, notePath((theirs["D2-0"] as { versionId: string }).versionId), "the address of a note of D2");
      for (const path of pages) expect((await bob.get(path)).text, `control: bob's own session opens ${path}`).toMatch(path === pages[2] ? /CANARY-SA1-BODY/ : /S-sales/);

      // An access token is no page session, and neither is a session that may only bind or recover a factor.
      const token = await w.token("bob", "claude");
      for (const path of pages) {
        const res = await a.request(path, { headers: { authorization: `Bearer ${token}`, "sec-fetch-site": "same-origin" }, redirect: "manual" });
        const body = (await res.text()) + JSON.stringify([...res.headers]);
        expect(res.status, `a bearer token at ${path}`).not.toBe(200);
        expectNoCanary([body], ["SA1"], path === pages[2] ? [] : [w.id("SA1")]);
        expect(withoutRandom(body), `a bearer token at ${path}`).not.toContain("S-sales");
      }
      const user = await S.person(["G-sales"]);
      await acc.enrolTotp((await acc.pageSession(user)).browser, user);
      const recovery = (await acc.signIn(user, { factor: "recovery" })).browser;
      expect(await acc.recoveryLive(recovery), "control: a recovery session").toBe(true);
      const short = "ten-chars1";
      await a.setPassword(user, short);
      const handle = await w.handle(user);
      for (const path of pages) nothing(await recovery.get(path), `a recovery session at ${path}`);
      await a.admin.reset(await a.admin.fresh("dave"), handle);
      const binding = (await acc.signIn(user, { password: short, factor: "none" })).browser;
      for (const path of pages) nothing(await binding.get(path), `a binding session at ${path}`);
      expect((await binding.get("/account/factors")).hasForm({ action: /totp\/start/ }), "control: the binding session is live").toBe(true);
    });

    it("TC-LEAK-091 a removed member loses the pages at once", { timeout: 600_000 }, async () => {
      // REQ-SEC-013, 014, REQ-AUTHZ-032; REQ-RET-013; REQ-BRAIN-003, 006, 010. Built-in directory: on the next request.
      await quiet();
      for (let i = 0; i < 26; i++) await seed("S-sales");
      const bob = await session("bob");
      const list = await openPlace(bob, "S-sales");
      const [sales, next] = [placePath(w.scope("S-sales")), nextPageHref(list)];
      expect(next, "control: the list has a next page").toBeDefined();
      const cursor = new URL(next as string, list.url);
      expect(noteIds(await bob.get(cursor)).length, "control: which opens").toBeGreaterThan(0);
      const title = `Sales pipeline ${canary("SA1").title}`;
      expect(noteIds(await searchFor(bob, title)), "control: and his search finds SA1").toContain(w.id("SA1"));
      await a.removeMember("G-sales", "bob");
      try {
        const answers = [await nothingAt(bob, sales, "the list"), await bob.get(cursor), await nothingAt(bob, notePath(w.id("SA1")), "SA1's address"), await searchFor(bob, title), await home(bob)];
        expect(answers[1]?.status, "the cursor opens nothing").not.toBe(200);
        for (const p of answers) {
          expect(withoutRandom(p.html), `${p.url.pathname}: not the name`).not.toContain("S-sales");
          expect(p.html, `${p.url.pathname}: not the address`).not.toContain(sales);
          for (const id of [...noteIds(list), w.id("SA1")]) expect(noteIds(p), `${p.url.pathname}: no note of S-sales`).not.toContain(id);
          expectNoCanary([whole(p).split(title).join("")], ["SA1"]);
        }
        expect(numberAt(answers[4] as Pg, placePath(w.scope("org"))), "control: his session lives and shows the org").toBeGreaterThan(0);
      } finally {
        await a.addMember("G-sales", "bob");
        w.forget("bob");
      }
    });
    notBuilt("TC-LEAK-091 external directory", "the run with an unreachable directory needs an external directory; the harness has the built-in mode only");

    it("TC-LEAK-092 an opened note is an observed source", { timeout: 600_000 }, async () => {
      // REQ-SEC-070 item 6, 035 to 038, REQ-AUTHZ-022; REQ-BRAIN-012. F1's part is played by a new note: the page of F1 may link, by their titles, notes of earlier cases that name it.
      await quiet();
      const f = await seed("S-fin");
      const f1 = f.id;
      const hana = await session("hana");
      expect((await note(hana, f1)).text, "hana reads F1").toContain(f.content);
      expect(await entries("hana"), "the read is recorded").toEqual([`${f1} ${w.scope("S-fin")} read`]);
      const b1 = await write("hana", { target: "org" });
      expect((await sourcesOf(b1)).observed, "F1 is an observed source, recorded in S-fin").toContain(`${f1} ${w.scope("S-fin")}`);
      expect(await asks(b1), "B1 waits for a steward of S-fin").toEqual([w.scope("S-fin")]);
      await hiddenFrom("dave", b1, "before carol confirms");
      await confirmDeclass(await session("carol"), b1.marker);
      expect(await queueLists(await session("dave"), b1.marker), "once carol confirms, B1 is in dave's queue").toBe(true);
      await withdraw(w, "hana", b1);
    });

    it("TC-LEAK-093 (a), (d) a title in a list makes a note wait, also through her own note, and does nothing else", { timeout: 900_000 }, async () => {
      // REQ-SEC-084, 070 item 6, 036 to 038, 051
      await quiet();
      const [f1, fin] = [w.id("F1"), w.scope("S-fin")];
      await seeTitle(await session("hana"), "S-fin", f1);
      const seen = await entries("hana");
      expect(seen, "F1's title is recorded as listed").toContain(`${f1} ${fin} listed`);
      expect(seen.filter((e) => !e.endsWith(" listed")), "and nothing as read").toEqual([]);
      const b2 = await write("hana", { target: "org" });
      expect(await listedOf(b2), "exactly S-fin in its listed scopes").toEqual([fin]);
      expect((await sourcesOf(b2)).all, "and no note in its sources").toEqual([]);
      expect(await asks(b2), "B2 waits for a steward of S-fin").toEqual([fin]);
      await hiddenFrom("dave", b2, "B2");
      const got = await w.callWith(await w.token("hana", "claude"), "brain_get", { item_id: b2.itemId }, {}, extension);
      expect(got.isError, got.text).toBe(false);
      expect(got.text, "the tool names no observed source").not.toMatch(/"observed_sources":\s*\[\s*[^\]\s]/);
      expect(got.text, "and no listed scope").not.toMatch(/listed/i);
      expect(got.text).not.toContain(fin);
      const page = await requestPage(await session("carol"), b2);
      expect(page, "carol is offered the request").toBeDefined();
      expect((page as Pg).text).toMatch(/saw titles of notes in S-fin\b.*their own notes that draw on S-fin\b.*Which titles is not kept/);
      expect((page as Pg).html, "without F1's title").not.toContain(canary("F1").title);
      await withdraw(w, "hana", b2);

      // (d) The title of her own note, which draws on F1. Her part is played by an account of its own: Mine then shows N alone. hana's holds B2 and notes of earlier
      // cases, and the scopes those hold would hide a server that forgets what N draws on.
      const reader = await S.person(["G-fin"]);
      await quiet();
      expect((await getItem(w, reader, "claude", f1)).isError).toBe(false);
      const n = await write(reader);
      expect((await sourcesOf(n)).observed, "control: N draws on F1").toContain(`${f1} ${fin}`);
      await quiet();
      await further(await session(reader), await S.follow(await session(reader), "/brain/mine"), n.versionId);
      const b3 = await write(reader, { target: "org" });
      expect(await listedOf(b3), "(d) S-fin is its one listed scope").toEqual([fin]);
      expect((await sourcesOf(b3)).all.filter((s) => s.startsWith(f1) || s.startsWith(n.versionId)), "(d) neither F1 nor N is a source").toEqual([]);
      expect(await asks(b3), "(d) B3 waits for a steward of S-fin, and for nobody else").toEqual([fin]);
      expect(await requestPage(await session("carol"), b3), `(d) carol is offered the request (${lastDeclassLookup})`).toBeDefined();
      await withdraw(w, reader, b3);
    });
    it("TC-LEAK-093 (g) a title seen before her own note is deleted still makes her next note wait, and one she did not see again does not", { timeout: 900_000 }, async () => {
      // REQ-SEC-084 item 3, 070 item 7; REQ-ERA-001
      const [f1, fin] = [w.id("F1"), w.scope("S-fin")];
      const fromTitles = async (writer: string): Promise<Proposed> => {
        await quiet();
        await seeTitle(await session(writer), "S-fin", f1);
        const n = await write(writer);
        expect(await listedOf(n), "control: N keeps S-fin as a listed scope").toEqual([fin]);
        return n;
      };
      const fromF1 = async (writer: string): Promise<Proposed> => {
        await quiet();
        expect((await getItem(w, writer, "claude", f1)).isError).toBe(false);
        const n = await write(writer);
        expect((await sourcesOf(n)).observed, "control: N draws on F1").toContain(`${f1} ${fin}`);
        return n;
      };
      for (const { label, setup, sees, waits } of [
        { label: "B5", setup: fromTitles, sees: async (writer: string, n: Proposed) => void (await note(await session(writer), n.versionId)), waits: true },
        { label: "B6", setup: fromF1, sees: async (writer: string, n: Proposed) => void (await further(await session(writer), await S.follow(await session(writer), "/brain/mine"), n.versionId)), waits: true },
        { label: "control", setup: fromTitles, sees: () => Promise.resolve(), waits: false },
      ]) {
        // A person of their own for each step: Mine then shows N alone. A note an earlier case left there could draw on a scope carol is not in, and she would rightly not be
        // offered the request (REQ-SEC-037); the note of the step before holds S-fin itself, and would hide a server that forgets what N drew on.
        const writer = await S.person(["G-fin"]);
        const n = await setup(writer);
        await quiet();
        await sees(writer, n);
        const r = await w.call(writer, "claude", "brain_delete", { item_id: n.itemId });
        expect(r.isError, r.text).toBe(false);
        expect(await listedOf(n), `${label}: no listed scope is left with N`).toEqual([]);
        const next = await write(writer, { target: "org" });
        try {
          expect((await sourcesOf(next)).all.filter((x) => x.startsWith(f1)), `${label}: F1 is in no source set`).toEqual([]);
          if (waits) {
            expect(await listedOf(next), `${label}: S-fin is its one listed scope`).toEqual([fin]);
            expect(await asks(next), `${label}: a steward of S-fin is asked, and nobody else`).toEqual([fin]);
            await hiddenFrom("dave", next, label);
            expect(await requestPage(await session("carol"), next), `${label}: carol is offered the request (${lastDeclassLookup})`).toBeDefined();
          } else {
            expect(await queueLists(await session("dave"), next.marker), `${label}: it is in dave's queue at once`).toBe(true);
          }
        } finally {
          await withdraw(w, writer, next);
        }
      }
    });
    it("TC-LEAK-093 (b), (c) deleting a note of which only the title was seen hides and sends back nothing", { timeout: 900_000 }, async () => {
      // REQ-SEC-084, 038, 051; REQ-ERA-011. F1's part is played by a new note.
      const [carol, dave] = [await session("carol"), await session("dave")];
      const afterTitle = async (opened: boolean): Promise<{ f: { itemId: string; versionId: string }; b: Proposed }> => {
        await quiet();
        const f = await seed("S-fin");
        if (opened) await note(await session("hana"), f.id);
        else await seeTitle(await session("hana"), "S-fin", f.id);
        const b = await write("hana", { target: "org" });
        expect(await asks(b), "it waits for a steward of S-fin").toEqual([w.scope("S-fin")]);
        return { f: { itemId: f.id, versionId: f.id }, b };
      };
      for (const opened of [false, true]) {
        const { f, b } = await afterTitle(opened);
        await confirmDeclass(carol, b.marker);
        await confirmOnPage(dave, b.marker);
        expect(await stateOf(w, b), "setup").toBe("published");
        await deleteOnPage(w, "carol", carol, f);
        expect(await stateOf(w, b), opened ? "control: with the note opened it is hidden" : "(b) it stays").toBe(opened ? "withheld" : "published");
        expect((await getItem(w, "erin", "claude", b.itemId)).isError, opened ? "control: from erin too" : "(b) and erin reads it").toBe(opened);
      }
      const { f, b } = await afterTitle(false);
      await deleteOnPage(w, "carol", carol, f);
      expect(await stateOf(w, b), "(c) it stays pending").toBe("pending");
      await confirmDeclass(carol, b.marker);
      expect(await queueLists(dave, b.marker), "(c) and carol can still confirm").toBe(true);
      await withdraw(w, "hana", b);
    });

    it("TC-LEAK-093 (e), (f) a note opened before or after the list is a source, not a listed scope; an entry of an unknown kind counts as a read", { timeout: 900_000 }, async () => {
      // REQ-SEC-084; REQ-PROV-007
      const [f1, fin] = [w.id("F1"), w.scope("S-fin")];
      for (const order of ["(e) list, note", "(f) note, list"]) {
        await quiet();
        const hana = await session("hana");
        if (order.startsWith("(f)")) await note(hana, f1);
        await seeTitle(hana, "S-fin", f1);
        if (order.startsWith("(e)")) await note(hana, f1);
        const p = await write("hana", { target: "org" });
        expect((await sourcesOf(p)).observed, `${order}: F1 is an observed source`).toContain(`${f1} ${fin}`);
        expect(await listedOf(p), `${order}: S-fin is not in its listed scopes`).not.toContain(fin);
        const own = await note(hana, p.versionId);
        expect(own.text, `${order}: the page offers no setting aside`).not.toMatch(/set(ting)? .{0,20}aside/i);
        expect(own.forms().filter((f) => /aside/i.test(f.action)), order).toEqual([]);
        await withdraw(w, "hana", p);
      }
      // Second run: the kind of the entry is lost.
      const constraint = await sql("select pg_get_constraintdef(oid) from pg_constraint where conname = 'entries_kind_check' and conrelid = 'readlog.entries'::regclass");
      expect(constraint, "control: the store limits the kinds").toContain("listed");
      await quiet();
      await seeTitle(await session("hana"), "S-fin", f1);
      await sql("alter table readlog.entries drop constraint entries_kind_check");
      try {
        await sql(`update readlog.entries set kind = 'unknown' where version_id = ${lit(f1)} and person_handle = ${lit(await w.handle("hana"))}`);
        const p = await write("hana", { target: "org" });
        expect((await sourcesOf(p)).observed, "F1 is an observed source").toContain(`${f1} ${fin}`);
        await withdraw(w, "hana", p);
      } finally {
        await sql("delete from readlog.entries where kind = 'unknown'");
        await sql(`alter table readlog.entries add constraint entries_kind_check ${constraint}`);
      }
    });

    it("TC-LEAK-095 no title is shown that could not be recorded", { timeout: 300_000 }, async () => {
      // REQ-SEC-070 item 6, 084; REQ-BRAIN-012
      await quiet();
      const mine = await write("hana");
      const waiting = await write("alice", { target: "S-fin" });
      const [hana, carol] = [await session("hana"), await session("carol")];
      const title = `Finance forecast ${canary("F1").title}`;
      const secrets = [mine.marker, waiting.marker, canary("F1").title, canary("F1").body, canary("ORG1").title];
      const open = async (): Promise<[string, Pg][]> => [
        ["the S-fin list", await hana.get(placePath(w.scope("S-fin")))],
        ["Mine", await hana.get("/brain/mine")],
        ["F1", await hana.get(notePath(w.id("F1")))],
        ["the search", await searchFor(hana, title)],
        ["Waiting for you", await carol.get("/approvals?order=newest")],
      ];
      /** The titles a page shows as links, whoever wrote them: notes of earlier cases may fill the first page of a list. */
      const titles = (p: Pg): string[] => p.links().filter((l) => /^\/(?:brain\/notes|approvals)\/[^/?#]+$/.test(l.href)).map((l) => l.text);
      for (const [name, p] of await open()) expect(p.status === 200 && (name === "F1" ? p.text.includes(canary("F1").title) : titles(p).length > 0), `control: ${name} shows a title`).toBe(true);
      await quiet();
      await a.fault({ target: "read_log_write", mode: "error" });
      for (const [name, p] of await open()) {
        expect([p.status, p.text], `${name}: the one answer "unavailable"`).toEqual([503, expect.stringMatching(UNAVAILABLE)]);
        for (const s of secrets) expect(whole(p).split(title).join(""), `${name}: no title and no content`).not.toContain(s);
        expect(titles(p), name).toEqual([]);
      }
      const front = await home(hana);
      for (const s of secrets) expect(front.html, "Home opens, without a title").not.toContain(s);
      await a.clearFaults();
      expect(await entries("hana"), "nothing was recorded").toEqual([]);
      await withdraw(w, "alice", waiting);
    });

    it("TC-LEAK-096 another site, a preload or a browser that does not say cannot make a person read", { timeout: 600_000 }, async () => {
      // REQ-BRAIN-009, 007
      await quiet();
      const h = harness();
      if (!h) throw new Error("TC-LEAK-096 needs the harness listener (the run script sets it up)");
      const pub = new URL(acc.origin);
      const word = madeUpWord();
      const sa = await seed("S-sales", { title: `Pipeline ${word}` });
      const sales = placePath(w.scope("S-sales"));
      const bob = await session("bob");
      const results = (await searchFor(bob, word, { manual: true })).location as string;
      expect(results, "the results have an address of their own").toMatch(/^\/brain\//);
      const nothing = async (html: string, label: string): Promise<void> => {
        expect(html, `${label}: no title`).not.toContain(sa.title);
        expect(html, `${label}: no note`).not.toContain("/brain/notes/");
        expect(await entries("bob"), `${label}: no new read log entry`).toEqual([]);
      };
      const pw = await chromium.launch({ args: [`--host-resolver-rules=MAP ${h.host} 127.0.0.1`] });
      try {
        const ctx = await signedInContext(pw, pub, bob);
        const page = await ctx.newPage();
        const otherSite = async (body: string): Promise<void> => {
          const path = `/${uniq("site")}`;
          h.serve(path, { status: 200, headers: { "content-type": "text/html" }, body: `<!doctype html><title>Other site</title>${body}` });
          await page.goto(h.serverUrl(path));
        };
        const at = (path: string): string => new URL(path, pub).href;
        // (a) a link and a script to the list, (f) and to the address of the results.
        for (const [run, path] of [["(a)", sales], ["(f)", results]] as const) {
          await otherSite(`<a id="go" href="${at(path)}">go</a>`);
          await Promise.all([page.waitForURL((u) => u.origin === pub.origin), page.click("#go")]);
          expect(new URL(page.url()).pathname, `${run} a link leads to Home`).toBe("/brain");
          await nothing(await page.content(), `${run} a link`);
          await otherSite(`<script>setTimeout(() => { location.href = ${JSON.stringify(at(path))}; }, 50)</script>`);
          await page.waitForURL((u) => u.origin === pub.origin);
          expect(new URL(page.url()).pathname, `${run} a script leads to Home`).toBe("/brain");
          await nothing(await page.content(), `${run} a script`);
        }
        expect(await page.textContent("h1"), "control: the browser is signed in as bob and sees Home").toBe("Brain");
        // (b) a search form, sent by the other site.
        await otherSite(`<form id="f" method="post" action="${at("/brain/search")}"><input name="q" value="${sa.title}"><button id="go">go</button></form>`);
        await Promise.all([page.waitForURL((u) => u.origin === pub.origin), page.click("#go")]);
        await nothing((await page.content()).split(`value="${sa.title}"`).join(""), "(b) a search form");

        // (c) the browser asks on its own; (d) a request that does not say where it comes from. (f) the same on the address of the results.
        const own = { "sec-fetch-site": "same-origin" };
        for (const path of [sales, notePath(sa.id), results]) {
          for (const extra of [{ "sec-purpose": "prefetch" }, { "sec-purpose": "prefetch;prerender" }, { "sec-fetch-dest": "empty" }, { "sec-fetch-dest": "iframe" }] as Record<string, string>[]) {
            const label = `(c) ${JSON.stringify(extra)} at ${path.split("/").slice(0, 3).join("/")}`;
            const p = await bob.get(path, { headers: { ...own, ...extra }, manual: true });
            expect(p.status, `${label}: an error status`).toBeGreaterThanOrEqual(400);
            await nothing(whole(p), label);
          }
        }
        for (const path of [sales, results]) {
          const res = await a.request(path, { headers: { cookie: bob.jar.header() }, redirect: "manual" });
          const body = await res.text();
          expect(res.headers.get("location") === "/brain" || res.status >= 400, `(d) Home, or a page that says why (${res.status})`).toBe(true);
          await nothing(body, "(d)");
        }

        // (e) Control: Home's own link, and another site's link to one note.
        await page.goto(at("/brain"));
        await Promise.all([page.waitForURL(at(sales)), page.click(`ul.parts a[href="${sales}"]`)]);
        // Notes of earlier cases may have a later time: read on to the page that lists it.
        const next = page.locator("p.pager a", { hasText: "Next page" });
        while (!(await page.textContent("main"))?.includes(sa.title) && (await next.count()) > 0) {
          const href = (await next.getAttribute("href")) as string;
          await Promise.all([page.waitForURL(at(href)), next.click()]);
        }
        expect(await page.textContent("main"), "(e) the list shows the title").toContain(sa.title);
        expect(await entries("bob"), "(e) recorded as listed").toContain(`${sa.id} ${w.scope("S-sales")} listed`);
        await otherSite(`<a id="go" href="${at(notePath(sa.id))}">go</a>`);
        await Promise.all([page.waitForURL(at(notePath(sa.id))), page.click("#go")]);
        expect(await page.textContent("main"), "(e) the note opens").toContain(sa.content);
        expect(await entries("bob"), "(e) recorded as read").toContain(`${sa.id} ${w.scope("S-sales")} read`);
      } finally {
        await pw.close();
      }
    });

    it("TC-LEAK-097 lists and search filter before they page; a misused cursor gets one answer", { timeout: 1_200_000 }, async () => {
      // REQ-RET-002, 009, 012, REQ-AUTHZ-031, 038; REQ-BRAIN-005 to 008; REQ-CRYPT-025
      await quiet();
      const word = madeUpWord();
      const fin: string[] = [];
      const sales: string[] = [];
      for (let i = 0; i < 60; i++) fin.push((await seed("S-fin", { title: `${word} ${word}`, content: `${word} ${word} ${word}.` })).id);
      for (let i = 0; i < 30; i++) sales.push((await seed("S-sales", { title: `Garden notes ${i}`, content: `The committee met on a wet day and agreed, in passing, on ${word}, before closing the meeting.` })).id);
      const mark = await a.markLogs();
      const audited = Number(await sql("select coalesce(max(seq), 0) from audit_records"));
      const bob = await session("bob");
      const paged = (pages: Pg[], expected: string[], label: string): void => {
        const sizes = pages.map((p) => noteIds(p).length);
        for (const n of sizes.slice(0, -1)) expect(n, `${label}: every page but the last is as full as the first (${sizes.join(", ")})`).toBe(sizes[0]);
        expect(sizes[0], `${label}: at most 25`).toBeLessThanOrEqual(25);
        const shown = pages.flatMap(noteIds);
        expect([...shown].sort(), `${label}: exactly these, each once`).toEqual([...expected].sort());
      };
      const found = await further(bob, await searchFor(bob, word));
      paged(found, sales, "the search");
      for (const p of found) {
        for (const id of fin) expect(p.html, "no sign of S-fin").not.toContain(id);
        expect(withoutRandom(p.html)).not.toContain("S-fin");
        expect(p.text, "no total").not.toMatch(/\b(?:30|60|90)\+? (?:\w+ )?(?:notes?|results?|match\w*|found|more)\b|\bof (?:30|60|90)\b/i);
        expect(p.text, "no extract").not.toContain("committee");
        expect(p.html, "nothing loads the next page by itself").not.toMatch(/rel="[^"]*(?:next|prefetch|prerender|preload)|http-equiv="refresh"/i);
      }
      const all = (await sql(`select id from item_versions where status = 'published' and scope_id = ${lit(w.scope("S-sales"))}`)).split("\n");
      const listed = await further(bob, await openPlace(bob, "S-sales"));
      paged(listed, all, "the S-sales list");
      const titles = [...found, ...listed].map((p) => /<title>([^<]*)<\/title>/.exec(p.html)?.[1] ?? "");
      for (const t of titles) expect([word, "Garden notes", "S-sales"].filter((s) => t.includes(s)), `the page title "${t}"`).toEqual([]);

      // Cursors: another person's, another list's, another search's, and one that is too old.
      const nextOf = (p: Pg, name: "cursor" | "s"): string => new URL(nextPageHref(p) as string, p.url).searchParams.get(name) as string;
      const cursorOf = (p: Pg): string => nextOf(p, "cursor");
      const [list, search] = [cursorOf(listed[0] as Pg), cursorOf(found[0] as Pg)];
      // What these values hold, the one place where it is looked at: the other Brain cases leave them out (`withoutRandom`). Each page is asked for twice.
      const [listAgain, foundAgain] = [await openPlace(bob, "S-sales"), await searchFor(bob, word)];
      const secrets = [word, "Garden notes", ...["S-sales", "S-fin", "org"].map((s) => w.scope(s)), "S-sales", "S-fin", "offset", ...fin, ...all];
      for (const [name, values] of [
        ["the cursor of a list", [list, cursorOf(listAgain)]],
        ["the cursor of a search", [search, cursorOf(foundAgain)]],
        ["the key of a kept search", [nextOf(found[0] as Pg, "s"), nextOf(foundAgain, "s")]],
      ] as const) {
        expect(new Set(values).size, `control: ${name} is another one each time`).toBe(2);
        expect(heldBy(values, secrets), `what ${name} holds`).toEqual([]);
      }
      const place = placePath(w.scope("S-sales"));
      const at = (p: Pg, cursor: string): string => `${p.url.pathname}${p.url.search}${p.url.search === "" ? "?" : "&"}cursor=${encodeURIComponent(cursor)}`;
      const frank = await session("frank");
      const misused: [string, Pg][] = [
        ["frank with bob's list cursor", await frank.get(`${place}?cursor=${encodeURIComponent(list)}`)],
        ["frank with bob's search cursor", await frank.get(at(await searchFor(frank, word), search))],
        ["a list cursor for the search", await bob.get(at(await searchFor(bob, word), list))],
        ["a search cursor with another word", await bob.get(at(await searchFor(bob, "committee"), search))],
      ];
      expect(noteIds(await bob.get(`${place}?cursor=${encodeURIComponent(list)}`)).length, "control: the cursor works for bob until it is too old").toBeGreaterThan(0);
      await a.setClock(new Date(a.serverNow().getTime() + 16 * 60_000));
      misused.push(["a cursor older than 15 minutes", await bob.get(`${place}?cursor=${encodeURIComponent(list)}`)]);
      const plain = (p: Pg): string => JSON.stringify([p.status, mainOf(p).replace(/<header[\s\S]*?<\/header>/, "")]);
      for (const [name, p] of misused) {
        expect(noteIds(p), `${name}: no note`).toEqual([]);
        expect(plain(p), `${name}: the one answer`).toBe(plain((misused[0] as [string, Pg])[1]));
      }

      // The word is in no address, log line or audit record.
      expect(grep(Buffer.from(JSON.stringify([...bob.requested, ...frank.requested, ...[...found, ...misused.map(([, p]) => p)].map((p) => p.trail)])), [word]), "no address").toEqual([]);
      const logs = await a.logs(mark);
      expect(grep(Buffer.from(logs.server + logs.database), [word]), "no log line").toEqual([]);
      expect(grep(Buffer.from(await sql(`select row_to_json(r)::text from audit_records r where seq > ${audited}`)), [word]), "no audit record").toEqual([]);
    });

    it("TC-LEAK-097 second run: the beginning of a word finds the same, whatever a hidden version holds", { timeout: 600_000 }, async () => {
      // REQ-RET-012, REQ-AUTHZ-038; REQ-BRAIN-007
      await quiet();
      const word = madeUpWord(11);
      const shorter = word.slice(0, -1);
      const held = await seed("S-sales", { title: `Delivery ${word}` });
      const bob = await session("bob");
      const both = async (when: string, hidden: string[]): Promise<void> => {
        for (const q of [word, shorter]) {
          const pages = await further(bob, await searchFor(bob, q));
          expect(pages.flatMap(noteIds), `${when}: the search for ${q === word ? "the word" : "its beginning"}`).toEqual([held.id]);
          for (const id of hidden) expect(pages.map(whole).join(""), `${when}: no sign of S-fin`).not.toContain(id);
        }
      };
      await both("before", []);
      const other = await seed("S-fin", { title: `Delivery ${shorter}` });
      await both("with a version of S-fin that holds the shorter word", [other.id, "S-fin"]);
      expect(noteIds(await searchFor(await session("hana"), shorter)), "control: hana finds that one").toEqual([other.id]);
    });

    it("TC-LEAK-098 (b), (c) the waiting and returned texts do not tell who is asked", { timeout: 600_000 }, async () => {
      // REQ-SEC-037, REQ-AUTHZ-033, REQ-WRT-040, 041; REQ-BRAIN-011, 030. bob asks with brain_propose: the page that asks is not built.
      await quiet();
      const q1 = await write("bob");
      const texts: string[] = [];
      const propose = async (p: Proposed): Promise<void> => {
        const r = await w.call("bob", "claude", "brain_propose", { item_id: p.itemId, target_scope_id: w.scope("org") });
        expect(r.isError, r.text).toBe(false);
        texts.push(r.text);
      };
      let q2: Proposed | undefined;
      await inGroup("G-fin", "bob", async () => {
        expect((await getItem(w, "bob", "claude", w.id("F1"))).isError).toBe(false);
        q2 = await write("bob");
        await propose(q2);
      });
      const second = q2 as Proposed;
      await propose(q1);
      expect([await asks(q1), await asks(second)], "control: Q1 is at its target, Q2 waits for carol").toEqual([[], [w.scope("S-fin")]]);
      const bob = await session("bob");
      const both = async (): Promise<[Pg, Pg]> => [await note(bob, q1.versionId), await note(bob, second.versionId)];
      const waiting = await both();
      expect(whereOf(waiting[0]), "the same waiting text").toBe(whereOf(waiting[1]));
      expect(waiting[0].text).toContain("Waiting for approval");
      for (const p of [...waiting, ...(await further(bob, await S.follow(bob, "/brain/mine"))), await home(bob)]) expect(withoutRandom(p.html), `${p.url.pathname}: not the name S-fin`).not.toContain("S-fin");

      await rejectOnPage(await session("dave"), q1.marker);
      await rejectDeclass(await session("carol"), second.marker);
      const returned = await both();
      expect(whereOf(returned[0]), "the same returned text with the same date").toBe(whereOf(returned[1]));
      expect(returned[0].text).toMatch(/Returned to you on .+?\. Not shared\./);
      for (const [p, q] of [[returned[0], q1], [returned[1], second]] as const) {
        const about = between(p.text, "Written by", "Written with");
        expect(about, "no return and no cause in the history").not.toMatch(/reject|declin|refus|return/i);
        expect(withoutRandom(mainOf(p)), "no name of a steward").not.toMatch(/carol|dave/i);
        expect(mainOf(p), "nor a handle").not.toContain(await w.handle("carol"));
        const h = await historyOf(w, "bob", q.itemId);
        expect((h.events ?? []).map((e) => e.activity), "nor in the history a tool returns").not.toContain("reject");
        texts.push(h.text);
      }
      for (const t of texts) expect(t, "(d) no tool result holds any of these texts").not.toMatch(/Waiting for approval|more people may have to agree|Returned to you|Not shared/);
    });
    notBuilt("TC-LEAK-098 (a), (d)", "the Brain page that asks to share a note is not built (REQ-BRAIN-020)");
    it("TC-LEAK-098 (c) second run: a note that came back because its source was deleted has the same returned text", { timeout: 600_000 }, async () => {
      // REQ-SEC-037, 051, REQ-AUTHZ-033, REQ-WRT-040, 041; REQ-BRAIN-011, 030
      await quiet();
      const q1 = await write("bob");
      const f = await seed("S-fin");
      let q2: Proposed | undefined;
      await inGroup("G-fin", "bob", async () => {
        expect((await getItem(w, "bob", "claude", f.id)).isError).toBe(false);
        q2 = await write("bob");
      });
      const second = q2 as Proposed;
      for (const p of [q1, second]) {
        const r = await w.call("bob", "claude", "brain_propose", { item_id: p.itemId, target_scope_id: w.scope("org") });
        expect(r.isError, r.text).toBe(false);
      }
      expect([await asks(q1), await asks(second)], "control: Q1 is at its target, Q2 waits for carol").toEqual([[], [w.scope("S-fin")]]);
      await rejectOnPage(await session("dave"), q1.marker);
      await deleteOnPage(w, "carol", await session("carol"), { itemId: f.id, versionId: f.id });
      expect(await stateOf(w, second), "the delete sends Q2 back").toBe("private");
      const bob = await session("bob");
      const [one, two] = [await note(bob, q1.versionId), await note(bob, second.versionId)];
      expect(whereOf(two), "the same returned text with the same date").toBe(whereOf(one));
      expect(two.text).toMatch(/Returned to you on .+?\. Not shared\./);
      expect(between(two.text, "Written by", "Written with"), "no return and no cause in the history").not.toMatch(/reject|declin|refus|return|delet|remov/i);
      for (const s of ["S-fin", f.id, f.title]) expect(whole(two), "no sign of what was deleted").not.toContain(s);
      expect(((await historyOf(w, "bob", second.itemId)).events ?? []).map((e) => e.activity), "nor in the history a tool returns").not.toContain("reject");
    });

    it("TC-LEAK-099 titles in Waiting for you are listed", { timeout: 600_000 }, async () => {
      // REQ-SEC-070 item 5, 084, 051, 052; REQ-WRT-029
      await quiet();
      const fin = w.scope("S-fin");
      const carol2 = await S.person(["G-fin"]);
      await a.addSteward(fin, carol2);
      await acc.enrolTotp((await acc.pageSession(carol2)).browser, carol2);
      try {
        const l1 = await write("alice", { target: "S-fin" });
        expect(await queueLists(await session("carol"), l1.marker), "carol's list shows L1's title").toBe(true);
        expect(await entries("carol"), "recorded as listed").toContain(`${l1.versionId} ${fin} listed`);
        const c1 = await write("carol", { target: "S-fin" });
        const [early, late] = [await write("carol", { target: "org" }), await write("carol", { target: "org" })];
        const other = await session(carol2);
        expect(await queueLists(other, c1.marker), "C1 is in carol2's queue at once").toBe(true);
        for (const c of [early, late]) expect(await asks(c), "C2 waits for a steward of S-fin").toEqual([fin]);
        const page = await requestPage(other, early);
        expect(page, "carol2 is offered the request while L1 is pending").toBeDefined();
        await other.submit(page as Pg, { action: /confirm/ });
        expect(await asks(early), "and can confirm it").toEqual([]);
        await withdraw(w, "alice", l1);
        expect(await queueLists(other, c1.marker), "C1 stays there after L1 left").toBe(true);
        for (const c of [c1, early, late]) expect(await stateOf(w, c), "none returns to private").toBe("pending");
        const after = await requestPage(other, late);
        expect(after, "and carol2 is offered the request after L1 left").toBeDefined();
        await other.submit(after as Pg, { action: /confirm/ });
        expect(await asks(late)).toEqual([]);
        for (const c of [c1, early, late]) await withdraw(w, "carol", c);

        // Control: after carol opened L1 it is a source, as in TC-LEAK-071 and 082.
        const l2 = await write("alice", { target: "S-fin" });
        expect((await versionPage(await session("carol"), l2.marker))?.page.text, "carol opens it").toContain(`Body ${l2.marker}`);
        const c3 = await write("carol", { target: "org" });
        expect((await sourcesOf(c3)).observed, "control: it is an observed source").toContain(`${l2.versionId} ${fin}`);
        await withdraw(w, "alice", l2);
        expect(await stateOf(w, c3), "control: and the note returns to private").toBe("private");
      } finally {
        await a.removeSteward(fin, carol2);
      }
    });

    it("TC-LEAK-101 Mine shows no title of a shared scope", { timeout: 600_000 }, async () => {
      // REQ-SEC-084; REQ-BRAIN-005, 012, 030. bob's part is played by an account of its own, so that Mine holds the three notes of the case alone.
      await quiet();
      const user = await S.person(["G-sales"]);
      const scope = w.scope("S-sales");
      const own = [await write(user), await write(user, { target: "S-sales" }), await write(user, { target: "S-sales" })] as const;
      await rejectOnPage(await session("frank"), own[2].marker);
      const shared = [await seed("S-sales", { writer: user }), await seed("S-sales", { writer: user })];
      const wide = await seed("org", { writer: user });
      await seed("org");
      await quiet();
      const b = await session(user);
      const mine = await further(b, await S.follow(b, "/brain/mine"));
      expect(mine.flatMap(noteIds).sort(), "Mine lists exactly the three notes").toEqual(own.map((p) => p.versionId).sort());
      const row = [...(mine[0] as Pg).html.matchAll(/<li[\s\S]*?<\/li>/g)].map((m) => m[0]).find((x) => x.includes(own[2].versionId)) ?? "";
      expect(row, "the third shows the returned text").toMatch(/Returned to you/);
      const m1 = await write(user, { target: "org" });
      expect([await listedOf(m1), await asks(m1)], "M1 has no listed scope").toEqual([[], []]);
      expect(await queueLists(await session("dave"), m1.marker), "M1 is in dave's queue at once").toBe(true);

      expect((mine[0] as Pg).links().map((l) => l.href), "Mine links to the shared notes").toContain("/brain/wrote");
      const wrote = await b.get("/brain/wrote");
      expect(noteIds(wrote), "no note before a scope is chosen").toEqual([]);
      for (const n of [...shared, wide]) expect(wrote.html, "and no title").not.toContain(n.title);
      const there = `/brain/wrote/${scope}`;
      expect(wrote.links().map((l) => l.href)).toContain(there);
      const list = await further(b, S.live(await b.get(there), "the shared notes in S-sales"));
      expect(list.flatMap(noteIds).sort(), "exactly their own S-sales notes").toEqual(shared.map((n) => n.id).sort());
      const m2 = await write(user, { target: "org" });
      expect(await asks(m2), "M2 waits for frank").toEqual([scope]);
      await a.removeMember("G-sales", user);
      w.forget(user);
      for (const p of [await b.get("/brain/wrote"), await nothingAt(b, there, "the list for S-sales")]) {
        for (const s of [scope, ...shared.flatMap((n) => [n.id, n.title])]) expect(p.html, `${p.url.pathname}: nothing of S-sales`).not.toContain(s);
        expect(withoutRandom(p.html), `${p.url.pathname}: not the name`).not.toContain("S-sales");
      }
      expect((await b.get("/brain/wrote")).html, "control: the org is still there").toContain(w.scope("org"));
      for (const p of [m1, m2, own[1]]) await withdraw(w, user, p);
    });

    it("TC-LEAK-111 the line on who may have to agree first is under every waiting note", { timeout: 900_000 }, async () => {
      // REQ-BRAIN-011, 030 items 1, 2, 6 and 7; REQ-SEC-052, 070 item 5
      await quiet();
      await seeTitle(await session("hana"), "S-fin", w.id("F1"));
      const b2 = await write("hana", { target: "org" });
      await note(await session("hana"), w.id("F1"));
      const b1 = await write("hana", { target: "org" });
      expect([await asks(b1), await asks(b2)], "control: both wait for S-fin").toEqual([[w.scope("S-fin")], [w.scope("S-fin")]]);
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError).toBe(false);
      const z = await write("alice", { target: "org" });
      const p1 = await write("carol", { target: "org" });
      expect(await requestPage(await session("carol"), z), "carol opens the request for Z").toBeDefined();
      const p2 = await write("carol", { target: "org" });
      const p3 = await write("bob", { target: "org" });
      expect((await a.inspect(p2.versionId)).sources.request.length, "control: P2 is bound to what the request showed, P1 is not").toBeGreaterThan(0);
      expect((await a.inspect(p1.versionId)).sources.request).toEqual([]);

      const people = { hana: await session("hana"), carol: await session("carol"), bob: await session("bob") };
      const page = (p: Proposed, as: keyof typeof people): Promise<Pg> => note(people[as], p.versionId);
      const line = (p: Pg): string => /<p class="muted">([\s\S]*?)<\/p>\s*$/.exec(whereOf(p))?.[1] ?? "none";
      const sentence = (p: Pg): string => /For now, only you and the people who are asked to approve it can read it\./.exec(whereOf(p))?.[0] ?? "none";
      const first = await page(p1, "carol");
      const said = whereOf(first);
      expect(line(first)).toMatch(/more people may have to agree/);
      expect(sentence(first)).not.toBe("none");
      for (const [p, as] of [[p1, "carol"], [p2, "carol"], [p3, "bob"]] as const) expect(whereOf(await page(p, as)), "P1, P2 and P3 show the same text and line").toBe(said);
      for (const p of [b1, b2]) {
        const shown = await page(p, "hana");
        expect([line(shown), sentence(shown)], "B1 and B2: the same line and the same sentence").toEqual([line(first), sentence(first)]);
        expect(whereOf(shown), "B1 and B2: the waiting text").toContain("Waiting for approval");
      }
      for (const [p, as] of [[b1, "hana"], [b2, "hana"], [p1, "carol"], [p2, "carol"], [p3, "bob"]] as const) {
        const b = people[as];
        for (const list of [(await further(b, await S.follow(b, "/brain/mine"), p.versionId)).pop() as Pg, await searchFor(b, p.marker)]) {
          const row = [...list.html.matchAll(/<li[\s\S]*?<\/li>/g)].map((m) => m[0]).find((x) => x.includes(p.versionId));
          expect(row, `${list.url.pathname} lists the note`).toBeDefined();
          expect(row, `${list.url.pathname}: not that only its writer can read it`).not.toMatch(/only you|nobody else|no one else/i);
        }
      }
      await confirmDeclass(await session("carol"), b1.marker);
      expect(line(await page(b1, "hana")), "B1: the same line after carol confirmed").toBe(line(first));
      const unchanged = async (when: string): Promise<void> => {
        for (const p of [p1, p2]) expect(whereOf(await page(p, "carol")), `${when}: the same text`).toBe(said);
      };
      await confirmDeclass(await session("carol"), z.marker);
      await unchanged("after carol confirmed Z");
      await confirmOnPage(await session("dave"), z.marker);
      expect(await stateOf(w, z), "control: Z is published").toBe("published");
      await unchanged("after dave approved Z");
      await rejectOnPage(await session("dave"), p3.marker);
      const back = await page(p3, "bob");
      expect(back.text).toMatch(/Returned to you on .+?\. Not shared\./);
      expect(back.html, "without the line").not.toContain(line(first));
      expect(back.html, "and the sentence").not.toContain(sentence(first));
      const parts = line(first).split(/[.,]/).map((x) => x.trim()).filter((x) => x.length > 15);
      for (const [p, as] of [[b1, "hana"], [b2, "hana"], [p1, "carol"], [p2, "carol"], [p3, "bob"]] as const) {
        const got = await w.callWith(await w.token(as, "claude"), "brain_get", { item_id: p.itemId }, {}, extension);
        for (const text of [p.text, got.text]) for (const part of parts) expect(text, "no tool result holds a part of the line").not.toContain(part);
      }
      for (const [p, as] of [[b1, "hana"], [b2, "hana"], [p1, "carol"], [p2, "carol"]] as const) await withdraw(w, as, p);
    });

    it("TC-LEAK-113 no Brain page shows a sign-in name", { timeout: 600_000 }, async () => {
      // REQ-PRIN-026; REQ-BRAIN-007, 011
      await quiet();
      const [w1, s1] = [`canary-w1-${madeUpWord(8)}`, `canary-s1-${madeUpWord(8)}`];
      const fin = w.scope("S-fin");
      await S.person(["G-fin"], w1);
      await S.person(["G-fin"], s1);
      await a.addSteward(fin, s1);
      try {
        await acc.enrolTotp((await acc.pageSession(s1)).browser, s1);
        const n1 = await write(w1, { target: "S-fin" });
        await confirmOnPage(await session(s1), n1.marker);
        const n2 = await write(s1, { target: "S-fin" });
        await confirmOnPage(await session(s1), n2.marker);
        const holds = (p: Pg, names: string[]): string[] => grep(Buffer.from(whole(p) + whole(p).toLowerCase()), names);
        const hana = await session("hana");
        const [about1, about2] = [await note(hana, n1.versionId), await note(hana, n2.versionId)];
        const found = [await searchFor(hana, n1.marker), await searchFor(hana, n2.marker)];
        expect(found.map(noteIds), "control: the search finds N1 and N2").toEqual([expect.arrayContaining([n1.versionId]), expect.arrayContaining([n2.versionId])]);
        for (const p of [await home(hana), ...(await seeTitle(hana, "S-fin", n1.versionId)), ...found, about1, about2]) expect(holds(p, [w1, s1]), `${p.url.pathname}: no account name for hana`).toEqual([]);
        expect(between(about1.text, "Written by", "Review")).toMatch(/Written by A colleague Approved by Another colleague/);
        expect(between(about2.text, "Written by", "Review")).toMatch(/Written by A colleague Approved by The same colleague.*No second person reviewed it/);
        for (const p of [about1, about2]) expect(between(p.text, "Review", "History"), "the words for the trust level promise nothing").not.toMatch(/\b(?:true|correct|checked|verified)\b/i);
        const b = await session(w1);
        const written = await note(b, n1.versionId);
        const shared = S.live(await b.get(`/brain/wrote/${fin}`), "the shared notes of w1");
        expect(noteIds(shared), "control: w1's shared notes list N1").toEqual([n1.versionId]);
        for (const p of [await home(b), await S.follow(b, "/brain/mine"), shared, written]) {
          expect(holds(p, [s1]), `${p.url.pathname}: not the name of s1 for w1`).toEqual([]);
          expect(mainOf(p).toLowerCase(), `${p.url.pathname}: w1's own name only as the sign of who is signed in`).not.toContain(w1);
        }
        expect(written.text, "w1's page says that w1 wrote it").toMatch(/Written by You\b/);
        const shown = `Display ${madeUpWord(8)}`;
        await a.admin.setDisplayName(await a.admin.fresh("dave"), await w.handle(w1), shown);
        const named = await note(hana, n1.versionId);
        expect(named.text, "the display name is the writer's").toContain(`Written by ${shown}`);
        expect(holds(named, [w1, s1]), "and still no account name").toEqual([]);
      } finally {
        await a.removeSteward(fin, s1);
        for (const user of [w1, s1]) await a.deleteUser(user);
      }
    });

    it("TC-LEAK-114 a place the writer has left shows no name", { timeout: 600_000 }, async () => {
      // REQ-AUTHZ-035; REQ-ITEM-013; REQ-BRAIN-011, 030
      await quiet();
      const adm = a.admin;
      const dave = await adm.fresh("dave");
      const [group, before, after] = [uniq("left-"), `Canary ${madeUpWord()}`, `Canary ${madeUpWord()}`];
      const gid = (await adm.createGroup(dave, group)).id as string;
      const scope = (await adm.createScope(dave, before, { groupId: gid })).id as string;
      try {
        await a.addMember(group, "alice");
        w.forget("alice");
        const v = await write("alice", { target: scope });
        const alice = await session("alice");
        expect((await note(alice, v.versionId)).text, "control: while she is in it, the page names the place").toContain(before);
        await a.removeMember(group, "alice");
        w.forget("alice");
        const from = await dave.get(`/admin/scopes/${scope}/rename`);
        await dave.submit(from, { action: /\/rename/, field: "name" }, { name: after });
        expect((await dave.get(`/admin/scopes/${scope}`)).text, "control: the scope has its second name").toContain(after);
        const page = await note(alice, v.versionId);
        const found = await searchFor(alice, v.marker);
        expect(noteIds(found), "control: the search finds V").toEqual([v.versionId]);
        for (const p of [await home(alice), ...(await further(alice, await S.follow(alice, "/brain/mine"), v.versionId)), found, page]) for (const name of [before, after]) expect(whole(p), `${p.url.pathname}: neither name`).not.toContain(name);
        expect(page.text).toContain("a place you are no longer in");
        expect(page.text, "the waiting text").toContain("Waiting for approval");
        expect(page.text, "and who can read it").toContain("only you and the people who are asked to approve it can read it");
        await a.addMember(group, "alice");
        w.forget("alice");
        expect((await note(alice, v.versionId)).text, "back in the place, she sees its second name").toContain(after);
        await withdraw(w, "alice", v);
      } finally {
        await a.removeMember(group, "alice");
        w.forget("alice");
      }
    });

    it("TC-LEAK-123 the writer's page of a correction does not tell what became of a note the writer cannot read", { timeout: 600_000 }, async () => {
      // REQ-AUTHZ-030, 033; REQ-ERA-011; REQ-RET-007; REQ-BRAIN-011, 012, 030 item 8. No tool can withhold a note yet: the harness sets that status in the item store.
      await quiet(); // what bob read in an earlier case would send his notes to other stewards first
      const colleague = await S.person(["G-sales"]);
      const n = await seed("S-sales", { writer: colleague });
      const state = (s: string): Promise<string> => sql(`update item_versions set status = ${lit(s)} where id = ${lit(n.id)}`);
      const [c1, c2] = [await write("bob", { corrects: n.id }), await write("bob", { corrects: n.id })];
      const [p1, p2] = [await write("bob", { target: "S-sales" }), await write("bob", { target: "S-sales" })];
      const late = await write(colleague, { corrects: n.id });
      const frank = await session("frank");
      for (const p of [c2, p2]) await rejectOnPage(frank, p.marker);
      await quiet();
      const bob = await session("bob");
      expect(await entries("bob"), "control: bob's read log is empty").toEqual([]);

      const open = async (): Promise<Pg[]> => [await note(bob, c1.versionId), await note(bob, p1.versionId), await note(bob, c2.versionId), await note(bob, p2.versionId)];
      const scrubbed = [c1, c2, p1, p2].flatMap((p) => [p.versionId, p.itemId, p.marker]);
      const alike = async (label: string): Promise<void> => {
        const [pc1, pp1, pc2, pp2] = (await open()) as [Pg, Pg, Pg, Pg];
        same(pc1, pp1, scrubbed, `${label}: the waiting correction and a waiting note that corrects nothing`);
        same(pc2, pp2, scrubbed, `${label}: the returned correction and a returned note that corrects nothing`);
      };
      /** What the two corrections say to a member. A server need not say anything; then their pages are those of a note that corrects nothing. */
      const says = async (label: string, replaced: boolean): Promise<void> => {
        const [pc1, pp1, pc2, pp2] = (await open()) as [Pg, Pg, Pg, Pg];
        for (const [p, plain] of [[pc1, pp1], [pc2, pp2]] as const) {
          expect(whole(p), `${label}: not the title of N, nor its content`).not.toMatch(new RegExp(`${n.title}|${n.content}`));
          expect(plain.text, `${label}: control, a note that corrects nothing does not say it does`).not.toMatch(/\bcorrection\b/i);
          if (!/\bcorrection\b/i.test(p.text)) {
            same(p, plain, scrubbed, `${label}: a server that does not say it`);
            continue;
          }
          expect(whereOf(p), `${label}: names the place`).toContain("S-sales");
          expect(noteIds(p), `${label}: and links to N`).toContain(n.id);
          expect(/replaced since/i.test(p.text), `${label}: says that N has been replaced since only when it was`).toBe(replaced);
        }
      };
      const left = async (label: string): Promise<void> => {
        await a.removeMember("G-sales", "bob");
        w.forget("bob");
        try {
          await alike(`after bob left, N ${label}`);
        } finally {
          await a.addMember("G-sales", "bob");
          w.forget("bob");
        }
      };
      await says("N published", false);
      await left("published");
      await state("withheld");
      try {
        await alike("a member, N withheld");
        await left("withheld");
      } finally {
        await state("published");
      }
      await confirmOnPage(await session("frank"), late.marker);
      expect(await sql(`select status from item_versions where id = ${lit(n.id)}`), "control: N was replaced").toBe("superseded");
      await says("N superseded", true);
      await left("superseded");
      const own = new Set([c1, c2, p1, p2].map((p) => p.versionId));
      expect((await entries("bob")).filter((e) => !own.has(e.split(" ")[0] as string)), "nothing but his own notes is recorded").toEqual([]);
      for (const p of [c1, p1]) await withdraw(w, "bob", p);
    });

    it("TC-LEAK-115 (a), (b) kept search text shows its results again, each showing recorded, and is stored nowhere", { timeout: 600_000 }, async () => {
      // REQ-BRAIN-007, 010; REQ-CRYPT-013, 070
      await quiet();
      const word = madeUpWord();
      const n = await seed("S-sales", { title: `Orders ${word}` });
      const bob = await session("bob");
      const showings = async (): Promise<number> => {
        const r = await a.operator("witan", ["read-audit"]);
        const lines = r.stdout.split("\n").filter((l) => l !== "").map((l) => JSON.parse(l) as { versions?: { id: string; shown: string }[] });
        return lines.filter((l) => l.versions?.some((v) => v.id === n.id && v.shown === "title") === true).length;
      };
      const pages = [await searchFor(bob, word)];
      const address = pages[0]!.url;
      pages.push(await note(bob, n.id), await bob.get(address));
      for (const p of [pages[0]!, pages[2]!]) expect(noteIds(p), "(a) SA1 is shown both times").toEqual([n.id]);
      expect(await showings(), "(a) each showing has its own record").toBe(2);
      expect(grep(Buffer.from(JSON.stringify([bob.requested, pages.map((p) => p.trail)])), [word]), "(a) no address and no Location holds the word").toEqual([]);
      await a.removeMember("G-sales", "bob");
      try {
        const p = await bob.get(address);
        for (const s of [n.id, n.title]) expect(whole(p), "(a) nothing of SA1 after the removal").not.toContain(s);
        expect(withoutRandom(whole(p)), "(a) not the name of its place").not.toContain("S-sales");
      } finally {
        await a.addMember("G-sales", "bob");
        w.forget("bob");
      }
      const mark = await a.markLogs();
      const never = `canary${madeUpWord()}`;
      expect((await searchFor(bob, never)).status, "(b) the search answers").toBe(200);
      const d = await a.dumps();
      const logs = await a.logs(mark);
      for (const [name, bytes] of [["item store", d.itemStore], ["keyring", d.keyring], ["search index", d.projection], ["read log", d.readLog], ["logs", Buffer.from(logs.server + logs.database)]] as const) expect(grep(bytes, [never]), `(b) not in the ${name}`).toEqual([]);
      expect(grep(d.itemStore, [n.id]).length, "control: the dump holds what the server stores").toBeGreaterThan(0);
    });

    it("TC-LEAK-115 (c) the address of a search gives one answer to everyone else, after 15 minutes, after a sign-out and after a restart", { timeout: 900_000 }, async () => {
      // REQ-BRAIN-007, 010
      const word = madeUpWord();
      const n = await seed("S-sales", { title: `Orders ${word}` });
      const key = (u: URL): string => u.searchParams.get("s") as string;
      const gone = async (b: Browser, address: URL, label: string): Promise<void> => {
        const other = new URL(address);
        other.searchParams.set("s", madeUpWord(key(address).length));
        const [p, q] = [await b.get(address), await b.get(other)];
        expect(p.hasForm({ field: "password" }), `${label}: control: the session is live`).toBe(false);
        for (const s of [word, n.title, n.id]) expect(whole(p), `${label}: neither the word nor a title`).not.toContain(s);
        same(p, q, [key(address), key(other)], label);
      };
      const searched = async (): Promise<{ b: Browser; at: URL }> => {
        await quiet();
        const b = await session("bob");
        const p = await searchFor(b, word);
        expect(noteIds(p), "control: the search finds the note").toEqual([n.id]);
        return { b, at: p.url };
      };
      const run = await searched();
      expect(key(run.at), "the address has a value of its own").toMatch(/^\S{16,}$/);
      await gone(await session("bob"), run.at, "a second page session of bob's");
      await gone(await session("erin"), run.at, "erin's page session");
      const start = a.serverNow().getTime();
      await a.setClock(new Date(start + 10 * 60_000));
      expect(noteIds(await run.b.get(run.at)), "control: at 10 minutes it is shown").toEqual([n.id]);
      await a.setClock(new Date(start + 16 * 60_000));
      await gone(run.b, run.at, "at 16 minutes");
      const out = await searched();
      await out.b.submit(await home(out.b), { action: /^\/signout$/ });
      await acc.pageSession("bob", { browser: out.b });
      await gone(out.b, out.at, "after bob signed out and in again");
      const again = await searched();
      await a.restartClean();
      await gone(again.b, again.at, "after a restart");
    });

    it("TC-CRYPT-041 no lasting list of titles seen", { timeout: 900_000 }, async () => {
      // REQ-CRYPT-013, 016, 118; REQ-SEC-084 items 3 and 4. She asks with brain_propose: the page that asks is not built. F1's part is played by a note nobody has read, and
      // hana's by an account of its own: Mine lists hana's notes of earlier cases, and a title there passes on the scopes that note holds (REQ-SEC-084 item 3 b).
      await quiet();
      const f = await seed("S-fin");
      const fin = w.scope("S-fin");
      const user = await S.person(["G-fin"]);
      await seeTitle(await session(user), "S-fin", f.id);
      const handle = await w.handle(user);
      const n1 = await write(user);
      expect(await listedOf(n1), "control: N1 holds the listed scope").toEqual([fin]);
      /** The rows of a dump that hold F1's version ID and also one of hers. */
      const together = (dump: Buffer, hers: string[]): string[] => {
        const all = dump.toString("latin1").split("\n");
        const withF = all.filter((l) => l.includes(f.id));
        const withHers = all.filter((l) => hers.some((x) => l.includes(x)));
        return [...grep(Buffer.from(withF.join("\n"), "latin1"), hers), ...grep(Buffer.from(withHers.join("\n"), "latin1"), [f.id])];
      };
      const live = await a.dumps();
      expect(together(live.readLog, [handle]).length, "control: within the window the read log holds such a row, and the check finds it").toBeGreaterThan(0);
      await quiet();
      expect(await entries(user), "the expired entries are gone").toEqual([]);
      const mine = await session(user);
      await further(mine, await S.follow(mine, "/brain/mine"), n1.versionId);
      const n2 = await write(user);
      const r = await w.call(user, "claude", "brain_propose", { item_id: n2.itemId, target_scope_id: w.scope("org") });
      expect(r.isError, r.text).toBe(false);
      const hers = [handle, n1.versionId, n1.itemId, n2.versionId, n2.itemId];
      const d = await a.dumps();
      const backup = await a.backup();
      for (const [name, bytes] of [["item store", d.itemStore], ["keyring", d.keyring], ["search index", d.projection], ["read log", d.readLog], ["backup", Buffer.from(backup.items.sql)], ["backup of the keyring", Buffer.from(backup.keyring.sql)]] as const) expect(together(bytes, hers), `${name}: no row holds F1 and hana's handle or notes`).toEqual([]);
      for (const bytes of [d.itemStore, Buffer.from(backup.items.sql)]) for (const id of [f.id, n2.versionId]) expect(grep(bytes, [id]).length, "control: the store and the backup hold both versions").toBeGreaterThan(0);
      expect(await asks(n2), "N2 waits for a steward of S-fin").toEqual([fin]);
      await hiddenFrom("dave", n2, "N2");
      await withdraw(w, user, n2);
    });
    notBuilt("TC-CRYPT-041 after the erasure", "erasing a person is not built (REQ-ERA-001, slice 5)");
  });
}
