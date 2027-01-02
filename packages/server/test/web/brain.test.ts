// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { ReadAudit } from "../../src/items/read-audit.js";
import { createProjection } from "../../src/search/projection.js";
import { MAX_SEARCHES_PER_PERSON, SEARCHES_AT_ONCE, SearchQueue } from "../../src/search/queue.js";
import { HUMAN_PAGES } from "../../src/web/pages.js";
import { overtakeReads, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { Browser } from "../helpers/factors.js";

// The Brain pages, read only (spec/brain-page.md REQ-BRAIN-001 to 017; TC-LEAK-088, 089, 091 to 093, 095 to 097, 101, 104 to 109, TC-POIS-063). The world of
// `helpers/authz.ts`: alice, carol and erin in Finance, bob and hana in People, carol the steward of Finance, everyone in the org.
describe("the Brain pages", () => {
  let a: ApprovalEnv;
  let alice: Browser;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
    hours = 0;
    await pool().query("delete from proposals");
    await pool().query("delete from read_audit");
    await later(2); // the allowance of REQ-BRAIN-008 is full again
    alice = await a.browserFor(a.e.w.alice);
  });

  const pool = () => a.e.k.db.pool;
  const later = async (minutes: number) => {
    a.e.k.clock.advanceMinutes(minutes);
    await a.e.k.keys.tick(); // the key lease would otherwise lapse with the jump
  };
  const w = () => a.e.w;
  const own = { "sec-fetch-site": "same-origin" };
  const get = (b: Browser, url: string, headers: Record<string, string> = own) => b.req("GET", url, undefined, headers);
  const text = (body: string) => body.replace(/^[^]*<main[^>]*>/, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  /** Each note an hour younger than the one before. */
  let hours = 0;
  const younger = async (id: string) => {
    await pool().query("update item_versions set created_at = t.at, approved_at = case when status = 'published' then t.at end from (select '2026-12-01T00:00:00Z'::timestamptz + make_interval(hours => $2) as at) t where id = $1", [id, hours++]);
    return id;
  };
  const shared = async (scope: string, title: string, writer = w().bob, content = `${title} text`, external: string[] = []) =>
    younger(await a.e.put({ scope, kind: scope === w().scopes.org ? "org" : "group", status: "published", writer, title, content, external: external.map((uri, i) => ({ position: 100 + i, uri })) }));
  const mine = async (title: string, writer: "alice" | "bob" | "carol" = "alice") =>
    younger(await a.e.put({ scope: w().scopes.priv[writer], kind: "private", status: "private", writer: w()[writer], title, content: `${title} text` }));
  const returned = (id: string) =>
    pool().query("insert into proposals (version_id, writer_handle, target_scope_id, state, decided_at) values ($1, $2, $3, 'rejected', '2026-12-02T00:00:00Z')", [id, w().alice, w().scopes.fin]);
  /** What the read log holds of this person, as "version scope kind". */
  const logged = async (person = w().alice) =>
    (await pool().query<{ r: string }>("select concat_ws(' ', version_id, recorded_scope_id, kind) as r from readlog.entries where person_handle = $1 order by 1", [person])).rows.map((x) => x.r);
  const member = (person: string, group: string) =>
    pool().query("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5($2)::uuid and p.person_handle = $1 on conflict do nothing", [person, group]);
  const unmember = (person: string, group: string) =>
    pool().query("delete from group_members where group_id = (select id from groups where id = md5($2)::uuid) and person_id = (select id from persons where person_handle = $1)", [person, group]);
  const audited = async () => (await pool().query("select 1 from read_audit")).rowCount;

  describe("Home (REQ-BRAIN-004)", () => {
    it("shows numbers of what the person may read, and no title or ID; it opens and records nothing", async () => {
      await shared(w().scopes.fin, "Fin one");
      await shared(w().scopes.fin, "Fin two");
      const org = await shared(w().scopes.org, "Org one");
      await shared(w().scopes.other, "People one");
      await mine("Alice one");
      await mine("Bob one", "bob");
      await a.proposal({ title: "Alice asks" });
      await returned(await mine("Came back"));
      expect((await get(alice, "/")).headers["location"]).toBe("/brain");
      const res = await get(alice, "/brain", {});
      expect(res.statusCode).toBe(200);
      expect(res.headers["cache-control"]).toBe("private, no-store");
      expect(res.body).toContain('<a href="/brain" aria-current="page">Brain</a>');
      expect(text(res.body)).toContain("Mine 3 notes. Notes you wrote that are not shared: 1 waiting for approval, 1 returned to you Finance 2 notes. Everyone in Finance can read these Acme 1 note. Everyone at Acme can read these");
      for (const hidden of ["Fin one", "Org one", "Alice one", "Came back", "People", "Waiting for you", "No notes for you", org]) expect(text(res.body), hidden).not.toContain(hidden);
      expect(await logged()).toEqual([]);
      expect(await audited()).toBe(0);
      // Who approves for a place sees how much waits, and still not whose or what.
      const carol = text((await get(await a.browserFor(w().carol), "/brain")).body);
      expect(carol).toContain("Waiting for you 1 request. Requests that need your decision Mine 0 notes. Notes you wrote that are not shared Finance 2 notes.");
      expect(carol).not.toContain("Alice asks");
    });

    it("an empty brain says what it is and how to start, and tells an admin where (decision #381)", async () => {
      const start = "No notes for you to read yet. Notes are written by the AI apps that people connect to Witan. Ask your admin how to connect yours.";
      const t = text((await get(alice, "/brain")).body);
      expect(t).toContain(start);
      expect(t).not.toContain("You decide which apps");
      const admin = text((await get(await a.browserFor(a.admin), "/brain")).body);
      expect(admin).toContain("Notes are written by the AI apps that people connect to Witan. You decide which apps may do what under Administration .");
      expect(admin).not.toContain("Ask your admin");
      expect(text((await get(alice, "/brain/mine")).body)).toContain("You have no unshared notes. When your AI app saves a note for you alone, it appears here.");
      expect(text((await get(alice, place(w().scopes.fin))).body)).toContain("No notes here yet. A note appears here when someone shares it through their AI app and it is approved.");
      expect(text((await get(alice, "/brain/wrote")).body)).toContain("There are no shared notes of yours in the places you are in.");
    });

    it("works while no read can be recorded, and no Brain page is open without a page session", async () => {
      await pool().query("alter table readlog.entries rename to entries_gone");
      try {
        expect((await get(alice, "/brain")).statusCode).toBe(200);
      } finally {
        await pool().query("alter table readlog.entries_gone rename to entries");
      }
      for (const p of [...HUMAN_PAGES.values()].filter((x) => x.path.startsWith("/brain"))) {
        const res = await a.app.inject({ method: p.method, url: p.path.replace(":id", "x"), headers: { ...own, authorization: "Bearer x", ...(p.method === "POST" ? { "content-type": "application/x-www-form-urlencoded" } : {}) }, ...(p.method === "POST" ? { payload: "q=x" } : {}) });
        expect([res.statusCode, res.headers["location"], res.headers["cache-control"]], p.path).toEqual([303, expect.stringMatching(/^\/signin\?return_to=%2Fbrain/), "private, no-store"]);
      }
    });
  });

  /** The sealed cursor of the link with this text. */
  const hrefOf = (body: string, label: string) => new RegExp(`href="([^"]+)">${label}<`).exec(body)?.[1]?.replace(/&#38;/g, "&") ?? "";
  const place = (scope: string) => `/brain/scopes/${scope}`;
  const note = (id: string) => `/brain/notes/${id}`;
  /** Spoils the sealed text: a version that is opened after this is left out, one that is not opened is still a row. */
  const spoil = (id: string) => pool().query("update item_versions set body = '\\x00' where id = $1", [id]);
  /** Sends the search form as Home shows it. */
  const send = async (b: Browser, form: Record<string, string>) => {
    const csrf = /name="csrf" value="([^"]+)"/.exec((await get(b, "/brain")).body)?.[1] ?? "";
    return b.req("POST", "/brain/search", { csrf, ...form }, own);
  };
  /** The same, and goes where the answer sends the browser. */
  const search = async (b: Browser, form: Record<string, string>) => {
    const res = await send(b, form);
    return res.statusCode === 303 ? get(b, res.headers["location"] as string) : res;
  };

  describe("a place (REQ-BRAIN-005, 006)", () => {
    it("lists the published notes of that place alone, newest first, by title, and records each title as listed (TC-LEAK-088, 093)", async () => {
      const one = await shared(w().scopes.fin, "Fin one", w().carol, "Only in the note");
      const two = await shared(w().scopes.fin, "Fin two", w().alice);
      await shared(w().scopes.org, "Org one");
      await a.proposal({ title: "Bob asks", writer: w().bob });
      const res = await get(alice, place(w().scopes.fin));
      expect(res.headers["cache-control"]).toBe("private, no-store");
      const t = text(res.body);
      expect(t).toMatch(/Finance Everyone in Finance can read these notes\. Newest first\. Search the notes in Finance .*Fin two by you, \d+ December Fin one \d+ December Dates follow world time \(UTC\), so a date can be one day off from yours\.$/);
      for (const hidden of ["Org one", "Bob asks", "Only in the note"]) expect(t).not.toContain(hidden);
      expect(/<title>([^<]*)/.exec(res.body)?.[1]).toBe("Notes in one place - Witan");
      expect(await logged()).toEqual([`${one} ${w().scopes.fin} listed`, `${two} ${w().scopes.fin} listed`].sort());
      expect(await audited()).toBe(1);
      // Who approves for Finance does not find the waiting note here either, and an admin sees what anyone sees (REQ-BRAIN-001).
      expect((await get(await a.browserFor(w().carol), place(w().scopes.fin))).body).not.toContain("Bob asks");
      expect((await get(await a.browserFor(a.admin), place(w().scopes.other))).statusCode).toBe((await get(alice, place(w().scopes.other))).statusCode);
    });

    it("gives 25 at a time and both ways; a cursor that is altered, foreign, late or of another list gets one answer (TC-LEAK-097)", async () => {
      for (let i = 0; i < 27; i++) await shared(w().scopes.fin, `Fin ${i}.`);
      const first = await get(alice, place(w().scopes.fin));
      expect(first.body.match(/<li><h2>/g)).toHaveLength(25);
      expect(await logged()).toHaveLength(25);
      const next = hrefOf(first.body, "Next page");
      const second = await get(alice, next);
      expect(second.body.match(/<li><h2>/g)).toHaveLength(2);
      expect(second.body).toContain("This is the last page.");
      const again = await get(alice, hrefOf(second.body, "Previous page"));
      expect(again.body.match(/<li><h2>/g)).toHaveLength(25);
      const cursor = next.split("cursor=")[1] ?? "";
      await member(w().carol, "G-hr");
      const carol = await a.browserFor(w().carol);
      const stale = await Promise.all([
        get(alice, `${place(w().scopes.fin)}?cursor=${cursor.slice(0, -4)}AAAA`),
        get(alice, `${place(w().scopes.fin)}?cursor=x&cursor=y`),
        get(alice, `${place(w().scopes.org)}?cursor=${cursor}`),
        get(await a.browserFor(w().alice), next),
        get(carol, next),
      ]);
      await later(16);
      stale.push(await get(alice, next));
      const bodies = new Set(stale.map((x) => `${x.statusCode} ${text(x.body)}`));
      expect([...bodies]).toEqual(["200 This page of the list is out of date Start again from the first page. Back to Brain"]);
    });

    it("a place the person is not in, a private one and a random one give the same answer, and nothing is recorded; a membership that ends counts at once (TC-LEAK-089, 091)", async () => {
      await shared(w().scopes.other, "People one");
      const random = await get(alice, place("sc_00000000000000000000000000"));
      expect(random.statusCode).toBe(404);
      for (const s of [w().scopes.other, w().scopes.priv.bob, w().scopes.priv.alice, "x"]) {
        const res = await get(alice, place(s));
        expect([res.statusCode, res.body]).toEqual([404, random.body]);
      }
      const erin = await a.browserFor(a.erin);
      await shared(w().scopes.fin, "Fin one");
      expect((await get(erin, place(w().scopes.fin))).statusCode).toBe(200);
      await unmember(a.erin, "G-fin");
      expect((await get(erin, place(w().scopes.fin))).body).toBe(random.body);
      expect(text((await get(erin, "/brain")).body)).not.toContain("Finance");
      await member(a.erin, "G-fin");
      expect(await logged()).toEqual([]);
    });

    it("opened by another site it is Home, and a browser that does not say gets one fixed page for everybody; asked for by a preload, an error; nothing is recorded (TC-LEAK-096)", async () => {
      const id = await shared(w().scopes.org, "Org one");
      const lists = [...HUMAN_PAGES.values()].filter((p) => p.path.startsWith("/brain/") && p.method === "GET" && p.path !== "/brain/notes/:id").map((p) => p.path.replace(":id", w().scopes.org));
      for (const url of lists) {
        for (const h of [{ "sec-fetch-site": "" }, { "sec-fetch-site": "cross-site" }, { "sec-fetch-site": "same-site" }] as Record<string, string>[]) {
          const res = await get(alice, url, h);
          expect([res.statusCode, res.headers["location"]], `${url} ${JSON.stringify(h)}`).toEqual([303, "/brain"]);
        }
      }
      // Without the header the answer comes before the session is looked at: one page, whoever asks and whatever the address names.
      const unsaid = await get(alice, lists[0] as string, {});
      expect([unsaid.statusCode, text(unsaid.body)]).toEqual([403, "Witan This browser cannot open lists of notes or search results Your browser did not say where this request came from, and Witan needs that to show a list of notes or search results. Update your browser or use another one. If that does not help, ask an administrator. A link to a single note still opens in this browser. Back to the start"]);
      expect(unsaid.body).toContain("<title>Notes not opened - Witan</title>");
      for (const url of [...lists, place("x"), "/brain/search?s=x"]) {
        const nobody = await a.app.inject({ url });
        for (const res of [await get(alice, url, {}), nobody]) expect([res.statusCode, res.body, res.headers["set-cookie"]], url).toEqual([403, unsaid.body, undefined]);
      }
      for (const url of [...lists, `/brain/notes/${id}`]) {
        for (const h of [{ "sec-purpose": "prefetch" }, { "sec-purpose": "prefetch;prerender" }, { purpose: "prefetch" }] as Record<string, string>[]) {
          const res = await get(alice, url, { ...own, ...h });
          expect([res.statusCode, res.body.includes("Org one")], `${url} ${JSON.stringify(h)}`).toEqual([403, false]);
        }
      }
      // The address of a note stays usable from another site, but only for a page the person sees; and no page answers a HEAD, which the checks above never met.
      const background = { "sec-fetch-site": "same-site", "sec-fetch-dest": "empty" };
      expect((await get(alice, `/brain/notes/${id}`, background)).statusCode).toBe(403);
      for (const url of ["/", "/brain", "/approvals", ...lists, `/brain/notes/${id}`]) {
        expect((await a.app.inject({ method: "HEAD", url, headers: { cookie: alice.cookieHeader(), ...background } })).statusCode, url).toBe(404);
      }
      expect(await logged()).toEqual([]);
      // What is refused takes nothing of the person's allowance.
      for (let i = 0; i < 70; i++) await get(alice, "/brain/notes/x", background);
      expect((await get(alice, place(w().scopes.org), { "sec-fetch-site": "none", "sec-fetch-dest": "document" })).body).toContain("Org one");
      // As the fixed page says, a link to one note opens in a browser that does not say.
      expect((await get(alice, `/brain/notes/${id}`, {})).body).toContain("Org one text");
    });

    it("another site's link to sign-in does not lead to a list afterwards (REQ-BRAIN-009)", async () => {
      const back = async (to: string, headers: Record<string, string>, path = "/signin") =>
        /name="return_to" value="([^"]*)"/.exec((await a.app.inject({ url: `${path}?return_to=${encodeURIComponent(to)}`, headers })).body)?.[1];
      const lists = ["/brain/mine", "/%62rain/mine", place("x"), "/brain/notes/x/used?cursor=y", "/brain/search?s=x", "/approvals", "/approvals?order=newest"];
      // The way back can name a page that has a way back itself.
      const nested = (to: string) => `/notices?return_to=${encodeURIComponent(to)}`;
      lists.push(nested("/brain/mine"), nested(nested("/approvals")), `/notices?return_to=/brain/mine`);
      for (const to of lists) {
        for (const path of ["/signin", "/signin/refused"]) expect(await back(to, { "sec-fetch-site": "cross-site" }, path), to).toBe("/brain");
        expect(await back(to, {}), to).toBe("/brain");
        for (const site of ["same-origin", "none"]) expect(await back(to, { "sec-fetch-site": site }), to).toBe(to);
      }
      for (const to of ["/", "/brain", "/brain/notes/x", "/approvals/x", "/admin", nested("/brain/notes/x")]) expect(await back(to, { "sec-fetch-site": "cross-site" }), to).toBe(to);
    });

    it("a page that cannot record what it shows says unavailable and shows no title (TC-LEAK-095)", async () => {
      await shared(w().scopes.fin, "Fin one");
      const failing = async (sql: [string, string]) => {
        await pool().query(sql[0]);
        try {
          return await get(alice, place(w().scopes.fin));
        } finally {
          await pool().query(sql[1]);
        }
      };
      for (const table of ["readlog.entries", "read_audit"]) {
        const [, name = table] = table.split(".");
        const res = await failing([`alter table ${table} rename to gone`, `alter table ${table.replace(name, "gone")} rename to ${name}`]);
        expect([res.statusCode, res.body.includes("Fin one")], table).toEqual([503, false]);
      }
    });

    it("a page that a delete overtakes is tried once more, on what is there then, for a session that is still there: nothing of the first try is shown or recorded", async () => {
      const kept = await mine("Zebra stays");
      const overtakenBy = async (url: string, change: () => Promise<unknown>) => {
        await pool().query("delete from readlog.entries");
        const o = overtakeReads(change);
        const res = await get(alice, url);
        o.restore();
        expect(o.tries(), url).toBeGreaterThan(0);
        return { res, tries: o.tries() };
      };
      const erase = (id: string) => async () => expect((await a.e.call("brain_delete", { item_id: id }, { person: w().alice })).isError).toBe(false);
      const found = (await send(alice, { q: "zebra" })).headers["location"] as string;
      for (const url of ["/brain/mine", found]) {
        const gone = await mine("Zebra goes");
        const { res, tries } = await overtakenBy(url, erase(gone));
        expect([res.statusCode, tries, res.body.includes("Zebra stays"), res.body.includes("Zebra goes")], url).toEqual([200, 2, true, false]);
        expect(await logged(), url).toEqual([`${kept} ${w().scopes.priv.alice} listed`]);
      }
      // The note itself went: the second try finds nothing to record.
      const gone = await mine("Zebra goes");
      const { res, tries } = await overtakenBy(note(gone), erase(gone));
      expect([res.statusCode, tries, res.body]).toEqual([404, 1, (await get(alice, note("iv_00000000000000000000000000"))).body]);
      expect(await logged()).toEqual([]);
      // Two changes in one request end it: there is no third try.
      const touch = () => pool().query(`begin; select 1 from item_versions where id = '${kept}' for update; update item_versions set status = status where id = '${kept}'; commit`);
      await pool().query("delete from readlog.entries");
      const o = overtakeReads(touch, 2);
      const twice = await get(alice, "/brain/mine");
      o.restore();
      expect([twice.statusCode, o.tries(), twice.body.includes("Zebra")]).toEqual([503, 2, false]);
      expect(await logged()).toEqual([]);
      const last = await mine("Zebra goes");
      const ended = await overtakenBy("/brain/mine", async () => (await erase(last)(), await a.sessions.revokeSessionsFor(w().alice as never)));
      expect([ended.res.statusCode, ended.res.headers["location"]]).toEqual([303, `/signin?return_to=${encodeURIComponent("/brain/mine")}`]);
      expect(await logged()).toEqual([]);
    });

    it("limits a person, not another one, and says the same for a place that exists and one that does not (REQ-BRAIN-008)", async () => {
      for (let i = 0; i < 60; i++) await get(alice, place("x"));
      const [there, not] = [await get(alice, place(w().scopes.fin)), await get(alice, place("x"))];
      expect([there.statusCode, not.statusCode]).toEqual([429, 429]);
      expect(text(there.body)).toBe(text(not.body));
      expect((await get(alice, "/brain")).statusCode).toBe(200);
      expect((await get(await a.browserFor(w().carol), place(w().scopes.fin))).statusCode).toBe(200);
      // Home has an allowance of its own, twice as large.
      for (let i = 0; i < 119; i++) await get(alice, "/brain");
      expect((await get(alice, "/brain")).statusCode).toBe(429);
      await later(2);
      expect((await get(alice, place(w().scopes.fin))).statusCode).toBe(200);
    });
  });

  describe("Mine and the shared notes a person wrote (REQ-BRAIN-005, 030)", () => {
    it("Mine shows the person's own waiting, returned and private notes and no shared one; what came back says when and nothing else (TC-LEAK-101)", async () => {
      const kept = await mine("Alice keeps");
      const back = await mine("Alice got back");
      await returned(back);
      const asked = await a.proposal({ title: "Alice asks", target: w().scopes.fin });
      await shared(w().scopes.fin, "Alice shared", w().alice);
      await mine("Bob keeps", "bob");
      const t = text((await get(alice, "/brain/mine")).body);
      expect(t).toMatch(/Shared notes you wrote Waiting for approval Alice asks Waiting you asked to share it with Finance , 3 December If you or your AI app saw notes from other places, or someone else&#39;s request, before writing a note, more people may have to agree to it first\. Until then, the people who approve for the place you chose may not see it\. Only you/);
      expect(t).toMatch(/Only you can see these Alice got back Returned to you on 2 December\. Not shared\. Alice keeps Only you saved \d+ December Dates follow world time \(UTC\), so a date can be one day off from yours\.$/);
      for (const hidden of ["Alice shared", "Bob keeps", "carol"]) expect(t).not.toContain(hidden);
      expect(await logged()).toEqual([kept, back, asked].map((id) => `${id} ${w().scopes.priv.alice} listed`).sort());
      // The steward's own Mine holds nothing of what waits for her.
      expect((await get(await a.browserFor(w().carol), "/brain/mine")).body.replace(/(?<=name="csrf" value=")[A-Za-z0-9_-]{43}(?=")/g, "")).not.toContain("Alice"); // the token is random
    });

    it("a place the writer has left has no name, on any page (TC-LEAK-114)", async () => {
      const id = await a.proposal({ title: "Zebra plan", target: w().scopes.fin });
      const pages = async () => [
        text((await get(alice, "/brain/mine")).body),
        text((await search(alice, { q: "zebra" })).body),
        text((await get(alice, note(id))).body),
      ];
      const pattern = (where: string) => new RegExp(`Zebra plan Waiting you asked to share it with ${where} ?, 3 December`);
      const [mineIn, searchIn, noteIn] = await pages();
      for (const t of [mineIn, searchIn]) expect(t).toMatch(pattern("Finance"));
      expect(noteIn).toContain("Waiting for approval You asked to share it with Finance . For now, only you and the people who are asked to approve it can read it. If it is approved, everyone in Finance can read it. You see the answer here. If you or your AI app saw notes");
      await unmember(w().alice, "G-fin");
      try {
        const left = await pages();
        for (const t of left) expect(t).not.toContain("Finance");
        for (const t of left.slice(0, 2)) expect(t).toMatch(pattern("a place you are no longer in"));
        expect(left[2]).toContain("Waiting for approval You asked to share it with a place you are no longer in. For now, only you and the people who are asked to approve it can read it. If you or your AI app saw notes");
      } finally {
        await member(w().alice, "G-fin");
      }
    });

    it("what waits is on the first page of Mine, however old it is; a further page that has become empty says so and leads back to the first one", async () => {
      for (let i = 0; i < 25; i++) await mine(`Mine ${i}.`);
      const asked = await a.proposal({ title: "Alice asks", target: w().scopes.fin });
      await pool().query("update proposals set requirements_computed_at = '2026-11-01T00:00:00Z' where version_id = $1", [asked]);
      const first = (await get(alice, "/brain/mine")).body;
      expect(first).toContain("Alice asks");
      const next = hrefOf(first, "Next page");
      await pool().query("delete from item_versions where id in (select id from item_versions where writer_handle = $1 order by created_at limit 1)", [w().alice]);
      const res = await get(alice, next);
      expect(text(res.body)).toMatch(/Shared notes you wrote There are no more notes\. Back to the first page$/);
      expect(res.body).toContain('<a href="/brain/mine">Back to the first page</a>');
    });

    it("the shared notes a person wrote open for one place at a time, and only where the person still is", async () => {
      await shared(w().scopes.fin, "Alice in Finance", w().alice);
      await shared(w().scopes.fin, "Carol in Finance", w().carol);
      await shared(w().scopes.org, "Alice in Acme", w().alice);
      await shared(w().scopes.other, "Alice in People", w().alice);
      const choose = text((await get(alice, "/brain/wrote")).body);
      expect(choose).toContain("Finance 1 note. Everyone in Finance can read these Acme 1 note.");
      for (const hidden of ["People", "Alice in"]) expect(choose).not.toContain(hidden);
      expect(await logged()).toEqual([]);
      const fin = text((await get(alice, `/brain/wrote/${w().scopes.fin}`)).body);
      expect(fin).toContain("Alice in Finance");
      for (const hidden of ["Carol in", "in Acme"]) expect(fin).not.toContain(hidden);
      expect((await get(alice, `/brain/wrote/${w().scopes.other}`)).statusCode).toBe(404);
    });
  });

  describe("search (REQ-BRAIN-007)", () => {
    it("finds what the person may read, by its words, and shows titles alone, no total, and nothing of what they may not read (TC-LEAK-088, 089)", async () => {
      const fin = await shared(w().scopes.fin, "Price list", w().carol, "Discounts for zebra");
      const own1 = await mine("Prices I keep");
      await shared(w().scopes.other, "Zebra salaries");
      await mine("Zebra of Bob", "bob");
      await a.proposal({ title: "Zebra request", writer: w().bob });
      await shared(w().scopes.org, "Holidays");
      const res = await search(alice, { q: "zebra discounts" });
      const t = text(res.body);
      expect(res.headers["cache-control"]).toBe("private, no-store");
      expect(t).toMatch(/Notes that match " zebra discounts " Price list Finance , \d+ December Dates follow world time \(UTC\), so a date can be one day off from yours\.$/);
      expect(/<title>([^<]*)/.exec(res.body)?.[1]).toBe("Search results - Witan");
      expect(await logged()).toEqual([`${fin} ${w().scopes.fin} listed`]);
      const none = (await search(alice, { q: "zzqq" })).body;
      expect(text(none)).toContain('No note you can see matches " zzqq ". Check the spelling, or try another word for the same thing. If a colleague told you about a note, ask them about it: you may not be able to read it.');
      expect(/<title>([^<]*)/.exec(none)?.[1]).toBe("Nothing found - Witan");
      // One place, or Mine.
      expect((await search(alice, { q: "zebra", scope: w().scopes.org })).body).not.toContain("Price list");
      const inMine = (await search(alice, { q: "prices", scope: "mine" })).body;
      expect(inMine).toContain(own1);
      expect(inMine).not.toContain(fin);
      for (const s of [w().scopes.other, w().scopes.priv.alice, "x"]) expect((await search(alice, { q: "zebra", scope: s })).statusCode).toBe(404);
    });

    it("finds other forms of a word, the word itself first, and not every word that begins with a short one (decision #381)", async () => {
      const titles = ["Price list for installers", "Holidays", "Discounts", "Our invoices", "Delivery times", "Late deliveries", "The private priority", "Salary bands", "Their garden", "Cars", "Room 4", "Room 42", "Year 2027"];
      for (const t of titles) await shared(w().scopes.fin, t, w().carol, "-");
      const found = async (q: string) => {
        await later(1);
        return [...(await search(alice, { q })).body.matchAll(/<li><h2><a[^>]*><span class="written">([^<]*)/g)].map((m) => m[1]);
      };
      const expected: Record<string, string[]> = {
        installer: ["Price list for installers"],
        prices: ["Price list for installers"],
        holiday: ["Holidays"],
        discount: ["Discounts"],
        invoice: ["Our invoices"],
        delivery: ["Delivery times", "Late deliveries"],
        deliveries: ["Late deliveries", "Delivery times"],
        "the price of a car": ["Price list for installers", "The private priority"],
        sales: [],
        car: [],
        "room 4": ["Room 4", "Room 42"],
        "4": ["Room 4"],
        "2027": ["Year 2027"],
        "202": [],
        "of a": [],
      };
      for (const [q, want] of Object.entries(expected)) {
        const got = await found(q);
        expect(["delivery", "deliveries"].includes(q) ? got : [...got].sort(), q).toEqual(["delivery", "deliveries"].includes(q) ? want : [...want].sort());
      }
    });

    it("puts the note with the rarest word first, and small words decide nothing; codes, prices and other scripts are found as typed (decision #381)", async () => {
      for (const t of ["Delivery times", "Late arrival", "Late deliveries", "Order AB-1234", "Rate 19.95 per unit", "Next.js upgrade", "हिन्दी नोट"]) await shared(w().scopes.fin, t, w().carol, "-");
      for (let i = 1; i <= 26; i++) await shared(w().scopes.fin, `The office ${i}00 for a unit`, w().carol, "the office");
      const found = async (q: string) => {
        await later(1);
        return [...(await search(alice, { q })).body.matchAll(/<li><h2><a[^>]*><span class="written">([^<]*)/g)].map((m) => m[1]);
      };
      const first: Record<string, string[]> = {
        "the deliveries": ["Late deliveries", "Delivery times", "The office"],
        "times for the office": ["Delivery times", "The office"],
        "office deliveries": ["Late deliveries", "Delivery times", "The office"],
        "late delivery": ["Late deliveries", "Late arrival", "Delivery times"], // two equally rare words: the first typed
        "the ab-1234": ["Order AB-1234", "The office"],
        "unit 19.95": ["Rate 19.95 per unit", "The office"],
        "arrival next.js": ["Late arrival", "Next.js upgrade"], // a short form of ordinary writing decides nothing (#198)
      };
      for (const [q, want] of Object.entries(first)) expect((await found(q)).slice(0, want.length).map((t) => t?.replace(/^(The office) .*/, "$1")), q).toEqual(want);
      for (const [q, want] of Object.entries({ "AB-1234": "Order AB-1234", "(ab-1234),": "Order AB-1234", "1234": "Order AB-1234", "€19.95": "Rate 19.95 per unit", हिन्दी: "हिन्दी नोट" })) expect(await found(q), q).toEqual([want]);
      expect(await found("' | !! & :* \\")).toEqual([]);
    });

    it("finds every word that a sign joins to another one, and puts the note with the searched address first (#190)", async () => {
      const [rack, season] = ["Front/rear light rules", "Opening in the winter/spring season"];
      await shared(w().scopes.fin, rack, w().carol, "Pick up/drop off at the side door. Check brakes/gears. Invoice INV-2026/0042.");
      await shared(w().scopes.fin, season, w().carol, "Bring a coat/gloves. Ask sales/support.");
      await shared(w().scopes.fin, "Order form", w().carol, "It is at https://shop.example.com/bikes/orders.");
      await shared(w().scopes.fin, "Links", w().carol, "https https shop.example.com/bikes shop.example.com/orders orders.example.com/shop bikes.example.com/orders");
      const found = async (q: string) => {
        await later(1);
        return [...(await search(alice, { q })).body.matchAll(/<li><h2><a[^>]*><span class="written">([^<]*)/g)].map((m) => m[1]);
      };
      for (const q of ["front", "rear", "front/rear", "drop", "brakes", "gears", "0042", "INV-2026/0042"]) expect(await found(q), q).toEqual([rack]);
      for (const q of ["winter", "spring", "coat", "gloves", "support"]) expect(await found(q), q).toEqual([season]);
      for (const q of ["https://shop.example.com/bikes/orders", "shop.example.com/bikes/orders"]) expect(await found(q), q).toEqual(["Order form", "Links"]);
    });

    it("takes the text from its own form alone, and puts it in no address and no log", async () => {
      await shared(w().scopes.fin, "Price list", w().carol, "zebra");
      const [typed, forged] = [await get(alice, "/brain/search?q=zebra"), await alice.req("POST", "/brain/search", { csrf: "x", q: "zebra" }, own)];
      expect([typed.statusCode, typed.body.includes("zebra"), typed.body.includes("Price list"), forged.statusCode]).toEqual([200, false, false, 403]);
      const empty = await search(alice, { q: "  " });
      expect([empty.statusCode, empty.body.includes('id="q-error"'), empty.body.includes('aria-invalid="true" aria-describedby="q-error"')]).toEqual([400, true, true]);
      expect((await search(alice, { q: "x".repeat(1001) })).statusCode).toBe(400);
      expect(await logged()).toEqual([]);
      const embed = vi.spyOn(a.e.embedder, "embed").mockRejectedValueOnce(new Error("zebra"));
      const down = await search(alice, { q: "zebra" });
      embed.mockRestore();
      expect([down.statusCode, down.body.includes("zebra")]).toEqual([503, false]);
      const res = await search(alice, { q: "zebra" });
      expect((`${down.body}${res.body}`.match(/(?:href|action)="[^"]*"/g) ?? []).join()).not.toContain("zebra");
      expect(a.logs.join()).not.toContain("zebra");
    });

    it("the results have an address of their own, so Back shows them again, decided and recorded again; it works for this session and 15 minutes (decision #381)", async () => {
      const id = await shared(w().scopes.fin, "Zebra list");
      const res = await send(alice, { q: "zebra", scope: w().scopes.fin });
      const at = res.headers["location"] as string;
      expect([res.statusCode, res.headers["cache-control"]]).toEqual([303, "private, no-store"]);
      expect(at).toMatch(/^\/brain\/search\?s=[a-z0-9]{26}$/);
      expect(await logged()).toEqual([]);
      for (let i = 0; i < 2; i++) expect((await get(alice, at)).body).toContain("Zebra list");
      expect(await logged()).toEqual(Array.from({ length: 2 }, () => `${id} ${w().scopes.fin} listed`));
      const gone = text((await get(alice, "/brain/search?s=x")).body);
      expect(gone).toMatch(/^Back to Brain Search This search is no longer kept\. Type it again\. Search the notes you can see/);
      for (const other of [await a.browserFor(w().alice), await a.browserFor(a.erin)]) expect(text((await get(other, at)).body)).toBe(gone);
      expect((await get(alice, at, { "sec-fetch-site": "cross-site" })).headers["location"]).toBe("/brain");
      await unmember(w().alice, "G-fin");
      expect((await get(alice, at)).statusCode).toBe(404);
      await member(w().alice, "G-fin");
      await later(16);
      expect(text((await get(alice, at)).body)).toBe(gone);
    });

    it("a search stopped by sign-in is not kept: Home says that it did not run, and never what it was; another site's link shows no such line", async () => {
      const stopped = "You were signed out before your search ran. Please search again.";
      const signedOut = new Browser(() => a.app);
      const res = await signedOut.req("POST", "/brain/search", { q: "zebra", csrf: "x" }, own);
      const to = new URL(res.headers["location"] as string, "https://witan.example").searchParams.get("return_to") ?? "";
      expect([res.statusCode, res.headers["location"]]).toEqual([303, expect.not.stringContaining("zebra")]);
      const page = await signedOut.req("GET", res.headers["location"] as string, undefined, own);
      expect(page.body).toContain(`name="return_to" value="${to}"`);
      const home = text((await get(alice, to)).body);
      expect(home).toContain(stopped);
      expect(home).not.toContain("zebra");
      expect(text((await get(alice, to, { "sec-fetch-site": "cross-site" })).body)).not.toContain(stopped);
      expect(text((await get(alice, "/brain")).body)).not.toContain(stopped);
    });

    it("a search waits for its turn: who is signed out or disabled meanwhile gets no title, without a place it is unavailable, and every place comes back (REQ-BRAIN-008)", async () => {
      await shared(w().scopes.fin, "Zebra list");
      const at = (await send(alice, { q: "zebra" })).headers["location"] as string;
      const enter = vi.spyOn(SearchQueue.prototype, "enter");
      try {
        expect((await get(alice, at)).body).toContain("Zebra list");
        const queue = enter.mock.contexts[0] as SearchQueue;
        const free = () => {
          const leave = queue.take(w().alice, MAX_SEARCHES_PER_PERSON);
          leave?.();
          return leave !== null;
        };
        expect(free()).toBe(true);
        await pool().query("delete from readlog.entries");
        const during = async (change: () => Promise<unknown>) => {
          const ends = await Promise.all(Array.from({ length: SEARCHES_AT_ONCE }, () => queue.turn("others")));
          const calls = enter.mock.calls.length;
          const answer = get(alice, at);
          await expect.poll(() => enter.mock.calls.length).toBe(calls + 1);
          await change();
          ends.forEach((end) => end());
          const res = await answer;
          expect(free()).toBe(true);
          return res;
        };
        const status = (to: string) => pool().query("update users set status = $2 where person_id = (select id from persons where person_handle = $1)", [w().alice, to]);
        const signIn = [303, `/signin?return_to=${encodeURIComponent(at)}`];
        const disabled = await during(() => status("disabled"));
        await status("active");
        expect([disabled.statusCode, disabled.headers["location"]]).toEqual(signIn);
        const leave = queue.take(w().alice, MAX_SEARCHES_PER_PERSON);
        const refused = await get(alice, at);
        leave?.();
        expect(refused.statusCode).toBe(503);
        expect(text(refused.body)).toBe("Witan Unavailable Try again in a few minutes. Back to Brain");
        const ended = await during(() => a.sessions.revokeSessionsFor(w().alice as never));
        expect([ended.statusCode, ended.headers["location"]]).toEqual(signIn);
        expect(await logged()).toEqual([]);
      } finally {
        enter.mockRestore();
      }
    });

    it.each([
      ["a note without its row, in an index on record as ready", async () => void (await pool().query("delete from search.entries"))],
      ["an index that is not ready", async () => void (await pool().query("delete from search.state"))],
    ])("with %s, a search asks for the check of the index as the tool does: unavailable, and then the note, never \"No note matches\" (#192)", async (_name, damage) => {
      const { context } = a.tools;
      const health = context.health;
      // A server that starts while the embedding provider is not ready: the check of its index is still to pass.
      const embedder = Object.assign(Object.create(a.e.embedder), { down: true }) as typeof a.e.embedder;
      const index = createProjection({ indexer: a.e.k.db.indexer, app: a.e.k.db.app, keys: a.e.k.keys, ring: a.e.idxRing, embedder, clock: a.e.k.clock });
      await shared(w().scopes.fin, "Zebra list");
      const at = (await send(alice, { q: "zebra" })).headers["location"] as string;
      await damage();
      context.health = { ...health, projection: () => index.healthy() };
      try {
        await index.start();
        embedder.down = false;
        const first = await get(alice, at);
        expect([first.statusCode, text(first.body)]).toEqual([503, "Witan Unavailable Try again in a few minutes. Back to Brain"]);
        await index.idle();
        expect((await get(alice, at)).body).toContain("Zebra list");
      } finally {
        await index.idle();
        if (health) context.health = health;
      }
    });

    it("gives 25 at a time, exact words first; a note that does not open takes no place; the next page belongs to this search (TC-LEAK-097)", async () => {
      for (let i = 0; i < 27; i++) await shared(w().scopes.fin, `Zebra ${i}.`);
      const like = await shared(w().scopes.fin, "Zebras");
      const first = await search(alice, { q: "zebra" });
      expect(first.body.match(/<li><h2>/g)).toHaveLength(25);
      expect(first.body).not.toContain(like);
      const next = hrefOf(first.body, "Next page");
      const second = await get(alice, next);
      expect(second.body.match(/<li><h2>/g)).toHaveLength(3);
      expect(second.body).not.toContain("Next page");
      const ids = [first, second].flatMap((x) => x.body.match(/\/brain\/notes\/[^"]+/g) ?? []);
      expect([new Set(ids).size, ids[27]]).toEqual([28, note(like)]);
      const cursor = next.split("&cursor=")[1] ?? "";
      for (const form of [{ q: "zebras", scope: "" }, { q: "zebra", scope: w().scopes.fin }]) {
        const at = (await send(alice, form)).headers["location"] as string;
        expect(text((await get(alice, `${at}&cursor=${cursor}`)).body)).toContain("This page of the list is out of date");
      }
      // The whole first page is damaged: the ones after it are found all the same.
      for (const url of ids.slice(0, 25)) await spoil(url.slice("/brain/notes/".length));
      expect((await search(alice, { q: "zebra" })).body.match(/<li><h2>/g)).toHaveLength(3);
    });
  });

  describe("a note (REQ-BRAIN-011)", () => {
    it("shows the note in full with where it is, who wrote and approved it, and the app with its chosen name last; one read is recorded (TC-LEAK-092)", async () => {
      const id = await a.e.put({ scope: w().scopes.fin, kind: "group", status: "published", writer: w().bob, title: "Plan <b>x</b>", content: "All of the text\u200b", label: "handbook", external: [{ position: 0, uri: "https://docs.example/a\u200b", title: "Do\u200bcs\u200b" }], agent: { clientId: "https://app.example/client", level: "A3", name: "Allowed by your admin" } });
      await pool().query("insert into version_events (version_id, event, actor_handle) values ($1, 'write', $2), ($1, 'propose', $2), ($1, 'reject', $3), ($1, 'approve', $3)", [id, w().bob, w().carol]);
      await pool().query("update item_versions set approver_handle = $2, trust_level = 'reviewed', approved_at = '2026-11-28T10:00:00Z' where id = $1", [id, w().carol]);
      const res = await get(alice, note(id));
      const t = text(res.body);
      expect(res.headers["cache-control"]).toBe("private, no-store");
      expect(/<title>([^<]*)/.exec(res.body)?.[1]).toBe("Note - Witan");
      expect(res.body).toContain("Plan &#60;b&#62;x&#60;/b&#62;");
      // The number is for every field, the web sources included, and comes before the first of them (TC-POIS-066).
      expect(t).toMatch(/^Finance The content below holds 4 invisible characters/);
      expect(res.body.match(/class="marker"/g)).toHaveLength(4);
      expect(t).toContain("In Finance Everyone in Finance can read it.");
      expect(t).toContain("All of the text [U+200B]");
      expect(t).toContain("Written by A colleague Approved by Another colleague, 28 November Review A person approved it for sharing Label");
      for (const name of ["bob", "carol"]) expect(t).not.toContain(name);
      expect(t).toContain("Label handbook");
      expect(t).toMatch(/History Written \d+ \w+(?: \d{4})? Approved \d+ \w+(?: \d{4})? Written with An AI app at app\.example/);
      for (const hidden of ["Sent for approval", "Returned", "steward", "scope"]) expect(t).not.toContain(hidden);
      expect(t).toContain("Warning: another program on the writer&#39;s computer could pretend to be this app. Not known to this server any more. Name chosen by the app Allowed by your admin Dates follow world time (UTC), so a date can be one day off from yours. Based on");
      expect(await logged()).toEqual([`${id} ${w().scopes.fin} read`]);
      expect(await audited()).toBe(1);
    });

    it("says who approved it without a name, and that nobody else did (TC-LEAK-113, decision #381)", async () => {
      const cases: [string, string | null, string][] = [
        [w().bob, w().bob, "Written by A colleague Approved by The same colleague, 28 November. No second person reviewed it. Review"],
        [w().alice, w().carol, "Written by You Approved by A colleague, 28 November Review"],
        [w().bob, w().alice, "Written by A colleague Approved by You, 28 November Review"],
        [w().alice, w().alice, "Written by You Approved by You, 28 November. No second person reviewed it. Review"],
        [w().bob, null, "Written by A colleague Approved by No one yet Review No one has approved it for sharing"],
      ];
      for (const [writer, approver, says] of cases) {
        const id = await shared(w().scopes.fin, "The note", writer);
        await pool().query("update item_versions set approver_handle = $2, approved_at = '2026-11-28T10:00:00Z', trust_level = case when $2::text is null then 'unreviewed' else 'reviewed' end where id = $1", [id, approver]);
        expect(text((await get(alice, note(id))).body)).toContain(says);
      }
    });

    it("names the writer and the approver by display name where they have one, and gives no page when the names cannot be read (REQ-BRAIN-011, REQ-PRIN-026)", async () => {
      const id = await shared(w().scopes.fin, "The note");
      await pool().query("update item_versions set approver_handle = $2, approved_at = '2026-11-28T10:00:00Z', trust_level = 'reviewed' where id = $1", [id, w().carol]);
      const show = (h: string, name?: string) => a.store.changeRecord(h as PersonHandle, (r) => (name === undefined ? void delete r.displayName : void (r.displayName = name)));
      const names = vi.spyOn(a.store, "openRecords");
      try {
        await show(w().bob, "Bob <i>Jones</i>");
        const body = (await get(alice, note(id))).body;
        expect(body).toContain("<bdi>Bob &#60;i&#62;Jones&#60;/i&#62;</bdi>");
        expect(text(body)).toMatch(/Written by Bob \S+Jones\S+ Approved by Another colleague, 28 November/);
        await show(w().carol, "Carol Smith");
        expect(text((await get(alice, note(id))).body)).toContain("Approved by Carol Smith , 28 November");
        // Two people with one name, compared as the admin is warned about it, do not read as one; one person who did both does not read as two.
        await show(w().bob, "carol  smith");
        expect(text((await get(alice, note(id))).body)).toContain("Written by carol smith Approved by Another colleague, also called Carol Smith , 28 November");
        expect(text((await get(await a.browserFor(w().carol), note(id))).body)).toContain("Written by carol smith Approved by You, 28 November");
        await pool().query("update item_versions set approver_handle = writer_handle where id = $1", [id]);
        expect(text((await get(alice, note(id))).body)).toContain("Approved by carol smith , 28 November. No second person reviewed it.");
        await pool().query("update item_versions set approver_handle = $2 where id = $1", [id, w().carol]);
        names.mockImplementation(async (hs) => new Map(hs.map((h) => [h, { kind: "unavailable" } as never])));
        const res = await get(alice, note(id));
        expect([res.statusCode, res.body.includes("The note text")]).toEqual([503, false]);
      } finally {
        names.mockRestore();
        for (const h of [w().bob, w().carol]) await show(h);
      }
    });

    it("says in plain words how the app is known, once, and both levels when that changed (REQ-WRT-021)", async () => {
      const app = async (then: string, now: string, writer = w().bob) => {
        const clientId = `https://${then}${now}.example/client`.toLowerCase();
        await pool().query("insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, status) values ($1, $2, 'client_id_metadata', 'none', '{app.example}', $3, 'approved') on conflict do nothing", [clientId, w().orgId, now]);
        const id = await a.e.put({ scope: w().scopes.fin, kind: "group", status: "published", writer, title: "The note", content: "x", agent: { clientId, level: then, name: "Helper" } });
        const t = text((await get(alice, note(id))).body);
        return /returns to app\.example\. (.*) Allowed by your admin\. Name chosen by the app Helper Dates follow world time/.exec(t)?.[1]?.replace("&#39;", "'");
      };
      expect(await app("A1", "A1")).toBe("It proves its identity with a key or secret.");
      expect(await app("A2", "A2")).toBe("Its identity is tied to its own website.");
      expect(await app("A3", "A3")).toBe("Warning: another program on the writer's computer could pretend to be this app.");
      expect(await app("A3", "A3", w().alice)).toBe("Warning: another program on your computer could pretend to be this app.");
      expect(await app("A4", "A4")).toBe("Warning: Witan cannot confirm which app this is.");
      expect(await app("A2", "A3")).toBe("When it wrote this, its identity was tied to its own website. Now it runs on a computer where another program could pretend to be it. Warning: another program on the writer's computer could pretend to be this app.");
      expect(await app("A4", "A1")).toBe("When it wrote this, Witan could not confirm which app it was. Now it proves its identity with a key or secret. Warning: Witan cannot confirm which app this is.");
      expect(await app("A1", "A2")).toBe("When it wrote this, it proved its identity with a key or secret. Now its identity is tied to its own website.");
      // Whose name it is, the registration says and never the shape of the client ID (#128): only a name the deployment gave stands first.
      const named = async (clientId: string, registration: string | null) => {
        if (registration !== null) await pool().query("insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, status) values ($1, $2, $3, 'none', '{app.example}', 'A1', 'approved') on conflict do nothing", [clientId, w().orgId, registration]);
        const id = await a.e.put({ scope: w().scopes.fin, kind: "group", status: "published", writer: w().bob, title: "The note", content: "x", agent: { clientId, level: "A1", name: "Helper" } });
        return /Written with (.*) Dates follow/.exec(text((await get(alice, note(id))).body))?.[1];
      };
      expect(await named("https://given.example/client", "pre_registered")).not.toContain("Name chosen by the app");
      expect(await named("gone-app", null)).toMatch(/^An AI app with client ID gone-app.* Name chosen by the app Helper$/);
    });

    it("the person's own notes: waiting says the fixed line, returned says when and gives no cause, and nobody else opens them (TC-LEAK-088)", async () => {
      const asked = await a.proposal({ title: "Alice asks" });
      const blocked = await a.proposal({ title: "Alice asks too", requires: [w().scopes.other] });
      const back = await mine("Alice got back");
      await returned(back);
      const texts = await Promise.all([asked, blocked].map(async (id) => text((await get(alice, note(id))).body).replace(/Alice asks( too)?/, "")));
      expect(texts[0]).toContain("Waiting for approval You asked to share it with Finance . For now, only you and the people who are asked to approve it can read it. If it is approved, everyone in Finance can read it. You see the answer here. If you or your AI app saw notes from other places, or someone else&#39;s request, before writing a note, more people may have to agree to it first. Until then, the people who approve for the place you chose may not see it.");
      expect(texts[1]).toBe(texts[0]);
      expect(text((await get(alice, note(back))).body)).toMatch(/Only you can see this Returned to you on 2 December\. Not shared\. Alice got back text Written by You Review No one has approved it for sharing/);
      const random = await get(alice, note("iv_00000000000000000000000000"));
      expect(random.statusCode).toBe(404);
      const read = await audited();
      // Who may approve it now is sent to the request; that says no title and records nothing. Everyone else gets the answer of a random reference, the
      // steward too while a declassification is open.
      const carol = await a.browserFor(w().carol);
      for (const headers of [own, { "sec-fetch-site": "cross-site" }]) {
        const sent = await get(carol, note(asked), headers);
        expect([sent.statusCode, sent.headers["location"], sent.headers["cache-control"], sent.body]).toEqual([303, `/approvals/${asked}`, "private, no-store", ""]);
      }
      expect((await get(carol, note(asked), { ...own, "sec-purpose": "prefetch" })).headers["location"]).toBeUndefined();
      expect([await logged(w().carol), await audited()]).toEqual([[], read]);
      expect((await get(carol, `/approvals/${asked}`)).statusCode).toBe(200);
      const [steward, source] = [w().carol, a.hana];
      await pool().query("delete from readlog.entries where person_handle = $1", [steward]);
      for (const [who, ids] of [[steward, [blocked, back]], [source, [asked, blocked, back]], [w().bob, [asked, back]], [a.admin, [asked, back]]] as const) {
        const browser = await a.browserFor(who);
        for (const id of ids) {
          const res = await get(browser, note(id));
          expect([res.statusCode, res.body]).toEqual([404, random.body]);
        }
        expect(await logged(who)).toEqual([]);
      }
      const hidden = await shared(w().scopes.other, "People one");
      await a.e.put({ scope: w().scopes.fin, kind: "group", status: "withheld", writer: w().carol, title: "Withheld", content: "x" }).then(async (id) => expect((await get(alice, note(id))).body).toBe(random.body));
      for (const id of [hidden, "x"]) expect((await get(alice, note(id))).body).toBe(random.body);
    });
  });

  describe("a note that was replaced (REQ-BRAIN-011, 014)", () => {
    /** A correction by alice, as the tools and the approval leave it: published in the place of the note, or still waiting. */
    const correction = async (of: string, title: string, o: { waits?: boolean; draft?: boolean } = {}) => {
      const shared = !o.waits && !o.draft;
      const scope = shared ? w().scopes.fin : w().scopes.priv.alice;
      const id = await younger(await a.e.put({ scope, kind: shared ? "group" : "private", status: shared ? "published" : o.waits ? "pending" : "private", writer: w().alice, title, content: `${title} text`, supersedes: of, ...(o.waits ? { target: { id: w().scopes.fin, kind: "group" as const } } : {}) }));
      if (!o.waits) await replace(of);
      return id;
    };
    const replace = async (id: string) => {
      await pool().query("update item_versions set status = 'superseded', superseded_at = '2026-12-03T10:00:00Z' where id = $1", [id]);
      await pool().query("insert into version_events (version_id, event, actor_handle, at) values ($1, 'supersede', $2, '2026-12-03T10:00:00Z')", [id, w().carol]);
    };
    const SIGNS = /older|replaced/i;
    /** The row of a shared note as its delete will leave it; no tool does that yet. */
    const tombstone = (id: string) =>
      pool().query(
        "update item_versions set status = 'erased', body = null, dek_id = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, version_number = null, approver_handle = null, supersedes = null, erased_at = now(), erase_action_id = 'act_x' where id = $1",
        [id],
      );

    it("opens for whoever may read it, says that it is an older version and leads to the next one, and back; neither title is shown or recorded", async () => {
      const old = await shared(w().scopes.fin, "First text");
      const waiting = [await correction(old, "Waiting text", { waits: true })];
      // A correction that only waits is no sign on the note, for its writer neither.
      const before = await get(alice, note(old));
      expect(text(before.body)).not.toMatch(SIGNS);
      expect(before.body).not.toContain(waiting[0]);
      const next = await correction(old, "Second text");
      // One that waits has an ID before the one that replaced it, and one an ID after it: the order of the IDs decides nothing.
      while (!waiting.some((x) => x < next) || !waiting.some((x) => x > next)) waiting.push(await correction(old, "Waiting text", { waits: true }));
      await pool().query("delete from readlog.entries");
      const res = await get(alice, note(old));
      expect(text(res.body)).toMatch(/In Finance Everyone in Finance can read it\. This is an older version\. It was replaced on 3 December(?: \d{4})?\. Open the version that replaced it/);
      expect(res.body).toContain(`<a href="${note(next)}">Open the version that replaced it</a>`);
      expect(text(res.body)).toContain("First text text");
      for (const hidden of ["Second text", ...waiting, "Waiting text"]) expect(res.body).not.toContain(hidden);
      expect(await logged()).toEqual([`${old} ${w().scopes.fin} read`]);
      const now = await get(alice, note(next));
      expect(now.body).toContain(`This version replaced an older one. <a href="${note(old)}">Open the older version</a>`);
      expect(now.body).not.toContain("First text");
      // The history says that it was replaced, to every reader and without who did it; that of the new version does not.
      expect(text(res.body)).toMatch(/Replaced 3 December/);
      expect(text(res.body)).not.toMatch(/Replaced 3 December[^.]*(?:carol|colleague)/i);
      expect(text(now.body)).not.toMatch(/Replaced \d/);
      // Someone outside the place gets the one "not found".
      const bob = await a.browserFor(w().bob);
      expect((await get(bob, note(old))).statusCode).toBe(404);
    });

    it("is not linked when its row does not match its key, and an admin is told (REQ-CRYPT-122)", async () => {
      const old = await shared(w().scopes.fin, "First text");
      // A note of People that storage access moved into Finance, as the one that replaced it.
      const moved = await a.e.put({ scope: w().scopes.other, kind: "group", status: "published", writer: w().bob, title: "Moved", content: "x", supersedes: old });
      await pool().query("update item_versions set scope_id = $2 where id = $1", [moved, w().scopes.fin]);
      await replace(old);
      const res = await get(alice, note(old));
      expect(text(res.body)).toContain("This is an older version.");
      expect(res.body).not.toContain(moved);
      expect(text((await get(alice, note(await correction(moved, "Of the moved one", { waits: true })))).body)).not.toContain("This is a correction");
      await settleAllAlerts();
      expect((await pool().query("select kind from integrity_alerts")).rows).toEqual([{ kind: "item_missing_data_key" }]);
    });

    it("the writer's page of a correction says so, in words that follow the corrected note alone, and says nothing when the writer may not read it (REQ-BRAIN-030 item 8)", async () => {
      const old = await shared(w().scopes.fin, "First text");
      const plain = async (id: string) => (await get(alice, note(id))).body.replace(/<h1[^]*?<\/h1>/, "").replace(/Alice (?:asks|got back) text/, "").replaceAll(id, "ID");
      const waits = await correction(old, "Alice asks", { waits: true });
      const back = await younger(await a.e.put({ scope: w().scopes.priv.alice, kind: "private", status: "private", writer: w().alice, title: "Alice got back", content: "Alice got back text", supersedes: old }));
      await returned(back);
      const none = [await younger(await a.e.put({ scope: w().scopes.priv.alice, kind: "private", status: "pending", writer: w().alice, title: "Alice asks", content: "Alice asks text", target: { id: w().scopes.fin, kind: "group" } })), await mine("Alice got back")] as const;
      await returned(none[1]);
      await pool().query("update item_versions set created_at = '2026-12-01T00:00:00Z' where id = any($1::text[])", [[waits, back, ...none]]);
      const link = `<a href="${note(old)}">Open the note it corrects</a>`;
      const IF_APPROVED = "If it is approved, everyone in Finance can read it.";
      const says = async (id: string) => text((await get(alice, note(id))).body);

      expect(await says(waits)).toMatch(/may not see it\. This is a correction\. If it is approved, it replaces a note in Finance ?\. Open the note it corrects Alice asks text/);
      expect(await says(waits)).toContain(IF_APPROVED);
      expect(await says(back)).toMatch(/Returned to you on 2 December\. Not shared\. This is a correction of a note in Finance ?\. Open the note it corrects Alice got back text/);
      const bodies = async () => Promise.all([waits, back].map(async (id) => (await get(alice, note(id))).body));
      for (const body of await bodies()) expect(body).toContain(link);

      await replace(old);
      await pool().query("delete from readlog.entries");
      expect(await says(waits)).toMatch(/This is a correction of a note in Finance that has been replaced since\. It can no longer be published\. To change the note, ask your AI app to correct the newest version\. Open the note it corrects/);
      expect(await says(waits)).not.toContain("If it is approved");
      expect(await says(waits)).toContain("You see the answer here.");
      expect(await says(back)).toMatch(/This is a correction of a note in Finance that has been replaced since\. It can no longer replace that note\. To change the note, ask your AI app to correct the newest version\. Open the note it corrects/);
      for (const body of await bodies()) {
        expect(body).toContain(link);
        // No title, no date of the replacement, and nothing in the history of the correction.
        expect(text(body)).not.toMatch(/First text|3 December|Replaced \d/);
      }
      expect([...new Set((await logged()).map((x) => x.split(" ")[0]))].sort()).toEqual([waits, back].sort());

      // Withheld, gone from its place or not readable: the page of a note that corrects none.
      const same = async (label: string) => {
        for (const [i, id] of [waits, back].entries()) expect(await plain(id), label).toBe(await plain(none[i] as string));
      };
      await pool().query("update item_versions set status = 'withheld' where id = $1", [old]);
      await same("withheld");
      await unmember(w().alice, "G-fin");
      try {
        for (const status of ["superseded", "published", "withheld"]) {
          await pool().query("update item_versions set status = $2, superseded_at = case when $2 = 'superseded' then now() end where id = $1", [old, status]);
          await same(`left, ${status}`);
        }
        await tombstone(old);
        await same("left, erased");
      } finally {
        await member(w().alice, "G-fin");
      }
      await same("erased");
    });

    it("is in no list, no search and no number, and is marked where another note is based on it (TC-LEAK-105)", async () => {
      const old = await shared(w().scopes.fin, "First text", w().alice);
      const next = await correction(old, "Second text");
      const [based, org] = [await shared(w().scopes.fin, "Summary"), await shared(w().scopes.org, "Org summary")];
      for (const x of [based, org]) await a.e.cite(x, [old]);
      await a.e.cite(old, [org]);
      for (const url of [place(w().scopes.fin), `/brain/wrote/${w().scopes.fin}`]) {
        const body = (await get(alice, url)).body;
        expect(body, url).toContain(next);
        expect(body, url).not.toContain(old);
      }
      expect(text((await get(alice, "/brain")).body)).toContain("Finance 2 notes");
      const found = (await search(alice, { q: "First Second text" })).body;
      expect(found).toContain(next);
      expect(found).not.toContain(old);
      expect(text((await get(alice, note(based))).body)).toContain("First text In Finance , older version");
      expect(text((await get(alice, note(org))).body)).toContain("A note in Finance Older version. Open it to see its title");
      // And it is no longer named as a note that uses another one.
      expect((await get(alice, note(org))).body.split("Used in")[1] ?? "").not.toContain(old);
    });

    it("a draft its writer replaced opens for the writer alone, and a published note tells its readers nothing of the draft before it", async () => {
      const first = await mine("Draft one");
      const second = await correction(first, "Draft two", { draft: true });
      const body = (await get(alice, note(first))).body;
      expect(text(body)).toMatch(/Only you can see this This is an older version\. It was replaced on 3 December/);
      expect(body).toContain(note(second));
      expect((await get(alice, "/brain/mine")).body).not.toContain(first);
      const carol = await a.browserFor(w().carol);
      expect((await get(carol, note(first))).statusCode).toBe(404);
      // A correction of an own draft is no correction of a shared note.
      expect(text((await get(alice, note(second))).body)).not.toContain("This is a correction");
      const shared = await correction(second, "Shared");
      const hers = (await get(carol, note(shared))).body;
      expect(text(hers)).not.toMatch(SIGNS);
      for (const d of [first, second]) expect(hers).not.toContain(d);
      expect((await get(alice, note(shared))).body).toContain(note(second));
      // Who left the place still has the draft, and no link to what replaced it.
      await unmember(w().alice, "G-fin");
      try {
        const left = (await get(alice, note(second))).body;
        expect(text(left)).toContain("This is an older version.");
        expect(left).not.toContain(shared);
      } finally {
        await member(w().alice, "G-fin");
      }
    });
  });

  // REQ-ERA-004, REQ-WRT-060, TC-LEAK-105: a tombstone and a hidden note read as a note that never was. A person erases only notes of their own that are not shared
  // (`brain_delete`), and no tool hides one yet, so that state is set here.
  describe("a note that was taken away", () => {
    it.each(["erased by its writer", "withheld"] as const)("%s: every page that showed it, or linked to it, is the page without it", async (how) => {
      const erased = how === "erased by its writer";
      const put = async (title: string, o: { status?: "superseded" | "pending"; supersedes?: string } = {}) => {
        const shares = !erased && o.status !== "pending";
        return younger(await a.e.put({ scope: shares ? w().scopes.fin : w().scopes.priv.alice, kind: shares ? "group" : "private", status: o.status ?? (shares ? "published" : "private"), writer: w().alice, title, content: `${title} text`, ...(o.supersedes ? { supersedes: o.supersedes } : {}), ...(o.status === "pending" ? { target: { id: w().scopes.fin, kind: "group" as const } } : {}) }));
      };
      // `next` replaced a draft or a version that goes, `plain` never had one; `user` is based on the note that goes, and that one on `base`.
      const old = await put("Zebra old", { status: "superseded" });
      const next = await put("Next", { supersedes: old });
      const plain = await put("Next");
      const base = await shared(w().scopes.fin, "Base");
      const user = await put("User");
      const pages: Record<string, () => Promise<string>> = {
        home: async () => (await get(alice, "/brain")).body,
        mine: async () => (await get(alice, "/brain/mine")).body,
        place: async () => (await get(alice, place(w().scopes.fin))).body,
        wrote: async () => (await get(alice, "/brain/wrote")).body,
        "wrote in one place": async () => (await get(alice, `/brain/wrote/${w().scopes.fin}`)).body,
        search: async () => (await search(alice, { q: "zebra next" })).body,
        "what is based on it": async () => (await get(alice, note(user))).body,
        "what it is based on": async () => (await get(alice, note(base))).body,
        "the rest of Based on": async () => (await get(alice, `${note(user)}/based`)).body,
        "the rest of Used in": async () => (await get(alice, `${note(base)}/used`)).body,
      };
      const all = async () => {
        const out: Record<string, string> = {};
        for (const [name, open] of Object.entries(pages)) {
          await later(1); // within the allowance of REQ-BRAIN-008
          out[name] = await open();
        }
        return out;
      };
      const without = await all();

      const gone = await put("Zebra note");
      const asked = await put("Zebra asked", { status: "pending", supersedes: base });
      if (erased) await a.e.cite(user, [gone]);
      else await a.e.cite(user, [gone, old]);
      await a.e.cite(gone, [base]);
      const before = await all();
      const shown = ["home", "search", "what is based on it", "what it is based on", ...(erased ? ["mine"] : ["place", "wrote", "wrote in one place"])];
      for (const name of shown) expect(text(before[name] as string), name).not.toBe(text(without[name] as string));
      expect((await get(alice, note(next))).body).toContain(note(old));
      expect((await get(alice, note(gone))).statusCode).toBe(200);

      const taken = [old, gone, asked];
      for (const id of erased ? taken : [asked]) expect((await a.e.call("brain_delete", { item_id: id }, { person: w().alice })).isError, id).toBe(false);
      if (!erased) await pool().query("update item_versions set status = 'withheld' where id = any($1::text[])", [[old, gone]]);
      await pool().query("delete from readlog.entries");

      const after = await all();
      for (const name of Object.keys(pages)) {
        expect(text(after[name] as string), name).toBe(text(without[name] as string));
        for (const id of taken) expect(after[name], name).not.toContain(id);
      }
      // The page of its successor is that of a note that never had one before it, its history too.
      const norm = (body: string, id: string) => text(body).replaceAll(id, "ID").replace(/\d+ December/g, "DAY");
      const page = (await get(alice, note(next))).body;
      expect(norm(page, next)).toBe(norm((await get(alice, note(plain))).body, plain));
      expect(page).not.toContain(old);
      // And its own address is that of a note that does not exist, for its writer, who saw it a moment ago, and for a colleague.
      const carol = await a.browserFor(w().carol);
      for (const b of [alice, carol]) {
        const none = await get(b, note("iv_00000000000000000000000000"));
        for (const url of taken.flatMap((id) => [note(id), `${note(id)}/based`, `${note(id)}/used`])) {
          const res = await get(b, url);
          expect([res.statusCode, text(res.body)], url).toEqual([404, text(none.body)]);
        }
      }
      for (const x of await logged()) for (const id of taken) expect(x).not.toContain(id);
    });
  });

  describe("the links of a note (REQ-BRAIN-014 to 017)", () => {
    /** The rows of a side: its text, and whether it is a link inside the brain. */
    const side = (body: string, name: "based" | "used") => {
      const part = new RegExp(`<div class="side ${name}">([^]*?)</div>`).exec(body)?.[1];
      return part === undefined ? null : [...part.matchAll(/<li>([^]*?)<\/li>/g)].map((m) => text(m[1] ?? "").replace(/ ,/g, ","));
    };
    const drawn = (body: string, name: "based" | "used") => (new RegExp(`<span class="lines ${name}">([^]*?)</span>`).exec(body)?.[1]?.match(/<path/g) ?? []).length;

    it("from a note of a group: titles of the same place and of the whole company, places for the rest, and none of those is opened or recorded (TC-LEAK-108)", async () => {
      await member(w().alice, "G-hr");
      const org = await shared(w().scopes.org, "Org one");
      const fin = await shared(w().scopes.fin, "Fin one");
      const other1 = await shared(w().scopes.other, "People one");
      const other2 = await shared(w().scopes.other, "People two");
      const id = await shared(w().scopes.fin, "The note");
      try {
        const own1 = await mine("Alice keeps");
        await a.e.cite(id, [other1, org, other2, fin]);
        await a.e.cite(own1, [id]);
        for (const x of [other1, other2, own1]) await spoil(x);
        const audit = vi.spyOn(ReadAudit.prototype, "write");
        const body = (await get(alice, note(id))).body;
        expect(audit.mock.calls.map(([shown]) => shown)).toEqual([new Map([[org, "title"], [fin, "title"], [id, "content"]])]);
        audit.mockRestore();
        expect(side(body, "based")).toEqual(["A note in People (1) Open it to see its title", "Org one In Acme", "A note in People (2) Open it to see its title", "Fin one In Finance"]);
        expect(side(body, "used")).toEqual(["One of your own notes Not shared"]);
        expect([drawn(body, "based"), drawn(body, "used")]).toEqual([4, 1]);
        expect(text(body)).toContain("The writer or their AI app named these links. Witan does not check that they are right.");
        expect(await logged()).toEqual([`${id} ${w().scopes.fin} read`, `${org} ${w().scopes.org} listed`, `${fin} ${w().scopes.fin} listed`].sort());
      } finally {
        await unmember(w().alice, "G-hr");
      }
      // A link ends with the membership, and nothing takes its place (TC-LEAK-106).
      expect(side((await get(alice, note(id))).body, "based")).toEqual(["Org one In Acme", "Fin one In Finance"]);
      expect((await get(alice, note(other1))).statusCode).toBe(404);
    });

    it("from a private note: a title only when the place it has now is the place it was read from (TC-LEAK-108)", async () => {
      const [read, moved, unread] = [await shared(w().scopes.fin, "Fin read"), await shared(w().scopes.fin, "Fin moved"), await shared(w().scopes.fin, "Fin unread")];
      const id = await mine("My summary");
      await a.e.cite(id, [read, moved, unread]);
      await a.e.source(id, read, "declared", w().scopes.fin);
      await a.e.source(id, moved, "declared", w().scopes.other);
      await a.e.source(id, unread, "chain", w().scopes.fin, read);
      expect(side((await get(alice, note(id))).body, "based")).toEqual(["Fin read In Finance", "A note in Finance (1) Open it to see its title", "A note in Finance (2) Open it to see its title"]);
    });

    it("a link the person may not follow leaves no sign: the page is the page without it (TC-LEAK-104, 105, 109)", async () => {
      const org = await shared(w().scopes.org, "Org one");
      const make = async () => shared(w().scopes.fin, "The note");
      const [plain, full, alone] = [await make(), await make(), await make()];
      await a.e.cite(plain, [org]);
      const hidden = [await shared(w().scopes.other, "People one"), await mine("Bob keeps", "bob"), await a.proposal({ title: "Bob asks", writer: w().bob, target: w().scopes.fin })];
      const withheld = await a.e.put({ scope: w().scopes.fin, kind: "group", status: "withheld", writer: w().carol, title: "Withheld", content: "x" });
      await a.e.cite(full, [...hidden, withheld, org]);
      await a.e.cite(alone, [...hidden, withheld]);
      for (const h of [...hidden, withheld]) await a.e.cite(h, [full, alone].filter((x) => x !== h));
      await a.e.source(full, hidden[0] as string, "observed", w().scopes.other);
      // The time of a note differs with its hour: only the note's own ID and dates are taken out.
      const norm = (body: string, id: string) => body.replaceAll(id, "ID").replace(/name="csrf" value="[^"]+"/g, "").replace(/<time[^>]*>[^<]*<\/time>/g, "").replace(/\d+ December/g, "DAY");
      expect(norm((await get(alice, note(full))).body, full)).toBe(norm((await get(alice, note(plain))).body, plain));
      const none = (await get(alice, note(alone))).body;
      for (const sign of ["Based on", "Used in", "This note", "class=\"links\""]) expect(none).not.toContain(sign);
      for (const s of ["based", "used"]) expect(text((await get(alice, `${note(alone)}/${s}`)).body)).toContain("There are no more links.");
      expect((await get(alice, `${note(hidden[0] as string)}/used`)).statusCode).toBe(404);
    });

    it("draws six of a side and lists 25; Show more gives the rest, newest first, with no number and no title of the note (TC-LEAK-107)", async () => {
      const id = await shared(w().scopes.fin, "The note");
      for (let i = 0; i < 27; i++) await a.e.cite(await shared(w().scopes.fin, `User ${i}.`), [id]);
      const body = (await get(alice, note(id))).body;
      const used = side(body, "used") ?? [];
      expect([used.length, used[0], drawn(body, "used"), side(body, "based")]).toEqual([25, "User 26. In Finance", 6, null]);
      const href = /href="([^"]+)">Show more/.exec(body)?.[1] ?? "";
      expect(text(body)).toContain("Used in Notes that were made with this one. User 26. In Finance");
      expect(text(body)).toContain("Show more links under Used in");
      expect(text(body)).not.toMatch(/\b27\b(?! December)/);
      const rest = await get(alice, href);
      expect(text(rest.body)).toMatch(/^Back to the note Used in Notes that were made with this one\. User 1\. In Finance User 0\. In Finance Previous page This is the last page\./);
      expect(rest.body).not.toContain("The note");
      expect(await logged()).toHaveLength(28);
      const cursor = href.split("cursor=")[1] ?? "";
      expect(text((await get(alice, `${note(id)}/based?cursor=${cursor}`)).body)).toContain("out of date");
    });

    it("an address outside the brain shows its host, is opened by nobody but the person, and is a link only when it is a web address (TC-POIS-063)", async () => {
      const id = await a.e.put({
        scope: w().scopes.fin,
        kind: "group",
        status: "published",
        writer: w().bob,
        title: "The note",
        content: "x",
        external: [
          { position: 0, uri: "https://evil.example/a", title: "bank.example <b>" },
          { position: 1, uri: "javascript:alert(1)", title: "Click" },
          { position: 2, uri: "https://docs.example/b" },
          { position: 3, uri: `${new URL(a.e.k.db.cfg.publicBaseUrl).origin}/brain/mine`, title: "Price list" },
        ],
      });
      const res = await get(alice, note(id));
      expect(side(res.body, "based")).toEqual(["bank.example &#60;b&#62; evil.example, outside Witan, not checked", "Click javascript:alert(1), outside Witan, not checked", "https://docs.example/b docs.example, outside Witan, not checked", "Price list http://localhost:3000/brain/mine, an address on this server"]);
      expect(res.body).toContain('href="https://evil.example/a" rel="noopener noreferrer"');
      expect(res.body).not.toContain('href="javascript');
      expect(res.body).not.toContain('href="http://localhost');
      // The further page shows a part of the note: it is a read of it.
      await pool().query("delete from readlog.entries");
      expect((await get(alice, `${note(id)}/based`)).body).toContain("docs.example");
      expect(await logged()).toEqual([`${id} ${w().scopes.fin} read`]);
    });
  });
});
