// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The links under a note (spec/security/conformance-cases.md "Brain page", TC-LEAK-104 to 109; REQ-BRAIN-014 to 017). Written from the spec text. Each case writes the
// notes that are linked to itself: in a full run F1 and ORG1 are named by the notes of many earlier cases.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { nextPageHref } from "../admin-driver.js";
import type { Pg } from "../pages.js";
import { confirmOnPage, deleteOnPage, queueLists, stateOf, withdraw } from "./approval-support.js";
import { brainSupport, notePath, side, whole, type Note } from "./brain-support.js";
import { fixtureSanity, getItem } from "./leak.js";
import type { World } from "./world.js";

export function brainLinkCases(w: World): void {
  const S = brainSupport(w);
  const { a, session, quiet, seed, write, note, same, nothingAt, entries, asks, sourcesOf } = S;
  const ids = (p: Pg, heading: "Based on" | "Used in"): string[] => (side(p, heading) ?? []).map((l) => l.id);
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
  /** How many lines the picture draws (the icons of the page are drawn with paths too). */
  const drawn = (p: Pg): number => [...p.html.matchAll(/<span class="lines [\s\S]*?<\/svg>/g)].flatMap((m) => m[0].match(/<path\b/g) ?? []).length;
  /** The page says nothing of the note: not its ID, its title or its content. */
  const noSign = (p: Pg, n: Note, label: string): void => {
    for (const s of [n.id, n.title, n.content]) expect(whole(p), label).not.toContain(s);
  };

  describe("TC-LEAK Brain page links", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await a.resetTime();
      w.forget();
      await fixtureSanity(w, "end");
    }, 240_000);

    it("TC-LEAK-104 a hidden note that uses this one leaves no sign", { timeout: 300_000 }, async () => {
      // REQ-AUTHZ-030, 031, 033; REQ-RET-007; REQ-BRAIN-014, 016
      await quiet();
      const [n1, n2, o, f] = [await seed("org"), await seed("org"), await seed("org"), await seed("S-fin")];
      const u = await seed("S-fin", { sources: [n1.id] });
      const u2 = await seed("org", { sources: [f.id, o.id] });
      const bob = await session("bob");
      const [p1, p2, p3] = [await note(bob, n1.id), await note(bob, n2.id), await note(bob, u2.id)];
      same(p1, p2, [n1, n2].flatMap((n) => [n.id, n.title, n.content]), "the pages of N1 and N2");
      for (const p of [p1, p2]) expect(p.html, "no side and no text about one").not.toMatch(/Used in|class="links"/);
      expect(ids(p3, "Based on"), "the page of U2 shows one source").toEqual([o.id]);
      expect(p3.text, "and no sign of a second").not.toMatch(/Show more|\(1\)|\(2\)|hidden|not shown|another source|S-fin/i);
      expect(drawn(p3), "nor in the picture").toBe(1);
      for (const p of [p1, p2, p3]) for (const n of [u, f]) noSign(p, n, "nothing of U or F1");
      const alice = await session("alice");
      expect(ids(await note(alice, n1.id), "Used in"), "control: alice's page of N1 links to U").toEqual([u.id]);
      expect(ids(await note(alice, u2.id), "Based on").sort(), "control: and her page of U2 has both sources").toEqual([f.id, o.id].sort());
    });

    it("TC-LEAK-105 which versions a link may show", { timeout: 600_000 }, async () => {
      // REQ-AUTHZ-022, 030; REQ-SEC-039; REQ-BRAIN-014
      await quiet();
      const f = await seed("S-fin");
      const published = await seed("S-fin", { sources: [f.id] });
      const hers = [await write("hana", { sources: [f.id] }), await write("hana", { target: "S-fin", sources: [f.id] })];
      const alices = [await write("alice", { sources: [f.id] }), await write("alice", { target: "S-fin", sources: [f.id] })];
      const pf3 = await write("alice");
      // Two notes that are replaced: one names F1 and its successor does not, the other is a source of V.
      const [names, source] = [await write("alice", { target: "S-fin", sources: [f.id] }), await write("alice", { target: "S-fin" })];
      for (const p of [names, source]) await confirmOnPage(await session("carol"), p.marker);
      expect(ids(await note(await session("hana"), f.id), "Used in"), "control: F1 is used in the note while that is published").toContain(names.versionId);
      const v = await write("alice", { target: "S-fin", sources: [pf3.itemId, source.itemId] });
      await confirmOnPage(await session("carol"), v.marker);
      for (const p of [names, source]) {
        const next = await write("alice", { corrects: p.itemId });
        await confirmOnPage(await session("carol"), next.marker);
        expect(await stateOf(w, p), "setup: it is replaced").toBe("superseded");
      }
      const sent = await w.call("alice", "claude", "brain_propose", { item_id: pf3.itemId, target_scope_id: w.scope("S-fin") });
      expect(sent.isError, sent.text).toBe(false);
      expect(await queueLists(await session("carol"), (alices[1] as { marker: string }).marker), "control: carol may review PF2").toBe(true);
      await inGroup("G-fin", "dave", async () => {
        const own: Record<string, string[]> = { hana: hers.map((p) => p.versionId), alice: alices.map((p) => p.versionId), carol: [], dave: [] };
        for (const [user, mine] of Object.entries(own)) {
          const b = await session(user);
          const p = await note(b, f.id);
          expect(ids(p, "Used in").sort(), `${user}: the published note and ${user}'s own`).toEqual([published.id, ...mine].sort());
          for (const s of [names.versionId, names.marker]) expect(whole(p), `${user}: no sign of the replaced note`).not.toContain(s);
          for (const x of [...hers, ...alices]) if (!mine.includes(x.versionId)) for (const s of [x.versionId, x.marker]) expect(whole(p), `${user}: no sign of a note of someone else`).not.toContain(s);
          const pv = await note(b, v.versionId);
          expect(ids(pv, "Based on").sort(), `${user}: V's sources`).toEqual([source.versionId, ...(user === "alice" ? [pf3.versionId] : [])].sort());
          const row = pv.html.split("<li>").filter((li) => li.includes(source.versionId));
          expect(row, `${user}: the replaced source stands there once`).toHaveLength(1);
          expect(row[0], `${user}: marked as an older version`).toMatch(/\bolder version\b/i);
          if (user !== "alice") expect(whole(pv), `${user}: no sign of PF3`).not.toMatch(new RegExp(`${pf3.versionId}|${pf3.marker}`));
        }
      });
      await withdraw(w, "hana", hers[1] as (typeof hers)[0]);
      await withdraw(w, "alice", alices[1] as (typeof hers)[0]);
      await withdraw(w, "alice", pf3);
    });
    it("TC-LEAK-105 a withheld and an erased note are in no link", { timeout: 300_000 }, async () => {
      // REQ-AUTHZ-022, 030; REQ-SEC-039; REQ-BRAIN-014
      await quiet();
      const [f, base] = [await seed("S-fin"), await seed("S-fin")];
      const published = await seed("S-fin", { sources: [f.id] });
      const [withheld, erased] = [await seed("S-fin", { sources: [f.id, base.id] }), await seed("S-fin", { sources: [f.id] })];
      const usedIn = async (user: string): Promise<Pg> => note(await session(user), f.id);
      expect(ids(await usedIn("hana"), "Used in").sort(), "control: while they are published all three are there").toEqual([published.id, withheld.id, erased.id].sort());
      for (const n of [base, erased]) await deleteOnPage(w, "carol", await session("carol"), { itemId: n.id, versionId: n.id });
      expect(String((await a.inspect(withheld.id)).fields["status"]), "setup").toBe("withheld");
      await inGroup("G-fin", "dave", async () => {
        for (const user of ["hana", "alice", "carol", "dave"]) {
          const p = await usedIn(user);
          expect(ids(p, "Used in"), `${user}: the published note alone`).toEqual([published.id]);
          for (const n of [withheld, erased]) noSign(p, n, `${user}: no sign of the others`);
        }
      });
    });

    it("TC-LEAK-106 a link ends with the membership", { timeout: 300_000 }, async () => {
      // REQ-SEC-013, REQ-AUTHZ-032; REQ-BRAIN-010, 014. Built-in directory: on the next request.
      await quiet();
      const [o, unused] = [await seed("org"), await seed("org")];
      const u = await seed("S-fin", { sources: [o.id] });
      const bob = await session("bob");
      await inGroup("G-fin", "bob", async () => {
        expect(ids(await note(bob, o.id), "Used in"), "control: bob's page has the link").toEqual([u.id]);
        expect((await note(bob, u.id)).text, "control: and it opens").toContain(u.content);
      });
      const after = await note(bob, o.id);
      noSign(after, u, "no link");
      same(after, await note(bob, unused.id), [o, unused].flatMap((n) => [n.id, n.title, n.content]), "no sign that there was one: as the page of a note that nothing ever named");
      await nothingAt(bob, notePath(u.id), "the old link");
    });

    it("TC-LEAK-107 the number of links tells nothing", { timeout: 600_000 }, async () => {
      // REQ-AUTHZ-031; REQ-RET-009; REQ-BRAIN-014, 016
      await quiet();
      const [n3, n4] = [await seed("org"), await seed("org")];
      const [sales, fin, org]: [string[], Note[], string[]] = [[], [], []];
      for (let i = 0; i < 30; i++) {
        if (i % 4 === 1 && sales.length < 7) sales.push((await seed("S-sales", { sources: [n4.id] })).id);
        else fin.push(await seed("S-fin", { sources: [n4.id] }));
        org.push((await seed("org", { sources: [n3.id] })).id);
      }
      expect([sales.length, fin.length]).toEqual([7, 23]);
      const bob = await session("bob");
      const few = await note(bob, n4.id);
      expect(ids(few, "Used in"), "exactly the S-sales notes, newest first").toEqual([...sales].reverse());
      expect(few.html, "no sign of more").not.toMatch(/Show more|cursor=|\b(?:23|30) (?:more|links|notes)\b/);
      for (const n of fin) noSign(few, n, "nothing of S-fin");
      expect(drawn(few), "the picture has at most 6").toBe(6);
      const first = await note(bob, n3.id);
      expect(ids(first, "Used in"), "the first 25, newest first").toEqual([...org].reverse().slice(0, 25));
      expect(drawn(first)).toBe(6);
      const more = first.links().find((l) => /cursor=/.test(l.href));
      expect(more?.text, "a sign of more, without a number").toMatch(/^Show more\D*$/);
      expect(first.text, "no number of links").not.toMatch(/\b(?:5|25|30) (?:more|links|notes)\b/);
      expect(first.html, "no further page loads on its own").not.toMatch(/rel="[^"]*(?:next|prefetch|prerender|preload)|http-equiv="refresh"/i);
      const next = S.live(await bob.get((more as { href: string }).href), "the next page of links");
      expect(next.links().flatMap((l) => /^\/brain\/notes\/([^/?]+)$/.exec(l.href)?.[1] ?? []).filter((id) => id !== n3.id), "the other 5").toEqual([...org].reverse().slice(25));
      expect(nextPageHref(next), "and no sign of more").toBeUndefined();
      expect(next.text).not.toContain("Show more");
    });

    it("TC-LEAK-108 opening a note ties nobody to a linked note", { timeout: 600_000 }, async () => {
      // REQ-SEC-070 item 6, 084; REQ-CRYPT-073; REQ-BRAIN-012, 013, 015
      await inGroup("G-sales", "hana", async () => {
        await quiet();
        const o = await seed("org");
        const [u, u3] = [await seed("S-fin", { sources: [o.id] }), await seed("org", { sources: [o.id] })];
        const hana = await session("hana");
        const page = await note(hana, o.id);
        const links = side(page, "Used in") ?? [];
        expect(links.map((l) => l.id).sort(), "both links are shown").toEqual([u.id, u3.id].sort());
        expect(links.find((l) => l.id === u3.id)?.text, "U3 with its title").toContain(u3.title);
        expect(links.find((l) => l.id === u.id)?.text, "U with the name of its scope").toContain("S-fin");
        for (const s of [u.title, u.content]) expect(whole(page), "and no canary of U").not.toContain(s);
        const h1 = await write("hana", { target: "S-sales" });
        const seen = await entries("hana");
        expect(seen, "the title of U3 is recorded as listed").toContain(`${u3.id} ${w.scope("org")} listed`);
        expect(seen.filter((e) => e.startsWith(u.id)), "and nothing of U").toEqual([]);
        const audit = (await a.operator("witan", ["read-audit"])).stdout;
        expect(audit, "control: the read audit names O").toContain(o.id);
        expect(audit, "and not U").not.toContain(u.id);
        expect(await asks(h1), "H1 waits for nobody else").toEqual([]);
        expect(await queueLists(await session("frank"), h1.marker), "H1 is in frank's queue at once").toBe(true);
        expect((await note(hana, u.id)).text, "the link shows U in full").toContain(u.content);
        const h2 = await write("hana", { target: "S-sales" });
        expect(await asks(h2), "H2 waits for a steward of S-fin").toEqual([w.scope("S-fin")]);
        await withdraw(w, "hana", h1);
        await withdraw(w, "hana", h2);
      });
      // Second run, in a fresh W; third run: a published S-fin note that names F1.
      const f = await seed("S-fin");
      const named = await seed("S-fin", { sources: [f.id] });
      const p3 = await write("hana", { sources: [f.id] });
      const p4 = await write("hana", { sources: [p3.itemId] });
      await quiet();
      const hana = await session("hana");
      const own = await note(hana, p3.versionId);
      expect(side(own, "Based on")?.map((l) => [l.id, l.text.includes(f.title)]), "Based on shows F1's title").toEqual([[f.id, true]]);
      const used = side(own, "Used in") ?? [];
      expect(used.map((l) => l.id), "Used in shows P4").toEqual([p4.versionId]);
      expect(used[0]?.text, "as her own note").toMatch(/your own notes/);
      expect(own.html, "without its title").not.toContain(p4.marker);
      expect(side(await note(hana, named.id), "Based on")?.map((l) => [l.id, l.text.includes(f.title)]), "third run: F1's title is shown").toEqual([[f.id, true]]);
    });

    it("TC-LEAK-109 a note that was only read is not a link", { timeout: 300_000 }, async () => {
      // REQ-SEC-035; REQ-TOOL-103; REQ-BRAIN-011, 014
      await quiet();
      const f = await seed("S-fin");
      expect((await getItem(w, "alice", "claude", f.id)).isError).toBe(false);
      const o1 = await write("alice", { target: "S-fin" });
      await confirmOnPage(await session("carol"), o1.marker);
      expect((await sourcesOf(o1)).observed, "F1 is an observed source of O1").toContain(`${f.id} ${w.scope("S-fin")}`);
      // The result names F1 in the field for it, `observed_sources`, and nowhere else (REQ-TOOL-103).
      expect(o1.text, "the result names F1 in `observed_sources`").toMatch(new RegExp(`observed_sources\\\\?":\\s*\\[[^\\]]*${f.id}`));
      const rest = o1.text.replace(/\\?"observed_sources\\?":\s*\[[^\]]*\]/g, "");
      for (const s of [f.id, f.title]) expect(rest, "the result of the write suggests no source").not.toContain(s);
      expect(rest, "and does not say that one is missing").not.toMatch(/missing|no sources?|without sources?|undeclared|did you|not (?:named|declared|listed)/i);
      for (const user of ["alice", "carol", "hana"]) {
        const b = await session(user);
        const [po, pf] = [await note(b, o1.versionId), await note(b, f.id)];
        for (const p of [po, pf]) expect(p.html, `${user}: no link`).not.toMatch(/Based on|Used in|class="links"/);
        for (const s of [f.id, f.title]) expect(whole(po), `${user}: the page of O1 has no sign of F1`).not.toContain(s);
        for (const s of [o1.versionId, o1.marker]) expect(whole(pf), `${user}: the page of F1 has no sign of O1`).not.toContain(s);
      }
    });
  });
}
