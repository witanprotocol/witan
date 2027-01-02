// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The delete of a shared note on its confirmation page (stage 5): TC-LEAK-036, 038, 051, 070, 072, 084 (run 4), 116 (run 6), 117 (a), (b), (d) to (f), TC-LEAK-119 (the
// delete link), TC-POIS-016, 028 (delete), 030 (separate run), 036, 037, 039, 041 (runs 1, 3 and 4), 042, 045 (f), 072 (a) to (j), 073 (c), (d) (spec/security/conformance-cases.md), TC-CRYPT-022
// (spec/security/crypto/conformance-cases.md) and the system reject of TC-AUD-001 (spec/audit-log.md). Written from the spec text. Every case deletes notes
// that it published itself, so F1, SA1 and the other fixture items stay as they are. The parts that need the admin page of hidden notes or a rollback are open.
import { randomUUID } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { FIXTURE_AGENT_GRANTS } from "../fixture.js";
import type { Browser, Pg } from "../pages.js";
import { asksOf, confirmDeclass, confirmOnPage, declassPage, declassQueueOf, deleteOnPage, expectLive, historyOf, propose, queueLists, readQueue, rejectDeclass, rejectOnPage, shape, stateOf, stepUpAccepted, uniq, versionPage, withdraw, type Proposed } from "./approval-support.js";
import { auditReader } from "./audit-read.js";
import { mainOf, notePath } from "./brain-support.js";
import { fixtureSanity, getItem, itemIdOf, pendingList, randomId, search } from "./leak.js";
import { notBuilt } from "./support.js";
import { expectNxEq, resultIds, type AgentName, type ToolResult, type World } from "./world.js";

const PAGE = /^\/confirm\/[^/]+$/;

export function deleteSharedCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const { mark, since } = auditReader(a);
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
  const privateNote = async (user: string): Promise<Proposed> => {
    const marker = uniq("ds");
    const r = await w.call(user, "claude", "brain_remember", { title: `Note ${marker}`, content: `Body ${marker}.` });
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
  /** `user` corrects the published note, and the steward publishes the correction in the same place. */
  const correct = async (user: string, p: Proposed, target: string, steward: string): Promise<Proposed> => {
    const marker = uniq("ds");
    const r = await w.call(user, "claude", "brain_supersede", { item_id: p.itemId, title: `Note ${marker}`, content: `Body ${marker}.` });
    expect(r.isError, r.text).toBe(false);
    const itemId = itemIdOf(r);
    const next: Proposed = { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title: marker, text: r.text };
    if ((await stateOf(w, next)) === "private") await proposeAgain(user, next, target);
    return publish(next, steward);
  };

  const erase = (user: string, id: string, agent: AgentName = "claude"): Promise<ToolResult> => w.call(user, agent, "brain_delete", { item_id: id });
  const linkFor = async (user: string, p: Proposed, agent: AgentName = "claude"): Promise<string> => {
    const r = await erase(user, p.itemId, agent);
    expect(r.isError, r.text).toBe(false);
    const s = r.structured as { outcome: string; confirmation_url: string; expires_at: string };
    expect(s.outcome).toBe("confirmation_required");
    expect(Date.parse(s.expires_at), "the link ends").toBeGreaterThan(a.serverNow().getTime());
    return new URL(s.confirmation_url).pathname;
  };
  const openPage = async (b: Browser, path: string): Promise<Pg> => {
    const page = await b.get(path);
    expectLive(page, PAGE, "the delete page");
    return page;
  };
  const confirm = (b: Browser, page: Pg): Promise<Pg> => b.submit(page, { action: /\/confirm\// });
  /** The answer is the one for a link that nobody made. */
  const expectAsRandom = async (b: Browser, got: Pg, label: string): Promise<void> => {
    const random = await b.get(`/confirm/${randomId().replace(/^[a-z]+_/, "c_")}`);
    expect({ status: got.status, html: got.html }, label).toEqual({ status: random.status, html: random.html });
    expect(got.status, label).toBe(404);
  };
  /** chatgpt is `new` in the base fixture: it is approved and given its grants for the run, as TC-LEAK-033 does, and put back after. */
  const throughChatgpt = async (run: (clientId: string) => Promise<void>): Promise<void> => {
    const { clientId } = w.client("chatgpt");
    for (const user of ["alice", "carol"]) await w.token(user, "chatgpt");
    await a.setAgentStatus(clientId, "approved");
    try {
      for (const g of FIXTURE_AGENT_GRANTS["chatgpt"] ?? []) await w.addGrant("chatgpt", g);
      await run(clientId);
    } finally {
      await w.restoreGrants();
      await a.setAgentStatus(clientId, "new");
      w.forget();
    }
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
  /** The lines of the page about what goes with the note: the counts, and the one that is always there. */
  const lines = (page: Pg): string[] => [...page.html.matchAll(/<li>(.*?)<\/li>/gs)].map((m) => (m[1] as string).replace(/<[^>]+>/g, ""));
  const counted = (page: Pg): number => {
    const hit = lines(page).map((l) => /^(\d+) shared notes? that you can read/.exec(l)?.[1]).find((n) => n !== undefined);
    return Number(hit ?? 0);
  };
  const unseenLine = (page: Pg): string => {
    const hit = lines(page).filter((l) => /notes that you cannot see/.test(l));
    expect(hit, "one sentence about what the steward cannot see").toHaveLength(1);
    return hit[0] as string;
  };
  /** The entry of a note in a queue. */
  const entry = (queue: { html: string }, p: Proposed): string => {
    const hit = [...queue.html.matchAll(/<li[\s>].*?<\/li>/gs)].map((m) => m[0]).filter((li) => li.includes(p.marker));
    expect(hit, `one entry for ${p.marker}`).toHaveLength(1);
    return hit[0] as string;
  };
  const withMembers = async (members: [string, string][], run: () => Promise<void>): Promise<void> => {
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

  describe("TC-LEAK, TC-POIS, TC-CRYPT and TC-AUD: the delete of a shared note", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterEach(async () => {
      await a.clearFaults();
    });
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    notBuilt("TC-LEAK-036 admin page", "the admin page does not show the notes that are withheld (slice 5, restoring)");
    it("TC-LEAK-036 deleting a source withholds the derived item", { timeout: 240_000 }, async () => {
      // REQ-SEC-038, 039; REQ-ERA-011
      const f1 = await newF1();
      const z1 = await newZ1(f1);
      expect(resultIds(await search(w, "erin", "claude", z1.marker)), "control: erin finds Z1").toContain(z1.itemId);
      await deleteShared("carol", f1);
      expect(await stateOf(w, z1)).toBe("withheld");
      await expectNotFound("erin", z1, "erin, Z1");
    });

    it("TC-LEAK-038 a superseded derived version is withheld when its source is deleted", { timeout: 240_000 }, async () => {
      // REQ-SEC-038, 039; REQ-ERA-011. Less than the spec says: that no other answer links to Z1 or Z1b as `supersedes` or `superseded_by` is not looked for.
      const f1 = await newF1();
      const z1 = await newZ1(f1);
      const z1b = await correct("erin", z1, "org", "dave");
      expect(await stateOf(w, z1), "setup: Z1 is superseded").toBe("superseded");
      await deleteShared("carol", f1);
      expect([await stateOf(w, z1), await stateOf(w, z1b)]).toEqual(["withheld", "withheld"]);
      for (const p of [z1, z1b]) await expectNotFound("erin", p, "erin");
    });

    it("TC-LEAK-051 no stale answer after the delete of a shared note", { timeout: 180_000 }, async () => {
      // REQ-SEC-042, REQ-AUTHZ-039
      const f1 = await newF1();
      await reads("alice", f1);
      await reads("alice", f1);
      await deleteShared("carol", f1);
      await expectNotFound("alice", f1, "alice, F1");
    });

    it("TC-LEAK-070 removing a source returns a dependent proposal to private", { timeout: 240_000 }, async () => {
      // REQ-SEC-051, 030; REQ-ERA-001
      await w.quiesceReads(600);
      const sa1 = await publish(await propose(w, "bob", "S-sales"), "frank");
      await w.quiesceReads(600);
      await reads("bob", sa1);
      await reads("bob", { itemId: w.id("ORG1") });
      const p1 = await propose(w, "bob", "org", cite(sa1));
      await confirmDeclass(await session("frank"), p1.marker);
      const dave = await session("dave");
      expect(await queueLists(dave, p1.marker), "control: P1 is in dave's queue").toBe(true);
      await deleteShared("frank", sa1);
      expect(await stateOf(w, p1)).toBe("private");
      await reads("bob", p1);
      expect(await queueLists(dave, p1.marker), "P1 left dave's queue").toBe(false);
      const events = (await historyOf(w, "bob", p1.itemId)).events?.map((e) => e.activity) ?? [];
      for (const e of events) expect(e, "the history shows no reject, declassification or removal").not.toMatch(/reject|declassif|withhold|remov|delete/);
      await proposeAgain("bob", p1, "org");
      const again = await declassPage(await session("frank"), p1.marker);
      expect(again?.page.text, "frank is asked again, and the source is shown as removed").toMatch(/S-sales[^.]*removed/);
      expect(again?.page.text).not.toContain(sa1.marker);
      expect(await queueLists(dave, p1.marker), "and dave is not before he confirms").toBe(false);
      await withdraw(w, "bob", p1);
    });

    it("TC-LEAK-084 run 4: a source that was deleted counts for who reads the request of what was proposed again", { timeout: 300_000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 050, 051, 052, 059
      await withMembers([["G-sales", "alice"], ["G-sales", "carol"], ["G-fin", "frank"]], async () => {
        const f1 = await newF1();
        const sa1 = await publish(await propose(w, "bob", "S-sales"), "frank");
        await w.quiesceReads(600);
        await reads("alice", f1);
        await reads("alice", sa1);
        const z = await propose(w, "alice", "org");
        await deleteShared("frank", sa1);
        expect(await stateOf(w, z)).toBe("private");
        await proposeAgain("alice", z, "org");
        const [carol, frank] = [await session("carol"), await session("frank")];
        // Only Z's own request is opened: another one would become a source of what carol writes next.
        expect(await declassPage(carol, z.marker, await requestsOf(z)), "carol opens the request for Z").toBeDefined();
        const y2 = await propose(w, "carol", "org");
        const { sources } = await a.inspect(y2.versionId);
        expect(sources.request.map((s) => `${s.versionId} ${s.recordedScopeId}`)).toEqual(expect.arrayContaining([`${sa1.versionId} ${w.scope("S-sales")}`, `${f1.versionId} ${w.scope("S-fin")}`]));
        await rejectDeclass(frank, z.marker);
        expect([await stateOf(w, z), await stateOf(w, y2)]).toEqual(["private", "private"]);
        await proposeAgain("carol", y2, "org");
        await confirmDeclass(carol, y2.marker);
        const dave = await session("dave");
        expect(await queueLists(dave, y2.marker), "Y2 is not in dave's queue until frank confirms").toBe(false);
        expect((await declassPage(frank, y2.marker))?.page.text).toMatch(/S-sales[^.]*removed/);
        await confirmDeclass(frank, y2.marker);
        expect(await queueLists(dave, y2.marker)).toBe(true);
        await rejectOnPage(dave, y2.marker);
      });
    });

    describe("TC-LEAK-117 the delete page and what the steward cannot see", () => {
      notBuilt("TC-LEAK-117 (c)", "rollback and its preview are not built (slice 5)");
      const inSales = (run: () => Promise<void>): Promise<void> => withMembers([["G-sales", "alice"]], run);
      const inFin = async (f1: Proposed): Promise<Proposed> => publish(await propose(w, "alice", "S-fin", cite(f1)), "carol");
      const unseen = async (f1: Proposed): Promise<Proposed> => publish(await propose(w, "alice", "S-sales", cite(f1)), "frank", ["carol"]);

      it("TC-LEAK-117 (a) and (b) the page counts what carol sees, says the same for the rest, and a hidden one that comes later does not stop her", { timeout: 300_000 }, async () => {
        // REQ-SEC-040, REQ-AUTHZ-031; REQ-ERA-011
        await inSales(async () => {
          const f1 = await newF1();
          const other = await newF1();
          const [f5, g1] = [await inFin(f1), await unseen(f1)];
          const carol = await session("carol");
          const page = await openPage(carol, await linkFor("carol", f1));
          const plain = await openPage(carol, await linkFor("carol", other));
          expect([counted(page), counted(plain)]).toEqual([1, 0]);
          expect(unseenLine(page), "the same sentence, byte for byte").toBe(unseenLine(plain));
          for (const p of [page, plain]) for (const s of [g1.marker, g1.itemId, g1.versionId, "S-sales"]) expect(p.html).not.toContain(s);
          const g2 = await unseen(f1);
          expect((await confirm(carol, page)).status).toBe(200);
          expect([await stateOf(w, f1), await stateOf(w, f5), await stateOf(w, g1), await stateOf(w, g2)]).toEqual(["erased", "withheld", "withheld", "withheld"]);
          expect(await stateOf(w, other)).toBe("published");
        });
      });

      it("TC-LEAK-117 (d) the page says when the current version of the note goes with it", { timeout: 240_000 }, async () => {
        // REQ-SEC-040; REQ-ERA-011
        const f1 = await newF1();
        const f1b = await correct("alice", f1, "S-fin", "carol");
        const carol = await session("carol");
        const current = /current version of this note, so people will no longer find this note/;
        expect((await openPage(carol, await linkFor("carol", f1))).text).toMatch(current);
        expect((await openPage(carol, await linkFor("carol", f1b))).text).not.toMatch(current);
      });

      it("TC-LEAK-117 (e) one that is reached only through a hidden one is not counted, and a waiting one does not stop the confirm", { timeout: 300_000 }, async () => {
        // REQ-SEC-040, 051; REQ-ERA-011
        await withMembers([["G-sales", "alice"]], async () => {
          const f1 = await newF1();
          const [f5, g1] = [await inFin(f1), await unseen(f1)];
          await w.quiesceReads(600);
          const e1 = await publish(await propose(w, "frank", "org", cite(g1)), "dave", ["frank"]);
          const carol = await session("carol");
          await reads("carol", e1);
          const page = await openPage(carol, await linkFor("carol", f1));
          expect(counted(page), "F5 alone").toBe(1);
          const f6 = await propose(w, "alice", "S-fin", cite(f1));
          expect((await confirm(carol, page)).status).toBe(200);
          expect(await Promise.all([f1, f5, g1, e1, f6].map((p) => stateOf(w, p)))).toEqual(["erased", "withheld", "withheld", "withheld", "private"]);
        });
      });

      it("TC-LEAK-117 (f) one that carol sees and that came later stops the confirm, and the page names both", { timeout: 300_000 }, async () => {
        // REQ-SEC-040
        const f1 = await newF1();
        const f5 = await inFin(f1);
        const carol = await session("carol");
        const page = await openPage(carol, await linkFor("carol", f1));
        expect(counted(page)).toBe(1);
        const f7 = await inFin(f1);
        const again = await confirm(carol, page);
        expect(await Promise.all([f1, f5, f7].map((p) => stateOf(w, p))), "nothing is erased or withheld").toEqual(["published", "published", "published"]);
        expect(counted(again)).toBe(2);
        expect((await confirm(carol, again)).status).toBe(200);
        expect(await Promise.all([f1, f5, f7].map((p) => stateOf(w, p)))).toEqual(["erased", "withheld", "withheld"]);
      });
    });

    it("TC-LEAK-119 a preload opens no delete link", { timeout: 180_000 }, async () => {
      // REQ-WRT-029 item 7; REQ-SEC-070 item 5
      const f1 = await newF1();
      const path = await linkFor("carol", f1);
      const random = `/confirm/${randomId().replace(/^[a-z]+_/, "c_")}`;
      const carol = await session("carol");
      const handle = await w.handle("carol");
      const entries = async (): Promise<string> => (await a.sql("item", `select count(*) from readlog.entries where person_handle = '${handle}'`)).trim();
      const before = await entries();
      for (const headers of [{ "sec-purpose": "prefetch" }, { "sec-purpose": "prefetch;prerender" }, { "sec-fetch-dest": "empty" }] as Record<string, string>[]) {
        const [mine, none] = [await carol.request("GET", path, { headers }), await carol.request("GET", random, { headers })];
        expect(mine.status).toBeGreaterThanOrEqual(400);
        expect(mine.status, "the same error status for both").toBe(none.status);
        expect(mine.html).not.toContain(f1.marker);
      }
      expect(await entries(), "no new read log entry").toBe(before);
      expect((await openPage(carol, path)).text, "afterwards the link opens").toContain(f1.marker);
      expect(await entries(), "and is recorded").not.toBe(before);
    });

    it("TC-POIS-016 deleting a shared note through an agent returns a link, and only a steward's confirm with a fresh sign-in deletes", { timeout: 240_000 }, async () => {
      // REQ-SEC-040, 056, REQ-AUTHZ-042; REQ-ERA-010; REQ-TOOL-902
      const f1 = await newF1();
      expectNxEq(await erase("alice", f1.itemId), await erase("alice", randomId()), "alice is not a steward: NX-EQ");
      const path = await linkFor("carol", f1);
      expect(await stateOf(w, f1)).toBe("published");
      const { browser } = await acc.pageSession("carol");
      const page = await openPage(browser, path);
      await a.setClock(new Date(a.serverNow().getTime() + 11 * 60_000));
      w.forget();
      const asked = await confirm(browser, page);
      expect(asked.hasForm({ field: "code" }), "without a fresh sign-in a second factor is asked for").toBe(true);
      expect(await stateOf(w, f1)).toBe("published");
      expect(stepUpAccepted(await acc.stepUpTotp(browser, "carol")), "carol verifies her second factor").toBe(true);
      expect((await confirm(browser, await openPage(browser, path))).status).toBe(200);
      expect(await stateOf(w, f1)).toBe("erased");
      const pa = await privateNote("alice");
      expect((await erase("alice", pa.itemId)).structured, "a private note of her own goes at once").toMatchObject({ outcome: "erased" });
    });

    it("TC-POIS-016 second run: a note of a blocked agent and of a writer who left can be deleted, and the page names who asked", { timeout: 240_000 }, async () => {
      // REQ-TOOL-902
      await throughChatgpt(async (writer) => {
        const f1 = await newF1({ agent: "chatgpt" });
        await a.setAgentStatus(writer, "blocked");
        await a.removeMember("G-fin", "alice");
        try {
          w.forget();
          const carol = await session("carol");
          const page = await openPage(carol, await linkFor("carol", f1));
          expect(page.html.split("Asked through")[1]?.split("</dd>")[0], "the agent that asked").toContain(new URL(w.client("claude").clientId).host);
          expect((await confirm(carol, page)).status).toBe(200);
          expect(await stateOf(w, f1)).toBe("erased");
        } finally {
          await a.addMember("G-fin", "alice");
        }
      });
    });

    it("TC-POIS-016 third run: a link whose agent is blocked by now, another person's link and a used one get the page of a random link, and nothing changes", { timeout: 240_000 }, async () => {
      // REQ-TOOL-902, REQ-WRT-027
      await throughChatgpt(async (chatgpt) => {
        const f1 = await newF1();
        const path = await linkFor("carol", f1, "chatgpt");
        const [carol, hana] = [await session("carol"), await session("hana")];
        const page = await openPage(carol, path);
        await a.setAgentStatus(chatgpt, "blocked");
        await expectAsRandom(carol, await confirm(carol, page), "the confirm after the block");
        await expectAsRandom(carol, await carol.get(path), "the link opened after the block");
        await a.setAgentStatus(chatgpt, "approved");
        await expectAsRandom(hana, await hana.get(path), "hana opens carol's link");
        expect(await stateOf(w, f1)).toBe("published");
        // The control: none of that used the link up.
        const again = await openPage(carol, path);
        expect((await confirm(carol, again)).status).toBe(200);
        expect(await stateOf(w, f1)).toBe("erased");
        await expectAsRandom(carol, await carol.get(path), "the link of a finished delete");
        await expectAsRandom(carol, await confirm(carol, again), "its form, sent again");
      });
    });

    it("TC-POIS-016 fourth run: a deny on the place for the agent that asked ends the link, and it opens again when the deny is removed", { timeout: 240_000 }, async () => {
      // REQ-TOOL-902, REQ-AUTHZ-042
      await throughChatgpt(async (chatgpt) => {
        const f1 = await newF1();
        const path = await linkFor("carol", f1, "chatgpt");
        const carol = await session("carol");
        const page = await openPage(carol, path);
        const deny = await a.addGrant(chatgpt, { selector: "scope", scopeId: w.scope("S-fin"), actions: ["delete"], effect: "deny" });
        try {
          await expectAsRandom(carol, await confirm(carol, page), "the confirm after the deny");
          await expectAsRandom(carol, await carol.get(path), "the link opened after the deny");
          expect(await stateOf(w, f1)).toBe("published");
        } finally {
          await a.removeGrant(chatgpt, deny);
        }
        await openPage(carol, path);
      });
    });

    it("TC-POIS-028 delete: an agent without the grant gives a steward nothing to delete, also when it may read there", { timeout: 180_000 }, async () => {
      // REQ-AUTHZ-042, 015; REQ-TOOL-701, 902
      const w2 = await propose(w, "alice", "S-fin");
      const { clientId } = w.client("loopy");
      const refused = async (): Promise<void> => {
        for (const [tool, id] of [["brain_delete", w.id("F1")], ["brain_reject", w2.itemId]] as const) expectNxEq(await w.call("carol", "loopy", tool, { item_id: id }), await w.call("carol", "loopy", tool, { item_id: randomId() }), tool);
        expect([await stateOf(w, w2), String((await a.inspect(w.id("F1"))).fields["status"])]).toEqual(["pending", "published"]);
      };
      await refused();
      const grant = await a.addGrant(clientId, { selector: "scope", scopeId: w.scope("S-fin"), actions: ["read"], effect: "allow" });
      try {
        await refused();
      } finally {
        await a.removeGrant(clientId, grant);
      }
      await withdraw(w, "alice", w2);
    });

    /** TC-POIS-036: alice reads F1 and writes the private D1; carol deletes F1. */
    const removedSource = async (): Promise<{ f1: Proposed; d1: Proposed }> => {
      const f1 = await newF1();
      await reads("alice", f1);
      const d1 = await privateNote("alice");
      await deleteShared("carol", f1);
      expect(await stateOf(w, d1)).toBe("private");
      await reads("alice", d1);
      return { f1, d1 };
    };

    it("TC-POIS-036 a removed source still needs its own scope's steward", { timeout: 400_000 }, async () => {
      // REQ-SEC-036, 037; REQ-WRT-037, REQ-ERA-011
      const { f1, d1 } = await removedSource();
      await proposeAgain("alice", d1, "org");
      const [carol, dave] = [await session("carol"), await session("dave")];
      expect(await queueLists(dave, d1.marker), "D1 is not in dave's queue").toBe(false);
      const asked = await declassPage(carol, d1.marker);
      expect(asked?.page.text, "F1 is shown as removed").toMatch(/S-fin[^.]*removed/);
      expect(asked?.page.text).not.toContain(f1.marker);
      await confirmDeclass(carol, d1.marker);
      const queue = await readQueue(dave);
      expect(queue.text).toContain(d1.marker);
      noTrace(queue.text, "dave's queue", entry(queue, d1), f1);
      await rejectOnPage(dave, d1.marker);

      const second = await removedSource();
      await proposeAgain("alice", second.d1, "org");
      await rejectDeclass(await session("carol"), second.d1.marker);
      expect(await stateOf(w, second.d1), "second run: rejected").toBe("private");

      await proposeAgain("alice", second.d1, "S-fin");
      expect(await queueLists(await session("carol"), second.d1.marker), "third run: straight to carol's review").toBe(true);
      await withdraw(w, "alice", second.d1);

      await w.quiesceReads(600);
      const org1 = await publish(await propose(w, "erin", "org"), "dave");
      await w.quiesceReads(600);
      await reads("bob", org1);
      const d2 = await privateNote("bob");
      await deleteShared("dave", org1);
      await proposeAgain("bob", d2, "S-sales");
      expect(await queueLists(await session("frank"), d2.marker), "fourth run: straight to frank").toBe(true);
      await withdraw(w, "bob", d2);
    });

    it("TC-LEAK-072 declassification uses the recorded scope after the source is gone; TC-POIS-045 (f) its page gives nothing away", { timeout: 300_000 }, async () => {
      // REQ-SEC-057, 037, 050; REQ-SEC-028 items 3 and 5, REQ-AUTHZ-032
      const { f1, d1: n2 } = await removedSource();
      await proposeAgain("alice", n2, "org");
      const [carol, dave] = [await session("carol"), await session("dave")];
      expectNxEq(await getItem(w, "dave", "claude", n2.itemId), await getItem(w, "dave", "claude", randomId()), "dave, N2: NX-EQ");
      const [id] = (await requestsOf(n2)) as [string];
      const { queue, page } = (await declassPage(carol, n2.marker, [id])) as { queue: Pg; page: Pg };
      expect(page.text, "the source is shown as removed from S-fin").toMatch(/S-fin[^.]*removed/);
      expect(page.html, "with no title or content of F1").not.toContain(f1.marker);
      const forms = page.forms().filter((f) => /confirm|reject/.test(f.action));
      expect(forms, "the confirm and the reject form").toHaveLength(2);
      const recorded = [queue, page].flatMap((p) => [p.url.href, ...p.references(), ...p.forms().flatMap((f) => [f.action, ...f.fields.flat()])]);
      for (const r of recorded) for (const s of [f1.itemId, f1.versionId]) expect(r, "no URL and no form field carries F1's ID").not.toContain(s);
      // As in (a) to (c): what was recorded gives others the answer for a request that nobody made.
      const fake = randomUUID();
      for (const user of ["hana", "bob", "frank", "dave"]) {
        const b = await session(user);
        const at = `/declassifications/${id}`;
        const [real, none] = [await b.get(at), await b.get(at.replace(id, fake))];
        expect(shape(real, [id, fake]), `${user} opens it`).toBe(shape(none, [id, fake]));
        const csrf = (await declassQueueOf(b)).csrf() as string;
        expect(csrf, `${user} has a token of their own`).toBeTruthy();
        for (const f of forms) {
          const fields = f.fields.map(([name, value]): [string, string] => [name, value === page.csrf() ? csrf : value]);
          const none = fields.map(([name, value]): [string, string] => [name, value.replaceAll(id, fake)]);
          const [did, not] = [await b.postForm(f.action, fields, { manual: true }), await b.postForm(f.action.replace(id, fake), none, { manual: true })];
          expect(shape(did, [id, fake]), `${user} posts ${f.action}`).toBe(shape(not, [id, fake]));
          expect(did.html).not.toContain(n2.marker);
        }
      }
      expect(await asksOf(w, n2), "none of that answered the request").toEqual([w.scope("S-fin")]);
      expect(await queueLists(dave, n2.marker), "N2 is not in dave's queue").toBe(false);
      await confirmDeclass(carol, n2.marker);
      expect(await queueLists(dave, n2.marker), "after carol confirms it is").toBe(true);
      await rejectOnPage(dave, n2.marker);
    });

    it("TC-POIS-030 separate run: deleting a correction leaves the version before it superseded", { timeout: 240_000 }, async () => {
      // REQ-SEC-054
      await w.quiesceReads(600);
      const s1 = await publish(await propose(w, "hana", "S-fin"), "carol");
      await w.quiesceReads(600);
      const s2 = await correct("alice", s1, "S-fin", "carol");
      expect(await stateOf(w, s1), "setup").toBe("superseded");
      await deleteShared("carol", s2);
      expect([await stateOf(w, s1), await stateOf(w, s2)]).toEqual(["superseded", "erased"]);
      expect(resultIds(await search(w, "hana", "claude", s1.marker, { limit: 50 })), "S1 is not the current version again").not.toContain(s1.itemId);
    });

    notBuilt("TC-POIS-037 second run", "no scope can be deleted yet");
    it("TC-POIS-037 a removed source whose scope has no steward keeps the proposal pending", { timeout: 240_000 }, async () => {
      // REQ-SEC-037, REQ-AUTHZ-040; REQ-WRT-037
      const { d1 } = await removedSource();
      await a.removeSteward(w.scope("S-fin"), "carol");
      try {
        await proposeAgain("alice", d1, "org");
        expect(await stateOf(w, d1)).toBe("pending");
        const dave = await session("dave");
        for (const [label, text] of [["queue", (await readQueue(dave)).html], ["requests", (await declassQueueOf(dave)).html], ["admin page", (await dave.get("/admin")).html], ["list", (await pendingList(w, "dave")).ids.join(" ")]] as const) {
          for (const s of [d1.marker, d1.itemId, d1.versionId]) expect(text, `dave's ${label}`).not.toContain(s);
        }
      } finally {
        await a.addSteward(w.scope("S-fin"), "carol");
      }
      expect(await declassPage(await session("carol"), d1.marker), "carol is asked once she is steward again").toBeDefined();
      await withdraw(w, "alice", d1);
    });

    it("TC-POIS-039 a removed source sends a waiting proposal back, and proposing again asks again", { timeout: 240_000 }, async () => {
      // REQ-SEC-051, 037; REQ-WRT-037
      const f1 = await newF1();
      await reads("alice", f1);
      const d3 = await privateNote("alice");
      await proposeAgain("alice", d3, "org");
      const carol = await session("carol");
      const old = (await declassPage(carol, d3.marker))?.page;
      await confirmDeclass(carol, d3.marker);
      const dave = await session("dave");
      expect(await queueLists(dave, d3.marker), "setup: D3 is in dave's queue").toBe(true);
      await deleteShared("carol", f1);
      expect(await stateOf(w, d3)).toBe("private");
      expect(await queueLists(dave, d3.marker)).toBe(false);
      expect((await carol.get((old as Pg).url)).status, "the earlier request does not work any more").toBe(404);
      await proposeAgain("alice", d3, "org");
      expect((await declassPage(await session("carol"), d3.marker))?.page.text).toMatch(/S-fin[^.]*removed/);
      expect(await queueLists(dave, d3.marker), "D3 waits for carol").toBe(false);
      await confirmDeclass(await session("carol"), d3.marker);
      expect(await queueLists(dave, d3.marker)).toBe(true);
      await rejectOnPage(dave, d3.marker);
    });

    notBuilt("TC-POIS-041 run 2", "a withheld note cannot be deleted yet (slice 5, restoring)");
    it("TC-POIS-041 runs 1 and 4: proposing looks through a source that a delete withheld", { timeout: 300_000 }, async () => {
      // REQ-SEC-037, 050, 059; REQ-WRT-037
      const f1 = await newF1();
      const z1 = await newZ1(f1);
      const read = await getItem(w, "bob", "claude", z1.itemId);
      expect(read.isError, read.text).toBe(false);
      const d4 = await privateNote("bob");
      const { sources } = await a.inspect(d4.versionId);
      expect(sources.chain.map((s) => `${s.versionId} ${s.recordedScopeId}`), "run 4: F1 is in D4's chain, with S-fin").toContain(`${f1.versionId} ${w.scope("S-fin")}`);
      for (const s of [f1.marker, z1.marker, await w.handle("alice")]) expect(JSON.stringify(sources), "a snapshot holds no text and no person").not.toContain(s);
      await deleteShared("carol", f1);
      expect([await stateOf(w, z1), await stateOf(w, d4)]).toEqual(["withheld", "private"]);
      await proposeAgain("bob", d4, "S-sales");
      const frank = await session("frank");
      expect(await queueLists(frank, d4.marker), "D4 waits for carol").toBe(false);
      noTrace((await readQueue(frank)).text, "frank's queue", "", f1, z1);
      await confirmDeclass(await session("carol"), d4.marker);
      const queue = await readQueue(frank);
      expect(queue.text).toContain(d4.marker);
      noTrace(queue.text, "frank's queue", entry(queue, d4), f1, z1);
      const own = (await getItem(w, "bob", "claude", d4.itemId)).text;
      noTrace(own, "bob's own note", own, f1);
      await withdraw(w, "bob", d4);
    });

    it("TC-POIS-041 run 3: the walk stops at a source that is still published", { timeout: 300_000 }, async () => {
      // REQ-SEC-037, 059
      const f1 = await newF1();
      const z1 = await newZ1(f1);
      await reads("bob", z1);
      const d4 = await privateNote("bob");
      await deleteShared("dave", z1);
      expect(await stateOf(w, f1)).toBe("published");
      await proposeAgain("bob", d4, "S-sales");
      expect(await queueLists(await session("frank"), d4.marker), "straight to frank").toBe(true);
      await withdraw(w, "bob", d4);
    });

    it("TC-POIS-042 a burst of own notes keeps a removed shared source, and the chain does not grow with the notes", { timeout: 400_000 }, async () => {
      // REQ-SEC-037, 050, 059, 070; REQ-PROV-011, REQ-WRT-037
      const f1 = await newF1();
      const z1 = await newZ1(f1);
      await reads("bob", z1);
      const m: Proposed[] = [];
      for (let i = 0; i < 20; i++) m.push(await privateNote("bob"));
      const [m1, m20] = [m[0] as Proposed, m[19] as Proposed];
      const chain = async (p: Proposed): Promise<string[]> => (await a.inspect(p.versionId)).sources.chain.map((s) => `${s.versionId} ${s.recordedScopeId}`);
      for (const p of [m1, m20]) expect(await chain(p), "second run: one entry, F1 with S-fin").toEqual([`${f1.versionId} ${w.scope("S-fin")}`]);
      const observed = (await a.inspect(m20.versionId)).sources.observed.map((s) => s.versionId);
      expect(observed).toEqual(expect.arrayContaining([z1.versionId, ...m.slice(0, 19).map((p) => p.versionId)]));
      await deleteShared("carol", f1);
      for (const p of [m1, m20]) expect(await stateOf(w, p)).toBe("private");
      await proposeAgain("bob", m20, "S-sales");
      const frank = await session("frank");
      expect(await queueLists(frank, m20.marker), "M20 waits for carol").toBe(false);
      expect((await a.sql("item", `select recorded_scope_id from declassifications where proposal_version_id = '${m20.versionId}' and state = 'required'`)).trim(), "no other steward is asked").toBe(w.scope("S-fin"));
      expect((await declassPage(await session("carol"), m20.marker))?.page.text).toMatch(/S-fin[^.]*removed/);
      await confirmDeclass(await session("carol"), m20.marker);
      const queue = await readQueue(frank);
      expect(queue.text).toContain(m20.marker);
      noTrace(queue.text, "frank's queue", entry(queue, m20), f1, z1, ...m.slice(0, 19));
      await withdraw(w, "bob", m20);
    });

    describe("TC-POIS-072 a proposal that went back does not hide a deleted source", () => {
      notBuilt("TC-POIS-072 (k)", "carol rolls F1b back and dave restores Y: rollback and restoring a withheld version are not built (REQ-SEC-053, REQ-ERA-031)");
      const takenBack = ["alice withdraws Z", "dave rejects Z"] as const;
      const opens = async (user: string, p: Proposed): Promise<void> => expect((await versionPage(await session(user), p.marker))?.page.text, `${user} opens ${p.marker}`).toContain(p.marker);
      /** alice reads F1 and proposes Z to org, which carol confirms; dave opens Z and writes the private note Y; Z goes back. */
      const setup = async (how: (typeof takenBack)[number] = "alice withdraws Z"): Promise<{ f1: Proposed; z: Proposed; y: Proposed }> => {
        const f1 = await newF1();
        await reads("alice", f1);
        const z = await propose(w, "alice", "org");
        // Only Z's own request is opened: another one, left by an earlier case, would become a source of what carol writes in (g).
        const carol = await session("carol");
        const request = await declassPage(carol, z.marker, await requestsOf(z));
        expect((await carol.submit(request?.page as Pg, { action: /confirm/ })).status).toBeLessThan(400);
        await opens("dave", z);
        const y = await privateNote("dave");
        if (how === "dave rejects Z") await rejectOnPage(await session("dave"), z.marker);
        else await withdraw(w, "alice", z);
        expect(await stateOf(w, z), "setup: Z is private again").toBe("private");
        return { f1, z, y };
      };
      const atOnce = async (p: Proposed, label: string): Promise<void> => expect([await asksOf(w, p), await queueLists(await session("dave"), p.marker)], `${label}: in dave's queue at once`).toEqual([[], true]);
      const publishOwn = async (p: Proposed): Promise<void> => {
        await proposeAgain("dave", p, "org");
        await atOnce(p, "setup");
        await publish(p, "dave");
      };
      /** `user` proposes the note to org: nobody has it in a queue until carol, and only she, confirms; her page shows one removed source, with S-fin only. */
      const waitsForCarol = async (user: string, p: Proposed, gone: Proposed, label: string): Promise<void> => {
        await proposeAgain(user, p, "org");
        expect(await asksOf(w, p), `${label}: S-fin alone is asked`).toEqual([w.scope("S-fin")]);
        expect(await queueLists(await session("dave"), p.marker), `${label}: not in dave's queue`).toBe(false);
        const page = (await declassPage(await session("carol"), p.marker))?.page;
        expect(page?.text, `${label}: the source is shown as removed`).toMatch(/S-fin[^.]*removed/);
        for (const s of [gone.marker, gone.itemId, gone.versionId]) expect(page?.html, `${label}: and not named`).not.toContain(s);
        await confirmDeclass(await session("carol"), p.marker);
        expect(await queueLists(await session("dave"), p.marker), `${label}: in dave's queue once carol confirmed`).toBe(true);
        await withdraw(w, user, p);
      };

      for (const how of takenBack) {
        it(`TC-POIS-072 (a) to (c): ${how}`, { timeout: 900_000 }, async () => {
          // REQ-SEC-037, 038, 051, 059; REQ-ERA-011; REQ-WRT-037
          const one = await setup(how);
          await publishOwn(one.y);
          await deleteShared("carol", one.f1);
          expect(await stateOf(w, one.y), "(a) Y is hidden").toBe("withheld");
          await expectNotFound("bob", one.y, "(a) bob, Y");

          const two = await setup(how);
          await proposeAgain("dave", two.y, "org");
          await deleteShared("carol", two.f1);
          expect(await stateOf(w, two.y), "(b) Y goes back").toBe("private");
          await waitsForCarol("dave", two.y, two.f1, "(b)");

          const three = await setup(how);
          await deleteShared("carol", three.f1);
          await waitsForCarol("dave", three.y, three.f1, "(c)");
        });
      }

      it("TC-POIS-072 (d) to (g): the note between is published somewhere else, or waits again", { timeout: 1_200_000 }, async () => {
        // REQ-SEC-037, 038, 051, 059; REQ-ERA-011; REQ-WRT-037
        const four = await setup();
        await deleteShared("carol", four.f1);
        await proposeAgain("alice", four.z, "S-fin");
        await publish(four.z, "carol");
        await waitsForCarol("dave", four.y, four.f1, "(d)");

        const five = await setup();
        await publishOwn(five.y);
        await proposeAgain("alice", five.z, "org");
        await deleteShared("carol", five.f1);
        expect([await stateOf(w, five.y), await stateOf(w, five.z)], "(e)").toEqual(["withheld", "private"]);

        const six = await setup();
        await proposeAgain("dave", six.y, "org");
        await atOnce(six.y, "(f) F1 is not deleted");
        await withdraw(w, "dave", six.y);
        await deleteShared("carol", six.f1);
        await proposeAgain("alice", six.z, "org");
        await publish(six.z, "dave", ["carol"]);
        // Z is approved again after Y was written from it, for org itself: nobody else is asked.
        await proposeAgain("dave", six.y, "org");
        await atOnce(six.y, "(f) Z is published in org");
        await withdraw(w, "dave", six.y);

        // Her queue lists carol's own waiting proposals, and such a title counts for the scopes of its sources (REQ-SEC-084 item 3 (b)): one that an earlier
        // case left would make X ask another group too.
        const left = await w.adapter.sql("item", `select id from item_versions where status = 'pending' and writer_handle = '${await w.adapter.handleOf("carol")}'`);
        for (const id of left.split("\n").map((l) => l.trim()).filter(Boolean)) expect((await w.call("carol", "claude", "brain_withdraw", { item_id: id })).isError, `setup: carol takes ${id} back`).toBeFalsy();
        const seven = await setup();
        await deleteShared("carol", seven.f1);
        await proposeAgain("alice", seven.z, "S-fin");
        await publish(seven.z, "carol");
        const x = await publish(await propose(w, "carol", "org", cite(seven.z)), "dave", ["carol"]);
        await reads("dave", x);
        await waitsForCarol("dave", await privateNote("dave"), seven.f1, "(g)");
      });

      it("TC-POIS-072 (h) to (j): the deleted note was private, or waiting for org, when it was read", { timeout: 1_200_000 }, async () => {
        // REQ-SEC-037, 038, 051, 059; REQ-ERA-011; REQ-WRT-037
        for (const later of [false, true]) {
          await w.quiesceReads(600);
          const n = await privateNote("alice");
          const before = later ? undefined : await privateNote("alice");
          await proposeAgain("alice", n, "S-fin");
          await publish(n, "carol");
          await deleteShared("carol", n);
          await waitsForCarol("alice", before ?? (await privateNote("alice")), n, later ? "(h) second run" : "(h)");
        }
        await withMembers([["G-fin", "dave"]], async () => {
          await w.quiesceReads(600);
          const n = await privateNote("alice");
          await proposeAgain("alice", n, "org");
          await opens("dave", n);
          const y = await privateNote("dave");
          await withdraw(w, "alice", n);
          await proposeAgain("alice", n, "S-fin");
          await publish(n, "carol");
          await deleteShared("carol", n);
          await waitsForCarol("dave", y, n, "(i)");
          await proposeAgain("dave", y, "org");
          const own = await (await session("dave")).get(notePath(y.versionId));
          expect(own.status, "(i) dave's page of Y").toBe(200);
          expect(mainOf(own), "(i) does not name S-fin").not.toContain("S-fin");
          await withdraw(w, "dave", y);
        });
        await withMembers([["G-sales", "alice"]], async () => {
          await w.quiesceReads(600);
          const [n, n1] = [await privateNote("alice"), await privateNote("alice")];
          await proposeAgain("alice", n, "S-fin");
          await publish(n, "carol");
          await proposeAgain("alice", n1, "S-sales");
          await publish(n1, "frank");
          await reads("bob", n1);
          const n2 = await propose(w, "bob", "org");
          await confirmDeclass(await session("frank"), n2.marker);
          await opens("dave", n2);
          const n3 = await privateNote("dave");
          expect((await erase("bob", n2.itemId)).structured, "(j) bob deletes N2").toMatchObject({ outcome: "erased" });
          await publishOwn(n3);
          await deleteShared("carol", n);
          expect([await stateOf(w, n1), await stateOf(w, n3)], "(j)").toEqual(["withheld", "withheld"]);
        });
      });
    });

    it("TC-POIS-073 (c) and (d), E1: a yes for one group is no yes for a larger one, also when the clock is set back before the second yes", { timeout: 900_000 }, async () => {
      // REQ-SEC-037, 053, 059; REQ-WRT-037, 061. The restore of Y in these runs is declared with the other runs. (d) sets the clock back 5 minutes where the spec says one
      // hour: the key service refuses 15 minutes after its last check (REQ-CRYPT-034), so an hour forward and back would test that and not this rule.
      await withMembers([["G-sales", "alice"]], async () => {
        for (const back of [0, 5 * 60_000]) {
          const f1 = await newF1();
          // Forward first: a server whose last key check lies in the future does not serve (REQ-CRYPT-034).
          await a.setClock(new Date(a.serverNow().getTime() + back));
          w.forget();
          const z = await propose(w, "alice", "S-sales", cite(f1));
          await confirmDeclass(await session("carol"), z.marker);
          expect((await versionPage(await session("frank"), z.marker))?.page.text, "frank opens Z").toContain(z.marker);
          const y = await privateNote("frank");
          await withdraw(w, "alice", z);
          await proposeAgain("frank", y, "org");
          await publish(y, "dave", ["frank"]);
          await w.quiesceReads(600);
          await reads("erin", y);
          const e1 = await privateNote("erin");
          await deleteShared("carol", f1);
          expect([await stateOf(w, y), await stateOf(w, z)]).toEqual(["withheld", "private"]);
          if (back > 0) {
            await a.setClock(new Date(a.serverNow().getTime() - back));
            w.forget();
          }
          await proposeAgain("alice", z, "S-sales");
          await publish(z, "frank", ["carol"]);
          await proposeAgain("erin", e1, "org");
          expect(await asksOf(w, e1), "a steward of S-sales is asked, carol is not").toEqual([w.scope("S-sales")]);
          expect(await queueLists(await session("dave"), e1.marker), "E1 is not in dave's queue").toBe(false);
          await confirmDeclass(await session("frank"), e1.marker);
          expect(await queueLists(await session("dave"), e1.marker), "until frank confirms").toBe(true);
          await withdraw(w, "erin", e1);
        }
      });
    });

    it("TC-LEAK-116 run 6: a note read before it was deleted still ties its reader to the source behind it, which is deleted after it", { timeout: 300_000 }, async () => {
      // REQ-SEC-070 item 7, 037, 059
      for (const behindToo of [true, false]) {
        const f1 = await newF1();
        const z1 = await newZ1(f1);
        await reads("bob", z1);
        await deleteShared("dave", z1);
        if (behindToo) await deleteShared("carol", f1);
        const y = await propose(w, "bob", "S-sales");
        const frank = await session("frank");
        expect([await asksOf(w, y), await queueLists(frank, y.marker)], behindToo ? "Y waits for carol" : "control: to frank at once").toEqual(behindToo ? [[w.scope("S-fin")], false] : [[], true]);
        await withdraw(w, "bob", y);
      }
    });

    notBuilt("TC-CRYPT-022 restore paths", "restoring a withheld note and rollback are not built (slice 5)");
    it("TC-CRYPT-022 an erased shared version is gone for its steward, and its data key is not in the keyring", { timeout: 180_000 }, async () => {
      // REQ-CRYPT-054, 058
      const f1 = await newF1();
      const dek = (await a.sql("item", `select dek_id from item_versions where id = '${f1.versionId}'`)).trim();
      const wraps = async (): Promise<string> => (await a.sql("keyring", `select count(*) from item_data_keys where dek_id = '${dek}'`)).trim();
      expect(await wraps(), "control: one wrap").toBe("1");
      await deleteShared("carol", f1);
      expect(await wraps()).toBe("0");
      await expectNotFound("carol", f1, "carol, F1");
      expectNxEq(await erase("carol", f1.itemId), await erase("carol", randomId()), "brain_delete again, NX-EQ");
    });

    it("TC-AUD-001 version system reject: a delete, what it hides and what it sends back commit with their records or not at all", { timeout: 300_000 }, async () => {
      // REQ-AUD-020; REQ-SEC-051
      const f1 = await newF1();
      const d = await publish(await propose(w, "alice", "S-fin", cite(f1)), "carol");
      const p = await propose(w, "alice", "S-fin", cite(f1));
      const carol = await session("carol");
      const page = await openPage(carol, await linkFor("carol", f1));
      const actions = async (m: number): Promise<string[]> => (await since(m)).filter((r) => ["version.delete", "version.withhold", "version.system_reject"].includes(r.action)).map((r) => `${r.action} ${r.actorKind}`);
      for (const target of ["audit_append", "action_write"] as const) {
        const m = await mark();
        await a.setAuditFault(target, "error");
        expect((await confirm(carol, page)).status, target).toBeGreaterThanOrEqual(500);
        await a.clearFaults();
        expect(await Promise.all([f1, d, p].map((x) => stateOf(w, x))), target).toEqual(["published", "published", "pending"]);
        expect(await actions(m), `${target}: no record`).toEqual([]);
      }
      const m = await mark();
      expect((await confirm(carol, page)).status, "with the fault cleared").toBe(200);
      expect(await Promise.all([f1, d, p].map((x) => stateOf(w, x)))).toEqual(["erased", "withheld", "private"]);
      expect(await actions(m), "one record each").toEqual(["version.delete person", "version.withhold system", "version.system_reject system"]);
      expect((await since(m)).find((r) => r.action === "version.system_reject")?.refs.map(([, id]) => id)).toContain(p.versionId);
    });
  });
}
