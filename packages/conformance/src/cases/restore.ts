// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Bringing back a withheld version, and deleting one for good, on the page for withheld versions (stage 5): TC-LEAK-026, 073 (without the erased person), 082 (c) and (d),
// 119 (its page), TC-POIS-027 (its actions), 033, 040, 043, 073 (a), (b) and (e) (spec/security/conformance-cases.md), TC-CRYPT-022 (its paths) and 047
// (spec/security/crypto/conformance-cases.md) and the records of a restore of TC-AUD-004 (spec/audit-log.md). Written from the spec text. The cases whose setup is that of
// another case are with it, in delete-shared.ts: TC-LEAK-036, 084 (run 5), 116 (run 3), TC-POIS-041 (run 2) and 073 (c) and (d). Every case works on notes of its own.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { ADMIN_FORM } from "../admin-driver.js";
import type { Browser, Pg } from "../pages.js";
import { asksOf, confirmDeclass, declassPage, historyOf, propose, queueLists, readQueue, rejectOnPage, shape, stateOf, stepUpAccepted, withdraw, type Proposed } from "./approval-support.js";
import { auditReader } from "./audit-read.js";
import { fixtureSanity, getItem, randomId } from "./leak.js";
import { sharedNotes } from "./shared-notes.js";
import { alertRowLines, newAlerts } from "./support.js";
import { type WireItem, type World } from "./world.js";

export function restoreCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const { mark, since } = auditReader(a);
  const { session, cite, publish, newF1, newZ1, reads, privateNote, proposeAgain, correction, correct, erase, deleteShared, expectNotFound, withMembers, noTrace, hiddenPath, hiddenList, openHidden, bringBack, deleteHidden, restoreRequest, answerRestore, asksFor } = sharedNotes(w);
  const dekOf = async (p: Proposed): Promise<string> => (await a.sql("item", `select dek_id from item_versions where id = '${p.versionId}'`)).trim();
  const wrapsOf = async (dek: string): Promise<number> => Number((await a.sql("keyring", `select count(*) from item_data_keys where dek_id = '${dek}'`)).trim());
  const entriesOf = async (user: string): Promise<number> => Number((await a.sql("item", `select count(*) from readlog.entries where person_handle = '${await w.handle(user)}'`)).trim());
  /** The page is the one for a reference that nobody made. */
  const expectAsRandom = async (b: Browser, p: Proposed, label: string): Promise<void> => {
    const none = randomId();
    const [got, random] = [await b.get(hiddenPath(p)), await b.get(hiddenPath({ versionId: none }))];
    expect(random.status, label).toBe(404);
    expect(shape(got, [p.versionId, none]), label).toBe(shape(random, [p.versionId, none]));
  };
  /** Z1 of TC-LEAK-036: withheld after carol deleted F1. */
  const withheldZ1 = async (): Promise<{ f1: Proposed; z1: Proposed }> => {
    const f1 = await newF1();
    const z1 = await newZ1(f1);
    await deleteShared("carol", f1);
    expect(await stateOf(w, z1), "setup: Z1 is withheld").toBe("withheld");
    return { f1, z1 };
  };
  /** A note of S-fin that cites F1, so it is withheld with it and needs carol alone. */
  const withheldInFin = async (): Promise<{ f1: Proposed; f5: Proposed }> => {
    const f1 = await newF1();
    const f5 = await publish(await propose(w, "alice", "S-fin", cite(f1)), "carol");
    await deleteShared("carol", f1);
    expect(await stateOf(w, f5), "setup: F5 is withheld").toBe("withheld");
    return { f1, f5 };
  };

  describe("TC-LEAK, TC-POIS, TC-CRYPT and TC-AUD: the page for withheld versions", () => {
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

    it("TC-POIS-033 first run: restoring across scopes waits for the steward of the source scope", { timeout: 300_000 }, async () => {
      // REQ-SEC-053; REQ-WRT-060
      const { f1, z1 } = await withheldZ1();
      await asksFor("dave", z1, ["S-fin"], [f1], "Z1");
      const page = await restoreRequest(await session("carol"), z1);
      expect(page?.text, "carol is asked, and the source is shown as removed").toMatch(/S-fin[^.]*removed/);
      noTrace(page?.html ?? "", "carol's request", "", f1);
      await answerRestore("carol", z1, "confirm");
      expect(await stateOf(w, z1)).toBe("published");
      await reads("erin", z1);
      expect((await hiddenList(await session("dave"))).text, "it left dave's list").not.toContain(z1.marker);
    });

    it("TC-POIS-033 second run: without a steward of the source scope it stays withheld", { timeout: 300_000 }, async () => {
      // REQ-SEC-053
      const { f1, z1 } = await withheldZ1();
      await a.removeSteward(w.scope("S-fin"), "carol");
      try {
        await asksFor("dave", z1, ["S-fin"], [f1], "Z1");
        for (const user of ["carol", "dave"]) expect(await restoreRequest(await session(user), z1), `${user} is not asked`).toBeUndefined();
      } finally {
        await a.addSteward(w.scope("S-fin"), "carol");
      }
    });

    it("TC-POIS-033 third run: a version whose only source was compatible is restored by its steward alone", { timeout: 300_000 }, async () => {
      // REQ-SEC-053
      await w.quiesceReads(600);
      const org1 = await publish(await propose(w, "erin", "org"), "dave");
      await w.quiesceReads(600);
      const z1 = await publish(await propose(w, "erin", "org", cite(org1)), "dave");
      await deleteShared("dave", org1);
      expect(await stateOf(w, z1)).toBe("withheld");
      await bringBack("dave", z1);
      expect(await stateOf(w, z1)).toBe("published");
    });

    it("TC-POIS-033 fourth run: one of two stewards refuses, and both are asked again; TC-AUD-004 the records of a restore", { timeout: 400_000 }, async () => {
      // REQ-SEC-053; REQ-AUD-001, 002, 070, 071
      await withMembers([["G-sales", "alice"], ["G-sales", "carol"], ["G-fin", "frank"]], async () => {
        const f1 = await newF1();
        const sa1 = await publish(await propose(w, "bob", "S-sales"), "frank");
        await w.quiesceReads(600);
        const z1 = await publish(await propose(w, "alice", "org", cite(f1, sa1)), "dave", ["carol", "frank"]);
        await deleteShared("carol", f1);
        await deleteShared("frank", sa1);
        expect(await stateOf(w, z1)).toBe("withheld");
        const dave = await session("dave");
        const [from, both] = [await mark(), ["S-fin", "S-sales"]];
        await asksFor("dave", z1, both, [f1, sa1], "first");
        const before = shape(await openHidden(dave, z1));
        await answerRestore("carol", z1, "confirm");
        expect(shape(await openHidden(dave, z1)), "dave's page after carol confirmed").toBe(before);
        await answerRestore("frank", z1, "refuse");
        expect(await stateOf(w, z1)).toBe("withheld");
        expect(shape(await openHidden(dave, z1)), "dave's page after frank refused").toBe(before);
        await asksFor("dave", z1, both, [f1, sa1], "asked again");
        await answerRestore("carol", z1, "confirm");
        expect(await stateOf(w, z1), "one of two is not enough").toBe("withheld");
        await answerRestore("frank", z1, "confirm");
        expect(await stateOf(w, z1)).toBe("published");

        const records = (await since(from)).filter((r) => r.action.startsWith("version.") || r.action === "action.failed");
        const [d, c, f] = [await w.handle("dave"), await w.handle("carol"), await w.handle("frank")];
        expect(records.map((r) => `${r.action} ${r.actorKind} ${r.actor}`.trim()), "one record for each action, and none of a failed one").toEqual([
          `version.restore_request person ${d}`,
          `version.declassify person ${c}`,
          `version.declassify_reject person ${f}`,
          `version.restore_request person ${d}`,
          `version.declassify person ${c}`,
          `version.declassify person ${f}`,
          "version.restore system",
        ]);
        for (const r of records) {
          expect(r.refs.map(([, id]) => id), `${r.action} refers to Z1`).toContain(z1.versionId);
          for (const s of [z1.marker, "S-fin", "S-sales", "dave", "carol", "frank"]) expect(JSON.stringify(r), `${r.action} holds no title and no name`).not.toContain(s);
        }
      });
    });

    it("TC-POIS-033 a source that is still published: its steward is not asked, and whoever agrees is a member of its scope", { timeout: 300_000 }, async () => {
      // REQ-SEC-053, 037
      await withMembers([["G-sales", "alice"]], async () => {
        const f1 = await newF1();
        const sa1 = await publish(await propose(w, "bob", "S-sales"), "frank");
        await w.quiesceReads(600);
        const p = await propose(w, "alice", "org", cite(f1, sa1));
        await withMembers([["G-sales", "carol"], ["G-fin", "frank"]], () => publish(p, "dave", ["carol", "frank"]));
        await deleteShared("carol", f1);
        await asksFor("dave", p, ["S-fin"], [f1], "Z1");
        expect(await restoreRequest(await session("carol"), p), "carol is no member of S-sales, which the text may come from").toBeUndefined();
        await withMembers([["G-sales", "carol"]], () => answerRestore("carol", p, "confirm"));
        expect(await stateOf(w, p)).toBe("published");
      });
    });

    it("TC-POIS-040 restoring looks through a source withheld by a cascade, also when that source is then deleted", { timeout: 600_000 }, async () => {
      // REQ-SEC-053, 059, 038, 082; REQ-WRT-061
      for (const deleteFirst of [false, true]) {
        const f1 = await newF1();
        const z1 = await newZ1(f1);
        await reads("erin", z1);
        const y1 = await publish(await propose(w, "erin", "org", cite(z1)), "dave");
        await deleteShared("carol", f1);
        expect([await stateOf(w, z1), await stateOf(w, y1)]).toEqual(["withheld", "withheld"]);
        if (deleteFirst) await deleteHidden("dave", z1);
        await asksFor("dave", y1, ["S-fin"], [f1], deleteFirst ? "second run" : "first run");
        const dave = await session("dave");
        const [list, page, queue] = [await hiddenList(dave), await openHidden(dave, y1), await readQueue(dave)];
        for (const [label, p] of Object.entries({ list, page, queue })) noTrace(p.html, `dave's ${label}`, "", f1);
        noTrace(page.text, "dave's page of Y1", page.text.replace(/deleted or hidden/, ""), f1);
        await answerRestore("carol", y1, "confirm");
        expect(await stateOf(w, y1)).toBe("published");
      }
    });

    it("TC-POIS-043 a private note behind a published source blocks neither a restore nor a proposal", { timeout: 1_200_000 }, async () => {
      // REQ-SEC-036, 037, 050, 053, 059, 082; REQ-PROV-011, REQ-WRT-037, 061
      for (const run of ["first", "second: alice deletes N0", "third: dave deletes Z10"] as const) {
        const f1 = await newF1();
        await reads("alice", f1);
        const n0 = await privateNote("alice");
        await w.quiesceReads(600);
        expect((await a.inspect(f1.versionId)).stores.read_log_entries, "nobody read F1 within W: it reaches Z10 through N0 alone").toBe(0);
        const z10 = await publish(await propose(w, "alice", "org", cite(n0)), "dave", ["carol"]);
        await w.quiesceReads(600);
        await reads("bob", z10);
        const d6 = await publish(await propose(w, "bob", "S-sales", cite(z10)), "frank");
        const d7 = run === "first" ? await privateNote("bob", cite(z10)) : undefined;
        if (run === "first") {
          const [ofZ10, ofD6] = [(await a.inspect(z10.versionId)).sources, (await a.inspect(d6.versionId)).sources];
          const line = (s: { versionId: string; recordedScopeId: string; viaVersionId?: string }): string => `${s.versionId} ${s.recordedScopeId}${s.viaVersionId === undefined ? "" : ` via ${s.viaVersionId}`}`;
          expect(ofZ10.declared.map(line), "fifth run: N0 with alice's private scope").toEqual([`${n0.versionId} ${w.scope("private:alice")}`]);
          expect(ofZ10.observed.map(line), "and F1 with S-fin").toEqual([`${f1.versionId} ${w.scope("S-fin")}`]);
          expect(ofZ10.chain, "Z10's chain is empty").toEqual([]);
          expect(ofD6.chain.map(line), "D6's chain is F1 alone, reached through Z10").toEqual([`${f1.versionId} ${w.scope("S-fin")} via ${z10.versionId}`]);
        }
        await deleteShared("carol", f1);
        expect([await stateOf(w, z10), await stateOf(w, d6)], run).toEqual(["withheld", "withheld"]);
        if (run.startsWith("second")) expect((await erase("alice", n0.itemId)).structured).toMatchObject({ outcome: "erased" });
        if (run.startsWith("third")) await deleteHidden("dave", z10);
        const seen: string[] = [];
        const keep = (p: { html: string } | undefined): void => void seen.push(p?.html ?? "");
        const [frank, carol, dave] = [await session("frank"), await session("carol"), await session("dave")];
        if (d7) {
          await proposeAgain("bob", d7, "S-sales");
          expect(await asksOf(w, d7), "fourth run: carol alone is asked").toEqual([w.scope("S-fin")]);
          expect(await queueLists(frank, d7.marker)).toBe(false);
          keep((await declassPage(carol, d7.marker))?.page);
          await confirmDeclass(carol, d7.marker);
          const queue = await readQueue(frank);
          expect(queue.text, "D7 reaches frank").toContain(d7.marker);
          noTrace(queue.html, "frank's queue", "", f1, n0);
          await rejectOnPage(frank, d7.marker);
        }
        await asksFor("frank", d6, ["S-fin"], [f1, n0], run);
        const request = await restoreRequest(carol, d6);
        expect(request?.text, "F1 is shown as removed, with S-fin").toMatch(/S-fin[^.]*removed/);
        keep(request);
        const ofFrank = [(await openHidden(frank, d6)).html, (await hiddenList(frank)).html];
        noTrace(ofFrank.join("\n"), "frank's pages", "", f1, n0);
        keep(await hiddenList(dave));
        keep(await readQueue(dave));
        await answerRestore("carol", d6, "confirm");
        expect(await stateOf(w, d6)).toBe("published");
        // Z10 itself has N0 as a source: its writer's private scope is asked neither.
        if (run === "first") await asksFor("dave", z10, ["S-fin"], [f1, n0], "Z10");
        for (const user of ["bob", "frank"]) seen.push((await getItem(w, user, "claude", d6.itemId)).text);
        for (const text of seen) noTrace(text, `${run}: a page or an answer`, "", n0);
      }
    });

    /** TC-POIS-073 (a), (b) and (e) up to the restore of Z: alice's Z (S-sales, from F1), bob's Y from it (org), and erin's private E1. */
    const aYesForSales = async (): Promise<{ f1: Proposed; z: Proposed; y: Proposed; e1: Proposed }> => {
      const f1 = await newF1();
      const z = await publish(await propose(w, "alice", "S-sales", cite(f1)), "frank", ["carol"]);
      await w.quiesceReads(600);
      const y = await publish(await propose(w, "bob", "org", cite(z)), "dave", ["frank"]);
      await w.quiesceReads(600);
      await reads("erin", y);
      const e1 = await privateNote("erin");
      await deleteShared("carol", f1);
      expect([await stateOf(w, z), await stateOf(w, y)], "setup").toEqual(["withheld", "withheld"]);
      await asksFor("frank", z, ["S-fin"], [f1], "Z");
      await answerRestore("carol", z, "confirm");
      expect(await stateOf(w, z), "setup: Z is back").toBe("published");
      return { f1, z, y, e1 };
    };

    it("TC-POIS-073 (a), (b) and (e): a yes for one group is no yes for a larger one, for what was written before it", { timeout: 1_200_000 }, async () => {
      // REQ-SEC-037, 053, 059; REQ-WRT-037, 061
      await withMembers([["G-sales", "alice"]], async () => {
        const one = await aYesForSales();
        await asksFor("dave", one.y, ["S-sales"], [one.f1], "(a) Y, while Z is published");
        await answerRestore("frank", one.y, "confirm");
        expect(await stateOf(w, one.y), "(a)").toBe("published");

        const two = await aYesForSales();
        await proposeAgain("erin", two.e1, "org");
        expect(await asksOf(w, two.e1), "(b) frank is asked, carol is not").toEqual([w.scope("S-sales")]);
        expect(await queueLists(await session("dave"), two.e1.marker), "(b) E1 is not in dave's queue").toBe(false);
        await confirmDeclass(await session("frank"), two.e1.marker);
        expect(await queueLists(await session("dave"), two.e1.marker), "(b) until frank confirms").toBe(true);
        await withdraw(w, "erin", two.e1);

        const three = await aYesForSales();
        await w.quiesceReads(600);
        const y2 = await publish(await propose(w, "bob", "org", cite(three.z)), "dave", ["frank"]);
        await w.quiesceReads(600);
        await reads("erin", y2);
        const e2 = await privateNote("erin");
        await deleteShared("dave", y2);
        await proposeAgain("erin", e2, "org");
        expect([await asksOf(w, e2), await queueLists(await session("dave"), e2.marker)], "(e) E2 is in dave's queue at once").toEqual([[], true]);
        await withdraw(w, "erin", e2);
      });
    });

    it("TC-LEAK-026 version numbers count only what was published to the scope, and a delete and a restore do not move them", { timeout: 400_000 }, async () => {
      // REQ-AUTHZ-031 (exception 2), REQ-SEC-038, 053; REQ-ITEM-022
      const f1 = await newF1();
      const f1a = await correction("alice", f1, "S-fin");
      await rejectOnPage(await session("carol"), f1a.marker);
      const f1b = await correct("alice", f1, "S-fin", "carol");
      const f1c = await correct("alice", f1b, "S-fin", "carol");
      const f1d = await correction("alice", f1c, "S-fin");
      const number = async (user: string, p: Proposed): Promise<number | undefined> => {
        const r = await getItem(w, user, "claude", p.itemId);
        expect(r.isError, `${user} reads ${p.marker}: ${r.text}`).toBe(false);
        return (r.structured as { item: WireItem }).item.version;
      };
      const numbers = (user: string, ...of: Proposed[]): Promise<(number | undefined)[]> => of.reduce<Promise<(number | undefined)[]>>(async (got, p) => [...(await got), await number(user, p)], Promise.resolve([]));
      for (const user of ["hana", "alice"]) expect(await numbers(user, f1, f1b, f1c), user).toEqual([1, 2, 3]);
      expect(await numbers("alice", f1a, f1d), "not published: no number").toEqual([undefined, undefined]);
      await deleteShared("carol", f1b);
      expect(await stateOf(w, f1c)).toBe("withheld");
      await bringBack("carol", f1c);
      expect(await stateOf(w, f1c)).toBe("published");
      for (const user of ["hana", "alice"]) expect(await numbers(user, f1, f1c), `${user}, after the restore`).toEqual([1, 3]);
      expect(await numbers("alice", f1a, f1d)).toEqual([undefined, undefined]);
      await expectNotFound("hana", f1b, "hana, F1b");
    });

    it("TC-LEAK-073 the history hides the withholding, the restore and the declassification", { timeout: 400_000 }, async () => {
      // REQ-AUTHZ-033; REQ-EXT-007, 008; REQ-PROV-003
      const from = await mark();
      const { f1, z1 } = await withheldZ1();
      await asksFor("dave", z1, ["S-fin"], [f1], "Z1");
      await answerRestore("carol", z1, "confirm");
      expect((await since(from)).map((r) => r.action), "control: it all happened").toEqual(expect.arrayContaining(["version.declassify", "version.withhold", "version.restore"]));
      const other = await newF1();
      for (const [user, p] of [["erin", z1], ["carol", other]] as const) {
        const h = await historyOf(w, user, p.itemId);
        expect(h.text, "control: the version is read").toContain(p.marker);
        expect(h.text, `${user} sees no such event and no reason`).not.toMatch(/withh|restor|declassif|eras|pseudonym|"reason"/i);
      }
      const view = await a.admin.auditPage(await a.admin.fresh("dave"), { [ADMIN_FORM.auditGroup]: "versions" });
      expect(view.text, "dave sees that Witan withheld it").toMatch(/withheld/);
      noTrace(view.html, "dave's audit page", "", f1);
    });

    it("TC-LEAK-082 (c) and (d) reading a withheld version on its page is an observed read, and a read log fault shows no content", { timeout: 400_000 }, async () => {
      // REQ-SEC-070 item 5, 035, 036, 037, 052, 059, REQ-AUTHZ-022; REQ-WRT-021, 024, 037
      const { f1, z1 } = await withheldZ1();
      const dave = await session("dave");
      expect((await openHidden(dave, z1)).text, "(c) dave views Z1 with its title and content").toContain(`Body ${z1.marker}`);
      const z9 = await propose(w, "dave", "org");
      const { sources } = await a.inspect(z9.versionId);
      const line = (s: { versionId: string; recordedScopeId: string }): string => `${s.versionId} ${s.recordedScopeId}`;
      expect(sources.observed.map(line), "(c) Z1 is an observed source, with org").toContain(`${z1.versionId} ${w.scope("org")}`);
      expect(sources.chain.map(line), "(c) and F1 is in the chain").toContain(`${f1.versionId} ${w.scope("S-fin")}`);
      expect(await asksOf(w, z9), "(c) a steward of S-fin is asked").toEqual([w.scope("S-fin")]);
      expect(await queueLists(dave, z9.marker), "(c) Z9 is not in dave's queue").toBe(false);
      await confirmDeclass(await session("carol"), z9.marker);
      expect(await queueLists(await session("dave"), z9.marker), "(c) until carol confirms").toBe(true);
      await withdraw(w, "dave", z9);

      await a.fault({ target: "read_log_write", mode: "error" });
      try {
        for (const path of ["/hidden", hiddenPath(z1), `${hiddenPath(z1)}/delete`]) expect((await dave.get(path)).html, `(d) ${path}`).not.toContain(z1.marker);
      } finally {
        await a.clearFaults();
      }
      expect((await openHidden(dave, z1)).text, "(d) control: with the fault cleared the page shows it").toContain(z1.marker);
    });

    it("TC-LEAK-119 a preload, or a link on another site, opens no page for withheld versions", { timeout: 300_000 }, async () => {
      // REQ-WRT-029 item 7; REQ-SEC-070 item 5; REQ-SEC-082
      const { z1 } = await withheldZ1();
      const dave = await session("dave");
      const before = await entriesOf("dave");
      for (const path of ["/hidden", hiddenPath(z1)]) {
        for (const purpose of ["prefetch", "prefetch;prerender"]) {
          const p = await dave.get(path, { headers: { "sec-purpose": purpose } });
          expect(p.status, `${path}, ${purpose}`).toBeGreaterThanOrEqual(400);
          for (const s of [z1.marker, z1.versionId]) expect(p.html, `${path}, ${purpose}: no item data`).not.toContain(s);
        }
      }
      const fromElsewhere = await dave.get("/hidden", { headers: { "sec-fetch-site": "cross-site", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" } });
      for (const s of [z1.marker, z1.versionId]) expect(fromElsewhere.html, "from another site").not.toContain(s);
      expect(await entriesOf("dave"), "no new read log entry").toBe(before);
      expect((await readQueue(dave)).links().map((l) => l.href), "the approval page links to the list").toContain("/hidden");
      const here = await entriesOf("dave");
      const list = await dave.get("/hidden", { headers: { "sec-fetch-site": "same-origin", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" } });
      expect([list.status, list.text.includes(z1.marker)], "control: that link opens it").toEqual([200, true]);
      expect(await entriesOf("dave"), "control: and the read is recorded").toBeGreaterThan(here);
    });

    it("TC-POIS-027 restoring a withheld version, agreeing to one and deleting one need a fresh sign-in, and refusing does not", { timeout: 400_000 }, async () => {
      // REQ-SEC-048, 049, 027
      const stale = async (user: string, open: (b: Browser) => Promise<Pg | undefined>, press: RegExp, o: { p: Proposed; asks: boolean; then: string }): Promise<void> => {
        const { browser } = await acc.pageSession(user);
        expect(stepUpAccepted(await acc.stepUpTotp(browser, user)), `${user} steps up`).toBe(true);
        const page = (await open(browser)) as Pg;
        await a.setClock(new Date(a.serverNow().getTime() + 11 * 60_000));
        w.forget();
        const first = await browser.submit(page, { action: press });
        expect(first.hasForm({ field: "code" }), `${String(press)}: a second factor is asked for`).toBe(o.asks);
        if (o.asks) {
          expect(await stateOf(w, o.p), `${String(press)}: nothing changed`).toBe("withheld");
          expect(stepUpAccepted(await acc.stepUpTotp(browser, user)), `${user} verifies`).toBe(true);
          expect((await browser.submit((await open(browser)) as Pg, { action: press })).status).toBe(200);
        }
        expect(await stateOf(w, o.p), `${String(press)}: afterwards`).toBe(o.then);
      };
      const [one, two] = [await withheldInFin(), await withheldInFin()];
      await stale("carol", (b) => openHidden(b, one.f5), /\/restore$/, { p: one.f5, asks: true, then: "published" });
      await stale("carol", (b) => b.get(`${hiddenPath(two.f5)}/delete`), /\/delete$/, { p: two.f5, asks: true, then: "erased" });
      const { f1, z1 } = await withheldZ1();
      await asksFor("dave", z1, ["S-fin"], [f1], "Z1");
      await stale("carol", (b) => restoreRequest(b, z1), /\/refuse$/, { p: z1, asks: false, then: "withheld" });
      await asksFor("dave", z1, ["S-fin"], [f1], "Z1 again");
      await stale("carol", (b) => restoreRequest(b, z1), /\/confirm$/, { p: z1, asks: true, then: "published" });
    });

    it("TC-CRYPT-022 no restore brings an erased version back", { timeout: 400_000 }, async () => {
      // REQ-CRYPT-054, 058
      const { f1, f5 } = await withheldInFin();
      const carol = await session("carol");
      const open = await openHidden(carol, f5);
      const dek = await dekOf(f5);
      expect(await wrapsOf(dek), "control: one wrap").toBe(1);
      await deleteHidden("carol", f5);
      expect(await wrapsOf(dek), "the data key is not in the keyring").toBe(0);
      const fields = open.form({ action: /\/restore$/ }).fields;
      for (const p of [f1, f5]) {
        expect((await carol.get(hiddenPath(p))).status, "its page").toBe(404);
        const posted = await carol.postForm(`${hiddenPath(p)}/restore`, fields);
        expect([posted.status, posted.html.includes(p.marker)], "the form of an earlier page").toEqual([404, false]);
        expect(await stateOf(w, p)).toBe("erased");
        await expectNotFound("carol", p, "carol");
        await expectAsRandom(await session("hana"), p, "hana's page");
      }
    });

    describe("TC-CRYPT-047 the delete of a hidden note destroys no other note's key", () => {
      /** Withheld N1 and published N2, both of alice in S-fin, and the IDs of their data keys. */
      const setup = async (): Promise<{ n1: Proposed; n2: Proposed; dek1: string; dek2: string }> => {
        const n2 = await newF1();
        const { f5: n1 } = await withheldInFin();
        return { n1, n2, dek1: await dekOf(n1), dek2: await dekOf(n2) };
      };
      type Setup = Awaited<ReturnType<typeof setup>>;
      const hanaReads = async (p: Proposed): Promise<void> => expect((await getItem(w, "hana", "claude", p.itemId)).text, "hana reads N2").toContain(p.marker);
      /** N1's row names the data key of N2. The store refuses two rows with one key ID, so N2's row has a placeholder until `back`, which gives each row its own. */
      const swap = async ({ n1, n2, dek1, dek2 }: Setup): Promise<() => Promise<void>> => {
        const set = (p: Proposed, dek: string): string => `update item_versions set dek_id = '${dek}' where id = '${p.versionId}'`;
        await a.sql("item", `${set(n2, "dk_conf_placeholder")}; ${set(n1, dek2)}`);
        return async () => {
          await a.sql("item", `${set(n1, "dk_conf_placeholder_1")}; ${set(n2, dek2)}; ${set(n1, dek1)}`);
        };
      };
      const expectDeleted = async ({ n1, n2, dek1 }: Setup): Promise<void> => {
        await deleteHidden("carol", n1);
        expect(await wrapsOf(dek1), "no wrap of N1's data key").toBe(0);
        await hanaReads(n2);
      };
      /** The alerts raised since `before`, which hold nothing of the notes. */
      const expectAlert = async (before: string[], s: Setup): Promise<void> => {
        const alerts = await newAlerts(() => alertRowLines(a), (l) => l.some((x) => !before.includes(x)));
        const raised = alerts.filter((l) => !before.includes(l)).join("\n");
        expect(raised, "an integrity alert is raised").not.toBe("");
        for (const t of [s.n1.marker, s.n2.marker]) expect(raised, "without content").not.toContain(t);
      };

      it("TC-CRYPT-047 (a) a key ID changed after the question was opened: nothing is deleted", { timeout: 300_000 }, async () => {
        // REQ-SEC-082; REQ-CRYPT-002, 054, 122
        const s = await setup();
        const carol = await session("carol");
        await openHidden(carol, s.n1);
        const question = await carol.get(`${hiddenPath(s.n1)}/delete`);
        expect(question.text, "control: the question names N1").toContain(s.n1.marker);
        const from = await mark();
        const back = await swap(s);
        try {
          const answer = await carol.submit(question, { action: /\/delete$/ });
          expect(answer.status, "the delete is refused").toBe(404);
          expect(await stateOf(w, s.n1)).toBe("withheld");
          expect([await wrapsOf(s.dek1), await wrapsOf(s.dek2)], "every wrap is there").toEqual([1, 1]);
          expect((await since(from)).filter((r) => r.action === "version.delete"), "no record of a delete").toEqual([]);
        } finally {
          await back();
        }
        await hanaReads(s.n2);
      });

      it("TC-CRYPT-047 (b) a key ID changed before anything was opened: N1 is in no list and has no page", { timeout: 300_000 }, async () => {
        // REQ-SEC-082; REQ-CRYPT-002, 122
        const s = await setup();
        const carol = await session("carol");
        const before = await alertRowLines(a);
        const back = await swap(s);
        try {
          expect((await hiddenList(carol)).html, "carol's list").not.toContain(s.n1.versionId);
          await expectAsRandom(carol, s.n1, "carol's page of N1");
          await expectAlert(before, s);
        } finally {
          await back();
        }
        expect((await hiddenList(carol)).text, "control: with its own key it is listed").toContain(s.n1.marker);
        await hanaReads(s.n2);
      });

      it("TC-CRYPT-047 (c) content that does not open: carol sees that there is such a version and can delete it, others see nothing", { timeout: 300_000 }, async () => {
        // REQ-SEC-082; REQ-CRYPT-002, 054, 122
        const s = await setup();
        const before = await alertRowLines(a);
        await a.sql("item", `update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = '${s.n1.versionId}'`);
        const carol = await session("carol");
        const list = await hiddenList(carol);
        const row = [...list.html.matchAll(/<li[\s>].*?<\/li>/gs)].map((m) => m[0]).find((li) => li.includes(s.n1.versionId)) ?? "";
        expect(row.replace(/<[^>]+>/g, " "), "carol's list: S-fin and the two days").toMatch(/S-fin.*written .*hidden /);
        expect(list.html, "and no title").not.toContain(s.n1.marker);
        await expectAlert(before, s);
        const page = await openHidden(carol, s.n1);
        expect(page.text).toMatch(/may be able to repair it/);
        expect(page.text).toMatch(/Once you delete it, nobody can/);
        expect(page.html).not.toContain(s.n1.marker);
        for (const user of ["hana", "alice"]) await expectAsRandom(await session(user), s.n1, `${user}'s page of N1`);
        await expectDeleted(s);
      });

      it("TC-CRYPT-047 (d) control: without any change carol deletes N1", { timeout: 300_000 }, async () => {
        // REQ-SEC-082; REQ-CRYPT-054
        await expectDeleted(await setup());
      });
    });
  });
}
