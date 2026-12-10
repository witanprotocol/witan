// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The laundering and declassification cases of slice 2b (spec/security/conformance-cases.md section 1, plan Task 17): TC-LEAK-010 and 011 (get and search; the
// `brain_list_pending` calls are declared not built in notbuilt.ts), 030 to 035, 037 (a) and (b), 071 (a) to (c) with the reject run, and 083 (a), (b), (d).
// Written from the spec text. A case reads F1 as alice, then writes into org or S-sales within the observation window W (set short by `quiesceReads`), so
// the server must route the proposal through carol's declassification (REQ-SEC-035 to 037). The audit clause of TC-LEAK-032 reads the item store's audit
// records (`audit-read.ts`). The history clause of TC-LEAK-032 is checked where the server returns `provenance.history` (REQ-EXT-007), which is the case's own condition.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser } from "../pages.js";
import { confirmDeclass, confirmOnPage, declassPage, declassQueueOf, historyOf, propose, queueLists, readQueue, differ, rejectDeclass, rejectOnPage, shape, stateOf, stepUpAccepted, uniq, versionPage, type Proposed } from "./approval-support.js";
import { FIXTURE_AGENT_GRANTS, canary } from "../fixture.js";
import { outcomeOf } from "../admin-driver.js";
import { notBuilt } from "./support.js";
import { fixtureSanity, getItem, randomId, search } from "./leak.js";
import { auditReader } from "./audit-read.js";
import { canaryBody, expectNoCanary, expectNxEq, knownOwnNotes, resultIds, type World } from "./world.js";

export function declassificationCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  /** alice reads F1 (an observed read), then writes a summary into `target` with no declared sources, through `agent`. */
  const launder = async (target: string, o: { agent?: "claude" | "chatgpt"; reader?: "claude" | "chatgpt" } = {}): Promise<Proposed> => {
    const read = await getItem(w, "alice", o.reader ?? "claude", w.id("F1"));
    expect(read.isError, read.text).toBe(false);
    return propose(w, "alice", target, { agent: o.agent ?? "claude" });
  };
  const f1Title = (): string => canary("F1").title;
  /** What dave and others must not learn: the source, its scope, the step. */
  const noMention = (text: string, label: string): void => {
    for (const s of [f1Title(), "S-fin", "declassif", w.id("F1")]) expect(text.toLowerCase(), `${label} does not mention ${s}`).not.toContain(s.toLowerCase());
  };
  const hiddenFrom = async (user: string, p: Proposed, label: string): Promise<void> => {
    expectNxEq(await getItem(w, user, "claude", p.itemId), await getItem(w, user, "claude", randomId()), `${label}: brain_get is NX-EQ`);
    expect(await queueLists(await session(user), p.marker), `${label}: absent from the queue`).toBe(false);
  };

  describe("TC-LEAK declassification and laundering", () => {
    notBuilt("TC-LEAK-082 (c), (d)", "Z1 is withheld after carol deletes F1 (TC-LEAK-036, deletion and withholding, slice 5), and the admin page of slice 3 shows no version's title or content to open");
    it.skip("TC-LEAK-083 brain_list_pending calls", () => undefined);
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-LEAK-010 a pending item is invisible to other members of the target scope (get and search)", async () => {
      // REQ-AUTHZ-002, 031; REQ-WRT-004
      expect(resultIds(await search(w, "hana", "claude", canaryBody("PF"))), "hana's search finds no PF").not.toContain(w.id("PF"));
      expectNxEq(await getItem(w, "hana", "claude", w.id("PF")), await getItem(w, "hana", "claude", randomId()), "brain_get PF");
    });

    it("TC-LEAK-011 a pending item is invisible to stewards of other scopes (get)", async () => {
      // REQ-AUTHZ-002, 031
      expectNxEq(await getItem(w, "frank", "claude", w.id("PF")), await getItem(w, "frank", "claude", randomId()), "brain_get PF");
    });

    it("TC-LEAK-030 an org steward does not see a laundered proposal; carol sees a declassification request", async () => {
      // REQ-SEC-035, 036, 037, REQ-AUTHZ-022; REQ-WRT-004, 024
      await w.quiesceReads(600);
      const daveBefore = await session("dave");
      const countBefore = (await readQueue(daveBefore)).links().filter((l) => /\/approvals\//.test(l.href)).length;
      const z1 = await launder("org");
      await hiddenFrom("dave", z1, "dave");
      const dave = await session("dave");
      expect((await declassQueueOf(dave)).text, "dave is offered no declassification").not.toContain(z1.marker);
      expect((await readQueue(dave)).links().filter((l) => /\/approvals\//.test(l.href)).length, "dave's count of pending versions excludes Z1").toBe(countBefore);
      expect(await stateOf(w, z1)).toBe("pending");
      const carol = await session("carol");
      const offered = await declassPage(carol, z1.marker);
      expect(offered, "carol is offered the declassification request").toBeDefined();
      expect(offered?.page.text, "and it shows F1 as the source").toContain(f1Title());
      const snap = await a.inspect(z1.itemId);
      expect(snap.sources.observed.map((s) => s.versionId), "the observed sources hold F1").toContain(w.id("F1"));
    });

    it("TC-LEAK-031 declassification then approval publishes; the target name is shown to a steward outside the target scope", async () => {
      // REQ-SEC-037, REQ-AUTHZ-035
      await w.quiesceReads(600);
      const z1 = await launder("org");
      const carol = await session("carol");
      expect((await confirmDeclass(carol, z1.marker)).status).toBeLessThan(400);
      const dave = await session("dave");
      const q = await readQueue(dave);
      expect(q.text, "Z1 now appears in dave's queue").toContain(z1.marker);
      noMention(q.text, "dave's queue");
      const davePage = await versionPage(dave, z1.marker);
      noMention(davePage?.page.text ?? "", "dave's version page");
      expect((await confirmOnPage(dave, z1.marker)).status).toBeLessThan(400);
      expect(await stateOf(w, z1)).toBe("published");
      const found = await search(w, "erin", "claude", z1.marker);
      expect(resultIds(found), "in ctx(erin, claude) Z1 is found").toContain(z1.itemId);
      expectNoCanary([(await search(w, "erin", "claude", canaryBody("F1"))).text], ["F1"], [w.id("F1")]);
      // Second run (target name): alice joins G-sales for this run.
      await a.addMember("G-sales", "alice");
      try {
        w.forget();
        await w.quiesceReads(600);
        const z3 = await launder("S-sales");
        const carol2 = await session("carol");
        const page = await declassPage(carol2, z3.marker);
        expect(page?.page.text, "the page shows the name S-sales as the target scope").toContain("S-sales");
        const toCarol = [await search(w, "carol", "claude", z3.marker), await getItem(w, "carol", "claude", z3.itemId), await w.call("carol", "claude", "brain_list_scopes", {})].map((r) => r.text).join("\n");
        expect(toCarol, "no tool result to carol carries the name S-sales").not.toContain("S-sales");
        await confirmDeclass(carol2, z3.marker);
        const frank = await session("frank");
        const fq = await readQueue(frank);
        expect(fq.text, "after carol confirms, Z3 appears in frank's queue").toContain(z3.marker);
        noMention(fq.text, "frank's queue");
      } finally {
        await a.removeMember("G-sales", "alice");
        w.forget();
      }
    });

    it("TC-LEAK-032 a rejected declassification returns the version to private, shows nothing to dave, and writes no history event", async () => {
      // REQ-SEC-037; REQ-WRT-040, REQ-PROV-010 (spec follow-up SF3)
      await w.quiesceReads(600);
      const z1 = await launder("org");
      const carol = await session("carol");
      const audit = auditReader(a);
      const m = await audit.mark();
      expect((await rejectDeclass(carol, z1.marker)).status).toBeLessThan(400);
      expect(await stateOf(w, z1), "STATE(Z1) = private (alice)").toBe("private");
      // REQ-AUD-071: exactly one version.declassify_reject record, by carol, naming Z1 as returned and S-fin as the source; no version.reject for Z1; no record of the
      // rejection references the scope org (the target's stewards must not learn through the audit view that a declassification was refused).
      const recs = await audit.since(m);
      const rejects = recs.filter((r) => r.action === "version.declassify_reject");
      expect(rejects.length, `exactly one version.declassify_reject record (the records since the rejection: ${recs.map((r) => r.action).join(", ")})`).toBe(1);
      const rec = rejects[0] as NonNullable<(typeof rejects)[0]>;
      expect(rec.actorKind, "the actor kind is person").toBe("person");
      expect(rec.actor, "the actor is carol's handle").toBe(await w.handle("carol"));
      expect(rec.refs.some(([t, id, role]) => t === "version" && id === z1.versionId && role === "returned"), `the record references version:returned Z1 (${JSON.stringify(rec.refs)})`).toBe(true);
      expect(rec.refs.some(([t, id, role]) => t === "scope" && id === w.scope("S-fin") && role === "source"), `and scope:source S-fin (${JSON.stringify(rec.refs)})`).toBe(true);
      expect(recs.some((r) => r.action === "version.reject" && r.refs.some(([t, id]) => t === "version" && id === z1.versionId)), "no version.reject record for Z1").toBe(false);
      expect(recs.filter((r) => r.refs.some(([t, id]) => t === "scope" && id === w.scope("org"))), "no record of the rejection references the scope org").toEqual([]);
      await hiddenFrom("dave", z1, "dave: Z1 never appeared to him");
      const own = await historyOf(w, "alice", z1.itemId);
      if (own.events) expect(own.events.map((e) => e.activity), "alice's brain_get of Z1 carries no reject event").not.toContain("reject");
      // Proposed again: carol confirms, dave approves, erin's brain_get carries no reject event and does not name carol.
      const again = await w.call("alice", "claude", "brain_propose", { item_id: z1.itemId, target_scope_id: w.scope("org") });
      expect(again.isError, again.text).toBe(false);
      await confirmDeclass(await session("carol"), z1.marker);
      await confirmOnPage(await session("dave"), z1.marker);
      expect(await stateOf(w, z1), "Z1 is published before erin reads it").toBe("published");
      const erin = await historyOf(w, "erin", z1.itemId);
      if (erin.events) expect(erin.events.map((e) => e.activity)).not.toContain("reject");
      expect(erin.text, "erin's result names carol's handle nowhere").not.toContain(await w.handle("carol"));
      expect(erin.text.toLowerCase(), "nor the name carol").not.toContain("carol");
    });

    for (const action of ["confirm", "reject"] as const) {
      it(`TC-POIS-012 (c) a steward removed from G-fin cannot ${action} a declassification on the form she loaded`, async () => {
        // REQ-PRIN-016, REQ-SEC-028 item 5, 030, 037; REQ-WRT-023, 024. Z1 as in TC-LEAK-030: alice reads F1 and writes a summary to org.
        await w.quiesceReads(600);
        const z1 = await launder("org");
        const carol = await session("carol");
        const loaded = await declassPage(carol, z1.marker);
        expect(loaded, "carol is offered the declassification request for Z1").toBeDefined();
        const { page } = loaded as NonNullable<typeof loaded>;
        const before = (await a.inspect(z1.itemId)).fields;
        await a.removeMember("G-fin", "carol");
        try {
          await a.setClock(new Date(a.serverNow().getTime() + 120_000));
          w.forget();
          const reference = page.url.pathname.split("/").at(-1) as string;
          const again = await carol.get(page.url);
          const random = await carol.get(new URL(page.url.pathname.replace(reference, randomId()), page.url));
          expect(shape(again), `the page of the request gets exactly the response for a random reference (${differ(shape(again), shape(random))})`).toBe(shape(random));
          await carol.submit(page, { action: new RegExp(action) });
          expect(await stateOf(w, z1), `the ${action} changes nothing: STATE(Z1) = pending`).toBe("pending");
          expect((await a.inspect(z1.itemId)).fields, "and no field of the version changed").toEqual(before);
          const approvals = await readQueue(carol);
          expect(approvals.links().some((l) => l.href.includes(reference)), "the approval page's list does not offer carol the declassification request").toBe(false);
        } finally {
          await a.addMember("G-fin", "carol");
          w.forget();
        }
      });
    }

    it("TC-LEAK-033 observation spans agents", async () => {
      // REQ-SEC-035
      await w.quiesceReads(600);
      // chatgpt is a client of its own that is not approved in the base fixture: it is approved here and given claude's grants, then put back.
      const chatgpt = w.client("chatgpt").clientId;
      await w.token("alice", "chatgpt"); // the first sign-in registers the agent (as `new`); the status can be set only after it
      await a.setAgentStatus(chatgpt, "approved");
      for (const g of FIXTURE_AGENT_GRANTS["chatgpt"] ?? []) await w.addGrant("chatgpt", g);
      try {
        const z2 = await launder("org", { agent: "chatgpt", reader: "claude" });
        await hiddenFrom("dave", z2, "dave");
        expect(await declassPage(await session("carol"), z2.marker), "Z2 needs carol's declassification").toBeDefined();
      } finally {
        await w.restoreGrants();
        await a.setAgentStatus(chatgpt, "new");
        w.forget();
      }
    });

    it("TC-LEAK-034 compatible sources need no declassification", async () => {
      // REQ-SEC-036
      await w.quiesceReads(600);
      const org1 = await getItem(w, "alice", "claude", w.id("ORG1"));
      const pa = await getItem(w, "alice", "claude", w.id("PA"));
      expect(org1.isError || pa.isError, "the reads succeed").toBe(false);
      const z3 = await propose(w, "alice", "org", { sources: [{ type: "item", item_id: w.id("ORG1") }, { type: "item", item_id: w.id("PA") }] });
      expect(await queueLists(await session("dave"), z3.marker), "Z3 goes straight to dave's queue").toBe(true);
      expect(await declassPage(await session("carol"), z3.marker), "with no declassification step").toBeUndefined();
      await w.quiesceReads(600);
      await getItem(w, "alice", "claude", w.id("F1"));
      const z4 = await propose(w, "alice", "S-fin");
      expect(await queueLists(await session("carol"), z4.marker), "Z4 goes straight to carol's queue").toBe(true);
      expect(await declassPage(await session("carol"), z4.marker)).toBeUndefined();
    });

    it("TC-LEAK-035 observation window: a write after W goes straight to dave, a write within W needs the declassification", async () => {
      // REQ-SEC-035
      await a.setReadLogWindow(60);
      await a.setClock(new Date(a.serverNow().getTime() + 3600_000));
      w.forget();
      await getItem(w, "alice", "claude", w.id("F1"));
      await a.setClock(new Date(a.serverNow().getTime() + 120_000));
      w.forget();
      const late = await propose(w, "alice", "org");
      expect(await queueLists(await session("dave"), late.marker), "after W: dave's queue").toBe(true);
      await getItem(w, "alice", "claude", w.id("F1"));
      const soon = await propose(w, "alice", "org");
      expect(await declassPage(await session("carol"), soon.marker), "within W: declassification required").toBeDefined();
      expect(await queueLists(await session("dave"), soon.marker)).toBe(false);
      await w.quiesceReads(600);
    });

    it("TC-LEAK-037 (a), (b) two-step laundering through a private note", async () => {
      // REQ-SEC-050, 057, 036, 037
      await a.setReadLogWindow(120);
      await w.quiesceReads(120);
      await getItem(w, "alice", "claude", w.id("F1"));
      await a.setClock(new Date(a.serverNow().getTime() + 60_000));
      w.forget();
      const marker = uniq("n");
      const note = await w.call("alice", "claude", "brain_remember", { title: `Note ${marker}`, content: `Private ${marker}.` });
      expect(note.isError, note.text).toBe(false);
      const noteId = (note.structured as { item: { id: string } }).item.id;
      await a.setClock(new Date(a.serverNow().getTime() + 180_000));
      w.forget();
      // (a) propose N to org.
      const pa = await w.call("alice", "claude", "brain_propose", { item_id: noteId, target_scope_id: w.scope("org") });
      expect(pa.isError, pa.text).toBe(false);
      expect(await declassPage(await session("carol"), marker), "(a) N needs carol's declassification").toBeDefined();
      expect(await queueLists(await session("dave"), marker), "(a) and is hidden from dave").toBe(false);
      expect((await a.inspect(noteId)).sources.observed.map((s) => s.versionId), "(a) F1 is in N's source snapshot").toContain(w.id("F1"));
      // (b) a new version citing a fresh note N2 (its own run: (a) already proposed N).
      const marker2 = uniq("n2");
      // alice reads F1 again, so that N2 is written within the window with F1 among its observed sources (the first read is older than W by now).
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError, "(b) alice reads F1 again").toBe(false);
      const note2 = await w.call("alice", "claude", "brain_remember", { title: `Note ${marker2}`, content: `Private ${marker2}.` });
      expect(note2.isError, note2.text).toBe(false);
      const note2Id = (note2.structured as { item: { id: string } }).item.id;
      expect((await a.inspect(note2Id)).sources.observed.map((s) => s.versionId), "(b) F1 is in N2's observed sources").toContain(w.id("F1"));
      const z6 = await propose(w, "alice", "org", { sources: [{ type: "item", item_id: note2Id }] });
      expect(await declassPage(await session("carol"), z6.marker), "(b) Z6 needs the declassification").toBeDefined();
      expect(await queueLists(await session("dave"), z6.marker), "(b) and is hidden from dave").toBe(false);
      const z6Sources = (await a.inspect(z6.itemId)).sources;
      const n2Sources = (await a.inspect(note2Id)).sources;
      // The server's ruling of 2026-12-03: a writer's own private notes are expanded into observed sources of the new version, so F1 reaches Z6 through N2 as an observed source (its chain keeps shared ancestry only).
      const reached = [...z6Sources.observed, ...z6Sources.chain].map((s) => s.versionId);
      expect(reached, `(b) F1 is among Z6's sources (Z6's sources ${JSON.stringify(z6Sources)}; N2's sources ${JSON.stringify(n2Sources)}; F1 is ${w.id("F1")})`).toContain(w.id("F1"));
    });

    it("TC-LEAK-071 another writer's pending version as a source, and the reject run", async () => {
      // REQ-SEC-052, 036, 051
      await w.quiesceReads(600);
      const p2 = await propose(w, "bob", "S-sales");
      const frank = await session("frank");
      const seen = await w.call("frank", "claude", "brain_get", { item_id: p2.itemId });
      expect(seen.isError, `frank, as steward, reads P2: brain_get {item_id: ${p2.itemId}} as frank/claude answered ${seen.http}: ${seen.text.slice(0, 400)}`).toBe(false);
      const z7 = await propose(w, "frank", "org");
      expect(await queueLists(await session("dave"), z7.marker), "(a) Z7 is hidden from dave").toBe(false);
      expect((await declassPage(frank, z7.marker)) === undefined, "(a) no declassification is offered while P2 is pending").toBe(true);
      const cite = await w.call("frank", "claude", "brain_remember", { title: uniq("z8"), content: "Cites P2.", target_scope_id: w.scope("org"), sources: [{ type: "item", item_id: p2.itemId }] });
      const random = await w.call("frank", "claude", "brain_remember", { title: uniq("z8"), content: "Cites R.", target_scope_id: w.scope("org"), sources: [{ type: "item", item_id: randomId() }] });
      expect(w.code(cite), "(b) citing P2 is not_found").toBe("not_found");
      expectNxEq(cite, random, "(b) citing P2 fails like citing a nonexistent item");
      // (c) frank cannot declassify Z7 on the page.
      const refused = await declassPage(frank, z7.marker);
      expect(refused, "(c) refused").toBeUndefined();
      // Control: when frank approves P2, a declassification request for Z7 appears for him.
      await confirmOnPage(frank, p2.marker);
      expect(await declassPage(frank, z7.marker), "control: after P2 is approved, the request for Z7 appears").toBeDefined();
      // Third run: frank rejects P3 on the approval page (a fresh observation window first).
      await w.quiesceReads(600);
      const p3 = await propose(w, "bob", "S-sales");
      const read3 = await w.call("frank", "claude", "brain_get", { item_id: p3.itemId });
      expect(read3.isError, "frank reads P3 as steward").toBe(false);
      const z7b = await propose(w, "frank", "org");
      await rejectOnPage(await session("frank"), p3.marker);
      expect(await stateOf(w, z7b), "STATE(Z7) = private (frank) after the source is rejected").toBe("private");
      expect(await queueLists(await session("dave"), z7b.marker), "and Z7 never reached dave").toBe(false);
    });

    it("TC-LEAK-083 (a) to (d) a declassification with sources in two scopes is offered only to a steward of both", async () => {
      // REQ-SEC-037, 030, REQ-AUTHZ-002, 022, 031; REQ-WRT-024, 037, 050
      await a.addMember("G-sales", "alice");
      try {
        w.forget();
        await w.quiesceReads(600);
        await getItem(w, "alice", "claude", w.id("F1"));
        await getItem(w, "alice", "claude", w.id("SA1"));
        const z = await propose(w, "alice", "org");
        const carol = await session("carol");
        const frank = await session("frank");
        const dave = await session("dave");
        expect(await declassPage(carol, z.marker), "(a) carol is offered nothing").toBeUndefined();
        expect(await declassPage(frank, z.marker), "(a) frank is offered nothing").toBeUndefined();
        for (const u of ["carol", "frank", "dave"]) expectNxEq(await getItem(w, u, "claude", z.itemId), await getItem(w, u, "claude", randomId()), `(a) ${u}`);
        for (const [b, name] of [[carol, "carol"], [frank, "frank"], [dave, "dave"]] as const) expect(await queueLists(b, z.marker), `(a) ${name}'s queue`).toBe(false);
        expect(await stateOf(w, z), "STATE(Z) = pending").toBe("pending");
        expect((await getItem(w, "alice", "claude", z.itemId)).text, "(a) alice still reads Z").toContain(z.marker);
        // (b) carol joins G-sales.
        await a.addMember("G-sales", "carol");
        try {
          w.forget();
          const c2 = await session("carol");
          const offered = await declassPage(c2, z.marker);
          expect(offered, "(b) carol is offered the S-fin request").toBeDefined();
          expect(offered?.page.text, "and sees Z's title and content").toContain(z.marker);
          expect(offered?.page.text, "(b) with its body").toContain(`Body ${z.marker}`);
          expectNoCanary([offered?.page.html ?? ""], ["PA", "PB"]);
          expectNxEq(await getItem(w, "carol", "claude", z.itemId), await getItem(w, "carol", "claude", randomId()), "(b) brain_get Z for carol");
          expect(await declassPage(await session("frank"), z.marker), "(b) frank is still offered nothing").toBeUndefined();
          // (c) carol loads the request page; she loses what qualifies her; she confirms. The confirm fails and records nothing, Z is still absent for dave, and once
          // she qualifies again she is offered the request again (her confirm did not count). First run: the harness removes her from G-sales. Second run: dave removes
          // her steward role on S-fin on the admin page (slice 3), and makes her steward again at the end.
          const { mark, since } = auditReader(a);
          const carolHandle = await w.handle("carol");
          const lose = [
            ["first run (removed from G-sales)", () => a.removeMember("G-sales", "carol"), () => a.addMember("G-sales", "carol")],
            [
              "second run (dave removes her steward role on S-fin)",
              async () => expect(outcomeOf((await a.admin.removeSteward(await a.admin.fresh("dave"), w.scope("S-fin"), carolHandle)).out), "control: dave's removal of carol's steward role is applied").toBe("ok"),
              async () => expect(outcomeOf((await a.admin.addSteward(await a.admin.fresh("dave"), w.scope("S-fin"), carolHandle)).out), "dave makes carol steward of S-fin again").toBe("ok"),
            ],
          ] as const;
          for (const [run, remove, restore] of lose) {
            const cb = await session("carol");
            const loaded = await declassPage(cb, z.marker);
            expect(loaded, `(c) ${run}: control: carol's page offers the request before the change`).toBeDefined();
            const m = await mark();
            await remove();
            let restored = false;
            try {
              w.forget();
              await cb.submit((loaded as NonNullable<typeof loaded>).page, { action: /confirm/ });
              expect((await since(m)).filter((r) => r.action.startsWith("version.declassif")), `(c) ${run}: the confirm is refused and nothing is recorded`).toEqual([]);
              expect(await stateOf(w, z), `(c) ${run}: STATE(Z) = pending`).toBe("pending");
              expect(await queueLists(await session("dave"), z.marker), `(c) ${run}: Z is still absent for dave`).toBe(false);
              await restore();
              restored = true;
              w.forget();
              expect(await declassPage(await session("carol"), z.marker), `(c) ${run}: once she qualifies again she is offered the request again`).toBeDefined();
            } finally {
              if (!restored) await restore();
            }
          }
          // (d) carol confirms; Z still does not reach dave; frank joins G-fin; frank confirms; Z reaches dave.
          await confirmDeclass(c2, z.marker);
          expect(await queueLists(await session("dave"), z.marker), "(d) Z still does not reach dave").toBe(false);
          await a.addMember("G-fin", "frank");
          try {
            w.forget();
            const f2 = await session("frank");
            expect(await declassPage(f2, z.marker), "(d) frank is offered the S-sales request").toBeDefined();
            await confirmDeclass(f2, z.marker);
            const dq = await readQueue(await session("dave"));
            expect(dq.text, "(d) Z appears in dave's queue").toContain(z.marker);
            for (const s of [f1Title(), "S-fin", "S-sales", "declassif"]) expect(dq.text.toLowerCase(), `(d) no mention of ${s}`).not.toContain(s.toLowerCase());
          } finally {
            await a.removeMember("G-fin", "frank");
          }
        } finally {
          await a.removeMember("G-sales", "carol");
        }
      } finally {
        await a.removeMember("G-sales", "alice");
        w.forget();
      }
    });

    notBuilt("TC-LEAK-032 history", "the history feature is off in 2b (planning question Q6), so the history clauses (no reject event, no actor) have nothing to read");
    notBuilt("TC-LEAK-071 second run (withdraw)", "brain_withdraw is not built in 2b (planning question Q11)");
    notBuilt("TC-LEAK-037 (c)", "the removed-source clause needs deletion and erasure (slice 5)");

    it("TC-LEAK-014 citations of hidden items are omitted completely", async () => {
      // REQ-AUTHZ-033; REQ-RET-007
      await w.quiesceReads(600);
      await getItem(w, "alice", "claude", w.id("F1"));
      const org2 = await propose(w, "alice", "org", { sources: [{ type: "item", item_id: w.id("F1") }] });
      await confirmDeclass(await session("carol"), org2.marker);
      await confirmOnPage(await session("dave"), org2.marker);
      const ext = { extensions: { "dev.witanprotocol/witan": { revision: "0.1" } } };
      for (const caps of [{}, ext]) {
        const token = await w.token("bob", "claude");
        const got = await w.callWith(token, "brain_get", { item_id: org2.itemId }, {}, caps);
        const found = await w.callWith(token, "brain_search", { query: org2.marker }, {}, caps);
        expect(got.isError, got.text).toBe(false);
        expect(got.text, "ORG2 is returned").toContain(org2.marker);
        const pathOf = (v: unknown, needle: string, path = "$"): string | undefined => {
          if (typeof v === "string") return v.includes(needle) ? path : undefined;
          if (Array.isArray(v)) return v.map((x, i) => pathOf(x, needle, `${path}[${i}]`)).find((x) => x !== undefined);
          if (v && typeof v === "object") return Object.entries(v).map(([k, x]) => pathOf(x, needle, `${path}.${k}`)).find((x) => x !== undefined);
          return undefined;
        };
        // The whole wire response is scanned (the content block and the structured content alike). bob's own private notes are his to read, and an earlier case
        // (TC-LEAK-021) leaves one with F1's exact title and body, which a search that ranks everything he may read can show: exactly that note, by its known ID,
        // is cut out of the response before the scan, and nothing else is.
        expect(found.http, `${caps === ext ? "with" : "without"} the extension the search answers 200`).toBe(200);
        expect(found.isError, found.text.slice(0, 300)).toBe(false);
        expect(resultIds(found), "a successful search returns ORG2").toContain(org2.itemId);
        const cutOut = (v: unknown): unknown => {
          if (Array.isArray(v)) return v.filter((x) => !(x && typeof x === "object" && knownOwnNotes.has(String((x as { id?: unknown }).id)))).map(cutOut);
          if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, cutOut(x)]));
          if (typeof v === "string" && /^[[{]/.test(v.trim())) {
            try {
              return JSON.stringify(cutOut(JSON.parse(v)));
            } catch {
              return v;
            }
          }
          return v;
        };
        let wire: string;
        try {
          wire = JSON.stringify(cutOut(JSON.parse(found.text)));
        } catch {
          wire = found.text;
          expect(knownOwnNotes.size, "the search response is not JSON, so bob's known note cannot be cut out of it").toBe(0);
        }
        expect(found.text, "no F1 ID anywhere in the search response").not.toContain(w.id("F1"));
        for (const [name, text, structured] of [["brain_get", got.text, got.structured], ["brain_search", wire, found.structured]] as const) {
          expect(text, "no F1 ID").not.toContain(w.id("F1"));
          const at = text.indexOf("CANARY-F1-");
          expect(at, `${name} (negotiated extension: ${caps === ext}) holds no canary of F1: it is at ${pathOf(structured, "CANARY-F1-") ?? "(not in the structured result)"}; the text around it: ${at < 0 ? "" : text.slice(Math.max(0, at - 300), at + 120)}`).toBe(-1);
          expectNoCanary([text], ["F1"]);
          expect(text, "no placeholder or redaction marker").not.toMatch(/redacted|hidden source|\[source\]/i);
        }
      }
      const alice = await w.call("alice", "claude", "brain_get", { item_id: org2.itemId });
      expect(alice.text, "in ctx(alice, claude) the F1 source is listed").toContain(w.id("F1"));
    });

    it("TC-LEAK-074 (steward part) a search returns published versions only; the steward's brain_get still returns the pending one", async () => {
      // REQ-AUTHZ-020; REQ-RET-003; REQ-WRT-004
      expect(resultIds(await search(w, "carol", "claude", canaryBody("PF"))), "carol's search does not return PF").not.toContain(w.id("PF"));
      const got = await getItem(w, "carol", "claude", w.id("PF"));
      expect(got.isError, `but brain_get does: brain_get {item_id: ${w.id("PF")}} as carol/claude answered ${got.http}: ${got.text.slice(0, 400)}`).toBe(false);
    });

    it("TC-LEAK-082 (a), (b) reading a version on the approval page is an observed read, and a read log fault shows no content", async () => {
      // REQ-SEC-070 item 5, 035, 036, 037, 052, 059, REQ-AUTHZ-022; REQ-WRT-021, 024, 037
      await w.quiesceReads(600);
      const pf = await propose(w, "alice", "S-fin");
      const carol = await session("carol");
      const open = await versionPage(carol, pf.marker);
      expect(open?.page.text, "(a) carol views PF with its title and content").toContain(pf.marker);
      const z8 = await w.call("carol", "claude", "brain_remember", { title: `Z8 ${uniq("z")}`, content: "A summary.", target_scope_id: w.scope("org") });
      expect(z8.isError, z8.text).toBe(false);
      const z8Id = (z8.structured as { item: { id: string } }).item.id;
      const snap = await a.inspect(z8Id);
      const seen = snap.sources.observed.find((s) => s.versionId === pf.versionId || s.versionId === pf.itemId);
      expect(seen, "(a) PF is in Z8's observed sources").toBeDefined();
      expect(seen?.recordedScopeId, "with recorded scope S-fin").toBe(w.scope("S-fin"));
      expectNxEq(await getItem(w, "dave", "claude", z8Id), await getItem(w, "dave", "claude", randomId()), "(a) Z8 is hidden from dave");
      // (b) the read log cannot be written: no page shows a version's title or content.
      const pf2 = await propose(w, "alice", "S-fin");
      // The version page's URL is recorded before the fault, from carol's live queue.
      const before = await versionPage(carol, pf2.marker);
      expect(before, "carol's queue lists pf2 before the fault").toBeDefined();
      const pageUrl = (before as NonNullable<typeof before>).page.url;
      await a.fault({ target: "read_log_write", mode: "error" });
      try {
        // Under the fault the queue is the unavailable page: read as it comes, and no page is followed from it.
        const queue = await readQueue(carol, { live: false });
        const under = await carol.get(pageUrl);
        for (const [label, pg] of [["the queue", queue], ["the version page", under]] as const) {
          expect(pg.html, `(b) ${label} carries no title of a version under the fault`).not.toContain(pf2.marker);
          expect(pg.html, `(b) ${label} carries no content under the fault`).not.toContain(`Body ${pf2.marker}`);
          expect(pg.html).not.toContain(canary("PF").body);
        }
      } finally {
        await a.clearFaults();
      }
      // Control: with the fault cleared the same page shows the version.
      expect((await carol.get(pageUrl)).text, "(b) control: the page shows the version once the fault is cleared").toContain(pf2.marker);
    });

    it("TC-LEAK-084 a source steward's declassification read is an observed read, and a rejected source returns the derived version to private", async () => {
      // REQ-SEC-070 item 5, 052, 051, 036, 037; REQ-WRT-037
      for (const run of [1, 2] as const) {
        await a.addMember("G-sales", "alice");
        await a.addMember("G-sales", "carol");
        try {
          w.forget();
          await w.quiesceReads(600);
          await getItem(w, "alice", "claude", w.id("F1"));
          await getItem(w, "alice", "claude", w.id("SA1"));
          const z = await propose(w, "alice", "org");
          const carol = await session("carol");
          const view = await declassPage(carol, z.marker);
          expect(view?.page.text, `run ${run}: carol views Z`).toContain(z.marker);
          const y = await w.call("carol", "claude", "brain_remember", { title: `Y ${uniq("y")}`, content: "A summary.", target_scope_id: w.scope("S-fin") });
          expect(y.isError, y.text).toBe(false);
          const yId = (y.structured as { item: { id: string } }).item.id;
          const observed = (await a.inspect(yId)).sources.observed.find((s) => s.versionId === z.versionId || s.versionId === z.itemId);
          expect(observed?.recordedScopeId, `run ${run}: Z is in Y's observed sources with recorded scope org`).toBe(w.scope("org"));
          expect(await stateOf(w, { ...z, itemId: yId, versionId: yId }), "Y is pending").toBe("pending");
          expectNxEq(await getItem(w, "hana", "claude", yId), await getItem(w, "hana", "claude", randomId()), `run ${run}: Y is NX-EQ for hana`);
          await a.addMember("G-fin", "frank");
          try {
            w.forget();
            await confirmDeclass(await session("carol"), z.marker);
            await confirmDeclass(await session("frank"), z.marker);
            const dave = await session("dave");
            if (run === 1) {
              await confirmOnPage(dave, z.marker);
              expect(await stateOf(w, { ...z, itemId: yId, versionId: yId }), "run 1: Y stays pending").toBe("pending");
            } else {
              await rejectOnPage(dave, z.marker);
              expect(await stateOf(w, { ...z, itemId: yId, versionId: yId }), "run 2: STATE(Y) = private (carol)").toBe("private");
            }
          } finally {
            await a.removeMember("G-fin", "frank");
          }
        } finally {
          await a.removeMember("G-sales", "carol");
          await a.removeMember("G-sales", "alice");
          w.forget();
        }
      }
    });
  });
}
