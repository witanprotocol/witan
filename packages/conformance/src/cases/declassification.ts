// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The laundering and declassification cases of slice 2b (spec/security/conformance-cases.md section 1, plan Task 17): TC-LEAK-010 and 011 (get and search; the
// `brain_list_pending` calls are in leak.ts), 030 to 035, 037, 071 (a) to (c) with the reject run, and 083 (a), (b), (d).
// Written from the spec text. A case reads F1 as alice, then writes into org or S-sales within the observation window W (set short by `quiesceReads`), so
// the server must route the proposal through carol's declassification (REQ-SEC-035 to 037). The audit clause of TC-LEAK-032 reads the item store's audit
// records (`audit-read.ts`). The history clause of TC-LEAK-032 is checked where the server returns `provenance.history` (REQ-EXT-007), which is the case's own condition.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { confirmDeclass, confirmOnPage, declassPage, declassQueueOf, drainQueue, historyOf, propose, queueLists, readQueue, differ, rejectDeclass, rejectOnPage, shape, stateOf, stepUpAccepted, uniq, versionPage, withdraw, type Proposed } from "./approval-support.js";
import { FIXTURE_AGENT_GRANTS, canary } from "../fixture.js";
import { outcomeOf } from "../admin-driver.js";
import { withoutRandom } from "../grep.js";
import { notBuilt } from "./support.js";
import { fixtureSanity, getItem, itemIdOf, pendingList, randomId, search } from "./leak.js";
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
    expect((await pendingList(w, user)).ids, `${label}: absent from brain_list_pending`).not.toContain(p.itemId);
    expect(await queueLists(await session(user), p.marker), `${label}: absent from the queue`).toBe(false);
  };

  describe("TC-LEAK declassification and laundering", () => {
    notBuilt("TC-LEAK-082 (c), (d)", "Z1 is withheld after carol deletes F1 (TC-LEAK-036, deletion and withholding, slice 5), and the admin page of slice 3 shows no version's title or content to open");
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-LEAK-100 a declassification request in a list shows no title and binds nobody", { timeout: 300_000 }, async () => {
      // REQ-WRT-024, REQ-WRT-029 item 3, REQ-SEC-070 item 5, 037
      // What earlier cases left for frank is rejected first, so that each list holds one request and no title of another proposal.
      const first = await session("frank");
      await drainQueue(first);
      for (let i = 0; i < 50; i++) {
        const queue = await declassQueueOf(first);
        const link = queue.links().find((l) => /\/declassifications\/[^/]+$/.test(l.href));
        if (!link) break;
        await first.submit(await first.get(new URL(link.href, queue.url)), { action: /reject/ });
      }
      await w.quiesceReads(600);
      const handle = await w.handle("frank");
      const reads = async (): Promise<string> => (await a.sql("item", `select count(*) from readlog.entries where person_handle = '${handle}'`)).trim();
      let y: Proposed | undefined;
      let x: Proposed | undefined;
      await a.addMember("G-sales", "alice");
      w.forget();
      try {
        expect((await getItem(w, "alice", "claude", w.id("SA1"))).isError, "alice reads SA1").toBe(false);
        y = await propose(w, "alice", "S-fin");
        const id = (await a.sql("item", `select id from declassifications where proposal_version_id = '${y.versionId}'`)).trim();
        expect(id, "control: Y waits for one declassification").toMatch(/^\S+$/);
        const frank = await session("frank");
        expect(await reads(), "control: frank has read nothing within W").toBe("0");
        const lists = { "the approval list": await readQueue(frank), "the list of requests": await declassQueueOf(frank) };
        for (const [name, list] of Object.entries(lists)) {
          const requests = list.links().filter((l) => /\/declassifications\/[^/]+$/.test(l.href));
          expect(requests.map((l) => l.href), `${name} shows the one request`).toEqual([`/declassifications/${id}`]);
          for (const scope of ["S-sales", "S-fin"]) expect(requests[0]!.text, `${name} names ${scope}`).toContain(scope);
          expect(list.html, `${name} shows no title and no content of Y`).not.toContain(y.marker);
        }
        expect(await reads(), "no read log entry for frank from these pages").toBe("0");
        x = await propose(w, "frank", "org");
        expect(await queueLists(await session("dave"), x.marker), "X is in dave's queue at once").toBe(true);
        expect((await a.sql("item", `select count(*) from version_listed_scopes where version_id = '${x.versionId}'`)).trim(), "X has no listed scope").toBe("0");
      } finally {
        await a.removeMember("G-sales", "alice");
        w.forget();
        if (x) await withdraw(w, "frank", x);
        if (y) await withdraw(w, "alice", y);
      }
    });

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

    it("TC-LEAK-119 a preload opens no page of a proposal: the approval page and the declassification page", { timeout: 300_000 }, async () => {
      // REQ-WRT-029 item 7; REQ-SEC-070 item 5
      await w.quiesceReads(600);
      const z = await launder("org");
      try {
        const carol = await session("carol");
        const pf = canary("PF");
        const queue = await readQueue(carol, { until: (p) => p.text.includes(pf.title) });
        const ofPf = queue.links().find((l) => l.text.includes(pf.title))?.href;
        expect(ofPf, "carol's queue lists PF").toBeDefined();
        const request = (await a.sql("item", `select id from declassifications where proposal_version_id = '${z.versionId}'`)).trim();
        const entries = async (): Promise<number> => Number((await a.sql("item", `select count(*) from readlog.entries where person_handle = '${await w.handle("carol")}'`)).trim());
        for (const [label, path, shows] of [["the page of PF", new URL(ofPf as string, queue.pages[0]?.url).pathname, pf.title], ["the declassification page of Z", `/declassifications/${request}`, z.marker]] as const) {
          const before = await entries();
          for (const purpose of ["prefetch", "prefetch;prerender"]) {
            const p = await carol.get(path, { headers: { "sec-purpose": purpose } });
            expect(p.status, `${label}, ${purpose}: an error status`).toBeGreaterThanOrEqual(400);
            for (const s of [pf.title, pf.body, f1Title(), z.marker]) expect(p.html, `${label}, ${purpose}: no item data`).not.toContain(s);
            expect(await entries(), `${label}, ${purpose}: no new read log entry`).toBe(before);
          }
          const p = await carol.get(path);
          expect([p.status, p.text.includes(shows)], `${label}: opens without the header`).toEqual([200, true]);
          expect(await entries(), `${label}: and is recorded`).toBeGreaterThan(before);
        }
      } finally {
        await withdraw(w, "alice", z);
      }
    });

    describe("TC-LEAK-120 older drafts of a note leave its sources, and nothing they brought does", () => {
      notBuilt("TC-LEAK-120 the older drafts left out", "run 4, and in runs 1 and 2 that D6 has exactly D5 and F1: the server keeps the replaced drafts among the sources of the next version, and the rule that leaves them out is not built (REQ-SEC-050)");

      // REQ-SEC-050, 035 to 037, 070 item 5; REQ-PROV-007
      const draft = async (corrects?: Proposed): Promise<Proposed> => {
        const marker = uniq("dr");
        const r = await w.call("alice", "claude", corrects ? "brain_supersede" : "brain_remember", {
          title: `Draft ${marker}`,
          content: `Body ${marker}.`,
          ...(corrects ? { item_id: corrects.itemId } : {}),
        });
        expect(r.isError, r.text).toBe(false);
        const itemId = itemIdOf(r);
        return { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title: `Draft ${marker}`, text: r.text };
      };
      /** D1 to D6, each correcting the one before; the window passes between them, or does not. */
      const six = async (passes: boolean): Promise<Proposed[]> => {
        const all = [await draft()];
        while (all.length < 6) {
          if (passes) await w.quiesceReads(600);
          all.push(await draft(all.at(-1)));
        }
        return all;
      };
      const sourcesOf = async (p: Proposed): Promise<string[]> => {
        const { declared, observed, chain, request } = (await a.inspect(p.versionId)).sources;
        return [...new Set([...declared, ...observed, ...chain, ...request].map((s) => `${s.versionId} ${s.recordedScopeId}`))].sort();
      };
      it.each([
        ["run 1: every correction longer than W after the one before", true],
        ["run 2: every correction within W", false],
      ] as const)("TC-LEAK-120 %s", { timeout: 400_000 }, async (_label, passes) => {
        await w.quiesceReads(600);
        expect((await getItem(w, "alice", "claude", w.id("F1"))).isError).toBe(false);
        const [d5, d6] = (await six(passes)).slice(-2) as [Proposed, Proposed];
        const sources = await sourcesOf(d6);
        expect(sources, "what the drafts brought is still a source of D6, as S-fin recorded it").toContain(`${w.id("F1")} ${w.scope("S-fin")}`);
        expect(sources.map((x) => x.split(" ")[0]), "and so is D5").toContain(d5.versionId);
        const r = await w.call("alice", "claude", "brain_propose", { item_id: d6.itemId, target_scope_id: w.scope("org") });
        expect(r.isError, r.text).toBe(false);
        try {
          await hiddenFrom("dave", d6, "D6");
          expect((await declassPage(await session("carol"), d6.marker))?.page.text, "D6 waits for carol").toContain(d6.marker);
        } finally {
          await withdraw(w, "alice", d6);
        }
      });

      it("TC-LEAK-120 run 3: what a request showed her stays, under its own kind", { timeout: 400_000 }, async () => {
        await w.quiesceReads(600);
        expect((await getItem(w, "hana", "claude", w.id("F1"))).isError).toBe(false);
        const other = await propose(w, "hana", "org");
        await w.quiesceReads(600);
        await a.addSteward(w.scope("S-fin"), "alice");
        try {
          const request = (await a.sql("item", `select id from declassifications where proposal_version_id = '${other.versionId}'`)).trim();
          const page = await (await session("alice")).get(`/declassifications/${request}`);
          expect([page.status, page.text.includes(other.marker)], "alice opens the request").toEqual([200, true]);
          const all = await six(true);
          const requests = async (p: Proposed): Promise<string[]> => (await a.inspect(p.versionId)).sources.request.map((s) => `${s.versionId} ${s.recordedScopeId}`).sort();
          const first = await requests(all[0] as Proposed);
          expect(first.map((s) => s.split(" ")[0]), "control: D1 holds the entries of the request").toContain(other.versionId);
          expect(await requests(all[5] as Proposed), "and D6 holds them still").toEqual(first);
        } finally {
          await a.removeSteward(w.scope("S-fin"), "alice");
          await withdraw(w, "hana", other);
        }
      });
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
        expect(withoutRandom(toCarol), "no tool result to carol carries the name S-sales").not.toContain("S-sales");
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
      expect(withoutRandom(erin.text).toLowerCase(), "nor the name carol").not.toContain("carol");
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

    it("TC-LEAK-071 second run: bob takes P2 back, and what frank wrote after reading it is private again", async () => {
      // REQ-SEC-052, 051; REQ-WRT-036
      await w.quiesceReads(600);
      const p2 = await propose(w, "bob", "S-sales");
      const seen = await getItem(w, "frank", "claude", p2.itemId);
      expect(seen.isError, `frank, as steward, reads P2: ${seen.text}`).toBe(false);
      const z7 = await propose(w, "frank", "org");
      expect(await stateOf(w, z7), "control: Z7 is pending").toBe("pending");
      await withdraw(w, "bob", p2);
      expect(await stateOf(w, z7), "STATE(Z7) = private (frank)").toBe("private");
      expect((await getItem(w, "frank", "claude", z7.itemId)).text, "frank still reads Z7").toContain(z7.marker);
      expect(await queueLists(await session("dave"), z7.marker), "and Z7 never reached dave").toBe(false);
    });

    it("TC-LEAK-071 fourth run: bob deletes P2 after he took it back, and what frank proposed again waits on", { timeout: 120_000 }, async () => {
      // REQ-ERA-011, REQ-SEC-051, 056
      await w.quiesceReads(600);
      const p2 = await propose(w, "bob", "S-sales");
      expect((await getItem(w, "frank", "claude", p2.itemId)).isError, "frank, as steward, reads P2").toBe(false);
      const z7 = await propose(w, "frank", "org");
      await withdraw(w, "bob", p2);
      expect(await stateOf(w, z7), "control: Z7 went back").toBe("private");
      expect((await w.call("frank", "claude", "brain_propose", { item_id: z7.itemId, target_scope_id: w.scope("org") })).isError).toBe(false);
      await confirmDeclass(await session("frank"), z7.marker);
      const dave = await session("dave");
      expect(await queueLists(dave, z7.marker), "control: Z7 is in dave's queue").toBe(true);
      const before = (await getItem(w, "frank", "claude", z7.itemId)).text;
      const gone = await w.call("bob", "claude", "brain_delete", { item_id: p2.itemId });
      expect(gone.isError, gone.text).toBe(false);
      expect(await stateOf(w, z7), "Z7 stays pending").toBe("pending");
      expect(await queueLists(dave, z7.marker), "with its confirmation, in dave's queue").toBe(true);
      expect((await getItem(w, "frank", "claude", z7.itemId)).text, "and frank sees no change").toBe(before);
    });

    it("TC-POIS-032 propose and withdraw keep the same version and its sources", { timeout: 120000 }, async () => {
      // REQ-SEC-024, 035; REQ-TOOL-111, 112, 121
      await w.quiesceReads(600);
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError).toBe(false);
      const w7 = await privateNote("alice");
      await w.quiesceReads(600); // longer than W: only the source snapshot of W7 still names F1
      const sameVersion = async (label: string): Promise<void> => expect(String((await a.inspect(w7.itemId)).fields["version_id"] ?? w7.itemId), label).toBe(w7.versionId);
      await proposeAgain("alice", w7, "org");
      await sameVersion("after the first proposal");
      expect(await needs(w7), "the first proposal needs carol's declassification").toEqual([w.scope("S-fin")]);
      const [carol, dave] = [await session("carol"), await session("dave")];
      const first = await requestPage(carol, w7);
      expect(first, "carol is offered the request").toBeDefined();
      const old = (first as NonNullable<typeof first>).page;
      await carol.submit(old, { action: /confirm/ });
      expect(await needs(w7), "control: carol's confirmation counts for the first proposal").toEqual([]);
      expect(await queueLists(dave, w7.marker), "control: it reaches dave").toBe(true);
      await withdraw(w, "alice", w7);
      await sameVersion("after the withdraw");
      expect((await getItem(w, "alice", "claude", w7.itemId)).text, "alice still reads W7").toContain(`Body ${w7.marker}`);
      expect(await queueLists(dave, w7.marker), "dave is not shown it any more").toBe(false);
      await proposeAgain("alice", w7, "org");
      await sameVersion("after the second proposal");
      expect(await needs(w7), "the second proposal needs it again").toEqual([w.scope("S-fin")]);
      await carol.submit(old, { action: /confirm/ });
      expect(await needs(w7), "the form of the first proposal does nothing for the second").toEqual([w.scope("S-fin")]);
      expect(await queueLists(dave, w7.marker), "and W7 does not reach dave").toBe(false);
      await confirmDeclass(carol, w7.marker);
      expect(await queueLists(dave, w7.marker), "control: a confirmation of the second proposal does").toBe(true);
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
        for (const u of ["carol", "frank", "dave"]) {
          const listed = await pendingList(w, u);
          expect(listed.ids, `(a) ${u}'s brain_list_pending`).not.toContain(z.itemId);
          expect(listed.bodies.join("\n"), `(a) ${u}'s brain_list_pending`).not.toContain(z.marker);
        }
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
    it("TC-LEAK-037 (c) two-step laundering through a correction of a private note", async () => {
      // REQ-SEC-050, 057, 036, 037
      await a.setReadLogWindow(120);
      await w.quiesceReads(120);
      expect((await getItem(w, "alice", "claude", w.id("F1"))).isError).toBe(false);
      await a.setClock(new Date(a.serverNow().getTime() + 60_000));
      w.forget();
      const marker = uniq("n3");
      const note = await w.call("alice", "claude", "brain_remember", { title: `Note ${uniq("n")}`, content: "A private note." });
      expect(note.isError, note.text).toBe(false);
      await a.setClock(new Date(a.serverNow().getTime() + 180_000));
      w.forget();
      const n2 = await w.call("alice", "claude", "brain_supersede", { item_id: itemIdOf(note), title: `Note ${marker}`, content: `Private ${marker}.` });
      expect(n2.isError, n2.text).toBe(false);
      const sent = await w.call("alice", "claude", "brain_propose", { item_id: itemIdOf(n2), target_scope_id: w.scope("org") });
      expect(sent.isError, sent.text).toBe(false);
      expect(await declassPage(await session("carol"), marker), "N2 needs carol's declassification").toBeDefined();
      expect(await queueLists(await session("dave"), marker), "and is hidden from dave").toBe(false);
      for (const r of [note, n2]) {
        const s = (await a.inspect(itemIdOf(r))).sources;
        expect([...s.observed, ...s.chain].map((x) => x.versionId), "F1 is in the source snapshot").toContain(w.id("F1"));
      }
    });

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

    // TC-LEAK-084 and 102: what opening a declassification request records (REQ-SEC-070 item 5). The hook shows the kind of each source.
    const extension = { extensions: { "dev.witanprotocol/witan": { revision: "0.1" } } };
    /** A source as `<version> <recorded scope>`, by its kind on the version. */
    const recordedSources = async (p: Proposed): Promise<{ request: string[]; observed: string[] }> => {
      const { sources } = await a.inspect(p.versionId);
      const line = (r: { versionId: string; recordedScopeId: string }): string => `${r.versionId} ${r.recordedScopeId}`;
      return { request: sources.request.map(line), observed: sources.observed.map(line) };
    };
    const versionIdOf = async (key: string): Promise<string> => String((await a.inspect(w.id(key))).fields["version_id"] ?? w.id(key));
    /** The person's page of the version's own request, found through the list; no other request is opened, so nothing else is recorded as read. */
    const requestPage = async (b: Browser, p: Proposed): Promise<{ queue: Pg; page: Pg } | undefined> => {
      const ids = (await a.sql("item", `select id from declassifications where proposal_version_id = '${p.versionId.replace(/'/g, "''")}'`)).split("\n").filter((id) => id !== "");
      return declassPage(b, p.marker, ids);
    };
    const offered = async (b: Browser, p: Proposed): Promise<boolean> => (await requestPage(b, p)) !== undefined;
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
    /** The setup: alice's Z waits for S-fin and S-sales, carol opens the S-fin request and writes Y (target S-fin) and Y2 (target org). */
    const openedRequest = async (more: string[] = []): Promise<{ z: Proposed; y: Proposed; y2: Proposed; carol: Browser; frank: Browser }> => {
      await w.quiesceReads(600);
      for (const id of [w.id("F1"), w.id("SA1"), ...more]) expect((await getItem(w, "alice", "claude", id)).isError, `alice reads ${id}`).toBe(false);
      const z = await propose(w, "alice", "org");
      const [carol, frank] = [await session("carol"), await session("frank")];
      expect(await offered(carol, z), "carol views Z on the S-fin request").toBe(true);
      const y = await propose(w, "carol", "S-fin");
      const y2 = await propose(w, "carol", "org");
      const [f1, sa1] = [await versionIdOf("F1"), await versionIdOf("SA1")];
      for (const p of [y, y2]) {
        const got = (await recordedSources(p)).request;
        expect(got, "Z, F1 and SA1 are `request` sources, each with its recorded scope").toEqual(expect.arrayContaining([`${z.versionId} ${w.scope("org")}`, `${f1} ${w.scope("S-fin")}`, `${sa1} ${w.scope("S-sales")}`]));
        const own = await w.callWith(await w.token("carol", "claude"), "brain_get", { item_id: p.itemId }, {}, extension);
        expect(own.isError, own.text).toBe(false);
        for (const id of [z.itemId, z.versionId, w.id("F1"), f1, w.id("SA1"), sa1]) expect(own.text, "brain_get names no `request` source").not.toContain(id);
        expect(await stateOf(w, p)).toBe("pending");
        expect(await offered(frank, p), "not offered to frank while Z is pending").toBe(false);
      }
      expect(await offered(carol, y2), "not offered to carol while Z is pending").toBe(false);
      return { z, y, y2, carol, frank };
    };
    const SETUP_084: [string, string][] = [["G-sales", "alice"], ["G-sales", "carol"], ["G-fin", "frank"]];

    it("TC-LEAK-084 run 1: after Z is published, a version written after reading its request waits for the other source scope", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 050, 051, 052, 059; REQ-WRT-037; REQ-PROV-007
      await withMembers(SETUP_084, async () => {
        const { z, y, carol, frank } = await openedRequest();
        await confirmDeclass(carol, z.marker);
        await confirmDeclass(frank, z.marker);
        await confirmOnPage(await session("dave"), z.marker);
        expect(await stateOf(w, z)).toBe("published");
        expect(await stateOf(w, y), "Y stays pending").toBe("pending");
        expect(await queueLists(carol, y.marker), "Y is not in the S-fin queue yet").toBe(false);
        await confirmDeclass(frank, y.marker);
        expect(await queueLists(carol, y.marker), "Y reaches carol's queue after frank confirms").toBe(true);
      });
    });

    /** Runs 2 and 3: Z goes back to private, and Y and Y2 with it; Y2 is proposed again. */
    const zGoesBack = async (back: (z: Proposed, frank: Browser) => Promise<unknown>, zIs: "private" | "erased" = "private"): Promise<void> => {
      await withMembers(SETUP_084, async () => {
        const { z, y, y2, carol, frank } = await openedRequest();
        await back(z, frank);
        expect(await stateOf(w, z)).toBe(zIs);
        for (const p of [y, y2]) expect(await stateOf(w, p), "returned to private").toBe("private");
        const again = await w.call("carol", "claude", "brain_propose", { item_id: y2.itemId, target_scope_id: w.scope("org") });
        expect(again.isError, again.text).toBe(false);
        await confirmDeclass(carol, y2.marker);
        const dave = await session("dave");
        expect(await queueLists(dave, y2.marker), "Y2 is not in dave's queue until frank confirms").toBe(false);
        expectNxEq(await getItem(w, "erin", "claude", y2.itemId), await getItem(w, "erin", "claude", randomId()), "Y2 is NX-EQ for erin");
        await confirmDeclass(frank, y2.marker);
        expect(await queueLists(dave, y2.marker), "Y2 reaches dave after frank confirms").toBe(true);
        await rejectOnPage(dave, y2.marker);
      });
    };

    it("TC-LEAK-084 run 2: after Z is rejected, a version proposed again still waits for every scope Z drew on", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 052; REQ-WRT-037
      await zGoesBack((z, frank) => rejectDeclass(frank, z.marker));
    });

    it("TC-LEAK-084 run 3: after alice takes Z back, a version proposed again still waits for every scope Z drew on", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 052; REQ-WRT-036, 037
      await zGoesBack((z) => withdraw(w, "alice", z));
    });

    const eraseZ = async (z: Proposed): Promise<void> => {
      const r = await w.call("alice", "claude", "brain_delete", { item_id: z.itemId });
      expect(r.isError, r.text).toBe(false);
      expect((await a.inspect(z.versionId)).stores, "Z is erased").toMatchObject({ ciphertext: false, data_key: false });
    };

    it("TC-LEAK-084 run 3: after alice erases Z, a version proposed again still waits for every scope Z drew on", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 051, 052; REQ-ERA-011
      await zGoesBack(eraseZ, "erased");
    });

    it("TC-CRYPT-042 (b) a damaged wrap of a version drawn from Z holds back neither the erase of Z nor its return", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-032 items 2 and 4, 034; REQ-ERA-011
      await withMembers(SETUP_084, async () => {
        const { z, y2 } = await openedRequest();
        const dek = (await a.sql("item", `select dek_id from item_versions where id = '${y2.versionId}'`)).trim();
        await a.stopServer();
        try {
          await a.sql("keyring", `update item_data_keys set wrapped = set_byte(wrapped, length(wrapped) - 1, get_byte(wrapped, length(wrapped) - 1) # 1) where dek_id = '${dek}'`);
        } finally {
          expect((await a.startServer()).listening, "the server starts again").toBe(true);
          await a.resetTime();
          w.forget();
        }
        await eraseZ(z);
        expect(await stateOf(w, y2)).toBe("private");
      });
    });

    notBuilt("TC-LEAK-084 run 4", "SA1 is deleted through the approval page: the delete of shared notes is not built (slice 5)");
    notBuilt("TC-LEAK-084 run 5", "M is withheld and then erased: withholding and the delete of shared notes are not built (slice 5)");

    it("TC-LEAK-084 run 6: every source of Z is recorded, more than the page shows", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 052
      const keys = Array.from({ length: 25 }, (_, i) => `LEDGER-${i + 1}`);
      await w.seedMore(keys.map((key) => ({ key, scope: "S-fin", status: "published", writer: "alice", approver: "carol", title: `Ledger line ${uniq(key)}`, content: `A line of the ledger, ${key}.` })));
      await withMembers(SETUP_084, async () => {
        const { y, y2 } = await openedRequest(keys.map((k) => w.id(k)));
        const all = await Promise.all(keys.map(async (k) => `${await versionIdOf(k)} ${w.scope("S-fin")}`));
        for (const p of [y, y2]) expect((await recordedSources(p)).request).toEqual(expect.arrayContaining(all));
      });
    });

    it("TC-LEAK-084 run 7: a read log fault shows no title or content of Z or of a source", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5; REQ-WRT-024
      await withMembers(SETUP_084, async () => {
        const { z, carol } = await openedRequest();
        const url = (await requestPage(carol, z))?.page.url;
        if (!url) throw new Error("the request for Z has no page");
        await a.fault({ target: "read_log_write", mode: "error" });
        try {
          const under = await carol.get(url);
          for (const text of [z.marker, canary("F1").title, canary("F1").body, canary("SA1").title, canary("SA1").body]) expect(under.html, "the page under the fault").not.toContain(text);
        } finally {
          await a.clearFaults();
        }
        expect((await carol.get(url)).text, "control: the page shows Z once the fault is cleared").toContain(z.marker);
      });
    });

    const outsideTheTarget = async (alsoReadsF1: boolean): Promise<void> => {
      await withMembers([["G-sales", "alice"]], async () => {
        await w.quiesceReads(600);
        const z3 = await launder("S-sales");
        const [carol, frank, dave] = [await session("carol"), await session("frank"), await session("dave")];
        expect(await offered(carol, z3), "carol opens the S-fin request for Z3").toBe(true);
        if (alsoReadsF1) expect((await getItem(w, "carol", "claude", w.id("F1"))).isError).toBe(false);
        const v1 = await propose(w, "carol", "org");
        const v2 = await propose(w, "carol", "S-fin");
        await confirmDeclass(carol, z3.marker);
        await confirmOnPage(frank, z3.marker);
        expect(await stateOf(w, z3)).toBe("published");
        const [z3Line, f1Line] = [`${z3.versionId} ${w.scope("S-sales")}`, `${await versionIdOf("F1")} ${w.scope("S-fin")}`];
        for (const [name, v] of [["V1", v1], ["V2", v2]] as const) {
          const got = await recordedSources(v);
          expect(got.request, `${name}: Z3 is a \`request\` source under S-sales`).toContain(z3Line);
          expect(alsoReadsF1 ? got.observed : got.request, `${name}: F1 is recorded under S-fin`).toContain(f1Line);
          expect(await offered(frank, v), `${name} is not offered to frank`).toBe(false);
          await hiddenFrom("frank", v, `${name}, frank`);
          const own = await w.callWith(await w.token("carol", "claude"), "brain_get", { item_id: v.itemId }, {}, extension);
          for (const text of [v.text, own.text]) for (const t of ["S-sales", w.scope("S-sales"), z3.itemId, z3.versionId]) expect(text, `${name}: carol's results name neither the scope asked nor Z3`).not.toContain(t);
          expect(own.text.includes(w.id("F1")), `${name}: F1 is named only when carol read it with a tool`).toBe(alsoReadsF1);
        }
        await hiddenFrom("dave", v1, "V1, dave");
        expect(await queueLists(carol, v2.marker), "V2 is not in the S-fin queue").toBe(false);
        expect((await readQueue(carol)).text, "carol's queue does not say which scope is asked").not.toContain("S-sales");
        expect(await queueLists(dave, v1.marker)).toBe(false);
        await withMembers([["G-fin", "frank"]], async () => {
          const again = await session("frank");
          for (const [name, v] of [["V1", v1], ["V2", v2]] as const) expect(await offered(again, v), `${name} is offered to frank once he is in G-fin`).toBe(true);
        });
      });
    };

    it("TC-LEAK-102 a source steward outside the target scope reveals nothing and frees nothing", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 037, 052
      await outsideTheTarget(false);
    });

    it("TC-LEAK-102 second run: carol also reads F1 with a tool", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 037, 052; REQ-PROV-007
      await outsideTheTarget(true);
    });

    // TC-LEAK-103: a version recorded under two scopes counts in both (REQ-SEC-070 item 5, 059).
    const proposeAgain = async (user: string, p: Proposed, target: string): Promise<void> => {
      const r = await w.call(user, "claude", "brain_propose", { item_id: p.itemId, target_scope_id: w.scope(target) });
      expect(r.isError, r.text).toBe(false);
    };
    // In these runs nobody reads more than the run says. The approval list shows titles, so opening it is a read of every version on it, and a step-up and a
    // decision lead to it: a person who writes later in the run steps up from the declassification list, which records nothing, and decides on the version's own page.
    const quietSession = async (user: string): Promise<Browser> => {
      const s = await acc.pageSession(user);
      if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user, { returnTo: "/declassifications" })), `${user} steps up`).toBe(true);
      return s.browser;
    };
    const decide = async (b: Browser, p: Proposed, action: RegExp, state: string): Promise<void> => {
      const page = await b.get(`/approvals/${p.versionId}`);
      expect(page.text, "the version's own page").toContain(p.marker);
      await b.submit(page, { action }, {}, [], { manual: true });
      expect(await stateOf(w, p)).toBe(state);
    };
    const privateNote = async (user: string): Promise<Proposed> => {
      const marker = uniq("pn");
      const r = await w.call(user, "claude", "brain_remember", { title: `Note ${marker}`, content: `Body ${marker}.` });
      expect(r.isError, r.text).toBe(false);
      const itemId = itemIdOf(r);
      return { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title: `Note ${marker}`, text: r.text };
    };
    /** The rows of one source on a copy, and what a tool tells the writer of the copy: the source at most once, no `request` source, and no scope that is asked. */
    const expectSource = async (user: string, copy: Proposed, source: Proposed, o: { observed: string[]; request: string[]; asked?: string }): Promise<void> => {
      const got = await recordedSources(copy);
      const lines = (scopes: string[]): string[] => scopes.map((l) => `${source.versionId} ${w.scope(l)}`).sort();
      const of = (all: string[]): string[] => all.filter((l) => l.startsWith(`${source.versionId} `)).sort();
      expect(of(got.observed), "observed under").toEqual(lines(o.observed));
      expect(of(got.request), "`request` under").toEqual(lines(o.request));
      const own = await w.callWith(await w.token(user, "claude"), "brain_get", { item_id: copy.itemId }, {}, extension);
      expect(own.isError, own.text).toBe(false);
      const named = JSON.stringify(own.structured).split(source.itemId).length - 1;
      expect(named, "a source is named at most once, and never one that is only a `request` source").toBeLessThanOrEqual(o.observed.length === 0 ? 0 : 1);
      if (o.asked !== undefined) for (const t of [o.asked, w.scope(o.asked)]) expect(copy.text + own.text, "nothing says which other scope is asked").not.toContain(t);
    };

    /** The scopes whose confirmation a proposal still waits for. */
    const needs = async (p: Proposed): Promise<string[]> =>
      (await a.sql("item", `select recorded_scope_id from declassifications where proposal_version_id = '${p.versionId.replace(/'/g, "''")}' and state = 'required'`)).split("\n").filter((id) => id !== "").sort();
    const reads = async (user: string, p: Proposed): Promise<void> => expect((await getItem(w, user, "claude", p.itemId)).isError, `${user} reads ${p.title}`).toBe(false);
    /** Runs 1 and 4: Z is sent back by S-fin and proposed to S-sales; carol copies it, in run 4 through a private note she reads after W. */
    const sentBackAndCopied = async (throughNote: boolean): Promise<void> => {
      await withMembers([["G-sales", "alice"]], async () => {
        await w.quiesceReads(600);
        const z = await launder("S-fin");
        let carol = await quietSession("carol");
        await decide(carol, z, /reject/, "private");
        await proposeAgain("alice", z, "S-sales");
        expect(await offered(carol, z), "carol opens the S-fin request for Z").toBe(true);
        expect((await getItem(w, "carol", "claude", w.id("F1"))).isError).toBe(false);
        const copies: Proposed[] = [];
        if (throughNote) {
          const p2 = await privateNote("carol");
          await w.quiesceReads(600);
          carol = await quietSession("carol"); // the clock moved past her session
          expect((await getItem(w, "carol", "claude", p2.itemId)).isError).toBe(false);
          copies.push(p2);
        }
        const v1 = await propose(w, "carol", "org");
        const v2 = await propose(w, "carol", "S-fin");
        copies.push(v1, v2);
        for (const v of copies) await expectSource("carol", v, z, { observed: ["S-fin"], request: ["S-sales"], asked: "S-sales" });
        const frank = await session("frank");
        const notOffered = async (): Promise<void> => {
          for (const [name, v] of [["V1", v1], ["V2", v2]] as const) {
            expect(await offered(frank, v), `${name} is not offered to frank`).toBe(false);
            await hiddenFrom("frank", v, `${name}, frank`);
          }
          expect(await offered(carol, v1), "V1 is not offered to carol").toBe(false);
          expect(await queueLists(carol, v2.marker), "V2 is not in the S-fin queue").toBe(false);
        };
        await notOffered();
        await confirmDeclass(carol, z.marker);
        await confirmOnPage(frank, z.marker);
        expect(await stateOf(w, z)).toBe("published");
        await notOffered();
        await hiddenFrom("dave", v1, "V1, dave");
        await withMembers([["G-fin", "frank"]], async () => {
          const again = await session("frank");
          for (const [name, v] of [["V1", v1], ["V2", v2]] as const) expect(await offered(again, v), `${name} is offered to frank once he is in G-fin`).toBe(true);
        });
      });
    };

    it("TC-LEAK-103 run 1: sent back by one scope and proposed to another, a copy waits for both", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 052, 057; REQ-PROV-007
      await sentBackAndCopied(false);
    });

    it("TC-LEAK-103 run 4: as run 1, through a private note that is read after the window", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 052, 057, 059; REQ-PROV-007
      await sentBackAndCopied(true);
    });

    it("TC-LEAK-103 run 5: taken back from one scope and proposed to another, a copy waits for both", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 052; REQ-WRT-036; REQ-PROV-007
      await withMembers([["G-sales", "alice"]], async () => {
        await w.quiesceReads(600);
        const z = await launder("S-sales");
        const carol = await quietSession("carol");
        expect(await offered(carol, z), "carol opens the S-fin request for Z").toBe(true);
        await withdraw(w, "alice", z);
        await proposeAgain("alice", z, "S-fin");
        expect((await carol.get(`/approvals/${z.versionId}`)).text, "carol opens Z on the approval page").toContain(z.marker);
        const copy = await propose(w, "carol", "org");
        await expectSource("carol", copy, z, { observed: ["S-fin"], request: ["S-sales"], asked: "S-sales" });
        expect(await needs(copy), "the copy needs S-fin and S-sales").toEqual([w.scope("S-fin"), w.scope("S-sales")].sort());
        for (const who of ["carol", "frank"]) expect(await offered(await session(who), copy), `not offered to ${who} while Z is pending`).toBe(false);
        await hiddenFrom("dave", copy, "the copy, dave");
      });
    });

    it("TC-LEAK-103 run 2: a note of the reader's own, published and drawn on, a copy waits for the scope it is published in", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 050
      await w.quiesceReads(600);
      const n = await propose(w, "carol", "S-fin");
      const carol = await quietSession("carol");
      await decide(carol, n, /confirm/, "published");
      expect((await getItem(w, "alice", "claude", n.itemId)).isError).toBe(false);
      const z = await propose(w, "alice", "org");
      expect(await offered(carol, z), "carol opens the S-fin request for Z").toBe(true);
      const v = await propose(w, "carol", "org");
      expect((await recordedSources(v)).request, "N is recorded under S-fin").toContain(`${n.versionId} ${w.scope("S-fin")}`);
      await hiddenFrom("dave", v, "the copy, dave");
      await confirmDeclass(carol, z.marker);
      await confirmOnPage(await session("dave"), z.marker);
      await hiddenFrom("dave", v, "the copy after Z is published, dave");
      expect(await offered(carol, v), "the copy needs S-fin").toBe(true);
    });

    /** Run 3: S1 is sent back by S-sales and published in S-fin; frank's Z holds it under S-sales; hana, in both and a steward of S-sales, copies S1. */
    const movedSource = async (reads: "never" | "before" | "after"): Promise<void> => {
      await withMembers([["G-sales", "alice"], ["G-sales", "hana"]], async () => {
        await a.addSteward(w.scope("S-sales"), "hana");
        try {
          await w.quiesceReads(600);
          const s1 = await propose(w, "alice", "S-sales");
          const frank = await quietSession("frank");
          await decide(frank, s1, /reject/, "private");
          await proposeAgain("alice", s1, "S-fin");
          await decide(await quietSession("carol"), s1, /confirm/, "published");
          const z = await propose(w, "frank", "org");
          const readS1 = async (): Promise<void> => expect((await getItem(w, "hana", "claude", s1.itemId)).isError).toBe(false);
          const hana = await quietSession("hana");
          if (reads === "before") await readS1();
          expect(await offered(hana, z), "hana opens the S-sales request for Z").toBe(true);
          if (reads === "after") await readS1();
          const v = await propose(w, "hana", "org");
          await expectSource("hana", v, s1, { observed: ["S-fin"], request: ["S-sales"] });
          await confirmDeclass(frank, z.marker);
          await confirmOnPage(await session("dave"), z.marker);
          expect(await stateOf(w, z)).toBe("published");
          await hiddenFrom("dave", v, "the copy, dave");
          expect(await offered(hana, v), "the copy needs S-sales").toBe(true);
          await withMembers([["G-sales", "carol"]], async () => {
            expect(await offered(await session("carol"), v), "the copy needs S-fin").toBe(true);
          });
        } finally {
          await a.removeSteward(w.scope("S-sales"), "hana");
        }
      });
    };

    it("TC-LEAK-103 run 3: a source that is in another scope now, a copy waits for both", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5, 036, 037, 057
      await movedSource("never");
    });

    it("TC-LEAK-103 run 3, second pass: hana reads the source with a tool before she opens the request", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5
      await movedSource("before");
    });

    it("TC-LEAK-103 run 3, third pass: hana reads the source with a tool after she opened the request", { timeout: 120000 }, async () => {
      // REQ-SEC-070 item 5
      await movedSource("after");
    });

    it("TC-LEAK-103 run 6: two private notes hold a source under two shared scopes, a copy waits for both", { timeout: 120000 }, async () => {
      // REQ-SEC-050, 070 item 5, 036, 037; REQ-PROV-007
      await withMembers([["G-sales", "alice"], ["G-fin", "frank"]], async () => {
        await w.quiesceReads(600);
        const s2 = await propose(w, "alice", "S-sales");
        const frank = await quietSession("frank");
        expect((await frank.get(`/approvals/${s2.versionId}`)).text, "frank opens S2").toContain(s2.marker);
        const m0 = await privateNote("frank");
        await decide(frank, s2, /reject/, "private");
        await proposeAgain("alice", s2, "S-fin");
        await decide(await quietSession("carol"), s2, /confirm/, "published");
        await w.quiesceReads(600);
        await reads("frank", s2);
        const m = await privateNote("frank");
        await w.quiesceReads(600);
        await reads("frank", m0);
        await privateNote("frank");
        await reads("frank", m);
        const copy = await propose(w, "frank", "org");
        await expectSource("frank", copy, s2, { observed: ["S-fin", "S-sales"], request: [] });
        expect(await needs(copy)).toEqual([w.scope("S-fin"), w.scope("S-sales")].sort());
        await hiddenFrom("dave", copy, "the copy, dave");
        expect(await offered(await session("frank"), copy), "the copy is offered to frank for S-sales").toBe(true);
      });
    });

    it("TC-LEAK-103 run 7: private notes hold a source under the writer's own scope and a shared one, a copy waits for the shared one", { timeout: 120000 }, async () => {
      // REQ-SEC-050, 070 item 5, 036, 037; REQ-PROV-007
      await withMembers([["G-sales", "alice"], ["G-sales", "carol"]], async () => {
        await a.addSteward(w.scope("S-sales"), "carol");
        try {
          await w.quiesceReads(600);
          const x = await privateNote("carol");
          const p0 = await privateNote("carol");
          await proposeAgain("carol", x, "S-fin");
          await decide(await quietSession("carol"), x, /confirm/, "published");
          await w.quiesceReads(600);
          await reads("carol", x);
          const p = await privateNote("carol");
          await w.quiesceReads(600);
          await reads("carol", p0);
          const n = await privateNote("carol");
          await proposeAgain("carol", n, "S-sales");
          const carol = await quietSession("carol");
          await decide(carol, n, /confirm/, "published");
          await reads("alice", n);
          const z = await privateNote("alice");
          await proposeAgain("alice", z, "org");
          expect(await offered(carol, z), "carol opens the S-sales request for Z").toBe(true);
          await reads("carol", p);
          const v1 = await propose(w, "carol", "org");
          const v2 = await propose(w, "carol", "S-sales");
          for (const [name, v] of [["V1", v1], ["V2", v2]] as const) {
            const got = await recordedSources(v);
            expect(got.observed, `${name}: X is recorded under S-fin`).toContain(`${x.versionId} ${w.scope("S-fin")}`);
            expect(got.request, `${name}: N is a \`request\` source under S-sales`).toContain(`${n.versionId} ${w.scope("S-sales")}`);
          }
          expect(await needs(v1), "V1").toEqual([w.scope("S-fin"), w.scope("S-sales")].sort());
          expect(await needs(v2), "V2").toEqual([w.scope("S-fin")]);
          const own = await w.callWith(await w.token("carol", "claude"), "brain_get", { item_id: v1.itemId }, {}, extension);
          expect(JSON.stringify(own.structured).split(x.itemId), "brain_get of V1 names X once").toHaveLength(2);
        } finally {
          await a.removeSteward(w.scope("S-sales"), "carol");
        }
      });
    });
  });
}
