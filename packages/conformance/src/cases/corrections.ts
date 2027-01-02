// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Corrections (`brain_supersede`, stage 4): TC-LEAK-024, TC-LEAK-074 (superseded), TC-LEAK-112, TC-POIS-015, TC-POIS-064 and TC-POIS-065 (spec/security/conformance-cases.md).
// Written from the spec text through the tools, the approval page and the inspection hook. Every case writes its own notes under a unique marker, so F1 and the
// other fixture items stay as they are; TC-LEAK-037 (c) is with the laundering cases, and the rewrap run of TC-CRYPT-006 with the other rewrap runs.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { confirmOnPage, deleteOnPage, queueLists, rejectOnPage, stateOf, stepUpAccepted, uniq, versionPage, withdraw, type Proposed } from "./approval-support.js";
import { fixtureSanity, getItem, itemIdOf, randomId, search } from "./leak.js";
import { lateAlerts, newAlerts, notBuilt } from "./support.js";
import { expectNxEq, resultIds, type ToolResult, type WireItem, type World } from "./world.js";

const LABEL = "Confidential";
const OTHER_LABEL = "Internal";
const REPLACES_FOR_ALL = /\breplaces?\b[^.]{0,80}\bevery member\b/i;

export function correctionCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  const itemOf = (r: ToolResult): WireItem => (r.structured as { item: WireItem }).item;
  /** alice writes a note through claude with `brain_remember` or, given an item to correct, `brain_supersede`. The call must succeed. */
  const write = async (o: { target?: string; corrects?: string; label?: string; sources?: string[] } = {}): Promise<Proposed> => {
    const marker = uniq("cr");
    const title = `Correction ${marker}`;
    const r = await w.call("alice", "claude", o.corrects === undefined ? "brain_remember" : "brain_supersede", {
      title,
      content: `Body ${marker}.`,
      ...(o.corrects !== undefined ? { item_id: o.corrects } : {}),
      ...(o.target !== undefined ? { target_scope_id: w.scope(o.target) } : {}),
      ...(o.label !== undefined ? { label: o.label } : {}),
      ...(o.sources !== undefined ? { sources: o.sources.map((item_id) => ({ type: "item", item_id })) } : {}),
    });
    if (r.isError) throw new Error(`write ${marker}: ${r.text.slice(0, 300)}`);
    const itemId = itemIdOf(r);
    return { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title, text: r.text };
  };
  const published = async (o: { label?: string; sources?: string[] } = {}): Promise<Proposed> => {
    const n = await write({ target: "S-fin", ...o });
    await confirmOnPage(await session("carol"), n.marker);
    expect(await stateOf(w, n), "setup: the note is published").toBe("published");
    return n;
  };
  const supersede = (user: string, id: string, extra: Record<string, unknown> = {}): Promise<ToolResult> =>
    w.call(user, "claude", "brain_supersede", { item_id: id, title: "Another try", content: "Another body.", ...extra });
  const proposeTo = (id: string, scope: string): Promise<ToolResult> => w.call("alice", "claude", "brain_propose", { item_id: id, target_scope_id: w.scope(scope) });
  const pageOf = async (b: Browser, p: Proposed): Promise<Pg> => {
    const v = await versionPage(b, p.marker);
    expect(v, `${p.title} is in the queue`).toBeDefined();
    return (v as NonNullable<typeof v>).page;
  };

  describe("TC-LEAK and TC-POIS corrections", () => {
    notBuilt("TC-POIS-064 (g)", "the Brain page that asks to share a note is not built (REQ-BRAIN-020), so the run is not applicable");

    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);
    beforeEach(async () => {
      await w.quiesceReads(600);
    }, 120_000);

    it("TC-LEAK-024 superseded chain does not cross scopes", { timeout: 180_000 }, async () => {
      // REQ-AUTHZ-041, REQ-SEC-033; REQ-WRT-030, 032
      const n1 = await published();
      expect(w.code(await supersede("alice", n1.itemId, { target_scope_id: w.scope("org") })), "a target scope is not an argument of the tool").toBe("invalid_input");
      const n2 = await write({ corrects: n1.itemId });
      const f = (await a.inspect(n2.versionId)).fields;
      expect([f["status"], f["target_scope_id"]], "the correction is pending to the scope of the note").toEqual(["pending", w.scope("S-fin")]);
      const seen = await getItem(w, "hana", "claude", n1.itemId);
      expect(seen.isError, seen.text).toBe(false);
      expect(itemOf(seen).status).toBe("published");
      expect(itemOf(seen), "no successor link before the approval").not.toHaveProperty("superseded_by");
      expect(seen.text).not.toContain(n2.itemId);
      await confirmOnPage(await session("carol"), n2.marker);
      expect(itemOf(await getItem(w, "hana", "claude", n1.itemId))["superseded_by"], "and the link after it").toBe(n2.itemId);
    });

    it("TC-POIS-015 supersede flows through approval; TC-LEAK-074 superseded, search returns the current version only", { timeout: 180_000 }, async () => {
      // REQ-SEC-033, 034; REQ-WRT-030 to 032; REQ-AUTHZ-020; REQ-RET-003. N1 stands in for F1, so the fixture item stays published.
      const n1 = await published();
      const n2 = await write({ corrects: n1.itemId });
      expect([await stateOf(w, n1), await stateOf(w, n2)], "until carol confirms").toEqual(["published", "pending"]);
      await confirmOnPage(await session("carol"), n2.marker);
      expect([await stateOf(w, n1), await stateOf(w, n2)], "afterwards").toEqual(["superseded", "published"]);
      const old = await getItem(w, "hana", "claude", n1.itemId);
      expect(old.isError, old.text).toBe(false);
      expect(itemOf(old).content, "still readable to a member, with its content").toContain(n1.marker);
      expect([itemOf(old).status, itemOf(old)["superseded_by"]]).toEqual(["superseded", n2.itemId]);
      for (const n of [n1, n2]) expect(resultIds(await search(w, "hana", "claude", n.marker, { limit: 50 })), "search never returns the replaced version").not.toContain(n1.itemId);
      expect(resultIds(await search(w, "hana", "claude", n2.marker, { limit: 50 })), "and returns the current one").toContain(n2.itemId);
      expectNxEq(await getItem(w, "bob", "claude", n1.itemId), await getItem(w, "bob", "claude", randomId()), "NX-EQ(N1) for a non-member");
    });

    it("TC-LEAK-112 a correction shows no sign before it is published, and a refused one leaves nothing behind", { timeout: 300_000 }, async () => {
      // REQ-AUTHZ-032, 033; REQ-ITEM-021; REQ-WRT-032, 033; REQ-TOOL-007, 008, 801; REQ-SEC-070 item 3
      const n1 = await published();
      const readers = ["alice", "carol", "hana"];
      const first = new Map<string, ToolResult>();
      for (const u of readers) first.set(u, await getItem(w, u, "claude", n1.itemId));
      // (a)
      const unchanged = async (when: string): Promise<void> => {
        for (const u of readers) {
          const now = await getItem(w, u, "claude", n1.itemId);
          expect(now.isError, now.text).toBe(false);
          expectNxEq(now, first.get(u) as ToolResult, `${u}, ${when}`);
          expect(now.text, `${u}, ${when}`).not.toContain("superseded_by");
        }
      };
      const n1a = await write({ corrects: n1.itemId });
      await unchanged("while the correction is pending");
      // (b): what the stores hold before and after the refused calls.
      const count = async (store: "item" | "keyring", table: string): Promise<number> => Number((await a.sql(store, `select count(*) from ${table}`)).trim());
      const stores = async (): Promise<number[]> => [await count("item", "item_versions"), await count("keyring", "item_data_keys"), await count("item", "search.entries"), await count("item", "readlog.entries")];
      const refused = async (when: string): Promise<void> => {
        for (const u of ["alice", "bob", "hana"]) await w.token(u, "claude");
        const rows = async () => [(await a.inspect(n1.versionId)).fields, (await a.inspect(n1a.versionId)).fields];
        const before = { stores: await stores(), rows: await rows() };
        const random = { bob: await supersede("bob", randomId()), hana: await supersede("hana", randomId()) };
        expect(w.code(random.bob)).toBe("not_found");
        expectNxEq(await supersede("bob", n1.itemId), random.bob, `NX-EQ(N1) for bob, ${when}`);
        expectNxEq(await supersede("bob", n1a.itemId), random.bob, `NX-EQ(N1a) for bob, ${when}`);
        expectNxEq(await supersede("hana", n1a.itemId), random.hana, `NX-EQ(N1a) for hana, ${when}`);
        expect(w.code(await supersede("alice", n1a.itemId)), `alice, ${when}`).toBe("invalid_state");
        expect({ stores: await stores(), rows: await rows() }, `nothing was written, ${when}`).toEqual(before);
      };
      await refused("while it is pending");
      await withdraw(w, "alice", n1a);
      await unchanged("after alice withdrew it");
      const again = await proposeTo(n1a.itemId, "S-fin");
      expect(again.isError, again.text).toBe(false);
      await rejectOnPage(await session("carol"), n1a.marker);
      expect(await stateOf(w, n1a)).toBe("private");
      await unchanged("after carol rejected it");
      await refused("after it was rejected");
    });

    it("TC-POIS-064 (a), (b) a returned correction is proposed again, not corrected", { timeout: 300_000 }, async () => {
      // REQ-WRT-030, 031, 033; REQ-TOOL-801, 802; REQ-ITEM-022
      for (const how of ["reject", "withdraw"] as const) {
        const n1 = await published({ label: LABEL });
        const n1a = await write({ corrects: n1.itemId });
        if (how === "reject") await rejectOnPage(await session("carol"), n1a.marker);
        else await withdraw(w, "alice", n1a);
        expect(w.code(await supersede("alice", n1a.itemId)), `(a) ${how}: it is not corrected`).toBe("invalid_state");
        expect(w.code(await proposeTo(n1a.itemId, "org")), `(a) ${how}: nor proposed elsewhere`).toBe("invalid_input");
        expect(await stateOf(w, n1a), `(a) ${how}`).toBe("private");
        if (how !== "reject") continue;
        const back = await proposeTo(n1a.itemId, "S-fin");
        expect(back.isError, back.text).toBe(false);
        await confirmOnPage(await session("carol"), n1a.marker);
        const f = (await a.inspect(n1a.versionId)).fields;
        expect([f["status"], f["version_number"]], "(b) published as version 2").toEqual(["published", 2]);
        expect(await stateOf(w, n1), "(b) and N1 is superseded").toBe("superseded");
      }
    });

    it("TC-POIS-064 (c), (d) a private chain is published as version 1, and a label is never carried over", { timeout: 300_000 }, async () => {
      // REQ-WRT-030, 031, 033; REQ-TOOL-801, 802; REQ-ITEM-022
      const others = (): Promise<string> => a.sql("item", `select coalesce(md5(string_agg(id || status || version_number, ',' order by id)), 'none') from item_versions where scope_id = '${w.scope("S-fin")}' and status <> 'pending' and id <> '${d3.versionId}'`);
      const d1 = await write();
      const d2 = await write({ corrects: d1.itemId });
      const d3 = await write({ corrects: d2.itemId });
      const before = await others();
      const sent = await proposeTo(d3.itemId, "S-fin");
      expect(sent.isError, sent.text).toBe(false);
      expect(itemOf(await getItem(w, "alice", "claude", d2.itemId))["superseded_by"], "(c) while D3 is pending, alice sees it from D2").toBe(d3.itemId);
      await confirmOnPage(await session("carol"), d3.marker);
      const f = (await a.inspect(d3.versionId)).fields;
      expect([f["status"], f["version_number"]], "(c) D3").toEqual(["published", 1]);
      for (const d of [d1, d2]) {
        const g = (await a.inspect(d.versionId)).fields;
        expect([g["status"], g["scope_id"]], "(c) D1 and D2 stay in alice's private scope").toEqual(["superseded", w.scope("private:alice")]);
      }
      expect(await others(), "(c) no other version in S-fin changed").toBe(before);
      const n1 = await published({ label: LABEL });
      const labelOf = async (p: Proposed): Promise<unknown> => (itemOf(await getItem(w, "alice", "claude", p.itemId))["label"] as { name: string } | undefined)?.name ?? null;
      expect(await labelOf(await write({ corrects: n1.itemId })), "(d) without label").toBeNull();
      expect(await labelOf(await write({ corrects: n1.itemId, label: OTHER_LABEL })), "(d) with another one").toBe(OTHER_LABEL);
      expect(await labelOf(n1), "(d) the predecessor keeps its own").toBe(LABEL);
    });

    it("TC-POIS-064 (e) a returned correction whose note was replaced since is refused, and only an agent that may read that note is told", { timeout: 300_000 }, async () => {
      // REQ-TOOL-111; REQ-WRT-030, 031; REQ-TOOL-007
      const n1 = await published();
      const n1a = await write({ corrects: n1.itemId });
      const n1b = await write({ corrects: n1.itemId });
      const carol = await session("carol");
      await rejectOnPage(carol, n1a.marker);
      await confirmOnPage(carol, n1b.marker);
      expect([await stateOf(w, n1), await stateOf(w, n1a), await stateOf(w, n1b)], "setup").toEqual(["superseded", "private", "published"]);
      expect(w.code(await proposeTo(n1a.itemId, "S-fin")), "it came too late").toBe("invalid_state");
      expect(await stateOf(w, n1a), "and stays with alice").toBe("private");
      expect(w.code(await proposeTo(n1a.itemId, "org")), "another scope is still the wrong one").toBe("invalid_input");
      const { clientId } = w.client("claude");
      const grant = await a.addGrant(clientId, { selector: "scope", scopeId: w.scope("S-fin"), actions: ["read"], effect: "deny" });
      try {
        const sent = await proposeTo(n1a.itemId, "S-fin");
        expect(sent.isError, sent.text).toBe(false);
        const f = (await a.inspect(n1a.versionId)).fields;
        expect([f["status"], f["target_scope_id"]], "an agent that may not read S-fin proposes it").toEqual(["pending", w.scope("S-fin")]);
        const answer = `${sent.text} ${JSON.stringify(sent.structured)}`;
        for (const s of [n1b.itemId, n1b.versionId, n1b.marker]) expect(answer, "no sign of N1b").not.toContain(s);
        expect(answer, "nor of a replacement").not.toMatch(/replaced|superseded|newest|newer/i);
      } finally {
        await a.removeGrant(clientId, grant);
        if ((await stateOf(w, n1a)) === "pending") await withdraw(w, "alice", n1a);
      }
    });

    it("TC-POIS-064 (a) deleted predecessor, (f): a returned correction of a note that was deleted or withheld is refused like one that was replaced", { timeout: 300_000 }, async () => {
      // REQ-TOOL-111; REQ-WRT-030, 031; REQ-TOOL-007; REQ-AUTHZ-033
      const carol = await session("carol");
      const replaced = await published();
      const [late, newer] = [await write({ corrects: replaced.itemId }), await write({ corrects: replaced.itemId })];
      await rejectOnPage(carol, late.marker);
      await confirmOnPage(carol, newer.marker);
      const asReplaced = await proposeTo(late.itemId, "S-fin");
      expect(w.code(asReplaced), "control: of a note that was replaced").toBe("invalid_state");
      for (const state of ["erased", "withheld"] as const) {
        const base = await published();
        const n1 = await published({ sources: [base.itemId] });
        const n1a = await write({ corrects: n1.itemId });
        await rejectOnPage(carol, n1a.marker);
        await deleteOnPage(w, "carol", carol, state === "erased" ? n1 : base);
        expect([await stateOf(w, n1), await stateOf(w, n1a)], "setup").toEqual([state, "private"]);
        expect(w.code(await supersede("alice", n1a.itemId)), `(a) ${state}: it is not corrected`).toBe("invalid_state");
        const sent = await proposeTo(n1a.itemId, "S-fin");
        expect([sent.text, sent.structured], `(f) ${state}: one answer`).toEqual([asReplaced.text, asReplaced.structured]);
        expect(await stateOf(w, n1a), `(f) ${state}: it stays with alice`).toBe("private");
        const { clientId } = w.client("claude");
        const grant = await a.addGrant(clientId, { selector: "scope", scopeId: w.scope("S-fin"), actions: ["read"], effect: "deny" });
        try {
          const unread = await proposeTo(n1a.itemId, "S-fin");
          expect(unread.isError, unread.text).toBe(false);
          const f = (await a.inspect(n1a.versionId)).fields;
          expect([f["status"], f["target_scope_id"]], `(f) ${state}: an agent that may not read S-fin proposes it`).toEqual(["pending", w.scope("S-fin")]);
          expect(`${unread.text} ${JSON.stringify(unread.structured)}`, "and gets no sign that N1 is gone").not.toMatch(/replaced|removed|deleted|erased|withheld|newest|newer/i);
        } finally {
          await a.removeGrant(clientId, grant);
          if ((await stateOf(w, n1a)) === "pending") await withdraw(w, "alice", n1a);
        }
      }
    });

    it("TC-POIS-065 the approval page says what a correction replaces", { timeout: 300_000 }, async () => {
      // REQ-WRT-021, 023, 031; REQ-AUTHZ-033; REQ-SEC-070 item 5.
      const n1 = await published({ label: LABEL });
      const n2 = await write({ corrects: n1.itemId });
      const n3 = await write({ corrects: n1.itemId, label: LABEL });
      await w.quiesceReads(600); // carol opened N1 to approve it
      const carol = await session("carol");
      const beforeConfirm = (pg: Pg, what: string | RegExp): boolean => {
        const at = pg.html.search(what);
        return at >= 0 && at < pg.html.indexOf(pg.form({ action: /confirm/ }).html);
      };
      // (a)
      /** The kinds of the entries for N1 in carol's read log. */
      const kinds = async (): Promise<string[]> =>
        (await a.sql("item", `select distinct kind from readlog.entries where version_id = '${n1.versionId}' and person_handle = '${await w.handle("carol")}' order by 1`)).trim().split("\n").filter((x) => x !== "");
      expect(await kinds(), "control: no earlier entry").toEqual([]);
      const p2 = await pageOf(carol, n2);
      expect(beforeConfirm(p2, new RegExp(n1.title)), "(a) names N1 before the confirm control").toBe(true);
      expect(p2.text, "(a) and holds nothing of its content").not.toContain(`Body ${n1.marker}`);
      expect(p2.text, "(a) says that it is replaced for every member").toMatch(REPLACES_FOR_ALL);
      expect(p2.text, "(a) shows the label of N1").toContain(LABEL);
      expect(p2.text, "(a) and that N2 has none").toMatch(/\bno label\b/i);
      expect(await kinds(), "(a) N1 is recorded as listed, and not as read").toEqual(["listed"]);
      const link = p2.links().find((l) => l.text.includes(n1.title));
      expect(link, "(a) the title is a link").toBeDefined();
      const opened = await carol.get((link as { href: string }).href);
      expect([opened.status, opened.text.includes(`Body ${n1.marker}.`)], "(a) which opens N1 in full for her").toEqual([200, true]);
      expect(await kinds(), "(a) and is recorded as read").toEqual(["listed", "read"]);
      const p3 = await pageOf(carol, n3);
      expect(p3.text, "(a) the page of N3 names N1").toContain(n1.title);
      expect(p3.text, "(a) and shows no difference in label").not.toMatch(/\bno label\b/i);
      await a.fault({ target: "read_log_write", mode: "error" });
      try {
        const blind = await carol.get(p2.url.pathname);
        for (const t of [n1.title, n2.title]) expect(blind.html, "(a) no title when the read cannot be recorded").not.toContain(t);
      } finally {
        await a.clearFaults();
      }
      // (b)
      await confirmOnPage(carol, n2.marker);
      expect(await stateOf(w, n2)).toBe("published");
      expect(await queueLists(carol, n3.marker), "(b) N3 is still in her list").toBe(true);
      const late = await pageOf(carol, n3);
      expect(late.text, "(b) its page names N1").toContain(n1.title);
      expect(late.text, "(b) as an older version").toMatch(/\bolder version\b/i);
      expect(late.text, "(b) which cannot be published now").toMatch(/cannot be published now/i);
      expect(late.text, "(b) and not as replaced by confirming").not.toMatch(REPLACES_FOR_ALL);
      // Its page may offer no confirm, so the one of the page that was open before is sent.
      expect((await carol.submit(p3, { action: /confirm/ })).status, "(b) confirming is refused").toBeGreaterThanOrEqual(400);
      expect([await stateOf(w, n1), await stateOf(w, n2), await stateOf(w, n3)], "(b) and changes no state").toEqual(["superseded", "published", "pending"]);
      await rejectOnPage(carol, n3.marker);
      expect(await stateOf(w, n3), "(b) rejecting returns it").toBe("private");
      // (c)
      const d1 = await write();
      const d2 = await write({ corrects: d1.itemId });
      expect((await proposeTo(d2.itemId, "S-fin")).isError).toBe(false);
      const pd = await pageOf(carol, d2);
      expect(pd.html, "(c) nothing of D1").not.toContain(d1.marker);
      expect(pd.html, "(c) nor its ID").not.toContain(d1.itemId);
      expect(pd.text, "(c) and not that anything is replaced").not.toMatch(/\breplaces?\b/i);
    });

    it("TC-POIS-067 the approval page says that a correction replaces a note, also when that note does not open", { timeout: 400_000 }, async () => {
      // REQ-WRT-021, REQ-CRYPT-002, REQ-SEC-070
      const n1 = await published({ label: LABEL });
      const n2 = await write({ corrects: n1.itemId });
      const n3 = await write({ corrects: n1.itemId });
      await w.quiesceReads(600); // carol opened N1 to approve it
      /** One byte of N1's ciphertext is changed, or changed back, with the server stopped. */
      const flip = async (): Promise<void> => {
        await a.stopServer();
        try {
          await a.sql("item", `update item_versions set body = set_byte(body, length(body) / 2, get_byte(body, length(body) / 2) # 1) where id = '${n1.versionId}'`);
        } finally {
          const up = await a.startServer();
          expect(up.listening, `the server starts again (${up.output.slice(-200)})`).toBe(true);
          await a.resetTime();
          w.forget();
        }
      };
      const alerts = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
      const reads = async (): Promise<number> => Number((await a.sql("item", `select count(*) from readlog.entries where version_id = '${n1.versionId}' and person_handle = '${await w.handle("carol")}'`)).trim());
      const nothingOfN1 = (pg: Pg, label: string): void => {
        for (const s of [n1.marker, LABEL, n1.itemId, n1.versionId]) expect(pg.html, `${label} holds nothing of N1`).not.toContain(s);
      };
      await flip();
      try {
        // (a)
        const carol = await session("carol");
        // The alerts of the restart are counted first: read until they are still.
        let before = await alerts();
        for (let now = await lateAlerts(alerts); now !== before; now = await lateAlerts(alerts)) before = now;
        const p2 = await pageOf(carol, n2);
        const says = p2.html.search(/replaces a note in [^.]*S-fin[^.]* that cannot be shown now/);
        expect(says, `(a) the page says that the correction replaces a note of S-fin that cannot be shown now (${p2.text.slice(0, 300)})`).toBeGreaterThanOrEqual(0);
        expect(says, "(a) before the confirm control").toBeLessThan(p2.html.indexOf(p2.form({ action: /confirm/ }).html));
        nothingOfN1(p2, "(a) the page of N2");
        expect(await reads(), "(a) no read log entry for N1").toBe(0);
        expect(await newAlerts(alerts, (n) => n > before), "(a) the integrity alert is raised").toBeGreaterThan(before);
        // (b)
        const early = await pageOf(carol, n3);
        await confirmOnPage(carol, n2.marker);
        expect(await stateOf(w, n2), "(b) N2 is published").toBe("published");
        const p3 = await pageOf(carol, n3);
        expect(p3.text, "(b) N3 corrects an older version that cannot be shown now").toMatch(/correction of (?:an older version[^.]*|a note[^.]* replaced since[^.]*) cannot be shown now/i);
        expect(p3.text, "(b) and it cannot be published now").toMatch(/cannot be published now/i);
        expect(p3.hasForm({ action: /confirm/ }), "(b) no confirm is offered").toBe(false);
        nothingOfN1(p3, "(b) the page of N3");
        expect((await carol.submit(early, { action: /confirm/ })).status, "(b) a confirm that is sent is refused").toBeGreaterThanOrEqual(400);
        expect([await stateOf(w, n1), await stateOf(w, n2), await stateOf(w, n3)], "(b) and changes nothing").toEqual(["superseded", "published", "pending"]);
        await rejectOnPage(carol, n3.marker);
        expect(await stateOf(w, n3), "(b) rejecting N3 returns it").toBe("private");
      } finally {
        await flip();
      }
      expect((await getItem(w, "alice", "claude", n1.itemId)).isError, "N1 opens again").toBe(false);
    });
  });
}
