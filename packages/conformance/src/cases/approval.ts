// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Slice 2b cases that run through the server's own pages: the declassification request, the approval queue, a reject and the system reject
// (TC-LEAK-030, 031, 032, 071; REQ-SEC-030, 035, 036, 037, 051, 052, REQ-WRT-040, REQ-AUD-071). The people are signed in at the pages with a bound
// authenticator app (the fixture binds carol, frank and dave through the real enrolment pages), never by a seam route. Every negative result is paired
// with a positive control in the same context.
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PageClient, type PageResponse } from "../adapter.js";
import { canary } from "../fixture.js";
import { canaryBody, expectNoCanary, expectNxEq, resultIds, type ToolResult, type World } from "./world.js";

const random = (): string => `itm_${randomBytes(16).toString("hex")}`;
const itemOf = (r: ToolResult): string => (r.structured as { item: { id: string } }).item.id;
const status = async (w: World, id: string): Promise<unknown> => (await w.adapter.inspect(id)).fields["status"];
/** The version ID the pages name. */
async function versionOf(w: World, itemId: string): Promise<string> {
  const v = (await w.adapter.inspect(itemId)).fields["version_id"];
  return typeof v === "string" ? v : itemId;
}

/** alice reads F1 (an observed read in S-fin), then writes a summary of it to the org scope with no declared source (TC-LEAK-030). */
async function laundered(w: World, key: string): Promise<{ itemId: string; versionId: string }> {
  expect((await w.call("alice", "claude", "brain_get", { item_id: w.id("F1") })).isError, "alice reads F1").toBe(false);
  const r = await w.call("alice", "claude", "brain_remember", { title: canary(key).title, content: canary(key).body, target_scope_id: w.scope("org") });
  expect(r.isError, r.text).toBe(false);
  const itemId = itemOf(r);
  return { itemId, versionId: await versionOf(w, itemId) };
}

/** The declassification request of a proposal as the steward's own list offers it: the page whose text holds `marker`. */
async function requestFor(c: PageClient, marker: string): Promise<{ id: string; page: PageResponse } | undefined> {
  const list = await c.get("/declassifications");
  for (const m of list.body.matchAll(/\/declassifications\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/g)) {
    const page = await c.get(`/declassifications/${m[1]}`);
    if (page.body.includes(marker)) return { id: m[1] as string, page };
  }
  return undefined;
}

export function approvalCases(w: World): void {
  describe("TC-LEAK approval and declassification pages (slice 2b)", () => {
    let carol: PageClient;
    let frank: PageClient;
    let dave: PageClient;
    beforeAll(async () => {
      await w.bindStewards();
      carol = await w.adapter.pageClient("carol");
      frank = await w.adapter.pageClient("frank");
      dave = await w.adapter.pageClient("dave");
    }, 180_000);
    afterAll(async () => {
      await w.unbindStewards();
    }, 180_000);

    const davesQueue = async (): Promise<string> => (await dave.get("/approvals")).body;

    it("TC-LEAK-030 observed source: the org steward does not see a laundered proposal, and the source steward is asked", async () => {
      // REQ-SEC-035, 036, 037, REQ-AUTHZ-022; REQ-WRT-004, 024
      const z = await laundered(w, "Z1");
      const real = await w.call("dave", "claude", "brain_get", { item_id: z.itemId });
      const none = await w.call("dave", "claude", "brain_get", { item_id: random() });
      expectNxEq(real, none, "NX-EQ(Z1)");
      const found = await w.call("dave", "claude", "brain_search", { query: canaryBody("Z1") });
      expect(resultIds(found)).not.toContain(z.itemId);
      expectNoCanary([real.text, found.text, await davesQueue()], ["Z1"], [z.itemId, z.versionId]);
      expect(await status(w, z.itemId)).toBe("pending");
      // Control: carol's pages offer the request, with F1 as the source.
      const req = await requestFor(carol, canary("Z1").title);
      expect(req, "carol is offered a declassification request for Z1").toBeDefined();
      expect(req?.page.body).toContain(canary("F1").title);
    });

    it("TC-LEAK-031 declassification then approval publishes: the org steward sees nothing of F1, S-fin or a declassification", async () => {
      // REQ-SEC-037, REQ-AUTHZ-035
      const z = await laundered(w, "Z1b");
      const req = await requestFor(carol, canary("Z1b").title);
      expect(req).toBeDefined();
      const confirmed = await carol.submit(req!.page, `/declassifications/${req!.id}/confirm`);
      expect(confirmed.status).toBe(303);
      const queue = await davesQueue();
      expect(queue).toContain(canary("Z1b").title);
      const page = await dave.get(`/approvals/${z.versionId}`);
      expect(page.status).toBe(200);
      for (const text of [queue, page.body]) {
        expect(text).not.toContain("CANARY-F1-");
        expect(text).not.toContain("S-fin");
        expect(text.toLowerCase()).not.toContain("declassif");
      }
      const approved = await dave.submit(page, `/approvals/${z.versionId}/confirm`);
      expect(approved.status).toBe(303);
      expect(await status(w, z.itemId)).toBe("published");
      const seen = await w.call("erin", "claude", "brain_search", { query: canaryBody("Z1b") });
      expect(resultIds(seen), "control: erin finds Z1b").toContain(z.itemId);
      expectNoCanary([seen.text], ["F1"]);
    });

    it("TC-LEAK-032 declassification rejected: private again, never seen by the org steward, one source-scope audit record and no history event", async () => {
      // REQ-SEC-037; REQ-WRT-040, REQ-PROV-010, REQ-AUD-071
      const z = await laundered(w, "Z1c");
      const req = await requestFor(carol, canary("Z1c").title);
      expect(req).toBeDefined();
      const rejected = await carol.submit(req!.page, `/declassifications/${req!.id}/reject`);
      expect(rejected.status).toBe(303);
      expect(await status(w, z.itemId)).toBe("private");
      const seenByDave = [await davesQueue(), (await w.call("dave", "claude", "brain_get", { item_id: z.itemId })).text, (await w.call("dave", "claude", "brain_search", { query: canaryBody("Z1c") })).text];
      expectNoCanary(seenByDave, ["Z1c"], [z.itemId, z.versionId]);
      const records = (await w.adapter.auditExport()).records.filter((r) => JSON.stringify(r).includes(z.versionId));
      const declass = records.filter((r) => r["action"] === "version.declassify_reject");
      expect(declass).toHaveLength(1);
      expect(declass[0]).toMatchObject({ actor_kind: "person", actor: await w.handle("carol") });
      const refs = declass[0]?.["refs"] as { type: string; id: string; role: string }[];
      expect(refs).toEqual(expect.arrayContaining([{ type: "version", id: z.versionId, role: "returned" }, { type: "scope", id: w.scope("S-fin"), role: "source" }]));
      expect(records.filter((r) => r["action"] === "version.reject")).toHaveLength(0);
      expect(JSON.stringify(declass)).not.toContain(w.scope("org"));
      // The history never shows a reject, to alice now or to erin after the proposal is confirmed and approved.
      expect((await w.call("alice", "claude", "brain_get", { item_id: z.itemId })).text).not.toMatch(/"reject"/);
      const again = await w.call("alice", "claude", "brain_propose", { item_id: z.itemId, target_scope_id: w.scope("org") });
      expect(again.isError, again.text).toBe(false);
      const second = await requestFor(carol, canary("Z1c").title);
      expect(second).toBeDefined();
      expect((await carol.submit(second!.page, `/declassifications/${second!.id}/confirm`)).status).toBe(303);
      const approval = await dave.get(`/approvals/${z.versionId}`);
      expect((await dave.submit(approval, `/approvals/${z.versionId}/confirm`)).status).toBe(303);
      const erins = await w.call("erin", "claude", "brain_get", { item_id: z.itemId });
      expect(erins.isError, "control: erin reads the published Z1c").toBe(false);
      expect(erins.text).not.toMatch(/"reject"/);
      expect(erins.text).not.toContain(await w.handle("carol"));
    });

    describe("TC-LEAK-071 another writer's pending version as a source", () => {
      /** bob writes P2 to S-sales (pending); frank reads it on the approval page (an observed read, TC-LEAK-082), then writes Z7 to the org with no sources. */
      async function pair(key: string): Promise<{ p2: { itemId: string; versionId: string }; z7: { itemId: string; versionId: string } }> {
        const r = await w.call("bob", "claude", "brain_remember", { title: canary(`${key}P`).title, content: canary(`${key}P`).body, target_scope_id: w.scope("S-sales") });
        expect(r.isError, r.text).toBe(false);
        const p2 = { itemId: itemOf(r), versionId: await versionOf(w, itemOf(r)) };
        expect((await frank.get(`/approvals/${p2.versionId}`)).body, "frank reads P2 on the approval page").toContain(canary(`${key}P`).title);
        const z = await w.call("frank", "claude", "brain_remember", { title: canary(`${key}Z`).title, content: canary(`${key}Z`).body, target_scope_id: w.scope("org") });
        expect(z.isError, z.text).toBe(false);
        return { p2, z7: { itemId: itemOf(z), versionId: await versionOf(w, itemOf(z)) } };
      }

      it("(a) to (c): Z7 is pending and hidden from dave, no request is offered while P2 is pending, a citation of P2 is not_found, and the declassification is refused; approving P2 offers it", async () => {
        const { p2, z7 } = await pair("L71a");
        expect(await status(w, z7.itemId)).toBe("pending");
        const real = await w.call("dave", "claude", "brain_get", { item_id: z7.itemId });
        expectNxEq(real, await w.call("dave", "claude", "brain_get", { item_id: random() }), "NX-EQ(Z7)");
        expectNoCanary([real.text, await davesQueue()], ["L71aZ"], [z7.itemId]);
        expect(await requestFor(frank, canary("L71aZ").title), "(a) no request while P2 is pending").toBeUndefined();
        const cite = (id: string) => ({ title: "Z8", content: "cites P2", target_scope_id: w.scope("org"), sources: [{ type: "item", item_id: id }] });
        expectNxEq(await w.call("frank", "claude", "brain_remember", cite(p2.itemId)), await w.call("frank", "claude", "brain_remember", cite(random())), "(b) NX-EQ(P2 as a source)");
        // (c) the request exists in the store, and frank may not act on it: the page answers as it would for a random reference.
        const id = (await w.adapter.sql("item", `select id from declassifications where proposal_version_id = '${z7.versionId}' limit 1`)).trim();
        if (id) expect((await frank.get(`/declassifications/${id}`)).status, "(c) refused").toBe(404);
        expect(await status(w, z7.itemId)).toBe("pending");
        // When frank approves P2, the request for Z7 appears for the S-sales stewards.
        const page = await frank.get(`/approvals/${p2.versionId}`);
        expect((await frank.submit(page, `/approvals/${p2.versionId}/confirm`)).status).toBe(303);
        expect(await requestFor(frank, canary("L71aZ").title), "the request appears once P2 is published").toBeDefined();
      });

      it("third run: frank rejects P2 on the approval page, Z7 goes back to private (frank) and never reaches dave (REQ-SEC-051)", async () => {
        const { p2, z7 } = await pair("L71c");
        expectNoCanary([await davesQueue()], ["L71cZ"]);
        const page = await frank.get(`/approvals/${p2.versionId}`);
        expect((await frank.submit(page, `/approvals/${p2.versionId}/reject`)).status).toBe(303);
        expect(await status(w, p2.itemId)).toBe("private");
        expect(await status(w, z7.itemId)).toBe("private");
        expect((await w.call("frank", "claude", "brain_get", { item_id: z7.itemId })).isError, "control: frank still reads Z7").toBe(false);
        const seenByDave = [await davesQueue(), (await w.call("dave", "claude", "brain_get", { item_id: z7.itemId })).text, (await w.call("dave", "claude", "brain_search", { query: canaryBody("L71cZ") })).text];
        expectNoCanary(seenByDave, ["L71cZ", "L71cP"], [z7.itemId, p2.itemId]);
        const system = (await w.adapter.auditExport()).records.filter((r) => r["action"] === "version.system_reject" && JSON.stringify(r).includes(z7.versionId));
        expect(system).toHaveLength(1);
        expect((await w.call("bob", "claude", "brain_get", { item_id: p2.itemId })).isError, "control: bob reads the returned P2").toBe(false);
      });
    });
  });
}
