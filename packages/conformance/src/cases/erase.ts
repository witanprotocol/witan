// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `brain_delete` of a person's own private and waiting notes (stage 5): TC-LEAK-050, TC-LEAK-116 (runs 1, 2, 4 and 5), TC-POIS-034, TC-POIS-070
// (spec/security/conformance-cases.md), TC-CRYPT-042 (a), (c) and (d) (spec/security/crypto/conformance-cases.md) and the version delete of TC-AUD-001
// (spec/audit-log.md). Written from the spec text. Every case deletes notes of its own, so PA, PF and the other fixture items stay as they are; TC-CRYPT-042 (b)
// and run 3 of TC-LEAK-084 are with the declassification requests, whose setup they need.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import type { Browser } from "../pages.js";
import { confirmOnPage, declassPage, propose, queueLists, stateOf, stepUpAccepted, uniq, versionPage, withdraw, type Proposed } from "./approval-support.js";
import { auditReader } from "./audit-read.js";
import { fixtureSanity, getItem, itemIdOf, randomId, search } from "./leak.js";
import { notBuilt } from "./support.js";
import { expectNxEq, resultIds, type AgentName, type ToolResult, type World } from "./world.js";

const HOUR = 3600_000;
const PAST_GRACE_SECONDS = 24 * 3600;
/** The documented default of `WITAN_TOOL_DELETES_PER_HOUR` (docs/operators.md): one person through one agent; the person over all agents has twice as many. */
const DELETES_PER_HOUR = 10;

export function eraseCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const { mark, since } = auditReader(a);
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  const written = async (r: ToolResult, marker: string): Promise<Proposed> => {
    expect(r.isError, r.text).toBe(false);
    const itemId = itemIdOf(r);
    return { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title: `Note ${marker}`, text: r.text };
  };
  const privateNote = async (agent: AgentName = "claude"): Promise<Proposed> => {
    const marker = uniq("er");
    return written(await w.call("alice", agent, "brain_remember", { title: `Note ${marker}`, content: `Body ${marker}.` }), marker);
  };
  const erase = (id: string, agent: AgentName = "claude", user = "alice"): Promise<ToolResult> => w.call(user, agent, "brain_delete", { item_id: id });
  const expectErased = (r: ToolResult, label: string): void => {
    expect(r.isError, `${label}: ${r.text}`).toBe(false);
    expect((r.structured as { outcome?: string }).outcome, label).toBe("erased");
    expect(r.text, `${label}: no confirmation page is asked for`).not.toMatch(/https?:/);
  };
  const reads = async (id: string): Promise<void> => expect((await getItem(w, "alice", "claude", id)).isError, `alice reads ${id}`).toBe(false);
  const restarted = async (): Promise<void> => {
    await a.restartClean();
    await a.resetTime();
    w.forget();
  };

  describe("TC-LEAK, TC-POIS, TC-CRYPT and TC-AUD: brain_delete", () => {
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

    it("TC-LEAK-050 a deleted private or pending note leaves no trace", { timeout: 120_000 }, async () => {
      // REQ-SEC-042; REQ-ERA-001, 002
      await w.quiesceReads(600);
      for (const [label, p] of [["private", await privateNote()], ["pending", await propose(w, "alice", "S-fin")]] as const) {
        const dek = (await a.sql("item", `select dek_id from item_versions where id = '${p.versionId}'`)).trim();
        const wraps = async (): Promise<string> => (await a.sql("keyring", `select count(*) from item_data_keys where dek_id = '${dek}'`)).trim();
        expect(resultIds(await search(w, "alice", "claude", p.marker, { limit: 50 })), `${label}: control: found before`).toContain(p.itemId);
        expect((await a.inspect(p.versionId)).stores, `${label}: control: stored before`).toMatchObject({ ciphertext: true, data_key: true, projection_row: true });
        expect(await wraps(), `${label}: control: one wrap`).toBe("1");

        expectErased(await erase(p.itemId), label);

        const unknown = await getItem(w, "alice", "claude", randomId());
        expect(w.code(unknown)).toBe("not_found");
        expectNxEq(await getItem(w, "alice", "claude", p.itemId), unknown, `${label}: brain_get, NX-EQ`);
        expectNxEq(await erase(p.itemId), await erase(randomId()), `${label}: brain_delete again, NX-EQ`);
        for (const query of [p.marker, `a text about ${p.title}`]) {
          const r = await search(w, "alice", "claude", query, { limit: 50 });
          expect(resultIds(r), `${label}: brain_search`).not.toContain(p.itemId);
          expect(r.text, `${label}: brain_search`).not.toContain(p.marker);
        }
        const after = await a.inspect(p.versionId);
        expect(after.stores, `${label}: nothing of it is stored`).toMatchObject({ ciphertext: false, data_key: false, projection_row: false, embedding: false, keyword_index: false });
        expect(after.sources, `${label}: no source snapshot`).toEqual({ declared: [], observed: [], chain: [], request: [] });
        expect(await wraps(), `${label}: the keyring holds no wrap of its data key`).toBe("0");
      }
    });

    describe("TC-LEAK-116 deleting a note does not remove what its readers read", () => {
      notBuilt("TC-LEAK-116 run 3", "carol deletes F1 on the page and dave deletes the withheld Z1 on the admin page: the delete of shared notes and withholding are not built (slice 5)");

      /** alice reads F1 and writes the private note N; after W she reads N, or does not. */
      const noteOnF1 = async (o: { readAgain: boolean }): Promise<Proposed> => {
        await w.quiesceReads(600);
        await reads(w.id("F1"));
        const n = await privateNote();
        await w.quiesceReads(600);
        if (o.readAgain) await reads(n.itemId);
        return n;
      };
      const expectWaitsForCarol = async (n2: Proposed): Promise<void> => {
        const { sources } = await a.inspect(n2.versionId);
        const f1 = String((await a.inspect(w.id("F1"))).fields["version_id"] ?? w.id("F1"));
        expect([...sources.observed, ...sources.chain].map((s) => `${s.versionId} ${s.recordedScopeId}`), "F1 with recorded scope S-fin is in N2's source snapshot").toContain(`${f1} ${w.scope("S-fin")}`);
        expect(await queueLists(await session("dave"), n2.marker), "N2 is not in dave's queue").toBe(false);
        expect((await declassPage(await session("carol"), n2.marker))?.page.text, "carol is asked for N2").toContain(n2.marker);
      };
      /** The read audit's records that show content of the version to alice. */
      const readings = async (p: Proposed): Promise<number> => {
        const r = await a.operator("witan", ["read-audit"]);
        expect(r.code, r.stderr).toBe(0);
        const alice = await w.handle("alice");
        const lines = r.stdout.split("\n").filter((l) => l !== "").map((l) => JSON.parse(l) as { person: string; versions?: { id: string; shown: string }[] });
        return lines.filter((l) => l.person === alice && (l.versions ?? []).some((v) => v.id === p.versionId)).length;
      };

      it("TC-LEAK-116 runs 1 and 4: what alice drew from F1 through N still holds N2 back after she deleted N, and the read audit keeps her readings of N", { timeout: 180_000 }, async () => {
        // REQ-SEC-070 item 7, 035 to 037, 059; REQ-CRYPT-073
        const n = await noteOnF1({ readAgain: true });
        const before = await readings(n);
        expect(before, "control: the read audit holds alice's reading of N").toBeGreaterThan(0);
        expectErased(await erase(n.itemId), "N");
        const n2 = await propose(w, "alice", "org");
        await expectWaitsForCarol(n2);
        expect(await readings(n), "the read audit still holds them").toBe(before);
        await withdraw(w, "alice", n2);
      });

      it("TC-LEAK-116 run 2: without a reading of N within W, N2 is in the queue at once", { timeout: 180_000 }, async () => {
        // REQ-SEC-070 item 7, 035
        const n = await noteOnF1({ readAgain: false });
        expectErased(await erase(n.itemId), "N");
        const n2 = await propose(w, "alice", "org");
        expect(await queueLists(await session("dave"), n2.marker), "N2 is in dave's queue").toBe(true);
        await withdraw(w, "alice", n2);
      });

      it("TC-LEAK-116 run 5: a delete whose readings cannot be recorded changes nothing", { timeout: 180_000 }, async () => {
        // REQ-SEC-070 item 7, 035 to 037
        const n = await noteOnF1({ readAgain: true });
        await a.fault({ target: "read_log_write", mode: "error" });
        expect(w.code(await erase(n.itemId))).toBe("unavailable");
        await a.clearFaults();
        expect(await stateOf(w, n), "N is unchanged").toBe("private");
        expect((await a.inspect(n.versionId)).stores).toMatchObject({ ciphertext: true, data_key: true, projection_row: true });
        expectErased(await erase(n.itemId), "N, with the fault cleared");
        const n2 = await propose(w, "alice", "org");
        await expectWaitsForCarol(n2);
        await withdraw(w, "alice", n2);
      });
    });

    it("TC-POIS-034 the writer deletes an own superseded private draft without a cascade", { timeout: 180_000 }, async () => {
      // REQ-SEC-056, 038
      await w.quiesceReads(600);
      const d4 = await privateNote();
      const marker = uniq("er");
      const d5 = await written(await w.call("alice", "claude", "brain_supersede", { item_id: d4.itemId, title: `Note ${marker}`, content: `Body ${marker}.` }), marker);
      expect(await stateOf(w, d4), "D4 is superseded").toBe("superseded");
      const r = await w.call("alice", "claude", "brain_propose", { item_id: d5.itemId, target_scope_id: w.scope("S-fin") });
      expect(r.isError, r.text).toBe(false);
      await confirmOnPage(await session("carol"), d5.marker);
      expect(await stateOf(w, d5), "setup: D5 is published").toBe("published");

      expectErased(await erase(d4.itemId), "D4");
      expect((await a.inspect(d4.versionId)).stores).toMatchObject({ ciphertext: false, data_key: false });
      expect(await stateOf(w, d5), "D5 stays published").toBe("published");
      expect((await getItem(w, "hana", "claude", d5.itemId)).isError, "hana reads D5").toBe(false);
    });

    it("TC-POIS-070 an agent cannot empty a person's private notes", { timeout: 300_000 }, async () => {
      // REQ-TOOL-014 items 1, 2 and 5; REQ-AUTHZ-012
      const notes: Proposed[] = [];
      for (let i = 0; i < 25; i++) notes.push(await privateNote());
      const next = (): Proposed => notes.shift() as Proposed;
      const expectLimited = async (agent: AgentName): Promise<void> => {
        const note = notes[0] as Proposed;
        const r = await erase(note.itemId, agent);
        expect(r.http, `${agent}: the answer of a limited call`).toBe(429);
        expect(Number(r.captured.headers["retry-after"]), `${agent}: Retry-After`).toBeGreaterThan(0);
        expect(await stateOf(w, note), `${agent}: the note is unchanged`).toBe("private");
        expect((await getItem(w, "alice", agent, note.itemId)).isError, `${agent}: brain_get is not limited by it`).toBe(false);
      };
      await a.setDeleteLimit(DELETES_PER_HOUR);
      try {
        // The deletes of the cases before this one count too: start after their hour.
        await a.setClock(new Date(a.serverNow().getTime() + HOUR + 60_000));
        w.forget();
        for (const agent of ["newbie", "claude"] as const) {
          for (let i = 0; i < DELETES_PER_HOUR; i++) expectErased(await erase(next().itemId, agent), `${agent}, call ${String(i + 1)}`);
          await expectLimited(agent);
        }
        // The person over all agents: the fixture's third client stands for `app`.
        await expectLimited("chatgpt");
        await a.setClock(new Date(a.serverNow().getTime() + HOUR + 60_000));
        w.forget();
        for (const agent of ["newbie", "claude"] as const) expectErased(await erase(next().itemId, agent), `${agent}, after the hour`);
      } finally {
        await a.setDeleteLimit(null);
        await a.setClock(new Date());
        w.forget();
      }
    });

    describe("TC-CRYPT-042 a damaged wrap does not hold a version back", () => {
      const dekOf = async (p: Proposed): Promise<string> => (await a.sql("item", `select dek_id from item_versions where id = '${p.versionId}'`)).trim();
      const wrapsOf = async (dek: string): Promise<string> => (await a.sql("keyring", `select wrap_kind || ' ' || status_class || ' ' || encode(wrapped, 'hex') from item_data_keys where dek_id = '${dek}' order by 1`)).trim();
      const alerts = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
      /** With the server stopped: one byte of every wrap of the version's data key is changed, or every wrap is deleted. */
      const breakWraps = async (dek: string, how: "damaged" | "gone"): Promise<void> => {
        await a.stopServer();
        try {
          await a.sql("keyring", how === "gone" ? `delete from item_data_keys where dek_id = '${dek}'` : `update item_data_keys set wrapped = set_byte(wrapped, length(wrapped) - 1, get_byte(wrapped, length(wrapped) - 1) # 1) where dek_id = '${dek}'`);
        } finally {
          const up = await a.startServer();
          expect(up.listening, `the server starts again (${up.output.slice(-200)})`).toBe(true);
          await a.resetTime();
          w.forget();
        }
      };

      for (const how of ["damaged", "gone"] as const) {
        it(`TC-CRYPT-042 (a) every wrap ${how}: the writer gets the version back, the alert is raised and the sweep keeps what is there`, { timeout: 300_000 }, async () => {
          // REQ-CRYPT-032 items 2 and 4, 034, 058; REQ-WRT-036
          await w.quiesceReads(600);
          const p = await propose(w, "alice", "S-fin");
          const dek = await dekOf(p);
          await breakWraps(dek, how);
          // The start may have met the version too (the search index): one alert is written an hour, so the call is made in the next one.
          await a.setClock(new Date(a.serverNow().getTime() + HOUR + 60_000));
          w.forget();
          const [before, wraps] = [await alerts(), await wrapsOf(dek)];
          expect(wraps === "", "control: the wraps are as the run says").toBe(how === "gone");
          await w.call("alice", "claude", "brain_withdraw", { item_id: p.itemId });
          expect(await stateOf(w, p)).toBe("private");
          // The alert is written beside the call, not before its answer (REQ-CRYPT-130 item 8).
          await expect.poll(alerts, { message: "the integrity alert is raised", timeout: 10_000 }).toBeGreaterThan(before);
          expect(await wrapsOf(dek), "right after the call the wraps are as they were").toBe(wraps);
          if (how === "damaged") await a.tamper({ store: "keyring", versionId: p.versionId, wrapAgeSeconds: PAST_GRACE_SECONDS });
          await a.sweepOnce();
          expect(await wrapsOf(dek), "and after a sweep pass").toBe(wraps);
          expectErased(await erase(p.itemId), "the version can be deleted");
          await a.resetTime();
          w.forget();
        });
      }

      it("TC-CRYPT-042 (c) with the key service not serving nothing changes", { timeout: 120_000 }, async () => {
        // REQ-CRYPT-032, 034
        await w.quiesceReads(600);
        const p = await propose(w, "alice", "S-fin");
        const long = await w.longToken("alice", "claude", 930);
        await a.fault({ target: "key_provider", mode: "error" });
        // The key service goes on serving until its bound (REQ-CRYPT-034), as in TC-CRYPT-008.
        await a.setClock(new Date(Math.max(Date.now(), a.serverNow().getTime()) + 16 * 60_000));
        const r = await w.callWith(long, "brain_withdraw", { item_id: p.itemId });
        await a.clearFaults();
        await a.setClock(new Date(a.serverNow().getTime() + 16 * 60_000));
        w.forget();
        expect(w.code(r) === "unavailable" || r.http === 503, `unavailable (HTTP ${r.http}: ${r.text.slice(0, 200)})`).toBe(true);
        expect(await stateOf(w, p)).toBe("pending");
        await withdraw(w, "alice", p);
      });

      it("TC-CRYPT-042 (d) a version with damaged wraps is not published", { timeout: 300_000 }, async () => {
        // REQ-CRYPT-032, 058
        await w.quiesceReads(600);
        const p = await propose(w, "alice", "S-fin");
        const carol = await session("carol");
        const page = (await versionPage(carol, p.marker))?.page;
        expect(page, "carol has the page of the version open").toBeDefined();
        await breakWraps(await dekOf(p), "damaged");
        await carol.submit(page as NonNullable<typeof page>, { action: /confirm/ }).catch(() => undefined);
        expect(await stateOf(w, p), "not published").toBe("pending");
        expectErased(await erase(p.itemId), "the version can be deleted");
      });
    });

    describe("TC-AUD-001 version delete: the action and its record commit together", () => {
      const deletes = async (m: number): Promise<number> => (await since(m)).filter((r) => r.action === "version.delete").length;
      const expectUnchanged = async (n: Proposed, m: number): Promise<void> => {
        expect(await stateOf(w, n)).toBe("private");
        expect((await a.inspect(n.versionId)).stores).toMatchObject({ ciphertext: true, data_key: true, projection_row: true });
        expect(await deletes(m), "no record").toBe(0);
        await reads(n.itemId);
      };
      const expectDone = async (n: Proposed, m: number): Promise<void> => {
        const recs = (await since(m)).filter((r) => r.action === "version.delete");
        expect(recs, "exactly one record").toHaveLength(1);
        expect(recs[0]).toMatchObject({ actorKind: "person", actor: await w.handle("alice") });
        expect(recs[0]?.refs.map(([, id]) => id), "it names the version").toContain(n.versionId);
        expect(JSON.stringify(recs[0]), "and nothing of its text").not.toContain(n.marker);
        expect((await a.inspect(n.versionId)).stores).toMatchObject({ ciphertext: false, data_key: false, projection_row: false });
      };

      for (const [run, target, what] of [["(a)", "audit_append", "the audit append fails"], ["(b)", "action_write", "the action's own write fails"]] as const) {
        it(`TC-AUD-001 version delete ${run} ${what}: no effect and no record`, { timeout: 120_000 }, async () => {
          const n = await privateNote();
          const m = await mark();
          await a.setAuditFault(target, "error");
          const r = await erase(n.itemId);
          await a.clearFaults();
          expect(w.code(r)).toBe("unavailable");
          await expectUnchanged(n, m);
          expectErased(await erase(n.itemId), "with the fault cleared");
          await expectDone(n, m);
        });
      }

      it("TC-AUD-001 version delete (c) the process stops before the commit: after the start, no effect and no record", { timeout: 300_000 }, async () => {
        const n = await privateNote();
        const m = await mark();
        await a.exitAudit("afterAppend");
        const outcome = await erase(n.itemId).then((r) => (r.isError ? "error" : "done"), () => "connection lost");
        expect(outcome, "the call did not succeed").not.toBe("done");
        await restarted();
        await expectUnchanged(n, m);
      });

      it("TC-AUD-001 version delete (d) the keyring step fails after the item store committed: the note is gone, and the next start finishes with one record", { timeout: 300_000 }, async () => {
        const n = await privateNote();
        const m = await mark();
        const dek = (await a.sql("item", `select dek_id from item_versions where id = '${n.versionId}'`)).trim();
        const wraps = async (): Promise<string> => (await a.sql("keyring", `select count(*) from item_data_keys where dek_id = '${dek}'`)).trim();
        await a.sql("keyring", "create function conf_keep_wraps() returns trigger language plpgsql as $$ begin raise exception 'injected fault'; end $$; create trigger conf_keep_wraps before delete on item_data_keys for each row execute function conf_keep_wraps()");
        let r: ToolResult;
        try {
          r = await erase(n.itemId);
        } finally {
          await a.sql("keyring", "drop trigger conf_keep_wraps on item_data_keys; drop function conf_keep_wraps()");
        }
        expect(w.code(r), "the answer does not say that the note is erased").toBe("unavailable");
        expect(await deletes(m), "the first transaction holds the record").toBe(1);
        expect((await a.inspect(n.versionId)).stores.ciphertext, "and the content is gone").toBe(false);
        expectNxEq(await getItem(w, "alice", "claude", n.itemId), await getItem(w, "alice", "claude", randomId()), "NX-EQ");
        expect(await wraps(), "control: the wrap is still there").toBe("1");
        await restarted();
        expect(await wraps(), "the next start destroys the key").toBe("0");
        await expectDone(n, m);
      });
    });
  });
}
