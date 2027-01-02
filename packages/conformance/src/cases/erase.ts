// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `brain_delete` of a person's own private and waiting notes (stage 5): TC-LEAK-050, TC-LEAK-116 (runs 1, 2, 4 and 5), TC-POIS-034, TC-POIS-070,
// TC-POIS-071 (spec/security/conformance-cases.md), TC-CRYPT-042 (a), (c) and (d) and TC-CRYPT-046 (spec/security/crypto/conformance-cases.md) and the version delete of TC-AUD-001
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
      notBuilt("TC-LEAK-116 run 6", "dave deletes Z1 and carol deletes F1 on the approval page: the delete of shared notes is not built (REQ-ERA-011)");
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

      it("TC-LEAK-116 run 5: a delete whose copy of the sources cannot be stored changes nothing", { timeout: 180_000 }, async () => {
        // REQ-SEC-070 item 7, 035 to 037
        const n = await noteOnF1({ readAgain: true });
        await a.fault({ target: "erased_sources_write", mode: "error" });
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

    notBuilt("TC-CRYPT-043", "the restore does not purge a row whose key is gone and counts no unexplained rows yet: the restore step of REQ-CRYPT-062 is not built (slice 5)");
    notBuilt("TC-CRYPT-045", "not written yet: the server has the backup and the load step, and their server tests (packages/server/test/cli/backup.test.ts) refuse forged, altered and swapped files");
    notBuilt("TC-LEAK-117", "the delete page of a shared note, withholding and the rollback preview are not built (REQ-TOOL-902, REQ-SEC-038, REQ-ERA-031)");
    notBuilt("TC-LEAK-118", "personal-data erasure is not built (REQ-CRYPT-053, slice 5)");
    notBuilt("TC-LEAK-121", "the delete link of a shared note is not built (REQ-TOOL-902), and the restore does not replay the erasure log yet (REQ-CRYPT-062); that no backup holds the copy and that a pause empties it are server tests");
    notBuilt("TC-LEAK-122", "personal-data erasure is not built (REQ-CRYPT-053, slice 5)");
    notBuilt("TC-POIS-068", "rollback, withholding, restoring a version and the delete of a shared note are not built (REQ-SEC-038, REQ-SEC-053, REQ-ERA-011)");
    notBuilt("TC-POIS-069", "rollback, withholding, restoring a version and the delete of a shared note are not built (REQ-SEC-038, REQ-SEC-054, REQ-ERA-011)");
    notBuilt("TC-POIS-072", "in every run a shared note is deleted or withheld, or the run is the control of one where that happens: the delete of a shared note, withholding, rollback and restoring a version are not built (REQ-ERA-011, REQ-SEC-038, REQ-SEC-053)");
    notBuilt("TC-POIS-073", "in every run the delete of a shared note withholds the notes built on it and a steward restores them, or the run is the control for that: the delete of a shared note, withholding and restoring a version are not built (REQ-ERA-011, REQ-SEC-038, REQ-SEC-053)");
    notBuilt("TC-CRYPT-044", "the restore does not replay the erasure log yet: the restore step of REQ-CRYPT-062 is not built (slice 5)");
    notBuilt("TC-LEAK-119 delete link", "the page that confirms the delete of a shared note is not built (REQ-TOOL-902): brain_delete erases only the caller's own unshared notes, without a page");
    notBuilt("TC-LEAK-119 page for withheld versions", "withholding and its page are not built (REQ-SEC-039, REQ-SEC-082)");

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

    describe("TC-POIS-071 deleting a note takes the writer's own earlier drafts with it, and nothing else", () => {
      const correct = async (of: Proposed): Promise<Proposed> => {
        const marker = uniq("er");
        return written(await w.call("alice", "claude", "brain_supersede", { item_id: of.itemId, title: `Note ${marker}`, content: `Body ${marker}.` }), marker);
      };
      const drafts = async (n: number): Promise<Proposed[]> => {
        const out = [await privateNote()];
        while (out.length < n) out.push(await correct(out.at(-1) as Proposed));
        return out;
      };
      /** D1, corrected to D2, which carol published in S-fin. */
      const published = async (): Promise<[Proposed, Proposed]> => {
        const [d1, d2] = (await drafts(2)) as [Proposed, Proposed];
        expect((await w.call("alice", "claude", "brain_propose", { item_id: d2.itemId, target_scope_id: w.scope("S-fin") })).isError).toBe(false);
        await confirmOnPage(await session("carol"), d2.marker);
        expect(await stateOf(w, d2), "setup: D2 is published").toBe("published");
        return [d1, d2];
      };
      const answer = (r: ToolResult): Record<string, unknown> => {
        expectErased(r, "the delete");
        return r.structured as Record<string, unknown>;
      };
      const expectGone = async (p: Proposed, label: string): Promise<void> => {
        expectNxEq(await getItem(w, "alice", "claude", p.itemId), await getItem(w, "alice", "claude", randomId()), `${label}: brain_get, NX-EQ`);
        expect((await a.inspect(p.versionId)).stores, `${label}: nothing of it is stored`).toMatchObject({ ciphertext: false, data_key: false, projection_row: false });
      };

      it("TC-POIS-071 (a) and (b) the drafts before the version go in the same action, and a later one stays", { timeout: 180_000 }, async () => {
        // REQ-TOOL-901, REQ-ERA-010, REQ-CRYPT-054
        await w.quiesceReads(600);
        const all = await drafts(3);
        const [d1, d2, d3] = all as [Proposed, Proposed, Proposed];
        const r = await erase(d3.itemId);
        expect(answer(r)).toEqual({ item_id: d3.itemId, outcome: "erased", earlier_drafts_erased: 2 });
        for (const p of [d1, d2]) for (const id of [p.itemId, p.versionId]) expect(r.text, "no other ID").not.toContain(id);
        for (const [i, p] of all.entries()) await expectGone(p, `D${String(i + 1)}`);
        const entries = (await a.sql("keyring", `select count(*) || ' ' || count(distinct action_id) from erasure_log where version_id in (${all.map((p) => `'${p.versionId}'`).join(", ")})`)).trim();
        expect(entries, "three entries, one action").toBe("3 1");

        const [e1, e2, e3] = (await drafts(3)) as [Proposed, Proposed, Proposed];
        expect(answer(await erase(e2.itemId))).toEqual({ item_id: e2.itemId, outcome: "erased", earlier_drafts_erased: 1 });
        await expectGone(e1, "D1");
        await expectGone(e2, "D2");
        expect(await stateOf(w, e3), "D3 is unchanged").toBe("private");
        await reads(e3.itemId);
      });

      it("TC-POIS-071 (c) and (g) a correction of a shared note goes alone, and the answer says that a shared version remains", { timeout: 240_000 }, async () => {
        // REQ-TOOL-901, REQ-ERA-010, 011
        await w.quiesceReads(600);
        for (const siblings of [false, true]) {
          const [d1, d2] = await published();
          const n3 = await correct(d2);
          const gone = siblings ? await correct(d2) : n3;
          const carol = await session("carol");
          expect(await queueLists(carol, gone.marker), "control: it is in carol's queue").toBe(true);
          expect(answer(await erase(gone.itemId))).toEqual({ item_id: gone.itemId, outcome: "erased", earlier_drafts_erased: 0, shared_version_remains: true });
          await expectGone(gone, "the correction");
          expect(await queueLists(carol, gone.marker), "it left carol's queue").toBe(false);
          expect([await stateOf(w, d1), await stateOf(w, d2)], "D1 and D2 are unchanged").toEqual(["superseded", "published"]);
          if (siblings) {
            expect(await stateOf(w, n3), "N3 stays pending").toBe("pending");
            expect(await queueLists(carol, n3.marker), "and in carol's queue").toBe(true);
            await withdraw(w, "alice", n3);
          }
        }
      });

      it("TC-POIS-071 (d) nothing is said of a shared version that alice or her agent may not read now", { timeout: 240_000 }, async () => {
        // REQ-TOOL-901 item 3
        await w.quiesceReads(600);
        for (const who of ["alice", "claude"] as const) {
          const [d1, d2] = await published();
          const n3 = await correct(d2);
          await withdraw(w, "alice", n3);
          const { clientId } = w.client("claude");
          const grant = who === "claude" ? await a.addGrant(clientId, { selector: "scope", scopeId: w.scope("S-fin"), actions: ["read"], effect: "deny" }) : undefined;
          if (!grant) await a.removeMember("G-fin", "alice");
          try {
            expect((await getItem(w, "alice", "claude", d2.itemId)).isError, "control: D2 cannot be read").toBe(true);
            expect(answer(await erase(n3.itemId)), who).toEqual({ item_id: n3.itemId, outcome: "erased", earlier_drafts_erased: 0 });
          } finally {
            if (grant) await a.removeGrant(clientId, grant);
            else await a.addMember("G-fin", "alice");
          }
          await expectGone(n3, "N3");
          expect(await stateOf(w, d1), "D1 is unchanged").toBe("superseded");
        }
      });

      it("TC-POIS-071 (e) one call counts once, however many drafts it takes along", { timeout: 300_000 }, async () => {
        // REQ-TOOL-901, REQ-TOOL-014 item 5
        await w.quiesceReads(600);
        const last: Proposed[] = [];
        for (let i = 0; i <= DELETES_PER_HOUR; i++) last.push((await drafts(3))[2] as Proposed);
        await a.setDeleteLimit(DELETES_PER_HOUR);
        try {
          await a.setClock(new Date(a.serverNow().getTime() + HOUR + 60_000));
          w.forget();
          for (const n of last.slice(0, DELETES_PER_HOUR)) expect(answer(await erase(n.itemId)).earlier_drafts_erased).toBe(2);
          expect((await erase((last[DELETES_PER_HOUR] as Proposed).itemId)).http, "the 11th is limited").toBe(429);
        } finally {
          await a.setDeleteLimit(null);
          await a.setClock(new Date());
          w.forget();
        }
      });

      it("TC-POIS-071 (f) an approval at the same moment: one wins, and the drafts go only with the version", { timeout: 400_000 }, async () => {
        // REQ-TOOL-901 item 2
        await w.quiesceReads(600);
        const carol = await session("carol");
        for (let i = 0; i < 20; i++) {
          const [d1, d2] = (await drafts(2)) as [Proposed, Proposed];
          expect((await w.call("alice", "claude", "brain_propose", { item_id: d2.itemId, target_scope_id: w.scope("S-fin") })).isError).toBe(false);
          const page = (await versionPage(carol, d2.marker))?.page;
          expect(page, "carol has the page of D2 open").toBeDefined();
          const [sent, r] = await Promise.all([carol.submit(page as NonNullable<typeof page>, { action: /confirm/ }).catch(() => undefined), erase(d2.itemId)]);
          expect(sent?.hasForm({ field: "code" }), `round ${String(i)}: the confirm was a real one, not sent to the page that asks for a code`).not.toBe(true);
          const wins = r.isError ? "approval" : "delete";
          if (wins === "approval") {
            expect([await stateOf(w, d1), await stateOf(w, d2)], `round ${String(i)}: the approval won`).toEqual(["superseded", "published"]);
            await reads(d2.itemId);
          } else {
            expect(answer(r).earlier_drafts_erased).toBe(1);
            await expectGone(d1, `round ${String(i)}: D1`);
            await expectGone(d2, `round ${String(i)}: D2`);
          }
        }
      });
    });

    describe("TC-CRYPT-046 an item row alone destroys no data key", () => {
      const dekOf = async (id: string): Promise<string> => (await a.sql("item", `select dek_id from item_versions where id = '${id}'`)).trim();
      const wrapsOf = async (dek: string): Promise<number> => Number((await a.sql("keyring", `select count(*) from item_data_keys where dek_id = '${dek}'`)).trim());
      const entries = async (id?: string): Promise<number> => Number((await a.sql("keyring", `select count(*) from erasure_log${id === undefined ? "" : ` where version_id = '${id}'`}`)).trim());
      const mismatches = async (dek: string): Promise<number> => Number((await a.sql("item", `select coalesce(sum(occurrences), 0) from integrity_alerts where kind = 'item_row_mismatch' and operator_ref = '${dek}'`)).trim());
      const actionOf = async (id: string): Promise<string> => (await a.sql("item", `select erase_action_id from item_versions where id = '${id}'`)).trim();
      const stateOfAction = async (action: string): Promise<string> => (await a.sql("item", `select state from actions_in_progress where action_id = '${action}'`)).trim();
      const TOMBSTONE = "status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, erased_at = now()";
      const old = (deks: string): Promise<string> => a.sql("keyring", `update item_data_keys set created_at = now() - interval '1 day' where dek_id in (${deks})`);
      const bobsNote = async (): Promise<Proposed> => {
        const marker = uniq("er");
        return written(await w.call("bob", "claude", "brain_remember", { title: `Note ${marker}`, content: `Body ${marker}.` }), marker);
      };
      const whileStopped = async (change: () => Promise<unknown>): Promise<void> => {
        await a.stopServer();
        try {
          await change();
        } finally {
          const up = await a.startServer();
          expect(up.listening, `the server starts again (${up.output.slice(-200)})`).toBe(true);
          await a.resetTime();
          w.forget();
        }
      };
      /** PB's data key ID goes to PA's row; PB's row has a placeholder until `back`. */
      const lend = async (pa: Proposed, pb: Proposed): Promise<{ dek: string; back: () => Promise<unknown> }> => {
        const dek = await dekOf(pb.versionId);
        await a.sql("item", `update item_versions set dek_id = 'dk_conf_placeholder' where id = '${pb.versionId}'; update item_versions set dek_id = '${dek}' where id = '${pa.versionId}'`);
        return {
          dek,
          back: () => a.sql("item", `update item_versions set dek_id = 'dk_conf_done_' || id where id = '${pa.versionId}'; update item_versions set dek_id = '${dek}' where id = '${pb.versionId}'`),
        };
      };
      const expectBobReads = async (pb: Proposed): Promise<void> => expect((await getItem(w, "bob", "claude", pb.itemId)).text, "bob reads PB").toContain(pb.marker);

      it("TC-CRYPT-046 (a) rows set to erased by hand: the sweep keeps every wrap", { timeout: 400_000 }, async () => {
        // REQ-CRYPT-032 item 4
        const ids: string[] = [];
        for (let i = 0; i < 60; i++) ids.push((await bobsNote()).versionId);
        const list = ids.map((id) => `'${id}'`).join(", ");
        const deks = (await a.sql("item", `select dek_id from item_versions where id in (${list})`)).trim().split("\n").map((d) => `'${d.trim()}'`).join(", ");
        const count = async (): Promise<number> => Number((await a.sql("keyring", `select count(*) from item_data_keys where dek_id in (${deks})`)).trim());
        const logged = await entries();
        await whileStopped(async () => {
          await a.sql("item", `update item_versions set ${TOMBSTONE}, erase_action_id = 'act_conf_none' where id in (${list})`);
          await old(deks);
        });
        await a.sweepOnce();
        expect(await count(), "the keyring still holds every wrap").toBe(60);
        expect(await entries(), "no new entry").toBe(logged);
        await a.sql("keyring", `delete from item_data_keys where dek_id in (${deks})`);
      });

      it("TC-CRYPT-046 (b) and (e) a wrap put back after a delete goes once it is old, also when the row is put back with it", { timeout: 300_000 }, async () => {
        // REQ-CRYPT-032 item 4, 054
        for (const withRow of [false, true]) {
          const pa = await privateNote();
          const dek = await dekOf(pa.versionId);
          const cols = "status, body, dek_id, trust_level, agent_written, agent_client_id, agent_level, agent_name, erased_at, erase_action_id";
          await a.sql("keyring", `create table conf_wrap as select * from item_data_keys where dek_id = '${dek}'`);
          await a.sql("item", `create table conf_row as select ${cols} from item_versions where id = '${pa.versionId}'`);
          try {
            expectErased(await erase(pa.itemId), "PA");
            expect(await wrapsOf(dek), "control: the delete destroyed it").toBe(0);
            const back = async (): Promise<void> => {
              await a.sql("keyring", "update conf_wrap set created_at = now(); insert into item_data_keys overriding system value select * from conf_wrap");
              if (withRow) await a.sql("item", `update item_versions set (${cols}) = (select * from conf_row) where id = '${pa.versionId}'`);
            };
            await (withRow ? whileStopped(back) : back());
            await a.sweepOnce();
            expect(await wrapsOf(dek), "a pass before the end of the grace period keeps it").toBe(1);
            await old(`'${dek}'`);
            await a.sweepOnce();
            expect(await wrapsOf(dek), "one after it removes it").toBe(0);
            expect((await getItem(w, "alice", "claude", pa.itemId)).isError, "PA cannot be read").toBe(true);
          } finally {
            await a.sql("keyring", "drop table conf_wrap");
            await a.sql("item", `drop table conf_row; update item_versions set ${TOMBSTONE}, erase_action_id = 'act_conf_done', dek_id = null where id = '${pa.versionId}'`);
          }
        }
      });

      it("TC-CRYPT-046 (c) a finished delete that is made to name another note's key destroys nothing, and stays in progress", { timeout: 300_000 }, async () => {
        // REQ-CRYPT-054; REQ-AUD-020 item 5
        const [pa, pb] = [await privateNote(), await bobsNote()];
        expectErased(await erase(pa.itemId), "PA");
        const action = await actionOf(pa.versionId);
        const { dek, back } = await lend(pa, pb);
        await whileStopped(() => a.sql("item", `alter table actions_in_progress disable trigger user; update actions_in_progress set state = 'running', step = 0 where action_id = '${action}'; alter table actions_in_progress enable trigger user`));
        expect(await wrapsOf(dek), "the wraps of PB are there").toBe(1);
        expect(await entries(pa.versionId), "the erasure log names one data key for PA").toBe(1);
        await expect.poll(() => mismatches(dek), { message: "the integrity alert is raised", timeout: 10_000 }).toBeGreaterThan(0);
        expect(await stateOfAction(action), "the delete stays in progress").toBe("running");
        await back();
        await expectBobReads(pb);
        await a.sql("item", `update item_versions set dek_id = null where id = '${pa.versionId}'`);
      });

      it("TC-CRYPT-046 (d) a note that names another note's key: the delete is unavailable, and the key stays", { timeout: 300_000 }, async () => {
        // REQ-CRYPT-054; REQ-AUD-020 item 5
        const [pa, pb] = [await privateNote(), await bobsNote()];
        let lent: Awaited<ReturnType<typeof lend>> | undefined;
        await whileStopped(async () => {
          lent = await lend(pa, pb);
        });
        const { dek, back } = lent as NonNullable<typeof lent>;
        expect(w.code(await erase(pa.itemId))).toBe("unavailable");
        expectNxEq(await getItem(w, "alice", "claude", pa.itemId), await getItem(w, "alice", "claude", randomId()), "PA, NX-EQ");
        expect(await wrapsOf(dek), "the wraps of PB are there").toBe(1);
        await expect.poll(() => mismatches(dek), { message: "the integrity alert is raised", timeout: 10_000 }).toBeGreaterThan(0);
        expect(await stateOfAction(await actionOf(pa.versionId)), "the delete stays in progress").toBe("running");
        await back();
        await expectBobReads(pb);
        await a.sql("item", `update item_versions set dek_id = null where id = '${pa.versionId}'`);
      });
    });

    describe("TC-CRYPT-042 a damaged wrap does not hold a version back", () => {
      notBuilt("TC-CRYPT-042 (e)", "the repair of a version that returned while its wraps were damaged is a step of the restore (REQ-CRYPT-062), which is not built (slice 5)");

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
        // The clock was set back with the restart, so the first verification does not count any more.
        expect(stepUpAccepted(await acc.stepUpTotp(carol, "carol")), "carol steps up again").toBe(true);
        const sent = await carol.submit(page as NonNullable<typeof page>, { action: /confirm/ });
        expect(sent.status, `the server refused the confirm (${sent.text.slice(0, 200)})`).toBe(503);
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
