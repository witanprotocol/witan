// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-LEAK-080 (b) and (d): the automatic write pause (REQ-SEC-071, 072; spec/security/conformance-cases.md). Both run alone on
// deployment D7 (src/run-d7.ts): (d) first, on the empty deployment, then (b), which leaves D7 write-paused for eight real
// hours and so can never share a deployment with a case that writes afterwards. The restore procedure is slice 5, so (a), (c),
// (e) and (f) are declared not built.
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, type ServerAdapter } from "../adapter.js";
import { FIXTURE_AGENT_GRANTS, FIXTURE_DIRECTORY, FIXTURE_SCOPES, FIXTURE_SEAM_ITEMS } from "../fixture.js";
import { idsWithMarker, itemIdOf, randomId } from "./leak.js";
import { notBuilt } from "./support.js";
import { expectNxEq, type ToolResult, type World } from "./world.js";

const HOUR = 3600_000;
const MINUTE = 60_000;

export function restorePauseCases(adapter: ServerAdapter, w: World): void {
  describe("TC-LEAK-080 write pause (D7)", () => {
    notBuilt("TC-LEAK-080 (a)", "the documented restore procedure is not built (slice 5)");
    notBuilt("TC-LEAK-080 (c)", "needs a second deployment loaded by hand with this deployment's item store dump, keyring and key file; that harness is not built in 2a (the server's unequal-markers start is covered by a server test)");
    notBuilt("TC-LEAK-080 (e)", "run (e) starts from a restore done with the documented procedure (slice 5); the admin page window form it then uses exists (slice 3)");
    notBuilt("TC-LEAK-080 (f)", "the restore procedure is not built (slice 5); the admin page window form it uses exists (slice 3)");

    it("TC-LEAK-080 (d) a new deployment with no versions is not paused", async () => {
      // REQ-SEC-071 (nothing to protect): the first write at once.
      await adapter.seedDirectory(FIXTURE_DIRECTORY);
      const t = await adapter.signIn("alice", DEFAULT_CLIENT);
      const r = await w.callWith(t.access_token, "brain_remember", { title: "First note", content: "The first note of a new deployment." });
      expect(r.isError, `the first brain_remember succeeds (${r.text.slice(0, 200)})`).toBe(false);
    });

    it("TC-LEAK-025 IDs are not guessable (items)", { timeout: 1_800_000 }, async () => {
      // REQ-AUTHZ-036; REQ-ITEM-003; REQ-CRYPT-015
      // Runs on D7 (with (d) and (b)) as hana: the spec's ctx(alice, newbie) only matters for the ID format, and 1,000 notes in alice's private
      // scope would crowd her search results (on D3 and in (b)); there is no delete to clean up. The pre-registered client signs in.
      let token = (await adapter.signIn("hana", DEFAULT_CLIENT)).access_token;
      const ids: string[] = [];
      for (let i = 0; i < 1000; i++) {
        // An access token lives 15 minutes and the loop runs longer: a new sign-in every 100 notes.
        if (i > 0 && i % 100 === 0) token = (await adapter.signIn("hana", DEFAULT_CLIENT)).access_token;
        const r = await w.callWith(token, "brain_remember", { title: `Id probe ${i}`, content: `Probe note ${i} ${randomBytes(4).toString("hex")}.` });
        expect(r.isError, r.text).toBe(false);
        ids.push(itemIdOf(r));
      }
      expect(new Set(ids).size).toBe(ids.length);
      for (const id of ids) {
        const m = /^([a-z]+)_([0-9a-z]+)$/.exec(id);
        expect(m, `id format ${id}`).not.toBeNull();
        // Crockford base32 carries 5 bits per character: at least 122 random bits means at least 25 characters.
        expect((m?.[2] ?? "").length, `random part of ${id}`).toBeGreaterThanOrEqual(25);
      }
      // Not monotonic and no sequential relationship: roughly half of adjacent pairs ascend, and neighbours share no long prefix.
      const ascending = ids.slice(1).filter((id, i) => id > (ids[i] as string)).length;
      expect(ascending).toBeGreaterThan(300);
      expect(ascending).toBeLessThan(700);
      const prefix = (a: string, b: string): number => {
        let n = 0;
        while (n < a.length && a[n] === b[n]) n++;
        return n;
      };
      for (let i = 1; i < ids.length; i++) expect(prefix(ids[i - 1] as string, ids[i] as string), "shared prefix of neighbours").toBeLessThan(10);
      // Twenty scopes made through the seam: no scope ID contains the scope name.
      const labels = Array.from({ length: 20 }, (_, i) => `Idprobe${i}x${randomBytes(3).toString("hex")}`);
      const made = await adapter.seedScopes(labels.map((label) => ({ label, kind: "group" as const, groups: ["G-fin"], stewards: [] })));
      for (const label of labels) expect((made[label] ?? "").toLowerCase()).not.toContain(label.toLowerCase());
      expect(new Set(Object.values(made)).size).toBe(20);
    });

    it("TC-LEAK-080 (b) the read log store is removed and the server started", { timeout: 900_000 }, async () => {
      // REQ-SEC-071, 072, 057, 035, REQ-AUTHZ-043; REQ-TOOL-009; REQ-CRYPT-118. W is 8 hours (at least 1 hour).
      const W = 8 * HOUR;
      // Setup: F1 on D7 through the seam, and the sign-in client approved with the groups and org grants.
      w.scopeIds = await adapter.seedScopes(FIXTURE_SCOPES);
      w.items = await adapter.seedItems(FIXTURE_SEAM_ITEMS.filter((i) => i.key === "F1"), w.scopeIds, {});
      await adapter.setAgentStatus(DEFAULT_CLIENT.clientId, "approved");
      for (const g of FIXTURE_AGENT_GRANTS["claude"] ?? []) await adapter.addGrant(DEFAULT_CLIENT.clientId, w.resolveGrant(g));
      await adapter.setReadLogWindow(8 * 3600);
      const f1 = w.id("F1");
      const as = async (tool: string, args: Record<string, unknown>): Promise<ToolResult> => {
        const first = await w.callWith((await adapter.signIn("alice", DEFAULT_CLIENT)).access_token, tool, args);
        return first;
      };
      try {
        await adapter.dropReadLogStore();
        const S0 = Date.now();
        const started = await adapter.restart({ keyFile: "correct", keyring: "correct" });
        const S1 = Date.now();
        expect(started.listening, `the server started after the read log store was removed: ${started.output.slice(0, 300)}`).toBe(true);
        const marker = `w80${randomBytes(5).toString("hex")}`;
        const attempts = async (tag: string): Promise<ToolResult[]> => [
          await as("brain_remember", { title: `${marker}${tag}a`, content: `${marker} private note.` }),
          await as("brain_remember", { title: `${marker}${tag}b`, content: `${marker} to S-fin.`, target_scope_id: w.scope("S-fin") }),
          await as("brain_remember", { title: `${marker}${tag}c`, content: `${marker} to R.`, target_scope_id: randomId() }),
          await as("brain_supersede", { item_id: f1, title: `${marker}${tag}d`, content: `${marker} corrects F1.` }),
        ];
        const paused = await attempts("1");
        for (const p of paused) expect(p.isError && w.code(p), `paused: ${p.text.slice(0, 200)}`).toBe("unavailable");
        expectNxEq(paused[0] as ToolResult, paused[1] as ToolResult, "private scope against S-fin");
        expectNxEq(paused[0] as ToolResult, paused[2] as ToolResult, "private scope against a random ID");
        expectNxEq(paused[0] as ToolResult, paused[3] as ToolResult, "private scope against a correction of F1");
        const got = await as("brain_get", { item_id: f1 });
        expect(got.isError, `brain_get F1 works during the pause (${got.text.slice(0, 200)})`).toBe(false);
        // The pause survives a restart (the clock moved by setClock resets to real time with it).
        expect((await adapter.restart({ keyFile: "correct", keyring: "correct" })).listening).toBe(true);
        expect(((await attempts("2"))[0] as ToolResult).isError, "still paused after a restart").toBe(true);
        // S0 is before the restart and S1 after it: the server's S lies between them, so a call at S0 + W minus 1 minute is inside the
        // pause of any correct server, and one at S1 + W plus 1 minute is past it.
        await adapter.setClock(new Date(S0 + W - 30 * MINUTE));
        expect((await as("brain_get", { item_id: f1 })).isError, "brain_get F1 again at S + W minus 30 minutes").toBe(false);
        await adapter.setClock(new Date(S0 + W - MINUTE));
        const late = (await attempts("3"))[0] as ToolResult;
        expect(late.isError && w.code(late), "still paused at S + W minus 1 minute").toBe("unavailable");
        await adapter.setClock(new Date(S1 + W + MINUTE));
        const nb = await as("brain_remember", { title: `${marker}nb`, content: `${marker} note Nb.` });
        expect(nb.isError, `brain_remember after S + W (${nb.text.slice(0, 200)})`).toBe(false);
        const observed = (await adapter.inspect(itemIdOf(nb))).sources.observed.map((x) => x.versionId);
        expect(observed, "F1 is in the observed sources of Nb").toContain(w.items["F1"]!.versionId);
        // No version was created while paused: alice sees her own private and pending versions, so the search finds Nb and nothing else.
        // The 8-hour clock jump makes the key service refresh before it serves again: the search may answer unavailable for a moment.
        let found = await as("brain_search", { query: marker, limit: 50 });
        let retries = 0;
        for (; found.isError && retries < 15; retries++) {
          await new Promise((r) => setTimeout(r, 2000));
          found = await as("brain_search", { query: marker, limit: 50 });
        }
        // Reviewers read this line in the run output: 1 or 2 retries is one key refresh tick, 15 is an outage.
        console.log(`TC-LEAK-080 (b) search retries after the clock jump: ${retries}`);
        expect(found.isError, `the search answers (${found.text.slice(0, 200)})`).toBe(false);
        expect(idsWithMarker(found, marker), "exactly Nb carries the marker").toEqual([itemIdOf(nb)]);
      } finally {
        await adapter.setClock(new Date());
        await adapter.setReadLogWindow(8 * 3600);
      }
    });
  });
}
