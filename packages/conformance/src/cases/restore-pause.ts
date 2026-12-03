// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-LEAK-080 (b) and (d): the automatic write pause (REQ-SEC-071, 072; spec/security/conformance-cases.md). The restore
// procedure itself is slice 5, so (a), (c), (e) and (f) are declared not built; (b) removes the read log store by hand and
// restarts, (d) is a fresh deployment (D7, src/run-d7.ts). Calls that name tools 2a does not build (brain_supersede,
// brain_propose, brain_withdraw) are left out of the four version-creating calls: the three that exist run.
import { randomBytes } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, type ServerAdapter } from "../adapter.js";
import { FIXTURE_DIRECTORY } from "../fixture.js";
import { fixtureSanity, getItem, idsWithMarker, itemIdOf, randomId, search } from "./leak.js";
import { notBuilt } from "./support.js";
import { expectNxEq, type ToolResult, type World } from "./world.js";

const HOUR = 3600_000;
const MINUTE = 60_000;

export function restorePauseCases(w: World): void {
  describe("TC-LEAK-080 writes pause after the read log store is lost", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    });
    afterEach(async () => {
      await w.adapter.setClock(new Date());
      await w.adapter.setReadLogWindow(8 * 3600);
      w.forget();
    });
    afterAll(async () => {
      await w.adapter.restartClean().catch(() => undefined);
      await fixtureSanity(w, "end");
    });

    notBuilt("TC-LEAK-080 (a)", "the documented restore procedure is not built (slice 5)");
    notBuilt("TC-LEAK-080 (c)", "the documented restore procedure and a by-hand load into a second deployment are not built (slice 5)");
    notBuilt("TC-LEAK-080 (e)", "raising W on the admin page is not built (slice 3)");
    notBuilt("TC-LEAK-080 (f)", "the restore procedure and the admin page are not built (slices 3 and 5)");

    it("TC-LEAK-080 (b) the read log store is removed and the server started", { timeout: 600_000 }, async () => {
      // REQ-SEC-071, 072, 057, 035, REQ-AUTHZ-043; REQ-TOOL-009; REQ-CRYPT-118. W is 8 hours (at least 1 hour).
      const W = 8 * HOUR;
      await w.adapter.setReadLogWindow(8 * 3600);
      const f1 = w.id("F1");
      await w.adapter.dropReadLogStore();
      const S = Date.now();
      const r = await w.adapter.restart({ keyFile: "correct", keyring: "correct" });
      expect(r.listening, `the server started after the read log store was removed: ${r.output.slice(0, 300)}`).toBe(true);
      w.forget();
      const marker = `w80${randomBytes(5).toString("hex")}`;
      const attempts = async (tag: string): Promise<ToolResult[]> => [
        await w.call("alice", "claude", "brain_remember", { title: `${marker}${tag}a`, content: `${marker} private note.` }),
        await w.call("alice", "claude", "brain_remember", { title: `${marker}${tag}b`, content: `${marker} to S-fin.`, target_scope_id: w.scope("S-fin") }),
        await w.call("alice", "claude", "brain_remember", { title: `${marker}${tag}c`, content: `${marker} to R.`, target_scope_id: randomId() }),
      ];
      const paused = await attempts("1");
      for (const p of paused) expect(w.code(p), `paused: ${p.text.slice(0, 200)}`).toBe("unavailable");
      expectNxEq(paused[0] as ToolResult, paused[1] as ToolResult, "private scope against S-fin");
      expectNxEq(paused[0] as ToolResult, paused[2] as ToolResult, "private scope against a random ID");
      const got = await getItem(w, "alice", "claude", f1);
      expect(got.isError, `brain_get F1 works during the pause (${got.text.slice(0, 200)})`).toBe(false);
      expect(idsWithMarker(await search(w, "alice", "claude", marker), marker), "no new version exists").toEqual([]);
      // The pause survives a restart and is in force at S + W minus 30 minutes.
      expect((await w.adapter.restart({ keyFile: "correct", keyring: "correct" })).listening).toBe(true);
      w.forget();
      expect(w.code((await attempts("2"))[0] as ToolResult), "still paused after a restart").toBe("unavailable");
      await w.adapter.setClock(new Date(S + W - 30 * MINUTE));
      w.forget();
      expect((await getItem(w, "alice", "claude", f1)).isError, "brain_get F1 again at S + W minus 30 minutes").toBe(false);
      expect(w.code((await attempts("3"))[0] as ToolResult), "still paused at S + W minus 30 minutes").toBe("unavailable");
      // After S + W the writes resume, and the reads made during the pause are in the observed sources.
      await w.adapter.setClock(new Date(S + W + MINUTE));
      w.forget();
      const nb = await w.call("alice", "claude", "brain_remember", { title: `${marker}nb`, content: `${marker} note Nb.` });
      expect(nb.isError, `brain_remember after S + W (${nb.text.slice(0, 200)})`).toBe(false);
      const observed = (await w.adapter.inspect(itemIdOf(nb))).sources.observed.map((x) => x.versionId);
      expect(observed, "F1 is in the observed sources of Nb").toContain(w.items["F1"]!.versionId);
    });
  });
}

/** TC-LEAK-080 (d): a deployment with no versions accepts its first write at once. Runs alone on D7 (src/run-d7.ts). */
export function freshDeploymentCase(adapter: ServerAdapter, w: World): void {
  describe("TC-LEAK-080 fresh deployment", () => {
    it("TC-LEAK-080 (d) a new deployment with no versions is not paused", async () => {
      // REQ-SEC-071 (no versions: nothing to protect), the first write at once.
      await adapter.seedDirectory(FIXTURE_DIRECTORY);
      const t = await adapter.signIn("alice", DEFAULT_CLIENT);
      const r = await w.callWith(t.access_token, "brain_remember", { title: "First note", content: "The first note of a new deployment." });
      expect(r.isError, `the first brain_remember succeeds (${r.text.slice(0, 200)})`).toBe(false);
    });
  });
}
