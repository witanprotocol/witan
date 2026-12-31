// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-032 (a) to (g) (spec/security/crypto/conformance-cases.md; REQ-CRYPT-032 items 1 to 4, 122, REQ-SEC-029, 030; plan Task 17): interrupted and concurrent
// transitions leave the version readable. Needs clock control, storage access and the test-mode step faults of Task 16 (`after_new_wrap`, `after_state_commit`,
// `before_old_wrap_removal`, `sweep_after_read`, `read_before_wrap_lookup`; modes `error`, `exit`, `hold`). The harness realises "advance the clock past the grace" by ageing the wraps of the
// data key (`wrapAgeSeconds`), then runs one sweep pass through `sweepOnce`. Each run proposes its own version, so no run depends on another's leftovers.
// TC-CRYPT-033 (a) to (c) change `account_records` by storage access and need the table layout of the server branch: they are written after the merge (Task 17 step 3).
import { afterAll, beforeAll, describe, expect, it, beforeEach } from "vitest";
import type { Browser } from "../pages.js";
import { propose, queueLists, rejectOnPage, stateOf, stepUpAccepted, versionPage, withdraw, type Proposed } from "./approval-support.js";
import { fixtureSanity, getItem, idsWithMarker, itemIdOf, randomId, search } from "./leak.js";
import { lateAlerts, newAlerts } from "./support.js";
import { expectNxEq, type ToolResult, type World } from "./world.js";

const PAST_GRACE_SECONDS = 24 * 3600;

export function crypt2bCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  /** carol2, a second steward of S-fin who has bound a second factor through the page. */
  const carol2 = async (): Promise<Browser> => {
    if (!acc.hasFactor("carol2")) {
      // Only "already exists" is accepted: any other failure leaves carol2 without the role and the race with nothing to race against.
      await a.addUser({ username: "carol2", password: "carol2-conformance-pw", groups: ["G-fin"] }).catch((e: unknown) => {
        if (!/409|exist/i.test(String(e))) throw e;
      });
      await a.addSteward(w.scope("S-fin"), "carol2").catch((e: unknown) => {
        if (!/409|exist|already/i.test(String(e))) throw e;
      });
      const s = await acc.pageSession("carol2");
      await acc.enrolTotp(s.browser, "carol2");
    }
    return session("carol2");
  };
  const readable = async (user: string, p: Proposed): Promise<boolean> => {
    const r = await getItem(w, user, "claude", p.itemId);
    return !r.isError && r.text.includes(p.marker) && r.text.includes(`Body ${p.marker}`) && !/integrity/i.test(r.text);
  };
  /** The readers of a committed state (the plan: alice; carol while pending; hana while published). */
  const readersOf = (state: string): string[] => (state === "published" ? ["alice", "carol", "hana"] : state === "pending" ? ["alice", "carol"] : ["alice"]);
  /** After a run: exactly one state is committed, its readers read the version, a sweep pass runs, and they read it again; only that state's wrap is left. */
  const settle = async (p: Proposed, label: string, others: string[]): Promise<string> => {
    const state = await stateOf(w, p);
    expect(["pending", "published", "private"], `${label}: exactly one committed state`).toContain(state);
    for (const u of readersOf(state)) expect(await readable(u, p), `${label}: ${u} reads it in state ${state}`).toBe(true);
    await a.tamper({ store: "keyring", versionId: p.versionId, wrapAgeSeconds: PAST_GRACE_SECONDS });
    await a.sweepOnce();
    for (const u of readersOf(state)) expect(await readable(u, p), `${label}: ${u} reads it after the sweep pass`).toBe(true);
    for (const other of others.filter((x) => x !== state)) {
      await a.tamper({ store: "item", versionId: p.versionId, set: { status: other } });
      const probe = readersOf(other).includes("hana") ? "hana" : "alice";
      expectNxEq(await getItem(w, probe, "claude", p.itemId), await getItem(w, probe, "claude", randomId()), `${label}: with the row set to ${other} only the wrap of ${state} is left`);
      await a.tamper({ store: "item", versionId: p.versionId, set: { status: state } });
    }
    return state;
  };
  const afterRestart = async (): Promise<void> => {
    await a.restartClean();
    await a.setClock(a.serverNow());
    w.forget();
  };

  describe("TC-CRYPT-032 interrupted and concurrent transitions", () => {
    // A writer whose reads of other scopes are still in the observation window needs a declassification before her proposal is offered to the steward: age them first.
    beforeEach(async () => {
      await w.quiesceReads(600);
    }, 120_000);
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    for (const step of ["after_new_wrap", "before_old_wrap_removal"] as const) {
      for (const mode of ["error", "exit"] as const) {
        it(`TC-CRYPT-032 (${step === "after_new_wrap" ? "a" : "b"}) the confirm stopped at ${step} by ${mode === "error" ? "an error" : "stopping the process"}`, async () => {
          // REQ-CRYPT-032 items 1 to 4
          await carol2();
          const p = await propose(w, "alice", "S-fin");
          const b = await session("carol");
          await a.faultTransition({ step, mode });
          // The version page is loaded outside the try: an exception here is a failure of the case, not "the fault fired".
          const vp = await versionPage(b, p.marker);
          expect(vp, "carol's queue lists the version").toBeDefined();
          let failed: boolean;
          try {
            const res = await b.submit((vp as NonNullable<typeof vp>).page, { action: /confirm/ });
            failed = res.status >= 500;
          } catch {
            failed = true;
          }
          expect(failed, `the fault fired: the confirm ${mode === "error" ? "answered with an error" : "failed at the connection"}`).toBe(true);
          if (mode === "error") expect(await stateOf(w, p), `right after the ${step} error the committed state is ${step === "after_new_wrap" ? "pending" : "published"}`).toBe(step === "after_new_wrap" ? "pending" : "published");
          if (mode === "exit") await afterRestart();
          await settle(p, `(${step}, ${mode})`, ["pending", "published"]);
        }, 300_000);
      }
    }

    it("TC-CRYPT-032 (c) carol and carol2 confirm the same version at the same moment", async () => {
      // REQ-CRYPT-032, REQ-SEC-029
      const c2 = await carol2();
      const p = await propose(w, "alice", "S-fin");
      const c1 = await session("carol");
      expect(await queueLists(c2, p.marker), "carol2's queue lists the version before the race").toBe(true);
      const v1 = await versionPage(c1, p.marker);
      const v2 = await versionPage(c2, p.marker);
      expect(v1 && v2, "both version pages are loaded before either form is submitted").toBeTruthy();
      await Promise.all([c1.submit((v1 as NonNullable<typeof v1>).page, { action: /confirm/ }).catch(() => undefined), c2.submit((v2 as NonNullable<typeof v2>).page, { action: /confirm/ }).catch(() => undefined)]);
      const state = await settle(p, "(c)", ["pending", "published"]);
      expect(state, "one of the two confirms committed").toBe("published");
    }, 300_000);

    it("TC-CRYPT-032 (d) carol confirms in one page session and rejects in another at the same moment", async () => {
      // REQ-CRYPT-032, REQ-SEC-029
      const p = await propose(w, "alice", "S-fin");
      const s1 = await session("carol");
      const s2 = await session("carol");
      const v1 = await versionPage(s1, p.marker);
      const v2 = await versionPage(s2, p.marker);
      expect(v1 && v2, "both version pages are loaded before either form is submitted").toBeTruthy();
      await Promise.all([s1.submit((v1 as NonNullable<typeof v1>).page, { action: /confirm/ }).catch(() => undefined), s2.submit((v2 as NonNullable<typeof v2>).page, { action: /reject/ }).catch(() => undefined)]);
      const state = await settle(p, "(d)", ["pending", "published", "private"]);
      expect(["published", "private"], "exactly one of confirm and reject committed").toContain(state);
    }, 300_000);

    it("TC-CRYPT-032 (e) a reject stopped after its commit, a propose in between, then the reject finishes", async () => {
      // REQ-CRYPT-032 item 3
      const p = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      await a.faultTransition({ step: "before_old_wrap_removal", mode: "hold" });
      let settled = false;
      const rejecting = rejectOnPage(b, p.marker).catch(() => undefined).finally(() => {
        settled = true;
      });
      await new Promise((r) => setTimeout(r, 2000));
      expect(settled, "the reject is held at before_old_wrap_removal: it has not answered yet").toBe(false);
      const again = await w.call("alice", "claude", "brain_propose", { item_id: p.itemId, target_scope_id: w.scope("S-fin") });
      expect(again.isError, again.text).toBe(false);
      await a.releaseHold("before_old_wrap_removal");
      await rejecting;
      const state = await settle(p, "(e)", ["private", "published"]);
      expect(state, "PF is committed as pending with target S-fin").toBe("pending");
      expect((await a.inspect(p.itemId)).fields["target_scope_id"]).toBe(w.scope("S-fin"));
    }, 300_000);

    const alerts = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
    /** (g): `read` is held after it read PF's row; `change` moves PF; once the wrap of the state it read is gone, the read is let finish. */
    const heldRead = async (p: Proposed, was: "private" | "pending", read: () => Promise<ToolResult>, change: () => Promise<unknown>): Promise<ToolResult> => {
      const dek = (await a.sql("item", `select dek_id from item_versions where id = '${p.versionId}'`)).trim();
      const wraps = async (): Promise<number> => Number((await a.sql("keyring", `select count(*) from item_data_keys where dek_id = '${dek}' and status_class = '${was}'`)).trim());
      expect(await wraps(), `control: PF has a wrap for ${was}`).toBe(1);
      const before = await alerts();
      await a.faultTransition({ step: "read_before_wrap_lookup", mode: "hold" });
      let settled = false;
      const reading = read().finally(() => {
        settled = true;
      });
      let released = false;
      try {
        await new Promise((r) => setTimeout(r, 2000));
        expect(settled, "the read is held at read_before_wrap_lookup: it has not answered yet").toBe(false);
        await change();
        expect(await wraps(), `the wrap for ${was} is removed`).toBe(0);
        await a.releaseHold("read_before_wrap_lookup");
        released = true;
        const got = await reading;
        expect(await lateAlerts(alerts), "no integrity alert is raised").toBe(before);
        return got;
      } finally {
        if (!released) {
          await a.clearFaults().catch(() => undefined);
          await reading.catch(() => undefined);
        }
      }
    };

    it("TC-CRYPT-032 (g1) PF is proposed between a read's row and its wrap: the get is NX-EQ, the search omits PF and returns the rest, no alert", async () => {
      // REQ-CRYPT-032 item 3, REQ-AUTHZ-043, REQ-RET-002
      const p = await propose(w, "alice", "S-fin");
      const rest = await w.call("alice", "claude", "brain_remember", { title: `Beside ${p.marker}`, content: `Beside ${p.marker}.` });
      expect(rest.isError, rest.text).toBe(false);
      const proposeAgain = async (): Promise<void> => {
        const r = await w.call("alice", "claude", "brain_propose", { item_id: p.itemId, target_scope_id: w.scope("S-fin") });
        expect(r.isError, r.text).toBe(false);
      };
      await withdraw(w, "alice", p);
      expect(idsWithMarker(await search(w, "alice", "claude", p.marker), p.marker).sort(), "control: the search finds both").toEqual([p.itemId, itemIdOf(rest)].sort());
      const got = await heldRead(p, "private", () => getItem(w, "alice", "claude", p.itemId), proposeAgain);
      expectNxEq(got, await getItem(w, "alice", "claude", randomId()), "alice's brain_get");
      await withdraw(w, "alice", p);
      const found = await heldRead(p, "private", () => search(w, "alice", "claude", p.marker), proposeAgain);
      expect(found.isError, found.text).toBe(false);
      expect(idsWithMarker(found, p.marker), "the search omits PF and returns the rest").toEqual([itemIdOf(rest)]);
      expect(await readable("alice", p), "a read after it finds PF as it now is").toBe(true);
    }, 300_000);

    it("TC-CRYPT-032 (g2) PF is withdrawn between carol's read of its row and its wrap: NX-EQ, no canary, no alert", async () => {
      // REQ-CRYPT-032 item 3, REQ-AUTHZ-043
      const p = await propose(w, "alice", "S-fin");
      expect(await readable("carol", p), "control: carol reads PF while it is pending").toBe(true);
      const got = await heldRead(p, "pending", () => getItem(w, "carol", "claude", p.itemId), () => withdraw(w, "alice", p));
      expectNxEq(got, await getItem(w, "carol", "claude", randomId()), "carol's brain_get");
      expect(got.text, "no canary of PF").not.toContain(p.marker);
      expect(await readable("alice", p), "alice reads it").toBe(true);
    }, 300_000);

    it("TC-CRYPT-032 (g3) control: with PF's current wrap gone and its row unchanged, alice's brain_get is NX-EQ and raises exactly one integrity alert", async () => {
      // REQ-CRYPT-032 item 3 (control of the snapshot race). Without this a server that suppressed every missing-wrap alert after a re-read would pass the suite. A version of
      // alice's own stands in for the fixture's PF so that the fixture stays readable for the cases after this one.
      const made = await w.call("alice", "claude", "brain_remember", { title: `G3 ${Date.now()}`, content: "Control for the snapshot race." });
      expect(made.isError, made.text).toBe(false);
      const itemId = itemIdOf(made);
      expect((await getItem(w, "alice", "claude", itemId)).isError, "control: alice reads it before the wrap is taken away").toBe(false);
      const dek = (await a.sql("item", `select dek_id from item_versions where id = '${String((await a.inspect(itemId)).fields["version_id"] ?? itemId)}'`)).trim();
      expect(dek, "the version has a data key").not.toBe("");
      const gone = await a.sql("keyring", `with d as (delete from item_data_keys where dek_id = '${dek}' returning 1) select count(*) from d`);
      expect(Number(gone.trim()), "the wrap was taken away by storage access").toBeGreaterThan(0);
      const before = await alerts();
      expectNxEq(await getItem(w, "alice", "claude", itemId), await getItem(w, "alice", "claude", randomId()), "alice's brain_get of the version with no wrap");
      await newAlerts(alerts, (n) => n > before);
      expect((await lateAlerts(alerts)) - before, "exactly one integrity alert for her first read").toBe(1);
    }, 120_000);

    it("TC-CRYPT-032 (f) a reject whose old wrap removal fails, a sweep pass held after its read, a propose in between", async () => {
      // REQ-CRYPT-032 item 4
      const p = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      await a.faultTransition({ step: "before_old_wrap_removal", mode: "error" });
      // The injected error may end the reject's request; a queue that does not list the version is a failure of the case, not that error.
      await rejectOnPage(b, p.marker).catch((e: unknown) => {
        if (/the queue does not list/.test(String(e))) throw e;
      });
      await a.tamper({ store: "keyring", versionId: p.versionId, wrapAgeSeconds: PAST_GRACE_SECONDS });
      await a.faultTransition({ step: "sweep_after_read", mode: "hold" });
      let swept = false;
      const sweeping = a.sweepOnce().finally(() => {
        swept = true;
      });
      let released = false;
      try {
        await new Promise((r) => setTimeout(r, 2000));
        expect(swept, "the sweep pass is held at sweep_after_read: it has not finished").toBe(false);
        const again = await w.call("alice", "claude", "brain_propose", { item_id: p.itemId, target_scope_id: w.scope("S-fin") });
        expect(again.isError, again.text).toBe(false);
        await a.releaseHold("sweep_after_read");
        released = true;
        await sweeping;
      } finally {
        // A failure above must not leave the sweep held: its request would stay open until a later case stops the server, and fail there unhandled.
        if (!released) {
          await a.releaseHold("sweep_after_read").catch(() => undefined);
          await sweeping.catch(() => undefined);
        }
      }
      const state = await settle(p, "(f)", ["private", "published"]);
      expect(state, "PF is committed as pending with target S-fin").toBe("pending");
      expect((await a.inspect(p.itemId)).fields["target_scope_id"]).toBe(w.scope("S-fin"));
    }, 300_000);
  });
}
