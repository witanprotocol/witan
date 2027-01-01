// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-032 (a) to (g) (spec/security/crypto/conformance-cases.md; REQ-CRYPT-032 items 1 to 4, 122, REQ-SEC-029, 030; plan Task 17): interrupted and concurrent
// transitions leave the version readable. Needs clock control, storage access and the test-mode step faults of Task 16 (`after_new_wrap`, `after_state_commit`,
// `before_old_wrap_removal`, `sweep_after_read`, `read_before_wrap_lookup`; modes `error`, `exit`, `hold`). The harness realises "advance the clock past the grace" by ageing the wraps of the
// data key (`wrapAgeSeconds`), then runs one sweep pass through `sweepOnce`. Each run proposes its own version, so no run depends on another's leftovers.
// TC-CRYPT-023 (a), (d) and (b) are here too, because they need carol's page session: the read audit, read with `witan read-audit` in the server's container.
// TC-CRYPT-033 (a) to (c) change `account_records` by storage access and need the table layout of the server branch: they are written after the merge (Task 17 step 3).
import { createHash } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, beforeEach } from "vitest";
import { nextPageHref } from "../admin-driver.js";
import type { Browser } from "../pages.js";
import { propose, queueLists, rejectOnPage, stateOf, stepUpAccepted, versionPage, withdraw, type Proposed } from "./approval-support.js";
import { canary } from "../fixture.js";
import { grep } from "../grep.js";
import { fixtureSanity, getItem, idsWithMarker, itemIdOf, randomId, search } from "./leak.js";
import { lateAlerts, newAlerts, notBuilt } from "./support.js";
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

  describe("TC-CRYPT-023 the read audit", () => {
    interface ReadLine {
      record_id: string;
      damaged?: boolean;
      time: string;
      person: string;
      agent: string | null;
      client_id?: string;
      session: string;
      versions: { id: string; shown: string }[];
      day: string;
      key_id: string;
    }
    const command = async (...args: string[]): Promise<{ code: number; text: string; lines: ReadLine[] }> => {
      const r = await a.operator("witan", ["read-audit", ...args]);
      const parsed = (l: string): ReadLine => {
        try {
          return JSON.parse(l) as ReadLine;
        } catch (e) {
          throw new Error(`witan read-audit wrote a line that is not JSON; exit code ${String(r.code)}, ${String(Buffer.byteLength(r.stdout))} bytes on stdout`, { cause: e });
        }
      };
      return { code: r.code, text: r.stdout, lines: r.stdout.split("\n").filter((l) => l !== "").map(parsed) };
    };
    /** The two records of run (a), for run (b). */
    let kept: { ids: string[]; keyIds: string[] } | undefined;
    const DAY = 24 * 3600_000;
    const dayText = (d: Date): string => d.toISOString().slice(0, 10);

    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await a.clearFaults();
      await a.resetTime();
      w.forget();
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-CRYPT-023 (a) one sealed record for each request that opened a version, read only by the local operator; a changed row is damaged; without a record nothing is given out", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-073, 074, 131, REQ-AUTHZ-043, REQ-AUD-070
      await w.quiesceReads(600);
      const [carol, bob] = [await w.handle("carol"), await w.handle("bob")];
      const f1 = w.items["F1"]!.versionId;
      const pf = await propose(w, "alice", "S-fin");
      const b = await session("carol");
      const known = new Set((await command()).lines.map((l) => l.record_id));

      expect((await getItem(w, "carol", "claude", w.id("F1"))).isError).toBe(false);
      const page = (await versionPage(b, pf.marker))?.page;
      expect(page?.text, "carol opens the page of PF").toContain(`Body ${pf.marker}`);

      const mark = Number((await a.sql("item", "select coalesce(max(seq), 0) from audit_records")).trim());
      const read = await command();
      expect(read.code).toBe(0);
      expect((await a.sql("item", `select action || ' ' || actor_kind from audit_records where seq > ${mark}`)).trim(), "reading the records wrote one audit record").toBe("read_audit.read local_operator");
      const added = read.lines.filter((l) => !known.has(l.record_id));
      const first = added.filter((l) => l.versions.some((v) => v.id === f1));
      const second = added.filter((l) => l.versions.some((v) => v.id === pf.versionId && v.shown === "content"));
      expect([first.length, second.length], "one record for each request").toEqual([1, 1]);
      const [get, view] = [first[0]!, second[0]!];
      expect(get).toMatchObject({ person: carol, agent: expect.stringMatching(/^ag_/), client_id: w.client("claude").clientId, versions: [{ id: f1, shown: "content" }] });
      expect(view).toMatchObject({ person: carol, agent: null, versions: [{ id: pf.versionId, shown: "content" }] });
      expect(added.filter((l) => l.versions.some((v) => v.id === pf.versionId && v.shown === "title")).every((l) => l.agent === null && l.session === view.session), "the queue showed titles, under the same page session").toBe(true);
      expect((await a.sql("item", `select count(*) from page_sessions where id::text = '${view.session}'`)).trim(), "the page session is named by its record ID").toBe("1");
      for (const l of [get, view]) expect(Math.abs(Date.parse(l.time) - a.serverNow().getTime())).toBeLessThan(5 * 60_000);

      // No title, content, name, cookie value or its hash in any record.
      const cookies = (b.jar.header() ?? "").split("; ").map((c) => c.slice(c.indexOf("=") + 1)).filter((v) => v.length >= 16);
      expect(cookies.length, "control: the browser holds a session cookie").toBeGreaterThan(0);
      const hashes = cookies.flatMap((c) => [createHash("sha256").update(c).digest(), createHash("sha256").update(Buffer.from(c, "base64url")).digest()]);
      expect(grep(Buffer.from(read.text), [pf.marker, canary("F1").title, canary("F1").body, ...cookies, ...hashes]), "nothing of a note, a name or a cookie").toEqual([]);

      // The stored rows: four clear fields, a day without a time of day, and nothing else readable.
      const ids = [get.record_id, view.record_id].map((x) => `'${x}'`).join(", ");
      const stored = await a.sql("item", `select row_to_json(r)::text from read_audit r where record_id in (${ids})`);
      // The sealed sizes of any two rows are equal or 1,024 bytes or more apart, so a size says little of what a record holds.
      const sizes = (await a.sql("item", "select distinct length(sealed) from read_audit order by 1")).trim().split("\n").map(Number);
      expect(sizes.slice(1).filter((n, i) => n - sizes[i]! < 1024), `sealed lengths ${sizes.join(", ")}`).toEqual([]);
      for (const line of stored.trim().split("\n")) {
        const row = JSON.parse(line) as Record<string, string>;
        expect(Object.keys(row).sort()).toEqual(["day", "key_id", "person_handle", "record_id", "sealed"]);
        expect(row["day"]).toMatch(/^\d{4}-\d\d-\d\d$/);
      }
      expect(grep(Buffer.from(stored), [f1, pf.versionId, w.client("claude").clientId, get.agent as string, get.session, view.session]), "no version ID, agent or session unencrypted").toEqual([]);

      // Without its own audit record the command writes nothing.
      const clear = await a.operatorFault("audit_append");
      try {
        const refused = await command();
        expect([refused.code, refused.text]).toEqual([1, ""]);
      } finally {
        await clear();
      }

      // A changed handle and a changed day: both rows are damaged, also when the command is limited to carol or to a range that ends before both days.
      await a.sql("item", `update read_audit set person_handle = '${bob}' where record_id = '${get.record_id}'`);
      await a.sql("item", `update read_audit set day = day - 1 where record_id = '${view.record_id}'`);
      const midnight = (day: string, plus = 0): string => `${dayText(new Date(Date.parse(`${day}T00:00:00Z`) + plus * DAY))}T00:00:00Z`;
      const range = ["--from", midnight(view.day, -1), "--to", midnight(view.day, 2)];
      // The changed row now holds the day before `view.day`; the range ends where the earlier of the two stored days begins.
      const before = ["--to", [midnight(get.day), midnight(view.day, -1)].sort()[0]!];
      const bothDamaged = async (args: string[], label: string): Promise<void> => {
        const r = await command(...args);
        expect(r.code, label).toBe(1);
        const damaged = r.lines.filter((l) => l.damaged);
        expect(damaged.map((l) => l.record_id), `${label}: both rows`).toEqual(expect.arrayContaining([get.record_id, view.record_id]));
        for (const l of damaged) {
          expect(Object.keys(l).filter((k) => /person|handle|day/.test(k)), `${label}: no handle and no day on a damaged row`).toEqual([]);
          for (const hidden of [bob, carol, view.day, midnight(view.day, -1).slice(0, 10)]) expect(JSON.stringify(l), label).not.toContain(hidden);
        }
        expect(r.lines.filter((l) => !l.damaged && l.person === bob && !known.has(l.record_id)), `${label}: no read of F1 or PF for bob`).toEqual([]);
      };
      await bothDamaged(range, "both days");
      await bothDamaged([...range, "--person", carol], "limited to carol");
      await bothDamaged(before, "a range that ends before both days");

      // Each of the three runs told the admins, once, and named nothing; the runs before a row was damaged told them nothing.
      const told = async (): Promise<string> => (await a.sql("item", "select kind || ' ' || subject_type || ' ' || coalesce(subject, '-') || ' ' || coalesce(operator_ref, '-') || ' ' || sum(occurrences) from integrity_alerts where kind = 'read_audit' group by kind, subject_type, subject, operator_ref")).trim();
      expect(await told()).toBe("read_audit none - - 3");

      // With the alert store refusing every write, the command still reports both rows.
      const restore = await a.operatorFault("integrity_alerts");
      try {
        await bothDamaged(range, "with the alert store failing");
      } finally {
        await restore();
      }
      expect(await told(), "control: the fault held, no alert was written").toBe("read_audit none - - 3");

      // Every write to the read audit fails: no title, no content, and the tool answers unavailable.
      const pageUrl = page!.url;
      await a.fault({ target: "read_audit_write", mode: "error" });
      try {
        const got = await getItem(w, "carol", "claude", w.id("F1"));
        expect(w.code(got)).toBe("unavailable");
        expect(got.captured.body).not.toContain(canary("F1").title);
        const under = await b.get(pageUrl);
        expect(under.status).toBe(503);
        expect(under.html).not.toContain(pf.marker);
      } finally {
        await a.clearFaults();
      }
      expect((await b.get(pageUrl)).text, "control: with the fault cleared the page shows the version").toContain(pf.marker);
      kept = { ids: [get.record_id, view.record_id], keyIds: [get.key_id, view.key_id] };
    });

    // After (a), which counts its alerts exactly, and before (b), which destroys the period key of this week. The two rows (a) changed stay damaged, so the
    // command exits 1 throughout and the records of this run are picked by their IDs.
    it("TC-CRYPT-023 (d) a period key that does not open: reads go on with one alert, and the repaired key opens its record again", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-074, 130, 131
      const carol = await w.handle("carol");
      const f1 = w.items["F1"]!.versionId;
      const readF1 = async (): Promise<void> => {
        const got = await getItem(w, "carol", "claude", w.id("F1"));
        expect(got.isError, got.text).toBe(false);
        expect(got.text).toContain(canary("F1").body);
      };
      /** carol's records of F1 that are not in `known`. */
      const news = async (known: Set<string>): Promise<ReadLine[]> => (await command()).lines.filter((l) => !known.has(l.record_id) && l.person === carol && l.versions.some((v) => v.id === f1));
      const ids = async (): Promise<Set<string>> => new Set((await command()).lines.map((l) => l.record_id));

      const known = await ids();
      await readF1();
      const firsts = await news(known);
      expect(firsts.length, "one record for the first read").toBe(1);
      const first = firsts[0]!;
      const where = `where key_id = '${first.key_id}'`;
      expect((await a.sql("keyring", `select count(*) from read_audit_period_keys where week = (select week from read_audit_period_keys ${where})`)).trim(), "control: the week has one period key").toBe("1");
      const wrapped = (await a.sql("keyring", `select encode(wrapped, 'hex') from read_audit_period_keys ${where}`)).trim();
      const seen = await ids();
      const alerts = async (): Promise<[number, number]> => {
        const r = await a.sql("item", "select coalesce(sum(occurrences), 0) || ' ' || coalesce(sum(occurrences) filter (where kind = 'read_audit' and subject_type = 'none' and subject is null and operator_ref is null), 0) from integrity_alerts");
        return r.trim().split(" ").map(Number) as [number, number];
      };

      await a.sql("keyring", `update read_audit_period_keys set wrapped = set_byte(wrapped, length(wrapped) - 1, get_byte(wrapped, length(wrapped) - 1) # 1) ${where}`);
      try {
        await afterRestart();
        const [all, ours] = await alerts();
        await readF1();
        await readF1();
        // The server does not wait for the write of an alert.
        await expect.poll(async () => (await alerts())[1], { timeout: 10_000 }).toBeGreaterThan(ours);
        expect(await lateAlerts(alerts), "the two reads raised one alert, with no subject").toEqual([all + 1, ours + 1]);
        const during = await command();
        expect(during.code).toBe(1);
        expect(during.lines.find((l) => l.record_id === first.record_id)?.damaged, "the first record is reported as damaged").toBe(true);
        expect((await news(seen)).length, "both new records open").toBe(2);
      } finally {
        await a.sql("keyring", `update read_audit_period_keys set wrapped = decode('${wrapped}', 'hex') ${where}`);
      }
      const all = await news(known);
      expect(all.map((l) => l.record_id), "with the byte put back the command shows all three records").toContain(first.record_id);
      expect([all.length, all.filter((l) => l.damaged).length]).toEqual([3, 0]);
    });

    // After (a) and (d), which count every record and alert; the rows (a) damaged stay, so the command's exit code is theirs.
    it("TC-CRYPT-023 (a) brain pages: hana's scope list and note page are one record each, titles and content told apart; without a record neither is shown", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-073, 074, 131; REQ-BRAIN-012
      await w.quiesceReads(600);
      const hana = await w.handle("hana");
      const f1 = w.items["F1"]!.versionId;
      const b = await session("hana");
      const list = `/brain/scopes/${w.scope("S-fin")}`;
      const known = new Set((await command()).lines.map((l) => l.record_id));
      // The list shows the newest 25 first: F1 may stand on a later page, and each page is a record of its own.
      const pages = [await b.get(list)];
      for (let next = nextPageHref(pages[0]!); next !== undefined && !pages.at(-1)!.html.includes(`/brain/notes/${f1}"`); next = nextPageHref(pages.at(-1)!)) pages.push(await b.get(next));
      expect(pages.at(-1)!.text, "the list shows F1's title").toContain(canary("F1").title);
      expect((await b.get(`/brain/notes/${f1}`)).text, "and its page its content").toContain(canary("F1").body);
      const read = await command();
      const added = read.lines.filter((l) => !known.has(l.record_id));
      expect(added.length, "one record for each request").toBe(pages.length + 1);
      for (const l of added) {
        expect(l).toMatchObject({ person: hana, agent: null });
        expect(Math.abs(Date.parse(l.time) - a.serverNow().getTime())).toBeLessThan(5 * 60_000);
      }
      expect(new Set(added.map((l) => l.session)).size, "under one page session").toBe(1);
      expect((await a.sql("item", `select count(*) from page_sessions where id::text = '${added[0]!.session}'`)).trim(), "named by its record ID").toBe("1");
      const content = added.filter((l) => l.versions.some((v) => v.shown === "content"));
      expect(content.map((l) => l.versions.filter((v) => v.shown === "content").map((v) => v.id)), "one says that F1's content was shown, and no other content").toEqual([[f1]]);
      expect(added.filter((l) => !content.includes(l)).some((l) => l.versions.some((v) => v.id === f1 && v.shown === "title")), "one that only its title was").toBe(true);
      const cookies = (b.jar.header() ?? "").split("; ").map((c) => c.slice(c.indexOf("=") + 1)).filter((v) => v.length >= 16);
      const hashes = cookies.flatMap((c) => [createHash("sha256").update(c).digest(), createHash("sha256").update(Buffer.from(c, "base64url")).digest()]);
      expect(cookies.length, "control: the browser holds a session cookie").toBeGreaterThan(0);
      expect(grep(Buffer.from(JSON.stringify(added)), [canary("F1").title, canary("F1").body, ...cookies, ...hashes]), "nothing of a note or a cookie").toEqual([]);

      await a.fault({ target: "read_audit_write", mode: "error" });
      try {
        for (const path of [list, `/brain/notes/${f1}`]) {
          const under = await b.get(path);
          expect(under.status, `${path} without a record`).toBe(503);
          expect(under.html).not.toMatch(/CANARY-/);
        }
      } finally {
        await a.clearFaults();
      }
      expect((await b.get(`/brain/notes/${f1}`)).text, "control: with the fault cleared the page shows F1").toContain(canary("F1").body);
    });

    it("TC-CRYPT-023 (b) the records expire after 90 days and their period key a week later", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-073, 074. The seam runs the retention step at the date its clock shows.
      expect(kept, "run (a) left its two records").toBeDefined();
      const { ids, keyIds } = kept!;
      const rows = async (): Promise<string> => (await a.sql("item", `select count(*) from read_audit where record_id in (${ids.map((x) => `'${x}'`).join(", ")})`)).trim();
      const keys = async (): Promise<string> => (await a.sql("keyring", `select count(*) from read_audit_period_keys where key_id in (${keyIds.map((x) => `'${x}'`).join(", ")})`)).trim();
      expect([await rows(), await keys()], "control: before the expiry the records and their key are there").toEqual(["2", "1"]);
      const read = a.serverNow().getTime();
      try {
        await a.setClock(new Date(read + 91 * DAY));
        expect(await rows(), "at 91 days no record is left").toBe("0");
        expect((await command()).lines.filter((l) => ids.includes(l.record_id)), "and the command shows none").toEqual([]);
        await a.setClock(new Date(read + 98 * DAY));
        expect(await keys(), "at 98 days the period key is gone").toBe("0");
      } finally {
        await a.resetTime();
        w.forget();
      }
      // The jump destroyed the key of the present week too: the server made another, and what is read from here on opens.
      expect((await getItem(w, "carol", "claude", w.id("F1"))).isError).toBe(false);
      const after = await command();
      expect([after.code, after.lines.length]).toEqual([0, 1]);
    });

    notBuilt("TC-CRYPT-023 (c)", "the harness cannot load a backup into a deployment whose clock has moved 98 days plus the erasure bound; a server test covers a loaded record whose period key is gone");
  });
}
