// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-LEAK-085 (a group's name does not decide access) and TC-POIS-051 (the writer's sign-in name on the approval page comes from the sealed record), spec/security/
// conformance-cases.md; REQ-PRIN-007, 009, 026, REQ-AUTHZ-002, 043, REQ-CRYPT-124, 111 item 2, 002. Built-in directory mode, with storage access. Written from the spec text.
// TC-LEAK-085's list of groups, mappings and content-free integrity alert are read on the admin page (slice 3), because a seam group lookup could raise the alert itself.
// TC-POIS-051's alert is read from the integrity alert table.
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { grep, grepDirectory, withoutRandom } from "../grep.js";
import { directoryStrings } from "../fixture.js";
import type { Browser } from "../pages.js";
import { confirmOnPage, drainQueue, lastDrain, propose, stateOf, stepUpAccepted, versionPage } from "./approval-support.js";
import { adminSupport } from "./admin-support.js";
import { dirSupport } from "./dir-support.js";
import { canaryBody, expectNxEq, resultIds, type World } from "./world.js";
import { fixtureSanity, getItem, randomId, search } from "./leak.js";
import { alertRowLines, alertRowsText, newAlerts, newPageAlerts, notBuilt } from "./support.js";

const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;

export function dirLeakCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const D = dirSupport(w);
  const sid = (label: string): string => w.scope(label);
  const groupOf = async (label: string): Promise<string> => {
    const rows = (await a.sql("item", `select group_id from scope_groups where scope_id = ${lit(sid(label))}`)).trim().split("\n").filter((x) => x !== "");
    expect(rows, `control: exactly one group maps to ${label}`).toHaveLength(1);
    return rows[0] as string;
  };
  const sealedName = async (group: string): Promise<string> => (await a.sql("item", `select encode(sealed_name, 'hex') from groups where id = ${lit(group)}`)).trim();
  const setName = (group: string, hex: string): Promise<string> => a.sql("item", `update groups set sealed_name = decode(${lit(hex)}, 'hex') where id = ${lit(group)}`);
  const stewardSession = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };

  /**
   * A write records as observed sources every version returned to its writer within the window W, and the sources of every own private or pending version among them,
   * recursively (REQ-PROV-007, REQ-SEC-050). alice's search in `fixtureSanity` returns her own notes of earlier cases, among them proposals with a source in S-sales: a
   * proposal to S-fin then needs a declassification by a steward of S-sales before it reaches carol (REQ-SEC-036, 037), and the queue rightly does not list it (BP-47).
   * So each case moves alice's reads out of W after her last read and before she proposes: `quiesceReads` jumps the server clock forward two hours, and the test seam
   * re-times the read log on a forward jump (test-seam/clock-jump.ts), so every earlier read is older than W.
   */

  /**
   * The queue lists a proposal only once the server has computed its requirements (`proposals.requirements_computed_at`): wait for it, up to 30 s, and say what the server held
   * when it never came (the proposal row, the pending count of the scope, the clock as the harness knows it).
   */
  const queued = async (b: Browser, p: { marker: string; versionId: string }, label: string): Promise<void> => {
    for (let i = 0; i < 10; i++) {
      if ((await versionPage(b, p.marker)) !== undefined) return;
      await new Promise((r) => setTimeout(r, 3000));
    }
    const row = (await a.sql("item", `select p.state || ' computed=' || coalesce(p.requirements_computed_at::text, 'null') || ' status=' || v.status || ' target=' || coalesce(v.target_scope_id, '') from proposals p join item_versions v on v.id = p.version_id where p.version_id = ${lit(p.versionId)}`)).trim();
    const pending = (await a.sql("item", "select count(*) || ' pending, ' || count(*) filter (where p.requirements_computed_at is null) || ' with no computed requirements' from item_versions v left join proposals p on p.version_id = v.id where v.status = 'pending'")).trim();
    const vid = lit(p.versionId);
    const ready = (await a.sql("item", `select 'ready=' || witan_proposal_ready(v.id, v.target_scope_id) from item_versions v where v.id = ${vid}`)).trim();
    const held = (await a.sql("item", `select coalesce(string_agg(s.kind || ':' || x.status || ':' || coalesce(sc.kind, '?') || ':' || x.id, ' '), 'none') from version_sources s join item_versions x on x.id = s.source_version_id left join scopes sc on sc.id = x.scope_id join item_versions v on v.id = s.version_id where s.version_id = ${vid} and x.status = 'pending' and x.writer_handle <> v.writer_handle`)).trim();
    const sources = (await a.sql("item", `select coalesce(string_agg(kind || '=' || n, ' '), 'none') from (select kind, count(*) as n from version_sources where version_id = ${vid} group by kind) t`)).trim();
    const declass = (await a.sql("item", `select coalesce(string_agg(d.state || ':' || coalesce(sc.kind, '?'), ' '), 'none') from declassifications d left join scopes sc on sc.id = d.recorded_scope_id where d.proposal_version_id = ${vid}`)).trim();
    throw new Error(`${label}: the queue does not list ${p.marker} after 30 s (the proposal: ${row}; ${ready}; sources ${sources}; held by other writers' pending sources: ${held}; declassifications ${declass}; ${pending}; drain: ${lastDrain}; harness clock ${a.serverNow().toISOString()}, real ${new Date().toISOString()})`);
  };

  describe("TC-LEAK-085 a group's name does not decide access", () => {
    beforeAll(async () => {
      await w.ensure();
      await a.resetTime();
      w.forget();
      await fixtureSanity(w, "start");
    }, 240_000);
    let restore: (() => Promise<void>) | undefined;
    afterEach(async () => {
      if (restore) await restore();
      restore = undefined;
    }, 120_000);

    const run = async (label: string, change: (gFin: string, gSales: string, original: { fin: string; sales: string }) => Promise<void>): Promise<void> => {
      const gFin = await groupOf("S-fin");
      const gSales = await groupOf("S-sales");
      const original = { fin: await sealedName(gFin), sales: await sealedName(gSales) };
      expect(original.fin !== "" && original.sales !== "" && original.fin !== original.sales, "control: both groups have a sealed name").toBe(true);
      restore = async () => {
        await D.stopped();
        await setName(gFin, original.fin);
        await setName(gSales, original.sales);
        await D.started();
      };
      // The admin page before the change (slice 3): the rows of the groups and scopes lists, G-fin's members and the alerts page.
      const S = adminSupport(w);
      const rowsBefore = await S.listRows(await S.fresh("dave"));
      const membersOf = async (): Promise<string[]> => [...(await (await S.fresh("dave")).get(`/admin/groups/${gFin}`)).html.matchAll(/href="\/admin\/accounts\/([^"/?#]+)"/g)].map((x) => x[1] as string).sort();
      const membersBefore = await membersOf();
      const pageAlertsBefore = await S.pageAlerts();
      const logMark = await a.markLogs();
      const auditSeq = async (): Promise<number> => Number((await a.sql("item", "select coalesce(max(seq), 0) from audit_records")).trim());
      const auditMark = await auditSeq();
      await D.stopped();
      try {
        await change(gFin, gSales, original);
      } finally {
        await D.started();
      }
      const random = await getItem(w, "hana", "claude", randomId());
      const bodies: string[] = [];
      for (const user of ["hana", "carol"] as const) {
        const f1 = await getItem(w, user, "claude", w.id("F1"));
        expect(f1.isError, `${label}: ${user} reads F1 exactly as before`).toBe(false);
        expect(f1.text).toContain(canaryBody("F1"));
        const found = await search(w, user, "claude", "CANARY-F1-BODY");
        expect(found.text, `${label}: ${user} finds F1 by search`).toContain(w.id("F1"));
        bodies.push(f1.text, found.text);
      }
      const bobGet = await getItem(w, "bob", "claude", w.id("F1"));
      expectNxEq(bobGet, random, `${label}: bob gets NX-EQ(F1)`);
      const bobSearch = await search(w, "bob", "claude", "CANARY-F1-BODY");
      // The result echoes the query, which holds the canary words: what proves F1 is hidden is its id and its body, not those words.
      expect(resultIds(bobSearch), `${label}: bob's search does not find F1`).not.toContain(w.id("F1"));
      // (bob's own private note, written by TC-LEAK-016 or 018 earlier in the run, has the same title and body words: it is bob's, so the title does not decide; the scope does.)
      expect(bobSearch.text, `${label}: and lists nothing of S-fin`).not.toContain(sid("S-fin"));
      // Every result of bob's search is an item he can read himself: his own, or one of a scope he belongs to.
      for (const id of resultIds(bobSearch)) expect((await getItem(w, "bob", "claude", id)).isError, `${label}: bob reads result ${id} himself`).toBe(false);
      bodies.push(bobGet.text, bobSearch.text);
      // carol confirms a version alice proposed to S-fin.
      await w.quiesceReads(600); // alice's reads of earlier cases leave W (see above); before carol's session, which the clock jump would end
      const b = await stewardSession("carol");
      await drainQueue(b); // proposals earlier cases left pending would fill the queue (it lists 100) before this one
      const p = await propose(w, "alice", "S-fin");
      await queued(b, p, label);
      await confirmOnPage(b, p.marker);
      expect(await stateOf(w, p), `${label}: carol's confirm succeeds`).not.toBe("pending");
      // dave opens the list of groups and the mappings of S-fin: G-fin is listed as unknown, never left out, with its members and its mapping unchanged; one content-free alert.
      S.expectUnknownRows(label, rowsBefore, await S.listRows(await S.fresh("dave")), [`groups:${gFin}`], ["G-fin", "G-sales"]);
      expect(await membersOf(), `${label}: G-fin's page lists its members as before`).toEqual(membersBefore);
      expect(membersBefore.length, "control: G-fin's page lists members").toBeGreaterThan(0);
      const shown = await newPageAlerts(a, pageAlertsBefore);
      expect(shown, `${label}: dave sees the integrity alert on the admin page`).not.toBe(pageAlertsBefore);
      for (const n of ["G-fin", "G-sales"]) expect(shown.includes(n), `${label}: the page's alert names no group (${n})`).toBe(false);
      // No name, ciphertext (as bytes and as its hex) or hash of a group name appears in any tool result, log line, audit record or read log entry of the run.
      const short = ["G-fin", "G-sales"];
      const sealed = [original.fin, original.sales, Buffer.from(original.fin, "hex"), Buffer.from(original.sales, "hex")];
      const names = [...short, ...sealed];
      // The short names can stand in a random value by chance; the sealed ones cannot, so they are looked for everywhere.
      const inText = (text: string): string[] => [...grep(Buffer.from(withoutRandom(text)), short), ...grep(Buffer.from(text), sealed)];
      for (const text of bodies) expect(inText(text), `${label}: no group name or sealed name in a tool result`).toEqual([]);
      const logs = await a.logs(logMark);
      expect(grep(Buffer.from(`${logs.server}\n${logs.database}`, "utf8"), names), `${label}: no group name or sealed name in a log line of the run`).toEqual([]);
      const exported = await a.auditExport({ openDetails: true });
      expect(await auditSeq(), "control: the run wrote audit records").toBeGreaterThan(auditMark);
      expect(exported.exitCode, `control: the audit export ran (${exported.records.length} records of ${await auditSeq()}; ${JSON.stringify(exported.verify)})`).toBe(0);
      expect(inText(exported.text), `${label}: no group name or sealed name in an audit record`).toEqual([]);
      expect(grep((await a.dumps()).readLog, names), `${label}: no group name or sealed name in a read log entry`).toEqual([]);
    };

    it("TC-LEAK-085 one byte of G-fin's sealed name changed: access and confirm are unchanged, and the admin page lists G-fin as unknown with one alert", { timeout: 900_000 }, async () => {
      await run("run 1 (one byte changed)", async (gFin, _gSales, original) => {
        const hex = original.fin;
        const mid = Math.floor(hex.length / 4) * 2;
        const flipped = hex.slice(0, mid) + (hex[mid] === "0" ? "1" : "0") + hex.slice(mid + 1);
        await setName(gFin, flipped);
      });
    });
    it("TC-LEAK-085 G-sales's sealed name copied into G-fin's row: access and confirm are unchanged, and the admin page lists G-fin as unknown with one alert", { timeout: 900_000 }, async () => {
      await run("run 2 (G-sales's name in G-fin's row)", async (gFin, _gSales, original) => {
        await setName(gFin, original.sales);
      });
    });
    notBuilt("TC-LEAK-085 notices", "the Grep of every notice of the run for a group name: the run produces no notice the harness can read (REQ-SEC-081 item 6 notices are per person)");
  });

  describe("TC-POIS-051 the writer's sign-in name on the approval page comes from the sealed record", () => {
    beforeAll(async () => {
      await w.ensure();
      w.forget();
    }, 240_000);

    it("TC-POIS-051 (a) the page shows alice's sign-in name; (b) after one byte of her record changed it shows the writer as unknown and no part of her name", { timeout: 900_000 }, async () => {
      const alice = await w.handle("alice");
      const mark = await a.markLogs();
      const alertCount = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
      const alertsBefore = await alertCount();
      const rowsBefore = new Set(await alertRowLines(a));
      await w.quiesceReads(600); // W2 records no source from earlier cases (see above)
      await drainQueue(await stewardSession("carol")); // proposals earlier cases left pending would fill the queue (it lists 100) before this one
      const w2 = await propose(w, "alice", "S-fin");
      const b = await stewardSession("carol");
      await queued(b, w2, "(a)");
      const first = await versionPage(b, w2.marker);
      expect(first, "(a) carol's queue lists W2").toBeDefined();
      expect(first?.page.text, "(a) the page shows alice's account name").toMatch(/\balice\b/i);
      expect(first?.page.text, "(a) labelled as the sign-in name next to the writer").toMatch(/Written by \(sign-in name\)[^]{0,200}\balice\b/i);
      const row = await D.copyRow(alice);
      await D.stopped();
      try {
        await D.flipByte(alice);
      } finally {
        await D.started();
      }
      try {
        const b2 = await stewardSession("carol");
        const second = await versionPage(b2, w2.marker);
        expect(second, "(b) carol's queue still lists W2").toBeDefined();
        const page = (second as NonNullable<typeof second>).page;
        expect(page.text, "(b) no part of alice's account name").not.toMatch(/\balice\b/i);
        expect(page.text, "(b) the writer field of the page shows unknown").toMatch(/Written by\b[^]{0,40}unknown/i);
        expect((await newAlerts(alertCount, (n) => n > alertsBefore)) - alertsBefore, "(b) the integrity alert is raised").toBeGreaterThanOrEqual(1);
        const raised = await alertRowsText(a, [alice], rowsBefore);
        expect([...grep(Buffer.from(withoutRandom(raised.toString("utf8"))), ["alice"]), ...grep(raised, [alice, await w.handle("carol")])], "(b) and is content-free: no name, alice's handle only as the subject of her record's alert, and not the reader's (REQ-CRYPT-130 items 1 and 2)").toEqual([]);
        const rejected = await b2.submit(page, { action: /reject/ });
        expect(rejected.status, "(b) carol can still reject W2").toBeLessThan(400);
        expect(await stateOf(w, w2), "(b) W2 is rejected").not.toBe("pending");
      } finally {
        await D.stopped();
        await D.putBack(alice, row);
        await D.started();
        await D.dropCopy(row);
      }
      // Grep of every tool result, log line, audit record and read log entry of the run for alice's account name and her password.
      const logs = await a.logs(mark);
      const dir = directoryStrings(["alice"], []);
      const exported = await a.auditExport({ openDetails: true });
      expect(exported.exitCode, `control: the audit export ran to the end (${exported.records.length} records; ${JSON.stringify(exported.verify)})`).toBe(0);
      for (const [label, target] of [["the logs", Buffer.from(`${logs.server}\n${logs.database}`)], ["the audit export", Buffer.from(exported.text)], ["the read log", (await a.dumps()).readLog], ["the result of the proposal", Buffer.from(w2.text)]] as const) {
        expect(grep(target, ["alice-conformance-pw"]), `no password in ${label} of the run`).toEqual([]);
        expect(grepDirectory(target, dir), `no account name of alice in ${label} of the run`).toEqual([]);
      }
    });
    notBuilt("TC-POIS-051 (c)", "not written yet: the run in which dave sets the display name Alice Smith and the queue and the page show it with the sign-in name");
    notBuilt("TC-POIS-051 notices", "the Grep of every notice of the run: the run produces no notice the harness can read");
  });
}
