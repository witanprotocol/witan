// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-LEAK-085 (a group's name does not decide access) and TC-POIS-051 (the writer's sign-in name on the approval page comes from the sealed record), spec/security/
// conformance-cases.md; REQ-PRIN-007, 009, 026, REQ-AUTHZ-002, 043, REQ-CRYPT-124, 111 item 2, 002. Built-in directory mode, with storage access. Written from the spec text.
// Not built here: the admin page's list of groups and its mappings (slice 3), and the content-free integrity alert, which is read on the admin page.
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { grep } from "../grep.js";
import type { Browser } from "../pages.js";
import { confirmOnPage, propose, stateOf, stepUpAccepted, versionPage } from "./approval-support.js";
import { dirSupport } from "./dir-support.js";
import { canaryBody, expectNxEq, type World } from "./world.js";
import { fixtureSanity, getItem, randomId, search } from "./leak.js";
import { notBuilt } from "./support.js";

const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;

export function dirLeakCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const D = dirSupport(w);
  const sid = (label: string): string => w.scope(label);
  const groupOf = async (label: string): Promise<string> => (await a.sql("item", `select group_id from scope_groups where scope_id = ${lit(sid(label))}`)).trim();
  const sealedName = async (group: string): Promise<string> => (await a.sql("item", `select encode(sealed_name, 'hex') from groups where id = ${lit(group)}`)).trim();
  const setName = (group: string, hex: string): Promise<string> => a.sql("item", `update groups set sealed_name = decode(${lit(hex)}, 'hex') where id = ${lit(group)}`);
  const stewardSession = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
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
      expect(bobSearch.text, `${label}: bob's search shows no canary of F1`).not.toContain("CANARY-F1-");
      bodies.push(bobGet.text, bobSearch.text);
      // carol confirms a version alice proposed to S-fin.
      const p = await propose(w, "alice", "S-fin");
      const b = await stewardSession("carol");
      await confirmOnPage(b, p.marker);
      expect(await stateOf(w, p), `${label}: carol's confirm succeeds`).not.toBe("pending");
      // No name, ciphertext or hash of a group name appears in any tool result of the run.
      const names = ["G-fin", "G-sales", original.fin, original.sales];
      for (const text of bodies) expect(grep(Buffer.from(text), names), `${label}: no group name or sealed name in a tool result`).toEqual([]);
    };

    it("TC-LEAK-085 one byte of G-fin's sealed name changed: access and confirm are unchanged", { timeout: 900_000 }, async () => {
      await run("run 1 (one byte changed)", async (gFin, _gSales, original) => {
        const hex = original.fin;
        const mid = Math.floor(hex.length / 4) * 2;
        const flipped = hex.slice(0, mid) + (hex[mid] === "0" ? "1" : "0") + hex.slice(mid + 1);
        await setName(gFin, flipped);
      });
    });
    it("TC-LEAK-085 G-sales's sealed name copied into G-fin's row: access and confirm are unchanged", { timeout: 900_000 }, async () => {
      await run("run 2 (G-sales's name in G-fin's row)", async (gFin, _gSales, original) => {
        await setName(gFin, original.sales);
      });
    });
    notBuilt("TC-LEAK-085 admin page and alert", "dave's list of groups listing G-fin as unknown with its members and mapping unchanged, and the one content-free integrity alert per period, need the admin page (slice 3)");
    notBuilt("TC-LEAK-085 logs and audit records", "the Grep of every log line, audit record, notice and read log entry for a group name is part of TC-CRYPT-011 and TC-AUD-004 runs in this build; the tool results are checked here");
  });

  describe("TC-POIS-051 the writer's sign-in name on the approval page comes from the sealed record", () => {
    beforeAll(async () => {
      await w.ensure();
      w.forget();
    }, 240_000);

    it("TC-POIS-051 (a) the page shows alice's sign-in name; (b) after one byte of her record changed it shows the writer as unknown and no part of her name", { timeout: 900_000 }, async () => {
      const alice = await w.handle("alice");
      const mark = await a.markLogs();
      const w2 = await propose(w, "alice", "S-fin");
      const b = await stewardSession("carol");
      const first = await versionPage(b, w2.marker);
      expect(first, "(a) carol's queue lists W2").toBeDefined();
      expect(first?.page.text, "(a) the page shows alice's account name").toMatch(/\balice\b/i);
      expect(first?.page.text, "(a) labelled as the sign-in name").toMatch(/sign-in name|sign in name|login name/i);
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
        expect(page.text, "(b) the writer is shown as unknown").toMatch(/unknown/i);
        const rejected = await b2.submit(page, { action: /reject/ });
        expect(rejected.status, "(b) carol can still reject W2").toBeLessThan(400);
        expect(await stateOf(w, w2), "(b) W2 is rejected").not.toBe("pending");
      } finally {
        await D.stopped();
        await D.putBack(alice, row);
        await D.started();
        await D.dropCopy(row);
      }
      const logs = await a.logs(mark);
      expect(grep(Buffer.from(`${logs.server}\n${logs.database}`), ["alice-conformance-pw"]), "no password in the logs of the run").toEqual([]);
    });
    notBuilt("TC-POIS-051 alert", "the one content-free integrity alert per period of run (b) is read on the admin page (slice 3)");
  });
}
