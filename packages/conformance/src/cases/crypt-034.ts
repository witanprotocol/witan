// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-034 (account names are found without a plaintext name) and the group name runs of TC-CRYPT-007 (spec/security/crypto/conformance-cases.md); REQ-CRYPT-111
// items 1 to 3, REQ-CRYPT-124, REQ-PRIN-027. Built-in directory mode, with storage access. Written from the spec text and the plan's table names only. The harness cannot
// compute a `builtin-name` MAC (the lookup key is in the key service), so the orphan runs make the entry through the server's own account creation and then move it in
// the keyring. Not built here: first-run setup and the admin page as paths that create accounts (they need a fresh deployment and slice 3), the content-free integrity
// alert, and the display of a failed name on the admin page. Run (d)'s grace is the one the server documents (`WITAN_CONFORMANCE_ORPHAN_GRACE_SECONDS`, default 86400).
import { randomBytes } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";
import { directoryStrings, keyForm } from "../fixture.js";
import { grep, grepDirectory } from "../grep.js";
import { uniq } from "./approval-support.js";
import { dirSupport } from "./dir-support.js";
import { getItem, randomId } from "./leak.js";
import { notBuilt } from "./support.js";
import { expectNxEq, type World } from "./world.js";

const GRACE_MS = Number(process.env["WITAN_CONFORMANCE_ORPHAN_GRACE_SECONDS"] ?? "86400") * 1000;
const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;

export function crypt034Cases(w: World): void {
  const a = w.adapter;
  const D = dirSupport(w);
  /** A run's tag, appended to every name so the cases do not collide with an earlier run on the same deployment (the equivalences are unchanged by a shared suffix). */
  const sfx = randomBytes(2).toString("hex");
  const created: string[] = [];
  const countAccounts = async (): Promise<number> => Number((await a.sql("item", "select count(*) from account_records")).trim());
  /** Tries the creation; true when the server accepted it. */
  const tryCreate = async (username: string): Promise<boolean> => {
    try {
      await a.addUser({ username, password: D.pwOf("scratch"), groups: [] });
      created.push(username);
      return true;
    } catch {
      return false;
    }
  };
  const state = async (): Promise<{ accounts: number; entries: number; item: string }> => {
    const d = await a.dumps();
    return { accounts: await countAccounts(), entries: await D.entryCount(), item: d.itemStore.toString("latin1") };
  };

  describe("TC-CRYPT-034 account names are found without a plaintext name", () => {
    beforeAll(async () => {
      await w.ensure();
    });

    it("TC-CRYPT-034 (a) collisions: names with the same key form are refused and nothing is written", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-111 item 2, REQ-PRIN-027: the pairs of the spec, each after its first account (the test seam's creation uses the same path as the others).
      const pairs: [string, string[]][] = [
        [`Erin${sfx}`, [`ERIN${sfx}`]],
        [`josé${sfx}`, [`JOSÉ${sfx}`, `josé${sfx}`]],
        [`ΐ${sfx}`, [`Ϊ́${sfx}`]],
        [`Straße${sfx}`, [`STRASSE${sfx}`]],
      ];
      for (const [first, others] of pairs) {
        expect(await tryCreate(first), `control: ${JSON.stringify(first)} is created`).toBe(true);
        const before = await state();
        for (const other of others) {
          expect(keyForm(other), `control: ${JSON.stringify(other)} has the key form of ${JSON.stringify(first)}`).toBe(keyForm(first));
          expect(await tryCreate(other), `${JSON.stringify(other)} is refused`).toBe(false);
        }
        const after = await state();
        expect(after.accounts, "no record row was written").toBe(before.accounts);
        expect(after.entries, "the keyring gained no entry").toBe(before.entries);
        expect(after.item === before.item, "a logical dump of the item store is unchanged").toBe(true);
      }
    });

    it("TC-CRYPT-034 (b) refused characters: each is refused and nothing is written, and a plain name is accepted", { timeout: 300_000 }, async () => {
      const refused: [string, string][] = [
        ["U+0007", `a\u0007${sfx}`],
        ["U+202E", `a‮${sfx}`],
        ["U+200B", `a​${sfx}`],
        ["an unassigned code point", `a͸${sfx}`],
        ["a leading space", ` a${sfx}`],
        ["a trailing space", `a${sfx} `],
        ["a space inside", `a ${sfx}`],
        ["the fullwidth letters", `ｅｒｉｃ${sfx}`],
        ["e and U+2122", `e™${sfx}`],
      ];
      const before = await state();
      for (const [what, name] of refused) expect(await tryCreate(name), `${what} is refused`).toBe(false);
      const after = await state();
      expect(after.accounts, "no record row was written").toBe(before.accounts);
      expect(after.entries, "the keyring gained no entry").toBe(before.entries);
      expect(after.item === before.item, "a logical dump of the item store is unchanged").toBe(true);
      expect(await tryCreate(`erin.o_ne-1@x${sfx}`), "a name of ASCII letters, digits and . - _ @ is accepted").toBe(true);
    });

    it("TC-CRYPT-034 (c) entries: one entry per account, no name in either store, no unique name constraint, no counter row holds an entry", { timeout: 600_000 }, async () => {
      expect(await D.entryCount(), "the number of builtin-name entries equals the number of accounts").toBe(await countAccounts());
      const names = [...created, "alice", "bob", "carol", "dave", "erin", "frank", "hana"];
      const dumps = await a.dumps({ physical: true });
      const dir = directoryStrings(names, ["G-fin", "G-sales"]);
      expect(grepDirectory(dumps.itemStore, dir), "the logical dump of the item store holds no account name").toEqual([]);
      expect(grepDirectory(dumps.keyring, dir), "the logical dump of the keyring holds no account name").toEqual([]);
      expect(grepDirectory(dumps.physical ?? Buffer.alloc(0), dir, { binary: true }), "a physical copy holds no account name").toEqual([]);
      const unique = (await a.sql("item", "select indexdef from pg_indexes where schemaname = 'public' and indexdef ilike '%unique%' and indexdef ~* '\\m(user|account|person|group)?_?name\\M'")).trim();
      expect(unique, "no unique index on a name column").toBe("");
      const constraints = (await a.sql("item", "select conrelid::regclass || ' ' || pg_get_constraintdef(oid) from pg_constraint where contype in ('u','p') and pg_get_constraintdef(oid) ~* '\\m(user|account|person|group)?_?name\\M'")).trim();
      expect(constraints, "no unique constraint on a name column").toBe("");
      // Counters of an unknown name: failed sign-ins as quinn, then create quinn; no counter row holds quinn's entry.
      const quinn = `quinn${sfx}`;
      for (let i = 0; i < 3; i++) await a.accounts.signIn(quinn, { username: quinn, password: `wrong-${uniq("q")}`, factor: "none" });
      expect(await tryCreate(quinn), "quinn is created").toBe(true);
      const entry = await D.entryOf(await w.handle(quinn));
      expect(entry, "control: quinn has an entry").toMatch(/^[0-9a-f]{64}$/);
      const after = await a.dumps();
      const outsideEntryTable = (s: Buffer): Buffer => Buffer.from(s.toString("latin1").split("\n").filter((l) => !/builtin_lookup/.test(l)).join("\n"), "latin1");
      for (const [label, store] of [["the item store", after.itemStore], ["the keyring outside its entry table", outsideEntryTable(after.keyring)]] as const) {
        expect(grep(store, [Buffer.from(entry, "hex")]), `${label} holds no counter row with quinn's entry value`).toEqual([]);
      }
    });

    it("TC-CRYPT-034 (d) orphan entries: one with no record is removed after the grace and not before; one for another person's record stays", { timeout: 900_000 }, async () => {
      // The entry of a name is made by the server's own creation; it is then moved with the owner credentials (the harness cannot compute a MAC).
      const oscar = `oscar${sfx}`;
      expect(await tryCreate(oscar)).toBe(true);
      const oscarEntry = await D.entryOf(await w.handle(oscar));
      expect(oscarEntry, "control: oscar has an entry").toMatch(/^[0-9a-f]{64}$/);
      const olga = `olga${sfx}`;
      expect(await tryCreate(olga)).toBe(true);
      const olgaHandle = await w.handle(olga);
      const olgaEntry = await D.entryOf(olgaHandle);
      const carol = await w.handle("carol");
      // oscar's account is removed and its entry maps to a random handle with no account and no record.
      const orphan = `hndl_orphan_${randomBytes(8).toString("hex")}`;
      await a.deleteUser(oscar);
      await a.sql("keyring", `delete from builtin_lookup where mac = decode(${lit(oscarEntry)}, 'hex'); insert into builtin_lookup (mac, person_handle, created_at) values (decode(${lit(oscarEntry)}, 'hex'), ${lit(orphan)}, now())`);
      await D.pointEntry(olgaEntry, carol);
      const attempt = async (): Promise<void> => {
        await a.accounts.signIn(oscar, { username: oscar, password: "wrong-orphan", factor: "none" });
        await a.accounts.signIn(olga, { username: olga, password: D.pwOf("scratch"), factor: "none" });
      };
      const has = async (mac: string): Promise<boolean> => Number((await a.sql("keyring", `select count(*) from builtin_lookup where mac = decode(${lit(mac)}, 'hex')`)).trim()) === 1;
      await D.jump(GRACE_MS - 120_000);
      await attempt();
      await D.stopped();
      await D.started();
      expect(await has(oscarEntry), "the orphan entry is still there before the grace has passed").toBe(true);
      await D.jump(240_000);
      await attempt();
      await D.stopped();
      await D.started();
      expect(await has(oscarEntry), "the orphan entry is removed after the grace").toBe(false);
      expect(await tryCreate(oscar), "afterwards an account named oscar can be created").toBe(true);
      expect(await has(olgaEntry), "the entry that maps to carol's record is not removed").toBe(true);
      const asOlga = await a.accounts.signIn(olga, { username: olga, password: D.pwOf("scratch") });
      D.expectSameResponse(asOlga.page, await D.unknownName(olga, D.pwOf("scratch")), "a sign-in as olga gets the response for an unknown account name");
      await D.pointEntry(olgaEntry, olgaHandle);
    });

    notBuilt("TC-CRYPT-034 (a) first-run setup and the admin page", "the paths of first-run setup on a fresh deployment (Straße as the first account) and the admin page need a fresh deployment and slice 3; this build runs the test seam path");
  });

  describe("TC-CRYPT-007 group name runs: a moved group or scope name fails to open and changes no decision", () => {
    const sid = (label: string): string => w.scope(label);
    const groupOf = async (label: string): Promise<string> => (await a.sql("item", `select group_id from scope_groups where scope_id = ${lit(sid(label))}`)).trim();
    const sealedOf = async (table: "groups" | "scopes", key: string): Promise<string> => (await a.sql("item", `select encode(sealed_name, 'hex') from ${table} where id = ${lit(key)}`)).trim();
    const setSealed = (table: "groups" | "scopes", key: string, hex: string): Promise<string> => a.sql("item", `update ${table} set sealed_name = decode(${lit(hex)}, 'hex') where id = ${lit(key)}`);
    const mapping = async (): Promise<string> => (await a.sql("item", "select scope_id || ':' || group_id from scope_groups order by 1")).trim();
    const memberCount = async (): Promise<string> => (await a.sql("item", "select count(*) from persons")).trim();

    it("TC-CRYPT-007 group runs: G-sales's name in G-fin's row; then G-fin's name in S-fin's row and S-sales's name in G-sales's row", { timeout: 900_000 }, async () => {
      await w.ensure();
      const gFin = await groupOf("S-fin");
      const gSales = await groupOf("S-sales");
      expect(Boolean(gFin) && Boolean(gSales) && gFin !== gSales, "control: the two groups are mapped to the two scopes").toBe(true);
      const original = { gFin: await sealedOf("groups", gFin), gSales: await sealedOf("groups", gSales), sFin: await sealedOf("scopes", sid("S-fin")), sSales: await sealedOf("scopes", sid("S-sales")) };
      const before = { mapping: await mapping(), members: await memberCount() };
      const reads = async (label: string, scopeNameFails: boolean): Promise<void> => {
        const random = await getItem(w, "hana", "claude", randomId());
        for (const user of ["hana", "carol"] as const) {
          const f1 = await getItem(w, user, "claude", w.id("F1"));
          if (scopeNameFails) expectNxEq(f1, random, `${label}: ${user} gets not_found for an item of a scope whose name fails to open (REQ-AUTHZ-043), as for an unused ID`);
          else {
            expect(f1.isError, `${label}: ${user} reads F1 as before`).toBe(false);
            expect(f1.text).toContain("CANARY-F1-BODY");
          }
        }
        expectNxEq(await getItem(w, "bob", "claude", w.id("F1")), random, `${label}: bob gets NX-EQ(F1)`);
        expect(await mapping(), `${label}: the mappings are unchanged`).toBe(before.mapping);
        expect(await memberCount(), `${label}: the accounts are unchanged`).toBe(before.members);
        const body = (await getItem(w, "hana", "claude", w.id("F1"))).text;
        for (const hex of [original.gFin, original.gSales, original.sFin, original.sSales]) expect(body, `${label}: no sealed name in a response`).not.toContain(hex);
      };
      const putOriginals = async (): Promise<void> => {
        await setSealed("groups", gFin, original.gFin);
        await setSealed("groups", gSales, original.gSales);
        await setSealed("scopes", sid("S-fin"), original.sFin);
        await setSealed("scopes", sid("S-sales"), original.sSales);
      };
      const moved = async (changes: ["groups" | "scopes", string, string][], label: string, scopeNameFails: boolean): Promise<void> => {
        await D.stopped();
        try {
          for (const [table, key, hex] of changes) await setSealed(table, key, hex);
        } finally {
          await D.started();
        }
        try {
          await reads(label, scopeNameFails);
        } finally {
          await D.stopped();
          await putOriginals();
          await D.started();
        }
      };
      await moved([["groups", gFin, original.gSales]], "run 1 (G-sales's name in G-fin's row)", false);
      await moved(
        [
          ["scopes", sid("S-fin"), original.gFin],
          ["groups", gSales, original.sSales],
        ],
        "run 2 (G-fin's name in S-fin's row, S-sales's name in G-sales's row)",
        true,
      );
      await reads("after the names are put back", false);
    });
    notBuilt("TC-CRYPT-007 group runs alert", "the one content-free integrity alert per period is read on the admin page (slice 3)");
    notBuilt("TC-CRYPT-007 group runs display", "a moved name shown as unknown wherever it is shown needs the admin page (slice 3)");
  });
}
