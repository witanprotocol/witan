// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-034 (account names are found without a plaintext name) and the group name runs of TC-CRYPT-007 (spec/security/crypto/conformance-cases.md); REQ-CRYPT-111
// items 1 to 3, REQ-CRYPT-124, REQ-PRIN-027. Built-in directory mode, with storage access. Written from the spec text and the plan's table names only. The harness cannot
// compute a `builtin-name` MAC (the lookup key is in the key service), so the orphan runs make the entry through the server's own account creation and then move it in
// the keyring. Not built here: first-run setup and the admin page as paths that create accounts (they need a fresh deployment and slice 3), the content-free integrity
// alert, and the display of a failed name on the admin page. Run (d)'s grace is the one the server documents (`WITAN_CONFORMANCE_ORPHAN_GRACE_SECONDS`, default 900,
// plan decision 3), compared on the keyring's own clock: entries are aged with owner SQL, never by the seam clock. Grep limits of this file (spec section 1, short strings):
// a name under 8 bytes counts as a whole stored value only; the seam and setup paths carry names of 8 bytes or more (the scratch names with a run suffix, the setup admin), the
// fixture seed path carries short names only.
import { randomBytes } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";
import { directoryStrings, keyForm } from "../fixture.js";
import { binaryControl, grep, grepDirectory } from "../grep.js";
import { uniq } from "./approval-support.js";
import { dirSupport } from "./dir-support.js";
import { getItem, randomId, search } from "./leak.js";
import { notBuilt } from "./support.js";
import { canaryBody, expectNxEq, type World } from "./world.js";

const GRACE_S = Number(process.env["WITAN_CONFORMANCE_ORPHAN_GRACE_SECONDS"] ?? "900");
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
        ["erin", ["Erin", "ERIN"]],
        [`josé${sfx}`, [`JOSÉ${sfx}`, `josé${sfx}`]],
        [`ΐ${sfx}`, [`Ϊ́${sfx}`]],
        [`Straße${sfx}`, [`STRASSE${sfx}`]],
      ];
      for (const [first, others] of pairs) {
        if (first !== "erin") expect(await tryCreate(first), `control: ${JSON.stringify(first)} is created`).toBe(true);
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
      const names = [...created, ...a.accountNames(), "conformance-setup-admin", "alice", "bob", "carol", "dave", "erin", "frank", "hana"];
      const dumps = await a.dumps({ physical: true });
      const dir = directoryStrings(names, ["G-fin", "G-sales"]);
      expect(grepDirectory(dumps.itemStore, dir), "the logical dump of the item store holds no account name").toEqual([]);
      expect(grepDirectory(dumps.keyring, dir), "the logical dump of the keyring holds no account name").toEqual([]);
      expect(grepDirectory(dumps.physical ?? Buffer.alloc(0), dir, { binary: true }), "a physical copy holds no account name").toEqual([]);
      expect(binaryControl(dumps.physical ?? Buffer.alloc(0)), "control: a short class M text value is found in the same physical copy").not.toEqual([]);
      // Every unique index and constraint of the item store is listed; only the ID and handle columns the schema is allowed to make unique pass (a `name_digest`, `login` or
      // `display_name` column that is unique fails here, whatever it is called). Extend the allow-list only with a column that holds no name-derived value.
      const uniqueColumns = (
        await a.sql(
          "item",
          "select distinct c.relname || '.' || at.attname from pg_index i join pg_class c on c.oid = i.indrelid join pg_namespace n on n.oid = c.relnamespace join pg_attribute at on at.attrelid = c.oid and at.attnum = any(i.indkey) where n.nspname = 'public' and (i.indisunique or i.indisprimary)",
        )
      )
        .trim()
        .split("\n")
        .filter((x) => x !== "");
      const allowed = /\.(id|seq|epoch|version|generation|person_handle|handle)$|_id$|_handle$|_ref$/;
      expect(uniqueColumns.filter((c) => !allowed.test(c)), "no unique index or constraint of the item store on a column that is not an ID or a handle").toEqual([]);
      // Counters of an unknown name: failed sign-ins as quinn, dumps of both stores taken BEFORE quinn is created, then create quinn: no counter row of the earlier dumps holds
      // quinn's entry value (a server that keys the counters by the entry and deletes the row at the creation fails here).
      const quinn = `quinn${sfx}`;
      for (let i = 0; i < 3; i++) await a.accounts.signIn(quinn, { username: quinn, password: `wrong-${uniq("q")}`, factor: "none" });
      const earlier = await a.dumps();
      expect(await tryCreate(quinn), "quinn is created").toBe(true);
      const entry = await D.entryOf(await w.handle(quinn));
      expect(entry, "control: quinn has an entry").toMatch(/^[0-9a-f]{64}$/);
      const later = await a.dumps();
      /** A logical dump without the rows of one table (its COPY block). */
      const withoutTable = (dump: Buffer, table: string): Buffer => {
        const out: string[] = [];
        let skipping = false;
        for (const line of dump.toString("latin1").split("\n")) {
          if (!skipping && new RegExp(`^COPY public\\.${table} `).test(line)) skipping = true;
          else if (skipping && line === "\\.") skipping = false;
          else if (!skipping) out.push(line);
        }
        return Buffer.from(out.join("\n"), "latin1");
      };
      const value = Buffer.from(entry, "hex");
      for (const [label, store] of [["the earlier dump of the item store", earlier.itemStore], ["the earlier dump of the keyring outside its entry table", withoutTable(earlier.keyring, "builtin_lookup")], ["the later dump of the item store", later.itemStore], ["the later dump of the keyring outside its entry table", withoutTable(later.keyring, "builtin_lookup")]] as const) {
        expect(grep(store, [value]), `${label} holds no counter row with quinn's entry value`).toEqual([]);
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
      await a.sql("keyring", `update builtin_lookup set created_at = now() - interval '${GRACE_S + 120} seconds' where mac = decode(${lit(olgaEntry)}, 'hex')`);
      const attempt = async (): Promise<void> => {
        await a.accounts.signIn(oscar, { username: oscar, password: "wrong-orphan", factor: "none" });
        await a.accounts.signIn(olga, { username: olga, password: D.pwOf("scratch"), factor: "none" });
      };
      const has = async (mac: string): Promise<boolean> => Number((await a.sql("keyring", `select count(*) from builtin_lookup where mac = decode(${lit(mac)}, 'hex')`)).trim()) === 1;
      // The grace is compared in SQL on the keyring's clock (plan decision 3): the entry is aged with owner SQL, not by the seam clock.
      const age = (seconds: number): Promise<string> => a.sql("keyring", `update builtin_lookup set created_at = now() - interval '${seconds} seconds' where mac = decode(${lit(oscarEntry)}, 'hex')`);
      await age(GRACE_S - 120);
      await attempt();
      await D.stopped();
      await D.started();
      expect(await has(oscarEntry), "the orphan entry is still there before the grace has passed").toBe(true);
      await age(GRACE_S + 120);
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

    notBuilt("TC-CRYPT-034 (a) first-run setup and the admin page", "first-run setup with `--admin Straße` needs an empty store, which only a deployment with a reset command has (D8, the audit deployment); this case runs on the shared deployment, so the setup path is covered by the setup admin account in the grep of (c), and the admin page is slice 3");
  });

  describe("TC-CRYPT-007 group name runs: a moved group or scope name fails to open and changes no decision", () => {
    const sid = (label: string): string => w.scope(label);
    const groupOf = async (label: string): Promise<string> => (await a.sql("item", `select group_id from scope_groups where scope_id = ${lit(sid(label))}`)).trim();
    const sealedOf = async (table: "groups" | "scopes", key: string): Promise<string> => (await a.sql("item", `select encode(sealed_name, 'hex') from ${table} where id = ${lit(key)}`)).trim();
    const setSealed = (table: "groups" | "scopes", key: string, hex: string): Promise<string> => a.sql("item", `update ${table} set sealed_name = decode(${lit(hex)}, 'hex') where id = ${lit(key)}`);
    const mapping = async (): Promise<string> => (await a.sql("item", "select scope_id || ':' || group_id from scope_groups order by 1")).trim();
    /** The membership rows by group ID and person ID, compared as rows and not as a count (the table is found by its columns). */
    const memberships = async (): Promise<string> => {
      const found = (
        await a.sql(
          "item",
          "select table_name || ' ' || (array_agg(column_name order by column_name) filter (where column_name in ('person_id','person_handle','user_id')))[1] from information_schema.columns where table_schema = 'public' and table_name in (select table_name from information_schema.columns where table_schema = 'public' and column_name = 'group_id') and column_name in ('group_id','person_id','person_handle','user_id') group by table_name having bool_or(column_name = 'group_id') and bool_or(column_name in ('person_id','person_handle','user_id')) and table_name <> 'scope_groups'",
        )
      )
        .trim()
        .split("\n")[0];
      expect(found, "control: the item store has a membership table (a table with a group ID and a person column)").toBeTruthy();
      const [table, column] = (found as string).split(" ");
      return (await a.sql("item", `select group_id || ':' || ${column} from ${table} order by 1`)).trim();
    };
    const alerts = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());

    it("TC-CRYPT-007 group runs: G-sales's name in G-fin's row; then G-fin's name in S-fin's row and S-sales's name in G-sales's row", { timeout: 900_000 }, async () => {
      await w.ensure();
      const gFin = await groupOf("S-fin");
      const gSales = await groupOf("S-sales");
      expect(Boolean(gFin) && Boolean(gSales) && gFin !== gSales, "control: the two groups are mapped to the two scopes").toBe(true);
      const original = { gFin: await sealedOf("groups", gFin), gSales: await sealedOf("groups", gSales), sFin: await sealedOf("scopes", sid("S-fin")), sSales: await sealedOf("scopes", sid("S-sales")) };
      const before = { mapping: await mapping(), members: await memberships(), alerts: await alerts() };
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
        expect(await memberships(), `${label}: the membership rows (group ID and person ID) are unchanged`).toBe(before.members);
        // G-sales's members keep their access: bob and frank read SA1 and find it by search, hana (not a member) gets NX-EQ(SA1).
        const randomSa = await getItem(w, "hana", "claude", randomId());
        for (const user of ["bob", "frank"] as const) {
          const sa1 = await getItem(w, user, "claude", w.id("SA1"));
          expect(sa1.isError, `${label}: ${user} reads SA1 as before`).toBe(false);
          expect(sa1.text).toContain(canaryBody("SA1"));
          expect((await search(w, user, "claude", "CANARY-SA1-BODY")).text, `${label}: ${user} finds SA1 by search`).toContain(w.id("SA1"));
        }
        expectNxEq(await getItem(w, "hana", "claude", w.id("SA1")), randomSa, `${label}: hana gets NX-EQ(SA1)`);
        const body = (await getItem(w, "hana", "claude", w.id("F1"))).text;
        for (const hex of [original.gFin, original.gSales, original.sFin, original.sSales]) expect(body, `${label}: no sealed name in a response`).not.toContain(hex);
        for (const name of ["G-fin", "G-sales"]) expect(body, `${label}: no group name in a response (neither in its own nor in another's place)`).not.toContain(name);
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
          // The alert is readable from the integrity alert table: at least one, content-free (no name and no sealed name in a row of it).
          expect((await alerts()) - before.alerts, `${label}: the integrity alert is raised`).toBeGreaterThanOrEqual(1);
          const rows = Buffer.from((await a.sql("item", "select row_to_json(r)::text from integrity_alerts r")), "utf8");
          expect(grep(rows, ["G-fin", "G-sales", "S-fin", "S-sales", ...[original.gFin, original.gSales, original.sFin, original.sSales].map((h) => Buffer.from(h, "hex"))]), `${label}: the alert is content-free`).toEqual([]);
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
        notBuilt("TC-CRYPT-007 group runs display", "a moved name shown as unknown wherever it is shown (the admin page) needs the admin page (slice 3); the alert is read from the integrity alert table above");
  });
}
