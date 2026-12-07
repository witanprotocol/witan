// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-034 (account names are found without a plaintext name) and the group name runs of TC-CRYPT-007 (spec/security/crypto/conformance-cases.md); REQ-CRYPT-111
// items 1 to 3, REQ-CRYPT-124, REQ-PRIN-027. Built-in directory mode, with storage access. Written from the spec text and the plan's table names only. The harness cannot
// compute a `builtin-name` MAC (the lookup key is in the key service), so the orphan runs make the entry through the server's own account creation and then move it in
// the keyring. First-run setup is built in crypt-034-setup.ts (on D8, which has a reset command); not built here: the admin page as a path that creates accounts (slice 3) and
// the display of a failed name on the admin page. Run (d)'s grace is the one the server documents (`WITAN_CONFORMANCE_ORPHAN_GRACE_SECONDS`, default 900,
// plan decision 3), compared on the keyring's own clock: entries are aged with owner SQL, never by the seam clock. Grep limits of this file (spec section 1, short strings):
// a name under 8 bytes counts as a whole stored value only; the seam, setup and seed paths each carry a name of 8 bytes or more (the scratch names with a run suffix, the setup admin, the fixture's `seed-long-name`).
import { createHash, randomBytes } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";
import { directoryStrings, keyForm } from "../fixture.js";
import { binaryControl, grep, grepDirectory, tarMembers } from "../grep.js";
import { uniq } from "./approval-support.js";
import { dirSupport, firstDifference, membershipRows, withoutTable } from "./dir-support.js";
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
        expect(after.item === before.item, `a logical dump of the item store is unchanged\n${firstDifference(before.item, after.item)}`).toBe(true);
      }
    });

    it("TC-CRYPT-034 (b) refused characters: each is refused and nothing is written, and a plain name is accepted", { timeout: 300_000 }, async () => {
      const refused: [string, string][] = [
        ["U+0007", `a\u0007${sfx}`],
        ["U+202E", `a‮${sfx}`],
        ["U+200B", `a\u200b${sfx}`],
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
      expect(after.item === before.item, `a logical dump of the item store is unchanged\n${firstDifference(before.item, after.item)}`).toBe(true);
      expect(await tryCreate(`erin.o_ne-1@x${sfx}`), "a name of ASCII letters, digits and . - _ @ is accepted").toBe(true);
    });

    it("TC-CRYPT-034 (c) entries: one entry per account, no name in either store, no unique name constraint, no counter row holds an entry", { timeout: 600_000 }, async () => {
      expect(await D.entryCount(), "the number of builtin-name entries equals the number of accounts").toBe(await countAccounts());
      const names = [...created, ...a.accountNames(), "conformance-setup-admin", "alice", "bob", "carol", "dave", "erin", "frank", "hana"];
      const dir = directoryStrings(names, ["G-fin", "G-sales"]);
      // The planner statistics (sampled column values) are part of a physical copy, and autovacuum writes them whenever it likes: they are gathered now, so the copy is the same
      // on every run. The harness's own `VACUUM FULL pg_statistic` below also removes the dead statistics tuples of every table before the copy is taken (the case's report).
      // The statistics of the search index hold the words of item content (an item that mentions "alice" puts the word "alice" in `search.entries.tsv`): that is content, not a
      // directory name. Only the statistics of `search.entries.tsv` and `search.entries.embedding` are removed, and only after these live checks:
      //  (a) no statistics row of any other relation holds a directory string, and
      //  (b) the sampled lexemes of `tsv` hold no name of 8 bytes or more, no group name, and no hash lexeme, none of which an item text of the fixture contains.
      const reLit = (v: string): string => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/'/g, "''");
      const wordRe = `(^|[^[:alnum:]])(${dir.strings.map(reLit).join("|")})([^[:alnum:]]|$)`;
      const allValues = "coalesce(stavalues1::text, '') || ' ' || coalesce(stavalues2::text, '') || ' ' || coalesce(stavalues3::text, '') || ' ' || coalesce(stavalues4::text, '') || ' ' || coalesce(stavalues5::text, '')";
      for (const db of ["item", "keyring"] as const) await a.sql(db, "analyze");
      for (const db of ["item", "keyring"] as const) {
        const other = db === "item" ? "starelid <> 'search.entries'::regclass and " : "";
        const rows = (await a.sql(db, `select string_agg(starelid::regclass || ' column ' || staattnum, '; ') from pg_statistic where ${other}(${allValues}) ~* '${wordRe}'`)).trim();
        expect(rows, `the planner statistics of the ${db} store (any relation but the search index) hold no directory string`).toBe("");
        // The hash prefixes are searched as plain substrings, not as words: a stored hash begins with "$argon2" and has no word boundary of the kind above.
        const hashes = (await a.sql(db, `select string_agg(starelid::regclass || ' column ' || staattnum, '; ') from pg_statistic where ${other}(${allValues}) ~* '[$]argon2|argon2id|[$]2[aby][$]'`)).trim();
        expect(hashes, `the planner statistics of the ${db} store (any relation but the search index) hold no password hash prefix`).toBe("");
      }
      const lexemes = (await a.sql("item", "select lower(coalesce(most_common_elems::text, '')) from pg_stats where schemaname = 'search' and tablename = 'entries' and attname = 'tsv'")).trim();
      const notWords = [...dir.strings.filter((x) => Buffer.byteLength(x) >= 8), "g-fin", "g-sales", "argon2id"].map((x) => x.toLowerCase());
      const inLexemes = notWords.filter((x) => lexemes.includes(x));
      expect(inLexemes, "(b) the sampled lexemes of the search index hold no name of 8 bytes or more, no group name and no hash lexeme").toEqual([]);
      const dropped = (await a.sql("item", "delete from pg_statistic where starelid = 'search.entries'::regclass and staattnum in (select attnum from pg_attribute where attrelid = 'search.entries'::regclass and attname in ('tsv', 'embedding')) returning 1")).trim().split("\n").filter((x) => x !== "").length;
      console.log(`[statistics] the harness removed ${String(dropped)} statistics rows of search.entries tsv and embedding (item words) after checking the rest, and its VACUUM FULL of pg_statistic removes the dead statistics tuples of every table before the physical copy`);
      for (const db of ["item", "keyring"] as const) await a.sql(db, "vacuum full pg_statistic");
      const dumps = await a.dumps({ physical: true });
      expect(grepDirectory(dumps.itemStore, dir), "the logical dump of the item store holds no account name").toEqual([]);
      expect(grepDirectory(dumps.keyring, dir), "the logical dump of the keyring holds no account name").toEqual([]);
      const physicalHits = grepDirectory(dumps.physical ?? Buffer.alloc(0), dir, { binary: true });
      // Where it is: the members of the copy (files of the cluster) whose own bytes hold the value.
      const where = physicalHits.length === 0 ? "" : tarMembers(dumps.physical ?? Buffer.alloc(0)).filter((m) => grepDirectory(m.data, dir, { binary: true, headerOnly: false }).length > 0).map((m) => `${m.name} (${m.data.length} bytes)`).slice(0, 8).join("; ");
      let stats = "";
      if (physicalHits.length > 0) {
        // Diagnosis: which statistics hold a name now (any schema), and whether the copy still holds one after the dead statistics rows are gone.
        const names = `(^|[^a-z0-9])(${["alice", "bob", "carol", "dave", "erin", "frank", "hana", "gina"].join("|")})([^a-z0-9]|$)`;
        for (const db of ["item", "keyring"] as const) {
          const q = `select string_agg(starelid::regclass || '.' || staattnum || ' = ' || left(stavalues1::text || ' ' || coalesce(stavalues2::text, '') || ' ' || coalesce(stavalues3::text, ''), 100), '; ') from pg_statistic where (stavalues1::text || ' ' || coalesce(stavalues2::text, '') || ' ' || coalesce(stavalues3::text, '') || ' ' || coalesce(stavalues4::text, '') || ' ' || coalesce(stavalues5::text, '')) ~* '${names}'`;
          stats += ` | ${db} statistics rows holding a name: ${(await a.sql(db, q).catch((e: Error) => `? ${e.message.slice(0, 120)}`)).trim() || "none"}`;
        }
        for (const db of ["item", "keyring"] as const) await a.sql(db, "vacuum full pg_statistic");
        const again = await a.dumps({ physical: true });
        const hitsAgain = grepDirectory(again.physical ?? Buffer.alloc(0), dir, { binary: true });
        const whereAgain = tarMembers(again.physical ?? Buffer.alloc(0)).filter((m) => grepDirectory(m.data, dir, { binary: true, headerOnly: false }).length > 0).map((m) => `${m.name} (${m.data.length} bytes)`).slice(0, 8).join("; ");
        stats += ` | after VACUUM FULL pg_statistic: ${hitsAgain.length === 0 ? "no name" : `${hitsAgain.join(", ")} in ${whereAgain}`}`;
      }
      expect(physicalHits, `a physical copy holds no account name (found in: ${where}${stats})`).toEqual([]);
      expect(binaryControl(dumps.physical ?? Buffer.alloc(0)), "control: a short class M text value is found in the same physical copy").not.toEqual([]);
      // No unique or primary key column of the item store (nor of the keyring) holds a value derived from a name WITHOUT a key: for every text or bytea column in a unique index,
      // each value is compared with the key form of every account the run created, its lower case and its raw bytes, and with the SHA-256, SHA-1 and MD5 of them (raw bytes and
      // hex, either case). Whatever the column is called, a unique `name_digest` of an unkeyed hash fails here. A unique index on an expression cannot be read generically, so
      // any such index fails (a keyed lookup entry sits in the keyring's `builtin_lookup`, which is a column, not an expression).
      const candidates = new Set<string>();
      const addCandidate = (b: Buffer): void => {
        candidates.add(b.toString("hex"));
        candidates.add(Buffer.from(b.toString("hex")).toString("hex"));
        candidates.add(Buffer.from(b.toString("hex").toUpperCase()).toString("hex"));
      };
      for (const n of new Set(names)) {
        for (const text of [n, keyForm(n), n.toLowerCase(), keyForm(n).toLowerCase()]) {
          const raw = Buffer.from(text, "utf8");
          addCandidate(raw);
          for (const h of ["sha256", "sha1", "md5"]) addCandidate(createHash(h).update(raw).digest());
        }
      }
      for (const [db, label] of [["item", "item store"], ["keyring", "keyring"]] as const) {
        const expressions = (await a.sql(db, "select c.relname || ': ' || pg_get_indexdef(i.indexrelid) from pg_index i join pg_class c on c.oid = i.indrelid join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'public' and i.indisunique and 0 = any(i.indkey::int2[])")).trim();
        expect(expressions, `no unique index of the ${label} on an expression (a name-derived expression cannot be read here)`).toBe("");
        const columns = (
          await a.sql(
            db,
            "select distinct c.relname || ' ' || at.attname || ' ' || format_type(at.atttypid, at.atttypmod) from pg_index i join pg_class c on c.oid = i.indrelid join pg_namespace n on n.oid = c.relnamespace join pg_attribute at on at.attrelid = c.oid and at.attnum = any(i.indkey::int2[]) join pg_type ty on ty.oid = at.atttypid where n.nspname = 'public' and (i.indisunique or i.indisprimary) and at.attnum > 0 and (ty.typcategory = 'S' or ty.typname = 'bytea')",
          )
        )
          .trim()
          .split("\n")
          .filter((x) => x !== "");
        expect(columns.length, `control: the ${label} has unique text or bytea columns to read`).toBeGreaterThan(0);
        for (const col of columns) {
          const [table, column, type] = col.split(" ") as [string, string, string];
          const expr = type === "bytea" ? `encode("${column}", 'hex')` : `encode(convert_to("${column}"::text, 'UTF8'), 'hex')`;
          const values = (await a.sql(db, `select ${expr} from "${table}" where "${column}" is not null`)).trim().split("\n").filter((x) => x !== "");
          const bad = values.filter((v) => candidates.has(v.toLowerCase()));
          expect(bad.length, `${db} ${table}.${column} (unique): no value equals the key form of a run account or its SHA-256, SHA-1 or MD5 (raw or hex)`).toBe(0);
        }
      }
      // Counters of an unknown name: failed sign-ins as quinn, dumps of both stores taken BEFORE quinn is created, then create quinn: no counter row of the earlier dumps holds
      // quinn's entry value (a server that keys the counters by the entry and deletes the row at the creation fails here).
      const quinn = `quinn${sfx}`;
      for (let i = 0; i < 3; i++) await a.accounts.signIn(quinn, { username: quinn, password: `wrong-${uniq("q")}`, factor: "none" });
      const earlier = await a.dumps();
      expect(await tryCreate(quinn), "quinn is created").toBe(true);
      const entry = await D.entryOf(await w.handle(quinn));
      expect(entry, "control: quinn has an entry").toMatch(/^[0-9a-f]{64}$/);
      const later = await a.dumps();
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
      await a.sweepOnce(); // the test build's sweep route also runs the orphan entry sweep (docs/test-only-components.md)
      expect(await has(oscarEntry), "the orphan entry is still there before the grace has passed").toBe(true);
      await age(GRACE_S + 120);
      await attempt();
      await a.sweepOnce(); // the test build's sweep route also runs the orphan entry sweep (docs/test-only-components.md)
      expect(await has(oscarEntry), "the orphan entry is removed after the grace").toBe(false);
      expect(await tryCreate(oscar), "afterwards an account named oscar can be created").toBe(true);
      expect(await has(olgaEntry), "the entry that maps to carol's record is not removed").toBe(true);
      const asOlga = await a.accounts.signIn(olga, { username: olga, password: D.pwOf("scratch") });
      D.expectSameResponse(asOlga.page, await D.unknownName(olga, D.pwOf("scratch")), "a sign-in as olga gets the response for an unknown account name");
      await D.pointEntry(olgaEntry, olgaHandle);
    });

  });

  describe("TC-CRYPT-007 group name runs: a moved group or scope name fails to open and changes no decision", () => {
    const sid = (label: string): string => w.scope(label);
    const groupOf = async (label: string): Promise<string> => (await a.sql("item", `select group_id from scope_groups where scope_id = ${lit(sid(label))}`)).trim();
    const sealedOf = async (table: "groups" | "scopes", key: string): Promise<string> => (await a.sql("item", `select encode(sealed_name, 'hex') from ${table} where id = ${lit(key)}`)).trim();
    const setSealed = (table: "groups" | "scopes", key: string, hex: string): Promise<string> => a.sql("item", `update ${table} set sealed_name = decode(${lit(hex)}, 'hex') where id = ${lit(key)}`);
    const mapping = async (): Promise<string> => (await a.sql("item", "select scope_id || ':' || group_id from scope_groups order by 1")).trim();
    const memberships = (): Promise<string> => membershipRows(a);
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
          // The alert is readable from the integrity alert table, content-free (no name and no sealed name in a row of it). It is required where the run opens a name that fails
          // (a scope name: the read of F1 checks it); where only a group name fails, nothing in the run needs to open it (a group's name does not decide access), so none is required.
          if (scopeNameFails) expect((await alerts()) - before.alerts, `${label}: the integrity alert is raised (the scope's name fails to open on the read)`).toBeGreaterThanOrEqual(1);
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
