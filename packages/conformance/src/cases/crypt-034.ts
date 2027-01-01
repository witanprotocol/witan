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
import type { Browser } from "../pages.js";
import { directoryStrings, keyForm } from "../fixture.js";
import { binaryControl, grep, grepDirectory, tarMembers } from "../grep.js";
import { uniq } from "./approval-support.js";
import { adminSupport } from "./admin-support.js";
import { dirSupport, firstDifference, membershipRows, withoutTable } from "./dir-support.js";
import { addedEntries, answer, boundCredentials, guardCounters, lookupEntries, strangerAuthenticator } from "./passkey-support.js";
import { getItem, randomId, search } from "./leak.js";
import { lateAlerts, newPageAlerts } from "./support.js";
import { canaryBody, expectNxEq, type World } from "./world.js";

const GRACE_S = Number(process.env["WITAN_CONFORMANCE_ORPHAN_GRACE_SECONDS"] ?? "900");
const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;

export function crypt034Cases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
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
    // The server saves its counts of tool calls every few seconds, whatever this case does: those rows, which name nobody, are not compared (REQ-TOOL-014).
    return { accounts: await countAccounts(), entries: await D.entryCount(), item: withoutTable(d.itemStore, "tool_call_counts").toString("latin1") };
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
      // REQ-CRYPT-111 item 2, REQ-SEC-074 item 8: the entries are the accounts plus, where the server offers passkey sign-in (the reference server does from slice 2d), the bound credentials.
      const [accounts, credentials, entries] = [await countAccounts(), await boundCredentials(a), await D.entryCount()];
      // On a mismatch, say how many entries and how many bound credentials each handle has (opaque person handles: nothing here names an account).
      let detail = "";
      if (entries !== accounts + credentials) {
        const e = (await a.sql("keyring", "select string_agg(person_handle || ':' || n, ' ' order by person_handle) from (select person_handle, count(*) as n from builtin_lookup group by 1) t")).trim();
        const c = (await a.sql("item", "select string_agg(person_handle || ':' || n, ' ' order by person_handle) from (select person_handle, count(*) as n from passkey_state group by 1) t")).trim();
        detail = `; entries per handle: ${e}; passkey_state rows per handle: ${c}`;
      }
      expect(entries, `the number of lookup entries equals the number of accounts plus the number of bound WebAuthn credentials (${String(accounts)} accounts, ${String(credentials)} credentials${detail})`).toBe(accounts + credentials);
      const names = [...created, ...a.accountNames(), "conformance-setup-admin", "alice", "bob", "carol", "dave", "erin", "frank", "hana"];
      const dir = directoryStrings(names, ["G-fin", "G-sales"]);
      // The planner statistics (sampled column values) are part of a physical copy, and autovacuum writes them whenever it likes: they are gathered now, so the copy is the same
      // on every run, and no statistics row of any relation may hold a directory string. The harness removes no statistics row and rewrites no catalog before the copy: the
      // search index keeps no statistics of item content (REQ-CRYPT-012, TC-CRYPT-039), so the words of items that mention a person ("alice") are not there either.
      const reLit = (v: string): string => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/'/g, "''");
      const wordRe = `(^|[^[:alnum:]])(${dir.strings.map(reLit).join("|")})([^[:alnum:]]|$)`;
      const allValues = "coalesce(stavalues1::text, '') || ' ' || coalesce(stavalues2::text, '') || ' ' || coalesce(stavalues3::text, '') || ' ' || coalesce(stavalues4::text, '') || ' ' || coalesce(stavalues5::text, '')";
      for (const db of ["item", "keyring"] as const) await a.sql(db, "analyze");
      for (const db of ["item", "keyring"] as const) {
        const rows = (await a.sql(db, `select string_agg(starelid::regclass || ' column ' || staattnum, '; ') from pg_statistic where (${allValues}) ~* '${wordRe}'`)).trim();
        expect(rows, `the planner statistics of the ${db} store hold no directory string`).toBe("");
        // The hash prefixes are searched as plain substrings, not as words: a stored hash begins with "$argon2" and has no word boundary of the kind above.
        const hashes = (await a.sql(db, `select string_agg(starelid::regclass || ' column ' || staattnum, '; ') from pg_statistic where (${allValues}) ~* '[$]argon2|argon2id|[$]2[aby][$]'`)).trim();
        expect(hashes, `the planner statistics of the ${db} store hold no password hash prefix`).toBe("");
      }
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

    it("TC-CRYPT-034 (c) credential entries: frank's new passkey adds one entry and its removal takes one away, and no item-store row holds the entry", { timeout: 600_000 }, async () => {
      // REQ-CRYPT-111 item 2, REQ-SEC-074 item 8 (the run starts from the fixture and injects no failure; the entry is found by comparing the keyring's entries before and after the binding)
      const s = (await acc.pageSession("frank")).browser;
      await acc.stepUpTotp(s, "frank");
      const known = new Set(acc.removalLinks(await s.get("/account/factors"), "passkey").map((l) => l.href));
      const entriesBefore = await lookupEntries(a);
      const countBefore = await D.entryCount();
      expect((await acc.enrolPasskey(s, "frank", { ignoreExclude: true })).status, "frank binds a second passkey").toBe(200);
      const added = addedEntries(entriesBefore, await lookupEntries(a));
      expect(await D.entryCount(), "after frank binds a passkey the number of lookup entries grows by one").toBe(countBefore + 1);
      expect(added, "and the new entry is the one the comparison finds").toHaveLength(1);
      const value = Buffer.from((added[0] as NonNullable<(typeof added)[0]>).mac, "hex");
      const dumps = await a.dumps();
      expect(grep(dumps.itemStore, [value]), "no item-store row holds the value of the entry the binding added").toEqual([]);
      const page = await s.get("/account/factors");
      const fresh = acc.removalLinks(page, "passkey").filter((l) => !known.has(l.href));
      expect(fresh.length, "exactly one removal link is new after the binding").toBe(1);
      await s.submit(await s.get((fresh[0] as NonNullable<(typeof fresh)[0]>).href), { action: /remove/ });
      expect(await D.entryCount(), "after he removes it the number of lookup entries falls by one").toBe(countBefore);
      expect(await lookupEntries(a), "the entry that was added is the one that is gone: the keyring holds the entries it held before the binding").toEqual(entriesBefore);
    });

    it("TC-CRYPT-034 (e) credential entries the record does not hold: a harness credential mapped to carol's handle, and frank's passkey entry pointed at carol's, are kept and answer as an unknown credential", { timeout: 900_000 }, async () => {
      // REQ-CRYPT-111 item 2, REQ-SEC-074 item 8, REQ-SEC-075 item 3 (option C, #280 item 1): nothing removes the entry, no alert, no account counter. The entries are made as
      // TC-CRYPT-033 (b) makes its entry: the binding makes it, the run finds it by comparing the keyring's entries before and after, and the owner credentials map it.
      const carol = await w.handle("carol");
      const frank = await w.handle("frank");
      const unknownAnswer = async (): Promise<string> => answer(await acc.signInWithPasskey({ as: strangerAuthenticator(acc.origin) }));
      const has = async (mac: string): Promise<boolean> => (await lookupEntries(a)).some((e) => e.mac === mac);
      const aged = async (mac: string): Promise<void> => {
        await a.sql("keyring", `update builtin_lookup set created_at = now() - interval '${GRACE_S + 120} seconds' where mac = decode(${lit(mac)}, 'hex')`);
        await a.sweepOnce(); // the test build's sweep route also runs the orphan entry sweep (docs/test-only-components.md): the grace has passed
      };
      const bindFor = async (browser: Browser, user: string): Promise<{ mac: string; handle: string; credential: string }> => {
        const before = await lookupEntries(a);
        const credentialsBefore = acc.holder(user).authenticator?.credentials().map((c) => c.id) ?? [];
        expect((await acc.enrolPasskey(browser, user, { ignoreExclude: true })).status, `${user} binds a passkey`).toBe(200);
        const added = addedEntries(before, await lookupEntries(a));
        expect(added, "control: the binding added exactly one lookup entry").toHaveLength(1);
        const credential = (acc.holder(user).authenticator?.credentials().map((c) => c.id) ?? []).find((id) => !credentialsBefore.includes(id)) as string;
        return { mac: (added[0] as NonNullable<(typeof added)[0]>).mac, handle: (added[0] as NonNullable<(typeof added)[0]>).handle, credential };
      };
      const counters = async (): Promise<string> => `${await guardCounters(a, carol)} / ${await guardCounters(a, frank)}`;
      const alerts = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
      const afterwards = async (): Promise<void> => {
        expect(await acc.signedIn((await acc.signIn("carol")).browser), "carol signs in with her password and code").toBe(true);
        expect((await acc.signInPasskey("frank")).refused, "frank signs in with his password and his passkey as the second factor").toBe(false);
      };
      // Run 1: the harness credential of a scratch account, mapped to carol's handle.
      const scratch = uniq("t34e");
      await a.addUser({ username: scratch, password: D.pwOf(scratch), groups: [] });
      const sb = (await acc.pageSession(scratch)).browser;
      await acc.enrolTotp(sb, scratch);
      await acc.stepUpTotp(sb, scratch);
      const one = await bindFor(sb, scratch);
      await D.pointEntry(one.mac, carol);
      const sealedCarol = Number((await a.sql("item", `select count(*) from account_records where person_handle = ${lit(carol)}`)).trim());
      await aged(one.mac);
      expect(await has(one.mac), "run 1: the entry is not removed after the grace").toBe(true);
      let before = await counters();
      let alertsBefore = await alerts();
      const unknown1 = await unknownAnswer();
      const r1 = await acc.signInWithPasskey({ as: scratch });
      expect(r1.refused, "run 1: a passkey sign-in with the harness credential is refused").toBe(true);
      expect(answer(r1), "run 1: it gets the response for an unknown credential").toBe(unknown1);
      expect(await counters(), "run 1: it counts on no counter of carol's or frank's account").toBe(before);
      expect(await lateAlerts(alerts), "run 1: and raises no content-free integrity alert").toBe(alertsBefore);
      expect(sealedCarol, "run 1: carol's record is still there, and it opens").toBe(1);
      await D.pointEntry(one.mac, await w.handle(scratch));
      await afterwards();
      // Run 2: a second passkey of frank's, whose entry is pointed at carol's handle.
      const fb = (await acc.pageSession("frank")).browser;
      await acc.stepUpTotp(fb, "frank");
      const two = await bindFor(fb, "frank");
      expect(two.handle, "control: the entry of frank's passkey maps to frank").toBe(frank);
      await D.pointEntry(two.mac, carol);
      await aged(two.mac);
      expect(await has(two.mac), "run 2: the entry is not removed after the grace").toBe(true);
      before = await counters();
      alertsBefore = await alerts();
      const unknown2 = await unknownAnswer();
      const r2 = await acc.signInWithPasskey({ as: "frank", bend: { credentialId: two.credential } });
      expect(r2.refused, "run 2: a passkey sign-in with frank's passkey is refused").toBe(true);
      expect(answer(r2), "run 2: it gets the response for an unknown credential").toBe(unknown2);
      expect(await counters(), "run 2: it counts on no counter of carol's or frank's account").toBe(before);
      expect(await lateAlerts(alerts), "run 2: and raises no content-free integrity alert").toBe(alertsBefore);
      await D.pointEntry(two.mac, frank);
      await afterwards();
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

    it("TC-CRYPT-007 group runs: G-sales's name in G-fin's row; then G-fin's name in S-fin's row and S-sales's name in G-sales's row; the admin page shows each as unknown with one alert", { timeout: 900_000 }, async () => {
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
      const S = adminSupport(w);
      const NAMES = ["G-fin", "G-sales", "S-fin", "S-sales"];
      const moved = async (changes: ["groups" | "scopes", string, string][], label: string, scopeNameFails: boolean): Promise<void> => {
        // REQ-CRYPT-130 item 8: a recurrence of an alert in the same period is counted in memory and written at the period's end or at shutdown. A restart writes what
        // earlier cases left counted, so the count after this run's reads, written by the next restart, is this run's own.
        await D.stopped();
        await D.started();
        // The admin page before the change (the display clause, slice 3): the rows of the lists and the alerts page.
        const rowsBefore = await S.listRows(await S.fresh("dave"));
        const pageAlertsBefore = await S.pageAlerts();
        await D.stopped();
        const alertsBefore = await alerts();
        try {
          for (const [table, key, hex] of changes) await setSealed(table, key, hex);
        } finally {
          await D.started();
        }
        try {
          await reads(label, scopeNameFails);
          // The alert of the reads, written by a restart before the admin page is opened (its group list raises its own alerts for the group names that fail).
          await D.stopped();
          const readRaised = (await alerts()) - alertsBefore;
          await D.started();
          // It is required where the run opens a name that fails (a scope name: the read of F1 checks it); where only a group name fails, nothing in the reads needs to
          // open it (a group's name does not decide access), so none is required of them.
          if (scopeNameFails) expect(readRaised, `${label}: the integrity alert is raised (the scope's name fails to open on the read)`).toBeGreaterThanOrEqual(1);
          // Every moved name is shown as unknown wherever the admin page shows it, and nothing else in the lists changes.
          const failing = changes.map(([table, key]) => `${table}:${key}`);
          S.expectUnknownRows(label, rowsBefore, await S.listRows(await S.fresh("dave")), failing, NAMES);
          // dave sees the alert while the names fail (REQ-CRYPT-130 item 6: the alert for a group whose name fails to open is derived from the current state).
          const shown = await newPageAlerts(a, pageAlertsBefore);
          expect(shown, `${label}: dave sees the integrity alert on the admin page`).not.toBe(pageAlertsBefore);
          for (const n of NAMES) expect(shown.includes(n), `${label}: the page's alert names no group or scope (${n})`).toBe(false);
        } finally {
          await D.stopped();
          await putOriginals();
          await D.started();
        }
        // The alerts are readable from the integrity alert table, content-free (no name and no sealed name in a row of it).
        const rows = Buffer.from((await a.sql("item", "select row_to_json(r)::text from integrity_alerts r")), "utf8");
        expect(grep(rows, ["G-fin", "G-sales", "S-fin", "S-sales", ...[original.gFin, original.gSales, original.sFin, original.sSales].map((h) => Buffer.from(h, "hex"))]), `${label}: the alert is content-free`).toEqual([]);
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
  });
}
