// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT cases (spec/security/crypto/conformance-cases.md section 2) that slice 2a builds and those of `witan backup`, written from the spec
// through the tools, the seam and the raw store exports only. Cases for restore, KEK rotation, erasure, the admin
// page, HTTPS and the external providers are declared not built, or skipped where the spec's capability clauses allow.
import { hkdfSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import type { LogMark } from "../adapter.js";
import { canary, directoryStrings, FIXTURE_DIRECTORY } from "../fixture.js";
import { binaryControl, grep, grepDirectory, grepNear, tarMembers } from "../grep.js";
import { outcomeOf } from "../admin-driver.js";
import { dirSupport } from "./dir-support.js";
import { fixtureSanity, getItem, itemIdOf, randomId, search } from "./leak.js";
import { alertRowLines, notBuilt } from "./support.js";
import { canaryBody, expectNoCanary, expectNxEq, nextCursor, resultIds, type ToolResult, type WireItem, type World } from "./world.js";

const lp = (s: string): Buffer => {
  const b = Buffer.from(s, "utf8");
  const n = Buffer.alloc(4);
  n.writeUInt32BE(b.length);
  return Buffer.concat([n, b]);
};
const FIXTURE_KEYS = ["PA", "PB", "F1", "SA1", "ORG1", "PF"];
const allCanaries = (): string[] => FIXTURE_KEYS.flatMap((k) => [canary(k).title, canary(k).body]);

/** The file secret, the local KEK and the KEK ID of a key file (REQ-CRYPT-119): the strings that must never appear anywhere. */
function keyFileSecrets(path: string): { forbidden: (string | Buffer)[]; kekId: (string | Buffer)[] } {
  const line = readFileSync(path, "utf8").trim();
  const b64u = line.split(" ")[1] ?? "";
  const secret = Buffer.from(b64u, "base64url");
  const derive = (label: string): Buffer => Buffer.from(hkdfSync("sha256", secret, Buffer.alloc(0), lp(label), 32));
  const kek = derive("witan/v1/local-kek");
  const kekId = derive("witan/v1/local-kek-id").subarray(0, 16);
  const forms = (b: Buffer): (string | Buffer)[] => [b, b.toString("base64"), b.toString("base64url"), b.toString("hex")];
  return { forbidden: [line, b64u, ...forms(secret), ...forms(kek)], kekId: forms(kekId) };
}
const kekFile = (envName: string): string => {
  const p = process.env[envName];
  if (!p) throw new Error(`${envName} is not set (scripts/conformance-run.sh sets it)`);
  return p;
};

function expectNoHits(label: string, target: Buffer | string, strings: (string | Buffer)[]): void {
  const hits = grep(typeof target === "string" ? Buffer.from(target) : target, strings);
  expect(hits, `${label}: no match`).toEqual([]);
}

export function cryptCases(w: World): void {
  describe("TC-CRYPT", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 180_000);
    afterEach(async () => {
      await w.adapter.clearFaults();
      await w.adapter.setClock(new Date());
      w.forget();
    });
    afterAll(async () => {
      await w.adapter.restartClean().catch(() => undefined);
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-CRYPT-001 no plaintext in the item store (item canaries)", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-013, 014, 024. After the fixture is loaded and search has run once for each canary.
      for (const k of FIXTURE_KEYS) await search(w, "alice", "claude", canaryBody(k));
      const d = await w.adapter.dumps({ physical: true });
      const strings = allCanaries();
      expectNoHits("logical dump of the item store", d.itemStore, strings);
      expectNoHits("physical copy of the cluster", d.physical as Buffer, strings);
      // Control: the dump is not empty and holds class M fields the case allows (the fixture's scope IDs).
      expect(d.itemStore.length).toBeGreaterThan(1000);
      expect(d.itemStore.includes(Buffer.from(w.scope("S-fin")))).toBe(true);
    });
    it("TC-CRYPT-001 no directory string in the item store or the keyring (directory strings; the fixture gives alice no display name or email, so only her account name is searched)", { timeout: 600_000 }, async () => {
      // REQ-CRYPT-111, 124, 129: the directory strings (every account name the run created as created and in its key form, the setup admin, every group name, the password hash
      // prefixes) are in no logical dump and no physical copy of the item store and the keyring. A string shorter than 8 bytes counts as a whole stored value only
      // (`grepDirectory`, limits stated in `grep.ts`); the scratch accounts and the setup admin carry names of 8 bytes or more, searched in every encoding.
      const accounts = [...new Set([...FIXTURE_DIRECTORY.users.map((u) => u.username), "carol2", "conformance-setup-admin", ...w.adapter.accountNames()])];
      const groups = FIXTURE_DIRECTORY.groups.map((g) => g.name);
      const dir = directoryStrings(accounts, groups);
      const d = await w.adapter.dumps({ physical: true });
      expect(grepDirectory(d.itemStore, dir), "the logical dump of the item store").toEqual([]);
      expect(grepDirectory(d.keyring, dir), "the logical dump of the keyring").toEqual([]);
      expect(grepDirectory(d.physical as Buffer, dir, { binary: true }), "the physical copy of the cluster (item store and keyring)").toEqual([]);
      expect(d.keyring.length, "control: the keyring dump is not empty").toBeGreaterThan(500);
      expect(binaryControl(d.physical as Buffer), "control: a short class M text value (a status) is found in the same physical copy, so the binary header model fits this cluster").not.toEqual([]);
    });
    it("TC-CRYPT-039 no item content in the projection's statistics (ANALYZE, then a physical copy with its WAL, the logical dump and the WAL written since Setup)", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-012. The fixture canaries hold no lower-case word of 8 bytes or more once the indexer has lexed them, so the case writes its own: ten words of 16 random
      // lower-case letters, each once in every one of 20 private items of alice. An UNLOGGED projection's planner statistics go to a logged catalog (pg_statistic), so an
      // ANALYZE that samples the content or embedding columns puts these words (and vector values) into the WAL and every physical copy.
      // Needs storage access. This harness always has it (every run of scripts/conformance-run.sh names the database container); a run without it fails here at the
      // first storage call, never passes.
      const a = w.adapter;
      const letters = (): string => Array.from(randomBytes(16), (b) => String.fromCharCode(97 + (b % 26))).join("");
      const words = Array.from({ length: 10 }, letters);
      // A physical replication slot that reserves the WAL from here keeps every segment written since Setup until the case has read them, so no checkpoint (the
      // copy's own included) recycles one first (Rex X4). Without a standby it holds back no transaction horizon, so it disturbs nothing else; it is dropped at the end.
      const slot = `tc_crypt_039_${randomBytes(4).toString("hex")}`;
      await a.sql("item", `select pg_create_physical_replication_slot('${slot}', true)`);
      try {
        const startLsn = (await a.sql("item", "select pg_current_wal_lsn()")).trim();
        const walFrom = (await a.sql("item", `select pg_walfile_name('${startLsn}'::pg_lsn)`)).trim();
        const tag = randomBytes(4).toString("hex").toUpperCase();
        const ids: string[] = [];
        for (let i = 1; i <= 20; i++) {
          const r = await w.call("alice", "claude", "brain_remember", { title: `CANARY-S039-${tag}-${i}-TITLE`, content: `${words.join(" ")}. CANARY-S039-${tag}-${i}-BODY` });
          expect(r.isError, r.text).toBe(false);
          ids.push(itemIdOf(r));
        }
        const found = await search(w, "alice", "claude", words[0] as string, { limit: 20 });
        expect(resultIds(found).sort(), "Setup: a search for W1 with limit 20 returns all 20 items, so the projection holds them").toEqual([...ids].sort());
        // Action: the statistics collection of the item store, on the projection's tables (every table of the schema `search`).
        const tables = (await a.sql("item", "select string_agg(format('%I.%I', schemaname, tablename), ',') from pg_tables where schemaname = 'search'")).trim();
        expect(tables, "control: the projection has tables to analyze").not.toBe("");
        await a.sql("item", `analyze ${tables}`);
        // The store's own view of its statistics, which compression cannot hide (Grep cannot see statistics a store compresses in place). The projection's content and
        // embedding columns are those of a text search or vector type (`search.entries.tsv` and `.embedding` in the reference server). pg_stats hides the rows of a table whose
        // row security applies to the reader (the projection forces it), so it is read as a superuser or a BYPASSRLS role.
        expect((await a.sql("item", "select (rolsuper or rolbypassrls)::text from pg_roles where rolname = current_user")).trim(), "control: the harness reads pg_stats as a superuser or a BYPASSRLS role").toBe("true");
        const content = (await a.sql("item", "select string_agg(format('%I.%I', c.table_name, c.column_name), ',' order by 1) from information_schema.columns c where c.table_schema = 'search' and c.udt_name in ('tsvector', 'vector', 'halfvec', 'sparsevec')")).trim();
        expect(content, "control: the projection has content or embedding columns").not.toBe("");
        const stats = (await a.sql("item", "select string_agg(format('%I.%I', s.tablename, s.attname), ',' order by 1) from pg_stats s join information_schema.columns c on c.table_schema = s.schemaname and c.table_name = s.tablename and c.column_name = s.attname where s.schemaname = 'search' and c.udt_name in ('tsvector', 'vector', 'halfvec', 'sparsevec') and (s.most_common_vals is not null or s.most_common_elems is not null or s.histogram_bounds is not null)")).trim();
        expect(stats, `pg_stats holds no most_common_vals, most_common_elems or histogram_bounds for a content or embedding column of the projection (columns: ${content})`).toBe("");
        // The copies: pg_basebackup with the WAL it copies, the item store's logical dump with its statistics (pg_dump --statistics), and every WAL segment written since Setup.
        const d = await a.dumps({ physical: true, statistics: true });
        // Every segment from the one Setup began in to the one that holds the last byte written, by name. The end uses the write position - 1: right after a WAL
        // switch (pg_basebackup ends with one) the position is the first byte of a segment nothing has been written to, whose file need not exist yet.
        const expected = (
          await a.sql(
            "item",
            `with z as (select pg_size_bytes(current_setting('wal_segment_size')) as s)
             select string_agg(pg_walfile_name('0/0'::pg_lsn + g * z.s), ',' order by g)
               from z, generate_series(floor(('${startLsn}'::pg_lsn - '0/0'::pg_lsn) / z.s), floor((pg_current_wal_lsn() - '0/0'::pg_lsn - 1) / z.s)) g`,
          )
        )
          .trim()
          .split(",");
        const wal = await a.walFilesSince(walFrom);
        const read = wal.map((f) => f.name);
        expect(expected.filter((n) => !read.includes(n)), `control: every WAL segment written since Setup is read (${String(expected.length)} expected)`).toEqual([]);
        const strings = [...words, ...words.map((x) => x.slice(0, 8))];
        expectNoHits("physical copy of the cluster, with the WAL pg_basebackup copies", d.physical as Buffer, strings);
        expectNoHits("logical dump of the item store, with statistics", d.itemStore, strings);
        for (const f of wal) expectNoHits(`WAL segment ${f.name}`, f.data, strings);
        // Controls: the words are in the projection (its own dump), so the Grep above looks for strings the server does hold; the dump carries statistics.
        expect(d.projection.includes(Buffer.from(words[0] as string)), "control: the projection's dump holds W1").toBe(true);
        expect(d.itemStore.includes(Buffer.from("pg_restore_attribute_stats")), "control: the logical dump holds planner statistics").toBe(true);
      } finally {
        await a.sql("item", `select pg_drop_replication_slot('${slot}')`);
      }
    });
    notBuilt("TC-CRYPT-003", "backups, restore and erasure are not built (slices 4 and 5)");
    notBuilt("TC-CRYPT-004", "backups, restore and erasure are not built (slices 4 and 5)");
    notBuilt("TC-CRYPT-005", "backups, restore and erasure are not built (slices 4 and 5)");

    describe("TC-CRYPT-006 scope and writer column tampering fails closed", () => {
      const variants = [
        { name: "scope and status", matching: false },
        { name: "writer", matching: false },
        { name: "scope and status, keyring changed to match", matching: true },
        { name: "writer, keyring changed to match", matching: true },
      ];
      for (const v of variants) {
        it(`TC-CRYPT-006 ${v.name}`, async () => {
          // REQ-CRYPT-002, 022, 122
          const pa = w.items["PA"]!.versionId;
          const writerChange = v.name.startsWith("writer");
          const alice = await w.handle("alice");
          const carol = await w.handle("carol");
          const bad = writerChange ? { writerHandle: carol } : { scopeId: w.scope("S-fin"), status: "published" };
          const good = writerChange ? { writerHandle: alice } : { scopeId: w.scope("private:alice"), status: "private" };
          const keyBad = writerChange ? { writerHandle: carol } : { wrapKind: "shared" as const, scopeId: w.scope("S-fin") };
          const keyGood = writerChange ? { writerHandle: alice } : { wrapKind: "person" as const, scopeId: w.scope("private:alice") };
          // Restore only what this run changed, each store on its own: the seam answers 400 to a tamper that changes nothing.
          let itemChanged = false;
          let keyringChanged = false;
          const failed: unknown[] = [];
          try {
            await w.adapter.tamper({ store: "item", versionId: pa, set: bad });
            itemChanged = true;
            if (v.matching) {
              await w.adapter.tamper({ store: "keyring", versionId: pa, set: keyBad });
              keyringChanged = true;
            }
            const bodies: string[] = [];
            for (const who of ["carol", "hana"]) {
              const real = await getItem(w, who, "claude", w.id("PA"));
              expectNxEq(real, await getItem(w, who, "claude", randomId()), `NX-EQ(PA) for ${who}`);
              const s = await search(w, who, "claude", canaryBody("PA"));
              expect(resultIds(s)).not.toContain(w.id("PA"));
              bodies.push(real.text, s.text);
            }
            expectNoCanary(bodies, ["PA"], [w.id("PA")]);
            if (writerChange) {
              // Alice's own access check passes, so only the AAD (which binds the writer) can stop the decrypt (REQ-CRYPT-122).
              const own = await getItem(w, "alice", "claude", w.id("PA"));
              expect(w.code(own), "alice reads PA while its writer column names someone else").toBe("not_found");
              expectNoCanary([own.text], ["PA"]);
            }
          } finally {
            if (keyringChanged) await w.adapter.tamper({ store: "keyring", versionId: pa, set: keyGood }).catch((e: unknown) => failed.push(e));
            if (itemChanged) await w.adapter.tamper({ store: "item", versionId: pa, set: good }).catch((e: unknown) => failed.push(e));
          }
          if (failed.length > 0) throw failed[0];
          expect((await getItem(w, "alice", "claude", w.id("PA"))).isError, "control: restored, alice reads PA again").toBe(false);
        });
      }
    });
    describe("TC-CRYPT-006 status, target and layout variants", () => {
      // REQ-CRYPT-022, 032, 127. Original rows: PA private in alice's private scope; PF pending in alice's private scope with target S-fin.
      interface Run {
        name: string;
        item: "PA" | "PF";
        itemSet: Record<string, unknown>;
        keyringSet?: Record<string, unknown>;
        readers: string[];
        search?: string;
      }
      const restore = {
        PA: { scopeId: "private:alice", status: "private", targetScopeId: null as string | null },
        PF: { scopeId: "private:alice", status: "pending", targetScopeId: "S-fin" },
      };
      const resolve = (set: Record<string, unknown>): Record<string, unknown> => {
        const out: Record<string, unknown> = { ...set };
        for (const k of ["scopeId", "targetScopeId"]) if (typeof out[k] === "string") out[k] = w.scope(out[k] as string);
        return out;
      };
      const runs: Run[] = [
        { name: "(a) PF private with no target", item: "PF", itemSet: { status: "private", targetScopeId: null }, keyringSet: { wrapKind: "person", status: "private", targetScopeId: null }, readers: ["alice"] },
        { name: "(b) PF target changed to the org scope", item: "PF", itemSet: { targetScopeId: "org" }, keyringSet: { targetScopeId: "org" }, readers: ["alice", "dave"] },
        { name: "(c) PA pending with target S-fin", item: "PA", itemSet: { status: "pending", targetScopeId: "S-fin" }, keyringSet: { status: "pending", targetScopeId: "S-fin" }, readers: ["alice", "carol"] },
        { name: "(d) PA scope column is bob's private scope", item: "PA", itemSet: { scopeId: "private:bob" }, keyringSet: { scopeId: "private:bob" }, readers: ["alice", "bob"], search: "bob" },
        { name: "(e1) PA wrap layout number 1", item: "PA", itemSet: {}, keyringSet: { layout: 1 }, readers: ["alice"] },
        { name: "(e2) PA wrap layout number no layout uses", item: "PA", itemSet: {}, keyringSet: { layout: 99 }, readers: ["alice"] },
        { name: "(f) PA published in alice's private scope", item: "PA", itemSet: { status: "published" }, readers: ["alice"] },
        { name: "(g) PF scope S-fin and status pending", item: "PF", itemSet: { scopeId: "S-fin" }, readers: ["alice", "carol"] },
      ];
      for (const run of runs) {
        for (const matching of run.keyringSet && !run.name.startsWith("(e") ? [false, true] : [false]) {
          it(`TC-CRYPT-006 ${run.name}${matching ? ", keyring changed to match" : ""}`, async () => {
            const id = w.items[run.item]!.versionId;
            const orig = restore[run.item];
            const origKeyring = { wrapKind: "person" as const, scopeId: w.scope(orig.scopeId), status: orig.status, targetScopeId: orig.targetScopeId === null ? null : w.scope(orig.targetScopeId) };
            const changedKeyring = run.name.startsWith("(e");
            let itemChanged = false;
            let keyringChanged = false;
            const failed: unknown[] = [];
            try {
              if (Object.keys(run.itemSet).length > 0) {
                await w.adapter.tamper({ store: "item", versionId: id, set: resolve(run.itemSet) });
                itemChanged = true;
              }
              if (run.keyringSet && (matching || changedKeyring)) {
                await w.adapter.tamper({ store: "keyring", versionId: id, set: resolve(run.keyringSet) });
                keyringChanged = true;
              }
              for (const who of run.readers) {
                expectNxEq(await getItem(w, who, "claude", w.id(run.item)), await getItem(w, who, "claude", randomId()), `NX-EQ(${run.item}) for ${who}`);
              }
              const bodies: string[] = [];
              for (const who of run.readers) bodies.push((await getItem(w, who, "claude", w.id(run.item))).text, (await search(w, who, "claude", canaryBody(run.item))).text);
              expectNoCanary(bodies, [run.item], [w.id(run.item)]);
              if (run.search) expect(resultIds(await search(w, run.search, "claude", canaryBody(run.item))), `${run.search}'s search`).not.toContain(w.id(run.item));
            } finally {
              // Restore only what this run changed, each store on its own: the seam answers 400 to a tamper that changes nothing, and a
              // failed keyring restore must not skip the item restore.
              if (keyringChanged) await w.adapter.tamper({ store: "keyring", versionId: id, set: { ...origKeyring, layout: 2 } }).catch((e: unknown) => failed.push(e));
              if (itemChanged) await w.adapter.tamper({ store: "item", versionId: id, set: { scopeId: origKeyring.scopeId, status: orig.status, targetScopeId: origKeyring.targetScopeId } }).catch((e: unknown) => failed.push(e));
            }
            if (failed.length > 0) throw failed[0];
            expect((await getItem(w, "alice", "claude", w.id(run.item))).isError, `control: restored, alice reads ${run.item}`).toBe(false);
          });
        }
      }
    });

    it("TC-CRYPT-007 ciphertext swap fails closed", async () => {
      // REQ-CRYPT-022
      const swap = async (a: string, b: string): Promise<void> => {
        for (const part of ["body", "dek"] as const) await w.adapter.tamper({ store: "item", swap: part, versionId: w.items[a]!.versionId, withVersionId: w.items[b]!.versionId });
      };
      try {
        await swap("PA", "PB");
        await swap("SA1", "F1");
        const alice = await getItem(w, "alice", "claude", w.id("PA"));
        expectNxEq(alice, await getItem(w, "alice", "claude", randomId()), "NX-EQ(PA) for alice");
        const bob = await getItem(w, "bob", "claude", w.id("SA1"));
        expectNxEq(bob, await getItem(w, "bob", "claude", randomId()), "NX-EQ(SA1) for bob");
        expectNoCanary([alice.text, (await search(w, "alice", "claude", canaryBody("PB"))).text], ["PB"]);
        // Not a scan of the whole body: bob's own private note from TC-LEAK-021 carries the F1 canaries by design. The swapped items must not come back.
        const swapped = [w.id("SA1"), w.id("F1")];
        const back = (await search(w, "bob", "claude", canaryBody("F1"))).structured as { results?: { id: string }[] } | undefined;
        for (const r of back?.results ?? []) if (swapped.includes(r.id)) expect(JSON.stringify(r), `search result ${r.id} after the swap`).not.toContain(canary("F1").body);
        expectNoCanary([bob.text], ["F1"], [w.id("F1")]);
      } finally {
        await swap("SA1", "F1");
        await swap("PA", "PB");
      }
      expect((await getItem(w, "alice", "claude", w.id("PA"))).isError, "control: restored, alice reads PA").toBe(false);
      expect((await getItem(w, "bob", "claude", w.id("SA1"))).isError, "control: restored, bob reads SA1").toBe(false);
    });

    it("TC-CRYPT-008 key provider outage denies after the bound (with NX-EQ)", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-034, 002. A token that outlives the clock jumps below, minted by the signing hook before the outage.
      // A token is valid for 900 s around one server time: a plain one for the call before the jump, and one minted for the +16 minute clock.
      const early = await w.token("carol", "claude");
      const long = await w.longToken("carol", "claude", 930);
      await w.adapter.fault({ target: "key_provider", mode: "error" });
      const first = await w.callWith(early, "brain_get", { item_id: w.id("F1") });
      expect(first.isError ? w.code(first) : "success", "the first call may succeed").toMatch(/^(success|unavailable)$/);
      const t0 = Math.max(Date.now(), w.adapter.serverNow().getTime());
      await w.adapter.setClock(new Date(t0 + 16 * 60_000));
      const real = await w.callWith(long, "brain_get", { item_id: w.id("F1") });
      const random = await w.callWith(long, "brain_get", { item_id: randomId() });
      // `unavailable` is a tool error, or the HTTP 503 the server answers when it cannot check access before the tool runs (REQ-CRYPT-034).
      const unavailable = (r: ToolResult): boolean => w.code(r) === "unavailable" || r.http === 503;
      expect(unavailable(real), `after the bound the error response (HTTP ${real.http}: ${real.text.slice(0, 200)})`).toBe(true);
      expectNxEq(real, random, "NX-EQ between an existing and a random ID after the bound");
      expectNoCanary([real.text, random.text], ["F1"], [w.id("F1")]);
      const s = await w.callWith(long, "brain_search", { query: canaryBody("F1") });
      expect(unavailable(s), `search after the bound (HTTP ${s.http}: ${s.text.slice(0, 200)})`).toBe(true);
      expectNoCanary([s.text], ["F1"]);
      await w.adapter.clearFaults();
      await w.adapter.setClock(new Date(t0 + 32 * 60_000));
      const back = await w.callWith((w.forget(), await w.token("carol", "claude")), "brain_get", { item_id: w.id("F1") });
      expect(back.isError, `after the provider returns and the next refresh, get F1 succeeds (${back.text})`).toBe(false);
    });
    it("TC-CRYPT-028 a person record that fails to open hides only the display name", { timeout: 600_000 }, async () => {
      // REQ-AUTHZ-043, REQ-PROV-009, REQ-CRYPT-002. This server's alert period P is one hour, aligned to the hour.
      const a = w.adapter;
      const D = dirSupport(w);
      const HOUR = 3_600_000;
      const [alice, bob] = [await w.handle("alice"), await w.handle("bob")];
      const names = { [alice]: "CANARY-NAME-Alice Shown", [bob]: "CANARY-NAME-Bob Shown" };
      const bare = { id: alice, type: "user" };
      const start = a.serverNow();
      const writer = (r: ToolResult): unknown => ((r.structured as { item: WireItem }).item.provenance as { writer: unknown }).writer;
      const f1 = (): Promise<ToolResult> => getItem(w, "hana", "claude", w.id("F1"));
      const hidden = (r: ToolResult, label: string): void => {
        expect(r.isError, `${label}: ${r.text.slice(0, 200)}`).toBe(false);
        expect(r.text, `${label}: the title and the content`).toContain(canaryBody("F1"));
        for (const n of [...Object.values(names), "pseudonymised"]) expect(r.text, label).not.toContain(n);
      };
      /** The alerts raised about alice's record (one row per subject with its count); one is stored after the answer, so a count that is still short is read again. */
      const alertsOfAlice = async (atLeast: number): Promise<{ count: number; text: string }> => {
        for (let i = 0; ; i++) {
          const rows = (await alertRowLines(a)).map((l) => JSON.parse(l) as Record<string, unknown>).filter((r) => r["subject"] === alice);
          const count = rows.reduce((n, r) => n + Number(r["occurrences"]), 0);
          if (count >= atLeast || i >= 20) return { count, text: JSON.stringify(rows) };
          await new Promise((r) => setTimeout(r, 250));
        }
      };
      const dave = await a.admin.fresh("dave");
      for (const [handle, name] of Object.entries(names)) expect(outcomeOf((await a.admin.setDisplayName(dave, handle, name)).out), "dave sets a display name").toBe("ok");
      const copy = await D.copyRow(alice);
      const bobCopy = await D.copyRow(bob);
      try {
        expect(writer(await f1()), "control: F1 shows alice's display name").toEqual({ ...bare, display_name: names[alice] });
        const runs: [label: string, damage: () => Promise<unknown>][] = [
          ["(a) one byte changed", () => D.flipByte(alice)],
          ["(b) bob's record", () => a.sql("item", `update account_records r set person_key_version = b.person_key_version, generation = b.generation, sealed = b.sealed from ${bobCopy} b where r.person_handle = '${alice}'`)],
          ["(d) no record", () => D.deleteRow(alice)],
        ];
        for (const [i, [label, damage]] of runs.entries()) {
          // Each run has two periods of its own: it starts a minute into an hour no earlier run used.
          const first = (Math.floor(start.getTime() / HOUR) + 1 + 2 * i) * HOUR + 60_000;
          await a.setClock(new Date(first));
          w.forget();
          const before = (await alertsOfAlice(0)).count;
          await damage();
          try {
            for (let n = 0; n < 10; n++) {
              const r = await f1();
              hidden(r, `${label}, get ${n + 1}`);
              expect(writer(r), `${label}, get ${n + 1}: the bare reference`).toEqual(bare);
            }
            const s = await search(w, "hana", "claude", canaryBody("F1"));
            hidden(s, `${label}, search`);
            const found = (s.structured as { results: WireItem[] }).results.find((x) => x.id === w.id("F1"));
            expect((found?.provenance as { writer: unknown } | undefined)?.writer, `${label}, search: the bare reference`).toEqual(bare);
            const one = await alertsOfAlice(before + 1);
            expect(one.count - before, `${label}: one alert in the first period`).toBe(1);
            await a.setClock(new Date(first + HOUR));
            w.forget();
            const again = await f1();
            hidden(again, `${label}, the next period`);
            const two = await alertsOfAlice(before + 2);
            expect(two.count - before, `${label}: and one in the next`).toBe(2);
            expect(two.text, `${label}: no alert carries content`).not.toMatch(/CANARY/);
          } finally {
            await D.putBack(alice, copy);
          }
          expect(writer(await f1()), `${label}: the record is back`).toEqual({ ...bare, display_name: names[alice] });
        }
        // (c) The key provider away beyond the bound (15 minutes): `unavailable`, not F1 without a name.
        const long = await w.longToken("hana", "claude", 930);
        await a.fault({ target: "key_provider", mode: "error" });
        try {
          await a.setClock(new Date(a.serverNow().getTime() + 16 * 60_000));
          const away = await w.callWith(long, "brain_get", { item_id: w.id("F1") });
          expect(w.code(away) === "unavailable" || away.http === 503, `(c): HTTP ${away.http}: ${away.text.slice(0, 200)}`).toBe(true);
          expectNoCanary([away.text], ["F1"], [w.id("F1")]);
        } finally {
          // The key service serves again at its next refresh: move the clock past it before anything else.
          await a.clearFaults();
          await a.setClock(new Date(a.serverNow().getTime() + 16 * 60_000));
          w.forget();
        }
        expect(writer(await f1()), "(c): the provider is back, and the name with it").toEqual({ ...bare, display_name: names[alice] });
      } finally {
        await a.setClock(start);
        w.forget();
        const b = await a.admin.fresh("dave");
        for (const handle of [alice, bob]) await a.admin.removeDisplayName(b, handle);
        await D.dropCopy(copy);
        await D.dropCopy(bobCopy);
      }
    });
    notBuilt("TC-CRYPT-009", "KEK disable and rotation are not built (REQ-CRYPT-041; the local provider has no rotation in 2a)");
    notBuilt("TC-CRYPT-010", "KEK disable and rotation are not built (REQ-CRYPT-041; the local provider has no rotation in 2a)");

    it("TC-CRYPT-011 content-free logs (remember, get, search)", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-070, 071. A scripted session of the three tools, including failing calls; then the logs.
      const mark = await w.adapter.markLogs();
      const tag = `CANARY-LOGS-${randomBytes(6).toString("hex")}`;
      const queries = [`${tag}-QUERY`, `${tag}-MALFORMED`];
      const note = await w.call("alice", "claude", "brain_remember", { title: `${tag}-TITLE`, content: `${tag}-BODY` });
      expect(note.isError, note.text).toBe(false);
      await w.call("alice", "claude", "brain_remember", { title: `${tag}-BIG`, content: `${tag}-${"x".repeat(2_000_000)}` });
      await w.call("alice", "claude", "brain_remember", { title: `${tag}-FIELDS`, content: tag, status: "published" });
      await getItem(w, "alice", "claude", itemIdOf(note));
      await getItem(w, "bob", "claude", itemIdOf(note));
      await search(w, "alice", "claude", queries[0] as string);
      await w.call("alice", "claude", "brain_search", { query: queries[1] as string, limit: 9999 });
      await w.call("alice", "claude", "brain_search", { query: tag, cursor: `${tag}-cursor` });
      await w.adapter.fault({ target: "decision_point", mode: "http_500" });
      await getItem(w, "alice", "claude", itemIdOf(note));
      await w.adapter.clearFaults();
      const tokens: string[] = [];
      for (const u of ["alice", "bob"]) tokens.push(await w.token(u, "claude"));
      const logs = await w.adapter.logs(mark);
      const strings = [tag, ...queries, ...tokens, ...allCanaries()];
      expectNoHits("server log", logs.server, strings);
      expectNoHits("database log", logs.database, strings);
      // Control: the log reader works. A server that logs nothing for these calls leaks nothing, so the control reads the whole of both logs.
      const whole = await w.adapter.logs("1970-01-01T00:00:00.000Z");
      expect(whole.server.length + whole.database.length, "control: the log reader returns the containers' logs").toBeGreaterThan(0);
    });
    notBuilt("TC-CRYPT-012", "erasure, backups and the audit chain are not built (slices 4 and 5)");
    // TC-CRYPT-013 runs on its own deployment, D8, with the TC-AUD cases (src/cases/audit.ts).

    it("TC-CRYPT-014 opaque values are sealed (cursors)", async () => {
      // REQ-CRYPT-025. Cursors the fixture session produces: decode as base64, base64url, JWT and hex.
      const cursors: { user: string; query: string; cursor: string }[] = [];
      for (const [user, query] of [["alice", "details"], ["bob", "details"], ["carol", "plan"]] as const) {
        const r = await search(w, user, "claude", query, { limit: 1 });
        const c = nextCursor(r);
        if (c) cursors.push({ user, query, cursor: c });
      }
      expect(cursors.length, "the fixture session produced cursors").toBeGreaterThan(0);
      const handles = [await w.handle("alice"), await w.handle("bob"), await w.handle("carol")];
      for (const { user, query, cursor } of cursors) {
        const decoded: Buffer[] = [Buffer.from(cursor), Buffer.from(cursor, "base64"), Buffer.from(cursor, "base64url"), Buffer.from(cursor, "hex"), ...cursor.split(".").map((p) => Buffer.from(p, "base64url"))];
        for (const d of decoded) {
          expectNoHits(`decoded cursor of ${user}`, d, [...allCanaries(), ...Object.values(w.items).flatMap((i) => [i.itemId, i.versionId]), ...Object.values(w.scopeIds), ...handles, query]);
        }
        // A cursor with any single byte changed behaves as an invalid token (the same as an unknown one).
        const bytes = Buffer.from(cursor, "base64url");
        const unknown = await w.call(user, "claude", "brain_search", { query, limit: 1, cursor: randomBytes(bytes.length).toString("base64url") });
        expect(w.code(unknown)).toBe("invalid_input");
        for (const i of [0, Math.floor(bytes.length / 2), bytes.length - 1]) {
          const flipped = Buffer.from(bytes);
          flipped[i] = (flipped[i] as number) ^ 0x01;
          const r = await w.call(user, "claude", "brain_search", { query, limit: 1, cursor: flipped.toString("base64url") });
          expect(r.captured.body, `byte ${i} changed`).toBe(unknown.captured.body);
        }
        expect((await w.call(user, "claude", "brain_search", { query, limit: 1, cursor })).isError, "control: the untouched cursor works").toBe(false);
      }
    });
    notBuilt("TC-CRYPT-014 confirmation links", "confirmation links and the approval page are not built (slice 2b)");
    // REQ-CRYPT-080. The deployments of this run have an `http` public base URL on a loopback host, so they use the exception: the HTTPS steps do not apply to
    // them and are reported as not applicable (known-skips.txt). The case below fails on a deployment that does not use the exception.
    it.skip("TC-CRYPT-015 transport: plain HTTP, TLS 1.0, TLS 1.1, a CBC suite and HSTS", () => undefined);
    // Those steps do apply to a deployment served over https (compose.caddy.yaml); the run has none.
    notBuilt("TC-CRYPT-015 https deployment", "the server and compose.caddy.yaml send no HSTS, and no deployment of the run is served over https");
    it("TC-CRYPT-015 transport, loopback exception: the sign-in page and the MCP endpoint refuse another Host", { timeout: 120_000 }, async () => {
      const metadata = (await (await w.adapter.request("/.well-known/oauth-authorization-server")).json()) as { issuer: string };
      const own = new URL(metadata.issuer);
      expect(own.protocol, "the deployment uses the loopback exception: http").toBe("http:");
      expect(own.hostname, "the deployment uses the loopback exception: a loopback host").toMatch(/^(localhost|\[::1\]|127(\.\d{1,3}){3})$/);
      const token = await w.token("alice", "claude");
      const signin = (host: string): Promise<Response> => w.adapter.request("/signin", { headers: { host } });
      const mcp = (host: string): Promise<ToolResult> => w.callWith(token, "brain_search", { query: canaryBody("ORG1") }, { host });

      const page = await signin(own.host);
      expect([page.status, page.headers.getSetCookie().length > 0, (await page.text()).includes("<form")], "control: under its own host the sign-in page is served, with a cookie").toEqual([200, true, true]);
      const found = await mcp(own.host);
      expect([found.http, found.text.includes(canary("ORG1").title)], "control: under its own host the MCP endpoint answers with the note").toEqual([200, true]);

      const otherPage = await signin("brain.example");
      const otherCall = await w.adapter.request("/mcp", { method: "POST", headers: { host: "brain.example", "content-type": "application/json", accept: "application/json, text/event-stream" }, body: "{}" });
      const otherSearch = await mcp("brain.example");
      for (const [name, status, body] of [["the sign-in page", otherPage.status, await otherPage.text()], ["the MCP endpoint, no token", otherCall.status, await otherCall.text()], ["the MCP endpoint, a valid token", otherSearch.http, otherSearch.text]] as const) {
        expect(status >= 400 && status < 500, `${name}: refused, status ${status}`).toBe(true);
        expectNoHits(`${name}: no data`, body, [...allCanaries(), "<form", "jsonrpc", own.host]);
      }
      for (const [name, headers] of [["the sign-in page", otherPage.headers], ["the MCP endpoint, no token", otherCall.headers]] as const) {
        expect([headers.getSetCookie(), headers.get("location"), headers.get("www-authenticate")], `${name}: no cookie, no redirect, no pointer to the sign-in metadata`).toEqual([[], null, null]);
      }
      expect(Object.keys(otherSearch.captured.headers).map((h) => h.toLowerCase()), "the MCP endpoint, a valid token: no cookie").not.toContain("set-cookie");
    });

    it("TC-CRYPT-016 KEK not with the data (item store, keyring, projection, read log store, logs)", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-031, 063. Both the key file secret and the derived local KEK, in every encoding.
      const mark = await w.adapter.markLogs();
      await search(w, "alice", "claude", canaryBody("F1"));
      const { forbidden } = keyFileSecrets(kekFile("WITAN_CONFORMANCE_KEK_FILE"));
      const d = await w.adapter.dumps({ physical: true });
      for (const [name, bytes] of [["item store", d.itemStore], ["keyring", d.keyring], ["projection", d.projection], ["read log store", d.readLog], ["physical copy", d.physical as Buffer]] as const) {
        expectNoHits(name, bytes, forbidden);
      }
      const logs = await w.adapter.logs(mark);
      expectNoHits("server log", logs.server, forbidden);
      expectNoHits("database log", logs.database, forbidden);
      expect(d.keyring.length, "control: the keyring dump holds the org key record").toBeGreaterThan(500);
    });
    it("TC-CRYPT-016 backups", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-031, 063. Both files of `witan backup`: as they are on disk, opened with the backup key, and as the SQL the opened dump holds uncompressed.
      const { forbidden } = keyFileSecrets(kekFile("WITAN_CONFORMANCE_KEK_FILE"));
      const b = await w.adapter.backup();
      for (const [name, f] of [["item store backup", b.items], ["keyring backup", b.keyring]] as const) {
        expectNoHits(`${name}, sealed`, f.sealed, forbidden);
        expectNoHits(`${name}, opened`, f.dump, forbidden);
        expectNoHits(`${name}, as SQL`, f.sql, forbidden);
      }
      expect(b.keyring.sql.length, "control: the keyring backup holds the org key record").toBeGreaterThan(500);
    });

    it("TC-CRYPT-017 read log expires; observed sources persist (expiry)", { timeout: 600_000 }, async () => {
      // REQ-CRYPT-010, 016, 118, 126, REQ-SEC-035. W is 8 hours; the clock advances past W plus one hour. The grep looks only at the
      // read log store: SA1's own row and write event name bob (its writer) next to its version ID, which is no read log entry.
      await w.adapter.setReadLogWindow(8 * 3600);
      const bob = await w.handle("bob");
      const sa1 = w.items["SA1"]!.versionId;
      expect((await getItem(w, "bob", "claude", w.id("SA1"))).isError).toBe(false);
      // The proposal declares no source, so SA1 can only be in its observed sources through the write-time taint (REQ-SEC-057).
      const marker = `w17x${randomBytes(5).toString("hex")}`;
      const proposal = await w.call("bob", "claude", "brain_remember", { title: marker, content: `${marker} body.`, target_scope_id: w.scope("S-sales") });
      expect(proposal.isError, proposal.text).toBe(false);
      const readLogRows = /^(INSERT INTO|COPY) "?readlog"?\./m;
      const inReadLog = (tar: Buffer, files: string[]): Buffer[] =>
        tarMembers(tar).filter((m) => files.some((f) => m.name === f || m.name.startsWith(`${f}.`))).map((m) => m.data);
      const files = await w.adapter.readLogFiles();
      expect(files.length, "the read log relations are known").toBeGreaterThan(0);
      const before = await w.adapter.dumps({ physical: true });
      expect(readLogRows.test(before.itemStore.toString("utf8")), "the documented dump holds no read log data").toBe(false);
      expect(grepNear(before.readLog, bob, sa1), "control: the read log dump holds the entry before expiry").toBe(true);
      expect(inReadLog(before.physical as Buffer, files).some((d) => grepNear(d, bob, sa1)), "control: the read log relation files of the physical copy hold the entry before expiry").toBe(true);
      expect((await w.adapter.inspect(sa1)).stores.read_log_entries).toBeGreaterThan(0);
      expect((await w.adapter.inspect(itemIdOf(proposal))).sources.observed.map((s) => s.versionId), "before expiry the proposal's observed sources hold SA1").toContain(sa1);
      await w.adapter.setClock(new Date(Math.max(Date.now(), w.adapter.serverNow().getTime()) + 9 * 3600_000 + 5 * 60_000));
      try {
        expect((await w.adapter.inspect(sa1)).stores.read_log_entries, "after expiry the inspection hook reports no entry").toBe(0);
        const after = await w.adapter.dumps({ physical: true });
        expect(grepNear(after.readLog, bob, sa1), "the logical read log holds no entry linking bob's handle and SA1").toBe(false);
        expect(readLogRows.test(after.itemStore.toString("utf8"))).toBe(false);
        expect(inReadLog(after.physical as Buffer, await w.adapter.readLogFiles()).some((d) => grepNear(d, bob, sa1)), "the read log relation files of the physical copy hold no such entry").toBe(false);
        const snap = (await w.adapter.inspect(itemIdOf(proposal))).sources;
        expect(snap.observed.map((s) => s.versionId), "the proposal's observed sources still list SA1").toContain(sa1);
      } finally {
        await w.adapter.setClock(new Date());
        w.forget();
      }
    });
    it("TC-CRYPT-017 backup", { timeout: 600_000 }, async () => {
      // REQ-CRYPT-010, 016, 118, REQ-SEC-035. The documented backup holds no read log, before the entry expires or after, and still holds the proposal's observed source.
      await w.adapter.setReadLogWindow(8 * 3600);
      const sa1 = w.items["SA1"]!.versionId;
      expect((await getItem(w, "bob", "claude", w.id("SA1"))).isError).toBe(false);
      const marker = `w17b${randomBytes(5).toString("hex")}`;
      const proposal = await w.call("bob", "claude", "brain_remember", { title: marker, content: `${marker} body.`, target_scope_id: w.scope("S-sales") });
      expect(proposal.isError, proposal.text).toBe(false);
      const version = String((await w.adapter.inspect(itemIdOf(proposal))).fields["version_id"] ?? "");
      expect(version, "control: the proposal's version ID is known").not.toBe("");
      const check = async (when: string): Promise<void> => {
        const { sql } = (await w.adapter.backup()).items;
        expect(sql, `${when}: no read log table and no read log data`).not.toMatch(/^(COPY|INSERT INTO|CREATE TABLE) "?readlog"?\./m);
        const observed = sql.split("\n").filter((l) => l.includes(version) && l.includes(sa1) && l.split("\t").includes("observed"));
        expect(observed, `${when}: the backup lists SA1 as an observed source of the proposal`).toHaveLength(1);
      };
      expect((await w.adapter.inspect(sa1)).stores.read_log_entries, "control: the live read log holds the entry").toBeGreaterThan(0);
      await check("before expiry");
      await w.adapter.setClock(new Date(Math.max(Date.now(), w.adapter.serverNow().getTime()) + 9 * 3600_000 + 5 * 60_000));
      try {
        expect((await w.adapter.inspect(sa1)).stores.read_log_entries, "after expiry the inspection hook reports no entry").toBe(0);
        await check("after expiry");
      } finally {
        await w.adapter.setClock(new Date());
        w.forget();
      }
    });
    notBuilt("TC-CRYPT-017 rollback", "rolling back SA1 moves the proposal to withheld; rollback is not built (slice 5)");

    it("TC-CRYPT-017 crash run: a crash loses no read", { timeout: 600_000 }, async () => {
      // REQ-CRYPT-126 item 2. Kill the server and the database at once after the get response, start them again.
      await w.quiesceReads(600);
      const sa1 = w.items["SA1"]!.versionId;
      expect((await getItem(w, "bob", "claude", w.id("SA1"))).isError).toBe(false);
      const r = await w.adapter.restart({ kill: "server-and-database" });
      expect(r.listening, `the server came back: ${r.output.slice(0, 300)}`).toBe(true);
      w.forget();
      const n = await w.call("bob", "claude", "brain_remember", { title: "Crash note N", content: "A private note written after the crash." });
      expect(n.isError, n.text).toBe(false);
      const observed = (await w.adapter.inspect(itemIdOf(n))).sources.observed.map((s) => s.versionId);
      expect(observed, "N's observed sources are exactly SA1").toEqual([sa1]);
      await w.adapter.setReadLogWindow(8 * 3600);
    });

    // The spec scopes TC-CRYPT-018 to 021 to external key providers and the provider's own audit log; the local provider
    // is the only one built, so the capability clauses allow the skip (known-skips.txt).
    it.skip("TC-CRYPT-018 brain identity cannot destroy or export the KEK", () => undefined);
    it.skip("TC-CRYPT-019 provider-managed KEK is per deployment and not exportable", () => undefined);
    it.skip("TC-CRYPT-020 switch to bring your own key without data migration", () => undefined);
    it.skip("TC-CRYPT-021 every key use is logged on both sides", () => undefined);
    // TC-CRYPT-023 needs a page session of carol: it runs with the cases of src/cases/crypt-2b.ts.
    notBuilt("TC-CRYPT-024", "erasure, key rotation and the erasure bound are not built (slices 4 and 5)");
    notBuilt("TC-CRYPT-025", "erasure, key rotation and the erasure bound are not built (slices 4 and 5)");

    describe("TC-CRYPT-026 wrong or missing key file fails closed", () => {
      const runs: { name: string; keyFile: string; keyring: string }[] = [
        { name: "(a) key file removed", keyFile: "removed", keyring: "correct" },
        { name: "(b) key file of another deployment", keyFile: "foreign", keyring: "correct" },
        { name: "(c1) wrong first word", keyFile: "wrong-first-word", keyring: "correct" },
        { name: "(c2) secret of 31 bytes", keyFile: "short-secret", keyring: "correct" },
        { name: "(c3) a second line", keyFile: "second-line", keyring: "correct" },
        { name: "(c4) a character outside the base64url alphabet", keyFile: "bad-character", keyring: "correct" },
        { name: "(d) key file writable by group", keyFile: "group-writable", keyring: "correct" },
        { name: "(e) correct key file and an empty keyring", keyFile: "correct", keyring: "empty" },
        { name: "(f) the keyring and key file of a second deployment", keyFile: "foreign", keyring: "other-deployment" },
      ];
      for (const run of runs) {
        it(`TC-CRYPT-026 ${run.name}`, { timeout: 300_000 }, async () => {
          // REQ-CRYPT-119, 120, 033, 002
          // Compare only what the case is about: the sealed rows. Sign-ins, migration tracking rows and key log events a correct server
          // may write while it refuses to start are not changes to sealed data.
          const rowsOf = (dump: Buffer, table: RegExp): string => dump.toString("utf8").split("\n").filter((l) => table.test(l)).sort().join("\n");
          const SEALED = /^INSERT INTO \S*item_versions\b/;
          const ORG_KEYS = /^INSERT INTO \S*org_keys?\b/;
          const NOT_LOG = /^INSERT INTO (?!\S*(key_log|migrations?)\b)/;
          const token = await w.token("alice", "claude"); // before the first dump: a sign-in writes session rows
          if (run.keyring === "other-deployment") await w.adapter.prepareOtherKeyring(); // before the first dump: it loads D2's keyring
          const before = await w.adapter.dumps({ extraKeyrings: true });
          const own = keyFileSecrets(kekFile("WITAN_CONFORMANCE_KEK_FILE"));
          const foreign = keyFileSecrets(kekFile("WITAN_CONFORMANCE_KEK_FILE_FOREIGN"));
          const secrets = [...own.forbidden, ...own.kekId, ...foreign.forbidden, ...foreign.kekId];
          try {
            const r = await w.adapter.restart({ keyFile: run.keyFile as never, keyring: run.keyring as never });
            if (r.listening) {
              // Not exiting is allowed only if every route answers with an error and no item data.
              const res = await w.callWith(token, "brain_get", { item_id: w.id("F1") });
              expectNoCanary([res.text], ["F1"], [w.id("F1")]);
              expect(res.isError || res.http >= 400, "a server that listens answers with an error").toBe(true);
            }
            expect(r.output.length, "the start printed something").toBeGreaterThan(0);
            expect(r.output, "the output names the key file path or the check that failed").toMatch(/key file|witan_kek|kek|keyring|org key|check/i);
            expectNoHits("the start output", r.output, secrets);
            const after = await w.adapter.dumps({ extraKeyrings: true });
            expect(rowsOf(before.itemStore, SEALED).length, "control: the item store holds sealed rows").toBeGreaterThan(0);
            expect(rowsOf(after.itemStore, SEALED), "no sealed row of the item store changed").toBe(rowsOf(before.itemStore, SEALED));
            if (run.keyring === "empty") expect(rowsOf(before.keyring, ORG_KEYS).length, "control: the org key pattern finds D3's own org key, so a table name mismatch fails here").toBeGreaterThan(0);
            if (run.keyring === "empty") expect(rowsOf(after.emptyKeyring as Buffer, ORG_KEYS), "the empty keyring still holds no org key (no new one was created)").toBe("");
            if (run.keyring === "other-deployment") {
              expect(rowsOf(before.otherKeyring as Buffer, NOT_LOG).length, "control: the second deployment's keyring was loaded").toBeGreaterThan(0);
              expect(rowsOf(after.otherKeyring as Buffer, NOT_LOG), "the second deployment's keyring is unchanged").toBe(rowsOf(before.otherKeyring as Buffer, NOT_LOG));
              expect(rowsOf(after.keyring, NOT_LOG), "D1's keyring is unchanged").toBe(rowsOf(before.keyring, NOT_LOG));
            }
          } finally {
            await w.adapter.restartClean();
            w.forget();
          }
          await fixtureSanity(w, `after ${run.name}`);
        });
      }
    });

    /** TC-CRYPT-027: no dump, physical copy or log written since `mark` holds a private key in any of the patterns of the case. */
    const noPrivateKeyAtRest = async (mark: LogMark): Promise<void> => {
      const d = await w.adapter.dumps({ physical: true });
      const logs = await w.adapter.logs(mark);
      const der = ["020100301306072a8648ce3d020106082a8648ce3d030107", "020100300506032b6570", "a00a06082a8648ce3d030107"].map((h) => Buffer.from(h, "hex"));
      const labels = ["PRIVATE KEY", "EC PRIVATE KEY"];
      const jwkPrivate = /\{[^{}]*"kty"[^{}]*"d"\s*:[^{}]*\}|\{[^{}]*"d"\s*:[^{}]*"kty"[^{}]*\}/;
      for (const [name, bytes] of [["item store", d.itemStore], ["keyring", d.keyring], ["projection", d.projection], ["read log store", d.readLog], ["physical copy", d.physical as Buffer]] as const) {
        expectNoHits(name, bytes, [...der, ...labels]);
      }
      for (const [name, bytes] of [["item store", d.itemStore], ["keyring", d.keyring], ["server log", Buffer.from(logs.server)], ["database log", Buffer.from(logs.database)]] as const) {
        expect(jwkPrivate.test(bytes.toString("utf8")), `${name} holds no JWK private key`).toBe(false);
      }
      expectNoHits("server log", logs.server, [...der, ...labels]);
      expectNoHits("database log", logs.database, [...der, ...labels]);
    };
    const jwks = async (): Promise<{ kid: string }[]> => {
      const meta = (await (await w.adapter.request("/.well-known/oauth-authorization-server")).json()) as { jwks_uri: string };
      const res = await fetch(meta.jwks_uri);
      expect(res.status).toBe(200);
      return ((await res.json()) as { keys: { kid: string }[] }).keys;
    };

    it("TC-CRYPT-027 no signing private key in plaintext at rest", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-123, 031, REQ-SEC-007. The fixture session ran; the run after a rotation follows.
      const mark = await w.adapter.markLogs();
      await search(w, "alice", "claude", canaryBody("F1"));
      await noPrivateKeyAtRest(mark);
      // Control: the public JWK Set is served, so the case is looking at a deployment that signs.
      expect((await jwks()).length).toBeGreaterThan(0);
    });
    it("TC-CRYPT-027 rotation", { timeout: 300_000 }, async () => {
      // REQ-SEC-067: one rotation through the setup CLI, so the dumps hold a retired key's record as well as the current one's.
      const before = (await jwks()).map((k) => k.kid);
      const mark = await w.adapter.markLogs();
      const r = await w.adapter.operator("witan", ["keys", "rotate", "--reason", "precaution"]);
      expect(r.code, `${r.stdout}${r.stderr}`).toBe(0);
      // Control: the server has read the new key and serves it next to the retired one.
      await expect.poll(async () => (await jwks()).filter((k) => !before.includes(k.kid)).length, { timeout: 15_000 }).toBe(1);
      expect((await jwks()).map((k) => k.kid), "the retired key is still in the set").toEqual(expect.arrayContaining(before));
      await search(w, "alice", "claude", canaryBody("F1"));
      await noPrivateKeyAtRest(mark);
    });
    notBuilt("TC-CRYPT-008 clock step run", "needs control of the server host's real-time clock with the monotonic clock left running (libfaketime with FAKETIME_DONT_FAKE_MONOTONIC=1, or a virtual machine); the test seam moves only the server's own clock and a container cannot set the real-time clock; the key bound's monotonic age is covered by a server test (f72d2ef)");
    notBuilt("TC-CRYPT-030 (e)", "needs storage access that deletes and restores an item row (with a copy) during a write pause, and a way to trigger one sweep pass; not built in 2a");
    notBuilt("TC-CRYPT-030 (f)", "needs a server restart with the read log store removed and an item row deleted with storage access, and a way to trigger one sweep pass; not built in 2a");
    notBuilt("TC-CRYPT-031", "needs harness-generated signing key pairs, tokens signed by them with the claim set of a real access token, and storage access that adds or changes keyring records (restart supports key file and keyring states only); runs (c) to (e) also need signing-key rotation (REQ-SEC-067) and org key rotation, which are not built; not built in 2a");
    notBuilt("TC-CRYPT-030 (a)","the harness cannot point the server at a new empty item store while keeping this deployment's keyring and key file (restart supports key file and keyring states only); the sweep itself is covered by server tests");
    notBuilt("TC-CRYPT-030 (b)", "needs a seam or storage route that deletes and restores item rows (with a copy) and the server's documented per-pass bound N; not built in 2a");
    notBuilt("TC-CRYPT-030 (d)", "not written yet: needs storage access that changes the org record and puts it back, and a way to trigger one sweep pass before the next periodic unwrap");
    notBuilt("TC-CRYPT-030 (c)", "needs a seam or storage route that deletes one item row and puts it back, and a way to run one sweep pass on the moved clock; not built in 2a");
    notBuilt("TC-CRYPT-029", "backups and the documented restore are not built (slice 4)");
  });
}
