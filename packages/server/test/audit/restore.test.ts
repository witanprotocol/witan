// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { AuditUnavailable } from "../../src/audit/errors.js";
import { floorTag } from "../../src/audit/mac.js";
import { countServingSessions } from "../../src/audit/restore.js";
import { startServingLock } from "../../src/audit/serving-lock.js";
import type { RestoreNotifier } from "../../src/audit/restore-notice.js";
import type { ChainHead, VerifyResult } from "../../src/audit/schema-types.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { verifyChain, verifyKeysFromService } from "../../src/audit/verify.js";
import { EXIT } from "../../src/cli/audit.js";
import { parseRestoreArgs, runRestoreCli, RestoreCliUsage, type RestoreHooks } from "../../src/cli/restore.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { readLogStartup, writesPausedUntil } from "../../src/items/read-log.js";
import { allRows, sampleEntry, startAuditForTest, startAuditRecords, type AuditHarness, type StoredRow } from "../helpers/audit.js";
import { makeWorld } from "../helpers/authz.js";
import { seedVersion } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const BACKUP = "2026-12-03T09:00:00Z";
const SRC = join(__dirname, "..", "..", "src");

const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? files(p) : p.endsWith(".ts") ? [p] : [];
  });

describe("witan restore (REQ-AUD-063, 062, 032, 043; REQ-CRYPT-062; REQ-SEC-071 items 3, 5, 6; TC-AUD-005)", () => {
  let k: Keyed;
  let h: AuditHarness;
  let heads: ChainHead[]; // H1 to H3, the records at seq 2 to 4 (seq 1 is audit.start)
  const q = (sql: string, params: unknown[] = []) => k.db.pool.query(sql, params);

  const headOf = (r: StoredRow): ChainHead => ({ org_id: r.org_id, seq: r.seq, epoch: r.epoch, mac: r.mac.toString("hex"), time: r.time_text });
  const audited = async (subject = "late") => {
    await k.keys.tick(); // the manual clock moves in minutes: renew the key service's lease first
    await withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry(subject))));
  };
  const rows = () => allRows(k.db.pool);
  const restart = async () => {
    await k.keys.tick();
    await h.stop();
    h = await startAuditForTest(k);
  };

  async function run(extra: { notifier?: RestoreNotifier; hooks?: RestoreHooks; backup?: string; args?: string[]; onOut?: (m: string) => void } = {}) {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runRestoreCli(extra.args ?? ["--backup-time", extra.backup ?? BACKUP, "--keep-keyring"], {
      cfg: k.db.cfg,
      clock: k.clock,
      out: (m) => {
        out.push(m);
        extra.onOut?.(m);
      },
      err: (m) => err.push(m),
      ...(extra.notifier ? { notifier: extra.notifier } : {}),
      // The harness holds serving-role sessions of its own, so the default count is replaced; the real count has its own test below.
      hooks: { servingSessions: async () => 0, ...(extra.hooks ?? {}) },
    });
    return { code, out: out.join("\n"), err: err.join("\n") };
  }

  const verify = async (keptHeads: ChainHead[] = []): Promise<VerifyResult> => {
    await k.keys.tick();
    return verifyChain({ keys: verifyKeysFromService(k.keys), ring: h.appRing, pool: k.db.app }, { keptHeads });
  };

  /** The item store of the backup: the log as it was at `seq`, the keyring left as it is (newer than the backup). */
  const cutLog = (seq: number) => q("delete from audit_records where seq > $1", [seq]);
  /** A keyring backup of the same age as the item store backup: the floor names the record at `seq`. */
  async function floorAt(seq: number): Promise<void> {
    const r = (await rows()).find((x) => x.seq === seq) as StoredRow;
    await h.owner.lowerAuditFloor({ orgId: r.org_id, epoch: r.epoch, seq, mac: r.mac, tag: floorTag(k.keys.auditMacKey(r.epoch), r.org_id, seq, r.mac) });
  }
  const restoreRecords = async () => (await rows()).filter((r) => r.action === "deployment.restore");
  const floorSeq = async () => (await h.owner.auditFloor())?.seq ?? null;
  const rl = async () => ({
    state: (await q("select window_seconds, encode(marker, 'hex') as marker, resume_at from read_log_state")).rows[0] as { window_seconds: number; marker: string | null; resume_at: Date | null },
    marker: (await q("select encode(marker, 'hex') as marker from readlog.marker")).rows[0]?.marker as string | undefined,
  });
  const nothingChanged = async () => ({ records: (await rows()).length, floor: await floorSeq(), rl: await rl() });

  beforeAll(async () => {
    k = await startKeyed();
    const w = await makeWorld(k.db.pool);
    await seedVersion({ keys: k.keys, ring: k.ring, pool: k.db.pool }, { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice });
  });
  afterAll(async () => {
    await h?.stop();
    await k.stop();
  });

  beforeEach(async () => {
    await k.keys.tick();
    if (h) await h.stop();
    h = await startAuditForTest(k);
    await q("truncate audit_records");
    await startAuditRecords(k, h.owner);
    await restart();
    for (let i = 0; i < 3; i++) {
      await audited(`s${i}`);
      k.clock.advanceMinutes(1);
    }
    heads = (await rows()).slice(1).map(headOf);
    await settleAllAlerts();
    await q("delete from integrity_alerts where kind = 'audit_chain'");
    await q("update read_log_state set resume_at = null, marker = null");
    await q("create table if not exists readlog.marker (singleton boolean primary key default true check (singleton), marker bytea not null check (length(marker) >= 16))");
    await q("delete from readlog.marker");
    await q("insert into readlog.marker (marker) select gen_random_bytes(16)");
    await q("update read_log_state set marker = (select marker from readlog.marker)");
  });

  describe("TC-AUD-005: a restore from a backup older than the log", () => {
    it("(a) the restored log holds H1 and H2; the records after the restore start with deployment.restore; verify gives intact, H3 explained by the restore", async () => {
      expect(heads.map((x) => x.seq)).toEqual([2, 3, 4]);
      await cutLog(3); // the item store backup was taken at H2; the keyring is newer, its floor still names H3
      k.clock.advanceMinutes(5);
      const r = await run();
      expect(r.code).toBe(EXIT.ok);
      const [rec] = await restoreRecords();
      expect(rec?.seq).toBe(4);
      expect(rec?.actor_kind).toBe("local_operator");
      expect(rec?.actor, "OI-34 B: the record names no operating system user").toBe("");
      expect(rec?.attrs).toEqual({ backup_time: BACKUP });
      expect(rec?.counts).toEqual({ restored_head_seq: 3, floor_seq_before: 4 });
      expect(await floorSeq()).toBe(4);
      await restart();
      const v = await verify(heads);
      expect(v.result).toBe("intact");
      if (v.result !== "intact") return;
      expect(v.expected_heads?.map((e) => [e.seq, e.found, e.explained_by_restore])).toEqual([
        [2, true, undefined],
        [3, true, undefined],
        [4, false, 4],
      ]);
    });

    it("(b) a head with one MAC byte changed gives kept_head_missing at its seq", async () => {
      await cutLog(3);
      k.clock.advanceMinutes(5);
      await run();
      await restart();
      const bad = { ...(heads[0] as ChainHead), mac: (heads[0] as ChainHead).mac.replace(/^./, (c) => (c === "0" ? "1" : "0")) };
      expect(await verify([bad])).toMatchObject({ result: "broken", first_failure: { seq: 2, reason: "kept_head_missing" } });
    });

    it("(c) the newest record deleted after the restore: below_floor at its seq; with the floor raise suppressed, kept_head_missing at its seq", async () => {
      await cutLog(3);
      k.clock.advanceMinutes(5);
      await run();
      await restart();
      k.clock.advanceMinutes(1);
      await audited("h4");
      const h4 = headOf((await rows()).at(-1) as StoredRow);
      await q("delete from audit_records where seq = $1", [h4.seq]);
      expect(await verify([h4])).toMatchObject({ result: "broken", first_failure: { seq: h4.seq, reason: "below_floor" }, expected_heads: [{ seq: h4.seq, found: false }] });

      // The same with the floor raise to the newest record suppressed by a fault: the floor stays below it and the missing head is the failure.
      await floorAt(4); // back to the restore record: the owner repairs what the deleted record left behind
      await restart();
      (h.appRing as { raiseAuditFloor: unknown }).raiseAuditFloor = async () => false;
      await audited("h5");
      const h5 = headOf((await rows()).at(-1) as StoredRow);
      await q("delete from audit_records where seq = $1", [h5.seq]);
      expect(await verify([h5])).toMatchObject({ result: "broken", first_failure: { seq: h5.seq, reason: "kept_head_missing" } });
    });

    it("(d) only the read log marker changed and the newest record deleted: the pause starts, no deployment.restore record, below_floor", async () => {
      await q("update readlog.marker set marker = gen_random_bytes(16)");
      await q("delete from audit_records where seq = $1", [heads[2]?.seq]);
      const before = await floorSeq();
      await readLogStartup(k.db.cfg, k.clock, () => undefined);
      expect(await writesPausedUntil(k.db.app, k.clock)).not.toBeNull();
      expect(await restoreRecords()).toHaveLength(0);
      expect(await floorSeq()).toBe(before);
      expect(await verify()).toMatchObject({ result: "broken", first_failure: { seq: heads[2]?.seq, reason: "below_floor" } });
    });
  });

  describe("the audit steps and the stops between them (Cass I2, P1)", () => {
    it("on an unchanged deployment it still writes a restore record (it cannot tell)", async () => {
      k.clock.advanceMinutes(5);
      const r = await run();
      expect(r.code).toBe(EXIT.ok);
      const [rec] = await restoreRecords();
      expect(rec?.counts).toEqual({ restored_head_seq: 4, floor_seq_before: 4 });
    });

    it("a stop after the record and before the floor write, keyring newer than the item store: restart fails closed; a rerun gives two restore records and intact", async () => {
      await cutLog(3);
      k.clock.advanceMinutes(5);
      await expect(run({ hooks: { afterRecord: () => Promise.reject(new Error("stop")) } })).rejects.toThrow("stop");
      expect(await restoreRecords()).toHaveLength(1);
      expect(await floorSeq()).toBe(4); // the old floor, naming a record the restored log holds only with another MAC
      await restart();
      await expect(audited("blocked")).rejects.toBeInstanceOf(AuditUnavailable);
      k.clock.advanceMinutes(1);
      expect((await run()).code).toBe(EXIT.ok);
      expect(await restoreRecords()).toHaveLength(2);
      await restart();
      expect((await verify()).result).toBe("intact");
      await audited("serving again");
    });

    it("a stop after the record and before the floor write, keyring as old as the item store: restart serves, the floor is never below the restored head, and the next append raises it past the record", async () => {
      await cutLog(3);
      await floorAt(3);
      k.clock.advanceMinutes(5);
      await expect(run({ hooks: { afterRecord: () => Promise.reject(new Error("stop")) } })).rejects.toThrow("stop");
      expect(await floorSeq()).toBe(3);
      expect(await restoreRecords()).toHaveLength(1);
      await restart();
      await audited("next");
      expect(await floorSeq()).toBe(5);
      expect((await verify()).result).toBe("intact");
    });

    it("the floor is never lowered without its record: at every step it still holds the old value, and the record exists when it moves", async () => {
      await cutLog(3);
      k.clock.advanceMinutes(5);
      const seen: Array<[string, number | null, number]> = [];
      const at = (name: string) => async () => void seen.push([name, await floorSeq(), (await restoreRecords()).length]);
      await run({ hooks: { afterPause: at("pause"), afterReadLog: at("readlog"), afterVerify: at("verify"), afterRecord: at("record") } });
      expect(seen).toEqual([
        ["pause", 4, 0],
        ["readlog", 4, 0],
        ["verify", 4, 0],
        ["record", 4, 1],
      ]);
      const f = await h.owner.auditFloor();
      expect(f?.mac.equals((await restoreRecords())[0]?.mac as Buffer)).toBe(true);
    });

    it("a floor whose tag does not verify gives floor_seq_before 0 and is reported as floor_invalid", async () => {
      const f = (await h.owner.auditFloor()) as NonNullable<Awaited<ReturnType<typeof h.owner.auditFloor>>>;
      await h.owner.lowerAuditFloor({ orgId: f.orgId, epoch: f.epoch, seq: f.seq, mac: f.mac, tag: Buffer.alloc(32, 7) });
      k.clock.advanceMinutes(5);
      const r = await run();
      expect(r.out + r.err).toContain("floor_invalid");
      expect((await restoreRecords())[0]?.counts).toEqual({ restored_head_seq: 4, floor_seq_before: 0 });
      expect(await floorSeq()).toBe(5);
    });

    it("a broken chain raises the integrity alert and the command still completes the audit steps, exiting 2", async () => {
      await q("update audit_records set mac = gen_random_bytes(32) where seq = 3");
      k.clock.advanceMinutes(5);
      const r = await run();
      expect(r.code).toBe(EXIT.broken);
      expect(await restoreRecords()).toHaveLength(1);
      expect((await h.alerts()).length).toBeGreaterThan(0);
      expect(r.out + r.err).toContain("mac_mismatch");
    });

    it("an empty log is refused and nothing changes", async () => {
      await q("truncate audit_records");
      const before = await nothingChanged();
      const r = await run();
      expect(r.code).toBe(EXIT.failed);
      expect(await nothingChanged()).toEqual(before);
    });
  });

  describe("the notice (Kai Q8) and what is not built", () => {
    it("the default notifier says no notice channel exists, and the output names every step that is not built and never calls the restore complete", async () => {
      const r = await run();
      const text = r.out + r.err;
      expect(text).toMatch(/no notice channel/i);
      for (const step of ["removing the rows of deleted notes", "hiding again the shared notes that were built on a deleted note", "REQ-CRYPT-115", "projection rebuild", "window in force before the overwrite"]) expect(text).toContain(step);
      expect(text).not.toMatch(/restore complete/i);
    });

    it("the notifier runs inside the record's transaction: it sees the record, nobody else does yet", async () => {
      let sawInside: number | undefined;
      let sawOutside: number | undefined;
      const notifier: RestoreNotifier = {
        channel: true,
        async notify(client) {
          sawInside = (await client.query("select 1 from audit_records where action = 'deployment.restore'")).rowCount ?? 0;
          sawOutside = (await q("select 1 from audit_records where action = 'deployment.restore'")).rowCount ?? 0;
        },
      };
      await run({ notifier });
      expect([sawInside, sawOutside]).toEqual([1, 0]);
    });

    it("a notifier that throws rolls the record back: no restore record and the floor is unchanged", async () => {
      const before = await nothingChanged();
      await expect(run({ notifier: { channel: true, notify: () => Promise.reject(new Error("no channel")) } })).rejects.toThrow("no channel");
      expect(await restoreRecords()).toHaveLength(0);
      expect(await floorSeq()).toBe(before.floor);
    });
  });

  describe("step (0): the read log and the write pause (REQ-SEC-071 items 3, 5, 6; REQ-CRYPT-118 items 2, 3)", () => {
    const entries = async () => Number((await q("select count(*) as n from readlog.entries")).rows[0]?.n);
    const fileNodes = async () =>
      (await q("select c.relname, c.relfilenode::text as f from pg_class c join pg_inherits i on i.inhrelid = c.oid where i.inhparent = 'readlog.entries'::regclass order by 1")).rows as Array<{ relname: string; f: string }>;
    async function fillReadLog() {
      await q("select readlog.ensure_partitions()");
      await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ('alice', 'v1', 's1'), ('bob', 'v2', 's1')");
    }

    it("with both markers equal before the run, it pauses writes for the window or longer, gives both markers a new equal value, and empties the store into new storage files", async () => {
      await fillReadLog();
      const before = await rl();
      expect(before.marker).toBe(before.state.marker);
      const nodes = await fileNodes();
      expect(await entries()).toBe(2);
      k.clock.advanceMinutes(5);
      await run();
      const after = await rl();
      expect(after.marker).toBe(after.state.marker);
      expect(after.marker).not.toBe(before.marker);
      expect(after.state.resume_at?.getTime()).toBeGreaterThanOrEqual(k.clock.now().getTime() + after.state.window_seconds * 1000);
      expect(await entries()).toBe(0);
      const now = await fileNodes();
      expect(now.map((x) => x.relname)).toEqual(nodes.map((x) => x.relname));
      expect(now.every((x, i) => x.f !== nodes[i]?.f)).toBe(true);
      expect(await writesPausedUntil(k.db.app, k.clock)).not.toBeNull();
    });

    it("marks the search index not ready, so the next start builds it from the restored items (REQ-CRYPT-062)", async () => {
      await q("insert into search.state (built_at, model_id, row_count) values (now(), 'any', 0) on conflict do nothing");
      const r = await run();
      expect((await q("select 1 from search.state")).rowCount).toBe(0);
      expect(r.out).toMatch(/search index: .*next start/);
    });

    const stop = () => Promise.reject(new Error("stop"));
    it.each<[string, Parameters<typeof run>[0], number]>([
      ["after the deletes are in the keyring, before the item store changed", { onOut: (m) => { if (m.startsWith("erasure log:")) throw new Error("stop"); } }, 1],
      ["after the pause started", { hooks: { afterPause: stop } }, 0],
      ["before the restore record", { hooks: { afterReadLog: stop } }, 0],
      ["nowhere", {}, 0],
    ])("ends every open request to bring a hidden note back, when it stopped %s and --continue finished it (REQ-CRYPT-062)", async (where, extra, left) => {
      const open = async () => [(await q("select 1 from restore_requests")).rowCount, (await q("select 1 from restore_confirmations")).rowCount];
      await q("insert into restore_requests select id, true, 'ph_x', 'act_x', now(), '{}', '{}' from item_versions limit 1");
      await q("insert into restore_confirmations (version_id, scope_id, confirmed_by, confirmed_at) select version_id, 'sc_x', 'ph_y', now() from restore_requests");
      expect(await open()).toEqual([1, 1]);
      if (where === "nowhere") expect((await run()).code).toBe(EXIT.ok);
      else {
        await expect(run(extra)).rejects.toThrow("stop");
        expect(await open()).toEqual([left, left]);
        expect((await run({ args: ["--continue"] })).code).toBe(EXIT.ok);
      }
      expect(await open()).toEqual([0, 0]);
    });

    it("the next start keeps the pause, and writes stay paused", async () => {
      await run();
      const until = (await rl()).state.resume_at;
      await readLogStartup(k.db.cfg, k.clock, () => undefined);
      expect((await rl()).state.resume_at).toEqual(until);
      expect(await writesPausedUntil(k.db.app, k.clock)).not.toBeNull();
    });

    it("a stop after the pause transaction and before the read log transaction leaves the pause in force, the next start keeps it, and a rerun empties the store", async () => {
      await fillReadLog();
      await expect(run({ hooks: { afterPause: () => Promise.reject(new Error("stop")) } })).rejects.toThrow("stop");
      const s = await rl();
      expect(s.state.resume_at).not.toBeNull();
      expect(s.marker).not.toBe(s.state.marker); // the markers are unequal: the next start pauses again
      expect(await entries()).toBe(2);
      await readLogStartup(k.db.cfg, k.clock, () => undefined);
      expect(await writesPausedUntil(k.db.app, k.clock)).not.toBeNull();
      expect((await run()).code).toBe(EXIT.ok);
      expect(await entries()).toBe(0);
    });

    it("a stop after step (0) and before the restore record leaves the pause in force and writes no record", async () => {
      await expect(run({ hooks: { afterReadLog: () => Promise.reject(new Error("stop")) } })).rejects.toThrow("stop");
      expect(await restoreRecords()).toHaveLength(0);
      expect(await writesPausedUntil(k.db.app, k.clock)).not.toBeNull();
    });

    it("a failure in a later audit step leaves the pause in force", async () => {
      await expect(run({ notifier: { channel: true, notify: () => Promise.reject(new Error("x")) } })).rejects.toThrow();
      expect(await writesPausedUntil(k.db.app, k.clock)).not.toBeNull();
    });

    it("a run during a pause never sets an earlier resume time", async () => {
      const far = new Date(k.clock.now().getTime() + 30 * 86_400_000);
      await q("update read_log_state set resume_at = $1", [far]);
      await run();
      expect((await rl()).state.resume_at?.getTime()).toBeGreaterThanOrEqual(far.getTime());
    });

    it("a missing read log store is created again, empty, with the marker", async () => {
      await q("drop schema readlog cascade");
      await run();
      expect(await entries()).toBe(0);
      const s = await rl();
      expect(s.marker).toBe(s.state.marker);
      expect(s.marker).toBeTruthy();
    });
  });

  describe("before the server serves, and from the CLI only", () => {
    it("refuses while a serving-role session is connected, names the condition and changes nothing", async () => {
      const before = await nothingChanged();
      const r = await run({ hooks: { servingSessions: async () => 1 } });
      expect(r.code).toBe(EXIT.failed);
      expect(r.err).toMatch(/connected/i);
      expect(await nothingChanged()).toEqual(before);
    });

    it("an idle running server (it holds the serving lock, nothing else connected, no session counted) refuses the restore and changes nothing (call 26)", async () => {
      const before = await nothingChanged();
      const server = await startServingLock({ connectionString: runtimeConfig(k.db.cfg).databaseUrl, log: () => undefined });
      try {
        const r = await run(); // the real lock, the session count replaced by 0 as everywhere in this file
        expect(r.code).toBe(EXIT.failed);
        expect(r.err).toMatch(/server is running/i);
        expect(await nothingChanged()).toEqual(before);
      } finally {
        await server.close();
      }
      const again = await run();
      expect(again.code).not.toBe(EXIT.failed);
    });

    it("the restore holds the serving lock for its whole run: a second restore is refused while the first is stopped between steps", async () => {
      let second: { code: number; err: string } | undefined;
      const r = await run({
        hooks: {
          afterVerify: async () => {
            second = await run();
          },
        },
      });
      expect(r.code).toBeLessThanOrEqual(EXIT.broken);
      expect(second?.code).toBe(EXIT.failed);
      expect(second?.err).toMatch(/server is running|serving lock/i);
    });

    it("a restored log written under a later epoch than the keyring holds refuses before the pause starts", async () => {
      await q("update audit_records set epoch = 2 where seq = (select max(seq) from audit_records)");
      try {
        const before = await nothingChanged();
        const r = await run();
        expect(r.code).toBe(EXIT.failed);
        expect(r.err).toMatch(/later audit epoch/);
        expect(await nothingChanged()).toEqual(before);
      } finally {
        await q("update audit_records set epoch = 1 where epoch = 2");
      }
    });

    it("the read log is emptied before its marker is written: the marker survives the emptying, and the two markers end equal", async () => {
      await q("select readlog.ensure_partitions()");
      await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ('alice', 'v1', 's1')");
      let entriesAtAfterPause = -1;
      const r = await run({
        hooks: {
          afterPause: async () => {
            entriesAtAfterPause = Number((await q("select count(*) as n from readlog.entries")).rows[0]?.n);
          },
        },
      });
      expect(r.code).toBeLessThanOrEqual(EXIT.broken);
      expect(entriesAtAfterPause).toBe(1); // the hook runs after the resume time is stored, before the emptying and before the read log marker
      const state = await rl();
      expect(Number((await q("select count(*) as n from readlog.entries")).rows[0]?.n)).toBe(0);
      expect(state.marker).toBe(state.state.marker);
    });

    it("the session count sees a connected witan_app session on the item store and the keyring, and no other role", async () => {
      const before = await countServingSessions(k.db.cfg);
      const rt = runtimeConfig(k.db.cfg);
      const item = new pg.Client({ connectionString: rt.databaseUrl });
      const ring = new pg.Client({ connectionString: rt.keyringDatabaseUrl });
      await item.connect();
      await ring.connect();
      try {
        expect(await countServingSessions(k.db.cfg)).toBe(before + 2);
      } finally {
        await item.end();
        await ring.end();
      }
    });

    it("a server start over a restored item store with a newer keyring floor writes no restore record and does not touch the floor", async () => {
      await cutLog(3);
      await q("update readlog.marker set marker = gen_random_bytes(16)");
      const before = await floorSeq();
      await readLogStartup(k.db.cfg, k.clock, () => undefined);
      expect(await restoreRecords()).toHaveLength(0);
      expect(await floorSeq()).toBe(before);
    });

    it("usage: --backup-time is required and must be RFC 3339, and the operator says what is known of the deletes since; the parse is strict", () => {
      const time = ["--backup-time", BACKUP];
      const kept = "--keep-keyring";
      const given = { backupTime: BACKUP, keepKeyring: false, erasureLogs: [], lossStated: false, histories: [], left: [], late: null };
      expect(parseRestoreArgs([...time, kept])).toEqual({ ...given, keepKeyring: true });
      expect(parseRestoreArgs(["--erasure-log", "/x.jsonl", "--erasure-log-lost", ...time, "--late-copy", "12", "--erasure-log", "/y.jsonl"])).toEqual({ ...given, erasureLogs: ["/x.jsonl", "/y.jsonl"], lossStated: true, late: 12 });
      expect(parseRestoreArgs([...time, kept, "--accept-history", "act_1", "--accept-history", "act_4", "--leave-history", "act_2", "--leave-history", "act_3"])).toMatchObject({ histories: ["act_1", "act_4"], left: ["act_2", "act_3"] });
      expect(parseRestoreArgs([...time, kept, "--erasure-log", "/x", "--erasure-log-lost"])).toMatchObject({ lossStated: true });
      // The command that finishes needs nothing else, and takes nothing else.
      expect(parseRestoreArgs(["--continue"])).toBe("continue");
      for (const bad of [
        [kept], ["--backup-time"], ["--backup-time", "yesterday", kept], [...time, kept, "--force"], [...time, kept, "extra"], [...time, kept, kept], [...time, "--erasure-log"], [...time, kept, "--accept-history"], [...time, ...time, kept],
        ["--continue", kept], [...time, kept, "--continue"], ...["preview", "-1", "all"].map((n) => [...time, kept, "--late-copy", n]), [...time, kept, "--late-copy"],
      ]) {
        expect(() => parseRestoreArgs(bad), bad.join(" ")).toThrow(RestoreCliUsage);
      }
      expect(() => parseRestoreArgs([...time, kept, "--leave-history"])).toThrow(/--leave-history needs the action ID/);
      expect(() => parseRestoreArgs([...time, kept, "--erasure-log-lost"])).toThrow(/there is no loss to state/);
      expect(() => parseRestoreArgs(time)).toThrow(/--erasure-log <file>.*--erasure-log-lost.*--keep-keyring/s);
    });

    it("the floor-lowering call and the pause start are reachable only from the restore modules (import scan)", () => {
      const use = (needle: RegExp) => files(SRC).filter((f) => needle.test(readFileSync(f, "utf8")) && !f.endsWith("keyring/store.ts") && !f.endsWith("items/read-log.ts"));
      expect(use(/\blowerAuditFloor\b/).map((f) => f.slice(SRC.length + 1))).toEqual(["audit/restore.ts"]);
      expect(use(/\breplayErasureLog\b/).map((f) => f.slice(SRC.length + 1))).toEqual(["cli/restore.ts"]);
      expect(use(/\bstartPause\b/).map((f) => f.slice(SRC.length + 1))).toEqual(["cli/restore.ts"]);
    });
  });
});
