// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The integrity alert store in the database (REQ-CRYPT-130 items 1 to 4, plan Task 5): the serving role only raises through the definer function and never
// reads the operator reference; the function only raises; only the 90-day expiry removes a row; the checks keep a version alert subject-free; and the
// migration keeps and maps every earlier row.
import { readdirSync } from "node:fs";
import { runner } from "node-pg-migrate";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const ITEM_DIR = new URL("../../migrations", import.meta.url).pathname;
/** How many migrations to take back to reach the store just before 0065: 0065 and every later one. */
const FROM_0065 = readdirSync(ITEM_DIR).filter((f) => /^\d{4}_.*\.sql$/.test(f) && Number(f.slice(0, 4)) >= 65).length;
const raise = (db: TestDb["app"], kind: string, type: string, subject: string | null, ref: string | null, count: number, at: Date | string) =>
  db.query<{ inserted: boolean }>("select witan_alert_raise($1, $2, $3, $4, $5, $6) as inserted", [kind, type, subject, ref, count, at]).then((r) => r.rows[0]?.inserted);

describe("the integrity alert store", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => db?.stop());

  const row = async (kind: string) =>
    (await db.pool.query<{ subject_type: string; subject: string | null; operator_ref: string | null; first_at: Date; last_at: Date; occurrences: number }>(
      "select subject_type, subject, operator_ref, first_at, last_at, occurrences from integrity_alerts where kind = $1",
      [kind],
    )).rows;

  it("refuses the serving role any insert, update, delete or truncate, and the operator reference", async () => {
    await raise(db.app, "item_auth_failed", "item", null, "dek-1", 1, new Date());
    await expect(db.app.query("insert into integrity_alerts (kind, subject_type, first_at, last_at) values ('keyring', 'none', now(), now())")).rejects.toThrow(/permission denied/);
    await expect(db.app.query("update integrity_alerts set occurrences = 1")).rejects.toThrow(/permission denied/);
    await expect(db.app.query("delete from integrity_alerts")).rejects.toThrow(/permission denied/);
    await expect(db.app.query("truncate integrity_alerts")).rejects.toThrow(/permission denied/);
    await expect(db.app.query("select operator_ref from integrity_alerts")).rejects.toThrow(/permission denied/);
    await expect(db.app.query("select * from integrity_alerts")).rejects.toThrow(/permission denied/);
    expect((await db.app.query("select id, kind, subject_type, subject, first_at, last_at, occurrences from integrity_alerts")).rowCount).toBeGreaterThan(0);
  });

  it("only raises: never lowers the last time, never changes kind, subject, reference or first time; clamps the time and the count", async () => {
    const t0 = new Date(Date.now() - 3_600_000);
    expect(await raise(db.app, "person_record", "person", "usr_a", null, 1, t0)).toBe(true);
    expect(await raise(db.app, "person_record", "person", "usr_a", null, 0, new Date(t0.getTime() - 86_400_000))).toBe(false);
    let [r] = await row("person_record");
    expect(r?.first_at.getTime()).toBe(t0.getTime());
    expect(r?.last_at.getTime()).toBe(t0.getTime());
    expect(r?.occurrences).toBe(2);
    await raise(db.app, "person_record", "person", "usr_a", null, -5, t0);
    await raise(db.app, "person_record", "person", "usr_a", null, 5_000_000, t0);
    [r] = await row("person_record");
    expect(r?.occurrences).toBe(3 + 1_000_000);
    // A time ahead of the database's clock is clamped to it.
    await raise(db.app, "person_record", "person", "usr_a", null, 1, new Date(Date.now() + 365 * 86_400_000));
    [r] = await row("person_record");
    expect(r?.last_at.getTime()).toBeLessThanOrEqual(Date.now() + 60_000);
    expect(r?.first_at.getTime()).toBe(t0.getTime());
    expect(r?.subject).toBe("usr_a");
    // Another subject is another alert.
    expect(await raise(db.app, "person_record", "person", "usr_b", null, 1, t0)).toBe(true);
    expect(await row("person_record")).toHaveLength(2);
  });

  it("refuses a version alert with a subject, a shown subject with an operator reference, and an audit subject that is not a seq", async () => {
    await expect(raise(db.app, "item_auth_failed", "item", "usr_a", "dek-1", 1, new Date())).rejects.toThrow(/integrity_alerts_item_no_subject/);
    await expect(raise(db.app, "person_record", "person", "usr_a", "dek-1", 1, new Date())).rejects.toThrow(/integrity_alerts_shown_no_ref/);
    await expect(raise(db.app, "audit_chain", "audit_seq", "mac_mismatch@3", null, 1, new Date())).rejects.toThrow(/integrity_alerts_seq/);
    await expect(raise(db.app, "item_auth_failed", "scope", null, null, 1, new Date())).rejects.toThrow(/integrity_alerts_subject_type/);
  });

  it("expires a row 91 days after its last occurrence, keeps one of 89, and takes no argument; seen marks go with it", async () => {
    await db.pool.query("insert into integrity_alerts (kind, subject_type, first_at, last_at) values ('keyring', 'none', now() - interval '91 days', now() - interval '91 days')");
    await db.pool.query("insert into integrity_alerts (kind, subject_type, subject, first_at, last_at) values ('passkey_counter', 'person', 'usr_old', now() - interval '89 days', now() - interval '89 days')");
    const old = (await db.pool.query<{ id: string }>("select id from integrity_alerts where kind = 'keyring'")).rows[0]?.id;
    await db.app.query("insert into alert_seen (alert_id, person_handle) values ($1, 'usr_dave')", [old]);
    expect((await db.app.query<{ n: number }>("select witan_alert_expire() as n")).rows[0]?.n).toBe(1);
    expect(await row("keyring")).toHaveLength(0);
    expect(await row("passkey_counter")).toHaveLength(1);
    expect((await db.pool.query("select 1 from alert_seen where alert_id = $1", [old])).rowCount).toBe(0);
    await expect(db.app.query("select witan_alert_expire(1)")).rejects.toThrow(/does not exist/);
  });
});

describe("the alert store migration", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => db?.stop());

  it("keeps and maps one row of each earlier kind, folding the hours of one alert into one row", async () => {
    await runner({ databaseUrl: db.cfg.databaseUrl, dir: ITEM_DIR, direction: "down", count: FROM_0065, migrationsTable: "pgmigrations", log: () => undefined });
    const legacy: Array<[string, string, string, number]> = [
      ["auth_failed", "dek-1", "2026-12-01T10:00:00Z", 3],
      ["auth_failed", "dek-1", "2026-12-01T11:00:00Z", 2],
      ["missing_data_key", "dek-2", "2026-12-01T10:00:00Z", 1],
      ["bad_person_record", "person-record", "2026-12-02T10:00:00Z", 4],
      ["passkey_counter", "", "2026-12-02T10:00:00Z", 1],
      ["audit_chain", "mac_mismatch@17", "2026-12-03T10:00:00Z", 1],
      ["keyring", "org_key_lost", "2026-12-03T10:00:00Z", 1],
      ["bad_person_record", "directory-plaintext", "2026-12-03T10:00:00Z", 1],
      ["bad_state", "iv_9", "2026-12-03T10:00:00Z", 1],
    ];
    for (const [kind, key, hour, n] of legacy) await db.pool.query("insert into integrity_alerts (kind, key_id, hour, occurrences) values ($1, $2, $3, $4)", [kind, key, hour, n]);
    await runner({ databaseUrl: db.cfg.databaseUrl, dir: ITEM_DIR, direction: "up", count: FROM_0065, migrationsTable: "pgmigrations", log: () => undefined });
    const rows = (
      await db.pool.query<{ kind: string; subject_type: string; subject: string | null; operator_ref: string | null; first_at: Date; last_at: Date; occurrences: number }>(
        "select kind, subject_type, subject, operator_ref, first_at, last_at, occurrences from integrity_alerts order by kind, subject_type",
      )
    ).rows.map((r) => [r.kind, r.subject_type, r.subject, r.operator_ref, r.first_at.toISOString(), r.last_at.toISOString(), r.occurrences]);
    expect(rows).toEqual([
      ["audit_chain", "audit_seq", "17", null, "2026-12-03T10:00:00.000Z", "2026-12-03T10:00:00.000Z", 1],
      ["directory_plaintext", "none", null, null, "2026-12-03T10:00:00.000Z", "2026-12-03T10:00:00.000Z", 1],
      ["item_auth_failed", "item", null, "dek-1", "2026-12-01T10:00:00.000Z", "2026-12-01T11:00:00.000Z", 5],
      ["item_missing_data_key", "item", null, "dek-2", "2026-12-01T10:00:00.000Z", "2026-12-01T10:00:00.000Z", 1],
      ["keyring", "none", null, null, "2026-12-03T10:00:00.000Z", "2026-12-03T10:00:00.000Z", 1],
      ["passkey_counter", "person", null, null, "2026-12-02T10:00:00.000Z", "2026-12-02T10:00:00.000Z", 1],
      ["person_record", "person", null, null, "2026-12-02T10:00:00.000Z", "2026-12-02T10:00:00.000Z", 4],
      ["status_scope", "item", null, "iv_9", "2026-12-03T10:00:00.000Z", "2026-12-03T10:00:00.000Z", 1],
    ]);
  });
});
