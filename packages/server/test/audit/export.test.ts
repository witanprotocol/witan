// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { createSecretKey, randomBytes, type KeyObject } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { sealDetail } from "../../src/audit/detail.js";
import { UnknownAuditEpoch } from "../../src/audit/errors.js";
import { exportLine, verifyAndExport } from "../../src/audit/export.js";
import { verifyKeysFromOwner } from "../../src/audit/verify.js";
import { ownerAuditKeys } from "../../src/crypto/key-service.js";
import { computeMac } from "../../src/audit/mac.js";
import { recordMacInput, type AuditRecord } from "../../src/audit/record.js";
import type { AuditRow } from "../../src/audit/rows.js";
import type { VerifyResult } from "../../src/audit/schema-types.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { runAuditCli } from "../../src/cli/audit.js";
import { allRows, sampleEntry, startAuditForTest, type AuditHarness, type StoredRow } from "../helpers/audit.js";
import { validateAuditRecord, validateVerifyResult } from "../helpers/audit-schema.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const sealKey = createSecretKey(randomBytes(32));
const ORG = "org_01HZZZZZZZZZZZZZZZZZZZZZZZ";

function row(over: Partial<AuditRow> = {}, detail?: Buffer): AuditRow {
  return {
    seq: "7",
    org_id: ORG,
    epoch: 1,
    time_text: "2026-12-01T10:00:07.000Z",
    action_id: "act_00000000000000000000000007",
    actor_kind: "person",
    actor: "hndl_alice",
    agent: "",
    action: "account.email",
    refs: [["person", "hndl_alice", "subject"]],
    attrs: { change: "set" },
    counts: {},
    trace_id: "",
    detail: detail ?? null,
    mac: Buffer.alloc(32, 0xab),
    ...over,
  } as AuditRow;
}
const ctx = (r: AuditRow) => ({ orgId: r.org_id, actionId: r.action_id, seq: Number(r.seq), epoch: r.epoch });
const keyFor = (epoch: number): KeyObject => {
  if (epoch !== 1) throw new UnknownAuditEpoch();
  return sealKey;
};

describe("exportLine (REQ-AUD-050): one AuditRecord of the schema", () => {
  it("writes every field the record holds, leaves empty optional fields out, and validates against the schema", () => {
    const { line, failed } = exportLine(row(), { open: false });
    const o = JSON.parse(line) as Record<string, unknown>;
    expect(failed).toBe(false);
    expect(o).toEqual({
      org_id: ORG, seq: 7, epoch: 1, time: "2026-12-01T10:00:07.000Z", action_id: "act_00000000000000000000000007", actor_kind: "person", actor: "hndl_alice",
      action: "account.email", refs: [{ type: "person", id: "hndl_alice", role: "subject" }], attrs: { change: "set" }, counts: {}, mac: "ab".repeat(32),
    });
    expect(validateAuditRecord(o).ok).toBe(true);
    expect(line).not.toContain("\n");
  });

  it("a system record has no actor, a record with an agent, a trace and a reference without a role keeps them", () => {
    const sys = JSON.parse(exportLine(row({ actor_kind: "system", actor: "", refs: [] }), { open: false }).line) as Record<string, unknown>;
    expect(sys).not.toHaveProperty("actor");
    expect(validateAuditRecord(sys).ok).toBe(true);
    const full = JSON.parse(
      exportLine(row({ agent: "client-1", trace_id: "a".repeat(32), refs: [["scope", "scp_1", ""]], counts: { versions: 3 } }), { open: false }).line,
    ) as Record<string, unknown>;
    expect(full).toMatchObject({ agent: "client-1", trace_id: "a".repeat(32), refs: [{ type: "scope", id: "scp_1" }], counts: { versions: 3 } });
    expect((full.refs as Array<Record<string, unknown>>)[0]).not.toHaveProperty("role");
    expect(validateAuditRecord(full).ok).toBe(true);
  });

  it("a sealed detail is written as its stored bytes in base64url by default, and never opened", () => {
    const r = row();
    const sealed = sealDetail(sealKey, ctx(r), { request_ref: "TICKET-1" });
    const o = JSON.parse(exportLine({ ...r, detail: sealed }, { open: false }).line) as Record<string, unknown>;
    expect(o.detail_sealed).toBe(sealed.toString("base64url"));
    expect(o).not.toHaveProperty("detail");
    expect(JSON.stringify(o)).not.toContain("TICKET-1");
    expect(validateAuditRecord(o).ok).toBe(true);
  });

  it("with opened details the detail object is written instead of the sealed bytes", () => {
    const r = row();
    const sealed = sealDetail(sealKey, ctx(r), { request_ref: "TICKET-1" });
    const { line, failed } = exportLine({ ...r, detail: sealed }, { open: true, sealKey: keyFor });
    const o = JSON.parse(line) as Record<string, unknown>;
    expect(failed).toBe(false);
    expect(o.detail).toEqual({ request_ref: "TICKET-1" });
    expect(o).not.toHaveProperty("detail_sealed");
    expect(validateAuditRecord(o).ok).toBe(true);
  });

  it("a detail that fails to open is written as detail_error open_failed, never as text, and reported as failed", () => {
    const r = row();
    const sealed = sealDetail(sealKey, ctx(r), { request_ref: "TICKET-1" });
    const flipped = Buffer.from(sealed);
    flipped[flipped.length - 1] = (flipped[flipped.length - 1] as number) ^ 1;
    const other = sealDetail(sealKey, ctx(row({ seq: "9" })), { request_ref: "TICKET-OTHER" }); // sealed for another record
    const cases: Array<[string, AuditRow, ((epoch: number) => KeyObject) | undefined]> = [
      ["one byte changed", { ...r, detail: flipped }, keyFor],
      ["copied from another record", { ...r, detail: other }, keyFor],
      ["an epoch with no key", { ...r, epoch: 2, detail: sealed }, keyFor],
      ["no key service", { ...r, detail: sealed }, undefined],
    ];
    for (const [name, rr, keys] of cases) {
      const { line, failed } = exportLine(rr, { open: true, ...(keys ? { sealKey: keys } : {}) });
      const o = JSON.parse(line) as Record<string, unknown>;
      expect(failed, name).toBe(true);
      expect(o.detail_error, name).toBe("open_failed");
      expect(o, name).not.toHaveProperty("detail");
      expect(line, name).not.toContain("TICKET");
      expect(validateAuditRecord(o).ok, name).toBe(true);
    }
  });

  it("a record with no detail has none of the three fields in either mode", () => {
    for (const mode of [{ open: false }, { open: true, sealKey: keyFor }] as const) {
      const o = JSON.parse(exportLine(row(), mode).line) as Record<string, unknown>;
      expect(Object.keys(o).filter((x) => x.startsWith("detail"))).toEqual([]);
    }
  });
});

describe("exportLine: a row that cannot be rebuilt is written as stored, never thrown (fix round 1 item 1)", () => {
  it("refs, attrs and counts of the wrong shape give a line with empty values instead of an exception", () => {
    const { line } = exportLine(row({ refs: { x: 1 } as never, attrs: null as never, counts: "x" as never }), { open: false });
    const o = JSON.parse(line) as Record<string, unknown>;
    expect(o["seq"]).toBe(7);
    expect(o["refs"]).toEqual([]);
    expect(o["attrs"]).toEqual({});
    expect(o["counts"]).toEqual({});
  });
  it("a ref that is not a triple is left out", () => {
    const o = JSON.parse(exportLine(row({ refs: [["person", "a", "subject"], ["x"] as never] }), { open: false }).line) as { refs: unknown[] };
    expect(o.refs).toEqual([{ type: "person", id: "a", role: "subject" }]);
  });
});

describe("witan audit export (REQ-AUD-050)", () => {
  let k: Keyed;
  let h: AuditHarness;

  async function cli(args: string[]) {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runAuditCli(args, { cfg: k.db.cfg, clock: k.clock, out: (m) => out.push(m), err: (m) => err.push(m) });
    let result: VerifyResult | undefined;
    try {
      result = JSON.parse(err[err.length - 1] as string) as VerifyResult;
    } catch {
      result = undefined; // a usage error prints text, not a result
    }
    return { code, lines: out.map((l) => JSON.parse(l) as Record<string, unknown>), raw: out, err, result };
  }
  const state = async () => ({ records: await allRows(k.db.pool), floor: await h.owner.auditFloor(), epochs: await h.owner.auditEpochs() });

  /** A record the actions of this build never write: appended by hand with a valid MAC, to give the export a sealed detail. */
  async function insertWithDetail(seq: number, detailFor: number | "none", text: string): Promise<void> {
    const prev = (await allRows(k.db.pool)).find((r) => r.seq === seq - 1) as StoredRow;
    const rec: AuditRecord = {
      org_id: prev.org_id, seq, epoch: 1, time: `2026-12-02T10:00:${String(seq).padStart(2, "0")}.000Z`, action_id: `act_${String(seq).padStart(26, "0")}`,
      actor_kind: "system", actor: "", agent: "", action: "account.password_disable", refs: [{ type: "person", id: "hndl_x", role: "subject" }], attrs: {}, counts: {}, trace_id: "",
      detail: null,
    };
    const ctxFor = { orgId: rec.org_id, actionId: rec.action_id, seq: detailFor === "none" ? seq : detailFor, epoch: 1 };
    rec.detail = sealDetail(k.keys.auditSealKey(1), ctxFor, { request_ref: text });
    const mac = computeMac(k.keys.auditMacKey(1), recordMacInput(rec, prev.mac));
    await k.db.pool.query(
      `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
       values ($1, $2, 1, $3, $4, 'system', '', '', $5, $6::jsonb, '{}', '{}', '', $7, $8)`,
      [seq, rec.org_id, rec.time, rec.action_id, rec.action, JSON.stringify([["person", "hndl_x", "subject"]]), rec.detail, mac],
    );
  }

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    for (let i = 0; i < 11; i++) await withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry(`canary-subject-${i}`))));
    await k.db.pool.query("create table audit_copy as table audit_records");
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  beforeEach(async () => {
    await k.db.pool.query("truncate audit_records");
    await k.db.pool.query("insert into audit_records select * from audit_copy");
    await settleAllAlerts();
    await k.db.pool.query("delete from integrity_alerts where kind = 'audit_chain'");
  });

  it("verification and export read one snapshot: a record committed between the two is in neither, and the result says what the lines show (fix round 1 item 7)", async () => {
    const keys = await ownerAuditKeys(k.db.cfg, k.clock, { log: () => undefined });
    const lines: string[] = [];
    const floor0 = (await h.owner.auditFloor())!;
    const run = await verifyAndExport(
      {
        pool: k.db.app,
        ring: h.appRing,
        keys: verifyKeysFromOwner(keys as NonNullable<typeof keys>),
        // Between verification and export, another connection appends one more record and the floor moves with it.
        afterVerify: async () => void (await withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry("between"))))),
      },
      { keptHeads: [], range: {}, openDetails: false },
      (l) => lines.push(l),
    );
    expect(run.result.result).toBe("intact");
    expect(run.result.records_checked).toBe(12);
    expect(lines).toHaveLength(12);
    expect((await allRows(k.db.pool)).length).toBe(13);
    await h.owner.lowerAuditFloor(floor0); // the other tests start from the 12 records and the floor they had
  });

  it("the floor is read before the snapshot: a floor raised by an append that committed after the snapshot was taken is not compared with records the snapshot lacks", async () => {
    const keys = await ownerAuditKeys(k.db.cfg, k.clock, { log: () => undefined });
    const seen: string[] = [];
    const run = await verifyAndExport(
      { pool: k.db.app, ring: h.appRing, keys: verifyKeysFromOwner(keys as NonNullable<typeof keys>) },
      { keptHeads: [], range: {}, openDetails: false },
      (l) => seen.push(l),
    );
    expect(run.result.result).toBe("intact");
    expect(seen).toHaveLength(12);
  });

  it("a valid log: every record on its own line in seq order, the stored values, no detail field by default; the intact VerifyResult on stderr; exit 0; nothing changed", async () => {
    const before = await state();
    const r = await cli(["export"]);
    expect(r.code).toBe(0);
    expect(r.lines.map((l) => l.seq)).toEqual(Array.from({ length: 12 }, (_, i) => i + 1));
    for (const [i, stored] of before.records.entries()) {
      const line = r.lines[i] as Record<string, unknown>;
      expect(validateAuditRecord(line).ok, JSON.stringify(line)).toBe(true);
      expect(line).toMatchObject({ org_id: stored.org_id, epoch: stored.epoch, time: stored.time_text, action_id: stored.action_id, action: stored.action, mac: stored.mac.toString("hex") });
      expect(line.refs).toEqual(stored.refs.map(([type, id, role]) => ({ type, id, ...(role ? { role } : {}) })));
    }
    expect(r.result).toMatchObject({ result: "intact", records_checked: 12 });
    expect(validateVerifyResult(r.result).ok).toBe(true);
    expect(await state()).toEqual(before);
  });

  it("a changed record is still exported, as stored, and the exit status is non-zero with the broken result on stderr", async () => {
    await k.db.pool.query("update audit_records set actor = 'someone' where seq = 6");
    const r = await cli(["export"]);
    expect(r.code).toBe(2);
    expect(r.lines).toHaveLength(12);
    expect(r.lines[5]).toMatchObject({ seq: 6, actor: "someone" });
    expect(r.result).toMatchObject({ result: "broken", first_failure: { seq: 6, reason: "mac_mismatch" } });
  });

  it("a range writes only its records, and still verifies the whole chain", async () => {
    const ok = await cli(["export", "--from", "4", "--to", "6"]);
    expect(ok.code).toBe(0);
    expect(ok.lines.map((l) => l.seq)).toEqual([4, 5, 6]);
    expect(ok.result).toMatchObject({ result: "intact", records_checked: 12 });
    await k.db.pool.query("update audit_records set actor = 'someone' where seq = 9");
    const broken = await cli(["export", "--from", "4", "--to", "6"]);
    expect(broken.lines.map((l) => l.seq)).toEqual([4, 5, 6]);
    expect(broken.code).toBe(2);
    expect(broken.result).toMatchObject({ first_failure: { seq: 9, reason: "mac_mismatch" } });
    expect((await cli(["export", "--from", "11"])).lines.map((l) => l.seq)).toEqual([11, 12]);
    expect((await cli(["export", "--to", "2"])).lines.map((l) => l.seq)).toEqual([1, 2]);
    expect((await cli(["export", "--from", "50"])).lines).toEqual([]);
  });

  describe("sealed details", () => {
    beforeEach(async () => {
      await insertWithDetail(13, "none", "TICKET-13");
      await insertWithDetail(14, 99, "TICKET-ELSEWHERE"); // sealed for another record, with a valid MAC over its bytes
    });

    it("without --open-details the details stay sealed (the stored bytes in base64url), no text is opened and no alert is raised", async () => {
      const r = await cli(["export", "--from", "13"]);
      const stored = await allRows(k.db.pool);
      expect(r.lines[0]?.detail_sealed).toBe((stored.find((s) => s.seq === 13) as StoredRow).detail?.toString("base64url"));
      expect(r.lines[1]?.detail_sealed).toBeTypeOf("string");
      expect(JSON.stringify(r.lines)).not.toContain("TICKET");
      expect(r.code).toBe(0);
      expect(r.result).toMatchObject({ result: "intact" });
      expect(await h.alerts()).toEqual([]);
      for (const l of r.lines) expect(validateAuditRecord(l).ok).toBe(true);
    });

    it("with --open-details a detail opens into the detail object; one that fails is detail_error, raises the integrity alert, and the status is non-zero though the chain is intact", async () => {
      const r = await cli(["export", "--open-details", "--from", "13"]);
      expect(r.lines[0]?.detail).toEqual({ request_ref: "TICKET-13" });
      expect(r.lines[1]).toMatchObject({ seq: 14, detail_error: "open_failed" });
      expect(r.lines[1]).not.toHaveProperty("detail");
      expect(JSON.stringify(r.lines[1])).not.toContain("TICKET");
      expect(r.result).toMatchObject({ result: "intact" });
      expect(r.code).toBe(1);
      expect((await h.alerts()).map((a) => a.seq)).toEqual(["14"]);
    });

    it("(l) a detail copied from record x into record y: mac_mismatch at y, y is detail_error and never x's text", async () => {
      await k.db.pool.query("update audit_records set detail = (select detail from audit_records where seq = 13) where seq = 14");
      const r = await cli(["export", "--open-details", "--from", "13"]);
      expect(r.code).toBe(2);
      expect(r.result).toMatchObject({ result: "broken", first_failure: { seq: 14, reason: "mac_mismatch" } });
      expect(r.lines[0]?.detail).toEqual({ request_ref: "TICKET-13" });
      expect(r.lines[1]).toMatchObject({ seq: 14, detail_error: "open_failed" });
      expect(JSON.stringify(r.lines[1])).not.toContain("TICKET-13");
    });

    it("(b) one byte of a sealed detail changed: mac_mismatch at its record, exported as detail_error", async () => {
      await k.db.pool.query("update audit_records set detail = set_byte(detail, octet_length(detail) - 1, get_byte(detail, octet_length(detail) - 1) # 1) where seq = 13");
      const r = await cli(["export", "--open-details", "--from", "13"]);
      expect(r.result).toMatchObject({ first_failure: { seq: 13, reason: "mac_mismatch" } });
      expect(r.lines[0]).toMatchObject({ seq: 13, detail_error: "open_failed" });
    });

    it("with the key service not serving the records are still written (sealed), the result is an error and the status 3; opening is not possible", async () => {
      k.kf.remove();
      try {
        const sealed = await cli(["export", "--from", "13"]);
        expect(sealed.code).toBe(3);
        expect(sealed.result).toEqual({ result: "error", records_checked: 0, error: "key_service_unavailable" });
        expect(sealed.lines.map((l) => l.seq)).toEqual([13, 14]);
        expect(sealed.lines[0]).toHaveProperty("detail_sealed");
        const opened = await cli(["export", "--open-details", "--from", "13"]);
        expect(opened.code).toBe(3);
        expect(opened.lines[0]).toMatchObject({ seq: 13, detail_error: "open_failed" });
      } finally {
        k.kf.restore();
      }
    });
  });

  it("usage errors exit 64 and write nothing", async () => {
    for (const bad of [["export", "--from", "0"], ["export", "--from", "x"], ["export", "--to"], ["export", "--from", "5", "--to", "3"], ["export", "--nope"], ["export", "extra"], ["export", "--from", "1.5"]]) {
      const r = await cli(bad);
      expect(r.code, bad.join(" ")).toBe(64);
      expect(r.raw, bad.join(" ")).toEqual([]);
    }
  });
});
