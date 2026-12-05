// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createSecretKey, randomBytes, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { UnknownAuditEpoch } from "../../src/audit/errors.js";
import { computeMac, floorTag, GENESIS } from "../../src/audit/mac.js";
import { formatTime, recordMacInput, type AuditRecord } from "../../src/audit/record.js";
import type { AuditRow } from "../../src/audit/rows.js";
import type { ChainHead } from "../../src/audit/schema-types.js";
import { verifyRows, type RowSource, type VerifyKeys } from "../../src/audit/verify.js";
import { KeyServiceUnavailable } from "../../src/crypto/key-service.js";
import type { AuditFloorRow } from "../../src/keyring/store.js";

const ORG = "org_01HZZZZZZZZZZZZZZZZZZZZZZZ";
const BASE = Date.parse("2026-12-01T10:00:00.000Z");
const KEYS_BY_EPOCH = new Map<number, KeyObject>([
  [1, createSecretKey(randomBytes(32))],
  [2, createSecretKey(randomBytes(32))],
]);
const keysFor = (known: number[]): VerifyKeys => ({
  serving: () => true,
  orgId: ORG,
  macKey(epoch) {
    const k = KEYS_BY_EPOCH.get(epoch);
    if (!known.includes(epoch) || !k) throw new UnknownAuditEpoch();
    return k;
  },
});
const KEYS = keysFor([1]);

interface Spec {
  org?: string;
  epoch?: number;
  override?: Partial<AuditRow>;
}

/** A chain of `n` valid rows; `spec(seq)` changes one row before its MAC is computed. */
function chain(n: number, spec: (seq: number) => Spec = () => ({})): AuditRow[] {
  const rows: AuditRow[] = [];
  let prev: Buffer = GENESIS;
  for (let seq = 1; seq <= n; seq++) {
    const s = spec(seq);
    const restore = s.override?.action === "deployment.restore";
    const rec: AuditRecord = {
      org_id: s.org ?? ORG,
      seq,
      epoch: s.epoch ?? 1,
      time: formatTime(new Date(BASE + seq * 1000)),
      action_id: `act_${String(seq).padStart(26, "0")}`,
      actor_kind: seq === 1 ? "system" : restore ? "local_operator" : "system",
      actor: restore ? "operator" : "",
      agent: "",
      action: seq === 1 ? "audit.start" : "account.password_disable",
      refs: seq === 1 ? [] : [{ type: "person", id: `person${seq}`, role: "subject" }],
      attrs: {},
      counts: {},
      trace_id: "",
      detail: null,
    };
    const row = {
      ...rec,
      time_text: rec.time,
      refs: rec.refs.map((x) => [x.type, x.id, x.role]),
      mac: Buffer.alloc(32),
    } as unknown as AuditRow;
    Object.assign(row, s.override ?? {});
    const forMac: AuditRecord = { ...rec, action: row.action, actor_kind: row.actor_kind, actor: row.actor, counts: row.counts, attrs: row.attrs };
    row.mac = computeMac(KEYS_BY_EPOCH.get(rec.epoch) as KeyObject, recordMacInput(forMac, prev));
    prev = row.mac;
    rows.push(row);
  }
  return rows;
}

const clone = (rows: AuditRow[]): AuditRow[] => rows.map((r) => ({ ...r, mac: Buffer.from(r.mac) }));

function memSource(rows: AuditRow[]): RowSource {
  const sorted = [...rows].sort((a, b) => Number(a.seq) - Number(b.seq));
  return {
    after: async (after, limit) => sorted.filter((r) => Number(r.seq) > after).slice(0, limit),
    at: async (seqs) => sorted.filter((r) => seqs.includes(Number(r.seq))).map((r) => ({ seq: Number(r.seq), epoch: r.epoch, mac: r.mac })),
  };
}

const floorAt = (rows: AuditRow[], seq: number, o: { tag?: Buffer; mac?: Buffer; epoch?: number } = {}): AuditFloorRow => {
  const mac = o.mac ?? (rows.find((r) => Number(r.seq) === seq)?.mac as Buffer);
  const epoch = o.epoch ?? 1;
  return { orgId: ORG, epoch, seq, mac, tag: o.tag ?? floorTag(KEYS_BY_EPOCH.get(epoch) as KeyObject, ORG, seq, mac), raisedAt: new Date(BASE) };
};
const badTag = Buffer.alloc(32, 7);
const headOf = (r: AuditRow): ChainHead => ({ org_id: r.org_id, seq: Number(r.seq), epoch: r.epoch, mac: r.mac.toString("hex"), time: r.time_text });

const N = 12;
const K = 6;
const run = (rows: AuditRow[], floor: AuditFloorRow | null, keptHeads: ChainHead[] = [], keys: VerifyKeys = KEYS) => verifyRows(memSource(rows), { keys, floor, keptHeads });

describe("verifyRows: the checks of REQ-AUD-040", () => {
  const good = chain(N);
  const floor = floorAt(good, N);

  it("control: an intact chain reports the number of records and its head, and no failure", async () => {
    expect(await run(good, floor)).toEqual({ result: "intact", records_checked: N, head: headOf(good[N - 1] as AuditRow) });
  });

  const cases: Array<[string, (rows: AuditRow[]) => AuditRow[], string, number, number]> = [
    ["(a) a class M field of record k changed", (r) => r.map((x) => (Number(x.seq) === K ? { ...x, actor: "someone" } : x)), "mac_mismatch", K, K - 1],
    ["(c) the stored MAC of record k changed", (r) => r.map((x) => (Number(x.seq) === K ? { ...x, mac: Buffer.alloc(32, 1) } : x)), "mac_mismatch", K, K - 1],
    ["(d) record k deleted", (r) => r.filter((x) => Number(x.seq) !== K), "sequence_gap", K, K - 1],
    [
      "(e) a record inserted after k, every later record renumbered",
      (r) => [
        ...r.slice(0, K),
        { ...(r[K] as AuditRow), seq: K + 1, mac: Buffer.alloc(32, 2) },
        ...r.slice(K).map((x) => ({ ...x, seq: Number(x.seq) + 1 })),
      ],
      "mac_mismatch",
      K + 1,
      K,
    ],
    [
      "(f) the seq of records k and k + 1 swapped",
      (r) => r.map((x) => (Number(x.seq) === K ? { ...x, seq: K + 1 } : Number(x.seq) === K + 1 ? { ...x, seq: K } : x)),
      "mac_mismatch",
      K,
      K - 1,
    ],
    ["(g) the record with seq 1 deleted", (r) => r.filter((x) => Number(x.seq) !== 1), "missing_start", 1, 0],
    ["(h) every record deleted", () => [], "missing_start", 1, 0],
    ["(i) the epoch of record k raised beyond the current one", (r) => r.map((x) => (Number(x.seq) === K ? { ...x, epoch: 2 } : x)), "unknown_epoch", K, K - 1],
    ["(j) another deployment's whole log", () => chain(N, () => ({ org: "org_01HYYYYYYYYYYYYYYYYYYYYYYY" })), "mac_mismatch", 1, 0],
    ["seq 1 is another action", (r) => r.map((x) => (Number(x.seq) === 1 ? { ...x, action: "account.password_disable" } : x)), "missing_start", 1, 0],
    ["a seq twice", (r) => [...r.slice(0, K), { ...(r[K - 1] as AuditRow) }, ...r.slice(K)], "sequence_duplicate", K, K],
  ];
  for (const [name, change, reason, seq, checked] of cases) {
    it(`${name}: broken, ${reason} at ${seq}`, async () => {
      const r = await run(change(clone(good)), floor);
      expect(r).toEqual({ result: "broken", records_checked: checked, first_failure: { seq, reason } });
    });
  }

  it("a record whose epoch is lower than the previous record's reports epoch_order, not the MAC failure it also has", async () => {
    const two = keysFor([1, 2]);
    const rows = chain(N, (seq) => ({ epoch: seq >= 3 && seq !== K ? 2 : 1 }));
    expect(await run(rows, floorAt(rows, N, { epoch: 2 }), [], two)).toMatchObject({ result: "broken", first_failure: { seq: K, reason: "epoch_order" } });
  });

  it("a chain that moves from epoch 1 to 2 and holds both keys is intact", async () => {
    const two = keysFor([1, 2]);
    const rows = chain(N, (seq) => ({ epoch: seq >= 7 ? 2 : 1 }));
    expect(await run(rows, floorAt(rows, N, { epoch: 2 }), [], two)).toMatchObject({ result: "intact", records_checked: N });
  });

  it("(k) the newest record deleted: below_floor at the floor's seq; the kept head H is reported broken and not found", async () => {
    const h = headOf(good[N - 1] as AuditRow);
    const cut = good.slice(0, N - 1);
    expect(await run(cut, floor)).toEqual({ result: "broken", records_checked: N - 1, first_failure: { seq: N, reason: "below_floor" } });
    expect(await run(cut, floor, [h])).toEqual({
      result: "broken",
      records_checked: N - 1,
      first_failure: { seq: N, reason: "below_floor" },
      expected_heads: [{ seq: N, epoch: 1, mac: h.mac, time: h.time, found: false }],
    });
  });

  it("(m) a floor set to an earlier record with any tag: floor_invalid at the floor's seq", async () => {
    expect(await run(good, floorAt(good, 5, { tag: badTag }))).toMatchObject({ result: "broken", first_failure: { seq: 5, reason: "floor_invalid" } });
  });

  it("a floor with a valid tag naming a MAC the log does not hold: below_floor at its seq", async () => {
    expect(await run(good, floorAt(good, 5, { mac: Buffer.alloc(32, 9) }))).toMatchObject({ first_failure: { seq: 5, reason: "below_floor" } });
  });

  it("a floor of another organisation, or of an epoch with no key, is floor_invalid", async () => {
    expect(await run(good, { ...floor, orgId: "org_other" })).toMatchObject({ first_failure: { seq: N, reason: "floor_invalid" } });
    expect(await run(good, { ...floor, epoch: 2 })).toMatchObject({ first_failure: { seq: N, reason: "floor_invalid" } });
  });

  it("(n) runs 1 to 3: seq 1 and no floor; nothing and no floor; seq 1 and the floor kept", async () => {
    expect(await run(good.slice(0, 1), null)).toEqual({ result: "broken", records_checked: 1, first_failure: { seq: 1, reason: "floor_invalid" } });
    expect(await run([], null)).toEqual({ result: "broken", records_checked: 0, first_failure: { seq: 1, reason: "missing_start" } });
    expect(await run(good.slice(0, 1), floor)).toEqual({ result: "broken", records_checked: 1, first_failure: { seq: N, reason: "below_floor" } });
  });

  it("an empty log with the floor kept is missing_start at 1 (item 1 beats item 6)", async () => {
    expect(await run([], floor)).toMatchObject({ first_failure: { seq: 1, reason: "missing_start" } });
  });
});

describe("verifyRows: the lowest seq wins, and at one seq the lowest item (REQ-AUD-040)", () => {
  const good = chain(N);
  const hit = (rows: AuditRow[], seq: number) => rows.map((x) => (Number(x.seq) === seq ? { ...x, actor: "tampered" } : x));
  const missingHead = (seq: number): ChainHead => ({ org_id: ORG, seq, epoch: 1, mac: "ab".repeat(32), time: "2026-12-01T10:00:00.000Z" });
  const table: Array<[string, () => Promise<unknown>, { seq: number; reason: string }]> = [
    ["a record failure at 6 and a floor with a bad tag at 9: the record", () => run(hit(good, 6), floorAt(good, 9, { tag: badTag })), { seq: 6, reason: "mac_mismatch" }],
    ["a record failure at 6 and a floor with a bad tag at 3: the floor", () => run(hit(good, 6), floorAt(good, 3, { tag: badTag })), { seq: 3, reason: "floor_invalid" }],
    ["a record failure at 6 and a missing floor: the floor, at 1", () => run(hit(good, 6), null), { seq: 1, reason: "floor_invalid" }],
    ["a record failure at 6 and a bad floor tag at 6: the record (item 4 before item 6)", () => run(hit(good, 6), floorAt(good, 6, { tag: badTag })), { seq: 6, reason: "mac_mismatch" }],
    ["a record failure at 6 and below_floor at 9: the record", () => run(hit(good, 6), floorAt(good, 9, { mac: Buffer.alloc(32, 5) })), { seq: 6, reason: "mac_mismatch" }],
    ["a record failure at 6 and below_floor at 3: the floor", () => run(hit(good, 6), floorAt(good, 3, { mac: Buffer.alloc(32, 5) })), { seq: 3, reason: "below_floor" }],
    ["a record failure at 6 and an unexplained kept head at 4: the kept head", () => run(hit(good, 6), floorAt(good, N), [missingHead(4)]), { seq: 4, reason: "kept_head_missing" }],
    ["a record failure at 6 and an unexplained kept head at 8: the record", () => run(hit(good, 6), floorAt(good, N), [missingHead(8)]), { seq: 6, reason: "mac_mismatch" }],
    ["a record failure at 6 and an unexplained kept head at 6: the record", () => run(hit(good, 6), floorAt(good, N), [missingHead(6)]), { seq: 6, reason: "mac_mismatch" }],
    ["below_floor at 9 and an unexplained kept head at 9: below_floor", () => run(good, floorAt(good, 9, { mac: Buffer.alloc(32, 5) }), [missingHead(9)]), { seq: 9, reason: "below_floor" }],
    ["two unexplained kept heads at 9 and 7: the lower", () => run(good, floorAt(good, N), [missingHead(9), missingHead(7)]), { seq: 7, reason: "kept_head_missing" }],
    ["a gap at 6 and a bad floor tag at 6: the gap (item 2)", () => run(good.filter((x) => Number(x.seq) !== 6), floorAt(good, 6, { tag: badTag })), { seq: 6, reason: "sequence_gap" }],
  ];
  for (const [name, go, expected] of table) {
    it(name, async () => {
      expect(await go()).toMatchObject({ result: "broken", first_failure: expected });
    });
  }
});

describe("verifyRows: kept heads (REQ-AUD-045)", () => {
  const withRestore = (restoredHeadSeq: number, at = 10) =>
    chain(N, (seq) =>
      seq === at ? { override: { action: "deployment.restore", counts: { restored_head_seq: restoredHeadSeq, floor_seq_before: N }, attrs: { backup_time: "2026-12-01T09:00:00.000Z" } } } : {},
    );
  const lost = (seq: number, time = "2026-12-01T10:00:08.000Z"): ChainHead => ({ org_id: ORG, seq, epoch: 1, mac: "cd".repeat(32), time });

  it("a kept head the log holds is found, and the result stays intact", async () => {
    const good = chain(N);
    const h = headOf(good[7] as AuditRow);
    expect(await run(good, floorAt(good, N), [h])).toEqual({
      result: "intact",
      records_checked: N,
      head: headOf(good[N - 1] as AuditRow),
      expected_heads: [{ seq: 8, epoch: h.epoch, mac: h.mac, time: h.time, found: true }],
    });
  });

  it("a kept head the log does not hold is explained by a restore that came later and restored an earlier head: found false, the restore's seq, still intact", async () => {
    const rows = withRestore(5);
    const r = await run(rows, floorAt(rows, N), [lost(8)]);
    expect(r).toMatchObject({ result: "intact", expected_heads: [{ seq: 8, found: false, explained_by_restore: 10 }] });
  });

  it("a restore that restored a head at or above the kept head's seq does not explain it", async () => {
    const rows = withRestore(8);
    expect(await run(rows, floorAt(rows, N), [lost(8)])).toMatchObject({ result: "broken", first_failure: { seq: 8, reason: "kept_head_missing" }, expected_heads: [{ found: false }] });
  });

  it("a restore recorded before the kept head's time does not explain it", async () => {
    const rows = withRestore(5);
    expect(await run(rows, floorAt(rows, N), [lost(8, "2026-12-01T10:00:30.000Z")])).toMatchObject({ first_failure: { seq: 8, reason: "kept_head_missing" } });
  });

  it("with no restore, a kept head the log does not hold is kept_head_missing at its seq, even though every check passes", async () => {
    const good = chain(N);
    expect(await run(good, floorAt(good, N), [lost(8)])).toEqual({
      result: "broken",
      records_checked: N,
      first_failure: { seq: 8, reason: "kept_head_missing" },
      expected_heads: [{ seq: 8, epoch: 1, mac: "cd".repeat(32), time: "2026-12-01T10:00:08.000Z", found: false }],
    });
  });

  it("one MAC byte changed, or another epoch, is not the record: not found", async () => {
    const good = chain(N);
    const h = headOf(good[7] as AuditRow);
    const flipped = h.mac.slice(0, -2) + (h.mac.endsWith("00") ? "01" : "00");
    expect(await run(good, floorAt(good, N), [{ ...h, mac: flipped }])).toMatchObject({ first_failure: { seq: 8, reason: "kept_head_missing" } });
    expect(await run(good, floorAt(good, N), [{ ...h, epoch: 2 }])).toMatchObject({ first_failure: { seq: 8, reason: "kept_head_missing" } });
  });

  it("a kept head newer than the log is not found and unexplained", async () => {
    const good = chain(N);
    expect(await run(good, floorAt(good, N), [lost(20)])).toMatchObject({ first_failure: { seq: 20, reason: "kept_head_missing" }, expected_heads: [{ seq: 20, found: false }] });
  });

  it("a restore record that is itself past a chain failure does not explain anything", async () => {
    const rows = withRestore(5).map((x) => (Number(x.seq) === 9 ? { ...x, actor: "tampered" } : x));
    const r = await run(rows, floorAt(rows, N), [lost(8)]);
    expect(r).toMatchObject({ result: "broken", first_failure: { seq: 8, reason: "kept_head_missing" } });
  });
});

describe("verifyRows: the key service", () => {
  it("not serving is an error, never intact or broken, and reads nothing", async () => {
    let touched = false;
    const src: RowSource = { after: async () => ((touched = true), []), at: async () => ((touched = true), []) };
    const r = await verifyRows(src, { keys: { ...KEYS, serving: () => false }, floor: null, keptHeads: [] });
    expect(r).toEqual({ result: "error", records_checked: 0, error: "key_service_unavailable" });
    expect(touched).toBe(false);
  });

  it("a key service that stops serving during the scan is an error too", async () => {
    const good = chain(N);
    const failing: VerifyKeys = {
      ...KEYS,
      macKey: () => {
        throw new KeyServiceUnavailable();
      },
    };
    expect(await run(good, floorAt(good, N), [], failing)).toEqual({ result: "error", records_checked: 0, error: "key_service_unavailable" });
  });
});

describe("verifyRows: memory", () => {
  it("reads a 100,000 record log in bounded batches and checks all of it", async () => {
    const total = 100_000;
    let prev: Buffer = GENESIS;
    let produced = 0;
    let maxBatch = 0;
    let calls = 0;
    const key = KEYS_BY_EPOCH.get(1) as KeyObject;
    const src: RowSource = {
      after: async (after, limit) => {
        calls += 1;
        const out: AuditRow[] = [];
        for (let seq = after + 1; seq <= Math.min(total, after + limit); seq++) {
          const rec: AuditRecord = {
            org_id: ORG, seq, epoch: 1, time: formatTime(new Date(BASE + seq)), action_id: `act_${seq}`, actor_kind: "system", actor: "", agent: "",
            action: seq === 1 ? "audit.start" : "account.password_disable", refs: [], attrs: {}, counts: {}, trace_id: "", detail: null,
          };
          const mac = computeMac(key, recordMacInput(rec, prev));
          prev = mac;
          produced += 1;
          out.push({ ...rec, time_text: rec.time, refs: [], mac } as unknown as AuditRow);
        }
        maxBatch = Math.max(maxBatch, out.length);
        return out;
      },
      at: async () => [],
    };
    const r = await verifyRows(src, { keys: KEYS, floor: null, keptHeads: [], batchSize: 1000 });
    expect(produced).toBe(total);
    expect(maxBatch).toBeLessThanOrEqual(1000);
    expect(calls).toBeGreaterThanOrEqual(100);
    // No floor: the chain itself is intact; the missing floor is the first failure at seq 1 (item 6), and the scan still read all of it.
    expect(r).toMatchObject({ result: "broken", first_failure: { seq: 1, reason: "floor_invalid" } });
    expect(r.records_checked).toBe(total);
  });
});

describe("verifyRows: a row whose shape cannot be rebuilt is broken, never thrown (fix round 1 item 1)", () => {
  const bad: Array<[string, Partial<AuditRow>]> = [
    ["refs is not an array", { refs: { a: 1 } as never }],
    ["refs is null", { refs: null as never }],
    ["a ref is not a triple", { refs: [["person", "x"]] as never }],
    ["a ref holds a number", { refs: [["person", 5, "subject"]] as never }],
    ["attrs is an array", { attrs: [] as never }],
    ["attrs is null", { attrs: null as never }],
    ["an attr value is a number", { attrs: { a: 1 } as never }],
    ["counts is a string", { counts: "x" as never }],
    ["a count is a string", { counts: { a: "1" } as never }],
    ["a count is fractional", { counts: { a: 1.5 } as never }],
    ["the mac is not 32 bytes", { mac: Buffer.alloc(5) }],
  ];
  const good = chain(N);
  const floor = floorAt(good, N);
  const failure = async (rows: AuditRow[]) => {
    const v = await run(rows, floor);
    expect(v.result).toBe("broken");
    return (v as { first_failure?: { seq: number; reason: string } }).first_failure;
  };
  for (const [name, over] of bad) {
    it(`${name}: mac_mismatch at its seq`, async () => {
      const rows = clone(good);
      Object.assign(rows[K - 1] as AuditRow, over);
      expect(await failure(rows)).toEqual({ seq: K, reason: "mac_mismatch" });
    });
  }
  it("a seq outside the safe integer range is reported at the position it should have held", async () => {
    const rows = clone(good);
    (rows[K - 1] as AuditRow).seq = "9223372036854775807";
    const f = await failure(rows);
    expect(f?.seq).toBe(K);
    expect(["mac_mismatch", "sequence_gap"]).toContain(f?.reason);
  });
  it("a bad shape on seq 1 is reported at 1, and the earlier items still win at one seq", async () => {
    const rows = clone(good);
    (rows[0] as AuditRow).refs = "x" as never;
    expect(await failure(rows)).toEqual({ seq: 1, reason: "mac_mismatch" });
    const two = clone(good);
    (two[K - 1] as AuditRow).epoch = 0;
    (two[K - 1] as AuditRow).refs = null as never;
    expect((await failure(two))?.seq).toBe(K);
  });
});
