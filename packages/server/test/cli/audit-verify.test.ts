// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { AuditUnavailable } from "../../src/audit/errors.js";
import type { ChainHead, VerifyResult } from "../../src/audit/schema-types.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { runAuditCli } from "../../src/cli/audit.js";
import { runSetup } from "../../src/cli/setup.js";
import type { AuditFloorRow } from "../../src/keyring/store.js";
import { allRows, sampleEntry, startAuditForTest, type AuditHarness, type StoredRow } from "../helpers/audit.js";
import { validateChainHead, validateVerifyResult } from "../helpers/audit-schema.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const ACTIONS = 11; // plus audit.start: 12 records, k = 6 is in the middle
const K = 6;

async function ringSql(k: Keyed, sql: string): Promise<void> {
  const c = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
  await c.connect();
  try {
    await c.query(sql);
  } finally {
    await c.end();
  }
}

async function insertRow(k: Keyed, r: StoredRow): Promise<void> {
  await k.db.pool.query(
    `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
     values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb, $12::jsonb, $13, $14, $15)`,
    [r.seq, r.org_id, r.epoch, r.time_text, r.action_id, r.actor_kind, r.actor, r.agent, r.action, JSON.stringify(r.refs), JSON.stringify(r.attrs), JSON.stringify(r.counts), r.trace_id, r.detail, r.mac],
  );
}

describe("witan audit verify and head (REQ-AUD-040 to 045, TC-CRYPT-013)", () => {
  let k: Keyed;
  let h: AuditHarness;
  let floorCopy: AuditFloorRow;
  let H: ChainHead;
  let dir: string;

  async function cli(args: string[]) {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runAuditCli(args, { cfg: k.db.cfg, clock: k.clock, out: (m) => out.push(m), err: (m) => err.push(m) });
    return { code, out: out.join("\n"), err: err.join("\n") };
  }
  async function verify(extra: string[] = []) {
    const r = await cli(["verify", "--json", ...extra]);
    const result = JSON.parse(r.out) as VerifyResult;
    const v = validateVerifyResult(result);
    expect(v.ok, v.errors).toBe(true);
    return { ...r, result };
  }
  const keptFile = (head: ChainHead, name = "head.json"): string => {
    const p = join(dir, name);
    writeFileSync(p, JSON.stringify(head));
    return p;
  };
  const audited = (subject = "late") => withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry(subject))));
  const state = async () => ({
    records: await allRows(k.db.pool),
    floor: await h.owner.auditFloor(),
    marker: await h.owner.auditStartMarker(),
    epochs: await h.owner.auditEpochs(),
  });

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "witan-verify-"));
    k = await startKeyed();
    h = await startAuditForTest(k);
    for (let i = 0; i < ACTIONS; i++) await audited(`canary-subject-${i}`);
    await k.db.pool.query("create table audit_copy as table audit_records");
    floorCopy = (await h.owner.auditFloor()) as AuditFloorRow;
    const head = await cli(["head", "--json"]);
    H = JSON.parse(head.out) as ChainHead;
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
    rmSync(dir, { recursive: true, force: true });
  });
  beforeEach(async () => {
    await k.db.pool.query("truncate audit_records");
    await k.db.pool.query("insert into audit_records select * from audit_copy");
    await ringSql(k, "delete from audit_chain_floor");
    await h.owner.lowerAuditFloor(floorCopy);
    await settleAllAlerts();
    await k.db.pool.query("delete from integrity_alerts where kind = 'audit_chain'");
  });

  it("the setup has at least 10 audited actions, and head prints the current ChainHead as the schema defines it", async () => {
    expect((await allRows(k.db.pool)).length).toBe(ACTIONS + 1);
    expect(validateChainHead(H).ok).toBe(true);
    expect(H.seq).toBe(ACTIONS + 1);
    expect(floorCopy.seq).toBe(H.seq);
  });

  it("control: verify reports intact, with head H, exit 0, and changes nothing", async () => {
    const before = await state();
    const r = await verify();
    expect(r.code).toBe(0);
    expect(r.result).toEqual({ result: "intact", records_checked: ACTIONS + 1, head: H });
    expect(await state()).toEqual(before);
  });

  it("verify with H as a kept head finds it; the human line carries only counts and seq values", async () => {
    const r = await verify(["--expect-head", keptFile(H)]);
    expect(r.result).toMatchObject({ result: "intact", expected_heads: [{ seq: H.seq, found: true }] });
    const human = await cli(["verify", "--expect-head", keptFile(H)]);
    expect(human.code).toBe(0);
    expect(human.out).toMatch(/^intact: 12 records checked, head at seq 12\nkept head seq 12: found$/);
  });

  const runs: Array<[string, () => Promise<void>, string, number]> = [
    ["(a) one class M field of record k changed", async () => void (await k.db.pool.query("update audit_records set actor = 'someone' where seq = $1", [K])), "mac_mismatch", K],
    ["(c) the stored MAC of record k changed", async () => void (await k.db.pool.query("update audit_records set mac = decode(repeat('01', 32), 'hex') where seq = $1", [K])), "mac_mismatch", K],
    ["(d) record k deleted", async () => void (await k.db.pool.query("delete from audit_records where seq = $1", [K])), "sequence_gap", K],
    [
      "(e) a record inserted after k, every later record renumbered",
      async () => {
        const rows = await allRows(k.db.pool);
        await k.db.pool.query("delete from audit_records where seq > $1", [K]);
        const next = rows.find((r) => r.seq === K + 1) as StoredRow;
        await insertRow(k, { ...next, seq: K + 1, mac: Buffer.alloc(32, 3) });
        for (const r of rows.filter((x) => x.seq > K)) await insertRow(k, { ...r, seq: r.seq + 1 });
      },
      "mac_mismatch",
      K + 1,
    ],
    [
      "(f) the seq of records k and k + 1 swapped",
      async () => {
        await k.db.pool.query("update audit_records set seq = seq + 1000 where seq in ($1, $2)", [K, K + 1]);
        await k.db.pool.query("update audit_records set seq = case when seq = $1 then $2::bigint else $3::bigint end where seq in ($1, $4)", [K + 1000, K + 1, K, K + 1001]);
      },
      "mac_mismatch",
      K,
    ],
    ["(g) the record with seq 1 deleted", async () => void (await k.db.pool.query("delete from audit_records where seq = 1")), "missing_start", 1],
    ["(h) every record deleted", async () => void (await k.db.pool.query("delete from audit_records")), "missing_start", 1],
    ["(i) the epoch of record k set to the current epoch plus one", async () => void (await k.db.pool.query("update audit_records set epoch = epoch + 1 where seq = $1", [K])), "unknown_epoch", K],
    [
      "(j) a log of another deployment (its records carry another org ID; the real second deployment runs in Task 13)",
      async () => void (await k.db.pool.query("update audit_records set org_id = 'org_other'")),
      "mac_mismatch",
      1,
    ],
    [
      "(m) the floor set to an earlier record, with any tag",
      async () => {
        const rows = await allRows(k.db.pool);
        await h.owner.lowerAuditFloor({ orgId: floorCopy.orgId, epoch: 1, seq: 5, mac: (rows.find((r) => r.seq === 5) as StoredRow).mac, tag: Buffer.alloc(32, 9) });
      },
      "floor_invalid",
      5,
    ],
  ];
  for (const [name, change, reason, seq] of runs) {
    it(`${name}: broken, ${reason} at ${seq}, exit 2`, async () => {
      await change();
      const r = await verify();
      expect(r.code).toBe(2);
      expect(r.result).toMatchObject({ result: "broken", first_failure: { seq, reason } });
      expect(r.result).not.toHaveProperty("head");
    });
  }

  it("(k) the newest record deleted: below_floor at H's seq; with H kept, H is not found; two audited actions fail and change nothing; the second verification agrees", async () => {
    await k.db.pool.query("delete from audit_records where seq = $1", [H.seq]);
    const first = await verify();
    expect(first.result).toMatchObject({ result: "broken", first_failure: { seq: H.seq, reason: "below_floor" } });
    const kept = await verify(["--expect-head", keptFile(H)]);
    expect(kept.result).toMatchObject({ result: "broken", first_failure: { seq: H.seq, reason: "below_floor" }, expected_heads: [{ seq: H.seq, found: false }] });
    const before = await state();
    await expect(audited("after-1")).rejects.toBeInstanceOf(AuditUnavailable);
    await expect(audited("after-2")).rejects.toBeInstanceOf(AuditUnavailable);
    expect(await state()).toEqual(before); // no record added, the floor did not move
    const second = await verify(["--expect-head", keptFile(H)]);
    expect(second.result).toEqual(kept.result);
  });

  describe("(n) the administrative credentials remove the log", () => {
    const afterRun = async (expected: { seq: number; reason: string }) => {
      const first = await verify();
      expect(first.result).toMatchObject({ result: "broken", first_failure: expected });
      const before = await state();
      const refused = await cli(["finish-setup"]);
      expect(refused.code).toBe(1);
      expect(await state()).toEqual(before); // the command changes nothing
      const second = await verify();
      expect(second.result).toEqual(first.result);
      await expect(audited("after")).rejects.toBeInstanceOf(AuditUnavailable);
      expect(await state()).toEqual(before); // the server appends no record and creates no floor
      expect(await h.alerts()).not.toEqual([]); // the integrity alert is raised
    };
    it("run 1: every record but seq 1, and the floor: floor_invalid at 1", async () => {
      await k.db.pool.query("delete from audit_records where seq > 1");
      await ringSql(k, "delete from audit_chain_floor");
      await afterRun({ seq: 1, reason: "floor_invalid" });
    });
    it("run 2: every record and the floor: missing_start at 1", async () => {
      await k.db.pool.query("delete from audit_records");
      await ringSql(k, "delete from audit_chain_floor");
      await afterRun({ seq: 1, reason: "missing_start" });
    });
    it("run 3: every record but seq 1, the floor kept: below_floor at H's seq", async () => {
      await k.db.pool.query("delete from audit_records where seq > 1");
      await afterRun({ seq: H.seq, reason: "below_floor" });
    });
    it("run 4: every record and the floor, then first-run setup and finish-setup: both refuse and change nothing; verify says missing_start at 1", async () => {
      await k.db.pool.query("delete from audit_records");
      await ringSql(k, "delete from audit_chain_floor");
      const before = await state();
      await expect(runSetup(k.db.pool, { admin: "admin2", password: "correct horse battery" }, { cfg: k.db.cfg, clock: k.clock, log: () => undefined })).rejects.toBeInstanceOf(Error);
      expect((await cli(["finish-setup"])).code).toBe(1);
      expect(await state()).toEqual(before);
      expect((await verify()).result).toMatchObject({ result: "broken", first_failure: { seq: 1, reason: "missing_start" } });
    });
  });

  describe("kept heads", () => {
    it("a kept head with one MAC byte changed is not found: broken with kept_head_missing at its seq, though every other check passes", async () => {
      const bad = { ...H, mac: H.mac.slice(0, -2) + (H.mac.endsWith("00") ? "01" : "00") };
      const r = await verify(["--expect-head", keptFile(bad)]);
      expect(r.code).toBe(2);
      expect(r.result).toMatchObject({ result: "broken", first_failure: { seq: H.seq, reason: "kept_head_missing" }, expected_heads: [{ found: false }] });
    });
    it("a kept head newer than the log is kept_head_missing at its seq", async () => {
      const r = await verify(["--expect-head", keptFile({ ...H, seq: H.seq + 5 })]);
      expect(r.result).toMatchObject({ first_failure: { seq: H.seq + 5, reason: "kept_head_missing" } });
    });
    it("a kept head and a chain failure at the same seq report the chain failure", async () => {
      await k.db.pool.query("update audit_records set actor = 'someone' where seq = $1", [K]);
      const older = (await allRows(k.db.pool)).find((r) => r.seq === K) as StoredRow;
      const r = await verify(["--expect-head", keptFile({ org_id: H.org_id, seq: K, epoch: 1, mac: Buffer.alloc(32, 4).toString("hex"), time: older.time_text })]);
      expect(r.result).toMatchObject({ first_failure: { seq: K, reason: "mac_mismatch" } });
    });
    it("several kept head files are all reported, in order", async () => {
      const early = (await allRows(k.db.pool)).find((r) => r.seq === 3) as StoredRow;
      const a = keptFile({ org_id: H.org_id, seq: 3, epoch: 1, mac: early.mac.toString("hex"), time: early.time_text }, "a.json");
      const r = await verify(["--expect-head", a, "--expect-head", keptFile(H, "b.json")]);
      expect(r.result).toMatchObject({ result: "intact", expected_heads: [{ seq: 3, found: true }, { seq: H.seq, found: true }] });
    });
  });

  describe("head", () => {
    it("prints only an intact head", async () => {
      const human = await cli(["head"]);
      expect(human.code).toBe(0);
      expect(human.out).toBe(`org_id=${H.org_id} seq=${H.seq} epoch=${H.epoch} mac=${H.mac} time=${H.time}`);
    });
    it("on a broken log it prints the reason, no head, and exits non-zero", async () => {
      await k.db.pool.query("update audit_records set actor = 'someone' where seq = $1", [K]);
      const json = await cli(["head", "--json"]);
      expect(json.code).toBe(2);
      expect(JSON.parse(json.out)).toMatchObject({ result: "broken", first_failure: { seq: K, reason: "mac_mismatch" } });
      expect(json.out).not.toContain(H.mac);
      const human = await cli(["head"]);
      expect(human.code).toBe(2);
      expect(human.out).toBe(`broken at seq ${K} (mac_mismatch): ${K - 1} records checked`);
      expect(human.out).not.toContain(H.mac);
    });
  });

  it("no output carries a record field other than seq values, reasons and the head", async () => {
    const rows = await allRows(k.db.pool);
    const secrets = new Set<string>();
    for (const r of rows) {
      for (const v of [r.actor, r.action_id, r.trace_id, r.action, ...r.refs.map((x) => x[1]), ...Object.values(r.attrs)]) if (v.length > 3) secrets.add(v);
    }
    expect([...secrets].some((s) => s.startsWith("canary-subject-"))).toBe(true);
    await k.db.pool.query("update audit_records set actor = 'someone' where seq = $1", [K]);
    const outputs = [
      ...(await Promise.all([["verify"], ["verify", "--json"], ["head"], ["head", "--json"]].map((a) => cli(a)))),
      ...(await Promise.all([["verify"], ["verify", "--json"]].map((a) => cli([...a, "--expect-head", keptFile(H)])))),
    ];
    for (const o of outputs) for (const s of secrets) expect(o.out + o.err, `output carries ${s}`).not.toContain(s);
  });

  it("not serving: a missing key file is an error, never intact or broken, exit 3", async () => {
    k.kf.remove();
    try {
      const r = await verify();
      expect(r.code).toBe(3);
      expect(r.result).toEqual({ result: "error", records_checked: 0, error: "key_service_unavailable" });
      const human = await cli(["verify"]);
      expect(human.code).toBe(3);
      expect(human.out).toBe("verification could not run: key_service_unavailable");
      expect((await cli(["head"])).code).toBe(3);
    } finally {
      k.kf.restore();
    }
  });

  it("usage errors exit 64: unknown commands and options, a missing or bad kept head file", async () => {
    for (const bad of [["verify", "--nope"], ["verify", "--expect-head"], ["head", "--expect-head", "x"], ["head", "extra"], ["verify", "stray"]]) {
      expect((await cli(bad)).code, bad.join(" ")).toBe(64);
    }
    const missing = await cli(["verify", "--expect-head", join(dir, "missing.json")]);
    expect(missing.code).toBe(64);
    expect(missing.err).toMatch(/missing\.json: the file cannot be read/);
    const bad = join(dir, "bad.json");
    writeFileSync(bad, "{}");
    const r = await cli(["verify", "--expect-head", bad]);
    expect(r.code).toBe(64);
    expect(r.err).toMatch(/bad\.json: not a chain head/);
  });
});
