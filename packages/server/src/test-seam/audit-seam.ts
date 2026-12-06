// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The audit log's part of the test seam (REQ-SEC-068, REQ-AUD-041 item 3, REQ-AUD-020). Verify, head, one real audited action, the fault targets
// `audit_append` and `action_write`, the pause hooks of the append path, and the content-free audit section of the inspection hook. No route here
// appends, edits or reads a record's content, reads a floor value or marker bytes, or accepts a value for the window.
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import { changeObservationWindow, MAX_WINDOW_SECONDS, ObservationWindowRefused } from "../audit/actions/setting.js";
import { AuditUnavailable, type Audit } from "../audit/index.js";
import type { AuditGate } from "../audit/gate.js";
import type { AuditHooks } from "../audit/hooks.js";
import { KeptHeadInvalid, parseKeptHead } from "../audit/kept-heads.js";
import { floorTag, macEquals } from "../audit/mac.js";
import type { ChainHead } from "../audit/schema-types.js";
import { verifyChain, verifyKeysFromService } from "../audit/verify.js";
import { AuditInputRefused } from "../audit/vocabulary.js";
import { PDP_TIMEOUT_MS } from "../authz/pep.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import type { KeyringStore } from "../keyring/store.js";
import { misbehave, type Faults } from "./faults.js";
import { FreshAdminRefused } from "../audit/fresh-admin.js";
import { testSeamFreshAdmin } from "./fresh-admin.js";
import { personOf } from "./lookup.js";

export const HOOK_POINTS = ["afterSeqAssigned", "afterAppend"] as const;
export type HookPoint = (typeof HOOK_POINTS)[number];
export const HOOK_MODES = ["hold", "exit", "off"] as const;
type HookMode = (typeof HOOK_MODES)[number];

/**
 * A crash, as far as the process can make one: SIGKILL, and where it is ignored (the server is PID 1 in its container, and Linux drops a signal a PID 1
 * sends itself) an exit that runs no JavaScript, so no handler commits or rolls back anything.
 */
const killSelf = (): void => {
  try {
    process.kill(process.pid, "SIGKILL");
  } catch {
    /* fall through to the hard exit */
  }
  (process as unknown as { reallyExit(code: number): never }).reallyExit(137);
};

/**
 * The pause points of the append path (TC-AUD-001 (c), TC-AUD-002 (a)): `hold` stops the next call that reaches the point until `release`, `exit` stops the
 * process there as a crash would (SIGKILL, nothing runs after it). Both are one shot: the mode is cleared when a call meets it.
 */
export class AuditSeamControl {
  private readonly armed = new Map<HookPoint, "hold" | "exit">();
  private readonly waiters: Array<() => void> = [];
  constructor(private readonly opts: { exit?: (code: number) => void } = {}) {}

  arm(point: HookPoint, mode: HookMode): void {
    if (mode === "off") this.armed.delete(point);
    else this.armed.set(point, mode);
  }
  armedNow(): Record<string, string> {
    return Object.fromEntries(this.armed);
  }
  held(): number {
    return this.waiters.length;
  }
  release(): number {
    const n = this.waiters.length;
    for (const resume of this.waiters.splice(0)) resume();
    return n;
  }
  reset(): void {
    this.armed.clear();
    this.release();
  }
  async pause(point: HookPoint): Promise<void> {
    const mode = this.armed.get(point);
    if (!mode) return;
    this.armed.delete(point);
    if (mode === "exit") {
      (this.opts.exit ?? killSelf)(137);
      return;
    }
    await new Promise<void>((resume) => this.waiters.push(resume));
  }
}

/**
 * The hooks the test entry point hands to `createServer`. `audit_append` fails the append after its position is taken (so with the lock held and before
 * anything is written); `action_write` throws after the record is appended and before the caller commits, which is the only place a per-action write
 * can fail now that the append is the last statement (Kai N7). Then the pause points.
 */
export function auditHooks(faults: Faults, control: AuditSeamControl): AuditHooks {
  return {
    async afterSeqAssigned() {
      const f = faults.get("audit_append");
      if (f) await misbehave(f, PDP_TIMEOUT_MS + 500);
      await control.pause("afterSeqAssigned");
    },
    async afterAppend() {
      if (faults.get("action_write")) throw new Error("injected fault: action_write");
      await control.pause("afterAppend");
    },
  };
}

export interface AuditSeamDeps {
  audit: Audit;
  control: AuditSeamControl;
  /** The item store as the serving role, as the server uses it. */
  appPool: Pool;
  ring: Pick<KeyringStore, "auditFloor" | "auditStartMarker" | "findLookupEntry">;
  gate: AuditGate;
  directory: Directory;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The content-free audit section of `GET /__test/inspect/:id` (REQ-SEC-068 item 6): never a record's actor, references or attributes, and no floor or marker value. */
export function auditInspector(d: AuditSeamDeps & { pool: Pool; keys: Pick<KeyService, "auditMacKey" | "currentOrgId"> }): (id: string) => Promise<unknown> {
  return async (id) => {
    const head = (await d.pool.query<{ seq: string; epoch: number; mac: Buffer; time_text: string }>("select seq, epoch, mac, time_text from audit_records order by seq desc limit 1")).rows[0];
    const floor = await d.ring.auditFloor();
    let tagOk = false;
    if (floor) {
      try {
        tagOk = floor.orgId === d.keys.currentOrgId && macEquals(floorTag(d.keys.auditMacKey(floor.epoch), floor.orgId, floor.seq, floor.mac), floor.tag);
      } catch {
        tagOk = false;
      }
    }
    const inProgress = (await d.pool.query<{ e: boolean }>("select exists (select 1 from actions_in_progress where action_id = $1) as e", [id])).rows[0]?.e === true;
    return {
      head: head ? { seq: Number(head.seq), epoch: head.epoch, mac: head.mac.toString("hex"), time: head.time_text } : null,
      floor: floor ? { present: true, seq: floor.seq, tag_ok: tagOk } : { present: false },
      marker: { present: (await d.ring.auditStartMarker()) !== null },
      gate: d.gate.state(),
      hook: { armed: d.control.armedNow(), held: d.control.held() },
      action_in_progress: inProgress,
    };
  };
}

export function registerAuditSeam(app: FastifyInstance, d: AuditSeamDeps & { pool: Pool; keys: KeyService; clock: Clock }): void {
  const bad = { error: "bad_request" };
  const verify = (keptHeads: ChainHead[]) => verifyChain({ keys: verifyKeysFromService(d.keys), ring: d.ring, pool: d.appPool }, { keptHeads });

  // The same VerifyResult as `witan audit verify --json`; kept heads go in as repeated `expect` parameters, each a ChainHead as JSON.
  app.get("/__test/audit/verify", async (req, reply) => {
    const raw = (req.query as { expect?: string | string[] }).expect;
    let kept: ChainHead[];
    try {
      kept = (raw === undefined ? [] : Array.isArray(raw) ? raw : [raw]).map((t) => parseKeptHead(t));
    } catch (e) {
      if (e instanceof KeptHeadInvalid) return reply.code(400).send(bad);
      throw e;
    }
    return verify(kept);
  });

  // As `witan audit head --json`: the head of an intact log; for any other log what verify gives, never the head of a log that was already cut.
  app.get("/__test/audit/head", async () => {
    const r = await verify([]);
    return r.result === "intact" ? r.head : r;
  });

  // One real audited action, so the harness has audited actions before the admin page exists: it raises the observation window by one second through the
  // production function, as a fresh admin, and never lowers it. It names a person and nothing else; there is no way to pass a value.
  app.post("/__test/audit/action", async (req, reply) => {
    const b = req.body;
    if (!isObject(b) || typeof b["username"] !== "string" || Object.keys(b).length !== 1) return reply.code(400).send(bad);
    const person = await personOf({ pool: d.pool, keys: d.keys, ring: d.ring }, b["username"]);
    if (!person) return reply.code(404).send({ error: "not_found" });
    let admin;
    try {
      admin = await testSeamFreshAdmin({ pool: d.appPool, directory: d.directory, clock: d.clock }, person.handle as PersonHandle);
    } catch {
      return reply.code(409).send({ error: "not_an_admin" });
    }
    const current = Number((await d.appPool.query<{ w: number }>("select window_seconds as w from read_log_state")).rows[0]?.w);
    if (current + 1 > MAX_WINDOW_SECONDS) return reply.code(409).send({ error: "window_at_cap" });
    try {
      return await changeObservationWindow({ audit: d.audit, pool: d.appPool, directory: d.directory, clock: d.clock }, admin, current + 1);
    } catch (e) {
      if (e instanceof AuditUnavailable) return reply.code(503).send({ error: "unavailable" });
      if (e instanceof ObservationWindowRefused) return reply.code(409).send({ error: e.reason });
      if (e instanceof FreshAdminRefused) return reply.code(409).send({ error: "not_an_admin" });
      if (e instanceof AuditInputRefused) return reply.code(409).send({ error: "not_recordable" });
      throw e;
    }
  });

  app.post("/__test/audit-hook", async (req, reply) => {
    const b = req.body;
    if (!isObject(b) || Object.keys(b).length !== 2) return reply.code(400).send(bad);
    const { point, mode } = b;
    if (!(HOOK_POINTS as readonly unknown[]).includes(point) || !(HOOK_MODES as readonly unknown[]).includes(mode)) return reply.code(400).send(bad);
    d.control.arm(point as HookPoint, mode as HookMode);
    return reply.code(204).send();
  });

  app.post("/__test/audit-hook/release", async () => ({ released: d.control.release() }));
}
