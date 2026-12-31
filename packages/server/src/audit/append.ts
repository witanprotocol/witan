// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import type { KeyringStore } from "../keyring/store.js";
import { raiseAlert } from "../alerts/raise.js";
import { newActionId, type ActionId } from "./action-id.js";
import { sealDetail } from "./detail.js";
import { AuditOrderViolation, AuditUnavailable } from "./errors.js";
import { raiseFloor, readFloor, type FloorRead } from "./floor.js";
import { guardAfterAppend } from "./guard.js";
import type { AuditHooks } from "./hooks.js";
import { computeMac, GENESIS, macEquals } from "./mac.js";
import { rowMacValid, safeSeq, type AuditRow } from "./rows.js";
import { formatTime, recordMacInput, type AuditRecord, type AuditRef } from "./record.js";
import { ACTIONS, AuditInputRefused, validateEntry, type AuditEntry } from "./vocabulary.js";

export type { FloorRead } from "./floor.js";

/** The advisory lock that serialises the chain (a constant, never derived from input). Taken inside `append`, so it is held only for the last statements. */
export const AUDIT_LOCK = 7_340_201;
/** The class of a failure for the operational log: the SQLSTATE of a database error, else the error's constructor name. Never the message. */
function failureClass(e: unknown): string {
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code === "string" && /^[0-9A-Z]{5}$/.test(code)) return `sqlstate ${code}`;
  return e instanceof Error ? e.constructor.name : typeof e;
}

/** Room left below the largest safe integer for the records one append may add: a tail closer than this is refused (it cannot be a log this server wrote). */
const MAX_ENTRIES_BOUND = 1_000_000;
/** The number of references at which one action's references go over several records (a constant of this build, never an error; at least 500, REQ-AUD-010). */
export const MAX_REFS_PER_RECORD = 500;

/** The head of the chain after an append: what `afterCommit` raises the floor to. */
export interface AppendedHead {
  epoch: number;
  seq: number;
  mac: Buffer;
}

/** Told when the chain floor check fails, so the start gate (Task 4) can show `failed_closed`. Never the reason an append goes ahead. */
export interface GateSink {
  failClosed(reason: string, seq: number): void;
}

export interface AuditDeps {
  keys: Pick<KeyService, "currentOrgId" | "auditEpoch" | "auditMacKey" | "auditSealKey">;
  ring: Pick<KeyringStore, "auditFloor" | "raiseAuditFloor">;
  /**
   * The dedicated head pool (`max: 1`, the serving role). Used only by the holder of the audit lock, for one autocommit statement that reads the
   * newest record and the MAC at the floor's `seq`, so the chain is never read through the action's snapshot. Nothing else receives it.
   */
  headPool: Pick<Pool, "query">;
  /** Where the content-free integrity alert is written: a pool, outside the appending transaction. */
  alerts: Pick<Pool, "query">;
  clock: Clock;
  log?: (message: string) => void;
  /** Test entry only; `undefined` in the release entry point. */
  hooks?: AuditHooks;
  gate?: GateSink;
  /**
   * The server's serving lock (`serving-lock.ts`). While it is given and not held (never taken, or its connection lost), every append fails with
   * `unavailable` and nothing is written: a server `witan restore` cannot see must not write to the store it restores (fix round 3 item 2).
   * Absent for a command line tool, which holds no serving lock and runs with the store to itself.
   */
  servingLock?: { held(): boolean };
}

export interface Audit {
  /** Reads the chain floor before the appending transaction takes its snapshot. Throws `AuditUnavailable`. */
  beginFloor(): Promise<FloorRead>;
  /**
   * Throws `AuditUnavailable` when an append is already known to be refused: an integrity failure sticks, or the floor just read is missing or not
   * valid. For an action that must not show whether it had anything to record (a withdraw, REQ-AUTHZ-033). Not a part of `beginFloor`: other callers go on when
   * nothing has to be recorded.
   */
  assertAppendable(floorRead: FloorRead): void;
  /**
   * Appends the records of one or more entries as the last statements of the action's transaction. Throws `AuditInputRefused` before any SQL for an
   * entry the vocabulary does not allow, `AuditUnavailable` for every other failure that is not a retryable collision (those pass through for
   * `withAuditedTx`), and `AuditOrderViolation` for any later statement on the client.
   */
  append(client: PoolClient, floorRead: FloorRead, entries: AuditEntry | readonly AuditEntry[]): Promise<AppendedHead>;
  newActionId(): ActionId;
  /** After the caller's own `commit`: raises the floor to the head this process holds. Never throws; a failure is logged and retried by the next raise. */
  afterCommit(head: AppendedHead): Promise<void>;
  /** Raises the floor again to the head this process holds (the hourly tick of Task 7 calls it). Does nothing while an integrity failure sticks. */
  retryFloorRaise(): Promise<boolean>;
}

/**
 * What only the start gate's re-check (`recheckAudit`, called at start and every hour) may do to the process's sticking integrity failure. Kept off the
 * `Audit` the actions receive, so no action code can clear the latch (fix round 3, Kai's nit).
 */
export interface AuditControl {
  /** The gate has checked the log again and found it whole: appends and floor raises resume. */
  markWhole(): void;
  /** The gate found the log damaged (fix round 3, Cass item 2): the failure sticks as if the append path had met it, and no floor is raised until `markWhole`. */
  markBroken(reason: string): void;
}

interface Planned {
  refs: AuditRef[];
  counts: Record<string, number>;
  detail?: Readonly<Record<string, string>>;
}

/** Splits one entry's references over records (REQ-AUD-010): single references and the counts on the first record, the rest in stored order. */
function plan(entry: AuditEntry): Planned[] {
  const def = ACTIONS[entry.action];
  if (!def) throw new AuditInputRefused("action_unknown");
  const single = new Set(def.refs.filter((d) => d.card === "1" || d.card === "?").map((d) => `${d.type}:${d.role}`));
  const refs = entry.refs ?? [];
  const once = refs.filter((r) => single.has(`${r.type}:${r.role}`)).map((r) => ({ type: r.type, id: r.id, role: r.role }));
  const many = refs.filter((r) => !single.has(`${r.type}:${r.role}`)).map((r) => ({ type: r.type, id: r.id, role: r.role }));
  const out: Planned[] = [];
  const firstRoom = Math.max(0, MAX_REFS_PER_RECORD - once.length);
  out.push({ refs: [...once, ...many.slice(0, firstRoom)], counts: { ...(entry.counts ?? {}) }, ...(entry.detail && Object.keys(entry.detail).length > 0 ? { detail: entry.detail } : {}) });
  for (let at = firstRoom; at < many.length; at += MAX_REFS_PER_RECORD) out.push({ refs: many.slice(at, at + MAX_REFS_PER_RECORD), counts: {} });
  return out;
}

const retryable = (e: unknown): boolean => {
  const err = e as { code?: string; constraint?: string };
  return err?.code === "40001" || (err?.code === "23505" && err.constraint === "audit_records_pkey");
};

/**
 * The one place the append path reads the log's tail. Called under the audit lock, after it is granted, through the dedicated head pool: one
 * autocommit statement (so the newest row and the floor's MAC come from one snapshot) that sees every record committed before the lock was taken
 * and never the action's stale snapshot (BP-27 call 20, REQ-AUD-022, 032). Returns no `last` for an empty log.
 */
async function readChainTail(
  headPool: Pick<Pool, "query">,
  floorSeq: number | undefined,
): Promise<{ last: { seq: string; epoch: number; mac: Buffer } | undefined; atFloor: Buffer | undefined; first: AuditRow | undefined }> {
  const r = await headPool.query<Record<string, unknown>>(
    `select n.seq, n.epoch, n.mac, (select mac from audit_records where seq = $1) as floor_mac,
            f.seq as f_seq, f.org_id as f_org_id, f.epoch as f_epoch, f.time_text as f_time_text, f.action_id as f_action_id, f.actor_kind as f_actor_kind,
            f.actor as f_actor, f.agent as f_agent, f.action as f_action, f.refs as f_refs, f.attrs as f_attrs, f.counts as f_counts,
            f.trace_id as f_trace_id, f.detail as f_detail, f.mac as f_mac
       from (select seq, epoch, mac from audit_records order by seq desc limit 1) n
       left join audit_records f on f.seq = 1`,
    [floorSeq ?? null],
  );
  const row = r.rows[0] as (Record<string, unknown> & { seq: string; epoch: number; mac: Buffer; floor_mac: Buffer | null }) | undefined;
  const first = row && row["f_seq"] != null ? (Object.fromEntries(Object.entries(row).filter(([k]) => k.startsWith("f_") && k !== "floor_mac").map(([k, v]) => [k.slice(2), v])) as unknown as AuditRow) : undefined;
  return { last: row ? { seq: row.seq, epoch: row.epoch, mac: row.mac } : undefined, atFloor: row?.floor_mac ?? undefined, first };
}

/** Whether record 1 (read with the tail) is `audit.start` of this deployment with a valid MAC from the genesis value. */
function startRecordValid(first: AuditRow | undefined, orgId: string, keys: Pick<KeyService, "auditMacKey">): boolean {
  if (!first || first.action !== "audit.start" || first.org_id !== orgId) return false;
  try {
    return rowMacValid(keys.auditMacKey(first.epoch), first, GENESIS);
  } catch {
    return false;
  }
}

export function createAudit(d: AuditDeps): Audit & AuditControl {
  const log = d.log ?? (() => undefined);
  /** The highest head this process appended and committed. The floor is only ever raised to it, never to "the newest row in the table". */
  let held: AppendedHead | null = null;
  /**
   * The reason (and, for a failure the append path met, the position) of the integrity failure that stops this process's appends; cleared only by
   * `markWhole`. A failure the gate found has no position here: the gate wrote its alert.
   */
  let stuck: { reason: string; seq?: number } | undefined;

  async function failClosed(reason: string, seq: number): Promise<never> {
    stuck = { reason, seq };
    d.gate?.failClosed(reason, seq);
    // The alert is raised off the path and never awaited (REQ-CRYPT-130 item 8); the refusal below does not depend on it.
    raiseAlert({ pool: d.alerts, clock: d.clock }, { kind: "audit_chain", subject: { type: "audit_seq", seq } }, () =>
      log(`audit log integrity alert: ${reason} at seq ${seq}; appends are refused until the log is restored (see docs/audit-log.md)`),
    );
    throw new AuditUnavailable(reason);
  }

  const audit: Audit & AuditControl = {
    newActionId,

    async beginFloor() {
      if (d.servingLock && !d.servingLock.held()) throw new AuditUnavailable("serving_lock");
      try {
        return await readFloor(d);
      } catch (e) {
        if (e instanceof AuditUnavailable) throw e;
        throw new AuditUnavailable("floor_read");
      }
    },

    assertAppendable(floorRead) {
      if (stuck) throw new AuditUnavailable(stuck.reason);
      if (!floorRead.floor || !floorRead.tagOk) throw new AuditUnavailable("floor_invalid");
    },

    async append(client, floorRead, input) {
      const entries = Array.isArray(input) ? (input as readonly AuditEntry[]) : [input as AuditEntry];
      if (entries.length === 0) throw new TypeError("audit append: no entry");
      if (d.servingLock && !d.servingLock.held()) throw new AuditUnavailable("serving_lock");
      for (const e of entries) {
        validateEntry(e);
        if (e.detail && Object.keys(e.detail).length > 0 && e.actor.kind !== "provider_staff") throw new AuditInputRefused("detail_actor");
      }
      try {
        const epoch = d.keys.auditEpoch();
        const macKey = d.keys.auditMacKey(epoch);
        const orgId = d.keys.currentOrgId;
        if (stuck) {
          if (stuck.seq === undefined) throw new AuditUnavailable(stuck.reason);
          return await failClosed(stuck.reason, stuck.seq);
        }

        await client.query("select pg_advisory_xact_lock($1)", [AUDIT_LOCK]);
        // The lock is a transaction lock: outside a transaction it was released with its own statement, and the chain would be appended to unserialised.
        const lockRow = await client.query<{ held: boolean }>(
          "select exists (select 1 from pg_locks where locktype = 'advisory' and pid = pg_backend_pid() and mode = 'ExclusiveLock' and granted and ((classid::bigint << 32) | objid::bigint) = $1) as held",
          [AUDIT_LOCK],
        );
        if (lockRow.rows[0]?.held !== true) throw new AuditOrderViolation("the audit append must run inside a transaction that holds the audit lock");
        const { last, atFloor, first } = await readChainTail(d.headPool, floorRead.floor?.seq);

        // The check before every append (REQ-AUD-032): the floor is present, its tag verifies and the log holds the record it names.
        const floor = floorRead.floor;
        if (!last) return await failClosed("missing_start", 1);
        // Record 1 is read with the tail: the log must start with a valid `audit.start` of this deployment (REQ-AUD-040 item 1), whatever the floor says.
        if (!startRecordValid(first, orgId, d.keys)) return await failClosed("missing_start", 1);
        if (!floor) return await failClosed("floor_invalid", 1);
        if (!floorRead.tagOk) return await failClosed("floor_invalid", floor.seq);
        if (!atFloor || !macEquals(atFloor, floor.mac)) return await failClosed("below_floor", floor.seq);

        // The tail itself must be one this build can extend. Anything else is a row nobody wrote with this path (the serving role may insert), so the
        // append fails closed LOUDLY, with the alert, instead of failing in a way nobody sees (fix round 1 item 8). The serving role's INSERT cannot be
        // narrowed to "seq = max + 1" by a trigger: a trigger reads through the action's snapshot, which may be older than the tail this path just read.
        const tailSeq = safeSeq(last.seq);
        if (tailSeq === undefined || tailSeq > Number.MAX_SAFE_INTEGER - MAX_ENTRIES_BOUND) return await failClosed("seq_range", 0);
        if (!Number.isInteger(last.epoch) || last.epoch > epoch) return await failClosed("epoch_order", tailSeq);
        if (!Buffer.isBuffer(last.mac) || last.mac.length !== 32) return await failClosed("tail_invalid", tailSeq);
        let seq = tailSeq;
        let prev: Buffer = last.mac ?? GENESIS;
        const time = formatTime(d.clock.now());
        if (d.hooks?.afterSeqAssigned) await d.hooks.afterSeqAssigned({ seq: seq + 1 });

        let head: AppendedHead | undefined;
        for (const entry of entries) {
          const actionId = entry.actionId ?? newActionId();
          const attrs = { ...(entry.attrs ?? {}) };
          for (const part of plan(entry)) {
            seq += 1;
            const record: AuditRecord = {
              org_id: orgId,
              seq,
              epoch,
              time,
              action_id: actionId,
              actor_kind: entry.actor.kind,
              actor: entry.actor.actor,
              agent: entry.actor.agent,
              action: entry.action,
              refs: part.refs,
              attrs,
              counts: part.counts,
              trace_id: "",
              detail: part.detail ? sealDetail(d.keys.auditSealKey(epoch), { orgId, actionId, seq, epoch }, part.detail) : null,
            };
            const mac = computeMac(macKey, recordMacInput(record, prev));
            await client.query(
              `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
               values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb, $12::jsonb, $13, $14, $15)`,
              [
                seq, orgId, epoch, time, actionId, record.actor_kind, record.actor, record.agent, record.action,
                JSON.stringify(record.refs.map((r) => [r.type, r.id, r.role])), JSON.stringify(attrs), JSON.stringify(record.counts), record.trace_id, record.detail, mac,
              ],
            );
            prev = mac;
            head = { epoch, seq, mac };
          }
        }
        const appended = head as AppendedHead;
        if (d.hooks?.afterAppend) await d.hooks.afterAppend(appended);
        guardAfterAppend(client);
        return appended;
      } catch (e) {
        if (e instanceof AuditUnavailable || e instanceof AuditInputRefused || e instanceof AuditOrderViolation || retryable(e)) throw e;
        // Whatever failed is kept as the cause and its class is logged (never its message, which may carry a value): "unavailable" alone hid the reason.
        log(`audit append failed: ${failureClass(e)}`);
        throw new AuditUnavailable("store", { cause: e });
      }
    },

    async afterCommit(head) {
      held = head; // replaced, not the maximum: after a restore the log is shorter, and a stale higher head must not be raised to
      await audit.retryFloorRaise();
    },

    markWhole() {
      stuck = undefined;
    },

    markBroken(reason) {
      stuck ??= { reason };
    },

    async retryFloorRaise() {
      const target = held;
      if (!target || stuck) return false;
      try {
        return await raiseFloor(d, target);
      } catch {
        log("audit chain floor could not be raised after commit; it stays behind the log and is raised by the next append or the hourly tick");
        return false;
      }
    },
  };
  return audit;
}
