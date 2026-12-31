// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool, PoolClient } from "pg";
import type { KeyService } from "../crypto/key-service.js";
import type { ActionId } from "./action-id.js";
import { rowMacValid, safeRefs, type AuditRow } from "./rows.js";
import type { TxAudit } from "./tx.js";

/** The kinds of action that must be completed once their first record is committed (REQ-AUD-020 item 5). */
export type InProgressKind = "person.erase" | "version.delete";

export class InProgressMisuse extends Error {}

export interface MarkInput {
  actionId: ActionId;
  kind: InProgressKind;
  /** The person the action concerns (an erasure's subject); the sign-in block looks it up. */
  subjectHandle?: string;
}

/**
 * Marks an action in progress in the transaction that carries its first record (REQ-AUD-020 item 5). It must be called on the very client the
 * record is appended on, before `append` (which is the last statement of the transaction); a call with another client, or after the append, is refused.
 * Both rows commit or roll back together.
 */
export async function markInProgress(tx: Pick<TxAudit, "client">, client: PoolClient, m: MarkInput): Promise<void> {
  if (tx.client !== client) throw new InProgressMisuse("markInProgress must use the client the record is appended on");
  await client.query("insert into actions_in_progress (action_id, kind, subject_handle, step, state) values ($1, $2, $3, 0, 'running')", [m.actionId, m.kind, m.subjectHandle ?? null]);
}

type Queryable = Pick<Pool, "query">;

/**
 * The versions that the records of this action say were deleted, each with the scope it was in, from records whose MAC is right only. Keys are destroyed because
 * a row says so, and neither a row of `actions_in_progress` nor a tombstone proves anything by itself (#221).
 */
export async function versionsDeletedBy(db: Queryable, keys: Pick<KeyService, "currentOrgId" | "auditMacKey">, actionId: string): Promise<Map<string, string>> {
  const { rows } = await db.query<AuditRow & { prev_mac: Buffer | null }>(
    "select r.*, (select p.mac from audit_records p where p.seq = r.seq - 1) as prev_mac from audit_records r where r.action_id = $1 and r.action = 'version.delete'",
    [actionId],
  );
  const valid = rows.filter((r) => r.org_id === keys.currentOrgId && r.prev_mac !== null && rowMacValid(keys.auditMacKey(r.epoch), r, r.prev_mac));
  return new Map(
    valid.flatMap((r) => {
      const refs = safeRefs(r);
      const scope = refs.find(([type]) => type === "scope")?.[1];
      return scope === undefined ? [] : refs.flatMap(([type, id, role]) => (type === "version" && role === "deleted" ? [[id, scope] as const] : []));
    }),
  );
}

/** Records that the steps up to `step` are done. Never moves a step back, and a `complete` action never changes again. */
export async function advance(db: Queryable, actionId: string, step: number, state: "running" | "complete"): Promise<void> {
  await db.query("update actions_in_progress set step = greatest(step, $2), state = $3, updated_at = now() where action_id = $1 and state = 'running'", [actionId, step, state]);
}

export interface ResumeRow {
  actionId: string;
  kind: InProgressKind;
  subjectHandle: string | null;
  /** The number of steps already done: the resumer starts at the next one. */
  step: number;
}

/** Idempotent: it runs the steps from `row.step` on and calls `advance` after each. A throw leaves the row for the next tick. */
export type Resumer = (row: ResumeRow) => Promise<void>;

export interface InProgress {
  registerResumer(kind: InProgressKind, fn: Resumer): void;
  /** Resumes every running action from its first unfinished step. Overlapping calls share one run. Never throws. */
  resumeAll(): Promise<{ resumed: number; failed: number }>;
}

export interface InProgressDeps {
  pool: Queryable;
  /** Gets action IDs and kinds only, never a person handle or an error message. */
  log: (m: string) => void;
}

export function createInProgress(d: InProgressDeps): InProgress {
  const resumers = new Map<InProgressKind, Resumer>();
  let running: Promise<{ resumed: number; failed: number }> | null = null;

  async function run(): Promise<{ resumed: number; failed: number }> {
    let resumed = 0;
    let failed = 0;
    let rows: Array<{ action_id: string; kind: InProgressKind; subject_handle: string | null; step: number }>;
    try {
      rows = (await d.pool.query("select action_id, kind, subject_handle, step from actions_in_progress where state = 'running' order by started_at, action_id")).rows;
    } catch {
      d.log("actions in progress: could not be read");
      return { resumed, failed: 1 };
    }
    for (const r of rows) {
      const fn = resumers.get(r.kind);
      if (!fn) {
        failed += 1;
        d.log(`action ${r.action_id} (${r.kind}) is in progress and there is no resumer for it`);
        continue;
      }
      try {
        await fn({ actionId: r.action_id, kind: r.kind, subjectHandle: r.subject_handle, step: r.step });
        resumed += 1;
      } catch {
        failed += 1;
        d.log(`action ${r.action_id} (${r.kind}) could not be completed and stays in progress`);
      }
    }
    return { resumed, failed };
  }

  return {
    registerResumer(kind, fn) {
      resumers.set(kind, fn);
    },
    resumeAll() {
      running ??= run().finally(() => {
        running = null;
      });
      return running;
    },
  };
}
