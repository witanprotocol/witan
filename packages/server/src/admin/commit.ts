// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one commit path of the admin page (plan Task 2). `withAdminTransaction` is the transaction handling: the audit floor before `begin`, the names and
// org locks first, the body with its audit append last, commit, then the floors and the after-commit steps (REQ-AUD-020, 023, REQ-CRYPT-128 items 5 and 6).
// BP-30's REQ-SEC-079 command uses it on its own (#280 item 4). `runAdminAction` adds the form, the role re-read and freshness (REQ-ADM-003, REQ-SEC-048,
// 049, 082 item 1) for every admin form.
import type { Pool, PoolClient } from "pg";
import { isFresh } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import { KeyServiceUnavailable } from "../crypto/key-service.js";
import { isDbUnavailable } from "../db/unavailable.js";
import { rollbackAndRelease } from "../db/release.js";
import type { PersonHandle } from "../directory/types.js";
import type { ActionId, AppendedHead, Audit, AuditEntry } from "../audit/index.js";
import { AuditUnavailable } from "../audit/errors.js";
import { withAuditRetries } from "../audit/retries.js";
import { FloorCollector, type AccountRecordStore } from "../accounts/store.js";
import type { AdminActor, AdminResult, DoneKey, DraftKey, FormKind, Warned } from "./api.js";
import { consumeForm, issueForm, markFormUsed, type Bound } from "./forms.js";
import { needsFresh } from "./freshness.js";

/** The transaction-scoped advisory lock for group and scope name uniqueness (lock order item 3). One org per deployment. */
export const NAMES_LOCK = 7_340_003;

export interface AdminTx {
  readonly client: PoolClient;
  /** The last statement of the body: the action's audit records (REQ-AUD-020). */
  append(entries: AuditEntry | readonly AuditEntry[]): Promise<AppendedHead>;
  newActionId(): ActionId;
}

/**
 * The named points of an admin action, for the test build's fault seam only (plan Task 23): after the form is consumed, after the action's change (and
 * any record change within it) and before the commit, and after a signing key action's record committed and before its keyring change. The release entry
 * point sets no step.
 */
export type AdminStep = "admin_after_form_consumed" | "admin_before_commit" | "signing_key_after_audit";

export interface AdminTxDeps {
  pool: Pick<Pool, "connect">;
  step?: (name: AdminStep) => Promise<void> | void;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
  accounts: Pick<AccountRecordStore, "raiseSealed" | "raiseCatchUps" | "settleFloors">;
}

export interface AdminLocks {
  names?: true;
  org: "share" | "update";
}

/**
 * The transaction handling of every admin action, and of BP-30's command. Each attempt of the audit retry starts with a new collector (Cass R3-N2): only
 * the committing attempt's sealed generations and after-commit steps are acted on, while the catch-ups of every attempt are raised on every exit.
 */
export async function withAdminTransaction<T>(deps: AdminTxDeps, opts: { locks: AdminLocks }, body: (tx: AdminTx, collector: FloorCollector) => Promise<T>): Promise<T> {
  const attempts: FloorCollector[] = [];
  try {
    return await withAuditRetries(async () => {
      const collector = new FloorCollector();
      attempts.push(collector);
      const floorRead = await deps.audit.beginFloor();
      const client = await deps.pool.connect();
      let done = false;
      let head: AppendedHead | undefined;
      try {
        // READ COMMITTED, as `changeOnce`: every statement after the org lock sees what committed before the lock was granted (REQ-SEC-082 item 1).
        await client.query("begin");
        if (opts.locks.names) await client.query("select pg_advisory_xact_lock($1)", [NAMES_LOCK]);
        await client.query(opts.locks.org === "update" ? "select 1 from org for update" : "select 1 from org for share");
        const tx: AdminTx = {
          client,
          append: async (entries) => (head = await deps.audit.append(client, floorRead, entries)),
          newActionId: () => deps.audit.newActionId(),
        };
        const out = await body(tx, collector);
        await deps.step?.("admin_before_commit");
        await client.query("commit");
        done = true;
        await deps.accounts.raiseSealed(collector);
        for (const step of collector.afterCommit) await step();
        if (head) await deps.audit.afterCommit(head);
        return out;
      } finally {
        await rollbackAndRelease(client, done);
        await deps.accounts.settleFloors(client);
      }
    });
  } finally {
    for (const c of attempts) await deps.accounts.raiseCatchUps(c);
  }
}

/** Ends an admin action with a result and rolls its transaction back: nothing it did is kept. */
export class AdminAbort extends Error {
  constructor(readonly result: AdminResult<never> | { kind: "not_fresh"; bound: Bound }) {
    super(`admin action ended: ${result.kind}`);
  }
}

export type BodyResult<T> = { kind: "done"; line: DoneKey; value?: T } | ({ kind: "confirm" } & Warned);

export interface RunDeps extends AdminTxDeps {
  clock: Pick<Clock, "now">;
  /** Opens the actor's record, outside the action's transaction, to tell held and no-factor apart from a plain step-up. */
  records: Pick<AccountRecordStore, "openRecord">;
  totpDisabled(handle: PersonHandle): Promise<boolean>;
}

export interface RunOpts {
  locks: AdminLocks;
  /** The account the action is against, for the rows of REQ-SEC-048 that depend on whether it is an admin. */
  target?: PersonHandle;
  /** The object's current state in the shape it was bound in, read under the locks; null when it no longer exists. Absent: the body compares. */
  current?: (tx: PoolClient) => Promise<Bound | null>;
  /**
   * Checks of the submission against what the form token itself is bound to, which end the action (as `stale`) before the freshness check, so that input a
   * step-up would keep never holds what the form did not show (REQ-AUTHZ-044 item 6.7, Rex round 5).
   */
  check?: (tx: PoolClient, bound: Bound) => Promise<void>;
  /** For a `diff` row: whether the request widens, from the stored state at the bound generation (REQ-SEC-048, last paragraph). */
  widens?: (tx: PoolClient, bound: Bound) => Promise<boolean>;
  /** Keeps the request's input across the step-up or behind a warning, with what the form token was bound to (REQ-ADM-005 items 1 and 6). */
  draft?: (bound: Bound) => DraftKey;
}

const canonical = (v: unknown): string =>
  Array.isArray(v) ? `[${v.map(canonical).join(",")}]` : v !== null && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(",")}}` : JSON.stringify(v);

/** Whether two bound states are the same (key order ignored). */
export const sameBound = (a: unknown, b: unknown): boolean => canonical(a) === canonical(b);

/**
 * Whether the object is still in the state a kept draft was submitted in, by what the two form tokens are bound to (REQ-ADM-005 item 6). The warning a
 * token confirmed is not state, nor are the scopes the approval form shows: a scope made since changes nothing of the agent (REQ-AUTHZ-044 item 6.7).
 */
export function sameState(kind: FormKind, submitted: Bound, now: Bound): boolean {
  const stateOf = ({ confirmed: _confirmed, scopes, ...state }: Bound): Bound => (kind === "agent.approve" || scopes === undefined ? state : { ...state, scopes });
  return sameBound(stateOf(submitted), stateOf(now));
}

const isOutage = (e: unknown): boolean => e instanceof AuditUnavailable || e instanceof KeyServiceUnavailable || isDbUnavailable(e);

/**
 * Runs one admin form's action. Inside one transaction, after the names and org locks: the form row is locked and checked (another session, kind or
 * object: `forbidden`; used: `stale` `used`); the actor's account status and admin role are read again (not an enabled admin: `not_admin`); the checks
 * against the token's own binding run (`check`); freshness comes from the table; the bound state is compared with the current one (`stale` `changed`); the form is marked used, `witan.admin_action` is set
 * (#277 item 7) and the body runs, its audit append last. A body result `confirm` uses the form and issues a new single-use one bound to the same state
 * (Kai M9), and keeps the input for the way back. Every other ending rolls back, the form use included (REQ-AUD-023).
 */
export async function runAdminAction<T>(
  deps: RunDeps,
  actor: AdminActor,
  token: string,
  kind: FormKind,
  objectRef: string,
  opts: RunOpts,
  body: (tx: AdminTx, bound: Bound, collector: FloorCollector) => Promise<BodyResult<T>>,
): Promise<AdminResult<T>> {
  let warned: Bound = {};
  try {
    const result = await withAdminTransaction(deps, { locks: opts.locks }, async (tx, collector): Promise<AdminResult<T>> => {
      const db = tx.client;
      const form = await consumeForm(db, actor.pageSessionId, token, kind, objectRef);
      if (form === "forbidden") throw new AdminAbort({ kind: "forbidden" });
      if (form === "used") throw new AdminAbort({ kind: "stale", why: "used" });
      await deps.step?.("admin_after_form_consumed");
      const { bound } = form;
      // REQ-SEC-082 item 1: a plain read under the org lock; a demotion or a disable takes that lock `for update`, so neither commits before this action ends.
      const me = (
        await db.query<{ status: string; is_admin: boolean; second_factor_at: Date | null }>(
          `select u.status, u.is_admin, s.second_factor_at
             from page_sessions s join persons p on p.id = s.person_id join users u on u.person_id = p.id
            where s.id = $1 and p.person_handle = $2 and s.revoked_at is null`,
          [actor.pageSessionId, actor.handle],
        )
      ).rows[0];
      if (!me || me.status !== "active" || !me.is_admin) throw new AdminAbort({ kind: "not_admin" });
      let targetIsAdmin = false;
      if (opts.target !== undefined) {
        const t = await db.query<{ is_admin: boolean }>("select u.is_admin from persons p join users u on u.person_id = p.id where p.person_handle = $1", [opts.target]);
        targetIsAdmin = t.rows[0]?.is_admin === true;
      }
      await opts.check?.(db, bound);
      const widens = opts.widens ? await opts.widens(db, bound) : undefined;
      if (needsFresh(kind, { isAdmin: targetIsAdmin, ...(widens !== undefined ? { widens } : {}) }) && !isFresh({ secondFactorAt: me.second_factor_at }, deps.clock.now())) {
        throw new AdminAbort({ kind: "not_fresh", bound });
      }
      if (opts.current) {
        const current = await opts.current(db);
        // A confirmed form carries the warning it confirmed besides the state it was bound to; only the state is compared.
        const { confirmed: _confirmed, ...shown } = bound;
        if (current === null || !sameBound(current, shown)) throw new AdminAbort({ kind: "stale", why: "changed", ...(current !== null ? { current } : {}) });
      }
      await markFormUsed(db, token, deps.clock.now());
      await db.query("select set_config('witan.admin_action', '1', true)");
      const out = await body(tx, bound, collector);
      if (out.kind === "confirm") {
        const next = await issueForm(db, actor.pageSessionId, kind, objectRef, { ...bound, confirmed: out.warning });
        warned = bound;
        return { ...out, token: next, draftKey: "" as DraftKey };
      }
      return out.value === undefined ? { kind: "done", line: out.line } : { kind: "done", line: out.line, value: out.value };
    });
    // Kept only once the warning's form is committed, so an attempt that is tried again leaves no draft behind.
    return result.kind === "confirm" && opts.draft ? { ...result, draftKey: opts.draft(warned) } : result;
  } catch (e) {
    if (e instanceof AdminAbort) return e.result.kind === "not_fresh" ? notFresh(deps, actor, opts, e.result.bound) : e.result;
    if (isOutage(e)) return { kind: "unavailable" };
    throw e;
  }
}

/** The body of a check-only run: every check passed and the action would go ahead. */
class ChecksPassed extends Error {}

/**
 * The checks of `runAdminAction` alone (the form, the role, freshness, the bound state), in a transaction that is always rolled back: null when the action
 * would go ahead, else its answer (a step-up keeps the draft as the action would). For an action that must write elsewhere first only when it is expected
 * to commit (the person key of an account create, Cass I3). The checks run again in the action itself; the seam's steps do not run here.
 * With `warn`, a form that has not confirmed that warning is answered with it (the one ending that commits: the form is used and its successor issued).
 */
export async function precheckAdminAction(deps: RunDeps, actor: AdminActor, token: string, kind: FormKind, objectRef: string, opts: RunOpts, warn?: Warned): Promise<AdminResult<never> | null> {
  const { step: _step, ...quiet } = deps;
  try {
    return (await runAdminAction<never>(quiet, actor, token, kind, objectRef, opts, async (_tx, bound) => {
      if (warn && bound["confirmed"] !== warn.warning) return { kind: "confirm", ...warn };
      throw new ChecksPassed();
    })) as AdminResult<never>;
  } catch (e) {
    if (e instanceof ChecksPassed) return null;
    throw e;
  }
}

/**
 * The answer for an action that needs the freshness window from a session that is not fresh, decided after the transaction ended: no active second
 * factor gives `no_factor`; every active factor held (REQ-SEC-077 item 4) gives `held` with the earliest end, never a step-up; otherwise `stepup`.
 */
async function notFresh<T>(deps: RunDeps, actor: AdminActor, opts: RunOpts, bound: Bound): Promise<AdminResult<T>> {
  const r = await deps.records.openRecord(actor.handle);
  if (r.kind !== "ok") return { kind: "unavailable" };
  const now = deps.clock.now().getTime();
  const holds: Array<string | undefined> = r.record.passkeys.map((p) => p.holdEndsAt);
  if (r.record.totp && !(await deps.totpDisabled(actor.handle))) holds.push(r.record.totp.holdEndsAt);
  if (holds.length === 0) return { kind: "no_factor" };
  const ends = holds.map((h) => (h === undefined ? 0 : Date.parse(h)));
  if (ends.every((end) => end > now)) return { kind: "held", until: new Date(Math.min(...ends)).toISOString() };
  return { kind: "stepup", draftKey: opts.draft?.(bound) ?? ("" as DraftKey) };
}
