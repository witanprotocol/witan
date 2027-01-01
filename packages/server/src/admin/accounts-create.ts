// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Account creation on the admin page and its setup code (REQ-PRIN-029 items 1 to 3, REQ-ADM-014, REQ-CRYPT-111 items 1, 2 and 12; plan Task 7). A new
// account is a member with no password and a setup code; it may join built-in groups in the same action. The order across the stores is 2c's
// (`directory/accounts.ts`): the person key and the lookup entry in the keyring first, then one admin transaction with the rows, the sealed record at
// generation 1 and the audit records under one `action_id`. Before any keyring write, the action's own checks (the form, the role, freshness) and a read of
// the name's lookup entry run, so a refused or not fresh request writes no person key (Rex, Cass I3); only a real race can leave one, and nothing sweeps
// such keys automatically. An action that does not commit removes its lookup entry again, so a step-up or a stale form never blocks the name. The code
// is returned once to the caller and exists nowhere else but as its hash in the sealed record.
import type { Pool } from "pg";
import { keyForm, checkCreatable } from "../accounts/name.js";
import { cancelSetupCode, issueSetupCode, newSetupCode, SETUP_CODE_LIFETIME_MS, setupCodeHash, SetupRefused } from "../accounts/setup-code.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { actions, adminActions, pageActor } from "../audit/index.js";
import { KeyServiceUnavailable, type KeyService } from "../crypto/key-service.js";
import { isDbUnavailable } from "../db/unavailable.js";
import { ENTRY_GRACE_SECONDS } from "../directory/accounts.js";
import { ListUnavailable } from "../directory/list.js";
import { newPersonHandle } from "../directory/builtin.js";
import type { PersonHandle } from "../directory/types.js";
import { ensurePrivateScope } from "../items/store.js";
import { personKeyFor } from "../items/sealing.js";
import type { KeyringStore } from "../keyring/store.js";
import type { AdminActor, AdminResult, DraftKey, FieldErrorKey, FieldName, FormKind, FormToken, GroupId, SetupCodeIssued } from "./api.js";
import { AdminAbort, precheckAdminAction, runAdminAction, type AdminTx, type RunDeps, type RunOpts } from "./commit.js";
import { LOST_DRAFT_KEY, type DraftInput } from "./drafts.js";
import type { Bound } from "./forms.js";
import { checkDisplayName, displayNameClash } from "./names.js";

/** The object reference of the account list's create form: it is bound to nothing (a new account has no generation). */
export const CREATE_FORM_REF = "new";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export interface AccountAdminDeps extends RunDeps {
  pool: Pick<Pool, "connect" | "query">;
  accounts: AccountRecordStore;
  ring: KeyringStore;
  keys: KeyService;
  /** Keeps the request's input across a step-up (REQ-ADM-005); absent: the step-up keeps nothing. */
  drafts?: { keep(sessionId: string, kind: FormKind, objectRef: string, input: DraftInput, bound: Bound): DraftKey | null };
}

const who = (actor: AdminActor) => pageActor({ handle: actor.handle, kind: "full" });
const draftOf = (d: AccountAdminDeps, actor: AdminActor, kind: FormKind, ref: string, input: DraftInput) =>
  d.drafts ? { draft: (bound: Bound) => d.drafts?.keep(actor.pageSessionId, kind, ref, input, bound) ?? LOST_DRAFT_KEY } : {};

/** Creates a member account with no password and a setup code (REQ-PRIN-029 items 1 and 2). */
export async function createAccount(d: AccountAdminDeps, actor: AdminActor, token: FormToken, input: { name: string; displayName?: string; groups: GroupId[] }): Promise<AdminResult<SetupCodeIssued>> {
  const kept = { name: input.name, ...(input.displayName !== undefined ? { display_name: input.displayName } : {}) };
  const checked = checkCreatable(input.name);
  const display = input.displayName === undefined ? undefined : checkDisplayName(input.displayName);
  if (!checked.ok || display?.ok === false) {
    const fields: Partial<Record<FieldName, FieldErrorKey>> = {
      ...(checked.ok ? {} : { name: checked.reason === "empty" ? "name_empty" : checked.reason === "too_long" ? "name_too_long" : "name_bad_char" }),
      ...(display?.ok === false ? { display_name: display.key } : {}),
    };
    return { kind: "invalid", fields, input: kept };
  }
  const groups = [...new Set(input.groups)];
  if (groups.some((g) => !UUID.test(g))) return { kind: "stale", why: "changed" };
  if (!d.keys.serving()) return { kind: "unavailable" };
  // The page keeps the ticks of the groups that still exist (#186).
  const gone: AdminResult<never> = { kind: "invalid", fields: { group_name: "group_gone" }, input: { ...kept, groups } };
  const handle = newPersonHandle();
  const mac = d.keys.builtinNameMac(keyForm(checked.stored));
  let entry = false;
  // The step-up keeps the ticked groups with the name (Quinn Q1).
  const opts: RunOpts = { locks: { org: "share" }, ...draftOf(d, actor, "account.create", CREATE_FORM_REF, { ...kept, groups }) };
  try {
    // The read-only checks before any keyring write; each is made again under the locks below.
    const refused = await precheckAdminAction(d, actor, token, "account.create", CREATE_FORM_REF, opts);
    if (refused) return refused;
    // A group the form showed that is gone since: refused before the key write too (Rex); checked again under the locks below.
    if (groups.length > 0) {
      const c = await d.pool.connect();
      let n: number;
      try {
        n = Number((await c.query<{ n: string }>("select count(*) as n from groups where id = any($1::uuid[])", [groups])).rows[0]?.n);
      } finally {
        c.release();
      }
      if (n !== groups.length) return gone;
    }
    if ((await d.ring.findLookupEntry(mac)) !== null) return { kind: "invalid", fields: { name: "name_taken" }, input: kept };
    // The warning too comes before any keyring write: the account is made only by the form that confirmed it.
    const clash = display && (await displayNameClash({ pool: d.pool, accounts: d.accounts }, display.name, { signInName: checked.stored }));
    if (clash) {
      const ask = await precheckAdminAction(d, actor, token, "account.create", CREATE_FORM_REF, opts, { warning: "display_name_shared", clash });
      if (ask) return ask;
    }
    // Keyring first, never under an item-store row lock (lock order rule 7).
    await personKeyFor(d.keys, d.ring, handle, { trigger: "account_create", at: d.clock.now() });
    const entryAt = d.clock.now().getTime();
    if ((await d.ring.insertLookupEntry(mac, handle)) === "exists") return { kind: "invalid", fields: { name: "name_taken" }, input: kept };
    entry = true;
    const code = newSetupCode();
    const expires = new Date(d.clock.now().getTime() + SETUP_CODE_LIFETIME_MS).toISOString();
    const result = await runAdminAction<SetupCodeIssued>(d, actor, token, "account.create", CREATE_FORM_REF, opts, async (tx, _bound, collector) => {
      // An entry whose creation took half its grace could be swept before the commit (2c decision 3): abandon, as `createBuiltinAccount` does.
      if (d.clock.now().getTime() - entryAt > (ENTRY_GRACE_SECONDS * 1000) / 2) throw new AdminAbort({ kind: "unavailable" });
      const db = tx.client;
      const person = await db.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [handle]);
      const personId = person.rows[0]?.id;
      await db.query("insert into users (person_id, is_admin) values ($1, false)", [personId]);
      await d.accounts.createRecord(handle, { name: checked.stored, ...(display ? { displayName: display.name } : {}), setupCode: { hash: setupCodeHash(handle, code.code), expiresAt: expires } }, db);
      collector.sealed.set(handle, 1);
      await ensurePrivateScope(db, d.keys.currentOrgId, handle);
      for (const g of groups) {
        // A group the form showed that is gone since: nothing is created.
        if ((await db.query("select 1 from groups where id = $1", [g])).rowCount === 0) throw new AdminAbort(gone);
        await db.query("insert into group_members (group_id, person_id) values ($1, $2)", [g, personId]);
      }
      const actionId = tx.newActionId();
      await tx.append([
        adminActions.accountCreate({ actionId, actor: who(actor), subject: handle }),
        ...(display ? [actions.accountDisplayName({ actionId, actor: who(actor), subject: handle, change: "set" })] : []),
        adminActions.accountSetupCode({ actionId, actor: who(actor), subject: handle, change: "issued" }),
        ...groups.map((g) => adminActions.groupMemberAdd({ actionId, actor: who(actor), group: g, members: [handle] })),
      ]);
      // The page shows the code from the value; the line is not shown for a creation.
      return { kind: "done", line: "account_on", value: { handle, code: code.display, expires } };
    });
    if (result.kind === "done") entry = false;
    return result;
  } catch (e) {
    if (e instanceof KeyServiceUnavailable || e instanceof ListUnavailable || isDbUnavailable(e)) return { kind: "unavailable" };
    throw e;
  } finally {
    if (entry) await d.ring.removeLookupEntry(mac, handle).catch(() => undefined);
  }
}

/**
 * The bound of an account's forms (Task 8 issues them): the class M generation of its `users` row and the generation of the sealed record it showed,
 * compared under the locks; the record's inside the locked read, change and seal (PI-1).
 */
export async function checkUsersBound(tx: AdminTx, handle: PersonHandle, bound: Bound): Promise<void> {
  const { rows } = await tx.client.query<{ generation: string }>("select u.generation from persons p join users u on u.person_id = p.id where p.person_handle = $1", [handle]);
  const now = rows[0];
  if (!now) throw new AdminAbort({ kind: "stale", why: "changed" });
  if (bound["users"] !== undefined && Number(now.generation) !== bound["users"]) throw new AdminAbort({ kind: "stale", why: "changed" });
}

export const recordMoved = (bound: Bound, generation: number): boolean => bound["record"] !== undefined && bound["record"] !== generation;

/** Issues a new setup code, replacing a pending one (REQ-PRIN-029 items 2 and 3): refused for an account with a password or any factor. */
export async function reissueSetupCode(d: AccountAdminDeps, actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult<SetupCodeIssued>> {
  return runAdminAction<SetupCodeIssued>(d, actor, token, "account.setup_code", handle, { locks: { org: "share" }, target: handle, ...draftOf(d, actor, "account.setup_code", handle, {}) }, async (tx, bound, collector) => {
    await checkUsersBound(tx, handle, bound);
    const now = d.clock.now();
    let changed;
    try {
      changed = await d.accounts.changeWithin(
        tx.client,
        handle,
        async (record, c) => {
          if (recordMoved(bound, record.generation)) throw new AdminAbort({ kind: "stale", why: "changed" });
          return issueSetupCode(record, c, handle, now);
        },
        collector,
      );
    } catch (e) {
      if (e instanceof SetupRefused) throw new AdminAbort({ kind: "refused", reason: "setup_code_set_up" });
      throw e;
    }
    if (changed.kind === "unavailable") throw new AdminAbort({ kind: "unavailable" });
    if (changed.kind === "unreadable") throw new AdminAbort({ kind: "refused", reason: "not_readable" });
    await tx.append(adminActions.accountSetupCode({ actor: who(actor), subject: handle, change: changed.value.change }));
    return { kind: "done", line: "account_on", value: { handle, code: changed.value.display, expires: new Date(now.getTime() + SETUP_CODE_LIFETIME_MS).toISOString() } };
  });
}

/** Cancels the pending setup code (REQ-PRIN-029 item 2). A record with no code to cancel is a form that no longer fits: `stale`. */
export async function cancelAccountSetupCode(d: AccountAdminDeps, actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult> {
  return runAdminAction(d, actor, token, "account.setup_code_cancel", handle, { locks: { org: "share" }, target: handle }, async (tx, bound, collector) => {
    await checkUsersBound(tx, handle, bound);
    const changed = await d.accounts.changeWithin(
      tx.client,
      handle,
      async (record, c) => {
        if (recordMoved(bound, record.generation)) throw new AdminAbort({ kind: "stale", why: "changed" });
        if (!(await cancelSetupCode(record, c, handle))) throw new AdminAbort({ kind: "stale", why: "changed" });
      },
      collector,
    );
    if (changed.kind === "unavailable") throw new AdminAbort({ kind: "unavailable" });
    if (changed.kind === "unreadable") throw new AdminAbort({ kind: "refused", reason: "not_readable" });
    await tx.append(adminActions.accountSetupCode({ actor: who(actor), subject: handle, change: "cancelled" }));
    return { kind: "done", line: "setup_cancelled" };
  });
}
