// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The accounts section of the admin page (plan Task 8; REQ-ADM-010 to 016, REQ-PRIN-024, 026, 028, 030 to 032, REQ-SEC-016, 062 items 4 and 6, 076 item 3).
// The read models open each record once per request and show only the facts of REQ-ADM-010. Every action runs through `runAdminAction`; a change of the
// person record runs `changeWithin` on its transaction (#277 item 6). The per-state action sets of REQ-ADM-013 are enforced here for a crafted POST, not only
// by the forms a screen offers (Kai I8). The last-admin rule (REQ-PRIN-031 item 3): a role save, a disable and an enable take the org row `for update`, and
// the count opens every enabled admin's record from rows read `for share` on the same transaction (Cass I5, Kai M11); a record that does not open is not
// counted, and with the key service down the action is not done.
import type { Pool, PoolClient } from "pg";
import { keyForm } from "../accounts/name.js";
import { adminHandles, notify, type NoticeKind } from "../accounts/notices.js";
import { hasPassword, type PersonRecord } from "../accounts/record.js";
import { reenablePasswordWithin } from "../accounts/reenable.js";
import { resetAccountFactors, ResetRefused, revokeEverySession } from "../accounts/reset.js";
import { pendingSetupCode } from "../accounts/setup-code.js";
import { actions, adminActions, pageActor } from "../audit/index.js";
import type { Sessions } from "../auth/sessions.js";
import { erasureRunning } from "../directory/erasure-block.js";
import { listAccounts, type AccountListing } from "../directory/list.js";
import { memberOfScope } from "../directory/stewards.js";
import type { PersonHandle } from "../directory/types.js";
import type {
  AccountActionKind,
  AccountDetail,
  AccountList,
  AccountSearch,
  AccountSummary,
  AdminActor,
  AdminResult,
  FactorResetReason,
  FieldErrorKey,
  FieldName,
  FormKind,
  FormToken,
  Forms,
  NameClash,
  ScopeId,
} from "./api.js";
import { checkUsersBound, CREATE_FORM_REF, recordMoved, type AccountAdminDeps } from "./accounts-create.js";
import { act, stale, type Body } from "./act.js";
import { AdminAbort, type AdminTx } from "./commit.js";
import type { DraftInput } from "./drafts.js";
import { issueForm, type Bound } from "./forms.js";
import { checkDisplayName, displayNameClash } from "./names.js";
import { groupRefs, scopeRefs } from "./refs.js";

export interface AccountServiceDeps extends AccountAdminDeps {
  pool: Pool;
  sessions: Pick<Sessions, "revokeSessionsFor">;
}

/** 50 accounts a page (plan open question 6); at most 20 search matches (REQ-ADM-004); the rising failure count from 10 (REQ-ADM-012). */
export const PAGE_SIZE = 50;
export const SEARCH_MAX = 20;
export const FAILURES_SHOWN = 10;

const who = (actor: AdminActor) => pageActor({ handle: actor.handle, kind: "full" });

// ---- Read models ----------------------------------------------------------------------------------------------------------------------------------

interface GuardFacts {
  pwDisabled: boolean;
  totpDisabled: boolean;
  pwFailures: number;
}

/** The class M guard facts of REQ-ADM-010, read behind the guard's row policy: on the action's transaction, or on a short read-only one of its own. */
async function readGuardFacts(pool: Pool, handles: readonly string[]): Promise<Map<string, GuardFacts>> {
  const c = await pool.connect();
  try {
    await c.query("begin read only");
    const out = await guardFacts(c, handles);
    await c.query("commit");
    return out;
  } catch (e) {
    await c.query("rollback").catch(() => undefined);
    throw e;
  } finally {
    c.release();
  }
}

async function guardFacts(db: Pick<PoolClient, "query">, handles: readonly string[]): Promise<Map<string, GuardFacts>> {
  await db.query("select set_config('witan.guard', '1', true)");
  const { rows } = await db.query<{ subject: string; pw_disabled: boolean; totp_disabled: boolean; pw_failures: number }>(
    "select subject, pw_disabled, totp_disabled, pw_failures from account_guard where kind = 'person' and subject = any($1::text[])",
    [[...handles]],
  );
  return new Map(rows.map((r) => [r.subject, { pwDisabled: r.pw_disabled, totpDisabled: r.totp_disabled, pwFailures: r.pw_failures }]));
}

/**
 * The latest end still to come of a factor's hold after a reset or a recovery (REQ-ADM-010, REQ-SEC-077 item 4). The first-binding password hold
 * (REQ-SEC-080 item 5) is left out: it limits only what the password alone may do, not what the factor may approve or change (Uma M2).
 */
function holdUntil(record: PersonRecord, now: Date): string | undefined {
  const ends = [record.totp?.holdEndsAt, ...record.passkeys.map((p) => p.holdEndsAt)]
    .filter((x): x is string => typeof x === "string")
    .map((x) => Date.parse(x))
    .filter((t) => t > now.getTime());
  return ends.length === 0 ? undefined : new Date(Math.max(...ends)).toISOString();
}

/** A working second factor (REQ-PRIN-031 item 4): a TOTP factor that is not disabled, or a passkey. */
const hasWorkingFactor = (record: PersonRecord, g: GuardFacts | undefined): boolean => (record.totp !== null && !(g?.totpDisabled ?? false)) || record.passkeys.length > 0;

async function summaries(d: AccountServiceDeps, listings: readonly AccountListing[]): Promise<AccountSummary[]> {
  const guard = await readGuardFacts(d.pool, listings.map((l) => l.handle));
  const scopes = await scopeRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock }, [...new Set(listings.flatMap((l) => l.stewardOf))]);
  const now = d.clock.now();
  return listings.map((l): AccountSummary => {
    const stewardOf = l.stewardOf.flatMap((id) => scopes.get(id as ScopeId) ?? []);
    if (l.unreadable) return { readable: false, handle: l.handle, admin: l.admin, stewardOf, status: l.status === "active" ? "enabled" : l.status === "disabled" ? "disabled" : "unknown" };
    const g = guard.get(l.handle);
    const hold = holdUntil(l.record, now);
    return {
      readable: true,
      handle: l.handle,
      name: l.name,
      ...(l.record.displayName !== undefined ? { displayName: l.record.displayName } : {}),
      admin: l.admin,
      stewardOf,
      status: l.status === "active" ? "enabled" : "disabled",
      awaitingSetup: !hasPassword(l.record),
      passwordDisabled: g?.pwDisabled ?? false,
      factors: { totp: l.record.totp ? 1 : 0, passkey: l.record.passkeys.length },
      totpDisabled: g?.totpDisabled ?? false,
      ...(hold ? { holdUntil: hold } : {}),
      ...(g && g.pwFailures >= FAILURES_SHOWN ? { failures: g.pwFailures } : {}),
    };
  });
}

/** Every account's summary, for the overview (REQ-ADM-007). */
export async function accountSummaries(d: AccountServiceDeps): Promise<AccountSummary[]> {
  return summaries(d, await listAccounts({ pool: d.pool, accounts: d.accounts }));
}

/** Admins first, then by name in memory (REQ-PRIN-028); an unreadable account after the readable ones of its group, by handle. */
function byListOrder(a: AccountListing, b: AccountListing): number {
  if (a.admin !== b.admin) return a.admin ? -1 : 1;
  if (!!a.unreadable !== !!b.unreadable) return a.unreadable ? 1 : -1;
  if (!a.unreadable && !b.unreadable) {
    const ka = keyForm(a.name);
    const kb = keyForm(b.name);
    if (ka !== kb) return ka < kb ? -1 : 1;
  }
  return a.handle < b.handle ? -1 : a.handle > b.handle ? 1 : 0;
}

export async function listPage(d: AccountServiceDeps, actor: AdminActor, q: { page: number }): Promise<AccountList> {
  const all = (await listAccounts({ pool: d.pool, accounts: d.accounts })).sort(byListOrder);
  const pages = Math.max(1, Math.ceil(all.length / PAGE_SIZE));
  const page = Number.isInteger(q.page) ? Math.min(Math.max(q.page, 1), pages) : 1;
  const shown = all.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  return { accounts: await summaries(d, shown), page, pages, forms: { "account.create": await issueForm(d.pool, actor.pageSessionId, "account.create", CREATE_FORM_REF, {}) } };
}

/** Search by name in memory, by key form (REQ-PRIN-028); the term comes only in a POST body (REQ-ADM-004). A handle is never searched by part. */
export async function searchAccounts(d: AccountServiceDeps, _actor: AdminActor, term: string): Promise<AccountSearch> {
  const t = keyForm(term.trim());
  if (t === "") return { matches: [], more: false };
  const hits = (await listAccounts({ pool: d.pool, accounts: d.accounts })).filter((l) => !l.unreadable && keyForm(l.name).includes(t)).sort(byListOrder);
  return { matches: await summaries(d, hits.slice(0, SEARCH_MAX)), more: hits.length > SEARCH_MAX };
}

/** The full handle, spaces and case ignored (REQ-ADM-011): an incomplete handle finds nothing. */
export async function accountByHandle(d: AccountServiceDeps, _actor: AdminActor, text: string): Promise<PersonHandle | null> {
  const t = text.replace(/\s+/g, "").toLowerCase();
  if (!/^[a-z2-7]{26}$/.test(t)) return null;
  const { rows } = await d.pool.query<{ h: string }>("select person_handle as h from persons where person_handle = $1", [t]);
  return (rows[0]?.h as PersonHandle | undefined) ?? null;
}

interface UserRow {
  personId: string;
  generation: number;
  isAdmin: boolean;
  status: string;
  stewards: string[];
}

async function userRow(db: Pick<PoolClient, "query">, handle: PersonHandle): Promise<UserRow | null> {
  const { rows } = await db.query<{ person_id: string; generation: string; is_admin: boolean; status: string; stewards: string[] | null }>(
    `select u.person_id, u.generation, u.is_admin, u.status,
            (select array_agg(s.scope_id order by s.scope_id) from scope_stewards s where s.person_id = u.person_id) as stewards
       from users u join persons p on p.id = u.person_id where p.person_handle = $1`,
    [handle],
  );
  const r = rows[0];
  return r ? { personId: r.person_id, generation: Number(r.generation), isAdmin: r.is_admin, status: r.status, stewards: r.stewards ?? [] } : null;
}

/** The enabled admins whose records open, other than `except`, read on the action's transaction (Cass I5). The key service down: the action is not done. */
async function readableAdmins(d: AccountServiceDeps, tx: AdminTx, except?: PersonHandle): Promise<Array<{ handle: PersonHandle; record: PersonRecord }>> {
  // A plain read: a demotion or a disable takes the org row `for update` (REQ-SEC-082 item 1), so the set cannot change under an action that holds it; a
  // `users` row is locked only by its write, after the records (src/db/lock-order.ts).
  const { rows } = await tx.client.query<{ h: string }>("select p.person_handle as h from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active' order by 1");
  const out: Array<{ handle: PersonHandle; record: PersonRecord }> = [];
  for (const r of rows) {
    const h = r.h as PersonHandle;
    if (h === except) continue;
    const opened = await d.accounts.openRecord(h, { tx: tx.client, lock: "share" });
    if (opened.kind === "unavailable") throw new AdminAbort({ kind: "unavailable" });
    if (opened.kind === "ok") out.push({ handle: h, record: opened.record });
  }
  return out;
}

export async function accountDetail(d: AccountServiceDeps, actor: AdminActor, handle: PersonHandle): Promise<AccountDetail | null> {
  const [l] = await listAccounts({ pool: d.pool, accounts: d.accounts }, handle);
  if (!l) return null;
  const [account] = await summaries(d, [l]);
  if (!account) return null;
  const u = await userRow(d.pool, handle);
  const { rows: memberOf } = await d.pool.query<{ id: string }>("select gm.group_id as id from group_members gm join persons p on p.id = gm.person_id where p.person_handle = $1", [handle]);
  const refs = await groupRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock });
  const groups = memberOf.flatMap((g) => refs.get(g.id as never) ?? []);
  const own = handle === actor.handle;
  const now = d.clock.now();
  const awaiting = !l.unreadable && !hasPassword(l.record);
  const live = !l.unreadable && awaiting ? pendingSetupCode(l.record, now) : null;
  const setup = !l.unreadable && awaiting ? (live && l.record.setupCodeExpiry ? { code: "live" as const, expires: l.record.setupCodeExpiry } : { code: "none" as const }) : undefined;
  let lastAdmin = false;
  if (account.readable && account.admin && account.status === "enabled") {
    const { rows } = await d.pool.query<{ h: string }>("select p.person_handle as h from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active' and p.person_handle <> $1", [handle]);
    let others = 0;
    for (const r of rows) if ((await d.accounts.openRecord(r.h as PersonHandle)).kind === "ok") others++;
    lastAdmin = others === 0;
  }
  const forms: Forms<AccountActionKind> = {};
  if (u) {
    const issue = async (kind: AccountActionKind, bound: Bound): Promise<void> => {
      forms[kind] = await issueForm(d.pool, actor.pageSessionId, kind, handle, bound);
    };
    const users = { users: u.generation };
    const roles = { users: u.generation, stewards: u.stewards };
    const enabled = u.status === "active";
    // In every state whose record opens, one's own account and one turned off included: the name stays on the notes the person wrote (REQ-ADM-013).
    if (!l.unreadable) await issue("account.display_name", { users: u.generation, record: l.record.generation });
    if (l.unreadable) {
      if (u.isAdmin || u.stewards.length > 0) await issue("account.roles", roles);
      await issue("account.sessions_revoke", {});
      if (enabled && !own) await issue("account.disable", users);
    } else if (awaiting && !enabled) {
      // Turned off while waiting for setup: a code could not be used, so only turning the account back on is offered (Quinn Q3).
      await issue("account.enable", users);
    } else if (awaiting) {
      const record = { users: u.generation, record: l.record.generation };
      await issue("account.setup_code", record);
      if (live) await issue("account.setup_code_cancel", record);
      if (!own) await issue("account.disable", users);
    } else {
      if (enabled && !own && !lastAdmin) await issue("account.disable", users);
      if (!enabled) await issue("account.enable", users);
      await issue("account.roles", roles);
      await issue("account.sessions_revoke", {});
      if (account.readable && account.passwordDisabled) await issue("account.password_reenable", users);
      if (!own) await issue("account.reset", { users: u.generation, record: l.record.generation });
    }
  }
  return { account, own, ...(setup ? { setup } : {}), groups, lastAdmin, operatorCommand: false, forms };
}

// ---- Actions --------------------------------------------------------------------------------------------------------------------------------------

/**
 * The target's users row read under the org lock, checked against the generation the form was bound to. Not locked here: the record comes before it in
 * the lock order, so a write of the row (`writeUser`) takes its lock, at the generation read here.
 */
async function boundUser(tx: AdminTx, handle: PersonHandle, bound: Bound): Promise<UserRow> {
  const u = await userRow(tx.client, handle);
  if (!u) return stale();
  if (bound["users"] !== undefined && bound["users"] !== u.generation) return stale();
  return u;
}

/** Writes the target's users row only at the generation the action read: a change in between ends the action as `stale`. */
async function writeUser(tx: AdminTx, u: UserRow, set: "status = 'disabled'" | "status = 'active'" | "is_admin = $3", admin?: boolean): Promise<void> {
  const r = await tx.client.query(`update users set ${set} where person_id = $1 and generation = $2`, admin === undefined ? [u.personId, u.generation] : [u.personId, u.generation, admin]);
  if (r.rowCount !== 1) stale();
}

async function tell(tx: AdminTx, handle: PersonHandle, kind: NoticeKind, admins: boolean, now: Date): Promise<void> {
  const recipients = admins ? [...new Set([handle, ...(await adminHandles(tx.client))])] : [handle];
  await notify(tx.client, { recipients, subject: handle, kind, actorRole: "admin", at: now });
}

/** The target's record on the action's transaction: `null` when it does not open; the key service down ends the action. */
async function targetRecord(d: AccountServiceDeps, tx: AdminTx, handle: PersonHandle): Promise<PersonRecord | null> {
  const opened = await d.accounts.openRecord(handle, { tx: tx.client, lock: "share" });
  if (opened.kind === "unavailable") throw new AdminAbort({ kind: "unavailable" });
  return opened.kind === "ok" ? opened.record : null;
}

function run<T = undefined>(d: AccountServiceDeps, actor: AdminActor, token: FormToken, kind: FormKind, handle: PersonHandle, org: "share" | "update", body: Body<T>, draft?: DraftInput): Promise<AdminResult<T>> {
  return act<T>(d, actor, token, kind, handle, { org, target: handle, ...(draft ? { draft } : {}) }, body);
}

/** Turns an account off (REQ-PRIN-030): every session ends; refused for the actor's own account and for the last readable enabled admin. */
export async function disableAccount(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult> {
  if (!d.keys.serving()) return { kind: "unavailable" };
  return run(d, actor, token, "account.disable", handle, "update", async (tx, bound) => {
    if (handle === actor.handle) throw new AdminAbort({ kind: "refused", reason: "self_disable" });
    const u = await boundUser(tx, handle, bound);
    if (u.status !== "active") return stale();
    if (u.isAdmin && (await readableAdmins(d, tx, handle)).length === 0) throw new AdminAbort({ kind: "refused", reason: "last_admin" });
    const now = d.clock.now();
    await writeUser(tx, u, "status = 'disabled'");
    await revokeEverySession({ store: d.accounts, sessions: d.sessions, clock: d.clock }, tx.client, handle, now);
    await tell(tx, handle, "account_disabled", true, now);
    await tx.append(adminActions.accountDisable({ actor: who(actor), subject: handle }));
    return { kind: "done", line: "account_off" };
  });
}

/** Turns an account back on: refused during an erasure (REQ-CRYPT-053) and for an account whose record does not open (REQ-ADM-013 item 1). */
export async function enableAccount(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult> {
  return run(d, actor, token, "account.enable", handle, "update", async (tx, bound) => {
    const u = await boundUser(tx, handle, bound);
    if (u.status !== "disabled") return stale();
    if (await erasureRunning(tx.client, handle)) throw new AdminAbort({ kind: "refused", reason: "erasing" });
    if (!(await targetRecord(d, tx, handle))) throw new AdminAbort({ kind: "refused", reason: "not_readable" });
    const now = d.clock.now();
    await writeUser(tx, u, "status = 'active'");
    await tell(tx, handle, "account_enabled", true, now);
    await tx.append(adminActions.accountEnable({ actor: who(actor), subject: handle }));
    return { kind: "done", line: "account_on" };
  });
}

/**
 * Saves the admin role and the steward roles (REQ-PRIN-031, 032). An account awaiting setup gets no role (REQ-PRIN-029 item 6); an account whose record does
 * not open may only lose roles (REQ-ADM-013 item 1). Removing the role of the last readable enabled admin is refused; a save that leaves no admin with a
 * working second factor warns once (REQ-PRIN-031 item 4) and the confirming POST saves.
 */
export async function saveRoles(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle, input: { admin: boolean; stewardOf: ScopeId[] }): Promise<AdminResult> {
  if (!d.keys.serving()) return { kind: "unavailable" };
  return run(d, actor, token, "account.roles", handle, "update", async (tx, bound) => {
    const u = await boundUser(tx, handle, bound);
    const shown = bound["stewards"];
    if (Array.isArray(shown) && [...shown].sort().join(",") !== u.stewards.join(",")) return stale();
    const record = await targetRecord(d, tx, handle);
    const want = new Set<string>(input.stewardOf);
    const adds = [...want].filter((s) => !u.stewards.includes(s)).sort();
    const removes = u.stewards.filter((s) => !want.has(s));
    const grant = input.admin && !u.isAdmin;
    const remove = !input.admin && u.isAdmin;
    if (record && !hasPassword(record) && (input.admin || adds.length > 0)) throw new AdminAbort({ kind: "refused", reason: "role_before_setup" });
    if (!record && (grant || adds.length > 0)) throw new AdminAbort({ kind: "refused", reason: "not_readable" });
    if (adds.length > 0) {
      // Only a group scope has steward roles to give: the stewards of the org scope are the admins (REQ-PRIN-032 item 4).
      const { rows } = await tx.client.query<{ id: string }>("select id from scopes where id = any($1::text[]) and kind = 'group' and org_id = $2", [adds, d.keys.currentOrgId]);
      if (rows.length !== adds.length) return stale();
      for (const s of rows) if (!(await memberOfScope(tx.client, s.id, u.personId))) throw new AdminAbort({ kind: "refused", reason: "steward_not_member" });
    }
    if (remove || grant) {
      const others = await readableAdmins(d, tx, handle);
      if (remove && u.status === "active" && others.length === 0) throw new AdminAbort({ kind: "refused", reason: "last_admin" });
      const after = [...others, ...(grant && record && u.status === "active" ? [{ handle, record }] : [])];
      const guard = await guardFacts(tx.client, after.map((a) => a.handle));
      if (!after.some((a) => hasWorkingFactor(a.record, guard.get(a.handle))) && bound["confirmed"] !== "no_admin_factor") return { kind: "confirm", warning: "no_admin_factor" };
    }
    if (!grant && !remove && adds.length === 0 && removes.length === 0) return { kind: "done", line: "roles_saved" };
    const now = d.clock.now();
    const actionId = tx.newActionId();
    if (grant || remove) await writeUser(tx, u, "is_admin = $3", input.admin);
    for (const s of adds) await tx.client.query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [s, u.personId]);
    if (removes.length > 0) await tx.client.query("delete from scope_stewards where person_id = $1 and scope_id = any($2::text[])", [u.personId, removes]);
    if (grant || remove) await tell(tx, handle, grant ? "admin_granted" : "admin_removed", true, now);
    await tx.append([
      ...(grant || remove ? [adminActions.accountRole({ actionId, actor: who(actor), subject: handle, change: grant ? "granted" : "removed" })] : []),
      ...adds.map((s) => adminActions.stewardAdd({ actionId, actor: who(actor), subject: handle, scope: s as ScopeId })),
      ...removes.map((s) => adminActions.stewardRemove({ actionId, actor: who(actor), subject: handle, scope: s as ScopeId })),
    ]);
    return { kind: "done", line: grant || remove ? "admin_role_changed" : "roles_saved" };
  }, { admin: input.admin, stewardOf: input.stewardOf });
}

/** Sets or changes the name colleagues see (REQ-PRIN-026): asked about once when it is taken or a sign-in name (`displayNameClash`), never refused for that. */
export async function setDisplayName(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle, input: { name: string }): Promise<AdminResult> {
  const kept = { display_name: input.name };
  const checked = checkDisplayName(input.name);
  if (!checked.ok) return { kind: "invalid", fields: { display_name: checked.key }, input: kept };
  if (!d.keys.serving()) return { kind: "unavailable" };
  // Before the action's transaction: it opens every record, each on a connection of its own.
  const clash = await displayNameClash({ pool: d.pool, accounts: d.accounts }, checked.name, { handle });
  return writeDisplayName(d, actor, token, handle, checked.name, clash, kept);
}

/** Removes the name colleagues see: its own action, never an empty name (REQ-PRIN-026 item 5). */
export async function removeDisplayName(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult> {
  return writeDisplayName(d, actor, token, handle, undefined, null);
}

function writeDisplayName(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle, name: string | undefined, clash: NameClash | null, draft?: DraftInput): Promise<AdminResult> {
  return run(d, actor, token, "account.display_name", handle, "share", async (tx, bound, collector) => {
    await checkUsersBound(tx, handle, bound);
    if (clash && bound["confirmed"] !== "display_name_shared") return { kind: "confirm", warning: "display_name_shared", clash };
    const line = name === undefined ? "display_name_removed" : "display_name_saved";
    const changed = await d.accounts.changeWithin(
      tx.client,
      handle,
      (record) => {
        if (recordMoved(bound, record.generation)) stale();
        const had = record.displayName;
        // The same name again changes nothing, so it leaves no record of a change.
        if (had === name) throw new AdminAbort({ kind: "done", line });
        if (name === undefined) delete record.displayName;
        else record.displayName = name;
        return name === undefined ? ("removed" as const) : had === undefined ? ("set" as const) : ("changed" as const);
      },
      collector,
    );
    if (changed.kind === "unavailable") throw new AdminAbort({ kind: "unavailable" });
    if (changed.kind === "unreadable") throw new AdminAbort({ kind: "refused", reason: "not_readable" });
    await tx.append(actions.accountDisplayName({ actor: who(actor), subject: handle, change: changed.value }));
    return { kind: "done", line };
  }, draft);
}

/** Signs the account out everywhere (REQ-SEC-016): every page session, OAuth family, refresh token and authorization code ends; the holder is told. */
export async function revokeAccountSessions(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult> {
  return run(d, actor, token, "account.sessions_revoke", handle, "share", async (tx, bound) => {
    await boundUser(tx, handle, bound);
    const now = d.clock.now();
    await revokeEverySession({ store: d.accounts, sessions: d.sessions, clock: d.clock }, tx.client, handle, now);
    await tell(tx, handle, "signed_out_everywhere", false, now);
    await tx.append(adminActions.accountSessionsRevoke({ actor: who(actor), subject: handle }));
    return { kind: "done", line: "signed_out" };
  });
}

/** Turns password sign-in back on (REQ-SEC-062 item 4), with the core of `witan reenable`. */
export async function reenableAccountPassword(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle): Promise<AdminResult> {
  return run(d, actor, token, "account.password_reenable", handle, "share", async (tx, bound) => {
    await boundUser(tx, handle, bound);
    if (!(await targetRecord(d, tx, handle))) throw new AdminAbort({ kind: "refused", reason: "not_readable" });
    if (!(await reenablePasswordWithin(tx.client, handle, d.clock.now(), "admin"))) return stale();
    await tx.append(actions.accountPasswordReenable({ actor: who(actor), subject: handle }));
    return { kind: "done", line: "password_reenabled" };
  });
}

/** The admin reset (REQ-SEC-076 item 3, REQ-ADM-015): a reason from the list and the tick, bound to the record generation shown; never the actor's own. */
export async function resetAccount(d: AccountServiceDeps, actor: AdminActor, token: FormToken, handle: PersonHandle, input: { reason: FactorResetReason | null; tick: boolean }): Promise<AdminResult> {
  if (input.reason === null || !input.tick) {
    const fields: Partial<Record<FieldName, FieldErrorKey>> = {
      ...(input.reason === null ? { reason: "reason_missing" as const } : {}),
      ...(!input.tick ? { reset_tick: "reset_tick_missing" as const } : {}),
    };
    return { kind: "invalid", fields, input: input.reason ? { reason: input.reason } : {} };
  }
  const reason = input.reason;
  if (handle === actor.handle) return { kind: "stale", why: "changed" };
  return run(
    d,
    actor,
    token,
    "account.reset",
    handle,
    "share",
    async (tx, bound, collector) => {
      await boundUser(tx, handle, bound);
      let out;
      try {
        out = await resetAccountFactors({ store: d.accounts, sessions: d.sessions, clock: d.clock }, tx, handle, who(actor), reason, collector, {
          check: (r) => {
            if (bound["record"] !== undefined && r.generation !== bound["record"]) stale();
          },
        });
      } catch (e) {
        if (e instanceof ResetRefused) return stale();
        throw e;
      }
      if (out.kind === "unavailable") throw new AdminAbort({ kind: "unavailable" });
      if (out.kind === "unreadable") throw new AdminAbort({ kind: "refused", reason: "not_readable" });
      return { kind: "done", line: "factors_reset" };
    },
    { reason },
  );
}
