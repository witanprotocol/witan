// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The shell's read models (REQ-ADM-006, 007, 016; Uma sections 3.3 and 4): the banners, the change status under the navigation, the overview entries in
// Uma's order and the fresh-install checklist, and the alerts screen's render inputs (REQ-ADM-051, REQ-CRYPT-130 item 6). Every read here is a plain read
// with no form issued and nothing changed, except `windowState`, which applies a lowering that is due (REQ-SEC-072 item 3).
import type { PoolClient } from "pg";
import { hasPassword } from "../accounts/record.js";
import { pendingSetupCode } from "../accounts/setup-code.js";
import { windowState } from "../audit/actions/setting.js";
import { FRESH_WINDOW_MS } from "../auth/sessions.js";
import { listAccounts } from "../directory/list.js";
import type { PersonHandle } from "../directory/types.js";
import { writesPausedUntil } from "../items/read-log.js";
import type { AccountRef, AccountSummary, AdminActor, AlertView, Banners, ChecklistStep, GroupId, Overview, OverviewEntry, ShellStatus } from "./api.js";
import { accountSummaries } from "./accounts.js";
import { listAgents } from "./agents.js";
import { listAlerts, unseenAlerts } from "./alerts.js";
import type { AuditServiceDeps } from "./audit.js";
import { groupRefs } from "./refs.js";
import { scopeSummaries } from "./scopes.js";

export interface ShellServiceDeps extends AuditServiceDeps {
  /** True only in the test build (REQ-ADM-006: its banner on every admin screen). */
  testBuild?: boolean;
}

export async function banners(d: ShellServiceDeps): Promise<Banners> {
  const until = await writesPausedUntil(d.pool, d.clock);
  return { testBuild: d.testBuild === true, ...(until ? { writePauseUntil: until.toISOString() } : {}) };
}

/**
 * The change status (Uma 3.3), from the page session and one open of the actor's record: fresh while the second factor check is inside the window
 * (REQ-SEC-027); otherwise the same order `runAdminAction` answers in: no working factor, every working factor held (REQ-SEC-077 item 4), the authenticator
 * app turned off with no passkey, or a plain step-up.
 */
export async function changeStatus(d: ShellServiceDeps, actor: AdminActor): Promise<ShellStatus> {
  const now = d.clock.now().getTime();
  const r = await d.records.openRecord(actor.handle);
  const name = r.kind === "ok" ? r.record.name : actor.handle;
  const { rows } = await d.pool.query<{ second_factor_at: Date | null }>("select second_factor_at from page_sessions where id = $1", [actor.pageSessionId]);
  const at = rows[0]?.second_factor_at?.getTime();
  if (at !== undefined && now >= at && now - at <= FRESH_WINDOW_MS) return { name, status: { state: "fresh", until: new Date(at + FRESH_WINDOW_MS).toISOString() } };
  if (r.kind !== "ok") return { name, status: { state: "not_fresh" } };
  const totpOff = r.record.totp !== null && (await d.totpDisabled(actor.handle));
  const holds: Array<string | undefined> = r.record.passkeys.map((p) => p.holdEndsAt);
  if (r.record.totp && !totpOff) holds.push(r.record.totp.holdEndsAt);
  if (holds.length === 0) return { name, status: { state: totpOff ? "factor_off" : "no_factor" } };
  const ends = holds.map((h) => (h === undefined ? 0 : Date.parse(h)));
  if (ends.every((end) => end > now)) return { name, status: { state: "held", until: new Date(Math.min(...ends)).toISOString() } };
  return { name, status: { state: "not_fresh" } };
}

const refOf = (a: AccountSummary): AccountRef => (a.readable ? { handle: a.handle, name: a.name } : { handle: a.handle, unreadable: true });
const working = (a: Extract<AccountSummary, { readable: true }>): boolean => (a.factors.totp > 0 && !a.totpDisabled) || a.factors.passkey > 0;

/** The overview (REQ-ADM-007): only entries that hold, in Uma's order 1 to 15; entries 3, 4 and 10 have no source in this build. */
export async function overview(d: ShellServiceDeps, actor: AdminActor): Promise<Overview> {
  const entries: OverviewEntry[] = [];
  const unseen = await unseenAlerts(d.pool, actor.handle);
  if (unseen > 0) entries.push({ kind: "unseen_alerts", count: unseen });
  const accounts = await accountSummaries(d);
  for (const a of accounts) if (!a.readable) entries.push({ kind: "unreadable_account", handle: a.handle });
  const agents = await listAgents(d, actor);
  const fresh = agents.filter((a) => a.status === "new" && !a.reset).length;
  const reset = agents.filter((a) => a.reset).length;
  if (fresh > 0) entries.push({ kind: "new_agents", count: fresh });
  if (reset > 0) entries.push({ kind: "reset_agents", count: reset });
  const { rows: scopeIds } = await d.pool.query<{ id: string }>("select id from scopes where kind in ('org', 'group') and org_id = $1", [d.keys.currentOrgId]);
  for (const s of await scopeSummaries(d, scopeIds.map((r) => r.id))) {
    if ((s.pendingWithoutSteward ?? 0) > 0) entries.push({ kind: "no_steward_pending", scope: s.scope, count: s.pendingWithoutSteward as number });
  }
  const enabled = accounts.filter((a) => a.status === "enabled");
  for (const a of enabled) {
    if (!a.readable || (!a.admin && a.stewardOf.length === 0) || a.awaitingSetup) continue;
    if (!working(a)) entries.push({ kind: "no_factor", account: refOf(a), role: a.admin ? "admin" : "steward" });
  }
  entries.push({ kind: "no_channel" });
  if (enabled.filter((a) => a.admin && a.readable).length === 1) entries.push({ kind: "sole_admin", operatorCommand: false });
  for (const a of enabled) if (a.readable && a.passwordDisabled) entries.push({ kind: "password_disabled", account: refOf(a) });
  for (const a of enabled) if (a.readable && a.failures !== undefined) entries.push({ kind: "failures", account: refOf(a), count: a.failures });
  const now = d.clock.now();
  for (const l of await listAccounts({ pool: d.pool, accounts: d.accounts })) {
    if (l.unreadable || l.status !== "active" || hasPassword(l.record) || pendingSetupCode(l.record, now) !== null) continue;
    entries.push({ kind: "setup_code_ended", account: { handle: l.handle, name: l.name } });
  }
  const w = await withClient(d, (c) => windowState(c));
  if (w.pending) entries.push({ kind: "window_pending", hours: w.pending.seconds / 3600, at: w.pending.at.toISOString() });
  return { entries, ...(await checklist(d, accounts, agents.length)) };
}

/** The fresh-install checklist (Uma 4.3): only while there is one account and no group or group scope. */
async function checklist(d: ShellServiceDeps, accounts: readonly AccountSummary[], agents: number): Promise<Pick<Overview, "checklist">> {
  const { rows } = await d.pool.query<{ groups: number; scopes: number }>(
    "select (select count(*)::int from groups) as groups, (select count(*)::int from scopes where kind = 'group' and org_id = $1) as scopes",
    [d.keys.currentOrgId],
  );
  if (accounts.length !== 1 || (rows[0]?.groups ?? 0) > 0 || (rows[0]?.scopes ?? 0) > 0) return {};
  const me = accounts[0] as AccountSummary;
  const done: Record<ChecklistStep, boolean> = { own_factor: me.readable && working(me), accounts: false, second_admin: false, groups_scopes: false, agents: agents > 0 };
  return { checklist: (Object.keys(done) as ChecklistStep[]).map((step) => ({ step, done: done[step] })) };
}

async function withClient<T>(d: ShellServiceDeps, f: (c: PoolClient) => Promise<T>): Promise<T> {
  const c = await d.pool.connect();
  try {
    return await f(c);
  } finally {
    c.release();
  }
}

/** The alerts screen (REQ-ADM-051): names opened at render; accounts and groups whose record or name fails to open now are live conditions. */
export async function alertsFor(d: ShellServiceDeps, actor: AdminActor): Promise<AlertView[]> {
  const listing = await listAccounts({ pool: d.pool, accounts: d.accounts });
  const byHandle = new Map(listing.map((l) => [l.handle as string, l]));
  const groups = await groupRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock });
  return listAlerts(d.pool, actor.handle, {
    account: (h: PersonHandle): AccountRef => {
      const l = byHandle.get(h);
      return !l || l.unreadable ? { handle: h, unreadable: true } : { handle: h, name: l.name };
    },
    group: (id: GroupId) => groups.get(id) ?? null,
    unreadableAccounts: listing.filter((l) => l.unreadable).map((l) => l.handle),
    unknownGroups: [...groups.values()].filter((g) => g.name === null).map((g) => g.id),
    now: d.clock.now(),
  });
}
