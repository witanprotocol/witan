// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The settings section (plan Task 12; REQ-ADM-070). Two changeable settings, both fresh actions: the observation window (REQ-SEC-072), raised at once or
// lowered with its delay, and the org scope's name (REQ-ITEM-014, 015) under Task 10's name rules, recorded as `setting.org_name` without the name. The
// rest is shown and never offered for change: the key ownership mode (REQ-CRYPT-039), the erasure bound in force (REQ-CRYPT-061 item 4), whether an
// out-of-band channel exists, the token, session and confirmation link lifetimes, dynamic client registration (REQ-SEC-004) and the key service state.
import { adminActions } from "../audit/index.js";
import { pageActor } from "../audit/actor.js";
import { ObservationWindowRefused, setWindowWithin, windowState } from "../audit/actions/setting.js";
import { SESSION_LIFETIME_MS } from "../auth/sessions.js";
import type { Config } from "../config.js";
import { openScopeNames, sealScopeName } from "../items/sealing.js";
import { scopeNameFailed } from "./refs.js";
import { act, stale } from "./act.js";
import type { AdminActor, AdminResult, FormToken, SettingsView } from "./api.js";
import { AdminAbort } from "./commit.js";
import { issueForm } from "./forms.js";
import type { KeyServiceDeps } from "./keys.js";
import { checkScopeName, scopeNameTaken } from "./names.js";

export interface SettingsServiceDeps extends KeyServiceDeps {
  cfg: Pick<Config, "accessTokenTtlSeconds" | "keyProvider">;
}

export const WINDOW_REF = "observation_window";
export const ORG_NAME_REF = "org_name";
/** REQ-CRYPT-061 item 1: the default bound, in days. This build has no setting for it, so the default is the bound in force. */
export const ERASURE_BOUND_DAYS = 30;
/** REQ-WRT-027: the default lifetime, in minutes. This build has no setting for it. */
export const CONFIRMATION_LINK_MINUTES = 60;

const who = (actor: AdminActor) => pageActor({ handle: actor.handle, kind: "full" });
type Db = Pick<SettingsServiceDeps["pool"], "query">;

async function orgScope(db: Db, orgId: string, lock = false): Promise<{ id: string; generation: number } | null> {
  const { rows } = await db.query<{ id: string; generation: string }>(`select id, generation from scopes where org_id = $1 and kind = 'org' ${lock ? "for update" : ""}`, [orgId]);
  const r = rows[0];
  return r ? { id: r.id, generation: Number(r.generation) } : null;
}

export async function settingsView(d: SettingsServiceDeps, actor: AdminActor): Promise<SettingsView> {
  const w = await windowState(d.pool);
  const org = await orgScope(d.pool, d.keys.currentOrgId);
  const orgName = org && d.keys.serving() ? ((await openScopeNames(d.keys, d.pool, [org.id], scopeNameFailed({ pool: d.pool, clock: d.clock }))).get(org.id) ?? null) : null;
  return {
    window: { hours: w.seconds / 3600, ...(w.pending ? { pending: { hours: w.pending.seconds / 3600, at: w.pending.at.toISOString() } } : {}) },
    orgName,
    facts: {
      keyOwnership: d.cfg.keyProvider,
      erasureBound: String(ERASURE_BOUND_DAYS),
      outOfBandChannel: false,
      accessTokenMinutes: Math.round(d.cfg.accessTokenTtlSeconds / 60),
      sessionHours: SESSION_LIFETIME_MS / 3_600_000,
      confirmationLinkMinutes: CONFIRMATION_LINK_MINUTES,
      dynamicRegistration: false,
      keyServiceServing: d.keys.serving(),
    },
    forms: {
      // Bound to the window in force and the pending time the page showed: a change by another admin in between makes the form stale.
      "setting.window": await issueForm(d.pool, actor.pageSessionId, "setting.window", WINDOW_REF, { window: w.seconds, pending: w.pending?.at.toISOString() ?? null }),
      ...(org ? { "setting.org_name": await issueForm(d.pool, actor.pageSessionId, "setting.org_name", ORG_NAME_REF, { scopes: org.generation }) } : {}),
    },
  };
}

/** The hours as typed: a whole number from 1 to 24 (REQ-SEC-072 item 1). */
const hoursOf = (raw: string): number | null => (/^\s*\d{1,2}\s*$/.test(raw) && Number(raw) >= 1 && Number(raw) <= 24 ? Number(raw) : null);

export async function setWindow(d: SettingsServiceDeps, actor: AdminActor, token: FormToken, input: { hours: string }): Promise<AdminResult> {
  const hours = hoursOf(input.hours);
  if (hours === null) return { kind: "invalid", fields: { window_hours: "window_range" }, input: { window_hours: input.hours } };
  const seconds = hours * 3600;
  return act(d, actor, token, "setting.window", WINDOW_REF, { org: "share", draft: { window_hours: input.hours } }, async (tx, bound) => {
    const now = await windowState(tx.client);
    if (now.seconds !== bound["window"] || (now.pending?.at.toISOString() ?? null) !== bound["pending"]) return stale();
    let r: Awaited<ReturnType<typeof setWindowWithin>>;
    try {
      r = await setWindowWithin(tx.client, seconds);
    } catch (e) {
      if (e instanceof ObservationWindowRefused) return stale();
      throw e;
    }
    await tx.append({ action: "setting.observation_window", actor: who(actor), attrs: { old: String(r.old), new: String(seconds) } });
    return { kind: "done", line: r.appliesAt ? "window_lowered" : "window_raised" };
  });
}

export async function setOrgName(d: SettingsServiceDeps, actor: AdminActor, token: FormToken, input: { name: string }): Promise<AdminResult> {
  const name = checkScopeName(input.name);
  if (!name.ok) return { kind: "invalid", fields: { name: name.key }, input: { name: input.name } };
  if (!d.keys.serving()) return { kind: "unavailable" };
  return act(d, actor, token, "setting.org_name", ORG_NAME_REF, { org: "share", names: true, draft: { name: input.name } }, async (tx, bound) => {
    const org = await orgScope(tx.client, d.keys.currentOrgId, true);
    if (!org || org.generation !== bound["scopes"]) return stale();
    if (await scopeNameTaken(d.keys, tx.client, { pool: d.pool, clock: d.clock }, name.name, org.id)) throw new AdminAbort({ kind: "invalid", fields: { name: "scope_name_taken" }, input: { name: input.name } });
    await tx.client.query("update scopes set sealed_name = $2 where id = $1", [org.id, sealScopeName(d.keys, org.id, name.name)]);
    await tx.append(adminActions.settingOrgName({ actor: who(actor) }));
    return { kind: "done", line: "org_renamed" };
  });
}
