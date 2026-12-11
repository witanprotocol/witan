// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Helpers the slice 3 admin cases share (TC-AUTH-050 to 057, TC-LEAK-086, 087, TC-CRYPT-036 to 038). Written from the spec text. Every role, group, scope, grant and
// setup code is made through the admin page and the setup page; storage is changed with the owner credentials, as the slice 2c cases do, and never through a seam route.
import { expect } from "vitest";
import { ADMIN_PATH, accountActionPattern, outcomeOf, type Outcome } from "../admin-driver.js";
import type { Limits } from "../adapter.js";
import type { Browser, Pg } from "../pages.js";
import { auditReader, type AuditRec } from "./audit-read.js";
import { dirSupport, holdsOf } from "./dir-support.js";
import type { World } from "./world.js";

/** The words the account list uses for a record that fails to open (REQ-PRIN-028 item 2); the case checks the handle's row says one of them. */
export const UNREADABLE_WORDS = /unreadable|cannot be read|can't be read|could not be read|not be read|unknown/i;

export function adminSupport(w: World) {
  const a = w.adapter;
  const acc = a.accounts;
  const adm = a.admin;
  const D = dirSupport(w);
  const { mark, since } = auditReader(a);

  const limits = (): Promise<Limits> => a.limits();
  const holds = async (): Promise<ReturnType<typeof holdsOf>> => holdsOf(await limits());
  /** The records after the mark that name this action, as the export prints them. */
  const records = async (m: number, action: string): Promise<AuditRec[]> => (await since(m)).filter((r) => r.action === action);
  /** The audit records an admin action writes (or none), read after the mark. */
  const actionsSince = async (m: number): Promise<string[]> => (await since(m)).map((r) => r.action);
  const refOf = (r: AuditRec, type: string, role?: string): string | undefined => r.refs.find(([t, , ro]) => t === type && (role === undefined || ro === role))?.[1];

  /** A signed-in admin's browser whose factors were just verified. */
  const fresh = (user: string): Promise<Browser> => adm.fresh(user);

  /**
   * A browser signed in with a password and a code whose last verification is older than the freshness window (REQ-SEC-027): the clock moves past the window after
   * the sign-in, so every other session of every person ages with it (the cases that need a fresh one make it after).
   */
  const notFresh = async (user: string): Promise<Browser> => {
    const s = await acc.signIn(user, { factor: "totp" });
    expect(await acc.signedIn(s.browser), `${user} signs in`).toBe(true);
    await D.jump(((await limits()).freshnessSeconds + 1) * 1000);
    return s.browser;
  };

  /** Whether the person, signing in now with a password and a code, is let into the admin overview. */
  const canOpenAdmin = async (user: string): Promise<boolean> => {
    const s = await acc.signIn(user, { factor: "totp" });
    if (!(await acc.signedIn(s.browser))) return false;
    const p = await s.browser.get(ADMIN_PATH.overview);
    return p.status === 200 && outcomeOf(p) === "ok";
  };

  /** The roles form saved with the admin role set or cleared; the warning step of REQ-PRIN-031 item 4 (a second form on the answer) is confirmed once. */
  const saveRoles = async (b: Browser, handle: string, admin: boolean): Promise<{ out: Pg; outcome: Outcome }> => {
    // An account that cannot hold a role yet (it has not set up) gets a roles page with no form: a refusal before any POST.
    const page = await b.get(ADMIN_PATH.accountAction(handle, "roles"));
    if (!page.hasForm({ action: accountActionPattern(handle, "roles") })) return { out: page, outcome: "not_offered" };
    let { out } = await adm.setAdmin(b, handle, admin);
    if (out.hasForm({ action: /roles/ })) out = await b.submit(out, { action: /roles/ });
    return { out, outcome: outcomeOf(out) };
  };

  /** Makes the person an admin through the admin page (the actor is a fresh admin). Returns the handle. */
  const makeAdmin = async (by: Browser, user: string): Promise<string> => {
    const handle = await w.handle(user);
    const r = await saveRoles(by, handle, true);
    expect(r.outcome, `${user} is made an administrator (${r.out.text.slice(0, 160)})`).toBe("ok");
    return handle;
  };

  /** Removes the admin role of every scratch admin a case made, from a fresh session of the first admin that can still do it. Never fails the case on its own. */
  const unmakeAdmin = async (by: string, handles: string[]): Promise<void> => {
    try {
      const b = await fresh(by);
      for (const h of handles) await saveRoles(b, h, false);
    } catch {
      // a cleanup that cannot run is reported by the next case's sanity check
    }
  };

  /** The notices page text of a person (REQ-PRIN-026): the harness reads the page and does not depend on how a notice is worded. */
  const noticesOf = async (user: string): Promise<string> => {
    const s = await acc.signIn(user, { factor: acc.hasFactor(user) ? "totp" : "none" });
    return (await s.browser.get("/notices")).text;
  };

  /** The rows of the groups list and the scopes list as their visible text, keyed `groups:<id>` or `scopes:<id>` by the first link of the row (REQ-ADM-020, 030). */
  const listRows = async (b: Browser): Promise<Map<string, string>> => {
    const out = new Map<string, string>();
    for (const kind of ["groups", "scopes"] as const) {
      const html = (await b.get(kind === "groups" ? ADMIN_PATH.groups : ADMIN_PATH.scopes)).html;
      for (const m of html.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
        const row = m[1] as string;
        const id = new RegExp(`href="/admin/${kind}/([^"/?#]+)"`).exec(row)?.[1];
        if (id !== undefined && id !== "new") out.set(`${kind}:${id}`, row.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
      }
    }
    return out;
  };
  /**
   * After group or scope names were made to fail to open (REQ-PRIN-007, REQ-CRYPT-124): every row listed before is still listed, never left out, with its members and
   * mappings as before; each `failing` row shows the unknown name and none of `names`, the names that could have been shown in its place.
   */
  const expectUnknownRows = (label: string, before: Map<string, string>, after: Map<string, string>, failing: string[], names: string[]): void => {
    const unknown = /Unknown group \(name cannot be read\)|Unknown scope|Unknown/g;
    const strip = (t: string): string => names.reduce((x, n) => x.split(n).join("#"), t.replace(unknown, "#"));
    for (const key of failing) {
      const row = after.get(key) ?? "";
      // The name cell comes first in its row.
      expect(row, `${label}: ${key} is shown as unknown (${row.slice(0, 120)})`).toMatch(/^Unknown/);
      for (const n of names) expect(row.startsWith(n), `${label}: ${key} does not show the name ${n} in its place`).toBe(false);
    }
    for (const [key, row] of before) expect(strip(after.get(key) ?? "(not listed)"), `${label}: ${key} is still listed, with its members and mappings unchanged`).toBe(strip(row));
  };
  /** The alerts page as dave sees it now (REQ-ADM-051). */
  const pageAlerts = async (): Promise<string> => (await adm.alertRows(await fresh("dave"))).join("\n");

  return { a, acc, adm, D, mark, since, limits, holds, records, actionsSince, refOf, fresh, notFresh, canOpenAdmin, saveRoles, makeAdmin, unmakeAdmin, noticesOf, listRows, expectUnknownRows, pageAlerts };
}
export type AdminSupport = ReturnType<typeof adminSupport>;
