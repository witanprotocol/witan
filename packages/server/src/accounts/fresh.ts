// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The freshness guard for every REQ-SEC-048 action (REQ-SEC-027). `requireFresh` is the only question a page action asks; it never starts a window.
import { isFresh, type PageSession } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { Guard } from "./guard.js";
import { hasFactors } from "./signin.js";
import type { AccountRecordStore } from "./store.js";

/**
 * fresh          the window is open: a TOTP code or passkey assertion in this session within the last 10 minutes
 * needs_stepup   the account has an active factor and the window is closed: ask for the code
 * needs_factor   the account has no bound factor: it cannot meet the window, and there is no password-only fallback for anyone (item 3)
 * needs_recovery a recovery session, or the only bound factor is disabled: the human goes to recovery
 * unavailable    the record could not be read: refuse, never treat as "no factor"
 */
export type Freshness = "fresh" | "needs_stepup" | "needs_factor" | "needs_recovery" | "unavailable";

export async function requireFresh(session: PageSession, deps: { accounts: AccountRecordStore; guard: Guard; clock: Clock }): Promise<Freshness> {
  if (session.kind === "recovery") return "needs_recovery";
  const r = await deps.accounts.openRecord(session.handle);
  if (r.kind === "unavailable" || r.kind === "unreadable") return "unavailable";
  if (r.kind === "none" || !hasFactors(r.record)) return "needs_factor";
  if (r.record.passkeys.length === 0 && (await deps.guard.totpDisabled(session.handle))) return "needs_recovery";
  return isFresh(session, deps.clock.now()) ? "fresh" : "needs_stepup";
}
