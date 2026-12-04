// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Step-up (REQ-SEC-027): a TOTP code, in the signed-in page session, starts the 10 minute freshness window of that one session. A password, a recovery
// code and a session cookie never do. A recovery session never reaches this route: `getPageSession` does not return one.
import type { FastifyInstance } from "fastify";
import type { PoolClient } from "pg";
import type { Guard } from "../accounts/guard.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { SESSION_COOKIE, SESSION_LIFETIME_MS, type Sessions } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import { html, type Html } from "./html.js";
import { forbiddenPage, page, sendHtml } from "./layout.js";
import { humanRoute } from "./pages.js";
import { csrfOk, issueCsrf, passkeyControl, safeReturnTo } from "./signin.js";

function form(csrf: string, returnTo: string, error?: string): Html {
  return html`<h1>Confirm it is you</h1>
<p class="muted">This action needs a fresh code from your authenticator app. The confirmation lasts 10 minutes in this browser.</p>
${error ? html`<p class="error" role="alert">${error}</p>` : ""}<form method="post" action="/stepup" autocomplete="off">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="return_to" value="${returnTo}">
<label>Code <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" required autofocus></label>
<button type="submit">Confirm</button>
</form>
${passkeyControl("stepup")}`;
}

/** Starts the freshness window of one live session, on the caller's transaction. False when that session is revoked or past its lifetime. */
export async function openWindow(tx: Pick<PoolClient, "query">, sessionId: string, now: Date): Promise<boolean> {
  const r = await tx.query(
    `update page_sessions set second_factor_at = $2
      where id = $1 and revoked_at is null and session_kind = 'full' and created_at > $3 and (expires_at is null or expires_at > $2)`,
    [sessionId, now, new Date(now.getTime() - SESSION_LIFETIME_MS)],
  );
  return (r.rowCount ?? 0) === 1;
}

export function registerStepup(app: FastifyInstance, deps: { cfg: Config; sessions: Sessions; guard: Guard; accounts: AccountRecordStore; clock: Clock }): void {
  const { cfg, sessions, guard, accounts, clock } = deps;

  humanRoute(app, { method: "GET", path: "/stepup", session: "page" }, async (req, reply) => {
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    const returnTo = safeReturnTo((req.query as Record<string, unknown>)["return_to"], cfg.publicBaseUrl);
    return sendHtml(reply, 200, page("Confirm it is you", form(issueCsrf(reply), returnTo), { passkeyScript: true }));
  });

  humanRoute(app, { method: "POST", path: "/stepup", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return forbiddenPage(reply);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const returnTo = safeReturnTo(body["return_to"], cfg.publicBaseUrl);
    const code = typeof body["code"] === "string" ? body["code"] : "";
    const now = clock.now();
    const out = await guard.attemptTotp(session.handle, code, {
      accounts,
      // Sets the window on this session only, and only while it is live (not revoked, inside its absolute lifetime), on the verification's transaction.
      onSuccess: async (tx) => ((await openWindow(tx, session.id, now)) ? true : null),
    });
    if (out.kind === "unavailable") return sendHtml(reply, 503, page("Confirm it is you", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`));
    if (out.kind !== "ok") return sendHtml(reply, 401, page("Confirm it is you", form(issueCsrf(reply), returnTo, "That code did not work."), { passkeyScript: true }));
    return reply.code(303).header("location", returnTo).send();
  });
}
