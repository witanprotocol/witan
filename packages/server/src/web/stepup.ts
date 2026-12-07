// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Step-up (REQ-SEC-027): a TOTP code, in the signed-in page session, starts the 10 minute freshness window of that one session. A password, a recovery
// code and a session cookie never do. A recovery session never reaches this route: `getPageSession` does not return one.
import type { FastifyInstance, FastifyReply } from "fastify";
import type { PoolClient } from "pg";
import type { PersonHandle } from "../directory/types.js";
import type { Guard } from "../accounts/guard.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { SESSION_COOKIE, SESSION_LIFETIME_MS, type Sessions } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import { html, type Html } from "./html.js";
import { forbiddenPage, page, sendHtml } from "./layout.js";
import { humanRoute } from "./pages.js";
import { csrfOk, issueCsrf, passkeyControl, safeReturnTo } from "./signin.js";
import { whenText } from "./time.js";

/**
 * The wrong-code line is the same whatever the cause, a wait included (REQ-SEC-075 item 4), and says what to do next (final review U5). A person with no
 * authenticator app is offered the passkey and no code field.
 */
const WRONG_CODE = "That code was not accepted. Wait for the next code in your app and try again. After several wrong codes you have to wait longer before you can try again.";

/** What the person is confirming it is them for, from the page they came from (final review Ivy I3). */
function purposeOf(returnTo: string): string {
  if (returnTo === "/account/password") return "change your password";
  if (returnTo.startsWith("/account/")) return "change your second factors";
  if (returnTo.startsWith("/declassifications")) return "declassify";
  return "approve";
}

function form(csrf: string, returnTo: string, opts: { error?: string; app: boolean }): Html {
  const { error } = opts;
  const purpose = purposeOf(returnTo);
  return html`<h1>Confirm it is you</h1>
<p class="muted">${opts.app ? `Confirm it is you before you ${purpose}. Enter the 6-digit code from your authenticator app, or use your passkey.` : `Confirm it is you before you ${purpose}. Use your passkey.`} This lasts 10 minutes in this browser.</p>
${error ? html`<p class="error" id="code-error" role="alert">${error}</p>` : ""}${opts.app ? html`<form method="post" action="/stepup" autocomplete="off">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="return_to" value="${returnTo}">
<label>6-digit code <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" required autofocus${error ? html` aria-invalid="true" aria-describedby="code-error"` : ""}></label>
<button type="submit">Confirm</button>
</form>
` : html`<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="return_to" value="${returnTo}">
`}${passkeyControl("stepup", !opts.app)}`;
}

/** Where a person goes once the step-up has passed: back to the page they came from, which says that they did confirm and what is left to do (final review U3). */
export function afterStepup(returnTo: string): string {
  if (returnTo !== "/account/password" && !/^\/(approvals|declassifications)\/[^?]+$/.test(returnTo)) return returnTo;
  return `${returnTo}?stepped=1`;
}

/** Starts the freshness window of one live session, on the caller's transaction. False when that session is revoked or past its lifetime. */
export async function openWindow(tx: Pick<PoolClient, "query">, sessionId: string, now: Date, passwordUnheld = false): Promise<boolean> {
  // `password_unheld` only goes to true: a later verification of a held factor never takes back what an unheld one gave (REQ-SEC-080 item 4).
  const r = await tx.query(
    `update page_sessions set second_factor_at = $2, password_unheld = password_unheld or $4
      where id = $1 and revoked_at is null and session_kind = 'full' and created_at > $3 and (expires_at is null or expires_at > $2)`,
    [sessionId, now, new Date(now.getTime() - SESSION_LIFETIME_MS), passwordUnheld],
  );
  return (r.rowCount ?? 0) === 1;
}

export function registerStepup(app: FastifyInstance, deps: { cfg: Config; sessions: Sessions; guard: Guard; accounts: AccountRecordStore; clock: Clock }): void {
  const { cfg, sessions, guard, accounts, clock } = deps;
  /** Whether the account has an authenticator app: a person with a passkey only is not asked for a code. An unreadable record shows the code form as before. */
  const hasApp = async (handle: PersonHandle): Promise<boolean> => {
    const rec = await accounts.openRecord(handle);
    return rec.kind !== "ok" || rec.record.totp !== null;
  };

  humanRoute(app, { method: "GET", path: "/stepup", session: "page" }, async (req, reply) => {
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    const returnTo = safeReturnTo((req.query as Record<string, unknown>)["return_to"], cfg.publicBaseUrl);
    return sendHtml(reply, 200, page("Confirm it is you", form(issueCsrf(reply), returnTo, { app: await hasApp(session.handle) }), { passkeyScript: true }));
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
      sessions,
      // Sets the window on this session only, and only while it is live (not revoked, inside its absolute lifetime), on the verification's transaction.
      // A held factor (REQ-SEC-077 item 4) is verified but opens no window: the page then says when the hold ends.
      onSuccess: async (tx, v) => {
        // A held factor of a privileged account opens no window (REQ-SEC-077 item 4); a factor that is not held, whatever the role, authorises a password change (REQ-SEC-080 item 4).
        if (v.heldUntil) return v.heldUntil;
        return (await openWindow(tx, session.id, now, !v.passwordHeld)) ? true : null;
      },
    });
    if (out.kind === "unavailable") return sendHtml(reply, 503, page("Confirm it is you", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`));
    if (out.kind !== "ok") return sendHtml(reply, 401, page("Confirm it is you", form(issueCsrf(reply), returnTo, { error: WRONG_CODE, app: true }), { passkeyScript: true }));
    if (out.value instanceof Date) return heldPage(reply, out.value);
    return reply.code(303).header("location", afterStepup(returnTo)).send();
  });

  // Where a held verification at step-up ends (the passkey path reaches it by redirect, with the end time in the query).
  humanRoute(app, { method: "GET", path: "/stepup/held", session: "page" }, async (req, reply) => {
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    const until = new Date(String((req.query as Record<string, unknown>)["until"] ?? ""));
    return heldPage(reply, Number.isNaN(until.getTime()) ? new Date(clock.now().getTime()) : until);
  });
}

function heldPage(reply: FastifyReply, until: Date): FastifyReply {
  return sendHtml(
    reply,
    200,
    page(
      "Confirm it is you",
      html`<h1>This factor cannot confirm yet</h1>
<p>It was added after a recovery of this account, so for now it signs you in but does not unlock approvals or administration. It can do so from <time datetime="${until.toISOString()}">${whenText(until)}</time>.</p>
<p>Until then, another steward of the scope can approve, or you can use a factor you added before the recovery.</p>
<p><a href="/">Back</a></p>`,
    ),
  );
}
