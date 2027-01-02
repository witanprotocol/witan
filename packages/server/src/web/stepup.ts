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
import { csrfOk, issueCsrf, passkeyControl, returnToOf, safeReturnTo } from "./signin.js";
import { whenText } from "./time.js";

/**
 * The wrong-code line is the same whatever the cause, a wait included (REQ-SEC-075 item 4), and says what to do next (final review U5). A person with no
 * authenticator app is offered the passkey and no code field.
 */
const WRONG_CODE = "That code was not accepted. Wait for the next code in your app and try again. After several wrong codes you have to wait longer before you can try again.";

/** The pages a step-up may return to (#277 item 1): each prefix itself, or followed by `/` or `?` (so `/administrator` is not `/admin`). */
const STEPUP_RETURNS = ["/admin", "/approvals", "/declassifications", "/hidden", "/restore-requests", "/confirm", "/account/password", "/account/factors"];
const DRAFT_KEY = /^[0-9a-z]{26}$/;

/**
 * The step-up return address: `safeReturnTo` first (same origin, printable ASCII, no network-path), then only a page that asks for a step-up; anything
 * else returns to `/`. The sign-in and OAuth returns keep `safeReturnTo` alone.
 */
export function stepupReturnTo(raw: unknown, base: URL): string {
  const safe = safeReturnTo(raw, base);
  return STEPUP_RETURNS.some((p) => safe === p || safe.startsWith(`${p}/`) || safe.startsWith(`${p}?`)) ? safe : "/";
}

/** A draft key as `DraftStore` makes them, or undefined: anything else in the field is dropped, never echoed. */
export const draftKeyOf = (raw: unknown): string | undefined => (typeof raw === "string" && DRAFT_KEY.test(raw) ? raw : undefined);

/** What the person is confirming it is them for, from the page they came from (final review Ivy I3). */
function leadOf(returnTo: string): string {
  if (returnTo === "/admin" || returnTo.startsWith("/admin/") || returnTo.startsWith("/admin?")) return "Confirm it is you to continue. You then return to the page you were on.";
  if (returnTo === "/account/password") return "Confirm it is you before you change your password.";
  if (returnTo.startsWith("/account/")) return "Confirm it is you before you change your second factors.";
  if (returnTo.startsWith("/declassifications")) return "Confirm it is you before you declassify.";
  if (returnTo.startsWith("/confirm/")) return "Confirm it is you before you delete.";
  if (returnTo.startsWith("/hidden/")) return "Confirm it is you before you bring back or delete a hidden note.";
  if (returnTo.startsWith("/restore-requests/")) return "Confirm it is you before you allow this note again.";
  return "Confirm it is you before you approve.";
}

function form(csrf: string, returnTo: string, opts: { error?: string; app: boolean; passkey: boolean; draft?: string | undefined }): Html {
  const { error } = opts;
  const how = opts.app ? (opts.passkey ? "Enter the 6-digit code from your authenticator app, or use your passkey." : "Enter the 6-digit code from your authenticator app.") : "Use your passkey.";
  const hidden = html`<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="return_to" value="${returnTo}">
${opts.draft ? html`<input type="hidden" name="draft" value="${opts.draft}">\n` : ""}`;
  return html`<h1>Confirm it is you</h1>
<p class="muted">${leadOf(returnTo)} ${how} This lasts 10 minutes in this browser.</p>
${error ? html`<p class="error" id="code-error" role="alert">${error}</p>` : ""}${opts.app ? html`<form method="post" action="/stepup" autocomplete="off">
${hidden}<label>6-digit code <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" required autofocus${error ? html` aria-invalid="true" aria-describedby="code-error"` : ""}></label>
<button type="submit">Confirm</button>
</form>
` : hidden}${opts.passkey ? passkeyControl("stepup", !opts.app) : ""}
<p><a href="${returnTo}">Cancel</a></p>`;
}

/**
 * Where a person goes once the step-up has passed: back to the page they came from, which says that they did confirm and what is left to do (final review
 * U3), with the key of the input kept for it (REQ-ADM-005). The parameters join an existing query with `&`.
 */
export function afterStepup(returnTo: string, draft?: string): string {
  if (returnTo === "/") return returnTo;
  const key = draftKeyOf(draft);
  return `${returnTo}${returnTo.includes("?") ? "&" : "?"}stepped=1${key ? `&draft=${key}` : ""}`;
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
  /**
   * The factors the page offers: a person with a passkey only is not asked for a code, and the passkey control is offered only to an account with a passkey
   * (BP-38 U5n). An unreadable record shows both, as before.
   */
  const factorsOf = async (handle: PersonHandle): Promise<{ app: boolean; passkey: boolean }> => {
    const rec = await accounts.openRecord(handle);
    return rec.kind !== "ok" ? { app: true, passkey: true } : { app: rec.record.totp !== null, passkey: rec.record.passkeys.length > 0 };
  };

  humanRoute(app, { method: "GET", path: "/stepup", session: "page" }, async (req, reply) => {
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    const q = req.query as Record<string, unknown>;
    const returnTo = stepupReturnTo(returnToOf(req, cfg.publicBaseUrl), cfg.publicBaseUrl);
    return sendHtml(reply, 200, page("Confirm it is you", form(issueCsrf(reply), returnTo, { ...(await factorsOf(session.handle)), draft: draftKeyOf(q["draft"]) }), { passkeyScript: true }));
  });

  humanRoute(app, { method: "POST", path: "/stepup", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return forbiddenPage(reply);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const returnTo = stepupReturnTo(body["return_to"], cfg.publicBaseUrl);
    const draft = draftKeyOf(body["draft"]);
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
    if (out.kind !== "ok") {
      const offered = await factorsOf(session.handle);
      return sendHtml(reply, 401, page("Confirm it is you", form(issueCsrf(reply), returnTo, { error: WRONG_CODE, app: true, passkey: offered.passkey, draft }), { passkeyScript: true }));
    }
    if (out.value instanceof Date) return heldPage(reply, out.value);
    return reply.code(303).header("location", afterStepup(returnTo, draft)).send();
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
<p>It was added after a recovery or a reset of this account, so for now it signs you in but does not unlock approvals or administration. It can do so from <time datetime="${until.toISOString()}">${whenText(until)}</time>.</p>
<p>Until then, another steward or administrator can do this for you, or you can use a factor you added before.</p>
<p><a href="/">Back</a></p>`,
    ),
  );
}
