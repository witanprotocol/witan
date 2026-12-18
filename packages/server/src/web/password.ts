// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The page on which the holder changes their own password (REQ-SEC-081; BP-33 Task 10):
//   GET  /account/password   the form: the current password and the new one
//   POST /account/password   the change
// Only the holder, only on the account of the page session, only through a full page session (a recovery or a binding session is refused), only by POST with
// the anti-CSRF token; nothing in the request names an account (a field that does is ignored), no bearer token or device token reaches it, and no MCP tool
// result carries its URL. Every page sends `Cache-Control: no-store`, is not framed and meets REQ-SEC-078 (`sendHtml`, `page`).
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { latestPasswordHoldEnd } from "../accounts/enrol.js";
import { changePassword, type PasswordDeps } from "../accounts/password.js";
import { hasFactors } from "../accounts/signin.js";
import { clientAddress } from "../accounts/source.js";
import type { Why } from "../accounts/enrol.js";
import { isBinding, SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import type { Guard } from "../accounts/guard.js";
import { html } from "./html.js";
import { forbiddenPage, page, sendHtml, signOutForm } from "./layout.js";
import { humanRoute } from "./pages.js";
import { oneValue } from "./refs.js";
import { shellFor } from "./shell.js";
import { csrfOk, issueCsrf, MAX_PASSWORD_LENGTH } from "./signin.js";
import { whenText } from "./time.js";
import type { Html } from "./html.js";

export const PASSWORD_PATH = "/account/password";

export interface PasswordPageDeps {
  sessions: Sessions;
  password: PasswordDeps;
  guard: Pick<Guard, "sourceKey">;
  isTrusted: (address: string) => boolean;
}

const TEXT: Partial<Record<Why, string>> = {
  password_mismatch: "The two entries of the new password are not the same. Nothing was changed.",
  password_wrong: "The password change did not go through. Check the current password and try again.",
  password_wait: "You cannot try again yet. Too many wrong passwords were entered for this account, so the password you typed was not checked. Wait a little, then try again. Nothing was changed.",
  password_stale: "Your password changed while this request was being made, so nothing was changed. Try again.",
  password_short: "The new password is too short. Use at least 15 characters, or at least 8 while your account has a second factor.",
  password_blocklisted: "The new password is too common or is made from your account name. Choose another.",
  password_session: "You signed in with your password only. Sign out and sign in again with your second factor, then change your password. Nothing was changed.",
  recovery_password: "A recovery page cannot change your password. Nothing was changed.",
};

export function registerPassword(app: FastifyInstance, deps: PasswordPageDeps): void {
  const { sessions } = deps;
  const sessionOf = (req: FastifyRequest): Promise<PageSession | null> => sessions.getPageOrBindingSession(req.cookies[SESSION_COOKIE] ?? "");
  const sourceOf = (req: FastifyRequest): string => deps.guard.sourceKey(clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], deps.isTrusted));

  const unavailable = (reply: FastifyReply): FastifyReply => sendHtml(reply, 503, page("Unavailable", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`));

  /** The band of the account pages, for a fully signed-in session and a page that is not a refusal: an error status is bare, like every other refusal. */
  const bandFor = (reply: FastifyReply, session: PageSession, csrf: string, status: number) => (status >= 400 ? undefined : shellFor(reply, session.handle, "account", csrf));

  /** The states in which no form can succeed. Shown when the page opens, and again when a request ran into one (Uma I2, I3; Ivy I1). */
  type Blocked = { why: "no_factor" | "password_session" | "password_held" | "password_disabled"; until?: Date };

  /** What stops this session from changing the password, from the record and the session row as the page opens; null when a form can be shown. */
  async function blockedState(session: PageSession): Promise<Blocked | null | "unavailable"> {
    const opened = await deps.password.enrol.store.openRecord(session.handle);
    if (opened.kind !== "ok") return "unavailable";
    const record = opened.record;
    if (!hasFactors(record)) return { why: "no_factor" };
    if (session.factorKind !== "totp" && session.factorKind !== "passkey") return { why: "password_session" };
    if (!session.passwordUnheld) {
      const until = latestPasswordHoldEnd(record, deps.password.enrol.clock.now());
      return { why: "password_held", ...(until ? { until } : {}) };
    }
    if (await deps.password.guard.passwordDisabled(session.handle)) return { why: "password_disabled" };
    return null;
  }

  async function blockedPage(reply: FastifyReply, session: PageSession, blocked: Blocked, status = 200): Promise<FastifyReply> {
    const csrf = issueCsrf(reply);
    const shell = await bandFor(reply, session, csrf, status);
    const stepup = html`<a href="/stepup?return_to=${encodeURIComponent(PASSWORD_PATH)}">Confirm it is you</a>`;
    const stepupLower = html`<a href="/stepup?return_to=${encodeURIComponent(PASSWORD_PATH)}">confirm it is you</a>`;
    let body: Html;
    switch (blocked.why) {
      case "no_factor":
        body = html`<p>Add a second factor first. A password can be changed only while your account has a second factor.</p>
<p><a href="/account/factors">Add a second factor</a></p>`;
        break;
      case "password_session":
        body = html`<p class="warning" role="note"><strong>Sign in again with your second factor to change your password.</strong> ${TEXT["password_session"] as string}</p>
${shell ? "" : signOutForm(csrf)}`;
        break;
      case "password_held":
        body = blocked.until
          ? html`<p class="warning" role="note"><strong>You can change your password after <time datetime="${blocked.until.toISOString()}">${whenText(blocked.until)}</time>.</strong> A second factor was added, recovered or reset in the last 24 hours, so for your safety the password stays the same for a day. After that time, ${stepupLower} and come back.</p>`
          : html`<p class="warning" role="note">The 24-hour wait is over, but this session confirmed it was you while the wait was still running. ${stepup} once more, then change your password.</p>`;
        break;
      default:
        body = html`<p class="warning" role="note"><strong>Password sign-in is turned off for your account.</strong> Password sign-in is turned off for your account after too many wrong passwords, so you cannot change your password here. Ask an administrator to turn it back on. Nothing was changed.</p>`;
    }
    return sendHtml(reply, status, page("Change your password", html`<h1>Change your password</h1>\n${body}\n<p><a href="/account/factors">Back to your second factors</a></p>`, { shell }));
  }

  async function formPage(reply: FastifyReply, session: PageSession, opts: { status?: number; message?: string; stepped?: boolean } = {}): Promise<FastifyReply> {
    const csrf = issueCsrf(reply);
    const shell = await bandFor(reply, session, csrf, opts.status ?? 200);
    return sendHtml(
      reply,
      opts.status ?? 200,
      page(
        "Change your password",
        html`<h1>Change your password</h1>
${opts.stepped ? html`<p class="success" role="status">You confirmed it is you. Now change your password.</p>\n` : ""}${opts.message ? html`<p class="${opts.status === 401 ? "warning" : "error"}" role="alert">${opts.message}</p>\n` : ""}<p class="muted">The new password needs at least 8 characters, and at least 15 if you want to be able to remove your last second factor later. When it changes, every other session of yours ends and the AI apps connected to your account are disconnected: you will have to connect them again.</p>
<p class="muted">Wrong current passwords count: too many turn password sign-in off for your account until an administrator turns it back on.</p>
<form method="post" action="${PASSWORD_PATH}">
<input type="hidden" name="csrf" value="${csrf}">
<label>Current password <input type="password" name="current_password" autocomplete="current-password" required></label>
<label>New password <input type="password" name="new_password" autocomplete="new-password" required></label>
<label>Type the new password again <input type="password" name="new_password_again" autocomplete="new-password" required></label>
<button type="submit">Change password</button>
</form>
<p><a href="/account/factors">Back to your second factors</a></p>`,
        { shell },
      ),
    );
  }

  humanRoute(app, { method: "GET", path: PASSWORD_PATH, session: "page" }, async (req, reply) => {
    const session = await sessionOf(req);
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    if (isBinding(session)) return forbiddenPage(reply);
    const q = req.query as Record<string, unknown>;
    // After a success only the banner and the way back (Ivy I2): no form to fill in again.
    if (q["done"] === "password_changed") {
      return sendHtml(reply, 200, page("Password changed", html`<h1>Password changed</h1>
<p class="success" role="status">Your password was changed. Every other session of yours has ended, and the AI apps connected to your account are disconnected: connect them again.</p>
<p><a href="/account/factors">Back to your second factors</a></p>`, { shell: await bandFor(reply, session, issueCsrf(reply), 200) }));
    }
    const blocked = await blockedState(session);
    if (blocked === "unavailable") return unavailable(reply);
    if (blocked) return blockedPage(reply, session, blocked);
    return formPage(reply, session, { stepped: q["stepped"] === "1" });
  });

  humanRoute(app, { method: "POST", path: PASSWORD_PATH, session: "page", formOnly: true }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    // No session, a binding session and a recovery cookie (which this route does not read) all get the same refusal; a field naming another account is never read.
    if (!session || isBinding(session)) return forbiddenPage(reply);
    const current = oneValue(req.body, "current_password");
    const next = oneValue(req.body, "new_password");
    // The second entry is compared before anything is read, hashed or counted.
    if (next && next !== (oneValue(req.body, "new_password_again") ?? "")) return formPage(reply, session, { status: 400, message: TEXT["password_mismatch"] as string });
    if (!current || !next || current.length > MAX_PASSWORD_LENGTH || next.length > MAX_PASSWORD_LENGTH) return formPage(reply, session, { status: 400, message: TEXT["password_wrong"] as string });
    const out = await changePassword(deps.password, session, { current, next, source: sourceOf(req) });
    if (out.kind === "unavailable") return unavailable(reply);
    if (out.kind === "ok") return reply.code(303).header("location", `${PASSWORD_PATH}?done=password_changed`).send();
    if (out.why === "not_fresh") return reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(PASSWORD_PATH)}`).send();
    if (out.why === "session_gone") return forbiddenPage(reply);
    // A state in which no form can succeed is shown as such, with its next step, not as an error over the form.
    if (out.why === "password_session" || out.why === "password_held" || out.why === "password_disabled") {
      return blockedPage(reply, session, { why: out.why, ...(out.until ? { until: out.until } : {}) }, 400);
    }
    return formPage(reply, session, { status: out.why === "password_wrong" || out.why === "password_wait" ? 401 : 400, message: TEXT[out.why] ?? "Nothing was changed." });
  });
}
