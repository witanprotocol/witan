// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The page on which the holder changes their own password (REQ-SEC-081; BP-33 Task 10):
//   GET  /account/password   the form: the current password and the new one
//   POST /account/password   the change
// Only the holder, only on the account of the page session, only through a full page session (a recovery or a binding session is refused), only by POST with
// the anti-CSRF token; nothing in the request names an account (a field that does is ignored), no bearer token or device token reaches it, and no MCP tool
// result carries its URL. Every page sends `Cache-Control: no-store`, is not framed and meets REQ-SEC-078 (`sendHtml`, `page`).
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { changePassword, type PasswordDeps } from "../accounts/password.js";
import { clientAddress } from "../accounts/source.js";
import type { Why } from "../accounts/enrol.js";
import { isBinding, SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import type { Guard } from "../accounts/guard.js";
import { html } from "./html.js";
import { doneLine, forbiddenPage, page, sendHtml } from "./layout.js";
import { humanRoute } from "./pages.js";
import { oneValue } from "./refs.js";
import { csrfOk, issueCsrf, MAX_PASSWORD_LENGTH } from "./signin.js";
import { whenText } from "./time.js";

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
  password_wait: "The password change did not go through. Check the current password and try again.",
  password_stale: "Your password changed while this request was being made, so nothing was changed. Try again.",
  password_short: "The new password is too short. Use at least 15 characters, or at least 8 while your account has a second factor.",
  password_blocklisted: "The new password is too common or is made from your account name. Choose another.",
  password_session: "A password can be changed only in a session that you started with a second factor. Sign in again with your second factor. Nothing was changed.",
  password_held:
    "Your password cannot be changed in this session yet, because a second factor on this account was added or recovered in the last 24 hours and this session did not start with a factor that is free of that hold. Nothing was changed.",
  password_disabled: "Password sign-in is turned off for this account after too many wrong passwords, so the password cannot be changed here. An admin or the person who runs this server can turn it back on.",
  recovery_password: "A recovery page cannot change your password. Nothing was changed.",
};

export function registerPassword(app: FastifyInstance, deps: PasswordPageDeps): void {
  const { sessions } = deps;
  const sessionOf = (req: FastifyRequest): Promise<PageSession | null> => sessions.getPageOrBindingSession(req.cookies[SESSION_COOKIE] ?? "");
  const sourceOf = (req: FastifyRequest): string => deps.guard.sourceKey(clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], deps.isTrusted));

  function formPage(reply: FastifyReply, opts: { status?: number; message?: string; done?: ReturnType<typeof doneLine> } = {}): FastifyReply {
    const csrf = issueCsrf(reply);
    return sendHtml(
      reply,
      opts.status ?? 200,
      page(
        "Change your password",
        html`<h1>Change your password</h1>
${opts.done ?? ""}${opts.message ? html`<p class="error" role="alert">${opts.message}</p>\n` : ""}<p class="muted">Every other session of yours ends when the password changes. You need the current password, and a session that you started with a second factor.</p>
<form method="post" action="${PASSWORD_PATH}">
<input type="hidden" name="csrf" value="${csrf}">
<label>Current password <input type="password" name="current_password" autocomplete="current-password" required></label>
<label>New password <input type="password" name="new_password" autocomplete="new-password" required></label>
<label>Type the new password again <input type="password" name="new_password_again" autocomplete="new-password" required></label>
<button type="submit">Change password</button>
</form>
<p><a href="/account/factors">Back to your second factors</a></p>`,
      ),
    );
  }

  humanRoute(app, { method: "GET", path: PASSWORD_PATH, session: "page" }, async (req, reply) => {
    const session = await sessionOf(req);
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    if (isBinding(session)) return forbiddenPage(reply);
    return formPage(reply, { done: doneLine(req.query) });
  });

  humanRoute(app, { method: "POST", path: PASSWORD_PATH, session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    // No session, a binding session and a recovery cookie (which this route does not read) all get the same refusal; a field naming another account is never read.
    if (!session || isBinding(session)) return forbiddenPage(reply);
    const current = oneValue(req.body, "current_password");
    const next = oneValue(req.body, "new_password");
    // The second entry is compared before anything is read, hashed or counted.
    if (next && next !== (oneValue(req.body, "new_password_again") ?? "")) return formPage(reply, { status: 400, message: TEXT["password_mismatch"] as string });
    if (!current || !next || current.length > MAX_PASSWORD_LENGTH || next.length > MAX_PASSWORD_LENGTH) return formPage(reply, { status: 400, message: TEXT["password_wrong"] as string });
    const out = await changePassword(deps.password, session, { current, next, source: sourceOf(req) });
    if (out.kind === "unavailable") return sendHtml(reply, 503, page("Unavailable", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`));
    if (out.kind === "ok") return reply.code(303).header("location", `${PASSWORD_PATH}?done=password_changed`).send();
    if (out.why === "not_fresh") return reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(PASSWORD_PATH)}`).send();
    if (out.why === "session_gone") return forbiddenPage(reply);
    const base = TEXT[out.why] ?? "Nothing was changed.";
    const message = out.until ? `${base} The hold ends on ${whenText(out.until)}.` : base;
    return formPage(reply, { status: out.why === "password_wrong" || out.why === "password_wait" ? 401 : 400, message });
  });
}
