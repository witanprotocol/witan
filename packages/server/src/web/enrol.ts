// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The factor page and its actions (REQ-SEC-073 items 3 to 5, REQ-SEC-076, REQ-SEC-077 items 1 and 2, REQ-SEC-063, REQ-SEC-017 item 3, REQ-CRYPT-111 item 6;
// BP-26 Task 12):
//   GET  /account/factors                 the holder's factors (kind, name, nothing secret), and the forms below
//   POST /account/factors/totp/start      makes a pending secret; the RESPONSE shows its URI and QR once, with the form for the first code
//   POST /account/factors/totp/confirm    activates it after one correct code; a first binding shows its recovery codes once, in this response
//   POST /account/factors/:ref/remove     removes one factor of the holder (the last one with a short password needs a new password)
//   POST /account/recovery-codes          a new set; the earlier set stops working; shown once, in this response
// Passkey registration goes through `/webauthn/options` and `/webauthn/verify` with the purpose `register`. Only the holder, only on their own account, only
// through a full page session, only by POST with the anti-CSRF token; no bearer token, no device token, no CLI and no seam route can reach any of this.
// Every page sends `Cache-Control: no-store` and `Referrer-Policy: no-referrer` (`sendHtml`), loads nothing from another origin, and puts no secret in a URL;
// a secret or a code is in the response to the POST that creates it and in no other response (a GET, a failed confirm, the confirm of a secret).
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { confirmTotp, issueRecoveryCodes, removeFactor, startTotp, type EnrolDeps, type Outcome, type Why } from "../accounts/enrol.js";
import type { PasswordDeps } from "../accounts/password.js";
import { removeFactorChecked } from "../accounts/removal.js";
import { hasFactors } from "../accounts/signin.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { otpauthUri, toBase32 } from "../accounts/totp.js";
import { isBinding, SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import type { Config } from "../config.js";
import { FIXED } from "./admin/copy.js";
import { html, markerNote, showText, type Html } from "./html.js";
import { doneLine, forbiddenPage, notFoundPage, page, sendHtml, signOutForm } from "./layout.js";
import { humanRoute } from "./pages.js";
import { shellFor } from "./shell.js";
import { qrSvg } from "./qr.js";
import { oneValue } from "./refs.js";
import { csrfOk, issueCsrf, MAX_PASSWORD_LENGTH, safeReturnTo } from "./signin.js";
import { whenText } from "./time.js";

export interface EnrolPageDeps {
  cfg: Config;
  pool: Pool;
  sessions: Sessions;
  accounts: AccountRecordStore;
  enrol: EnrolDeps;
  /** What the removal that sets a new password needs: the checks of the change page (REQ-SEC-076 item 3). Absent on a mount that sets no password (the recovery page). */
  removal?: { password: PasswordDeps; sourceOf: (req: FastifyRequest) => string };
  /** Whether the account's authenticator app was turned off after too many wrong codes (the factors page says so to its authenticated holder). */
  totpDisabled?: (handle: PageSession["handle"]) => Promise<boolean>;
}

const FACTORS = "/account/factors";
const unavailablePage = (reply: FastifyReply): FastifyReply => sendHtml(reply, 503, page("Unavailable", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`, { brand: "plain" }));

/** The text of a refusal, the same wording whatever was behind it. */
/** The password fields of a removal request (REQ-SEC-076 item 3): any of them present carries a password. */
const PASSWORD_FIELDS = ["current_password", "new_password", "new_password_again"] as const;

const REFUSALS: Partial<Record<Why, string>> = {
  first_window: "Your password sign-in is too old to add your first second factor. Sign in again, then add it within 10 minutes.",
  no_pending: "There is no enrolment waiting, or it expired. Start again.",
  wrong_code: "That code did not match. Enter the current code from your authenticator app, or start again.",
  password_short: "That password is too short. After your last second factor goes, your password needs at least 15 characters. Nothing was changed.",
  password_blocklisted: "That password is too common or is made from your account name. Choose another. Nothing was changed.",
  password_needed: "Removing your last second factor needs your current password and a new password of at least 15 characters. Nothing was changed.",
  password_unexpected: "This removal does not change your password, so it takes no password. Remove the factor without entering one. Nothing was changed.",
  password_mismatch: "The two entries of the new password are not the same. Nothing was changed.",
  password_wrong: "The current password was not accepted. Nothing was changed.",
  password_wait: "You cannot try again yet. Too many wrong passwords were entered for this account, so the password you typed was not checked. Wait a little, then try again. Nothing was changed.",
  password_stale: "Your password changed while this request was being made, so nothing was changed. Try again.",
  password_disabled: "Password sign-in is turned off for your account after too many wrong passwords, so you cannot change your password here. Ask an administrator to turn it back on. Nothing was changed.",
  recovery_password: "A recovery page cannot change your password, and it cannot remove your last second factor while your password is shorter than 15 characters. Add a new second factor here, sign in with it, and change your password in a normal session. Nothing was changed.",
  password_session: "Your password can be changed only in a session that you started with a second factor. Sign in again with your second factor. Nothing was changed.",
  password_held: "Your password cannot be changed in this session yet. A second factor was added, recovered or reset in the last 24 hours, so for your safety the password stays the same for a day. Nothing was changed.",
  no_factor: "Recovery codes need a second factor. Add one first.",
  duplicate: "That passkey is already added.",
};
const refusalText = (why: Why, until?: Date): string => {
  const text = REFUSALS[why] ?? "Nothing was changed.";
  // REQ-SEC-080 item 4: while a change is refused for the hold, the page says when the hold ends; once it ended, that the wait is over.
  if (why !== "password_held") return text;
  return until ? `${text} You can change it after ${whenText(until)}. Then confirm it is you and try again.` : `${text} The 24-hour wait is over. Confirm it is you once more, then try again.`;
};

/**
 * Every request this server offers that sets or changes a password (REQ-SEC-080 item 1), for the conformance suite. A recovery session is refused on each, with
 * the field filled, and changes nothing. The full-session route pairs the removal of the last second factor with a new password (REQ-SEC-076 item 3); the
 * recovery page offers the same form path and refuses it. There is no other: the setup command and the admin pages of slice 3 are not requests of a session.
 */
export const PASSWORD_REQUESTS: readonly { method: "POST"; path: string; field: string }[] = [
  { method: "POST", path: "/account/factors/:ref/remove", field: "new_password" },
  { method: "POST", path: "/recover/:ref/remove", field: "new_password" },
  { method: "POST", path: "/account/password", field: "new_password" },
];

/** Where a set of factor routes is mounted: the account's own page, or the limited recovery session's page (Task 13, `web/recover.ts`). */
export interface FactorMount {
  /** `/account/factors` or `/recover`. */
  base: string;
  session: "page" | "recovery";
  /** The one session getter this mount uses: the full-session getter for the account page; the recovery getter, in `web/recover.ts`, for the recovery page. */
  getSession: (req: FastifyRequest) => Promise<PageSession | null>;
}

export function registerEnrol(app: FastifyInstance, deps: EnrolPageDeps): void {
  const getSession = (req: FastifyRequest): Promise<PageSession | null> => deps.sessions.getPageOrBindingSession(req.cookies[SESSION_COOKIE] ?? "");
  mountFactorRoutes(app, deps, { base: FACTORS, session: "page", getSession });
}

export function mountFactorRoutes(app: FastifyInstance, deps: EnrolPageDeps, m: FactorMount): void {
  const { accounts, cfg } = deps;
  const base = m.base;
  const recovery = m.session === "recovery";
  const sessionOf = m.getSession;
  const toSignin = (req: FastifyRequest, reply: FastifyReply): FastifyReply => reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
  const toStepup = (reply: FastifyReply): FastifyReply => reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(base)}`).send();

  /** A refusal of an action: a step-up, an error page, or the factors page with a message. Nothing was changed in any of them. */
  async function refused(reply: FastifyReply, session: PageSession, why: Why, until?: Date): Promise<FastifyReply> {
    if (why === "not_fresh") return toStepup(reply);
    if (why === "not_found") return notFoundPage(reply);
    if (why === "session_gone") return forbiddenPage(reply);
    return factorsPage(reply, session, { status: why === "wrong_code" || why === "password_wrong" || why === "password_wait" ? 401 : 400, message: refusalText(why, until) });
  }

  /** The factors page, rendered from the record as it is now. It never shows a secret, a URI or a code. */
  async function factorsPage(reply: FastifyReply, session: PageSession, opts: { status?: number; message?: string; prompt?: boolean; returnTo?: string; done?: Html } = {}): Promise<FastifyReply> {
    const rec = await accounts.openRecord(session.handle);
    if (rec.kind === "unavailable" || rec.kind === "unreadable") return unavailablePage(reply);
    const record = rec.kind === "ok" ? rec.record : null;
    const csrf = issueCsrf(reply);
    let markers = 0;
    const show = (s: string): Html => {
      const r = showText(s);
      markers += r.markers;
      return r.html;
    };
    const bound = record !== null && hasFactors(record);
    const turnedOff = record?.totp ? ((await deps.totpDisabled?.(session.handle)) ?? false) : false;
    // Removing is two steps: this link opens a page that says what the removal does, and only its button removes (final review U12).
    const binding = isBinding(session);
    const removeLink = (ref: string, what: Html | string): Html => binding ? html`` : html`<a href="${`${base}/${encodeURIComponent(ref)}/remove`}">Remove ${what}</a>`;
    const rows: Html[] = [];
    if (record?.totp) {
      rows.push(html`<li>Authenticator app${turnedOff ? html`: <strong>turned off after too many wrong codes.</strong> Add a new authenticator app to replace it.` : ""} ${removeLink(record.totp.ref ?? "totp", "authenticator app")}</li>`);
    }
    for (const p of record?.passkeys ?? []) rows.push(html`<li>Passkey: ${show(p.name)} ${removeLink(p.ref, html`passkey ${show(p.name)}`)}</li>`);
    const note = markerNote(markers);
    const unused = record?.recoveryHashes.length ?? 0;
    const recoveryLine = !bound ? "Recovery codes work only while you have a second factor." : unused > 0 ? `${unused} recovery ${unused === 1 ? "code" : "codes"} unused.` : "No recovery codes.";
    const stepupLink = recovery ? "" : html`<a href="/stepup?return_to=${encodeURIComponent(base)}">Confirm it is you first</a>`;
    const body = html`<h1>${recovery ? "Recover your account" : "Your second factors"}</h1>
${opts.done ?? ""}${binding ? html`<p class="notice" role="note">Your password is shorter than 15 characters, so this page can only add your first second factor. Add one now, then sign in again with your password and a code from it. This page ends 10 minutes after you signed in.</p>\n` : ""}${recovery ? html`<p class="notice" role="note">You signed in with a recovery code. Remove a factor you lost and add a new one. This page ends 10 minutes after you signed in, and it unlocks nothing else.</p>
<p class="notice" role="note">A factor you add now signs you in at once, but it cannot approve or administer until 24 hours after this recovery.</p>\n` : ""}${opts.prompt ? html`<p class="notice" role="note" data-stale>Your account can approve or administer, and it has no second factor yet. Add one now.${opts.returnTo ? html` <a href="${opts.returnTo}">Skip for now</a>` : ""}</p>\n` : ""}${opts.message ? html`<p class="error" role="alert">${opts.message}</p>\n` : ""}${note}${rows.length === 0 ? html`<p data-stale>No second factor is added.</p>` : html`<ul>\n${rows}\n</ul>`}
<p class="muted">${recoveryLine}</p>
<h2>${record?.totp ? "Replace your authenticator app" : "Add an authenticator app"}</h2>
${record?.totp ? html`<p class="muted">The new app replaces the current one once you enter its first code.</p>\n` : ""}<form method="post" action="${base}/totp/start"><input type="hidden" name="csrf" value="${csrf}"><button type="submit"${record?.totp ? html` class="secondary"` : ""}>${record?.totp ? "Replace your authenticator app" : "Add an authenticator app"}</button></form>
<h2>Add a passkey</h2>
<p><label>Name <input type="text" name="passkey_name" maxlength="64" autocomplete="off"></label>
<input type="hidden" name="csrf" value="${csrf}">
<button type="button" data-register hidden>Add a passkey</button></p>
<p id="register-status" role="status"></p>
<p id="register-stepup" hidden>${stepupLink}</p>
<pre id="register-codes" class="codes" hidden></pre>
<p id="register-continue" hidden><a href="${base}">Continue, I have saved the codes</a></p>
${bound && !recovery && !binding ? html`<h2>Recovery codes</h2>
<form method="post" action="/account/recovery-codes"><input type="hidden" name="csrf" value="${csrf}"><button type="submit" class="secondary">Make a new set of recovery codes</button></form>
<p class="muted">A new set ends the earlier one at once.</p>` : ""}
${!recovery && !binding && bound ? html`<h2>Password</h2>
<p><a href="/account/password">Change your password</a></p>
` : ""}${recovery ? html`<form method="post" action="/recover/end"><input type="hidden" name="csrf" value="${csrf}"><button type="submit" class="secondary">Finish and sign out</button></form>` : binding ? signOutForm(csrf) : html`<p data-stale><a href="/">Back</a></p>`}`;
    // The band is for a fully signed-in session only: a recovery or a binding session is restricted and keeps the bare page.
    // An error status (a refusal of a password, a code, a form) is a bare page, like every other refusal; so are the recovery and binding sessions.
    const shell = recovery || binding || (opts.status ?? 200) >= 400 ? undefined : await shellFor(reply, session.handle, "account", csrf);
    // Without a factor, a first passkey prints its recovery codes into this page, once: then the band's mark is no link either.
    const brand = shell && bound ? {} : { brand: "plain" as const };
    return sendHtml(reply, opts.status ?? 200, page(recovery ? "Recover your account" : "Second factors", body, { registerScript: true, shell, ...brand }));
  }

  humanRoute(app, { method: "GET", path: base, session: m.session }, async (req, reply) => {
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    const q = req.query as Record<string, unknown>;
    const returnTo = q["return_to"] !== undefined ? safeReturnTo(q["return_to"], cfg.publicBaseUrl) : undefined;
    // A binding or recovery session that tried an admin address is sent here with a fixed key and told why (REQ-SEC-082 item 3; Uma I1).
    const adminNote = q["notice"] === "admin" ? html`<p class="notice" role="note">${FIXED.afterSignin}</p>\n` : "";
    return factorsPage(reply, session, { prompt: q["prompt"] === "1", done: html`${adminNote}${doneLine(q)}`, ...(returnTo ? { returnTo } : {}) });
  });

  // ---- TOTP ------------------------------------------------------------------------------------------------------------------------------------

  /** The holder's own name for the authenticator label, from their own sealed record (REQ-CRYPT-111 item 2); null when it does not open. */
  const accountName = async (session: PageSession): Promise<string | null> => {
    const opened = await deps.accounts.openRecord(session.handle);
    return opened.kind === "ok" ? opened.record.name : null;
  };

  const codeForm = (csrf: string): Html => html`<form method="post" action="${base}/totp/confirm" autocomplete="off">
<input type="hidden" name="csrf" value="${csrf}">
<label>Code from the app <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" required autofocus></label>
<button type="submit">Confirm</button>
</form>`;

  humanRoute(app, { method: "POST", path: `${base}/totp/start`, session: m.session }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    const out = await startTotp(deps.enrol, session);
    if (out.kind === "unavailable") return unavailablePage(reply);
    if (out.kind === "refused") return refused(reply, session, out.why);
    const name = await accountName(session);
    if (!name) return unavailablePage(reply);
    const uri = otpauthUri(out.value.secret, name);
    const setupKey = (toBase32(Buffer.from(out.value.secret, "base64url")).match(/.{1,4}/g) ?? []).join(" ");
    // The secret, its URI and its QR are in this response and no other (REQ-SEC-073 item 4).
    return sendHtml(
      reply,
      200,
      page(
        "Add an authenticator app",
        html`<h1>Add an authenticator app</h1>
<p>Scan the QR code with your authenticator app. If you cannot scan it, enter the setup key instead. This page is shown only once.</p>
<p>${qrSvg(uri, "QR code for your authenticator app")}</p>
<p>Setup key: <code class="setup-key">${setupKey}</code></p>
<p class="muted">Account: ${name}. Issuer: Witan. Time-based, 6 digits.</p>
<details><summary>Setup address, for apps that ask for one</summary><p><code>${uri}</code></p></details>
${codeForm(issueCsrf(reply))}
<p class="muted">This setup expires in 10 minutes.</p>`,
        { brand: "plain" },
      ),
    );
  });

  /** The page that shows a set of recovery codes, once. */
  function codesPage(reply: FastifyReply, title: string, codes: readonly string[], lead: Html): FastifyReply {
    return sendHtml(
      reply,
      200,
      page(
        title,
        html`<h1>${title}</h1>
${lead}<p>Save these recovery codes now. They are shown only once and each one works once.</p>
<pre class="codes">${codes.join("\n")}</pre>
<p><a href="${base}">Continue</a></p>`,
        { brand: "plain" },
      ),
    );
  }

  humanRoute(app, { method: "POST", path: `${base}/totp/confirm`, session: m.session }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    const code = oneValue(req.body, "code")?.trim() ?? "";
    // A code of the wrong shape never reaches the record: it is the page of a wrong code.
    const out: Outcome<{ recoveryCodes: string[] | null }> = code.length > 0 && code.length <= 16 ? await confirmTotp(deps.enrol, session, code) : { kind: "refused", why: "wrong_code" };
    if (out.kind === "unavailable") return unavailablePage(reply);
    if (out.kind === "refused") {
      if (out.why !== "wrong_code" && out.why !== "no_pending") return refused(reply, session, out.why);
      // No secret on this page: the form for another code (while a secret is still pending) and the way to start again.
      const csrf = issueCsrf(reply);
      return sendHtml(
        reply,
        out.why === "wrong_code" ? 401 : 400,
        page(
          "Add an authenticator app",
          html`<h1>Add an authenticator app</h1>
<p class="error" role="alert">${refusalText(out.why)}</p>
${out.why === "wrong_code" ? codeForm(csrf) : ""}
<form method="post" action="${base}/totp/start"><input type="hidden" name="csrf" value="${csrf}"><button type="submit" class="secondary">Start again</button></form>
<p><a href="${base}">Back</a></p>`,
          { brand: "plain" },
        ),
      );
    }
    const lead = html`<p class="notice" role="status">Your authenticator app is added.</p>\n`;
    if (out.value.recoveryCodes) return codesPage(reply, "Authenticator app added", out.value.recoveryCodes, lead);
    return sendHtml(reply, 200, page("Authenticator app added", html`<h1>Authenticator app added</h1>\n${lead}<p><a href="${base}">Continue</a></p>`, { brand: "plain" }));
  });

  // ---- Removal and new recovery codes ---------------------------------------------------------------------------------------------------------

  humanRoute(app, { method: "POST", path: `${base}/:ref/remove`, session: m.session, formOnly: true }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    // A binding session sets no password and removes nothing (REQ-SEC-063): refused before anything is hashed or read.
    if (isBinding(session)) return forbiddenPage(reply);
    const factor = (req.params as { ref: string }).ref;
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(factor)) return notFoundPage(reply);
    // The passwords, when they came: a request carrying only one of the two is refused later, before any hash, and counts nothing (REQ-SEC-076 item 3).
    const typed = oneValue(req.body, "new_password") ?? "";
    const current = oneValue(req.body, "current_password") ?? "";
    const again = oneValue(req.body, "new_password_again") ?? "";
    // A password field present but not as one string (sent twice, or a JSON number, list or object) carries a value: it is never read as absent (decision 263).
    const body = req.body as Record<string, unknown> | null | undefined;
    const malformed = PASSWORD_FIELDS.some((n) => body?.[n] !== undefined && typeof body[n] !== "string");
    // A recovery session sets no password (REQ-SEC-080 item 1): a request that carries one is refused before anything is hashed or read.
    if (recovery && (typed !== "" || current !== "" || again !== "" || malformed)) return refused(reply, session, "recovery_password");
    if (typed.length > MAX_PASSWORD_LENGTH || current.length > MAX_PASSWORD_LENGTH) return factorsPage(reply, session, { status: 400, message: refusalText("password_short") });
    // The second entry of the new password is compared here, before anything is read, hashed or counted.
    if (typed !== "" && again !== typed) return refused(reply, session, "password_mismatch");
    const out = deps.removal
      ? await removeFactorChecked(deps.removal.password, session, { factor, current, next: typed, again, malformed, source: deps.removal.sourceOf(req) })
      : await removeFactor(deps.enrol, session, { factor });
    if (out.kind === "unavailable") return unavailablePage(reply);
    if (out.kind === "refused") return refused(reply, session, out.why, out.until);
    return reply.code(303).header("location", `${base}?done=factor_removed`).send();
  });

  // The page before a removal: what it does, the new password when the last factor of a short password goes, and a way out (final review U12).
  humanRoute(app, { method: "GET", path: `${base}/:ref/remove`, session: m.session }, async (req, reply) => {
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    if (isBinding(session)) return forbiddenPage(reply);
    const factor = (req.params as { ref: string }).ref;
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(factor)) return notFoundPage(reply);
    const rec = await accounts.openRecord(session.handle);
    if (rec.kind === "unavailable" || rec.kind === "unreadable") return unavailablePage(reply);
    const record = rec.kind === "ok" ? rec.record : null;
    const isApp = record?.totp !== null && record?.totp !== undefined && (record.totp.ref ?? "totp") === factor;
    const key = record?.passkeys.find((p) => p.ref === factor);
    if (!record || (!isApp && !key)) return notFoundPage(reply);
    const count = (record.totp !== null ? 1 : 0) + record.passkeys.length;
    const last = count === 1;
    const needsPassword = last && !record.passwordLong;
    const csrf = issueCsrf(reply);
    let markers = 0;
    const what: Html = isApp ? html`authenticator app` : html`passkey ${(() => { const r = showText(key?.name ?? ""); markers += r.markers; return r.html; })()}`;
    return sendHtml(
      reply,
      200,
      page(
        "Remove a second factor",
        html`<h1>Remove ${what}?</h1>
${markerNote(markers)}${last ? html`<p class="warning" role="note"><strong>This is your last second factor.</strong> After you remove it you will sign in with your password only, and approving or administering will need a second factor again. This cannot be undone.</p>
` : html`<p>You will no longer be able to use it to sign in or to confirm it is you.</p>
`}<p class="muted">Your other sessions end, and the AI apps connected to your account are disconnected: you will have to connect them again.</p>
${needsPassword && !recovery ? html`<p class="muted">Wrong current passwords count: too many turn password sign-in off for your account until an administrator turns it back on.</p>
` : ""}${needsPassword && recovery ? html`<p class="muted">Your last second factor stays while your password is shorter than 15 characters. Add a new one instead.</p>
` : html`<form method="post" action="${`${base}/${encodeURIComponent(factor)}/remove`}">
<input type="hidden" name="csrf" value="${csrf}">
${needsPassword ? html`<label>Current password <input type="password" name="current_password" autocomplete="current-password" required></label>
<label>New password, at least 15 characters (needed because this is your last second factor) <input type="password" name="new_password" autocomplete="new-password" required></label>
<label>New password again <input type="password" name="new_password_again" autocomplete="new-password" required></label>\n` : ""}<button type="submit" class="danger">Remove ${what}</button>
</form>
`}<p><a href="${base}">Cancel, keep it</a></p>`,
        { brand: "plain" },
      ),
    );
  });

  // A new set of recovery codes is asked for in a full session only: a recovery session shows the set its recovery issued and asks for no other.
  if (recovery) return;
  humanRoute(app, { method: "POST", path: "/account/recovery-codes", session: m.session }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    const out = await issueRecoveryCodes(deps.enrol, session);
    if (out.kind === "unavailable") return unavailablePage(reply);
    if (out.kind === "refused") return refused(reply, session, out.why);
    return codesPage(reply, "New recovery codes", out.value.codes, html`<p class="notice" role="status">The earlier set no longer works.</p>\n`);
  });
}
