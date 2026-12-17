// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The notice page shown after a sign-in (Task 4) and the dismissal. Task 5 moves it onto the `html` template and registers it in HUMAN_PAGES.
import type { FastifyInstance } from "fastify";
import { SESSION_COOKIE, type Sessions } from "../auth/sessions.js";
import type { Notice, Notices, NoticeKind } from "../accounts/notices.js";
import type { Config } from "../config.js";
import { html, type Html } from "./html.js";
import { adminNoticeLink, adminNoticeText, hasAdminWording, holderNoticeText } from "./admin/notice-names.js";
import { forbiddenPage, notFoundPage, page, sendHtml } from "./layout.js";
import { humanRoute } from "./pages.js";
import { shellFor } from "./shell.js";
import { csrfOk, issueCsrf, safeReturnTo } from "./signin.js";
import { whenText } from "./time.js";

/** What happened, as the person it happened to reads it (REQ-PRIN-026: a notice about another account never names it). */
const WHAT_OWN: Record<NoticeKind, string> = {
  password_reenabled: "Password sign-in was turned back on for your account",
  factor_bound: "A second factor was added to your account",
  factor_removed: "A second factor was removed from your account",
  factor_disabled: "Your authenticator app was turned off because of too many wrong codes after a correct password",
  factors_reset: "All second factors of your account were reset",
  recovery_used: "A recovery code was used to sign in to your account",
  recovery_codes_reissued: "A new set of recovery codes was issued for your account",
  first_factor_privileged: "A second factor was added to your account, which holds extra access",
  password_changed: "Your password was changed",
  setup_completed: "The first password of your account was set",
  setup_code_stopped: "The setup code of your account stopped working after too many attempts",
  admin_granted: "You were made an administrator",
  admin_removed: "You are no longer an administrator",
  account_enabled: "Your account was turned back on",
  account_disabled: "Your account was turned off",
  signed_out_everywhere: "You were signed out everywhere",
  signing_key_rotated: "The token signing key was replaced with a new one",
  signing_key_revoked: "A token signing key was revoked as compromised",
  client_registered: "A client was registered",
  client_changed: "A registered client was changed",
};
const WHAT_OTHER: Record<NoticeKind, string> = {
  password_reenabled: "Password sign-in was turned back on for another account",
  factor_bound: "A second factor was added to another account",
  factor_removed: "A second factor was removed from another account",
  factor_disabled: "An authenticator app of another account was turned off after too many wrong codes",
  factors_reset: "All second factors of another account were reset",
  recovery_used: "A recovery code was used to sign in to another account",
  recovery_codes_reissued: "A new set of recovery codes was issued for another account",
  first_factor_privileged: "A second factor was added to another account that holds extra access",
  password_changed: "The password of another account was changed",
  setup_completed: "Another account set its first password with its setup code",
  setup_code_stopped: "The setup code of another account stopped working after too many attempts",
  admin_granted: "Another account was made an administrator",
  admin_removed: "Another account is no longer an administrator",
  account_enabled: "Another account was turned back on",
  account_disabled: "Another account was turned off",
  signed_out_everywhere: "Another account was signed out everywhere",
  signing_key_rotated: "The token signing key was replaced with a new one",
  signing_key_revoked: "A token signing key was revoked as compromised",
  client_registered: "A client was registered",
  client_changed: "A registered client was changed",
};
/** The button name for a screen reader: each notice is told apart from the next. */
const SHORT: Record<NoticeKind, string> = {
  password_reenabled: "password sign-in turned back on",
  factor_bound: "second factor added",
  factor_removed: "second factor removed",
  factor_disabled: "authenticator app turned off",
  factors_reset: "second factors reset",
  recovery_used: "recovery code used",
  recovery_codes_reissued: "new recovery codes",
  first_factor_privileged: "first second factor added",
  password_changed: "password changed",
  setup_completed: "setup completed",
  setup_code_stopped: "setup code stopped",
  admin_granted: "made an administrator",
  admin_removed: "no longer an administrator",
  account_enabled: "account turned back on",
  account_disabled: "account turned off",
  signed_out_everywhere: "signed out everywhere",
  signing_key_rotated: "signing key replaced",
  signing_key_revoked: "signing key revoked",
  client_registered: "client registered",
  client_changed: "client changed",
};
const CLIENT_FIELD_WORDS: Record<string, string> = { auth_method: "authentication method", name: "display name", redirect_uris: "redirect URIs" };
/** "display name and redirect URIs": the words of the fields a client notice carries, in the order they come. */
const fieldsText = (fields: string): string => {
  const words = fields.split("+").map((f) => CLIENT_FIELD_WORDS[f] ?? "").filter((w) => w !== "");
  return words.length < 2 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`;
};
const BY = { holder: "you", admin: "an administrator", local_operator: "the person who runs this server", system: "the server" } as const;

/** One whole sentence set per notice, with the time of day and what to do if it was not expected (final review U7). */
export function describe(n: Notice): string {
  const when = whenText(n.createdAt);
  // A key notice is about the server, not an account: it names the key, never a person (REQ-ADM-071).
  if (n.kind === "signing_key_rotated" || n.kind === "signing_key_revoked") {
    const key = n.keyId ? ` (key ${n.keyId})` : "";
    return `${WHAT_OWN[n.kind]}${key}, by ${n.actorRole === "holder" ? "an administrator" : BY[n.actorRole]}, on ${when}. If you did not expect this, tell the person who runs this server now.`;
  }
  // A client notice is about the deployment, not an account: it names the client ID and the fields, never a display name, a URI or a host (REQ-CRYPT-112).
  if (n.kind === "client_registered" || n.kind === "client_changed") {
    const id = n.clientId ? ` "${n.clientId}"` : "";
    const what = n.kind === "client_registered" ? `The client${id} was registered` : `The registered client${id} was changed: its ${fieldsText(n.clientFields ?? "")} changed`;
    // No value is in the notice (a look-alike name is the attack), so it points to the record in the audit log and to the operator, who can show them (decision #320).
    const redirect = n.kind === "client_changed" && (n.clientFields ?? "").split("+").includes("redirect_uris") ? " If the client's redirect host changed, its agent goes back to new at its next sign-in and needs approval again." : "";
    return `${what}, by ${BY[n.actorRole]}, on ${when}. The audit log on the admin page has the record, and the person who runs this server can show you the client's details.${redirect} If you did not expect this, tell the person who runs this server now.`;
  }
  if (!n.aboutSelf) return `${WHAT_OTHER[n.kind]}, by ${n.actorRole === "holder" ? "its holder" : BY[n.actorRole]}, on ${when}.`;
  if (n.kind === "factor_disabled") return `${WHAT_OWN[n.kind]}, on ${when}. Someone may know your password. Add a new authenticator app and tell an administrator.`;
  const advice = n.actorRole === "holder" ? "If this was not you, tell an administrator now." : "If you did not expect this, tell an administrator now.";
  return `${WHAT_OWN[n.kind]}, by ${BY[n.actorRole]}, on ${when}. ${advice}`;
}

/** The admin view of a notice (REQ-PRIN-026 exception 2, REQ-ADM-050): the account by name with a link, for a recipient who is an admin at render. */
export interface AdminNoticeView {
  isAdmin(handle: string): Promise<boolean>;
  /** The account's name, or null when its record does not open. */
  nameOf(handle: string): Promise<string | null>;
}

/** The holder's sentence for a slice 3 kind done by an administrator (wireframe 16), with the advice of `describe`. */
function holderText(n: Notice): string | null {
  if (!n.aboutSelf || n.actorRole !== "admin") return null;
  const text = holderNoticeText(n.kind, n.createdAt);
  return text === "" ? null : `${text} If you did not expect this, tell an administrator now.`;
}

export function registerNotices(app: FastifyInstance, deps: { cfg: Config; sessions: Sessions; notices: Notices; admin?: AdminNoticeView }): void {
  const { cfg, sessions, notices } = deps;
  const line = async (n: Notice, admin: boolean): Promise<Html | string> => {
    if (admin && n.subjectHandle !== undefined && hasAdminWording(n.kind) && deps.admin) {
      const subject = { handle: n.subjectHandle, name: await deps.admin.nameOf(n.subjectHandle) };
      return html`${adminNoticeText(n.kind, subject, n.createdAt)} ${adminNoticeLink(subject)}`;
    }
    return holderText(n) ?? describe(n);
  };

  humanRoute(app, { method: "GET", path: "/notices", session: "page" }, async (req, reply) => {
    const returnTo = safeReturnTo((req.query as Record<string, unknown>)["return_to"], cfg.publicBaseUrl);
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    await notices.markShown(session.id);
    const unread = await notices.unreadFor(session.handle);
    if (unread.length === 0) return reply.code(303).header("location", returnTo).send();
    const csrf = issueCsrf(reply);
    // Read live at render: an admin demoted since the notice was written reads "another account" with no link.
    const admin = deps.admin ? await deps.admin.isAdmin(session.handle) : false;
    const lines = await Promise.all(unread.map((n) => line(n, admin)));
    const items = unread.map(
      (n, i) => html`<li>${lines[i]}
<form method="post" action="/notices/${n.id}/dismiss"><input type="hidden" name="csrf" value="${csrf}"><input type="hidden" name="return_to" value="${returnTo}"><button type="submit" class="secondary" aria-label="${`Dismiss notice: ${SHORT[n.kind]}`}">Dismiss</button></form></li>`,
    );
    return sendHtml(reply, 200, page("Notices", html`<h1>Notices</h1>
<ul>
${items}
</ul>
<p><a href="${returnTo}">Continue</a></p>
<p class="muted">A notice stays until you dismiss it.</p>`, { shell: await shellFor(reply, session.handle, undefined, csrf) }));
  });

  humanRoute(app, { method: "POST", path: "/notices/:id/dismiss", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return forbiddenPage(reply);
    const id = (req.params as { id: string }).id;
    const returnTo = safeReturnTo((req.body as Record<string, unknown> | undefined)?.["return_to"], cfg.publicBaseUrl);
    const ok = /^[0-9a-f-]{36}$/.test(id) && (await notices.dismiss(session.handle, id));
    if (!ok) return notFoundPage(reply);
    return reply.code(303).header("location", `/notices?return_to=${encodeURIComponent(returnTo)}`).send();
  });
}
