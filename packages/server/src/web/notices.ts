// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The notice page shown after a sign-in (Task 4) and the dismissal. Task 5 moves it onto the `html` template and registers it in HUMAN_PAGES.
import type { FastifyInstance } from "fastify";
import { SESSION_COOKIE, type Sessions } from "../auth/sessions.js";
import type { Notice, Notices, NoticeKind } from "../accounts/notices.js";
import type { Config } from "../config.js";
import { html } from "./html.js";
import { forbiddenPage, notFoundPage, page, sendHtml } from "./layout.js";
import { humanRoute } from "./pages.js";
import { csrfOk, issueCsrf, safeReturnTo } from "./signin.js";

const WHAT: Record<NoticeKind, string> = {
  password_reenabled: "Password sign-in was turned back on",
  factor_bound: "A second factor was added",
  factor_removed: "A second factor was removed",
  factor_disabled: "A second factor was turned off after too many wrong codes",
  factors_reset: "All second factors were reset",
  recovery_used: "A recovery code was used to sign in",
  recovery_codes_reissued: "A new set of recovery codes was issued",
  first_factor_privileged: "A second factor was added to an account that holds extra access",
};
const WHO = { holder: "the account holder", admin: "an administrator", local_operator: "the person who runs this server", system: "the server" } as const;

const describe = (n: Notice): string => `${WHAT[n.kind]}. Account: ${n.aboutSelf ? "your account" : "another account"}. Done by ${WHO[n.actorRole]} on ${n.createdAt.toISOString().slice(0, 10)}.`;

export function registerNotices(app: FastifyInstance, deps: { cfg: Config; sessions: Sessions; notices: Notices }): void {
  const { cfg, sessions, notices } = deps;

  humanRoute(app, { method: "GET", path: "/notices", session: "page" }, async (req, reply) => {
    const returnTo = safeReturnTo((req.query as Record<string, unknown>)["return_to"], cfg.publicBaseUrl);
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
    await notices.markShown(session.id);
    const unread = await notices.unreadFor(session.handle);
    if (unread.length === 0) return reply.code(303).header("location", returnTo).send();
    const csrf = issueCsrf(reply);
    const items = unread.map(
      (n) => html`<li>${describe(n)}
<form method="post" action="/notices/${n.id}/dismiss"><input type="hidden" name="csrf" value="${csrf}"><input type="hidden" name="return_to" value="${returnTo}"><button type="submit">Dismiss</button></form></li>`,
    );
    return sendHtml(reply, 200, page("Notices", html`<h1>Notices</h1>
<ul>
${items}
</ul>
<p><a href="${returnTo}">Continue</a></p>
<p class="muted">A notice stays until you dismiss it.</p>`));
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
