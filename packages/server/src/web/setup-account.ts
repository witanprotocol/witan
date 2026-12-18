// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The public setup page (plan Task 16; REQ-PRIN-029 item 4, REQ-CRYPT-111 item 6; wireframe 23): a person types the account name an administrator gave them, the setup code,
// and a new password twice. No code or name is ever in a URL, the response carries the no-store and no-referrer headers of every human page, and no session starts: the
// success page leads to the sign-in. Every failure before the code verifies is one answer, so the page never says which of the name and the code was wrong.
import type { FastifyInstance } from "fastify";
import { clientAddress } from "../accounts/source.js";
import type { SetupOutcome } from "../admin/api.js";
import { ACCOUNTS } from "./admin/copy.js";
import { parseForm } from "./admin/form-body.js";
import type { AdminDeps } from "./admin/index.js";
import { html, type Html } from "./html.js";
import { forbiddenPage, page, sendHtml } from "./layout.js";
import { humanRoute } from "./pages.js";
import { csrfOk, issueCsrf } from "./signin.js";

export const SETUP_PATH = "/setup-account";

type Problem = "failed" | "mismatch" | "password_short" | "password_blocklisted";

const MESSAGE: Record<Problem, string> = {
  failed: ACCOUNTS.setupFailed,
  mismatch: ACCOUNTS.setupMismatch,
  password_short: ACCOUNTS.setupShort,
  password_blocklisted: ACCOUNTS.setupBlocklisted,
};

function formPage(csrf: string, name: string, problem?: Problem): Html {
  return html`<h1>${ACCOUNTS.setupH1}</h1>
<p>${ACCOUNTS.setupLead}</p>
${problem ? html`<p class="error" role="alert" id="setup-problem" tabindex="-1" autofocus>${MESSAGE[problem]}</p>\n` : ""}<form method="post" action="${SETUP_PATH}" autocomplete="off">
<input type="hidden" name="csrf" value="${csrf}">
<label>${ACCOUNTS.setupName} <input type="text" name="name" value="${name}" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>
<label>${ACCOUNTS.setupCode} <input type="text" name="code" autocomplete="off" autocapitalize="characters" spellcheck="false" required></label>
<p class="muted">${ACCOUNTS.setupCodeHelp}</p>
<label>${ACCOUNTS.setupPassword} <input type="password" name="password" autocomplete="new-password" required></label>
<p class="muted">${ACCOUNTS.setupPasswordHelp}</p>
<label>${ACCOUNTS.setupRepeat} <input type="password" name="repeat" autocomplete="new-password" required></label>
<button type="submit">${ACCOUNTS.setupButton}</button>
</form>
<p class="muted">${ACCOUNTS.setupHaveAccount} <a href="/signin">${ACCOUNTS.setupSignin}</a></p>`;
}

export function registerSetupAccount(app: FastifyInstance, deps: AdminDeps): void {
  humanRoute(app, { method: "GET", path: SETUP_PATH, session: "none" }, async (_req, reply) => {
    const csrf = issueCsrf(reply);
    return sendHtml(reply, 200, page(ACCOUNTS.setupH1, formPage(csrf, ""), { signin: true }));
  });

  humanRoute(app, { method: "POST", path: SETUP_PATH, session: "none", formOnly: true }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const service = deps.setup;
    const unavailable = (): ReturnType<typeof sendHtml> => sendHtml(reply, 503, page(ACCOUNTS.setupH1, html`<h1>${ACCOUNTS.setupH1}</h1><p>${ACCOUNTS.setupUnavailable}</p>`, { signin: true }));
    if (!service) return unavailable();

    const form = parseForm(req.body, { fields: ["name", "code", "password", "repeat"] });
    // A field sent twice, or not as one string: the one response, nothing read (REQ-PRIN-029 item 4).
    const outcome: SetupOutcome = await service.complete(
      form === null
        ? { kind: "malformed" }
        : { kind: "form", name: form.get("name") ?? "", code: form.get("code") ?? "", password: form.get("password") ?? "", repeat: form.get("repeat") ?? "", source: clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], deps.isTrusted ?? (() => false)) },
    );
    // Only the account name is shown again: never the code and never a password. The CSRF cookie goes only with a page that has a form: the success
    // response sets no cookie (TC-AUTH-052 (c)).
    const name = form?.get("name") ?? "";
    switch (outcome.kind) {
      case "done":
        return sendHtml(reply, 200, page(ACCOUNTS.setupDoneH1, html`<h1>${ACCOUNTS.setupDoneH1}</h1><p>${ACCOUNTS.setupDone}</p><p><a href="/signin">${ACCOUNTS.setupSignin}</a></p>`, { signin: true }));
      case "unavailable":
        return unavailable();
      case "failed":
        return sendHtml(reply, 400, page(ACCOUNTS.setupH1, formPage(issueCsrf(reply), name, "failed"), { signin: true }));
      default:
        return sendHtml(reply, 400, page(ACCOUNTS.setupH1, formPage(issueCsrf(reply), name, outcome.kind), { signin: true }));
    }
  });
}
