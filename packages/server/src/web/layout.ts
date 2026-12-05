// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyReply } from "fastify";
import { html, type Html } from "./html.js";

/** The one first-party script: only the pages that offer a passkey load it (REQ-SEC-078 item 3). */
const PASSKEY_SCRIPT = html`<script src="/assets/webauthn.js"></script>\n`;
/** The registration step of the enrolment page (its own first-party file, loaded by that page only). */
const REGISTER_SCRIPT = html`<script src="/assets/passkey-register.js"></script>\n`;

/** A page shell. The body must be built with `html` (REQ-SEC-078); the stylesheet is a self-hosted file, never an inline style. */
export function page(title: string, body: Html, opts: { passkeyScript?: boolean; registerScript?: boolean } = {}): string {
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} - Witan</title>
<link rel="stylesheet" href="/assets/witan.css">
${opts.passkeyScript ? PASSKEY_SCRIPT : ""}${opts.registerScript ? REGISTER_SCRIPT : ""}</head>
<body><main>
${body}
</main></body>
</html>`.value;
}

/**
 * The policy of every human page (REQ-SEC-078 item 3, REQ-SEC-028). `form-action` also names the validated redirect URI on the pages whose form ends in a
 * redirect to a client (the browser applies form-action to that redirect too). Nothing here may be relaxed per page except that one value.
 */
export const CSP_BASE = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'";

/** Sends a server-rendered page with the script policy, the no-framing headers and no caching. */
export function sendHtml(reply: FastifyReply, status: number, body: string, opts: { formAction?: string } = {}): FastifyReply {
  // The value goes into a header with other directives: one that could end its own directive (`;`) or start another source list (`,`) is refused.
  if (opts.formAction !== undefined && /[;,\s]/.test(opts.formAction)) throw new Error("form-action value is not a single source");
  const formAction = opts.formAction ? `'self' ${opts.formAction}` : "'self'";
  return reply
    .code(status)
    .header("content-type", "text/html; charset=utf-8")
    .header("cache-control", "no-store")
    .header("content-security-policy", `${CSP_BASE}; form-action ${formAction}; frame-ancestors 'none'`)
    .header("x-frame-options", "DENY")
    .header("x-content-type-options", "nosniff")
    .header("referrer-policy", "no-referrer")
    .send(body);
}

export const forbiddenPage = (reply: FastifyReply): FastifyReply => sendHtml(reply, 403, page("Forbidden", html`<h1>Forbidden</h1>`));
export const notFoundPage = (reply: FastifyReply): FastifyReply => sendHtml(reply, 404, page("Not found", html`<h1>Not found</h1>`));
