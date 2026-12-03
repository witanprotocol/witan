// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyReply } from "fastify";

export function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} - Witan</title>
<style>
:root { color-scheme: light dark; --fg: #1a1a1a; --bg: #fafafa; --muted: #555; --line: #c8c8c8; --accent: #2b4acb; --err: #b00020; }
@media (prefers-color-scheme: dark) { :root { --fg: #eee; --bg: #161616; --muted: #aaa; --line: #444; --accent: #8fa6ff; --err: #ff8a80; } }
body { font: 16px/1.5 system-ui, sans-serif; color: var(--fg); background: var(--bg); margin: 0; padding: 2rem 1rem; }
main { max-width: 26rem; margin: 0 auto; }
label { display: block; margin-top: 1rem; }
input[type=text], input[type=password] { width: 100%; box-sizing: border-box; padding: .6rem; font: inherit; border: 1px solid var(--line); border-radius: 6px; background: transparent; color: inherit; }
button { margin-top: 1.25rem; padding: .6rem 1.2rem; font: inherit; border: 0; border-radius: 6px; background: var(--accent); color: var(--bg); cursor: pointer; }
.error { color: var(--err); }
.notice { padding: .5rem .75rem; border: 1px solid var(--err); border-radius: 6px; }
.muted { color: var(--muted); }
</style>
</head>
<body><main>
${body}
</main></body>
</html>`;
}

/** Sends a server-rendered page with the no-script, no-store, no-framing policy. */
export function sendHtml(
  reply: FastifyReply,
  status: number,
  html: string,
  opts: { formAction?: string } = {},
): FastifyReply {
  // Browsers apply form-action to the redirect that follows a form post, so a page whose form
  // ends in a redirect to a client names that target.
  const formAction = opts.formAction ? `'self' ${opts.formAction}` : "'self'";
  return reply
    .code(status)
    .header("content-type", "text/html; charset=utf-8")
    .header("cache-control", "no-store")
    .header(
      "content-security-policy",
      `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
    )
    .header("x-content-type-options", "nosniff")
    .header("referrer-policy", "no-referrer")
    .send(html);
}
