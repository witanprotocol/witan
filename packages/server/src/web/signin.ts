// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes, timingSafeEqual } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { SESSION_COOKIE, type Sessions } from "../auth/sessions.js";
import type { Config } from "../config.js";
import type { Directory } from "../directory/types.js";
import { esc, page, sendHtml } from "./layout.js";

export const CSRF_COOKIE = "__Host-witan_csrf";
const COOKIE_OPTS = { httpOnly: true, secure: true, sameSite: "lax", path: "/" } as const;

/** True when `p` is a path that a Location header cannot turn into another origin. */
function isLocalPath(p: string, base: URL): boolean {
  if (!p.startsWith("/") || p.startsWith("//") || p.includes("\\")) return false;
  return new URL(p, base).origin === base.origin;
}

/** Only same-origin targets are followed; everything else goes to "/". The exact Location value is validated. */
export function safeReturnTo(raw: unknown, base: URL): string {
  if (typeof raw !== "string" || raw === "" || [...raw].some((c) => c === "\\" || c.charCodeAt(0) < 32)) return "/";
  let candidate = raw;
  if (!raw.startsWith("/")) {
    try {
      const u = new URL(raw);
      if (u.origin !== base.origin) return "/";
      candidate = `${u.pathname}${u.search}`;
    } catch {
      return "/";
    }
  }
  return isLocalPath(candidate, base) ? candidate : "/";
}

function sameToken(a: unknown, b: unknown): boolean {
  if (typeof a !== "string" || typeof b !== "string" || a === "" || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export function csrfOk(req: FastifyRequest): boolean {
  const body = (req.body ?? {}) as Record<string, unknown>;
  return sameToken(req.cookies[CSRF_COOKIE], body["csrf"]);
}

function form(csrf: string, returnTo: string, error?: string, notice?: string): string {
  return `<h1>Sign in to Witan</h1>
${notice ? `<p class="notice" role="note">${esc(notice)}</p>\n` : ""}${error ? `<p class="error" role="alert">${esc(error)}</p>` : ""}
<form method="post" action="/signin" autocomplete="on">
<input type="hidden" name="csrf" value="${esc(csrf)}">
<input type="hidden" name="return_to" value="${esc(returnTo)}">
<label>Username <input type="text" name="username" autocomplete="username" required autofocus></label>
<label>Password <input type="password" name="password" autocomplete="current-password" required></label>
<button type="submit">Sign in</button>
</form>`;
}

export function issueCsrf(reply: FastifyReply): string {
  const token = randomBytes(32).toString("base64url");
  reply.setCookie(CSRF_COOKIE, token, COOKIE_OPTS);
  return token;
}

export interface SigninDeps {
  cfg: Config;
  directory: Directory;
  sessions: Sessions;
  /** A line shown above the form. Only the test build sets it, to say that it is a test build. */
  notice?: string;
}

export function registerSignin(app: FastifyInstance, deps: SigninDeps): void {
  const { cfg, directory, sessions, notice } = deps;

  app.get("/signin", async (req, reply) => {
    const q = req.query as Record<string, unknown>;
    const returnTo = safeReturnTo(q["return_to"], cfg.publicBaseUrl);
    return sendHtml(reply, 200, page("Sign in", form(issueCsrf(reply), returnTo, undefined, notice)));
  });

  app.post("/signin", async (req, reply) => {
    if (!csrfOk(req)) return sendHtml(reply, 403, page("Forbidden", "<h1>Forbidden</h1>"));
    const body = req.body as Record<string, unknown>;
    const returnTo = safeReturnTo(body["return_to"], cfg.publicBaseUrl);
    const username = typeof body["username"] === "string" ? body["username"] : "";
    const password = typeof body["password"] === "string" ? body["password"] : "";
    const handle = username && password ? await directory.authenticate(username, password) : null;
    if (!handle) {
      return sendHtml(reply, 401, page("Sign in", form(issueCsrf(reply), returnTo, "Sign-in failed.", notice)));
    }
    const session = await sessions.createPageSession(handle, {});
    reply.clearCookie(CSRF_COOKIE, { path: "/", secure: true });
    reply.setCookie(SESSION_COOKIE, session.cookie, COOKIE_OPTS);
    return reply.code(303).header("location", returnTo).send();
  });

  app.post("/signout", async (req, reply) => {
    if (!csrfOk(req)) return sendHtml(reply, 403, page("Forbidden", "<h1>Forbidden</h1>"));
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (session) await sessions.revokeSessionsFor(session.handle);
    reply.clearCookie(SESSION_COOKIE, { path: "/", secure: true });
    return reply.code(303).header("location", "/signin").send();
  });

  app.get("/", async (req, reply) => {
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    if (!session) {
      return sendHtml(reply, 200, page("Witan", `<h1>Witan</h1><p><a href="/signin">Sign in</a></p>`));
    }
    const csrf = issueCsrf(reply);
    return sendHtml(
      reply,
      200,
      page(
        "Witan",
        `<h1>Witan</h1><p class="muted">You are signed in.</p>
<form method="post" action="/signout"><input type="hidden" name="csrf" value="${esc(csrf)}"><button type="submit">Sign out</button></form>`,
      ),
    );
  });
}
