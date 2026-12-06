// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The pages of the recovery session (REQ-SEC-077 items 3 to 5; BP-26 Task 13). A recovery code at sign-in starts a limited session that lives at most 10
// minutes (`getRecoverySession`) and reaches only these routes: list the account's factors, remove one (the last one with a short password needs a new
// password of at least 15 characters, REQ-SEC-063), bind a new TOTP factor or passkey without the freshness window, and end the session. It never reaches
// the approval page, the declassification page, step-up, the notices page, `/authorize` or the MCP endpoint: every one of those asks for a full page session,
// and the full-session getter does not return a recovery session. The new set of recovery codes is shown once, in the response of the sign-in that created it (`web/signin.ts`).
// This file is the only one that reads the recovery session cookie into a session (the passkey options route also does, for the `register` purpose only).
// The routes themselves are the factor routes of `web/enrol.ts`, mounted under `/recover` with this session getter.
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { SESSION_COOKIE, type PageSession } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import { mountFactorRoutes, type EnrolPageDeps } from "./enrol.js";
import { forbiddenPage } from "./layout.js";
import { humanRoute } from "./pages.js";
import { csrfOk } from "./signin.js";

export interface RecoverPageDeps extends EnrolPageDeps {
  pool: Pool;
  clock: Clock;
}

export const RECOVER = "/recover";

export function registerRecover(app: FastifyInstance, deps: RecoverPageDeps): void {
  const getSession = (req: FastifyRequest): Promise<PageSession | null> => deps.sessions.getRecoverySession(req.cookies[SESSION_COOKIE] ?? "");
  mountFactorRoutes(app, deps, { base: RECOVER, session: "recovery", getSession });

  // Ends this recovery session (only this one) and goes to sign in.
  humanRoute(app, { method: "POST", path: `${RECOVER}/end`, session: "recovery" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await getSession(req);
    if (!session) return forbiddenPage(reply);
    await deps.pool.query("update page_sessions set revoked_at = $2 where id = $1 and session_kind = 'recovery' and revoked_at is null", [session.id, deps.clock.now()]);
    reply.clearCookie(SESSION_COOKIE, { path: "/", secure: true });
    return reply.code(303).header("location", "/signin").send();
  });
}
