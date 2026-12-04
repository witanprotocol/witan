// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The passkey ceremony endpoints (BP-26 Task 7; REQ-SEC-074): `POST /webauthn/options` and `POST /webauthn/verify`, for the purposes `signin` and `stepup`
// only (`register` arrives with Task 12 behind its own checks). JSON in and out; the anti-CSRF token travels in a header. Every refusal of a verify is the
// one answer `{"error":"failed"}`, whatever was wrong, and binds nothing.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { clientAddress } from "../accounts/source.js";
import type { Guard } from "../accounts/guard.js";
import type { Notices } from "../accounts/notices.js";
import { ATTEMPT_COOKIE, type SigninAttempts } from "../accounts/signin.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { assertionShapeOk, authenticationOptions, challengeHash, challengeOf, issueChallenge, relyingParty, verifyAssertion, type ChallengeOwner } from "../accounts/webauthn.js";
import { SESSION_COOKIE, type Sessions } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import { failureClass } from "../authz/context.js";
import { csrfHeaderOk, establishSession, safeReturnTo } from "./signin.js";
import { openWindow } from "./stepup.js";

export interface WebauthnDeps {
  cfg: Config;
  pool: Pool;
  directory: Directory;
  sessions: Sessions;
  guard: Guard;
  accounts: AccountRecordStore;
  attempts: SigninAttempts;
  notices?: Notices;
  clock: Clock;
  isTrusted: (addr: string) => boolean;
  /** The operator log: a fixed phrase and a failure class. */
  log?: (message: string) => void;
}

/** Who the ceremony is for: the sign-in attempt after a correct password, or the signed-in page session. */
type CeremonySubject = { owner: ChallengeOwner; handle: PersonHandle; purpose: "signin" | "stepup"; attemptPasswordLong?: boolean; attemptReturnTo?: string };

const failed = (reply: FastifyReply): FastifyReply => reply.code(401).header("cache-control", "no-store").send({ error: "failed" });
/**
 * A refused assertion at sign-in ends the attempt and sends the browser to the page of a wrong password (REQ-SEC-074 item 5). The answer is the same for
 * every cause. At step-up there is no such page: the answer stays the plain `failed`.
 */
const refusal = async (deps: WebauthnDeps, reply: FastifyReply, purpose: unknown, who: CeremonySubject | null): Promise<FastifyReply> => {
  if (purpose !== "signin") return failed(reply);
  if (who) await deps.attempts.consume(deps.pool, who.owner.id).catch(() => false);
  reply.clearCookie(ATTEMPT_COOKIE, { path: "/", secure: true });
  const next = who?.attemptReturnTo && who.attemptReturnTo !== "/" ? `/signin/refused?return_to=${encodeURIComponent(who.attemptReturnTo)}` : "/signin/refused";
  return reply.code(401).header("cache-control", "no-store").send({ error: "failed", next });
};
const json = (reply: FastifyReply, status: number, body: unknown): FastifyReply => reply.code(status).header("cache-control", "no-store").send(body);

export function registerWebauthn(app: FastifyInstance, deps: WebauthnDeps): void {
  const { cfg, directory, sessions, guard, accounts, attempts, clock } = deps;
  const rp = relyingParty(cfg.publicBaseUrl);

  async function subjectOf(req: FastifyRequest, purpose: unknown): Promise<CeremonySubject | null> {
    if (purpose === "signin") {
      const a = await attempts.find(req.cookies[ATTEMPT_COOKIE] ?? "");
      return a ? { owner: { kind: "attempt", id: a.id }, handle: a.handle, purpose, attemptPasswordLong: a.passwordLongEnough, attemptReturnTo: a.returnTo } : null;
    }
    if (purpose === "stepup") {
      const s = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
      return s ? { owner: { kind: "session", id: s.id }, handle: s.handle, purpose } : null;
    }
    return null;
  }
  const sourceOf = (req: FastifyRequest): string => guard.sourceKey(clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], deps.isTrusted));

  app.post("/webauthn/options", async (req, reply) => {
    if (!csrfHeaderOk(req)) return json(reply, 403, { error: "forbidden" });
    const body = (req.body ?? {}) as Record<string, unknown>;
    const who = await subjectOf(req, body["purpose"]);
    if (!who) return failed(reply);
    if (!(await guard.assertionAllowed(who.owner, sourceOf(req), who.handle))) return json(reply, 429, { error: "wait" });
    // The list is the account's own credentials, taken from its opened record. A record that cannot be read is an outage, never "no credentials".
    const rec = await accounts.openRecord(who.handle);
    if (rec.kind === "unavailable" || rec.kind === "unreadable") return json(reply, 503, { error: "unavailable" });
    const { bytes } = await issueChallenge(deps.pool, clock, who.purpose, who.owner);
    return json(reply, 200, await authenticationOptions(rp, rec.kind === "ok" ? rec.record.passkeys : [], bytes));
  });

  app.post("/webauthn/verify", async (req, reply) => {
    if (!csrfHeaderOk(req)) return json(reply, 403, { error: "forbidden" });
    const body = (req.body ?? {}) as Record<string, unknown>;
    const who = await subjectOf(req, body["purpose"]);
    if (!who) return refusal(deps, reply, body["purpose"], who);
    // A body that is not an assertion at all is a client error, answered before any lock and counted nowhere (it is not a failed assertion).
    const response = body["response"];
    if (!assertionShapeOk(response)) return json(reply, 400, { error: "bad_request" });
    // A disabled account's valid assertion gets the answer of a wrong password.
    try {
      if (who.purpose === "signin" && (await directory.facts(who.handle)).status !== "active") return refusal(deps, reply, who.purpose, who);
    } catch (e) {
      deps.log?.(`passkey sign-in: directory unavailable: ${failureClass(e)}`);
      return json(reply, 503, { error: "unavailable" });
    }
    const challenge = challengeOf(response);
    const now = clock.now();
    const out = await guard.attemptAssertion(who.handle, {
      accounts,
      owner: who.owner,
      purpose: who.purpose,
      challengeHash: challengeHash(challenge),
      source: sourceOf(req),
      credentialId: response.id,
      verify: (entry, stored) => verifyAssertion(rp, response, challenge, entry, stored),
      onSuccess: async (tx) => {
        if (who.purpose === "stepup") return (await openWindow(tx, who.owner.id, now)) ? { next: safeReturnTo(body["return_to"], cfg.publicBaseUrl) } : null;
        if (!(await attempts.consume(tx, who.owner.id))) return null;
        const session = await sessions.createPageSession(who.handle, { secondFactorAt: now, factorKind: "passkey", passwordLongEnough: who.attemptPasswordLong === true }, tx);
        return { session, next: who.attemptReturnTo ?? "/" };
      },
    });
    if (out.kind === "unavailable") return json(reply, 503, { error: "unavailable" });
    if (out.kind !== "ok") return refusal(deps, reply, who.purpose, who);
    if (who.purpose === "signin" && "session" in out.value && out.value.session) {
      reply.clearCookie(ATTEMPT_COOKIE, { path: "/", secure: true });
      await guard.signinCompleted(guard.subjectFor("", who.handle));
      return json(reply, 200, { ok: true, next: await establishSession(reply, out.value.session, out.value.next, deps.notices) });
    }
    return json(reply, 200, { ok: true, next: out.value.next });
  });
}
