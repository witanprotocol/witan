// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The passkey ceremony endpoints (BP-26 Tasks 7 and 12; REQ-SEC-074, REQ-SEC-076): `POST /webauthn/options` and `POST /webauthn/verify`, for the purposes
// `signin` and `stepup`, and `register` (a full page session of the holder, its first-binding window or freshness, one challenge for that session and
// purpose). JSON in and out; the anti-CSRF token travels in a header. Every refusal of a verify is the one answer `{"error":"failed"}`, whatever was wrong,
// and binds nothing.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { clientAddress } from "../accounts/source.js";
import type { Guard } from "../accounts/guard.js";
import type { Notices } from "../accounts/notices.js";
import { ATTEMPT_COOKIE, type SigninAttempts } from "../accounts/signin.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { bindPasskey, preCheck, type EnrolDeps } from "../accounts/enrol.js";
import { assertionShapeOk, authenticationOptions, challengeHash, challengeOf, claimChallenge, ensureUserId, issueChallenge, registrationOptions, relyingParty, verifyAssertion, verifyRegistration, type ChallengeOwner } from "../accounts/webauthn.js";
import { SESSION_COOKIE, type Sessions } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import { failureClass } from "../authz/context.js";
import { COOKIE_OPTS, csrfHeaderOk, establishSession, safeReturnTo } from "./signin.js";
import { issueAfterPasskey, issueAfterPassword } from "../accounts/issue.js";
import { CredentialIdInvalid } from "../accounts/credential-mac.js";
import { PASSKEY_SIGNIN_COOKIE, PASSKEY_SIGNIN_LIFETIME_MS, type PasskeySignin, type PasskeySignins } from "../accounts/passkey-signin.js";
import type { KeyService } from "../crypto/key-service.js";
import { afterStepup, draftKeyOf, openWindow, stepupReturnTo } from "./stepup.js";

export interface WebauthnDeps {
  cfg: Config;
  pool: Pool;
  directory: Directory;
  sessions: Sessions;
  guard: Guard;
  accounts: AccountRecordStore;
  attempts: SigninAttempts;
  notices?: Notices;
  /** The enrolment actions (Task 12); without them the `register` purpose is refused. */
  enrol?: EnrolDeps;
  clock: Clock;
  isTrusted: (addr: string) => boolean;
  /** The operator log: a fixed phrase and a failure class. */
  log?: (message: string) => void;
  /** Slice 2d: the owners of passkey sign-ins with no account name, and the key service whose state they need. Without them the `passkey` purpose is refused. */
  passkeySignins?: PasskeySignins;
  keys?: Pick<KeyService, "serving">;
}

/** Who the ceremony is for: the sign-in attempt after a correct password, or the signed-in page session. */
type CeremonySubject = { owner: ChallengeOwner; handle: PersonHandle; purpose: "signin" | "stepup"; attemptEpoch?: number | null; attemptReturnTo?: string };

// Every answer of these routes is private: not cached and never sent on as a referrer (REQ-CRYPT-111 item 6; the answer of a first binding carries recovery codes).
const failed = (reply: FastifyReply): FastifyReply => reply.code(401).header("cache-control", "no-store").header("referrer-policy", "no-referrer").send({ error: "failed" });
/**
 * A refused assertion at sign-in ends the attempt and sends the browser to the page of a wrong password (REQ-SEC-074 item 5). The answer is the same for
 * every cause. At step-up there is no such page: the answer stays the plain `failed`.
 */
const refusal = async (deps: WebauthnDeps, reply: FastifyReply, purpose: unknown, who: CeremonySubject | null): Promise<FastifyReply> => {
  if (purpose !== "signin") return failed(reply);
  if (who) await deps.attempts.consume(deps.pool, who.owner.id).catch(() => false);
  reply.clearCookie(ATTEMPT_COOKIE, { path: "/", secure: true });
  const next = who?.attemptReturnTo && who.attemptReturnTo !== "/" ? `/signin/refused?return_to=${encodeURIComponent(who.attemptReturnTo)}` : "/signin/refused";
  return reply.code(401).header("cache-control", "no-store").header("referrer-policy", "no-referrer").send({ error: "failed", next });
};
const json = (reply: FastifyReply, status: number, body: unknown): FastifyReply => reply.code(status).header("cache-control", "no-store").header("referrer-policy", "no-referrer").send(body);
/**
 * A step-up with no full page session (Uma U4): sent to sign-in, which comes back to the page the step-up was for. One answer whatever the cause (no
 * cookie, an unknown one, an expired, revoked, binding or recovery session), so a stolen cookie does not tell whether it was revoked. The address is the
 * one the step-up itself would return to, validated here as `/stepup` validates it and encoded; `/signin` validates it again (Kai's three conditions).
 */
const noStepupSession = (reply: FastifyReply, rawReturnTo: unknown, base: URL): FastifyReply => {
  const back = safeReturnTo(rawReturnTo, base);
  return json(reply, 401, { error: "failed", next: back === "/" ? "/signin" : `/signin?return_to=${encodeURIComponent(back)}` });
};

/** Slice 2d: the cookie of a passkey sign-in owner, as the attempt cookie (secure, http only, five minutes). */
const PK_COOKIE_OPTS = { ...COOKIE_OPTS, maxAge: PASSKEY_SIGNIN_LIFETIME_MS / 1000 };

export function registerWebauthn(app: FastifyInstance, deps: WebauthnDeps): void {
  const { cfg, directory, sessions, guard, accounts, attempts, clock } = deps;
  const rp = relyingParty(cfg.publicBaseUrl);

  async function subjectOf(req: FastifyRequest, purpose: unknown): Promise<CeremonySubject | null> {
    if (purpose === "signin") {
      const a = await attempts.find(req.cookies[ATTEMPT_COOKIE] ?? "");
      return a ? { owner: { kind: "attempt", id: a.id }, handle: a.handle, purpose, attemptEpoch: a.passwordEpoch, attemptReturnTo: a.returnTo } : null;
    }
    if (purpose === "stepup") {
      const s = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
      return s ? { owner: { kind: "session", id: s.id }, handle: s.handle, purpose } : null;
    }
    return null;
  }
  const sourceOf = (req: FastifyRequest): string => guard.sourceKey(clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], deps.isTrusted));

  // ---- Registration (Task 12) -----------------------------------------------------------------------------------------------------------------

  /** The shape of the registration response the browser posts, each string with a length: a body that does not fit never reaches the library. */
  const b64 = (v: unknown, max: number): v is string => typeof v === "string" && v.length <= max && /^[A-Za-z0-9_-]*$/.test(v);
  const registrationShapeOk = (v: unknown): v is Parameters<typeof verifyRegistration>[1] => {
    if (typeof v !== "object" || v === null) return false;
    const r = v as Record<string, unknown>;
    const inner = r["response"] as Record<string, unknown> | undefined;
    return b64(r["id"], 1400) && b64(r["rawId"], 1400) && r["type"] === "public-key" && typeof r["clientExtensionResults"] === "object" && r["clientExtensionResults"] !== null &&
      typeof inner === "object" && inner !== null && b64(inner["clientDataJSON"], 8192) && b64(inner["attestationObject"], 16384);
  };

  /** A passkey is registered from a full page session or from the limited recovery session (REQ-SEC-077 item 4): this purpose is the one place that reads both. */
  const registrar = async (req: FastifyRequest) => {
    const cookie = req.cookies[SESSION_COOKIE] ?? "";
    return (await sessions.getPageOrBindingSession(cookie)) ?? (await sessions.getRecoverySession(cookie));
  };

  async function registerOptions(req: FastifyRequest, reply: FastifyReply): Promise<FastifyReply> {
    const session = await registrar(req);
    if (!session || !deps.enrol) return failed(reply);
    const rec = await accounts.openRecord(session.handle);
    if (rec.kind === "unavailable" || rec.kind === "unreadable") return json(reply, 503, { error: "unavailable" });
    const record = rec.kind === "ok" ? rec.record : null;
    // The window of REQ-SEC-076 item 2 is checked before a challenge is issued; the binding checks it again under the record lock.
    if (preCheck(session, record, clock.now()) !== null) return json(reply, 409, { error: "stale" });
    const userId = await ensureUserId(accounts, session.handle);
    const name = record?.name;
    if (!userId || !name) return json(reply, 503, { error: "unavailable" });
    const { bytes } = await issueChallenge(deps.pool, clock, "register", { kind: "session", id: session.id });
    return json(reply, 200, await registrationOptions(rp, { userId, accountName: name }, record?.passkeys ?? [], bytes));
  }

  async function registerVerify(req: FastifyRequest, reply: FastifyReply, body: Record<string, unknown>): Promise<FastifyReply> {
    const session = await registrar(req);
    if (!session || !deps.enrol) return failed(reply);
    const response = body["response"];
    if (!registrationShapeOk(response)) return json(reply, 400, { error: "bad_request" });
    // The challenge is used up first, whatever the response turns out to be: one challenge, one try, for this session and this purpose.
    const challenge = challengeOf(response);
    if (!(await claimChallenge(deps.pool, clock, "register", { kind: "session", id: session.id }, challenge))) return failed(reply);
    const reg = await verifyRegistration(rp, response, challenge);
    if (!reg.ok) return failed(reply);
    const out = await bindPasskey(deps.enrol, session, reg, typeof body["name"] === "string" ? body["name"] : "");
    if (out.kind === "unavailable") return json(reply, 503, { error: "unavailable" });
    if (out.kind === "refused") return json(reply, 409, { error: out.why === "duplicate" ? "duplicate" : "stale" });
    return json(reply, 200, { ok: true, next: session.kind === "recovery" ? "/recover" : "/account/factors", ...(out.value.recoveryCodes ? { recoveryCodes: out.value.recoveryCodes } : {}) });
  }

  // ---- Passkey sign-in with no account name (slice 2d; REQ-SEC-074 items 2 and 8, REQ-SEC-075 item 3) ------------------------------------------------

  /**
   * Every refusal of a passkey sign-in, whatever its cause, is this one answer (Uma B1): the owner is used up and its cookie cleared, never the password
   * attempt's (Kai N6), and the browser goes to the page of a failed passkey sign-in with the owner's return address.
   */
  const passkeyRefused = async (reply: FastifyReply, owner: PasskeySignin | null): Promise<FastifyReply> => {
    if (owner && deps.passkeySignins) await deps.passkeySignins.consume(deps.pool, owner.id).catch(() => false);
    reply.clearCookie(PASSKEY_SIGNIN_COOKIE, { path: "/", secure: true });
    const back = owner && owner.returnTo !== "/" ? `&return_to=${encodeURIComponent(owner.returnTo)}` : "";
    return json(reply, 401, { error: "failed", next: `/signin/refused?with=passkey${back}` });
  };

  async function passkeyOptions(req: FastifyRequest, reply: FastifyReply, body: Record<string, unknown>): Promise<FastifyReply> {
    const signins = deps.passkeySignins;
    if (!signins || !deps.keys) return failed(reply);
    if (!deps.keys.serving()) return json(reply, 503, { error: "unavailable" });
    const source = sourceOf(req);
    // Over its limit, a source gets no owner row at all (Kai I5).
    if (await guard.sourceBlocked(source)) return json(reply, 429, { error: "wait" });
    const begun = await guard.beginPasskeySignin(signins, req.cookies[PASSKEY_SIGNIN_COOKIE] ?? null, source, safeReturnTo(body["return_to"], cfg.publicBaseUrl));
    if (!begun.ok) return json(reply, 429, { error: "wait" });
    reply.setCookie(PASSKEY_SIGNIN_COOKIE, begun.token, PK_COOKIE_OPTS);
    // No account is known here and none is asked for: the options name no credential. The challenge was replaced with the owner (Rex 4, Sol 2). A live
    // owner has no wait of its own: with A = 1 its first failure uses it up (#286).
    return json(reply, 200, await authenticationOptions(rp, [], begun.challenge));
  }

  async function passkeyVerify(req: FastifyRequest, reply: FastifyReply, body: Record<string, unknown>): Promise<FastifyReply> {
    const signins = deps.passkeySignins;
    if (!signins || !deps.keys) return failed(reply);
    const response = body["response"];
    if (!assertionShapeOk(response)) return json(reply, 400, { error: "bad_request" });
    if (!deps.keys.serving()) return json(reply, 503, { error: "unavailable" });
    const owner = await signins.find(req.cookies[PASSKEY_SIGNIN_COOKIE] ?? "");
    if (!owner) return passkeyRefused(reply, null);
    const source = sourceOf(req);
    const ownerRef: ChallengeOwner = { kind: "passkey", id: owner.id };
    // One verify claims the owner before any entry is looked up or any record opened (Kai I1, REQ-CRYPT-111 item 5). A wait in force, a source at its
    // limit or an owner another verify claimed is answered here, the same for every credential, and counted nowhere (REQ-SEC-075 item 3).
    if (!(await guard.claimPasskeySignin(ownerRef, source))) return json(reply, 429, { error: "wait" });
    // The handle comes from the credential's entry, never from the client. An ID that is not one canonical text, or that differs from the raw ID, has no
    // entry and goes through the guard as an unknown credential (Kai N1).
    let handle: PersonHandle | null = null;
    try {
      if (response.id === response.rawId) handle = await accounts.credentialHolder(response.rawId);
    } catch (e) {
      if (!(e instanceof CredentialIdInvalid)) {
        deps.log?.(`passkey sign-in: lookup unavailable: ${failureClass(e)}`);
        return json(reply, 503, { error: "unavailable" });
      }
    }
    const challenge = challengeOf(response);
    const now = clock.now();
    const out = await guard.attemptPasskeySignin(handle, {
      accounts,
      owner: ownerRef,
      challengeHash: challengeHash(challenge),
      source,
      credentialId: response.rawId,
      userHandle: typeof response.response.userHandle === "string" ? response.response.userHandle : null,
      verify: (entry, stored) => verifyAssertion(rp, response, challenge, entry, stored),
      facts: (h, tx) => directory.facts(h, tx),
      onSuccess: async (tx, v, h, entry) => {
        const made = await issueAfterPasskey(accounts, directory, tx, h, entry.credentialId, () =>
          sessions.createPageSession(h, { ...(v.heldUntil ? {} : { secondFactorAt: now }), factorKind: "passkey", passwordUnheld: !v.passwordHeld }, tx),
        );
        return made === "wrong" || made === "unavailable" ? null : made;
      },
    });
    if (out.kind === "unavailable") return json(reply, 503, { error: "unavailable" });
    if (out.kind === "refused") return json(reply, 429, { error: "wait" });
    if (out.kind !== "ok") return passkeyRefused(reply, owner);
    reply.clearCookie(PASSKEY_SIGNIN_COOKIE, { path: "/", secure: true });
    return json(reply, 200, { ok: true, next: await establishSession(reply, out.value, owner.returnTo, deps.notices) });
  }

  app.post("/webauthn/options", async (req, reply) => {
    if (!csrfHeaderOk(req)) return json(reply, 403, { error: "forbidden" });
    const body = (req.body ?? {}) as Record<string, unknown>;
    if (body["purpose"] === "register") return registerOptions(req, reply);
    if (body["purpose"] === "passkey") return passkeyOptions(req, reply, body);
    const who = await subjectOf(req, body["purpose"]);
    if (!who) return body["purpose"] === "stepup" ? noStepupSession(reply, body["return_to"], cfg.publicBaseUrl) : failed(reply);
    if (!(await guard.assertionAllowed(who.owner, sourceOf(req)))) return json(reply, 429, { error: "wait" });
    // The list is the account's own credentials, taken from its opened record. A record that cannot be read is an outage, never "no credentials".
    const rec = await accounts.openRecord(who.handle);
    if (rec.kind === "unavailable" || rec.kind === "unreadable") return json(reply, 503, { error: "unavailable" });
    const { bytes } = await issueChallenge(deps.pool, clock, who.purpose, who.owner);
    return json(reply, 200, await authenticationOptions(rp, rec.kind === "ok" ? rec.record.passkeys : [], bytes));
  });

  app.post("/webauthn/verify", async (req, reply) => {
    if (!csrfHeaderOk(req)) return json(reply, 403, { error: "forbidden" });
    const body = (req.body ?? {}) as Record<string, unknown>;
    if (body["purpose"] === "register") return registerVerify(req, reply, body);
    if (body["purpose"] === "passkey") return passkeyVerify(req, reply, body);
    const who = await subjectOf(req, body["purpose"]);
    if (!who && body["purpose"] === "stepup") return noStepupSession(reply, body["return_to"], cfg.publicBaseUrl);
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
      facts: (h, tx) => directory.facts(h, tx),
      onSuccess: async (tx, v) => {
        // A held passkey (bound after a recovery, REQ-SEC-077 item 4) verifies but leaves the freshness window closed; at step-up the page then says until when.
        if (who.purpose === "stepup") {
          if (v.heldUntil) return { next: `/stepup/held?until=${encodeURIComponent(v.heldUntil.toISOString())}` };
          return (await openWindow(tx, who.owner.id, now, !v.passwordHeld)) ? { next: afterStepup(stepupReturnTo(body["return_to"], cfg.publicBaseUrl), draftKeyOf(body["draft"])) } : null;
        }
        if (!(await attempts.consume(tx, who.owner.id))) return null;
        // The epoch the attempt's password was verified at must still be the record's (REQ-CRYPT-111 item 11); an attempt with none answers as a wrong password.
        const made = await issueAfterPassword(accounts, tx, who.handle, who.attemptEpoch ?? null, () =>
          sessions.createPageSession(who.handle, { ...(v.heldUntil ? {} : { secondFactorAt: now }), factorKind: "passkey", passwordUnheld: !v.passwordHeld }, tx),
          directory,
        );
        return made === "wrong" || made === "unavailable" ? null : { session: made, next: who.attemptReturnTo ?? "/" };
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
