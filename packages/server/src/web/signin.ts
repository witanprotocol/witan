// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes, timingSafeEqual } from "node:crypto";
import { availableParallelism } from "node:os";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import { isBinding, SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import { failureClass } from "../authz/context.js";
import { clientAddress } from "../accounts/source.js";
import type { Guard } from "../accounts/guard.js";
import { recoverSignin, type RecoverDeps, type RecoverOutcome } from "../accounts/recover.js";
import { normaliseRecoveryCode } from "../accounts/recovery.js";
import type { Notices } from "../accounts/notices.js";
import { ATTEMPT_COOKIE, ATTEMPT_LIFETIME_MS, hasFactors, type SigninAttempts } from "../accounts/signin.js";
import { issueAfterPassword, type VerifiedEpoch } from "../accounts/issue.js";
import type { PersonRecord } from "../accounts/record.js";
import type { AccountRecordStore } from "../accounts/store.js";
import type { Config } from "../config.js";
import type { VerifyResult } from "../accounts/credentials.js";
import type { AccountLookup, Directory, PersonHandle } from "../directory/types.js";
import { nameTooLong } from "../accounts/name.js";
import { Gate } from "../util/gate.js";
import { html, type Html } from "./html.js";
import { forbiddenPage, page, sendHtml, signOutForm } from "./layout.js";
import { mark } from "./mark.js";
import { FROM_QUEUE_LINK, HOME, isListAddress, isOwnNavigation } from "./opened-by.js";
import { humanRoute } from "./pages.js";
import { shellFor } from "./shell.js";

export const CSRF_COOKIE = "__Host-witan_csrf";
export const COOKIE_OPTS = { httpOnly: true, secure: true, sameSite: "lax", path: "/" } as const;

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
  if (!isLocalPath(candidate, base)) return "/";
  // Normalised through the URL parser: its path and query come back percent-encoded, so a character outside printable ASCII (U+20AC, U+007F, U+2028)
  // never reaches a Location header or a stored value, where Node would refuse it after the session was made (fix round 1, item 8, Rex I1). The fragment
  // is dropped. Anything that is still not printable ASCII, or that normalisation turned into a network-path reference (`/..//x`), goes to "/".
  const u = new URL(candidate, base);
  const out = `${u.pathname}${u.search}`;
  return /^[\x21-\x7e]+$/.test(out) && !out.startsWith("//") ? out : "/";
}

/** The way back that the address of a page names (sign-in, step-up, notices, factors). A list opens only from this server's own pages (REQ-WRT-029 item 7), so a link of another site cannot name one. */
export function returnToOf(req: FastifyRequest, base: URL): string {
  const to = safeReturnTo((req.query as Record<string, unknown>)["return_to"], base);
  return !isOwnNavigation(req) && leadsToList(to, base) ? HOME : to;
}

/** Whether a way back is a list, or a page with a way back of its own that leads to one (`/notices` sends a person without notices on). */
function leadsToList(to: string, base: URL): boolean {
  return isListAddress(to) || new URL(to, base).searchParams.getAll("return_to").some((next) => leadsToList(safeReturnTo(next, base), base));
}

function sameToken(a: unknown, b: unknown): boolean {
  if (typeof a !== "string" || typeof b !== "string" || a === "" || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export function csrfOk(req: FastifyRequest): boolean {
  const body = (req.body ?? {}) as Record<string, unknown>;
  return sameToken(req.cookies[CSRF_COOKIE], body["csrf"]);
}

/** The anti-CSRF check of the JSON passkey routes: the same cookie, sent back in a header. */
export function csrfHeaderOk(req: FastifyRequest): boolean {
  return sameToken(req.cookies[CSRF_COOKIE], req.headers["x-csrf-token"]);
}

/** The control of a page that offers a passkey; `webauthn.js` finds it by the attribute and reports in the status line (as text). */
export function passkeyControl(purpose: "signin" | "stepup" | "passkey", alone = false): Html {
  // Slice 2d: the sign-in page's own passkey sign-in, with its explicit label and help line (Uma I1); outside the password form, so Enter in the password
  // field always submits the password.
  if (purpose === "passkey") {
    // The "or" stays hidden with the button until the script shows both: without WebAuthn the page does not end in a stray "or" (Uma U3).
    return html`<p class="muted" id="passkey-or" aria-hidden="true" hidden>or</p>
<p><button type="button" class="secondary" data-passkey="passkey" hidden aria-describedby="passkey-help">Sign in with a passkey</button></p>
<p class="muted" id="passkey-help" hidden>For people who added a passkey to their Witan account.</p>
<p class="muted" id="passkey-wait" role="status"></p>
<p class="error" id="passkey-status" role="alert"></p>`;
  }
  // The waiting line has its own polite region; the alert region holds the error lines only (Uma U5).
  return html`<p><button type="button" class="${alone ? "" : "secondary"}" data-passkey="${purpose}" hidden>${alone ? "Use your passkey" : "Or use your passkey"}</button></p>
<p class="muted" id="passkey-wait" role="status"></p>
<p class="error" id="passkey-status" role="alert"></p>`;
}

/** The one line of every failed sign-in, whatever failed (REQ-SEC-062 item 5): static guidance only, so it says nothing about the cause (final review I5). */
const FAILED = "Sign-in failed. Check your username, password and code, then try again. If your authenticator app keeps failing, sign in with a recovery code instead. If you are sure everything is right, ask an administrator.";

/** The line of a refused passkey sign-in (slice 2d, Uma B1): the same for every cause, and it names nothing about the cause. */
const PASSKEY_FAILED =
  "Sign-in with that passkey failed. Try again, or choose another passkey. If you removed this passkey from your Witan account, it no longer works: delete it from your device too. You can always sign in with your username and password. If you are sure everything is right, ask the person who runs your Witan server.";

/** Every page built from the sign-in form loads the passkey script, so the refused page and the wrong password's page stay the same page (REQ-SEC-074 item 5). */
const signinPage = (body: Html): string => page("Sign in", body, { passkeyScript: true, signin: true });

function form(csrf: string, returnTo: string, error?: string, notice?: string): Html {
  return html`<h1>Sign in to Witan</h1>
${notice ? html`<p class="notice" role="note">${notice}</p>\n` : ""}${error ? html`<p class="error" role="alert">${error}</p>` : ""}
<form method="post" action="/signin" autocomplete="on">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="return_to" value="${returnTo}">
<label for="username">Username</label>
<input id="username" type="text" name="username" autocomplete="username" required autofocus>
<label for="password">Password</label>
<input id="password" type="password" name="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
${passkeyControl("passkey")}
<p class="muted">New here and given a setup code? <a href="/setup-account">Set up your account</a></p>`;
}

const unavailablePage = (): string => page("Sign in", html`<h1>Sign-in is unavailable</h1><p>Try again in a few minutes.</p>`, { signin: true });

/** What a new install shows while no account exists (#100): the one thing that fixes it, for the operator who opens the page. */
const SETUP_PENDING = "Setup is pending: no account exists yet. The person who runs this server creates the first admin on the server with `witan setup --admin <name>` (README, step 3).";

/** The page that asks for the code after a correct password. Every account that has a factor gets this same page. */
function codeForm(csrf: string): Html {
  return html`<h1>Enter your code</h1>
<form method="post" action="/signin/code" autocomplete="off">
<input type="hidden" name="csrf" value="${csrf}">
<label for="code">6-digit code from your authenticator app, or a recovery code</label>
<input id="code" type="text" name="code" autocomplete="one-time-code" pattern="[0-9A-Za-z\\- ]*" required autofocus>
<button type="submit">Continue</button>
</form>
${passkeyControl("signin")}`;
}

/**
 * The response to a sign-in with a recovery code (REQ-SEC-077 items 3 and 4): the limited recovery session cookie, and the new set of recovery codes shown
 * once, in this response. No redirect (nothing is kept to show the set later) and no return to where the person was going: a recovery session reaches only
 * the recovery pages.
 */
function recoveredPage(reply: FastifyReply, out: Extract<RecoverOutcome, { kind: "ok" }>): FastifyReply {
  reply.clearCookie(CSRF_COOKIE, { path: "/", secure: true });
  reply.setCookie(SESSION_COOKIE, out.session.cookie, COOKIE_OPTS);
  return sendHtml(
    reply,
    200,
    page(
      "Recovery",
      html`<h1>You are signed in to recover your account</h1>
<p>Your recovery code is used up, and so is the rest of that set. Save this new set now. It is shown only once and each code works once.</p>
<pre class="codes">${out.codes.join("\n")}</pre>
<p>This session lasts 10 minutes and reaches only the recovery page. Remove the factor you lost and add a new one.</p>
<p><a href="/recover">Continue to recovery</a></p>`,
      { brand: "plain" },
    ),
  );
}

const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;

/**
 * The anti-CSRF token of this browser: the one it already holds, so that a form in an older tab or after Back still works; a new one only when it has none.
 * It is replaced when the session changes, at sign-in and at sign-out (`establishSession`, `rotateCsrf`); a step-up changes no session, so it keeps it. Not on every page view (final review U2).
 */
export function issueCsrf(reply: FastifyReply): string {
  const held = reply.request.cookies[CSRF_COOKIE];
  const token = typeof held === "string" && TOKEN_SHAPE.test(held) ? held : randomBytes(32).toString("base64url");
  reply.setCookie(CSRF_COOKIE, token, COOKIE_OPTS);
  return token;
}

/** Ends the token the browser holds: the next page makes a new one (privilege changes). */
export function rotateCsrf(reply: FastifyReply): void {
  reply.clearCookie(CSRF_COOKIE, { path: "/", secure: true });
}

/** Sets the session cookie and returns where to go next: through the notice page first when this session has unread notices. Shared with the passkey route. */
export async function establishSession(reply: FastifyReply, session: PageSession & { cookie: string }, returnTo: string, notices: Notices | undefined): Promise<string> {
  reply.clearCookie(CSRF_COOKIE, { path: "/", secure: true });
  reply.setCookie(SESSION_COOKIE, session.cookie, COOKIE_OPTS);
  return (notices ? await notices.interstitialFor(session.id, session.handle, returnTo) : null) ?? returnTo;
}

/** The longest name and password the sign-in form takes, in characters (item 7): anything longer is the page of a wrong password, before any work. */
export const MAX_PASSWORD_LENGTH = 1024;

/** A password-only session of an account whose password is shorter than 15 code points is the binding session of REQ-SEC-063: it ends after 10 minutes. */
const BINDING_SESSION_MS = 10 * 60 * 1000;

/** How many password checks run at once (Argon2 takes tens of megabytes each) and how many more wait; beyond that the page answers 429. */
export function defaultHashGate(): Gate {
  // One source holds at most two places, running or waiting, so a single source cannot fill the gate (fix round 3, item 3). Behind a proxy that is not
  // listed in WITAN_TRUSTED_PROXIES every client shares one source; rate limiting belongs at the proxy (operator docs, Task 18).
  return new Gate(Math.max(2, Math.min(availableParallelism(), 8)), 16, 2);
}

export interface SigninDeps {
  /** A recovery code at sign-in (Task 13). Without it a code that is not a TOTP code is a wrong code. */
  recover?: RecoverDeps;
  /** Whether an account is an admin or a steward (Task 12): such an account with no second factor is prompted to add one at every sign-in. */
  isPrivileged?: (handle: PersonHandle) => Promise<boolean>;
  /** Whether the account is an enabled admin, read live: Home offers "Administration" to it only. */
  isAdmin?: (handle: PersonHandle) => Promise<boolean>;
  cfg: Config;
  directory: Directory;
  sessions: Sessions;
  /**
   * The sign-in throttle (REQ-SEC-062): the guard, the key service check that comes first, and the trusted-proxy matcher. Absent only in tests of
   * slice 1 routes that build no key service; `buildApp` always supplies it when it has keys, and the server always has keys.
   */
  /** Shows unread notices once, right after the page session exists (Task 4). */
  notices?: Notices;
  /** Second-factor sign-in (Task 6). Both are present whenever the server has keys; absent in tests of slice 1 routes. */
  accounts?: AccountRecordStore;
  attempts?: SigninAttempts;
  clock?: { now(): Date };
  throttle?: { guard: Guard; keysServing: () => boolean; /** True until setup has made the first admin and its key (#100). */ setupPending?: () => boolean; isTrusted: (addr: string) => boolean };
  /** A line shown above the form. Only the test build sets it, to say that it is a test build. */
  notice?: string;
  /**
   * Lets the form sign in with no throttle, no sealed record and no epoch check. Only a test that builds the app without a key service or an audit log passes it
   * (the OAuth and MCP flow tests, which are not about sign-in); `bootstrap.ts` never does, and without it a server with no throttle answers 503 (fail closed).
   */
  unthrottled?: true;
  /** Bounds the password checks (item 7). The one gate `buildApp` makes, shared with the change page and the removal that sets a password (BP-42). */
  hashGate: Gate;
  /** The operator log: a fixed phrase and a failure class. */
  log?: (message: string) => void;
}

export function registerSignin(app: FastifyInstance, deps: SigninDeps): void {
  const { cfg, directory, sessions, notice, throttle, notices, accounts, attempts } = deps;
  const { hashGate } = deps;

  const clock = deps.clock ?? { now: () => new Date() };

  /** The test build's notice and, while setup is pending, the line that says so. */
  const noticeNow = (): string | undefined => [notice, throttle?.setupPending?.() ? SETUP_PENDING : undefined].filter((n) => n !== undefined).join(" ") || undefined;

  /**
   * The one way a session is issued after a password was verified (REQ-CRYPT-111 item 11, threat model AB66): on the issuing transaction the account is still
   * active (and not being erased), and its record, read under a share lock, still holds the epoch the password was verified at. Null is the answer of a
   * wrong password: a password changed, an account disabled or a record that cannot be opened since the check gives no session.
   */
  const issue = async <T>(tx: PoolClient, handle: PersonHandle, epoch: VerifiedEpoch, make: (record: PersonRecord) => Promise<T>): Promise<T | null> => {
    if (!accounts || epoch === null) return null;
    if (directory.credentialUnchanged && !(await directory.credentialUnchanged(handle, epoch, tx))) return null;
    const out = await issueAfterPassword(accounts, tx, handle, epoch, make);
    return out === "wrong" || out === "unavailable" ? null : out;
  };

  /** Sets the session cookie and goes on: through the notice page first when this session has unread notices. */
  async function finish(reply: FastifyReply, session: PageSession & { cookie: string }, returnTo: string): Promise<FastifyReply> {
    return reply.code(303).header("location", await establishSession(reply, session, returnTo, notices)).send();
  }

  humanRoute(app, { method: "GET", path: "/signin", session: "none" }, async (req, reply) => {
    const returnTo = returnToOf(req, cfg.publicBaseUrl);
    return sendHtml(reply, 200, signinPage(form(issueCsrf(reply), returnTo, undefined, noticeNow())));
  });

  // Where the browser goes after a refused passkey at sign-in (REQ-SEC-074 item 5, TC-AUTH-040 (f), (j)): the page of a wrong password, the same for an
  // unknown credential, another account's credential, a disabled account and a bad signature. The attempt was ended, and its cookie cleared, when the refusal was answered.
  humanRoute(app, { method: "GET", path: "/signin/refused", session: "none" }, async (req, reply) => {
    const q = req.query as Record<string, unknown>;
    const returnTo = returnToOf(req, cfg.publicBaseUrl);
    // No cookie is cleared here: the refusal cleared the attempt cookie when it was answered, and the response of this page sets what a wrong password's does.
    // After a refused passkey sign-in (slice 2d) only the line differs.
    return sendHtml(reply, 401, signinPage(form(issueCsrf(reply), returnTo, q["with"] === "passkey" ? PASSKEY_FAILED : FAILED, notice)));
  });

  humanRoute(app, { method: "POST", path: "/signin", session: "none" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const body = req.body as Record<string, unknown>;
    const returnTo = safeReturnTo(body["return_to"], cfg.publicBaseUrl);
    const rawUser = typeof body["username"] === "string" ? body["username"] : "";
    const rawPassword = typeof body["password"] === "string" ? body["password"] : "";
    // Over the cap, the form is treated as an empty one: no name is looked up, and the check that follows (the dummy one) works on nothing long.
    const oversize = nameTooLong(rawUser) || rawPassword.length > MAX_PASSWORD_LENGTH;
    const username = oversize ? "" : rawUser;
    const password = oversize ? "" : rawPassword;
    const failed = () => sendHtml(reply, 401, signinPage(form(issueCsrf(reply), returnTo, FAILED, notice)));
    let handle: PersonHandle | null;
    if (!throttle) {
      if (!deps.unthrottled) return sendHtml(reply, 503, unavailablePage());
      handle = username && password ? await directory.authenticate(username, password) : null;
    } else {
      // The key service is checked first, before any name is looked up: while it is not serving every request gets the one page (Cass PI3).
      if (!throttle.keysServing()) return sendHtml(reply, 503, throttle.setupPending?.() ? page("Sign in", html`<h1>Setup is pending</h1><p>${SETUP_PENDING}</p>`, { signin: true }) : unavailablePage());
      const source = throttle.guard.sourceKey(clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], throttle.isTrusted));
      // A source already over its limit is refused before it takes a place in the gate, and without the dummy hash: this tells it only about itself, and
      // a flood from one source then costs the server one read (fix round 3, item 3).
      if (await throttle.guard.sourceBlocked(source)) return failed();
      const account: AccountLookup | null = username ? await directory.lookupAccount(username) : null;
      const subject = throttle.guard.subjectFor(username, account?.handle ?? null);
      // A place for the work that follows (the reservation and the hash), at most a share of the gate per source. A request turned away has counted
      // nothing against the account or the source: the place is taken before the reservation.
      const slot = await hashGate.acquire(source);
      if (!slot) return sendHtml(reply.header("retry-after", "5"), 429, page("Sign in", html`<h1>Too many sign-in attempts</h1><p>Try again in a few seconds.</p>`, { signin: true }));
      let reservation: Awaited<ReturnType<typeof throttle.guard.reservePassword>>;
      let verified: VerifyResult;
      try {
        reservation = await throttle.guard.reservePassword(subject, source);
        if (!reservation.ok) {
          // Every refusal (a wait, a disabled password, a cap reservation, the shared overflow row, a source over its limit) does the reads of a name that
          // leads nowhere, with no handle (never the account's own record or key), and then the dummy hash, against nothing. It counts nothing (REQ-SEC-062
          // item 1), so it differs from a checked attempt with a wrong password on a name that leads nowhere only by the writes that count a failure, and from
          // one on a known name also by the opening of that name's record (the unwrap of its person key and the open of the sealed record). Whether a row
          // refuses is not a property of the name: the same history refuses a known and an unknown name in different states (the overflow row, a disable that
          // only a person row honours, a window that only an unknown name's row ends), so the work must not show it more than that (REQ-SEC-062 item 5, BP-49).
          // An outage answers as a checked attempt's does.
          if (directory.verifyAccount) {
            if ((await directory.verifyAccount(null, username, password)).kind === "unavailable") return sendHtml(reply, 503, unavailablePage());
          } else {
            await directory.verifyPassword(null, password);
          }
          return failed();
        }
        // The record is opened and the password checked inside the gate slot, as the hash is (REQ-CRYPT-111 item 5): a name that leads nowhere does the same
        // reads and the same hash on a dummy.
        verified = directory.verifyAccount ? await directory.verifyAccount(account?.handle ?? null, username, password) : { kind: "wrong" };
        // An entry that leads to a record of another name is an attempt on a name that leads to no account (REQ-CRYPT-111 item 3, #108): the account it
        // points at gets its count back and the typed name takes the failure. An outage is no failed attempt on any name.
        const mismatch = verified.kind === "wrong" && verified.mismatch === true;
        if (mismatch || verified.kind === "unavailable") await throttle.guard.passwordGiveBack(reservation);
        if (mismatch) {
          await throttle.guard.countNameFailure(username);
          // Never `passwordFailed`: should the give-back not have been written, this attempt must not disable that account's password at the cap.
          return failed();
        }
      } finally {
        slot();
      }
      if (verified.kind === "unavailable") return sendHtml(reply, 503, unavailablePage());
      if (verified.kind !== "ok" || !account || account.status !== "active") {
        // At the cap this commits the disable with its record; if it cannot, the attempt is answered as failed all the same (Task 3R).
        await throttle.guard.passwordFailed(reservation);
        return failed();
      }
      await throttle.guard.passwordSucceeded(reservation);
      const epoch = verified.epoch;
      // The record is opened only after a correct password (Cass PI3). An unreadable or unavailable record is an outage, never "no factor".
      let state: "none" | "factors" = "none";
      if (accounts) {
        const rec = await accounts.openRecord(account.handle);
        if (rec.kind === "unavailable" || rec.kind === "unreadable") return sendHtml(reply, 503, unavailablePage());
        if (rec.kind === "ok" && hasFactors(rec.record)) state = "factors";
      }
      // An account with a factor never gets a password-only session: where the attempts store is missing the answer is "unavailable" (Kai N1).
      if (state === "factors" && !attempts) return sendHtml(reply, 503, unavailablePage());
      if (state === "factors" && accounts && attempts) {
        const code = typeof body["code"] === "string" ? body["code"].trim() : "";
        if (code === "") {
          // The attempt is made under the person lock that a password change takes, after the epoch and the factor state are read again on that transaction
          // (BP-34, #248): a change that committed since the password was verified leaves no live attempt, and one that commits after ends it.
          const token = await accounts.withPersonShare(account.handle, (tx) =>
            issue(tx, account.handle, epoch, (record) => (hasFactors(record) ? attempts.create(account.handle, returnTo, epoch, tx) : Promise.resolve(null))),
          );
          if (!token) return failed();
          reply.setCookie(ATTEMPT_COOKIE, token, { ...COOKIE_OPTS, maxAge: ATTEMPT_LIFETIME_MS / 1000 });
          return sendHtml(reply, 200, page("Enter your code", codeForm(issueCsrf(reply)), { passkeyScript: true, signin: true }));
        }
        // A recovery code (16 Crockford characters, never a 6-digit code) goes the changeRecord way, never the `for share` path of a TOTP check (Cass R3).
        if (deps.recover && normaliseRecoveryCode(code) !== null) {
          const rec = await recoverSignin(deps.recover, account.handle, code, { verifiedEpoch: epoch, credentialUnchanged: (tx) => (directory.credentialUnchanged ? directory.credentialUnchanged(account.handle, epoch, tx) : Promise.resolve(true)) });
          if (rec.kind === "unavailable") return sendHtml(reply, 503, unavailablePage());
          if (rec.kind !== "ok") return failed();
          return recoveredPage(reply, rec);
        }
        // The code came with the password: it is checked only now, after the password was right, and counts only on the factor counter.
        const out = await throttle.guard.attemptTotp(account.handle, code, {
          accounts,
          sessions,
          verifiedEpoch: epoch,
          // A held factor (bound after a recovery, REQ-SEC-077 item 4) signs in but leaves the freshness window closed.
          onSuccess: async (tx, v) => {
            // The epoch and the status are checked again on the transaction that holds the person row (S1).
            return issue(tx, account.handle, epoch, () => sessions.createPageSession(account.handle, { ...(v.heldUntil ? {} : { secondFactorAt: clock.now() }), factorKind: "totp", passwordUnheld: !v.passwordHeld }, tx));
          },
        });
        if (out.kind === "unavailable") return sendHtml(reply, 503, unavailablePage());
        if (out.kind !== "ok") return failed();
        await throttle.guard.signinCompleted(subject);
        return finish(reply, out.value, returnTo);
      }
      if (accounts) {
        // The session of a password alone is made under the person lock that a factor removal and a password change take (S1): the hash and the status are
        // checked again, and the factor state is read, on that transaction, so a sign-in that verified a hash read before a change never gets a session.
        // A password shorter than 15 code points opens only a binding session, which ends after 10 minutes (REQ-SEC-063).
        const made = await accounts.withPersonShare(account.handle, async (tx) => {
          const out = await issue(tx, account.handle, epoch, async (record) => {
            if (hasFactors(record)) return "changed" as const;
            // The length is the record's flag, read here under the lock (REQ-SEC-063): a flag that is not set counts as shorter than 15.
            const session = await sessions.createPageSession(account.handle, record.passwordLong ? {} : { expiresAt: new Date(clock.now().getTime() + BINDING_SESSION_MS) }, tx);
            return { session, long: record.passwordLong };
          });
          return out ?? ("changed" as const);
        });
        if (made === "changed") return failed();
        const longEnough = made.long;
        await throttle.guard.signinCompleted(subject);
        if (!longEnough) {
          // A binding session goes only to the page that binds a factor: no return address, no notices page (neither is open to it; REQ-SEC-063).
          return reply.code(303).header("location", await establishSession(reply, made.session, "/account/factors", undefined)).send();
        }
        const prompt = deps.isPrivileged && (await deps.isPrivileged(account.handle));
        return finish(reply, made.session, prompt ? `/account/factors?prompt=1&return_to=${encodeURIComponent(returnTo)}` : returnTo);
      }
      await throttle.guard.signinCompleted(subject);
      handle = account.handle;
    }
    if (!handle) return failed();
    // issue-after-password: exempt. Reached only through `unthrottled`, which `bootstrap.ts` never sets (the OAuth and MCP flow tests, which are not about sign-in).
    const session = await sessions.createPageSession(handle, {});
    // An admin or a steward with no active second factor is asked to add one at every sign-in, and may skip it (REQ-SEC-017 item 3).
    const prompt = accounts && deps.isPrivileged && (await deps.isPrivileged(handle));
    return finish(reply, session, prompt ? `/account/factors?prompt=1&return_to=${encodeURIComponent(returnTo)}` : returnTo);
  });

  /** The second step: the attempt cookie (not a session) plus the code. */
  humanRoute(app, { method: "POST", path: "/signin/code", session: "none" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const code = typeof body["code"] === "string" ? body["code"] : "";
    // The answer to a wrong code is the answer to a wrong password, byte for byte: the sign-in form with the one failure line (REQ-SEC-062 item 5, TC-AUTH-030 (e),
    // TC-AUTH-042 (a)). It carries the return address of the attempt, as the form of a wrong password carries the one it was posted with.
    const failedStep = (returnTo = "/") => sendHtml(reply, 401, signinPage(form(issueCsrf(reply), returnTo, FAILED, notice)));
    if (!throttle || !accounts || !attempts) return failedStep();
    if (!throttle.keysServing()) return sendHtml(reply, 503, unavailablePage());
    const attempt = await attempts.find(req.cookies[ATTEMPT_COOKIE] ?? "");
    if (!attempt) return sendHtml(reply, 401, signinPage(form(issueCsrf(reply), "/", FAILED, notice)));
    // The account's enabled state is read again here: a disabled account never gets a session from an attempt made while it was enabled (Kai PN6).
    let facts;
    try {
      facts = await directory.facts(attempt.handle);
    } catch (e) {
      deps.log?.(`sign-in code step: directory unavailable: ${failureClass(e)}`);
      return sendHtml(reply, 503, unavailablePage());
    }
    if (facts.status !== "active") return failedStep(attempt.returnTo);
    if (deps.recover && normaliseRecoveryCode(code) !== null) {
      const rec = await recoverSignin(deps.recover, attempt.handle, code, { attemptId: attempt.id, verifiedEpoch: attempt.passwordEpoch });
      if (rec.kind === "unavailable") return sendHtml(reply, 503, unavailablePage());
      if (rec.kind !== "ok") return failedStep(attempt.returnTo);
      reply.clearCookie(ATTEMPT_COOKIE, { path: "/", secure: true });
      return recoveredPage(reply, rec);
    }
    const out = await throttle.guard.attemptTotp(attempt.handle, code, {
      accounts,
      sessions,
      verifiedEpoch: attempt.passwordEpoch,
      onSuccess: async (tx, v) => {
        if (!(await attempts.consume(tx, attempt.id))) return null;
        // An attempt made before epochs existed has none and answers as a wrong password.
        return issue(tx, attempt.handle, attempt.passwordEpoch, () => sessions.createPageSession(attempt.handle, { ...(v.heldUntil ? {} : { secondFactorAt: clock.now() }), factorKind: "totp", passwordUnheld: !v.passwordHeld }, tx));
      },
    });
    if (out.kind === "unavailable") return sendHtml(reply, 503, unavailablePage());
    if (out.kind !== "ok") return failedStep(attempt.returnTo);
    await throttle.guard.signinCompleted(throttle.guard.subjectFor("", attempt.handle));
    reply.clearCookie(ATTEMPT_COOKIE, { path: "/", secure: true });
    return finish(reply, out.value, attempt.returnTo);
  });

  humanRoute(app, { method: "POST", path: "/signout", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    // A binding or recovery session ends itself and nothing else (REQ-SEC-016, REQ-SEC-063): the account's other sessions and OAuth families stay live.
    // Any other sign-out ends every session of the account (#64). The ended page sessions' drafts go by their IDs.
    const cookie = req.cookies[SESSION_COOKIE] ?? "";
    const session = await sessions.getPageOrBindingSession(cookie);
    if (session && isBinding(session)) await sessions.revokeSession(session.id);
    else if (session) await sessions.revokeSessionsFor(session.handle);
    else {
      const recovery = await sessions.getRecoverySession(cookie);
      if (recovery) await sessions.revokeSession(recovery.id);
    }
    reply.clearCookie(SESSION_COOKIE, { path: "/", secure: true });
    rotateCsrf(reply);
    return reply.code(303).header("location", "/signin").send();
  });

  humanRoute(app, { method: "GET", path: "/", session: "page" }, async (req, reply) => {
    const session = await sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    // Another site's link to the queue ends here (REQ-WRT-029 item 7). The line says why, and nothing about what waits.
    const fromQueueLink = (req.query as Record<string, unknown>)["from"] === FROM_QUEUE_LINK;
    const queueLine = (rest: Html): Html => (fromQueueLink ? html`<p class="notice" role="note">The approval queue does not open from a link on another site.${rest}</p>\n` : html``);
    if (!session) {
      return sendHtml(reply, 200, page("Home", html`<h1 class="brand">${mark()}<span>Witan</span></h1>${queueLine(html` Sign in, then choose Approvals.`)}<p><a href="/signin">Sign in</a></p>`, { brand: "none" }));
    }
    const csrf = issueCsrf(reply);
    // The band (name, who sees which place, Sign out) is the same one every signed-in page wears, so it comes from the same place and carries this page's token.
    const shell = await shellFor(reply, session.handle, undefined, csrf);
    // The lists of a steward are offered to an admin or a steward only; the second factors to everyone who is signed in (final review U4); the way in to the
    // admin pages, first, for an enabled admin only (Uma I2). With a band, the body and the band use the one read of both (an admin demoted between two reads
    // must not be offered a place by one and refused it by the other); a Home built with no shell source reads them itself.
    const steward = shell ? shell.steward : deps.isPrivileged ? await deps.isPrivileged(session.handle) : false;
    const admin = shell ? shell.admin : deps.isAdmin ? await deps.isAdmin(session.handle) : false;
    return sendHtml(
      reply,
      200,
      page(
        "Home",
        html`<h1>Witan</h1>
${steward ? queueLine(html` <a href="/approvals">Open the approval queue</a>`) : ""}<p class="muted">You are signed in.</p>
<ul>
${admin ? html`<li><a href="/admin">Administration</a></li>
` : ""}${steward ? html`<li><a href="/approvals">Waiting for approval</a></li>
<li><a href="/declassifications">Requests to declassify</a></li>
` : ""}<li><a href="/account/factors">Second factors and recovery codes</a></li>
</ul>
${shell ? "" : signOutForm(csrf)}`,
        { shell },
      ),
    );
  });
}
