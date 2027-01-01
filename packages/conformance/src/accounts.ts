// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The harness side of the slice 2b account flows: sign in with a second factor, bind TOTP and passkeys through the real
// enrolment pages, step up, and keep what a person would keep (each TOTP secret, the recovery codes, the authenticator).
// Nothing here talks to a test seam: no test-only component binds, reads or seeds a factor (REQ-SEC-068 item 7, plan
// Kai PI18, Cass PI10). The secret comes from the `otpauth://` URI on the enrolment page, as an authenticator app would
// read it, and codes are computed against the server clock as the seam sets it (`serverNow`).
import { NotAllowedError, SoftwareAuthenticator, type AssertionJSON, type Bend, type RegistrationJSON } from "./authenticator.js";
import type { Link } from "./forms.js";
import { Browser, CONTRACT, Pg } from "./pages.js";
import { otpauthUris, parseOtpauth, stepOf, totpAt, STEP_SECONDS, type Otpauth } from "./totp.js";

/** What the harness holds for one person. */
export interface Holder {
  totp?: { secret: Buffer; uri: Otpauth; lastStep: number };
  /** The newest set shown, as shown. */
  recoveryCodes?: string[];
  authenticator?: SoftwareAuthenticator;
  /** The secret of a TOTP binding started and left unconfirmed. */
  pendingTotp?: Buffer;
  /** The browser that bound the TOTP factor and the page results it saw (the recovery codes were shown there once). */
  enrolment?: { browser: Browser; enrolled: Enrolled };
}

export interface SignInResult {
  /** The last page of the sign-in. */
  page: Pg;
  /** The browser after the attempt (cookies set by the server). */
  browser: Browser;
  /** The page after the password step asked for a code (a form with a `code` field). */
  askedForCode: boolean;
}

export interface Enrolled {
  secret: Buffer;
  uri: Otpauth;
  /** The page that showed the URI (the response of the start request). */
  startPage: Pg;
  /** The page after the confirming code. */
  confirmPage: Pg;
  /** The recovery codes the page showed, when it showed a set. */
  recoveryCodes: string[] | undefined;
}

/** Recovery codes: 10 distinct codes of 16 Crockford base32 characters (REQ-SEC-077; TC-AUTH-043 (a)). */
/** A recovery code as the page shows it: 16 Crockford base32 characters in four groups of four (REQ-SEC-077 item 2). */
export const RECOVERY_CODE = /\b[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){3}\b/g;
export const recoveryCodesIn = (text: string): string[] => [...new Set(text.toUpperCase().match(RECOVERY_CODE) ?? [])];

let sourceSeq = 0;
/** A client address no other browser of the run uses (198.18.0.0/15, the benchmarking range, outside every trusted proxy range). */
export const nextSource = (): string => {
  sourceSeq++;
  // The last part runs through 254 values before the third moves on: the two must use the same number, or an address comes back (one a case had blocked on purpose).
  return `198.${18 + (Math.floor(sourceSeq / 64770) % 2)}.${Math.floor(sourceSeq / 254) % 255}.${(sourceSeq % 254) + 1}`;
};

/** One passkey sign-in attempt (REQ-SEC-074 item 8): the browser it belongs to and the options the server issued for it (one challenge). */
export interface PasskeyAttempt {
  browser: Browser;
  optionsStatus: number;
  /** The options as the page script would receive them (`challenge`, `rpId`, an empty `allowCredentials`). */
  options: any; // eslint-disable-line @typescript-eslint/no-explicit-any
  text: string;
}
/** What one assertion posted at passkey sign-in got: the verify response, and whether the browser holds a page session afterwards. */
export interface PasskeyResult {
  status: number;
  text: string;
  refused: boolean;
  signedIn: boolean;
  optionsStatus: number;
}

export class AccountDriver {
  private readonly holders = new Map<string, Holder>();
  /** People whose last factor attempt through this driver was refused: the server holds them off for a wait (the test build's schedule ends at 8 s). */
  private readonly owes = new Set<string>();
  /** Whether `settle` also waits out a refused attempt. The cases that test the waits themselves switch it off. */
  waitsOut = true;
  /** Set by the adapter: the server's guard rows, appended to a sign-in failure. */
  diagnose: () => Promise<string> = async () => "";
  /** Set by the adapter: what the server holds against a person (the later of the password and factor waits, and the last TOTP step it accepted). */
  guardOf: (user: string) => Promise<{ waitUntil: number | null; lastStep: number | null }> = async () => ({ waitUntil: null, lastStep: null });
  private readonly usedRecovery = new Set<string>();
  constructor(
    readonly base: URL,
    /** The server clock as the seam last set it (the adapter tracks it). */
    readonly serverNow: () => Date,
    /** Moves the server clock forward by whole seconds through the seam. */
    private readonly advance: (seconds: number) => Promise<void>,
    readonly passwordOf: (user: string) => string,
    /** The origin the browser loads pages from: the server's public base URL origin (WebAuthn checks it, call 16 Q7). */
    readonly origin: string = base.origin,
  ) {}

  holder(user: string): Holder {
    let h = this.holders.get(user);
    if (!h) this.holders.set(user, (h = {}));
    return h;
  }
  hasFactor(user: string): boolean {
    const h = this.holders.get(user);
    return h?.totp !== undefined || (h?.authenticator?.credentials().length ?? 0) > 0;
  }
  forget(user: string): void {
    this.holders.delete(user);
  }
  /** A browser whose client address is `source` (several attempts from one source, TC-AUTH-040 (l)). */
  browserFrom(source: string): Browser {
    return new Browser(this.base, undefined, { "x-forwarded-for": source });
  }
  /**
   * A browser with a client address of its own, named in `X-Forwarded-For` (the run's deployment trusts the harness's connection as a proxy, REQ-SEC-062 item 6): every
   * wrong password the cases send would otherwise count against one source, and the per-source throttle would refuse every later sign-in of the run.
   */
  newBrowser(): Browser {
    return new Browser(this.base, undefined, { "x-forwarded-for": nextSource() });
  }

  // ---- codes -----------------------------------------------------------------------------------------------------

  /**
   * The code the person's authenticator app shows now. TOTP verification accepts a step only once, so a second code for
   * the same account in the same 30 seconds needs the server clock a step forward (Kai PN14): the driver moves it.
   * `k` shifts the code by whole steps (TC-AUTH-038 (a)); `reuse` presents a step already used (replay cases).
   */
  async code(user: string, o: { k?: number; reuse?: boolean } = {}): Promise<string> {
    const t = this.holder(user).totp;
    if (!t) throw new Error(`${user} has no TOTP secret to compute a code from`);
    if (o.reuse !== true) {
      // One jump, to the start of the first step the server has not accepted yet (a clock set back to real time can be hours behind).
      const behind = t.lastStep + 1 - (stepOf(this.serverNow()) + (o.k ?? 0));
      if (behind > 0) await this.advance(behind * STEP_SECONDS);
    }
    const step = stepOf(this.serverNow()) + (o.k ?? 0);
    t.lastStep = Math.max(t.lastStep, step);
    return totpAt(t.secret, this.serverNow(), o.k ?? 0);
  }
  /**
   * Moves the seam clock to the first step the server has not accepted from this person, BEFORE a flow starts. A jump in the middle of a sign-in or a
   * step-up would age the attempt token or the page session the flow holds (a clock set back to real time can leave the person hours behind).
   */
  async settle(user: string, o: { steps?: boolean } = {}): Promise<void> {
    if (this.waitsOut) {
      // Ask the server, not the harness's memory: another flow (a form posted by hand, an earlier case) may have left a wait or a used step.
      this.owes.delete(user);
      const g = await this.guardOf(user);
      const t0 = this.holder(user).totp;
      if (t0 && g.lastStep !== null) t0.lastStep = Math.max(t0.lastStep, g.lastStep);
      const now = this.serverNow().getTime();
      if (g.waitUntil !== null && g.waitUntil > now) await this.advance(Math.ceil((g.waitUntil - now) / 1000) + 1);
    }
    const t = this.holder(user).totp;
    if (!t || o.steps === false) return;
    const behind = t.lastStep + 1 - stepOf(this.serverNow());
    if (behind > 0) await this.advance(behind * STEP_SECONDS);
  }
  /**
   * The earliest server clock at which every factor this harness holds has a step the server has not accepted. The server accepts each step once and only
   * a step near its clock, so a clock set back below this makes every later code of that person refused: `setClock` never goes below it.
   */
  clockFloor(): Date {
    let step = 0;
    for (const h of this.holders.values()) if (h.totp) step = Math.max(step, h.totp.lastStep + 1);
    return new Date(step * STEP_SECONDS * 1000);
  }
  /** Forgets every TOTP step the harness has used (the server's own record is cleared by `resetTime`): the clock may go back to real time again. */
  forgetSteps(): void {
    for (const h of this.holders.values()) if (h.totp) h.totp.lastStep = -1;
    this.owes.clear();
  }
  /** Marks a step as used without computing a code (a case that computed one by hand). */
  noteStepUsed(user: string, step: number): void {
    const t = this.holder(user).totp;
    if (t) t.lastStep = Math.max(t.lastStep, step);
  }

  // ---- sign-in -----------------------------------------------------------------------------------------------------

  /**
   * POST /signin with the name and password, then, if the server asks for a code, the second step with `factor`: `totp`
   * (the default when the person has one), `recovery` (the first unused recovery code, or `code` as given), `none`, or
   * `typed` (`code` as given). `password` and `username` can be replaced (wrong passwords, another account name).
   */
  async signIn(user: string, o: { browser?: Browser; password?: string; username?: string; factor?: "totp" | "recovery" | "none" | "typed"; code?: string; headers?: Record<string, string> } = {}): Promise<SignInResult> {
    const b = o.browser ?? this.newBrowser();
    const opts = o.headers ? { headers: o.headers } : {};
    // The wait part is always settled; the clock moves to a fresh TOTP step only when this sign-in answers a code step.
    await this.settle(user, { steps: (o.factor ?? "totp") === "totp" });
    const form = await b.get("/signin", opts);
    let page = await b.submit(form, { field: "password" }, { username: o.username ?? user, password: o.password ?? this.passwordOf(user) }, [], opts);
    const askedForCode = page.hasForm({ field: CONTRACT.codeField });
    const factor = o.factor ?? (this.holder(user).totp ? "totp" : "none");
    if (askedForCode && factor !== "none") {
      let code: string;
      if (factor === "typed") code = o.code ?? "";
      else if (factor === "recovery") code = o.code ?? this.nextRecoveryCode(user);
      else code = o.code ?? (await this.code(user));
      page = await b.submit(page, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: code }, [], opts);
      if (factor === "typed" || page.status >= 400 || page.hasForm({ field: CONTRACT.codeField })) this.owes.add(user);
    }
    // A recovery code at sign-in starts the limited recovery session and shows the person's new set of codes, once, in this response (REQ-SEC-077).
    this.absorbRecoverySet(user, page);
    return { page, browser: b, askedForCode };
  }

  /** The first recovery code of the person's newest set that has not been used by this harness. */
  nextRecoveryCode(user: string): string {
    const c = this.holder(user).recoveryCodes?.find((x) => !this.usedRecovery.has(x));
    if (!c) throw new Error(`${user} has no unused recovery code left`);
    this.usedRecovery.add(c);
    return c;
  }

  /** Whether the browser holds a page session: the factors page answers 200 on its own URL and does not send the person to sign in. */
  async signedIn(b: Browser): Promise<boolean> {
    const p = await b.get("/account/factors");
    return p.status === 200 && !p.url.pathname.startsWith("/signin") && !p.hasForm({ field: "password" });
  }

  /** The response of a recovery sign-in shows the person's new set once: the harness keeps it (the old set is gone). Returns whether the page was one. */
  absorbRecoverySet(user: string, page: Pg): boolean {
    if (!/signed in to recover your account/i.test(page.text)) return false;
    const fresh = [...new Set(page.text.toUpperCase().match(RECOVERY_CODE) ?? [])];
    if (fresh.length > 0) this.holder(user).recoveryCodes = fresh;
    return true;
  }

  /**
   * The removal links of the factors page (or of a recovery page) for one kind of factor, or for every kind. Removing is two steps (final review U12): the link
   * opens a page that says what the removal does, and only the button of that page removes. The link text names the factor ("Remove passkey ...", "Remove authenticator app").
   */
  removalLinks(page: Pg, kind?: "passkey" | "totp"): Link[] {
    return page.links().filter((l) => /\/remove$/.test(l.href) && (kind === undefined || /passkey/i.test(l.text) === (kind === "passkey")));
  }

  /** The removal page of the first factor of the given kind the page lists (or undefined): the page whose form removes it. */
  async removalPage(b: Browser, page: Pg, kind?: "passkey" | "totp"): Promise<Pg | undefined> {
    const link = this.removalLinks(page, kind)[0];
    return link === undefined ? undefined : b.get(link.href);
  }

  /** Whether the browser holds a live recovery session: the recovery page answers 200 on its own URL (the session reaches only /recover). */
  async recoveryLive(b: Browser): Promise<boolean> {
    const p = await b.get("/recover");
    return p.status === 200 && p.url.pathname.startsWith("/recover") && !p.hasForm({ field: "password" });
  }

  /** A page session of the person: sign in with every factor the person has (the verification starts the freshness window). */
  async pageSession(user: string, o: { browser?: Browser } = {}): Promise<{ user: string; browser: Browser; page: Pg }> {
    const r = await this.signIn(user, o.browser ? { browser: o.browser } : {});
    if (!(await this.signedIn(r.browser))) throw new Error(`${user}: no page session after sign-in (${r.page.status}: ${r.page.text.slice(0, 200)}; the harness clock ${this.serverNow().toISOString()}, step ${stepOf(this.serverNow())}, last step used ${this.holder(user).totp?.lastStep ?? "none"}; ${await this.diagnose()})`);
    return { user, browser: r.browser, page: r.page };
  }

  // ---- binding -----------------------------------------------------------------------------------------------------

  /**
   * Binds a TOTP factor through the enrolment page: start, read the URI, confirm with the first code. Throws where the page
   * refuses; a case that expects a refusal drives the pages itself with `Browser` and `Pg`.
   */
  async enrolTotp(b: Browser, user: string, o: { base?: string } = {}): Promise<Enrolled> {
    const factors = await b.get(o.base ?? "/account/factors");
    const startPage = await b.submit(factors, { action: /totp\/start/ });
    const uris = otpauthUris(startPage.html);
    if (uris.length === 0) throw new Error(`${user}: the TOTP start page showed no otpauth URI (${startPage.status}: ${startPage.text.slice(0, 200)})`);
    const uri = parseOtpauth(uris[0] as string);
    this.holder(user).totp = { secret: uri.secret, uri, lastStep: this.holder(user).totp?.lastStep ?? -1 };
    const confirmPage = await b.submit(startPage, { action: /totp\/confirm/ }, { [CONTRACT.codeField]: await this.code(user) });
    const recoveryCodes = recoveryCodesIn(confirmPage.html);
    if (recoveryCodes.length === 10) this.holder(user).recoveryCodes = recoveryCodes;
    const enrolled: Enrolled = { secret: uri.secret, uri, startPage, confirmPage, recoveryCodes: recoveryCodes.length === 10 ? recoveryCodes : undefined };
    this.holder(user).enrolment = { browser: b, enrolled };
    return enrolled;
  }

  /** Starts a TOTP binding and leaves it unconfirmed; remembers the pending secret (TC-CRYPT-001 greps for it). */
  async startTotp(b: Browser, user: string): Promise<Pg> {
    const startPage = await b.submit(await b.get("/account/factors"), { action: /totp\/start/ });
    const uris = otpauthUris(startPage.html);
    if (uris.length > 0) this.holder(user).pendingTotp = parseOtpauth(uris[0] as string).secret;
    return startPage;
  }

  async csrfOf(b: Browser, path = "/account/factors"): Promise<string | undefined> {
    return (await b.get(path)).csrf();
  }

  /** The options of a ceremony, as the JSON the page script would receive. */
  async ceremonyOptions(b: Browser, purpose: "register" | "signin" | "stepup" | "passkey"): Promise<{ status: number; options: any; text: string }> { // eslint-disable-line @typescript-eslint/no-explicit-any
    const csrf = await this.csrfOf(b, purpose === "stepup" ? "/stepup" : purpose === "register" ? "/account/factors" : "/signin"); // passkey sign-in starts on the sign-in page
    const r = await b.postJson(CONTRACT.webauthnOptions, { purpose }, csrf);
    const j = r.json as { options?: unknown } | undefined;
    return { status: r.status, options: j && typeof j === "object" && "options" in j ? j.options : j, text: r.text };
  }

  /** Binds a passkey with the person's software authenticator (made on first use). */
  async enrolPasskey(b: Browser, user: string, bend: Bend = {}): Promise<{ registration: RegistrationJSON; status: number; text: string; userId: Buffer }> {
    const h = this.holder(user);
    h.authenticator ??= new SoftwareAuthenticator(this.origin);
    const { options, status, text } = await this.ceremonyOptions(b, "register");
    if (status !== 200) throw new Error(`${user}: registration options refused (${status}: ${text.slice(0, 200)})`);
    const registration = h.authenticator.register(options, bend);
    const csrf = await this.csrfOf(b);
    const r = await b.postJson(CONTRACT.webauthnVerify, { purpose: "register", response: registration }, csrf);
    return { registration, status: r.status, text: r.text, userId: Buffer.from(options.user.id as string, "base64url") };
  }

  // ---- the password page (REQ-SEC-081) -----------------------------------------------------------------------------

  /**
   * The page of REQ-SEC-081, `/account/password`: GET it (or use `page`), find its form by its action and its fields by name (`current...`, `new...`, and a repeat of
   * the new password if the page has one), and send it as a browser would. `extra` pairs are appended as sent by hand (a field naming another account, TC-AUTH-048 (g)).
   * `offered` is false when the page carries no such form (a refusal, or a session the page does not serve).
   */
  async changePassword(b: Browser, o: { current: string; next: string; page?: Pg; extra?: [string, string][]; headers?: Record<string, string> }): Promise<{ page: Pg; offered: boolean }> {
    const page = o.page ?? (await b.get("/account/password"));
    const form = page.forms().find((f) => /\/account\/password/.test(f.action || page.url.pathname) && f.fields.some(([n]) => /^new/i.test(n)));
    if (!form) return { page, offered: false };
    const nameOf = (re: RegExp, fallback: string): string => form.fields.find(([n]) => re.test(n))?.[0] ?? fallback;
    const overrides: Record<string, string> = { [nameOf(/^current/i, "current_password")]: o.current, [nameOf(/^new/i, "new_password")]: o.next };
    for (const [n] of form.fields) if (/(again|confirm|repeat)/i.test(n)) overrides[n] = o.next; // the retype of the new password (new_password_again)
    const out = await b.submitForm(page, form, overrides, o.extra ?? [], undefined, o.headers ? { headers: o.headers } : {});
    return { page: out, offered: true };
  }

  // ---- step-up -----------------------------------------------------------------------------------------------------

  async stepUpTotp(b: Browser, user: string, o: { code?: string; returnTo?: string } = {}): Promise<Pg> {
    // Only when the code is computed here: a caller that chose its code (computed at a moment it picked) must not have the clock moved under it.
    if (o.code === undefined) await this.settle(user);
    const page = await b.get(o.returnTo === undefined ? "/stepup" : `/stepup?return_to=${encodeURIComponent(o.returnTo)}`);
    const out = await b.submit(page, { field: CONTRACT.codeField }, { [CONTRACT.codeField]: o.code ?? (await this.code(user)) });
    // A code the caller chose (a wrong one, a recovery code, one of another step) may count as a failure whatever the page shows: let the next flow wait it out.
    if (o.code !== undefined || out.status >= 400 || out.hasForm({ field: CONTRACT.codeField })) this.owes.add(user);
    return out;
  }

  /**
   * A ceremony with every part chosen: the options come from `optionsBrowser` for `optionsPurpose`, the authenticator of `as` answers (a person other than the
   * session's owner for TC-AUTH-040 (f)), and the response is posted in `verifyBrowser` (default: the same browser) as `verifyPurpose` (default: the same purpose).
   * The signature, the options and the challenge are otherwise the server's own.
   */
  async ceremony(o: { optionsBrowser: Browser; as: string; optionsPurpose: "signin" | "stepup"; verifyBrowser?: Browser; verifyPurpose?: "signin" | "stepup"; bend?: Bend }): Promise<{ status: number; text: string; refused: boolean; optionsStatus: number }> {
    const holder = this.holder(o.as).authenticator;
    if (!holder) throw new Error(`${o.as} has no authenticator`);
    const { options, status, text } = await this.ceremonyOptions(o.optionsBrowser, o.optionsPurpose);
    if (status !== 200) return { status, text, refused: true, optionsStatus: status };
    let assertion: AssertionJSON;
    try {
      assertion = holder.assert({ challenge: options.challenge, rpId: options.rpId, allowCredentials: options.allowCredentials }, o.bend ?? {});
    } catch (e) {
      if (e instanceof NotAllowedError) return { status: 0, text: "authenticator refused", refused: true, optionsStatus: status };
      throw e;
    }
    const target = o.verifyBrowser ?? o.optionsBrowser;
    const purpose = o.verifyPurpose ?? o.optionsPurpose;
    const csrf = await this.csrfOf(target, purpose === "stepup" ? "/stepup" : "/signin");
    const r = await target.postJson(CONTRACT.webauthnVerify, { purpose, response: assertion }, csrf);
    return { status: r.status, text: r.text, refused: r.status >= 400, optionsStatus: status };
  }

  /**
   * Signs in with the correct password and then a passkey assertion in place of the code (TC-AUTH-042 (d), TC-AUTH-040 at sign-in): POST /signin, then on the second step
   * POST /webauthn/options and /webauthn/verify with purpose `signin`. The browser holds a session afterwards only if the server accepted it.
   */
  async signInPasskey(user: string, bend: Bend = {}, o: { browser?: Browser; password?: string } = {}): Promise<{ browser: Browser; refused: boolean; status: number; text: string }> {
    const b = o.browser ?? this.newBrowser();
    const form = await b.get("/signin");
    const page = await b.submit(form, { field: "password" }, { username: user, password: o.password ?? this.passwordOf(user) });
    if (!page.hasForm({ field: CONTRACT.codeField }) && !/webauthn|passkey/i.test(page.html)) return { browser: b, refused: true, status: page.status, text: "the password step did not reach a second step" };
    const r = await this.ceremony({ optionsBrowser: b, as: user, optionsPurpose: "signin", bend });
    return { browser: b, ...r };
  }

  // ---- passkey sign-in without a name (REQ-SEC-074 item 8) ------------------------------------------------------------------

  /**
   * Starts a passkey sign-in attempt: the sign-in page, then the options of purpose `passkey` (no account name, no password; the server issues one challenge for the
   * attempt, and the authenticator answers with a discoverable credential). The browser is `o.browser` (a source the case chose) or a new one.
   */
  async passkeyAttempt(o: { browser?: Browser } = {}): Promise<PasskeyAttempt> {
    const browser = o.browser ?? this.newBrowser();
    const { options, status, text } = await this.ceremonyOptions(browser, "passkey");
    return { browser, optionsStatus: status, options, text };
  }

  /**
   * Posts one assertion of `as` (a person whose authenticator the harness holds, or an authenticator) in the attempt. An assertion may fail and the same attempt go on
   * (TC-AUTH-040 (l) posts A of them): the options are not asked for again. The authenticator is given no `allowCredentials` (a discoverable credential), so with several
   * credentials `bend.credentialId` names the one that answers.
   */
  async passkeyAssert(attempt: PasskeyAttempt, o: { as: string | SoftwareAuthenticator; bend?: Bend }): Promise<PasskeyResult> {
    const authenticator = typeof o.as === "string" ? this.holder(o.as).authenticator : o.as;
    if (!authenticator) throw new Error(`${String(o.as)} has no authenticator`);
    if (attempt.optionsStatus !== 200) return { status: attempt.optionsStatus, text: attempt.text, refused: true, signedIn: false, optionsStatus: attempt.optionsStatus };
    let assertion: AssertionJSON;
    try {
      assertion = authenticator.assert({ challenge: attempt.options.challenge, rpId: attempt.options.rpId, allowCredentials: attempt.options.allowCredentials ?? [] }, o.bend ?? {});
    } catch (e) {
      if (e instanceof NotAllowedError) return { status: 0, text: "authenticator refused", refused: true, signedIn: false, optionsStatus: attempt.optionsStatus };
      throw e;
    }
    const csrf = await this.csrfOf(attempt.browser, "/signin");
    const r = await attempt.browser.postJson(CONTRACT.webauthnVerify, { purpose: "passkey", response: assertion }, csrf);
    const signedIn = r.status < 400 && (await this.signedIn(attempt.browser));
    return { status: r.status, text: r.text, refused: !signedIn, signedIn, optionsStatus: attempt.optionsStatus };
  }

  /** A whole passkey sign-in with one assertion: options, then the assertion (TC-AUTH-042 (d), TC-AUTH-040 (k)). Refused means no page session. */
  async signInWithPasskey(o: { as: string | SoftwareAuthenticator; bend?: Bend; browser?: Browser }): Promise<PasskeyResult & { browser: Browser; attempt: PasskeyAttempt }> {
    const attempt = await this.passkeyAttempt(o.browser ? { browser: o.browser } : {});
    const r = await this.passkeyAssert(attempt, o.bend ? { as: o.as, bend: o.bend } : { as: o.as });
    return { ...r, browser: attempt.browser, attempt };
  }

  /** A step-up with a passkey assertion. `bend` makes the malformed variants of TC-AUTH-040. */
  /** The passkey step-up; `returnTo` is sent as the page's `return_to` field, and `next` is the address the server answers to go on to. */
  async stepUpPasskey(b: Browser, user: string, bend: Bend = {}, o: { returnTo?: string } = {}): Promise<{ status: number; text: string; refused: boolean; next?: string }> {
    const a = this.holder(user).authenticator;
    if (!a) throw new Error(`${user} has no authenticator`);
    const { options, status, text } = await this.ceremonyOptions(b, "stepup");
    if (status !== 200) return { status, text, refused: true };
    let assertion: AssertionJSON;
    try {
      assertion = a.assert({ challenge: options.challenge, rpId: options.rpId, allowCredentials: options.allowCredentials }, bend);
    } catch (e) {
      if (e instanceof NotAllowedError) return { status: 0, text: "authenticator refused", refused: true };
      throw e;
    }
    const csrf = await this.csrfOf(b, "/stepup");
    const r = await b.postJson(CONTRACT.webauthnVerify, { purpose: "stepup", response: assertion, ...(o.returnTo !== undefined ? { return_to: o.returnTo } : {}) }, csrf);
    let next: string | undefined;
    try {
      const v = (JSON.parse(r.text) as { next?: unknown }).next;
      if (typeof v === "string") next = v;
    } catch {
      next = undefined;
    }
    return { status: r.status, text: r.text, refused: r.status >= 400, ...(next !== undefined ? { next } : {}) };
  }
}
