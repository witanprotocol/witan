// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import type { Pool } from "pg";
import type { Config } from "../config.js";
import cookie from "@fastify/cookie";
import formbody from "@fastify/formbody";
import type { Sessions } from "../auth/sessions.js";
import { KeyServiceUnavailable, type KeyService } from "../crypto/key-service.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import { systemClock, type Clock } from "../clock.js";
import { mountMcp } from "../mcp/endpoint.js";
import { ToolCallLimiter } from "../mcp/limits.js";
import { registerAuthorize } from "../oauth/authorize.js";
import type { CimdDeps } from "../oauth/cimd.js";
import { registerMetadata } from "../oauth/metadata.js";
import { createOAuthStore } from "../oauth/refresh.js";
import { registerToken } from "../oauth/token.js";
import { createTokenService, type TokenService } from "../oauth/tokens.js";
import { lazySigner, type Signer } from "../oauth/signer.js";
import { isDbUnavailable } from "../db/unavailable.js";
import type { Gate } from "../util/gate.js";
import type { Audit } from "../audit/index.js";
import { Guard } from "../accounts/guard.js";
import { Notices } from "../accounts/notices.js";
import { clientAddress, trustedMatcher } from "../accounts/source.js";
import type { ThrottleConfig } from "../accounts/waits.js";
import { notBuiltServices } from "../admin/api.js";
import { DraftStore } from "../admin/drafts.js";
import { buildAdminServices, type AdminServiceDeps } from "../admin/services.js";
import type { AdminStep as AdminStepName } from "../admin/commit.js";
import { createSetupPage } from "../accounts/setup-page.js";
import { registerAdmin } from "../web/admin/index.js";
import { registerAssets } from "../web/assets.js";
import { failurePage, notFoundPage } from "../web/layout.js";
import { HUMAN_PAGES } from "../web/pages.js";
import { registerApprovals } from "../web/approval.js";
import { registerBrain } from "../web/brain.js";
import { registerDeclassifications } from "../web/declassify.js";
import { registerDeletePage } from "../web/delete.js";
import { registerHidden } from "../web/hidden.js";
import { registerRestoreRequests } from "../web/restore-requests.js";
import { isPrivilegedAccount } from "../accounts/hold.js";
import { isOrgAdmin } from "../directory/admin.js";
import { listAccounts } from "../directory/list.js";
import { registerEnrol } from "../web/enrol.js";
import { registerRecover } from "../web/recover.js";
import { hashPassword } from "../directory/builtin.js";
import { readOrgName } from "../items/sealing.js";
import type { PasswordDeps } from "../accounts/password.js";
import { registerPassword } from "../web/password.js";
import { registerStepup } from "../web/stepup.js";
import { registerWebauthn } from "../web/webauthn-routes.js";
import { PasskeySignins } from "../accounts/passkey-signin.js";
import { SigninAttempts } from "../accounts/signin.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { registerNotices } from "../web/notices.js";
import { registerShellSource } from "../web/shell.js";
import { defaultHashGate, registerSignin } from "../web/signin.js";
import type { ToolDeps } from "../tools/shared.js";
import { registerHealth } from "./health.js";
import { requireOwnHost } from "./host.js";

type AdminStep = (name: AdminStepName) => Promise<void> | void;
type SetupStep = (name: "after_code_verified" | "in_locked_change") => Promise<void> | void;

export interface AppDeps {
  cfg: Config;
  pool: Pool;
  /** Absent in tests of slice 1 routes that need no keys. */
  keys?: KeyService;
  /** The keyring store: the admin page's account creation writes the person key and the lookup entry (slice 3 Task 7). */
  ring?: AdminServiceDeps["ring"];
  directory?: Directory;
  sessions?: Sessions;
  /** Source of "now" for expiry decisions; the test seam moves it. */
  clock?: Clock;
  tokens?: TokenService;
  /** The sealed signing key (Task 2). When neither this nor `tokens` is given, token routes answer 503 until a signer exists. */
  signer?: Signer;
  /** Overrides for the CIMD fetch (tests only). */
  cimd?: CimdDeps;
  /** The three tools. Without it /mcp serves an empty tool list (the slice 1 tests of the OAuth layer). */
  tools?: ToolDeps;
  /** The limit on tool calls, with the counts of the last run. Absent (tests): one built here from `cfg`, in memory only. */
  toolLimiter?: ToolCallLimiter;
  /** The sealed person records (Task 6): present whenever the server has keys. Without it a sign-in is password only (slice 1 route tests). */
  accounts?: AccountRecordStore;
  /** A guard to use instead of the one built from `keys` and `throttle`; only tests pass one (to hold a verification at a named point). */
  guard?: Guard;
  /** The audit append path, for the guard built here when none is given (the cap disable writes its record, Task 3R). Without a guard and without it, sign-in is not throttled. */
  audit?: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
  /** Sign-in throttle values. The server passes none (production configuration, `cfg.signin`); only the test entry point passes short values. */
  throttle?: ThrottleConfig;
  /** A line the sign-in page shows above the form (the test build says there that it is a test build). */
  notice?: string;
  /** Test only: sign-in without the throttle (see `SigninDeps.unthrottled`). The server entry point never sets it. */
  unthrottledSignin?: true;
  /** Test build only: the hold after the first binding, in milliseconds (default 24 hours). */
  firstBindingHoldMs?: number;
  /** The operational log (REQ-CRYPT-070): one content-free line per request. Absent in most tests. */
  log?: (msg: string) => void;
  /** Test build only: the named points of the admin actions and of the setup page (plan Task 23). The release entry point sets neither. */
  adminStep?: AdminStep;
  setupStep?: SetupStep;
  /** Bounds the password hashing of the sign-in page, the change page and the removal that sets a password (item 7, REQ-SEC-081 item 3). Default: `defaultHashGate()`; tests pass a small one. */
  hashGate?: Gate;
  /** Makes the stored form of a new password for the factor page (Task 12). Default: Argon2id; tests pass a cheap one. */
  hash?: (password: string) => Promise<string>;
}

export { isDbUnavailable };

export function buildApp(deps: AppDeps): FastifyInstance {
  const app = Fastify({ logger: false, trustProxy: false });
  // Fail closed: an unhandled error never leaks detail; a database outage is 503.
  // One line per request: method, the route's template (never the URL, its query or its parameters; a request that matched no route is `unmatched`), the
  // status and the time. The health probe is not logged, because compose and the platform poll it every few seconds.
  if (deps.log) {
    const { log } = deps;
    const started = new WeakMap<object, bigint>();
    app.addHook("onRequest", async (req) => {
      started.set(req, process.hrtime.bigint());
    });
    app.addHook("onResponse", async (req, reply) => {
      const route = req.routeOptions.url;
      if (route === "/healthz") return;
      const t0 = started.get(req);
      const ms = t0 === undefined ? 0 : Number((process.hrtime.bigint() - t0) / 1_000_000n);
      log(`request ${req.method} ${route ?? "unmatched"} ${String(reply.statusCode)} ${String(ms)}ms`);
    });
  }
  // Before every route and every other hook that reads the request: the one check of the host, for all of them.
  requireOwnHost(app, deps.cfg.publicBaseUrl, deps.log);
  // A request that matches no route: the page of every other 404, with the same security headers, and nothing of the request (the framework's own answer
  // names the path it was asked for).
  app.setNotFoundHandler((_req, reply) => notFoundPage(reply));
  app.setErrorHandler((err, req, reply) => {
    // The class of failure only: never the error's message, which can carry a statement, a value or a path.
    deps.log?.(`request failed: ${isDbUnavailable(err) ? "database unavailable" : err instanceof KeyServiceUnavailable ? "key service unavailable" : "unexpected error"}`);
    const unavailable = isDbUnavailable(err) || err instanceof KeyServiceUnavailable;
    const status = unavailable
      ? 503
      : (() => {
          const s = typeof (err as { statusCode?: unknown }).statusCode === "number" ? (err as { statusCode: number }).statusCode : 500;
          return s >= 400 && s < 500 ? s : 500;
        })();
    // A human page answers with a human page, the same status (final review Q2); the JSON routes keep their JSON.
    if (HUMAN_PAGES.has(`${req.method} ${req.routeOptions.url ?? ""}`)) return failurePage(reply, status, unavailable);
    return reply.code(status).send({ error: unavailable ? "unavailable" : status < 500 ? "bad_request" : "internal" });
  });
  registerHealth(app, deps.pool, deps.keys);
  if (deps.directory && deps.sessions) {
    // Narrowed here so the closures below need no non-null assertions.
    void app.register(cookie);
    void app.register(formbody);
    const { cfg, pool, directory, sessions } = deps;
    const clock = deps.clock ?? systemClock;
    const tokens = deps.tokens ?? createTokenService({ cfg, pool, clock, signer: deps.signer ?? lazySigner().signer });
    const store = createOAuthStore(pool, clock);
    // Sign-out and admin revocation end OAuth sessions too (REQ-SEC-016).
    sessions.addRevoker((handle, db) => store.revokeFamiliesFor(handle, db));
    // The admin input kept across a step-up goes with the page session that kept it (REQ-ADM-005, Kai M2).
    const drafts = new DraftStore(clock);
    sessions.addSessionRevoker((ids) => drafts.dropSessions(ids));
    const stopPruning = drafts.startPruning();
    app.addHook("onClose", async () => stopPruning());
    sessions.addRevoker(async (handle, db) => {
      // Outstanding authorization codes die with the sign-out (they are also bound to the page session).
      await db.query(
        `update oauth_codes set used_at = coalesce(used_at, $2)
          where person_id = (select id from persons where person_handle = $1)`,
        [handle, clock.now()],
      );
    });
    void app.register(async (scope) => {
      const signinThrottle = deps.keys ? { cfg: deps.throttle ?? cfg.signin, keys: deps.keys } : undefined;
      const guard = deps.guard ?? (signinThrottle && deps.audit ? new Guard({ pool, clock, keys: signinThrottle.keys, throttle: signinThrottle.cfg, audit: deps.audit, ...(deps.log ? { log: deps.log } : {}) }) : undefined);
      const throttle = signinThrottle && guard
        ? {
            guard,
            keysServing: () => signinThrottle.keys.serving(),
            setupPending: () => signinThrottle.keys.setupPending(),
            isTrusted: trustedMatcher(signinThrottle.cfg.trustedProxies),
          }
        : undefined;
      const notices = new Notices(pool, clock);
      registerAssets(scope);
      // The band of the signed-in pages (layout.ts): the name, and whether Approvals and Administration are offered.
      if (deps.accounts) registerShellSource(scope, { accounts: deps.accounts, isPrivileged: (h) => isPrivilegedAccount(pool, h), isAdmin: (h) => isOrgAdmin(pool, h), brain: Boolean(throttle && deps.tools && deps.audit) });
      const accountsForNotices = deps.accounts;
      registerNotices(scope, {
        cfg,
        sessions,
        notices,
        ...(accountsForNotices
          ? {
              admin: {
                isAdmin: (h: string) => isOrgAdmin(pool, h),
                nameOf: async (h: string) => {
                  const l = (await listAccounts({ pool, accounts: accountsForNotices }, h as PersonHandle))[0];
                  return !l || l.unreadable ? null : l.name;
                },
              },
            }
          : {}),
      });
      // One gate for every Argon2 hash of a password request (REQ-SEC-081 item 3, last sentence; BP-42): sign-in, the change page, the removal that sets a
      // password and the setup page (REQ-SEC-080 item 1).
      const hashGate = deps.hashGate ?? defaultHashGate();
      const adminServices =
        deps.keys && deps.ring && deps.accounts && deps.audit && guard
          ? buildAdminServices({ pool, audit: deps.audit, accounts: deps.accounts, ring: deps.ring, keys: deps.keys, clock, records: deps.accounts, totpDisabled: (h) => guard.totpDisabled(h), drafts, sessions, cfg, directory, ...(deps.notice ? { testBuild: true } : {}), ...(deps.adminStep ? { step: deps.adminStep } : {}), ...(deps.signer ? { signer: deps.signer } : {}) })
          : notBuiltServices();
      const setup =
        deps.keys && deps.accounts && deps.audit && throttle
          ? createSetupPage({
              keysServing: () => throttle.keysServing(),
              guard: throttle.guard,
              directory,
              accounts: deps.accounts,
              hashGate,
              hash: deps.hash ?? hashPassword,
              orgName: () => readOrgName(deps.keys as KeyService, pool),
              audit: deps.audit,
              clock,
              ...(deps.log ? { log: deps.log } : {}),
              ...(deps.setupStep ? { step: deps.setupStep } : {}),
            })
          : undefined;
      registerAdmin(scope, { cfg, sessions, clock, services: adminServices, ...(setup ? { setup } : {}), ...(throttle ? { isTrusted: throttle.isTrusted } : {}) });
      const attempts = new SigninAttempts(pool, clock);
      if (throttle && deps.accounts && deps.tools && deps.audit) registerApprovals(scope, { cfg, sessions, accounts: deps.accounts, guard: throttle.guard, clock, tools: deps.tools, audit: deps.audit, ...(deps.log ? { log: deps.log } : {}) });
      if (throttle && deps.accounts && deps.tools && deps.audit) registerBrain(scope, { sessions, clock, tools: deps.tools, publicBaseUrl: cfg.publicBaseUrl, ...(deps.log ? { log: deps.log } : {}) });
      if (throttle && deps.accounts && deps.tools && deps.audit) registerDeclassifications(scope, { cfg, sessions, accounts: deps.accounts, guard: throttle.guard, clock, tools: deps.tools, audit: deps.audit, ...(deps.log ? { log: deps.log } : {}) });
      if (throttle && deps.accounts && deps.tools && deps.audit) registerDeletePage(scope, { cfg, sessions, accounts: deps.accounts, guard: throttle.guard, clock, tools: deps.tools, audit: deps.audit, ...(deps.log ? { log: deps.log } : {}) });
      if (throttle && deps.accounts && deps.tools && deps.audit) registerHidden(scope, { cfg, sessions, accounts: deps.accounts, guard: throttle.guard, clock, tools: deps.tools, audit: deps.audit, ...(deps.log ? { log: deps.log } : {}) });
      if (throttle && deps.accounts && deps.tools && deps.audit) registerRestoreRequests(scope, { cfg, sessions, accounts: deps.accounts, guard: throttle.guard, clock, tools: deps.tools, audit: deps.audit, ...(deps.log ? { log: deps.log } : {}) });
      if (throttle && deps.accounts) registerStepup(scope, { cfg, sessions, guard: throttle.guard, accounts: deps.accounts, clock });
      const enrol = deps.accounts && deps.audit ? { store: deps.accounts, sessions, audit: deps.audit, clock, ...(deps.firstBindingHoldMs !== undefined ? { firstBindingHoldMs: deps.firstBindingHoldMs } : {}), ...(deps.keys ? { orgName: () => readOrgName(deps.keys as KeyService, pool) } : {}) } : undefined;
      if (throttle && deps.accounts) {
        // Slice 2d: passkey sign-in with no account name needs the key service's state and the owners of its challenges.
        const passkey = deps.keys ? { passkeySignins: new PasskeySignins(pool, clock), keys: deps.keys } : {};
        registerWebauthn(scope, { cfg, pool, directory, sessions, guard: throttle.guard, accounts: deps.accounts, attempts, notices, clock, isTrusted: throttle.isTrusted, ...passkey, ...(enrol ? { enrol } : {}), ...(deps.log ? { log: deps.log } : {}) });
      }
      // The checks of a password change (REQ-SEC-081): the current password is checked on the sign-in counter, inside the sign-in's hash bound. The change page
      // and the removal of a last factor that sets a new password (REQ-SEC-076 item 3) share them. One gate for all three, built here whatever the caller
      // passes, so every Argon2 hash of a password request takes a place in the same bound (REQ-SEC-081 item 3, last sentence; BP-42).
      const passwordDeps: PasswordDeps | undefined = throttle && enrol && deps.accounts
        ? {
            enrol,
            pool,
            guard: throttle.guard,
            verify: (h, p) => directory.verifyPassword(h, p),
            hash: deps.hash ?? hashPassword,
            slot: (source: string) => hashGate.acquire(source),
          }
        : undefined;
      const sourceOf = throttle ? (req: FastifyRequest): string => throttle.guard.sourceKey(clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], throttle.isTrusted)) : undefined;
      if (enrol && deps.accounts) registerEnrol(scope, { cfg, pool, sessions, accounts: deps.accounts, enrol, ...(passwordDeps && sourceOf ? { removal: { password: passwordDeps, sourceOf } } : {}), ...(throttle ? { totpDisabled: (h) => throttle.guard.totpDisabled(h) } : {}) });
      // The holder changes their own password (REQ-SEC-081): needs the guard, the sealed records and the audit log.
      if (throttle && passwordDeps) registerPassword(scope, { sessions, guard: throttle.guard, isTrusted: throttle.isTrusted, password: passwordDeps });
      if (enrol && deps.accounts) registerRecover(scope, { cfg, pool, sessions, accounts: deps.accounts, enrol, clock, ...(throttle ? { totpDisabled: (h) => throttle.guard.totpDisabled(h) } : {}) });
      const recover = throttle && enrol && deps.accounts ? { store: deps.accounts, guard: throttle.guard, sessions, attempts, audit: enrol.audit, clock } : undefined;
      registerSignin(scope, { cfg, directory, sessions, notices, clock, ...(recover ? { recover } : {}), isPrivileged: (h) => isPrivilegedAccount(pool, h), isAdmin: (h) => isOrgAdmin(pool, h), ...(deps.log ? { log: deps.log } : {}), hashGate, ...(deps.accounts ? { accounts: deps.accounts, attempts } : {}), ...(throttle ? { throttle } : {}), ...(deps.notice ? { notice: deps.notice } : {}), ...(deps.unthrottledSignin ? { unthrottled: true as const } : {}) });
      registerMetadata(scope, cfg, tokens);
      registerAuthorize(scope, { cfg, pool, clock, sessions, notices, ...(deps.accounts ? { accounts: deps.accounts } : {}), ...(deps.cimd ? { cimd: deps.cimd } : {}) , ...(deps.audit ? { audit: deps.audit } : {}) });
      registerToken(scope, { cfg, pool, clock, directory, tokens, store, ...(deps.cimd ? { cimd: deps.cimd } : {}), ...(deps.audit ? { audit: deps.audit } : {}) });
      mountMcp(scope, { cfg, tokens, directory, store, limiter: deps.toolLimiter ?? new ToolCallLimiter({ clock, limits: cfg.toolLimits }), ...(deps.tools ? { tools: deps.tools } : {}) });
    });
  }
  return app;
}
