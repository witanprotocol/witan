// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { sweepOrphanEntries } from "./directory/entry-sweep.js";
import { configureBlocklist } from "./accounts/blocklist.js";
import { sweepChallenges } from "./accounts/webauthn.js";
import { sweepForms } from "./admin/forms.js";
import { closeAlerts, expireAlerts } from "./alerts/raise.js";
import { PasskeySignins } from "./accounts/passkey-signin.js";
import { failureClass } from "./authz/context.js";
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import { createAudit, type Audit } from "./audit/append.js";
import type { AuditHooks } from "./audit/hooks.js";
import { createGate, type AuditGate } from "./audit/gate.js";
import { auditTick, recheckAudit } from "./audit/recheck.js";
import { ownerUrls, refuseOrdinaryOwner } from "./db/owner-role.js";
import { startServingLock } from "./audit/serving-lock.js";
import { createInProgress, type InProgress } from "./audit/in-progress.js";
import { createResumeLoop } from "./audit/resume-loop.js";
import { createScheduledVerifier, type ScheduledVerifier } from "./audit/scheduled-verify.js";
import { createSessions, type Sessions } from "./auth/sessions.js";
import type { Clock } from "./clock.js";
import { loadConfig, type Config, type ToolLimits } from "./config.js";
import { StartupRefusal, refuseDebugOptions, unlockKeys, type KeyService } from "./crypto/key-service.js";
import { runItemMigrations, runKeyringMigrations } from "./db/migrate.js";
import { createPool, createTransitionPool, serverSupportsTransactionTimeout } from "./db/pool.js";
import { indexerConfig, provisionAppRole, provisionIndexerRoles, runtimeConfig } from "./db/roles.js";
import { ErasureCopy } from "./keyring/erasure-copy.js";
import { createKeyringOwner, createKeyringStore, FINISH_RESTORE } from "./keyring/store.js";
import { guardedSweep, SWEEP_INTERVAL_MS } from "./items/wrap-sweep.js";

/** How often a server still waiting for setup looks for the org key (final review Q1). */
const PICKUP_INTERVAL_MS = 2000;
import { createReadAuditSink, PeriodKeyUnusable, startReadAuditMaintenance, type ServingReadAuditSink } from "./items/read-audit.js";
import { readLogStartup, startReadLogMaintenance, writesPausedUntil, type PauseHooks } from "./items/read-log.js";
import { createSigner, lazySigner, type Signer } from "./oauth/signer.js";
import { BuiltinDirectory } from "./directory/builtin.js";
import { withErasureBlock } from "./directory/erasure-block.js";
import { LocalKeyProvider } from "./crypto/local-provider.js";
import type { KeyProvider } from "./crypto/provider.js";
import type { Directory } from "./directory/types.js";
import { Guard, type GuardStep } from "./accounts/guard.js";
import { AccountRecordStore, type StoreStep } from "./accounts/store.js";
import { eraseResumer } from "./items/erase.js";
import { makeIntegrityReporter } from "./items/integrity.js";
import type { ThrottleConfig } from "./accounts/waits.js";
import type { AdminStep } from "./admin/commit.js";
import { buildApp } from "./http/app.js";
import { ToolCallLimiter } from "./mcp/limits.js";
import type { CimdDeps } from "./oauth/cimd.js";
import type { Embedder } from "./search/embedder.js";
import { createEmbedder } from "./search/embedder-factory.js";
import { createProjection, type Projection } from "./search/projection.js";
import { SearchQueue } from "./search/queue.js";
import type { ToolDeps } from "./tools/shared.js";
import { checkBeforeMigrations, directoryGate } from "./upgrade/gate.js";

export interface Server {
  cfg: Config;
  pool: Pool;
  /** The pool of version transitions: the app role, like `pool`. Exposed so a test can check the role it runs as. */
  transitionPool: Pool;
  app: FastifyInstance;
  sessions: Sessions;
  keys: KeyService;
  signer: Signer;
  projection: Projection | null;
  embedder: Embedder;
  /** The audit append path (the `withAuditedTx` of 2b tasks takes it) and the start gate. */
  audit: Audit;
  gate: AuditGate;
  /** The server's own chain verification (REQ-AUD-043): at startup, at the key pickup and every 24 hours. */
  verifier: ScheduledVerifier;
  /** The actions that must be completed once begun (REQ-AUD-020 item 5): slice 5 registers its resumers here. */
  inProgress: InProgress;
  readAudit: ServingReadAuditSink;
  toolLimiter: ToolCallLimiter;
}

/** Nothing starts on a backup that was put back in part (REQ-CRYPT-062). */
async function refuseOpenRestore(cfg: Config): Promise<void> {
  const ring = await createKeyringOwner(cfg).catch((e: unknown) => {
    if ((e as { code?: string }).code === "3D000") return null; // no keyring yet
    throw e;
  });
  const open = await ring
    ?.restoreOpen()
    .catch((e: unknown) => {
      if ((e as { code?: string }).code === "3D000") return null;
      throw e;
    })
    .finally(() => ring.close());
  if (open) {
    throw new StartupRefusal("restore_open", `witan: cannot start. A backup was put back at ${open.at.toISOString()}, and that is not finished.\nFinish it with the server stopped, in the service backup: ${FINISH_RESTORE}`);
  }
}

/**
 * Startup order (Task 1): config, debug-option refusal, owner-role check, item-store migrations, keyring migrations, unlock keys, then
 * the app. Task 3 adds `readlog.purge()` after the item-store migrations; later tasks add the signing key and projection check.
 * Throws a `StartupRefusal` for any failed key-state check; the entry point exits non-zero before listening.
 */
export async function createServer(
  env: NodeJS.ProcessEnv,
  clock: Clock,
  extra: {
    cimd?: CimdDeps;
    log?: (m: string) => void;
    pauseHooks?: PauseHooks;
    embedder?: Embedder;
    wrapPdp?: ToolDeps["context"]["wrapPdp"];
    /** The named points of a version transition, for the test build's fault seam (Task 16). Never set by the release entry point. */
    transitionStep?: NonNullable<ToolDeps["transition"]>["step"];
    /** The named point of a read between its rows and their wraps, for the test build's fault seam (`read_before_wrap_lookup`). Never set by the release entry point. */
    readStep?: ToolDeps["readStep"];
    /** The named point inside a verified factor check, for the test build's fault seam (`after_factor_verified`). Never set by the release entry point. */
    guardStep?: (name: GuardStep) => Promise<void> | void;
    /** Test build only: wraps the account record store the routes read through (decision #287's fault). The release entry point passes none. */
    wrapAccounts?: (a: AccountRecordStore) => AccountRecordStore;
    /** The test build's fault injection (Task 9): each wraps one collaborator. The release entry point passes none of them. */
    wrapDirectory?: (d: Directory) => Directory;
    wrapEmbedder?: (e: Embedder) => Embedder;
    wrapProvider?: (p: KeyProvider) => KeyProvider;
    /** Test build only: called after each account the one-time directory upgrade seals; it may throw to stop the start. */
    upgradeFault?: (sealedInThisRun: number) => void | Promise<void>;
    /** Test build only: called at the named points of the admin actions and of the setup page (plan Task 23). */
    adminStep?: (name: AdminStep) => Promise<void> | void;
    setupStep?: (name: "after_code_verified" | "in_locked_change") => Promise<void> | void;
    /** Test build only: called at the named points of the account record store (see `StoreStep`). */
    accountStep?: (name: StoreStep) => Promise<void> | void;
    /** Test build only: called after the upgrade's cutover commits and before its storage rewrite. */
    upgradeAfterCutover?: () => void | Promise<void>;
    /** Test build only: runs once the start-time credential entry step has started (slice 2d); it may throw `KeyServiceUnavailable`. */
    credentialBackfillFault?: () => void;
    wrapHealth?: <H extends { projection?: () => boolean | Promise<boolean> }>(h: H) => H;
    /** The sign-in page's line saying this is a test build. */
    notice?: string;
    /** Sign-in throttle values: only the test entry point passes any (short waits). The release entry point builds from `cfg.signin` alone. */
    throttle?: ThrottleConfig;
    /** Tool call limits: only the test entry point passes any (high ones, which a case lowers). The release entry point builds from `cfg.toolLimits` alone. */
    toolLimits?: ToolLimits;
    /** Test build only: the hold after the first binding, in milliseconds. */
    firstBindingHoldMs?: number;
    /** Registers the resumers of actions in progress before the startup resume runs (slice 5 passes its own; the startup test passes a synthetic one). */
    registerResumers?: (inProgress: InProgress) => void;
    /** The test build's pause points and faults of the append path. The release entry point passes none. */
    auditHooks?: AuditHooks;
  } = {},
): Promise<Server> {
  const cfg = loadConfig(env);
  // The password blocklist (REQ-SEC-064) is read once, here: an operator file that cannot be read stops the start rather than weakening the list.
  configureBlocklist(cfg.passwordBlocklistFile);
  refuseDebugOptions(env, process.execArgv);
  await refuseOrdinaryOwner(ownerUrls(cfg));
  // Before any migration: a refused start changes nothing.
  await refuseOpenRestore(cfg);
  // An earlier release's directory (plaintext names and hashes, no sealed marker): the checks that write nothing run before any migration of this release, so a
  // refused upgrade has changed neither store, schema included (REQ-CRYPT-129, Cass I2).
  await checkBeforeMigrations({
    cfg,
    clock,
    log: extra.log ?? (() => undefined),
    unlock: () =>
      unlockKeys(cfg, clock, {
        ...(extra.log ? { log: extra.log } : {}),
        ...(extra.wrapProvider ? { provider: extra.wrapProvider(new LocalKeyProvider(cfg.kekFile, (m) => (extra.log ?? (() => undefined))(m))) } : {}),
      }),
  });
  await runItemMigrations(cfg, { log: extra.log ?? (() => undefined) });
  // Before any key check: a server that then refuses to start has still removed the read log partitions that expired (REQ-CRYPT-118 item 3).
  await readLogStartup(cfg, clock, extra.log ?? (() => undefined), extra.pauseHooks ?? {});
  await runKeyringMigrations(cfg);
  if (cfg.appDbPassword === undefined) {
    throw new StartupRefusal(
      "app_role",
      "witan: cannot start. WITAN_APP_DB_PASSWORD is not set.\nThe server runs as the witan_app database role, under row-level security, and never as the owner role in DATABASE_URL. Set a password of at least 8 characters.",
    );
  }
  await provisionAppRole(cfg);
  // The projection rebuild roles get their login too (a no-op without WITAN_INDEXER_DB_PASSWORD, in which case no rebuild can run).
  await provisionIndexerRoles(cfg);
  // Everything from here on runs as the app role: the key service's and the signing key's keyring connections, and the request pool. The owner
  // connections of the startup checks are closed inside unlockKeys before it returns.
  const runtime = runtimeConfig(cfg);
  // From here on this process is a running server for `witan restore`: one shared advisory lock for its life (BP-27 call 26).
  const servingLock = await startServingLock({ connectionString: runtime.databaseUrl, log: extra.log ?? (() => undefined) });
  // No restore can begin any more. One that held the lock until now can have stopped half way.
  await refuseOpenRestore(cfg).catch(async (e: unknown) => {
    await servingLock.close();
    throw e;
  });
  const keys = await unlockKeys(cfg, clock, {
    ...(extra.log ? { log: extra.log } : {}),
    ...(extra.wrapProvider ? { provider: extra.wrapProvider(new LocalKeyProvider(cfg.kekFile, (m) => (extra.log ?? (() => undefined))(m))) } : {}),
  });
  // The sealed directory (REQ-CRYPT-129): an earlier release's accounts and group names are sealed here, before the first request is served.
  await directoryGate({ cfg, clock, log: extra.log ?? (() => undefined), keys, ...(extra.upgradeFault ? { afterAccount: extra.upgradeFault } : {}), ...(extra.upgradeAfterCutover ? { afterCutover: extra.upgradeAfterCutover } : {}), ...(extra.credentialBackfillFault ? { credentialBackfillFault: extra.credentialBackfillFault } : {}) });
  const pool = createPool(runtime);
  const sessions = createSessions(pool, clock);
  // The signing key is created or loaded as soon as the keys are unlocked: now, or at pickup once setup has run (Task 1 pickup).
  const ring = createKeyringStore(runtime);
  const lazy = lazySigner();
  const startSigner = async (): Promise<void> => {
    lazy.set(
      await createSigner({
        keys,
        ring,
        clock,
        log: extra.log ?? (() => undefined),
        legacyDestroyedCount: async () => {
          const { rows } = await pool.query<{ destroyed_count: number }>("select destroyed_count from signing_key_upgrade_note");
          return rows[0]?.destroyed_count ?? 0;
        },
      }),
    );
  };
  if (keys.serving()) await startSigner();
  keys.onReady(startSigner);
  // A retired signing key verifies for 20 minutes after its rotation and is then destroyed with its private part (REQ-SEC-065 item 2): the signer
  // already stops trusting it at that time; this destroys the row and writes the `signing_key_destroyed` key log entry within a minute of it.
  const signingKeyTimer = setInterval(() => {
    void ring.destroyExpiredSigningKeys(clock.now()).catch((e: unknown) => extra.log?.(`signing key expiry failed: ${failureClass(e)}`));
  }, 60_000);
  signingKeyTimer.unref();
  // The audit log (BP-27): the head pool is one connection used only by the holder of the audit lock; the start gate only reads and creates nothing.
  // It is evaluated before the server listens, again when the key service picks up a key that setup created, and every hour.
  const log0 = extra.log ?? (() => undefined);
  const headPool = createPool(runtime, { max: 1 });
  // The integrity alert of a failed append is written on its own connection: the action's client holds the audit lock and a pool slot while the alert
  // is written, so a second client of the same pool could wait for a slot the first one holds (fix round 1 item 5).
  const alertPool = createPool(runtime, { max: 1 });
  const gate = createGate({ keys, ring, pool, clock, log: log0 });
  const audit = createAudit({ keys, ring, headPool, alerts: alertPool, clock, log: log0, gate, servingLock, ...(extra.auditHooks ? { hooks: extra.auditHooks } : {}) });
  const verifier = createScheduledVerifier({ keys, ring, pool, clock, log: log0 });
  // The gate's check is the only thing that clears a sticking integrity failure of the append path (fix round 1 item 2).
  const recheck = async (): Promise<void> => void (await recheckAudit({ gate, audit }));
  await recheck();
  // The erasure log as a file outside the database (REQ-CRYPT-132): brought up to date after each erased key, at the start, when setup has made the keys, and every
  // hour. Nothing waits for it.
  const erasureCopy = new ErasureCopy({ dir: cfg.erasureLogDir, ring, keys, alerts: { pool, clock }, log: log0 });
  ring.onErased = () => void erasureCopy.run();
  void erasureCopy.run();
  keys.onReady(() => void erasureCopy.run());
  // Actions in progress (REQ-AUD-020 item 5): every one is resumed from its first unfinished step before the first request is served, again when the
  // key service picks up a key, and every hour while it serves. The resumers are registered here, before the
  // first call; each is idempotent, and one that fails keeps its row for the next try. There is none for `person.erase` yet.
  const inProgress = createInProgress({ pool, log: log0 });
  inProgress.registerResumer("version.delete", eraseResumer({ pool, ring, clock, keys, report: makeIntegrityReporter({ pool, ring, clock }), log: log0 }));
  extra.registerResumers?.(inProgress);
  const resume = createResumeLoop({ inProgress, keys, clock, log: log0 });
  await resume.startup();
  // The verification of the whole chain runs in the background at every startup (REQ-AUD-043); it never delays listening and never throws.
  void verifier.run();
  keys.onReady(async () => {
    await recheck();
    void verifier.run();
    void resume.run();
  });
  const gateTimer = setInterval(
    () => void auditTick({ gate, audit }).then(() => verifier.maybeRun()).then(() => resume.maybeRun()).catch(() => undefined),
    3_600_000,
  );
  gateTimer.unref();
  // The search projection is rebuilt on its own database roles (REQ-CRYPT-126). Without WITAN_INDEXER_DB_PASSWORD no rebuild can run and search stays
  // unavailable. The embedder is the configured provider (local by default); one that cannot load makes `brain_remember` and `brain_search` `unavailable`.
  const log = extra.log ?? (() => undefined);
  // Behind a reverse proxy every client looks like one address unless the proxy is trusted: the per-source limit then counts all users together, and one
  // person's failures lock everyone out. With no proxy in front, an empty list is right. The setup text and the compose file say more (Task 18).
  if (cfg.signin.trustedProxies.length === 0) {
    log("sign-in: WITAN_TRUSTED_PROXIES is empty, so the client address is the connection's own and X-Forwarded-For is ignored. Behind a reverse proxy every client then shares one address and one source limit; set it to the proxy's address or range");
  }
  // A new install has no account and no org key yet: say what to run, once, so the operator is not left with a sign-in page that only fails (#100).
  if (keys.setupPending()) {
    log("setup is pending: no account exists yet. Create the first admin with `witan setup --admin <name>` (password on standard input); with the compose file: docker compose -f deploy/compose/compose.yaml exec -T witan witan setup --admin <name>");
  }
  const baseEmbedder = extra.embedder ?? createEmbedder(cfg.embedder, log);
  const embedder = extra.wrapEmbedder ? extra.wrapEmbedder(baseEmbedder) : baseEmbedder;
  const icfg = indexerConfig(cfg);
  const indexerPool = icfg ? createPool(icfg) : null;
  const indexerRing = icfg ? createKeyringStore(icfg) : null;
  const projection = indexerPool && indexerRing ? createProjection({ indexer: indexerPool, app: pool, keys, ring: indexerRing, embedder, clock }) : null;
  // Every Directory is wrapped by the erasure sign-in block (REQ-CRYPT-053): the one place that makes a person being erased read as disabled.
  const accounts = new AccountRecordStore({ pool, keys, ring, clock, report: makeIntegrityReporter({ pool, ring, clock }), ...(extra.log ? { log: extra.log } : {}), ...(extra.accountStep ? { step: extra.accountStep } : {}) });
  const directory = withErasureBlock(new BuiltinDirectory(pool, { keys, ring, accounts }), pool);
  const health = { embedder: async () => (embedder.healthy ? embedder.healthy() : true), projection: async () => (projection ? projection.healthy() : false) };
  // The transition connection is the app role's, on its own pool (REQ-CRYPT-032): a version changes state only through it, under row-level security.
  const serverTimeout = await serverSupportsTransactionTimeout(cfg.databaseUrl);
  if (!serverTimeout) {
    extra.log?.("transitions: this PostgreSQL is older than 17 and has no transaction_timeout; only the elapsed-time check bounds a version transition, so a stalled one holds its row lock until the statement and idle limits end it");
  }
  const transitionPool = createTransitionPool(runtime, { serverTimeout });
  // The change check of a read (REQ-CRYPT-032 item 3) has two connections of its own: a read never waits on the pool it already holds a connection of (Cass R3-1).
  const changePool = createPool(runtime, { max: 2, connectionTimeoutMs: 1000, statementTimeoutMs: 2000 });
  const readAudit = createReadAuditSink({ pool, ring, keys, clock, onFailure: (e) => log(`read audit: a record could not be written: ${e instanceof PeriodKeyUnusable ? "period_key" : failureClass(e)}`) });
  const tools: ToolDeps = {
    changePool,
    accounts,
    audit,
    ...(extra.readStep ? { readStep: extra.readStep } : {}),
    transition: { pool: transitionPool, bounds: cfg.transition, report: makeIntegrityReporter({ pool, ring, clock }), ...(extra.transitionStep ? { step: extra.transitionStep } : {}) },
    context: {
      pool,
      // Sign-in keeps the real directory; only the tools' request context reads through the test build's wrapper.
      directory: extra.wrapDirectory ? extra.wrapDirectory(directory) : directory,
      keys,
      clock,
      readAudit,
      health: extra.wrapHealth ? extra.wrapHealth(health) : health,
      ...(extra.wrapPdp ? { wrapPdp: extra.wrapPdp } : {}),
    },
    keys,
    ring,
    clock,
    embedder,
    searches: new SearchQueue(),
    labels: cfg.labels,
    publicOrigin: cfg.publicBaseUrl.origin,
    ...(projection ? { rebuild: () => projection.ensure() } : {}),
    alarm: (a) => log(`tools: a version was filtered in and then denied (${a.kind}) ${a.versionId}`),
    log,
  };
  const guard = new Guard({ pool, clock, keys, throttle: extra.throttle ?? cfg.signin, audit, ...(extra.log ? { log: extra.log } : {}), ...(extra.guardStep ? { step: extra.guardStep } : {}) });
  const toolLimiter = new ToolCallLimiter({ clock, limits: extra.toolLimits ?? cfg.toolLimits, pool, log });
  await toolLimiter.load();
  const stopLimiter = toolLimiter.start();
  const app = buildApp({
    cfg,
    pool,
    keys,
    ring,
    guard,
    accounts: extra.wrapAccounts ? extra.wrapAccounts(accounts) : accounts,
    audit,
    signer: lazy.signer,
    clock,
    directory,
    sessions,
    tools,
    toolLimiter,
    ...(extra.cimd ? { cimd: extra.cimd } : {}),
    ...(extra.notice ? { notice: extra.notice } : {}),
    ...(extra.throttle ? { throttle: extra.throttle } : {}),
    ...(extra.firstBindingHoldMs !== undefined ? { firstBindingHoldMs: extra.firstBindingHoldMs } : {}),
    ...(extra.log ? { log: extra.log } : {}),
    ...(extra.adminStep ? { adminStep: extra.adminStep } : {}),
    ...(extra.setupStep ? { setupStep: extra.setupStep } : {}),
  });
  // Counters of unknown names and of sources leave with their counting window (REQ-CRYPT-111 item 3).
    // The 15-minute key re-check, and the pickup of a key that setup creates after the server started.
  const timer = setInterval(() => void keys.tick().catch(() => undefined), 30_000);
  timer.unref();
  // While no org key exists yet, setup can finish at any moment and sign-in answers 503 until the key is picked up: look every few seconds then, so the first
  // sign-in after `witan setup` does not wait for the 30 second tick (final review Q1). The look is two small reads and stops once the key is adopted.
  const pickupTimer = setInterval(() => {
    if (keys.setupPending()) void keys.tick().catch(() => undefined);
  }, PICKUP_INTERVAL_MS);
  pickupTimer.unref();
  // REQ-CRYPT-032 item 4: wraps that match no committed state are resolved at startup and then every hour, only against a verified item store (Cass B-9b-1).
  // Every pass asks whether writes are paused (REQ-SEC-071). The first pass runs here, after `readLogStartup` above has made the check of REQ-SEC-071
  // item 4 and the read log store check, so a pause that this start begins is already in force when the pass looks for one (REQ-CRYPT-032 item 4).
  const sweep = (): Promise<number> =>
    guardedSweep({
      ring,
      db: { query: (sql, params) => pool.query(sql, params) },
      keys,
      writesPaused: async () => (await writesPausedUntil(pool, clock)) !== null,
      log,
    });
  await sweep();
  // The count of unknown-name rows the guard's cap is checked against: taken once before the server serves, then every few seconds off the request path
  // (decision 262). A failed first count is logged and leaves the count unknown, so new unknown names share the overflow row until the timer's next recount
  // succeeds (decision 265).
  await guard.recountUnknown().catch((e: unknown) => extra.log?.(`guard recount failed: ${failureClass(e)}`));
  const stopRecount = guard.startRecount();
  const sweepTimer = setInterval(() => {
    void sweep();
    void erasureCopy.run();
    void guard.expire().catch((e: unknown) => extra.log?.(`guard expiry failed: ${failureClass(e)}`));
    // A cap (password or factor) whose disable never committed is tried again (Task 3R, S2): the hourly tick of the account guard.
    void guard.retryStaleCaps({ accounts, sessions }).catch((e: unknown) => extra.log?.(`cap retry failed: ${failureClass(e)}`));
    void sweepChallenges(pool, clock).catch((e: unknown) => extra.log?.(`challenge sweep failed: ${failureClass(e)}`));
    // Admin forms older than a day and the forms of revoked page sessions (REQ-SEC-049, plan Task 2).
    void sweepForms(pool, clock.now()).catch((e: unknown) => extra.log?.(`admin form sweep failed: ${failureClass(e)}`));
    // Integrity alerts whose last occurrence is more than 90 days old (REQ-CRYPT-130 item 4), with their seen marks.
    void expireAlerts(pool).catch((e: unknown) => extra.log?.(`alert expiry failed: ${failureClass(e)}`));
    // Slice 2d: the owners of passkey sign-ins that expired, with their challenges.
    void new PasskeySignins(pool, clock).sweep().catch((e: unknown) => extra.log?.(`passkey sign-in sweep failed: ${failureClass(e)}`));
    // Lookup entries that map to no account (a creation that stopped half way) leave after their grace, so the name can be used again (REQ-CRYPT-111 item 2).
    void sweepOrphanEntries({ pool, ring, keys, writesPaused: async () => (await writesPausedUntil(pool, clock)) !== null, ...(extra.log ? { log: extra.log } : {}) });
  }, SWEEP_INTERVAL_MS);
  sweepTimer.unref();
  const maintenance = startReadLogMaintenance(pool, extra.log ?? (() => undefined));
  // The read audit's retention (REQ-CRYPT-073, 074), first before the server listens: a restore brings back records and keys that were gone.
  const readAuditMaintenance = await startReadAuditMaintenance({ pool, ring, clock }, (e) => log(`read audit retention failed; will retry: ${failureClass(e)}`));
  // An index that is ready and agrees with the item store is kept (#192); any other is rebuilt in the background, now and whenever a search finds it not ready.
  // The model is loaded first, so the projection is compared with the model ID the embedder will really report.
  if (!(await Promise.resolve(embedder.healthy?.() ?? true))) log("search: the embedding provider is not ready; search and writes are unavailable until it is");
  await projection?.start();
  app.addHook("onClose", async () => {
    stopLimiter();
    await toolLimiter.flush();
    await servingLock.close();
    clearInterval(timer);
    clearInterval(pickupTimer);
    clearInterval(sweepTimer);
    stopRecount();
    clearInterval(gateTimer);
    clearInterval(signingKeyTimer);
    lazy.signer.stop?.();
    maintenance.stop();
    readAuditMaintenance.stop();
    await projection?.idle();
    await verifier.idle();
    await erasureCopy.idle();
    await keys.close();
    // What the alert queues counted in this period is written before their pools close (REQ-CRYPT-130 item 8).
    await closeAlerts(pool).catch(() => undefined);
    await closeAlerts(alertPool).catch(() => undefined);
    await headPool.end().catch(() => undefined);
    await alertPool.end().catch(() => undefined);
    await ring.close();
    await indexerRing?.close();
    await indexerPool?.end().catch(() => undefined);
    await transitionPool.end().catch(() => undefined);
    await changePool.end().catch(() => undefined);
  });
  return { cfg, pool, transitionPool, app, sessions, keys, signer: lazy.signer, projection, embedder, audit, gate, verifier, inProgress, readAudit, toolLimiter };
}
