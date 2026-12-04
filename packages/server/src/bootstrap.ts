// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { sweepChallenges } from "./accounts/webauthn.js";
import { failureClass } from "./authz/context.js";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import type { Pool } from "pg";
import { createSessions, type Sessions } from "./auth/sessions.js";
import type { Clock } from "./clock.js";
import { loadConfig, type Config } from "./config.js";
import { StartupRefusal, refuseDebugOptions, unlockKeys, type KeyService } from "./crypto/key-service.js";
import { runItemMigrations, runKeyringMigrations } from "./db/migrate.js";
import { createPool, createTransitionPool, serverSupportsTransactionTimeout } from "./db/pool.js";
import { indexerConfig, provisionAppRole, provisionIndexerRoles, runtimeConfig } from "./db/roles.js";
import { createKeyringStore } from "./keyring/store.js";
import { guardedSweep, SWEEP_INTERVAL_MS } from "./items/wrap-sweep.js";
import { readLogStartup, startReadLogMaintenance, writesPausedUntil, type PauseHooks } from "./items/read-log.js";
import { createSigner, lazySigner, type Signer } from "./oauth/signer.js";
import { BuiltinDirectory } from "./directory/builtin.js";
import { LocalKeyProvider } from "./crypto/local-provider.js";
import type { KeyProvider } from "./crypto/provider.js";
import type { Directory } from "./directory/types.js";
import { Guard } from "./accounts/guard.js";
import { AccountRecordStore } from "./accounts/store.js";
import { makeIntegrityReporter } from "./items/integrity.js";
import type { ThrottleConfig } from "./accounts/waits.js";
import { buildApp } from "./http/app.js";
import type { CimdDeps } from "./oauth/cimd.js";
import type { Embedder } from "./search/embedder.js";
import { createEmbedder } from "./search/embedder-factory.js";
import { createProjection, type Projection } from "./search/projection.js";
import type { ToolDeps } from "./tools/shared.js";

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
}

/**
 * The owner role runs the migrations and the startup key-state checks, so forced row-level security must not hide rows from it: refuse
 * to start unless it is a superuser or has BYPASSRLS (Task 4 keeps this refusal when the app role is split out).
 */
async function refuseOrdinaryOwner(urls: string[]): Promise<void> {
  for (const url of urls) {
    const c = new pg.Client({ connectionString: url });
    await c.connect();
    try {
      const { rows } = await c.query<{ ok: boolean }>("select (rolsuper or rolbypassrls) as ok from pg_roles where rolname = current_user");
      if (rows[0]?.ok !== true) {
        throw new StartupRefusal(
          "owner_role",
          "witan: cannot start. The database role the migrations run as has neither SUPERUSER nor BYPASSRLS.\nRow-level security is forced on the item tables, and the startup key-state checks would see no rows. Use a role with one of them.",
        );
      }
    } finally {
      await c.end().catch(() => undefined);
    }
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
    /** The named point inside a verified factor check, for the test build's fault seam (`after_factor_verified`). Never set by the release entry point. */
    guardStep?: (name: "after_factor_verified") => Promise<void> | void;
    /** The test build's fault injection (Task 9): each wraps one collaborator. The release entry point passes none of them. */
    wrapDirectory?: (d: Directory) => Directory;
    wrapEmbedder?: (e: Embedder) => Embedder;
    wrapProvider?: (p: KeyProvider) => KeyProvider;
    wrapHealth?: <H extends { projection?: () => boolean | Promise<boolean> }>(h: H) => H;
    /** The sign-in page's line saying this is a test build. */
    notice?: string;
    /** Sign-in throttle values: only the test entry point passes any (short waits). The release entry point builds from `cfg.signin` alone. */
    throttle?: ThrottleConfig;
  } = {},
): Promise<Server> {
  const cfg = loadConfig(env);
  refuseDebugOptions(env, process.execArgv);
  await refuseOrdinaryOwner([cfg.databaseUrl, cfg.keyringDatabaseUrl.replace(/\/[^/?]*(\?|$)/, "/postgres$1")]);
  await runItemMigrations(cfg);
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
  const keys = await unlockKeys(cfg, clock, {
    ...(extra.log ? { log: extra.log } : {}),
    ...(extra.wrapProvider ? { provider: extra.wrapProvider(new LocalKeyProvider(cfg.kekFile, (m) => (extra.log ?? (() => undefined))(m))) } : {}),
  });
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
  // The search projection is rebuilt on its own database roles (REQ-CRYPT-126). Without WITAN_INDEXER_DB_PASSWORD no rebuild can run and search stays
  // unavailable. The embedder is the configured provider (local by default); one that cannot load makes `brain_remember` and `brain_search` `unavailable`.
  const log = extra.log ?? (() => undefined);
  // Behind a reverse proxy every client looks like one address unless the proxy is trusted: the per-source limit then counts all users together, and one
  // person's failures lock everyone out. With no proxy in front, an empty list is right. The setup text and the compose file say more (Task 18).
  if (cfg.signin.trustedProxies.length === 0) {
    log("sign-in: WITAN_TRUSTED_PROXIES is empty, so the client address is the connection's own and X-Forwarded-For is ignored. Behind a reverse proxy every client then shares one address and one source limit; set it to the proxy's address or range");
  }
  const baseEmbedder = extra.embedder ?? createEmbedder(cfg.embedder, log);
  const embedder = extra.wrapEmbedder ? extra.wrapEmbedder(baseEmbedder) : baseEmbedder;
  const icfg = indexerConfig(cfg);
  const indexerPool = icfg ? createPool(icfg) : null;
  const indexerRing = icfg ? createKeyringStore(icfg) : null;
  const projection = indexerPool && indexerRing ? createProjection({ indexer: indexerPool, app: pool, keys, ring: indexerRing, embedder, clock }) : null;
  const directory = new BuiltinDirectory(pool);
  const health = { embedder: async () => (embedder.healthy ? embedder.healthy() : true), projection: async () => (projection ? projection.healthy() : false) };
  // The transition connection is the app role's, on its own pool (REQ-CRYPT-032): a version changes state only through it, under row-level security.
  const serverTimeout = await serverSupportsTransactionTimeout(cfg.databaseUrl);
  if (!serverTimeout) {
    extra.log?.("transitions: this PostgreSQL is older than 17 and has no transaction_timeout; only the elapsed-time check bounds a version transition, so a stalled one holds its row lock until the statement and idle limits end it");
  }
  const transitionPool = createTransitionPool(runtime, { serverTimeout });
  const tools: ToolDeps = {
    transition: { pool: transitionPool, bounds: cfg.transition, ...(extra.transitionStep ? { step: extra.transitionStep } : {}) },
    context: {
      pool,
      // Sign-in keeps the real directory; only the tools' request context reads through the test build's wrapper.
      directory: extra.wrapDirectory ? extra.wrapDirectory(directory) : directory,
      keys,
      clock,
      health: extra.wrapHealth ? extra.wrapHealth(health) : health,
      ...(extra.wrapPdp ? { wrapPdp: extra.wrapPdp } : {}),
    },
    keys,
    ring,
    clock,
    embedder,
    labels: cfg.labels,
    ...(projection ? { rebuild: () => projection.ensure() } : {}),
    alarm: (a) => log(`search: a version was filtered in and then denied (${a.kind}) ${a.versionId}`),
    log,
  };
  const accounts = new AccountRecordStore({ pool, keys, ring, clock, report: makeIntegrityReporter({ pool, ring, clock }), ...(extra.log ? { log: extra.log } : {}) });
  const guard = new Guard({ pool, clock, keys, throttle: extra.throttle ?? cfg.signin, ...(extra.guardStep ? { step: extra.guardStep } : {}) });
  const app = buildApp({
    cfg,
    pool,
    keys,
    guard,
    accounts,
    signer: lazy.signer,
    clock,
    directory,
    sessions,
    tools,
    ...(extra.cimd ? { cimd: extra.cimd } : {}),
    ...(extra.notice ? { notice: extra.notice } : {}),
    ...(extra.throttle ? { throttle: extra.throttle } : {}),
    ...(extra.log ? { log: extra.log } : {}),
  });
  // Counters of unknown names and of sources leave with their counting window (REQ-CRYPT-111 item 3).
  const guardExpiry = new Guard({ pool, clock, keys, throttle: extra.throttle ?? cfg.signin });
  // The 15-minute key re-check, and the pickup of a key that setup creates after the server started.
  const timer = setInterval(() => void keys.tick().catch(() => undefined), 30_000);
  timer.unref();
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
  const sweepTimer = setInterval(() => {
    void sweep();
    void guardExpiry.expire().catch((e: unknown) => extra.log?.(`guard expiry failed: ${failureClass(e)}`));
    void sweepChallenges(pool, clock).catch((e: unknown) => extra.log?.(`challenge sweep failed: ${failureClass(e)}`));
  }, SWEEP_INTERVAL_MS);
  sweepTimer.unref();
  const maintenance = startReadLogMaintenance(pool, extra.log ?? (() => undefined));
  // First rebuild in the background as soon as the server is up; `healthy()` starts another whenever a search finds the index not ready.
  // The model is loaded first, so the projection is compared with the model ID the embedder will really report.
  if (!(await Promise.resolve(embedder.healthy?.() ?? true))) log("search: the embedding provider is not ready; search and writes are unavailable until it is");
  projection?.ensure();
  app.addHook("onClose", async () => {
    clearInterval(timer);
    clearInterval(sweepTimer);
    maintenance.stop();
    await projection?.idle();
    await keys.close();
    await ring.close();
    await indexerRing?.close();
    await indexerPool?.end().catch(() => undefined);
    await transitionPool.end().catch(() => undefined);
  });
  return { cfg, pool, transitionPool, app, sessions, keys, signer: lazy.signer, projection, embedder };
}
