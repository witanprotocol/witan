// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync, spawn } from "node:child_process";
import { cpSync, mkdirSync, rmSync, symlinkSync } from "node:fs";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { connect, createServer as createNetServer } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { settleAlerts } from "../src/alerts/raise.js";
import { takeRestoreLock } from "../src/audit/serving-lock.js";
import { createServer } from "../src/bootstrap.js";
import { OffsetClock } from "../src/clock.js";
import { runSetup } from "../src/cli/setup.js";
import { createPool } from "../src/db/pool.js";
import { KeyServiceUnavailable, StartupRefusal } from "../src/crypto/key-service.js";
import { makeKeyFile, type TempKeyFile } from "./helpers/keys.js";
import { startPostgres } from "./helpers/db.js";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";

/** The whole startup order through `createServer`. */
describe("createServer startup", () => {
  let container: StartedPostgreSqlContainer;
  let kf: TempKeyFile;
  const env = (url: string): NodeJS.ProcessEnv => {
    const keyring = new URL(url);
    keyring.pathname = "/witan_keyring";
    return {
      WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
      DATABASE_URL: url,
      WITAN_KEYRING_DATABASE_URL: keyring.toString(),
      WITAN_KEK_FILE: kf.path,
      WITAN_APP_DB_PASSWORD: "app-role-test-pw",
      PORT: "0",
    };
  };

  beforeAll(async () => {
    kf = makeKeyFile();
    container = await startPostgres();
  });
  afterAll(async () => {
    await container.stop();
    kf.cleanup();
  });

  it("starts on a fresh database in setup pending, with both databases migrated, says so in one log line and on the sign-in page (#100)", async () => {
    const lines: string[] = [];
    const srv = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: (m) => lines.push(m) });
    expect(srv.keys.setupPending()).toBe(true);
    expect(lines.filter((l) => l.includes("witan setup --admin"))).toHaveLength(1);
    const signin = await srv.app.inject({ method: "GET", url: "/signin" });
    expect(signin.body).toContain("Setup is pending");
    expect(signin.body).toContain('<body class="signin">');
    expect(signin.body).toContain("witan setup --admin");
    const res = await srv.app.inject({ method: "GET", url: "/healthz" });
    expect(res.statusCode).toBe(200);
    await srv.app.close();
    await srv.pool.end();
  });

  it("serves the human routes of slice 2b (factors, approvals, declassifications, recovery): none answers 404 (BP-26 Task 17)", async () => {
    const srv = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: () => undefined });
    try {
      for (const [method, url] of [
        ["GET", "/account/factors"],
        ["POST", "/account/factors/totp/start"],
        ["GET", "/approvals/none"],
        ["GET", "/declassifications/none"],
      ] as const) {
        const res = await srv.app.inject({ method, url });
        expect(res.statusCode, `${method} ${url}`).not.toBe(404);
      }
    } finally {
      await srv.app.close();
      await srv.pool.end();
    }
  });

  it("a restart keeps the counts of the limit on tool calls (REQ-TOOL-014)", async () => {
    const e = { ...env(container.getConnectionUri()), WITAN_TOOL_CALLS_PER_MINUTE: "2" };
    const who = { handle: "ph_restart", clientId: "c" };
    const one = await createServer(e, new OffsetClock(), { log: () => undefined });
    expect(one.toolLimiter.take(who, ["brain_get", "brain_get"])).toBeNull();
    await one.app.close();
    await one.pool.end();
    const two = await createServer(e, new OffsetClock(), { log: () => undefined });
    expect(two.toolLimiter.take(who, ["brain_get"])).toBeGreaterThan(0);
    await two.app.close();
    await two.pool.end();
  });

  it("on a local http address: says at startup which host it answers, and refuses every route but the health check for another one (REQ-CRYPT-080)", async () => {
    // Collected from the moment the app is made, so a route registered before the check of the host is in the list too.
    const routes: { method: string; url: string }[] = [];
    const collect = (message: unknown): void => {
      (message as { fastify: FastifyInstance }).fastify.addHook("onRoute", (r) => {
        for (const method of [r.method].flat()) routes.push({ method, url: r.url });
      });
    };
    subscribe("fastify.initialization", collect);
    const lines: string[] = [];
    const srv = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: (m) => lines.push(m) }).finally(() => unsubscribe("fastify.initialization", collect));
    try {
      await srv.app.ready();
      expect(lines.filter((l) => l.includes("WITAN_PUBLIC_BASE_URL") && l.includes("localhost:3000"))).toHaveLength(1);
      for (const known of ["GET /signin", "POST /mcp", "GET /admin", "POST /setup-account", "GET /healthz"]) expect(routes.map((r) => `${r.method} ${r.url}`)).toContain(known);
      const answered: string[] = [];
      for (const { method, url } of routes) {
        const res = await srv.app.inject({ method: method as "GET", url, headers: { host: "brain.example" } });
        if (res.statusCode !== 403 || (method !== "HEAD" && !res.body.includes("host_not_allowed"))) answered.push(`${method} ${url}`);
      }
      expect(answered.sort()).toEqual(["GET /healthz", "HEAD /healthz"]);
    } finally {
      await srv.app.close();
      await srv.pool.end();
    }
  });

  it("warns at startup when no trusted proxy is set, and says nothing when one is (fix round 1, item 10, Sol 1)", async () => {
    const lines: string[] = [];
    const bare = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: (m) => lines.push(m) });
    await bare.app.close();
    await bare.pool.end();
    expect(lines.filter((l) => l.includes("transaction_timeout"))).toEqual([]); // Postgres 18: nothing to say
    const warning = lines.filter((l) => l.includes("WITAN_TRUSTED_PROXIES"));
    expect(warning).toHaveLength(1);
    expect(warning[0]).toMatch(/every client|one address|X-Forwarded-For/);
    lines.length = 0;
    const proxied = await createServer({ ...env(container.getConnectionUri()), WITAN_TRUSTED_PROXIES: "10.0.0.0/8" }, new OffsetClock(), { log: (m) => lines.push(m) });
    await proxied.app.close();
    await proxied.pool.end();
    expect(lines.filter((l) => l.includes("WITAN_TRUSTED_PROXIES"))).toEqual([]);
  });

  it("a running server holds the serving lock, so the restore command refuses it even when it is idle (call 26)", async () => {
    const srv = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: () => undefined });
    expect(await takeRestoreLock(container.getConnectionUri())).toBeNull();
    await srv.app.close();
    await srv.pool.end();
    const lock = await takeRestoreLock(container.getConnectionUri());
    expect(lock).not.toBeNull();
    await lock?.release();
  });

  it("refuses to start without an app role password: the server never runs as the owner role", async () => {
    const { WITAN_APP_DB_PASSWORD: _unset, ...noPassword } = env(container.getConnectionUri());
    const err = await createServer(noPassword, new OffsetClock(), { log: () => undefined }).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(StartupRefusal);
    expect((err as Error).message).toMatch(/WITAN_APP_DB_PASSWORD/);
  });

  it("holds no owner connection once it is running (the release build; the test seam opens its own)", async () => {
    const srv = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: () => undefined });
    // Exercise the pool, the key service and the signer once so every connection the server will use is open.
    await srv.pool.query("select 1");
    await srv.keys.tick();
    // The transition pool is lazy too: open a connection on it, so the check below covers it (a transition runs as the app role, fix round 1 item 1).
    expect((await srv.transitionPool.query<{ u: string }>("select current_user as u")).rows[0]?.u).toBe("witan_app");
    const admin = new pg.Client({ connectionString: container.getConnectionUri(), application_name: "test-admin" });
    await admin.connect();
    try {
      const { rows } = await admin.query<{ usename: string; n: number }>(
        `select usename, count(*)::int as n from pg_stat_activity
          where datname in ('witan_keyring', $1) and application_name <> 'test-admin' and pid <> pg_backend_pid() group by usename`,
        [new URL(container.getConnectionUri()).pathname.slice(1)],
      );
      expect(rows.map((r) => r.usename).filter((u) => u !== "witan_app")).toEqual([]);
      expect(rows.some((r) => r.usename === "witan_app")).toBe(true);
    } finally {
      await admin.end();
      await srv.app.close();
      await srv.pool.end();
    }
  });

  it("refuses to start when the migration role is ordinary: forced RLS would hide rows from the startup key-state checks", async () => {
    const admin = new pg.Client({ connectionString: container.getConnectionUri() });
    await admin.connect();
    await admin.query("create role ordinary login password 'ordinary' createdb");
    await admin.end();
    const u = new URL(container.getConnectionUri());
    u.username = "ordinary";
    u.password = "ordinary";
    const err = await createServer(env(u.toString()), new OffsetClock(), { log: () => undefined }).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(StartupRefusal);
    expect((err as Error).message).toMatch(/neither SUPERUSER nor BYPASSRLS/);
  });

  it("refuses to start with a debugger option in production", async () => {
    const prod = { ...env(container.getConnectionUri()), NODE_ENV: "production", NODE_OPTIONS: "--inspect" };
    await expect(createServer(prod, new OffsetClock(), { log: () => undefined })).rejects.toBeInstanceOf(StartupRefusal);
  });

  it("a running server picks up the keys that setup creates and signs a token without a restart", async () => {
    const clock = new OffsetClock();
    const srv = await createServer(env(container.getConnectionUri()), clock, { log: () => undefined });
    expect(srv.keys.setupPending()).toBe(true);
    expect(() => srv.signer.currentKid()).toThrow(KeyServiceUnavailable);
    expect((await srv.app.inject({ method: "GET", url: "/.well-known/jwks.json" })).statusCode).toBe(503);
    // Setup is the owner's job (the CLI), not the running server's.
    const owner = createPool(srv.cfg);
    await runSetup(owner, { admin: "ana", password: "a long enough passphrase" }, { cfg: srv.cfg, clock, log: () => undefined });
    await owner.end();
    // No tick is called here: the server's own timer finds the key within a few seconds, not at the 30 second tick (final review Q1).
    // The signer is made a moment after setup is no longer pending, so the test waits for the key itself.
    await vi.waitFor(() => expect(() => srv.signer.currentKid()).not.toThrow(), { timeout: 8000, interval: 250 });
    expect(srv.keys.setupPending()).toBe(false);
    expect(srv.keys.serving()).toBe(true);
    expect((await srv.app.inject({ method: "GET", url: "/signin" })).body).not.toContain("Setup is pending");
    const jws = await srv.signer.sign({}, { sub: "x" });
    expect(jws.split(".")).toHaveLength(3);
    const jwks = (await srv.app.inject({ method: "GET", url: "/.well-known/jwks.json" })).json<{ keys: { kid: string; d?: string }[] }>();
    expect(jwks.keys.map((k) => k.kid)).toEqual([srv.signer.currentKid()]);
    expect(jwks.keys[0]).not.toHaveProperty("d");
    await srv.app.close();
    await srv.pool.end();
  });
  it("completes an action in progress at startup, before createServer returns for listening (REQ-AUD-020 item 5)", async () => {
    const owner = new pg.Client({ connectionString: container.getConnectionUri() });
    await owner.connect();
    try {
      await owner.query("truncate actions_in_progress");
      const handle = (await owner.query<{ person_handle: string }>("select person_handle from persons limit 1")).rows[0]?.person_handle ?? "hndl_x";
      await owner.query("insert into actions_in_progress (action_id, kind, subject_handle, step, state) values ('act_startup', 'person.erase', $1, 0, 'running')", [handle]);
      const calls: string[] = [];
      const srv = await createServer(env(container.getConnectionUri()), new OffsetClock(), {
        log: () => undefined,
        registerResumers: (ip) =>
          ip.registerResumer("person.erase", async (row) => {
            calls.push(row.actionId);
            await owner.query("update actions_in_progress set step = 1, state = 'complete' where action_id = $1", [row.actionId]);
          }),
      });
      // The resumer has already run when createServer returns: nothing was served in between.
      expect(calls).toEqual(["act_startup"]);
      expect((await owner.query("select state from actions_in_progress where action_id = 'act_startup'")).rows[0].state).toBe("complete");
      await srv.app.close();
      await srv.pool.end();
    } finally {
      await owner.query("truncate actions_in_progress").catch(() => undefined);
      await owner.end();
    }
  });
  it("verifies the audit chain in the background at every startup, and reports a broken chain with the content-free alert (REQ-AUD-043)", async () => {
    const lines: string[] = [];
    const srv = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: (m) => lines.push(m) });
    await srv.verifier.idle();
    expect(srv.verifier.last()?.result).toMatchObject({ result: "intact" });
    expect(srv.gate.state()).toEqual({ state: "ready" });
    await srv.app.close();
    await srv.pool.end();
    // Damage the chain with the owner credentials, and start again: the startup run finds it.
    const owner = new pg.Client({ connectionString: container.getConnectionUri() });
    await owner.connect();
    try {
      await owner.query("update audit_records set actor = 'tampered' where seq = 1");
      const again = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: (m) => lines.push(m) });
      await again.verifier.idle();
      expect(again.verifier.last()?.result).toMatchObject({ result: "broken", first_failure: { seq: 1, reason: "mac_mismatch" } });
      await settleAlerts(again.pool); // The alert is written in the background.
      const alerts = await owner.query<{ seq: string }>("select subject as seq from integrity_alerts where kind = 'audit_chain' and subject_type = 'audit_seq'");
      expect(alerts.rows.map((r) => r.seq)).toContain("1");
      await again.app.close();
      await again.pool.end();
    } finally {
      await owner.end();
    }
  });

  it("with the key service down during the credential entry step, the compiled entry point refuses to start and no listener ever answers (slice 2d Task 3, REQ-CRYPT-129)", async () => {
    // The test build's entry point, compiled as the image compiles it (test/cli/flush.test.ts): the fault point exists only there.
    const pkg = fileURLToPath(new URL("..", import.meta.url));
    const root = join(pkg, "node_modules", ".cache", `startup-test-${String(process.pid)}`);
    const dist = join(root, "dist");
    mkdirSync(root, { recursive: true });
    try {
      execFileSync(join(pkg, "..", "..", "node_modules", ".bin", "tsc"), ["-p", "tsconfig.seam.json", "--outDir", dist], { cwd: pkg, stdio: "pipe" });
      cpSync(join(pkg, "src", "web", "assets"), join(dist, "web", "assets"), { recursive: true });
      // As in the image: the package root holds package.json (the server reads its version from it) and the migrations and data next to dist.
      for (const dir of ["package.json", "migrations", "migrations-keyring", "data"]) symlinkSync(join(pkg, dir), join(root, dir));
      // A store the step has not run on: an earlier start in this file has marked it complete.
      const keyringUrl = new URL(container.getConnectionUri());
      keyringUrl.pathname = "/witan_keyring";
      const kr = new pg.Client({ connectionString: keyringUrl.toString() });
      await kr.connect();
      await kr.query("delete from credential_entries_ready");
      const port = await new Promise<number>((resolve) => {
        const s = createNetServer().listen(0, "127.0.0.1", () => {
          const p = (s.address() as { port: number }).port;
          s.close(() => resolve(p));
        });
      });
      const child = spawn(process.execPath, [join(dist, "test-seam", "main.js")], {
        env: { ...env(container.getConnectionUri()), PATH: process.env["PATH"] ?? "", PORT: String(port), WITAN_TEST_FAULT: "credential_backfill_unavailable" },
        stdio: ["ignore", "ignore", "pipe"],
      });
      let stderr = "";
      child.stderr.on("data", (b: Buffer) => (stderr += b.toString()));
      const exited = new Promise<number | null>((resolve) => child.on("exit", (code) => resolve(code)));
      let done = false;
      void exited.then(() => (done = true));
      // Probe the port for as long as the process runs: not one connection may be accepted.
      let answered = 0;
      let probes = 0;
      const timer = setTimeout(() => child.kill("SIGKILL"), 90_000);
      while (!done) {
        probes += 1;
        await new Promise<void>((resolve) => {
          const sock = connect(port, "127.0.0.1");
          sock.once("connect", () => {
            answered += 1;
            sock.destroy();
            resolve();
          });
          sock.once("error", () => resolve());
        });
        await new Promise((r) => setTimeout(r, 25));
      }
      clearTimeout(timer);
      expect(await exited).toBe(1);
      expect(stderr).toMatch(/key service is not serving/);
      expect(probes).toBeGreaterThan(0);
      expect(answered).toBe(0);
      expect((await kr.query("select 1 from credential_entries_ready")).rows).toHaveLength(0);
      await kr.end();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 240_000);
});
