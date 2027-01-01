// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan keys rotate` and `witan keys revoke` on the built CLI (plan Task 12; REQ-SEC-067 items 1 and 3, REQ-ADM-071, REQ-AUD-021, #277 item 5): the actor is
// the local operator with no operating system user, a reason from the list is required, the record commits before the keyring change, and every admin
// is told at the next sign-in. The page path of the same service is covered in test/keys/signing-admin.test.ts.
import { execFile, execFileSync, spawn } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { KeysUsage, parseKeysArgs } from "../../src/cli/keys.js";
import { createSigner } from "../../src/oauth/signer.js";
import { createTestAccount } from "../helpers/accounts.js";
import { startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const PACKAGE_DIR = fileURLToPath(new URL("../..", import.meta.url));
/** The compiled CLI, as the image ships it. Under node_modules (ignored by git) so that `pg` and the other packages resolve from here. */
const BUILD_DIR = join(PACKAGE_DIR, "node_modules", ".cache", `keys-test-${String(process.pid)}`);
const run = promisify(execFile);

describe("witan keys (built CLI)", () => {
  let k: Keyed;
  let h: AuditHarness;
  let ringOwner: pg.Pool;
  let adminHandle: string;

  beforeAll(async () => {
    mkdirSync(BUILD_DIR, { recursive: true });
    execFileSync(join(PACKAGE_DIR, "..", "..", "node_modules", ".bin", "tsc"), ["-p", "tsconfig.build.json", "--outDir", BUILD_DIR], { cwd: PACKAGE_DIR, stdio: "pipe" });
    k = await startKeyed();
    h = await startAuditForTest(k);
    // The first start of a server creates the first signing key.
    (await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined, reloadMs: 0 })).stop?.();
    adminHandle = await createTestAccount({ pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock }, { name: "keyadmin", password: "unchanged", isAdmin: true });
    ringOwner = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 1 });
    surviveLostConnections(ringOwner);
  }, 180_000);
  afterAll(async () => {
    await ringOwner?.end();
    await h?.stop();
    await k?.stop();
    rmSync(BUILD_DIR, { recursive: true, force: true });
  });

  const cliEnv = (): Record<string, string> => ({
    PATH: process.env["PATH"] ?? "",
    WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
    DATABASE_URL: k.db.cfg.databaseUrl,
    WITAN_KEYRING_DATABASE_URL: k.db.cfg.keyringDatabaseUrl,
    WITAN_APP_DB_PASSWORD: k.db.cfg.appDbPassword ?? "",
    WITAN_INDEXER_DB_PASSWORD: k.db.cfg.indexerDbPassword ?? "",
    WITAN_KEK_FILE: k.kf.path,
  });
  const witan = async (args: string[]): Promise<{ code: number; out: string; err: string }> => {
    const env = cliEnv();
    try {
      const r = await run(process.execPath, [join(BUILD_DIR, "cli", "witan.js"), "keys", ...args], { env, timeout: 60_000 });
      return { code: 0, out: r.stdout, err: r.stderr };
    } catch (e) {
      const f = e as { code: number; stdout: string; stderr: string };
      return { code: f.code, out: f.stdout, err: f.stderr };
    }
  };
  /** An operator who stops the command the moment its waiting line appears: what it had printed by then. */
  const stoppedAtWait = (args: string[]): Promise<string> =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [join(BUILD_DIR, "cli", "witan.js"), "keys", ...args], { env: cliEnv(), timeout: 60_000 });
      let out = "";
      child.stdout.on("data", (d: Buffer) => {
        out += d.toString("utf8");
        if (out.includes("Waiting ")) child.kill("SIGKILL");
      });
      child.on("error", reject);
      child.on("close", () => (out.includes("Waiting ") ? resolve(out) : reject(new Error(`no waiting line: ${out}`))));
    });
  const keys = async () => (await k.ring.signingKeyRows()).map((r) => ({ kid: r.kid, state: r.state }));
  const current = async () => (await keys()).find((r) => r.state === "current")?.kid as string;
  const lastRecord = async () =>
    (
      await k.db.pool.query<{ action: string; action_id: string; actor: string; actor_kind: string; attrs: Record<string, string> }>(
        "select action, action_id, actor, actor_kind, attrs from audit_records order by seq desc limit 1",
      )
    ).rows[0];

  /** A running server's signer on its default times: it re-reads the keys by itself, and nothing tells it about the command. */
  const serving = () => createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined });
  const signsWith = async (s: Awaited<ReturnType<typeof serving>>): Promise<string> =>
    (JSON.parse(Buffer.from((await s.sign({}, {})).split(".")[0] as string, "base64url").toString("utf8")) as { kid: string }).kid;
  const published = (s: Awaited<ReturnType<typeof serving>>) => s.publicJwks().map((j) => j.kid);

  it("parses strictly: a reason from the list is required, no free text, revoke needs one key ID", () => {
    expect(parseKeysArgs(["rotate", "--reason", "precaution"])).toEqual({ op: "rotate", reason: "precaution" });
    expect(parseKeysArgs(["revoke", "k1", "--reason", "key_exposed"])).toEqual({ op: "revoke", kid: "k1", reason: "key_exposed" });
    for (const bad of [
      [],
      ["rotate"],
      ["rotate", "--reason", "lost laptop"],
      ["rotate", "--reason", "precaution", "extra words"],
      ["rotate", "--reason", "precaution", "--reason", "other"],
      ["revoke", "--reason", "other"],
      ["revoke", "k1", "k2", "--reason", "other"],
      ["rotate", "--reason", "other", "--user", "x"],
      ["destroy", "--reason", "other"],
    ]) {
      expect(() => parseKeysArgs(bad), bad.join(" ")).toThrow(KeysUsage);
    }
  });

  it("a usage error exits 64 and writes nothing", async () => {
    const before = await lastRecord();
    const r = await witan(["rotate", "--reason", "free text"]);
    expect(r.code).toBe(64);
    expect(r.err).toContain("unknown reason");
    expect(await lastRecord()).toEqual(before);
  }, 60_000);

  it("rotate: the local operator with no operating system user, the record and its key log entries under one action_id, every admin told", async () => {
    const old = await current();
    const server = await serving();
    const r = await witan(["rotate", "--reason", "staff_change"]);
    expect(r.err).toBe("");
    expect(r.code).toBe(0);
    expect(r.out).toContain("signing key rotated");
    const now = await current();
    expect(now).not.toBe(old);
    // REQ-SEC-067 item 4: when the command has reported success, the running server uses the new key. It says what it waited for first.
    expect(await signsWith(server)).toBe(now);
    expect(published(server)).toEqual(expect.arrayContaining([old, now]));
    server.stop?.();
    expect(r.out).toMatch(/The new key is stored\.\nEvery admin is told at their next sign-in\.\nWaiting 11 seconds, until every running server uses it\.\n[^]*signing key rotated/);
    expect((await keys()).find((x) => x.kid === old)?.state).toBe("retired");
    // The command writes as the keyring owner: the retired key still takes its time from the database clock, verifies for 20 minutes, then is
    // destroyed (REQ-SEC-065 item 2, REQ-CRYPT-123 item 2; Cass B1).
    const retired = (await k.ring.signingKeyRows()).find((x) => x.kid === old);
    expect(retired?.retiredAt).toBeInstanceOf(Date);
    expect(retired?.usable).toBe(true);
    await ringOwner.query("update signing_keys set retired_at = now() - interval '21 minutes' where kid = $1", [old]);
    expect((await k.ring.signingKeyRows()).find((x) => x.kid === old)?.usable).toBe(false);
    expect(await k.ring.destroyExpiredSigningKeys(k.clock.now())).toContain(old);
    expect((await k.ring.signingKeyRows()).find((x) => x.kid === old)).toMatchObject({ state: "destroyed", sealedPrivate: null });
    const rec = await lastRecord();
    expect(rec).toMatchObject({ action: "signing_key.rotate", attrs: { reason: "staff_change" }, actor_kind: "local_operator", actor: "" });
    const log = (await ringOwner.query<{ event: string; detail: Record<string, string> }>("select event, detail from key_log where action_id = $1 order by id", [rec?.action_id])).rows;
    expect(log).toEqual([
      { event: "signing_key_retired", detail: { actor: "local_operator" } },
      { event: "signing_key_created", detail: { actor: "local_operator" } },
    ]);
    const n = (await k.db.pool.query("select kind, actor_role, key_id from notices where person_handle = $1 and kind = 'signing_key_rotated'", [adminHandle])).rows;
    expect(n).toEqual([{ kind: "signing_key_rotated", actor_role: "local_operator", key_id: old }]);
  }, 60_000);

  it("revoke of the current key: destroyed at once, a new current key, and the advice to check the host for key_exposed", async () => {
    const victim = await current();
    const server = await serving();
    expect(server.verificationKey(victim)).toBeDefined();
    const r = await witan(["revoke", victim, "--reason", "key_exposed"]);
    expect(r.code).toBe(0);
    // REQ-SEC-067 items 3 and 4: the running server neither verifies, publishes nor signs with the revoked key once the command has returned.
    expect(server.verificationKey(victim)).toBeUndefined();
    expect(published(server)).not.toContain(victim);
    expect(await signsWith(server)).toBe(await current());
    server.stop?.();
    expect(r.out).toMatch(/The key is revoked in the key store\.\n[^]*Waiting 11 seconds, until no running server can still use it\.\n[^]*revoked as compromised and destroyed/);
    expect(r.out).not.toContain("next re-read");
    // Agents get new tokens on their own; nobody signs in again (Remy R1-1, the page's copy of Quinn Q12).
    expect(r.out).toContain("It was the current key: a new key signs from now on. The access tokens it signed stop working; agents get new ones on their own, and nobody has to sign in again.");
    expect(r.out).not.toContain("signs in again");
    // This build cannot rotate the org key (docs/operators.md), so the command does not advise it (Remy I2, Cass I5, Uma S10).
    expect(r.out).toContain("The key may have been exposed. Check this host for signs of a break-in, and see docs/operators.md.");
    expect(r.out).not.toMatch(/org key/i);
    expect((await keys()).find((x) => x.kid === victim)?.state).toBe("destroyed");
    expect(await current()).not.toBe(victim);
    expect(await lastRecord()).toMatchObject({ action: "signing_key.revoke", attrs: { was_current: "true", private_part: "destroyed", reason: "key_exposed" } });
  }, 60_000);

  it("stopped at the waiting line, the admins are already told and the advice to check the host is printed", async () => {
    const victim = await current();
    const out = await stoppedAtWait(["revoke", victim, "--reason", "host_compromised"]);
    const n = (await k.db.pool.query("select kind from notices where person_handle = $1 and key_id = $2", [adminHandle, victim])).rows;
    expect(n).toEqual([{ kind: "signing_key_revoked" }]);
    expect(out).toMatch(/revoked in the key store\.\nEvery admin is told at their next sign-in\.\nThe key may have been exposed\.[^\n]*\nWaiting 11 seconds/);
  }, 60_000);

  it("when the admins cannot be told, the command says so before it waits and still exits 0", async () => {
    await k.db.pool.query("create function no_notice() returns trigger language plpgsql as $$ begin raise exception 'no notice'; end $$");
    await k.db.pool.query("create trigger no_notice before insert on notices for each row execute function no_notice()");
    try {
      const r = await witan(["rotate", "--reason", "precaution"]);
      expect(r.code).toBe(0);
      expect(r.out).toMatch(/The new key is stored\.\nThe admins could not be told\. Tell them yourself\.\nWaiting 11 seconds[^]*signing key rotated/);
      expect(r.out).not.toContain("Every admin is told");
    } finally {
      await k.db.pool.query("drop trigger no_notice on notices");
      await k.db.pool.query("drop function no_notice");
    }
  }, 60_000);

  it("revoke of a key not in the set is refused with exit 1 and writes no record", async () => {
    const before = await lastRecord();
    const r = await witan(["revoke", "no-such-key", "--reason", "other"]);
    expect(r.code).toBe(1);
    expect(r.err).toContain("no signing key in the set has that key ID");
    expect(await lastRecord()).toEqual(before);
  }, 60_000);
});
