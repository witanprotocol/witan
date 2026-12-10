// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Fastify, { type FastifyInstance } from "fastify";
import type { Pool } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createSessions } from "../src/auth/sessions.js";
import { OffsetClock } from "../src/clock.js";
import { writesPausedUntil } from "../src/items/read-log.js";
import { guardedSweep } from "../src/items/wrap-sweep.js";
import { sweepOrphanEntries } from "../src/directory/entry-sweep.js";
import { Faults, STEP_NAMES, StepFaults, registerFaults } from "../src/test-seam/faults.js";
import { registerTestSeam } from "../src/test-seam/index.js";
import { limitsOf, registerLimits } from "../src/test-seam/limits.js";
import { SEAM_ROUTES } from "../src/test-seam/routes.js";
import { memorySigner } from "./helpers/signer.js";
import { startToolEnv, type ToolEnv } from "./helpers/tools.js";
import { AccountRecordStore } from "../src/accounts/store.js";
import { hash as argonHash, verify as argonVerify } from "@node-rs/argon2";
import { handleOfName } from "./helpers/accounts.js";

// BP-26 Task 16, the parts that need no audit: step faults with a release call, the limits route, enabling an account, the wrap age tamper, the wrap
// counts of the inspection hook and the sweep route (REQ-SEC-068; TC-CRYPT-032, TC-AUTH-030, 039 values).
const fakePool = { query: async () => ({ rows: [], rowCount: 0 }) } as unknown as Pool;

describe("step faults and the release call", () => {
  let app: FastifyInstance;
  let faults: Faults;
  let exited = 0;
  beforeEach(async () => {
    exited = 0;
    faults = new Faults(new StepFaults(() => void exited++));
    app = Fastify();
    registerFaults(app, { pool: fakePool, faults });
    await app.ready();
  });
  afterAll(async () => undefined);
  const post = (url: string, payload: unknown) => app.inject({ method: "POST", url, payload: payload as never });

  it("an error fault fires once at its point and is then gone", async () => {
    expect((await post("/__test/faults", { target: "transition_step", step: "after_new_wrap", mode: "error" })).statusCode).toBe(204);
    await expect(faults.steps.hook("after_state_commit")).resolves.toBeUndefined();
    await expect(faults.steps.hook("after_new_wrap")).rejects.toThrow("injected fault: after_new_wrap");
    await expect(faults.steps.hook("after_new_wrap")).resolves.toBeUndefined();
  });

  it("an exit fault ends the process once, at its point", async () => {
    await post("/__test/faults", { target: "transition_step", step: "before_old_wrap_removal", mode: "exit" });
    await faults.steps.hook("before_old_wrap_removal");
    await faults.steps.hook("before_old_wrap_removal");
    expect(exited).toBe(1);
  });

  it("a hold waits until released; the release answers 204 once, then 409 because nothing is held", async () => {
    await post("/__test/faults", { target: "transition_step", step: "sweep_after_read", mode: "hold" });
    let passed = false;
    const waiting = faults.steps.hook("sweep_after_read").then(() => (passed = true));
    await new Promise((r) => setTimeout(r, 30));
    expect(passed).toBe(false);
    expect((await post("/__test/faults/release", { step: "sweep_after_read" })).statusCode).toBe(204);
    await waiting;
    expect(passed).toBe(true);
    const again = await post("/__test/faults/release", { step: "sweep_after_read" });
    expect(again.statusCode).toBe(409);
    expect(again.json()).toEqual({ error: "nothing_held" });
  });

  it("a release at a step nothing waits at is 409, an armed hold that nobody has reached included", async () => {
    await post("/__test/faults", { target: "transition_step", step: "after_state_commit", mode: "hold" });
    expect((await post("/__test/faults/release", { step: "after_state_commit" })).statusCode).toBe(409);
  });

  it("every named step is accepted, and anything else is 400", async () => {
    for (const step of STEP_NAMES) expect((await post("/__test/faults", { target: "transition_step", step, mode: "error" })).statusCode, step).toBe(204);
    for (const bad of [
      { target: "transition_step", step: "nope", mode: "error" },
      { target: "transition_step", step: "after_new_wrap", mode: "fail" },
      { target: "transition_step", step: "after_new_wrap", mode: "error", extra: 1 },
      { target: "transition_step", mode: "error" },
    ]) {
      expect((await post("/__test/faults", bad)).statusCode, JSON.stringify(bad)).toBe(400);
    }
    for (const bad of [{}, { step: "nope" }, { step: "after_new_wrap", extra: 1 }]) expect((await post("/__test/faults/release", bad)).statusCode).toBe(400);
  });

  it("slice 2d: the unchecked-entry fault (decision #287) takes mode error only, and clearing the faults turns it off", async () => {
    expect((await post("/__test/faults", { target: "sign_in_entry_handle_unchecked", mode: "error" })).statusCode).toBe(204);
    expect(faults.get("sign_in_entry_handle_unchecked")).toBeDefined();
    for (const mode of ["timeout", "http_500", "respond"]) expect((await post("/__test/faults", { target: "sign_in_entry_handle_unchecked", mode, response: {} })).statusCode, mode).toBe(400);
    expect((await app.inject({ method: "DELETE", url: "/__test/faults" })).statusCode).toBe(204);
    expect(faults.get("sign_in_entry_handle_unchecked")).toBeUndefined();
  });

  it("clearing the faults lets a held call go on and drops what is armed", async () => {
    await post("/__test/faults", { target: "transition_step", step: "after_new_wrap", mode: "hold" });
    const waiting = faults.steps.hook("after_new_wrap");
    await new Promise((r) => setTimeout(r, 20));
    await post("/__test/faults", { target: "transition_step", step: "after_state_commit", mode: "error" });
    expect((await app.inject({ method: "DELETE", url: "/__test/faults" })).statusCode).toBe(204);
    await waiting;
    await expect(faults.steps.hook("after_state_commit")).resolves.toBeUndefined();
  });
});

describe("GET /__test/limits", () => {
  const throttle = { waitsSeconds: [2, 4, 6, 8], maxFailures: 6, sourceFailureLimit: 5, counterWindowSeconds: 86_400, trustedProxies: [] };
  const production = { ...throttle, waitsSeconds: [30, 60, 120, 3600] };

  it("declares N, M, L, the first, second, third and longest wait, the lifetimes and the production longest wait", async () => {
    const app = Fastify();
    registerLimits(app, { throttle, productionThrottle: production });
    const r = await app.inject({ method: "GET", url: "/__test/limits" });
    expect(r.json()).toEqual({
      N: 1, M: 5, L: 6, firstWaitSeconds: 2, secondWaitSeconds: 4, thirdWaitSeconds: 6, longestWaitSeconds: 8,
      pendingTotpSeconds: 600, recoverySessionSeconds: 600, freshnessSeconds: 600, recoveryHoldSeconds: 86_400, firstBindingHoldSeconds: 86_400, challengeSeconds: 300,
      productionLongestWaitSeconds: 3600,
      // Slice 2d (decision #286): one assertion per passkey sign-in attempt, the shared source limit, five open attempts per source.
      passkeySignIn: { A: 1, S: throttle.sourceFailureLimit, openAttempts: 5 },
    });
    await app.close();
  });

  it("declares the setup code's void count when the entry point hands it in (slice 3: TC-AUTH-052, TC-CRYPT-036 e)", () => {
    expect(limitsOf({ throttle, productionThrottle: production, setupVoidFailures: 10 }).setupVoidFailures).toBe(10);
  });

  it("declares a first-binding hold of its own when the test build shortens it, and the recovery hold stays 24 hours", () => {
    const l = limitsOf({ throttle, productionThrottle: production, firstBindingHoldSeconds: 3600 });
    expect(l.firstBindingHoldSeconds).toBe(3600);
    expect(l.recoveryHoldSeconds).toBe(86_400);
  });

  it("test values: the second wait is shorter than the longest and the third is longer than the second; L is above N + 1", () => {
    const l = limitsOf({ throttle, productionThrottle: production });
    expect(l.secondWaitSeconds as number).toBeLessThan(l.longestWaitSeconds);
    expect(l.thirdWaitSeconds as number).toBeGreaterThan(l.secondWaitSeconds as number);
    expect(l.L).toBeGreaterThan(l.N + 1);
  });

  it("declares the factor counter's own cap when it is lower than the password cap, and no factor object when it is the same", () => {
    const withFactor = limitsOf({ throttle: { ...throttle, factorMaxFailures: 4 }, productionThrottle: production });
    expect(withFactor.L).toBe(6);
    expect(withFactor).toHaveProperty("factor", { N: 1, L: 4, firstWaitSeconds: 2, secondWaitSeconds: 4, thirdWaitSeconds: 6, longestWaitSeconds: 8 });
    expect(limitsOf({ throttle, productionThrottle: production })).not.toHaveProperty("factor");
    expect(limitsOf({ throttle: { ...throttle, factorMaxFailures: 6 }, productionThrottle: production })).not.toHaveProperty("factor");
  });

  it("a schedule with fewer entries declares only what exists", () => {
    const one = limitsOf({ throttle: { ...throttle, waitsSeconds: [5] }, productionThrottle: production });
    expect(one).not.toHaveProperty("secondWaitSeconds");
    expect(one).not.toHaveProperty("thirdWaitSeconds");
    expect(one.longestWaitSeconds).toBe(5);
    expect(limitsOf({ throttle: { ...throttle, waitsSeconds: [5, 9] }, productionThrottle: production })).not.toHaveProperty("thirdWaitSeconds");
  });
});

describe("the seam routes that need the database", () => {
  let e: ToolEnv;
  let app: FastifyInstance;
  let sweeps = 0;
  const TOKEN = "per-run-credential-0123456789";
  beforeAll(async () => {
    e = await startToolEnv();
    app = Fastify();
    const clock = new OffsetClock();
    registerTestSeam(app, {
      pool: e.k.db.pool, clock, env: "test", sessions: createSessions(e.k.db.pool, clock), signer: await memorySigner(), ring: e.ring, keys: e.k.keys,
      embedder: e.embedder, keyringPool: e.kr, hookToken: TOKEN,
      sweep: async () => {
        sweeps++;
        return guardedSweep({ ring: e.ring, db: { query: (sql, params) => e.k.db.pool.query(sql, params) }, keys: e.k.keys, writesPaused: async () => (await writesPausedUntil(e.k.db.pool, e.k.clock)) !== null, log: () => undefined });
      },
      entrySweep: () => sweepOrphanEntries({ pool: e.k.db.app, ring: e.ring, keys: e.k.keys, writesPaused: async () => false }),
    });
    await app.ready();
  });
  afterAll(async () => {
    await app.close();
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
    e.transitionStep.current = undefined;
  });
  const call = (method: "GET" | "POST", url: string, payload?: unknown) =>
    app.inject({ method, url, headers: { "x-witan-test-hook": TOKEN }, ...(payload !== undefined ? { payload: payload as never } : {}) });
  const status = async (name: string) => (await e.k.db.pool.query<{ status: string }>("select u.status from users u join persons p on p.id = u.person_id where p.person_handle = $1", [await handleOfName(e.k, name)])).rows[0]?.status;

  it("POST /__test/users/:name/enable turns a disabled account back on, and answers 404 for an unknown name", async () => {
    expect(await status("dan")).toBe("disabled");
    expect((await call("POST", "/__test/users/dan/enable")).statusCode).toBe(204);
    expect(await status("dan")).toBe("active");
    expect((await call("POST", "/__test/users/dan/disable")).statusCode).toBe(204);
    expect(await status("dan")).toBe("disabled");
    expect((await call("POST", "/__test/users/nobody/enable")).statusCode).toBe(404);
  });

  it("GET /__test/users/:name/handle answers the handle through the real lookup, and the same 404 for an unknown name and a record that does not open", async () => {
    await call("POST", "/__test/users", { username: "handle-probe", password: "pw-one", groups: [] });
    const handle = await handleOfName(e.k, "handle-probe");
    const ok = await call("GET", "/__test/users/HANDLE-PROBE/handle");
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toEqual({ handle });
    const unknown = await call("GET", "/__test/users/nobody-here/handle");
    await e.k.db.pool.query("delete from account_records where person_handle = $1", [handle]);
    const unreadable = await call("GET", "/__test/users/handle-probe/handle");
    expect([unknown.statusCode, unreadable.statusCode]).toEqual([404, 404]);
    expect(unreadable.body).toBe(unknown.body);
  });

  it("POST /__test/users/:name/password sets the hash, the length flag and the epoch through the sealed change, raises the floor, and writes no audit record and no notice", async () => {
    await call("POST", "/__test/users", { username: "pw-probe", password: "pw-one", groups: [] });
    const handle = (await handleOfName(e.k, "pw-probe")) as string;
    const store = new AccountRecordStore({ pool: e.k.db.pool, keys: e.k.keys, ring: e.ring, clock: e.k.clock, report: async () => undefined });
    const count = async (table: string): Promise<number> => Number((await e.k.db.pool.query(`select count(*)::int as n from ${table}`)).rows[0].n);
    const [audits, notices] = [await count("audit_records"), await count("notices")];
    const before = await store.openRecord(handle as never);
    if (before.kind !== "ok") throw new Error("no record");
    const long = "a passphrase of fifteen or more";
    expect((await call("POST", "/__test/users/pw-probe/password", { password: long })).statusCode).toBe(204);
    const after = await store.openRecord(handle as never);
    if (after.kind !== "ok") throw new Error("no record");
    expect(after.record.passwordEpoch).toBe((before.record.passwordEpoch as number) + 1);
    expect(after.record.passwordLong).toBe(true);
    expect(after.record.generation).toBe(before.record.generation + 1);
    expect(await argonVerify(after.record.passwordHash as string, long)).toBe(true);
    expect(Number((await e.kr.query("select floor from record_floors where person_handle = $1", [handle])).rows[0].floor)).toBe(after.record.generation);
    expect((await call("POST", "/__test/users/pw-probe/password", { password: "short one" })).statusCode).toBe(204);
    const short = await store.openRecord(handle as never);
    expect(short.kind === "ok" && short.record.passwordLong).toBe(false);
    expect([await count("audit_records"), await count("notices")]).toEqual([audits, notices]);
    // The body is exactly one password; an unknown name is 404; a record that does not open is 404 and changes nothing.
    expect((await call("POST", "/__test/users/pw-probe/password", { password: "x", extra: 1 })).statusCode).toBe(400);
    expect((await call("POST", "/__test/users/pw-probe/password", {})).statusCode).toBe(400);
    expect((await call("POST", "/__test/users/nobody-here/password", { password: "x" })).statusCode).toBe(404);
    await e.k.db.pool.query("delete from account_records where person_handle = $1", [handle]);
    expect((await call("POST", "/__test/users/pw-probe/password", { password: "x" })).statusCode).toBe(404);
    void argonHash;
  });

  it("POST /__test/sweep runs one pass (204); without a sweep configured it is 501", async () => {
    const before = sweeps;
    expect((await call("POST", "/__test/sweep")).statusCode).toBe(204);
    expect(sweeps).toBe(before + 1);
    const bare = Fastify();
    const clock = new OffsetClock();
    registerTestSeam(bare, { pool: e.k.db.pool, clock, env: "test", sessions: createSessions(e.k.db.pool, clock), signer: await memorySigner(), ring: e.ring, hookToken: TOKEN });
    expect((await bare.inject({ method: "POST", url: "/__test/sweep", headers: { "x-witan-test-hook": TOKEN } })).statusCode).toBe(501);
    await bare.close();
  });

  it("POST /__test/sweep also runs the orphan lookup entry sweep: an entry that maps to no account and is past its grace is removed, a young one is not (TC-CRYPT-034 d)", async () => {
    const mac = e.k.keys.builtinNameMac("orphan-probe");
    const handle = "ph_orphan_probe_0000000000000000";
    const there = async (): Promise<number> => Number((await e.kr.query("select count(*)::int as n from builtin_lookup where mac = $1", [mac])).rows[0].n);
    await e.kr.query("insert into builtin_lookup (mac, person_handle) values ($1, $2)", [mac, handle]);
    expect((await call("POST", "/__test/sweep")).statusCode).toBe(204);
    expect(await there()).toBe(1); // within the grace
    await e.kr.query("update builtin_lookup set created_at = now() - interval '1000 seconds' where mac = $1", [mac]);
    expect((await call("POST", "/__test/sweep")).statusCode).toBe(204);
    expect(await there()).toBe(0);
  });

  it("a transition that stops before its last step leaves an old wrap that inspect counts, wrapAgeSeconds ages, and one sweep pass removes", async () => {
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "T", content: "c" });
    const inspect = async () => ((await call("GET", `/__test/inspect/${id}`)).json() as { stores: { wraps: number; old_wraps: number } }).stores;
    expect(await inspect()).toMatchObject({ wraps: 1, old_wraps: 0 });
    e.transitionStep.current = (n) => {
      if (n === "before_old_wrap_removal") throw new Error("injected");
    };
    // The proposal commits, and the removal of the old wrap fails: two wraps, one of them old.
    await e.call("brain_propose", { item_id: id, target_scope_id: e.w.scopes.fin }, { person: e.w.alice });
    e.transitionStep.current = undefined;
    expect(await inspect()).toMatchObject({ wraps: 2, old_wraps: 1 });
    // Young: a pass leaves it. Aged beyond the grace: the pass removes exactly the old one.
    expect((await call("POST", "/__test/sweep")).statusCode).toBe(204);
    expect(await inspect()).toMatchObject({ wraps: 2, old_wraps: 1 });
    expect((await call("POST", "/__test/tamper", { store: "keyring", versionId: id, wrapAgeSeconds: 3600 })).statusCode).toBe(204);
    expect((await call("POST", "/__test/sweep")).statusCode).toBe(204);
    expect(await inspect()).toMatchObject({ wraps: 1, old_wraps: 0 });
    const got = await e.call("brain_get", { item_id: id }, { person: e.w.alice });
    expect(got.isError).toBe(false); // the pending version is still readable
  });

  it("wrapAgeSeconds is validated: a negative, fractional or non-number age, an unknown version and a missing wrap are 400", async () => {
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "T", content: "c" });
    for (const age of [-1, 1.5, "10", null, 40_000_000]) {
      expect((await call("POST", "/__test/tamper", { store: "keyring", versionId: id, wrapAgeSeconds: age })).statusCode, String(age)).toBe(400);
    }
    expect((await call("POST", "/__test/tamper", { store: "keyring", versionId: "iv_nope", wrapAgeSeconds: 10 })).statusCode).toBe(400);
  });
});

describe("the release code names nothing of the test build (TC-AUTH-034 (a))", () => {
  it("no source file outside src/test-seam holds a route prefix, a directory name, a setting prefix or a seam fault name", () => {
    const root = new URL("../src/", import.meta.url);
    const names = ["/__test", "test-seam", "WITAN_TEST_", "transition_step", "wrapAgeSeconds", "nothing_held", "old_wraps", "sign_in_entry_handle_unchecked", "credential_entry"];
    const walk = (dir: URL): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? (d.name === "test-seam" ? [] : walk(new URL(`${d.name}/`, dir))) : [new URL(d.name, dir).pathname]));
    const hits = walk(root).flatMap((f) => names.filter((n) => readFileSync(f, "utf8").includes(n)).map((n) => `${f.slice(root.pathname.length)}: ${n}`));
    expect(hits).toEqual([]);
  });

  it("the release build emits none of the unchecked-entry fault's hook, lookup or skip (decision #287; Rex 3, Kai N4, Cass N-A5)", () => {
    const pkg = fileURLToPath(new URL("..", import.meta.url));
    // Under node_modules (ignored by git), as the flush test builds.
    const out = join(pkg, "node_modules", ".cache", `release-scan-${String(process.pid)}`);
    mkdirSync(out, { recursive: true });
    try {
      execFileSync(join(pkg, "..", "..", "node_modules", ".bin", "tsc"), ["-p", "tsconfig.build.json", "--outDir", out], { cwd: pkg, stdio: "pipe" });
      const walk = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? walk(join(dir, d.name)) : d.name.endsWith(".js") ? [join(dir, d.name)] : []));
      const files = walk(out);
      expect(files.some((f) => f.endsWith(join("accounts", "guard.js")))).toBe(true);
      const names = ["sign_in_entry_handle_unchecked", "entryHandleUnchecked", "entryUnchecked", "holderEntryLookup", "uncheckedEntryRecords", "unchecked-entry"];
      const hits = files.flatMap((f) => names.filter((n) => readFileSync(f, "utf8").includes(n)).map((n) => `${f.slice(out.length + 1)}: ${n}`));
      expect(hits).toEqual([]);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  }, 120_000);
});

describe("what the seam must not do (REQ-SEC-068 item 7)", () => {
  const FORBIDDEN = /totp|passkey|webauthn|credential|recovery|factor|authenticator|secret|enrol/i;
  it("no route of the table names a factor, a credential, a recovery code or an enrolment", () => {
    const offenders = SEAM_ROUTES.map(([m, p]) => `${m} ${p}`).filter((r) => FORBIDDEN.test(r));
    expect(offenders).toEqual([]);
  });
  it("no seam module imports the account or crypto code (the limits route reads constants only), and none reads or writes the account, sign-in, notice or step-up state (Kai N2)", () => {
    // `index.ts` too (Kai N2): its one delete block, which removes a whole person with the rows that name them, is the only place that may name them.
    const indexText = readFileSync(new URL("../src/test-seam/index.ts", import.meta.url), "utf8");
    const deleteBlock = /app\.delete\("\/__test\/users\/:username"[\s\S]*?\n {2}\}\);\n/.exec(indexText)?.[0] ?? "";
    expect(deleteBlock.length).toBeGreaterThan(0);
    expect(/account_records|account_guard|passkey_state|signin_attempts|webauthn_challenges|source_guard|notices|second_factor_at|factor_kind|session_kind/.test(indexText.replace(deleteBlock, "")), "index.ts").toBe(false);
    for (const f of ["tamper.ts", "inspect.ts", "limits.ts"]) {
      const text = readFileSync(new URL(`../src/test-seam/${f}`, import.meta.url), "utf8");
      const imports = [...text.matchAll(/from\s+"([^"]+)"/g)].map((m) => m[1] as string);
      // limits.ts reads constants only: the waits, the lifetimes, the hold and (slice 2d) the open passkey sign-in bound.
      const bad = imports.filter((i) => /\/crypto\//.test(i) || (/\/accounts\//.test(i) && !(f === "limits.ts" && /accounts\/(waits|lifetimes|hold|passkey-signin)\.js$/.test(i))));
      expect(bad, f).toEqual([]);
      expect(/account_records|account_guard|passkey_state|signin_attempts|webauthn_challenges|source_guard|notices|second_factor_at|factor_kind|session_kind/.test(text), f).toBe(false);
    }
  });
  it("no seam module writes a name or a hash except through the real creation and password paths, and the release entry point names no fault hook (REQ-SEC-068 item 6)", () => {
    const dir = new URL("../src/test-seam/", import.meta.url);
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".ts"))) {
      const text = readFileSync(new URL(f, dir), "utf8");
      expect(/password_hash|insert into users[^;]*username|update users set[^;]*(username|password)/i.test(text.replace(/\/\/.*$/gm, "")), `${f} writes a name or hash column`).toBe(false);
      if (f !== "index.ts") expect(/\bsetPassword\b|\bhashPassword\b|\bpasswordHash\b/.test(text), `${f} sets a hash`).toBe(false);
    }
    const release = readFileSync(new URL("../src/index.ts", import.meta.url), "utf8");
    expect(/accountStep|upgradeFault|upgradeAfterCutover|WITAN_TEST_FAULT/.test(release)).toBe(false);
    // Slice 2d (decision #287, AB44): the guard's step points, the store wrapper of the unchecked-entry fault, and the start-time backfill fault, are never handed over by the
    // release entry point, so each is undefined there.
    expect(/guardStep|wrapAccounts|credentialBackfillFault|transitionStep/.test(release)).toBe(false);
  });
});
