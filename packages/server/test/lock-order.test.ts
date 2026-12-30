// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { bindPasskey, confirmTotp, issueRecoveryCodes, removeFactor, startTotp } from "../src/accounts/enrol.js";
import { Guard } from "../src/accounts/guard.js";
import { recoverSignin } from "../src/accounts/recover.js";
import { newRecoverySet } from "../src/accounts/recovery.js";
import { AccountRecordStore, CREDENTIAL_LOCK_CLASS } from "../src/accounts/store.js";
import { rlsSettingsOf } from "../src/authz/context.js";
import { accountDetail, disableAccount, enableAccount, saveRoles, type AccountServiceDeps } from "../src/admin/accounts.js";
import { agentDetail, approveAgent, blockAgent, saveAgentGrants, unblockAgent } from "../src/admin/agents.js";
import type { AdminActor, AgentRef, FormToken, GroupId, ScopeId } from "../src/admin/api.js";
import { issueForm } from "../src/admin/forms.js";
import { addMembers, createGroup, deleteGroup, groupDetail, NEW_GROUP_REF, removeMember, renameGroup } from "../src/admin/groups.js";
import { addSteward, createScope, mapGroup, NEW_SCOPE_REF, removeSteward, scopeDetail, unmapGroup } from "../src/admin/scopes.js";
import { recordRedemption } from "../src/agents/registry.js";
import { LOCK_ORDER, lockRank } from "../src/db/lock-order.js";
import { createTransitionPool } from "../src/db/pool.js";
import { runtimeConfig } from "../src/db/roles.js";
import { makeIntegrityReporter } from "../src/items/integrity.js";
import { transitionVersion } from "../src/items/transition.js";
import { SoftAuthenticator } from "./helpers/authenticator.js";
import { passkeySignin, NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "./helpers/factors.js";
import { createOAuthStore, type OAuthError } from "../src/oauth/refresh.js";
import { firstLocks, lockedTable, outOfOrder, traced } from "./helpers/lock-trace.js";
import { startToolEnv, type ToolEnv } from "./helpers/tools.js";
import { proposeSpec } from "./helpers/transitions.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

// BP-26 fix round 1, item 5 (Cass I3, Remy 4; plan global constraints "one lock order everywhere"): the order is written once in `src/db/lock-order.ts`,
// and these tests trace the statements of the paths of Tasks 1, 6 and 7 and fail if one takes a lock out of it. Tasks 11 to 15 add theirs when built.
describe("the lock order", () => {
  it("is the order Cass wrote: the credential locks (slice 2d, Rex 2), persons, record, guard, versions, attempts, passkey sign-ins (slice 2d), sessions, source, challenges, passkey state, notices, audit head", () => {
    const slice3 = ["org", "admin_forms", "groups", "users", "group_members", "scopes", "scope_groups", "scope_stewards", "agents", "agent_grants", "agent_grants_before_reset", "oauth_sessions", "oauth_refresh_tokens"];
    expect(LOCK_ORDER.filter((t) => !["proposals", "declassifications", ...slice3].includes(t))).toEqual([
      "credential_locks",
      "persons",
      "account_records",
      "account_guard",
      "item_versions",
      "signin_attempts",
      "passkey_signins",
      "page_sessions",
      "source_guard",
      "webauthn_challenges",
      "passkey_state",
      "notices",
      "audit_chain_head",
    ]);
    expect(lockRank("persons")).toBeLessThan(lockRank("account_records"));
    expect(lockRank("no_such_table")).toBe(-1);
  });

  // Slice 3 plan, "Lock order" items 4 to 6: the org row, the form row, then the 2c rows, then the directory and authorisation rows, before versions.
  it("places the slice 3 rows: org, admin form, the credential locks (slice 2d), persons ... guard, groups, users, members, scopes, mappings, stewards, agents, grants, then versions", () => {
    const order = ["org", "admin_forms", "credential_locks", "persons", "account_records", "account_guard", "groups", "users", "group_members", "scopes", "scope_groups", "scope_stewards", "agents", "agent_grants", "agent_grants_before_reset", "item_versions"];
    expect(LOCK_ORDER.filter((t) => order.includes(t))).toEqual(order);
    expect(lockRank("page_sessions")).toBeLessThan(lockRank("oauth_sessions"));
    expect(lockRank("oauth_refresh_tokens")).toBeLessThan(lockRank("notices"));
  });

  it("the tracer reads locks and writes, not plain reads or plain inserts", () => {
    expect(lockedTable("select 1 from persons where person_handle = $1 for share")).toBe("persons");
    expect(lockedTable("select a, b\n from account_guard where subject = $1 for update")).toBe("account_guard");
    expect(lockedTable("update page_sessions set second_factor_at = $2 where id = $1")).toBe("page_sessions");
    expect(lockedTable("insert into source_guard (source) values ($1) on conflict do nothing")).toBe("source_guard");
    expect(lockedTable("insert into page_sessions (id) values ($1)")).toBeNull();
    // The lock of `for update of x` is on the outer query's table aliased x, never on a table a subquery reads (BP-39).
    expect(lockedTable("select u.a, (select array_agg(s.id) from scope_stewards s where s.p = u.p) as st from users u join persons p on p.id = u.p where p.h = $1 for update of u")).toBe("users");
    expect(lockedTable("select a.ref from agents a left join oauth_clients c on c.client_id = a.client_id where a.ref = $1 for update of a")).toBe("agents");
    expect(lockedTable("select x, (select 1 from scope_stewards) from groups where id = $1 for share")).toBe("groups");
    expect(lockedTable(`select pg_advisory_xact_lock(${CREDENTIAL_LOCK_CLASS}, $1)`)).toBe("credential_locks");
    expect(lockedTable("select pg_advisory_xact_lock($1)")).toBeNull();
    expect(lockedTable("select 1 from persons where person_handle = $1")).toBeNull();
    expect(outOfOrder(["persons", "account_records", "account_guard"])).toEqual([]);
    expect(outOfOrder(["account_guard", "persons"])).toEqual(["persons"]);
  });

  // BP-51 (Sol Z6): pg-pool installs a fresh `release` on every checkout, so the tracer must wrap it on every traced checkout, not only the first, or a
  // later lease of the same client by code that does not use the tracer (the store, the sessions) lands in the log of the last traced transaction.
  it("the tracer stops logging when any traced lease is released, so a later untraced lease reaches no traced log", async () => {
    const statements: string[] = [];
    const client = { query: (text: string) => (statements.push(text), Promise.resolve({ rows: [] })), release: () => undefined } as unknown as PoolClient;
    // Like pg-pool: one idle client, and a new `release` function on every checkout.
    const checkout = (): PoolClient => {
      client.release = () => undefined;
      return client;
    };
    const real = { connect: () => Promise.resolve(checkout()) } as unknown as Pool;
    const t = traced(real);
    for (let lease = 1; lease <= 3; lease++) {
      const c = await t.pool.connect();
      await c.query(`select ${lease} from persons for share`);
      c.release();
      // The same client, taken without the tracer.
      const u = await real.connect();
      await u.query(`update page_sessions set id = ${lease}`);
      u.release();
    }
    expect(t.trace.transactions).toEqual([["select 1 from persons for share"], ["select 2 from persons for share"], ["select 3 from persons for share"]]);
    expect(statements).toHaveLength(6);
  });
});

describe("Task 1: a version transition locks its version row first, and takes the rest after it", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });

  it("a propose locks item_versions, then proposals and declassifications, in the order", async () => {
    await e.reset();
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "T", content: "c" });
    const real = createTransitionPool(runtimeConfig(e.k.db.cfg));
    const t = traced(real);
    try {
      const spec = { ...proposeSpec(id, e.w.scopes.fin), settings: rlsSettingsOf({ person: e.w.alice, ownScope: e.w.scopes.priv.alice, readScopes: [], privateReadable: true }) };
      expect(await transitionVersion({ keys: e.k.keys, ring: e.ring, pool: t.pool, bounds: e.k.db.cfg.transition }, spec)).toEqual({ kind: "done" });
    } finally {
      await real.end();
    }
    expect(t.trace.transactions).toHaveLength(1);
    const locks = firstLocks(t.trace.transactions[0] ?? []);
    expect(locks[0]).toBe("item_versions");
    expect(outOfOrder(locks)).toEqual([]);
  });
});

describe("Tasks 6 and 7: second-factor attempts lock persons, the record, then the guard or owner row, then the source row", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
  });
  afterAll(async () => {
    await w.stop();
  });

  /** The lock sequences of the transactions that locked a person row `for share` (the verification transactions). */
  const verifications = (t: ReturnType<typeof traced>["trace"]) => t.transactions.map((s) => firstLocks(s)).filter((l) => l[0] === "persons" && l.length > 1);

  it("Task 6: a TOTP at sign-in and at step-up take persons, account_records, account_guard in that order", async () => {
    const t = traced(w.k.db.app);
    await w.boot({ throttle: NO_WAIT, guardPool: t.pool });
    const name = uniq("totp");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(303);
    w.clock.advance(11 * 60);
    await b.req("GET", "/stepup");
    expect((await b.req("POST", "/stepup", { code: w.code(secret, 1) })).statusCode).toBe(303);
    expect((await b.req("POST", "/stepup", { code: "000000" })).statusCode).toBe(401); // a failure takes the same locks
    const runs = verifications(t.trace);
    expect(runs.length).toBeGreaterThanOrEqual(3);
    for (const locks of runs) {
      expect(locks.slice(0, 3)).toEqual(["persons", "account_records", "account_guard"]);
      expect(outOfOrder(locks)).toEqual([]);
    }
  });

  it("Task 7: a passkey at sign-in, a refused one, and one at step-up take persons, account_records, the guard or owner row, source_guard, then the challenge and passkey state", async () => {
    const t = traced(w.k.db.app);
    await w.boot({ throttle: NO_WAIT, guardPool: t.pool });
    const name = uniq("pk");
    const h = await w.mkUser(name);
    const auth = new SoftAuthenticator();
    await w.bindPasskey(h, auth);
    const ask = async (b: ReturnType<FactorWorld["browser"]>, purpose: "signin" | "stepup") => {
      const r = await b.json("/webauthn/options", { purpose });
      expect(r.statusCode).toBe(200);
      return r.json<{ challenge: string }>().challenge;
    };
    // A refused assertion at sign-in, then a right one.
    const refused = w.browser();
    expect((await refused.signin(name, PASSWORD)).statusCode).toBe(200);
    const bad = await ask(refused, "signin");
    expect((await refused.json("/webauthn/verify", { purpose: "signin", response: auth.assert(bad, { badSignature: true }) })).statusCode).toBe(401);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD)).statusCode).toBe(200);
    const ok = await ask(b, "signin");
    expect((await b.json("/webauthn/verify", { purpose: "signin", response: auth.assert(ok, { counter: 0 }) })).statusCode).toBe(200);
    // At step-up, on the page session.
    w.clock.advance(11 * 60);
    await b.req("GET", "/stepup");
    const step = await ask(b, "stepup");
    expect((await b.json("/webauthn/verify", { purpose: "stepup", response: auth.assert(step) })).statusCode).toBe(200);
    const runs = verifications(t.trace);
    expect(runs.length).toBeGreaterThanOrEqual(3);
    for (const locks of runs) {
      // Slice 2d (Kai I6): the user row for share after the record, for the status read on the verification's transaction.
      expect(locks.slice(0, 3)).toEqual(["persons", "account_records", "users"]);
      // A passkey's failures count on the sign-in attempt, never on the account (S3, REQ-SEC-075 item 3); a step-up counts on the page session.
      expect(["signin_attempts", "page_sessions"]).toContain(locks[3]);
      expect(locks).toContain("source_guard");
      expect(locks.indexOf("source_guard")).toBeLessThan(locks.indexOf("webauthn_challenges"));
      expect(outOfOrder(locks)).toEqual([]);
    }
  });
  it("slice 2d: a passkey sign-in with no name, right, refused and with an unknown credential, takes persons, the record, users, the owner row, source_guard, the challenge, then (on success only) passkey_state", async () => {
    const t = traced(w.k.db.app);
    await w.boot({ throttle: NO_WAIT, guardPool: t.pool });
    const h = await w.mkUser(uniq("pkn"));
    const auth = new SoftAuthenticator();
    await w.bindPasskey(h, auth);
    const r = await w.store.openRecord(h);
    if (r.kind !== "ok" || !r.record.webauthnUserId) throw new Error("no user id");
    const userHandle = r.record.webauthnUserId;
    expect((await passkeySignin(w.browser("10.74.0.1"), auth, userHandle)).statusCode).toBe(200);
    const refused = w.browser("10.74.0.2");
    await refused.req("GET", "/signin");
    const o = (await refused.json("/webauthn/options", { purpose: "passkey" })).json<{ challenge: string }>();
    expect((await refused.json("/webauthn/verify", { purpose: "passkey", response: auth.assert(o.challenge, { userHandle, badSignature: true }) })).statusCode).toBe(401);
    expect((await passkeySignin(w.browser("10.74.0.3"), new SoftAuthenticator(), userHandle)).statusCode).toBe(401);
    const runs = verifications(t.trace).filter((locks) => locks.includes("passkey_signins"));
    expect(runs.length).toBe(3);
    for (const locks of runs) {
      expect(locks.slice(0, 4)).toEqual(["persons", "account_records", "users", "passkey_signins"]);
      expect(locks.indexOf("source_guard")).toBeLessThan(locks.indexOf("webauthn_challenges"));
      expect(outOfOrder(locks)).toEqual([]);
    }
    // The counter row is locked only by the assertion that passed every check, after the challenge (Sol 1); the two failures never lock it.
    expect(runs.map((locks) => locks.includes("passkey_state"))).toEqual([true, false, false]);
    expect(runs[0]?.indexOf("webauthn_challenges")).toBeLessThan(runs[0]?.indexOf("passkey_state") ?? -1);
    // The options path (Kai I2, Remy I-R1, Rex 1): a fresh owner and one reused through its cookie. The reuse locks the owner row before the source row,
    // as the verify does, so an options request and a verify of one owner cannot wait for each other.
    t.trace.transactions.length = 0;
    const tabs = w.browser("10.74.0.4");
    await tabs.req("GET", "/signin");
    for (let i = 0; i < 2; i++) expect((await tabs.json("/webauthn/options", { purpose: "passkey" })).statusCode).toBe(200);
    const options = t.trace.transactions.map((s) => firstLocks(s)).filter((locks) => locks.includes("passkey_signins") || locks.includes("source_guard"));
    expect(options.some((locks) => locks[0] === "passkey_signins"), "the reuse was traced").toBe(true);
    for (const locks of options) expect(outOfOrder(locks)).toEqual([]);
    await w.boot({ throttle: NO_WAIT });
  });
  it("Task 12: every enrolment action (start, confirm that replaces, passkey bind, removal, new recovery codes) locks persons, the record, the guard row, the sessions, the passkey state, then the notices", async () => {
    const t = traced(w.k.db.app);
    const store = new AccountRecordStore({ pool: t.pool, keys: w.k.keys, ring: w.ring, clock: w.clock, report: makeIntegrityReporter({ pool: w.k.db.app, ring: w.ring, clock: w.clock }) });
    const deps = { store, sessions: w.sessions, audit: w.audit.audit, clock: w.clock };
    const h = await w.mkUser(uniq("en"));
    await w.bindTotp(h);
    const made = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" });
    await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" }); // another session to revoke
    const session = (await w.sessions.getPageSession(made.cookie))!;
    const started = await startTotp(deps, session);
    expect(started.kind).toBe("ok");
    const secret = started.kind === "ok" ? started.value.secret : "";
    expect((await confirmTotp(deps, session, w.code(secret))).kind).toBe("ok");
    const reg = { credentialId: randomUUID().replace(/-/g, ""), publicKey: "AAAA", alg: -7, backupEligible: false, counter: 0 };
    expect((await bindPasskey(deps, session, reg, "k")).kind).toBe("ok");
    const ref = (await w.store.openRecord(h).then((r) => (r.kind === "ok" ? r.record.passkeys[0]?.ref : undefined))) ?? "";
    expect((await removeFactor(deps, session, { factor: ref })).kind).toBe("ok");
    expect((await issueRecoveryCodes(deps, session)).kind).toBe("ok");
    const runs = t.trace.transactions.map((x) => firstLocks(x)).filter((l) => l.includes("persons"));
    expect(runs.length).toBeGreaterThanOrEqual(5);
    for (const locks of runs) {
      expect(locks.filter((x) => x !== "credential_locks").slice(0, 2)).toEqual(["persons", "account_records"]);
      expect(outOfOrder(locks)).toEqual([]);
    }
    // Rex 2: the bind takes the credential lock before persons; the removal's entry cleanup takes it, re-reads the record for share inside a savepoint
    // and rolls back to it (the row lock goes before the keyring delete, rule 7), then commits.
    expect(runs.filter((l) => l[0] === "credential_locks")).toHaveLength(1);
    const cleanups = t.trace.transactions.filter((x) => firstLocks(x)[0] === "credential_locks" && !firstLocks(x).includes("persons"));
    expect(cleanups).toHaveLength(1);
    const cleanup = (cleanups[0] ?? []).map((x) => x.replace(/\s+/g, " ").trim().toLowerCase());
    expect(firstLocks(cleanups[0] ?? [])).toEqual(["credential_locks", "account_records"]);
    const recheck = cleanup.findIndex((x) => /from account_records .* for share/.test(x));
    expect(cleanup.indexOf("savepoint entry_recheck")).toBeLessThan(recheck);
    expect(cleanup.indexOf("rollback to savepoint entry_recheck")).toBeGreaterThan(recheck);
    expect(cleanup.at(-1)).toBe("commit");
    // The replacing confirm and the removal took the guard row, the sessions and the notices, in that order.
    const widest = runs.reduce((a, b) => (b.length > a.length ? b : a));
    expect(widest.filter((x) => ["account_guard", "page_sessions", "passkey_state"].includes(x)).length).toBeGreaterThanOrEqual(2);
  });
  it("Task 4: a record change locks persons then the record and raises the floor only after its commit; an open holds the record row for share and reads the key and floor before it ends", async () => {
    const t = traced(w.k.db.app);
    const store = new AccountRecordStore({ pool: t.pool, keys: w.k.keys, ring: w.ring, clock: w.clock, report: makeIntegrityReporter({ pool: w.k.db.app, ring: w.ring, clock: w.clock }) });
    const h = await w.mkUser(uniq("t4"));
    const statementsAtRaise: string[] = [];
    const statementsAtRead: string[] = [];
    const realRaise = w.ring.raiseFloor.bind(w.ring);
    const realRead = w.ring.personKeyAndFloor.bind(w.ring);
    const lastOf = () => (t.trace.transactions.at(-1) ?? []).map((x) => x.replace(/\s+/g, " ").trim().toLowerCase());
    w.ring.raiseFloor = async (...a) => {
      statementsAtRaise.push(lastOf().at(-1) ?? "");
      return realRaise(...a);
    };
    w.ring.personKeyAndFloor = async (...a) => {
      statementsAtRead.push(lastOf().join(" | "));
      return realRead(...a);
    };
    try {
      expect((await store.changeRecord(h, (r) => void (r.holdEventAt = null))).kind).toBe("ok");
      expect(statementsAtRaise).toEqual(["commit"]);
      const change = t.trace.transactions.map((x) => firstLocks(x)).filter((l) => l[0] === "persons");
      expect(change).toHaveLength(1);
      expect(change[0]?.slice(0, 2)).toEqual(["persons", "account_records"]);
      statementsAtRead.length = 0;
      t.trace.transactions.length = 0;
      expect((await store.openRecord(h)).kind).toBe("ok");
      // The row is held for share when the keyring is read, and the transaction has not ended.
      expect(statementsAtRead).toHaveLength(1);
      expect(statementsAtRead[0]).toMatch(/from account_records where person_handle = \$1 for share/);
      expect(statementsAtRead[0]).not.toMatch(/commit|rollback/);
    } finally {
      w.ring.raiseFloor = realRaise;
      w.ring.personKeyAndFloor = realRead;
    }
  });
  it("Task 13: a recovery code at sign-in, wrong and right, locks persons, the record, the guard row, the sessions, then the notices, as one change", async () => {
    const t = traced(w.k.db.app);
    const store = new AccountRecordStore({ pool: t.pool, keys: w.k.keys, ring: w.ring, clock: w.clock, report: makeIntegrityReporter({ pool: w.k.db.app, ring: w.ring, clock: w.clock }) });
    const deps = { store, guard: w.guard, sessions: w.sessions, audit: w.audit.audit, clock: w.clock };
    const h = await w.mkUser(uniq("rv"));
    await w.bindTotp(h);
    const set = newRecoverySet(h);
    await w.store.changeRecord(h, (r) => void (r.recoveryHashes = set.hashes));
    await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" }); // another session to revoke
    expect((await recoverSignin(deps, h, "ABCD-EFGH-JKMN-PQRS", { verifiedEpoch: 1 })).kind).toBe("wrong");
    expect((await recoverSignin(deps, h, set.codes[0] as string, { verifiedEpoch: 1 })).kind).toBe("ok");
    const runs = t.trace.transactions.map((x) => firstLocks(x)).filter((l) => l[0] === "persons");
    expect(runs).toHaveLength(2);
    for (const locks of runs) {
      expect(locks.slice(0, 3)).toEqual(["persons", "account_records", "account_guard"]);
      expect(outOfOrder(locks)).toEqual([]);
    }
    expect(runs[1]).toContain("page_sessions");
  });

  it("Task 14: the failure that reaches the factor cap locks persons and the record `for share`, then the guard row, the sessions and the notices, with the audit append last", async () => {
    const t = traced(w.k.db.app);
    const guard = new Guard({ pool: t.pool, clock: w.clock, keys: w.k.keys, throttle: { ...NO_WAIT, factorMaxFailures: 2 }, audit: w.audit.audit });
    const h = await w.mkUser(uniq("cap"));
    await w.bindTotp(h);
    await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" });
    const deps = { accounts: w.store, sessions: w.sessions, onSuccess: async () => true };
    expect((await guard.attemptTotp(h, "000000", deps)).kind).toBe("wrong");
    expect((await guard.attemptTotp(h, "000000", deps)).kind).toBe("wrong");
    const runs = t.trace.transactions.map((x) => firstLocks(x)).filter((l) => l[0] === "persons");
    expect(runs).toHaveLength(2);
    for (const locks of runs) {
      expect(locks.slice(0, 3)).toEqual(["persons", "account_records", "account_guard"]);
      expect(outOfOrder(locks)).toEqual([]);
    }
    expect(runs[1]).toContain("page_sessions");
    expect(runs[0]).not.toContain("page_sessions");
    // The audit append is the last thing the transaction that disabled the factor does before its commit.
    const statements = (t.trace.transactions.at(-1) ?? []).filter((s) => !/^\s*commit/i.test(s));
    expect(statements.at(-1) ?? "").toMatch(/audit/i);
  });
});

// BP-39 (slice 3) Tasks 8, 10 and 11: every admin action takes the org row, then its form row, then the rows it changes in the order, with its audit append last.
describe("slice 3 admin actions: the org row, the form, then accounts, groups, scopes, mappings, stewards, agents and grants in the order", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  // REQ-SEC-086: the sign-in behind a code holds its agent's entry, then its page session (`agents` before `page_sessions` in the order). Its one
  // statement runs outside a traced connection, so the order is read from what it holds while it waits.
  it("starting a session family waits on a block of its agent, holding no page session yet, and then starts none", async () => {
    const host = `${uniq("block")}.example`;
    const clientId = `https://${host}/client.json`;
    await recordRedemption(w.k.db.app, w.k.keys.currentOrgId, { clientId, name: "c", redirectUris: [`https://${host}/cb`], host, source: "cimd", tokenEndpointAuthMethod: "none" });
    const handle = await w.mkUser(uniq("sf"));
    const page = await w.sessions.createPageSession(handle, { factorKind: "totp", secondFactorAt: w.clock.now() });
    const block = await w.k.db.app.connect();
    try {
      await block.query("begin");
      await block.query("update agents set status = 'blocked', return_status = 'new' where client_id = $1", [clientId]);
      let settled = false;
      const family = createOAuthStore(w.k.db.app, w.clock)
        .startFamily(handle, clientId, { expiresAt: new Date(w.clock.now().getTime() + 60_000), authMethod: "none", pageSessionId: page.id })
        .then(() => "a family", (e: unknown) => (e as OAuthError).code)
        .finally(() => (settled = true));
      for (let i = 0; i < 500 && !settled && !(await w.k.db.pool.query("select 1 from pg_stat_activity where wait_event_type = 'Lock' and datname = current_database()")).rowCount; i++) await new Promise((r) => setTimeout(r, 10));
      expect(settled, "it waits for the block").toBe(false);
      expect((await w.k.db.pool.query("select 1 from page_sessions where id = $1 for update nowait", [page.id])).rowCount).toBe(1);
      await block.query("commit");
      expect(await family).toBe("invalid_grant");
    } finally {
      await block.query("rollback").catch(() => undefined);
      block.release();
    }
  });

  it("account, group, scope, steward and agent actions never take a lock out of the order", async () => {
    const t = traced(w.k.db.app);
    const d: AccountServiceDeps = { pool: t.pool, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: (h) => w.guard.totpDisabled(h), sessions: w.sessions };
    const handle = await w.mkUser(uniq("adm"), { admin: true });
    await w.bindTotp(handle);
    const a = { handle, pageSessionId: (await w.sessions.createPageSession(handle, { factorKind: "totp", secondFactorAt: w.clock.now() })).id } as AdminActor;
    const done = (r: { kind: string }) => expect(r.kind).toBe("done");
    const need = <T>(v: T | undefined): T => {
      if (v === undefined) throw new Error("a form is not offered");
      return v;
    };

    const member = await w.mkUser(uniq("mem"));
    const made = await createGroup(d, a, await issueForm(d.pool, a.pageSessionId, "group.create", NEW_GROUP_REF, {}), { name: uniq("Group") });
    const g = (made.kind === "done" ? made.value?.id : undefined) as GroupId;
    done(await renameGroup(d, a, need((await groupDetail(d, a, g))?.forms["group.rename"]), g, { name: uniq("Group") }));
    done(await addMembers(d, a, need((await groupDetail(d, a, g))?.forms["group.member_add"]), g, { handles: [member] }));
    const scoped = await createScope(d, a, await issueForm(d.pool, a.pageSessionId, "scope.create", NEW_SCOPE_REF, {}), { name: uniq("Scope"), group: { existing: g } });
    const sc = (scoped.kind === "done" ? scoped.value?.id : undefined) as ScopeId;
    done(await addSteward(d, a, need((await scopeDetail(d, a, sc))?.forms["steward.add"]), sc, member));
    done(await removeSteward(d, a, need((await scopeDetail(d, a, sc))?.stewardRemoveForms[member]), sc, member));
    done(await saveRoles(d, a, need((await accountDetail(d, a, member))?.forms["account.roles"]), member, { admin: false, stewardOf: [sc] }));
    done(await disableAccount(d, a, need((await accountDetail(d, a, member))?.forms["account.disable"]), member));
    done(await enableAccount(d, a, need((await accountDetail(d, a, member))?.forms["account.enable"]), member));
    done(await removeMember(d, a, need((await groupDetail(d, a, g))?.removeForms[member]), g, member));
    done(await unmapGroup(d, a, need((await scopeDetail(d, a, sc))?.unmapForms[g]), sc, g));
    done(await mapGroup(d, a, need((await scopeDetail(d, a, sc))?.forms["scope.map"]), sc, g));
    done(await unmapGroup(d, a, need((await scopeDetail(d, a, sc))?.unmapForms[g]), sc, g));
    done(await deleteGroup(d, a, need((await groupDetail(d, a, g))?.forms["group.delete"]), g));

    const host = `${uniq("lock")}.example`;
    const clientId = `https://${host}/client.json`;
    await recordRedemption(w.k.db.app, w.k.keys.currentOrgId, { clientId, name: "c", redirectUris: [`https://${host}/cb`], host, source: "cimd", tokenEndpointAuthMethod: "none" });
    const ref = (await w.k.db.pool.query<{ ref: string }>("select ref from agents where client_id = $1", [clientId])).rows[0]?.ref as AgentRef;
    const agentForm = async (kind: "agent.approve" | "agent.grants" | "agent.block" | "agent.unblock"): Promise<FormToken> => need((await agentDetail(d, a, ref))?.forms[kind]);
    done(await approveAgent(d, a, await agentForm("agent.approve"), ref, { cells: [], access: "preset", giveAgain: [] }));
    done(await saveAgentGrants(d, a, await agentForm("agent.grants"), ref, { cells: [{ selector: { kind: "org" }, action: "read", effect: "unset" }, { selector: { kind: "scope", scopeId: sc }, action: "read", effect: "allow" }] }));
    done(await blockAgent(d, a, await agentForm("agent.block"), ref));
    done(await unblockAgent(d, a, await agentForm("agent.unblock"), ref));

    const actions = t.trace.transactions.filter((x) => firstLocks(x)[0] === "org");
    expect(actions).toHaveLength(18);
    for (const statements of actions) {
      const locks = firstLocks(statements);
      expect(locks.slice(0, 2)).toEqual(["org", "admin_forms"]);
      expect(outOfOrder(locks), locks.join(" ")).toEqual([]);
      expect(statements.filter((x) => !/^\s*commit/i.test(x)).at(-1) ?? "").toMatch(/audit/i);
    }
    const all = actions.flatMap((x) => firstLocks(x));
    for (const table of ["account_records", "groups", "users", "group_members", "scopes", "scope_groups", "scope_stewards", "agents", "agent_grants", "agent_grants_before_reset", "oauth_sessions"]) {
      expect(all, table).toContain(table);
    }
  });
});
