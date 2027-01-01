// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test-only routes. Compiled only when WITAN_TEST_SEAM=1; the release image has none of this.
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import type { Sessions } from "../auth/sessions.js";
import type { OffsetClock } from "../clock.js";
import { AccountRecordStore } from "../accounts/store.js";
import { keyForm } from "../accounts/name.js";
import { Credentials } from "../accounts/credentials.js";
import { setPassword } from "../accounts/enrol.js";
import { hashPassword } from "../directory/builtin.js";
import { createBuiltinAccount, type AccountDeps } from "../directory/accounts.js";
import { ensureOrgId } from "../directory/org.js";
import { createGroupRow, ensureOrgScope } from "../items/store.js";
import type { PersonHandle } from "../directory/types.js";
import { registerClient } from "../oauth/clients.js";
import type { KeyService } from "../crypto/key-service.js";
import type { KeyringStore } from "../keyring/store.js";
import { expireReadAuditAt, retimeReadLog } from "./clock-jump.js";
import type { Signer } from "../oauth/signer.js";
import { registerSignHook, seamAllowed } from "./sign-hook.js";
import { registerTamper } from "./tamper.js";
import { credentialMac } from "../accounts/credential-mac.js";
import { groupId, lockGroupNames, personOf, type Q } from "./lookup.js";
import { Faults, registerFaults } from "./faults.js";
import { auditInspector, registerAuditSeam, type AuditSeamDeps } from "./audit-seam.js";
import { registerInspect } from "./inspect.js";
import { registerAgentTexts } from "./agent-texts.js";
import { registerLimits, type LimitsDeps } from "./limits.js";
import { DEFAULT_WAITS_SECONDS, type ThrottleConfig } from "../accounts/waits.js";
import { registerSeeding } from "./seed.js";
import type { Embedder } from "../search/embedder.js";

export class SeamRefused extends Error {}

/** The OAuth client every conformance run signs in with (pre-registered; the CIMD guard stays on). */
export const SEAM_CLIENT_ID = "conformance-client";
export const SEAM_REDIRECT_URI = "http://localhost:8080/cb";

interface SeedBody {
  groups: { name: string; parent?: string }[];
  users: SeedUser[];
}
interface SeedUser {
  username: string;
  password: string;
  groups: string[];
  admin?: boolean;
  steward?: string;
}

function validUser(u: unknown): u is SeedUser {
  const o = u as Partial<SeedUser> | null;
  return (
    typeof o?.username === "string" &&
    o.username !== "" &&
    typeof o.password === "string" &&
    Array.isArray(o.groups) &&
    o.groups.every((g) => typeof g === "string")
  );
}

function parseSeed(b: unknown): SeedBody | null {
  const o = b as Partial<SeedBody> | null;
  if (!o || !Array.isArray(o.users) || !Array.isArray(o.groups)) return null;
  const okGroups = o.groups.every((g) => typeof g?.name === "string" && g.name !== "");
  return okGroups && o.users.every(validUser) ? (o as SeedBody) : null;
}

async function insertUser(db: Q, accountDeps: AccountDeps, u: SeedUser, groupIds: (name: string) => Promise<string | undefined>): Promise<void> {
  // Every group is found before anything is made, so a request with an unknown group leaves no account behind.
  const gids: string[] = [];
  for (const g of u.groups) {
    const gid = await groupIds(g);
    if (!gid) throw new SeamRefused(`unknown group ${g}`);
    gids.push(gid);
  }
  const made = await createBuiltinAccount(accountDeps, { name: u.username, password: u.password, isAdmin: u.admin === true });
  if ("refused" in made) throw new SeamRefused(`account refused: ${made.refused}`);
  const personId = (await db.query<{ id: string }>("select id from persons where person_handle = $1", [made.handle])).rows[0]?.id;
  for (const gid of gids) await db.query("insert into group_members (group_id, person_id) values ($1, $2)", [gid, personId]);
}

export function registerTestSeam(
  app: FastifyInstance,
  deps: {
    pool: Pool;
    clock: OffsetClock;
    env: string | undefined;
    sessions: Sessions;
    signer: Signer;
    ring: KeyringStore;
    keys?: KeyService;
    embedder?: Embedder;
    /** The faults in force; the test entry point passes the same object to the wrappers it hands to `createServer`. */
    faults?: Faults;
    hookToken?: string;
    keyringPool?: Pool;
    /** Has the server's read audit ask the keyring for its key again: a clock jump may have destroyed the one it holds. */
    forgetReadAuditKey?: () => void;
    /** The throttle values of this test build and of the release configuration, for `GET /__test/limits`. */
    limits?: LimitsDeps;
    /** One pass of the stale wrap sweep, with its three guards (`POST /__test/sweep`). */
    sweep?: () => Promise<number>;
    /** One pass of the orphan lookup entry sweep, run by the same route after the wrap sweep (REQ-CRYPT-111 item 2). */
    entrySweep?: () => Promise<number>;
    /** The audit log's collaborators (Task 11): without them the audit routes are not registered. */
    audit?: AuditSeamDeps;
  },
): void {
  if (deps.env !== "test") throw new SeamRefused("the test seam starts only with WITAN_ENV=test");
  const { pool, clock, sessions } = deps;
  /** How every route finds an account by name: through the key form and the lookup entry, as sign-in does. */
  const ident = { pool, keys: deps.keys, ring: deps.ring };
  /** Account creation, as the server does it. Absent without the key service (the account routes then answer 501). */
  const accountDeps = (): AccountDeps | null =>
    deps.keys ? { pool, ring: deps.ring, keys: deps.keys, clock, accounts: new AccountRecordStore({ pool, keys: deps.keys, ring: deps.ring, clock, report: async () => undefined }) } : null;
  // Every seam route, present and future, answers only to loopback or to the per-run credential (REQ-SEC-068 item 2; Cass I-9b-3). The hook is added
  // before any route, and the sign hook keeps its own check so it can record a refused use.
  // The decision uses the raw path, the decoded path and the matched route: the router decodes percent-encoded characters before matching, so the raw URL
  // alone is bypassed by `/%5F%5Ftest/...` (Cass NI-1). The signing hook and the key log are exempted by route: they keep their own check, which also
  // writes a refused use to the key log (REQ-SEC-068 item 4).
  app.addHook("onRequest", async (req, reply) => {
    const raw = req.url.split("?")[0] ?? "";
    const route = req.routeOptions.url ?? "";
    let decoded = "/__test/";
    try {
      decoded = decodeURIComponent(raw);
    } catch {
      /* undecodable: treated as a seam path */
    }
    const seam = [raw, decoded, route].some((p) => /^\/__test(\/|$)/.test(p));
    if (seam && route !== "/__test/sign" && route !== "/__test/key-log" && !seamAllowed(req, deps.hookToken)) {
      return reply.code(403).send({ error: "forbidden" });
    }
    return undefined;
  });
  registerSignHook(app, { signer: deps.signer, ring: deps.ring, clock, hookToken: deps.hookToken });
  // Slice 2d: the credential entry kinds compute the MAC through the server's own function, from the ID the harness sends (Cass I8).
  const keys = deps.keys;
  registerTamper(app, {
    pool,
    keyring: deps.keyringPool,
    ...(deps.audit ? { serving: deps.audit.appPool } : {}),
    ...(keys ? { credentialMac: (id: string) => credentialMac(keys, id) } : {}),
  });
  registerInspect(app, { pool, keyring: deps.keyringPool, ...(deps.audit && deps.keys ? { audit: auditInspector({ ...deps.audit, pool, keys: deps.keys }) } : {}) });
  if (deps.audit && deps.keys) registerAuditSeam(app, { ...deps.audit, pool, keys: deps.keys, clock });
  registerFaults(app, { pool, faults: deps.faults ?? new Faults() });
  const fallback: ThrottleConfig = { waitsSeconds: DEFAULT_WAITS_SECONDS, maxFailures: 10, sourceFailureLimit: 20, counterWindowSeconds: 86_400, trustedProxies: [] };
  registerLimits(app, deps.limits ?? { throttle: fallback, productionThrottle: fallback });
  registerAgentTexts(app);
  // One pass of the sweeps, as the server's own hourly one runs them (REQ-CRYPT-032 item 4, REQ-CRYPT-111 item 2): never throws, so 204 whatever it found.
  app.post("/__test/sweep", async (_req, reply) => {
    if (!deps.sweep) return reply.code(501).send({ error: "not_available" });
    await deps.sweep();
    await deps.entrySweep?.();
    return reply.code(204).send();
  });
  if (deps.keys && deps.embedder) registerSeeding(app, { pool, keys: deps.keys, ring: deps.ring, embedder: deps.embedder, clock });

  // Replaces the whole directory (and everything that hangs off it). The built-in directory has flat
  // groups in slice 1, so a group with `parent` is refused until nested groups exist.
  app.post("/__test/seed-directory", async (req, reply) => {
    const seed = parseSeed(req.body);
    if (!seed) return reply.code(400).send({ error: "bad_request" });
    // Nested groups do not exist yet (Kai F4): refuse instead of silently flattening the fixture.
    if (seed.groups.some((g) => g.parent !== undefined)) {
      return reply.code(400).send({ error: "nested_groups_unsupported" });
    }
    // Stewards (scopes) do not exist yet (Kai 14): refuse instead of silently dropping the role.
    if (seed.users.some((u) => u.steward !== undefined)) {
      return reply.code(400).send({ error: "stewards_unsupported" });
    }
    const account = accountDeps();
    if (!account || !deps.keyringPool) return reply.code(501).send({ error: "not_available" });
    try {
      // The old accounts go with their lookup entries and floors, so a name can be made again (the keyring is emptied of them first: an entry with no
      // account is only ever an orphan, and the creation below writes its own).
      await deps.keyringPool.query("truncate builtin_lookup, record_floors");
      const client = await pool.connect();
      const groupIds = new Map<string, string>();
      try {
        await client.query("begin");
        await client.query("truncate persons, groups, oauth_clients cascade");
        await lockGroupNames(client);
        const taken = new Set<string>();
        for (const g of seed.groups) {
          // One rule for names (REQ-PRIN-027): two groups whose names have the same key form are one name, and the second is refused.
          const form = keyForm(g.name);
          if (taken.has(form)) throw new SeamRefused("duplicate_group");
          taken.add(form);
          // Through the function the admin page's group creation uses (plan Task 23), never a row of its own.
          groupIds.set(g.name, await createGroupRow(client, deps.keys as KeyService, g.name));
        }
        await ensureOrgScope(client, await ensureOrgId(client, deps.keys?.currentOrgId));
        await client.query("commit");
      } catch (e) {
        await client.query("rollback").catch(() => undefined);
        throw e;
      } finally {
        client.release();
      }
      for (const u of seed.users) await insertUser(pool, account, u, async (g) => groupIds.get(g));
    } catch (e) {
      if (e instanceof SeamRefused) return reply.code(400).send({ error: "bad_request" });
      throw e;
    }
    await registerClient(pool, { clientId: SEAM_CLIENT_ID, name: "Conformance client", redirectUris: [SEAM_REDIRECT_URI] });
    return reply.code(204).send();
  });

  // Single changes: each touches one thing and leaves the rest of the directory (and its sessions) alone.
  app.post("/__test/users", async (req, reply) => {
    const u = req.body;
    if (!validUser(u) || u.steward !== undefined) return reply.code(400).send({ error: "bad_request" });
    if (await personOf(ident, u.username)) return reply.code(409).send({ error: "exists" });
    const account = accountDeps();
    if (!account) return reply.code(501).send({ error: "not_available" });
    try {
      await insertUser(pool, account, u, (g) => groupId(ident, g));
    } catch (e) {
      if (e instanceof SeamRefused) return reply.code(400).send({ error: "bad_request" });
      throw e;
    }
    return reply.code(204).send();
  });

  app.delete("/__test/users/:username", async (req, reply) => {
    const p = await personOf(ident, (req.params as { username: string }).username);
    if (!p) return reply.code(404).send({ error: "not_found" });
    await sessions.revokeSessionsFor(p.handle as PersonHandle);
    // The rows that name the person without a cascade go first (a user who bound a factor, has a notice or started a sign-in would otherwise end in a
    // 500 and block the harness's cleanup; Kai N3). Their challenges go with the attempts.
    const client = await pool.connect();
    try {
      await client.query("begin");
      for (const sql of [
        "delete" + " from notices where person_handle = $1 or subject_handle = $1",
        "delete" + " from passkey_state where person_handle = $1",
        "delete" + " from signin_attempts where person_handle = $1",
        "delete" + " from account_guard where subject = $1",
        "delete" + " from account_records where person_handle = $1",
      ]) {
        await client.query(sql, [p.handle]);
      }
      await client.query("delete" + " from persons where id = $1", [p.id]);
      await client.query("commit");
      if (deps.keys) await deps.ring.removeLookupEntry(deps.keys.builtinNameMac(keyForm((req.params as { username: string }).username)), p.handle);
    } catch (e) {
      await client.query("rollback").catch(() => undefined);
      throw e;
    } finally {
      client.release();
    }
    return reply.code(204).send();
  });

  app.post("/__test/users/:username/disable", async (req, reply) => {
    const p = await personOf(ident, (req.params as { username: string }).username);
    if (!p) return reply.code(404).send({ error: "not_found" });
    await pool.query("update users set status = 'disabled' where person_id = $1", [p.id]);
    return reply.code(204).send();
  });

  app.post("/__test/users/:username/enable", async (req, reply) => {
    const p = await personOf(ident, (req.params as { username: string }).username);
    if (!p) return reply.code(404).send({ error: "not_found" });
    await pool.query("update users set status = 'active' where person_id = $1", [p.id]);
    return reply.code(204).send();
  });

  /**
   * The handle a typed name leads to through the real sign-in lookup: key form, lookup entry, the user row, then a record that opens and carries that name
   * (REQ-PRIN-027 item 1). Only the handle is returned. An unknown name and a record that does not open (or holds another name) answer the same 404, so the
   * route is no oracle for which of the two it was.
   */
  app.get("/__test/users/:username/handle", async (req, reply) => {
    const account = accountDeps();
    if (!account || !deps.keys) return reply.code(501).send({ error: "not_available" });
    const typed = (req.params as { username: string }).username;
    const found = await new Credentials({ pool, keys: deps.keys, ring: deps.ring, accounts: account.accounts, verifyPassword: async () => false, hashPassword: async () => "" }).find(typed);
    const opened = found ? await account.accounts.openRecord(found.handle) : null;
    if (opened?.kind === "unavailable") return reply.code(503).send({ error: "unavailable" });
    if (!found || opened?.kind !== "ok" || keyForm(opened.record.name) !== keyForm(typed)) return reply.code(404).send({ error: "not_found" });
    return { handle: found.handle };
  });

  /**
   * Sets a password through the real change path: the hash, the length flag and `passwordEpoch` + 1 in one sealed change, the floor raised after the commit.
   * It is not a holder change, so it writes no audit record and no notice; no other seam route sets a hash (REQ-SEC-068 item 6).
   */
  app.post("/__test/users/:username/password", async (req, reply) => {
    const b = req.body;
    const password = typeof b === "object" && b !== null && !Array.isArray(b) && Object.keys(b).length === 1 ? (b as Record<string, unknown>)["password"] : undefined;
    if (typeof password !== "string" || password === "") return reply.code(400).send({ error: "bad_request" });
    const account = accountDeps();
    if (!account) return reply.code(501).send({ error: "not_available" });
    const p = await personOf(ident, (req.params as { username: string }).username);
    if (!p) return reply.code(404).send({ error: "not_found" });
    const next = await hashPassword(password);
    const out = await account.accounts.changeRecord(p.handle as PersonHandle, (record) => setPassword(record, next, [...password].length >= 15));
    if (out.kind === "unavailable") return reply.code(503).send({ error: "unavailable" });
    if (out.kind !== "ok") return reply.code(404).send({ error: "not_found" });
    return reply.code(204).send();
  });

  app.post("/__test/users/:username/revoke-sessions", async (req, reply) => {
    const p = await personOf(ident, (req.params as { username: string }).username);
    if (!p) return reply.code(404).send({ error: "not_found" });
    await sessions.revokeSessionsFor(p.handle as PersonHandle);
    return reply.code(204).send();
  });

  app.post("/__test/groups/:group/members", async (req, reply) => {
    const username = (req.body as { username?: unknown } | null)?.username;
    if (typeof username !== "string") return reply.code(400).send({ error: "bad_request" });
    const [gid, p] = [await groupId(ident, (req.params as { group: string }).group), await personOf(ident, username)];
    if (!gid || !p) return reply.code(404).send({ error: "not_found" });
    await pool.query("insert into group_members (group_id, person_id) values ($1, $2) on conflict do nothing", [gid, p.id]);
    return reply.code(204).send();
  });

  app.delete("/__test/groups/:group/members/:username", async (req, reply) => {
    const { group, username } = req.params as { group: string; username: string };
    const [gid, p] = [await groupId(ident, group), await personOf(ident, username)];
    if (!gid || !p) return reply.code(404).send({ error: "not_found" });
    await pool.query("delete" + " from group_members where group_id = $1 and person_id = $2", [gid, p.id]);
    return reply.code(204).send();
  });

  // The observation window W of the read log (REQ-SEC-035), set in the item store as setup sets it; the table's own floor is 60 seconds.
  app.post("/__test/read-log-window", async (req, reply) => {
    const seconds = (req.body as { seconds?: unknown } | null)?.seconds;
    if (typeof seconds !== "number" || !Number.isInteger(seconds) || seconds < 60 || seconds > 86_400) return reply.code(400).send({ error: "bad_request" });
    await pool.query("update read_log_state set window_seconds = $1", [seconds]);
    return reply.code(204).send();
  });

  app.post("/__test/clock", async (req, reply) => {
    const at = (req.body as { at?: unknown } | null)?.at;
    const d = typeof at === "string" && /^\d{4}-\d\d-\d\dT/.test(at) ? new Date(at) : null;
    if (!d || Number.isNaN(d.getTime())) return reply.code(400).send({ error: "bad_request" });
    const jumpMs = d.getTime() - clock.now().getTime();
    clock.setTo(d);
    // A forward jump makes read log entries look older (whole partitions move, never rows) and runs whatever key refresh falls due.
    await retimeReadLog(pool, jumpMs);
    if (jumpMs > 0) await expireReadAuditAt(pool, deps.keyringPool, d);
    deps.forgetReadAuditKey?.();
    await deps.keys?.tick();
    return reply.code(204).send();
  });
}
