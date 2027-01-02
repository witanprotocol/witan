// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Passkey sign-in without an account name (slice 2d). Task 5: the owner of its challenge (REQ-SEC-074 item 2, REQ-SEC-075 item 3, REQ-CRYPT-013; the
// server-level part of TC-AUTH-040 e). Tasks 6 and 7 extend this file with the guard and the routes.
import { createHash, randomUUID } from "node:crypto";
import { decodeCredentialPublicKey } from "@simplewebauthn/server/helpers";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import type { FactorOutcome, PasskeySigninAttempt } from "../../src/accounts/guard.js";
import { issueAfterPasskey } from "../../src/accounts/issue.js";
import { notify } from "../../src/accounts/notices.js";
import { PASSKEY_SIGNIN_COOKIE, PASSKEY_SIGNINS_PER_SOURCE, PasskeySignins } from "../../src/accounts/passkey-signin.js";
import { ATTEMPT_COOKIE, SigninAttempts } from "../../src/accounts/signin.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { challengeHash, challengeOf, claimChallenge, dummyPasskeyEntry, issueChallenge, relyingParty, verifyAssertion, type ChallengeOwner } from "../../src/accounts/webauthn.js";
import type { KeyService } from "../../src/crypto/key-service.js";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { withErasureBlock } from "../../src/directory/erasure-block.js";
import type { Directory, PersonHandle } from "../../src/directory/types.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { registerClient } from "../../src/oauth/clients.js";
import { uncheckedEntryRecords } from "../../src/test-seam/entry-unchecked.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type Browser, type FactorWorld } from "../helpers/factors.js";
import { CLIENT_ID, REDIRECT_URI, authorizeUrl, pkce } from "../helpers/oauth.js";
import { assetUrl } from "../../src/web/assets.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const sha256 = (t: string): string => createHash("sha256").update(t).digest("hex");

describe("passkey sign-in: the owner of the challenge (slice 2d Task 5)", () => {
  let w: FactorWorld;
  let signins: PasskeySignins;
  const begin = (source: string, token: string | null = null, returnTo = "/") => w.guard.beginPasskeySignin(signins, token, source, returnTo);
  const owned = async (source: string): Promise<{ id: string; token: string }> => {
    const b = await begin(source);
    if (!b.ok) throw new Error("refused");
    return b;
  };
  const count = async (sql: string, params: unknown[]): Promise<number> => Number((await w.k.db.pool.query<{ n: string }>(sql, params)).rows[0]?.n);
  const liveOf = (source: string): Promise<number> => count("select count(*) as n from passkey_signins where source = $1 and used_at is null and expires_at > $2", [source, w.clock.now()]);
  const rowsOf = (source: string): Promise<number> => count("select count(*) as n from passkey_signins where source = $1", [source]);

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    signins = new PasskeySignins(w.k.db.app, w.clock);
  });
  afterAll(async () => {
    await w.stop();
  });

  it("a challenge of a passkey sign-in owner is refused when presented by a password sign-in attempt, a page session or another passkey sign-in owner, and the other way round (TC-AUTH-040 e)", async () => {
    const h = await w.mkUser(uniq("owners"));
    const token = await new SigninAttempts(w.k.db.app, w.clock).create(h, "/", 1);
    const attempt: ChallengeOwner = { kind: "attempt", id: (await w.k.db.pool.query<{ id: string }>("select id from signin_attempts where token_hash = $1", [sha256(token)])).rows[0]?.id as string };
    const session: ChallengeOwner = { kind: "session", id: (await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "passkey" })).id };
    const pk: ChallengeOwner = { kind: "passkey", id: (await owned(uniq("src"))).id };
    const other: ChallengeOwner = { kind: "passkey", id: (await owned(uniq("src"))).id };
    const purposeOf = (o: ChallengeOwner): "signin" | "stepup" => (o.kind === "session" ? "stepup" : "signin");
    for (const [issuedTo, presentedBy] of [
      [pk, attempt],
      [pk, session],
      [pk, other],
      [attempt, pk],
      [session, pk],
    ] as const) {
      const { challenge } = await issueChallenge(w.k.db.app, w.clock, purposeOf(issuedTo), issuedTo);
      const label = `${issuedTo.kind} -> ${presentedBy.kind}`;
      expect(await claimChallenge(w.k.db.app, w.clock, purposeOf(issuedTo), presentedBy, challenge), label).toBe(false);
      expect(await claimChallenge(w.k.db.app, w.clock, purposeOf(presentedBy), presentedBy, challenge), `${label}, its own purpose`).toBe(false);
      // The owner it was issued to still can, once.
      expect(await claimChallenge(w.k.db.app, w.clock, purposeOf(issuedTo), issuedTo, challenge), label).toBe(true);
    }
    // A row names exactly one owner.
    await issueChallenge(w.k.db.app, w.clock, "signin", pk);
    expect((await w.k.db.pool.query("select session_id, attempt_id, passkey_signin_id from webauthn_challenges where used_at is null and passkey_signin_id = $1", [pk.id])).rows).toEqual([
      { session_id: null, attempt_id: null, passkey_signin_id: pk.id },
    ]);
    await expect(
      w.k.db.pool.query("insert into webauthn_challenges (challenge_hash, purpose, attempt_id, passkey_signin_id, created_at, expires_at) values ('two-owners', 'signin', $1, $2, now(), now())", [attempt.id, pk.id]),
    ).rejects.toThrow(/one_owner/);
  });

  it("the challenge works once, and not after five minutes", async () => {
    const pk: ChallengeOwner = { kind: "passkey", id: (await owned(uniq("src"))).id };
    const once = await issueChallenge(w.k.db.app, w.clock, "signin", pk);
    expect(await claimChallenge(w.k.db.app, w.clock, "signin", pk, once.challenge)).toBe(true);
    expect(await claimChallenge(w.k.db.app, w.clock, "signin", pk, once.challenge)).toBe(false);
    const late = await issueChallenge(w.k.db.app, w.clock, "signin", pk);
    w.clock.advance(5 * 60 + 1);
    expect(await claimChallenge(w.k.db.app, w.clock, "signin", pk, late.challenge)).toBe(false);
  });

  it("asking for options again reuses the owner, replaces its live challenge and takes the new return address (Uma I2)", async () => {
    const source = uniq("src");
    const first = await owned(source);
    const pk: ChallengeOwner = { kind: "passkey", id: first.id };
    const old = await issueChallenge(w.k.db.app, w.clock, "signin", pk);
    expect(await begin(source, first.token, "/second")).toMatchObject({ ok: true, id: first.id, token: first.token });
    const fresh = await issueChallenge(w.k.db.app, w.clock, "signin", pk);
    expect(await count("select count(*) as n from webauthn_challenges where passkey_signin_id = $1 and used_at is null", [first.id])).toBe(1);
    expect(await claimChallenge(w.k.db.app, w.clock, "signin", pk, old.challenge)).toBe(false);
    expect(await claimChallenge(w.k.db.app, w.clock, "signin", pk, fresh.challenge)).toBe(true);
    expect(await signins.find(first.token)).toEqual({ id: first.id, source, returnTo: "/second" });
    // The token of an owner from another source is not reused.
    const elsewhere = await begin(uniq("src"), first.token);
    expect(elsewhere.ok && elsewhere.id !== first.id).toBe(true);
  });

  it("an expired or used owner behind the cookie is replaced by a new one, never refused", async () => {
    const source = uniq("src");
    const used = await owned(source);
    expect(await signins.consume(w.k.db.app, used.id)).toBe(true);
    expect(await signins.consume(w.k.db.app, used.id)).toBe(false);
    const after = await begin(source, used.token);
    expect(after.ok && after.id !== used.id && after.token !== used.token).toBe(true);
    const expiring = await owned(source);
    w.clock.advance(5 * 60 + 1);
    const later = await begin(source, expiring.token);
    expect(later.ok && later.id !== expiring.id).toBe(true);
    expect(await signins.find(expiring.token)).toBeNull();
    // Sol nit: one that expires while its options request waits for the owner's row lock is replaced too, the clock read again under the lock.
    const queuedSource = uniq("src");
    const queued = await owned(queuedSource);
    const holder = await w.k.db.pool.connect();
    try {
      await holder.query("begin");
      await holder.query("select 1 from passkey_signins where id = $1 for update", [queued.id]);
      const waiting = begin(queuedSource, queued.token);
      for (let i = 0; i < 500 && Number((await w.k.db.pool.query<{ n: string }>("select count(*) as n from pg_locks where not granted")).rows[0]?.n) === 0; i++) await new Promise((r) => setTimeout(r, 10));
      w.clock.advance(5 * 60 + 1);
      await holder.query("commit");
      const replaced = await waiting;
      expect(replaced.ok && replaced.id !== queued.id && replaced.token !== queued.token).toBe(true);
    } finally {
      holder.release();
    }
  });

  it("the sixth live owner of one source is refused and creates no row; 20 parallel requests leave at most five (Kai I5)", async () => {
    const source = uniq("src");
    for (let i = 0; i < PASSKEY_SIGNINS_PER_SOURCE; i++) await owned(source);
    const rows = await rowsOf(source);
    expect(await begin(source)).toEqual({ ok: false, refused: "wait" });
    expect(await rowsOf(source)).toBe(rows);
    // Another source is not held back.
    expect((await begin(uniq("src"))).ok).toBe(true);
    const busy = uniq("src");
    const results = await Promise.all(Array.from({ length: 20 }, () => begin(busy)));
    expect(results.filter((r) => r.ok)).toHaveLength(PASSKEY_SIGNINS_PER_SOURCE);
    expect(await liveOf(busy)).toBe(PASSKEY_SIGNINS_PER_SOURCE);
    // Once they expire, the source starts again.
    w.clock.advance(5 * 60 + 1);
    expect((await begin(busy)).ok).toBe(true);
    // A source at its failure limit gets no new owner, checked under the source lock itself (Kai N2), not only by the route before it.
    const blocked = uniq("src");
    await w.k.db.pool.query("insert into source_guard (source, window_started, failures) values ($1, $2, $3)", [blocked, w.clock.now(), NO_WAIT.sourceFailureLimit]);
    expect(await begin(blocked)).toEqual({ ok: false, refused: "wait" });
    expect(await rowsOf(blocked)).toBe(0);
  });

  it("the owner row holds no handle: its columns and the app role's privileges are pinned, and the sweep takes expired owners with their challenges (REQ-CRYPT-013)", async () => {
    const cols = (await w.k.db.pool.query<{ column_name: string }>("select column_name from information_schema.columns where table_schema = current_schema() and table_name = 'passkey_signins' order by ordinal_position")).rows.map((r) => r.column_name);
    expect(cols).toEqual(["id", "token_hash", "source", "return_to", "created_at", "expires_at", "used_at", "claimed_at", "assertion_failures", "assertion_wait_until"]);
    const privs = (
      await w.k.db.pool.query<{ grantee: string; priv: string }>(
        "select grantee, privilege_type as priv from information_schema.role_table_grants where table_schema = current_schema() and table_name = 'passkey_signins' and grantee <> current_user order by grantee, privilege_type",
      )
    ).rows.map((r) => `${r.grantee}:${r.priv}`);
    expect(privs).toEqual(["witan_app:DELETE", "witan_app:INSERT", "witan_app:SELECT", "witan_app:UPDATE"]);
    const pk = await owned(uniq("src"));
    await issueChallenge(w.k.db.app, w.clock, "signin", { kind: "passkey", id: pk.id });
    w.clock.advance(5 * 60 + 1);
    expect(await signins.sweep()).toBeGreaterThanOrEqual(1);
    expect((await w.k.db.pool.query("select 1 from webauthn_challenges where passkey_signin_id = $1", [pk.id])).rows).toHaveLength(0);
  });
});

describe("passkey sign-in in the guard (slice 2d Task 6)", () => {
  let w: FactorWorld;
  let signins: PasskeySignins;
  let dir: Directory;
  let verifications = 0;
  const rp = () => relyingParty(w.k.db.cfg.publicBaseUrl);
  /** The user ID of each account, read when its passkey is bound: a later case may break the record. */
  const userIds = new Map<string, string>();
  const userIdOf = async (h: PersonHandle): Promise<string> => {
    const known = userIds.get(h);
    if (known) return known;
    const r = await w.store.openRecord(h);
    if (r.kind !== "ok" || !r.record.webauthnUserId) throw new Error("no user id");
    return r.record.webauthnUserId;
  };
  const alerts = async (): Promise<number> => Number((await settleAllAlerts(), await w.k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts")).rows[0]?.n);
  const live = (h: string) => w.liveSessions(h);

  interface Try {
    source?: string;
    /** Present a challenge issued to another owner, or one used or expired. */
    challenge?: (own: ChallengeOwner) => Promise<string>;
    assert?: Parameters<SoftAuthenticator["assert"]>[1];
    /** Drop the user handle (undefined keeps the record's). */
    userHandle?: string | null;
    accounts?: AccountRecordStore;
    onSuccess?: PasskeySigninAttempt<unknown>["onSuccess"];
    /** Runs inside the assertion's transaction, after its counter read and before its signature check. */
    beforeVerify?: () => Promise<void>;
  }
  interface Tried {
    out: FactorOutcome<unknown>;
    owner: ChallengeOwner;
    source: string;
    challenge: string;
  }
  /** One passkey sign-in as the route makes it: an owner, a challenge, the handle from the credential's entry, then the guard. */
  async function tryPasskey(auth: SoftAuthenticator, userHandleOf: PersonHandle | null, t: Try = {}): Promise<Tried> {
    const source = t.source ?? uniq("src");
    const b = await w.guard.beginPasskeySignin(signins, null, source, "/after");
    if (!b.ok) throw new Error("no owner");
    const owner: ChallengeOwner = { kind: "passkey", id: b.id };
    const challenge = t.challenge ? await t.challenge(owner) : (await issueChallenge(w.k.db.app, w.clock, "signin", owner)).challenge;
    // As the route does: the verify claims the owner before the lookup (Kai I1).
    if (!(await w.guard.claimPasskeySignin(owner, source))) throw new Error("not claimed");
    const userHandle = t.userHandle === undefined ? (userHandleOf ? await userIdOf(userHandleOf) : undefined) : (t.userHandle ?? undefined);
    const response = auth.assert(challenge, { counter: 0, ...(userHandle ? { userHandle } : {}), ...t.assert });
    const handle = (await w.ring.findLookupEntry(credentialMac(w.k.keys, response.id))) as PersonHandle | null;
    const out = await w.guard.attemptPasskeySignin(handle, {
      accounts: t.accounts ?? w.store,
      owner,
      challengeHash: challengeHash(challengeOf(response)),
      source,
      credentialId: response.id,
      userHandle: response.response.userHandle ?? null,
      verify: async (entry, stored) => {
        verifications += 1;
        await t.beforeVerify?.();
        return verifyAssertion(rp(), response, challengeOf(response), entry, stored);
      },
      facts: (h, tx) => dir.facts(h, tx),
      onSuccess:
        t.onSuccess ??
        (async (tx, v, h, entry) => {
          const made = await issueAfterPasskey(w.store, dir, tx, h, entry.credentialId, () =>
            w.sessions.createPageSession(h, { ...(v.heldUntil ? {} : { secondFactorAt: w.clock.now() }), factorKind: "passkey", passwordUnheld: !v.passwordHeld }, tx),
          );
          return made === "wrong" || made === "unavailable" ? null : made;
        }),
    });
    return { out, owner, source, challenge };
  }
  const ownerRow = async (o: ChallengeOwner) => (await w.k.db.pool.query("select assertion_failures, used_at from passkey_signins where id = $1", [o.id])).rows[0] as { assertion_failures: number; used_at: Date | null };
  const sourceFailures = async (s: string) => Number((await w.k.db.pool.query("select failures from source_guard where source = $1", [s])).rows[0]?.failures ?? 0);
  const challengeUsed = async (c: string) => (await w.k.db.pool.query("select used_at from webauthn_challenges where challenge_hash = $1", [challengeHash(c)])).rows[0]?.used_at !== null;
  async function frank(prefix = "frank", opts: { admin?: boolean } = {}) {
    const h = await w.mkUser(uniq(prefix), opts);
    const auth = new SoftAuthenticator();
    await w.bindPasskey(h, auth);
    userIds.set(h, await userIdOf(h));
    return { h, auth };
  }

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    signins = new PasskeySignins(w.k.db.app, w.clock);
    dir = withErasureBlock(new BuiltinDirectory(w.k.db.app, { keys: w.k.keys, ring: w.ring, accounts: w.store }), w.k.db.app);
  });
  afterAll(async () => {
    await w.stop();
  });

  it("frank signs in with his passkey and no name: a full session bound to the passkey, the window started and the password unheld", async () => {
    const f = await frank();
    const { out, owner } = await tryPasskey(f.auth, f.h);
    expect(out.kind).toBe("ok");
    const s = out.kind === "ok" ? (out.value as { id: string; handle: string; secondFactorAt: Date | null; factorKind: string; passwordUnheld: boolean }) : null;
    expect(s).toMatchObject({ handle: f.h, factorKind: "passkey", passwordUnheld: true });
    expect(s?.secondFactorAt).toBeInstanceOf(Date);
    expect((await ownerRow(owner)).used_at).not.toBeNull();
  });

  it("a held passkey of an admin signs in with no window and the password held (REQ-SEC-077 item 4, REQ-SEC-080 item 4)", async () => {
    const f = await frank("held", { admin: true });
    const end = new Date(w.clock.now().getTime() + 3600_000).toISOString();
    await w.store.changeRecord(f.h, (rec) => {
      for (const p of rec.passkeys) Object.assign(p, { holdEndsAt: end, passwordHoldEndsAt: end });
    });
    const { out } = await tryPasskey(f.auth, f.h);
    expect(out.kind).toBe("ok");
    expect(out.kind === "ok" ? out.value : null).toMatchObject({ secondFactorAt: null, passwordUnheld: false });
  });

  it("every failure gets one answer, counts once on the owner and the source, uses up the challenge and the owner, and makes no session (TC-AUTH-040 a-c, e, f, j; TC-CRYPT-033 b)", async () => {
    const f = await frank();
    const carol = await frank("carol");
    const stranger = new SoftAuthenticator();
    const removed = await frank("removed");
    await w.store.changeRecord(removed.h, (rec) => void (rec.passkeys = []));
    const misdirected = await frank("misdirected");
    const short = Buffer.alloc(31, 7).toString("base64url");
    const cases: Array<[string, () => Promise<Tried>]> = [
      ["user verification clear", () => tryPasskey(f.auth, f.h, { assert: { flags: { uv: false } } })],
      ["another origin", () => tryPasskey(f.auth, f.h, { assert: { origin: "https://elsewhere.example" } })],
      ["another relying party ID", () => tryPasskey(f.auth, f.h, { assert: { rpId: "elsewhere.example" } })],
      ["another owner's challenge", () => tryPasskey(f.auth, f.h, { challenge: async () => (await issueChallenge(w.k.db.app, w.clock, "signin", { kind: "passkey", id: (await signins_new()).id })).challenge })],
      ["a used challenge", () => tryPasskey(f.auth, f.h, { challenge: async (own) => { const c = await issueChallenge(w.k.db.app, w.clock, "signin", own); await claimChallenge(w.k.db.app, w.clock, "signin", own, c.challenge); return c.challenge; } })],
      ["an expired challenge", () => tryPasskey(f.auth, f.h, { challenge: async (own) => { const c = await issueChallenge(w.k.db.app, w.clock, "signin", own); await w.k.db.pool.query("update webauthn_challenges set expires_at = $2 where challenge_hash = $1", [challengeHash(c.challenge), new Date(w.clock.now().getTime() - 1000)]); return c.challenge; } })],
      ["a removed credential", () => tryPasskey(removed.auth, removed.h)],
      ["an unknown credential", () => tryPasskey(stranger, null)],
      ["an entry that points at carol", async () => {
        const mac = credentialMac(w.k.keys, misdirected.auth.id);
        await ownerRing.query("update builtin_lookup set person_handle = $2 where mac = $1", [mac, carol.h]);
        return tryPasskey(misdirected.auth, misdirected.h);
      }],
      ["carol's user handle with frank's credential", async () => tryPasskey(f.auth, f.h, { userHandle: await userIdOf(carol.h) })],
      ["no user handle", () => tryPasskey(f.auth, f.h, { userHandle: null })],
      ["a user handle of 31 bytes", () => tryPasskey(f.auth, f.h, { userHandle: short })],
      ["an onSuccess that returns null", () => tryPasskey(f.auth, f.h, { onSuccess: async () => null })],
    ];
    for (const [label, run] of cases) {
      const before = await live(f.h);
      const t = await run();
      expect(t.out, label).toEqual({ kind: "wrong" });
      expect(await ownerRow(t.owner), label).toMatchObject({ assertion_failures: 1 });
      expect((await ownerRow(t.owner)).used_at, label).not.toBeNull();
      expect(await sourceFailures(t.source), label).toBe(1);
      if (!label.includes("challenge")) expect(await challengeUsed(t.challenge), label).toBe(true);
      expect(await live(f.h), label).toBe(before);
    }
    // frank still signs in afterwards: no failure counted on his account.
    expect((await tryPasskey(f.auth, f.h)).out.kind).toBe("ok");
  });

  it("frank's record deleted, or rolled back below its floor, gets the same answer; only the floor case raises an alert, a user handle or a stale entry raises none (Kai I3, Cass I3)", async () => {
    const quiet = await frank("quiet");
    const base = await alerts();
    expect((await tryPasskey(quiet.auth, quiet.h, { userHandle: null })).out).toEqual({ kind: "wrong" });
    expect((await tryPasskey(quiet.auth, quiet.h, { userHandle: Buffer.alloc(32, 9).toString("base64url") })).out).toEqual({ kind: "wrong" });
    const stale = await frank("stale");
    const id = stale.auth.id;
    // A stale entry: the record no longer holds the credential, its entry still points at the handle (option C).
    const kept = credentialMac(w.k.keys, id);
    await w.store.changeRecord(stale.h, (rec) => void (rec.passkeys = []));
    await w.ring.insertLookupEntry(kept, stale.h);
    expect((await tryPasskey(stale.auth, stale.h)).out).toEqual({ kind: "wrong" });
    // A replayed assertion (its challenge used, its counter equal to the stored one) verifies but raises no counter alert (Cass I-A1).
    const replayed = await frank("replayed");
    const first = await tryPasskey(replayed.auth, replayed.h, { assert: { counter: 5 } });
    expect(first.out.kind).toBe("ok");
    expect((await tryPasskey(replayed.auth, replayed.h, { challenge: async () => first.challenge, assert: { counter: 5 } })).out).toEqual({ kind: "wrong" });
    expect(await alerts()).toBe(base);
    const low = await frank("low");
    await ownerRing.query("update record_floors set floor = floor + 5 where person_handle = $1", [low.h]);
    expect((await tryPasskey(low.auth, low.h)).out).toEqual({ kind: "wrong" });
    expect(await alerts()).toBeGreaterThan(base);
    const gone = await frank("gone");
    await w.k.db.pool.query("delete from account_records where person_handle = $1", [gone.h]);
    expect((await tryPasskey(gone.auth, gone.h)).out).toEqual({ kind: "wrong" });
  });

  it("a disabled account, an account being erased, and one disabled after its options were asked for, all get the same refusal (#277 item 10, Kai M3)", async () => {
    const off = await frank("off");
    await w.k.db.pool.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [off.h]);
    expect((await tryPasskey(off.auth, off.h)).out).toEqual({ kind: "wrong" });
    const erased = await frank("erased");
    const actionId = `act_${randomUUID()}`;
    await w.k.db.pool.query(
      `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
       values ((select coalesce(max(seq), 0) + 1000000 from audit_records), 'o', 1, 't', $1, 'system', '', '', 'person.erase', '[]', '{}', '{}', '', null, decode(repeat('00', 32), 'hex'))`,
      [actionId],
    );
    await w.k.db.pool.query("insert into actions_in_progress (action_id, kind, subject_handle, step, state) values ($1, 'person.erase', $2, 0, 'running')", [actionId, erased.h]);
    expect((await tryPasskey(erased.auth, erased.h)).out).toEqual({ kind: "wrong" });
    await w.k.db.pool.query("update actions_in_progress set state = 'complete' where action_id = $1", [actionId]);
    const late = await frank("late");
    const t = await tryPasskey(late.auth, late.h, {
      challenge: async (own) => {
        const c = await issueChallenge(w.k.db.app, w.clock, "signin", own);
        await w.k.db.pool.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [late.h]);
        return c.challenge;
      },
    });
    expect(t.out).toEqual({ kind: "wrong" });
    expect(await live(late.h)).toBe(0);
  });

  it("seven failure causes issue the same statements in the same order, write only the owner row and the source row, and verify one signature each (TC-AUTH-040 j, REQ-SEC-062 item 5)", async () => {
    const known = await frank("known");
    const off = await frank("trace-off");
    await w.k.db.pool.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [off.h]);
    const lacking = await frank("lacking");
    await w.store.changeRecord(lacking.h, (rec) => void (rec.passkeys = []));
    await w.ring.insertLookupEntry(credentialMac(w.k.keys, lacking.auth.id), lacking.h);
    const mismatch = await frank("mismatch");
    const broken = await frank("broken");
    await w.k.db.pool.query("update account_records set sealed = set_byte(sealed, length(sealed) - 1, get_byte(sealed, length(sealed) - 1) # 1) where person_handle = $1", [broken.h]);
    // A storage writer deleted the record row (CA4): the open still reads a key and floor, as for an unknown credential (Cass N-A1).
    const gone = await frank("row-deleted");
    await w.k.db.pool.query("delete from account_records where person_handle = $1", [gone.h]);
    const runs: Array<[string, () => Promise<Tried>]> = [
      ["unknown credential", () => tryPasskey(new SoftAuthenticator(), null)],
      ["bad signature", () => tryPasskey(known.auth, known.h, { assert: { badSignature: true } })],
      ["disabled account", () => tryPasskey(off.auth, off.h)],
      ["entry without the credential", () => tryPasskey(lacking.auth, lacking.h)],
      ["user handle mismatch", () => tryPasskey(mismatch.auth, mismatch.h, { userHandle: Buffer.alloc(32, 3).toString("base64url") })],
      ["unreadable record", () => tryPasskey(broken.auth, broken.h)],
      ["record row deleted", () => tryPasskey(gone.auth, gone.h)],
    ];
    const traces: string[][] = [];
    for (const [label, run] of runs) {
      const seen: string[] = [];
      const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: pg.Client, ...args: unknown[]) {
        const text = typeof args[0] === "string" ? args[0] : ((args[0] as { text?: string } | undefined)?.text ?? "");
        seen.push(text.replace(/\s+/g, " ").trim());
        return original.apply(this, args as never) as never;
      });
      const before = verifications;
      const t = await run();
      spy.mockRestore();
      expect(t.out, label).toEqual({ kind: "wrong" });
      expect(verifications - before, label).toBe(1);
      // The assertion transaction: from its guard setting to its commit; the off-path alert of an unreadable record and the owner set-up are outside it.
      const from = seen.findIndex((q, i) => q.startsWith("select set_config('witan.guard'") && seen[i + 1]?.startsWith("select 1 from persons where person_handle = $1 for share"));
      const to = seen.indexOf("commit", from);
      // Slice 3 raises the alert through `witan_alert_raise` on a connection of its own; it can land inside the slice.
      const tx = seen.slice(from, to + 1).filter((q) => !/integrity_alerts|witan_alert_raise|key_log/.test(q));
      traces.push(tx);
      const writes = tx.filter((q) => /^(insert|update|delete)\b/i.test(q));
      expect(writes.map((q) => /^(?:insert into|update) (\w+)/i.exec(q)?.[1]), label).toEqual(["source_guard", "webauthn_challenges", "passkey_signins", "source_guard"]);
      // The counter row is read on every path, but locked only once every check passed, so a failure never waits on a known credential's row (Sol 1).
      expect(tx.some((q) => /from passkey_state\b/.test(q)), label).toBe(true);
      expect(tx.filter((q) => /from passkey_state\b.* for (update|share)/.test(q)), label).toEqual([]);
    }
    for (let i = 1; i < traces.length; i++) expect(traces[i], runs[i]?.[0]).toEqual(traces[0]);
  });

  // Sol 1 (round 1), Sol finding 1 (round 2): the counter is compared again under the lock with the counter rule (REQ-SEC-074 item 7), not for equality.
  // Stored 7; an assertion verified against 7 while a sign-in at 9 commits in between: 8 is a regression under the lock (refused, the counter alert over its
  // fresh challenge), 10 is still greater and signs in.
  it.each([
    [8, { kind: "wrong" }, 1],
    [10, { kind: "ok" }, 0],
  ])("a counter of %i verified against 7 while a sign-in at 9 commits before its lock: compared with 9 under the lock", async (counter, outcome, alerted) => {
    const f = await frank("raced");
    expect((await tryPasskey(f.auth, f.h, { assert: { counter: 7 } })).out.kind).toBe("ok");
    const before = await alerts();
    let inner: Promise<Tried> | undefined;
    const outer = await tryPasskey(f.auth, f.h, {
      assert: { counter },
      beforeVerify: async () => {
        inner ??= tryPasskey(f.auth, f.h, { assert: { counter: 9 } });
        await Promise.race([inner, new Promise((r) => setTimeout(r, 1500))]);
      },
    });
    expect((await inner)?.out.kind).toBe("ok");
    expect(outer.out.kind).toBe(outcome.kind);
    expect((await alerts()) - before).toBe(alerted);
    const count = await w.k.db.pool.query<{ sign_count: string }>("select sign_count from passkey_state where person_handle = $1", [f.h]);
    expect(Number(count.rows[0]?.sign_count)).toBe(outcome.kind === "ok" ? counter : 9);
  });

  it("100 failed assertions naming frank's credential disable nothing, and frank still signs in with his passkey (TC-AUTH-039 e)", async () => {
    const f = await frank("hundred");
    for (let i = 0; i < 100; i++) expect((await tryPasskey(f.auth, f.h, { assert: { badSignature: true } })).out.kind).toBe("wrong");
    expect(await w.guardRow(f.h)).toBeUndefined();
    expect((await tryPasskey(f.auth, f.h)).out.kind).toBe("ok");
  });

  it("a TOTP code wait and a password disabled at the cap do not stop a passkey sign-in, and neither counter changes (TC-AUTH-039 j, open question 6)", async () => {
    const f = await frank("waits");
    await w.k.db.pool.query("select set_config('witan.guard', '1', false)");
    const until = new Date(w.clock.now().getTime() + 3600_000);
    await w.k.db.pool.query(
      "insert into account_guard (subject, kind, pw_failures, pw_disabled, factor_failures, factor_wait_until) values ($1, 'person', 7, true, 3, $2) on conflict (subject) do update set pw_failures = 7, pw_disabled = true, factor_failures = 3, factor_wait_until = $2",
      [f.h, until],
    );
    const before = await w.guardRow(f.h);
    expect((await tryPasskey(f.auth, f.h)).out.kind).toBe("ok");
    expect(await w.guardRow(f.h)).toEqual(before);
  });

  it("a passkey removed while its sign-in is held after the verification leaves frank no live session, 10 times", async () => {
    for (let i = 0; i < 10; i++) {
      const f = await frank(`race${i}`);
      let release: () => void = () => undefined;
      let reached: () => void = () => undefined;
      const held = new Promise<void>((r) => (release = r));
      const arrived = new Promise<void>((r) => (reached = r));
      await w.boot({ throttle: NO_WAIT, step: async () => { reached(); await held; } });
      const signing = tryPasskey(f.auth, f.h);
      await arrived;
      const removal = w.store.changeRecord(f.h, async (rec, tx) => {
        rec.passkeys = [];
        await tx.query("update page_sessions set revoked_at = $2 where revoked_at is null and person_id = (select id from persons where person_handle = $1)", [f.h, new Date()]);
      });
      await new Promise((r) => setTimeout(r, 50));
      release();
      await signing;
      expect((await removal).kind).toBe("ok");
      expect(await live(f.h), `repetition ${i}`).toBe(0);
    }
    await w.boot({ throttle: NO_WAIT });
  });

  it("with the key service down every passkey sign-in answers unavailable, known credential or not, and nothing is counted", async () => {
    const f = await frank("down");
    const down = Object.assign(Object.create(w.k.keys) as KeyService, { serving: () => false });
    const store = new AccountRecordStore({ pool: w.k.db.app, keys: down, ring: w.ring, clock: w.clock, report: async () => undefined });
    const a = await tryPasskey(f.auth, f.h, { accounts: store });
    const b = await tryPasskey(new SoftAuthenticator(), null, { accounts: store });
    expect(a.out).toEqual({ kind: "unavailable" });
    expect(b.out).toEqual({ kind: "unavailable" });
    expect(await sourceFailures(a.source)).toBe(0);
    expect(await sourceFailures(b.source)).toBe(0);
  });

  it("frank's passkey sign-in never touches his guard row, and a failure writes no passkey_state row", async () => {
    const f = await frank("noguard");
    const state = async () => (await w.k.db.pool.query("select credential_ref, person_handle, sign_count, flags, last_used from passkey_state order by credential_ref")).rows;
    const before = await state();
    expect((await tryPasskey(f.auth, f.h, { assert: { badSignature: true } })).out.kind).toBe("wrong");
    expect((await tryPasskey(new SoftAuthenticator(), null)).out.kind).toBe("wrong");
    expect(await state()).toEqual(before);
    expect((await tryPasskey(f.auth, f.h)).out.kind).toBe("ok");
    expect(await w.guardRow(f.h)).toBeUndefined();
  });

  it("the dummy key decodes as an ES256 COSE key and verifies nothing", async () => {
    const entry = dummyPasskeyEntry("abc");
    expect(entry.alg).toBe(-7);
    const key = decodeCredentialPublicKey(new Uint8Array(Buffer.from(entry.publicKey, "base64url")));
    expect(key.get(3)).toBe(-7);
    const f = await frank("dummy");
    const o = await w.guard.beginPasskeySignin(signins, null, uniq("src"), "/");
    if (!o.ok) throw new Error("no owner");
    const { challenge } = await issueChallenge(w.k.db.app, w.clock, "signin", { kind: "passkey", id: o.id });
    const response = f.auth.assert(challenge);
    expect(await verifyAssertion(rp(), response, challenge, dummyPasskeyEntry(response.id), 0)).toEqual({ kind: "failed" });
  });

  async function signins_new() {
    const b = await w.guard.beginPasskeySignin(signins, null, uniq("src"), "/");
    if (!b.ok) throw new Error("no owner");
    return b;
  }
  let ownerRing: pg.Pool;
  beforeAll(() => {
    ownerRing = new pg.Pool({ connectionString: w.k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(ownerRing);
  });
  afterAll(async () => {
    await ownerRing.end();
  });
});

const original = pg.Client.prototype.query;

describe("passkey sign-in through the routes and the sign-in page (slice 2d Task 7)", () => {
  let w: FactorWorld;
  let ring: pg.Pool;
  let n = 0;
  /** A browser of its own address: every source may hold at most five live owners. */
  const fresh = () => {
    n += 1;
    return w.browser(`10.71.${String(n >> 8)}.${String(n & 255)}`);
  };
  const userIdOf = async (h: string): Promise<string> => {
    const r = await w.store.openRecord(h as PersonHandle);
    if (r.kind !== "ok" || !r.record.webauthnUserId) throw new Error("no user id");
    return r.record.webauthnUserId;
  };
  async function frank(prefix = "frank") {
    const name = uniq(prefix);
    const h = await w.mkUser(name);
    const auth = new SoftAuthenticator();
    await w.bindPasskey(h, auth);
    return { name, h, auth, userHandle: await userIdOf(h) };
  }
  type Opts = { challenge: string; allowCredentials?: unknown; userVerification: string; rpId: string };
  const options = async (b: Browser, returnTo = "/") => b.json("/webauthn/options", { purpose: "passkey", return_to: returnTo });
  const verify = (b: Browser, response: unknown) => b.json("/webauthn/verify", { purpose: "passkey", response });
  const startAt = async (b: Browser, returnTo = "/"): Promise<Opts> => {
    await b.req("GET", `/signin?return_to=${encodeURIComponent(returnTo)}`);
    const r = await options(b, returnTo);
    expect(r.statusCode).toBe(200);
    return r.json<Opts>();
  };
  const noToken = (html: string): string => html.replace(/(name="csrf" value=")[^"]*"/g, '$1"');
  const disable = (h: string) => w.k.db.pool.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [h]);
  async function eraseBlock(h: string) {
    const actionId = `act_${randomUUID()}`;
    await w.k.db.pool.query(
      `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
       values ((select coalesce(max(seq), 0) + 1000000 from audit_records), 'o', 1, 't', $1, 'system', '', '', 'person.erase', '[]', '{}', '{}', '', null, decode(repeat('00', 32), 'hex'))`,
      [actionId],
    );
    await w.k.db.pool.query("insert into actions_in_progress (action_id, kind, subject_handle, step, state) values ($1, 'person.erase', $2, 0, 'running')", [actionId, h]);
  }
  const PASSKEY_LINE = "Sign-in with that passkey failed. Try again, or choose another passkey.";

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    await registerClient(w.k.db.pool, { clientId: CLIENT_ID, name: "Test Client", redirectUris: [REDIRECT_URI] });
    ring = new pg.Pool({ connectionString: w.k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(ring);
  });
  afterAll(async () => {
    await ring.end();
    await w.stop();
  });

  it("GET /signin offers the passkey after the password form, as a secondary button with its help line, and loads only the first-party script", async () => {
    const res = await fresh().req("GET", "/signin?return_to=/approvals");
    expect(res.statusCode).toBe(200);
    const after = res.body.slice(res.body.indexOf("</form>") + "</form>".length);
    expect(after).toContain(`<p class="muted" id="passkey-or" aria-hidden="true" hidden>or</p>
<p><button type="button" class="secondary" data-passkey="passkey" hidden aria-describedby="passkey-help">Sign in with a passkey</button></p>
<p class="muted" id="passkey-help" hidden>For people who added a passkey to their Witan account.</p>
<p class="muted" id="passkey-wait" role="status"></p>
<p class="error" id="passkey-status" role="alert"></p>`);
    // Enter in the password field submits the password: the passkey button is outside the form, and the form's one button is the primary "Sign in".
    const inForm = res.body.slice(res.body.indexOf("<form"), res.body.indexOf("</form>"));
    expect(inForm).not.toContain("data-passkey");
    expect(res.body.match(/<button type="submit">Sign in<\/button>/g)).toHaveLength(1);
    expect(res.body.match(/<script[^>]*>/g)).toEqual([`<script src="${assetUrl("webauthn.js")}" defer>`]);
    expect(res.headers["content-security-policy"]).toMatch(/^default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'/);
  });

  it("the options of a passkey sign-in name no credential, require user verification and carry a 32-byte challenge, uncached and with no referrer", async () => {
    const b = fresh();
    await b.req("GET", "/signin");
    const r = await options(b);
    expect(r.statusCode).toBe(200);
    expect(r.headers["cache-control"]).toBe("no-store");
    expect(r.headers["referrer-policy"]).toBe("no-referrer");
    const o = r.json<Opts>();
    expect("allowCredentials" in o).toBe(false);
    expect(o.userVerification).toBe("required");
    expect(Buffer.from(o.challenge, "base64url")).toHaveLength(32);
    expect(b.jar.has(PASSKEY_SIGNIN_COOKIE)).toBe(true);
  });

  it("frank signs in with his passkey and no name from /signin?return_to=/approvals and lands there, or first on his notices", async () => {
    const f = await frank();
    const b = fresh();
    const o = await startAt(b, "/approvals");
    const res = await verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }));
    expect([res.statusCode, res.json()]).toEqual([200, { ok: true, next: "/approvals" }]);
    expect(b.session()).toBeDefined();
    expect(b.jar.has(PASSKEY_SIGNIN_COOKIE)).toBe(false);
    const row = (await w.k.db.pool.query("select s.factor_kind, s.second_factor_at from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1", [f.h])).rows[0];
    expect(row.factor_kind).toBe("passkey");
    expect(row.second_factor_at).not.toBeNull();
    // With an unread notice, the notices page comes first.
    const g = await frank("noticed");
    const c = await w.k.db.pool.connect();
    try {
      await c.query("begin");
      await notify(c, { recipients: [g.h], subject: g.h, kind: "factor_bound", actorRole: "holder", at: w.clock.now() });
      await c.query("commit");
    } finally {
      c.release();
    }
    const b2 = fresh();
    const o2 = await startAt(b2, "/approvals");
    const res2 = await verify(b2, g.auth.assert(o2.challenge, { counter: 0, userHandle: g.userHandle }));
    expect(res2.statusCode).toBe(200);
    expect(res2.json<{ next: string }>().next).toBe("/notices?return_to=%2Fapprovals");
  });

  it("options asked again from another page of the same browser move the return address: frank lands on /declassifications (Uma I2)", async () => {
    const f = await frank("moved");
    const b = fresh();
    await startAt(b, "/approvals");
    const o = await startAt(b, "/declassifications");
    const res = await verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }));
    expect(res.json()).toEqual({ ok: true, next: "/declassifications" });
  });

  it("20 options requests at once on one cookie leave its owner one live challenge, the one the last answer carried (Rex 4, Sol 2)", async () => {
    const b = fresh();
    await startAt(b);
    const token = b.jar.get(PASSKEY_SIGNIN_COOKIE) ?? "";
    const answers = await Promise.all(Array.from({ length: 20 }, () => options(b)));
    for (const r of answers) expect(r.statusCode).toBe(200);
    expect(b.jar.get(PASSKEY_SIGNIN_COOKIE)).toBe(token);
    const live = await w.k.db.pool.query<{ challenge_hash: string }>(
      "select c.challenge_hash from webauthn_challenges c join passkey_signins p on p.id = c.passkey_signin_id where p.token_hash = $1 and c.used_at is null",
      [createHash("sha256").update(token).digest("hex")],
    );
    expect(live.rows).toHaveLength(1);
    expect(answers.map((r) => challengeHash(r.json<Opts>().challenge))).toContain(live.rows[0]?.challenge_hash);
  });

  it("an owner older than five minutes is replaced at options, and the sign-in succeeds at the first try", async () => {
    const f = await frank("stale-owner");
    const b = fresh();
    await startAt(b);
    const old = b.jar.get(PASSKEY_SIGNIN_COOKIE);
    w.clock.advance(6 * 60);
    const o = await startAt(b);
    expect(b.jar.get(PASSKEY_SIGNIN_COOKIE)).not.toBe(old);
    expect((await verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }))).statusCode).toBe(200);
  });

  it("TC-AUTH-042 (d): the OAuth flow with no session sends frank to /signin, he signs in with his passkey, and the flow issues the code", async () => {
    const f = await frank("oauth");
    const p = pkce();
    const url = authorizeUrl({ client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" });
    const b = fresh();
    const toSignin = await b.req("GET", url);
    expect(toSignin.statusCode).toBe(302);
    expect(String(toSignin.headers["location"])).toMatch(/^\/signin/);
    const o = await startAt(b, url);
    const res = await verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }));
    expect(res.json()).toEqual({ ok: true, next: url });
    const consent = await b.req("GET", url);
    expect(consent.statusCode).toBe(200);
    const fields = Object.fromEntries([...consent.body.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)].map((m) => [m[1], (m[2] as string).replace(/&#(\d+);/g, (_, d: string) => String.fromCharCode(Number(d)))]));
    const post = await b.req("POST", "/authorize", { ...(fields as Record<string, string>), decision: "approve" });
    expect(post.statusCode).toBe(303);
    expect(String(post.headers["location"])).toContain("code=");
  });

  it("every refusal gives the same response and the same next page, which carries the passkey line; the wrong-password page keeps its own (Uma B1)", async () => {
    const carol = await frank("carol");
    const causes: Array<[string, () => Promise<{ b: Browser; response: unknown }>]> = [
      ["an unknown credential", async () => { const b = fresh(); const o = await startAt(b, "/approvals"); return { b, response: new SoftAuthenticator().assert(o.challenge) }; }],
      ["a removed passkey", async () => {
        const f = await frank("removed");
        await w.store.changeRecord(f.h as PersonHandle, (rec) => void (rec.passkeys = []));
        const b = fresh(); const o = await startAt(b, "/approvals");
        return { b, response: f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }) };
      }],
      ["another account's entry", async () => {
        const f = await frank("pointed");
        await ring.query("update builtin_lookup set person_handle = $2 where mac = $1", [credentialMac(w.k.keys, f.auth.id), carol.h]);
        const b = fresh(); const o = await startAt(b, "/approvals");
        return { b, response: f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }) };
      }],
      ["a disabled account", async () => {
        const f = await frank("disabled");
        await disable(f.h);
        const b = fresh(); const o = await startAt(b, "/approvals");
        return { b, response: f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }) };
      }],
      ["an account being erased", async () => {
        const f = await frank("erasing");
        await eraseBlock(f.h);
        const b = fresh(); const o = await startAt(b, "/approvals");
        return { b, response: f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }) };
      }],
      ["a bad signature", async () => {
        const f = await frank("badsig");
        const b = fresh(); const o = await startAt(b, "/approvals");
        return { b, response: f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle, badSignature: true }) };
      }],
      ["a wrong user handle", async () => {
        const f = await frank("wronguh");
        const b = fresh(); const o = await startAt(b, "/approvals");
        return { b, response: f.auth.assert(o.challenge, { counter: 0, userHandle: carol.userHandle }) };
      }],
    ];
    const seen: Array<{ label: string; status: number; body: string; page: string; pageStatus: number; headers: Record<string, unknown> }> = [];
    for (const [label, make] of causes) {
      const { b, response } = await make();
      const res = await verify(b, response);
      expect(b.session(), label).toBeUndefined();
      const next = res.json<{ next: string }>().next;
      const page = await b.req("GET", next);
      seen.push({ label, status: res.statusCode, body: res.body, page: noToken(page.body), pageStatus: page.statusCode, headers: { ...res.headers, date: 0 } });
    }
    const first = seen[0];
    expect(first?.status).toBe(401);
    expect(JSON.parse(first?.body ?? "")).toEqual({ error: "failed", next: "/signin/refused?with=passkey&return_to=%2Fapprovals" });
    expect(first?.page).toContain(PASSKEY_LINE);
    for (const s of seen) expect({ ...s, label: "" }, s.label).toEqual({ ...first, label: "" });
    // The page of a wrong password, and of a refused second factor, are unchanged: the old line, not the passkey one.
    const wrong = await fresh().signin(uniq("nobody"), "nope");
    expect(wrong.body).toContain("Sign-in failed. Check your username, password and code");
    expect(wrong.body).not.toContain(PASSKEY_LINE);
    const plain = await fresh().req("GET", "/signin/refused");
    expect(noToken(plain.body)).toBe(noToken(wrong.body));
  });

  it("a refusal clears the passkey cookie only, leaves the password attempt alone, and the same challenge is refused again", async () => {
    const f = await frank("cookies");
    const b = fresh();
    expect((await b.signin(f.name, PASSWORD)).statusCode).toBe(200); // at the code page: a password attempt is open
    const attempt = b.jar.get(ATTEMPT_COOKIE);
    expect(attempt).toBeDefined();
    const attempts = async () => (await w.k.db.pool.query("select id, used_at, assertion_failures from signin_attempts order by id")).rows;
    const before = await attempts();
    const r = await options(b);
    const o = r.json<Opts>();
    const token = b.jar.get(PASSKEY_SIGNIN_COOKIE) ?? "";
    const res = await verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle, badSignature: true }));
    expect(res.statusCode).toBe(401);
    expect(b.jar.has(PASSKEY_SIGNIN_COOKIE)).toBe(false);
    expect(b.jar.get(ATTEMPT_COOKIE)).toBe(attempt);
    expect(await attempts()).toEqual(before);
    b.jar.set(PASSKEY_SIGNIN_COOKIE, token);
    const again = await verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }));
    expect(again.statusCode).toBe(401);
    expect(b.session()).toBeUndefined();
  });

  it("a passkey verify with no owner cookie, or with a password attempt's cookie, is refused the same way", async () => {
    const f = await frank("noowner");
    const ref = fresh();
    const o = await startAt(ref);
    const refused = await verify(ref, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle, badSignature: true }));
    const none = fresh();
    await none.req("GET", "/signin");
    const a = await verify(none, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }));
    const withAttempt = fresh();
    await withAttempt.signin(f.name, PASSWORD);
    withAttempt.jar.set(PASSKEY_SIGNIN_COOKIE, withAttempt.jar.get(ATTEMPT_COOKIE) ?? "");
    const c = await verify(withAttempt, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }));
    for (const r of [a, c]) expect([r.statusCode, r.body]).toEqual([refused.statusCode, refused.body]);
    expect(withAttempt.session()).toBeUndefined();
  });

  it("with the key service down, options and verify answer 503 unavailable with no next, for every credential alike", async () => {
    const f = await frank("down");
    const b = fresh();
    const o = await startAt(b);
    const other = fresh();
    await other.req("GET", "/signin");
    const spy = vi.spyOn(w.k.keys, "serving").mockReturnValue(false);
    try {
      const opt = await options(other);
      expect([opt.statusCode, opt.json()]).toEqual([503, { error: "unavailable" }]);
      for (const response of [f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }), new SoftAuthenticator().assert(o.challenge)]) {
        const r = await verify(b, response);
        expect([r.statusCode, r.json()]).toEqual([503, { error: "unavailable" }]);
      }
    } finally {
      spy.mockRestore();
    }
  });

  it("while the owner is in its wait, a verify looks up no entry and opens no record, and answers 429 for every credential alike (REQ-SEC-075 item 3)", async () => {
    const f = await frank("waiting");
    const b = fresh();
    const o = await startAt(b);
    const token = b.jar.get(PASSKEY_SIGNIN_COOKIE) ?? "";
    await w.k.db.pool.query("update passkey_signins set assertion_wait_until = $2 where token_hash = $1", [createHash("sha256").update(token).digest("hex"), new Date(w.clock.now().getTime() + 60_000)]);
    const lookup = vi.spyOn(w.store, "credentialHolder");
    const open = vi.spyOn(w.store, "openRecord");
    try {
      for (const response of [f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }), new SoftAuthenticator().assert(o.challenge)]) {
        const r = await verify(b, response);
        expect([r.statusCode, r.json()]).toEqual([429, { error: "wait" }]);
      }
      expect(lookup).not.toHaveBeenCalled();
      expect(open).not.toHaveBeenCalled();
    } finally {
      lookup.mockRestore();
      open.mockRestore();
    }
  });

  it("20 verifies at once on one owner: one claims it, looks up the entry and opens the record, one failure is counted, the other 19 answer 429 (Kai I1, REQ-CRYPT-111 item 5)", async () => {
    const f = await frank("claimed");
    let release: () => void = () => undefined;
    let reached: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    const arrived = new Promise<void>((r) => (reached = r));
    await w.boot({ throttle: NO_WAIT, stepNames: ["after_status_read"], step: async () => { reached(); await held; } });
    const lookup = vi.spyOn(w.store, "credentialHolder");
    const open = vi.spyOn(w.store, "openRecord");
    try {
      const b = fresh();
      const o = await startAt(b);
      const tokenHash = createHash("sha256").update(b.jar.get(PASSKEY_SIGNIN_COOKIE) ?? "").digest("hex");
      const response = f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle, badSignature: true });
      const first = verify(b, response);
      // The first holds the owner inside the guard; the rest arrive while it does.
      await arrived;
      const rest = Promise.all(Array.from({ length: 19 }, () => verify(b, response)));
      await Promise.race([rest, new Promise((r) => setTimeout(r, 1000))]);
      release();
      expect((await first).statusCode).toBe(401);
      for (const r of await rest) expect([r.statusCode, r.json()]).toEqual([429, { error: "wait" }]);
      expect(lookup).toHaveBeenCalledTimes(1);
      expect(open).toHaveBeenCalledTimes(1);
      const failures = await w.k.db.pool.query("select g.failures from source_guard g join passkey_signins p on p.source = g.source where p.token_hash = $1", [tokenHash]);
      expect(failures.rows.map((r) => Number(r.failures))).toEqual([1]);
    } finally {
      lookup.mockRestore();
      open.mockRestore();
      release();
      await w.boot({ throttle: NO_WAIT });
    }
  });

  it("L - 1 wrong passwords, a passkey sign-in, then one more wrong password: password sign-in is disabled; the passkey changed no count (open question 6, TC-AUTH-030 d)", async () => {
    const L = 3;
    await w.boot({ throttle: { ...NO_WAIT, maxFailures: L } });
    try {
      const f = await frank("counted");
      for (let i = 0; i < L - 1; i++) expect((await fresh().signin(f.name, "wrong password")).statusCode).toBe(401);
      const before = await w.guardRow(f.h);
      const b = fresh();
      const o = await startAt(b);
      expect((await verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }))).statusCode).toBe(200);
      expect(await w.guardRow(f.h)).toEqual(before);
      expect((await fresh().signin(f.name, "wrong password")).statusCode).toBe(401);
      expect((await w.guardRow(f.h))?.pw_disabled).toBe(true);
      // With password sign-in disabled the passkey still signs frank in.
      const again = fresh();
      const o2 = await startAt(again);
      expect((await verify(again, f.auth.assert(o2.challenge, { userHandle: f.userHandle }))).statusCode).toBe(200);
    } finally {
      await w.boot({ throttle: NO_WAIT });
    }
  });

  it("an account disabled while a passkey sign-in is held after its status read waits for the sign-in, so the disable's own session revocation sees and ends the new session (Kai M3)", async () => {
    const f = await frank("inflight");
    let release: () => void = () => undefined;
    let reached: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    const arrived = new Promise<void>((r) => (reached = r));
    await w.boot({ throttle: NO_WAIT, stepNames: ["after_status_read"], step: async () => { reached(); await held; } });
    try {
      const b = fresh();
      const o = await startAt(b);
      const signing = verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle }));
      await arrived;
      // A disable as an admin action makes it: the status and the revocation of the account's sessions in one transaction, under the user row.
      let disabled = false;
      const disabling = (async () => {
        const c = await w.k.db.pool.connect();
        try {
          await c.query("begin");
          await c.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [f.h]);
          await c.query("update page_sessions set revoked_at = $2 where revoked_at is null and person_id = (select id from persons where person_handle = $1)", [f.h, new Date()]);
          await c.query("commit");
          disabled = true;
        } finally {
          c.release();
        }
      })();
      await new Promise((r) => setTimeout(r, 50));
      expect(disabled, "the disable waits for the user row the sign-in holds").toBe(false);
      release();
      expect((await signing).statusCode).toBe(200);
      await disabling;
      expect(await w.liveSessions(f.h)).toBe(0);
    } finally {
      await w.boot({ throttle: NO_WAIT });
    }
  });

  it("the test build's unchecked-entry fault (decision #287): with frank's entry pointed at carol, carol gets a session only while it is on, the negative control of TC-CRYPT-033 (b)", async () => {
    const carol = await frank("carol-nc");
    const f = await frank("frank-nc");
    await ring.query("update builtin_lookup set person_handle = $2 where mac = $1", [credentialMac(w.k.keys, f.auth.id), carol.h]);
    const run = async () => {
      const b = fresh();
      const o = await startAt(b);
      const res = await verify(b, f.auth.assert(o.challenge, { userHandle: f.userHandle }));
      return { res, b };
    };
    expect((await run()).res.statusCode).toBe(401);
    await w.boot({ throttle: NO_WAIT, wrapAccounts: (s) => uncheckedEntryRecords(s, () => true, () => ({ pool: w.k.db.pool, store: w.store })) });
    try {
      const { res, b } = await run();
      expect(res.statusCode).toBe(200);
      expect(await w.liveSessions(carol.h)).toBe(1);
      expect(await w.liveSessions(f.h)).toBe(0);
      expect(b.session()).toBeDefined();
    } finally {
      await w.boot({ throttle: NO_WAIT });
    }
    expect((await run()).res.statusCode).toBe(401);
  });

  it("a source over its failure limit gets no owner row, and the sixth live owner of one source gets 429", async () => {
    const rows = async () => Number((await w.k.db.pool.query<{ n: string }>("select count(*) as n from passkey_signins")).rows[0]?.n);
    const many = Array.from({ length: PASSKEY_SIGNINS_PER_SOURCE + 1 }, () => w.browser("10.72.0.1"));
    for (const [i, b] of many.entries()) {
      await b.req("GET", "/signin");
      expect((await options(b)).statusCode, `owner ${String(i + 1)}`).toBe(i < PASSKEY_SIGNINS_PER_SOURCE ? 200 : 429);
    }
    await w.boot({ throttle: { ...NO_WAIT, sourceFailureLimit: 2 } });
    try {
      const f = await frank("limit");
      for (let i = 0; i < 2; i++) {
        const b = w.browser("10.72.0.2");
        const o = await startAt(b);
        expect((await verify(b, f.auth.assert(o.challenge, { counter: 0, userHandle: f.userHandle, badSignature: true }))).statusCode).toBe(401);
      }
      const before = await rows();
      const b = w.browser("10.72.0.2");
      await b.req("GET", "/signin");
      expect((await options(b)).statusCode).toBe(429);
      expect(await rows()).toBe(before);
    } finally {
      await w.boot({ throttle: NO_WAIT });
    }
  });
});
