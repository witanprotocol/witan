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
import { PASSKEY_SIGNINS_PER_SOURCE, PasskeySignins } from "../../src/accounts/passkey-signin.js";
import { SigninAttempts } from "../../src/accounts/signin.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { challengeHash, challengeOf, claimChallenge, dummyPasskeyEntry, issueChallenge, relyingParty, verifyAssertion, type ChallengeOwner } from "../../src/accounts/webauthn.js";
import type { KeyService } from "../../src/crypto/key-service.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { withErasureBlock } from "../../src/directory/erasure-block.js";
import type { Directory, PersonHandle } from "../../src/directory/types.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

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
    expect(await begin(source, first.token, "/second")).toEqual({ ok: true, id: first.id, token: first.token });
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
  });

  it("the owner row holds no handle: its columns and the app role's privileges are pinned, and the sweep takes expired owners with their challenges (REQ-CRYPT-013)", async () => {
    const cols = (await w.k.db.pool.query<{ column_name: string }>("select column_name from information_schema.columns where table_schema = current_schema() and table_name = 'passkey_signins' order by ordinal_position")).rows.map((r) => r.column_name);
    expect(cols).toEqual(["id", "token_hash", "source", "return_to", "created_at", "expires_at", "used_at", "assertion_failures", "assertion_wait_until"]);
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
  const alerts = async (): Promise<number> => Number((await w.k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts")).rows[0]?.n);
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
      verify: (entry, stored) => {
        verifications += 1;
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

  it("six failure causes issue the same statements in the same order, write only the owner row and the source row, and verify one signature each (TC-AUTH-040 j, REQ-SEC-062 item 5)", async () => {
    const known = await frank("known");
    const off = await frank("trace-off");
    await w.k.db.pool.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [off.h]);
    const lacking = await frank("lacking");
    await w.store.changeRecord(lacking.h, (rec) => void (rec.passkeys = []));
    await w.ring.insertLookupEntry(credentialMac(w.k.keys, lacking.auth.id), lacking.h);
    const mismatch = await frank("mismatch");
    const broken = await frank("broken");
    await w.k.db.pool.query("update account_records set sealed = set_byte(sealed, length(sealed) - 1, get_byte(sealed, length(sealed) - 1) # 1) where person_handle = $1", [broken.h]);
    const runs: Array<[string, () => Promise<Tried>]> = [
      ["unknown credential", () => tryPasskey(new SoftAuthenticator(), null)],
      ["bad signature", () => tryPasskey(known.auth, known.h, { assert: { badSignature: true } })],
      ["disabled account", () => tryPasskey(off.auth, off.h)],
      ["entry without the credential", () => tryPasskey(lacking.auth, lacking.h)],
      ["user handle mismatch", () => tryPasskey(mismatch.auth, mismatch.h, { userHandle: Buffer.alloc(32, 3).toString("base64url") })],
      ["unreadable record", () => tryPasskey(broken.auth, broken.h)],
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
      const tx = seen.slice(from, to + 1).filter((q) => !/integrity_alerts|key_log/.test(q));
      traces.push(tx);
      const writes = tx.filter((q) => /^(insert|update|delete)\b/i.test(q));
      expect(writes.map((q) => /^(?:insert into|update) (\w+)/i.exec(q)?.[1]), label).toEqual(["source_guard", "webauthn_challenges", "passkey_signins", "source_guard"]);
    }
    for (let i = 1; i < traces.length; i++) expect(traces[i], runs[i]?.[0]).toEqual(traces[0]);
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
  });
  afterAll(async () => {
    await ownerRing.end();
  });
});

const original = pg.Client.prototype.query;
