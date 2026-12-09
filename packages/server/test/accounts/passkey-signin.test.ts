// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Passkey sign-in without an account name (slice 2d). Task 5: the owner of its challenge (REQ-SEC-074 item 2, REQ-SEC-075 item 3, REQ-CRYPT-013; the
// server-level part of TC-AUTH-040 e). Tasks 6 and 7 extend this file with the guard and the routes.
import { createHash, randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PASSKEY_SIGNINS_PER_SOURCE, PasskeySignins } from "../../src/accounts/passkey-signin.js";
import { SigninAttempts } from "../../src/accounts/signin.js";
import { claimChallenge, issueChallenge, type ChallengeOwner } from "../../src/accounts/webauthn.js";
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
