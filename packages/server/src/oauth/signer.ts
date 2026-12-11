// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The brain token signing key (REQ-CRYPT-031, 123). The private part is sealed in the keyring under the signing-key wrapping key; this
// module is the only code that opens it. The opened key is imported non-extractable, so it can sign and nothing can read it back.
import { createPrivateKey, createPublicKey, randomUUID } from "node:crypto";
import { CompactSign, exportJWK, exportPKCS8, generateKeyPair, importJWK, importPKCS8, type CryptoKey, type JWK } from "jose";
import type { Clock } from "../clock.js";
import { aad } from "../crypto/encoding.js";
import { open, seal } from "../crypto/aead.js";
import { KeyServiceUnavailable, type KeyService } from "../crypto/key-service.js";
import type { KeyringStore, SigningKeyRecord } from "../keyring/store.js";

export interface Signer {
  currentKid(): string;
  /** Public EC parameters of every key a live token may still verify against, never anything private (REQ-SEC-007). */
  publicJwks(): JWK[];
  verificationKey(kid: string): CryptoKey | undefined;
  /** Signs `claims` as a compact JWS. `header` members are added to the default `alg`, `kid` and `typ` (the test hook may override them). */
  sign(header: Record<string, unknown>, claims: Record<string, unknown>): Promise<string>;
  /** Reads the keyring again now: a key that is no longer current stops signing, one no longer usable stops verifying (REQ-SEC-067 item 3). */
  refresh?(): Promise<void>;
  /** Re-reads for a token whose `kid` is not known, at most once a second, and gives its key if it is usable now. */
  lookup?(kid: string): Promise<CryptoKey | undefined>;
  /** Stops signing with and verifying against `kid` for good, before the keyring says so (REQ-SEC-067 item 3: the instance handling a revocation). */
  drop?(kid: string): void;
  /**
   * Stops signing with and verifying against `kid` while one revocation of it is in progress (REQ-SEC-067 item 3), until `drop` or the returned
   * `resume`. Each revocation holds a pause of its own (Rex, round 3 R3-2); no re-read lifts one, since a read during the revocation still finds the key
   * current. `resume` ends this revocation's pause after it failed: while another revocation of the key is pending the key stays paused, and once none
   * is, it stays paused until a read that started after the last one failed confirms the key is still in use.
   */
  pause?(kid: string): () => Promise<void>;
  /** Ends the periodic re-read. */
  stop?(): void;
}

const ALG = "ES256";
/**
 * REQ-SEC-067 item 3: a revocation on another instance takes effect here within 10 seconds, and keys from a read older than that are never used
 * (the residual in docs/operators.md).
 */
export const SIGNER_REVOCATION_BOUND_MS = 10_000;
/** Time left for the periodic read itself (a slow keyring), so a good read lands before the bound and the keys never lapse while it is reachable. */
export const READ_ALLOWANCE_MS = 3_000;
/** How often every instance re-reads the keys, off the request path (Task 12): early enough that the read finishes inside the bound. */
export const SIGNER_RELOAD_MS = SIGNER_REVOCATION_BOUND_MS - READ_ALLOWANCE_MS;
/** An unknown `kid` makes the instance re-read at once, but not more than once a second, so random `kid` values cannot load the keyring. */
const UNKNOWN_KID_MS = 1_000;
const sealedKeyIdOf = (orgKeyVersion: number): string => `signing-kw_${orgKeyVersion}`;
const aadFor = (orgId: string, kid: string, orgKeyVersion: number): Buffer =>
  aad("signing_key", { org_id: orgId, kid, alg: ALG, org_key_version: orgKeyVersion });

export interface SignerDeps {
  keys: KeyService;
  ring: KeyringStore;
  clock: Clock;
  log: (line: string) => void;
  /** How many slice 1 plain signing keys migration 0008 destroyed; logged once, when the first sealed key is created. */
  legacyDestroyedCount?: () => Promise<number>;
  /** The re-read interval; 0 turns the timer off (tests call `refresh`). Default `SIGNER_RELOAD_MS`. */
  reloadMs?: number;
  /**
   * How old the last good read may be before the keys it gave stop signing, verifying and being published (REQ-SEC-067 item 3: a revocation on another
   * instance takes effect here within this bound even while the keyring cannot be read). Default `SIGNER_REVOCATION_BOUND_MS`; no bound
   * when the timer is off and none is given.
   */
  maxAgeMs?: number;
  /** A monotonic clock in milliseconds for that bound, never the server clock a test may move. Default `performance.now`. */
  monotonic?: () => number;
}

/** A new ES256 key, its private part sealed under the signing-key wrapping key (REQ-CRYPT-031): for the first start, a rotation and a revocation. */
export async function newSigningKey(keys: KeyService): Promise<Omit<SigningKeyRecord, "createdAt" | "state">> {
  const orgId = keys.currentOrgId;
  const orgKeyVersion = keys.orgKeyVersion;
  const { publicKey, privateKey } = await generateKeyPair(ALG, { extractable: true });
  const kid = randomUUID();
  const pub = await exportJWK(publicKey);
  const publicJwk = { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y, kid, alg: ALG, use: "sig" };
  const sealedPrivate = seal(
    keys.signingKeyWrappingKey(orgKeyVersion),
    sealedKeyIdOf(orgKeyVersion),
    Buffer.from(await exportPKCS8(privateKey), "utf8"),
    aadFor(orgId, kid, orgKeyVersion),
  );
  return { kid, alg: ALG, publicJwk, sealedPrivate, orgKeyVersion };
}

interface Opened {
  jwk: JWK;
  verify: CryptoKey;
  sign?: CryptoKey;
}

interface State {
  current: string;
  signKey: CryptoKey;
  verify: Map<string, CryptoKey>;
  published: JWK[];
}

/** Loads the sealed signing key, creating one when the keyring holds none. Throws when the current key does not open. */
export async function createSigner(d: SignerDeps): Promise<Signer> {
  const { keys, ring, clock } = d;
  const mono = d.monotonic ?? (() => performance.now());
  // The age of the keys counts from when the read whose rows are used started, never from when it returned (Rex, round 3 R3-1).
  let readStartedAt = mono();
  let rows = await ring.signingKeyRows();
  if (!rows.some((r) => r.state === "current")) {
    const rec = await newSigningKey(keys);
    const at = clock.now();
    const legacy = (await d.legacyDestroyedCount?.()) ?? 0;
    const entries = [
      { event: "signing_key_created" as const, at, keyId: rec.kid, orgId: keys.currentOrgId, trigger: "startup" },
      ...(legacy > 0
        ? [{ event: "signing_key_destroyed" as const, at, orgId: keys.currentOrgId, reason: "pre_2a_unsealed_migration_0008", count: legacy }]
        : []),
    ];
    const made = await ring.createSigningKeyIfNone(rec, entries);
    if (made) d.log(`signing key ${rec.kid} created`);
    readStartedAt = mono();
    rows = await ring.signingKeyRows();
  }

  const orgId = keys.currentOrgId;
  // Keys already opened and checked, and keys refused, by key ID: a re-read opens only a row it has not seen, and logs a refusal once.
  const opened = new Map<string, Opened>();
  const refused = new Set<string>();
  const dropped = new Set<string>();
  // The revocations in progress, one token each, by key (R3-2).
  const pending = new Map<string, Set<symbol>>();
  // Keys whose last pending revocation failed, waiting for a read to confirm them, with the number of the mark: only a read that started after the
  // mark may lift it.
  const awaitingRead = new Map<string, number>();
  let marks = 0;
  const blocked = (kid: string): boolean => dropped.has(kid) || (pending.get(kid)?.size ?? 0) > 0 || awaitingRead.has(kid);
  const refuse = async (kid: string, reason: string, trigger: string): Promise<void> => {
    if (refused.has(kid)) return;
    refused.add(kid);
    // Content-free: the key ID and a fixed reason, never a key or any part of one.
    await ring.log({ event: "unwrap_failed", at: clock.now(), keyId: kid, reason, trigger }).catch(() => undefined);
    d.log(`signing key ${kid} refused: ${reason}`);
  };

  // REQ-CRYPT-123 item 5: a public key is trusted, published and used to verify a token only if it is derived from a private part that opens under
  // the AAD (org, kid, algorithm, org key version) and equals the stored public part. Anyone who can write the keyring can add a row, but cannot
  // make a private part that opens.
  const open1 = async (r: SigningKeyRecord, isCurrent: boolean, trigger: string): Promise<Opened | undefined> => {
    const known = opened.get(r.kid);
    if (known && (!isCurrent || known.sign)) return known;
    if (refused.has(r.kid) && !isCurrent) return undefined;
    if (!r.sealedPrivate) {
      await refuse(r.kid, "signing_key_untrusted", trigger);
      return undefined;
    }
    let plain: Buffer;
    try {
      plain = open(keys.signingKeyWrappingKey(r.orgKeyVersion), r.sealedPrivate, aadFor(orgId, r.kid, r.orgKeyVersion), sealedKeyIdOf(r.orgKeyVersion));
    } catch (e) {
      if (isCurrent) throw e;
      await refuse(r.kid, "signing_key_untrusted", trigger);
      return undefined;
    }
    try {
      const pem = plain.toString("utf8");
      const derived = createPublicKey(createPrivateKey(pem)).export({ format: "jwk" });
      const stored = r.publicJwk as JWK;
      if (derived.crv !== stored.crv || derived.x !== stored.x || derived.y !== stored.y) {
        await refuse(r.kid, "signing_public_mismatch", trigger);
        if (isCurrent) throw new Error("the signing key's public part does not match its sealed private part");
        return undefined;
      }
      const jwk: JWK = { kty: derived.kty, crv: derived.crv, x: derived.x, y: derived.y, kid: r.kid, alg: ALG, use: "sig" };
      const o: Opened = { jwk, verify: (await importJWK(jwk, ALG)) as CryptoKey };
      if (isCurrent) o.sign = (await importPKCS8(pem, ALG, { extractable: false })) as CryptoKey;
      opened.set(r.kid, o);
      return o;
    } finally {
      plain.fill(0);
    }
  };

  /**
   * Builds the state from the rows: signs only with the one current row; verifies and publishes only the usable rows (Cass R2-I2). `releasing`: the keys
   * this read confirmed, built as unblocked; their pauses are lifted by the caller only when it installs the result (R3-3).
   */
  const build = async (list: SigningKeyRecord[], trigger: string, releasing: ReadonlySet<string> = new Set()): Promise<State> => {
    const blocked = (kid: string): boolean => dropped.has(kid) || (pending.get(kid)?.size ?? 0) > 0 || (awaitingRead.has(kid) && !releasing.has(kid));
    const current = list.filter((r) => r.state === "current").at(-1);
    if (!current?.sealedPrivate || blocked(current.kid)) throw new Error("no current signing key");
    const verify = new Map<string, CryptoKey>();
    const published: JWK[] = [];
    let signKey: CryptoKey | undefined;
    for (const r of list.filter((x) => x.state !== "destroyed" && !blocked(x.kid))) {
      // A live row with no private part is refused (and logged once); a retired key past its 20 minutes, or with no time, is simply no longer used:
      // only a row the read computed as usable counts (Cass B1).
      if (r.sealedPrivate && r.usable !== true) continue;
      const o = await open1(r, r === current, trigger);
      if (!o) continue;
      verify.set(r.kid, o.verify);
      published.push({ ...o.jwk });
      if (r === current) signKey = o.sign;
    }
    if (!signKey) throw new Error("no current signing key");
    return { current: current.kid, signKey, verify, published };
  };

  const reloadMs = d.reloadMs ?? SIGNER_RELOAD_MS;
  const maxAgeMs = d.maxAgeMs ?? (reloadMs > 0 ? SIGNER_REVOCATION_BOUND_MS : Number.POSITIVE_INFINITY);
  let readAt = readStartedAt;
  let state = await build(rows, "startup");
  let reading: Promise<void> | undefined;
  let lastUnknown = 0;
  /** The keys of a read older than the bound are not used at all until a read succeeds again: fail closed (Rex blocking, Cass M5). */
  const stale = (): boolean => mono() - readAt > maxAgeMs;
  const refresh = (): Promise<void> => {
    reading ??= (async () => {
      try {
        // The age counts from when the read started: what it returns is at least that fresh, never fresher.
        const startedAt = mono();
        // A key paused by a revocation that failed comes back only if a read that started after the action ended still finds it in use.
        const readMark = marks;
        const list = await ring.signingKeyRows();
        const releasing = new Set<string>();
        for (const [kid, mark] of [...awaitingRead]) {
          if (mark > readMark) continue;
          const row = list.find((r) => r.kid === kid);
          if (row && row.state !== "destroyed" && row.usable === true) releasing.add(kid);
          else {
            // Fail closed at once: a key the read no longer finds in use is dropped whether or not the rest of the read succeeds.
            awaitingRead.delete(kid);
            dropped.add(kid);
          }
        }
        const next = await build(list, "periodic", releasing);
        // One synchronous step (R3-3): the confirmed keys' pauses are lifted only together with the keys this read built, never while an older state,
        // which may still sign with a key a concurrent rotation retired, is in place. A key marked again after this read started stays paused.
        for (const kid of releasing) if ((awaitingRead.get(kid) ?? Number.POSITIVE_INFINITY) <= readMark) awaitingRead.delete(kid);
        state = next;
        readAt = startedAt;
      } catch (e) {
        // A failed read keeps the keys it has, less any dropped one, only until the bound above; a current key that does not open is logged, never
        // served from a stale read.
        d.log(`signing keys not re-read: ${e instanceof Error ? e.message : "error"}`);
        throw e;
      } finally {
        reading = undefined;
      }
    })();
    return reading;
  };
  const timer = reloadMs > 0 ? setInterval(() => void refresh().catch(() => undefined), reloadMs) : undefined;
  timer?.unref();

  const usableKey = (kid: string): CryptoKey | undefined => (blocked(kid) || stale() ? undefined : state.verify.get(kid));
  return {
    currentKid: () => {
      if (blocked(state.current) || stale()) throw new KeyServiceUnavailable();
      return state.current;
    },
    publicJwks: () => (stale() ? [] : state.published.filter((j) => !blocked(j.kid as string))),
    verificationKey: usableKey,
    async lookup(kid) {
      const known = usableKey(kid);
      if (known || blocked(kid)) return known;
      const now = Date.now();
      if (now - lastUnknown < UNKNOWN_KID_MS) return undefined;
      lastUnknown = now;
      await refresh().catch(() => undefined);
      return usableKey(kid);
    },
    refresh,
    drop(kid) {
      // A committed revocation is permanent, whatever another revocation of the key still pending does.
      pending.delete(kid);
      awaitingRead.delete(kid);
      dropped.add(kid);
    },
    pause(kid) {
      const token = Symbol(kid);
      if (!dropped.has(kid)) pending.set(kid, (pending.get(kid) ?? new Set()).add(token));
      return async () => {
        const mine = pending.get(kid);
        if (!mine?.delete(token)) return;
        // Another revocation of the key is still pending: its pause stands.
        if (mine.size > 0) return;
        pending.delete(kid);
        awaitingRead.set(kid, ++marks);
        // A read already under way started during the action: wait for it, then read afresh.
        await reading?.catch(() => undefined);
        await refresh().catch(() => undefined);
      };
    },
    stop() {
      if (timer) clearInterval(timer);
    },
    async sign(header, claims) {
      const s = state;
      // A dropped or paused current key signs nothing until the re-read finds its replacement (REQ-SEC-067 item 3), nor does a key from a read past
      // the bound.
      if (blocked(s.current) || stale()) throw new KeyServiceUnavailable();
      return new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
        .setProtectedHeader({ alg: ALG, kid: s.current, typ: "at+jwt", ...header } as { alg: string })
        .sign(s.signKey);
    },
  };
}

/**
 * A signer the server hands to the token service before the keys are unlocked (setup pending, or the key file not yet in place). Every
 * call throws `KeyServiceUnavailable` until `set` runs, so a token is never issued or checked without the sealed key.
 */
export function lazySigner(): { signer: Signer; set(s: Signer): void } {
  let inner: Signer | undefined;
  const get = (): Signer => {
    if (!inner) throw new KeyServiceUnavailable();
    return inner;
  };
  return {
    set: (s) => {
      inner = s;
    },
    signer: {
      currentKid: () => get().currentKid(),
      publicJwks: () => get().publicJwks(),
      verificationKey: (kid) => get().verificationKey(kid),
      sign: (h, c) => get().sign(h, c),
      refresh: async () => get().refresh?.(),
      lookup: async (kid) => (get().lookup ? get().lookup?.(kid) : get().verificationKey(kid)),
      drop: (kid) => get().drop?.(kid),
      pause: (kid) => get().pause?.(kid) ?? (async () => undefined),
      stop: () => inner?.stop?.(),
    },
  };
}
