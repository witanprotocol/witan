// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read audit (REQ-CRYPT-073, 074; REQ-AUTHZ-043): one sealed record for each request that decrypted a title or content. The request contexts
// (`authz/context.ts`, `authz/page.ts`) own the `ReadAudit` of their request and write it when the request's transaction ends: at the commit, before the
// answer is sent, or at the rollback, so the record stays when the request fails. It is written on its own, never inside the request's transaction.
// Only the local operator's command reads records back (`cli/read-audit.ts`). The keys check and the index rebuild open versions for no person and are not recorded.
import { createSecretKey, randomBytes, type KeyObject } from "node:crypto";
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import { CryptoError, open, seal } from "../crypto/aead.js";
import { aad } from "../crypto/encoding.js";
import { KeyServiceUnavailable, type KeyService } from "../crypto/key-service.js";
import { ID_PREFIXES, mintId } from "../ids.js";
import type { KeyringStore, ReadAuditKeyRecord } from "../keyring/store.js";

/** What the answer shows of a decrypted version: its content (or an extract), its title only, or nothing. */
export type Shown = "content" | "title" | "none";
type ShownGroup = { ids: readonly string[]; as: Exclude<Shown, "none"> };
/** The versions an answer carries, and how much of them; `null` for an answer that carries nothing of any version. A version of two groups counts in the first. */
export type ShownVersions = ShownGroup | readonly ShownGroup[] | null;

export interface ReadRecord {
  person: string;
  /** The client ID, or null on a page, where no agent takes part. */
  agent: string | null;
  /** The record ID of the session (an OAuth session or a page session), never its token or the token's hash. */
  session: string;
  versions: ReadonlyArray<{ id: string; shown: Shown }>;
}

export interface ReadAuditSink {
  /** Stores one record durably, or throws. */
  write(r: ReadRecord): Promise<void>;
}

/** The versions one request decrypted. A class with a private field, so `openVersions` cannot be handed anything else. */
export class ReadAudit {
  readonly #sink: ReadAuditSink;
  readonly #who: Omit<ReadRecord, "versions">;
  readonly #versions = new Set<string>();
  #written = false;

  constructor(sink: ReadAuditSink, who: Omit<ReadRecord, "versions">) {
    this.#sink = sink;
    this.#who = who;
  }

  /** Called by the opener at the moment the body of a version is decrypted. After the record was written it throws: such a read could not be recorded. */
  decrypted(versionId: string): void {
    if (this.#written) throw new Error("a version was opened after the request's read audit record was written");
    this.#versions.add(versionId);
  }

  /** Writes the request's one record, or nothing when it decrypted nothing. Throws when it cannot be written: the caller then sends no item data. */
  async write(shown: ShownVersions): Promise<void> {
    if (this.#written) return;
    this.#written = true;
    const as = new Map<string, Shown>();
    for (const g of [shown ?? []].flat() as ShownGroup[]) for (const id of g.ids) if (!as.has(id)) as.set(id, g.as);
    for (const id of as.keys()) if (!this.#versions.has(id)) throw new Error("an answer shows a version the request did not open");
    if (this.#versions.size === 0) return;
    await this.#sink.write({ ...this.#who, versions: [...this.#versions].map((id) => ({ id, shown: as.get(id) ?? "none" })) });
  }
}

const DAY_MS = 86_400_000;
const dayOf = (d: Date): string => d.toISOString().slice(0, 10);
/** The Monday (UTC) of the calendar week of `d`, `YYYY-MM-DD`. */
export const weekOf = (d: Date): string => dayOf(new Date(d.getTime() - ((d.getUTCDay() + 6) % 7) * DAY_MS));

const keyAad = (orgId: string, k: Pick<ReadAuditKeyRecord, "keyId" | "week" | "epoch">): Buffer => aad("read_audit_period_key", { org_id: orgId, key_id: k.keyId, week: k.week, epoch: String(k.epoch) });
const recordAad = (orgId: string, r: { recordId: string; keyId: string; person: string; day: string }): Buffer =>
  aad("read_audit_record", { org_id: orgId, record_id: r.recordId, field: "record", key_id: r.keyId, person_handle: r.person, day: r.day });

type Keys = Pick<KeyService, "sharedKey" | "serving" | "currentOrgId">;

/** Seals reserved from the use counter at a time (REQ-CRYPT-023): a stopped server leaves at most this many counted and unused. */
const RESERVED_USES = 1000;

/** The writer of the serving process. It holds the period key of the current week and the seals reserved for it. */
export function createReadAuditSink(d: { pool: Pick<Pool, "query">; ring: Pick<KeyringStore, "reserveReadAuditKey" | "log">; keys: Keys; clock: Clock; onFailure?: (e: unknown) => void }): ReadAuditSink {
  let current: { week: string; keyId: string; key: KeyObject; left: number } | null = null;
  let refilling: Promise<void> | null = null;
  const reported = new Set<string>();

  async function refill(week: string): Promise<void> {
    const orgId = d.keys.currentOrgId;
    const r = await d.ring.reserveReadAuditKey(
      week,
      RESERVED_USES,
      (epoch) => {
        const keyId = mintId(ID_PREFIXES.readAuditKey);
        const wrapped = seal(d.keys.sharedKey(epoch), `shared_${epoch}`, randomBytes(32), keyAad(orgId, { keyId, week, epoch }));
        return { keyId, week, wrapped, epoch };
      },
      { at: d.clock.now(), orgId },
    );
    try {
      current = { week, keyId: r.keyId, key: unwrapPeriodKey(d.keys, orgId, r), left: RESERVED_USES };
    } catch (e) {
      // A period key that does not open stops every read until the operator repairs the keyring: no second key is made around a damaged one. One key log entry a process.
      if (e instanceof CryptoError && !reported.has(r.keyId)) {
        reported.add(r.keyId);
        await d.ring.log({ event: "unwrap_failed", at: d.clock.now(), keyId: r.keyId, orgId, reason: e.reason, trigger: "read" }).catch(() => undefined);
      }
      throw e;
    }
  }

  async function keyFor(week: string): Promise<{ keyId: string; key: KeyObject }> {
    for (;;) {
      if (current?.week === week && current.left > 0) {
        current.left -= 1;
        return current;
      }
      refilling ??= refill(week).finally(() => {
        refilling = null;
      });
      await refilling;
    }
  }

  return {
    async write(r) {
      try {
        if (!d.keys.serving()) throw new KeyServiceUnavailable();
        const now = d.clock.now();
        const day = dayOf(now);
        const { keyId, key } = await keyFor(weekOf(now));
        const recordId = mintId(ID_PREFIXES.readAudit);
        const body = JSON.stringify({ time: now.toISOString(), agent: r.agent, session: r.session, versions: r.versions });
        const sealed = seal(key, keyId, Buffer.from(body, "utf8"), recordAad(d.keys.currentOrgId, { recordId, keyId, person: r.person, day }));
        await d.pool.query("insert into read_audit (record_id, person_handle, day, key_id, sealed) values ($1, $2, $3::date, $4, $5)", [recordId, r.person, day, keyId, sealed]);
      } catch (e) {
        d.onFailure?.(e);
        throw e;
      }
    },
  };
}

function unwrapPeriodKey(keys: Pick<KeyService, "sharedKey">, orgId: string, k: ReadAuditKeyRecord): KeyObject {
  const raw = open(keys.sharedKey(k.epoch), k.wrapped, keyAad(orgId, k), `shared_${k.epoch}`);
  try {
    return createSecretKey(raw);
  } finally {
    raw.fill(0);
  }
}

export interface StoredReadRecord {
  recordId: string;
  person: string;
  day: string;
  keyId: string;
  sealed: Buffer;
}
/** `missing_key`: the keyring holds no such period key. `bad_key`: the key itself does not open. `bad_record`: the row does not open, or holds no record. */
export type Damage = "missing_key" | "bad_key" | "bad_record";
export type OpenedReadRecord = { ok: true; time: string; agent: string | null; session: string; versions: Array<{ id: string; shown: Shown }> } | { ok: false; reason: Damage };

/** Opens stored records for the local operator's command. `onBadKey` gets each period key that failed to unwrap, once. */
export function readAuditOpener(d: { ring: Pick<KeyringStore, "readAuditKey">; keys: Pick<KeyService, "sharedKey" | "currentOrgId">; onBadKey: (keyId: string) => Promise<void> }): (r: StoredReadRecord) => Promise<OpenedReadRecord> {
  const cache = new Map<string, KeyObject | "missing_key" | "bad_key">();
  const orgId = d.keys.currentOrgId;
  async function periodKey(keyId: string): Promise<KeyObject | "missing_key" | "bad_key"> {
    const held = cache.get(keyId);
    if (held !== undefined) return held;
    const k = await d.ring.readAuditKey(keyId);
    let key: KeyObject | "missing_key" | "bad_key" = "missing_key";
    if (k) {
      try {
        key = unwrapPeriodKey(d.keys, orgId, k);
      } catch (e) {
        if (!(e instanceof CryptoError)) throw e;
        key = "bad_key";
        await d.onBadKey(keyId);
      }
    }
    cache.set(keyId, key);
    return key;
  }
  return async (r) => {
    const key = await periodKey(r.keyId);
    if (typeof key === "string") return { ok: false, reason: key };
    try {
      const plain = open(key, r.sealed, recordAad(orgId, { recordId: r.recordId, keyId: r.keyId, person: r.person, day: r.day }), r.keyId);
      const v = JSON.parse(plain.toString("utf8")) as { time: string; agent: string | null; session: string; versions: Array<{ id: string; shown: Shown }> };
      return { ok: true, time: v.time, agent: v.agent, session: v.session, versions: v.versions };
    } catch (e) {
      if (e instanceof CryptoError || e instanceof SyntaxError) return { ok: false, reason: "bad_record" };
      throw e;
    }
  };
}

/**
 * Retention (REQ-CRYPT-073, 074): deletes the records past their 90 days and destroys the period keys whose records are all past theirs. The date of the
 * database decides, not what the other store holds, so it is right after a restore of either. Both halves are tried; the first failure is thrown after.
 */
export async function expireReadAudit(d: { pool: Pick<Pool, "query">; ring: Pick<KeyringStore, "destroyExpiredReadAuditKeys">; clock: Clock }): Promise<void> {
  const done = await Promise.allSettled([d.pool.query("select witan_read_audit_expire()"), d.ring.destroyExpiredReadAuditKeys(d.clock.now())]);
  for (const r of done) if (r.status === "rejected") throw r.reason;
}

/** Runs the retention now and then every 15 minutes. A failure goes to `onFailure` and is tried again at the next tick; it never stops the server. */
export async function startReadAuditMaintenance(d: Parameters<typeof expireReadAudit>[0], onFailure: (e: unknown) => void, intervalMs = 15 * 60_000): Promise<{ stop(): void }> {
  const run = (): Promise<void> => expireReadAudit(d).catch(onFailure);
  await run();
  const timer = setInterval(() => void run(), intervalMs);
  timer.unref();
  return { stop: () => clearInterval(timer) };
}
